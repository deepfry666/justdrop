// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using JustDrop.App.Models;
using JustDrop.App.Services;

namespace JustDrop.App.ViewModels;

/// <summary>
/// ViewModel for the Explorer right-click, drag-drop, folder, and link <c>SendRadarWindow</c>.
/// Supports sending local files/folders (<c>SendFiles</c>) and Safari/AirDrop web URLs
/// (<c>SendUrls</c>, strictly validated for <c>http://</c> or <c>https://</c>).
/// </summary>
public sealed partial class SendRadarViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private readonly CancellationTokenSource _cts = new();
    private readonly SynchronizationContext? _uiContext;

    private List<string> _selectedPaths = new();
    private int _peerSyncScheduled;
    private bool _isWakingRadio;
    private bool _wasServiceConnected;
    private bool _disposed;

    [ObservableProperty]
    private string _filesSummaryText = string.Empty;

    [ObservableProperty]
    private string _payloadIconGlyph = "\uE8A5";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFileMode))]
    private bool _isLinkMode;

    [ObservableProperty]
    private string _urlInputText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUrlValidationError))]
    private string? _urlValidationError;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHintBannerVisible))]
    private bool _showFiveSecondHint;

    [ObservableProperty]
    private bool _isScanning = true;

    [ObservableProperty]
    private string? _statusHintText;

    public bool IsFileMode => !IsLinkMode;
    public bool HasUrlValidationError => !string.IsNullOrWhiteSpace(UrlValidationError);

    /// <summary>
    /// Locally diff-maintained peer list so background 1.25s/2.5s refreshes never clear
    /// unchanged containers or steal focus / swallow clicks.
    /// </summary>
    public ObservableCollection<PeerInfo> DiscoveredPeers { get; } = new();

    public LocalizationService Loc => _store.Localization;

    public string TitleText => Loc.Get("RadarTitle");
    public string SubtitleText => _isWakingRadio
        ? Loc.Get("RadarWakingRadioHint")
        : Loc.Get("RadarSubtitle");

    public string NoDevicesHintText
    {
        get
        {
            if (!_store.IsServiceConnected)
                return Loc.Get("RadarServiceOfflineHint");
            if (_store.IsPcieAuthorizationRequired || _store.IsExperimentalTier3AuthorizationRequired)
                return Loc.Get("RadarPcieAuthRequiredHint");
            if (_store.ActiveRadio?.ReceiveOnly == true)
                return Loc.Get("RadarReceiveOnlyHint");
            if (!_store.IsAirDropEnabled)
                return Loc.Get("RadarRadioOffHint");
            return Loc.Get("RadarNoDevicesHint");
        }
    }

    public bool IsHintBannerVisible =>
        DiscoveredPeers.Count == 0
        && (ShowFiveSecondHint
            || (!_isWakingRadio
                && (!_store.IsServiceConnected
                    || _store.ActiveRadio?.ReceiveOnly == true
                    || (!_store.IsAirDropEnabled && _store.RadioState != RadioLifecycleState.Probing))));

    public string RefreshLabel => Loc.Get("RadarBtnRefresh");
    public string CloseLabel => Loc.Get("RadarBtnCancel");
    public string SendFolderBtnLabel => Loc.Get("RadarBtnSendFolder");
    public string SendLinkModeLabel => Loc.Get("RadarBtnSendLink");
    public string SendFilesModeLabel => Loc.Get("RadarBtnSendFiles");
    public string PasteLinkLabel => Loc.Get("RadarBtnPasteLink");
    public string UrlPlaceholderText => Loc.Get("RadarUrlPlaceholder");

    public string ScanningAutomationName => Loc.Get("RadarScanningAutomation");
    public string PickFolderAutomationName => Loc.Get("RadarPickFolderAutomation");
    public string SwitchLinkAutomationName => Loc.Get("RadarSwitchLinkAutomation");
    public string UrlInputAutomationName => Loc.Get("RadarUrlInputAutomation");
    public string PasteUrlAutomationName => Loc.Get("RadarPasteUrlAutomation");
    public string PickFilesAutomationName => Loc.Get("RadarPickFilesAutomation");
    public string PeersListAutomationName => Loc.Get("RadarPeersListAutomation");
    public string RescanAutomationName => Loc.Get("RadarRescanAutomation");
    public string CloseAutomationName => Loc.Get("RadarCloseAutomation");

    public SendRadarViewModel(
        AppStateStore store,
        WindowLifecycleService windows,
        IReadOnlyList<string> initialItems,
        bool startInLinkMode = false)
    {
        _store = store;
        _windows = windows;
        _uiContext = SynchronizationContext.Current;
        _wasServiceConnected = store.IsServiceConnected;

        if (startInLinkMode)
        {
            SetLinkMode(initialItems);
        }
        else
        {
            SetFiles(initialItems);
        }

        SyncDiscoveredPeersInPlace(_store.Peers);

        _store.PropertyChanged += OnStorePropertyChanged;
        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.Peers.CollectionChanged += OnStorePeersCollectionChanged;

        _ = RunScanLoopAsync(_cts.Token);
    }

    public static string GetPeerKey(PeerInfo peer) =>
        !string.IsNullOrWhiteSpace(peer.PeerId) ? peer.PeerId : peer.Address;

    partial void OnUrlInputTextChanged(string value)
    {
        if (HasUrlValidationError)
        {
            UrlValidationError = null;
        }
    }

    public void SetFiles(IReadOnlyList<string> paths)
    {
        IsLinkMode = false;
        UrlValidationError = null;
        _selectedPaths = new List<string>(paths);
        UpdateFilesSummary();
    }

    private void UpdateFilesSummary()
    {
        ulong totalBytes = 0;
        var folderCount = 0;
        var fileCount = 0;
        foreach (var path in _selectedPaths)
        {
            try
            {
                if (Directory.Exists(path))
                {
                    folderCount++;
                }
                else
                {
                    fileCount++;
                    if (File.Exists(path))
                    {
                        totalBytes += (ulong)new FileInfo(path).Length;
                    }
                }
            }
            catch
            {
                fileCount++;
            }
        }

        var firstPath = _selectedPaths.FirstOrDefault() ?? string.Empty;
        var trimmedPath = firstPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var first = Path.GetFileName(trimmedPath);
        if (string.IsNullOrWhiteSpace(first))
            first = trimmedPath;

        if (folderCount > 0 && fileCount == 0)
        {
            PayloadIconGlyph = "\uE8B7";
            FilesSummaryText = folderCount == 1
                ? Loc.Format("RadarFolderSelectedFmt", first)
                : Loc.Format("RadarFoldersSelectedMultiFmt", first, folderCount - 1);
        }
        else if (folderCount > 0 && fileCount > 0)
        {
            PayloadIconGlyph = "\uE8B7";
            FilesSummaryText = Loc.Format("RadarMixedItemsSelectedFmt", first, Math.Max(1, _selectedPaths.Count - 1));
        }
        else
        {
            PayloadIconGlyph = "\uE8A5";
            var sizeStr = LocalizationService.FormatBytes(totalBytes);
            FilesSummaryText = _selectedPaths.Count <= 1
                ? Loc.Format("RadarFilesSelectedSingleFmt", first, sizeStr)
                : Loc.Format("RadarFilesSelectedMultiFmt", first, _selectedPaths.Count - 1, sizeStr);
        }
    }

    public void SetLinkMode(IReadOnlyList<string>? initialUrls = null)
    {
        IsLinkMode = true;
        UrlValidationError = null;
        var first = initialUrls?.FirstOrDefault(u => !string.IsNullOrWhiteSpace(u));
        if (!string.IsNullOrWhiteSpace(first))
        {
            UrlInputText = first.Trim();
        }
    }

    [RelayCommand]
    private async Task RescanAsync()
    {
        if (_disposed) return;

        CancellationToken ct;
        try
        {
            ct = _cts.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        ShowFiveSecondHint = false;
        IsScanning = true;
        try
        {
            await EnsureRadioReadyAsync(ct);
            var peers = await _store.RefreshPeersAsync(ct);
            if (_store.IsServiceConnected)
            {
                SyncDiscoveredPeersInPlace(peers);
            }
            if (DiscoveredPeers.Count == 0)
            {
                await Task.Delay(5000, ct);
                if (DiscoveredPeers.Count == 0)
                {
                    ShowFiveSecondHint = true;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Window closed during rescan
        }
        catch (ObjectDisposedException)
        {
            // Window closed during rescan
        }
    }

    [RelayCommand]
    private async Task SendToPeerAsync(PeerInfo? peer)
    {
        await TrySendToPeerAsync(peer);
    }

    public async Task<bool> TrySendToPeerAsync(PeerInfo? peer)
    {
        if (peer is null)
            return false;

        if (IsLinkMode)
        {
            if (!SafeUrlHelper.TryValidateHttpUrl(UrlInputText, out var parsedUri) || parsedUri is null)
            {
                UrlValidationError = Loc.Get("RadarUrlInvalidHint");
                return false;
            }

            UrlValidationError = null;
            StatusHintText = Loc.Format("RadarSendingToFmt", peer.ComputerName);
            _ = _store.SendUrlsToPeerAsync(peer, new[] { parsedUri.AbsoluteUri });
            await Task.Delay(120);
            return true;
        }

        if (_selectedPaths.Count == 0)
            return false;

        StatusHintText = Loc.Format("RadarSendingToFmt", peer.ComputerName);
        var pathsCopy = new List<string>(_selectedPaths);
        _ = _store.SendFilesToPeerAsync(peer, pathsCopy);
        await Task.Delay(120);
        return true;
    }

    private async Task EnsureRadioReadyAsync(CancellationToken ct)
    {
        if (_disposed || !_store.IsServiceConnected)
            return;

        _isWakingRadio = true;
        OnPropertyChanged(nameof(SubtitleText));
        OnPropertyChanged(nameof(IsHintBannerVisible));
        try
        {
            await _store.EnsureRadioReadyForSendAsync(ct);
        }
        finally
        {
            _isWakingRadio = false;
            if (!_disposed)
            {
                OnPropertyChanged(nameof(SubtitleText));
                OnPropertyChanged(nameof(NoDevicesHintText));
                OnPropertyChanged(nameof(IsHintBannerVisible));
            }
        }
    }

    private async Task RunScanLoopAsync(CancellationToken ct)
    {
        var startedAt = DateTimeOffset.UtcNow;
        try
        {
            await EnsureRadioReadyAsync(ct);

            while (!ct.IsCancellationRequested)
            {
                var peers = await _store.RefreshPeersAsync(ct);
                if (_store.IsServiceConnected)
                {
                    SyncDiscoveredPeersInPlace(peers);
                }
                else
                {
                    SyncDiscoveredPeersInPlace(Array.Empty<PeerInfo>());
                }

                if (DiscoveredPeers.Count > 0)
                {
                    ShowFiveSecondHint = false;
                }
                else if ((DateTimeOffset.UtcNow - startedAt).TotalSeconds >= 5.0)
                {
                    ShowFiveSecondHint = true;
                }
                OnPropertyChanged(nameof(IsHintBannerVisible));
                await Task.Delay(1250, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Window closed
        }
    }

    private void OnStorePeersCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (_disposed) return;

        // Coalesce AppStateStore's Clear() + Add(...) sequence onto the next UI tick so we
        // diff against the completed snapshot instead of transiently seeing an empty list.
        if (Interlocked.Exchange(ref _peerSyncScheduled, 1) != 0)
            return;

        if (_uiContext is not null)
        {
            _uiContext.Post(_ => FlushCoalescedPeerSync(), null);
        }
        else
        {
            FlushCoalescedPeerSync();
        }
    }

    private void FlushCoalescedPeerSync()
    {
        Interlocked.Exchange(ref _peerSyncScheduled, 0);
        if (_disposed) return;

        SyncDiscoveredPeersInPlace(_store.IsServiceConnected ? _store.Peers : Array.Empty<PeerInfo>());
    }

    private void SyncDiscoveredPeersInPlace(IReadOnlyList<PeerInfo> latest)
    {
        if (_disposed) return;

        var incomingByKey = new Dictionary<string, PeerInfo>(StringComparer.Ordinal);
        var orderedIncoming = new List<PeerInfo>(latest.Count);
        foreach (var peer in latest)
        {
            var key = GetPeerKey(peer);
            if (string.IsNullOrEmpty(key) || incomingByKey.ContainsKey(key))
                continue;
            incomingByKey[key] = peer;
            orderedIncoming.Add(peer);
        }

        // Remove disappeared peers only
        for (var i = DiscoveredPeers.Count - 1; i >= 0; i--)
        {
            var existingKey = GetPeerKey(DiscoveredPeers[i]);
            if (!incomingByKey.ContainsKey(existingKey))
            {
                DiscoveredPeers.RemoveAt(i);
            }
        }

        // Update changed peers in place and append newly discovered peers
        foreach (var incoming in orderedIncoming)
        {
            var incomingKey = GetPeerKey(incoming);
            var existingIdx = -1;
            for (var i = 0; i < DiscoveredPeers.Count; i++)
            {
                if (string.Equals(GetPeerKey(DiscoveredPeers[i]), incomingKey, StringComparison.Ordinal))
                {
                    existingIdx = i;
                    break;
                }
            }

            if (existingIdx < 0)
            {
                DiscoveredPeers.Add(incoming);
            }
            else
            {
                var current = DiscoveredPeers[existingIdx];
                if (!string.Equals(current.ComputerName, incoming.ComputerName, StringComparison.Ordinal)
                    || !string.Equals(current.ModelName, incoming.ModelName, StringComparison.Ordinal)
                    || !string.Equals(current.Address, incoming.Address, StringComparison.Ordinal))
                {
                    DiscoveredPeers[existingIdx] = incoming;
                }
            }
        }

        if (DiscoveredPeers.Count > 0 && ShowFiveSecondHint)
        {
            ShowFiveSecondHint = false;
        }
        OnPropertyChanged(nameof(IsHintBannerVisible));
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_disposed) return;

        var nowConnected = _store.IsServiceConnected;
        var justConnected = !_wasServiceConnected && nowConnected;
        _wasServiceConnected = nowConnected;

        if (!nowConnected)
        {
            SyncDiscoveredPeersInPlace(Array.Empty<PeerInfo>());
        }
        else if (justConnected && !_store.IsAirDropEnabled && !_isWakingRadio)
        {
            _ = WakeOnReconnectAsync();
        }

        OnPropertyChanged(nameof(NoDevicesHintText));
        OnPropertyChanged(nameof(IsHintBannerVisible));
        OnPropertyChanged(nameof(SubtitleText));
    }

    private async Task WakeOnReconnectAsync()
    {
        if (_disposed) return;
        try
        {
            var ct = _cts.Token;
            await EnsureRadioReadyAsync(ct);
        }
        catch (OperationCanceledException)
        {
            // Window closed
        }
        catch (ObjectDisposedException)
        {
            // Window closed
        }
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        if (_disposed) return;

        if (!IsLinkMode)
        {
            UpdateFilesSummary();
        }
        OnPropertyChanged(string.Empty);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.Peers.CollectionChanged -= OnStorePeersCollectionChanged;
        _cts.Cancel();
        _cts.Dispose();
    }
}
