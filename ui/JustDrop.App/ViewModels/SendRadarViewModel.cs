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
/// Combines in-place flicker-free peer diffing, automatic radio wake on open/reconnect,
/// async folder byte-size calculation, Wi-Fi not-ready one-click enablement, 5-second scan
/// hint timer reset strictly on <c>IsRadioReady</c> transitions, and safe URL sharing.
/// </summary>
public sealed partial class SendRadarViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private readonly CancellationTokenSource _cts = new();
    private readonly SynchronizationContext? _uiContext;

    private CancellationTokenSource? _sizeCalcCts;
    private List<string> _selectedPaths = new();
    private DateTimeOffset _scanStartedAt = DateTimeOffset.UtcNow;
    private int _peerSyncScheduled;
    private bool _wasRadioReady;
    private bool _wasServiceConnected;
    private bool _isWakingRadio;
    private bool _lastShowNoDevicesBanner;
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
    [NotifyPropertyChangedFor(nameof(ShowNoDevicesBanner))]
    private bool _showFiveSecondHint;

    [ObservableProperty]
    private bool _isScanning = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSendToPeer))]
    private bool _isSending;

    [ObservableProperty]
    private bool _isEnablingAirDrop;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasStatusHint))]
    private string? _statusHintText;

    public bool IsFileMode => !IsLinkMode;
    public bool HasUrlValidationError => !string.IsNullOrWhiteSpace(UrlValidationError);
    public bool HasStatusHint => !string.IsNullOrWhiteSpace(StatusHintText);
    public bool CanSendToPeer => !IsSending;

    public bool ShowEnableAirDropBanner =>
        !_isWakingRadio && _store.IsServiceConnected && !_store.IsAirDropEnabled;
    public bool ShowReceiveOnlyWarning =>
        _store.IsRadioReady && _store.ActiveRadio?.ReceiveOnly == true;
    public bool ShowNoDevicesBanner =>
        !ShowEnableAirDropBanner
        && DiscoveredPeers.Count == 0
        && (!_isWakingRadio && (!_store.IsServiceConnected || ShowFiveSecondHint));

    /// <summary>
    /// Locally diff-maintained peer list so background refreshes never clear unchanged
    /// containers or steal focus / swallow clicks.
    /// </summary>
    public ObservableCollection<PeerInfo> DiscoveredPeers { get; } = new();

    public LocalizationService Loc => _store.Localization;

    public string TitleText => Loc.Get("RadarTitle");
    public string SubtitleText => _isWakingRadio
        ? Loc.Get("RadarWakingRadioHint")
        : ShowEnableAirDropBanner
            ? Loc.Get("RadarSubtitleAirDropOff")
            : !_store.IsServiceConnected
                ? Loc.Get("RadarServiceOfflineHint")
                : Loc.Get("RadarSubtitle");
    public string AirDropOffHintText => Loc.Get("RadarAirDropOffHint");
    public string EnableAirDropBtnLabel => Loc.Get("RadarBtnEnableAirDrop");
    public string ReceiveOnlyHintText => Loc.Get("RadarReceiveOnlyHint");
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
    public string RefreshLabel => Loc.Get("RadarBtnRefresh");
    public string CloseLabel => Loc.Get("RadarBtnCancel");
    public string AddFilesBtnLabel => Loc.Get("RadarBtnAddFiles");
    public string SendFolderBtnLabel => Loc.Get("RadarBtnSendFolder");
    public string SendLinkModeLabel => Loc.Get("RadarBtnSendLink");
    public string SendFilesModeLabel => Loc.Get("RadarBtnSendFiles");
    public string PasteLinkLabel => Loc.Get("RadarBtnPasteLink");
    public string UrlPlaceholderText => Loc.Get("RadarUrlPlaceholder");

    public string ScanningAutomationName => Loc.Get("RadarScanningAutomation");
    public string AddFilesAutomationName => Loc.Get("RadarAddFilesAutomation");
    public string PickFolderAutomationName => Loc.Get("RadarPickFolderAutomation");
    public string SwitchLinkAutomationName => Loc.Get("RadarSwitchLinkAutomation");
    public string UrlInputAutomationName => Loc.Get("RadarUrlInputAutomation");
    public string PasteUrlAutomationName => Loc.Get("RadarPasteUrlAutomation");
    public string PickFilesAutomationName => Loc.Get("RadarPickFilesAutomation");
    public string PeersListAutomationName => Loc.Get("RadarPeersListAutomation");
    public string RescanAutomationName => Loc.Get("RadarRescanAutomation");
    public string CloseAutomationName => Loc.Get("RadarCloseAutomation");
    public string EnableAirDropAutomationName => Loc.Get("RadarEnableAirDropAutomation");

    public SendRadarViewModel(
        AppStateStore store,
        WindowLifecycleService windows,
        IReadOnlyList<string> initialItems,
        bool startInLinkMode = false)
    {
        _store = store;
        _windows = windows;
        _uiContext = SynchronizationContext.Current;
        _wasRadioReady = store.IsRadioReady;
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

        UpdateScanningState();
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
        _selectedPaths = DeduplicatePaths(paths);
        RefreshFilesSummaryAndStartSizeCalc();
    }

    public void AddFiles(IReadOnlyList<string> extraPaths)
    {
        if (extraPaths.Count == 0)
            return;

        IsLinkMode = false;
        UrlValidationError = null;
        var merged = new List<string>(_selectedPaths.Count + extraPaths.Count);
        merged.AddRange(_selectedPaths);
        merged.AddRange(extraPaths);
        _selectedPaths = DeduplicatePaths(merged);
        RefreshFilesSummaryAndStartSizeCalc();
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
    private async Task EnableAirDropNowAsync()
    {
        if (_disposed || IsEnablingAirDrop)
            return;

        IsEnablingAirDrop = true;
        try
        {
            var ok = await _store.SetAirDropEnabledAsync(true);
            if (!ok && _store.IsPcieAuthorizationRequired)
            {
                await _store.AuthorizeAndEnablePcieAsync();
            }
            if (!ok && _store.IsExperimentalTier3AuthorizationRequired)
            {
                await _store.AuthorizeAndEnableExperimentalTier3Async();
            }

            if (_store.IsRadioReady)
            {
                _scanStartedAt = DateTimeOffset.UtcNow;
                ShowFiveSecondHint = false;
            }
            UpdateScanningState();
            if (!_disposed)
            {
                var peers = await _store.RefreshPeersAsync(_cts.Token);
                if (_store.IsServiceConnected)
                {
                    SyncDiscoveredPeersInPlace(peers);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Window closed
        }
        catch (ObjectDisposedException)
        {
            // Window closed
        }
        finally
        {
            IsEnablingAirDrop = false;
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

        _scanStartedAt = DateTimeOffset.UtcNow;
        ShowFiveSecondHint = false;
        UpdateScanningState();
        try
        {
            await EnsureRadioReadyAsync(ct, forceRefresh: true);
            var peers = await _store.RefreshPeersAsync(ct);
            if (_store.IsServiceConnected)
            {
                SyncDiscoveredPeersInPlace(peers);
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
        if (peer is null || IsSending)
            return false;

        if (IsLinkMode)
        {
            if (!SafeUrlHelper.TryExtractHttpUrl(UrlInputText, out var parsedUri) || parsedUri is null)
            {
                UrlValidationError = Loc.Get("RadarUrlInvalidHint");
                return false;
            }

            UrlInputText = parsedUri.AbsoluteUri;
            UrlValidationError = null;
            IsSending = true;
            UpdateScanningState();
            StatusHintText = Loc.Format("RadarSendingToFmt", peer.ComputerName);
            _ = _store.SendUrlsToPeerAsync(peer, new[] { parsedUri.AbsoluteUri });
            await Task.Delay(140);
            return true;
        }

        if (_selectedPaths.Count == 0)
            return false;

        IsSending = true;
        UpdateScanningState();
        StatusHintText = Loc.Format("RadarSendingToFmt", peer.ComputerName);
        var pathsCopy = new List<string>(_selectedPaths);
        _ = _store.SendFilesToPeerAsync(peer, pathsCopy);
        await Task.Delay(140);
        return true;
    }

    /// <summary>
    /// Handles Enter key in the URL input box: validates/extracts the link and immediately sends
    /// if exactly one target device is discovered, or guides the user to pick from multiple devices.
    /// </summary>
    public async Task<bool> TrySubmitUrlOnEnterAsync()
    {
        if (!IsLinkMode || IsSending)
            return false;

        if (!SafeUrlHelper.TryExtractHttpUrl(UrlInputText, out var parsedUri) || parsedUri is null)
        {
            UrlValidationError = Loc.Get("RadarUrlInvalidHint");
            return false;
        }

        UrlInputText = parsedUri.AbsoluteUri;
        UrlValidationError = null;

        if (DiscoveredPeers.Count == 1)
        {
            return await TrySendToPeerAsync(DiscoveredPeers[0]);
        }

        if (DiscoveredPeers.Count > 1)
        {
            StatusHintText = Loc.Get("RadarClickToSend");
        }
        else if (ShowEnableAirDropBanner)
        {
            StatusHintText = Loc.Get("RadarAirDropOffHint");
        }
        else
        {
            StatusHintText = NoDevicesHintText;
        }
        return false;
    }

    private void RefreshFilesSummaryAndStartSizeCalc()
    {
        _sizeCalcCts?.Cancel();
        _sizeCalcCts?.Dispose();
        _sizeCalcCts = null;

        if (_selectedPaths.Count == 0)
        {
            PayloadIconGlyph = "\uE8A5";
            FilesSummaryText = string.Empty;
            return;
        }

        var folderCount = 0;
        var fileCount = 0;
        foreach (var path in _selectedPaths)
        {
            try
            {
                if (Directory.Exists(path))
                    folderCount++;
                else
                    fileCount++;
            }
            catch
            {
                fileCount++;
            }
        }

        var hasDirectory = folderCount > 0;
        PayloadIconGlyph = hasDirectory ? "\uE8B7" : "\uE8A5";
        var first = GetDisplayName(_selectedPaths[0]);

        if (!hasDirectory)
        {
            ulong immediateBytes = 0;
            foreach (var p in _selectedPaths)
            {
                try { if (File.Exists(p)) immediateBytes += (ulong)Math.Max(0L, new FileInfo(p).Length); }
                catch { /* ignore */ }
            }
            UpdateFileSummaryLabel(first, _selectedPaths.Count, folderCount, fileCount, immediateBytes, truncated: false);
            return;
        }

        if (folderCount > 0 && fileCount == 0)
        {
            FilesSummaryText = folderCount == 1
                ? Loc.Format("RadarFolderSelectedFmt", first)
                : Loc.Format("RadarFoldersSelectedMultiFmt", first, folderCount - 1);
        }
        else
        {
            FilesSummaryText = Loc.Format("RadarMixedItemsSelectedFmt", first, Math.Max(1, _selectedPaths.Count - 1));
        }

        if (_disposed)
            return;

        try
        {
            var calcCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            _sizeCalcCts = calcCts;
            var pathsSnapshot = new List<string>(_selectedPaths);
            _ = ComputeAndApplyDirectorySizeAsync(pathsSnapshot, first, folderCount, fileCount, calcCts.Token);
        }
        catch (ObjectDisposedException)
        {
            // Window closed concurrently
        }
    }

    private async Task ComputeAndApplyDirectorySizeAsync(
        IReadOnlyList<string> pathsSnapshot,
        string firstName,
        int initialFolderCount,
        int initialFileCount,
        CancellationToken ct)
    {
        try
        {
            var stats = await FilePickerHelper.CalculatePathsStatsAsync(pathsSnapshot, ct);
            if (ct.IsCancellationRequested || _disposed)
                return;

            UpdateFileSummaryLabel(
                firstName,
                pathsSnapshot.Count,
                Math.Max(initialFolderCount, stats.FolderCount),
                initialFileCount,
                stats.TotalBytes,
                stats.Truncated);
        }
        catch (OperationCanceledException)
        {
            // Superseded or window closed
        }
    }

    private void UpdateFileSummaryLabel(
        string firstName,
        int itemCount,
        int folderCount,
        int fileCount,
        ulong totalBytes,
        bool truncated)
    {
        var sizeStr = LocalizationService.FormatBytes(totalBytes);
        if (truncated)
            sizeStr += "+";

        if (folderCount > 0 && itemCount == 1)
        {
            FilesSummaryText = totalBytes > 0
                ? Loc.Format("RadarFolderSelectedSizeFmt", firstName, sizeStr)
                : Loc.Format("RadarFolderSelectedFmt", firstName);
        }
        else if (folderCount > 0 && fileCount == 0)
        {
            FilesSummaryText = totalBytes > 0
                ? Loc.Format("RadarFilesSelectedMultiFmt", firstName, itemCount - 1, sizeStr)
                : Loc.Format("RadarFoldersSelectedMultiFmt", firstName, Math.Max(1, folderCount - 1));
        }
        else if (folderCount > 0)
        {
            FilesSummaryText = totalBytes > 0
                ? Loc.Format("RadarFilesSelectedMultiFmt", firstName, itemCount - 1, sizeStr)
                : Loc.Format("RadarMixedItemsSelectedFmt", firstName, Math.Max(1, itemCount - 1));
        }
        else if (itemCount <= 1)
        {
            FilesSummaryText = Loc.Format("RadarFilesSelectedSingleFmt", firstName, sizeStr);
        }
        else
        {
            FilesSummaryText = Loc.Format("RadarFilesSelectedMultiFmt", firstName, itemCount - 1, sizeStr);
        }
    }

    private static string GetDisplayName(string path)
    {
        var trimmed = path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var name = Path.GetFileName(trimmed);
        return string.IsNullOrEmpty(name) ? trimmed : name;
    }

    private static List<string> DeduplicatePaths(IReadOnlyList<string> paths)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>(paths.Count);
        foreach (var path in paths)
        {
            if (string.IsNullOrWhiteSpace(path))
                continue;
            var trimmed = path.Trim();
            if (seen.Add(trimmed))
                list.Add(trimmed);
        }
        return list;
    }

    private void UpdateScanningState()
    {
        IsScanning = _store.IsServiceConnected && _store.IsAirDropEnabled && !IsSending;
    }

    private void NotifyShowNoDevicesBannerIfChanged()
    {
        var current = ShowNoDevicesBanner;
        if (_lastShowNoDevicesBanner != current)
        {
            _lastShowNoDevicesBanner = current;
            OnPropertyChanged(nameof(ShowNoDevicesBanner));
        }
    }

    private async Task EnsureRadioReadyAsync(CancellationToken ct, bool forceRefresh = false)
    {
        if (_disposed || !_store.IsServiceConnected)
            return;

        // Fast path: skip waking banner flicker & GetStatus round-trip when radio is already ready.
        if (!forceRefresh && _store.IsRadioReady)
            return;

        _isWakingRadio = true;
        OnPropertyChanged(nameof(SubtitleText));
        OnPropertyChanged(nameof(ShowEnableAirDropBanner));
        NotifyShowNoDevicesBannerIfChanged();
        try
        {
            await _store.EnsureRadioReadyForSendAsync(ct, forceRefresh: forceRefresh);
        }
        finally
        {
            _isWakingRadio = false;
            if (!_disposed)
            {
                UpdateScanningState();
                OnPropertyChanged(nameof(SubtitleText));
                OnPropertyChanged(nameof(ShowEnableAirDropBanner));
                OnPropertyChanged(nameof(ShowReceiveOnlyWarning));
                OnPropertyChanged(nameof(NoDevicesHintText));
                NotifyShowNoDevicesBannerIfChanged();
            }
        }
    }

    private async Task RunScanLoopAsync(CancellationToken ct)
    {
        try
        {
            await EnsureRadioReadyAsync(ct, forceRefresh: false);

            var lastPeerPollUtc = DateTimeOffset.MinValue;
            while (!ct.IsCancellationRequested)
            {
                var now = DateTimeOffset.UtcNow;
                int delayMs;

                if (_store.IsServiceConnected && _store.IsAirDropEnabled)
                {
                    // Rely on real-time PeersUpdated push events when the event stream is healthy:
                    // do one immediate initial snapshot, then only safety-poll every 5s (or 2s fallback).
                    var pollInterval = _store.IsEventStreamHealthy
                        ? TimeSpan.FromSeconds(5)
                        : TimeSpan.FromSeconds(2);
                    if (_store.IsRadioReady && (lastPeerPollUtc == DateTimeOffset.MinValue || (now - lastPeerPollUtc) >= pollInterval))
                    {
                        lastPeerPollUtc = now;
                        var peers = await _store.RefreshPeersAsync(ct);
                        SyncDiscoveredPeersInPlace(_store.IsServiceConnected ? peers : Array.Empty<PeerInfo>());
                    }

                    if (DiscoveredPeers.Count > 0)
                    {
                        ShowFiveSecondHint = false;
                        delayMs = _store.IsEventStreamHealthy ? 5000 : 2000;
                    }
                    else if (_store.IsRadioReady && (DateTimeOffset.UtcNow - _scanStartedAt).TotalSeconds >= 5.0)
                    {
                        ShowFiveSecondHint = true;
                        delayMs = _store.IsEventStreamHealthy ? 5000 : 2000;
                    }
                    else
                    {
                        delayMs = 1000;
                    }
                }
                else
                {
                    lastPeerPollUtc = DateTimeOffset.MinValue;
                    if (DiscoveredPeers.Count > 0)
                    {
                        SyncDiscoveredPeersInPlace(Array.Empty<PeerInfo>());
                    }
                    ShowFiveSecondHint = false;
                    delayMs = 1500;
                }

                NotifyShowNoDevicesBannerIfChanged();
                await Task.Delay(delayMs, ct);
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

        AppStateStore.SyncPeerCollectionInPlace(DiscoveredPeers, latest);

        if (DiscoveredPeers.Count > 0 && ShowFiveSecondHint)
        {
            ShowFiveSecondHint = false;
        }
        NotifyShowNoDevicesBannerIfChanged();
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

        if (e.PropertyName is nameof(AppStateStore.IsServiceConnected)
            or nameof(AppStateStore.RadioState)
            or nameof(AppStateStore.ActiveRadio)
            or nameof(AppStateStore.IsAirDropEnabled)
            or nameof(AppStateStore.IsRadioReady)
            or nameof(AppStateStore.IsPcieAuthorizationRequired)
            or nameof(AppStateStore.IsExperimentalTier3AuthorizationRequired)
            or "")
        {
            var isRadioReadyNow = _store.IsRadioReady;
            if (!_wasRadioReady && isRadioReadyNow)
            {
                _scanStartedAt = DateTimeOffset.UtcNow;
                ShowFiveSecondHint = false;
            }
            _wasRadioReady = isRadioReadyNow;

            UpdateScanningState();
            OnPropertyChanged(nameof(ShowEnableAirDropBanner));
            OnPropertyChanged(nameof(ShowReceiveOnlyWarning));
            NotifyShowNoDevicesBannerIfChanged();
            OnPropertyChanged(nameof(SubtitleText));
            OnPropertyChanged(nameof(NoDevicesHintText));
        }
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
        RefreshFilesSummaryAndStartSizeCalc();
        OnPropertyChanged(string.Empty);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.Peers.CollectionChanged -= OnStorePeersCollectionChanged;
        _sizeCalcCts?.Cancel();
        _sizeCalcCts?.Dispose();
        _cts.Cancel();
        _cts.Dispose();
    }
}
