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
/// Supports incremental peer updates, local AirDrop off/receive-only/offline state awareness
/// with one-click enablement, async folder size calculation, adding/reselecting files,
/// duplicate-send guards, and smart URL extraction.
/// </summary>
public sealed partial class SendRadarViewModel : ObservableObject, IDisposable
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private readonly CancellationTokenSource _cts = new();

    private CancellationTokenSource? _sizeCalcCts;
    private List<string> _selectedPaths = new();
    private DateTimeOffset _scanStartedAt = DateTimeOffset.UtcNow;
    private bool _wasRadioReady;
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

    public bool ShowEnableAirDropBanner => _store.IsServiceConnected && !_store.IsAirDropEnabled;
    public bool ShowReceiveOnlyWarning => _store.IsRadioReady && _store.ActiveRadio?.ReceiveOnly == true;
    public bool ShowNoDevicesBanner =>
        !ShowEnableAirDropBanner
        && _store.Peers.Count == 0
        && (!_store.IsServiceConnected || ShowFiveSecondHint);

    public ObservableCollection<PeerInfo> DiscoveredPeers => _store.Peers;
    public LocalizationService Loc => _store.Localization;

    public string TitleText => Loc.Get("RadarTitle");
    public string SubtitleText => ShowEnableAirDropBanner
        ? Loc.Get("RadarSubtitleAirDropOff")
        : !_store.IsServiceConnected
            ? Loc.Get("RadarServiceOfflineHint")
            : Loc.Get("RadarSubtitle");
    public string AirDropOffHintText => Loc.Get("RadarAirDropOffHint");
    public string EnableAirDropBtnLabel => Loc.Get("RadarBtnEnableAirDrop");
    public string ReceiveOnlyHintText => Loc.Get("RadarReceiveOnlyHint");
    public string NoDevicesHintText => !_store.IsServiceConnected
        ? Loc.Get("RadarServiceOfflineHint")
        : Loc.Get("RadarNoDevicesHint");
    public string RefreshLabel => Loc.Get("RadarBtnRefresh");
    public string CloseLabel => Loc.Get("RadarBtnCancel");
    public string AddFilesBtnLabel => Loc.Get("RadarBtnAddFiles");
    public string SendFolderBtnLabel => Loc.Get("RadarBtnSendFolder");
    public string SendLinkModeLabel => Loc.Get("RadarBtnSendLink");
    public string SendFilesModeLabel => Loc.Get("RadarBtnSendFiles");
    public string PasteLinkLabel => Loc.Get("RadarBtnPasteLink");
    public string UrlPlaceholderText => Loc.Get("RadarUrlPlaceholder");

    public SendRadarViewModel(
        AppStateStore store,
        WindowLifecycleService windows,
        IReadOnlyList<string> initialItems,
        bool startInLinkMode = false)
    {
        _store = store;
        _windows = windows;
        _wasRadioReady = _store.IsRadioReady;
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.Peers.CollectionChanged += OnPeersChanged;

        if (startInLinkMode)
        {
            SetLinkMode(initialItems);
        }
        else
        {
            SetFiles(initialItems);
        }
        UpdateScanningState();
        _ = RunScanLoopAsync(_cts.Token);
    }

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
        if (IsEnablingAirDrop)
            return;

        IsEnablingAirDrop = true;
        try
        {
            var ok = await _store.SetAirDropEnabledAsync(true);
            if (!ok && _store.IsPcieAuthorizationRequired)
            {
                await _store.AuthorizeAndEnablePcieAsync();
            }
            _scanStartedAt = DateTimeOffset.UtcNow;
            ShowFiveSecondHint = false;
            UpdateScanningState();
            await _store.RefreshPeersAsync(_cts.Token);
        }
        catch (OperationCanceledException)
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
        _scanStartedAt = DateTimeOffset.UtcNow;
        ShowFiveSecondHint = false;
        UpdateScanningState();
        try
        {
            await _store.RefreshPeersAsync(_cts.Token);
        }
        catch (OperationCanceledException)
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
            StatusHintText = Loc.Format("RadarSendingToFmt", peer.ComputerName);
            _ = _store.SendUrlsToPeerAsync(peer, new[] { parsedUri.AbsoluteUri });
            await Task.Delay(140);
            return true;
        }

        if (_selectedPaths.Count == 0)
            return false;

        IsSending = true;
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

        if (_store.Peers.Count == 1)
        {
            return await TrySendToPeerAsync(_store.Peers[0]);
        }

        if (_store.Peers.Count > 1)
        {
            StatusHintText = Loc.Get("RadarClickToSend");
        }
        else if (ShowEnableAirDropBanner)
        {
            StatusHintText = Loc.Get("RadarAirDropOffHint");
        }
        else
        {
            StatusHintText = Loc.Get("RadarNoDevicesHint");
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

        var hasDirectory = _selectedPaths.Any(Directory.Exists);
        PayloadIconGlyph = hasDirectory && _selectedPaths.Count == 1 ? "\uE8B7" : "\uE8A5";
        var first = GetDisplayName(_selectedPaths[0]);

        // Initial immediate display before async directory walk completes
        if (!hasDirectory)
        {
            ulong immediateBytes = 0;
            foreach (var p in _selectedPaths)
            {
                try { if (File.Exists(p)) immediateBytes += (ulong)Math.Max(0L, new FileInfo(p).Length); }
                catch { /* ignore */ }
            }
            UpdateFileSummaryLabel(first, _selectedPaths.Count, hasDirectory: false, immediateBytes, truncated: false);
            return;
        }

        FilesSummaryText = _selectedPaths.Count == 1
            ? Loc.Format("RadarFolderSelectedFmt", first)
            : Loc.Format("RadarFilesSelectedNoSizeMultiFmt", first, _selectedPaths.Count);

        var calcCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        _sizeCalcCts = calcCts;
        var pathsSnapshot = new List<string>(_selectedPaths);
        _ = ComputeAndApplyDirectorySizeAsync(pathsSnapshot, first, calcCts.Token);
    }

    private async Task ComputeAndApplyDirectorySizeAsync(
        IReadOnlyList<string> pathsSnapshot,
        string firstName,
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
                hasDirectory: stats.FolderCount > 0,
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
        bool hasDirectory,
        ulong totalBytes,
        bool truncated)
    {
        var sizeStr = LocalizationService.FormatBytes(totalBytes);
        if (truncated)
            sizeStr += "+";

        if (hasDirectory && itemCount == 1)
        {
            FilesSummaryText = totalBytes > 0
                ? Loc.Format("RadarFolderSelectedSizeFmt", firstName, sizeStr)
                : Loc.Format("RadarFolderSelectedFmt", firstName);
        }
        else if (itemCount <= 1)
        {
            FilesSummaryText = Loc.Format("RadarFilesSelectedSingleFmt", firstName, sizeStr);
        }
        else
        {
            FilesSummaryText = Loc.Format("RadarFilesSelectedMultiFmt", firstName, itemCount, sizeStr);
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

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppStateStore.IsServiceConnected)
            or nameof(AppStateStore.RadioState)
            or nameof(AppStateStore.ActiveRadio)
            or nameof(AppStateStore.IsAirDropEnabled)
            or nameof(AppStateStore.IsRadioReady)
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
            OnPropertyChanged(nameof(ShowNoDevicesBanner));
            OnPropertyChanged(nameof(SubtitleText));
            OnPropertyChanged(nameof(NoDevicesHintText));
        }
    }

    private void OnPeersChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (_store.Peers.Count > 0)
        {
            ShowFiveSecondHint = false;
        }
        OnPropertyChanged(nameof(ShowNoDevicesBanner));
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        RefreshFilesSummaryAndStartSizeCalc();
        OnPropertyChanged(string.Empty);
    }

    private async Task RunScanLoopAsync(CancellationToken ct)
    {
        _scanStartedAt = DateTimeOffset.UtcNow;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (_store.IsServiceConnected && _store.IsAirDropEnabled)
                {
                    await _store.RefreshPeersAsync(ct);
                    if (_store.Peers.Count > 0)
                    {
                        ShowFiveSecondHint = false;
                    }
                    else if ((DateTimeOffset.UtcNow - _scanStartedAt).TotalSeconds >= 5.0)
                    {
                        ShowFiveSecondHint = true;
                    }
                }
                else
                {
                    ShowFiveSecondHint = false;
                }
                await Task.Delay(1250, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Window closed
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.Peers.CollectionChanged -= OnPeersChanged;
        _sizeCalcCts?.Cancel();
        _sizeCalcCts?.Dispose();
        _cts.Cancel();
        _cts.Dispose();
    }
}
