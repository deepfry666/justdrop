// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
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

    private List<string> _selectedPaths = new();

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
    private bool _showFiveSecondHint;

    [ObservableProperty]
    private bool _isScanning = true;

    [ObservableProperty]
    private string? _statusHintText;

    public bool IsFileMode => !IsLinkMode;
    public bool HasUrlValidationError => !string.IsNullOrWhiteSpace(UrlValidationError);

    public ObservableCollection<PeerInfo> DiscoveredPeers => _store.Peers;
    public LocalizationService Loc => _store.Localization;

    public string TitleText => Loc.Get("RadarTitle");
    public string SubtitleText => Loc.Get("RadarSubtitle");
    public string NoDevicesHintText => !_store.IsServiceConnected
        ? Loc.Get("RadarServiceOfflineHint")
        : Loc.Get("RadarNoDevicesHint");
    public string RefreshLabel => Loc.Get("RadarBtnRefresh");
    public string CloseLabel => Loc.Get("RadarBtnCancel");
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
        if (startInLinkMode)
        {
            SetLinkMode(initialItems);
        }
        else
        {
            SetFiles(initialItems);
        }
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
        _selectedPaths = new List<string>(paths);

        ulong totalBytes = 0;
        var hasDirectory = false;
        foreach (var path in _selectedPaths)
        {
            try
            {
                if (Directory.Exists(path))
                {
                    hasDirectory = true;
                }
                else if (File.Exists(path))
                {
                    totalBytes += (ulong)new FileInfo(path).Length;
                }
            }
            catch
            {
                // Transient filesystem metadata lookup error
            }
        }

        PayloadIconGlyph = hasDirectory && _selectedPaths.Count == 1 ? "\uE8B7" : "\uE8A5";

        var first = Path.GetFileName(
            _selectedPaths.FirstOrDefault()?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            ?? string.Empty);

        if (hasDirectory && _selectedPaths.Count == 1)
        {
            FilesSummaryText = Loc.Format("RadarFolderSelectedFmt", first);
        }
        else
        {
            var sizeStr = LocalizationService.FormatBytes(totalBytes);
            FilesSummaryText = _selectedPaths.Count <= 1
                ? Loc.Format("RadarFilesSelectedSingleFmt", first, sizeStr)
                : Loc.Format("RadarFilesSelectedMultiFmt", first, _selectedPaths.Count, sizeStr);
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
        ShowFiveSecondHint = false;
        IsScanning = true;
        await _store.RefreshPeersAsync(_cts.Token);
        if (_store.Peers.Count == 0)
        {
            await Task.Delay(5000, _cts.Token);
            if (_store.Peers.Count == 0)
            {
                ShowFiveSecondHint = true;
            }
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

    private async Task RunScanLoopAsync(CancellationToken ct)
    {
        var startedAt = DateTimeOffset.UtcNow;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await _store.RefreshPeersAsync(ct);
                if (_store.Peers.Count > 0)
                {
                    ShowFiveSecondHint = false;
                }
                else if ((DateTimeOffset.UtcNow - startedAt).TotalSeconds >= 5.0)
                {
                    ShowFiveSecondHint = true;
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
        _cts.Cancel();
        _cts.Dispose();
    }
}
