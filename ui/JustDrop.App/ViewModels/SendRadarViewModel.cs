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
/// ViewModel for the Explorer right-click &amp; drag-drop <c>SendRadarWindow</c>.
/// Displays selected files summary, live fading-in nearby Apple devices, click-to-send,
/// and the quiet 5-second fallback hint when no devices are discovered (<c>docs/UI_DESIGN.md</c> §2.3).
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
    private bool _showFiveSecondHint;

    [ObservableProperty]
    private bool _isScanning = true;

    [ObservableProperty]
    private string? _statusHintText;

    public ObservableCollection<PeerInfo> DiscoveredPeers => _store.Peers;
    public LocalizationService Loc => _store.Localization;

    public string TitleText => Loc.Get("RadarTitle");
    public string SubtitleText => Loc.Get("RadarSubtitle");
    public string NoDevicesHintText => !_store.IsServiceConnected
        ? Loc.Get("RadarServiceOfflineHint")
        : Loc.Get("RadarNoDevicesHint");
    public string RefreshLabel => Loc.Get("RadarBtnRefresh");
    public string CloseLabel => Loc.Get("RadarBtnCancel");

    public SendRadarViewModel(AppStateStore store, WindowLifecycleService windows, IReadOnlyList<string> paths)
    {
        _store = store;
        _windows = windows;
        SetFiles(paths);
        _ = RunScanLoopAsync(_cts.Token);
    }

    public void SetFiles(IReadOnlyList<string> paths)
    {
        _selectedPaths = new List<string>(paths);
        ulong totalBytes = 0;
        foreach (var path in _selectedPaths)
        {
            try
            {
                if (File.Exists(path))
                    totalBytes += (ulong)new FileInfo(path).Length;
            }
            catch
            {
                // Directory or unreadable file metadata
            }
        }

        var first = Path.GetFileName(_selectedPaths.FirstOrDefault()?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) ?? string.Empty);
        var sizeStr = LocalizationService.FormatBytes(totalBytes);
        FilesSummaryText = _selectedPaths.Count <= 1
            ? Loc.Format("RadarFilesSelectedSingleFmt", first, sizeStr)
            : Loc.Format("RadarFilesSelectedMultiFmt", first, _selectedPaths.Count, sizeStr);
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
        if (peer is null || _selectedPaths.Count == 0)
            return;

        StatusHintText = Loc.Format("RadarSendingToFmt", peer.ComputerName);
        var pathsCopy = new List<string>(_selectedPaths);
        _ = _store.SendFilesToPeerAsync(peer, pathsCopy);
        await Task.Delay(120);
        // Window closes smoothly as the ephemeral TransferCardWindow takes over progress display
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
