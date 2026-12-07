// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using JustDrop.App.Models;
using JustDrop.App.Views;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Graphics;
using WinRT.Interop;

namespace JustDrop.App.Services;

/// <summary>
/// Manages persistent hidden-to-tray <see cref="MainWindow"/> residency (keeping WinUI 3 alive
/// in <c>--tray</c> mode and when closing the main window to tray), on-demand ephemeral Acrylic
/// overlays (<see cref="QuickFlyoutWindow"/>, <see cref="TrayContextMenuWindow"/>,
/// <see cref="TransferCardWindow"/>, <see cref="SendRadarWindow"/>), and DPI-aware single-monitor
/// placement with a 12px taskbar gap.
/// </summary>
public sealed class WindowLifecycleService : IDisposable
{
    private const int TaskbarGapDip = 12;
    private const long QuickFlyoutReopenDebounceMs = 280;

    private readonly AppStateStore _store;
    private readonly Action _exitApplication;
    private MainWindow? _mainWindow;
    private QuickFlyoutWindow? _quickFlyoutWindow;
    private TrayContextMenuWindow? _trayContextMenuWindow;
    private TransferCardWindow? _transferCardWindow;
    private SendRadarWindow? _sendRadarWindow;
    private ulong? _lastCardTransferId;
    private TransferCardStage? _lastCardStage;
    private long _quickFlyoutClosedAtTickMs;
    private bool _isExiting;
    private bool _disposed;

    public event EventHandler? MainWindowExitedApplication;

    public WindowLifecycleService(AppStateStore store, Action exitApplication)
    {
        _store = store;
        _exitApplication = exitApplication;
        _store.TransferCardRequested += (_, transfer) => ShowOrUpdateTransferCard(transfer);
    }

    /// <summary>
    /// Pre-creates a hidden <see cref="MainWindow"/> (without activating or showing it) so
    /// <c>--tray</c> silent startup and close-to-tray keep the WinUI 3 message loop permanently alive.
    /// </summary>
    public void EnsureHiddenMainWindowHost()
    {
        if (_disposed || _mainWindow is not null)
            return;

        _mainWindow = new MainWindow(_store, this, startHidden: true);
        _mainWindow.Closed += OnMainWindowClosed;
    }

    /// <summary>
    /// Opens, restores from minimized/tray-hidden state, and focuses <see cref="MainWindow"/>
    /// at the requested page (<c>Overview</c>, <c>Compatibility</c>, <c>Settings</c>, or <c>About</c>).
    /// </summary>
    public void ShowMainWindow(string pageTag = "Overview")
    {
        if (_disposed || _isExiting) return;

        CloseQuickFlyout();
        CloseTrayContextMenu();

        if (_mainWindow is null)
        {
            _mainWindow = new MainWindow(_store, this, startHidden: false);
            _mainWindow.Closed += OnMainWindowClosed;
        }

        _mainWindow.ShowAndNavigateTo(pageTag);
    }

    public void ToggleQuickFlyout(int anchorX, int anchorY)
    {
        if (_disposed || _isExiting) return;

        CloseTrayContextMenu();

        if (_quickFlyoutWindow is not null)
        {
            CloseQuickFlyout();
            return;
        }

        // Guard against mousedown Deactivated-close followed immediately by mouseup NIN_SELECT reopen
        if (Environment.TickCount64 - _quickFlyoutClosedAtTickMs < QuickFlyoutReopenDebounceMs)
        {
            return;
        }

        var flyout = new QuickFlyoutWindow(_store, this);
        _quickFlyoutWindow = flyout;
        flyout.Dismissing += (_, _) =>
        {
            _quickFlyoutClosedAtTickMs = Environment.TickCount64;
        };
        flyout.Closed += (_, _) =>
        {
            _quickFlyoutClosedAtTickMs = Environment.TickCount64;
            if (ReferenceEquals(_quickFlyoutWindow, flyout))
                _quickFlyoutWindow = null;
            ReclaimWindowMemory();
        };

        PositionNearAnchorOrCorner(flyout, 344, 512, anchorX, anchorY, TransferCardCorner.BottomRight);
        flyout.Activate();
        NativeWindowChrome.BringWindowToForeground(flyout, showInSwitchers: false);
    }

    public void CloseQuickFlyout()
    {
        if (_quickFlyoutWindow is null) return;
        _quickFlyoutClosedAtTickMs = Environment.TickCount64;
        var win = _quickFlyoutWindow;
        _quickFlyoutWindow = null;
        _ = win.DismissGracefullyAsync();
    }

    public void ShowTrayContextMenu(int anchorX, int anchorY)
    {
        if (_disposed || _isExiting) return;

        CloseQuickFlyout();
        CloseTrayContextMenu();

        var menu = new TrayContextMenuWindow(_store, this, _exitApplication);
        _trayContextMenuWindow = menu;
        menu.Closed += (_, _) =>
        {
            if (ReferenceEquals(_trayContextMenuWindow, menu))
                _trayContextMenuWindow = null;
            ReclaimWindowMemory();
        };

        PositionContextMenuNearAnchor(menu, 252, 452, anchorX, anchorY);
        menu.Activate();
        NativeWindowChrome.BringWindowToForeground(menu, showInSwitchers: false);
    }

    public void CloseTrayContextMenu()
    {
        if (_trayContextMenuWindow is null) return;
        var win = _trayContextMenuWindow;
        _trayContextMenuWindow = null;
        _ = win.DismissGracefullyAsync();
    }

    /// <summary>
    /// Displays or updates the ephemeral screen-edge transfer card.
    /// Repositioning and <see cref="Window.Activate"/> occur ONLY on initial creation, transfer switch,
    /// or stage transitions — pure progress ticks NEVER reposition the card or steal user focus.
    /// </summary>
    public void ShowOrUpdateTransferCard(ActiveTransferState transfer)
    {
        if (_disposed || _isExiting) return;

        var createdNew = false;
        if (_transferCardWindow is null || _transferCardWindow.IsDismissing)
        {
            var card = new TransferCardWindow(_store, this);
            _transferCardWindow = card;
            _lastCardTransferId = null;
            _lastCardStage = null;
            createdNew = true;
            card.Closed += (_, _) =>
            {
                var dismissedId = card.ViewModel.Transfer?.TransferId;
                if (ReferenceEquals(_transferCardWindow, card))
                {
                    _transferCardWindow = null;
                    _lastCardTransferId = null;
                    _lastCardStage = null;
                }
                if (dismissedId.HasValue)
                {
                    _store.OnTransferCardDismissed(dismissedId.Value);
                }
                ReclaimWindowMemory();
            };
        }

        var stageChanged = createdNew
            || _lastCardTransferId != transfer.TransferId
            || _lastCardStage != transfer.Stage;

        _lastCardTransferId = transfer.TransferId;
        _lastCardStage = transfer.Stage;

        _transferCardWindow.BindTransfer(transfer);

        if (stageChanged)
        {
            var isCompact = transfer.Stage == TransferCardStage.InProgress && _store.Settings.CompactProgressCapsule;
            var width = isCompact ? 360 : 384;
            var height = transfer.Stage switch
            {
                TransferCardStage.InProgress => isCompact ? 118 : 136,
                TransferCardStage.Failed => 136,
                _ => 152,
            };

            PositionInCorner(_transferCardWindow, width, height, _store.Settings.TransferCardCorner);

            if (createdNew || transfer.Stage == TransferCardStage.IncomingOffer)
            {
                _transferCardWindow.Activate();
            }
        }
    }

    public void CloseTransferCard()
    {
        if (_transferCardWindow is null) return;
        var win = _transferCardWindow;
        _transferCardWindow = null;
        _lastCardTransferId = null;
        _lastCardStage = null;
        _ = win.DismissGracefullyAsync();
    }

    public void ShowSendRadar(IReadOnlyList<string> filePaths, int? anchorX = null, int? anchorY = null)
    {
        if (_disposed || _isExiting || filePaths.Count == 0) return;

        CloseQuickFlyout();
        CloseTrayContextMenu();

        if (_sendRadarWindow is not null && !_sendRadarWindow.IsDismissing)
        {
            _sendRadarWindow.LoadFiles(filePaths);
            _sendRadarWindow.Activate();
            NativeWindowChrome.BringWindowToForeground(_sendRadarWindow);
            return;
        }

        var radar = new SendRadarWindow(_store, this, filePaths);
        AttachAndShowSendRadar(radar, anchorX, anchorY);
    }

    public void ShowSendRadarForUrls(IReadOnlyList<string>? initialUrls = null, int? anchorX = null, int? anchorY = null)
    {
        if (_disposed || _isExiting) return;

        CloseQuickFlyout();
        CloseTrayContextMenu();

        if (_sendRadarWindow is not null && !_sendRadarWindow.IsDismissing)
        {
            _sendRadarWindow.SwitchToLinkMode(initialUrls);
            _sendRadarWindow.Activate();
            NativeWindowChrome.BringWindowToForeground(_sendRadarWindow);
            return;
        }

        var radar = new SendRadarWindow(_store, this, initialUrls ?? Array.Empty<string>(), startInLinkMode: true);
        AttachAndShowSendRadar(radar, anchorX, anchorY);
    }

    private void AttachAndShowSendRadar(SendRadarWindow radar, int? anchorX, int? anchorY)
    {
        _sendRadarWindow = radar;
        radar.Closed += (_, _) =>
        {
            if (ReferenceEquals(_sendRadarWindow, radar))
                _sendRadarWindow = null;
            ReclaimWindowMemory();
        };

        if (anchorX.HasValue && anchorY.HasValue)
        {
            PositionNearAnchorOrCorner(_sendRadarWindow, 384, 488, anchorX.Value, anchorY.Value, _store.Settings.TransferCardCorner);
        }
        else
        {
            var metrics = NativeWindowChrome.GetMonitorMetricsForCursor();
            var centerX = metrics.WorkLeft + (metrics.WorkWidth / 2);
            var centerY = metrics.WorkTop + (metrics.WorkHeight / 2);
            PositionCenteredOnMonitor(_sendRadarWindow, 384, 488, centerX, centerY);
        }

        _sendRadarWindow.Activate();
        NativeWindowChrome.BringWindowToForeground(_sendRadarWindow);
    }

    public void RequestExitApplication() => _exitApplication();

    public void BeginExitAndCloseAllWindows()
    {
        _isExiting = true;
        _mainWindow?.PrepareForActualExit();

        try { _trayContextMenuWindow?.Close(); } catch { /* ignore */ }
        try { _quickFlyoutWindow?.Close(); } catch { /* ignore */ }
        try { _transferCardWindow?.Close(); } catch { /* ignore */ }
        try { _sendRadarWindow?.Close(); } catch { /* ignore */ }
        try { _mainWindow?.Close(); } catch { /* ignore */ }
    }

    private void OnMainWindowClosed(object sender, WindowEventArgs args)
    {
        if (_mainWindow is not null)
        {
            _mainWindow.Closed -= OnMainWindowClosed;
            _mainWindow.ReleaseVisualTree();
            _mainWindow = null;
        }

        if (!_isExiting)
        {
            // User chose "Exit on close" in Settings — trigger clean application shutdown
            MainWindowExitedApplication?.Invoke(this, EventArgs.Empty);
        }
        ReclaimWindowMemory();
    }

    private static void ReclaimWindowMemory()
    {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, blocking: false);
    }

    // ========================================================================
    // DPI-Aware Single-Monitor Positioning (Never Spans Monitors)
    // ========================================================================

    public static void PositionInCorner(Window window, int widthDip, int heightDip, TransferCardCorner corner)
    {
        var metrics = NativeWindowChrome.GetMonitorMetricsForCursor();
        var widthPx = (int)Math.Round(widthDip * metrics.Scale);
        var heightPx = (int)Math.Round(heightDip * metrics.Scale);
        var gapPx = (int)Math.Round(TaskbarGapDip * metrics.Scale);

        int x = corner is TransferCardCorner.BottomLeft or TransferCardCorner.TopLeft
            ? metrics.WorkLeft + gapPx
            : metrics.WorkRight - widthPx - gapPx;

        int y = corner is TransferCardCorner.TopLeft or TransferCardCorner.TopRight
            ? metrics.WorkTop + gapPx
            : metrics.WorkBottom - heightPx - gapPx;

        ApplyClampedBounds(window, x, y, widthPx, heightPx, metrics);
    }

    public static void PositionNearAnchorOrCorner(
        Window window,
        int widthDip,
        int heightDip,
        int anchorX,
        int anchorY,
        TransferCardCorner fallbackCorner)
    {
        var metrics = NativeWindowChrome.GetMonitorMetricsForPoint(anchorX, anchorY);
        var widthPx = (int)Math.Round(widthDip * metrics.Scale);
        var heightPx = (int)Math.Round(heightDip * metrics.Scale);
        var gapPx = (int)Math.Round(TaskbarGapDip * metrics.Scale);

        int x = anchorX - (widthPx / 2);
        int y = fallbackCorner is TransferCardCorner.TopLeft or TransferCardCorner.TopRight
            ? metrics.WorkTop + gapPx
            : metrics.WorkBottom - heightPx - gapPx;

        ApplyClampedBounds(window, x, y, widthPx, heightPx, metrics);
    }

    private static void PositionContextMenuNearAnchor(
        Window window,
        int widthDip,
        int heightDip,
        int anchorX,
        int anchorY)
    {
        var metrics = NativeWindowChrome.GetMonitorMetricsForPoint(anchorX, anchorY);
        var widthPx = (int)Math.Round(widthDip * metrics.Scale);
        var heightPx = (int)Math.Round(heightDip * metrics.Scale);
        var gapPx = (int)Math.Round(8 * metrics.Scale);

        int x = anchorX - (widthPx / 2);
        int y = anchorY > metrics.WorkTop + (metrics.WorkHeight / 2)
            ? Math.Min(anchorY - heightPx - gapPx, metrics.WorkBottom - heightPx - gapPx)
            : Math.Max(anchorY + gapPx, metrics.WorkTop + gapPx);

        ApplyClampedBounds(window, x, y, widthPx, heightPx, metrics);
    }

    private static void PositionCenteredOnMonitor(
        Window window,
        int widthDip,
        int heightDip,
        int centerX,
        int centerY)
    {
        var metrics = NativeWindowChrome.GetMonitorMetricsForPoint(centerX, centerY);
        var widthPx = (int)Math.Round(widthDip * metrics.Scale);
        var heightPx = (int)Math.Round(heightDip * metrics.Scale);
        int x = metrics.WorkLeft + ((metrics.WorkWidth - widthPx) / 2);
        int y = metrics.WorkTop + ((metrics.WorkHeight - heightPx) / 2);
        ApplyClampedBounds(window, x, y, widthPx, heightPx, metrics);
    }

    private static void ApplyClampedBounds(Window window, int x, int y, int widthPx, int heightPx, MonitorWorkMetrics metrics)
    {
        var clampedWidth = Math.Min(widthPx, Math.Max(200, metrics.WorkWidth));
        var clampedHeight = Math.Min(heightPx, Math.Max(72, metrics.WorkHeight));
        var clampedX = Math.Clamp(x, metrics.WorkLeft, metrics.WorkRight - clampedWidth);
        var clampedY = Math.Clamp(y, metrics.WorkTop, metrics.WorkBottom - clampedHeight);

        var hwnd = WindowNative.GetWindowHandle(window);
        var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(windowId);
        appWindow.MoveAndResize(new RectInt32(clampedX, clampedY, clampedWidth, clampedHeight));
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        BeginExitAndCloseAllWindows();
    }
}
