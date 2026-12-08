// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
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
    private const uint MonitorDefaultToNearest = 0x00000002;
    private const int MdtEffectiveDpi = 0;
    private const int TaskbarGapDip = 12;
    private const long QuickFlyoutReopenDebounceMs = 280;
    private const int SwShowNoActivate = 4;
    private const int SwRestore = 9;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpShowWindow = 0x0040;
    private static readonly IntPtr HwndTopmost = new(-1);

    private readonly AppStateStore _store;
    private readonly Action _exitApplication;
    private MainWindow? _mainWindow;
    private QuickFlyoutWindow? _quickFlyoutWindow;
    private TrayContextMenuWindow? _trayContextMenuWindow;
    private TransferCardWindow? _transferCardWindow;
    private SendRadarWindow? _sendRadarWindow;
    private long _quickFlyoutClosedAtTickMs;
    private long _quickFlyoutDeactivatedAtTickMs;
    private ulong? _transferCardTransferId;
    private int _transferCardWidthDip;
    private int _transferCardHeightDip;
    private TransferCardCorner _transferCardCorner;
    private IntPtr _transferCardMonitor;
    private bool _transferCardShown;
    private bool _isExiting;
    private bool _disposed;

    public event EventHandler? MainWindowExitedApplication;

    public WindowLifecycleService(AppStateStore store, Action? exitApplication = null)
    {
        _store = store;
        _exitApplication = exitApplication ?? (() => Application.Current?.Exit());
        _store.IsTransferCardOpen = () => _transferCardWindow is not null && !_transferCardWindow.IsDismissing;
        _store.TransferCardRequested += (_, transfer) => ShowOrUpdateTransferCard(transfer);
        _store.TransferCardDismissRequested += (_, _) => CloseTransferCard();
    }

    /// <summary>
    /// Pre-creates a hidden <see cref="MainWindow"/> (without activating or showing it) so
    /// <c>--tray</c> silent startup and close-to-tray keep the WinUI 3 message loop permanently alive.
    /// </summary>
    public void EnsureHiddenMainWindowHost()
    {
        if (_disposed || _isExiting || _mainWindow is not null)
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
        RestoreIfMinimizedAndActivate(_mainWindow);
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
        var now = Environment.TickCount64;
        if ((now - _quickFlyoutClosedAtTickMs) < QuickFlyoutReopenDebounceMs
            || (now - _quickFlyoutDeactivatedAtTickMs) < QuickFlyoutReopenDebounceMs)
        {
            return;
        }

        var flyout = new QuickFlyoutWindow(_store, this);
        _quickFlyoutWindow = flyout;
        flyout.Dismissing += (_, _) =>
        {
            _quickFlyoutClosedAtTickMs = Environment.TickCount64;
        };
        flyout.Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
            {
                _quickFlyoutDeactivatedAtTickMs = Environment.TickCount64;
            }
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
    /// Displays or updates the ephemeral screen-edge transfer card without stealing user focus
    /// or jumping monitors during a transfer. Pure 10Hz progress ticks NEVER reposition the card.
    /// </summary>
    public void ShowOrUpdateTransferCard(ActiveTransferState transfer)
    {
        if (_disposed || _isExiting) return;

        var isNewWindow = _transferCardWindow is null || _transferCardWindow.IsDismissing;
        if (isNewWindow)
        {
            var card = new TransferCardWindow(_store, this);
            _transferCardWindow = card;
            _transferCardShown = false;
            _transferCardTransferId = null;
            _transferCardMonitor = IntPtr.Zero;
            card.Closed += (_, _) =>
            {
                var wasCurrentCard = ReferenceEquals(_transferCardWindow, card);
                ulong? closedId = card.ViewModel.Transfer?.TransferId;
                if (wasCurrentCard)
                {
                    closedId ??= _transferCardTransferId;
                    _transferCardWindow = null;
                    _transferCardShown = false;
                    _transferCardTransferId = null;
                    _transferCardMonitor = IntPtr.Zero;
                }
                ReclaimWindowMemory();
                if (wasCurrentCard)
                {
                    _store.OnTransferCardClosed(closedId);
                }
            };
        }

        _transferCardWindow!.BindTransfer(transfer);

        var isCompact = transfer.Stage == TransferCardStage.InProgress && _store.Settings.CompactProgressCapsule;
        var widthDip = isCompact ? 360 : 384;
        var heightDip = transfer.Stage switch
        {
            TransferCardStage.InProgress => isCompact ? 118 : 136,
            TransferCardStage.Failed => 172,
            _ => 152,
        };
        var corner = _store.Settings.TransferCardCorner;

        var isNewTransfer = _transferCardTransferId != transfer.TransferId;
        var layoutChanged = isNewWindow
            || isNewTransfer
            || _transferCardWidthDip != widthDip
            || _transferCardHeightDip != heightDip
            || _transferCardCorner != corner;

        if (layoutChanged || !_transferCardShown)
        {
            // Anchor monitor once per card/transfer so stage transitions never jump across monitors,
            // and 10Hz progress updates NEVER reposition or steal focus.
            if (isNewWindow || isNewTransfer || _transferCardMonitor == IntPtr.Zero)
            {
                GetCursorPos(out var cursor);
                _transferCardMonitor = MonitorFromPoint(cursor, MonitorDefaultToNearest);
            }

            PositionInCornerOnMonitor(_transferCardWindow, _transferCardMonitor, widthDip, heightDip, corner);

            if (!_transferCardShown)
            {
                ShowWindowWithoutActivating(_transferCardWindow);
                _transferCardShown = true;
            }

            _transferCardTransferId = transfer.TransferId;
            _transferCardWidthDip = widthDip;
            _transferCardHeightDip = heightDip;
            _transferCardCorner = corner;
        }
    }

    public void CloseTransferCard()
    {
        if (_transferCardWindow is null) return;
        var win = _transferCardWindow;
        _transferCardWindow = null;
        _transferCardShown = false;
        var dismissedId = win.ViewModel.Transfer?.TransferId ?? _transferCardTransferId;
        _transferCardTransferId = null;
        _transferCardMonitor = IntPtr.Zero;
        _ = DismissTransferCardAndNotifyAsync(win, dismissedId);
    }

    private async Task DismissTransferCardAndNotifyAsync(TransferCardWindow win, ulong? dismissedId)
    {
        try
        {
            await win.DismissGracefullyAsync();
        }
        catch
        {
            // Ignore close races
        }
        finally
        {
            if (!_disposed)
            {
                _store.OnTransferCardClosed(dismissedId);
            }
        }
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

        var menu = _trayContextMenuWindow;
        var flyout = _quickFlyoutWindow;
        var card = _transferCardWindow;
        var radar = _sendRadarWindow;
        var main = _mainWindow;

        _trayContextMenuWindow = null;
        _quickFlyoutWindow = null;
        _transferCardWindow = null;
        _transferCardShown = false;
        _transferCardTransferId = null;
        _transferCardMonitor = IntPtr.Zero;
        _sendRadarWindow = null;
        _mainWindow = null;

        TryCloseWindow(menu);
        TryCloseWindow(flyout);
        TryCloseWindow(card);
        TryCloseWindow(radar);
        TryCloseWindow(main);
    }

    public void CloseAllWindows() => BeginExitAndCloseAllWindows();

    private static void TryCloseWindow(Window? window)
    {
        if (window is null) return;
        try { window.Close(); } catch { /* ignore already-closed window */ }
    }

    private static void RestoreIfMinimizedAndActivate(Window window)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(window);
            var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
            var appWindow = AppWindow.GetFromWindowId(windowId);
            if (appWindow?.Presenter is OverlappedPresenter presenter
                && presenter.State == OverlappedPresenterState.Minimized)
            {
                presenter.Restore();
            }
            else if (IsIconic(hwnd))
            {
                ShowWindow(hwnd, SwRestore);
            }
            SetForegroundWindow(hwnd);
        }
        catch
        {
            // Fall through to WinUI Activate()
        }

        window.Activate();
    }

    private static void ShowWindowWithoutActivating(Window window)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(window);
            var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
            var appWindow = AppWindow.GetFromWindowId(windowId);
            if (appWindow is not null)
            {
                appWindow.IsShownInSwitchers = false;
                // Official WinAppSDK 1.6 no-activate show keeps AppWindow.IsVisible and DesktopAcrylic in sync.
                appWindow.Show(false);
            }
            else
            {
                ShowWindow(hwnd, SwShowNoActivate);
            }
            SetWindowPos(hwnd, HwndTopmost, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate | SwpShowWindow);
        }
        catch
        {
            // Ignore transient HWND errors if window closed concurrently
        }
    }

    private void OnMainWindowClosed(object sender, WindowEventArgs args)
    {
        if (_mainWindow is not null)
        {
            _mainWindow.Closed -= OnMainWindowClosed;
            _mainWindow.ReleaseVisualTree();
            _mainWindow = null;
        }

        if (!_isExiting && !_store.Settings.MinimizeToTrayOnClose)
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
        GetCursorPos(out var cursor);
        var hMonitor = MonitorFromPoint(cursor, MonitorDefaultToNearest);
        PositionInCornerOnMonitor(window, hMonitor, widthDip, heightDip, corner);
    }

    private static void PositionInCornerOnMonitor(
        Window window,
        IntPtr hMonitor,
        int widthDip,
        int heightDip,
        TransferCardCorner corner)
    {
        var metrics = GetMonitorWorkMetricsForHandle(hMonitor);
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

    private static MonitorWorkMetrics GetMonitorWorkMetricsForHandle(IntPtr hMonitor)
    {
        var info = new MonitorInfoStruct { cbSize = (uint)Marshal.SizeOf<MonitorInfoStruct>() };

        var workArea = GetMonitorInfoW(hMonitor, ref info)
            ? info.rcWork
            : new RectStruct { Left = 0, Top = 0, Right = 1920, Bottom = 1040 };

        double scale = 1.0;
        if (GetDpiForMonitor(hMonitor, MdtEffectiveDpi, out var dpiX, out _) == 0 && dpiX >= 96)
        {
            scale = dpiX / 96.0;
        }

        return new MonitorWorkMetrics(workArea.Left, workArea.Top, workArea.Right, workArea.Bottom, scale);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        BeginExitAndCloseAllWindows();
    }

    // ========================================================================
    // Win32 Monitor & Per-Monitor DPI P/Invoke
    // ========================================================================

    [StructLayout(LayoutKind.Sequential)]
    private struct PointStruct
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RectStruct
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfoStruct
    {
        public uint cbSize;
        public RectStruct rcMonitor;
        public RectStruct rcWork;
        public uint dwFlags;
    }

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out PointStruct lpPoint);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromPoint(PointStruct pt, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetMonitorInfoW(IntPtr hMonitor, ref MonitorInfoStruct lpmi);

    [DllImport("shcore.dll")]
    private static extern int GetDpiForMonitor(IntPtr hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowPos(
        IntPtr hWnd, IntPtr hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);
}
