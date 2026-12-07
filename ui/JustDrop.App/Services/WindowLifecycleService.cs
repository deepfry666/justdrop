// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using JustDrop.App.Models;
using JustDrop.App.Views;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Graphics;
using WinRT.Interop;

namespace JustDrop.App.Services;

/// <summary>
/// Manages on-demand window creation, visual-tree teardown &amp; GC reclamation on close
/// (honoring the ≤ 35 MB idle tray target in <c>docs/ARCHITECTURE.md</c> §1 &amp;
/// <c>docs/UI_DESIGN.md</c> §4), and DPI-aware single-monitor corner placement with a 12px
/// taskbar gap (never spanning across monitors).
/// </summary>
public sealed class WindowLifecycleService : IDisposable
{
    private const uint MonitorDefaultToNearest = 0x00000002;
    private const int MdtEffectiveDpi = 0;
    private const int TaskbarGapDip = 12;
    private const long FlyoutToggleDebounceMs = 300;
    private const int SwShowNoActivate = 4;
    private const int SwRestore = 9;
    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoMove = 0x0002;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpShowWindow = 0x0040;
    private static readonly IntPtr HwndTopmost = new(-1);

    private readonly AppStateStore _store;
    private MainWindow? _mainWindow;
    private QuickFlyoutWindow? _quickFlyoutWindow;
    private TransferCardWindow? _transferCardWindow;
    private SendRadarWindow? _sendRadarWindow;
    private long _lastQuickFlyoutClosedTickMs;
    private long _lastQuickFlyoutDeactivatedTickMs;
    private ulong? _transferCardTransferId;
    private int _transferCardWidthDip;
    private int _transferCardHeightDip;
    private TransferCardCorner _transferCardCorner;
    private IntPtr _transferCardMonitor;
    private bool _transferCardShown;
    private bool _disposed;

    public WindowLifecycleService(AppStateStore store)
    {
        _store = store;
        _store.IsTransferCardOpen = () => _transferCardWindow is not null && !_transferCardWindow.IsDismissing;
        _store.TransferCardRequested += (_, transfer) => ShowOrUpdateTransferCard(transfer);
        _store.TransferCardDismissRequested += (_, _) => CloseTransferCard();
    }

    /// <summary>
    /// Opens or focuses the on-demand <see cref="MainWindow"/> at the requested page
    /// (<c>Overview</c>, <c>Compatibility</c>, <c>Settings</c>, or <c>About</c>), restoring it
    /// first if minimized to the taskbar.
    /// </summary>
    public void ShowMainWindow(string pageTag = "Overview")
    {
        if (_disposed) return;

        if (_mainWindow is null)
        {
            _mainWindow = new MainWindow(_store, this);
            _mainWindow.Closed += OnMainWindowClosed;
        }

        _mainWindow.NavigateTo(pageTag);
        RestoreAndActivateWindow(_mainWindow);
    }

    public void ToggleQuickFlyout(int anchorX, int anchorY)
    {
        if (_disposed) return;

        if (_quickFlyoutWindow is not null)
        {
            CloseQuickFlyout();
            return;
        }

        // Guard against left-clicking the tray icon while QuickFlyout was open: WM_LBUTTONDOWN
        // deactivates and closes the flyout, and NIN_SELECT arrives milliseconds later.
        var now = Environment.TickCount64;
        if ((now - _lastQuickFlyoutClosedTickMs) < FlyoutToggleDebounceMs
            || (now - _lastQuickFlyoutDeactivatedTickMs) < FlyoutToggleDebounceMs)
        {
            return;
        }

        var flyout = new QuickFlyoutWindow(_store, this);
        _quickFlyoutWindow = flyout;
        flyout.Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
            {
                _lastQuickFlyoutDeactivatedTickMs = Environment.TickCount64;
            }
        };
        flyout.Closed += (_, _) =>
        {
            _lastQuickFlyoutClosedTickMs = Environment.TickCount64;
            if (ReferenceEquals(_quickFlyoutWindow, flyout))
                _quickFlyoutWindow = null;
            ReclaimWindowMemory();
        };

        PositionNearAnchorOrCorner(flyout, 336, 480, anchorX, anchorY, TransferCardCorner.BottomRight);
        flyout.Activate();
    }

    public void CloseQuickFlyout()
    {
        if (_quickFlyoutWindow is null) return;
        _lastQuickFlyoutClosedTickMs = Environment.TickCount64;
        var win = _quickFlyoutWindow;
        _quickFlyoutWindow = null;
        _ = win.DismissGracefullyAsync();
    }

    public void ShowOrUpdateTransferCard(ActiveTransferState transfer)
    {
        if (_disposed) return;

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
                ulong? closedId = null;
                if (wasCurrentCard)
                {
                    closedId = _transferCardTransferId;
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
        var heightDip = isCompact
            ? 88
            : (transfer.Stage == TransferCardStage.Failed ? 172 : 146);
        var widthDip = isCompact ? 344 : 372;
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
        var dismissedId = _transferCardTransferId;
        _transferCardTransferId = null;
        _transferCardMonitor = IntPtr.Zero;
        _ = DismissTransferCardAndNotifyAsync(win, dismissedId);
    }

    private async System.Threading.Tasks.Task DismissTransferCardAndNotifyAsync(TransferCardWindow win, ulong? dismissedId)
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
        if (_disposed || filePaths.Count == 0) return;

        CloseQuickFlyout();

        if (_sendRadarWindow is not null && !_sendRadarWindow.IsDismissing)
        {
            _sendRadarWindow.LoadFiles(filePaths);
            _sendRadarWindow.Activate();
            return;
        }

        var radar = new SendRadarWindow(_store, this, filePaths);
        AttachAndShowSendRadar(radar, anchorX, anchorY);
    }

    public void ShowSendRadarForUrls(IReadOnlyList<string>? initialUrls = null, int? anchorX = null, int? anchorY = null)
    {
        if (_disposed) return;

        CloseQuickFlyout();

        if (_sendRadarWindow is not null && !_sendRadarWindow.IsDismissing)
        {
            _sendRadarWindow.SwitchToLinkMode(initialUrls);
            _sendRadarWindow.Activate();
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
            PositionNearAnchorOrCorner(_sendRadarWindow, 368, 464, anchorX.Value, anchorY.Value, _store.Settings.TransferCardCorner);
        }
        else
        {
            GetCursorPos(out var pt);
            PositionNearAnchorOrCorner(_sendRadarWindow, 368, 464, pt.X, pt.Y, _store.Settings.TransferCardCorner);
        }

        _sendRadarWindow.Activate();
    }

    public void CloseAllWindows()
    {
        var flyout = _quickFlyoutWindow;
        var card = _transferCardWindow;
        var radar = _sendRadarWindow;
        var main = _mainWindow;

        _quickFlyoutWindow = null;
        _transferCardWindow = null;
        _transferCardShown = false;
        _transferCardTransferId = null;
        _transferCardMonitor = IntPtr.Zero;
        _sendRadarWindow = null;
        _mainWindow = null;

        TryCloseWindow(flyout);
        TryCloseWindow(card);
        TryCloseWindow(radar);
        TryCloseWindow(main);
    }

    private static void TryCloseWindow(Window? window)
    {
        if (window is null) return;
        try { window.Close(); } catch { /* ignore already-closed window */ }
    }

    private static void RestoreAndActivateWindow(Window window)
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
            // Dispose visual tree explicitly to honor <= 35 MB idle tray memory budget
            _mainWindow.ReleaseVisualTree();
            _mainWindow = null;
        }
        ReclaimWindowMemory();
    }

    private static void ReclaimWindowMemory()
    {
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, blocking: false);
    }

    // ========================================================================
    // DPI-Aware Single-Monitor Corner Positioning (Never Spans Monitors)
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
        var (workArea, scale) = GetMonitorWorkAreaAndScaleForHandle(hMonitor);

        var widthPx = (int)Math.Round(widthDip * scale);
        var heightPx = (int)Math.Round(heightDip * scale);
        var gapPx = (int)Math.Round(TaskbarGapDip * scale);

        int x = corner is TransferCardCorner.BottomLeft or TransferCardCorner.TopLeft
            ? workArea.Left + gapPx
            : workArea.Right - widthPx - gapPx;

        int y = corner is TransferCardCorner.TopLeft or TransferCardCorner.TopRight
            ? workArea.Top + gapPx
            : workArea.Bottom - heightPx - gapPx;

        ApplyClampedBounds(window, x, y, widthPx, heightPx, workArea);
    }

    public static void PositionNearAnchorOrCorner(
        Window window,
        int widthDip,
        int heightDip,
        int anchorX,
        int anchorY,
        TransferCardCorner fallbackCorner)
    {
        var (workArea, scale) = GetMonitorWorkAreaAndScale(anchorX, anchorY);
        var widthPx = (int)Math.Round(widthDip * scale);
        var heightPx = (int)Math.Round(heightDip * scale);
        var gapPx = (int)Math.Round(TaskbarGapDip * scale);

        int x = anchorX - (widthPx / 2);
        int y = fallbackCorner is TransferCardCorner.TopLeft or TransferCardCorner.TopRight
            ? workArea.Top + gapPx
            : workArea.Bottom - heightPx - gapPx;

        ApplyClampedBounds(window, x, y, widthPx, heightPx, workArea);
    }

    private static void ApplyClampedBounds(Window window, int x, int y, int widthPx, int heightPx, RectStruct workArea)
    {
        // Strictly clamp within the single active monitor work area so cards NEVER straddle monitors.
        var clampedWidth = Math.Min(widthPx, Math.Max(200, workArea.Right - workArea.Left));
        var clampedHeight = Math.Min(heightPx, Math.Max(72, workArea.Bottom - workArea.Top));
        var clampedX = Math.Clamp(x, workArea.Left, workArea.Right - clampedWidth);
        var clampedY = Math.Clamp(y, workArea.Top, workArea.Bottom - clampedHeight);

        var hwnd = WindowNative.GetWindowHandle(window);
        var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(windowId);
        appWindow.MoveAndResize(new RectInt32(clampedX, clampedY, clampedWidth, clampedHeight));
    }

    private static (RectStruct WorkArea, double Scale) GetMonitorWorkAreaAndScale(int x, int y)
    {
        var hMonitor = MonitorFromPoint(new PointStruct { X = x, Y = y }, MonitorDefaultToNearest);
        return GetMonitorWorkAreaAndScaleForHandle(hMonitor);
    }

    private static (RectStruct WorkArea, double Scale) GetMonitorWorkAreaAndScaleForHandle(IntPtr hMonitor)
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

        return (workArea, scale);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CloseAllWindows();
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
