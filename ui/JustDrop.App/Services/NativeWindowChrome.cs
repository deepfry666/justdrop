// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using WinRT.Interop;

namespace JustDrop.App.Services;

/// <summary>
/// Monitor work-area rectangle and effective DPI scale factor.
/// </summary>
public readonly record struct MonitorWorkMetrics(
    int WorkLeft,
    int WorkTop,
    int WorkRight,
    int WorkBottom,
    double Scale)
{
    public int WorkWidth => Math.Max(320, WorkRight - WorkLeft);
    public int WorkHeight => Math.Max(240, WorkBottom - WorkTop);
}

/// <summary>
/// Disposable handle managing a Win32 <c>SetWindowSubclass</c> hook for DPI-aware
/// <c>WM_GETMINMAXINFO</c> minimum window sizing and <c>WM_DPICHANGED</c> presenter synchronization.
/// </summary>
public sealed class WindowMinSizeGuard : IDisposable
{
    private const uint WmGetMinMaxInfo = 0x0024;
    private const uint WmDpiChanged = 0x02E0;
    private const uint WmNcDestroy = 0x0082;
    private static readonly UIntPtr SubclassId = new(0x4A44_4D49); // "JDMI"

    private readonly IntPtr _hwnd;
    private readonly AppWindow _appWindow;
    private readonly int _minWidthDip;
    private readonly int _minHeightDip;
    // Keep delegate rooted for the lifetime of the subclass to prevent GC collection
    private readonly SubclassProc _subclassProc;
    private bool _installed;

    private WindowMinSizeGuard(IntPtr hwnd, AppWindow appWindow, int minWidthDip, int minHeightDip)
    {
        _hwnd = hwnd;
        _appWindow = appWindow;
        _minWidthDip = minWidthDip;
        _minHeightDip = minHeightDip;
        _subclassProc = HandleSubclassMessage;

        UpdatePresenterMinimumSize();
        _installed = SetWindowSubclass(_hwnd, _subclassProc, SubclassId, UIntPtr.Zero);
    }

    public static WindowMinSizeGuard? Attach(Window window, int minWidthDip, int minHeightDip)
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(window);
            if (hwnd == IntPtr.Zero) return null;
            var appWindow = AppWindow.GetFromWindowId(Win32Interop.GetWindowIdFromWindow(hwnd));
            if (appWindow is null) return null;
            return new WindowMinSizeGuard(hwnd, appWindow, minWidthDip, minHeightDip);
        }
        catch
        {
            return null;
        }
    }

    public void UpdatePresenterMinimumSize()
    {
        try
        {
            var (minW, minH) = ComputeClampedPhysicalMinSize(_hwnd, _minWidthDip, _minHeightDip);
            if (_appWindow.Presenter is OverlappedPresenter presenter)
            {
                presenter.PreferredMinimumWidth = minW;
                presenter.PreferredMinimumHeight = minH;
            }
        }
        catch
        {
            // Graceful fallback when presenter is unavailable
        }
    }

    private IntPtr HandleSubclassMessage(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam,
        UIntPtr uIdSubclass,
        UIntPtr dwRefData)
    {
        if (uMsg == WmGetMinMaxInfo && lParam != IntPtr.Zero)
        {
            var result = DefSubclassProc(hWnd, uMsg, wParam, lParam);
            try
            {
                var (minW, minH) = ComputeClampedPhysicalMinSize(hWnd, _minWidthDip, _minHeightDip);
                var mmi = Marshal.PtrToStructure<MinMaxInfo>(lParam);
                mmi.ptMinTrackSize.X = Math.Max(mmi.ptMinTrackSize.X, minW);
                mmi.ptMinTrackSize.Y = Math.Max(mmi.ptMinTrackSize.Y, minH);
                Marshal.StructureToPtr(mmi, lParam, fDeleteOld: false);
            }
            catch
            {
                // Ignore transient marshalling fault
            }
            return result;
        }

        if (uMsg == WmDpiChanged)
        {
            var result = DefSubclassProc(hWnd, uMsg, wParam, lParam);
            UpdatePresenterMinimumSize();
            return result;
        }

        if (uMsg == WmNcDestroy)
        {
            Dispose();
        }

        return DefSubclassProc(hWnd, uMsg, wParam, lParam);
    }

    private static (int MinWidthPx, int MinHeightPx) ComputeClampedPhysicalMinSize(
        IntPtr hwnd,
        int minWidthDip,
        int minHeightDip)
    {
        var metrics = NativeWindowChrome.GetMonitorMetricsForWindow(hwnd);
        var scale = metrics.Scale;
        var rawMinW = (int)Math.Round(minWidthDip * scale);
        var rawMinH = (int)Math.Round(minHeightDip * scale);

        // Never exceed the active monitor's work area (e.g., 1280x720 at 150% DPI)
        var maxAllowedW = Math.Max(360, metrics.WorkWidth - (int)Math.Round(16 * scale));
        var maxAllowedH = Math.Max(300, metrics.WorkHeight - (int)Math.Round(16 * scale));
        return (Math.Min(rawMinW, maxAllowedW), Math.Min(rawMinH, maxAllowedH));
    }

    public void Dispose()
    {
        if (!_installed) return;
        _installed = false;
        try
        {
            RemoveWindowSubclass(_hwnd, _subclassProc, SubclassId);
        }
        catch
        {
            // Window may already be destroyed
        }
    }

    private delegate IntPtr SubclassProc(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam,
        UIntPtr uIdSubclass,
        UIntPtr dwRefData);

    [StructLayout(LayoutKind.Sequential)]
    private struct PointStruct
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MinMaxInfo
    {
        public PointStruct ptReserved;
        public PointStruct ptMaxSize;
        public PointStruct ptMaxPosition;
        public PointStruct ptMinTrackSize;
        public PointStruct ptMaxTrackSize;
    }

    [DllImport("comctl32.dll", SetLastError = true)]
    private static extern bool SetWindowSubclass(IntPtr hWnd, SubclassProc pfnSubclass, UIntPtr uIdSubclass, UIntPtr dwRefData);

    [DllImport("comctl32.dll", SetLastError = true)]
    private static extern bool RemoveWindowSubclass(IntPtr hWnd, SubclassProc pfnSubclass, UIntPtr uIdSubclass);

    [DllImport("comctl32.dll")]
    private static extern IntPtr DefSubclassProc(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam);
}

/// <summary>
/// Applies genuine Windows 11 native DWM chrome (rounded corners, native drop shadow,
/// dark-mode window frame synchronization, app icon, Fluent 2 title bar caption colors,
/// monitor DPI metrics, and foreground activation) using documented Windows 11 DWM &amp; AppWindow APIs.
/// </summary>
public static class NativeWindowChrome
{
    // Documented DWM window attributes (dwmapi.h, Windows 11 22000+)
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;

    // DWM_WINDOW_CORNER_PREFERENCE
    private const int DwmwcpRound = 2;

    // Special DWM color value: suppress custom border override (use system default)
    private const uint DwmwaColorDefault = 0xFFFFFFFF;

    private const uint MonitorDefaultToNearest = 0x00000002;
    private const int MdtEffectiveDpi = 0;
    private const int SwRestore = 9;

    /// <summary>
    /// Configures the main settings/overview window with native Windows 11 title bar
    /// caption button colors, app icon, and dark-mode DWM synchronization.
    /// </summary>
    public static void ConfigureMainWindow(Window window, bool isDark)
    {
        if (!TryGetWindowAndAppWindow(window, out _, out var appWindow) || appWindow is null)
            return;

        TrySetWindowIcon(appWindow);
        SyncMainWindowTheme(window, isDark);
    }

    /// <summary>
    /// Restores a hidden or minimized window and reliably transfers Windows foreground focus.
    /// </summary>
    public static void BringWindowToForeground(Window window)
    {
        if (!TryGetWindowAndAppWindow(window, out var hwnd, out var appWindow) || appWindow is null)
            return;

        try
        {
            appWindow.IsShownInSwitchers = true;
            appWindow.Show();

            if (appWindow.Presenter is OverlappedPresenter presenter
                && presenter.State == OverlappedPresenterState.Minimized)
            {
                presenter.Restore();
            }

            if (IsIconic(hwnd))
            {
                ShowWindow(hwnd, SwRestore);
            }

            SetForegroundWindow(hwnd);
        }
        catch
        {
            // Ignore transient shell focus race
        }
    }

    public static MonitorWorkMetrics GetMonitorMetricsForWindow(IntPtr hwnd)
    {
        var hMonitor = MonitorFromWindow(hwnd, MonitorDefaultToNearest);
        return ReadMonitorMetrics(hMonitor, hwnd);
    }

    public static MonitorWorkMetrics GetMonitorMetricsForPoint(int x, int y)
    {
        var hMonitor = MonitorFromPoint(new PointStruct { X = x, Y = y }, MonitorDefaultToNearest);
        return ReadMonitorMetrics(hMonitor, IntPtr.Zero);
    }

    public static MonitorWorkMetrics GetMonitorMetricsForCursor()
    {
        GetCursorPos(out var pt);
        return GetMonitorMetricsForPoint(pt.X, pt.Y);
    }

    private static MonitorWorkMetrics ReadMonitorMetrics(IntPtr hMonitor, IntPtr fallbackHwnd)
    {
        var info = new MonitorInfoStruct { cbSize = (uint)Marshal.SizeOf<MonitorInfoStruct>() };
        var work = GetMonitorInfoW(hMonitor, ref info)
            ? info.rcWork
            : new RectStruct { Left = 0, Top = 0, Right = 1920, Bottom = 1040 };

        double scale = 1.0;
        if (GetDpiForMonitor(hMonitor, MdtEffectiveDpi, out var dpiX, out _) == 0 && dpiX >= 96)
        {
            scale = dpiX / 96.0;
        }
        else if (fallbackHwnd != IntPtr.Zero)
        {
            var winDpi = GetDpiForWindow(fallbackHwnd);
            if (winDpi >= 96)
                scale = winDpi / 96.0;
        }

        return new MonitorWorkMetrics(work.Left, work.Top, work.Right, work.Bottom, scale);
    }

    /// <summary>
    /// Updates DWM dark mode and AppWindowTitleBar caption button colors whenever
    /// the effective theme changes (Light / Dark / System). Safe to call even if
    /// the window is already closing or disposed.
    /// </summary>
    public static void SyncMainWindowTheme(Window window, bool isDark)
    {
        if (!TryGetWindowAndAppWindow(window, out var hwnd, out var appWindow) || appWindow is null)
            return;

        ApplyDwmDarkMode(hwnd, isDark);

        try
        {
            if (!AppWindowTitleBar.IsCustomizationSupported())
                return;

            var titleBar = appWindow.TitleBar;
            titleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
            titleBar.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;

            if (isDark)
            {
                titleBar.ButtonForegroundColor = Windows.UI.Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);
                titleBar.ButtonHoverForegroundColor = Windows.UI.Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);
                titleBar.ButtonPressedForegroundColor = Windows.UI.Color.FromArgb(0xC8, 0xFF, 0xFF, 0xFF);
                titleBar.ButtonInactiveForegroundColor = Windows.UI.Color.FromArgb(0x70, 0xFF, 0xFF, 0xFF);
                titleBar.ButtonHoverBackgroundColor = Windows.UI.Color.FromArgb(0x14, 0xFF, 0xFF, 0xFF);
                titleBar.ButtonPressedBackgroundColor = Windows.UI.Color.FromArgb(0x0D, 0xFF, 0xFF, 0xFF);
            }
            else
            {
                titleBar.ButtonForegroundColor = Windows.UI.Color.FromArgb(0xFF, 0x1A, 0x1A, 0x1A);
                titleBar.ButtonHoverForegroundColor = Windows.UI.Color.FromArgb(0xFF, 0x00, 0x00, 0x00);
                titleBar.ButtonPressedForegroundColor = Windows.UI.Color.FromArgb(0x9E, 0x00, 0x00, 0x00);
                titleBar.ButtonInactiveForegroundColor = Windows.UI.Color.FromArgb(0x66, 0x00, 0x00, 0x00);
                titleBar.ButtonHoverBackgroundColor = Windows.UI.Color.FromArgb(0x0F, 0x00, 0x00, 0x00);
                titleBar.ButtonPressedBackgroundColor = Windows.UI.Color.FromArgb(0x18, 0x00, 0x00, 0x00);
            }
        }
        catch (COMException)
        {
            // Window closed concurrently while syncing title bar colors
        }
        catch (ObjectDisposedException)
        {
            // Window closed concurrently
        }
    }

    /// <summary>
    /// Configures an ephemeral Acrylic overlay window (<c>QuickFlyoutWindow</c>,
    /// <c>TransferCardWindow</c>, <c>SendRadarWindow</c>, <c>TrayContextMenuWindow</c>)
    /// with native Windows 11 DWM rounded corners, native elevation shadow, borderless chrome,
    /// and dark-mode frame sync.
    /// </summary>
    public static void ConfigureOverlayWindow(Window window, bool isDark, bool showInSwitchers = false)
    {
        if (!TryGetWindowAndAppWindow(window, out _, out var appWindow) || appWindow is null)
            return;

        try
        {
            appWindow.IsShownInSwitchers = showInSwitchers;

            if (appWindow.Presenter is OverlappedPresenter presenter)
            {
                // Keep native DWM shadow & border geometry while stripping Win32 caption bar
                presenter.SetBorderAndTitleBar(hasBorder: true, hasTitleBar: false);
                presenter.IsResizable = false;
                presenter.IsMaximizable = false;
                presenter.IsMinimizable = false;
                presenter.IsAlwaysOnTop = true;
            }
        }
        catch (COMException)
        {
            return;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        SyncOverlayWindowTheme(window, isDark);
    }

    /// <summary>
    /// Synchronizes DWM rounded corners, dark-mode frame, and hairline border tint on an overlay window.
    /// Safe to call even if the window is already closing or disposed.
    /// </summary>
    public static void SyncOverlayWindowTheme(Window window, bool isDark)
    {
        if (!TryGetWindowHandle(window, out var hwnd))
            return;

        ApplyDwmDarkMode(hwnd, isDark);

        try
        {
            var cornerPref = DwmwcpRound;
            _ = DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref cornerPref, sizeof(int));

            // Use system default crisp hairline border on Windows 11
            var borderColor = DwmwaColorDefault;
            _ = DwmSetWindowAttribute(hwnd, DwmwaBorderColor, ref borderColor, sizeof(uint));
        }
        catch
        {
            // Graceful fallback on Windows 10 (build < 22000) where DWM corner attributes are unsupported
        }
    }

    private static bool TryGetWindowHandle(Window window, out IntPtr hwnd)
    {
        hwnd = IntPtr.Zero;
        try
        {
            hwnd = WindowNative.GetWindowHandle(window);
            return hwnd != IntPtr.Zero;
        }
        catch (COMException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    private static bool TryGetWindowAndAppWindow(Window window, out IntPtr hwnd, out AppWindow? appWindow)
    {
        appWindow = null;
        if (!TryGetWindowHandle(window, out hwnd))
            return false;

        try
        {
            var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
            appWindow = AppWindow.GetFromWindowId(windowId);
            return appWindow is not null;
        }
        catch (COMException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    private static void ApplyDwmDarkMode(IntPtr hwnd, bool isDark)
    {
        if (hwnd == IntPtr.Zero)
            return;

        try
        {
            var darkFlag = isDark ? 1 : 0;
            _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref darkFlag, sizeof(int));
        }
        catch
        {
            // Ignore on unsupported OS builds
        }
    }

    private static void TrySetWindowIcon(AppWindow appWindow)
    {
        try
        {
            var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "justdrop.ico");
            if (File.Exists(iconPath))
            {
                appWindow.SetIcon(iconPath);
            }
        }
        catch
        {
            // Ignore icon lookup failure in dev environments
        }
    }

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

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int dwAttribute, ref int pvAttribute, int cbAttribute);

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int dwAttribute, ref uint pvAttribute, int cbAttribute);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out PointStruct lpPoint);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromPoint(PointStruct pt, uint dwFlags);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetMonitorInfoW(IntPtr hMonitor, ref MonitorInfoStruct lpmi);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    [DllImport("shcore.dll")]
    private static extern int GetDpiForMonitor(IntPtr hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
}
