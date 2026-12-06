// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.UI;
using WinRT.Interop;

namespace JustDrop.App.Services;

/// <summary>
/// Applies genuine Windows 11 native DWM chrome (rounded corners, native drop shadow,
/// dark-mode window frame synchronization, app icon, and Fluent 2 title bar caption colors)
/// using documented Windows 11 DWM &amp; AppWindow APIs.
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

    /// <summary>
    /// Configures the main settings/overview window with native Windows 11 title bar
    /// caption button colors, app icon, and dark-mode DWM synchronization.
    /// </summary>
    public static void ConfigureMainWindow(Window window, bool isDark)
    {
        var hwnd = WindowNative.GetWindowHandle(window);
        var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(windowId);

        TrySetWindowIcon(appWindow);
        SyncMainWindowTheme(window, isDark);
    }

    /// <summary>
    /// Updates DWM dark mode and AppWindowTitleBar caption button colors whenever
    /// the effective theme changes (Light / Dark / System).
    /// </summary>
    public static void SyncMainWindowTheme(Window window, bool isDark)
    {
        var hwnd = WindowNative.GetWindowHandle(window);
        ApplyDwmDarkMode(hwnd, isDark);

        var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(windowId);
        if (!AppWindowTitleBar.IsCustomizationSupported())
            return;

        var titleBar = appWindow.TitleBar;
        titleBar.ButtonBackgroundColor = Colors.Transparent;
        titleBar.ButtonInactiveBackgroundColor = Colors.Transparent;

        if (isDark)
        {
            titleBar.ButtonForegroundColor = Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);
            titleBar.ButtonHoverForegroundColor = Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);
            titleBar.ButtonPressedForegroundColor = Color.FromArgb(0xC8, 0xFF, 0xFF, 0xFF);
            titleBar.ButtonInactiveForegroundColor = Color.FromArgb(0x70, 0xFF, 0xFF, 0xFF);
            titleBar.ButtonHoverBackgroundColor = Color.FromArgb(0x14, 0xFF, 0xFF, 0xFF);
            titleBar.ButtonPressedBackgroundColor = Color.FromArgb(0x0D, 0xFF, 0xFF, 0xFF);
        }
        else
        {
            titleBar.ButtonForegroundColor = Color.FromArgb(0xFF, 0x1A, 0x1A, 0x1A);
            titleBar.ButtonHoverForegroundColor = Color.FromArgb(0xFF, 0x00, 0x00, 0x00);
            titleBar.ButtonPressedForegroundColor = Color.FromArgb(0x9E, 0x00, 0x00, 0x00);
            titleBar.ButtonInactiveForegroundColor = Color.FromArgb(0x66, 0x00, 0x00, 0x00);
            titleBar.ButtonHoverBackgroundColor = Color.FromArgb(0x0F, 0x00, 0x00, 0x00);
            titleBar.ButtonPressedBackgroundColor = Color.FromArgb(0x18, 0x00, 0x00, 0x00);
        }
    }

    /// <summary>
    /// Configures an ephemeral Acrylic overlay window (<c>QuickFlyoutWindow</c>,
    /// <c>TransferCardWindow</c>, <c>SendRadarWindow</c>) with native Windows 11 DWM
    /// rounded corners, native elevation shadow, borderless chrome, and dark-mode frame sync.
    /// </summary>
    public static void ConfigureOverlayWindow(Window window, bool isDark, bool showInSwitchers = false)
    {
        var hwnd = WindowNative.GetWindowHandle(window);
        var windowId = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(windowId);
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

        SyncOverlayWindowTheme(window, isDark);
    }

    /// <summary>
    /// Synchronizes DWM rounded corners, dark-mode frame, and hairline border tint on an overlay window.
    /// </summary>
    public static void SyncOverlayWindowTheme(Window window, bool isDark)
    {
        var hwnd = WindowNative.GetWindowHandle(window);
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

    private static void ApplyDwmDarkMode(IntPtr hwnd, bool isDark)
    {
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

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int dwAttribute, ref int pvAttribute, int cbAttribute);

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int dwAttribute, ref uint pvAttribute, int cbAttribute);
}
