// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using JustDrop.App.Models;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using Windows.UI.ViewManagement;

namespace JustDrop.App.Services;

/// <summary>
/// Manages Fluent 2 theme polarity (System / Light / Dark), JustDrop brand accent
/// (<c>#0071E3</c> Light / <c>#0A84FF</c> Dark) vs Windows system accent, DWM window chrome
/// synchronization, and reduced-motion preferences via <see cref="UISettings.AnimationsEnabled"/>
/// (<c>docs/UI_DESIGN.md</c> §1, §4).
/// </summary>
public sealed class ThemeService
{
    public static readonly Color BrandAccentLight = Color.FromArgb(0xFF, 0x00, 0x71, 0xE3); // #0071E3
    public static readonly Color BrandAccentDark = Color.FromArgb(0xFF, 0x0A, 0x84, 0xFF);  // #0A84FF

    private readonly UISettings _uiSettings = new();
    private readonly object _trackLock = new();
    private readonly List<WeakReference<FrameworkElement>> _trackedRoots = new();
    private readonly List<(WeakReference<Window> WindowRef, bool IsMainWindow)> _trackedWindows = new();
    private ThemePreference _themePreference = ThemePreference.System;
    private AccentColorPreference _accentPreference = AccentColorPreference.JustDropBlue;

    public event EventHandler? ThemeOrMotionChanged;

    public ThemePreference CurrentThemePreference => _themePreference;
    public AccentColorPreference CurrentAccentPreference => _accentPreference;

    /// <summary>
    /// Honors Windows Settings → Accessibility → Visual effects → Animation effects.
    /// When <c>false</c>, all Composition transitions and pulses degrade to instant cuts.
    /// </summary>
    public bool AreAnimationsEnabled => _uiSettings.AnimationsEnabled;

    public ThemeService()
    {
        _uiSettings.ColorValuesChanged += OnSystemColorValuesChanged;
    }

    public void RegisterRoot(FrameworkElement root)
    {
        lock (_trackLock)
        {
            PruneAndCheckRootLocked(root, removeMatching: false);
            _trackedRoots.Add(new WeakReference<FrameworkElement>(root));
        }
        ApplyToElement(root);
    }

    /// <summary>
    /// Tracks a window weakly and automatically unregisters it on <see cref="Window.Closed"/>
    /// so DWM dark-mode borders and title bar caption colors stay synchronized without ever
    /// touching a closed HWND.
    /// </summary>
    public void RegisterWindow(Window window, bool isMainWindow)
    {
        lock (_trackLock)
        {
            PruneAndRemoveWindowLocked(window);
            _trackedWindows.Add((new WeakReference<Window>(window), isMainWindow));
        }

        window.Closed += OnTrackedWindowClosed;
        SyncWindowChrome(window, isMainWindow);
    }

    public void UnregisterWindow(Window window)
    {
        window.Closed -= OnTrackedWindowClosed;
        lock (_trackLock)
        {
            PruneAndRemoveWindowLocked(window);
        }
    }

    public void ApplySettings(ThemePreference theme, AccentColorPreference accent)
    {
        _themePreference = theme;
        _accentPreference = accent;
        ApplyAccentBrushToAppResources();
        ApplyToAllTrackedRoots();
        SyncAllTrackedWindows();
        ThemeOrMotionChanged?.Invoke(this, EventArgs.Empty);
    }

    public ElementTheme ResolveElementTheme() => _themePreference switch
    {
        ThemePreference.Light => ElementTheme.Light,
        ThemePreference.Dark => ElementTheme.Dark,
        _ => ElementTheme.Default,
    };

    public bool IsEffectiveDarkTheme()
    {
        if (_themePreference == ThemePreference.Dark) return true;
        if (_themePreference == ThemePreference.Light) return false;

        var bg = _uiSettings.GetColorValue(UIColorType.Background);
        // Dark system background has low luminance
        var luminance = (0.299 * bg.R) + (0.587 * bg.G) + (0.114 * bg.B);
        return luminance < 128.0;
    }

    /// <summary>
    /// Updates a cached <see cref="SolidColorBrush"/> in-place (creating it once on first use)
    /// so UI status indicators and drag highlights never allocate a new WinRT brush on every tick.
    /// </summary>
    public static SolidColorBrush GetOrUpdateBrush(ref SolidColorBrush? cache, Color color)
    {
        if (cache is null)
        {
            cache = new SolidColorBrush(color);
        }
        else if (cache.Color != color)
        {
            cache.Color = color;
        }
        return cache;
    }

    public static Color ResolveStatusDotColor(bool isReady, bool isDark) => isReady
        ? (isDark ? Color.FromArgb(0xFF, 0x30, 0xD1, 0x58) : Color.FromArgb(0xFF, 0x15, 0x80, 0x3D))
        : (isDark ? Color.FromArgb(0xFF, 0x9C, 0xA3, 0xAF) : Color.FromArgb(0xFF, 0x64, 0x74, 0x8B));

    public Color ResolveActiveAccentColor()
    {
        if (_accentPreference == AccentColorPreference.WindowsSystemAccent)
        {
            return _uiSettings.GetColorValue(UIColorType.Accent);
        }
        return IsEffectiveDarkTheme() ? BrandAccentDark : BrandAccentLight;
    }

    private void OnTrackedWindowClosed(object sender, WindowEventArgs args)
    {
        if (sender is Window win)
        {
            UnregisterWindow(win);
        }
    }

    private void PruneAndCheckRootLocked(FrameworkElement? match, bool removeMatching)
    {
        for (var i = _trackedRoots.Count - 1; i >= 0; i--)
        {
            if (!_trackedRoots[i].TryGetTarget(out var root)
                || (removeMatching && match is not null && ReferenceEquals(root, match)))
            {
                _trackedRoots.RemoveAt(i);
            }
        }
    }

    private void PruneAndRemoveWindowLocked(Window? match)
    {
        for (var i = _trackedWindows.Count - 1; i >= 0; i--)
        {
            if (!_trackedWindows[i].WindowRef.TryGetTarget(out var win)
                || (match is not null && ReferenceEquals(win, match)))
            {
                _trackedWindows.RemoveAt(i);
            }
        }
    }

    private void ApplyAccentBrushToAppResources()
    {
        if (Application.Current?.Resources is null)
            return;

        var isSystem = _accentPreference == AccentColorPreference.WindowsSystemAccent;
        var accent = ResolveActiveAccentColor();
        Application.Current.Resources["SystemAccentColor"] = accent;
        Application.Current.Resources["JustDropActiveAccentBrush"] = new SolidColorBrush(accent);

        var lightAccent = isSystem ? _uiSettings.GetColorValue(UIColorType.AccentDark1) : BrandAccentLight;
        var darkAccent = isSystem ? _uiSettings.GetColorValue(UIColorType.AccentLight2) : BrandAccentDark;

        foreach (var dict in Application.Current.Resources.MergedDictionaries)
        {
            UpdateThemeAccent(dict, "Light", lightAccent, subtleAlpha: 0x18, dropBgAlpha: 0x08, dropActiveBgAlpha: 0x1A, dropBorderAlpha: 0x44, radarAlpha: 0x66, heroTintAlpha: 0x0B);
            UpdateThemeAccent(dict, "Dark", darkAccent, subtleAlpha: 0x24, dropBgAlpha: 0x12, dropActiveBgAlpha: 0x28, dropBorderAlpha: 0x55, radarAlpha: 0x80, heroTintAlpha: 0x16);
            UpdateThemeAccent(dict, "Default", darkAccent, subtleAlpha: 0x24, dropBgAlpha: 0x12, dropActiveBgAlpha: 0x28, dropBorderAlpha: 0x55, radarAlpha: 0x80, heroTintAlpha: 0x16);
        }
    }

    private static void UpdateThemeAccent(
        ResourceDictionary dict,
        string themeKey,
        Color accent,
        byte subtleAlpha,
        byte dropBgAlpha,
        byte dropActiveBgAlpha,
        byte dropBorderAlpha,
        byte radarAlpha,
        byte heroTintAlpha)
    {
        if (!dict.ThemeDictionaries.TryGetValue(themeKey, out var obj) || obj is not ResourceDictionary themeDict)
            return;

        static void SetBrush(ResourceDictionary d, string key, Color c)
        {
            if (d.TryGetValue(key, out var v) && v is SolidColorBrush b)
                b.Color = c;
        }

        static Color WithAlpha(byte a, Color c) => Color.FromArgb(a, c.R, c.G, c.B);

        SetBrush(themeDict, "JustDropBrandAccentBrush", accent);
        SetBrush(themeDict, "JustDropBrandAccentHoverBrush", accent);
        SetBrush(themeDict, "JustDropStatusActiveBrush", accent);
        SetBrush(themeDict, "JustDropStatusActiveSubtleBrush", WithAlpha(subtleAlpha, accent));
        SetBrush(themeDict, "JustDropDropZoneBackgroundBrush", WithAlpha(dropBgAlpha, accent));
        SetBrush(themeDict, "JustDropDropZoneActiveBackgroundBrush", WithAlpha(dropActiveBgAlpha, accent));
        SetBrush(themeDict, "JustDropDropZoneBorderBrush", WithAlpha(dropBorderAlpha, accent));
        SetBrush(themeDict, "JustDropDropZoneActiveBorderBrush", accent);
        SetBrush(themeDict, "JustDropRadarRingBrush", WithAlpha(radarAlpha, accent));
        SetBrush(themeDict, "JustDropHeroTintBrush", WithAlpha(heroTintAlpha, accent));
    }

    private void ApplyToAllTrackedRoots()
    {
        List<FrameworkElement> snapshot;
        lock (_trackLock)
        {
            snapshot = new List<FrameworkElement>(_trackedRoots.Count);
            for (var i = _trackedRoots.Count - 1; i >= 0; i--)
            {
                if (_trackedRoots[i].TryGetTarget(out var root))
                {
                    snapshot.Add(root);
                }
                else
                {
                    _trackedRoots.RemoveAt(i);
                }
            }
        }

        foreach (var root in snapshot)
        {
            ApplyToElement(root);
        }
    }

    private void SyncAllTrackedWindows()
    {
        List<(Window Window, bool IsMainWindow)> snapshot;
        lock (_trackLock)
        {
            snapshot = new List<(Window, bool)>(_trackedWindows.Count);
            for (var i = _trackedWindows.Count - 1; i >= 0; i--)
            {
                if (_trackedWindows[i].WindowRef.TryGetTarget(out var win))
                {
                    snapshot.Add((win, _trackedWindows[i].IsMainWindow));
                }
                else
                {
                    _trackedWindows.RemoveAt(i);
                }
            }
        }

        foreach (var (win, isMain) in snapshot)
        {
            SyncWindowChrome(win, isMain);
        }
    }

    private void SyncWindowChrome(Window window, bool isMainWindow)
    {
        try
        {
            var isDark = IsEffectiveDarkTheme();
            if (isMainWindow)
            {
                NativeWindowChrome.SyncMainWindowTheme(window, isDark);
            }
            else
            {
                NativeWindowChrome.SyncOverlayWindowTheme(window, isDark);
            }
        }
        catch (COMException)
        {
            UnregisterWindow(window);
        }
        catch (ObjectDisposedException)
        {
            UnregisterWindow(window);
        }
    }

    private void ApplyToElement(FrameworkElement root)
    {
        try
        {
            root.RequestedTheme = ResolveElementTheme();
        }
        catch (COMException)
        {
            // Element belongs to a closed window; prune safely on next pass
        }
        catch (ObjectDisposedException)
        {
            // Ignore closed visual tree
        }
    }

    private static DispatcherQueue? TryFindDispatcherQueueLocked<T>(
        List<T> items,
        Func<T, DispatcherQueue?> selector)
    {
        for (var i = items.Count - 1; i >= 0; i--)
        {
            try
            {
                var q = selector(items[i]);
                if (q is not null)
                    return q;
            }
            catch
            {
                // Closed window/element — prune below
            }
            items.RemoveAt(i);
        }
        return null;
    }

    private void OnSystemColorValuesChanged(UISettings sender, object args)
    {
        DispatcherQueue? uiQueue;
        lock (_trackLock)
        {
            uiQueue = TryFindDispatcherQueueLocked(
                _trackedWindows,
                static entry => entry.WindowRef.TryGetTarget(out var win) ? win.DispatcherQueue : null)
                ?? TryFindDispatcherQueueLocked(
                    _trackedRoots,
                    static wr => wr.TryGetTarget(out var root) ? root.DispatcherQueue : null);
        }

        // Only marshal UI resource updates and events onto the UI thread when at least
        // one live window/root is open; when idle in tray, the next opened window reads fresh theme state.
        uiQueue?.TryEnqueue(() =>
        {
            ApplyAccentBrushToAppResources();
            ApplyToAllTrackedRoots();
            SyncAllTrackedWindows();
            ThemeOrMotionChanged?.Invoke(this, EventArgs.Empty);
        });
    }
}
