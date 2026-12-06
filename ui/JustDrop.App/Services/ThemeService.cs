// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using JustDrop.App.Models;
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
        _trackedRoots.Add(new WeakReference<FrameworkElement>(root));
        ApplyToElement(root);
    }

    /// <summary>
    /// Tracks a window weakly so its DWM dark-mode border and title bar caption button colors
    /// stay synchronized whenever the user or OS switches themes.
    /// </summary>
    public void RegisterWindow(Window window, bool isMainWindow)
    {
        _trackedWindows.Add((new WeakReference<Window>(window), isMainWindow));
        SyncWindowChrome(window, isMainWindow);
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

    public Color ResolveActiveAccentColor()
    {
        if (_accentPreference == AccentColorPreference.WindowsSystemAccent)
        {
            return _uiSettings.GetColorValue(UIColorType.Accent);
        }
        return IsEffectiveDarkTheme() ? BrandAccentDark : BrandAccentLight;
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
            UpdateThemeAccent(dict, "Light", lightAccent, subtleAlpha: 0x1A, dropBgAlpha: 0x0A, dropBorderAlpha: 0x4D);
            UpdateThemeAccent(dict, "Dark", darkAccent, subtleAlpha: 0x26, dropBgAlpha: 0x14, dropBorderAlpha: 0x66);
        }
    }

    private static void UpdateThemeAccent(
        ResourceDictionary dict,
        string themeKey,
        Color accent,
        byte subtleAlpha,
        byte dropBgAlpha,
        byte dropBorderAlpha)
    {
        if (!dict.ThemeDictionaries.TryGetValue(themeKey, out var obj) || obj is not ResourceDictionary themeDict)
            return;

        if (themeDict.TryGetValue("JustDropBrandAccentBrush", out var brandObj) && brandObj is SolidColorBrush brandBrush)
        {
            brandBrush.Color = accent;
        }
        if (themeDict.TryGetValue("JustDropStatusActiveBrush", out var activeObj) && activeObj is SolidColorBrush activeBrush)
        {
            activeBrush.Color = accent;
        }
        if (themeDict.TryGetValue("JustDropStatusActiveSubtleBrush", out var subtleObj) && subtleObj is SolidColorBrush subtleBrush)
        {
            subtleBrush.Color = Color.FromArgb(subtleAlpha, accent.R, accent.G, accent.B);
        }
        if (themeDict.TryGetValue("JustDropDropZoneBackgroundBrush", out var dropBgObj) && dropBgObj is SolidColorBrush dropBgBrush)
        {
            dropBgBrush.Color = Color.FromArgb(dropBgAlpha, accent.R, accent.G, accent.B);
        }
        if (themeDict.TryGetValue("JustDropDropZoneBorderBrush", out var dropBorderObj) && dropBorderObj is SolidColorBrush dropBorderBrush)
        {
            dropBorderBrush.Color = Color.FromArgb(dropBorderAlpha, accent.R, accent.G, accent.B);
        }
    }

    private void ApplyToAllTrackedRoots()
    {
        for (var i = _trackedRoots.Count - 1; i >= 0; i--)
        {
            if (_trackedRoots[i].TryGetTarget(out var root))
            {
                ApplyToElement(root);
            }
            else
            {
                _trackedRoots.RemoveAt(i);
            }
        }
    }

    private void SyncAllTrackedWindows()
    {
        for (var i = _trackedWindows.Count - 1; i >= 0; i--)
        {
            if (_trackedWindows[i].WindowRef.TryGetTarget(out var win))
            {
                SyncWindowChrome(win, _trackedWindows[i].IsMainWindow);
            }
            else
            {
                _trackedWindows.RemoveAt(i);
            }
        }
    }

    private void SyncWindowChrome(Window window, bool isMainWindow)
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

    private void ApplyToElement(FrameworkElement root)
    {
        root.RequestedTheme = ResolveElementTheme();
    }

    private void OnSystemColorValuesChanged(UISettings sender, object args)
    {
        // Marshal updates onto UI thread when possible via tracked roots
        for (var i = _trackedRoots.Count - 1; i >= 0; i--)
        {
            if (_trackedRoots[i].TryGetTarget(out var root))
            {
                root.DispatcherQueue?.TryEnqueue(() =>
                {
                    ApplyAccentBrushToAppResources();
                    SyncAllTrackedWindows();
                    ThemeOrMotionChanged?.Invoke(this, EventArgs.Empty);
                });
                return;
            }
            _trackedRoots.RemoveAt(i);
        }

        ThemeOrMotionChanged?.Invoke(this, EventArgs.Empty);
    }
}
