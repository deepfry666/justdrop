// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using JustDrop.App.Models;
using JustDrop.App.Services;
using Microsoft.UI;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Graphics;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Implemented by pages hosted inside <see cref="MainWindow"/> so visual-tree teardown
/// deterministically detaches store/theme/localization subscriptions and stops GPU
/// Composition animations even though clearing <c>Frame.Content</c> does not invoke
/// <c>Page.OnNavigatedFrom</c>.
/// </summary>
internal interface IReleasablePage
{
    void ReleaseResources();
}

/// <summary>
/// On-demand Fluent 2 main window with <see cref="MicaKind.BaseAlt"/> (<c>MicaAlt</c>) backdrop,
/// <c>ExtendsContentIntoTitleBar</c>, synchronized Windows 11 DWM caption chrome, and strictly
/// 4 core pages (<c>Overview</c>, <c>Compatibility</c>, <c>Settings</c>, <c>About</c>).
/// Closing this window tears down the visual tree to keep background tray footprint ≤ 35 MB
/// (<c>docs/UI_DESIGN.md</c> §4).
/// </summary>
public sealed partial class MainWindow : Window
{
    private const int InitialWidthDip = 980;
    private const int InitialHeightDip = 700;
    private const int MinWidthDip = 640;
    private const int MinHeightDip = 500;

    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private AppWindow? _appWindow;
    private bool _isEnforcingMinSize;
    private string _currentPageTag = "Overview";

    public MainWindow(AppStateStore store, WindowLifecycleService windows)
    {
        _store = store;
        _windows = windows;
        InitializeComponent();

        SystemBackdrop = new MicaBackdrop { Kind = MicaKind.BaseAlt };
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        _store.Theme.RegisterRoot(RootGrid);
        NativeWindowChrome.ConfigureMainWindow(this, _store.Theme.IsEffectiveDarkTheme());
        _store.Theme.RegisterWindow(this, isMainWindow: true);

        ApplyNavigationLabels();
        UpdatePaneStatusFooter();

        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.Theme.ThemeOrMotionChanged += OnThemeOrMotionChanged;

        ConfigureInitialSize();
    }

    public void NavigateTo(string pageTag)
    {
        _currentPageTag = pageTag;
        var targetItem = pageTag switch
        {
            "Compatibility" => NavCompatibilityItem,
            "Settings" => NavSettingsItem,
            "About" => NavAboutItem,
            _ => NavOverviewItem,
        };

        if (!ReferenceEquals(MainNavView.SelectedItem, targetItem))
        {
            MainNavView.SelectedItem = targetItem;
        }
        else
        {
            NavigateFrame(pageTag);
        }
    }

    /// <summary>
    /// Explicitly disconnects subscriptions and clears the visual tree when closed.
    /// </summary>
    public void ReleaseVisualTree()
    {
        if (_appWindow is not null)
        {
            _appWindow.Changed -= OnAppWindowChanged;
            _appWindow = null;
        }
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.PropertyChanged -= OnStorePropertyChanged;
        _store.Theme.ThemeOrMotionChanged -= OnThemeOrMotionChanged;
        _store.Theme.UnregisterWindow(this);
        FluentMotion.StopPulseRing(PaneStatusHalo);
        if (ContentFrame.Content is IReleasablePage activePage)
        {
            activePage.ReleaseResources();
        }
        ContentFrame.Content = null;
        ContentFrame.BackStack.Clear();
        Content = null;
    }

    private void ConfigureInitialSize()
    {
        var hwnd = WindowNative.GetWindowHandle(this);
        var id = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(id);
        _appWindow = appWindow;

        var scale = GetWindowScaleFactor();
        var minWidthPx = (int)Math.Round(MinWidthDip * scale);
        var minHeightPx = (int)Math.Round(MinHeightDip * scale);
        var widthPx = (int)Math.Round(InitialWidthDip * scale);
        var heightPx = (int)Math.Round(InitialHeightDip * scale);

        var displayArea = DisplayArea.GetFromWindowId(id, DisplayAreaFallback.Primary);
        if (displayArea is not null)
        {
            var work = displayArea.WorkArea;
            var marginPx = (int)Math.Round(24 * scale);
            var maxFitW = Math.Max(320, work.Width - marginPx);
            var maxFitH = Math.Max(280, work.Height - marginPx);
            widthPx = Math.Clamp(widthPx, Math.Min(minWidthPx, maxFitW), maxFitW);
            heightPx = Math.Clamp(heightPx, Math.Min(minHeightPx, maxFitH), maxFitH);
        }

        appWindow.Resize(new SizeInt32(widthPx, heightPx));
        appWindow.Changed += OnAppWindowChanged;
    }

    private void OnAppWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (!args.DidSizeChange || _isEnforcingMinSize)
            return;

        if (sender.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized })
            return;

        var scale = GetWindowScaleFactor();
        var minW = (int)Math.Round(MinWidthDip * scale);
        var minH = (int)Math.Round(MinHeightDip * scale);

        var displayArea = DisplayArea.GetFromWindowId(sender.Id, DisplayAreaFallback.Primary);
        if (displayArea is not null)
        {
            minW = Math.Min(minW, Math.Max(320, displayArea.WorkArea.Width));
            minH = Math.Min(minH, Math.Max(280, displayArea.WorkArea.Height));
        }

        var current = sender.Size;
        if (current.Width < minW || current.Height < minH)
        {
            _isEnforcingMinSize = true;
            try
            {
                sender.Resize(new SizeInt32(
                    Math.Max(current.Width, minW),
                    Math.Max(current.Height, minH)));
            }
            catch
            {
                // Ignore resize errors while closing
            }
            finally
            {
                _isEnforcingMinSize = false;
            }
        }
    }

    private double GetWindowScaleFactor()
    {
        try
        {
            var hwnd = WindowNative.GetWindowHandle(this);
            if (hwnd != IntPtr.Zero)
            {
                var dpi = GetDpiForWindow(hwnd);
                if (dpi >= 96)
                    return dpi / 96.0;
            }
        }
        catch
        {
            // Fall back to XamlRoot scale
        }

        return RootGrid.XamlRoot?.RasterizationScale is > 0 ? RootGrid.XamlRoot.RasterizationScale : 1.0;
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        ApplyNavigationLabels();
        UpdatePaneStatusFooter();
        NavigateFrame(_currentPageTag);
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        UpdatePaneStatusFooter();
    }

    private void OnThemeOrMotionChanged(object? sender, EventArgs e)
    {
        UpdatePaneStatusFooter();
    }

    private void ApplyNavigationLabels()
    {
        var loc = _store.Localization;
        Title = loc.Get("MainWindowTitle");

        var overview = loc.Get("NavOverview.Content");
        var compat = loc.Get("NavCompatibility.Content");
        var settings = loc.Get("NavSettings.Content");
        var about = loc.Get("NavAbout.Content");

        NavOverviewItem.Content = overview;
        NavCompatibilityItem.Content = compat;
        NavSettingsItem.Content = settings;
        NavAboutItem.Content = about;

        AutomationProperties.SetName(MainNavView, loc.Get("MainNavAutomation"));
        AutomationProperties.SetName(NavOverviewItem, overview);
        AutomationProperties.SetName(NavCompatibilityItem, compat);
        AutomationProperties.SetName(NavSettingsItem, settings);
        AutomationProperties.SetName(NavAboutItem, about);
    }

    private void UpdatePaneStatusFooter()
    {
        PaneDeviceNameText.Text = _store.Settings.DeviceName;
        PaneRadioStatusText.Text = _store.BuildRadioModeLabel();

        var isReady = _store.IsServiceConnected
            && _store.RadioState is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie;

        var dotColor = isReady
            ? (_store.Theme.IsEffectiveDarkTheme()
                ? Windows.UI.Color.FromArgb(0xFF, 0x30, 0xD1, 0x58)
                : Windows.UI.Color.FromArgb(0xFF, 0x15, 0x80, 0x3D))
            : (_store.Theme.IsEffectiveDarkTheme()
                ? Windows.UI.Color.FromArgb(0xFF, 0x9C, 0xA3, 0xAF)
                : Windows.UI.Color.FromArgb(0xFF, 0x64, 0x74, 0x8B));

        var brush = new SolidColorBrush(dotColor);
        PaneStatusDot.Fill = brush;
        PaneStatusHalo.Fill = brush;

        FluentMotion.StartStatusBreathing(PaneStatusHalo, isReady, _store.Theme.AreAnimationsEnabled);
    }

    private void OnNavigationViewLoaded(object sender, RoutedEventArgs e)
    {
        SyncPaneStatusBadgeVisibility(MainNavView.IsPaneOpen, animate: false);
    }

    private void OnNavigationDisplayModeChanged(NavigationView sender, NavigationViewDisplayModeChangedEventArgs args)
    {
        SyncPaneStatusBadgeVisibility(sender.IsPaneOpen, animate: false);
    }

    private void OnNavigationPaneOpening(NavigationView sender, object args)
    {
        SyncPaneStatusBadgeVisibility(isVisible: true, animate: true);
    }

    private void OnNavigationPaneClosing(NavigationView sender, NavigationViewPaneClosingEventArgs args)
    {
        SyncPaneStatusBadgeVisibility(isVisible: false, animate: false);
    }

    private void SyncPaneStatusBadgeVisibility(bool isVisible, bool animate)
    {
        PaneStatusBadge.Visibility = isVisible ? Visibility.Visible : Visibility.Collapsed;
        if (isVisible)
        {
            FluentMotion.AnimateOpacity(
                PaneStatusBadge,
                1.0f,
                animate && _store.Theme.AreAnimationsEnabled,
                160);
        }
    }

    private void OnNavigationSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItemContainer is NavigationViewItem item && item.Tag is string tag)
        {
            _currentPageTag = tag;
            NavigateFrame(tag);
        }
    }

    private void NavigateFrame(string tag)
    {
        NavigationTransitionInfo transition = _store.Theme.AreAnimationsEnabled
            ? new EntranceNavigationTransitionInfo()
            : new SuppressNavigationTransitionInfo();

        var navParam = (_store, _windows);
        Type pageType = tag switch
        {
            "Compatibility" => typeof(CompatibilityPage),
            "Settings" => typeof(SettingsPage),
            "About" => typeof(AboutPage),
            _ => typeof(OverviewPage),
        };

        ContentFrame.Navigate(pageType, navParam, transition);
    }

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);
}
