// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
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
/// deterministically detaches subscriptions and hiding to tray pauses Composition animations.
/// </summary>
internal interface IReleasablePage
{
    void ReleaseResources();
    void SetAnimationsPaused(bool paused) { }
}

/// <summary>
/// Fluent 2 main window with <see cref="MicaKind.BaseAlt"/> backdrop, DPI-aware adaptive initial
/// sizing &amp; minimum-size enforcement (780×580 DIP via DPI-aware Win32 <c>WM_GETMINMAXINFO</c>),
/// persistent bounds, localized UIA automation names, and close-to-tray background residency.
/// </summary>
public sealed partial class MainWindow : Window
{
    private const int MinWindowWidthDip = 780;
    private const int MinWindowHeightDip = 580;
    private const int MaxDefaultWidthDip = 1220;
    private const int MaxDefaultHeightDip = 840;

    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private readonly AppWindow _appWindow;
    private WindowMinSizeGuard? _minSizeGuard;
    private string _currentPageTag = "Overview";
    private bool _hasLoadedInitialPage;
    private bool _allowActualClose;
    private bool _isHiddenToTray;
    private bool _animationsPaused;
    private bool _pendingInitialMaximize;
    private bool _lastKnownMaximized;
    private bool _lastHaloActive;
    private bool _lastHaloAnimEnabled;
    private int _lastRestoredWidthDip;
    private int _lastRestoredHeightDip;

    public MainWindow(AppStateStore store, WindowLifecycleService windows, bool startHidden = false)
    {
        _store = store;
        _windows = windows;
        InitializeComponent();

        var hwnd = WindowNative.GetWindowHandle(this);
        _appWindow = AppWindow.GetFromWindowId(Win32Interop.GetWindowIdFromWindow(hwnd));

        SystemBackdrop = new MicaBackdrop { Kind = MicaKind.BaseAlt };
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        _store.Theme.RegisterRoot(RootGrid);
        NativeWindowChrome.ConfigureMainWindow(this, _store.Theme.IsEffectiveDarkTheme());
        _store.Theme.RegisterWindow(this, isMainWindow: true);

        ApplyNavigationLabels();
        UpdatePaneStatusFooter(forceRefresh: true);

        _store.Localization.LanguageChanged += OnLanguageChanged;
        _store.PropertyChanged += OnStorePropertyChanged;
        _store.Theme.ThemeOrMotionChanged += OnThemeOrMotionChanged;

        _appWindow.Closing += OnAppWindowClosing;
        _appWindow.Changed += OnAppWindowChanged;

        ConfigureInitialSizeAndConstraints(startHidden);

        if (startHidden)
        {
            HideToTray();
        }
    }

    public void ShowAndNavigateTo(string pageTag)
    {
        _isHiddenToTray = false;
        NavigateTo(pageTag);

        NativeWindowChrome.BringWindowToForeground(this);

        if (_pendingInitialMaximize && _appWindow.Presenter is OverlappedPresenter presenter)
        {
            _pendingInitialMaximize = false;
            presenter.Maximize();
        }

        Activate();
        SetAnimationsPaused(false);
    }

    public void NavigateTo(string pageTag)
    {
        var previousTag = _currentPageTag;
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
        else if (!_hasLoadedInitialPage || !string.Equals(previousTag, pageTag, StringComparison.Ordinal))
        {
            NavigateFrame(pageTag);
        }
    }

    public void PrepareForActualExit()
    {
        _allowActualClose = true;
        SaveWindowBounds();
    }

    public void HideToTray()
    {
        _isHiddenToTray = true;
        SetAnimationsPaused(true);
        try
        {
            _appWindow.IsShownInSwitchers = false;
            _appWindow.Hide();
        }
        catch
        {
            // Window may be tearing down
        }
    }

    /// <summary>
    /// Explicitly disconnects subscriptions and clears the visual tree when closed on real exit.
    /// </summary>
    public void ReleaseVisualTree()
    {
        _minSizeGuard?.Dispose();
        _minSizeGuard = null;

        try
        {
            _appWindow.Closing -= OnAppWindowClosing;
            _appWindow.Changed -= OnAppWindowChanged;
        }
        catch
        {
            // AppWindow may already be disposed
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

    private void ConfigureInitialSizeAndConstraints(bool startHidden)
    {
        _minSizeGuard = WindowMinSizeGuard.Attach(this, MinWindowWidthDip, MinWindowHeightDip);

        var hwnd = WindowNative.GetWindowHandle(this);
        var metrics = NativeWindowChrome.GetMonitorMetricsForWindow(hwnd);
        var scale = metrics.Scale;

        var minW = Math.Min((int)Math.Round(MinWindowWidthDip * scale), Math.Max(360, metrics.WorkWidth - (int)Math.Round(16 * scale)));
        var minH = Math.Min((int)Math.Round(MinWindowHeightDip * scale), Math.Max(300, metrics.WorkHeight - (int)Math.Round(16 * scale)));

        int targetW;
        int targetH;

        if (_store.Settings.WindowWidth is > 0 and var savedW
            && _store.Settings.WindowHeight is > 0 and var savedH)
        {
            targetW = Math.Clamp((int)Math.Round(savedW * scale), minW, metrics.WorkWidth);
            targetH = Math.Clamp((int)Math.Round(savedH * scale), minH, metrics.WorkHeight);
        }
        else
        {
            var smartW = (int)Math.Round(metrics.WorkWidth * 0.78);
            var smartH = (int)Math.Round(metrics.WorkHeight * 0.82);
            var maxDefaultW = Math.Min((int)Math.Round(MaxDefaultWidthDip * scale), metrics.WorkWidth);
            var maxDefaultH = Math.Min((int)Math.Round(MaxDefaultHeightDip * scale), metrics.WorkHeight);
            targetW = Math.Clamp(smartW, minW, Math.Max(minW, maxDefaultW));
            targetH = Math.Clamp(smartH, minH, Math.Max(minH, maxDefaultH));
        }

        var x = metrics.WorkLeft + ((metrics.WorkWidth - targetW) / 2);
        var y = metrics.WorkTop + ((metrics.WorkHeight - targetH) / 2);

        _lastRestoredWidthDip = (int)Math.Round(targetW / scale);
        _lastRestoredHeightDip = (int)Math.Round(targetH / scale);

        _appWindow.MoveAndResize(new RectInt32(x, y, targetW, targetH));

        _lastKnownMaximized = _store.Settings.WindowMaximized;
        if (_store.Settings.WindowMaximized)
        {
            if (startHidden)
            {
                _pendingInitialMaximize = true;
            }
            else if (_appWindow.Presenter is OverlappedPresenter presenter)
            {
                presenter.Maximize();
            }
        }
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        SaveWindowBounds();
        if (!_allowActualClose && _store.Settings.MinimizeToTrayOnClose)
        {
            args.Cancel = true;
            HideToTray();
        }
    }

    private void OnAppWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (!args.DidSizeChange && !args.DidPresenterChange)
            return;
        if (_isHiddenToTray || !sender.IsVisible)
            return;

        try
        {
            if (sender.Presenter is OverlappedPresenter presenter)
            {
                if (presenter.State == OverlappedPresenterState.Minimized)
                {
                    SetAnimationsPaused(true);
                    return;
                }

                SetAnimationsPaused(false);
                _lastKnownMaximized = presenter.State == OverlappedPresenterState.Maximized;
                if (presenter.State == OverlappedPresenterState.Restored)
                {
                    var hwnd = WindowNative.GetWindowHandle(this);
                    var scale = NativeWindowChrome.GetMonitorMetricsForWindow(hwnd).Scale;
                    if (sender.Size.Width > 0 && sender.Size.Height > 0 && scale > 0)
                    {
                        _lastRestoredWidthDip = (int)Math.Round(sender.Size.Width / scale);
                        _lastRestoredHeightDip = (int)Math.Round(sender.Size.Height / scale);
                    }
                }
            }
        }
        catch
        {
            // Ignore transient resize query errors
        }
    }

    private void SaveWindowBounds()
    {
        try
        {
            var isMaximized = _pendingInitialMaximize
                ? true
                : _appWindow.Presenter is OverlappedPresenter presenter
                    ? (presenter.State == OverlappedPresenterState.Minimized
                        ? _lastKnownMaximized
                        : presenter.State == OverlappedPresenterState.Maximized)
                    : _lastKnownMaximized;

            if (!isMaximized && !_isHiddenToTray && _appWindow.IsVisible
                && _appWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Restored })
            {
                var hwnd = WindowNative.GetWindowHandle(this);
                var scale = NativeWindowChrome.GetMonitorMetricsForWindow(hwnd).Scale;
                if (_appWindow.Size.Width > 0 && _appWindow.Size.Height > 0 && scale > 0)
                {
                    _lastRestoredWidthDip = (int)Math.Round(_appWindow.Size.Width / scale);
                    _lastRestoredHeightDip = (int)Math.Round(_appWindow.Size.Height / scale);
                }
            }

            if (_lastRestoredWidthDip >= 400 && _lastRestoredHeightDip >= 300)
            {
                _store.PersistWindowGeometry(_lastRestoredWidthDip, _lastRestoredHeightDip, isMaximized);
            }
        }
        catch
        {
            // Ignore non-fatal bounds save failure
        }
    }

    private void SetAnimationsPaused(bool paused)
    {
        _animationsPaused = paused;
        UpdatePaneStatusFooter(forceRefresh: true);
        if (ContentFrame.Content is IReleasablePage page)
        {
            page.SetAnimationsPaused(paused);
        }
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        // Update chrome labels in-place WITHOUT recreating the active page (preserves form/scroll state).
        ApplyNavigationLabels();
        UpdatePaneStatusFooter(forceRefresh: false);
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppStateStore.RadioState)
            or nameof(AppStateStore.IsServiceConnected)
            or nameof(AppStateStore.Settings)
            or nameof(AppStateStore.IsPcieAuthorizationRequired)
            or nameof(AppStateStore.IsExperimentalTier3AuthorizationRequired)
            or "")
        {
            UpdatePaneStatusFooter(forceRefresh: false);
        }
    }

    private void OnThemeOrMotionChanged(object? sender, EventArgs e)
    {
        UpdatePaneStatusFooter(forceRefresh: true);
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

    private void UpdatePaneStatusFooter(bool forceRefresh)
    {
        PaneDeviceNameText.Text = _store.Settings.DeviceName;
        PaneRadioStatusText.Text = _store.BuildRadioModeLabel();

        var isReady = _store.IsRadioReady;
        var shouldPulse = isReady && !_isHiddenToTray && !_animationsPaused;
        var animEnabled = _store.Theme.AreAnimationsEnabled;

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

        if (forceRefresh || _lastHaloActive != shouldPulse || _lastHaloAnimEnabled != animEnabled)
        {
            _lastHaloActive = shouldPulse;
            _lastHaloAnimEnabled = animEnabled;
            FluentMotion.StartStatusBreathing(PaneStatusHalo, shouldPulse, animEnabled);
        }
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
        _hasLoadedInitialPage = true;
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
}
