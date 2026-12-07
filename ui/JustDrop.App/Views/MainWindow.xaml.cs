// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using JustDrop.App.Models;
using JustDrop.App.Services;
using Microsoft.UI;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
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
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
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
        appWindow.Resize(new SizeInt32(980, 700));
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
        NavOverviewItem.Content = loc.Get("NavOverview.Content");
        NavCompatibilityItem.Content = loc.Get("NavCompatibility.Content");
        NavSettingsItem.Content = loc.Get("NavSettings.Content");
        NavAboutItem.Content = loc.Get("NavAbout.Content");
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

    private void OnNavigationPaneOpening(NavigationView sender, object args)
    {
        PaneStatusBadge.Visibility = Visibility.Visible;
        FluentMotion.AnimateOpacity(PaneStatusBadge, 1.0f, _store.Theme.AreAnimationsEnabled, 160);
    }

    private void OnNavigationPaneClosing(NavigationView sender, NavigationViewPaneClosingEventArgs args)
    {
        PaneStatusBadge.Visibility = Visibility.Collapsed;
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
}
