// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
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
/// On-demand Fluent 2 main window with <see cref="MicaKind.BaseAlt"/> (<c>MicaAlt</c>) backdrop,
/// <c>ExtendsContentIntoTitleBar</c>, and strictly 4 core pages (<c>Overview</c>,
/// <c>Compatibility</c>, <c>Settings</c>, <c>About</c>). Closing this window tears down the
/// visual tree to keep background tray footprint ≤ 35 MB (<c>docs/UI_DESIGN.md</c> §4).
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
        ApplyNavigationLabels();
        _store.Localization.LanguageChanged += OnLanguageChanged;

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
        ContentFrame.Content = null;
        ContentFrame.BackStack.Clear();
        Content = null;
    }

    private void ConfigureInitialSize()
    {
        var hwnd = WindowNative.GetWindowHandle(this);
        var id = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(id);
        appWindow.Resize(new SizeInt32(960, 680));
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        ApplyNavigationLabels();
        NavigateFrame(_currentPageTag);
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
