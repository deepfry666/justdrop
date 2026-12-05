// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace JustDrop.App.Views;

/// <summary>
/// Compact 320px Acrylic quick-control flyout anchored above the system tray icon.
/// Automatically dismisses when focus leaves the popup.
/// </summary>
public sealed partial class QuickFlyoutWindow : Window
{
    public QuickFlyoutViewModel ViewModel { get; }
    private bool _suppressToggleCallback;

    public QuickFlyoutWindow(AppStateStore store, WindowLifecycleService windows)
    {
        ViewModel = new QuickFlyoutViewModel(store, windows);
        InitializeComponent();

        SystemBackdrop = new DesktopAcrylicBackdrop();
        store.Theme.RegisterRoot(RootGrid);
        ApplyLocalizationLabels();
        store.Localization.LanguageChanged += (_, _) => ApplyLocalizationLabels();

        ConfigureBorderlessTopmostChrome();
        Activated += OnWindowActivated;
    }

    private void ApplyLocalizationLabels()
    {
        VisibilityHeading.Text = ViewModel.Loc.Get("FlyoutVisibilityLabel");
    }

    private void ConfigureBorderlessTopmostChrome()
    {
        var hwnd = WindowNative.GetWindowHandle(this);
        var id = Win32Interop.GetWindowIdFromWindow(hwnd);
        var appWindow = AppWindow.GetFromWindowId(id);
        appWindow.IsShownInSwitchers = false;

        if (appWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.SetBorderAndTitleBar(hasBorder: false, hasTitleBar: false);
            presenter.IsResizable = false;
            presenter.IsMaximizable = false;
            presenter.IsMinimizable = false;
            presenter.IsAlwaysOnTop = true;
        }
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated)
        {
            Close();
        }
    }

    private async void OnAirDropToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleCallback) return;
        if (sender is ToggleSwitch toggle && toggle.IsOn != ViewModel.IsAirDropEnabled)
        {
            _suppressToggleCallback = true;
            try
            {
                await ViewModel.ToggleAirDropCommand.ExecuteAsync(toggle.IsOn);
            }
            finally
            {
                _suppressToggleCallback = false;
            }
        }
    }

    private void OnDropZoneDragOver(object sender, DragEventArgs e)
    {
        e.AcceptedOperation = e.DataView.Contains(StandardDataFormats.StorageItems)
            ? DataPackageOperation.Copy
            : DataPackageOperation.None;
    }

    private async void OnDropZoneDrop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems))
            return;

        var items = await e.DataView.GetStorageItemsAsync();
        var paths = new List<string>(items.Count);
        foreach (var item in items)
        {
            if (!string.IsNullOrWhiteSpace(item.Path))
                paths.Add(item.Path);
        }

        ViewModel.LaunchSendRadar(paths);
    }

    private async void OnPickFilesClicked(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));

        var files = await picker.PickMultipleFilesAsync();
        if (files is null || files.Count == 0) return;

        var paths = new List<string>(files.Count);
        foreach (var f in files)
            paths.Add(f.Path);

        ViewModel.LaunchSendRadar(paths);
    }
}
