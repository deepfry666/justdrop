// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace JustDrop.App.Views;

public sealed partial class OverviewPage : Page
{
    public OverviewViewModel ViewModel { get; private set; } = null!;
    private bool _suppressToggle;

    public OverviewPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
            ViewModel = new OverviewViewModel(ctx.Item1, ctx.Item2);
            ApplyLocalizedText();
            ctx.Item1.Localization.LanguageChanged += (_, _) => ApplyLocalizedText();
        }
    }

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("OverviewTitle.Text");
        PageSubtitleText.Text = loc.Get("OverviewSubtitle.Text");
        RadioCardTitle.Text = loc.Get("OverviewRadioCardTitle.Text");
        PcieNoticeText.Text = loc.Get("OverviewEnablePcieNotice.Text");
        MainRadioSwitch.Header = loc.Get("OverviewAirDropSwitch.Header");
        VisibilityCardTitle.Text = loc.Get("OverviewVisibilityCardTitle.Text");
        BtnVisOff.Content = loc.Get("VisibilityOff");
        BtnVisContacts.Content = loc.Get("VisibilityContactsOnly");
        BtnVisEveryone.Content = loc.Get("VisibilityEveryone10Min");
        DropZoneTitle.Text = loc.Get("OverviewDropZoneTitle.Text");
        DropZoneSubtitle.Text = loc.Get("OverviewDropZoneSubtitle.Text");
        BrowseFilesButton.Content = loc.Get("OverviewDropZoneBrowseBtn.Content");
        RecentTitle.Text = loc.Get("OverviewRecentTransfersTitle.Text");
        OpenFolderButton.Content = loc.Get("OverviewOpenFolderBtn.Content");
        RecentEmptyText.Text = loc.Get("OverviewRecentTransfersEmpty.Text");
    }

    private async void OnRadioSwitchToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggle) return;
        if (sender is ToggleSwitch sw && sw.IsOn != ViewModel.IsAirDropEnabled)
        {
            _suppressToggle = true;
            try
            {
                await ViewModel.ToggleAirDropCommand.ExecuteAsync(sw.IsOn);
            }
            finally
            {
                _suppressToggle = false;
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
        ViewModel.SendDroppedFiles(paths);
    }

    private async void OnBrowseFilesClicked(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add("*");
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        InitializeWithWindow.Initialize(picker, hwnd);

        var files = await picker.PickMultipleFilesAsync();
        if (files is null || files.Count == 0) return;

        var paths = new List<string>(files.Count);
        foreach (var f in files)
            paths.Add(f.Path);
        ViewModel.SendDroppedFiles(paths);
    }
}
