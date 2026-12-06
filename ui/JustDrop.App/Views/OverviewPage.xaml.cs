// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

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
        AuthorizePcieBtn.Content = loc.Get("OverviewAuthorizePcieBtn");
        OpenCompatFromErrorBtn.Content = loc.Get("OverviewOpenCompatBtn");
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

    private void OnDropZoneDragOver(object sender, DragEventArgs e) =>
        FilePickerHelper.HandleFileDragOver(e);

    private async void OnDropZoneDrop(object sender, DragEventArgs e)
    {
        var paths = await FilePickerHelper.ExtractDroppedPathsAsync(e);
        if (paths is not null)
            ViewModel.SendDroppedFiles(paths);
    }

    private async void OnBrowseFilesClicked(object sender, RoutedEventArgs e)
    {
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        var paths = await FilePickerHelper.PickMultipleFilesAsync(hwnd);
        if (paths is not null)
            ViewModel.SendDroppedFiles(paths);
    }
}
