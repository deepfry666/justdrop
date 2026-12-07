// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class OverviewPage : Page, IReleasablePage
{
    public OverviewViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;
    private bool _suppressToggle;
    private bool _isReleased;
    private bool _isDialogOpen;

    public OverviewPage()
    {
        InitializeComponent();
        Loaded += OnPageLoaded;
        Unloaded += OnPageUnloaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
            ReleaseResources();
            _isReleased = false;
            _store = ctx.Item1;
            ViewModel = new OverviewViewModel(ctx.Item1, ctx.Item2);
            ApplyLocalizedText();
            _store.Localization.LanguageChanged += OnLanguageChanged;
            _store.PropertyChanged += OnStorePropertyChanged;
            UpdateStatusHalo();
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        ReleaseResources();
    }

    public void ReleaseResources()
    {
        if (_isReleased)
            return;
        _isReleased = true;

        if (_store is not null)
        {
            _store.Localization.LanguageChanged -= OnLanguageChanged;
            _store.PropertyChanged -= OnStorePropertyChanged;
        }
        ViewModel?.Dispose();
        FluentMotion.StopPulseRing(HeroStatusHalo);
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e) => ReleaseResources();

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        if (_store is not null && !_isReleased)
        {
            FluentMotion.AnimatePageEntrance(ContentStack, _store.Theme.AreAnimationsEnabled);
            UpdateStatusHalo();
        }
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        if (!_isReleased)
            ApplyLocalizedText();
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e) => UpdateStatusHalo();

    private void UpdateStatusHalo()
    {
        if (_isReleased || !IsLoaded || _store is null || ViewModel is null)
            return;

        FluentMotion.StartStatusBreathing(
            HeroStatusHalo,
            ViewModel.IsRadioReady,
            _store.Theme.AreAnimationsEnabled);
    }

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("OverviewTitle.Text");
        PageSubtitleText.Text = loc.Get("OverviewSubtitle.Text");
        RadioCardTitle.Text = loc.Get("OverviewRadioCardTitle.Text");
        PcieNoticeText.Text = loc.Get("OverviewEnablePcieNotice.Text");
        AuthorizePcieBtn.Content = loc.Get("OverviewAuthorizePcieBtn");
        AuthorizeExperimentalTier3Btn.Content = loc.Get("OverviewAuthorizeExperimentalTier3Btn");
        OpenCompatFromErrorBtn.Content = loc.Get("OverviewOpenCompatBtn");
        MainRadioSwitch.Header = loc.Get("OverviewAirDropSwitch.Header");
        VisibilityCardTitle.Text = loc.Get("OverviewVisibilityCardTitle.Text");
        VisibilitySegment.OffLabel = loc.Get("VisibilityOff");
        VisibilitySegment.ContactsLabel = loc.Get("VisibilityContactsOnly");
        VisibilitySegment.EveryoneLabel = loc.Get("VisibilityEveryone10Min");
        DropZoneTitle.Text = loc.Get("OverviewDropZoneTitle.Text");
        DropZoneSubtitle.Text = loc.Get("OverviewDropZoneSubtitle.Text");
        BrowseFilesButton.Content = loc.Get("OverviewDropZoneBrowseBtn.Content");
        BrowseFolderButton.Content = loc.Get("OverviewDropZoneFolderBtn.Content");
        SendLinkButton.Content = loc.Get("OverviewDropZoneLinkBtn.Content");
        RecentTitle.Text = loc.Get("OverviewRecentTransfersTitle.Text");
        ClearHistoryButton.Content = loc.Get("OverviewClearHistoryBtn.Content");
        OpenFolderButton.Content = loc.Get("OverviewOpenFolderBtn.Content");
        RecentEmptyText.Text = loc.Get("OverviewRecentTransfersEmpty.Text");

        AutomationProperties.SetName(AuthorizePcieBtn, loc.Get("OverviewAuthorizePcieBtn"));
        AutomationProperties.SetName(AuthorizeExperimentalTier3Btn, loc.Get("OverviewAuthorizeExperimentalTier3Btn"));
        AutomationProperties.SetName(OpenCompatFromErrorBtn, loc.Get("OverviewOpenCompatBtn"));
        AutomationProperties.SetName(MainRadioSwitch, loc.Get("FlyoutToggleAutomation"));
        AutomationProperties.SetName(BrowseFilesButton, loc.Get("OverviewDropZoneBrowseBtn.Content"));
        AutomationProperties.SetName(BrowseFolderButton, loc.Get("OverviewDropZoneFolderBtn.Content"));
        AutomationProperties.SetName(SendLinkButton, loc.Get("OverviewDropZoneLinkBtn.Content"));
        AutomationProperties.SetName(ClearHistoryButton, loc.Get("OverviewClearHistoryBtn.Content"));
        AutomationProperties.SetName(OpenFolderButton, loc.Get("OverviewOpenFolderBtn.Content"));
        AutomationProperties.SetName(RecentTransfersListView, loc.Get("OverviewRecentListAutomation"));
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

    private async void OnVisibilitySelectionRequested(object? sender, string modeName)
    {
        await ViewModel.SetVisibilityCommand.ExecuteAsync(modeName);
    }

    private void OnDropZoneDragEnter(object sender, DragEventArgs e)
    {
        SetDropZoneHighlight(active: true);
    }

    private void OnDropZoneDragOver(object sender, DragEventArgs e) =>
        FilePickerHelper.HandleFileDragOver(e);

    private void OnDropZoneDragLeave(object sender, DragEventArgs e)
    {
        SetDropZoneHighlight(active: false);
    }

    private async void OnDropZoneDrop(object sender, DragEventArgs e)
    {
        SetDropZoneHighlight(active: false);
        var paths = await FilePickerHelper.ExtractDroppedPathsAsync(e);
        if (paths is not null)
            ViewModel.SendDroppedFiles(paths);
    }

    private void SetDropZoneHighlight(bool active)
    {
        var animEnabled = _store?.Theme.AreAnimationsEnabled ?? true;
        FluentMotion.AnimateSpringScale(DropZoneBorder, active ? 1.015f : 1.0f, animEnabled);
        FluentMotion.AnimateSpringScale(DropZoneIconBadge, active ? 1.12f : 1.0f, animEnabled);

        if (_store is not null)
        {
            var accent = _store.Theme.ResolveActiveAccentColor();
            var isDark = _store.Theme.IsEffectiveDarkTheme();
            byte bgAlpha = active ? (isDark ? (byte)0x2A : (byte)0x1C) : (isDark ? (byte)0x12 : (byte)0x08);
            byte borderAlpha = active ? (byte)0xFF : (isDark ? (byte)0x59 : (byte)0x4D);
            DropZoneBorder.Background = new SolidColorBrush(Windows.UI.Color.FromArgb(bgAlpha, accent.R, accent.G, accent.B));
            DropZoneBorder.BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(borderAlpha, accent.R, accent.G, accent.B));
        }
    }

    private void OnRecentTransferClicked(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is TransferHistoryDisplayItem item)
        {
            ViewModel.RevealTransferItem(item.Source);
        }
    }

    private async void OnClearHistoryClicked(object sender, RoutedEventArgs e)
    {
        if (_isDialogOpen || XamlRoot is null || ViewModel.RecentTransfers.Count == 0)
            return;

        _isDialogOpen = true;
        try
        {
            var loc = ViewModel.Loc;
            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                RequestedTheme = ActualTheme,
                Title = loc.Get("OverviewClearHistoryDialogTitle"),
                Content = new TextBlock
                {
                    Text = loc.Format("OverviewClearHistoryDialogBodyFmt", ViewModel.RecentTransfers.Count),
                    TextWrapping = TextWrapping.Wrap,
                },
                PrimaryButtonText = loc.Get("OverviewClearHistoryConfirmBtn"),
                CloseButtonText = loc.Get("TransferBtnCancel"),
                DefaultButton = ContentDialogButton.Close,
            };

            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                ViewModel.ClearHistoryCommand.Execute(null);
            }
        }
        finally
        {
            _isDialogOpen = false;
        }
    }

    private async void OnBrowseFilesClicked(object sender, RoutedEventArgs e)
    {
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        var paths = await FilePickerHelper.PickMultipleFilesAsync(hwnd);
        if (paths is not null)
            ViewModel.SendDroppedFiles(paths);
    }

    private async void OnBrowseFolderClicked(object sender, RoutedEventArgs e)
    {
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        var folder = await FilePickerHelper.PickSingleFolderAsync(hwnd);
        if (!string.IsNullOrWhiteSpace(folder))
            ViewModel.SendDroppedFiles(new[] { folder });
    }

    private async void OnSendLinkClicked(object sender, RoutedEventArgs e)
    {
        var clipboardUrl = await FilePickerHelper.TryReadClipboardUrlAsync();
        ViewModel.OpenSendLinkRadar(clipboardUrl);
    }
}
