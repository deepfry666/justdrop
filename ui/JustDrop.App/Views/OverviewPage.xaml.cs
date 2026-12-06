// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class OverviewPage : Page
{
    public OverviewViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;
    private bool _suppressToggle;

    public OverviewPage()
    {
        InitializeComponent();
        Loaded += OnPageLoaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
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
        if (_store is not null)
        {
            _store.Localization.LanguageChanged -= OnLanguageChanged;
            _store.PropertyChanged -= OnStorePropertyChanged;
        }
        FluentMotion.StopPulseRing(HeroStatusHalo);
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            FluentMotion.AnimatePageEntrance(ContentStack, _store.Theme.AreAnimationsEnabled);
            UpdateStatusHalo();
        }
    }

    private void OnLanguageChanged(object? sender, string locale) => ApplyLocalizedText();

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e) => UpdateStatusHalo();

    private void UpdateStatusHalo()
    {
        if (_store is null || ViewModel is null)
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
        OpenCompatFromErrorBtn.Content = loc.Get("OverviewOpenCompatBtn");
        MainRadioSwitch.Header = loc.Get("OverviewAirDropSwitch.Header");
        VisibilityCardTitle.Text = loc.Get("OverviewVisibilityCardTitle.Text");
        VisibilitySegment.OffLabel = loc.Get("VisibilityOff");
        VisibilitySegment.ContactsLabel = loc.Get("VisibilityContactsOnly");
        VisibilitySegment.EveryoneLabel = loc.Get("VisibilityEveryone10Min");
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
        if (e.ClickedItem is TransferHistoryItem item)
        {
            ViewModel.RevealTransferFile(item);
        }
    }

    private async void OnBrowseFilesClicked(object sender, RoutedEventArgs e)
    {
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        var paths = await FilePickerHelper.PickMultipleFilesAsync(hwnd);
        if (paths is not null)
            ViewModel.SendDroppedFiles(paths);
    }
}
