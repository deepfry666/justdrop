// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.Threading.Tasks;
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
    private const double TwoColumnThresholdDip = 780.0;

    public OverviewViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;
    private SolidColorBrush? _dropActiveBgBrush;
    private SolidColorBrush? _dropActiveBorderBrush;
    private bool _suppressToggle;
    private bool _isReleased;
    private bool _animationsPaused;
    private bool _lastHaloActive;
    private bool _lastHaloAnimEnabled;
    private bool _isDialogOpen;
    private bool? _isTwoColumnLayout;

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
            _animationsPaused = false;
            _store = ctx.Item1;
            ViewModel = new OverviewViewModel(ctx.Item1, ctx.Item2);
            ApplyLocalizedText();
            _store.Localization.LanguageChanged += OnLanguageChanged;
            _store.PropertyChanged += OnStorePropertyChanged;
            _store.Theme.ThemeOrMotionChanged += OnThemeOrMotionChanged;
            UpdateStatusHalo(forceRefresh: true);
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        ReleaseResources();
    }

    public void SetAnimationsPaused(bool paused)
    {
        _animationsPaused = paused;
        UpdateStatusHalo(forceRefresh: true);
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
            _store.Theme.ThemeOrMotionChanged -= OnThemeOrMotionChanged;
        }
        ViewModel?.Dispose();
        FluentMotion.StopPulseRing(HeroStatusHalo);
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e) => ReleaseResources();

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        if (_store is not null && !_isReleased)
        {
            ApplyResponsiveLayout(ContentStack.ActualWidth);
            FluentMotion.AnimatePageEntrance(ContentStack, _store.Theme.AreAnimationsEnabled);
            UpdateStatusHalo(forceRefresh: true);
        }
    }

    private void OnLayoutSizeChanged(object sender, SizeChangedEventArgs e)
    {
        ApplyResponsiveLayout(e.NewSize.Width);
    }

    private void ApplyResponsiveLayout(double width)
    {
        if (width <= 1.0)
            return;

        var twoCol = width >= TwoColumnThresholdDip;
        if (_isTwoColumnLayout == twoCol)
            return;
        _isTwoColumnLayout = twoCol;

        if (twoCol)
        {
            LeftColumnDef.Width = new GridLength(1.08, GridUnitType.Star);
            RightColumnDef.Width = new GridLength(0.92, GridUnitType.Star);
            Grid.SetRow(LeftColumnStack, 0);
            Grid.SetColumn(LeftColumnStack, 0);
            Grid.SetColumnSpan(LeftColumnStack, 1);
            Grid.SetRow(RecentTransfersCard, 0);
            Grid.SetColumn(RecentTransfersCard, 1);
            Grid.SetColumnSpan(RecentTransfersCard, 1);
        }
        else
        {
            LeftColumnDef.Width = new GridLength(1, GridUnitType.Star);
            RightColumnDef.Width = new GridLength(0, GridUnitType.Pixel);
            Grid.SetRow(LeftColumnStack, 0);
            Grid.SetColumn(LeftColumnStack, 0);
            Grid.SetColumnSpan(LeftColumnStack, 2);
            Grid.SetRow(RecentTransfersCard, 1);
            Grid.SetColumn(RecentTransfersCard, 0);
            Grid.SetColumnSpan(RecentTransfersCard, 2);
        }
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        if (!_isReleased)
            ApplyLocalizedText();
    }

    private void OnThemeOrMotionChanged(object? sender, EventArgs e)
    {
        if (!_isReleased)
            UpdateStatusHalo(forceRefresh: true);
    }

    private void OnStorePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(AppStateStore.RadioState)
            or nameof(AppStateStore.IsServiceConnected)
            or "")
        {
            UpdateStatusHalo(forceRefresh: false);
        }
    }

    private void UpdateStatusHalo(bool forceRefresh)
    {
        if (_isReleased || !IsLoaded || _store is null || ViewModel is null)
            return;

        var shouldPulse = ViewModel.IsRadioReady && !_animationsPaused;
        var animEnabled = _store.Theme.AreAnimationsEnabled;
        if (forceRefresh || _lastHaloActive != shouldPulse || _lastHaloAnimEnabled != animEnabled)
        {
            _lastHaloActive = shouldPulse;
            _lastHaloAnimEnabled = animEnabled;
            FluentMotion.StartStatusBreathing(HeroStatusHalo, shouldPulse, animEnabled);
        }
    }

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("OverviewTitle.Text");
        PageSubtitleText.Text = loc.Get("OverviewSubtitle.Text");
        OnboardingTitleText.Text = loc.Get("OverviewOnboardingTitle");
        OnboardingDescText.Text = loc.Get("OverviewOnboardingDesc");
        OnboardingEnableBtn.Content = loc.Get("OverviewOnboardingEnableBtn");
        RadioCardTitle.Text = loc.Get("OverviewRadioCardTitle.Text");
        PcieNoticeText.Text = loc.Get("OverviewEnablePcieNotice.Text");
        AuthorizePcieBtn.Content = loc.Get("OverviewAuthorizePcieBtn");
        AuthorizeExperimentalTier3Btn.Content = loc.Get("OverviewAuthorizeExperimentalTier3Btn");
        OpenCompatFromErrorBtn.Content = loc.Get("OverviewOpenCompatBtn");
        MainRadioSwitch.OnContent = loc.Get("SwitchStateOn");
        MainRadioSwitch.OffContent = loc.Get("SwitchStateOff");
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

        AutomationProperties.SetName(OnboardingEnableBtn, loc.Get("OverviewOnboardingEnableBtn"));
        AutomationProperties.SetName(OnboardingDismissBtn, loc.Get("OverviewOnboardingDismissAutomation"));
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
        if (_suppressToggle || _isReleased) return;
        if (sender is ToggleSwitch sw && sw.IsOn != ViewModel.IsAirDropEnabled)
        {
            _suppressToggle = true;
            try
            {
                await ViewModel.ToggleAirDropCommand.ExecuteAsync(sw.IsOn);
            }
            catch
            {
                // Handled via Store.LastError
            }
            finally
            {
                if (!_isReleased)
                {
                    sw.IsOn = ViewModel.IsAirDropEnabled;
                }
                _suppressToggle = false;
            }
        }
    }

    private async void OnVisibilitySelectionRequested(object? sender, string modeName)
    {
        if (_isReleased) return;
        try
        {
            if (string.Equals(modeName, "ContactsOnly", StringComparison.Ordinal) && _store is not null)
            {
                if (!_store.HasContactsOrIdentity)
                {
                    await _store.RefreshIdentityAndContactsAsync();
                    if (_isReleased) return;
                }

                if (!_store.HasContactsOrIdentity)
                {
                    VisibilitySegment.SelectedIndex = ViewModel.SelectedVisibilityIndex;
                    await ShowContactsSetupGuideDialogAsync();
                    return;
                }
            }

            await ViewModel.SetVisibilityCommand.ExecuteAsync(modeName);
            if (!_isReleased)
            {
                VisibilitySegment.SelectedIndex = ViewModel.SelectedVisibilityIndex;
            }
        }
        catch
        {
            if (!_isReleased)
            {
                VisibilitySegment.SelectedIndex = ViewModel.SelectedVisibilityIndex;
            }
        }
    }

    private async Task<bool> ShowConfirmDialogAsync(
        string title,
        string body,
        string primaryButtonText,
        ContentDialogButton defaultButton)
    {
        if (_isDialogOpen || XamlRoot is null)
            return false;

        _isDialogOpen = true;
        try
        {
            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                RequestedTheme = ActualTheme,
                Title = title,
                Content = new TextBlock { Text = body, TextWrapping = TextWrapping.Wrap },
                PrimaryButtonText = primaryButtonText,
                CloseButtonText = ViewModel.Loc.Get("RadarBtnCancel"),
                DefaultButton = defaultButton,
            };
            return await dialog.ShowAsync() == ContentDialogResult.Primary;
        }
        finally
        {
            _isDialogOpen = false;
        }
    }

    private async Task ShowContactsSetupGuideDialogAsync()
    {
        var loc = ViewModel.Loc;
        if (await ShowConfirmDialogAsync(
                loc.Get("ContactsSetupGuideTitle"),
                loc.Get("ContactsSetupGuideBody"),
                loc.Get("ContactsSetupGuideActionBtn"),
                ContentDialogButton.Primary)
            && !_isReleased)
        {
            ViewModel.OpenSettingsCommand.Execute(null);
        }
    }

    private async void OnClearHistoryClicked(object sender, RoutedEventArgs e)
    {
        if (_isReleased || ViewModel.RecentTransfers.Count == 0)
            return;

        var loc = ViewModel.Loc;
        var count = ViewModel.RecentTransfers.Count;
        var body = count == 1
            ? loc.Get("OverviewClearHistoryDialogBodySingle")
            : loc.Format("OverviewClearHistoryDialogBodyFmt", count);

        try
        {
            if (await ShowConfirmDialogAsync(
                    loc.Get("OverviewClearHistoryDialogTitle"),
                    body,
                    loc.Get("OverviewClearHistoryConfirmBtn"),
                    ContentDialogButton.Close)
                && !_isReleased)
            {
                ViewModel.ConfirmClearHistory();
            }
        }
        catch
        {
            // Ignore non-fatal dialog teardown faults
        }
    }

    private void OnNoticeInfoBarClosed(InfoBar sender, InfoBarClosedEventArgs args)
    {
        if (ViewModel is not null)
        {
            ViewModel.NoticeBannerMessage = null;
        }
    }

    private void OnDropZoneDragEnter(object sender, DragEventArgs e)
    {
        if (FilePickerHelper.CanAcceptDragData(e.DataView))
        {
            SetDropZoneHighlight(active: true);
        }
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
        var payload = await FilePickerHelper.ExtractDroppedPayloadAsync(e);
        if (_isReleased) return;
        if (payload.HasFiles && payload.FilePaths is not null)
        {
            ViewModel.SendDroppedFiles(payload.FilePaths);
        }
        else if (payload.HasUrl)
        {
            ViewModel.OpenSendLinkRadar(payload.Url);
        }
    }

    private void SetDropZoneHighlight(bool active)
    {
        var animEnabled = _store?.Theme.AreAnimationsEnabled ?? true;
        FluentMotion.AnimateSpringScale(DropZoneBorder, active ? 1.015f : 1.0f, animEnabled);
        FluentMotion.AnimateSpringScale(DropZoneIconBadge, active ? 1.10f : 1.0f, animEnabled);

        if (active && _store is not null)
        {
            var accent = _store.Theme.ResolveActiveAccentColor();
            var isDark = _store.Theme.IsEffectiveDarkTheme();
            var bgColor = Windows.UI.Color.FromArgb(isDark ? (byte)0x28 : (byte)0x1A, accent.R, accent.G, accent.B);
            DropZoneBorder.Background = ThemeService.GetOrUpdateBrush(ref _dropActiveBgBrush, bgColor);
            DropZoneBorder.BorderBrush = ThemeService.GetOrUpdateBrush(ref _dropActiveBorderBrush, accent);
        }
        else
        {
            // Clear local values so Style ThemeResources remain live across theme & accent hot switches
            DropZoneBorder.ClearValue(Border.BackgroundProperty);
            DropZoneBorder.ClearValue(Border.BorderBrushProperty);
        }
    }

    private void OnRecentTransferClicked(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is TransferHistoryDisplayItem item)
        {
            ViewModel.RevealTransferItem(item.Source);
        }
    }

    private async void OnBrowseFilesClicked(object sender, RoutedEventArgs e)
    {
        if (_isReleased || XamlRoot is null) return;
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        var paths = await FilePickerHelper.PickMultipleFilesAsync(hwnd);
        if (!_isReleased && paths is not null)
            ViewModel.SendDroppedFiles(paths);
    }

    private async void OnBrowseFolderClicked(object sender, RoutedEventArgs e)
    {
        if (_isReleased || XamlRoot is null) return;
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        var folder = await FilePickerHelper.PickSingleFolderAsync(hwnd);
        if (!_isReleased && !string.IsNullOrWhiteSpace(folder))
            ViewModel.SendDroppedFiles(new[] { folder });
    }

    private async void OnSendLinkClicked(object sender, RoutedEventArgs e)
    {
        if (_isReleased) return;
        var clipboardUrl = await FilePickerHelper.TryReadClipboardUrlAsync();
        if (!_isReleased)
            ViewModel.OpenSendLinkRadar(clipboardUrl);
    }
}
