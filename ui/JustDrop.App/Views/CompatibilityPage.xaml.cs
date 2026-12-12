// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class CompatibilityPage : Page, IReleasablePage
{
    private static readonly TimeSpan DiagnosticsCacheTtl = TimeSpan.FromSeconds(30);

    public CompatibilityViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;
    private SolidColorBrush? _verdictFgBrush;
    private SolidColorBrush? _verdictBgBrush;
    private bool _isReleased;

    public CompatibilityPage()
    {
        InitializeComponent();
        Loaded += OnPageLoaded;
        Unloaded += OnPageUnloaded;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
            ReleaseResources();
            _isReleased = false;
            _store = ctx.Item1;
            ViewModel = new CompatibilityViewModel(ctx.Item1);
            ApplyLocalizedText();
            _store.Localization.LanguageChanged += OnLanguageChanged;
            _store.Theme.ThemeOrMotionChanged += OnThemeOrMotionChanged;
            ViewModel.PropertyChanged += OnViewModelPropertyChanged;

            if (ViewModel.HasReport)
            {
                UpdateVerdictVisuals(popBadge: false);
            }

            // Reuse fresh cached diagnostics (< 30s, matching locale & Tier3 policy) on tab switches
            // instead of running a cold hardware probe every time the user visits Compatibility.
            if (_store.HasFreshDiagnostics(DiagnosticsCacheTtl, _store.Settings.AllowExperimentalTier3))
            {
                return;
            }

            try
            {
                await ViewModel.RefreshDiagnosticsAsync();
                if (!_isReleased)
                {
                    UpdateVerdictVisuals(popBadge: true);
                }
            }
            catch
            {
                // Keep page alive on transient navigation/RPC faults
            }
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
            _store.Theme.ThemeOrMotionChanged -= OnThemeOrMotionChanged;
        }
        if (ViewModel is not null)
        {
            ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            ViewModel.Dispose();
        }
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e) => ReleaseResources();

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        if (_store is not null && !_isReleased)
        {
            FluentMotion.AnimatePageEntrance(ContentStack, _store.Theme.AreAnimationsEnabled);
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
            UpdateVerdictVisuals(popBadge: false);
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_isReleased)
            return;
        if (e.PropertyName is nameof(CompatibilityViewModel.IsVerdictReady)
            or nameof(CompatibilityViewModel.IsVerdictWarning)
            or nameof(CompatibilityViewModel.IsVerdictError))
        {
            UpdateVerdictVisuals(popBadge: false);
        }
    }

    private void OnExportInfoBarClosed(InfoBar sender, InfoBarClosedEventArgs args)
    {
        ViewModel?.ClearExportFeedback();
    }

    private void OnBleActionInfoBarClosed(InfoBar sender, InfoBarClosedEventArgs args)
    {
        ViewModel?.ClearBleActionFeedback();
    }

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("CompatTitle.Text");
        PageSubtitleText.Text = loc.Get("CompatSubtitle.Text");
        RefreshBtn.Content = loc.Get("CompatRefreshBtn.Content");
        ExportBtn.Content = loc.Get("CompatExportBtn.Content");
        OpenExportFolderBtn.Content = loc.Get("CompatOpenExportFolderBtn");
        VerdictTitle.Text = loc.Get("CompatVerdictTitle.Text");
        StartBluetoothServiceTopBtn.Content = loc.Get("CompatStartBluetoothServiceBtn");
        StartBluetoothServiceCardBtn.Content = loc.Get("CompatStartBluetoothServiceBtn");
        OpenBluetoothSettingsTopBtn.Content = loc.Get("CompatOpenBluetoothSettingsBtn");
        OpenBluetoothSettingsCardBtn.Content = loc.Get("CompatOpenBluetoothSettingsBtn");
        ExperimentalTier3ToggleLabel.Text = loc.Get("CompatExperimentalTier3ToggleLabel.Text");
        CapabilitySummaryHeading.Text = loc.Get("CompatCapabilitySummaryHeading.Text");
        CapabilityReceiveLabel.Text = loc.Get("CompatCapabilityReceiveLabel.Text");
        CapabilitySendLabel.Text = loc.Get("CompatCapabilitySendLabel.Text");
        WifiSummaryHeading.Text = loc.Get("CompatWifiSummaryTitle");
        BleTitle.Text = loc.Get("CompatBleTitle.Text");
        GuidanceTitle.Text = loc.Get("CompatGuidanceTitle.Text");
        HardwareDetailsHeaderText.Text = loc.Get("CompatHardwareDetailsTitle");
        AdaptersTitle.Text = loc.Get("CompatAdaptersTitle.Text");
        AdaptersEmptyText.Text = loc.Get("CompatAdaptersEmptyText");
        RecommendedUsbTitle.Text = loc.Get("CompatRecommendedUsbTitle.Text");
        OfflineEmptyTitle.Text = loc.Get("CompatOfflineEmptyTitle");
        OfflineEmptyDesc.Text = loc.Get("CompatOfflineEmptyDesc");
        OfflineRetryBtn.Content = loc.Get("CompatRefreshBtn.Content");

        AutomationProperties.SetName(RefreshBtn, loc.Get("CompatRefreshBtn.Content"));
        AutomationProperties.SetName(ExportBtn, loc.Get("CompatExportBtn.Content"));
        AutomationProperties.SetName(OpenExportFolderBtn, loc.Get("CompatOpenExportFolderBtn"));
        AutomationProperties.SetName(DiagnosticsProgressBar, loc.Get("CompatProgressAutomation"));
        AutomationProperties.SetName(StartBluetoothServiceTopBtn, loc.Get("CompatStartBluetoothServiceBtn"));
        AutomationProperties.SetName(StartBluetoothServiceCardBtn, loc.Get("CompatStartBluetoothServiceBtn"));
        AutomationProperties.SetName(OpenBluetoothSettingsTopBtn, loc.Get("CompatOpenBluetoothSettingsBtn"));
        AutomationProperties.SetName(OpenBluetoothSettingsCardBtn, loc.Get("CompatOpenBluetoothSettingsBtn"));
        AutomationProperties.SetName(CompatExperimentalTier3Toggle, loc.Get("CompatExperimentalTier3ToggleLabel.Text"));
        AutomationProperties.SetName(OfflineRetryBtn, loc.Get("CompatRefreshBtn.Content"));
        AutomationProperties.SetName(HardwareDetailsExpander, loc.Get("CompatHardwareDetailsTitle"));
    }

    private void UpdateVerdictVisuals(bool popBadge)
    {
        if (_store is null || ViewModel is null)
            return;

        var isDark = _store.Theme.IsEffectiveDarkTheme();
        Windows.UI.Color fg;
        if (ViewModel.IsVerdictReady)
        {
            fg = isDark
                ? Windows.UI.Color.FromArgb(0xFF, 0x30, 0xD1, 0x58)
                : Windows.UI.Color.FromArgb(0xFF, 0x15, 0x80, 0x3D);
        }
        else if (ViewModel.IsVerdictWarning)
        {
            fg = isDark
                ? Windows.UI.Color.FromArgb(0xFF, 0xFF, 0xB3, 0x40)
                : Windows.UI.Color.FromArgb(0xFF, 0xB4, 0x53, 0x09);
        }
        else
        {
            fg = isDark
                ? Windows.UI.Color.FromArgb(0xFF, 0xFF, 0x69, 0x61)
                : Windows.UI.Color.FromArgb(0xFF, 0xBE, 0x12, 0x3C);
        }

        var bg = Windows.UI.Color.FromArgb(isDark ? (byte)0x26 : (byte)0x1A, fg.R, fg.G, fg.B);
        VerdictIcon.Foreground = ThemeService.GetOrUpdateBrush(ref _verdictFgBrush, fg);
        VerdictIconBadge.Background = ThemeService.GetOrUpdateBrush(ref _verdictBgBrush, bg);

        if (popBadge)
        {
            FluentMotion.AnimateSpringPop(VerdictIconBadge, _store.Theme.AreAnimationsEnabled, startScale: 0.78f);
        }
    }
}
