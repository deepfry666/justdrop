// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.ComponentModel;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class CompatibilityPage : Page
{
    public CompatibilityViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;

    public CompatibilityPage()
    {
        InitializeComponent();
        Loaded += OnPageLoaded;
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
            _store = ctx.Item1;
            ViewModel = new CompatibilityViewModel(ctx.Item1);
            ApplyLocalizedText();
            _store.Localization.LanguageChanged += OnLanguageChanged;
            ViewModel.PropertyChanged += OnViewModelPropertyChanged;
            await ViewModel.RefreshDiagnosticsAsync();
            UpdateVerdictVisuals(popBadge: true);
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        if (_store is not null)
        {
            _store.Localization.LanguageChanged -= OnLanguageChanged;
        }
        if (ViewModel is not null)
        {
            ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            ViewModel.Dispose();
        }
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            FluentMotion.AnimatePageEntrance(ContentStack, _store.Theme.AreAnimationsEnabled);
        }
    }

    private void OnLanguageChanged(object? sender, string locale) => ApplyLocalizedText();

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(CompatibilityViewModel.IsVerdictReady)
            or nameof(CompatibilityViewModel.IsVerdictWarning)
            or nameof(CompatibilityViewModel.IsVerdictError))
        {
            UpdateVerdictVisuals(popBadge: false);
        }
    }

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("CompatTitle.Text");
        PageSubtitleText.Text = loc.Get("CompatSubtitle.Text");
        RefreshBtn.Content = loc.Get("CompatRefreshBtn.Content");
        ExportBtn.Content = loc.Get("CompatExportBtn.Content");
        VerdictTitle.Text = loc.Get("CompatVerdictTitle.Text");
        AdaptersTitle.Text = loc.Get("CompatAdaptersTitle.Text");
        BleTitle.Text = loc.Get("CompatBleTitle.Text");
        GuidanceTitle.Text = loc.Get("CompatGuidanceTitle.Text");
        RecommendedUsbTitle.Text = loc.Get("CompatRecommendedUsbTitle.Text");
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

        VerdictIcon.Foreground = new SolidColorBrush(fg);
        VerdictIconBadge.Background = new SolidColorBrush(
            Windows.UI.Color.FromArgb(isDark ? (byte)0x26 : (byte)0x1A, fg.R, fg.G, fg.B));

        if (popBadge)
        {
            FluentMotion.AnimateSpringPop(VerdictIconBadge, _store.Theme.AreAnimationsEnabled, startScale: 0.78f);
        }
    }
}
