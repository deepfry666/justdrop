// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class CompatibilityPage : Page
{
    public CompatibilityViewModel ViewModel { get; private set; } = null!;

    public CompatibilityPage()
    {
        InitializeComponent();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
            ViewModel = new CompatibilityViewModel(ctx.Item1);
            ApplyLocalizedText();
            ctx.Item1.Localization.LanguageChanged += (_, _) => ApplyLocalizedText();
            await ViewModel.RefreshDiagnosticsAsync();
            UpdateBleMetricLabels();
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
        UpdateBleMetricLabels();
    }

    private void UpdateBleMetricLabels()
    {
        var loc = ViewModel.Loc;
        BlePeripheralText.Text = $"{loc.Get("CompatBlePeripheralLabel")}: {ViewModel.BlePeripheralText}";
        BleOffloadText.Text = $"{loc.Get("CompatBleOffloadLabel")}: {ViewModel.BleOffloadText}";
    }
}
