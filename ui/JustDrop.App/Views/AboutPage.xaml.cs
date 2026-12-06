// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class AboutPage : Page
{
    public AboutViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;

    public AboutPage()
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
            ViewModel = new AboutViewModel(ctx.Item1);
            ApplyLocalizedText();
            _store.Localization.LanguageChanged += OnLanguageChanged;
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        if (_store is not null)
        {
            _store.Localization.LanguageChanged -= OnLanguageChanged;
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

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("AboutTitle.Text");
        PageSubtitleText.Text = loc.Get("AboutSubtitle.Text");
        VersionLabel.Text = loc.Get("AboutVersionLabel.Text");
        CheckUpdatesBtn.Content = loc.Get("AboutCheckUpdatesBtn.Content");
        ViewReleaseBtn.Content = loc.Get("AboutUpdateViewReleaseBtn");
        RestoreWifiTitle.Text = loc.Get("AboutRestoreWifiTitle.Text");
        RestoreWifiDesc.Text = loc.Get("AboutRestoreWifiDesc.Text");
        RestoreWifiBtn.Content = loc.Get("AboutRestoreWifiBtn.Content");
        PrivacyTitle.Text = loc.Get("AboutPrivacyTitle.Text");
        PrivacyBody.Text = loc.Get("AboutPrivacyBody.Text");
        LicensesTitle.Text = loc.Get("AboutLicensesTitle.Text");
        LicensesBody.Text = loc.Get("AboutLicensesBody.Text");
        RepoLink.Content = loc.Get("AboutRepoLink.Content");
    }
}
