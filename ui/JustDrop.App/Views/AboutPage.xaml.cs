// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class AboutPage : Page
{
    public AboutViewModel ViewModel { get; private set; } = null!;

    public AboutPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
            ViewModel = new AboutViewModel(ctx.Item1);
            ApplyLocalizedText();
            ctx.Item1.Localization.LanguageChanged += (_, _) => ApplyLocalizedText();
        }
    }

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
