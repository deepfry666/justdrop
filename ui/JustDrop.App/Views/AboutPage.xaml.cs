// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace JustDrop.App.Views;

public sealed partial class AboutPage : Page, IReleasablePage
{
    public AboutViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;
    private bool _isReleased;

    public AboutPage()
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
            ViewModel = new AboutViewModel(ctx.Item1, ctx.Item2.RequestExitApplication);
            ApplyLocalizedText();
            _store.Localization.LanguageChanged += OnLanguageChanged;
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
        }
        ViewModel?.Dispose();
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

    private void OnUpdateErrorInfoBarClosed(InfoBar sender, InfoBarClosedEventArgs args) =>
        ViewModel.ClearUpdateError();

    private void OnActionWarningInfoBarClosed(InfoBar sender, InfoBarClosedEventArgs args) =>
        ViewModel.ClearActionWarning();

    private void OnActionFeedbackInfoBarClosed(InfoBar sender, InfoBarClosedEventArgs args) =>
        ViewModel.ClearActionFeedback();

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

        AutomationProperties.SetName(CheckUpdatesBtn, loc.Get("AboutCheckUpdatesBtn.Content"));
        AutomationProperties.SetName(CheckingUpdatesProgressBar, loc.Get("AboutCheckingUpdatesAutomation"));
        AutomationProperties.SetName(DownloadProgressBar, loc.Get("AboutDownloadProgressAutomation"));
        AutomationProperties.SetName(ViewReleaseBtn, loc.Get("AboutUpdateViewReleaseBtn"));
        AutomationProperties.SetName(RestoreWifiBtn, loc.Get("AboutRestoreWifiBtn.Content"));
        AutomationProperties.SetName(RepoLink, loc.Get("AboutRepoLink.Content"));
    }
}
