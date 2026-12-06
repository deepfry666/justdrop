// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace JustDrop.App.Views;

public sealed partial class SettingsPage : Page
{
    public SettingsViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;

    public SettingsPage()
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
            ViewModel = new SettingsViewModel(ctx.Item1);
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
        PageTitleText.Text = loc.Get("SettingsTitle.Text");
        PageSubtitleText.Text = loc.Get("SettingsSubtitle.Text");

        GeneralHeader.Text = loc.Get("SettingsGeneralHeader.Text");
        AutoStartRow.Title = loc.Get("SettingsAutoStart.Header");
        AutoStartRow.Description = loc.Get("SettingsAutoStartDesc.Text");
        SaveDirRow.Title = loc.Get("SettingsSaveDir.Header");
        BrowseDirButton.Content = loc.Get("SettingsBrowseBtn.Content");
        AutoOpenRow.Title = loc.Get("SettingsAutoOpenFolder.Header");
        AutoCopyImageRow.Title = loc.Get("SettingsAutoCopyImage.Header");
        CompactCapsuleRow.Title = loc.Get("SettingsCompactCapsule.Header");

        AppearanceHeader.Text = loc.Get("SettingsAppearanceHeader.Text");
        ThemeRow.Title = loc.Get("SettingsTheme.Header");
        ThemeSystemItem.Content = loc.Get("SettingsThemeSystem");
        ThemeLightItem.Content = loc.Get("SettingsThemeLight");
        ThemeDarkItem.Content = loc.Get("SettingsThemeDark");

        AccentRow.Title = loc.Get("SettingsAccent.Header");
        AccentBrandItem.Content = loc.Get("SettingsAccentBrand");
        AccentSystemItem.Content = loc.Get("SettingsAccentSystem");

        LanguageRow.Title = loc.Get("SettingsLanguage.Header");
        LangSystemItem.Content = loc.Get("SettingsLangSystem");
        LangZhCnItem.Content = loc.Get("SettingsLangZhCn");
        LangEnUsItem.Content = loc.Get("SettingsLangEnUs");

        CardCornerRow.Title = loc.Get("SettingsCardCorner.Header");
        CornerBottomRightItem.Content = loc.Get("SettingsCornerBottomRight");
        CornerBottomLeftItem.Content = loc.Get("SettingsCornerBottomLeft");
        CornerTopRightItem.Content = loc.Get("SettingsCornerTopRight");
        CornerTopLeftItem.Content = loc.Get("SettingsCornerTopLeft");

        ReceivingHeader.Text = loc.Get("SettingsReceivingHeader.Text");
        DefaultVisRow.Title = loc.Get("SettingsDefaultVisibility.Header");
        DefVisOffItem.Content = loc.Get("VisibilityOff");
        DefVisContactsItem.Content = loc.Get("VisibilityContactsOnly");
        DefVisEveryoneItem.Content = loc.Get("VisibilityEveryone10Min");

        AllowPcieRow.Title = loc.Get("SettingsAllowPcie.Header");
        AllowPcieRow.Description = loc.Get("SettingsAllowPcieWarning.Text");

        AppleIdHeader.Text = loc.Get("SettingsAppleIdHeader.Text");
        AppleIdStatusRow.Description = loc.Get("SettingsAppleIdPrivacyNote.Text");
        AutoAcceptOwnRow.Title = loc.Get("SettingsAutoAcceptOwnDevices.Header");
        SignOutAppleIdBtn.Content = loc.Get("SettingsAppleIdSignOutBtn.Content");
    }

    private async void OnBrowseSaveDirClicked(object sender, RoutedEventArgs e)
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        InitializeWithWindow.Initialize(picker, hwnd);

        var folder = await picker.PickSingleFolderAsync();
        if (folder is not null && !string.IsNullOrWhiteSpace(folder.Path))
        {
            ViewModel.SaveDirectory = folder.Path;
        }
    }
}
