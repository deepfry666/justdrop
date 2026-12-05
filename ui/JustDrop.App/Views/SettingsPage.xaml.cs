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

    public SettingsPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is ValueTuple<AppStateStore, WindowLifecycleService> ctx)
        {
            ViewModel = new SettingsViewModel(ctx.Item1);
            ApplyLocalizedText();
            ctx.Item1.Localization.LanguageChanged += (_, _) => ApplyLocalizedText();
        }
    }

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("SettingsTitle.Text");
        PageSubtitleText.Text = loc.Get("SettingsSubtitle.Text");
        GeneralHeader.Text = loc.Get("SettingsGeneralHeader.Text");
        AutoStartToggle.Header = loc.Get("SettingsAutoStart.Header");
        AutoStartDesc.Text = loc.Get("SettingsAutoStartDesc.Text");
        SaveDirBox.Header = loc.Get("SettingsSaveDir.Header");
        BrowseDirButton.Content = loc.Get("SettingsBrowseBtn.Content");
        AutoOpenToggle.Header = loc.Get("SettingsAutoOpenFolder.Header");
        AutoCopyImageToggle.Header = loc.Get("SettingsAutoCopyImage.Header");
        CompactCapsuleToggle.Header = loc.Get("SettingsCompactCapsule.Header");

        AppearanceHeader.Text = loc.Get("SettingsAppearanceHeader.Text");
        ThemeCombo.Header = loc.Get("SettingsTheme.Header");
        ThemeSystemItem.Content = loc.Get("SettingsThemeSystem");
        ThemeLightItem.Content = loc.Get("SettingsThemeLight");
        ThemeDarkItem.Content = loc.Get("SettingsThemeDark");

        AccentCombo.Header = loc.Get("SettingsAccent.Header");
        AccentBrandItem.Content = loc.Get("SettingsAccentBrand");
        AccentSystemItem.Content = loc.Get("SettingsAccentSystem");

        LanguageCombo.Header = loc.Get("SettingsLanguage.Header");
        LangSystemItem.Content = loc.Get("SettingsLangSystem");
        LangZhCnItem.Content = loc.Get("SettingsLangZhCn");
        LangEnUsItem.Content = loc.Get("SettingsLangEnUs");

        CardCornerCombo.Header = loc.Get("SettingsCardCorner.Header");
        CornerBottomRightItem.Content = loc.Get("SettingsCornerBottomRight");
        CornerBottomLeftItem.Content = loc.Get("SettingsCornerBottomLeft");
        CornerTopRightItem.Content = loc.Get("SettingsCornerTopRight");
        CornerTopLeftItem.Content = loc.Get("SettingsCornerTopLeft");

        ReceivingHeader.Text = loc.Get("SettingsReceivingHeader.Text");
        DefaultVisCombo.Header = loc.Get("SettingsDefaultVisibility.Header");
        DefVisOffItem.Content = loc.Get("VisibilityOff");
        DefVisContactsItem.Content = loc.Get("VisibilityContactsOnly");
        DefVisEveryoneItem.Content = loc.Get("VisibilityEveryone10Min");

        AllowPcieToggle.Header = loc.Get("SettingsAllowPcie.Header");
        AllowPcieWarning.Text = loc.Get("SettingsAllowPcieWarning.Text");

        AppleIdHeader.Text = loc.Get("SettingsAppleIdHeader.Text");
        AppleIdPrivacyNote.Text = loc.Get("SettingsAppleIdPrivacyNote.Text");
        AutoAcceptOwnToggle.Header = loc.Get("SettingsAutoAcceptOwnDevices.Header");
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
