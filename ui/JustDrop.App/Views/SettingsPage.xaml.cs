// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using JustDrop.App.Models;
using JustDrop.App.Services;
using JustDrop.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Windows.System;

namespace JustDrop.App.Views;

public sealed partial class SettingsPage : Page, IReleasablePage
{
    public SettingsViewModel ViewModel { get; private set; } = null!;
    private AppStateStore? _store;
    private bool _isReleased;
    private bool _isDialogOpen;

    public SettingsPage()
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
            ViewModel = new SettingsViewModel(ctx.Item1);
            ApplyLocalizedText();
            _store.Localization.LanguageChanged += OnLanguageChanged;
            await ViewModel.RefreshIdentityAsync();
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

    private void ApplyLocalizedText()
    {
        var loc = ViewModel.Loc;
        PageTitleText.Text = loc.Get("SettingsTitle.Text");
        PageSubtitleText.Text = loc.Get("SettingsSubtitle.Text");

        GeneralHeader.Text = loc.Get("SettingsGeneralHeader.Text");
        DeviceNameRow.Title = loc.Get("SettingsDeviceName.Header");
        DeviceNameRow.Description = loc.Get("SettingsDeviceNameDesc.Text");
        DeviceNameTextBox.PlaceholderText = loc.Get("SettingsDeviceNamePlaceholder");
        SaveDeviceNameBtn.Content = loc.Get("SettingsDeviceNameSaveBtn.Content");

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
        AllowExperimentalTier3Row.Title = loc.Get("SettingsAllowExperimentalTier3.Header");
        AllowExperimentalTier3Row.Description = loc.Get("SettingsAllowExperimentalTier3Warning.Text");

        AutoReleaseToggleRow.Title = loc.Get("SettingsAutoRelease.Header");
        AutoReleaseToggleRow.Description = loc.Get("SettingsAutoReleaseDesc.Text");
        AutoReleaseIdleRow.Title = loc.Get("SettingsAutoReleaseIdle.Header");
        AutoReleaseIdleRow.Description = loc.Get("SettingsAutoReleaseIdleDesc.Text");
        Idle1MinItem.Content = loc.Get("SettingsAutoRelease1Min");
        Idle3MinItem.Content = loc.Get("SettingsAutoRelease3Min");
        Idle5MinItem.Content = loc.Get("SettingsAutoRelease5Min");
        Idle10MinItem.Content = loc.Get("SettingsAutoRelease10Min");
        Idle15MinItem.Content = loc.Get("SettingsAutoRelease15Min");
        Idle30MinItem.Content = loc.Get("SettingsAutoRelease30Min");
        Idle60MinItem.Content = loc.Get("SettingsAutoRelease60Min");

        AppleIdHeader.Text = loc.Get("SettingsAppleIdHeader.Text");
        AppleIdStatusRow.Description = loc.Get("SettingsAppleIdPrivacyNote.Text");
        SignInAppleIdBtn.Content = loc.Get("SettingsAppleIdSignInBtn.Content");
        SignOutAppleIdBtn.Content = loc.Get("SettingsAppleIdSignOutBtn.Content");
        AutoAcceptOwnRow.Title = loc.Get("SettingsAutoAcceptOwnDevices.Header");

        ContactsCardTitle.Text = loc.Get("SettingsContactsTitle.Text");
        ContactsCardDesc.Text = loc.Get("SettingsContactsDesc.Text");
        AddContactBtn.Content = loc.Get("SettingsAddContactBtn.Content");
        ContactsEmptyText.Text = loc.Get("SettingsContactsEmpty.Text");

        OwnDevicesCardTitle.Text = loc.Get("SettingsOwnDevicesTitle.Text");
        OwnDevicesCardDesc.Text = loc.Get("SettingsOwnDevicesDesc.Text");
        RegisterOwnDeviceBtn.Content = loc.Get("SettingsRegisterOwnDeviceBtn.Content");
        OwnDevicesEmptyText.Text = loc.Get("SettingsOwnDevicesEmpty.Text");
    }

    private async void OnDeviceNameKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter && ViewModel.CanSaveDeviceName)
        {
            e.Handled = true;
            await ViewModel.SaveDeviceNameAsync();
        }
    }

    private async void OnBrowseSaveDirClicked(object sender, RoutedEventArgs e)
    {
        var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);
        var folderPath = await FilePickerHelper.PickSingleFolderAsync(hwnd);
        if (!string.IsNullOrWhiteSpace(folderPath))
        {
            ViewModel.SaveDirectory = folderPath;
        }
    }

    private async void OnSignInAppleIdClicked(object sender, RoutedEventArgs e)
    {
        if (_isDialogOpen || XamlRoot is null)
            return;

        _isDialogOpen = true;
        try
        {
            var loc = ViewModel.Loc;
            var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);

            var privacyBanner = new InfoBar
            {
                Severity = InfoBarSeverity.Informational,
                IsClosable = false,
                IsOpen = true,
                Message = loc.Get("SettingsAppleIdSignInDpapiNotice"),
            };

            var accountHintBox = new TextBox
            {
                Header = loc.Get("SettingsDialogAccountHintHeader"),
                PlaceholderText = "user@icloud.com",
            };

            var sessionTokenBox = new PasswordBox
            {
                Header = loc.Get("SettingsDialogSessionTokenHeader"),
                PlaceholderText = loc.Get("SettingsDialogSessionTokenPlaceholder"),
            };

            var lifetimeCombo = new ComboBox
            {
                Header = loc.Get("SettingsDialogSessionExpiryHeader"),
                HorizontalAlignment = HorizontalAlignment.Stretch,
            };
            lifetimeCombo.Items.Add(new ComboBoxItem { Content = loc.Get("SettingsDialogExpiry24h"), Tag = 24 });
            lifetimeCombo.Items.Add(new ComboBoxItem { Content = loc.Get("SettingsDialogExpiry72h"), Tag = 72 });
            lifetimeCombo.Items.Add(new ComboBoxItem { Content = loc.Get("SettingsDialogExpiry7d"), Tag = 168 });
            lifetimeCombo.Items.Add(new ComboBoxItem { Content = loc.Get("SettingsDialogExpiry30d"), Tag = 720 });
            lifetimeCombo.SelectedIndex = 0;

            var certPemBox = new TextBox
            {
                Header = loc.Get("SettingsDialogCertPemHeader"),
                PlaceholderText = "-----BEGIN CERTIFICATE-----",
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                Height = 84,
            };
            ScrollViewer.SetVerticalScrollBarVisibility(certPemBox, ScrollBarVisibility.Auto);

            var loadCertBtn = new Button
            {
                Content = loc.Get("SettingsDialogLoadPemBtn"),
                HorizontalAlignment = HorizontalAlignment.Left,
            };
            loadCertBtn.Click += async (_, _) =>
            {
                var text = await FilePickerHelper.PickPemFileTextAsync(hwnd);
                if (!string.IsNullOrWhiteSpace(text))
                    certPemBox.Text = text.Trim();
            };

            var keyPemBox = new TextBox
            {
                Header = loc.Get("SettingsDialogKeyPemHeader"),
                PlaceholderText = "-----BEGIN PRIVATE KEY-----",
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                Height = 84,
            };
            ScrollViewer.SetVerticalScrollBarVisibility(keyPemBox, ScrollBarVisibility.Auto);

            var loadKeyBtn = new Button
            {
                Content = loc.Get("SettingsDialogLoadPemBtn"),
                HorizontalAlignment = HorizontalAlignment.Left,
            };
            loadKeyBtn.Click += async (_, _) =>
            {
                var text = await FilePickerHelper.PickPemFileTextAsync(hwnd);
                if (!string.IsNullOrWhiteSpace(text))
                    keyPemBox.Text = text.Trim();
            };

            var validationText = CreateValidationTextBlock();

            var panel = new StackPanel { Spacing = 10, MinWidth = 420 };
            panel.Children.Add(privacyBanner);
            panel.Children.Add(accountHintBox);
            panel.Children.Add(sessionTokenBox);
            panel.Children.Add(lifetimeCombo);
            panel.Children.Add(certPemBox);
            panel.Children.Add(loadCertBtn);
            panel.Children.Add(keyPemBox);
            panel.Children.Add(loadKeyBtn);
            panel.Children.Add(validationText);

            var scroll = new ScrollViewer
            {
                Content = panel,
                MaxHeight = 460,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = new Thickness(0, 0, 8, 0),
            };

            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                RequestedTheme = ActualTheme,
                Title = loc.Get("SettingsDialogSignInTitle"),
                PrimaryButtonText = loc.Get("SettingsDialogSignInConfirmBtn"),
                CloseButtonText = loc.Get("RadarBtnCancel"),
                DefaultButton = ContentDialogButton.Primary,
                Content = scroll,
            };

            dialog.PrimaryButtonClick += (_, args) =>
            {
                if (string.IsNullOrWhiteSpace(accountHintBox.Text)
                    || string.IsNullOrWhiteSpace(sessionTokenBox.Password)
                    || string.IsNullOrWhiteSpace(certPemBox.Text)
                    || string.IsNullOrWhiteSpace(keyPemBox.Text))
                {
                    args.Cancel = true;
                    validationText.Text = loc.Get("SettingsDialogSignInValidationError");
                    validationText.Visibility = Visibility.Visible;
                }
            };

            var result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary)
                return;

            var expiryHours = lifetimeCombo.SelectedItem is ComboBoxItem { Tag: int hours } ? hours : 24;
            var expiresAtUnix = (ulong)DateTimeOffset.UtcNow.AddHours(expiryHours).ToUnixTimeSeconds();
            var accountHint = accountHintBox.Text.Trim();
            var selfIdentifiers = accountHint.Contains('@', StringComparison.Ordinal)
                ? new List<string> { accountHint }
                : null;

            await ViewModel.SignInIdentityAsync(new SignInIdentityParams
            {
                AccountHint = accountHint,
                SessionToken = sessionTokenBox.Password.Trim(),
                CertPem = certPemBox.Text.Trim(),
                PrivateKeyPem = keyPemBox.Text.Trim(),
                ExpiresAtUnix = expiresAtUnix,
                SelfIdentifiers = selfIdentifiers,
                AutoAcceptOwnDevices = ViewModel.AutoAcceptOwnDevices,
            });
        }
        finally
        {
            _isDialogOpen = false;
        }
    }

    private async void OnAddContactClicked(object sender, RoutedEventArgs e)
    {
        if (_isDialogOpen || XamlRoot is null)
            return;

        _isDialogOpen = true;
        try
        {
            var loc = ViewModel.Loc;

            var labelBox = new TextBox
            {
                Header = loc.Get("SettingsDialogContactLabelHeader"),
                PlaceholderText = loc.Get("SettingsDialogContactLabelPlaceholder"),
            };

            var kindCombo = new ComboBox
            {
                Header = loc.Get("SettingsDialogContactKindHeader"),
                HorizontalAlignment = HorizontalAlignment.Stretch,
            };
            kindCombo.Items.Add(new ComboBoxItem { Content = loc.Get("SettingsContactKindEmail"), Tag = "email" });
            kindCombo.Items.Add(new ComboBoxItem { Content = loc.Get("SettingsContactKindPhone"), Tag = "phone" });
            kindCombo.SelectedIndex = 0;

            var identifierBox = new TextBox
            {
                Header = loc.Get("SettingsDialogContactIdentifierHeader"),
                PlaceholderText = "alice@icloud.com",
            };

            kindCombo.SelectionChanged += (_, _) =>
            {
                var isPhone = kindCombo.SelectedItem is ComboBoxItem { Tag: "phone" };
                identifierBox.PlaceholderText = isPhone ? "+14155550100" : "alice@icloud.com";
            };

            var hashNote = new TextBlock
            {
                Text = loc.Get("SettingsDialogContactHashNote"),
                TextWrapping = TextWrapping.Wrap,
                FontSize = 12,
                Opacity = 0.78,
            };

            var validationText = CreateValidationTextBlock();

            var panel = new StackPanel { Spacing = 10, MinWidth = 360 };
            panel.Children.Add(labelBox);
            panel.Children.Add(kindCombo);
            panel.Children.Add(identifierBox);
            panel.Children.Add(hashNote);
            panel.Children.Add(validationText);

            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                RequestedTheme = ActualTheme,
                Title = loc.Get("SettingsDialogAddContactTitle"),
                PrimaryButtonText = loc.Get("SettingsAddContactBtn.Content"),
                CloseButtonText = loc.Get("RadarBtnCancel"),
                DefaultButton = ContentDialogButton.Primary,
                Content = panel,
            };

            dialog.PrimaryButtonClick += (_, args) =>
            {
                if (string.IsNullOrWhiteSpace(labelBox.Text) || string.IsNullOrWhiteSpace(identifierBox.Text))
                {
                    args.Cancel = true;
                    validationText.Text = loc.Get("SettingsDialogRequiredFieldsError");
                    validationText.Visibility = Visibility.Visible;
                }
            };

            var result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary)
                return;

            var kind = kindCombo.SelectedItem is ComboBoxItem { Tag: string tag } ? tag : "email";
            await ViewModel.AddContactAsync(labelBox.Text.Trim(), identifierBox.Text.Trim(), kind);
        }
        finally
        {
            _isDialogOpen = false;
        }
    }

    private async void OnRemoveContactClicked(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string hashHex } && !string.IsNullOrWhiteSpace(hashHex))
        {
            await ViewModel.RemoveContactAsync(hashHex);
        }
    }

    private async void OnRegisterOwnDeviceClicked(object sender, RoutedEventArgs e)
    {
        if (_isDialogOpen || XamlRoot is null)
            return;

        _isDialogOpen = true;
        try
        {
            var loc = ViewModel.Loc;
            var hwnd = Win32Interop.GetWindowFromWindowId(XamlRoot.ContentIslandEnvironment.AppWindowId);

            var deviceNameBox = new TextBox
            {
                Header = loc.Get("SettingsDialogOwnDeviceNameHeader"),
                PlaceholderText = loc.Get("SettingsDialogOwnDeviceNamePlaceholder"),
            };

            var certPemBox = new TextBox
            {
                Header = loc.Get("SettingsDialogCertPemHeader"),
                PlaceholderText = "-----BEGIN CERTIFICATE-----",
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                Height = 96,
            };
            ScrollViewer.SetVerticalScrollBarVisibility(certPemBox, ScrollBarVisibility.Auto);

            var loadCertBtn = new Button
            {
                Content = loc.Get("SettingsDialogLoadPemBtn"),
                HorizontalAlignment = HorizontalAlignment.Left,
            };
            loadCertBtn.Click += async (_, _) =>
            {
                var text = await FilePickerHelper.PickPemFileTextAsync(hwnd);
                if (!string.IsNullOrWhiteSpace(text))
                    certPemBox.Text = text.Trim();
            };

            var validationText = CreateValidationTextBlock();

            var panel = new StackPanel { Spacing = 10, MinWidth = 380 };
            panel.Children.Add(deviceNameBox);
            panel.Children.Add(certPemBox);
            panel.Children.Add(loadCertBtn);
            panel.Children.Add(validationText);

            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                RequestedTheme = ActualTheme,
                Title = loc.Get("SettingsDialogRegisterOwnDeviceTitle"),
                PrimaryButtonText = loc.Get("SettingsRegisterOwnDeviceBtn.Content"),
                CloseButtonText = loc.Get("RadarBtnCancel"),
                DefaultButton = ContentDialogButton.Primary,
                Content = panel,
            };

            dialog.PrimaryButtonClick += (_, args) =>
            {
                if (string.IsNullOrWhiteSpace(deviceNameBox.Text) || string.IsNullOrWhiteSpace(certPemBox.Text))
                {
                    args.Cancel = true;
                    validationText.Text = loc.Get("SettingsDialogRequiredFieldsError");
                    validationText.Visibility = Visibility.Visible;
                }
            };

            var result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary)
                return;

            await ViewModel.RegisterOwnDeviceAsync(deviceNameBox.Text.Trim(), certPemBox.Text.Trim());
        }
        finally
        {
            _isDialogOpen = false;
        }
    }

    private async void OnRemoveOwnDeviceClicked(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string fingerprint } && !string.IsNullOrWhiteSpace(fingerprint))
        {
            await ViewModel.RemoveOwnDeviceAsync(fingerprint);
        }
    }

    private TextBlock CreateValidationTextBlock()
    {
        var isDark = _store?.Theme.IsEffectiveDarkTheme() == true;
        var color = isDark
            ? Windows.UI.Color.FromArgb(0xFF, 0xFF, 0x69, 0x61)
            : Windows.UI.Color.FromArgb(0xFF, 0xBE, 0x12, 0x3C);

        return new TextBlock
        {
            Visibility = Visibility.Collapsed,
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12,
            Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(color),
        };
    }
}
