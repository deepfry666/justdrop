// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Threading.Tasks;
using JustDrop.App.Models;
using JustDrop.App.Services;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;

namespace JustDrop.App.Views;

/// <summary>
/// Modern Windows 11 Acrylic rounded tray context menu replacing legacy Win32 popup menus,
/// with light/dark theme synchronization, Fluent icons, active visibility dot indicator,
/// and graceful Fluent 2 entrance/exit animations.
/// </summary>
public sealed partial class TrayContextMenuWindow : Window
{
    private readonly AppStateStore _store;
    private readonly WindowLifecycleService _windows;
    private readonly Action _exitAction;
    private SolidColorBrush? _statusDotBrush;
    private bool _hasAnimatedIn;
    private bool _actionDispatched;
    private bool _isDismissing;
    private bool _isClosed;

    public TrayContextMenuWindow(
        AppStateStore store,
        WindowLifecycleService windows,
        Action exitAction)
    {
        _store = store;
        _windows = windows;
        _exitAction = exitAction;
        InitializeComponent();

        SystemBackdrop = new DesktopAcrylicBackdrop();
        _store.Theme.RegisterRoot(RootGrid);
        NativeWindowChrome.ConfigureOverlayWindow(this, _store.Theme.IsEffectiveDarkTheme());
        _store.Theme.RegisterWindow(this, isMainWindow: false);

        ApplyStateAndLabels();
        _store.Localization.LanguageChanged += OnLanguageChanged;

        RootGrid.Loaded += OnRootLoaded;
        Activated += OnWindowActivated;
        Closed += OnWindowClosed;
    }

    public async Task DismissGracefullyAsync()
    {
        if (_isDismissing || _isClosed)
            return;

        _isDismissing = true;
        await FluentMotion.AnimateOverlayExitAsync(
            MenuContent,
            _store.Theme.AreAnimationsEnabled,
            slideY: 8f,
            durationMs: 110);
        if (!_isClosed)
        {
            Close();
        }
    }

    private void OnRootLoaded(object sender, RoutedEventArgs e)
    {
        if (!_hasAnimatedIn)
        {
            _hasAnimatedIn = true;
            FluentMotion.AnimateOverlayEnter(
                MenuContent,
                _store.Theme.AreAnimationsEnabled,
                slideY: 10f,
                startScale: 0.96f,
                durationMs: 170);
        }
    }

    private void OnLanguageChanged(object? sender, string locale)
    {
        if (!_isClosed)
            ApplyStateAndLabels();
    }

    private void ApplyStateAndLabels()
    {
        var loc = _store.Localization;

        StatusLabelText.Text = _store.BuildRadioModeLabel();
        var dotColor = ThemeService.ResolveStatusDotColor(_store.IsRadioReady, _store.Theme.IsEffectiveDarkTheme());
        StatusDot.Fill = ThemeService.GetOrUpdateBrush(ref _statusDotBrush, dotColor);

        VisibilitySectionLabel.Text = loc.Get("TrayMenuVisibility");
        var visOff = loc.Get("TrayMenuVisibilityOff");
        var visContacts = loc.Get("TrayMenuVisibilityContacts");
        var visEveryone = loc.Get("TrayMenuVisibilityEveryone");
        VisOffText.Text = visOff;
        VisContactsText.Text = visContacts;
        VisEveryoneText.Text = visEveryone;

        var mode = _store.VisibilityMode;
        VisOffDot.Visibility = mode == ServiceVisibilityMode.Off ? Visibility.Visible : Visibility.Collapsed;
        VisContactsDot.Visibility = mode == ServiceVisibilityMode.ContactsOnly ? Visibility.Visible : Visibility.Collapsed;
        VisEveryoneDot.Visibility = mode == ServiceVisibilityMode.Everyone ? Visibility.Visible : Visibility.Collapsed;

        VisOffText.FontWeight = mode == ServiceVisibilityMode.Off ? FontWeights.SemiBold : FontWeights.Normal;
        VisContactsText.FontWeight = mode == ServiceVisibilityMode.ContactsOnly ? FontWeights.SemiBold : FontWeights.Normal;
        VisEveryoneText.FontWeight = mode == ServiceVisibilityMode.Everyone ? FontWeights.SemiBold : FontWeights.Normal;

        var openMain = loc.Get("TrayMenuOpenMainWindow");
        var openDownloads = loc.Get("TrayMenuOpenDownloads");
        var compat = loc.Get("TrayMenuCompatibility");
        var restoreWifi = loc.Get("TrayMenuRestoreWifi");
        var settings = loc.Get("TrayMenuSettings");
        var exit = loc.Get("TrayMenuExit");

        OpenMainText.Text = openMain;
        OpenDownloadsText.Text = openDownloads;
        CompatibilityText.Text = compat;
        RestoreWifiText.Text = restoreWifi;
        SettingsText.Text = settings;
        ExitText.Text = exit;

        AutomationProperties.SetName(MenuVisOffBtn, visOff);
        AutomationProperties.SetName(MenuVisContactsBtn, visContacts);
        AutomationProperties.SetName(MenuVisEveryoneBtn, visEveryone);
        AutomationProperties.SetName(MenuOpenMainBtn, openMain);
        AutomationProperties.SetName(MenuOpenDownloadsBtn, openDownloads);
        AutomationProperties.SetName(MenuCompatibilityBtn, compat);
        AutomationProperties.SetName(MenuRestoreWifiBtn, restoreWifi);
        AutomationProperties.SetName(MenuSettingsBtn, settings);
        AutomationProperties.SetName(MenuExitBtn, exit);
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated)
        {
            _ = DismissGracefullyAsync();
        }
    }

    private void OnRootKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape)
        {
            e.Handled = true;
            _ = DismissGracefullyAsync();
        }
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        _isClosed = true;
        _isDismissing = true;
        _store.Localization.LanguageChanged -= OnLanguageChanged;
        _store.Theme.UnregisterWindow(this);
    }

    private bool TryBeginMenuAction()
    {
        if (_actionDispatched || _isDismissing || _isClosed)
            return false;
        _actionDispatched = true;
        return true;
    }

    private async void DispatchMenuAsync(Func<Task> action)
    {
        if (!TryBeginMenuAction()) return;
        try
        {
            await DismissGracefullyAsync();
            await action();
        }
        catch
        {
            // Non-fatal tray menu action fault
        }
    }

    private void DispatchMenu(Action action) =>
        DispatchMenuAsync(() =>
        {
            action();
            return Task.CompletedTask;
        });

    private void OnVisOffClicked(object sender, RoutedEventArgs e) =>
        DispatchMenuAsync(() => _store.SetVisibilityAsync(ServiceVisibilityMode.Off));

    private void OnVisContactsClicked(object sender, RoutedEventArgs e) =>
        DispatchMenuAsync(() => _store.SetVisibilityAsync(ServiceVisibilityMode.ContactsOnly));

    private void OnVisEveryoneClicked(object sender, RoutedEventArgs e) =>
        DispatchMenuAsync(() => _store.SetVisibilityAsync(ServiceVisibilityMode.Everyone));

    private void OnOpenMainClicked(object sender, RoutedEventArgs e) =>
        DispatchMenu(() => _windows.ShowMainWindow("Overview"));

    private void OnOpenDownloadsClicked(object sender, RoutedEventArgs e) =>
        DispatchMenu(() => { _store.OpenDownloadsFolder(); });

    private void OnCompatibilityClicked(object sender, RoutedEventArgs e) =>
        DispatchMenu(() => _windows.ShowMainWindow("Compatibility"));

    private void OnRestoreWifiClicked(object sender, RoutedEventArgs e) =>
        DispatchMenuAsync(() => _store.RestoreWifiAsync(emitTrayNotification: true));

    private void OnSettingsClicked(object sender, RoutedEventArgs e) =>
        DispatchMenu(() => _windows.ShowMainWindow("Settings"));

    private void OnExitClicked(object sender, RoutedEventArgs e) =>
        DispatchMenu(_exitAction);
}
