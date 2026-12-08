// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Threading.Tasks;
using JustDrop.App.Models;
using JustDrop.App.Services;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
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
        var isReady = _store.IsRadioReady;
        var isDark = _store.Theme.IsEffectiveDarkTheme();
        var dotColor = isReady
            ? (isDark ? Windows.UI.Color.FromArgb(0xFF, 0x30, 0xD1, 0x58) : Windows.UI.Color.FromArgb(0xFF, 0x15, 0x80, 0x3D))
            : (isDark ? Windows.UI.Color.FromArgb(0xFF, 0x9C, 0xA3, 0xAF) : Windows.UI.Color.FromArgb(0xFF, 0x64, 0x74, 0x8B));
        StatusDot.Fill = new SolidColorBrush(dotColor);

        VisibilitySectionLabel.Text = loc.Get("TrayMenuVisibility");
        VisOffText.Text = loc.Get("TrayMenuVisibilityOff");
        VisContactsText.Text = loc.Get("TrayMenuVisibilityContacts");
        VisEveryoneText.Text = loc.Get("TrayMenuVisibilityEveryone");

        var mode = _store.VisibilityMode;
        VisOffDot.Visibility = mode == ServiceVisibilityMode.Off ? Visibility.Visible : Visibility.Collapsed;
        VisContactsDot.Visibility = mode == ServiceVisibilityMode.ContactsOnly ? Visibility.Visible : Visibility.Collapsed;
        VisEveryoneDot.Visibility = mode == ServiceVisibilityMode.Everyone ? Visibility.Visible : Visibility.Collapsed;

        VisOffText.FontWeight = mode == ServiceVisibilityMode.Off ? FontWeights.SemiBold : FontWeights.Normal;
        VisContactsText.FontWeight = mode == ServiceVisibilityMode.ContactsOnly ? FontWeights.SemiBold : FontWeights.Normal;
        VisEveryoneText.FontWeight = mode == ServiceVisibilityMode.Everyone ? FontWeights.SemiBold : FontWeights.Normal;

        OpenMainText.Text = loc.Get("TrayMenuOpenMainWindow");
        OpenDownloadsText.Text = loc.Get("TrayMenuOpenDownloads");
        CompatibilityText.Text = loc.Get("TrayMenuCompatibility");
        RestoreWifiText.Text = loc.Get("TrayMenuRestoreWifi");
        SettingsText.Text = loc.Get("TrayMenuSettings");
        ExitText.Text = loc.Get("TrayMenuExit");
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

    private async void OnVisOffClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        await _store.SetVisibilityAsync(ServiceVisibilityMode.Off);
    }

    private async void OnVisContactsClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        await _store.SetVisibilityAsync(ServiceVisibilityMode.ContactsOnly);
    }

    private async void OnVisEveryoneClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        await _store.SetVisibilityAsync(ServiceVisibilityMode.Everyone);
    }

    private async void OnOpenMainClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        _windows.ShowMainWindow("Overview");
    }

    private async void OnOpenDownloadsClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        _store.OpenDownloadsFolder();
    }

    private async void OnCompatibilityClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        _windows.ShowMainWindow("Compatibility");
    }

    private async void OnRestoreWifiClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        await _store.RestoreWifiAsync(emitTrayNotification: true);
    }

    private async void OnSettingsClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        _windows.ShowMainWindow("Settings");
    }

    private async void OnExitClicked(object sender, RoutedEventArgs e)
    {
        if (!TryBeginMenuAction()) return;
        await DismissGracefullyAsync();
        _exitAction();
    }
}
