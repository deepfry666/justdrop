// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Linq;
using System.Threading.Tasks;
using JustDrop.App.Models;
using JustDrop.App.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace JustDrop.App;

/// <summary>
/// Application entry point managing single-instance activation, tray residency,
/// <c>\\.\pipe\JustDrop.Control.v1</c> connectivity, and Explorer <c>ShellSendRequest</c> handoff.
/// </summary>
public partial class App : Application
{
    private ActivationPipeServer? _activationServer;
    private LocalizationService? _localization;
    private ThemeService? _theme;
    private ControlPipeClient? _rpcClient;
    private AppStateStore? _stateStore;
    private WindowLifecycleService? _windowLifecycle;
    private TrayIconService? _trayIcon;
    private DispatcherQueue? _dispatcherQueue;

    public App()
    {
        InitializeComponent();
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        _dispatcherQueue = DispatcherQueue.GetForCurrentThread();
        var cmdArgs = Environment.GetCommandLineArgs().Skip(1).ToArray();
        var coldStartRequest = ActivationPipeServer.TryParseColdStartManifest(cmdArgs);
        var startMinimizedToTray = cmdArgs.Any(a => string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase));

        _activationServer = new ActivationPipeServer();
        if (!_activationServer.TryAcquireSingleInstance())
        {
            // Forward Explorer send request or focus signal to the running primary instance and exit cleanly.
            await ActivationPipeServer.TryForwardToPrimaryInstanceAsync(coldStartRequest);
            Exit();
            return;
        }

        _localization = new LocalizationService();
        _theme = new ThemeService();
        _rpcClient = new ControlPipeClient(_localization);
        _stateStore = new AppStateStore(_rpcClient, _localization, _theme);
        _windowLifecycle = new WindowLifecycleService(_stateStore);
        _trayIcon = new TrayIconService(_stateStore);

        WireTrayEvents();
        WireActivationEvents();

        _trayIcon.Initialize();
        _activationServer.StartListening();
        _stateStore.StartBackgroundMonitoring();

        if (coldStartRequest is { Paths.Count: > 0 })
        {
            _windowLifecycle.ShowSendRadar(coldStartRequest.Paths);
        }
        else if (!startMinimizedToTray)
        {
            _windowLifecycle.ShowMainWindow("Overview");
        }
    }

    private void WireTrayEvents()
    {
        if (_trayIcon is null || _windowLifecycle is null || _stateStore is null)
            return;

        _trayIcon.LeftClicked += (_, anchor) =>
            RunOnUiThread(() => _windowLifecycle.ToggleQuickFlyout(anchor.X, anchor.Y));

        _trayIcon.VisibilitySelected += (_, mode) =>
            RunOnUiThread(() => _ = _stateStore.SetVisibilityAsync(mode));

        _trayIcon.OpenDownloadsRequested += (_, _) =>
            RunOnUiThread(() => _stateStore.OpenDownloadsFolder());

        _trayIcon.OpenCompatibilityRequested += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Compatibility"));

        _trayIcon.RestoreWifiRequested += (_, _) =>
            RunOnUiThread(() => _ = _stateStore.RestoreWifiAsync());

        _trayIcon.OpenSettingsRequested += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Settings"));

        _trayIcon.OpenMainWindowRequested += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Overview"));

        _trayIcon.ExitRequested += (_, _) =>
            RunOnUiThread(ShutdownGracefully);
    }

    private void WireActivationEvents()
    {
        if (_activationServer is null || _windowLifecycle is null)
            return;

        _activationServer.SendRequested += (_, request) =>
            RunOnUiThread(() => _windowLifecycle.ShowSendRadar(request.Paths));

        _activationServer.FocusMainWindowRequested += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Overview"));
    }

    private void RunOnUiThread(Action action)
    {
        if (_dispatcherQueue is not null && !_dispatcherQueue.HasThreadAccess)
        {
            _dispatcherQueue.TryEnqueue(() => action());
        }
        else
        {
            action();
        }
    }

    private void ShutdownGracefully()
    {
        _windowLifecycle?.Dispose();
        _trayIcon?.Dispose();
        _activationServer?.Dispose();
        _stateStore?.Dispose();
        _rpcClient?.Dispose();
        Exit();
    }
}
