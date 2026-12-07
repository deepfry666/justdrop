// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Linq;
using JustDrop.App.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace JustDrop.App;

/// <summary>
/// Application entry point managing single-instance activation, tray residency (including
/// hidden <see cref="Views.MainWindow"/> keep-alive for <c>--tray</c> silent launches),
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
    private bool _isShuttingDown;

    public App()
    {
        InitializeComponent();
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        _dispatcherQueue = DispatcherQueue.GetForCurrentThread();
        var cmdArgs = Environment.GetCommandLineArgs().Skip(1).ToArray();
        var coldStartRequest = ActivationPipeServer.TryParseColdStartManifest(cmdArgs, out var manifestPath);
        var startMinimizedToTray = cmdArgs.Any(a => string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase));

        _activationServer = new ActivationPipeServer();
        if (!_activationServer.TryAcquireSingleInstance())
        {
            // Forward Explorer send request or focus signal to the running primary instance.
            // Only delete the temp manifest after forwarding is confirmed so no send request is ever lost.
            var forwarded = await ActivationPipeServer.TryForwardToPrimaryInstanceAsync(coldStartRequest);
            if (forwarded && !string.IsNullOrWhiteSpace(manifestPath))
            {
                ActivationPipeServer.TryDeleteTempManifest(manifestPath);
            }
            Exit();
            return;
        }

        _localization = new LocalizationService();
        _theme = new ThemeService();
        _rpcClient = new ControlPipeClient(_localization);
        _stateStore = new AppStateStore(_rpcClient, _localization, _theme);
        _windowLifecycle = new WindowLifecycleService(_stateStore, ShutdownGracefully);
        _trayIcon = new TrayIconService(_stateStore);

        WireTrayAndStoreEvents();
        WireActivationEvents();

        _trayIcon.Initialize();
        _activationServer.StartListening();
        _stateStore.StartBackgroundMonitoring();

        // Always keep a hidden MainWindow host alive so WinUI 3 never terminates the message loop
        // in --tray startup or when overlay windows close.
        _windowLifecycle.EnsureHiddenMainWindowHost();

        if (coldStartRequest is { Paths.Count: > 0 })
        {
            ActivationPipeServer.TryDeleteTempManifest(manifestPath);
            _windowLifecycle.ShowSendRadar(coldStartRequest.Paths);
        }
        else
        {
            ActivationPipeServer.TryDeleteTempManifest(manifestPath);
            if (!startMinimizedToTray)
            {
                _windowLifecycle.ShowMainWindow("Overview");
            }
        }
    }

    private void WireTrayAndStoreEvents()
    {
        if (_trayIcon is null || _windowLifecycle is null || _stateStore is null)
            return;

        _trayIcon.LeftClicked += (_, anchor) =>
            RunOnUiThread(() => _windowLifecycle.ToggleQuickFlyout(anchor.X, anchor.Y));

        _trayIcon.DoubleClicked += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Overview"));

        _trayIcon.ContextMenuRequested += (_, anchor) =>
            RunOnUiThread(() => _windowLifecycle.ShowTrayContextMenu(anchor.X, anchor.Y));

        _trayIcon.ExitRequested += (_, _) =>
            RunOnUiThread(ShutdownGracefully);

        _stateStore.UserNotificationRequested += (_, note) =>
            RunOnUiThread(() => _trayIcon.ShowBalloonNotification(note.Title, note.Message, note.IsError));

        _stateStore.ContactsSetupRequired += (_, _) =>
            RunOnUiThread(() =>
            {
                var loc = _stateStore.Localization;
                _trayIcon.ShowBalloonNotification(
                    loc.Get("ContactsSetupGuideTitle"),
                    loc.Get("ContactsSetupGuideBody"),
                    isError: false);
                _windowLifecycle.ShowMainWindow("Settings");
            });

        _windowLifecycle.MainWindowExitedApplication += (_, _) =>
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

    /// <summary>
    /// Requests a clean, UI-thread-marshalled application shutdown from anywhere in the app
    /// (e.g., after launching a verified silent upgrade installer), ensuring the tray icon is
    /// removed immediately and main window geometry is saved before exiting.
    /// </summary>
    public static void RequestGracefulShutdown()
    {
        if (Current is App app)
        {
            app.RunOnUiThread(app.ShutdownGracefully);
        }
        else
        {
            Current?.Exit();
        }
    }

    public void ShutdownGracefully()
    {
        if (_isShuttingDown) return;
        _isShuttingDown = true;

        _windowLifecycle?.Dispose();
        _trayIcon?.Dispose();
        _activationServer?.Dispose();
        _stateStore?.Dispose();
        _rpcClient?.Dispose();
        Exit();
    }
}
