// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.IO;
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
    private bool _isShuttingDown;

    public App()
    {
        InitializeComponent();
        UnhandledException += OnAppUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        _dispatcherQueue = DispatcherQueue.GetForCurrentThread();
        var cmdArgs = Environment.GetCommandLineArgs().Skip(1).ToArray();
        // Read cold-start manifest WITHOUT deleting it yet so a failed forward never destroys it.
        var coldStartRequest = ActivationPipeServer.TryReadColdStartManifest(cmdArgs, out var coldStartManifestPath);
        var startMinimizedToTray = cmdArgs.Any(a => string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase));

        _activationServer = new ActivationPipeServer();
        if (!_activationServer.TryAcquireSingleInstance())
        {
            var becamePrimary = false;
            for (var round = 0; round < 3; round++)
            {
                var forwarded = await ActivationPipeServer.TryForwardToPrimaryInstanceAsync(coldStartRequest);
                if (forwarded)
                {
                    ActivationPipeServer.DeleteTempManifest(coldStartManifestPath);
                    break;
                }

                // If the previous primary instance was exiting during our launch, take over cleanly.
                if (_activationServer.TryAcquireSingleInstance())
                {
                    becamePrimary = true;
                    break;
                }

                await Task.Delay(200);
            }

            if (!becamePrimary)
            {
                Exit();
                return;
            }
        }

        // Primary instance owns the request in memory now; clean up the temp manifest file.
        ActivationPipeServer.DeleteTempManifest(coldStartManifestPath);

        // Keep the WinUI 3 dispatcher alive when all visible windows close so JustDrop stays
        // resident in the system tray until explicit ShutdownGracefully() (US-03).
        DispatcherShutdownMode = DispatcherShutdownMode.OnExplicitShutdown;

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
            RunOnUiThread(() => _ = HandleTrayVisibilitySelectedAsync(mode));

        _trayIcon.OpenDownloadsRequested += (_, _) =>
            RunOnUiThread(() => _stateStore.OpenDownloadsFolder());

        _trayIcon.OpenCompatibilityRequested += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Compatibility"));

        _trayIcon.RestoreWifiRequested += (_, _) =>
            RunOnUiThread(() => _ = HandleTrayRestoreWifiAsync());

        _trayIcon.OpenSettingsRequested += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Settings"));

        _trayIcon.OpenMainWindowRequested += (_, _) =>
            RunOnUiThread(() => _windowLifecycle.ShowMainWindow("Overview"));

        _trayIcon.ExitRequested += (_, _) =>
            RunOnUiThread(ShutdownGracefully);
    }

    private async Task HandleTrayVisibilitySelectedAsync(ServiceVisibilityMode mode)
    {
        if (_stateStore is null || _trayIcon is null) return;
        try
        {
            var ok = await _stateStore.SetVisibilityAsync(mode);
            if (!ok && _stateStore.LastError is { } err)
            {
                _trayIcon.ShowNotification(
                    err.WhatHappened,
                    FormatErrorBody(err),
                    isError: true);
            }
        }
        catch (Exception ex)
        {
            LogUnhandledError("Tray SetVisibilityAsync failed", ex);
        }
    }

    private async Task HandleTrayRestoreWifiAsync()
    {
        if (_stateStore is null || _trayIcon is null || _localization is null) return;
        try
        {
            var report = await _stateStore.RestoreWifiAsync();
            if (report is not null)
            {
                var summary = _localization.IsChinese ? report.SummaryZh : report.SummaryEn;
                _trayIcon.ShowNotification(
                    _localization.Get("TrayMenuRestoreWifi"),
                    string.IsNullOrWhiteSpace(summary) ? _localization.Get("AboutRestoreWifiSuccess") : summary,
                    isError: false);
            }
            else if (_stateStore.LastError is { } err)
            {
                _trayIcon.ShowNotification(
                    err.WhatHappened,
                    FormatErrorBody(err),
                    isError: true);
            }
        }
        catch (Exception ex)
        {
            LogUnhandledError("Tray RestoreWifiAsync failed", ex);
        }
    }

    private static string FormatErrorBody(UserFriendlyError err)
    {
        if (string.IsNullOrWhiteSpace(err.Why))
            return err.HowToFix;
        if (string.IsNullOrWhiteSpace(err.HowToFix))
            return err.Why;
        return $"{err.Why} {err.HowToFix}";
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

    private void OnAppUnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        LogUnhandledError("UI unhandled exception", e.Exception);
        // Keep the background tray process alive on transient WinRT/picker/COM errors.
        if (e.Exception is not (OutOfMemoryException or StackOverflowException))
        {
            e.Handled = true;
        }
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        LogUnhandledError("Unobserved task exception", e.Exception);
        e.SetObserved();
    }

    private void OnProcessExit(object? sender, EventArgs e)
    {
        // Safety net so direct Application.Current.Exit() (e.g., before launching installer)
        // never leaves a ghost icon in the notification area.
        try { _trayIcon?.Dispose(); } catch { /* ignore */ }
        try { _activationServer?.Dispose(); } catch { /* ignore */ }
    }

    private static void LogUnhandledError(string context, Exception? ex)
    {
        var line = $"[{DateTimeOffset.UtcNow:O}] {context}: {ex?.GetType().Name}: {ex?.Message}";
        Debug.WriteLine(line);
        try
        {
            var logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "JustDrop");
            Directory.CreateDirectory(logDir);
            File.AppendAllText(Path.Combine(logDir, "app-errors.log"), line + Environment.NewLine);
        }
        catch
        {
            // Non-fatal diagnostic log failure
        }
    }

    private void ShutdownGracefully()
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
