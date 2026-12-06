// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using JustDrop.App.Models;
using Microsoft.Win32;

namespace JustDrop.App.Services;

/// <summary>
/// Central reactive state store mediating between <see cref="ControlPipeClient"/>,
/// <see cref="LocalizationService"/>, <see cref="ThemeService"/>, the system tray,
/// ephemeral transfer cards, and on-demand WinUI 3 windows.
/// </summary>
public sealed partial class AppStateStore : ObservableObject, IDisposable
{
    private const string AutoStartRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string AutoStartValueName = "JustDrop";
    private const int MaxRecentTransfers = 5;

    private readonly ControlPipeClient _rpc;
    private readonly ControlPipeClient _eventRpc;
    private readonly LocalizationService _localization;
    private readonly ThemeService _theme;
    private readonly string _settingsPath;
    private readonly CancellationTokenSource _cts = new();
    private readonly SynchronizationContext? _uiContext;

    private Task? _syncLoopTask;
    private Task? _eventLoopTask;
    private PeriodicTimer? _countdownTimer;
    private string? _lastSyncedReceiveDir;
    private bool _disposed;

    [ObservableProperty]
    private bool _isServiceConnected;

    [ObservableProperty]
    private RadioLifecycleState _radioState = RadioLifecycleState.Idle;

    [ObservableProperty]
    private ServiceVisibilityMode _visibilityMode = ServiceVisibilityMode.Off;

    [ObservableProperty]
    private ulong? _everyoneExpiresAtUnixMs;

    [ObservableProperty]
    private string _everyoneCountdownText = string.Empty;

    [ObservableProperty]
    private bool _isEveryoneCountdownVisible;

    [ObservableProperty]
    private ActiveRadioInfo? _activeRadio;

    [ObservableProperty]
    private string? _unsupportedReason;

    [ObservableProperty]
    private DiagnosticsRpcResult? _lastDiagnostics;

    [ObservableProperty]
    private ActiveTransferState? _activeTransfer;

    [ObservableProperty]
    private UserFriendlyError? _lastError;

    [ObservableProperty]
    private string? _statusBannerMessage;

    [ObservableProperty]
    private AppSettings _settings;

    public ObservableCollection<PeerInfo> Peers { get; } = new();
    public ObservableCollection<TransferHistoryItem> RecentTransfers { get; } = new();

    public event EventHandler<ActiveTransferState>? TransferCardRequested;
    public event EventHandler? TrayStateChanged;

    public ControlPipeClient Rpc => _rpc;
    public LocalizationService Localization => _localization;
    public ThemeService Theme => _theme;

    public bool IsAirDropEnabled =>
        RadioState is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie or RadioLifecycleState.Probing;

    public bool IsPcieAuthorizationRequired
    {
        get
        {
            if (Settings.AllowPcieTakeover)
                return false;

            if (UnsupportedReason is not null
                && UnsupportedReason.Contains("PCIe takeover is not authorized", StringComparison.OrdinalIgnoreCase))
                return true;

            if (LastError is { Code: ServiceErrorCode.PreflightRejected } err
                && err.TechnicalMessage.Contains("PCIe takeover is not authorized", StringComparison.OrdinalIgnoreCase))
                return true;

            return false;
        }
    }

    public TrayVisualState CurrentTrayVisualState
    {
        get
        {
            if (ActiveTransfer is { Stage: TransferCardStage.InProgress or TransferCardStage.IncomingOffer })
                return TrayVisualState.ActiveTransfer;
            if (IsServiceConnected && RadioState is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie)
                return TrayVisualState.Ready;
            return TrayVisualState.Stopped;
        }
    }

    public AppStateStore(
        ControlPipeClient rpc,
        LocalizationService localization,
        ThemeService theme)
    {
        _rpc = rpc;
        _eventRpc = new ControlPipeClient(localization);
        _localization = localization;
        _theme = theme;
        _uiContext = SynchronizationContext.Current;

        var appDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "JustDrop");
        _settingsPath = Path.Combine(appDataDir, "settings.json");

        _settings = LoadSettings();
        _localization.ApplyPreference(_settings.Language, notify: false);
        _theme.ApplySettings(_settings.Theme, _settings.AccentColor);

        _rpc.ConnectionStateChanged += (_, connected) =>
        {
            DispatchToUi(() =>
            {
                IsServiceConnected = connected;
                if (!connected)
                {
                    RadioState = RadioLifecycleState.Idle;
                    ActiveRadio = null;
                }
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
        };

        _localization.LanguageChanged += (_, _) =>
        {
            DispatchToUi(() =>
            {
                UpdateCountdownDisplay();
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
        };
    }

    public void StartBackgroundMonitoring()
    {
        if (_syncLoopTask is not null) return;
        _syncLoopTask = Task.Run(() => SyncAndReconnectLoopAsync(_cts.Token));
        _eventLoopTask = Task.Run(() => EventPollLoopAsync(_cts.Token));
        _countdownTimer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        _ = Task.Run(() => CountdownLoopAsync(_cts.Token));
    }

    public string BuildTrayTooltip()
    {
        if (ActiveTransfer is { Stage: TransferCardStage.InProgress } transfer)
        {
            var pct = (int)Math.Round(transfer.ProgressPercent);
            var rate = LocalizationService.FormatTransferRate(transfer.BytesPerSecond);
            var key = transfer.Direction == TransferDirection.Incoming
                ? "TrayTooltipReceivingFmt"
                : "TrayTooltipSendingFmt";
            return _localization.Format(key, pct, rate);
        }

        if (IsServiceConnected && RadioState is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie)
        {
            return _localization.Get("TrayTooltipReady");
        }

        return _localization.Get("TrayTooltipStopped");
    }

    public string BuildRadioModeLabel()
    {
        if (!IsServiceConnected)
            return _localization.Get("RadioStateOffline");

        return RadioState switch
        {
            RadioLifecycleState.RunningUsb => ActiveRadio is not null
                ? $"{_localization.Get("RadioStateRunningUsb")} ({ActiveRadio.Chipset})"
                : _localization.Get("RadioStateRunningUsb"),
            RadioLifecycleState.RunningPcie => ActiveRadio is not null
                ? $"{_localization.Get("RadioStateRunningPcie")} ({ActiveRadio.Chipset})"
                : _localization.Get("RadioStateRunningPcie"),
            RadioLifecycleState.Probing => _localization.Get("RadioStateProbing"),
            RadioLifecycleState.Restoring => _localization.Get("RadioStateRestoring"),
            RadioLifecycleState.Unsupported => IsPcieAuthorizationRequired
                ? _localization.Get("RadioStatePcieAuthRequired")
                : _localization.Get("RadioStateUnsupported"),
            _ => _localization.Get("RadioStateIdle"),
        };
    }

    // ========================================================================
    // High-Level User Actions (IPC-Backed)
    // ========================================================================

    public async Task RefreshStatusAsync(CancellationToken ct = default)
    {
        var result = await _rpc.GetStatusAsync(ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            ApplyServiceStatus(result.Value);
            var idResult = await _rpc.GetIdentityStatusAsync(ct).ConfigureAwait(false);
            if (idResult.Success && idResult.Value is not null)
            {
                ApplyIdentityStatus(idResult.Value);
            }
        }
        else if (result.Error is not null)
        {
            DispatchToUi(() =>
            {
                IsServiceConnected = false;
                LastError = result.Error;
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
        }
    }

    public async Task<bool> SetAirDropEnabledAsync(bool enabled, bool? allowPcieOverride = null, CancellationToken ct = default)
    {
        var allowPcie = allowPcieOverride ?? Settings.AllowPcieTakeover;
        var result = enabled
            ? await _rpc.EnableAirDropAsync(allowPcie, ct).ConfigureAwait(false)
            : await _rpc.DisableAirDropAsync(ct).ConfigureAwait(false);

        if (result.Success && result.Value is not null)
        {
            ApplyServiceStatus(result.Value);
            DispatchToUi(() =>
            {
                LastError = null;
                OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
            });
            return true;
        }

        DispatchToUi(() =>
        {
            LastError = result.Error;
            OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
        });
        return false;
    }

    public async Task<bool> AuthorizeAndEnablePcieAsync(CancellationToken ct = default)
    {
        if (!Settings.AllowPcieTakeover)
        {
            Settings.AllowPcieTakeover = true;
            SaveSettings();
            DispatchToUi(() =>
            {
                OnPropertyChanged(nameof(Settings));
                OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
            });
        }
        return await SetAirDropEnabledAsync(true, allowPcieOverride: true, ct).ConfigureAwait(false);
    }

    public void NotifyAllowPcieTakeoverChanged()
    {
        DispatchToUi(() =>
        {
            var wasAuthRejected =
                (LastError is { Code: ServiceErrorCode.PreflightRejected } err
                    && err.TechnicalMessage.Contains("PCIe takeover is not authorized", StringComparison.OrdinalIgnoreCase))
                || (UnsupportedReason is not null
                    && UnsupportedReason.Contains("PCIe takeover is not authorized", StringComparison.OrdinalIgnoreCase));

            if (Settings.AllowPcieTakeover && wasAuthRejected)
            {
                LastError = null;
                if (RadioState == RadioLifecycleState.Unsupported)
                {
                    _ = SetAirDropEnabledAsync(false, ct: _cts.Token);
                }
            }

            OnPropertyChanged(nameof(Settings));
            OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
        });
    }

    public async Task<bool> SetVisibilityAsync(ServiceVisibilityMode mode, CancellationToken ct = default)
    {
        ulong? duration = mode == ServiceVisibilityMode.Everyone
            ? JustDropProtocol.DefaultEveryoneTimeoutSecs
            : null;

        var result = await _rpc.SetVisibilityAsync(mode, duration, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            DispatchToUi(() =>
            {
                VisibilityMode = result.Value.Mode;
                EveryoneExpiresAtUnixMs = result.Value.ExpiresAtUnixMs;
                UpdateCountdownDisplay();
                LastError = null;
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
            return true;
        }

        DispatchToUi(() => LastError = result.Error);
        return false;
    }

    public async Task<List<PeerInfo>> RefreshPeersAsync(CancellationToken ct = default)
    {
        var result = await _rpc.ListPeersAsync(ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            UpdatePeersCollection(result.Value);
            return result.Value;
        }
        return new List<PeerInfo>();
    }

    public async Task<DiagnosticsRpcResult?> RunDiagnosticsAsync(bool m1UsbOnly = false, CancellationToken ct = default)
    {
        var result = await _rpc.RunDiagnosticsAsync(m1UsbOnly, _localization.CurrentLocale, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            DispatchToUi(() =>
            {
                LastDiagnostics = result.Value;
                LastError = null;
            });
            return result.Value;
        }

        DispatchToUi(() => LastError = result.Error);
        return null;
    }

    public async Task<ExportedDiagnosticsResult?> ExportRedactedDiagnosticsAsync(string? outputDir = null, CancellationToken ct = default)
    {
        var result = await _rpc.ExportRedactedDiagnosticsAsync(outputDir, _localization.CurrentLocale, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            DispatchToUi(() => LastError = null);
            return result.Value;
        }

        DispatchToUi(() => LastError = result.Error);
        return null;
    }

    public async Task<bool> AcceptTransferAsync(ulong transferId, CancellationToken ct = default)
    {
        var result = await _rpc.AcceptTransferAsync(transferId, ct).ConfigureAwait(false);
        if (result.Success)
        {
            DispatchToUi(() =>
            {
                if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
                {
                    ActiveTransfer.Stage = TransferCardStage.InProgress;
                    ActiveTransfer.StartedAtUtc = DateTimeOffset.UtcNow;
                    ActiveTransfer.LastUpdatedUtc = DateTimeOffset.UtcNow;
                    TransferCardRequested?.Invoke(this, ActiveTransfer);
                    TrayStateChanged?.Invoke(this, EventArgs.Empty);
                }
                LastError = null;
            });
            return true;
        }

        DispatchToUi(() => LastError = result.Error);
        return false;
    }

    public async Task<bool> DeclineTransferAsync(ulong transferId, CancellationToken ct = default)
    {
        var result = await _rpc.DeclineTransferAsync(transferId, ct).ConfigureAwait(false);
        DispatchToUi(() =>
        {
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
            {
                ActiveTransfer = null;
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
            if (!result.Success) LastError = result.Error;
        });
        return result.Success;
    }

    public async Task<bool> CancelTransferAsync(ulong transferId, CancellationToken ct = default)
    {
        var result = await _rpc.CancelTransferAsync(transferId, ct).ConfigureAwait(false);
        DispatchToUi(() =>
        {
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
            {
                ActiveTransfer = null;
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
            if (!result.Success) LastError = result.Error;
        });
        return result.Success;
    }

    public async Task<SendFilesResult?> SendFilesToPeerAsync(
        PeerInfo peer,
        IReadOnlyList<string> paths,
        CancellationToken ct = default)
    {
        ulong totalBytes = 0;
        var displayNames = new List<string>(paths.Count);
        foreach (var path in paths)
        {
            displayNames.Add(Path.GetFileName(path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)));
            try
            {
                if (File.Exists(path))
                    totalBytes += (ulong)new FileInfo(path).Length;
            }
            catch
            {
                // Directory or transient file size lookup error
            }
        }

        var syntheticTransferId = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var outbound = new ActiveTransferState
        {
            TransferId = syntheticTransferId,
            Direction = TransferDirection.Outgoing,
            Stage = TransferCardStage.InProgress,
            PeerName = peer.ComputerName,
            PeerModel = peer.ModelName ?? "Apple Device",
            DeviceKind = ActiveTransferState.ClassifyDeviceModel(peer.ModelName, peer.ComputerName),
            FileNames = displayNames,
            CommittedPaths = new List<string>(paths),
            TotalBytes = totalBytes,
            BytesTransferred = 0,
            StartedAtUtc = DateTimeOffset.UtcNow,
            LastUpdatedUtc = DateTimeOffset.UtcNow,
        };

        DispatchToUi(() =>
        {
            ActiveTransfer = outbound;
            TransferCardRequested?.Invoke(this, outbound);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });

        var target = string.IsNullOrWhiteSpace(peer.Address) ? peer.PeerId : peer.Address;
        var result = await _rpc.SendFilesAsync(target, paths, ct).ConfigureAwait(false);

        if (result.Success && result.Value is not null)
        {
            var outcome = result.Value.Outcome;
            var assignedId = result.Value.TransferId;
            DispatchToUi(() =>
            {
                if (assignedId.HasValue)
                {
                    outbound.TransferId = assignedId.Value;
                }
                if (outcome.Kind == SendOutcomeKind.Queued)
                {
                    // Async outbound transfer queued by service; WaitEvents will drive
                    // TransferProgress / TransferCompleted / TransferFailed updates (Issues #5, #8).
                    outbound.Stage = TransferCardStage.InProgress;
                }
                else if (outcome.Kind == SendOutcomeKind.Delivered)
                {
                    outbound.Stage = TransferCardStage.Completed;
                    outbound.BytesTransferred = outbound.TotalBytes;
                    AddHistoryEntry(outbound, succeeded: true);
                }
                else
                {
                    outbound.Stage = TransferCardStage.Failed;
                    outbound.FailureReason = outcome.Kind == SendOutcomeKind.Declined
                        ? _localization.Get("TransferBtnDecline")
                        : LocalizationService.SanitizeErrorText(outcome.FailureReason ?? string.Empty);
                    AddHistoryEntry(outbound, succeeded: false);
                }
                TransferCardRequested?.Invoke(this, outbound);
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
            return result.Value;
        }

        DispatchToUi(() =>
        {
            outbound.Stage = TransferCardStage.Failed;
            outbound.FailureReason = result.Error?.WhatHappened ?? _localization.Get("TransferFailedTitle");
            LastError = result.Error;
            AddHistoryEntry(outbound, succeeded: false);
            TransferCardRequested?.Invoke(this, outbound);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
        return null;
    }

    public async Task<RestoreReport?> RestoreWifiAsync(CancellationToken ct = default)
    {
        var result = await _rpc.RestoreWifiAsync(ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            var summary = _localization.IsChinese ? result.Value.SummaryZh : result.Value.SummaryEn;
            DispatchToUi(() =>
            {
                RadioState = RadioLifecycleState.Idle;
                ActiveRadio = null;
                StatusBannerMessage = summary;
                LastError = null;
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
            return result.Value;
        }

        DispatchToUi(() => LastError = result.Error);
        return null;
    }

    public void ApplyServiceEvent(ServiceEvent ev)
    {
        DispatchToUi(() =>
        {
            switch (ev)
            {
                case StateChangedEvent st:
                    RadioState = st.To;
                    if (st.To is RadioLifecycleState.Idle or RadioLifecycleState.Restoring)
                        ActiveRadio = null;
                    break;

                case VisibilityChangedEvent vis:
                    VisibilityMode = vis.Mode;
                    EveryoneExpiresAtUnixMs = vis.ExpiresAtUnixMs;
                    UpdateCountdownDisplay();
                    break;

                case PeersUpdatedEvent peersEv:
                    UpdatePeersCollection(peersEv.Peers);
                    break;

                case TransferIncomingEvent incoming:
                    if (ActiveTransfer is not null && ActiveTransfer.TransferId == incoming.TransferId)
                        break;
                    var transfer = new ActiveTransferState
                    {
                        TransferId = incoming.TransferId,
                        Direction = TransferDirection.Incoming,
                        Stage = TransferCardStage.IncomingOffer,
                        PeerName = incoming.SenderName,
                        PeerModel = incoming.SenderModel,
                        DeviceKind = ActiveTransferState.ClassifyDeviceModel(incoming.SenderModel, incoming.SenderName),
                        FileNames = new List<string>(incoming.Files),
                        StartedAtUtc = DateTimeOffset.UtcNow,
                        LastUpdatedUtc = DateTimeOffset.UtcNow,
                    };
                    ActiveTransfer = transfer;
                    TransferCardRequested?.Invoke(this, transfer);
                    break;

                case TransferProgressEvent progress:
                    if (ActiveTransfer is not null && ActiveTransfer.TransferId == progress.TransferId)
                    {
                        var now = DateTimeOffset.UtcNow;
                        var elapsed = Math.Max(0.1, (now - ActiveTransfer.StartedAtUtc).TotalSeconds);
                        ActiveTransfer.Stage = TransferCardStage.InProgress;
                        ActiveTransfer.BytesTransferred = progress.BytesTransferred;
                        ActiveTransfer.TotalBytes = progress.TotalBytes;
                        ActiveTransfer.BytesPerSecond = progress.BytesTransferred / elapsed;
                        if (ActiveTransfer.BytesPerSecond > 0 && progress.TotalBytes > progress.BytesTransferred)
                        {
                            var remainingBytes = progress.TotalBytes - progress.BytesTransferred;
                            ActiveTransfer.EstimatedRemaining = TimeSpan.FromSeconds(remainingBytes / ActiveTransfer.BytesPerSecond);
                        }
                        ActiveTransfer.LastUpdatedUtc = now;
                        TransferCardRequested?.Invoke(this, ActiveTransfer);
                    }
                    break;

                case TransferCompletedEvent completed:
                    if (ActiveTransfer is not null && ActiveTransfer.TransferId == completed.TransferId)
                    {
                        ActiveTransfer.Stage = TransferCardStage.Completed;
                        ActiveTransfer.CommittedPaths = new List<string>(completed.CommittedPaths);
                        ActiveTransfer.TotalBytes = completed.TotalBytes;
                        ActiveTransfer.BytesTransferred = completed.TotalBytes;
                        AddHistoryEntry(ActiveTransfer, succeeded: true);
                        TransferCardRequested?.Invoke(this, ActiveTransfer);

                        if (Settings.AutoOpenFolderOnComplete)
                        {
                            OpenDownloadsFolder(completed.CommittedPaths.FirstOrDefault());
                        }
                    }
                    break;

                case TransferFailedEvent failed:
                    if (ActiveTransfer is not null && ActiveTransfer.TransferId == failed.TransferId)
                    {
                        ActiveTransfer.Stage = TransferCardStage.Failed;
                        ActiveTransfer.FailureReason = LocalizationService.SanitizeErrorText(failed.Reason);
                        AddHistoryEntry(ActiveTransfer, succeeded: false);
                        TransferCardRequested?.Invoke(this, ActiveTransfer);
                    }
                    break;

                case WifiRestoredEvent restored:
                    RadioState = RadioLifecycleState.Idle;
                    ActiveRadio = null;
                    StatusBannerMessage = _localization.IsChinese ? restored.Report.SummaryZh : restored.Report.SummaryEn;
                    break;

                case ShutdownRequestedEvent:
                    IsServiceConnected = false;
                    RadioState = RadioLifecycleState.Idle;
                    break;
            }

            OnPropertyChanged(nameof(IsAirDropEnabled));
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    // ========================================================================
    // Settings Persistence & OS Integrations
    // ========================================================================

    public void SaveSettings()
    {
        try
        {
            var dir = Path.GetDirectoryName(_settingsPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var tmpPath = _settingsPath + ".tmp";
            var json = JsonSerializer.Serialize(_settings, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, _settingsPath, overwrite: true);

            ApplyAutoStartRegistry(_settings.AutoStart);
            _localization.ApplyPreference(_settings.Language);
            _theme.ApplySettings(_settings.Theme, _settings.AccentColor);
            _ = SyncReceiveDirectoryToServiceAsync(_settings.SaveDirectory, _cts.Token);
        }
        catch
        {
            // Non-fatal persistence failure
        }
    }

    public async Task SignOutAppleIdAsync(CancellationToken ct = default)
    {
        // Ask justdrop-service to wipe DPAPI blobs & zeroize in-memory keys first
        var rpcRes = await _rpc.SignOutIdentityAsync(ct).ConfigureAwait(false);
        if (rpcRes.Success && rpcRes.Value is not null)
        {
            ApplyIdentityStatus(rpcRes.Value.Status);
        }

        SignOutAppleId();
    }

    private void ApplyIdentityStatus(IdentityStatusDto status)
    {
        DispatchToUi(() =>
        {
            Settings.AppleIdSignedIn = status.Kind is IdentityStatusKind.Active or IdentityStatusKind.ExpiringSoon;
            Settings.AppleIdAccountHint = status.AccountHintRedacted;
            Settings.AppleIdOwnDeviceCount = status.OwnDeviceCount;
            Settings.AppleIdContactCount = status.ContactCount;
            if (!Settings.AppleIdSignedIn)
            {
                Settings.AutoAcceptOwnDevices = false;
            }
            OnPropertyChanged(nameof(Settings));
        });
    }

    public void SignOutAppleId()
    {
        // Wipe local DPAPI identity artifacts under %LOCALAPPDATA%\JustDrop\identity
        try
        {
            var identityDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "JustDrop",
                "identity");
            if (Directory.Exists(identityDir))
            {
                Directory.Delete(identityDir, recursive: true);
            }
        }
        catch
        {
            // Ignore if already absent
        }

        Settings.AppleIdSignedIn = false;
        Settings.AppleIdAccountHint = null;
        Settings.AppleIdOwnDeviceCount = 0;
        Settings.AppleIdContactCount = 0;
        Settings.AutoAcceptOwnDevices = false;
        SaveSettings();
        OnPropertyChanged(nameof(Settings));
    }

    public void OpenDownloadsFolder(string? specificPath = null)
    {
        try
        {
            var target = !string.IsNullOrWhiteSpace(specificPath) ? specificPath : Settings.SaveDirectory;
            if (!Directory.Exists(target) && !File.Exists(target))
            {
                Directory.CreateDirectory(Settings.SaveDirectory);
                target = Settings.SaveDirectory;
            }

            var args = File.Exists(target) ? $"/select,\"{target}\"" : $"\"{target}\"";
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = args,
                UseShellExecute = true,
            });
        }
        catch
        {
            // Ignore shell launch error
        }
    }

    // ========================================================================
    // Internal Loops & Helpers
    // ========================================================================

    private async Task SyncAndReconnectLoopAsync(CancellationToken ct)
    {
        var backoffMs = 1000;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var statusRes = await _rpc.GetStatusAsync(ct).ConfigureAwait(false);
                if (statusRes.Success && statusRes.Value is not null)
                {
                    backoffMs = 1000;
                    ApplyServiceStatus(statusRes.Value);
                    await SyncReceiveDirectoryToServiceAsync(_settings.SaveDirectory, ct).ConfigureAwait(false);

                    if (statusRes.Value.State is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie)
                    {
                        var peersRes = await _rpc.ListPeersAsync(ct).ConfigureAwait(false);
                        if (peersRes.Success && peersRes.Value is not null)
                        {
                            UpdatePeersCollection(peersRes.Value);
                        }
                    }

                    await Task.Delay(2500, ct).ConfigureAwait(false);
                }
                else
                {
                    DispatchToUi(() =>
                    {
                        IsServiceConnected = false;
                        TrayStateChanged?.Invoke(this, EventArgs.Empty);
                    });
                    await Task.Delay(backoffMs, ct).ConfigureAwait(false);
                    backoffMs = Math.Min(backoffMs * 2, 8000);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(backoffMs, ct).ConfigureAwait(false);
                backoffMs = Math.Min(backoffMs * 2, 8000);
            }
        }
    }

    private async Task SyncReceiveDirectoryToServiceAsync(string? saveDir, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(saveDir)) return;
        if (string.Equals(_lastSyncedReceiveDir, saveDir, StringComparison.OrdinalIgnoreCase)) return;
        try
        {
            Directory.CreateDirectory(saveDir);
            var res = await _rpc.SetReceiveDirectoryAsync(saveDir, ct).ConfigureAwait(false);
            if (res.Success)
            {
                _lastSyncedReceiveDir = saveDir;
            }
        }
        catch
        {
            // Service may be offline; retry on next reconnect cycle.
        }
    }

    private async Task EventPollLoopAsync(CancellationToken ct)
    {
        ulong lastSeq = 0;
        string? serviceInstanceId = null;
        var cursorInitialized = false;
        var backoffMs = 500;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!cursorInitialized)
                {
                    // Issue #5: Snapshot `instance_id` & `latest_seq` FIRST, THEN hydrate active
                    // pending offers via ListPendingTransfers so no incoming offer can slip between
                    // the two calls. Preserve `lastSeq` across brief disconnects when the service
                    // instance_id has NOT changed so in-flight TransferProgress/Completed/Failed
                    // events emitted during the disconnect are NEVER dropped!
                    var initEv = await _eventRpc.WaitEventsAsync(0, 0, ct).ConfigureAwait(false);
                    if (initEv.Success && initEv.Value is not null)
                    {
                        var sameInstance =
                            !string.IsNullOrEmpty(serviceInstanceId)
                            && !string.IsNullOrEmpty(initEv.Value.InstanceId)
                            && string.Equals(serviceInstanceId, initEv.Value.InstanceId, StringComparison.Ordinal)
                            && initEv.Value.LatestSeq >= lastSeq;

                        if (!sameInstance)
                        {
                            // First launch OR service restarted: jump to current head without replaying stale history.
                            serviceInstanceId = initEv.Value.InstanceId;
                            lastSeq = initEv.Value.LatestSeq;
                        }

                        var pendingRes = await _eventRpc.ListPendingTransfersAsync(ct).ConfigureAwait(false);
                        if (pendingRes.Success && pendingRes.Value is not null)
                        {
                            foreach (var offer in pendingRes.Value)
                            {
                                ApplyServiceEvent(new TransferIncomingEvent
                                {
                                    TransferId = offer.TransferId,
                                    SenderName = offer.SenderName,
                                    SenderModel = offer.SenderModel ?? "Apple Device",
                                    Files = offer.FileNames,
                                });
                            }
                        }

                        cursorInitialized = true;
                        backoffMs = 500;
                        continue;
                    }

                    _lastSyncedReceiveDir = null;
                    await Task.Delay(backoffMs, ct).ConfigureAwait(false);
                    backoffMs = Math.Min(backoffMs * 2, 5000);
                    continue;
                }

                var evRes = await _eventRpc.WaitEventsAsync(lastSeq, 10_000, ct).ConfigureAwait(false);
                if (evRes.Success && evRes.Value is not null)
                {
                    backoffMs = 500;
                    var restarted =
                        (!string.IsNullOrEmpty(evRes.Value.InstanceId)
                            && !string.IsNullOrEmpty(serviceInstanceId)
                            && !string.Equals(evRes.Value.InstanceId, serviceInstanceId, StringComparison.Ordinal))
                        || evRes.Value.LatestSeq < lastSeq;

                    if (restarted)
                    {
                        // Service restarted and reset its monotonic sequence counter: reset cursor
                        // and re-sync active pending offers cleanly without losing future events.
                        serviceInstanceId = evRes.Value.InstanceId;
                        lastSeq = 0;
                        _lastSyncedReceiveDir = null;
                        var restartEv = await _eventRpc.WaitEventsAsync(0, 0, ct).ConfigureAwait(false);
                        if (restartEv.Success && restartEv.Value is not null)
                        {
                            lastSeq = restartEv.Value.LatestSeq;
                            foreach (var item in restartEv.Value.Events)
                            {
                                if (item.Seq > lastSeq) lastSeq = item.Seq;
                                if (item.Event is not null) ApplyServiceEvent(item.Event);
                            }
                        }
                        continue;
                    }

                    if (!string.IsNullOrEmpty(evRes.Value.InstanceId))
                    {
                        serviceInstanceId = evRes.Value.InstanceId;
                    }
                    if (evRes.Value.LatestSeq > lastSeq)
                    {
                        lastSeq = evRes.Value.LatestSeq;
                    }
                    foreach (var item in evRes.Value.Events)
                    {
                        if (item.Seq > lastSeq) lastSeq = item.Seq;
                        if (item.Event is not null)
                        {
                            ApplyServiceEvent(item.Event);
                        }
                    }
                }
                else
                {
                    cursorInitialized = false;
                    _lastSyncedReceiveDir = null;
                    await Task.Delay(backoffMs, ct).ConfigureAwait(false);
                    backoffMs = Math.Min(backoffMs * 2, 5000);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                cursorInitialized = false;
                await Task.Delay(backoffMs, ct).ConfigureAwait(false);
                backoffMs = Math.Min(backoffMs * 2, 5000);
            }
        }
    }

    private async Task CountdownLoopAsync(CancellationToken ct)
    {
        if (_countdownTimer is null) return;
        try
        {
            while (await _countdownTimer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (VisibilityMode == ServiceVisibilityMode.Everyone && EveryoneExpiresAtUnixMs.HasValue)
                {
                    DispatchToUi(UpdateCountdownDisplay);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown
        }
    }

    private void ApplyServiceStatus(ServiceStatus status)
    {
        DispatchToUi(() =>
        {
            IsServiceConnected = true;
            RadioState = status.State;
            VisibilityMode = status.Visibility;
            EveryoneExpiresAtUnixMs = status.EveryoneExpiresAtUnixMs;
            ActiveRadio = status.ActiveRadio;
            UnsupportedReason = status.UnsupportedReason;
            UpdateCountdownDisplay();
            OnPropertyChanged(nameof(IsAirDropEnabled));
            OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    private void UpdateCountdownDisplay()
    {
        if (VisibilityMode == ServiceVisibilityMode.Everyone && EveryoneExpiresAtUnixMs.HasValue)
        {
            var nowMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var remainingMs = EveryoneExpiresAtUnixMs.Value > nowMs
                ? EveryoneExpiresAtUnixMs.Value - nowMs
                : 0UL;
            var remaining = TimeSpan.FromMilliseconds(remainingMs);
            EveryoneCountdownText = _localization.Format(
                "VisibilityCountdownFmt",
                LocalizationService.FormatCountdown(remaining));
            IsEveryoneCountdownVisible = true;
        }
        else
        {
            EveryoneCountdownText = string.Empty;
            IsEveryoneCountdownVisible = false;
        }
    }

    private void UpdatePeersCollection(IReadOnlyList<PeerInfo> peers)
    {
        DispatchToUi(() =>
        {
            Peers.Clear();
            foreach (var peer in peers)
            {
                Peers.Add(peer);
            }
        });
    }

    private void AddHistoryEntry(ActiveTransferState transfer, bool succeeded)
    {
        var firstName = transfer.FileNames.FirstOrDefault() ?? "AirDrop";
        var summary = transfer.FileNames.Count <= 1
            ? _localization.Format("TransferFileSummarySingleFmt", firstName, LocalizationService.FormatBytes(transfer.TotalBytes))
            : _localization.Format("TransferFileSummaryMultiFmt", firstName, transfer.FileNames.Count, LocalizationService.FormatBytes(transfer.TotalBytes));

        RecentTransfers.Insert(0, new TransferHistoryItem
        {
            TransferId = transfer.TransferId,
            Direction = transfer.Direction,
            PeerName = transfer.PeerName,
            DeviceKind = transfer.DeviceKind,
            Summary = summary,
            TotalBytes = transfer.TotalBytes,
            Succeeded = succeeded,
            PrimaryPath = transfer.CommittedPaths.FirstOrDefault(),
            CompletedAt = DateTimeOffset.Now,
        });

        while (RecentTransfers.Count > MaxRecentTransfers)
        {
            RecentTransfers.RemoveAt(RecentTransfers.Count - 1);
        }
    }

    private AppSettings LoadSettings()
    {
        try
        {
            if (File.Exists(_settingsPath))
            {
                var json = File.ReadAllText(_settingsPath);
                var loaded = JsonSerializer.Deserialize<AppSettings>(json);
                if (loaded is not null)
                    return loaded;
            }
        }
        catch
        {
            // Fall back to safe defaults
        }
        return new AppSettings();
    }

    private static void ApplyAutoStartRegistry(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutoStartRegistryPath, writable: true);
            if (key is null) return;

            if (enable)
            {
                var exePath = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(exePath))
                {
                    key.SetValue(AutoStartValueName, $"\"{exePath}\" --tray");
                }
            }
            else
            {
                key.DeleteValue(AutoStartValueName, throwOnMissingValue: false);
            }
        }
        catch
        {
            // Ignore registry permission errors in restricted sandboxes
        }
    }

    private void DispatchToUi(Action action)
    {
        if (_uiContext is not null && SynchronizationContext.Current != _uiContext)
        {
            _uiContext.Post(_ => action(), null);
        }
        else
        {
            action();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        _countdownTimer?.Dispose();
        _eventRpc.Dispose();
        _cts.Dispose();
    }
}
