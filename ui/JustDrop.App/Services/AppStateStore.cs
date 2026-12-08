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
/// ephemeral transfer cards, and WinUI 3 windows.
/// </summary>
public sealed partial class AppStateStore : ObservableObject, IDisposable
{
    private const string AutoStartRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string AutoStartValueName = "JustDrop";
    private const int MaxPersistedHistoryEntries = 100;
    private const ulong MinAutoReleaseIdleSecs = 60;
    private const ulong MaxAutoReleaseIdleSecs = 3600;
    private const ulong SyntheticTransferIdFlag = 0x8000_0000_0000_0000UL;
    private const int MaxEarlyBufferedTransfers = 64;
    private const int MaxRecordedHistoryTransferIds = 256;
    private const long ProgressTrayUpdateMinIntervalMs = 500;
    private static readonly TimeSpan EarlyEventRetention = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan IdentityPeriodicRefreshInterval = TimeSpan.FromSeconds(30);

    private static readonly JsonSerializerOptions HistoryJsonOptions = new()
    {
        WriteIndented = true,
    };

    private sealed class BufferedEarlyTransferEvents
    {
        public TransferProgressEvent? LatestProgress { get; set; }
        public TransferCompletedEvent? Completed { get; set; }
        public TransferFailedEvent? Failed { get; set; }
        public DateTimeOffset BufferedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    }

    private readonly ControlPipeClient _rpc;
    private readonly ControlPipeClient _eventRpc;
    private readonly LocalizationService _localization;
    private readonly ThemeService _theme;
    private readonly string _settingsPath;
    private readonly string _historyPath;
    private readonly CancellationTokenSource _cts = new();
    private readonly SynchronizationContext? _uiContext;
    private readonly SemaphoreSlim _ensureRadioGate = new(1, 1);

    // Multi-transfer tracking & synthetic outbound ID reconciliation (UI-thread owned via DispatchToUi)
    private readonly Dictionary<ulong, ActiveTransferState> _transfersById = new();
    private readonly List<ulong> _transferOrder = new();
    private readonly Dictionary<ulong, BufferedEarlyTransferEvents> _earlyTransferEventsById = new();
    private readonly HashSet<ulong> _pendingCancelSyntheticIds = new();
    private readonly Queue<ulong> _recordedHistoryOrder = new();
    private readonly HashSet<ulong> _recordedHistoryTransferIds = new();

    private long _nextSyntheticTransferSeq;
    private Task? _syncLoopTask;
    private Task? _eventLoopTask;
    private PeriodicTimer? _countdownTimer;
    private string? _lastSyncedReceiveDir;
    private string? _lastServiceReceiveDir;
    private string? _failedSyncReceiveDir;
    private bool _lastAppliedAutoStart;
    private ServiceVisibilityMode _lastDefaultVisibility;
    private bool _lastConfirmedAutoAcceptOwnDevices;
    private volatile bool _pendingDeviceNameSync;
    private volatile bool _pendingAutoReleaseSync;
    private volatile bool _defaultVisibilityAppliedThisSession;
    private volatile bool _hasHydratedIdentityForConnection;
    private DateTimeOffset _lastIdentitySyncUtc = DateTimeOffset.MinValue;
    private long _lastProgressTrayUpdateTickMs;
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
    public ObservableCollection<TrustedContactDto> TrustedContacts { get; } = new();
    public ObservableCollection<OwnDeviceDto> OwnDevices { get; } = new();

    public event EventHandler<ActiveTransferState>? TransferCardRequested;
    public event EventHandler? TransferCardDismissRequested;
    public event EventHandler? TrayStateChanged;
    public event EventHandler? ContactsSetupRequired;
    public event EventHandler<(string Title, string Message, bool IsError)>? UserNotificationRequested;

    internal Func<bool>? IsTransferCardOpen { get; set; }

    public ControlPipeClient Rpc => _rpc;
    public LocalizationService Localization => _localization;
    public ThemeService Theme => _theme;

    public bool IsAirDropEnabled =>
        IsServiceConnected
        && RadioState is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie or RadioLifecycleState.Probing;

    public bool IsRadioReady =>
        IsServiceConnected
        && RadioState is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie;

    public bool IsUsingBuiltInWifiMode =>
        RadioState == RadioLifecycleState.RunningPcie
        || IsPcieAuthorizationRequired
        || IsExperimentalTier3AuthorizationRequired;

    public bool HasContactsOrIdentity =>
        Settings.AppleIdSignedIn
        || TrustedContacts.Count > 0
        || Settings.AppleIdContactCount > 0;

    public bool HasActiveTransfer =>
        HasActiveOrPendingTransfer()
        || ActiveTransfer is { Stage: TransferCardStage.InProgress or TransferCardStage.IncomingOffer };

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

    public bool IsExperimentalTier3AuthorizationRequired
    {
        get
        {
            if (Settings.AllowExperimentalTier3)
                return false;

            if (UnsupportedReason is not null
                && UnsupportedReason.Contains(" is Tier3 ", StringComparison.OrdinalIgnoreCase))
                return true;

            if (LastError is { Code: ServiceErrorCode.PreflightRejected } err
                && err.TechnicalMessage.Contains(" is Tier3 ", StringComparison.OrdinalIgnoreCase))
                return true;

            return false;
        }
    }

    public TrayVisualState CurrentTrayVisualState
    {
        get
        {
            if (!IsServiceConnected)
                return TrayVisualState.Stopped;
            if (HasActiveTransfer)
                return TrayVisualState.ActiveTransfer;
            if (IsRadioReady)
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
        _historyPath = Path.Combine(appDataDir, "history.json");

        _settings = LoadSettings();
        _lastAppliedAutoStart = Settings.AutoStart;
        _lastDefaultVisibility = Settings.DefaultVisibility;
        _lastConfirmedAutoAcceptOwnDevices = Settings.AutoAcceptOwnDevices;
        _pendingDeviceNameSync = Settings.DeviceNameCustomized;
        _pendingAutoReleaseSync = !Settings.AutoReleaseSynced;
        LoadTransferHistory();
        _localization.ApplyPreference(Settings.Language, notify: false);
        _theme.ApplySettings(Settings.Theme, Settings.AccentColor);

        _rpc.ConnectionStateChanged += (_, connected) =>
        {
            DispatchToUi(() =>
            {
                if (connected)
                {
                    var prev = CaptureComputedProperties();
                    IsServiceConnected = true;
                    NotifyTransitionedComputedProperties(prev);
                    TrayStateChanged?.Invoke(this, EventArgs.Empty);
                }
                else
                {
                    ClearTransientServiceStateOnDisconnect(clearTransfers: true);
                }
            });
        };

        _localization.LanguageChanged += (_, _) =>
        {
            DispatchToUi(() =>
            {
                if (LastError is not null)
                {
                    LastError = _localization.RelocalizeError(LastError);
                }
                UpdateCountdownDisplay();
                RefreshLocalizedCollectionBindings();
                OnPropertyChanged(string.Empty);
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
        if (!IsServiceConnected)
        {
            return _localization.Get("TrayTooltipStopped");
        }

        var inProgress = GetPrimaryInProgressTransfer();
        if (inProgress is not null)
        {
            if (inProgress.IsAwaitingTransferStart)
            {
                var waitKey = inProgress.Direction == TransferDirection.Incoming
                    ? "TrayTooltipConnecting"
                    : "TrayTooltipWaitingAccept";
                return _localization.Get(waitKey);
            }

            var pct = (int)Math.Round(inProgress.ProgressPercent);
            var rate = LocalizationService.FormatTransferRate(inProgress.BytesPerSecond);
            var key = inProgress.Direction == TransferDirection.Incoming
                ? "TrayTooltipReceivingFmt"
                : "TrayTooltipSendingFmt";
            return _localization.Format(key, pct, rate);
        }

        if (IsRadioReady)
        {
            return _localization.Get("TrayTooltipReady");
        }

        return _localization.Get("TrayTooltipStopped");
    }

    private bool HasActiveOrPendingTransfer()
    {
        foreach (var item in _transfersById.Values)
        {
            if (item.Stage is TransferCardStage.InProgress or TransferCardStage.IncomingOffer)
                return true;
        }
        return false;
    }

    private ActiveTransferState? GetPrimaryInProgressTransfer()
    {
        if (ActiveTransfer is { Stage: TransferCardStage.InProgress } active
            && _transfersById.ContainsKey(active.TransferId))
            return active;

        foreach (var id in _transferOrder)
        {
            if (_transfersById.TryGetValue(id, out var transfer)
                && transfer.Stage == TransferCardStage.InProgress)
            {
                return transfer;
            }
        }
        return null;
    }

    public string BuildRadioModeLabel()
    {
        if (!IsServiceConnected)
            return _localization.Get("RadioStateOffline");

        return RadioState switch
        {
            RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie => _localization.Get("RadioStateReady"),
            RadioLifecycleState.Probing => _localization.Get("RadioStateProbing"),
            RadioLifecycleState.Restoring => _localization.Get("RadioStateRestoring"),
            RadioLifecycleState.Unsupported => IsPcieAuthorizationRequired
                ? _localization.Get("RadioStatePcieAuthRequired")
                : IsExperimentalTier3AuthorizationRequired
                    ? _localization.Get("RadioStateExperimentalTier3AuthRequired")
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
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
        }
        else if (result.Error is not null)
        {
            DispatchToUi(() =>
            {
                ClearTransientServiceStateOnDisconnect(clearTransfers: false);
                LastError = result.Error;
            });
        }
    }

    public async Task<bool> SetAirDropEnabledAsync(
        bool enabled,
        bool? allowPcieOverride = null,
        bool? allowExperimentalTier3Override = null,
        CancellationToken ct = default)
    {
        var allowExperimentalTier3 = allowExperimentalTier3Override ?? Settings.AllowExperimentalTier3;
        var allowPcie = (allowPcieOverride ?? Settings.AllowPcieTakeover) || allowExperimentalTier3;
        var result = enabled
            ? await _rpc.EnableAirDropAsync(allowPcie, allowExperimentalTier3, ct).ConfigureAwait(false)
            : await _rpc.DisableAirDropAsync(ct).ConfigureAwait(false);

        if (result.Success && result.Value is not null)
        {
            if (enabled)
            {
                _defaultVisibilityAppliedThisSession = false;
            }
            ApplyServiceStatus(result.Value);
            DispatchToUi(() =>
            {
                var prev = CaptureComputedProperties();
                LastError = null;
                if (!enabled)
                {
                    Peers.Clear();
                    VisibilityMode = ServiceVisibilityMode.Off;
                    EveryoneExpiresAtUnixMs = null;
                    UpdateCountdownDisplay();
                }
                NotifyTransitionedComputedProperties(prev);
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });

            if (enabled
                && result.Value.Visibility == ServiceVisibilityMode.Off
                && Settings.DefaultVisibility != ServiceVisibilityMode.Off
                && (Settings.DefaultVisibility != ServiceVisibilityMode.ContactsOnly
                    || await InvokeOnUiAsync(() => HasContactsOrIdentity).ConfigureAwait(false)))
            {
                _defaultVisibilityAppliedThisSession = true;
                await SetVisibilityAsync(Settings.DefaultVisibility, promptContactsIfEmpty: false, ct: ct)
                    .ConfigureAwait(false);
            }

            return true;
        }

        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            LastError = result.Error;
            NotifyTransitionedComputedProperties(prev);
        });
        return false;
    }

    /// <summary>
    /// Ensures the AirDrop radio is awake/ready before scanning for outbound send targets
    /// (e.g., seamlessly re-acquiring a PCIe adapter that auto-released while idle, or starting
    /// an idle USB/authorized PCIe radio when opening <c>SendRadarWindow</c>).
    /// </summary>
    public async Task EnsureRadioReadyForSendAsync(CancellationToken ct = default)
    {
        if (_disposed) return;

        try
        {
            await _ensureRadioGate.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        catch (OperationCanceledException)
        {
            return;
        }

        try
        {
            if (_disposed) return;

            var statusRes = await _rpc.GetStatusAsync(ct).ConfigureAwait(false);
            if (!statusRes.Success || statusRes.Value is null)
            {
                return;
            }

            ApplyServiceStatus(statusRes.Value);
            var state = statusRes.Value.State;
            if (state is RadioLifecycleState.RunningUsb
                or RadioLifecycleState.RunningPcie
                or RadioLifecycleState.Probing
                or RadioLifecycleState.Restoring)
            {
                return;
            }

            var reason = statusRes.Value.UnsupportedReason;
            var blockedByPcieAuth = !Settings.AllowPcieTakeover
                && reason is not null
                && reason.Contains("PCIe takeover is not authorized", StringComparison.OrdinalIgnoreCase);
            var blockedByTier3Auth = !Settings.AllowExperimentalTier3
                && reason is not null
                && reason.Contains(" is Tier3 ", StringComparison.OrdinalIgnoreCase);

            if (state == RadioLifecycleState.Idle
                || (state == RadioLifecycleState.Unsupported && !blockedByPcieAuth && !blockedByTier3Auth))
            {
                await SetAirDropEnabledAsync(true, ct: ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Radar closed while waking radio
        }
        finally
        {
            try { _ensureRadioGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    /// <summary>
    /// Persists and synchronizes the "Auto-accept from verified own devices" policy with
    /// <c>justdrop-service</c> via <c>SetAutoAcceptOwnDevices</c>, rolling back UI state on failure.
    /// </summary>
    public async Task<RpcCallResult<SetAutoAcceptOwnDevicesResult>> SetAutoAcceptOwnDevicesAsync(
        bool enabled,
        CancellationToken ct = default)
    {
        var result = await _rpc.SetAutoAcceptOwnDevicesAsync(enabled, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            var confirmed = result.Value.AutoAcceptOwnDevices;
            DispatchToUi(() =>
            {
                _lastConfirmedAutoAcceptOwnDevices = confirmed;
                Settings.AutoAcceptOwnDevices = confirmed;
                PersistSettingsFileOnly();
                LastError = null;
                OnPropertyChanged(nameof(Settings));
            });
            return result;
        }

        DispatchToUi(() =>
        {
            Settings.AutoAcceptOwnDevices = _lastConfirmedAutoAcceptOwnDevices;
            PersistSettingsFileOnly();
            LastError = result.Error;
            OnPropertyChanged(nameof(Settings));
        });
        return result;
    }

    public async Task<bool> AuthorizeAndEnablePcieAsync(CancellationToken ct = default)
    {
        if (!Settings.AllowPcieTakeover)
        {
            Settings.AllowPcieTakeover = true;
            PersistSettingsFileOnly();
            DispatchToUi(() =>
            {
                OnPropertyChanged(nameof(Settings));
                OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
                OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
                OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
            });
        }
        return await SetAirDropEnabledAsync(true, allowPcieOverride: true, ct: ct).ConfigureAwait(false);
    }

    public async Task<bool> AuthorizeAndEnableExperimentalTier3Async(CancellationToken ct = default)
    {
        var changed = false;
        if (!Settings.AllowPcieTakeover)
        {
            Settings.AllowPcieTakeover = true;
            changed = true;
        }
        if (!Settings.AllowExperimentalTier3)
        {
            Settings.AllowExperimentalTier3 = true;
            changed = true;
        }
        if (changed)
        {
            PersistSettingsFileOnly();
            DispatchToUi(() =>
            {
                OnPropertyChanged(nameof(Settings));
                OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
                OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
                OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
            });
        }
        return await SetAirDropEnabledAsync(
            true,
            allowPcieOverride: true,
            allowExperimentalTier3Override: true,
            ct: ct).ConfigureAwait(false);
    }

    public void NotifyAllowPcieTakeoverChanged()
    {
        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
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
            NotifyTransitionedComputedProperties(prev);
        });
    }

    public void NotifyAllowExperimentalTier3Changed()
    {
        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            var wasTier3Rejected =
                (LastError is { Code: ServiceErrorCode.PreflightRejected } err
                    && err.TechnicalMessage.Contains(" is Tier3 ", StringComparison.OrdinalIgnoreCase))
                || (UnsupportedReason is not null
                    && UnsupportedReason.Contains(" is Tier3 ", StringComparison.OrdinalIgnoreCase));

            if (Settings.AllowExperimentalTier3 && wasTier3Rejected)
            {
                LastError = null;
                if (RadioState == RadioLifecycleState.Unsupported)
                {
                    _ = SetAirDropEnabledAsync(false, ct: _cts.Token);
                }
            }

            OnPropertyChanged(nameof(Settings));
            NotifyTransitionedComputedProperties(prev);
        });
    }

    public Task<bool> SetVisibilityAsync(ServiceVisibilityMode mode, CancellationToken ct) =>
        SetVisibilityAsync(mode, promptContactsIfEmpty: true, ct);

    public async Task<bool> SetVisibilityAsync(
        ServiceVisibilityMode mode,
        bool promptContactsIfEmpty = true,
        CancellationToken ct = default)
    {
        if (mode == ServiceVisibilityMode.ContactsOnly
            && !await InvokeOnUiAsync(() => HasContactsOrIdentity).ConfigureAwait(false))
        {
            // Refresh once from backend in case contacts were added outside this session
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
            if (!await InvokeOnUiAsync(() => HasContactsOrIdentity).ConfigureAwait(false))
            {
                if (promptContactsIfEmpty)
                {
                    DispatchToUi(() =>
                    {
                        OnPropertyChanged(nameof(VisibilityMode));
                        ContactsSetupRequired?.Invoke(this, EventArgs.Empty);
                    });
                }
                return false;
            }
        }

        if (mode == ServiceVisibilityMode.Off)
        {
            // Respect explicit user choice to turn visibility Off for this session
            _defaultVisibilityAppliedThisSession = true;
        }

        ulong? duration = mode == ServiceVisibilityMode.Everyone
            ? JustDropProtocol.DefaultEveryoneTimeoutSecs
            : null;

        var result = await _rpc.SetVisibilityAsync(mode, duration, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            _defaultVisibilityAppliedThisSession = true;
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

        DispatchToUi(() =>
        {
            LastError = result.Error;
            OnPropertyChanged(nameof(VisibilityMode));
        });
        return false;
    }

    public async Task<List<PeerInfo>> RefreshPeersAsync(CancellationToken ct = default)
    {
        if (!IsServiceConnected || !IsRadioReady)
        {
            DispatchToUi(() =>
            {
                if (Peers.Count > 0)
                    Peers.Clear();
            });
            return new List<PeerInfo>();
        }

        var result = await _rpc.ListPeersAsync(ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            UpdatePeersCollection(result.Value);
            return result.Value;
        }
        return new List<PeerInfo>();
    }

    public async Task<DiagnosticsRpcResult?> RunDiagnosticsAsync(
        bool m1UsbOnly = false,
        CancellationToken ct = default,
        bool allowExperimentalTier3 = false)
    {
        var result = await _rpc
            .RunDiagnosticsAsync(m1UsbOnly, _localization.CurrentLocale, ct, allowExperimentalTier3)
            .ConfigureAwait(false);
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

    public async Task<RpcCallResult<StartBluetoothServiceResult>> StartBluetoothServiceAsync(
        CancellationToken ct = default)
    {
        var result = await _rpc.StartBluetoothServiceAsync(ct).ConfigureAwait(false);
        DispatchToUi(() => LastError = result.Success ? null : result.Error);
        return result;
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
                var prev = CaptureComputedProperties();
                if (_transfersById.TryGetValue(transferId, out var transfer))
                {
                    transfer.Stage = TransferCardStage.InProgress;
                    transfer.StartedAtUtc = DateTimeOffset.UtcNow;
                    transfer.LastUpdatedUtc = DateTimeOffset.UtcNow;
                    transfer.EstimatedRemaining = null;
                    ActiveTransfer = transfer;
                    TransferCardRequested?.Invoke(this, transfer);
                }
                else if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
                {
                    ActiveTransfer.Stage = TransferCardStage.InProgress;
                    ActiveTransfer.StartedAtUtc = DateTimeOffset.UtcNow;
                    ActiveTransfer.LastUpdatedUtc = DateTimeOffset.UtcNow;
                    ActiveTransfer.EstimatedRemaining = null;
                    TransferCardRequested?.Invoke(this, ActiveTransfer);
                }
                LastError = null;
                NotifyTransitionedComputedProperties(prev);
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
            return true;
        }

        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            LastError = result.Error;
            RemoveActiveTrackingOnUi(transferId);
            NotifyTransitionedComputedProperties(prev);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
        return false;
    }

    public async Task<bool> DeclineTransferAsync(ulong transferId, CancellationToken ct = default)
    {
        var result = await _rpc.DeclineTransferAsync(transferId, ct).ConfigureAwait(false);
        await InvokeOnUiAsync(() =>
        {
            var prev = CaptureComputedProperties();
            RemoveActiveTrackingOnUi(transferId);
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
            {
                ActiveTransfer = null;
            }
            if (!result.Success && result.Error?.Code != ServiceErrorCode.TransferNotFound)
            {
                LastError = result.Error;
            }
            if (IsTransferCardOpen?.Invoke() != true)
            {
                PromoteNextTransferOnUi();
            }
            else
            {
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
            NotifyTransitionedComputedProperties(prev);
        }).ConfigureAwait(false);
        return result.Success;
    }

    public async Task<bool> CancelTransferAsync(ulong transferId, CancellationToken ct = default)
    {
        // If SendFiles/SendUrls has not yet returned the real service transfer_id, queue the
        // cancellation locally so we never send a synthetic ID (which would fail with TransferNotFound)
        // and immediately forward CancelTransfer once the real ID arrives (US-05).
        if (IsSyntheticTransferId(transferId))
        {
            await InvokeOnUiAsync(() =>
            {
                var prev = CaptureComputedProperties();
                _pendingCancelSyntheticIds.Add(transferId);
                RemoveActiveTrackingOnUi(transferId);
                if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
                {
                    ActiveTransfer = null;
                }
                if (IsTransferCardOpen?.Invoke() != true)
                {
                    PromoteNextTransferOnUi();
                }
                else
                {
                    TrayStateChanged?.Invoke(this, EventArgs.Empty);
                }
                NotifyTransitionedComputedProperties(prev);
            }).ConfigureAwait(false);
            return true;
        }

        var result = await _rpc.CancelTransferAsync(transferId, ct).ConfigureAwait(false);
        await InvokeOnUiAsync(() =>
        {
            var prev = CaptureComputedProperties();
            RemoveActiveTrackingOnUi(transferId);
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
            {
                ActiveTransfer = null;
            }
            if (!result.Success && result.Error?.Code != ServiceErrorCode.TransferNotFound)
            {
                LastError = result.Error;
            }
            if (IsTransferCardOpen?.Invoke() != true)
            {
                PromoteNextTransferOnUi();
            }
            else
            {
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
            NotifyTransitionedComputedProperties(prev);
        }).ConfigureAwait(false);
        return result.Success;
    }

    /// <summary>
    /// Public compatibility wrapper when a caller notifies card dismissal directly with a transfer ID.
    /// </summary>
    public void OnTransferCardDismissed(ulong dismissedTransferId) =>
        OnTransferCardClosed(dismissedTransferId);

    /// <summary>
    /// Called by <see cref="WindowLifecycleService"/> when <c>TransferCardWindow</c> closes so
    /// completed/failed cards clear cleanly and any next queued transfer promotes immediately.
    /// </summary>
    internal void OnTransferCardClosed(ulong? closedTransferId)
    {
        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            if (closedTransferId.HasValue
                && _transfersById.TryGetValue(closedTransferId.Value, out var tracked)
                && tracked.Stage is TransferCardStage.Completed or TransferCardStage.Failed)
            {
                RemoveActiveTrackingOnUi(closedTransferId.Value);
            }

            if (ActiveTransfer is not null
                && (closedTransferId is null || ActiveTransfer.TransferId == closedTransferId.Value))
            {
                if (ActiveTransfer.Stage is TransferCardStage.Completed or TransferCardStage.Failed)
                {
                    RemoveActiveTrackingOnUi(ActiveTransfer.TransferId);
                    ActiveTransfer = null;
                }
            }

            if (ActiveTransfer is null && _transfersById.Count > 0)
            {
                PromoteNextTransferOnUi();
            }
            else
            {
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
            NotifyTransitionedComputedProperties(prev);
        });
    }

    public async Task<SendFilesResult?> SendFilesToPeerAsync(
        PeerInfo peer,
        IReadOnlyList<string> paths,
        CancellationToken ct = default)
    {
        var displayNames = new List<string>(paths.Count);
        foreach (var path in paths)
        {
            displayNames.Add(Path.GetFileName(path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)));
        }

        var syntheticTransferId = AllocateSyntheticTransferId();
        var defaultDeviceLabel = _localization.Get("DeviceDefaultLabel");
        var outbound = new ActiveTransferState
        {
            TransferId = syntheticTransferId,
            HasServerTransferId = false,
            Direction = TransferDirection.Outgoing,
            Stage = TransferCardStage.InProgress,
            PeerName = peer.ComputerName,
            PeerModel = string.IsNullOrWhiteSpace(peer.ModelName) ? defaultDeviceLabel : peer.ModelName,
            DeviceKind = ActiveTransferState.ClassifyDeviceModel(peer.ModelName, peer.ComputerName),
            FileNames = displayNames,
            CommittedPaths = new List<string>(paths),
            TotalBytes = 0,
            BytesTransferred = 0,
            StartedAtUtc = DateTimeOffset.UtcNow,
            LastUpdatedUtc = DateTimeOffset.UtcNow,
        };

        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            RegisterOrUpdateTransferOnUi(outbound, preferFocus: true);
            NotifyTransitionedComputedProperties(prev);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });

        try
        {
            var stats = await FilePickerHelper.CalculatePathsStatsAsync(paths, ct).ConfigureAwait(false);
            if (stats.TotalBytes > 0)
            {
                await InvokeOnUiAsync(() =>
                {
                    if (!_pendingCancelSyntheticIds.Contains(syntheticTransferId)
                        && outbound.TotalBytes == 0)
                    {
                        outbound.TotalBytes = stats.TotalBytes;
                        if (ActiveTransfer is not null && ActiveTransfer.TransferId == outbound.TransferId)
                        {
                            TransferCardRequested?.Invoke(this, outbound);
                        }
                    }
                }).ConfigureAwait(false);
            }
        }
        catch
        {
            // Non-fatal size calculation failure
        }

        var cancelledBeforeRpc = await InvokeOnUiAsync(() =>
        {
            if (!_pendingCancelSyntheticIds.Contains(syntheticTransferId))
                return false;

            var prev = CaptureComputedProperties();
            _pendingCancelSyntheticIds.Remove(syntheticTransferId);
            RemoveActiveTrackingOnUi(syntheticTransferId);
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == syntheticTransferId)
            {
                ActiveTransfer = null;
                PromoteNextTransferOnUi();
            }
            NotifyTransitionedComputedProperties(prev);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
            return true;
        }).ConfigureAwait(false);

        if (cancelledBeforeRpc)
        {
            return null;
        }

        var target = string.IsNullOrWhiteSpace(peer.Address) ? peer.PeerId : peer.Address;
        var result = await _rpc.SendFilesAsync(target, paths, ct).ConfigureAwait(false);
        ReconcileOutboundSendResult(syntheticTransferId, outbound, result);
        return result.Success ? result.Value : null;
    }

    public async Task<SendFilesResult?> SendUrlsToPeerAsync(
        PeerInfo peer,
        IReadOnlyList<string> rawUrls,
        CancellationToken ct = default)
    {
        var validUrls = new List<string>(rawUrls.Count);
        foreach (var raw in rawUrls)
        {
            if (SafeUrlHelper.TryExtractHttpUrl(raw, out var uri) && uri is not null)
            {
                validUrls.Add(uri.AbsoluteUri);
            }
        }

        if (validUrls.Count == 0)
            return null;

        var syntheticTransferId = AllocateSyntheticTransferId();
        var defaultDeviceLabel = _localization.Get("DeviceDefaultLabel");
        var outbound = new ActiveTransferState
        {
            TransferId = syntheticTransferId,
            HasServerTransferId = false,
            Direction = TransferDirection.Outgoing,
            Stage = TransferCardStage.InProgress,
            PeerName = peer.ComputerName,
            PeerModel = string.IsNullOrWhiteSpace(peer.ModelName) ? defaultDeviceLabel : peer.ModelName,
            DeviceKind = ActiveTransferState.ClassifyDeviceModel(peer.ModelName, peer.ComputerName),
            Urls = validUrls,
            TotalBytes = 0,
            BytesTransferred = 0,
            StartedAtUtc = DateTimeOffset.UtcNow,
            LastUpdatedUtc = DateTimeOffset.UtcNow,
        };

        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            RegisterOrUpdateTransferOnUi(outbound, preferFocus: true);
            NotifyTransitionedComputedProperties(prev);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });

        var target = string.IsNullOrWhiteSpace(peer.Address) ? peer.PeerId : peer.Address;
        var result = await _rpc.SendUrlsAsync(target, validUrls, ct).ConfigureAwait(false);
        ReconcileOutboundSendResult(syntheticTransferId, outbound, result);
        return result.Success ? result.Value : null;
    }

    private void ReconcileOutboundSendResult(
        ulong syntheticTransferId,
        ActiveTransferState outbound,
        RpcCallResult<SendFilesResult> result)
    {
        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            var wasEarlyCancelled = _pendingCancelSyntheticIds.Remove(syntheticTransferId);
            RemoveActiveTrackingOnUi(syntheticTransferId);

            if (result.Success && result.Value is not null)
            {
                var outcome = result.Value.Outcome;
                var assignedId = result.Value.TransferId;
                BufferedEarlyTransferEvents? buffered = null;

                if (assignedId.HasValue)
                {
                    outbound.TransferId = assignedId.Value;
                    outbound.HasServerTransferId = true;
                    _earlyTransferEventsById.Remove(assignedId.Value, out buffered);
                }

                if (wasEarlyCancelled)
                {
                    if (assignedId.HasValue
                        && outcome.Kind == SendOutcomeKind.Queued
                        && buffered?.Completed is null
                        && buffered?.Failed is null)
                    {
                        _ = _rpc.CancelTransferAsync(assignedId.Value, _cts.Token);
                    }
                    if (ActiveTransfer is not null
                        && (ActiveTransfer.TransferId == syntheticTransferId
                            || (assignedId.HasValue && ActiveTransfer.TransferId == assignedId.Value)))
                    {
                        ActiveTransfer = null;
                        PromoteNextTransferOnUi();
                    }
                    NotifyTransitionedComputedProperties(prev);
                    TrayStateChanged?.Invoke(this, EventArgs.Empty);
                    return;
                }

                if (outcome.Kind == SendOutcomeKind.Queued)
                {
                    outbound.Stage = TransferCardStage.InProgress;
                    RegisterOrUpdateTransferOnUi(outbound, preferFocus: false);

                    // Replay any early TransferProgress / TransferCompleted / TransferFailed events
                    // that arrived on _eventRpc before SendFiles/SendUrls returned (US-05).
                    if (buffered?.LatestProgress is not null)
                    {
                        ApplyProgressToTransferOnUi(outbound, buffered.LatestProgress);
                    }
                    if (buffered?.Completed is not null)
                    {
                        ApplyCompletedToTransferOnUi(outbound, buffered.Completed);
                        NotifyTransitionedComputedProperties(prev);
                        return;
                    }
                    if (buffered?.Failed is not null)
                    {
                        ApplyFailedToTransferOnUi(outbound, buffered.Failed.Reason);
                        NotifyTransitionedComputedProperties(prev);
                        return;
                    }

                    if (ActiveTransfer is not null && ActiveTransfer.TransferId == outbound.TransferId)
                    {
                        TransferCardRequested?.Invoke(this, outbound);
                    }
                    NotifyTransitionedComputedProperties(prev);
                    TrayStateChanged?.Invoke(this, EventArgs.Empty);
                    return;
                }

                if (outcome.Kind == SendOutcomeKind.Delivered)
                {
                    outbound.Stage = TransferCardStage.Completed;
                    outbound.BytesTransferred = outbound.TotalBytes;
                    outbound.EstimatedRemaining = null;
                    outbound.LastUpdatedUtc = DateTimeOffset.UtcNow;
                    RecordHistoryOnceOnUi(outbound, succeeded: true);
                    ShowTerminalTransferOrPromoteOfferOnUi(outbound);
                    NotifyTransitionedComputedProperties(prev);
                    TrayStateChanged?.Invoke(this, EventArgs.Empty);
                    return;
                }

                string failReason;
                if (outcome.Kind == SendOutcomeKind.Declined)
                {
                    var declinedText = _localization.Get("TransferDeclinedByPeer");
                    failReason = string.Equals(declinedText, "TransferDeclinedByPeer", StringComparison.Ordinal)
                        ? _localization.Get("TransferBtnDecline")
                        : declinedText;
                }
                else
                {
                    failReason = LocalizationService.SanitizeErrorText(outcome.FailureReason ?? string.Empty);
                }
                ApplyFailedToTransferOnUi(outbound, failReason);
                NotifyTransitionedComputedProperties(prev);
                return;
            }

            if (wasEarlyCancelled)
            {
                if (ActiveTransfer is not null && ActiveTransfer.TransferId == syntheticTransferId)
                {
                    ActiveTransfer = null;
                    PromoteNextTransferOnUi();
                }
                NotifyTransitionedComputedProperties(prev);
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
                return;
            }

            LastError = result.Error;
            ApplyFailedToTransferOnUi(
                outbound,
                result.Error?.WhatHappened ?? _localization.Get("TransferFailedTitle"));
            NotifyTransitionedComputedProperties(prev);
        });
    }

    public async Task<RpcCallResult<SetDeviceNameResult>> SetDeviceNameAsync(
        string deviceName,
        CancellationToken ct = default)
    {
        if (!SafeUrlHelper.TryValidateDeviceName(deviceName, out var trimmed))
        {
            return RpcCallResult<SetDeviceNameResult>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.InvalidParams,
                    "SettingsDeviceNameInvalidWhat",
                    "SettingsDeviceNameInvalidWhy",
                    "SettingsDeviceNameInvalidFix"));
        }

        var result = await _rpc.SetDeviceNameAsync(trimmed, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            _pendingDeviceNameSync = false;
            var canonical = string.IsNullOrWhiteSpace(result.Value.DeviceName)
                ? trimmed
                : result.Value.DeviceName;
            DispatchToUi(() =>
            {
                Settings.DeviceName = canonical;
                Settings.DeviceNameCustomized = true;
                PersistSettingsFileOnly();
                LastError = null;
                OnPropertyChanged(nameof(Settings));
            });
            return result;
        }

        // Only queue offline sync when service is genuinely offline; reject invalid/busy RPC errors without mutating Settings.
        if (result.Error?.Code == ServiceErrorCode.ServiceOffline)
        {
            _pendingDeviceNameSync = true;
            DispatchToUi(() =>
            {
                Settings.DeviceName = trimmed;
                Settings.DeviceNameCustomized = true;
                PersistSettingsFileOnly();
                OnPropertyChanged(nameof(Settings));
            });
        }

        return result;
    }

    public async Task<RpcCallResult<SetReceiveDirectoryResult>> SetSaveDirectoryAsync(
        string newPath,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(newPath))
        {
            return RpcCallResult<SetReceiveDirectoryResult>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.InvalidParams,
                    "SettingsSaveDirFailedWhat",
                    "SettingsSaveDirFailedWhy",
                    "SettingsSaveDirFailedFix"));
        }

        try
        {
            Directory.CreateDirectory(newPath);
        }
        catch
        {
            return RpcCallResult<SetReceiveDirectoryResult>.Fail(
                _localization.CreateThreePartError(
                    ServiceErrorCode.IoError,
                    "SettingsSaveDirFailedWhat",
                    "SettingsSaveDirFailedWhy",
                    "SettingsSaveDirFailedFix"));
        }

        var result = await _rpc.SetReceiveDirectoryAsync(newPath, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            var canonical = string.IsNullOrWhiteSpace(result.Value.ReceiveDir)
                ? newPath
                : result.Value.ReceiveDir;
            _lastSyncedReceiveDir = canonical;
            _lastServiceReceiveDir = canonical;
            _failedSyncReceiveDir = null;
            DispatchToUi(() =>
            {
                Settings.SaveDirectory = canonical;
                PersistSettingsFileOnly();
                LastError = null;
                OnPropertyChanged(nameof(Settings));
            });
            return result;
        }

        if (result.Error?.Code == ServiceErrorCode.ServiceOffline)
        {
            _lastSyncedReceiveDir = null;
            _failedSyncReceiveDir = null;
            DispatchToUi(() =>
            {
                Settings.SaveDirectory = newPath;
                PersistSettingsFileOnly();
                OnPropertyChanged(nameof(Settings));
            });
        }
        else if (result.Error is not null && result.Error.Code != ServiceErrorCode.IpcError)
        {
            RollbackRejectedReceiveDirectory(newPath, result.Error);
        }

        return result;
    }

    public async Task<RpcCallResult<AutoReleasePolicyResult>> SetAutoReleasePolicyAsync(
        bool enabled,
        ulong idleSecs,
        CancellationToken ct = default)
    {
        var clamped = Math.Clamp(idleSecs, MinAutoReleaseIdleSecs, MaxAutoReleaseIdleSecs);
        var result = await _rpc.SetAutoReleasePolicyAsync(enabled, clamped, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            _pendingAutoReleaseSync = false;
            DispatchToUi(() =>
            {
                Settings.AutoReleaseEnabled = result.Value.Enabled;
                Settings.AutoReleaseIdleSecs = result.Value.IdleSecs;
                Settings.AutoReleaseSynced = true;
                PersistSettingsFileOnly();
                LastError = null;
                OnPropertyChanged(nameof(Settings));
            });
            return result;
        }

        if (result.Error?.Code == ServiceErrorCode.ServiceOffline)
        {
            _pendingAutoReleaseSync = true;
            DispatchToUi(() =>
            {
                Settings.AutoReleaseEnabled = enabled;
                Settings.AutoReleaseIdleSecs = clamped;
                PersistSettingsFileOnly();
                OnPropertyChanged(nameof(Settings));
            });
        }

        return result;
    }

    public async Task RefreshIdentityAndContactsAsync(CancellationToken ct = default)
    {
        var idResult = await _rpc.GetIdentityStatusAsync(ct).ConfigureAwait(false);
        if (idResult.Success && idResult.Value is not null)
        {
            _lastIdentitySyncUtc = DateTimeOffset.UtcNow;
            await ApplyIdentityStatusAsync(idResult.Value).ConfigureAwait(false);
        }

        var contactsResult = await _rpc.ListContactsAsync(ct).ConfigureAwait(false);
        if (contactsResult.Success && contactsResult.Value is not null)
        {
            await ApplyIdentityContactsAsync(contactsResult.Value).ConfigureAwait(false);
        }
    }

    public async Task<RpcCallResult<IdentityStatusDto>> SignInIdentityAsync(
        SignInIdentityParams parameters,
        CancellationToken ct = default)
    {
        var result = await _rpc.SignInIdentityAsync(parameters, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            var autoAccept = parameters.AutoAcceptOwnDevices ?? Settings.AutoAcceptOwnDevices;
            await InvokeOnUiAsync(() =>
            {
                _lastConfirmedAutoAcceptOwnDevices = autoAccept;
                Settings.AutoAcceptOwnDevices = autoAccept;
                PersistSettingsFileOnly();
            }).ConfigureAwait(false);
            _lastIdentitySyncUtc = DateTimeOffset.UtcNow;
            await ApplyIdentityStatusAsync(result.Value).ConfigureAwait(false);
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
        }
        return result;
    }

    public Task<RpcCallResult<TrustedContactDto>> AddContactAsync(
        string label,
        string identifier,
        string kind,
        CancellationToken ct) =>
        AddContactAsync(label, identifier, kind, defaultCountryCode: null, ct);

    public async Task<RpcCallResult<TrustedContactDto>> AddContactAsync(
        string label,
        string identifier,
        string kind,
        string? defaultCountryCode = null,
        CancellationToken ct = default)
    {
        var result = await _rpc.AddContactAsync(label, identifier, kind, defaultCountryCode, ct).ConfigureAwait(false);
        if (result.Success)
        {
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
        }
        return result;
    }

    public async Task<RpcCallResult<RemoveContactResult>> RemoveContactAsync(
        string hashHex,
        CancellationToken ct = default)
    {
        var result = await _rpc.RemoveContactAsync(hashHex, ct).ConfigureAwait(false);
        if (result.Success)
        {
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
        }
        return result;
    }

    public async Task<RpcCallResult<OwnDeviceDto>> RegisterOwnDeviceAsync(
        string deviceName,
        string certPem,
        CancellationToken ct = default)
    {
        var result = await _rpc.RegisterOwnDeviceAsync(deviceName, certPem, ct).ConfigureAwait(false);
        if (result.Success)
        {
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
        }
        return result;
    }

    public async Task<RpcCallResult<RemoveOwnDeviceResult>> RemoveOwnDeviceAsync(
        string certFingerprintSha256,
        CancellationToken ct = default)
    {
        var result = await _rpc.RemoveOwnDeviceAsync(certFingerprintSha256, ct).ConfigureAwait(false);
        if (result.Success)
        {
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
        }
        return result;
    }

    public bool OpenValidatedUrl(string? rawUrl) => SafeUrlHelper.TryOpenInBrowser(rawUrl);

    public void ClearTransferHistory()
    {
        DispatchToUi(() =>
        {
            RecentTransfers.Clear();
            SaveTransferHistory();
        });
    }

    public async Task<RestoreReport?> RestoreWifiAsync(bool emitTrayNotification = false, CancellationToken ct = default)
    {
        var result = await _rpc.RestoreWifiAsync(ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            var report = result.Value;
            DispatchToUi(() =>
            {
                var prev = CaptureComputedProperties();
                var summary = ApplyRestoreReportUi(report);

                NotifyTransitionedComputedProperties(prev);
                TrayStateChanged?.Invoke(this, EventArgs.Empty);

                if (emitTrayNotification)
                {
                    var title = report.Succeeded
                        ? _localization.Get("TrayRestoreWifiNotifyTitleOk")
                        : _localization.Get("TrayRestoreWifiNotifyTitleFail");
                    UserNotificationRequested?.Invoke(this, (title, summary, !report.Succeeded));
                }
            });
            return report;
        }

        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            LastError = result.Error;
            NotifyTransitionedComputedProperties(prev);
            if (emitTrayNotification && result.Error is not null)
            {
                UserNotificationRequested?.Invoke(
                    this,
                    (_localization.Get("TrayRestoreWifiNotifyTitleFail"), result.Error.WhatHappened, true));
            }
        });
        return null;
    }

    private string ApplyRestoreReportUi(RestoreReport report)
    {
        var summary = _localization.IsChinese ? report.SummaryZh : report.SummaryEn;
        if (string.IsNullOrWhiteSpace(summary))
        {
            summary = report.Succeeded
                ? _localization.Get("AboutRestoreWifiSuccess")
                : _localization.Get("AboutRestoreWifiFailed");
        }
        if (report.RebootRequired)
        {
            summary = $"{summary} {_localization.Get("AboutRestoreWifiRebootHint")}";
        }

        RadioState = RadioLifecycleState.Idle;
        ActiveRadio = null;
        VisibilityMode = ServiceVisibilityMode.Off;
        EveryoneExpiresAtUnixMs = null;
        _defaultVisibilityAppliedThisSession = false;
        UpdateCountdownDisplay();

        if (report.Succeeded)
        {
            StatusBannerMessage = summary;
            LastError = null;
        }
        else
        {
            StatusBannerMessage = null;
            LastError = new UserFriendlyError
            {
                Code = ServiceErrorCode.WatchdogError,
                WhatHappened = _localization.Get("AboutRestoreWifiFailed"),
                Why = summary,
                HowToFix = report.RebootRequired
                    ? _localization.Get("AboutRestoreWifiRebootHint")
                    : _localization.Get("AboutRestoreWifiRetryHint"),
            };
        }

        return summary;
    }

    public void ApplyServiceEvent(ServiceEvent ev)
    {
        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            var notifyTray = true;
            var defaultLabel = _localization.Get("DeviceDefaultLabel");

            switch (ev)
            {
                case StateChangedEvent st:
                    RadioState = st.To;
                    if (st.To is RadioLifecycleState.Idle or RadioLifecycleState.Restoring or RadioLifecycleState.Unsupported)
                    {
                        ActiveRadio = null;
                        if (st.To == RadioLifecycleState.Idle)
                        {
                            Peers.Clear();
                            _defaultVisibilityAppliedThisSession = false;
                        }
                    }
                    UpdateCountdownDisplay();
                    break;

                case VisibilityChangedEvent vis:
                    VisibilityMode = vis.Mode;
                    EveryoneExpiresAtUnixMs = vis.ExpiresAtUnixMs;
                    UpdateCountdownDisplay();
                    break;

                case PeersUpdatedEvent peersEv:
                    UpdatePeersCollectionUi(peersEv.Peers);
                    notifyTray = false;
                    break;

                case TransferIncomingEvent incoming:
                    if (_transfersById.ContainsKey(incoming.TransferId))
                        break;

                    var incomingUrls = new List<string>();
                    if (incoming.Urls is not null)
                    {
                        foreach (var rawUrl in incoming.Urls)
                        {
                            if (SafeUrlHelper.TryValidateHttpUrl(rawUrl, out var parsed) && parsed is not null)
                            {
                                incomingUrls.Add(parsed.AbsoluteUri);
                            }
                        }
                    }

                    var transfer = new ActiveTransferState
                    {
                        TransferId = incoming.TransferId,
                        HasServerTransferId = true,
                        Direction = TransferDirection.Incoming,
                        Stage = TransferCardStage.IncomingOffer,
                        PeerName = string.IsNullOrWhiteSpace(incoming.SenderName) ? defaultLabel : incoming.SenderName,
                        PeerModel = string.IsNullOrWhiteSpace(incoming.SenderModel) ? defaultLabel : incoming.SenderModel,
                        DeviceKind = ActiveTransferState.ClassifyDeviceModel(incoming.SenderModel, incoming.SenderName),
                        FileNames = new List<string>(incoming.Files ?? new List<string>()),
                        Urls = incomingUrls,
                        TotalBytes = incoming.TotalBytes,
                        ThumbnailBase64 = incoming.ThumbnailBase64,
                        StartedAtUtc = DateTimeOffset.UtcNow,
                        LastUpdatedUtc = DateTimeOffset.UtcNow,
                    };
                    RegisterOrUpdateTransferOnUi(transfer, preferFocus: true);
                    break;

                case TransferProgressEvent progress:
                    if (_transfersById.TryGetValue(progress.TransferId, out var progressTarget))
                    {
                        ApplyProgressToTransferOnUi(progressTarget, progress);
                        var nowTick = Environment.TickCount64;
                        if ((nowTick - _lastProgressTrayUpdateTickMs) >= ProgressTrayUpdateMinIntervalMs
                            || (progress.TotalBytes > 0 && progress.BytesTransferred >= progress.TotalBytes))
                        {
                            _lastProgressTrayUpdateTickMs = nowTick;
                        }
                        else
                        {
                            notifyTray = false;
                        }
                    }
                    else
                    {
                        BufferEarlyTransferEventOnUi(progress.TransferId, progress: progress);
                        notifyTray = false;
                    }
                    break;

                case TransferCompletedEvent completed:
                    if (_transfersById.TryGetValue(completed.TransferId, out var completedTarget))
                    {
                        ApplyCompletedToTransferOnUi(completedTarget, completed);
                        notifyTray = false; // Already raised inside ApplyCompletedToTransferOnUi
                    }
                    else
                    {
                        BufferEarlyTransferEventOnUi(completed.TransferId, completed: completed);
                        notifyTray = false;
                    }
                    break;

                case UrlsReceivedEvent urlsEv:
                    var validUrls = new List<string>(urlsEv.Urls.Count);
                    foreach (var rawUrl in urlsEv.Urls)
                    {
                        if (SafeUrlHelper.TryValidateHttpUrl(rawUrl, out var parsed) && parsed is not null)
                        {
                            validUrls.Add(parsed.AbsoluteUri);
                        }
                    }
                    if (validUrls.Count == 0)
                        break;

                    var senderName = string.IsNullOrWhiteSpace(urlsEv.SenderName)
                        ? defaultLabel
                        : urlsEv.SenderName;
                    if (_transfersById.TryGetValue(urlsEv.TransferId, out var existingUrlTransfer))
                    {
                        existingUrlTransfer.Stage = TransferCardStage.Completed;
                        existingUrlTransfer.Urls = validUrls;
                        existingUrlTransfer.EstimatedRemaining = null;
                        existingUrlTransfer.LastUpdatedUtc = DateTimeOffset.UtcNow;
                        RemoveActiveTrackingOnUi(existingUrlTransfer.TransferId);
                        RecordHistoryOnceOnUi(existingUrlTransfer, succeeded: true);
                        ShowTerminalTransferOrPromoteOfferOnUi(existingUrlTransfer);
                    }
                    else
                    {
                        var urlTransfer = new ActiveTransferState
                        {
                            TransferId = urlsEv.TransferId,
                            HasServerTransferId = true,
                            Direction = TransferDirection.Incoming,
                            Stage = TransferCardStage.Completed,
                            PeerName = senderName,
                            PeerModel = defaultLabel,
                            DeviceKind = ActiveTransferState.ClassifyDeviceModel(null, senderName),
                            Urls = validUrls,
                            StartedAtUtc = DateTimeOffset.UtcNow,
                            LastUpdatedUtc = DateTimeOffset.UtcNow,
                        };
                        RecordHistoryOnceOnUi(urlTransfer, succeeded: true);
                        ShowTerminalTransferOrPromoteOfferOnUi(urlTransfer);
                    }
                    break;

                case TransferFailedEvent failed:
                    if (_transfersById.TryGetValue(failed.TransferId, out var failedTarget))
                    {
                        ApplyFailedToTransferOnUi(failedTarget, failed.Reason);
                        notifyTray = false; // Already raised inside ApplyFailedToTransferOnUi
                    }
                    else
                    {
                        BufferEarlyTransferEventOnUi(failed.TransferId, failed: failed);
                        notifyTray = false;
                    }
                    break;

                case WifiRestoredEvent restored:
                    ApplyRestoreReportUi(restored.Report);
                    break;

                case ShutdownRequestedEvent:
                    _defaultVisibilityAppliedThisSession = false;
                    _hasHydratedIdentityForConnection = false;
                    _lastIdentitySyncUtc = DateTimeOffset.MinValue;
                    _failedSyncReceiveDir = null;
                    ClearTransientServiceStateOnDisconnect(clearTransfers: true);
                    notifyTray = false; // Already raised inside ClearTransientServiceStateOnDisconnect
                    break;
            }

            NotifyTransitionedComputedProperties(prev);
            if (notifyTray)
            {
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
        });
    }

    // ========================================================================
    // Settings Persistence & OS Integrations
    // ========================================================================

    public void SaveSettings()
    {
        try
        {
            PersistSettingsFileOnly();

            // Only touch HKCU\...\Run when the user explicitly changed AutoStart (US-11).
            if (Settings.AutoStart != _lastAppliedAutoStart)
            {
                if (ApplyAutoStartRegistry(Settings.AutoStart))
                {
                    _lastAppliedAutoStart = Settings.AutoStart;
                }
                else
                {
                    Settings.AutoStart = _lastAppliedAutoStart;
                    PersistSettingsFileOnly();
                    LastError = _localization.CreateThreePartError(
                        ServiceErrorCode.IoError,
                        "SettingsAutoStartFailedWhat",
                        "SettingsAutoStartFailedWhy",
                        "SettingsAutoStartFailedFix");
                    OnPropertyChanged(nameof(Settings));
                }
            }

            _localization.ApplyPreference(Settings.Language);
            _theme.ApplySettings(Settings.Theme, Settings.AccentColor);

            if (!string.Equals(_lastSyncedReceiveDir, Settings.SaveDirectory, StringComparison.OrdinalIgnoreCase))
            {
                _ = SyncReceiveDirectoryToServiceAsync(Settings.SaveDirectory, _cts.Token);
            }

            if (Settings.DefaultVisibility != _lastDefaultVisibility)
            {
                _lastDefaultVisibility = Settings.DefaultVisibility;
                if (IsServiceConnected)
                {
                    // SettingsViewModel awaits SetVisibilityAsync directly with user feedback;
                    // mark session applied here without firing a duplicate SetVisibility RPC.
                    _defaultVisibilityAppliedThisSession = true;
                }
            }
        }
        catch
        {
            // Non-fatal persistence failure
        }
    }

    public void PersistWindowGeometry(int widthDip, int heightDip, bool maximized)
    {
        if (widthDip < 400 || heightDip < 300)
            return;

        Settings.WindowWidth = widthDip;
        Settings.WindowHeight = heightDip;
        Settings.WindowMaximized = maximized;
        PersistSettingsFileOnly();
    }

    public void DismissOnboarding()
    {
        if (Settings.OnboardingDismissed)
            return;
        Settings.OnboardingDismissed = true;
        PersistSettingsFileOnly();
        DispatchToUi(() => OnPropertyChanged(nameof(Settings)));
    }

    /// <summary>
    /// Updates the HKCU Windows Run key ONLY when the user explicitly toggles AutoStart.
    /// Returns <c>false</c> and leaves <see cref="AppSettings.AutoStart"/> unchanged on error.
    /// </summary>
    public bool SetAutoStart(bool enable, out UserFriendlyError? error)
    {
        error = null;
        if (!ApplyAutoStartRegistry(enable))
        {
            error = _localization.CreateThreePartError(
                ServiceErrorCode.IoError,
                "SettingsAutoStartFailedWhat",
                "SettingsAutoStartFailedWhy",
                "SettingsAutoStartFailedFix");
            LastError = error;
            return false;
        }

        _lastAppliedAutoStart = enable;
        Settings.AutoStart = enable;
        PersistSettingsFileOnly();
        LastError = null;
        OnPropertyChanged(nameof(Settings));
        return true;
    }

    private void PersistSettingsFileOnly()
    {
        try
        {
            var dir = Path.GetDirectoryName(_settingsPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var tmpPath = _settingsPath + $".{Guid.NewGuid():N}.tmp";
            try
            {
                var json = JsonSerializer.Serialize(Settings, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(tmpPath, json);
                File.Move(tmpPath, _settingsPath, overwrite: true);
            }
            catch
            {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { /* ignore */ }
                throw;
            }
        }
        catch
        {
            // Non-fatal persistence failure
        }
    }

    public async Task SignOutAppleIdAsync(CancellationToken ct = default)
    {
        // Ask justdrop-service to wipe its own DPAPI blobs & zeroize in-memory keys first.
        // Only clear UI signed-in state when the service confirms sign-out succeeded (US-11).
        var rpcRes = await _rpc.SignOutIdentityAsync(ct).ConfigureAwait(false);
        if (!rpcRes.Success || rpcRes.Value is null || !rpcRes.Value.SignedOut)
        {
            DispatchToUi(() =>
            {
                LastError = rpcRes.Error ?? _localization.CreateThreePartError(
                    ServiceErrorCode.IdentityError,
                    "ErrorOfflineWhat",
                    "ErrorOfflineWhy",
                    "ErrorOfflineFix");
                OnPropertyChanged(nameof(Settings));
            });
            return;
        }

        _lastIdentitySyncUtc = DateTimeOffset.UtcNow;
        await ApplyIdentityStatusAsync(rpcRes.Value.Status).ConfigureAwait(false);
        ClearLocalIdentityUiState(clearError: true);
        await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
    }

    private Task ApplyIdentityStatusAsync(IdentityStatusDto status)
    {
        return InvokeOnUiAsync(() =>
        {
            var prev = CaptureComputedProperties();
            var nextSignedIn = status.Kind is IdentityStatusKind.Active or IdentityStatusKind.ExpiringSoon;
            var nextContactCount = Math.Max(status.ContactCount, TrustedContacts.Count);
            var changed = Settings.AppleIdSignedIn != nextSignedIn
                || !string.Equals(Settings.AppleIdAccountHint, status.AccountHintRedacted, StringComparison.Ordinal)
                || Settings.AppleIdOwnDeviceCount != status.OwnDeviceCount
                || Settings.AppleIdContactCount != nextContactCount;

            Settings.AppleIdSignedIn = nextSignedIn;
            Settings.AppleIdAccountHint = status.AccountHintRedacted;
            Settings.AppleIdOwnDeviceCount = status.OwnDeviceCount;
            Settings.AppleIdContactCount = nextContactCount;

            if (!nextSignedIn)
            {
                if (Settings.AutoAcceptOwnDevices)
                {
                    Settings.AutoAcceptOwnDevices = false;
                    changed = true;
                }
                _lastConfirmedAutoAcceptOwnDevices = false;
                if (OwnDevices.Count > 0)
                {
                    OwnDevices.Clear();
                    changed = true;
                }
            }

            if (changed)
            {
                OnPropertyChanged(nameof(Settings));
            }
            NotifyTransitionedComputedProperties(prev);
        });
    }

    private Task ApplyIdentityContactsAsync(IdentityContactsResult contactsResult)
    {
        return InvokeOnUiAsync(() =>
        {
            var prev = CaptureComputedProperties();
            TrustedContacts.Clear();
            foreach (var c in contactsResult.Contacts)
            {
                TrustedContacts.Add(c);
            }

            OwnDevices.Clear();
            foreach (var d in contactsResult.OwnDevices)
            {
                OwnDevices.Add(d);
            }

            Settings.AppleIdContactCount = TrustedContacts.Count;
            Settings.AppleIdOwnDeviceCount = OwnDevices.Count;
            OnPropertyChanged(nameof(Settings));
            NotifyTransitionedComputedProperties(prev);
        });
    }

    public void SignOutAppleId()
    {
        ClearLocalIdentityUiState(clearError: false);
    }

    private void ClearLocalIdentityUiState(bool clearError)
    {
        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();
            OwnDevices.Clear();
            Settings.AppleIdSignedIn = false;
            Settings.AppleIdAccountHint = null;
            Settings.AppleIdOwnDeviceCount = 0;
            Settings.AutoAcceptOwnDevices = false;
            _lastConfirmedAutoAcceptOwnDevices = false;
            if (clearError)
            {
                LastError = null;
            }
            PersistSettingsFileOnly();
            OnPropertyChanged(nameof(Settings));
            NotifyTransitionedComputedProperties(prev);
        });
    }

    /// <summary>
    /// Opens Explorer to the saved folder or selects a specific file.
    /// Returns <c>false</c> when <paramref name="specificPath"/> was supplied but no longer exists on disk.
    /// </summary>
    public bool OpenDownloadsFolder(string? specificPath = null)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(specificPath))
            {
                if (!File.Exists(specificPath) && !Directory.Exists(specificPath))
                {
                    return false;
                }

                var specificArgs = File.Exists(specificPath)
                    ? $"/select,\"{specificPath}\""
                    : $"\"{specificPath}\"";
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = specificArgs,
                    UseShellExecute = true,
                });
                return true;
            }

            var target = Settings.SaveDirectory;
            if (!Directory.Exists(target))
            {
                Directory.CreateDirectory(target);
            }

            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{target}\"",
                UseShellExecute = true,
            });
            return true;
        }
        catch
        {
            return false;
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
                    await SyncReceiveDirectoryToServiceAsync(Settings.SaveDirectory, ct).ConfigureAwait(false);
                    await SyncPendingSettingsToServiceAsync(ct).ConfigureAwait(false);

                    // Refresh Apple ID identity & standalone contacts on initial connect and periodically (~30s)
                    // so session expirations or CLI changes stay synchronized without opening Settings (US-13).
                    var hasContactsOrIdentity = await RefreshIdentityIfDueAsync(ct).ConfigureAwait(false);

                    // Apply user's configured DefaultVisibility once per service session once radio is ready (UP-04).
                    await ApplyDefaultVisibilityIfNeededAsync(statusRes.Value, hasContactsOrIdentity, ct)
                        .ConfigureAwait(false);

                    if (statusRes.Value.State is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie)
                    {
                        var peersRes = await _rpc.ListPeersAsync(ct).ConfigureAwait(false);
                        if (peersRes.Success && peersRes.Value is not null)
                        {
                            UpdatePeersCollection(peersRes.Value);
                        }
                    }
                    else
                    {
                        DispatchToUi(() =>
                        {
                            if (Peers.Count > 0) Peers.Clear();
                        });
                    }

                    await Task.Delay(2500, ct).ConfigureAwait(false);
                }
                else
                {
                    _defaultVisibilityAppliedThisSession = false;
                    _hasHydratedIdentityForConnection = false;
                    _lastIdentitySyncUtc = DateTimeOffset.MinValue;
                    _failedSyncReceiveDir = null;
                    DispatchToUi(() => ClearTransientServiceStateOnDisconnect(clearTransfers: true));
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

    private async Task<bool> RefreshIdentityIfDueAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (!_hasHydratedIdentityForConnection)
        {
            _hasHydratedIdentityForConnection = true;
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
            return await InvokeOnUiAsync(() => HasContactsOrIdentity).ConfigureAwait(false);
        }

        if (_lastIdentitySyncUtc != DateTimeOffset.MinValue
            && (now - _lastIdentitySyncUtc) < IdentityPeriodicRefreshInterval)
        {
            return await InvokeOnUiAsync(() => HasContactsOrIdentity).ConfigureAwait(false);
        }

        var idResult = await _rpc.GetIdentityStatusAsync(ct).ConfigureAwait(false);
        if (idResult.Success && idResult.Value is not null)
        {
            _lastIdentitySyncUtc = now;
            var prevContactCount = Settings.AppleIdContactCount;
            var prevDeviceCount = Settings.AppleIdOwnDeviceCount;
            await ApplyIdentityStatusAsync(idResult.Value).ConfigureAwait(false);
            if (idResult.Value.ContactCount != prevContactCount || idResult.Value.OwnDeviceCount != prevDeviceCount)
            {
                var contactsResult = await _rpc.ListContactsAsync(ct).ConfigureAwait(false);
                if (contactsResult.Success && contactsResult.Value is not null)
                {
                    await ApplyIdentityContactsAsync(contactsResult.Value).ConfigureAwait(false);
                }
            }
        }

        return await InvokeOnUiAsync(() => HasContactsOrIdentity).ConfigureAwait(false);
    }

    private async Task ApplyDefaultVisibilityIfNeededAsync(
        ServiceStatus status,
        bool hasContactsOrIdentity,
        CancellationToken ct)
    {
        if (_defaultVisibilityAppliedThisSession)
            return;

        if (status.State is not (RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie))
            return;

        _defaultVisibilityAppliedThisSession = true;
        var desired = Settings.DefaultVisibility;
        if (status.Visibility != ServiceVisibilityMode.Off || desired == ServiceVisibilityMode.Off)
            return;

        if (desired == ServiceVisibilityMode.ContactsOnly && !hasContactsOrIdentity)
            return;

        await SetVisibilityAsync(desired, promptContactsIfEmpty: false, ct: ct).ConfigureAwait(false);
    }

    private async Task SyncReceiveDirectoryToServiceAsync(string? saveDir, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(saveDir)) return;
        if (string.Equals(_lastSyncedReceiveDir, saveDir, StringComparison.OrdinalIgnoreCase)) return;
        if (string.Equals(_failedSyncReceiveDir, saveDir, StringComparison.OrdinalIgnoreCase)) return;

        try
        {
            Directory.CreateDirectory(saveDir);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or NotSupportedException)
        {
            RollbackRejectedReceiveDirectory(
                saveDir,
                _localization.CreateThreePartError(
                    ServiceErrorCode.InvalidParams,
                    "SettingsSaveDirFailedWhat",
                    "SettingsSaveDirFailedWhy",
                    "SettingsSaveDirFailedFix"));
            return;
        }

        try
        {
            var res = await _rpc.SetReceiveDirectoryAsync(saveDir, ct).ConfigureAwait(false);
            if (res.Success)
            {
                var confirmedDir = !string.IsNullOrWhiteSpace(res.Value?.ReceiveDir)
                    ? res.Value!.ReceiveDir
                    : saveDir;
                _lastSyncedReceiveDir = confirmedDir;
                _lastServiceReceiveDir = confirmedDir;
                _failedSyncReceiveDir = null;
                if (!string.Equals(Settings.SaveDirectory, confirmedDir, StringComparison.OrdinalIgnoreCase))
                {
                    DispatchToUi(() =>
                    {
                        Settings.SaveDirectory = confirmedDir;
                        PersistSettingsFileOnly();
                        OnPropertyChanged(nameof(Settings));
                    });
                }
                return;
            }

            // Transient offline/pipe fault: leave _lastSyncedReceiveDir unset to retry upon reconnect.
            if (res.Error is null || res.Error.Code is ServiceErrorCode.ServiceOffline or ServiceErrorCode.IpcError)
            {
                return;
            }

            // Explicit service rejection (UNC path, reparse point, restricted path, ACL failure):
            // surface LastError, roll back local SaveDirectory to the service's actual ReceiveDir,
            // and stop the silent 2.5s retry loop (US-12).
            RollbackRejectedReceiveDirectory(saveDir, res.Error);
        }
        catch (OperationCanceledException)
        {
            // Normal cancellation
        }
        catch
        {
            _failedSyncReceiveDir = saveDir;
        }
    }

    private void RollbackRejectedReceiveDirectory(string rejectedDir, UserFriendlyError error)
    {
        var fallbackDir = !string.IsNullOrWhiteSpace(_lastServiceReceiveDir)
            ? _lastServiceReceiveDir
            : null;
        _failedSyncReceiveDir = rejectedDir;
        _lastSyncedReceiveDir = fallbackDir ?? rejectedDir;

        DispatchToUi(() =>
        {
            LastError = error;
            if (fallbackDir is not null
                && !string.Equals(Settings.SaveDirectory, fallbackDir, StringComparison.OrdinalIgnoreCase))
            {
                Settings.SaveDirectory = fallbackDir;
                PersistSettingsFileOnly();
                OnPropertyChanged(nameof(Settings));
            }
        });
    }

    private async Task SyncPendingSettingsToServiceAsync(CancellationToken ct)
    {
        if (_pendingDeviceNameSync && SafeUrlHelper.TryValidateDeviceName(Settings.DeviceName, out var trimmed))
        {
            var res = await _rpc.SetDeviceNameAsync(trimmed, ct).ConfigureAwait(false);
            if (res.Success || res.Error?.Code != ServiceErrorCode.ServiceOffline)
            {
                _pendingDeviceNameSync = false;
            }
        }

        if (_pendingAutoReleaseSync)
        {
            var clamped = Math.Clamp(Settings.AutoReleaseIdleSecs, MinAutoReleaseIdleSecs, MaxAutoReleaseIdleSecs);
            var res = await _rpc.SetAutoReleasePolicyAsync(Settings.AutoReleaseEnabled, clamped, ct).ConfigureAwait(false);
            if (res.Success || res.Error?.Code != ServiceErrorCode.ServiceOffline)
            {
                _pendingAutoReleaseSync = false;
                DispatchToUi(() =>
                {
                    if (!Settings.AutoReleaseSynced)
                    {
                        Settings.AutoReleaseSynced = true;
                        PersistSettingsFileOnly();
                    }
                });
            }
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
                    var initEv = await _eventRpc.WaitEventsAsync(0, 0, ct).ConfigureAwait(false);
                    if (initEv.Success && initEv.Value is not null)
                    {
                        var hadPriorInstance = !string.IsNullOrEmpty(serviceInstanceId);
                        var sameInstance =
                            hadPriorInstance
                            && !string.IsNullOrEmpty(initEv.Value.InstanceId)
                            && string.Equals(serviceInstanceId, initEv.Value.InstanceId, StringComparison.Ordinal)
                            && initEv.Value.LatestSeq >= lastSeq;

                        if (!sameInstance)
                        {
                            // First launch OR service restarted: clear stale transfers from any dead
                            // service instance and jump to current head without replaying stale history.
                            if (hadPriorInstance)
                            {
                                _lastSyncedReceiveDir = null;
                                _failedSyncReceiveDir = null;
                                _defaultVisibilityAppliedThisSession = false;
                                _hasHydratedIdentityForConnection = false;
                                _lastIdentitySyncUtc = DateTimeOffset.MinValue;
                                DispatchToUi(ClearStaleTransfersOnUi);
                            }
                            serviceInstanceId = initEv.Value.InstanceId;
                            lastSeq = initEv.Value.LatestSeq;
                        }

                        var pendingRes = await _eventRpc.ListPendingTransfersAsync(ct).ConfigureAwait(false);
                        if (pendingRes.Success && pendingRes.Value is not null)
                        {
                            foreach (var offer in pendingRes.Value)
                            {
                                HydratePendingOffer(offer);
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
                        // Service restarted and reset its monotonic sequence counter: clear stale
                        // transfers, reset sync flags, reset cursor, and re-fetch ListPendingTransfers (US-07).
                        serviceInstanceId = evRes.Value.InstanceId;
                        lastSeq = 0;
                        _lastSyncedReceiveDir = null;
                        _failedSyncReceiveDir = null;
                        _defaultVisibilityAppliedThisSession = false;
                        _hasHydratedIdentityForConnection = false;
                        _lastIdentitySyncUtc = DateTimeOffset.MinValue;
                        DispatchToUi(ClearStaleTransfersOnUi);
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

                        var pendingAfterRestart = await _eventRpc.ListPendingTransfersAsync(ct).ConfigureAwait(false);
                        if (pendingAfterRestart.Success && pendingAfterRestart.Value is not null)
                        {
                            foreach (var offer in pendingAfterRestart.Value)
                            {
                                HydratePendingOffer(offer);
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
                if (IsAirDropEnabled
                    && VisibilityMode == ServiceVisibilityMode.Everyone
                    && EveryoneExpiresAtUnixMs.HasValue)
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

    private void HydratePendingOffer(PendingOfferSummary offer)
    {
        DispatchToUi(() =>
        {
            if (_transfersById.ContainsKey(offer.TransferId))
                return;

            var prev = CaptureComputedProperties();
            var validUrls = new List<string>();
            foreach (var rawUrl in offer.Urls)
            {
                if (SafeUrlHelper.TryValidateHttpUrl(rawUrl, out var uri) && uri is not null)
                    validUrls.Add(uri.AbsoluteUri);
            }

            var defaultLabel = _localization.Get("DeviceDefaultLabel");
            var transfer = new ActiveTransferState
            {
                TransferId = offer.TransferId,
                HasServerTransferId = true,
                Direction = TransferDirection.Incoming,
                Stage = TransferCardStage.IncomingOffer,
                PeerName = string.IsNullOrWhiteSpace(offer.SenderName) ? defaultLabel : offer.SenderName,
                PeerModel = string.IsNullOrWhiteSpace(offer.SenderModel) ? defaultLabel : offer.SenderModel,
                DeviceKind = ActiveTransferState.ClassifyDeviceModel(offer.SenderModel, offer.SenderName),
                FileNames = new List<string>(offer.FileNames),
                Urls = validUrls,
                TotalBytes = offer.TotalBytes,
                ThumbnailBase64 = offer.ThumbnailBase64,
                StartedAtUtc = DateTimeOffset.UtcNow,
                LastUpdatedUtc = DateTimeOffset.UtcNow,
            };
            RegisterOrUpdateTransferOnUi(transfer, preferFocus: false);
            NotifyTransitionedComputedProperties(prev);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    private void ApplyServiceStatus(ServiceStatus status)
    {
        if (!string.IsNullOrWhiteSpace(status.ReceiveDir))
        {
            _lastServiceReceiveDir = status.ReceiveDir;
        }

        if (!_pendingDeviceNameSync
            && !Settings.DeviceNameCustomized
            && string.Equals(status.DeviceName, "JustDrop PC", StringComparison.Ordinal)
            && SafeUrlHelper.TryValidateDeviceName(Settings.DeviceName, out var initialLocalName)
            && !string.Equals(initialLocalName, "JustDrop PC", StringComparison.Ordinal))
        {
            // Mark synchronously before SyncPendingSettingsToServiceAsync runs on the same poll tick
            // so the user's real Windows machine name is pushed immediately instead of waiting a tick (US-11).
            _pendingDeviceNameSync = true;
        }

        DispatchToUi(() =>
        {
            var prev = CaptureComputedProperties();

            IsServiceConnected = true;
            // Automatically clear transient offline / pipe-broken errors once service reconnects
            if (LastError?.Code is ServiceErrorCode.ServiceOffline or ServiceErrorCode.IpcError)
            {
                LastError = null;
            }

            RadioState = status.State;
            VisibilityMode = status.Visibility;
            EveryoneExpiresAtUnixMs = status.EveryoneExpiresAtUnixMs;
            if (!AreActiveRadiosEqual(ActiveRadio, status.ActiveRadio))
            {
                ActiveRadio = status.ActiveRadio;
            }
            UnsupportedReason = status.UnsupportedReason;

            var settingsChanged = false;
            if (!_pendingDeviceNameSync && !string.IsNullOrWhiteSpace(status.DeviceName))
            {
                if (!Settings.DeviceNameCustomized
                    && string.Equals(status.DeviceName, "JustDrop PC", StringComparison.Ordinal)
                    && SafeUrlHelper.TryValidateDeviceName(Settings.DeviceName, out var localName)
                    && !string.Equals(localName, "JustDrop PC", StringComparison.Ordinal))
                {
                    // Preserve & push the local Windows computer name instead of overwriting
                    // it with the generic service default "JustDrop PC" on first connect (US-11).
                    _pendingDeviceNameSync = true;
                }
                else if (!string.Equals(Settings.DeviceName, status.DeviceName, StringComparison.Ordinal))
                {
                    Settings.DeviceName = status.DeviceName;
                    settingsChanged = true;
                }
            }

            if (!_pendingAutoReleaseSync)
            {
                if (status.AutoReleaseEnabled.HasValue && Settings.AutoReleaseEnabled != status.AutoReleaseEnabled.Value)
                {
                    Settings.AutoReleaseEnabled = status.AutoReleaseEnabled.Value;
                    settingsChanged = true;
                }
                if (status.AutoReleaseIdleSecs.HasValue
                    && status.AutoReleaseIdleSecs.Value >= MinAutoReleaseIdleSecs
                    && status.AutoReleaseIdleSecs.Value <= MaxAutoReleaseIdleSecs
                    && Settings.AutoReleaseIdleSecs != status.AutoReleaseIdleSecs.Value)
                {
                    Settings.AutoReleaseIdleSecs = status.AutoReleaseIdleSecs.Value;
                    settingsChanged = true;
                }
            }

            if (settingsChanged)
            {
                PersistSettingsFileOnly();
                OnPropertyChanged(nameof(Settings));
            }

            UpdateCountdownDisplay();

            // Only emit computed PropertyChanged notifications when values actually transition
            NotifyTransitionedComputedProperties(prev);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    private static bool AreActiveRadiosEqual(ActiveRadioInfo? a, ActiveRadioInfo? b)
    {
        if (ReferenceEquals(a, b))
            return true;
        if (a is null || b is null)
            return false;
        return a.ReceiveOnly == b.ReceiveOnly
            && string.Equals(a.AdapterName, b.AdapterName, StringComparison.Ordinal)
            && string.Equals(a.Chipset, b.Chipset, StringComparison.Ordinal)
            && string.Equals(a.HardwareId, b.HardwareId, StringComparison.Ordinal);
    }

    private void UpdateCountdownDisplay()
    {
        if (IsAirDropEnabled
            && VisibilityMode == ServiceVisibilityMode.Everyone
            && EveryoneExpiresAtUnixMs.HasValue)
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
        DispatchToUi(() => UpdatePeersCollectionUi(peers));
    }

    /// <summary>
    /// Incremental diff update preserving stable peer rows so ListView items never flicker
    /// or replay entrance animations every 1.25s scan tick.
    /// </summary>
    private void UpdatePeersCollectionUi(IReadOnlyList<PeerInfo> incoming)
    {
        static string KeyOf(PeerInfo p) =>
            string.IsNullOrWhiteSpace(p.PeerId) ? p.Address : p.PeerId;

        var incomingByKey = new Dictionary<string, PeerInfo>(StringComparer.OrdinalIgnoreCase);
        var orderedIncoming = new List<PeerInfo>(incoming.Count);
        foreach (var peer in incoming)
        {
            var key = KeyOf(peer);
            if (incomingByKey.TryAdd(key, peer))
            {
                orderedIncoming.Add(peer);
            }
        }

        // 1. Remove vanished peers
        for (var i = Peers.Count - 1; i >= 0; i--)
        {
            if (!incomingByKey.ContainsKey(KeyOf(Peers[i])))
            {
                Peers.RemoveAt(i);
            }
        }

        // 2. Update changed peers in-place & add genuinely new peers
        for (var i = 0; i < orderedIncoming.Count; i++)
        {
            var next = orderedIncoming[i];
            var nextKey = KeyOf(next);
            var existingIdx = -1;
            for (var j = 0; j < Peers.Count; j++)
            {
                if (string.Equals(KeyOf(Peers[j]), nextKey, StringComparison.OrdinalIgnoreCase))
                {
                    existingIdx = j;
                    break;
                }
            }

            if (existingIdx >= 0)
            {
                var cur = Peers[existingIdx];
                if (!string.Equals(cur.ComputerName, next.ComputerName, StringComparison.Ordinal)
                    || !string.Equals(cur.ModelName, next.ModelName, StringComparison.Ordinal)
                    || !string.Equals(cur.Address, next.Address, StringComparison.Ordinal))
                {
                    Peers[existingIdx] = next;
                }
            }
            else
            {
                Peers.Add(next);
            }
        }
    }

    // ========================================================================
    // Multi-Transfer Queue & Disconnect Helpers (UI Thread Only)
    // ========================================================================

    private readonly record struct ComputedPropertySnapshot(
        bool IsAirDropEnabled,
        bool IsRadioReady,
        bool IsUsingBuiltInWifiMode,
        bool HasContactsOrIdentity,
        bool HasActiveTransfer,
        bool IsPcieAuthorizationRequired,
        bool IsExperimentalTier3AuthorizationRequired);

    private ComputedPropertySnapshot CaptureComputedProperties() => new(
        IsAirDropEnabled,
        IsRadioReady,
        IsUsingBuiltInWifiMode,
        HasContactsOrIdentity,
        HasActiveTransfer,
        IsPcieAuthorizationRequired,
        IsExperimentalTier3AuthorizationRequired);

    private void NotifyTransitionedComputedProperties(ComputedPropertySnapshot prev)
    {
        if (IsAirDropEnabled != prev.IsAirDropEnabled)
            OnPropertyChanged(nameof(IsAirDropEnabled));
        if (IsRadioReady != prev.IsRadioReady)
            OnPropertyChanged(nameof(IsRadioReady));
        if (IsUsingBuiltInWifiMode != prev.IsUsingBuiltInWifiMode)
            OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
        if (HasContactsOrIdentity != prev.HasContactsOrIdentity)
            OnPropertyChanged(nameof(HasContactsOrIdentity));
        if (HasActiveTransfer != prev.HasActiveTransfer)
            OnPropertyChanged(nameof(HasActiveTransfer));
        if (IsPcieAuthorizationRequired != prev.IsPcieAuthorizationRequired)
            OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
        if (IsExperimentalTier3AuthorizationRequired != prev.IsExperimentalTier3AuthorizationRequired)
            OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
    }

    private ulong AllocateSyntheticTransferId() =>
        SyntheticTransferIdFlag | (ulong)Interlocked.Increment(ref _nextSyntheticTransferSeq);

    private static bool IsSyntheticTransferId(ulong transferId) =>
        (transferId & SyntheticTransferIdFlag) != 0;

    private void RegisterOrUpdateTransferOnUi(ActiveTransferState transfer, bool preferFocus)
    {
        _transfersById[transfer.TransferId] = transfer;
        if (!_transferOrder.Contains(transfer.TransferId))
        {
            _transferOrder.Add(transfer.TransferId);
        }

        var shouldDisplay = ActiveTransfer is null
            || ActiveTransfer.TransferId == transfer.TransferId
            || ActiveTransfer.Stage is TransferCardStage.Completed or TransferCardStage.Failed
            || (transfer.Stage == TransferCardStage.IncomingOffer && ActiveTransfer.Stage != TransferCardStage.IncomingOffer)
            || (preferFocus && ActiveTransfer.Stage != TransferCardStage.IncomingOffer);

        if (shouldDisplay)
        {
            ActiveTransfer = transfer;
            TransferCardRequested?.Invoke(this, transfer);
        }
    }

    private void RemoveActiveTrackingOnUi(ulong transferId)
    {
        _transfersById.Remove(transferId);
        _transferOrder.Remove(transferId);
    }

    private void PromoteNextTransferOnUi()
    {
        ActiveTransferState? nextOffer = null;
        ActiveTransferState? nextInProgress = null;

        foreach (var id in _transferOrder)
        {
            if (!_transfersById.TryGetValue(id, out var candidate))
                continue;

            if (candidate.Stage == TransferCardStage.IncomingOffer && nextOffer is null)
            {
                nextOffer = candidate;
            }
            else if (candidate.Stage == TransferCardStage.InProgress && nextInProgress is null)
            {
                nextInProgress = candidate;
            }
        }

        var next = nextOffer ?? nextInProgress;
        if (next is not null)
        {
            ActiveTransfer = next;
            TransferCardRequested?.Invoke(this, next);
        }
        else if (ActiveTransfer is { Stage: TransferCardStage.Completed or TransferCardStage.Failed })
        {
            ActiveTransfer = null;
        }

        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void ShowTerminalTransferOrPromoteOfferOnUi(ActiveTransferState terminalTransfer)
    {
        // If another incoming offer is already waiting for accept/decline, keep/promote it so
        // its offer timeout is never hidden behind a finished transfer toast.
        ActiveTransferState? waitingOffer = null;
        foreach (var id in _transferOrder)
        {
            if (_transfersById.TryGetValue(id, out var candidate)
                && candidate.Stage == TransferCardStage.IncomingOffer)
            {
                waitingOffer = candidate;
                break;
            }
        }

        if (waitingOffer is not null)
        {
            ActiveTransfer = waitingOffer;
            TransferCardRequested?.Invoke(this, waitingOffer);
            return;
        }

        if (ActiveTransfer is null
            || ActiveTransfer.TransferId == terminalTransfer.TransferId
            || ActiveTransfer.Stage is TransferCardStage.Completed or TransferCardStage.Failed)
        {
            ActiveTransfer = terminalTransfer;
            TransferCardRequested?.Invoke(this, terminalTransfer);
        }
    }

    private void ApplyProgressToTransferOnUi(ActiveTransferState transfer, TransferProgressEvent progress)
    {
        var now = DateTimeOffset.UtcNow;
        if (transfer.BytesTransferred == 0 && progress.BytesTransferred > 0)
        {
            // Reset speed clock when actual payload bytes begin flowing after acceptance
            transfer.StartedAtUtc = now;
        }
        var elapsed = Math.Max(0.15, (now - transfer.StartedAtUtc).TotalSeconds);
        transfer.Stage = TransferCardStage.InProgress;
        transfer.BytesTransferred = progress.BytesTransferred;
        if (progress.TotalBytes > 0)
        {
            transfer.TotalBytes = progress.TotalBytes;
        }
        if (!string.IsNullOrWhiteSpace(progress.ThumbnailBase64))
        {
            transfer.ThumbnailBase64 = progress.ThumbnailBase64;
        }
        transfer.BytesPerSecond = progress.BytesTransferred > 0
            ? progress.BytesTransferred / elapsed
            : 0.0;

        if (transfer.BytesPerSecond > 0 && transfer.TotalBytes > transfer.BytesTransferred)
        {
            var remainingBytes = transfer.TotalBytes - transfer.BytesTransferred;
            transfer.EstimatedRemaining = TimeSpan.FromSeconds(remainingBytes / transfer.BytesPerSecond);
        }
        else
        {
            transfer.EstimatedRemaining = null;
        }

        transfer.LastUpdatedUtc = now;

        if (ActiveTransfer is not null && ActiveTransfer.TransferId == transfer.TransferId)
        {
            TransferCardRequested?.Invoke(this, transfer);
        }
    }

    private void ApplyCompletedToTransferOnUi(ActiveTransferState transfer, TransferCompletedEvent completed)
    {
        transfer.Stage = TransferCardStage.Completed;
        if (transfer.Direction == TransferDirection.Incoming)
        {
            transfer.CommittedPaths = new List<string>(completed.CommittedPaths);
        }
        if (completed.TotalBytes > 0)
        {
            transfer.TotalBytes = completed.TotalBytes;
        }
        if (!string.IsNullOrWhiteSpace(completed.ThumbnailBase64))
        {
            transfer.ThumbnailBase64 = completed.ThumbnailBase64;
        }
        transfer.BytesTransferred = transfer.TotalBytes;
        transfer.EstimatedRemaining = null;
        transfer.LastUpdatedUtc = DateTimeOffset.UtcNow;

        RemoveActiveTrackingOnUi(transfer.TransferId);
        RecordHistoryOnceOnUi(transfer, succeeded: true);
        ShowTerminalTransferOrPromoteOfferOnUi(transfer);

        // Gate auto-open-folder strictly to incoming transfers so sending files never opens local source folders (US-12).
        if (transfer.Direction == TransferDirection.Incoming
            && Settings.AutoOpenFolderOnComplete
            && !transfer.IsUrlTransfer)
        {
            OpenDownloadsFolder(completed.CommittedPaths.FirstOrDefault());
        }

        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void ApplyFailedToTransferOnUi(ActiveTransferState transfer, string reason)
    {
        transfer.Stage = TransferCardStage.Failed;
        transfer.FailureReason = LocalizationService.SanitizeErrorText(reason);
        transfer.EstimatedRemaining = null;
        transfer.LastUpdatedUtc = DateTimeOffset.UtcNow;

        RemoveActiveTrackingOnUi(transfer.TransferId);
        RecordHistoryOnceOnUi(transfer, succeeded: false);
        ShowTerminalTransferOrPromoteOfferOnUi(transfer);
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void BufferEarlyTransferEventOnUi(
        ulong transferId,
        TransferProgressEvent? progress = null,
        TransferCompletedEvent? completed = null,
        TransferFailedEvent? failed = null)
    {
        var now = DateTimeOffset.UtcNow;
        if (_earlyTransferEventsById.Count >= MaxEarlyBufferedTransfers)
        {
            var expired = new List<ulong>();
            foreach (var kv in _earlyTransferEventsById)
            {
                if ((now - kv.Value.BufferedAtUtc) > EarlyEventRetention)
                    expired.Add(kv.Key);
            }
            foreach (var key in expired)
                _earlyTransferEventsById.Remove(key);

            if (_earlyTransferEventsById.Count >= MaxEarlyBufferedTransfers)
            {
                ulong oldestKey = 0;
                var oldestTime = DateTimeOffset.MaxValue;
                foreach (var kv in _earlyTransferEventsById)
                {
                    if (kv.Value.BufferedAtUtc < oldestTime)
                    {
                        oldestTime = kv.Value.BufferedAtUtc;
                        oldestKey = kv.Key;
                    }
                }
                _earlyTransferEventsById.Remove(oldestKey);
            }
        }

        if (!_earlyTransferEventsById.TryGetValue(transferId, out var buf))
        {
            buf = new BufferedEarlyTransferEvents { BufferedAtUtc = now };
            _earlyTransferEventsById[transferId] = buf;
        }
        buf.BufferedAtUtc = now;

        if (progress is not null) buf.LatestProgress = progress;
        if (completed is not null) buf.Completed = completed;
        if (failed is not null) buf.Failed = failed;
    }

    private void RecordHistoryOnceOnUi(ActiveTransferState transfer, bool succeeded)
    {
        if (!IsSyntheticTransferId(transfer.TransferId) && transfer.TransferId != 0)
        {
            if (!_recordedHistoryTransferIds.Add(transfer.TransferId))
                return;

            _recordedHistoryOrder.Enqueue(transfer.TransferId);
            while (_recordedHistoryOrder.Count > MaxRecordedHistoryTransferIds)
            {
                var evicted = _recordedHistoryOrder.Dequeue();
                _recordedHistoryTransferIds.Remove(evicted);
            }
        }
        AddHistoryEntry(transfer, succeeded);
    }

    private void ClearStaleTransfersOnUi()
    {
        var prev = CaptureComputedProperties();
        _transfersById.Clear();
        _transferOrder.Clear();
        _earlyTransferEventsById.Clear();
        _pendingCancelSyntheticIds.Clear();

        if (ActiveTransfer is { Stage: TransferCardStage.InProgress or TransferCardStage.IncomingOffer })
        {
            ActiveTransfer = null;
            TransferCardDismissRequested?.Invoke(this, EventArgs.Empty);
        }

        NotifyTransitionedComputedProperties(prev);
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void ClearTransientServiceStateOnDisconnect(bool clearTransfers)
    {
        var prev = CaptureComputedProperties();
        IsServiceConnected = false;
        RadioState = RadioLifecycleState.Idle;
        ActiveRadio = null;
        VisibilityMode = ServiceVisibilityMode.Off;
        EveryoneExpiresAtUnixMs = null;
        UpdateCountdownDisplay();
        Peers.Clear();

        if (clearTransfers)
        {
            ClearStaleTransfersOnUi();
        }
        else
        {
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        }

        NotifyTransitionedComputedProperties(prev);
    }

    private void RefreshLocalizedCollectionBindings()
    {
        for (var i = 0; i < TrustedContacts.Count; i++)
        {
            var item = TrustedContacts[i];
            TrustedContacts[i] = item;
        }
        for (var i = 0; i < OwnDevices.Count; i++)
        {
            var item = OwnDevices[i];
            OwnDevices[i] = item;
        }
        for (var i = 0; i < Peers.Count; i++)
        {
            var item = Peers[i];
            Peers[i] = item;
        }
    }

    private void AddHistoryEntry(ActiveTransferState transfer, bool succeeded)
    {
        if (transfer.HistoryRecorded)
            return;
        transfer.HistoryRecorded = true;

        string summary;
        if (transfer.IsUrlTransfer)
        {
            var firstUrl = transfer.PrimaryUrl ?? "https://";
            summary = transfer.Urls.Count <= 1
                ? firstUrl
                : _localization.Format("TransferUrlSummaryMultiFmt", firstUrl, transfer.Urls.Count);
        }
        else
        {
            var firstName = transfer.FileNames.FirstOrDefault() ?? _localization.Get("TransferGenericItemName");
            if (transfer.TotalBytes > 0)
            {
                summary = transfer.FileNames.Count <= 1
                    ? _localization.Format("TransferFileSummarySingleFmt", firstName, LocalizationService.FormatBytes(transfer.TotalBytes))
                    : _localization.Format("TransferFileSummaryMultiFmt", firstName, transfer.FileNames.Count, LocalizationService.FormatBytes(transfer.TotalBytes));
            }
            else
            {
                summary = transfer.FileNames.Count <= 1
                    ? firstName
                    : _localization.Format("TransferFileSummaryNoSizeMultiFmt", firstName, transfer.FileNames.Count);
            }
        }

        RecentTransfers.Insert(0, new TransferHistoryItem
        {
            TransferId = transfer.TransferId,
            Direction = transfer.Direction,
            PeerName = transfer.PeerName,
            DeviceKind = transfer.DeviceKind,
            Summary = summary,
            TotalBytes = transfer.TotalBytes,
            Succeeded = succeeded,
            FailureReason = succeeded ? null : transfer.FailureReason,
            PrimaryPath = (transfer.IsUrlTransfer || !succeeded) ? null : transfer.CommittedPaths.FirstOrDefault(),
            PrimaryUrl = succeeded ? transfer.PrimaryUrl : null,
            CompletedAt = DateTimeOffset.Now,
        });

        while (RecentTransfers.Count > MaxPersistedHistoryEntries)
        {
            RecentTransfers.RemoveAt(RecentTransfers.Count - 1);
        }

        SaveTransferHistory();
    }

    private void LoadTransferHistory()
    {
        try
        {
            if (!File.Exists(_historyPath))
                return;

            var json = File.ReadAllText(_historyPath);
            var loaded = JsonSerializer.Deserialize<List<TransferHistoryItem>>(json, HistoryJsonOptions);
            if (loaded is null || loaded.Count == 0)
                return;

            foreach (var item in loaded.Take(MaxPersistedHistoryEntries))
            {
                if (item is not null)
                {
                    RecentTransfers.Add(item);
                }
            }
        }
        catch
        {
            // Ignore malformed or inaccessible history file and start cleanly
        }
    }

    private void SaveTransferHistory()
    {
        try
        {
            var dir = Path.GetDirectoryName(_historyPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var snapshot = RecentTransfers.Take(MaxPersistedHistoryEntries).ToList();
            var tmpPath = _historyPath + $".{Guid.NewGuid():N}.tmp";
            try
            {
                var json = JsonSerializer.Serialize(snapshot, HistoryJsonOptions);
                File.WriteAllText(tmpPath, json);
                File.Move(tmpPath, _historyPath, overwrite: true);
            }
            catch
            {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { /* ignore */ }
                throw;
            }
        }
        catch
        {
            // Non-fatal history persistence failure
        }
    }

    private AppSettings LoadSettings()
    {
        AppSettings settings;
        try
        {
            if (File.Exists(_settingsPath))
            {
                var json = File.ReadAllText(_settingsPath);
                settings = JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
            }
            else
            {
                settings = new AppSettings();
            }
        }
        catch
        {
            settings = new AppSettings();
        }

        // Reflect the actual HKCU\...\Run auto-start state instead of assuming true or
        // rewriting the registry key on unrelated setting saves (US-11).
        var actualAutoStart = ReadAutoStartRegistryState();
        if (actualAutoStart.HasValue)
        {
            settings.AutoStart = actualAutoStart.Value;
        }

        return settings;
    }

    private static bool? ReadAutoStartRegistryState()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutoStartRegistryPath, writable: false);
            if (key is null) return false;
            return key.GetValue(AutoStartValueName) is string value && !string.IsNullOrWhiteSpace(value);
        }
        catch
        {
            return null;
        }
    }

    private static bool ApplyAutoStartRegistry(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutoStartRegistryPath, writable: true);
            if (key is null) return false;

            if (enable)
            {
                var exePath = Environment.ProcessPath;
                if (string.IsNullOrEmpty(exePath))
                    return false;
                key.SetValue(AutoStartValueName, $"\"{exePath}\" --tray");
            }
            else
            {
                key.DeleteValue(AutoStartValueName, throwOnMissingValue: false);
            }
            return true;
        }
        catch
        {
            // Ignore registry permission errors in restricted sandboxes
            return false;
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

    private Task InvokeOnUiAsync(Action action)
    {
        if (_uiContext is not null && SynchronizationContext.Current != _uiContext)
        {
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _uiContext.Post(_ =>
            {
                try
                {
                    action();
                    tcs.TrySetResult();
                }
                catch (Exception ex)
                {
                    tcs.TrySetException(ex);
                }
            }, null);
            return tcs.Task;
        }
        action();
        return Task.CompletedTask;
    }

    private Task<T> InvokeOnUiAsync<T>(Func<T> func)
    {
        if (_uiContext is not null && SynchronizationContext.Current != _uiContext)
        {
            var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
            _uiContext.Post(_ =>
            {
                try { tcs.TrySetResult(func()); }
                catch (Exception ex) { tcs.TrySetException(ex); }
            }, null);
            return tcs.Task;
        }
        return Task.FromResult(func());
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        _countdownTimer?.Dispose();
        _eventRpc.Dispose();
        _ensureRadioGate.Dispose();
        _cts.Dispose();
    }
}
