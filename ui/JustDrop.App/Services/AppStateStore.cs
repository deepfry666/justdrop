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
    private const ulong SyntheticTransferIdBase = 0x8000_0000_0000_0000UL;

    private static readonly JsonSerializerOptions HistoryJsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly ControlPipeClient _rpc;
    private readonly ControlPipeClient _eventRpc;
    private readonly LocalizationService _localization;
    private readonly ThemeService _theme;
    private readonly string _settingsPath;
    private readonly string _historyPath;
    private readonly CancellationTokenSource _cts = new();
    private readonly SynchronizationContext? _uiContext;

    // Concurrent multi-transfer tracking & send-ID race buffering (UI thread owned)
    private readonly Dictionary<ulong, ActiveTransferState> _transfersById = new();
    private readonly List<ActiveTransferState> _pendingOutboundTransfers = new();
    private readonly Dictionary<ulong, List<(ServiceEvent Event, DateTimeOffset ReceivedAt)>> _bufferedTransferEvents = new();
    private long _nextSyntheticIdCounter;

    private Task? _syncLoopTask;
    private Task? _eventLoopTask;
    private PeriodicTimer? _countdownTimer;
    private string? _lastSyncedReceiveDir;
    private string? _failedSyncReceiveDir;
    private volatile bool _pendingDeviceNameSync;
    private volatile bool _pendingAutoReleaseSync;
    private bool _defaultVisibilityAppliedForSession;
    private bool _hasHydratedIdentityForConnection;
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
    public event EventHandler? TrayStateChanged;
    public event EventHandler? ContactsSetupRequired;
    public event EventHandler<(string Title, string Message, bool IsError)>? UserNotificationRequested;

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
        _transfersById.Values.Any(t => t.Stage is TransferCardStage.InProgress or TransferCardStage.IncomingOffer)
        || _pendingOutboundTransfers.Any(t => t.Stage == TransferCardStage.InProgress)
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
        // Calibrate AutoStart from Windows Registry on startup without modifying the registry
        if (TryReadAutoStartRegistry(out var regAutoStart))
        {
            Settings.AutoStart = regAutoStart;
        }

        _pendingDeviceNameSync = Settings.DeviceNameCustomized;
        LoadTransferHistory();
        _localization.ApplyPreference(Settings.Language, notify: false);
        _theme.ApplySettings(Settings.Theme, Settings.AccentColor);

        _rpc.ConnectionStateChanged += (_, connected) =>
        {
            DispatchToUi(() =>
            {
                IsServiceConnected = connected;
                if (!connected)
                {
                    HandleServiceDisconnectedUi();
                }
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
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
        var active = GetPrimaryInProgressTransfer();
        if (active is not null)
        {
            if (active.IsAwaitingTransferStart)
            {
                var waitKey = active.Direction == TransferDirection.Incoming
                    ? "TrayTooltipConnecting"
                    : "TrayTooltipWaitingAccept";
                return _localization.Get(waitKey);
            }

            var pct = (int)Math.Round(active.ProgressPercent);
            var rate = LocalizationService.FormatTransferRate(active.BytesPerSecond);
            var key = active.Direction == TransferDirection.Incoming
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
                IsServiceConnected = false;
                HandleServiceDisconnectedUi();
                LastError = result.Error;
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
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
                _defaultVisibilityAppliedForSession = false;
            }
            ApplyServiceStatus(result.Value);
            DispatchToUi(() =>
            {
                LastError = null;
                if (!enabled)
                {
                    Peers.Clear();
                    VisibilityMode = ServiceVisibilityMode.Off;
                    EveryoneExpiresAtUnixMs = null;
                    UpdateCountdownDisplay();
                }
                OnPropertyChanged(nameof(IsAirDropEnabled));
                OnPropertyChanged(nameof(IsRadioReady));
                OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
                OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
                OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
            return true;
        }

        DispatchToUi(() =>
        {
            LastError = result.Error;
            OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
            OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
            OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
        });
        return false;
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
            OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
            OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
            OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
        });
    }

    public void NotifyAllowExperimentalTier3Changed()
    {
        DispatchToUi(() =>
        {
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
            OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
            OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
            OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
        });
    }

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
            _defaultVisibilityAppliedForSession = true;
        }

        ulong? duration = mode == ServiceVisibilityMode.Everyone
            ? JustDropProtocol.DefaultEveryoneTimeoutSecs
            : null;

        var result = await _rpc.SetVisibilityAsync(mode, duration, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            _defaultVisibilityAppliedForSession = true;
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
                if (_transfersById.TryGetValue(transferId, out var transfer))
                {
                    transfer.Stage = TransferCardStage.InProgress;
                    transfer.StartedAtUtc = DateTimeOffset.UtcNow;
                    transfer.LastUpdatedUtc = DateTimeOffset.UtcNow;
                    ActiveTransfer = transfer;
                    TransferCardRequested?.Invoke(this, transfer);
                }
                else if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
                {
                    ActiveTransfer.Stage = TransferCardStage.InProgress;
                    ActiveTransfer.StartedAtUtc = DateTimeOffset.UtcNow;
                    ActiveTransfer.LastUpdatedUtc = DateTimeOffset.UtcNow;
                    TransferCardRequested?.Invoke(this, ActiveTransfer);
                }
                LastError = null;
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });
            return true;
        }

        DispatchToUi(() => LastError = result.Error);
        return false;
    }

    public async Task<bool> DeclineTransferAsync(ulong transferId, CancellationToken ct = default)
    {
        var result = await _rpc.DeclineTransferAsync(transferId, ct).ConfigureAwait(false);
        await InvokeOnUiAsync(() =>
        {
            _transfersById.Remove(transferId);
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
            {
                PromoteNextActiveTransferUi();
            }
            if (!result.Success) LastError = result.Error;
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        }).ConfigureAwait(false);
        return result.Success;
    }

    public async Task<bool> CancelTransferAsync(ulong transferId, CancellationToken ct = default)
    {
        var pendingLocal = await InvokeOnUiAsync(() =>
        {
            var pending = _pendingOutboundTransfers.FirstOrDefault(t => t.TransferId == transferId);
            if (pending is not null && !pending.HasServerTransferId)
            {
                pending.CancelRequestedBeforeAssigned = true;
                _pendingOutboundTransfers.Remove(pending);
                if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
                {
                    PromoteNextActiveTransferUi();
                }
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
                return true;
            }
            return false;
        }).ConfigureAwait(false);

        if (pendingLocal)
        {
            return true;
        }

        var result = await _rpc.CancelTransferAsync(transferId, ct).ConfigureAwait(false);
        await InvokeOnUiAsync(() =>
        {
            _transfersById.Remove(transferId);
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == transferId)
            {
                PromoteNextActiveTransferUi();
            }
            if (!result.Success && result.Error?.Code != ServiceErrorCode.TransferNotFound)
            {
                LastError = result.Error;
            }
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        }).ConfigureAwait(false);
        return result.Success;
    }

    /// <summary>
    /// Called when a completed or failed transfer card finishes dismissing so any other queued
    /// concurrent incoming offer or in-flight transfer surfaces automatically.
    /// </summary>
    public void OnTransferCardDismissed(ulong dismissedTransferId)
    {
        DispatchToUi(() =>
        {
            if (ActiveTransfer is not null && ActiveTransfer.TransferId == dismissedTransferId
                && ActiveTransfer.Stage is TransferCardStage.Completed or TransferCardStage.Failed)
            {
                PromoteNextActiveTransferUi();
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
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

        ulong totalBytes = 0;
        try
        {
            var stats = await FilePickerHelper.CalculatePathsStatsAsync(paths, ct).ConfigureAwait(false);
            totalBytes = stats.TotalBytes;
        }
        catch
        {
            // Non-fatal size calculation failure
        }

        var syntheticTransferId = AllocateSyntheticTransferId();
        var outbound = new ActiveTransferState
        {
            TransferId = syntheticTransferId,
            HasServerTransferId = false,
            Direction = TransferDirection.Outgoing,
            Stage = TransferCardStage.InProgress,
            PeerName = peer.ComputerName,
            PeerModel = peer.ModelName ?? _localization.Get("DeviceDefaultLabel"),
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
            _pendingOutboundTransfers.Add(outbound);
            ActiveTransfer = outbound;
            TransferCardRequested?.Invoke(this, outbound);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });

        var target = string.IsNullOrWhiteSpace(peer.Address) ? peer.PeerId : peer.Address;
        var result = await _rpc.SendFilesAsync(target, paths, ct).ConfigureAwait(false);

        return HandleOutboundSendResult(outbound, result);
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
        var outbound = new ActiveTransferState
        {
            TransferId = syntheticTransferId,
            HasServerTransferId = false,
            Direction = TransferDirection.Outgoing,
            Stage = TransferCardStage.InProgress,
            PeerName = peer.ComputerName,
            PeerModel = peer.ModelName ?? _localization.Get("DeviceDefaultLabel"),
            DeviceKind = ActiveTransferState.ClassifyDeviceModel(peer.ModelName, peer.ComputerName),
            Urls = validUrls,
            TotalBytes = 0,
            BytesTransferred = 0,
            StartedAtUtc = DateTimeOffset.UtcNow,
            LastUpdatedUtc = DateTimeOffset.UtcNow,
        };

        DispatchToUi(() =>
        {
            _pendingOutboundTransfers.Add(outbound);
            ActiveTransfer = outbound;
            TransferCardRequested?.Invoke(this, outbound);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });

        var target = string.IsNullOrWhiteSpace(peer.Address) ? peer.PeerId : peer.Address;
        var result = await _rpc.SendUrlsAsync(target, validUrls, ct).ConfigureAwait(false);

        return HandleOutboundSendResult(outbound, result);
    }

    private SendFilesResult? HandleOutboundSendResult(
        ActiveTransferState outbound,
        RpcCallResult<SendFilesResult> result)
    {
        if (result.Success && result.Value is not null)
        {
            var outcome = result.Value.Outcome;
            var assignedId = result.Value.TransferId;

            DispatchToUi(() =>
            {
                _pendingOutboundTransfers.Remove(outbound);

                if (assignedId.HasValue)
                {
                    outbound.TransferId = assignedId.Value;
                    outbound.HasServerTransferId = true;
                    _transfersById[assignedId.Value] = outbound;
                }

                if (outbound.CancelRequestedBeforeAssigned)
                {
                    if (assignedId.HasValue)
                    {
                        _transfersById.Remove(assignedId.Value);
                        _ = _rpc.CancelTransferAsync(assignedId.Value, _cts.Token);
                    }
                    _bufferedTransferEvents.Remove(outbound.TransferId);
                    TrayStateChanged?.Invoke(this, EventArgs.Empty);
                    return;
                }

                // Replay any progress/completed/failed events that arrived before RPC returned
                var replayedTerminal = false;
                if (assignedId.HasValue && _bufferedTransferEvents.Remove(assignedId.Value, out var buffered))
                {
                    foreach (var item in buffered)
                    {
                        ApplyServiceEventUi(item.Event);
                        if (outbound.Stage is TransferCardStage.Completed or TransferCardStage.Failed)
                        {
                            replayedTerminal = true;
                        }
                    }
                }

                if (!replayedTerminal)
                {
                    if (outcome.Kind == SendOutcomeKind.Queued)
                    {
                        outbound.Stage = TransferCardStage.InProgress;
                    }
                    else if (outcome.Kind == SendOutcomeKind.Delivered)
                    {
                        outbound.Stage = TransferCardStage.Completed;
                        outbound.BytesTransferred = outbound.TotalBytes;
                        _transfersById.Remove(outbound.TransferId);
                        AddHistoryEntryOnce(outbound, succeeded: true);
                    }
                    else
                    {
                        outbound.Stage = TransferCardStage.Failed;
                        outbound.FailureReason = outcome.Kind == SendOutcomeKind.Declined
                            ? _localization.Get("TransferDeclinedByPeer")
                            : LocalizationService.SanitizeErrorText(outcome.FailureReason ?? string.Empty);
                        _transfersById.Remove(outbound.TransferId);
                        AddHistoryEntryOnce(outbound, succeeded: false);
                    }

                    ActiveTransfer = outbound;
                    TransferCardRequested?.Invoke(this, outbound);
                }

                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            });

            return result.Value;
        }

        DispatchToUi(() =>
        {
            _pendingOutboundTransfers.Remove(outbound);
            if (outbound.CancelRequestedBeforeAssigned)
                return;

            outbound.Stage = TransferCardStage.Failed;
            outbound.FailureReason = result.Error?.WhatHappened ?? _localization.Get("TransferFailedTitle");
            LastError = result.Error;
            AddHistoryEntryOnce(outbound, succeeded: false);
            ActiveTransfer = outbound;
            TransferCardRequested?.Invoke(this, outbound);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
        return null;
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

    public async Task<RpcCallResult<SetAutoAcceptOwnDevicesResult>> SetAutoAcceptOwnDevicesAsync(
        bool enabled,
        CancellationToken ct = default)
    {
        var result = await _rpc.SetAutoAcceptOwnDevicesAsync(enabled, ct).ConfigureAwait(false);
        if (result.Success && result.Value is not null)
        {
            DispatchToUi(() =>
            {
                Settings.AutoAcceptOwnDevices = result.Value.Enabled;
                PersistSettingsFileOnly();
                LastError = null;
                OnPropertyChanged(nameof(Settings));
            });
            return result;
        }

        return result;
    }

    public async Task RefreshIdentityAndContactsAsync(CancellationToken ct = default)
    {
        var idResult = await _rpc.GetIdentityStatusAsync(ct).ConfigureAwait(false);
        if (idResult.Success && idResult.Value is not null)
        {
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
            await ApplyIdentityStatusAsync(result.Value).ConfigureAwait(false);
            await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
        }
        return result;
    }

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

            DispatchToUi(() =>
            {
                RadioState = RadioLifecycleState.Idle;
                ActiveRadio = null;
                VisibilityMode = ServiceVisibilityMode.Off;
                EveryoneExpiresAtUnixMs = null;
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

                OnPropertyChanged(nameof(IsAirDropEnabled));
                OnPropertyChanged(nameof(IsRadioReady));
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
            LastError = result.Error;
            if (emitTrayNotification && result.Error is not null)
            {
                UserNotificationRequested?.Invoke(
                    this,
                    (_localization.Get("TrayRestoreWifiNotifyTitleFail"), result.Error.WhatHappened, true));
            }
        });
        return null;
    }

    public void ApplyServiceEvent(ServiceEvent ev)
    {
        DispatchToUi(() =>
        {
            var prevAirDropEnabled = IsAirDropEnabled;
            var prevRadioReady = IsRadioReady;
            var prevBuiltInWifi = IsUsingBuiltInWifiMode;

            ApplyServiceEventUi(ev);

            if (IsAirDropEnabled != prevAirDropEnabled)
                OnPropertyChanged(nameof(IsAirDropEnabled));
            if (IsRadioReady != prevRadioReady)
                OnPropertyChanged(nameof(IsRadioReady));
            if (IsUsingBuiltInWifiMode != prevBuiltInWifi)
                OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    private void ApplyServiceEventUi(ServiceEvent ev)
    {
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
                        _defaultVisibilityAppliedForSession = false;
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
                break;

            case TransferIncomingEvent incoming:
                if (_transfersById.ContainsKey(incoming.TransferId))
                    break;
                var transfer = new ActiveTransferState
                {
                    TransferId = incoming.TransferId,
                    HasServerTransferId = true,
                    Direction = TransferDirection.Incoming,
                    Stage = TransferCardStage.IncomingOffer,
                    PeerName = string.IsNullOrWhiteSpace(incoming.SenderName)
                        ? _localization.Get("DeviceDefaultLabel")
                        : incoming.SenderName,
                    PeerModel = string.IsNullOrWhiteSpace(incoming.SenderModel)
                        ? _localization.Get("DeviceDefaultLabel")
                        : incoming.SenderModel,
                    DeviceKind = ActiveTransferState.ClassifyDeviceModel(incoming.SenderModel, incoming.SenderName),
                    FileNames = new List<string>(incoming.Files),
                    TotalBytes = incoming.TotalBytes,
                    ThumbnailBase64 = incoming.ThumbnailBase64,
                    StartedAtUtc = DateTimeOffset.UtcNow,
                    LastUpdatedUtc = DateTimeOffset.UtcNow,
                };
                _transfersById[incoming.TransferId] = transfer;
                ActiveTransfer = transfer;
                TransferCardRequested?.Invoke(this, transfer);
                break;

            case TransferProgressEvent progress:
                if (!_transfersById.TryGetValue(progress.TransferId, out var progTransfer))
                {
                    if (_pendingOutboundTransfers.Count > 0)
                    {
                        BufferEarlyTransferEvent(progress.TransferId, progress);
                    }
                    break;
                }
                {
                    var now = DateTimeOffset.UtcNow;
                    if (progTransfer.BytesTransferred == 0 && progress.BytesTransferred > 0)
                    {
                        // Reset speed clock when actual payload bytes begin flowing after acceptance
                        progTransfer.StartedAtUtc = now;
                    }
                    var elapsed = Math.Max(0.15, (now - progTransfer.StartedAtUtc).TotalSeconds);
                    progTransfer.Stage = TransferCardStage.InProgress;
                    progTransfer.BytesTransferred = progress.BytesTransferred;
                    if (progress.TotalBytes > 0)
                    {
                        progTransfer.TotalBytes = progress.TotalBytes;
                    }
                    progTransfer.BytesPerSecond = progress.BytesTransferred > 0
                        ? progress.BytesTransferred / elapsed
                        : 0.0;
                    if (progTransfer.BytesPerSecond > 0 && progTransfer.TotalBytes > progTransfer.BytesTransferred)
                    {
                        var remainingBytes = progTransfer.TotalBytes - progTransfer.BytesTransferred;
                        progTransfer.EstimatedRemaining = TimeSpan.FromSeconds(remainingBytes / progTransfer.BytesPerSecond);
                    }
                    else
                    {
                        progTransfer.EstimatedRemaining = null;
                    }
                    progTransfer.LastUpdatedUtc = now;
                    ActiveTransfer = progTransfer;
                    TransferCardRequested?.Invoke(this, progTransfer);
                }
                break;

            case TransferCompletedEvent completed:
                if (!_transfersById.TryGetValue(completed.TransferId, out var doneTransfer))
                {
                    if (_pendingOutboundTransfers.Count > 0)
                    {
                        BufferEarlyTransferEvent(completed.TransferId, completed);
                    }
                    break;
                }
                {
                    doneTransfer.Stage = TransferCardStage.Completed;
                    if (doneTransfer.Direction == TransferDirection.Incoming)
                    {
                        doneTransfer.CommittedPaths = new List<string>(completed.CommittedPaths);
                    }
                    if (completed.TotalBytes > 0)
                    {
                        doneTransfer.TotalBytes = completed.TotalBytes;
                        doneTransfer.BytesTransferred = completed.TotalBytes;
                    }
                    else
                    {
                        doneTransfer.BytesTransferred = doneTransfer.TotalBytes;
                    }

                    _transfersById.Remove(completed.TransferId);
                    AddHistoryEntryOnce(doneTransfer, succeeded: true);
                    ActiveTransfer = doneTransfer;
                    TransferCardRequested?.Invoke(this, doneTransfer);

                    // Strictly open downloads folder ONLY for incoming file transfers (never for outgoing sends!)
                    if (doneTransfer.Direction == TransferDirection.Incoming
                        && Settings.AutoOpenFolderOnComplete
                        && !doneTransfer.IsUrlTransfer)
                    {
                        OpenDownloadsFolder(doneTransfer.CommittedPaths.FirstOrDefault());
                    }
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

                _transfersById.Remove(urlsEv.TransferId);
                var defaultDeviceLabel = _localization.Get("DeviceDefaultLabel");
                var senderName = string.IsNullOrWhiteSpace(urlsEv.SenderName)
                    ? defaultDeviceLabel
                    : urlsEv.SenderName;
                var urlTransfer = new ActiveTransferState
                {
                    TransferId = urlsEv.TransferId,
                    HasServerTransferId = true,
                    Direction = TransferDirection.Incoming,
                    Stage = TransferCardStage.Completed,
                    PeerName = senderName,
                    PeerModel = defaultDeviceLabel,
                    DeviceKind = ActiveTransferState.ClassifyDeviceModel(null, senderName),
                    Urls = validUrls,
                    StartedAtUtc = DateTimeOffset.UtcNow,
                    LastUpdatedUtc = DateTimeOffset.UtcNow,
                };
                ActiveTransfer = urlTransfer;
                AddHistoryEntryOnce(urlTransfer, succeeded: true);
                TransferCardRequested?.Invoke(this, urlTransfer);
                break;

            case TransferFailedEvent failed:
                if (!_transfersById.TryGetValue(failed.TransferId, out var failedTransfer))
                {
                    if (_pendingOutboundTransfers.Count > 0)
                    {
                        BufferEarlyTransferEvent(failed.TransferId, failed);
                    }
                    break;
                }
                {
                    failedTransfer.Stage = TransferCardStage.Failed;
                    failedTransfer.FailureReason = LocalizationService.SanitizeErrorText(failed.Reason);
                    _transfersById.Remove(failed.TransferId);
                    AddHistoryEntryOnce(failedTransfer, succeeded: false);
                    ActiveTransfer = failedTransfer;
                    TransferCardRequested?.Invoke(this, failedTransfer);
                }
                break;

            case WifiRestoredEvent restored:
                RadioState = RadioLifecycleState.Idle;
                ActiveRadio = null;
                VisibilityMode = ServiceVisibilityMode.Off;
                EveryoneExpiresAtUnixMs = null;
                UpdateCountdownDisplay();
                StatusBannerMessage = _localization.IsChinese ? restored.Report.SummaryZh : restored.Report.SummaryEn;
                break;

            case ShutdownRequestedEvent:
                IsServiceConnected = false;
                HandleServiceDisconnectedUi();
                break;
        }
    }

    private void BufferEarlyTransferEvent(ulong transferId, ServiceEvent ev)
    {
        PruneStaleBufferedEvents();
        if (!_bufferedTransferEvents.TryGetValue(transferId, out var list))
        {
            list = new List<(ServiceEvent, DateTimeOffset)>(4);
            _bufferedTransferEvents[transferId] = list;
        }
        list.Add((ev, DateTimeOffset.UtcNow));
    }

    private void PruneStaleBufferedEvents()
    {
        var cutoff = DateTimeOffset.UtcNow.AddSeconds(-30);
        List<ulong>? expiredKeys = null;
        foreach (var kvp in _bufferedTransferEvents)
        {
            if (kvp.Value.Count == 0 || kvp.Value[^1].ReceivedAt < cutoff)
            {
                expiredKeys ??= new List<ulong>();
                expiredKeys.Add(kvp.Key);
            }
        }
        if (expiredKeys is not null)
        {
            foreach (var key in expiredKeys)
                _bufferedTransferEvents.Remove(key);
        }
    }

    private void PromoteNextActiveTransferUi()
    {
        // Prefer pending incoming offers first, then any active in-progress transfer
        var next = _transfersById.Values.FirstOrDefault(t => t.Stage == TransferCardStage.IncomingOffer)
            ?? _transfersById.Values.FirstOrDefault(t => t.Stage == TransferCardStage.InProgress)
            ?? _pendingOutboundTransfers.FirstOrDefault(t => t.Stage == TransferCardStage.InProgress);

        ActiveTransfer = next;
        if (next is not null)
        {
            TransferCardRequested?.Invoke(this, next);
        }
    }

    private ActiveTransferState? GetPrimaryInProgressTransfer()
    {
        if (ActiveTransfer is { Stage: TransferCardStage.InProgress } active)
            return active;

        return _transfersById.Values.FirstOrDefault(t => t.Stage == TransferCardStage.InProgress)
            ?? _pendingOutboundTransfers.FirstOrDefault(t => t.Stage == TransferCardStage.InProgress);
    }

    private ulong AllocateSyntheticTransferId() =>
        SyntheticTransferIdBase + (ulong)Interlocked.Increment(ref _nextSyntheticIdCounter);

    // ========================================================================
    // Settings Persistence & OS Integrations
    // ========================================================================

    public void SaveSettings()
    {
        try
        {
            PersistSettingsFileOnly();
            _localization.ApplyPreference(Settings.Language);
            _theme.ApplySettings(Settings.Theme, Settings.AccentColor);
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
        if (!TryWriteAutoStartRegistry(enable))
        {
            error = _localization.CreateThreePartError(
                ServiceErrorCode.IoError,
                "SettingsAutoStartFailedWhat",
                "SettingsAutoStartFailedWhy",
                "SettingsAutoStartFailedFix");
            return false;
        }

        Settings.AutoStart = enable;
        PersistSettingsFileOnly();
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
        var rpcRes = await _rpc.SignOutIdentityAsync(ct).ConfigureAwait(false);
        if (rpcRes.Success && rpcRes.Value is not null)
        {
            await ApplyIdentityStatusAsync(rpcRes.Value.Status).ConfigureAwait(false);
        }

        SignOutAppleId();
        await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
    }

    private Task ApplyIdentityStatusAsync(IdentityStatusDto status)
    {
        return InvokeOnUiAsync(() =>
        {
            Settings.AppleIdSignedIn = status.Kind is IdentityStatusKind.Active or IdentityStatusKind.ExpiringSoon;
            Settings.AppleIdAccountHint = status.AccountHintRedacted;
            Settings.AppleIdOwnDeviceCount = status.OwnDeviceCount;
            Settings.AppleIdContactCount = Math.Max(status.ContactCount, TrustedContacts.Count);
            if (!Settings.AppleIdSignedIn)
            {
                Settings.AutoAcceptOwnDevices = false;
            }
            OnPropertyChanged(nameof(Settings));
            OnPropertyChanged(nameof(HasContactsOrIdentity));
        });
    }

    private Task ApplyIdentityContactsAsync(IdentityContactsResult contactsResult)
    {
        return InvokeOnUiAsync(() =>
        {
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
            OnPropertyChanged(nameof(HasContactsOrIdentity));
        });
    }

    public void SignOutAppleId()
    {
        DispatchToUi(() =>
        {
            OwnDevices.Clear();
            Settings.AppleIdSignedIn = false;
            Settings.AppleIdAccountHint = null;
            Settings.AppleIdOwnDeviceCount = 0;
            Settings.AutoAcceptOwnDevices = false;
            PersistSettingsFileOnly();
            OnPropertyChanged(nameof(Settings));
            OnPropertyChanged(nameof(HasContactsOrIdentity));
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

    private void HandleServiceDisconnectedUi()
    {
        RadioState = RadioLifecycleState.Idle;
        ActiveRadio = null;
        VisibilityMode = ServiceVisibilityMode.Off;
        EveryoneExpiresAtUnixMs = null;
        UpdateCountdownDisplay();
        if (Peers.Count > 0)
            Peers.Clear();
        _defaultVisibilityAppliedForSession = false;
        _hasHydratedIdentityForConnection = false;
        _failedSyncReceiveDir = null;
        OnPropertyChanged(nameof(IsAirDropEnabled));
        OnPropertyChanged(nameof(IsRadioReady));
        OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
    }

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
                    await SyncReceiveDirectoryOnConnectAsync(Settings.SaveDirectory, ct).ConfigureAwait(false);
                    await SyncPendingSettingsToServiceAsync(ct).ConfigureAwait(false);

                    if (!_hasHydratedIdentityForConnection)
                    {
                        _hasHydratedIdentityForConnection = true;
                        await RefreshIdentityAndContactsAsync(ct).ConfigureAwait(false);
                    }

                    // Apply configured DefaultVisibility once when radio is active and currently Off
                    var defaultVis = Settings.DefaultVisibility;
                    if (!_defaultVisibilityAppliedForSession
                        && statusRes.Value.State is RadioLifecycleState.RunningUsb or RadioLifecycleState.RunningPcie
                        && statusRes.Value.Visibility == ServiceVisibilityMode.Off
                        && defaultVis != ServiceVisibilityMode.Off)
                    {
                        _defaultVisibilityAppliedForSession = true;
                        var canApplyContactsOnly = defaultVis != ServiceVisibilityMode.ContactsOnly
                            || await InvokeOnUiAsync(() => HasContactsOrIdentity).ConfigureAwait(false);
                        if (canApplyContactsOnly)
                        {
                            await SetVisibilityAsync(defaultVis, promptContactsIfEmpty: false, ct: ct)
                                .ConfigureAwait(false);
                        }
                    }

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
                    DispatchToUi(() =>
                    {
                        IsServiceConnected = false;
                        HandleServiceDisconnectedUi();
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

    private async Task SyncReceiveDirectoryOnConnectAsync(string? saveDir, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(saveDir)) return;
        if (string.Equals(_lastSyncedReceiveDir, saveDir, StringComparison.OrdinalIgnoreCase)) return;
        if (string.Equals(_failedSyncReceiveDir, saveDir, StringComparison.OrdinalIgnoreCase)) return;

        try
        {
            Directory.CreateDirectory(saveDir);
            var res = await _rpc.SetReceiveDirectoryAsync(saveDir, ct).ConfigureAwait(false);
            if (res.Success)
            {
                _lastSyncedReceiveDir = saveDir;
                _failedSyncReceiveDir = null;
            }
            else if (res.Error?.Code != ServiceErrorCode.ServiceOffline)
            {
                // Avoid hammering a rejected directory every 2.5s; user can choose a new folder in Settings
                _failedSyncReceiveDir = saveDir;
            }
        }
        catch
        {
            _failedSyncReceiveDir = saveDir;
        }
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
                        var sameInstance =
                            !string.IsNullOrEmpty(serviceInstanceId)
                            && !string.IsNullOrEmpty(initEv.Value.InstanceId)
                            && string.Equals(serviceInstanceId, initEv.Value.InstanceId, StringComparison.Ordinal)
                            && initEv.Value.LatestSeq >= lastSeq;

                        if (!sameInstance)
                        {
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
                        serviceInstanceId = evRes.Value.InstanceId;
                        lastSeq = 0;
                        _lastSyncedReceiveDir = null;
                        _failedSyncReceiveDir = null;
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
            _transfersById[offer.TransferId] = transfer;
            ActiveTransfer = transfer;
            TransferCardRequested?.Invoke(this, transfer);
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    private void ApplyServiceStatus(ServiceStatus status)
    {
        DispatchToUi(() =>
        {
            var prevAirDropEnabled = IsAirDropEnabled;
            var prevRadioReady = IsRadioReady;
            var prevBuiltInWifi = IsUsingBuiltInWifiMode;
            var prevPcieAuth = IsPcieAuthorizationRequired;
            var prevTier3Auth = IsExperimentalTier3AuthorizationRequired;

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
            if (!_pendingDeviceNameSync
                && !string.IsNullOrWhiteSpace(status.DeviceName)
                && !string.Equals(Settings.DeviceName, status.DeviceName, StringComparison.Ordinal))
            {
                Settings.DeviceName = status.DeviceName;
                settingsChanged = true;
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
            if (IsAirDropEnabled != prevAirDropEnabled)
                OnPropertyChanged(nameof(IsAirDropEnabled));
            if (IsRadioReady != prevRadioReady)
                OnPropertyChanged(nameof(IsRadioReady));
            if (IsUsingBuiltInWifiMode != prevBuiltInWifi)
                OnPropertyChanged(nameof(IsUsingBuiltInWifiMode));
            if (IsPcieAuthorizationRequired != prevPcieAuth)
                OnPropertyChanged(nameof(IsPcieAuthorizationRequired));
            if (IsExperimentalTier3AuthorizationRequired != prevTier3Auth)
                OnPropertyChanged(nameof(IsExperimentalTier3AuthorizationRequired));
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

    private void AddHistoryEntryOnce(ActiveTransferState transfer, bool succeeded)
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

    private static bool TryReadAutoStartRegistry(out bool enabled)
    {
        enabled = false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutoStartRegistryPath, writable: false);
            if (key is null)
                return false;

            var val = key.GetValue(AutoStartValueName) as string;
            enabled = !string.IsNullOrWhiteSpace(val);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryWriteAutoStartRegistry(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(AutoStartRegistryPath, writable: true);
            if (key is null)
                return false;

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
        _cts.Dispose();
    }
}
