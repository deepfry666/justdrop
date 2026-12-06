//! Core [`ServiceRuntime`] integrating the radio state machine, `justdrop-diag` hardware
//! probe, `justdrop-core` [`AirDropEngine`], service-enforced 10-minute visibility watchdog,
//! `awdl0` firewall manager, crash-marker Wi-Fi restorer, and Control Plane v1 RPC server.

use crate::acl::{CONTROL_PIPE_SDDL, validate_control_pipe_sddl};
use crate::error::{Result, ServiceError};
use crate::firewall::{FirewallManager, FirewallRuleSpec, is_in_fe80_slash_64};
use crate::ipc::{
    CONTROL_PIPE_PATH, CallerIdentity, ControlRpcRequest, ControlRpcResponse, EnableAirDropParams,
    ExportRedactedDiagnosticsParams, PeerInfo, PendingOfferSummary, RpcMethod,
    RunDiagnosticsParams, SendFilesParams, SequencedServiceEvent, ServiceEvent,
    SetReceiveDirectoryParams, SetVisibilityParams, TransferIdParams, WaitEventsParams,
    WaitEventsResult, serve_rpc_stream,
};
use crate::state_machine::{
    ActiveRadioInfo, DEFAULT_EVERYONE_TIMEOUT, FallbackVisibility, PreflightDecision,
    PreflightPolicy, RadioLifecycleState, RadioStateMachine, ServiceVisibilityMode,
    VisibilityConfig, VisibilityController,
};
use crate::watchdog::{
    CrashMarker, CrashMarkerStore, OemWifiDriverRestorer, OsOemWifiDriverRestorer,
    OsPcieRegproxyBinder, PcieRegproxyBinder, RadioProcessController, RadioTakeoverKind,
    RestoreReport, RestoreTrigger, WifiRestorer, default_pcie_firmware_search_dirs,
    discover_installed_oem_wifi_script, verify_pcie_firmware_present,
};
use justdrop_core::{
    AirDropConfig, AirDropEngine, EngineEvent, IncomingOffer, MotwWriter, ReceiveLimits,
    SendOutcome, default_motw_writer, validate_component, verify_no_reparse_or_symlink,
};
use justdrop_diag::{
    DiagnosticReport, EvalOptions, Locale, RedactedDiagnosticReport, SystemProbe, redact_report,
};
use justdrop_identity::{
    AccessDecision, IdentityManager, IdentityStatus, InMemorySecretStore, PeerIdentityClaim,
    SecretStore, VerifiedSessionInput, VisibilityMode as IdentityVisibilityMode, unix_now,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, broadcast};
use tokio::task::JoinHandle;

/// Maximum number of sequenced [`ServiceEvent`] items retained in the in-memory ring buffer
/// for `WaitEvents` long-polling clients (Issue #5).
const MAX_EVENT_HISTORY: usize = 256;

/// Monotonic outbound transfer identifier generator for async `SendFiles` (Issue #8).
static NEXT_OUTBOUND_TRANSFER_ID: AtomicU64 = AtomicU64::new(100_000);

/// Configuration for [`ServiceRuntime`].
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// Human-readable device name advertised to nearby Apple devices.
    pub device_name: String,
    /// Destination directory for safely staged and MotW-stamped incoming files.
    pub receive_dir: PathBuf,
    /// Service-owned root directory to which `ExportRedactedDiagnostics` disk writes
    /// are strictly confined (blocks LPE / arbitrary file writes as `LocalSystem`).
    pub diagnostics_export_dir: PathBuf,
    /// Path for the persistent crash-recovery marker file.
    pub crash_marker_path: PathBuf,
    /// Control plane Named Pipe path (defaults to `\\.\pipe\JustDrop.Control.v1`).
    pub pipe_path: String,
    /// Strict SDDL ACL applied to the Control Pipe (validated at startup).
    pub sddl: String,
    /// Maximum duration `Everyone` mode may remain active (defaults to 10 minutes / 600s).
    pub everyone_timeout: Duration,
    /// Visibility mode applied when `Everyone` automatically expires (defaults to `Off`).
    pub fallback_visibility: FallbackVisibility,
    /// Hardware preflight gate policy.
    pub preflight_policy: PreflightPolicy,
    /// Default locale for diagnostics and guidance.
    pub locale: Locale,
    /// Whether `EnableAirDrop` binds a live `justdrop-core` [`AirDropEngine`].
    pub bind_airdrop_engine: bool,
    /// IPv6 socket address for the AirDrop HTTPS listener (defaults to `[::1]:0` for portability).
    pub airdrop_bind_addr: SocketAddrV6,
    /// Rolling service log file path under `%ProgramData%\JustDrop\logs` (Issue #18).
    pub log_file_path: Option<PathBuf>,
    /// Explicit path to SHA-256-verified `wintun.dll` (defaults to sibling of `current_exe()`).
    pub wintun_dll_path: Option<PathBuf>,
    /// Directories searched for Realtek `rtw89` PCIe firmware blobs before binding `regproxy`.
    pub firmware_search_dirs: Vec<PathBuf>,
    /// When `true` on Windows, `EnableAirDrop` binds UMDF 2 `regproxy` (for PCIe), opens Wintun
    /// `awdl0`, connects RAL rings, spawns `AwdlNodeHandle`, binds AirDrop on `awdl0:8771`, and
    /// runs mDNS register/browse (Issues #2/#3/#4).
    pub enable_real_radio_dataplane: bool,
    /// Allows `[::1]` loopback target in `SendFiles` (for hardware-free CI tests only; `false` in production, Issue #1).
    pub allow_loopback_send_target: bool,
}

impl ServiceConfig {
    /// Creates a [`ServiceConfig`] with secure production defaults rooted under `data_dir`.
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        let dir = data_dir.into();
        let wintun_dll_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll")));
        let firmware_search_dirs = default_pcie_firmware_search_dirs(&dir);
        Self {
            device_name: "JustDrop PC".to_string(),
            receive_dir: dir.join("downloads"),
            diagnostics_export_dir: dir.join("diagnostics"),
            crash_marker_path: dir.join("radio_takeover.marker.json"),
            pipe_path: CONTROL_PIPE_PATH.to_string(),
            sddl: CONTROL_PIPE_SDDL.to_string(),
            everyone_timeout: DEFAULT_EVERYONE_TIMEOUT,
            fallback_visibility: FallbackVisibility::Off,
            preflight_policy: PreflightPolicy::default(),
            locale: Locale::EnUs,
            bind_airdrop_engine: true,
            airdrop_bind_addr: SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
            log_file_path: Some(dir.join("logs").join("justdrop-service.log")),
            wintun_dll_path,
            firmware_search_dirs,
            enable_real_radio_dataplane: false,
            allow_loopback_send_target: false,
        }
    }
}

/// Snapshot returned by the `GetStatus` Control Plane RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Current radio lifecycle state.
    pub state: RadioLifecycleState,
    /// Current discoverability/receive visibility mode.
    pub visibility: ServiceVisibilityMode,
    /// Remaining seconds before `Everyone` auto-falls back, if active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub everyone_remaining_secs: Option<u64>,
    /// Wall-clock UNIX millisecond deadline for `Everyone`, if active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub everyone_expires_at_unix_ms: Option<u64>,
    /// Active radio adapter metadata, if running.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_radio: Option<ActiveRadioInfo>,
    /// Diagnostic explanation when `state == Unsupported`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
    /// Active AirDrop HTTPS listener socket address, if started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub airdrop_local_addr: Option<String>,
    /// Control plane pipe path.
    pub pipe_path: String,
    /// Number of currently known nearby peers.
    pub peer_count: usize,
    /// Number of pending incoming transfer offers awaiting user decision.
    pub pending_transfer_count: usize,
    /// Whether a crash marker currently exists on disk.
    pub crash_marker_present: bool,
    /// Startup crash recovery report, if dirty state was cleaned on service start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub startup_recovery: Option<RestoreReport>,
    /// Active receive directory where incoming transfers are committed (Issue #15).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receive_dir: Option<PathBuf>,
    /// Service rolling log file path for diagnostics & troubleshooting (Issue #18).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_file_path: Option<PathBuf>,
}

/// Response payload returned by `RunDiagnostics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsRpcResult {
    /// Complete unredacted diagnostic report.
    pub report: DiagnosticReport,
    /// Localized verdict badge text.
    pub verdict_badge: String,
    /// Localized 3-part guidance items.
    pub guidance: Vec<justdrop_diag::GuidanceItem>,
}

/// Response payload returned by `ExportRedactedDiagnostics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExportedDiagnosticsResult {
    /// Privacy-redacted diagnostic report struct.
    pub report: RedactedDiagnosticReport,
    /// Pretty-printed redacted JSON.
    pub json: String,
    /// Human-readable redacted Markdown summary.
    pub markdown: String,
    /// Written bundle JSON path if `output_dir` was provided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_json_path: Option<PathBuf>,
    /// Written bundle Markdown path if `output_dir` was provided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_markdown_path: Option<PathBuf>,
}

/// Response payload returned by `SetVisibility`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibilityStatusResult {
    /// Active visibility mode.
    pub mode: ServiceVisibilityMode,
    /// Wall-clock expiration deadline in UNIX milliseconds if `mode == Everyone`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Configured maximum `Everyone` timeout in seconds.
    pub max_everyone_timeout_secs: u64,
}

/// Response payload returned by `SendFiles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendFilesResult {
    /// Target peer address used.
    pub target: String,
    /// Outcome reported by `justdrop-core` (`Queued` when dispatched asynchronously).
    pub outcome: SendOutcome,
    /// Async outbound transfer identifier for tracking `TransferProgress`/`TransferCompleted` events (Issue #8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<u64>,
}

/// Response payload returned by `SetReceiveDirectory` (Issue #15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetReceiveDirectoryResult {
    /// Validated receive directory now active in `justdrop-service`.
    pub receive_dir: PathBuf,
}

/// Response payload returned by transfer decision RPCs (`AcceptTransfer` / `DeclineTransfer` / `CancelTransfer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferActionResult {
    /// Affected transfer identifier.
    pub transfer_id: u64,
    /// Action taken (`"accepted"`, `"declined"`, `"cancelled"`).
    pub action: String,
}

/// Response payload returned by `SignOutIdentity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignOutIdentityResult {
    /// Always `true` once encrypted identity blobs and in-memory keys have been wiped.
    pub signed_out: bool,
    /// Resulting identity status (`IdentityStatus::SignedOut`).
    pub status: IdentityStatus,
}

/// Thread-safe adapter allowing [`IdentityManager`] to hold any [`Arc<dyn SecretStore>`].
#[derive(Clone)]
pub struct SharedSecretStore(Arc<dyn SecretStore>);

impl SharedSecretStore {
    /// Wraps an [`Arc<dyn SecretStore>`] for use with [`IdentityManager`].
    pub fn new(inner: Arc<dyn SecretStore>) -> Self {
        Self(inner)
    }
}

impl SecretStore for SharedSecretStore {
    fn store(&self, key: &str, plaintext: &[u8]) -> justdrop_identity::Result<()> {
        self.0.store(key, plaintext)
    }

    fn load(&self, key: &str) -> justdrop_identity::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        self.0.load(key)
    }

    fn delete(&self, key: &str) -> justdrop_identity::Result<()> {
        self.0.delete(key)
    }
}

#[cfg(windows)]
struct HighResTimerGuard(bool);

#[cfg(windows)]
impl HighResTimerGuard {
    fn acquire_1ms() -> Self {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn timeBeginPeriod(u_period: u32) -> u32;
        }
        // SAFETY: `timeBeginPeriod(1)` requests 1 ms OS scheduler granularity for AWDL's
        // 16 ms Availability Window timing; paired with `timeEndPeriod(1)` on drop.
        let rc = unsafe { timeBeginPeriod(1) };
        if rc != 0 {
            tracing::warn!(
                rc,
                "timeBeginPeriod(1) failed; AWDL timer jitter may be elevated"
            );
        }
        Self(rc == 0)
    }
}

#[cfg(windows)]
impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.0 {
            #[link(name = "winmm")]
            unsafe extern "system" {
                fn timeEndPeriod(u_period: u32) -> u32;
            }
            // SAFETY: Paired with a successful `timeBeginPeriod(1)`.
            unsafe {
                let _ = timeEndPeriod(1);
            }
        }
    }
}

struct RuntimeInner {
    state_machine: RadioStateMachine,
    visibility: VisibilityController,
    identity: IdentityManager<SharedSecretStore>,
    receive_dir: PathBuf,
    airdrop_engine: Option<AirDropEngine>,
    airdrop_event_task: Option<JoinHandle<()>>,
    mdns_browse_task: Option<JoinHandle<()>>,
    awdl_peer_probe_task: Option<JoinHandle<()>>,
    mdns_registration: Option<justdrop_core::upstream::owly_airdrop::driver::mdns::Registration>,
    awdl_node: Option<justdrop_core::AwdlNodeHandle>,
    #[cfg(windows)]
    ble_advertiser: Option<justdrop_core::WinRtBleAdvertiser>,
    #[cfg(windows)]
    high_res_timer: Option<HighResTimerGuard>,
    pending_offers: HashMap<u64, IncomingOffer>,
    active_outbound_cancels: HashMap<u64, Arc<std::sync::atomic::AtomicBool>>,
    active_outbound_ips: HashMap<Ipv6Addr, usize>,
    peers: Vec<PeerInfo>,
    peer_flags: HashMap<String, u32>,
    last_diagnostic_report: Option<DiagnosticReport>,
    startup_recovery: Option<RestoreReport>,
    shutdown_requested: bool,
    event_history: VecDeque<SequencedServiceEvent>,
    next_event_seq: u64,
}

impl RuntimeInner {
    /// Stops all live AirDrop/mDNS/AWDL dataplane components in deterministic order and clears
    /// pending offers. Callers must hold the inner mutex and decide cleanup flags beforehand.
    fn stop_dataplane(&mut self) {
        if let Some(engine) = self.airdrop_engine.take() {
            engine.shutdown();
        }
        if let Some(task) = self.airdrop_event_task.take() {
            task.abort();
        }
        if let Some(task) = self.mdns_browse_task.take() {
            task.abort();
        }
        if let Some(task) = self.awdl_peer_probe_task.take() {
            task.abort();
        }
        self.mdns_registration = None;
        if let Some(node) = self.awdl_node.take() {
            node.stop();
        }
        #[cfg(windows)]
        {
            if let Some(ble) = self.ble_advertiser.take() {
                use justdrop_core::BleAdvertiser;
                let _ = ble.stop();
            }
            self.high_res_timer = None;
        }
        self.pending_offers.clear();
        self.peers.clear();
        self.peer_flags.clear();
    }
}

/// Main service runtime orchestrating diagnostics, radio state machine, visibility fallback,
/// AirDrop engine, firewall rules, watchdog recovery, and Control Plane v1 RPC handling.
pub struct ServiceRuntime {
    config: ServiceConfig,
    instance_id: String,
    probe: Arc<dyn SystemProbe + Send + Sync>,
    firewall: Arc<dyn FirewallManager>,
    restorer: WifiRestorer,
    pcie_binder: Option<Arc<dyn PcieRegproxyBinder>>,
    motw: Arc<dyn MotwWriter>,
    inner: Mutex<RuntimeInner>,
    event_tx: broadcast::Sender<ServiceEvent>,
    event_notify: Arc<Notify>,
    visibility_wake: Arc<Notify>,
    shutdown_notify: Arc<Notify>,
}

impl ServiceRuntime {
    /// Constructs a new [`ServiceRuntime`], strictly validates the configured SDDL ACL,
    /// and automatically runs dirty-crash-marker startup recovery (`restore_wifi`) if a
    /// stale [`CrashMarker`] exists from a previous unclean exit.
    pub fn new(
        config: ServiceConfig,
        probe: Arc<dyn SystemProbe + Send + Sync>,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
    ) -> Result<Arc<Self>> {
        Self::with_motw(
            config,
            probe,
            firewall,
            process_controller,
            default_motw_writer(),
        )
    }

    /// Constructs a [`ServiceRuntime`] with a custom [`MotwWriter`] (useful for tests).
    pub fn with_motw(
        config: ServiceConfig,
        probe: Arc<dyn SystemProbe + Send + Sync>,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
        motw: Arc<dyn MotwWriter>,
    ) -> Result<Arc<Self>> {
        Self::with_motw_and_identity(
            config,
            probe,
            firewall,
            process_controller,
            motw,
            default_identity_store(),
        )
    }

    /// Constructs a [`ServiceRuntime`] with explicit OEM Wi-Fi restorer and PCIe `regproxy`
    /// binder backends (used by Windows SCM host and PCIe integration tests).
    pub fn with_pcie_backends(
        config: ServiceConfig,
        probe: Arc<dyn SystemProbe + Send + Sync>,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
        oem_restorer: Option<Arc<dyn OemWifiDriverRestorer>>,
        pcie_binder: Option<Arc<dyn PcieRegproxyBinder>>,
    ) -> Result<Arc<Self>> {
        Self::with_backends(
            config,
            probe,
            firewall,
            process_controller,
            default_motw_writer(),
            default_identity_store(),
            oem_restorer,
            pcie_binder,
        )
    }

    /// Constructs a [`ServiceRuntime`] with custom [`MotwWriter`] and [`SecretStore`] backends.
    pub fn with_motw_and_identity(
        config: ServiceConfig,
        probe: Arc<dyn SystemProbe + Send + Sync>,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
        motw: Arc<dyn MotwWriter>,
        identity_store: Arc<dyn SecretStore>,
    ) -> Result<Arc<Self>> {
        // Issue #11: Always attach OsOemWifiDriverRestorer (auto-discovering installed
        // driver\regproxy\scripts\restore-oem-wifi.ps1) when running in production Windows mode.
        let oem_restorer: Option<Arc<dyn OemWifiDriverRestorer>> =
            if config.enable_real_radio_dataplane || discover_installed_oem_wifi_script().is_some()
            {
                Some(Arc::new(OsOemWifiDriverRestorer::new(
                    discover_installed_oem_wifi_script(),
                )))
            } else {
                None
            };
        let pcie_binder: Option<Arc<dyn PcieRegproxyBinder>> = if config.enable_real_radio_dataplane
        {
            Some(Arc::new(OsPcieRegproxyBinder::discover_from_current_exe()))
        } else {
            None
        };
        Self::with_backends(
            config,
            probe,
            firewall,
            process_controller,
            motw,
            identity_store,
            oem_restorer,
            pcie_binder,
        )
    }

    /// Constructs a [`ServiceRuntime`] with full control over all pluggable platform backends.
    #[allow(clippy::too_many_arguments)]
    pub fn with_backends(
        config: ServiceConfig,
        probe: Arc<dyn SystemProbe + Send + Sync>,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
        motw: Arc<dyn MotwWriter>,
        identity_store: Arc<dyn SecretStore>,
        oem_restorer: Option<Arc<dyn OemWifiDriverRestorer>>,
        pcie_binder: Option<Arc<dyn PcieRegproxyBinder>>,
    ) -> Result<Arc<Self>> {
        // Fail fast if SDDL violates JustDrop's strict local-only ACL policy.
        validate_control_pipe_sddl(&config.sddl)?;

        let marker_store = CrashMarkerStore::new(&config.crash_marker_path);
        let mut restorer =
            WifiRestorer::new(marker_store, Arc::clone(&firewall), process_controller);
        if let Some(oem) = oem_restorer {
            restorer = restorer.with_oem_restorer(oem);
        }
        let (event_tx, _) = broadcast::channel(128);
        let event_notify = Arc::new(Notify::new());
        let mut event_history = VecDeque::with_capacity(MAX_EVENT_HISTORY);
        let mut next_event_seq = 1u64;
        let mut push_init_event = |ev: ServiceEvent| {
            let _ = event_tx.send(ev.clone());
            let seq = next_event_seq;
            next_event_seq += 1;
            if event_history.len() >= MAX_EVENT_HISTORY {
                event_history.pop_front();
            }
            event_history.push_back(SequencedServiceEvent { seq, event: ev });
        };

        let mut state_machine = RadioStateMachine::new();
        let mut startup_recovery = None;

        // Automatic startup crash recovery if a stale takeover marker is found.
        if restorer.marker_store().exists() {
            let t1 = state_machine.transition(
                RadioLifecycleState::Restoring,
                "stale crash marker detected on startup; recovering Wi-Fi",
            )?;
            push_init_event(ServiceEvent::StateChanged {
                from: t1.from,
                to: t1.to,
                reason: t1.reason,
            });

            let report = restorer.restore_wifi(RestoreTrigger::StartupCrashRecovery)?;
            tracing::warn!(summary = %report.summary_en, "startup crash recovery executed");

            let t2 = state_machine.transition(
                RadioLifecycleState::Idle,
                "startup crash recovery completed; Wi-Fi restored",
            )?;
            push_init_event(ServiceEvent::StateChanged {
                from: t2.from,
                to: t2.to,
                reason: t2.reason,
            });
            push_init_event(ServiceEvent::WifiRestored {
                report: report.clone(),
            });
            startup_recovery = Some(report);
        }

        let visibility = VisibilityController::new(VisibilityConfig {
            everyone_timeout: config.everyone_timeout,
            fallback_mode: config.fallback_visibility,
        });

        let mut identity = IdentityManager::new(SharedSecretStore::new(identity_store));
        if let Err(err) = identity.load_session() {
            tracing::warn!("failed to load persisted Apple ID identity session at startup: {err}");
        }

        // Issue #1: Purge any leftover private `.outbound_staging` files from a prior crash
        // before accepting new transfers.
        if let Some(data_root) = config.crash_marker_path.parent()
            && !data_root.as_os_str().is_empty()
        {
            let stale_staging = data_root.join(".outbound_staging");
            if stale_staging.exists() {
                let _ = std::fs::remove_dir_all(&stale_staging);
            }
        }

        let initial_receive_dir = config.receive_dir.clone();
        let instance_id = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        Ok(Arc::new(Self {
            config,
            instance_id,
            probe,
            firewall,
            restorer,
            pcie_binder,
            motw,
            inner: Mutex::new(RuntimeInner {
                state_machine,
                visibility,
                identity,
                receive_dir: initial_receive_dir,
                airdrop_engine: None,
                airdrop_event_task: None,
                mdns_browse_task: None,
                awdl_peer_probe_task: None,
                mdns_registration: None,
                awdl_node: None,
                #[cfg(windows)]
                ble_advertiser: None,
                #[cfg(windows)]
                high_res_timer: None,
                pending_offers: HashMap::new(),
                active_outbound_cancels: HashMap::new(),
                active_outbound_ips: HashMap::new(),
                peers: Vec::new(),
                peer_flags: HashMap::new(),
                last_diagnostic_report: None,
                startup_recovery,
                shutdown_requested: false,
                event_history,
                next_event_seq,
            }),
            event_tx,
            event_notify,
            visibility_wake: Arc::new(Notify::new()),
            shutdown_notify: Arc::new(Notify::new()),
        }))
    }

    fn record_event_locked(&self, guard: &mut RuntimeInner, event: ServiceEvent) {
        let _ = self.event_tx.send(event.clone());
        let seq = guard.next_event_seq;
        guard.next_event_seq = guard.next_event_seq.saturating_add(1);
        if guard.event_history.len() >= MAX_EVENT_HISTORY {
            guard.event_history.pop_front();
        }
        guard
            .event_history
            .push_back(SequencedServiceEvent { seq, event });
        self.event_notify.notify_waiters();
    }

    fn emit_event(&self, event: ServiceEvent) {
        if let Ok(mut guard) = self.inner.lock() {
            self.record_event_locked(&mut guard, event);
        } else {
            let _ = self.event_tx.send(event);
            self.event_notify.notify_waiters();
        }
    }

    /// Subscribes to real-time [`ServiceEvent`] broadcasts.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ServiceEvent> {
        self.event_tx.subscribe()
    }

    /// Returns the service configuration.
    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// Returns a notifier that fires when shutdown is requested via RPC or SCM stop.
    pub fn shutdown_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.shutdown_notify)
    }

    /// Spawns the background 10-minute "Everyone" visibility auto-fallback watchdog task.
    ///
    /// Whenever `Everyone` expires, the task automatically switches visibility back to `Off`
    /// (or configured fallback), updates the running [`AirDropEngine`], and broadcasts
    /// [`ServiceEvent::VisibilityChanged`].
    pub fn spawn_visibility_watchdog(self: &Arc<Self>) -> JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let (next_deadline, is_shutdown) = {
                    let mut guard = match runtime.inner.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if let Some(transition) = guard.visibility.poll_expiry(Instant::now()) {
                        if let Some(engine) = guard.airdrop_engine.as_ref() {
                            engine.set_visibility(guard.visibility.to_core_visibility());
                        }
                        runtime.record_event_locked(
                            &mut guard,
                            ServiceEvent::VisibilityChanged {
                                mode: transition.mode,
                                expires_at_unix_ms: transition.expires_at_unix_ms,
                                reason: transition.reason,
                            },
                        );
                    }
                    (guard.visibility.next_deadline(), guard.shutdown_requested)
                };

                if is_shutdown {
                    break;
                }

                match next_deadline {
                    Some(deadline) => {
                        let sleep_until = tokio::time::Instant::from_std(deadline);
                        tokio::select! {
                            _ = tokio::time::sleep_until(sleep_until) => {}
                            _ = runtime.visibility_wake.notified() => {}
                            _ = runtime.shutdown_notify.notified() => break,
                        }
                    }
                    None => {
                        tokio::select! {
                            _ = runtime.visibility_wake.notified() => {}
                            _ = runtime.shutdown_notify.notified() => break,
                        }
                    }
                }
            }
        })
    }

    /// Returns a consistent [`ServiceStatus`] snapshot (also polling any due visibility expiry).
    pub fn status(&self) -> Result<ServiceStatus> {
        let mut guard = self.lock_inner()?;
        self.poll_visibility_locked(&mut guard);
        let now = Instant::now();
        let everyone_remaining_secs = guard
            .visibility
            .remaining(now)
            .map(|d| d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0)));
        Ok(ServiceStatus {
            state: guard.state_machine.state(),
            visibility: guard.visibility.mode(),
            everyone_remaining_secs,
            everyone_expires_at_unix_ms: guard.visibility.expires_at_unix_ms(),
            active_radio: guard.state_machine.active_radio().cloned(),
            unsupported_reason: guard
                .state_machine
                .unsupported_reason()
                .map(ToOwned::to_owned),
            airdrop_local_addr: guard
                .airdrop_engine
                .as_ref()
                .map(|e| e.local_addr().to_string()),
            pipe_path: self.config.pipe_path.clone(),
            peer_count: guard.peers.len(),
            pending_transfer_count: guard.pending_offers.len(),
            crash_marker_present: self.restorer.marker_store().exists(),
            startup_recovery: guard.startup_recovery.clone(),
            receive_dir: Some(guard.receive_dir.clone()),
            log_file_path: self.config.log_file_path.clone(),
        })
    }

    /// Registers or updates a discovered peer (used by mDNS/AWDL discovery and tests).
    pub fn upsert_peer(&self, peer: PeerInfo) -> Result<()> {
        self.upsert_discovered_peer(peer, None)
    }

    /// Registers or updates a discovered AirDrop peer together with its optional TXT `flags`,
    /// deduplicating by `peer_id` or IPv6 host address so the same device never appears twice.
    pub fn upsert_discovered_peer(&self, peer: PeerInfo, flags: Option<u32>) -> Result<()> {
        let mut guard = self.lock_inner()?;
        if let Some(f) = flags
            && f != 0
        {
            guard.peer_flags.insert(peer.address.clone(), f);
        }
        let new_ip = peer.address.parse::<SocketAddrV6>().ok().map(|a| *a.ip());
        let existing_idx = guard.peers.iter().position(|p| {
            p.peer_id == peer.peer_id
                || p.address == peer.address
                || new_ip.is_some_and(|ip| {
                    p.address
                        .parse::<SocketAddrV6>()
                        .ok()
                        .is_some_and(|a| *a.ip() == ip)
                })
        });
        let changed = if let Some(idx) = existing_idx {
            if guard.peers[idx] == peer {
                false
            } else {
                guard.peers[idx] = peer;
                true
            }
        } else {
            guard.peers.push(peer);
            true
        };
        if changed {
            let snapshot = guard.peers.clone();
            self.record_event_locked(&mut guard, ServiceEvent::PeersUpdated { peers: snapshot });
        }
        Ok(())
    }

    /// Removes a peer that withdrew or expired from mDNS/AWDL discovery.
    pub fn remove_peer(&self, peer_id: &str) -> Result<()> {
        let mut guard = self.lock_inner()?;
        let before = guard.peers.len();
        let removed_addrs: Vec<String> = guard
            .peers
            .iter()
            .filter(|p| p.peer_id == peer_id)
            .map(|p| p.address.clone())
            .collect();
        guard.peers.retain(|p| p.peer_id != peer_id);
        for addr in removed_addrs {
            guard.peer_flags.remove(&addr);
        }
        if guard.peers.len() != before {
            let snapshot = guard.peers.clone();
            self.record_event_locked(&mut guard, ServiceEvent::PeersUpdated { peers: snapshot });
        }
        Ok(())
    }

    /// Removes any discovered peer matching `target_ip` (used when an AWDL peer goes offline),
    /// refusing to delist if an outbound transfer to `target_ip` is currently active.
    #[cfg(windows)]
    fn remove_peer_by_ip(&self, target_ip: Ipv6Addr) -> Result<()> {
        let mut guard = self.lock_inner()?;
        if guard
            .active_outbound_ips
            .get(&target_ip)
            .copied()
            .unwrap_or(0)
            > 0
        {
            return Ok(());
        }
        let before = guard.peers.len();
        let mut removed_addrs = Vec::new();
        guard.peers.retain(|p| {
            let matches = p
                .address
                .parse::<SocketAddrV6>()
                .ok()
                .is_some_and(|a| *a.ip() == target_ip);
            if matches {
                removed_addrs.push(p.address.clone());
            }
            !matches
        });
        for addr in removed_addrs {
            guard.peer_flags.remove(&addr);
        }
        if guard.peers.len() != before {
            let snapshot = guard.peers.clone();
            self.record_event_locked(&mut guard, ServiceEvent::PeersUpdated { peers: snapshot });
        }
        Ok(())
    }

    /// Atomically removes `peer_id` only if no outbound transfer to `target_ip` is active.
    #[cfg(windows)]
    fn remove_peer_if_no_active_outbound(&self, peer_id: &str, target_ip: Ipv6Addr) -> Result<()> {
        let mut guard = self.lock_inner()?;
        if guard
            .active_outbound_ips
            .get(&target_ip)
            .copied()
            .unwrap_or(0)
            > 0
        {
            return Ok(());
        }
        let before = guard.peers.len();
        let removed_addrs: Vec<String> = guard
            .peers
            .iter()
            .filter(|p| p.peer_id == peer_id)
            .map(|p| p.address.clone())
            .collect();
        guard.peers.retain(|p| p.peer_id != peer_id);
        for addr in removed_addrs {
            guard.peer_flags.remove(&addr);
        }
        if guard.peers.len() != before {
            let snapshot = guard.peers.clone();
            self.record_event_locked(&mut guard, ServiceEvent::PeersUpdated { peers: snapshot });
        }
        Ok(())
    }

    /// Acquires a refcounted RAII guard marking an outbound AirDrop transfer to `ip` as active.
    ///
    /// While at least one guard is held for `ip`, background `/Discover` TLS re-probes and
    /// peer-loss delistings for that peer are skipped so active uploads are never disrupted.
    pub fn track_active_outbound_ip(
        self: &Arc<Self>,
        ip: Ipv6Addr,
    ) -> Result<ActiveOutboundTransferGuard> {
        let mut guard = self.lock_inner()?;
        let count = guard.active_outbound_ips.entry(ip).or_insert(0);
        *count = count.saturating_add(1);
        Ok(ActiveOutboundTransferGuard {
            runtime: Arc::clone(self),
            ip,
        })
    }

    /// Returns `true` if at least one outbound AirDrop transfer to `ip` is currently active.
    pub fn is_outbound_transfer_active(&self, ip: Ipv6Addr) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|guard| guard.active_outbound_ips.get(&ip).copied().unwrap_or(0) > 0)
    }

    /// Returns the number of currently active outbound transfers targeting `ip`.
    pub fn active_outbound_transfer_count(&self, ip: Ipv6Addr) -> usize {
        self.inner
            .lock()
            .ok()
            .and_then(|guard| guard.active_outbound_ips.get(&ip).copied())
            .unwrap_or(0)
    }

    /// Looks up the current socket address string for `peer_id`, if listed.
    #[cfg(windows)]
    fn peer_address_by_id(&self, peer_id: &str) -> Option<String> {
        self.lock_inner().ok().and_then(|guard| {
            guard
                .peers
                .iter()
                .find(|p| p.peer_id == peer_id)
                .map(|p| p.address.clone())
        })
    }

    /// Returns the number of currently pending/active AirDrop transfers (used by the M4
    /// auto-updater's idle-only install guard).
    pub fn active_transfer_count(&self) -> Result<usize> {
        let guard = self.lock_inner()?;
        Ok(guard.pending_offers.len())
    }

    /// Returns the non-secret Apple ID / Contacts Only [`IdentityStatus`].
    pub fn identity_status(&self) -> Result<IdentityStatus> {
        let guard = self.lock_inner()?;
        Ok(guard.identity.status(unix_now()))
    }

    /// Signs in using already-exchanged short-lived Apple ID session material (zero plaintext
    /// passwords), persists it via [`SecretStore`], and returns the resulting [`IdentityStatus`].
    pub fn sign_in_identity(&self, input: VerifiedSessionInput) -> Result<IdentityStatus> {
        let mut guard = self.lock_inner()?;
        let status = guard.identity.sign_in_with_session(input)?;
        Ok(status)
    }

    /// Signs out of Apple ID, securely wiping persisted encrypted session blobs and zeroizing
    /// in-memory key material.
    pub fn sign_out_identity(&self) -> Result<SignOutIdentityResult> {
        let mut guard = self.lock_inner()?;
        guard.identity.sign_out()?;
        Ok(SignOutIdentityResult {
            signed_out: true,
            status: guard.identity.status(unix_now()),
        })
    }

    /// Evaluates an incoming peer's cryptographic [`PeerIdentityClaim`] against the current
    /// visibility mode (`Off` / `ContactsOnly` / `Everyone`) and the active Apple ID session.
    ///
    /// Display names alone are NEVER trusted for `ContactsOnly` or own-device auto-accept.
    pub fn evaluate_incoming_peer(&self, claim: &PeerIdentityClaim) -> Result<AccessDecision> {
        let mut guard = self.lock_inner()?;
        self.poll_visibility_locked(&mut guard);
        let id_mode = to_identity_visibility(guard.visibility.mode());
        Ok(guard.identity.evaluate_incoming_peer(id_mode, claim))
    }

    /// Executes a full cleanup and marks shutdown requested (called by RPC `Shutdown` or SCM stop).
    pub async fn request_shutdown(&self) -> Result<Option<RestoreReport>> {
        let needs_cleanup = {
            let mut guard = self.lock_inner()?;
            guard.shutdown_requested = true;
            let running = guard.state_machine.state().is_running()
                || guard.airdrop_engine.is_some()
                || guard.awdl_node.is_some()
                || self.restorer.marker_store().exists();
            guard.stop_dataplane();
            running
        };

        let report = if needs_cleanup {
            let report = self.restore_wifi_internal(RestoreTrigger::Shutdown)?;
            Some(report)
        } else {
            None
        };

        self.emit_event(ServiceEvent::ShutdownRequested);
        self.shutdown_notify.notify_waiters();
        Ok(report)
    }

    /// Dispatches a single [`ControlRpcRequest`] through the version & strict allowlist gate
    /// with default (in-process/privileged) caller identity.
    pub async fn handle_rpc(self: &Arc<Self>, request: ControlRpcRequest) -> ControlRpcResponse {
        self.handle_rpc_with_caller(
            request,
            CallerIdentity {
                is_privileged: true,
                ..CallerIdentity::default()
            },
        )
        .await
    }

    /// Dispatches a single [`ControlRpcRequest`] with verified Named Pipe [`CallerIdentity`]
    /// enforcing per-user SID scoping and anti-LPE checks (Issues #1, #5, #15, #19).
    pub async fn handle_rpc_with_caller(
        self: &Arc<Self>,
        request: ControlRpcRequest,
        caller: CallerIdentity,
    ) -> ControlRpcResponse {
        let id = request.id;
        let method = match request.validate() {
            Ok(m) => m,
            Err(err) => return ControlRpcResponse::err(id, &err),
        };

        // Issue #1: State-changing RPCs over Windows Named Pipes require a verified caller
        // session/SID when not running in privileged/in-process test mode.
        #[cfg(windows)]
        if !caller.is_privileged && is_state_changing_method(method) && caller.sid.is_none() {
            return ControlRpcResponse::err(
                id,
                &ServiceError::SddlPolicyViolation {
                    reason: format!(
                        "RPC '{}' rejected: unable to verify caller SID (client must connect with Impersonation level)",
                        method.as_str()
                    ),
                },
            );
        }

        let result = match method {
            RpcMethod::GetStatus => self.status().map(|s| ControlRpcResponse::ok(id, &s)),
            RpcMethod::RunDiagnostics => self
                .rpc_run_diagnostics(request.params)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::ExportRedactedDiagnostics => self
                .rpc_export_redacted_diagnostics(request.params)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::SetVisibility => self
                .rpc_set_visibility(request.params)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::EnableAirDrop => self
                .rpc_enable_airdrop(request.params)
                .await
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::DisableAirDrop => self
                .rpc_disable_airdrop()
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::ListPeers => self
                .rpc_list_peers()
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::ListPendingTransfers => self
                .rpc_list_pending_transfers()
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::WaitEvents => self
                .rpc_wait_events(request.params)
                .await
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::AcceptTransfer => self
                .rpc_transfer_decision(request.params, TransferDecision::Accept)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::DeclineTransfer => self
                .rpc_transfer_decision(request.params, TransferDecision::Decline)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::CancelTransfer => self
                .rpc_transfer_decision(request.params, TransferDecision::Cancel)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::SendFiles => self
                .rpc_send_files(request.params, &caller)
                .await
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::SetReceiveDirectory => self
                .rpc_set_receive_directory(request.params, &caller)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::RestoreWifi => self
                .restore_wifi_internal(RestoreTrigger::ManualRequest)
                .map(|r| ControlRpcResponse::ok(id, &r)),
            RpcMethod::Shutdown => self.request_shutdown().await.map(|r| {
                ControlRpcResponse::ok(
                    id,
                    &serde_json::json!({ "shutting_down": true, "restore_report": r }),
                )
            }),
            RpcMethod::GetIdentityStatus => self
                .identity_status_for_caller(&caller)
                .map(|s| ControlRpcResponse::ok(id, &s)),
            RpcMethod::SignOutIdentity => self
                .sign_out_identity_for_caller(&caller)
                .map(|r| ControlRpcResponse::ok(id, &r)),
        };

        match result {
            Ok(resp) => resp,
            Err(err) => ControlRpcResponse::err(id, &err),
        }
    }

    fn identity_status_for_caller(&self, caller: &CallerIdentity) -> Result<IdentityStatus> {
        let mut guard = self.lock_inner()?;
        if let Some(sid) = caller.sid.as_deref() {
            return Ok(guard.identity.switch_user_sid(sid)?);
        }
        Ok(guard.identity.status(unix_now()))
    }

    fn sign_out_identity_for_caller(
        &self,
        caller: &CallerIdentity,
    ) -> Result<SignOutIdentityResult> {
        let mut guard = self.lock_inner()?;
        if let Some(sid) = caller.sid.as_deref() {
            let _ = guard.identity.switch_user_sid(sid);
        }
        guard.identity.sign_out()?;
        Ok(SignOutIdentityResult {
            signed_out: true,
            status: guard.identity.status(unix_now()),
        })
    }

    fn rpc_list_pending_transfers(&self) -> Result<Vec<PendingOfferSummary>> {
        let guard = self.lock_inner()?;
        let mut items: Vec<PendingOfferSummary> = guard
            .pending_offers
            .values()
            .map(|o| PendingOfferSummary {
                transfer_id: o.id,
                sender_name: o.sender_computer_name.clone(),
                sender_model: Some(o.sender_model_name.clone()),
                file_names: o.files.iter().map(|f| f.name.clone()).collect(),
                urls: o.urls.clone(),
                total_bytes: o.files.iter().filter_map(|f| f.size).sum(),
            })
            .collect();
        items.sort_by_key(|i| i.transfer_id);
        Ok(items)
    }

    async fn rpc_wait_events(&self, params: serde_json::Value) -> Result<WaitEventsResult> {
        let parsed: WaitEventsParams = if params.is_null() {
            WaitEventsParams::default()
        } else {
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid WaitEvents params: {e}"),
            })?
        };
        let timeout = Duration::from_millis(parsed.timeout_ms.unwrap_or(5_000).min(30_000));

        let collect = |since: u64| -> Result<WaitEventsResult> {
            let guard = self.lock_inner()?;
            let latest_seq = guard.next_event_seq.saturating_sub(1);
            let events = guard
                .event_history
                .iter()
                .filter(|e| e.seq > since)
                .cloned()
                .collect();
            Ok(WaitEventsResult {
                instance_id: self.instance_id.clone(),
                latest_seq,
                events,
            })
        };

        // Register notification waiter BEFORE reading `event_history` so an event emitted
        // concurrently between `collect` and `select!` wakes immediately instead of sleeping
        // for the full timeout.
        let notified = self.event_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let initial = collect(parsed.since_seq)?;
        if !initial.events.is_empty() || timeout.is_zero() {
            return Ok(initial);
        }

        tokio::select! {
            _ = notified => {}
            _ = self.shutdown_notify.notified() => {}
            _ = tokio::time::sleep(timeout) => {}
        }
        collect(parsed.since_seq)
    }

    fn rpc_set_receive_directory(
        &self,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<SetReceiveDirectoryResult> {
        let parsed: SetReceiveDirectoryParams =
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid SetReceiveDirectory params: {e}"),
            })?;
        validate_user_owned_path(&parsed.path, caller, true)?;
        if !parsed.path.exists() {
            std::fs::create_dir_all(&parsed.path)
                .map_err(|e| ServiceError::io("create receive directory", e))?;
        }
        verify_no_reparse_or_symlink(&parsed.path, &parsed.path)?;

        let mut guard = self.lock_inner()?;
        if let Some(engine) = guard.airdrop_engine.as_ref() {
            engine.set_receive_dir(parsed.path.clone())?;
        }
        guard.receive_dir = parsed.path.clone();
        Ok(SetReceiveDirectoryResult {
            receive_dir: parsed.path,
        })
    }

    /// Serves Control Plane v1 RPC calls over any portable async stream (`DuplexStream`, etc.).
    pub async fn serve_stream<S>(self: &Arc<Self>, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let rt = Arc::clone(self);
        serve_rpc_stream(stream, move |req| {
            let rt = Arc::clone(&rt);
            async move { rt.handle_rpc(req).await }
        })
        .await
    }

    fn rpc_run_diagnostics(&self, params: serde_json::Value) -> Result<DiagnosticsRpcResult> {
        let parsed: RunDiagnosticsParams = if params.is_null() {
            RunDiagnosticsParams::default()
        } else {
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid RunDiagnostics params: {e}"),
            })?
        };
        let options = if parsed.m1_usb_only {
            EvalOptions::m1_usb_only()
        } else {
            EvalOptions::default()
        };
        let locale = parse_locale(parsed.locale.as_deref(), self.config.locale);
        let report = self.evaluate_diagnostics(options)?;
        let verdict_badge = report.verdict_badge(locale).to_string();
        let guidance = report.guidance(locale);

        {
            let mut guard = self.lock_inner()?;
            guard.last_diagnostic_report = Some(report.clone());
        }

        Ok(DiagnosticsRpcResult {
            report,
            verdict_badge,
            guidance,
        })
    }

    fn rpc_export_redacted_diagnostics(
        &self,
        params: serde_json::Value,
    ) -> Result<ExportedDiagnosticsResult> {
        let parsed: ExportRedactedDiagnosticsParams = if params.is_null() {
            ExportRedactedDiagnosticsParams::default()
        } else {
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid ExportRedactedDiagnostics params: {e}"),
            })?
        };
        let locale = parse_locale(parsed.locale.as_deref(), self.config.locale);

        let raw_report = {
            let guard = self.lock_inner()?;
            guard.last_diagnostic_report.clone()
        };
        let raw_report = match raw_report {
            Some(r) => r,
            None => self.evaluate_diagnostics(EvalOptions::default())?,
        };

        let redacted = redact_report(&raw_report, locale);
        let json = redacted.to_json_pretty()?;
        let markdown = redacted.to_markdown(locale);

        let (written_json_path, written_markdown_path) = if let Some(dir) = parsed.output_dir {
            let safe_dir = resolve_confined_export_dir(&self.config.diagnostics_export_dir, &dir)?;
            let paths = redacted.write_bundle_dir(&safe_dir, locale)?;
            (Some(paths.json_path), Some(paths.markdown_path))
        } else {
            (None, None)
        };

        Ok(ExportedDiagnosticsResult {
            report: redacted,
            json,
            markdown,
            written_json_path,
            written_markdown_path,
        })
    }

    fn rpc_set_visibility(&self, params: serde_json::Value) -> Result<VisibilityStatusResult> {
        let parsed: SetVisibilityParams =
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid SetVisibility params: {e}"),
            })?;

        let requested_duration = parsed.duration_secs.map(Duration::from_secs);
        let (transition, max_timeout) = {
            let mut guard = self.lock_inner()?;
            let tr = guard.visibility.set_mode(
                parsed.mode,
                requested_duration,
                Instant::now(),
                SystemTime::now(),
            );
            if let Some(engine) = guard.airdrop_engine.as_ref() {
                engine.set_visibility(guard.visibility.to_core_visibility());
            }
            #[cfg(windows)]
            if let Some(ble) = guard.ble_advertiser.as_ref() {
                // Keep anonymous BLE AirDrop wake-up active while the radio is running so
                // outbound PC -> Apple discovery wakes nearby Everyone-mode devices even when
                // incoming receive visibility is `Off` (incoming offers are still strictly
                // rejected by `VisibilityMode::Off`).
                use justdrop_core::{BleAdvertiser, build_anonymous_advert};
                if !ble.is_advertising()
                    && let Err(err) = ble.start(build_anonymous_advert([0x4A, 0x44, 0x01]))
                {
                    tracing::warn!(
                        "failed to keep WinRT BLE wake advertiser active on visibility change: {err}"
                    );
                }
            }
            (tr, guard.visibility.everyone_timeout().as_secs())
        };

        self.emit_event(ServiceEvent::VisibilityChanged {
            mode: transition.mode,
            expires_at_unix_ms: transition.expires_at_unix_ms,
            reason: transition.reason,
        });
        self.visibility_wake.notify_one();

        Ok(VisibilityStatusResult {
            mode: transition.mode,
            expires_at_unix_ms: transition.expires_at_unix_ms,
            max_everyone_timeout_secs: max_timeout,
        })
    }

    async fn rpc_enable_airdrop(
        self: &Arc<Self>,
        params: serde_json::Value,
    ) -> Result<ServiceStatus> {
        let parsed: EnableAirDropParams = if params.is_null() {
            EnableAirDropParams::default()
        } else {
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid EnableAirDrop params: {e}"),
            })?
        };

        // 1. Transition Idle -> Probing.
        {
            let mut guard = self.lock_inner()?;
            if guard.state_machine.state() == RadioLifecycleState::Unsupported {
                let reset_tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "re-probing hardware after Unsupported state",
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: reset_tr.from,
                        to: reset_tr.to,
                        reason: reset_tr.reason,
                    },
                );
            }
            let tr = guard
                .state_machine
                .transition(RadioLifecycleState::Probing, "EnableAirDrop requested")?;
            self.record_event_locked(
                &mut guard,
                ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                },
            );
        }

        // 2. Run mandatory hardware preflight via justdrop-diag.
        let mut policy = self.config.preflight_policy;
        if parsed.allow_pcie_takeover {
            policy.allow_pcie_takeover = true;
        }
        let eval_opts = EvalOptions {
            allow_builtin_tier2: policy.allow_pcie_takeover,
            allow_experimental_tier3: policy.allow_experimental_tier3,
        };
        let report = match self.evaluate_diagnostics(eval_opts) {
            Ok(r) => r,
            Err(err) => {
                let mut guard = self.lock_inner()?;
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    format!("diagnostics probe failed: {err}"),
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: tr.from,
                        to: tr.to,
                        reason: tr.reason,
                    },
                );
                return Err(err);
            }
        };

        let decision = {
            let mut guard = self.lock_inner()?;
            guard.last_diagnostic_report = Some(report.clone());
            match guard.state_machine.apply_preflight(&report, policy) {
                Ok(d) => d,
                Err(err) => {
                    self.record_event_locked(
                        &mut guard,
                        ServiceEvent::StateChanged {
                            from: RadioLifecycleState::Probing,
                            to: RadioLifecycleState::Unsupported,
                            reason: err.to_string(),
                        },
                    );
                    return Err(err);
                }
            }
        };

        let (takeover_kind, target_state, radio_info) = match decision {
            PreflightDecision::AllowUsb(info) => (
                RadioTakeoverKind::Usb,
                RadioLifecycleState::RunningUsb,
                info,
            ),
            PreflightDecision::AllowPcie(info) => (
                RadioTakeoverKind::Pcie,
                RadioLifecycleState::RunningPcie,
                info,
            ),
            PreflightDecision::Reject { verdict, reason } => {
                return Err(ServiceError::PreflightRejected { verdict, reason });
            }
        };

        // 3a. In real-radio PCIe mode, verify required Realtek rtw89 firmware is present BEFORE
        //     touching the host's Windows Wi-Fi driver or writing a takeover crash marker.
        if self.config.enable_real_radio_dataplane
            && takeover_kind == RadioTakeoverKind::Pcie
            && let Err(err) = verify_pcie_firmware_present(
                &radio_info.hardware_id,
                &self.config.firmware_search_dirs,
            )
        {
            self.rollback_probe_to_idle(&format!("PCIe firmware preflight check failed: {err}"));
            return Err(err);
        }

        // 3b. Persist CrashMarker FIRST (before binding regproxy, taking over radio, or touching
        //     firewall rules — zero-brick guarantee on crash/restart).
        let mut marker = CrashMarker::new(
            takeover_kind,
            &radio_info.adapter_name,
            &radio_info.hardware_id,
            None,
        );
        if let Err(err) = self.restorer.marker_store().write(&marker) {
            self.rollback_probe_to_idle(&format!("failed to persist crash marker: {err}"));
            return Err(err);
        }

        // 3c. For built-in PCIe adapters, bind UMDF 2 regproxy AFTER CrashMarker is persisted and
        //     BEFORE opening Wintun, applying firewall rules, or spawning justdrop-radio-pcie.
        if takeover_kind == RadioTakeoverKind::Pcie
            && let Some(binder) = self.pcie_binder.clone()
        {
            let bind_hwid = radio_info.hardware_id.clone();
            let bind_res = tokio::task::spawn_blocking(move || binder.bind_regproxy(&bind_hwid))
                .await
                .map_err(|e| ServiceError::Watchdog {
                    reason: format!("PCIe regproxy bind task panicked: {e}"),
                })
                .and_then(|r| r);
            match bind_res {
                Ok(bind_report) => {
                    tracing::info!(
                        hardware_id = %bind_report.hardware_id,
                        already_bound = bind_report.already_bound,
                        method = %bind_report.method,
                        detail = %bind_report.detail,
                        "PCIe UMDF 2 regproxy binding ready"
                    );
                }
                Err(err) => {
                    tracing::error!(error = %err, "PCIe UMDF 2 regproxy binding failed; rolling back");
                    let _ = self.restorer.restore_wifi(RestoreTrigger::WatchdogFault);
                    self.rollback_probe_to_idle(&format!(
                        "failed to bind PCIe adapter to regproxy: {err}"
                    ));
                    return Err(err);
                }
            }
        }

        // 4. In production Windows real-radio mode, bring up Wintun `awdl0` FIRST so
        //    `New-NetFirewallRule -InterfaceAlias 'awdl0'` succeeds (Issues #2/#3/#4).
        #[cfg(windows)]
        let mut live_wintun_netif: Option<justdrop_core::WintunNetif> = None;
        #[cfg(windows)]
        let mut live_scope_id: Option<u32> = None;
        #[cfg(windows)]
        let mut live_mac =
            justdrop_core::upstream::owly_awdl::MacAddr([0x02, 0x4A, 0x44, 0x00, 0x00, 0x01]);
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut effective_bind_addr = self.config.airdrop_bind_addr;

        #[cfg(windows)]
        if self.config.enable_real_radio_dataplane {
            let dll_path = self
                .config
                .wintun_dll_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("wintun.dll"));
            let mut mac_bytes = [0x02, 0x4A, 0x44, 0x00, 0x00, 0x01];
            let hash_byte = radio_info
                .hardware_id
                .bytes()
                .fold(0u8, |acc, b| acc.wrapping_add(b));
            mac_bytes[5] = hash_byte.max(1);
            live_mac = justdrop_core::upstream::owly_awdl::MacAddr(mac_bytes);
            let wintun_cfg = justdrop_core::WintunConfig::new(
                dll_path,
                justdrop_core::WINTUN_0_14_1_AMD64_SHA256,
                live_mac,
            );
            match justdrop_core::WintunNetif::open(wintun_cfg) {
                Ok(netif) => {
                    let scope = netif.interface_index();
                    let ll = netif.local_ipv6();
                    effective_bind_addr =
                        SocketAddrV6::new(ll, justdrop_core::DEFAULT_AIRDROP_PORT, 0, scope);
                    live_scope_id = Some(scope);
                    live_wintun_netif = Some(netif);
                }
                Err(err) => {
                    let _ = self.restorer.restore_wifi(RestoreTrigger::WatchdogFault);
                    self.rollback_probe_to_idle(&format!(
                        "failed to open Wintun awdl0 adapter: {err}"
                    ));
                    return Err(err.into());
                }
            }
        }

        // 5. Install strict awdl0 / fe80::/64 firewall rules (now after `awdl0` exists!).
        let rules = FirewallRuleSpec::justdrop_default_rules();
        if let Err(err) = self.firewall.ensure_rules(&rules) {
            let _ = self.restorer.restore_wifi(RestoreTrigger::WatchdogFault);
            self.rollback_probe_to_idle(&format!("failed to configure awdl0 firewall: {err}"));
            return Err(err);
        }

        // 6. Spawn child radio process (enclosed in Windows Job Object on Windows).
        let pid = match self
            .restorer
            .process_controller()
            .spawn_radio(takeover_kind, &radio_info.hardware_id)
        {
            Ok(pid) => pid,
            Err(err) => {
                let _ = self.restorer.restore_wifi(RestoreTrigger::WatchdogFault);
                self.rollback_probe_to_idle(&format!("failed to start radio backend: {err}"));
                return Err(err);
            }
        };
        if pid.is_some() {
            marker.radio_pid = pid;
            let _ = self.restorer.marker_store().write(&marker);
        }

        // 7. Start justdrop-core AirDropEngine (+ mDNS register/browse & AWDL bridge on live awdl0).
        let started_engine = if self.config.bind_airdrop_engine {
            let (core_vis, active_receive_dir) = {
                let guard = self.lock_inner()?;
                (
                    guard.visibility.to_core_visibility(),
                    guard.receive_dir.clone(),
                )
            };
            let mut engine_cfg = AirDropConfig::new(
                self.config.device_name.clone(),
                active_receive_dir,
                effective_bind_addr,
            );
            engine_cfg.visibility = core_vis;
            match AirDropEngine::start(engine_cfg, Arc::clone(&self.motw)).await {
                Ok((engine, rx)) => Some((engine, rx)),
                Err(err) => {
                    let _ = self.restorer.restore_wifi(RestoreTrigger::WatchdogFault);
                    self.rollback_probe_to_idle(&format!("failed to start AirDropEngine: {err}"));
                    return Err(err.into());
                }
            }
        } else {
            None
        };

        #[cfg(windows)]
        let mut live_mdns_reg = None;
        #[cfg(windows)]
        let mut live_mdns_browse_task: Option<JoinHandle<()>> = None;
        #[cfg(windows)]
        let mut live_awdl_peer_probe_task: Option<JoinHandle<()>> = None;
        #[cfg(windows)]
        let mut live_awdl_node: Option<justdrop_core::AwdlNodeHandle> = None;
        #[cfg(windows)]
        if self.config.enable_real_radio_dataplane {
            if let Some(netif) = live_wintun_netif.take() {
                let radio_id = match takeover_kind {
                    RadioTakeoverKind::Usb => crate::watchdog::DEFAULT_USB_RADIO_ID,
                    RadioTakeoverKind::Pcie => crate::watchdog::DEFAULT_PCIE_RADIO_ID,
                };
                let device_name = self.config.device_name.clone();
                let awdl_mac = live_mac;
                let expected_radio_pid = pid;
                let process_ctrl = Arc::clone(self.restorer.process_controller());
                let awdl_res = tokio::task::spawn_blocking(move || {
                    connect_ral_and_spawn_awdl(
                        radio_id,
                        &device_name,
                        awdl_mac,
                        expected_radio_pid,
                        process_ctrl,
                        netif,
                    )
                })
                .await
                .map_err(|e| ServiceError::Watchdog {
                    reason: format!("RAL handshake task panicked: {e}"),
                })
                .and_then(|r| r);
                match awdl_res {
                    Ok(handle) => live_awdl_node = Some(handle),
                    Err(err) => {
                        if let Some((engine, _)) = started_engine {
                            engine.shutdown();
                        }
                        let _ = self.restorer.restore_wifi(RestoreTrigger::WatchdogFault);
                        self.rollback_probe_to_idle(&format!(
                            "failed to connect RAL radio backend or start AWDL node: {err}"
                        ));
                        return Err(err);
                    }
                }
            }
            if let (Some(scope_id), Some((engine, _))) = (live_scope_id, started_engine.as_ref()) {
                let burst = justdrop_core::upstream::owly_airdrop::proto::mdns::Burst {
                    count: 2,
                    interval: Duration::from_millis(500),
                    pause: Duration::from_secs(3),
                };
                match engine.register_mdns(scope_id, Some(burst)).await {
                    Ok(reg) => {
                        tracing::info!(
                            scope_id,
                            "mDNS _airdrop._tcp responder registered on awdl0"
                        );
                        live_mdns_reg = Some(reg);
                    }
                    Err(err) => {
                        tracing::warn!("mDNS registration on awdl0 scope {scope_id} failed: {err}");
                    }
                }
                match engine.browse_mdns(scope_id).await {
                    Ok(browse) => {
                        tracing::info!(scope_id, "mDNS _airdrop._tcp browser started on awdl0");
                        let rt_browse = Arc::clone(self);
                        let probe_device_name = self.config.device_name.clone();
                        live_mdns_browse_task = Some(tokio::spawn(async move {
                            // Keep the ENTIRE `Browse` struct alive in this task; Rust 2024
                            // disjoint field capture of `browse.events` alone would drop
                            // `browse._stop` immediately and terminate the mDNS browser loop!
                            let mut browse = browse;
                            while let Some(ev) = browse.events.recv().await {
                                match ev {
                                    justdrop_core::upstream::owly_airdrop::proto::mdns::BrowseEvent::Found(svc) => {
                                        // Never admit non-link-local mDNS advertisements (prevents global IPv6 pivot).
                                        if !is_in_fe80_slash_64(svc.addr) || scope_id == 0 || svc.port == 0 {
                                            tracing::warn!(addr = %svc.addr, port = svc.port, "ignoring non-link-local mDNS peer advertisement");
                                            continue;
                                        }
                                        if rt_browse.is_outbound_transfer_active(svc.addr) {
                                            tracing::debug!(
                                                peer_id = %svc.instance,
                                                ip = %svc.addr,
                                                "skipping mDNS /Discover probe while outbound transfer is active"
                                            );
                                            continue;
                                        }
                                        let addr = SocketAddrV6::new(svc.addr, svc.port, 0, scope_id);
                                        tracing::debug!(
                                            peer_id = %svc.instance,
                                            host = %svc.host,
                                            addr = %addr,
                                            flags = format_args!("0x{:x}", svc.flags),
                                            "probing mDNS AirDrop peer via /Discover"
                                        );
                                        // DISC-1: verify via `/Discover` so we list only active receivers
                                        // with their real display name & model (filtering out mDNS TTL=0
                                        // goodbye bursts and non-receiving peers).
                                        let rt_probe = Arc::clone(&rt_browse);
                                        let dev_name = probe_device_name.clone();
                                        let peer_id = svc.instance.clone();
                                        let flags = svc.flags;
                                        tokio::spawn(async move {
                                            if rt_probe.is_outbound_transfer_active(*addr.ip()) {
                                                return;
                                            }
                                            if let Some(receiver) =
                                                probe_airdrop_discover(&dev_name, addr, Duration::from_secs(4)).await
                                            {
                                                tracing::info!(
                                                    peer_id = %peer_id,
                                                    computer_name = %receiver.computer_name,
                                                    model = ?receiver.model_name,
                                                    addr = %addr,
                                                    flags = format_args!("0x{:x}", flags),
                                                    "verified AirDrop peer via mDNS + /Discover"
                                                );
                                                let _ = rt_probe.upsert_discovered_peer(
                                                    PeerInfo {
                                                        peer_id,
                                                        computer_name: receiver.computer_name,
                                                        model_name: receiver.model_name,
                                                        address: addr.to_string(),
                                                    },
                                                    Some(flags),
                                                );
                                            }
                                        });
                                    }
                                    justdrop_core::upstream::owly_airdrop::proto::mdns::BrowseEvent::Lost(instance) => {
                                        // Verify before removing so brief iOS mDNS goodbye bursts do not
                                        // flicker away a peer that is still actively listening on :8770.
                                        if let Some(addr_str) = rt_browse.peer_address_by_id(&instance)
                                            && let Ok(addr) = addr_str.parse::<SocketAddrV6>()
                                        {
                                            let peer_ip = *addr.ip();
                                            if rt_browse.is_outbound_transfer_active(peer_ip) {
                                                tracing::debug!(
                                                    peer_id = %instance,
                                                    addr = %addr,
                                                    "skipping mDNS BrowseEvent::Lost /Discover probe and delist while outbound transfer is active"
                                                );
                                                continue;
                                            }
                                            let rt_lost = Arc::clone(&rt_browse);
                                            let dev_name = probe_device_name.clone();
                                            tokio::spawn(async move {
                                                if rt_lost.is_outbound_transfer_active(peer_ip) {
                                                    return;
                                                }
                                                if probe_airdrop_discover(
                                                    &dev_name,
                                                    addr,
                                                    Duration::from_secs(2),
                                                )
                                                .await
                                                .is_none()
                                                {
                                                    if rt_lost.is_outbound_transfer_active(peer_ip) {
                                                        tracing::debug!(
                                                            peer_id = %instance,
                                                            addr = %addr,
                                                            "skipping peer delist after /Discover miss because an outbound transfer became active"
                                                        );
                                                        return;
                                                    }
                                                    tracing::info!(
                                                        peer_id = %instance,
                                                        "AirDrop peer lost and unreachable on /Discover"
                                                    );
                                                    let _ = rt_lost.remove_peer_if_no_active_outbound(&instance, peer_ip);
                                                }
                                            });
                                        }
                                    }
                                }
                            }
                            drop(browse);
                        }));
                    }
                    Err(err) => {
                        tracing::warn!("mDNS browse on awdl0 scope {scope_id} failed: {err}");
                    }
                }
            }
            if let (Some(scope_id), Some(awdl_node)) = (live_scope_id, live_awdl_node.as_ref()) {
                // DISC-5: Also probe active AWDL L2 peers directly on Apple AirDrop port 8770
                // via `/Discover` (iOS often opens :8770 after BLE wake without keeping mDNS alive).
                let awdl_peers_rx = awdl_node.peers();
                let rt_probe = Arc::clone(self);
                let probe_device_name = self.config.device_name.clone();
                live_awdl_peer_probe_task = Some(tokio::spawn(async move {
                    run_awdl_peer_discover_loop(
                        rt_probe,
                        awdl_peers_rx,
                        scope_id,
                        probe_device_name,
                    )
                    .await;
                }));
            }
        }

        // 8. Commit transition Probing -> RunningUsb / RunningPcie.
        {
            let mut guard = self.lock_inner()?;
            if let Some((engine, mut engine_rx)) = started_engine {
                guard.airdrop_engine = Some(engine);
                let rt = Arc::clone(self);
                guard.airdrop_event_task = Some(tokio::spawn(async move {
                    while let Some(ev) = engine_rx.recv().await {
                        rt.handle_engine_event(ev);
                    }
                }));
            }
            #[cfg(windows)]
            {
                guard.mdns_registration = live_mdns_reg;
                guard.mdns_browse_task = live_mdns_browse_task;
                guard.awdl_peer_probe_task = live_awdl_peer_probe_task;
                guard.awdl_node = live_awdl_node;
                if self.config.enable_real_radio_dataplane {
                    guard.high_res_timer = Some(HighResTimerGuard::acquire_1ms());
                    match justdrop_core::WinRtBleAdvertiser::new() {
                        Ok(ble) => {
                            use justdrop_core::{BleAdvertiser, build_anonymous_advert};
                            match ble.start(build_anonymous_advert([0x4A, 0x44, 0x01])) {
                                Ok(()) => tracing::info!(
                                    "WinRT Apple AirDrop BLE wake advertising started"
                                ),
                                Err(err) => {
                                    tracing::warn!("WinRT BLE advertising start failed: {err}")
                                }
                            }
                            guard.ble_advertiser = Some(ble);
                        }
                        Err(err) => {
                            tracing::warn!("WinRT BLE advertiser unavailable: {err}");
                        }
                    }
                }
            }
            let reason = format!(
                "radio active: {} ({})",
                radio_info.chipset, radio_info.hardware_id
            );
            guard.state_machine.set_active_radio(radio_info);
            let tr = guard.state_machine.transition(target_state, reason)?;
            self.record_event_locked(
                &mut guard,
                ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                },
            );
        }

        self.status()
    }

    fn rpc_disable_airdrop(&self) -> Result<ServiceStatus> {
        let current = {
            let guard = self.lock_inner()?;
            guard.state_machine.state()
        };

        match current {
            RadioLifecycleState::Idle => self.status(),
            RadioLifecycleState::Unsupported => {
                let mut guard = self.lock_inner()?;
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "user acknowledged unsupported hardware state",
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: tr.from,
                        to: tr.to,
                        reason: tr.reason,
                    },
                );
                drop(guard);
                self.status()
            }
            RadioLifecycleState::RunningPcie => {
                // PCIe MUST always exit via Restoring -> Idle.
                let _ = self.restore_wifi_internal(RestoreTrigger::Shutdown)?;
                self.status()
            }
            RadioLifecycleState::RunningUsb => {
                {
                    let mut guard = self.lock_inner()?;
                    guard.stop_dataplane();
                }
                let _ = self.restorer.restore_wifi(RestoreTrigger::Shutdown)?;
                let mut guard = self.lock_inner()?;
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "AirDrop USB backend stopped cleanly",
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: tr.from,
                        to: tr.to,
                        reason: tr.reason,
                    },
                );
                drop(guard);
                self.status()
            }
            other => Err(ServiceError::InvalidStateTransition {
                from: other.to_string(),
                to: RadioLifecycleState::Idle.to_string(),
                reason: format!("cannot disable AirDrop while in state {other}"),
            }),
        }
    }

    fn rpc_list_peers(&self) -> Result<Vec<PeerInfo>> {
        let guard = self.lock_inner()?;
        Ok(guard.peers.clone())
    }

    fn rpc_transfer_decision(
        &self,
        params: serde_json::Value,
        decision: TransferDecision,
    ) -> Result<TransferActionResult> {
        let parsed: TransferIdParams =
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid transfer params: {e}"),
            })?;
        let mut guard = self.lock_inner()?;
        if matches!(decision, TransferDecision::Cancel)
            && let Some(cancel_flag) = guard.active_outbound_cancels.remove(&parsed.transfer_id)
        {
            cancel_flag.store(true, Ordering::Release);
            return Ok(TransferActionResult {
                transfer_id: parsed.transfer_id,
                action: "cancelled".to_string(),
            });
        }
        let Some(offer) = guard.pending_offers.remove(&parsed.transfer_id) else {
            return Err(ServiceError::TransferNotFound {
                id: parsed.transfer_id,
            });
        };
        let action = match decision {
            TransferDecision::Accept => {
                offer.accept();
                "accepted"
            }
            TransferDecision::Decline => {
                offer.decline();
                "declined"
            }
            TransferDecision::Cancel => {
                offer.decline();
                "cancelled"
            }
        };
        Ok(TransferActionResult {
            transfer_id: parsed.transfer_id,
            action: action.to_string(),
        })
    }

    async fn rpc_send_files(
        self: &Arc<Self>,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<SendFilesResult> {
        let parsed: SendFilesParams =
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid SendFiles params: {e}"),
            })?;
        if parsed.paths.is_empty() {
            return Err(ServiceError::InvalidParams {
                reason: "SendFiles requires at least one file path".into(),
            });
        }
        // Issue #1: Enforce non-symlink, non-system-directory path confinement on every file
        // BEFORE LocalSystem ever opens it for upload.
        for path in &parsed.paths {
            validate_user_owned_path(path, caller, false)?;
            if !path.exists() {
                return Err(ServiceError::InvalidParams {
                    reason: format!("file does not exist: {}", path.display()),
                });
            }
            if path.is_dir() {
                verify_no_reparse_or_symlink(path, path)?;
            } else if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                verify_no_reparse_or_symlink(parent, path)?;
            }
        }

        let (target_addr, cached_receiver_flags) = {
            let guard = self.lock_inner()?;
            if !guard.state_machine.state().is_running() {
                return Err(ServiceError::NotRunning {
                    state: guard.state_machine.state().to_string(),
                });
            }
            let matched = guard
                .peers
                .iter()
                .find(|p| p.peer_id == parsed.target || p.address == parsed.target)
                .map(|p| p.address.as_str());
            let addr_str = matched.unwrap_or(parsed.target.as_str());
            let parsed_addr =
                addr_str
                    .parse::<SocketAddrV6>()
                    .map_err(|_| ServiceError::InvalidParams {
                        reason: format!(
                            "target '{}' is neither a known peer_id nor a valid IPv6 SocketAddr",
                            parsed.target
                        ),
                    })?;
            let flags = guard.peer_flags.get(addr_str).copied();
            (parsed_addr, flags)
        };

        // Issue #1: Restrict ALL outbound targets (including discovered peers) strictly to
        // `fe80::/64` with non-zero scope_id (never global routable IPv6 addresses like `2001:db8::1`!).
        let ip = *target_addr.ip();
        let allowed_link_local = is_in_fe80_slash_64(ip) && target_addr.scope_id() != 0;
        let allowed_loopback = self.config.allow_loopback_send_target && ip.is_loopback();
        if !allowed_link_local && !allowed_loopback {
            return Err(ServiceError::InvalidParams {
                reason: format!(
                    "SendFiles target '{}' rejected: must be a fe80::/64 link-local address with scope ID",
                    target_addr
                ),
            });
        }

        let engine_running = {
            let guard = self.lock_inner()?;
            guard.airdrop_engine.is_some()
        };
        if !engine_running {
            return Err(ServiceError::NotRunning {
                state: "airdrop_engine_disabled".into(),
            });
        }

        // Issue #1 (TOCTOU-proof) + Issue #8 (non-blocking RPC):
        // Open EVERY requested file synchronously right now while impersonating the caller's own
        // token (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW`), then move the
        // ALREADY-OPEN `File` handles into the spawned background task (`spawn_blocking`) for
        // private SY/BA-only staging and AirDrop upload. The RPC returns `Queued` immediately!
        let limits = ReceiveLimits::default();
        let mut opened_files: Vec<(std::fs::File, String)> = Vec::with_capacity(parsed.paths.len());
        for src_path in &parsed.paths {
            let file = caller.open_file_for_read(src_path)?;
            let raw_name = src_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ServiceError::InvalidParams {
                    reason: format!(
                        "send file '{}' has invalid UTF-8 filename",
                        src_path.display()
                    ),
                })?;
            validate_component(raw_name, &limits).map_err(|e| ServiceError::InvalidParams {
                reason: format!("unsafe send filename '{raw_name}': {e}"),
            })?;
            opened_files.push((file, raw_name.to_string()));
        }

        let transfer_id = NEXT_OUTBOUND_TRANSFER_ID.fetch_add(1, Ordering::Relaxed);
        let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let outbound_ip_guard = self.track_active_outbound_ip(ip)?;
        {
            let mut guard = self.lock_inner()?;
            guard
                .active_outbound_cancels
                .insert(transfer_id, Arc::clone(&cancel_flag));
        }

        let staging_base = self
            .config
            .crash_marker_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join(".outbound_staging"))
            .unwrap_or_else(|| std::env::temp_dir().join("justdrop-outbound-staging"));
        let staging_root = staging_base.join(format!("tx-{}-{transfer_id}", self.instance_id));

        let runtime = Arc::clone(self);
        let device_name = self.config.device_name.clone();
        let original_display_paths: Vec<String> = parsed
            .paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let target_str = target_addr.to_string();

        tokio::spawn(async move {
            // Keep `_outbound_ip_guard` alive until the outbound transfer task exits (normal
            // completion, cancellation, error, or panic) so `/Discover` probes and peer-loss
            // delistings never disrupt an in-flight upload.
            let _outbound_ip_guard = outbound_ip_guard;
            let finish = |event: ServiceEvent| {
                if let Ok(mut guard) = runtime.lock_inner() {
                    guard.active_outbound_cancels.remove(&transfer_id);
                }
                runtime.emit_event(event);
            };

            let stage_cancel = Arc::clone(&cancel_flag);
            let staged_res = tokio::task::spawn_blocking(move || {
                crate::acl::ensure_private_staging_dir(&staging_base)?;
                stage_opened_files_for_send(opened_files, &staging_root, &stage_cancel)
            })
            .await
            .map_err(|e| ServiceError::Watchdog {
                reason: format!("outbound staging task panicked: {e}"),
            })
            .and_then(|r| r);

            let staged = match staged_res {
                Ok(s) => s,
                Err(err) => {
                    finish(ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: err.to_string(),
                    });
                    return;
                }
            };

            // Keep `_staging_guard` alive until `Sender::send` completes; removes staged copies on drop.
            let _staging_guard = staged.cleanup_guard;
            let staged_paths = staged.staged_paths;
            let total_staged_bytes = staged.total_bytes;

            if cancel_flag.load(Ordering::Acquire) {
                finish(ServiceEvent::TransferFailed {
                    transfer_id,
                    reason: "transfer cancelled by user".to_string(),
                });
                return;
            }

            justdrop_core::ensure_crypto_provider();
            let mut sender_cfg = justdrop_core::upstream::owly_airdrop::proto::sender::Config::new(
                &device_name,
                "000000000001",
            );
            sender_cfg.model_name = "Windows".to_string();
            sender_cfg.ask_timeout = Duration::from_secs(60);
            let sender = match justdrop_core::upstream::owly_airdrop::driver::sender::Sender::new(
                sender_cfg,
            ) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(transfer_id, target = %target_addr, "failed to initialize AirDrop sender: {e}");
                    finish(ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: format!("failed to initialize AirDrop sender: {e}"),
                    });
                    return;
                }
            };

            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let prog_rt = Arc::clone(&runtime);
            let prog_task = tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    if let justdrop_core::upstream::owly_airdrop::driver::sender::Event::Progress(
                        p,
                    ) = ev
                    {
                        prog_rt.emit_event(ServiceEvent::TransferProgress {
                            transfer_id,
                            bytes_transferred: p.sent,
                            total_bytes: p.total,
                        });
                    }
                }
            });

            let payload =
                justdrop_core::upstream::owly_airdrop::driver::sender::Payload::Files(staged_paths);
            // Use the receiver's real mDNS TXT flags when available; otherwise default to
            // `RECEIVER_FLAGS | SUPPORTS_DVZIP` (matching upstream `owly-cli` UP-1b for Apple devices).
            let receiver_flags = cached_receiver_flags.unwrap_or(
                justdrop_core::upstream::owly_airdrop::proto::mdns::RECEIVER_FLAGS
                    | justdrop_core::upstream::owly_airdrop::proto::mdns::SUPPORTS_DVZIP,
            );
            tracing::info!(
                transfer_id,
                target = %target_addr,
                bytes = total_staged_bytes,
                flags = format_args!("0x{:x}", receiver_flags),
                "starting outbound AirDrop file transfer"
            );
            let send_fut = sender.send(target_addr, &payload, receiver_flags, Some(tx));
            let cancel_poll = async {
                while !cancel_flag.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            let res_opt = tokio::select! {
                res = send_fut => Some(res),
                _ = cancel_poll => None,
            };
            prog_task.abort();

            let terminal_event = match res_opt {
                None => {
                    tracing::info!(transfer_id, target = %target_addr, "outbound AirDrop transfer cancelled by user");
                    ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: "transfer cancelled by user".to_string(),
                    }
                }
                Some(Ok(
                    justdrop_core::upstream::owly_airdrop::proto::sender::Outcome::Delivered,
                )) => {
                    tracing::info!(
                        transfer_id,
                        target = %target_addr,
                        bytes = total_staged_bytes,
                        "outbound AirDrop transfer delivered"
                    );
                    ServiceEvent::TransferCompleted {
                        transfer_id,
                        committed_paths: original_display_paths,
                        total_bytes: total_staged_bytes,
                    }
                }
                Some(Ok(
                    justdrop_core::upstream::owly_airdrop::proto::sender::Outcome::Declined,
                )) => {
                    tracing::info!(transfer_id, target = %target_addr, "outbound AirDrop transfer declined by receiver");
                    ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: "receiver declined the AirDrop offer".to_string(),
                    }
                }
                Some(Ok(
                    justdrop_core::upstream::owly_airdrop::proto::sender::Outcome::Failed(reason),
                )) => {
                    tracing::warn!(transfer_id, target = %target_addr, reason = %reason, "outbound AirDrop transfer failed");
                    ServiceEvent::TransferFailed {
                        transfer_id,
                        reason,
                    }
                }
                Some(Err(err)) => {
                    tracing::warn!(transfer_id, target = %target_addr, error = %err, "outbound AirDrop send error");
                    ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: format!("AirDrop send failed: {err}"),
                    }
                }
            };
            finish(terminal_event);
        });

        Ok(SendFilesResult {
            target: target_str,
            outcome: SendOutcome::Queued,
            transfer_id: Some(transfer_id),
        })
    }

    fn restore_wifi_internal(&self, trigger: RestoreTrigger) -> Result<RestoreReport> {
        {
            let mut guard = self.lock_inner()?;
            guard.stop_dataplane();

            if guard.state_machine.state() == RadioLifecycleState::Unsupported {
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "resetting Unsupported before RestoreWifi",
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: tr.from,
                        to: tr.to,
                        reason: tr.reason,
                    },
                );
            }
            if guard.state_machine.state() == RadioLifecycleState::Probing {
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "cancelling Probing before RestoreWifi",
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: tr.from,
                        to: tr.to,
                        reason: tr.reason,
                    },
                );
            }
            if guard.state_machine.state() != RadioLifecycleState::Restoring {
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Restoring,
                    format!("RestoreWifi triggered ({trigger:?})"),
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: tr.from,
                        to: tr.to,
                        reason: tr.reason,
                    },
                );
            }
        }

        let report = self.restorer.restore_wifi(trigger)?;

        {
            let mut guard = self.lock_inner()?;
            if guard.state_machine.state() == RadioLifecycleState::Restoring {
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "Wi-Fi restored and verified ready",
                )?;
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::StateChanged {
                        from: tr.from,
                        to: tr.to,
                        reason: tr.reason,
                    },
                );
            }
            self.record_event_locked(
                &mut guard,
                ServiceEvent::WifiRestored {
                    report: report.clone(),
                },
            );
        }

        Ok(report)
    }

    fn rollback_probe_to_idle(&self, reason: &str) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.state_machine.state() == RadioLifecycleState::Probing
            && let Ok(tr) = guard
                .state_machine
                .transition(RadioLifecycleState::Idle, reason)
        {
            self.record_event_locked(
                &mut guard,
                ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                },
            );
        }
    }

    fn handle_engine_event(&self, event: EngineEvent) {
        match event {
            EngineEvent::Discovered {
                peer,
                sender_computer_name,
                sender_model_name,
            } => {
                // Inbound `/Discover` comes from the remote sender's ephemeral client TCP
                // source port (e.g. `:62695`), NOT its AirDrop HTTPS server listening port
                // (`:8770`). Never insert it into `guard.peers` as an outbound send target!
                tracing::debug!(
                    peer = %peer,
                    sender_computer_name = ?sender_computer_name,
                    sender_model_name = ?sender_model_name,
                    "received inbound AirDrop /Discover probe"
                );
            }
            EngineEvent::IncomingOffer(offer) => {
                // Enforce ContactsOnly cryptographic identity policy when active so unauthenticated
                // peers (spoofed display names) can never bypass ContactsOnly access control.
                let decision = if let Ok(mut guard) = self.inner.lock() {
                    self.poll_visibility_locked(&mut guard);
                    let mode = to_identity_visibility(guard.visibility.mode());
                    let claim = PeerIdentityClaim::unauthenticated(&offer.sender_computer_name);
                    guard.identity.evaluate_incoming_peer(mode, &claim)
                } else {
                    AccessDecision::RequireUserPrompt {
                        matched_contact_id: None,
                        is_verified_own_device: false,
                    }
                };

                if let AccessDecision::Reject(reason) = decision {
                    let transfer_id = offer.id;
                    offer.decline();
                    self.emit_event(ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: format!("rejected by identity policy: {reason:?}"),
                    });
                    return;
                }

                let ev = ServiceEvent::TransferIncoming {
                    transfer_id: offer.id,
                    sender_name: offer.sender_computer_name.clone(),
                    sender_model: offer.sender_model_name.clone(),
                    files: offer.files.iter().map(|f| f.name.clone()).collect(),
                };
                if let Ok(mut guard) = self.inner.lock() {
                    guard.pending_offers.insert(offer.id, *offer);
                    self.record_event_locked(&mut guard, ev);
                } else {
                    self.emit_event(ev);
                }
            }
            EngineEvent::Withdrawn { id } => {
                if let Ok(mut guard) = self.inner.lock() {
                    guard.pending_offers.remove(&id);
                    self.record_event_locked(
                        &mut guard,
                        ServiceEvent::TransferFailed {
                            transfer_id: id,
                            reason: "sender withdrew or offer timed out".to_string(),
                        },
                    );
                } else {
                    self.emit_event(ServiceEvent::TransferFailed {
                        transfer_id: id,
                        reason: "sender withdrew or offer timed out".to_string(),
                    });
                }
            }
            EngineEvent::TransferReceived(done) => {
                self.emit_event(ServiceEvent::TransferCompleted {
                    transfer_id: done.id,
                    committed_paths: done
                        .committed_paths
                        .into_iter()
                        .map(|p| p.display().to_string())
                        .collect(),
                    total_bytes: done.total_bytes,
                });
            }
            EngineEvent::TransferRejected { id, reason } => {
                self.emit_event(ServiceEvent::TransferFailed {
                    transfer_id: id,
                    reason,
                });
            }
            EngineEvent::TransferFailed { id, error } => {
                self.emit_event(ServiceEvent::TransferFailed {
                    transfer_id: id,
                    reason: error.to_string(),
                });
            }
            EngineEvent::UrlsReceived { id, urls } => {
                self.emit_event(ServiceEvent::TransferCompleted {
                    transfer_id: id,
                    committed_paths: urls,
                    total_bytes: 0,
                });
            }
        }
    }

    fn poll_visibility_locked(&self, guard: &mut RuntimeInner) {
        if let Some(transition) = guard.visibility.poll_expiry(Instant::now()) {
            if let Some(engine) = guard.airdrop_engine.as_ref() {
                engine.set_visibility(guard.visibility.to_core_visibility());
            }
            self.record_event_locked(
                guard,
                ServiceEvent::VisibilityChanged {
                    mode: transition.mode,
                    expires_at_unix_ms: transition.expires_at_unix_ms,
                    reason: transition.reason,
                },
            );
        }
    }

    fn evaluate_diagnostics(&self, options: EvalOptions) -> Result<DiagnosticReport> {
        let snapshot = self.probe.probe()?;
        Ok(DiagnosticReport::evaluate_with_options(&snapshot, options))
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, RuntimeInner>> {
        self.inner.lock().map_err(|_| ServiceError::Watchdog {
            reason: "service runtime mutex poisoned".into(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum TransferDecision {
    Accept,
    Decline,
    Cancel,
}

fn to_identity_visibility(mode: ServiceVisibilityMode) -> IdentityVisibilityMode {
    match mode {
        ServiceVisibilityMode::Off => IdentityVisibilityMode::Off,
        ServiceVisibilityMode::ContactsOnly => IdentityVisibilityMode::ContactsOnly,
        ServiceVisibilityMode::Everyone => IdentityVisibilityMode::Everyone,
    }
}

fn default_identity_store() -> Arc<dyn SecretStore> {
    #[cfg(windows)]
    {
        if let Ok(store) = justdrop_identity::DpapiSecretStore::new() {
            return Arc::new(store);
        }
    }
    Arc::new(InMemorySecretStore::new())
}

fn parse_locale(input: Option<&str>, fallback: Locale) -> Locale {
    match input.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("zh-cn" | "zh_cn" | "zh") => Locale::ZhCn,
        Some("en-us" | "en_us" | "en") => Locale::EnUs,
        _ => fallback,
    }
}

/// Strictly confines a caller-supplied `ExportRedactedDiagnostics` `output_dir` inside the
/// service-owned `export_root` to prevent Local Privilege Escalation (LPE) / arbitrary file
/// writes when `justdrop-service` runs as `LocalSystem`.
///
/// Rejects:
/// - Parent directory traversal (`..`) or Windows reserved/ADS path components
/// - Absolute paths outside `export_root`
/// - Symlinks and Windows NTFS reparse points along `export_root` or any target component
pub fn resolve_confined_export_dir(export_root: &Path, requested: &Path) -> Result<PathBuf> {
    if requested.as_os_str().is_empty() {
        return Err(ServiceError::InvalidParams {
            reason: "diagnostics output_dir must not be empty".into(),
        });
    }

    // Reject parent traversal up front regardless of relative vs absolute path.
    if requested
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ServiceError::InvalidParams {
            reason: format!(
                "diagnostics output_dir '{}' must not contain '..' traversal segments",
                requested.display()
            ),
        });
    }

    if !export_root.exists() {
        std::fs::create_dir_all(export_root)
            .map_err(|e| ServiceError::io("create diagnostics_export_dir", e))?;
    }
    verify_no_reparse_or_symlink(export_root, export_root)?;
    let canonical_root = std::fs::canonicalize(export_root)
        .map_err(|e| ServiceError::io("canonicalize diagnostics_export_dir", e))?;

    let rel: PathBuf = if requested.is_absolute() {
        let stripped = requested
            .strip_prefix(&canonical_root)
            .or_else(|_| requested.strip_prefix(export_root))
            .map_err(|_| ServiceError::InvalidParams {
                reason: format!(
                    "diagnostics output_dir '{}' escapes service-controlled diagnostics root '{}'; \
                     omit output_dir to save JSON/Markdown in user context",
                    requested.display(),
                    export_root.display()
                ),
            })?;
        stripped.to_path_buf()
    } else {
        requested.to_path_buf()
    };

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_str().ok_or_else(|| ServiceError::InvalidParams {
                    reason: "diagnostics output_dir contains non-UTF-8 path component".into(),
                })?;
                validate_component(s, &ReceiveLimits::default()).map_err(|e| {
                    ServiceError::InvalidParams {
                        reason: format!("unsafe diagnostics output_dir component '{s}': {e}"),
                    }
                })?;
                clean_rel.push(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(ServiceError::InvalidParams {
                    reason: format!(
                        "diagnostics output_dir '{}' contains disallowed path component",
                        requested.display()
                    ),
                });
            }
        }
    }

    let candidate = if clean_rel.as_os_str().is_empty() {
        canonical_root.clone()
    } else {
        canonical_root.join(&clean_rel)
    };

    // Block symlinks / NTFS junctions on every existing component before creating or writing.
    verify_no_reparse_or_symlink(&canonical_root, &candidate)?;
    if !candidate.exists() {
        std::fs::create_dir_all(&candidate)
            .map_err(|e| ServiceError::io("create confined diagnostics bundle directory", e))?;
    }
    verify_no_reparse_or_symlink(&canonical_root, &candidate)?;

    let canonical_target = std::fs::canonicalize(&candidate)
        .map_err(|e| ServiceError::io("canonicalize confined diagnostics output_dir", e))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(ServiceError::InvalidParams {
            reason: format!(
                "diagnostics output_dir '{}' resolved outside service diagnostics root",
                requested.display()
            ),
        });
    }

    Ok(canonical_target)
}

/// Returns `true` for Control Plane RPCs that mutate service state, read/write user paths,
/// or affect radio/identity state (used for Issue #1 caller-SID verification).
#[cfg(windows)]
fn is_state_changing_method(method: RpcMethod) -> bool {
    !matches!(
        method,
        RpcMethod::GetStatus
            | RpcMethod::RunDiagnostics
            | RpcMethod::ListPeers
            | RpcMethod::ListPendingTransfers
            | RpcMethod::WaitEvents
            | RpcMethod::GetIdentityStatus
    )
}

/// Validates a caller-supplied file path (`SendFiles`) or receive directory (`SetReceiveDirectory`)
/// against anti-LPE rules before `LocalSystem` ever touches the path (Issues #1 & #15).
///
/// Rejects:
/// - Empty paths, relative paths, `..` traversal, UNC/device prefixes (`\\?\`, `\\.\`, `\\server\`),
///   and Windows Alternate Data Streams (`:` outside drive letter);
/// - Sensitive OS/system directories (`\Windows`, `\ProgramData`, `\Program Files*`, `\System Volume Information`, etc.);
/// - On Windows, enforces kernel-level ACL check via `caller.verify_path_access(path, require_write)`
///   under the caller's own impersonated token (`FILE_FLAG_OPEN_REPARSE_POINT`).
pub fn validate_user_owned_path(
    path: &Path,
    caller: &CallerIdentity,
    require_write: bool,
) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(ServiceError::InvalidParams {
            reason: "path must not be empty".into(),
        });
    }
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(ServiceError::InvalidParams {
            reason: format!(
                "UNC or Windows device path '{}' is not permitted",
                path.display()
            ),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ServiceError::InvalidParams {
            reason: format!(
                "path '{}' must not contain '..' traversal segments",
                path.display()
            ),
        });
    }
    for comp in path.components() {
        if let Component::Normal(part) = comp {
            let s = part.to_string_lossy();
            if s.contains(':') {
                return Err(ServiceError::InvalidParams {
                    reason: format!(
                        "path '{}' contains disallowed Alternate Data Stream separator ':'",
                        path.display()
                    ),
                });
            }
        }
    }

    // Block sensitive OS/system directories regardless of drive letter or slash style.
    if is_restricted_system_path(path) {
        return Err(ServiceError::InvalidParams {
            reason: format!(
                "path '{}' targets a restricted system directory and is rejected",
                path.display()
            ),
        });
    }

    // Kernel-enforced impersonated access check on Windows (no-op on non-Windows/privileged tests).
    caller.verify_path_access(path, require_write)?;
    Ok(())
}

/// Returns `true` if `path` resides inside a sensitive OS/system directory.
pub(crate) fn is_restricted_system_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let norm = raw.replace('\\', "/").to_ascii_lowercase();
    let trimmed = if norm.len() >= 2 && norm.as_bytes()[1] == b':' {
        &norm[2..]
    } else {
        norm.as_str()
    };
    const BLOCKED_PREFIXES: &[&str] = &[
        "/windows",
        "/programdata",
        "/program files",
        "/program files (x86)",
        "/system volume information",
        "/$recycle.bin",
        "/recovery",
        "/boot",
        "/efi",
        "/perflogs",
        "/etc",
        "/proc",
        "/sys",
        "/root",
    ];
    BLOCKED_PREFIXES.iter().any(|prefix| {
        trimmed == *prefix
            || trimmed
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// RAII guard marking an outbound AirDrop transfer to a peer IPv6 address as active.
///
/// Dropping this guard decrements the reference count in [`ServiceRuntime`] and removes the
/// IP entry once the final concurrent outbound transfer to that peer completes.
pub struct ActiveOutboundTransferGuard {
    runtime: Arc<ServiceRuntime>,
    ip: Ipv6Addr,
}

impl ActiveOutboundTransferGuard {
    /// Returns the peer IPv6 address protected by this guard.
    pub fn ip(&self) -> Ipv6Addr {
        self.ip
    }
}

impl std::fmt::Debug for ActiveOutboundTransferGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveOutboundTransferGuard")
            .field("ip", &self.ip)
            .finish()
    }
}

impl Drop for ActiveOutboundTransferGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.runtime.inner.lock()
            && let Some(count) = guard.active_outbound_ips.get_mut(&self.ip)
        {
            if *count <= 1 {
                guard.active_outbound_ips.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// RAII cleanup guard deleting a private outbound send staging directory on drop.
struct OutboundStagingGuard(PathBuf);

impl Drop for OutboundStagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StagedOutboundFiles {
    staged_paths: Vec<PathBuf>,
    total_bytes: u64,
    cleanup_guard: OutboundStagingGuard,
}

/// Maximum total bytes staged for a single outbound `SendFiles` transfer (16 GiB safety quota,
/// matching `ReceiveLimits` defaults for multi-gigabyte video/archive transfers).
const MAX_OUTBOUND_STAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Copies bytes from already-opened caller `File` handles (opened synchronously under the caller's
/// impersonated token in `rpc_send_files`) into a private `SYSTEM`/`Administrators`-only staging
/// directory on a blocking worker thread, checking `cancel_flag` every chunk (Issues #1 & #8).
fn stage_opened_files_for_send(
    opened_files: Vec<(std::fs::File, String)>,
    staging_dir: &Path,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<StagedOutboundFiles> {
    use std::io::{Read, Write};

    if staging_dir.exists() {
        let _ = std::fs::remove_dir_all(staging_dir);
    }
    std::fs::create_dir_all(staging_dir)
        .map_err(|e| ServiceError::io("create outbound send staging directory", e))?;
    let cleanup_guard = OutboundStagingGuard(staging_dir.to_path_buf());
    let mut staged_paths = Vec::with_capacity(opened_files.len());
    let mut total_bytes = 0u64;
    let mut buf = vec![0u8; 256 * 1024];

    for (idx, (mut src_file, raw_name)) in opened_files.into_iter().enumerate() {
        let mut dest = staging_dir.join(&raw_name);
        if dest.exists() {
            dest = staging_dir.join(format!("{idx}_{raw_name}"));
        }
        let mut out_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| ServiceError::io("create staged outbound file", e))?;

        loop {
            if cancel_flag.load(Ordering::Acquire) {
                return Err(ServiceError::Watchdog {
                    reason: "transfer cancelled by user during staging".into(),
                });
            }
            let n = src_file
                .read(&mut buf)
                .map_err(|e| ServiceError::io("read caller file for staging", e))?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_OUTBOUND_STAGE_BYTES {
                return Err(ServiceError::InvalidParams {
                    reason: "outbound SendFiles batch exceeds 16 GiB safety limit".into(),
                });
            }
            out_file
                .write_all(&buf[..n])
                .map_err(|e| ServiceError::io("write staged outbound file", e))?;
        }
        staged_paths.push(dest);
    }

    Ok(StagedOutboundFiles {
        staged_paths,
        total_bytes,
        cleanup_guard,
    })
}

#[cfg(windows)]
struct NamedPipeRalClient {
    stream: Mutex<justdrop_radio_proto::FramedControlStream<std::fs::File>>,
    next_id: AtomicU64,
    events: Mutex<VecDeque<justdrop_radio_proto::ControlEvent>>,
}

#[cfg(windows)]
impl NamedPipeRalClient {
    fn connect_with_retry(
        radio_id: &str,
        expected_pid: Option<u32>,
        process_ctrl: &Arc<dyn RadioProcessController>,
        timeout: Duration,
    ) -> Result<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::{FromRawHandle, RawHandle};
        use windows::Win32::Foundation::{
            CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        };
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, OPEN_EXISTING,
            SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        };
        use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
        use windows::core::PCWSTR;

        let pipe_path =
            justdrop_radio_proto::control_pipe_path(radio_id).map_err(|e| ServiceError::Ipc {
                reason: format!("invalid RAL radio_id '{radio_id}': {e}"),
            })?;
        let wide: Vec<u16> = OsStr::new(&pipe_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let deadline = Instant::now() + timeout;
        loop {
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0),
                    None,
                )
            };
            match handle {
                Ok(h) if h != INVALID_HANDLE_VALUE && !h.0.is_null() => {
                    if let Some(want_pid) = expected_pid {
                        let mut server_pid = 0u32;
                        if unsafe { GetNamedPipeServerProcessId(h, &mut server_pid) }.is_err()
                            || server_pid != want_pid
                        {
                            unsafe {
                                let _ = CloseHandle(h);
                            }
                            return Err(ServiceError::SddlPolicyViolation {
                                reason: format!(
                                    "RAL pipe '{pipe_path}' served by unexpected PID {server_pid} (expected {want_pid})"
                                ),
                            });
                        }
                    }
                    let file = unsafe { std::fs::File::from_raw_handle(h.0 as RawHandle) };
                    return Ok(Self {
                        stream: Mutex::new(justdrop_radio_proto::FramedControlStream::new(file)),
                        next_id: AtomicU64::new(1),
                        events: Mutex::new(VecDeque::new()),
                    });
                }
                Ok(_) | Err(_) if Instant::now() < deadline => {
                    if !process_ctrl.is_radio_alive() {
                        // Allow the stderr reader thread a brief moment to flush the final error line.
                        std::thread::sleep(Duration::from_millis(50));
                        let detail = process_ctrl
                            .last_exit_diagnostic()
                            .unwrap_or_else(|| "radio process terminated immediately".to_string());
                        return Err(ServiceError::Watchdog {
                            reason: format!(
                                "radio backend exited during startup ({radio_id}): {detail}"
                            ),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    return Err(ServiceError::Ipc {
                        reason: format!("failed to connect to RAL pipe '{pipe_path}': {e}"),
                    });
                }
                Ok(_) => {
                    return Err(ServiceError::Ipc {
                        reason: format!("RAL pipe '{pipe_path}' returned invalid handle"),
                    });
                }
            }
        }
    }
}

#[cfg(windows)]
impl justdrop_radio_proto::ControlClient for NamedPipeRalClient {
    fn call(
        &self,
        request: justdrop_radio_proto::ControlRequest,
    ) -> justdrop_radio_proto::Result<justdrop_radio_proto::ControlResponse> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| justdrop_radio_proto::RadioError::Disconnected)?;
        stream.send_packet(&justdrop_radio_proto::ControlPacket::request(id, request))?;
        loop {
            let pkt = stream.recv_packet()?;
            match pkt.message {
                justdrop_radio_proto::ControlWireMessage::Response {
                    id: resp_id,
                    response,
                } if resp_id == id => return Ok(response),
                justdrop_radio_proto::ControlWireMessage::Event(ev) => {
                    if let Ok(mut q) = self.events.lock() {
                        q.push_back(ev);
                    }
                }
                other => {
                    return Err(justdrop_radio_proto::RadioError::InvalidHeader(format!(
                        "unexpected RAL message on client pipe: {other:?}"
                    )));
                }
            }
        }
    }

    fn try_recv_event(
        &self,
    ) -> justdrop_radio_proto::Result<Option<justdrop_radio_proto::ControlEvent>> {
        let mut q = self
            .events
            .lock()
            .map_err(|_| justdrop_radio_proto::RadioError::Disconnected)?;
        Ok(q.pop_front())
    }
}

/// Connects to the spawned child radio daemon's RAL pipe + named 4+4 MiB SPSC shared-memory
/// rings, starts the radio, and spawns `owly-awdl` over `RadioAir` + `WintunNetif` (Issues #3 & #4).
#[cfg(windows)]
fn connect_ral_and_spawn_awdl(
    radio_id: &str,
    device_name: &str,
    mac: justdrop_core::upstream::owly_awdl::MacAddr,
    expected_radio_pid: Option<u32>,
    process_ctrl: Arc<dyn RadioProcessController>,
    netif: justdrop_core::WintunNetif,
) -> Result<justdrop_core::AwdlNodeHandle> {
    use justdrop_radio_proto::{
        DuplexRingEndpoint, IpcRadioClient, RadioBackend, ShmRegion, shm_rx_name, shm_tx_name,
    };

    let ctrl_client = NamedPipeRalClient::connect_with_retry(
        radio_id,
        expected_radio_pid,
        &process_ctrl,
        Duration::from_secs(5),
    )?;
    let tx_name = shm_tx_name(radio_id).map_err(|e| ServiceError::Ipc {
        reason: format!("invalid TX SHM name: {e}"),
    })?;
    let rx_name = shm_rx_name(radio_id).map_err(|e| ServiceError::Ipc {
        reason: format!("invalid RX SHM name: {e}"),
    })?;
    let tx_shm = ShmRegion::open_named(&tx_name).map_err(|e| ServiceError::Ipc {
        reason: format!("failed to open RAL TX SHM '{tx_name}': {e}"),
    })?;
    let rx_shm = ShmRegion::open_named(&rx_name).map_err(|e| ServiceError::Ipc {
        reason: format!("failed to open RAL RX SHM '{rx_name}': {e}"),
    })?;
    // Host writes TX -> daemon consumes TX; daemon writes RX -> host consumes RX.
    let (host_tx, _daemon_rx) = tx_shm.split();
    let (_daemon_tx, host_rx) = rx_shm.split();
    let host_rings = DuplexRingEndpoint {
        tx: host_tx,
        rx: host_rx,
    };

    let radio_client = Arc::new(
        IpcRadioClient::connect(ctrl_client, host_rings).map_err(|e| ServiceError::Ipc {
            reason: format!("RAL capability handshake failed: {e}"),
        })?,
    );
    radio_client
        .set_mac_address(mac.0)
        .map_err(|e| ServiceError::Ipc {
            reason: format!("RAL SetMacAddress failed: {e}"),
        })?;
    radio_client
        .set_channel(149, justdrop_radio_proto::ChannelBandwidth::Mhz80)
        .map_err(|e| ServiceError::Ipc {
            reason: format!("RAL SetChannel(149, 80MHz) failed: {e}"),
        })?;
    radio_client.start().map_err(|e| ServiceError::Ipc {
        reason: format!("RAL StartRadio failed: {e}"),
    })?;

    let awdl_cfg = justdrop_core::AwdlNodeConfig::fixed(mac, device_name, 149).with_env_overrides();
    justdrop_core::AwdlNodeHandle::spawn(awdl_cfg, radio_client, netif).map_err(Into::into)
}

/// Standard Apple iOS / macOS AirDrop HTTPS listening port over `awdl0`.
#[cfg(windows)]
const APPLE_AIRDROP_PORT: u16 = 8770;

/// Probes a link-local AirDrop peer via `POST /Discover` with a bounded timeout (`DISC-1`).
///
/// Returns `Some(Receiver)` only if the peer's AirDrop HTTPS server is actively accepting
/// requests and answered `200 OK` with a `ReceiverComputerName`.
#[cfg(windows)]
async fn probe_airdrop_discover(
    device_name: &str,
    addr: SocketAddrV6,
    limit: Duration,
) -> Option<justdrop_core::upstream::owly_airdrop::proto::sender::Receiver> {
    justdrop_core::ensure_crypto_provider();
    let mut cfg = justdrop_core::upstream::owly_airdrop::proto::sender::Config::new(
        device_name,
        "000000000001",
    );
    cfg.model_name = "Windows".to_string();
    let sender = justdrop_core::upstream::owly_airdrop::driver::sender::Sender::new(cfg).ok()?;
    match tokio::time::timeout(limit, sender.discover(addr)).await {
        Ok(Ok(Some(receiver))) => Some(receiver),
        Ok(Ok(None)) => {
            tracing::debug!(addr = %addr, "/Discover answered without ReceiverComputerName (not discoverable)");
            None
        }
        Ok(Err(err)) => {
            tracing::debug!(addr = %addr, error = %err, "/Discover probe did not reach an active AirDrop server");
            None
        }
        Err(_) => {
            tracing::debug!(addr = %addr, "/Discover probe timed out");
            None
        }
    }
}

/// Periodically probes active AWDL L2 peers directly on Apple AirDrop port `8770` (`DISC-5`),
/// complementing mDNS for iOS devices that open `:8770` after BLE wake without keeping `_airdrop._tcp`
/// mDNS records alive.
#[cfg(windows)]
async fn run_awdl_peer_discover_loop(
    runtime: Arc<ServiceRuntime>,
    mut awdl_peers_rx: tokio::sync::watch::Receiver<
        Vec<justdrop_core::upstream::owly_awdl::PeerInfo>,
    >,
    scope_id: u32,
    device_name: String,
) {
    use justdrop_core::upstream::owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
    use justdrop_core::upstream::owly_awdl::MacAddr;

    struct ProbeState {
        last_probed: Instant,
        listed: bool,
        consecutive_failures: u8,
    }

    const RETRY_UNANSWERED: Duration = Duration::from_secs(4);
    const REVERIFY_LISTED: Duration = Duration::from_secs(12);
    const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

    let mut states: HashMap<MacAddr, ProbeState> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            changed = awdl_peers_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            _ = tick.tick() => {}
        }

        let current_macs: Vec<MacAddr> = awdl_peers_rx.borrow().iter().map(|p| p.mac).collect();

        // Remove any peer that has disappeared from the AWDL L2 peer table, unless an
        // outbound transfer to it is actively in flight.
        let gone: Vec<MacAddr> = states
            .keys()
            .copied()
            .filter(|m| !current_macs.contains(m))
            .collect();
        for mac in gone {
            let peer_ip = mac.link_local();
            if runtime.is_outbound_transfer_active(peer_ip) {
                tracing::debug!(
                    mac = %mac,
                    ip = %peer_ip,
                    "deferring AWDL peer delist while outbound transfer is active"
                );
                continue;
            }
            let was_listed = states.remove(&mac).is_some_and(|s| s.listed);
            if was_listed {
                tracing::info!(mac = %mac, "AWDL peer left channel; removing from AirDrop peer list");
                let _ = runtime.remove_peer_by_ip(peer_ip);
            }
        }

        let now = Instant::now();
        for mac in current_macs {
            let peer_ip = mac.link_local();
            if runtime.is_outbound_transfer_active(peer_ip) {
                // Never open competing `/Discover` TLS probes or delist a peer mid-upload.
                if let Some(st) = states.get_mut(&mac) {
                    st.last_probed = now;
                    st.consecutive_failures = 0;
                }
                continue;
            }

            let due = match states.get(&mac) {
                None => true,
                Some(st) if st.listed => {
                    now.saturating_duration_since(st.last_probed) >= REVERIFY_LISTED
                }
                Some(st) => now.saturating_duration_since(st.last_probed) >= RETRY_UNANSWERED,
            };
            if !due {
                continue;
            }

            let addr = SocketAddrV6::new(peer_ip, APPLE_AIRDROP_PORT, 0, scope_id);
            let answered = probe_airdrop_discover(&device_name, addr, PROBE_TIMEOUT).await;
            let entry = states.entry(mac).or_insert(ProbeState {
                last_probed: Instant::now(),
                listed: false,
                consecutive_failures: 0,
            });
            entry.last_probed = Instant::now();

            match answered {
                Some(receiver) => {
                    let newly_listed = !entry.listed;
                    entry.listed = true;
                    entry.consecutive_failures = 0;
                    if newly_listed {
                        tracing::info!(
                            mac = %mac,
                            computer_name = %receiver.computer_name,
                            model = ?receiver.model_name,
                            addr = %addr,
                            "discovered AirDrop peer via direct AWDL /Discover"
                        );
                    }
                    // Only supply default Apple DVZip flags if mDNS has not already cached exact TXT flags.
                    let default_flags = if newly_listed {
                        Some(RECEIVER_FLAGS | SUPPORTS_DVZIP)
                    } else {
                        None
                    };
                    let _ = runtime.upsert_discovered_peer(
                        PeerInfo {
                            peer_id: mac.to_string(),
                            computer_name: receiver.computer_name,
                            model_name: receiver.model_name,
                            address: addr.to_string(),
                        },
                        default_flags,
                    );
                }
                None => {
                    if runtime.is_outbound_transfer_active(peer_ip) {
                        entry.consecutive_failures = 0;
                        tracing::debug!(
                            mac = %mac,
                            addr = %addr,
                            "ignoring /Discover probe miss because an outbound transfer became active"
                        );
                    } else {
                        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                        if entry.listed && entry.consecutive_failures >= 2 {
                            entry.listed = false;
                            tracing::info!(
                                mac = %mac,
                                addr = %addr,
                                "AWDL peer no longer answering /Discover; removing from AirDrop peer list"
                            );
                            let _ = runtime.remove_peer_by_ip(peer_ip);
                        }
                    }
                }
            }
        }
    }
}
