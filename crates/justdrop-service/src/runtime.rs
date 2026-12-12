//! Core [`ServiceRuntime`] integrating the radio state machine, `justdrop-diag` hardware
//! probe, `justdrop-core` [`AirDropEngine`], service-enforced 10-minute visibility watchdog,
//! `awdl0` firewall manager, crash-marker Wi-Fi restorer, and Control Plane v1 RPC server.

use crate::acl::{CONTROL_PIPE_SDDL, ensure_user_writable_receive_dir, validate_control_pipe_sddl};
use crate::error::{Result, ServiceError};
use crate::firewall::{FirewallManager, FirewallRuleSpec, is_in_fe80_slash_64};
use crate::ipc::{
    AddContactParams, AutoReleasePolicyResult, CONTROL_PIPE_PATH, CallerIdentity, CallerPathKind,
    ContactIdentifierKind, ContactSummary, ControlRpcRequest, ControlRpcResponse,
    DEFAULT_AUTO_RELEASE_IDLE_SECS, EnableAirDropParams, ExportRedactedDiagnosticsParams,
    ListContactsResult, MAX_AUTO_RELEASE_IDLE_SECS, MIN_AUTO_RELEASE_IDLE_SECS, OwnDeviceSummary,
    PeerInfo, PendingOfferSummary, RegisterOwnDeviceParams, RemoveContactParams,
    RemoveContactResult, RemoveOwnDeviceParams, RemoveOwnDeviceResult, RpcMethod,
    RunDiagnosticsParams, SendFilesParams, SendUrlsParams, SequencedServiceEvent, ServiceEvent,
    SetAutoAcceptOwnDevicesParams, SetAutoAcceptOwnDevicesResult, SetAutoReleasePolicyParams,
    SetDeviceNameParams, SetDeviceNameResult, SetReceiveDirectoryParams, SetVisibilityParams,
    SignInIdentityParams, StartBluetoothServiceResult, TransferIdParams, WaitEventsParams,
    WaitEventsResult, default_auto_release_idle_secs, serve_rpc_stream,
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
use crate::windows_service::{BluetoothServiceStarter, OsBluetoothServiceStarter};
#[cfg(windows)]
use justdrop_core::upstream::owly_airdrop::driver::mdns as ad_mdns_drv;
use justdrop_core::upstream::owly_airdrop::proto::{mdns as ad_mdns, plist as ad_plist};
#[cfg(windows)]
use justdrop_core::upstream::owly_awdl;
use justdrop_core::{
    APPLE_ROOT_CA_ANCHORS, Advert, AirDropConfig, AirDropEngine, BleAdvertiser, CmsTrustAnchor,
    CmsTrustAnchorRef, EngineEvent, IncomingOffer, MotwWriter, OutboundIdentity, ReceiveLimits,
    SendOutcome, TransferProgress, build_contact_advert, default_motw_writer, is_bidi_override,
    sanitize_relative_path, validate_component, verify_cms_signed_data,
    verify_no_reparse_or_symlink, verify_tls_client_cert_chain,
};
use justdrop_diag::{
    DiagnosticReport, EvalOptions, Locale, RedactedDiagnosticReport, SystemProbe, redact_report,
};
#[cfg(not(windows))]
use justdrop_identity::InMemorySecretStore;
use justdrop_identity::{
    AccessDecision, CertFingerprint, ContactBook, ContactHash, DEFAULT_BLE_ROTATION_PERIOD_SECS,
    IdentityError, IdentityManager, IdentityStatus, PeerIdentityClaim, SecretStore, TrustedContact,
    VerifiedOwnDevice, VerifiedSessionInput, VisibilityMode as IdentityVisibilityMode,
    cert_sha256_fingerprint, decode_base64, parse_pem_or_der_certificate, session_key_for_user_sid,
    unix_now,
};
use justdrop_radio_proto as ral;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, broadcast};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// Maximum number of sequenced [`ServiceEvent`] items retained in the in-memory ring buffer
/// for `WaitEvents` long-polling clients (Issue #5).
const MAX_EVENT_HISTORY: usize = 256;

/// Minimum interval between consecutive `TransferProgress` events (10 Hz cap for both inbound and outbound).
const OUTBOUND_PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Maximum age of cached BLE `receive_only` state before `EnableAirDrop` refreshes it asynchronously.
const BLE_PREFLIGHT_CACHE_TTL: Duration = Duration::from_secs(60);

/// Minimum supported Windows 10 build for cached hardware preflight fingerprints.
const MIN_SUPPORTED_WINDOWS_BUILD: u32 = 19041;

/// Default idle timeout before an accepted incoming transfer with no `/Upload` progress is
/// reaped so it cannot permanently lock `is_pcie_idle()`, `SetDeviceName`, or auto-updates.
pub const DEFAULT_STALE_INCOMING_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum incoming `FileIcon` thumbnail payload encoded as base64 in `TransferIncoming` (512 KiB).
const MAX_THUMBNAIL_ICON_BYTES: usize = 512 * 1024;

/// Periodic poll interval while in `RunningUsb`/`RunningPcie` to detect dead radio subprocesses
/// or disconnected USB hardware promptly (`SC-02`).
const RADIO_LIVENESS_POLL_INTERVAL: Duration = Duration::from_secs(1);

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
    /// Path for persisted runtime service settings (`device_name`, auto-release policy).
    pub settings_path: PathBuf,
    /// Control plane Named Pipe path (defaults to `\\.\pipe\JustDrop.Control.v1`).
    pub pipe_path: String,
    /// Strict SDDL ACL applied to the Control Pipe (validated at startup).
    pub sddl: String,
    /// Maximum duration `Everyone` mode may remain active (defaults to 10 minutes / 600s).
    pub everyone_timeout: Duration,
    /// Visibility mode applied when `Everyone` automatically expires (defaults to `Off`).
    pub fallback_visibility: FallbackVisibility,
    /// Whether single-card PCIe on-demand auto-release back to OEM Wi-Fi is enabled by default.
    pub auto_release_enabled: bool,
    /// Default idle timeout in seconds before PCIe auto-release triggers (`60..=3600`, default `300`).
    pub auto_release_idle_secs: u64,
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
    /// When `true`, inbound `/Discover` requests while visibility is `Off` omit
    /// `ReceiverComputerName` (`STATUS_NOT_A_CONTACT`) so direct probes also hide this PC (`CI-07`).
    pub hide_discover_when_off: bool,
}

impl ServiceConfig {
    /// Creates a [`ServiceConfig`] with secure production defaults rooted under `data_dir`.
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        let dir = data_dir.into();
        let wintun_dll_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("wintun.dll")));
        let firmware_search_dirs = default_pcie_firmware_search_dirs(&dir);
        let default_receive_dir = default_fallback_receive_dir(&dir);
        Self {
            device_name: "JustDrop PC".to_string(),
            receive_dir: default_receive_dir,
            diagnostics_export_dir: dir.join("diagnostics"),
            crash_marker_path: dir.join("radio_takeover.marker.json"),
            settings_path: dir.join("service_settings.json"),
            pipe_path: CONTROL_PIPE_PATH.to_string(),
            sddl: CONTROL_PIPE_SDDL.to_string(),
            everyone_timeout: DEFAULT_EVERYONE_TIMEOUT,
            fallback_visibility: FallbackVisibility::Off,
            auto_release_enabled: false,
            auto_release_idle_secs: DEFAULT_AUTO_RELEASE_IDLE_SECS,
            preflight_policy: PreflightPolicy::default(),
            locale: Locale::EnUs,
            bind_airdrop_engine: true,
            airdrop_bind_addr: SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
            log_file_path: Some(dir.join("logs").join("justdrop-service.log")),
            wintun_dll_path,
            firmware_search_dirs,
            enable_real_radio_dataplane: false,
            allow_loopback_send_target: false,
            hide_discover_when_off: true,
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
    /// Total count of active + pending transfers (pending offers + active incoming + active outbound).
    #[serde(default)]
    pub active_transfer_count: usize,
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
    /// Active human-readable AirDrop device name.
    #[serde(default)]
    pub device_name: String,
    /// Whether single-card PCIe on-demand auto-release back to OEM Wi-Fi is enabled.
    #[serde(default)]
    pub auto_release_enabled: bool,
    /// Idle timeout in seconds before PCIe auto-release triggers (`60..=3600`, default `300`).
    #[serde(default = "default_auto_release_idle_secs")]
    pub auto_release_idle_secs: u64,
    /// Whether cryptographically verified own Apple devices are auto-accepted.
    #[serde(default)]
    pub auto_accept_own_devices: bool,
}

/// OS power transition event forwarded from Windows SCM (`SERVICE_CONTROL_POWEREVENT`)
/// or hardware-free test harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerEvent {
    /// System is suspending to sleep or hibernate (`PBT_APMSUSPEND`).
    Suspend,
    /// System is resuming from sleep or hibernate (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`).
    Resume,
}

/// Structured summary returned by [`ServiceRuntime::handle_power_event`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerEventOutcome {
    /// The power event handled.
    pub event: PowerEvent,
    /// `true` if an active PCIe `regproxy` radio was halted and released back to OEM Wi-Fi.
    pub pcie_released: bool,
    /// `true` if an active Tier 1 USB radio was cleanly torn down before suspend.
    #[serde(default)]
    pub usb_released: bool,
    /// `true` if AirDrop (PCIe or USB) is scheduled to restore automatically upon wake.
    pub resume_after_wake: bool,
    /// `true` if PCIe AirDrop was restored after resume.
    pub pcie_restored: bool,
    /// `true` if Tier 1 USB AirDrop was re-acquired cleanly after resume.
    #[serde(default)]
    pub usb_restored: bool,
    /// Optional Wi-Fi restoration report produced when releasing radio on suspend.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_report: Option<RestoreReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedAdapterFingerprint {
    mode: RadioTakeoverKind,
    adapter_name: String,
    chipset: String,
    hardware_id: String,
    tier: justdrop_diag::SupportTier,
    receive_only: bool,
    os_build: u32,
}

#[derive(Debug, Clone)]
struct CachedPreflight {
    fingerprint: PersistedAdapterFingerprint,
    ble_probed_at: Option<Instant>,
}

impl CachedPreflight {
    fn satisfies(&self, policy: PreflightPolicy) -> bool {
        if self.fingerprint.os_build < MIN_SUPPORTED_WINDOWS_BUILD {
            return false;
        }
        match self.fingerprint.mode {
            RadioTakeoverKind::Usb => true,
            RadioTakeoverKind::Pcie => {
                policy.allow_pcie_takeover
                    && (self.fingerprint.tier == justdrop_diag::SupportTier::Tier2
                        || (policy.allow_experimental_tier3
                            && self.fingerprint.tier == justdrop_diag::SupportTier::Tier3))
            }
        }
    }

    fn to_radio_info(&self) -> ActiveRadioInfo {
        ActiveRadioInfo {
            adapter_name: self.fingerprint.adapter_name.clone(),
            chipset: self.fingerprint.chipset.clone(),
            hardware_id: self.fingerprint.hardware_id.clone(),
            receive_only: self.fingerprint.receive_only,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedServiceSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_release_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_release_idle_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receive_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_identity_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_accept_own_devices: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    awdl_mac: Option<[u8; 6]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cached_adapter: Option<PersistedAdapterFingerprint>,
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

/// Type-erased non-blocking poller for unsolicited RAL [`ral::ControlEvent`] notifications
/// (such as [`ral::ControlEvent::DeviceDisconnected`] on USB unplug or PCIe hardware fault).
trait RalEventPoller: Send + Sync {
    fn poll_ral_event(&self) -> ral::Result<Option<ral::ControlEvent>>;
}

impl<C: ral::ControlClient> RalEventPoller for ral::IpcRadioClient<C> {
    fn poll_ral_event(&self) -> ral::Result<Option<ral::ControlEvent>> {
        self.try_recv_event()
    }
}

struct ActiveIncomingTransfer {
    last_activity: Instant,
    cancel_flag: Arc<AtomicBool>,
}

impl ActiveIncomingTransfer {
    fn new(now: Instant) -> Self {
        Self {
            last_activity: now,
            cancel_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    fn with_flag(now: Instant, cancel_flag: Arc<AtomicBool>) -> Self {
        Self {
            last_activity: now,
            cancel_flag,
        }
    }
}

#[derive(Clone)]
struct OutboundCancelHandle {
    flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl OutboundCancelHandle {
    fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    #[cfg(test)]
    fn from_flag(flag: Arc<AtomicBool>) -> Self {
        Self {
            flag,
            notify: Arc::new(Notify::new()),
        }
    }

    fn trigger(&self) {
        self.flag.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.flag.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

struct RuntimeInner {
    state_machine: RadioStateMachine,
    visibility: VisibilityController,
    identity: IdentityManager<SharedSecretStore>,
    device_name: String,
    node_salt: String,
    receive_dir: PathBuf,
    airdrop_engine: Option<Arc<AirDropEngine>>,
    airdrop_event_task: Option<JoinHandle<()>>,
    airdrop_rx_progress_task: Option<JoinHandle<()>>,
    mdns_browse_task: Option<JoinHandle<()>>,
    awdl_peer_probe_task: Option<JoinHandle<()>>,
    #[cfg(windows)]
    active_scope_id: Option<u32>,
    awdl_node: Option<justdrop_core::AwdlNodeHandle>,
    ral_event_poller: Option<Arc<dyn RalEventPoller>>,
    ble_advertiser: Option<Arc<dyn BleAdvertiser>>,
    last_ble_advert: Option<Advert>,
    last_ble_rotation_bucket: Option<u64>,
    #[cfg(windows)]
    high_res_timer: Option<HighResTimerGuard>,
    pending_offers: HashMap<u64, IncomingOffer>,
    active_incoming_transfers: HashMap<u64, ActiveIncomingTransfer>,
    cancelled_incoming_transfers: HashSet<u64>,
    transfer_senders: HashMap<u64, String>,
    active_outbound_cancels: HashMap<u64, OutboundCancelHandle>,
    active_outbound_ips: HashMap<Ipv6Addr, usize>,
    peers: Vec<PeerInfo>,
    peer_flags: HashMap<String, u32>,
    peer_aliases: HashMap<String, Ipv6Addr>,
    last_diagnostic_report: Option<DiagnosticReport>,
    preflight_cache: Option<CachedPreflight>,
    persisted_cached_adapter: Option<PersistedAdapterFingerprint>,
    startup_recovery: Option<RestoreReport>,
    shutdown_requested: bool,
    auto_release_enabled: bool,
    auto_release_idle_secs: u64,
    persisted_receive_dir: Option<PathBuf>,
    last_identity_sid: Option<String>,
    auto_accept_own_devices: bool,
    sender_id: String,
    awdl_mac: [u8; 6],
    last_activity_at: Instant,
    auto_released_pcie: bool,
    auto_release_peer_cache: HashMap<String, (String, Option<u32>)>,
    resume_after_wake: bool,
    resume_usb_after_wake: bool,
    visibility_before_suspend: ServiceVisibilityMode,
    last_pcie_tier3: bool,
    cms_trust_anchors_override: Option<Vec<CmsTrustAnchor>>,
    event_history: VecDeque<SequencedServiceEvent>,
    next_event_seq: u64,
}

impl RuntimeInner {
    /// Stops all live AirDrop/mDNS/AWDL dataplane components in deterministic order, cancels
    /// all in-flight outbound & incoming transfers, declines pending offers, and returns `true`
    /// if the peer list was non-empty prior to clearing (so callers can emit `PeersUpdated`).
    fn stop_dataplane(&mut self) -> bool {
        for cancel in self.active_outbound_cancels.values() {
            cancel.trigger();
        }
        for active in self.active_incoming_transfers.values() {
            active.cancel_flag.store(true, Ordering::Release);
        }
        for (_, offer) in self.pending_offers.drain() {
            offer.decline();
        }
        if let Some(engine) = self.airdrop_engine.take() {
            engine.set_receive_progress_sender(None);
            engine.stop();
        }
        if let Some(task) = self.airdrop_event_task.take() {
            task.abort();
        }
        if let Some(task) = self.airdrop_rx_progress_task.take() {
            task.abort();
        }
        if let Some(task) = self.mdns_browse_task.take() {
            task.abort();
        }
        if let Some(task) = self.awdl_peer_probe_task.take() {
            task.abort();
        }
        self.ral_event_poller = None;
        #[cfg(windows)]
        {
            self.active_scope_id = None;
        }
        if let Some(node) = self.awdl_node.take() {
            node.stop();
        }
        self.last_ble_advert = None;
        self.last_ble_rotation_bucket = None;
        if let Some(ble) = self.ble_advertiser.as_ref() {
            let _ = ble.stop();
        }
        #[cfg(windows)]
        {
            self.high_res_timer = None;
        }
        self.active_incoming_transfers.clear();
        self.cancelled_incoming_transfers.clear();
        self.transfer_senders.clear();
        let had_peers = !self.peers.is_empty();
        self.peers.clear();
        self.peer_flags.clear();
        self.peer_aliases.clear();
        had_peers
    }

    fn is_pcie_idle(&self) -> bool {
        self.state_machine.state() == RadioLifecycleState::RunningPcie
            && self.visibility.mode() == ServiceVisibilityMode::Off
            && self.pending_offers.is_empty()
            && self.active_incoming_transfers.is_empty()
            && self.active_outbound_cancels.is_empty()
            && self.active_outbound_ips.is_empty()
    }

    fn is_everyone_window_active_at(&self, now: Instant) -> bool {
        self.visibility.mode() == ServiceVisibilityMode::Everyone
            && self
                .visibility
                .next_deadline()
                .is_some_and(|deadline| now < deadline)
    }

    fn auto_release_deadline(&self) -> Option<Instant> {
        if self.auto_release_enabled && self.is_pcie_idle() {
            let idle_dl = self.last_activity_at + Duration::from_secs(self.auto_release_idle_secs);
            if self.visibility.mode() == ServiceVisibilityMode::Everyone
                && let Some(vis_dl) = self.visibility.next_deadline()
            {
                // Never tear down the radio mid-way through an active 10-minute Everyone window;
                // defer idle auto-release until the visibility countdown finishes.
                return Some(idle_dl.max(vis_dl));
            }
            Some(idle_dl)
        } else {
            None
        }
    }

    fn sync_outbound_identity_to_engine(&self) {
        let Some(engine) = self.airdrop_engine.as_ref() else {
            return;
        };
        let outbound = build_outbound_identity(&self.identity);
        if let Err(err) = engine.set_outbound_identity(outbound) {
            tracing::warn!(
                error = %err,
                "could not apply active Apple ID outbound TLS identity to AirDropEngine; falling back to anonymous outbound TLS"
            );
            let _ = engine.set_outbound_identity(None);
        }
    }

    fn build_ble_advert_at(&self, now_unix: u64) -> Advert {
        let period = DEFAULT_BLE_ROTATION_PERIOD_SECS;
        let slots = self
            .identity
            .generate_time_rotated_ble_advert_slots_at(now_unix, period);
        let tag = self.identity.generate_rotating_ble_tag_at(now_unix, period);
        build_contact_advert(tag, &slots)
    }

    fn build_ble_advert(&self) -> Advert {
        self.build_ble_advert_at(unix_now())
    }

    /// Synchronizes the BLE wake advertiser with current visibility, radio state, and
    /// time-rotated contact short-hash window + rotating 3-byte BLE tag (`CI-09`).
    ///
    /// Returns `true` when an actual BLE `start`, `update`, or `stop` call was issued.
    fn refresh_ble_advert_at(&mut self, now_unix: u64) -> bool {
        let Some(ble) = self.ble_advertiser.as_ref() else {
            self.last_ble_advert = None;
            self.last_ble_rotation_bucket = None;
            return false;
        };
        // Never advertise Apple Continuity AirDrop wake packets when receiving is Off or stopped.
        if self.visibility.mode() == ServiceVisibilityMode::Off
            || !self.state_machine.state().is_running()
        {
            self.last_ble_advert = None;
            self.last_ble_rotation_bucket = None;
            if ble.is_advertising() {
                if let Err(err) = ble.stop() {
                    tracing::warn!("failed to stop BLE wake advertisement payload: {err}");
                    return false;
                }
                return true;
            }
            return false;
        }
        let bucket = now_unix / DEFAULT_BLE_ROTATION_PERIOD_SECS;
        if ble.is_advertising()
            && self.last_ble_advert.is_some()
            && self.last_ble_rotation_bucket == Some(bucket)
        {
            return false;
        }
        let advert = self.build_ble_advert_at(now_unix);
        if ble.is_advertising() {
            self.last_ble_rotation_bucket = Some(bucket);
            if self.last_ble_advert == Some(advert) {
                return false;
            }
            if let Err(err) = ble.update(advert) {
                tracing::warn!("failed to update BLE wake advertisement payload: {err}");
                return false;
            }
            self.last_ble_advert = Some(advert);
            true
        } else {
            if let Err(err) = ble.start(advert) {
                tracing::warn!("failed to start BLE wake advertisement payload: {err}");
                return false;
            }
            self.last_ble_advert = Some(advert);
            self.last_ble_rotation_bucket = Some(bucket);
            true
        }
    }

    fn refresh_ble_advert(&mut self) {
        self.last_ble_rotation_bucket = None;
        let _ = self.refresh_ble_advert_at(unix_now());
    }

    fn persisted_settings(&self) -> PersistedServiceSettings {
        PersistedServiceSettings {
            device_name: Some(self.device_name.clone()),
            auto_release_enabled: Some(self.auto_release_enabled),
            auto_release_idle_secs: Some(self.auto_release_idle_secs),
            receive_dir: self.persisted_receive_dir.clone(),
            node_salt: Some(self.node_salt.clone()),
            last_identity_sid: self.last_identity_sid.clone(),
            auto_accept_own_devices: Some(self.auto_accept_own_devices),
            sender_id: Some(self.sender_id.clone()),
            awdl_mac: Some(self.awdl_mac),
            cached_adapter: self.persisted_cached_adapter.clone(),
        }
    }
}

/// Main service runtime orchestrating diagnostics, radio state machine, visibility fallback,
/// AirDrop engine, firewall rules, watchdog recovery, and Control Plane v1 RPC handling.
pub struct ServiceRuntime {
    config: ServiceConfig,
    instance_id: String,
    probe: Arc<dyn SystemProbe + Send + Sync>,
    firewall: Arc<dyn FirewallManager>,
    restorer: Arc<WifiRestorer>,
    pcie_binder: Option<Arc<dyn PcieRegproxyBinder>>,
    motw: Arc<dyn MotwWriter>,
    bt_service_starter: Arc<dyn BluetoothServiceStarter>,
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
        let identity_store = default_identity_store_for_config(&config);
        Self::with_motw_and_identity(
            config,
            probe,
            firewall,
            process_controller,
            motw,
            identity_store,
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
        let identity_store = default_identity_store_for_config(&config);
        Self::with_backends(
            config,
            probe,
            firewall,
            process_controller,
            default_motw_writer(),
            identity_store,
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
        Self::with_all_backends(
            config,
            probe,
            firewall,
            process_controller,
            motw,
            identity_store,
            oem_restorer,
            pcie_binder,
            Arc::new(OsBluetoothServiceStarter),
        )
    }

    /// Constructs a [`ServiceRuntime`] with all pluggable platform backends, including a custom
    /// [`BluetoothServiceStarter`].
    #[allow(clippy::too_many_arguments)]
    pub fn with_all_backends(
        config: ServiceConfig,
        probe: Arc<dyn SystemProbe + Send + Sync>,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
        motw: Arc<dyn MotwWriter>,
        identity_store: Arc<dyn SecretStore>,
        oem_restorer: Option<Arc<dyn OemWifiDriverRestorer>>,
        pcie_binder: Option<Arc<dyn PcieRegproxyBinder>>,
        bt_service_starter: Arc<dyn BluetoothServiceStarter>,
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
        let persisted = load_persisted_settings(&config.settings_path);
        let persisted_last_sid = persisted
            .last_identity_sid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let mut identity = IdentityManager::new(SharedSecretStore::new(identity_store));
        if let Some(ref sid) = persisted_last_sid {
            if let Err(err) = identity.switch_user_sid(sid) {
                tracing::warn!(
                    sid = %sid,
                    "failed to load persisted Apple ID identity session for last SID at startup: {err}"
                );
            }
        } else if let Err(err) = identity.load_session_recovering() {
            tracing::warn!("failed to load persisted Apple ID identity session at startup: {err}");
        }

        let initial_device_name = persisted
            .device_name
            .as_deref()
            .and_then(|s| validate_device_name(s).ok())
            .unwrap_or_else(|| config.device_name.clone());
        let initial_node_salt = persisted
            .node_salt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| default_host_node_salt(&config.settings_path));
        let initial_auto_release_enabled = persisted
            .auto_release_enabled
            .unwrap_or(config.auto_release_enabled);
        let initial_auto_release_idle_secs = persisted
            .auto_release_idle_secs
            .unwrap_or(config.auto_release_idle_secs)
            .clamp(MIN_AUTO_RELEASE_IDLE_SECS, MAX_AUTO_RELEASE_IDLE_SECS);
        let persisted_receive_dir = persisted
            .receive_dir
            .as_ref()
            .filter(|p| {
                !p.as_os_str().is_empty()
                    && is_strictly_absolute_path(p)
                    && !p.components().any(|c| matches!(c, Component::ParentDir))
                    && !is_restricted_system_path(p)
                    && (!p.exists() || verify_no_reparse_or_symlink(p, p).is_ok())
            })
            .cloned();
        let initial_receive_dir = persisted_receive_dir
            .clone()
            .unwrap_or_else(|| config.receive_dir.clone());

        // Clean up orphan `.outbound_staging`, `.justdrop-intake-*`, `.justdrop-staging-*`,
        // and `.owly-staging-*` directories left behind by any previous crash.
        let data_root_opt = config
            .crash_marker_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty());
        cleanup_orphan_staging_dirs(data_root_opt, &[&initial_receive_dir, &config.receive_dir]);

        let initial_auto_accept_own_devices = persisted
            .auto_accept_own_devices
            .unwrap_or_else(|| identity.auto_accept_own_devices());
        if identity.account_dsid().is_some()
            && identity.auto_accept_own_devices() != initial_auto_accept_own_devices
        {
            let _ = identity.set_auto_accept_own_devices(initial_auto_accept_own_devices);
        }

        let mut need_persist_machine_ids = false;
        let initial_sender_id = match persisted
            .sender_id
            .as_deref()
            .filter(|s| is_valid_sender_id(s))
        {
            Some(existing) => existing.to_ascii_lowercase(),
            None => {
                need_persist_machine_ids = true;
                generate_unique_sender_id(&config.settings_path)
            }
        };
        let initial_awdl_mac = match persisted.awdl_mac.filter(|m| is_valid_awdl_mac(*m)) {
            Some(existing) => existing,
            None => {
                need_persist_machine_ids = true;
                generate_unique_awdl_mac(&config.settings_path)
            }
        };
        let mut visibility = VisibilityController::new(VisibilityConfig {
            everyone_timeout: config.everyone_timeout,
            fallback_mode: config.fallback_visibility,
        });
        if identity_is_active(&identity) {
            visibility.set_fallback_mode(FallbackVisibility::ContactsOnly);
        }

        let instance_id = format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let initial_cached_adapter = persisted
            .cached_adapter
            .clone()
            .filter(|fp| fp.os_build >= MIN_SUPPORTED_WINDOWS_BUILD && !fp.hardware_id.is_empty());
        let initial_preflight_cache = initial_cached_adapter.clone().map(|fp| CachedPreflight {
            fingerprint: fp,
            ble_probed_at: None,
        });
        let settings_path_for_init = config.settings_path.clone();
        let initial_inner = RuntimeInner {
            state_machine: RadioStateMachine::new(),
            visibility,
            identity,
            device_name: initial_device_name,
            node_salt: initial_node_salt,
            receive_dir: initial_receive_dir,
            airdrop_engine: None,
            airdrop_event_task: None,
            airdrop_rx_progress_task: None,
            mdns_browse_task: None,
            awdl_peer_probe_task: None,
            #[cfg(windows)]
            active_scope_id: None,
            awdl_node: None,
            ral_event_poller: None,
            ble_advertiser: None,
            last_ble_advert: None,
            last_ble_rotation_bucket: None,
            #[cfg(windows)]
            high_res_timer: None,
            pending_offers: HashMap::new(),
            active_incoming_transfers: HashMap::new(),
            cancelled_incoming_transfers: HashSet::new(),
            transfer_senders: HashMap::new(),
            active_outbound_cancels: HashMap::new(),
            active_outbound_ips: HashMap::new(),
            peers: Vec::new(),
            peer_flags: HashMap::new(),
            peer_aliases: HashMap::new(),
            last_diagnostic_report: None,
            preflight_cache: initial_preflight_cache,
            persisted_cached_adapter: initial_cached_adapter,
            startup_recovery: None,
            shutdown_requested: false,
            auto_release_enabled: initial_auto_release_enabled,
            auto_release_idle_secs: initial_auto_release_idle_secs,
            persisted_receive_dir,
            last_identity_sid: persisted_last_sid,
            auto_accept_own_devices: initial_auto_accept_own_devices,
            sender_id: initial_sender_id,
            awdl_mac: initial_awdl_mac,
            last_activity_at: Instant::now(),
            auto_released_pcie: false,
            auto_release_peer_cache: HashMap::new(),
            resume_after_wake: false,
            resume_usb_after_wake: false,
            visibility_before_suspend: ServiceVisibilityMode::Off,
            last_pcie_tier3: false,
            cms_trust_anchors_override: None,
            event_history: VecDeque::with_capacity(MAX_EVENT_HISTORY),
            next_event_seq: 1,
        };
        if need_persist_machine_ids {
            let mut to_save = persisted;
            to_save.sender_id = Some(initial_inner.sender_id.clone());
            to_save.awdl_mac = Some(initial_inner.awdl_mac);
            if let Err(err) = save_persisted_settings(&settings_path_for_init, &to_save) {
                tracing::debug!(
                    path = %settings_path_for_init.display(),
                    "could not persist generated machine sender_id/awdl_mac at startup: {err}"
                );
            }
        }
        let runtime = Arc::new(Self {
            config,
            instance_id,
            probe,
            firewall,
            restorer: Arc::new(restorer),
            pcie_binder,
            motw,
            bt_service_starter,
            inner: Mutex::new(initial_inner),
            event_tx,
            event_notify: Arc::new(Notify::new()),
            visibility_wake: Arc::new(Notify::new()),
            shutdown_notify: Arc::new(Notify::new()),
        });

        // Automatic startup crash recovery if a stale takeover marker is found.
        if runtime.restorer.marker_store().exists() {
            {
                let mut guard = runtime.lock_inner()?;
                runtime.transition_locked(
                    &mut guard,
                    RadioLifecycleState::Restoring,
                    "stale crash marker detected on startup; recovering Wi-Fi",
                )?;
            }
            match runtime.finish_restore_wifi_from_restoring(RestoreTrigger::StartupCrashRecovery) {
                Ok(report) => {
                    tracing::warn!(summary = %report.summary_en, "startup crash recovery executed");
                    let mut guard = runtime.lock_inner()?;
                    guard.startup_recovery = Some(report);
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "startup crash recovery failed; state machine returned to Idle so RestoreWifi can be retried"
                    );
                }
            }
        }

        Ok(runtime)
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

    fn transition_locked(
        &self,
        guard: &mut RuntimeInner,
        to: RadioLifecycleState,
        reason: impl Into<String>,
    ) -> Result<()> {
        let tr = guard.state_machine.transition(to, reason)?;
        self.record_event_locked(
            guard,
            ServiceEvent::StateChanged {
                from: tr.from,
                to: tr.to,
                reason: tr.reason,
            },
        );
        Ok(())
    }

    fn emit_event(&self, event: ServiceEvent) {
        if let Ok(mut guard) = self.lock_inner() {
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

    /// Returns `true` if graceful shutdown has been requested.
    pub fn is_shutdown_requested(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .is_some_and(|guard| guard.shutdown_requested)
    }

    fn stop_dataplane_locked(&self, guard: &mut RuntimeInner) {
        if guard.stop_dataplane() {
            self.record_event_locked(guard, ServiceEvent::PeersUpdated { peers: Vec::new() });
        }
    }

    fn evaluate_incoming_peer_locked(
        &self,
        guard: &mut RuntimeInner,
        claim: &PeerIdentityClaim,
    ) -> AccessDecision {
        self.poll_visibility_locked(guard);
        let id_mode = to_identity_visibility(guard.visibility.mode());
        let decision = guard.identity.evaluate_incoming_peer(id_mode, claim);
        match decision {
            AccessDecision::AutoAcceptOwnDevice { .. } if !guard.auto_accept_own_devices => {
                AccessDecision::RequireUserPrompt {
                    matched_contact_id: None,
                    is_verified_own_device: true,
                }
            }
            other => other,
        }
    }

    /// Returns the currently active AirDrop device name.
    pub fn device_name(&self) -> String {
        self.inner
            .lock()
            .ok()
            .map(|guard| guard.device_name.clone())
            .unwrap_or_else(|| self.config.device_name.clone())
    }

    /// Returns this service's persisted per-machine 12-hex AirDrop sender / mDNS instance ID.
    pub fn sender_id(&self) -> String {
        self.inner
            .lock()
            .ok()
            .map(|guard| guard.sender_id.clone())
            .unwrap_or_else(|| generate_unique_sender_id(&self.config.settings_path))
    }

    /// Returns this service's persisted per-machine locally-administered unicast AWDL MAC.
    pub fn awdl_mac(&self) -> [u8; 6] {
        self.inner
            .lock()
            .ok()
            .map(|guard| guard.awdl_mac)
            .unwrap_or_else(|| generate_unique_awdl_mac(&self.config.settings_path))
    }

    /// Returns `true` if the live [`AirDropEngine`] currently attaches an authenticated
    /// outbound Apple ID mTLS identity to outbound `/Discover` and `/Ask` requests (`CI-03`).
    pub fn has_outbound_identity(&self) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.airdrop_engine.as_ref().map(|e| e.has_outbound_identity()))
            .unwrap_or(false)
    }

    /// Attaches a custom [`BleAdvertiser`] implementation (used for hardware-free BLE
    /// continuity advert verification tests across all platforms).
    pub fn set_ble_advertiser(&self, advertiser: Option<Arc<dyn BleAdvertiser>>) -> Result<()> {
        let mut guard = self.lock_inner()?;
        if let Some(prev) = guard.ble_advertiser.take() {
            let _ = prev.stop();
        }
        guard.last_ble_advert = None;
        guard.ble_advertiser = advertiser;
        guard.refresh_ble_advert();
        Ok(())
    }

    /// Builds the current Apple Continuity AirDrop BLE wake [`Advert`] populated with
    /// active time-rotated 2-byte contact short hashes and rotating 3-byte BLE tag (`CI-09`).
    pub fn current_ble_advert(&self) -> Result<Advert> {
        let guard = self.lock_inner()?;
        Ok(guard.build_ble_advert())
    }

    /// Evaluates periodic BLE contact-hash window and 3-byte tag rotation at `now_unix` (`CI-09`).
    ///
    /// Returns `Ok(true)` if the live [`BleAdvertiser`] payload was updated/started/stopped.
    pub fn poll_ble_rotation_at(&self, now_unix: u64) -> Result<bool> {
        let mut guard = self.lock_inner()?;
        Ok(guard.refresh_ble_advert_at(now_unix))
    }

    /// Overrides the CMS `SignedData` X.509 trust anchor set for unit/integration tests.
    /// Production builds never call this and strictly pin [`APPLE_ROOT_CA_ANCHORS`].
    #[doc(hidden)]
    pub fn set_cms_trust_anchors_for_test(
        &self,
        anchors: Option<Vec<CmsTrustAnchor>>,
    ) -> Result<()> {
        let mut guard = self.lock_inner()?;
        guard.cms_trust_anchors_override = anchors;
        Ok(())
    }

    /// Attaches a RAL [`ral::IpcRadioClient`] event poller for cross-platform disconnect
    /// recovery integration tests (`ID-13` / `SC-02`).
    #[doc(hidden)]
    pub fn set_ral_event_client_for_test<C: ral::ControlClient + 'static>(
        &self,
        client: Option<Arc<ral::IpcRadioClient<C>>>,
    ) -> Result<()> {
        let mut guard = self.lock_inner()?;
        guard.ral_event_poller = client.map(|c| c as Arc<dyn RalEventPoller>);
        Ok(())
    }

    /// Polls live radio subprocess, RAL unsolicited disconnect events, and AWDL node health
    /// while in `RunningUsb` / `RunningPcie`.
    ///
    /// If the radio backend emitted `ControlEvent::DeviceDisconnected`, entered `Faulted`,
    /// exited unexpectedly, or `awdl_node` reported a fatal driver failure, atomically stops the
    /// dataplane, transitions `Running* -> Restoring`, invokes `WifiRestorer` (including OEM
    /// Wi-Fi PnP rollback for PCIe), transitions back to `Idle`, and emits status/recovery events.
    ///
    /// Returns `Ok(true)` if a radio fault was detected and recovered.
    pub fn poll_radio_liveness(&self) -> Result<bool> {
        // Snapshot liveness inputs under `self.inner`, then DROP the lock BEFORE polling
        // RAL events or checking subprocess liveness so a stalled radio daemon can never
        // deadlock control-plane RPCs (`RestoreWifi`, `DisableAirDrop`, `Shutdown`, `GetStatus`).
        let (state, poller, awdl_err) = {
            let guard = self.lock_inner()?;
            let state = guard.state_machine.state();
            if !state.is_running() {
                return Ok(false);
            }
            let poller = guard.ral_event_poller.clone();
            let awdl_err = guard
                .awdl_node
                .as_ref()
                .and_then(|node| node.failed().borrow().clone());
            (state, poller, awdl_err)
        };

        let mut ral_fault: Option<String> = None;
        if let Some(poller) = poller.as_ref() {
            for _ in 0..16 {
                match poller.poll_ral_event() {
                    Ok(Some(ral::ControlEvent::DeviceDisconnected { reason })) => {
                        ral_fault = Some(format!(
                            "radio hardware disconnected while in {state}: {reason}"
                        ));
                        break;
                    }
                    Ok(Some(ral::ControlEvent::StateChanged {
                        state: ral::RadioState::Faulted,
                        reason,
                    })) => {
                        let detail = reason.unwrap_or_else(|| "radio backend faulted".to_string());
                        ral_fault = Some(format!(
                            "radio hardware disconnected while in {state}: {detail}"
                        ));
                        break;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(ral::RadioError::Disconnected) => {
                        ral_fault = Some(format!(
                            "radio hardware disconnected while in {state}: RAL control channel closed"
                        ));
                        break;
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "transient RAL event poll error while checking radio liveness"
                        );
                        break;
                    }
                }
            }
        }
        let radio_dead = !self.restorer.process_controller().is_radio_alive();
        if ral_fault.is_none() && awdl_err.is_none() && !radio_dead {
            return Ok(false);
        }
        let detail = if let Some(err) = ral_fault {
            err
        } else if let Some(err) = awdl_err {
            format!("AWDL driver fault while in {state}: {err}")
        } else if let Some(stderr) = self.restorer.process_controller().last_exit_diagnostic() {
            format!("radio backend exited unexpectedly while in {state}: {stderr}")
        } else {
            format!("radio backend process exited or disconnected unexpectedly while in {state}")
        };

        let fault = {
            let mut guard = self.lock_inner()?;
            if !guard.state_machine.state().is_running() {
                None
            } else {
                guard.preflight_cache = None;
                guard.auto_released_pcie = false;
                guard.resume_after_wake = false;
                guard.resume_usb_after_wake = false;
                self.stop_dataplane_locked(&mut guard);
                self.transition_locked(&mut guard, RadioLifecycleState::Restoring, detail.clone())?;
                Some(detail)
            }
        };

        if let Some(reason) = fault {
            tracing::error!(reason = %reason, "radio liveness watchdog detected fault; recovering Wi-Fi");
            let _ = self.finish_restore_wifi_from_restoring(RestoreTrigger::WatchdogFault)?;
            self.visibility_wake.notify_one();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Spawns the background 10-minute "Everyone" visibility auto-fallback, continuous radio
    /// liveness monitor (`SC-02`), periodic BLE contact-hash & tag rotation (`CI-09`), AND
    /// single-card PCIe on-demand auto-release watchdog task.
    pub fn spawn_visibility_watchdog(self: &Arc<Self>) -> JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let rt_poll = Arc::clone(&runtime);
                let _ = tokio::task::spawn_blocking(move || {
                    let now = Instant::now();
                    let _ = rt_poll
                        .reap_stale_incoming_transfers_at(now, DEFAULT_STALE_INCOMING_TIMEOUT);
                    if let Err(err) = rt_poll.poll_radio_liveness() {
                        tracing::error!(error = %err, "radio liveness recovery failed");
                    }
                    let _ = rt_poll.poll_auto_release_at(now);
                    let _ = rt_poll.poll_ble_rotation_at(unix_now());
                })
                .await;
                let (next_deadline, is_shutdown, mut awdl_failed_rx) = {
                    let guard = match runtime.lock_inner() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    let vis_dl = guard.visibility.next_deadline();
                    let rel_dl = guard.auto_release_deadline();
                    let liveness_dl = if guard.state_machine.state().is_running()
                        || !guard.active_incoming_transfers.is_empty()
                    {
                        Some(Instant::now() + RADIO_LIVENESS_POLL_INTERVAL)
                    } else {
                        None
                    };
                    let earliest = [vis_dl, rel_dl, liveness_dl].into_iter().flatten().min();
                    let failed_rx = guard.awdl_node.as_ref().map(|n| n.failed());
                    (earliest, guard.shutdown_requested, failed_rx)
                };

                if is_shutdown {
                    break;
                }

                let awdl_fail_fut = async {
                    if let Some(rx) = awdl_failed_rx.as_mut() {
                        if rx.borrow().is_some() {
                            return;
                        }
                        while rx.changed().await.is_ok() {
                            if rx.borrow().is_some() {
                                return;
                            }
                        }
                    }
                    std::future::pending::<()>().await;
                };

                match next_deadline {
                    Some(deadline) => {
                        let sleep_until = tokio::time::Instant::from_std(deadline);
                        tokio::select! {
                            _ = tokio::time::sleep_until(sleep_until) => {}
                            _ = awdl_fail_fut => {}
                            _ = runtime.visibility_wake.notified() => {}
                            _ = runtime.shutdown_notify.notified() => break,
                        }
                    }
                    None => {
                        tokio::select! {
                            _ = awdl_fail_fut => {}
                            _ = runtime.visibility_wake.notified() => {}
                            _ = runtime.shutdown_notify.notified() => break,
                        }
                    }
                }
            }
        })
    }

    /// Reaps accepted incoming transfers that have had no `/Upload` progress for at least
    /// `max_idle`, cancelling any lingering engine connection so orphan records cannot
    /// permanently block `is_pcie_idle()`, `SetDeviceName`, or auto-updates.
    pub fn reap_stale_incoming_transfers_at(
        &self,
        now: Instant,
        max_idle: Duration,
    ) -> Result<Vec<u64>> {
        let reaped = {
            let mut guard = self.lock_inner()?;
            let stale: Vec<u64> = guard
                .active_incoming_transfers
                .iter()
                .filter_map(|(&id, active)| {
                    (now.saturating_duration_since(active.last_activity) >= max_idle).then_some(id)
                })
                .collect();
            if stale.is_empty() {
                return Ok(Vec::new());
            }
            let engine_opt = guard.airdrop_engine.clone();
            for &id in &stale {
                if let Some(active) = guard.active_incoming_transfers.remove(&id) {
                    active.cancel_flag.store(true, Ordering::Release);
                }
                guard.transfer_senders.remove(&id);
                let signalled = engine_opt
                    .as_ref()
                    .is_some_and(|e| e.cancel_incoming_transfer(id));
                if !signalled {
                    self.record_event_locked(
                        &mut guard,
                        ServiceEvent::TransferFailed {
                            transfer_id: id,
                            reason: "incoming transfer timed out waiting for sender upload"
                                .to_string(),
                        },
                    );
                }
            }
            guard.last_activity_at = now;
            stale
        };
        self.visibility_wake.notify_one();
        Ok(reaped)
    }

    /// Checks whether the active radio daemon process, RAL event stream, and AWDL node handle
    /// are still healthy (delegates to [`Self::poll_radio_liveness`]).
    pub fn poll_radio_health(&self) -> Result<bool> {
        self.poll_radio_liveness()
    }

    /// Polls visibility expiry and evaluates single-card PCIe on-demand auto-release at `now`.
    ///
    /// Atomically stops the dataplane and transitions `RunningPcie -> Restoring` under the
    /// same runtime lock so no concurrent `SendFiles` / `IncomingOffer` can race into a
    /// half-released radio. Defers idle auto-release while a user-initiated 10-minute
    /// `Everyone` countdown is still active, and synchronizes visibility to `Off` whenever
    /// idle auto-release stops the radio.
    ///
    /// Returns `Ok(true)` if an idle `RunningPcie` adapter was automatically released back to
    /// Windows OEM Wi-Fi (`auto_released_pcie` is recorded for seamless re-acquire).
    pub fn poll_auto_release_at(&self, now: Instant) -> Result<bool> {
        let should_release = {
            let mut guard = self.lock_inner()?;
            let vis_expired = self.poll_visibility_locked_at(&mut guard, now);
            let vis_expired_to_off =
                vis_expired && guard.visibility.mode() == ServiceVisibilityMode::Off;
            let everyone_active = guard.is_everyone_window_active_at(now);
            if guard.auto_release_enabled && guard.is_pcie_idle() && !everyone_active {
                let idle_reached = now.saturating_duration_since(guard.last_activity_at)
                    >= Duration::from_secs(guard.auto_release_idle_secs);
                if vis_expired_to_off || idle_reached {
                    let peer_flags = guard.peer_flags.clone();
                    let mut cache = HashMap::new();
                    for peer in &guard.peers {
                        let flags = peer_flags.get(&peer.address).copied();
                        cache.insert(peer.peer_id.clone(), (peer.address.clone(), flags));
                    }
                    guard.auto_release_peer_cache = cache;
                    guard.auto_released_pcie = true;
                    if guard.visibility.mode() != ServiceVisibilityMode::Off {
                        let _ = guard.visibility.set_mode(
                            ServiceVisibilityMode::Off,
                            None,
                            now,
                            SystemTime::now(),
                        );
                        self.record_event_locked(
                            &mut guard,
                            ServiceEvent::VisibilityChanged {
                                mode: ServiceVisibilityMode::Off,
                                expires_at_unix_ms: None,
                                reason: "pcie_auto_released_idle".to_string(),
                            },
                        );
                    }
                    self.stop_dataplane_locked(&mut guard);
                    self.transition_locked(
                        &mut guard,
                        RadioLifecycleState::Restoring,
                        "PCIe auto-release policy triggered while idle",
                    )?;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };

        if should_release {
            tracing::info!(
                "PCIe auto-release policy triggered while idle; releasing adapter back to OEM Wi-Fi"
            );
            let _ = self.finish_restore_wifi_from_restoring(RestoreTrigger::Shutdown)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Handles an OS power transition (`PowerEvent::Suspend` / `PowerEvent::Resume`) from
    /// Windows SCM (`SERVICE_CONTROL_POWEREVENT`) or tests.
    ///
    /// - On [`PowerEvent::Suspend`] while PCIe (`RunningPcie`) or USB (`RunningUsb`) radio is active:
    ///   cancels in-flight transfers, halts dataplane, transitions `Running* -> Restoring`, restores
    ///   OEM Wi-Fi (PCIe) or cleans up USB handles (USB), and records wake eligibility.
    /// - On [`PowerEvent::Resume`]:
    ///   - For PCIe, checks whether visibility expired to `Off` during sleep or `auto_release_enabled`
    ///     with `visibility == Off` before re-acquiring host Wi-Fi (avoiding unwanted Wi-Fi hijacking).
    ///   - For USB, cleanly re-acquires the USB radio so stale WinUSB handles are recreated.
    pub async fn handle_power_event(
        self: &Arc<Self>,
        event: PowerEvent,
    ) -> Result<PowerEventOutcome> {
        match event {
            PowerEvent::Suspend => {
                let (suspended_mode, resume_after_wake) = {
                    let mut guard = self.lock_inner()?;
                    let state = guard.state_machine.state();
                    match state {
                        RadioLifecycleState::RunningPcie => {
                            guard.resume_after_wake = true;
                            guard.resume_usb_after_wake = false;
                            guard.visibility_before_suspend = guard.visibility.mode();
                            self.stop_dataplane_locked(&mut guard);
                            self.transition_locked(
                                &mut guard,
                                RadioLifecycleState::Restoring,
                                "OS suspend received while Running_PCIe; halting radio/DMA",
                            )?;
                            (Some(RadioTakeoverKind::Pcie), true)
                        }
                        RadioLifecycleState::RunningUsb => {
                            guard.resume_usb_after_wake = true;
                            guard.resume_after_wake = false;
                            guard.visibility_before_suspend = guard.visibility.mode();
                            self.stop_dataplane_locked(&mut guard);
                            self.transition_locked(
                                &mut guard,
                                RadioLifecycleState::Restoring,
                                "OS suspend received while Running_USB; tearing down USB radio",
                            )?;
                            (Some(RadioTakeoverKind::Usb), true)
                        }
                        _ => (None, guard.resume_after_wake || guard.resume_usb_after_wake),
                    }
                };
                match suspended_mode {
                    Some(kind) => {
                        let is_pcie = kind == RadioTakeoverKind::Pcie;
                        if is_pcie {
                            tracing::info!(
                                "OS suspend received while Running_PCIe; halting radio/DMA and restoring OEM Wi-Fi"
                            );
                        } else {
                            tracing::info!(
                                "OS suspend received while Running_USB; releasing USB radio cleanly before sleep"
                            );
                        }
                        let report = self
                            .finish_restore_wifi_from_restoring_async(RestoreTrigger::Shutdown)
                            .await?;
                        Ok(PowerEventOutcome {
                            event,
                            pcie_released: is_pcie,
                            usb_released: !is_pcie,
                            resume_after_wake: true,
                            pcie_restored: false,
                            usb_restored: false,
                            restore_report: Some(report),
                        })
                    }
                    None => Ok(PowerEventOutcome {
                        event,
                        pcie_released: false,
                        usb_released: false,
                        resume_after_wake,
                        pcie_restored: false,
                        usb_restored: false,
                        restore_report: None,
                    }),
                }
            }
            PowerEvent::Resume => {
                enum ResumePlan {
                    None,
                    Pcie { allow_tier3: bool },
                    Usb,
                }
                let plan = {
                    let mut guard = self.lock_inner()?;
                    let vis_expired = self.poll_visibility_locked(&mut guard);
                    let can_resume_state = !guard.shutdown_requested
                        && matches!(
                            guard.state_machine.state(),
                            RadioLifecycleState::Idle | RadioLifecycleState::Unsupported
                        );
                    if !can_resume_state {
                        ResumePlan::None
                    } else if guard.resume_after_wake {
                        let vis_now = guard.visibility.mode();
                        let expired_to_off = (vis_expired
                            || guard.visibility_before_suspend != ServiceVisibilityMode::Off)
                            && vis_now == ServiceVisibilityMode::Off;
                        let auto_release_idle_off =
                            guard.auto_release_enabled && vis_now == ServiceVisibilityMode::Off;
                        guard.resume_after_wake = false;
                        if expired_to_off || auto_release_idle_off {
                            tracing::info!(
                                expired_to_off,
                                auto_release_idle_off,
                                "skipping PCIe Wi-Fi re-acquisition on OS resume because visibility is Off"
                            );
                            if guard.auto_release_enabled {
                                guard.auto_released_pcie = true;
                            }
                            ResumePlan::None
                        } else {
                            ResumePlan::Pcie {
                                allow_tier3: guard.last_pcie_tier3,
                            }
                        }
                    } else if guard.resume_usb_after_wake {
                        guard.resume_usb_after_wake = false;
                        ResumePlan::Usb
                    } else {
                        ResumePlan::None
                    }
                };
                match plan {
                    ResumePlan::None => Ok(PowerEventOutcome {
                        event,
                        pcie_released: false,
                        usb_released: false,
                        resume_after_wake: false,
                        pcie_restored: false,
                        usb_restored: false,
                        restore_report: None,
                    }),
                    ResumePlan::Pcie { allow_tier3 } => {
                        self.resume_radio_after_wake(event, true, allow_tier3).await
                    }
                    ResumePlan::Usb => self.resume_radio_after_wake(event, false, false).await,
                }
            }
        }
    }

    async fn resume_radio_after_wake(
        self: &Arc<Self>,
        event: PowerEvent,
        is_pcie: bool,
        allow_tier3: bool,
    ) -> Result<PowerEventOutcome> {
        let label = if is_pcie { "PCIe" } else { "USB" };
        tracing::info!("OS resume received; restoring {label} AirDrop session");
        let params = serde_json::json!({
            "allow_pcie_takeover": is_pcie,
            "allow_experimental_tier3": allow_tier3,
        });
        match self.rpc_enable_airdrop(params).await {
            Ok(status) => Ok(PowerEventOutcome {
                event,
                pcie_released: false,
                usb_released: false,
                resume_after_wake: false,
                pcie_restored: status.state == RadioLifecycleState::RunningPcie,
                usb_restored: status.state == RadioLifecycleState::RunningUsb,
                restore_report: None,
            }),
            Err(err) => {
                // Preserve retry eligibility for a follow-up PBT_APMRESUMESUSPEND when
                // PBT_APMRESUMEAUTOMATIC fires before PnP finishes enumerating the adapter.
                if let Ok(mut guard) = self.lock_inner()
                    && !guard.shutdown_requested
                {
                    if guard.state_machine.state() == RadioLifecycleState::Unsupported {
                        let _ = self.transition_locked(
                            &mut guard,
                            RadioLifecycleState::Idle,
                            format!(
                                "deferring {label} restore after transient early-wake PnP miss"
                            ),
                        );
                    }
                    if guard.state_machine.state() == RadioLifecycleState::Idle {
                        if is_pcie {
                            guard.resume_after_wake = true;
                        } else {
                            guard.resume_usb_after_wake = true;
                        }
                    }
                }
                Err(err)
            }
        }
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
            active_transfer_count: guard.pending_offers.len()
                + guard.active_incoming_transfers.len()
                + guard.active_outbound_cancels.len(),
            crash_marker_present: self.restorer.marker_store().exists(),
            startup_recovery: guard.startup_recovery.clone(),
            receive_dir: Some(guard.receive_dir.clone()),
            log_file_path: self.config.log_file_path.clone(),
            device_name: guard.device_name.clone(),
            auto_release_enabled: guard.auto_release_enabled,
            auto_release_idle_secs: guard.auto_release_idle_secs,
            auto_accept_own_devices: guard.auto_accept_own_devices,
        })
    }

    /// Registers or updates a discovered peer (used by mDNS/AWDL discovery and tests).
    pub fn upsert_peer(&self, peer: PeerInfo) -> Result<()> {
        self.upsert_discovered_peer(peer, None)
    }

    /// Registers or updates a discovered AirDrop peer together with its optional TXT `flags`,
    /// unifying mDNS instance IDs and direct AWDL MAC probes onto one canonical IPv6-backed
    /// entry while maintaining stable alias mappings so `BrowseEvent::Lost` and `SendFiles`
    /// never suffer peer_id clobbering.
    pub fn upsert_discovered_peer(&self, mut peer: PeerInfo, flags: Option<u32>) -> Result<()> {
        let mut guard = self.lock_inner()?;
        let new_parsed = peer.address.parse::<SocketAddrV6>().ok();
        let new_ip = new_parsed.map(|a| *a.ip());
        let incoming_is_mac = is_mac_peer_id(&peer.peer_id);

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
            let existing_peer_id = guard.peers[idx].peer_id.clone();
            let existing_address = guard.peers[idx].address.clone();
            if let Some(ip) = new_ip.or_else(|| {
                existing_address
                    .parse::<SocketAddrV6>()
                    .ok()
                    .map(|a| *a.ip())
            }) {
                guard.peer_aliases.insert(existing_peer_id.clone(), ip);
                guard.peer_aliases.insert(peer.peer_id.clone(), ip);
            }
            // Do not let an AWDL MAC probe overwrite an authoritative mDNS peer_id or non-8770 port.
            if incoming_is_mac && !is_mac_peer_id(&existing_peer_id) {
                peer.peer_id = existing_peer_id;
                let existing_port = existing_address
                    .parse::<SocketAddrV6>()
                    .ok()
                    .map(|a| a.port());
                let incoming_port = new_parsed.map(|a| a.port());
                if existing_port.is_some_and(|p| p != 8770) && incoming_port == Some(8770) {
                    peer.address = existing_address;
                }
            }
            if let Some(f) = flags
                && f != 0
            {
                guard.peer_flags.insert(peer.address.clone(), f);
            }
            if guard.peers[idx] == peer {
                false
            } else {
                guard.peers[idx] = peer;
                true
            }
        } else {
            if let Some(ip) = new_ip {
                guard.peer_aliases.insert(peer.peer_id.clone(), ip);
            }
            if let Some(f) = flags
                && f != 0
            {
                guard.peer_flags.insert(peer.address.clone(), f);
            }
            guard.peers.push(peer);
            true
        };
        if changed {
            let snapshot = guard.peers.clone();
            self.record_event_locked(&mut guard, ServiceEvent::PeersUpdated { peers: snapshot });
        }
        Ok(())
    }

    fn remove_peers_where(
        &self,
        guard_ip: Option<Ipv6Addr>,
        mut predicate: impl FnMut(&PeerInfo) -> bool,
    ) -> Result<()> {
        let mut guard = self.lock_inner()?;
        if guard_ip.is_some_and(|ip| guard.active_outbound_ips.get(&ip).copied().unwrap_or(0) > 0) {
            return Ok(());
        }
        let before = guard.peers.len();
        let mut removed_addrs = Vec::new();
        let mut removed_ips = Vec::new();
        guard.peers.retain(|p| {
            let remove = predicate(p);
            if remove {
                removed_addrs.push(p.address.clone());
                if let Ok(a) = p.address.parse::<SocketAddrV6>() {
                    removed_ips.push(*a.ip());
                }
            }
            !remove
        });
        for addr in removed_addrs {
            guard.peer_flags.remove(&addr);
        }
        if !removed_ips.is_empty() {
            guard.peer_aliases.retain(|_, ip| !removed_ips.contains(ip));
        }
        if guard.peers.len() != before {
            let snapshot = guard.peers.clone();
            self.record_event_locked(&mut guard, ServiceEvent::PeersUpdated { peers: snapshot });
        }
        Ok(())
    }

    /// Removes a peer that withdrew or expired from mDNS/AWDL discovery (resolving aliases).
    pub fn remove_peer(&self, peer_id: &str) -> Result<()> {
        let alias_ip = self
            .lock_inner()
            .ok()
            .and_then(|g| g.peer_aliases.get(peer_id).copied());
        self.remove_peers_where(None, |p| {
            p.peer_id == peer_id
                || alias_ip.is_some_and(|ip| {
                    p.address
                        .parse::<SocketAddrV6>()
                        .ok()
                        .is_some_and(|a| *a.ip() == ip)
                })
        })
    }

    /// Removes any discovered peer matching `target_ip` (used when an AWDL peer goes offline),
    /// refusing to delist if an outbound transfer to `target_ip` is currently active.
    #[cfg(windows)]
    fn remove_peer_by_ip(&self, target_ip: Ipv6Addr) -> Result<()> {
        self.remove_peers_where(Some(target_ip), |p| {
            p.address
                .parse::<SocketAddrV6>()
                .ok()
                .is_some_and(|a| *a.ip() == target_ip)
        })
    }

    /// Atomically removes `peer_id` (or its aliased IP entry) only if no outbound transfer to
    /// `target_ip` is active.
    #[cfg(windows)]
    fn remove_peer_if_no_active_outbound(&self, peer_id: &str, target_ip: Ipv6Addr) -> Result<()> {
        self.remove_peers_where(Some(target_ip), |p| {
            p.peer_id == peer_id
                || p.address
                    .parse::<SocketAddrV6>()
                    .ok()
                    .is_some_and(|a| *a.ip() == target_ip)
        })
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

    /// Looks up the current socket address string for `peer_id` (or alias), if listed.
    #[cfg(windows)]
    fn peer_address_by_id(&self, peer_id: &str) -> Option<String> {
        self.lock_inner().ok().and_then(|guard| {
            let alias_ip = guard.peer_aliases.get(peer_id).copied();
            guard
                .peers
                .iter()
                .find(|p| {
                    p.peer_id == peer_id
                        || alias_ip.is_some_and(|ip| {
                            p.address
                                .parse::<SocketAddrV6>()
                                .ok()
                                .is_some_and(|a| *a.ip() == ip)
                        })
                })
                .map(|p| p.address.clone())
        })
    }

    /// Looks up the known AirDrop TCP port for a discovered peer IP, if already listed via mDNS.
    #[cfg(windows)]
    fn peer_port_by_ip(&self, target_ip: Ipv6Addr) -> Option<u16> {
        self.lock_inner().ok().and_then(|guard| {
            guard
                .peers
                .iter()
                .filter_map(|p| p.address.parse::<SocketAddrV6>().ok())
                .find(|a| *a.ip() == target_ip)
                .map(|a| a.port())
        })
    }

    /// Returns the number of currently pending/active AirDrop transfers (used by the M4
    /// auto-updater's idle-only install guard).
    pub fn active_transfer_count(&self) -> Result<usize> {
        let guard = self.lock_inner()?;
        Ok(guard.pending_offers.len()
            + guard.active_incoming_transfers.len()
            + guard.active_outbound_cancels.len())
    }

    /// Returns the non-secret Apple ID / Contacts Only [`IdentityStatus`].
    pub fn identity_status(&self) -> Result<IdentityStatus> {
        self.identity_status_for_caller(&CallerIdentity::default())
    }

    /// Signs in using already-exchanged short-lived Apple ID session material (zero plaintext
    /// passwords), persists it via [`SecretStore`], and returns the resulting [`IdentityStatus`].
    pub fn sign_in_identity(&self, input: VerifiedSessionInput) -> Result<IdentityStatus> {
        let auto_accept = input.auto_accept_own_devices;
        let persisted_settings = {
            let mut guard = self.lock_inner()?;
            let status = guard.identity.sign_in_with_session(input)?;
            guard.auto_accept_own_devices = auto_accept;
            if identity_is_active(&guard.identity) {
                guard
                    .visibility
                    .set_fallback_mode(FallbackVisibility::ContactsOnly);
            }
            guard.sync_outbound_identity_to_engine();
            guard.refresh_ble_advert();
            (status, guard.persisted_settings())
        };
        let _ = save_persisted_settings(&self.config.settings_path, &persisted_settings.1);
        Ok(persisted_settings.0)
    }

    /// Signs out of Apple ID, securely wiping persisted encrypted session blobs and zeroizing
    /// in-memory key material.
    pub fn sign_out_identity(&self) -> Result<SignOutIdentityResult> {
        self.sign_out_identity_for_caller(&CallerIdentity::default())
    }

    /// Evaluates an incoming peer's cryptographic [`PeerIdentityClaim`] against the current
    /// visibility mode (`Off` / `ContactsOnly` / `Everyone`) and the active Apple ID session.
    ///
    /// Display names alone are NEVER trusted for `ContactsOnly` or own-device auto-accept.
    pub fn evaluate_incoming_peer(&self, claim: &PeerIdentityClaim) -> Result<AccessDecision> {
        let mut guard = self.lock_inner()?;
        Ok(self.evaluate_incoming_peer_locked(&mut guard, claim))
    }

    /// Executes a full cleanup and marks shutdown requested (called by RPC `Shutdown` or SCM stop).
    pub async fn request_shutdown(self: &Arc<Self>) -> Result<Option<RestoreReport>> {
        let needs_cleanup = {
            let mut guard = self.lock_inner()?;
            guard.shutdown_requested = true;
            guard.resume_after_wake = false;
            guard.resume_usb_after_wake = false;
            guard.auto_released_pcie = false;
            guard.last_pcie_tier3 = false;
            guard.auto_release_peer_cache.clear();
            let running = guard.state_machine.state().is_running()
                || guard.airdrop_engine.is_some()
                || guard.awdl_node.is_some()
                || self.restorer.marker_store().exists();
            self.stop_dataplane_locked(&mut guard);
            running
        };

        let report = if needs_cleanup {
            let report = self.restore_wifi_async(RestoreTrigger::Shutdown).await?;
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

        match method {
            RpcMethod::GetStatus => into_rpc_resp(id, self.status()),
            RpcMethod::RunDiagnostics => {
                into_rpc_resp(id, self.rpc_run_diagnostics(request.params).await)
            }
            RpcMethod::ExportRedactedDiagnostics => into_rpc_resp(
                id,
                self.rpc_export_redacted_diagnostics(request.params).await,
            ),
            RpcMethod::SetVisibility => {
                into_rpc_resp(id, self.rpc_set_visibility(request.params).await)
            }
            RpcMethod::EnableAirDrop => {
                into_rpc_resp(id, self.rpc_enable_airdrop(request.params).await)
            }
            RpcMethod::DisableAirDrop => into_rpc_resp(id, self.rpc_disable_airdrop().await),
            RpcMethod::ListPeers => into_rpc_resp(id, self.rpc_list_peers()),
            RpcMethod::ListPendingTransfers => into_rpc_resp(id, self.rpc_list_pending_transfers()),
            RpcMethod::WaitEvents => into_rpc_resp(id, self.rpc_wait_events(request.params).await),
            RpcMethod::AcceptTransfer => into_rpc_resp(
                id,
                self.rpc_transfer_decision(request.params, TransferDecision::Accept),
            ),
            RpcMethod::DeclineTransfer => into_rpc_resp(
                id,
                self.rpc_transfer_decision(request.params, TransferDecision::Decline),
            ),
            RpcMethod::CancelTransfer => into_rpc_resp(
                id,
                self.rpc_transfer_decision(request.params, TransferDecision::Cancel),
            ),
            RpcMethod::SendFiles => {
                into_rpc_resp(id, self.rpc_send_files(request.params, &caller).await)
            }
            RpcMethod::SetReceiveDirectory => {
                into_rpc_resp(id, self.rpc_set_receive_directory(request.params, &caller))
            }
            RpcMethod::RestoreWifi => into_rpc_resp(
                id,
                self.restore_wifi_async(RestoreTrigger::ManualRequest).await,
            ),
            RpcMethod::Shutdown => into_rpc_resp(
                id,
                self.request_shutdown()
                    .await
                    .map(|r| serde_json::json!({ "shutting_down": true, "restore_report": r })),
            ),
            RpcMethod::GetIdentityStatus => {
                into_rpc_resp(id, self.identity_status_for_caller(&caller))
            }
            RpcMethod::SignOutIdentity => {
                into_rpc_resp(id, self.sign_out_identity_for_caller(&caller))
            }
            RpcMethod::SetDeviceName => {
                into_rpc_resp(id, self.rpc_set_device_name(request.params).await)
            }
            RpcMethod::SendUrls => into_rpc_resp(id, self.rpc_send_urls(request.params).await),
            RpcMethod::SetAutoReleasePolicy => {
                into_rpc_resp(id, self.rpc_set_auto_release_policy(request.params))
            }
            RpcMethod::SignInIdentity => {
                into_rpc_resp(id, self.rpc_sign_in_identity(request.params, &caller))
            }
            RpcMethod::ListContacts => into_rpc_resp(id, self.rpc_list_contacts(&caller)),
            RpcMethod::AddContact => {
                into_rpc_resp(id, self.rpc_add_contact(request.params, &caller))
            }
            RpcMethod::RemoveContact => {
                into_rpc_resp(id, self.rpc_remove_contact(request.params, &caller))
            }
            RpcMethod::RegisterOwnDevice => {
                into_rpc_resp(id, self.rpc_register_own_device(request.params, &caller))
            }
            RpcMethod::RemoveOwnDevice => {
                into_rpc_resp(id, self.rpc_remove_own_device(request.params, &caller))
            }
            RpcMethod::SetAutoAcceptOwnDevices => into_rpc_resp(
                id,
                self.rpc_set_auto_accept_own_devices(request.params, &caller),
            ),
            RpcMethod::StartBluetoothService => {
                into_rpc_resp(id, self.rpc_start_bluetooth_service(request.params).await)
            }
        }
    }

    fn switch_identity_for_caller_locked(
        guard: &mut RuntimeInner,
        caller: &CallerIdentity,
    ) -> Result<()> {
        if let Some(sid) = caller.sid.as_deref() {
            let target_key = session_key_for_user_sid(sid)?;
            if guard.identity.secret_key() != target_key {
                let _ = guard.identity.switch_user_sid(sid)?;
                if guard.identity.account_dsid().is_some()
                    && guard.identity.auto_accept_own_devices() != guard.auto_accept_own_devices
                {
                    let _ = guard
                        .identity
                        .set_auto_accept_own_devices(guard.auto_accept_own_devices);
                }
                guard.sync_outbound_identity_to_engine();
            }
        }
        Ok(())
    }

    fn identity_status_for_caller(&self, caller: &CallerIdentity) -> Result<IdentityStatus> {
        let mut persist_after = None;
        let result = {
            let mut guard = self.lock_inner()?;
            if let Some(sid) = caller.sid.as_deref() {
                let target_key = session_key_for_user_sid(sid)?;
                if guard.identity.secret_key() == target_key {
                    Ok(guard.identity.status(unix_now()))
                } else {
                    // Read-only probe for a different Windows SID MUST NOT clobber the active
                    // interactive user's in-memory session or BLE contact hashes (`SC-09`).
                    let mut probe =
                        IdentityManager::for_user_sid(guard.identity.secret_store().clone(), sid)?;
                    let status = probe.load_session_recovering()?;
                    if guard.identity.status(unix_now()) == IdentityStatus::SignedOut
                        && guard.last_identity_sid.is_none()
                        && status != IdentityStatus::SignedOut
                    {
                        // Migrate/adopt the first active user session when no user is currently active.
                        let auto_accept = guard.auto_accept_own_devices;
                        guard.identity = probe;
                        if guard.identity.account_dsid().is_some()
                            && guard.identity.auto_accept_own_devices() != auto_accept
                        {
                            let _ = guard.identity.set_auto_accept_own_devices(auto_accept);
                        }
                        guard.last_identity_sid = Some(sid.to_string());
                        if identity_is_active(&guard.identity) {
                            guard
                                .visibility
                                .set_fallback_mode(FallbackVisibility::ContactsOnly);
                        }
                        guard.sync_outbound_identity_to_engine();
                        guard.refresh_ble_advert();
                        persist_after = Some(guard.persisted_settings());
                    }
                    Ok(status)
                }
            } else {
                Ok(guard.identity.status(unix_now()))
            }
        };
        if let Some(settings) = persist_after {
            let _ = save_persisted_settings(&self.config.settings_path, &settings);
        }
        result
    }

    fn sign_out_identity_for_caller(
        &self,
        caller: &CallerIdentity,
    ) -> Result<SignOutIdentityResult> {
        let mut persist_after = None;
        let out = {
            let mut guard = self.lock_inner()?;
            let signing_out_other_sid = match caller.sid.as_deref() {
                Some(sid) => {
                    let target_key = session_key_for_user_sid(sid)?;
                    if guard.identity.secret_key() != target_key
                        && guard.identity.status(unix_now()) != IdentityStatus::SignedOut
                    {
                        Some(sid)
                    } else {
                        if guard.identity.secret_key() != target_key {
                            let _ = guard.identity.switch_user_sid(sid);
                        }
                        None
                    }
                }
                None => None,
            };

            if let Some(other_sid) = signing_out_other_sid {
                // Wipe only the requesting user's stored session without touching the active user.
                let mut temp = IdentityManager::for_user_sid(
                    guard.identity.secret_store().clone(),
                    other_sid,
                )?;
                temp.sign_out()?;
                SignOutIdentityResult {
                    signed_out: true,
                    status: IdentityStatus::SignedOut,
                }
            } else {
                guard.identity.sign_out()?;
                if caller.sid.is_none()
                    || guard.last_identity_sid.as_deref() == caller.sid.as_deref()
                {
                    guard.last_identity_sid = None;
                    persist_after = Some(guard.persisted_settings());
                }
                guard
                    .visibility
                    .set_fallback_mode(self.config.fallback_visibility);
                if guard.visibility.mode() == ServiceVisibilityMode::ContactsOnly
                    && !guard.identity.has_local_contacts()
                {
                    let now = Instant::now();
                    let tr = guard.visibility.set_mode(
                        ServiceVisibilityMode::Off,
                        None,
                        now,
                        SystemTime::now(),
                    );
                    if let Some(engine) = guard.airdrop_engine.as_ref() {
                        engine.set_visibility(guard.visibility.to_core_visibility());
                    }
                    self.record_event_locked(
                        &mut guard,
                        ServiceEvent::VisibilityChanged {
                            mode: tr.mode,
                            expires_at_unix_ms: tr.expires_at_unix_ms,
                            reason: "identity_signed_out".to_string(),
                        },
                    );
                }
                guard.sync_outbound_identity_to_engine();
                guard.refresh_ble_advert();
                SignOutIdentityResult {
                    signed_out: true,
                    status: guard.identity.status(unix_now()),
                }
            }
        };
        if let Some(settings) = persist_after {
            let _ = save_persisted_settings(&self.config.settings_path, &settings);
        }
        Ok(out)
    }

    fn rpc_set_auto_accept_own_devices(
        &self,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<SetAutoAcceptOwnDevicesResult> {
        let parsed: SetAutoAcceptOwnDevicesParams =
            parse_params(params, "SetAutoAcceptOwnDevices")?;
        let persisted_settings = {
            let mut guard = self.lock_inner()?;
            Self::switch_identity_for_caller_locked(&mut guard, caller)?;
            guard.auto_accept_own_devices = parsed.enabled;
            if guard.identity.account_dsid().is_some() {
                guard.identity.set_auto_accept_own_devices(parsed.enabled)?;
            }
            guard.persisted_settings()
        };
        save_persisted_settings(&self.config.settings_path, &persisted_settings)?;
        Ok(SetAutoAcceptOwnDevicesResult {
            auto_accept_own_devices: parsed.enabled,
        })
    }

    fn rpc_sign_in_identity(
        &self,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<IdentityStatus> {
        if let Some(obj) = params.as_object() {
            for forbidden in ["password", "passwd", "plaintext_password"] {
                if obj.contains_key(forbidden) {
                    return Err(invalid_params(
                        "plaintext passwords are strictly forbidden; supply only short-lived session_token and PEM cert/key",
                    ));
                }
            }
        }
        let parsed: SignInIdentityParams = parse_params(params, "SignInIdentity")?;
        let sender_record_cms = match parsed.sender_record_b64.as_deref().map(str::trim) {
            Some(b64) if !b64.is_empty() => Some(decode_base64(b64).map_err(|e| {
                invalid_params(format!("invalid sender_record_b64 base64 payload: {e}"))
            })?),
            _ => None,
        };
        let token_bytes = Zeroizing::new(parsed.session_token.into_bytes());
        let key_bytes = Zeroizing::new(parsed.private_key_pem.into_bytes());
        let cert_bytes = parsed.cert_pem.into_bytes();

        let cert_der = parse_pem_or_der_certificate(&cert_bytes)?;
        let cert_fp = cert_sha256_fingerprint(&cert_der);
        let account_dsid = parsed
            .account_dsid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("cert-{}", &cert_fp.to_hex()[..16]));

        let default_cc = resolve_default_country_code(
            parsed.default_country_code.as_deref(),
            self.config.locale,
        );
        let mut self_identifiers = Vec::new();
        for ident in &parsed.self_identifiers {
            if let Ok(h) = ContactHash::from_email(ident) {
                self_identifiers.push(h);
            } else if let Ok(h) = ContactHash::from_phone(ident, Some(default_cc)) {
                self_identifiers.push(h);
            } else {
                return Err(invalid_params(format!(
                    "invalid self_identifier '{ident}': must be a valid email or E.164 phone number"
                )));
            }
        }
        if self_identifiers.is_empty() {
            if let Ok(h) = ContactHash::from_email(&parsed.account_hint) {
                self_identifiers.push(h);
            } else if let Ok(h) = ContactHash::from_phone(&parsed.account_hint, Some(default_cc)) {
                self_identifiers.push(h);
            }
        }

        let now = unix_now();
        let issued_at_unix = now.min(parsed.expires_at_unix.saturating_sub(1));

        let (status, persisted_settings) = {
            let mut guard = self.lock_inner()?;
            if let Some(sid) = caller.sid.as_deref() {
                // Validate SID syntax first; tolerate unreadable/corrupt prior `.dpapi` blobs
                // during SignInIdentity so users can always recover by signing in again (`SC-09` / `CI-13`).
                if let Err(err) = guard.identity.switch_user_sid(sid) {
                    tracing::warn!(
                        sid = %sid,
                        "prior persisted identity session could not be loaded during SignInIdentity; selecting SID cleanly for fresh overwrite: {err}"
                    );
                    guard.identity.select_user_sid_for_sign_in(sid)?;
                }
            }
            let (existing_book, existing_sender_record) =
                if guard.identity.account_dsid() == Some(account_dsid.as_str()) {
                    (
                        guard.identity.contact_book().cloned().unwrap_or_default(),
                        guard
                            .identity
                            .identity_sender_record()
                            .map(ToOwned::to_owned),
                    )
                } else {
                    (ContactBook::new(), None)
                };

            let effective_auto_accept =
                parsed.auto_accept_own_devices || guard.auto_accept_own_devices;
            let input = VerifiedSessionInput {
                account_dsid,
                account_hint: parsed.account_hint,
                session_token: token_bytes,
                identity_cert: cert_bytes,
                identity_key: key_bytes,
                self_identifiers,
                issued_at_unix,
                expires_at_unix: parsed.expires_at_unix,
                contact_book: existing_book,
                auto_accept_own_devices: effective_auto_accept,
            };
            let status = guard.identity.sign_in_with_session(input)?;
            if let Some(record) = sender_record_cms.or(existing_sender_record) {
                guard.identity.set_identity_sender_record(Some(record))?;
            }
            guard.auto_accept_own_devices = effective_auto_accept;
            if let Some(sid) = caller.sid.as_deref() {
                guard.last_identity_sid = Some(sid.to_string());
            }
            if identity_is_active(&guard.identity) {
                guard
                    .visibility
                    .set_fallback_mode(FallbackVisibility::ContactsOnly);
            }
            guard.sync_outbound_identity_to_engine();
            guard.refresh_ble_advert();
            (status, guard.persisted_settings())
        };
        let _ = save_persisted_settings(&self.config.settings_path, &persisted_settings);
        Ok(status)
    }

    fn rpc_list_contacts(&self, caller: &CallerIdentity) -> Result<ListContactsResult> {
        let guard = self.lock_inner()?;
        if let Some(sid) = caller.sid.as_deref() {
            let target_key = session_key_for_user_sid(sid)?;
            if guard.identity.secret_key() != target_key {
                // Read-only contact listing for a different SID MUST NOT clobber the active
                // user's session (`SC-09`).
                let mut probe =
                    IdentityManager::for_user_sid(guard.identity.secret_store().clone(), sid)?;
                let _ = probe.load_session_recovering()?;
                return Ok(identity_contacts_to_result(&probe));
            }
        }
        Ok(identity_contacts_to_result(&guard.identity))
    }

    fn rpc_add_contact(
        &self,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<ContactSummary> {
        let parsed: AddContactParams = parse_params(params, "AddContact")?;
        let label = validate_contact_label(&parsed.label)?;
        let fallback_cc = resolve_default_country_code(None, self.config.locale);
        let (hash, kind_str) = match parsed.kind {
            ContactIdentifierKind::Email => (ContactHash::from_email(&parsed.identifier)?, "email"),
            ContactIdentifierKind::Phone => {
                let effective_cc = parsed
                    .default_country_code
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| infer_default_country_code(&parsed.identifier))
                    .unwrap_or(fallback_cc);
                (
                    ContactHash::from_phone(&parsed.identifier, Some(effective_cc))?,
                    "phone",
                )
            }
        };
        let hash_hex = hash.to_hex();
        let ble_short_hash_hex = hash.ble_short_hash().to_hex();
        let entry = TrustedContact::new(hash_hex.clone(), vec![hash])
            .with_redacted_label(label.clone())
            .with_identifier_kind(kind_str);

        let mut guard = self.lock_inner()?;
        Self::switch_identity_for_caller_locked(&mut guard, caller)?;
        guard.identity.upsert_trusted_contact(entry)?;
        guard.refresh_ble_advert();
        Ok(ContactSummary {
            label,
            kind: parsed.kind,
            hash_hex,
            ble_short_hash_hex,
        })
    }

    fn rpc_remove_contact(
        &self,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<RemoveContactResult> {
        let parsed: RemoveContactParams = parse_params(params, "RemoveContact")?;
        let raw_hex = parsed.hash_hex.trim().to_ascii_lowercase();
        let mut guard = self.lock_inner()?;
        Self::switch_identity_for_caller_locked(&mut guard, caller)?;

        let hash = if raw_hex.len() == 64 {
            ContactHash::from_hex(&raw_hex)?
        } else if raw_hex.len() >= 8 && raw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            // Support unambiguous hex prefix matching (`SC-15`) alongside full 64-char SHA-256 hex,
            // covering both signed-in session contacts and standalone local contacts.
            let all_contacts = guard.identity.all_trusted_contacts();
            if guard.identity.contact_book().is_none() && all_contacts.is_empty() {
                return Err(IdentityError::NotSignedIn.into());
            }
            let matches: Vec<ContactHash> = all_contacts
                .into_iter()
                .flat_map(|c| c.identifier_hashes.into_iter())
                .filter(|h| h.to_hex().starts_with(&raw_hex))
                .collect();
            match matches.as_slice() {
                [only] => *only,
                [] => {
                    return Ok(RemoveContactResult {
                        removed: false,
                        hash_hex: raw_hex,
                    });
                }
                _ => {
                    return Err(invalid_params(format!(
                        "contact hash prefix '{raw_hex}' matches {} contacts; supply a longer prefix or full 64-character SHA-256 hex digest",
                        matches.len()
                    )));
                }
            }
        } else {
            return Err(ContactHash::from_hex(&raw_hex).unwrap_err().into());
        };

        let hash_hex = hash.to_hex();
        let mut removed = guard.identity.remove_trusted_contact_by_hash(&hash)?;
        if !removed {
            removed = guard.identity.remove_trusted_contact(&hash_hex)?;
        }
        guard.refresh_ble_advert();
        Ok(RemoveContactResult { removed, hash_hex })
    }

    fn rpc_register_own_device(
        &self,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<OwnDeviceSummary> {
        let parsed: RegisterOwnDeviceParams = parse_params(params, "RegisterOwnDevice")?;
        let device_name = validate_device_name(&parsed.device_name)?;
        let cert_fp = CertFingerprint::from_pem_or_der(parsed.cert_pem.as_bytes())?;

        let mut guard = self.lock_inner()?;
        Self::switch_identity_for_caller_locked(&mut guard, caller)?;
        let dsid = guard
            .identity
            .account_dsid()
            .ok_or(IdentityError::NotSignedIn)?
            .to_string();
        let device = VerifiedOwnDevice::new(dsid, cert_fp, unix_now())
            .with_display_name_hint(device_name.clone());
        guard.identity.register_own_device(device)?;
        Ok(OwnDeviceSummary {
            device_name,
            cert_fingerprint_sha256: cert_fp.to_hex(),
        })
    }

    fn rpc_remove_own_device(
        &self,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<RemoveOwnDeviceResult> {
        let parsed: RemoveOwnDeviceParams = parse_params(params, "RemoveOwnDevice")?;
        let cert_fp = CertFingerprint::from_hex(&parsed.cert_fingerprint_sha256)?;
        let mut guard = self.lock_inner()?;
        Self::switch_identity_for_caller_locked(&mut guard, caller)?;
        let removed = guard.identity.remove_own_device(&cert_fp)?;
        Ok(RemoveOwnDeviceResult {
            removed,
            cert_fingerprint_sha256: cert_fp.to_hex(),
        })
    }

    async fn rpc_set_device_name(
        self: &Arc<Self>,
        params: serde_json::Value,
    ) -> Result<SetDeviceNameResult> {
        let parsed: SetDeviceNameParams = parse_params(params, "SetDeviceName")?;
        let device_name = validate_device_name(&parsed.device_name)?;

        let live_engine = {
            let guard = self.lock_inner()?;
            if guard.airdrop_engine.is_some()
                && (!guard.pending_offers.is_empty() || !guard.active_incoming_transfers.is_empty())
            {
                return Err(invalid_params(
                    "cannot change device name while an incoming AirDrop transfer is active; retry once completed",
                ));
            }
            guard.airdrop_engine.clone()
        };

        if let Some(engine) = live_engine.as_ref()
            && let Err(err) = engine.set_computer_name(device_name.clone()).await
        {
            if !engine.is_receiver_alive() {
                tracing::error!(
                    error = %err,
                    "AirDrop HTTPS receiver failed to rebind and rollback after SetDeviceName; recovering runtime state"
                );
                let is_pcie = self
                    .lock_inner()
                    .ok()
                    .is_some_and(|g| g.state_machine.state() == RadioLifecycleState::RunningPcie);
                if is_pcie {
                    let _ = self.restore_wifi_async(RestoreTrigger::WatchdogFault).await;
                } else if let Ok(mut guard) = self.lock_inner() {
                    self.stop_dataplane_locked(&mut guard);
                    if guard.state_machine.state().is_running() {
                        let _ = self.transition_locked(
                            &mut guard,
                            RadioLifecycleState::Idle,
                            "AirDrop receiver lost during SetDeviceName rebind",
                        );
                    }
                }
            }
            return Err(err.into());
        }

        let persisted_settings = {
            let mut guard = self.lock_inner()?;
            guard.device_name = device_name.clone();
            guard.persisted_settings()
        };

        save_persisted_settings(&self.config.settings_path, &persisted_settings)?;

        if let Some(engine) = live_engine {
            #[cfg(windows)]
            {
                let scope_opt = self.lock_inner().ok().and_then(|g| g.active_scope_id);
                if let Some(scope_id) = scope_opt {
                    let burst = ad_mdns::Burst {
                        count: 2,
                        interval: Duration::from_millis(500),
                        pause: Duration::from_secs(3),
                    };
                    match engine.start_mdns_advertising(scope_id, Some(burst)).await {
                        Ok(()) => {}
                        Err(err) => {
                            tracing::warn!(
                                scope_id,
                                "failed to refresh managed mDNS registration after SetDeviceName: {err}"
                            );
                        }
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = engine;
            }
        }

        Ok(SetDeviceNameResult { device_name })
    }

    fn rpc_set_auto_release_policy(
        &self,
        params: serde_json::Value,
    ) -> Result<AutoReleasePolicyResult> {
        let parsed: SetAutoReleasePolicyParams = parse_params(params, "SetAutoReleasePolicy")?;
        let idle_secs = parsed
            .idle_secs
            .clamp(MIN_AUTO_RELEASE_IDLE_SECS, MAX_AUTO_RELEASE_IDLE_SECS);

        let persisted_settings = {
            let mut guard = self.lock_inner()?;
            guard.auto_release_enabled = parsed.enabled;
            guard.auto_release_idle_secs = idle_secs;
            guard.last_activity_at = Instant::now();
            guard.persisted_settings()
        };
        save_persisted_settings(&self.config.settings_path, &persisted_settings)?;
        self.visibility_wake.notify_one();

        Ok(AutoReleasePolicyResult {
            enabled: parsed.enabled,
            idle_secs,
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
                thumbnail_base64: encode_offer_thumbnail_base64(o.file_icon.as_deref()),
            })
            .collect();
        items.sort_by_key(|i| i.transfer_id);
        Ok(items)
    }

    async fn rpc_wait_events(&self, params: serde_json::Value) -> Result<WaitEventsResult> {
        let parsed: WaitEventsParams = parse_opt_params(params, "WaitEvents")?;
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
        let parsed: SetReceiveDirectoryParams = parse_params(params, "SetReceiveDirectory")?;
        validate_user_owned_path(&parsed.path, caller, true)?;
        if !parsed.path.exists() {
            caller.create_dir_all(&parsed.path)?;
        }
        verify_no_reparse_or_symlink(&parsed.path, &parsed.path)?;
        probe_directory_writable(&parsed.path)?;

        let persisted_settings = {
            let mut guard = self.lock_inner()?;
            if let Some(engine) = guard.airdrop_engine.as_ref() {
                engine.set_receive_dir(parsed.path.clone())?;
            }
            guard.receive_dir = parsed.path.clone();
            guard.persisted_receive_dir = Some(parsed.path.clone());
            guard.persisted_settings()
        };
        save_persisted_settings(&self.config.settings_path, &persisted_settings)?;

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

    async fn rpc_run_diagnostics(&self, params: serde_json::Value) -> Result<DiagnosticsRpcResult> {
        let parsed: RunDiagnosticsParams = parse_opt_params(params, "RunDiagnostics")?;
        let options = EvalOptions {
            allow_builtin_tier2: !parsed.m1_usb_only,
            allow_experimental_tier3: parsed.allow_experimental_tier3,
        };
        let locale = parse_locale(parsed.locale.as_deref(), self.config.locale);
        let report = self.evaluate_diagnostics_async(options).await?;
        let verdict_badge = report.verdict_badge(locale).to_string();
        let guidance = report.guidance(locale);

        {
            let mut guard = self.lock_inner()?;
            // Explicit RunDiagnostics always invalidates the preflight cache so the next
            // EnableAirDrop reflects fresh hardware/BLE state.
            guard.preflight_cache = None;
            guard.last_diagnostic_report = Some(report.clone());
        }

        Ok(DiagnosticsRpcResult {
            report,
            verdict_badge,
            guidance,
        })
    }

    async fn rpc_start_bluetooth_service(
        &self,
        params: serde_json::Value,
    ) -> Result<StartBluetoothServiceResult> {
        let valid_empty = match &params {
            serde_json::Value::Null => true,
            serde_json::Value::Object(map) if map.is_empty() => true,
            _ => false,
        };
        if !valid_empty {
            return Err(ServiceError::InvalidParams {
                reason: "StartBluetoothService accepts no parameters and only manages Windows Bluetooth Support Service (bthserv)"
                    .into(),
            });
        }
        let starter = Arc::clone(&self.bt_service_starter);
        let res = tokio::task::spawn_blocking(move || starter.start_bthserv())
            .await
            .map_err(|err| ServiceError::WindowsService {
                reason: format!("StartBluetoothService worker failed: {err}"),
            })??;
        if res.started
            && let Ok(mut guard) = self.lock_inner()
            && let Some(cache) = guard.preflight_cache.as_mut()
        {
            cache.ble_probed_at = None;
        }
        Ok(res)
    }

    async fn rpc_export_redacted_diagnostics(
        &self,
        params: serde_json::Value,
    ) -> Result<ExportedDiagnosticsResult> {
        let parsed: ExportRedactedDiagnosticsParams =
            parse_opt_params(params, "ExportRedactedDiagnostics")?;
        let locale = parse_locale(parsed.locale.as_deref(), self.config.locale);

        let raw_report = {
            let guard = self.lock_inner()?;
            guard.last_diagnostic_report.clone()
        };
        let raw_report = match raw_report {
            Some(r) => r,
            None => {
                self.evaluate_diagnostics_async(EvalOptions::default())
                    .await?
            }
        };

        let export_root = self.config.diagnostics_export_dir.clone();
        let output_dir = parsed.output_dir;
        tokio::task::spawn_blocking(move || {
            let redacted = redact_report(&raw_report, locale);
            let json = redacted.to_json_pretty()?;
            let markdown = redacted.to_markdown(locale);

            let (written_json_path, written_markdown_path) = if let Some(dir) = output_dir {
                let safe_dir = resolve_confined_export_dir(&export_root, &dir)?;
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
        })
        .await
        .map_err(|e| ServiceError::Watchdog {
            reason: format!("ExportRedactedDiagnostics worker panicked: {e}"),
        })?
    }

    async fn rpc_set_visibility(
        self: &Arc<Self>,
        params: serde_json::Value,
    ) -> Result<VisibilityStatusResult> {
        let parsed: SetVisibilityParams = parse_params(params, "SetVisibility")?;

        // Validate ContactsOnly identity prerequisites BEFORE re-acquiring an auto-released PCIe
        // radio so a rejected SetVisibility call never disrupts the user's OEM Wi-Fi.
        if parsed.mode == ServiceVisibilityMode::ContactsOnly {
            let guard = self.lock_inner()?;
            match guard.identity.status(unix_now()) {
                IdentityStatus::SignedOut => {
                    if !guard.identity.has_local_contacts() {
                        return Err(ServiceError::Identity(IdentityError::NotSignedIn));
                    }
                }
                IdentityStatus::Expired {
                    expires_at_unix, ..
                } => {
                    return Err(ServiceError::Identity(IdentityError::InvalidSession {
                        reason: format!(
                            "Apple ID identity session expired at unix timestamp {expires_at_unix}; sign in again before enabling Contacts Only"
                        ),
                    }));
                }
                IdentityStatus::Active { .. } | IdentityStatus::ExpiringSoon { .. } => {}
            }
        }

        // If PCIe radio was previously auto-released while idle and the user switches
        // visibility back to Everyone or ContactsOnly, seamlessly re-acquire the radio!
        if matches!(
            parsed.mode,
            ServiceVisibilityMode::Everyone | ServiceVisibilityMode::ContactsOnly
        ) {
            self.ensure_radio_for_outbound().await?;
        }

        let requested_duration = parsed.duration_secs.map(Duration::from_secs);
        let (transition, max_timeout) = {
            let mut guard = self.lock_inner()?;
            let now = Instant::now();
            guard.last_activity_at = now;
            let tr =
                guard
                    .visibility
                    .set_mode(parsed.mode, requested_duration, now, SystemTime::now());
            if let Some(engine) = guard.airdrop_engine.as_ref() {
                engine.set_visibility(guard.visibility.to_core_visibility());
            }
            // Start/update BLE wake advertising when discoverable (`Everyone`/`ContactsOnly`),
            // and stop it immediately when `Off` (`SC-10`).
            guard.refresh_ble_advert();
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
        let parsed: EnableAirDropParams = parse_opt_params(params, "EnableAirDrop")?;

        // 1. Transition Idle -> Probing (and detect seamless re-acquire after auto-release).
        //    Do NOT clear `auto_released_pcie` or `resume_after_wake` until step 8 commits so
        //    transient enable failures preserve retry eligibility cleanly.
        let (was_auto_released_pcie, auto_release_allow_tier3) = {
            let mut guard = self.lock_inner()?;
            let was_auto = guard.auto_released_pcie;
            let auto_tier3 = was_auto && guard.last_pcie_tier3;
            if guard.state_machine.state() == RadioLifecycleState::Unsupported {
                guard.preflight_cache = None;
                self.transition_locked(
                    &mut guard,
                    RadioLifecycleState::Idle,
                    "re-probing hardware after Unsupported state",
                )?;
            }
            self.transition_locked(
                &mut guard,
                RadioLifecycleState::Probing,
                "EnableAirDrop requested",
            )?;
            (was_auto, auto_tier3)
        };

        // 2. Hardware preflight gate: attempt fast targeted presence check against cached
        //    validated adapter fingerprint FIRST (skips full DIGCF_ALLCLASSES PnP scan &
        //    synchronous WinRT BLE probe), falling back to full `justdrop-diag` on miss.
        let mut policy = self.config.preflight_policy;
        if parsed.allow_pcie_takeover || was_auto_released_pcie {
            policy.allow_pcie_takeover = true;
        }
        if parsed.allow_experimental_tier3 || auto_release_allow_tier3 {
            policy.allow_experimental_tier3 = true;
            policy.allow_pcie_takeover = true;
        }
        let eval_opts = EvalOptions {
            allow_builtin_tier2: policy.allow_pcie_takeover,
            allow_experimental_tier3: policy.allow_experimental_tier3,
        };

        let cached_candidate = if !policy.reject_on_virtual_conflict {
            let guard = self.lock_inner()?;
            guard
                .preflight_cache
                .as_ref()
                .filter(|c| c.satisfies(policy))
                .cloned()
        } else {
            None
        };

        let mut need_async_ble_refresh = false;
        let fast_hit = if let Some(cached) = cached_candidate {
            let probe = Arc::clone(&self.probe);
            let hwid = cached.fingerprint.hardware_id.clone();
            let is_pcie = cached.fingerprint.mode == RadioTakeoverKind::Pcie;
            let present = tokio::task::spawn_blocking(move || {
                probe.fast_check_adapter_present(&hwid, is_pcie)
            })
            .await
            .ok()
            .flatten();
            if present == Some(true) {
                need_async_ble_refresh = cached
                    .ble_probed_at
                    .is_none_or(|t| t.elapsed() >= BLE_PREFLIGHT_CACHE_TTL);
                let kind = cached.fingerprint.mode;
                let target_state = match kind {
                    RadioTakeoverKind::Usb => RadioLifecycleState::RunningUsb,
                    RadioTakeoverKind::Pcie => RadioLifecycleState::RunningPcie,
                };
                tracing::info!(
                    hardware_id = %cached.fingerprint.hardware_id,
                    mode = ?kind,
                    ble_refresh_async = need_async_ble_refresh,
                    "preflight fast-path cache hit; skipped full hardware/WinRT probe"
                );
                Some((kind, target_state, cached.to_radio_info()))
            } else {
                // Hardware presence changed or probe does not support fast presence check;
                // invalidate cache and perform full diagnostics below.
                let persist_cleared = {
                    let mut guard = self.lock_inner()?;
                    guard.preflight_cache = None;
                    if present == Some(false) && guard.persisted_cached_adapter.take().is_some() {
                        Some(guard.persisted_settings())
                    } else {
                        None
                    }
                };
                if let Some(settings) = persist_cleared {
                    self.persist_settings_async(settings);
                }
                None
            }
        } else {
            None
        };

        let (takeover_kind, target_state, radio_info) = if let Some(hit) = fast_hit {
            hit
        } else {
            let report = match self.evaluate_diagnostics_async(eval_opts).await {
                Ok(r) => r,
                Err(err) => {
                    let mut guard = self.lock_inner()?;
                    guard.preflight_cache = None;
                    self.transition_locked(
                        &mut guard,
                        RadioLifecycleState::Idle,
                        format!("diagnostics probe failed: {err}"),
                    )?;
                    return Err(err);
                }
            };

            let (decision, settings_to_persist) = {
                let mut guard = self.lock_inner()?;
                guard.last_diagnostic_report = Some(report.clone());
                match guard.state_machine.apply_preflight(&report, policy) {
                    Ok(d) => {
                        let maybe_persist = match &d {
                            PreflightDecision::AllowUsb(info)
                            | PreflightDecision::AllowPcie(info) => {
                                let mode = if matches!(d, PreflightDecision::AllowPcie(_)) {
                                    RadioTakeoverKind::Pcie
                                } else {
                                    RadioTakeoverKind::Usb
                                };
                                let default_tier = if mode == RadioTakeoverKind::Pcie {
                                    justdrop_diag::SupportTier::Tier2
                                } else {
                                    justdrop_diag::SupportTier::Tier1
                                };
                                let tier = report
                                    .adapters
                                    .iter()
                                    .find(|a| {
                                        a.hardware_id_display
                                            .eq_ignore_ascii_case(&info.hardware_id)
                                    })
                                    .map(|a| a.tier)
                                    .unwrap_or(default_tier);
                                let fp = PersistedAdapterFingerprint {
                                    mode,
                                    adapter_name: info.adapter_name.clone(),
                                    chipset: info.chipset.clone(),
                                    hardware_id: info.hardware_id.clone(),
                                    tier,
                                    receive_only: info.receive_only,
                                    os_build: report.os.build,
                                };
                                guard.preflight_cache = Some(CachedPreflight {
                                    fingerprint: fp.clone(),
                                    ble_probed_at: Some(Instant::now()),
                                });
                                if guard.persisted_cached_adapter.as_ref() != Some(&fp) {
                                    guard.persisted_cached_adapter = Some(fp);
                                    Some(guard.persisted_settings())
                                } else {
                                    None
                                }
                            }
                            PreflightDecision::Reject { .. } => None,
                        };
                        (d, maybe_persist)
                    }
                    Err(err) => {
                        guard.preflight_cache = None;
                        let clear_persist = guard
                            .persisted_cached_adapter
                            .take()
                            .map(|_| guard.persisted_settings());
                        self.record_event_locked(
                            &mut guard,
                            ServiceEvent::StateChanged {
                                from: RadioLifecycleState::Probing,
                                to: RadioLifecycleState::Unsupported,
                                reason: err.to_string(),
                            },
                        );
                        drop(guard);
                        if let Some(settings) = clear_persist {
                            self.persist_settings_async(settings);
                        }
                        return Err(err);
                    }
                }
            };
            if let Some(settings) = settings_to_persist {
                self.persist_settings_async(settings);
            }

            match decision {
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
            }
        };

        // 3a. In real-radio PCIe mode, verify required Realtek rtw89 firmware is present BEFORE
        //     touching the host's Windows Wi-Fi driver or writing a takeover crash marker.
        if self.config.enable_real_radio_dataplane && takeover_kind == RadioTakeoverKind::Pcie {
            let hwid = radio_info.hardware_id.clone();
            let search_dirs = self.config.firmware_search_dirs.clone();
            let fw_res = tokio::task::spawn_blocking(move || {
                verify_pcie_firmware_present(&hwid, &search_dirs)
            })
            .await
            .map_err(|e| ServiceError::Watchdog {
                reason: format!("PCIe firmware check task panicked: {e}"),
            })
            .and_then(|r| r);
            if let Err(e) = fw_res {
                return Err(self
                    .fail_enable_airdrop_async(false, "PCIe firmware preflight check failed", e)
                    .await);
            }
        }

        // 3b. Persist CrashMarker FIRST (before binding regproxy, taking over radio, or touching
        //     firewall rules — zero-brick guarantee on crash/restart).
        let marker = CrashMarker::new(
            takeover_kind,
            &radio_info.adapter_name,
            &radio_info.hardware_id,
            None,
        );
        {
            let restorer = Arc::clone(&self.restorer);
            let marker_to_write = marker.clone();
            let write_res = tokio::task::spawn_blocking(move || {
                restorer.marker_store().write(&marker_to_write)
            })
            .await
            .map_err(|e| ServiceError::Watchdog {
                reason: format!("crash marker write task panicked: {e}"),
            })
            .and_then(|r| r);
            if let Err(e) = write_res {
                return Err(self
                    .fail_enable_airdrop_async(false, "failed to persist crash marker", e)
                    .await);
            }
        }

        // 3c. For built-in PCIe adapters, bind UMDF 2 regproxy AFTER CrashMarker is persisted and
        //     BEFORE spawning justdrop-radio-pcie, opening Wintun, or applying firewall rules.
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
            let bind_report = match bind_res {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(error = %e, "PCIe UMDF 2 regproxy binding failed; rolling back");
                    return Err(self
                        .fail_enable_airdrop_async(
                            true,
                            "failed to bind PCIe adapter to regproxy",
                            e,
                        )
                        .await);
                }
            };
            tracing::info!(
                hardware_id = %bind_report.hardware_id,
                already_bound = bind_report.already_bound,
                method = %bind_report.method,
                detail = %bind_report.detail,
                "PCIe UMDF 2 regproxy binding ready"
            );
        }

        // 4-7. Overlap radio daemon startup/firmware init IN PARALLEL with Wintun `awdl0` open ->
        //      COM `INetFwPolicy2` firewall rules -> `AirDropEngine::start`, keeping all blocking
        //      OS calls off Tokio worker threads so `GetStatus`/`WaitEvents`/`CancelTransfer` stay
        //      responsive throughout bring-up!
        let radio_spawn_fut = {
            let restorer = Arc::clone(&self.restorer);
            let hwid = radio_info.hardware_id.clone();
            let mut marker_with_pid = marker;
            async move {
                tokio::task::spawn_blocking(move || {
                    let pid = restorer
                        .process_controller()
                        .spawn_radio(takeover_kind, &hwid)?;
                    if pid.is_some() {
                        marker_with_pid.radio_pid = pid;
                        let _ = restorer.marker_store().write(&marker_with_pid);
                    }
                    Ok::<Option<u32>, ServiceError>(pid)
                })
                .await
                .map_err(|e| ServiceError::Watchdog {
                    reason: format!("radio spawn task panicked: {e}"),
                })?
            }
        };

        let net_and_engine_fut = async {
            #[cfg(windows)]
            let mut live_wintun_netif: Option<justdrop_core::WintunNetif> = None;
            #[cfg(windows)]
            let mut live_scope_id: Option<u32> = None;
            #[cfg(windows)]
            let mut live_mac = owly_awdl::MacAddr([0x02, 0x4A, 0x44, 0x00, 0x00, 0x01]);
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut effective_bind_addr = self.config.airdrop_bind_addr;

            #[cfg(windows)]
            if self.config.enable_real_radio_dataplane {
                let dll_path = self
                    .config
                    .wintun_dll_path
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("wintun.dll"));
                live_mac = owly_awdl::MacAddr(self.awdl_mac());
                let wintun_cfg = justdrop_core::WintunConfig::for_current_arch(dll_path, live_mac);
                let netif = tokio::task::spawn_blocking(move || {
                    justdrop_core::WintunNetif::open(wintun_cfg)
                })
                .await
                .map_err(|e| {
                    (
                        "failed to open Wintun awdl0 adapter",
                        ServiceError::Watchdog {
                            reason: format!("Wintun open task panicked: {e}"),
                        },
                    )
                })?
                .map_err(|e| ("failed to open Wintun awdl0 adapter", ServiceError::from(e)))?;
                let scope = netif.interface_index();
                effective_bind_addr = SocketAddrV6::new(
                    netif.local_ipv6(),
                    justdrop_core::DEFAULT_AIRDROP_PORT,
                    0,
                    scope,
                );
                live_scope_id = Some(scope);
                live_wintun_netif = Some(netif);
            }

            // Install strict awdl0 / fe80::/64 firewall rules (now after `awdl0` exists!).
            {
                let firewall = Arc::clone(&self.firewall);
                let rules = FirewallRuleSpec::justdrop_default_rules();
                tokio::task::spawn_blocking(move || firewall.ensure_rules(&rules))
                    .await
                    .map_err(|e| {
                        (
                            "failed to configure awdl0 firewall",
                            ServiceError::Watchdog {
                                reason: format!("firewall setup task panicked: {e}"),
                            },
                        )
                    })?
                    .map_err(|e| ("failed to configure awdl0 firewall", e))?;
            }

            let started_engine = if self.config.bind_airdrop_engine {
                let (
                    core_vis,
                    active_receive_dir,
                    active_device_name,
                    active_sender_id,
                    is_default_dir,
                    active_outbound_identity,
                ) = {
                    let guard = self
                        .lock_inner()
                        .map_err(|e| ("failed to start AirDropEngine", e))?;
                    (
                        guard.visibility.to_core_visibility(),
                        guard.receive_dir.clone(),
                        guard.device_name.clone(),
                        guard.sender_id.clone(),
                        guard.persisted_receive_dir.is_none(),
                        build_outbound_identity(&guard.identity),
                    )
                };
                if is_default_dir && is_shared_windows_fallback_dir(&active_receive_dir) {
                    let dir_acl = active_receive_dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = ensure_user_writable_receive_dir(&dir_acl);
                    })
                    .await;
                }
                let weak_rt = Arc::downgrade(self);
                let mut engine_cfg =
                    AirDropConfig::new(active_device_name, active_receive_dir, effective_bind_addr)
                        .with_hide_discover_when_off(self.config.hide_discover_when_off)
                        .with_discover_authorizer(justdrop_core::DiscoverAuthorizer::new(
                            move |info| {
                                weak_rt
                                    .upgrade()
                                    .is_some_and(|rt| rt.authorize_contacts_only_discover(info))
                            },
                        ));
                engine_cfg.sender_id = active_sender_id;
                engine_cfg.visibility = core_vis;
                engine_cfg.delegate_contacts_only = true;
                let has_outbound = active_outbound_identity.is_some();
                if let Some(outbound) = active_outbound_identity {
                    engine_cfg = engine_cfg.with_outbound_identity(outbound);
                }
                let started_res = match AirDropEngine::start(
                    engine_cfg.clone(),
                    Arc::clone(&self.motw),
                )
                .await
                {
                    Ok(started) => Ok(started),
                    Err(justdrop_core::CoreError::TlsError { ref reason }) if has_outbound => {
                        tracing::warn!(
                            reason = %reason,
                            "could not start AirDropEngine with persisted Apple ID outbound TLS identity; retrying with anonymous outbound TLS"
                        );
                        let mut fallback_cfg = engine_cfg;
                        fallback_cfg.outbound_identity = None;
                        AirDropEngine::start(fallback_cfg, Arc::clone(&self.motw)).await
                    }
                    Err(err) => Err(err),
                };
                let (engine, engine_rx) = started_res
                    .map_err(|e| ("failed to start AirDropEngine", ServiceError::from(e)))?;
                Some((Arc::new(engine), engine_rx))
            } else {
                None
            };

            #[cfg(windows)]
            {
                Ok::<_, (&'static str, ServiceError)>((
                    started_engine,
                    live_wintun_netif,
                    live_scope_id,
                    live_mac,
                ))
            }
            #[cfg(not(windows))]
            {
                Ok::<_, (&'static str, ServiceError)>(started_engine)
            }
        };

        let (radio_res, net_res) = tokio::join!(radio_spawn_fut, net_and_engine_fut);

        #[cfg(windows)]
        let (started_engine, mut live_wintun_netif, live_scope_id, live_mac) = match net_res {
            Ok(v) => v,
            Err((ctx, e)) => {
                return Err(self.fail_enable_airdrop_async(true, ctx, e).await);
            }
        };
        #[cfg(not(windows))]
        let started_engine = match net_res {
            Ok(v) => v,
            Err((ctx, e)) => {
                return Err(self.fail_enable_airdrop_async(true, ctx, e).await);
            }
        };

        let pid = match radio_res {
            Ok(p) => p,
            Err(e) => {
                if let Some((engine, _)) = started_engine {
                    engine.stop();
                }
                #[cfg(windows)]
                drop(live_wintun_netif);
                return Err(self
                    .fail_enable_airdrop_async(true, "failed to start radio backend", e)
                    .await);
            }
        };
        #[cfg(not(windows))]
        let _ = pid;

        #[cfg(windows)]
        let mut live_mdns_browse: Option<ad_mdns_drv::Browse> = None;
        #[cfg(windows)]
        let mut live_awdl_node: Option<justdrop_core::AwdlNodeHandle> = None;
        #[cfg(windows)]
        let mut live_ral_event_poller: Option<Arc<dyn RalEventPoller>> = None;
        #[cfg(windows)]
        if self.config.enable_real_radio_dataplane {
            if let Some(netif) = live_wintun_netif.take() {
                let radio_id = match takeover_kind {
                    RadioTakeoverKind::Usb => crate::watchdog::DEFAULT_USB_RADIO_ID,
                    RadioTakeoverKind::Pcie => crate::watchdog::DEFAULT_PCIE_RADIO_ID,
                };
                let device_name = self.device_name();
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
                    Ok((handle, poller)) => {
                        live_awdl_node = Some(handle);
                        live_ral_event_poller = Some(poller);
                    }
                    Err(e) => {
                        if let Some((engine, _)) = started_engine {
                            engine.stop();
                        }
                        return Err(self
                            .fail_enable_airdrop_async(
                                true,
                                "failed to connect RAL radio backend or start AWDL node",
                                e,
                            )
                            .await);
                    }
                }
            }
            if let (Some(scope_id), Some((engine, _))) = (live_scope_id, started_engine.as_ref()) {
                let burst = ad_mdns::Burst {
                    count: 2,
                    interval: Duration::from_millis(500),
                    pause: Duration::from_secs(3),
                };
                let (adv_res, browse_res) = tokio::join!(
                    engine.start_mdns_advertising(scope_id, Some(burst)),
                    engine.browse_mdns(scope_id),
                );
                match adv_res {
                    Ok(()) => {
                        tracing::info!(
                            scope_id,
                            "visibility-aware mDNS _airdrop._tcp advertising configured on awdl0"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            "mDNS advertising setup on awdl0 scope {scope_id} failed: {err}"
                        );
                    }
                }
                match browse_res {
                    Ok(browse) => {
                        tracing::info!(scope_id, "mDNS _airdrop._tcp browser started on awdl0");
                        live_mdns_browse = Some(browse);
                    }
                    Err(err) => {
                        tracing::warn!("mDNS browse on awdl0 scope {scope_id} failed: {err}");
                    }
                }
            }
        }

        // 8. Commit transition Probing -> RunningUsb / RunningPcie.
        {
            let mut guard = self.lock_inner()?;
            if let Some((engine, mut engine_rx)) = started_engine {
                let (rx_prog_tx, mut rx_prog_rx) = tokio::sync::mpsc::unbounded_channel();
                engine.set_receive_progress_sender(Some(rx_prog_tx));
                let rt_prog = Arc::clone(self);
                guard.airdrop_rx_progress_task = Some(tokio::spawn(async move {
                    // Throttle incoming TransferProgress events to at most 10 Hz per transfer
                    // (always forwarding first + final chunk) so high-speed receives cannot flood
                    // the 256-entry event_history ring buffer.
                    let mut last_emit: HashMap<u64, Instant> = HashMap::new();
                    while let Some((transfer_id, prog)) = rx_prog_rx.recv().await {
                        let now = Instant::now();
                        let is_final = prog.bytes_transferred >= prog.total_bytes;
                        let due = is_final
                            || last_emit.get(&transfer_id).is_none_or(|prev| {
                                now.saturating_duration_since(*prev) >= OUTBOUND_PROGRESS_INTERVAL
                            });
                        if is_final {
                            last_emit.remove(&transfer_id);
                        } else if due {
                            last_emit.insert(transfer_id, now);
                        }
                        if let Ok(mut g) = rt_prog.lock_inner() {
                            if let Some(active) = g.active_incoming_transfers.get_mut(&transfer_id)
                            {
                                active.last_activity = now;
                            }
                            g.last_activity_at = now;
                            if due {
                                rt_prog.record_event_locked(
                                    &mut g,
                                    ServiceEvent::TransferProgress {
                                        transfer_id,
                                        bytes_transferred: prog.bytes_transferred,
                                        total_bytes: prog.total_bytes,
                                    },
                                );
                            }
                        }
                    }
                }));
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
                guard.active_scope_id = live_scope_id;
                if let (Some(scope_id), Some(browse)) = (live_scope_id, live_mdns_browse.take()) {
                    let rt_browse = Arc::clone(self);
                    guard.mdns_browse_task = Some(tokio::spawn(run_mdns_browse_loop(
                        rt_browse, browse, scope_id,
                    )));
                }
                if let (Some(scope_id), Some(awdl_node)) = (live_scope_id, live_awdl_node.as_ref())
                {
                    // DISC-5: Also probe active AWDL L2 peers directly on Apple AirDrop port 8770
                    // via `/Discover` (iOS often opens :8770 after BLE wake without keeping mDNS alive).
                    let awdl_peers_rx = awdl_node.peers();
                    let rt_probe = Arc::clone(self);
                    guard.awdl_peer_probe_task = Some(tokio::spawn(async move {
                        run_awdl_peer_discover_loop(rt_probe, awdl_peers_rx, scope_id).await;
                    }));
                }
                guard.awdl_node = live_awdl_node;
                guard.ral_event_poller = live_ral_event_poller;
                if self.config.enable_real_radio_dataplane {
                    guard.high_res_timer = Some(HighResTimerGuard::acquire_1ms());
                    if guard.ble_advertiser.is_none() {
                        match justdrop_core::WinRtBleAdvertiser::new() {
                            Ok(ble) => {
                                guard.ble_advertiser = Some(Arc::new(ble));
                            }
                            Err(err) => {
                                tracing::warn!("WinRT BLE advertiser unavailable: {err}");
                            }
                        }
                    }
                }
            }
            let reason = format!(
                "radio active: {} ({})",
                radio_info.chipset, radio_info.hardware_id
            );
            guard.state_machine.set_active_radio(radio_info);
            guard.auto_released_pcie = false;
            guard.resume_after_wake = false;
            guard.resume_usb_after_wake = false;
            let is_pcie = target_state == RadioLifecycleState::RunningPcie;
            guard.last_pcie_tier3 = is_pcie && policy.allow_experimental_tier3;
            guard.last_activity_at = Instant::now();
            self.transition_locked(&mut guard, target_state, reason)?;
            guard.refresh_ble_advert();
        }
        self.visibility_wake.notify_one();

        if need_async_ble_refresh {
            self.spawn_async_ble_refresh();
        }

        self.status()
    }

    async fn rpc_disable_airdrop(self: &Arc<Self>) -> Result<ServiceStatus> {
        let current = {
            let mut guard = self.lock_inner()?;
            guard.auto_released_pcie = false;
            guard.auto_release_peer_cache.clear();
            guard.resume_after_wake = false;
            guard.resume_usb_after_wake = false;
            guard.last_pcie_tier3 = false;
            guard.state_machine.state()
        };

        match current {
            RadioLifecycleState::Idle => self.status(),
            RadioLifecycleState::Restoring => {
                // Allow DisableAirDrop to break out of a stalled/partial Restoring state cleanly.
                let _ = self
                    .finish_restore_wifi_from_restoring_async(RestoreTrigger::ManualRequest)
                    .await;
                self.status()
            }
            RadioLifecycleState::Unsupported => {
                let mut guard = self.lock_inner()?;
                self.transition_locked(
                    &mut guard,
                    RadioLifecycleState::Idle,
                    "user acknowledged unsupported hardware state",
                )?;
                drop(guard);
                self.status()
            }
            RadioLifecycleState::RunningPcie => {
                // PCIe MUST always exit via Restoring -> Idle.
                let _ = self.restore_wifi_async(RestoreTrigger::Shutdown).await?;
                self.status()
            }
            RadioLifecycleState::RunningUsb => {
                // Transition RunningUsb -> Restoring under the runtime lock before releasing
                // the child radio process so the `poll_radio_health` watchdog cannot race
                // into a half-stopped USB session.
                {
                    let mut guard = self.lock_inner()?;
                    self.stop_dataplane_locked(&mut guard);
                    self.transition_locked(
                        &mut guard,
                        RadioLifecycleState::Restoring,
                        "stopping AirDrop USB backend",
                    )?;
                }
                let _ = self
                    .finish_restore_wifi_from_restoring_async(RestoreTrigger::Shutdown)
                    .await?;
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
        let parsed: TransferIdParams = parse_params(params, "transfer")?;
        let mut guard = self.lock_inner()?;
        if matches!(decision, TransferDecision::Cancel) {
            if let Some(cancel_handle) = guard.active_outbound_cancels.remove(&parsed.transfer_id) {
                cancel_handle.trigger();
                guard.last_activity_at = Instant::now();
                drop(guard);
                self.visibility_wake.notify_one();
                return Ok(TransferActionResult {
                    transfer_id: parsed.transfer_id,
                    action: "cancelled".to_string(),
                });
            }
            if let Some(active) = guard.active_incoming_transfers.get(&parsed.transfer_id)
                && !guard
                    .cancelled_incoming_transfers
                    .contains(&parsed.transfer_id)
            {
                active.cancel_flag.store(true, Ordering::Release);
                guard
                    .cancelled_incoming_transfers
                    .insert(parsed.transfer_id);
                let dispatched = guard
                    .airdrop_engine
                    .as_ref()
                    .is_some_and(|eng| eng.cancel_incoming_transfer(parsed.transfer_id));
                if !dispatched {
                    // No active engine slot (e.g. engine stopped or unit-test mock); clear
                    // immediately so active transfer tracking cannot leak.
                    guard.active_incoming_transfers.remove(&parsed.transfer_id);
                    guard.transfer_senders.remove(&parsed.transfer_id);
                }
                guard.last_activity_at = Instant::now();
                self.record_event_locked(
                    &mut guard,
                    ServiceEvent::TransferFailed {
                        transfer_id: parsed.transfer_id,
                        reason: "transfer cancelled by user".to_string(),
                    },
                );
                drop(guard);
                self.visibility_wake.notify_one();
                return Ok(TransferActionResult {
                    transfer_id: parsed.transfer_id,
                    action: "cancelled".to_string(),
                });
            }
        }
        let Some(offer) = guard.pending_offers.remove(&parsed.transfer_id) else {
            return Err(ServiceError::TransferNotFound {
                id: parsed.transfer_id,
            });
        };
        let action = match decision {
            TransferDecision::Accept => {
                guard.active_incoming_transfers.insert(
                    parsed.transfer_id,
                    ActiveIncomingTransfer::new(Instant::now()),
                );
                offer.accept();
                "accepted"
            }
            TransferDecision::Decline => {
                guard.active_incoming_transfers.remove(&parsed.transfer_id);
                guard.transfer_senders.remove(&parsed.transfer_id);
                offer.decline();
                "declined"
            }
            TransferDecision::Cancel => {
                guard.active_incoming_transfers.remove(&parsed.transfer_id);
                guard.transfer_senders.remove(&parsed.transfer_id);
                offer.decline();
                "cancelled"
            }
        };
        guard.last_activity_at = Instant::now();
        drop(guard);
        self.visibility_wake.notify_one();
        Ok(TransferActionResult {
            transfer_id: parsed.transfer_id,
            action: action.to_string(),
        })
    }

    /// Validates outbound target syntax, link-local constraint, and runtime eligibility
    /// BEFORE re-acquiring an auto-released PCIe radio so bad RPC parameters never tear down
    /// host OEM Wi-Fi.
    fn prevalidate_outbound_target(&self, target: &str) -> Result<()> {
        let target_addr = {
            let guard = self.lock_inner()?;
            let can_send = guard.state_machine.state().is_running()
                || (guard.state_machine.state() == RadioLifecycleState::Idle
                    && guard.auto_released_pcie);
            if !can_send {
                return Err(ServiceError::NotRunning {
                    state: guard.state_machine.state().to_string(),
                });
            }
            let alias_ip = guard.peer_aliases.get(target).copied();
            let matched = guard
                .peers
                .iter()
                .find(|p| {
                    p.peer_id == target
                        || p.address == target
                        || alias_ip.is_some_and(|ip| {
                            p.address
                                .parse::<SocketAddrV6>()
                                .ok()
                                .is_some_and(|a| *a.ip() == ip)
                        })
                })
                .map(|p| p.address.clone())
                .or_else(|| {
                    lookup_auto_release_cache(&guard.auto_release_peer_cache, target)
                        .map(|(addr, _)| addr)
                });
            let addr_str = matched.unwrap_or_else(|| target.to_string());
            addr_str.parse::<SocketAddrV6>().map_err(|_| {
                invalid_params(format!(
                    "target '{target}' is neither a known peer_id nor a valid IPv6 SocketAddr"
                ))
            })?
        };
        let ip = *target_addr.ip();
        let allowed_link_local = is_in_fe80_slash_64(ip) && target_addr.scope_id() != 0;
        let allowed_loopback = self.config.allow_loopback_send_target && ip.is_loopback();
        if !allowed_link_local && !allowed_loopback {
            return Err(invalid_params(format!(
                "outbound AirDrop target '{target_addr}' rejected: must be a fe80::/64 link-local address with scope ID"
            )));
        }
        Ok(())
    }

    async fn ensure_radio_for_outbound(self: &Arc<Self>) -> Result<bool> {
        let (should_reacquire, allow_tier3) = {
            let guard = self.lock_inner()?;
            let reacquire = guard.state_machine.state() == RadioLifecycleState::Idle
                && guard.auto_released_pcie;
            (reacquire, guard.last_pcie_tier3)
        };
        if should_reacquire {
            tracing::info!("seamlessly re-acquiring auto-released PCIe radio for AirDrop");
            let params = serde_json::json!({
                "allow_pcie_takeover": true,
                "allow_experimental_tier3": allow_tier3,
            });
            self.rpc_enable_airdrop(params).await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Waits up to `timeout` after a PCIe auto-release re-acquire for `target_ip` to appear in
    /// the live AWDL L2 peer table (`PeerUp`) before dialing TCP/HTTPS (`SC-07`).
    async fn wait_for_awdl_peer_up(&self, target_ip: Ipv6Addr, timeout: Duration) {
        if !is_in_fe80_slash_64(target_ip) {
            return;
        }
        let peers_rx_opt = self
            .inner
            .lock()
            .ok()
            .and_then(|g| g.awdl_node.as_ref().map(|n| n.peers()));
        let Some(mut peers_rx) = peers_rx_opt else {
            return;
        };
        if peers_rx
            .borrow()
            .iter()
            .any(|p| p.mac.link_local() == target_ip)
        {
            return;
        }
        let _ = tokio::time::timeout(timeout, async {
            while peers_rx.changed().await.is_ok() {
                if peers_rx
                    .borrow()
                    .iter()
                    .any(|p| p.mac.link_local() == target_ip)
                {
                    break;
                }
            }
        })
        .await;
    }

    fn resolve_outbound_target(&self, target: &str) -> Result<(SocketAddrV6, Option<u32>)> {
        let (target_addr, cached_receiver_flags) = {
            let guard = self.lock_inner()?;
            if !guard.state_machine.state().is_running() {
                return Err(ServiceError::NotRunning {
                    state: guard.state_machine.state().to_string(),
                });
            }
            let alias_ip = guard.peer_aliases.get(target).copied();
            let matched_live = guard
                .peers
                .iter()
                .find(|p| {
                    p.peer_id == target
                        || p.address == target
                        || alias_ip.is_some_and(|ip| {
                            p.address
                                .parse::<SocketAddrV6>()
                                .ok()
                                .is_some_and(|a| *a.ip() == ip)
                        })
                })
                .map(|p| {
                    let flags = guard.peer_flags.get(&p.address).copied();
                    (p.address.clone(), flags, false)
                });
            let (addr_str, flags, from_auto_cache) = match matched_live {
                Some(found) => found,
                None => match lookup_auto_release_cache(&guard.auto_release_peer_cache, target) {
                    Some((addr, flags)) => (addr, flags, true),
                    None => (
                        target.to_string(),
                        guard.peer_flags.get(target).copied(),
                        false,
                    ),
                },
            };
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut parsed_addr = addr_str.parse::<SocketAddrV6>().map_err(|_| {
                invalid_params(format!(
                    "target '{target}' is neither a known peer_id nor a valid IPv6 SocketAddr"
                ))
            })?;
            // On Windows, re-acquiring Wintun `awdl0` after auto-release assigns a new
            // interface index; rewrite stale cached link-local scope IDs to the active adapter.
            #[cfg(windows)]
            if from_auto_cache {
                parsed_addr = rewrite_link_local_scope_id(parsed_addr, guard.active_scope_id);
            }
            #[cfg(not(windows))]
            let _ = from_auto_cache;
            (parsed_addr, flags)
        };

        // Issue #1: Restrict ALL outbound targets (including discovered peers) strictly to
        // `fe80::/64` with non-zero scope_id (never global routable IPv6 addresses like `2001:db8::1`!).
        let ip = *target_addr.ip();
        let allowed_link_local = is_in_fe80_slash_64(ip) && target_addr.scope_id() != 0;
        let allowed_loopback = self.config.allow_loopback_send_target && ip.is_loopback();
        if !allowed_link_local && !allowed_loopback {
            return Err(invalid_params(format!(
                "outbound AirDrop target '{target_addr}' rejected: must be a fe80::/64 link-local address with scope ID"
            )));
        }
        Ok((target_addr, cached_receiver_flags))
    }

    async fn rpc_send_urls(self: &Arc<Self>, params: serde_json::Value) -> Result<SendFilesResult> {
        let parsed: SendUrlsParams = parse_params(params, "SendUrls")?;
        if parsed.urls.is_empty() {
            return Err(invalid_params("SendUrls requires at least one URL"));
        }
        let limits = ReceiveLimits::default();
        if parsed.urls.len() > limits.max_files {
            return Err(invalid_params(format!(
                "SendUrls exceeds maximum URL count ({})",
                limits.max_files
            )));
        }
        let mut validated_urls = Vec::with_capacity(parsed.urls.len());
        for raw_url in &parsed.urls {
            validated_urls.push(validate_airdrop_url(raw_url)?);
        }
        self.prevalidate_outbound_target(&parsed.target)?;

        let did_reacquire = self.ensure_radio_for_outbound().await?;
        let (target_addr, cached_receiver_flags) = self.resolve_outbound_target(&parsed.target)?;
        if did_reacquire {
            self.wait_for_awdl_peer_up(*target_addr.ip(), Duration::from_secs(5))
                .await;
        }
        let engine = {
            let mut guard = self.lock_inner()?;
            guard.last_activity_at = Instant::now();
            guard
                .airdrop_engine
                .clone()
                .ok_or_else(|| ServiceError::NotRunning {
                    state: "airdrop_engine_disabled".into(),
                })?
        };

        let transfer_id = NEXT_OUTBOUND_TRANSFER_ID.fetch_add(1, Ordering::Relaxed);
        let cancel_handle = OutboundCancelHandle::new();
        let outbound_ip_guard = self.track_active_outbound_ip(*target_addr.ip())?;
        {
            let mut guard = self.lock_inner()?;
            guard
                .active_outbound_cancels
                .insert(transfer_id, cancel_handle.clone());
        }

        let runtime = Arc::clone(self);
        let target_str = target_addr.to_string();
        let display_urls = validated_urls.clone();
        let receiver_flags =
            cached_receiver_flags.unwrap_or(ad_mdns::RECEIVER_FLAGS | ad_mdns::SUPPORTS_DVZIP);

        tokio::spawn(async move {
            let _outbound_ip_guard = outbound_ip_guard;
            let finish = |event: ServiceEvent| {
                if let Ok(mut guard) = runtime.lock_inner() {
                    guard.active_outbound_cancels.remove(&transfer_id);
                    guard.last_activity_at = Instant::now();
                }
                runtime.emit_event(event);
                runtime.visibility_wake.notify_one();
            };

            let res_opt = {
                let send_fut = engine.send_urls(target_addr, validated_urls, receiver_flags);
                tokio::select! {
                    res = send_fut => Some(res),
                    _ = cancel_handle.cancelled() => None,
                }
            };

            let terminal_event = match res_opt {
                None => ServiceEvent::TransferFailed {
                    transfer_id,
                    reason: "transfer cancelled by user".to_string(),
                },
                Some(Ok(SendOutcome::Delivered)) => ServiceEvent::TransferCompleted {
                    transfer_id,
                    committed_paths: display_urls,
                    total_bytes: 0,
                },
                Some(Ok(SendOutcome::Declined)) => ServiceEvent::TransferFailed {
                    transfer_id,
                    reason: "receiver declined the AirDrop offer".to_string(),
                },
                Some(Ok(SendOutcome::Failed(reason))) => ServiceEvent::TransferFailed {
                    transfer_id,
                    reason,
                },
                Some(Ok(SendOutcome::Queued)) => ServiceEvent::TransferCompleted {
                    transfer_id,
                    committed_paths: display_urls,
                    total_bytes: 0,
                },
                Some(Err(err)) => ServiceEvent::TransferFailed {
                    transfer_id,
                    reason: format!("AirDrop URL send failed: {err}"),
                },
            };
            finish(terminal_event);
        });

        Ok(SendFilesResult {
            target: target_str,
            outcome: SendOutcome::Queued,
            transfer_id: Some(transfer_id),
        })
    }

    async fn rpc_send_files(
        self: &Arc<Self>,
        params: serde_json::Value,
        caller: &CallerIdentity,
    ) -> Result<SendFilesResult> {
        let parsed: SendFilesParams = parse_params(params, "SendFiles")?;
        if parsed.paths.is_empty() {
            return Err(invalid_params("SendFiles requires at least one file path"));
        }

        // Validate outbound target AND collect/open all caller files on a blocking worker BEFORE
        // re-acquiring an auto-released PCIe radio so invalid paths never tear down OEM Wi-Fi
        // and blocking filesystem/impersonation I/O never stalls Tokio async workers.
        self.prevalidate_outbound_target(&parsed.target)?;

        let limits = ReceiveLimits::default();
        let paths_to_collect = parsed.paths.clone();
        let caller_for_collect = caller.clone();
        let collected = tokio::task::spawn_blocking(move || {
            collect_send_entries(&paths_to_collect, &caller_for_collect, &limits)
        })
        .await
        .map_err(|e| ServiceError::Watchdog {
            reason: format!("SendFiles collection task panicked: {e}"),
        })??;
        let opened_files = collected.opened_files;
        let top_level_names = collected.top_level_names;
        let required_staging_bytes = collected.total_bytes;

        let staging_base = self
            .config
            .crash_marker_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join(".outbound_staging"))
            .unwrap_or_else(|| std::env::temp_dir().join("justdrop-outbound-staging"));

        // Pre-check available disk space on the outbound staging volume BEFORE tearing down
        // OEM Wi-Fi or copying gigabytes of data.
        if let Some(avail_bytes) = available_disk_space_bytes(&staging_base) {
            check_required_disk_space(required_staging_bytes, avail_bytes)?;
        }

        // Seamless on-demand PCIe re-acquire if previously auto-released while idle.
        let did_reacquire = self.ensure_radio_for_outbound().await?;

        let (target_addr, cached_receiver_flags) = self.resolve_outbound_target(&parsed.target)?;
        let ip = *target_addr.ip();
        if did_reacquire {
            self.wait_for_awdl_peer_up(ip, Duration::from_secs(5)).await;
        }

        let engine = {
            let mut guard = self.lock_inner()?;
            guard.last_activity_at = Instant::now();
            guard
                .airdrop_engine
                .clone()
                .ok_or_else(|| ServiceError::NotRunning {
                    state: "airdrop_engine_disabled".into(),
                })?
        };

        let transfer_id = NEXT_OUTBOUND_TRANSFER_ID.fetch_add(1, Ordering::Relaxed);
        let cancel_handle = OutboundCancelHandle::new();
        let outbound_ip_guard = self.track_active_outbound_ip(ip)?;
        {
            let mut guard = self.lock_inner()?;
            guard
                .active_outbound_cancels
                .insert(transfer_id, cancel_handle.clone());
        }

        let staging_root = staging_base.join(format!("tx-{}-{transfer_id}", self.instance_id));

        let runtime = Arc::clone(self);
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
                    guard.last_activity_at = Instant::now();
                }
                runtime.emit_event(event);
                runtime.visibility_wake.notify_one();
            };

            let stage_cancel = Arc::clone(&cancel_handle.flag);
            let staged_res = tokio::task::spawn_blocking(move || {
                crate::acl::ensure_private_staging_dir(&staging_base)?;
                stage_opened_files_for_send(
                    opened_files,
                    top_level_names,
                    &staging_root,
                    &stage_cancel,
                )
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

            if cancel_handle.is_cancelled() {
                finish(ServiceEvent::TransferFailed {
                    transfer_id,
                    reason: "transfer cancelled by user".to_string(),
                });
                return;
            }

            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<TransferProgress>();
            let prog_rt = Arc::clone(&runtime);
            let prog_task = tokio::spawn(async move {
                // P1.1: Throttle outbound TransferProgress to at most 10 Hz (100 ms) while
                // always forwarding the first update and the final `bytes_transferred >= total_bytes`
                // update so 40+ MB/s uploads do not lock `inner` / flood `event_history` at 640 Hz.
                let mut last_emit: Option<Instant> = None;
                while let Some(p) = rx.recv().await {
                    let now = Instant::now();
                    let due = p.bytes_transferred >= p.total_bytes
                        || last_emit.is_none_or(|prev| {
                            now.saturating_duration_since(prev) >= OUTBOUND_PROGRESS_INTERVAL
                        });
                    if due {
                        last_emit = Some(now);
                        prog_rt.emit_event(ServiceEvent::TransferProgress {
                            transfer_id,
                            bytes_transferred: p.bytes_transferred,
                            total_bytes: p.total_bytes,
                        });
                    }
                }
            });

            // Use the receiver's real mDNS TXT flags when available; otherwise default to
            // `RECEIVER_FLAGS | SUPPORTS_DVZIP` (matching upstream `owly-cli` UP-1b for Apple devices).
            let receiver_flags =
                cached_receiver_flags.unwrap_or(ad_mdns::RECEIVER_FLAGS | ad_mdns::SUPPORTS_DVZIP);
            tracing::info!(
                transfer_id,
                target = %target_addr,
                bytes = total_staged_bytes,
                flags = format_args!("0x{:x}", receiver_flags),
                authenticated_outbound = engine.has_outbound_identity(),
                "starting outbound AirDrop file transfer"
            );
            let res_opt = {
                let send_fut =
                    engine.send_files(target_addr, staged_paths, receiver_flags, Some(tx));
                tokio::select! {
                    res = send_fut => Some(res),
                    _ = cancel_handle.cancelled() => None,
                }
            };
            if res_opt.is_some() {
                let _ = prog_task.await;
            } else {
                prog_task.abort();
            }

            let terminal_event = match res_opt {
                None => {
                    tracing::info!(transfer_id, target = %target_addr, "outbound AirDrop transfer cancelled by user");
                    ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: "transfer cancelled by user".to_string(),
                    }
                }
                Some(Ok(SendOutcome::Delivered)) | Some(Ok(SendOutcome::Queued)) => {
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
                Some(Ok(SendOutcome::Declined)) => {
                    tracing::info!(transfer_id, target = %target_addr, "outbound AirDrop transfer declined by receiver");
                    ServiceEvent::TransferFailed {
                        transfer_id,
                        reason: "receiver declined the AirDrop offer".to_string(),
                    }
                }
                Some(Ok(SendOutcome::Failed(reason))) => {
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

    fn prepare_restore_wifi_locked(&self, trigger: RestoreTrigger) -> Result<()> {
        let mut guard = self.lock_inner()?;
        guard.resume_after_wake = false;
        guard.resume_usb_after_wake = false;
        guard.auto_released_pcie = false;
        self.stop_dataplane_locked(&mut guard);
        match guard.state_machine.state() {
            RadioLifecycleState::Unsupported => {
                self.transition_locked(
                    &mut guard,
                    RadioLifecycleState::Idle,
                    "resetting Unsupported before RestoreWifi",
                )?;
            }
            RadioLifecycleState::Probing => {
                self.transition_locked(
                    &mut guard,
                    RadioLifecycleState::Idle,
                    "cancelling Probing before RestoreWifi",
                )?;
            }
            _ => {}
        }
        if guard.state_machine.state() != RadioLifecycleState::Restoring {
            self.transition_locked(
                &mut guard,
                RadioLifecycleState::Restoring,
                format!("RestoreWifi triggered ({trigger:?})"),
            )?;
        }
        Ok(())
    }

    async fn restore_wifi_async(
        self: &Arc<Self>,
        trigger: RestoreTrigger,
    ) -> Result<RestoreReport> {
        self.prepare_restore_wifi_locked(trigger)?;
        self.finish_restore_wifi_from_restoring_async(trigger).await
    }

    /// Completes OEM Wi-Fi restoration synchronously (for startup recovery & blocking watchdog).
    ///
    /// Always transitions the state machine out of `Restoring` back to `Idle` even when
    /// `restore_wifi()` returns `Err` so the service never deadlocks permanently in `Restoring` (`SC-04`).
    fn finish_restore_wifi_from_restoring(&self, trigger: RestoreTrigger) -> Result<RestoreReport> {
        self.apply_restore_wifi_result(self.restorer.restore_wifi(trigger))
    }

    /// Non-blocking wrapper executing [`WifiRestorer::restore_wifi`] on a Tokio blocking thread
    /// so concurrent `GetStatus` / `WaitEvents` / `CancelTransfer` RPCs never stall.
    async fn finish_restore_wifi_from_restoring_async(
        self: &Arc<Self>,
        trigger: RestoreTrigger,
    ) -> Result<RestoreReport> {
        let restorer = Arc::clone(&self.restorer);
        let res = tokio::task::spawn_blocking(move || restorer.restore_wifi(trigger))
            .await
            .map_err(|e| ServiceError::Watchdog {
                reason: format!("Wi-Fi restore worker panicked: {e}"),
            })
            .and_then(|r| r);
        self.apply_restore_wifi_result(res)
    }

    fn apply_restore_wifi_result(&self, res: Result<RestoreReport>) -> Result<RestoreReport> {
        match res {
            Ok(report) => {
                {
                    let mut guard = self.lock_inner()?;
                    if guard.state_machine.state() == RadioLifecycleState::Restoring {
                        let reason = if report.succeeded && report.is_oem_recovery_verified() {
                            "Wi-Fi restored and verified ready".to_string()
                        } else {
                            "Wi-Fi restore completed with OEM rollback warning; returned to Idle for retry"
                                .to_string()
                        };
                        self.transition_locked(&mut guard, RadioLifecycleState::Idle, reason)?;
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
            Err(err) => {
                if let Ok(mut guard) = self.lock_inner()
                    && guard.state_machine.state() == RadioLifecycleState::Restoring
                {
                    let _ = self.transition_locked(
                        &mut guard,
                        RadioLifecycleState::Idle,
                        format!(
                            "Wi-Fi restore failed ({err}); returning to Idle so recovery can be retried"
                        ),
                    );
                }
                Err(err)
            }
        }
    }

    async fn fail_enable_airdrop_async<E: Into<ServiceError> + std::fmt::Display>(
        self: &Arc<Self>,
        restore_wifi: bool,
        context: &str,
        err: E,
    ) -> ServiceError {
        if let Ok(mut guard) = self.lock_inner() {
            guard.preflight_cache = None;
        }
        if restore_wifi {
            let restorer = Arc::clone(&self.restorer);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = restorer.restore_wifi(RestoreTrigger::WatchdogFault);
            })
            .await;
        }
        self.rollback_probe_to_idle(&format!("{context}: {err}"));
        err.into()
    }

    fn persist_settings_async(&self, settings: PersistedServiceSettings) {
        let path = self.config.settings_path.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(err) = save_persisted_settings(&path, &settings) {
                tracing::debug!(path = %path.display(), error = %err, "failed to persist service settings asynchronously");
            }
        });
    }

    /// Refreshes BLE `receive_only` status asynchronously on a blocking worker after a fast-path
    /// `EnableAirDrop` so synchronous WinRT `BluetoothAdapter::GetDefaultAsync().join()` never
    /// delays radio startup.
    fn spawn_async_ble_refresh(self: &Arc<Self>) {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let probe = Arc::clone(&runtime.probe);
            let ble_opt = tokio::task::spawn_blocking(move || probe.probe_ble_only())
                .await
                .ok()
                .flatten();
            let Some(ble) = ble_opt else {
                return;
            };
            let new_receive_only = !ble.can_initiate_send();
            let settings_to_persist = {
                let Ok(mut guard) = runtime.lock_inner() else {
                    return;
                };
                let mut persist = None;
                if let Some(cache) = guard.preflight_cache.as_mut() {
                    cache.ble_probed_at = Some(Instant::now());
                    if cache.fingerprint.receive_only != new_receive_only {
                        cache.fingerprint.receive_only = new_receive_only;
                        guard.persisted_cached_adapter = Some(cache.fingerprint.clone());
                        persist = Some(guard.persisted_settings());
                    }
                }
                if let Some(active) = guard.state_machine.active_radio_mut()
                    && active.receive_only != new_receive_only
                {
                    tracing::info!(
                        old_receive_only = active.receive_only,
                        new_receive_only,
                        "async BLE probe updated active radio receive_only capability"
                    );
                    active.receive_only = new_receive_only;
                }
                persist
            };
            if let Some(settings) = settings_to_persist {
                runtime.persist_settings_async(settings);
            }
        });
    }

    fn rollback_probe_to_idle(&self, reason: &str) {
        if let Ok(mut guard) = self.lock_inner()
            && guard.state_machine.state() == RadioLifecycleState::Probing
        {
            let _ = self.transition_locked(&mut guard, RadioLifecycleState::Idle, reason);
        }
    }

    fn fail_incoming_transfer(&self, id: u64, reason: String, clear_pending: bool) {
        let ev = ServiceEvent::TransferFailed {
            transfer_id: id,
            reason,
        };
        if let Ok(mut guard) = self.lock_inner() {
            let was_cancelled = guard.cancelled_incoming_transfers.remove(&id);
            if clear_pending {
                guard.pending_offers.remove(&id);
            }
            guard.active_incoming_transfers.remove(&id);
            guard.transfer_senders.remove(&id);
            guard.last_activity_at = Instant::now();
            if !was_cancelled {
                self.record_event_locked(&mut guard, ev);
            }
        } else {
            self.emit_event(ev);
        }
        self.visibility_wake.notify_one();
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
                // Enforce ContactsOnly / verified own-device cryptographic identity policy using
                // real cryptographically verified SenderRecordData CMS claims AND live mTLS peer
                // certificate proof-of-possession when present (`CI-02`); unauthenticated,
                // unsigned, untrusted blobs and spoofed names are NEVER trusted.
                let decision = if let Ok(mut guard) = self.lock_inner() {
                    let claim =
                        build_peer_identity_claim_from_offer(&guard, &offer, unix_now() as i64);
                    self.evaluate_incoming_peer_locked(&mut guard, &claim)
                } else {
                    AccessDecision::RequireUserPrompt {
                        matched_contact_id: None,
                        is_verified_own_device: false,
                    }
                };

                match decision {
                    AccessDecision::Reject(reason) => {
                        let transfer_id = offer.id;
                        offer.decline();
                        self.emit_event(ServiceEvent::TransferFailed {
                            transfer_id,
                            reason: format!("rejected by identity policy: {reason:?}"),
                        });
                    }
                    AccessDecision::AutoAcceptOwnDevice { .. }
                    | AccessDecision::RequireUserPrompt { .. } => {
                        let auto_accept =
                            matches!(decision, AccessDecision::AutoAcceptOwnDevice { .. });
                        let total_bytes: u64 = offer.files.iter().filter_map(|f| f.size).sum();
                        let thumbnail_base64 =
                            encode_offer_thumbnail_base64(offer.file_icon.as_deref());
                        let ev = ServiceEvent::TransferIncoming {
                            transfer_id: offer.id,
                            sender_name: offer.sender_computer_name.clone(),
                            sender_model: offer.sender_model_name.clone(),
                            files: offer.files.iter().map(|f| f.name.clone()).collect(),
                            total_bytes,
                            urls: offer.urls.clone(),
                            thumbnail_base64,
                        };
                        let accept_after = if let Ok(mut guard) = self.lock_inner() {
                            let now = Instant::now();
                            guard.last_activity_at = now;
                            guard
                                .transfer_senders
                                .insert(offer.id, offer.sender_computer_name.clone());
                            if auto_accept {
                                guard
                                    .active_incoming_transfers
                                    .insert(offer.id, ActiveIncomingTransfer::new(now));
                                self.record_event_locked(&mut guard, ev);
                                Some(offer)
                            } else {
                                guard.pending_offers.insert(offer.id, *offer);
                                self.record_event_locked(&mut guard, ev);
                                None
                            }
                        } else {
                            self.emit_event(ev);
                            auto_accept.then_some(offer)
                        };
                        if let Some(offer) = accept_after {
                            offer.accept();
                        }
                    }
                }
            }
            EngineEvent::Withdrawn { id } => {
                self.fail_incoming_transfer(
                    id,
                    "sender withdrew or offer timed out".to_string(),
                    true,
                );
            }
            EngineEvent::TransferReceived(done) => {
                let was_cancelled = self.lock_inner().ok().is_some_and(|mut guard| {
                    let cancelled = guard.cancelled_incoming_transfers.remove(&done.id);
                    if cancelled {
                        guard.active_incoming_transfers.remove(&done.id);
                        guard.transfer_senders.remove(&done.id);
                        guard.last_activity_at = Instant::now();
                    }
                    cancelled
                });
                if was_cancelled {
                    tracing::info!(
                        transfer_id = done.id,
                        "cleaning up committed files for cancelled incoming transfer"
                    );
                    for path in &done.committed_paths {
                        if path.is_dir() {
                            let _ = std::fs::remove_dir_all(path);
                        } else {
                            let _ = std::fs::remove_file(path);
                        }
                    }
                    self.visibility_wake.notify_one();
                    return;
                }
                let ev = ServiceEvent::TransferCompleted {
                    transfer_id: done.id,
                    committed_paths: done
                        .committed_paths
                        .into_iter()
                        .map(|p| p.display().to_string())
                        .collect(),
                    total_bytes: done.total_bytes,
                };
                if let Ok(mut guard) = self.lock_inner() {
                    guard.active_incoming_transfers.remove(&done.id);
                    guard.transfer_senders.remove(&done.id);
                    guard.last_activity_at = Instant::now();
                    self.record_event_locked(&mut guard, ev);
                } else {
                    self.emit_event(ev);
                }
                self.visibility_wake.notify_one();
            }
            EngineEvent::TransferRejected { id, reason } => {
                self.fail_incoming_transfer(id, reason, false);
            }
            EngineEvent::TransferFailed { id, error } => {
                self.fail_incoming_transfer(id, error.to_string(), false);
            }
            EngineEvent::UrlsReceived { id, urls } => {
                if let Ok(mut guard) = self.lock_inner() {
                    let was_cancelled = guard.cancelled_incoming_transfers.remove(&id);
                    guard.active_incoming_transfers.remove(&id);
                    let sender_name = guard.transfer_senders.remove(&id).unwrap_or_default();
                    guard.last_activity_at = Instant::now();
                    if !was_cancelled {
                        self.record_event_locked(
                            &mut guard,
                            ServiceEvent::UrlsReceived {
                                transfer_id: id,
                                sender_name,
                                urls,
                            },
                        );
                    }
                } else {
                    self.emit_event(ServiceEvent::UrlsReceived {
                        transfer_id: id,
                        sender_name: String::new(),
                        urls,
                    });
                }
                self.visibility_wake.notify_one();
            }
        }
    }

    fn poll_visibility_locked(&self, guard: &mut RuntimeInner) -> bool {
        self.poll_visibility_locked_at(guard, Instant::now())
    }

    fn poll_visibility_locked_at(&self, guard: &mut RuntimeInner, now: Instant) -> bool {
        let effective_fallback = if self.config.fallback_visibility
            == FallbackVisibility::ContactsOnly
            || identity_is_active(&guard.identity)
        {
            FallbackVisibility::ContactsOnly
        } else {
            FallbackVisibility::Off
        };
        if let Some(transition) = guard
            .visibility
            .poll_expiry_with_fallback(now, effective_fallback)
        {
            if let Some(engine) = guard.airdrop_engine.as_ref() {
                engine.set_visibility(guard.visibility.to_core_visibility());
            }
            // Stop BLE wake advertising immediately when falling back to Off (`SC-10`).
            guard.refresh_ble_advert();
            self.record_event_locked(
                guard,
                ServiceEvent::VisibilityChanged {
                    mode: transition.mode,
                    expires_at_unix_ms: transition.expires_at_unix_ms,
                    reason: transition.reason,
                },
            );
            true
        } else {
            false
        }
    }

    async fn evaluate_diagnostics_async(&self, options: EvalOptions) -> Result<DiagnosticReport> {
        let probe = Arc::clone(&self.probe);
        tokio::task::spawn_blocking(move || {
            let snapshot = probe.probe()?;
            Ok(DiagnosticReport::evaluate_with_options(&snapshot, options))
        })
        .await
        .map_err(|e| ServiceError::Watchdog {
            reason: format!("diagnostics probe worker panicked: {e}"),
        })?
    }

    fn authorize_contacts_only_discover(&self, info: &justdrop_core::DiscoverPeerInfo<'_>) -> bool {
        let Ok(mut guard) = self.lock_inner() else {
            return false;
        };
        let claim = build_peer_identity_claim_from_parts(
            &guard,
            info.sender_computer_name.unwrap_or(""),
            info.sender_record,
            info.peer_tls_cert_chain,
            info.peer_tls_cert_sha256,
            unix_now() as i64,
        );
        !matches!(
            self.evaluate_incoming_peer_locked(&mut guard, &claim),
            AccessDecision::Reject(_)
        )
    }

    /// Locks the shared [`RuntimeInner`] state. This is the ONLY place that may lock
    /// `self.inner`.
    ///
    /// A poisoned mutex means some thread panicked mid-mutation, so the radio state
    /// machine, visibility deadline, auto-release timer and transfer tables can no longer
    /// be trusted. Previously every caller treated poisoning as a soft error, which left a
    /// "zombie" service: the process stayed alive (so SCM never restarted it) while every
    /// RPC failed and the background timer loop silently exited — the 10-minute
    /// "Everyone" visibility fallback and PCIe auto-release stopped firing.
    ///
    /// Instead we fail fast: log and terminate the process. Recovery is already wired up
    /// for crashes: the radio daemon dies with its Job Object (`KILL_ON_JOB_CLOSE`), SCM
    /// restarts the service (installer recovery actions), and the startup crash marker
    /// check restores OEM Wi-Fi.
    ///
    /// Never returns `Err`; the `Result` return type is kept so existing `?` /
    /// `if let Ok(..)` call sites stay unchanged.
    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, RuntimeInner>> {
        match self.inner.lock() {
            Ok(guard) => Ok(guard),
            Err(_) => terminate_on_poisoned_runtime(),
        }
    }
}

/// Process exit code used when the runtime state mutex is found poisoned
/// (`EX_SOFTWARE`). Any non-zero exit makes SCM run its recovery actions.
pub const RUNTIME_POISONED_EXIT_CODE: i32 = 70;

#[cold]
#[inline(never)]
fn terminate_on_poisoned_runtime() -> ! {
    tracing::error!(
        exit_code = RUNTIME_POISONED_EXIT_CODE,
        "service runtime mutex poisoned (a thread panicked while holding it); \
         terminating so SCM restarts the service and startup crash recovery restores Wi-Fi"
    );
    // Unit tests observe the fail-fast path as a panic instead of killing the test runner.
    #[cfg(test)]
    panic!("service runtime mutex poisoned: fail-fast termination requested");
    #[cfg(not(test))]
    std::process::exit(RUNTIME_POISONED_EXIT_CODE);
}

#[derive(Debug, Clone, Copy)]
enum TransferDecision {
    Accept,
    Decline,
    Cancel,
}

fn into_rpc_resp<T: Serialize>(id: u64, res: Result<T>) -> ControlRpcResponse {
    match res {
        Ok(v) => ControlRpcResponse::ok(id, &v),
        Err(err) => ControlRpcResponse::err(id, &err),
    }
}

fn invalid_params(reason: impl Into<String>) -> ServiceError {
    ServiceError::InvalidParams {
        reason: reason.into(),
    }
}

fn parse_params<T: serde::de::DeserializeOwned>(
    params: serde_json::Value,
    method: &str,
) -> Result<T> {
    serde_json::from_value(params)
        .map_err(|e| invalid_params(format!("invalid {method} params: {e}")))
}

fn parse_opt_params<T: Default + serde::de::DeserializeOwned>(
    params: serde_json::Value,
    method: &str,
) -> Result<T> {
    if params.is_null() {
        Ok(T::default())
    } else {
        parse_params(params, method)
    }
}

fn to_identity_visibility(mode: ServiceVisibilityMode) -> IdentityVisibilityMode {
    match mode {
        ServiceVisibilityMode::Off => IdentityVisibilityMode::Off,
        ServiceVisibilityMode::ContactsOnly => IdentityVisibilityMode::ContactsOnly,
        ServiceVisibilityMode::Everyone => IdentityVisibilityMode::Everyone,
    }
}

fn identity_is_active(identity: &IdentityManager<SharedSecretStore>) -> bool {
    matches!(
        identity.status(unix_now()),
        IdentityStatus::Active { .. } | IdentityStatus::ExpiringSoon { .. }
    )
}

fn identity_contacts_to_result(
    identity: &IdentityManager<SharedSecretStore>,
) -> ListContactsResult {
    let mut contacts = Vec::new();
    for c in identity.all_trusted_contacts() {
        let label = c
            .label_redacted
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| c.contact_id.clone());
        let kind = match c.identifier_kind.as_deref() {
            Some("phone") => ContactIdentifierKind::Phone,
            _ => ContactIdentifierKind::Email,
        };
        for h in &c.identifier_hashes {
            contacts.push(ContactSummary {
                label: label.clone(),
                kind,
                hash_hex: h.to_hex(),
                ble_short_hash_hex: h.ble_short_hash().to_hex(),
            });
        }
    }
    let own_devices = identity
        .contact_book()
        .map(|book| {
            book.own_devices()
                .iter()
                .map(|d| OwnDeviceSummary {
                    device_name: d
                        .display_name_hint
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| "Verified Device".to_string()),
                    cert_fingerprint_sha256: d.cert_fingerprint.to_hex(),
                })
                .collect()
        })
        .unwrap_or_default();
    ListContactsResult {
        contacts,
        own_devices,
    }
}

/// Computes the default fallback receive directory for a given service `data_dir`.
///
/// On Windows, when `data_dir` resides under `%ProgramData%` (which is hidden and read-only
/// `BU:RX` for standard users), defaults to `%PUBLIC%\Downloads\JustDrop` so standard users
/// can immediately access, move, and delete received files even before the UI syncs a custom
/// receive folder (`SC-08`). Custom/temp data directories retain `<data_dir>/downloads`.
fn default_fallback_receive_dir(data_dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let upper = data_dir.to_string_lossy().to_ascii_uppercase();
        if upper.contains(r"\PROGRAMDATA\") || upper.ends_with(r"\PROGRAMDATA") {
            let public_root = std::env::var_os("PUBLIC")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
            return public_root.join("Downloads").join("JustDrop");
        }
    }
    data_dir.join("downloads")
}

fn is_shared_windows_fallback_dir(path: &Path) -> bool {
    let upper = path.to_string_lossy().to_ascii_uppercase();
    upper.contains(r"\PROGRAMDATA\") || upper.contains(r"\USERS\PUBLIC\DOWNLOADS\JUSTDROP")
}

fn lookup_auto_release_cache(
    cache: &HashMap<String, (String, Option<u32>)>,
    target: &str,
) -> Option<(String, Option<u32>)> {
    if let Some(found) = cache.get(target) {
        return Some(found.clone());
    }
    let target_ip = target.parse::<SocketAddrV6>().ok().map(|a| *a.ip());
    cache.values().find_map(|(addr, flags)| {
        if addr == target {
            return Some((addr.clone(), *flags));
        }
        if let Some(ip) = target_ip
            && addr
                .parse::<SocketAddrV6>()
                .ok()
                .is_some_and(|cached| *cached.ip() == ip)
        {
            return Some((addr.clone(), *flags));
        }
        None
    })
}

fn is_valid_sender_id(id: &str) -> bool {
    let trimmed = id.trim();
    trimmed.len() == 12
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && !trimmed.eq_ignore_ascii_case("000000000001")
        && !trimmed.eq_ignore_ascii_case("000000000000")
}

fn is_valid_awdl_mac(mac: [u8; 6]) -> bool {
    // Must be locally-administered (bit 1 = 1) and unicast (bit 0 = 0), and non-zero suffix.
    (mac[0] & 0x03) == 0x02 && (mac[3] != 0 || mac[4] != 0 || mac[5] != 0)
}

fn machine_entropy_bytes(salt: &str, path: &Path) -> [u8; 32] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    let r1 = h1.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(r1 ^ 0x9E37_79B9_7F4A_7C15);
    let r2 = h2.finish();

    let mut sha = Sha256::new();
    sha.update(salt.as_bytes());
    sha.update(r1.to_le_bytes());
    sha.update(r2.to_le_bytes());
    sha.update(std::process::id().to_le_bytes());
    sha.update(seq.to_le_bytes());
    if let Ok(d) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        sha.update(d.as_nanos().to_le_bytes());
    }
    sha.update(path.to_string_lossy().as_bytes());
    sha.finalize().into()
}

fn generate_unique_sender_id(settings_path: &Path) -> String {
    loop {
        let bytes = machine_entropy_bytes("justdrop-sender-id-v1", settings_path);
        let id = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
        );
        if is_valid_sender_id(&id) {
            return id;
        }
    }
}

fn generate_unique_awdl_mac(settings_path: &Path) -> [u8; 6] {
    loop {
        let bytes = machine_entropy_bytes("justdrop-awdl-mac-v1", settings_path);
        let mac = [0x02, 0x4A, 0x44, bytes[0], bytes[1], bytes[2]];
        if is_valid_awdl_mac(mac) {
            return mac;
        }
    }
}

/// Resolves the directory used to persist DPAPI-encrypted Apple ID identity blobs for `config`.
///
/// Uses `<data_dir>/identity` derived from `config.settings_path` (falling back to
/// [`justdrop_identity::default_service_dpapi_identity_dir`] when `settings_path` has no parent).
pub fn resolve_service_identity_dir(config: &ServiceConfig) -> PathBuf {
    config
        .settings_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|dir| dir.join("identity"))
        .unwrap_or_else(justdrop_identity::default_service_dpapi_identity_dir)
}

fn is_programdata_identity_path(dir: &Path) -> bool {
    let raw = dir.to_string_lossy().replace('/', "\\");
    let lower = raw.to_ascii_lowercase();
    let default_dir = justdrop_identity::default_service_dpapi_identity_dir()
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if lower == default_dir || lower.starts_with(&format!("{default_dir}\\")) {
        return true;
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        let pd_norm = pd
            .trim_end_matches(['\\', '/'])
            .replace('/', "\\")
            .to_ascii_lowercase();
        if !pd_norm.is_empty() && (lower == pd_norm || lower.starts_with(&format!("{pd_norm}\\"))) {
            return true;
        }
    }
    lower.contains(":\\programdata\\") || lower.ends_with(":\\programdata")
}

/// Returns `true` when the service identity store should use Windows `LocalMachine` DPAPI
/// scope + SYSTEM/Administrators ACL hardening instead of `CurrentUser` scope (`CI-01`).
///
/// Ensures `--console` runs targeting `%ProgramData%\JustDrop` use the same `LocalMachine`
/// DPAPI scope as the `LocalSystem` SCM service so persisted blobs remain decryptable across
/// console and service launches.
pub fn should_use_machine_dpapi_scope(
    config: &ServiceConfig,
    default_scope: justdrop_identity::DpapiScope,
) -> bool {
    let dir = resolve_service_identity_dir(config);
    config.enable_real_radio_dataplane
        || default_scope == justdrop_identity::DpapiScope::LocalMachine
        || is_programdata_identity_path(&dir)
}

fn default_identity_store_for_config(config: &ServiceConfig) -> Arc<dyn SecretStore> {
    #[cfg(windows)]
    {
        let dir = resolve_service_identity_dir(config);
        let (_, default_scope) = justdrop_identity::resolve_default_dpapi_location();
        if should_use_machine_dpapi_scope(config, default_scope) {
            return Arc::new(justdrop_identity::DpapiSecretStore::for_service_dir(dir));
        }
        Arc::new(justdrop_identity::DpapiSecretStore::with_dir(dir))
    }
    #[cfg(not(windows))]
    {
        let _ = config;
        Arc::new(InMemorySecretStore::new())
    }
}

fn default_country_code_for_locale(locale: Locale) -> &'static str {
    match locale {
        Locale::ZhCn => "86",
        Locale::EnUs => "1",
    }
}

fn resolve_default_country_code(explicit: Option<&str>, locale: Locale) -> &str {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_country_code_for_locale(locale))
}

fn build_outbound_identity(
    identity: &IdentityManager<SharedSecretStore>,
) -> Option<OutboundIdentity> {
    if !identity_is_active(identity) {
        return None;
    }
    let cert_der = identity.identity_certificate_der()?.to_vec();
    let key_der = identity.identity_private_key_der()?.to_vec();
    let mut outbound = OutboundIdentity::new(cert_der, key_der);
    if let Some(record) = identity.identity_sender_record() {
        outbound = outbound.with_sender_record(record.to_vec());
    }
    Some(outbound)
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
        return Err(invalid_params("diagnostics output_dir must not be empty"));
    }

    // Reject parent traversal up front regardless of relative vs absolute path.
    if requested
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(invalid_params(format!(
            "diagnostics output_dir '{}' must not contain '..' traversal segments",
            requested.display()
        )));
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
            .map_err(|_| {
                invalid_params(format!(
                    "diagnostics output_dir '{}' escapes service-controlled diagnostics root '{}'; \
                     omit output_dir to save JSON/Markdown in user context",
                    requested.display(),
                    export_root.display()
                ))
            })?;
        stripped.to_path_buf()
    } else {
        requested.to_path_buf()
    };

    let mut clean_rel = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_str().ok_or_else(|| {
                    invalid_params("diagnostics output_dir contains non-UTF-8 path component")
                })?;
                validate_component(s, &ReceiveLimits::default()).map_err(|e| {
                    invalid_params(format!(
                        "unsafe diagnostics output_dir component '{s}': {e}"
                    ))
                })?;
                clean_rel.push(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(invalid_params(format!(
                    "diagnostics output_dir '{}' contains disallowed path component",
                    requested.display()
                )));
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
        return Err(invalid_params(format!(
            "diagnostics output_dir '{}' resolved outside service diagnostics root",
            requested.display()
        )));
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
            | RpcMethod::ListContacts
    )
}

/// Returns `true` only when `path` is strictly absolute (rejecting relative paths such as
/// `foo.txt` and Windows drive-relative paths such as `C:foo` or `\Windows` across all hosts).
fn is_strictly_absolute_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let has_root_sep = matches!(bytes.get(2), Some(b'\\' | b'/'));
        #[cfg(windows)]
        {
            return has_root_sep && path.is_absolute();
        }
        #[cfg(not(windows))]
        {
            return has_root_sep;
        }
    }
    path.is_absolute()
}

/// Rewrites the IPv6 link-local `scope_id` of a cached `fe80::/64` address when an active
/// Wintun `awdl0` interface index is provided (used on Windows after PCIe auto-release re-acquire).
pub fn rewrite_link_local_scope_id(
    mut addr: SocketAddrV6,
    active_scope_id: Option<u32>,
) -> SocketAddrV6 {
    if let Some(scope) = active_scope_id
        && scope != 0
        && is_in_fe80_slash_64(*addr.ip())
    {
        addr.set_scope_id(scope);
    }
    addr
}

/// Validates a caller-supplied file path (`SendFiles`) or receive directory (`SetReceiveDirectory`)
/// against anti-LPE rules before `LocalSystem` ever touches the path (Issues #1 & #15).
///
/// Rejects:
/// - Empty paths, relative paths (including Windows drive-relative `C:foo`), `..` traversal,
///   UNC/device prefixes (`\\?\`, `\\.\`, `\\server\`), and Windows Alternate Data Streams
///   (`:` outside drive letter);
/// - Sensitive OS/system directories (`\Windows`, `\ProgramData`, `\Program Files*`, `\System Volume Information`, etc.);
/// - On Windows, enforces kernel-level ACL check via `caller.verify_path_access(path, require_write)`
///   under the caller's own impersonated token (`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW`).
pub fn validate_user_owned_path(
    path: &Path,
    caller: &CallerIdentity,
    require_write: bool,
) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(invalid_params("path must not be empty"));
    }
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(invalid_params(format!(
            "UNC or Windows device path '{}' is not permitted",
            path.display()
        )));
    }
    if !is_strictly_absolute_path(path) {
        return Err(invalid_params(format!(
            "path '{}' must be an absolute path (relative and drive-relative paths are rejected)",
            path.display()
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid_params(format!(
            "path '{}' must not contain '..' traversal segments",
            path.display()
        )));
    }
    for comp in path.components() {
        if let Component::Normal(part) = comp
            && part.to_string_lossy().contains(':')
        {
            return Err(invalid_params(format!(
                "path '{}' contains disallowed Alternate Data Stream separator ':'",
                path.display()
            )));
        }
    }

    // Block sensitive OS/system directories regardless of drive letter or slash style.
    if is_restricted_system_path(path) {
        return Err(invalid_params(format!(
            "path '{}' targets a restricted system directory and is rejected",
            path.display()
        )));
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
        if let Ok(mut guard) = self.runtime.lock_inner() {
            if let Some(count) = guard.active_outbound_ips.get_mut(&self.ip) {
                if *count <= 1 {
                    guard.active_outbound_ips.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
            guard.last_activity_at = Instant::now();
        }
        self.runtime.visibility_wake.notify_one();
    }
}

/// RAII cleanup guard deleting a private outbound send staging directory on drop,
/// retrying briefly on transient Windows antivirus / handle-release delays.
struct OutboundStagingGuard(PathBuf);

impl Drop for OutboundStagingGuard {
    fn drop(&mut self) {
        remove_dir_all_with_retry(&self.0);
    }
}

fn remove_dir_all_with_retry(path: &Path) {
    if !path.exists() {
        return;
    }
    for attempt in 0..5u32 {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt < 4 => {
                std::thread::sleep(Duration::from_millis(50 * u64::from(attempt + 1)));
            }
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    "failed to remove staging directory after retries: {err}"
                );
                return;
            }
        }
    }
}

/// Derives a machine-unique 12-hex lowercase AirDrop `sender_id` from `node_salt` and
/// `device_name`, avoiding dual-PC collisions on identical NIC models.
pub fn derive_unique_sender_id(node_salt: &str, device_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"justdrop-sender-id-v1:");
    hasher.update(node_salt.as_bytes());
    hasher.update(b":");
    hasher.update(device_name.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 6];
    bytes.copy_from_slice(&digest[..6]);
    if bytes.iter().all(|&b| b == 0) {
        bytes[5] = 1;
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

/// Derives a machine-unique locally-administered unicast AWDL MAC address (`0x02:...`)
/// from `node_salt` and `hardware_id` so two identical-NIC PCs never collide on `awdl0`.
pub fn derive_unique_awdl_mac(node_salt: &str, hardware_id: &str) -> [u8; 6] {
    let mut hasher = Sha256::new();
    hasher.update(b"justdrop-awdl-mac-v1:");
    hasher.update(node_salt.as_bytes());
    hasher.update(b":");
    hasher.update(hardware_id.as_bytes());
    let digest = hasher.finalize();
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&digest[..6]);
    // Set locally-administered bit (bit 1) and clear multicast bit (bit 0).
    mac[0] = (mac[0] & 0xFE) | 0x02;
    if mac[1..].iter().all(|&b| b == 0) {
        mac[5] = 1;
    }
    mac
}

fn default_host_node_salt(settings_path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"justdrop-node-salt-v1:");
    for var in [
        "COMPUTERNAME",
        "HOSTNAME",
        "USERDOMAIN",
        "PROCESSOR_IDENTIFIER",
    ] {
        if let Ok(val) = std::env::var(var) {
            hasher.update(var.as_bytes());
            hasher.update(b"=");
            hasher.update(val.as_bytes());
            hasher.update(b";");
        }
    }
    hasher.update(settings_path.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Checks whether `peer_id` looks like a colon-separated 6-byte MAC address (`aa:bb:cc:dd:ee:ff`).
fn is_mac_peer_id(peer_id: &str) -> bool {
    let mut parts = peer_id.split(':');
    let mut count = 0usize;
    for part in &mut parts {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        count += 1;
    }
    count == 6
}

/// Auto-infers `"+86"` for 11-digit China mainland mobile numbers (`1[3-9]xxxxxxxxx`) entered
/// without an international dialing prefix (`+` or `00`).
pub fn infer_default_country_code(raw_phone: &str) -> Option<&'static str> {
    let trimmed = raw_phone.trim();
    if trimmed.starts_with('+') || trimmed.starts_with("00") {
        return None;
    }
    let mut digits = [0u8; 11];
    let mut len = 0usize;
    for b in trimmed.bytes() {
        if b.is_ascii_digit() {
            if len == 11 {
                return None;
            }
            digits[len] = b;
            len += 1;
        }
    }
    if len == 11 && digits[0] == b'1' && matches!(digits[1], b'3'..=b'9') {
        return Some("+86");
    }
    None
}

/// Encodes an incoming AirDrop `FileIcon` preview thumbnail into standard Base64,
/// enforcing the same non-empty and `MAX_THUMBNAIL_ICON_BYTES` guard across
/// `TransferIncoming` events and `ListPendingTransfers` summaries.
fn encode_offer_thumbnail_base64(file_icon: Option<&[u8]>) -> Option<String> {
    file_icon
        .filter(|b| !b.is_empty() && b.len() <= MAX_THUMBNAIL_ICON_BYTES)
        .map(encode_standard_base64)
}

/// Standard RFC 4648 base64 encoder (zero extra dependencies) for incoming `FileIcon` previews.
fn encode_standard_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Verifies `dir` is actually writable right now by atomically creating and deleting a
/// unique probe file without following symlinks/reparse points.
fn probe_directory_writable(dir: &Path) -> Result<()> {
    use std::io::Write;
    static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe_path = dir.join(format!(
        ".justdrop-write-probe-{}-{seq}.tmp",
        std::process::id()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts
        .open(&probe_path)
        .map_err(|e| ServiceError::io("verify receive directory is writable", e))?;
    let write_res = file.write_all(b"ok");
    drop(file);
    let _ = std::fs::remove_file(&probe_path);
    write_res.map_err(|e| ServiceError::io("verify receive directory is writable", e))
}

/// Removes orphan staging directories left behind by a previous unclean exit:
/// - `<data_root>/.outbound_staging`
/// - `<receive_dir>/.justdrop-intake-*`, `.justdrop-staging-*`, `.owly-staging-*`
///
/// Never follows symbolic links.
pub fn cleanup_orphan_staging_dirs(data_root: Option<&Path>, receive_dirs: &[&Path]) {
    if let Some(root) = data_root {
        let outbound = root.join(".outbound_staging");
        if let Ok(meta) = std::fs::symlink_metadata(&outbound)
            && !meta.file_type().is_symlink()
            && meta.is_dir()
        {
            remove_dir_all_with_retry(&outbound);
        }
    }

    let mut seen = HashSet::new();
    for dir in receive_dirs {
        if !seen.insert((*dir).to_path_buf()) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let is_orphan_prefix = name_str.starts_with(".justdrop-intake-")
                || name_str.starts_with(".justdrop-staging-")
                || name_str.starts_with(".owly-staging-");
            if !is_orphan_prefix {
                continue;
            }
            let path = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                remove_dir_all_with_retry(&path);
            }
        }
    }
}

/// Queries free bytes available to the caller on the volume containing `path` (or its nearest
/// existing ancestor). Returns `None` on non-Windows hosts where `GetDiskFreeSpaceExW` is absent.
pub fn available_disk_space_bytes(path: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        use windows::core::PCWSTR;

        let mut probe = path.to_path_buf();
        while !probe.exists() {
            if !probe.pop() {
                break;
            }
        }
        if probe.as_os_str().is_empty() {
            return None;
        }
        let wide: Vec<u16> = probe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut free_avail = 0u64;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `free_avail` is a valid out-pointer.
        unsafe {
            GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free_avail), None, None).ok()?;
        }
        Some(free_avail)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Checks whether `available_bytes` satisfies `required_bytes` plus a small safety headroom
/// (5% + 32 MiB) before staging an outbound transfer, returning a clear bilingual-mapped error.
pub fn check_required_disk_space(required_bytes: u64, available_bytes: u64) -> Result<()> {
    const HEADROOM_MIN_BYTES: u64 = 32 * 1024 * 1024;
    let needed = required_bytes
        .saturating_add(required_bytes / 20)
        .saturating_add(HEADROOM_MIN_BYTES);
    if available_bytes < needed {
        return Err(ServiceError::io(
            format!(
                "insufficient disk space for outbound staging (need {} MiB, available {} MiB)",
                needed.div_ceil(1024 * 1024),
                available_bytes / (1024 * 1024),
            ),
            std::io::Error::from(std::io::ErrorKind::StorageFull),
        ));
    }
    Ok(())
}

struct StagedOutboundFiles {
    staged_paths: Vec<PathBuf>,
    total_bytes: u64,
    cleanup_guard: OutboundStagingGuard,
}

/// Maximum total bytes staged for a single outbound `SendFiles` transfer (16 GiB safety quota,
/// matching `ReceiveLimits` defaults for multi-gigabyte video/archive transfers).
const MAX_OUTBOUND_STAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Validates a custom AirDrop device name (`1..=63` trimmed non-control, non-bidi characters).
pub fn validate_device_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !(1..=63).contains(&count) {
        return Err(invalid_params(format!(
            "device_name must be 1..=63 non-empty trimmed characters (got {count})"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err(invalid_params(
            "device_name must not contain control or Unicode bidirectional override characters",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_contact_label(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if !(1..=64).contains(&count) {
        return Err(invalid_params(format!(
            "contact label must be 1..=64 non-empty trimmed characters (got {count})"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err(invalid_params(
            "contact label must not contain control or Unicode bidirectional override characters",
        ));
    }
    Ok(trimmed.to_string())
}

/// Strictly validates an AirDrop URL for `SendUrls`: only `http://` or `https://` with a
/// non-empty valid host and zero whitespace/control/bidi/backslash/shell-meta characters.
pub fn validate_airdrop_url(raw: &str) -> Result<String> {
    const MAX_URL_LEN: usize = 4096;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(invalid_params(format!(
            "URL length must be 1..={MAX_URL_LEN} bytes"
        )));
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || is_bidi_override(c)
            || matches!(c, '\\' | '"' | '<' | '>' | '`' | '|')
    }) {
        return Err(invalid_params(
            "URL must not contain whitespace, control, backslash, shell-meta, or Unicode bidi characters",
        ));
    }
    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        (s.to_ascii_lowercase(), r)
    } else {
        return Err(invalid_params(format!(
            "URL '{trimmed}' rejected: only http:// and https:// URLs are allowed"
        )));
    };
    if scheme != "http" && scheme != "https" {
        return Err(invalid_params(format!(
            "URL scheme '{scheme}' rejected: only http:// and https:// URLs are allowed"
        )));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port_opt) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(invalid_params("URL contains unclosed IPv6 host bracket"));
        };
        if ipv6_host.parse::<Ipv6Addr>().is_err() {
            return Err(invalid_params(format!(
                "URL '{trimmed}' contains invalid IPv6 host literal"
            )));
        }
        let port = if after_close.is_empty() {
            None
        } else if let Some(p) = after_close.strip_prefix(':') {
            Some(p)
        } else {
            return Err(invalid_params(format!(
                "URL '{trimmed}' contains invalid trailing authority characters"
            )));
        };
        (ipv6_host, port)
    } else if let Some((h, p)) = host_port.split_once(':') {
        (h, Some(p))
    } else {
        (host_port, None)
    };
    if let Some(port_str) = port_opt
        && port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none()
    {
        return Err(invalid_params(format!(
            "URL '{trimmed}' contains invalid port '{port_str}'"
        )));
    }
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || (!host_port.starts_with('[')
            && !host
                .chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || matches!(c, '.' | '-')))
    {
        return Err(invalid_params(format!(
            "URL '{trimmed}' is missing a valid host"
        )));
    }
    Ok(format!("{scheme}://{rest}"))
}

fn load_persisted_settings(path: &Path) -> PersistedServiceSettings {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<PersistedServiceSettings>(&bytes) {
            Ok(settings) => settings,
            Err(err) => {
                tracing::warn!(path = %path.display(), "ignoring corrupt service_settings.json: {err}");
                PersistedServiceSettings::default()
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            PersistedServiceSettings::default()
        }
        Err(err) => {
            tracing::warn!(path = %path.display(), "failed to read service_settings.json: {err}");
            PersistedServiceSettings::default()
        }
    }
}

fn save_persisted_settings(path: &Path, settings: &PersistedServiceSettings) -> Result<()> {
    let payload = serde_json::to_vec_pretty(settings).map_err(|e| ServiceError::Watchdog {
        reason: format!("failed to serialize service settings: {e}"),
    })?;
    crate::watchdog::atomic_write_bytes(path, &payload, "service settings")
}

/// Builds a [`PeerIdentityClaim`] from an incoming AirDrop sender name and optional
/// Apple AirDrop `SenderRecordData` CMS `SignedData` blob, cryptographically verifying
/// the RFC 5652 digest, RSA/ECDSA/Ed25519 signature, and RFC 5280 X.509 chain against
/// pinned [`APPLE_ROOT_CA_ANCHORS`] at the current system time.
///
/// Security invariants:
/// - Fails closed to [`PeerIdentityClaim::unauthenticated`] on any missing, malformed,
///   unsigned, tampered, expired, non-CA, or untrusted CMS blob.
/// - Returns [`PeerIdentityClaim::verified_cms`] (with `tls_cert_fingerprint: None`) so a
///   replayable `SenderRecordData` CMS blob can NEVER authorize silent `AutoAcceptOwnDevice`
///   without live mTLS proof-of-possession; it only authenticates `ContactsOnly` contact
///   membership (`RequireUserPrompt`).
pub fn build_peer_identity_claim(
    sender_computer_name: &str,
    sender_record: Option<&[u8]>,
) -> PeerIdentityClaim {
    build_peer_identity_claim_with_anchors(
        sender_computer_name,
        sender_record,
        APPLE_ROOT_CA_ANCHORS,
        unix_now() as i64,
    )
}

/// Cryptographically verifies `sender_record` against explicit `trust_anchors` at `now_unix`
/// and constructs a [`PeerIdentityClaim`] (fail-closed to [`PeerIdentityClaim::unauthenticated`]).
pub fn build_peer_identity_claim_with_anchors(
    sender_computer_name: &str,
    sender_record: Option<&[u8]>,
    trust_anchors: &[CmsTrustAnchorRef<'_>],
    now_unix: i64,
) -> PeerIdentityClaim {
    build_peer_identity_claim_with_tls_and_anchors(
        sender_computer_name,
        sender_record,
        &[],
        trust_anchors,
        now_unix,
    )
}

/// Cryptographically verifies an incoming AirDrop peer's optional CMS `SenderRecordData` AND
/// optional live mTLS client certificate chain against `trust_anchors` at `now_unix` (`CI-02`).
///
/// Security invariants:
/// - Fails closed to [`PeerIdentityClaim::unauthenticated`] when neither a valid Apple-chained
///   CMS record nor a valid Apple-chained mTLS client certificate chain is verified.
/// - Attaches `tls_cert_fingerprint` ONLY when `peer_tls_cert_chain` cryptographically chains
///   to `trust_anchors` at `now_unix` (live mTLS proof-of-possession verified by `rustls`).
/// - Preserves verified CMS contact hashes even when no mTLS client cert was presented (returning
///   [`PeerIdentityClaim::verified_cms`], which can match `ContactsOnly` contacts but never
///   authorize silent `AutoAcceptOwnDevice`).
pub fn build_peer_identity_claim_with_tls_and_anchors(
    sender_computer_name: &str,
    sender_record: Option<&[u8]>,
    peer_tls_cert_chain: &[Vec<u8>],
    trust_anchors: &[CmsTrustAnchorRef<'_>],
    now_unix: i64,
) -> PeerIdentityClaim {
    let parsed_cms = sender_record
        .filter(|b| !b.is_empty())
        .and_then(|raw| verify_and_extract_cms_sender_record(raw, trust_anchors, now_unix));

    let verified_tls_fp = if !peer_tls_cert_chain.is_empty() {
        let refs: Vec<&[u8]> = peer_tls_cert_chain.iter().map(Vec::as_slice).collect();
        match verify_tls_client_cert_chain(&refs, trust_anchors, now_unix) {
            Ok(verified) => Some(CertFingerprint::from_bytes(verified.leaf_cert_sha256)),
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "incoming AirDrop peer mTLS client certificate chain did not verify against trust anchors"
                );
                None
            }
        }
    } else {
        None
    };

    match (verified_tls_fp, parsed_cms) {
        (Some(tls_fp), Some(cms)) => {
            let mut claim = PeerIdentityClaim::verified_with_tls_and_cms(
                tls_fp,
                cms.contact_hashes,
                cms.record_hash,
            )
            .with_device_name(sender_computer_name);
            if let Some(dsid) = cms.verified_dsid {
                claim = claim.with_verified_dsid(dsid);
            }
            claim
        }
        (Some(tls_fp), None) => {
            PeerIdentityClaim::verified(tls_fp, Vec::new()).with_device_name(sender_computer_name)
        }
        (None, Some(cms)) => {
            let mut claim = PeerIdentityClaim::verified_cms(cms.contact_hashes, cms.record_hash)
                .with_device_name(sender_computer_name);
            if let Some(dsid) = cms.verified_dsid {
                claim = claim.with_verified_dsid(dsid);
            }
            claim
        }
        (None, None) => PeerIdentityClaim::unauthenticated(sender_computer_name),
    }
}

fn build_peer_identity_claim_from_parts(
    guard: &RuntimeInner,
    sender_computer_name: &str,
    sender_record: Option<&[u8]>,
    peer_tls_cert_chain: &[Vec<u8>],
    peer_tls_cert_sha256: Option<[u8; 32]>,
    now_unix: i64,
) -> PeerIdentityClaim {
    let mut claim = if let Some(override_anchors) = guard.cms_trust_anchors_override.as_ref() {
        let refs: Vec<CmsTrustAnchorRef<'_>> = override_anchors
            .iter()
            .map(CmsTrustAnchor::as_ref)
            .collect();
        build_peer_identity_claim_with_tls_and_anchors(
            sender_computer_name,
            sender_record,
            peer_tls_cert_chain,
            &refs,
            now_unix,
        )
    } else {
        build_peer_identity_claim_with_tls_and_anchors(
            sender_computer_name,
            sender_record,
            peer_tls_cert_chain,
            APPLE_ROOT_CA_ANCHORS,
            now_unix,
        )
    };

    // Also allow explicitly pinned own-device TLS certificates (registered via `RegisterOwnDevice`,
    // e.g. another JustDrop PC with a self-signed certificate) when `rustls` verified live
    // private-key possession (`peer_tls_cert_sha256`) during the TLS handshake AND the local
    // identity session is active (non-expired). Unregistered/unpinned certs always fail closed.
    if !claim.has_tls_proof()
        && let Some(raw_fp) = peer_tls_cert_sha256
        && identity_is_active(&guard.identity)
        && let (Some(dsid), Some(book)) =
            (guard.identity.account_dsid(), guard.identity.contact_book())
    {
        let tls_fp = CertFingerprint::from_bytes(raw_fp);
        if book
            .find_verified_own_device(
                dsid,
                &tls_fp,
                claim.verified_dsid.as_deref(),
                claim.verified_record_hash.as_ref(),
            )
            .is_some()
        {
            claim.tls_cert_fingerprint = Some(tls_fp);
            claim.apple_cert_chain_verified = true;
        }
    }

    claim
}

fn build_peer_identity_claim_from_offer(
    guard: &RuntimeInner,
    offer: &IncomingOffer,
    now_unix: i64,
) -> PeerIdentityClaim {
    build_peer_identity_claim_from_parts(
        guard,
        &offer.sender_computer_name,
        offer.sender_record.as_deref(),
        offer.peer_tls_cert_chain(),
        offer.peer_tls_cert_sha256,
        now_unix,
    )
}

struct ParsedCmsSenderRecord {
    contact_hashes: Vec<ContactHash>,
    verified_dsid: Option<String>,
    record_hash: ContactHash,
}

fn verify_and_extract_cms_sender_record(
    raw: &[u8],
    trust_anchors: &[CmsTrustAnchorRef<'_>],
    now_unix: i64,
) -> Option<ParsedCmsSenderRecord> {
    let verified = match verify_cms_signed_data(raw, trust_anchors, now_unix) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "rejected incoming AirDrop SenderRecordData CMS signature/chain"
            );
            return None;
        }
    };

    let plist_val =
        ad_plist::from_bytes(&verified.encapsulated_content, &ad_plist::Limits::default()).ok()?;
    let dict = plist_val.as_dict()?;

    let mut contact_hashes = Vec::new();
    for key in ["ValidatedEmailHashes", "ValidatedPhoneHashes"] {
        if let Some(ad_plist::Value::Array(items)) = dict.get(key) {
            for item in items {
                match item {
                    ad_plist::Value::String(hex) => {
                        if let Ok(h) = ContactHash::from_hex(hex) {
                            contact_hashes.push(h);
                        }
                    }
                    ad_plist::Value::Data(bytes) if bytes.len() == 32 => {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        contact_hashes.push(ContactHash::from_bytes(arr));
                    }
                    _ => {}
                }
            }
        }
    }

    let verified_dsid = dict
        .get("DSID")
        .or_else(|| dict.get("AccountID"))
        .and_then(ad_plist::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let record_hash = ContactHash::from_bytes(Sha256::digest(raw).into());
    Some(ParsedCmsSenderRecord {
        contact_hashes,
        verified_dsid,
        record_hash,
    })
}

struct SendCollectCtx<'a> {
    caller: &'a CallerIdentity,
    limits: &'a ReceiveLimits,
    opened: Vec<(std::fs::File, PathBuf)>,
    total_files: usize,
    total_bytes: u64,
}

struct CollectedSendEntries {
    opened_files: Vec<(std::fs::File, PathBuf)>,
    top_level_names: Vec<String>,
    total_bytes: u64,
}

fn collect_send_entries(
    paths: &[PathBuf],
    caller: &CallerIdentity,
    limits: &ReceiveLimits,
) -> Result<CollectedSendEntries> {
    let mut ctx = SendCollectCtx {
        caller,
        limits,
        opened: Vec::with_capacity(paths.len()),
        total_files: 0,
        total_bytes: 0,
    };
    let mut top_level_names = Vec::with_capacity(paths.len());
    let mut used_top_names: HashSet<String> = HashSet::with_capacity(paths.len());

    for (idx, src_path) in paths.iter().enumerate() {
        validate_user_owned_path(src_path, caller, false)?;
        let kind = caller.stat_send_target(src_path)?;
        match kind {
            CallerPathKind::SymlinkOrSurrogate => {
                return Err(invalid_params(format!(
                    "path '{}' is a symlink/reparse point and is rejected",
                    src_path.display()
                )));
            }
            CallerPathKind::Other => {
                return Err(invalid_params(format!(
                    "path '{}' is neither a regular file nor a directory",
                    src_path.display()
                )));
            }
            CallerPathKind::File | CallerPathKind::Dir => {}
        }

        let raw_name = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                invalid_params(format!(
                    "send path '{}' has invalid UTF-8 name",
                    src_path.display()
                ))
            })?;
        validate_component(raw_name, limits)
            .map_err(|e| invalid_params(format!("unsafe send filename '{raw_name}': {e}")))?;

        let top_name = if used_top_names.insert(raw_name.to_string()) {
            raw_name.to_string()
        } else {
            let dedup = format!("{idx}_{raw_name}");
            validate_component(&dedup, limits)
                .map_err(|e| invalid_params(format!("unsafe send filename '{dedup}': {e}")))?;
            used_top_names.insert(dedup.clone());
            dedup
        };

        if kind == CallerPathKind::File {
            open_and_record_send_file(&mut ctx, src_path, PathBuf::from(&top_name))?;
        } else {
            let before = ctx.opened.len();
            collect_dir_entries_recursive(&mut ctx, src_path, &top_name, Path::new(&top_name), 1)?;
            if ctx.opened.len() == before {
                return Err(invalid_params(format!(
                    "directory '{}' contains no regular files to send",
                    src_path.display()
                )));
            }
        }
        top_level_names.push(top_name);
    }

    Ok(CollectedSendEntries {
        opened_files: ctx.opened,
        top_level_names,
        total_bytes: ctx.total_bytes,
    })
}

fn open_and_record_send_file(
    ctx: &mut SendCollectCtx<'_>,
    src_path: &Path,
    rel_dest: PathBuf,
) -> Result<()> {
    ctx.total_files = ctx.total_files.saturating_add(1);
    if ctx.total_files > ctx.limits.max_files {
        return Err(invalid_params(format!(
            "SendFiles batch exceeds maximum file count ({})",
            ctx.limits.max_files
        )));
    }
    let file = ctx.caller.open_file_for_read(src_path)?;
    let fmeta = file
        .metadata()
        .map_err(|e| ServiceError::io("stat opened send file", e))?;
    if fmeta.len() > ctx.limits.max_file_bytes {
        return Err(invalid_params(format!(
            "send file '{}' exceeds single-file size limit ({} bytes)",
            src_path.display(),
            ctx.limits.max_file_bytes
        )));
    }
    ctx.total_bytes = ctx.total_bytes.saturating_add(fmeta.len());
    if ctx.total_bytes > MAX_OUTBOUND_STAGE_BYTES {
        return Err(invalid_params(
            "outbound SendFiles batch exceeds 16 GiB safety limit",
        ));
    }
    ctx.opened.push((file, rel_dest));
    Ok(())
}

fn collect_dir_entries_recursive(
    ctx: &mut SendCollectCtx<'_>,
    dir_path: &Path,
    rel_unix_prefix: &str,
    rel_fs_prefix: &Path,
    depth: usize,
) -> Result<()> {
    if depth >= ctx.limits.max_path_depth {
        return Err(invalid_params(format!(
            "directory '{}' exceeds maximum nesting depth ({})",
            dir_path.display(),
            ctx.limits.max_path_depth
        )));
    }

    let entries = ctx.caller.read_dir_entries(dir_path)?;

    for entry in entries {
        if entry.kind == CallerPathKind::SymlinkOrSurrogate {
            tracing::debug!(
                path = %entry.path.display(),
                "skipping symlink/reparse entry while collecting folder for SendFiles"
            );
            continue;
        }

        let Some(name) = entry.file_name.to_str().map(ToOwned::to_owned) else {
            return Err(invalid_params(format!(
                "directory entry '{}' has non-UTF-8 name",
                entry.path.display()
            )));
        };
        validate_component(&name, ctx.limits)
            .map_err(|e| invalid_params(format!("unsafe folder entry name '{name}': {e}")))?;

        let child_unix = format!("{rel_unix_prefix}/{name}");
        sanitize_relative_path(&child_unix, ctx.limits).map_err(|e| {
            invalid_params(format!("unsafe folder relative path '{child_unix}': {e}"))
        })?;
        let child_rel_fs = rel_fs_prefix.join(&name);

        match entry.kind {
            CallerPathKind::Dir => {
                validate_user_owned_path(&entry.path, ctx.caller, false)?;
                collect_dir_entries_recursive(
                    ctx,
                    &entry.path,
                    &child_unix,
                    &child_rel_fs,
                    depth + 1,
                )?;
            }
            CallerPathKind::File => {
                validate_user_owned_path(&entry.path, ctx.caller, false)?;
                open_and_record_send_file(ctx, &entry.path, child_rel_fs)?;
            }
            CallerPathKind::SymlinkOrSurrogate | CallerPathKind::Other => {}
        }
    }
    Ok(())
}

/// Copies bytes from already-opened caller `File` handles (opened synchronously under the caller's
/// impersonated token in `rpc_send_files`) into a private `SYSTEM`/`Administrators`-only staging
/// directory on a blocking worker thread, preserving validated relative directory structure and
/// checking `cancel_flag` every chunk (Issues #1 & #8).
fn stage_opened_files_for_send(
    opened_files: Vec<(std::fs::File, PathBuf)>,
    top_level_names: Vec<String>,
    staging_dir: &Path,
    cancel_flag: &AtomicBool,
) -> Result<StagedOutboundFiles> {
    use std::io::{Read, Write};

    if staging_dir.exists() {
        let _ = std::fs::remove_dir_all(staging_dir);
    }
    std::fs::create_dir_all(staging_dir)
        .map_err(|e| ServiceError::io("create outbound send staging directory", e))?;
    let cleanup_guard = OutboundStagingGuard(staging_dir.to_path_buf());
    let mut total_bytes = 0u64;
    // P1.1: 1 MiB staging buffer cuts read/write syscalls 4x on large video/archive sends.
    let mut buf = vec![0u8; 1024 * 1024];

    for (mut src_file, rel_path) in opened_files {
        if cancel_flag.load(Ordering::Acquire) {
            drop(src_file);
            return Err(ServiceError::Watchdog {
                reason: "transfer cancelled by user during staging".into(),
            });
        }
        let dest = staging_dir.join(&rel_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ServiceError::io("create staged outbound parent directory", e))?;
        }
        let mut out_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| ServiceError::io("create staged outbound file", e))?;

        loop {
            if cancel_flag.load(Ordering::Acquire) {
                drop(out_file);
                drop(src_file);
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
                drop(out_file);
                drop(src_file);
                return Err(invalid_params(
                    "outbound SendFiles batch exceeds 16 GiB safety limit",
                ));
            }
            out_file
                .write_all(&buf[..n])
                .map_err(|e| ServiceError::io("write staged outbound file", e))?;
        }
        drop(out_file);
        drop(src_file);
    }

    let staged_paths = top_level_names
        .into_iter()
        .map(|name| staging_dir.join(name))
        .collect();

    Ok(StagedOutboundFiles {
        staged_paths,
        total_bytes,
        cleanup_guard,
    })
}

#[cfg(windows)]
struct NamedPipeRalClient {
    stream: Mutex<ral::FramedControlStream<std::fs::File>>,
    next_id: AtomicU64,
    events: Mutex<VecDeque<ral::ControlEvent>>,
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

        let pipe_path = ral::control_pipe_path(radio_id).map_err(|e| ServiceError::Ipc {
            reason: format!("invalid RAL radio_id '{radio_id}': {e}"),
        })?;
        let wide: Vec<u16> = OsStr::new(&pipe_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let deadline = Instant::now() + timeout;
        let mut attempt = 0u32;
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
                        stream: Mutex::new(ral::FramedControlStream::new(file)),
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
                    let backoff_ms = if attempt < 10 { 10 } else { 20 };
                    attempt = attempt.saturating_add(1);
                    std::thread::sleep(Duration::from_millis(backoff_ms));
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
impl ral::ControlClient for NamedPipeRalClient {
    fn call(&self, request: ral::ControlRequest) -> ral::Result<ral::ControlResponse> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| ral::RadioError::Disconnected)?;
        stream.send_packet(&ral::ControlPacket::request(id, request))?;
        loop {
            let pkt = stream.recv_packet()?;
            match pkt.message {
                ral::ControlWireMessage::Response {
                    id: resp_id,
                    response,
                } if resp_id == id => return Ok(response),
                ral::ControlWireMessage::Event(ev) => {
                    if let Ok(mut q) = self.events.lock() {
                        q.push_back(ev);
                    }
                }
                other => {
                    return Err(ral::RadioError::InvalidHeader(format!(
                        "unexpected RAL message on client pipe: {other:?}"
                    )));
                }
            }
        }
    }

    fn try_recv_event(&self) -> ral::Result<Option<ral::ControlEvent>> {
        if let Some(ev) = self
            .events
            .lock()
            .map_err(|_| ral::RadioError::Disconnected)?
            .pop_front()
        {
            return Ok(Some(ev));
        }

        // Non-blocking peek on the Named Pipe so unsolicited daemon events
        // (e.g. `ControlEvent::DeviceDisconnected` when USB is unplugged or PCIe faults)
        // are observed immediately by `poll_radio_liveness()` without blocking on I/O.
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Pipes::PeekNamedPipe;

        let mut stream = match self.stream.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(ral::RadioError::Disconnected),
        };
        let raw_handle = HANDLE(stream.get_ref().as_raw_handle());
        let mut avail: u32 = 0;
        if let Err(err) =
            unsafe { PeekNamedPipe(raw_handle, None, 0, None, Some(&mut avail), None) }
        {
            tracing::debug!(error = %err, "RAL control pipe PeekNamedPipe indicated disconnect");
            return Err(ral::RadioError::Disconnected);
        }
        if avail == 0 {
            return Ok(None);
        }
        let pkt = stream.recv_packet()?;
        match pkt.message {
            ral::ControlWireMessage::Event(ev) => Ok(Some(ev)),
            other => {
                tracing::debug!(
                    "ignoring unexpected non-event packet during RAL event poll: {other:?}"
                );
                Ok(None)
            }
        }
    }
}

/// Connects to the spawned child radio daemon's RAL pipe + named 4+4 MiB SPSC shared-memory
/// rings, starts the radio, and spawns `owly-awdl` over `RadioAir` + `WintunNetif` (Issues #3 & #4).
#[cfg(windows)]
fn connect_ral_and_spawn_awdl(
    radio_id: &str,
    device_name: &str,
    mac: owly_awdl::MacAddr,
    expected_radio_pid: Option<u32>,
    process_ctrl: Arc<dyn RadioProcessController>,
    netif: justdrop_core::WintunNetif,
) -> Result<(justdrop_core::AwdlNodeHandle, Arc<dyn RalEventPoller>)> {
    use ral::RadioBackend;

    let ipc_err = |ctx: String| {
        move |e: ral::RadioError| ServiceError::Ipc {
            reason: format!("{ctx}: {e}"),
        }
    };
    let ctrl_client = NamedPipeRalClient::connect_with_retry(
        radio_id,
        expected_radio_pid,
        &process_ctrl,
        Duration::from_secs(5),
    )?;
    let tx_name = ral::shm_tx_name(radio_id).map_err(ipc_err("invalid TX SHM name".into()))?;
    let rx_name = ral::shm_rx_name(radio_id).map_err(ipc_err("invalid RX SHM name".into()))?;
    let tx_shm = ral::ShmRegion::open_named(&tx_name)
        .map_err(ipc_err(format!("failed to open RAL TX SHM '{tx_name}'")))?;
    let rx_shm = ral::ShmRegion::open_named(&rx_name)
        .map_err(ipc_err(format!("failed to open RAL RX SHM '{rx_name}'")))?;
    // Host writes TX -> daemon consumes TX; daemon writes RX -> host consumes RX.
    let (host_tx, _daemon_rx) = tx_shm.split();
    let (_daemon_tx, host_rx) = rx_shm.split();
    let host_rings = ral::DuplexRingEndpoint {
        tx: host_tx,
        rx: host_rx,
    };

    let radio_client = Arc::new(
        ral::IpcRadioClient::connect(ctrl_client, host_rings)
            .map_err(ipc_err("RAL capability handshake failed".into()))?,
    );
    radio_client
        .set_mac_address(mac.0)
        .map_err(ipc_err("RAL SetMacAddress failed".into()))?;
    radio_client
        .set_channel(149, ral::ChannelBandwidth::Mhz80)
        .map_err(ipc_err("RAL SetChannel(149, 80MHz) failed".into()))?;
    radio_client
        .start()
        .map_err(ipc_err("RAL StartRadio failed".into()))?;

    let event_poller: Arc<dyn RalEventPoller> =
        Arc::clone(&radio_client) as Arc<dyn RalEventPoller>;
    let awdl_cfg = justdrop_core::AwdlNodeConfig::fixed(mac, device_name, 149).with_env_overrides();
    let awdl_handle = justdrop_core::AwdlNodeHandle::spawn(awdl_cfg, radio_client, netif)?;
    Ok((awdl_handle, event_poller))
}

/// Standard Apple iOS / macOS AirDrop HTTPS listening port over `awdl0`.
#[cfg(windows)]
const APPLE_AIRDROP_PORT: u16 = 8770;

/// Processes mDNS `_airdrop._tcp` browse events on `awdl0`, verifying discovered peers via
/// `/Discover` (`DISC-1`) and protecting peers with active outbound uploads from delisting.
#[cfg(windows)]
async fn run_mdns_browse_loop(
    runtime: Arc<ServiceRuntime>,
    mut browse: ad_mdns_drv::Browse,
    scope_id: u32,
) {
    // Keep the ENTIRE `Browse` struct alive in this task; dropping `browse._stop` terminates browsing.
    while let Some(ev) = browse.events.recv().await {
        match ev {
            ad_mdns::BrowseEvent::Found(svc) => {
                // Never admit non-link-local mDNS advertisements (prevents global IPv6 pivot).
                if !is_in_fe80_slash_64(svc.addr) || scope_id == 0 || svc.port == 0 {
                    tracing::warn!(addr = %svc.addr, port = svc.port, "ignoring non-link-local mDNS peer advertisement");
                    continue;
                }
                if runtime.is_outbound_transfer_active(svc.addr) {
                    tracing::debug!(peer_id = %svc.instance, ip = %svc.addr, "skipping mDNS /Discover probe while outbound transfer is active");
                    continue;
                }
                let addr = SocketAddrV6::new(svc.addr, svc.port, 0, scope_id);
                tracing::debug!(peer_id = %svc.instance, host = %svc.host, addr = %addr, flags = format_args!("0x{:x}", svc.flags), "probing mDNS AirDrop peer via /Discover");
                let (rt_probe, peer_id, flags) = (Arc::clone(&runtime), svc.instance, svc.flags);
                tokio::spawn(async move {
                    if rt_probe.is_outbound_transfer_active(*addr.ip()) {
                        return;
                    }
                    if let Some(receiver) =
                        probe_airdrop_discover(&rt_probe, addr, Duration::from_secs(4)).await
                    {
                        tracing::info!(peer_id = %peer_id, computer_name = %receiver.computer_name, model = ?receiver.model_name, addr = %addr, flags = format_args!("0x{:x}", flags), "verified AirDrop peer via mDNS + /Discover");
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
            ad_mdns::BrowseEvent::Lost(instance) => {
                // Verify before removing so brief iOS mDNS goodbye bursts do not flicker active peers.
                let Some(addr) = runtime
                    .peer_address_by_id(&instance)
                    .and_then(|s| s.parse::<SocketAddrV6>().ok())
                else {
                    continue;
                };
                let peer_ip = *addr.ip();
                if runtime.is_outbound_transfer_active(peer_ip) {
                    tracing::debug!(peer_id = %instance, addr = %addr, "skipping mDNS BrowseEvent::Lost probe/delist while outbound transfer is active");
                    continue;
                }
                let rt_lost = Arc::clone(&runtime);
                tokio::spawn(async move {
                    if rt_lost.is_outbound_transfer_active(peer_ip) {
                        return;
                    }
                    if probe_airdrop_discover(&rt_lost, addr, Duration::from_secs(2))
                        .await
                        .is_none()
                    {
                        if rt_lost.is_outbound_transfer_active(peer_ip) {
                            tracing::debug!(peer_id = %instance, addr = %addr, "skipping peer delist after /Discover miss; outbound transfer active");
                            return;
                        }
                        tracing::info!(peer_id = %instance, "AirDrop peer lost and unreachable on /Discover");
                        let _ = rt_lost.remove_peer_if_no_active_outbound(&instance, peer_ip);
                    }
                });
            }
        }
    }
    drop(browse);
}

/// Probes a link-local AirDrop peer via `POST /Discover` through the live [`AirDropEngine`]
/// with a bounded timeout (`DISC-1` + `CI-03` authenticated outbound identity).
///
/// Returns `Some(DiscoveredPeer)` only if the peer's AirDrop HTTPS server is actively accepting
/// requests and answered `200 OK` with a `ReceiverComputerName`.
#[cfg(windows)]
async fn probe_airdrop_discover(
    runtime: &ServiceRuntime,
    addr: SocketAddrV6,
    limit: Duration,
) -> Option<justdrop_core::DiscoveredPeer> {
    let engine = runtime
        .inner
        .lock()
        .ok()
        .and_then(|g| g.airdrop_engine.clone())?;
    match tokio::time::timeout(limit, engine.discover(addr)).await {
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

/// Periodically probes active AWDL L2 peers concurrently (bounded parallelism) on their known
/// mDNS port or Apple AirDrop port `8770` (`DISC-5`), complementing mDNS for iOS devices that
/// open `:8770` after BLE wake without keeping `_airdrop._tcp` mDNS records alive.
#[cfg(windows)]
async fn run_awdl_peer_discover_loop(
    runtime: Arc<ServiceRuntime>,
    mut awdl_peers_rx: tokio::sync::watch::Receiver<Vec<owly_awdl::PeerInfo>>,
    scope_id: u32,
) {
    use owly_awdl::MacAddr;

    struct ProbeState {
        last_probed: Instant,
        listed: bool,
        consecutive_failures: u8,
    }

    const RETRY_UNANSWERED: Duration = Duration::from_secs(4);
    const REVERIFY_LISTED: Duration = Duration::from_secs(12);
    const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
    const MAX_CONCURRENT_PROBES: usize = 6;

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

        // Remove any peer that has disappeared from the AWDL L2 peer table (including non-8770
        // mDNS peers that never entered `states.listed = true`), unless an outbound transfer
        // to it is actively in flight.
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
            states.remove(&mac);
            tracing::info!(mac = %mac, ip = %peer_ip, "AWDL peer left channel; ensuring removal from AirDrop peer list");
            let _ = runtime.remove_peer_by_ip(peer_ip);
        }

        let now = Instant::now();
        let mut due_targets: Vec<(MacAddr, SocketAddrV6)> = Vec::new();
        for mac in current_macs {
            let peer_ip = mac.link_local();
            if runtime.is_outbound_transfer_active(peer_ip) {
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

            let port = runtime
                .peer_port_by_ip(peer_ip)
                .unwrap_or(APPLE_AIRDROP_PORT);
            let addr = SocketAddrV6::new(peer_ip, port, 0, scope_id);
            due_targets.push((mac, addr));
        }

        if due_targets.is_empty() {
            continue;
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROBES));
        let mut join_set = tokio::task::JoinSet::new();

        for (mac, addr) in due_targets {
            let sem_clone = Arc::clone(&sem);
            let rt_probe = Arc::clone(&runtime);
            join_set.spawn(async move {
                let _permit = sem_clone.acquire_owned().await;
                let answered = probe_airdrop_discover(&rt_probe, addr, PROBE_TIMEOUT).await;
                (mac, addr, answered)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            let Ok((mac, addr, answered)) = joined else {
                continue;
            };
            let peer_ip = *addr.ip();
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
                    let default_flags =
                        newly_listed.then_some(ad_mdns::RECEIVER_FLAGS | ad_mdns::SUPPORTS_DVZIP);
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
                        let is_currently_listed =
                            entry.listed || runtime.peer_port_by_ip(peer_ip).is_some();
                        if is_currently_listed && entry.consecutive_failures >= 2 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::MockFirewallManager;
    use crate::watchdog::{
        MockOemWifiDriverRestorer, MockPcieRegproxyBinder, MockRadioProcessController,
    };
    use justdrop_diag::{
        BleCapabilities, BusType, HostMetadata, MockProbe, OsInfo, RawAdapter, RawSystemSnapshot,
        SecurityEnvironment, TelemetrySnapshot,
    };
    use tempfile::TempDir;

    #[tokio::test]
    async fn active_incoming_transfer_blocks_pcie_auto_release_after_accept() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = false;
        cfg.preflight_policy.allow_pcie_takeover = true;
        let snap = RawSystemSnapshot {
            collected_at_utc: "2026-12-07T10:00:00Z".into(),
            os: OsInfo {
                platform: "windows".into(),
                product_name: "Windows 11 Pro".into(),
                major: 10,
                minor: 0,
                build: 22631,
                display_version: Some("23H2".into()),
                arch: "x86_64".into(),
            },
            adapters: vec![RawAdapter {
                friendly_name: "Realtek 8852CE WiFi 6E PCI-E NIC".into(),
                description: Some("Realtek 8852CE WiFi 6E PCI-E NIC".into()),
                manufacturer: Some("Realtek".into()),
                hardware_ids: vec![r"PCI\VEN_10EC&DEV_C852&SUBSYS_00000000".into()],
                driver_version: Some("6001.16.126.0".into()),
                driver_provider: Some("Realtek".into()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some("AA:BB:CC:DD:EE:FF".into()),
                ipv4_addresses: vec![],
                ipv6_addresses: vec![],
                connected_ssid: None,
            }],
            ble: BleCapabilities {
                adapter_present: true,
                adapter_name: Some("Bluetooth".into()),
                is_low_energy_supported: true,
                is_peripheral_role_supported: true,
                is_advertisement_offload_supported: true,
                is_radio_on: true,
                bluetooth_service_running: Some(true),
                ..BleCapabilities::default()
            },
            conflicting_virtual_adapters: Vec::new(),
            security: SecurityEnvironment {
                is_elevated: true,
                se_lock_memory_privilege: false,
            },
            host: HostMetadata {
                hostname: Some("test-host".into()),
                username: None,
                known_peers: vec![],
                recent_files: vec![],
                recent_ssids: vec![],
            },
            telemetry: TelemetrySnapshot::default(),
        };
        let rt = ServiceRuntime::with_pcie_backends(
            cfg,
            Arc::new(MockProbe::new(snap)),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Some(Arc::new(MockOemWifiDriverRestorer::new())),
            Some(Arc::new(MockPcieRegproxyBinder::new())),
        )
        .unwrap();
        let _ = rt
            .handle_rpc(ControlRpcRequest::new(
                1,
                RpcMethod::SetAutoReleasePolicy,
                serde_json::json!({ "enabled": true, "idle_secs": 60 }),
            ))
            .await;
        let en = rt
            .handle_rpc(ControlRpcRequest::new(
                2,
                RpcMethod::EnableAirDrop,
                serde_json::json!({ "allow_pcie_takeover": true }),
            ))
            .await;
        assert!(en.ok);

        // Simulate post-AcceptTransfer state: pending_offers is empty, active_incoming_transfers has id 42.
        {
            let mut guard = rt.lock_inner().unwrap();
            assert!(guard.pending_offers.is_empty());
            guard
                .active_incoming_transfers
                .insert(42, ActiveIncomingTransfer::new(Instant::now()));
            assert!(!guard.is_pcie_idle());
        }
        assert_eq!(rt.active_transfer_count().unwrap(), 1);
        assert!(
            !rt.poll_auto_release_at(Instant::now() + Duration::from_secs(600))
                .unwrap(),
            "active accepted incoming receive MUST block PCIe auto-release"
        );
        assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningPcie);

        // Once the receive finishes, idle auto-release succeeds cleanly.
        {
            let mut guard = rt.lock_inner().unwrap();
            guard.active_incoming_transfers.remove(&42);
            assert!(guard.is_pcie_idle());
        }
        assert_eq!(rt.active_transfer_count().unwrap(), 0);
        assert!(
            rt.poll_auto_release_at(Instant::now() + Duration::from_secs(600))
                .unwrap()
        );
        assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);
    }

    #[tokio::test]
    async fn stale_incoming_transfer_is_reaped_and_restoring_never_deadlocks_on_oem_error() {
        use crate::watchdog::{OemDriverRestoreResult, OemWifiDriverRestorer};

        struct FailingOemRestorer {
            fail_with_err: bool,
            reboot: bool,
        }
        impl OemWifiDriverRestorer for FailingOemRestorer {
            fn restore_oem_driver(&self, _: Option<&str>) -> Result<OemDriverRestoreResult> {
                if self.fail_with_err {
                    Err(ServiceError::Watchdog {
                        reason: "simulated OEM script spawn failure".into(),
                    })
                } else {
                    Ok(OemDriverRestoreResult {
                        attempted: true,
                        restored: false,
                        reboot_required: self.reboot,
                        method: "mock-fail".into(),
                        detail: "simulated OEM rollback failure".into(),
                    })
                }
            }
        }

        // 1. Orphan incoming transfer reaper clears stale IDs and unblocks SetDeviceName.
        let tmp = TempDir::new().unwrap();
        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = false;
        let rt = ServiceRuntime::with_pcie_backends(
            cfg,
            Arc::new(MockProbe::tier1_ready()),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Some(Arc::new(FailingOemRestorer {
                fail_with_err: false,
                reboot: true,
            })),
            None,
        )
        .unwrap();
        let accepted_at = Instant::now();
        {
            let mut guard = rt.lock_inner().unwrap();
            guard
                .active_incoming_transfers
                .insert(99, ActiveIncomingTransfer::new(accepted_at));
        }
        assert_eq!(rt.active_transfer_count().unwrap(), 1);
        assert!(
            rt.reap_stale_incoming_transfers_at(
                accepted_at + Duration::from_secs(30),
                DEFAULT_STALE_INCOMING_TIMEOUT,
            )
            .unwrap()
            .is_empty()
        );
        let reaped = rt
            .reap_stale_incoming_transfers_at(
                accepted_at + Duration::from_secs(125),
                DEFAULT_STALE_INCOMING_TIMEOUT,
            )
            .unwrap();
        assert_eq!(reaped, vec![99]);
        assert_eq!(rt.active_transfer_count().unwrap(), 0);

        // RestoreWifi returns succeeded=false and reboot_required=true when OEM rollback fails.
        let resp = rt
            .handle_rpc(ControlRpcRequest::new(
                1,
                RpcMethod::RestoreWifi,
                serde_json::json!({}),
            ))
            .await;
        assert!(resp.ok);
        let report: RestoreReport = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert!(!report.succeeded);
        assert!(report.reboot_required);
        assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);

        // 2. When restore_wifi returns Err(_), state machine MUST recover from Restoring -> Idle (never deadlock!).
        let tmp2 = TempDir::new().unwrap();
        let mut cfg2 = ServiceConfig::with_data_dir(tmp2.path());
        cfg2.bind_airdrop_engine = false;
        let rt2 = ServiceRuntime::with_pcie_backends(
            cfg2,
            Arc::new(MockProbe::tier1_ready()),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Some(Arc::new(FailingOemRestorer {
                fail_with_err: true,
                reboot: false,
            })),
            None,
        )
        .unwrap();
        let resp2 = rt2
            .handle_rpc(ControlRpcRequest::new(
                2,
                RpcMethod::RestoreWifi,
                serde_json::json!({}),
            ))
            .await;
        assert!(!resp2.ok);
        assert_eq!(
            rt2.status().unwrap().state,
            RadioLifecycleState::Idle,
            "state machine must never remain deadlocked in Restoring after restore error"
        );
    }

    #[tokio::test]
    async fn pending_offer_summary_populates_and_serializes_thumbnail_base64() {
        use justdrop_core::upstream::owly_airdrop::proto::mdns::RECEIVER_FLAGS;
        use justdrop_core::{AirDropConfig, AirDropEngine, RecordingMotwWriter, SendOutcome};
        use std::net::{Ipv6Addr, SocketAddrV6};

        // 1. Direct helper bounds & PendingOfferSummary serde compatibility checks.
        let sample_png = b"\x89PNG\r\n\x1a\n";
        let expected_b64 = encode_standard_base64(sample_png);
        assert_eq!(expected_b64, "iVBORw0KGgo=");
        assert_eq!(
            encode_offer_thumbnail_base64(Some(sample_png)).as_deref(),
            Some("iVBORw0KGgo=")
        );
        assert_eq!(encode_offer_thumbnail_base64(None), None);
        assert_eq!(encode_offer_thumbnail_base64(Some(&[])), None);
        let oversized = vec![0xFFu8; MAX_THUMBNAIL_ICON_BYTES + 1];
        assert_eq!(encode_offer_thumbnail_base64(Some(&oversized)), None);

        let with_thumb = PendingOfferSummary {
            transfer_id: 7,
            sender_name: "Alice's iPhone".into(),
            sender_model: Some("iPhone17,2".into()),
            file_names: vec!["IMG_0001.HEIC".into()],
            urls: vec![],
            total_bytes: 1234,
            thumbnail_base64: Some(expected_b64.clone()),
        };
        let encoded = serde_json::to_value(&with_thumb).unwrap();
        assert_eq!(encoded["thumbnail_base64"], "iVBORw0KGgo=");
        let decoded: PendingOfferSummary = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, with_thumb);

        // Missing thumbnail_base64 omits field on serialization and deserializes to None.
        let without_thumb = PendingOfferSummary {
            thumbnail_base64: None,
            ..with_thumb.clone()
        };
        let encoded_none = serde_json::to_value(&without_thumb).unwrap();
        assert!(encoded_none.get("thumbnail_base64").is_none());
        let decoded_none: PendingOfferSummary = serde_json::from_value(encoded_none).unwrap();
        assert_eq!(decoded_none.thumbnail_base64, None);

        // 2. Live ListPendingTransfers RPC encodes offer.file_icon identically to TransferIncoming.
        let tmp = TempDir::new().unwrap();
        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = true;
        let rt = ServiceRuntime::new(
            cfg,
            Arc::new(MockProbe::tier1_ready()),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
        )
        .unwrap();

        let enable_resp = rt
            .handle_rpc(ControlRpcRequest::new(
                1,
                RpcMethod::EnableAirDrop,
                serde_json::Value::Null,
            ))
            .await;
        assert!(enable_resp.ok);
        let status: ServiceStatus = serde_json::from_value(enable_resp.result.unwrap()).unwrap();
        let target: SocketAddrV6 = status.airdrop_local_addr.unwrap().parse().unwrap();

        let vis_resp = rt
            .handle_rpc(ControlRpcRequest::new(
                2,
                RpcMethod::SetVisibility,
                serde_json::json!({ "mode": "everyone", "duration_secs": 300 }),
            ))
            .await;
        assert!(vis_resp.ok);

        let sender_dir = TempDir::new().unwrap();
        let src_dir = TempDir::new().unwrap();
        let sample = src_dir.path().join("preview.jpg");
        std::fs::write(&sample, b"fake-jpeg-data").unwrap();

        let (sender, _) = AirDropEngine::start(
            AirDropConfig::new(
                "Sender iPhone",
                sender_dir.path(),
                SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
            ),
            Arc::new(RecordingMotwWriter::new()),
        )
        .await
        .unwrap();

        let mut ev_rx = rt.subscribe_events();
        let send_fut = sender.send_files(target, vec![sample], RECEIVER_FLAGS, None);
        let check_fut = async {
            let mut saw_pending = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while tokio::time::Instant::now() < deadline {
                let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv()).await
                else {
                    break;
                };
                if let ServiceEvent::TransferIncoming { transfer_id, .. } = ev {
                    {
                        let mut guard = rt.lock_inner().unwrap();
                        let offer = guard
                            .pending_offers
                            .get_mut(&transfer_id)
                            .expect("offer recorded in pending_offers");
                        offer.file_icon = Some(sample_png.to_vec());
                    }

                    let list_resp = rt
                        .handle_rpc(ControlRpcRequest::new(
                            3,
                            RpcMethod::ListPendingTransfers,
                            serde_json::Value::Null,
                        ))
                        .await;
                    assert!(list_resp.ok);
                    let list: Vec<PendingOfferSummary> =
                        serde_json::from_value(list_resp.result.unwrap()).unwrap();
                    assert_eq!(list.len(), 1);
                    assert_eq!(list[0].transfer_id, transfer_id);
                    assert_eq!(list[0].thumbnail_base64.as_deref(), Some("iVBORw0KGgo="));

                    // Oversized icons are omitted rather than sent over IPC.
                    {
                        let mut guard = rt.lock_inner().unwrap();
                        guard
                            .pending_offers
                            .get_mut(&transfer_id)
                            .unwrap()
                            .file_icon = Some(vec![0xAAu8; MAX_THUMBNAIL_ICON_BYTES + 1]);
                    }
                    let list_resp2 = rt
                        .handle_rpc(ControlRpcRequest::new(
                            4,
                            RpcMethod::ListPendingTransfers,
                            serde_json::Value::Null,
                        ))
                        .await;
                    assert!(list_resp2.ok);
                    let list2: Vec<PendingOfferSummary> =
                        serde_json::from_value(list_resp2.result.unwrap()).unwrap();
                    assert_eq!(list2.len(), 1);
                    assert_eq!(list2[0].thumbnail_base64, None);

                    let decline_resp = rt
                        .handle_rpc(ControlRpcRequest::new(
                            5,
                            RpcMethod::DeclineTransfer,
                            serde_json::json!({ "transfer_id": transfer_id }),
                        ))
                        .await;
                    assert!(decline_resp.ok);
                    saw_pending = true;
                    break;
                }
            }
            assert!(
                saw_pending,
                "expected TransferIncoming to inspect pending offer"
            );
        };

        let (send_res, ()) = tokio::join!(send_fut, check_fut);
        assert_eq!(send_res.unwrap(), SendOutcome::Declined);
        sender.shutdown();
    }

    #[tokio::test]
    async fn sc05_cancel_accepted_incoming_transfer_and_stop_dataplane_cancels_outbound() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = false;
        cfg.preflight_policy.allow_pcie_takeover = true;
        let snap = RawSystemSnapshot {
            collected_at_utc: "2026-12-07T10:00:00Z".into(),
            os: OsInfo {
                platform: "windows".into(),
                product_name: "Windows 11 Pro".into(),
                major: 10,
                minor: 0,
                build: 22631,
                display_version: Some("23H2".into()),
                arch: "x86_64".into(),
            },
            adapters: vec![RawAdapter {
                friendly_name: "Realtek 8852CE WiFi 6E PCI-E NIC".into(),
                description: Some("Realtek 8852CE WiFi 6E PCI-E NIC".into()),
                manufacturer: Some("Realtek".into()),
                hardware_ids: vec![r"PCI\VEN_10EC&DEV_C852&SUBSYS_00000000".into()],
                driver_version: Some("6001.16.126.0".into()),
                driver_provider: Some("Realtek".into()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some("AA:BB:CC:DD:EE:FF".into()),
                ipv4_addresses: vec![],
                ipv6_addresses: vec![],
                connected_ssid: None,
            }],
            ble: BleCapabilities {
                adapter_present: true,
                adapter_name: Some("Bluetooth".into()),
                is_low_energy_supported: true,
                is_peripheral_role_supported: true,
                is_advertisement_offload_supported: true,
                is_radio_on: true,
                bluetooth_service_running: Some(true),
                ..BleCapabilities::default()
            },
            conflicting_virtual_adapters: Vec::new(),
            security: SecurityEnvironment {
                is_elevated: true,
                se_lock_memory_privilege: false,
            },
            host: HostMetadata::default(),
            telemetry: TelemetrySnapshot::default(),
        };
        let rt = ServiceRuntime::with_pcie_backends(
            cfg,
            Arc::new(MockProbe::new(snap)),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Some(Arc::new(MockOemWifiDriverRestorer::new())),
            Some(Arc::new(MockPcieRegproxyBinder::new())),
        )
        .unwrap();

        let en = rt
            .handle_rpc(ControlRpcRequest::new(
                1,
                RpcMethod::EnableAirDrop,
                serde_json::json!({ "allow_pcie_takeover": true }),
            ))
            .await;
        assert!(en.ok);

        // 1. Register an accepted incoming transfer and cancel it via `CancelTransfer`.
        let incoming_flag = Arc::new(AtomicBool::new(false));
        {
            let mut guard = rt.lock_inner().unwrap();
            guard.active_incoming_transfers.insert(
                99,
                ActiveIncomingTransfer::with_flag(Instant::now(), Arc::clone(&incoming_flag)),
            );
        }
        let cancel_resp = rt
            .handle_rpc(ControlRpcRequest::new(
                2,
                RpcMethod::CancelTransfer,
                serde_json::json!({ "transfer_id": 99 }),
            ))
            .await;
        assert!(
            cancel_resp.ok,
            "CancelTransfer must succeed for accepted incoming transfer: {:?}",
            cancel_resp.error
        );
        assert!(incoming_flag.load(Ordering::Acquire));

        // 2. If engine finishes late after cancellation, committed files are cleaned up and no TransferCompleted is emitted.
        let late_file = tmp.path().join("late_cancelled_photo.jpg");
        std::fs::write(&late_file, b"late-bytes").unwrap();
        let seq_before = rt
            .rpc_wait_events(serde_json::json!({ "since_seq": 0, "timeout_ms": 0 }))
            .await
            .unwrap()
            .latest_seq;
        rt.handle_engine_event(EngineEvent::TransferReceived(
            justdrop_core::ReceivedTransfer {
                id: 99,
                committed_paths: vec![late_file.clone()],
                committed_files: vec![late_file.clone()],
                live_photo_pairs: vec![],
                total_bytes: 10,
            },
        ));
        assert!(
            !late_file.exists(),
            "late committed file for cancelled incoming transfer must be deleted"
        );
        let after = rt
            .rpc_wait_events(serde_json::json!({ "since_seq": seq_before, "timeout_ms": 0 }))
            .await
            .unwrap();
        assert!(
            !after.events.iter().any(|e| matches!(
                e.event,
                ServiceEvent::TransferCompleted {
                    transfer_id: 99,
                    ..
                }
            )),
            "cancelled incoming transfer must not emit TransferCompleted"
        );

        // 3. Outbound transfer cancellation flag is triggered on DisableAirDrop (`stop_dataplane`).
        let outbound_flag = Arc::new(AtomicBool::new(false));
        {
            let mut guard = rt.lock_inner().unwrap();
            guard.active_outbound_cancels.insert(
                100,
                OutboundCancelHandle::from_flag(Arc::clone(&outbound_flag)),
            );
        }
        let dis = rt
            .handle_rpc(ControlRpcRequest::new(
                3,
                RpcMethod::DisableAirDrop,
                serde_json::Value::Null,
            ))
            .await;
        assert!(dis.ok);
        assert!(
            outbound_flag.load(Ordering::Acquire),
            "DisableAirDrop must trigger cancellation of all in-flight outbound transfers"
        );
    }

    #[test]
    fn us06_transfer_incoming_event_serializes_total_bytes_and_urls_and_defaults_compatibly() {
        let ev = ServiceEvent::TransferIncoming {
            transfer_id: 7,
            sender_name: "Alice's iPhone".into(),
            sender_model: "iPhone16,1".into(),
            files: vec!["photo.heic".into()],
            total_bytes: 1_234_567,
            urls: vec!["https://apple.com".into()],
            thumbnail_base64: None,
        };
        let encoded = serde_json::to_value(&ev).unwrap();
        assert_eq!(encoded["total_bytes"], 1_234_567);
        assert_eq!(encoded["urls"][0], "https://apple.com");

        // Backwards-compatible deserialization when older producers omit `total_bytes`/`urls`.
        let legacy = serde_json::json!({
            "event": "transfer_incoming",
            "transfer_id": 8,
            "sender_name": "Mac",
            "sender_model": "Mac15,3",
            "files": ["doc.pdf"]
        });
        let decoded: ServiceEvent = serde_json::from_value(legacy).unwrap();
        match decoded {
            ServiceEvent::TransferIncoming {
                total_bytes, urls, ..
            } => {
                assert_eq!(total_bytes, 0);
                assert!(urls.is_empty());
            }
            other => panic!("unexpected event variant: {other:?}"),
        }
    }

    #[tokio::test]
    async fn poisoned_runtime_mutex_fails_fast_instead_of_zombie_state() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = false;
        let rt = ServiceRuntime::with_pcie_backends(
            cfg,
            Arc::new(MockProbe::tier1_ready()),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Some(Arc::new(MockOemWifiDriverRestorer::new())),
            None,
        )
        .unwrap();

        // Healthy mutex: lock_inner hands out the guard.
        assert!(rt.lock_inner().is_ok());

        // Poison it: a thread panics while holding the runtime state lock.
        let rt_poison = Arc::clone(&rt);
        let joined = std::thread::spawn(move || {
            let _guard = rt_poison.inner.lock().unwrap();
            panic!("simulated panic while holding RuntimeInner");
        })
        .join();
        assert!(joined.is_err());
        assert!(rt.inner.is_poisoned());

        // Every access path must hit the fail-fast terminator (a panic under cfg(test),
        // `process::exit(RUNTIME_POISONED_EXIT_CODE)` in production) instead of
        // degrading into an error-returning zombie.
        let lock_attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(rt.lock_inner());
        }));
        let payload = lock_attempt.expect_err("poisoned lock_inner must not return");
        let message = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert!(message.contains("fail-fast termination"), "{message}");

        let emit_attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rt.emit_event(ServiceEvent::VisibilityChanged {
                mode: ServiceVisibilityMode::Off,
                expires_at_unix_ms: None,
                reason: "test".into(),
            });
        }));
        assert!(emit_attempt.is_err(), "emit_event must fail fast on poison");

        assert_eq!(RUNTIME_POISONED_EXIT_CODE, 70);
    }

    #[tokio::test]
    async fn fast_preflight_cache_persists_invalidates_and_refreshes_ble_async() {
        use std::sync::atomic::AtomicUsize;

        struct FastCheckProbe {
            snapshot: Mutex<RawSystemSnapshot>,
            probe_calls: AtomicUsize,
            fast_present: AtomicBool,
            ble_calls: AtomicUsize,
            ble_override: Mutex<BleCapabilities>,
        }

        impl SystemProbe for FastCheckProbe {
            fn probe(&self) -> std::result::Result<RawSystemSnapshot, justdrop_diag::DiagError> {
                self.probe_calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.snapshot.lock().unwrap().clone())
            }

            fn fast_check_adapter_present(
                &self,
                _hardware_id: &str,
                _is_pcie: bool,
            ) -> Option<bool> {
                Some(self.fast_present.load(Ordering::SeqCst))
            }

            fn probe_ble_only(&self) -> Option<BleCapabilities> {
                self.ble_calls.fetch_add(1, Ordering::SeqCst);
                Some(self.ble_override.lock().unwrap().clone())
            }
        }

        let tmp = TempDir::new().unwrap();
        let make_snap = |ble_on: bool| RawSystemSnapshot {
            collected_at_utc: "2026-12-12T10:00:00Z".into(),
            os: OsInfo {
                platform: "windows".into(),
                product_name: "Windows 11 Pro".into(),
                major: 10,
                minor: 0,
                build: 22631,
                display_version: Some("23H2".into()),
                arch: "x86_64".into(),
            },
            adapters: vec![RawAdapter {
                friendly_name: "Realtek 8852CE WiFi 6E PCI-E NIC".into(),
                description: Some("Realtek 8852CE WiFi 6E PCI-E NIC".into()),
                manufacturer: Some("Realtek".into()),
                hardware_ids: vec![r"PCI\VEN_10EC&DEV_C852&SUBSYS_00000000".into()],
                driver_version: Some("6001.16.126.0".into()),
                driver_provider: Some("Realtek".into()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: None,
                ipv4_addresses: vec![],
                ipv6_addresses: vec![],
                connected_ssid: None,
            }],
            ble: BleCapabilities {
                adapter_present: true,
                adapter_name: Some("Bluetooth".into()),
                is_low_energy_supported: true,
                is_peripheral_role_supported: true,
                is_advertisement_offload_supported: true,
                is_radio_on: ble_on,
                bluetooth_service_running: Some(true),
                ..BleCapabilities::default()
            },
            conflicting_virtual_adapters: Vec::new(),
            security: SecurityEnvironment {
                is_elevated: true,
                se_lock_memory_privilege: false,
            },
            host: HostMetadata::default(),
            telemetry: TelemetrySnapshot::default(),
        };

        let probe = Arc::new(FastCheckProbe {
            snapshot: Mutex::new(make_snap(true)),
            probe_calls: AtomicUsize::new(0),
            fast_present: AtomicBool::new(true),
            ble_calls: AtomicUsize::new(0),
            ble_override: Mutex::new(make_snap(false).ble),
        });

        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = false;
        cfg.preflight_policy.allow_pcie_takeover = true;
        let rt = ServiceRuntime::with_pcie_backends(
            cfg.clone(),
            Arc::clone(&probe) as Arc<dyn SystemProbe + Send + Sync>,
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Some(Arc::new(MockOemWifiDriverRestorer::new())),
            Some(Arc::new(MockPcieRegproxyBinder::new())),
        )
        .unwrap();

        // 1st EnableAirDrop runs full probe once and populates cache + persisted fingerprint.
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                1,
                RpcMethod::EnableAirDrop,
                serde_json::json!({ "allow_pcie_takeover": true }),
            ))
            .await
            .ok
        );
        assert_eq!(probe.probe_calls.load(Ordering::SeqCst), 1);
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                2,
                RpcMethod::DisableAirDrop,
                serde_json::Value::Null,
            ))
            .await
            .ok
        );

        // 2nd EnableAirDrop hits fast-path cache without calling full probe().
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                3,
                RpcMethod::EnableAirDrop,
                serde_json::json!({ "allow_pcie_takeover": true }),
            ))
            .await
            .ok
        );
        assert_eq!(
            probe.probe_calls.load(Ordering::SeqCst),
            1,
            "repeat EnableAirDrop must skip full probe() on fast-path cache hit"
        );

        // Verify stop_dataplane clears cancelled_incoming_transfers (no memory leak).
        {
            let mut g = rt.lock_inner().unwrap();
            g.cancelled_incoming_transfers.insert(777);
        }
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                4,
                RpcMethod::DisableAirDrop,
                serde_json::Value::Null,
            ))
            .await
            .ok
        );
        assert!(
            rt.lock_inner()
                .unwrap()
                .cancelled_incoming_transfers
                .is_empty()
        );

        // SetVisibility(ContactsOnly) when signed out must NOT re-acquire auto-released PCIe!
        {
            let mut g = rt.lock_inner().unwrap();
            g.auto_released_pcie = true;
        }
        let vis_err = rt
            .handle_rpc(ControlRpcRequest::new(
                5,
                RpcMethod::SetVisibility,
                serde_json::json!({ "mode": "contacts_only" }),
            ))
            .await;
        assert!(!vis_err.ok);
        assert_eq!(
            rt.status().unwrap().state,
            RadioLifecycleState::Idle,
            "rejected ContactsOnly must never re-acquire auto-released PCIe Wi-Fi"
        );

        // Hardware removal invalidates fast-path cache -> triggers full probe().
        probe.fast_present.store(false, Ordering::SeqCst);
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                6,
                RpcMethod::EnableAirDrop,
                serde_json::json!({ "allow_pcie_takeover": true }),
            ))
            .await
            .ok
        );
        assert_eq!(probe.probe_calls.load(Ordering::SeqCst), 2);
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                7,
                RpcMethod::DisableAirDrop,
                serde_json::Value::Null,
            ))
            .await
            .ok
        );

        // Explicit RunDiagnostics invalidates preflight cache.
        probe.fast_present.store(true, Ordering::SeqCst);
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                8,
                RpcMethod::RunDiagnostics,
                serde_json::Value::Null,
            ))
            .await
            .ok
        );
        assert_eq!(probe.probe_calls.load(Ordering::SeqCst), 3);
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                9,
                RpcMethod::EnableAirDrop,
                serde_json::json!({ "allow_pcie_takeover": true }),
            ))
            .await
            .ok
        );
        assert_eq!(probe.probe_calls.load(Ordering::SeqCst), 4);

        // Wait briefly for async persisted settings flush, then simulate cold restart:
        // new ServiceRuntime loads persisted fingerprint, skips full probe(), and refreshes BLE async!
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            rt.handle_rpc(ControlRpcRequest::new(
                10,
                RpcMethod::DisableAirDrop,
                serde_json::Value::Null,
            ))
            .await
            .ok
        );
        let probe_before_restart = probe.probe_calls.load(Ordering::SeqCst);
        let rt2 = ServiceRuntime::with_pcie_backends(
            cfg,
            Arc::clone(&probe) as Arc<dyn SystemProbe + Send + Sync>,
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Some(Arc::new(MockOemWifiDriverRestorer::new())),
            Some(Arc::new(MockPcieRegproxyBinder::new())),
        )
        .unwrap();
        assert!(
            rt2.handle_rpc(ControlRpcRequest::new(
                1,
                RpcMethod::EnableAirDrop,
                serde_json::json!({ "allow_pcie_takeover": true }),
            ))
            .await
            .ok
        );
        assert_eq!(
            probe.probe_calls.load(Ordering::SeqCst),
            probe_before_restart,
            "cold restart with persisted fingerprint must skip full probe()"
        );
        // Background async BLE refresh updates receive_only from false -> true.
        for _ in 0..30 {
            if rt2
                .status()
                .unwrap()
                .active_radio
                .is_some_and(|r| r.receive_only)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            rt2.status().unwrap().active_radio.unwrap().receive_only,
            "background async BLE probe must update receive_only"
        );
        assert!(probe.ble_calls.load(Ordering::SeqCst) >= 1);
    }
}
