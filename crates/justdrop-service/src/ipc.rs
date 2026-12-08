//! Control Plane JSON-RPC v1 protocol, strict method allowlist, portable async duplex
//! transport (for macOS/Linux CI), and Windows ACL-protected Named Pipe server/client.

use crate::error::{Result, RpcError, ServiceError};
use crate::state_machine::{RadioLifecycleState, ServiceVisibilityMode};
use crate::watchdog::RestoreReport;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::PathBuf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

/// Canonical Windows Named Pipe path for the JustDrop service control plane.
pub const CONTROL_PIPE_PATH: &str = r"\\.\pipe\JustDrop.Control.v1";

/// Control plane wire protocol version (`v1`).
pub const CONTROL_RPC_VERSION: u32 = 1;

/// Maximum serialized JSON frame size accepted on the control plane (4 MiB).
pub const MAX_RPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

macro_rules! define_rpc_methods {
    (
        $(
            $(#[$meta:meta])*
            $variant:ident
        ),+ $(,)?
    ) => {
        /// Complete list of explicitly allowlisted Control Plane v1 RPC methods.
        pub const ALLOWED_RPC_METHODS: &[&str] = &[$(stringify!($variant)),+];

        /// Strictly allowlisted Control Plane v1 RPC method identifiers.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum RpcMethod {
            $(
                $(#[$meta])*
                $variant,
            )+
        }

        impl RpcMethod {
            /// Returns the exact wire method name.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => stringify!($variant),)+
                }
            }

            /// Validates `name` against the strict Control Plane v1 allowlist.
            ///
            /// Any unknown, case-mismatched, or disallowed method is rejected with
            /// [`ServiceError::MethodNotAllowed`].
            pub fn parse_allowlisted(name: &str) -> Result<Self> {
                match name {
                    $(stringify!($variant) => Ok(Self::$variant),)+
                    other => Err(ServiceError::MethodNotAllowed {
                        method: other.to_string(),
                    }),
                }
            }
        }
    };
}

define_rpc_methods! {
    /// Query current service lifecycle state, visibility, and runtime telemetry.
    GetStatus,
    /// Run unprivileged hardware/BLE/OS compatibility diagnostics.
    RunDiagnostics,
    /// Export privacy-redacted JSON + Markdown diagnostic bundle.
    ExportRedactedDiagnostics,
    /// Set AirDrop discoverability (`Off` / `ContactsOnly` / `Everyone` with 10-min cap).
    SetVisibility,
    /// Run preflight gate and activate AirDrop radio backend.
    EnableAirDrop,
    /// Gracefully stop AirDrop and restore system state.
    DisableAirDrop,
    /// List currently discovered nearby AirDrop peers.
    ListPeers,
    /// List currently pending incoming AirDrop offers awaiting accept/decline (Issue #5).
    ListPendingTransfers,
    /// Long-poll sequenced [`ServiceEvent`] updates since `since_seq` (Issue #5).
    WaitEvents,
    /// Accept a pending incoming AirDrop offer by transfer ID.
    AcceptTransfer,
    /// Decline a pending incoming AirDrop offer by transfer ID.
    DeclineTransfer,
    /// Cancel a pending or in-flight transfer by transfer ID.
    CancelTransfer,
    /// Send one or more files to a discovered peer.
    SendFiles,
    /// Configure the active user-owned receive directory (Issue #15).
    SetReceiveDirectory,
    /// Run full Wi-Fi recovery (kill radio, clean `awdl0` firewall rules, clear crash marker).
    RestoreWifi,
    /// Gracefully shut down `justdrop-service`.
    Shutdown,
    /// Query non-secret Apple ID / Contacts Only identity session status.
    GetIdentityStatus,
    /// Sign out of Apple ID, securely wiping DPAPI blobs and zeroizing in-memory keys.
    SignOutIdentity,
    /// Configure and persist the advertised AirDrop device name (1..=63 trimmed chars).
    SetDeviceName,
    /// Send one or more validated `http://`/`https://` URLs to a discovered peer.
    SendUrls,
    /// Configure single-card PCIe on-demand auto-release policy (`enabled`, `idle_secs` 60..=3600).
    SetAutoReleasePolicy,
    /// Sign in with already-exchanged short-lived Apple ID session material (zero plaintext passwords).
    SignInIdentity,
    /// List trusted contacts (hashed, non-PII) and cryptographically verified own devices.
    ListContacts,
    /// Add a trusted contact email or E.164 phone number (stored only as SHA-256 hash).
    AddContact,
    /// Remove a trusted contact by its 64-char SHA-256 hex digest.
    RemoveContact,
    /// Register a cryptographically verified own device by X.509 PEM certificate.
    RegisterOwnDevice,
    /// Remove a verified own device by its 64-char SHA-256 certificate fingerprint.
    RemoveOwnDevice,
    /// Enable or disable automatic acceptance for cryptographically verified own Apple devices.
    SetAutoAcceptOwnDevices,
    /// Attempt to start the Windows Bluetooth Support Service (`bthserv`) without altering admin policy.
    StartBluetoothService,
}

/// Versioned JSON-RPC v1 request sent over `\\.\pipe\JustDrop.Control.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlRpcRequest {
    /// Wire protocol version (must equal [`CONTROL_RPC_VERSION`]).
    pub version: u32,
    /// Caller-assigned correlation ID echoed in [`ControlRpcResponse::id`].
    pub id: u64,
    /// Method name checked against [`RpcMethod::parse_allowlisted`].
    pub method: String,
    /// Method-specific JSON parameters (defaults to `null`).
    #[serde(default)]
    pub params: serde_json::Value,
}

impl ControlRpcRequest {
    /// Creates a v1 request for an allowlisted [`RpcMethod`].
    pub fn new(id: u64, method: RpcMethod, params: serde_json::Value) -> Self {
        Self {
            version: CONTROL_RPC_VERSION,
            id,
            method: method.as_str().to_string(),
            params,
        }
    }

    /// Creates a v1 request with an arbitrary raw method string (useful for negative tests).
    pub fn raw(id: u64, method: impl Into<String>, params: serde_json::Value) -> Self {
        Self {
            version: CONTROL_RPC_VERSION,
            id,
            method: method.into(),
            params,
        }
    }

    /// Validates protocol version and strict method allowlist.
    pub fn validate(&self) -> Result<RpcMethod> {
        if self.version != CONTROL_RPC_VERSION {
            return Err(ServiceError::InvalidProtocolVersion {
                expected: CONTROL_RPC_VERSION,
                got: self.version,
            });
        }
        RpcMethod::parse_allowlisted(&self.method)
    }
}

/// Versioned JSON-RPC v1 response returned by `justdrop-service`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlRpcResponse {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Correlation ID copied from [`ControlRpcRequest::id`].
    pub id: u64,
    /// `true` when the request succeeded (`result` is populated); `false` on error.
    pub ok: bool,
    /// JSON result payload on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// Bilingual structured error payload on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl ControlRpcResponse {
    /// Constructs a successful response with a serializable result payload.
    pub fn ok<T: Serialize>(id: u64, payload: &T) -> Self {
        match serde_json::to_value(payload) {
            Ok(value) => Self {
                version: CONTROL_RPC_VERSION,
                id,
                ok: true,
                result: Some(value),
                error: None,
            },
            Err(err) => Self::err(
                id,
                &ServiceError::Ipc {
                    reason: format!("failed to serialize RPC response: {err}"),
                },
            ),
        }
    }

    /// Constructs a structured error response from a [`ServiceError`].
    pub fn err(id: u64, err: &ServiceError) -> Self {
        Self {
            version: CONTROL_RPC_VERSION,
            id,
            ok: false,
            result: None,
            error: Some(err.to_rpc_error()),
        }
    }
}

/// Discovered nearby AirDrop peer metadata exposed over the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Stable peer identifier (e.g. AirDrop service instance ID or socket address key).
    pub peer_id: String,
    /// Peer's announced computer name.
    pub computer_name: String,
    /// Peer's announced hardware model, if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_name: Option<String>,
    /// Link-local IPv6 socket address string (`[fe80::...%scope]:8771`).
    pub address: String,
}

/// Real-time asynchronous events pushed by `justdrop-service` to subscribed UI/CLI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ServiceEvent {
    /// Radio lifecycle state machine transitioned.
    StateChanged {
        /// Previous state.
        from: RadioLifecycleState,
        /// New state.
        to: RadioLifecycleState,
        /// Human-readable reason for the transition.
        reason: String,
    },
    /// AirDrop visibility mode changed (manually or via 10-min auto-fallback).
    VisibilityChanged {
        /// Active visibility mode after the change.
        mode: ServiceVisibilityMode,
        /// Optional UNIX epoch milliseconds when `Everyone` mode expires.
        #[serde(skip_serializing_if = "Option::is_none")]
        expires_at_unix_ms: Option<u64>,
        /// Reason for change (e.g. `"user_request"` or `"everyone_timeout_expired"`).
        reason: String,
    },
    /// Nearby AirDrop peer list changed.
    PeersUpdated {
        /// Current snapshot of discovered peers.
        peers: Vec<PeerInfo>,
    },
    /// New incoming AirDrop transfer offer awaiting accept/decline.
    TransferIncoming {
        /// Transfer identifier.
        transfer_id: u64,
        /// Sender computer name.
        sender_name: String,
        /// Sender device model.
        sender_model: String,
        /// Offered display filenames.
        files: Vec<String>,
        /// Total declared byte size across offered files (0 if URL-only or unknown).
        #[serde(default)]
        total_bytes: u64,
        /// Offered URLs when this incoming transfer is a URL share.
        #[serde(default)]
        urls: Vec<String>,
        /// Optional base64-encoded preview thumbnail (`FileIcon` from `/Ask`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thumbnail_base64: Option<String>,
    },
    /// Incremental transfer progress update.
    TransferProgress {
        /// Transfer identifier.
        transfer_id: u64,
        /// Bytes transferred so far.
        bytes_transferred: u64,
        /// Total expected bytes.
        total_bytes: u64,
    },
    /// Transfer completed and committed safely with MotW.
    TransferCompleted {
        /// Transfer identifier.
        transfer_id: u64,
        /// Committed destination paths.
        committed_paths: Vec<String>,
        /// Total bytes transferred.
        total_bytes: u64,
    },
    /// Accepted URL share delivered from a nearby AirDrop sender (never auto-opened by service).
    UrlsReceived {
        /// Transfer identifier.
        transfer_id: u64,
        /// Sender computer name.
        sender_name: String,
        /// Received URL strings.
        urls: Vec<String>,
    },
    /// Transfer failed or was rejected by security policy.
    TransferFailed {
        /// Transfer identifier.
        transfer_id: u64,
        /// Safe diagnostic reason.
        reason: String,
    },
    /// Wi-Fi recovery completed (on startup crash recovery or manual restore).
    WifiRestored {
        /// Structured restoration report.
        report: RestoreReport,
    },
    /// Service shutdown was requested.
    ShutdownRequested,
}

/// Optional parameters for `RunDiagnostics`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDiagnosticsParams {
    /// When `true`, enforce strict M1 USB-only adapter evaluation.
    #[serde(default)]
    pub m1_usb_only: bool,
    /// When `true`, allow implemented Tier 3 experimental adapters (e.g. RTL8821AE) in evaluation.
    #[serde(default)]
    pub allow_experimental_tier3: bool,
    /// Optional locale (`"zh-CN"` or `"en-US"`).
    #[serde(default)]
    pub locale: Option<String>,
}

/// Optional parameters for `ExportRedactedDiagnostics`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRedactedDiagnosticsParams {
    /// Optional locale (`"zh-CN"` or `"en-US"`).
    #[serde(default)]
    pub locale: Option<String>,
    /// Optional output directory where JSON + Markdown files should also be written.
    #[serde(default)]
    pub output_dir: Option<PathBuf>,
}

/// Parameters for `SetVisibility`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetVisibilityParams {
    /// Desired visibility mode.
    pub mode: ServiceVisibilityMode,
    /// Optional requested duration in seconds when `mode == Everyone`.
    /// Capped at the service's configured maximum (default 600s / 10 minutes).
    #[serde(default)]
    pub duration_secs: Option<u64>,
}

/// Optional parameters for `EnableAirDrop`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableAirDropParams {
    /// Explicitly authorize built-in PCIe takeover if a Tier 2 adapter is present.
    #[serde(default)]
    pub allow_pcie_takeover: bool,
    /// Explicitly authorize experimental Tier 3 built-in PCIe takeover (e.g. RTL8821AE).
    #[serde(default)]
    pub allow_experimental_tier3: bool,
}

/// Parameters for `AcceptTransfer`, `DeclineTransfer`, and `CancelTransfer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferIdParams {
    /// Target transfer identifier.
    pub transfer_id: u64,
}

/// Parameters for `SendFiles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendFilesParams {
    /// Target peer ID or IPv6 socket address (`[fe80::...%scope]:8771`).
    pub target: String,
    /// Local file/directory paths to send.
    pub paths: Vec<PathBuf>,
}

/// Parameters for `WaitEvents` (Issue #5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitEventsParams {
    /// Return events with sequence number strictly greater than `since_seq`.
    #[serde(default)]
    pub since_seq: u64,
    /// Maximum long-poll wait in milliseconds (clamped to `0..=30_000`, default `5_000`).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Single sequenced event entry returned by `WaitEvents` (Issue #5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencedServiceEvent {
    /// Monotonically increasing event sequence number.
    pub seq: u64,
    /// Underlying [`ServiceEvent`].
    pub event: ServiceEvent,
}

/// Response payload for `WaitEvents` (Issue #5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitEventsResult {
    /// Per-start unique service runtime instance identifier so clients detect restarts and
    /// reset their `since_seq` cursor cleanly (Issue #5).
    #[serde(default)]
    pub instance_id: String,
    /// Latest event sequence number currently recorded by the service.
    pub latest_seq: u64,
    /// Ordered events with `seq > since_seq`.
    pub events: Vec<SequencedServiceEvent>,
}

/// Summary of an active pending incoming AirDrop offer returned by `ListPendingTransfers` (Issue #5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOfferSummary {
    /// Transfer identifier for `AcceptTransfer` / `DeclineTransfer`.
    pub transfer_id: u64,
    /// Sender computer name.
    pub sender_name: String,
    /// Optional sender model name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_model: Option<String>,
    /// Offered file display names.
    pub file_names: Vec<String>,
    /// Offered URLs (if URL share).
    #[serde(default)]
    pub urls: Vec<String>,
    /// Declared total byte size.
    pub total_bytes: u64,
    /// Optional Base64-encoded preview thumbnail (`FileIcon` from AirDrop `/Ask`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_base64: Option<String>,
}

/// Parameters for `SetReceiveDirectory` (Issue #15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetReceiveDirectoryParams {
    /// Target directory under the interactive user's profile where received files will be saved.
    pub path: PathBuf,
}

/// Default PCIe on-demand auto-release idle timeout in seconds (5 minutes).
pub const DEFAULT_AUTO_RELEASE_IDLE_SECS: u64 = 300;
/// Minimum allowed PCIe on-demand auto-release idle timeout in seconds.
pub const MIN_AUTO_RELEASE_IDLE_SECS: u64 = 60;
/// Maximum allowed PCIe on-demand auto-release idle timeout in seconds.
pub const MAX_AUTO_RELEASE_IDLE_SECS: u64 = 3600;

pub(crate) const fn default_auto_release_idle_secs() -> u64 {
    DEFAULT_AUTO_RELEASE_IDLE_SECS
}

/// Parameters for `SetDeviceName`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDeviceNameParams {
    /// Desired AirDrop device name (1..=63 trimmed non-control characters).
    pub device_name: String,
}

/// Response payload for `SetDeviceName`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDeviceNameResult {
    /// Validated, trimmed device name now active and persisted.
    pub device_name: String,
}

/// Response payload for `StartBluetoothService` (strictly scoped to `bthserv`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartBluetoothServiceResult {
    /// Whether `bthserv` is running after handling the request.
    pub started: bool,
    /// Whether `bthserv` was already running before handling the request.
    pub already_running: bool,
    /// Whether `bthserv` startup is blocked by `SERVICE_DISABLED` policy (never altered).
    pub disabled_by_policy: bool,
    /// Observed Windows service state (`"running"`, `"stopped"`, `"start_pending"`, `"unknown"`).
    pub service_state: String,
    /// Safe human-readable diagnostic summary.
    pub detail: String,
}

/// Parameters for `SendUrls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendUrlsParams {
    /// Target peer ID or IPv6 socket address (`[fe80::...%scope]:8771`).
    pub target: String,
    /// Strictly validated `http://` or `https://` URLs to share via AirDrop.
    pub urls: Vec<String>,
}

/// Parameters for `SetAutoReleasePolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAutoReleasePolicyParams {
    /// Whether idle single-card PCIe adapters automatically release back to OEM Wi-Fi.
    pub enabled: bool,
    /// Idle timeout in seconds before auto-release triggers (clamped to `60..=3600`, default `300`).
    #[serde(default = "default_auto_release_idle_secs")]
    pub idle_secs: u64,
}

/// Response payload for `SetAutoReleasePolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReleasePolicyResult {
    /// Whether idle single-card PCIe auto-release is enabled.
    pub enabled: bool,
    /// Effective clamped idle timeout in seconds (`60..=3600`).
    pub idle_secs: u64,
}

/// Parameters for `SignInIdentity` (zero plaintext passwords; DPAPI-protected at rest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInIdentityParams {
    /// Account hint (email/phone/alias), immediately redacted before storage.
    pub account_hint: String,
    /// Already-exchanged short-lived opaque session token (NEVER a plaintext password).
    pub session_token: String,
    /// X.509 identity certificate in PEM (or raw DER) format.
    pub cert_pem: String,
    /// Matching private key in PEM (or raw DER) format.
    pub private_key_pem: String,
    /// Unix timestamp (seconds) when this short-lived session/certificate expires.
    pub expires_at_unix: u64,
    /// Optional Apple ID DSID (derived deterministically from certificate fingerprint if omitted).
    #[serde(default)]
    pub account_dsid: Option<String>,
    /// Optional canonical email/phone identifiers of the signed-in account for BLE wake adverts.
    #[serde(default)]
    pub self_identifiers: Vec<String>,
    /// Whether cryptographically verified own devices may auto-accept incoming transfers.
    #[serde(default)]
    pub auto_accept_own_devices: bool,
    /// Optional base64-encoded Apple-signed CMS `SenderRecordData` blob attached to outbound
    /// AirDrop `/Discover` and `/Ask` requests so "Contacts Only" Apple devices recognize this PC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_record_b64: Option<String>,
    /// Optional default country calling code (e.g. `"+86"`, `"1"`, `"+82"`) used when
    /// normalizing local phone numbers in `self_identifiers` or `account_hint` (`CI-14`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_country_code: Option<String>,
}

/// Kind of trusted contact identifier accepted by `AddContact` / returned by `ListContacts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactIdentifierKind {
    /// Email address canonicalized to lowercase before SHA-256 hashing.
    Email,
    /// Phone number canonicalized to ITU-T E.164 (`+<digits>`) before SHA-256 hashing.
    Phone,
}

/// Public non-PII summary of a trusted contact entry returned by `ListContacts` and `AddContact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactSummary {
    /// User-supplied or redacted display label.
    pub label: String,
    /// Identifier kind (`"email"` or `"phone"`).
    pub kind: ContactIdentifierKind,
    /// 64-character lowercase SHA-256 hex digest of the canonical identifier.
    pub hash_hex: String,
    /// 4-character lowercase hex Apple Continuity BLE 2-byte short hash.
    pub ble_short_hash_hex: String,
}

/// Public summary of a cryptographically verified own device returned by `ListContacts` and `RegisterOwnDevice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDeviceSummary {
    /// Informational device name hint (UI only; never used for authentication).
    pub device_name: String,
    /// 64-character lowercase SHA-256 hex fingerprint of the device's X.509 certificate.
    pub cert_fingerprint_sha256: String,
}

/// Response payload for `ListContacts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListContactsResult {
    /// Trusted contacts registered for Contacts Only verification.
    pub contacts: Vec<ContactSummary>,
    /// Cryptographically verified own devices bound to the active Apple ID.
    pub own_devices: Vec<OwnDeviceSummary>,
}

/// Parameters for `AddContact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddContactParams {
    /// Display label for this contact (1..=64 trimmed non-control characters).
    pub label: String,
    /// Email address or E.164 phone number (canonicalized and hashed; raw PII is not persisted).
    pub identifier: String,
    /// Identifier kind (`"email"` or `"phone"`).
    pub kind: ContactIdentifierKind,
    /// Optional default country calling code (e.g. `"+86"`, `"1"`, `"+82"`) used when
    /// normalizing a local phone number that omits an explicit `+` prefix (`CI-14`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_country_code: Option<String>,
}

/// Parameters for `RemoveContact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveContactParams {
    /// 64-character SHA-256 hex digest of the contact to remove.
    pub hash_hex: String,
}

/// Response payload for `RemoveContact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveContactResult {
    /// `true` if a matching contact existed and was removed.
    pub removed: bool,
    /// Normalized lowercase 64-character SHA-256 hex digest.
    pub hash_hex: String,
}

/// Parameters for `RegisterOwnDevice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterOwnDeviceParams {
    /// Informational device name hint (1..=63 trimmed non-control chars; UI only).
    pub device_name: String,
    /// Device X.509 certificate in PEM (or DER) format.
    pub cert_pem: String,
}

/// Parameters for `RemoveOwnDevice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveOwnDeviceParams {
    /// 64-character SHA-256 hex fingerprint of the own device certificate to remove.
    pub cert_fingerprint_sha256: String,
}

/// Response payload for `RemoveOwnDevice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveOwnDeviceResult {
    /// `true` if a matching own device existed and was removed.
    pub removed: bool,
    /// Normalized lowercase 64-character SHA-256 certificate fingerprint.
    pub cert_fingerprint_sha256: String,
}

/// Parameters for `SetAutoAcceptOwnDevices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAutoAcceptOwnDevicesParams {
    /// Whether cryptographically verified own Apple devices should be auto-accepted.
    pub enabled: bool,
}

/// Response payload for `SetAutoAcceptOwnDevices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAutoAcceptOwnDevicesResult {
    /// Effective auto-accept policy for verified own Apple devices.
    pub auto_accept_own_devices: bool,
}

/// Kind of validated filesystem target inspected under the caller's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerPathKind {
    File,
    Dir,
    SymlinkOrSurrogate,
    Other,
}

/// One direct child entry enumerated under the caller's security context.
#[derive(Debug, Clone)]
pub(crate) struct CallerDirEntry {
    pub path: PathBuf,
    pub file_name: std::ffi::OsString,
    pub kind: CallerPathKind,
}

/// Verified caller identity attached to a Control Plane RPC session (Issues #1, #15, #19).
#[derive(Debug, Clone, Default)]
pub struct CallerIdentity {
    /// Windows user SID string (e.g. `S-1-5-21-...`), when extracted from the Named Pipe token.
    pub sid: Option<String>,
    /// Windows Terminal Services session ID (`GetNamedPipeClientSessionId`).
    pub session_id: Option<u32>,
    /// Optional user profile directory derived for the caller (for path confinement).
    pub user_profile_dir: Option<PathBuf>,
    /// `true` when the caller is LocalSystem, Administrators, or an in-process test harness.
    pub is_privileged: bool,
    /// Duplicated Windows impersonation token from the Named Pipe client for kernel-enforced
    /// per-caller file/directory ACL verification (Issue #1, Issue #15).
    #[cfg(windows)]
    pub impersonation_token: Option<std::sync::Arc<windows_pipe::OwnedImpersonationToken>>,
}

impl CallerIdentity {
    /// Verifies that the connected Named Pipe caller (not `LocalSystem`) has OS-enforced
    /// read (or write, for receive directories) permission on `path` without following reparse
    /// points (Issues #1, #15).
    pub fn verify_path_access(&self, path: &std::path::Path, require_write: bool) -> Result<()> {
        #[cfg(windows)]
        {
            if !self.is_privileged {
                let Some(token) = self.impersonation_token.as_ref() else {
                    return Err(ServiceError::SddlPolicyViolation {
                        reason: "caller impersonation token unavailable; refusing LocalSystem path access"
                            .into(),
                    });
                };
                token.verify_path_access(path, require_write)?;
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (path, require_write);
        }
        Ok(())
    }

    /// Creates `path` (and missing parent directories) under the caller's impersonated Windows
    /// token when non-privileged so new receive directories are owned by the interactive user
    /// rather than `LocalSystem`.
    pub fn create_dir_all(&self, path: &std::path::Path) -> Result<()> {
        #[cfg(windows)]
        {
            if !self.is_privileged {
                let Some(token) = self.impersonation_token.as_ref() else {
                    return Err(ServiceError::SddlPolicyViolation {
                        reason: "caller impersonation token unavailable; refusing LocalSystem directory creation"
                            .into(),
                    });
                };
                return token.create_dir_all(path);
            }
        }
        std::fs::create_dir_all(path).map_err(|e| ServiceError::io("create receive directory", e))
    }

    /// Opens `path` for read strictly under the caller's own impersonated Windows token with
    /// `FILE_FLAG_OPEN_REPARSE_POINT` and verifies `GetFinalPathNameByHandleW` against blocked
    /// system paths, returning the already-open `File` handle so `SendFiles` is completely
    /// immune to TOCTOU junction/symlink swaps (Issue #1).
    pub fn open_file_for_read(&self, path: &std::path::Path) -> Result<std::fs::File> {
        #[cfg(windows)]
        {
            if !self.is_privileged {
                let Some(token) = self.impersonation_token.as_ref() else {
                    return Err(ServiceError::SddlPolicyViolation {
                        reason:
                            "caller impersonation token unavailable; refusing LocalSystem file read"
                                .into(),
                    });
                };
                return token.open_file_for_read(path);
            }
            windows_pipe::open_file_for_read_current_thread(path)
        }
        #[cfg(not(windows))]
        {
            let meta = std::fs::symlink_metadata(path)
                .map_err(|e| ServiceError::io("stat file for send", e))?;
            if meta.file_type().is_symlink() {
                return Err(ServiceError::SddlPolicyViolation {
                    reason: format!("path '{}' is a symlink and is rejected", path.display()),
                });
            }
            if let Ok(canon) = std::fs::canonicalize(path)
                && crate::runtime::is_restricted_system_path(&canon)
            {
                return Err(ServiceError::SddlPolicyViolation {
                    reason: format!(
                        "canonical path '{}' resolves inside a restricted system directory",
                        canon.display()
                    ),
                });
            }
            std::fs::File::open(path).map_err(|e| ServiceError::io("open file for send", e))
        }
    }

    /// Inspects a `SendFiles` target under the caller's security context, rejecting
    /// name-surrogate reparse points (symlinks/junctions) and ancestor junctions resolving
    /// into restricted OS directories while preserving OneDrive cloud placeholder support.
    pub(crate) fn stat_send_target(&self, path: &std::path::Path) -> Result<CallerPathKind> {
        #[cfg(windows)]
        {
            if !self.is_privileged {
                let Some(token) = self.impersonation_token.as_ref() else {
                    return Err(ServiceError::SddlPolicyViolation {
                        reason:
                            "caller impersonation token unavailable; refusing LocalSystem path stat"
                                .into(),
                    });
                };
                return token.stat_send_target(path);
            }
            windows_pipe::stat_send_target_current_thread(path)
        }
        #[cfg(not(windows))]
        {
            let meta =
                std::fs::symlink_metadata(path).map_err(|_| ServiceError::InvalidParams {
                    reason: format!("file or directory does not exist: {}", path.display()),
                })?;
            if meta.file_type().is_symlink() {
                return Ok(CallerPathKind::SymlinkOrSurrogate);
            }
            if let Ok(canon) = std::fs::canonicalize(path)
                && crate::runtime::is_restricted_system_path(&canon)
            {
                return Err(ServiceError::SddlPolicyViolation {
                    reason: format!(
                        "canonical path '{}' resolves inside a restricted system directory",
                        canon.display()
                    ),
                });
            }
            if meta.is_dir() {
                Ok(CallerPathKind::Dir)
            } else if meta.is_file() {
                Ok(CallerPathKind::File)
            } else {
                Ok(CallerPathKind::Other)
            }
        }
    }

    /// Enumerates direct child entries of `dir_path` strictly under the caller's security
    /// context, validating that the opened directory handle is neither a symlink/junction
    /// nor resolved via an ancestor junction into a restricted system directory.
    pub(crate) fn read_dir_entries(
        &self,
        dir_path: &std::path::Path,
    ) -> Result<Vec<CallerDirEntry>> {
        #[cfg(windows)]
        {
            if !self.is_privileged {
                let Some(token) = self.impersonation_token.as_ref() else {
                    return Err(ServiceError::SddlPolicyViolation {
                        reason:
                            "caller impersonation token unavailable; refusing LocalSystem dir read"
                                .into(),
                    });
                };
                return token.read_dir_entries(dir_path);
            }
            windows_pipe::read_dir_entries_current_thread(dir_path)
        }
        #[cfg(not(windows))]
        {
            if let Ok(canon) = std::fs::canonicalize(dir_path)
                && crate::runtime::is_restricted_system_path(&canon)
            {
                return Err(ServiceError::SddlPolicyViolation {
                    reason: format!(
                        "canonical directory '{}' resolves inside a restricted system directory",
                        canon.display()
                    ),
                });
            }
            let mut raw_entries: Vec<std::fs::DirEntry> = std::fs::read_dir(dir_path)
                .map_err(|e| ServiceError::io("read directory for SendFiles", e))?
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(|e| ServiceError::io("iterate directory for SendFiles", e))?;
            raw_entries.sort_by_key(|e| e.file_name());
            let mut out = Vec::with_capacity(raw_entries.len());
            for entry in raw_entries {
                let child_path = entry.path();
                let meta = std::fs::symlink_metadata(&child_path)
                    .map_err(|e| ServiceError::io("stat directory entry for SendFiles", e))?;
                let kind = if meta.file_type().is_symlink() {
                    CallerPathKind::SymlinkOrSurrogate
                } else if meta.is_dir() {
                    CallerPathKind::Dir
                } else if meta.is_file() {
                    CallerPathKind::File
                } else {
                    CallerPathKind::Other
                };
                out.push(CallerDirEntry {
                    path: child_path,
                    file_name: entry.file_name(),
                    kind,
                });
            }
            Ok(out)
        }
    }
}

/// Encodes and writes a length-prefixed JSON frame onto any `AsyncWrite` stream.
pub async fn write_rpc_frame<W, T>(writer: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg).map_err(|e| ServiceError::Ipc {
        reason: format!("failed to serialize RPC frame: {e}"),
    })?;
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(ServiceError::Ipc {
            reason: format!(
                "RPC frame size {} exceeds limit {}",
                payload.len(),
                MAX_RPC_FRAME_BYTES
            ),
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    writer
        .write_all(&frame)
        .await
        .map_err(|e| ServiceError::io("write RPC frame", e))?;
    writer
        .flush()
        .await
        .map_err(|e| ServiceError::io("flush RPC frame", e))?;
    Ok(())
}

/// Reads and decodes a length-prefixed JSON frame from any `AsyncRead` stream.
///
/// Returns `Ok(None)` on clean EOF before the length header.
pub async fn read_rpc_frame<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ServiceError::io("read RPC frame length", e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(ServiceError::Ipc {
            reason: format!("invalid RPC frame length {len} (max {MAX_RPC_FRAME_BYTES})"),
        });
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| ServiceError::io("read RPC frame payload", e))?;
    let parsed = serde_json::from_slice(&buf).map_err(|e| ServiceError::Ipc {
        reason: format!("failed to deserialize RPC JSON payload: {e}"),
    })?;
    Ok(Some(parsed))
}

/// Serves Control Plane v1 JSON-RPC requests over any portable async stream until EOF.
pub async fn serve_rpc_stream<S, F, Fut>(mut stream: S, handler: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(ControlRpcRequest) -> Fut,
    Fut: Future<Output = ControlRpcResponse>,
{
    while let Some(request) = read_rpc_frame::<S, ControlRpcRequest>(&mut stream).await? {
        let response = handler(request).await;
        write_rpc_frame(&mut stream, &response).await?;
    }
    Ok(())
}

/// Serves Control Plane v1 JSON-RPC requests over any portable async stream until EOF or
/// `shutdown` signals `true`, guaranteeing any in-flight RPC response (including `Shutdown`)
/// is completely written and flushed before returning.
pub async fn serve_rpc_stream_until_shutdown<S, F, Fut>(
    mut stream: S,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    handler: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(ControlRpcRequest) -> Fut,
    Fut: Future<Output = ControlRpcResponse>,
{
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            read_res = read_rpc_frame::<S, ControlRpcRequest>(&mut stream) => {
                match read_res? {
                    Some(request) => {
                        let is_shutdown_req = request.method == RpcMethod::Shutdown.as_str();
                        let response = handler(request).await;
                        write_rpc_frame(&mut stream, &response).await?;
                        if is_shutdown_req || *shutdown.borrow() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    Ok(())
}

/// Portable async Control Plane v1 RPC client backed by any `AsyncRead + AsyncWrite` stream.
pub struct ControlRpcClient<S> {
    stream: S,
    next_id: u64,
}

impl<S> ControlRpcClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps an already connected async transport stream.
    pub fn new(stream: S) -> Self {
        Self { stream, next_id: 1 }
    }

    /// Sends an allowlisted [`RpcMethod`] call and awaits the matching [`ControlRpcResponse`].
    pub async fn call(
        &mut self,
        method: RpcMethod,
        params: serde_json::Value,
    ) -> Result<ControlRpcResponse> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = ControlRpcRequest::new(id, method, params);
        self.send_raw(req).await
    }

    /// Sends an arbitrary [`ControlRpcRequest`] (for negative/version/allowlist testing).
    pub async fn send_raw(&mut self, request: ControlRpcRequest) -> Result<ControlRpcResponse> {
        write_rpc_frame(&mut self.stream, &request).await?;
        read_rpc_frame::<S, ControlRpcResponse>(&mut self.stream)
            .await?
            .ok_or_else(|| ServiceError::Ipc {
                reason: "control plane closed before sending RPC response".into(),
            })
    }
}

/// Portable in-memory full-duplex transport pair for hardware-free cross-platform CI tests.
pub struct DuplexRpcTransport;

impl DuplexRpcTransport {
    /// Creates a connected `(client, server_stream)` pair backed by `tokio::io::duplex`.
    pub fn pair(buffer_size: usize) -> (ControlRpcClient<DuplexStream>, DuplexStream) {
        let (client_stream, server_stream) = tokio::io::duplex(buffer_size);
        (ControlRpcClient::new(client_stream), server_stream)
    }
}

/// Real Windows ACL-protected Named Pipe server & client (`\\.\pipe\JustDrop.Control.v1`).
///
/// Enforces:
/// - Strict SDDL DACL via [`crate::acl::WindowsSecurityAttributes`] (`SY`, `BA`, `IU` only)
/// - `PIPE_REJECT_REMOTE_CLIENTS` (kernel-level rejection of SMB/network pipe connections)
/// - `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial bind to prevent pipe squatting
#[cfg(windows)]
pub mod windows_pipe {
    use super::{
        CONTROL_PIPE_PATH, CallerDirEntry, CallerIdentity, CallerPathKind, ControlRpcRequest,
        ControlRpcResponse, MAX_RPC_FRAME_BYTES, RpcMethod, read_rpc_frame, write_rpc_frame,
    };
    use crate::acl::{CONTROL_PIPE_SDDL, WindowsSecurityAttributes};
    use crate::error::{Result, ServiceError};
    use std::ffi::c_void;
    use std::future::Future;
    use std::os::windows::io::AsRawHandle;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::sync::watch;
    use tokio::task::JoinSet;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{
        DuplicateToken, GetTokenInformation, ImpersonateLoggedOnUser, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, RevertToSelf, SECURITY_ATTRIBUTES, SecurityImpersonation,
        TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_NONE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileAttributeTagInfo, FlushFileBuffers, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, OPEN_EXISTING, ReOpenFile, ReadFile, SECURITY_IMPERSONATION,
        SECURITY_SQOS_PRESENT, VOLUME_NAME_DOS, WriteFile,
    };
    use windows::Win32::System::Pipes::{GetNamedPipeClientSessionId, ImpersonateNamedPipeClient};
    use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    use windows::core::{PCWSTR, PWSTR};

    /// Maximum concurrent local pipe instances served simultaneously.
    pub const DEFAULT_MAX_PIPE_INSTANCES: u32 = 16;

    /// Default Named Pipe TX/RX buffer size (64 KiB).
    pub const DEFAULT_PIPE_BUFFER_SIZE: u32 = 64 * 1024;

    /// Owned Win32 `HANDLE` closed automatically on drop.
    pub struct OwnedPipeHandle(HANDLE);

    impl OwnedPipeHandle {
        /// Returns the raw Win32 handle.
        pub const fn raw(&self) -> HANDLE {
            self.0
        }

        /// Reads a length-prefixed JSON frame synchronously from the pipe handle.
        pub fn read_frame_sync<T: for<'de> serde::Deserialize<'de>>(&self) -> Result<Option<T>> {
            let mut len_buf = [0u8; 4];
            if !read_exact_handle(self.0, &mut len_buf)? {
                return Ok(None);
            }
            let len = u32::from_le_bytes(len_buf) as usize;
            if len == 0 || len > MAX_RPC_FRAME_BYTES {
                return Err(ServiceError::Ipc {
                    reason: format!("invalid pipe frame length {len} (max {MAX_RPC_FRAME_BYTES})"),
                });
            }
            let mut payload = vec![0u8; len];
            if !read_exact_handle(self.0, &mut payload)? {
                return Err(ServiceError::Ipc {
                    reason: "unexpected EOF while reading pipe frame payload".into(),
                });
            }
            let msg = serde_json::from_slice(&payload).map_err(|e| ServiceError::Ipc {
                reason: format!("failed to parse pipe JSON payload: {e}"),
            })?;
            Ok(Some(msg))
        }

        /// Writes a length-prefixed JSON frame synchronously to the pipe handle.
        pub fn write_frame_sync<T: serde::Serialize>(&self, msg: &T) -> Result<()> {
            let payload = serde_json::to_vec(msg).map_err(|e| ServiceError::Ipc {
                reason: format!("failed to serialize pipe JSON payload: {e}"),
            })?;
            if payload.len() > MAX_RPC_FRAME_BYTES {
                return Err(ServiceError::Ipc {
                    reason: format!(
                        "pipe frame size {} exceeds max {}",
                        payload.len(),
                        MAX_RPC_FRAME_BYTES
                    ),
                });
            }
            let mut frame = Vec::with_capacity(4 + payload.len());
            frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            frame.extend_from_slice(&payload);
            write_all_handle(self.0, &frame)?;
            // SAFETY: `self.0` is an open pipe handle owned by this wrapper.
            unsafe {
                let _ = FlushFileBuffers(self.0);
            }
            Ok(())
        }
    }

    impl Drop for OwnedPipeHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this struct.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    // SAFETY: Win32 pipe HANDLEs are thread-safe OS kernel handles when accessed sequentially.
    unsafe impl Send for OwnedPipeHandle {}
    unsafe impl Sync for OwnedPipeHandle {}

    /// Configuration for [`WindowsNamedPipeServer`].
    #[derive(Debug, Clone)]
    pub struct WindowsPipeConfig {
        /// Pipe path (defaults to `\\.\pipe\JustDrop.Control.v1`).
        pub pipe_path: String,
        /// Strict SDDL string (defaults to [`CONTROL_PIPE_SDDL`]).
        pub sddl: String,
        /// Maximum simultaneous local client instances.
        pub max_instances: u32,
    }

    impl Default for WindowsPipeConfig {
        fn default() -> Self {
            Self {
                pipe_path: CONTROL_PIPE_PATH.to_string(),
                sddl: CONTROL_PIPE_SDDL.to_string(),
                max_instances: DEFAULT_MAX_PIPE_INSTANCES,
            }
        }
    }

    /// Owned duplicated Win32 impersonation token closed automatically on drop.
    #[derive(Debug)]
    pub struct OwnedImpersonationToken(HANDLE);

    // SAFETY: Win32 token handles are kernel objects safe to share across threads for brief
    // ImpersonateLoggedOnUser -> CreateFileW -> RevertToSelf checks.
    unsafe impl Send for OwnedImpersonationToken {}
    unsafe impl Sync for OwnedImpersonationToken {}

    impl Drop for OwnedImpersonationToken {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    struct RevertGuard;
    impl Drop for RevertGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RevertToSelf();
            }
        }
    }

    const IO_REPARSE_TAG_IS_NAME_SURROGATE: u32 = 0x2000_0000;

    struct OwnedWinHandle(HANDLE);
    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    fn resolve_final_path_for_handle(
        handle: HANDLE,
        display_path: &std::path::Path,
    ) -> Result<String> {
        let mut buf = vec![0u16; 1024];
        let mut len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, VOLUME_NAME_DOS) };
        if len as usize >= buf.len() && len <= 32_768 {
            buf.resize(len as usize + 1, 0);
            len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, VOLUME_NAME_DOS) };
        }
        if len == 0 || (len as usize) >= buf.len() {
            return Err(ServiceError::SddlPolicyViolation {
                reason: format!(
                    "unable to resolve canonical path for opened handle '{}'",
                    display_path.display()
                ),
            });
        }
        let final_str = String::from_utf16_lossy(&buf[..len as usize]);
        let stripped = final_str
            .strip_prefix(r"\\?\")
            .unwrap_or(final_str.as_str());
        if crate::runtime::is_restricted_system_path(std::path::Path::new(stripped)) {
            return Err(ServiceError::SddlPolicyViolation {
                reason: format!(
                    "canonical path '{}' resolves inside a restricted system directory",
                    stripped
                ),
            });
        }
        Ok(final_str)
    }

    fn inspect_handle_tag_info(handle: HANDLE) -> Result<FILE_ATTRIBUTE_TAG_INFO> {
        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .map_err(|e| ServiceError::io("query FileAttributeTagInfo", e.into()))?;
        Ok(tag_info)
    }

    fn is_name_surrogate_tag(tag_info: &FILE_ATTRIBUTE_TAG_INFO) -> bool {
        (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
            && (tag_info.ReparseTag & IO_REPARSE_TAG_IS_NAME_SURROGATE) != 0
    }

    pub(super) fn stat_send_target_current_thread(
        path: &std::path::Path,
    ) -> Result<CallerPathKind> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                share_mode,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(|e| ServiceError::SddlPolicyViolation {
            reason: format!(
                "caller cannot inspect '{}' without reparse traversal: {e}",
                path.display()
            ),
        })?;
        let guard = OwnedWinHandle(handle);
        let tag_info = inspect_handle_tag_info(guard.0)?;
        if is_name_surrogate_tag(&tag_info) {
            return Ok(CallerPathKind::SymlinkOrSurrogate);
        }
        let _ = resolve_final_path_for_handle(guard.0, path)?;
        if (tag_info.FileAttributes & FILE_ATTRIBUTE_DEVICE.0) != 0 {
            Ok(CallerPathKind::Other)
        } else if (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            Ok(CallerPathKind::Dir)
        } else {
            Ok(CallerPathKind::File)
        }
    }

    pub(super) fn read_dir_entries_current_thread(
        dir_path: &std::path::Path,
    ) -> Result<Vec<CallerDirEntry>> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = dir_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                share_mode,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(|e| ServiceError::SddlPolicyViolation {
            reason: format!(
                "caller cannot open directory '{}' without reparse traversal: {e}",
                dir_path.display()
            ),
        })?;
        // Hold the verified directory handle open while enumerating its entries.
        let dir_guard = OwnedWinHandle(handle);
        let tag_info = inspect_handle_tag_info(dir_guard.0)?;
        if is_name_surrogate_tag(&tag_info) {
            return Err(ServiceError::SddlPolicyViolation {
                reason: format!(
                    "directory '{}' is a symlink/junction reparse point and is rejected",
                    dir_path.display()
                ),
            });
        }
        if (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
            return Err(ServiceError::InvalidParams {
                reason: format!("path '{}' is not a directory", dir_path.display()),
            });
        }
        let final_dir = resolve_final_path_for_handle(dir_guard.0, dir_path)?;
        let mut raw_entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&final_dir)
            .map_err(|e| ServiceError::io("read directory for SendFiles", e))?
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|e| ServiceError::io("iterate directory for SendFiles", e))?;
        raw_entries.sort_by_key(|e| e.file_name());

        let mut out = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            let file_name = entry.file_name();
            let child_path = dir_path.join(&file_name);
            let kind = stat_send_target_current_thread(&child_path)?;
            out.push(CallerDirEntry {
                path: child_path,
                file_name,
                kind,
            });
        }
        Ok(out)
    }

    pub(super) fn open_file_for_read_current_thread(
        path: &std::path::Path,
    ) -> Result<std::fs::File> {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::{FromRawHandle, RawHandle};

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                share_mode,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| ServiceError::SddlPolicyViolation {
            reason: format!(
                "caller cannot read '{}' without reparse traversal: {e}",
                path.display()
            ),
        })?;

        // Wrap in `std::fs::File` immediately so handle is always closed on error paths.
        let mut file = unsafe { std::fs::File::from_raw_handle(handle.0 as RawHandle) };
        let mut active_handle = handle;

        // Inspect reparse tag: reject name-surrogate reparse points (symlinks/junctions,
        // bit 0x2000_0000), while allowing non-surrogate cloud placeholders (e.g. OneDrive
        // Files On-Demand) by re-opening the SAME verified handle without OPEN_REPARSE_POINT.
        if let Ok(tag_info) = inspect_handle_tag_info(active_handle)
            && (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
        {
            if is_name_surrogate_tag(&tag_info) {
                return Err(ServiceError::SddlPolicyViolation {
                    reason: format!(
                        "path '{}' is a symlink/junction reparse point and is rejected",
                        path.display()
                    ),
                });
            }
            // Non-surrogate reparse point (e.g. OneDrive cloud placeholder / Dedup): re-open
            // the SAME verified handle without FILE_FLAG_OPEN_REPARSE_POINT to allow hydration.
            let reopened = unsafe {
                ReOpenFile(
                    active_handle,
                    FILE_GENERIC_READ.0,
                    share_mode,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                )
            }
            .map_err(|e| {
                ServiceError::io("re-open cloud placeholder file for hydration", e.into())
            })?;
            file = unsafe { std::fs::File::from_raw_handle(reopened.0 as RawHandle) };
            active_handle = reopened;
        }

        let meta = file
            .metadata()
            .map_err(|e| ServiceError::io("stat opened send file", e))?;
        if !meta.is_file() {
            return Err(ServiceError::InvalidParams {
                reason: format!(
                    "path '{}' is not a regular file (reparse points and directories are rejected)",
                    path.display()
                ),
            });
        }

        let _ = resolve_final_path_for_handle(active_handle, path)?;
        Ok(file)
    }

    impl OwnedImpersonationToken {
        /// Briefly impersonates the Named Pipe caller on the current thread to verify that the
        /// caller's own Windows token (not `LocalSystem`) is permitted to open `path` (or its
        /// nearest existing ancestor when creating a new directory) without following name-surrogate
        /// reparse points or ancestor junctions into restricted OS directories.
        pub fn verify_path_access(
            &self,
            path: &std::path::Path,
            require_write: bool,
        ) -> Result<()> {
            use std::os::windows::ffi::OsStrExt;

            // SAFETY: Impersonates the caller's duplicated token for path resolution + `CreateFileW`,
            // and `RevertGuard` guarantees `RevertToSelf` executes on every return path.
            unsafe {
                ImpersonateLoggedOnUser(self.0).map_err(|e| ServiceError::SddlPolicyViolation {
                    reason: format!("failed to impersonate caller token for access check: {e}"),
                })?;
            }
            let _revert = RevertGuard;

            let probe_path = if path.exists() {
                path.to_path_buf()
            } else if require_write {
                let mut cur = path.parent();
                let mut found = None;
                while let Some(p) = cur {
                    if p.exists() {
                        found = Some(p.to_path_buf());
                        break;
                    }
                    cur = p.parent();
                }
                found.ok_or_else(|| ServiceError::InvalidParams {
                    reason: format!(
                        "receive directory '{}' has no existing parent directory",
                        path.display()
                    ),
                })?
            } else {
                return Err(ServiceError::InvalidParams {
                    reason: format!("file does not exist: {}", path.display()),
                });
            };

            let wide: Vec<u16> = probe_path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let desired_access = if require_write {
                FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0
            } else {
                FILE_GENERIC_READ.0
            };
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    desired_access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                    None,
                )
            }
            .map_err(|e| ServiceError::SddlPolicyViolation {
                reason: format!(
                    "caller does not have permission to access '{}': {e}",
                    probe_path.display()
                ),
            })?;
            let guard = OwnedWinHandle(handle);

            let tag_info = inspect_handle_tag_info(guard.0)?;
            if is_name_surrogate_tag(&tag_info) {
                return Err(ServiceError::SddlPolicyViolation {
                    reason: format!(
                        "path '{}' is a symlink/junction reparse point and is rejected",
                        probe_path.display()
                    ),
                });
            }
            let _ = resolve_final_path_for_handle(guard.0, &probe_path)?;
            Ok(())
        }

        /// Creates `path` under the caller's own impersonated Windows token so the created
        /// directory inherits the user's owner and ACL instead of `LocalSystem`.
        pub fn create_dir_all(&self, path: &std::path::Path) -> Result<()> {
            unsafe {
                ImpersonateLoggedOnUser(self.0).map_err(|e| ServiceError::SddlPolicyViolation {
                    reason: format!(
                        "failed to impersonate caller token for directory creation: {e}"
                    ),
                })?;
            }
            let _revert = RevertGuard;
            std::fs::create_dir_all(path)
                .map_err(|e| ServiceError::io("create receive directory as caller", e))
        }

        /// Opens a regular file strictly while impersonating the Named Pipe caller with
        /// `FILE_FLAG_OPEN_REPARSE_POINT`, validates `GetFinalPathNameByHandleW` on that exact
        /// open handle to block junction/symlink swaps, and returns the live `std::fs::File`
        /// handle (eliminating the `SendFiles` TOCTOU window, Issue #1).
        pub fn open_file_for_read(&self, path: &std::path::Path) -> Result<std::fs::File> {
            unsafe {
                ImpersonateLoggedOnUser(self.0).map_err(|e| ServiceError::SddlPolicyViolation {
                    reason: format!("failed to impersonate caller token for file open: {e}"),
                })?;
            }
            let _revert = RevertGuard;
            open_file_for_read_current_thread(path)
        }

        /// Inspects a `SendFiles` target strictly under caller impersonation.
        pub(super) fn stat_send_target(&self, path: &std::path::Path) -> Result<CallerPathKind> {
            unsafe {
                ImpersonateLoggedOnUser(self.0).map_err(|e| ServiceError::SddlPolicyViolation {
                    reason: format!("failed to impersonate caller token for path stat: {e}"),
                })?;
            }
            let _revert = RevertGuard;
            stat_send_target_current_thread(path)
        }

        /// Enumerates direct child entries of `dir_path` strictly under caller impersonation.
        pub(super) fn read_dir_entries(
            &self,
            dir_path: &std::path::Path,
        ) -> Result<Vec<CallerDirEntry>> {
            unsafe {
                ImpersonateLoggedOnUser(self.0).map_err(|e| ServiceError::SddlPolicyViolation {
                    reason: format!("failed to impersonate caller token for dir read: {e}"),
                })?;
            }
            let _revert = RevertGuard;
            read_dir_entries_current_thread(dir_path)
        }
    }

    /// Extracts the connected client's session ID, user SID, and duplicated impersonation token
    /// by impersonating the Named Pipe client briefly (`ImpersonateNamedPipeClient` + `OpenThreadToken` + `RevertToSelf`).
    fn extract_pipe_caller_identity(raw_handle: HANDLE) -> CallerIdentity {
        let mut session_id = 0u32;
        let session_opt =
            if unsafe { GetNamedPipeClientSessionId(raw_handle, &mut session_id) }.is_ok() {
                Some(session_id)
            } else {
                None
            };

        let mut sid_opt = None;
        let mut imp_token_opt = None;
        if unsafe { ImpersonateNamedPipeClient(raw_handle) }.is_ok() {
            let mut token = HANDLE::default();
            let thread = unsafe { GetCurrentThread() };
            if unsafe {
                OpenThreadToken(
                    thread,
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE,
                    true,
                    &mut token,
                )
            }
            .is_ok()
            {
                let mut needed = 0u32;
                let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
                if needed > 0 && needed <= 64 * 1024 {
                    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
                    if unsafe {
                        GetTokenInformation(
                            token,
                            TokenUser,
                            Some(buf.as_mut_ptr().cast()),
                            needed,
                            &mut needed,
                        )
                    }
                    .is_ok()
                    {
                        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
                        let mut pwstr = PWSTR::null();
                        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut pwstr) }.is_ok()
                            && !pwstr.is_null()
                        {
                            sid_opt = unsafe { pwstr.to_string().ok() };
                            unsafe {
                                let _ = LocalFree(Some(HLOCAL(pwstr.0.cast())));
                            }
                        }
                    }
                }
                let mut dup = HANDLE::default();
                if unsafe { DuplicateToken(token, SecurityImpersonation, &mut dup) }.is_ok()
                    && !dup.is_invalid()
                    && !dup.0.is_null()
                {
                    imp_token_opt = Some(Arc::new(OwnedImpersonationToken(dup)));
                }
                unsafe {
                    let _ = CloseHandle(token);
                }
            }
            unsafe {
                let _ = RevertToSelf();
            }
        }

        let is_privileged = matches!(sid_opt.as_deref(), Some("S-1-5-18" | "S-1-5-32-544"));
        CallerIdentity {
            sid: sid_opt,
            session_id: session_opt,
            user_profile_dir: None,
            is_privileged,
            impersonation_token: imp_token_opt,
        }
    }

    /// Windows Named Pipe control plane listener using overlapped async Tokio I/O
    /// (`ServerOptions` + SDDL + `reject_remote_clients` + `first_pipe_instance`).
    ///
    /// Solves Issues #8 & #9:
    /// - Keeps a listening pipe instance alive continuously across the service lifetime;
    /// - Spawns a concurrent Tokio task per accepted client (App + WaitEvents + CLI + ShellExt);
    /// - Cancels cleanly on shutdown without hanging in blocking `ConnectNamedPipe`/`ReadFile`.
    pub struct WindowsNamedPipeServer {
        config: WindowsPipeConfig,
        security: Arc<WindowsSecurityAttributes>,
        first_bound: bool,
    }

    impl WindowsNamedPipeServer {
        /// Validates the SDDL policy and initializes the Named Pipe server factory.
        pub fn new(config: WindowsPipeConfig) -> Result<Self> {
            let security = Arc::new(WindowsSecurityAttributes::from_sddl(&config.sddl)?);
            Ok(Self {
                config,
                security,
                first_bound: false,
            })
        }

        /// Creates one overlapped ACL-protected [`NamedPipeServer`] instance, returning
        /// `Ok(None)` when already bound and all `max_instances` slots are currently busy
        /// (`ERROR_PIPE_BUSY`) so the accept loop can back off instead of terminating.
        fn try_create_overlapped_instance(&mut self) -> Result<Option<NamedPipeServer>> {
            let mut sa: SECURITY_ATTRIBUTES = self.security.as_security_attributes();
            let first = !self.first_bound;
            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(first)
                .reject_remote_clients(true)
                .in_buffer_size(DEFAULT_PIPE_BUFFER_SIZE)
                .out_buffer_size(DEFAULT_PIPE_BUFFER_SIZE)
                .max_instances(self.config.max_instances.clamp(2, 254) as usize);

            // SAFETY: `sa` points to a valid security descriptor owned by `self.security` for the
            // duration of `create_with_security_attributes_raw`.
            match unsafe {
                opts.create_with_security_attributes_raw(
                    &self.config.pipe_path,
                    (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
                )
            } {
                Ok(server) => {
                    self.first_bound = true;
                    Ok(Some(server))
                }
                Err(e) if !first && e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) => Ok(None),
                Err(e) => Err(ServiceError::io(
                    format!("CreateNamedPipeW({})", self.config.pipe_path),
                    e,
                )),
            }
        }

        /// Accepts concurrent local clients using overlapped async I/O until `shutdown` signals `true`.
        ///
        /// Uses a sticky `watch::Receiver<bool>` instead of `Notify::notify_waiters` so a stop
        /// signal arriving between loop iterations is never lost (Issue #9), handles
        /// `max_instances` saturation (`ERROR_PIPE_BUSY`) by waiting for an active client task
        /// to complete instead of terminating, and drains in-flight client RPC responses cleanly.
        pub async fn serve_until_shutdown<F, Fut>(
            &mut self,
            mut shutdown: watch::Receiver<bool>,
            handler: Arc<F>,
        ) -> Result<()>
        where
            F: Fn(ControlRpcRequest, CallerIdentity) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = ControlRpcResponse> + Send,
        {
            if *shutdown.borrow() {
                return Ok(());
            }
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let mut client_tasks: JoinSet<()> = JoinSet::new();
            let mut next_server = self.try_create_overlapped_instance()?;

            loop {
                while client_tasks.try_join_next().is_some() {}

                if *shutdown.borrow() {
                    let _ = cancel_tx.send(true);
                    break;
                }

                if next_server.is_none() {
                    match self.try_create_overlapped_instance()? {
                        Some(srv) => next_server = Some(srv),
                        None => {
                            // All `max_instances` slots are currently occupied; wait for a client
                            // to disconnect, a short retry interval, or service shutdown.
                            tokio::select! {
                                biased;
                                changed = shutdown.changed() => {
                                    if changed.is_err() || *shutdown.borrow() {
                                        let _ = cancel_tx.send(true);
                                        break;
                                    }
                                }
                                _ = client_tasks.join_next(), if !client_tasks.is_empty() => {}
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                            continue;
                        }
                    }
                }

                let server_ref = next_server.as_mut().expect("next_server initialized");
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            let _ = cancel_tx.send(true);
                            break;
                        }
                    }
                    connect_res = server_ref.connect() => {
                        let connected = next_server.take().expect("next_server present");
                        if let Err(err) = connect_res {
                            tracing::warn!("Control Pipe connect() failed: {err}");
                            drop(connected);
                            next_server = self.try_create_overlapped_instance()?;
                            continue;
                        }
                        // Create the replacement listening instance IMMEDIATELY when a slot is
                        // available so there is never a squatting gap (Issue #8). If all
                        // `max_instances` slots are busy (`Ok(None)`), the next iteration waits
                        // cleanly for a client slot to free up instead of aborting the server.
                        next_server = self.try_create_overlapped_instance()?;

                        let raw_handle = HANDLE(connected.as_raw_handle());
                        let caller = extract_pipe_caller_identity(raw_handle);
                        let client_handler = Arc::clone(&handler);
                        let mut client_cancel = cancel_rx.clone();

                        client_tasks.spawn(async move {
                            let mut stream = connected;
                            let mut wrote_final_shutdown_response = false;
                            loop {
                                if *client_cancel.borrow() {
                                    break;
                                }
                                tokio::select! {
                                    biased;
                                    changed = client_cancel.changed() => {
                                        if changed.is_err() || *client_cancel.borrow() {
                                            break;
                                        }
                                    }
                                    read_res = read_rpc_frame::<_, ControlRpcRequest>(&mut stream) => {
                                        match read_res {
                                            Ok(Some(req)) => {
                                                let is_shutdown_req =
                                                    req.method == RpcMethod::Shutdown.as_str();
                                                let resp = client_handler(req, caller.clone()).await;
                                                if let Err(err) = write_rpc_frame(&mut stream, &resp).await {
                                                    tracing::debug!("Control Pipe write failed: {err}");
                                                    break;
                                                }
                                                if is_shutdown_req || *client_cancel.borrow() {
                                                    wrote_final_shutdown_response = true;
                                                    break;
                                                }
                                            }
                                            Ok(None) => break,
                                            Err(err) => {
                                                tracing::debug!("Control Pipe read failed: {err}");
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            if wrote_final_shutdown_response {
                                // Wait briefly for the client to read the final response and close
                                // its end (EOF / BrokenPipe). Do NOT call `stream.disconnect()`
                                // here because `DisconnectNamedPipe` discards unread bytes in the
                                // kernel pipe buffer before the client reads them!
                                let mut drain = [0u8; 1];
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(500),
                                    stream.read(&mut drain),
                                )
                                .await;
                                drop(stream);
                            } else {
                                let _ = stream.disconnect();
                            }
                        });
                    }
                }
            }

            // Close the idle listening pipe instance before draining active client tasks.
            drop(next_server.take());
            let _ = cancel_tx.send(true);

            // Await in-flight RPC responses (especially the `Shutdown` RPC response!) with a
            // bounded grace period so the process never tears down before delivering the reply.
            let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !client_tasks.is_empty() {
                match tokio::time::timeout_at(drain_deadline, client_tasks.join_next()).await {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => {
                        client_tasks.abort_all();
                        break;
                    }
                }
            }
            Ok(())
        }
    }

    /// Verifies that the connected Named Pipe object is owned by `NT AUTHORITY\SYSTEM` (`S-1-5-18`)
    /// or `BUILTIN\Administrators` (`S-1-5-32-544`) BEFORE sending any RPC frames, preventing
    /// cross-user pipe-squatting impersonation attacks when `JustDropService` is stopped or
    /// restarting (Issues #1 & #8).
    fn verify_pipe_owner_is_privileged(handle: HANDLE, pipe_path: &str) -> Result<()> {
        let mut owner_sid = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner_sid),
                None,
                None,
                None,
                Some(&mut sd),
            )
        };
        if err.is_err() {
            return Err(ServiceError::SddlPolicyViolation {
                reason: format!("GetSecurityInfo('{pipe_path}') owner check failed: {err:?}"),
            });
        }
        let owner_str = {
            let mut pwstr = PWSTR::null();
            let s = if unsafe { ConvertSidToStringSidW(owner_sid, &mut pwstr) }.is_ok()
                && !pwstr.is_null()
            {
                let out = unsafe { pwstr.to_string().ok() };
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(pwstr.0.cast())));
                }
                out.unwrap_or_default()
            } else {
                String::new()
            };
            if !sd.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(sd.0)));
                }
            }
            s
        };
        if !matches!(owner_str.as_str(), "S-1-5-18" | "S-1-5-32-544") {
            return Err(ServiceError::SddlPolicyViolation {
                reason: format!(
                    "refusing Control Pipe '{pipe_path}' owned by untrusted SID '{owner_str}' (expected SYSTEM or Administrators)"
                ),
            });
        }
        Ok(())
    }

    /// Windows Named Pipe client connecting to `\\.\pipe\JustDrop.Control.v1` with
    /// `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` and mandatory server-owner verification
    /// (`S-1-5-18` / `S-1-5-32-544`) before transmitting any data (Issues #1 & #8).
    pub struct WindowsNamedPipeClient {
        handle: OwnedPipeHandle,
        next_id: u64,
    }

    impl WindowsNamedPipeClient {
        /// Opens a client connection to the given Named Pipe path and verifies server ownership.
        pub fn connect(pipe_path: &str) -> Result<Self> {
            let wide_name: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
            let flags = SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION;

            let mut last_err = None;
            let mut connected = None;
            for attempt in 0..20u32 {
                // SAFETY: `wide_name` is a NUL-terminated UTF-16 path.
                let res = unsafe {
                    CreateFileW(
                        PCWSTR(wide_name.as_ptr()),
                        GENERIC_READ.0 | GENERIC_WRITE.0,
                        FILE_SHARE_NONE,
                        None,
                        OPEN_EXISTING,
                        flags,
                        None,
                    )
                };
                match res {
                    Ok(handle) => {
                        connected = Some(handle);
                        break;
                    }
                    Err(e) if e.code() == ERROR_PIPE_BUSY.to_hresult() && attempt < 19 => {
                        last_err = Some(e);
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => {
                        return Err(ServiceError::Ipc {
                            reason: format!("CreateFileW({pipe_path}) failed: {e}"),
                        });
                    }
                }
            }
            let handle = connected.ok_or_else(|| ServiceError::Ipc {
                reason: format!(
                    "CreateFileW({pipe_path}) timed out while pipe remained busy: {}",
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "ERROR_PIPE_BUSY".into())
                ),
            })?;

            let owned = OwnedPipeHandle(handle);
            // Issue #1/#8: Reject squatted pipes owned by unprivileged users BEFORE sending any data.
            verify_pipe_owner_is_privileged(owned.raw(), pipe_path)?;

            Ok(Self {
                handle: owned,
                next_id: 1,
            })
        }

        /// Executes one synchronous Control Plane v1 RPC call over the Named Pipe.
        pub fn call_sync(
            &mut self,
            method: RpcMethod,
            params: serde_json::Value,
        ) -> Result<ControlRpcResponse> {
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            let req = ControlRpcRequest::new(id, method, params);
            self.handle.write_frame_sync(&req)?;
            self.handle
                .read_frame_sync::<ControlRpcResponse>()?
                .ok_or_else(|| ServiceError::Ipc {
                    reason: "Named Pipe closed before receiving response".into(),
                })
        }
    }

    fn read_exact_handle(handle: HANDLE, mut buf: &mut [u8]) -> Result<bool> {
        let mut total_read = 0usize;
        while !buf.is_empty() {
            let mut bytes_read: u32 = 0;
            // SAFETY: `buf` is valid writable memory of length `buf.len()`.
            let res = unsafe { ReadFile(handle, Some(buf), Some(&mut bytes_read), None) };
            match res {
                Ok(()) => {
                    if bytes_read == 0 {
                        return Ok(false);
                    }
                    total_read += bytes_read as usize;
                    buf = &mut buf[bytes_read as usize..];
                }
                Err(err) => {
                    if total_read == 0 {
                        return Ok(false);
                    }
                    return Err(ServiceError::Ipc {
                        reason: format!("ReadFile on Named Pipe failed: {err}"),
                    });
                }
            }
        }
        Ok(true)
    }

    fn write_all_handle(handle: HANDLE, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let mut bytes_written: u32 = 0;
            // SAFETY: `buf` is valid readable memory of length `buf.len()`.
            unsafe {
                WriteFile(handle, Some(buf), Some(&mut bytes_written), None).map_err(|e| {
                    ServiceError::Ipc {
                        reason: format!("WriteFile on Named Pipe failed: {e}"),
                    }
                })?;
            }
            if bytes_written == 0 {
                return Err(ServiceError::Ipc {
                    reason: "WriteFile wrote 0 bytes to Named Pipe".into(),
                });
            }
            buf = &buf[bytes_written as usize..];
        }
        Ok(())
    }
}
