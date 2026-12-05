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

/// Complete list of explicitly allowlisted Control Plane v1 RPC methods.
pub const ALLOWED_RPC_METHODS: &[&str] = &[
    "GetStatus",
    "RunDiagnostics",
    "ExportRedactedDiagnostics",
    "SetVisibility",
    "EnableAirDrop",
    "DisableAirDrop",
    "ListPeers",
    "AcceptTransfer",
    "DeclineTransfer",
    "CancelTransfer",
    "SendFiles",
    "RestoreWifi",
    "Shutdown",
    "GetIdentityStatus",
    "SignOutIdentity",
];

/// Strictly allowlisted Control Plane v1 RPC method identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RpcMethod {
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
    /// Accept a pending incoming AirDrop offer by transfer ID.
    AcceptTransfer,
    /// Decline a pending incoming AirDrop offer by transfer ID.
    DeclineTransfer,
    /// Cancel a pending or in-flight transfer by transfer ID.
    CancelTransfer,
    /// Send one or more files to a discovered peer.
    SendFiles,
    /// Run full Wi-Fi recovery (kill radio, clean `awdl0` firewall rules, clear crash marker).
    RestoreWifi,
    /// Gracefully shut down `justdrop-service`.
    Shutdown,
    /// Query non-secret Apple ID / Contacts Only identity session status.
    GetIdentityStatus,
    /// Sign out of Apple ID, securely wiping DPAPI blobs and zeroizing in-memory keys.
    SignOutIdentity,
}

impl RpcMethod {
    /// Returns the exact wire method name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GetStatus => "GetStatus",
            Self::RunDiagnostics => "RunDiagnostics",
            Self::ExportRedactedDiagnostics => "ExportRedactedDiagnostics",
            Self::SetVisibility => "SetVisibility",
            Self::EnableAirDrop => "EnableAirDrop",
            Self::DisableAirDrop => "DisableAirDrop",
            Self::ListPeers => "ListPeers",
            Self::AcceptTransfer => "AcceptTransfer",
            Self::DeclineTransfer => "DeclineTransfer",
            Self::CancelTransfer => "CancelTransfer",
            Self::SendFiles => "SendFiles",
            Self::RestoreWifi => "RestoreWifi",
            Self::Shutdown => "Shutdown",
            Self::GetIdentityStatus => "GetIdentityStatus",
            Self::SignOutIdentity => "SignOutIdentity",
        }
    }

    /// Validates `name` against the strict Control Plane v1 allowlist.
    ///
    /// Any unknown, case-mismatched, or disallowed method is rejected with
    /// [`ServiceError::MethodNotAllowed`].
    pub fn parse_allowlisted(name: &str) -> Result<Self> {
        match name {
            "GetStatus" => Ok(Self::GetStatus),
            "RunDiagnostics" => Ok(Self::RunDiagnostics),
            "ExportRedactedDiagnostics" => Ok(Self::ExportRedactedDiagnostics),
            "SetVisibility" => Ok(Self::SetVisibility),
            "EnableAirDrop" => Ok(Self::EnableAirDrop),
            "DisableAirDrop" => Ok(Self::DisableAirDrop),
            "ListPeers" => Ok(Self::ListPeers),
            "AcceptTransfer" => Ok(Self::AcceptTransfer),
            "DeclineTransfer" => Ok(Self::DeclineTransfer),
            "CancelTransfer" => Ok(Self::CancelTransfer),
            "SendFiles" => Ok(Self::SendFiles),
            "RestoreWifi" => Ok(Self::RestoreWifi),
            "Shutdown" => Ok(Self::Shutdown),
            "GetIdentityStatus" => Ok(Self::GetIdentityStatus),
            "SignOutIdentity" => Ok(Self::SignOutIdentity),
            other => Err(ServiceError::MethodNotAllowed {
                method: other.to_string(),
            }),
        }
    }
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
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer
        .write_all(&len_bytes)
        .await
        .map_err(|e| ServiceError::io("write RPC frame length", e))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|e| ServiceError::io("write RPC frame payload", e))?;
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
        CONTROL_PIPE_PATH, ControlRpcRequest, ControlRpcResponse, MAX_RPC_FRAME_BYTES, RpcMethod,
    };
    use crate::acl::{CONTROL_PIPE_SDDL, WindowsSecurityAttributes};
    use crate::error::{Result, ServiceError};
    use std::future::Future;
    use std::sync::Arc;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_NONE, FlushFileBuffers,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::core::PCWSTR;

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
            let len_bytes = (payload.len() as u32).to_le_bytes();
            write_all_handle(self.0, &len_bytes)?;
            write_all_handle(self.0, &payload)?;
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

    /// Windows Named Pipe control plane listener secured with SDDL + `PIPE_REJECT_REMOTE_CLIENTS`.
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

        /// Creates one ACL-protected Named Pipe instance (`FILE_FLAG_FIRST_PIPE_INSTANCE` on the
        /// initial call, `PIPE_REJECT_REMOTE_CLIENTS` on every instance).
        pub fn create_instance(&mut self) -> Result<OwnedPipeHandle> {
            let wide_name: Vec<u16> = self
                .config
                .pipe_path
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            let mut open_mode = PIPE_ACCESS_DUPLEX;
            if !self.first_bound {
                open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
            }
            let pipe_mode =
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
            let sa = self.security.as_security_attributes();

            // SAFETY: `wide_name` is NUL-terminated UTF-16 and `sa` points to a valid
            // security descriptor kept alive by `self.security` for the duration of the call.
            let handle = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide_name.as_ptr()),
                    open_mode,
                    pipe_mode,
                    self.config.max_instances,
                    DEFAULT_PIPE_BUFFER_SIZE,
                    DEFAULT_PIPE_BUFFER_SIZE,
                    0,
                    Some(&sa),
                )
            };

            if handle == INVALID_HANDLE_VALUE {
                return Err(ServiceError::io(
                    format!("CreateNamedPipeW({})", self.config.pipe_path),
                    std::io::Error::last_os_error(),
                ));
            }

            self.first_bound = true;
            Ok(OwnedPipeHandle(handle))
        }

        /// Waits for a local client to connect and serves JSON-RPC v1 frames on that pipe instance.
        pub async fn accept_and_serve_one<F, Fut>(&mut self, handler: Arc<F>) -> Result<()>
        where
            F: Fn(ControlRpcRequest) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = ControlRpcResponse> + Send,
        {
            let pipe = self.create_instance()?;
            let connected_pipe = tokio::task::spawn_blocking(move || -> Result<OwnedPipeHandle> {
                // SAFETY: `pipe.raw()` is a valid server Named Pipe handle.
                let res = unsafe { ConnectNamedPipe(pipe.raw(), None) };
                if let Err(err) = res
                    && err.code() != ERROR_PIPE_CONNECTED.to_hresult()
                {
                    return Err(ServiceError::Ipc {
                        reason: format!("ConnectNamedPipe failed: {err}"),
                    });
                }
                Ok(pipe)
            })
            .await
            .map_err(|e| ServiceError::Ipc {
                reason: format!("ConnectNamedPipe worker panicked: {e}"),
            })??;

            let pipe = Arc::new(connected_pipe);
            loop {
                let reader = Arc::clone(&pipe);
                let maybe_req = tokio::task::spawn_blocking(move || {
                    reader.read_frame_sync::<ControlRpcRequest>()
                })
                .await
                .map_err(|e| ServiceError::Ipc {
                    reason: format!("pipe read task panicked: {e}"),
                })??;

                let Some(req) = maybe_req else {
                    break;
                };

                let resp = handler(req).await;
                let writer = Arc::clone(&pipe);
                tokio::task::spawn_blocking(move || writer.write_frame_sync(&resp))
                    .await
                    .map_err(|e| ServiceError::Ipc {
                        reason: format!("pipe write task panicked: {e}"),
                    })??;
            }

            // SAFETY: Disconnects client cleanly before handle drops.
            unsafe {
                let _ = DisconnectNamedPipe(pipe.raw());
            }
            Ok(())
        }
    }

    /// Windows Named Pipe client connecting to `\\.\pipe\JustDrop.Control.v1` with
    /// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
    pub struct WindowsNamedPipeClient {
        handle: OwnedPipeHandle,
        next_id: u64,
    }

    impl WindowsNamedPipeClient {
        /// Opens a client connection to the given Named Pipe path.
        pub fn connect(pipe_path: &str) -> Result<Self> {
            let wide_name: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
            let flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

            // SAFETY: `wide_name` is a NUL-terminated UTF-16 path.
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide_name.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    flags,
                    None,
                )
            }
            .map_err(|e| ServiceError::Ipc {
                reason: format!("CreateFileW({pipe_path}) failed: {e}"),
            })?;

            Ok(Self {
                handle: OwnedPipeHandle(handle),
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
