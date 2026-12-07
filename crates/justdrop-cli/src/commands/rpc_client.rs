//! Shared Control Plane v1 JSON-RPC client transport for `justdrop-cli`.
//!
//! Uses length-prefixed JSON-RPC v1 framing (`justdrop_service::ControlRpcClient` +
//! `ControlRpcRequest::raw`) so CLI subcommands can invoke both existing and newly added
//! Control Plane v1 methods over `\\.\pipe\JustDrop.Control.v1` on Windows as well as
//! over in-memory `tokio::io::DuplexStream` transports in cross-platform tests.

use crate::error::{CliError, Result};
use justdrop_service::{
    CONTROL_PIPE_PATH, ControlRpcClient, ControlRpcRequest, ControlRpcResponse, ServiceError,
};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};

/// Persistent async Control Plane v1 JSON-RPC client session over any `AsyncRead + AsyncWrite` stream.
pub struct RpcSession<S> {
    client: ControlRpcClient<S>,
    next_id: u64,
}

impl<S> RpcSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps an already-connected async transport stream.
    pub fn new(stream: S) -> Self {
        Self {
            client: ControlRpcClient::new(stream),
            next_id: 1,
        }
    }

    /// Sends a Control Plane v1 request for `method` with JSON `params` and returns the raw response.
    pub async fn call(&mut self, method: &str, params: Value) -> Result<ControlRpcResponse> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = ControlRpcRequest::raw(id, method, params);
        let resp = self.client.send_raw(req).await?;
        Ok(resp)
    }

    /// Sends a Control Plane v1 request and unwraps `result`, returning [`CliError::Rpc`] if `!resp.ok`.
    pub async fn call_result(&mut self, method: &str, params: Value) -> Result<Value> {
        let resp = self.call(method, params).await?;
        if resp.ok {
            return Ok(resp.result.unwrap_or(Value::Null));
        }
        let (code, message) = match resp.error {
            Some(err) => (format!("{:?}", err.code), err.message),
            None => (
                "UnknownError".to_string(),
                "service returned ok=false without error payload".to_string(),
            ),
        };
        Err(CliError::Rpc {
            method: method.to_string(),
            code,
            message,
        })
    }
}

/// Connects to `justdrop-service` over the Windows Named Pipe (`\\.\pipe\JustDrop.Control.v1`).
///
/// For the canonical system control pipe, verifies privileged pipe ownership (`SYSTEM` or
/// `Administrators`) via [`justdrop_service::WindowsNamedPipeClient::connect`] before
/// transmitting any JSON-RPC frames, preventing pipe-squatting attacks.
#[cfg(windows)]
pub async fn connect_windows_pipe(
    pipe_path: &str,
) -> Result<RpcSession<tokio::net::windows::named_pipe::NamedPipeClient>> {
    use std::time::Duration;
    use tokio::net::windows::named_pipe::ClientOptions;

    // SECURITY_SQOS_PRESENT (0x0010_0000) | SECURITY_IMPERSONATION (0x0002_0000).
    const PIPE_SQOS_IMPERSONATION: u32 = 0x0012_0000;
    const ERROR_PIPE_BUSY: i32 = 231;

    if pipe_path.eq_ignore_ascii_case(CONTROL_PIPE_PATH) {
        let check_path = pipe_path.to_string();
        tokio::task::spawn_blocking(move || {
            justdrop_service::WindowsNamedPipeClient::connect(&check_path).map(|_| ())
        })
        .await
        .map_err(|e| {
            CliError::Service(ServiceError::Ipc {
                reason: format!("pipe owner check task panicked: {e}"),
            })
        })??;
    }

    let mut last_err = None;
    for _ in 0..20 {
        let mut opts = ClientOptions::new();
        opts.security_qos_flags(PIPE_SQOS_IMPERSONATION);
        match opts.open(pipe_path) {
            Ok(client) => return Ok(RpcSession::new(client)),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(err) => {
                return Err(CliError::Service(ServiceError::Ipc {
                    reason: format!("failed to connect to Named Pipe '{pipe_path}': {err}"),
                }));
            }
        }
    }

    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "pipe remained busy".to_string());
    Err(CliError::Service(ServiceError::Ipc {
        reason: format!("timed out opening Named Pipe '{pipe_path}': {detail}"),
    }))
}

/// Non-Windows stub returning a clear platform error when attempting to connect to a Windows Named Pipe.
#[cfg(not(windows))]
pub async fn connect_windows_pipe(pipe_path: &str) -> Result<RpcSession<tokio::io::DuplexStream>> {
    Err(CliError::Service(ServiceError::Ipc {
        reason: format!(
            "Windows Named Pipe '{}' is unavailable on host OS '{}' (expected default '{}')",
            pipe_path,
            std::env::consts::OS,
            CONTROL_PIPE_PATH
        ),
    }))
}
