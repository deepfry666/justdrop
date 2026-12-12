//! Shared Control Plane v1 JSON-RPC client transport for `justdrop-cli`.
//!
//! Uses length-prefixed JSON-RPC v1 framing (`justdrop_service::ControlRpcClient` +
//! `ControlRpcRequest::raw`) so CLI subcommands can invoke both existing and newly added
//! Control Plane v1 methods over `\\.\pipe\JustDrop.Control.v1` on Windows as well as
//! over in-memory `tokio::io::DuplexStream` transports in cross-platform tests.

use crate::error::{CliError, Result};
use justdrop_service::{
    CONTROL_PIPE_PATH, ControlRpcClient, ControlRpcRequest, ControlRpcResponse, ServiceError,
    WaitEventsParams,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

/// Default client-side RPC timeout for routine Control Plane v1 calls.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Extended RPC timeout for radio lifecycle transitions (`EnableAirDrop`, `DisableAirDrop`)
/// that may perform PCIe driver binding or OEM Wi-Fi restoration.
pub const RADIO_TOGGLE_RPC_TIMEOUT: Duration = Duration::from_secs(90);

/// Progress update emitted by [`wait_for_transfer_events`].
#[derive(Debug, Clone, Copy)]
pub struct TransferProgressEvent {
    /// 1-based `WaitEvents` poll round in which this progress update arrived.
    pub poll_round: u64,
    /// Local monotonic timestamp when this progress event was received.
    pub received_at: Instant,
    /// Cumulative bytes transferred reported by the service.
    pub bytes_transferred: u64,
    /// Optional total bytes reported by the service (`> 0` when present).
    pub total_bytes: Option<u64>,
}

/// Terminal outcome returned by [`wait_for_transfer_events`].
#[derive(Debug, Clone)]
pub enum TransferWaitResult {
    /// The transfer completed successfully.
    Completed {
        /// Local monotonic timestamp when completion was observed.
        completed_at: Instant,
        /// 1-based `WaitEvents` poll round in which completion arrived.
        poll_round: u64,
        /// Optional final byte count reported by the service (`> 0` when present).
        total_bytes: Option<u64>,
    },
    /// The transfer failed or was declined by the peer.
    Failed {
        /// Service-provided failure reason.
        reason: String,
    },
    /// The transfer did not reach a terminal event before `timeout` (best-effort `CancelTransfer` sent).
    TimedOut,
}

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

    /// Sends a Control Plane v1 request for `method` with a custom timeout and returns the raw response.
    pub async fn call_with_timeout(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<ControlRpcResponse> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = ControlRpcRequest::raw(id, method, params);
        tokio::time::timeout(timeout, self.client.send_raw(req))
            .await
            .map_err(|_| {
                CliError::Service(ServiceError::Ipc {
                    reason: format!(
                        "Control Plane RPC '{method}' timed out after {}s",
                        timeout.as_secs()
                    ),
                })
            })?
            .map_err(Into::into)
    }

    /// Sends a Control Plane v1 request for `method` with [`DEFAULT_RPC_TIMEOUT`] and returns the raw response.
    pub async fn call(&mut self, method: &str, params: Value) -> Result<ControlRpcResponse> {
        self.call_with_timeout(method, params, DEFAULT_RPC_TIMEOUT)
            .await
    }

    /// Sends a Control Plane v1 request with a custom timeout and unwraps `result`,
    /// returning [`CliError::Rpc`] if `!resp.ok`.
    pub async fn call_result_with_timeout(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let resp = self.call_with_timeout(method, params, timeout).await?;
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

    /// Sends a Control Plane v1 request with [`DEFAULT_RPC_TIMEOUT`] and unwraps `result`,
    /// returning [`CliError::Rpc`] if `!resp.ok`.
    pub async fn call_result(&mut self, method: &str, params: Value) -> Result<Value> {
        self.call_result_with_timeout(method, params, DEFAULT_RPC_TIMEOUT)
            .await
    }
}

/// Snapshots the current `WaitEvents` sequence cursor (`timeout_ms = 0`) so subsequent polls
/// observe only events emitted after the snapshot.
pub async fn snapshot_event_seq<S>(session: &mut RpcSession<S>) -> Result<u64>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let val = session
        .call_result(
            "WaitEvents",
            serde_json::to_value(WaitEventsParams {
                since_seq: 0,
                timeout_ms: Some(0),
            })?,
        )
        .await?;
    Ok(val.get("latest_seq").and_then(Value::as_u64).unwrap_or(0))
}

/// Long-polls `WaitEvents` until `transfer_id` completes, fails, or exceeds `started + timeout`.
///
/// On timeout, issues a best-effort `CancelTransfer` RPC so the abandoned transfer does not
/// continue occupying the PCIe radio.
pub async fn wait_for_transfer_events<S, F>(
    session: &mut RpcSession<S>,
    transfer_id: u64,
    since_seq: &mut u64,
    started: Instant,
    timeout: Duration,
    mut on_progress: F,
) -> Result<TransferWaitResult>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(TransferProgressEvent),
{
    let deadline = started + timeout;
    let mut poll_round: u64 = 0;

    loop {
        let now = Instant::now();
        if now >= deadline {
            let _ = session
                .call_with_timeout(
                    "CancelTransfer",
                    json!({ "transfer_id": transfer_id }),
                    Duration::from_secs(5),
                )
                .await;
            return Ok(TransferWaitResult::TimedOut);
        }

        let poll_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, 5_000) as u64;
        let rpc_timeout = Duration::from_millis(poll_ms).saturating_add(Duration::from_secs(10));
        let poll_val = session
            .call_result_with_timeout(
                "WaitEvents",
                serde_json::to_value(WaitEventsParams {
                    since_seq: *since_seq,
                    timeout_ms: Some(poll_ms),
                })?,
                rpc_timeout,
            )
            .await?;
        poll_round = poll_round.saturating_add(1);
        if let Some(latest) = poll_val.get("latest_seq").and_then(Value::as_u64) {
            *since_seq = (*since_seq).max(latest);
        }

        if let Some(events) = poll_val.get("events").and_then(Value::as_array) {
            for item in events {
                if let Some(seq) = item.get("seq").and_then(Value::as_u64) {
                    *since_seq = (*since_seq).max(seq);
                }
            }
            for item in events {
                let Some(ev) = item.get("event") else {
                    continue;
                };
                if ev.get("transfer_id").and_then(Value::as_u64) != Some(transfer_id) {
                    continue;
                }
                match ev.get("event").and_then(Value::as_str) {
                    Some("transfer_progress") => {
                        let bytes_transferred = ev
                            .get("bytes_transferred")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let total_bytes = ev
                            .get("total_bytes")
                            .and_then(Value::as_u64)
                            .filter(|&b| b > 0);
                        on_progress(TransferProgressEvent {
                            poll_round,
                            received_at: Instant::now(),
                            bytes_transferred,
                            total_bytes,
                        });
                    }
                    Some("transfer_completed") => {
                        return Ok(TransferWaitResult::Completed {
                            completed_at: Instant::now(),
                            poll_round,
                            total_bytes: ev
                                .get("total_bytes")
                                .and_then(Value::as_u64)
                                .filter(|&b| b > 0),
                        });
                    }
                    Some("transfer_failed") => {
                        let reason = ev
                            .get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("transfer failed")
                            .to_string();
                        return Ok(TransferWaitResult::Failed { reason });
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Executes a single synchronous Control Plane v1 RPC over the Windows Named Pipe.
#[cfg(windows)]
pub fn call_sync_windows_pipe(
    pipe_path: &str,
    method: justdrop_service::RpcMethod,
) -> std::result::Result<ControlRpcResponse, ServiceError> {
    let mut client = justdrop_service::WindowsNamedPipeClient::connect(pipe_path)?;
    client.call_sync(method, Value::Null)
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
    for attempt in 0u32..25 {
        let mut opts = ClientOptions::new();
        opts.security_qos_flags(PIPE_SQOS_IMPERSONATION);
        match opts.open(pipe_path) {
            Ok(client) => return Ok(RpcSession::new(client)),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                last_err = Some(err);
                let backoff_ms = 10u64.saturating_mul(1u64 << attempt.min(2)).min(50);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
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
