//! Core [`ServiceRuntime`] integrating the radio state machine, `justdrop-diag` hardware
//! probe, `justdrop-core` [`AirDropEngine`], service-enforced 10-minute visibility watchdog,
//! `awdl0` firewall manager, crash-marker Wi-Fi restorer, and Control Plane v1 RPC server.

use crate::acl::{CONTROL_PIPE_SDDL, validate_control_pipe_sddl};
use crate::error::{Result, ServiceError};
use crate::firewall::{FirewallManager, FirewallRuleSpec};
use crate::ipc::{
    CONTROL_PIPE_PATH, ControlRpcRequest, ControlRpcResponse, EnableAirDropParams,
    ExportRedactedDiagnosticsParams, PeerInfo, RpcMethod, RunDiagnosticsParams, SendFilesParams,
    ServiceEvent, SetVisibilityParams, TransferIdParams, serve_rpc_stream,
};
use crate::state_machine::{
    ActiveRadioInfo, DEFAULT_EVERYONE_TIMEOUT, FallbackVisibility, PreflightDecision,
    PreflightPolicy, RadioLifecycleState, RadioStateMachine, ServiceVisibilityMode,
    VisibilityConfig, VisibilityController,
};
use crate::watchdog::{
    CrashMarker, CrashMarkerStore, RadioProcessController, RadioTakeoverKind, RestoreReport,
    RestoreTrigger, WifiRestorer,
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
use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, broadcast};
use tokio::task::JoinHandle;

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
}

impl ServiceConfig {
    /// Creates a [`ServiceConfig`] with secure production defaults rooted under `data_dir`.
    pub fn with_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        let dir = data_dir.into();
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
    /// Outcome reported by `justdrop-core`.
    pub outcome: SendOutcome,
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

struct RuntimeInner {
    state_machine: RadioStateMachine,
    visibility: VisibilityController,
    identity: IdentityManager<SharedSecretStore>,
    airdrop_engine: Option<AirDropEngine>,
    airdrop_event_task: Option<JoinHandle<()>>,
    pending_offers: HashMap<u64, IncomingOffer>,
    peers: Vec<PeerInfo>,
    last_diagnostic_report: Option<DiagnosticReport>,
    startup_recovery: Option<RestoreReport>,
    shutdown_requested: bool,
}

/// Main service runtime orchestrating diagnostics, radio state machine, visibility fallback,
/// AirDrop engine, firewall rules, watchdog recovery, and Control Plane v1 RPC handling.
pub struct ServiceRuntime {
    config: ServiceConfig,
    probe: Arc<dyn SystemProbe + Send + Sync>,
    firewall: Arc<dyn FirewallManager>,
    restorer: WifiRestorer,
    motw: Arc<dyn MotwWriter>,
    inner: Mutex<RuntimeInner>,
    event_tx: broadcast::Sender<ServiceEvent>,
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

    /// Constructs a [`ServiceRuntime`] with custom [`MotwWriter`] and [`SecretStore`] backends.
    pub fn with_motw_and_identity(
        config: ServiceConfig,
        probe: Arc<dyn SystemProbe + Send + Sync>,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
        motw: Arc<dyn MotwWriter>,
        identity_store: Arc<dyn SecretStore>,
    ) -> Result<Arc<Self>> {
        // Fail fast if SDDL violates JustDrop's strict local-only ACL policy.
        validate_control_pipe_sddl(&config.sddl)?;

        let marker_store = CrashMarkerStore::new(&config.crash_marker_path);
        let restorer = WifiRestorer::new(marker_store, Arc::clone(&firewall), process_controller);
        let (event_tx, _) = broadcast::channel(128);

        let mut state_machine = RadioStateMachine::new();
        let mut startup_recovery = None;

        // Automatic startup crash recovery if a stale takeover marker is found.
        if restorer.marker_store().exists() {
            let t1 = state_machine.transition(
                RadioLifecycleState::Restoring,
                "stale crash marker detected on startup; recovering Wi-Fi",
            )?;
            let _ = event_tx.send(ServiceEvent::StateChanged {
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
            let _ = event_tx.send(ServiceEvent::StateChanged {
                from: t2.from,
                to: t2.to,
                reason: t2.reason,
            });
            let _ = event_tx.send(ServiceEvent::WifiRestored {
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

        Ok(Arc::new(Self {
            config,
            probe,
            firewall,
            restorer,
            motw,
            inner: Mutex::new(RuntimeInner {
                state_machine,
                visibility,
                identity,
                airdrop_engine: None,
                airdrop_event_task: None,
                pending_offers: HashMap::new(),
                peers: Vec::new(),
                last_diagnostic_report: None,
                startup_recovery,
                shutdown_requested: false,
            }),
            event_tx,
            visibility_wake: Arc::new(Notify::new()),
            shutdown_notify: Arc::new(Notify::new()),
        }))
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
                        let _ = runtime.event_tx.send(ServiceEvent::VisibilityChanged {
                            mode: transition.mode,
                            expires_at_unix_ms: transition.expires_at_unix_ms,
                            reason: transition.reason,
                        });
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
        })
    }

    /// Registers or updates a discovered peer (used by mDNS browser integration and tests).
    pub fn upsert_peer(&self, peer: PeerInfo) -> Result<()> {
        let mut guard = self.lock_inner()?;
        if let Some(existing) = guard.peers.iter_mut().find(|p| p.peer_id == peer.peer_id) {
            *existing = peer;
        } else {
            guard.peers.push(peer);
        }
        let snapshot = guard.peers.clone();
        let _ = self
            .event_tx
            .send(ServiceEvent::PeersUpdated { peers: snapshot });
        Ok(())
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
                || self.restorer.marker_store().exists();
            if let Some(engine) = guard.airdrop_engine.take() {
                engine.shutdown();
            }
            if let Some(task) = guard.airdrop_event_task.take() {
                task.abort();
            }
            guard.pending_offers.clear();
            running
        };

        let report = if needs_cleanup {
            let report = self.restore_wifi_internal(RestoreTrigger::Shutdown)?;
            Some(report)
        } else {
            None
        };

        let _ = self.event_tx.send(ServiceEvent::ShutdownRequested);
        self.shutdown_notify.notify_waiters();
        Ok(report)
    }

    /// Dispatches a single [`ControlRpcRequest`] through the version & strict allowlist gate.
    pub async fn handle_rpc(self: &Arc<Self>, request: ControlRpcRequest) -> ControlRpcResponse {
        let id = request.id;
        let method = match request.validate() {
            Ok(m) => m,
            Err(err) => return ControlRpcResponse::err(id, &err),
        };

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
                .rpc_send_files(request.params)
                .await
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
                .identity_status()
                .map(|s| ControlRpcResponse::ok(id, &s)),
            RpcMethod::SignOutIdentity => self
                .sign_out_identity()
                .map(|r| ControlRpcResponse::ok(id, &r)),
        };

        match result {
            Ok(resp) => resp,
            Err(err) => ControlRpcResponse::err(id, &err),
        }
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
            (tr, guard.visibility.everyone_timeout().as_secs())
        };

        let _ = self.event_tx.send(ServiceEvent::VisibilityChanged {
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
            let tr = guard
                .state_machine
                .transition(RadioLifecycleState::Probing, "EnableAirDrop requested")?;
            let _ = self.event_tx.send(ServiceEvent::StateChanged {
                from: tr.from,
                to: tr.to,
                reason: tr.reason,
            });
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
                let _ = self.event_tx.send(ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                });
                return Err(err);
            }
        };

        let decision = {
            let mut guard = self.lock_inner()?;
            guard.last_diagnostic_report = Some(report.clone());
            match guard.state_machine.apply_preflight(&report, policy) {
                Ok(d) => d,
                Err(err) => {
                    let _ = self.event_tx.send(ServiceEvent::StateChanged {
                        from: RadioLifecycleState::Probing,
                        to: RadioLifecycleState::Unsupported,
                        reason: err.to_string(),
                    });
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

        // 3. Persist CrashMarker BEFORE taking over radio or touching firewall rules.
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

        // 4. Install strict awdl0 / fe80::/64 firewall rules.
        let rules = FirewallRuleSpec::justdrop_default_rules();
        if let Err(err) = self.firewall.ensure_rules(&rules) {
            let _ = self.restorer.restore_wifi(RestoreTrigger::WatchdogFault);
            self.rollback_probe_to_idle(&format!("failed to configure awdl0 firewall: {err}"));
            return Err(err);
        }

        // 5. Spawn child radio process (enclosed in Windows Job Object on Windows).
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

        // 6. Optionally start justdrop-core AirDropEngine.
        let started_engine = if self.config.bind_airdrop_engine {
            let core_vis = {
                let guard = self.lock_inner()?;
                guard.visibility.to_core_visibility()
            };
            let mut engine_cfg = AirDropConfig::new(
                self.config.device_name.clone(),
                self.config.receive_dir.clone(),
                self.config.airdrop_bind_addr,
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

        // 7. Commit transition Probing -> RunningUsb / RunningPcie.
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
            let reason = format!(
                "radio active: {} ({})",
                radio_info.chipset, radio_info.hardware_id
            );
            guard.state_machine.set_active_radio(radio_info);
            let tr = guard.state_machine.transition(target_state, reason)?;
            let _ = self.event_tx.send(ServiceEvent::StateChanged {
                from: tr.from,
                to: tr.to,
                reason: tr.reason,
            });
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
                let _ = self.event_tx.send(ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                });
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
                    if let Some(engine) = guard.airdrop_engine.take() {
                        engine.shutdown();
                    }
                    if let Some(task) = guard.airdrop_event_task.take() {
                        task.abort();
                    }
                    guard.pending_offers.clear();
                }
                let _ = self.restorer.restore_wifi(RestoreTrigger::Shutdown)?;
                let mut guard = self.lock_inner()?;
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "AirDrop USB backend stopped cleanly",
                )?;
                let _ = self.event_tx.send(ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                });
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

    async fn rpc_send_files(&self, params: serde_json::Value) -> Result<SendFilesResult> {
        let parsed: SendFilesParams =
            serde_json::from_value(params).map_err(|e| ServiceError::InvalidParams {
                reason: format!("invalid SendFiles params: {e}"),
            })?;
        if parsed.paths.is_empty() {
            return Err(ServiceError::InvalidParams {
                reason: "SendFiles requires at least one file path".into(),
            });
        }
        for path in &parsed.paths {
            if !path.exists() {
                return Err(ServiceError::InvalidParams {
                    reason: format!("file does not exist: {}", path.display()),
                });
            }
        }

        let target_addr: SocketAddrV6 = {
            let guard = self.lock_inner()?;
            if !guard.state_machine.state().is_running() {
                return Err(ServiceError::NotRunning {
                    state: guard.state_machine.state().to_string(),
                });
            }
            let addr_str = guard
                .peers
                .iter()
                .find(|p| p.peer_id == parsed.target)
                .map(|p| p.address.as_str())
                .unwrap_or(parsed.target.as_str());
            addr_str
                .parse::<SocketAddrV6>()
                .map_err(|_| ServiceError::InvalidParams {
                    reason: format!(
                        "target '{}' is neither a known peer_id nor a valid IPv6 SocketAddr",
                        parsed.target
                    ),
                })?
        };

        // Ensure AirDropEngine is running; we cannot hold the std::sync::Mutex across `.await`.
        // Extract a cloned Arc? `AirDropEngine` is owned by RuntimeInner; for M1 we validate
        // availability and construct a lightweight sender via `justdrop_core` if needed, or
        // report `NotRunning` when `bind_airdrop_engine` is disabled.
        let engine_running = {
            let guard = self.lock_inner()?;
            guard.airdrop_engine.is_some()
        };
        if !engine_running {
            return Err(ServiceError::NotRunning {
                state: "airdrop_engine_disabled".into(),
            });
        }

        // Use a dedicated ephemeral sender engine bound to localhost or justdrop-core's sender.
        // Because `AirDropEngine::send_files` needs `&self` across `.await`, we spin up an
        // outbound-only `AirDropEngine`? No, even cleaner: use `owly_airdrop` sender via
        // `justdrop_core::upstream::owly_airdrop::driver::sender::Sender` directly!
        justdrop_core::ensure_crypto_provider();
        let mut sender_cfg = justdrop_core::upstream::owly_airdrop::proto::sender::Config::new(
            &self.config.device_name,
            "000000000001",
        );
        sender_cfg.model_name = "Windows".to_string();
        let sender = justdrop_core::upstream::owly_airdrop::driver::sender::Sender::new(sender_cfg)
            .map_err(|e| {
                ServiceError::Core(justdrop_core::CoreError::TlsError {
                    reason: format!("failed to initialize AirDrop sender: {e}"),
                })
            })?;

        let payload =
            justdrop_core::upstream::owly_airdrop::driver::sender::Payload::Files(parsed.paths);
        let receiver_flags = justdrop_core::upstream::owly_airdrop::proto::mdns::RECEIVER_FLAGS;
        let outcome = sender
            .send(target_addr, &payload, receiver_flags, None)
            .await
            .map_err(|e| {
                ServiceError::Core(justdrop_core::CoreError::AirDropProtocol {
                    reason: format!("AirDrop send failed: {e}"),
                })
            })?;

        let mapped = match outcome {
            justdrop_core::upstream::owly_airdrop::proto::sender::Outcome::Delivered => {
                SendOutcome::Delivered
            }
            justdrop_core::upstream::owly_airdrop::proto::sender::Outcome::Declined => {
                SendOutcome::Declined
            }
            justdrop_core::upstream::owly_airdrop::proto::sender::Outcome::Failed(reason) => {
                SendOutcome::Failed(reason)
            }
        };

        Ok(SendFilesResult {
            target: target_addr.to_string(),
            outcome: mapped,
        })
    }

    fn restore_wifi_internal(&self, trigger: RestoreTrigger) -> Result<RestoreReport> {
        {
            let mut guard = self.lock_inner()?;
            if let Some(engine) = guard.airdrop_engine.take() {
                engine.shutdown();
            }
            if let Some(task) = guard.airdrop_event_task.take() {
                task.abort();
            }
            guard.pending_offers.clear();

            if guard.state_machine.state() == RadioLifecycleState::Unsupported {
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "resetting Unsupported before RestoreWifi",
                )?;
                let _ = self.event_tx.send(ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                });
            }
            if guard.state_machine.state() == RadioLifecycleState::Probing {
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Idle,
                    "cancelling Probing before RestoreWifi",
                )?;
                let _ = self.event_tx.send(ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                });
            }
            if guard.state_machine.state() != RadioLifecycleState::Restoring {
                let tr = guard.state_machine.transition(
                    RadioLifecycleState::Restoring,
                    format!("RestoreWifi triggered ({trigger:?})"),
                )?;
                let _ = self.event_tx.send(ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                });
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
                let _ = self.event_tx.send(ServiceEvent::StateChanged {
                    from: tr.from,
                    to: tr.to,
                    reason: tr.reason,
                });
            }
        }

        let _ = self.event_tx.send(ServiceEvent::WifiRestored {
            report: report.clone(),
        });
        Ok(report)
    }

    fn rollback_probe_to_idle(&self, reason: &str) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.state_machine.state() == RadioLifecycleState::Probing
            && let Ok(tr) = guard
                .state_machine
                .transition(RadioLifecycleState::Idle, reason)
        {
            let _ = self.event_tx.send(ServiceEvent::StateChanged {
                from: tr.from,
                to: tr.to,
                reason: tr.reason,
            });
        }
    }

    fn handle_engine_event(&self, event: EngineEvent) {
        match event {
            EngineEvent::Discovered {
                peer,
                sender_computer_name,
                sender_model_name,
            } => {
                let peer_info = PeerInfo {
                    peer_id: peer.to_string(),
                    computer_name: sender_computer_name
                        .unwrap_or_else(|| "Apple Device".to_string()),
                    model_name: sender_model_name,
                    address: peer.to_string(),
                };
                let _ = self.upsert_peer(peer_info);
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
                    let _ = self.event_tx.send(ServiceEvent::TransferFailed {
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
                }
                let _ = self.event_tx.send(ev);
            }
            EngineEvent::Withdrawn { id } => {
                if let Ok(mut guard) = self.inner.lock() {
                    guard.pending_offers.remove(&id);
                }
                let _ = self.event_tx.send(ServiceEvent::TransferFailed {
                    transfer_id: id,
                    reason: "sender withdrew or offer timed out".to_string(),
                });
            }
            EngineEvent::TransferReceived(done) => {
                let _ = self.event_tx.send(ServiceEvent::TransferCompleted {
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
                let _ = self.event_tx.send(ServiceEvent::TransferFailed {
                    transfer_id: id,
                    reason,
                });
            }
            EngineEvent::TransferFailed { id, error } => {
                let _ = self.event_tx.send(ServiceEvent::TransferFailed {
                    transfer_id: id,
                    reason: error.to_string(),
                });
            }
            EngineEvent::UrlsReceived { id, urls } => {
                let _ = self.event_tx.send(ServiceEvent::TransferCompleted {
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
            let _ = self.event_tx.send(ServiceEvent::VisibilityChanged {
                mode: transition.mode,
                expires_at_unix_ms: transition.expires_at_unix_ms,
                reason: transition.reason,
            });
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
