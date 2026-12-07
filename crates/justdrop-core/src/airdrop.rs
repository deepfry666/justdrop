//! High-level AirDrop engine wrapping `owly-airdrop` (`Identity`, `Mdns`, `Receiver`,
//! `Sender`) and routing all received transfers through JustDrop's cross-platform
//! Windows-safe path sanitizer, isolated atomic staging, and Mark-of-the-Web pipeline.

use crate::error::{CoreError, Result};
use crate::motw::MotwWriter;
use crate::security::{LivePhotoPair, ReceiveLimits, sanitize_relative_path};
use crate::staging::{IsolatedStaging, verify_no_reparse_or_symlink};
use owly_airdrop::driver::mdns::{Browse, Mdns, Registration};
use owly_airdrop::driver::receiver::{
    Options as ReceiverOptions, Receiver, ReceiverEvent, Request,
};
use owly_airdrop::driver::sender::{Event as SenderEvent, Payload, Sender};
use owly_airdrop::driver::tls::Identity;
use owly_airdrop::proto::mdns::{Burst, RECEIVER_FLAGS, Service};
use owly_airdrop::proto::messages::Offer;
use owly_airdrop::proto::receiver::Config as ReceiverProtoConfig;
use owly_airdrop::proto::sender::{Config as SenderProtoConfig, Outcome as SenderOutcome};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once, RwLock};
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Default iOS 16.2+ "Everyone" visibility timeout (10 minutes).
pub const DEFAULT_EVERYONE_DURATION: Duration = Duration::from_secs(10 * 60);

/// Default AirDrop HTTPS port used by JustDrop.
pub const DEFAULT_AIRDROP_PORT: u16 = 8771;

static CRYPTO_PROVIDER_INIT: Once = Once::new();

/// Safely installs `rustls`'s `ring` crypto provider once per process.
///
/// Idempotent and thread-safe; required before any `owly-airdrop` TLS operation.
#[allow(deprecated)] // `ring` is intentionally pinned (permissive, zero-C-build cross-compile).
pub fn ensure_crypto_provider() {
    CRYPTO_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// AirDrop discoverability and receive visibility policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VisibilityMode {
    /// Receiving disabled; all incoming transfer offers are declined.
    Off,
    /// Only authenticated contacts may send (M3 Apple ID verification).
    ContactsOnly,
    /// Open to nearby AirDrop senders until `expires_at` (defaults to 10 minutes
    /// to match iOS 16.2+ anti-spam behavior).
    Everyone {
        /// Optional automatic fallback deadline (`None` means no automatic expiry).
        expires_at: Option<SystemTime>,
    },
}

impl VisibilityMode {
    /// Creates an `Everyone` mode active for `duration` from now.
    pub fn everyone_for(duration: Duration) -> Self {
        Self::Everyone {
            expires_at: Some(SystemTime::now() + duration),
        }
    }

    /// Creates an `Everyone` mode with the default 10-minute auto-fallback window.
    pub fn everyone_default() -> Self {
        Self::everyone_for(DEFAULT_EVERYONE_DURATION)
    }

    /// Returns the effective visibility mode at `now`, falling back from expired
    /// `Everyone` to `ContactsOnly`.
    pub fn effective_at(self, now: SystemTime) -> Self {
        match self {
            Self::Everyone {
                expires_at: Some(deadline),
            } if now >= deadline => Self::ContactsOnly,
            other => other,
        }
    }

    /// Returns `true` if unauthenticated nearby senders may initiate transfers at `now`.
    pub fn allows_unauthenticated_at(self, now: SystemTime) -> bool {
        matches!(self.effective_at(now), Self::Everyone { .. })
    }
}

/// Configuration for [`AirDropEngine`].
#[derive(Debug, Clone)]
pub struct AirDropConfig {
    /// Human-readable device name shown on Apple AirDrop sheets.
    pub computer_name: String,
    /// Device model identifier reported in `/Discover` and `/Ask`.
    pub model_name: String,
    /// 12-character lowercase hex AirDrop service / sender identifier.
    pub sender_id: String,
    /// Target directory where verified, MotW-stamped received files are committed.
    pub destination_dir: PathBuf,
    /// Optional directory for persisting the self-signed TLS identity. If `None`,
    /// an ephemeral P-256 identity is generated in memory.
    pub identity_dir: Option<PathBuf>,
    /// IPv6 socket address for the HTTPS AirDrop listener (e.g. `[fe80::...%scope]:8771`
    /// or `[::1]:0` in loopback tests).
    pub bind_addr: SocketAddrV6,
    /// Initial receive visibility policy.
    pub visibility: VisibilityMode,
    /// Cross-platform Windows-safe receive path and quota limits.
    pub receive_limits: ReceiveLimits,
    /// Maximum duration an unanswered `/Ask` prompt waits before timing out.
    pub ask_timeout: Duration,
    /// Idle timeout for open TLS connections without an active prompt.
    pub idle_timeout: Duration,
    /// When `true`, offers arriving under [`VisibilityMode::ContactsOnly`] are forwarded to
    /// the caller (`ServiceRuntime`) for cryptographic `justdrop-identity` verification rather
    /// than being declined automatically inside [`AirDropEngine`].
    pub delegate_contacts_only: bool,
}

impl AirDropConfig {
    /// Builds a configuration with safe defaults for `computer_name` and `destination_dir`.
    pub fn new(
        computer_name: impl Into<String>,
        destination_dir: impl Into<PathBuf>,
        bind_addr: SocketAddrV6,
    ) -> Self {
        Self {
            computer_name: computer_name.into(),
            model_name: "Windows".to_string(),
            sender_id: "000000000001".to_string(),
            destination_dir: destination_dir.into(),
            identity_dir: None,
            bind_addr,
            visibility: VisibilityMode::Off,
            receive_limits: ReceiveLimits::default(),
            ask_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(60),
            delegate_contacts_only: false,
        }
    }
}

/// Transfer byte-progress snapshot emitted while sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    /// Bytes transferred so far.
    pub bytes_transferred: u64,
    /// Total expected bytes for this transfer.
    pub total_bytes: u64,
}

/// Metadata for one item offered in an incoming AirDrop `/Ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferedFile {
    /// Sanitized display filename.
    pub name: String,
    /// Apple Uniform Type Identifier (e.g. `public.heic`, `com.apple.quicktime-movie`).
    pub file_type: String,
    /// Declared uncompressed byte size, if supplied by sender.
    pub size: Option<u64>,
    /// Whether the offered item is a directory.
    pub is_directory: bool,
}

/// An incoming AirDrop `/Ask` request that passed visibility and path-safety prechecks.
///
/// Dropping an [`IncomingOffer`] without calling [`Self::accept`] declines the transfer.
#[derive(Debug)]
pub struct IncomingOffer {
    /// Monotonic transfer identifier scoped to this engine instance.
    pub id: u64,
    /// Remote peer IPv6 socket address.
    pub peer: SocketAddrV6,
    /// Sender's computer name (untrusted; escape before rendering in logs/UI).
    pub sender_computer_name: String,
    /// Sender's model name.
    pub sender_model_name: String,
    /// Optional iOS 18 `TransferID` UUID.
    pub transfer_id: Option<String>,
    /// Offered files (empty for URL-only shares).
    pub files: Vec<OfferedFile>,
    /// Offered URLs (empty for file shares).
    pub urls: Vec<String>,
    /// Optional raw Apple AirDrop `SenderRecordData` CMS/DER blob from `/Ask` or `/Discover`.
    pub sender_record: Option<Vec<u8>>,
    inner: Request,
}

impl IncomingOffer {
    /// Accepts the incoming transfer offer.
    pub fn accept(self) {
        self.inner.accept();
    }

    /// Declines the incoming transfer offer.
    pub fn decline(self) {
        self.inner.decline();
    }
}

/// A completed, sanitized, atomically committed, and MotW-stamped receive transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedTransfer {
    /// Transfer identifier matching the earlier [`IncomingOffer::id`].
    pub id: u64,
    /// Final committed top-level paths inside `destination_dir`.
    pub committed_paths: Vec<PathBuf>,
    /// Every individual committed regular file (including nested files inside directories),
    /// each stamped with Mark-of-the-Web (`ZoneId=3`).
    pub committed_files: Vec<PathBuf>,
    /// Any detected Apple Live Photo pairs (`.HEIC`/`.JPG` + `.MOV`).
    pub live_photo_pairs: Vec<LivePhotoPair>,
    /// Total uncompressed bytes committed.
    pub total_bytes: u64,
}

/// Remote AirDrop peer metadata returned from `/Discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    /// Peer's announced computer name.
    pub computer_name: String,
    /// Peer's announced model name, if present.
    pub model_name: Option<String>,
}

/// Outcome of an outbound AirDrop transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendOutcome {
    /// Outbound transfer was accepted asynchronously and is executing in the background.
    Queued,
    /// Receiver accepted and completed the transfer.
    Delivered,
    /// Receiver declined or timed out the `/Ask` prompt.
    Declined,
    /// Transfer failed during or after acceptance.
    Failed(String),
}

/// Events emitted by [`AirDropEngine`] to the service/CLI/UI layer.
#[derive(Debug)]
pub enum EngineEvent {
    /// A nearby sender probed `/Discover`.
    Discovered {
        /// Remote peer address.
        peer: SocketAddrV6,
        /// Optional sender computer name.
        sender_computer_name: Option<String>,
        /// Optional sender model name.
        sender_model_name: Option<String>,
    },
    /// A validated incoming `/Ask` awaiting user acceptance or decline.
    IncomingOffer(Box<IncomingOffer>),
    /// The sender cancelled or the prompt timed out before an answer.
    Withdrawn {
        /// Transfer identifier.
        id: u64,
    },
    /// Accepted URL share delivered (never auto-opened by `justdrop-core`).
    UrlsReceived {
        /// Transfer identifier.
        id: u64,
        /// Received URL strings.
        urls: Vec<String>,
    },
    /// Accepted file upload sanitized, atomically committed, and stamped with MotW.
    TransferReceived(ReceivedTransfer),
    /// Incoming offer automatically rejected by visibility policy or Windows-safe prechecks.
    TransferRejected {
        /// Transfer identifier.
        id: u64,
        /// Safe rejection reason.
        reason: String,
    },
    /// Transfer failed during upload, validation, atomic commit, or MotW stamping.
    TransferFailed {
        /// Transfer identifier.
        id: u64,
        /// Structured [`CoreError`].
        error: CoreError,
    },
}

struct EngineTasks {
    receiver_task: Option<JoinHandle<()>>,
    coordinator_task: Option<JoinHandle<()>>,
}

/// High-level AirDrop engine combining `owly-airdrop` TLS/HTTPS/mDNS with
/// JustDrop's Windows-safe receive sandbox and MotW writer.
pub struct AirDropEngine {
    config: AirDropConfig,
    computer_name: Arc<RwLock<String>>,
    identity: Identity,
    local_addr: SocketAddrV6,
    visibility: Arc<RwLock<VisibilityMode>>,
    destination_dir: Arc<RwLock<PathBuf>>,
    sender: Arc<RwLock<Arc<Sender>>>,
    motw: Arc<dyn MotwWriter>,
    event_tx: mpsc::Sender<EngineEvent>,
    _intake_dir: tempfile::TempDir,
    tasks: Mutex<EngineTasks>,
    rebind_lock: tokio::sync::Mutex<()>,
}

fn build_receiver_options(
    config: &AirDropConfig,
    computer_name: &str,
    intake_dir: &Path,
) -> ReceiverOptions {
    let mut rx_proto_cfg = ReceiverProtoConfig::new(computer_name.to_string());
    rx_proto_cfg.model_name = config.model_name.clone();
    rx_proto_cfg.ask_timeout = config.ask_timeout;
    rx_proto_cfg.limits.extract.max_entries =
        config.receive_limits.max_files.min(u32::MAX as usize) as u32;
    rx_proto_cfg.limits.extract.max_total = config.receive_limits.max_total_bytes;

    let mut rx_opts = ReceiverOptions::new(rx_proto_cfg, intake_dir.to_path_buf());
    rx_opts.idle_timeout = config.idle_timeout;
    rx_opts
}

fn build_sender(config: &AirDropConfig, computer_name: &str) -> Result<Sender> {
    let mut sender_cfg = SenderProtoConfig::new(computer_name, &config.sender_id);
    sender_cfg.model_name = config.model_name.clone();
    Sender::new(sender_cfg).map_err(|e| CoreError::TlsError {
        reason: format!("failed to initialize AirDrop TLS sender: {e}"),
    })
}

struct CoordinatorContext {
    dest: Arc<RwLock<PathBuf>>,
    intake: PathBuf,
    limits: ReceiveLimits,
    visibility: Arc<RwLock<VisibilityMode>>,
    delegate_contacts_only: bool,
    motw: Arc<dyn MotwWriter>,
}

fn spawn_coordinator(
    mut raw_events: mpsc::Receiver<ReceiverEvent>,
    event_tx: mpsc::Sender<EngineEvent>,
    ctx: CoordinatorContext,
) -> JoinHandle<()> {
    let CoordinatorContext {
        dest: coord_dest,
        intake: coord_intake,
        limits: coord_limits,
        visibility: coord_vis,
        delegate_contacts_only: coord_delegate_contacts_only,
        motw,
    } = ctx;
    tokio::spawn(async move {
        let mut discovered_records: HashMap<Ipv6Addr, Vec<u8>> = HashMap::new();
        while let Some(raw) = raw_events.recv().await {
            match raw {
                ReceiverEvent::Discovered { peer, request } => {
                    if let Some(record) = request.sender_record {
                        if discovered_records.len() >= 64 {
                            discovered_records.clear();
                        }
                        discovered_records.insert(*peer.ip(), record);
                    }
                    let _ = event_tx
                        .send(EngineEvent::Discovered {
                            peer,
                            sender_computer_name: request.sender_computer_name,
                            sender_model_name: request.sender_model_name,
                        })
                        .await;
                }
                ReceiverEvent::Request(req) => {
                    let effective_vis = coord_vis
                        .read()
                        .map(|g| g.effective_at(SystemTime::now()))
                        .unwrap_or(VisibilityMode::Off);
                    let permit_offer = match effective_vis {
                        VisibilityMode::Off => false,
                        VisibilityMode::Everyone { .. } => true,
                        VisibilityMode::ContactsOnly => coord_delegate_contacts_only,
                    };
                    if !permit_offer {
                        let id = req.id;
                        req.decline();
                        let _ = event_tx
                            .send(EngineEvent::TransferRejected {
                                id,
                                reason: "visibility policy blocked incoming offer".to_string(),
                            })
                            .await;
                        continue;
                    }

                    if let Err(err) = validate_ask_offer(&req.ask.offer, &coord_limits) {
                        let id = req.id;
                        req.decline();
                        let _ = event_tx
                            .send(EngineEvent::TransferRejected {
                                id,
                                reason: err.to_string(),
                            })
                            .await;
                        continue;
                    }

                    let (files, urls) = match &req.ask.offer {
                        Offer::Files(list) => (
                            list.iter()
                                .map(|f| OfferedFile {
                                    name: f.name.clone(),
                                    file_type: f.file_type.clone(),
                                    size: f.size,
                                    is_directory: f.is_directory,
                                })
                                .collect(),
                            Vec::new(),
                        ),
                        Offer::Urls(list) => (Vec::new(), list.clone()),
                    };

                    let sender_record = req
                        .ask
                        .sender_record
                        .clone()
                        .or_else(|| discovered_records.get(req.peer.ip()).cloned());

                    let offer = IncomingOffer {
                        id: req.id,
                        peer: req.peer,
                        sender_computer_name: req.ask.sender_computer_name.clone(),
                        sender_model_name: req.ask.sender_model_name.clone(),
                        transfer_id: req.ask.transfer_id.clone(),
                        files,
                        urls,
                        sender_record,
                        inner: req,
                    };
                    if event_tx
                        .send(EngineEvent::IncomingOffer(Box::new(offer)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                ReceiverEvent::Withdrawn { id } => {
                    let _ = event_tx.send(EngineEvent::Withdrawn { id }).await;
                }
                ReceiverEvent::Urls { id, urls } => {
                    let _ = event_tx.send(EngineEvent::UrlsReceived { id, urls }).await;
                }
                ReceiverEvent::Received { id, paths } => {
                    let dest = coord_dest
                        .read()
                        .map(|g| g.clone())
                        .unwrap_or_else(|_| coord_intake.clone());
                    let intake = coord_intake.clone();
                    let motw_clone = Arc::clone(&motw);
                    let commit_res = tokio::task::spawn_blocking(move || {
                        commit_quarantined_transfer(
                            &intake,
                            &dest,
                            &paths,
                            coord_limits,
                            motw_clone,
                        )
                    })
                    .await;

                    let event = match commit_res {
                        Ok(Ok(outcome)) => EngineEvent::TransferReceived(ReceivedTransfer {
                            id,
                            committed_paths: outcome.committed_paths,
                            committed_files: outcome.committed_files,
                            live_photo_pairs: outcome.live_photo_pairs,
                            total_bytes: outcome.total_bytes,
                        }),
                        Ok(Err(error)) => EngineEvent::TransferFailed { id, error },
                        Err(join_err) => EngineEvent::TransferFailed {
                            id,
                            error: CoreError::AirDropProtocol {
                                reason: format!("safe commit worker panicked: {join_err}"),
                            },
                        },
                    };
                    if event_tx.send(event).await.is_err() {
                        break;
                    }
                }
                ReceiverEvent::Failed { id, reason } => {
                    let _ = event_tx
                        .send(EngineEvent::TransferFailed {
                            id,
                            error: CoreError::AirDropProtocol { reason },
                        })
                        .await;
                }
            }
        }
    })
}

impl AirDropEngine {
    /// Starts the AirDrop HTTPS receiver and safe-commit coordinator pipeline.
    pub async fn start(
        config: AirDropConfig,
        motw: Arc<dyn MotwWriter>,
    ) -> Result<(Self, mpsc::Receiver<EngineEvent>)> {
        ensure_crypto_provider();

        if !config.destination_dir.exists() {
            fs::create_dir_all(&config.destination_dir)
                .map_err(|e| CoreError::io("create destination_dir", e))?;
        }
        verify_no_reparse_or_symlink(&config.destination_dir, &config.destination_dir)?;

        let identity = match &config.identity_dir {
            Some(dir) => Identity::load_or_generate(dir).map_err(|e| CoreError::TlsError {
                reason: format!("failed to load or generate TLS identity: {e}"),
            })?,
            None => Identity::generate().map_err(|e| CoreError::TlsError {
                reason: format!("failed to generate ephemeral TLS identity: {e}"),
            })?,
        };

        // Dedicated quarantine intake directory inside `destination_dir`: `owly-airdrop`
        // extracts uploads here first so nothing reaches `destination_dir` until our
        // cross-platform Windows-safe sanitizer, `IsolatedStaging`, and `MotwWriter` succeed.
        let intake_dir = tempfile::Builder::new()
            .prefix(".justdrop-intake-")
            .tempdir_in(&config.destination_dir)
            .map_err(|e| CoreError::io("create intake quarantine dir", e))?;

        let rx_opts = build_receiver_options(&config, &config.computer_name, intake_dir.path());

        let (receiver, raw_events) = Receiver::bind(config.bind_addr, &identity, rx_opts)
            .await
            .map_err(|e| CoreError::AirDropProtocol {
                reason: format!("failed to bind AirDrop HTTPS receiver: {e}"),
            })?;

        let local_addr = receiver
            .local_addr()
            .map_err(|e| CoreError::io("query receiver local_addr", e))?;

        let sender = Arc::new(build_sender(&config, &config.computer_name)?);

        let visibility = Arc::new(RwLock::new(config.visibility));
        let (event_tx, event_rx) = mpsc::channel(64);

        let receiver_task = tokio::spawn(async move {
            receiver.run().await;
        });

        let destination_dir = Arc::new(RwLock::new(config.destination_dir.clone()));
        let coordinator_task = spawn_coordinator(
            raw_events,
            event_tx.clone(),
            CoordinatorContext {
                dest: Arc::clone(&destination_dir),
                intake: intake_dir.path().to_path_buf(),
                limits: config.receive_limits,
                visibility: Arc::clone(&visibility),
                delegate_contacts_only: config.delegate_contacts_only,
                motw: Arc::clone(&motw),
            },
        );

        let computer_name = Arc::new(RwLock::new(config.computer_name.clone()));

        Ok((
            Self {
                config,
                computer_name,
                identity,
                local_addr,
                visibility,
                destination_dir,
                sender: Arc::new(RwLock::new(sender)),
                motw,
                event_tx,
                _intake_dir: intake_dir,
                tasks: Mutex::new(EngineTasks {
                    receiver_task: Some(receiver_task),
                    coordinator_task: Some(coordinator_task),
                }),
                rebind_lock: tokio::sync::Mutex::new(()),
            },
            event_rx,
        ))
    }

    /// Returns the actual bound IPv6 socket address of the AirDrop HTTPS listener.
    pub const fn local_addr(&self) -> SocketAddrV6 {
        self.local_addr
    }

    /// Returns the engine's current announced AirDrop computer name.
    pub fn computer_name(&self) -> String {
        self.computer_name
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.config.computer_name.clone())
    }

    /// Returns `true` if the AirDrop HTTPS receiver task is currently active.
    pub fn is_receiver_alive(&self) -> bool {
        self.tasks
            .lock()
            .ok()
            .is_some_and(|g| g.receiver_task.as_ref().is_some_and(|h| !h.is_finished()))
    }

    /// Updates the live AirDrop computer name for both `/Discover` + `/Ask` receiver
    /// responses and outbound `Sender` requests without changing [`Self::local_addr`]
    /// or breaking the existing [`EngineEvent`] channel.
    ///
    /// On bind failure, attempts to roll back the receiver with the previous computer name so
    /// the engine is never left silently dead while callers believe it is still running.
    pub async fn set_computer_name(&self, new_name: impl Into<String>) -> Result<()> {
        let new_name = new_name.into();
        let _rebind = self.rebind_lock.lock().await;

        let old_name = self.computer_name();
        if old_name == new_name && self.is_receiver_alive() {
            return Ok(());
        }

        let new_sender = Arc::new(build_sender(&self.config, &new_name)?);
        let rx_opts = build_receiver_options(&self.config, &new_name, self._intake_dir.path());

        let (old_rx, old_coord) = {
            let mut guard = self.tasks.lock().map_err(|_| CoreError::AirDropProtocol {
                reason: "AirDrop engine task mutex poisoned".to_string(),
            })?;
            (guard.receiver_task.take(), guard.coordinator_task.take())
        };
        if let Some(h) = old_rx {
            h.abort();
            let _ = h.await;
        }
        if let Some(h) = old_coord {
            h.abort();
            let _ = h.await;
        }

        let mut last_err = None;
        let mut rebound = None;
        for attempt in 0..10 {
            match Receiver::bind(self.local_addr, &self.identity, rx_opts.clone()).await {
                Ok(pair) => {
                    rebound = Some(pair);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt < 9 {
                        let backoff_ms = 15 + (attempt as u64) * 5;
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    }
                }
            }
        }
        let Some((receiver, raw_events)) = rebound else {
            // Rollback: attempt to rebind the receiver with `old_name` so the engine stays healthy.
            let rollback_opts =
                build_receiver_options(&self.config, &old_name, self._intake_dir.path());
            if let Ok((rb_receiver, rb_events)) =
                Receiver::bind(self.local_addr, &self.identity, rollback_opts).await
            {
                let receiver_task = tokio::spawn(async move {
                    rb_receiver.run().await;
                });
                let coordinator_task = spawn_coordinator(
                    rb_events,
                    self.event_tx.clone(),
                    CoordinatorContext {
                        dest: Arc::clone(&self.destination_dir),
                        intake: self._intake_dir.path().to_path_buf(),
                        limits: self.config.receive_limits,
                        visibility: Arc::clone(&self.visibility),
                        delegate_contacts_only: self.config.delegate_contacts_only,
                        motw: Arc::clone(&self.motw),
                    },
                );
                if let Ok(mut guard) = self.tasks.lock() {
                    guard.receiver_task = Some(receiver_task);
                    guard.coordinator_task = Some(coordinator_task);
                }
            }
            return Err(CoreError::AirDropProtocol {
                reason: format!(
                    "failed to rebind AirDrop HTTPS receiver on {} with updated device name: {}",
                    self.local_addr,
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "unknown bind error".to_string())
                ),
            });
        };

        let receiver_task = tokio::spawn(async move {
            receiver.run().await;
        });
        let coordinator_task = spawn_coordinator(
            raw_events,
            self.event_tx.clone(),
            CoordinatorContext {
                dest: Arc::clone(&self.destination_dir),
                intake: self._intake_dir.path().to_path_buf(),
                limits: self.config.receive_limits,
                visibility: Arc::clone(&self.visibility),
                delegate_contacts_only: self.config.delegate_contacts_only,
                motw: Arc::clone(&self.motw),
            },
        );

        if let Ok(mut guard) = self.tasks.lock() {
            guard.receiver_task = Some(receiver_task);
            guard.coordinator_task = Some(coordinator_task);
        }
        if let Ok(mut guard) = self.sender.write() {
            *guard = new_sender;
        }
        if let Ok(mut guard) = self.computer_name.write() {
            *guard = new_name;
        }
        Ok(())
    }

    /// Returns the engine's TLS [`Identity`].
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Returns the current effective [`VisibilityMode`] (accounting for expiration).
    pub fn visibility(&self) -> VisibilityMode {
        self.visibility
            .read()
            .map(|g| g.effective_at(SystemTime::now()))
            .unwrap_or(VisibilityMode::Off)
    }

    /// Updates the active [`VisibilityMode`].
    pub fn set_visibility(&self, mode: VisibilityMode) {
        if let Ok(mut guard) = self.visibility.write() {
            *guard = mode;
        }
    }

    /// Returns the currently configured destination directory for committed transfers.
    pub fn receive_dir(&self) -> PathBuf {
        self.destination_dir
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.config.destination_dir.clone())
    }

    /// Updates the destination directory used when committing future received transfers (Issue #15).
    pub fn set_receive_dir(&self, dir: PathBuf) -> Result<()> {
        if !dir.exists() {
            fs::create_dir_all(&dir).map_err(|e| CoreError::io("create receive_dir", e))?;
        }
        verify_no_reparse_or_symlink(&dir, &dir)?;
        if let Ok(mut guard) = self.destination_dir.write() {
            *guard = dir;
        }
        Ok(())
    }

    /// Queries a remote AirDrop receiver's `/Discover` endpoint.
    pub async fn discover(&self, target: SocketAddrV6) -> Result<Option<DiscoveredPeer>> {
        let sender = self.current_sender()?;
        let found = sender
            .discover(target)
            .await
            .map_err(|e| CoreError::AirDropProtocol {
                reason: format!("AirDrop /Discover failed: {e}"),
            })?;
        Ok(found.map(|r| DiscoveredPeer {
            computer_name: r.computer_name,
            model_name: r.model_name,
        }))
    }

    fn current_sender(&self) -> Result<Arc<Sender>> {
        self.sender
            .read()
            .map(|g| Arc::clone(&g))
            .map_err(|_| CoreError::AirDropProtocol {
                reason: "AirDrop sender lock poisoned".to_string(),
            })
    }

    /// Sends one or more files/directories to `target` via `/Ask` -> `/Upload`.
    pub async fn send_files(
        &self,
        target: SocketAddrV6,
        paths: Vec<PathBuf>,
        receiver_flags: u32,
        progress_tx: Option<mpsc::UnboundedSender<TransferProgress>>,
    ) -> Result<SendOutcome> {
        let payload = Payload::Files(paths);
        self.send_payload(target, &payload, receiver_flags, progress_tx)
            .await
    }

    /// Sends one or more URLs to `target` via `/Ask`.
    pub async fn send_urls(
        &self,
        target: SocketAddrV6,
        urls: Vec<String>,
        receiver_flags: u32,
    ) -> Result<SendOutcome> {
        let payload = Payload::Urls(urls);
        self.send_payload(target, &payload, receiver_flags, None)
            .await
    }

    async fn send_payload(
        &self,
        target: SocketAddrV6,
        payload: &Payload,
        receiver_flags: u32,
        progress_tx: Option<mpsc::UnboundedSender<TransferProgress>>,
    ) -> Result<SendOutcome> {
        let (owly_tx, forward_task) = match progress_tx {
            Some(user_tx) => {
                let (tx, mut rx) = mpsc::unbounded_channel::<SenderEvent>();
                let handle = tokio::spawn(async move {
                    while let Some(ev) = rx.recv().await {
                        if let SenderEvent::Progress(p) = ev {
                            let _ = user_tx.send(TransferProgress {
                                bytes_transferred: p.sent,
                                total_bytes: p.total,
                            });
                        }
                    }
                });
                (Some(tx), Some(handle))
            }
            None => (None, None),
        };

        let sender = self.current_sender()?;
        let outcome = sender
            .send(target, payload, receiver_flags, owly_tx)
            .await
            .map_err(|e| CoreError::AirDropProtocol {
                reason: format!("AirDrop send failed: {e}"),
            })?;

        if let Some(handle) = forward_task {
            let _ = handle.await;
        }

        Ok(match outcome {
            SenderOutcome::Delivered => SendOutcome::Delivered,
            SenderOutcome::Declined => SendOutcome::Declined,
            SenderOutcome::Failed(reason) => SendOutcome::Failed(reason),
        })
    }

    /// Registers `_airdrop._tcp.local` over IPv6 mDNS on interface `scope_id`.
    pub async fn register_mdns(&self, scope_id: u32, burst: Option<Burst>) -> Result<Registration> {
        let service = Service {
            instance: self.config.sender_id.clone(),
            host: format!("justdrop-{}", self.config.sender_id),
            port: self.local_addr.port(),
            addr: *self.local_addr.ip(),
            flags: RECEIVER_FLAGS,
        };
        Mdns::new(scope_id)
            .with_burst(burst)
            .register(service)
            .await
            .map_err(|e| CoreError::MdnsError {
                reason: format!("failed to register _airdrop._tcp.local mDNS service: {e}"),
            })
    }

    /// Starts browsing `_airdrop._tcp.local` over IPv6 mDNS on interface `scope_id`.
    pub async fn browse_mdns(&self, scope_id: u32) -> Result<Browse> {
        Mdns::new(scope_id)
            .browse()
            .await
            .map_err(|e| CoreError::MdnsError {
                reason: format!("failed to start _airdrop._tcp.local mDNS browser: {e}"),
            })
    }

    /// Stops the receiver listener and coordinator tasks cleanly via shared reference.
    pub fn stop(&self) {
        if let Ok(mut guard) = self.tasks.lock() {
            if let Some(h) = guard.receiver_task.take() {
                h.abort();
            }
            if let Some(h) = guard.coordinator_task.take() {
                h.abort();
            }
        }
    }

    /// Cleanly shuts down the receiver listener, coordinator task, and intake quarantine.
    pub fn shutdown(self) {
        self.stop();
    }
}

impl Drop for AirDropEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Pre-validates an incoming `/Ask` offer against strict cross-platform Windows-safe
/// filename rules and [`ReceiveLimits`] before prompting the user.
pub fn validate_ask_offer(offer: &Offer, limits: &ReceiveLimits) -> Result<()> {
    match offer {
        Offer::Urls(urls) => {
            if urls.is_empty() {
                return Err(CoreError::AirDropProtocol {
                    reason: "empty URL offer".to_string(),
                });
            }
            if urls.len() > limits.max_files {
                return Err(CoreError::LimitExceeded {
                    limit: "max_files",
                    actual: urls.len() as u64,
                    max: limits.max_files as u64,
                });
            }
            Ok(())
        }
        Offer::Files(files) => {
            if files.is_empty() {
                return Err(CoreError::AirDropProtocol {
                    reason: "empty file offer".to_string(),
                });
            }
            if files.len() > limits.max_files {
                return Err(CoreError::LimitExceeded {
                    limit: "max_files",
                    actual: files.len() as u64,
                    max: limits.max_files as u64,
                });
            }
            let mut declared_total: u64 = 0;
            for file in files {
                // Enforce strict Windows-safe rules on BOTH display name and BOM path.
                sanitize_relative_path(&file.name, limits)?;
                sanitize_relative_path(&file.bom_path, limits)?;

                if let Some(size) = file.size {
                    if !file.is_directory && size > limits.max_file_bytes {
                        return Err(CoreError::LimitExceeded {
                            limit: "max_file_bytes",
                            actual: size,
                            max: limits.max_file_bytes,
                        });
                    }
                    declared_total = declared_total.saturating_add(size);
                    if declared_total > limits.max_total_bytes {
                        return Err(CoreError::LimitExceeded {
                            limit: "max_total_bytes",
                            actual: declared_total,
                            max: limits.max_total_bytes,
                        });
                    }
                }
            }
            Ok(())
        }
    }
}

fn commit_quarantined_transfer(
    intake_root: &Path,
    dest_root: &Path,
    quarantined_items: &[PathBuf],
    limits: ReceiveLimits,
    motw: Arc<dyn MotwWriter>,
) -> Result<crate::staging::CommitOutcome> {
    let result = (|| {
        let mut staging = IsolatedStaging::new(dest_root, limits, motw)?;
        staging.ingest_from_quarantine(intake_root, quarantined_items)?;
        staging.commit()
    })();

    // Always clean up quarantined intake files regardless of commit outcome.
    for item in quarantined_items {
        if let Ok(meta) = fs::symlink_metadata(item) {
            if meta.is_dir() {
                let _ = fs::remove_dir_all(item);
            } else {
                let _ = fs::remove_file(item);
            }
        }
    }

    result
}
