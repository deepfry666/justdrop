//! High-level AirDrop engine wrapping `owly-airdrop` (`Identity`, `Mdns`, `Sender`,
//! `proto::receiver::Connection`) and routing all received transfers through JustDrop's
//! cross-platform Windows-safe path sanitizer, isolated atomic staging, and Mark-of-the-Web
//! pipeline.

use crate::error::{CoreError, Result};
use crate::motw::MotwWriter;
use crate::security::{LivePhotoPair, ReceiveLimits, collision_name, sanitize_relative_path};
use crate::staging::{IsolatedStaging, long_path_for_fs, verify_no_reparse_or_symlink};
use owly_airdrop::driver::mdns::{Browse, Mdns, Registration};
use owly_airdrop::driver::sender::{Event as SenderEvent, Payload, Sender};
use owly_airdrop::driver::tls::{self, Identity};
use owly_airdrop::proto::http as owly_http;
use owly_airdrop::proto::mdns::{Burst, RECEIVER_FLAGS, Service};
use owly_airdrop::proto::messages::{
    AskRequest, DiscoverRequest, DiscoverResponse, Offer, STATUS_NOT_A_CONTACT,
};
use owly_airdrop::proto::plist as owly_plist;
use owly_airdrop::proto::receiver::{
    Answer, Config as ReceiverProtoConfig, Connection as ReceiverConnection,
    Event as ReceiverProtoEvent,
};
use owly_airdrop::proto::sender::{Config as SenderProtoConfig, Outcome as SenderOutcome};
use rustls::{ServerConfig, ServerConnection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, RwLock};
use std::time::{Duration, Instant as StdInstant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{Instant, sleep_until, timeout};

/// Default iOS 16.2+ "Everyone" visibility timeout (10 minutes).
pub const DEFAULT_EVERYONE_DURATION: Duration = Duration::from_secs(10 * 60);

/// Default incoming `/Ask` user confirmation timeout (60 seconds).
pub const DEFAULT_ASK_TIMEOUT: Duration = Duration::from_secs(60);

/// Default AirDrop HTTPS port used by JustDrop.
pub const DEFAULT_AIRDROP_PORT: u16 = 8771;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 16;
const MAX_PER_PEER: usize = 4;
const MIN_UPLOAD_BYTES: u64 = 32 << 10;
const RATE_WINDOW: Duration = Duration::from_secs(30);
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(100);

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
    /// Receiving disabled; all incoming transfer offers are declined and `/Discover` is shielded.
    Off,
    /// Only authenticated contacts may send.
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
            ask_timeout: DEFAULT_ASK_TIMEOUT,
            idle_timeout: Duration::from_secs(60),
            delegate_contacts_only: false,
        }
    }
}

/// Transfer byte-progress snapshot emitted while sending or receiving.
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

#[derive(Debug)]
struct PendingRequest {
    id: u64,
    peer: SocketAddrV6,
    ask: AskRequest,
    reply: oneshot::Sender<Answer>,
}

impl PendingRequest {
    fn accept(self) {
        let _ = self.reply.send(Answer::Accept);
    }

    fn decline(self) {
        let _ = self.reply.send(Answer::Decline);
    }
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
    /// Optional raw thumbnail image bytes (`FileIcon` from `/Ask`, typically JPEG/PNG).
    pub file_icon: Option<Vec<u8>>,
    inner: PendingRequest,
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

/// Cancel-safe async TLS server stream built directly on `rustls::ServerConnection`
/// and `tokio::net::TcpStream` (avoids extra crates while preserving exact TLS 1.2/1.3
/// semantics from `owly_airdrop::driver::tls::server_config`).
struct AsyncTlsServerStream {
    tcp: TcpStream,
    tls: ServerConnection,
    read_buf: Box<[u8; 16 * 1024]>,
    read_pos: usize,
    read_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl AsyncTlsServerStream {
    async fn accept(tcp: TcpStream, config: Arc<ServerConfig>) -> io::Result<Self> {
        let tls = ServerConnection::new(config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut stream = Self {
            tcp,
            tls,
            read_buf: Box::new([0u8; 16 * 1024]),
            read_pos: 0,
            read_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        };
        while stream.tls.is_handshaking() {
            stream.drain_write_buf().await?;
            if !stream.tls.is_handshaking() {
                break;
            }
            if stream.read_pos == stream.read_len {
                let n = stream.tcp.read(&mut stream.read_buf[..]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection during TLS handshake",
                    ));
                }
                stream.read_pos = 0;
                stream.read_len = n;
            }
            let consumed = stream.feed_buffered_ciphertext_once()?;
            if consumed == 0 && stream.tls.is_handshaking() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS handshake stalled with unconsumed ciphertext",
                ));
            }
        }
        stream.drain_write_buf().await?;
        Ok(stream)
    }

    fn buffer_tls_writes(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.write_buf)?;
        }
        Ok(())
    }

    async fn drain_write_buf(&mut self) -> io::Result<()> {
        self.buffer_tls_writes()?;
        while self.write_pos < self.write_buf.len() {
            let n = self.tcp.write(&self.write_buf[self.write_pos..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write TLS ciphertext to TCP stream",
                ));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Ok(())
    }

    /// Feeds one bounded step of buffered ciphertext into `rustls` and processes any complete
    /// records. Callers MUST drain `self.tls.reader()` before invoking this again so rustls's
    /// 16 KiB `received_plaintext` buffer never overflows on incompressible uploads.
    fn feed_buffered_ciphertext_once(&mut self) -> io::Result<usize> {
        let mut slice = &self.read_buf[self.read_pos..self.read_len];
        let consumed = self.tls.read_tls(&mut slice)?;
        self.read_pos += consumed;
        if self.read_pos == self.read_len {
            self.read_pos = 0;
            self.read_len = 0;
        }
        self.tls
            .process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.buffer_tls_writes()?;
        Ok(consumed)
    }

    /// Cancellation-safe read of decrypted application plaintext.
    async fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match self.tls.reader().read(out) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            self.drain_write_buf().await?;
            if self.read_pos < self.read_len {
                let consumed = self.feed_buffered_ciphertext_once()?;
                if consumed > 0 {
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS deframer stalled with buffered ciphertext",
                ));
            }
            let n = self.tcp.read(&mut self.read_buf[..]).await?;
            if n == 0 {
                match self.tls.reader().read(out) {
                    Ok(m) => return Ok(m),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(0),
                    Err(e) => return Err(e),
                }
            }
            self.read_pos = 0;
            self.read_len = n;
        }
    }

    async fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = self.tls.writer().write(data)?;
            data = &data[n..];
            self.drain_write_buf().await?;
        }
        self.tcp.flush().await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.tls.send_close_notify();
        let _ = self.drain_write_buf().await;
        let _ = self.tcp.shutdown().await;
        Ok(())
    }
}

/// Per-upload sanitized intake sandbox created inside the live destination directory.
///
/// Field declaration order is load-bearing on Windows (Rust drops fields in declaration
/// order per RFC 1857): `file` MUST remain declared before `dir` so the open file handle is
/// closed before `TempDir::drop` executes `remove_dir_all`.
struct UploadIntake {
    file: Option<tokio::fs::File>,
    dir: tempfile::TempDir,
    dest_root: PathBuf,
    limits: ReceiveLimits,
    top_level: Vec<PathBuf>,
    seen_top: HashSet<String>,
}

impl UploadIntake {
    async fn new(dest_root: PathBuf, limits: ReceiveLimits) -> io::Result<Self> {
        tokio::fs::create_dir_all(&*long_path_for_fs(&dest_root)).await?;
        let dest_for_temp = dest_root.clone();
        let dir = tokio::task::spawn_blocking(move || {
            verify_no_reparse_or_symlink(&dest_for_temp, &dest_for_temp)
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
            tempfile::Builder::new()
                .prefix(".justdrop-intake-")
                .tempdir_in(&*long_path_for_fs(&dest_for_temp))
        })
        .await
        .map_err(io::Error::other)??;

        Ok(Self {
            file: None,
            dir,
            dest_root,
            limits,
            top_level: Vec::new(),
            seen_top: HashSet::new(),
        })
    }

    fn record_top(&mut self, top_component: &str) {
        if self.seen_top.insert(top_component.to_string()) {
            self.top_level.push(self.dir.path().join(top_component));
        }
    }

    async fn create_dir(&mut self, raw_rel: &str) -> io::Result<()> {
        let safe = sanitize_relative_path(raw_rel, &self.limits)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        self.record_top(safe.top_level());
        let full = safe.join_onto(self.dir.path());
        tokio::fs::create_dir_all(&*long_path_for_fs(&full)).await
    }

    async fn create_file(&mut self, raw_rel: &str) -> io::Result<()> {
        self.end_file().await?;
        let safe = sanitize_relative_path(raw_rel, &self.limits)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        self.record_top(safe.top_level());
        let mut full = safe.join_onto(self.dir.path());
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(&*long_path_for_fs(parent)).await?;
        }
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o644);

        match opts.open(&*long_path_for_fs(&full)).await {
            Ok(f) => {
                self.file = Some(f);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // Two distinct macOS filenames (e.g. `a:b.txt` and `a?b.txt`) sanitized
                // to the same Windows-safe name: assign a non-clobbering sibling suffix.
                let file_name = full
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid file name")
                    })?
                    .to_string();
                let parent = full
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| self.dir.path().to_path_buf());
                for attempt in 1..1_000u32 {
                    let cand = collision_name(&file_name, attempt);
                    full = parent.join(&cand);
                    match opts.open(&*long_path_for_fs(&full)).await {
                        Ok(f) => {
                            if parent == self.dir.path() {
                                self.record_top(&cand);
                            }
                            self.file = Some(f);
                            return Ok(());
                        }
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                        Err(err) => return Err(err),
                    }
                }
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "exhausted sanitized intake collision names",
                ))
            }
            Err(e) => Err(e),
        }
    }

    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.file {
            Some(file) => file.write_all(data).await,
            None => Err(io::Error::other("no intake file open for upload data")),
        }
    }

    async fn end_file(&mut self) -> io::Result<()> {
        if let Some(mut file) = self.file.take() {
            file.flush().await?;
        }
        Ok(())
    }

    async fn finish(mut self) -> io::Result<(tempfile::TempDir, PathBuf, Vec<PathBuf>)> {
        self.end_file().await?;
        Ok((self.dir, self.dest_root, self.top_level))
    }
}

#[derive(Debug)]
enum InternalReceiverEvent {
    Discovered {
        peer: SocketAddrV6,
        request: DiscoverRequest,
    },
    Request(PendingRequest),
    Withdrawn {
        id: u64,
    },
    Urls {
        id: u64,
        urls: Vec<String>,
    },
    Received {
        id: u64,
        intake_dir: tempfile::TempDir,
        dest_root: PathBuf,
        paths: Vec<PathBuf>,
    },
    Failed {
        id: u64,
        reason: String,
    },
}

#[derive(Default)]
struct ConnectionSlots {
    next: u64,
    held: HashMap<u64, ConnectionSlot>,
}

struct ConnectionSlot {
    peer: Ipv6Addr,
    progress: Instant,
    busy: bool,
    abort: Option<AbortHandle>,
}

impl ConnectionSlots {
    fn admit(&mut self, peer: Ipv6Addr, max: usize) -> Option<u64> {
        if self.held.values().filter(|s| s.peer == peer).count() >= MAX_PER_PEER {
            return None;
        }
        if self.held.len() >= max {
            let (&key, _) = self
                .held
                .iter()
                .filter(|(_, s)| !s.busy)
                .min_by_key(|(_, s)| s.progress)?;
            let slot = self.held.remove(&key).unwrap();
            if let Some(abort) = slot.abort {
                abort.abort();
            }
        }
        let key = self.next;
        self.next += 1;
        self.held.insert(
            key,
            ConnectionSlot {
                peer,
                progress: Instant::now(),
                busy: false,
                abort: None,
            },
        );
        Some(key)
    }
}

struct HeldSlot {
    slots: Arc<Mutex<ConnectionSlots>>,
    key: u64,
}

impl HeldSlot {
    fn update(&self, f: impl FnOnce(&mut ConnectionSlot)) {
        if let Ok(mut guard) = self.slots.lock()
            && let Some(slot) = guard.held.get_mut(&self.key)
        {
            f(slot);
        }
    }
}

impl Drop for HeldSlot {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slots.lock() {
            guard.held.remove(&self.key);
        }
    }
}

struct CancelRegistryGuard {
    registry: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    id: u64,
}

impl Drop for CancelRegistryGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.registry.lock() {
            guard.remove(&self.id);
        }
    }
}

type ReceiveProgressSender = Arc<RwLock<Option<mpsc::UnboundedSender<(u64, TransferProgress)>>>>;

struct ReceiverShared {
    tls_config: Arc<ServerConfig>,
    base_config: AirDropConfig,
    computer_name: Arc<RwLock<String>>,
    visibility: Arc<RwLock<VisibilityMode>>,
    destination_dir: Arc<RwLock<PathBuf>>,
    receive_progress_tx: ReceiveProgressSender,
    active_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    events: mpsc::Sender<InternalReceiverEvent>,
    ids: Arc<AtomicU64>,
    slots: Arc<Mutex<ConnectionSlots>>,
}

impl ReceiverShared {
    fn current_proto_config(&self) -> Arc<ReceiverProtoConfig> {
        let name = self
            .computer_name
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.base_config.computer_name.clone());
        let mut cfg = ReceiverProtoConfig::new(name);
        cfg.model_name = self.base_config.model_name.clone();
        cfg.ask_timeout = self.base_config.ask_timeout;
        cfg.limits.extract.max_entries = self
            .base_config
            .receive_limits
            .max_files
            .min(u32::MAX as usize) as u32;
        cfg.limits.extract.max_total = self.base_config.receive_limits.max_total_bytes;
        Arc::new(cfg)
    }

    fn effective_visibility(&self) -> VisibilityMode {
        self.visibility
            .read()
            .map(|g| g.effective_at(SystemTime::now()))
            .unwrap_or(VisibilityMode::Off)
    }

    fn current_destination_dir(&self) -> PathBuf {
        self.destination_dir
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.base_config.destination_dir.clone())
    }

    fn emit_receive_progress(&self, id: u64, bytes_transferred: u64, total_bytes: u64) {
        if let Ok(guard) = self.receive_progress_tx.read()
            && let Some(tx) = guard.as_ref()
        {
            let _ = tx.send((
                id,
                TransferProgress {
                    bytes_transferred,
                    total_bytes,
                },
            ));
        }
    }
}

fn shielded_discover_http_response() -> Vec<u8> {
    let body = owly_plist::to_bytes(
        &DiscoverResponse {
            status_code: Some(STATUS_NOT_A_CONTACT),
            ..Default::default()
        }
        .to_plist(),
    );
    owly_http::response(200, &[("Content-Type", "application/octet-stream")], &body)
}

async fn run_receiver_loop(listener: TcpListener, shared: Arc<ReceiverShared>) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = shared.events.closed() => return,
        };
        let Ok((stream, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let std::net::SocketAddr::V6(peer) = peer else {
            continue;
        };
        let key = {
            let Ok(mut slots) = shared.slots.lock() else {
                continue;
            };
            let Some(key) = slots.admit(*peer.ip(), MAX_CONNECTIONS) else {
                continue;
            };
            key
        };
        let held = HeldSlot {
            slots: Arc::clone(&shared.slots),
            key,
        };
        let shared_conn = Arc::clone(&shared);
        let handle = tokio::spawn(async move {
            if let Err(err) = run_connection(stream, peer, shared_conn, &held).await {
                tracing::debug!(%peer, "AirDrop receiver connection ended: {err}");
            }
        });
        let abort = handle.abort_handle();
        if let Ok(mut slots) = shared.slots.lock()
            && let Some(slot) = slots.held.get_mut(&key)
        {
            slot.abort = Some(abort);
        }
    }
}

async fn fail_connection(
    tls: &mut AsyncTlsServerStream,
    events: &mpsc::Sender<InternalReceiverEvent>,
    id: u64,
    reason: String,
) -> io::Result<()> {
    let _ = tls
        .write_all(&owly_http::response(500, &[("Connection", "close")], b""))
        .await;
    let _ = tls.shutdown().await;
    if id != 0 {
        let _ = events
            .send(InternalReceiverEvent::Failed { id, reason })
            .await;
    }
    Ok(())
}

async fn run_connection(
    stream: TcpStream,
    peer: SocketAddrV6,
    shared: Arc<ReceiverShared>,
    held: &HeldSlot,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut tls = timeout(
        HANDSHAKE_TIMEOUT,
        AsyncTlsServerStream::accept(stream, Arc::clone(&shared.tls_config)),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

    let mut conn = ReceiverConnection::new(shared.current_proto_config());
    let mut buf = vec![0u8; 64 << 10];
    let mut timer: Option<Instant> = None;
    let idle_timeout = shared.base_config.idle_timeout;
    let mut idle = Instant::now() + idle_timeout;
    let mut answer: Option<oneshot::Receiver<Answer>> = None;
    let mut cancel_rx: Option<oneshot::Receiver<()>> = None;
    let mut _cancel_guard: Option<CancelRegistryGuard> = None;
    let mut staging: Option<UploadIntake> = None;
    let mut id: u64 = 0;
    let mut ask_is_files = false;
    let mut accepted_file_transfer = false;
    let mut expected_total_bytes: u64 = 0;
    let mut received_bytes: u64 = 0;
    let mut last_progress_emit: Option<StdInstant> = None;
    let mut eof = false;
    let mut window = (0u64, Instant::now() + RATE_WINDOW);

    loop {
        // Drain batches from the state machine until idle (so events queued by
        // `conn.finish_upload(...)` are immediately transmitted before entering `select!`).
        loop {
            let mut batch = Vec::new();
            while let Some(ev) = conn.poll() {
                batch.push(ev);
            }
            if batch.is_empty() {
                break;
            }

            let shield_discover = matches!(shared.effective_visibility(), VisibilityMode::Off)
                && batch
                    .iter()
                    .any(|ev| matches!(ev, ReceiverProtoEvent::Discovered(_)));

            let mut shielded_tx_idx = None;
            if shield_discover {
                for (idx, ev) in batch.iter().enumerate() {
                    if matches!(ev, ReceiverProtoEvent::Discovered(_)) {
                        for back in (0..idx).rev() {
                            if matches!(batch[back], ReceiverProtoEvent::Transmit(_)) {
                                shielded_tx_idx = Some(back);
                                break;
                            }
                        }
                        break;
                    }
                }
            }

            for (idx, event) in batch.into_iter().enumerate() {
                match event {
                    ReceiverProtoEvent::Transmit(bytes) => {
                        let wire = if shielded_tx_idx == Some(idx) {
                            shielded_discover_http_response()
                        } else {
                            bytes
                        };
                        if wire.starts_with(b"HTTP/") {
                            held.update(|s| s.progress = Instant::now());
                        }
                        if let Err(err) = tls.write_all(&wire).await {
                            if accepted_file_transfer || staging.is_some() {
                                drop(staging.take());
                                let _ = shared
                                    .events
                                    .send(InternalReceiverEvent::Failed {
                                        id,
                                        reason: format!("TLS write failed: {err}"),
                                    })
                                    .await;
                            }
                            return Err(err);
                        }
                    }
                    ReceiverProtoEvent::SetTimer(after) => {
                        timer = after.map(|d| Instant::now() + d);
                    }
                    ReceiverProtoEvent::Discovered(request) => {
                        if !shield_discover {
                            let _ = shared
                                .events
                                .try_send(InternalReceiverEvent::Discovered { peer, request });
                        }
                    }
                    ReceiverProtoEvent::Ask(ask) => {
                        id = shared.ids.fetch_add(1, Ordering::Relaxed);
                        ask_is_files = matches!(ask.offer, Offer::Files(_));
                        accepted_file_transfer = false;
                        expected_total_bytes = match &ask.offer {
                            Offer::Files(list) => list.iter().filter_map(|f| f.size).sum(),
                            Offer::Urls(_) => 0,
                        };
                        received_bytes = 0;
                        last_progress_emit = None;
                        held.update(|s| s.busy = true);

                        let (c_tx, c_rx) = oneshot::channel();
                        if let Ok(mut reg) = shared.active_cancels.lock() {
                            reg.insert(id, c_tx);
                        }
                        cancel_rx = Some(c_rx);
                        _cancel_guard = Some(CancelRegistryGuard {
                            registry: Arc::clone(&shared.active_cancels),
                            id,
                        });

                        let (reply, rx) = oneshot::channel();
                        answer = Some(rx);
                        let request = PendingRequest {
                            id,
                            peer,
                            ask,
                            reply,
                        };
                        let _ = shared
                            .events
                            .try_send(InternalReceiverEvent::Request(request));
                    }
                    ReceiverProtoEvent::AskWithdrawn => {
                        answer = None;
                        accepted_file_transfer = false;
                        cancel_rx = None;
                        _cancel_guard = None;
                        held.update(|s| s.busy = false);
                        let _ = shared
                            .events
                            .try_send(InternalReceiverEvent::Withdrawn { id });
                    }
                    ReceiverProtoEvent::Urls(urls) => {
                        accepted_file_transfer = false;
                        cancel_rx = None;
                        _cancel_guard = None;
                        held.update(|s| s.busy = false);
                        let _ = shared
                            .events
                            .send(InternalReceiverEvent::Urls { id, urls })
                            .await;
                    }
                    ReceiverProtoEvent::UploadStarted => {
                        let dest_root = shared.current_destination_dir();
                        match UploadIntake::new(dest_root, shared.base_config.receive_limits).await
                        {
                            Ok(s) => {
                                staging = Some(s);
                                window = (0, Instant::now() + RATE_WINDOW);
                                shared.emit_receive_progress(id, 0, expected_total_bytes);
                                last_progress_emit = Some(StdInstant::now());
                            }
                            Err(e) => {
                                return fail_connection(
                                    &mut tls,
                                    &shared.events,
                                    id,
                                    e.to_string(),
                                )
                                .await;
                            }
                        }
                    }
                    ReceiverProtoEvent::CreateDir(path) => {
                        let rel = path.to_string();
                        if let Err(e) = staging.as_mut().unwrap().create_dir(&rel).await {
                            drop(staging.take());
                            return fail_connection(&mut tls, &shared.events, id, e.to_string())
                                .await;
                        }
                    }
                    ReceiverProtoEvent::CreateFile(path) => {
                        let rel = path.to_string();
                        if let Err(e) = staging.as_mut().unwrap().create_file(&rel).await {
                            drop(staging.take());
                            return fail_connection(&mut tls, &shared.events, id, e.to_string())
                                .await;
                        }
                    }
                    ReceiverProtoEvent::Data(data) => {
                        let chunk_len = data.len() as u64;
                        if let Err(e) = staging.as_mut().unwrap().write(&data).await {
                            drop(staging.take());
                            return fail_connection(&mut tls, &shared.events, id, e.to_string())
                                .await;
                        }
                        received_bytes = received_bytes.saturating_add(chunk_len);
                        let now = StdInstant::now();
                        let should_emit = last_progress_emit
                            .is_none_or(|prev| now.duration_since(prev) >= PROGRESS_EMIT_INTERVAL);
                        if should_emit {
                            shared.emit_receive_progress(
                                id,
                                received_bytes,
                                expected_total_bytes.max(received_bytes),
                            );
                            last_progress_emit = Some(now);
                        }
                    }
                    ReceiverProtoEvent::EndFile => {
                        if let Err(e) = staging.as_mut().unwrap().end_file().await {
                            drop(staging.take());
                            return fail_connection(&mut tls, &shared.events, id, e.to_string())
                                .await;
                        }
                    }
                    ReceiverProtoEvent::UploadComplete => {
                        held.update(|s| s.busy = false);
                        accepted_file_transfer = false;
                        cancel_rx = None;
                        _cancel_guard = None;
                        shared.emit_receive_progress(
                            id,
                            received_bytes,
                            expected_total_bytes.max(received_bytes),
                        );
                        let result = staging.take().unwrap().finish().await;
                        conn.finish_upload(result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
                        let event = match result {
                            Ok((intake_dir, dest_root, paths)) => InternalReceiverEvent::Received {
                                id,
                                intake_dir,
                                dest_root,
                                paths,
                            },
                            Err(e) => InternalReceiverEvent::Failed {
                                id,
                                reason: e.to_string(),
                            },
                        };
                        let _ = shared.events.send(event).await;
                    }
                    ReceiverProtoEvent::UploadFailed(reason) => {
                        staging = None;
                        accepted_file_transfer = false;
                        cancel_rx = None;
                        _cancel_guard = None;
                        held.update(|s| s.busy = false);
                        let _ = shared
                            .events
                            .send(InternalReceiverEvent::Failed { id, reason })
                            .await;
                    }
                    ReceiverProtoEvent::Close => {
                        if accepted_file_transfer || staging.is_some() {
                            drop(staging.take());
                            let _ = shared
                                .events
                                .send(InternalReceiverEvent::Failed {
                                    id,
                                    reason: "peer closed connection before upload completed"
                                        .to_string(),
                                })
                                .await;
                        }
                        let _ = tls.shutdown().await;
                        return Ok(());
                    }
                }
            }
        }

        let prompting = answer.is_some();
        let can_cancel = cancel_rx.is_some();
        tokio::select! {
            _ = async {
                if let Some(rx) = cancel_rx.as_mut() {
                    let _ = rx.await;
                }
            }, if can_cancel => {
                drop(cancel_rx.take());
                drop(_cancel_guard.take());
                drop(staging.take());
                held.update(|s| s.busy = false);
                if let Some(mut ans_rx) = answer.take()
                    && !matches!(ans_rx.try_recv(), Ok(Answer::Accept))
                {
                    conn.decline();
                    let _ = shared.events.try_send(InternalReceiverEvent::Withdrawn { id });
                    let _ = tls.shutdown().await;
                    return Ok(());
                }
                return fail_connection(
                    &mut tls,
                    &shared.events,
                    id,
                    "transfer cancelled by user".to_string(),
                ).await;
            }
            read = tls.read(&mut buf), if !eof => {
                match read {
                    Ok(0) => {
                        eof = true;
                        conn.receive_eof();
                        if accepted_file_transfer && staging.is_none() {
                            let _ = shared
                                .events
                                .send(InternalReceiverEvent::Failed {
                                    id,
                                    reason: "sender disconnected before starting /Upload".to_string(),
                                })
                                .await;
                            let _ = tls.shutdown().await;
                            return Ok(());
                        }
                    }
                    Ok(n) => {
                        let now = Instant::now();
                        idle = now + idle_timeout;
                        if staging.is_some() {
                            window.0 += n as u64;
                            if now >= window.1 {
                                if window.0 < MIN_UPLOAD_BYTES {
                                    drop(staging.take());
                                    return fail_connection(
                                        &mut tls,
                                        &shared.events,
                                        id,
                                        "upload too slow".to_string(),
                                    ).await;
                                }
                                window = (0, now + RATE_WINDOW);
                            }
                        }
                        conn.receive(&buf[..n]);
                    }
                    Err(e) => {
                        if prompting {
                            let _ = shared.events.try_send(InternalReceiverEvent::Withdrawn { id });
                        }
                        if accepted_file_transfer || staging.is_some() {
                            drop(staging.take());
                            let _ = shared
                                .events
                                .send(InternalReceiverEvent::Failed {
                                    id,
                                    reason: e.to_string(),
                                })
                                .await;
                        }
                        return Err(e);
                    }
                }
            }
            () = sleep_until(timer.unwrap_or(idle)), if timer.is_some() => {
                timer = None;
                if answer.take().is_some() {
                    cancel_rx = None;
                    _cancel_guard = None;
                    held.update(|s| s.busy = false);
                    let _ = shared.events.try_send(InternalReceiverEvent::Withdrawn { id });
                }
                conn.timeout();
            }
            () = sleep_until(idle), if !prompting && timer.is_none() => {
                if accepted_file_transfer || staging.is_some() {
                    drop(staging.take());
                    let _ = shared
                        .events
                        .send(InternalReceiverEvent::Failed {
                            id,
                            reason: "timed out waiting for sender upload".to_string(),
                        })
                        .await;
                }
                let _ = tls.shutdown().await;
                return Err(io::ErrorKind::TimedOut.into());
            }
            reply = async { answer.as_mut().unwrap().await }, if prompting => {
                answer = None;
                let reply = reply.unwrap_or(Answer::Decline);
                if reply == Answer::Decline {
                    accepted_file_transfer = false;
                    cancel_rx = None;
                    _cancel_guard = None;
                    held.update(|s| s.busy = false);
                } else if ask_is_files {
                    accepted_file_transfer = true;
                }
                conn.answer(reply);
                idle = Instant::now() + idle_timeout;
            }
        }
    }
}

struct EngineTasks {
    receiver_task: Option<JoinHandle<()>>,
    coordinator_task: Option<JoinHandle<()>>,
}

/// High-level AirDrop engine combining `owly-airdrop` TLS/HTTPS/mDNS with
/// JustDrop's Windows-safe receive sandbox, receive progress/cancellation, and MotW writer.
pub struct AirDropEngine {
    config: AirDropConfig,
    computer_name: Arc<RwLock<String>>,
    identity: Identity,
    local_addr: SocketAddrV6,
    visibility: Arc<RwLock<VisibilityMode>>,
    destination_dir: Arc<RwLock<PathBuf>>,
    receive_progress_tx: ReceiveProgressSender,
    active_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    sender: Arc<RwLock<Arc<Sender>>>,
    tasks: Mutex<EngineTasks>,
}

fn build_sender(config: &AirDropConfig, computer_name: &str) -> Result<Sender> {
    let mut sender_cfg = SenderProtoConfig::new(computer_name, &config.sender_id);
    sender_cfg.model_name = config.model_name.clone();
    sender_cfg.ask_timeout = config.ask_timeout.max(Duration::from_secs(65));
    Sender::new(sender_cfg).map_err(|e| CoreError::TlsError {
        reason: format!("failed to initialize AirDrop TLS sender: {e}"),
    })
}

struct CoordinatorContext {
    limits: ReceiveLimits,
    visibility: Arc<RwLock<VisibilityMode>>,
    delegate_contacts_only: bool,
    motw: Arc<dyn MotwWriter>,
}

fn spawn_coordinator(
    mut raw_events: mpsc::Receiver<InternalReceiverEvent>,
    event_tx: mpsc::Sender<EngineEvent>,
    ctx: CoordinatorContext,
) -> JoinHandle<()> {
    let CoordinatorContext {
        limits: coord_limits,
        visibility: coord_vis,
        delegate_contacts_only: coord_delegate_contacts_only,
        motw,
    } = ctx;
    tokio::spawn(async move {
        let mut discovered_records: HashMap<Ipv6Addr, Vec<u8>> = HashMap::new();
        while let Some(raw) = raw_events.recv().await {
            match raw {
                InternalReceiverEvent::Discovered { peer, request } => {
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
                InternalReceiverEvent::Request(req) => {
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
                    let file_icon = req.ask.file_icon.clone();

                    let offer = IncomingOffer {
                        id: req.id,
                        peer: req.peer,
                        sender_computer_name: req.ask.sender_computer_name.clone(),
                        sender_model_name: req.ask.sender_model_name.clone(),
                        transfer_id: req.ask.transfer_id.clone(),
                        files,
                        urls,
                        sender_record,
                        file_icon,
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
                InternalReceiverEvent::Withdrawn { id } => {
                    let _ = event_tx.send(EngineEvent::Withdrawn { id }).await;
                }
                InternalReceiverEvent::Urls { id, urls } => {
                    let _ = event_tx.send(EngineEvent::UrlsReceived { id, urls }).await;
                }
                InternalReceiverEvent::Received {
                    id,
                    intake_dir,
                    dest_root,
                    paths,
                } => {
                    // Run blocking commit I/O in a detached async task so the coordinator
                    // never stalls while committing large batches of files.
                    let motw_clone = Arc::clone(&motw);
                    let tx_clone = event_tx.clone();
                    tokio::spawn(async move {
                        let commit_res = tokio::task::spawn_blocking(move || {
                            let res = commit_quarantined_transfer(
                                intake_dir.path(),
                                &dest_root,
                                &paths,
                                coord_limits,
                                motw_clone,
                            );
                            drop(intake_dir);
                            res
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
                        let _ = tx_clone.send(event).await;
                    });
                }
                InternalReceiverEvent::Failed { id, reason } => {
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

        let tls_config = tls::server_config(&identity).map_err(|e| CoreError::TlsError {
            reason: format!("failed to initialize AirDrop TLS server config: {e}"),
        })?;

        let listener =
            TcpListener::bind(config.bind_addr)
                .await
                .map_err(|e| CoreError::AirDropProtocol {
                    reason: format!("failed to bind AirDrop HTTPS receiver: {e}"),
                })?;

        let local_addr = match listener
            .local_addr()
            .map_err(|e| CoreError::io("query receiver local_addr", e))?
        {
            std::net::SocketAddr::V6(addr) => addr,
            std::net::SocketAddr::V4(_) => {
                return Err(CoreError::AirDropProtocol {
                    reason: "AirDrop receiver listener is not IPv6".to_string(),
                });
            }
        };

        let sender = Arc::new(build_sender(&config, &config.computer_name)?);

        let computer_name = Arc::new(RwLock::new(config.computer_name.clone()));
        let visibility = Arc::new(RwLock::new(config.visibility));
        let destination_dir = Arc::new(RwLock::new(config.destination_dir.clone()));
        let receive_progress_tx: ReceiveProgressSender = Arc::new(RwLock::new(None));
        let active_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>> = Arc::default();

        let (raw_tx, raw_rx) = mpsc::channel(64);
        let (event_tx, event_rx) = mpsc::channel(64);

        let shared = Arc::new(ReceiverShared {
            tls_config,
            base_config: config.clone(),
            computer_name: Arc::clone(&computer_name),
            visibility: Arc::clone(&visibility),
            destination_dir: Arc::clone(&destination_dir),
            receive_progress_tx: Arc::clone(&receive_progress_tx),
            active_cancels: Arc::clone(&active_cancels),
            events: raw_tx,
            ids: Arc::new(AtomicU64::new(1)),
            slots: Arc::default(),
        });

        let receiver_task = tokio::spawn(run_receiver_loop(listener, shared));

        let coordinator_task = spawn_coordinator(
            raw_rx,
            event_tx,
            CoordinatorContext {
                limits: config.receive_limits,
                visibility: Arc::clone(&visibility),
                delegate_contacts_only: config.delegate_contacts_only,
                motw,
            },
        );

        Ok((
            Self {
                config,
                computer_name,
                identity,
                local_addr,
                visibility,
                destination_dir,
                receive_progress_tx,
                active_cancels,
                sender: Arc::new(RwLock::new(sender)),
                tasks: Mutex::new(EngineTasks {
                    receiver_task: Some(receiver_task),
                    coordinator_task: Some(coordinator_task),
                }),
            },
            event_rx,
        ))
    }

    /// Registers or clears an optional side-channel receiving throttled incoming transfer
    /// progress tuples `(transfer_id, TransferProgress)`.
    pub fn set_receive_progress_sender(
        &self,
        tx: Option<mpsc::UnboundedSender<(u64, TransferProgress)>>,
    ) {
        if let Ok(mut guard) = self.receive_progress_tx.write() {
            *guard = tx;
        }
    }

    /// Cancels an active incoming transfer by `id`, closing its TLS connection, deleting
    /// partial staged intake files, and triggering a terminal `TransferFailed`/`Withdrawn` event.
    ///
    /// Returns `true` if a matching live incoming transfer was found and signalled.
    pub fn cancel_incoming_transfer(&self, id: u64) -> bool {
        let sender = self
            .active_cancels
            .lock()
            .ok()
            .and_then(|mut reg| reg.remove(&id));
        match sender {
            Some(tx) => tx.send(()).is_ok(),
            None => false,
        }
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
    /// responses and outbound `Sender` requests without dropping the bound listener.
    pub async fn set_computer_name(&self, new_name: impl Into<String>) -> Result<()> {
        let new_name = new_name.into();
        if self.computer_name() == new_name && self.is_receiver_alive() {
            return Ok(());
        }
        let new_sender = Arc::new(build_sender(&self.config, &new_name)?);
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

    /// Updates the destination directory used for both incoming intake staging and
    /// atomic commit on future transfers (avoiding slow cross-volume copies).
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
        if let Ok(mut reg) = self.active_cancels.lock() {
            for (_, tx) in reg.drain() {
                let _ = tx.send(());
            }
        }
        if let Ok(mut guard) = self.tasks.lock() {
            if let Some(h) = guard.receiver_task.take() {
                h.abort();
            }
            if let Some(h) = guard.coordinator_task.take() {
                h.abort();
            }
        }
    }

    /// Cleanly shuts down the receiver listener and coordinator task.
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
