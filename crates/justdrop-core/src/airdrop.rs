//! High-level AirDrop engine wrapping `owly-airdrop` (`proto`, `Identity`, `Mdns`)
//! with native mTLS peer certificate extraction, authenticated outbound identity support,
//! visibility-aware mDNS lifecycle management, real-time incoming progress reporting, and
//! JustDrop's cross-platform Windows-safe path sanitizer, isolated atomic staging, recovery
//! quarantine, and Mark-of-the-Web pipeline.

use crate::cms::{
    CmsTrustAnchorRef, CmsVerifyError, VerifiedTlsPeerCert, verify_tls_client_cert_chain,
};
use crate::error::{CoreError, Result};
use crate::motw::{MotwWriter, volume_supports_ads};
use crate::security::{LivePhotoPair, ReceiveLimits, sanitize_component, sanitize_relative_path};
use crate::staging::{IsolatedStaging, prune_stale_staging_dirs, verify_no_reparse_or_symlink};
use owly_airdrop::driver::mdns::{Browse, Mdns, Registration};
use owly_airdrop::driver::sender::{
    Event as SenderEvent, Payload, Progress as SenderProgress, prepare,
};
use owly_airdrop::driver::tls::{self as owly_tls, Identity};
use owly_airdrop::proto::archive::compress::Compressor;
use owly_airdrop::proto::http;
use owly_airdrop::proto::mdns::{
    Burst, RECEIVER_FLAGS, SUPPORTS_DVZIP, SUPPORTS_MIXED_TYPES, SUPPORTS_PIPELINING, Service,
};
use owly_airdrop::proto::messages::{
    AskRequest, DiscoverRequest, DiscoverResponse, Offer, STATUS_NOT_A_CONTACT,
};
use owly_airdrop::proto::plist;
use owly_airdrop::proto::receiver::{
    Answer, Config as ReceiverProtoConfig, Connection as ReceiverConnection,
    Event as ProtoReceiverEvent,
};
use owly_airdrop::proto::sender::{
    self as proto_sender, Action as SenderAction, Config as SenderProtoConfig,
    Outcome as SenderOutcome, Response as SenderResponse, ResponseReader, Transfer,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection,
    SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::ops::DerefMut;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, RwLock};
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};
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
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 16;
const MAX_PER_PEER: usize = 4;
const MIN_UPLOAD_BYTES: u64 = 32 << 10;
const RATE_WINDOW: Duration = Duration::from_secs(30);
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(100);

static CRYPTO_PROVIDER_INIT: Once = Once::new();
static SENDER_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Safely installs `rustls`'s `ring` crypto provider once per process.
///
/// Idempotent and thread-safe; required before any `owly-airdrop` TLS operation.
#[allow(deprecated)] // `ring` is intentionally pinned (permissive, zero-C-build cross-compile).
pub fn ensure_crypto_provider() {
    CRYPTO_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Generates a random 12-character lowercase hexadecimal AirDrop `sender_id` / mDNS instance ID
/// so multiple JustDrop PCs on the same link never collide on a hardcoded `"000000000001"` name.
pub fn generate_random_sender_id() -> String {
    loop {
        let mut hasher = Sha256::new();
        let s1 = RandomState::new().build_hasher().finish();
        let s2 = RandomState::new().build_hasher().finish();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SENDER_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        hasher.update(b"JustDrop.SenderId.v1");
        hasher.update(s1.to_le_bytes());
        hasher.update(s2.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(seq.to_le_bytes());
        let digest = hasher.finalize();
        let id = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
        );
        if id != "000000000000" && id != "000000000001" {
            return id;
        }
    }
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

/// Authenticated outbound Apple ID sender credentials attached to AirDrop `/Discover` and
/// `/Ask` requests (mTLS client certificate/key + optional Apple-signed `SenderRecordData` CMS).
#[derive(Clone)]
pub struct OutboundIdentity {
    /// X.509 certificate chain in DER format (`cert_chain_der[0]` is the client leaf certificate).
    pub cert_chain_der: Vec<Vec<u8>>,
    /// Private key in DER format (PKCS#8, SEC1 EC, or PKCS#1 RSA) corresponding to
    /// `cert_chain_der[0]`.
    pub private_key_der: Vec<u8>,
    /// Optional Apple-signed CMS `SenderRecordData` blob included in `/Discover` and `/Ask`.
    pub sender_record: Option<Vec<u8>>,
}

impl fmt::Debug for OutboundIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundIdentity")
            .field("cert_chain_len", &self.cert_chain_der.len())
            .field("private_key_der", &"<redacted>")
            .field("has_sender_record", &self.sender_record.is_some())
            .finish()
    }
}

impl OutboundIdentity {
    /// Creates an [`OutboundIdentity`] from a DER leaf certificate and DER private key.
    pub fn new(leaf_cert_der: Vec<u8>, private_key_der: Vec<u8>) -> Self {
        Self {
            cert_chain_der: vec![leaf_cert_der],
            private_key_der,
            sender_record: None,
        }
    }

    /// Appends intermediate X.509 CA certificates (DER) to the client certificate chain.
    pub fn with_intermediate_certs(mut self, intermediates_der: Vec<Vec<u8>>) -> Self {
        self.cert_chain_der.extend(intermediates_der);
        self
    }

    /// Attaches an Apple-signed CMS `SenderRecordData` blob to send on `/Discover` and `/Ask`.
    pub fn with_sender_record(mut self, sender_record: Vec<u8>) -> Self {
        self.sender_record = if sender_record.is_empty() {
            None
        } else {
            Some(sender_record)
        };
        self
    }

    /// Returns the SHA-256 fingerprint of the leaf client certificate, if non-empty.
    pub fn leaf_cert_sha256(&self) -> Option<[u8; 32]> {
        self.cert_chain_der
            .first()
            .filter(|c| !c.is_empty())
            .map(|c| Sha256::digest(c).into())
    }
}

/// Peer identity and request context supplied to a [`DiscoverAuthorizer`] when an inbound
/// AirDrop `/Discover` probe arrives while visibility is [`VisibilityMode::ContactsOnly`].
#[derive(Debug, Clone)]
pub struct DiscoverPeerInfo<'a> {
    /// Remote peer IPv6 socket address.
    pub peer: SocketAddrV6,
    /// Optional sender computer name from `/Discover` plist.
    pub sender_computer_name: Option<&'a str>,
    /// Optional raw Apple AirDrop `SenderRecordData` CMS/DER blob from `/Discover`.
    pub sender_record: Option<&'a [u8]>,
    /// SHA-256 fingerprint of the peer's live mTLS leaf client certificate, if presented.
    pub peer_tls_cert_sha256: Option<[u8; 32]>,
    /// Full peer mTLS client certificate chain (leaf first) in DER format.
    pub peer_tls_cert_chain: &'a [Vec<u8>],
}

/// Authorizer callback invoked for inbound `/Discover` requests in
/// [`VisibilityMode::ContactsOnly`] mode to decide whether this PC may disclose its
/// `ReceiverComputerName` (`STATUS_EVERYONE`) or must hide (`STATUS_NOT_A_CONTACT`).
#[derive(Clone)]
pub struct DiscoverAuthorizer(Arc<dyn Fn(&DiscoverPeerInfo<'_>) -> bool + Send + Sync>);

impl DiscoverAuthorizer {
    /// Wraps a thread-safe `/Discover` authorization predicate.
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(&DiscoverPeerInfo<'_>) -> bool + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }

    /// Evaluates whether the probing peer is authorized to discover this PC in `ContactsOnly` mode.
    pub fn authorize(&self, info: &DiscoverPeerInfo<'_>) -> bool {
        (self.0)(info)
    }
}

impl fmt::Debug for DiscoverAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DiscoverAuthorizer(..)")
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
    /// Optional signed-in Apple ID outbound identity (mTLS client cert/key + `SenderRecordData`)
    /// presented during outbound `/Discover` and `/Ask` requests.
    pub outbound_identity: Option<OutboundIdentity>,
    /// When `true`, inbound `/Discover` requests while visibility is [`VisibilityMode::Off`]
    /// omit `ReceiverComputerName` (`STATUS_NOT_A_CONTACT`) so direct probes also hide this PC.
    pub hide_discover_when_off: bool,
    /// Optional `/Discover` authorizer invoked when visibility is [`VisibilityMode::ContactsOnly`].
    /// When `None`, `ContactsOnly` fails closed and hides `ReceiverComputerName`.
    pub discover_authorizer: Option<DiscoverAuthorizer>,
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
            sender_id: generate_random_sender_id(),
            destination_dir: destination_dir.into(),
            identity_dir: None,
            bind_addr,
            visibility: VisibilityMode::Off,
            receive_limits: ReceiveLimits::default(),
            ask_timeout: DEFAULT_ASK_TIMEOUT,
            idle_timeout: Duration::from_secs(60),
            delegate_contacts_only: false,
            outbound_identity: None,
            hide_discover_when_off: false,
            discover_authorizer: None,
        }
    }

    /// Attaches an [`OutboundIdentity`] for authenticated outbound `/Discover` and `/Ask`.
    pub fn with_outbound_identity(mut self, identity: OutboundIdentity) -> Self {
        self.outbound_identity = Some(identity);
        self
    }

    /// Configures whether `/Discover` hides this PC's computer name when visibility is `Off`.
    pub fn with_hide_discover_when_off(mut self, hide: bool) -> Self {
        self.hide_discover_when_off = hide;
        self
    }

    /// Configures a [`DiscoverAuthorizer`] for gating inbound `/Discover` probes in
    /// [`VisibilityMode::ContactsOnly`] mode.
    pub fn with_discover_authorizer(mut self, authorizer: DiscoverAuthorizer) -> Self {
        self.discover_authorizer = Some(authorizer);
        self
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
    /// SHA-256 fingerprint of the peer's live mTLS client certificate verified during the TLS
    /// handshake, when the sender presented a client certificate.
    pub peer_tls_cert_sha256: Option<[u8; 32]>,
    peer_tls_cert_chain: Vec<Vec<u8>>,
    reply: oneshot::Sender<Answer>,
}

impl IncomingOffer {
    /// Accepts the incoming transfer offer.
    pub fn accept(self) {
        let _ = self.reply.send(Answer::Accept);
    }

    /// Declines the incoming transfer offer.
    pub fn decline(self) {
        let _ = self.reply.send(Answer::Decline);
    }

    /// Returns the raw DER bytes of the peer's live mTLS leaf client certificate, if presented.
    pub fn peer_tls_cert_der(&self) -> Option<&[u8]> {
        self.peer_tls_cert_chain.first().map(Vec::as_slice)
    }

    /// Returns the full peer mTLS client certificate chain (leaf first) in DER format.
    pub fn peer_tls_cert_chain(&self) -> &[Vec<u8>] {
        &self.peer_tls_cert_chain
    }

    /// Returns the SHA-256 fingerprint of the peer's live mTLS leaf client certificate, if any.
    pub const fn peer_tls_cert_sha256(&self) -> Option<[u8; 32]> {
        self.peer_tls_cert_sha256
    }

    /// Verifies the peer's live mTLS client certificate chain against `trust_anchors` at
    /// `now_unix`, returning the verified leaf SHA-256 fingerprint and matched trust anchor.
    pub fn verify_peer_tls_chain(
        &self,
        trust_anchors: &[CmsTrustAnchorRef<'_>],
        now_unix: i64,
    ) -> std::result::Result<VerifiedTlsPeerCert, CmsVerifyError> {
        let refs: Vec<&[u8]> = self.peer_tls_cert_chain.iter().map(Vec::as_slice).collect();
        verify_tls_client_cert_chain(&refs, trust_anchors, now_unix)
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

type ReceiveProgressSender = Arc<RwLock<Option<mpsc::UnboundedSender<(u64, TransferProgress)>>>>;

// ============================================================================
// Cancel-safe Async TLS Wrapper (using existing `rustls` + `tokio::net::TcpStream`)
// ============================================================================

struct AsyncTlsStream<C> {
    tcp: TcpStream,
    conn: C,
    net_in: Vec<u8>,
    net_in_pos: usize,
    net_in_len: usize,
    tls_out: Vec<u8>,
}

impl<C, D> AsyncTlsStream<C>
where
    C: DerefMut<Target = rustls::ConnectionCommon<D>>,
{
    fn new(tcp: TcpStream, conn: C) -> Self {
        Self {
            tcp,
            conn,
            net_in: vec![0u8; 32 << 10],
            net_in_pos: 0,
            net_in_len: 0,
            tls_out: Vec::with_capacity(16 << 10),
        }
    }

    async fn flush_tls_out(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            self.tls_out.clear();
            let n = self.conn.write_tls(&mut self.tls_out)?;
            if n == 0 {
                break;
            }
            self.tcp.write_all(&self.tls_out[..n]).await?;
        }
        self.tcp.flush().await
    }

    /// Feeds buffered ciphertext bytes from `net_in[net_in_pos..net_in_len]` into `rustls`
    /// without ever discarding unconsumed tail bytes when `read_tls` stops early.
    fn feed_buffered_encrypted(&mut self, stop_on_plaintext: bool) -> io::Result<usize> {
        let mut total = 0usize;
        while self.net_in_pos < self.net_in_len {
            let mut cursor = io::Cursor::new(&self.net_in[self.net_in_pos..self.net_in_len]);
            let consumed = self.conn.read_tls(&mut cursor)?;
            if consumed == 0 {
                break;
            }
            self.net_in_pos += consumed;
            total += consumed;
            let io_state = self
                .conn
                .process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if stop_on_plaintext && io_state.plaintext_bytes_to_read() > 0 {
                break;
            }
        }
        Ok(total)
    }

    async fn handshake(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() {
            self.flush_tls_out().await?;
            if !self.conn.is_handshaking() {
                break;
            }
            if self.net_in_pos < self.net_in_len {
                let fed = self.feed_buffered_encrypted(true)?;
                if fed == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS handshake stalled with buffered input",
                    ));
                }
                continue;
            }
            if self.conn.wants_read() {
                self.net_in_pos = 0;
                self.net_in_len = 0;
                let n = self.tcp.read(&mut self.net_in).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS handshake closed before completion",
                    ));
                }
                self.net_in_len = n;
                self.feed_buffered_encrypted(true)?;
            } else {
                break;
            }
        }
        self.flush_tls_out().await
    }

    async fn write_plaintext_and_flush(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        const MAX_WRITE_CHUNK: usize = 16 << 10;
        while !bytes.is_empty() {
            let chunk = &bytes[..bytes.len().min(MAX_WRITE_CHUNK)];
            let written = self.conn.writer().write(chunk)?;
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TLS writer accepted zero plaintext bytes",
                ));
            }
            bytes = &bytes[written..];
            self.flush_tls_out().await?;
        }
        self.flush_tls_out().await
    }

    /// Cancel-safe plaintext read: awaits ONLY `self.tcp.read` once buffered plaintext and
    /// buffered ciphertext are drained.
    async fn read_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.conn.reader().read(dst) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }

            if self.net_in_pos < self.net_in_len {
                let fed = self.feed_buffered_encrypted(true)?;
                if fed > 0 {
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS stream stalled with unconsumed ciphertext",
                ));
            }

            self.net_in_pos = 0;
            self.net_in_len = 0;
            let n = self.tcp.read(&mut self.net_in).await?;
            if n == 0 {
                return Ok(0);
            }
            self.net_in_len = n;
            self.feed_buffered_encrypted(true)?;
        }
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.conn.send_close_notify();
        let _ = self.flush_tls_out().await;
        let _ = self.tcp.shutdown().await;
        Ok(())
    }
}

impl AsyncTlsStream<ServerConnection> {
    fn peer_certificates_der(&self) -> Vec<Vec<u8>> {
        self.conn
            .peer_certificates()
            .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
            .unwrap_or_default()
    }
}

// ============================================================================
// Authenticated Outbound AirDrop Sender (CI-03)
// ============================================================================

#[derive(Debug)]
struct AnyAirDropServer(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyAirDropServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn build_client_tls_config(
    outbound_identity: Option<&OutboundIdentity>,
) -> Result<Arc<ClientConfig>> {
    let provider = CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| CoreError::TlsError {
            reason: "rustls crypto provider is not installed".to_string(),
        })?;
    let verifier = Arc::new(AnyAirDropServer(provider.signature_verification_algorithms));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(owly_tls::VERSIONS)
        .map_err(|e| CoreError::TlsError {
            reason: format!("failed to configure AirDrop TLS protocol versions: {e}"),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let cfg = match outbound_identity {
        Some(id) => {
            if id.cert_chain_der.is_empty() {
                return Err(CoreError::TlsError {
                    reason: "outbound identity certificate chain cannot be empty".to_string(),
                });
            }
            let certs: Vec<CertificateDer<'static>> = id
                .cert_chain_der
                .iter()
                .map(|c| CertificateDer::from(c.clone()))
                .collect();
            let key = PrivateKeyDer::try_from(id.private_key_der.clone()).map_err(|e| {
                CoreError::TlsError {
                    reason: format!("invalid outbound identity private key DER: {e}"),
                }
            })?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| CoreError::TlsError {
                    reason: format!("failed to attach outbound TLS client identity: {e}"),
                })?
        }
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

fn plist_post_request(path: &str, value: &plist::Value) -> Vec<u8> {
    let body = plist::to_bytes(value);
    let len = body.len().to_string();
    let mut out = http::post_head(
        path,
        &[
            ("User-Agent", "AirDrop/1.0"),
            ("Content-Type", "application/octet-stream"),
            ("Connection", "keep-alive"),
            ("Content-Length", &len),
        ],
    );
    out.extend(body);
    out
}

fn compressor_for_flags(receiver_flags: u32) -> Compressor {
    let known = receiver_flags & (SUPPORTS_PIPELINING | SUPPORTS_MIXED_TYPES) != 0;
    if known && receiver_flags & SUPPORTS_DVZIP == 0 {
        Compressor::Gzip
    } else {
        Compressor::DvZip
    }
}

fn generate_transfer_uuid_v4() -> String {
    let mut hasher = Sha256::new();
    let s1 = RandomState::new().build_hasher().finish();
    let s2 = RandomState::new().build_hasher().finish();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SENDER_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    hasher.update(b"JustDrop.TransferUuid.v4");
    hasher.update(s1.to_le_bytes());
    hasher.update(s2.to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

struct AirDropSender {
    config: SenderProtoConfig,
    tls_config: Arc<ClientConfig>,
    sender_record: Option<Vec<u8>>,
    has_client_cert: bool,
}

impl AirDropSender {
    fn new(
        engine_cfg: &AirDropConfig,
        computer_name: &str,
        outbound_identity: Option<&OutboundIdentity>,
    ) -> Result<Self> {
        let mut sender_cfg = SenderProtoConfig::new(computer_name, &engine_cfg.sender_id);
        sender_cfg.model_name = engine_cfg.model_name.clone();
        // ASK-2a: outlast receiver's ask timeout so a slow user isn't cut off early.
        sender_cfg.ask_timeout = engine_cfg
            .ask_timeout
            .saturating_add(Duration::from_secs(5));
        let tls_config = build_client_tls_config(outbound_identity)?;
        let sender_record = outbound_identity.and_then(|id| id.sender_record.clone());
        Ok(Self {
            config: sender_cfg,
            tls_config,
            sender_record,
            has_client_cert: outbound_identity.is_some(),
        })
    }

    async fn connect(&self, target: SocketAddrV6) -> io::Result<AsyncTlsStream<ClientConnection>> {
        let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        tcp.set_nodelay(true)?;
        let client_conn =
            ClientConnection::new(Arc::clone(&self.tls_config), owly_tls::server_name())
                .map_err(io::Error::other)?;
        let mut tls = AsyncTlsStream::new(tcp, client_conn);
        timeout(CONNECT_TIMEOUT, tls.handshake())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(tls)
    }

    async fn discover(&self, target: SocketAddrV6) -> io::Result<Option<proto_sender::Receiver>> {
        let mut tls = self.connect(target).await?;
        let req_bytes = if let Some(record) = self.sender_record.as_ref() {
            let req = DiscoverRequest {
                sender_record: Some(record.clone()),
                sender_computer_name: Some(self.config.computer_name.clone()),
                sender_model_name: Some(self.config.model_name.clone()),
                sender_id: Some(self.config.sender_id.clone()),
            };
            plist_post_request("/Discover", &req.to_plist())
        } else {
            proto_sender::discover_request()
        };

        let response = timeout(DISCOVER_TIMEOUT, async {
            tls.write_plaintext_and_flush(&req_bytes).await?;
            read_http_response(&mut tls).await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let _ = tls.shutdown().await;
        Ok(proto_sender::parse_discover_response(&response))
    }

    async fn send(
        &self,
        target: SocketAddrV6,
        payload: &Payload,
        receiver_flags: u32,
        events: Option<mpsc::UnboundedSender<SenderEvent>>,
    ) -> io::Result<SenderOutcome> {
        let compressor = compressor_for_flags(receiver_flags);
        let (offer, archive) = match payload {
            Payload::Urls(urls) => (Offer::Urls(urls.clone()), None),
            Payload::Files(paths) => {
                let paths = paths.clone();
                let (offer, file, len) =
                    tokio::task::spawn_blocking(move || prepare(&paths, compressor))
                        .await
                        .map_err(io::Error::other)??;
                (offer, Some((file, len)))
            }
        };

        let transfer_id = generate_transfer_uuid_v4();
        let body = archive.as_ref().map(|(_, len)| (compressor, *len));
        let mut transfer = Transfer::new(&self.config, &transfer_id, &offer, body);
        let mut archive = archive.map(|(file, _)| tokio::fs::File::from_std(file));
        let mut first_transmit = true;

        let mut tls = self.connect(target).await?;
        let mut buf = vec![0u8; 16 << 10];
        let mut timer: Option<Instant> = None;
        let mut eof = false;

        loop {
            while let Some(action) = transfer.poll() {
                match action {
                    SenderAction::Transmit(mut bytes) => {
                        if first_transmit {
                            first_transmit = false;
                            if let Some(record) = self.sender_record.as_ref() {
                                let ask = AskRequest {
                                    transfer_id: Some(transfer_id.clone()),
                                    transfer_type: None,
                                    sender_computer_name: self.config.computer_name.clone(),
                                    sender_model_name: self.config.model_name.clone(),
                                    sender_id: self.config.sender_id.clone(),
                                    bundle_id: self.config.bundle_id.clone(),
                                    sender_record: Some(record.clone()),
                                    file_icon: None,
                                    offer: offer.clone(),
                                    described: String::new(),
                                };
                                bytes = plist_post_request("/Ask", &ask.to_plist());
                            }
                        }
                        if let Err(e) = write_with_timeout(&mut tls, &bytes).await {
                            transfer.receive_eof();
                            tracing::debug!("outbound AirDrop write failed: {e}");
                        }
                    }
                    SenderAction::SetTimer(after) => timer = after.map(|d| Instant::now() + d),
                    SenderAction::Accepted => {
                        if let Some(events) = &events {
                            let _ = events.send(SenderEvent::Accepted);
                        }
                    }
                    SenderAction::SendUpload(head) => {
                        let file = archive.as_mut().expect("file share has archive");
                        match upload_archive(&mut tls, &head, file, events.as_ref()).await {
                            Ok(()) => transfer.upload_sent(),
                            Err(e) => {
                                tracing::debug!("outbound AirDrop upload write failed: {e}");
                                transfer.upload_sent();
                            }
                        }
                    }
                    SenderAction::Done(outcome) => {
                        let _ = tls.shutdown().await;
                        return Ok(outcome);
                    }
                }
            }

            if tls.flush_tls_out().await.is_err() {
                eof = true;
                transfer.receive_eof();
                continue;
            }

            tokio::select! {
                read = tls.read_plaintext(&mut buf), if !eof => match read {
                    Ok(0) | Err(_) => {
                        eof = true;
                        transfer.receive_eof();
                    }
                    Ok(n) => transfer.receive(&buf[..n]),
                },
                () = sleep_until(timer.unwrap_or_else(Instant::now)), if timer.is_some() => {
                    timer = None;
                    transfer.timeout();
                }
            }
        }
    }
}

async fn write_with_timeout(
    tls: &mut AsyncTlsStream<ClientConnection>,
    bytes: &[u8],
) -> io::Result<()> {
    timeout(WRITE_TIMEOUT, tls.write_plaintext_and_flush(bytes))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the receiver stopped reading"))?
}

async fn read_http_response(
    tls: &mut AsyncTlsStream<ClientConnection>,
) -> io::Result<SenderResponse> {
    let mut reader = ResponseReader::new();
    let mut buf = vec![0u8; 16 << 10];
    loop {
        let n = tls.read_plaintext(&mut buf).await?;
        let res = if n == 0 {
            reader.receive_eof().map(Some)
        } else {
            reader.receive(&buf[..n])
        };
        match res {
            Ok(Some(response)) => return Ok(response),
            Ok(None) => {}
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    }
}

async fn upload_archive(
    tls: &mut AsyncTlsStream<ClientConnection>,
    head: &[u8],
    file: &mut tokio::fs::File,
    events: Option<&mpsc::UnboundedSender<SenderEvent>>,
) -> io::Result<()> {
    let total = file.metadata().await?.len();
    write_with_timeout(tls, head).await?;
    let mut buf = vec![0u8; 64 << 10];
    let mut sent = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        write_with_timeout(tls, &buf[..n]).await?;
        sent += n as u64;
        if let Some(events) = events {
            let _ = events.send(SenderEvent::Progress(SenderProgress { sent, total }));
        }
    }
    Ok(())
}

// ============================================================================
// Native Receiver Driver (mTLS cert extraction + direct IsolatedStaging + recovery)
// ============================================================================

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
            let slot = self.held.remove(&key).expect("key exists");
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

struct ActiveCancelGuard {
    map: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    id: u64,
}

impl Drop for ActiveCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.id);
        }
    }
}

fn poll_cancel_signal(cancel_rx: &mut Option<oneshot::Receiver<()>>) -> bool {
    let Some(rx) = cancel_rx.as_mut() else {
        return false;
    };
    match rx.try_recv() {
        Ok(()) => {
            *cancel_rx = None;
            true
        }
        Err(oneshot::error::TryRecvError::Empty) => false,
        Err(oneshot::error::TryRecvError::Closed) => {
            *cancel_rx = None;
            false
        }
    }
}

struct ReceiverShared {
    server_tls: Arc<ServerConfig>,
    proto_cfg: Arc<ReceiverProtoConfig>,
    idle_timeout: Duration,
    dest_dir: Arc<RwLock<PathBuf>>,
    limits: ReceiveLimits,
    visibility: Arc<RwLock<VisibilityMode>>,
    delegate_contacts_only: bool,
    hide_discover_when_off: bool,
    discover_authorizer: Arc<RwLock<Option<DiscoverAuthorizer>>>,
    motw: Arc<dyn MotwWriter>,
    event_tx: mpsc::Sender<EngineEvent>,
    transfer_ids: Arc<AtomicU64>,
    discovered_records: Arc<Mutex<HashMap<Ipv6Addr, Vec<u8>>>>,
    receive_progress_tx: ReceiveProgressSender,
    active_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    slots: Arc<Mutex<ConnectionSlots>>,
}

impl ReceiverShared {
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

fn build_receiver_proto_config(config: &AirDropConfig, computer_name: &str) -> ReceiverProtoConfig {
    let mut rx_proto_cfg = ReceiverProtoConfig::new(computer_name.to_string());
    rx_proto_cfg.model_name = config.model_name.clone();
    rx_proto_cfg.ask_timeout = config.ask_timeout;
    rx_proto_cfg.limits.extract.max_entries =
        config.receive_limits.max_files.min(u32::MAX as usize) as u32;
    rx_proto_cfg.limits.extract.max_total = config.receive_limits.max_total_bytes;
    rx_proto_cfg
}

fn spawn_receiver_listener(listener: TcpListener, shared: Arc<ReceiverShared>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept() => accepted,
                () = shared.event_tx.closed() => return,
            };
            let Ok((stream, peer)) = accepted else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let SocketAddr::V6(peer) = peer else {
                continue;
            };
            let key = {
                let Ok(mut guard) = shared.slots.lock() else {
                    continue;
                };
                match guard.admit(*peer.ip(), MAX_CONNECTIONS) {
                    Some(k) => k,
                    None => continue,
                }
            };
            let held = HeldSlot {
                slots: Arc::clone(&shared.slots),
                key,
            };
            let conn_shared = Arc::clone(&shared);
            let handle = tokio::spawn(async move {
                if let Err(e) = handle_receiver_connection(stream, peer, conn_shared, &held).await {
                    tracing::debug!(%peer, "AirDrop receiver connection ended: {e}");
                }
            });
            let abort = handle.abort_handle();
            if let Ok(mut guard) = shared.slots.lock()
                && let Some(slot) = guard.held.get_mut(&key)
            {
                slot.abort = Some(abort);
            }
        }
    })
}

async fn handle_receiver_connection(
    stream: TcpStream,
    peer: SocketAddrV6,
    shared: Arc<ReceiverShared>,
    held: &HeldSlot,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let server_conn =
        ServerConnection::new(Arc::clone(&shared.server_tls)).map_err(io::Error::other)?;
    let mut tls = AsyncTlsStream::new(stream, server_conn);
    timeout(HANDSHAKE_TIMEOUT, tls.handshake())
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

    // CI-02: Extract live mTLS client certificate chain verified during the TLS handshake.
    let peer_tls_cert_chain = tls.peer_certificates_der();
    let peer_tls_cert_sha256: Option<[u8; 32]> = peer_tls_cert_chain
        .first()
        .map(|der| Sha256::digest(der).into());

    let mut conn = ReceiverConnection::new(Arc::clone(&shared.proto_cfg));
    let mut buf = vec![0u8; 64 << 10];
    let mut timer: Option<Instant> = None;
    let idle_timeout = shared.idle_timeout;
    let mut idle = Instant::now() + idle_timeout;
    let mut answer: Option<oneshot::Receiver<Answer>> = None;
    let mut cancel_rx: Option<oneshot::Receiver<()>> = None;
    let mut cancel_guard: Option<ActiveCancelGuard> = None;
    let mut staging: Option<IsolatedStaging> = None;
    let mut id: u64 = 0;
    let mut ask_is_files = false;
    let mut accepted_file_transfer = false;
    let mut expected_total_bytes: u64 = 0;
    let mut received_bytes: u64 = 0;
    let mut last_progress_emit: Option<StdInstant> = None;
    let mut eof = false;
    let mut window = (0u64, Instant::now() + RATE_WINDOW);

    let mut pending = VecDeque::new();

    loop {
        while let Some(ev) = conn.poll() {
            pending.push_back(ev);
        }

        while let Some(event) = pending.pop_front() {
            let effective_vis_now = shared
                .visibility
                .read()
                .map(|g| g.effective_at(SystemTime::now()))
                .unwrap_or(VisibilityMode::Off);
            let is_discover_tx = matches!(event, ProtoReceiverEvent::Transmit(_))
                && matches!(pending.front(), Some(ProtoReceiverEvent::Discovered(_)));
            let hide_discover = if is_discover_tx {
                match effective_vis_now {
                    VisibilityMode::Off => shared.hide_discover_when_off,
                    VisibilityMode::Everyone { .. } => false,
                    VisibilityMode::ContactsOnly => {
                        let req = match pending.front() {
                            Some(ProtoReceiverEvent::Discovered(r)) => Some(r),
                            _ => None,
                        };
                        let authorizer = shared
                            .discover_authorizer
                            .read()
                            .ok()
                            .and_then(|g| g.clone());
                        match (authorizer, req) {
                            (Some(auth), Some(r)) => {
                                let info = DiscoverPeerInfo {
                                    peer,
                                    sender_computer_name: r.sender_computer_name.as_deref(),
                                    sender_record: r.sender_record.as_deref(),
                                    peer_tls_cert_sha256,
                                    peer_tls_cert_chain: &peer_tls_cert_chain,
                                };
                                !auth.authorize(&info)
                            }
                            _ => true,
                        }
                    }
                }
            } else {
                false
            };

            match event {
                ProtoReceiverEvent::Transmit(bytes) => {
                    if bytes.starts_with(b"HTTP/") {
                        held.update(|s| s.progress = Instant::now());
                    }
                    let out_bytes = if hide_discover {
                        let hidden = DiscoverResponse {
                            status_code: Some(STATUS_NOT_A_CONTACT),
                            receiver_computer_name: None,
                            receiver_model_name: None,
                            receiver_media_capabilities: None,
                            receiver_record: None,
                        };
                        let body = plist::to_bytes(&hidden.to_plist());
                        http::response(200, &[("Content-Type", "application/octet-stream")], &body)
                    } else {
                        bytes
                    };
                    tls.write_plaintext_and_flush(&out_bytes).await?;
                }
                ProtoReceiverEvent::SetTimer(after) => {
                    timer = after.map(|d| Instant::now() + d);
                }
                ProtoReceiverEvent::Discovered(request) => {
                    if let Some(record) = request.sender_record
                        && let Ok(mut map) = shared.discovered_records.lock()
                    {
                        if map.len() >= 64 {
                            map.clear();
                        }
                        map.insert(*peer.ip(), record);
                    }
                    let _ = shared
                        .event_tx
                        .send(EngineEvent::Discovered {
                            peer,
                            sender_computer_name: request.sender_computer_name,
                            sender_model_name: request.sender_model_name,
                        })
                        .await;
                }
                ProtoReceiverEvent::Ask(ask) => {
                    id = shared.transfer_ids.fetch_add(1, Ordering::Relaxed);
                    ask_is_files = matches!(ask.offer, Offer::Files(_));
                    accepted_file_transfer = false;
                    expected_total_bytes = match &ask.offer {
                        Offer::Files(list) => list.iter().filter_map(|f| f.size).sum(),
                        Offer::Urls(_) => 0,
                    };
                    received_bytes = 0;
                    last_progress_emit = None;
                    held.update(|s| s.busy = true);

                    let effective_vis = shared
                        .visibility
                        .read()
                        .map(|g| g.effective_at(SystemTime::now()))
                        .unwrap_or(VisibilityMode::Off);
                    let permit_offer = match effective_vis {
                        VisibilityMode::Off => false,
                        VisibilityMode::Everyone { .. } => true,
                        VisibilityMode::ContactsOnly => shared.delegate_contacts_only,
                    };
                    if !permit_offer {
                        held.update(|s| s.busy = false);
                        conn.answer(Answer::Decline);
                        let _ = shared
                            .event_tx
                            .send(EngineEvent::TransferRejected {
                                id,
                                reason: "visibility policy blocked incoming offer".to_string(),
                            })
                            .await;
                        while let Some(ev) = conn.poll() {
                            pending.push_back(ev);
                        }
                        continue;
                    }

                    // CI-06: Pre-validate /Ask metadata (names, item count, file/folder/total size)
                    // BEFORE presenting or accepting /Ask.
                    if let Err(err) = validate_ask_offer(&ask.offer, &shared.limits) {
                        held.update(|s| s.busy = false);
                        conn.answer(Answer::Decline);
                        let _ = shared
                            .event_tx
                            .send(EngineEvent::TransferRejected {
                                id,
                                reason: err.to_string(),
                            })
                            .await;
                        while let Some(ev) = conn.poll() {
                            pending.push_back(ev);
                        }
                        continue;
                    }

                    let (files, urls) = match &ask.offer {
                        Offer::Files(list) => (
                            list.iter()
                                .map(|f| {
                                    let display_name = sanitize_component(&f.name, &shared.limits)
                                        .unwrap_or_else(|_| f.name.clone());
                                    OfferedFile {
                                        name: display_name,
                                        file_type: f.file_type.clone(),
                                        size: f.size,
                                        is_directory: f.is_directory,
                                    }
                                })
                                .collect(),
                            Vec::new(),
                        ),
                        Offer::Urls(list) => (Vec::new(), list.clone()),
                    };

                    let cached_record = shared
                        .discovered_records
                        .lock()
                        .ok()
                        .and_then(|map| map.get(peer.ip()).cloned());
                    let sender_record = ask.sender_record.clone().or(cached_record);

                    let (reply_tx, reply_rx) = oneshot::channel();
                    answer = Some(reply_rx);

                    let (cancel_tx, c_rx) = oneshot::channel();
                    if let Ok(mut map) = shared.active_cancels.lock() {
                        map.insert(id, cancel_tx);
                    }
                    cancel_rx = Some(c_rx);
                    cancel_guard = Some(ActiveCancelGuard {
                        map: Arc::clone(&shared.active_cancels),
                        id,
                    });

                    let file_icon = ask.file_icon.clone();
                    let offer = IncomingOffer {
                        id,
                        peer,
                        sender_computer_name: ask.sender_computer_name,
                        sender_model_name: ask.sender_model_name,
                        transfer_id: ask.transfer_id,
                        files,
                        urls,
                        sender_record,
                        file_icon,
                        peer_tls_cert_sha256,
                        peer_tls_cert_chain: peer_tls_cert_chain.clone(),
                        reply: reply_tx,
                    };
                    if shared
                        .event_tx
                        .send(EngineEvent::IncomingOffer(Box::new(offer)))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                }
                ProtoReceiverEvent::AskWithdrawn => {
                    answer = None;
                    accepted_file_transfer = false;
                    cancel_rx = None;
                    cancel_guard = None;
                    held.update(|s| s.busy = false);
                    let _ = shared.event_tx.send(EngineEvent::Withdrawn { id }).await;
                }
                ProtoReceiverEvent::Urls(urls) => {
                    accepted_file_transfer = false;
                    cancel_rx = None;
                    cancel_guard = None;
                    held.update(|s| s.busy = false);
                    let _ = shared
                        .event_tx
                        .send(EngineEvent::UrlsReceived { id, urls })
                        .await;
                }
                ProtoReceiverEvent::UploadStarted => {
                    if poll_cancel_signal(&mut cancel_rx) {
                        drop(cancel_guard.take());
                        held.update(|s| s.busy = false);
                        let err = CoreError::AirDropProtocol {
                            reason: "incoming transfer cancelled by user".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                    // CI-12: Always read the LIVE current `destination_dir` so `set_receive_dir`
                    // immediately stages uploads onto the target volume (zero cross-volume copy).
                    let dest = shared
                        .dest_dir
                        .read()
                        .map(|g| g.clone())
                        .map_err(|_| io::Error::other("destination_dir lock poisoned"))?;
                    let limits = shared.limits;
                    let motw = Arc::clone(&shared.motw);
                    let created = tokio::task::spawn_blocking(move || {
                        IsolatedStaging::new(&dest, limits, motw)
                    })
                    .await
                    .map_err(io::Error::other)?;
                    match created {
                        Ok(s) => {
                            staging = Some(s);
                            window = (0, Instant::now() + RATE_WINDOW);
                            shared.emit_receive_progress(id, 0, expected_total_bytes);
                            last_progress_emit = Some(StdInstant::now());
                        }
                        Err(err) => {
                            drop(cancel_guard.take());
                            held.update(|s| s.busy = false);
                            return fail_upload_connection(&mut tls, &shared.event_tx, id, err)
                                .await;
                        }
                    }
                }
                ProtoReceiverEvent::CreateDir(rel_path) => {
                    if poll_cancel_signal(&mut cancel_rx) {
                        drop(cancel_guard.take());
                        held.update(|s| s.busy = false);
                        drop(staging.take());
                        let err = CoreError::AirDropProtocol {
                            reason: "incoming transfer cancelled by user".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                    let Some(s) = staging.as_mut() else {
                        let err = CoreError::AirDropProtocol {
                            reason: "CreateDir arrived without active staging".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    };
                    let rel_str = rel_path.to_string();
                    if let Err(err) = s.create_dir(&rel_str) {
                        drop(staging);
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                }
                ProtoReceiverEvent::CreateFile(rel_path) => {
                    if poll_cancel_signal(&mut cancel_rx) {
                        drop(cancel_guard.take());
                        held.update(|s| s.busy = false);
                        drop(staging.take());
                        let err = CoreError::AirDropProtocol {
                            reason: "incoming transfer cancelled by user".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                    let Some(s) = staging.as_mut() else {
                        let err = CoreError::AirDropProtocol {
                            reason: "CreateFile arrived without active staging".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    };
                    let rel_str = rel_path.to_string();
                    if let Err(err) = s.open_active_file(&rel_str) {
                        drop(staging);
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                }
                ProtoReceiverEvent::Data(data) => {
                    if poll_cancel_signal(&mut cancel_rx) {
                        drop(cancel_guard.take());
                        held.update(|s| s.busy = false);
                        drop(staging.take());
                        let err = CoreError::AirDropProtocol {
                            reason: "incoming transfer cancelled by user".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                    let chunk_len = data.len() as u64;
                    let Some(s) = staging.as_mut() else {
                        let err = CoreError::AirDropProtocol {
                            reason: "upload data arrived without active staging".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    };
                    if let Err(err) = s.write_active_chunk(&data) {
                        drop(staging);
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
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
                ProtoReceiverEvent::EndFile => {
                    if poll_cancel_signal(&mut cancel_rx) {
                        drop(cancel_guard.take());
                        held.update(|s| s.busy = false);
                        drop(staging.take());
                        let err = CoreError::AirDropProtocol {
                            reason: "incoming transfer cancelled by user".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                    if let Some(s) = staging.as_mut()
                        && let Err(err) = s.finish_active_file()
                    {
                        drop(staging);
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                }
                ProtoReceiverEvent::UploadComplete => {
                    if poll_cancel_signal(&mut cancel_rx) {
                        drop(cancel_guard.take());
                        held.update(|s| s.busy = false);
                        drop(staging.take());
                        let err = CoreError::AirDropProtocol {
                            reason: "incoming transfer cancelled by user".to_string(),
                        };
                        return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                    }
                    accepted_file_transfer = false;
                    cancel_rx = None;
                    cancel_guard = None;
                    held.update(|s| s.busy = false);
                    shared.emit_receive_progress(
                        id,
                        received_bytes,
                        expected_total_bytes.max(received_bytes),
                    );
                    let Some(staged) = staging.take() else {
                        let err = CoreError::AirDropProtocol {
                            reason: "UploadComplete arrived without active staging".to_string(),
                        };
                        conn.finish_upload(Err(err.to_string()));
                        let _ = shared
                            .event_tx
                            .send(EngineEvent::TransferFailed { id, error: err })
                            .await;
                        while let Some(ev) = conn.poll() {
                            pending.push_back(ev);
                        }
                        continue;
                    };

                    // CI-05 + CI-06 + CI-12: Offload commit off the async executor AND execute
                    // BEFORE calling `conn.finish_upload(...)` so HTTP 500 is returned on failure,
                    // while preserving all staged files in a recovery quarantine directory!
                    let commit_res =
                        tokio::task::spawn_blocking(move || staged.commit_or_preserve(id)).await;

                    match commit_res {
                        Ok(Ok(outcome)) => {
                            conn.finish_upload(Ok(()));
                            let _ = shared
                                .event_tx
                                .send(EngineEvent::TransferReceived(ReceivedTransfer {
                                    id,
                                    committed_paths: outcome.committed_paths,
                                    committed_files: outcome.committed_files,
                                    live_photo_pairs: outcome.live_photo_pairs,
                                    total_bytes: outcome.total_bytes,
                                }))
                                .await;
                        }
                        Ok(Err((err, recovery_dir))) => {
                            let surfaced_err = attach_recovery_path(err, recovery_dir.as_deref());
                            conn.finish_upload(Err(surfaced_err.to_string()));
                            let _ = shared
                                .event_tx
                                .send(EngineEvent::TransferFailed {
                                    id,
                                    error: surfaced_err,
                                })
                                .await;
                        }
                        Err(join_err) => {
                            let err = CoreError::AirDropProtocol {
                                reason: format!("safe commit worker panicked: {join_err}"),
                            };
                            conn.finish_upload(Err(err.to_string()));
                            let _ = shared
                                .event_tx
                                .send(EngineEvent::TransferFailed { id, error: err })
                                .await;
                        }
                    }
                }
                ProtoReceiverEvent::UploadFailed(reason) => {
                    staging = None;
                    accepted_file_transfer = false;
                    cancel_rx = None;
                    cancel_guard = None;
                    held.update(|s| s.busy = false);
                    let _ = shared
                        .event_tx
                        .send(EngineEvent::TransferFailed {
                            id,
                            error: CoreError::AirDropProtocol { reason },
                        })
                        .await;
                }
                ProtoReceiverEvent::Close => {
                    if accepted_file_transfer || staging.is_some() {
                        drop(staging.take());
                        let _ = shared
                            .event_tx
                            .send(EngineEvent::TransferFailed {
                                id,
                                error: CoreError::AirDropProtocol {
                                    reason: "peer closed connection before upload completed"
                                        .to_string(),
                                },
                            })
                            .await;
                    }
                    let _ = tls.shutdown().await;
                    return Ok(());
                }
            }

            while let Some(ev) = conn.poll() {
                pending.push_back(ev);
            }
        }

        tls.flush_tls_out().await?;

        let prompting = answer.is_some();
        let can_cancel = cancel_rx.is_some();
        tokio::select! {
            cancel_res = async { cancel_rx.as_mut().expect("can_cancel").await }, if can_cancel => {
                cancel_rx = None;
                cancel_guard = None;
                if cancel_res.is_ok() {
                    held.update(|s| s.busy = false);
                    if answer.take().is_some() {
                        conn.answer(Answer::Decline);
                        while let Some(ev) = conn.poll() {
                            if let ProtoReceiverEvent::Transmit(bytes) = ev {
                                let _ = tls.write_plaintext_and_flush(&bytes).await;
                            }
                        }
                        let _ = tls.shutdown().await;
                        let _ = shared
                            .event_tx
                            .send(EngineEvent::TransferFailed {
                                id,
                                error: CoreError::AirDropProtocol {
                                    reason: "incoming transfer cancelled by user".to_string(),
                                },
                            })
                            .await;
                        return Ok(());
                    }
                    drop(staging.take());
                    let err = CoreError::AirDropProtocol {
                        reason: "incoming transfer cancelled by user".to_string(),
                    };
                    return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                }
            }
            read = tls.read_plaintext(&mut buf), if !eof => {
                match read {
                    Ok(0) => {
                        eof = true;
                        conn.receive_eof();
                        if accepted_file_transfer && staging.is_none() {
                            let _ = shared
                                .event_tx
                                .send(EngineEvent::TransferFailed {
                                    id,
                                    error: CoreError::AirDropProtocol {
                                        reason: "sender disconnected before starting /Upload"
                                            .to_string(),
                                    },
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
                                    drop(staging);
                                    let err = CoreError::AirDropProtocol {
                                        reason: "upload stalled below minimum rate".to_string(),
                                    };
                                    return fail_upload_connection(&mut tls, &shared.event_tx, id, err).await;
                                }
                                window = (0, now + RATE_WINDOW);
                            }
                        }
                        conn.receive(&buf[..n]);
                    }
                    Err(e) => {
                        if prompting {
                            let _ = shared.event_tx.try_send(EngineEvent::Withdrawn { id });
                        }
                        if staging.take().is_some() {
                            let _ = shared
                                .event_tx
                                .send(EngineEvent::TransferFailed {
                                    id,
                                    error: CoreError::AirDropProtocol {
                                        reason: e.to_string(),
                                    },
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
                    cancel_guard = None;
                    held.update(|s| s.busy = false);
                    let _ = shared.event_tx.try_send(EngineEvent::Withdrawn { id });
                }
                conn.timeout();
            }
            () = sleep_until(idle), if !prompting && timer.is_none() => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            reply = async { answer.as_mut().expect("prompting").await }, if prompting => {
                answer = None;
                let reply = reply.unwrap_or(Answer::Decline);
                if reply == Answer::Decline {
                    accepted_file_transfer = false;
                    cancel_rx = None;
                    cancel_guard = None;
                    held.update(|s| s.busy = false);
                } else if poll_cancel_signal(&mut cancel_rx) {
                    drop(cancel_guard.take());
                    held.update(|s| s.busy = false);
                    conn.answer(Answer::Decline);
                    while let Some(ev) = conn.poll() {
                        if let ProtoReceiverEvent::Transmit(bytes) = ev {
                            let _ = tls.write_plaintext_and_flush(&bytes).await;
                        }
                    }
                    let _ = tls.shutdown().await;
                    let _ = shared
                        .event_tx
                        .send(EngineEvent::TransferFailed {
                            id,
                            error: CoreError::AirDropProtocol {
                                reason: "incoming transfer cancelled by user".to_string(),
                            },
                        })
                        .await;
                    return Ok(());
                } else if ask_is_files {
                    accepted_file_transfer = true;
                }
                conn.answer(reply);
                idle = Instant::now() + idle_timeout;
            }
        }
        let _ = &cancel_guard;
    }
}

async fn fail_upload_connection(
    tls: &mut AsyncTlsStream<ServerConnection>,
    event_tx: &mpsc::Sender<EngineEvent>,
    id: u64,
    err: CoreError,
) -> io::Result<()> {
    let resp = http::response(500, &[("Connection", "close")], b"");
    let _ = tls.write_plaintext_and_flush(&resp).await;
    let _ = tls.shutdown().await;
    let err_msg = err.to_string();
    let _ = event_tx
        .send(EngineEvent::TransferFailed { id, error: err })
        .await;
    Err(io::Error::other(err_msg))
}

fn attach_recovery_path(err: CoreError, recovery_dir: Option<&Path>) -> CoreError {
    let Some(dir) = recovery_dir else {
        return err;
    };
    let suffix = format!(
        " (received files preserved for recovery at: {})",
        dir.display()
    );
    match err {
        CoreError::MotwFailed { reason } => CoreError::MotwFailed {
            reason: format!("{reason}{suffix}"),
        },
        CoreError::AirDropProtocol { reason } => CoreError::AirDropProtocol {
            reason: format!("{reason}{suffix}"),
        },
        other => CoreError::AirDropProtocol {
            reason: format!("{other}{suffix}"),
        },
    }
}

// ============================================================================
// Visibility-Aware mDNS Advertising Manager (CI-07)
// ============================================================================

type MdnsGuard = Box<dyn Send + Sync>;

trait MdnsRegistrar: Send + Sync {
    fn register(
        &self,
        scope_id: u32,
        burst: Option<Burst>,
        service: Service,
    ) -> Pin<Box<dyn Future<Output = Result<MdnsGuard>> + Send>>;
}

struct OwlyMdnsRegistrar;

impl MdnsRegistrar for OwlyMdnsRegistrar {
    fn register(
        &self,
        scope_id: u32,
        burst: Option<Burst>,
        service: Service,
    ) -> Pin<Box<dyn Future<Output = Result<MdnsGuard>> + Send>> {
        Box::pin(async move {
            let reg = Mdns::new(scope_id)
                .with_burst(burst)
                .register(service)
                .await
                .map_err(|e| CoreError::MdnsError {
                    reason: format!("failed to register _airdrop._tcp.local mDNS service: {e}"),
                })?;
            Ok(Box::new(reg) as MdnsGuard)
        })
    }
}

#[derive(Default)]
struct MdnsAdvertState {
    desired: Option<(u32, Option<Burst>)>,
    active_guard: Option<MdnsGuard>,
    pending_task: Option<JoinHandle<()>>,
    generation: u64,
}

impl MdnsAdvertState {
    fn stop_active(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(task) = self.pending_task.take() {
            task.abort();
        }
        // Dropping `active_guard` drops `owly_airdrop::driver::mdns::Registration`, which
        // transmits an RFC 6762 goodbye packet (TTL=0) and halts mDNS responses.
        self.active_guard = None;
    }

    fn is_active(&self) -> bool {
        self.active_guard.is_some()
    }
}

// ============================================================================
// AirDropEngine
// ============================================================================

struct EngineTasks {
    receiver_task: Option<JoinHandle<()>>,
}

/// High-level AirDrop engine combining `owly-airdrop` TLS/HTTPS/mDNS with
/// JustDrop's Windows-safe receive sandbox, live mTLS peer cert extraction,
/// authenticated outbound identity, visibility-aware mDNS, and MotW writer.
pub struct AirDropEngine {
    config: AirDropConfig,
    computer_name: Arc<RwLock<String>>,
    identity: Identity,
    server_tls: Arc<ServerConfig>,
    local_addr: SocketAddrV6,
    visibility: Arc<RwLock<VisibilityMode>>,
    destination_dir: Arc<RwLock<PathBuf>>,
    outbound_identity: Arc<RwLock<Option<OutboundIdentity>>>,
    discover_authorizer: Arc<RwLock<Option<DiscoverAuthorizer>>>,
    sender: Arc<RwLock<Arc<AirDropSender>>>,
    motw: Arc<dyn MotwWriter>,
    event_tx: mpsc::Sender<EngineEvent>,
    transfer_ids: Arc<AtomicU64>,
    discovered_records: Arc<Mutex<HashMap<Ipv6Addr, Vec<u8>>>>,
    receive_progress_tx: ReceiveProgressSender,
    active_cancels: Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>,
    tasks: Mutex<EngineTasks>,
    rebind_lock: tokio::sync::Mutex<()>,
    mdns_state: Arc<Mutex<MdnsAdvertState>>,
    mdns_registrar: Arc<dyn MdnsRegistrar>,
    rt_handle: tokio::runtime::Handle,
}

impl AirDropEngine {
    /// Starts the AirDrop HTTPS receiver and safe-commit pipeline.
    pub async fn start(
        config: AirDropConfig,
        motw: Arc<dyn MotwWriter>,
    ) -> Result<(Self, mpsc::Receiver<EngineEvent>)> {
        Self::start_with_mdns_registrar(config, motw, Arc::new(OwlyMdnsRegistrar)).await
    }

    async fn start_with_mdns_registrar(
        config: AirDropConfig,
        motw: Arc<dyn MotwWriter>,
        mdns_registrar: Arc<dyn MdnsRegistrar>,
    ) -> Result<(Self, mpsc::Receiver<EngineEvent>)> {
        ensure_crypto_provider();

        if !config.destination_dir.exists() {
            fs::create_dir_all(&config.destination_dir)
                .map_err(|e| CoreError::io("create destination_dir", e))?;
        }
        verify_no_reparse_or_symlink(&config.destination_dir, &config.destination_dir)?;

        // CI-05: Warn clearly when the configured destination volume does not support NTFS ADS.
        if matches!(volume_supports_ads(&config.destination_dir), Ok(false)) {
            tracing::warn!(
                dir = %config.destination_dir.display(),
                "destination directory volume does not support NTFS Alternate Data Streams (e.g. exFAT/FAT32); Mark-of-the-Web Zone.Identifier stamping will be skipped with warning"
            );
        }

        // CI-12: Prune stale orphan `.justdrop-intake-*` / `.justdrop-staging-*` dirs on startup.
        let _ = prune_stale_staging_dirs(&config.destination_dir);

        let identity = match &config.identity_dir {
            Some(dir) => Identity::load_or_generate(dir).map_err(|e| CoreError::TlsError {
                reason: format!("failed to load or generate TLS identity: {e}"),
            })?,
            None => Identity::generate().map_err(|e| CoreError::TlsError {
                reason: format!("failed to generate ephemeral TLS identity: {e}"),
            })?,
        };

        let server_tls = owly_tls::server_config(&identity).map_err(|e| CoreError::TlsError {
            reason: format!("failed to build AirDrop TLS server config: {e}"),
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
            SocketAddr::V6(v6) => v6,
            SocketAddr::V4(_) => {
                return Err(CoreError::AirDropProtocol {
                    reason: "AirDrop listener did not bind IPv6 socket".to_string(),
                });
            }
        };

        let sender = Arc::new(AirDropSender::new(
            &config,
            &config.computer_name,
            config.outbound_identity.as_ref(),
        )?);

        let computer_name = Arc::new(RwLock::new(config.computer_name.clone()));
        let visibility = Arc::new(RwLock::new(config.visibility));
        let destination_dir = Arc::new(RwLock::new(config.destination_dir.clone()));
        let outbound_identity = Arc::new(RwLock::new(config.outbound_identity.clone()));
        let discover_authorizer = Arc::new(RwLock::new(config.discover_authorizer.clone()));
        let (event_tx, event_rx) = mpsc::channel(64);
        let transfer_ids = Arc::new(AtomicU64::new(1));
        let discovered_records = Arc::new(Mutex::new(HashMap::new()));
        let receive_progress_tx: ReceiveProgressSender = Arc::new(RwLock::new(None));
        let active_cancels = Arc::new(Mutex::new(HashMap::new()));

        let rx_proto_cfg = Arc::new(build_receiver_proto_config(&config, &config.computer_name));
        let receiver_shared = Arc::new(ReceiverShared {
            server_tls: Arc::clone(&server_tls),
            proto_cfg: rx_proto_cfg,
            idle_timeout: config.idle_timeout,
            dest_dir: Arc::clone(&destination_dir),
            limits: config.receive_limits,
            visibility: Arc::clone(&visibility),
            delegate_contacts_only: config.delegate_contacts_only,
            hide_discover_when_off: config.hide_discover_when_off,
            discover_authorizer: Arc::clone(&discover_authorizer),
            motw: Arc::clone(&motw),
            event_tx: event_tx.clone(),
            transfer_ids: Arc::clone(&transfer_ids),
            discovered_records: Arc::clone(&discovered_records),
            receive_progress_tx: Arc::clone(&receive_progress_tx),
            active_cancels: Arc::clone(&active_cancels),
            slots: Arc::default(),
        });
        let receiver_task = spawn_receiver_listener(listener, receiver_shared);

        let rt_handle = tokio::runtime::Handle::current();

        Ok((
            Self {
                config,
                computer_name,
                identity,
                server_tls,
                local_addr,
                visibility,
                destination_dir,
                outbound_identity,
                discover_authorizer,
                sender: Arc::new(RwLock::new(sender)),
                motw,
                event_tx,
                transfer_ids,
                discovered_records,
                receive_progress_tx,
                active_cancels,
                tasks: Mutex::new(EngineTasks {
                    receiver_task: Some(receiver_task),
                }),
                rebind_lock: tokio::sync::Mutex::new(()),
                mdns_state: Arc::new(Mutex::new(MdnsAdvertState::default())),
                mdns_registrar,
                rt_handle,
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

    /// Returns the 12-character hex AirDrop `sender_id` / mDNS instance identifier.
    pub fn sender_id(&self) -> &str {
        &self.config.sender_id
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
        let _rebind = self.rebind_lock.lock().await;

        let old_name = self.computer_name();
        if old_name == new_name && self.is_receiver_alive() {
            return Ok(());
        }

        let current_outbound_id = self.outbound_identity.read().ok().and_then(|g| g.clone());
        let new_sender = Arc::new(AirDropSender::new(
            &self.config,
            &new_name,
            current_outbound_id.as_ref(),
        )?);

        let old_rx = {
            let mut guard = self.tasks.lock().map_err(|_| CoreError::AirDropProtocol {
                reason: "AirDrop engine task mutex poisoned".to_string(),
            })?;
            guard.receiver_task.take()
        };
        if let Some(h) = old_rx {
            h.abort();
            let _ = h.await;
        }

        let mut last_err = None;
        let mut rebound = None;
        for attempt in 0..10 {
            match TcpListener::bind(self.local_addr).await {
                Ok(listener) => {
                    rebound = Some(listener);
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
        let Some(listener) = rebound else {
            // Rollback: attempt to rebind the receiver with `old_name` so the engine stays healthy.
            if let Ok(rb_listener) = TcpListener::bind(self.local_addr).await {
                let rb_shared = Arc::new(ReceiverShared {
                    server_tls: Arc::clone(&self.server_tls),
                    proto_cfg: Arc::new(build_receiver_proto_config(&self.config, &old_name)),
                    idle_timeout: self.config.idle_timeout,
                    dest_dir: Arc::clone(&self.destination_dir),
                    limits: self.config.receive_limits,
                    visibility: Arc::clone(&self.visibility),
                    delegate_contacts_only: self.config.delegate_contacts_only,
                    hide_discover_when_off: self.config.hide_discover_when_off,
                    discover_authorizer: Arc::clone(&self.discover_authorizer),
                    motw: Arc::clone(&self.motw),
                    event_tx: self.event_tx.clone(),
                    transfer_ids: Arc::clone(&self.transfer_ids),
                    discovered_records: Arc::clone(&self.discovered_records),
                    receive_progress_tx: Arc::clone(&self.receive_progress_tx),
                    active_cancels: Arc::clone(&self.active_cancels),
                    slots: Arc::default(),
                });
                let receiver_task = spawn_receiver_listener(rb_listener, rb_shared);
                if let Ok(mut guard) = self.tasks.lock() {
                    guard.receiver_task = Some(receiver_task);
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

        let shared = Arc::new(ReceiverShared {
            server_tls: Arc::clone(&self.server_tls),
            proto_cfg: Arc::new(build_receiver_proto_config(&self.config, &new_name)),
            idle_timeout: self.config.idle_timeout,
            dest_dir: Arc::clone(&self.destination_dir),
            limits: self.config.receive_limits,
            visibility: Arc::clone(&self.visibility),
            delegate_contacts_only: self.config.delegate_contacts_only,
            hide_discover_when_off: self.config.hide_discover_when_off,
            discover_authorizer: Arc::clone(&self.discover_authorizer),
            motw: Arc::clone(&self.motw),
            event_tx: self.event_tx.clone(),
            transfer_ids: Arc::clone(&self.transfer_ids),
            discovered_records: Arc::clone(&self.discovered_records),
            receive_progress_tx: Arc::clone(&self.receive_progress_tx),
            active_cancels: Arc::clone(&self.active_cancels),
            slots: Arc::default(),
        });
        let receiver_task = spawn_receiver_listener(listener, shared);

        if let Ok(mut guard) = self.tasks.lock() {
            guard.receiver_task = Some(receiver_task);
        }
        if let Ok(mut guard) = self.sender.write() {
            *guard = new_sender;
        }
        if let Ok(mut guard) = self.computer_name.write() {
            *guard = new_name;
        }
        Ok(())
    }

    /// Configures or clears the authenticated outbound Apple ID identity (mTLS client cert/key
    /// and optional `SenderRecordData` CMS) used for subsequent `/Discover` and `/Ask` requests.
    pub fn set_outbound_identity(&self, identity: Option<OutboundIdentity>) -> Result<()> {
        let name = self.computer_name();
        let new_sender = Arc::new(AirDropSender::new(&self.config, &name, identity.as_ref())?);
        if let Ok(mut guard) = self.outbound_identity.write() {
            *guard = identity;
        }
        if let Ok(mut guard) = self.sender.write() {
            *guard = new_sender;
        }
        Ok(())
    }

    /// Returns `true` if outbound `/Discover` and `/Ask` requests currently attach an
    /// authenticated TLS client certificate.
    pub fn has_outbound_identity(&self) -> bool {
        self.sender
            .read()
            .map(|s| s.has_client_cert)
            .unwrap_or(false)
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

    /// Updates the active [`VisibilityMode`] and synchronizes managed mDNS `_airdrop._tcp`
    /// advertising:
    /// - Switching to [`VisibilityMode::Off`] immediately unregisters mDNS `_airdrop._tcp`
    ///   (sending an RFC 6762 goodbye packet) so this PC disappears from nearby Apple devices.
    /// - Switching back to `Everyone` or `ContactsOnly` re-registers mDNS `_airdrop._tcp`
    ///   automatically when managed advertising is configured.
    pub fn set_visibility(&self, mode: VisibilityMode) {
        if let Ok(mut guard) = self.visibility.write() {
            *guard = mode;
        }
        self.sync_managed_mdns_for_visibility(mode.effective_at(SystemTime::now()));
    }

    /// Returns the currently configured destination directory for committed transfers.
    pub fn receive_dir(&self) -> PathBuf {
        self.destination_dir
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.config.destination_dir.clone())
    }

    /// Updates the destination directory used when staging and committing future received
    /// transfers (Issue #15 & CI-12).
    ///
    /// Immediately relocates future upload staging onto the new directory's volume (preventing
    /// cross-volume copies and old-drive disk exhaustion), warns if the target volume lacks
    /// NTFS ADS support (exFAT/FAT32), and prunes stale orphan staging dirs in `dir`.
    pub fn set_receive_dir(&self, dir: PathBuf) -> Result<()> {
        if !dir.exists() {
            fs::create_dir_all(&dir).map_err(|e| CoreError::io("create receive_dir", e))?;
        }
        verify_no_reparse_or_symlink(&dir, &dir)?;
        if matches!(volume_supports_ads(&dir), Ok(false)) {
            tracing::warn!(
                dir = %dir.display(),
                "selected receive directory volume does not support NTFS Alternate Data Streams (e.g. exFAT/FAT32); Mark-of-the-Web Zone.Identifier stamping will be skipped with warning"
            );
        }
        let _ = prune_stale_staging_dirs(&dir);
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

    fn current_sender(&self) -> Result<Arc<AirDropSender>> {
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

    fn build_mdns_service(&self) -> Service {
        Service {
            instance: self.config.sender_id.clone(),
            host: format!("justdrop-{}", self.config.sender_id),
            port: self.local_addr.port(),
            addr: *self.local_addr.ip(),
            flags: RECEIVER_FLAGS,
        }
    }

    /// Registers `_airdrop._tcp.local` over IPv6 mDNS on interface `scope_id`.
    ///
    /// Also records `(scope_id, burst)` for visibility-aware mDNS management; when visibility
    /// is currently [`VisibilityMode::Off`], registration is deferred (returning
    /// [`CoreError::VisibilityBlocked`]) and activates automatically once visibility transitions
    /// to `Everyone` or `ContactsOnly`.
    pub async fn register_mdns(&self, scope_id: u32, burst: Option<Burst>) -> Result<Registration> {
        if let Ok(mut guard) = self.mdns_state.lock() {
            guard.desired = Some((scope_id, burst));
            if self.visibility() == VisibilityMode::Off {
                guard.stop_active();
                return Err(CoreError::VisibilityBlocked {
                    reason: "mDNS _airdrop._tcp advertising deferred while visibility is Off"
                        .to_string(),
                });
            }
        }
        let service = self.build_mdns_service();
        Mdns::new(scope_id)
            .with_burst(burst)
            .register(service)
            .await
            .map_err(|e| CoreError::MdnsError {
                reason: format!("failed to register _airdrop._tcp.local mDNS service: {e}"),
            })
    }

    /// Enables managed visibility-aware `_airdrop._tcp.local` mDNS advertising on `scope_id`.
    ///
    /// Registers immediately if visibility is `Everyone` or `ContactsOnly`, or stays silent in
    /// standby if visibility is `Off` and automatically registers/unregisters whenever
    /// [`Self::set_visibility`] toggles visibility.
    pub async fn start_mdns_advertising(&self, scope_id: u32, burst: Option<Burst>) -> Result<()> {
        let generation = {
            let mut guard = self.mdns_state.lock().map_err(|_| CoreError::MdnsError {
                reason: "mDNS state mutex poisoned".to_string(),
            })?;
            guard.desired = Some((scope_id, burst));
            guard.stop_active();
            if self.visibility() == VisibilityMode::Off {
                return Ok(());
            }
            guard.generation
        };

        let service = self.build_mdns_service();
        let reg_guard = self
            .mdns_registrar
            .register(scope_id, burst, service)
            .await?;
        if let Ok(mut guard) = self.mdns_state.lock()
            && guard.generation == generation
            && self.visibility() != VisibilityMode::Off
        {
            guard.active_guard = Some(reg_guard);
        }
        // Otherwise visibility flipped to Off while registering; drop `reg_guard` immediately.
        Ok(())
    }

    /// Stops managed `_airdrop._tcp.local` mDNS advertising and sends an mDNS goodbye packet.
    pub fn stop_mdns_advertising(&self) {
        if let Ok(mut guard) = self.mdns_state.lock() {
            guard.desired = None;
            guard.stop_active();
        }
    }

    /// Returns `true` if managed `_airdrop._tcp.local` mDNS advertising is currently active.
    pub fn is_mdns_advertising(&self) -> bool {
        self.mdns_state
            .lock()
            .map(|g| g.is_active())
            .unwrap_or(false)
    }

    fn sync_managed_mdns_for_visibility(&self, effective: VisibilityMode) {
        let Ok(mut guard) = self.mdns_state.lock() else {
            return;
        };
        match effective {
            VisibilityMode::Off => {
                if guard.active_guard.is_some() || guard.pending_task.is_some() {
                    tracing::info!(
                        "visibility switched to Off; unregistering _airdrop._tcp.local mDNS service"
                    );
                    guard.stop_active();
                }
            }
            VisibilityMode::Everyone { .. } | VisibilityMode::ContactsOnly => {
                let Some((scope_id, burst)) = guard.desired else {
                    return;
                };
                if guard.active_guard.is_some() || guard.pending_task.is_some() {
                    return;
                }
                guard.generation = guard.generation.wrapping_add(1);
                let generation = guard.generation;
                let service = self.build_mdns_service();
                let registrar = Arc::clone(&self.mdns_registrar);
                let mdns_state = Arc::clone(&self.mdns_state);
                let vis = Arc::clone(&self.visibility);
                let task = self.rt_handle.spawn(async move {
                    match registrar.register(scope_id, burst, service).await {
                        Ok(reg_guard) => {
                            let still_visible = vis
                                .read()
                                .map(|g| g.effective_at(SystemTime::now()) != VisibilityMode::Off)
                                .unwrap_or(false);
                            if let Ok(mut st) = mdns_state.lock() {
                                st.pending_task = None;
                                if st.generation == generation && still_visible {
                                    st.active_guard = Some(reg_guard);
                                    tracing::info!(
                                        scope_id,
                                        "re-registered _airdrop._tcp.local mDNS service after visibility change"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            if let Ok(mut st) = mdns_state.lock() {
                                st.pending_task = None;
                            }
                            tracing::warn!(
                                scope_id,
                                "failed to re-register _airdrop._tcp.local mDNS service: {err}"
                            );
                        }
                    }
                });
                guard.pending_task = Some(task);
            }
        }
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

    /// Configures or clears the `/Discover` authorizer used in [`VisibilityMode::ContactsOnly`].
    pub fn set_discover_authorizer(&self, authorizer: Option<DiscoverAuthorizer>) {
        if let Ok(mut guard) = self.discover_authorizer.write() {
            *guard = authorizer;
        }
    }

    /// Cancels an active or pending incoming transfer by ID, aborting any in-flight upload
    /// immediately without committing staged files to the destination directory.
    ///
    /// Returns `true` if a live cancel signal was dispatched for `id`.
    pub fn cancel_incoming_transfer(&self, id: u64) -> bool {
        let tx = self
            .active_cancels
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(&id));
        match tx {
            Some(tx) => tx.send(()).is_ok(),
            None => false,
        }
    }

    /// Cancels all active incoming transfers currently registered with this engine.
    pub fn cancel_all_incoming_transfers(&self) -> usize {
        let drained: Vec<oneshot::Sender<()>> = self
            .active_cancels
            .lock()
            .ok()
            .map(|mut guard| guard.drain().map(|(_, tx)| tx).collect())
            .unwrap_or_default();
        let mut cancelled = 0usize;
        for tx in drained {
            if tx.send(()).is_ok() {
                cancelled += 1;
            }
        }
        cancelled
    }

    /// Stops the receiver listener, cancels active incoming transfers, and stops managed mDNS
    /// advertising cleanly via shared reference.
    pub fn stop(&self) {
        self.stop_mdns_advertising();
        let _ = self.cancel_all_incoming_transfers();
        if let Ok(mut guard) = self.tasks.lock()
            && let Some(h) = guard.receiver_task.take()
        {
            h.abort();
        }
    }

    /// Cleanly shuts down the receiver listener and managed mDNS advertising.
    pub fn shutdown(self) {
        self.stop();
    }
}

impl Drop for AirDropEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Pre-validates an incoming `/Ask` offer against cross-platform Windows-safe filename rules
/// and [`ReceiveLimits`] (including item count, per-file size, directory size, and total
/// transfer size) BEFORE prompting or accepting `/Ask`.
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
                // Enforce Windows-safe rules on BOTH display name and BOM path.
                let safe_name = sanitize_relative_path(&file.name, limits)?;
                if safe_name.depth() != 1 {
                    return Err(CoreError::PathTraversal {
                        reason: "offered FileName must be a single path component".to_string(),
                    });
                }

                // Apple Photos wraps single files as `./PHMediaFormatConversionRequest-.../<FileName>`
                // and strips the wrapper folder during extraction; validate each component safely
                // without falsely penalizing extracted filename length for the wrapper UUID.
                let stripped_bom = file.bom_path.strip_prefix("./").unwrap_or(&file.bom_path);
                let bom_parts: Vec<&str> = stripped_bom.split('/').collect();
                if !file.is_directory && bom_parts.len() == 2 && bom_parts[1] == file.name {
                    sanitize_component(bom_parts[0], limits)?;
                    sanitize_component(bom_parts[1], limits)?;
                } else {
                    sanitize_relative_path(&file.bom_path, limits)?;
                }

                if let Some(size) = file.size {
                    if !file.is_directory && size > limits.max_file_bytes {
                        return Err(CoreError::LimitExceeded {
                            limit: "max_file_bytes",
                            actual: size,
                            max: limits.max_file_bytes,
                        });
                    }
                    if file.is_directory && size > limits.max_total_bytes {
                        return Err(CoreError::LimitExceeded {
                            limit: "max_total_bytes",
                            actual: size,
                            max: limits.max_total_bytes,
                        });
                    }
                    declared_total =
                        declared_total
                            .checked_add(size)
                            .ok_or(CoreError::LimitExceeded {
                                limit: "max_total_bytes",
                                actual: u64::MAX,
                                max: limits.max_total_bytes,
                            })?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::motw::RecordingMotwWriter;
    use std::sync::atomic::AtomicUsize;

    struct MockMdnsState {
        registrations: AtomicUsize,
        active: AtomicUsize,
        last_instance: Mutex<Option<String>>,
    }

    struct MockMdnsGuard {
        state: Arc<MockMdnsState>,
    }

    impl Drop for MockMdnsGuard {
        fn drop(&mut self) {
            self.state.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct MockMdnsRegistrar {
        state: Arc<MockMdnsState>,
    }

    impl MdnsRegistrar for MockMdnsRegistrar {
        fn register(
            &self,
            _scope_id: u32,
            _burst: Option<Burst>,
            service: Service,
        ) -> Pin<Box<dyn Future<Output = Result<MdnsGuard>> + Send>> {
            let state = Arc::clone(&self.state);
            Box::pin(async move {
                state.registrations.fetch_add(1, Ordering::SeqCst);
                state.active.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut g) = state.last_instance.lock() {
                    *g = Some(service.instance);
                }
                Ok(Box::new(MockMdnsGuard { state }) as MdnsGuard)
            })
        }
    }

    #[test]
    fn random_sender_id_is_12_lowercase_hex_and_not_hardcoded() {
        let a = generate_random_sender_id();
        let b = generate_random_sender_id();
        assert_eq!(a.len(), 12);
        assert_eq!(b.len(), 12);
        assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(a, "000000000001");
        assert_ne!(b, "000000000001");
        assert_ne!(a, b);

        let cfg = AirDropConfig::new(
            "Test PC",
            PathBuf::from("."),
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        );
        assert_ne!(cfg.sender_id, "000000000001");
        assert_eq!(cfg.sender_id.len(), 12);
        assert_eq!(cfg.ask_timeout, Duration::from_secs(60));
    }

    #[tokio::test]
    async fn set_visibility_off_unregisters_mdns_and_restores_on_visible() {
        let dest = tempfile::tempdir().unwrap();
        let mut cfg = AirDropConfig::new(
            "Mdns Test PC",
            dest.path(),
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        );
        cfg.visibility = VisibilityMode::everyone_default();

        let state = Arc::new(MockMdnsState {
            registrations: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            last_instance: Mutex::new(None),
        });
        let registrar = Arc::new(MockMdnsRegistrar {
            state: Arc::clone(&state),
        });

        let (engine, _events) = AirDropEngine::start_with_mdns_registrar(
            cfg,
            Arc::new(RecordingMotwWriter::new()),
            registrar,
        )
        .await
        .unwrap();

        engine.start_mdns_advertising(7, None).await.unwrap();
        assert!(engine.is_mdns_advertising());
        assert_eq!(state.active.load(Ordering::SeqCst), 1);
        assert_eq!(state.registrations.load(Ordering::SeqCst), 1);
        assert_eq!(
            state.last_instance.lock().unwrap().as_deref(),
            Some(engine.sender_id())
        );

        // Switching to Off immediately unregisters mDNS!
        engine.set_visibility(VisibilityMode::Off);
        assert!(!engine.is_mdns_advertising());
        assert_eq!(state.active.load(Ordering::SeqCst), 0);

        // Switching back to ContactsOnly re-registers mDNS automatically!
        engine.set_visibility(VisibilityMode::ContactsOnly);
        for _ in 0..40 {
            if engine.is_mdns_advertising() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(engine.is_mdns_advertising());
        assert_eq!(state.active.load(Ordering::SeqCst), 1);
        assert_eq!(state.registrations.load(Ordering::SeqCst), 2);

        // Switching to Everyone keeps mDNS registered without dropping.
        engine.set_visibility(VisibilityMode::everyone_default());
        assert!(engine.is_mdns_advertising());
        assert_eq!(state.active.load(Ordering::SeqCst), 1);

        // Switching back to Off unregisters again.
        engine.set_visibility(VisibilityMode::Off);
        assert!(!engine.is_mdns_advertising());
        assert_eq!(state.active.load(Ordering::SeqCst), 0);

        engine.shutdown();
    }
}
