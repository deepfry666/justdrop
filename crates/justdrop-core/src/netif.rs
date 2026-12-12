//! Virtual network interface bridges implementing [`owly_awdl::driver::Netif`].
//!
//! Provides:
//! - [`ChannelNetif`]: portable in-memory `Netif` enabling hardware-free CI tests where two
//!   `owly-awdl` nodes over `MockAirMedium` exchange real IPv6 packets.
//! - [`verify_dll_sha256`] & [`validate_link_local_scope`]: portable security validators for
//!   dynamic `wintun.dll` loading and `fe80::/64`-only IPv6 link-local scoping.
//! - `WintunNetif` (`#[cfg(windows)]`): dynamically loads `wintun.dll` ONLY from an explicit
//!   path after SHA-256 verification, creates `awdl0` scoped strictly to `fe80::/64` (never
//!   configuring a default gateway), and bridges IPv6 packets to/from `owly-awdl`.

use crate::error::{CoreError, Result};
use owly_awdl::driver::Netif;
use owly_awdl::{Ipv6Packet, MacAddr};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;
use tokio::sync::{mpsc, watch};

/// Default Windows Wintun adapter name for AWDL.
pub const DEFAULT_WINTUN_ADAPTER_NAME: &str = "awdl0";
/// Default Windows Wintun tunnel type identifier.
pub const DEFAULT_WINTUN_TUNNEL_TYPE: &str = "JustDrop AWDL";
/// Fixed deterministic adapter GUID for `awdl0` so Windows preserves a stable interface identity (Issues #2/#4).
pub const AWDL_ADAPTER_GUID: u128 = 0x9f2b_7c41_8e13_4d6a_a52c_3b8e_9d0f_1a75;
/// Pinned official WireGuard Wintun 0.14.1 amd64 `wintun.dll` SHA-256 hex digest.
pub const WINTUN_0_14_1_AMD64_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
/// Pinned official WireGuard Wintun 0.14.1 arm64 `wintun.dll` SHA-256 hex digest.
pub const WINTUN_0_14_1_ARM64_SHA256: &str =
    "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";
/// Architecture-appropriate pinned WireGuard Wintun 0.14.1 `wintun.dll` SHA-256 hex digest
/// (`ARM64` on `aarch64`, `AMD64` on `x86_64`/other targets).
#[cfg(target_arch = "aarch64")]
pub const WINTUN_0_14_1_SHA256: &str = WINTUN_0_14_1_ARM64_SHA256;
/// Architecture-appropriate pinned WireGuard Wintun 0.14.1 `wintun.dll` SHA-256 hex digest
/// (`ARM64` on `aarch64`, `AMD64` on `x86_64`/other targets).
#[cfg(not(target_arch = "aarch64"))]
pub const WINTUN_0_14_1_SHA256: &str = WINTUN_0_14_1_AMD64_SHA256;

/// Returns the official pinned Wintun 0.14.1 `wintun.dll` SHA-256 hex digest for the current
/// target CPU architecture (`ARM64` on `aarch64`, `AMD64` on `x86_64`).
pub const fn expected_wintun_sha256_for_arch() -> &'static str {
    WINTUN_0_14_1_SHA256
}

/// Resolves the expected Wintun SHA-256 for the current architecture: when compiled for ARM64
/// and a caller supplies the legacy `WINTUN_0_14_1_AMD64_SHA256` default constant, maps to
/// `WINTUN_0_14_1_ARM64_SHA256` while preserving custom hashes verbatim.
pub fn resolve_expected_wintun_sha256_for_arch(configured: &str, is_arm64: bool) -> &str {
    if is_arm64
        && configured
            .trim()
            .eq_ignore_ascii_case(WINTUN_0_14_1_AMD64_SHA256)
    {
        WINTUN_0_14_1_ARM64_SHA256
    } else {
        configured
    }
}
/// Default Wintun ring buffer capacity (4 MiB).
pub const DEFAULT_WINTUN_RING_CAPACITY: u32 = 4 * 1024 * 1024;
/// Required IPv6 prefix length for AWDL link-local scoping (`fe80::/64`).
pub const AWDL_LINK_LOCAL_PREFIX_LEN: u8 = 64;

/// Portable in-memory [`Netif`] backed by Tokio channels for hardware-free testing.
pub struct ChannelNetif {
    outbound_rx: mpsc::UnboundedReceiver<Ipv6Packet>,
    delivered_tx: mpsc::UnboundedSender<Ipv6Packet>,
    peers_tx: watch::Sender<Vec<MacAddr>>,
}

/// Host-side handle paired with a [`ChannelNetif`].
pub struct ChannelNetifHandle {
    outbound_tx: mpsc::UnboundedSender<Ipv6Packet>,
    delivered_rx: mpsc::UnboundedReceiver<Ipv6Packet>,
    peers_rx: watch::Receiver<Vec<MacAddr>>,
}

impl ChannelNetif {
    /// Creates a connected `(`[`ChannelNetif`]`, `[`ChannelNetifHandle`]`)` pair.
    pub fn new() -> (Self, ChannelNetifHandle) {
        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let (delivered_tx, delivered_rx) = mpsc::unbounded_channel();
        let (peers_tx, peers_rx) = watch::channel(Vec::new());
        (
            Self {
                outbound_rx,
                delivered_tx,
                peers_tx,
            },
            ChannelNetifHandle {
                outbound_tx,
                delivered_rx,
                peers_rx,
            },
        )
    }
}

impl Netif for ChannelNetif {
    async fn recv(&mut self) -> io::Result<Ipv6Packet> {
        self.outbound_rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "channel netif closed"))
    }

    fn deliver(&mut self, packet: Ipv6Packet) {
        let _ = self.delivered_tx.send(packet);
    }

    fn peer_up(&mut self, mac: MacAddr) {
        self.peers_tx.send_modify(|peers| {
            if !peers.contains(&mac) {
                peers.push(mac);
            }
        });
    }

    fn peer_down(&mut self, mac: MacAddr) {
        self.peers_tx.send_modify(|peers| {
            peers.retain(|&m| m != mac);
        });
    }
}

impl ChannelNetifHandle {
    /// Enqueues an outbound IPv6 packet to be transmitted over AWDL.
    pub fn send_packet(&self, packet: Ipv6Packet) -> Result<()> {
        self.outbound_tx
            .send(packet)
            .map_err(|_| CoreError::AwdlError {
                reason: "AWDL netif outbound channel closed".to_string(),
            })
    }

    /// Receives the next IPv6 packet delivered by the AWDL node.
    pub async fn recv_packet(&mut self) -> Option<Ipv6Packet> {
        self.delivered_rx.recv().await
    }

    /// Returns a watch receiver tracking peers reported via `peer_up` / `peer_down`.
    pub fn peers_up(&self) -> watch::Receiver<Vec<MacAddr>> {
        self.peers_rx.clone()
    }
}

/// Configuration for dynamically loading `wintun.dll` and creating `awdl0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WintunConfig {
    /// Explicit filesystem path to `wintun.dll` (must include a directory component;
    /// never loaded from ambient `PATH`).
    pub dll_path: PathBuf,
    /// Expected lowercase or uppercase 64-character hex SHA-256 digest of `wintun.dll`.
    pub expected_sha256: String,
    /// Virtual adapter name (defaults to `"awdl0"`).
    pub adapter_name: String,
    /// Tunnel type name (defaults to `"JustDrop AWDL"`).
    pub tunnel_type: String,
    /// Local AWDL MAC address used to derive the `fe80::/64` link-local IPv6 address.
    pub local_mac: MacAddr,
    /// Wintun ring buffer capacity in bytes (defaults to 4 MiB).
    pub ring_capacity: u32,
}

impl WintunConfig {
    /// Creates a new [`WintunConfig`] with safe defaults (`awdl0`, 4 MiB ring).
    pub fn new(dll_path: PathBuf, expected_sha256: impl Into<String>, local_mac: MacAddr) -> Self {
        Self {
            dll_path,
            expected_sha256: expected_sha256.into(),
            adapter_name: DEFAULT_WINTUN_ADAPTER_NAME.to_string(),
            tunnel_type: DEFAULT_WINTUN_TUNNEL_TYPE.to_string(),
            local_mac,
            ring_capacity: DEFAULT_WINTUN_RING_CAPACITY,
        }
    }

    /// Creates a new [`WintunConfig`] with safe defaults (`awdl0`, 4 MiB ring) and the
    /// architecture-appropriate official Wintun 0.14.1 SHA-256 digest (`AMD64` or `ARM64`).
    pub fn for_current_arch(dll_path: PathBuf, local_mac: MacAddr) -> Self {
        Self::new(dll_path, WINTUN_0_14_1_SHA256, local_mac)
    }

    /// Returns the modified EUI-64 IPv6 link-local address (`fe80::/64`) for this adapter.
    pub const fn link_local_ipv6(&self) -> Ipv6Addr {
        self.local_mac.link_local()
    }
}

/// Parses a 64-character hex string into a 32-byte SHA-256 digest.
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(CoreError::WintunIntegrityMismatch {
            reason: format!(
                "expected 64-character hex SHA-256 digest, got {} characters",
                trimmed.len()
            ),
        });
    }
    let mut out = [0u8; 32];
    for (i, &[hi_b, lo_b]) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreError::WintunIntegrityMismatch {
            reason: "non-hex character in expected SHA-256 digest".to_string(),
        }),
    }
}

/// Streams a file and computes its SHA-256 digest.
pub fn compute_file_sha256(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path).map_err(|e| CoreError::WintunIntegrityMismatch {
        reason: format!("unable to open DLL for SHA-256 verification: {e}"),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| CoreError::WintunIntegrityMismatch {
                reason: format!("unable to read DLL for SHA-256 verification: {e}"),
            })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Process-wide cache of verified `(path, len, mtime) -> sha256` entries so repeated
/// `WintunNetif::open` / `verify_dll_sha256` calls avoid re-reading and re-hashing `wintun.dll`.
type DllShaCacheKey = (PathBuf, u64, SystemTime);
const MAX_DLL_SHA_CACHE_ENTRIES: usize = 16;

static VERIFIED_DLL_SHA_CACHE: LazyLock<Mutex<HashMap<DllShaCacheKey, [u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Verifies that `path` is an explicit file path (not a bare filename susceptible to
/// Windows DLL search-order hijacking) and that its SHA-256 matches `expected_hex`.
pub fn verify_dll_sha256(path: &Path, expected_hex: &str) -> Result<[u8; 32]> {
    // Reject bare filenames like "wintun.dll" that would trigger OS search paths.
    let has_parent = path.parent().is_some_and(|p| !p.as_os_str().is_empty());
    if !has_parent {
        return Err(CoreError::WintunIntegrityMismatch {
            reason: "wintun.dll path must be an explicit directory-qualified path".to_string(),
        });
    }

    let expected = parse_sha256_hex(expected_hex)?;

    // Fast path: reuse verified `(path, len, mtime) -> sha256` cached in this process.
    let cache_key = std::fs::metadata(path).ok().and_then(|meta| {
        meta.modified()
            .ok()
            .map(|mtime| (path.to_path_buf(), meta.len(), mtime))
    });
    if let Some(ref key) = cache_key
        && let Ok(guard) = VERIFIED_DLL_SHA_CACHE.lock()
        && let Some(cached) = guard.get(key)
        && ct_eq_32(cached, &expected)
    {
        return Ok(*cached);
    }

    let actual = compute_file_sha256(path)?;
    if !ct_eq_32(&actual, &expected) {
        return Err(CoreError::WintunIntegrityMismatch {
            reason: "SHA-256 digest of wintun.dll does not match expected hash".to_string(),
        });
    }
    if let Some(key) = cache_key
        && let Ok(mut guard) = VERIFIED_DLL_SHA_CACHE.lock()
    {
        if guard.len() >= MAX_DLL_SHA_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, actual);
    }
    Ok(actual)
}

/// Enforces that an interface IPv6 configuration is strictly scoped to `fe80::/64`
/// link-local addresses and never installs a global or default-gateway (`::/0`) route.
pub fn validate_link_local_scope(addr: Ipv6Addr, prefix_len: u8) -> Result<()> {
    let segs = addr.segments();
    let is_fe80_64 = segs[0] == 0xfe80 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
    if !is_fe80_64 {
        return Err(CoreError::InvalidConfig {
            reason: "awdl0 address must be an IPv6 link-local address in fe80::/64".to_string(),
        });
    }
    if prefix_len != AWDL_LINK_LOCAL_PREFIX_LEN {
        return Err(CoreError::InvalidConfig {
            reason: format!(
                "awdl0 prefix length must be {AWDL_LINK_LOCAL_PREFIX_LEN} (got {prefix_len}); default gateway routes are forbidden"
            ),
        });
    }
    Ok(())
}

/// Windows Wintun virtual adapter (`awdl0`) implementing [`owly_awdl::driver::Netif`].
///
/// Dynamically loads `wintun.dll` from an explicit path ONLY after SHA-256 verification,
/// configures only the `fe80::/64` IPv6 link-local address (never setting a default
/// gateway), and pumps IPv6 packets to/from `owly-awdl`.
#[cfg(windows)]
pub struct WintunNetif {
    _adapter: std::sync::Arc<wintun::Adapter>,
    session: std::sync::Arc<wintun::Session>,
    rx: mpsc::Receiver<io::Result<Ipv6Packet>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cleanup_wake: std::sync::Arc<(Mutex<bool>, std::sync::Condvar)>,
    reader: Option<std::thread::JoinHandle<()>>,
    ipv6_cleanup: Option<std::thread::JoinHandle<()>>,
    interface_index: u32,
    local_ipv6: Ipv6Addr,
}

#[cfg(windows)]
impl WintunNetif {
    /// Opens and configures the `awdl0` Wintun virtual adapter after verifying `wintun.dll` SHA-256.
    pub fn open(config: WintunConfig) -> Result<Self> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        // 1. Mandatory SHA-256 verification before loading any external DLL (supports both
        //    AMD64 and ARM64 official Wintun 0.14.1 DLLs via target_arch).
        let expected_sha = resolve_expected_wintun_sha256_for_arch(
            &config.expected_sha256,
            cfg!(target_arch = "aarch64"),
        );
        verify_dll_sha256(&config.dll_path, expected_sha)?;

        // 2. Enforce strict fe80::/64 link-local scope (never default gateway).
        let local_ipv6 = config.link_local_ipv6();
        validate_link_local_scope(local_ipv6, AWDL_LINK_LOCAL_PREFIX_LEN)?;

        // 3. Dynamically load verified wintun.dll from explicit path.
        // SAFETY: `config.dll_path` is directory-qualified and SHA-256 verified above.
        let wintun_dll = unsafe { wintun::load_from_path(&config.dll_path) }.map_err(|e| {
            CoreError::WintunError {
                reason: format!("unable to load verified wintun.dll: {e}"),
            }
        })?;

        // 4. Create (or open existing) Wintun adapter `awdl0` with fixed deterministic GUID.
        let adapter = wintun::Adapter::create(
            &wintun_dll,
            &config.adapter_name,
            &config.tunnel_type,
            Some(AWDL_ADAPTER_GUID),
        )
        .map_err(|e| CoreError::WintunError {
            reason: format!(
                "unable to create Wintun adapter '{}': {e}",
                config.adapter_name
            ),
        })?;

        // 5. Configure strictly fe80::/64 link-local IPv6 address (zero default gateway).
        // SAFETY: `NET_LUID_LH` is a transparent 64-bit union whose `Value` field holds the full LUID.
        let luid_raw = unsafe { adapter.get_luid().Value };
        let interface_index = configure_link_local_ipv6(luid_raw, local_ipv6)?;

        // 6. Start Wintun packet session (brings the adapter link UP).
        let session = Arc::new(adapter.start_session(config.ring_capacity).map_err(|e| {
            CoreError::WintunError {
                reason: format!("unable to start Wintun session: {e}"),
            }
        })?);

        // 7. Prune any auto-generated non-EUI-64 Windows link-local IPv6 addresses AFTER
        //    `start_session()` brings `awdl0` UP, and schedule short follow-up sweeps for
        //    asynchronous TCP/IP stack address assignment.
        let _ = prune_extra_link_local_ipv6(luid_raw, local_ipv6);

        let (tx, rx) = mpsc::channel(512);
        let stop = Arc::new(AtomicBool::new(false));
        let cleanup_wake = Arc::new((Mutex::new(false), std::sync::Condvar::new()));

        let wake_clone = Arc::clone(&cleanup_wake);
        let ipv6_cleanup = std::thread::Builder::new()
            .name("justdrop-wintun-ll-prune".to_string())
            .spawn(move || {
                // Sweep at +150ms, +500ms, +1500ms after link-up via Condvar (0 idle wakeups,
                // instant wakeup on Drop).
                let (lock, cvar) = &*wake_clone;
                let mut stopped = match lock.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                for delay_ms in [150u64, 350u64, 1000u64] {
                    if *stopped {
                        return;
                    }
                    let (g, _) = match cvar.wait_timeout(stopped, Duration::from_millis(delay_ms)) {
                        Ok(res) => res,
                        Err(_) => return,
                    };
                    stopped = g;
                    if *stopped {
                        return;
                    }
                    drop(stopped);
                    let _ = prune_extra_link_local_ipv6(luid_raw, local_ipv6);
                    stopped = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                }
            })
            .ok();

        let reader_session = Arc::clone(&session);
        let reader_stop = Arc::clone(&stop);

        let reader = std::thread::Builder::new()
            .name("justdrop-wintun-rx".to_string())
            .spawn(move || {
                let mut last_mismatch_log: Option<Instant> = None;
                let mut last_self_heal: Option<Instant> = None;
                let mut dropped_mismatch_count: u64 = 0;

                while !reader_stop.load(Ordering::Acquire) {
                    match reader_session.receive_blocking() {
                        Ok(packet) => {
                            let bytes = packet.bytes();
                            // Skip non-IPv6 chatter (ARP, IPv4 SSDP/mDNS/DHCP/NBNS) before any
                            // heap allocation.
                            if bytes.len() < 40 || (bytes[0] >> 4) != 6 {
                                continue;
                            }
                            if let Some(ipv6) = Ipv6Packet::from_ip(bytes.to_vec()) {
                                if tx.blocking_send(Ok(ipv6)).is_err() {
                                    break;
                                }
                            } else {
                                dropped_mismatch_count = dropped_mismatch_count.saturating_add(1);
                                let src = Ipv6Addr::from(
                                    <[u8; 16]>::try_from(&bytes[8..24]).unwrap_or([0; 16]),
                                );
                                let dst = Ipv6Addr::from(
                                    <[u8; 16]>::try_from(&bytes[24..40]).unwrap_or([0; 16]),
                                );
                                let now = Instant::now();
                                if last_mismatch_log
                                    .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5))
                                {
                                    tracing::warn!(
                                        src = %src,
                                        dst = %dst,
                                        expected_src = %local_ipv6,
                                        dropped = dropped_mismatch_count,
                                        "dropped outbound IPv6 packet on awdl0 with non-EUI-64 address; pruning extra link-local addresses"
                                    );
                                    last_mismatch_log = Some(now);
                                }
                                if src != local_ipv6
                                    && last_self_heal.is_none_or(|t| {
                                        now.duration_since(t) >= Duration::from_secs(2)
                                    })
                                {
                                    last_self_heal = Some(now);
                                    let _ = prune_extra_link_local_ipv6(luid_raw, local_ipv6);
                                }
                            }
                        }
                        Err(err) => {
                            if reader_stop.load(Ordering::Acquire) {
                                break;
                            }
                            let _ = tx.blocking_send(Err(io::Error::other(format!(
                                "Wintun receive error: {err}"
                            ))));
                            break;
                        }
                    }
                }
            })
            .map_err(|e| CoreError::io("spawn Wintun RX thread", e))?;

        Ok(Self {
            _adapter: adapter,
            session,
            rx,
            stop,
            cleanup_wake,
            reader: Some(reader),
            ipv6_cleanup,
            interface_index,
            local_ipv6,
        })
    }

    /// Returns the Windows IPv6 interface index (`scope_id`) of `awdl0` for mDNS & sockets.
    pub const fn interface_index(&self) -> u32 {
        self.interface_index
    }

    /// Returns the configured IPv6 link-local address on `awdl0`.
    pub const fn local_ipv6(&self) -> Ipv6Addr {
        self.local_ipv6
    }
}

#[cfg(windows)]
impl Drop for WintunNetif {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        self.stop.store(true, Ordering::Release);
        {
            let (lock, cvar) = &*self.cleanup_wake;
            if let Ok(mut stopped) = lock.lock() {
                *stopped = true;
            }
            cvar.notify_all();
        }
        let _ = self.session.shutdown();
        // Close and drain the bounded RX channel before joining so a worker blocked in
        // `tx.blocking_send(...)` on a full channel wakes immediately instead of deadlocking.
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.ipv6_cleanup.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
impl Netif for WintunNetif {
    async fn recv(&mut self) -> io::Result<Ipv6Packet> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "Wintun RX channel closed"))?
    }

    fn deliver(&mut self, packet: Ipv6Packet) {
        let Ok(len) = u16::try_from(packet.data.len()) else {
            return;
        };
        match self.session.allocate_send_packet(len) {
            Ok(mut out) => {
                out.bytes_mut().copy_from_slice(&packet.data);
                self.session.send_packet(out);
            }
            Err(err) => {
                tracing::debug!("Wintun send ring full, dropping packet: {err}");
            }
        }
    }

    fn peer_up(&mut self, mac: MacAddr) {
        tracing::debug!(peer = %mac, ipv6 = %mac.link_local(), "AWDL peer up on awdl0");
    }

    fn peer_down(&mut self, mac: MacAddr) {
        tracing::debug!(peer = %mac, "AWDL peer down on awdl0");
    }
}

/// Assigns `local_ipv6/64` to the Wintun adapter LUID without touching any default gateway,
/// and removes any auto-generated Windows link-local IPv6 address on `awdl0` so every
/// outgoing mDNS / AirDrop packet uses the AWDL EUI-64 source address matching our MAC.
#[cfg(windows)]
fn configure_link_local_ipv6(luid_raw: u64, local_ipv6: Ipv6Addr) -> Result<u32> {
    use windows::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry,
        MIB_UNICASTIPADDRESS_ROW,
    };
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::Networking::WinSock::{
        AF_INET6, IN6_ADDR, IN6_ADDR_0, IpDadStatePreferred, SOCKADDR_IN6,
    };

    let luid = NET_LUID_LH { Value: luid_raw };
    let mut if_index: u32 = 0;

    // SAFETY: `luid` and `if_index` are valid stack values for the Win32 call.
    let idx_err = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) };
    if idx_err != NO_ERROR {
        return Err(CoreError::WintunError {
            reason: format!(
                "unable to resolve interface index for awdl0 (Win32 error {} / 0x{:08x})",
                idx_err.0, idx_err.0
            ),
        });
    }

    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: `row` is a properly aligned mutable stack struct.
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
    }
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.OnLinkPrefixLength = AWDL_LINK_LOCAL_PREFIX_LEN;
    row.DadState = IpDadStatePreferred;
    row.SkipAsSource = false;
    row.Address.Ipv6 = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: local_ipv6.octets(),
            },
        },
        ..Default::default()
    };

    // SAFETY: `row` is fully initialized with a validated fe80::/64 address.
    let err = unsafe { CreateUnicastIpAddressEntry(&row) };
    if err != NO_ERROR && err != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(CoreError::WintunError {
            reason: format!(
                "unable to assign fe80::/64 link-local IPv6 address to awdl0 (Win32 error {} / 0x{:08x})",
                err.0, err.0
            ),
        });
    }

    Ok(if_index)
}

/// Removes any non-matching IPv6 unicast addresses (such as Windows's auto-generated random
/// RFC 4941 / WellKnown `fe80::...` link-local address created when the interface transitions
/// UP) on `awdl0` so outgoing mDNS & TCP packets always originate from our AWDL EUI-64 address.
#[cfg(windows)]
fn prune_extra_link_local_ipv6(luid_raw: u64, local_ipv6: Ipv6Addr) -> usize {
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        DeleteUnicastIpAddressEntry, FreeMibTable, GetUnicastIpAddressTable,
        MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    let mut removed = 0usize;
    let mut table_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: `table_ptr` is a valid out-pointer freed via `FreeMibTable` below.
    let tbl_err = unsafe { GetUnicastIpAddressTable(AF_INET6, &mut table_ptr) };
    if tbl_err != NO_ERROR {
        tracing::warn!(
            win32_error = tbl_err.0,
            "GetUnicastIpAddressTable failed while pruning extra awdl0 IPv6 addresses"
        );
        return 0;
    }
    if !table_ptr.is_null() {
        // SAFETY: `table_ptr` points to a valid `MIB_UNICASTIPADDRESS_TABLE` allocated by IP Helper.
        unsafe {
            let count = (*table_ptr).NumEntries as usize;
            let entries = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
            for entry in entries {
                if entry.InterfaceLuid.Value == luid_raw {
                    let entry_ip = Ipv6Addr::from(entry.Address.Ipv6.sin6_addr.u.Byte);
                    if entry_ip != local_ipv6 {
                        let del_err = DeleteUnicastIpAddressEntry(entry);
                        if del_err == NO_ERROR {
                            removed += 1;
                            tracing::info!(
                                removed = %entry_ip,
                                kept = %local_ipv6,
                                "removed extra auto-generated IPv6 address from awdl0"
                            );
                        } else {
                            tracing::debug!(
                                addr = %entry_ip,
                                win32_error = del_err.0,
                                "unable to remove extra IPv6 address from awdl0"
                            );
                        }
                    }
                }
            }
            FreeMibTable(table_ptr.cast());
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_dll_sha256_caches_verified_digest_and_invalidates_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let dll = dir.path().join("wintun-cache-test.dll");
        let v1 = b"wintun-v1-binary-payload";
        std::fs::write(&dll, v1).unwrap();
        let h1: String = Sha256::digest(v1)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let d1 = verify_dll_sha256(&dll, &h1).unwrap();
        // Second call hits cache and still rejects a mismatched hash.
        assert_eq!(verify_dll_sha256(&dll, &h1).unwrap(), d1);
        assert!(verify_dll_sha256(&dll, &"0".repeat(64)).is_err());

        // Changing file length invalidates cache immediately.
        let v2 = b"wintun-v2-modified-binary-payload-longer";
        std::fs::write(&dll, v2).unwrap();
        let h2: String = Sha256::digest(v2)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(verify_dll_sha256(&dll, &h1).is_err());
        assert_eq!(
            verify_dll_sha256(&dll, &h2).unwrap(),
            Into::<[u8; 32]>::into(Sha256::digest(v2))
        );
    }
}
