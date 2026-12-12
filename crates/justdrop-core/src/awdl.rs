//! AWDL radio bridge adapting [`justdrop_radio_proto::RadioBackend`] to `owly-awdl`'s
//! [`owly_awdl::driver::Air`] trait.
//!
//! Works transparently with both [`justdrop_radio_proto::IpcRadioClient`] (real USB/PCIe
//! out-of-process radio backends) and [`justdrop_radio_proto::MockRadio`] (hardware-free CI).

use crate::error::{CoreError, Result};
use justdrop_radio_proto::{FrameFlags, FrameMeta, RadioBackend, RadioError};
use owly_awdl::driver::{self, Air, Netif, Received, Running};
use owly_awdl::{Channel, Config, Frame, MacAddr, PeerInfo, Presence, RadioConstraints, TxRate};
use std::collections::VecDeque;
use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

const RX_POLL_TIMEOUT: Duration = Duration::from_millis(15);
const RX_CHANNEL_CAPACITY: usize = 512;
const RX_BURST_MAX: usize = 32;

enum RxBatch {
    One(Received),
    Many(Vec<Received>),
}

/// Adapter bridging any [`RadioBackend`] to [`owly_awdl::driver::Air`].
///
/// A dedicated OS reader thread polls [`RadioBackend::recv_frame_timeout`] and
/// forwards frames into an async [`mpsc::Receiver`], ensuring [`Air::recv`] is
/// strictly cancel-safe when raced against `owly-awdl`'s high-frequency timers.
pub struct RadioAir<B: RadioBackend + 'static> {
    backend: Arc<B>,
    rx: mpsc::Receiver<io::Result<RxBatch>>,
    buffered: VecDeque<Received>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl<B: RadioBackend + 'static> RadioAir<B> {
    /// Creates a new [`RadioAir`] backed by a shared [`RadioBackend`].
    pub fn new(backend: Arc<B>) -> Result<Self> {
        let (tx, rx) = mpsc::channel(RX_CHANNEL_CAPACITY);
        let stop = Arc::new(AtomicBool::new(false));

        let reader_backend = Arc::clone(&backend);
        let reader_stop = Arc::clone(&stop);

        let reader = thread::Builder::new()
            .name("justdrop-radio-rx".to_string())
            .spawn(move || {
                rx_pump_loop(reader_backend, tx, reader_stop);
            })
            .map_err(|e| CoreError::io("spawn radio RX thread", e))?;

        Ok(Self {
            backend,
            rx,
            buffered: VecDeque::new(),
            stop,
            reader: Some(reader),
        })
    }

    /// Convenience constructor taking ownership of a [`RadioBackend`].
    pub fn from_backend(backend: B) -> Result<Self> {
        Self::new(Arc::new(backend))
    }

    /// Returns a reference to the underlying [`RadioBackend`].
    pub fn backend(&self) -> &Arc<B> {
        &self.backend
    }
}

impl<B: RadioBackend + 'static> Drop for RadioAir<B> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Close and drain the bounded RX channel BEFORE joining so a reader thread blocked in
        // `tx.blocking_send(...)` wakes immediately instead of deadlocking on shutdown.
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }
}

fn radio_frame_to_received(frame: justdrop_radio_proto::RadioFrame) -> Received {
    let mut bytes = frame.payload;
    // `owly-awdl` expects raw 802.11 MAC frames WITHOUT trailing 4-byte FCS.
    if frame.meta.flags.contains(FrameFlags::HAS_FCS) && bytes.len() > 4 {
        bytes.truncate(bytes.len() - 4);
    }
    let rssi = (frame.meta.rssi_dbm != 0).then_some(frame.meta.rssi_dbm);
    Received { bytes, rssi }
}

fn rx_pump_loop<B: RadioBackend>(
    backend: Arc<B>,
    tx: mpsc::Sender<io::Result<RxBatch>>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        match backend.recv_frame_timeout(RX_POLL_TIMEOUT) {
            Ok(Some(first)) => {
                let mut first = Some(radio_frame_to_received(first));
                // Drain already-queued frames (e.g. A-MPDU bursts) into one channel send to
                // reduce Tokio wakeups up to 32x with zero extra latency for single frames.
                let mut batch: Option<Vec<Received>> = None;
                let mut disconnected = false;
                for _ in 1..RX_BURST_MAX {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    match backend.try_recv_frame() {
                        Ok(Some(next)) => {
                            let v = batch.get_or_insert_with(|| {
                                let mut v = Vec::with_capacity(8);
                                if let Some(f) = first.take() {
                                    v.push(f);
                                }
                                v
                            });
                            v.push(radio_frame_to_received(next));
                        }
                        Ok(None) => break,
                        Err(RadioError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let item = match batch {
                    Some(v) => RxBatch::Many(v),
                    None => RxBatch::One(first.expect("first frame present")),
                };
                if tx.blocking_send(Ok(item)).is_err() {
                    break;
                }
                if disconnected {
                    let _ = tx.blocking_send(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "radio backend disconnected",
                    )));
                    break;
                }
            }
            Ok(None) => {}
            Err(RadioError::Disconnected) => {
                let _ = tx.blocking_send(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "radio backend disconnected",
                )));
                break;
            }
            Err(RadioError::NotRunning) => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                tracing::warn!("radio RX frame error: {err}");
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// Converts an `owly-awdl` [`Frame`] into RAL [`FrameMeta`] for transmission.
pub fn frame_to_ral_meta(
    frame: &Frame,
    channel: u16,
    bandwidth: justdrop_radio_proto::ChannelBandwidth,
) -> FrameMeta {
    let mut flags = FrameFlags::NONE;
    if frame.no_ack {
        flags |= FrameFlags::INJECT_NO_ACK;
    }
    if frame.is_action() {
        flags |= FrameFlags::AWDL_ACTION;
    }
    let rate_mbps = match frame.rate {
        TxRate::Legacy(half_mbps) => (u16::from(half_mbps) / 2).max(1),
        TxRate::Ht { mcs, sgi } => {
            flags |= FrameFlags::HT;
            if sgi {
                flags |= FrameFlags::SHORT_GI;
            }
            // Exact 1:1 1SS HT MCS 0..=7 rate hint (`7, 14, 21, 28, 35, 42, 49, 56` Mbps)
            // matching `rtw89_encode_rate` in `justdrop-radio-pcie`.
            (u16::from(mcs.min(7)) + 1) * 7
        }
    };

    FrameMeta {
        timestamp_us: 0,
        channel,
        bandwidth,
        rssi_dbm: 0,
        rate_mbps,
        flags,
        payload_len: frame.bytes.len() as u32,
        crc32: 0,
    }
}

impl<B: RadioBackend + 'static> Air for RadioAir<B> {
    async fn recv(&mut self) -> io::Result<Received> {
        if let Some(frame) = self.buffered.pop_front() {
            return Ok(frame);
        }
        match self.rx.recv().await {
            Some(Ok(RxBatch::One(frame))) => Ok(frame),
            Some(Ok(RxBatch::Many(mut frames))) => {
                let mut iter = frames.drain(..);
                let first = iter
                    .next()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "empty RX batch"))?;
                self.buffered.extend(iter);
                Ok(first)
            }
            Some(Err(err)) => Err(err),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "radio RX channel closed",
            )),
        }
    }

    fn send(&mut self, frame: Frame) -> std::result::Result<(), Frame> {
        let (channel, bandwidth) = self.backend.current_channel();
        let meta = frame_to_ral_meta(&frame, channel, bandwidth);
        match self.backend.send_frame(&meta, &frame.bytes) {
            Ok(()) => Ok(()),
            Err(RadioError::RingFull) => Err(frame),
            Err(err) => {
                tracing::warn!("radio TX dropped frame: {err}");
                Ok(())
            }
        }
    }
}

/// Default preferred unicast data PHY rate for AWDL nodes (HT MCS 7 with Short GI).
///
/// `owly-awdl`'s [`TxRate::for_peer`] automatically caps this to the peer's advertised
/// HT Capabilities TLV MCS/SGI support and falls back to [`TxRate::BASIC`] if the peer
/// does not advertise HT capabilities.
pub const DEFAULT_AWDL_TX_RATE: TxRate = TxRate::Ht { mcs: 7, sgi: true };

/// Default maximum 802.11 frame length in bytes (MAC header included) for A-MSDU TX.
///
/// Fits two full 1500-byte IPv6 TCP segments per 802.11 A-MSDU frame inside a single
/// 4096-byte PCIe/USB DMA slot while respecting the IEEE 802.11n 3839-byte A-MSDU limit.
pub const DEFAULT_AWDL_MAX_FRAME: usize = 3839;

/// Legacy (non-A-MSDU) maximum 802.11 frame length in bytes (`owly-awdl` default).
pub const LEGACY_AWDL_MAX_FRAME: usize = 2304;

/// Environment variable overriding [`AwdlNodeConfig::rate`] at runtime without rebuilding
/// (accepts [`TxRate::parse`] syntax: `6|9|12|18|24|36|48|54|mcs0..mcs15|mcs0-sgi..mcs15-sgi`).
pub const ENV_AWDL_RATE: &str = "JUSTDROP_AWDL_RATE";

/// Environment variable overriding [`AwdlNodeConfig::amsdu`] at runtime without rebuilding
/// (`0|false|off|no` disables A-MSDU and reverts `max_frame` to 2304; `1|true|on|yes` enables it).
pub const ENV_AWDL_AMSDU: &str = "JUSTDROP_AWDL_AMSDU";

/// Minimum valid raw 802.11 frame length accepted by [`ENV_AWDL_MAX_FRAME`].
pub const MIN_AWDL_MAX_FRAME: usize = 1536;

/// Environment variable overriding [`AwdlNodeConfig::max_frame`] at runtime without rebuilding
/// (clamped to `<= DEFAULT_AWDL_MAX_FRAME` = 3839 bytes so frames always fit inside a single
/// 4096-byte PCIe DMA slot minus the 48-byte `rtw89` TX descriptor).
pub const ENV_AWDL_MAX_FRAME: &str = "JUSTDROP_AWDL_MAX_FRAME";

/// Configuration for spawning a JustDrop AWDL node over a [`RadioBackend`].
#[derive(Debug, Clone)]
pub struct AwdlNodeConfig {
    /// Local AWDL MAC address (also derives the `fe80::/64` link-local IPv6 address).
    pub mac: MacAddr,
    /// Hostname announced in AWDL ARPA TLVs.
    pub hostname: String,
    /// Fixed AWDL social channel (e.g. 6, 44, or 149).
    pub channel: u8,
    /// Radio presence mode (`Fixed` for dedicated USB adapters, `Share` for shared radios).
    pub presence: Presence,
    /// Minimum RSSI threshold in dBm for admitting peers (`None` accepts any RSSI).
    pub rssi_threshold: Option<i8>,
    /// Preferred unicast data TX rate (capped per peer via [`TxRate::for_peer`]).
    pub rate: TxRate,
    /// Enables 802.11 A-MSDU aggregation for unicast data frames up to the peer's limit.
    pub amsdu: bool,
    /// Accepts incoming 802.11 ADDBA requests to enable RX A-MPDU aggregation from peers.
    pub accept_addba: bool,
    /// Largest raw 802.11 frame (MAC header included) accepted by the underlying radio.
    pub max_frame: usize,
}

impl AwdlNodeConfig {
    /// Creates a standard fixed-channel configuration (suitable for Tier 1 USB/PCIe adapters
    /// and MockRadio CI tests) with high-throughput HT MCS 7 + A-MSDU + RX A-MPDU defaults.
    pub fn fixed(mac: MacAddr, hostname: impl Into<String>, channel: u8) -> Self {
        Self {
            mac,
            hostname: hostname.into(),
            channel,
            presence: Presence::Fixed,
            rssi_threshold: None,
            rate: DEFAULT_AWDL_TX_RATE,
            amsdu: true,
            accept_addba: true,
            max_frame: DEFAULT_AWDL_MAX_FRAME,
        }
    }

    /// Applies runtime field-fallback environment overrides from [`ENV_AWDL_RATE`],
    /// [`ENV_AWDL_AMSDU`], and [`ENV_AWDL_MAX_FRAME`].
    ///
    /// Invalid values are logged and ignored so a misconfigured environment variable never
    /// prevents the AWDL dataplane from starting.
    pub fn with_env_overrides(self) -> Self {
        let rate = std::env::var(ENV_AWDL_RATE).ok();
        let amsdu = std::env::var(ENV_AWDL_AMSDU).ok();
        let max_frame = std::env::var(ENV_AWDL_MAX_FRAME).ok();
        self.apply_overrides(rate.as_deref(), amsdu.as_deref(), max_frame.as_deref())
    }

    /// Applies explicit string overrides (matching [`ENV_AWDL_RATE`], [`ENV_AWDL_AMSDU`], and
    /// [`ENV_AWDL_MAX_FRAME`] syntax).
    pub fn apply_overrides(
        mut self,
        rate: Option<&str>,
        amsdu: Option<&str>,
        max_frame: Option<&str>,
    ) -> Self {
        fn trim(v: Option<&str>) -> Option<&str> {
            v.map(str::trim).filter(|s| !s.is_empty())
        }

        if let Some(raw) = trim(rate) {
            match TxRate::parse(&raw.to_ascii_lowercase()) {
                Some(r) => {
                    tracing::info!(env = ENV_AWDL_RATE, rate = %r, "AWDL TX rate override");
                    self.rate = r;
                }
                None => tracing::warn!(env = ENV_AWDL_RATE, value = raw, "invalid rate override"),
            }
        }

        let mut explicit_max = false;
        if let Some(raw) = trim(max_frame) {
            match raw.parse::<usize>() {
                Ok(n) if n > DEFAULT_AWDL_MAX_FRAME => {
                    tracing::warn!(env = ENV_AWDL_MAX_FRAME, req = n, "clamping max_frame");
                    self.max_frame = DEFAULT_AWDL_MAX_FRAME;
                    explicit_max = true;
                }
                Ok(n) if n >= MIN_AWDL_MAX_FRAME => {
                    tracing::info!(env = ENV_AWDL_MAX_FRAME, max = n, "AWDL max_frame override");
                    self.max_frame = n;
                    explicit_max = true;
                }
                _ => tracing::warn!(env = ENV_AWDL_MAX_FRAME, value = raw, "invalid max_frame"),
            }
        }

        if let Some(raw) = trim(amsdu) {
            match raw.to_ascii_lowercase().as_str() {
                "0" | "false" | "off" | "no" => {
                    tracing::info!(env = ENV_AWDL_AMSDU, amsdu = false, "AWDL A-MSDU override");
                    self.amsdu = false;
                    if !explicit_max {
                        self.max_frame = LEGACY_AWDL_MAX_FRAME;
                    }
                }
                "1" | "true" | "on" | "yes" => {
                    tracing::info!(env = ENV_AWDL_AMSDU, amsdu = true, "AWDL A-MSDU override");
                    self.amsdu = true;
                }
                _ => tracing::warn!(env = ENV_AWDL_AMSDU, value = raw, "invalid A-MSDU override"),
            }
        }
        self
    }

    /// Converts to an [`owly_awdl::Config`].
    pub fn into_owly_config(self) -> Config {
        let mut cfg = Config::new(
            self.mac,
            &self.hostname,
            RadioConstraints {
                channel: Channel(self.channel),
                presence: self.presence,
            },
        );
        cfg.rssi_threshold = self.rssi_threshold;
        cfg.rate = self.rate;
        cfg.amsdu = self.amsdu;
        cfg.accept_addba = self.accept_addba;
        cfg.max_frame = self.max_frame;
        cfg
    }
}

/// Running AWDL node handle bound to a [`RadioAir`] and a [`Netif`].
pub struct AwdlNodeHandle {
    running: Running,
    peers: watch::Receiver<Vec<PeerInfo>>,
    local_mac: MacAddr,
}

impl AwdlNodeHandle {
    /// Spawns an `owly-awdl` node bridging `backend` (via [`RadioAir`]) and `netif`.
    pub fn spawn<B, N>(config: AwdlNodeConfig, backend: Arc<B>, netif: N) -> Result<Self>
    where
        B: RadioBackend + 'static,
        N: Netif + Send + 'static,
    {
        let local_mac = config.mac;
        let owly_cfg = config.into_owly_config();
        tracing::info!(
            channel = owly_cfg.radio.channel.0,
            rate = %owly_cfg.rate,
            amsdu = owly_cfg.amsdu,
            accept_addba = owly_cfg.accept_addba,
            max_frame = owly_cfg.max_frame,
            "spawning AWDL node"
        );
        let (peers_tx, peers_rx) = watch::channel(Vec::new());

        let running = driver::spawn(
            owly_cfg,
            move || {
                let air = RadioAir::new(backend).map_err(io::Error::other)?;
                Ok((air, netif))
            },
            peers_tx,
        )
        .map_err(|e| CoreError::AwdlError {
            reason: format!("failed to spawn AWDL driver: {e}"),
        })?;

        Ok(Self {
            running,
            peers: peers_rx,
            local_mac,
        })
    }

    /// Returns a watch receiver tracking active valid AWDL peers.
    pub fn peers(&self) -> watch::Receiver<Vec<PeerInfo>> {
        self.peers.clone()
    }

    /// Returns a watch receiver reporting fatal driver stop reasons, if any.
    pub fn failed(&self) -> watch::Receiver<Option<String>> {
        self.running.failed()
    }

    /// Returns this node's AWDL MAC address.
    pub fn local_mac(&self) -> MacAddr {
        self.local_mac
    }

    /// Returns this node's modified EUI-64 IPv6 link-local address (`fe80::/64`).
    pub fn local_ipv6(&self) -> Ipv6Addr {
        self.local_mac.link_local()
    }

    /// Stops the AWDL node and joins its background driver thread.
    pub fn stop(self) {
        self.running.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use justdrop_radio_proto::ChannelBandwidth;

    #[test]
    fn awdl_node_config_fixed_defaults_and_into_owly_config() {
        let mac = MacAddr([0x02, 0x4A, 0x44, 0x00, 0x00, 0x42]);
        let cfg = AwdlNodeConfig::fixed(mac, "JustDrop-Test", 149);
        assert_eq!(cfg.mac, mac);
        assert_eq!(cfg.hostname, "JustDrop-Test");
        assert_eq!((cfg.channel, cfg.presence), (149, Presence::Fixed));
        assert_eq!((cfg.rssi_threshold, cfg.amsdu), (None, true));
        assert_eq!((cfg.accept_addba, cfg.max_frame), (true, 3839));
        assert_eq!(cfg.rate, TxRate::Ht { mcs: 7, sgi: true });
        assert_eq!(cfg.rate, DEFAULT_AWDL_TX_RATE);
        assert_eq!(cfg.max_frame, DEFAULT_AWDL_MAX_FRAME);

        let o = cfg.into_owly_config();
        assert_eq!((o.addr, o.radio.channel), (mac, Channel(149)));
        assert_eq!(
            (o.radio.presence, o.rssi_threshold),
            (Presence::Fixed, None)
        );
        assert_eq!(
            (o.name.as_str(), o.rate),
            ("JustDrop-Test", DEFAULT_AWDL_TX_RATE)
        );
        assert_eq!((o.amsdu, o.accept_addba, o.max_frame), (true, true, 3839));

        let mut custom = AwdlNodeConfig::fixed(mac, "Custom-Node", 44);
        custom.rate = TxRate::Ht { mcs: 4, sgi: false };
        custom.amsdu = false;
        custom.accept_addba = false;
        custom.max_frame = 2304;
        custom.rssi_threshold = Some(-70);
        let c = custom.into_owly_config();
        assert_eq!(c.rate, TxRate::Ht { mcs: 4, sgi: false });
        assert_eq!((c.amsdu, c.accept_addba), (false, false));
        assert_eq!((c.max_frame, c.rssi_threshold), (2304, Some(-70)));
    }

    #[test]
    fn frame_to_ral_meta_encodes_exact_ht_mcs_0_to_7_and_legacy_rates() {
        let dst = MacAddr([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        let data = [0x88u8, 0x00, 0x00, 0x00, 0x01, 0x02];
        let to_meta = |b: &[u8], rate, no_ack, ch| {
            let f = Frame {
                bytes: b.to_vec(),
                to: dst,
                rate,
                no_ack,
            };
            frame_to_ral_meta(&f, ch, ChannelBandwidth::Mhz80)
        };

        for (mcs, mbps) in (0u8..8).map(|i| (i, (u16::from(i) + 1) * 7)) {
            for sgi in [false, true] {
                let rate = TxRate::Ht { mcs, sgi };
                let m = to_meta(&data, rate, false, 149);
                assert_eq!((m.rate_mbps, m.payload_len as usize), (mbps, data.len()));
                assert!(m.flags.contains(FrameFlags::HT));
                assert_eq!(m.flags.contains(FrameFlags::SHORT_GI), sgi);
                assert!(!m.flags.contains(FrameFlags::AWDL_ACTION));
                assert!(!m.flags.contains(FrameFlags::INJECT_NO_ACK));
            }
        }

        let clamped = to_meta(&data, TxRate::Ht { mcs: 15, sgi: true }, false, 149);
        assert_eq!(clamped.rate_mbps, 56);
        assert!(
            clamped
                .flags
                .contains(FrameFlags::HT | FrameFlags::SHORT_GI)
        );

        let legacy = [12u8, 18, 24, 36, 48, 72, 96, 108];
        for half in legacy {
            let m = to_meta(&data, TxRate::Legacy(half), true, 44);
            assert_eq!(m.rate_mbps, u16::from(half) / 2);
            assert!(!m.flags.contains(FrameFlags::HT) && !m.flags.contains(FrameFlags::SHORT_GI));
            assert!(m.flags.contains(FrameFlags::INJECT_NO_ACK));
        }

        let act = to_meta(&[0xD0, 0x00, 0x00, 0x00], TxRate::BASIC, true, 149);
        let act_flags = FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK;
        assert_eq!(act.rate_mbps, 12);
        assert!(act.flags.contains(act_flags));
    }

    #[test]
    fn awdl_node_config_field_fallback_overrides_parse_and_ignore_invalid_values() {
        let mac = MacAddr([0x02, 0x4A, 0x44, 0x00, 0x00, 0x55]);
        let base = || AwdlNodeConfig::fixed(mac, "T", 149);
        let (dr, dm) = (DEFAULT_AWDL_TX_RATE, DEFAULT_AWDL_MAX_FRAME);
        let ht = |mcs, sgi| TxRate::Ht { mcs, sgi };

        for (r, a, m, er, ea, em) in [
            (
                Some("12"),
                Some("0"),
                None,
                TxRate::BASIC,
                false,
                LEGACY_AWDL_MAX_FRAME,
            ),
            (Some(" mcs5 "), None, None, ht(5, false), true, dm),
            (
                Some("MCS7-SGI"),
                Some("false"),
                Some("3072"),
                ht(7, true),
                false,
                3072,
            ),
            (Some("bad"), Some("maybe"), Some("not-a-num"), dr, true, dm),
            (Some("bad"), Some("maybe"), Some("0"), dr, true, dm),
            (Some("bad"), Some("maybe"), Some("512"), dr, true, dm),
            (Some("bad"), Some("maybe"), Some("1535"), dr, true, dm),
        ] {
            let c = base().apply_overrides(r, a, m);
            assert_eq!((c.rate, c.amsdu, c.max_frame), (er, ea, em));
        }

        for big in ["3840", "4096", "8192", "999999"] {
            let mut b = base();
            b.max_frame = LEGACY_AWDL_MAX_FRAME;
            assert_eq!(b.apply_overrides(None, None, Some(big)).max_frame, dm);
        }
    }

    #[tokio::test]
    async fn radio_air_drains_bursts_and_drops_without_deadlock_when_channel_full() {
        use justdrop_radio_proto::{BlockAckConfig, RadioCapabilities, RadioFrame, RadioStats};
        use std::sync::atomic::AtomicUsize;

        struct BurstRadio(AtomicUsize);
        impl RadioBackend for BurstRadio {
            fn capabilities(&self) -> justdrop_radio_proto::Result<RadioCapabilities> {
                unimplemented!()
            }
            fn start(&self) -> justdrop_radio_proto::Result<()> {
                Ok(())
            }
            fn stop(&self) -> justdrop_radio_proto::Result<()> {
                Ok(())
            }
            fn is_running(&self) -> bool {
                true
            }
            fn set_channel(&self, _: u16, _: ChannelBandwidth) -> justdrop_radio_proto::Result<()> {
                Ok(())
            }
            fn current_channel(&self) -> (u16, ChannelBandwidth) {
                (149, ChannelBandwidth::Mhz80)
            }
            fn set_mac_address(&self, _: [u8; 6]) -> justdrop_radio_proto::Result<()> {
                Ok(())
            }
            fn mac_address(&self) -> [u8; 6] {
                [0; 6]
            }
            fn configure_block_ack(&self, _: BlockAckConfig) -> justdrop_radio_proto::Result<()> {
                Ok(())
            }
            fn send_frame(&self, _: &FrameMeta, _: &[u8]) -> justdrop_radio_proto::Result<()> {
                Ok(())
            }
            fn try_recv_frame(&self) -> justdrop_radio_proto::Result<Option<RadioFrame>> {
                let n = self.0.fetch_add(1, Ordering::Relaxed);
                Ok(Some(RadioFrame {
                    meta: FrameMeta {
                        flags: FrameFlags::HAS_FCS,
                        rssi_dbm: -45,
                        ..Default::default()
                    },
                    payload: vec![(n & 0xFF) as u8, 1, 2, 3, 0xAA, 0xBB, 0xCC, 0xDD],
                }))
            }
            fn recv_frame_timeout(
                &self,
                _: Duration,
            ) -> justdrop_radio_proto::Result<Option<RadioFrame>> {
                self.try_recv_frame()
            }
            fn stats(&self) -> justdrop_radio_proto::Result<RadioStats> {
                unimplemented!()
            }
        }

        let mut air = RadioAir::from_backend(BurstRadio(AtomicUsize::new(0))).unwrap();
        // Verify burst FIFO ordering and FCS stripping.
        for expected in 0u8..40 {
            let rx = air.recv().await.unwrap();
            assert_eq!(rx.bytes, vec![expected, 1, 2, 3]);
            assert_eq!(rx.rssi, Some(-45));
        }
        // Let the producer fill the bounded channel, then verify Drop completes promptly (no deadlock).
        tokio::time::sleep(Duration::from_millis(20)).await;
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || drop(air)),
        )
        .await
        .expect("RadioAir::drop must not deadlock on full RX channel")
        .unwrap();
    }
}
