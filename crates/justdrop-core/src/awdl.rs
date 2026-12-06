//! AWDL radio bridge adapting [`justdrop_radio_proto::RadioBackend`] to `owly-awdl`'s
//! [`owly_awdl::driver::Air`] trait.
//!
//! Works transparently with both [`justdrop_radio_proto::IpcRadioClient`] (real USB/PCIe
//! out-of-process radio backends) and [`justdrop_radio_proto::MockRadio`] (hardware-free CI).

use crate::error::{CoreError, Result};
use justdrop_radio_proto::{FrameFlags, FrameMeta, RadioBackend, RadioError};
use owly_awdl::driver::{self, Air, Netif, Received, Running};
use owly_awdl::{Channel, Config, Frame, MacAddr, PeerInfo, Presence, RadioConstraints, TxRate};
use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

const RX_POLL_TIMEOUT: Duration = Duration::from_millis(15);
const RX_CHANNEL_CAPACITY: usize = 512;

/// Adapter bridging any [`RadioBackend`] to [`owly_awdl::driver::Air`].
///
/// A dedicated OS reader thread polls [`RadioBackend::recv_frame_timeout`] and
/// forwards frames into an async [`mpsc::Receiver`], ensuring [`Air::recv`] is
/// strictly cancel-safe when raced against `owly-awdl`'s high-frequency timers.
pub struct RadioAir<B: RadioBackend + 'static> {
    backend: Arc<B>,
    rx: mpsc::Receiver<io::Result<Received>>,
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
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }
}

fn rx_pump_loop<B: RadioBackend>(
    backend: Arc<B>,
    tx: mpsc::Sender<io::Result<Received>>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        match backend.recv_frame_timeout(RX_POLL_TIMEOUT) {
            Ok(Some(frame)) => {
                let mut bytes = frame.payload;
                // `owly-awdl` expects raw 802.11 MAC frames WITHOUT trailing 4-byte FCS.
                if frame.meta.flags.contains(FrameFlags::HAS_FCS) && bytes.len() > 4 {
                    bytes.truncate(bytes.len() - 4);
                }
                let rssi = (frame.meta.rssi_dbm != 0).then_some(frame.meta.rssi_dbm);
                if tx.blocking_send(Ok(Received { bytes, rssi })).is_err() {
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
        self.rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "radio RX channel closed"))?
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
    /// Largest raw 802.11 frame (MAC header included) accepted by the underlying radio.
    pub max_frame: usize,
}

impl AwdlNodeConfig {
    /// Creates a standard fixed-channel configuration (suitable for Tier 1 USB/PCIe adapters
    /// and MockRadio CI tests) with high-throughput HT MCS 7 + A-MSDU defaults.
    pub fn fixed(mac: MacAddr, hostname: impl Into<String>, channel: u8) -> Self {
        Self {
            mac,
            hostname: hostname.into(),
            channel,
            presence: Presence::Fixed,
            rssi_threshold: None,
            rate: DEFAULT_AWDL_TX_RATE,
            amsdu: true,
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
        if let Some(raw_rate) = rate.map(str::trim).filter(|s| !s.is_empty()) {
            let normalized = raw_rate.to_ascii_lowercase();
            match TxRate::parse(&normalized) {
                Some(parsed) => {
                    tracing::info!(
                        env = ENV_AWDL_RATE,
                        rate = %parsed,
                        "applying AWDL TX rate override"
                    );
                    self.rate = parsed;
                }
                None => {
                    tracing::warn!(
                        env = ENV_AWDL_RATE,
                        value = raw_rate,
                        "ignoring invalid AWDL TX rate override (expected e.g. 12, mcs5, mcs7, mcs7-sgi)"
                    );
                }
            }
        }

        let mut explicit_max_frame = false;
        if let Some(raw_max) = max_frame.map(str::trim).filter(|s| !s.is_empty()) {
            match raw_max.parse::<usize>() {
                Ok(n) if n > DEFAULT_AWDL_MAX_FRAME => {
                    tracing::warn!(
                        env = ENV_AWDL_MAX_FRAME,
                        requested = n,
                        clamped = DEFAULT_AWDL_MAX_FRAME,
                        "clamping AWDL max_frame override to safe radio DMA/A-MSDU ceiling"
                    );
                    self.max_frame = DEFAULT_AWDL_MAX_FRAME;
                    explicit_max_frame = true;
                }
                Ok(n) if n >= MIN_AWDL_MAX_FRAME => {
                    tracing::info!(
                        env = ENV_AWDL_MAX_FRAME,
                        max_frame = n,
                        "applying AWDL max_frame override"
                    );
                    self.max_frame = n;
                    explicit_max_frame = true;
                }
                _ => {
                    tracing::warn!(
                        env = ENV_AWDL_MAX_FRAME,
                        value = raw_max,
                        min = MIN_AWDL_MAX_FRAME,
                        max = DEFAULT_AWDL_MAX_FRAME,
                        "ignoring invalid AWDL max_frame override (expected integer >= 1536)"
                    );
                }
            }
        }

        if let Some(raw_amsdu) = amsdu.map(str::trim).filter(|s| !s.is_empty()) {
            match raw_amsdu.to_ascii_lowercase().as_str() {
                "0" | "false" | "off" | "no" => {
                    tracing::info!(
                        env = ENV_AWDL_AMSDU,
                        amsdu = false,
                        "disabling AWDL A-MSDU via override"
                    );
                    self.amsdu = false;
                    if !explicit_max_frame {
                        self.max_frame = LEGACY_AWDL_MAX_FRAME;
                    }
                }
                "1" | "true" | "on" | "yes" => {
                    tracing::info!(
                        env = ENV_AWDL_AMSDU,
                        amsdu = true,
                        "enabling AWDL A-MSDU via override"
                    );
                    self.amsdu = true;
                }
                _ => {
                    tracing::warn!(
                        env = ENV_AWDL_AMSDU,
                        value = raw_amsdu,
                        "ignoring invalid AWDL A-MSDU override (expected 0/1/true/false)"
                    );
                }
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
        assert_eq!(cfg.channel, 149);
        assert_eq!(cfg.presence, Presence::Fixed);
        assert_eq!(cfg.rssi_threshold, None);
        assert_eq!(cfg.rate, TxRate::Ht { mcs: 7, sgi: true });
        assert_eq!(cfg.rate, DEFAULT_AWDL_TX_RATE);
        assert!(cfg.amsdu);
        assert_eq!(cfg.max_frame, 3839);
        assert_eq!(cfg.max_frame, DEFAULT_AWDL_MAX_FRAME);

        let owly = cfg.into_owly_config();
        assert_eq!(owly.addr, mac);
        assert_eq!(owly.name, "JustDrop-Test");
        assert_eq!(owly.radio.channel, Channel(149));
        assert_eq!(owly.radio.presence, Presence::Fixed);
        assert_eq!(owly.rssi_threshold, None);
        assert_eq!(owly.rate, TxRate::Ht { mcs: 7, sgi: true });
        assert!(owly.amsdu);
        assert_eq!(owly.max_frame, 3839);

        // Verify custom overrides also propagate faithfully into owly_awdl::Config.
        let mut custom = AwdlNodeConfig::fixed(mac, "Custom-Node", 44);
        custom.rate = TxRate::Ht { mcs: 4, sgi: false };
        custom.amsdu = false;
        custom.max_frame = 2304;
        custom.rssi_threshold = Some(-70);
        let owly_custom = custom.into_owly_config();
        assert_eq!(owly_custom.rate, TxRate::Ht { mcs: 4, sgi: false });
        assert!(!owly_custom.amsdu);
        assert_eq!(owly_custom.max_frame, 2304);
        assert_eq!(owly_custom.rssi_threshold, Some(-70));
    }

    #[test]
    fn frame_to_ral_meta_encodes_exact_ht_mcs_0_to_7_and_legacy_rates() {
        let dst = MacAddr([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
        // QoS Data frame control (0x0088 LE)
        let data_bytes = vec![0x88, 0x00, 0x00, 0x00, 0x01, 0x02];

        // Exact 1:1 HT 1SS MCS 0..=7 Mbps table: 7, 14, 21, 28, 35, 42, 49, 56.
        let expected_ht_mbps: [u16; 8] = [7, 14, 21, 28, 35, 42, 49, 56];
        for (mcs, &expected_mbps) in expected_ht_mbps.iter().enumerate() {
            for sgi in [false, true] {
                let frame = Frame {
                    bytes: data_bytes.clone(),
                    to: dst,
                    rate: TxRate::Ht {
                        mcs: mcs as u8,
                        sgi,
                    },
                    no_ack: false,
                };
                let meta = frame_to_ral_meta(&frame, 149, ChannelBandwidth::Mhz80);
                assert_eq!(meta.rate_mbps, expected_mbps, "HT MCS {mcs} sgi={sgi}");
                assert!(meta.flags.contains(FrameFlags::HT));
                assert_eq!(meta.flags.contains(FrameFlags::SHORT_GI), sgi);
                assert!(!meta.flags.contains(FrameFlags::AWDL_ACTION));
                assert!(!meta.flags.contains(FrameFlags::INJECT_NO_ACK));
                assert_eq!(meta.payload_len as usize, data_bytes.len());
            }
        }

        // MCS > 7 clamps cleanly to 1SS MCS 7 (56 Mbps).
        let clamped_frame = Frame {
            bytes: data_bytes.clone(),
            to: dst,
            rate: TxRate::Ht { mcs: 15, sgi: true },
            no_ack: false,
        };
        let clamped_meta = frame_to_ral_meta(&clamped_frame, 149, ChannelBandwidth::Mhz80);
        assert_eq!(clamped_meta.rate_mbps, 56);
        assert!(clamped_meta.flags.contains(FrameFlags::HT));
        assert!(clamped_meta.flags.contains(FrameFlags::SHORT_GI));

        // Exact Legacy OFDM half-Mbps -> Mbps mapping.
        for (half_mbps, expected_mbps) in [
            (12u8, 6u16),
            (18, 9),
            (24, 12),
            (36, 18),
            (48, 24),
            (72, 36),
            (96, 48),
            (108, 54),
        ] {
            let frame = Frame {
                bytes: data_bytes.clone(),
                to: dst,
                rate: TxRate::Legacy(half_mbps),
                no_ack: true,
            };
            let meta = frame_to_ral_meta(&frame, 44, ChannelBandwidth::Mhz80);
            assert_eq!(meta.rate_mbps, expected_mbps, "Legacy({half_mbps})");
            assert!(!meta.flags.contains(FrameFlags::HT));
            assert!(!meta.flags.contains(FrameFlags::SHORT_GI));
            assert!(meta.flags.contains(FrameFlags::INJECT_NO_ACK));
        }

        // Management Action frame (0x00D0 LE) sets AWDL_ACTION flag.
        let action_frame = Frame {
            bytes: vec![0xD0, 0x00, 0x00, 0x00],
            to: dst,
            rate: TxRate::BASIC,
            no_ack: true,
        };
        let action_meta = frame_to_ral_meta(&action_frame, 149, ChannelBandwidth::Mhz80);
        assert_eq!(action_meta.rate_mbps, 12);
        assert!(action_meta.flags.contains(FrameFlags::AWDL_ACTION));
        assert!(action_meta.flags.contains(FrameFlags::INJECT_NO_ACK));
    }

    #[test]
    fn awdl_node_config_field_fallback_overrides_parse_and_ignore_invalid_values() {
        let mac = MacAddr([0x02, 0x4A, 0x44, 0x00, 0x00, 0x55]);

        // Full legacy fallback: JUSTDROP_AWDL_RATE=12 JUSTDROP_AWDL_AMSDU=0
        let legacy = AwdlNodeConfig::fixed(mac, "Fallback", 149).apply_overrides(
            Some("12"),
            Some("0"),
            None,
        );
        assert_eq!(legacy.rate, TxRate::BASIC);
        assert!(!legacy.amsdu);
        assert_eq!(legacy.max_frame, LEGACY_AWDL_MAX_FRAME);

        // Conservative HT MCS5 without SGI, keeping A-MSDU enabled.
        let mcs5 =
            AwdlNodeConfig::fixed(mac, "MidRate", 149).apply_overrides(Some(" mcs5 "), None, None);
        assert_eq!(mcs5.rate, TxRate::Ht { mcs: 5, sgi: false });
        assert!(mcs5.amsdu);
        assert_eq!(mcs5.max_frame, DEFAULT_AWDL_MAX_FRAME);

        // Explicit rate + amsdu + max_frame (case-insensitive).
        let custom = AwdlNodeConfig::fixed(mac, "Custom", 149).apply_overrides(
            Some("MCS7-SGI"),
            Some("false"),
            Some("3072"),
        );
        assert_eq!(custom.rate, TxRate::Ht { mcs: 7, sgi: true });
        assert!(!custom.amsdu);
        assert_eq!(custom.max_frame, 3072);

        // Oversized max_frame values (> 3839) are clamped cleanly to DEFAULT_AWDL_MAX_FRAME so
        // frames never exceed the PCIe radio's 4096-byte DMA slot payload ceiling (4048B).
        for oversized in ["3840", "4096", "8192", "999999"] {
            let mut base = AwdlNodeConfig::fixed(mac, "Clamp", 149);
            base.max_frame = LEGACY_AWDL_MAX_FRAME;
            let clamped = base.apply_overrides(None, None, Some(oversized));
            assert_eq!(
                clamped.max_frame, DEFAULT_AWDL_MAX_FRAME,
                "max_frame={oversized} must clamp to {DEFAULT_AWDL_MAX_FRAME}"
            );
        }

        // Invalid or too-small values are ignored safely without panicking or corrupting defaults.
        for bad_max in ["not-a-num", "0", "512", "1535"] {
            let invalid = AwdlNodeConfig::fixed(mac, "Safe", 149).apply_overrides(
                Some("not-a-rate"),
                Some("maybe"),
                Some(bad_max),
            );
            assert_eq!(invalid.rate, DEFAULT_AWDL_TX_RATE);
            assert!(invalid.amsdu);
            assert_eq!(invalid.max_frame, DEFAULT_AWDL_MAX_FRAME);
        }
    }
}
