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
        TxRate::Legacy(half_mbps) => (half_mbps as u16 / 2).max(1),
        TxRate::Ht { mcs, sgi } => {
            flags |= FrameFlags::HT;
            if sgi {
                flags |= FrameFlags::SHORT_GI;
            }
            // Approximate 20 MHz HT rate in Mbps for telemetry/radio hinting.
            (u16::from(mcs) + 1).saturating_mul(7)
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
}

impl AwdlNodeConfig {
    /// Creates a standard fixed-channel configuration (suitable for Tier 1 USB adapters
    /// and MockRadio CI tests).
    pub fn fixed(mac: MacAddr, hostname: impl Into<String>, channel: u8) -> Self {
        Self {
            mac,
            hostname: hostname.into(),
            channel,
            presence: Presence::Fixed,
            rssi_threshold: Some(-75),
        }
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
