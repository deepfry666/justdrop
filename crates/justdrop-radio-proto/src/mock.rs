//! Pure in-memory simulated air medium ([`MockAirMedium`]) and virtual radio ([`MockRadio`]).
//!
//! Enables hardware-free end-to-end AWDL + AirDrop testing in CI with multi-channel isolation
//! (e.g., AWDL social channels 6, 44, and 149), 802.11 broadcast/unicast MAC filtering,
//! configurable propagation latency, deterministic packet-loss injection, and full telemetry.

use crate::backend::RadioBackend;
use crate::control::{
    validate_unicast_mac, BackendKind, Band, BlockAckConfig, ChannelBandwidth, RadioCapabilities,
    RadioStats,
};
use crate::error::{RadioError, Result};
use crate::frame::{FrameMeta, RadioFrame, MAX_FRAME_PAYLOAD_LEN};
use crate::ring::{RingConsumer, RingProducer, ShmRegion, DEFAULT_RING_CAPACITY};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Standard IEEE 802.11 broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];

/// Standard Apple AWDL BSSID (`00:25:00:ff:94:73`).
pub const AWDL_BSSID: [u8; 6] = [0x00, 0x25, 0x00, 0xFF, 0x94, 0x73];

/// Default channels advertised by [`MockRadio`] (includes AWDL social channels 6, 44, 149).
pub const MOCK_SUPPORTED_CHANNELS: &[u16] = &[1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165];

/// Configuration for [`MockAirMedium`].
#[derive(Debug, Clone)]
pub struct MockAirConfig {
    /// Simulated one-way air propagation delay (zero for instant delivery).
    pub latency: Duration,
    /// Probability in `0.0..=1.0` that a frame delivery to a peer is dropped.
    pub packet_loss_rate: f64,
    /// Deterministic PRNG seed for reproducible packet-loss simulation in CI.
    pub seed: u64,
    /// Simulated RSSI reported on received frames (in dBm, e.g. `-42`).
    pub default_rssi_dbm: i8,
    /// Default PHY data rate (Mbps) populated if TX metadata left `rate_mbps == 0`.
    pub default_rate_mbps: u16,
    /// Per-node SPSC RX ring capacity in bytes (must be a power of two >= 1024).
    pub ring_capacity: usize,
    /// When `true` (default), frames >= 10 bytes are filtered by IEEE 802.11 Addr1 (`bytes[4..10]`).
    pub unicast_filtering: bool,
}

impl Default for MockAirConfig {
    fn default() -> Self {
        Self {
            latency: Duration::ZERO,
            packet_loss_rate: 0.0,
            seed: 0x4A55_5354_4452_4F50, // "JUSTDROP"
            default_rssi_dbm: -42,
            default_rate_mbps: 433,
            ring_capacity: DEFAULT_RING_CAPACITY,
            unicast_filtering: true,
        }
    }
}

impl MockAirConfig {
    /// Lightweight configuration using 64 KiB per-node rings for fast unit tests.
    pub fn compact() -> Self {
        Self {
            ring_capacity: 64 * 1024,
            ..Self::default()
        }
    }
}

struct DelayedFrame {
    deliver_at: Instant,
    meta: FrameMeta,
    payload: Vec<u8>,
}

struct MockNodeState {
    id: u64,
    name: String,
    running: AtomicBool,
    promiscuous: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    mac: Mutex<[u8; 6]>,
    started_at: Mutex<Option<Instant>>,
    block_acks: Mutex<Vec<BlockAckConfig>>,
    rx_producer: Mutex<RingProducer>,
    delayed_rx: Mutex<VecDeque<DelayedFrame>>,
    tx_frames: AtomicU64,
    tx_bytes: AtomicU64,
    tx_drops: AtomicU64,
    rx_drops: AtomicU64,
    channel_switches: AtomicU64,
}

impl MockNodeState {
    fn current_bandwidth(&self) -> ChannelBandwidth {
        ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80)
    }

    fn flush_due_delayed(&self) {
        let now = Instant::now();
        let Ok(mut queue) = self.delayed_rx.lock() else {
            return;
        };
        let Ok(mut prod) = self.rx_producer.lock() else {
            return;
        };
        while let Some(front) = queue.front() {
            if front.deliver_at > now {
                break;
            }
            let Some(frame) = queue.pop_front() else {
                break;
            };
            if prod.try_push(&frame.meta, &frame.payload).is_err() {
                self.rx_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn next_delayed_deadline(&self) -> Option<Instant> {
        self.delayed_rx
            .lock()
            .ok()
            .and_then(|q| q.front().map(|f| f.deliver_at))
    }
}

struct AirRuntime {
    latency: Duration,
    packet_loss_rate: f64,
    prng_state: u64,
    default_rssi_dbm: i8,
    default_rate_mbps: u16,
    unicast_filtering: bool,
}

impl AirRuntime {
    fn should_drop(&mut self) -> bool {
        if self.packet_loss_rate <= 0.0 {
            return false;
        }
        if self.packet_loss_rate >= 1.0 {
            return true;
        }
        // Deterministic xorshift64* PRNG (zero external dependency).
        let mut x = self.prng_state;
        if x == 0 {
            x = 0x9E37_79B9_7F4A_7C15;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.prng_state = x;
        let sample = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let unit = (sample >> 11) as f64 * (1.0 / ((1u64 << 53) as f64));
        unit < self.packet_loss_rate
    }
}

/// Shared simulated RF air medium connecting 2 or more [`MockRadio`] virtual nodes.
pub struct MockAirMedium {
    ring_capacity: usize,
    next_node_id: AtomicU64,
    total_air_frames: AtomicU64,
    epoch: Instant,
    runtime: Mutex<AirRuntime>,
    nodes: Mutex<Vec<Arc<MockNodeState>>>,
}

impl MockAirMedium {
    /// Creates a new simulated RF medium with the provided [`MockAirConfig`].
    pub fn new(config: MockAirConfig) -> Arc<Self> {
        let clamped_loss = config.packet_loss_rate.clamp(0.0, 1.0);
        Arc::new(Self {
            ring_capacity: config.ring_capacity,
            next_node_id: AtomicU64::new(1),
            total_air_frames: AtomicU64::new(0),
            epoch: Instant::now(),
            runtime: Mutex::new(AirRuntime {
                latency: config.latency,
                packet_loss_rate: clamped_loss,
                prng_state: config.seed,
                default_rssi_dbm: config.default_rssi_dbm,
                default_rate_mbps: config.default_rate_mbps,
                unicast_filtering: config.unicast_filtering,
            }),
            nodes: Mutex::new(Vec::new()),
        })
    }

    /// Creates a medium with [`MockAirConfig::default()`] (4 MiB rings, zero latency, zero loss).
    pub fn default_medium() -> Arc<Self> {
        Self::new(MockAirConfig::default())
    }

    /// Convenience helper creating a medium and two attached loopback [`MockRadio`] nodes
    /// (`node-a` and `node-b`), both tuned to AWDL channel 149 (80 MHz).
    pub fn pair() -> Result<(MockRadio, MockRadio)> {
        Self::pair_with_config(MockAirConfig::default())
    }

    /// Convenience helper creating a pair of attached [`MockRadio`] nodes with custom configuration.
    pub fn pair_with_config(config: MockAirConfig) -> Result<(MockRadio, MockRadio)> {
        let medium = Self::new(config);
        let a = medium.attach_node("node-a", [0x02, 0x00, 0x00, 0x00, 0x00, 0x01])?;
        let b = medium.attach_node("node-b", [0x02, 0x00, 0x00, 0x00, 0x00, 0x02])?;
        Ok((a, b))
    }

    /// Attaches a new virtual [`MockRadio`] node to this air medium.
    pub fn attach_node(
        self: &Arc<Self>,
        name: impl Into<String>,
        mac: [u8; 6],
    ) -> Result<MockRadio> {
        validate_unicast_mac(mac)?;
        let (rx_producer, rx_consumer) = ShmRegion::create_in_memory(self.ring_capacity)?.split();
        let id = self.next_node_id.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(MockNodeState {
            id,
            name: name.into(),
            running: AtomicBool::new(false),
            promiscuous: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac: Mutex::new(mac),
            started_at: Mutex::new(None),
            block_acks: Mutex::new(Vec::new()),
            rx_producer: Mutex::new(rx_producer),
            delayed_rx: Mutex::new(VecDeque::new()),
            tx_frames: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
            rx_drops: AtomicU64::new(0),
            channel_switches: AtomicU64::new(0),
        });

        if let Ok(mut nodes) = self.nodes.lock() {
            nodes.push(Arc::clone(&state));
        }

        Ok(MockRadio {
            medium: Arc::clone(self),
            state,
            rx_consumer: Mutex::new(rx_consumer),
        })
    }

    /// Updates the simulated packet-loss probability (`0.0..=1.0`) at runtime.
    pub fn set_packet_loss_rate(&self, rate: f64) {
        if let Ok(mut rt) = self.runtime.lock() {
            rt.packet_loss_rate = rate.clamp(0.0, 1.0);
        }
    }

    /// Updates the simulated one-way air propagation delay at runtime.
    pub fn set_latency(&self, latency: Duration) {
        if let Ok(mut rt) = self.runtime.lock() {
            rt.latency = latency;
        }
    }

    /// Returns the number of currently attached virtual radio nodes.
    pub fn node_count(&self) -> usize {
        self.nodes.lock().map(|n| n.len()).unwrap_or(0)
    }

    /// Returns the total number of frames transmitted onto this simulated medium.
    pub fn total_air_frames(&self) -> u64 {
        self.total_air_frames.load(Ordering::Relaxed)
    }

    fn detach_node(&self, id: u64) {
        if let Ok(mut nodes) = self.nodes.lock() {
            nodes.retain(|n| n.id != id);
        }
    }

    fn transmit_from(
        &self,
        sender: &MockNodeState,
        meta: &FrameMeta,
        payload: &[u8],
    ) -> Result<()> {
        if payload.len() > MAX_FRAME_PAYLOAD_LEN {
            return Err(RadioError::FrameTooLarge {
                len: payload.len(),
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }

        let tx_channel = if meta.channel != 0 {
            meta.channel
        } else {
            sender.channel.load(Ordering::Acquire)
        };
        let tx_bw = sender.current_bandwidth();

        sender.tx_frames.fetch_add(1, Ordering::Relaxed);
        sender
            .tx_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        self.total_air_frames.fetch_add(1, Ordering::Relaxed);

        let peers: Vec<Arc<MockNodeState>> = self
            .nodes
            .lock()
            .map(|list| list.clone())
            .unwrap_or_default();

        let (latency, default_rssi, default_rate, unicast_filtering) = {
            let rt = self.runtime.lock().map_err(|_| RadioError::Disconnected)?;
            (
                rt.latency,
                rt.default_rssi_dbm,
                rt.default_rate_mbps,
                rt.unicast_filtering,
            )
        };

        let dst_mac = if unicast_filtering && payload.len() >= 10 {
            Some([
                payload[4], payload[5], payload[6], payload[7], payload[8], payload[9],
            ])
        } else {
            None
        };

        let mut rx_meta = *meta;
        rx_meta.channel = tx_channel;
        rx_meta.bandwidth = tx_bw;
        rx_meta.payload_len = payload.len() as u32;
        if rx_meta.timestamp_us == 0 {
            rx_meta.timestamp_us = self.epoch.elapsed().as_micros() as u64;
        }
        if rx_meta.rssi_dbm == 0 {
            rx_meta.rssi_dbm = default_rssi;
        }
        if rx_meta.rate_mbps == 0 {
            rx_meta.rate_mbps = default_rate;
        }

        for peer in peers {
            if peer.id == sender.id {
                continue;
            }
            if !peer.running.load(Ordering::Acquire) {
                continue;
            }
            if peer.channel.load(Ordering::Acquire) != tx_channel {
                continue;
            }

            if let Some(dst) = dst_mac {
                let is_group = (dst[0] & 0x01) != 0; // covers broadcast (ff:ff:ff:ff:ff:ff) & multicast
                if !is_group && !peer.promiscuous.load(Ordering::Acquire) {
                    let peer_mac = peer.mac.lock().map(|m| *m).unwrap_or([0u8; 6]);
                    if dst != peer_mac {
                        continue;
                    }
                }
            }

            let dropped = self
                .runtime
                .lock()
                .map(|mut rt| rt.should_drop())
                .unwrap_or(false);
            if dropped {
                peer.rx_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            if latency.is_zero() {
                if let Ok(mut prod) = peer.rx_producer.lock() {
                    if prod.try_push(&rx_meta, payload).is_err() {
                        peer.rx_drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
            } else if let Ok(mut queue) = peer.delayed_rx.lock() {
                queue.push_back(DelayedFrame {
                    deliver_at: Instant::now() + latency,
                    meta: rx_meta,
                    payload: payload.to_vec(),
                });
            }
        }

        Ok(())
    }
}

/// Virtual radio endpoint attached to a [`MockAirMedium`] and backed by a real SPSC RX ring.
pub struct MockRadio {
    medium: Arc<MockAirMedium>,
    state: Arc<MockNodeState>,
    rx_consumer: Mutex<RingConsumer>,
}

impl MockRadio {
    /// Returns the human-readable node name assigned at attachment.
    pub fn name(&self) -> &str {
        &self.state.name
    }

    /// Enables or disables promiscuous/monitor mode (receives unicast frames addressed to other MACs on the same channel).
    pub fn set_promiscuous(&self, enabled: bool) {
        self.state.promiscuous.store(enabled, Ordering::Release);
    }

    /// Returns a snapshot of configured Block Ack sessions on this mock radio.
    pub fn block_ack_sessions(&self) -> Vec<BlockAckConfig> {
        self.state
            .block_acks
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default()
    }
}

impl Drop for MockRadio {
    fn drop(&mut self) {
        self.state.running.store(false, Ordering::Release);
        self.medium.detach_node(self.state.id);
    }
}

impl RadioBackend for MockRadio {
    fn capabilities(&self) -> Result<RadioCapabilities> {
        Ok(RadioCapabilities {
            chip_name: format!("MockRadio({})", self.state.name),
            backend_kind: BackendKind::Mock,
            driver_version: env!("CARGO_PKG_VERSION").to_string(),
            supported_bands: vec![Band::Band2_4Ghz, Band::Band5Ghz],
            supported_channels: MOCK_SUPPORTED_CHANNELS.to_vec(),
            supported_bandwidths: vec![
                ChannelBandwidth::Mhz20,
                ChannelBandwidth::Mhz40,
                ChannelBandwidth::Mhz80,
            ],
            supports_ht: true,
            supports_vht: true,
            supports_he: true,
            max_ampdu_len: 65_535,
            max_frame_size: MAX_FRAME_PAYLOAD_LEN as u32,
            tx_ring_capacity: self.medium.ring_capacity as u32,
            rx_ring_capacity: self.medium.ring_capacity as u32,
            mac_address: self.mac_address(),
        })
    }

    fn start(&self) -> Result<()> {
        if self
            .state
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(RadioError::AlreadyRunning);
        }
        if let Ok(mut guard) = self.state.started_at.lock() {
            *guard = Some(Instant::now());
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        if self
            .state
            .running
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(RadioError::NotRunning);
        }
        if let Ok(mut guard) = self.state.started_at.lock() {
            *guard = None;
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.state.running.load(Ordering::Acquire)
    }

    fn set_channel(&self, channel: u16, bandwidth: ChannelBandwidth) -> Result<()> {
        if !MOCK_SUPPORTED_CHANNELS.contains(&channel) {
            return Err(RadioError::InvalidChannel { channel, bandwidth });
        }
        if channel <= 14 && bandwidth == ChannelBandwidth::Mhz80 {
            return Err(RadioError::InvalidChannel { channel, bandwidth });
        }

        let prev_ch = self.state.channel.swap(channel, Ordering::AcqRel);
        let prev_bw = self
            .state
            .bandwidth
            .swap(bandwidth.to_wire_byte(), Ordering::AcqRel);
        if prev_ch != channel || prev_bw != bandwidth.to_wire_byte() {
            self.state.channel_switches.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn current_channel(&self) -> (u16, ChannelBandwidth) {
        (
            self.state.channel.load(Ordering::Acquire),
            self.state.current_bandwidth(),
        )
    }

    fn set_mac_address(&self, mac: [u8; 6]) -> Result<()> {
        validate_unicast_mac(mac)?;
        if let Ok(mut guard) = self.state.mac.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn mac_address(&self) -> [u8; 6] {
        self.state.mac.lock().map(|g| *g).unwrap_or([0u8; 6])
    }

    fn configure_block_ack(&self, config: BlockAckConfig) -> Result<()> {
        if config.tid > 15 {
            return Err(RadioError::InvalidHeader(format!(
                "invalid 802.11 TID {} (must be 0..=15)",
                config.tid
            )));
        }
        if let Ok(mut sessions) = self.state.block_acks.lock() {
            sessions.retain(|s| {
                !(s.peer_mac == config.peer_mac
                    && s.tid == config.tid
                    && s.direction == config.direction)
            });
            if config.enabled {
                sessions.push(config);
            }
        }
        Ok(())
    }

    fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()> {
        if !self.is_running() {
            self.state.tx_drops.fetch_add(1, Ordering::Relaxed);
            return Err(RadioError::NotRunning);
        }
        self.medium.transmit_from(&self.state, meta, payload)
    }

    fn try_recv_frame(&self) -> Result<Option<RadioFrame>> {
        self.state.flush_due_delayed();
        let mut rx = self
            .rx_consumer
            .lock()
            .map_err(|_| RadioError::Disconnected)?;
        rx.try_pop()
    }

    fn recv_frame_timeout(&self, timeout: Duration) -> Result<Option<RadioFrame>> {
        let deadline = Instant::now() + timeout;
        loop {
            self.state.flush_due_delayed();
            {
                let mut rx = self
                    .rx_consumer
                    .lock()
                    .map_err(|_| RadioError::Disconnected)?;
                if let Some(frame) = rx.try_pop()? {
                    return Ok(Some(frame));
                }
            }

            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }

            let remaining = deadline.saturating_duration_since(now);
            if let Some(next_delayed) = self.state.next_delayed_deadline() {
                let until_delayed = next_delayed.saturating_duration_since(now);
                let sleep_for = remaining.min(until_delayed);
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for.min(Duration::from_millis(2)));
                }
            } else {
                let mut rx = self
                    .rx_consumer
                    .lock()
                    .map_err(|_| RadioError::Disconnected)?;
                if let Some(frame) = rx.wait_pop(remaining.min(Duration::from_millis(5)))? {
                    return Ok(Some(frame));
                }
            }
        }
    }

    fn stats(&self) -> Result<RadioStats> {
        self.state.flush_due_delayed();
        let rx_ring = self
            .rx_consumer
            .lock()
            .map(|c| c.stats())
            .unwrap_or_default();
        let uptime_ms = self
            .state
            .started_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);

        Ok(RadioStats {
            tx_frames: self.state.tx_frames.load(Ordering::Relaxed),
            rx_frames: rx_ring.popped_frames,
            tx_bytes: self.state.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: rx_ring.popped_bytes,
            tx_drops: self.state.tx_drops.load(Ordering::Relaxed),
            rx_drops: self.state.rx_drops.load(Ordering::Relaxed),
            tx_ring_overruns: 0,
            rx_ring_overruns: rx_ring.overrun_count,
            channel_switches: self.state.channel_switches.load(Ordering::Relaxed),
            uptime_ms,
        })
    }
}

/// Builds a minimal IEEE 802.11 MAC frame (24-byte MAC header + `body`) for testing AWDL/data frames.
///
/// Layout:
/// - `0..2`:   Frame Control (LE)
/// - `2..4`:   Duration/ID (0)
/// - `4..10`:  Addr1 (Destination / Receiver MAC)
/// - `10..16`: Addr2 (Source / Transmitter MAC)
/// - `16..22`: Addr3 (BSSID, e.g. [`AWDL_BSSID`])
/// - `22..24`: Sequence Control (0)
/// - `24..`:   Frame body
pub fn build_dot11_frame(
    frame_control: u16,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    bssid: [u8; 6],
    body: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(24 + body.len());
    frame.extend_from_slice(&frame_control.to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(body);
    frame
}
