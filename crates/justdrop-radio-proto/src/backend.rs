//! Unified [`RadioBackend`] trait and IPC client/bridge implementations over RAL control + SPSC rings.

use crate::control::{
    error_to_response, validate_unicast_mac, BlockAckConfig, ChannelBandwidth, ControlClient,
    ControlEvent, ControlRequest, ControlResponse, ControlServer, RadioCapabilities, RadioStats,
};
use crate::error::{RadioError, Result};
use crate::frame::{FrameMeta, RadioFrame, MAX_FRAME_PAYLOAD_LEN};
use crate::ring::{encoded_record_len, DuplexRingEndpoint, RingConsumer, RingProducer};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default soft high-water mark (in encoded ring bytes) enforced by [`IpcRadioClient::send_frame`]
/// on the TX SPSC ring (`48 KiB` ≈ 30 full 1540-byte frames ≈ half an AWDL slot).
///
/// Bounding the SHM TX ring backlog ensures backpressure from a busy radio backend propagates
/// immediately up to `owly-awdl`'s AWDL-16 slot scheduler (`Driver::transmit` / `flush_retries`)
/// instead of buffering hundreds of stale frames into a 4 MiB ring.
pub const DEFAULT_MAX_TX_QUEUED_BYTES: usize = 48 * 1024;

/// Number of TX frames forwarded between interleaved RX servicing passes in
/// [`IpcRadioServer::pump_data`], preventing bulk TX bursts from starving incoming TCP ACKs.
pub const TX_RX_INTERLEAVE_STRIDE: usize = 8;

/// Hardware-agnostic wireless radio interface consumed by `justdrop-core` (AWDL engine).
///
/// Implemented both by [`IpcRadioClient`] (talking to isolated USB/PCIe radio processes over
/// Named Pipe + 4+4 MiB SPSC rings) and by [`crate::mock::MockRadio`] (pure in-memory air
/// simulation for hardware-free CI).
pub trait RadioBackend: Send + Sync {
    /// Returns static and dynamic capabilities of this radio backend.
    fn capabilities(&self) -> Result<RadioCapabilities>;

    /// Transitions the radio to active TX/RX mode.
    fn start(&self) -> Result<()>;

    /// Halts active TX/RX and places the radio in idle mode.
    fn stop(&self) -> Result<()>;

    /// Returns `true` if the radio is currently active.
    fn is_running(&self) -> bool;

    /// Tunes the radio to an IEEE 802.11 channel and bandwidth (e.g., ch 6, 44, or 149).
    fn set_channel(&self, channel: u16, bandwidth: ChannelBandwidth) -> Result<()>;

    /// Returns the currently configured `(channel, bandwidth)`.
    fn current_channel(&self) -> (u16, ChannelBandwidth);

    /// Sets the local station MAC address.
    fn set_mac_address(&self, mac: [u8; 6]) -> Result<()>;

    /// Returns the current station MAC address.
    fn mac_address(&self) -> [u8; 6];

    /// Configures or removes an 802.11 Block Ack aggregation session.
    fn configure_block_ack(&self, config: BlockAckConfig) -> Result<()>;

    /// Transmits a raw 802.11 frame with the supplied metadata.
    fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()>;

    /// Attempts to dequeue the next received raw 802.11 frame without blocking.
    fn try_recv_frame(&self) -> Result<Option<RadioFrame>>;

    /// Waits up to `timeout` for the next received raw 802.11 frame.
    fn recv_frame_timeout(&self, timeout: Duration) -> Result<Option<RadioFrame>>;

    /// Returns cumulative radio and ring-buffer telemetry counters.
    fn stats(&self) -> Result<RadioStats>;
}

/// [`RadioBackend`] client bridging a [`ControlClient`] (Named Pipe / duplex IPC) and
/// a pair of SPSC shared-memory rings (TX producer + RX consumer).
pub struct IpcRadioClient<C: ControlClient> {
    control: C,
    tx: Mutex<RingProducer>,
    rx: Mutex<RingConsumer>,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    mac: Mutex<[u8; 6]>,
    max_tx_queued_bytes: AtomicUsize,
}

impl<C: ControlClient> IpcRadioClient<C> {
    /// Connects an IPC radio client using an established control channel and duplex SPSC rings.
    ///
    /// Probes initial capabilities immediately to synchronize the local MAC address.
    pub fn connect(control: C, rings: DuplexRingEndpoint) -> Result<Self> {
        let caps = control.probe_capabilities()?;
        Ok(Self {
            control,
            tx: Mutex::new(rings.tx),
            rx: Mutex::new(rings.rx),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac: Mutex::new(caps.mac_address),
            max_tx_queued_bytes: AtomicUsize::new(DEFAULT_MAX_TX_QUEUED_BYTES),
        })
    }

    /// Creates an IPC radio client without issuing an initial `ProbeCapabilities` RPC.
    pub fn from_parts(
        control: C,
        tx: RingProducer,
        rx: RingConsumer,
        initial_mac: [u8; 6],
    ) -> Self {
        Self {
            control,
            tx: Mutex::new(tx),
            rx: Mutex::new(rx),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac: Mutex::new(initial_mac),
            max_tx_queued_bytes: AtomicUsize::new(DEFAULT_MAX_TX_QUEUED_BYTES),
        }
    }

    /// Sets the soft TX queue high-water mark (in encoded ring bytes) enforced by
    /// [`RadioBackend::send_frame`].
    ///
    /// When queued unread bytes in the TX SPSC ring would exceed this cap, `send_frame`
    /// returns [`RadioError::RingFull`] so upstream flow control (e.g. `owly-awdl` AWDL-16
    /// slot gating) engages promptly. Passing `0` disables the soft cap (falling back to the
    /// underlying SPSC ring capacity).
    pub fn set_max_tx_queued_bytes(&self, max_bytes: usize) {
        self.max_tx_queued_bytes.store(max_bytes, Ordering::Relaxed);
    }

    /// Returns the currently configured TX queue high-water mark in encoded ring bytes.
    pub fn max_tx_queued_bytes(&self) -> usize {
        self.max_tx_queued_bytes.load(Ordering::Relaxed)
    }

    /// Returns the number of unread encoded bytes currently sitting in the TX SPSC ring.
    pub fn tx_queued_bytes(&self) -> usize {
        self.tx
            .lock()
            .map(|tx| tx.available_read_bytes())
            .unwrap_or(0)
    }

    /// Returns the number of unread frames currently sitting in the TX SPSC ring.
    pub fn tx_pending_frames(&self) -> u64 {
        self.tx.lock().map(|tx| tx.pending_frames()).unwrap_or(0)
    }

    /// Sends a control-plane liveness heartbeat to the remote radio process.
    pub fn heartbeat(&self, seq: u64, timestamp_us: u64) -> Result<(u64, u64)> {
        self.control.heartbeat(seq, timestamp_us)
    }

    /// Polls for any unsolicited [`ControlEvent`] emitted by the radio backend.
    pub fn try_recv_event(&self) -> Result<Option<ControlEvent>> {
        self.control.try_recv_event()
    }
}

impl<C: ControlClient> RadioBackend for IpcRadioClient<C> {
    fn capabilities(&self) -> Result<RadioCapabilities> {
        self.control.probe_capabilities()
    }

    fn start(&self) -> Result<()> {
        self.control.start_radio()?;
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        self.control.stop_radio()?;
        self.running.store(false, Ordering::Release);
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    fn set_channel(&self, channel: u16, bandwidth: ChannelBandwidth) -> Result<()> {
        self.control.set_channel(channel, bandwidth)?;
        self.channel.store(channel, Ordering::Release);
        self.bandwidth
            .store(bandwidth.to_wire_byte(), Ordering::Release);
        Ok(())
    }

    fn current_channel(&self) -> (u16, ChannelBandwidth) {
        let ch = self.channel.load(Ordering::Acquire);
        let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        (ch, bw)
    }

    fn set_mac_address(&self, mac: [u8; 6]) -> Result<()> {
        validate_unicast_mac(mac)?;
        self.control.set_mac_address(mac)?;
        if let Ok(mut guard) = self.mac.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn mac_address(&self) -> [u8; 6] {
        self.mac.lock().map(|g| *g).unwrap_or([0u8; 6])
    }

    fn configure_block_ack(&self, config: BlockAckConfig) -> Result<()> {
        self.control.configure_block_ack(config)
    }

    fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()> {
        if !self.is_running() {
            return Err(RadioError::NotRunning);
        }
        if payload.len() > MAX_FRAME_PAYLOAD_LEN {
            return Err(RadioError::FrameTooLarge {
                len: payload.len(),
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        let mut tx = self.tx.lock().map_err(|_| RadioError::Disconnected)?;
        let max_queued = self.max_tx_queued_bytes.load(Ordering::Relaxed);
        if max_queued > 0 {
            let unread = tx.available_read_bytes();
            let record_len = encoded_record_len(payload.len());
            if unread > 0 && unread.saturating_add(record_len) > max_queued {
                return Err(RadioError::RingFull);
            }
        }
        tx.try_push(meta, payload)
    }

    fn try_recv_frame(&self) -> Result<Option<RadioFrame>> {
        let mut rx = self.rx.lock().map_err(|_| RadioError::Disconnected)?;
        rx.try_pop()
    }

    fn recv_frame_timeout(&self, timeout: Duration) -> Result<Option<RadioFrame>> {
        let mut rx = self.rx.lock().map_err(|_| RadioError::Disconnected)?;
        rx.wait_pop(timeout)
    }

    fn stats(&self) -> Result<RadioStats> {
        let mut stats = self.control.get_stats()?;
        if let Ok(tx) = self.tx.lock() {
            let tx_stats = tx.stats();
            stats.tx_ring_overruns = stats.tx_ring_overruns.max(tx_stats.overrun_count);
            stats.tx_drops = stats.tx_drops.max(tx_stats.drop_count);
        }
        if let Ok(rx) = self.rx.lock() {
            let rx_stats = rx.stats();
            stats.rx_ring_overruns = stats.rx_ring_overruns.max(rx_stats.overrun_count);
        }
        Ok(stats)
    }
}

/// Dispatches a single [`ControlRequest`] against any [`RadioBackend`] implementation.
pub fn dispatch_control_request<B: RadioBackend>(
    backend: &B,
    request: ControlRequest,
    server_epoch: Instant,
) -> ControlResponse {
    match request {
        ControlRequest::ProbeCapabilities => match backend.capabilities() {
            Ok(caps) => ControlResponse::Capabilities(caps),
            Err(err) => error_to_response(&err),
        },
        ControlRequest::SetChannel { channel, bandwidth } => {
            match backend.set_channel(channel, bandwidth) {
                Ok(()) => ControlResponse::Ack,
                Err(err) => error_to_response(&err),
            }
        }
        ControlRequest::SetMacAddress(mac) => match backend.set_mac_address(mac) {
            Ok(()) => ControlResponse::Ack,
            Err(err) => error_to_response(&err),
        },
        ControlRequest::ConfigureBlockAck(cfg) => match backend.configure_block_ack(cfg) {
            Ok(()) => ControlResponse::Ack,
            Err(err) => error_to_response(&err),
        },
        ControlRequest::StartRadio => match backend.start() {
            Ok(()) => ControlResponse::Ack,
            Err(err) => error_to_response(&err),
        },
        ControlRequest::StopRadio => match backend.stop() {
            Ok(()) => ControlResponse::Ack,
            Err(err) => error_to_response(&err),
        },
        ControlRequest::GetStats => match backend.stats() {
            Ok(stats) => ControlResponse::Stats(stats),
            Err(err) => error_to_response(&err),
        },
        ControlRequest::Heartbeat { seq, .. } => ControlResponse::HeartbeatAck {
            seq,
            server_timestamp_us: server_epoch.elapsed().as_micros() as u64,
        },
    }
}

/// Server-side adapter exposing any [`RadioBackend`] over a [`ControlServer`] + duplex SPSC rings.
///
/// Useful both for real backend daemons (`justdrop-radio-usb`, `justdrop-radio-pcie`) and
/// end-to-end IPC loopback tests.
pub struct IpcRadioServer<S: ControlServer, B: RadioBackend> {
    control: S,
    backend: B,
    rings: DuplexRingEndpoint,
    epoch: Instant,
    /// One-frame FIFO hold slot preserving a popped TX frame whenever `backend.send_frame`
    /// returns [`RadioError::RingFull`], so frames are never dropped under backpressure.
    pending_tx: Option<(FrameMeta, Vec<u8>)>,
}

impl<S: ControlServer, B: RadioBackend> IpcRadioServer<S, B> {
    /// Creates a new IPC radio server bridging `control` and `rings` to `backend`.
    pub fn new(control: S, rings: DuplexRingEndpoint, backend: B) -> Self {
        Self {
            control,
            backend,
            rings,
            epoch: Instant::now(),
            pending_tx: None,
        }
    }

    /// Returns a reference to the underlying backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns `true` if a previously popped TX frame is parked awaiting backend TX ring space.
    pub fn has_pending_tx(&self) -> bool {
        self.pending_tx.is_some()
    }

    /// Processes at most one pending control request within `timeout`.
    ///
    /// Returns `Ok(true)` if a request was handled, `Ok(false)` on timeout, or `Err(Disconnected)`.
    pub fn poll_control(&self, timeout: Duration) -> Result<bool> {
        let Some((id, req)) = self.control.recv_request_timeout(timeout)? else {
            return Ok(false);
        };
        let resp = dispatch_control_request(&self.backend, req, self.epoch);
        self.control.send_response(id, resp)?;
        Ok(true)
    }

    fn drain_rx(&mut self, max_frames: usize) -> Result<usize> {
        let mut rx_count = 0usize;
        while rx_count < max_frames {
            let Some(frame) = self.backend.try_recv_frame()? else {
                break;
            };
            match self.rings.tx.try_push(&frame.meta, &frame.payload) {
                Ok(()) => rx_count += 1,
                Err(RadioError::RingFull) => break,
                Err(err) => return Err(err),
            }
        }
        Ok(rx_count)
    }

    /// Pumps pending frames in both directions between the SPSC rings and the underlying backend.
    ///
    /// - Preserves strict FIFO TX delivery with zero frame loss on [`RadioError::RingFull`]:
    ///   if the backend's TX ring is full, the popped frame is retained in `pending_tx`, the
    ///   TX batch stops cleanly, and `pending_tx` is retried first on the next pump.
    /// - Interleaves RX servicing every [`TX_RX_INTERLEAVE_STRIDE`] TX frames (as well as at the
    ///   end of the pump) so incoming peer TCP ACKs are never starved behind a full TX burst.
    ///
    /// Returns `(tx_forwarded, rx_forwarded)`.
    pub fn pump_data(&mut self, max_batch: usize) -> Result<(usize, usize)> {
        let mut tx_count = 0usize;
        let mut rx_count = 0usize;
        let mut tx_since_rx = 0usize;

        while tx_count < max_batch {
            let (meta, payload) = if let Some(pending) = self.pending_tx.take() {
                pending
            } else {
                let Some(frame) = self.rings.rx.try_pop()? else {
                    break;
                };
                (frame.meta, frame.payload)
            };

            match self.backend.send_frame(&meta, &payload) {
                Ok(()) => {
                    tx_count += 1;
                    tx_since_rx += 1;
                    if tx_since_rx >= TX_RX_INTERLEAVE_STRIDE && rx_count < max_batch {
                        rx_count += self.drain_rx(max_batch - rx_count)?;
                        tx_since_rx = 0;
                    }
                }
                Err(RadioError::RingFull) => {
                    self.pending_tx = Some((meta, payload));
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        if rx_count < max_batch {
            rx_count += self.drain_rx(max_batch - rx_count)?;
        }

        Ok((tx_count, rx_count))
    }
}
