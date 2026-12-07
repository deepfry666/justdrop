//! Unified [`RadioBackend`] trait and IPC client/bridge implementations over RAL control + SPSC rings.

use crate::control::{
    error_to_response, validate_unicast_mac, BlockAckConfig, ChannelBandwidth, ControlClient,
    ControlEvent, ControlRequest, ControlResponse, ControlServer, RadioCapabilities, RadioStats,
};
use crate::error::{RadioError, Result};
use crate::frame::{FrameFlags, FrameMeta, RadioFrame, MAX_FRAME_PAYLOAD_LEN};
use crate::ring::{encoded_record_len, DuplexRingEndpoint, RingConsumer, RingProducer};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default soft high-water mark (in encoded ring bytes) enforced by [`IpcRadioClient::send_frame`]
/// on the TX SPSC ring for data frames (`192 KiB`, sized to keep high-rate VHT80/A-MPDU pipelines
/// saturated without triggering `owly-awdl` retry stalls). Time-critical AWDL Action frames
/// ([`FrameFlags::AWDL_ACTION`], e.g. PSF/MIF sync frames) bypass this soft cap.
pub const DEFAULT_MAX_TX_QUEUED_BYTES: usize = 192 * 1024;

/// Maximum encoded bytes held in [`IpcRadioServer`]'s server-side FIFO hold queue while scanning
/// past backpressured BE data frames to deliver priority `AWDL_ACTION` frames to CH8.
pub const MAX_PENDING_DATA_BYTES: usize = 256 * 1024;

/// Maximum number of frames held in [`IpcRadioServer`]'s server-side FIFO hold queue.
const MAX_PENDING_DATA_FRAMES: usize = 512;

/// Number of TX frames forwarded between interleaved RX servicing passes in
/// [`IpcRadioServer::pump_data`], preventing bulk TX bursts from starving incoming TCP ACKs.
pub const TX_RX_INTERLEAVE_STRIDE: usize = 16;

/// Maximum consecutive non-Action data frames coalesced into one [`RadioBackend::send_frames_batch`].
const MAX_TX_BATCH_FRAMES: usize = 32;

#[inline]
fn is_priority_action_frame(meta: &FrameMeta) -> bool {
    meta.flags.contains(FrameFlags::AWDL_ACTION)
}

/// Hardware-agnostic wireless radio interface consumed by `justdrop-core` (AWDL engine).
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
    /// Transmits a batch of raw 802.11 frames in strict FIFO order.
    ///
    /// Returns `Ok(frames.len())` on full acceptance, or `Err((sent_so_far, err))` on partial stop.
    fn send_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, RadioError)> {
        for (idx, (meta, payload)) in frames.iter().enumerate() {
            if let Err(err) = self.send_frame(meta, payload) {
                return Err((idx, err));
            }
        }
        Ok(frames.len())
    }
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
        Ok(Self::from_parts(
            control,
            rings.tx,
            rings.rx,
            caps.mac_address,
        ))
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

    /// Sets the soft TX queue high-water mark in encoded ring bytes (`0` disables the soft cap).
    pub fn set_max_tx_queued_bytes(&self, max_bytes: usize) {
        self.max_tx_queued_bytes.store(max_bytes, Ordering::Relaxed);
    }

    /// Returns the currently configured TX queue high-water mark in encoded ring bytes.
    pub fn max_tx_queued_bytes(&self) -> usize {
        self.max_tx_queued_bytes.load(Ordering::Relaxed)
    }

    /// Returns the number of unread encoded bytes currently sitting in the TX SPSC ring.
    pub fn tx_queued_bytes(&self) -> usize {
        self.tx.lock().map_or(0, |tx| tx.available_read_bytes())
    }

    /// Returns the number of unread frames currently sitting in the TX SPSC ring.
    pub fn tx_pending_frames(&self) -> u64 {
        self.tx.lock().map_or(0, |tx| tx.pending_frames())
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
        // Priority AWDL Action frames (CH8) bypass data HWM and BE backpressure.
        if !is_priority_action_frame(meta) {
            if tx.is_backpressured() {
                return Err(RadioError::RingFull);
            }
            let cap = self.max_tx_queued_bytes.load(Ordering::Relaxed);
            let unread = tx.available_read_bytes();
            if cap > 0
                && unread > 0
                && unread.saturating_add(encoded_record_len(payload.len())) > cap
            {
                return Err(RadioError::RingFull);
            }
        }
        tx.try_push(meta, payload)
    }

    fn try_recv_frame(&self) -> Result<Option<RadioFrame>> {
        self.rx
            .lock()
            .map_err(|_| RadioError::Disconnected)?
            .try_pop()
    }

    fn recv_frame_timeout(&self, timeout: Duration) -> Result<Option<RadioFrame>> {
        self.rx
            .lock()
            .map_err(|_| RadioError::Disconnected)?
            .wait_pop(timeout)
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

/// Dispatches a single [`ControlRequest`] against any [`RadioBackend`] implementation,
/// returning both the wire [`ControlResponse`] and whether the backend reported a fatal
/// hardware disconnect ([`RadioError::Disconnected`]).
pub(crate) fn dispatch_control_request_checked<B: RadioBackend>(
    backend: &B,
    request: ControlRequest,
    server_epoch: Instant,
) -> (ControlResponse, bool) {
    let mut disconnected = false;
    let mut map_err = |e: RadioError| {
        if matches!(e, RadioError::Disconnected) {
            disconnected = true;
        }
        error_to_response(&e)
    };
    let resp = match request {
        ControlRequest::ProbeCapabilities => backend
            .capabilities()
            .map_or_else(&mut map_err, ControlResponse::Capabilities),
        ControlRequest::SetChannel { channel, bandwidth } => backend
            .set_channel(channel, bandwidth)
            .map_or_else(&mut map_err, |()| ControlResponse::Ack),
        ControlRequest::SetMacAddress(mac) => backend
            .set_mac_address(mac)
            .map_or_else(&mut map_err, |()| ControlResponse::Ack),
        ControlRequest::ConfigureBlockAck(cfg) => backend
            .configure_block_ack(cfg)
            .map_or_else(&mut map_err, |()| ControlResponse::Ack),
        ControlRequest::StartRadio => backend
            .start()
            .map_or_else(&mut map_err, |()| ControlResponse::Ack),
        ControlRequest::StopRadio => backend
            .stop()
            .map_or_else(&mut map_err, |()| ControlResponse::Ack),
        ControlRequest::GetStats => backend
            .stats()
            .map_or_else(&mut map_err, ControlResponse::Stats),
        ControlRequest::Heartbeat { seq, .. } => ControlResponse::HeartbeatAck {
            seq,
            server_timestamp_us: server_epoch.elapsed().as_micros() as u64,
        },
    };
    (resp, disconnected)
}

/// Dispatches a single [`ControlRequest`] against any [`RadioBackend`] implementation.
pub fn dispatch_control_request<B: RadioBackend>(
    backend: &B,
    request: ControlRequest,
    server_epoch: Instant,
) -> ControlResponse {
    dispatch_control_request_checked(backend, request, server_epoch).0
}

#[derive(Default)]
struct PumpState {
    max_batch: usize,
    tx_count: usize,
    rx_count: usize,
    tx_since_rx: usize,
    data_blocked: bool,
    action_blocked: bool,
}

impl PumpState {
    fn batch_cap(&self) -> usize {
        let rem = (self.max_batch - self.tx_count).min(MAX_TX_BATCH_FRAMES);
        let rx_rem = TX_RX_INTERLEAVE_STRIDE
            .saturating_sub(self.tx_since_rx)
            .max(1);
        if self.rx_count < self.max_batch {
            rem.min(rx_rem)
        } else {
            rem
        }
    }
}

/// Server-side adapter exposing any [`RadioBackend`] over a [`ControlServer`] + duplex SPSC rings.
pub struct IpcRadioServer<S: ControlServer, B: RadioBackend> {
    control: S,
    backend: B,
    rings: DuplexRingEndpoint,
    epoch: Instant,
    /// Strict-FIFO hold queue preserving popped data frames whenever the backend returns `RingFull`.
    pending_data_tx: VecDeque<(FrameMeta, Vec<u8>)>,
    pending_data_bytes: usize,
    /// One-frame fallback slot if the priority action/mgmt ring itself returns `RingFull`.
    pending_action_tx: Option<(FrameMeta, Vec<u8>)>,
    /// Flat reusable payload buffer + `(meta, start, end)` spans for zero-alloc batched SHM pops.
    tx_scratch: Vec<u8>,
    tx_batch_spans: Vec<(FrameMeta, usize, usize)>,
}

impl<S: ControlServer, B: RadioBackend> IpcRadioServer<S, B> {
    /// Creates a new IPC radio server bridging `control` and `rings` to `backend`.
    pub fn new(control: S, rings: DuplexRingEndpoint, backend: B) -> Self {
        Self {
            control,
            backend,
            rings,
            epoch: Instant::now(),
            pending_data_tx: VecDeque::new(),
            pending_data_bytes: 0,
            pending_action_tx: None,
            tx_scratch: Vec::new(),
            tx_batch_spans: Vec::with_capacity(MAX_TX_BATCH_FRAMES),
        }
    }

    /// Returns a reference to the underlying backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Returns `true` if at least one previously popped TX frame is parked awaiting backend TX space.
    pub fn has_pending_tx(&self) -> bool {
        !self.pending_data_tx.is_empty() || self.pending_action_tx.is_some()
    }

    /// Waits up to `timeout` for unread TX frames to arrive in the host-to-radio SHM ring.
    pub fn wait_for_tx(&self, timeout: Duration) -> bool {
        self.rings.rx.wait_for_data(timeout)
    }

    /// Emits an unsolicited [`ControlEvent`] over the control channel.
    pub fn send_event(&self, event: ControlEvent) -> Result<()> {
        self.control.send_event(event)
    }

    /// Processes at most one pending control request within `timeout`.
    pub fn poll_control(&self, timeout: Duration) -> Result<bool> {
        let Some((id, req)) = self.control.recv_request_timeout(timeout)? else {
            return Ok(false);
        };
        let resp = dispatch_control_request(&self.backend, req, self.epoch);
        self.control.send_response(id, resp)?;
        Ok(true)
    }

    /// Processes at most one pending control request within `timeout` and reports whether
    /// the underlying radio backend returned [`RadioError::Disconnected`] while handling it.
    pub(crate) fn poll_control_checked(&self, timeout: Duration) -> Result<(bool, bool)> {
        let Some((id, req)) = self.control.recv_request_timeout(timeout)? else {
            return Ok((false, false));
        };
        let (resp, hw_disconnected) =
            dispatch_control_request_checked(&self.backend, req, self.epoch);
        self.control.send_response(id, resp)?;
        Ok((true, hw_disconnected))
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

    fn record_tx(&mut self, st: &mut PumpState, sent: usize) -> Result<()> {
        st.tx_count += sent;
        st.tx_since_rx += sent;
        if st.tx_since_rx >= TX_RX_INTERLEAVE_STRIDE && st.rx_count < st.max_batch {
            st.rx_count += self.drain_rx(st.max_batch - st.rx_count)?;
            st.tx_since_rx = 0;
        }
        Ok(())
    }

    fn push_pending_data(&mut self, meta: FrameMeta, payload: Vec<u8>) {
        let rec = encoded_record_len(payload.len());
        self.pending_data_bytes = self.pending_data_bytes.saturating_add(rec);
        self.pending_data_tx.push_back((meta, payload));
        self.rings.rx.set_backpressure(true);
    }

    fn peek_ring_or_resync(&mut self) -> Result<Option<FrameMeta>> {
        if let Some(meta) = self.rings.rx.peek_meta()? {
            return Ok(Some(meta));
        }
        if self.rings.rx.has_pending() {
            let _ = self.rings.rx.try_pop_into(&mut self.tx_scratch)?;
        }
        Ok(None)
    }

    fn send_ring_action(&mut self, st: &mut PumpState) -> Result<bool> {
        let Some(meta) = self.rings.rx.try_pop_into(&mut self.tx_scratch)? else {
            return Ok(false);
        };
        match self.backend.send_frame(&meta, &self.tx_scratch) {
            Ok(()) => self.record_tx(st, 1).map(|()| true),
            Err(RadioError::RingFull) => {
                self.pending_action_tx = Some((meta, self.tx_scratch.clone()));
                st.action_blocked = true;
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    fn apply_batch_result(
        &mut self,
        st: &mut PumpState,
        count: usize,
        res: std::result::Result<usize, (usize, RadioError)>,
        from_pending: bool,
    ) -> Result<()> {
        let sent = match &res {
            Ok(n) | Err((n, _)) => (*n).min(count),
        };
        let is_ring_full = matches!(res, Err((_, RadioError::RingFull)));
        let is_other_err = res.is_err() && !is_ring_full;
        if from_pending {
            let pop_n = if is_other_err && sent < count {
                sent + 1
            } else {
                sent
            };
            for _ in 0..pop_n {
                if let Some((_, p)) = self.pending_data_tx.pop_front() {
                    let rec = encoded_record_len(p.len());
                    self.pending_data_bytes = self.pending_data_bytes.saturating_sub(rec);
                }
            }
            if self.pending_data_tx.is_empty() {
                self.rings.rx.set_backpressure(false);
            }
        } else if is_ring_full || is_other_err {
            let start_idx = if is_ring_full { sent } else { sent + 1 };
            for i in start_idx..count {
                let (m, s, e) = self.tx_batch_spans[i];
                self.push_pending_data(m, self.tx_scratch[s..e].to_vec());
            }
        }
        self.record_tx(st, sent)?;
        match res {
            Ok(_) => Ok(()),
            Err((_, RadioError::RingFull)) => {
                st.data_blocked = true;
                Ok(())
            }
            Err((_, e)) => Err(e),
        }
    }

    /// Pumps pending frames in both directions between the SPSC rings and the underlying backend.
    ///
    /// Coalesces consecutive non-Action data frames (up to 32/batch) into
    /// [`RadioBackend::send_frames_batch`] via a flat reusable scratch buffer while preserving
    /// strict FIFO ordering on `RingFull`, immediate `AWDL_ACTION` bypass ahead of blocked data,
    /// and RX interleaving every [`TX_RX_INTERLEAVE_STRIDE`] TX frames.
    pub fn pump_data(&mut self, max_batch: usize) -> Result<(usize, usize)> {
        let mut st = PumpState {
            max_batch,
            ..Default::default()
        };
        let empty = FrameMeta::new(0, ChannelBandwidth::Mhz20);

        if st.tx_count < max_batch {
            if let Some((meta, payload)) = self.pending_action_tx.take() {
                match self.backend.send_frame(&meta, &payload) {
                    Ok(()) => self.record_tx(&mut st, 1)?,
                    Err(RadioError::RingFull) => {
                        self.pending_action_tx = Some((meta, payload));
                        st.action_blocked = true;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        while st.tx_count < max_batch && !st.action_blocked {
            match self.rings.rx.peek_meta()? {
                Some(m) if is_priority_action_frame(&m) && self.send_ring_action(&mut st)? => {}
                _ => break,
            }
        }

        while st.tx_count < max_batch {
            if !st.data_blocked {
                let cap = st.batch_cap();
                if !self.pending_data_tx.is_empty() {
                    let take = self.pending_data_tx.len().min(cap);
                    let mut refs = [(empty, &[][..]); MAX_TX_BATCH_FRAMES];
                    for (slot, (m, p)) in
                        refs.iter_mut().zip(self.pending_data_tx.iter().take(take))
                    {
                        *slot = (*m, p.as_slice());
                    }
                    let res = self.backend.send_frames_batch(&refs[..take]);
                    self.apply_batch_result(&mut st, take, res, true)?;
                    continue;
                }

                self.rings.rx.set_backpressure(false);
                let Some(head) = self.peek_ring_or_resync()? else {
                    break;
                };
                if is_priority_action_frame(&head) {
                    if st.action_blocked || !self.send_ring_action(&mut st)? {
                        break;
                    }
                    continue;
                }

                self.tx_scratch.clear();
                self.tx_batch_spans.clear();
                let mut pop_err = None;
                while self.tx_batch_spans.len() < cap {
                    match self.rings.rx.peek_meta()? {
                        Some(m) if !is_priority_action_frame(&m) => {}
                        _ => break,
                    }
                    let start = self.tx_scratch.len();
                    match self.rings.rx.try_pop_append(&mut self.tx_scratch) {
                        Ok(Some(m)) => self.tx_batch_spans.push((m, start, self.tx_scratch.len())),
                        Ok(None) => break,
                        Err(e) => {
                            pop_err = Some(e);
                            break;
                        }
                    }
                }

                let count = self.tx_batch_spans.len();
                if count > 0 {
                    let mut refs = [(empty, &[][..]); MAX_TX_BATCH_FRAMES];
                    for (slot, &(m, s, e)) in refs.iter_mut().zip(self.tx_batch_spans.iter()) {
                        *slot = (m, &self.tx_scratch[s..e]);
                    }
                    let res = self.backend.send_frames_batch(&refs[..count]);
                    self.apply_batch_result(&mut st, count, res, false)?;
                }
                if let Some(e) = pop_err {
                    return Err(e);
                }
            } else {
                if st.action_blocked {
                    break;
                }
                let Some(next) = self.peek_ring_or_resync()? else {
                    break;
                };
                if is_priority_action_frame(&next) {
                    if !self.send_ring_action(&mut st)? {
                        break;
                    }
                } else if self.pending_data_bytes >= MAX_PENDING_DATA_BYTES
                    || self.pending_data_tx.len() >= MAX_PENDING_DATA_FRAMES
                {
                    break;
                } else if let Some(frame) = self.rings.rx.try_pop()? {
                    self.push_pending_data(frame.meta, frame.payload);
                } else {
                    break;
                }
            }
        }

        if st.rx_count < max_batch {
            st.rx_count += self.drain_rx(max_batch - st.rx_count)?;
        }
        Ok((st.tx_count, st.rx_count))
    }
}
