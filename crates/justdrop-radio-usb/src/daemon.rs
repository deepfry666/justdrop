//! RAL daemon bridging [`UsbRadioDriver`] to [`justdrop_radio_proto::IpcRadioServer`].
//!
//! Handles all 8 RAL control RPC commands (`ProbeCapabilities`, `SetChannel`, `SetMacAddress`,
//! `ConfigureBlockAck`, `StartRadio`, `StopRadio`, `GetStats`, `Heartbeat`), pumps raw 802.11
//! frames across the 4+4 MiB lock-free SPSC shared-memory rings, maintains drop/error telemetry,
//! and cleanly shuts down the USB radio on `StopRadio` or client disconnect.

use crate::driver::UsbRadioDriver;
use crate::error::UsbRadioError;
#[cfg(windows)]
pub use justdrop_radio_proto::windows_pipe;
use justdrop_radio_proto::{
    BlockAckConfig, ChannelBandwidth, ControlServer, DaemonLog, DuplexRingEndpoint, FrameMeta,
    RadioBackend, RadioCapabilities, RadioDaemon, RadioError, RadioFrame, RadioStats,
    Result as ProtoResult, validate_unicast_mac,
};
pub use justdrop_radio_proto::{DaemonSummary, DaemonTick};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum buffered RX frames kept inside [`UsbRadioAdapter`] between ring pumps.
const MAX_LOCAL_RX_QUEUE: usize = 512;

/// Adapter exposing any [`UsbRadioDriver`] as a [`justdrop_radio_proto::RadioBackend`].
pub struct UsbRadioAdapter<D: UsbRadioDriver> {
    driver: Mutex<D>,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    mac_address: Mutex<[u8; 6]>,
    started_at: Mutex<Option<Instant>>,
    rx_queue: Mutex<VecDeque<RadioFrame>>,
    tx_frames: AtomicU64,
    rx_frames: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_drops: AtomicU64,
    rx_drops: AtomicU64,
    channel_switches: AtomicU64,
}

impl<D: UsbRadioDriver> UsbRadioAdapter<D> {
    /// Wraps an initialized [`UsbRadioDriver`] into a [`RadioBackend`] adapter.
    pub fn new(driver: D) -> Self {
        let caps = driver.capabilities();
        Self {
            driver: Mutex::new(driver),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac_address: Mutex::new(caps.mac_address),
            started_at: Mutex::new(None),
            rx_queue: Mutex::new(VecDeque::new()),
            tx_frames: AtomicU64::new(0),
            rx_frames: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_drops: AtomicU64::new(0),
            rx_drops: AtomicU64::new(0),
            channel_switches: AtomicU64::new(0),
        }
    }

    /// Executes a closure with immutable access to the underlying [`UsbRadioDriver`].
    pub fn with_driver<F, R>(&self, f: F) -> ProtoResult<R>
    where
        F: FnOnce(&D) -> R,
    {
        let guard = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        Ok(f(&guard))
    }

    /// Returns a snapshot of the driver's telemetry counters.
    pub fn snapshot_stats(&self) -> RadioStats {
        let uptime_ms = self
            .started_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        RadioStats {
            tx_frames: self.tx_frames.load(Ordering::Relaxed),
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_drops: self.tx_drops.load(Ordering::Relaxed),
            rx_drops: self.rx_drops.load(Ordering::Relaxed),
            tx_ring_overruns: 0,
            rx_ring_overruns: 0,
            channel_switches: self.channel_switches.load(Ordering::Relaxed),
            uptime_ms,
        }
    }
}

impl<D: UsbRadioDriver> RadioBackend for UsbRadioAdapter<D> {
    fn capabilities(&self) -> ProtoResult<RadioCapabilities> {
        let driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        Ok(driver.capabilities())
    }

    fn start(&self) -> ProtoResult<()> {
        let mut driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        if self.running.load(Ordering::Acquire) {
            return Err(RadioError::AlreadyRunning);
        }
        driver.start().map_err(RadioError::from)?;
        self.running.store(true, Ordering::Release);
        if let Ok(mut started) = self.started_at.lock() {
            *started = Some(Instant::now());
        }
        Ok(())
    }

    fn stop(&self) -> ProtoResult<()> {
        let mut driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        let was_running = self.running.swap(false, Ordering::AcqRel);
        if let Ok(mut started) = self.started_at.lock() {
            *started = None;
        }
        if let Ok(mut queue) = self.rx_queue.lock() {
            queue.clear();
        }
        if was_running {
            driver.stop().map_err(RadioError::from)?;
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    fn set_channel(&self, channel: u16, bandwidth: ChannelBandwidth) -> ProtoResult<()> {
        let mut driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        driver
            .set_channel(channel, bandwidth)
            .map_err(RadioError::from)?;
        self.channel.store(channel, Ordering::Release);
        self.bandwidth
            .store(bandwidth.to_wire_byte(), Ordering::Release);
        self.channel_switches.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn current_channel(&self) -> (u16, ChannelBandwidth) {
        let ch = self.channel.load(Ordering::Acquire);
        let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        (ch, bw)
    }

    fn set_mac_address(&self, mac: [u8; 6]) -> ProtoResult<()> {
        validate_unicast_mac(mac)?;
        let mut driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        driver.set_mac_address(mac).map_err(RadioError::from)?;
        if let Ok(mut guard) = self.mac_address.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn mac_address(&self) -> [u8; 6] {
        self.mac_address.lock().map(|g| *g).unwrap_or([0u8; 6])
    }

    fn configure_block_ack(&self, config: BlockAckConfig) -> ProtoResult<()> {
        let mut driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        driver.configure_block_ack(config).map_err(RadioError::from)
    }

    fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> ProtoResult<()> {
        self.send_frames_batch(&[(*meta, payload)])
            .map(|_| ())
            .map_err(|(_, e)| e)
    }

    fn send_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, RadioError)> {
        if frames.is_empty() {
            return Ok(0);
        }
        if !self.is_running() {
            self.tx_drops.fetch_add(1, Ordering::Relaxed);
            return Err((0, RadioError::NotRunning));
        }
        let driver = self
            .driver
            .lock()
            .map_err(|_| (0, RadioError::Disconnected))?;
        let record_sent = |count: usize| {
            if count > 0 {
                let bytes: u64 = frames[..count].iter().map(|(_, p)| p.len() as u64).sum();
                self.tx_frames.fetch_add(count as u64, Ordering::Relaxed);
                self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
            }
        };
        match driver.transmit_frames_batch(frames) {
            Ok(sent) => {
                record_sent(sent);
                Ok(sent)
            }
            Err((sent, err)) => {
                record_sent(sent);
                self.tx_drops.fetch_add(1, Ordering::Relaxed);
                Err((sent, RadioError::from(err)))
            }
        }
    }

    fn try_recv_frame(&self) -> ProtoResult<Option<RadioFrame>> {
        {
            let mut queue = self.rx_queue.lock().map_err(|_| RadioError::Disconnected)?;
            if let Some(frame) = queue.pop_front() {
                return Ok(Some(frame));
            }
        }

        if !self.is_running() {
            return Ok(None);
        }

        let driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        let frames = match driver.receive_frames() {
            Ok(frames) => frames,
            Err(UsbRadioError::Descriptor(msg)) => {
                tracing::warn!("dropped malformed USB RX descriptor: {msg}");
                self.rx_drops.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            Err(err) => {
                self.rx_drops.fetch_add(1, Ordering::Relaxed);
                return Err(RadioError::from(err));
            }
        };
        drop(driver);

        if frames.is_empty() {
            return Ok(None);
        }

        // Fast path: return a single RX frame directly without locking or bouncing via `rx_queue`.
        if frames.len() == 1 {
            let frame = frames.into_iter().next().unwrap();
            self.rx_frames.fetch_add(1, Ordering::Relaxed);
            self.rx_bytes
                .fetch_add(frame.payload.len() as u64, Ordering::Relaxed);
            return Ok(Some(frame));
        }

        let mut queue = self.rx_queue.lock().map_err(|_| RadioError::Disconnected)?;
        for frame in frames {
            if queue.len() >= MAX_LOCAL_RX_QUEUE {
                self.rx_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.rx_frames.fetch_add(1, Ordering::Relaxed);
            self.rx_bytes
                .fetch_add(frame.payload.len() as u64, Ordering::Relaxed);
            queue.push_back(frame);
        }
        Ok(queue.pop_front())
    }

    fn recv_frame_timeout(&self, timeout: Duration) -> ProtoResult<Option<RadioFrame>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(frame) = self.try_recv_frame()? {
                return Ok(Some(frame));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline - now;
            std::thread::sleep(remaining.min(Duration::from_millis(1)));
        }
    }

    fn stats(&self) -> ProtoResult<RadioStats> {
        Ok(self.snapshot_stats())
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct UsbDaemonLog;

impl DaemonLog for UsbDaemonLog {
    fn on_data_pump_error(&self, err: &RadioError) {
        tracing::warn!("USB data pump error: {err}");
    }

    fn on_peer_disconnected(&self) {
        tracing::info!("RAL control peer disconnected; stopping USB radio cleanly");
    }

    fn on_device_disconnected(&self) {
        tracing::error!(
            "USB radio hardware disconnected; emitted DeviceDisconnected event and stopping daemon"
        );
    }

    fn on_tick_error(&self, err: &RadioError) {
        tracing::warn!("RAL daemon tick error: {err}");
    }
}

/// Out-of-process RAL daemon connecting a [`UsbRadioDriver`] to [`justdrop_radio_proto::RadioDaemon`].
pub struct UsbRadioDaemon<S: ControlServer, D: UsbRadioDriver> {
    inner: RadioDaemon<S, UsbRadioAdapter<D>, UsbDaemonLog>,
}

impl<S: ControlServer, D: UsbRadioDriver> UsbRadioDaemon<S, D> {
    /// Creates a new [`UsbRadioDaemon`] from a [`ControlServer`], duplex 4+4 MiB SPSC rings,
    /// and an initialized [`UsbRadioDriver`].
    pub fn new(control: S, rings: DuplexRingEndpoint, driver: D) -> Self {
        Self {
            inner: RadioDaemon::new(control, rings, UsbRadioAdapter::new(driver), UsbDaemonLog),
        }
    }

    /// Returns a cloneable shutdown flag that cleanly stops [`Self::run`].
    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        self.inner.shutdown_handle()
    }

    /// Requests clean daemon shutdown on the next loop iteration.
    pub fn request_shutdown(&self) {
        self.inner.request_shutdown();
    }

    /// Borrows the underlying [`UsbRadioAdapter`].
    pub fn adapter(&self) -> &UsbRadioAdapter<D> {
        self.inner.backend()
    }

    /// Returns cumulative daemon activity counters.
    pub fn summary(&self) -> DaemonSummary {
        self.inner.summary()
    }

    /// Returns `true` if the daemon exited due to physical USB hardware disconnection.
    pub fn device_disconnected(&self) -> bool {
        self.inner.device_disconnected()
    }

    /// Processes at most one control RPC request and pumps up to `max_batch` TX/RX frames.
    pub fn pump_once(
        &mut self,
        control_timeout: Duration,
        max_batch: usize,
    ) -> ProtoResult<DaemonTick> {
        self.inner.pump_once(control_timeout, max_batch)
    }

    /// Runs the control + data-plane loop until shutdown is requested or the peer disconnects.
    ///
    /// Guarantees [`RadioBackend::stop`] is called before returning.
    pub fn run(&mut self, poll_timeout: Duration, max_batch: usize) -> DaemonSummary {
        self.inner.run(poll_timeout, max_batch)
    }
}
