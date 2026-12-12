//! RAL daemon bridging [`PcieRadioDriver`] to [`justdrop_radio_proto::IpcRadioServer`].
//!
//! Handles all 8 RAL control RPC commands (`ProbeCapabilities`, `SetChannel`, `SetMacAddress`,
//! `ConfigureBlockAck`, `StartRadio`, `StopRadio`, `GetStats`, `Heartbeat`), pumps raw 802.11
//! frames across the 4+4 MiB lock-free SPSC shared-memory rings, hosts the Windows Named Pipe
//! control server (`PIPE_REJECT_REMOTE_CLIENTS`), and cleanly stops PCIe DMA on shutdown or drop.

use crate::error::PcieRadioError;
use crate::rtw89_pci::PcieRadioDriver;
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

/// Maximum buffered RX frames kept inside [`PcieRadioAdapter`] between ring pumps.
const MAX_LOCAL_RX_QUEUE: usize = 512;

/// Interval at which [`PcieRadioDaemon::run`] emits live hardware TX/RX/RPQ telemetry logs.
const TELEMETRY_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Adapter exposing any [`PcieRadioDriver`] as a [`justdrop_radio_proto::RadioBackend`].
pub struct PcieRadioAdapter<D: PcieRadioDriver> {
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
    tx_ring_overruns: AtomicU64,
    channel_switches: AtomicU64,
}

impl<D: PcieRadioDriver> PcieRadioAdapter<D> {
    /// Wraps an initialized [`PcieRadioDriver`] into a [`RadioBackend`] adapter.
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
            tx_ring_overruns: AtomicU64::new(0),
            channel_switches: AtomicU64::new(0),
        }
    }

    fn lock_driver(&self) -> ProtoResult<std::sync::MutexGuard<'_, D>> {
        self.driver.lock().map_err(|_| RadioError::Disconnected)
    }

    /// Executes a closure with immutable access to the underlying [`PcieRadioDriver`].
    pub fn with_driver<F, R>(&self, f: F) -> ProtoResult<R>
    where
        F: FnOnce(&D) -> R,
    {
        Ok(f(&*self.lock_driver()?))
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
            tx_ring_overruns: self.tx_ring_overruns.load(Ordering::Relaxed),
            rx_ring_overruns: 0,
            channel_switches: self.channel_switches.load(Ordering::Relaxed),
            uptime_ms,
        }
    }
}

impl<D: PcieRadioDriver> RadioBackend for PcieRadioAdapter<D> {
    fn capabilities(&self) -> ProtoResult<RadioCapabilities> {
        Ok(self.lock_driver()?.capabilities())
    }

    fn start(&self) -> ProtoResult<()> {
        let mut driver = self.lock_driver()?;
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
        let mut driver = self.lock_driver()?;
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
        self.lock_driver()?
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
        self.lock_driver()?
            .set_mac_address(mac)
            .map_err(RadioError::from)?;
        if let Ok(mut guard) = self.mac_address.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn mac_address(&self) -> [u8; 6] {
        self.mac_address.lock().map(|g| *g).unwrap_or([0u8; 6])
    }

    fn configure_block_ack(&self, config: BlockAckConfig) -> ProtoResult<()> {
        self.lock_driver()?
            .configure_block_ack(config)
            .map_err(RadioError::from)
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
        let driver = self.lock_driver().map_err(|e| (0, e))?;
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
            Err((sent, PcieRadioError::RingFull)) => {
                record_sent(sent);
                self.tx_ring_overruns.fetch_add(1, Ordering::Relaxed);
                Err((sent, RadioError::RingFull))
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

        let frames = match self.lock_driver()?.receive_frames() {
            Ok(frames) => frames,
            Err(PcieRadioError::Descriptor(msg)) => {
                tracing::warn!("dropped malformed PCIe RX descriptor: {msg}");
                self.rx_drops.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            Err(err) => {
                self.rx_drops.fetch_add(1, Ordering::Relaxed);
                return Err(RadioError::from(err));
            }
        };
        if frames.is_empty() {
            return Ok(None);
        }

        // Fast path: when a single frame arrives and local queue was already empty,
        // return it directly without locking or bouncing through `rx_queue`.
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
            let wait_slice = (deadline - now).min(Duration::from_millis(1));
            if self.is_running() {
                let wait_ms = wait_slice.as_millis().max(1) as u32;
                let wait_start = Instant::now();
                let irq_fired = {
                    let drv = self.lock_driver()?;
                    drv.supports_irq() && matches!(drv.wait_for_rx_irq(wait_ms), Ok(true))
                };
                if irq_fired {
                    continue;
                }
                let elapsed = wait_start.elapsed();
                if elapsed < wait_slice {
                    std::thread::sleep(wait_slice - elapsed);
                }
            } else {
                std::thread::sleep(wait_slice);
            }
        }
    }

    fn stats(&self) -> ProtoResult<RadioStats> {
        Ok(self.snapshot_stats())
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct PcieDaemonLog;

impl DaemonLog for PcieDaemonLog {
    fn on_data_pump_error(&self, err: &RadioError) {
        tracing::warn!("PCIe data pump error: {err}");
    }

    fn on_peer_disconnected(&self) {
        tracing::info!("RAL control peer disconnected; stopping PCIe radio cleanly");
    }

    fn on_device_disconnected(&self) {
        tracing::error!(
            "PCIe radio hardware disconnected; emitted DeviceDisconnected event and stopping daemon"
        );
    }

    fn on_tick_error(&self, err: &RadioError) {
        tracing::warn!("RAL PCIe daemon tick error: {err}");
    }
}

/// Out-of-process RAL daemon connecting a [`PcieRadioDriver`] to [`justdrop_radio_proto::RadioDaemon`].
pub struct PcieRadioDaemon<S: ControlServer, D: PcieRadioDriver> {
    inner: RadioDaemon<S, PcieRadioAdapter<D>, PcieDaemonLog>,
}

impl<S: ControlServer, D: PcieRadioDriver> PcieRadioDaemon<S, D> {
    /// Creates a new [`PcieRadioDaemon`] from a [`ControlServer`], duplex 4+4 MiB SPSC rings,
    /// and an initialized [`PcieRadioDriver`].
    pub fn new(control: S, rings: DuplexRingEndpoint, driver: D) -> Self {
        Self {
            inner: RadioDaemon::new(control, rings, PcieRadioAdapter::new(driver), PcieDaemonLog),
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

    /// Borrows the underlying [`PcieRadioAdapter`].
    pub fn adapter(&self) -> &PcieRadioAdapter<D> {
        self.inner.backend()
    }

    /// Returns cumulative daemon activity counters.
    pub fn summary(&self) -> DaemonSummary {
        self.inner.summary()
    }

    /// Returns `true` if the daemon exited due to physical PCIe hardware disconnection.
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
    /// Emits live hardware TX/RX/RPQ telemetry counters every 10 seconds while running and
    /// guarantees [`RadioBackend::stop`] (and hardware PCIe DMA reset) is called before returning.
    pub fn run(&mut self, poll_timeout: Duration, max_batch: usize) -> DaemonSummary {
        let shutdown = self.inner.shutdown_handle();
        let mut last_telemetry = Instant::now();

        while !shutdown.load(Ordering::Acquire) {
            match self.inner.pump_once(poll_timeout, max_batch) {
                Ok(_) => {}
                Err(RadioError::Disconnected) => {
                    if self.inner.device_disconnected() {
                        PcieDaemonLog.on_device_disconnected();
                    } else {
                        PcieDaemonLog.on_peer_disconnected();
                    }
                    break;
                }
                Err(err) => {
                    PcieDaemonLog.on_tick_error(&err);
                }
            }

            if last_telemetry.elapsed() >= TELEMETRY_LOG_INTERVAL {
                last_telemetry = Instant::now();
                if self.adapter().is_running()
                    && let Ok(counters) = self.adapter().with_driver(|drv| drv.counters())
                {
                    tracing::info!(
                        tx_be_ok = counters.tx_be_ok,
                        tx_mgmt_ok = counters.tx_mgmt_ok,
                        tx_ring_full = counters.tx_ring_full,
                        tx_wp_stale_reclaimed = counters.tx_wp_stale_reclaimed,
                        rpq_tx_done = counters.rpq_tx_done,
                        rpq_tx_fail = counters.rpq_tx_fail,
                        rx_ok = counters.rx_packets,
                        "PCIe radio telemetry"
                    );
                }
            }
        }

        let _ = self.inner.backend().stop();
        self.inner.summary()
    }
}
