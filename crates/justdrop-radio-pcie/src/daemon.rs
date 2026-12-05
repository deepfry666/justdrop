//! RAL daemon bridging [`PcieRadioDriver`] to [`justdrop_radio_proto::IpcRadioServer`].
//!
//! Handles all 8 RAL control RPC commands (`ProbeCapabilities`, `SetChannel`, `SetMacAddress`,
//! `ConfigureBlockAck`, `StartRadio`, `StopRadio`, `GetStats`, `Heartbeat`), pumps raw 802.11
//! frames across the 4+4 MiB lock-free SPSC shared-memory rings, hosts the Windows Named Pipe
//! control server (`PIPE_REJECT_REMOTE_CLIENTS`), and cleanly stops PCIe DMA on shutdown or drop.

use crate::error::PcieRadioError;
use crate::rtw89_pci::PcieRadioDriver;
use justdrop_radio_proto::{
    BlockAckConfig, ChannelBandwidth, ControlServer, DuplexRingEndpoint, FrameMeta, IpcRadioServer,
    RadioBackend, RadioCapabilities, RadioError, RadioFrame, RadioStats, Result as ProtoResult,
    validate_unicast_mac,
};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum buffered RX frames kept inside [`PcieRadioAdapter`] between ring pumps.
const MAX_LOCAL_RX_QUEUE: usize = 512;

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
            channel_switches: AtomicU64::new(0),
        }
    }

    /// Executes a closure with immutable access to the underlying [`PcieRadioDriver`].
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

impl<D: PcieRadioDriver> RadioBackend for PcieRadioAdapter<D> {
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
        if !self.is_running() {
            self.tx_drops.fetch_add(1, Ordering::Relaxed);
            return Err(RadioError::NotRunning);
        }
        let driver = self.driver.lock().map_err(|_| RadioError::Disconnected)?;
        match driver.transmit_frame(meta, payload) {
            Ok(()) => {
                self.tx_frames.fetch_add(1, Ordering::Relaxed);
                self.tx_bytes
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                Ok(())
            }
            Err(err) => {
                self.tx_drops.fetch_add(1, Ordering::Relaxed);
                Err(RadioError::from(err))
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
        drop(driver);

        if frames.is_empty() {
            return Ok(None);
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

/// Summary counters returned by a single [`PcieRadioDaemon::pump_once`] iteration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaemonTick {
    /// Whether a RAL control RPC request was handled on this tick.
    pub control_handled: bool,
    /// Number of TX frames forwarded from the host SPSC ring to the PCIe adapter.
    pub tx_forwarded: usize,
    /// Number of RX frames forwarded from the PCIe adapter to the host SPSC ring.
    pub rx_forwarded: usize,
}

/// Cumulative counters returned when [`PcieRadioDaemon::run`] terminates cleanly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaemonSummary {
    /// Total control RPC requests processed.
    pub control_requests: u64,
    /// Total TX frames forwarded to PCIe DMA.
    pub tx_forwarded: u64,
    /// Total RX frames forwarded to the host SPSC ring.
    pub rx_forwarded: u64,
    /// Total transient TX/RX pump errors observed.
    pub pump_errors: u64,
}

/// Out-of-process RAL daemon connecting a [`PcieRadioDriver`] to [`IpcRadioServer`].
pub struct PcieRadioDaemon<S: ControlServer, D: PcieRadioDriver> {
    server: IpcRadioServer<S, PcieRadioAdapter<D>>,
    shutdown: Arc<AtomicBool>,
    summary: DaemonSummary,
}

impl<S: ControlServer, D: PcieRadioDriver> PcieRadioDaemon<S, D> {
    /// Creates a new [`PcieRadioDaemon`] from a [`ControlServer`], duplex 4+4 MiB SPSC rings,
    /// and an initialized [`PcieRadioDriver`].
    pub fn new(control: S, rings: DuplexRingEndpoint, driver: D) -> Self {
        let adapter = PcieRadioAdapter::new(driver);
        let server = IpcRadioServer::new(control, rings, adapter);
        Self {
            server,
            shutdown: Arc::new(AtomicBool::new(false)),
            summary: DaemonSummary::default(),
        }
    }

    /// Returns a cloneable shutdown flag that cleanly stops [`Self::run`].
    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Requests clean daemon shutdown on the next loop iteration.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }

    /// Borrows the underlying [`PcieRadioAdapter`].
    pub fn adapter(&self) -> &PcieRadioAdapter<D> {
        self.server.backend()
    }

    /// Returns cumulative daemon activity counters.
    pub fn summary(&self) -> DaemonSummary {
        self.summary
    }

    /// Processes at most one control RPC request and pumps up to `max_batch` TX/RX frames.
    pub fn pump_once(
        &mut self,
        control_timeout: Duration,
        max_batch: usize,
    ) -> ProtoResult<DaemonTick> {
        let control_handled = match self.server.poll_control(control_timeout) {
            Ok(handled) => {
                if handled {
                    self.summary.control_requests += 1;
                }
                handled
            }
            Err(RadioError::Disconnected) => {
                let _ = self.server.backend().stop();
                self.shutdown.store(true, Ordering::Release);
                return Err(RadioError::Disconnected);
            }
            Err(err) => {
                self.summary.pump_errors += 1;
                return Err(err);
            }
        };

        let mut tx_forwarded = 0usize;
        let mut rx_forwarded = 0usize;
        if self.server.backend().is_running() {
            match self.server.pump_data(max_batch) {
                Ok((tx, rx)) => {
                    tx_forwarded = tx;
                    rx_forwarded = rx;
                    self.summary.tx_forwarded += tx as u64;
                    self.summary.rx_forwarded += rx as u64;
                }
                Err(RadioError::Disconnected) => {
                    let _ = self.server.backend().stop();
                    self.shutdown.store(true, Ordering::Release);
                    return Err(RadioError::Disconnected);
                }
                Err(err) => {
                    self.summary.pump_errors += 1;
                    tracing::warn!("PCIe data pump error: {err}");
                }
            }
        }

        Ok(DaemonTick {
            control_handled,
            tx_forwarded,
            rx_forwarded,
        })
    }

    /// Runs the control + data-plane loop until shutdown is requested or the peer disconnects.
    ///
    /// Guarantees [`RadioBackend::stop`] (and hardware PCIe DMA reset) is called before returning.
    pub fn run(&mut self, poll_timeout: Duration, max_batch: usize) -> DaemonSummary {
        while !self.shutdown.load(Ordering::Acquire) {
            match self.pump_once(poll_timeout, max_batch) {
                Ok(_) => {}
                Err(RadioError::Disconnected) => {
                    tracing::info!("RAL control peer disconnected; stopping PCIe radio cleanly");
                    break;
                }
                Err(err) => {
                    tracing::warn!("RAL PCIe daemon tick error: {err}");
                }
            }
        }
        let _ = self.server.backend().stop();
        self.summary
    }
}

impl<S: ControlServer, D: PcieRadioDriver> Drop for PcieRadioDaemon<S, D> {
    fn drop(&mut self) {
        let _ = self.server.backend().stop();
    }
}

/// Windows Named Pipe [`ControlServer`] hosting `\\.\pipe\JustDrop.Radio.<id>.v1`
/// with `PIPE_REJECT_REMOTE_CLIENTS`.
#[cfg(windows)]
pub mod windows_pipe {
    use justdrop_radio_proto::{
        ControlEvent, ControlPacket, ControlRequest, ControlResponse, ControlServer,
        ControlWireMessage, FramedControlStream, RadioError, Result as ProtoResult,
        control_pipe_path,
    };
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::sync::Mutex;
    use std::time::Duration;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
    };
    use windows::core::PCWSTR;

    const PIPE_BUF_SIZE: u32 = 64 * 1024;

    /// Single-client local-only Windows Named Pipe server implementing [`ControlServer`].
    pub struct NamedPipeControlServer {
        pipe_path: String,
        stream: Mutex<FramedControlStream<File>>,
    }

    impl NamedPipeControlServer {
        /// Creates the RAL control Named Pipe `\\.\pipe\JustDrop.Radio.<radio_id>.v1`
        /// with `PIPE_REJECT_REMOTE_CLIENTS` and waits for `justdrop-service` to connect.
        pub fn bind_and_accept(radio_id: &str) -> ProtoResult<Self> {
            let pipe_path = control_pipe_path(radio_id)?;
            let wide: Vec<u16> = OsStr::new(&pipe_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: Creating a local-only duplex Named Pipe with a NUL-terminated UTF-16 name.
            let handle = unsafe {
                CreateNamedPipeW(
                    PCWSTR(wide.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    PIPE_BUF_SIZE,
                    PIPE_BUF_SIZE,
                    0,
                    None,
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.0.is_null() {
                return Err(RadioError::Io(std::io::Error::last_os_error()));
            }

            // SAFETY: Waiting for the service client to connect to our newly created Named Pipe.
            let connect_res = unsafe { ConnectNamedPipe(handle, None) };
            if let Err(err) = connect_res
                && err.code() != ERROR_PIPE_CONNECTED.to_hresult()
            {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(RadioError::Io(std::io::Error::other(format!(
                    "ConnectNamedPipe('{pipe_path}') failed: {err}"
                ))));
            }

            // SAFETY: `handle` is an owned, valid Win32 Named Pipe handle; `File` takes ownership
            // and closes it cleanly on drop.
            let file = unsafe { File::from_raw_handle(handle.0 as RawHandle) };
            Ok(Self {
                pipe_path,
                stream: Mutex::new(FramedControlStream::new(file)),
            })
        }

        /// Returns the bound Windows Named Pipe path.
        pub fn pipe_path(&self) -> &str {
            &self.pipe_path
        }

        fn peek_and_recv(
            stream: &mut FramedControlStream<File>,
        ) -> ProtoResult<Option<(u64, ControlRequest)>> {
            let mut avail = 0u32;
            let handle = HANDLE(stream.get_ref().as_raw_handle());
            // SAFETY: `stream` holds the owned `File` handle under the mutex guard.
            unsafe { PeekNamedPipe(handle, None, 0, None, Some(&mut avail), None) }
                .map_err(|_| RadioError::Disconnected)?;
            if avail == 0 {
                return Ok(None);
            }
            let pkt = stream.recv_packet()?;
            match pkt.message {
                ControlWireMessage::Request { id, request } => Ok(Some((id, request))),
                other => Err(RadioError::InvalidHeader(format!(
                    "expected control Request on server pipe, got {other:?}"
                ))),
            }
        }
    }

    impl ControlServer for NamedPipeControlServer {
        fn recv_request(&self) -> ProtoResult<(u64, ControlRequest)> {
            let mut stream = self.stream.lock().map_err(|_| RadioError::Disconnected)?;
            let pkt = stream.recv_packet()?;
            match pkt.message {
                ControlWireMessage::Request { id, request } => Ok((id, request)),
                other => Err(RadioError::InvalidHeader(format!(
                    "expected control Request on server pipe, got {other:?}"
                ))),
            }
        }

        fn recv_request_timeout(
            &self,
            timeout: Duration,
        ) -> ProtoResult<Option<(u64, ControlRequest)>> {
            let deadline = std::time::Instant::now() + timeout;
            loop {
                {
                    let mut stream = self.stream.lock().map_err(|_| RadioError::Disconnected)?;
                    if let Some(req) = Self::peek_and_recv(&mut stream)? {
                        return Ok(Some(req));
                    }
                }
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Ok(None);
                }
                std::thread::sleep((deadline - now).min(Duration::from_millis(2)));
            }
        }

        fn send_response(&self, id: u64, response: ControlResponse) -> ProtoResult<()> {
            let mut stream = self.stream.lock().map_err(|_| RadioError::Disconnected)?;
            stream.send_packet(&ControlPacket::response(id, response))
        }

        fn send_event(&self, event: ControlEvent) -> ProtoResult<()> {
            let mut stream = self.stream.lock().map_err(|_| RadioError::Disconnected)?;
            stream.send_packet(&ControlPacket::event(event))
        }
    }
}
