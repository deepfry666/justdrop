//! Shared out-of-process RAL radio daemon loop and Windows Named Pipe server
//! (`\\.\pipe\JustDrop.Radio.<id>.v1`) reused by both `justdrop-radio-usb` and `justdrop-radio-pcie`.

use crate::backend::{IpcRadioServer, RadioBackend};
use crate::control::{ControlEvent, ControlServer};
use crate::error::{RadioError, Result};
use crate::ring::DuplexRingEndpoint;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Poll the control pipe every Nth active data-plane tick (always polled when idle).
const CTRL_POLL_ACTIVE_STRIDE: u8 = 16;
/// Per-tick bounded spin-yield window when `has_pending_tx()` is true (avoids Windows `Sleep(1)`).
const PENDING_TX_SPIN_PAUSE: Duration = Duration::from_micros(50);
/// Maximum consecutive spin-yield ticks (5 * 50us = 250us) before falling back to a 1ms sleep.
const PENDING_TX_MAX_SPIN_TICKS: u8 = 5;

fn spin_yield_for(duration: Duration) {
    let start = Instant::now();
    while start.elapsed() < duration {
        std::hint::spin_loop();
        std::thread::yield_now();
    }
}

/// Summary counters returned by a single [`RadioDaemon::pump_once`] iteration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaemonTick {
    /// Whether a RAL control RPC request was handled on this tick.
    pub control_handled: bool,
    /// Number of TX frames forwarded from the host SPSC ring to the radio adapter.
    pub tx_forwarded: usize,
    /// Number of RX frames forwarded from the radio adapter to the host SPSC ring.
    pub rx_forwarded: usize,
}

/// Cumulative counters returned when [`RadioDaemon::run`] terminates cleanly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DaemonSummary {
    /// Total control RPC requests processed.
    pub control_requests: u64,
    /// Total TX frames forwarded to the radio backend.
    pub tx_forwarded: u64,
    /// Total RX frames forwarded to the host SPSC ring.
    pub rx_forwarded: u64,
    /// Total transient TX/RX pump errors observed.
    pub pump_errors: u64,
    /// `true` if the daemon exited because the underlying radio hardware disconnected
    /// (as opposed to normal shutdown or control-pipe client disconnect).
    pub device_disconnected: bool,
}

/// Backend-supplied logging hook so each radio backend (`justdrop_radio_usb::daemon`,
/// `justdrop_radio_pcie::daemon`) emits `tracing` events under its own module log target.
pub trait DaemonLog {
    /// Called when `pump_data` returns a non-disconnect error.
    fn on_data_pump_error(&self, err: &RadioError);
    /// Called when the RAL control peer disconnects and the loop exits cleanly.
    fn on_peer_disconnected(&self);
    /// Called when the physical radio hardware disconnects and the loop aborts after
    /// notifying the peer with [`ControlEvent::DeviceDisconnected`].
    fn on_device_disconnected(&self) {
        self.on_peer_disconnected();
    }
    /// Called when `pump_once` returns a non-disconnect error during `run`.
    fn on_tick_error(&self, err: &RadioError);
}

/// No-op default [`DaemonLog`] implementation.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopDaemonLog;

impl DaemonLog for NoopDaemonLog {
    fn on_data_pump_error(&self, _err: &RadioError) {}
    fn on_peer_disconnected(&self) {}
    fn on_tick_error(&self, _err: &RadioError) {}
}

/// Generic out-of-process RAL daemon loop driving any [`RadioBackend`] over a [`ControlServer`]
/// and duplex 4+4 MiB SPSC rings.
pub struct RadioDaemon<S: ControlServer, B: RadioBackend, L: DaemonLog = NoopDaemonLog> {
    server: IpcRadioServer<S, B>,
    shutdown: Arc<AtomicBool>,
    summary: DaemonSummary,
    log: L,
    active_ticks: u8,
    pending_spin_ticks: u8,
}

impl<S: ControlServer, B: RadioBackend, L: DaemonLog> RadioDaemon<S, B, L> {
    /// Creates a new [`RadioDaemon`] with a backend-specific [`DaemonLog`] hook.
    pub fn new(control: S, rings: DuplexRingEndpoint, backend: B, log: L) -> Self {
        let server = IpcRadioServer::new(control, rings, backend);
        Self {
            server,
            shutdown: Arc::new(AtomicBool::new(false)),
            summary: DaemonSummary::default(),
            log,
            active_ticks: 0,
            pending_spin_ticks: 0,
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

    /// Borrows the underlying [`RadioBackend`].
    pub fn backend(&self) -> &B {
        self.server.backend()
    }

    /// Returns cumulative daemon activity counters.
    pub fn summary(&self) -> DaemonSummary {
        self.summary
    }

    /// Returns `true` if the daemon observed a hardware disconnect on the radio backend.
    pub fn device_disconnected(&self) -> bool {
        self.summary.device_disconnected
    }

    fn handle_hardware_disconnect(&mut self, reason: &str) {
        if !self.summary.device_disconnected {
            self.summary.device_disconnected = true;
            let _ = self.server.send_event(ControlEvent::DeviceDisconnected {
                reason: reason.to_string(),
            });
        }
        let _ = self.server.backend().stop();
        self.shutdown.store(true, Ordering::Release);
    }

    fn poll_control_step(&mut self, timeout: Duration) -> Result<bool> {
        match self.server.poll_control_checked(timeout) {
            Ok((handled, hw_disconnected)) => {
                if handled {
                    self.summary.control_requests += 1;
                }
                if hw_disconnected {
                    self.handle_hardware_disconnect(
                        "radio hardware disconnected during control operation",
                    );
                    return Err(RadioError::Disconnected);
                }
                Ok(handled)
            }
            Err(RadioError::Disconnected) => {
                let _ = self.server.backend().stop();
                self.shutdown.store(true, Ordering::Release);
                Err(RadioError::Disconnected)
            }
            Err(err) => {
                self.summary.pump_errors += 1;
                Err(err)
            }
        }
    }

    /// Processes at most one control RPC request and pumps up to `max_batch` TX/RX frames.
    pub fn pump_once(&mut self, control_timeout: Duration, max_batch: usize) -> Result<DaemonTick> {
        let was_running = self.server.backend().is_running();
        // Throttle non-blocking control-pipe checks to every 16th active tick (always poll when idle).
        let polled_ctrl_early = !was_running || self.active_ticks == 0;
        let mut control_handled = if polled_ctrl_early {
            let t = if was_running {
                Duration::ZERO
            } else {
                control_timeout
            };
            self.poll_control_step(t)?
        } else {
            false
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
                    self.handle_hardware_disconnect(
                        "radio hardware disconnected during data transfer",
                    );
                    return Err(RadioError::Disconnected);
                }
                Err(err) => {
                    self.summary.pump_errors += 1;
                    self.log.on_data_pump_error(&err);
                }
            }

            let has_pending = self.server.has_pending_tx();
            if tx_forwarded > 0 || rx_forwarded > 0 || !has_pending {
                self.pending_spin_ticks = 0;
            }
            if tx_forwarded > 0 || rx_forwarded > 0 || has_pending {
                self.active_ticks = (self.active_ticks + 1) % CTRL_POLL_ACTIVE_STRIDE;
            } else {
                self.active_ticks = 0;
                if !polled_ctrl_early {
                    control_handled = self.poll_control_step(Duration::ZERO)?;
                }
            }

            if !control_handled
                && tx_forwarded == 0
                && rx_forwarded == 0
                && !control_timeout.is_zero()
            {
                if has_pending {
                    // Spin-yield in bounded 50us pauses (up to 250us) to avoid Windows `Sleep(1)`
                    // 1-2ms stalls while waiting for backend TX ring completions.
                    if self.pending_spin_ticks < PENDING_TX_MAX_SPIN_TICKS {
                        self.pending_spin_ticks += 1;
                        spin_yield_for(control_timeout.min(PENDING_TX_SPIN_PAUSE));
                    } else {
                        std::thread::sleep(control_timeout.min(Duration::from_millis(1)));
                    }
                } else {
                    // Event-driven idle wait on TX SHM ring (wakes in <10us on host TX).
                    let _ = self
                        .server
                        .wait_for_tx(control_timeout.min(Duration::from_millis(1)));
                }
            }
        } else {
            self.active_ticks = 0;
            self.pending_spin_ticks = 0;
        }

        Ok(DaemonTick {
            control_handled,
            tx_forwarded,
            rx_forwarded,
        })
    }

    /// Runs the control + data-plane loop until shutdown is requested or the peer disconnects.
    ///
    /// Guarantees [`RadioBackend::stop`] is called before returning.
    pub fn run(&mut self, poll_timeout: Duration, max_batch: usize) -> DaemonSummary {
        while !self.shutdown.load(Ordering::Acquire) {
            match self.pump_once(poll_timeout, max_batch) {
                Ok(_) => {}
                Err(RadioError::Disconnected) => {
                    if self.summary.device_disconnected {
                        self.log.on_device_disconnected();
                    } else {
                        self.log.on_peer_disconnected();
                    }
                    break;
                }
                Err(err) => {
                    self.log.on_tick_error(&err);
                }
            }
        }
        let _ = self.server.backend().stop();
        self.summary
    }
}

impl<S: ControlServer, B: RadioBackend, L: DaemonLog> Drop for RadioDaemon<S, B, L> {
    fn drop(&mut self) {
        let _ = self.server.backend().stop();
    }
}

/// Shared Windows Named Pipe [`ControlServer`] hosting `\\.\pipe\JustDrop.Radio.<id>.v1`
/// with `PIPE_REJECT_REMOTE_CLIENTS` for both USB and PCIe out-of-process radio daemons.
#[cfg(windows)]
pub mod windows_pipe {
    use crate::control::{
        control_pipe_path, ControlEvent, ControlPacket, ControlRequest, ControlResponse,
        ControlServer, ControlWireMessage, FramedControlStream,
    };
    use crate::error::{RadioError, Result as ProtoResult};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::ptr;
    use std::sync::Mutex;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PeekNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    const PIPE_BUF_SIZE: u32 = 64 * 1024;

    /// Single-client local-only Windows Named Pipe server implementing [`ControlServer`].
    pub struct NamedPipeControlServer {
        pipe_path: String,
        stream: Mutex<FramedControlStream<File>>,
    }

    /// Bound Windows Named Pipe listener created via [`NamedPipeControlServer::bind`].
    ///
    /// Publishing the pipe before slow hardware/firmware initialization lets `justdrop-service`
    /// connect and open SHM rings immediately in parallel; dropping the listener before
    /// [`Self::accept`] cleanly closes the pipe handle.
    pub struct NamedPipeListener {
        pipe_path: String,
        handle: HANDLE,
    }

    impl NamedPipeListener {
        /// Returns the bound Windows Named Pipe path.
        pub fn pipe_path(&self) -> &str {
            &self.pipe_path
        }

        /// Waits for (or completes) a client connection on the already-bound Named Pipe.
        pub fn accept(mut self) -> ProtoResult<NamedPipeControlServer> {
            let handle = std::mem::replace(&mut self.handle, INVALID_HANDLE_VALUE);
            // SAFETY: `handle` is our owned, valid Win32 Named Pipe handle created in `bind`.
            let connected = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) };
            if connected == 0 {
                let last_err = unsafe { GetLastError() };
                if last_err != ERROR_PIPE_CONNECTED {
                    let io_err = std::io::Error::from_raw_os_error(last_err as i32);
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    return Err(RadioError::Io(std::io::Error::other(format!(
                        "ConnectNamedPipe('{}') failed: {io_err}",
                        self.pipe_path
                    ))));
                }
            }

            // SAFETY: `handle` is an owned, valid Win32 Named Pipe handle; `File` takes ownership
            // and closes it cleanly on drop.
            let file = unsafe { File::from_raw_handle(handle as RawHandle) };
            Ok(NamedPipeControlServer {
                pipe_path: std::mem::take(&mut self.pipe_path),
                stream: Mutex::new(FramedControlStream::new(file)),
            })
        }
    }

    impl Drop for NamedPipeListener {
        fn drop(&mut self) {
            if self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() {
                // SAFETY: Closing our owned Named Pipe handle when dropped prior to `accept`.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = INVALID_HANDLE_VALUE;
            }
        }
    }

    impl NamedPipeControlServer {
        /// Creates `\\.\pipe\JustDrop.Radio.<radio_id>.v1` with `PIPE_REJECT_REMOTE_CLIENTS`
        /// without blocking for a client yet; call [`NamedPipeListener::accept`] once ready.
        pub fn bind(radio_id: &str) -> ProtoResult<NamedPipeListener> {
            let pipe_path = control_pipe_path(radio_id)?;
            let wide: Vec<u16> = OsStr::new(&pipe_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: Creating a local-only duplex Named Pipe with a NUL-terminated UTF-16 name.
            let handle = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    PIPE_BUF_SIZE,
                    PIPE_BUF_SIZE,
                    0,
                    ptr::null(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(RadioError::Io(std::io::Error::last_os_error()));
            }
            Ok(NamedPipeListener { pipe_path, handle })
        }

        /// Creates `\\.\pipe\JustDrop.Radio.<radio_id>.v1` with `PIPE_REJECT_REMOTE_CLIENTS`
        /// and waits for `justdrop-service` to connect.
        pub fn bind_and_accept(radio_id: &str) -> ProtoResult<Self> {
            Self::bind(radio_id)?.accept()
        }

        /// Returns the bound Windows Named Pipe path.
        pub fn pipe_path(&self) -> &str {
            &self.pipe_path
        }

        fn recv_request_packet(
            stream: &mut FramedControlStream<File>,
        ) -> ProtoResult<(u64, ControlRequest)> {
            match stream.recv_packet()?.message {
                ControlWireMessage::Request { id, request } => Ok((id, request)),
                other => Err(RadioError::InvalidHeader(format!(
                    "expected control Request on server pipe, got {other:?}"
                ))),
            }
        }

        fn peek_and_recv(
            stream: &mut FramedControlStream<File>,
        ) -> ProtoResult<Option<(u64, ControlRequest)>> {
            let mut avail = 0u32;
            let handle = stream.get_ref().as_raw_handle();
            // SAFETY: `stream` holds the owned `File` handle under the mutex guard.
            let ok = unsafe {
                PeekNamedPipe(
                    handle,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &mut avail,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(RadioError::Disconnected);
            }
            if avail == 0 {
                return Ok(None);
            }
            Self::recv_request_packet(stream).map(Some)
        }
    }

    impl ControlServer for NamedPipeControlServer {
        fn recv_request(&self) -> ProtoResult<(u64, ControlRequest)> {
            let mut stream = self.stream.lock().map_err(|_| RadioError::Disconnected)?;
            Self::recv_request_packet(&mut stream)
        }

        fn recv_request_timeout(
            &self,
            timeout: Duration,
        ) -> ProtoResult<Option<(u64, ControlRequest)>> {
            if timeout.is_zero() {
                let mut stream = self.stream.lock().map_err(|_| RadioError::Disconnected)?;
                return Self::peek_and_recv(&mut stream);
            }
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
