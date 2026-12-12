//! Real Windows WinUSB + SetupAPI transport backend (`#[cfg(windows)]`) and portable
//! non-blocking asynchronous Bulk IN pump ([`AsyncRxPump`]).
//!
//! Uses Microsoft's built-in `winusb.sys` via `windows::Win32::Devices::Usb` and
//! `windows::Win32::Devices::DeviceAndDriverInstallation` (MIT/Apache-2.0 licensed,
//! zero GPL/LGPL dependencies such as `rusb`/`libusb1-sys`).

use crate::error::{Result, UsbRadioError};
use crate::usb::UsbDeviceInfo;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Maximum queued raw Bulk IN USB transfers buffered by [`AsyncRxPump`] before oldest packets
/// are dropped to preserve fresh AWDL synchronization frames.
pub const ASYNC_RX_QUEUE_CAPACITY: usize = 128;

/// Returns `true` if a raw Win32 error code represents physical USB surprise removal,
/// device reset, or an aborted pipe due to disconnection.
///
/// Covers:
/// - `2` (`ERROR_FILE_NOT_FOUND`)
/// - `21` (`ERROR_NOT_READY`)
/// - `22` (`ERROR_BAD_COMMAND`)
/// - `31` (`ERROR_GEN_FAILURE`)
/// - `433` (`ERROR_NO_SUCH_DEVICE`)
/// - `995` (`ERROR_OPERATION_ABORTED`)
/// - `1167` (`ERROR_DEVICE_NOT_CONNECTED`)
pub const fn is_disconnect_win32_code(code: u32) -> bool {
    matches!(code, 2 | 21 | 22 | 31 | 433 | 995 | 1167)
}

/// Formats an actionable error when a USB adapter cannot be opened with `winusb.sys`
/// (e.g., pre-modeswitch `0BDA:1A2B`/`1A2C` bound to `usbstor.sys`, or a Wi-Fi dongle still
/// bound to the vendor NDIS driver instead of `winusb.sys`).
pub fn format_non_winusb_driver_error(
    info: &UsbDeviceInfo,
    bound_service: Option<&str>,
    os_detail: &str,
) -> UsbRadioError {
    let svc_lower = bound_service
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let is_mass_storage = info.chipset.needs_modeswitch()
        || matches!(svc_lower.as_deref(), Some("usbstor" | "cdrom" | "uaspstor"));

    if is_mass_storage {
        let svc_desc = bound_service.unwrap_or("usbstor.sys");
        return UsbRadioError::ModeswitchFailed {
            vid: info.vid,
            pid: info.pid,
            reason: format!(
                "device '{}' is bound to '{svc_desc}' (USB virtual driver CD-ROM mode, not winusb.sys). \
                 Eject the Realtek virtual CD-ROM drive (via JustDrop auto-eject or File Explorer -> Eject) \
                 so the dongle re-enumerates in Wi-Fi mode, then bind WinUSB (winusb.sys) to the Wi-Fi interface ({os_detail})",
                info.device_path
            ),
        };
    }

    if let Some(svc) = bound_service.map(str::trim).filter(|s| !s.is_empty())
        && !svc.eq_ignore_ascii_case("winusb")
    {
        return UsbRadioError::Transport(format!(
            "cannot open '{}' ({}) with WinUSB: device is currently bound to driver '{svc}' \
             instead of 'WinUSB' (winusb.sys). Bind WinUSB to this adapter (e.g., via Zadig or \
             JustDrop's USB driver setup) before starting justdrop-radio-usb ({os_detail})",
            info.device_path,
            info.vid_pid_string()
        ));
    }

    UsbRadioError::Transport(format!(
        "WinUsb_Initialize failed for '{}' ({}) — ensure the WinUSB driver (winusb.sys) is bound: {os_detail}",
        info.device_path,
        info.vid_pid_string()
    ))
}

#[derive(Default)]
struct RxPumpQueue {
    packets: VecDeque<Vec<u8>>,
    dropped: u64,
    fatal_disconnect: Option<String>,
}

struct RxPumpShared {
    streaming: AtomicBool,
    shutdown: AtomicBool,
    aborting: AtomicBool,
    generation: AtomicU64,
    queue: Mutex<RxPumpQueue>,
    wake: Condvar,
}

/// Dedicated background Bulk IN reader thread feeding a non-blocking bounded packet queue.
///
/// Decouples blocking OS USB Bulk IN reads (`WinUsb_ReadPipe`) from the radio daemon's single-
/// threaded AWDL channel-hopping loop so `try_recv_frame` always returns in `< 1 ms`.
pub struct AsyncRxPump {
    shared: Arc<RxPumpShared>,
    abort_fn: Arc<dyn Fn() + Send + Sync>,
    thread: Option<JoinHandle<()>>,
}

impl AsyncRxPump {
    /// Spawns a background Bulk IN worker invoking `read_fn(&mut buf)` whenever streaming is
    /// enabled. `abort_fn` is called when disabling streaming or dropping the pump so an
    /// in-flight blocking read unwinds promptly without being misclassified as a disconnect.
    pub fn spawn<R, A>(buf_size: usize, mut read_fn: R, abort_fn: A) -> Self
    where
        R: FnMut(&mut [u8]) -> Result<usize> + Send + 'static,
        A: Fn() + Send + Sync + 'static,
    {
        let shared = Arc::new(RxPumpShared {
            streaming: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            aborting: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            queue: Mutex::new(RxPumpQueue::default()),
            wake: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let buf_len = buf_size.max(512);

        let thread = std::thread::Builder::new()
            .name("justdrop-usb-rx".to_string())
            .spawn(move || {
                let mut buf = vec![0u8; buf_len];
                loop {
                    // Park cheaply on the condvar while RX streaming is paused.
                    {
                        let mut guard = match worker_shared.queue.lock() {
                            Ok(g) => g,
                            Err(_) => break,
                        };
                        while !worker_shared.streaming.load(Ordering::Acquire)
                            && !worker_shared.shutdown.load(Ordering::Acquire)
                        {
                            guard = match worker_shared.wake.wait(guard) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                    }

                    if worker_shared.shutdown.load(Ordering::Acquire) {
                        break;
                    }

                    let read_gen = worker_shared.generation.load(Ordering::Acquire);
                    if !worker_shared.streaming.load(Ordering::Acquire) {
                        continue;
                    }

                    match read_fn(&mut buf) {
                        Ok(0) => {}
                        Ok(n) => {
                            let len = n.min(buf.len());
                            if let Ok(mut q) = worker_shared.queue.lock() {
                                if worker_shared.shutdown.load(Ordering::Acquire)
                                    || !worker_shared.streaming.load(Ordering::Acquire)
                                    || worker_shared.generation.load(Ordering::Acquire) != read_gen
                                {
                                    continue;
                                }
                                if q.packets.len() >= ASYNC_RX_QUEUE_CAPACITY {
                                    q.packets.pop_front();
                                    q.dropped = q.dropped.saturating_add(1);
                                }
                                q.packets.push_back(buf[..len].to_vec());
                            }
                        }
                        Err(UsbRadioError::Disconnected(reason)) => {
                            if let Ok(mut q) = worker_shared.queue.lock() {
                                if worker_shared.shutdown.load(Ordering::Acquire)
                                    || worker_shared.aborting.load(Ordering::Acquire)
                                    || !worker_shared.streaming.load(Ordering::Acquire)
                                    || worker_shared.generation.load(Ordering::Acquire) != read_gen
                                {
                                    // Intentional abort from `set_streaming(false)` or `Drop`.
                                    continue;
                                }
                                if q.fatal_disconnect.is_none() {
                                    q.fatal_disconnect = Some(reason);
                                }
                                worker_shared.streaming.store(false, Ordering::Release);
                            }
                        }
                        Err(_) => {
                            if worker_shared.shutdown.load(Ordering::Acquire)
                                || worker_shared.aborting.load(Ordering::Acquire)
                                || !worker_shared.streaming.load(Ordering::Acquire)
                                || worker_shared.generation.load(Ordering::Acquire) != read_gen
                            {
                                continue;
                            }
                            // Back off briefly on transient USB transport errors so we never hot-spin.
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            })
            .expect("spawn USB async RX pump thread");

        Self {
            shared,
            abort_fn: Arc::new(abort_fn),
            thread: Some(thread),
        }
    }

    /// Enables or disables background Bulk IN reading.
    ///
    /// Disabling streaming triggers `abort_fn` immediately to cancel any in-flight blocking
    /// USB read and clears buffered packets.
    pub fn set_streaming(&self, enabled: bool) {
        if enabled {
            if let Ok(q) = self.shared.queue.lock() {
                if q.fatal_disconnect.is_some() {
                    return;
                }
                self.shared.aborting.store(false, Ordering::Release);
                self.shared.streaming.store(true, Ordering::Release);
            }
            self.shared.wake.notify_all();
        } else {
            self.shared.generation.fetch_add(1, Ordering::AcqRel);
            self.shared.aborting.store(true, Ordering::Release);
            self.shared.streaming.store(false, Ordering::Release);
            (self.abort_fn)();
            if let Ok(mut q) = self.shared.queue.lock() {
                q.packets.clear();
            }
            self.shared.wake.notify_all();
        }
    }

    /// Returns `true` if background Bulk IN streaming is currently active.
    pub fn is_streaming(&self) -> bool {
        self.shared.streaming.load(Ordering::Acquire)
    }

    /// Returns `true` if the background reader recorded an unrecoverable USB disconnect.
    pub fn has_fatal_disconnect(&self) -> bool {
        self.shared
            .queue
            .lock()
            .map(|q| q.fatal_disconnect.is_some())
            .unwrap_or(true)
    }

    /// Returns total Bulk IN packets dropped due to bounded queue overflow.
    pub fn dropped_packets(&self) -> u64 {
        self.shared.queue.lock().map(|q| q.dropped).unwrap_or(0)
    }

    /// Non-blocking dequeue of the next received Bulk IN transfer (truncated to `max_len`).
    ///
    /// Returns `Ok(None)` immediately when no packet is queued, or
    /// `Err(UsbRadioError::Disconnected(_))` once all buffered packets prior to an unplug
    /// have been drained.
    pub fn try_pop(&self, max_len: usize) -> Result<Option<Vec<u8>>> {
        let mut q =
            self.shared.queue.lock().map_err(|_| {
                UsbRadioError::Disconnected("RX pump queue lock poisoned".to_string())
            })?;
        if let Some(mut packet) = q.packets.pop_front() {
            if packet.len() > max_len {
                packet.truncate(max_len);
            }
            return Ok(Some(packet));
        }
        if let Some(ref reason) = q.fatal_disconnect {
            return Err(UsbRadioError::Disconnected(reason.clone()));
        }
        Ok(None)
    }
}

impl Drop for AsyncRxPump {
    fn drop(&mut self) {
        {
            let _guard = self.shared.queue.lock();
            self.shared.generation.fetch_add(1, Ordering::AcqRel);
            self.shared.aborting.store(true, Ordering::Release);
            self.shared.streaming.store(false, Ordering::Release);
            self.shared.shutdown.store(true, Ordering::Release);
        }
        (self.abort_fn)();
        self.shared.wake.notify_all();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::{AsyncRxPump, format_non_winusb_driver_error, is_disconnect_win32_code};
    use crate::device::parse_vid_pid_from_path;
    use crate::error::{Result, UsbRadioError};
    use crate::usb::{UsbDeviceInfo, UsbEndpointInfo, UsbEnumerator, UsbTransport};
    use std::ffi::{OsStr, c_void};
    use std::mem::{offset_of, size_of};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Mutex;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_Device_IDW, CM_Get_Parent, CR_SUCCESS, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
        HDEVINFO, SETUP_DI_REGISTRY_PROPERTY, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA, SPDRP_SERVICE,
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
        SetupDiGetDeviceInterfaceDetailW, SetupDiGetDeviceRegistryPropertyW,
    };
    use windows::Win32::Devices::Usb::{
        GUID_DEVINTERFACE_USB_DEVICE, PIPE_TRANSFER_TIMEOUT, RAW_IO, SHORT_PACKET_TERMINATE,
        USB_INTERFACE_DESCRIPTOR, USBD_PIPE_TYPE, UsbdPipeTypeBulk, WINUSB_INTERFACE_HANDLE,
        WINUSB_PIPE_INFORMATION, WINUSB_SETUP_PACKET, WinUsb_AbortPipe, WinUsb_ControlTransfer,
        WinUsb_Free, WinUsb_Initialize, WinUsb_QueryInterfaceSettings, WinUsb_QueryPipe,
        WinUsb_ReadPipe, WinUsb_ResetPipe, WinUsb_SetPipePolicy, WinUsb_WritePipe,
    };
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_SEM_TIMEOUT,
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::core::{GUID, PCWSTR};

    /// Vendor Device-to-Host control transfer (`bmRequestType = 0xC0`).
    const USB_REQ_TYPE_VENDOR_IN: u8 = 0xC0;

    /// Vendor Host-to-Device control transfer (`bmRequestType = 0x40`).
    const USB_REQ_TYPE_VENDOR_OUT: u8 = 0x40;

    /// Background Bulk IN transfer timeout (ms) so stop/drop cancellation unwinds rapidly even
    /// if an abort races with read re-entry.
    const DEFAULT_BULK_IN_TIMEOUT_MS: u32 = 50;

    /// Default Bulk OUT transfer timeout (ms).
    const DEFAULT_BULK_OUT_TIMEOUT_MS: u32 = 2000;

    /// Background Bulk IN transfer buffer size (64 KiB, covers both `rtw88` 32 KiB and `rtw89` 64 KiB).
    const ASYNC_BULK_IN_BUF_BYTES: usize = 64 * 1024;

    /// Safety cap on SetupAPI interface detail buffer size (64 KiB).
    const MAX_INTERFACE_DETAIL_BYTES: u32 = 64 * 1024;

    /// Standard Windows `GUID_DEVINTERFACE_CDROM` (`{53F56308-B6BF-11D0-94F2-00A0C91EFB8B}`).
    const GUID_DEVINTERFACE_CDROM: GUID =
        GUID::from_u128(0x53f5_6308_b6bf_11d0_94f2_00a0_c91e_fb8b);

    /// Windows Storage IOCTL `IOCTL_STORAGE_EJECT_MEDIA` (`CTL_CODE(IOCTL_STORAGE_BASE, 0x0202, METHOD_BUFFERED, FILE_READ_ACCESS)`).
    const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002D_4808;

    /// Send+Sync raw handle wrapper used strictly inside `AsyncRxPump`'s worker thread, which
    /// is guaranteed by Rust field drop order to join BEFORE `OwnedWinUsbHandle` is freed.
    #[derive(Clone, Copy)]
    struct RawWinUsbHandle(usize);

    impl RawWinUsbHandle {
        fn new(h: WINUSB_INTERFACE_HANDLE) -> Self {
            Self(h.0 as usize)
        }

        fn as_raw(self) -> WINUSB_INTERFACE_HANDLE {
            WINUSB_INTERFACE_HANDLE(self.0 as *mut c_void)
        }
    }

    struct DevInfoGuard(HDEVINFO);

    impl Drop for DevInfoGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid HDEVINFO returned by `SetupDiGetClassDevsW`.
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
    }

    struct OwnedWin32Handle(HANDLE);

    impl OwnedWin32Handle {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedWin32Handle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Closing our owned Win32 file handle once on drop.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedWinUsbHandle(WINUSB_INTERFACE_HANDLE);

    impl OwnedWinUsbHandle {
        fn raw(&self) -> WINUSB_INTERFACE_HANDLE {
            self.0
        }
    }

    impl Drop for OwnedWinUsbHandle {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                // SAFETY: Freeing our owned WinUSB interface handle before the underlying file handle closes.
                unsafe {
                    let _ = WinUsb_Free(self.0);
                }
            }
        }
    }

    /// Windows SetupAPI enumerator discovering attached Tier 1 Realtek USB Wi-Fi adapters
    /// bound to `winusb.sys` (or pre-modeswitch virtual CD-ROM interfaces).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinUsbEnumerator;

    impl WinUsbEnumerator {
        /// Creates a new [`WinUsbEnumerator`].
        pub const fn new() -> Self {
            Self
        }
    }

    impl UsbEnumerator for WinUsbEnumerator {
        fn enumerate(&self) -> Result<Vec<UsbDeviceInfo>> {
            enumerate_winusb_devices()
        }

        fn open(&self, info: &UsbDeviceInfo) -> Result<Box<dyn UsbTransport>> {
            let transport = WinUsbTransport::open(info.clone())?;
            Ok(Box::new(transport))
        }
    }

    /// Real Windows WinUSB user-mode transport backed by `WinUsb_*` Win32 APIs and a dedicated
    /// background Bulk IN reader thread ([`AsyncRxPump`]).
    ///
    /// **Field drop order is critical**:
    /// 1. `rx_pump` drops FIRST so the background Bulk IN thread aborts (`WinUsb_AbortPipe`) and
    ///    joins cleanly while `winusb` and `_device_handle` are still open.
    /// 2. `winusb` drops SECOND (`WinUsb_Free`) while `_device_handle` is still open.
    /// 3. `_device_handle` drops LAST (`CloseHandle`).
    pub struct WinUsbTransport {
        // NOTE: Keep declaration order `rx_pump` -> `winusb` -> `_device_handle`!
        rx_pump: Option<AsyncRxPump>,
        winusb: OwnedWinUsbHandle,
        _device_handle: OwnedWin32Handle,
        info: UsbDeviceInfo,
        endpoints: UsbEndpointInfo,
        control_lock: Mutex<()>,
    }

    // SAFETY: WinUSB supports concurrent bulk IN/OUT transfers on distinct pipes, `rx_pump`
    // owns Bulk IN reads while streaming, and all EP0 control transfers are serialized by `control_lock`.
    unsafe impl Send for WinUsbTransport {}
    unsafe impl Sync for WinUsbTransport {}

    impl WinUsbTransport {
        /// Opens a WinUSB device by its enumerated [`UsbDeviceInfo`], verifies it is bound to
        /// `winusb.sys`, discovers its bulk pipes, configures `RAW_IO`, `SHORT_PACKET_TERMINATE`,
        /// and `PIPE_TRANSFER_TIMEOUT`, and starts the background RX pump for Wi-Fi adapters.
        pub fn open(info: UsbDeviceInfo) -> Result<Self> {
            let bound_service = query_usb_driver_service(&info.device_path);
            if let Some(ref svc) = bound_service
                && !svc.eq_ignore_ascii_case("winusb")
            {
                return Err(format_non_winusb_driver_error(
                    &info,
                    Some(svc),
                    "bound driver service is not WinUSB",
                ));
            }

            let wide_path: Vec<u16> = OsStr::new(&info.device_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: `wide_path` is a NUL-terminated UTF-16 device interface path.
            let raw_handle = unsafe {
                CreateFileW(
                    PCWSTR(wide_path.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                    None,
                )
            }
            .map_err(|e| {
                let detail = format!("CreateFileW failed: {e}");
                if bound_service.is_some() || info.chipset.needs_modeswitch() {
                    format_non_winusb_driver_error(&info, bound_service.as_deref(), &detail)
                } else {
                    map_win32_error(&format!("CreateFileW('{}')", info.device_path), e)
                }
            })?;

            if raw_handle == INVALID_HANDLE_VALUE {
                return Err(UsbRadioError::Transport(format!(
                    "CreateFileW returned INVALID_HANDLE_VALUE for '{}'",
                    info.device_path
                )));
            }
            let device_handle = OwnedWin32Handle(raw_handle);

            let mut raw_winusb = WINUSB_INTERFACE_HANDLE::default();
            // SAFETY: `device_handle` was opened with `FILE_FLAG_OVERLAPPED`.
            unsafe { WinUsb_Initialize(device_handle.raw(), &mut raw_winusb) }.map_err(|e| {
                format_non_winusb_driver_error(&info, bound_service.as_deref(), &e.to_string())
            })?;
            let winusb = OwnedWinUsbHandle(raw_winusb);

            let endpoints = query_and_configure_pipes(winusb.raw())?;

            let rx_pump = if info.chipset.is_ready_radio() {
                let raw_handle = RawWinUsbHandle::new(winusb.raw());
                let bulk_in_pipe = endpoints.bulk_in;
                Some(AsyncRxPump::spawn(
                    ASYNC_BULK_IN_BUF_BYTES,
                    move |buf| read_pipe_once(raw_handle.as_raw(), bulk_in_pipe, buf),
                    move || {
                        // SAFETY: `rx_pump` is joined in `Drop` before `winusb` is freed.
                        unsafe {
                            let _ = WinUsb_AbortPipe(raw_handle.as_raw(), bulk_in_pipe);
                        }
                    },
                ))
            } else {
                None
            };

            Ok(Self {
                rx_pump,
                winusb,
                _device_handle: device_handle,
                info,
                endpoints,
                control_lock: Mutex::new(()),
            })
        }
    }

    fn read_pipe_once(
        winusb: WINUSB_INTERFACE_HANDLE,
        pipe_id: u8,
        buf: &mut [u8],
    ) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut transferred = 0u32;
        // SAFETY: `winusb` is valid for the lifetime of this call and `buf` is exclusively borrowed.
        let res =
            unsafe { WinUsb_ReadPipe(winusb, pipe_id, Some(buf), Some(&mut transferred), None) };
        match res {
            Ok(()) => Ok((transferred as usize).min(buf.len())),
            Err(err) => {
                if is_win32_code(&err, ERROR_SEM_TIMEOUT) {
                    Ok(0)
                } else {
                    Err(map_win32_error("WinUsb_ReadPipe", err))
                }
            }
        }
    }

    impl UsbTransport for WinUsbTransport {
        fn vendor_read(
            &self,
            request: u8,
            value: u16,
            index: u16,
            buf: &mut [u8],
        ) -> Result<usize> {
            if buf.len() > u16::MAX as usize {
                return Err(UsbRadioError::Transport(format!(
                    "vendor_read length {} exceeds USB control max (65535)",
                    buf.len()
                )));
            }
            let _guard = self
                .control_lock
                .lock()
                .map_err(|_| UsbRadioError::Transport("control lock poisoned".to_string()))?;

            let setup = WINUSB_SETUP_PACKET {
                RequestType: USB_REQ_TYPE_VENDOR_IN,
                Request: request,
                Value: value,
                Index: index,
                Length: buf.len() as u16,
            };
            let mut transferred = 0u32;
            // SAFETY: `self.winusb` is a valid initialized WinUSB handle and `buf` is valid for `buf.len()`.
            unsafe {
                WinUsb_ControlTransfer(
                    self.winusb.raw(),
                    setup,
                    Some(buf),
                    Some(&mut transferred),
                    None,
                )
            }
            .map_err(|e| map_win32_error("WinUsb_ControlTransfer(IN)", e))?;
            Ok((transferred as usize).min(buf.len()))
        }

        fn vendor_write(&self, request: u8, value: u16, index: u16, data: &[u8]) -> Result<usize> {
            if data.len() > u16::MAX as usize {
                return Err(UsbRadioError::Transport(format!(
                    "vendor_write length {} exceeds USB control max (65535)",
                    data.len()
                )));
            }
            let _guard = self
                .control_lock
                .lock()
                .map_err(|_| UsbRadioError::Transport("control lock poisoned".to_string()))?;

            // `WinUsb_ControlTransfer` takes a mutable buffer slice even for Host-to-Device
            // transfers; use a stack buffer for the common <=64B register write path.
            let mut stack_buf = [0u8; 64];
            let mut heap_buf = Vec::new();
            let scratch: &mut [u8] = if data.len() <= stack_buf.len() {
                stack_buf[..data.len()].copy_from_slice(data);
                &mut stack_buf[..data.len()]
            } else {
                heap_buf.extend_from_slice(data);
                &mut heap_buf
            };
            let setup = WINUSB_SETUP_PACKET {
                RequestType: USB_REQ_TYPE_VENDOR_OUT,
                Request: request,
                Value: value,
                Index: index,
                Length: scratch.len() as u16,
            };
            let mut transferred = 0u32;
            // SAFETY: `self.winusb` is valid and `scratch` is exclusively owned for the call duration.
            unsafe {
                WinUsb_ControlTransfer(
                    self.winusb.raw(),
                    setup,
                    Some(scratch),
                    Some(&mut transferred),
                    None,
                )
            }
            .map_err(|e| map_win32_error("WinUsb_ControlTransfer(OUT)", e))?;
            Ok((transferred as usize).min(scratch.len()))
        }

        fn set_rx_streaming(&self, enabled: bool) {
            if let Some(ref pump) = self.rx_pump {
                pump.set_streaming(enabled);
            }
        }

        fn try_recv_bulk_in(&self, pipe_id: u8, max_len: usize) -> Result<Option<Vec<u8>>> {
            if let Some(ref pump) = self.rx_pump
                && pipe_id == self.endpoints.bulk_in
                && (pump.is_streaming() || pump.has_fatal_disconnect())
            {
                return pump.try_pop(max_len);
            }
            let mut buf = vec![0u8; max_len];
            let n = read_pipe_once(self.winusb.raw(), pipe_id, &mut buf)?;
            if n == 0 {
                Ok(None)
            } else {
                buf.truncate(n);
                Ok(Some(buf))
            }
        }

        fn bulk_in(&self, pipe_id: u8, buf: &mut [u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if let Some(ref pump) = self.rx_pump
                && pipe_id == self.endpoints.bulk_in
                && (pump.is_streaming() || pump.has_fatal_disconnect())
            {
                return match pump.try_pop(buf.len())? {
                    Some(pkt) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok(n)
                    }
                    None => Ok(0),
                };
            }
            read_pipe_once(self.winusb.raw(), pipe_id, buf)
        }

        fn bulk_out(&self, pipe_id: u8, data: &[u8]) -> Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            let mut transferred = 0u32;
            // SAFETY: `self.winusb` is valid and `data` is readable for `data.len()` bytes.
            unsafe {
                WinUsb_WritePipe(
                    self.winusb.raw(),
                    pipe_id,
                    data,
                    Some(&mut transferred),
                    None,
                )
            }
            .map_err(|e| map_win32_error("WinUsb_WritePipe", e))?;
            Ok(transferred as usize)
        }

        fn reset_pipe(&self, pipe_id: u8) -> Result<()> {
            // SAFETY: `self.winusb` is valid.
            unsafe { WinUsb_ResetPipe(self.winusb.raw(), pipe_id) }
                .map_err(|e| map_win32_error("WinUsb_ResetPipe", e))
        }

        fn endpoints(&self) -> UsbEndpointInfo {
            self.endpoints
        }

        fn device_info(&self) -> &UsbDeviceInfo {
            &self.info
        }
    }

    fn query_and_configure_pipes(winusb: WINUSB_INTERFACE_HANDLE) -> Result<UsbEndpointInfo> {
        let mut iface_desc = USB_INTERFACE_DESCRIPTOR::default();
        // SAFETY: `winusb` is initialized and `iface_desc` is stack-allocated.
        unsafe { WinUsb_QueryInterfaceSettings(winusb, 0, &mut iface_desc) }
            .map_err(|e| map_win32_error("WinUsb_QueryInterfaceSettings", e))?;

        let mut bulk_in: Option<u8> = None;
        let mut bulk_outs: Vec<u8> = Vec::new();
        let mut max_packet_size: u16 = 512;

        for pipe_index in 0..iface_desc.bNumEndpoints {
            let mut pipe_info = WINUSB_PIPE_INFORMATION::default();
            // SAFETY: `pipe_index < iface_desc.bNumEndpoints`.
            unsafe { WinUsb_QueryPipe(winusb, 0, pipe_index, &mut pipe_info) }
                .map_err(|e| map_win32_error("WinUsb_QueryPipe", e))?;

            if pipe_info.PipeType != USBD_PIPE_TYPE(UsbdPipeTypeBulk.0) {
                continue;
            }
            max_packet_size = max_packet_size.max(pipe_info.MaximumPacketSize);

            let pipe_id = pipe_info.PipeId;
            if (pipe_id & 0x80) != 0 {
                if bulk_in.is_none() {
                    bulk_in = Some(pipe_id);
                }
                let raw_io: u8 = 1;
                let timeout_ms: u32 = DEFAULT_BULK_IN_TIMEOUT_MS;
                // SAFETY: Passing valid scalar policy buffers with matching lengths.
                unsafe {
                    let _ = WinUsb_SetPipePolicy(
                        winusb,
                        pipe_id,
                        RAW_IO,
                        size_of::<u8>() as u32,
                        (&raw_io as *const u8).cast::<c_void>(),
                    );
                    let _ = WinUsb_SetPipePolicy(
                        winusb,
                        pipe_id,
                        PIPE_TRANSFER_TIMEOUT,
                        size_of::<u32>() as u32,
                        (&timeout_ms as *const u32).cast::<c_void>(),
                    );
                }
            } else {
                bulk_outs.push(pipe_id);
                let short_pkt: u8 = 1;
                let timeout_ms: u32 = DEFAULT_BULK_OUT_TIMEOUT_MS;
                // SAFETY: Passing valid scalar policy buffers with matching lengths.
                unsafe {
                    let _ = WinUsb_SetPipePolicy(
                        winusb,
                        pipe_id,
                        SHORT_PACKET_TERMINATE,
                        size_of::<u8>() as u32,
                        (&short_pkt as *const u8).cast::<c_void>(),
                    );
                    let _ = WinUsb_SetPipePolicy(
                        winusb,
                        pipe_id,
                        PIPE_TRANSFER_TIMEOUT,
                        size_of::<u32>() as u32,
                        (&timeout_ms as *const u32).cast::<c_void>(),
                    );
                }
            }
        }

        let bulk_in = bulk_in.ok_or_else(|| {
            UsbRadioError::Transport("WinUSB interface has no Bulk IN endpoint".to_string())
        })?;
        let bulk_out_be = *bulk_outs.first().ok_or_else(|| {
            UsbRadioError::Transport("WinUSB interface has no Bulk OUT endpoint".to_string())
        })?;

        Ok(UsbEndpointInfo {
            bulk_in,
            bulk_out_be,
            bulk_out_hi: bulk_outs.get(1).copied(),
            bulk_out_vi: bulk_outs.get(2).copied(),
            bulk_out_vo: bulk_outs.get(3).copied(),
            max_packet_size,
            is_superspeed: max_packet_size >= 1024,
        })
    }

    fn read_dev_reg_string(
        dev_info: HDEVINFO,
        dev_data: &SP_DEVINFO_DATA,
        prop: SETUP_DI_REGISTRY_PROPERTY,
    ) -> Option<String> {
        let mut required = 0u32;
        // SAFETY: Querying required byte size for a SetupAPI device registry property.
        let _ = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info,
                dev_data,
                prop,
                None,
                None,
                Some(&mut required),
            )
        };
        if required == 0 || required > MAX_INTERFACE_DETAIL_BYTES {
            return None;
        }
        let mut buf = vec![0u8; required as usize];
        // SAFETY: `buf` is sized to `required` bytes.
        let ok = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info,
                dev_data,
                prop,
                None,
                Some(&mut buf),
                Some(&mut required),
            )
        };
        if ok.is_err() {
            return None;
        }
        let utf16: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let nul_pos = utf16.iter().position(|&c| c == 0).unwrap_or(utf16.len());
        let text = String::from_utf16_lossy(&utf16[..nul_pos])
            .trim()
            .to_string();
        if text.is_empty() { None } else { Some(text) }
    }

    fn enumerate_interface_paths_with_devinfo(
        interface_guid: &GUID,
    ) -> Result<(DevInfoGuard, Vec<(String, SP_DEVINFO_DATA)>)> {
        // SAFETY: Querying present device interfaces for `interface_guid`.
        let dev_info_raw = unsafe {
            SetupDiGetClassDevsW(
                Some(interface_guid),
                PCWSTR::null(),
                None,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        }
        .map_err(|e| map_win32_error("SetupDiGetClassDevsW", e))?;
        let dev_info = DevInfoGuard(dev_info_raw);

        let mut results = Vec::new();
        let mut index = 0u32;

        loop {
            let mut iface_data = SP_DEVICE_INTERFACE_DATA {
                cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };

            // SAFETY: `dev_info.0` is valid and `iface_data.cbSize` is initialized.
            let enum_res = unsafe {
                SetupDiEnumDeviceInterfaces(
                    dev_info.0,
                    None,
                    interface_guid,
                    index,
                    &mut iface_data,
                )
            };
            if let Err(err) = enum_res {
                if is_win32_code(&err, ERROR_NO_MORE_ITEMS) {
                    break;
                }
                return Err(map_win32_error("SetupDiEnumDeviceInterfaces", err));
            }
            index = index.saturating_add(1);

            let mut required_size = 0u32;
            let size_res = unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    dev_info.0,
                    &iface_data,
                    None,
                    0,
                    Some(&mut required_size),
                    None,
                )
            };
            if let Err(err) = size_res
                && !is_win32_code(&err, ERROR_INSUFFICIENT_BUFFER)
            {
                continue;
            }

            let min_size = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath) as u32 + 2;
            if required_size < min_size || required_size > MAX_INTERFACE_DETAIL_BYTES {
                continue;
            }

            let alloc_bytes =
                (required_size as usize).max(size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>());
            let word_count = alloc_bytes.div_ceil(size_of::<u64>());
            let mut aligned_buf = vec![0u64; word_count];
            let detail_ptr = aligned_buf
                .as_mut_ptr()
                .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            let mut returned_size = 0u32;
            let mut dev_data = SP_DEVINFO_DATA {
                cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };

            // SAFETY: `aligned_buf` is 8-byte aligned and sized >= `required_size`.
            unsafe {
                (*detail_ptr).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
                let detail_res = SetupDiGetDeviceInterfaceDetailW(
                    dev_info.0,
                    &iface_data,
                    Some(detail_ptr),
                    required_size,
                    Some(&mut returned_size),
                    Some(&mut dev_data),
                );
                if detail_res.is_err() {
                    continue;
                }

                let path_offset = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
                let effective_len = if returned_size > 0 {
                    (returned_size as usize).min(required_size as usize)
                } else {
                    required_size as usize
                };
                if effective_len <= path_offset {
                    continue;
                }
                let byte_len = effective_len - path_offset;
                let u16_max_len = byte_len / size_of::<u16>();
                let path_ptr = (aligned_buf.as_ptr().cast::<u8>().add(path_offset)).cast::<u16>();
                let slice = std::slice::from_raw_parts(path_ptr, u16_max_len);
                let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let device_path = String::from_utf16_lossy(&slice[..nul_pos]);
                results.push((device_path, dev_data));
            }
        }

        Ok((dev_info, results))
    }

    /// Queries the Windows kernel driver service name (`SPDRP_SERVICE`, e.g., `"WinUSB"`,
    /// `"USBSTOR"`, or `"rtwlanu"`) bound to `device_path`.
    pub fn query_usb_driver_service(device_path: &str) -> Option<String> {
        let (dev_info, entries) =
            enumerate_interface_paths_with_devinfo(&GUID_DEVINTERFACE_USB_DEVICE).ok()?;
        for (path, dev_data) in entries {
            if path.eq_ignore_ascii_case(device_path) {
                return read_dev_reg_string(dev_info.0, &dev_data, SPDRP_SERVICE);
            }
        }
        None
    }

    fn dev_inst_matches_vid_pid(mut dev_inst: u32, vid: u16, pid: u16) -> bool {
        let mut id_buf = [0u16; 512];
        for _ in 0..5 {
            // SAFETY: `id_buf` is valid UTF-16 storage for `CM_Get_Device_IDW`.
            if unsafe { CM_Get_Device_IDW(dev_inst, &mut id_buf, 0) } == CR_SUCCESS {
                let nul_pos = id_buf.iter().position(|&c| c == 0).unwrap_or(id_buf.len());
                let id_str = String::from_utf16_lossy(&id_buf[..nul_pos]);
                if parse_vid_pid_from_path(&id_str) == Some((vid, pid)) {
                    return true;
                }
            }
            let mut parent = 0u32;
            // SAFETY: Walking PnP parent device instance handle.
            if unsafe { CM_Get_Parent(&mut parent, dev_inst, 0) } != CR_SUCCESS || parent == 0 {
                break;
            }
            dev_inst = parent;
        }
        false
    }

    /// Safely ejects a Realtek pre-modeswitch virtual driver CD-ROM (`0BDA:1A2B` / `0BDA:1A2C`)
    /// bound to Windows' `usbstor.sys` / `cdrom.sys` stack via `IOCTL_STORAGE_EJECT_MEDIA`.
    ///
    /// Matches only CD-ROM interfaces whose PnP ancestor device ID matches `(info.vid, info.pid)`
    /// so unrelated optical drives or USB storage devices are never touched.
    ///
    /// Returns `Ok(true)` if a matching virtual CD-ROM was ejected, `Ok(false)` if no matching
    /// CD-ROM interface was found.
    pub fn try_eject_modeswitch_cdrom(info: &UsbDeviceInfo) -> Result<bool> {
        if !info.chipset.needs_modeswitch() {
            return Ok(false);
        }

        let (_dev_info, cdroms) = enumerate_interface_paths_with_devinfo(&GUID_DEVINTERFACE_CDROM)?;
        for (cdrom_path, dev_data) in cdroms {
            if !dev_inst_matches_vid_pid(dev_data.DevInst, info.vid, info.pid) {
                continue;
            }

            let wide_path: Vec<u16> = OsStr::new(&cdrom_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: Opening the matched Realtek virtual CD-ROM device interface for SCSI eject.
            let handle_res = unsafe {
                CreateFileW(
                    PCWSTR(wide_path.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }
            .or_else(|_| unsafe {
                CreateFileW(
                    PCWSTR(wide_path.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            });

            let raw_handle = match handle_res {
                Ok(h) if h != INVALID_HANDLE_VALUE && !h.0.is_null() => h,
                Ok(_) => {
                    return Err(UsbRadioError::ModeswitchFailed {
                        vid: info.vid,
                        pid: info.pid,
                        reason: format!(
                            "CreateFileW returned INVALID_HANDLE_VALUE for virtual CD-ROM '{cdrom_path}'"
                        ),
                    });
                }
                Err(e) => {
                    return Err(UsbRadioError::ModeswitchFailed {
                        vid: info.vid,
                        pid: info.pid,
                        reason: format!(
                            "failed to open virtual CD-ROM '{cdrom_path}' for SCSI eject: {e}"
                        ),
                    });
                }
            };
            let handle = OwnedWin32Handle(raw_handle);

            let mut returned = 0u32;
            // SAFETY: Sending standard `IOCTL_STORAGE_EJECT_MEDIA` with empty input/output buffers.
            let ioctl_res = unsafe {
                DeviceIoControl(
                    handle.raw(),
                    IOCTL_STORAGE_EJECT_MEDIA,
                    None,
                    0,
                    None,
                    0,
                    Some(&mut returned),
                    None,
                )
            };
            match ioctl_res {
                Ok(()) => return Ok(true),
                Err(e) if is_disconnect_error(&e) => {
                    // Immediate disconnect on eject is normal as the dongle switches to Wi-Fi PID.
                    return Ok(true);
                }
                Err(e) => {
                    return Err(UsbRadioError::ModeswitchFailed {
                        vid: info.vid,
                        pid: info.pid,
                        reason: format!(
                            "IOCTL_STORAGE_EJECT_MEDIA failed for virtual CD-ROM '{cdrom_path}': {e}"
                        ),
                    });
                }
            }
        }

        Ok(false)
    }

    fn enumerate_winusb_devices() -> Result<Vec<UsbDeviceInfo>> {
        let (_dev_info, entries) =
            enumerate_interface_paths_with_devinfo(&GUID_DEVINTERFACE_USB_DEVICE)?;
        let mut devices = Vec::new();
        for (device_path, _dev_data) in entries {
            if let Some((vid, pid)) = parse_vid_pid_from_path(&device_path)
                && let Some(info) = UsbDeviceInfo::from_vid_pid(vid, pid, device_path)
            {
                devices.push(info);
            }
        }
        Ok(devices)
    }

    fn is_win32_code(err: &windows::core::Error, expected: WIN32_ERROR) -> bool {
        err.code() == expected.to_hresult()
    }

    fn is_disconnect_error(err: &windows::core::Error) -> bool {
        WIN32_ERROR::from_error(err).is_some_and(|code| is_disconnect_win32_code(code.0))
    }

    fn map_win32_error(op: &str, err: windows::core::Error) -> UsbRadioError {
        if is_disconnect_error(&err) {
            UsbRadioError::Disconnected(format!("{op}: {err}"))
        } else {
            UsbRadioError::Transport(format!("{op}: {err}"))
        }
    }
}

#[cfg(windows)]
pub use platform::{
    WinUsbEnumerator, WinUsbTransport, query_usb_driver_service, try_eject_modeswitch_cdrom,
};

#[cfg(not(windows))]
mod stub {
    use crate::error::{Result, UsbRadioError};
    use crate::usb::{UsbDeviceInfo, UsbEnumerator, UsbTransport};

    /// Non-Windows placeholder enumerator (WinUSB is only available on Windows; use `--mock` on macOS/Linux).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinUsbEnumerator;

    impl WinUsbEnumerator {
        /// Creates a new [`WinUsbEnumerator`].
        pub const fn new() -> Self {
            Self
        }
    }

    impl UsbEnumerator for WinUsbEnumerator {
        fn enumerate(&self) -> Result<Vec<UsbDeviceInfo>> {
            Ok(Vec::new())
        }

        fn open(&self, info: &UsbDeviceInfo) -> Result<Box<dyn UsbTransport>> {
            Err(UsbRadioError::Transport(format!(
                "WinUSB is only available on Windows (cannot open '{}')",
                info.device_path
            )))
        }
    }
}

#[cfg(not(windows))]
pub use stub::WinUsbEnumerator;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn async_rx_pump_stop_restart_race_does_not_misclassify_intentional_abort() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let first_read = AtomicBool::new(true);

        let pump = AsyncRxPump::spawn(
            512,
            move |buf| {
                if first_read.swap(false, Ordering::AcqRel) {
                    let _ = entered_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                    return Err(UsbRadioError::Disconnected(
                        "ERROR_OPERATION_ABORTED".to_string(),
                    ));
                }
                buf[..4].copy_from_slice(&[1, 2, 3, 4]);
                std::thread::sleep(Duration::from_millis(2));
                Ok(4)
            },
            || {},
        );

        pump.set_streaming(true);
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker entered first read");
        // Stop streaming and immediately restart BEFORE the aborted read unwinds!
        pump.set_streaming(false);
        pump.set_streaming(true);
        // Now unwind the stale aborted read with Disconnected.
        release_tx.send(()).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut received = None;
        while std::time::Instant::now() < deadline {
            match pump.try_pop(512) {
                Ok(Some(pkt)) => {
                    received = Some(pkt);
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => panic!("stale aborted read misclassified as fatal disconnect: {e}"),
            }
        }
        assert_eq!(received.as_deref(), Some(&[1, 2, 3, 4][..]));
        assert!(!pump.has_fatal_disconnect());
    }

    #[test]
    fn async_rx_pump_stop_drops_inflight_stale_packet_atomically() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let first = AtomicBool::new(true);
        let pump = AsyncRxPump::spawn(
            512,
            move |buf| {
                if first.swap(false, Ordering::AcqRel) {
                    let _ = entered_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                    buf[..2].copy_from_slice(&[0xDE, 0xAD]);
                    return Ok(2);
                }
                buf[..2].copy_from_slice(&[0xCA, 0xFE]);
                std::thread::sleep(Duration::from_millis(2));
                Ok(2)
            },
            || {},
        );
        pump.set_streaming(true);
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        pump.set_streaming(false);
        pump.set_streaming(true);
        release_tx.send(()).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if let Some(pkt) = pump.try_pop(512).unwrap() {
                assert_eq!(pkt.as_slice(), &[0xCA, 0xFE]);
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("timed out waiting for fresh post-restart packet");
    }

    #[test]
    fn async_rx_pump_drop_after_stop_never_deadlocks() {
        for _ in 0..32 {
            let pump = AsyncRxPump::spawn(
                512,
                |_buf| {
                    std::thread::sleep(Duration::from_millis(1));
                    Ok(0)
                },
                || {},
            );
            pump.set_streaming(true);
            pump.set_streaming(false);
            drop(pump);
        }
    }
}
