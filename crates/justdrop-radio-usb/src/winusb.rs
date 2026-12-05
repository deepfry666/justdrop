//! Real Windows WinUSB + SetupAPI transport backend (`#[cfg(windows)]`).
//!
//! Uses Microsoft's built-in `winusb.sys` via `windows::Win32::Devices::Usb` and
//! `windows::Win32::Devices::DeviceAndDriverInstallation` (MIT/Apache-2.0 licensed,
//! zero GPL/LGPL dependencies such as `rusb`/`libusb1-sys`).

#[cfg(windows)]
mod platform {
    use crate::device::parse_vid_pid_from_path;
    use crate::error::{Result, UsbRadioError};
    use crate::usb::{UsbDeviceInfo, UsbEndpointInfo, UsbEnumerator, UsbTransport};
    use std::ffi::{OsStr, c_void};
    use std::mem::{offset_of, size_of};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Mutex;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows::Win32::Devices::Usb::{
        GUID_DEVINTERFACE_USB_DEVICE, PIPE_TRANSFER_TIMEOUT, RAW_IO, SHORT_PACKET_TERMINATE,
        USB_INTERFACE_DESCRIPTOR, USBD_PIPE_TYPE, UsbdPipeTypeBulk, WINUSB_INTERFACE_HANDLE,
        WINUSB_PIPE_INFORMATION, WINUSB_SETUP_PACKET, WinUsb_ControlTransfer, WinUsb_Free,
        WinUsb_Initialize, WinUsb_QueryInterfaceSettings, WinUsb_QueryPipe, WinUsb_ReadPipe,
        WinUsb_ResetPipe, WinUsb_SetPipePolicy, WinUsb_WritePipe,
    };
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_DEVICE_NOT_CONNECTED, ERROR_GEN_FAILURE, ERROR_INSUFFICIENT_BUFFER,
        ERROR_NO_MORE_ITEMS, ERROR_SEM_TIMEOUT, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::core::PCWSTR;

    /// Vendor Device-to-Host control transfer (`bmRequestType = 0xC0`).
    const USB_REQ_TYPE_VENDOR_IN: u8 = 0xC0;

    /// Vendor Host-to-Device control transfer (`bmRequestType = 0x40`).
    const USB_REQ_TYPE_VENDOR_OUT: u8 = 0x40;

    /// Default Bulk IN transfer timeout (ms) so the RX loop remains responsive to stop signals.
    const DEFAULT_BULK_IN_TIMEOUT_MS: u32 = 250;

    /// Default Bulk OUT transfer timeout (ms).
    const DEFAULT_BULK_OUT_TIMEOUT_MS: u32 = 2000;

    /// Safety cap on SetupAPI interface detail buffer size (64 KiB).
    const MAX_INTERFACE_DETAIL_BYTES: u32 = 64 * 1024;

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

    /// Real Windows WinUSB user-mode transport backed by `WinUsb_*` Win32 APIs.
    ///
    /// Field drop order is significant: `winusb` is dropped BEFORE `device_handle` so
    /// `WinUsb_Free` always executes while the underlying Win32 device handle is still open.
    pub struct WinUsbTransport {
        // NOTE: Keep `winusb` declared BEFORE `device_handle` for deterministic Rust drop order!
        winusb: OwnedWinUsbHandle,
        _device_handle: OwnedWin32Handle,
        info: UsbDeviceInfo,
        endpoints: UsbEndpointInfo,
        control_lock: Mutex<()>,
    }

    // SAFETY: WinUSB supports concurrent bulk IN/OUT transfers on distinct pipes, and all
    // control-pipe (EP0) transfers are serialized by `self.control_lock`.
    unsafe impl Send for WinUsbTransport {}
    unsafe impl Sync for WinUsbTransport {}

    impl WinUsbTransport {
        /// Opens a WinUSB device by its enumerated [`UsbDeviceInfo`], discovers its bulk pipes,
        /// and configures `RAW_IO`, `SHORT_PACKET_TERMINATE`, and `PIPE_TRANSFER_TIMEOUT`.
        pub fn open(info: UsbDeviceInfo) -> Result<Self> {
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
                UsbRadioError::Transport(format!(
                    "CreateFileW failed for '{}': {e}",
                    info.device_path
                ))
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
                UsbRadioError::Transport(format!(
                    "WinUsb_Initialize failed for '{}' (ensure WinUSB driver is bound): {e}",
                    info.device_path
                ))
            })?;
            let winusb = OwnedWinUsbHandle(raw_winusb);

            let endpoints = query_and_configure_pipes(winusb.raw())?;

            Ok(Self {
                winusb,
                _device_handle: device_handle,
                info,
                endpoints,
                control_lock: Mutex::new(()),
            })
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

            // `WinUsb_ControlTransfer` takes a mutable buffer slice even for Host-to-Device transfers.
            let mut scratch = data.to_vec();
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
                    Some(&mut scratch),
                    Some(&mut transferred),
                    None,
                )
            }
            .map_err(|e| map_win32_error("WinUsb_ControlTransfer(OUT)", e))?;
            Ok((transferred as usize).min(scratch.len()))
        }

        fn bulk_in(&self, pipe_id: u8, buf: &mut [u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut transferred = 0u32;
            // SAFETY: `self.winusb` is valid and `buf` is exclusively borrowed.
            let res = unsafe {
                WinUsb_ReadPipe(
                    self.winusb.raw(),
                    pipe_id,
                    Some(buf),
                    Some(&mut transferred),
                    None,
                )
            };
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

    fn enumerate_winusb_devices() -> Result<Vec<UsbDeviceInfo>> {
        // SAFETY: Querying present USB device interfaces using the standard Win32 GUID.
        let dev_info_raw = unsafe {
            SetupDiGetClassDevsW(
                Some(&GUID_DEVINTERFACE_USB_DEVICE),
                PCWSTR::null(),
                None,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        }
        .map_err(|e| map_win32_error("SetupDiGetClassDevsW", e))?;
        let dev_info = DevInfoGuard(dev_info_raw);

        let mut devices = Vec::new();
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
                    &GUID_DEVINTERFACE_USB_DEVICE,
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
            // First call queries the required byte length (expected to fail with ERROR_INSUFFICIENT_BUFFER).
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

            // Allocate an 8-byte aligned buffer (`Vec<u64>`) so casting to `SP_DEVICE_INTERFACE_DETAIL_DATA_W`
            // satisfies strict alignment requirements on all Windows architectures.
            let alloc_bytes =
                (required_size as usize).max(size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>());
            let word_count = alloc_bytes.div_ceil(size_of::<u64>());
            let mut aligned_buf = vec![0u64; word_count];
            let detail_ptr = aligned_buf
                .as_mut_ptr()
                .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            let mut returned_size = 0u32;

            // SAFETY: `aligned_buf` is 8-byte aligned and sized >= `required_size`.
            unsafe {
                (*detail_ptr).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
                let detail_res = SetupDiGetDeviceInterfaceDetailW(
                    dev_info.0,
                    &iface_data,
                    Some(detail_ptr),
                    required_size,
                    Some(&mut returned_size),
                    None,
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

                if let Some((vid, pid)) = parse_vid_pid_from_path(&device_path)
                    && let Some(info) = UsbDeviceInfo::from_vid_pid(vid, pid, device_path)
                {
                    devices.push(info);
                }
            }
        }

        Ok(devices)
    }

    fn is_win32_code(err: &windows::core::Error, expected: WIN32_ERROR) -> bool {
        err.code() == expected.to_hresult()
    }

    fn map_win32_error(op: &str, err: windows::core::Error) -> UsbRadioError {
        if is_win32_code(&err, ERROR_DEVICE_NOT_CONNECTED) || is_win32_code(&err, ERROR_GEN_FAILURE)
        {
            UsbRadioError::Disconnected(format!("{op}: {err}"))
        } else {
            UsbRadioError::Transport(format!("{op}: {err}"))
        }
    }
}

#[cfg(windows)]
pub use platform::{WinUsbEnumerator, WinUsbTransport};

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
