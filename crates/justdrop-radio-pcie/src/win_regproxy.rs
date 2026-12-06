//! Real Windows UMDF 2 `regproxy` transport & SetupAPI enumerator (`#[cfg(windows)]`).
//!
//! Discovers PCIe Wi-Fi adapters bound to `driver/regproxy` via
//! `GUID_DEVINTERFACE_JUSTDROP_REGPROXY` (`{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}`),
//! communicates over buffered `DeviceIoControl` IOCTLs (`0x8000_E000`..=`0x8000_E020`),
//! and guarantees an `IOCTL_REGPROXY_RESET_DMA` hardware kill-switch in `Drop` before
//! `CloseHandle`.

#[cfg(windows)]
mod platform {
    use crate::abi::{
        GUID_DEVINTERFACE_JUSTDROP_REGPROXY, IOCTL_REGPROXY_ALLOC_DMA, IOCTL_REGPROXY_FREE_DMA,
        IOCTL_REGPROXY_GET_DEVICE_INFO, IOCTL_REGPROXY_READ_DMA, IOCTL_REGPROXY_READ_REG,
        IOCTL_REGPROXY_RESET_DMA, IOCTL_REGPROXY_WAIT_IRQ, IOCTL_REGPROXY_WRITE_DMA,
        IOCTL_REGPROXY_WRITE_REG, REGPROXY_ABI_VERSION, REGPROXY_FLAG_DMA_CAPABLE,
        REGPROXY_MAX_DMA_ALIGNMENT, REGPROXY_MAX_DMA_SIZE, REGPROXY_MAX_WAIT_IRQ_MS,
        RegProxyDeviceInfo, RegProxyDmaAllocReq, RegProxyDmaAllocResp, RegProxyDmaFreeReq,
        RegProxyDmaIoHeader, RegProxyRegAccess, RegProxyWaitIrqReq, RegProxyWaitIrqResp,
    };
    use crate::device::{PcieDeviceInfo, parse_pci_ven_dev_from_path};
    use crate::error::{PcieRadioError, Result};
    use crate::regproxy::{
        DmaAllocation, IrqStatus, RegProxyEnumerator, RegProxyTransport, validate_bar_access,
    };
    use std::ffi::{OsStr, c_void};
    use std::mem::{offset_of, size_of};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::Mutex;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_DEVICE_NOT_CONNECTED, ERROR_GEN_FAILURE, ERROR_INSUFFICIENT_BUFFER,
        ERROR_IO_PENDING, ERROR_NO_MORE_ITEMS, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::{
        CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
    };
    use windows::Win32::System::Threading::CreateEventW;
    use windows::core::PCWSTR;

    struct EventGuard(HANDLE);

    impl Drop for EventGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Closing our owned Win32 manual-reset event handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Safety cap on SetupAPI device interface detail buffer size (64 KiB).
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

    /// Windows SetupAPI enumerator discovering PCIe Wi-Fi adapters bound to `justdrop-regproxy`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinRegProxyEnumerator;

    impl WinRegProxyEnumerator {
        /// Creates a new [`WinRegProxyEnumerator`].
        pub const fn new() -> Self {
            Self
        }
    }

    impl RegProxyEnumerator for WinRegProxyEnumerator {
        fn enumerate(&self) -> Result<Vec<PcieDeviceInfo>> {
            enumerate_regproxy_devices()
        }

        fn open_path(&self, device_path: &str) -> Result<Box<dyn RegProxyTransport>> {
            let transport = WinRegProxyTransport::open(device_path)?;
            Ok(Box::new(transport))
        }
    }

    /// Real Windows UMDF 2 `regproxy` transport backed by `CreateFileW` and `DeviceIoControl`.
    ///
    /// Guarantees `IOCTL_REGPROXY_RESET_DMA` is issued in [`Drop`] before calling `CloseHandle`,
    /// providing defense-in-depth alongside the UMDF driver's `EvtFileClose` DMA kill-switch.
    pub struct WinRegProxyTransport {
        handle: HANDLE,
        device_path: String,
        info: RegProxyDeviceInfo,
        io_lock: Mutex<()>,
    }

    // SAFETY: All `DeviceIoControl` calls on `self.handle` are serialized by `self.io_lock`,
    // and the handle is exclusively owned until `Drop`.
    unsafe impl Send for WinRegProxyTransport {}
    unsafe impl Sync for WinRegProxyTransport {}

    impl WinRegProxyTransport {
        /// Opens a `justdrop-regproxy` device interface path exclusively via `CreateFileW`
        /// and verifies `abi_version == REGPROXY_ABI_VERSION`.
        pub fn open(device_path: &str) -> Result<Self> {
            let wide_path: Vec<u16> = OsStr::new(device_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: `wide_path` is a NUL-terminated UTF-16 device interface path.
            // `FILE_SHARE_MODE(0)` matches `regproxy`'s single-client exclusive-open security model.
            // `FILE_FLAG_OVERLAPPED` (Issue #16) enables concurrent `WAIT_IRQ` and immediate
            // cancellation via `CancelIoEx` before `IOCTL_REGPROXY_RESET_DMA` in `Drop`.
            let raw_handle = unsafe {
                CreateFileW(
                    PCWSTR(wide_path.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                    None,
                )
            }
            .map_err(|e| map_win32_error(&format!("CreateFileW('{device_path}')"), e))?;

            if raw_handle == INVALID_HANDLE_VALUE || raw_handle.0.is_null() {
                return Err(PcieRadioError::Transport(format!(
                    "CreateFileW returned INVALID_HANDLE_VALUE for '{device_path}'"
                )));
            }

            let mut transport = Self {
                handle: raw_handle,
                device_path: device_path.to_string(),
                info: RegProxyDeviceInfo::default(),
                io_lock: Mutex::new(()),
            };

            let info = transport.query_device_info_locked()?;
            if info.abi_version != REGPROXY_ABI_VERSION {
                return Err(PcieRadioError::AbiMismatch {
                    expected: REGPROXY_ABI_VERSION,
                    actual: info.abi_version,
                });
            }
            transport.info = info;
            Ok(transport)
        }

        /// Executes an overlapped `DeviceIoControl` with an isolated per-call manual-reset Event
        /// so `WAIT_IRQ` never serializes register I/O or blocks `Drop`'s `RESET_DMA` (Issue #16).
        #[allow(clippy::too_many_arguments)]
        unsafe fn ioctl_overlapped(
            &self,
            op_name: &str,
            code: u32,
            in_ptr: Option<*const c_void>,
            in_len: u32,
            out_ptr: Option<*mut c_void>,
            out_len: u32,
        ) -> Result<u32> {
            let ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                .map_err(|e| map_win32_error("CreateEventW", e))?;
            let _ev_guard = EventGuard(ev);
            let mut ov = OVERLAPPED {
                hEvent: ev,
                ..Default::default()
            };
            let mut bytes_returned = 0u32;

            let res = unsafe {
                DeviceIoControl(
                    self.handle,
                    code,
                    in_ptr,
                    in_len,
                    out_ptr,
                    out_len,
                    Some(&mut bytes_returned),
                    Some(&mut ov),
                )
            };

            match res {
                Ok(()) => Ok(bytes_returned),
                Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => {
                    unsafe { GetOverlappedResult(self.handle, &ov, &mut bytes_returned, true) }
                        .map_err(|e| map_win32_error(op_name, e))?;
                    Ok(bytes_returned)
                }
                Err(err) => Err(map_win32_error(op_name, err)),
            }
        }

        fn query_device_info_locked(&self) -> Result<RegProxyDeviceInfo> {
            let mut out = RegProxyDeviceInfo::default();
            // SAFETY: `self.handle` is an open overlapped regproxy handle; `out` is `#[repr(C)]`.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_GET_DEVICE_INFO",
                    IOCTL_REGPROXY_GET_DEVICE_INFO,
                    None,
                    0,
                    Some((&mut out as *mut RegProxyDeviceInfo).cast::<c_void>()),
                    size_of::<RegProxyDeviceInfo>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyDeviceInfo>() {
                return Err(PcieRadioError::Transport(format!(
                    "short IOCTL_REGPROXY_GET_DEVICE_INFO response: {bytes_returned} bytes"
                )));
            }
            Ok(out)
        }

        fn read_reg(&self, offset: u32, width: u32) -> Result<u32> {
            let bar_index = self.info.bar_index as u32;
            validate_bar_access(bar_index, self.info.bar_length, offset, width)?;
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))?;

            let req = RegProxyRegAccess {
                bar_index,
                offset,
                width,
                value: 0,
            };
            let mut resp = RegProxyRegAccess::default();

            // SAFETY: `req` and `resp` are stack-allocated `#[repr(C)]` structs of exact ABI size.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_READ_REG",
                    IOCTL_REGPROXY_READ_REG,
                    Some((&req as *const RegProxyRegAccess).cast::<c_void>()),
                    size_of::<RegProxyRegAccess>() as u32,
                    Some((&mut resp as *mut RegProxyRegAccess).cast::<c_void>()),
                    size_of::<RegProxyRegAccess>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyRegAccess>() {
                return Err(PcieRadioError::Transport(format!(
                    "short IOCTL_REGPROXY_READ_REG response: {bytes_returned} bytes"
                )));
            }
            Ok(resp.value)
        }

        fn write_reg(&self, offset: u32, width: u32, value: u32) -> Result<()> {
            let bar_index = self.info.bar_index as u32;
            validate_bar_access(bar_index, self.info.bar_length, offset, width)?;
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))?;

            let req = RegProxyRegAccess {
                bar_index,
                offset,
                width,
                value,
            };

            // SAFETY: `req` is a stack-allocated `#[repr(C)]` struct of exact ABI size.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_WRITE_REG",
                    IOCTL_REGPROXY_WRITE_REG,
                    Some((&req as *const RegProxyRegAccess).cast::<c_void>()),
                    size_of::<RegProxyRegAccess>() as u32,
                    None,
                    0,
                )?;
            }
            Ok(())
        }

        fn reset_dma_raw(&self) -> Result<()> {
            if self.handle.is_invalid() || self.handle.0.is_null() {
                return Ok(());
            }
            // SAFETY: Issuing `IOCTL_REGPROXY_RESET_DMA` with empty in/out buffers on valid handle.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_RESET_DMA",
                    IOCTL_REGPROXY_RESET_DMA,
                    None,
                    0,
                    None,
                    0,
                )?;
            }
            Ok(())
        }
    }

    impl Drop for WinRegProxyTransport {
        fn drop(&mut self) {
            if !self.handle.is_invalid() && !self.handle.0.is_null() {
                // Issue #16: Cancel any parked overlapped `WAIT_IRQ` BEFORE issuing `RESET_DMA`.
                // SAFETY: `self.handle` is a valid overlapped handle owned by `self`.
                unsafe {
                    let _ = CancelIoEx(self.handle, None);
                }
                // Mandatory hardware DMA kill-switch BEFORE closing the Win32 device handle.
                let _ = self.reset_dma_raw();
                // SAFETY: Closing our owned Win32 regproxy handle once on drop.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    impl RegProxyTransport for WinRegProxyTransport {
        fn device_info(&self) -> Result<RegProxyDeviceInfo> {
            Ok(self.info)
        }

        fn read8(&self, offset: u32) -> Result<u8> {
            Ok((self.read_reg(offset, 1)? & 0xFF) as u8)
        }

        fn read16(&self, offset: u32) -> Result<u16> {
            Ok((self.read_reg(offset, 2)? & 0xFFFF) as u16)
        }

        fn read32(&self, offset: u32) -> Result<u32> {
            self.read_reg(offset, 4)
        }

        fn write8(&self, offset: u32, value: u8) -> Result<()> {
            self.write_reg(offset, 1, value as u32)
        }

        fn write16(&self, offset: u32, value: u16) -> Result<()> {
            self.write_reg(offset, 2, value as u32)
        }

        fn write32(&self, offset: u32, value: u32) -> Result<()> {
            self.write_reg(offset, 4, value)
        }

        fn alloc_dma(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation> {
            if (self.info.flags & REGPROXY_FLAG_DMA_CAPABLE) == 0 {
                return Err(PcieRadioError::Dma(
                    "regproxy device does not report REGPROXY_FLAG_DMA_CAPABLE (common-buffer DMA unavailable)"
                        .to_string(),
                ));
            }
            if size == 0 || (size as usize) > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "invalid DMA allocation size {size} (must be 1..={REGPROXY_MAX_DMA_SIZE})"
                )));
            }
            if alignment != 0
                && (!alignment.is_power_of_two() || alignment > REGPROXY_MAX_DMA_ALIGNMENT)
            {
                return Err(PcieRadioError::Dma(format!(
                    "invalid DMA alignment {alignment} (must be 0 or power-of-two <= {REGPROXY_MAX_DMA_ALIGNMENT})"
                )));
            }
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))?;

            let req = RegProxyDmaAllocReq {
                size,
                alignment,
                flags,
                reserved: 0,
            };
            let mut resp = RegProxyDmaAllocResp::default();

            // SAFETY: `req` and `resp` match the exact `regproxy_ioctl.h` ABI layout.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_ALLOC_DMA",
                    IOCTL_REGPROXY_ALLOC_DMA,
                    Some((&req as *const RegProxyDmaAllocReq).cast::<c_void>()),
                    size_of::<RegProxyDmaAllocReq>() as u32,
                    Some((&mut resp as *mut RegProxyDmaAllocResp).cast::<c_void>()),
                    size_of::<RegProxyDmaAllocResp>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyDmaAllocResp>() {
                return Err(PcieRadioError::Dma(format!(
                    "short IOCTL_REGPROXY_ALLOC_DMA response: {bytes_returned} bytes"
                )));
            }
            if resp.handle == 0 {
                return Err(PcieRadioError::Dma(
                    "IOCTL_REGPROXY_ALLOC_DMA returned null handle (0)".to_string(),
                ));
            }

            Ok(DmaAllocation {
                handle: resp.handle,
                size: resp.size,
                device_addr: resp.device_addr,
                flags,
            })
        }

        fn free_dma(&self, handle: u32) -> Result<()> {
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))?;

            let req = RegProxyDmaFreeReq {
                handle,
                reserved: 0,
            };

            // SAFETY: `req` matches the exact `RegProxyDmaFreeReq` ABI layout.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_FREE_DMA",
                    IOCTL_REGPROXY_FREE_DMA,
                    Some((&req as *const RegProxyDmaFreeReq).cast::<c_void>()),
                    size_of::<RegProxyDmaFreeReq>() as u32,
                    None,
                    0,
                )?;
            }
            Ok(())
        }

        fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if buf.len() > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "DMA read length {} exceeds maximum {REGPROXY_MAX_DMA_SIZE}",
                    buf.len()
                )));
            }
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))?;

            let hdr = RegProxyDmaIoHeader {
                handle,
                offset,
                length: buf.len() as u32,
                reserved: 0,
            };

            // SAFETY: `hdr` is a valid input header and `buf` is an exclusively borrowed output slice.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_READ_DMA",
                    IOCTL_REGPROXY_READ_DMA,
                    Some((&hdr as *const RegProxyDmaIoHeader).cast::<c_void>()),
                    size_of::<RegProxyDmaIoHeader>() as u32,
                    Some(buf.as_mut_ptr().cast::<c_void>()),
                    buf.len() as u32,
                )?
            };
            Ok((bytes_returned as usize).min(buf.len()))
        }

        fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            if data.len() > REGPROXY_MAX_DMA_SIZE {
                return Err(PcieRadioError::Dma(format!(
                    "DMA write length {} exceeds maximum {REGPROXY_MAX_DMA_SIZE}",
                    data.len()
                )));
            }
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))?;

            let hdr = RegProxyDmaIoHeader {
                handle,
                offset,
                length: data.len() as u32,
                reserved: 0,
            };
            let mut packet = Vec::with_capacity(size_of::<RegProxyDmaIoHeader>() + data.len());
            packet.extend_from_slice(&hdr.to_le_bytes());
            packet.extend_from_slice(data);

            // SAFETY: `packet` holds the 16-byte `RegProxyDmaIoHeader` immediately followed by payload bytes.
            unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_WRITE_DMA",
                    IOCTL_REGPROXY_WRITE_DMA,
                    Some(packet.as_ptr().cast::<c_void>()),
                    packet.len() as u32,
                    None,
                    0,
                )?;
            }
            Ok(data.len())
        }

        fn reset_dma(&self) -> Result<()> {
            let _guard = self
                .io_lock
                .lock()
                .map_err(|_| PcieRadioError::Transport("regproxy IO lock poisoned".to_string()))?;
            self.reset_dma_raw()
        }

        fn wait_irq(&self, timeout_ms: u32, mask: u32) -> Result<IrqStatus> {
            // Issue #16: Intentionally do NOT hold `self.io_lock` across an overlapped `WAIT_IRQ`
            // so concurrent register reads and `Drop`'s `CancelIoEx` + `RESET_DMA` never block!
            let req = RegProxyWaitIrqReq {
                timeout_ms: timeout_ms.min(REGPROXY_MAX_WAIT_IRQ_MS),
                mask,
            };
            let mut resp = RegProxyWaitIrqResp::default();

            // SAFETY: `req` and `resp` match the exact `regproxy_ioctl.h` ABI layout.
            let bytes_returned = unsafe {
                self.ioctl_overlapped(
                    "IOCTL_REGPROXY_WAIT_IRQ",
                    IOCTL_REGPROXY_WAIT_IRQ,
                    Some((&req as *const RegProxyWaitIrqReq).cast::<c_void>()),
                    size_of::<RegProxyWaitIrqReq>() as u32,
                    Some((&mut resp as *mut RegProxyWaitIrqResp).cast::<c_void>()),
                    size_of::<RegProxyWaitIrqResp>() as u32,
                )?
            };

            if (bytes_returned as usize) < size_of::<RegProxyWaitIrqResp>() {
                return Err(PcieRadioError::Transport(format!(
                    "short IOCTL_REGPROXY_WAIT_IRQ response: {bytes_returned} bytes"
                )));
            }

            Ok(IrqStatus {
                status: resp.status,
                isr_value: resp.isr_value,
                timestamp_us: resp.timestamp_us,
            })
        }

        fn device_path(&self) -> &str {
            &self.device_path
        }
    }

    fn enumerate_regproxy_devices() -> Result<Vec<PcieDeviceInfo>> {
        // SAFETY: Querying present UMDF `regproxy` device interfaces by exact custom GUID.
        let dev_info_raw = unsafe {
            SetupDiGetClassDevsW(
                Some(&GUID_DEVINTERFACE_JUSTDROP_REGPROXY),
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
                    &GUID_DEVINTERFACE_JUSTDROP_REGPROXY,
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
            // First call queries the required byte length (expected ERROR_INSUFFICIENT_BUFFER).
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

            // Allocate an 8-byte aligned buffer (`Vec<u64>`) to satisfy strict alignment for
            // `SP_DEVICE_INTERFACE_DETAIL_DATA_W` on all Windows architectures.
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

                if let Some((vendor_id, device_id)) = parse_pci_ven_dev_from_path(&device_path)
                    && let Some(info) =
                        PcieDeviceInfo::from_pci_id(vendor_id, device_id, device_path)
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

    fn map_win32_error(op: &str, err: windows::core::Error) -> PcieRadioError {
        if is_win32_code(&err, ERROR_DEVICE_NOT_CONNECTED) || is_win32_code(&err, ERROR_GEN_FAILURE)
        {
            PcieRadioError::Disconnected(format!("{op}: {err}"))
        } else {
            PcieRadioError::Transport(format!("{op}: {err}"))
        }
    }
}

#[cfg(windows)]
pub use platform::{WinRegProxyEnumerator, WinRegProxyTransport};

#[cfg(not(windows))]
mod stub {
    use crate::device::PcieDeviceInfo;
    use crate::error::{PcieRadioError, Result};
    use crate::regproxy::{RegProxyEnumerator, RegProxyTransport};

    /// Non-Windows placeholder enumerator (`regproxy` UMDF 2 is Windows-only; use `--mock` on macOS/Linux).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinRegProxyEnumerator;

    impl WinRegProxyEnumerator {
        /// Creates a new [`WinRegProxyEnumerator`].
        pub const fn new() -> Self {
            Self
        }
    }

    impl RegProxyEnumerator for WinRegProxyEnumerator {
        fn enumerate(&self) -> Result<Vec<PcieDeviceInfo>> {
            Ok(Vec::new())
        }

        fn open_path(&self, device_path: &str) -> Result<Box<dyn RegProxyTransport>> {
            Err(PcieRadioError::Transport(format!(
                "UMDF regproxy is only available on Windows (cannot open '{device_path}')"
            )))
        }
    }
}

#[cfg(not(windows))]
pub use stub::WinRegProxyEnumerator;
