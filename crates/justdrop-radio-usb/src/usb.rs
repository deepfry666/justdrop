//! Portable USB transport trait and hardware-free [`MockUsbTransport`] for CI testing.

use crate::device::{UsbChipset, lookup_usb_device};
use crate::error::{Result, UsbRadioError};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Discovered USB bulk endpoint addresses for a Realtek Wi-Fi adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbEndpointInfo {
    /// Bulk IN pipe address for RX frames and C2H events (e.g., `0x81` or `0x84`).
    pub bulk_in: u8,
    /// Primary Bulk OUT pipe address (Best-Effort / management / general TX, e.g., `0x02` or `0x05`).
    pub bulk_out_be: u8,
    /// Optional High-Queue / Management Bulk OUT pipe address.
    pub bulk_out_hi: Option<u8>,
    /// Optional Video (VI) Bulk OUT pipe address.
    pub bulk_out_vi: Option<u8>,
    /// Optional Voice (VO) Bulk OUT pipe address.
    pub bulk_out_vo: Option<u8>,
    /// Maximum bulk packet size in bytes (`512` for USB 2.0 High-Speed, `1024` for USB 3.0 SuperSpeed).
    pub max_packet_size: u16,
    /// `true` if negotiated at USB 3.0+ SuperSpeed (`max_packet_size >= 1024`).
    pub is_superspeed: bool,
}

impl UsbEndpointInfo {
    /// Returns typical endpoint addresses for an RTL8812BU adapter.
    pub const fn default_rtw88() -> Self {
        Self {
            bulk_in: 0x84,
            bulk_out_be: 0x05,
            bulk_out_hi: Some(0x06),
            bulk_out_vi: Some(0x08),
            bulk_out_vo: None,
            max_packet_size: 1024,
            is_superspeed: true,
        }
    }

    /// Returns typical endpoint addresses for an RTL8912AU adapter.
    pub const fn default_rtw89() -> Self {
        Self {
            bulk_in: 0x81,
            bulk_out_be: 0x02,
            bulk_out_hi: Some(0x03),
            bulk_out_vi: Some(0x04),
            bulk_out_vo: Some(0x05),
            max_packet_size: 1024,
            is_superspeed: true,
        }
    }

    /// Returns typical mass-storage endpoint addresses for a pre-modeswitch CD-ROM device.
    pub const fn default_modeswitch_cdrom() -> Self {
        Self {
            bulk_in: 0x81,
            bulk_out_be: 0x01,
            bulk_out_hi: None,
            bulk_out_vi: None,
            bulk_out_vo: None,
            max_packet_size: 512,
            is_superspeed: false,
        }
    }
}

/// Identifying metadata for an enumerated Tier 1 or pre-modeswitch USB device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDeviceInfo {
    /// USB Vendor ID.
    pub vid: u16,
    /// USB Product ID.
    pub pid: u16,
    /// OS device path (e.g., Windows `\\?\usb#vid_...` interface path or synthetic mock path).
    pub device_path: String,
    /// Classified chipset or pre-modeswitch state.
    pub chipset: UsbChipset,
    /// Optional USB serial string.
    pub serial: Option<String>,
    /// USB interface number (usually `0`).
    pub interface_number: u8,
}

impl UsbDeviceInfo {
    /// Creates a [`UsbDeviceInfo`] from a `(vid, pid)` pair if present in the Tier 1 catalog.
    pub fn from_vid_pid(vid: u16, pid: u16, device_path: impl Into<String>) -> Option<Self> {
        let entry = lookup_usb_device(vid, pid)?;
        Some(Self {
            vid,
            pid,
            device_path: device_path.into(),
            chipset: entry.chipset,
            serial: None,
            interface_number: 0,
        })
    }

    /// Formats `VID:PID` in uppercase hexadecimal (e.g., `0BDA:8912`).
    pub fn vid_pid_string(&self) -> String {
        format!("{:04X}:{:04X}", self.vid, self.pid)
    }
}

/// Portable synchronous USB transport abstraction implemented by WinUSB on Windows
/// (`WinUsbTransport`) and by [`MockUsbTransport`] for hardware-free CI testing.
pub trait UsbTransport: Send + Sync {
    /// Executes a USB vendor-specific Device-to-Host control transfer (`bmRequestType = 0xC0`).
    fn vendor_read(&self, request: u8, value: u16, index: u16, buf: &mut [u8]) -> Result<usize>;

    /// Executes a USB vendor-specific Host-to-Device control transfer (`bmRequestType = 0x40`).
    fn vendor_write(&self, request: u8, value: u16, index: u16, data: &[u8]) -> Result<usize>;

    /// Reads up to `buf.len()` bytes from a Bulk IN endpoint.
    ///
    /// Returns `Ok(0)` on an idle read timeout (no frames available yet).
    fn bulk_in(&self, pipe_id: u8, buf: &mut [u8]) -> Result<usize>;

    /// Writes `data` to a Bulk OUT endpoint, returning the number of bytes transferred.
    fn bulk_out(&self, pipe_id: u8, data: &[u8]) -> Result<usize>;

    /// Resets a stalled or errored USB bulk pipe.
    fn reset_pipe(&self, pipe_id: u8) -> Result<()>;

    /// Returns the discovered bulk endpoint descriptor summary.
    fn endpoints(&self) -> UsbEndpointInfo;

    /// Returns metadata for the opened USB device.
    fn device_info(&self) -> &UsbDeviceInfo;
}

/// Enumerates and opens Tier 1 USB Wi-Fi adapters.
pub trait UsbEnumerator: Send + Sync {
    /// Returns all currently attached Tier 1 and pre-modeswitch Realtek USB devices.
    fn enumerate(&self) -> Result<Vec<UsbDeviceInfo>>;

    /// Opens an enumerated USB device and returns a ready [`UsbTransport`].
    fn open(&self, info: &UsbDeviceInfo) -> Result<Box<dyn UsbTransport>>;
}

/// Direction of a recorded USB vendor control request on [`MockUsbTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorDirection {
    /// Device-to-host (`vendor_read`).
    Read,
    /// Host-to-device (`vendor_write`).
    Write,
}

/// Recorded USB vendor control request captured by [`MockUsbTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorRequestRecord {
    /// Transfer direction.
    pub direction: VendorDirection,
    /// `bRequest` opcode (e.g., `0x05` for Realtek `RTW_USB_CMD_REQ`).
    pub request: u8,
    /// `wValue` (typically 16-bit register offset for Realtek USB adapters).
    pub value: u16,
    /// `wIndex` (typically register bank / flags).
    pub index: u16,
    /// Payload bytes written or read.
    pub data: Vec<u8>,
}

/// Recorded USB Bulk OUT transfer captured by [`MockUsbTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkTransferRecord {
    /// Pipe address.
    pub pipe_id: u8,
    /// Transferred payload bytes.
    pub data: Vec<u8>,
}

#[derive(Default)]
struct MockUsbState {
    registers: HashMap<u32, u8>,
    vendor_log: Vec<VendorRequestRecord>,
    bulk_out_log: Vec<BulkTransferRecord>,
    bulk_in_queue: VecDeque<Vec<u8>>,
    reset_log: Vec<u8>,
}

/// Hardware-free mock implementation of [`UsbTransport`] for unit tests, integration tests,
/// and `--mock` daemon runs.
///
/// Maintains a virtual byte-addressable register map (keyed by `(index << 16) | value` so
/// 1/2/4-byte little-endian register reads reflect previous writes), logs every vendor and
/// bulk OUT transfer, and serves test-injected Bulk IN buffers.
#[derive(Clone)]
pub struct MockUsbTransport {
    info: UsbDeviceInfo,
    endpoints: UsbEndpointInfo,
    disconnected: Arc<AtomicBool>,
    state: Arc<Mutex<MockUsbState>>,
}

impl MockUsbTransport {
    /// Creates a new [`MockUsbTransport`] for `chipset` using canonical VID/PID and endpoints.
    pub fn new_for_chipset(chipset: UsbChipset) -> Self {
        let (vid, pid, endpoints) = match chipset {
            UsbChipset::Rtl8812bu => (0x0BDA, 0xB812, UsbEndpointInfo::default_rtw88()),
            UsbChipset::Rtl8912au => (0x0BDA, 0x8912, UsbEndpointInfo::default_rtw89()),
            UsbChipset::PreModeswitchCdrom => {
                (0x0BDA, 0x1A2B, UsbEndpointInfo::default_modeswitch_cdrom())
            }
        };
        let info = UsbDeviceInfo {
            vid,
            pid,
            device_path: format!("mock://usb/{vid:04X}:{pid:04X}"),
            chipset,
            serial: Some("MOCK-0001".to_string()),
            interface_number: 0,
        };
        Self::new(info, endpoints)
    }

    /// Creates a [`MockUsbTransport`] with custom device info and endpoint layout.
    pub fn new(info: UsbDeviceInfo, endpoints: UsbEndpointInfo) -> Self {
        Self {
            info,
            endpoints,
            disconnected: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(MockUsbState::default())),
        }
    }

    /// Simulates physical USB removal: all subsequent transfers return [`UsbRadioError::Disconnected`].
    pub fn set_disconnected(&self, disconnected: bool) {
        self.disconnected.store(disconnected, Ordering::Release);
    }

    /// Pre-populates a 32-bit little-endian virtual register value in the mock register file.
    pub fn set_register_u32(&self, addr: u16, index: u16, val: u32) {
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        let base = ((index as u32) << 16) | (addr as u32);
        for (i, b) in val.to_le_bytes().into_iter().enumerate() {
            st.registers.insert(base.wrapping_add(i as u32), b);
        }
    }

    /// Reads back a 32-bit little-endian virtual register value from the mock register file.
    pub fn read_register_u32(&self, addr: u16, index: u16) -> u32 {
        let st = self.state.lock().expect("mock usb lock poisoned");
        let base = ((index as u32) << 16) | (addr as u32);
        let mut bytes = [0u8; 4];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = *st.registers.get(&base.wrapping_add(i as u32)).unwrap_or(&0);
        }
        u32::from_le_bytes(bytes)
    }

    /// Reads back `len` contiguous bytes starting at `(addr, index)` in the mock register file.
    pub fn read_register_bytes(&self, addr: u16, index: u16, len: usize) -> Vec<u8> {
        let st = self.state.lock().expect("mock usb lock poisoned");
        let base = ((index as u32) << 16) | (addr as u32);
        (0..len)
            .map(|i| *st.registers.get(&base.wrapping_add(i as u32)).unwrap_or(&0))
            .collect()
    }

    /// Enqueues a raw USB Bulk IN buffer to be returned by the next [`UsbTransport::bulk_in`] call.
    pub fn push_bulk_in(&self, data: Vec<u8>) {
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        st.bulk_in_queue.push_back(data);
    }

    /// Returns a snapshot of all recorded vendor control requests.
    pub fn vendor_requests(&self) -> Vec<VendorRequestRecord> {
        self.state
            .lock()
            .expect("mock usb lock poisoned")
            .vendor_log
            .clone()
    }

    /// Returns a snapshot of all recorded Bulk OUT transfers.
    pub fn bulk_out_transfers(&self) -> Vec<BulkTransferRecord> {
        self.state
            .lock()
            .expect("mock usb lock poisoned")
            .bulk_out_log
            .clone()
    }

    /// Drains and returns all recorded Bulk OUT transfers.
    pub fn take_bulk_out_transfers(&self) -> Vec<BulkTransferRecord> {
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        std::mem::take(&mut st.bulk_out_log)
    }

    /// Returns the list of pipe IDs passed to [`UsbTransport::reset_pipe`].
    pub fn reset_pipes(&self) -> Vec<u8> {
        self.state
            .lock()
            .expect("mock usb lock poisoned")
            .reset_log
            .clone()
    }

    fn check_connected(&self) -> Result<()> {
        if self.disconnected.load(Ordering::Acquire) {
            return Err(UsbRadioError::Disconnected(self.info.device_path.clone()));
        }
        Ok(())
    }
}

impl UsbTransport for MockUsbTransport {
    fn vendor_read(&self, request: u8, value: u16, index: u16, buf: &mut [u8]) -> Result<usize> {
        self.check_connected()?;
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        let base = ((index as u32) << 16) | (value as u32);
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = *st.registers.get(&base.wrapping_add(i as u32)).unwrap_or(&0);
        }
        st.vendor_log.push(VendorRequestRecord {
            direction: VendorDirection::Read,
            request,
            value,
            index,
            data: buf.to_vec(),
        });
        Ok(buf.len())
    }

    fn vendor_write(&self, request: u8, value: u16, index: u16, data: &[u8]) -> Result<usize> {
        self.check_connected()?;
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        let base = ((index as u32) << 16) | (value as u32);
        for (i, &b) in data.iter().enumerate() {
            st.registers.insert(base.wrapping_add(i as u32), b);
        }
        st.vendor_log.push(VendorRequestRecord {
            direction: VendorDirection::Write,
            request,
            value,
            index,
            data: data.to_vec(),
        });
        Ok(data.len())
    }

    fn bulk_in(&self, _pipe_id: u8, buf: &mut [u8]) -> Result<usize> {
        self.check_connected()?;
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        let Some(packet) = st.bulk_in_queue.pop_front() else {
            return Ok(0);
        };
        let n = packet.len().min(buf.len());
        buf[..n].copy_from_slice(&packet[..n]);
        Ok(n)
    }

    fn bulk_out(&self, pipe_id: u8, data: &[u8]) -> Result<usize> {
        self.check_connected()?;
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        st.bulk_out_log.push(BulkTransferRecord {
            pipe_id,
            data: data.to_vec(),
        });
        Ok(data.len())
    }

    fn reset_pipe(&self, pipe_id: u8) -> Result<()> {
        self.check_connected()?;
        let mut st = self.state.lock().expect("mock usb lock poisoned");
        st.reset_log.push(pipe_id);
        Ok(())
    }

    fn endpoints(&self) -> UsbEndpointInfo {
        self.endpoints
    }

    fn device_info(&self) -> &UsbDeviceInfo {
        &self.info
    }
}
