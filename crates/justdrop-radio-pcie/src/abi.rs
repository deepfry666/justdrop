//! Strict binary ABI contract shared byte-for-byte with `driver/regproxy` (`regproxy_ioctl.h`).
//!
//! All IOCTL codes, device interface GUID constants, and `#[repr(C)]` request/response
//! structures are checked at compile time with `const` size and field-offset assertions.

use std::mem::{offset_of, size_of};

/// Current `regproxy` ABI version (`RegProxyDeviceInfo::abi_version`).
pub const REGPROXY_ABI_VERSION: u32 = 1;

/// Maximum number of concurrent DMA common buffers permitted per open device handle.
pub const REGPROXY_MAX_DMA_BUFFERS: usize = 64;

/// Maximum size in bytes of a single DMA common buffer allocation (4 MiB).
pub const REGPROXY_MAX_DMA_SIZE: usize = 4 * 1024 * 1024;

/// Default physical alignment (in bytes) used when `RegProxyDmaAllocReq::alignment == 0`.
pub const REGPROXY_DEFAULT_DMA_ALIGNMENT: u32 = 4096;

/// Maximum permitted physical alignment (in bytes) for `IOCTL_REGPROXY_ALLOC_DMA`.
pub const REGPROXY_MAX_DMA_ALIGNMENT: u32 = 65536;

/// Maximum PCIe BAR count tracked by `driver/regproxy`.
pub const REGPROXY_MAX_BAR_COUNT: u32 = 6;

/// Maximum `IOCTL_REGPROXY_WAIT_IRQ` timeout in milliseconds (clamped by `driver/regproxy`).
pub const REGPROXY_MAX_WAIT_IRQ_MS: u32 = 60_000;

/// `RegProxyDeviceInfo::flags`: primary MMIO BAR is mapped.
pub const REGPROXY_FLAG_BAR_MAPPED: u32 = 1 << 0;

/// `RegProxyDeviceInfo::flags`: DMA common-buffer pool is available.
pub const REGPROXY_FLAG_DMA_CAPABLE: u32 = 1 << 1;

/// `RegProxyDeviceInfo::flags`: hardware PCIe interrupt wait is supported.
pub const REGPROXY_FLAG_IRQ_SUPPORTED: u32 = 1 << 2;

/// `RegProxyDeviceInfo::flags`: driver enforces hardware DMA kill-switch on close/reset.
pub const REGPROXY_FLAG_DMA_KILLSWITCH: u32 = 1 << 3;

/// `RegProxyDeviceInfo::flags`: 64-bit DMA addressing is enabled.
pub const REGPROXY_FLAG_DMA_64BIT: u32 = 1 << 4;

/// `RegProxyDeviceInfo::flags`: driver supports `IOCTL_REGPROXY_BATCH_REG` (`0x8000E024`).
pub const REGPROXY_FLAG_BATCH_IOCTL: u32 = 1 << 5;

/// Maximum number of [`RegProxyBatchOp`] entries accepted in a single `IOCTL_REGPROXY_BATCH_REG`.
pub const REGPROXY_MAX_BATCH_OPS: usize = 1024;

/// Maximum microsecond delay permitted in a single `REGPROXY_BATCH_OP_DELAY_US` entry (5 ms).
pub const REGPROXY_MAX_BATCH_DELAY_US: u32 = 5_000;

/// Maximum cumulative microsecond delay permitted across one `IOCTL_REGPROXY_BATCH_REG` call (50 ms).
pub const REGPROXY_MAX_BATCH_TOTAL_DELAY_US: u32 = 50_000;

/// `RegProxyBatchOp::op`: read 8/16/32-bit register from primary BAR (result written to `value`).
pub const REGPROXY_BATCH_OP_READ: u8 = 0;

/// `RegProxyBatchOp::op`: write 8/16/32-bit `value` to primary BAR.
pub const REGPROXY_BATCH_OP_WRITE: u8 = 1;

/// `RegProxyBatchOp::op`: read-modify-write `(read & !mask) | (value & mask)` on primary BAR.
pub const REGPROXY_BATCH_OP_MASK_WRITE: u8 = 2;

/// `RegProxyBatchOp::op`: busy/QPC delay for `value` microseconds (`<= 5000`).
pub const REGPROXY_BATCH_OP_DELAY_US: u8 = 3;

/// `RegProxyDmaAllocReq::flags`: default allocation flags.
pub const REGPROXY_DMA_FLAG_NONE: u32 = 0;

/// `RegProxyDmaAllocReq::flags`: request coherent DMA common buffer.
pub const REGPROXY_DMA_FLAG_COHERENT: u32 = 1 << 0;

/// `RegProxyDmaAllocReq::flags`: request zero-initialized DMA buffer.
pub const REGPROXY_DMA_FLAG_ZERO_INIT: u32 = 1 << 1;

/// Canonical Windows device interface GUID string for `driver/regproxy`.
pub const GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR: &str = "{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}";

/// Raw GUID components for `GUID_DEVINTERFACE_JUSTDROP_REGPROXY` (`{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}`).
pub const GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA1: u32 = 0x8B6E_4A10;
/// Raw GUID `Data2` component.
pub const GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA2: u16 = 0x3C7D;
/// Raw GUID `Data3` component.
pub const GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA3: u16 = 0x4E5F;
/// Raw GUID `Data4` component.
pub const GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA4: [u8; 8] =
    [0x9A, 0x2B, 0x1C, 0x0D, 0x8E, 0x7F, 0x6A, 0x52];

/// Windows `GUID` for `GUID_DEVINTERFACE_JUSTDROP_REGPROXY`.
#[cfg(windows)]
pub const GUID_DEVINTERFACE_JUSTDROP_REGPROXY: windows::core::GUID = windows::core::GUID {
    data1: GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA1,
    data2: GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA2,
    data3: GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA3,
    data4: GUID_DEVINTERFACE_JUSTDROP_REGPROXY_DATA4,
};

/// Custom Win32 device type for JustDrop `regproxy` (`0x8000`).
pub const FILE_DEVICE_JUSTDROP_REGPROXY: u32 = 0x8000;

/// Win32 `METHOD_BUFFERED` IOCTL transfer type (`0`).
pub const METHOD_BUFFERED: u32 = 0;

/// Win32 `FILE_READ_DATA | FILE_WRITE_DATA` IOCTL access mask (`3`).
pub const FILE_RW_ACCESS: u32 = 0x0003;

/// Computes a Windows `CTL_CODE(DeviceType, Function, Method, Access)` value.
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

/// IOCTL: Query PCIe device identity, mapped BAR length, and DMA limits (fn `0x800`).
pub const IOCTL_REGPROXY_GET_DEVICE_INFO: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x800,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Read 8/16/32-bit register from a mapped PCIe BAR (fn `0x801`).
pub const IOCTL_REGPROXY_READ_REG: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x801,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Write 8/16/32-bit register to a mapped PCIe BAR (fn `0x802`).
pub const IOCTL_REGPROXY_WRITE_REG: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x802,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Allocate a contiguous DMA common buffer (fn `0x803`).
pub const IOCTL_REGPROXY_ALLOC_DMA: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x803,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Free a previously allocated DMA common buffer by handle (fn `0x804`).
pub const IOCTL_REGPROXY_FREE_DMA: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x804,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Read bytes from a DMA common buffer (fn `0x805`).
pub const IOCTL_REGPROXY_READ_DMA: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x805,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Write bytes into a DMA common buffer (fn `0x806`).
pub const IOCTL_REGPROXY_WRITE_DMA: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x806,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Stop hardware DMA engines and release all DMA buffers (fn `0x807`).
pub const IOCTL_REGPROXY_RESET_DMA: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x807,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Wait for a PCIe interrupt matching `mask` up to `timeout_ms` (fn `0x808`).
pub const IOCTL_REGPROXY_WAIT_IRQ: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x808,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// IOCTL: Execute a validated batch of 1..=1024 primary-BAR register/delay ops (fn `0x809`).
pub const IOCTL_REGPROXY_BATCH_REG: u32 = ctl_code(
    FILE_DEVICE_JUSTDROP_REGPROXY,
    0x809,
    METHOD_BUFFERED,
    FILE_RW_ACCESS,
);

/// Device capability and PCI identity response returned by `IOCTL_REGPROXY_GET_DEVICE_INFO` (32 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyDeviceInfo {
    /// ABI version (must equal [`REGPROXY_ABI_VERSION`] = `1`).
    pub abi_version: u32,
    /// PCI Vendor ID (e.g., `0x10EC` for Realtek).
    pub vendor_id: u16,
    /// PCI Device ID (e.g., `0xC852` for RTL8852CE, `0x8922` for RTL8922AE).
    pub device_id: u16,
    /// PCI Subsystem Vendor ID.
    pub subsystem_vendor_id: u16,
    /// PCI Subsystem Device ID.
    pub subsystem_device_id: u16,
    /// PCI Revision ID.
    pub revision_id: u8,
    /// Primary mapped BAR index (typically `2` for Realtek PCIe `rtw89`).
    pub bar_index: u8,
    /// Explicit padding / reserved (0).
    pub reserved: u16,
    /// Mapped BAR length in bytes.
    pub bar_length: u64,
    /// Capability flags reported by `regproxy`.
    pub flags: u32,
    /// Maximum simultaneous DMA common buffers supported by this device instance.
    pub max_dma_buffers: u32,
}

/// BAR register read/write payload for `IOCTL_REGPROXY_READ_REG` / `IOCTL_REGPROXY_WRITE_REG` (16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyRegAccess {
    /// Target PCIe BAR index.
    pub bar_index: u32,
    /// Byte offset from start of BAR (must be aligned to `width`).
    pub offset: u32,
    /// Access width in bytes (`1`, `2`, or `4`).
    pub width: u32,
    /// Value written (for WRITE) or value read back (for READ).
    pub value: u32,
}

/// DMA common-buffer allocation request for `IOCTL_REGPROXY_ALLOC_DMA` (16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyDmaAllocReq {
    /// Requested buffer size in bytes (`1..=REGPROXY_MAX_DMA_SIZE`).
    pub size: u32,
    /// Required power-of-two physical alignment in bytes (e.g., `4096`).
    pub alignment: u32,
    /// Allocation flags (0 for default coherent common buffer).
    pub flags: u32,
    /// Reserved (must be `0`).
    pub reserved: u32,
}

/// DMA common-buffer allocation response for `IOCTL_REGPROXY_ALLOC_DMA` (24 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyDmaAllocResp {
    /// Opaque handle identifying the allocated DMA buffer.
    pub handle: u32,
    /// Actual allocated size in bytes.
    pub size: u32,
    /// 64-bit device-visible DMA physical/logical bus address.
    pub device_addr: u64,
    /// Reserved (0).
    pub reserved: u64,
}

/// DMA buffer release request for `IOCTL_REGPROXY_FREE_DMA` (8 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyDmaFreeReq {
    /// Handle previously returned by `IOCTL_REGPROXY_ALLOC_DMA`.
    pub handle: u32,
    /// Reserved (must be `0`).
    pub reserved: u32,
}

/// Header for `IOCTL_REGPROXY_READ_DMA` and `IOCTL_REGPROXY_WRITE_DMA` (16 bytes).
///
/// For `IOCTL_REGPROXY_WRITE_DMA`, this header is immediately followed by `length` payload
/// bytes in the same buffered IOCTL input buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyDmaIoHeader {
    /// Handle of the target DMA common buffer.
    pub handle: u32,
    /// Byte offset inside the DMA buffer.
    pub offset: u32,
    /// Byte count to read or write.
    pub length: u32,
    /// Reserved (must be `0`).
    pub reserved: u32,
}

impl RegProxyDmaIoHeader {
    /// Encodes this 16-byte header into little-endian bytes for buffered IOCTL framing.
    pub const fn to_le_bytes(self) -> [u8; 16] {
        let h = self.handle.to_le_bytes();
        let o = self.offset.to_le_bytes();
        let l = self.length.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        [
            h[0], h[1], h[2], h[3], o[0], o[1], o[2], o[3], l[0], l[1], l[2], l[3], r[0], r[1],
            r[2], r[3],
        ]
    }

    /// Decodes a 16-byte little-endian header.
    pub const fn from_le_bytes(raw: [u8; 16]) -> Self {
        Self {
            handle: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            offset: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            length: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            reserved: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        }
    }
}

/// Interrupt wait request for `IOCTL_REGPROXY_WAIT_IRQ` (8 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyWaitIrqReq {
    /// Maximum wait timeout in milliseconds.
    pub timeout_ms: u32,
    /// Bitmask of interrupt status bits of interest.
    pub mask: u32,
}

/// Interrupt wait response for `IOCTL_REGPROXY_WAIT_IRQ` (16 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyWaitIrqResp {
    /// Result status (`0` = signaled, `1` = timeout).
    pub status: u32,
    /// Snapshot of hardware interrupt status register (ISR).
    pub isr_value: u32,
    /// Monotonic microsecond timestamp when the IRQ was observed.
    pub timestamp_us: u64,
}

/// Single operation entry for `IOCTL_REGPROXY_BATCH_REG` (16 bytes, `align(4)`).
///
/// Matches `RegProxyBatchOp` in `driver/regproxy/include/regproxy_ioctl.h` byte-for-byte.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RegProxyBatchOp {
    /// Operation code (`0=READ`, `1=WRITE`, `2=MASK_WRITE`, `3=DELAY_US`).
    pub op: u8,
    /// Access width in bytes (`1`, `2`, or `4` for MMIO ops; `0` / ignored for `DELAY_US`).
    pub width: u8,
    /// Reserved (must be `0`).
    pub reserved: u16,
    /// Primary BAR byte offset (naturally aligned to `width`; `0` / ignored for `DELAY_US`).
    pub offset: u32,
    /// Write value, pre-shifted masked bits, or delay microseconds; driver writes read-back value here for `READ`.
    pub value: u32,
    /// Bitmask for `MASK_WRITE`; must be `0` for `READ`, `WRITE`, and `DELAY_US`.
    pub mask: u32,
}

impl RegProxyBatchOp {
    const fn new(op: u8, width: u8, offset: u32, mask: u32, value: u32) -> Self {
        Self {
            op,
            width,
            reserved: 0,
            offset,
            value,
            mask,
        }
    }

    /// Constructs a 32-bit BAR read op.
    pub const fn read32(offset: u32) -> Self {
        Self::new(REGPROXY_BATCH_OP_READ, 4, offset, 0, 0)
    }

    /// Constructs a 16-bit BAR read op.
    pub const fn read16(offset: u32) -> Self {
        Self::new(REGPROXY_BATCH_OP_READ, 2, offset, 0, 0)
    }

    /// Constructs an 8-bit BAR read op.
    pub const fn read8(offset: u32) -> Self {
        Self::new(REGPROXY_BATCH_OP_READ, 1, offset, 0, 0)
    }

    /// Constructs a 32-bit BAR write op.
    pub const fn write32(offset: u32, value: u32) -> Self {
        Self::new(REGPROXY_BATCH_OP_WRITE, 4, offset, 0, value)
    }

    /// Constructs a 16-bit BAR write op.
    pub const fn write16(offset: u32, value: u16) -> Self {
        Self::new(REGPROXY_BATCH_OP_WRITE, 2, offset, 0, value as u32)
    }

    /// Constructs an 8-bit BAR write op.
    pub const fn write8(offset: u32, value: u8) -> Self {
        Self::new(REGPROXY_BATCH_OP_WRITE, 1, offset, 0, value as u32)
    }

    /// Constructs a 32-bit masked read-modify-write op (`(orig & !mask) | (shifted_val & mask)`).
    pub const fn mask_write32(offset: u32, mask: u32, shifted_val: u32) -> Self {
        Self::new(
            REGPROXY_BATCH_OP_MASK_WRITE,
            4,
            offset,
            mask,
            shifted_val & mask,
        )
    }

    /// Constructs a 16-bit masked read-modify-write op (`(orig & !mask) | (shifted_val & mask)`).
    pub const fn mask_write16(offset: u32, mask: u16, shifted_val: u16) -> Self {
        Self::new(
            REGPROXY_BATCH_OP_MASK_WRITE,
            2,
            offset,
            mask as u32,
            (shifted_val & mask) as u32,
        )
    }

    /// Constructs an 8-bit masked read-modify-write op (`(orig & !mask) | (shifted_val & mask)`).
    pub const fn mask_write8(offset: u32, mask: u8, shifted_val: u8) -> Self {
        Self::new(
            REGPROXY_BATCH_OP_MASK_WRITE,
            1,
            offset,
            mask as u32,
            (shifted_val & mask) as u32,
        )
    }

    /// Constructs a microsecond delay op (`us <= REGPROXY_MAX_BATCH_DELAY_US`).
    pub const fn delay_us(us: u32) -> Self {
        Self::new(REGPROXY_BATCH_OP_DELAY_US, 0, 0, 0, us)
    }
}

/// IRQ wait status code indicating an interrupt was observed before timeout.
pub const REGPROXY_IRQ_SIGNALED: u32 = 0;

/// IRQ wait status code indicating the wait timed out without a matching interrupt.
pub const REGPROXY_IRQ_TIMEOUT: u32 = 1;

/// IRQ wait status code indicating a parked wait was cancelled (e.g. by `RESET_DMA` or close).
pub const REGPROXY_IRQ_CANCELLED: u32 = 2;

/// IRQ wait status code indicating hardware interrupts are unsupported on this binding.
pub const REGPROXY_IRQ_UNSUPPORTED: u32 = 3;

// ---------------------------------------------------------------------------
// Compile-time ABI contract assertions (byte-for-byte parity with driver/regproxy)
// ---------------------------------------------------------------------------

const _: () = {
    assert!(IOCTL_REGPROXY_GET_DEVICE_INFO == 0x8000_E000);
    assert!(IOCTL_REGPROXY_READ_REG == 0x8000_E004);
    assert!(IOCTL_REGPROXY_WRITE_REG == 0x8000_E008);
    assert!(IOCTL_REGPROXY_ALLOC_DMA == 0x8000_E00C);
    assert!(IOCTL_REGPROXY_FREE_DMA == 0x8000_E010);
    assert!(IOCTL_REGPROXY_READ_DMA == 0x8000_E014);
    assert!(IOCTL_REGPROXY_WRITE_DMA == 0x8000_E018);
    assert!(IOCTL_REGPROXY_RESET_DMA == 0x8000_E01C);
    assert!(IOCTL_REGPROXY_WAIT_IRQ == 0x8000_E020);
    assert!(IOCTL_REGPROXY_BATCH_REG == 0x8000_E024);

    assert!(size_of::<RegProxyDeviceInfo>() == 32);
    assert!(offset_of!(RegProxyDeviceInfo, abi_version) == 0);
    assert!(offset_of!(RegProxyDeviceInfo, vendor_id) == 4);
    assert!(offset_of!(RegProxyDeviceInfo, device_id) == 6);
    assert!(offset_of!(RegProxyDeviceInfo, subsystem_vendor_id) == 8);
    assert!(offset_of!(RegProxyDeviceInfo, subsystem_device_id) == 10);
    assert!(offset_of!(RegProxyDeviceInfo, revision_id) == 12);
    assert!(offset_of!(RegProxyDeviceInfo, bar_index) == 13);
    assert!(offset_of!(RegProxyDeviceInfo, reserved) == 14);
    assert!(offset_of!(RegProxyDeviceInfo, bar_length) == 16);
    assert!(offset_of!(RegProxyDeviceInfo, flags) == 24);
    assert!(offset_of!(RegProxyDeviceInfo, max_dma_buffers) == 28);

    assert!(size_of::<RegProxyRegAccess>() == 16);
    assert!(offset_of!(RegProxyRegAccess, bar_index) == 0);
    assert!(offset_of!(RegProxyRegAccess, offset) == 4);
    assert!(offset_of!(RegProxyRegAccess, width) == 8);
    assert!(offset_of!(RegProxyRegAccess, value) == 12);

    assert!(size_of::<RegProxyDmaAllocReq>() == 16);
    assert!(offset_of!(RegProxyDmaAllocReq, size) == 0);
    assert!(offset_of!(RegProxyDmaAllocReq, alignment) == 4);
    assert!(offset_of!(RegProxyDmaAllocReq, flags) == 8);
    assert!(offset_of!(RegProxyDmaAllocReq, reserved) == 12);

    assert!(size_of::<RegProxyDmaAllocResp>() == 24);
    assert!(offset_of!(RegProxyDmaAllocResp, handle) == 0);
    assert!(offset_of!(RegProxyDmaAllocResp, size) == 4);
    assert!(offset_of!(RegProxyDmaAllocResp, device_addr) == 8);
    assert!(offset_of!(RegProxyDmaAllocResp, reserved) == 16);

    assert!(size_of::<RegProxyDmaFreeReq>() == 8);
    assert!(offset_of!(RegProxyDmaFreeReq, handle) == 0);
    assert!(offset_of!(RegProxyDmaFreeReq, reserved) == 4);

    assert!(size_of::<RegProxyDmaIoHeader>() == 16);
    assert!(offset_of!(RegProxyDmaIoHeader, handle) == 0);
    assert!(offset_of!(RegProxyDmaIoHeader, offset) == 4);
    assert!(offset_of!(RegProxyDmaIoHeader, length) == 8);
    assert!(offset_of!(RegProxyDmaIoHeader, reserved) == 12);

    assert!(size_of::<RegProxyWaitIrqReq>() == 8);
    assert!(offset_of!(RegProxyWaitIrqReq, timeout_ms) == 0);
    assert!(offset_of!(RegProxyWaitIrqReq, mask) == 4);

    assert!(size_of::<RegProxyWaitIrqResp>() == 16);
    assert!(offset_of!(RegProxyWaitIrqResp, status) == 0);
    assert!(offset_of!(RegProxyWaitIrqResp, isr_value) == 4);
    assert!(offset_of!(RegProxyWaitIrqResp, timestamp_us) == 8);

    assert!(size_of::<RegProxyBatchOp>() == 16);
    assert!(offset_of!(RegProxyBatchOp, op) == 0);
    assert!(offset_of!(RegProxyBatchOp, width) == 1);
    assert!(offset_of!(RegProxyBatchOp, reserved) == 2);
    assert!(offset_of!(RegProxyBatchOp, offset) == 4);
    assert!(offset_of!(RegProxyBatchOp, value) == 8);
    assert!(offset_of!(RegProxyBatchOp, mask) == 12);
};
