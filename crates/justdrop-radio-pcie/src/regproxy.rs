//! Portable UMDF 2 `regproxy` transport trait and in-memory [`MockRegProxyTransport`] for CI.

use crate::abi::{
    REGPROXY_ABI_VERSION, REGPROXY_BATCH_OP_DELAY_US, REGPROXY_BATCH_OP_MASK_WRITE,
    REGPROXY_BATCH_OP_READ, REGPROXY_BATCH_OP_WRITE, REGPROXY_FLAG_BAR_MAPPED,
    REGPROXY_FLAG_BATCH_IOCTL, REGPROXY_FLAG_DMA_64BIT, REGPROXY_FLAG_DMA_CAPABLE,
    REGPROXY_FLAG_DMA_KILLSWITCH, REGPROXY_FLAG_IRQ_SUPPORTED, REGPROXY_IRQ_SIGNALED,
    REGPROXY_IRQ_TIMEOUT, REGPROXY_MAX_BATCH_DELAY_US, REGPROXY_MAX_BATCH_OPS,
    REGPROXY_MAX_BATCH_TOTAL_DELAY_US, REGPROXY_MAX_DMA_BUFFERS, REGPROXY_MAX_DMA_SIZE,
    RegProxyBatchOp, RegProxyDeviceInfo,
};
use crate::device::{PcieChipset, PcieDeviceInfo, RTL8821AE_PCI_DEVICE_ID};
use crate::error::{PcieRadioError, Result};
use crate::rtl8821ae_efuse::build_synthetic_efuse_stream;
use crate::rtl8821ae_regs;
use crate::rtw8852c_regs;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Default simulated PCIe BAR size (64 KiB, matching Realtek `rtw89` BAR2).
pub const DEFAULT_MOCK_BAR_LENGTH: usize = 64 * 1024;

/// Metadata returned when allocating a contiguous PCIe DMA common buffer via `regproxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaAllocation {
    /// Opaque DMA buffer handle returned by `IOCTL_REGPROXY_ALLOC_DMA`.
    pub handle: u32,
    /// Allocated byte size.
    pub size: u32,
    /// 64-bit device-visible PCIe bus / physical address.
    pub device_addr: u64,
    /// Flags passed to allocation.
    pub flags: u32,
}

/// Interrupt status returned by [`RegProxyTransport::wait_irq`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqStatus {
    /// `REGPROXY_IRQ_SIGNALED` (`0`) or `REGPROXY_IRQ_TIMEOUT` (`1`).
    pub status: u32,
    /// Snapshot of hardware interrupt status bits.
    pub isr_value: u32,
    /// Monotonic microsecond timestamp when the interrupt occurred.
    pub timestamp_us: u64,
}

/// Portable abstraction over the UMDF 2 `driver/regproxy` IOCTL interface.
///
/// Implemented by `crate::win_regproxy::WinRegProxyTransport` on Windows and
/// [`MockRegProxyTransport`] for hardware-free testing and `--mock` mode.
pub trait RegProxyTransport: Send + Sync {
    /// Queries static device identity, BAR mapping length, and DMA limits.
    fn device_info(&self) -> Result<RegProxyDeviceInfo>;

    /// Reads an 8-bit register from the device's primary mapped PCIe BAR.
    fn read8(&self, offset: u32) -> Result<u8>;

    /// Reads a 16-bit little-endian register from the device's primary mapped PCIe BAR.
    fn read16(&self, offset: u32) -> Result<u16>;

    /// Reads a 32-bit little-endian register from the device's primary mapped PCIe BAR.
    fn read32(&self, offset: u32) -> Result<u32>;

    /// Writes an 8-bit register to the device's primary mapped PCIe BAR.
    fn write8(&self, offset: u32, value: u8) -> Result<()>;

    /// Writes a 16-bit little-endian register to the device's primary mapped PCIe BAR.
    fn write16(&self, offset: u32, value: u16) -> Result<()>;

    /// Writes a 32-bit little-endian register to the device's primary mapped PCIe BAR.
    fn write32(&self, offset: u32, value: u32) -> Result<()>;

    /// Allocates a contiguous DMA common buffer of `size` bytes with `alignment` bytes.
    fn alloc_dma(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation>;

    /// Allocates a contiguous DMA common buffer strictly within the 32-bit (`< 4 GiB`)
    /// physical address range required by legacy 32-bit DMA PCIe controllers (e.g., RTL8821AE).
    ///
    /// Fails closed by immediately releasing the buffer and returning an error if the returned
    /// physical span `[device_addr .. device_addr + size)` crosses `0x1_0000_0000`.
    fn alloc_dma_32bit(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation> {
        const LIMIT_4GIB: u64 = 1u64 << 32;
        let alloc = self.alloc_dma(size, alignment, flags)?;
        let fits_32bit = alloc
            .device_addr
            .checked_add(alloc.size as u64)
            .is_some_and(|end| end <= LIMIT_4GIB);
        if !fits_32bit {
            let _ = self.free_dma(alloc.handle);
            return Err(PcieRadioError::Dma(format!(
                "32-bit DMA constraint violated: buffer [{:#x}..+{}) exceeds 4 GiB ceiling",
                alloc.device_addr, alloc.size
            )));
        }
        Ok(alloc)
    }

    /// Releases a previously allocated DMA common buffer by `handle`.
    fn free_dma(&self, handle: u32) -> Result<()>;

    /// Copies bytes from a DMA common buffer into `buf` starting at `offset`.
    fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize>;

    /// Copies `data` into a DMA common buffer starting at `offset`.
    fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize>;

    /// Triggers the hardware DMA kill-switch and releases all active DMA buffers.
    fn reset_dma(&self) -> Result<()>;

    /// Waits up to `timeout_ms` for an interrupt matching `mask`.
    fn wait_irq(&self, timeout_ms: u32, mask: u32) -> Result<IrqStatus>;

    /// Executes a batch of primary-BAR register/delay operations.
    ///
    /// Transports supporting `IOCTL_REGPROXY_BATCH_REG` (`REGPROXY_FLAG_BATCH_IOCTL`) submit
    /// chunks of up to [`REGPROXY_MAX_BATCH_OPS`] in a single IOCTL; others fall back to
    /// individual single-register reads/writes and host sleeps.
    fn batch_reg(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
        execute_batch_fallback(self, ops)
    }

    /// Returns `true` when this transport is an in-memory mock (no physical silicon attached).
    fn is_mock(&self) -> bool {
        false
    }

    /// Returns the Windows device interface path (or mock identifier) for diagnostics.
    fn device_path(&self) -> &str;
}

/// Validates a slice of [`RegProxyBatchOp`] entries against primary BAR bounds and delay limits
/// (fail-closed parity with `driver/regproxy/include/regproxy_core.h:validate_batch_ops`).
pub fn validate_batch_ops(bar_index: u32, bar_length: u64, ops: &[RegProxyBatchOp]) -> Result<()> {
    if ops.is_empty() || ops.len() > REGPROXY_MAX_BATCH_OPS {
        return Err(PcieRadioError::Transport(format!(
            "invalid batch op count {} (expected 1..={REGPROXY_MAX_BATCH_OPS})",
            ops.len()
        )));
    }
    let mut total_delay_us = 0u64;
    for (idx, op) in ops.iter().enumerate() {
        if op.reserved != 0 {
            return Err(PcieRadioError::InvalidRegisterAccess {
                bar_index,
                offset: op.offset,
                width: op.width as u32,
                reason: format!("batch op[{idx}] reserved field must be 0"),
            });
        }
        match op.op {
            REGPROXY_BATCH_OP_READ | REGPROXY_BATCH_OP_WRITE => {
                if op.mask != 0 {
                    return Err(PcieRadioError::InvalidRegisterAccess {
                        bar_index,
                        offset: op.offset,
                        width: op.width as u32,
                        reason: format!("batch op[{idx}] mask must be 0 for READ/WRITE"),
                    });
                }
                validate_bar_access(bar_index, bar_length, op.offset, op.width as u32)?;
            }
            REGPROXY_BATCH_OP_MASK_WRITE => {
                validate_bar_access(bar_index, bar_length, op.offset, op.width as u32)?;
            }
            REGPROXY_BATCH_OP_DELAY_US => {
                if op.mask != 0 {
                    return Err(PcieRadioError::InvalidRegisterAccess {
                        bar_index,
                        offset: op.offset,
                        width: 0,
                        reason: format!("batch op[{idx}] mask must be 0 for DELAY_US"),
                    });
                }
                if op.value > REGPROXY_MAX_BATCH_DELAY_US {
                    return Err(PcieRadioError::Transport(format!(
                        "batch op[{idx}] delay {}us exceeds max {REGPROXY_MAX_BATCH_DELAY_US}us",
                        op.value
                    )));
                }
                total_delay_us = total_delay_us.saturating_add(op.value as u64);
                if total_delay_us > REGPROXY_MAX_BATCH_TOTAL_DELAY_US as u64 {
                    return Err(PcieRadioError::Transport(format!(
                        "batch total delay {total_delay_us}us exceeds max {REGPROXY_MAX_BATCH_TOTAL_DELAY_US}us"
                    )));
                }
            }
            other => {
                return Err(PcieRadioError::InvalidRegisterAccess {
                    bar_index,
                    offset: op.offset,
                    width: op.width as u32,
                    reason: format!("batch op[{idx}] unknown opcode {other}"),
                });
            }
        }
    }
    Ok(())
}

fn read_transport_width<T: RegProxyTransport + ?Sized>(
    t: &T,
    offset: u32,
    width: u8,
) -> Result<u32> {
    match width {
        1 => Ok(t.read8(offset)? as u32),
        2 => Ok(t.read16(offset)? as u32),
        4 => t.read32(offset),
        _ => unreachable!("validated width"),
    }
}

fn write_transport_width<T: RegProxyTransport + ?Sized>(
    t: &T,
    offset: u32,
    width: u8,
    value: u32,
) -> Result<()> {
    match width {
        1 => t.write8(offset, (value & 0xFF) as u8),
        2 => t.write16(offset, (value & 0xFFFF) as u16),
        4 => t.write32(offset, value),
        _ => unreachable!("validated width"),
    }
}

fn read_bar_width(bar: &[u8], off: usize, width: u8) -> u32 {
    match width {
        1 => bar[off] as u32,
        2 => u16::from_le_bytes([bar[off], bar[off + 1]]) as u32,
        4 => u32::from_le_bytes([bar[off], bar[off + 1], bar[off + 2], bar[off + 3]]),
        _ => unreachable!("validated width"),
    }
}

fn write_bar_width(bar: &mut [u8], off: usize, width: u8, value: u32) {
    match width {
        1 => bar[off] = (value & 0xFF) as u8,
        2 => bar[off..off + 2].copy_from_slice(&((value & 0xFFFF) as u16).to_le_bytes()),
        4 => bar[off..off + 4].copy_from_slice(&value.to_le_bytes()),
        _ => unreachable!("validated width"),
    }
}

/// Executes `ops` via individual single-register `RegProxyTransport` calls when
/// `REGPROXY_FLAG_BATCH_IOCTL` is unavailable on an older driver binding.
pub fn execute_batch_fallback<T: RegProxyTransport + ?Sized>(
    transport: &T,
    ops: &mut [RegProxyBatchOp],
) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    let info = transport.device_info()?;
    for chunk in ops.chunks_mut(REGPROXY_MAX_BATCH_OPS) {
        validate_batch_ops(info.bar_index as u32, info.bar_length, chunk)?;
        for op in chunk.iter_mut() {
            match op.op {
                REGPROXY_BATCH_OP_READ => {
                    op.value = read_transport_width(transport, op.offset, op.width)?;
                }
                REGPROXY_BATCH_OP_WRITE => {
                    write_transport_width(transport, op.offset, op.width, op.value)?;
                }
                REGPROXY_BATCH_OP_MASK_WRITE => {
                    let cur = read_transport_width(transport, op.offset, op.width)?;
                    let next = (cur & !op.mask) | (op.value & op.mask);
                    write_transport_width(transport, op.offset, op.width, next)?;
                }
                REGPROXY_BATCH_OP_DELAY_US => {
                    if op.value > 0 {
                        std::thread::sleep(std::time::Duration::from_micros(op.value as u64));
                    }
                }
                _ => unreachable!("validated above"),
            }
        }
    }
    Ok(())
}

macro_rules! impl_regproxy_forwarding {
    ($($generics:tt)*) => {
        impl $($generics)* {
            fn device_info(&self) -> Result<RegProxyDeviceInfo> { (**self).device_info() }
            fn read8(&self, offset: u32) -> Result<u8> { (**self).read8(offset) }
            fn read16(&self, offset: u32) -> Result<u16> { (**self).read16(offset) }
            fn read32(&self, offset: u32) -> Result<u32> { (**self).read32(offset) }
            fn write8(&self, offset: u32, value: u8) -> Result<()> { (**self).write8(offset, value) }
            fn write16(&self, offset: u32, value: u16) -> Result<()> { (**self).write16(offset, value) }
            fn write32(&self, offset: u32, value: u32) -> Result<()> { (**self).write32(offset, value) }
            fn alloc_dma(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation> {
                (**self).alloc_dma(size, alignment, flags)
            }
            fn free_dma(&self, handle: u32) -> Result<()> { (**self).free_dma(handle) }
            fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize> {
                (**self).read_dma(handle, offset, buf)
            }
            fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
                (**self).write_dma(handle, offset, data)
            }
            fn reset_dma(&self) -> Result<()> { (**self).reset_dma() }
            fn wait_irq(&self, timeout_ms: u32, mask: u32) -> Result<IrqStatus> {
                (**self).wait_irq(timeout_ms, mask)
            }
            fn batch_reg(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> { (**self).batch_reg(ops) }
            fn is_mock(&self) -> bool { (**self).is_mock() }
            fn device_path(&self) -> &str { (**self).device_path() }
        }
    };
}

impl_regproxy_forwarding!(<T: RegProxyTransport + ?Sized> RegProxyTransport for Arc<T>);
impl_regproxy_forwarding!(RegProxyTransport for Box<dyn RegProxyTransport>);

/// Enumerator discovering PCIe devices bound to `driver/regproxy`.
pub trait RegProxyEnumerator: Send + Sync {
    /// Lists all present supported PCIe Wi-Fi adapters exposing `GUID_DEVINTERFACE_JUSTDROP_REGPROXY`.
    fn enumerate(&self) -> Result<Vec<PcieDeviceInfo>>;

    /// Opens a `regproxy` device interface path and validates its ABI version.
    fn open_path(&self, device_path: &str) -> Result<Box<dyn RegProxyTransport>>;
}

/// Validates register access alignment and BAR bounds before sending an IOCTL or mock access.
pub fn validate_bar_access(bar_index: u32, bar_length: u64, offset: u32, width: u32) -> Result<()> {
    if !matches!(width, 1 | 2 | 4) {
        return Err(PcieRadioError::InvalidRegisterAccess {
            bar_index,
            offset,
            width,
            reason: "width must be 1, 2, or 4 bytes".to_string(),
        });
    }
    if !offset.is_multiple_of(width) {
        return Err(PcieRadioError::InvalidRegisterAccess {
            bar_index,
            offset,
            width,
            reason: format!("offset 0x{offset:X} is not aligned to {width} bytes"),
        });
    }
    let end = (offset as u64).checked_add(width as u64).ok_or_else(|| {
        PcieRadioError::InvalidRegisterAccess {
            bar_index,
            offset,
            width,
            reason: "offset overflow".to_string(),
        }
    })?;
    if end > bar_length {
        return Err(PcieRadioError::InvalidRegisterAccess {
            bar_index,
            offset,
            width,
            reason: format!("access [0x{offset:X}..0x{end:X}) exceeds BAR length 0x{bar_length:X}"),
        });
    }
    Ok(())
}

/// Recorded BAR register write event captured by [`MockRegProxyTransport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterWriteEvent {
    /// BAR byte offset.
    pub offset: u32,
    /// Write width in bytes (`1`, `2`, or `4`).
    pub width: u32,
    /// Value written.
    pub value: u32,
}

#[derive(Debug)]
struct MockDmaBuffer {
    device_addr: u64,
    data: Vec<u8>,
}

#[derive(Debug)]
struct MockState {
    device_id: u16,
    bar: Vec<u8>,
    rtl8821ae_efuse_rom: Vec<u8>,
    rtl8821ae_rf_regs: [u32; 256],
    rtl8821ae_page_c1_regs: BTreeMap<u32, u32>,
    dma_buffers: BTreeMap<u32, MockDmaBuffer>,
    next_handle: u32,
    next_dma_addr: u64,
    write_log: Vec<RegisterWriteEvent>,
    pending_isr: u32,
    irq_timestamp_us: u64,
    disconnected: bool,
    hw_powered_on: bool,
}

/// In-memory simulated UMDF `regproxy` transport for hardware-free unit/integration tests
/// and `--mock` daemon mode.
///
/// Faithfully simulates:
/// - Aligned PCIe BAR register space (`read8/16/32`, `write8/16/32`) with strict bounds checks
/// - Contiguous DMA common-buffer pool (`alloc_dma`, `free_dma`, `read_dma`, `write_dma`, `reset_dma`)
/// - Simulated 64-bit PCIe bus addresses so tests can follow real TXBD/RXBD descriptor rings
/// - Interrupt wait signaling (`signal_irq` / `wait_irq`)
#[derive(Debug)]
pub struct MockRegProxyTransport {
    info: RegProxyDeviceInfo,
    device_path: String,
    state: Mutex<MockState>,
    reset_dma_calls: AtomicU64,
}

impl MockRegProxyTransport {
    /// Creates a new [`MockRegProxyTransport`] simulating the given [`PcieChipset`] with
    /// its default BAR length (64 KiB for `rtw89`, 16 KiB for `RTL8821AE`).
    pub fn new_for_chipset(chipset: PcieChipset) -> Self {
        let default_len = if chipset == PcieChipset::Rtl8821ae {
            rtl8821ae_regs::RTL8821AE_BAR2_LEN
        } else {
            DEFAULT_MOCK_BAR_LENGTH
        };
        Self::new_for_chipset_with_bar_len(chipset, default_len)
    }

    /// Creates a new [`MockRegProxyTransport`] simulating `chipset` with an explicit BAR length
    /// (e.g., `0x40000` = 256 KiB to exercise RTL8852CE BB/RF registers above `0x10000`).
    pub fn new_for_chipset_with_bar_len(chipset: PcieChipset, bar_length: usize) -> Self {
        let (vendor_id, device_id) = chipset.default_pci_id();
        let mut flags = REGPROXY_FLAG_BAR_MAPPED
            | REGPROXY_FLAG_DMA_CAPABLE
            | REGPROXY_FLAG_IRQ_SUPPORTED
            | REGPROXY_FLAG_DMA_KILLSWITCH
            | REGPROXY_FLAG_BATCH_IOCTL;
        if !chipset.requires_32bit_dma() {
            flags |= REGPROXY_FLAG_DMA_64BIT;
        }
        let info = RegProxyDeviceInfo {
            abi_version: REGPROXY_ABI_VERSION,
            vendor_id,
            device_id,
            subsystem_vendor_id: vendor_id,
            subsystem_device_id: device_id,
            revision_id: 0x01,
            bar_index: 2,
            reserved: 0,
            bar_length: bar_length as u64,
            flags,
            max_dma_buffers: REGPROXY_MAX_DMA_BUFFERS as u32,
        };
        let device_path = format!(
            r"\\?\pci#ven_{vendor_id:04x}&dev_{device_id:04x}&subsys_{device_id:04x}{vendor_id:04x}&rev_01#mock#{{8b6e4a10-3c7d-4e5f-9a2b-1c0d8e7f6a52}}"
        );
        Self::with_device_info(info, device_path)
    }

    /// Creates a [`MockRegProxyTransport`] with custom [`RegProxyDeviceInfo`] and device path.
    pub fn with_device_info(info: RegProxyDeviceInfo, device_path: String) -> Self {
        let bar_len = (info.bar_length as usize).max(4096);
        let mut bar = vec![0u8; bar_len];
        let is_8821ae = info.device_id == RTL8821AE_PCI_DEVICE_ID;
        let (next_dma_addr, rtl8821ae_efuse_rom) = if is_8821ae {
            // Seed realistic RTL8821AE SYS_CFG (UMC foundry, chip cut 1, clocks valid)
            // and synthetic eFuse stream encoding MAC 02:00:88:21:AE:01.
            let sys_cfg_off = rtl8821ae_regs::REG_SYS_CFG as usize;
            if sys_cfg_off + 4 <= bar.len() {
                write_bar_width(&mut bar, sys_cfg_off, 4, 0x0008_1035);
            }
            // Seed a realistic non-zero 64-bit hardware TSF (`hi = 1`, `lo = 123_456`).
            let tsf_off = rtl8821ae_regs::REG_TSFTR as usize;
            if tsf_off + 8 <= bar.len() {
                write_bar_width(&mut bar, tsf_off, 4, 123_456);
                write_bar_width(&mut bar, tsf_off + 4, 4, 1);
            }
            (
                0x0000_0000_2000_0000u64,
                build_synthetic_efuse_stream([0x02, 0x00, 0x88, 0x21, 0xAE, 0x01]),
            )
        } else {
            (0x0000_0001_0000_0000u64, Vec::new())
        };
        Self {
            info,
            device_path,
            state: Mutex::new(MockState {
                device_id: info.device_id,
                bar,
                rtl8821ae_efuse_rom,
                rtl8821ae_rf_regs: [0u32; 256],
                rtl8821ae_page_c1_regs: BTreeMap::new(),
                dma_buffers: BTreeMap::new(),
                next_handle: 1,
                next_dma_addr,
                write_log: Vec::new(),
                pending_isr: 0,
                irq_timestamp_us: 1_000,
                disconnected: false,
                hw_powered_on: false,
            }),
            reset_dma_calls: AtomicU64::new(0),
        }
    }

    /// Returns a [`PcieDeviceInfo`] snapshot for this mock device, if it matches the catalog.
    pub fn pcie_device_info(&self) -> Option<PcieDeviceInfo> {
        PcieDeviceInfo::from_regproxy_info(&self.info, self.device_path.clone())
    }

    /// Returns the number of times [`RegProxyTransport::reset_dma`] has been invoked.
    pub fn reset_dma_calls(&self) -> u64 {
        self.reset_dma_calls.load(Ordering::Acquire)
    }

    /// Returns the number of currently allocated DMA buffers.
    pub fn active_dma_count(&self) -> usize {
        self.state.lock().map(|s| s.dma_buffers.len()).unwrap_or(0)
    }

    /// Returns a copy of all recorded BAR register writes.
    pub fn register_writes(&self) -> Vec<RegisterWriteEvent> {
        self.state
            .lock()
            .map(|s| s.write_log.clone())
            .unwrap_or_default()
    }

    /// Reads an 8-bit BAR register directly for test assertions.
    pub fn peek_reg8(&self, offset: u32) -> u8 {
        self.peek_reg(offset, 1) as u8
    }

    /// Reads a 16-bit BAR register directly for test assertions.
    pub fn peek_reg16(&self, offset: u32) -> u16 {
        self.peek_reg(offset, 2) as u16
    }

    /// Reads a 32-bit BAR register directly for test assertions.
    pub fn peek_reg32(&self, offset: u32) -> u32 {
        self.peek_reg(offset, 4)
    }

    /// Reads a simulated 20-bit RTL8821AE Path A RF (6052) register for test assertions.
    pub fn peek_rtl8821ae_rf_reg(&self, rf_addr: u8) -> u32 {
        self.state
            .lock()
            .map(|s| s.rtl8821ae_rf_regs[rf_addr as usize])
            .unwrap_or(0)
    }

    /// Reads a simulated RTL8821AE Page C1 (`0x0C80..=0x0CCF`) IQK register for test assertions.
    pub fn peek_rtl8821ae_page_c1_reg(&self, offset: u32) -> u32 {
        self.state
            .lock()
            .map(|s| s.rtl8821ae_page_c1_regs.get(&offset).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    /// Updates the simulated 64-bit RTL8821AE hardware TSF (`REG_TSFTR` / `REG_TSFTR_HI`).
    pub fn set_rtl8821ae_tsf_us(&self, tsf_us: u64) {
        let mut guard = self.state.lock().expect("mock lock");
        let off = rtl8821ae_regs::REG_TSFTR as usize;
        if off + 8 <= guard.bar.len() {
            write_bar_width(&mut guard.bar, off, 4, (tsf_us & 0xFFFF_FFFF) as u32);
            write_bar_width(&mut guard.bar, off + 4, 4, (tsf_us >> 32) as u32);
        }
    }

    /// Replaces the simulated RTL8821AE physical eFuse byte stream for custom calibration tests.
    pub fn set_rtl8821ae_efuse_rom(&self, stream: Vec<u8>) {
        let mut guard = self.state.lock().expect("mock lock");
        guard.rtl8821ae_efuse_rom = stream;
    }

    fn peek_reg(&self, offset: u32, width: u8) -> u32 {
        let guard = self.state.lock().expect("mock lock");
        let off = offset as usize;
        if off + width as usize > guard.bar.len() {
            return 0;
        }
        read_bar_width(&guard.bar, off, width)
    }

    /// Writes a 32-bit BAR register directly (simulating hardware state transitions).
    pub fn poke_reg32(&self, offset: u32, value: u32) {
        let mut guard = self.state.lock().expect("mock lock");
        let off = offset as usize;
        if off + 4 <= guard.bar.len() {
            guard.bar[off..off + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    /// Signals simulated hardware interrupt bits for the next [`Self::wait_irq`] call.
    pub fn signal_irq(&self, isr_bits: u32, timestamp_us: u64) {
        let mut guard = self.state.lock().expect("mock lock");
        guard.pending_isr |= isr_bits;
        guard.irq_timestamp_us = timestamp_us;
    }

    /// Simulates PCIe surprise removal / disconnect.
    pub fn set_disconnected(&self, disconnected: bool) {
        let mut guard = self.state.lock().expect("mock lock");
        guard.disconnected = disconnected;
    }

    /// Copies the contents of a DMA buffer by `handle` for test inspection.
    pub fn snapshot_dma(&self, handle: u32) -> Option<Vec<u8>> {
        let guard = self.state.lock().expect("mock lock");
        guard.dma_buffers.get(&handle).map(|b| b.data.clone())
    }

    /// Resolves a 64-bit simulated PCIe DMA address back to `(handle, offset_within_buffer)`.
    pub fn resolve_dma_addr(&self, device_addr: u64) -> Option<(u32, u32)> {
        let guard = self.state.lock().expect("mock lock");
        for (&handle, buf) in &guard.dma_buffers {
            let end = buf.device_addr.saturating_add(buf.data.len() as u64);
            if device_addr >= buf.device_addr && device_addr < end {
                return Some((handle, (device_addr - buf.device_addr) as u32));
            }
        }
        None
    }

    /// Reads `len` bytes from simulated physical DMA memory starting at `device_addr`.
    pub fn read_dma_phys(&self, device_addr: u64, len: usize) -> Option<Vec<u8>> {
        let guard = self.state.lock().expect("mock lock");
        for buf in guard.dma_buffers.values() {
            let end = buf.device_addr.saturating_add(buf.data.len() as u64);
            if device_addr >= buf.device_addr && device_addr.saturating_add(len as u64) <= end {
                let off = (device_addr - buf.device_addr) as usize;
                return Some(buf.data[off..off + len].to_vec());
            }
        }
        None
    }

    /// Writes `bytes` into simulated physical DMA memory starting at `device_addr`.
    pub fn write_dma_phys(&self, device_addr: u64, bytes: &[u8]) -> bool {
        let mut guard = self.state.lock().expect("mock lock");
        for buf in guard.dma_buffers.values_mut() {
            let end = buf.device_addr.saturating_add(buf.data.len() as u64);
            if device_addr >= buf.device_addr
                && device_addr.saturating_add(bytes.len() as u64) <= end
            {
                let off = (device_addr - buf.device_addr) as usize;
                buf.data[off..off + bytes.len()].copy_from_slice(bytes);
                return true;
            }
        }
        false
    }

    fn lock_connected(&self) -> Result<std::sync::MutexGuard<'_, MockState>> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PcieRadioError::Transport("mock regproxy lock poisoned".to_string()))?;
        if guard.disconnected {
            return Err(PcieRadioError::Disconnected(
                "mock PCIe device removed".to_string(),
            ));
        }
        Ok(guard)
    }

    fn check_dma_bounds(
        buf_len: usize,
        offset: u32,
        len: usize,
        op: &str,
    ) -> Result<(usize, usize)> {
        let off = offset as usize;
        let end = off
            .checked_add(len)
            .ok_or_else(|| PcieRadioError::Dma(format!("DMA {op} offset overflow")))?;
        if end > buf_len {
            return Err(PcieRadioError::Dma(format!(
                "DMA {op} [{off}..{end}) exceeds buffer length {buf_len}"
            )));
        }
        Ok((off, end))
    }

    fn is_be_chip(&self) -> bool {
        self.info.device_id == crate::device::RTL8922AE_PCI_DEVICE_ID
    }

    fn is_rtl8821ae_page_c1_reg(guard: &MockState, offset: u32) -> bool {
        if guard.device_id != RTL8821AE_PCI_DEVICE_ID || !(0x0C80..=0x0CCF).contains(&offset) {
            return false;
        }
        let sel_off = rtl8821ae_regs::REG_BB_TXAGC_TABLE_SELECT as usize;
        if sel_off + 4 > guard.bar.len() {
            return false;
        }
        (read_bar_width(&guard.bar, sel_off, 4) & rtl8821ae_regs::BB_PAGE_C1_SELECT) != 0
    }

    fn read_mock_bar_locked(guard: &MockState, offset: u32, width: u8) -> u32 {
        if Self::is_rtl8821ae_page_c1_reg(guard, offset) {
            let aligned = offset & !3;
            let shift = (offset & 3) * 8;
            let word = guard
                .rtl8821ae_page_c1_regs
                .get(&aligned)
                .copied()
                .unwrap_or(0);
            let mask = match width {
                1 => 0x0000_00FF,
                2 => 0x0000_FFFF,
                _ => 0xFFFF_FFFF,
            };
            return (word >> shift) & mask;
        }
        read_bar_width(&guard.bar, offset as usize, width)
    }

    fn apply_write_locked(guard: &mut MockState, is_be: bool, offset: u32, width: u8, value: u32) {
        guard.write_log.push(RegisterWriteEvent {
            offset,
            width: width as u32,
            value,
        });
        if Self::is_rtl8821ae_page_c1_reg(guard, offset) {
            let aligned = offset & !3;
            let shift = (offset & 3) * 8;
            let mask = match width {
                1 => 0x0000_00FFu32 << shift,
                2 => 0x0000_FFFFu32 << shift,
                _ => 0xFFFF_FFFFu32,
            };
            let cur = guard
                .rtl8821ae_page_c1_regs
                .get(&aligned)
                .copied()
                .unwrap_or(0);
            let next = (cur & !mask) | ((value << shift) & mask);
            guard.rtl8821ae_page_c1_regs.insert(aligned, next);
            return;
        }
        let prev = read_bar_width(&guard.bar, offset as usize, width);
        write_bar_width(&mut guard.bar, offset as usize, width, value);
        Self::emulate_hw_write(guard, is_be, offset, width as u32, value, prev);
    }

    fn read_mock_reg(&self, offset: u32, width: u8) -> Result<u32> {
        validate_bar_access(
            self.info.bar_index as u32,
            self.info.bar_length,
            offset,
            width as u32,
        )?;
        let mut guard = self.lock_connected()?;
        let off = offset as usize;
        let val = Self::read_mock_bar_locked(&guard, offset, width);
        if width == 4 && offset == rtw8852c_regs::R_AX_WCPU_FW_CTRL {
            if self.is_be_chip() {
                use crate::rtw89_chip::{
                    B_BE_WCPU_FWDL_STATUS_MASK, B_BE_WCPU_FWDL_STATUS_SHIFT,
                    BE_FWDL_STATUS_FWDL_RDY, BE_FWDL_STATUS_INIT_RDY,
                };
                let sts = ((val & B_BE_WCPU_FWDL_STATUS_MASK) >> B_BE_WCPU_FWDL_STATUS_SHIFT) as u8;
                if sts == BE_FWDL_STATUS_FWDL_RDY {
                    let init_rdy = (val & !B_BE_WCPU_FWDL_STATUS_MASK)
                        | ((BE_FWDL_STATUS_INIT_RDY as u32) << B_BE_WCPU_FWDL_STATUS_SHIFT);
                    write_bar_width(&mut guard.bar, off, 4, init_rdy);
                }
            } else {
                use rtw8852c_regs::*;
                let sts = ((val & B_AX_WCPU_FWDL_STS_MASK) >> B_AX_WCPU_FWDL_STS_SHIFT) as u8;
                if sts == RTW89_FWDL_WCPU_FWDL_RDY {
                    let init_rdy = (val & !B_AX_WCPU_FWDL_STS_MASK)
                        | ((RTW89_FWDL_WCPU_FW_INIT_RDY as u32) << B_AX_WCPU_FWDL_STS_SHIFT);
                    write_bar_width(&mut guard.bar, off, 4, init_rdy);
                }
            }
        }
        Ok(val)
    }

    fn write_mock_reg(&self, offset: u32, width: u8, value: u32) -> Result<()> {
        validate_bar_access(
            self.info.bar_index as u32,
            self.info.bar_length,
            offset,
            width as u32,
        )?;
        let mut guard = self.lock_connected()?;
        Self::apply_write_locked(&mut guard, self.is_be_chip(), offset, width, value);
        Ok(())
    }

    /// Emulates real Realtek RTL8821AE (`10EC:8821`) hardware state transitions (eFuse read,
    /// APS_FSMCO power-on/off handshake, 8051 MCUFWDL checksum & WINTINI_RDY, LLT self-clear,
    /// HISR0/HISR1 W1C ack, H2C mailbox consume, 5 GHz TXPKT_EMPTY, Path A RF 6052 serial
    /// read/write, and PCIe TX descriptor ring completion) so `Rtl8821aePcieDriver` runs
    /// identical hardware polling loops in `--mock` and CI.
    fn emulate_rtl8821ae_write(
        guard: &mut MockState,
        offset: u32,
        width: u32,
        value: u32,
        prev: u32,
    ) {
        use rtl8821ae_regs::*;
        let write_bar32 = |bar: &mut [u8], reg: u32, val: u32| {
            let off = reg as usize;
            if off + 4 <= bar.len() {
                write_bar_width(bar, off, 4, val);
            }
        };
        let read_bar32 = |bar: &[u8], reg: u32| -> u32 {
            let off = reg as usize;
            if off + 4 <= bar.len() {
                read_bar_width(bar, off, 4)
            } else {
                0
            }
        };

        if offset == REG_EFUSE_CTRL && width == 4 && (value & EFUSE_CTRL_VALID) == 0 {
            let addr = ((value & EFUSE_CTRL_ADDR_MASK) >> EFUSE_CTRL_ADDR_SHIFT) as usize;
            let byte = guard.rtl8821ae_efuse_rom.get(addr).copied().unwrap_or(0xFF);
            let resp = (value & !EFUSE_CTRL_DATA_MASK) | EFUSE_CTRL_VALID | (byte as u32);
            write_bar32(&mut guard.bar, REG_EFUSE_CTRL, resp);
            return;
        }

        match offset {
            REG_LDOA15_CTRL | REG_SYS_ISO_CTRL => {
                // Once LDO/isolation is released, assert power-ready (`APS_FSMCO_SUS_HOST`).
                let cur = read_bar32(&guard.bar, REG_APS_FSMCO);
                write_bar32(&mut guard.bar, REG_APS_FSMCO, cur | APS_FSMCO_SUS_HOST);
            }
            o if (REG_APS_FSMCO..REG_APS_FSMCO + 4).contains(&o) => {
                let mut cur = read_bar32(&guard.bar, REG_APS_FSMCO);
                if (cur & APS_FSMCO_APFM_ONMAC) != 0 {
                    guard.hw_powered_on = true;
                    cur = (cur | APS_FSMCO_SUS_HOST) & !APS_FSMCO_APFM_ONMAC;
                }
                if (cur & APS_FSMCO_APFM_OFF) != 0 {
                    guard.hw_powered_on = false;
                    cur &= !APS_FSMCO_APFM_OFF;
                }
                write_bar32(&mut guard.bar, REG_APS_FSMCO, cur);
            }
            o if (REG_MCUFWDL..REG_MCUFWDL + 4).contains(&o) => {
                let mut cur = read_bar32(&guard.bar, REG_MCUFWDL);
                if (cur & MCUFWDL_RDY) != 0 {
                    cur |= MCUFWDL_WINTINI_RDY | MCUFWDL_RAM_DL_SEL;
                }
                write_bar32(&mut guard.bar, REG_MCUFWDL, cur);
            }
            REG_HISR0 | REG_HISR1 if width == 4 => {
                // Hardware interrupt status registers are write-1-to-clear (`W1C`).
                write_bar32(&mut guard.bar, offset, prev & !value);
            }
            o if (REG_HMEBOX0..REG_HMEBOX0 + 16).contains(&o) && width == 4 => {
                // Emulate immediate 8051 H2C mailbox consumption (`REG_HMETFR` clears).
                let off = REG_HMETFR as usize;
                if off < guard.bar.len() {
                    guard.bar[off] = 0;
                }
            }
            REG_LLT_INIT if width == 4 => {
                write_bar32(&mut guard.bar, REG_LLT_INIT, value & !LLT_INIT_OP_MASK);
            }
            REG_CCK_CHECK => {
                if (value as u8 & CCK_CHECK_5GHZ) != 0 {
                    let off = REG_TXPKT_EMPTY as usize;
                    if off + 2 <= guard.bar.len() {
                        write_bar_width(&mut guard.bar, off, 2, 0x0030);
                    }
                }
            }
            REG_BB_LSSI_PARAM_A if width == 4 => {
                let rf_addr = ((value >> 20) & 0xFF) as usize;
                let rf_val = value & 0x000F_FFFF;
                guard.rtl8821ae_rf_regs[rf_addr] = rf_val;
            }
            REG_BB_HSSI_PARAM2 if width == 4 => {
                let rf_addr = (value & 0xFF) as usize;
                let rf_val = guard.rtl8821ae_rf_regs[rf_addr] & 0x000F_FFFF;
                write_bar32(&mut guard.bar, REG_BB_HSPI_READBACK_A, rf_val);
                write_bar32(&mut guard.bar, REG_BB_LSSI_READBACK_A, rf_val);
            }
            REG_PCIE_CTRL_REG if width == 2 || width == 4 => {
                let poll = (value & 0xFFFF) as u16;
                let ring_regs: &[(u16, u32)] =
                    &[(PCIE_POLL_MGQ, REG_MGQ_DESA), (PCIE_POLL_BEQ, REG_BEQ_DESA)];
                for &(bit, desa_reg) in ring_regs {
                    if (poll & bit) == 0 {
                        continue;
                    }
                    let ring_addr = read_bar32(&guard.bar, desa_reg) as u64;
                    if ring_addr == 0 {
                        continue;
                    }
                    for buf in guard.dma_buffers.values_mut() {
                        let end = buf.device_addr.saturating_add(buf.data.len() as u64);
                        if ring_addr >= buf.device_addr && ring_addr < end {
                            let start = (ring_addr - buf.device_addr) as usize;
                            let mut pos = start;
                            while pos + R21AE_TX_DESC_SIZE <= buf.data.len() {
                                buf.data[pos + 3] &= !TX_FLAGS0_OWN;
                                pos += R21AE_TX_DESC_SIZE;
                            }
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Emulates real Realtek `rtw89` (`RTL8852CE` V1 / `RTL8852BE` V0 / `RTL8922AE` BE) hardware
    /// self-clearing / handshake status transitions (power-on, XTAL-SI poll, BDRAM reset, WCPU
    /// FWDL path & init ready, TXBD/CH12 hw_idx) so `Rtw89PcieDriver` runs the exact same
    /// hardware polling loops in `--mock` and CI.
    fn emulate_hw_write(
        guard: &mut MockState,
        is_be: bool,
        offset: u32,
        width: u32,
        value: u32,
        prev: u32,
    ) {
        use crate::rtw89_chip::{
            B_BE_DLFW_PATH_RDY, B_BE_H2C_PATH_RDY, B_BE_HOLD_AFTER_RESET, B_BE_SET_BDRAM_BOUND,
            B_BE_WCPU_FWDL_STATUS_MASK, B_BE_WCPU_FWDL_STATUS_SHIFT, B_BE_WLANCPU_FWDL_EN,
            BE_FWDL_STATUS_FWDL_RDY, R_BE_HAXI_INIT_CFG1,
        };
        use rtw8852c_regs::*;
        let write_bar32 = |bar: &mut [u8], reg: u32, val: u32| {
            let off = reg as usize;
            if off + 4 <= bar.len() {
                write_bar_width(bar, off, 4, val);
            }
        };
        let read_bar32 = |bar: &[u8], reg: u32| -> u32 {
            let off = reg as usize;
            if off + 4 <= bar.len() {
                read_bar_width(bar, off, 4)
            } else {
                0
            }
        };

        if guard.device_id == RTL8821AE_PCI_DEVICE_ID {
            Self::emulate_rtl8821ae_write(guard, offset, width, value, prev);
            return;
        }

        match offset {
            R_AX_SYS_PW_CTRL if width == 4 => {
                if (value & B_AX_EN_WLON) != 0 {
                    guard.hw_powered_on = true;
                }
                write_bar32(
                    &mut guard.bar,
                    R_AX_SYS_PW_CTRL,
                    (value | B_AX_RDY_SYSPWR) & !B_AX_APFN_ONMAC,
                );
            }
            R_AX_WLAN_XTAL_SI_CTRL if width == 4 => {
                write_bar32(
                    &mut guard.bar,
                    R_AX_WLAN_XTAL_SI_CTRL,
                    value & !B_AX_WL_XTAL_SI_CMD_POLL,
                );
            }
            R_AX_HAXI_INIT_CFG1
                if width == 4 && guard.hw_powered_on && (value & B_AX_RST_BDRAM) != 0 =>
            {
                write_bar32(&mut guard.bar, R_AX_HAXI_INIT_CFG1, value & !B_AX_RST_BDRAM);
            }
            R_BE_HAXI_INIT_CFG1 if width == 4 => {
                // Only `B_BE_SET_BDRAM_BOUND` (BIT(16)) self-clears; preserve `B_BE_RXDMA_ALIGN64B_EN` (BIT(6)).
                if (value & B_BE_SET_BDRAM_BOUND) != 0 {
                    write_bar32(
                        &mut guard.bar,
                        R_BE_HAXI_INIT_CFG1,
                        value & !B_BE_SET_BDRAM_BOUND,
                    );
                }
            }
            R_AX_SS_CTRL if (width == 1 || width == 4) && (value & B_AX_SS_EN) != 0 => {
                let cur = read_bar32(&guard.bar, R_AX_SS_CTRL);
                write_bar32(&mut guard.bar, R_AX_SS_CTRL, cur | B_AX_SS_INIT_DONE_1);
            }
            R_AX_ADDR_CAM_CTRL if width == 4 && (value & B_AX_ADDR_CAM_CLR) != 0 => {
                write_bar32(
                    &mut guard.bar,
                    R_AX_ADDR_CAM_CTRL,
                    value & !B_AX_ADDR_CAM_CLR,
                );
            }
            R_AX_RESPBA_CAM_CTRL if width == 4 && (value & B_AX_BACAM_RST_MASK) != 0 => {
                write_bar32(
                    &mut guard.bar,
                    R_AX_RESPBA_CAM_CTRL,
                    value & !B_AX_BACAM_RST_MASK,
                );
            }
            R_AX_DMAC_FUNC_EN if width == 4 => {
                write_bar32(
                    &mut guard.bar,
                    R_AX_WDE_INI_STATUS,
                    if (value & (1 << 26)) != 0 {
                        WDE_MGN_INI_RDY
                    } else {
                        0
                    },
                );
                write_bar32(
                    &mut guard.bar,
                    R_AX_PLE_INI_STATUS,
                    if (value & (1 << 23)) != 0 {
                        PLE_MGN_INI_RDY
                    } else {
                        0
                    },
                );
            }
            R_AX_PLATFORM_ENABLE if width == 1 || width == 4 => {
                let plat = read_bar32(&guard.bar, R_AX_PLATFORM_ENABLE);
                let wcpu_en = (plat as u8 & B_AX_WCPU_EN) != 0;
                let fw_ctrl = read_bar32(&guard.bar, R_AX_WCPU_FW_CTRL);
                if is_be {
                    let hold = (plat & B_BE_HOLD_AFTER_RESET) != 0;
                    if wcpu_en
                        && !hold
                        && (fw_ctrl & B_BE_WLANCPU_FWDL_EN) != 0
                        && (fw_ctrl & B_BE_H2C_PATH_RDY) == 0
                    {
                        write_bar32(
                            &mut guard.bar,
                            R_AX_WCPU_FW_CTRL,
                            fw_ctrl | B_BE_H2C_PATH_RDY,
                        );
                    }
                } else {
                    let cpu_clk_en =
                        (read_bar32(&guard.bar, R_AX_SYS_CLK_CTRL) & B_AX_CPU_CLK_EN) != 0;
                    if wcpu_en
                        && cpu_clk_en
                        && (fw_ctrl & B_AX_WCPU_FWDL_EN) != 0
                        && (fw_ctrl & B_AX_H2C_PATH_RDY) == 0
                    {
                        write_bar32(
                            &mut guard.bar,
                            R_AX_WCPU_FW_CTRL,
                            fw_ctrl | B_AX_H2C_PATH_RDY,
                        );
                    }
                }
            }
            // AX V0/V1 (`0x1058`/`0x1078`) and BE (`0xB100`/`0xB120`) data/mgmt TXBD doorbells
            R_AX_ACH0_TXBD_IDX | R_AX_CH8_TXBD_IDX | 0xB100 | 0xB120
                if width == 2 || width == 4 =>
            {
                let host_idx = value & 0x0FFF;
                write_bar32(&mut guard.bar, offset, (host_idx << 16) | host_idx);
            }
            // AX V0/V1 (`0x1080`) and BE (`0xB130`) CH12 firmware/H2C TXBD doorbell
            R_AX_CH12_TXBD_IDX | 0xB130 if width == 2 || width == 4 => {
                let host_idx = value & 0x0FFF;
                write_bar32(&mut guard.bar, offset, (host_idx << 16) | host_idx);
                let fw_ctrl = read_bar32(&guard.bar, R_AX_WCPU_FW_CTRL);
                if is_be {
                    if (fw_ctrl & B_BE_WLANCPU_FWDL_EN) != 0 {
                        if (fw_ctrl & B_BE_DLFW_PATH_RDY) == 0 {
                            write_bar32(
                                &mut guard.bar,
                                R_AX_WCPU_FW_CTRL,
                                fw_ctrl | B_BE_DLFW_PATH_RDY,
                            );
                        } else if (fw_ctrl & B_BE_WCPU_FWDL_STATUS_MASK) == 0 {
                            let fwdl_rdy = (fw_ctrl & !B_BE_WCPU_FWDL_STATUS_MASK)
                                | ((BE_FWDL_STATUS_FWDL_RDY as u32) << B_BE_WCPU_FWDL_STATUS_SHIFT);
                            write_bar32(&mut guard.bar, R_AX_WCPU_FW_CTRL, fwdl_rdy);
                        }
                    }
                } else if (fw_ctrl & B_AX_WCPU_FWDL_EN) != 0 {
                    if (fw_ctrl & B_AX_FWDL_PATH_RDY) == 0 {
                        write_bar32(
                            &mut guard.bar,
                            R_AX_WCPU_FW_CTRL,
                            fw_ctrl | B_AX_FWDL_PATH_RDY,
                        );
                    } else if (fw_ctrl & B_AX_WCPU_FWDL_STS_MASK) == 0 {
                        let fwdl_rdy = (fw_ctrl & !B_AX_WCPU_FWDL_STS_MASK)
                            | ((RTW89_FWDL_WCPU_FWDL_RDY as u32) << B_AX_WCPU_FWDL_STS_SHIFT);
                        write_bar32(&mut guard.bar, R_AX_WCPU_FW_CTRL, fwdl_rdy);
                    }
                }
            }
            _ => {}
        }
    }
}

impl RegProxyTransport for MockRegProxyTransport {
    fn device_info(&self) -> Result<RegProxyDeviceInfo> {
        let _guard = self.lock_connected()?;
        Ok(self.info)
    }

    fn read8(&self, offset: u32) -> Result<u8> {
        Ok(self.read_mock_reg(offset, 1)? as u8)
    }

    fn read16(&self, offset: u32) -> Result<u16> {
        Ok(self.read_mock_reg(offset, 2)? as u16)
    }

    fn read32(&self, offset: u32) -> Result<u32> {
        self.read_mock_reg(offset, 4)
    }

    fn write8(&self, offset: u32, value: u8) -> Result<()> {
        self.write_mock_reg(offset, 1, value as u32)
    }

    fn write16(&self, offset: u32, value: u16) -> Result<()> {
        self.write_mock_reg(offset, 2, value as u32)
    }

    fn write32(&self, offset: u32, value: u32) -> Result<()> {
        self.write_mock_reg(offset, 4, value)
    }

    fn alloc_dma(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation> {
        let size_usize = size as usize;
        if size == 0 || size_usize > REGPROXY_MAX_DMA_SIZE {
            return Err(PcieRadioError::Dma(format!(
                "invalid DMA allocation size {size} (must be 1..={REGPROXY_MAX_DMA_SIZE})"
            )));
        }
        let align = alignment.max(1);
        if !align.is_power_of_two() || align > 64 * 1024 {
            return Err(PcieRadioError::Dma(format!(
                "invalid DMA alignment {alignment} (must be power of two <= 65536)"
            )));
        }

        let mut guard = self.lock_connected()?;
        if guard.dma_buffers.len() >= self.info.max_dma_buffers as usize {
            return Err(PcieRadioError::Dma(format!(
                "DMA buffer pool exhausted (max {})",
                self.info.max_dma_buffers
            )));
        }

        let align_u64 = align as u64;
        let aligned_addr = (guard.next_dma_addr + align_u64 - 1) & !(align_u64 - 1);
        let next_addr = aligned_addr
            .saturating_add(size as u64)
            .saturating_add(4096);
        guard.next_dma_addr = (next_addr + 4095) & !4095;

        let handle = guard.next_handle;
        guard.next_handle = guard.next_handle.wrapping_add(1).max(1);

        guard.dma_buffers.insert(
            handle,
            MockDmaBuffer {
                device_addr: aligned_addr,
                data: vec![0u8; size_usize],
            },
        );

        Ok(DmaAllocation {
            handle,
            size,
            device_addr: aligned_addr,
            flags,
        })
    }

    fn free_dma(&self, handle: u32) -> Result<()> {
        let mut guard = self.lock_connected()?;
        if guard.dma_buffers.remove(&handle).is_none() {
            return Err(PcieRadioError::Dma(format!(
                "unknown DMA buffer handle {handle}"
            )));
        }
        Ok(())
    }

    fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize> {
        let guard = self.lock_connected()?;
        let entry = guard
            .dma_buffers
            .get(&handle)
            .ok_or_else(|| PcieRadioError::Dma(format!("unknown DMA buffer handle {handle}")))?;
        let (off, end) = Self::check_dma_bounds(entry.data.len(), offset, buf.len(), "read")?;
        buf.copy_from_slice(&entry.data[off..end]);
        Ok(buf.len())
    }

    fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
        let mut guard = self.lock_connected()?;
        let entry = guard
            .dma_buffers
            .get_mut(&handle)
            .ok_or_else(|| PcieRadioError::Dma(format!("unknown DMA buffer handle {handle}")))?;
        let (off, end) = Self::check_dma_bounds(entry.data.len(), offset, data.len(), "write")?;
        entry.data[off..end].copy_from_slice(data);
        Ok(data.len())
    }

    fn reset_dma(&self) -> Result<()> {
        self.reset_dma_calls.fetch_add(1, Ordering::AcqRel);
        let mut guard = self.lock_connected()?;
        guard.dma_buffers.clear();
        guard.pending_isr = 0;
        Ok(())
    }

    fn wait_irq(&self, _timeout_ms: u32, mask: u32) -> Result<IrqStatus> {
        let mut guard = self.lock_connected()?;
        let matched = guard.pending_isr & mask;
        if matched != 0 {
            guard.pending_isr &= !matched;
            Ok(IrqStatus {
                status: REGPROXY_IRQ_SIGNALED,
                isr_value: matched,
                timestamp_us: guard.irq_timestamp_us,
            })
        } else {
            Ok(IrqStatus {
                status: REGPROXY_IRQ_TIMEOUT,
                isr_value: 0,
                timestamp_us: guard.irq_timestamp_us,
            })
        }
    }

    fn batch_reg(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        if (self.info.flags & REGPROXY_FLAG_BATCH_IOCTL) == 0 {
            return execute_batch_fallback(self, ops);
        }
        let bar_index = self.info.bar_index as u32;
        let bar_length = self.info.bar_length;

        for chunk in ops.chunks_mut(REGPROXY_MAX_BATCH_OPS) {
            // Atomic fail-closed validation before any op mutates BAR state.
            validate_batch_ops(bar_index, bar_length, chunk)?;
            let mut guard = self.lock_connected()?;
            for op in chunk.iter_mut() {
                match op.op {
                    REGPROXY_BATCH_OP_READ => {
                        op.value = Self::read_mock_bar_locked(&guard, op.offset, op.width);
                    }
                    REGPROXY_BATCH_OP_WRITE => {
                        Self::apply_write_locked(
                            &mut guard,
                            self.is_be_chip(),
                            op.offset,
                            op.width,
                            op.value,
                        );
                    }
                    REGPROXY_BATCH_OP_MASK_WRITE => {
                        let cur = Self::read_mock_bar_locked(&guard, op.offset, op.width);
                        let next = (cur & !op.mask) | (op.value & op.mask);
                        Self::apply_write_locked(
                            &mut guard,
                            self.is_be_chip(),
                            op.offset,
                            op.width,
                            next,
                        );
                    }
                    REGPROXY_BATCH_OP_DELAY_US => {}
                    _ => unreachable!("validated above"),
                }
            }
        }
        Ok(())
    }

    fn is_mock(&self) -> bool {
        true
    }

    fn device_path(&self) -> &str {
        &self.device_path
    }
}
