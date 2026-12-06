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
use crate::device::{PcieChipset, PcieDeviceInfo};
use crate::error::{PcieRadioError, Result};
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
                    op.value = match op.width {
                        1 => transport.read8(op.offset)? as u32,
                        2 => transport.read16(op.offset)? as u32,
                        4 => transport.read32(op.offset)?,
                        _ => unreachable!("validated above"),
                    };
                }
                REGPROXY_BATCH_OP_WRITE => match op.width {
                    1 => transport.write8(op.offset, (op.value & 0xFF) as u8)?,
                    2 => transport.write16(op.offset, (op.value & 0xFFFF) as u16)?,
                    4 => transport.write32(op.offset, op.value)?,
                    _ => unreachable!("validated above"),
                },
                REGPROXY_BATCH_OP_MASK_WRITE => match op.width {
                    1 => {
                        let cur = transport.read8(op.offset)? as u32;
                        let next = (cur & !op.mask) | (op.value & op.mask);
                        transport.write8(op.offset, (next & 0xFF) as u8)?;
                    }
                    2 => {
                        let cur = transport.read16(op.offset)? as u32;
                        let next = (cur & !op.mask) | (op.value & op.mask);
                        transport.write16(op.offset, (next & 0xFFFF) as u16)?;
                    }
                    4 => {
                        let cur = transport.read32(op.offset)?;
                        let next = (cur & !op.mask) | (op.value & op.mask);
                        transport.write32(op.offset, next)?;
                    }
                    _ => unreachable!("validated above"),
                },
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

impl<T: RegProxyTransport + ?Sized> RegProxyTransport for Arc<T> {
    fn device_info(&self) -> Result<RegProxyDeviceInfo> {
        (**self).device_info()
    }

    fn read8(&self, offset: u32) -> Result<u8> {
        (**self).read8(offset)
    }

    fn read16(&self, offset: u32) -> Result<u16> {
        (**self).read16(offset)
    }

    fn read32(&self, offset: u32) -> Result<u32> {
        (**self).read32(offset)
    }

    fn write8(&self, offset: u32, value: u8) -> Result<()> {
        (**self).write8(offset, value)
    }

    fn write16(&self, offset: u32, value: u16) -> Result<()> {
        (**self).write16(offset, value)
    }

    fn write32(&self, offset: u32, value: u32) -> Result<()> {
        (**self).write32(offset, value)
    }

    fn alloc_dma(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation> {
        (**self).alloc_dma(size, alignment, flags)
    }

    fn free_dma(&self, handle: u32) -> Result<()> {
        (**self).free_dma(handle)
    }

    fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize> {
        (**self).read_dma(handle, offset, buf)
    }

    fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
        (**self).write_dma(handle, offset, data)
    }

    fn reset_dma(&self) -> Result<()> {
        (**self).reset_dma()
    }

    fn wait_irq(&self, timeout_ms: u32, mask: u32) -> Result<IrqStatus> {
        (**self).wait_irq(timeout_ms, mask)
    }

    fn batch_reg(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
        (**self).batch_reg(ops)
    }

    fn is_mock(&self) -> bool {
        (**self).is_mock()
    }

    fn device_path(&self) -> &str {
        (**self).device_path()
    }
}

impl RegProxyTransport for Box<dyn RegProxyTransport> {
    fn device_info(&self) -> Result<RegProxyDeviceInfo> {
        (**self).device_info()
    }

    fn read8(&self, offset: u32) -> Result<u8> {
        (**self).read8(offset)
    }

    fn read16(&self, offset: u32) -> Result<u16> {
        (**self).read16(offset)
    }

    fn read32(&self, offset: u32) -> Result<u32> {
        (**self).read32(offset)
    }

    fn write8(&self, offset: u32, value: u8) -> Result<()> {
        (**self).write8(offset, value)
    }

    fn write16(&self, offset: u32, value: u16) -> Result<()> {
        (**self).write16(offset, value)
    }

    fn write32(&self, offset: u32, value: u32) -> Result<()> {
        (**self).write32(offset, value)
    }

    fn alloc_dma(&self, size: u32, alignment: u32, flags: u32) -> Result<DmaAllocation> {
        (**self).alloc_dma(size, alignment, flags)
    }

    fn free_dma(&self, handle: u32) -> Result<()> {
        (**self).free_dma(handle)
    }

    fn read_dma(&self, handle: u32, offset: u32, buf: &mut [u8]) -> Result<usize> {
        (**self).read_dma(handle, offset, buf)
    }

    fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
        (**self).write_dma(handle, offset, data)
    }

    fn reset_dma(&self) -> Result<()> {
        (**self).reset_dma()
    }

    fn wait_irq(&self, timeout_ms: u32, mask: u32) -> Result<IrqStatus> {
        (**self).wait_irq(timeout_ms, mask)
    }

    fn batch_reg(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
        (**self).batch_reg(ops)
    }

    fn is_mock(&self) -> bool {
        (**self).is_mock()
    }

    fn device_path(&self) -> &str {
        (**self).device_path()
    }
}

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
    bar: Vec<u8>,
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
    /// the default 64 KiB BAR length ([`DEFAULT_MOCK_BAR_LENGTH`]).
    pub fn new_for_chipset(chipset: PcieChipset) -> Self {
        Self::new_for_chipset_with_bar_len(chipset, DEFAULT_MOCK_BAR_LENGTH)
    }

    /// Creates a new [`MockRegProxyTransport`] simulating `chipset` with an explicit BAR length
    /// (e.g., `0x40000` = 256 KiB to exercise RTL8852CE BB/RF registers above `0x10000`).
    pub fn new_for_chipset_with_bar_len(chipset: PcieChipset, bar_length: usize) -> Self {
        let (vendor_id, device_id) = chipset.default_pci_id();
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
            flags: REGPROXY_FLAG_BAR_MAPPED
                | REGPROXY_FLAG_DMA_CAPABLE
                | REGPROXY_FLAG_IRQ_SUPPORTED
                | REGPROXY_FLAG_DMA_KILLSWITCH
                | REGPROXY_FLAG_DMA_64BIT
                | REGPROXY_FLAG_BATCH_IOCTL,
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
        Self {
            info,
            device_path,
            state: Mutex::new(MockState {
                bar: vec![0u8; bar_len],
                dma_buffers: BTreeMap::new(),
                next_handle: 1,
                next_dma_addr: 0x0000_0001_0000_0000,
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
        let guard = self.state.lock().expect("mock lock");
        let off = offset as usize;
        guard.bar.get(off).copied().unwrap_or(0)
    }

    /// Reads a 16-bit BAR register directly for test assertions.
    pub fn peek_reg16(&self, offset: u32) -> u16 {
        let guard = self.state.lock().expect("mock lock");
        let off = offset as usize;
        if off + 2 > guard.bar.len() {
            return 0;
        }
        u16::from_le_bytes([guard.bar[off], guard.bar[off + 1]])
    }

    /// Reads a 32-bit BAR register directly for test assertions.
    pub fn peek_reg32(&self, offset: u32) -> u32 {
        let guard = self.state.lock().expect("mock lock");
        let off = offset as usize;
        if off + 4 > guard.bar.len() {
            return 0;
        }
        u32::from_le_bytes([
            guard.bar[off],
            guard.bar[off + 1],
            guard.bar[off + 2],
            guard.bar[off + 3],
        ])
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

    /// Emulates real RTL8852CE hardware self-clearing / handshake status transitions
    /// (power-on, XTAL-SI poll, BDRAM reset, WCPU FWDL path & init ready, CH12 hw_idx)
    /// so `Rtw89PcieDriver` runs the exact same hardware polling loops in `--mock` and CI.
    fn emulate_hw_write(guard: &mut MockState, offset: u32, width: u32, value: u32) {
        let write_bar32 = |bar: &mut [u8], reg: u32, val: u32| {
            let off = reg as usize;
            if off + 4 <= bar.len() {
                bar[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
        };
        let read_bar32 = |bar: &[u8], reg: u32| -> u32 {
            let off = reg as usize;
            if off + 4 <= bar.len() {
                u32::from_le_bytes([bar[off], bar[off + 1], bar[off + 2], bar[off + 3]])
            } else {
                0
            }
        };

        match offset {
            rtw8852c_regs::R_AX_SYS_PW_CTRL if width == 4 => {
                if (value & rtw8852c_regs::B_AX_EN_WLON) != 0 {
                    guard.hw_powered_on = true;
                }
                let updated =
                    (value | rtw8852c_regs::B_AX_RDY_SYSPWR) & !rtw8852c_regs::B_AX_APFN_ONMAC;
                write_bar32(&mut guard.bar, rtw8852c_regs::R_AX_SYS_PW_CTRL, updated);
            }
            rtw8852c_regs::R_AX_WLAN_XTAL_SI_CTRL if width == 4 => {
                let cleared = value & !rtw8852c_regs::B_AX_WL_XTAL_SI_CMD_POLL;
                write_bar32(
                    &mut guard.bar,
                    rtw8852c_regs::R_AX_WLAN_XTAL_SI_CTRL,
                    cleared,
                );
            }
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1 if width == 4 && guard.hw_powered_on => {
                if (value & rtw8852c_regs::B_AX_RST_BDRAM) != 0 {
                    let cleared = value & !rtw8852c_regs::B_AX_RST_BDRAM;
                    write_bar32(&mut guard.bar, rtw8852c_regs::R_AX_HAXI_INIT_CFG1, cleared);
                }
            }
            rtw8852c_regs::R_AX_SS_CTRL if width == 1 || width == 4 => {
                if (value & rtw8852c_regs::B_AX_SS_EN) != 0 {
                    let cur = read_bar32(&guard.bar, rtw8852c_regs::R_AX_SS_CTRL);
                    write_bar32(
                        &mut guard.bar,
                        rtw8852c_regs::R_AX_SS_CTRL,
                        cur | rtw8852c_regs::B_AX_SS_INIT_DONE_1,
                    );
                }
            }
            rtw8852c_regs::R_AX_ADDR_CAM_CTRL if width == 4 => {
                if (value & rtw8852c_regs::B_AX_ADDR_CAM_CLR) != 0 {
                    write_bar32(
                        &mut guard.bar,
                        rtw8852c_regs::R_AX_ADDR_CAM_CTRL,
                        value & !rtw8852c_regs::B_AX_ADDR_CAM_CLR,
                    );
                }
            }
            rtw8852c_regs::R_AX_RESPBA_CAM_CTRL if width == 4 => {
                if (value & rtw8852c_regs::B_AX_BACAM_RST_MASK) != 0 {
                    write_bar32(
                        &mut guard.bar,
                        rtw8852c_regs::R_AX_RESPBA_CAM_CTRL,
                        value & !rtw8852c_regs::B_AX_BACAM_RST_MASK,
                    );
                }
            }
            rtw8852c_regs::R_AX_DMAC_FUNC_EN if width == 4 => {
                let wde_en = (value & (1 << 26)) != 0;
                let ple_en = (value & (1 << 23)) != 0;
                write_bar32(
                    &mut guard.bar,
                    rtw8852c_regs::R_AX_WDE_INI_STATUS,
                    if wde_en {
                        rtw8852c_regs::WDE_MGN_INI_RDY
                    } else {
                        0
                    },
                );
                write_bar32(
                    &mut guard.bar,
                    rtw8852c_regs::R_AX_PLE_INI_STATUS,
                    if ple_en {
                        rtw8852c_regs::PLE_MGN_INI_RDY
                    } else {
                        0
                    },
                );
            }
            rtw8852c_regs::R_AX_PLATFORM_ENABLE if width == 1 || width == 4 => {
                // Real RTL8852CE WCPU ROM only boots and asserts `B_AX_H2C_PATH_RDY` when
                // `B_AX_CPU_CLK_EN` (`0x0008`), `B_AX_WCPU_FWDL_EN` (`0x01E0`), and
                // `B_AX_WCPU_EN` (`0x0088`) are ALL enabled in proper order.
                let wcpu_en = (value as u8 & rtw8852c_regs::B_AX_WCPU_EN) != 0;
                let cpu_clk_en = (read_bar32(&guard.bar, rtw8852c_regs::R_AX_SYS_CLK_CTRL)
                    & rtw8852c_regs::B_AX_CPU_CLK_EN)
                    != 0;
                let fw_ctrl = read_bar32(&guard.bar, rtw8852c_regs::R_AX_WCPU_FW_CTRL);
                if wcpu_en
                    && cpu_clk_en
                    && (fw_ctrl & rtw8852c_regs::B_AX_WCPU_FWDL_EN) != 0
                    && (fw_ctrl & rtw8852c_regs::B_AX_H2C_PATH_RDY) == 0
                {
                    write_bar32(
                        &mut guard.bar,
                        rtw8852c_regs::R_AX_WCPU_FW_CTRL,
                        fw_ctrl | rtw8852c_regs::B_AX_H2C_PATH_RDY,
                    );
                }
            }
            rtw8852c_regs::R_AX_ACH0_TXBD_IDX | rtw8852c_regs::R_AX_CH8_TXBD_IDX
                if width == 2 || width == 4 =>
            {
                // Emulate HAXI PCIe DMA fetching the submitted TXBD/WD page into WDE SRAM
                // (advancing upper-16 hw_idx to match host_idx while WP payload slots stay
                // in-flight until released via RPQ). Tests can still inject arbitrary stalled
                // hw_idx values via `poke_reg32`, which bypasses `emulate_hw_write`.
                let host_idx = value & 0x0FFF;
                let synced = (host_idx << 16) | host_idx;
                write_bar32(&mut guard.bar, offset, synced);
            }
            rtw8852c_regs::R_AX_CH12_TXBD_IDX if width == 2 || width == 4 => {
                let host_idx = value & 0x0FFF;
                let synced = (host_idx << 16) | host_idx;
                write_bar32(&mut guard.bar, rtw8852c_regs::R_AX_CH12_TXBD_IDX, synced);

                let fw_ctrl = read_bar32(&guard.bar, rtw8852c_regs::R_AX_WCPU_FW_CTRL);
                if (fw_ctrl & rtw8852c_regs::B_AX_WCPU_FWDL_EN) != 0 {
                    if (fw_ctrl & rtw8852c_regs::B_AX_FWDL_PATH_RDY) == 0 {
                        write_bar32(
                            &mut guard.bar,
                            rtw8852c_regs::R_AX_WCPU_FW_CTRL,
                            fw_ctrl | rtw8852c_regs::B_AX_FWDL_PATH_RDY,
                        );
                    } else if (fw_ctrl & rtw8852c_regs::B_AX_WCPU_FWDL_STS_MASK) == 0 {
                        // Mirror real RTL8852CE silicon: transition through `sts = 6`
                        // (`RTW89_FWDL_WCPU_FWDL_RDY`, FreeRTOS booting) before `sts = 7`
                        // (`RTW89_FWDL_WCPU_FW_INIT_RDY`) on the subsequent status poll.
                        let fwdl_rdy = (fw_ctrl & !rtw8852c_regs::B_AX_WCPU_FWDL_STS_MASK)
                            | ((rtw8852c_regs::RTW89_FWDL_WCPU_FWDL_RDY as u32)
                                << rtw8852c_regs::B_AX_WCPU_FWDL_STS_SHIFT);
                        write_bar32(&mut guard.bar, rtw8852c_regs::R_AX_WCPU_FW_CTRL, fwdl_rdy);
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
        validate_bar_access(self.info.bar_index as u32, self.info.bar_length, offset, 1)?;
        let guard = self.lock_connected()?;
        Ok(guard.bar[offset as usize])
    }

    fn read16(&self, offset: u32) -> Result<u16> {
        validate_bar_access(self.info.bar_index as u32, self.info.bar_length, offset, 2)?;
        let guard = self.lock_connected()?;
        let off = offset as usize;
        Ok(u16::from_le_bytes([guard.bar[off], guard.bar[off + 1]]))
    }

    fn read32(&self, offset: u32) -> Result<u32> {
        validate_bar_access(self.info.bar_index as u32, self.info.bar_length, offset, 4)?;
        let mut guard = self.lock_connected()?;
        let off = offset as usize;
        let val = u32::from_le_bytes([
            guard.bar[off],
            guard.bar[off + 1],
            guard.bar[off + 2],
            guard.bar[off + 3],
        ]);
        if offset == rtw8852c_regs::R_AX_WCPU_FW_CTRL {
            let sts = ((val & rtw8852c_regs::B_AX_WCPU_FWDL_STS_MASK)
                >> rtw8852c_regs::B_AX_WCPU_FWDL_STS_SHIFT) as u8;
            if sts == rtw8852c_regs::RTW89_FWDL_WCPU_FWDL_RDY {
                let init_rdy = (val & !rtw8852c_regs::B_AX_WCPU_FWDL_STS_MASK)
                    | ((rtw8852c_regs::RTW89_FWDL_WCPU_FW_INIT_RDY as u32)
                        << rtw8852c_regs::B_AX_WCPU_FWDL_STS_SHIFT);
                guard.bar[off..off + 4].copy_from_slice(&init_rdy.to_le_bytes());
            }
        }
        Ok(val)
    }

    fn write8(&self, offset: u32, value: u8) -> Result<()> {
        validate_bar_access(self.info.bar_index as u32, self.info.bar_length, offset, 1)?;
        let mut guard = self.lock_connected()?;
        guard.bar[offset as usize] = value;
        guard.write_log.push(RegisterWriteEvent {
            offset,
            width: 1,
            value: value as u32,
        });
        Self::emulate_hw_write(&mut guard, offset, 1, value as u32);
        Ok(())
    }

    fn write16(&self, offset: u32, value: u16) -> Result<()> {
        validate_bar_access(self.info.bar_index as u32, self.info.bar_length, offset, 2)?;
        let mut guard = self.lock_connected()?;
        let off = offset as usize;
        guard.bar[off..off + 2].copy_from_slice(&value.to_le_bytes());
        guard.write_log.push(RegisterWriteEvent {
            offset,
            width: 2,
            value: value as u32,
        });
        Self::emulate_hw_write(&mut guard, offset, 2, value as u32);
        Ok(())
    }

    fn write32(&self, offset: u32, value: u32) -> Result<()> {
        validate_bar_access(self.info.bar_index as u32, self.info.bar_length, offset, 4)?;
        let mut guard = self.lock_connected()?;
        let off = offset as usize;
        guard.bar[off..off + 4].copy_from_slice(&value.to_le_bytes());
        guard.write_log.push(RegisterWriteEvent {
            offset,
            width: 4,
            value,
        });
        Self::emulate_hw_write(&mut guard, offset, 4, value);
        Ok(())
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
        let off = offset as usize;
        let end = off
            .checked_add(buf.len())
            .ok_or_else(|| PcieRadioError::Dma("DMA read offset overflow".to_string()))?;
        if end > entry.data.len() {
            return Err(PcieRadioError::Dma(format!(
                "DMA read [{off}..{end}) exceeds buffer length {}",
                entry.data.len()
            )));
        }
        buf.copy_from_slice(&entry.data[off..end]);
        Ok(buf.len())
    }

    fn write_dma(&self, handle: u32, offset: u32, data: &[u8]) -> Result<usize> {
        let mut guard = self.lock_connected()?;
        let entry = guard
            .dma_buffers
            .get_mut(&handle)
            .ok_or_else(|| PcieRadioError::Dma(format!("unknown DMA buffer handle {handle}")))?;
        let off = offset as usize;
        let end = off
            .checked_add(data.len())
            .ok_or_else(|| PcieRadioError::Dma("DMA write offset overflow".to_string()))?;
        if end > entry.data.len() {
            return Err(PcieRadioError::Dma(format!(
                "DMA write [{off}..{end}) exceeds buffer length {}",
                entry.data.len()
            )));
        }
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
                let off = op.offset as usize;
                match op.op {
                    REGPROXY_BATCH_OP_READ => {
                        op.value = match op.width {
                            1 => guard.bar[off] as u32,
                            2 => u16::from_le_bytes([guard.bar[off], guard.bar[off + 1]]) as u32,
                            4 => u32::from_le_bytes([
                                guard.bar[off],
                                guard.bar[off + 1],
                                guard.bar[off + 2],
                                guard.bar[off + 3],
                            ]),
                            _ => unreachable!("validated above"),
                        };
                    }
                    REGPROXY_BATCH_OP_WRITE => {
                        match op.width {
                            1 => guard.bar[off] = (op.value & 0xFF) as u8,
                            2 => guard.bar[off..off + 2]
                                .copy_from_slice(&((op.value & 0xFFFF) as u16).to_le_bytes()),
                            4 => guard.bar[off..off + 4].copy_from_slice(&op.value.to_le_bytes()),
                            _ => unreachable!("validated above"),
                        }
                        guard.write_log.push(RegisterWriteEvent {
                            offset: op.offset,
                            width: op.width as u32,
                            value: op.value,
                        });
                        Self::emulate_hw_write(&mut guard, op.offset, op.width as u32, op.value);
                    }
                    REGPROXY_BATCH_OP_MASK_WRITE => {
                        let cur = match op.width {
                            1 => guard.bar[off] as u32,
                            2 => u16::from_le_bytes([guard.bar[off], guard.bar[off + 1]]) as u32,
                            4 => u32::from_le_bytes([
                                guard.bar[off],
                                guard.bar[off + 1],
                                guard.bar[off + 2],
                                guard.bar[off + 3],
                            ]),
                            _ => unreachable!("validated above"),
                        };
                        let next = (cur & !op.mask) | (op.value & op.mask);
                        match op.width {
                            1 => guard.bar[off] = (next & 0xFF) as u8,
                            2 => guard.bar[off..off + 2]
                                .copy_from_slice(&((next & 0xFFFF) as u16).to_le_bytes()),
                            4 => guard.bar[off..off + 4].copy_from_slice(&next.to_le_bytes()),
                            _ => unreachable!("validated above"),
                        }
                        guard.write_log.push(RegisterWriteEvent {
                            offset: op.offset,
                            width: op.width as u32,
                            value: next,
                        });
                        Self::emulate_hw_write(&mut guard, op.offset, op.width as u32, next);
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
