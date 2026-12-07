//! Hardware-accurate BSD-2-Clause/ISC-verified Realtek RTL8821AE (`10EC:8821`) PCIe MMIO
//! register map and eFuse layout constants.
//!
//! Register offsets and bitmasks follow the permissive FreeBSD `rtwn` driver family
//! (`r92c_reg.h`, `r88e_reg.h`, `r12a_reg.h`, `r21a_reg.h`, `r92ce_reg.h`, `r12a_rom_image.h`)
//! and the PCIe RTL8821AE logical eFuse map (`0x00D0` MAC address, `0x00D6` PCI VID).

/// Default PCIe BAR2 MMIO aperture length on Realtek RTL8821AE (16 KiB).
pub const RTL8821AE_BAR2_LEN: usize = 0x4000;

// =============================================================================
// System Configuration & Power / Clock Control (0x0000..0x00FF)
// =============================================================================

/// System isolation control register (16-bit).
pub const REG_SYS_ISO_CTRL: u32 = 0x0000;

/// System function enable register (16-bit).
pub const REG_SYS_FUNC_EN: u32 = 0x0002;
/// Baseband reset bar (1 = out of reset).
pub const SYS_FUNC_EN_BBRSTB: u16 = 0x0001;
/// Baseband global reset bar.
pub const SYS_FUNC_EN_BB_GLB_RST: u16 = 0x0002;
/// PCIe analog block enable.
pub const SYS_FUNC_EN_PCIEA: u16 = 0x0040;
/// PCIe PLL enable.
pub const SYS_FUNC_EN_PPLL: u16 = 0x0080;
/// PCIe digital block enable.
pub const SYS_FUNC_EN_PCIED: u16 = 0x0100;
/// 8051 MCU CPU enable.
pub const SYS_FUNC_EN_CPUEN: u16 = 0x0400;
/// EEPROM/eFuse loader enable.
pub const SYS_FUNC_EN_ELDR: u16 = 0x1000;

/// Auto power-save / power FSM control register (32-bit).
pub const REG_APS_FSMCO: u32 = 0x0004;
/// Auto power FSM enable MAC on.
pub const APS_FSMCO_APFM_ONMAC: u32 = 0x0000_0100;
/// Auto power FSM turn off MAC.
pub const APS_FSMCO_APFM_OFF: u32 = 0x0000_0200;
/// Host suspend / power-ready status bit.
pub const APS_FSMCO_SUS_HOST: u32 = 0x0002_0000;

/// System clock control register (16-bit).
pub const REG_SYS_CLKR: u32 = 0x0008;
/// Analog 8 MHz clock enable (required for eFuse read).
pub const SYS_CLKR_ANA8M: u16 = 0x0002;
/// eFuse / EEPROM loader clock enable.
pub const SYS_CLKR_LOADER_EN: u16 = 0x0020;

/// eFuse control register (32-bit).
///
/// **Safety invariant**: Bit 31 (`EFUSE_CTRL_VALID`) MUST be `0` when writing this register
/// to request a read; writing `1` to bit 31 initiates a permanent eFuse write/program cycle
/// and is strictly forbidden in JustDrop.
pub const REG_EFUSE_CTRL: u32 = 0x0030;
/// eFuse read data byte mask (bits `[7:0]`).
pub const EFUSE_CTRL_DATA_MASK: u32 = 0x0000_00FF;
/// eFuse physical byte address mask (bits `[17:8]`, 10-bit address space 0..1023).
pub const EFUSE_CTRL_ADDR_MASK: u32 = 0x0003_FF00;
/// eFuse physical byte address bit shift.
pub const EFUSE_CTRL_ADDR_SHIFT: u32 = 8;
/// Read-complete status flag (bit 31): hardware sets this to `1` once a read finishes.
pub const EFUSE_CTRL_VALID: u32 = 0x8000_0000;

/// eFuse test / bank select register (32-bit).
pub const REG_EFUSE_TEST: u32 = 0x0034;

/// 8051 MCU firmware download control & status register (32-bit).
pub const REG_MCUFWDL: u32 = 0x0080;
/// Firmware download enable bit.
pub const MCUFWDL_EN: u32 = 0x0000_0001;
/// Firmware ready flag set by 8051 MCU.
pub const MCUFWDL_RDY: u32 = 0x0000_0002;
/// Firmware checksum report status bit.
pub const MCUFWDL_CHKSUM_RPT: u32 = 0x0000_0004;
/// Firmware RAM init ready status bit.
pub const MCUFWDL_WINTINI_RDY: u32 = 0x0000_0040;

/// Primary host interrupt mask register (32-bit).
pub const REG_HIMR0: u32 = 0x00B0;
/// Primary host interrupt status register (32-bit, write-1-to-clear).
pub const REG_HISR0: u32 = 0x00B4;
/// Extended host interrupt mask register (32-bit).
pub const REG_HIMR1: u32 = 0x00B8;
/// Extended host interrupt status register (32-bit, write-1-to-clear).
pub const REG_HISR1: u32 = 0x00BC;

/// eFuse access gate register (8-bit).
pub const REG_EFUSE_ACCESS: u32 = 0x00CF;
/// Disables eFuse access gate.
pub const EFUSE_ACCESS_OFF: u8 = 0x00;
/// Enables eFuse access gate for reading.
pub const EFUSE_ACCESS_ON: u8 = 0x69;

/// System configuration & chip version register (32-bit).
pub const REG_SYS_CFG: u32 = 0x00F0;
/// Chip revision / cut mask (bits `[15:12]`).
pub const SYS_CFG_CHIP_VER_MASK: u32 = 0x0000_F000;
/// Chip revision / cut bit shift.
pub const SYS_CFG_CHIP_VER_SHIFT: u32 = 12;
/// Bluetooth co-existence / combo function strap bit.
pub const SYS_CFG_BT_FUNC: u32 = 0x0001_0000;
/// Foundry vendor bit (1 = UMC, 0 = TSMC).
pub const SYS_CFG_VENDOR_UMC: u32 = 0x0008_0000;

// =============================================================================
// MAC Command, DMA & PCIe Control Registers (0x0100..0x06FF)
// =============================================================================

/// MAC command & DMA engine enable register (16-bit at 4-byte-aligned offset `0x0100`).
pub const REG_CR: u32 = 0x0100;
/// HCI TX DMA enable bit.
pub const CR_HCI_TXDMA_EN: u16 = 0x0001;
/// HCI RX DMA enable bit.
pub const CR_HCI_RXDMA_EN: u16 = 0x0002;
/// MAC TX DMA enable bit.
pub const CR_TXDMA_EN: u16 = 0x0004;
/// MAC RX DMA enable bit.
pub const CR_RXDMA_EN: u16 = 0x0008;
/// MAC protocol engine enable bit.
pub const CR_PROTOCOL_EN: u16 = 0x0010;
/// MAC TX scheduler enable bit.
pub const CR_SCHEDULE_EN: u16 = 0x0020;
/// MAC TX engine enable bit.
pub const CR_MACTXEN: u16 = 0x0040;
/// MAC RX engine enable bit.
pub const CR_MACRXEN: u16 = 0x0080;
/// Combined mask of all MAC/HCI DMA & TX/RX engine bits (`[9:0]`).
pub const CR_DMA_MAC_ALL_MASK: u32 = 0x0000_03FF;

/// PCIe DMA control & queue poll/stop register (32-bit).
///
/// - Bits `[7:0]` (`0x0300`): TX queue polling trigger bits.
/// - Bits `[15:8]` (`0x0301`): DMA queue stop mask (`0xFF` stops all PCIe TX & RX queues).
pub const REG_PCIE_CTRL_REG: u32 = 0x0300;
/// Mask setting all 8 PCIe DMA queue stop bits (`[15:8]`).
pub const PCIE_CTRL_STOP_ALL_QUEUES: u32 = 0x0000_FF00;

/// Interrupt mitigation register (32-bit).
pub const REG_INT_MIG: u32 = 0x0304;
/// Beacon queue 32-bit descriptor ring base address register.
pub const REG_BCNQ_DESA: u32 = 0x0308;
/// High queue 32-bit descriptor ring base address register.
pub const REG_HQ_DESA: u32 = 0x0310;
/// Management queue 32-bit descriptor ring base address register.
pub const REG_MGQ_DESA: u32 = 0x0318;
/// AC_VO queue 32-bit descriptor ring base address register.
pub const REG_VOQ_DESA: u32 = 0x0320;
/// AC_VI queue 32-bit descriptor ring base address register.
pub const REG_VIQ_DESA: u32 = 0x0328;
/// AC_BE queue 32-bit descriptor ring base address register.
pub const REG_BEQ_DESA: u32 = 0x0330;
/// AC_BK queue 32-bit descriptor ring base address register.
pub const REG_BKQ_DESA: u32 = 0x0338;
/// RX queue 32-bit descriptor ring base address register.
pub const REG_RX_DESA: u32 = 0x0340;

/// Receive configuration register (32-bit, controls monitor/promiscuous/FCS filtering).
pub const REG_RCR: u32 = 0x0608;
/// Station MAC address port 0 low 4 bytes (`0x0610..0x0613`, high 2 bytes at `0x0614..0x0615`).
pub const REG_MACID0: u32 = 0x0610;

// =============================================================================
// Logical eFuse Map Constants (RTL8821AE PCIe, 512 bytes)
// =============================================================================

/// Maximum readable physical eFuse length on RTL8821AE (bytes).
pub const EFUSE_MAX_PHYSICAL_LEN: usize = 512;
/// Decoded logical eFuse map size on RTL8821AE (bytes).
pub const EFUSE_LOGICAL_MAP_LEN: usize = 512;

/// Logical eFuse offset: regulatory channel plan byte.
pub const EFUSE_OFF_CHANNEL_PLAN: usize = 0x00B8;
/// Logical eFuse offset: crystal oscillator calibration byte (`[5:0]`, default `0x20`).
pub const EFUSE_OFF_CRYSTAL_CAP: usize = 0x00B9;
/// Logical eFuse offset: thermal meter reference value.
pub const EFUSE_OFF_THERMAL_METER: usize = 0x00BA;
/// Logical eFuse offset: external PA flags (2.4 GHz / 5 GHz).
pub const EFUSE_OFF_PA_TYPE: usize = 0x00BC;
/// Logical eFuse offset: external 2.4 GHz LNA flags.
pub const EFUSE_OFF_LNA_TYPE_2G: usize = 0x00BD;
/// Logical eFuse offset: external 5 GHz LNA flags.
pub const EFUSE_OFF_LNA_TYPE_5G: usize = 0x00BF;
/// Logical eFuse offset: RF front-end (RFE) option selector.
pub const EFUSE_OFF_RFE_OPTION: usize = 0x00CA;
/// Logical eFuse offset: permanent 6-byte PCIe MAC address (`EEPROM_MAC_ADDR_8821AE`).
pub const EFUSE_OFF_PCI_MAC_ADDR: usize = 0x00D0;
/// Logical eFuse offset: PCI Vendor ID (little-endian `u16`, `EEPROM_VID_8821AE`).
pub const EFUSE_OFF_PCI_VID: usize = 0x00D6;
/// Logical eFuse offset: PCI Device ID (little-endian `u16`).
pub const EFUSE_OFF_PCI_DID: usize = 0x00D8;
/// Logical eFuse offset: PCI Subsystem Vendor ID (little-endian `u16`).
pub const EFUSE_OFF_PCI_SVID: usize = 0x00DA;
/// Logical eFuse offset: PCI Subsystem Device ID (little-endian `u16`).
pub const EFUSE_OFF_PCI_SMID: usize = 0x00DC;
