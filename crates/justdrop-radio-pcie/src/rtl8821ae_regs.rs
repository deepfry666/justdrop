//! Hardware-accurate BSD-2-Clause/ISC-verified Realtek RTL8821AE (`10EC:8821`) PCIe MMIO
//! register map, descriptor bitmasks, and eFuse layout constants.
//!
//! Register offsets and bitmasks follow the permissive FreeBSD `rtwn` driver family
//! (`r92c_reg.h`, `r88e_reg.h`, `r12a_reg.h`, `r21a_reg.h`, `r92ce_reg.h`, `r12a_tx_desc.h`,
//! `r92c_rx_desc.h`, `r12a_rx_desc.h`, `r21ae_tx_desc.h`) and the PCIe RTL8821AE logical
//! eFuse map (`0x00D0` MAC address, `0x00D6` PCI VID).

/// Default PCIe BAR2 MMIO aperture length on Realtek RTL8821AE (16 KiB).
pub const RTL8821AE_BAR2_LEN: usize = 0x4000;

// =============================================================================
// System Configuration & Power / Clock Control (0x0000..0x00FF)
// =============================================================================

/// System isolation control register (16-bit).
pub const REG_SYS_ISO_CTRL: u32 = 0x0000;
/// Analog IPS to digital MAC isolation bit.
pub const SYS_ISO_CTRL_IP2MAC: u8 = 0x20;

/// System function enable register (16-bit).
pub const REG_SYS_FUNC_EN: u32 = 0x0002;
/// Baseband reset bar (1 = out of reset).
pub const SYS_FUNC_EN_BBRSTB: u16 = 0x0001;
/// Baseband global reset bar.
pub const SYS_FUNC_EN_BB_GLB_RST: u16 = 0x0002;
/// USB/BB auxiliary clock enable bit (`R92C_SYS_FUNC_EN_USBA`, also set during BB init).
pub const SYS_FUNC_EN_USBA: u16 = 0x0004;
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
/// Auto power FSM enable MAC on (bit 8).
pub const APS_FSMCO_APFM_ONMAC: u32 = 0x0000_0100;
/// Auto power FSM turn off MAC (bit 9).
pub const APS_FSMCO_APFM_OFF: u32 = 0x0000_0200;
/// Auto power FSM resume / SW LPS bit (bit 10).
pub const APS_FSMCO_APFM_RSM: u32 = 0x0000_0400;
/// Host suspend enable bit (bit 11).
pub const APS_FSMCO_AFSM_HSUS: u32 = 0x0000_0800;
/// PCIe suspend enable bit (bit 12).
pub const APS_FSMCO_AFSM_PCIE: u32 = 0x0000_1000;
/// Hardware power-down bit (bit 15).
pub const APS_FSMCO_APDM_HPDN: u32 = 0x0000_8000;
/// Release WLON reset / ready MAC-on bit (bit 16).
pub const APS_FSMCO_RDY_MACON: u32 = 0x0001_0000;
/// Host suspend / power-ready status bit (bit 17).
pub const APS_FSMCO_SUS_HOST: u32 = 0x0002_0000;

/// System clock control register (16-bit).
pub const REG_SYS_CLKR: u32 = 0x0008;
/// Analog 8 MHz clock enable (required for eFuse read).
pub const SYS_CLKR_ANA8M: u16 = 0x0002;
/// eFuse / EEPROM loader clock enable.
pub const SYS_CLKR_LOADER_EN: u16 = 0x0020;

/// AFE miscellaneous control register (8-bit).
pub const REG_AFE_MISC: u32 = 0x0010;
/// Reserved / MCU IO wrapper & clock lock control register (16-bit at `0x001C`).
pub const REG_RSV_CTRL: u32 = 0x001C;
/// RF Path A enable/reset control register (8-bit).
pub const REG_RF_CTRL: u32 = 0x001F;
/// RF block enable bit.
pub const RF_CTRL_EN: u8 = 0x01;
/// RF reset bar bit.
pub const RF_CTRL_RSTB: u8 = 0x02;
/// RF sigma-delta modulator reset bar bit.
pub const RF_CTRL_SDMRSTB: u8 = 0x04;
/// LDOA15 / LDOA12 macro block control register (8-bit).
pub const REG_LDOA15_CTRL: u32 = 0x0020;
/// LDOA15 enable bit.
pub const LDOA15_CTRL_EN: u8 = 0x01;
/// AFE XTAL control register (32-bit at `0x0024`).
pub const REG_AFE_XTAL_CTRL: u32 = 0x0024;
/// APE PLL extended / MAC-PHY control register (32-bit, holds RTL8821A crystal cap `[23:12]`).
pub const REG_MAC_PHY_CTRL: u32 = 0x002C;
/// RTL8821A crystal calibration bitmask in [`REG_MAC_PHY_CTRL`].
pub const R21A_MAC_PHY_CRYSTALCAP_MASK: u32 = 0x00FF_F000;
/// RTL8821A crystal calibration bit shift in [`REG_MAC_PHY_CTRL`].
pub const R21A_MAC_PHY_CRYSTALCAP_SHIFT: u32 = 12;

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

/// GPIO mux configuration register (16-bit).
pub const REG_GPIO_MUXCFG: u32 = 0x0040;
/// Bluetooth enable bit in [`REG_GPIO_MUXCFG`].
pub const GPIO_MUXCFG_ENBT: u8 = 0x20;
/// GPIO interrupt mask / edge trigger register (`0x0048..0x004B`).
pub const REG_GPIO_INTM: u32 = 0x0048;
/// LED configuration byte 2 (`0x004E`).
pub const REG_LEDCFG2: u32 = 0x004E;
/// LED configuration byte 3 (`0x004F`, DPDT_SEL_P output mux).
pub const REG_LEDCFG3: u32 = 0x004F;
/// Host system interrupt mask register (`0x0058..0x005B`).
pub const REG_HSIMR: u32 = 0x0058;
/// Baseband pad control register (`R88E_BB_PAD_CTRL`, `0x0064..0x0067`; byte +3 bits `0x30` mux
/// `PAPE_G`/`PAPE_A`/`LNAON` to WL BB).
pub const REG_BB_PAD_CTRL: u32 = 0x0064;
/// Multi-function control register (`0x0068`, bit 18 = BT coex function enable).
pub const REG_MULTI_FUNC_CTRL: u32 = 0x0068;
/// BT function enable bit in [`REG_MULTI_FUNC_CTRL`].
pub const MULTI_BT_FUNC_EN: u32 = 0x0004_0000;
/// RF Path B enable/reset control register (8-bit).
pub const REG_RF_B_CTRL: u32 = 0x0076;
/// LDO switching regulator control register (8-bit).
pub const REG_LDO_SWR_CTRL: u32 = 0x007C;

/// 8051 MCU firmware download control & status register (32-bit).
pub const REG_MCUFWDL: u32 = 0x0080;
/// Firmware download enable bit.
pub const MCUFWDL_EN: u32 = 0x0000_0001;
/// Firmware ready flag written by host after checksum passes.
pub const MCUFWDL_RDY: u32 = 0x0000_0002;
/// Firmware checksum report status bit.
pub const MCUFWDL_CHKSUM_RPT: u32 = 0x0000_0004;
/// Firmware RAM init ready status bit set by 8051 MCU.
pub const MCUFWDL_WINTINI_RDY: u32 = 0x0000_0040;
/// Firmware running from RAM indicator bit (`1` = RAM, `0` = ROM).
pub const MCUFWDL_RAM_DL_SEL: u32 = 0x0000_0080;
/// Firmware 4 KiB page index mask (bits `[18:16]`).
pub const MCUFWDL_PAGE_MASK: u32 = 0x0007_0000;
/// Firmware 4 KiB page index shift.
pub const MCUFWDL_PAGE_SHIFT: u32 = 16;
/// ROM download enable / 8051 reset bit (bit 19, byte offset +2 bit 3).
pub const MCUFWDL_ROM_DLEN: u32 = 0x0008_0000;

/// Primary host interrupt mask register (32-bit).
pub const REG_HIMR0: u32 = 0x00B0;
/// Primary host interrupt status register (32-bit, write-1-to-clear).
pub const REG_HISR0: u32 = 0x00B4;
/// Extended host interrupt mask register (32-bit).
pub const REG_HIMR1: u32 = 0x00B8;
/// Extended host interrupt status register (32-bit, write-1-to-clear).
pub const REG_HISR1: u32 = 0x00BC;

/// Primary interrupt bit: RX DMA OK.
pub const HIMR0_ROK: u32 = 0x0000_0001;
/// Primary interrupt bit: RX descriptor unavailable.
pub const HIMR0_RDU: u32 = 0x0000_0002;
/// Primary interrupt bit: AC_VO TX DMA OK.
pub const HIMR0_VODOK: u32 = 0x0000_0004;
/// Primary interrupt bit: AC_VI TX DMA OK.
pub const HIMR0_VIDOK: u32 = 0x0000_0008;
/// Primary interrupt bit: AC_BE TX DMA OK.
pub const HIMR0_BEDOK: u32 = 0x0000_0010;
/// Primary interrupt bit: AC_BK TX DMA OK.
pub const HIMR0_BKDOK: u32 = 0x0000_0020;
/// Primary interrupt bit: Management queue TX DMA OK.
pub const HIMR0_MGNTDOK: u32 = 0x0000_0040;
/// Primary interrupt bit: High queue TX DMA OK.
pub const HIMR0_HIGHDOK: u32 = 0x0000_0080;
/// Extended interrupt bit: RX FIFO overflow.
pub const HIMR1_RXFOVW: u32 = 0x0000_0100;
/// Extended interrupt bit: RX DMA error.
pub const HIMR1_RXERR: u32 = 0x0000_0400;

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
/// BT power strap bit (`R92C_SYS_CFG_TRP_BT_EN`).
pub const SYS_CFG_TRP_BT_EN: u32 = 0x0100_0000;

// =============================================================================
// MAC General, LLT, DMA, Protocol, EDCA & WMAC Registers (0x0100..0x07FF)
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
/// Hardware encryption engine enable bit.
pub const CR_ENSEC: u16 = 0x0200;
/// Calibration timer enable bit.
pub const CR_CALTMR_EN: u16 = 0x0400;
/// Combined mask of all MAC/HCI DMA & TX/RX engine bits (`[9:0]`).
pub const CR_DMA_MAC_ALL_MASK: u32 = 0x0000_03FF;

/// Media status register (8-bit, network link mode bits `[1:0]`).
pub const REG_MSR: u32 = 0x0102;
/// Packet buffer page size register (8-bit: `[3:0]` RX page size, `[7:4]` TX page size).
pub const REG_PBP: u32 = 0x0104;
/// TX/RX DMA queue mapping control register (16-bit, `0xE771` on RTL8821AE PCIe).
pub const REG_TRXDMA_CTRL: u32 = 0x010C;
/// TX/RX FIFO boundary register (`+0`: TX boundary byte, `+2`: RX DMA size - 1 u16).
pub const REG_TRXFF_BNDY: u32 = 0x0114;
/// MCU test register 1 (32-bit, zeroed on PCIe init).
pub const REG_MCUTST_1: u32 = 0x01C0;
/// 8051 H2C mailbox busy status flags (`R92C_HMETFR`, bits `[3:0]` = mailboxes 0..3).
pub const REG_HMETFR: u32 = 0x01CC;
/// 8051 H2C mailbox 0 base register (`R92C_HMEBOX(idx) = 0x01D0 + idx * 4`, 4 mailboxes).
pub const REG_HMEBOX0: u32 = 0x01D0;
/// Linked-List Table (LLT) initialization register (32-bit).
pub const REG_LLT_INIT: u32 = 0x01E0;
/// 8051 H2C mailbox 0 extension word (`R88E_HMEBOX_EXT(idx) = 0x01F0 + idx * 4`, 4 mailboxes).
pub const REG_HMEBOX_EXT0: u32 = 0x01F0;
/// H2C command ID: firmware-assisted IQ calibration (`R12A_CMD_IQ_CALIBRATE`).
pub const R12A_CMD_IQ_CALIBRATE: u8 = 0x45;
/// C2H report ID: firmware IQ calibration finished (`R12A_C2H_IQK_FINISHED`).
pub const R12A_C2H_IQK_FINISHED: u8 = 0x11;
/// LLT operation field mask (`bits [31:30]`).
pub const LLT_INIT_OP_MASK: u32 = 0xC000_0000;
/// LLT write operation command (`1 << 30`).
pub const LLT_INIT_OP_WRITE: u32 = 0x4000_0000;

/// Reserved Queue Page Number register (32-bit: HPQ, LPQ, PUBQ, LD bit).
pub const REG_RQPN: u32 = 0x0200;
/// RQPN load trigger bit (bit 31).
pub const RQPN_LD: u32 = 0x8000_0000;
/// Beacon / TX descriptor engine control register (`+1`: TX boundary byte).
pub const REG_TDECTRL: u32 = 0x0208;
/// Normal priority queue page count register (8-bit).
pub const REG_RQPN_NPQ: u32 = 0x0214;
/// Secondary beacon queue control register (32-bit).
pub const REG_DWBCN1_CTRL: u32 = 0x0228;

/// PCIe DMA control & queue poll/stop register (32-bit).
///
/// - Bits `[7:0]` (`0x0300`): TX queue polling trigger bits.
/// - Bits `[15:8]` (`0x0301`): DMA queue stop mask (`0xFF` stops all PCIe TX & RX queues, `0x00` enables).
pub const REG_PCIE_CTRL_REG: u32 = 0x0300;
/// Mask setting all 8 PCIe DMA queue stop bits (`[15:8]`).
pub const PCIE_CTRL_STOP_ALL_QUEUES: u32 = 0x0000_FF00;
/// PCIe queue poll bit for AC_BK queue (`bit 0`).
pub const PCIE_POLL_BKQ: u16 = 1 << 0;
/// PCIe queue poll bit for AC_BE queue (`bit 1`).
pub const PCIE_POLL_BEQ: u16 = 1 << 1;
/// PCIe queue poll bit for AC_VI queue (`bit 2`).
pub const PCIE_POLL_VIQ: u16 = 1 << 2;
/// PCIe queue poll bit for AC_VO queue (`bit 3`).
pub const PCIE_POLL_VOQ: u16 = 1 << 3;
/// PCIe queue poll bit for Management queue (`bit 6`).
pub const PCIE_POLL_MGQ: u16 = 1 << 6;
/// PCIe queue poll bit for High queue (`bit 7`).
pub const PCIE_POLL_HQ: u16 = 1 << 7;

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

/// TX packet empty status register (16-bit, bits `[5:4] == 0x30` when 5 GHz switch ready).
pub const REG_TXPKT_EMPTY: u32 = 0x041A;
/// FW/HW TX queue control register (16-bit).
pub const REG_FWHW_TXQ_CTRL: u32 = 0x0420;
/// Hardware sequence numbering enable per TX queue (8-bit).
pub const REG_HWSEQ_CTRL: u32 = 0x0423;
/// TX packet buffer beacon queue head boundary (8-bit).
pub const REG_TXPKTBUF_BCNQ_BDNY: u32 = 0x0424;
/// TX packet buffer management queue head boundary (8-bit).
pub const REG_TXPKTBUF_MGQ_BDNY: u32 = 0x0425;
/// Spec SIFS register (16-bit).
pub const REG_SPEC_SIFS: u32 = 0x0428;
/// Short/long retry limit register (16-bit).
pub const REG_RL: u32 = 0x042A;
/// Data auto rate fallback control table base (8 bytes at `0x0430..0x0437`).
pub const REG_DARFRC: u32 = 0x0430;
/// Response auto rate fallback control table base (8 bytes at `0x0438..0x043F`).
pub const REG_RARFRC: u32 = 0x0438;
/// Response rate set register (32-bit, basic rates bitmap in bits `[19:0]`).
pub const REG_RRSR: u32 = 0x0440;
/// Basic rate bitmap mask in [`REG_RRSR`].
pub const RRSR_RATE_BITMAP_MASK: u32 = 0x000F_FFFF;
/// Safe 2.4 GHz basic rate bitmap (CCK 1/5.5/11 + OFDM 6/12/24 Mbps).
pub const RRSR_RATE_MASK_2GHZ: u32 = 0x0000_015D;
/// Safe 5 GHz basic rate bitmap (OFDM 6/12/24 Mbps).
pub const RRSR_RATE_MASK_5GHZ: u32 = 0x0000_0150;
/// CCK check / 5 GHz band indicator register (8-bit).
pub const REG_CCK_CHECK: u32 = 0x0454;
/// 5 GHz active bit in [`REG_CCK_CHECK`].
pub const CCK_CHECK_5GHZ: u8 = 0x80;
/// Secondary beacon queue boundary register (8-bit).
pub const REG_TXPKTBUF_BCNQ1_BDNY: u32 = 0x0457;
/// A-MPDU aggregation length limit register (32-bit).
pub const REG_AGGLEN_LMT: u32 = 0x0458;
/// TX packet buffer WMAC loopback buffer head boundary (8-bit).
pub const REG_TXPKTBUF_WMAC_LBK_BF_HD: u32 = 0x045D;
/// Fast EDCA control register (32-bit).
pub const REG_FAST_EDCA_CTRL: u32 = 0x0460;
/// Primary/secondary subchannel mapping register for 40/80 MHz TX (`R12A_DATA_SEC`, 8-bit).
pub const REG_DATA_SEC: u32 = 0x0483;
/// BAR mode control register (32-bit).
pub const REG_BAR_MODE_CTRL: u32 = 0x04CC;

/// EDCA AC_VO parameters register (32-bit).
pub const REG_EDCA_VO_PARAM: u32 = 0x0500;
/// EDCA AC_VI parameters register (32-bit).
pub const REG_EDCA_VI_PARAM: u32 = 0x0504;
/// EDCA AC_BE parameters register (32-bit).
pub const REG_EDCA_BE_PARAM: u32 = 0x0508;
/// EDCA AC_BK parameters register (32-bit).
pub const REG_EDCA_BK_PARAM: u32 = 0x050C;
/// Beacon timing configuration register (16-bit).
pub const REG_BCNTCFG: u32 = 0x0510;
/// CCK SIFS timing register (16-bit).
pub const REG_SIFS_CCK: u32 = 0x0514;
/// OFDM SIFS timing register (16-bit).
pub const REG_SIFS_OFDM: u32 = 0x0516;
/// A-MPDU aggregation break time register (8-bit).
pub const REG_AGGR_BREAK_TIME: u32 = 0x051A;
/// TX protocol control register (`R92C_TX_PTCL_CTRL`, 32-bit; byte +2 is [`REG_TXPAUSE`]).
pub const REG_TX_PTCL_CTRL: u32 = 0x0520;
/// TX queue pause register (8-bit, `0xFF` pauses all queues).
pub const REG_TXPAUSE: u32 = 0x0522;
/// TX pause mask for all four EDCA access-category queues (`VO | VI | BE | BK`).
pub const TX_QUEUE_AC: u8 = 0x0F;
/// TX pause bit for the Management queue (`R92C_TX_QUEUE_MGT`).
pub const TX_QUEUE_MGT: u8 = 0x10;
/// TX pause bit for the High-priority queue (`R92C_TX_QUEUE_HIGH`).
pub const TX_QUEUE_HIGH: u8 = 0x20;
/// TX pause mask pausing every hardware TX queue (`R92C_TX_QUEUE_ALL`).
pub const TX_QUEUE_ALL: u8 = 0xFF;
/// TBTT prohibit register (16-bit).
pub const REG_TBTT_PROHIBIT: u32 = 0x0540;
/// Beacon control port 0 register (8-bit).
pub const REG_BCN_CTRL0: u32 = 0x0550;
/// Beacon control port 1 register (8-bit).
pub const REG_BCN_CTRL1: u32 = 0x0551;
/// Beacon function enable bit in [`REG_BCN_CTRL0`] / [`REG_BCN_CTRL1`] (`R92C_BCN_CTRL_EN_BCN`).
pub const BCN_CTRL_EN_BCN: u8 = 0x08;
/// Dual TSF reset / TXOK response register (8-bit).
pub const REG_DUAL_TSF_RST: u32 = 0x0553;
/// Respond TXOK to scheduler bit in [`REG_DUAL_TSF_RST`].
pub const DUAL_TSF_RST_TXOK: u8 = 0x20;
/// Beacon DMA time register (8-bit).
pub const REG_BCNDMATIM: u32 = 0x0559;
/// TSF microsecond clock divider register (`0x50` for 80 MHz clock).
pub const REG_USTIME_TSF: u32 = 0x055C;
/// Beacon maximum error counter register (8-bit).
pub const REG_BCN_MAX_ERR: u32 = 0x055D;
/// Hardware 64-bit TSF timer port 0 low 32 bits (`R92C_TSFTR(0)`, microsecond counter).
pub const REG_TSFTR: u32 = 0x0560;
/// Hardware 64-bit TSF timer port 0 high 32 bits (`R92C_TSFTR(0) + 4`).
pub const REG_TSFTR_HI: u32 = 0x0564;
/// Hardware 64-bit TSF timer port 1 low 32 bits (`R92C_TSFTR(1)`).
pub const REG_TSFTR1: u32 = 0x0568;
/// Hardware 64-bit TSF timer port 1 high 32 bits (`R92C_TSFTR(1) + 4`).
pub const REG_TSFTR1_HI: u32 = 0x056C;
/// MAC TX scheduler command queue status register (`R88E_SCH_TXCMD`, 32-bit).
pub const REG_SCH_TXCMD: u32 = 0x05F8;

/// Transmit configuration register (32-bit, `0x8200` on RTL8821AE PCIe).
pub const REG_TCR: u32 = 0x0604;
/// Receive configuration register (32-bit, controls monitor/promiscuous/FCS filtering).
pub const REG_RCR: u32 = 0x0608;
/// RCR bit: accept all physical unicast frames (promiscuous).
pub const RCR_AAP: u32 = 0x0000_0001;
/// RCR bit: accept physical match (own MAC).
pub const RCR_APM: u32 = 0x0000_0002;
/// RCR bit: accept multicast frames.
pub const RCR_AM: u32 = 0x0000_0004;
/// RCR bit: accept broadcast frames.
pub const RCR_AB: u32 = 0x0000_0008;
/// RCR bit: accept data frames.
pub const RCR_ADF: u32 = 0x0000_0800;
/// RCR bit: accept control frames.
pub const RCR_ACF: u32 = 0x0000_1000;
/// RCR bit: accept management frames.
pub const RCR_AMF: u32 = 0x0000_2000;
/// RCR bit: HTC location control.
pub const RCR_HTC_LOC_CTRL: u32 = 0x0000_4000;
/// RCR bit: disable check 14 (`R12A_RCR_DIS_CHK_14`).
pub const RCR_DIS_CHK_14: u32 = 0x0020_0000;
/// RCR bit: enable TCP/UDP RX checksum offload (`R12A_RCR_TCP_OFFLD_EN`, intentionally left clear
/// for raw 802.11 / AWDL framing).
pub const RCR_TCP_OFFLD_EN: u32 = 0x0200_0000;
/// RCR bit: enable VHT ACK response (`R12A_RCR_VHT_ACK`).
pub const RCR_VHT_ACK: u32 = 0x0400_0000;
/// RCR bit: append PHY status block before 802.11 payload.
pub const RCR_APP_PHYSTS: u32 = 0x1000_0000;
/// RCR bit: append ICV.
pub const RCR_APP_ICV: u32 = 0x2000_0000;
/// RCR bit: append MIC.
pub const RCR_APP_MIC: u32 = 0x4000_0000;
/// RCR bit: append 4-byte FCS (prevents RTL8812/8821 4-byte truncation).
pub const RCR_APPFCS: u32 = 0x8000_0000;

/// RX driver info (PHY status) size in 8-byte units (`4` = 32 bytes).
pub const REG_RX_DRVINFO_SZ: u32 = 0x060F;
/// Station MAC address port 0 low 4 bytes (`0x0610..0x0613`, high 2 bytes at `0x0614..0x0615`).
pub const REG_MACID0: u32 = 0x0610;
/// BSSID port 0 low 4 bytes (`0x0618..0x061B`, high 2 bytes at `0x061C..0x061D`).
pub const REG_BSSID0: u32 = 0x0618;
/// Multicast address filter low 32 bits (`0x0620`, high 32 bits at `0x0624`).
pub const REG_MAR: u32 = 0x0620;
/// EDCA microsecond clock divider register (`0x50` for 80 MHz clock).
pub const REG_USTIME_EDCA: u32 = 0x0638;
/// MAC spec SIFS register (16-bit).
pub const REG_MAC_SPEC_SIFS: u32 = 0x063A;
/// ACK timeout register (8-bit, `0x80` on RTL8821AE).
pub const REG_ACKTO: u32 = 0x0640;
/// NAV upper bound register (8-bit).
pub const REG_NAV_UPPER: u32 = 0x0652;
/// WMAC TRX protocol control register (16-bit, bandwidth bits `[8:7]`).
pub const REG_WMAC_TRXPTCL_CTL: u32 = 0x0668;
/// Security configuration register (16-bit, `0` = software crypto / raw monitor).
pub const REG_SECCFG: u32 = 0x0680;
/// Management frame subtype filter bitmap (16-bit).
pub const REG_RXFLTMAP0: u32 = 0x06A0;
/// Control frame subtype filter bitmap (16-bit).
pub const REG_RXFLTMAP1: u32 = 0x06A2;
/// Data frame subtype filter bitmap (16-bit).
pub const REG_RXFLTMAP2: u32 = 0x06A4;

// =============================================================================
// Baseband (0x0800..0x0DFF), RF (6052) & 8051 Firmware MMIO Window (0x1000..0x1FFF)
// =============================================================================

/// CCK report format register (32-bit).
pub const REG_BB_CCK_RPT_FORMAT: u32 = 0x0804;
/// OFDM/CCK RX enable register (32-bit).
pub const REG_BB_OFDMCCK_EN: u32 = 0x0808;
/// CCK enable bit in [`REG_BB_OFDMCCK_EN`].
pub const BB_OFDMCCK_EN_CCK: u32 = 0x1000_0000;
/// OFDM enable bit in [`REG_BB_OFDMCCK_EN`].
pub const BB_OFDMCCK_EN_OFDM: u32 = 0x2000_0000;
/// TX antenna path register (32-bit).
pub const REG_BB_TX_PATH: u32 = 0x080C;
/// AGC table write port register (32-bit, `0x081C` on RTL8812A/8821A).
pub const REG_BB_AGC_TABLE_WRITE: u32 = 0x081C;
/// TXAGC table select & Page C/C1 bank switch register (`R12A_TXAGC_TABLE_SELECT`, 32-bit).
pub const REG_BB_TXAGC_TABLE_SELECT: u32 = 0x082C;
/// Page C1 bank select bit in [`REG_BB_TXAGC_TABLE_SELECT`] (`0` = Page C, `1` = Page C1 IQK).
pub const BB_PAGE_C1_SELECT: u32 = 0x8000_0000;
/// Secondary channel CCA control register (32-bit).
pub const REG_BB_CCA_ON_SEC: u32 = 0x0838;
/// CCA secondary channel mask (`bits [31:28]`).
pub const BB_CCA_ON_SEC_EXT_MASK: u32 = 0xF000_0000;
/// CCA secondary channel shift.
pub const BB_CCA_ON_SEC_EXT_SHIFT: u32 = 28;
/// L1 peak threshold register (32-bit).
pub const REG_BB_L1_PEAK_TH: u32 = 0x0848;
/// Frequency carrier area register (32-bit, also `FPGA0_RFIFACEOE(0)`).
pub const REG_BB_FC_AREA: u32 = 0x0860;
/// FPGA0 RF parameter 0 register (32-bit).
pub const REG_BB_FPGA0_RFPARAM0: u32 = 0x0878;
/// RF mode / ADC clock / secondary channel register (`R12A_RFMOD`, 32-bit).
pub const REG_BB_RFMOD: u32 = 0x08AC;
/// Secondary channel field mask in [`REG_BB_RFMOD`] (`bits [5:2]`).
pub const BB_RFMOD_EXT_CHAN_MASK: u32 = 0x0000_003C;
/// Secondary channel field shift in [`REG_BB_RFMOD`].
pub const BB_RFMOD_EXT_CHAN_SHIFT: u32 = 2;
/// HSSI parameter 2 register (32-bit, RF read address bits `[7:0]`).
pub const REG_BB_HSSI_PARAM2: u32 = 0x08B0;
/// ADC buffer clock control register (32-bit, bit 30 = ADC 160 MHz for 80 MHz BW).
pub const REG_BB_ADC_BUF_CLK: u32 = 0x08C4;
/// Antenna switch control register (`R12A_ANTSEL_SW`, 32-bit).
pub const REG_BB_ANTSEL_SW: u32 = 0x0900;
/// FPGA1 TX info register (`R92C_FPGA1_TXINFO`, 32-bit, saved/restored around IQK).
pub const REG_BB_FPGA1_TXINFO: u32 = 0x090C;
/// Single-tone continuous TX mode register (`R12A_SINGLETONE_CONT_TX`, 32-bit).
pub const REG_BB_SINGLETONE_CONT_TX: u32 = 0x0914;
/// CCK system register (32-bit, bit 4 = sideband for 40 MHz 2.4 GHz).
pub const REG_BB_CCK0_SYSTEM: u32 = 0x0A00;
/// CCK RX path register (32-bit).
pub const REG_BB_CCK_RX_PATH: u32 = 0x0A04;
/// HSSI parameter 1 for Path A (`bit 2` = PI mode).
pub const REG_BB_HSSI_PARAM1_A: u32 = 0x0C00;
/// PI mode select bit in [`REG_BB_HSSI_PARAM1_A`].
pub const BB_HSSI_PARAM1_PI: u32 = 0x0000_0004;
/// Path A TX IQK gain matrix register (`0x0000_0100` unity baseline from `r21a_priv.h`).
pub const REG_BB_IQK_TX_GAIN_A: u32 = 0x0C10;
/// Path A RX IQK gain matrix register (`0x0100_0000` unity baseline from `r21a_priv.h`).
pub const REG_BB_IQK_RX_GAIN_A: u32 = 0x0C14;
/// Path A TX BB swing / AGC table select register (32-bit).
pub const REG_BB_TX_SCALE_A: u32 = 0x0C1C;
/// Path A TXAGC CCK 11..1 Mbps register (32-bit).
pub const REG_BB_TXAGC_CCK11_1_A: u32 = 0x0C20;
/// Path A TXAGC OFDM 18..6 Mbps register (32-bit).
pub const REG_BB_TXAGC_OFDM18_6_A: u32 = 0x0C24;
/// Path A TXAGC OFDM 54..24 Mbps register (32-bit).
pub const REG_BB_TXAGC_OFDM54_24_A: u32 = 0x0C28;
/// Path A TXAGC HT MCS 3..0 register (32-bit).
pub const REG_BB_TXAGC_MCS3_0_A: u32 = 0x0C2C;
/// Path A TXAGC HT MCS 7..4 register (32-bit).
pub const REG_BB_TXAGC_MCS7_4_A: u32 = 0x0C30;
/// Path A TXAGC HT MCS 11..8 register (`R12A_TXAGC_MCS11_8(0)`, 32-bit).
pub const REG_BB_TXAGC_MCS11_8_A: u32 = 0x0C34;
/// Path A TXAGC HT MCS 15..12 register (`R12A_TXAGC_MCS15_12(0)`, 32-bit).
pub const REG_BB_TXAGC_MCS15_12_A: u32 = 0x0C38;
/// Path A TXAGC VHT 1SS MCS 3..0 register (32-bit).
pub const REG_BB_TXAGC_NSS1_3_0_A: u32 = 0x0C3C;
/// Path A TXAGC VHT 1SS MCS 7..4 register (32-bit).
pub const REG_BB_TXAGC_NSS1_7_4_A: u32 = 0x0C40;
/// Path A TXAGC VHT 1SS MCS 9..8 / 2SS MCS 1..0 register (32-bit).
pub const REG_BB_TXAGC_NSS2_1_1_8_A: u32 = 0x0C44;
/// Path A initial gain register (32-bit).
pub const REG_BB_INITIAL_GAIN_A: u32 = 0x0C50;
/// Path A TX power training threshold register (`R12A_TX_PWR_TRAINING(0)`, 32-bit).
pub const REG_BB_TX_PWR_TRAINING_A: u32 = 0x0C54;
/// Path A AFE power control 0 register (`r21a_iq_afe_regs[0]`, 32-bit).
pub const REG_BB_AFE_POWER_0_A: u32 = 0x0C5C;
/// Path A AFE power control 1 register (`R12A_AFE_POWER_1(0)`, 32-bit).
pub const REG_BB_AFE_POWER_1_A: u32 = 0x0C60;
/// Path A AFE power control 2 register (`R12A_AFE_POWER_2(0)`, 32-bit).
pub const REG_BB_AFE_POWER_2_A: u32 = 0x0C64;
/// Path A AFE power control 3 register (`r21a_iq_afe_regs[3]`, 32-bit).
pub const REG_BB_AFE_POWER_3_A: u32 = 0x0C68;
/// Path A sleep NAV / Page C1 IQK control 0 register (`R12A_SLEEP_NAV(0)`, 32-bit).
pub const REG_BB_SLEEP_NAV_A: u32 = 0x0C80;
/// Path A PMPD / Page C1 IQK control 1 register (`R12A_PMPD(0)`, 32-bit).
pub const REG_BB_PMPD_A: u32 = 0x0C84;
/// Path A Page C1 IQK matrix register 0 (`0x0C88`, `r21a_calib.c`).
pub const REG_BB_IQK_MATRIX_0_A: u32 = 0x0C88;
/// Path A Page C1 IQK matrix register 1 (`0x0C8C`, `r21a_calib.c`).
pub const REG_BB_IQK_MATRIX_1_A: u32 = 0x0C8C;
/// Path A LSSI serial RF write register on Page C (`bits [27:20]` = RF addr, `[19:0]` = data),
/// and Page C1 IQK matrix register 2 when [`BB_PAGE_C1_SELECT`] is set.
pub const REG_BB_LSSI_PARAM_A: u32 = 0x0C90;
/// Path A Page C1 IQK matrix register 2 alias (`0x0C90`, `r21a_calib.c`).
pub const REG_BB_IQK_MATRIX_2_A: u32 = 0x0C90;
/// Path A Page C1 IQK matrix register 3 (`0x0C94`, `r21a_calib.c`).
pub const REG_BB_IQK_MATRIX_3_A: u32 = 0x0C94;
/// Path A RFE pinmux register (`R12A_RFE_PINMUX(0)`, 32-bit).
pub const REG_BB_RFE_PINMUX_A: u32 = 0x0CB0;
/// 5 GHz Path A PA pinmux nibble mask in [`REG_BB_RFE_PINMUX_A`] (`R12A_RFE_PINMUX_PA_A_MASK`).
pub const RFE_PINMUX_PA_A_MASK: u32 = 0x0000_00F0;
/// 5 GHz Path A LNA pinmux nibble mask in [`REG_BB_RFE_PINMUX_A`] (`R12A_RFE_PINMUX_LNA_MASK`).
pub const RFE_PINMUX_LNA_MASK: u32 = 0x0000_F000;
/// Path A RFE inversion register (`R12A_RFE_INV(0)`, 32-bit).
pub const REG_BB_RFE_INV_A: u32 = 0x0CB4;
/// Path A RFE control register (`R12A_RFE(0)`, 32-bit on Page C; IQK reset on Page C1).
pub const REG_BB_RFE_CTRL_A: u32 = 0x0CB8;
/// Path A Page C1 IQK configuration register 0 (`0x0CC4`, `r21a_calib.c`).
pub const REG_BB_IQK_CFG_0_A: u32 = 0x0CC4;
/// Path A Page C1 IQK configuration register 1 (`0x0CC8`, `r21a_calib.c`).
pub const REG_BB_IQK_CFG_1_A: u32 = 0x0CC8;
/// Path A HSPI RF readback register (`bits [19:0]` = 20-bit RF value).
pub const REG_BB_HSPI_READBACK_A: u32 = 0x0D04;
/// Path A LSSI RF readback register (`bits [19:0]` = 20-bit RF value).
pub const REG_BB_LSSI_READBACK_A: u32 = 0x0D08;
/// Path B TX BB swing register (32-bit).
pub const REG_BB_TX_SCALE_B: u32 = 0x0E1C;

/// RF (6052) register `0x00`: mode / standby control.
pub const RF_REG_AC: u8 = 0x00;
/// RF (6052) register `0x18`: channel, band, bandwidth, and LC calibration trigger.
pub const RF_REG_CHNLBW: u8 = 0x18;
/// LC calibration start trigger bit in [`RF_REG_CHNLBW`].
pub const RF_CHNLBW_LCSTART: u32 = 0x08000;
/// RF (6052) register `0xB4`: LC calibration mode select (`0x4000`).
pub const RF_REG_LCK: u8 = 0xB4;
/// LC calibration mode enable bit in [`RF_REG_LCK`].
pub const RF_LCK_MODE: u32 = 0x4000;

/// 8051 firmware MMIO download window base address (`0x1000..0x1FFF`, 4 KiB per page).
pub const REG_FW_START_ADDR: u32 = 0x1000;
/// 8051 firmware page size in bytes (4 KiB).
pub const RTL8821AE_FW_PAGE_SIZE: usize = 4096;
/// Maximum supported 8051 firmware image size in bytes (32 KiB).
pub const RTL8821AE_MAX_FW_SIZE: usize = 32 * 1024;
/// Expected RTL8821A firmware header signature upper 12 bits (`signature >> 4 == 0x210`).
pub const RTL8821AE_FW_SIGNATURE_PREFIX: u16 = 0x0210;
/// Size of the 8051 firmware header (`struct r92c_fw_hdr`) in bytes.
pub const RTL8821AE_FW_HEADER_SIZE: usize = 32;

// =============================================================================
// Hardware FIFO & PCIe Descriptor Constants
// =============================================================================

/// Number of TX buffer pages reserved for normal queues on RTL8821A (`R21A_TX_PAGE_COUNT`).
pub const R21A_TX_PAGE_COUNT: u8 = 243;
/// Secondary beacon queue boundary (`R21A_TX_PAGE_COUNT + 8 + 1 = 252`).
pub const R21A_BCNQ0_BOUNDARY: u8 = 252;
/// Total TX packet buffer page count (`R12A_TXPKTBUF_COUNT`).
pub const R12A_TXPKTBUF_COUNT: u8 = 255;
/// Public queue reserved page count (`R12A_PUBQ_NPAGES`).
pub const R12A_PUBQ_NPAGES: u8 = 219;
/// RX DMA ring FIFO boundary size (`R12A_RX_DMA_BUFFER_SIZE`).
pub const R12A_RX_DMA_BUFFER_SIZE: u16 = 0x3E80;
/// RTL8821AE PCIe `REG_TRXDMA_CTRL` queue mapping value.
pub const R21AE_PCIE_QMAP: u16 = 0xE771;
/// RTL8821AE PCIe `REG_TCR` value.
pub const R21AE_PCIE_TCR: u32 = 0x0000_8200;
/// RTL8821AE RX PHY status header size in bytes (`4 * 8 = 32`).
pub const R21AE_PHY_STATUS_BYTES: usize = 32;

/// RTL8821AE PCIe TX descriptor total size in bytes (16 DWORDs = 64 bytes).
pub const R21AE_TX_DESC_SIZE: usize = 64;
/// RTL8821AE software TX descriptor prefix size in bytes (DW0..DW9 = 40 bytes).
pub const R21AE_TX_SW_DESC_SIZE: usize = 40;
/// RTL8821AE PCIe RX descriptor total size in bytes (8 DWORDs = 32 bytes).
pub const R21AE_RX_DESC_SIZE: usize = 32;

// TX descriptor DW0 flags (`byte 3`).
/// TX descriptor flag: broadcast or multicast destination.
pub const TX_FLAGS0_BMCAST: u8 = 0x01;
/// TX descriptor flag: last segment of frame.
pub const TX_FLAGS0_LSG: u8 = 0x04;
/// TX descriptor flag: first segment of frame.
pub const TX_FLAGS0_FSG: u8 = 0x08;
/// TX descriptor flag: hardware owns descriptor (cleared by DMA engine on completion).
pub const TX_FLAGS0_OWN: u8 = 0x80;

// TX descriptor DW1 queue selector (`bits [12:8]`) and RAID (`bits [20:16]`).
/// TXDW1 QSEL: Best-Effort data queue (`0x00`).
pub const TXDW1_QSEL_BE: u32 = 0x00;
/// TXDW1 QSEL: Management / AWDL Action queue (`0x12`).
pub const TXDW1_QSEL_MGNT: u32 = 0x12;
/// TXDW1 RAID: pure 11g/11a OFDM rates (`7`).
pub const TXDW1_RAID_11G: u32 = 7;
/// TXDW1 RAID: 11n 1SS (`5`).
pub const TXDW1_RAID_11GN_1: u32 = 5;
/// TXDW1 RAID: 11ac VHT 1SS (`10`).
pub const TXDW1_RAID_11AC_1: u32 = 10;

// TX descriptor DW2/DW3/DW4/DW5/DW8 bitfields.
/// TXDW2 bit 16: aggregation break (disable A-MPDU for single MPDU).
pub const TXDW2_AGGBK: u32 = 0x0001_0000;
/// TXDW3 bit 8: use driver-specified data rate (`R12A_TXDW3_DRVRATE`).
pub const TXDW3_DRVRATE: u32 = 0x0000_0100;
/// TXDW3 bit 10: disable data rate fallback.
pub const TXDW3_DISDATAFB: u32 = 0x0000_0400;
/// TXDW4 bit 17: enable explicit TX retry limit.
pub const TXDW4_RETRY_LMT_ENA: u32 = 0x0002_0000;
/// TXDW5 bit 4: short GI / short preamble.
pub const TXDW5_DATA_SHORT: u32 = 0x0000_0010;
/// TXDW5 data bandwidth shift (`bits [6:5]`: `0=20M, 1=40M, 2=80M`).
pub const TXDW5_DATA_BW_SHIFT: u32 = 5;
/// TXDW8 bit 15: hardware sequence number assignment enable.
pub const TXDW8_HWSEQ_EN: u32 = 0x0000_8000;

// RX descriptor DW0 / DW2 / DW3 / DW4 bitfields.
/// RXDW0 packet length mask (`bits [13:0]`).
pub const RXDW0_PKTLEN_MASK: u32 = 0x0000_3FFF;
/// RXDW0 CRC-32 error flag (`bit 14`).
pub const RXDW0_CRCERR: u32 = 0x0000_4000;
/// RXDW0 ICV error flag (`bit 15`).
pub const RXDW0_ICVERR: u32 = 0x0000_8000;
/// RXDW0 driver-info / PHY status size mask (`bits [19:16]`, in 8-byte units).
pub const RXDW0_INFOSZ_MASK: u32 = 0x000F_0000;
/// RXDW0 driver-info shift.
pub const RXDW0_INFOSZ_SHIFT: u32 = 16;
/// RXDW0 DMA buffer shift mask (`bits [25:24]`, bytes before PHY status).
pub const RXDW0_SHIFT_MASK: u32 = 0x0300_0000;
/// RXDW0 DMA buffer shift bit position.
pub const RXDW0_SHIFT_SHIFT: u32 = 24;
/// RXDW0 PHY status present flag (`bit 26`).
pub const RXDW0_PHYST: u32 = 0x0400_0000;
/// RXDW0 end-of-ring flag (`bit 30`, set on last descriptor in RX ring).
pub const RXDW0_EOR: u32 = 0x4000_0000;
/// RXDW0 hardware ownership flag (`bit 31`, `1` = owned by NIC, `0` = completed for CPU).
pub const RXDW0_OWN: u32 = 0x8000_0000;
/// RXDW2 C2H firmware report indicator (`bit 28`, must not be delivered as 802.11 Wi-Fi frame).
pub const RXDW2_RPT_C2H: u32 = 0x1000_0000;
/// RXDW3 hardware rate index mask (`bits [6:0]`).
pub const RXDW3_RATE_MASK: u32 = 0x0000_007F;
/// RXDW4 channel bandwidth mask (`bits [5:4]`: `0=20M, 1=40M, 2=80M`).
pub const RXDW4_BW_MASK: u32 = 0x0000_0030;
/// RXDW4 channel bandwidth shift.
pub const RXDW4_BW_SHIFT: u32 = 4;

// Hardware rate indices (`if_rtwn_ridx.h`).
/// Hardware rate index: OFDM 6 Mbps.
pub const RIDX_OFDM6: u8 = 4;
/// Hardware rate index: OFDM 12 Mbps.
pub const RIDX_OFDM12: u8 = 6;
/// Hardware rate index: OFDM 24 Mbps.
pub const RIDX_OFDM24: u8 = 8;
/// Hardware rate index: OFDM 54 Mbps.
pub const RIDX_OFDM54: u8 = 11;
/// Hardware rate index base for HT MCS 0 (`12..=19` for 1SS MCS 0..7).
pub const RIDX_HT_MCS0: u8 = 12;
/// Hardware rate index base for VHT 1SS MCS 0 (`44..=53` for 1SS MCS 0..9).
pub const RIDX_VHT_1SS_MCS0: u8 = 44;

// =============================================================================
// Logical eFuse Map Constants (RTL8821AE PCIe, 512 bytes)
// =============================================================================

/// Maximum readable physical eFuse length on RTL8821AE (bytes).
pub const EFUSE_MAX_PHYSICAL_LEN: usize = 512;
/// Decoded logical eFuse map size on RTL8821AE (bytes).
pub const EFUSE_LOGICAL_MAP_LEN: usize = 512;
/// Maximum valid hardware TXAGC power index (`R92C_MAX_TX_PWR = 0x3F = 63`).
pub const R21A_MAX_TX_PWR_INDEX: u8 = 0x3F;
/// Conservative default TXAGC power index (`0x28 = 40 / 63`) when eFuse bytes are unprogrammed.
pub const R21A_DEFAULT_TX_PWR_INDEX: u8 = 0x28;

/// Logical eFuse offset: Path A 2.4 GHz CCK base TX power table (`6` bytes, `0x0010..=0x0015`).
pub const EFUSE_OFF_TX_PWR_2G_CCK: usize = 0x0010;
/// Logical eFuse offset: Path A 2.4 GHz HT40 base TX power table (`5` bytes, `0x0016..=0x001A`).
pub const EFUSE_OFF_TX_PWR_2G_HT40: usize = 0x0016;
/// Logical eFuse offset: Path A 2.4 GHz 1SS BW20 (`[7:4]`) and OFDM (`[3:0]`) signed 4-bit diffs.
pub const EFUSE_OFF_TX_PWR_2G_BW20_OFDM_DIFF: usize = 0x001B;
/// Logical eFuse offset: Path A 5 GHz HT40 base TX power table (`14` bytes, `0x0022..=0x002F`).
pub const EFUSE_OFF_TX_PWR_5G_HT40: usize = 0x0022;
/// Logical eFuse offset: Path A 5 GHz 1SS BW20 (`[7:4]`) and OFDM (`[3:0]`) signed 4-bit diffs.
pub const EFUSE_OFF_TX_PWR_5G_BW20_OFDM_DIFF: usize = 0x0030;
/// Logical eFuse offset: Path A 5 GHz 1SS VHT80 (`[7:4]`) and VHT160 (`[3:0]`) signed 4-bit diffs
/// (`struct r12a_rom: tx_pwr[0].pwr_diff_5g.ht80_ht160[0]` at `0x0036`).
pub const EFUSE_OFF_TX_PWR_5G_BW80_BW160_DIFF: usize = 0x0036;

/// Logical eFuse offset: regulatory channel plan byte.
pub const EFUSE_OFF_CHANNEL_PLAN: usize = 0x00B8;
/// Logical eFuse offset: crystal oscillator calibration byte (`[5:0]`, default `0x20`).
pub const EFUSE_OFF_CRYSTAL_CAP: usize = 0x00B9;
/// Logical eFuse offset: thermal meter reference value.
pub const EFUSE_OFF_THERMAL_METER: usize = 0x00BA;
/// Logical eFuse offset: external PA flags (2.4 GHz bit 4 `0x10`, 5 GHz bit 0 `0x01`).
pub const EFUSE_OFF_PA_TYPE: usize = 0x00BC;
/// Logical eFuse offset: external 2.4 GHz LNA flags (`bit 3 = 0x08`).
pub const EFUSE_OFF_LNA_TYPE_2G: usize = 0x00BD;
/// Logical eFuse offset: external 5 GHz LNA flags (`bit 3 = 0x08`).
pub const EFUSE_OFF_LNA_TYPE_5G: usize = 0x00BF;
/// Logical eFuse offset: RF board & regulatory option byte (`[2:0]` regulatory, `[7:5]` board).
pub const EFUSE_OFF_RF_BOARD_OPT: usize = 0x00C1;
/// Logical eFuse offset: BT coexistence option byte (`bit 0 = R12A_RF_BT_OPT_ANT_NUM`).
pub const EFUSE_OFF_RF_BT_OPT: usize = 0x00C3;
/// Logical eFuse offset: 2.4 GHz baseband TX swing selector (`0x00C6`).
pub const EFUSE_OFF_TX_BBSWING_2G: usize = 0x00C6;
/// Logical eFuse offset: 5 GHz baseband TX swing selector (`0x00C7`).
pub const EFUSE_OFF_TX_BBSWING_5G: usize = 0x00C7;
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
