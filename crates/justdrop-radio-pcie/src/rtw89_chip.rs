// SPDX-License-Identifier: BSD-3-Clause
//! Table-driven Realtek `rtw89` PCIe chip profiles and framing codecs for:
//! - **RTL8852CE** (`10EC:C852`, AX-MAC PCIe V1 — **hardware-verified**)
//! - **RTL8852BE** (`10EC:B852`, AX-MAC PCIe V0 — **bringup-ready**)
//! - **RTL8922AE** (`10EC:8922`, BE-MAC PCIe V2 — **bringup-ready**)
//!
//! All register addresses, bitmasks, and descriptor layouts are derived strictly under the
//! upstream Linux `drivers/net/wireless/realtek/rtw89/` **BSD-3-Clause** license option
//! (`rtw8852ce.c`, `rtw8852be.c`, `rtw8922ae.c`, `pci.h`, `pci.c`, `pci_be.c`, `reg.h`,
//! `txrx.h`, `core.c`).

use crate::device::{ChipSupportTier, PcieChipset};
use crate::error::{PcieRadioError, Result};
use crate::rtw8852c_regs as r;
use justdrop_radio_proto::rtw89_desc::{
    RTW89_PCI_TXADDR_INFO_V1_SIZE, Rtw89RxDescV1, Rtw89TxWdV1, encode_txaddr_info_v1_into,
};

/// `rtw89` MAC / PCIe hardware generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacGen {
    /// AX-MAC + PCIe V0 (`RTL8852BE`, 24B/48B TXWD V0, 8B `tx_addr_info_32`, V0 HAXI regs).
    AxV0,
    /// AX-MAC + PCIe V1 (`RTL8852CE`, 32B/56B TXWD V1, 6B `tx_addr_info_32_v1`, V1 HAXI regs).
    AxV1,
    /// BE-MAC + PCIe BE (`RTL8922AE`, 32B/64B TXWD V2, 24B/40B RXD V2, `0xB000+` HAXI regs).
    Be,
}

/// TXWD / CH12 FWCMD descriptor framing version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxWdFormat {
    /// PCIe V0 (`RTL8852BE`): 48B data TXWD (`24B body + 24B info`), 24B FWCMD, 8B `tx_addr_info_32`.
    V0,
    /// PCIe V1 (`RTL8852CE`): 56B data TXWD (`32B body_v1 + 24B info`), 16B FWCMD, 6B `tx_addr_info_32_v1`.
    V1,
    /// PCIe BE (`RTL8922AE`): 64B data TXWD (`32B body_v2 + 32B info_v2`), 24B FWCMD V2, 6B `tx_addr_info_32_v1`.
    V2,
}

/// RX descriptor framing version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxDescFormat {
    /// AX-MAC RXD (`RTL8852CE` / `RTL8852BE`): 16B short / 32B long (`Rtw89RxDescV1`).
    AxV1,
    /// BE-MAC RXD (`RTL8922AE`): 24B short / 40B long (`rtw89_rxdesc_short_v2` / `long_v2`).
    BeV2,
}

/// Per-channel PCIe BD ring BAR register bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingRegs {
    /// Ring length register (`*_BD_NUM`, 16-bit).
    pub num: u32,
    /// Host/HW read/write index register (`*_BD_IDX`, 32-bit; low 16b host, high 16b hw).
    pub idx: u32,
    /// Descriptor ring base address low 32-bit register (`*_DESA_L`; `_H` is `desa_l + 4`).
    pub desa_l: u32,
    /// Optional `(bdram_reg, encoded_bdram_val)` for AX chips (`None` on BE chips).
    pub bdram: Option<(u32, u32)>,
}

/// Chip-specific eFuse geometry, MMIO control registers, and logical field offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfuseProfile {
    /// Physical eFuse size in bytes.
    pub physical_size: usize,
    /// Logical eFuse map size in bytes.
    pub logical_size: usize,
    /// Security-control reserved prefix/suffix bytes.
    pub sec_ctrl_size: usize,
    /// `R_*_SYS_WL_EFUSE_CTRL` (16-bit autoload status register).
    pub sys_wl_efuse_ctrl: u32,
    /// Autoload-succeeded flag (`BIT(5)`).
    pub autoload_ok_bit: u16,
    /// `R_*_EFUSE_CTRL` (32-bit command/status register).
    pub efuse_ctrl: u32,
    /// Separate 32-bit data register on BE (`Some(0x0034)`), or `None` on AX (low byte of `0x0030`).
    pub efuse_data_reg: Option<u32>,
    /// Direct PCIe MMIO MAC address register on BE (`Some(0x3104)`), or `None` on AX (logical map).
    pub pcie_mac_mmio_reg: Option<u32>,
    /// Logical offset of PCIe MAC address (AX `0x400`).
    pub mac_addr_off: usize,
    /// Logical offset of `channel_plan`.
    pub channel_plan_off: usize,
    /// Logical offset of `xtal_k`.
    pub xtal_k_off: usize,
    /// Logical offset of `rfe_type`.
    pub rfe_type_off: usize,
    /// Logical offset of 2-byte `country_code`.
    pub country_code_off: usize,
    /// Logical offset of `path_a_therm` (`path_b_therm` is `+1`).
    pub therm_a_off: usize,
    /// Whether this chipset populates 6 GHz TSSI / RX gain eFuse fields.
    pub has_6ghz_cal: bool,
    /// Safe locally-administered fallback MAC used only in mock/blank-eFuse mode.
    pub fallback_mac: [u8; 6],
}

/// Complete table-driven hardware profile for a supported Realtek `rtw89` PCIe chipset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipProfile {
    /// Target chipset identifier.
    pub chipset: PcieChipset,
    /// Hardware validation tier (`HardwareVerified` vs `BringupReady`).
    pub support_tier: ChipSupportTier,
    /// Hardware MAC / PCIe register generation.
    pub mac_gen: MacGen,
    /// TXWD / CH12 FWCMD framing version.
    pub txwd_fmt: TxWdFormat,
    /// RX descriptor framing version.
    pub rxd_fmt: RxDescFormat,
    /// Fixed full data TXWD byte size (48B V0, 56B V1, 64B V2).
    pub tx_wd_size: usize,
    /// Advertised legacy/base TX descriptor size in [`crate::PcieChipInfo`].
    pub info_tx_desc_size: usize,
    /// Fixed long RX descriptor size in bytes (32B AX, 40B BE).
    pub rx_desc_size: usize,
    /// Fixed CH12 FWCMD descriptor size in bytes (24B V0, 16B V1, 24B V2).
    pub fwcmd_desc_size: usize,
    /// `true` on BE (`RTL8922AE`), where RXBD info sets `ls` without requiring `fs`.
    pub no_rxbd_fs: bool,
    /// PCIe/HAXI primary init register (`0x1000` AX, `0xB000` BE).
    pub init_cfg1: u32,
    /// `init_cfg1` bit enabling TX HCI DMA.
    pub txhci_en_bit: u32,
    /// `init_cfg1` bit enabling RX HCI DMA.
    pub rxhci_en_bit: u32,
    /// `init_cfg1` bit/mask selecting packet RXBD mode (`0` = pkt mode).
    pub rxbd_mode_bit: u32,
    /// `init_cfg1` BDRAM reset trigger bit (`0` on BE where BDRAM table is unused).
    pub rst_bdram_bit: u32,
    /// Register + bit halting bus-master PCIe/AXI transactions on teardown (`STOP_AXI_MST`/`STOP_PCIEIO`).
    pub dma_io_stop_reg: u32,
    /// Bit inside `dma_io_stop_reg` halting bus-master PCIe/AXI transactions.
    pub dma_io_stop_bit: u32,
    /// Primary DMA channel stop register (`0x1010` AX, `0xB010` BE).
    pub dma_stop1_reg: u32,
    /// TX channel stop mask inside `dma_stop1_reg`.
    pub dma_stop1_tx_mask: u32,
    /// Full TX+RX+WP stop mask inside `dma_stop1_reg`.
    pub dma_stop1_all_mask: u32,
    /// CH12 firmware channel stop bit inside `dma_stop1_reg`.
    pub dma_stop1_ch12_bit: u32,
    /// Optional secondary DMA stop register (`Some(0x11C0)` on 8852CE V1, `None` on V0/BE).
    pub dma_stop2_reg: Option<u32>,
    /// Stop mask for `dma_stop2_reg`.
    pub dma_stop2_all_mask: u32,
    /// Primary DMA busy poll register + TX busy mask.
    pub dma_busy1_reg: u32,
    /// TX channel busy mask in `dma_busy1_reg`.
    pub dma_busy1_tx_mask: u32,
    /// Optional secondary DMA busy register + mask.
    pub dma_busy2_reg: Option<u32>,
    /// Busy mask in `dma_busy2_reg`.
    pub dma_busy2_mask: u32,
    /// RX DMA busy poll register + mask.
    pub dma_busy3_reg: u32,
    /// RX channel busy mask in `dma_busy3_reg`.
    pub dma_busy3_rx_mask: u32,
    /// TXBD R/W pointer clear register 1 + mask.
    pub txbd_clr1_reg: u32,
    /// Bitmask clearing all TXBD pointers in `txbd_clr1_reg`.
    pub txbd_clr1_all: u32,
    /// Optional TXBD R/W pointer clear register 2 + mask.
    pub txbd_clr2_reg: Option<u32>,
    /// Bitmask clearing TXBD pointers in `txbd_clr2_reg`.
    pub txbd_clr2_all: u32,
    /// RXBD R/W pointer clear register + mask.
    pub rxbd_clr_reg: u32,
    /// Bitmask clearing RXQ/RPQ pointers in `rxbd_clr_reg`.
    pub rxbd_clr_all: u32,
    /// PCIe expansion / multi-tag control register + max-tag mask.
    pub exp_ctrl_reg: u32,
    /// `MAX_TAG_NUM` bitmask inside `exp_ctrl_reg`.
    pub max_tag_num_mask: u32,
    /// Optional `WP_ADDR_H_SEL0_3` base register (`Some(0x1334)` V1, `None` V0, `Some(0xB420)` BE).
    pub wp_sel_base: Option<u32>,
    /// Optional master PCIe HIMR register + active mask (`0x30B0` on V1/BE).
    pub pcie_himr0: Option<(u32, u32)>,
    /// Optional master PCIe HISR register (`0x30B4` on V1/BE).
    pub pcie_hisr0: Option<u32>,
    /// Optional secondary PCIe DMA HIMR register + active mask (`0x30B8` on BE).
    pub pcie_dma_himr: Option<(u32, u32)>,
    /// Optional secondary PCIe DMA HISR register (`0x30BC` on BE).
    pub pcie_dma_hisr: Option<u32>,
    /// Primary HAXI/PCIe interrupt mask register (`0x10B0` AX, `0xB0B0` BE).
    pub haxi_himr00: u32,
    /// Primary HAXI/PCIe interrupt status register (`0x10B4` AX, `0xB0B4` BE).
    pub haxi_hisr00: u32,
    /// Active RX/RPQ interrupt enable value for `haxi_himr00`.
    pub haxi_himr00_val: u32,
    /// Optional secondary HAXI/PCIe HIMR register (`0x11E0` V1, `0x13B0` V0).
    pub haxi_himr10: Option<u32>,
    /// Optional secondary HAXI/PCIe HISR register (`0x11E4` V1, `0x13B4` V0).
    pub haxi_hisr10: Option<u32>,
    /// MAC host interrupt mask register (`0x01A0` AX/BE).
    pub mac_himr0: u32,
    /// HCI function enable register (`0x8380` V0, `0x7880` V1/BE).
    pub hci_func_en: u32,
    /// HCI flow-control register (`0x8A00` V0, `0x1700` V1, `0x0000` unused on BE).
    pub hci_fc_ctrl: u32,
    /// DMAC function enable register (`0x8400` AX/BE).
    pub dmac_func_en: u32,
    /// CMAC function enable register (`0xC000` AX, `0x10000` BE).
    pub cmac_func_en: u32,
    /// Value written to `cmac_func_en` on start.
    pub cmac_func_en_val: u32,
    /// WL->BT coexistence hardware scoreboard register (`0x00AC` AX/BE).
    pub scoreboard_reg: u32,
    /// WCPU firmware download control/status register (`0x01E0` AX/BE).
    pub wcpu_fw_ctrl: u32,
    /// RX filter option register (`0xC420` AX, `0x11420` BE).
    pub rx_fltr_opt: u32,
    /// Control frame filter register (`0xC424` AX, `0x11424` BE).
    pub ctrl_fltr: u32,
    /// Management frame filter register (`0xC428` AX, `0x11428` BE).
    pub mgnt_fltr: u32,
    /// Data frame filter register (`0xC42C` AX, `0x1142C` BE).
    pub data_fltr: u32,
    /// WMAC RF mode bandwidth register (`0xC010` AX, `0x10010` BE).
    pub wmac_rfmod: u32,
    /// Optional TX sub-carrier register (`Some(0xC828)` AX, `None` BE).
    pub tx_sub_carrier: Option<u32>,
    /// TX rate check register (`0xC8A0` AX, `0x10828` BE).
    pub txrate_chk: u32,
    /// Best-effort data ring (`ACH0` / `CH0`).
    pub ach0: RingRegs,
    /// Management / AWDL Action ring (`CH8`).
    pub ch8: RingRegs,
    /// Firmware download & H2C ring (`CH12`).
    pub ch12: RingRegs,
    /// Primary RX packet ring (`RXQ` / `RXQ0`).
    pub rxq: RingRegs,
    /// TX Release Packet Queue ring (`RPQ` / `RPQ0`).
    pub rpq: RingRegs,
    /// Chip-specific eFuse geometry and logical offsets.
    pub efuse: EfuseProfile,
}

// ---------------------------------------------------------------------------
// Upstream BSD-3-Clause V0 (RTL8852BE) & BE (RTL8922AE) Constants
// ---------------------------------------------------------------------------

/// `RTL8852BE` V0 `R_AX_PCIE_INIT_CFG1` RX truncated 8B RXBD mode (`BIT(4)`).
pub const B_AX_RX_TRUNC_MODE_V0: u32 = 1 << 4;
/// `RTL8852BE` V0 `R_AX_PCIE_INIT_CFG1` TX truncated 8B TXBD mode (`BIT(5)`).
pub const B_AX_TX_TRUNC_MODE_V0: u32 = 1 << 5;
/// `RTL8852BE` V0 `R_AX_PCIE_INIT_CFG1` bits (`pci.h`).
pub const B_AX_TXHCI_EN_V0: u32 = 1 << 11;
/// `RTL8852BE` V0 `R_AX_PCIE_INIT_CFG1` RX HCI enable (`BIT(13)`).
pub const B_AX_RXHCI_EN_V0: u32 = 1 << 13;
/// `RTL8852BE` V0 `R_AX_PCIE_INIT_CFG1` RXBD mode (`BIT(18)`).
pub const B_AX_RXBD_MODE_V0: u32 = 1 << 18;
/// `RTL8852BE` V0 `R_AX_TXBD_RWPTR_CLR1` (`0x1014`) clear all TXBD indices (`GENMASK(10, 0)`).
pub const B_AX_TXBD_CLR1_ALL_V0: u32 = 0x0000_07FF;
/// `RTL8852BE` V0 `R_AX_PCIE_DMA_STOP1` PCIe IO stop (`BIT(20)`).
pub const B_AX_STOP_PCIEIO_V0: u32 = 1 << 20;
/// `RTL8852BE` V0 `R_AX_PCIE_EXP_CTRL` (`0x13F0`) and `MAX_TAG_NUM` mask (`GENMASK(18, 16)`).
pub const R_AX_PCIE_EXP_CTRL_V0: u32 = 0x13F0;
/// `RTL8852BE` V0 `MAX_TAG_NUM` bitmask.
pub const B_AX_MAX_TAG_NUM_V0: u32 = 0x0007_0000;
/// `RTL8852BE` V0 `R_AX_HCI_FUNC_EN` (`0x8380`).
pub const R_AX_HCI_FUNC_EN_V0: u32 = 0x8380;
/// `RTL8852BE` V0 `R_AX_HCI_FC_CTRL` (`0x8A00`).
pub const R_AX_HCI_FC_CTRL_V0: u32 = 0x8A00;
/// `RTL8852BE` V0 `R_AX_CH_PAGE_CTRL` (`0x8A04`).
pub const R_AX_CH_PAGE_CTRL_V0: u32 = 0x8A04;
/// `RTL8852BE` V0 `R_AX_ACH0_PAGE_CTRL` (`0x8A10`, 12 channel regs).
pub const R_AX_ACH0_PAGE_CTRL_V0: u32 = 0x8A10;
/// `RTL8852BE` V0 `R_AX_PUB_PAGE_CTRL1` (`0x8A90`).
pub const R_AX_PUB_PAGE_CTRL1_V0: u32 = 0x8A90;
/// `RTL8852BE` V0 `R_AX_PUB_PAGE_CTRL2` (`0x8A94`).
pub const R_AX_PUB_PAGE_CTRL2_V0: u32 = 0x8A94;
/// `RTL8852BE` V0 `R_AX_WP_PAGE_CTRL1` (`0x8AA0`).
pub const R_AX_WP_PAGE_CTRL1_V0: u32 = 0x8AA0;
/// `RTL8852BE` V0 `R_AX_WP_PAGE_CTRL2` (`0x8AA4`).
pub const R_AX_WP_PAGE_CTRL2_V0: u32 = 0x8AA4;
/// `RTL8852BE` V0 `R_AX_PCIE_DMA_BUSY1` TX check mask (`DMA_BUSY1_CHECK_V1`).
pub const DMA_BUSY1_CHECK_V0: u32 = 0x0007_0F00;
/// `RTL8852BE` V0 `R_AX_PCIE_DMA_BUSY1` RX check mask (`RPQ_BUSY | RXQ_BUSY`).
pub const DMA_BUSY1_RX_V0: u32 = 0x0000_0003;

/// `RTL8922AE` BE HAXI primary init register (`0xB000`).
pub const R_BE_HAXI_INIT_CFG1: u32 = 0xB000;
/// `R_BE_HAXI_INIT_CFG1`: TX DMA enable (`BIT(4)`).
pub const B_BE_TXDMA_EN: u32 = 1 << 4;
/// `R_BE_HAXI_INIT_CFG1`: RX DMA enable (`BIT(5)`).
pub const B_BE_RXDMA_EN: u32 = 1 << 5;
/// `R_BE_HAXI_INIT_CFG1`: stop AXI master (`BIT(7)`).
pub const B_BE_STOP_AXI_MST: u32 = 1 << 7;
/// `R_BE_HAXI_INIT_CFG1`: `B_BE_RXQ_RXBD_MODE_MASK` (`GENMASK(12, 11)`).
pub const B_BE_RXQ_RXBD_MODE_MASK: u32 = 0x0000_1800;
/// `R_BE_HAXI_INIT_CFG1`: `B_BE_SET_BDRAM_BOUND` (`BIT(16)`).
pub const B_BE_SET_BDRAM_BOUND: u32 = 1 << 16;
/// `R_BE_PLATFORM_ENABLE` (`0x0088`): `B_BE_HOLD_AFTER_RESET` (`BIT(11)`).
pub const B_BE_HOLD_AFTER_RESET: u32 = 1 << 11;
/// `R_BE_WCPU_FW_CTRL` (`0x01E0`): `B_BE_DLFW_PATH_RDY` (`BIT(0)`).
pub const B_BE_DLFW_PATH_RDY: u32 = 1 << 0;
/// `R_BE_WCPU_FW_CTRL` (`0x01E0`): `B_BE_H2C_PATH_RDY` (`BIT(1)`).
pub const B_BE_H2C_PATH_RDY: u32 = 1 << 1;
/// `R_BE_WCPU_FW_CTRL` (`0x01E0`): `B_BE_WLANCPU_FWDL_EN` (`BIT(9)`).
pub const B_BE_WLANCPU_FWDL_EN: u32 = 1 << 9;
/// `R_BE_WCPU_FW_CTRL` (`0x01E0`): `B_BE_WCPU_FWDL_STATUS_MASK` (`GENMASK(29, 26)`).
pub const B_BE_WCPU_FWDL_STATUS_MASK: u32 = 0x3C00_0000;
/// `R_BE_WCPU_FW_CTRL` (`0x01E0`): FWDL status bit shift (`26`).
pub const B_BE_WCPU_FWDL_STATUS_SHIFT: u32 = 26;
/// BE `fwdl_status_map`: WCPU FWDL ready (`2`).
pub const BE_FWDL_STATUS_FWDL_RDY: u8 = 2;
/// BE `fwdl_status_map`: WCPU FW init ready (`3`).
pub const BE_FWDL_STATUS_INIT_RDY: u8 = 3;
/// BE `fwdl_status_map`: checksum failure (`4`).
pub const BE_FWDL_STATUS_CHECKSUM_FAIL: u8 = 4;
/// BE `fwdl_status_map`: security failure 0 (`5`).
pub const BE_FWDL_STATUS_SEC_FAIL_0: u8 = 5;
/// BE `fwdl_status_map`: security failure 1 (`6`).
pub const BE_FWDL_STATUS_SEC_FAIL_1: u8 = 6;
/// BE `fwdl_status_map`: chip version mismatch (`7`).
pub const BE_FWDL_STATUS_CV_NOT_MATCH: u8 = 7;
/// `R_BE_PCIE_HIMR0` (`0x30B0`): `B_BE_HCI_AXIDMA_INT_EN0` (`BIT(5)`).
pub const B_BE_HCI_AXIDMA_INT_EN0: u32 = 1 << 5;
/// `R_BE_CTRL_FLTR` (`0x11424`, 1-bit-per-subtype): drop all control frames.
pub const BE_RX_FLTR_CTRL_NONE: u32 = 0x0000;
/// `R_BE_MGNT_FLTR` (`0x11428`, 1-bit-per-subtype): accept Action frames (`BIT(13)`).
pub const BE_RX_FLTR_MGNT_ACTION_ONLY: u32 = 1 << 13;
/// `R_BE_DATA_FLTR` (`0x1142C`, 1-bit-per-subtype): accept Data (`BIT(0)`) + QoS Data (`BIT(8)`).
pub const BE_RX_FLTR_DATA_ONLY: u32 = (1 << 0) | (1 << 8);
/// `R_BE_*_FLTR` (`[15:0]`): sniffer pass-all mask (`0xFFFF`).
pub const BE_RX_FLTR_FRAME_TO_HOST: u32 = 0xFFFF;
/// `R_BE_HAXI_DMA_STOP1` (`0xB010`).
pub const R_BE_HAXI_DMA_STOP1: u32 = 0xB010;
/// `R_BE_HAXI_DMA_STOP1`: all TX channels `CH0..CH14` (`0x0000_7FFF`).
pub const B_BE_TX_STOP1_MASK: u32 = 0x0000_7FFF;
/// `R_BE_HAXI_DMA_STOP1`: `B_BE_STOP_WPDMA | B_BE_TX_STOP1_MASK`.
pub const B_BE_DMA_STOP1_ALL: u32 = 0x8000_7FFF;
/// `R_BE_HAXI_DMA_STOP1`: CH12 stop bit (`BIT(12)`).
pub const B_BE_STOP_CH12: u32 = 1 << 12;
/// `R_BE_TXBD_RWPTR_CLR1` (`0xB014`).
pub const R_BE_TXBD_RWPTR_CLR1: u32 = 0xB014;
/// `R_BE_RXBD_RWPTR_CLR1_V1` (`0xB018`).
pub const R_BE_RXBD_RWPTR_CLR1_V1: u32 = 0xB018;
/// `R_BE_HAXI_DMA_BUSY1` (`0xB01C`).
pub const R_BE_HAXI_DMA_BUSY1: u32 = 0xB01C;
/// `R_BE_HAXI_EXP_CTRL_V1` (`0xB020`).
pub const R_BE_HAXI_EXP_CTRL_V1: u32 = 0xB020;
/// `R_BE_PCIE_HIMR0` (`0x30B0`) / `HISR0` (`0x30B4`).
pub const R_BE_PCIE_HIMR0: u32 = 0x30B0;
/// `R_BE_PCIE_HISR0` (`0x30B4`).
pub const R_BE_PCIE_HISR0: u32 = 0x30B4;
/// `R_BE_PCIE_DMA_IMR_0_V1` (`0x30B8`) / `ISR` (`0x30BC`).
pub const R_BE_PCIE_DMA_IMR_0_V1: u32 = 0x30B8;
/// `R_BE_PCIE_DMA_ISR_0_V1` (`0x30BC`).
pub const R_BE_PCIE_DMA_ISR_0_V1: u32 = 0x30BC;
/// `R_BE_HAXI_HIMR00` (`0xB0B0`) / `HISR00` (`0xB0B4`).
pub const R_BE_HAXI_HIMR00: u32 = 0xB0B0;
/// `R_BE_HAXI_HISR00` (`0xB0B4`).
pub const R_BE_HAXI_HISR00: u32 = 0xB0B4;
/// `R_BE_CMAC_FUNC_EN` (`0x10000`).
pub const R_BE_CMAC_FUNC_EN: u32 = 0x10000;
/// `R_BE_WMAC_RFMOD` (`0x10010`).
pub const R_BE_WMAC_RFMOD: u32 = 0x10010;
/// `R_BE_TXRATE_CHK` (`0x10828`).
pub const R_BE_TXRATE_CHK: u32 = 0x10828;
/// `R_BE_RX_FLTR_OPT` (`0x11420`).
pub const R_BE_RX_FLTR_OPT: u32 = 0x11420;
/// `R_BE_CTRL_FLTR` (`0x11424`).
pub const R_BE_CTRL_FLTR: u32 = 0x11424;
/// `R_BE_MGNT_FLTR` (`0x11428`).
pub const R_BE_MGNT_FLTR: u32 = 0x11428;
/// `R_BE_DATA_FLTR` (`0x1142C`).
pub const R_BE_DATA_FLTR: u32 = 0x1142C;
/// `RTL8922AE` PCIe direct hardware MAC address MMIO base (`0x3104..0x3109`).
pub const R_BE_PCIE_EFUSE_MAC_ADDR: u32 = 0x3104;

/// Fixed byte size of the V0 TXWD (`RTL8852BE`: 24B `txwd_body` + 24B `txwd_info`).
pub const RTW89_TXWD_V0_FULL_SIZE: usize = 48;
/// Fixed byte size of the V0 CH12 FWCMD TXWD (`RTL8852BE`: 24B `txwd_body`).
pub const RTW89_FWCMD_TXDESC_V0_SIZE: usize = 24;
/// Fixed byte size of the V0 PCIe TX address info (`rtw89_pci_tx_addr_info_32`).
pub const RTW89_PCI_TXADDR_INFO_V0_SIZE: usize = 8;
/// Fixed byte size of the V2 TXWD (`RTL8922AE`: 32B `txwd_body_v2` + 32B `txwd_info_v2`).
pub const RTW89_TXWD_V2_FULL_SIZE: usize = 64;
/// Fixed byte size of the V2 CH12 FWCMD / short RXD (`rtw89_rxdesc_short_v2`).
pub const RTW89_RX_DESC_V2_SHORT_SIZE: usize = 24;
/// Fixed byte size of the V2 long RXD (`rtw89_rxdesc_long_v2`).
pub const RTW89_RX_DESC_V2_LONG_SIZE: usize = 40;

/// Hardware-verified profile for **Realtek RTL8852CE (`10EC:C852`, AX-MAC PCIe V1)**.
pub const PROFILE_RTL8852CE: ChipProfile = ChipProfile {
    chipset: PcieChipset::Rtl8852ce,
    support_tier: ChipSupportTier::HardwareVerified,
    mac_gen: MacGen::AxV1,
    txwd_fmt: TxWdFormat::V1,
    rxd_fmt: RxDescFormat::AxV1,
    tx_wd_size: 56,
    info_tx_desc_size: 48,
    rx_desc_size: 32,
    fwcmd_desc_size: 16,
    no_rxbd_fs: false,
    init_cfg1: r::R_AX_HAXI_INIT_CFG1,
    txhci_en_bit: r::B_AX_TXHCI_EN_V1,
    rxhci_en_bit: r::B_AX_RXHCI_EN_V1,
    rxbd_mode_bit: r::B_AX_RXBD_MODE_V1,
    rst_bdram_bit: r::B_AX_RST_BDRAM,
    dma_io_stop_reg: r::R_AX_HAXI_INIT_CFG1,
    dma_io_stop_bit: r::B_AX_STOP_AXI_MST,
    dma_stop1_reg: r::R_AX_HAXI_DMA_STOP1,
    dma_stop1_tx_mask: r::B_AX_TX_STOP1_ALL,
    dma_stop1_all_mask: r::B_AX_DMA_STOP1_ALL,
    dma_stop1_ch12_bit: r::B_AX_STOP_CH12,
    dma_stop2_reg: Some(r::R_AX_HAXI_DMA_STOP2),
    dma_stop2_all_mask: r::B_AX_TX_STOP2_ALL,
    dma_busy1_reg: r::R_AX_HAXI_DMA_BUSY1,
    dma_busy1_tx_mask: r::B_AX_DMA_BUSY1_TX_MASK,
    dma_busy2_reg: Some(r::R_AX_HAXI_DMA_BUSY2),
    dma_busy2_mask: r::B_AX_TX_STOP2_ALL,
    dma_busy3_reg: r::R_AX_HAXI_DMA_BUSY3,
    dma_busy3_rx_mask: r::B_AX_RXDMA_BUSY_MASK,
    txbd_clr1_reg: r::R_AX_TXBD_RWPTR_CLR1,
    txbd_clr1_all: r::B_AX_TXBD_CLR1_ALL,
    txbd_clr2_reg: Some(r::R_AX_TXBD_RWPTR_CLR2_V1),
    txbd_clr2_all: r::B_AX_TXBD_CLR2_ALL,
    rxbd_clr_reg: r::R_AX_RXBD_RWPTR_CLR_V1,
    rxbd_clr_all: r::B_AX_RXBD_CLR_ALL,
    exp_ctrl_reg: r::R_AX_HAXI_EXP_CTRL,
    max_tag_num_mask: r::B_AX_MAX_TAG_NUM_V1_MASK,
    wp_sel_base: Some(r::R_AX_WP_ADDR_H_SEL0_3),
    pcie_himr0: Some((
        r::R_AX_PCIE_HIMR00_V1,
        r::B_AX_HCI_AXIDMA_INT_EN | r::B_AX_HS1ISR_IND_INT_EN | r::B_AX_HS0ISR_IND_INT_EN,
    )),
    pcie_hisr0: Some(r::R_AX_PCIE_HISR00_V1),
    pcie_dma_himr: None,
    pcie_dma_hisr: None,
    haxi_himr00: r::R_AX_HAXI_HIMR00,
    haxi_hisr00: r::R_AX_HAXI_HISR00,
    haxi_himr00_val: r::B_AX_RXDMA_INT_EN
        | r::B_AX_RPQDMA_INT_EN
        | r::B_AX_RDU_INT_EN
        | r::B_AX_RPQBD_FULL_INT_EN,
    haxi_himr10: Some(r::R_AX_HAXI_HIMR10),
    haxi_hisr10: Some(0x11E4),
    mac_himr0: r::R_AX_HIMR0,
    hci_func_en: r::R_AX_HCI_FUNC_EN_V1,
    hci_fc_ctrl: r::R_AX_HCI_FC_CTRL_V1,
    dmac_func_en: r::R_AX_DMAC_FUNC_EN,
    cmac_func_en: r::R_AX_CMAC_FUNC_EN,
    cmac_func_en_val: r::CMAC_FUNC_EN_8852C,
    scoreboard_reg: 0x00AC,
    wcpu_fw_ctrl: r::R_AX_WCPU_FW_CTRL,
    rx_fltr_opt: r::R_AX_RX_FLTR_OPT,
    ctrl_fltr: r::R_AX_CTRL_FLTR,
    mgnt_fltr: r::R_AX_MGNT_FLTR,
    data_fltr: r::R_AX_DATA_FLTR,
    wmac_rfmod: r::R_AX_WMAC_RFMOD,
    tx_sub_carrier: Some(r::R_AX_TX_SUB_CARRIER_VALUE),
    txrate_chk: r::R_AX_TXRATE_CHK,
    ach0: RingRegs {
        num: r::R_AX_ACH0_TXBD_NUM,
        idx: r::R_AX_ACH0_TXBD_IDX,
        desa_l: r::R_AX_ACH0_TXBD_DESA_L_V1,
        bdram: Some((r::R_AX_ACH0_BDRAM_CTRL_V1, r::encode_bdram(0, 5, 2))),
    },
    ch8: RingRegs {
        num: r::R_AX_CH8_TXBD_NUM,
        idx: r::R_AX_CH8_TXBD_IDX,
        desa_l: r::R_AX_CH8_TXBD_DESA_L_V1,
        bdram: Some((r::R_AX_CH8_BDRAM_CTRL_V1, r::encode_bdram(40, 5, 1))),
    },
    ch12: RingRegs {
        num: r::R_AX_CH12_TXBD_NUM,
        idx: r::R_AX_CH12_TXBD_IDX,
        desa_l: r::R_AX_CH12_TXBD_DESA_L_V1,
        bdram: Some((r::R_AX_CH12_BDRAM_CTRL_V1, r::encode_bdram(60, 4, 1))),
    },
    rxq: RingRegs {
        num: r::R_AX_RXQ_RXBD_NUM_V1,
        idx: r::R_AX_RXQ_RXBD_IDX_V1,
        desa_l: r::R_AX_RXQ_RXBD_DESA_L_V1,
        bdram: None,
    },
    rpq: RingRegs {
        num: r::R_AX_RPQ_RXBD_NUM_V1,
        idx: r::R_AX_RPQ_RXBD_IDX_V1,
        desa_l: r::R_AX_RPQ_RXBD_DESA_L_V1,
        bdram: None,
    },
    efuse: EfuseProfile {
        physical_size: 1216,
        logical_size: 2048,
        sec_ctrl_size: 4,
        sys_wl_efuse_ctrl: 0x000A,
        autoload_ok_bit: 1 << 5,
        efuse_ctrl: 0x0030,
        efuse_data_reg: None,
        pcie_mac_mmio_reg: None,
        mac_addr_off: 0x400,
        channel_plan_off: 0x2B8,
        xtal_k_off: 0x2B9,
        rfe_type_off: 0x2CA,
        country_code_off: 0x2CB,
        therm_a_off: 0x2D0,
        has_6ghz_cal: true,
        fallback_mac: [0x02, 0x88, 0x52, 0xCE, 0x00, 0x01],
    },
};

/// Bringup-ready profile for **Realtek RTL8852BE (`10EC:B852`, AX-MAC PCIe V0)**.
pub const PROFILE_RTL8852BE: ChipProfile = ChipProfile {
    chipset: PcieChipset::Rtl8852be,
    support_tier: ChipSupportTier::BringupReady,
    mac_gen: MacGen::AxV0,
    txwd_fmt: TxWdFormat::V0,
    rxd_fmt: RxDescFormat::AxV1,
    tx_wd_size: RTW89_TXWD_V0_FULL_SIZE,
    info_tx_desc_size: RTW89_TXWD_V0_FULL_SIZE,
    rx_desc_size: 32,
    fwcmd_desc_size: RTW89_FWCMD_TXDESC_V0_SIZE,
    no_rxbd_fs: false,
    init_cfg1: r::R_AX_HAXI_INIT_CFG1,
    txhci_en_bit: B_AX_TXHCI_EN_V0,
    rxhci_en_bit: B_AX_RXHCI_EN_V0,
    rxbd_mode_bit: B_AX_RXBD_MODE_V0,
    rst_bdram_bit: r::B_AX_RST_BDRAM,
    dma_io_stop_reg: r::R_AX_HAXI_DMA_STOP1,
    dma_io_stop_bit: B_AX_STOP_PCIEIO_V0,
    dma_stop1_reg: r::R_AX_HAXI_DMA_STOP1,
    dma_stop1_tx_mask: 0x0007_0F00, // ACH0..3, CH8, CH9, CH12 (V0 single-band)
    dma_stop1_all_mask: B_AX_STOP_PCIEIO_V0 | 0x000F_0F03,
    dma_stop1_ch12_bit: r::B_AX_STOP_CH12,
    dma_stop2_reg: None,
    dma_stop2_all_mask: 0,
    dma_busy1_reg: r::R_AX_HAXI_DMA_BUSY1,
    dma_busy1_tx_mask: DMA_BUSY1_CHECK_V0,
    dma_busy2_reg: None,
    dma_busy2_mask: 0,
    dma_busy3_reg: r::R_AX_HAXI_DMA_BUSY1,
    dma_busy3_rx_mask: DMA_BUSY1_RX_V0,
    txbd_clr1_reg: r::R_AX_TXBD_RWPTR_CLR1,
    txbd_clr1_all: B_AX_TXBD_CLR1_ALL_V0,
    txbd_clr2_reg: None,
    txbd_clr2_all: 0,
    rxbd_clr_reg: 0x1018, // R_AX_RXBD_RWPTR_CLR (V0)
    rxbd_clr_all: r::B_AX_RXBD_CLR_ALL,
    exp_ctrl_reg: R_AX_PCIE_EXP_CTRL_V0,
    max_tag_num_mask: B_AX_MAX_TAG_NUM_V0,
    wp_sel_base: None,
    pcie_himr0: None,
    pcie_hisr0: None,
    pcie_dma_himr: None,
    pcie_dma_hisr: None,
    haxi_himr00: 0x10B0, // R_AX_PCIE_HIMR00 (V0)
    haxi_hisr00: 0x10B4, // R_AX_PCIE_HISR00 (V0)
    haxi_himr00_val: r::B_AX_RXDMA_INT_EN
        | r::B_AX_RPQDMA_INT_EN
        | r::B_AX_RDU_INT_EN
        | r::B_AX_RPQBD_FULL_INT_EN,
    haxi_himr10: Some(0x13B0), // R_AX_PCIE_HIMR10 (V0)
    haxi_hisr10: Some(0x13B4), // R_AX_PCIE_HISR10 (V0)
    mac_himr0: r::R_AX_HIMR0,
    hci_func_en: R_AX_HCI_FUNC_EN_V0,
    hci_fc_ctrl: R_AX_HCI_FC_CTRL_V0,
    dmac_func_en: r::R_AX_DMAC_FUNC_EN,
    cmac_func_en: r::R_AX_CMAC_FUNC_EN,
    cmac_func_en_val: r::CMAC_FUNC_EN_8852C,
    scoreboard_reg: 0x00AC,
    wcpu_fw_ctrl: r::R_AX_WCPU_FW_CTRL,
    rx_fltr_opt: r::R_AX_RX_FLTR_OPT,
    ctrl_fltr: r::R_AX_CTRL_FLTR,
    mgnt_fltr: r::R_AX_MGNT_FLTR,
    data_fltr: r::R_AX_DATA_FLTR,
    wmac_rfmod: r::R_AX_WMAC_RFMOD,
    tx_sub_carrier: Some(r::R_AX_TX_SUB_CARRIER_VALUE),
    txrate_chk: r::R_AX_TXRATE_CHK,
    ach0: RingRegs {
        num: r::R_AX_ACH0_TXBD_NUM,
        idx: r::R_AX_ACH0_TXBD_IDX,
        desa_l: 0x1110, // R_AX_ACH0_TXBD_DESA_L (V0)
        bdram: Some((0x1200, r::encode_bdram(0, 5, 2))),
    },
    ch8: RingRegs {
        num: r::R_AX_CH8_TXBD_NUM,
        idx: r::R_AX_CH8_TXBD_IDX,
        desa_l: 0x1150, // R_AX_CH8_TXBD_DESA_L (V0)
        bdram: Some((0x1220, r::encode_bdram(40, 5, 1))),
    },
    ch12: RingRegs {
        num: r::R_AX_CH12_TXBD_NUM,
        idx: r::R_AX_CH12_TXBD_IDX,
        desa_l: 0x1160, // R_AX_CH12_TXBD_DESA_L (V0)
        bdram: Some((0x1228, r::encode_bdram(60, 4, 1))),
    },
    rxq: RingRegs {
        num: 0x1020,    // R_AX_RXQ_RXBD_NUM (V0)
        idx: 0x1050,    // R_AX_RXQ_RXBD_IDX (V0)
        desa_l: 0x1100, // R_AX_RXQ_RXBD_DESA_L (V0)
        bdram: None,
    },
    rpq: RingRegs {
        num: 0x1022,    // R_AX_RPQ_RXBD_NUM (V0)
        idx: 0x1054,    // R_AX_RPQ_RXBD_IDX (V0)
        desa_l: 0x1108, // R_AX_RPQ_RXBD_DESA_L (V0)
        bdram: None,
    },
    efuse: EfuseProfile {
        physical_size: 1216,
        logical_size: 2048,
        sec_ctrl_size: 4,
        sys_wl_efuse_ctrl: 0x000A,
        autoload_ok_bit: 1 << 5,
        efuse_ctrl: 0x0030,
        efuse_data_reg: None,
        pcie_mac_mmio_reg: None,
        mac_addr_off: 0x400,
        channel_plan_off: 0x2B8,
        xtal_k_off: 0x2B9,
        rfe_type_off: 0x2CA,
        country_code_off: 0x2CB,
        therm_a_off: 0x2D0,
        has_6ghz_cal: false,
        fallback_mac: [0x02, 0x88, 0x52, 0xBE, 0x00, 0x01],
    },
};

/// Bringup-ready profile for **Realtek RTL8922AE (`10EC:8922`, BE-MAC PCIe V2)**.
pub const PROFILE_RTL8922AE: ChipProfile = ChipProfile {
    chipset: PcieChipset::Rtl8922ae,
    support_tier: ChipSupportTier::BringupReady,
    mac_gen: MacGen::Be,
    txwd_fmt: TxWdFormat::V2,
    rxd_fmt: RxDescFormat::BeV2,
    tx_wd_size: RTW89_TXWD_V2_FULL_SIZE,
    info_tx_desc_size: RTW89_TXWD_V2_FULL_SIZE,
    rx_desc_size: RTW89_RX_DESC_V2_LONG_SIZE,
    fwcmd_desc_size: RTW89_RX_DESC_V2_SHORT_SIZE,
    no_rxbd_fs: true,
    init_cfg1: R_BE_HAXI_INIT_CFG1,
    txhci_en_bit: B_BE_TXDMA_EN,
    rxhci_en_bit: B_BE_RXDMA_EN,
    rxbd_mode_bit: B_BE_RXQ_RXBD_MODE_MASK,
    rst_bdram_bit: 0, // BE uses no BDRAM table (`bd_ram_table = NULL`)
    dma_io_stop_reg: R_BE_HAXI_INIT_CFG1,
    dma_io_stop_bit: B_BE_STOP_AXI_MST,
    dma_stop1_reg: R_BE_HAXI_DMA_STOP1,
    dma_stop1_tx_mask: B_BE_TX_STOP1_MASK,
    dma_stop1_all_mask: B_BE_DMA_STOP1_ALL,
    dma_stop1_ch12_bit: B_BE_STOP_CH12,
    dma_stop2_reg: None,
    dma_stop2_all_mask: 0,
    dma_busy1_reg: R_BE_HAXI_DMA_BUSY1,
    dma_busy1_tx_mask: B_BE_TX_STOP1_MASK,
    dma_busy2_reg: None,
    dma_busy2_mask: 0,
    dma_busy3_reg: R_BE_HAXI_DMA_BUSY1,
    dma_busy3_rx_mask: (1 << 16) | (1 << 17), // B_BE_RXQ0_BUSY_V1 | B_BE_RPQ0_BUSY_V1
    txbd_clr1_reg: R_BE_TXBD_RWPTR_CLR1,
    txbd_clr1_all: B_BE_TX_STOP1_MASK,
    txbd_clr2_reg: None,
    txbd_clr2_all: 0,
    rxbd_clr_reg: R_BE_RXBD_RWPTR_CLR1_V1,
    rxbd_clr_all: 0x03, // B_BE_CLR_RXQ0_IDX | B_BE_CLR_RPQ0_IDX
    exp_ctrl_reg: R_BE_HAXI_EXP_CTRL_V1,
    max_tag_num_mask: 0x0000_000F, // B_BE_MAX_TAG_NUM_MASK
    wp_sel_base: Some(0xB420),     // R_BE_WP_ADDR_H_SEL0_3_V1
    pcie_himr0: Some((R_BE_PCIE_HIMR0, B_BE_HCI_AXIDMA_INT_EN0)),
    pcie_hisr0: Some(R_BE_PCIE_HISR0),
    pcie_dma_himr: Some((R_BE_PCIE_DMA_IMR_0_V1, (1 << 16) | (1 << 17))),
    pcie_dma_hisr: Some(R_BE_PCIE_DMA_ISR_0_V1),
    haxi_himr00: R_BE_HAXI_HIMR00,
    haxi_hisr00: R_BE_HAXI_HISR00,
    haxi_himr00_val: (1 << 0) | (1 << 1),
    haxi_himr10: None,
    haxi_hisr10: None,
    mac_himr0: 0x01A0, // R_BE_HIMR0
    hci_func_en: r::R_AX_HCI_FUNC_EN_V1,
    hci_fc_ctrl: 0,
    dmac_func_en: r::R_AX_DMAC_FUNC_EN,
    cmac_func_en: R_BE_CMAC_FUNC_EN,
    cmac_func_en_val: r::CMAC_FUNC_EN_8852C,
    scoreboard_reg: 0x00AC, // R_BE_SCOREBOARD
    wcpu_fw_ctrl: 0x01E0,   // R_BE_WCPU_FW_CTRL
    rx_fltr_opt: R_BE_RX_FLTR_OPT,
    ctrl_fltr: R_BE_CTRL_FLTR,
    mgnt_fltr: R_BE_MGNT_FLTR,
    data_fltr: R_BE_DATA_FLTR,
    wmac_rfmod: R_BE_WMAC_RFMOD,
    tx_sub_carrier: None,
    txrate_chk: R_BE_TXRATE_CHK,
    ach0: RingRegs {
        num: 0xB030,
        idx: 0xB100,
        desa_l: 0xB200,
        bdram: None,
    },
    ch8: RingRegs {
        num: 0xB040,
        idx: 0xB120,
        desa_l: 0xB240,
        bdram: None,
    },
    ch12: RingRegs {
        num: 0xB048,
        idx: 0xB130,
        desa_l: 0xB260,
        bdram: None,
    },
    rxq: RingRegs {
        num: 0xB050,
        idx: 0xB160,
        desa_l: 0xB300,
        bdram: None,
    },
    rpq: RingRegs {
        num: 0xB052,
        idx: 0xB164,
        desa_l: 0xB308,
        bdram: None,
    },
    efuse: EfuseProfile {
        physical_size: 0x1300,
        logical_size: 1024,
        sec_ctrl_size: 0,
        sys_wl_efuse_ctrl: 0x000A,
        autoload_ok_bit: 1 << 11, // B_BE_OTP_AUTOLOAD_RPT (reg.h)
        efuse_ctrl: 0x0030,
        efuse_data_reg: Some(0x0034),
        pcie_mac_mmio_reg: Some(R_BE_PCIE_EFUSE_MAC_ADDR),
        mac_addr_off: 0x001A,
        channel_plan_off: 0x0B8,
        xtal_k_off: 0x0B9,
        rfe_type_off: 0x0CA,
        country_code_off: 0x000,
        therm_a_off: 0x0D0,
        has_6ghz_cal: true,
        fallback_mac: [0x02, 0x00, 0x89, 0x22, 0xAE, 0x01],
    },
};

/// Returns the static table-driven [`ChipProfile`] for `rtw89` `chipset`.
pub const fn chip_profile(chipset: PcieChipset) -> &'static ChipProfile {
    match chipset {
        PcieChipset::Rtl8852ce => &PROFILE_RTL8852CE,
        PcieChipset::Rtl8852be => &PROFILE_RTL8852BE,
        PcieChipset::Rtl8922ae => &PROFILE_RTL8922AE,
        PcieChipset::Rtl8821ae => {
            panic!("RTL8821AE uses the experimental rtlwifi backend, not an rtw89 ChipProfile")
        }
    }
}

// ---------------------------------------------------------------------------
// BSD-3-Clause Framing Codecs for V0 (RTL8852BE) and V2 (RTL8922AE)
// ---------------------------------------------------------------------------

/// Encodes the 8-byte V0 `rtw89_pci_tx_addr_info_32` (`RTL8852BE`, `pci.c:rtw89_pci_fill_txaddr_info`).
pub fn encode_txaddr_info_v0(dma_addr: u64, pkt_len: usize) -> [u8; RTW89_PCI_TXADDR_INFO_V0_SIZE] {
    let dma_lo = (dma_addr & 0xFFFF_FFFF) as u32;
    let dma_hi = ((dma_addr >> 32) & 0xFF) as u16;
    // RTW89_PCI_ADDR_MSDU_LS (BIT(15)) | RTW89_PCI_ADDR_NUM(1) | HIGH_MASK[13:6]
    let option: u16 = 0x8001 | (dma_hi << 6);
    let mut out = [0u8; RTW89_PCI_TXADDR_INFO_V0_SIZE];
    out[0..2].copy_from_slice(&(pkt_len as u16).to_le_bytes());
    out[2..4].copy_from_slice(&option.to_le_bytes());
    out[4..8].copy_from_slice(&dma_lo.to_le_bytes());
    out
}

/// Encodes the 48-byte V0 TXWD (`RTL8852BE`: 24B `rtw89_txwd_body` + 24B `rtw89_txwd_info`,
/// `core.c:rtw89_core_fill_txdesc`).
pub fn encode_txwd_v0(wd: &Rtw89TxWdV1) -> [u8; RTW89_TXWD_V0_FULL_SIZE] {
    let body0: u32 = ((wd.wp_offset as u32) << 24)
        | ((wd.en_wd_info as u32) << 22)
        | ((wd.fw_dl as u32) << 20)
        | (((wd.ch_dma as u32) & 0x0F) << 16)
        | (((wd.hdr_llc_len as u32) & 0x1F) << 11)
        | ((wd.wd_page as u32) << 7);
    let body2: u32 = ((wd.pkt_size as u32) & 0x3FFF)
        | (((wd.qsel as u32) & 0x3F) << 17)
        | ((wd.tid_indicate as u32) << 23)
        | (((wd.mac_id as u32) & 0x7F) << 24);
    let body3: u32 =
        ((wd.sw_seq as u32) & 0x0FFF) | ((wd.agg_en as u32) << 12) | ((wd.bk as u32) << 13);

    // V0 `rtw89_txwd_info`: `info0..info5` share the exact `struct rtw89_txwd_info` layout
    // with V1 (`txrx.h`, `core.c:rtw89_core_fill_txdesc`), with V0 rate fields in `info0`.
    let info0: u32 = ((wd.use_rate as u32) << 30)
        | (((wd.data_bw as u32) & 0x03) << 28)
        | (((wd.gi_ltf as u32) & 0x07) << 25)
        | (((wd.data_rate as u32) & 0x01FF) << 16)
        | ((wd.stbc as u32) << 12)
        | ((wd.ldpc as u32) << 11)
        | ((wd.dis_data_fb as u32) << 10)
        | (((wd.port as u32) & 0x07) << 4);
    let info1: u32 = (wd.ampdu_num as u32)
        | (((wd.data_retry_lowest_rate as u32) & 0x01FF) << 16)
        | (((wd.tx_cnt_lmt as u32) & 0x3F) << 25)
        | ((wd.tx_cnt_lmt_en as u32) << 31);
    let info2: u32 = ((wd.ampdu_density as u32) & 0x07) << 18;
    let info3: u32 = 0;
    let info4: u32 =
        ((wd.sw_define as u32) & 0x0F) | ((wd.rts_en as u32) << 27) | ((wd.hw_rts_en as u32) << 31);

    let words = [
        body0, 0, body2, body3, 0, 0, info0, info1, info2, info3, info4, 0,
    ];
    let mut out = [0u8; RTW89_TXWD_V0_FULL_SIZE];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Encodes the 24-byte V0 CH12 FWCMD TXWD (`RTL8852BE`: `rtw89_txwd_body` with `en_wd_info=0`).
pub const fn encode_fwcmd_txdesc_v0(
    pkt_size: u16,
    is_fwdl: bool,
) -> [u8; RTW89_FWCMD_TXDESC_V0_SIZE] {
    let body0: u32 = ((is_fwdl as u32) << 20) | (12u32 << 16); // CH12
    let body2: u32 = (pkt_size as u32) & 0x3FFF;
    let b0 = body0.to_le_bytes();
    let b2 = body2.to_le_bytes();
    [
        b0[0], b0[1], b0[2], b0[3], 0, 0, 0, 0, b2[0], b2[1], b2[2], b2[3], 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0,
    ]
}

/// Encodes the 64-byte V2 TXWD (`RTL8922AE`: 32B `rtw89_txwd_body_v2` + 32B `rtw89_txwd_info_v2`,
/// `core.c:rtw89_core_fill_txdesc_v2` & `txrx.h`).
pub fn encode_txwd_v2(wd: &Rtw89TxWdV1) -> [u8; RTW89_TXWD_V2_FULL_SIZE] {
    let body0: u32 = (((wd.wp_offset as u32) & 0x0F) << 24)
        | ((wd.en_wd_info as u32) << 22)
        | (((wd.ch_dma as u32) & 0x0F) << 16)
        | (((wd.hdr_llc_len as u32) & 0x1F) << 11)
        | ((wd.wd_page as u32) << 7);
    let body1: u32 = ((wd.addr_info_nr as u32) & 0x3F) << 26;
    let body2: u32 = ((wd.pkt_size as u32) & 0x3FFF)
        | ((wd.agg_en as u32) << 14)
        | ((wd.bk as u32) << 15)
        | (((wd.qsel as u32) & 0x3F) << 17)
        | ((wd.tid_indicate as u32) << 23)
        | ((wd.mac_id as u32) << 24);
    let body3: u32 = (wd.sw_seq as u32) & 0x0FFF;
    // BE_TXD_BODY7: USERATE_SEL[31], DATA_BW[30:28], DATARATE[27:16], GI_LTF[15:13]
    let be_rate = ax_to_be_hw_rate(wd.data_rate);
    let body7: u32 = ((wd.use_rate as u32) << 31)
        | (((wd.data_bw as u32) & 0x07) << 28)
        | (((be_rate as u32) & 0x0FFF) << 16)
        | (((wd.gi_ltf as u32) & 0x07) << 13);

    // BE_TXD_INFO0..4
    let info0: u32 = (((wd.port as u32) & 0x07) << 4)
        | ((wd.dis_data_fb as u32) << 10)
        | ((wd.ldpc as u32) << 11)
        | ((wd.stbc as u32) << 12)
        | (((wd.tx_cnt_lmt as u32) & 0x3F) << 16)
        | ((wd.tx_cnt_lmt_en as u32) << 22);
    let be_low_rate = ax_to_be_hw_rate(wd.data_retry_lowest_rate);
    let info1: u32 = ((wd.ampdu_num as u32) & 0xFF)
        | (((be_low_rate as u32) & 0x0FFF) << 16)
        | (((wd.sw_define as u32) & 0x0F) << 28);
    let info2: u32 = ((wd.ampdu_density as u32) & 0x07) << 18;
    let info4: u32 = ((wd.rts_en as u32) << 27) | ((wd.hw_rts_en as u32) << 31);

    let words = [
        body0, body1, body2, body3, 0, 0, 0, body7, info0, info1, info2, 0, info4, 0, 0, 0,
    ];
    let mut out = [0u8; RTW89_TXWD_V2_FULL_SIZE];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Converts an AX-format `hw_rate` (`mode[8:7] | nss[6:4] | mcs[3:0]`) to BE-format
/// (`mode[10:8] | nss[7:5] | mcs[4:0]`, `txrx.h`).
pub const fn ax_to_be_hw_rate(ax_rate: u16) -> u16 {
    let mode = (ax_rate >> 7) & 0x03;
    if mode == 0 {
        ax_rate & 0x0F
    } else if mode == 1 {
        (1 << 8) | (ax_rate & 0x1F)
    } else {
        let nss = (ax_rate >> 4) & 0x07;
        let mcs = ax_rate & 0x0F;
        (mode << 8) | (nss << 5) | mcs
    }
}

/// Converts a BE-format `hw_rate` (`mode[10:8] | nss[7:5] | mcs[4:0]`) back to AX-format
/// so shared rate-ladder and `rtw89_decode_rate` logic stays unified across AX and BE chips.
pub const fn be_to_ax_hw_rate(be_rate: u16) -> u16 {
    let mode = (be_rate >> 8) & 0x07;
    match mode {
        0 => be_rate & 0x0F,
        1 => (1 << 7) | (be_rate & 0x1F),
        2 | 3 => (mode << 7) | (((be_rate >> 5) & 0x07) << 4) | (be_rate & 0x0F),
        // Clamp EHT (mode=4) onto HE representation for shared rate reporting.
        _ => (3 << 7) | (((be_rate >> 5) & 0x07) << 4) | (be_rate & 0x0F),
    }
}

/// Encodes the 24-byte V2 CH12 FWCMD TXWD (`RTL8922AE`: `rtw89_core_fill_txdesc_fwcmd_v2`).
pub const fn encode_fwcmd_txdesc_v2(
    pkt_size: u16,
    is_fwdl: bool,
) -> [u8; RTW89_RX_DESC_V2_SHORT_SIZE] {
    let pkt_type = if is_fwdl { 14u32 } else { 13u32 };
    let dword0: u32 = ((pkt_size as u32) & 0x3FFF) | ((pkt_type & 0x3F) << 24);
    let b0 = dword0.to_le_bytes();
    let mut out = [0u8; RTW89_RX_DESC_V2_SHORT_SIZE];
    out[0] = b0[0];
    out[1] = b0[1];
    out[2] = b0[2];
    out[3] = b0[3];
    out
}

/// Decodes a BE-MAC V2 RX descriptor (`rtw89_rxdesc_short_v2` 24B / `rtw89_rxdesc_long_v2` 40B,
/// `core.c:rtw89_core_query_rxdesc_v2`) into normalized `(Rtw89RxDescV1, payload_offset_from_rxd)`.
pub fn decode_rxd_v2(raw: &[u8]) -> Result<(Rtw89RxDescV1, usize)> {
    if raw.len() < RTW89_RX_DESC_V2_SHORT_SIZE {
        return Err(PcieRadioError::Descriptor(format!(
            "truncated BE RXD v2: {} < {RTW89_RX_DESC_V2_SHORT_SIZE}",
            raw.len()
        )));
    }
    let w = |i: usize| -> u32 {
        let o = i * 4;
        u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]])
    };
    let w0 = w(0);
    let w2 = w(2);
    let w3 = w(3);
    let w4 = w(4);
    let w5 = w(5);

    let pkt_size = (w0 & 0x3FFF) as u16;
    let shift = ((w0 >> 14) & 0x03) as u8;
    let drv_info_sz = ((w0 >> 18) & 0x03) as u8;
    let hdr_cnv_sz = ((w0 >> 20) & 0x03) as u8;
    let phy_rpt_sz = ((w0 >> 22) & 0x03) as u8;
    let pkt_type = ((w0 >> 24) & 0x3F) as u8;
    let long_rxd = ((w0 >> 31) & 1) != 0;

    let rxd_len = if long_rxd {
        if raw.len() < RTW89_RX_DESC_V2_LONG_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "truncated BE long RXD v2: {} < {RTW89_RX_DESC_V2_LONG_SIZE}",
                raw.len()
            )));
        }
        RTW89_RX_DESC_V2_LONG_SIZE
    } else {
        RTW89_RX_DESC_V2_SHORT_SIZE
    };

    let payload_off = rxd_len
        + ((shift as usize) << 1)
        + ((drv_info_sz as usize) << 3)
        + ((phy_rpt_sz as usize) << 3)
        + ((hdr_cnv_sz as usize) << 4);

    let be_rate = ((w4 >> 20) & 0x0FFF) as u16;
    let norm = Rtw89RxDescV1 {
        pkt_size,
        shift,
        drv_info_size: drv_info_sz,
        pkt_type,
        long_rxd,
        frame_type: ((w2 >> 10) & 0x03) as u8,
        mac_id: (w2 & 0xFF) as u8,
        crc32_err: ((w3 >> 6) & 1) != 0,
        icv_err: ((w3 >> 7) & 1) != 0,
        a1_match: ((w3 >> 10) & 1) != 0,
        ampdu: ((w3 >> 11) & 1) != 0,
        bw: ((w4 >> 12) & 0x07) as u8,
        gi_ltf: ((w4 >> 16) & 0x07) as u8,
        data_rate: be_to_ax_hw_rate(be_rate),
        freerun_cnt: w5,
        ..Default::default()
    };
    Ok((norm, payload_off))
}

/// Encodes a 40-byte BE-MAC long RX descriptor (`rtw89_rxdesc_long_v2`) for hardware-free testing.
pub fn encode_rxd_v2_long(
    pkt_size: u16,
    pkt_type: u8,
    bw: u8,
    gi_ltf: u8,
    ax_data_rate: u16,
    freerun_cnt: u32,
    crc32_err: bool,
) -> [u8; RTW89_RX_DESC_V2_LONG_SIZE] {
    let w0: u32 = ((pkt_size as u32) & 0x3FFF) | (((pkt_type as u32) & 0x3F) << 24) | (1u32 << 31);
    let w3: u32 = (crc32_err as u32) << 6;
    let be_rate = ax_to_be_hw_rate(ax_data_rate);
    let w4: u32 = (((bw as u32) & 0x07) << 12)
        | (((gi_ltf as u32) & 0x07) << 16)
        | (((be_rate as u32) & 0x0FFF) << 20);
    let mut out = [0u8; RTW89_RX_DESC_V2_LONG_SIZE];
    out[0..4].copy_from_slice(&w0.to_le_bytes());
    out[12..16].copy_from_slice(&w3.to_le_bytes());
    out[16..20].copy_from_slice(&w4.to_le_bytes());
    out[20..24].copy_from_slice(&freerun_cnt.to_le_bytes());
    out
}

/// Encodes a complete TXWD page (`TXWD + 8B tx_wp_info + tx_addr_info`) for any [`TxWdFormat`],
/// returning the total encoded length in `out`.
pub fn encode_tx_wd_page_for_fmt(
    fmt: TxWdFormat,
    wd: &mut Rtw89TxWdV1,
    wp_seq: u16,
    data_addr: u64,
    payload_len: usize,
    out: &mut [u8],
) -> Result<usize> {
    use justdrop_radio_proto::rtw89_desc::{
        RTW89_PCI_TXWP_INFO_SIZE, RTW89_TXWD_V1_FULL_SIZE, Rtw89PciTxWpInfo,
    };
    let mut ai_buf = [0u8; 60];
    let (wd_size, ai_len) = match fmt {
        TxWdFormat::V0 => {
            wd.addr_info_nr = 1;
            let ai = encode_txaddr_info_v0(data_addr, payload_len);
            ai_buf[..RTW89_PCI_TXADDR_INFO_V0_SIZE].copy_from_slice(&ai);
            (RTW89_TXWD_V0_FULL_SIZE, RTW89_PCI_TXADDR_INFO_V0_SIZE)
        }
        TxWdFormat::V1 => {
            let (ai_len, nr) = encode_txaddr_info_v1_into(data_addr, payload_len, &mut ai_buf)
                .map_err(PcieRadioError::Descriptor)?;
            wd.addr_info_nr = nr;
            (RTW89_TXWD_V1_FULL_SIZE, ai_len)
        }
        TxWdFormat::V2 => {
            let (ai_len, nr) = encode_txaddr_info_v1_into(data_addr, payload_len, &mut ai_buf)
                .map_err(PcieRadioError::Descriptor)?;
            wd.addr_info_nr = nr;
            (RTW89_TXWD_V2_FULL_SIZE, ai_len)
        }
    };
    let wp_end = wd_size + RTW89_PCI_TXWP_INFO_SIZE;
    let total = wp_end + ai_len;
    if total > out.len() {
        return Err(PcieRadioError::Descriptor(format!(
            "TXWD page overflow ({total} > {})",
            out.len()
        )));
    }
    match fmt {
        TxWdFormat::V0 => out[..RTW89_TXWD_V0_FULL_SIZE].copy_from_slice(&encode_txwd_v0(wd)),
        TxWdFormat::V1 => out[..RTW89_TXWD_V1_FULL_SIZE].copy_from_slice(&wd.encode()),
        TxWdFormat::V2 => out[..RTW89_TXWD_V2_FULL_SIZE].copy_from_slice(&encode_txwd_v2(wd)),
    }
    let _ = RTW89_PCI_TXADDR_INFO_V1_SIZE;
    out[wd_size..wp_end].copy_from_slice(&Rtw89PciTxWpInfo::single_valid(wp_seq).encode());
    out[wp_end..total].copy_from_slice(&ai_buf[..ai_len]);
    Ok(total)
}
