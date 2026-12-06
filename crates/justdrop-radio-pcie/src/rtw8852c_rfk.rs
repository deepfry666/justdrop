// SPDX-License-Identifier: BSD-3-Clause
//! Realtek **RTL8852CE (`10EC:C852`)** Baseband (BB), RF (A-die SWSI V1 + D-die direct),
//! NCTL, TX power, 5 GHz Minimal Bluetooth Coexistence (BTC/PTA), RFK (RCK / DACK / RX DCK /
//! IQK / TSSI), and channel-tuning sequences.
//!
//! All register addresses, bitmasks, sequences, and algorithms are derived directly from
//! upstream Linux `drivers/net/wireless/realtek/rtw89/` (`rtw8852c.c`, `rtw8852c_rfk.c`,
//! `phy.c`, `mac.c`, `coex.c`, `reg.h`) strictly under the **BSD-3-Clause** license option
//! (`GPL-2.0 OR BSD-3-Clause`).

use crate::error::{PcieRadioError, Result};
use crate::rtw8852c_efuse::{Rtl8852cEfuse, gain_offset_idx};
use crate::rtw8852c_tables::{
    self, BB_GAIN_TABLE_8852C, BB_INIT_TABLE_8852C, NCTL_INIT_TABLE_8852C, RADIOA_INIT_TABLE_8852C,
    RADIOB_INIT_TABLE_8852C, RfkOp, TXPWR_BYRATE_8852C, TXPWR_LMT_2G_1TX_MAC_DEFAULT,
    TXPWR_LMT_2G_2TX_MAC_DEFAULT, TXPWR_LMT_5G_1TX_MAC_DEFAULT, TXPWR_LMT_5G_2TX_MAC_DEFAULT,
    TXPWR_TRACK_2GA_N, TXPWR_TRACK_2GA_P, TXPWR_TRACK_2GB_N, TXPWR_TRACK_2GB_P, TXPWR_TRACK_5GA_N,
    TXPWR_TRACK_5GA_P, TXPWR_TRACK_5GB_N, TXPWR_TRACK_5GB_P,
};
use justdrop_radio_proto::ChannelBandwidth;

// ---------------------------------------------------------------------------
// 1. Minimal MMIO Abstraction Trait
// ---------------------------------------------------------------------------

/// Minimal BAR2 MMIO + batch-write + delay abstraction for RTL8852CE eFuse, BB/RF,
/// BTC, RFK, and channel-tuning routines.
pub trait Rtw89Mmio {
    /// Reads a 32-bit little-endian register at BAR2 byte offset `off`.
    fn read32(&self, off: u32) -> Result<u32>;
    /// Writes a 32-bit little-endian register at BAR2 byte offset `off`.
    fn write32(&self, off: u32, val: u32) -> Result<()>;
    /// Writes a 16-bit little-endian register at BAR2 byte offset `off`.
    fn write16(&self, off: u32, val: u16) -> Result<()>;
    /// Writes an 8-bit register at BAR2 byte offset `off`.
    fn write8(&self, off: u32, val: u8) -> Result<()>;
    /// Reads an 8-bit register at BAR2 byte offset `off`.
    fn read8(&self, off: u32) -> Result<u8>;
    /// Reads a 16-bit little-endian register at BAR2 byte offset `off`.
    fn read16(&self, off: u32) -> Result<u16>;
    /// Performs a read-modify-write of the unshifted field `val` into `mask` at BAR2 offset `off`.
    fn write32_mask(&self, off: u32, mask: u32, val: u32) -> Result<()>;
    /// Writes a batch of `(bar_offset, value)` 32-bit MMIO registers (using
    /// `IOCTL_REGPROXY_BATCH_REG` when available, or falling back to single writes).
    fn batch_write32(&self, ops: &[(u32, u32)]) -> Result<()>;
    /// Delays execution by `us` microseconds.
    fn delay_us(&self, us: u32);

    /// Mapped primary BAR2 length in bytes (defaults to `0x10_0000` = 1 MiB for real RTL8852CE).
    fn bar_length(&self) -> u64 {
        0x10_0000
    }

    /// Returns `true` when backed by an in-memory mock transport (`MockRegProxyTransport`),
    /// allowing bounded RFK/eFuse polling loops to take fast safe paths.
    fn is_mock(&self) -> bool {
        false
    }
}

/// Summary of which essential RFK calibration stages executed during [`run_essential_rfk_8852c`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rtl8852cRfkSummary {
    /// RC calibration (`rtw8852c_rck`) completed.
    pub rck_done: bool,
    /// DAC/ADC calibration (`rtw8852c_dack`: DRCK + ADDCK + S0/S1 DACK) completed.
    pub dack_done: bool,
    /// RX DC offset calibration (`rtw8852c_rx_dck`) completed.
    pub rxdck_done: bool,
    /// TX/RX I/Q imbalance & LO leakage calibration (`rtw8852c_iqk`) completed.
    pub iqk_done: bool,
    /// TSSI closed-loop TX power calibration (`rtw8852c_tssi`) completed.
    pub tssi_done: bool,
    /// `true` when RFK was safely skipped on a mock or 64 KiB BAR transport.
    pub skipped_mock: bool,
}

// ---------------------------------------------------------------------------
// 2. Upstream BSD-3-Clause RTL8852C Register & Bitfield Constants
// ---------------------------------------------------------------------------

const BB_CR_BASE: u32 = 0x10000;
const RF_BASE_ADDR: [u32; 2] = [0xE000, 0xF000];
const RF_ADDR_ADSEL_MASK: u32 = 1 << 16;
const RFREG_MASK: u32 = 0x000F_FFFF;
const BYPASS_CR_DATA: u32 = 0xDEAD_BEEF;
const MAX_BATCH_CHUNK: usize = 1024;

// PHY conditional table header / branch opcodes (`phy.h`).
const PHY_HEADLINE_VALID: u32 = 0xF;
const PHY_COND_BRANCH_IF: u32 = 0x8;
const PHY_COND_BRANCH_ELIF: u32 = 0x9;
const PHY_COND_BRANCH_ELSE: u32 = 0xA;
const PHY_COND_BRANCH_END: u32 = 0xB;
const PHY_COND_CHECK: u32 = 0x4;
const PHY_COND_DONT_CARE: u8 = 0xFF;

// System / XTAL-SI / Scoreboard MAC registers (`reg.h`, `mac.h`).
const R_AX_SCOREBOARD: u32 = 0x00AC;
const B_AX_TOGGLE: u32 = 1 << 31;
const B_MAC_AX_SB_FW_MASK: u32 = 0x7F00_0000;
const B_MAC_AX_SB_DRV_MASK: u32 = 0x00FF_FFFF;
const B_MAC_AX_BTGS1_NOTIFY: u32 = 1 << 0;
const MAC_AX_NOTIFY_TP_MAJOR: u32 = 0x81;

const BTC_WSCB_ACTIVE: u32 = 1 << 0;
const BTC_WSCB_ON: u32 = 1 << 1;
const BTC_WSCB_WLRFK: u32 = 1 << 11;

const R_AX_SYS_CFG1: u32 = 0x00F0;
const B_AX_CHIP_VER_MASK: u32 = 0x0000_F000;

const R_AX_WLAN_XTAL_SI_CTRL: u32 = 0x0270;
const B_AX_WL_XTAL_SI_CMD_POLL: u32 = 1 << 31;
const XTAL_SI_NORMAL_WRITE: u32 = 0;
const XTAL_SI_XTAL_SC_XI: u8 = 0x04;
const XTAL_SI_XTAL_SC_XO: u8 = 0x05;

// CMAC channel & BTC/PTA MAC registers (`reg.h`).
const R_AX_WMAC_RFMOD: u32 = 0xC010;
const B_AX_WMAC_RFMOD_MASK: u8 = 0x03;
const R_AX_TX_SUB_CARRIER_VALUE: u32 = 0xC088;
const R_AX_CCA_CFG_0: u32 = 0xC340;
const B_AX_BTCCA_EN: u16 = 1 << 5;
const B_AX_BTCCA_BRK_TXOP_EN: u16 = 1 << 9;
const R_AX_TXRATE_CHK: u32 = 0xC628;
const B_AX_BAND_MODE: u8 = 1 << 4;
const B_AX_RTS_LIMIT_IN_OFDM6: u8 = 1 << 1;
const B_AX_CHECK_CCK_EN: u8 = 1 << 0;
const R_AX_BT_PLT: u32 = 0xC67C;
const B_AX_TX_PLT_GNT_WL: u16 = 1 << 0;
const B_AX_RX_PLT_GNT_WL: u16 = 1 << 4;

// TX Power MAC registers (`reg.h`).
const R_AX_PWR_RATE_CTRL: u32 = 0xD200;
const R_AX_PWR_RATE_OFST_CTRL: u32 = 0xD204;
const R_AX_PWR_COEXT_CTRL: u32 = 0xD220;
const R_AX_PWR_UL_CTRL0: u32 = 0xD240;
const R_AX_PWR_UL_CTRL2: u32 = 0xD248;
const R_AX_PWR_UL_TB_1T: u32 = 0xD28C;
const R_AX_PWR_UL_TB_2T: u32 = 0xD290;
const R_AX_PWR_BY_RATE: u32 = 0xD2C0;
const R_AX_PWR_LMT: u32 = 0xD2EC;
const R_AX_PWR_RU_LMT: u32 = 0xD33C;
const R_AX_PWR_MACID_LMT_TABLE0: u32 = 0xD36C;
const R_AX_PWR_MACID_LMT_TABLE127: u32 = 0xD568;
const R_AX_TSSI_CTRL_HEAD: u32 = 0xD908;
const R_AX_TSSI_CTRL_TAIL: u32 = 0xD95C;

// TMAC TX path MAC registers (`reg.h`).
const R_AX_PATH_COM0: u32 = 0xD800;
const R_AX_MACID_ANT_TABLE: u32 = 0xDC00;
const R_AX_MACID_ANT_TABLE_LAST: u32 = 0xDDFC;

// PTA / BTC MAC registers (`reg.h`).
const R_AX_BTC_CFG: u32 = 0xDA00;
const B_AX_BTC_EN: u32 = 1 << 31;
const B_AX_BTC_MODE_MASK: u32 = 0x0300_0000;
const B_AX_BTG_LNA1_GAIN_SEL: u32 = 1 << 16;
const R_AX_RTK_MODE_CFG_V1: u32 = 0xDA04;
const B_AX_SAMPLE_CLK_MASK: u32 = 0x0000_00FF;
const MAC_AX_RTK_RATE: u32 = 5;
const R_AX_BT_CNT_CFG: u32 = 0xDA10;
const B_AX_BT_CNT_RST_V1: u32 = 1 << 1;
const B_AX_BT_CNT_EN: u32 = 1 << 0;
const R_BTC_COEX_WL_REQ: u32 = 0xDA24;
const B_BTC_TX_BCN_HI: u32 = 1 << 22;
const B_BTC_RSP_ACK_HI: u32 = 1 << 10;
const R_AX_BT_BREAK_TABLE: u32 = 0xDA44;
const BTC_BREAK_PARAM: u32 = 0xF0FF_FFFF;
const R_AX_GNT_SW_CTRL: u32 = 0xDA48;

// `R_AX_GNT_SW_CTRL` bit definitions (`reg.h`).
const B_AX_WL_ACT_VAL: u32 = 1 << 19;
const B_AX_WL_ACT_SWCTRL: u32 = 1 << 18;
const B_AX_GNT_BT_RX_VAL: u32 = 1 << 17;
const B_AX_GNT_BT_RX_SWCTRL: u32 = 1 << 16;
const B_AX_GNT_BT_TX_VAL: u32 = 1 << 15;
const B_AX_GNT_BT_TX_SWCTRL: u32 = 1 << 14;
const B_AX_GNT_WL_RX_VAL: u32 = 1 << 13;
const B_AX_GNT_WL_RX_SWCTRL: u32 = 1 << 12;
const B_AX_GNT_WL_TX_VAL: u32 = 1 << 11;
const B_AX_GNT_WL_TX_SWCTRL: u32 = 1 << 10;
const B_AX_GNT_BT_RFC_S1_VAL: u32 = 1 << 9;
const B_AX_GNT_BT_RFC_S1_SWCTRL: u32 = 1 << 8;
const B_AX_GNT_WL_RFC_S1_VAL: u32 = 1 << 7;
const B_AX_GNT_WL_RFC_S1_SWCTRL: u32 = 1 << 6;
const B_AX_GNT_BT_RFC_S0_VAL: u32 = 1 << 5;
const B_AX_GNT_BT_RFC_S0_SWCTRL: u32 = 1 << 4;
const B_AX_GNT_WL_RFC_S0_VAL: u32 = 1 << 3;
const B_AX_GNT_WL_RFC_S0_SWCTRL: u32 = 1 << 2;
const B_AX_GNT_WL_BB_VAL: u32 = 1 << 1;
const B_AX_GNT_WL_BB_SWCTRL: u32 = 1 << 0;

// SWSI V1 BB registers (offset from `BB_CR_BASE`).
const R_SWSI_DATA_V1: u32 = 0x0370;
const R_SWSI_BIT_MASK_V1: u32 = 0x0374;
const R_SWSI_READ_ADDR_V1: u32 = 0x0378;
const B_SWSI_READ_ADDR_V1: u32 = 0x0000_07FF;
const R_SWSI_V1: u32 = 0x174C;
const B_SWSI_W_BUSY_V1: u32 = 1 << 24;
const B_SWSI_R_BUSY_V1: u32 = 1 << 25;
const B_SWSI_R_DATA_DONE_V1: u32 = 1 << 26;

// BB control / GPIO / reset / channel / BW / spur / RFK registers (offset from `BB_CR_BASE`).
const R_UPD_P0: u32 = 0x0000;
const B_UPD_P0_EN: u32 = 1 << 31;
const R_ANAPAR_PW15: u32 = 0x030C;
const B_ANAPAR_PW15: u32 = 0xFF00_0000;
const R_ANAPAR: u32 = 0x032C;
const B_ANAPAR_15: u32 = 0xFFFF_0000;
const R_RFE_E_A2: u32 = 0x0334;
const R_RFE_O_SEL_A2: u32 = 0x0338;
const R_RFE_SEL0_A2: u32 = 0x033C;
const R_RFE_SEL32_A2: u32 = 0x0340;
const R_UPD_CLK_ADC: u32 = 0x0700;
const B_ENABLE_CCK: u32 = 1 << 5;
const R_RSTB_ASYNC: u32 = 0x0704;
const B_RSTB_ASYNC_ALL: u32 = 1 << 1;
const R_MAC_PIN_SEL: u32 = 0x0734;
const B_CH_IDX_SEG0: u32 = 0x00FF_0000;
const R_PMAC_GNT: u32 = 0x0980;
const B_PMAC_GNT_P1: u32 = 0x001E_0000;
const B_PMAC_GNT_P2: u32 = 0x3C00_0000;
const R_MAC_SEL: u32 = 0x09A4;
const B_MAC_SEL_MOD: u32 = 0x0000_001C;
const R_DBCC_80P80_SEL_EVM_RPT: u32 = 0x0A10;
const R_DBCC_80P80_SEL_EVM_RPT2: u32 = 0x2A10;
const R_PD_CTRL: u32 = 0x0C3C;
const B_PD_HIT_DIS: u32 = 1 << 9;
const R_IOQ_IQK_DPK: u32 = 0x0C60;
const R_GNT_BT_WGT_EN: u32 = 0x0C6C;
const B_GNT_BT_WGT_EN: u32 = 1 << 21;
const R_PD_ARBITER_OFF: u32 = 0x0C80;
const B_PD_ARBITER_OFF: u32 = 1 << 31;
const R_SNDCCA_A1: u32 = 0x0C9C;
const B_SNDCCA_A1_EN: u32 = 0x000F_F000;
const R_SNDCCA_A2: u32 = 0x0CA0;
const B_SNDCCA_A2_VAL: u32 = 0x000F_F000;
const R_RXHT_MCS_LIMIT: u32 = 0x0D18;
const B_RXHT_MCS_LIMIT: u32 = 0x0000_0300;
const B_RXVHT_MCS_LIMIT: u32 = 0x0060_0000;
const R_RXHE: u32 = 0x0D80;
const B_RXHE_USER_MAX: u32 = 0x0000_3FC0;
const B_RXHE_MAX_NSS: u32 = 0x0001_C000;
const B_RXHETB_MAX_NSS: u32 = 0x0380_0000;
const R_S0_HW_SI_DIS: u32 = 0x1200;
const R_S1_HW_SI_DIS: u32 = 0x3200;
const B_HW_SI_DIS_W_R_TRIG: u32 = 0x7000_0000;
const R_P0_RXCK: u32 = 0x12A0;
const B_P0_TXCK_ON: u32 = 1 << 15;
const B_P0_TXCK_VAL: u32 = 0x0000_7000;
const B_P0_RXCK_ON: u32 = 1 << 19;
const B_P0_RXCK_VAL: u32 = 0x0007_0000;
const R_P0_NRBW: u32 = 0x12B8;
const B_P0_NRBW_DBG: u32 = 1 << 30;
const R_P1_DBGMOD: u32 = 0x32B8;
const B_P1_DBGMOD_ON: u32 = 1 << 30;
const R_ADC_FIFO: u32 = 0x20FC;
const B_ADC_FIFO_RST: u32 = 0xFF00_0000;
const B_ADC_FIFO_RXK: u32 = 0xFFFF_0000;
const B_ADC_FIFO_A0: u32 = 1 << 16;
const B_ADC_FIFO_A1: u32 = 1 << 20;
const B_ADC_FIFO_A2: u32 = 1 << 24;
const B_ADC_FIFO_A3: u32 = 1 << 28;
const R_RXCCA_V1: u32 = 0x2320;
const B_RXCCA_DIS_V1: u32 = 1 << 0;
const R_RPL_OFST: u32 = 0x2340;
const B_RPL_OFST_MASK: u32 = 0x0000_7F00;
const R_MUIC: u32 = 0x40F8;
const B_MUIC_EN: u32 = 1 << 0;
const R_SEG0CSI: u32 = 0x42AC;
const B_SEG0CSI_IDX: u32 = 0x0000_07FF;
const R_SEG0CSI_EN: u32 = 0x42C4;
const B_SEG0CSI_EN: u32 = 1 << 23;
const R_BT_DYN_DC_EST_EN: u32 = 0x441C;
const B_BT_DYN_DC_EST_EN_MSK: u32 = 1 << 31;
const R_T2F_GI_COMB: u32 = 0x4424;
const B_T2F_GI_COMB_EN: u32 = 1 << 2;
const R_ASSIGN_SBD_OPT: u32 = 0x4450;
const B_ASSIGN_SBD_OPT_EN: u32 = 1 << 24;
const R_PATH0_G_TIA0_LNA6_OP1DB_V1: u32 = 0x4694;
const B_PATH0_R_G_OFST_MASK: u32 = 0x00FF_0000;
const R_CDD_EVM_CHK_EN: u32 = 0x46C0;
const B_CDD_EVM_CHK_EN: u32 = 1 << 0;
const R_P0_AGC_CTL: u32 = 0x4730;
const B_P0_AGC_EN: u32 = 1 << 31;
const R_PATH0_BAND_SEL_V1: u32 = 0x4738;
const B_PATH0_BAND_SEL_MSK_V1: u32 = 1 << 17;
const B_PATH0_BT_SHARE_V1: u32 = 1 << 19;
const B_PATH0_BTG_PATH_V1: u32 = 1 << 22;
const R_PATH1_G_LNA6_OP1DB_V1: u32 = 0x476C;
const B_PATH1_G_LNA6_OP1DB_V1: u32 = 0xFF00_0000;
const R_PATH1_G_TIA0_LNA6_OP1DB_V1: u32 = 0x4778;
const B_PATH1_G_TIA0_LNA6_OP1DB_V1: u32 = 0x0000_00FF;
const R_2P4G_BAND: u32 = 0x4970;
const B_2P4G_BAND_SEL: u32 = 1 << 1;
const R_FC0_BW: u32 = 0x4974;
const B_FC0_BW_SET: u32 = 0xC000_0000;
const B_ANT_RX_BT_SEG0: u32 = 0x03C0_0000;
const B_ANT_RX_1RCCA_SEG1: u32 = 0x003C_0000;
const B_ANT_RX_1RCCA_SEG0: u32 = 0x0003_C000;
const B_FC0_BW_INV: u32 = 0x0000_007F;
const R_CHBW_MOD: u32 = 0x4978;
const B_BT_SHARE: u32 = 1 << 14;
const B_CHBW_MOD_SBW: u32 = 0x0000_3000;
const B_CHBW_MOD_PRICH: u32 = 0x0000_0F00;
const B_ANT_RX_SEG0: u32 = 0x0000_000F;
const R_PD_BOOST_EN: u32 = 0x49E8;
const B_PD_BOOST_EN: u32 = 1 << 7;
const R_BK_FC0_INV_V1: u32 = 0x4A1C;
const R_CCK_FC0_INV_V1: u32 = 0x4A20;
const B_SCO_FC0_INV_MSK_V1: u32 = 0x0007_FFFF;
const R_P1_AGC_CTL: u32 = 0x4A9C;
const B_P1_AGC_EN: u32 = 1 << 31;
const R_PATH1_BAND_SEL_V1: u32 = 0x4AA4;
const B_PATH1_BAND_SEL_MSK_V1: u32 = 1 << 17;
const B_PATH1_BT_SHARE_V1: u32 = 1 << 19;
const B_PATH1_BTG_PATH_V1: u32 = 1 << 22;
const R_PATH0_5MDET: u32 = 0x4C4C;
const R_PATH1_5MDET: u32 = 0x4D10;
const B_PATH_5MDET_TH: u32 = 0x0000_003F;
const B_PATH_5MDET_SB0: u32 = 1 << 6;
const B_PATH_5MDET_SB2: u32 = 1 << 8;
const B_PATH_5MDET_EN: u32 = 1 << 12;
const R_RPL_BIAS_COMP: u32 = 0x4DF0;
const B_RPL_BIAS_COMP_MASK: u32 = 0x0000_00FF;
const R_RPL_PATHAB: u32 = 0x4E0C;
const B_RPL_PATHA_MASK: u32 = 0x0000_FF00;
const B_RPL_PATHB_MASK: u32 = 0x00FF_0000;
const R_RSSI_M_PATHAB: u32 = 0x4E2C;
const B_RSSI_M_PATHA_MASK: u32 = 0x0000_00FF;
const B_RSSI_M_PATHB_MASK: u32 = 0x0000_FF00;
const R_FC0_V1: u32 = 0x4E30;
const B_FC0_MSK_V1: u32 = 0x0000_1FFF;
const B_RX_BW40_2XFFT_EN_MSK_V1: u32 = 1 << 26;
const R_P0_TSSI_ADC_CLK: u32 = 0x566C;
const R_P1_TSSI_ADC_CLK: u32 = 0x766C;
const B_TSSI_ADC_CLK: u32 = 0x0003_0000;
const R_UPD_CLK: u32 = 0x5670;
const B_DPD_GDIS: u32 = 1 << 13;
const B_DPD_DIS: u32 = 1 << 14;
const B_ACK_VAL: u32 = 0x6000_0000;
const B_DAC_VAL: u32 = 1 << 31;
const R_TXPWRB: u32 = 0x56CC;
const R_P1_TXPWRB: u32 = 0x76CC;
const B_TXPWRB_MAX: u32 = 0x0000_01FF;
const R_P0_TMETER: u32 = 0x5810;
const R_P1_TMETER: u32 = 0x7810;
const B_TMETER_VAL: u32 = 0x0000_FC00;
const B_TMETER_DIS: u32 = 1 << 16;
const B_TMETER_TRK: u32 = 1 << 24;
const R_P0_TSSI_TRK: u32 = 0x5818;
const B_P0_TSSI_TRK_EN: u32 = 1 << 30;
const R_P0_RFCTM: u32 = 0x5864;
const R_P1_RFCTM: u32 = 0x7864;
const B_RFCTM_VAL: u32 = 0x03F0_0000;
const B_RFCTM_RDY: u32 = 1 << 26;
const B_P0_TRSW_B: u32 = 1 << 0;
const B_P0_TRSW_A: u32 = 1 << 1;
const B_P0_TRSW_X: u32 = 1 << 2;
const B_P0_TRSW_SO_A2: u32 = 0x0000_00E0;
const R_P0_PATH_RST: u32 = 0x58AC;
const R_P1_PATH_RST: u32 = 0x78AC;
const R_P0_TXPW_RSTB: u32 = 0x58DC;
const R_P1_TXPW_RSTB: u32 = 0x78DC;
const B_TXPW_RSTB_TSSI_MANON: u32 = 0xC000_0000;
const R_P0_DAC_COMP_POST_DPD_EN: u32 = 0x58F8;
const R_P1_DAC_COMP_POST_DPD_EN: u32 = 0x78F8;
const B_DAC_COMP_POST_DPD_EN: u32 = 1 << 31;
const R_P0_TSSI_BASE: u32 = 0x5C00;
const R_TSSI_THOF: u32 = 0x7C00;

// NCTL / IQK / KIP BB registers.
const R_NCTL_CFG: u32 = 0x8000;
const R_NCTL_RPT: u32 = 0x8008;
const R_NCTL_N1: u32 = 0x8010;
const B_NCTL_N1_CIP: u32 = 0x0000_00FF;
const R_IQK_DIF4: u32 = 0x802C;
const B_IQK_DIF4_TXT: u32 = 0x0000_0FFF;
const IQK_DF4_TXT_8_25MHZ: u32 = 0x021;
const R_KIP_SYSCFG: u32 = 0x8088;
const R_COEF_SEL: u32 = 0x8104;
const B_COEF_SEL_IQC: u32 = 1 << 0;
const R_TXIQC: u32 = 0x8138;
const R_RXIQC: u32 = 0x813C;
const R_CFIR_LUT: u32 = 0x8154;
const B_CFIR_LUT_GP: u32 = 0x0000_0003;
const B_CFIR_LUT_G2: u32 = 1 << 2;
const B_CFIR_LUT_GP_V1: u32 = 0x0000_0007;
const B_CFIR_LUT_G3: u32 = 1 << 3;
const B_CFIR_LUT_SET: u32 = 1 << 4;
const B_CFIR_LUT_SEL: u32 = 1 << 8;
const R_KIP_IQP: u32 = 0x81CC;
const B_KIP_IQP_IQSW: u32 = 0x0000_003F;
const R_IQKINF: u32 = 0x9FE0;
const B_IQKINF_VER: u32 = 0xFF00_0000;
const R_IQKCH: u32 = 0x9FE4;
const B_IQKCH_BAND: u32 = 0x0000_000F;
const B_IQKCH_BW: u32 = 0x0000_00F0;
const B_IQKCH_CH: u32 = 0x0000_FF00;
const R_IQKINF2: u32 = 0x9FE8;
const B_IQKINF2_NCTLV: u32 = 0x0000_00FF;

// DACK / DRCK / ADDCK / CFCH BB registers.
const R_DCOF0: u32 = 0xC000;
const B_DCOF0_V: u32 = 0x0000_001E;
const R_DCOF1: u32 = 0xC004;
const B_DCOF1_S: u32 = 1 << 0;
const R_DCOF8: u32 = 0xC020;
const B_DCOF8_V: u32 = 0x0000_001E;
const R_DACK_S0P0: u32 = 0xC040;
const B_DACK_S0P0_OK: u32 = 1 << 31;
const R_DACK_BIAS00: u32 = 0xC048;
const B_DACK_BIAS00: u32 = 0x0000_0FFC;
const R_DACK_S0P2: u32 = 0xC05C;
const B_DACK_S0P2_OK: u32 = 1 << 2;
const B_DACK_S0M0: u32 = 0xFF00_0000;
const R_DACK_DADCK00: u32 = 0xC060;
const B_DACK_DADCK00: u32 = 0xFF00_0000;
const R_DACK_S0P1: u32 = 0xC064;
const B_DACK_S0P1_OK: u32 = 1 << 31;
const R_DACK_BIAS01: u32 = 0xC06C;
const B_DACK_BIAS01: u32 = 0x0000_0FFC;
const R_DACK_S0P3: u32 = 0xC080;
const B_DACK_S0P3_OK: u32 = 1 << 2;
const B_DACK_S0M1: u32 = 0xFF00_0000;
const R_DACK_DADCK01: u32 = 0xC084;
const B_DACK_DADCK01: u32 = 0xFF00_0000;
const R_DRCK: u32 = 0xC0C4;
const B_DRCK_VAL: u32 = 0x0000_001F;
const B_DRCK_EN: u32 = 1 << 6;
const B_DRCK_IDLE: u32 = 1 << 9;
const B_DRCK_MUL: u32 = 0x003E_0000;
const R_DRCK_RES: u32 = 0xC0C8;
const B_DRCK_RES: u32 = 0x000F_8000;
const R_P0_CFCH_BW0: u32 = 0xC0D4;
const B_P0_CFCH_CTL: u32 = 0x0000_0780;
const B_P0_CFCH_EN: u32 = 0x0000_7800;
const B_P0_CFCH_BW0: u32 = 0x0C00_0000;
const R_P0_CFCH_BW1: u32 = 0xC0D8;
const B_P0_CFCH_BW1: u32 = 0x0000_01E0;
const R_ADCMOD: u32 = 0xC0E8;
const B_ADCMOD_LP: u32 = 0xFFFF_0000;
const R_ADDCK0: u32 = 0xC0F4;
const B_ADDCK0_RST: u32 = 1 << 2;
const B_ADDCK0_EN: u32 = 1 << 4;
const B_ADDCK0: u32 = 0x0000_0300;
const R_ADDCK0_RL: u32 = 0xC0F8;
const B_ADDCK0_RL0: u32 = 0x0003_FF00;
const B_ADDCK0_RL1: u32 = 0x0FFC_0000;
const B_ADDCK0_RLS: u32 = 0x3000_0000;
const R_ADDCKR0: u32 = 0xC0FC;
const B_ADDCKR0_A1: u32 = 0x0000_03FF;
const B_ADDCKR0_A0: u32 = 0x000F_FC00;
const R_DACK10: u32 = 0xC100;
const B_DACK10: u32 = 0x0000_001E;
const R_DACK1_K: u32 = 0xC104;
const B_DACK1_EN: u32 = 1 << 0;
const R_DACK11: u32 = 0xC120;
const B_DACK11: u32 = 0x0000_001E;
const R_DACK_S1P0: u32 = 0xC140;
const B_DACK_S1P0_OK: u32 = 1 << 31;
const R_DACK_BIAS10: u32 = 0xC148;
const B_DACK_BIAS10: u32 = 0x0000_0FFC;
const R_DACK_S1P2: u32 = 0xC15C;
const B_DACK_S1P2_OK: u32 = 1 << 2;
const B_DACK10S: u32 = 0xFF00_0000;
const R_DACK_DADCK10: u32 = 0xC160;
const B_DACK_DADCK10: u32 = 0xFF00_0000;
const R_DACK_S1P1: u32 = 0xC164;
const B_DACK_S1P1_OK: u32 = 1 << 31;
const R_DACK_BIAS11: u32 = 0xC16C;
const B_DACK_BIAS11: u32 = 0x0000_0FFC;
const R_DACK_S1P3: u32 = 0xC180;
const B_DACK_S1P3_OK: u32 = 1 << 2;
const B_DACK11S: u32 = 0xFF00_0000;
const R_DACK_DADCK11: u32 = 0xC184;
const B_DACK_DADCK11: u32 = 0xFF00_0000;
const R_ADDCK1: u32 = 0xC1F4;
const R_ADDCK1_RL: u32 = 0xC1F8;
const R_ADDCKR1: u32 = 0xC1FC;

// RF registers (A-die `0x00..0xFF` via SWSI V1, D-die `0x10000..0x100FF` via direct MMIO).
const RR_MOD: u32 = 0x00;
const RR_MOD_MASK: u32 = 0x000F_0000;
const RR_MOD_NBW: u32 = 0x0000_C000;
const RR_MOD_M_RXG: u32 = 0x0000_3FF0;
const RR_MOD_LO_SEL: u32 = 1 << 1;
const RR_MOD_V_RX: u32 = 0x3;
const RR_MODOPT: u32 = 0x01;
const RR_WLSEL: u32 = 0x02;
const RR_RSV1: u32 = 0x05;
const RR_RSV1_RST: u32 = 1 << 0;
const RR_TXIG: u32 = 0x11;
const RR_TXIG_GR0: u32 = 0x0000_0003;
const RR_TXIG_GR1: u32 = 0x0000_0070;
const RR_TXIG_TG: u32 = 0x0001_F000;
const RR_CHTR: u32 = 0x17;
const RR_CHTR_MOD: u32 = 0x0000_0C00;
const RR_CHTR_TXRX: u32 = 0x0000_03FF;
const RR_CFGCH: u32 = 0x18;
const RR_CFGCH_V1: u32 = 0x10018;
const RR_CFGCH_CH: u32 = 0x0000_00FF;
const RR_CFGCH_BAND0: u32 = 0x0000_0300;
const RR_CFGCH_BW: u32 = 0x0000_0C00;
const RR_CFGCH_BAND1: u32 = 0x0003_0000;
const RR_RCKC: u32 = 0x1B;
const RR_RCKC_CA: u32 = 0x0000_7C00;
const RR_RCKS: u32 = 0x1C;
const RR_RSV4: u32 = 0x1F;
const RR_RSV4_AGH: u32 = 0x0003_0000;
const RR_RSV4_PLLCH: u32 = 0x0000_03FF;
const RR_LUTWA: u32 = 0x33;
const RR_LUTWA_M2: u32 = 0x0000_001F;
const RR_LUTWD0: u32 = 0x3F;
const RR_LUTWD0_LB: u32 = 0x0000_003F;
const RR_TXG1: u32 = 0x51;
const RR_TXG1_ATT1: u32 = 1 << 11;
const RR_TXG1_ATT2: u32 = 1 << 19;
const RR_TXG2: u32 = 0x52;
const RR_TXG2_ATT0: u32 = 1 << 11;
const RR_TXGA: u32 = 0x55;
const RR_TXGA_LOK_EXT: u32 = 0x0000_001F;
const RR_TXATANK: u32 = 0x64;
const RR_TXATANK_LBSW2: u32 = 0x0003_8000;
const RR_TXA2: u32 = 0x65;
const RR_TXA2_LDO: u32 = 0x000F_0000;
const RR_TXPOW: u32 = 0x7F;
const RR_TXPOW_TXAS: u32 = 1 << 7;
const RR_RXBB: u32 = 0x83;
const RR_RXBB_VOBUF: u32 = 0x0000_F000;
const RR_RXG: u32 = 0x84;
const RR_RXG_IQKMOD: u32 = 0x000F_0000;
const RR_RXAE: u32 = 0x89;
const RR_RXAE_IQKMOD: u32 = 0x0000_000F;
const RR_RXA2: u32 = 0x8C;
const RR_RXA2_IATT: u32 = 0x0000_00F0;
const RR_RXBB2: u32 = 0x8F;
const RR_RXBB2_EBW: u32 = 0x0000_0060;
const RR_RXBB2_IDAC: u32 = 0x0000_0E00;
const RR_RXBB2_CKT: u32 = 1 << 12;
const RR_DCK: u32 = 0x92;
const RR_DCK_LV: u32 = 1 << 0;
const RR_DCK_DONE: u32 = 0x0000_00E0;
const RR_DCK1: u32 = 0x93;
const RR_DCK1_CLR: u32 = 0x0000_000F;
const RR_DCK1_DONE: u32 = 1 << 5;
const RR_DCKC: u32 = 0x95;
const RR_DCKC_CHK: u32 = 1 << 3;
const RR_IQKPLL: u32 = 0xDC;
const RR_IQKPLL_MOD: u32 = 0x0000_0300;
const RR_LUTWE2: u32 = 0xEE;
const RR_LUTWE2_RTXBW: u32 = 1 << 2;
const RR_LUTWE: u32 = 0xEF;
const RR_LUTWE_LOK: u32 = 1 << 2;
const RR_BBDC: u32 = 0x10005;
const RR_BBDC_SEL: u32 = 1 << 0;

// 2.4 GHz Barker & CCK SCO inverse frequency tables (`rtw8852c.c`).
const SCO_BARKER_THRESHOLD_2G: [u32; 14] = [
    0x1FE4F, 0x1FF5E, 0x2006C, 0x2017B, 0x2028A, 0x20399, 0x204A8, 0x205B6, 0x206C5, 0x207D4,
    0x208E3, 0x209F2, 0x20B00, 0x20D8A,
];
const SCO_CCK_THRESHOLD_2G: [u32; 14] = [
    0x2BDAC, 0x2BF21, 0x2C095, 0x2C209, 0x2C37E, 0x2C4F2, 0x2C666, 0x2C7DB, 0x2C94F, 0x2CAC3,
    0x2CC38, 0x2CDAC, 0x2CF21, 0x2D29E,
];

// ---------------------------------------------------------------------------
// 3. Low-Level BAR / BB / RF V1 / XTAL-SI / Batch Helpers
// ---------------------------------------------------------------------------

#[inline]
fn has_bb_space<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32) -> bool {
    let abs = u64::from(BB_CR_BASE).saturating_add(u64::from(bb_off));
    abs.saturating_add(4) <= io.bar_length()
}

#[inline]
fn phy_write32<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32, val: u32) -> Result<()> {
    if !has_bb_space(io, bb_off) {
        return Ok(());
    }
    io.write32(BB_CR_BASE + bb_off, val)
}

#[inline]
fn phy_read32<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32) -> Result<u32> {
    if !has_bb_space(io, bb_off) {
        return Ok(0);
    }
    io.read32(BB_CR_BASE + bb_off)
}

#[inline]
fn phy_write32_mask<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32, mask: u32, val: u32) -> Result<()> {
    if !has_bb_space(io, bb_off) {
        return Ok(());
    }
    if mask == u32::MAX {
        io.write32(BB_CR_BASE + bb_off, val)
    } else {
        io.write32_mask(BB_CR_BASE + bb_off, mask, val)
    }
}

#[inline]
fn phy_read32_mask<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32, mask: u32) -> Result<u32> {
    if !has_bb_space(io, bb_off) || mask == 0 {
        return Ok(0);
    }
    let v = io.read32(BB_CR_BASE + bb_off)?;
    Ok((v & mask) >> mask.trailing_zeros())
}

#[inline]
fn phy_write32_set<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32, bits: u32) -> Result<()> {
    if !has_bb_space(io, bb_off) {
        return Ok(());
    }
    let cur = io.read32(BB_CR_BASE + bb_off)?;
    io.write32(BB_CR_BASE + bb_off, cur | bits)
}

#[inline]
fn phy_write32_clr<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32, bits: u32) -> Result<()> {
    if !has_bb_space(io, bb_off) {
        return Ok(());
    }
    let cur = io.read32(BB_CR_BASE + bb_off)?;
    io.write32(BB_CR_BASE + bb_off, cur & !bits)
}

#[inline]
fn mac_write32_set<M: Rtw89Mmio + ?Sized>(io: &M, off: u32, bits: u32) -> Result<()> {
    let cur = io.read32(off)?;
    io.write32(off, cur | bits)
}

#[inline]
fn mac_write16_set<M: Rtw89Mmio + ?Sized>(io: &M, off: u32, bits: u16) -> Result<()> {
    let cur = io.read16(off)?;
    io.write16(off, cur | bits)
}

#[inline]
fn mac_write16_clr<M: Rtw89Mmio + ?Sized>(io: &M, off: u32, bits: u16) -> Result<()> {
    let cur = io.read16(off)?;
    io.write16(off, cur & !bits)
}

#[inline]
fn mac_write8_mask<M: Rtw89Mmio + ?Sized>(io: &M, off: u32, mask: u8, val: u8) -> Result<()> {
    let cur = io.read8(off)?;
    let shift = mask.trailing_zeros();
    let next = (cur & !mask) | ((val << shift) & mask);
    io.write8(off, next)
}

fn flush_batch_ops<M: Rtw89Mmio + ?Sized>(io: &M, ops: &mut Vec<(u32, u32)>) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    for chunk in ops.chunks(MAX_BATCH_CHUNK) {
        io.batch_write32(chunk)?;
    }
    ops.clear();
    Ok(())
}

/// Writes an XTAL-SI register (`rtw89_mac_write_xtal_si`).
fn write_xtal_si<M: Rtw89Mmio + ?Sized>(io: &M, addr: u8, data: u8, mask: u8) -> Result<()> {
    let cmd = u32::from(addr)
        | (u32::from(data) << 8)
        | (u32::from(mask) << 16)
        | (XTAL_SI_NORMAL_WRITE << 24)
        | B_AX_WL_XTAL_SI_CMD_POLL;
    io.write32(R_AX_WLAN_XTAL_SI_CTRL, cmd)?;
    if io.is_mock() {
        return Ok(());
    }
    for _ in 0..200u32 {
        if (io.read32(R_AX_WLAN_XTAL_SI_CTRL)? & B_AX_WL_XTAL_SI_CMD_POLL) == 0 {
            return Ok(());
        }
        io.delay_us(50);
    }
    tracing::warn!(
        addr = format_args!("0x{addr:02X}"),
        "rtw8852c_rfk: XTAL_SI write poll timeout"
    );
    Ok(())
}

/// Waits for SWSI V1 write/read busy flags to clear (`rtw89_phy_check_swsi_busy`).
fn wait_swsi_idle<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<bool> {
    if io.is_mock() || !has_bb_space(io, R_SWSI_V1) {
        return Ok(true);
    }
    for attempt in 0..60u32 {
        let v = phy_read32(io, R_SWSI_V1)?;
        if (v & (B_SWSI_W_BUSY_V1 | B_SWSI_R_BUSY_V1)) == 0 {
            return Ok(true);
        }
        if attempt >= 2 {
            io.delay_us(1);
        }
    }
    Ok(false)
}

/// Writes an RTL8852C RF register (`rtw89_phy_write_rf_v1`):
/// - `addr & BIT(16) != 0` -> D-die direct BB MMIO (`RF_BASE_ADDR[path] + ((addr & 0xFF) << 2)`)
/// - `addr & BIT(16) == 0` -> A-die indirect SWSI V1 (`R_SWSI_DATA_V1` / `R_SWSI_BIT_MASK_V1`)
fn phy_write_rf_v1<M: Rtw89Mmio + ?Sized>(
    io: &M,
    rf_path: u8,
    addr: u32,
    mask: u32,
    data: u32,
) -> Result<()> {
    let path_idx = usize::from(rf_path);
    if path_idx >= RF_BASE_ADDR.len() {
        return Ok(());
    }

    let eff_mask = mask & RFREG_MASK;
    if eff_mask == 0 {
        return Ok(());
    }

    if (addr & RF_ADDR_ADSEL_MASK) != 0 {
        let direct_addr = RF_BASE_ADDR[path_idx] + ((addr & 0xFF) << 2);
        phy_write32_mask(io, direct_addr, eff_mask, data)?;
        if !io.is_mock() {
            io.delay_us(1);
        }
        return Ok(());
    }

    if !has_bb_space(io, R_SWSI_V1) {
        return Ok(());
    }
    if !wait_swsi_idle(io)? {
        tracing::warn!(
            rf_path,
            addr = format_args!("0x{addr:X}"),
            "rtw8852c_rfk: SWSI busy on RF write"
        );
        return Ok(());
    }

    let mut eff_data = data & RFREG_MASK;
    let mut mask_en = false;
    if eff_mask != RFREG_MASK {
        mask_en = true;
        phy_write32_mask(io, R_SWSI_BIT_MASK_V1, RFREG_MASK, eff_mask)?;
        let shift = eff_mask.trailing_zeros();
        eff_data = (eff_data << shift) & RFREG_MASK;
    }

    let cmd = (u32::from(mask_en) << 31)
        | ((u32::from(rf_path) & 0x07) << 28)
        | ((addr & 0xFF) << 20)
        | eff_data;
    phy_write32(io, R_SWSI_DATA_V1, cmd)
}

/// Reads an RTL8852C RF register (`rtw89_phy_read_rf_v1`).
fn phy_read_rf_v1<M: Rtw89Mmio + ?Sized>(io: &M, rf_path: u8, addr: u32, mask: u32) -> Result<u32> {
    let path_idx = usize::from(rf_path);
    if path_idx >= RF_BASE_ADDR.len() {
        return Ok(0);
    }

    let eff_mask = mask & RFREG_MASK;
    if eff_mask == 0 {
        return Ok(0);
    }

    if (addr & RF_ADDR_ADSEL_MASK) != 0 {
        let direct_addr = RF_BASE_ADDR[path_idx] + ((addr & 0xFF) << 2);
        return phy_read32_mask(io, direct_addr, eff_mask);
    }

    if io.is_mock() || !has_bb_space(io, R_SWSI_V1) {
        return Ok(0);
    }
    if !wait_swsi_idle(io)? {
        return Ok(0);
    }

    let read_cmd = ((u32::from(rf_path) & 0x07) << 8) | (addr & 0xFF);
    phy_write32_mask(io, R_SWSI_READ_ADDR_V1, B_SWSI_READ_ADDR_V1, read_cmd)?;
    io.delay_us(2);

    for _ in 0..40u32 {
        let v = phy_read32(io, R_SWSI_V1)?;
        if (v & B_SWSI_R_DATA_DONE_V1) != 0 {
            return Ok((v & eff_mask) >> eff_mask.trailing_zeros());
        }
        io.delay_us(1);
    }
    Ok(0)
}

/// Executes an upstream `rtw8852c_rfk_table.c` operation list (`rtw89_rfk_parser`).
fn run_rfk_ops<M: Rtw89Mmio + ?Sized>(io: &M, ops: &[RfkOp]) -> Result<()> {
    for &op in ops {
        match op {
            RfkOp::WriteMask { addr, mask, data } => {
                phy_write32_mask(io, addr, mask, data)?;
            }
            RfkOp::WriteRf {
                path,
                addr,
                mask,
                data,
            } => {
                phy_write_rf_v1(io, path, addr, mask, data)?;
            }
            RfkOp::DelayUs(us) => {
                if !io.is_mock() {
                    io.delay_us(us);
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Upstream Conditional PHY Table Evaluator (`rtw89_phy_init_reg`)
// ---------------------------------------------------------------------------

#[inline]
fn phy_headline(addr: u32) -> u32 {
    addr >> 28
}

#[inline]
fn phy_target(addr: u32) -> u32 {
    addr & 0x0FFF_FFFF
}

#[inline]
fn phy_compare(rfe: u8, cv: u8) -> u32 {
    (u32::from(rfe) << 16) | u32::from(cv)
}

#[inline]
fn phy_cond_rfe(addr: u32) -> u8 {
    ((addr >> 16) & 0xFF) as u8
}

#[inline]
fn phy_cond_cv(addr: u32) -> u8 {
    (addr & 0xFF) as u8
}

/// Selects the matching headline entry for `(rfe, cv)` following upstream `rtw89_phy_sel_headline`,
/// with a safe fallback to the highest-CV entry if an uncommon OEM `rfe_type` is absent.
fn select_phy_headline(table: &[(u32, u32)], rfe: u8, cv: u8) -> (usize, u32) {
    let mut headline_size = 0usize;
    while headline_size < table.len() && phy_headline(table[headline_size].0) == PHY_HEADLINE_VALID
    {
        headline_size += 1;
    }
    if headline_size == 0 {
        return (0, 0);
    }

    // Case 1: exact RFE + CV match.
    let cmp1 = phy_compare(rfe, cv);
    for &(addr, _) in &table[..headline_size] {
        if phy_target(addr) == cmp1 {
            return (headline_size, phy_target(addr));
        }
    }

    // Case 2: RFE match, CV don't-care.
    let cmp2 = phy_compare(rfe, PHY_COND_DONT_CARE);
    for &(addr, _) in &table[..headline_size] {
        if phy_target(addr) == cmp2 {
            return (headline_size, phy_target(addr));
        }
    }

    // Case 3: RFE match, maximum CV in table.
    let mut best_idx = None;
    let mut cv_max = 0u8;
    for (idx, &(addr, _)) in table[..headline_size].iter().enumerate() {
        if phy_cond_rfe(addr) == rfe {
            let c = phy_cond_cv(addr);
            if best_idx.is_none() || c >= cv_max {
                cv_max = c;
                best_idx = Some(idx);
            }
        }
    }
    if let Some(idx) = best_idx {
        return (headline_size, phy_target(table[idx].0));
    }

    // Case 4: RFE don't-care, maximum CV in table.
    cv_max = 0;
    for (idx, &(addr, _)) in table[..headline_size].iter().enumerate() {
        if phy_cond_rfe(addr) == PHY_COND_DONT_CARE {
            let c = phy_cond_cv(addr);
            if best_idx.is_none() || c >= cv_max {
                cv_max = c;
                best_idx = Some(idx);
            }
        }
    }
    if let Some(idx) = best_idx {
        return (headline_size, phy_target(table[idx].0));
    }

    // Safe OEM fallback: prefer rfe=0x05/0x01 with max CV so unknown OEM RFE never aborts bring-up.
    let fallback_idx = table[..headline_size]
        .iter()
        .enumerate()
        .find(|&(_, &(a, _))| phy_cond_rfe(a) == 0x05 && phy_cond_cv(a) == 0x01)
        .or_else(|| {
            table[..headline_size]
                .iter()
                .enumerate()
                .find(|&(_, &(a, _))| phy_cond_rfe(a) == 0x01 && phy_cond_cv(a) == 0x01)
        })
        .map_or(0, |(idx, _)| idx);
    tracing::warn!(
        rfe = format_args!("0x{rfe:02X}"),
        cv = format_args!("0x{cv:02X}"),
        fallback = format_args!("0x{:08X}", table[fallback_idx].0),
        "rtw8852c_rfk: unknown RFE/CV headline, using safe fallback"
    );
    (headline_size, phy_target(table[fallback_idx].0))
}

/// Evaluates an upstream `rtw89_reg2_def` conditional PHY table for `(rfe, cv)`, invoking `visit`
/// for each matched `(addr, data)` entry (`rtw89_phy_init_reg`).
fn eval_phy_table<F>(table: &[(u32, u32)], rfe: u8, cv: u8, mut visit: F) -> Result<()>
where
    F: FnMut(u32, u32) -> Result<()>,
{
    let (headline_size, cfg_target) = select_phy_headline(table, rfe, cv);
    let mut is_matched = true;
    let mut target_found = false;
    let mut target = 0u32;

    for &(addr, data) in &table[headline_size..] {
        match phy_headline(addr) {
            PHY_COND_BRANCH_IF | PHY_COND_BRANCH_ELIF => {
                target = phy_target(addr);
            }
            PHY_COND_BRANCH_ELSE => {
                is_matched = false;
                if !target_found {
                    break;
                }
            }
            PHY_COND_BRANCH_END => {
                is_matched = true;
                target_found = false;
            }
            PHY_COND_CHECK => {
                if target_found {
                    is_matched = false;
                } else if target == cfg_target {
                    is_matched = true;
                    target_found = true;
                } else {
                    is_matched = false;
                    target_found = false;
                }
            }
            _ => {
                if is_matched {
                    visit(addr, data)?;
                }
            }
        }
    }
    Ok(())
}

/// Reads the RTL8852C chip version cut (`cv`, bits `[15:12]` of `R_AX_SYS_CFG1`).
fn read_chip_cv<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<u8> {
    if io.is_mock() {
        return Ok(0x01); // B-cut / standard mock default
    }
    let cfg1 = io.read32(R_AX_SYS_CFG1)?;
    Ok(((cfg1 & B_AX_CHIP_VER_MASK) >> 12) as u8)
}

/// Applies a BB register table (`BB_INIT_TABLE_8852C` or `NCTL_INIT_TABLE_8852C`) using
/// `batch_write32` with delay sentinels (`0xF9..=0xFE`) and `BYPASS_CR_DATA` handled faithfully.
fn load_bb_table<M: Rtw89Mmio + ?Sized>(
    io: &M,
    table: &[(u32, u32)],
    rfe: u8,
    cv: u8,
) -> Result<usize> {
    let mut batch = Vec::with_capacity(MAX_BATCH_CHUNK);
    let mut written = 0usize;

    eval_phy_table(table, rfe, cv, |addr, data| {
        let delay_us = match addr {
            0xFE => Some(50_000),
            0xFD => Some(5_000),
            0xFC => Some(1_000),
            0xFB => Some(50),
            0xFA => Some(5),
            0xF9 => Some(1),
            _ => None,
        };
        if let Some(us) = delay_us {
            flush_batch_ops(io, &mut batch)?;
            if !io.is_mock() {
                io.delay_us(us);
            }
            return Ok(());
        }
        if data == BYPASS_CR_DATA || !has_bb_space(io, addr) {
            return Ok(());
        }
        batch.push((BB_CR_BASE + addr, data));
        written += 1;
        if batch.len() >= MAX_BATCH_CHUNK {
            flush_batch_ops(io, &mut batch)?;
        }
        Ok(())
    })?;

    flush_batch_ops(io, &mut batch)?;
    Ok(written)
}

// ---------------------------------------------------------------------------
// 5. BB Gain Table Decoder (`rtw89_phy_config_bb_gain_ax` + `rtw8852c_set_gain_error`)
// ---------------------------------------------------------------------------

const BB_GAIN_BAND_NR: usize = 8;
const LNA_GAIN_NUM: usize = 7;
const TIA_GAIN_NUM: usize = 2;

struct BbGainTable {
    lna_gain: [[[u8; LNA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
    lna_gain_bypass: [[[u8; LNA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
    lna_op1db: [[[u8; LNA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
    tia_lna_op1db: [[[u8; 8]; 2]; BB_GAIN_BAND_NR],
    tia_gain: [[[u8; TIA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
}

impl BbGainTable {
    fn decode(rfe: u8, cv: u8) -> Self {
        let mut tbl = Self {
            lna_gain: [[[0; LNA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
            lna_gain_bypass: [[[0; LNA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
            lna_op1db: [[[0; LNA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
            tia_lna_op1db: [[[0; 8]; 2]; BB_GAIN_BAND_NR],
            tia_gain: [[[0; TIA_GAIN_NUM]; 2]; BB_GAIN_BAND_NR],
        };

        let _ = eval_phy_table(BB_GAIN_TABLE_8852C, rfe, cv, |addr, mut data| {
            let ty = (addr & 0xFF) as u8;
            let path = ((addr >> 8) & 0xFF) as usize;
            let gband = ((addr >> 16) & 0xFF) as usize;
            let cfg_type = ((addr >> 24) & 0xFF) as u8;
            if gband >= BB_GAIN_BAND_NR || path >= 2 {
                return Ok(());
            }
            match cfg_type {
                0 => match ty {
                    0 => {
                        for slot in &mut tbl.lna_gain[gband][path][..4] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    1 => {
                        for slot in &mut tbl.lna_gain[gband][path][4..7] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    2 => {
                        for slot in &mut tbl.tia_gain[gband][path][..2] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    _ => {}
                },
                2 => match ty {
                    0 => {
                        for slot in &mut tbl.lna_gain_bypass[gband][path][..4] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    1 => {
                        for slot in &mut tbl.lna_gain_bypass[gband][path][4..7] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    _ => {}
                },
                3 => match ty {
                    0 => {
                        for slot in &mut tbl.lna_op1db[gband][path][..4] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    1 => {
                        for slot in &mut tbl.lna_op1db[gband][path][4..7] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    2 => {
                        for slot in &mut tbl.tia_lna_op1db[gband][path][..4] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    3 => {
                        for slot in &mut tbl.tia_lna_op1db[gband][path][4..8] {
                            *slot = (data & 0xFF) as u8;
                            data >>= 8;
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
            Ok(())
        });

        tbl
    }
}

/// Applies upstream `rtw8852c_set_gain_error` for a given subband (`0`=2G, `1`=5G_L, `2`=5G_M, `3`=5G_H)
/// and RF path (`0` = Path A, `1` = Path B).
fn set_gain_error_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    gain: &BbGainTable,
    gain_band: usize,
    is_2g: bool,
    path: usize,
) -> Result<()> {
    const LNA_REGS_G: [([u32; 2], u32); 7] = [
        ([0x4678, 0x475C], 0x00FF_0000),
        ([0x4678, 0x475C], 0xFF00_0000),
        ([0x467C, 0x4760], 0x0000_00FF),
        ([0x467C, 0x4760], 0x0000_FF00),
        ([0x467C, 0x4760], 0x00FF_0000),
        ([0x467C, 0x4760], 0xFF00_0000),
        ([0x4680, 0x4764], 0x0000_00FF),
    ];
    const LNA_REGS_A: [([u32; 2], u32); 7] = [
        ([0x45DC, 0x4740], 0x00FF_0000),
        ([0x45DC, 0x4740], 0xFF00_0000),
        ([0x4660, 0x4744], 0x0000_00FF),
        ([0x4660, 0x4744], 0x0000_FF00),
        ([0x4660, 0x4744], 0x00FF_0000),
        ([0x4660, 0x4744], 0xFF00_0000),
        ([0x4664, 0x4748], 0x0000_00FF),
    ];
    const BYPASS_G: [([u32; 2], u32); 7] = [
        ([0x4BB8, 0x4C7C], 0xFF00_0000),
        ([0x4BBC, 0x4C80], 0x0000_00FF),
        ([0x4BBC, 0x4C80], 0x0000_FF00),
        ([0x4BBC, 0x4C80], 0x00FF_0000),
        ([0x4BBC, 0x4C80], 0xFF00_0000),
        ([0x4BC0, 0x4C84], 0x0000_00FF),
        ([0x4BC0, 0x4C84], 0x0000_FF00),
    ];
    const BYPASS_A: [([u32; 2], u32); 7] = [
        ([0x4BB4, 0x4C78], 0x0000_00FF),
        ([0x4BB4, 0x4C78], 0x0000_FF00),
        ([0x4BB4, 0x4C78], 0x00FF_0000),
        ([0x4BB4, 0x4C78], 0xFF00_0000),
        ([0x4BB8, 0x4C7C], 0x0000_00FF),
        ([0x4BB8, 0x4C7C], 0x0000_FF00),
        ([0x4BB8, 0x4C7C], 0x00FF_0000),
    ];
    const OP1DB_LNA: [([u32; 2], [u32; 2], u32); 7] = [
        ([0x4668, 0x474C], [0x4670, 0x4754], 0x0000_00FF),
        ([0x4668, 0x474C], [0x4670, 0x4754], 0x0000_FF00),
        ([0x4668, 0x474C], [0x4670, 0x4754], 0x00FF_0000),
        ([0x4668, 0x474C], [0x4670, 0x4754], 0xFF00_0000),
        ([0x466C, 0x4750], [0x4674, 0x4758], 0x0000_00FF),
        ([0x466C, 0x4750], [0x4674, 0x4758], 0x0000_FF00),
        ([0x466C, 0x4750], [0x4674, 0x4758], 0x00FF_0000),
    ];
    const TIA_REGS_G: [([u32; 2], u32); 2] = [
        ([0x4680, 0x4764], 0x00FF_0000),
        ([0x4680, 0x4764], 0xFF00_0000),
    ];
    const TIA_REGS_A: [([u32; 2], u32); 2] = [
        ([0x4664, 0x4748], 0x00FF_0000),
        ([0x4664, 0x4748], 0xFF00_0000),
    ];

    for i in 0..LNA_GAIN_NUM {
        let (reg, mask) = if is_2g {
            (LNA_REGS_G[i].0[path], LNA_REGS_G[i].1)
        } else {
            (LNA_REGS_A[i].0[path], LNA_REGS_A[i].1)
        };
        phy_write32_mask(io, reg, mask, u32::from(gain.lna_gain[gain_band][path][i]))?;

        let (breg, bmask) = if is_2g {
            (BYPASS_G[i].0[path], BYPASS_G[i].1)
        } else {
            (BYPASS_A[i].0[path], BYPASS_A[i].1)
        };
        phy_write32_mask(
            io,
            breg,
            bmask,
            u32::from(gain.lna_gain_bypass[gain_band][path][i]),
        )?;

        if !is_2g {
            let (lna_r, tia_r, omask) = OP1DB_LNA[i];
            phy_write32_mask(
                io,
                lna_r[path],
                omask,
                u32::from(gain.lna_op1db[gain_band][path][i]),
            )?;
            phy_write32_mask(
                io,
                tia_r[path],
                omask,
                u32::from(gain.tia_lna_op1db[gain_band][path][i]),
            )?;
        }
    }

    if !is_2g {
        let tia0_lna6 = [0x4674, 0x4758];
        phy_write32_mask(
            io,
            tia0_lna6[path],
            0xFF00_0000,
            u32::from(gain.tia_lna_op1db[gain_band][path][7]),
        )?;
    }

    for i in 0..TIA_GAIN_NUM {
        let (reg, mask) = if is_2g {
            (TIA_REGS_G[i].0[path], TIA_REGS_G[i].1)
        } else {
            (TIA_REGS_A[i].0[path], TIA_REGS_A[i].1)
        };
        phy_write32_mask(io, reg, mask, u32::from(gain.tia_gain[gain_band][path][i]))?;
    }

    Ok(())
}

/// Applies upstream `rtw8852c_set_gain_offset` using eFuse RX gain calibration.
fn set_gain_offset_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    is_2g: bool,
    gain_ofst_band: usize,
    path: usize,
) -> Result<()> {
    if !efuse.rx_gain_offset_valid {
        return Ok(());
    }
    const RSSI_OFST_ADDR: [u32; 2] = [R_PATH0_G_TIA0_LNA6_OP1DB_V1, R_PATH1_G_TIA0_LNA6_OP1DB_V1];
    const RPL_MASK: [u32; 2] = [B_RPL_PATHA_MASK, B_RPL_PATHB_MASK];
    const RPL_TB_MASK: [u32; 2] = [B_RSSI_M_PATHA_MASK, B_RSSI_M_PATHB_MASK];

    let offset_base_q4 = phy_read32_mask(io, R_RPL_BIAS_COMP, B_RPL_BIAS_COMP_MASK)? as u8 as i8;
    let offset_base_q4 = i32::from(offset_base_q4);

    if is_2g {
        let cck_q0 = i32::from(efuse.rx_gain_offset[path][gain_offset_idx::BAND_2G_CCK]);
        let tmp = ((-cck_q0 << 3) + (offset_base_q4 >> 1)).clamp(-64, 63);
        phy_write32_mask(io, R_RPL_OFST, B_RPL_OFST_MASK, (tmp & 0x7F) as u32)?;
    }

    let offset_q0 = -i32::from(efuse.rx_gain_offset[path][gain_ofst_band]);
    let tmp = (-((offset_q0 << 2) + (offset_base_q4 >> 2))).clamp(-128, 127);
    phy_write32_mask(
        io,
        RSSI_OFST_ADDR[path],
        B_PATH0_R_G_OFST_MASK,
        (tmp & 0xFF) as u32,
    )?;

    let tmp_rpl = (offset_q0 << 4).clamp(-128, 127);
    phy_write32_mask(io, R_RPL_PATHAB, RPL_MASK[path], (tmp_rpl & 0xFF) as u32)?;
    phy_write32_mask(
        io,
        R_RSSI_M_PATHAB,
        RPL_TB_MASK[path],
        (tmp_rpl & 0xFF) as u32,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. BB Hardware / GPIO / Reset / TX Power Helpers
// ---------------------------------------------------------------------------

fn bb_gpio_trsw<M: Rtw89Mmio + ?Sized>(
    io: &M,
    path: usize,
    tx_path_en: u32,
    trsw_tx: u32,
    trsw_rx: u32,
    trsw: u32,
    trsw_b: u32,
) -> Result<()> {
    const PATH_CR_BASES: [u32; 2] = [0x5868, 0x7868];
    let mask_ofst = 16 + (tx_path_en * 4 + trsw_tx * 2 + trsw_rx) * 2;
    let val = (trsw << 1) | (trsw_b & 1);
    phy_write32_mask(
        io,
        PATH_CR_BASES[path],
        (B_P0_TRSW_A | B_P0_TRSW_B) << mask_ofst,
        val,
    )
}

fn bb_gpio_rfm<M: Rtw89Mmio + ?Sized>(
    io: &M,
    path: usize,
    mask_ofst: u32,
    rfm_output_val: u32,
) -> Result<()> {
    const PATH_CR_BASES: [u32; 2] = [0x5894, 0x7894];
    phy_write32_mask(
        io,
        PATH_CR_BASES[path],
        0xFF << mask_ofst,
        rfm_output_val & 0x1F,
    )
}

/// Configures RTL8852C BB TRSW / PAPE / LNAON / RFE GPIO mux (`rtw8852c_bb_gpio_init`).
fn bb_gpio_init_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    for base in [0x5800u32, 0x7800u32] {
        phy_write32_set(io, base | 0x68, B_P0_TRSW_A)?;
        phy_write32_clr(io, base | 0x68, B_P0_TRSW_X)?;
        phy_write32_clr(io, base | 0x68, B_P0_TRSW_SO_A2)?;
        phy_write32(io, base | 0x80, 0x7777_7777)?;
        phy_write32(io, base | 0x84, 0x7777_7777)?;
    }

    phy_write32(io, R_RFE_E_A2, 0xFFFF_FFFF)?;
    phy_write32(io, R_RFE_O_SEL_A2, 0)?;
    phy_write32(io, R_RFE_SEL0_A2, 0)?;
    phy_write32(io, R_RFE_SEL32_A2, 0)?;

    for path in 0..2 {
        bb_gpio_trsw(io, path, 0, 0, 0, 0, 1)?;
        bb_gpio_trsw(io, path, 0, 0, 1, 1, 0)?;
        bb_gpio_trsw(io, path, 0, 1, 0, 1, 0)?;
        bb_gpio_trsw(io, path, 0, 1, 1, 1, 0)?;
        bb_gpio_trsw(io, path, 1, 0, 0, 0, 1)?;
        bb_gpio_trsw(io, path, 1, 0, 1, 1, 0)?;
        bb_gpio_trsw(io, path, 1, 1, 0, 1, 0)?;
        bb_gpio_trsw(io, path, 1, 1, 1, 1, 0)?;

        bb_gpio_rfm(io, path, 0, 0x0)?; // PAPE_RFM
        bb_gpio_rfm(io, path, 8, 0x4)?; // TRSW_RFM
        bb_gpio_rfm(io, path, 16, 0x8)?; // LNAON_RFM
    }
    Ok(())
}

/// Performs BB async reset + HW SI reset (`rtw8852c_bb_reset_all`).
fn bb_reset_all_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    phy_write32_mask(io, R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x7)?;
    phy_write32_mask(io, R_S1_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x7)?;
    if !io.is_mock() {
        io.delay_us(1);
    }
    phy_write32_mask(io, R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)?;
    phy_write32_mask(io, R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0)?;
    phy_write32_mask(io, R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x0)?;
    phy_write32_mask(io, R_S1_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x0)?;
    phy_write32_mask(io, R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)?;
    Ok(())
}

/// Enables or disables BB reset and packet detection (`rtw8852c_bb_reset_en`).
fn bb_reset_en_8852c<M: Rtw89Mmio + ?Sized>(io: &M, is_2g: bool, en: bool) -> Result<()> {
    if en {
        phy_write32_mask(io, R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x0)?;
        phy_write32_mask(io, R_S1_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x0)?;
        phy_write32_mask(io, R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)?;
        if is_2g {
            phy_write32_mask(io, R_RXCCA_V1, B_RXCCA_DIS_V1, 0x0)?;
        }
        phy_write32_mask(io, R_PD_CTRL, B_PD_HIT_DIS, 0x0)?;
    } else {
        phy_write32_mask(io, R_RXCCA_V1, B_RXCCA_DIS_V1, 0x1)?;
        phy_write32_mask(io, R_PD_CTRL, B_PD_HIT_DIS, 0x1)?;
        phy_write32_mask(io, R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x7)?;
        phy_write32_mask(io, R_S1_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0x7)?;
        if !io.is_mock() {
            io.delay_us(1);
        }
        phy_write32_mask(io, R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0)?;
    }
    Ok(())
}

/// Configures 2T2R TMAC TX path (`rtw8852c_ctrl_tx_path_tmac`, Path AB).
fn ctrl_tx_path_tmac_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    phy_write32_mask(io, R_MAC_SEL, B_MAC_SEL_MOD, 0)?;

    let mut batch = Vec::with_capacity(144);
    let mut addr = R_AX_MACID_ANT_TABLE;
    while addr <= R_AX_MACID_ANT_TABLE_LAST {
        batch.push((addr, 0));
        addr += 4;
    }

    const PATH_COM_AB: [u32; 12] = [
        0x1999_9980, // COM0_PATHAB
        0x3333_3333, // COM1_PATHAB
        0x0120_9333, // COM2_PATHAB
        0x4924_9249, // COM3_DFVAL
        0x1C9C_9C49, // COM4_DFVAL
        0x3939_3939, // COM5_DFVAL
        0x3939_3939, // COM6_DFVAL
        0x3939_3939, // COM7_PATHAB
        0x0000_3939, // COM8_PATHAB
        0x0000_07C0, // COM9_DFVAL
        0xE000_0000, // COM10_DFVAL
        0x0000_0000, // COM11_DFVAL
    ];
    for (idx, &val) in PATH_COM_AB.iter().enumerate() {
        batch.push((R_AX_PATH_COM0 + (idx as u32) * 4, val));
    }
    flush_batch_ops(io, &mut batch)
}

/// Configures BTG / BT RX path sharing in BB (`rtw8852c_ctrl_btg_bt_rx`).
fn ctrl_btg_bt_rx_8852c<M: Rtw89Mmio + ?Sized>(io: &M, en_2g_btg: bool) -> Result<()> {
    if en_2g_btg {
        phy_write32_mask(io, R_PATH0_BAND_SEL_V1, B_PATH0_BT_SHARE_V1, 0x1)?;
        phy_write32_mask(io, R_PATH0_BAND_SEL_V1, B_PATH0_BTG_PATH_V1, 0x0)?;
        phy_write32_mask(io, R_PATH1_G_LNA6_OP1DB_V1, B_PATH1_G_LNA6_OP1DB_V1, 0x20)?;
        phy_write32_mask(
            io,
            R_PATH1_G_TIA0_LNA6_OP1DB_V1,
            B_PATH1_G_TIA0_LNA6_OP1DB_V1,
            0x30,
        )?;
        phy_write32_mask(io, R_PATH1_BAND_SEL_V1, B_PATH1_BT_SHARE_V1, 0x1)?;
        phy_write32_mask(io, R_PATH1_BAND_SEL_V1, B_PATH1_BTG_PATH_V1, 0x1)?;
        phy_write32_mask(io, R_PMAC_GNT, B_PMAC_GNT_P1, 0x0)?;
        phy_write32_mask(io, R_CHBW_MOD, B_BT_SHARE, 0x1)?;
        phy_write32_mask(io, R_FC0_BW, B_ANT_RX_BT_SEG0, 0x2)?;
        phy_write32_mask(io, R_BT_DYN_DC_EST_EN, B_BT_DYN_DC_EST_EN_MSK, 0x1)?;
        phy_write32_mask(io, R_GNT_BT_WGT_EN, B_GNT_BT_WGT_EN, 0x1)?;
    } else {
        phy_write32_mask(io, R_PATH0_BAND_SEL_V1, B_PATH0_BT_SHARE_V1, 0x0)?;
        phy_write32_mask(io, R_PATH0_BAND_SEL_V1, B_PATH0_BTG_PATH_V1, 0x0)?;
        phy_write32_mask(io, R_PATH1_G_LNA6_OP1DB_V1, B_PATH1_G_LNA6_OP1DB_V1, 0x1A)?;
        phy_write32_mask(
            io,
            R_PATH1_G_TIA0_LNA6_OP1DB_V1,
            B_PATH1_G_TIA0_LNA6_OP1DB_V1,
            0x2A,
        )?;
        phy_write32_mask(io, R_PATH1_BAND_SEL_V1, B_PATH1_BT_SHARE_V1, 0x0)?;
        phy_write32_mask(io, R_PATH1_BAND_SEL_V1, B_PATH1_BTG_PATH_V1, 0x0)?;
        phy_write32_mask(io, R_PMAC_GNT, B_PMAC_GNT_P1, 0xF)?;
        phy_write32_mask(io, R_PMAC_GNT, B_PMAC_GNT_P2, 0x4)?;
        phy_write32_mask(io, R_CHBW_MOD, B_BT_SHARE, 0x0)?;
        phy_write32_mask(io, R_FC0_BW, B_ANT_RX_BT_SEG0, 0x0)?;
        phy_write32_mask(io, R_BT_DYN_DC_EST_EN, B_BT_DYN_DC_EST_EN_MSK, 0x0)?;
        phy_write32_mask(io, R_GNT_BT_WGT_EN, B_GNT_BT_WGT_EN, 0x0)?;
    }
    Ok(())
}

/// Configures 2R RX path (Path A + Path B, `rtw8852c_bb_cfg_rx_path`).
fn bb_cfg_rx_path_2r_8852c<M: Rtw89Mmio + ?Sized>(io: &M, is_2g: bool) -> Result<()> {
    phy_write32_mask(io, R_CHBW_MOD, B_ANT_RX_SEG0, 3)?;
    phy_write32_mask(io, R_FC0_BW, B_ANT_RX_1RCCA_SEG0, 3)?;
    phy_write32_mask(io, R_FC0_BW, B_ANT_RX_1RCCA_SEG1, 3)?;
    phy_write32_mask(io, R_RXHT_MCS_LIMIT, B_RXHT_MCS_LIMIT, 1)?;
    phy_write32_mask(io, R_RXHT_MCS_LIMIT, B_RXVHT_MCS_LIMIT, 1)?;
    phy_write32_mask(io, R_RXHE, B_RXHE_MAX_NSS, 1)?;
    phy_write32_mask(io, R_RXHE, B_RXHETB_MAX_NSS, 1)?;
    ctrl_btg_bt_rx_8852c(io, is_2g)?;
    phy_write32_mask(io, R_P0_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 1)?;
    phy_write32_mask(io, R_P0_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 3)?;
    phy_write32_mask(io, R_P1_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 1)?;
    phy_write32_mask(io, R_P1_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 3)?;
    phy_write32_mask(io, R_RXHE, B_RXHE_USER_MAX, 8)?;
    Ok(())
}

/// Calculates BB TX power reference word (`rtw8852c_bb_cal_txpwr_ref`).
#[inline]
fn bb_cal_txpwr_ref(ref_db: i16, pwr_ofst_dec: u16) -> u32 {
    const BASE_CW_0DB: i16 = 0x27;
    const TSSI_16DBM_CW: i16 = 0x12C;

    let pwr_s10_3 = (ref_db << 1) + (BASE_CW_0DB << 3) - (pwr_ofst_dec as i16);
    let bb_pwr_cw = (pwr_s10_3 as u32) & 0x07;
    let rf_pwr_cw = (((pwr_s10_3 >> 3) & 0x3F).clamp(15, 63)) as u32;
    let pwr_cw = (rf_pwr_cw << 3) | bb_pwr_cw;
    let tssi_ofst_cw = (TSSI_16DBM_CW + (ref_db << 1) - (16 << 3) - (pwr_ofst_dec as i16)) as u32;
    ((tssi_ofst_cw & 0x1FF) << 18) | ((pwr_cw & 0x1FF) << 9) | ((ref_db as u32) & 0x1FF)
}

/// Programs MAC & BB TX power references (`rtw8852c_set_txpwr_ref`).
fn set_txpwr_ref_8852c<M: Rtw89Mmio + ?Sized>(io: &M, pwr_ofst: i16) -> Result<()> {
    io.write32_mask(R_AX_PWR_RATE_CTRL, 0x0FFF_FC00, 0x0)?;
    let ofst_dec = if pwr_ofst > 0 {
        [0u16, pwr_ofst as u16]
    } else {
        [pwr_ofst.unsigned_abs(), 0u16]
    };
    const PATH_BASES: [u32; 2] = [0x5800, 0x7800];
    for (i, &base) in PATH_BASES.iter().enumerate() {
        let val = bb_cal_txpwr_ref(0, ofst_dec[i]);
        phy_write32_mask(io, base + 0x04, 0x07FF_FFFF, val)?;
        phy_write32_mask(io, base + 0x08, 0x07FF_FFFF, val)?;
    }
    Ok(())
}

/// Initializes MAC TX power unit & TSSI control registers (`rtw8852c_init_txpwr_unit`).
fn init_txpwr_unit_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    let mut batch = Vec::with_capacity(48);
    batch.push((R_AX_PWR_UL_CTRL2, 0x0776_3333));
    batch.push((R_AX_PWR_COEXT_CTRL, 0x01EB_F000));
    batch.push((R_AX_PWR_UL_CTRL0, 0x0002_F8FF));
    // UL TB 1T = 0, 2T = (-3 << 2) = -12 = 0xF4 packed across 4 bytes.
    batch.push((R_AX_PWR_UL_TB_1T, 0x0000_0000));
    batch.push((R_AX_PWR_UL_TB_2T, 0xF4F4_F4F4));

    let mut addr = R_AX_TSSI_CTRL_HEAD;
    while addr <= R_AX_TSSI_CTRL_TAIL {
        batch.push((addr, 0));
        addr += 4;
    }
    const TSSI_CTRL_INI: [(u32, u32); 6] = [
        (0xD938, 0x0001_0100),
        (0xD93C, 0x0500_D500),
        (0xD940, 0x0000_0500),
        (0xD944, 0x0000_0005),
        (0xD94C, 0x0022_0000),
        (0xD950, 0x0003_0000),
    ];
    batch.extend_from_slice(&TSSI_CTRL_INI);
    flush_batch_ops(io, &mut batch)
}

/// Programs MAC TX power-by-rate, offset, limit, RU-limit, TX shape, and reference registers
/// (`rtw8852c_set_txpwr`) so real over-the-air TX radiates ~14–18 dBm instead of 0 dBm!
fn set_txpwr_8852c<M: Rtw89Mmio + ?Sized>(io: &M, is_2g: bool) -> Result<()> {
    let band_id: u8 = if is_2g { 0 } else { 1 };

    // Reconstruct raw quarter-dBm by-rate arrays from `TXPWR_BYRATE_8852C`:
    // 1SS: CCK[4], OFDM[8], MCS[12], HEDCM[4]; 2SS: MCS[12], HEDCM[4].
    let mut cck = [0x50i8; 4];
    let mut ofdm = [0x48i8; 8];
    let mut mcs = [[0x48i8; 12]; 2];
    let mut hedcm = [[0x48i8; 4]; 2];
    let mut rate_ofst = [0i8; 5];

    for cfg in TXPWR_BYRATE_8852C {
        let applies = (cfg.rs == 0 && cfg.band == 0) || cfg.band == band_id;
        if !applies {
            continue;
        }
        let nss = usize::from(cfg.nss);
        let shf = usize::from(cfg.shf);
        let len = usize::from(cfg.len);
        for k in 0..len {
            let v = ((cfg.data >> (k * 8)) & 0xFF) as u8 as i8;
            let idx = shf + k;
            match cfg.rs {
                0 if idx < 4 => cck[idx] = v,
                1 if idx < 8 => ofdm[idx] = v,
                2 if nss < 2 && idx < 12 => mcs[nss][idx] = v,
                3 if nss < 2 && idx < 4 => hedcm[nss][idx] = v,
                4 if idx < 5 => rate_ofst[idx] = v,
                _ => {}
            }
        }
    }

    // Scale quarter-dBm (`txpwr_factor_rf = 2`) -> MAC half-dBm (`txpwr_factor_mac = 1`): `v >> 1`.
    let pack4 = |a: i8, b: i8, c: i8, d: i8| -> u32 {
        u32::from((a >> 1) as u8)
            | (u32::from((b >> 1) as u8) << 8)
            | (u32::from((c >> 1) as u8) << 16)
            | (u32::from((d >> 1) as u8) << 24)
    };

    let mut batch = Vec::with_capacity(48);
    // `R_AX_PWR_BY_RATE` (`0xD2C0..=0xD2E8`, 11 dwords).
    let byr_dwords = [
        pack4(cck[0], cck[1], cck[2], cck[3]),
        pack4(ofdm[0], ofdm[1], ofdm[2], ofdm[3]),
        pack4(ofdm[4], ofdm[5], ofdm[6], ofdm[7]),
        pack4(mcs[0][0], mcs[0][1], mcs[0][2], mcs[0][3]),
        pack4(mcs[0][4], mcs[0][5], mcs[0][6], mcs[0][7]),
        pack4(mcs[0][8], mcs[0][9], mcs[0][10], mcs[0][11]),
        pack4(hedcm[0][0], hedcm[0][1], hedcm[0][2], hedcm[0][3]),
        pack4(mcs[1][0], mcs[1][1], mcs[1][2], mcs[1][3]),
        pack4(mcs[1][4], mcs[1][5], mcs[1][6], mcs[1][7]),
        pack4(mcs[1][8], mcs[1][9], mcs[1][10], mcs[1][11]),
        pack4(hedcm[1][0], hedcm[1][1], hedcm[1][2], hedcm[1][3]),
    ];
    for (idx, &dw) in byr_dwords.iter().enumerate() {
        batch.push((R_AX_PWR_BY_RATE + (idx as u32) * 4, dw));
    }

    // `R_AX_PWR_LMT` (`0xD2EC..=0xD338`, 20 dwords = 2 x 40B pages for 1TX and 2TX).
    let (lmt_1tx, lmt_2tx) = if is_2g {
        (TXPWR_LMT_2G_1TX_MAC_DEFAULT, TXPWR_LMT_2G_2TX_MAC_DEFAULT)
    } else {
        (TXPWR_LMT_5G_1TX_MAC_DEFAULT, TXPWR_LMT_5G_2TX_MAC_DEFAULT)
    };
    let lmt_1tx_dw = u32::from_le_bytes([lmt_1tx as u8; 4]);
    let lmt_2tx_dw = u32::from_le_bytes([lmt_2tx as u8; 4]);
    for i in 0..10u32 {
        batch.push((R_AX_PWR_LMT + i * 4, lmt_1tx_dw));
    }
    for i in 10..20u32 {
        batch.push((R_AX_PWR_LMT + i * 4, lmt_2tx_dw));
    }

    // `R_AX_PWR_RU_LMT` (`0xD33C..=0xD368`, 12 dwords = 2 x 24B pages for 1TX and 2TX).
    for i in 0..6u32 {
        batch.push((R_AX_PWR_RU_LMT + i * 4, lmt_1tx_dw));
    }
    for i in 6..12u32 {
        batch.push((R_AX_PWR_RU_LMT + i * 4, lmt_2tx_dw));
    }
    flush_batch_ops(io, &mut batch)?;

    // `R_AX_PWR_RATE_OFST_CTRL` (`0xD204` bits `[19:0]`).
    let ofst_val = u32::from((rate_ofst[0] >> 1) as u8 & 0x0F)
        | (u32::from((rate_ofst[1] >> 1) as u8 & 0x0F) << 4)
        | (u32::from((rate_ofst[2] >> 1) as u8 & 0x0F) << 8)
        | (u32::from((rate_ofst[3] >> 1) as u8 & 0x0F) << 12)
        | (u32::from((rate_ofst[4] >> 1) as u8 & 0x0F) << 16);
    io.write32_mask(R_AX_PWR_RATE_OFST_CTRL, 0x000F_FFFF, ofst_val)?;

    // Post-DPD DAC compensation enable (`rtw8852c_set_tx_shape`).
    phy_write32_set(io, R_P0_DAC_COMP_POST_DPD_EN, B_DAC_COMP_POST_DPD_EN)?;
    phy_write32_set(io, R_P1_DAC_COMP_POST_DPD_EN, B_DAC_COMP_POST_DPD_EN)?;

    // Reference power & SAR upper cap (63 MAC half-dBm -> 126 RF quarter-dBm = max unthrottled).
    set_txpwr_ref_8852c(io, 0)?;
    phy_write32_mask(io, R_TXPWRB, B_TXPWRB_MAX, 126)?;
    phy_write32_mask(io, R_P1_TXPWRB, B_TXPWRB_MAX, 126)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Public API: BB + RF + NCTL Bring-Up (`init_bb_and_rf_8852c`)
// ---------------------------------------------------------------------------

/// Runs the full upstream BSD-3-Clause RTL8852CE Baseband, RF (Path B then Path A),
/// NCTL, XTAL-cap, BB GPIO, TX-power unit, and BB async-reset initialization sequence.
///
/// Uses `io.batch_write32` for large BB and NCTL register tables so bring-up completes in
/// a few milliseconds over `IOCTL_REGPROXY_BATCH_REG`.
pub fn init_bb_and_rf_8852c<M: Rtw89Mmio + ?Sized>(io: &M, efuse: &Rtl8852cEfuse) -> Result<()> {
    let cv = read_chip_cv(io)?;
    let rfe = efuse.rfe_type;

    // 1. Program crystal oscillator cap trim (`xtal_k`) from eFuse (`rtw89_phy_cfo_init`).
    if efuse.valid && efuse.xtal_k != 0 {
        let xcap = efuse.xtal_k & 0x7F;
        write_xtal_si(io, XTAL_SI_XTAL_SC_XO, xcap, 0xFF)?;
        write_xtal_si(io, XTAL_SI_XTAL_SC_XI, xcap, 0xFF)?;
    }

    // 2. Load BB init table via batch MMIO (`rtw89_phy_init_bb_reg`).
    let bb_written = load_bb_table(io, BB_INIT_TABLE_8852C, rfe, cv)?;

    // 3. Initialize TX power unit & TSSI control (`rtw8852c_init_txpwr_unit`).
    init_txpwr_unit_8852c(io)?;

    // 4. Configure BB hardware, clear MACID power-limit table, and configure TRSW/RFE GPIOs (`rtw8852c_bb_sethw`).
    phy_write32_set(io, R_DBCC_80P80_SEL_EVM_RPT, 1)?;
    phy_write32_set(io, R_DBCC_80P80_SEL_EVM_RPT2, 1)?;
    let mut macid_zeros = Vec::with_capacity(128);
    let mut addr = R_AX_PWR_MACID_LMT_TABLE0;
    while addr <= R_AX_PWR_MACID_LMT_TABLE127 {
        macid_zeros.push((addr, 0));
        addr += 4;
    }
    flush_batch_ops(io, &mut macid_zeros)?;
    bb_gpio_init_8852c(io)?;

    // 5. Release BB reset so BB starts clocking (`rtw8852c_bb_reset_all`).
    bb_reset_all_8852c(io)?;

    // 6. Load RF Path B then Path A tables via SWSI V1 / D-die direct (`rtw89_phy_init_rf_reg`).
    let mut rf_b_written = 0usize;
    let mut rf_a_written = 0usize;
    if !io.is_mock() && has_bb_space(io, R_SWSI_V1) {
        for (rf_path, table, counter) in [
            (1u8, RADIOB_INIT_TABLE_8852C, &mut rf_b_written),
            (0u8, RADIOA_INIT_TABLE_8852C, &mut rf_a_written),
        ] {
            eval_phy_table(table, rfe, cv, |reg_addr, data| {
                if reg_addr == 0xFE {
                    io.delay_us(50_000);
                    return Ok(());
                }
                phy_write_rf_v1(io, rf_path, reg_addr, RFREG_MASK, data)?;
                *counter += 1;
                Ok(())
            })?;
        }
    }

    // 7. Pre-init IQK/DPK clocks & load NCTL table (`rtw89_phy_init_rf_nctl`).
    phy_write32_set(io, R_IOQ_IQK_DPK, 0x3)?;
    phy_write32_set(io, R_GNT_BT_WGT_EN, 0x1)?;
    phy_write32_set(io, R_P0_PATH_RST, 0x0800_0000)?;
    phy_write32_set(io, R_P1_PATH_RST, 0x0800_0000)?;
    phy_write32(io, R_NCTL_CFG, 0x8)?;
    if !io.is_mock() && has_bb_space(io, 0x8080) {
        for _ in 0..100u32 {
            phy_write32(io, 0x8080, 0x4)?;
            io.delay_us(10);
            if phy_read32(io, 0x8080)? == 0x4 {
                break;
            }
        }
    }
    let nctl_written = load_bb_table(io, NCTL_INIT_TABLE_8852C, rfe, cv)?;

    // 8. Enable 2R RX path, 2T TMAC TX path, 5 GHz BB gain error & initial 5 GHz TX power.
    let bb_gain = BbGainTable::decode(rfe, cv);
    set_gain_error_8852c(io, &bb_gain, 3, false, 0)?; // 5G_H default
    set_gain_error_8852c(io, &bb_gain, 3, false, 1)?;
    bb_cfg_rx_path_2r_8852c(io, false)?;
    ctrl_tx_path_tmac_8852c(io)?;
    set_txpwr_8852c(io, false)?;

    // Final BB reset release & packet-detect enable so BB actively demodulates frames.
    bb_reset_en_8852c(io, false, true)?;

    tracing::info!(
        cv = format_args!("0x{cv:02X}"),
        rfe = format_args!("0x{rfe:02X}"),
        bb_written,
        rf_b_written,
        rf_a_written,
        nctl_written,
        "rtw8852c_rfk: BB/RF/NCTL/TXPWR initialization complete"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Public API: 5 GHz Minimal Bluetooth Coexistence (`init_5g_min_btc_8852c`)
// ---------------------------------------------------------------------------

/// Writes the WL->BT hardware scoreboard (`R_AX_SCOREBOARD`, `rtw89_mac_cfg_sb`).
fn write_scoreboard_8852c<M: Rtw89Mmio + ?Sized>(io: &M, drv_bits: u32) -> Result<()> {
    let cur = io.read32(R_AX_SCOREBOARD)?;
    let mut fw_sb = (cur & B_MAC_AX_SB_FW_MASK) >> 24;
    fw_sb &= !B_MAC_AX_BTGS1_NOTIFY;
    fw_sb = (fw_sb | MAC_AX_NOTIFY_TP_MAJOR) & 0x7F;
    let val = B_AX_TOGGLE | (fw_sb << 24) | (drv_bits & B_MAC_AX_SB_DRV_MASK);
    io.write32(R_AX_SCOREBOARD, val)?;
    if !io.is_mock() {
        io.delay_us(1000);
    }
    Ok(())
}

/// Programs RTL8852C PTA GNT software control (`rtw89_mac_cfg_gnt_v1` -> `R_AX_GNT_SW_CTRL`).
fn cfg_gnt_v1_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    gnt_wl_sw: bool,
    gnt_wl: bool,
    gnt_bt_sw: bool,
    gnt_bt: bool,
    wl_act_sw: bool,
    wl_act: bool,
) -> Result<()> {
    let mut val = 0u32;
    if gnt_bt {
        val |= B_AX_GNT_BT_RFC_S0_VAL
            | B_AX_GNT_BT_RFC_S1_VAL
            | B_AX_GNT_BT_RX_VAL
            | B_AX_GNT_BT_TX_VAL;
    }
    if gnt_bt_sw {
        val |= B_AX_GNT_BT_RFC_S0_SWCTRL
            | B_AX_GNT_BT_RFC_S1_SWCTRL
            | B_AX_GNT_BT_RX_SWCTRL
            | B_AX_GNT_BT_TX_SWCTRL
            | B_AX_WL_ACT_SWCTRL;
    }
    if gnt_wl {
        val |= B_AX_GNT_WL_RFC_S0_VAL
            | B_AX_GNT_WL_RFC_S1_VAL
            | B_AX_GNT_WL_RX_VAL
            | B_AX_GNT_WL_TX_VAL
            | B_AX_GNT_WL_BB_VAL;
    }
    if gnt_wl_sw {
        val |= B_AX_GNT_WL_RFC_S0_SWCTRL
            | B_AX_GNT_WL_RFC_S1_SWCTRL
            | B_AX_GNT_WL_RX_SWCTRL
            | B_AX_GNT_WL_TX_SWCTRL
            | B_AX_GNT_WL_BB_SWCTRL;
    }
    if wl_act_sw {
        val |= B_AX_WL_ACT_SWCTRL;
    }
    if wl_act {
        val |= B_AX_WL_ACT_VAL;
    }
    io.write32(R_AX_GNT_SW_CTRL, val)
}

/// Programs RF TRX mask table entry (`rtw8852c_set_trx_mask`).
fn set_trx_mask_8852c<M: Rtw89Mmio + ?Sized>(io: &M, path: u8, group: u32, val: u32) -> Result<()> {
    phy_write_rf_v1(io, path, RR_LUTWE, RFREG_MASK, 0x20000)?;
    phy_write_rf_v1(io, path, RR_LUTWA, RFREG_MASK, group)?;
    phy_write_rf_v1(io, path, RR_LUTWD0, RFREG_MASK, val)?;
    phy_write_rf_v1(io, path, RR_LUTWE, RFREG_MASK, 0x0)?;
    Ok(())
}

/// Configures 5 GHz Minimal Bluetooth Coexistence (BTC / PTA / Scoreboard) on RTL8852CE:
/// - Notifies BT firmware via `R_AX_SCOREBOARD` (`ACTIVE | ON`),
/// - Initializes PTA (`rtw89_mac_coex_init_v1`, WL TX-resp/beacon Hi-Pri, break table),
/// - Configures RF TRX mask table per `efuse.rfe_type` (shared 2-ant vs dedicated 3-ant),
/// - Enables 5 GHz `BTC_ANT_FREERUN` (`GNT_WL=1`, `GNT_BT=1`, `WLAN_ACT=0`) so 5 GHz Wi-Fi/AWDL
///   and 2.4 GHz Bluetooth audio/HID operate simultaneously without blocking each other.
pub fn init_5g_min_btc_8852c<M: Rtw89Mmio + ?Sized>(io: &M, efuse: &Rtl8852cEfuse) -> Result<()> {
    // 1. Signal WLAN active & on in hardware scoreboard.
    write_scoreboard_8852c(io, BTC_WSCB_ACTIVE | BTC_WSCB_ON)?;

    // 2. PTA init (`rtw89_mac_coex_init_v1`, RTK mode).
    mac_write32_set(io, R_AX_BTC_CFG, B_AX_BTC_EN | B_AX_BTG_LNA1_GAIN_SEL)?;
    mac_write32_set(io, R_AX_BT_CNT_CFG, B_AX_BT_CNT_EN)?;
    mac_write16_set(io, R_AX_CCA_CFG_0, B_AX_BTCCA_EN)?;
    mac_write16_clr(io, R_AX_CCA_CFG_0, B_AX_BTCCA_BRK_TXOP_EN)?;
    io.write32_mask(R_AX_BTC_CFG, B_AX_BTC_MODE_MASK, 0)?; // MAC_AX_RTK_MODE = 0
    io.write32_mask(R_AX_RTK_MODE_CFG_V1, B_AX_SAMPLE_CLK_MASK, MAC_AX_RTK_RATE)?;

    // 3. WL TX response & beacon Hi-Pri (`rtw8852c_btc_set_wl_pri`).
    mac_write32_set(io, R_BTC_COEX_WL_REQ, B_BTC_RSP_ACK_HI | B_BTC_TX_BCN_HI)?;

    // 4. Disable RF GNT debug override and configure TRX mask per `efuse.rfe_type`.
    phy_write_rf_v1(io, 0, RR_WLSEL, RFREG_MASK, 0x0)?;
    phy_write_rf_v1(io, 1, RR_WLSEL, RFREG_MASK, 0x0)?;
    if efuse.is_shared_antenna() {
        // 2-antenna shared BTG (`BTC_BT_SS_GROUP = 0`, `BTC_BT_TX_GROUP = 1`).
        set_trx_mask_8852c(io, 0, 0, 0x5FF)?;
        set_trx_mask_8852c(io, 1, 0, 0x5FF)?;
        set_trx_mask_8852c(io, 0, 1, 0x5FF)?;
    } else {
        // 3-antenna dedicated BT.
        set_trx_mask_8852c(io, 0, 0, 0x5DF)?;
        set_trx_mask_8852c(io, 1, 0, 0x5DF)?;
    }

    // 5. PTA break table & BT counter enable.
    io.write32(R_AX_BT_BREAK_TABLE, BTC_BREAK_PARAM)?;
    mac_write32_set(io, R_AX_BT_CNT_CFG, B_AX_BT_CNT_EN | B_AX_BT_CNT_RST_V1)?;

    // 6. 5 GHz FREERUN GNT (`GNT_WL=SW_HI`, `GNT_BT=SW_HI`, `WLAN_ACT=SW_LO`).
    cfg_gnt_v1_8852c(io, true, true, true, true, true, false)?;

    // 7. Enable WL GNT on BT PLT & keep 2.4 GHz BTG sharing disabled for 5 GHz.
    io.write16(R_AX_BT_PLT, B_AX_TX_PLT_GNT_WL | B_AX_RX_PLT_GNT_WL)?;
    ctrl_btg_bt_rx_8852c(io, false)?;

    tracing::info!(
        rfe_type = format_args!("0x{:02X}", efuse.rfe_type),
        shared_ant = efuse.is_shared_antenna(),
        "rtw8852c_rfk: 5 GHz minimal BTC/PTA freerun configured"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 9. Channel Geometry & Public API: `tune_channel_8852c`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Rtw8852cChanInfo {
    primary_ch: u8,
    central_ch: u8,
    central_freq: u16,
    bw_code: u8, // 0=20M, 1=40M, 2=80M
    pri_ch_idx: u8,
    is_2g: bool,
    gain_band: usize,
    gain_ofst_band: usize,
    tssi_subband: usize, // 0=5G_B1, 1=5G_B3, 2=5G_B4
}

fn compute_chan_info(channel: u16, bw: ChannelBandwidth) -> Result<Rtw8852cChanInfo> {
    let invalid = || PcieRadioError::InvalidChannel {
        channel,
        bandwidth: bw,
    };

    let (is_2g, central_ch, pri_ch_idx, bw_code) = if (1..=14).contains(&channel) {
        let ch = channel as u8;
        match bw {
            ChannelBandwidth::Mhz20 => (true, ch, 0u8, 0u8),
            ChannelBandwidth::Mhz40 => {
                if ch <= 7 {
                    (true, ch + 2, 2, 1) // primary is LOWER (`RTW89_SC_20_LOWER = 2`)
                } else if ch <= 13 {
                    (true, ch - 2, 1, 1) // primary is UPPER (`RTW89_SC_20_UPPER = 1`)
                } else {
                    return Err(invalid());
                }
            }
            ChannelBandwidth::Mhz80 => return Err(invalid()),
        }
    } else if matches!(
        channel,
        36 | 40
            | 44
            | 48
            | 52
            | 56
            | 60
            | 64
            | 100
            | 104
            | 108
            | 112
            | 116
            | 120
            | 124
            | 128
            | 132
            | 136
            | 140
            | 144
            | 149
            | 153
            | 157
            | 161
            | 165
            | 169
            | 173
            | 177
    ) {
        let ch = channel as u8;
        match bw {
            ChannelBandwidth::Mhz20 => (false, ch, 0u8, 0u8),
            ChannelBandwidth::Mhz40 => {
                let (c, pri) = match ch {
                    36 | 44 | 52 | 60 | 100 | 108 | 116 | 124 | 132 | 140 | 149 | 157 | 165
                    | 173 => (ch + 2, 2), // RTW89_SC_20_LOWER = 2
                    40 | 48 | 56 | 64 | 104 | 112 | 120 | 128 | 136 | 144 | 153 | 161 | 169
                    | 177 => (ch - 2, 1), // RTW89_SC_20_UPPER = 1
                    _ => return Err(invalid()),
                };
                (false, c, pri, 1)
            }
            ChannelBandwidth::Mhz80 => {
                let base = match ch {
                    36..=48 => 42u8,
                    52..=64 => 58,
                    100..=112 => 106,
                    116..=128 => 122,
                    132..=144 => 138,
                    149..=161 => 155,
                    165..=177 => 171,
                    _ => return Err(invalid()),
                };
                // Upstream `rtw89` `enum rtw89_sc_offset` (`rtw89_get_primary_chan_idx`):
                // 4 = RTW89_SC_20_LOWEST (-6), 2 = RTW89_SC_20_LOWER (-2),
                // 1 = RTW89_SC_20_UPPER  (+2), 3 = RTW89_SC_20_UPMOST (+6).
                let pri = match i16::from(ch) - i16::from(base) {
                    -6 => 4,
                    -2 => 2,
                    2 => 1,
                    6 => 3,
                    _ => return Err(invalid()),
                };
                (false, base, pri, 2)
            }
        }
    } else {
        return Err(invalid());
    };

    let central_freq = if is_2g {
        if central_ch == 14 {
            2484
        } else {
            2407 + u16::from(central_ch) * 5
        }
    } else {
        5000 + u16::from(central_ch) * 5
    };

    let (gain_band, gain_ofst_band, tssi_subband) = if is_2g {
        (0, gain_offset_idx::BAND_2G_OFDM, 0)
    } else if central_ch <= 64 {
        (1, gain_offset_idx::BAND_5G_LOW, 0)
    } else if central_ch <= 144 {
        (2, gain_offset_idx::BAND_5G_MID, 1)
    } else {
        (3, gain_offset_idx::BAND_5G_HIGH, 2)
    };

    Ok(Rtw8852cChanInfo {
        primary_ch: channel as u8,
        central_ch,
        central_freq,
        bw_code,
        pri_ch_idx,
        is_2g,
        gain_band,
        gain_ofst_band,
        tssi_subband,
    })
}

/// Computes `txsc` for `R_AX_TX_SUB_CARRIER_VALUE` (`rtw89_phy_get_txsc`).
fn compute_txsc(info: &Rtw8852cChanInfo) -> u32 {
    match info.bw_code {
        1 => {
            // 40 MHz: txsc20 = 1 (upper) or 2 (lower) per `rtw89_phy_get_txsc`
            let txsc20: u32 = if info.primary_ch > info.central_ch {
                1
            } else {
                2
            };
            txsc20 & 0xF
        }
        2 => {
            let txsc20: u32 = match i16::from(info.primary_ch) - i16::from(info.central_ch) {
                2 => 1,
                -2 => 2,
                6 => 3,
                -6 => 4,
                _ => 0,
            };
            let txsc40: u32 = if info.primary_ch > info.central_ch {
                9
            } else {
                10
            };
            (txsc20 & 0xF) | ((txsc40 & 0xF) << 4)
        }
        _ => 0,
    }
}

/// Programs MAC channel width, sub-carrier, and band rate-check registers (`rtw8852c_set_channel_mac`).
fn set_channel_mac_8852c<M: Rtw89Mmio + ?Sized>(io: &M, info: &Rtw8852cChanInfo) -> Result<()> {
    mac_write8_mask(io, R_AX_WMAC_RFMOD, B_AX_WMAC_RFMOD_MASK, info.bw_code)?;
    io.write32(R_AX_TX_SUB_CARRIER_VALUE, compute_txsc(info))?;

    let cur = io.read8(R_AX_TXRATE_CHK)?;
    let cleared = cur & !(B_AX_BAND_MODE | B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6);
    let mask = if info.is_2g {
        B_AX_BAND_MODE
    } else {
        B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6
    };
    io.write8(R_AX_TXRATE_CHK, cleared | mask)
}

/// Encodes `(primary_ch, is_2g)` for `R_MAC_PIN_SEL` `B_CH_IDX_SEG0` (`rtw89_encode_chan_idx`).
#[inline]
fn encode_chan_idx_8852c(ch: u8, is_2g: bool) -> u8 {
    if is_2g {
        return ch & 0x0F;
    }
    const BASES_5G: [(u8, u8); 4] = [(5, 149), (4, 132), (3, 100), (2, 36)];
    for (idx, base) in BASES_5G {
        if ch >= base {
            let offset = (ch - base) >> 1;
            return ((idx & 0x0F) << 4) | (offset & 0x0F);
        }
    }
    0
}

/// Programs BB channel, bandwidth, gain error/offset, spur CSI/NBI, 5M mask, and TX path
/// (`rtw8852c_set_channel_bb`).
fn set_channel_bb_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    info: &Rtw8852cChanInfo,
    cv: u8,
) -> Result<()> {
    // 1. 2.4 GHz CCK Barker/CCK SCO inverse frequency.
    if info.is_2g {
        let ch_elem = if info.bw_code == 0 {
            usize::from(info.central_ch.saturating_sub(1))
        } else if info.primary_ch < info.central_ch {
            usize::from(info.central_ch.saturating_sub(3))
        } else {
            usize::from(info.central_ch.saturating_add(1))
        }
        .min(13);
        phy_write32_mask(
            io,
            R_BK_FC0_INV_V1,
            B_SCO_FC0_INV_MSK_V1,
            SCO_BARKER_THRESHOLD_2G[ch_elem],
        )?;
        phy_write32_mask(
            io,
            R_CCK_FC0_INV_V1,
            B_SCO_FC0_INV_MSK_V1,
            SCO_CCK_THRESHOLD_2G[ch_elem],
        )?;
    }

    // 2. BB gain error + eFuse RX gain offset + band select (`rtw8852c_ctrl_ch`).
    let bb_gain = BbGainTable::decode(efuse.rfe_type, cv);
    for path in 0..2 {
        set_gain_error_8852c(io, &bb_gain, info.gain_band, info.is_2g, path)?;
        set_gain_offset_8852c(io, efuse, info.is_2g, info.gain_ofst_band, path)?;
    }

    let band_sel_val = u32::from(info.is_2g);
    phy_write32_mask(
        io,
        R_PATH0_BAND_SEL_V1,
        B_PATH0_BAND_SEL_MSK_V1,
        band_sel_val,
    )?;
    phy_write32_mask(
        io,
        R_PATH1_BAND_SEL_V1,
        B_PATH1_BAND_SEL_MSK_V1,
        band_sel_val,
    )?;
    phy_write32_clr(io, R_2P4G_BAND, B_2P4G_BAND_SEL)?;

    // Center frequency & SCO inverse (`round((1<<18) / central_freq)`).
    phy_write32_mask(io, R_FC0_V1, B_FC0_MSK_V1, u32::from(info.central_freq))?;
    let sco = ((1u32 << 18) + u32::from(info.central_freq) / 2) / u32::from(info.central_freq);
    phy_write32_mask(io, R_FC0_BW, B_FC0_BW_INV, sco)?;
    let chan_idx = encode_chan_idx_8852c(info.primary_ch, info.is_2g);
    phy_write32_mask(io, R_MAC_PIN_SEL, B_CH_IDX_SEG0, u32::from(chan_idx))?;

    // 3. Bandwidth, primary subchannel, sample delay, ADC clock, EDCCA (`rtw8852c_ctrl_bw`).
    phy_write32_mask(io, R_FC0_BW, B_FC0_BW_SET, u32::from(info.bw_code))?;
    phy_write32_mask(io, R_CHBW_MOD, B_CHBW_MOD_SBW, 0)?;
    phy_write32_mask(
        io,
        R_CHBW_MOD,
        B_CHBW_MOD_PRICH,
        if info.bw_code == 0 {
            0
        } else {
            u32::from(info.pri_ch_idx)
        },
    )?;

    let (sampl_dly, bw_sel) = match info.bw_code {
        2 => (0x2u32, 0xDu32), // 80 MHz
        _ => (0x3u32, 0xFu32), // 20 / 40 MHz
    };
    phy_write32_mask(io, R_P0_CFCH_BW0, B_P0_CFCH_BW0, sampl_dly)?;
    phy_write32_mask(io, R_P0_CFCH_BW0 | 0x100, B_P0_CFCH_BW0, sampl_dly)?;
    phy_write32_mask(io, R_P0_CFCH_BW1, B_P0_CFCH_BW1, bw_sel)?;
    phy_write32_mask(io, R_P0_CFCH_BW1 | 0x100, B_P0_CFCH_BW1, bw_sel)?;

    let is_40m = u32::from(info.bw_code == 1);
    phy_write32_mask(io, R_FC0_V1, B_RX_BW40_2XFFT_EN_MSK_V1, is_40m)?;
    phy_write32_mask(io, R_T2F_GI_COMB, B_T2F_GI_COMB_EN, is_40m)?;

    // `rtw8852c_bw_setting` for 20/40/80 MHz on Path A & B.
    for (adc, wbadc) in [(0xC0ECu32, 0xC0E4u32), (0xC1ECu32, 0xC1E4u32)] {
        phy_write32_mask(io, adc, 0x6000, 0x0)?;
        phy_write32_mask(io, wbadc, 0x30, 0x2)?;
    }

    // `rtw8852c_edcca_per20_bitmap_sifs`.
    phy_write32_mask(
        io,
        R_SNDCCA_A1,
        B_SNDCCA_A1_EN,
        if info.bw_code == 0 { 0xFF } else { 0x00 },
    )?;
    phy_write32_mask(io, R_SNDCCA_A2, B_SNDCCA_A2_VAL, 0)?;

    // 4. CCK demod enable (2.4 GHz) vs disable (5 GHz).
    if info.is_2g {
        phy_write32_mask(io, R_UPD_CLK_ADC, B_ENABLE_CCK, 1)?;
        phy_write32_mask(io, R_RXCCA_V1, B_RXCCA_DIS_V1, 0)?;
        phy_write32_mask(io, R_PD_ARBITER_OFF, B_PD_ARBITER_OFF, 0)?;
    } else {
        phy_write32_mask(io, R_UPD_CLK_ADC, B_ENABLE_CCK, 0)?;
        phy_write32_mask(io, R_RXCCA_V1, B_RXCCA_DIS_V1, 1)?;
        phy_write32_mask(io, R_PD_ARBITER_OFF, B_PD_ARBITER_OFF, 1)?;
    }

    // 5. Spur CSI/NBI elimination (`rtw8852c_spur_elimination`, important for ch155 / 5760 MHz!).
    let spur_freq: u32 = if info.is_2g {
        if (info.bw_code == 0 && (5..=8).contains(&info.central_ch))
            || (info.bw_code == 1 && (3..=10).contains(&info.central_ch))
        {
            2440
        } else if info.bw_code == 0 && info.central_ch == 13 {
            2480
        } else {
            0
        }
    } else if matches!(info.central_ch, 151 | 153 | 155 | 163) {
        5760
    } else {
        0
    };

    const NBI_REGS: [(u32, u32); 2] = [(0x4C14, 0x4C20), (0x4CD8, 0x4CE4)];
    if spur_freq == 0 {
        phy_write32_mask(io, R_SEG0CSI_EN, B_SEG0CSI_EN, 0)?;
        for &(n1, n2) in &NBI_REGS {
            phy_write32_mask(io, n1, 0x1000, 0)?;
            phy_write32_mask(io, n2, 0x1000, 0)?;
        }
    } else {
        let freq_diff = (spur_freq as i64 - i64::from(info.central_freq)) * 1_000_000;
        let csi_idx = if freq_diff >= 0 {
            (freq_diff + 39_062) / 78_125
        } else {
            (freq_diff - 39_062) / 78_125
        };
        let csi_tone = csi_idx.rem_euclid(2048) as u32;
        phy_write32_mask(io, R_SEG0CSI, B_SEG0CSI_IDX, csi_tone)?;
        phy_write32_mask(io, R_SEG0CSI_EN, B_SEG0CSI_EN, 1)?;

        let nbi_idx = freq_diff.div_euclid(312_500);
        let nbi_frac = freq_diff.rem_euclid(312_500);
        let nbi_tone = match info.bw_code {
            0 => (nbi_idx + 32).rem_euclid(64) as u32,
            1 => nbi_idx.rem_euclid(128) as u32,
            _ => nbi_idx.rem_euclid(256) as u32,
        };
        let nbi_frac_tone = ((nbi_frac + 39_062) / 78_125) as u32;
        for &(n1, n2) in &NBI_REGS {
            phy_write32_mask(io, n1, 0xFF, nbi_tone)?;
            phy_write32_mask(io, n1, 0xC00, nbi_frac_tone)?;
            phy_write32_mask(io, n1, 0x1000, 0)?;
            phy_write32_mask(io, n1, 0x1000, 1)?;
            phy_write32_mask(io, n2, 0x1000, 0)?;
        }
    }
    phy_write32_mask(io, R_PD_BOOST_EN, B_PD_BOOST_EN, 1)?;

    // 6. BTG RX sharing (disabled on 5 GHz, enabled on 2.4 GHz) & 5M mask (`rtw8852c_5m_mask`).
    ctrl_btg_bt_rx_8852c(io, info.is_2g)?;

    let (mask_5m_en, mask_5m_low) = match info.bw_code {
        1 => (true, info.pri_ch_idx == 2), // RTW89_SC_20_LOWER = 2
        2 => (
            info.pri_ch_idx == 3 || info.pri_ch_idx == 4, // UPMOST=3, LOWEST=4
            info.pri_ch_idx == 4,                         // RTW89_SC_20_LOWEST = 4
        ),
        _ => (false, false),
    };
    if !mask_5m_en {
        phy_write32_mask(io, R_PATH0_5MDET, B_PATH_5MDET_EN, 0)?;
        phy_write32_mask(io, R_PATH1_5MDET, B_PATH_5MDET_EN, 0)?;
        phy_write32_mask(io, R_ASSIGN_SBD_OPT, B_ASSIGN_SBD_OPT_EN, 0)?;
    } else {
        for reg in [R_PATH0_5MDET, R_PATH1_5MDET] {
            phy_write32_mask(io, reg, B_PATH_5MDET_TH, 0x4)?;
            phy_write32_mask(io, reg, B_PATH_5MDET_EN, 0x1)?;
            phy_write32_mask(io, reg, B_PATH_5MDET_SB2, u32::from(!mask_5m_low))?;
            phy_write32_mask(io, reg, B_PATH_5MDET_SB0, u32::from(mask_5m_low))?;
        }
        phy_write32_mask(io, R_ASSIGN_SBD_OPT, B_ASSIGN_SBD_OPT_EN, 1)?;
    }

    // 7. CDD EVM check, TXPW_RSTB pulse, MUIC off (non-6G), 2T TMAC TX path, BB async reset.
    phy_write32_mask(io, R_CDD_EVM_CHK_EN, B_CDD_EVM_CHK_EN, 1)?;
    phy_write32_mask(io, R_P0_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 1)?;
    phy_write32_mask(io, R_P0_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 3)?;
    phy_write32_mask(io, R_P1_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 1)?;
    phy_write32_mask(io, R_P1_TXPW_RSTB, B_TXPW_RSTB_TSSI_MANON, 3)?;
    phy_write32_clr(io, R_MUIC, B_MUIC_EN)?;
    ctrl_tx_path_tmac_8852c(io)?;
    bb_reset_all_8852c(io)
}

/// Programs BOTH A-die (`0x18`) and D-die (`0x10018`) RF channel/BW registers + RXBB/TIA BW
/// (`rtw8852c_set_channel_rf`).
fn set_channel_rf_8852c<M: Rtw89Mmio + ?Sized>(io: &M, info: &Rtw8852cChanInfo) -> Result<()> {
    let band_bits: u32 = if info.is_2g { 0 } else { 1 };
    let rf_bw: u32 = match info.bw_code {
        0 => 3, // CFGCH_BW_20M
        1 => 2, // CFGCH_BW_40M
        _ => 1, // CFGCH_BW_80M
    };
    let rxbb_val: u32 = match info.bw_code {
        0 => 0x1B,
        1 => 0x13,
        _ => 0x0B,
    };
    let (cfch_bw0, cfch_bw1) = match info.bw_code {
        2 => (0x2u32, 0xDu32),
        _ => (0x3u32, 0xFu32),
    };

    // 1. `_ctrl_ch`: update channel & band on BOTH A-die (`0x18`) and D-die (`0x10018`).
    for path in 0..2u8 {
        for reg18 in [RR_CFGCH, RR_CFGCH_V1] {
            let mut val = phy_read_rf_v1(io, path, reg18, RFREG_MASK)?;
            val &= !(RR_CFGCH_BAND1 | RR_CFGCH_BAND0 | RR_CFGCH_CH);
            val |= u32::from(info.central_ch) & RR_CFGCH_CH;
            val |= (band_bits << 8) & RR_CFGCH_BAND0;
            val |= (band_bits << 16) & RR_CFGCH_BAND1;
            phy_write_rf_v1(io, path, reg18, RFREG_MASK, val)?;
            if !io.is_mock() {
                io.delay_us(100);
            }
        }
    }

    // 2. `_ctrl_bw`: update BW on BOTH A-die (`0x18`) and D-die (`0x10018`) + BB CFCH BW.
    for path in 0..2u8 {
        for reg18 in [RR_CFGCH, RR_CFGCH_V1] {
            let mut val = phy_read_rf_v1(io, path, reg18, RFREG_MASK)?;
            val &= !RR_CFGCH_BW;
            val |= (rf_bw << 10) & RR_CFGCH_BW;
            phy_write32_mask(
                io,
                R_P0_CFCH_BW0 | (u32::from(path) << 8),
                B_P0_CFCH_BW0,
                cfch_bw0,
            )?;
            phy_write32_mask(
                io,
                R_P0_CFCH_BW1 | (u32::from(path) << 8),
                B_P0_CFCH_BW1,
                cfch_bw1,
            )?;
            phy_write_rf_v1(io, path, reg18, RFREG_MASK, val)?;
        }
    }

    // 3. `_rxbb_bw` & `_set_tia_bw`.
    for path in 0..2u8 {
        phy_write_rf_v1(io, path, RR_LUTWE2, RR_LUTWE2_RTXBW, 0x1)?;
        phy_write_rf_v1(io, path, RR_LUTWA, RR_LUTWA_M2, 0xA)?;
        phy_write_rf_v1(io, path, RR_LUTWD0, RR_LUTWD0_LB, rxbb_val)?;
        phy_write_rf_v1(io, path, RR_LUTWE2, RR_LUTWE2_RTXBW, 0x0)?;
        phy_write_rf_v1(io, path, RR_RXBB2, RR_RXBB2_EBW, 0x2)?; // non-160M
    }

    Ok(())
}

/// Tunes RTL8852CE MAC, BB, RF (A-die + D-die), and TX power tables to `(channel, bw)`
/// (`rtw8852c_set_channel_help` + `rtw8852c_set_channel` + `rtw8852c_set_txpwr`).
pub fn tune_channel_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    channel: u16,
    bw: ChannelBandwidth,
) -> Result<()> {
    let info = compute_chan_info(channel, bw)?;
    let cv = read_chip_cv(io)?;

    // Enter channel switch (`rtw8852c_set_channel_help(enter=true)`).
    phy_write32_mask(io, R_UPD_P0, B_UPD_P0_EN, 0)?;
    phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_RST, 0xF)?;
    if !io.is_mock() {
        io.delay_us(40);
    }
    bb_reset_en_8852c(io, info.is_2g, false)?;

    // Program MAC, BB, RF, and TX power.
    set_channel_mac_8852c(io, &info)?;
    set_channel_bb_8852c(io, efuse, &info, cv)?;
    set_channel_rf_8852c(io, &info)?;
    set_txpwr_8852c(io, info.is_2g)?;

    // Leave channel switch (`rtw8852c_set_channel_help(enter=false)`).
    phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_RST, 0x0)?;
    phy_write32_mask(io, R_UPD_P0, B_UPD_P0_EN, 1)?;
    bb_reset_en_8852c(io, info.is_2g, true)?;

    tracing::info!(
        channel,
        central_ch = info.central_ch,
        central_freq_mhz = info.central_freq,
        bw = %bw,
        "rtw8852c_rfk: tuned MAC/BB/RF/TXPWR"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 10. Essential Bounded RFK Routines (RCK / DACK / RX DCK / IQK / TSSI)
// ---------------------------------------------------------------------------

fn txck_force<M: Rtw89Mmio + ?Sized>(io: &M, path: u8, force: bool, ck: u32) -> Result<()> {
    let reg = R_P0_RXCK | (u32::from(path) << 13);
    phy_write32_mask(io, reg, B_P0_TXCK_ON, 0)?;
    if !force {
        return Ok(());
    }
    phy_write32_mask(io, reg, B_P0_TXCK_VAL, ck)?;
    phy_write32_mask(io, reg, B_P0_TXCK_ON, 1)
}

fn rxck_force<M: Rtw89Mmio + ?Sized>(io: &M, path: u8, force: bool, ck: u32) -> Result<()> {
    let reg = R_P0_RXCK | (u32::from(path) << 13);
    phy_write32_mask(io, reg, B_P0_RXCK_ON, 0)?;
    if !force {
        return Ok(());
    }
    phy_write32_mask(io, reg, B_P0_RXCK_VAL, ck)?;
    phy_write32_mask(io, reg, B_P0_RXCK_ON, 1)?;

    // `_ck480M`, `_ck960M`, `_ck1920M` from `rtw8852c_rfk.c`.
    let (ctl, en, bw0, bw1, mul, lp) = match ck {
        1 => (0x8, 0x2, 0x3, 0xF, 0x0, 0x9), // ADC_480M
        2 => (0x8, 0x2, 0x2, 0x8, 0x0, 0x9), // ADC_960M
        _ => (0x8, 0x0, 0x2, 0x4, 0x6, 0x9), // ADC_1920M
    };
    let shift = u32::from(path) << 8;
    phy_write32_mask(io, R_P0_CFCH_BW0 | shift, B_P0_CFCH_CTL, ctl)?;
    phy_write32_mask(io, R_P0_CFCH_BW0 | shift, B_P0_CFCH_EN, en)?;
    phy_write32_mask(io, R_P0_CFCH_BW0 | shift, B_P0_CFCH_BW0, bw0)?;
    phy_write32_mask(io, R_P0_CFCH_BW1 | shift, B_P0_CFCH_BW1, bw1)?;
    phy_write32_mask(io, R_DRCK | shift, B_DRCK_MUL, mul)?;
    phy_write32_mask(io, R_ADCMOD | shift, B_ADCMOD_LP, lp)
}

/// RC calibration on Path A & B (`rtw8852c_rck`).
fn run_rck_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    for path in 0..2u8 {
        let rf_reg5 = phy_read_rf_v1(io, path, RR_RSV1, RFREG_MASK)?;
        phy_write_rf_v1(io, path, RR_RSV1, RR_RSV1_RST, 0x0)?;
        phy_write_rf_v1(io, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)?;
        phy_write_rf_v1(io, path, RR_RCKC, RFREG_MASK, 0x00240)?;

        for _ in 0..15u32 {
            if phy_read_rf_v1(io, path, RR_RCKS, 1 << 3)? != 0 {
                break;
            }
            io.delay_us(2);
        }
        let rck_val = phy_read_rf_v1(io, path, RR_RCKC, RR_RCKC_CA)?;
        phy_write_rf_v1(io, path, RR_RCKC, RFREG_MASK, rck_val)?;
        phy_write_rf_v1(io, path, RR_RSV1, RFREG_MASK, rf_reg5)?;
    }
    Ok(())
}

/// DAC / ADC calibration (`rtw8852c_dack`: DRCK + ADDCK + S0/S1 DACK + reload).
fn run_dack_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    let rf0_0 = phy_read_rf_v1(io, 0, RR_MOD, RFREG_MASK)?;
    let rf1_0 = phy_read_rf_v1(io, 1, RR_MOD, RFREG_MASK)?;

    // 1. DRCK (`_drck`).
    phy_write32_mask(io, R_DRCK, B_DRCK_EN, 0x1)?;
    for _ in 0..500u32 {
        if phy_read32_mask(io, R_DRCK_RES, 1 << 3)? != 0 {
            break;
        }
        io.delay_us(20);
    }
    run_rfk_ops(io, rtw8852c_tables::DRCK_DEFS)?;
    let drck_val = phy_read32_mask(io, R_DRCK_RES, B_DRCK_RES)?;
    phy_write32_mask(io, R_DRCK, B_DRCK_IDLE, 0x0)?;
    phy_write32_mask(io, R_DRCK, B_DRCK_VAL, drck_val)?;

    // 2. ADDCK (`_addck` + backup + reload).
    phy_write_rf_v1(io, 0, RR_RSV1, RR_RSV1_RST, 0x0)?;
    phy_write_rf_v1(io, 1, RR_RSV1, RR_RSV1_RST, 0x0)?;
    phy_write_rf_v1(io, 0, RR_MOD, RFREG_MASK, 0x337E1)?;
    phy_write_rf_v1(io, 1, RR_MOD, RFREG_MASK, 0x337E1)?;

    for (addck, res_reg) in [(R_ADDCK0, R_ADDCKR0), (R_ADDCK1, R_ADDCKR1)] {
        phy_write32_mask(io, addck, B_ADDCK0_RST, 0x1)?;
        phy_write32_mask(io, addck, B_ADDCK0_EN, 0x1)?;
        phy_write32_mask(io, addck, B_ADDCK0_EN, 0x0)?;
        io.delay_us(1);
        phy_write32_mask(io, addck, B_ADDCK0, 0x1)?;
        for _ in 0..500u32 {
            if phy_read32_mask(io, res_reg, 1 << 0)? != 0 {
                break;
            }
            io.delay_us(20);
        }
        phy_write32_mask(io, addck, B_ADDCK0_RST, 0x0)?;
    }

    phy_write32_mask(io, R_ADDCK0, B_ADDCK0, 0x0)?;
    let addck0_a0 = phy_read32_mask(io, R_ADDCKR0, B_ADDCKR0_A0)?;
    let addck0_a1 = phy_read32_mask(io, R_ADDCKR0, B_ADDCKR0_A1)?;
    phy_write32_mask(io, R_ADDCK1, B_ADDCK0, 0x0)?;
    let addck1_a0 = phy_read32_mask(io, R_ADDCKR1, B_ADDCKR0_A0)?;
    let addck1_a1 = phy_read32_mask(io, R_ADDCKR1, B_ADDCKR0_A1)?;

    phy_write32_mask(io, R_ADDCK0_RL, B_ADDCK0_RL1, addck0_a0)?;
    phy_write32_mask(io, R_ADDCK0_RL, B_ADDCK0_RL0, addck0_a1)?;
    phy_write32_mask(io, R_ADDCK0_RL, B_ADDCK0_RLS, 0x3)?;
    phy_write32_mask(io, R_ADDCK1_RL, B_ADDCK0_RL1, addck1_a0)?;
    phy_write32_mask(io, R_ADDCK1_RL, B_ADDCK0_RL0, addck1_a1)?;
    phy_write32_mask(io, R_ADDCK1_RL, B_ADDCK0_RLS, 0x3)?;

    // 3. S0 & S1 DACK (`_dack_s0` & `_dack_s1`).
    phy_write_rf_v1(io, 0, RR_MODOPT, RFREG_MASK, 0x0)?;
    phy_write_rf_v1(io, 1, RR_MODOPT, RFREG_MASK, 0x0)?;

    for path in 0..2u8 {
        txck_force(io, path, true, 3)?; // DAC_160M
        run_rfk_ops(
            io,
            if path == 0 {
                rtw8852c_tables::DACK_DEFS_S0
            } else {
                rtw8852c_tables::DACK_DEFS_S1
            },
        )?;
        run_rfk_ops(
            io,
            if path == 0 {
                rtw8852c_tables::DACK_RESET_DEFS_A
            } else {
                rtw8852c_tables::DACK_RESET_DEFS_B
            },
        )?;

        if path == 0 {
            phy_write32_mask(io, R_DCOF1, B_DCOF1_S, 0x1)?;
            for _ in 0..500u32 {
                if phy_read32_mask(io, R_DACK_S0P0, B_DACK_S0P0_OK)? != 0
                    && phy_read32_mask(io, R_DACK_S0P1, B_DACK_S0P1_OK)? != 0
                    && phy_read32_mask(io, R_DACK_S0P2, B_DACK_S0P2_OK)? != 0
                    && phy_read32_mask(io, R_DACK_S0P3, B_DACK_S0P3_OK)? != 0
                {
                    break;
                }
                io.delay_us(20);
            }
            phy_write32_mask(io, R_DCOF1, B_DCOF1_S, 0x0)?;
        } else {
            phy_write32_mask(io, R_DACK1_K, B_DACK1_EN, 0x1)?;
            for _ in 0..500u32 {
                if phy_read32_mask(io, R_DACK_S1P0, B_DACK_S1P0_OK)? != 0
                    && phy_read32_mask(io, R_DACK_S1P1, B_DACK_S1P1_OK)? != 0
                    && phy_read32_mask(io, R_DACK_S1P2, B_DACK_S1P2_OK)? != 0
                    && phy_read32_mask(io, R_DACK_S1P3, B_DACK_S1P3_OK)? != 0
                {
                    break;
                }
                io.delay_us(20);
            }
            phy_write32_mask(io, R_DACK1_K, B_DACK1_EN, 0x0)?;
        }
        txck_force(io, path, false, 7)?; // DAC_960M

        // Backup & reload MSBK/bias/DADCK.
        let mut msbk = [[0u32; 16]; 2];
        let (biask, dadck) = if path == 0 {
            phy_write32_mask(io, R_P0_NRBW, B_P0_NRBW_DBG, 0x1)?;
            for i in 0..16u32 {
                phy_write32_mask(io, R_DCOF0, B_DCOF0_V, i)?;
                msbk[0][i as usize] = phy_read32_mask(io, R_DACK_S0P2, B_DACK_S0M0)?;
                phy_write32_mask(io, R_DCOF8, B_DCOF8_V, i)?;
                msbk[1][i as usize] = phy_read32_mask(io, R_DACK_S0P3, B_DACK_S0M1)?;
            }
            let b = [
                phy_read32_mask(io, R_DACK_BIAS00, B_DACK_BIAS00)?,
                phy_read32_mask(io, R_DACK_BIAS01, B_DACK_BIAS01)?,
            ];
            let d = [
                phy_read32_mask(io, R_DACK_DADCK00, B_DACK_DADCK00)?,
                phy_read32_mask(io, R_DACK_DADCK01, B_DACK_DADCK01)?,
            ];
            (b, d)
        } else {
            phy_write32_mask(io, R_P1_DBGMOD, B_P1_DBGMOD_ON, 0x1)?;
            for i in 0..16u32 {
                phy_write32_mask(io, R_DACK10, B_DACK10, i)?;
                msbk[0][i as usize] = phy_read32_mask(io, R_DACK_S1P2, B_DACK10S)?;
                phy_write32_mask(io, R_DACK11, B_DACK11, i)?;
                msbk[1][i as usize] = phy_read32_mask(io, R_DACK_S1P3, B_DACK11S)?;
            }
            let b = [
                phy_read32_mask(io, R_DACK_BIAS10, B_DACK_BIAS10)?,
                phy_read32_mask(io, R_DACK_BIAS11, B_DACK_BIAS11)?,
            ];
            let d = [
                phy_read32_mask(io, R_DACK_DADCK10, B_DACK_DADCK10)?,
                phy_read32_mask(io, R_DACK_DADCK11, B_DACK_DADCK11)?,
            ];
            (b, d)
        };

        for idx in 0..2usize {
            let offset =
                (if idx == 0 { 0u32 } else { 0x14 }) + (if path == 0 { 0u32 } else { 0x28 });
            run_rfk_ops(io, rtw8852c_tables::DACK_RELOAD_DEFS)?;
            for (blk, base_i) in [(0u32, 12usize), (4, 8), (8, 4), (12, 0)] {
                let val = (msbk[idx][base_i] & 0xFF)
                    | ((msbk[idx][base_i + 1] & 0xFF) << 8)
                    | ((msbk[idx][base_i + 2] & 0xFF) << 16)
                    | ((msbk[idx][base_i + 3] & 0xFF) << 24);
                phy_write32(io, 0xC200 + offset + blk, val)?;
            }
            let val = (biask[idx] << 22) | (dadck[idx] << 14);
            phy_write32(io, 0xC210 + offset, val)?;
            phy_write32_set(io, 0xC210 + offset, 1)?;
        }

        if path == 0 {
            phy_write32_mask(io, R_P0_NRBW, B_P0_NRBW_DBG, 0x0)?;
        } else {
            phy_write32_mask(io, R_P1_DBGMOD, B_P1_DBGMOD_ON, 0x0)?;
        }
    }

    phy_write_rf_v1(io, 0, RR_MOD, RFREG_MASK, rf0_0)?;
    phy_write_rf_v1(io, 1, RR_MOD, RFREG_MASK, rf1_0)?;
    phy_write_rf_v1(io, 0, RR_RSV1, RR_RSV1_RST, 0x1)?;
    phy_write_rf_v1(io, 1, RR_RSV1, RR_RSV1_RST, 0x1)?;
    Ok(())
}

/// RX DC offset calibration on Path A & B (`rtw8852c_rx_dck`).
fn run_rx_dck_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    let toggle = |io: &M, path: u8| -> Result<()> {
        phy_write_rf_v1(io, path, RR_DCK, RR_DCK_LV, 0x0)?;
        phy_write_rf_v1(io, path, RR_DCK, RR_DCK_LV, 0x1)?;
        for _ in 0..200u32 {
            if phy_read_rf_v1(io, path, RR_DCK1, RR_DCK1_DONE)? != 0 {
                break;
            }
            io.delay_us(10);
        }
        phy_write_rf_v1(io, path, RR_DCK, RR_DCK_LV, 0x0)
    };

    for path in 0..2u8 {
        let rf_reg5 = phy_read_rf_v1(io, path, RR_RSV1, RFREG_MASK)?;
        phy_write_rf_v1(io, path, RR_RSV1, RR_RSV1_RST, 0x0)?;
        phy_write_rf_v1(io, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)?;
        phy_write_rf_v1(io, path, RR_MOD, RR_MOD_LO_SEL, 0x0)?;

        phy_write_rf_v1(io, path, RR_DCK1, RR_DCK1_CLR, 0x0)?;
        toggle(io, path)?;
        if phy_read_rf_v1(io, path, RR_DCKC, RR_DCKC_CHK)? != 0 {
            let res = phy_read_rf_v1(io, path, RR_DCK, RR_DCK_DONE)?;
            if res > 1 {
                phy_write_rf_v1(io, path, RR_RXBB2, RR_RXBB2_IDAC, res)?;
                toggle(io, path)?;
                phy_write_rf_v1(io, path, RR_RXBB2, RR_RXBB2_IDAC, 0x1)?;
            }
        }

        phy_write_rf_v1(io, path, RR_RSV1, RFREG_MASK, rf_reg5)?;
        phy_write32_mask(
            io,
            R_P0_TSSI_TRK + (u32::from(path) << 13),
            B_P0_TSSI_TRK_EN,
            0,
        )?;
    }
    Ok(())
}

/// Triggers a single NCTL IQK one-shot command (`_iqk_one_shot` + `_iqk_check_cal`).
fn iqk_one_shot<M: Rtw89Mmio + ?Sized>(
    io: &M,
    path: u8,
    cmd_base: u32,
    rfc_ctl_val: u32,
) -> Result<bool> {
    let addr_rfc_ctl = R_UPD_CLK + (u32::from(path) << 13);
    phy_write32_mask(io, addr_rfc_ctl, 0x0000_0002, rfc_ctl_val)?;
    phy_write32(io, R_NCTL_CFG, cmd_base + 1)?;
    io.delay_us(15);

    let mut done = false;
    for _ in 0..410u32 {
        if phy_read32_mask(io, 0xBFF8, 0xFF)? == 0x55 {
            done = true;
            break;
        }
        io.delay_us(20);
    }
    phy_write32_clr(io, R_NCTL_N1, 0xFF)?;
    phy_write32_mask(io, addr_rfc_ctl, 0x0000_0002, 0x0)?;
    Ok(!done)
}

/// Bounded TX/RX I/Q imbalance & LO leakage calibration (`rtw8852c_iqk`).
fn run_iqk_8852c<M: Rtw89Mmio + ?Sized>(io: &M, info: &Rtw8852cChanInfo) -> Result<()> {
    const BACKUP_BB: [u32; 8] = [
        0x8120, 0xC0D4, 0xC0D8, 0xC0E8, 0x8220, 0xC1D4, 0xC1D8, 0xC1E8,
    ];
    const BACKUP_RF: [u32; 7] = [0xDF, 0x5F, 0x8F, 0x97, 0xA3, 0x05, 0x10005];
    const TXK_A_TRACK: [u32; 3] = [0x5, 0x6, 0x7];
    const TXK_G_TRACK: [u32; 3] = [0x5, 0x6, 0x6];
    const TXK_A_GAIN: [u32; 3] = [0x12, 0x09, 0x0E];
    const TXK_G_GAIN: [u32; 3] = [0x0E, 0x0A, 0x0E];
    const RXK_A_GAIN: [u32; 4] = [0x190, 0x198, 0x310, 0x318];
    const RXK_G_GAIN: [u32; 4] = [0x252, 0x26C, 0x350, 0x360];
    const RXK_G_ATT: [u32; 4] = [0x00, 0x07, 0x00, 0x03];

    let band_id = if info.is_2g { 0u32 } else { 1u32 };
    phy_write32(io, R_IQKINF, 0)?;

    for path in 0..2u8 {
        let p_u32 = u32::from(path);
        let p_sh8 = p_u32 << 8;
        let p_sh13 = p_u32 << 13;

        // Record IQK channel info.
        phy_write32_mask(io, R_IQKINF, B_IQKINF_VER, 0x2A)?;
        phy_write32_mask(io, R_IQKCH, B_IQKCH_BAND << (p_u32 * 16), band_id)?;
        phy_write32_mask(
            io,
            R_IQKCH,
            B_IQKCH_BW << (p_u32 * 16),
            u32::from(info.bw_code),
        )?;
        phy_write32_mask(
            io,
            R_IQKCH,
            B_IQKCH_CH << (p_u32 * 16),
            u32::from(info.central_ch),
        )?;
        phy_write32_mask(io, R_IQKINF2, B_IQKINF2_NCTLV, 0x0D)?;

        // Backup BB and RF registers.
        let mut bk_bb = [0u32; 8];
        for (i, &r) in BACKUP_BB.iter().enumerate() {
            bk_bb[i] = phy_read32(io, r)?;
        }
        let mut bk_rf = [0u32; 7];
        for (i, &r) in BACKUP_RF.iter().enumerate() {
            bk_rf[i] = phy_read_rf_v1(io, path, r, RFREG_MASK)?;
        }

        // `_iqk_macbb_setting`.
        phy_write_rf_v1(io, path, RR_BBDC, RR_BBDC_SEL, 0x0)?;
        phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_A0 << p_u32, 0x1)?;
        phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_A1 << p_u32, 0x0)?;
        phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_A2 << p_u32, 0x1)?;
        phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_A3 << p_u32, 0x0)?;
        if path == 0 {
            phy_write32_mask(io, R_P0_AGC_CTL, B_P0_AGC_EN, 0x0)?;
        } else {
            phy_write32_mask(io, R_P1_AGC_CTL, B_P1_AGC_EN, 0x0)?;
        }
        phy_write32(io, R_UPD_CLK | p_sh13, 0xF801_FFFD)?;
        phy_write32_mask(io, R_UPD_CLK | p_sh13, B_DPD_DIS, 0x1)?;
        phy_write32_mask(io, R_UPD_CLK | p_sh13, B_DAC_VAL, 0x1)?;
        txck_force(io, path, true, 7)?; // DAC_960M
        phy_write32_mask(io, R_UPD_CLK | p_sh13, B_DPD_GDIS, 0x1)?;
        rxck_force(io, path, true, 3)?; // ADC_1920M
        phy_write32_mask(io, R_UPD_CLK | p_sh13, B_ACK_VAL, 0x2)?;
        phy_write32_mask(io, R_P0_NRBW | p_sh13, B_P0_NRBW_DBG, 0x1)?;
        phy_write32_mask(io, R_ANAPAR_PW15, B_ANAPAR_PW15, 0x1F)?;
        phy_write32_mask(io, R_ANAPAR_PW15, B_ANAPAR_PW15, 0x13)?;
        phy_write32_mask(io, R_ANAPAR, B_ANAPAR_15, 0x0001)?;
        phy_write32_mask(io, R_ANAPAR, B_ANAPAR_15, 0x0041)?;
        phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_A1 << p_u32, 0x1)?;
        phy_write32_mask(io, R_ADC_FIFO, B_ADC_FIFO_A3 << p_u32, 0x1)?;

        // `_iqk_preset`.
        phy_write32_mask(io, R_COEF_SEL + p_sh8, B_COEF_SEL_IQC, 0)?;
        phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_G3, 0)?;
        phy_write_rf_v1(io, path, RR_RSV1, RR_RSV1_RST, 0x0)?;
        phy_write32(io, R_NCTL_RPT, 0x0000_0080)?;
        phy_write32(io, R_KIP_SYSCFG, 0x81FF_010A)?;

        // `_iqk_txk_setting`.
        if info.is_2g {
            phy_write_rf_v1(io, path, RR_TXG1, RR_TXG1_ATT2, 0x0)?;
            phy_write_rf_v1(io, path, RR_TXG1, RR_TXG1_ATT1, 0x0)?;
            phy_write_rf_v1(io, path, RR_TXG2, RR_TXG2_ATT0, 0x1)?;
        } else {
            phy_write_rf_v1(io, path, RR_TXATANK, RR_TXATANK_LBSW2, 0x0)?;
            phy_write_rf_v1(io, path, RR_TXPOW, RR_TXPOW_TXAS, 0x1)?;
        }
        phy_write_rf_v1(io, path, RR_TXA2, RR_TXA2_LDO, 0xF)?;
        phy_write_rf_v1(io, path, RR_TXGA, RR_TXGA_LOK_EXT, 0x0)?;
        phy_write_rf_v1(io, path, RR_LUTWE, RR_LUTWE_LOK, 0x1)?;
        phy_write_rf_v1(io, path, RR_MOD, RFREG_MASK, 0x403E1)?;
        io.delay_us(10);
        phy_write_rf_v1(io, path, RR_TXIG, RR_TXIG_GR0, 0x0)?;
        phy_write_rf_v1(io, path, RR_TXIG, RR_TXIG_GR1, 0x6)?;

        // `_iqk_lok` (4-step coarse / vbuffer / fine / vbuffer).
        let path_bit = 1u32 << (4 + p_u32);
        phy_write32_mask(io, R_IQK_DIF4, B_IQK_DIF4_TXT, IQK_DF4_TXT_8_25MHZ)?;
        phy_write_rf_v1(io, path, RR_TXIG, RR_TXIG_TG, 0x6)?;
        phy_write32_mask(io, R_KIP_IQP + p_sh8, B_KIP_IQP_IQSW, 0x9)?;
        let _ = iqk_one_shot(
            io,
            path,
            (if info.is_2g { 0x108 } else { 0x008 }) | path_bit,
            1,
        )?;
        phy_write_rf_v1(io, path, RR_TXIG, RR_TXIG_TG, 0x12)?;
        phy_write32_mask(io, R_KIP_IQP + p_sh8, B_KIP_IQP_IQSW, 0x1B)?;
        let _ = iqk_one_shot(io, path, 0x308 | path_bit, 1)?;
        phy_write_rf_v1(io, path, RR_TXIG, RR_TXIG_TG, 0x6)?;
        phy_write32_mask(io, R_KIP_IQP + p_sh8, B_KIP_IQP_IQSW, 0x9)?;
        let _ = iqk_one_shot(
            io,
            path,
            (if info.is_2g { 0x208 } else { 0x508 }) | path_bit,
            1,
        )?;
        phy_write_rf_v1(io, path, RR_TXIG, RR_TXIG_TG, 0x12)?;
        phy_write32_mask(io, R_KIP_IQP + p_sh8, B_KIP_IQP_IQSW, 0x1B)?;
        let _ = iqk_one_shot(io, path, 0x308 | path_bit, 1)?;

        // `_txk_group_sel`.
        let mut tx_fail = false;
        for gp in 0..3usize {
            phy_write_rf_v1(io, path, RR_TXIG, RR_TXIG_GR0, 0x0)?;
            phy_write_rf_v1(
                io,
                path,
                RR_TXIG,
                RR_TXIG_GR1,
                if info.is_2g {
                    TXK_G_TRACK[gp]
                } else {
                    TXK_A_TRACK[gp]
                },
            )?;
            phy_write_rf_v1(
                io,
                path,
                RR_TXIG,
                RR_TXIG_TG,
                if info.is_2g {
                    TXK_G_GAIN[gp]
                } else {
                    TXK_A_GAIN[gp]
                },
            )?;
            phy_write32(io, R_KIP_IQP + p_sh8, 0x12)?;
            phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_SEL, 0x1)?;
            phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_SET, 0x1)?;
            phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_G2, 0x0)?;
            phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_GP, (gp + 1) as u32)?;
            phy_write32_mask(io, R_IQK_DIF4, B_IQK_DIF4_TXT, 0x00B)?;
            phy_write32_mask(io, R_NCTL_N1, B_NCTL_N1_CIP, 0x00)?;
            let cmd = 0x008 | path_bit | ((0x8 + u32::from(info.bw_code)) << 8);
            tx_fail = iqk_one_shot(io, path, cmd, 0)?;
        }
        let nb_txcfir = if tx_fail { 0x4000_0002 } else { 0x4000_0000 };

        // `_iqk_rxk_setting` + `_rxk_group_sel`.
        phy_write32_mask(
            io,
            R_ADC_FIFO,
            B_ADC_FIFO_RXK,
            if path == 0 { 0x0101 } else { 0x0202 },
        )?;
        phy_write32_mask(io, R_UPD_CLK + p_sh13, B_DPD_GDIS, 0x1)?;
        let (adc_ck, ack_val) = if info.bw_code == 2 { (2, 1) } else { (1, 0) };
        rxck_force(io, path, true, adc_ck)?;
        phy_write32_mask(io, R_UPD_CLK + p_sh13, B_ACK_VAL, ack_val)?;
        phy_write_rf_v1(io, path, RR_RXBB2, RR_RXBB2_CKT, 0x1)?;
        phy_write32_mask(io, R_P0_NRBW + p_sh13, B_P0_NRBW_DBG, 0x1)?;
        run_rfk_ops(io, rtw8852c_tables::IQK_RXK_CFG_DEFS)?;
        phy_write32_mask(
            io,
            R_ADC_FIFO,
            B_ADC_FIFO_RXK,
            if path == 0 { 0x1101 } else { 0x2202 },
        )?;

        let bkrf0 = phy_read_rf_v1(io, path, RR_MOD, RR_MOD_NBW)?;
        if path == 1 {
            phy_write_rf_v1(io, 1, RR_IQKPLL, RR_IQKPLL_MOD, 0x3)?;
            let tmp = phy_read_rf_v1(io, 1, RR_CHTR, RR_CHTR_MOD)?;
            phy_write_rf_v1(io, 1, RR_RSV4, RR_RSV4_AGH, tmp)?;
            let tmp = phy_read_rf_v1(io, 1, RR_CHTR, RR_CHTR_TXRX)?;
            phy_write_rf_v1(io, 1, RR_RSV4, RR_RSV4_PLLCH, tmp)?;
        }
        phy_write_rf_v1(io, path, RR_MOD, RR_MOD_MASK, 0xC)?;
        phy_write_rf_v1(io, path, RR_MOD, RR_MOD_NBW, 0x0)?;
        if info.is_2g {
            phy_write_rf_v1(io, path, RR_RXG, RR_RXG_IQKMOD, 0x9)?;
        } else {
            phy_write_rf_v1(io, path, RR_RXAE, RR_RXAE_IQKMOD, 0x8)?;
        }
        io.delay_us(10);

        let mut rx_fail = false;
        for gp in 0..4usize {
            if info.is_2g {
                phy_write_rf_v1(io, path, RR_MOD, RR_MOD_M_RXG, RXK_G_GAIN[gp])?;
                phy_write_rf_v1(io, path, RR_RXBB, RR_RXBB_VOBUF, RXK_G_ATT[gp])?;
            } else {
                phy_write_rf_v1(io, path, RR_MOD, RR_MOD_M_RXG, RXK_A_GAIN[gp])?;
                phy_write_rf_v1(io, path, RR_RXA2, RR_RXA2_IATT, 0x0)?;
            }
            phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_SEL, 0x1)?;
            phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_SET, 0x0)?;
            phy_write32_mask(io, R_CFIR_LUT + p_sh8, B_CFIR_LUT_GP_V1, gp as u32)?;
            let cmd = 0x008 | path_bit | ((0xC + u32::from(info.bw_code)) << 8);
            rx_fail = iqk_one_shot(io, path, cmd, 1)?;
        }
        if path == 1 {
            phy_write_rf_v1(io, 1, RR_IQKPLL, RR_IQKPLL_MOD, 0x0)?;
        }
        phy_write_rf_v1(io, path, RR_MOD, RR_MOD_NBW, bkrf0)?;
        let nb_rxcfir = if rx_fail { 0x4000_0002 } else { 0x4000_0000 };

        // `_iqk_restore`.
        phy_write32(io, R_TXIQC + p_sh8, nb_txcfir)?;
        phy_write32(io, R_RXIQC + p_sh8, nb_rxcfir)?;
        phy_write32(io, R_NCTL_CFG, 0x0000_1219 + (p_u32 << 4))?;
        io.delay_us(200);
        for _ in 0..200u32 {
            if phy_read32_mask(io, 0xBFF8, 0xFF)? == 0x55 {
                break;
            }
            io.delay_us(20);
        }
        phy_write32_clr(io, R_NCTL_N1, 0xFF)?;
        phy_write32_mask(io, R_NCTL_N1, B_NCTL_N1_CIP, 0x00)?;
        phy_write32(io, R_NCTL_RPT, 0x0000_0000)?;
        phy_write32(io, R_KIP_SYSCFG, 0x8000_0000)?;
        phy_write_rf_v1(io, path, RR_LUTWE, RR_LUTWE_LOK, 0x0)?;
        phy_write_rf_v1(io, path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)?;
        phy_write_rf_v1(io, path, RR_RSV1, RR_RSV1_RST, 0x1)?;

        // `_iqk_afebb_restore`.
        run_rfk_ops(
            io,
            if path == 0 {
                rtw8852c_tables::IQK_AFEBB_RESTORE_DEFS_A
            } else {
                rtw8852c_tables::IQK_AFEBB_RESTORE_DEFS_B
            },
        )?;
        if path == 0 {
            phy_write32_mask(io, R_P0_AGC_CTL, B_P0_AGC_EN, 0x1)?;
        } else {
            phy_write32_mask(io, R_P1_AGC_CTL, B_P1_AGC_EN, 0x1)?;
        }

        // Restore backed-up BB & RF registers.
        for (i, &r) in BACKUP_BB.iter().enumerate() {
            phy_write32(io, r, bk_bb[i])?;
        }
        for (i, &r) in BACKUP_RF.iter().enumerate() {
            phy_write_rf_v1(io, path, r, RFREG_MASK, bk_rf[i])?;
        }
    }

    Ok(())
}

/// Computes eFuse TSSI OFDM delta-E for `(path, central_ch)` (`_tssi_get_ofdm_de`).
fn tssi_ofdm_de_for_channel(efuse: &Rtl8852cEfuse, path: usize, info: &Rtw8852cChanInfo) -> i32 {
    let ch = info.central_ch;
    if info.is_2g {
        let idx = match ch {
            1..=2 => 0,
            3..=5 => 1,
            6..=8 => 2,
            9..=11 => 3,
            _ => 4,
        };
        return i32::from(efuse.tssi_mcs_2g[path][idx]);
    }

    let (idx1, avg) = match ch {
        36..=40 => (0, false),
        41..=43 => (0, true),
        44..=48 => (1, false),
        49..=51 => (1, true),
        52..=56 => (2, false),
        57..=59 => (2, true),
        60..=64 => (3, false),
        100..=104 => (4, false),
        105..=107 => (4, true),
        108..=112 => (5, false),
        113..=115 => (5, true),
        116..=120 => (6, false),
        121..=123 => (6, true),
        124..=128 => (7, false),
        129..=131 => (7, true),
        132..=136 => (8, false),
        137..=139 => (8, true),
        140..=144 => (9, false),
        149..=153 => (10, false),
        154..=156 => (10, true),
        157..=161 => (11, false),
        162..=164 => (11, true),
        165..=169 => (12, false),
        170..=172 => (12, true),
        _ => (13, false),
    };
    let v1 = i32::from(efuse.tssi_mcs_5g[path][idx1]);
    if avg && idx1 + 1 < 14 {
        (v1 + i32::from(efuse.tssi_mcs_5g[path][idx1 + 1])) / 2
    } else {
        v1
    }
}

/// Programs TSSI closed-loop TX power calibration (`rtw8852c_tssi`).
fn run_tssi_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    info: &Rtw8852cChanInfo,
) -> Result<()> {
    // 1. Disable TSSI before reconfiguring.
    run_rfk_ops(io, rtw8852c_tables::TSSI_DISABLE_DEFS_A)?;
    run_rfk_ops(io, rtw8852c_tables::TSSI_DISABLE_DEFS_B)?;

    let clk: u32 = if info.bw_code == 2 { 0x1 } else { 0x0 };

    for path in 0..2usize {
        // `_tssi_set_sys`.
        run_rfk_ops(io, rtw8852c_tables::TSSI_SYS_DEFS)?;
        if path == 0 {
            phy_write32_mask(io, R_P0_TSSI_ADC_CLK, B_TSSI_ADC_CLK, clk)?;
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_SYS_DEFS_2G_A
                } else {
                    rtw8852c_tables::TSSI_SYS_DEFS_5G_A
                },
            )?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_TXPWR_CTRL_BB_DEFS_A)?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_TXPWR_CTRL_BB_HE_TB_DEFS_A)?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_DCK_DEFS_A)?;
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_DCK_DEFS_2G_A
                } else {
                    rtw8852c_tables::TSSI_DCK_DEFS_5G_A
                },
            )?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_SET_BBGAIN_SPLIT_A)?;
        } else {
            phy_write32_mask(io, R_P1_TSSI_ADC_CLK, B_TSSI_ADC_CLK, clk)?;
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_SYS_DEFS_2G_B
                } else {
                    rtw8852c_tables::TSSI_SYS_DEFS_5G_B
                },
            )?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_TXPWR_CTRL_BB_DEFS_B)?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_TXPWR_CTRL_BB_HE_TB_DEFS_B)?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_DCK_DEFS_B)?;
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_DCK_DEFS_2G_B
                } else {
                    rtw8852c_tables::TSSI_DCK_DEFS_5G_B
                },
            )?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_SET_BBGAIN_SPLIT_B)?;
        }

        // `_tssi_set_tmeter_tbl`.
        let (tmeter_reg, rfctm_reg, tssi_base, thermal) = if path == 0 {
            (R_P0_TMETER, R_P0_RFCTM, R_P0_TSSI_BASE, efuse.thermal_a)
        } else {
            (R_P1_TMETER, R_P1_RFCTM, R_TSSI_THOF, efuse.thermal_b)
        };
        phy_write32_mask(io, tmeter_reg, B_TMETER_DIS, 0x0)?;
        phy_write32_mask(io, tmeter_reg, B_TMETER_TRK, 0x1)?;

        let (thm_up, thm_down) = if info.is_2g {
            if path == 0 {
                (&TXPWR_TRACK_2GA_P, &TXPWR_TRACK_2GA_N)
            } else {
                (&TXPWR_TRACK_2GB_P, &TXPWR_TRACK_2GB_N)
            }
        } else if path == 0 {
            (
                &TXPWR_TRACK_5GA_P[info.tssi_subband],
                &TXPWR_TRACK_5GA_N[info.tssi_subband],
            )
        } else {
            (
                &TXPWR_TRACK_5GB_P[info.tssi_subband],
                &TXPWR_TRACK_5GB_N[info.tssi_subband],
            )
        };

        let mut thm_ofst = [0i8; 64];
        if thermal == 0xFF {
            phy_write32_mask(io, tmeter_reg, B_TMETER_VAL, 32)?;
            phy_write32_mask(io, rfctm_reg, B_RFCTM_VAL, 32)?;
        } else {
            phy_write32_mask(io, tmeter_reg, B_TMETER_VAL, u32::from(thermal))?;
            phy_write32_mask(io, rfctm_reg, B_RFCTM_VAL, u32::from(thermal))?;
            for (j, slot) in thm_ofst[..32].iter_mut().enumerate() {
                *slot = -thm_down[j.min(29)];
            }
            for (step, j) in (32..64).rev().enumerate() {
                thm_ofst[j] = thm_up[(step + 1).min(29)];
            }
        }
        for i in (0..64usize).step_by(4) {
            let dw = u32::from_le_bytes([
                thm_ofst[i] as u8,
                thm_ofst[i + 1] as u8,
                thm_ofst[i + 2] as u8,
                thm_ofst[i + 3] as u8,
            ]);
            phy_write32(io, tssi_base + (i as u32), dw)?;
        }
        phy_write32_mask(io, rfctm_reg, B_RFCTM_RDY, 0x1)?;
        phy_write32_mask(io, rfctm_reg, B_RFCTM_RDY, 0x0)?;

        // Slope cal, align-k default, slope & run slope.
        if path == 0 {
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_SLOPE_CAL_ORG_DEFS_2G_A
                } else {
                    rtw8852c_tables::TSSI_SLOPE_CAL_ORG_DEFS_5G_A
                },
            )?;
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_SET_ALIGK_DEFAULT_DEFS_2G_A
                } else {
                    rtw8852c_tables::TSSI_SET_ALIGK_DEFAULT_DEFS_5G_A
                },
            )?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_SLOPE_DEFS_A)?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_RUN_SLOPE_DEFS_A)?;
        } else {
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_SLOPE_CAL_ORG_DEFS_2G_B
                } else {
                    rtw8852c_tables::TSSI_SLOPE_CAL_ORG_DEFS_5G_B
                },
            )?;
            run_rfk_ops(
                io,
                if info.is_2g {
                    rtw8852c_tables::TSSI_SET_ALIGK_DEFAULT_DEFS_2G_B
                } else {
                    rtw8852c_tables::TSSI_SET_ALIGK_DEFAULT_DEFS_5G_B
                },
            )?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_SLOPE_DEFS_B)?;
            run_rfk_ops(io, rtw8852c_tables::TSSI_RUN_SLOPE_DEFS_B)?;
        }
    }

    // 2. Enable TSSI (`_tssi_enable`).
    run_rfk_ops(io, rtw8852c_tables::TSSI_TRACK_DEFS_A)?;
    run_rfk_ops(io, rtw8852c_tables::TSSI_TXAGC_OFST_MV_AVG_DEFS_A)?;
    run_rfk_ops(io, rtw8852c_tables::TSSI_ENABLE_DEFS_A)?;
    run_rfk_ops(io, rtw8852c_tables::TSSI_TRACK_DEFS_B)?;
    run_rfk_ops(io, rtw8852c_tables::TSSI_TXAGC_OFST_MV_AVG_DEFS_B)?;
    run_rfk_ops(io, rtw8852c_tables::TSSI_ENABLE_DEFS_B)?;

    // 3. Apply eFuse TSSI delta-E (`_tssi_set_efuse_to_de`).
    const TSSI_DE_MASK: u32 = 0x003F_F000;
    const DE_CCK_LONG: [u32; 2] = [0x5858, 0x7858];
    const DE_CCK_SHORT: [u32; 2] = [0x5860, 0x7860];
    const DE_MCS_REGS: [[u32; 6]; 2] = [
        [0x5828, 0x5830, 0x5838, 0x5840, 0x5848, 0x5850],
        [0x7828, 0x7830, 0x7838, 0x7840, 0x7848, 0x7850],
    ];
    for path in 0..2usize {
        let cck_de = (i32::from(efuse.tssi_cck[path][0]) & 0x3FF) as u32;
        phy_write32_mask(io, DE_CCK_LONG[path], TSSI_DE_MASK, cck_de)?;
        phy_write32_mask(io, DE_CCK_SHORT[path], TSSI_DE_MASK, cck_de)?;

        let ofdm_de = (tssi_ofdm_de_for_channel(efuse, path, info) & 0x3FF) as u32;
        for &reg in &DE_MCS_REGS[path] {
            phy_write32_mask(io, reg, TSSI_DE_MASK, ofdm_de)?;
        }
    }
    Ok(())
}

/// Runs the essential bounded RTL8852CE RF calibration pipeline (**RCK -> DACK -> RX DCK ->
/// IQK -> TSSI**) for `(channel, bw)` wrapped in the hardware `WLRFK` scoreboard + PTA GNT
/// handshake so 2.4 GHz Bluetooth remains undisturbed afterward.
///
/// On `MockRegProxyTransport` (or a BAR shorter than BB space), returns quickly with
/// `skipped_mock = true`.
pub fn run_essential_rfk_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    channel: u16,
    bw: ChannelBandwidth,
) -> Result<Rtl8852cRfkSummary> {
    let info = compute_chan_info(channel, bw)?;
    if io.is_mock() || !has_bb_space(io, 0xC250) {
        return Ok(Rtl8852cRfkSummary {
            skipped_mock: true,
            ..Rtl8852cRfkSummary::default()
        });
    }

    // Enter WLRFK scoreboard + PTA grant isolation (`BTC_ANT_WRFK`).
    write_scoreboard_8852c(io, BTC_WSCB_ACTIVE | BTC_WSCB_ON | BTC_WSCB_WLRFK)?;
    cfg_gnt_v1_8852c(io, true, true, true, false, false, false)?;

    let mut summary = Rtl8852cRfkSummary::default();
    let res = (|| -> Result<()> {
        run_rck_8852c(io)?;
        summary.rck_done = true;

        run_dack_8852c(io)?;
        summary.dack_done = true;

        run_rx_dck_8852c(io)?;
        summary.rxdck_done = true;

        run_iqk_8852c(io, &info)?;
        summary.iqk_done = true;

        run_tssi_8852c(io, efuse, &info)?;
        summary.tssi_done = true;

        Ok(())
    })();

    // Always release WLRFK scoreboard and restore 5 GHz FREERUN GNT for BT coexistence!
    let _ = cfg_gnt_v1_8852c(io, true, true, true, true, true, false);
    let _ = write_scoreboard_8852c(io, BTC_WSCB_ACTIVE | BTC_WSCB_ON);

    res?;
    tracing::info!(
        channel,
        bw = %bw,
        ?summary,
        "rtw8852c_rfk: essential RFK pipeline complete"
    );
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    struct FakeMmio {
        regs: RefCell<BTreeMap<u32, u32>>,
        batch_calls: RefCell<usize>,
        bar_len: u64,
        mock_flag: bool,
    }

    impl FakeMmio {
        fn new(bar_len: u64, mock_flag: bool) -> Self {
            let mut regs = BTreeMap::new();
            // Simulate B-cut (cv = 1) in R_AX_SYS_CFG1, NCTL ready, SWSI idle, IQK/DACK/ADDCK/DRCK done.
            regs.insert(R_AX_SYS_CFG1, 0x0000_1000);
            regs.insert(BB_CR_BASE + 0x8080, 0x4);
            regs.insert(
                BB_CR_BASE + R_SWSI_V1,
                B_SWSI_R_DATA_DONE_V1 | (1 << 3) | (1 << 5),
            );
            regs.insert(BB_CR_BASE + R_DRCK_RES, 1 << 3);
            regs.insert(BB_CR_BASE + R_ADDCKR0, 1);
            regs.insert(BB_CR_BASE + R_ADDCKR1, 1);
            regs.insert(BB_CR_BASE + R_DACK_S0P0, B_DACK_S0P0_OK);
            regs.insert(BB_CR_BASE + R_DACK_S0P1, B_DACK_S0P1_OK);
            regs.insert(BB_CR_BASE + R_DACK_S0P2, B_DACK_S0P2_OK);
            regs.insert(BB_CR_BASE + R_DACK_S0P3, B_DACK_S0P3_OK);
            regs.insert(BB_CR_BASE + R_DACK_S1P0, B_DACK_S1P0_OK);
            regs.insert(BB_CR_BASE + R_DACK_S1P1, B_DACK_S1P1_OK);
            regs.insert(BB_CR_BASE + R_DACK_S1P2, B_DACK_S1P2_OK);
            regs.insert(BB_CR_BASE + R_DACK_S1P3, B_DACK_S1P3_OK);
            regs.insert(BB_CR_BASE + 0xBFF8, 0x55);
            Self {
                regs: RefCell::new(regs),
                batch_calls: RefCell::new(0),
                bar_len,
                mock_flag,
            }
        }
    }

    impl Rtw89Mmio for FakeMmio {
        fn read32(&self, off: u32) -> Result<u32> {
            Ok(*self.regs.borrow().get(&off).unwrap_or(&0))
        }

        fn write32(&self, off: u32, val: u32) -> Result<()> {
            if off == R_AX_WLAN_XTAL_SI_CTRL {
                self.regs
                    .borrow_mut()
                    .insert(off, val & !B_AX_WL_XTAL_SI_CMD_POLL);
            } else if off != BB_CR_BASE + 0x8080 && off != BB_CR_BASE + R_SWSI_V1 {
                self.regs.borrow_mut().insert(off, val);
            }
            Ok(())
        }

        fn write16(&self, off: u32, val: u16) -> Result<()> {
            self.write32(off, u32::from(val))
        }

        fn write8(&self, off: u32, val: u8) -> Result<()> {
            self.write32(off, u32::from(val))
        }

        fn read8(&self, off: u32) -> Result<u8> {
            Ok((self.read32(off)? & 0xFF) as u8)
        }

        fn read16(&self, off: u32) -> Result<u16> {
            Ok((self.read32(off)? & 0xFFFF) as u16)
        }

        fn write32_mask(&self, off: u32, mask: u32, val: u32) -> Result<()> {
            let cur = self.read32(off)?;
            let shift = mask.trailing_zeros();
            let next = (cur & !mask) | ((val << shift) & mask);
            self.write32(off, next)
        }

        fn batch_write32(&self, ops: &[(u32, u32)]) -> Result<()> {
            *self.batch_calls.borrow_mut() += 1;
            for &(off, val) in ops {
                self.write32(off, val)?;
            }
            Ok(())
        }

        fn delay_us(&self, _us: u32) {}

        fn bar_length(&self) -> u64 {
            self.bar_len
        }

        fn is_mock(&self) -> bool {
            self.mock_flag
        }
    }

    #[test]
    fn headline_selection_matches_bb_and_rf_tables() {
        let (bb_hs, bb_tgt) = select_phy_headline(BB_INIT_TABLE_8852C, 0x05, 0x01);
        assert_eq!(bb_hs, 5);
        assert_eq!(bb_tgt, 0x00FF_0000);

        let (rf_hs, rf_tgt) = select_phy_headline(RADIOA_INIT_TABLE_8852C, 0x05, 0x01);
        assert_eq!(rf_hs, 22);
        assert_eq!(rf_tgt, 0x0005_0001);

        // C-cut (cv=2) on rfe=0x05 should match Case 3 (rfe=0x05, max cv=0x01).
        let (_, rf_c_tgt) = select_phy_headline(RADIOA_INIT_TABLE_8852C, 0x05, 0x02);
        assert_eq!(rf_c_tgt, 0x0005_0001);
    }

    #[test]
    fn full_1mb_bar_bringup_btc_tune_and_rfk_succeed() {
        let io = FakeMmio::new(0x10_0000, false);
        let efuse = Rtl8852cEfuse {
            valid: true,
            xtal_k: 0x52,
            ..Rtl8852cEfuse::default()
        };

        init_bb_and_rf_8852c(&io, &efuse).expect("init_bb_and_rf");
        assert!(*io.batch_calls.borrow() >= 3);
        // BB async reset released (`R_RSTB_ASYNC` BIT(1) == 1) & PD hit enabled (`B_PD_HIT_DIS == 0`).
        assert_ne!(
            io.read32(BB_CR_BASE + R_RSTB_ASYNC).unwrap() & B_RSTB_ASYNC_ALL,
            0
        );
        assert_eq!(io.read32(BB_CR_BASE + R_PD_CTRL).unwrap() & B_PD_HIT_DIS, 0);

        init_5g_min_btc_8852c(&io, &efuse).expect("init_5g_min_btc");
        let scbd = io.read32(R_AX_SCOREBOARD).unwrap();
        assert_ne!(scbd & B_AX_TOGGLE, 0);
        assert_eq!(
            scbd & (BTC_WSCB_ACTIVE | BTC_WSCB_ON),
            BTC_WSCB_ACTIVE | BTC_WSCB_ON
        );
        let gnt = io.read32(R_AX_GNT_SW_CTRL).unwrap();
        assert_ne!(gnt & B_AX_GNT_WL_RFC_S0_VAL, 0);
        assert_ne!(gnt & B_AX_GNT_BT_RFC_S0_VAL, 0);
        assert_eq!(gnt & B_AX_WL_ACT_VAL, 0);

        tune_channel_8852c(&io, &efuse, 149, ChannelBandwidth::Mhz80).expect("tune ch149/80M");
        assert_eq!(
            io.read32(BB_CR_BASE + R_FC0_V1).unwrap() & B_FC0_MSK_V1,
            5775
        );
        // Verify ch149@80MHz uses RTW89_SC_20_LOWEST (4) in R_CHBW_MOD B_CHBW_MOD_PRICH!
        let chbw = io.read32(BB_CR_BASE + R_CHBW_MOD).unwrap();
        assert_eq!((chbw & B_CHBW_MOD_PRICH) >> 8, 4);
        assert_eq!(
            compute_chan_info(149, ChannelBandwidth::Mhz80)
                .unwrap()
                .pri_ch_idx,
            4
        );
        assert_eq!(
            compute_chan_info(153, ChannelBandwidth::Mhz80)
                .unwrap()
                .pri_ch_idx,
            2
        );
        assert_eq!(
            compute_chan_info(157, ChannelBandwidth::Mhz80)
                .unwrap()
                .pri_ch_idx,
            1
        );
        assert_eq!(
            compute_chan_info(161, ChannelBandwidth::Mhz80)
                .unwrap()
                .pri_ch_idx,
            3
        );
        assert_eq!(
            compute_chan_info(44, ChannelBandwidth::Mhz80)
                .unwrap()
                .pri_ch_idx,
            1
        );
        assert_eq!(
            compute_chan_info(36, ChannelBandwidth::Mhz40)
                .unwrap()
                .pri_ch_idx,
            2
        );
        assert_eq!(
            compute_chan_info(40, ChannelBandwidth::Mhz40)
                .unwrap()
                .pri_ch_idx,
            1
        );
        assert_eq!(encode_chan_idx_8852c(149, false), 0x50);
        assert_eq!(encode_chan_idx_8852c(44, false), 0x24);
        assert_eq!(
            (io.read32(BB_CR_BASE + R_MAC_PIN_SEL).unwrap() & B_CH_IDX_SEG0) >> 16,
            0x50
        );
        // Verify non-zero 5 GHz TX power programmed in R_AX_PWR_BY_RATE + R_AX_PWR_LMT.
        assert_ne!(io.read32(R_AX_PWR_BY_RATE + 4).unwrap(), 0);
        assert_eq!(
            io.read32(R_AX_PWR_LMT).unwrap(),
            u32::from_le_bytes([TXPWR_LMT_5G_1TX_MAC_DEFAULT as u8; 4])
        );

        let rfk = run_essential_rfk_8852c(&io, &efuse, 149, ChannelBandwidth::Mhz80)
            .expect("essential rfk");
        assert!(!rfk.skipped_mock);
        assert!(rfk.rck_done && rfk.dack_done && rfk.rxdck_done && rfk.iqk_done && rfk.tssi_done);
        // WLRFK cleared after RFK finishes.
        assert_eq!(io.read32(R_AX_SCOREBOARD).unwrap() & BTC_WSCB_WLRFK, 0);
    }

    #[test]
    fn mock_transport_skips_rfk_cleanly() {
        let io = FakeMmio::new(0x1_0000, true);
        let efuse = Rtl8852cEfuse::default();
        init_bb_and_rf_8852c(&io, &efuse).expect("mock bb/rf init");
        init_5g_min_btc_8852c(&io, &efuse).expect("mock btc init");
        tune_channel_8852c(&io, &efuse, 44, ChannelBandwidth::Mhz80).expect("mock tune ch44");
        let rfk =
            run_essential_rfk_8852c(&io, &efuse, 44, ChannelBandwidth::Mhz80).expect("mock rfk");
        assert!(rfk.skipped_mock);
    }
}
