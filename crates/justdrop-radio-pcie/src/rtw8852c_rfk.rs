// SPDX-License-Identifier: BSD-3-Clause
//! Realtek **RTL8852CE (`10EC:C852`)** Baseband (BB), RF (A-die SWSI V1 + D-die direct),
//! NCTL, TX power, 5 GHz Minimal Bluetooth Coexistence (BTC/PTA), RFK (RCK / DACK / RX DCK /
//! IQK / TSSI), and channel-tuning sequences.
//!
//! All register addresses, bitmasks, sequences, and algorithms are derived directly from
//! upstream Linux `drivers/net/wireless/realtek/rtw89/` (`rtw8852c.c`, `rtw8852c_rfk.c`,
//! `phy.c`, `mac.c`, `coex.c`, `reg.h`) strictly under the **BSD-3-Clause** license option
//! (`GPL-2.0 OR BSD-3-Clause`).

use crate::abi::{
    REGPROXY_BATCH_OP_DELAY_US, REGPROXY_BATCH_OP_MASK_WRITE, REGPROXY_BATCH_OP_READ,
    REGPROXY_BATCH_OP_WRITE, REGPROXY_MAX_BATCH_DELAY_US, REGPROXY_MAX_BATCH_OPS,
    REGPROXY_MAX_BATCH_TOTAL_DELAY_US, RegProxyBatchOp,
};
use crate::error::Result;
use crate::rtw89_chip::{MacGen, R_BE_TXRATE_CHK, R_BE_WMAC_RFMOD};
use crate::rtw8852c_efuse::{Rtl8852cEfuse, gain_offset_idx};
use crate::rtw8852c_regs::{
    B_2P4G_BAND_SEL, B_AX_BAND_MODE, B_AX_BTCCA_EN, B_AX_CHECK_CCK_EN, B_AX_CHIP_VER_MASK,
    B_AX_RTS_LIMIT_IN_OFDM6, B_AX_WL_XTAL_SI_CMD_POLL, B_AX_WMAC_RFMOD_MASK, B_CH_IDX_SEG0,
    B_CHBW_MOD_PRICH, B_CHBW_MOD_SBW, B_ENABLE_CCK, B_FC0_BW_INV, B_FC0_BW_SET, B_FC0_MSK_V1,
    B_PATH0_BAND_SEL_MSK_V1, B_PATH1_BAND_SEL_MSK_V1, B_PD_ARBITER_OFF, B_RSTB_ASYNC_ALL,
    B_RXCCA_DIS_V1, B_SCO_FC0_INV_MSK_V1, B_SWSI_W_BUSY_V1, B_TXPW_RSTB_TSSI_MANON, BB_CR_BASE,
    R_2P4G_BAND, R_AX_CCA_CFG_0, R_AX_SYS_CFG1, R_AX_TX_SUB_CARRIER_VALUE, R_AX_TXRATE_CHK,
    R_AX_WLAN_XTAL_SI_CTRL, R_AX_WMAC_RFMOD, R_BK_FC0_INV_V1, R_CCK_FC0_INV_V1, R_CHBW_MOD,
    R_FC0_BW, R_FC0_V1, R_MAC_PIN_SEL, R_P0_TXPW_RSTB, R_P1_TXPW_RSTB, R_PATH0_BAND_SEL_V1,
    R_PATH1_BAND_SEL_V1, R_PD_ARBITER_OFF, R_RSTB_ASYNC, R_RXCCA_V1, R_SWSI_BIT_MASK_V1,
    R_SWSI_DATA_V1, R_SWSI_V1, R_UPD_CLK_ADC, RFREG_MASK, RR_CFGCH, RR_CFGCH_BAND0, RR_CFGCH_BAND1,
    RR_CFGCH_BW, RR_CFGCH_CH, RR_LUTWA, RR_LUTWD0, RR_LUTWE2, RR_RXBB2, SCO_BARKER_THRESHOLD_2G,
    SCO_CCK_THRESHOLD_2G, XTAL_SI_NORMAL_WRITE,
};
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
    /// Executes mixed batched MMIO reads, writes, masked writes, and microsecond delays
    /// via `IOCTL_REGPROXY_BATCH_REG` when supported, falling back to individual trait calls.
    fn batch_ops(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
        for op in ops {
            match op.op {
                REGPROXY_BATCH_OP_READ => {
                    op.value = match op.width {
                        1 => u32::from(self.read8(op.offset)?),
                        2 => u32::from(self.read16(op.offset)?),
                        _ => self.read32(op.offset)?,
                    };
                }
                REGPROXY_BATCH_OP_WRITE => match op.width {
                    1 => self.write8(op.offset, op.value as u8)?,
                    2 => self.write16(op.offset, op.value as u16)?,
                    _ => self.write32(op.offset, op.value)?,
                },
                REGPROXY_BATCH_OP_MASK_WRITE => match op.width {
                    1 => {
                        let cur = self.read8(op.offset)?;
                        let m = op.mask as u8;
                        self.write8(op.offset, (cur & !m) | ((op.value as u8) & m))?;
                    }
                    2 => {
                        let cur = self.read16(op.offset)?;
                        let m = op.mask as u16;
                        self.write16(op.offset, (cur & !m) | ((op.value as u16) & m))?;
                    }
                    _ => {
                        if op.mask == u32::MAX {
                            self.write32(op.offset, op.value)?;
                        } else {
                            let cur = self.read32(op.offset)?;
                            self.write32(op.offset, (cur & !op.mask) | (op.value & op.mask))?;
                        }
                    }
                },
                REGPROXY_BATCH_OP_DELAY_US if !self.is_mock() && op.value > 0 => {
                    self.delay_us(op.value);
                }
                _ => {}
            }
        }
        Ok(())
    }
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
// 2. Upstream BSD-3-Clause RTL8852C RFK-Specific Register & Bitfield Constants
// ---------------------------------------------------------------------------

const RF_BASE_ADDR: [u32; 2] = [0xE000, 0xF000];
const RF_ADDR_ADSEL_MASK: u32 = 1 << 16;
const BYPASS_CR_DATA: u32 = 0xDEAD_BEEF;

// PHY conditional table header / branch opcodes (`phy.h`).
const PHY_HEADLINE_VALID: u32 = 0xF;
const PHY_COND_BRANCH_IF: u32 = 0x8;
const PHY_COND_BRANCH_ELIF: u32 = 0x9;
const PHY_COND_BRANCH_ELSE: u32 = 0xA;
const PHY_COND_BRANCH_END: u32 = 0xB;
const PHY_COND_CHECK: u32 = 0x4;
const PHY_COND_DONT_CARE: u8 = 0xFF;

// System / XTAL-SI / Scoreboard MAC registers (`reg.h`, `mac.h`, `coex.c`).
const R_AX_SCOREBOARD: u32 = 0x00AC;
const B_AX_TOGGLE: u32 = 1 << 31;
const B_MAC_AX_SB_FW_MASK: u32 = 0x7F00_0000;
const B_MAC_AX_SB_DRV_MASK: u32 = 0x00FF_FFFF;
const B_MAC_AX_BTGS1_NOTIFY: u32 = 1 << 0;
const MAC_AX_NOTIFY_TP_MAJOR: u32 = 0x81;

/// WL->BT hardware scoreboard bit: Wi-Fi is active (`BTC_WSCB_ACTIVE = BIT(0)`).
pub const BTC_WSCB_ACTIVE: u32 = 1 << 0;
/// WL->BT hardware scoreboard bit: Wi-Fi is powered on (`BTC_WSCB_ON = BIT(1)`).
pub const BTC_WSCB_ON: u32 = 1 << 1;
/// WL->BT hardware scoreboard bit: Wi-Fi operating on 5 GHz high channel >= 149 (`BTC_WSCB_5GHICH = BIT(6)`).
pub const BTC_WSCB_5GHICH: u32 = 1 << 6;
/// WL->BT hardware scoreboard bit: Wi-Fi traffic busy (`BTC_WSCB_WLBUSY = BIT(7)`).
pub const BTC_WSCB_WLBUSY: u32 = 1 << 7;
/// WL->BT hardware scoreboard bit: Wi-Fi RF calibration in progress (`BTC_WSCB_WLRFK = BIT(11)`).
pub const BTC_WSCB_WLRFK: u32 = 1 << 11;
/// WL->BT hardware scoreboard value signaling Wi-Fi powered off (`WL_OFF = 0`, releasing BT RF).
pub const BTC_WSCB_WL_OFF: u32 = 0;

const XTAL_SI_XTAL_SC_XI: u8 = 0x04;
const XTAL_SI_XTAL_SC_XO: u8 = 0x05;

// CMAC channel & BTC/PTA MAC registers (`reg.h`).
const B_AX_BTCCA_BRK_TXOP_EN: u16 = 1 << 9;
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
const R_SWSI_READ_ADDR_V1: u32 = 0x0378;
const B_SWSI_READ_ADDR_V1: u32 = 0x0000_07FF;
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
const R_PMAC_GNT: u32 = 0x0980;
const B_PMAC_GNT_P1: u32 = 0x001E_0000;
const B_PMAC_GNT_P2: u32 = 0x3C00_0000;
const R_MAC_SEL: u32 = 0x09A4;
const B_MAC_SEL_MOD: u32 = 0x0000_001C;
const R_DBCC_80P80_SEL_EVM_RPT: u32 = 0x0A10;
const R_PD_CTRL: u32 = 0x0C3C;
const B_PD_HIT_DIS: u32 = 1 << 9;
const R_IOQ_IQK_DPK: u32 = 0x0C60;
const R_GNT_BT_WGT_EN: u32 = 0x0C6C;
const B_GNT_BT_WGT_EN: u32 = 1 << 21;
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
const B_HW_SI_DIS_W_R_TRIG: u32 = 0x7000_0000;
const R_P0_RXCK: u32 = 0x12A0;
const B_P0_TXCK_ON: u32 = 1 << 15;
const B_P0_TXCK_VAL: u32 = 0x0000_7000;
const B_P0_RXCK_ON: u32 = 1 << 19;
const B_P0_RXCK_VAL: u32 = 0x0007_0000;
const R_P0_NRBW: u32 = 0x12B8;
const B_P0_NRBW_DBG: u32 = 1 << 30;
const R_ADC_FIFO: u32 = 0x20FC;
const B_ADC_FIFO_RST: u32 = 0xFF00_0000;
const B_ADC_FIFO_RXK: u32 = 0xFFFF_0000;
const B_ADC_FIFO_A0: u32 = 1 << 16;
const B_ADC_FIFO_A1: u32 = 1 << 20;
const B_ADC_FIFO_A2: u32 = 1 << 24;
const B_ADC_FIFO_A3: u32 = 1 << 28;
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
const B_PATH0_BT_SHARE_V1: u32 = 1 << 19;
const B_PATH0_BTG_PATH_V1: u32 = 1 << 22;
const R_PATH1_G_LNA6_OP1DB_V1: u32 = 0x476C;
const B_PATH1_G_LNA6_OP1DB_V1: u32 = 0xFF00_0000;
const R_PATH1_G_TIA0_LNA6_OP1DB_V1: u32 = 0x4778;
const B_PATH1_G_TIA0_LNA6_OP1DB_V1: u32 = 0x0000_00FF;
const B_ANT_RX_BT_SEG0: u32 = 0x03C0_0000;
const B_ANT_RX_1RCCA_SEG1: u32 = 0x003C_0000;
const B_ANT_RX_1RCCA_SEG0: u32 = 0x0003_C000;
const B_BT_SHARE: u32 = 1 << 14;
const B_ANT_RX_SEG0: u32 = 0x0000_000F;
const R_PD_BOOST_EN: u32 = 0x49E8;
const B_PD_BOOST_EN: u32 = 1 << 7;
const R_P1_AGC_CTL: u32 = 0x4A9C;
const B_P1_AGC_EN: u32 = 1 << 31;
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
const B_RX_BW40_2XFFT_EN_MSK_V1: u32 = 1 << 26;
const R_P0_TSSI_ADC_CLK: u32 = 0x566C;
const B_TSSI_ADC_CLK: u32 = 0x0003_0000;
const R_UPD_CLK: u32 = 0x5670;
const B_DPD_GDIS: u32 = 1 << 13;
const B_DPD_DIS: u32 = 1 << 14;
const B_ACK_VAL: u32 = 0x6000_0000;
const B_DAC_VAL: u32 = 1 << 31;
const R_TXPWRB: u32 = 0x56CC;
const B_TXPWRB_MAX: u32 = 0x0000_01FF;
const R_P0_TMETER: u32 = 0x5810;
const B_TMETER_VAL: u32 = 0x0000_FC00;
const B_TMETER_DIS: u32 = 1 << 16;
const B_TMETER_TRK: u32 = 1 << 24;
const R_P0_TSSI_TRK: u32 = 0x5818;
const B_P0_TSSI_TRK_EN: u32 = 1 << 30;
const R_P0_RFCTM: u32 = 0x5864;
const B_RFCTM_VAL: u32 = 0x03F0_0000;
const B_RFCTM_RDY: u32 = 1 << 26;
const B_P0_TRSW_A: u32 = 1 << 1;
const B_P0_TRSW_X: u32 = 1 << 2;
const B_P0_TRSW_SO_A2: u32 = 0x0000_00E0;
const R_P0_PATH_RST: u32 = 0x58AC;
const R_P0_DAC_COMP_POST_DPD_EN: u32 = 0x58F8;
const B_DAC_COMP_POST_DPD_EN: u32 = 1 << 31;
const R_P0_TSSI_BASE: u32 = 0x5C00;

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
const RR_CFGCH_V1: u32 = 0x10018;
const RR_RCKC: u32 = 0x1B;
const RR_RCKC_CA: u32 = 0x0000_7C00;
const RR_RCKS: u32 = 0x1C;
const RR_RSV4: u32 = 0x1F;
const RR_RSV4_AGH: u32 = 0x0003_0000;
const RR_RSV4_PLLCH: u32 = 0x0000_03FF;
const RR_LUTWA_M2: u32 = 0x0000_001F;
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
const RR_LUTWE2_RTXBW: u32 = 1 << 2;
const RR_LUTWE: u32 = 0xEF;
const RR_LUTWE_LOK: u32 = 1 << 2;
const RR_BBDC: u32 = 0x10005;
const RR_BBDC_SEL: u32 = 1 << 0;

// ---------------------------------------------------------------------------
// 3. Low-Level BAR / BB / RF V1 / XTAL-SI / Batch Helpers
// ---------------------------------------------------------------------------

#[inline]
fn has_bb_space<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32) -> bool {
    let abs = u64::from(BB_CR_BASE).saturating_add(u64::from(bb_off));
    abs.saturating_add(4) <= io.bar_length()
}

#[inline]
fn phy_r<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32) -> Result<u32> {
    if !has_bb_space(io, bb_off) {
        return Ok(0);
    }
    io.read32(BB_CR_BASE + bb_off)
}

#[inline]
fn phy_m<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32, mask: u32, val: u32) -> Result<()> {
    if !has_bb_space(io, bb_off) {
        return Ok(());
    }
    if mask == u32::MAX {
        io.write32(BB_CR_BASE + bb_off, val)
    } else {
        io.write32_mask(BB_CR_BASE + bb_off, mask, val)
    }
}

fn poll_phy<M: Rtw89Mmio + ?Sized>(
    io: &M,
    reg: u32,
    mask: u32,
    want: Option<u32>,
    tries: u32,
    delay: u32,
) -> Result<bool> {
    for _ in 0..tries {
        let v = phy_rm(io, reg, mask)?;
        if want.map_or(v != 0, |w| v == w) {
            return Ok(true);
        }
        io.delay_us(delay);
    }
    Ok(false)
}

#[inline]
fn phy_rm<M: Rtw89Mmio + ?Sized>(io: &M, bb_off: u32, mask: u32) -> Result<u32> {
    if !has_bb_space(io, bb_off) || mask == 0 {
        return Ok(0);
    }
    let v = io.read32(BB_CR_BASE + bb_off)?;
    Ok((v & mask) >> mask.trailing_zeros())
}

/// Writes an XTAL-SI register (`rtw89_mac_write_xtal_si`).
pub(crate) fn write_xtal_si<M: Rtw89Mmio + ?Sized>(
    io: &M,
    addr: u8,
    data: u8,
    mask: u8,
) -> Result<()> {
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
        let v = phy_r(io, R_SWSI_V1)?;
        if (v & (B_SWSI_W_BUSY_V1 | B_SWSI_R_BUSY_V1)) == 0 {
            return Ok(true);
        }
        if attempt >= 2 {
            io.delay_us(1);
        }
    }
    Ok(false)
}

/// Reads an RTL8852C RF register (`rtw89_phy_read_rf_v1`).
fn rf_r<M: Rtw89Mmio + ?Sized>(io: &M, rf_path: u8, addr: u32, mask: u32) -> Result<u32> {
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
        return phy_rm(io, direct_addr, eff_mask);
    }

    if io.is_mock() || !has_bb_space(io, R_SWSI_V1) {
        return Ok(0);
    }
    if !wait_swsi_idle(io)? {
        return Ok(0);
    }

    let read_cmd = ((u32::from(rf_path) & 0x07) << 8) | (addr & 0xFF);
    phy_m(io, R_SWSI_READ_ADDR_V1, B_SWSI_READ_ADDR_V1, read_cmd)?;
    io.delay_us(2);

    for _ in 0..40u32 {
        let v = phy_r(io, R_SWSI_V1)?;
        if (v & B_SWSI_R_DATA_DONE_V1) != 0 {
            return Ok((v & eff_mask) >> eff_mask.trailing_zeros());
        }
        io.delay_us(1);
    }
    Ok(0)
}

/// Accumulates BAR2 MMIO writes, masked writes, RF writes, and microsecond delays into
/// `IOCTL_REGPROXY_BATCH_REG` chunks (up to 512 ops and 50 ms cumulative delay per IOCTL).
struct MmioBatch<'a, M: Rtw89Mmio + ?Sized> {
    io: &'a M,
    ops: Vec<RegProxyBatchOp>,
    delay_us: u32,
    mock: bool,
    bar_len: u64,
}

impl<'a, M: Rtw89Mmio + ?Sized> MmioBatch<'a, M> {
    fn new(io: &'a M, cap: usize) -> Self {
        Self {
            io,
            ops: Vec::with_capacity(cap.min(REGPROXY_MAX_BATCH_OPS)),
            delay_us: 0,
            mock: io.is_mock(),
            bar_len: io.bar_length(),
        }
    }

    #[inline]
    fn has_bb(&self, reg: u32) -> bool {
        u64::from(BB_CR_BASE + reg) + 4 <= self.bar_len
    }

    fn flush(&mut self) -> Result<()> {
        if !self.ops.is_empty() {
            self.io.batch_ops(&mut self.ops)?;
            self.ops.clear();
            self.delay_us = 0;
        }
        Ok(())
    }

    fn push(&mut self, op: RegProxyBatchOp) -> Result<()> {
        let extra_delay = if op.op == REGPROXY_BATCH_OP_DELAY_US {
            op.value
        } else {
            0
        };
        if self.ops.len() >= REGPROXY_MAX_BATCH_OPS
            || self.delay_us.saturating_add(extra_delay) > REGPROXY_MAX_BATCH_TOTAL_DELAY_US
        {
            self.flush()?;
        }
        self.ops.push(op);
        self.delay_us = self.delay_us.saturating_add(extra_delay);
        Ok(())
    }

    fn write32(&mut self, off: u32, val: u32) -> Result<()> {
        self.push(RegProxyBatchOp::write32(off, val))
    }

    fn rmw32(&mut self, off: u32, mask: u32, val: u32) -> Result<()> {
        self.push(RegProxyBatchOp::mask_write32(off, mask, val))
    }

    fn mask32(&mut self, off: u32, mask: u32, val: u32) -> Result<()> {
        if mask == u32::MAX {
            self.write32(off, val)
        } else {
            self.rmw32(off, mask, val.wrapping_shl(mask.trailing_zeros()) & mask)
        }
    }

    fn mask8(&mut self, off: u32, mask: u8, val: u8) -> Result<()> {
        let shifted = val.wrapping_shl(mask.trailing_zeros()) & mask;
        self.push(RegProxyBatchOp::mask_write8(off, mask, shifted))
    }

    fn phy_w(&mut self, reg: u32, val: u32) -> Result<()> {
        if self.has_bb(reg) {
            self.write32(BB_CR_BASE + reg, val)?;
        }
        Ok(())
    }

    fn phy_m(&mut self, reg: u32, mask: u32, val: u32) -> Result<()> {
        if self.has_bb(reg) {
            self.mask32(BB_CR_BASE + reg, mask, val)?;
        }
        Ok(())
    }

    fn phy_set(&mut self, reg: u32, bits: u32) -> Result<()> {
        if self.has_bb(reg) {
            self.rmw32(BB_CR_BASE + reg, bits, bits)?;
        }
        Ok(())
    }

    fn phy_clr(&mut self, reg: u32, bits: u32) -> Result<()> {
        if self.has_bb(reg) {
            self.rmw32(BB_CR_BASE + reg, bits, 0)?;
        }
        Ok(())
    }

    fn delay_us(&mut self, us: u32) -> Result<()> {
        if self.mock || us == 0 {
            return Ok(());
        }
        if us > REGPROXY_MAX_BATCH_DELAY_US {
            self.flush()?;
            self.io.delay_us(us);
            return Ok(());
        }
        self.push(RegProxyBatchOp::delay_us(us))
    }

    /// Queues an A-die SWSI V1 or D-die direct RF register write into the batch.
    fn rf_w(&mut self, rf_path: u8, addr: u32, mask: u32, data: u32) -> Result<()> {
        let path_idx = usize::from(rf_path);
        let eff_mask = mask & RFREG_MASK;
        if path_idx >= RF_BASE_ADDR.len() || eff_mask == 0 {
            return Ok(());
        }
        if (addr & RF_ADDR_ADSEL_MASK) != 0 {
            self.phy_m(
                RF_BASE_ADDR[path_idx] + ((addr & 0xFF) << 2),
                eff_mask,
                data,
            )?;
            return self.delay_us(1);
        }
        if !self.has_bb(R_SWSI_V1) {
            return Ok(());
        }
        let mut eff_data = data & RFREG_MASK;
        let mask_en = eff_mask != RFREG_MASK;
        if mask_en {
            self.phy_m(R_SWSI_BIT_MASK_V1, RFREG_MASK, eff_mask)?;
            eff_data = eff_data.wrapping_shl(eff_mask.trailing_zeros()) & RFREG_MASK;
        }
        let cmd = (u32::from(mask_en) << 31)
            | ((u32::from(rf_path) & 0x07) << 28)
            | ((addr & 0xFF) << 20)
            | eff_data;
        self.phy_w(R_SWSI_DATA_V1, cmd)?;
        // 20 MHz SWSI V1 serial write completes in ~1.6 us; 3 us guarantees idle before next write.
        self.delay_us(3)
    }

    /// Queues an upstream `rtw8852c_rfk_table.c` operation list (`rtw89_rfk_parser`) into the batch.
    fn rfk_ops(&mut self, ops: &[RfkOp]) -> Result<()> {
        for &op in ops {
            match op {
                RfkOp::WriteMask { addr, mask, data } => self.phy_m(addr, mask, data)?,
                RfkOp::WriteRf {
                    path,
                    addr,
                    mask,
                    data,
                } => self.rf_w(path, addr, mask, data)?,
                RfkOp::DelayUs(us) => self.delay_us(us)?,
            }
        }
        Ok(())
    }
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

/// Applies a BB register table (`BB_INIT_TABLE_8852C` or `NCTL_INIT_TABLE_8852C`) via
/// [`MmioBatch`] (keeping short delays `<= 5 ms` inline inside `IOCTL_REGPROXY_BATCH_REG`).
fn load_bb_table<M: Rtw89Mmio + ?Sized>(
    io: &M,
    table: &[(u32, u32)],
    rfe: u8,
    cv: u8,
) -> Result<usize> {
    let mut b = MmioBatch::new(io, REGPROXY_MAX_BATCH_OPS);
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
            return b.delay_us(us);
        }
        if data == BYPASS_CR_DATA || !b.has_bb(addr) {
            return Ok(());
        }
        b.write32(BB_CR_BASE + addr, data)?;
        written += 1;
        Ok(())
    })?;

    b.flush()?;
    Ok(written)
}

// ---------------------------------------------------------------------------
// 5. BB Gain Table Decoder (`rtw89_phy_config_bb_gain_ax` + `rtw8852c_set_gain_error`)
// ---------------------------------------------------------------------------

const BB_GAIN_BAND_NR: usize = 8;
const LNA_GAIN_NUM: usize = 7;
const TIA_GAIN_NUM: usize = 2;

#[derive(Clone)]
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

        let _ = eval_phy_table(BB_GAIN_TABLE_8852C, rfe, cv, |addr, data| {
            let ty = (addr & 0xFF) as u8;
            let path = ((addr >> 8) & 0xFF) as usize;
            let gband = ((addr >> 16) & 0xFF) as usize;
            let cfg_type = ((addr >> 24) & 0xFF) as u8;
            if gband >= BB_GAIN_BAND_NR || path >= 2 {
                return Ok(());
            }
            let target: Option<&mut [u8]> = match (cfg_type, ty) {
                (0, 0) => Some(&mut tbl.lna_gain[gband][path][..4]),
                (0, 1) => Some(&mut tbl.lna_gain[gband][path][4..7]),
                (0, 2) => Some(&mut tbl.tia_gain[gband][path][..2]),
                (2, 0) => Some(&mut tbl.lna_gain_bypass[gband][path][..4]),
                (2, 1) => Some(&mut tbl.lna_gain_bypass[gband][path][4..7]),
                (3, 0) => Some(&mut tbl.lna_op1db[gband][path][..4]),
                (3, 1) => Some(&mut tbl.lna_op1db[gband][path][4..7]),
                (3, 2) => Some(&mut tbl.tia_lna_op1db[gband][path][..4]),
                (3, 3) => Some(&mut tbl.tia_lna_op1db[gband][path][4..8]),
                _ => None,
            };
            if let Some(slots) = target {
                for (i, slot) in slots.iter_mut().enumerate() {
                    *slot = ((data >> (i * 8)) & 0xFF) as u8;
                }
            }
            Ok(())
        });

        tbl
    }

    /// Returns a cached [`BbGainTable`] for `(rfe, cv)` so AWDL channel hops avoid re-scanning
    /// the 666-entry `BB_GAIN_TABLE_8852C` on every switch.
    fn cached(rfe: u8, cv: u8) -> Self {
        use std::sync::Mutex;
        static CACHE: Mutex<Option<(u8, u8, BbGainTable)>> = Mutex::new(None);
        if let Ok(guard) = CACHE.lock()
            && let Some((crfe, ccv, ref tbl)) = *guard
            && crfe == rfe
            && ccv == cv
        {
            return tbl.clone();
        }
        let decoded = Self::decode(rfe, cv);
        if let Ok(mut guard) = CACHE.lock() {
            *guard = Some((rfe, cv, decoded.clone()));
        }
        decoded
    }
}

/// Queues upstream `rtw8852c_set_gain_error` for a subband (`0`=2G, `1`=5G_L, `2`=5G_M, `3`=5G_H)
/// and RF path (`0` = Path A, `1` = Path B), coalescing 4-byte aligned registers into single writes.
fn queue_gain_error_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    gain: &BbGainTable,
    gain_band: usize,
    is_2g: bool,
    path: usize,
) -> Result<()> {
    let lg = &gain.lna_gain[gain_band][path];
    let lb = &gain.lna_gain_bypass[gain_band][path];
    let lo = &gain.lna_op1db[gain_band][path];
    let to = &gain.tia_lna_op1db[gain_band][path];
    let tia = &gain.tia_gain[gain_band][path];
    let le4 = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);

    let [r_l0, r_l1, r_l2] = if is_2g {
        [[0x4678, 0x467C, 0x4680], [0x475C, 0x4760, 0x4764]][path]
    } else {
        [[0x45DC, 0x4660, 0x4664], [0x4740, 0x4744, 0x4748]][path]
    };
    b.phy_m(
        r_l0,
        0xFFFF_0000,
        u32::from(lg[0]) | (u32::from(lg[1]) << 8),
    )?;
    b.phy_w(r_l1, le4(&lg[2..6]))?;
    b.phy_m(
        r_l2,
        0xFFFF_00FF,
        u32::from(lg[6]) | (u32::from(tia[0]) << 16) | (u32::from(tia[1]) << 24),
    )?;
    if is_2g {
        let [r_b0, r_b1, r_b2] = [[0x4BB8, 0x4BBC, 0x4BC0], [0x4C7C, 0x4C80, 0x4C84]][path];
        b.phy_m(r_b0, 0xFF00_0000, u32::from(lb[0]))?;
        b.phy_w(r_b1, le4(&lb[1..5]))?;
        b.phy_m(
            r_b2,
            0x0000_FFFF,
            u32::from(lb[5]) | (u32::from(lb[6]) << 8),
        )
    } else {
        let [r_b0, r_b1] = [[0x4BB4, 0x4BB8], [0x4C78, 0x4C7C]][path];
        let [r_o0, r_o1, r_t0, r_t1] = [
            [0x4668, 0x466C, 0x4670, 0x4674],
            [0x474C, 0x4750, 0x4754, 0x4758],
        ][path];
        b.phy_w(r_b0, le4(&lb[0..4]))?;
        b.phy_m(
            r_b1,
            0x00FF_FFFF,
            u32::from(lb[4]) | (u32::from(lb[5]) << 8) | (u32::from(lb[6]) << 16),
        )?;
        b.phy_w(r_o0, le4(&lo[0..4]))?;
        b.phy_m(
            r_o1,
            0x00FF_FFFF,
            u32::from(lo[4]) | (u32::from(lo[5]) << 8) | (u32::from(lo[6]) << 16),
        )?;
        b.phy_w(r_t0, le4(&to[0..4]))?;
        b.phy_w(r_t1, le4(&to[4..8]))
    }
}

/// Queues upstream `rtw8852c_set_gain_offset` using eFuse RX gain calibration.
fn queue_gain_offset_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    efuse: &Rtl8852cEfuse,
    offset_base_q4: i32,
    is_2g: bool,
    gain_ofst_band: usize,
    path: usize,
) -> Result<()> {
    const RSSI_OFST_ADDR: [u32; 2] = [R_PATH0_G_TIA0_LNA6_OP1DB_V1, R_PATH1_G_TIA0_LNA6_OP1DB_V1];
    const RPL_MASK: [u32; 2] = [B_RPL_PATHA_MASK, B_RPL_PATHB_MASK];
    const RPL_TB_MASK: [u32; 2] = [B_RSSI_M_PATHA_MASK, B_RSSI_M_PATHB_MASK];

    if is_2g {
        let cck_q0 = i32::from(efuse.rx_gain_offset[path][gain_offset_idx::BAND_2G_CCK]);
        let tmp = ((-cck_q0 << 3) + (offset_base_q4 >> 1)).clamp(-64, 63);
        b.phy_m(R_RPL_OFST, B_RPL_OFST_MASK, (tmp & 0x7F) as u32)?;
    }

    let offset_q0 = -i32::from(efuse.rx_gain_offset[path][gain_ofst_band]);
    let tmp = (-((offset_q0 << 2) + (offset_base_q4 >> 2))).clamp(-128, 127);
    let tmp_rpl = ((offset_q0 << 4).clamp(-128, 127) & 0xFF) as u32;
    b.phy_m(
        RSSI_OFST_ADDR[path],
        B_PATH0_R_G_OFST_MASK,
        (tmp & 0xFF) as u32,
    )?;
    b.phy_m(R_RPL_PATHAB, RPL_MASK[path], tmp_rpl)?;
    b.phy_m(R_RSSI_M_PATHAB, RPL_TB_MASK[path], tmp_rpl)
}

// ---------------------------------------------------------------------------
// 6. BB Hardware / GPIO / Reset / TX Power Helpers
// ---------------------------------------------------------------------------

/// Queues RTL8852C BB TRSW / PAPE / LNAON / RFE GPIO mux (`rtw8852c_bb_gpio_init`).
fn queue_bb_gpio_init_8852c<M: Rtw89Mmio + ?Sized>(b: &mut MmioBatch<'_, M>) -> Result<()> {
    let mut trsw_hi = 0u32;
    for idx in 0..8u32 {
        let rx_or_tx = u32::from((idx & 3) != 0);
        trsw_hi |= ((rx_or_tx << 1) | (1 - rx_or_tx)) << (idx * 2);
    }
    for base in [0x5800u32, 0x7800u32] {
        b.phy_set(base | 0x68, B_P0_TRSW_A)?;
        b.phy_clr(base | 0x68, B_P0_TRSW_X | B_P0_TRSW_SO_A2)?;
        b.phy_w(base | 0x80, 0x7777_7777)?;
        b.phy_w(base | 0x84, 0x7777_7777)?;
        b.phy_m(base | 0x68, 0xFFFF_0000, trsw_hi)?;
        b.phy_m(base | 0x94, 0x00FF_FFFF, 0x0008_0400)?;
    }
    for (r, v) in [
        (R_RFE_E_A2, u32::MAX),
        (R_RFE_O_SEL_A2, 0),
        (R_RFE_SEL0_A2, 0),
        (R_RFE_SEL32_A2, 0),
    ] {
        b.phy_w(r, v)?;
    }
    Ok(())
}

/// Queues BB async reset + HW SI reset (`rtw8852c_bb_reset_all`).
fn queue_bb_reset_all_8852c<M: Rtw89Mmio + ?Sized>(b: &mut MmioBatch<'_, M>) -> Result<()> {
    b.phy_m(R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 7)?;
    b.phy_m(R_S0_HW_SI_DIS | 0x2000, B_HW_SI_DIS_W_R_TRIG, 7)?;
    b.delay_us(1)?;
    b.phy_m(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)?;
    b.phy_m(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0)?;
    b.phy_m(R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0)?;
    b.phy_m(R_S0_HW_SI_DIS | 0x2000, B_HW_SI_DIS_W_R_TRIG, 0)?;
    b.phy_m(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)
}

/// Queues BB reset and packet detection enable/disable (`rtw8852c_bb_reset_en`).
fn queue_bb_reset_en_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    is_2g: bool,
    en: bool,
) -> Result<()> {
    if en {
        b.phy_m(R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 0)?;
        b.phy_m(R_S0_HW_SI_DIS | 0x2000, B_HW_SI_DIS_W_R_TRIG, 0)?;
        b.phy_m(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 1)?;
        if is_2g {
            b.phy_m(R_RXCCA_V1, B_RXCCA_DIS_V1, 0)?;
        }
        b.phy_m(R_PD_CTRL, B_PD_HIT_DIS, 0)
    } else {
        b.phy_m(R_RXCCA_V1, B_RXCCA_DIS_V1, 1)?;
        b.phy_m(R_PD_CTRL, B_PD_HIT_DIS, 1)?;
        b.phy_m(R_S0_HW_SI_DIS, B_HW_SI_DIS_W_R_TRIG, 7)?;
        b.phy_m(R_S0_HW_SI_DIS | 0x2000, B_HW_SI_DIS_W_R_TRIG, 7)?;
        b.delay_us(1)?;
        b.phy_m(R_RSTB_ASYNC, B_RSTB_ASYNC_ALL, 0)
    }
}

/// Configures 2T2R TMAC TX path (`rtw8852c_ctrl_tx_path_tmac`, Path AB).
fn queue_ctrl_tx_path_tmac_8852c<M: Rtw89Mmio + ?Sized>(b: &mut MmioBatch<'_, M>) -> Result<()> {
    b.phy_m(R_MAC_SEL, B_MAC_SEL_MOD, 0)?;
    let mut addr = R_AX_MACID_ANT_TABLE;
    while addr <= R_AX_MACID_ANT_TABLE_LAST {
        b.write32(addr, 0)?;
        addr += 4;
    }
    const PATH_COM_AB: [u32; 12] = [
        0x1999_9980,
        0x3333_3333,
        0x0120_9333,
        0x4924_9249,
        0x1C9C_9C49,
        0x3939_3939,
        0x3939_3939,
        0x3939_3939,
        0x0000_3939,
        0x0000_07C0,
        0xE000_0000,
        0x0000_0000,
    ];
    for (idx, &val) in PATH_COM_AB.iter().enumerate() {
        b.write32(R_AX_PATH_COM0 + (idx as u32) * 4, val)?;
    }
    Ok(())
}

/// Queues BTG / BT RX path sharing in BB (`rtw8852c_ctrl_btg_bt_rx`).
fn queue_ctrl_btg_bt_rx_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    en_2g_btg: bool,
) -> Result<()> {
    let bit = u32::from(en_2g_btg);
    let (lna6, tia0, p1, bt_seg0) = if en_2g_btg {
        (0x20, 0x30, 0, 2)
    } else {
        (0x1A, 0x2A, 0xF, 0)
    };
    b.phy_m(R_PATH0_BAND_SEL_V1, B_PATH0_BT_SHARE_V1, bit)?;
    b.phy_m(R_PATH0_BAND_SEL_V1, B_PATH0_BTG_PATH_V1, 0)?;
    b.phy_m(R_PATH1_G_LNA6_OP1DB_V1, B_PATH1_G_LNA6_OP1DB_V1, lna6)?;
    b.phy_m(
        R_PATH1_G_TIA0_LNA6_OP1DB_V1,
        B_PATH1_G_TIA0_LNA6_OP1DB_V1,
        tia0,
    )?;
    b.phy_m(R_PATH1_BAND_SEL_V1, B_PATH1_BT_SHARE_V1, bit)?;
    b.phy_m(R_PATH1_BAND_SEL_V1, B_PATH1_BTG_PATH_V1, bit)?;
    b.phy_m(R_PMAC_GNT, B_PMAC_GNT_P1, p1)?;
    b.phy_m(R_CHBW_MOD, B_BT_SHARE, bit)?;
    b.phy_m(R_FC0_BW, B_ANT_RX_BT_SEG0, bt_seg0)?;
    b.phy_m(R_BT_DYN_DC_EST_EN, B_BT_DYN_DC_EST_EN_MSK, bit)?;
    b.phy_m(R_GNT_BT_WGT_EN, B_GNT_BT_WGT_EN, bit)?;
    if !en_2g_btg {
        b.phy_m(R_PMAC_GNT, B_PMAC_GNT_P2, 0x4)?;
    }
    Ok(())
}

/// Queues 2R RX path (Path A + Path B, `rtw8852c_bb_cfg_rx_path`).
fn queue_bb_cfg_rx_path_2r_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    is_2g: bool,
) -> Result<()> {
    b.phy_m(R_CHBW_MOD, B_ANT_RX_SEG0, 3)?;
    b.phy_m(R_FC0_BW, B_ANT_RX_1RCCA_SEG0, 3)?;
    b.phy_m(R_FC0_BW, B_ANT_RX_1RCCA_SEG1, 3)?;
    b.phy_m(R_RXHT_MCS_LIMIT, B_RXHT_MCS_LIMIT, 1)?;
    b.phy_m(R_RXHT_MCS_LIMIT, B_RXVHT_MCS_LIMIT, 1)?;
    b.phy_m(R_RXHE, B_RXHE_MAX_NSS, 1)?;
    b.phy_m(R_RXHE, B_RXHETB_MAX_NSS, 1)?;
    queue_ctrl_btg_bt_rx_8852c(b, is_2g)?;
    for reg in [R_P0_TXPW_RSTB, R_P1_TXPW_RSTB] {
        b.phy_m(reg, B_TXPW_RSTB_TSSI_MANON, 1)?;
        b.phy_m(reg, B_TXPW_RSTB_TSSI_MANON, 3)?;
    }
    b.phy_m(R_RXHE, B_RXHE_USER_MAX, 8)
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

/// Queues MAC TX power unit & TSSI control registers (`rtw8852c_init_txpwr_unit`).
fn queue_init_txpwr_unit_8852c<M: Rtw89Mmio + ?Sized>(b: &mut MmioBatch<'_, M>) -> Result<()> {
    for (reg, val) in [
        (R_AX_PWR_UL_CTRL2, 0x0776_3333),
        (R_AX_PWR_COEXT_CTRL, 0x01EB_F000),
        (R_AX_PWR_UL_CTRL0, 0x0002_F8FF),
        (R_AX_PWR_UL_TB_1T, 0x0000_0000),
        (R_AX_PWR_UL_TB_2T, 0xF4F4_F4F4),
    ] {
        b.write32(reg, val)?;
    }
    let mut addr = R_AX_TSSI_CTRL_HEAD;
    while addr <= R_AX_TSSI_CTRL_TAIL {
        b.write32(addr, 0)?;
        addr += 4;
    }
    for (reg, val) in [
        (0xD938, 0x0001_0100),
        (0xD93C, 0x0500_D500),
        (0xD940, 0x0000_0500),
        (0xD944, 0x0000_0005),
        (0xD94C, 0x0022_0000),
        (0xD950, 0x0003_0000),
    ] {
        b.write32(reg, val)?;
    }
    Ok(())
}

/// Queues MAC TX power-by-rate, offset, limit, RU-limit, and reference registers (`rtw8852c_set_txpwr`).
fn queue_txpwr_8852c<M: Rtw89Mmio + ?Sized>(b: &mut MmioBatch<'_, M>, is_2g: bool) -> Result<()> {
    let band_id: u8 = if is_2g { 0 } else { 1 };
    let mut cck = [0x50i8; 4];
    let mut ofdm = [0x48i8; 8];
    let mut mcs = [[0x48i8; 12]; 2];
    let mut hedcm = [[0x48i8; 4]; 2];
    let mut rate_ofst = [0i8; 5];

    for cfg in TXPWR_BYRATE_8852C {
        if !((cfg.rs == 0 && cfg.band == 0) || cfg.band == band_id) {
            continue;
        }
        let (nss, shf) = (usize::from(cfg.nss), usize::from(cfg.shf));
        for k in 0..usize::from(cfg.len) {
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

    let pack4 = |s: &[i8]| {
        u32::from_le_bytes([
            (s[0] >> 1) as u8,
            (s[1] >> 1) as u8,
            (s[2] >> 1) as u8,
            (s[3] >> 1) as u8,
        ])
    };
    let byr_dwords = [
        pack4(&cck[0..4]),
        pack4(&ofdm[0..4]),
        pack4(&ofdm[4..8]),
        pack4(&mcs[0][0..4]),
        pack4(&mcs[0][4..8]),
        pack4(&mcs[0][8..12]),
        pack4(&hedcm[0][0..4]),
        pack4(&mcs[1][0..4]),
        pack4(&mcs[1][4..8]),
        pack4(&mcs[1][8..12]),
        pack4(&hedcm[1][0..4]),
    ];
    for (idx, &dw) in byr_dwords.iter().enumerate() {
        b.write32(R_AX_PWR_BY_RATE + (idx as u32) * 4, dw)?;
    }

    let (lmt_1tx, lmt_2tx) = if is_2g {
        (TXPWR_LMT_2G_1TX_MAC_DEFAULT, TXPWR_LMT_2G_2TX_MAC_DEFAULT)
    } else {
        (TXPWR_LMT_5G_1TX_MAC_DEFAULT, TXPWR_LMT_5G_2TX_MAC_DEFAULT)
    };
    let (lmt_1tx_dw, lmt_2tx_dw) = (
        u32::from_le_bytes([lmt_1tx as u8; 4]),
        u32::from_le_bytes([lmt_2tx as u8; 4]),
    );
    for i in 0..20u32 {
        b.write32(
            R_AX_PWR_LMT + i * 4,
            if i < 10 { lmt_1tx_dw } else { lmt_2tx_dw },
        )?;
    }
    for i in 0..12u32 {
        b.write32(
            R_AX_PWR_RU_LMT + i * 4,
            if i < 6 { lmt_1tx_dw } else { lmt_2tx_dw },
        )?;
    }

    let ofst_val = rate_ofst.iter().enumerate().fold(0u32, |acc, (i, &v)| {
        acc | (u32::from((v >> 1) as u8 & 0x0F) << (i * 4))
    });
    let ref_val = bb_cal_txpwr_ref(0, 0);
    b.mask32(R_AX_PWR_RATE_OFST_CTRL, 0x000F_FFFF, ofst_val)?;
    b.phy_set(R_P0_DAC_COMP_POST_DPD_EN, B_DAC_COMP_POST_DPD_EN)?;
    b.phy_set(R_P0_DAC_COMP_POST_DPD_EN | 0x2000, B_DAC_COMP_POST_DPD_EN)?;
    b.mask32(R_AX_PWR_RATE_CTRL, 0x0FFF_FC00, 0x0)?;
    for base in [0x5800u32, 0x7800u32] {
        b.phy_m(base + 0x04, 0x07FF_FFFF, ref_val)?;
        b.phy_m(base + 0x08, 0x07FF_FFFF, ref_val)?;
    }
    b.phy_m(R_TXPWRB, B_TXPWRB_MAX, 126)?;
    b.phy_m(R_TXPWRB | 0x2000, B_TXPWRB_MAX, 126)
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

    // 3-5. TX power unit, BB HW, MACID power-limit clear, TRSW/RFE GPIOs, and BB reset in 1 batch!
    let mut init_b = MmioBatch::new(io, 224);
    queue_init_txpwr_unit_8852c(&mut init_b)?;
    init_b.phy_set(R_DBCC_80P80_SEL_EVM_RPT, 1)?;
    init_b.phy_set(R_DBCC_80P80_SEL_EVM_RPT | 0x2000, 1)?;
    let mut addr = R_AX_PWR_MACID_LMT_TABLE0;
    while addr <= R_AX_PWR_MACID_LMT_TABLE127 {
        init_b.write32(addr, 0)?;
        addr += 4;
    }
    queue_bb_gpio_init_8852c(&mut init_b)?;
    queue_bb_reset_all_8852c(&mut init_b)?;
    init_b.flush()?;

    // 6. Load RF Path B then Path A tables via batched SWSI V1 / D-die direct IOCTLs.
    let mut rf_b_written = 0usize;
    let mut rf_a_written = 0usize;
    if !io.is_mock() && has_bb_space(io, R_SWSI_V1) {
        let _ = wait_swsi_idle(io)?;
        let mut rf_b = MmioBatch::new(io, REGPROXY_MAX_BATCH_OPS);
        for (rf_path, table, counter) in [
            (1u8, RADIOB_INIT_TABLE_8852C, &mut rf_b_written),
            (0u8, RADIOA_INIT_TABLE_8852C, &mut rf_a_written),
        ] {
            eval_phy_table(table, rfe, cv, |reg_addr, data| {
                if reg_addr == 0xFE {
                    rf_b.delay_us(50_000)?;
                    return Ok(());
                }
                rf_b.rf_w(rf_path, reg_addr, RFREG_MASK, data)?;
                *counter += 1;
                Ok(())
            })?;
        }
        rf_b.flush()?;
        let _ = wait_swsi_idle(io)?;
    }

    // 7. Pre-init IQK/DPK clocks & load NCTL table (`rtw89_phy_init_rf_nctl`).
    init_b.phy_set(R_IOQ_IQK_DPK, 0x3)?;
    init_b.phy_set(R_GNT_BT_WGT_EN, 0x1)?;
    init_b.phy_set(R_P0_PATH_RST, 0x0800_0000)?;
    init_b.phy_set(R_P0_PATH_RST | 0x2000, 0x0800_0000)?;
    init_b.phy_w(R_NCTL_CFG, 0x8)?;
    init_b.flush()?;
    if !io.is_mock() && has_bb_space(io, 0x8080) {
        for _ in 0..100u32 {
            io.write32(BB_CR_BASE + 0x8080, 0x4)?;
            io.delay_us(10);
            if phy_r(io, 0x8080)? == 0x4 {
                break;
            }
        }
    }
    let nctl_written = load_bb_table(io, NCTL_INIT_TABLE_8852C, rfe, cv)?;

    // 8. Enable 2R RX path, 2T TMAC TX path, 5 GHz BB gain error, TX power & BB reset release in 1 batch!
    let bb_gain = BbGainTable::cached(rfe, cv);
    queue_gain_error_8852c(&mut init_b, &bb_gain, 3, false, 0)?; // 5G_H default
    queue_gain_error_8852c(&mut init_b, &bb_gain, 3, false, 1)?;
    queue_bb_cfg_rx_path_2r_8852c(&mut init_b, false)?;
    queue_ctrl_tx_path_tmac_8852c(&mut init_b)?;
    queue_txpwr_8852c(&mut init_b, false)?;
    queue_bb_reset_en_8852c(&mut init_b, false, true)?;
    init_b.flush()?;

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

/// Writes the WL->BT hardware scoreboard (`R_AX_SCOREBOARD` / `R_BE_SCOREBOARD` at `0x00AC`,
/// `rtw89_mac_cfg_sb`), preserving firmware bits `[30:24]` and toggling `BIT(31)`.
pub fn set_btc_scoreboard<M: Rtw89Mmio + ?Sized>(
    io: &M,
    scoreboard_reg: u32,
    drv_bits: u32,
) -> Result<()> {
    let cur = io.read32(scoreboard_reg)?;
    let mut fw_sb = (cur & B_MAC_AX_SB_FW_MASK) >> 24;
    fw_sb &= !B_MAC_AX_BTGS1_NOTIFY;
    fw_sb = (fw_sb | MAC_AX_NOTIFY_TP_MAJOR) & 0x7F;
    let val = B_AX_TOGGLE | (fw_sb << 24) | (drv_bits & B_MAC_AX_SB_DRV_MASK);
    io.write32(scoreboard_reg, val)?;
    if !io.is_mock() {
        io.delay_us(1000);
    }
    Ok(())
}

/// Writes the WL->BT hardware scoreboard (`R_AX_SCOREBOARD`, `rtw89_mac_cfg_sb`).
fn write_scoreboard_8852c<M: Rtw89Mmio + ?Sized>(io: &M, drv_bits: u32) -> Result<()> {
    set_btc_scoreboard(io, R_AX_SCOREBOARD, drv_bits)
}

/// Programs RTL8852B (AX-MAC V0) PTA GNT via LTE indirect register (`rtw89_mac_cfg_gnt` ->
/// `R_AX_LTE_CTRL` `0xDAF0` / `R_AX_LTE_WDATA` `0xDAF4` -> `R_AX_LTE_SW_CFG_1` `0x0038`).
fn cfg_gnt_v0_8852b<M: Rtw89Mmio + ?Sized>(
    io: &M,
    gnt_wl_sw: bool,
    gnt_wl: bool,
    gnt_bt_sw: bool,
    gnt_bt: bool,
) -> Result<()> {
    const R_AX_LTE_CTRL: u32 = 0xDAF0;
    const R_AX_LTE_WDATA: u32 = 0xDAF4;
    const R_AX_LTE_SW_CFG_1: u32 = 0x0038;
    if u64::from(R_AX_LTE_WDATA) + 4 > io.bar_length() {
        return Ok(());
    }
    if !io.is_mock() {
        for _ in 0..1000u32 {
            if (io.read8(R_AX_LTE_CTRL + 3)? & (1 << 5)) != 0 {
                break;
            }
            io.delay_us(50);
        }
    }
    let mut val = 0u32;
    if gnt_bt {
        val |= (1 << 15) | (1 << 11) | (1 << 31) | (1 << 27);
    }
    if gnt_bt_sw {
        val |= (1 << 14) | (1 << 10) | (1 << 30) | (1 << 26);
    }
    if gnt_wl {
        val |= (1 << 13) | (1 << 9) | (1 << 29) | (1 << 25);
    }
    if gnt_wl_sw {
        val |= (1 << 12) | (1 << 8) | (1 << 28) | (1 << 24);
    }
    io.write32(R_AX_LTE_WDATA, val)?;
    io.write32(R_AX_LTE_CTRL, 0xC00F_0000 | R_AX_LTE_SW_CFG_1)
}

/// Updates WL->BT hardware scoreboard and PTA GNT arbitration state when switching channels
/// (e.g. 5 GHz FREERUN with `BTC_WSCB_5GHICH` on ch >= 149 vs 2.4 GHz hardware PTA sharing).
pub fn notify_btc_channel_state<M: Rtw89Mmio + ?Sized>(
    io: &M,
    scoreboard_reg: u32,
    channel: u16,
    shared_ant: bool,
    mac_gen: MacGen,
) -> Result<()> {
    let mut bits = BTC_WSCB_ACTIVE | BTC_WSCB_ON;
    if channel >= 149 {
        bits |= BTC_WSCB_5GHICH;
    }
    set_btc_scoreboard(io, scoreboard_reg, bits)?;
    match mac_gen {
        MacGen::AxV1 => {
            if channel > 14 {
                // 5 GHz FREERUN: grant WL and BT simultaneously so 2.4 GHz BT audio/HID stays smooth.
                cfg_gnt_v1_8852c(io, true, true, true, true, true, false)?;
            } else if shared_ant {
                // 2.4 GHz shared antenna: hand GNT back to hardware PTA arbitrator.
                cfg_gnt_v1_8852c(io, false, false, false, false, false, false)?;
            }
        }
        MacGen::AxV0 => {
            if channel > 14 {
                cfg_gnt_v0_8852b(io, true, true, true, true)?;
            } else if shared_ant {
                cfg_gnt_v0_8852b(io, false, false, false, false)?;
            }
        }
        MacGen::Be => {}
    }
    Ok(())
}

/// Notifies Bluetooth firmware via hardware scoreboard that Wi-Fi is powering down (`WL_OFF = 0`,
/// `rtw89_btc_ntfy_poweroff`) and releases software PTA GNT overrides so BT retains full RF access
/// across Windows S3/S0ix sleep or OEM Wi-Fi handback.
pub fn notify_btc_wl_off<M: Rtw89Mmio + ?Sized>(
    io: &M,
    scoreboard_reg: u32,
    mac_gen: MacGen,
) -> Result<()> {
    match mac_gen {
        MacGen::AxV1 => {
            // Release SW GNT override back to hardware PTA / BT-only priority (`GNT_BT=SW_HI, GNT_WL=0`).
            let _ = cfg_gnt_v1_8852c(io, true, false, true, true, true, false);
        }
        MacGen::AxV0 => {
            let _ = cfg_gnt_v0_8852b(io, true, false, true, true);
        }
        MacGen::Be => {}
    }
    set_btc_scoreboard(io, scoreboard_reg, BTC_WSCB_WL_OFF)
}

/// Table-driven 2.4/5 GHz MAC/BB channel & TX-power tuning hook for **RTL8852BE (`10EC:B852`,
/// AX-MAC PCIe V0, bringup-ready)** sharing common AX-MAC channel geometry and TX power logic.
pub fn tune_channel_8852b<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    channel: u16,
    bw: ChannelBandwidth,
) -> Result<()> {
    let info = compute_chan_info(channel, bw)?;
    let mut b = MmioBatch::new(io, 64);
    queue_channel_mac_8852c(&mut b, &info)?;
    b.phy_m(R_FC0_V1, B_FC0_MSK_V1, u32::from(info.central_freq))?;
    b.phy_m(R_CHBW_MOD, B_CHBW_MOD_SBW, u32::from(info.bw_code))?;
    b.phy_m(R_CHBW_MOD, B_CHBW_MOD_PRICH, u32::from(info.pri_ch_idx))?;
    b.phy_m(R_UPD_CLK_ADC, B_ENABLE_CCK, u32::from(info.is_2g))?;
    queue_txpwr_8852c(&mut b, info.is_2g)?;
    b.flush()?;
    notify_btc_channel_state(
        io,
        R_AX_SCOREBOARD,
        channel,
        efuse.is_shared_antenna(),
        MacGen::AxV0,
    )?;
    tracing::info!(
        channel,
        central_ch = info.central_ch,
        central_freq = info.central_freq,
        bw = %bw,
        "rtw8852b: bringup-ready channel & TX power configured"
    );
    Ok(())
}

/// Table-driven 2.4/5 GHz MAC channel & BTC scoreboard tuning hook for **RTL8922AE (`10EC:8922`,
/// BE-MAC PCIe V2, bringup-ready)**.
pub fn tune_channel_8922a<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    channel: u16,
    bw: ChannelBandwidth,
) -> Result<()> {
    let info = compute_chan_info(channel, bw)?;
    let mut b = MmioBatch::new(io, 4);
    if u64::from(R_BE_WMAC_RFMOD) + 4 <= io.bar_length() {
        b.mask8(R_BE_WMAC_RFMOD, B_AX_WMAC_RFMOD_MASK, info.bw_code)?;
    }
    if u64::from(R_BE_TXRATE_CHK) + 4 <= io.bar_length() {
        let chk_mask = B_AX_BAND_MODE | B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6;
        let chk_val = if info.is_2g {
            B_AX_BAND_MODE
        } else {
            B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6
        };
        b.push(RegProxyBatchOp::mask_write8(
            R_BE_TXRATE_CHK,
            chk_mask,
            chk_val,
        ))?;
    }
    b.flush()?;
    notify_btc_channel_state(
        io,
        R_AX_SCOREBOARD,
        channel,
        efuse.is_shared_antenna(),
        MacGen::Be,
    )?;
    tracing::info!(
        channel,
        central_ch = info.central_ch,
        central_freq = info.central_freq,
        bw = %bw,
        "rtw8922a: bringup-ready BE-MAC channel & scoreboard configured"
    );
    Ok(())
}

/// Programs RTL8852C PTA GNT software control (`rtw89_mac_cfg_gnt_v1` -> `R_AX_GNT_SW_CTRL`).
fn gnt_v1_word(
    gnt_wl_sw: bool,
    gnt_wl: bool,
    gnt_bt_sw: bool,
    gnt_bt: bool,
    wl_act_sw: bool,
    wl_act: bool,
) -> u32 {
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
    val
}

fn cfg_gnt_v1_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    gnt_wl_sw: bool,
    gnt_wl: bool,
    gnt_bt_sw: bool,
    gnt_bt: bool,
    wl_act_sw: bool,
    wl_act: bool,
) -> Result<()> {
    io.write32(
        R_AX_GNT_SW_CTRL,
        gnt_v1_word(gnt_wl_sw, gnt_wl, gnt_bt_sw, gnt_bt, wl_act_sw, wl_act),
    )
}

/// Queues RF TRX mask table entry (`rtw8852c_set_trx_mask`) into an active [`MmioBatch`].
fn queue_trx_mask_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    path: u8,
    group: u32,
    val: u32,
) -> Result<()> {
    b.rf_w(path, RR_LUTWE, RFREG_MASK, 0x20000)?;
    b.rf_w(path, RR_LUTWA, RFREG_MASK, group)?;
    b.rf_w(path, RR_LUTWD0, RFREG_MASK, val)?;
    b.rf_w(path, RR_LUTWE, RFREG_MASK, 0x0)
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

    let mut b = MmioBatch::new(io, 64);

    // 2. PTA init (`rtw89_mac_coex_init_v1`, RTK mode) & WL TX-resp/beacon Hi-Pri.
    b.rmw32(
        R_AX_BTC_CFG,
        B_AX_BTC_EN | B_AX_BTG_LNA1_GAIN_SEL | B_AX_BTC_MODE_MASK,
        B_AX_BTC_EN | B_AX_BTG_LNA1_GAIN_SEL,
    )?;
    b.rmw32(R_AX_BT_CNT_CFG, B_AX_BT_CNT_EN, B_AX_BT_CNT_EN)?;
    b.push(RegProxyBatchOp::mask_write16(
        R_AX_CCA_CFG_0,
        (B_AX_BTCCA_EN as u16) | B_AX_BTCCA_BRK_TXOP_EN,
        B_AX_BTCCA_EN as u16,
    ))?;
    b.mask32(R_AX_RTK_MODE_CFG_V1, B_AX_SAMPLE_CLK_MASK, MAC_AX_RTK_RATE)?;
    b.rmw32(
        R_BTC_COEX_WL_REQ,
        B_BTC_RSP_ACK_HI | B_BTC_TX_BCN_HI,
        B_BTC_RSP_ACK_HI | B_BTC_TX_BCN_HI,
    )?;

    // 4. Disable RF GNT debug override and configure TRX mask per `efuse.rfe_type`.
    b.rf_w(0, RR_WLSEL, RFREG_MASK, 0)?;
    b.rf_w(1, RR_WLSEL, RFREG_MASK, 0)?;
    let trx_val = if efuse.is_shared_antenna() {
        0x5FF
    } else {
        0x5DF
    };
    queue_trx_mask_8852c(&mut b, 0, 0, trx_val)?;
    queue_trx_mask_8852c(&mut b, 1, 0, trx_val)?;
    if efuse.is_shared_antenna() {
        queue_trx_mask_8852c(&mut b, 0, 1, 0x5FF)?;
    }

    // 5-7. Break table, BT counter, 5 GHz FREERUN GNT, BT PLT, and disable 2.4G BTG sharing.
    b.write32(R_AX_BT_BREAK_TABLE, BTC_BREAK_PARAM)?;
    b.rmw32(
        R_AX_BT_CNT_CFG,
        B_AX_BT_CNT_EN | B_AX_BT_CNT_RST_V1,
        B_AX_BT_CNT_EN | B_AX_BT_CNT_RST_V1,
    )?;
    b.write32(
        R_AX_GNT_SW_CTRL,
        gnt_v1_word(true, true, true, true, true, false),
    )?;
    b.push(RegProxyBatchOp::write16(
        R_AX_BT_PLT,
        B_AX_TX_PLT_GNT_WL | B_AX_RX_PLT_GNT_WL,
    ))?;
    queue_ctrl_btg_bt_rx_8852c(&mut b, false)?;
    b.flush()?;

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
    txsc_val: u32,
    is_2g: bool,
    gain_band: usize,
    gain_ofst_band: usize,
    tssi_subband: usize, // 0=5G_B1, 1=5G_B3, 2=5G_B4
}

fn compute_chan_info(channel: u16, bw: ChannelBandwidth) -> Result<Rtw8852cChanInfo> {
    let cfg = crate::rtw89_pci::compute_8852c_channel_config(channel, bw)?;
    let central_ch = cfg.center_ch as u8;
    let (gain_band, gain_ofst_band, tssi_subband) = if cfg.is_2g {
        (0, gain_offset_idx::BAND_2G_OFDM, 0)
    } else if central_ch <= 64 {
        (1, gain_offset_idx::BAND_5G_LOW, 0)
    } else if central_ch <= 144 {
        (2, gain_offset_idx::BAND_5G_MID, 1)
    } else {
        (3, gain_offset_idx::BAND_5G_HIGH, 2)
    };
    let txsc_val = match cfg.bw {
        ChannelBandwidth::Mhz20 => 0,
        ChannelBandwidth::Mhz40 => u32::from(cfg.txsc20 & 0x0F),
        ChannelBandwidth::Mhz80 => {
            u32::from(cfg.txsc20 & 0x0F) | (u32::from(cfg.txsc40 & 0x0F) << 4)
        }
    };
    Ok(Rtw8852cChanInfo {
        primary_ch: cfg.primary_ch as u8,
        central_ch,
        central_freq: cfg.center_freq_mhz,
        bw_code: cfg.bw.to_wire_byte(),
        pri_ch_idx: cfg.txsc20,
        txsc_val,
        is_2g: cfg.is_2g,
        gain_band,
        gain_ofst_band,
        tssi_subband,
    })
}

/// Programs MAC channel width, sub-carrier, and band rate-check registers (`rtw8852c_set_channel_mac`).
fn queue_channel_mac_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    info: &Rtw8852cChanInfo,
) -> Result<()> {
    b.mask8(R_AX_WMAC_RFMOD, B_AX_WMAC_RFMOD_MASK, info.bw_code)?;
    b.write32(R_AX_TX_SUB_CARRIER_VALUE, info.txsc_val)?;
    let rate_mask = B_AX_BAND_MODE | B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6;
    let rate_val = if info.is_2g {
        B_AX_BAND_MODE
    } else {
        B_AX_CHECK_CCK_EN | B_AX_RTS_LIMIT_IN_OFDM6
    };
    b.push(RegProxyBatchOp::mask_write8(
        R_AX_TXRATE_CHK,
        rate_mask,
        rate_val,
    ))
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
/// (`rtw8852c_set_channel_bb`) in a single batched MMIO sequence.
fn queue_channel_bb_8852c<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    efuse: &Rtl8852cEfuse,
    offset_base_q4: Option<i32>,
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
        b.phy_m(
            R_BK_FC0_INV_V1,
            B_SCO_FC0_INV_MSK_V1,
            SCO_BARKER_THRESHOLD_2G[ch_elem],
        )?;
        b.phy_m(
            R_CCK_FC0_INV_V1,
            B_SCO_FC0_INV_MSK_V1,
            SCO_CCK_THRESHOLD_2G[ch_elem],
        )?;
    }

    // 2. BB gain error + eFuse RX gain offset + band select (`rtw8852c_ctrl_ch`).
    let bb_gain = BbGainTable::cached(efuse.rfe_type, cv);
    for path in 0..2 {
        queue_gain_error_8852c(b, &bb_gain, info.gain_band, info.is_2g, path)?;
        if let Some(base_q4) = offset_base_q4 {
            queue_gain_offset_8852c(b, efuse, base_q4, info.is_2g, info.gain_ofst_band, path)?;
        }
    }

    let is_2g = u32::from(info.is_2g);
    let sco = ((1u32 << 18) + u32::from(info.central_freq) / 2) / u32::from(info.central_freq);
    let chan_idx = u32::from(encode_chan_idx_8852c(info.primary_ch, info.is_2g));
    let pri_ch = if info.bw_code == 0 {
        0
    } else {
        u32::from(info.pri_ch_idx)
    };
    let (sampl_dly, bw_sel) = if info.bw_code == 2 {
        (0x2, 0xD)
    } else {
        (0x3, 0xF)
    };
    let is_40m = u32::from(info.bw_code == 1);
    let snd_en = if info.bw_code == 0 { 0xFF } else { 0x00 };

    b.phy_clr(R_2P4G_BAND, B_2P4G_BAND_SEL)?;
    b.phy_m(R_PATH0_BAND_SEL_V1, B_PATH0_BAND_SEL_MSK_V1, is_2g)?;
    b.phy_m(R_PATH1_BAND_SEL_V1, B_PATH1_BAND_SEL_MSK_V1, is_2g)?;
    b.phy_m(R_FC0_V1, B_FC0_MSK_V1, u32::from(info.central_freq))?;
    b.phy_m(R_FC0_BW, B_FC0_BW_INV, sco)?;
    b.phy_m(R_MAC_PIN_SEL, B_CH_IDX_SEG0, chan_idx)?;
    b.phy_m(R_FC0_BW, B_FC0_BW_SET, u32::from(info.bw_code))?;
    b.phy_m(R_CHBW_MOD, B_CHBW_MOD_SBW, 0)?;
    b.phy_m(R_CHBW_MOD, B_CHBW_MOD_PRICH, pri_ch)?;
    for sh in [0u32, 0x100] {
        b.phy_m(R_P0_CFCH_BW0 | sh, B_P0_CFCH_BW0, sampl_dly)?;
        b.phy_m(R_P0_CFCH_BW1 | sh, B_P0_CFCH_BW1, bw_sel)?;
        b.phy_m(0xC0EC | sh, 0x6000, 0x0)?;
        b.phy_m(0xC0E4 | sh, 0x30, 0x2)?;
    }
    b.phy_m(R_FC0_V1, B_RX_BW40_2XFFT_EN_MSK_V1, is_40m)?;
    b.phy_m(R_T2F_GI_COMB, B_T2F_GI_COMB_EN, is_40m)?;
    b.phy_m(R_SNDCCA_A1, B_SNDCCA_A1_EN, snd_en)?;
    b.phy_m(R_SNDCCA_A2, B_SNDCCA_A2_VAL, 0)?;
    b.phy_m(R_UPD_CLK_ADC, B_ENABLE_CCK, is_2g)?;
    b.phy_m(R_RXCCA_V1, B_RXCCA_DIS_V1, 1 - is_2g)?;
    b.phy_m(R_PD_ARBITER_OFF, B_PD_ARBITER_OFF, 1 - is_2g)?;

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
        b.phy_m(R_SEG0CSI_EN, B_SEG0CSI_EN, 0)?;
        for &(n1, n2) in &NBI_REGS {
            b.phy_m(n1, 0x1000, 0)?;
            b.phy_m(n2, 0x1000, 0)?;
        }
    } else {
        let freq_diff = (spur_freq as i64 - i64::from(info.central_freq)) * 1_000_000;
        let round = if freq_diff >= 0 { 39_062 } else { -39_062 };
        let csi_tone = ((freq_diff + round) / 78_125).rem_euclid(2048) as u32;
        b.phy_m(R_SEG0CSI, B_SEG0CSI_IDX, csi_tone)?;
        b.phy_m(R_SEG0CSI_EN, B_SEG0CSI_EN, 1)?;
        let nbi_idx = freq_diff.div_euclid(312_500);
        let nbi_tone = match info.bw_code {
            0 => (nbi_idx + 32).rem_euclid(64) as u32,
            1 => nbi_idx.rem_euclid(128) as u32,
            _ => nbi_idx.rem_euclid(256) as u32,
        };
        let nbi_frac = ((freq_diff.rem_euclid(312_500) + 39_062) / 78_125) as u32;
        for &(n1, n2) in &NBI_REGS {
            b.phy_m(n1, 0xFF, nbi_tone)?;
            b.phy_m(n1, 0xC00, nbi_frac)?;
            b.phy_m(n1, 0x1000, 0)?;
            b.phy_m(n1, 0x1000, 1)?;
            b.phy_m(n2, 0x1000, 0)?;
        }
    }
    b.phy_m(R_PD_BOOST_EN, B_PD_BOOST_EN, 1)?;

    // 6. BTG RX sharing (disabled on 5 GHz, enabled on 2.4 GHz) & 5M mask (`rtw8852c_5m_mask`).
    queue_ctrl_btg_bt_rx_8852c(b, info.is_2g)?;
    let (mask_5m_en, mask_5m_low) = match info.bw_code {
        1 => (true, info.pri_ch_idx == 2),
        2 => (matches!(info.pri_ch_idx, 3 | 4), info.pri_ch_idx == 4),
        _ => (false, false),
    };
    if !mask_5m_en {
        b.phy_m(R_PATH0_5MDET, B_PATH_5MDET_EN, 0)?;
        b.phy_m(R_PATH1_5MDET, B_PATH_5MDET_EN, 0)?;
        b.phy_m(R_ASSIGN_SBD_OPT, B_ASSIGN_SBD_OPT_EN, 0)?;
    } else {
        for reg in [R_PATH0_5MDET, R_PATH1_5MDET] {
            b.phy_m(reg, B_PATH_5MDET_TH, 0x4)?;
            b.phy_m(reg, B_PATH_5MDET_EN, 0x1)?;
            b.phy_m(reg, B_PATH_5MDET_SB2, u32::from(!mask_5m_low))?;
            b.phy_m(reg, B_PATH_5MDET_SB0, u32::from(mask_5m_low))?;
        }
        b.phy_m(R_ASSIGN_SBD_OPT, B_ASSIGN_SBD_OPT_EN, 1)?;
    }

    // 7. CDD EVM check, TXPW_RSTB pulse, MUIC off (non-6G), 2T TMAC TX path, BB async reset.
    b.phy_m(R_CDD_EVM_CHK_EN, B_CDD_EVM_CHK_EN, 1)?;
    for reg in [R_P0_TXPW_RSTB, R_P1_TXPW_RSTB] {
        b.phy_m(reg, B_TXPW_RSTB_TSSI_MANON, 1)?;
        b.phy_m(reg, B_TXPW_RSTB_TSSI_MANON, 3)?;
    }
    b.phy_clr(R_MUIC, B_MUIC_EN)?;
    queue_ctrl_tx_path_tmac_8852c(b)?;
    queue_bb_reset_all_8852c(b)
}

/// Programs BOTH A-die (`0x18`) and D-die (`0x10018`) RF channel/BW registers + RXBB/TIA BW
/// (`rtw8852c_set_channel_rf`), batching all step-2 RF/BB writes into one IOCTL.
fn set_channel_rf_8852c<M: Rtw89Mmio + ?Sized>(io: &M, info: &Rtw8852cChanInfo) -> Result<()> {
    let band_bits: u32 = u32::from(!info.is_2g);
    let rf_bw: u32 = match info.bw_code {
        0 => 3,
        1 => 2,
        _ => 1,
    };
    let rxbb_val: u32 = match info.bw_code {
        0 => 0x1B,
        1 => 0x13,
        _ => 0x0B,
    };
    let (cfch_bw0, cfch_bw1) = if info.bw_code == 2 {
        (0x2, 0xD)
    } else {
        (0x3, 0xF)
    };

    // 1. Read existing RF18 values once, then program channel/band + 100 us settle + BW/RXBB/TIA in 1 batch.
    let mut vals = [[0u32; 2]; 2];
    for path in 0..2u8 {
        for (ri, reg18) in [RR_CFGCH, RR_CFGCH_V1].into_iter().enumerate() {
            let mut val = rf_r(io, path, reg18, RFREG_MASK)?;
            val &= !(RR_CFGCH_BAND1 | RR_CFGCH_BAND0 | RR_CFGCH_CH);
            val |= u32::from(info.central_ch) & RR_CFGCH_CH;
            val |= (band_bits << 8) & RR_CFGCH_BAND0;
            val |= (band_bits << 16) & RR_CFGCH_BAND1;
            vals[usize::from(path)][ri] = val;
        }
    }

    let mut b = MmioBatch::new(io, 64);
    for path in 0..2u8 {
        for (ri, reg18) in [RR_CFGCH, RR_CFGCH_V1].into_iter().enumerate() {
            b.rf_w(path, reg18, RFREG_MASK, vals[usize::from(path)][ri])?;
            b.delay_us(100)?;
        }
    }
    for path in 0..2u8 {
        let sh = u32::from(path) << 8;
        for (ri, reg18) in [RR_CFGCH, RR_CFGCH_V1].into_iter().enumerate() {
            let val = (vals[usize::from(path)][ri] & !RR_CFGCH_BW) | ((rf_bw << 10) & RR_CFGCH_BW);
            b.phy_m(R_P0_CFCH_BW0 | sh, B_P0_CFCH_BW0, cfch_bw0)?;
            b.phy_m(R_P0_CFCH_BW1 | sh, B_P0_CFCH_BW1, cfch_bw1)?;
            b.rf_w(path, reg18, RFREG_MASK, val)?;
        }
        b.rf_w(path, RR_LUTWE2, RR_LUTWE2_RTXBW, 0x1)?;
        b.rf_w(path, RR_LUTWA, RR_LUTWA_M2, 0xA)?;
        b.rf_w(path, RR_LUTWD0, RR_LUTWD0_LB, rxbb_val)?;
        b.rf_w(path, RR_LUTWE2, RR_LUTWE2_RTXBW, 0x0)?;
        b.rf_w(path, RR_RXBB2, RR_RXBB2_EBW, 0x2)?;
    }
    b.flush()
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
    let offset_base_q4 = if efuse.rx_gain_offset_valid {
        Some(i32::from(
            phy_rm(io, R_RPL_BIAS_COMP, B_RPL_BIAS_COMP_MASK)? as u8 as i8,
        ))
    } else {
        None
    };

    // Enter channel switch + MAC + BB in one batched MMIO pass.
    let mut b = MmioBatch::new(io, REGPROXY_MAX_BATCH_OPS);
    b.phy_m(R_UPD_P0, B_UPD_P0_EN, 0)?;
    b.phy_m(R_ADC_FIFO, B_ADC_FIFO_RST, 0xF)?;
    b.delay_us(40)?;
    queue_bb_reset_en_8852c(&mut b, info.is_2g, false)?;
    queue_channel_mac_8852c(&mut b, &info)?;
    queue_channel_bb_8852c(&mut b, efuse, offset_base_q4, &info, cv)?;
    b.flush()?;

    // Program RF, then batch TX power + channel-switch leave in ONE IOCTL.
    set_channel_rf_8852c(io, &info)?;
    queue_txpwr_8852c(&mut b, info.is_2g)?;
    b.phy_m(R_ADC_FIFO, B_ADC_FIFO_RST, 0x0)?;
    b.phy_m(R_UPD_P0, B_UPD_P0_EN, 1)?;
    queue_bb_reset_en_8852c(&mut b, info.is_2g, true)?;
    b.flush()?;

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

fn queue_txck_force<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    path: u8,
    force: bool,
    ck: u32,
) -> Result<()> {
    let reg = R_P0_RXCK | (u32::from(path) << 13);
    b.phy_m(reg, B_P0_TXCK_ON, 0)?;
    if force {
        b.phy_m(reg, B_P0_TXCK_VAL, ck)?;
        b.phy_m(reg, B_P0_TXCK_ON, 1)?;
    }
    Ok(())
}

fn queue_rxck_force<M: Rtw89Mmio + ?Sized>(
    b: &mut MmioBatch<'_, M>,
    path: u8,
    force: bool,
    ck: u32,
) -> Result<()> {
    let reg = R_P0_RXCK | (u32::from(path) << 13);
    b.phy_m(reg, B_P0_RXCK_ON, 0)?;
    if !force {
        return Ok(());
    }
    let (ctl, en, bw0, bw1, mul, lp) = match ck {
        1 => (0x8, 0x2, 0x3, 0xF, 0x0, 0x9), // ADC_480M
        2 => (0x8, 0x2, 0x2, 0x8, 0x0, 0x9), // ADC_960M
        _ => (0x8, 0x0, 0x2, 0x4, 0x6, 0x9), // ADC_1920M
    };
    let sh = u32::from(path) << 8;
    b.phy_m(reg, B_P0_RXCK_VAL, ck)?;
    b.phy_m(reg, B_P0_RXCK_ON, 1)?;
    b.phy_m(R_P0_CFCH_BW0 | sh, B_P0_CFCH_CTL, ctl)?;
    b.phy_m(R_P0_CFCH_BW0 | sh, B_P0_CFCH_EN, en)?;
    b.phy_m(R_P0_CFCH_BW0 | sh, B_P0_CFCH_BW0, bw0)?;
    b.phy_m(R_P0_CFCH_BW1 | sh, B_P0_CFCH_BW1, bw1)?;
    b.phy_m(R_DRCK | sh, B_DRCK_MUL, mul)?;
    b.phy_m(R_ADCMOD | sh, B_ADCMOD_LP, lp)
}

/// RC calibration on Path A & B (`rtw8852c_rck`).
fn run_rck_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    let mut b = MmioBatch::new(io, 8);
    for path in 0..2u8 {
        let rf_reg5 = rf_r(io, path, RR_RSV1, RFREG_MASK)?;
        b.rf_w(path, RR_RSV1, RR_RSV1_RST, 0)?;
        b.rf_w(path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)?;
        b.rf_w(path, RR_RCKC, RFREG_MASK, 0x00240)?;
        b.flush()?;
        for _ in 0..15u32 {
            if rf_r(io, path, RR_RCKS, 1 << 3)? != 0 {
                break;
            }
            io.delay_us(2);
        }
        let rck_val = rf_r(io, path, RR_RCKC, RR_RCKC_CA)?;
        b.rf_w(path, RR_RCKC, RFREG_MASK, rck_val)?;
        b.rf_w(path, RR_RSV1, RFREG_MASK, rf_reg5)?;
        b.flush()?;
    }
    Ok(())
}

/// DAC / ADC calibration (`rtw8852c_dack`: DRCK + ADDCK + S0/S1 DACK + reload).
fn run_dack_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    let rf_mod = [
        rf_r(io, 0, RR_MOD, RFREG_MASK)?,
        rf_r(io, 1, RR_MOD, RFREG_MASK)?,
    ];
    let mut b = MmioBatch::new(io, 64);

    // 1. DRCK (`_drck`).
    phy_m(io, R_DRCK, B_DRCK_EN, 1)?;
    let _ = poll_phy(io, R_DRCK_RES, 1 << 3, None, 500, 20)?;
    b.rfk_ops(rtw8852c_tables::DRCK_DEFS)?;
    b.flush()?;
    let drck_val = phy_rm(io, R_DRCK_RES, B_DRCK_RES)?;
    b.phy_m(R_DRCK, B_DRCK_IDLE, 0)?;
    b.phy_m(R_DRCK, B_DRCK_VAL, drck_val)?;

    // 2. ADDCK (`_addck` + backup + reload): put BOTH paths into 0x337E1 standby first.
    for (reg, mask, val) in [(RR_RSV1, RR_RSV1_RST, 0), (RR_MOD, RFREG_MASK, 0x337E1)] {
        for path in 0..2u8 {
            b.rf_w(path, reg, mask, val)?;
        }
    }
    for path in 0..2u8 {
        let sh = u32::from(path) << 8;
        let (addck, res_reg, rl_reg) = (R_ADDCK0 + sh, R_ADDCKR0 + sh, R_ADDCK0_RL + sh);
        b.phy_m(addck, B_ADDCK0_RST, 1)?;
        b.phy_m(addck, B_ADDCK0_EN, 1)?;
        b.phy_m(addck, B_ADDCK0_EN, 0)?;
        b.delay_us(1)?;
        b.phy_m(addck, B_ADDCK0, 1)?;
        b.flush()?;
        let _ = poll_phy(io, res_reg, 1, None, 500, 20)?;
        let res = phy_r(io, res_reg)?;
        let a0 = (res & B_ADDCKR0_A0) >> B_ADDCKR0_A0.trailing_zeros();
        let a1 = (res & B_ADDCKR0_A1) >> B_ADDCKR0_A1.trailing_zeros();
        b.phy_m(addck, B_ADDCK0_RST, 0)?;
        b.phy_m(addck, B_ADDCK0, 0)?;
        b.phy_m(rl_reg, B_ADDCK0_RL1, a0)?;
        b.phy_m(rl_reg, B_ADDCK0_RL0, a1)?;
        b.phy_m(rl_reg, B_ADDCK0_RLS, 3)?;
    }

    // 3. S0 & S1 DACK (`_dack_s0` & `_dack_s1`; Path 1 registers sit at +0x100 / +0x2000).
    b.rf_w(0, RR_MODOPT, RFREG_MASK, 0)?;
    b.rf_w(1, RR_MODOPT, RFREG_MASK, 0)?;
    b.flush()?;
    let dack_tables = [
        (
            rtw8852c_tables::DACK_DEFS_S0,
            rtw8852c_tables::DACK_RESET_DEFS_A,
        ),
        (
            rtw8852c_tables::DACK_DEFS_S1,
            rtw8852c_tables::DACK_RESET_DEFS_B,
        ),
    ];
    for (path_idx, &(defs, reset)) in dack_tables.iter().enumerate() {
        let path = path_idx as u8;
        let sh = (path_idx as u32) << 8;
        let dbg_reg = R_P0_NRBW | ((path_idx as u32) << 13);
        queue_txck_force(&mut b, path, true, 3)?; // DAC_160M
        b.rfk_ops(defs)?;
        b.rfk_ops(reset)?;
        b.phy_m(R_DCOF1 + sh, B_DCOF1_S, 1)?;
        b.flush()?;
        let mut ok_ops = [
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_S0P0 + sh),
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_S0P1 + sh),
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_S0P2 + sh),
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_S0P3 + sh),
        ];
        let ok_masks = [
            B_DACK_S0P0_OK,
            B_DACK_S0P1_OK,
            B_DACK_S0P2_OK,
            B_DACK_S0P3_OK,
        ];
        for _ in 0..500u32 {
            io.batch_ops(&mut ok_ops)?;
            if ok_ops
                .iter()
                .zip(ok_masks)
                .all(|(op, m)| (op.value & m) != 0)
            {
                break;
            }
            io.delay_us(20);
        }
        b.phy_m(R_DCOF1 + sh, B_DCOF1_S, 0)?;
        queue_txck_force(&mut b, path, false, 7)?; // DAC_960M
        b.phy_m(dbg_reg, B_P0_NRBW_DBG, 1)?;
        b.flush()?;

        // Backup MSBK (64 ops) + bias/DADCK (4 reads) in ONE batch IOCTL instead of 132 IOCTLs!
        let mut bk_ops = Vec::with_capacity(68);
        let msbk_sel = [
            (R_DCOF0 + sh, B_DCOF0_V, R_DACK_S0P2 + sh, B_DACK_S0M0),
            (R_DCOF8 + sh, B_DCOF8_V, R_DACK_S0P3 + sh, B_DACK_S0M1),
        ];
        for i in 0..16u32 {
            for &(wr_r, wr_m, rd_r, _) in &msbk_sel {
                bk_ops.push(RegProxyBatchOp::mask_write32(
                    BB_CR_BASE + wr_r,
                    wr_m,
                    i.wrapping_shl(wr_m.trailing_zeros()),
                ));
                bk_ops.push(RegProxyBatchOp::read32(BB_CR_BASE + rd_r));
            }
        }
        bk_ops.extend_from_slice(&[
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_BIAS00 + sh),
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_BIAS01 + sh),
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_DADCK00 + sh),
            RegProxyBatchOp::read32(BB_CR_BASE + R_DACK_DADCK01 + sh),
        ]);
        io.batch_ops(&mut bk_ops)?;

        let mut msbk = [[0u32; 16]; 2];
        for i in 0..16usize {
            for (ch, &(_, _, _, rd_m)) in msbk_sel.iter().enumerate() {
                let raw = bk_ops[i * 4 + ch * 2 + 1].value;
                msbk[ch][i] = (raw & rd_m) >> rd_m.trailing_zeros();
            }
        }
        let biask = [
            (bk_ops[64].value & B_DACK_BIAS00) >> B_DACK_BIAS00.trailing_zeros(),
            (bk_ops[65].value & B_DACK_BIAS01) >> B_DACK_BIAS01.trailing_zeros(),
        ];
        let dadck = [
            (bk_ops[66].value & B_DACK_DADCK00) >> B_DACK_DADCK00.trailing_zeros(),
            (bk_ops[67].value & B_DACK_DADCK01) >> B_DACK_DADCK01.trailing_zeros(),
        ];

        for idx in 0..2usize {
            let offset = (idx as u32) * 0x14 + (path_idx as u32) * 0x28;
            b.rfk_ops(rtw8852c_tables::DACK_RELOAD_DEFS)?;
            for (blk, base_i) in [(0u32, 12usize), (4, 8), (8, 4), (12, 0)] {
                let val = (msbk[idx][base_i] & 0xFF)
                    | ((msbk[idx][base_i + 1] & 0xFF) << 8)
                    | ((msbk[idx][base_i + 2] & 0xFF) << 16)
                    | ((msbk[idx][base_i + 3] & 0xFF) << 24);
                b.phy_w(0xC200 + offset + blk, val)?;
            }
            let bias_word = (biask[idx] << 22) | (dadck[idx] << 14);
            b.phy_w(0xC210 + offset, bias_word)?;
            b.phy_w(0xC210 + offset, bias_word | 1)?;
        }
        b.phy_m(dbg_reg, B_P0_NRBW_DBG, 0)?;
    }

    for path in 0..2u8 {
        b.rf_w(path, RR_MOD, RFREG_MASK, rf_mod[usize::from(path)])?;
        b.rf_w(path, RR_RSV1, RR_RSV1_RST, 1)?;
    }
    b.flush()
}

/// RX DC offset calibration on Path A & B (`rtw8852c_rx_dck`).
fn run_rx_dck_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<()> {
    let mut b = MmioBatch::new(io, 16);
    let toggle = |b: &mut MmioBatch<'_, M>, path: u8| -> Result<()> {
        b.rf_w(path, RR_DCK, RR_DCK_LV, 0)?;
        b.rf_w(path, RR_DCK, RR_DCK_LV, 1)?;
        b.flush()?;
        for _ in 0..200u32 {
            if rf_r(b.io, path, RR_DCK1, RR_DCK1_DONE)? != 0 {
                break;
            }
            b.io.delay_us(10);
        }
        b.rf_w(path, RR_DCK, RR_DCK_LV, 0)
    };

    for path in 0..2u8 {
        let rf_reg5 = rf_r(io, path, RR_RSV1, RFREG_MASK)?;
        b.rf_w(path, RR_RSV1, RR_RSV1_RST, 0)?;
        b.rf_w(path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)?;
        b.rf_w(path, RR_MOD, RR_MOD_LO_SEL, 0)?;
        b.rf_w(path, RR_DCK1, RR_DCK1_CLR, 0)?;
        toggle(&mut b, path)?;
        b.flush()?;
        if rf_r(io, path, RR_DCKC, RR_DCKC_CHK)? != 0 {
            let res = rf_r(io, path, RR_DCK, RR_DCK_DONE)?;
            if res > 1 {
                b.rf_w(path, RR_RXBB2, RR_RXBB2_IDAC, res)?;
                toggle(&mut b, path)?;
                b.rf_w(path, RR_RXBB2, RR_RXBB2_IDAC, 1)?;
            }
        }
        b.rf_w(path, RR_RSV1, RFREG_MASK, rf_reg5)?;
        b.phy_m(R_P0_TSSI_TRK + (u32::from(path) << 13), B_P0_TSSI_TRK_EN, 0)?;
        b.flush()?;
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
    let mut b = MmioBatch::new(io, 4);
    b.phy_m(addr_rfc_ctl, 0x0000_0002, rfc_ctl_val)?;
    b.phy_w(R_NCTL_CFG, cmd_base + 1)?;
    b.delay_us(15)?;
    b.flush()?;
    let done = poll_phy(io, 0xBFF8, 0xFF, Some(0x55), 410, 20)?;
    b.phy_clr(R_NCTL_N1, 0xFF)?;
    b.phy_m(addr_rfc_ctl, 0x0000_0002, 0x0)?;
    b.flush()?;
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

    let band_id = u32::from(!info.is_2g);
    let mut b = MmioBatch::new(io, 96);
    b.phy_w(R_IQKINF, 0)?;

    for path in 0..2u8 {
        let p_u32 = u32::from(path);
        let p_sh8 = p_u32 << 8;
        let p_sh13 = p_u32 << 13;

        // Record IQK channel info.
        b.phy_m(R_IQKINF, B_IQKINF_VER, 0x2A)?;
        b.phy_m(R_IQKCH, B_IQKCH_BAND << (p_u32 * 16), band_id)?;
        b.phy_m(R_IQKCH, B_IQKCH_BW << (p_u32 * 16), u32::from(info.bw_code))?;
        b.phy_m(
            R_IQKCH,
            B_IQKCH_CH << (p_u32 * 16),
            u32::from(info.central_ch),
        )?;
        b.phy_m(R_IQKINF2, B_IQKINF2_NCTLV, 0x0D)?;
        b.flush()?;

        // Backup 8 BB registers in ONE batch IOCTL + 7 RF registers.
        let mut bb_rd = [RegProxyBatchOp::default(); BACKUP_BB.len()];
        for (i, &r) in BACKUP_BB.iter().enumerate() {
            bb_rd[i] = RegProxyBatchOp::read32(BB_CR_BASE + r);
        }
        io.batch_ops(&mut bb_rd)?;
        let mut bk_rf = [0u32; BACKUP_RF.len()];
        for (i, &r) in BACKUP_RF.iter().enumerate() {
            bk_rf[i] = rf_r(io, path, r, RFREG_MASK)?;
        }

        let agc = [(R_P0_AGC_CTL, B_P0_AGC_EN), (R_P1_AGC_CTL, B_P1_AGC_EN)][usize::from(path)];

        // `_iqk_macbb_setting` + `_iqk_preset` + `_iqk_txk_setting` in ONE batch IOCTL!
        b.rf_w(path, RR_BBDC, RR_BBDC_SEL, 0)?;
        b.phy_m(R_ADC_FIFO, B_ADC_FIFO_A0 << p_u32, 1)?;
        b.phy_m(R_ADC_FIFO, B_ADC_FIFO_A1 << p_u32, 0)?;
        b.phy_m(R_ADC_FIFO, B_ADC_FIFO_A2 << p_u32, 1)?;
        b.phy_m(R_ADC_FIFO, B_ADC_FIFO_A3 << p_u32, 0)?;
        b.phy_m(agc.0, agc.1, 0)?;
        b.phy_w(R_UPD_CLK | p_sh13, 0xF801_FFFD)?;
        b.phy_m(R_UPD_CLK | p_sh13, B_DPD_DIS, 1)?;
        b.phy_m(R_UPD_CLK | p_sh13, B_DAC_VAL, 1)?;
        queue_txck_force(&mut b, path, true, 7)?; // DAC_960M
        b.phy_m(R_UPD_CLK | p_sh13, B_DPD_GDIS, 1)?;
        queue_rxck_force(&mut b, path, true, 3)?; // ADC_1920M
        b.phy_m(R_UPD_CLK | p_sh13, B_ACK_VAL, 2)?;
        b.phy_m(R_P0_NRBW | p_sh13, B_P0_NRBW_DBG, 1)?;
        b.phy_m(R_ANAPAR_PW15, B_ANAPAR_PW15, 0x1F)?;
        b.phy_m(R_ANAPAR_PW15, B_ANAPAR_PW15, 0x13)?;
        b.phy_m(R_ANAPAR, B_ANAPAR_15, 0x0001)?;
        b.phy_m(R_ANAPAR, B_ANAPAR_15, 0x0041)?;
        b.phy_m(R_ADC_FIFO, B_ADC_FIFO_A1 << p_u32, 1)?;
        b.phy_m(R_ADC_FIFO, B_ADC_FIFO_A3 << p_u32, 1)?;
        b.phy_m(R_COEF_SEL + p_sh8, B_COEF_SEL_IQC, 0)?;
        b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_G3, 0)?;
        b.rf_w(path, RR_RSV1, RR_RSV1_RST, 0)?;
        b.phy_w(R_NCTL_RPT, 0x0000_0080)?;
        b.phy_w(R_KIP_SYSCFG, 0x81FF_010A)?;

        if info.is_2g {
            b.rf_w(path, RR_TXG1, RR_TXG1_ATT2, 0)?;
            b.rf_w(path, RR_TXG1, RR_TXG1_ATT1, 0)?;
            b.rf_w(path, RR_TXG2, RR_TXG2_ATT0, 1)?;
        } else {
            b.rf_w(path, RR_TXATANK, RR_TXATANK_LBSW2, 0)?;
            b.rf_w(path, RR_TXPOW, RR_TXPOW_TXAS, 1)?;
        }
        b.rf_w(path, RR_TXA2, RR_TXA2_LDO, 0xF)?;
        b.rf_w(path, RR_TXGA, RR_TXGA_LOK_EXT, 0)?;
        b.rf_w(path, RR_LUTWE, RR_LUTWE_LOK, 1)?;
        b.rf_w(path, RR_MOD, RFREG_MASK, 0x403E1)?;
        b.delay_us(10)?;
        b.rf_w(path, RR_TXIG, RR_TXIG_GR0, 0)?;
        b.rf_w(path, RR_TXIG, RR_TXIG_GR1, 6)?;
        b.phy_m(R_IQK_DIF4, B_IQK_DIF4_TXT, IQK_DF4_TXT_8_25MHZ)?;

        // `_iqk_lok` (4-step coarse / vbuffer / fine / vbuffer).
        let path_bit = 1u32 << (4 + p_u32);
        for (tg, iqsw, base_cmd) in [
            (0x6, 0x9, if info.is_2g { 0x108 } else { 0x008 }),
            (0x12, 0x1B, 0x308),
            (0x6, 0x9, if info.is_2g { 0x208 } else { 0x508 }),
            (0x12, 0x1B, 0x308),
        ] {
            b.rf_w(path, RR_TXIG, RR_TXIG_TG, tg)?;
            b.phy_m(R_KIP_IQP + p_sh8, B_KIP_IQP_IQSW, iqsw)?;
            b.flush()?;
            let _ = iqk_one_shot(io, path, base_cmd | path_bit, 1)?;
        }

        // `_txk_group_sel`.
        let mut tx_fail = false;
        let (tracks, gains) = if info.is_2g {
            (&TXK_G_TRACK, &TXK_G_GAIN)
        } else {
            (&TXK_A_TRACK, &TXK_A_GAIN)
        };
        for gp in 0..3usize {
            b.rf_w(path, RR_TXIG, RR_TXIG_GR0, 0)?;
            b.rf_w(path, RR_TXIG, RR_TXIG_GR1, tracks[gp])?;
            b.rf_w(path, RR_TXIG, RR_TXIG_TG, gains[gp])?;
            b.phy_w(R_KIP_IQP + p_sh8, 0x12)?;
            b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_SEL, 1)?;
            b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_SET, 1)?;
            b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_G2, 0)?;
            b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_GP, (gp + 1) as u32)?;
            b.phy_m(R_IQK_DIF4, B_IQK_DIF4_TXT, 0x00B)?;
            b.phy_m(R_NCTL_N1, B_NCTL_N1_CIP, 0)?;
            b.flush()?;
            let cmd = 0x008 | path_bit | ((0x8 + u32::from(info.bw_code)) << 8);
            tx_fail = iqk_one_shot(io, path, cmd, 0)?;
        }
        let nb_txcfir = if tx_fail { 0x4000_0002 } else { 0x4000_0000 };

        // `_iqk_rxk_setting` + `_rxk_group_sel`.
        let (adc_ck, ack_val) = if info.bw_code == 2 { (2, 1) } else { (1, 0) };
        b.phy_m(
            R_ADC_FIFO,
            B_ADC_FIFO_RXK,
            if path == 0 { 0x0101 } else { 0x0202 },
        )?;
        b.phy_m(R_UPD_CLK + p_sh13, B_DPD_GDIS, 1)?;
        queue_rxck_force(&mut b, path, true, adc_ck)?;
        b.phy_m(R_UPD_CLK + p_sh13, B_ACK_VAL, ack_val)?;
        b.rf_w(path, RR_RXBB2, RR_RXBB2_CKT, 1)?;
        b.phy_m(R_P0_NRBW + p_sh13, B_P0_NRBW_DBG, 1)?;
        b.rfk_ops(rtw8852c_tables::IQK_RXK_CFG_DEFS)?;
        b.phy_m(
            R_ADC_FIFO,
            B_ADC_FIFO_RXK,
            if path == 0 { 0x1101 } else { 0x2202 },
        )?;
        if path == 1 {
            b.rf_w(1, RR_IQKPLL, RR_IQKPLL_MOD, 3)?;
        }
        b.flush()?;

        let bkrf0 = rf_r(io, path, RR_MOD, RR_MOD_NBW)?;
        if path == 1 {
            let chtr = rf_r(io, 1, RR_CHTR, RFREG_MASK)?;
            let t1 = (chtr & RR_CHTR_MOD) >> RR_CHTR_MOD.trailing_zeros();
            let t2 = (chtr & RR_CHTR_TXRX) >> RR_CHTR_TXRX.trailing_zeros();
            b.rf_w(1, RR_RSV4, RR_RSV4_AGH, t1)?;
            b.rf_w(1, RR_RSV4, RR_RSV4_PLLCH, t2)?;
        }
        let (rx_r, rx_m, rx_v) = if info.is_2g {
            (RR_RXG, RR_RXG_IQKMOD, 9)
        } else {
            (RR_RXAE, RR_RXAE_IQKMOD, 8)
        };
        b.rf_w(path, RR_MOD, RR_MOD_MASK, 0xC)?;
        b.rf_w(path, RR_MOD, RR_MOD_NBW, 0)?;
        b.rf_w(path, rx_r, rx_m, rx_v)?;
        b.delay_us(10)?;

        let mut rx_fail = false;
        for gp in 0..4usize {
            if info.is_2g {
                b.rf_w(path, RR_MOD, RR_MOD_M_RXG, RXK_G_GAIN[gp])?;
                b.rf_w(path, RR_RXBB, RR_RXBB_VOBUF, RXK_G_ATT[gp])?;
            } else {
                b.rf_w(path, RR_MOD, RR_MOD_M_RXG, RXK_A_GAIN[gp])?;
                b.rf_w(path, RR_RXA2, RR_RXA2_IATT, 0)?;
            }
            b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_SEL, 1)?;
            b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_SET, 0)?;
            b.phy_m(R_CFIR_LUT + p_sh8, B_CFIR_LUT_GP_V1, gp as u32)?;
            b.flush()?;
            let cmd = 0x008 | path_bit | ((0xC + u32::from(info.bw_code)) << 8);
            rx_fail = iqk_one_shot(io, path, cmd, 1)?;
        }
        let nb_rxcfir = if rx_fail { 0x4000_0002 } else { 0x4000_0000 };

        // `_iqk_restore` + `_iqk_afebb_restore`.
        if path == 1 {
            b.rf_w(1, RR_IQKPLL, RR_IQKPLL_MOD, 0)?;
        }
        b.rf_w(path, RR_MOD, RR_MOD_NBW, bkrf0)?;
        b.phy_w(R_TXIQC + p_sh8, nb_txcfir)?;
        b.phy_w(R_RXIQC + p_sh8, nb_rxcfir)?;
        b.phy_w(R_NCTL_CFG, 0x0000_1219 + (p_u32 << 4))?;
        b.delay_us(200)?;
        b.flush()?;
        let _ = poll_phy(io, 0xBFF8, 0xFF, Some(0x55), 200, 20)?;
        b.phy_clr(R_NCTL_N1, 0xFF)?;
        b.phy_m(R_NCTL_N1, B_NCTL_N1_CIP, 0)?;
        b.phy_w(R_NCTL_RPT, 0)?;
        b.phy_w(R_KIP_SYSCFG, 0x8000_0000)?;
        b.rf_w(path, RR_LUTWE, RR_LUTWE_LOK, 0)?;
        b.rf_w(path, RR_MOD, RR_MOD_MASK, RR_MOD_V_RX)?;
        b.rf_w(path, RR_RSV1, RR_RSV1_RST, 1)?;
        let restore = [
            rtw8852c_tables::IQK_AFEBB_RESTORE_DEFS_A,
            rtw8852c_tables::IQK_AFEBB_RESTORE_DEFS_B,
        ];
        b.rfk_ops(restore[usize::from(path)])?;
        b.phy_m(agc.0, agc.1, 1)?;
        for (i, &r) in BACKUP_BB.iter().enumerate() {
            b.phy_w(r, bb_rd[i].value)?;
        }
        for (i, &r) in BACKUP_RF.iter().enumerate() {
            b.rf_w(path, r, RFREG_MASK, bk_rf[i])?;
        }
        b.flush()?;
    }
    Ok(())
}

/// Computes eFuse TSSI OFDM delta-E for `(path, central_ch)` (`_tssi_get_ofdm_de`).
fn tssi_ofdm_de_for_channel(efuse: &Rtl8852cEfuse, path: usize, info: &Rtw8852cChanInfo) -> i32 {
    let ch = info.central_ch;
    if info.is_2g {
        let idx = ((ch.saturating_sub(1) + 1) / 3).min(4) as usize;
        return i32::from(efuse.tssi_mcs_2g[path][idx]);
    }
    let (idx1, avg) = match ch {
        36..=64 => {
            let d = ch - 36;
            ((d / 8) as usize, (d % 8) >= 5)
        }
        100..=144 => {
            let d = ch - 100;
            (4 + (d / 8) as usize, (d % 8) >= 5)
        }
        149..=172 => {
            let d = ch - 149;
            (10 + (d / 8) as usize, (d % 8) >= 5)
        }
        _ => (13, false),
    };
    let v1 = i32::from(efuse.tssi_mcs_5g[path][idx1]);
    if avg && idx1 + 1 < 14 {
        (v1 + i32::from(efuse.tssi_mcs_5g[path][idx1 + 1])) / 2
    } else {
        v1
    }
}

/// Programs TSSI closed-loop TX power calibration (`rtw8852c_tssi`) using a single shared batch.
fn run_tssi_8852c<M: Rtw89Mmio + ?Sized>(
    io: &M,
    efuse: &Rtl8852cEfuse,
    info: &Rtw8852cChanInfo,
) -> Result<()> {
    use rtw8852c_tables as t;
    let mut b = MmioBatch::new(io, REGPROXY_MAX_BATCH_OPS);
    b.rfk_ops(t::TSSI_DISABLE_DEFS_A)?;
    b.rfk_ops(t::TSSI_DISABLE_DEFS_B)?;

    let clk = u32::from(info.bw_code == 2);
    let band_idx = usize::from(info.is_2g);
    let thermals = [efuse.thermal_a, efuse.thermal_b];
    let pre_ops: [[&[RfkOp]; 6]; 2] = [
        [
            [t::TSSI_SYS_DEFS_5G_A, t::TSSI_SYS_DEFS_2G_A][band_idx],
            t::TSSI_TXPWR_CTRL_BB_DEFS_A,
            t::TSSI_TXPWR_CTRL_BB_HE_TB_DEFS_A,
            t::TSSI_DCK_DEFS_A,
            [t::TSSI_DCK_DEFS_5G_A, t::TSSI_DCK_DEFS_2G_A][band_idx],
            t::TSSI_SET_BBGAIN_SPLIT_A,
        ],
        [
            [t::TSSI_SYS_DEFS_5G_B, t::TSSI_SYS_DEFS_2G_B][band_idx],
            t::TSSI_TXPWR_CTRL_BB_DEFS_B,
            t::TSSI_TXPWR_CTRL_BB_HE_TB_DEFS_B,
            t::TSSI_DCK_DEFS_B,
            [t::TSSI_DCK_DEFS_5G_B, t::TSSI_DCK_DEFS_2G_B][band_idx],
            t::TSSI_SET_BBGAIN_SPLIT_B,
        ],
    ];
    let post_ops: [[&[RfkOp]; 4]; 2] = [
        [
            [
                t::TSSI_SLOPE_CAL_ORG_DEFS_5G_A,
                t::TSSI_SLOPE_CAL_ORG_DEFS_2G_A,
            ][band_idx],
            [
                t::TSSI_SET_ALIGK_DEFAULT_DEFS_5G_A,
                t::TSSI_SET_ALIGK_DEFAULT_DEFS_2G_A,
            ][band_idx],
            t::TSSI_SLOPE_DEFS_A,
            t::TSSI_RUN_SLOPE_DEFS_A,
        ],
        [
            [
                t::TSSI_SLOPE_CAL_ORG_DEFS_5G_B,
                t::TSSI_SLOPE_CAL_ORG_DEFS_2G_B,
            ][band_idx],
            [
                t::TSSI_SET_ALIGK_DEFAULT_DEFS_5G_B,
                t::TSSI_SET_ALIGK_DEFAULT_DEFS_2G_B,
            ][band_idx],
            t::TSSI_SLOPE_DEFS_B,
            t::TSSI_RUN_SLOPE_DEFS_B,
        ],
    ];

    for path in 0..2usize {
        let sh = (path as u32) << 13;
        let (tmeter, rfctm, tssi_base) = (R_P0_TMETER | sh, R_P0_RFCTM | sh, R_P0_TSSI_BASE | sh);
        b.rfk_ops(t::TSSI_SYS_DEFS)?;
        b.phy_m(R_P0_TSSI_ADC_CLK | sh, B_TSSI_ADC_CLK, clk)?;
        for ops in pre_ops[path] {
            b.rfk_ops(ops)?;
        }

        // `_tssi_set_tmeter_tbl`.
        b.phy_m(tmeter, B_TMETER_DIS, 0)?;
        b.phy_m(tmeter, B_TMETER_TRK, 1)?;
        let (thm_up, thm_down) = match (info.is_2g, path) {
            (true, 0) => (&TXPWR_TRACK_2GA_P, &TXPWR_TRACK_2GA_N),
            (true, _) => (&TXPWR_TRACK_2GB_P, &TXPWR_TRACK_2GB_N),
            (false, 0) => (
                &TXPWR_TRACK_5GA_P[info.tssi_subband],
                &TXPWR_TRACK_5GA_N[info.tssi_subband],
            ),
            (false, _) => (
                &TXPWR_TRACK_5GB_P[info.tssi_subband],
                &TXPWR_TRACK_5GB_N[info.tssi_subband],
            ),
        };
        let mut thm_ofst = [0i8; 64];
        let thermal = thermals[path];
        let th_val = if thermal == 0xFF {
            32
        } else {
            u32::from(thermal)
        };
        b.phy_m(tmeter, B_TMETER_VAL, th_val)?;
        b.phy_m(rfctm, B_RFCTM_VAL, th_val)?;
        if thermal != 0xFF {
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
            b.phy_w(tssi_base + (i as u32), dw)?;
        }
        b.phy_m(rfctm, B_RFCTM_RDY, 1)?;
        b.phy_m(rfctm, B_RFCTM_RDY, 0)?;
        for ops in post_ops[path] {
            b.rfk_ops(ops)?;
        }
    }

    // 2. Enable TSSI (`_tssi_enable`) & apply eFuse delta-E (`_tssi_set_efuse_to_de`).
    for ops in [
        t::TSSI_TRACK_DEFS_A,
        t::TSSI_TXAGC_OFST_MV_AVG_DEFS_A,
        t::TSSI_ENABLE_DEFS_A,
        t::TSSI_TRACK_DEFS_B,
        t::TSSI_TXAGC_OFST_MV_AVG_DEFS_B,
        t::TSSI_ENABLE_DEFS_B,
    ] {
        b.rfk_ops(ops)?;
    }
    const TSSI_DE_MASK: u32 = 0x003F_F000;
    for path in 0..2usize {
        let sh = (path as u32) << 13;
        let cck_de = (i32::from(efuse.tssi_cck[path][0]) & 0x3FF) as u32;
        b.phy_m(0x5858 | sh, TSSI_DE_MASK, cck_de)?;
        b.phy_m(0x5860 | sh, TSSI_DE_MASK, cck_de)?;
        let ofdm_de = (tssi_ofdm_de_for_channel(efuse, path, info) & 0x3FF) as u32;
        for reg in [0x5828u32, 0x5830, 0x5838, 0x5840, 0x5848, 0x5850] {
            b.phy_m(reg | sh, TSSI_DE_MASK, ofdm_de)?;
        }
    }
    b.flush()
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
            for sh in [0u32, 0x100] {
                regs.insert(BB_CR_BASE + R_ADDCKR0 + sh, 1);
                regs.insert(BB_CR_BASE + R_DACK_S0P0 + sh, B_DACK_S0P0_OK);
                regs.insert(BB_CR_BASE + R_DACK_S0P1 + sh, B_DACK_S0P1_OK);
                regs.insert(BB_CR_BASE + R_DACK_S0P2 + sh, B_DACK_S0P2_OK);
                regs.insert(BB_CR_BASE + R_DACK_S0P3 + sh, B_DACK_S0P3_OK);
            }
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

        fn batch_ops(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
            if !ops.is_empty() {
                *self.batch_calls.borrow_mut() += 1;
            }
            for op in ops.iter_mut() {
                match op.op {
                    REGPROXY_BATCH_OP_READ => op.value = self.read32(op.offset)?,
                    REGPROXY_BATCH_OP_WRITE => self.write32(op.offset, op.value)?,
                    REGPROXY_BATCH_OP_MASK_WRITE => {
                        let cur = self.read32(op.offset)?;
                        self.write32(op.offset, (cur & !op.mask) | (op.value & op.mask))?;
                    }
                    REGPROXY_BATCH_OP_DELAY_US => {}
                    _ => {}
                }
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
        let after_init = *io.batch_calls.borrow();
        assert!((3..40).contains(&after_init), "init batches={after_init}");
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

        let before_tune = *io.batch_calls.borrow();
        tune_channel_8852c(&io, &efuse, 149, ChannelBandwidth::Mhz80).expect("tune ch149/80M");
        assert!(
            *io.batch_calls.borrow() - before_tune <= 10,
            "tune_channel_8852c should batch into <=10 IOCTLs"
        );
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

        let before_rfk = *io.batch_calls.borrow();
        let rfk = run_essential_rfk_8852c(&io, &efuse, 149, ChannelBandwidth::Mhz80)
            .expect("essential rfk");
        assert!(
            *io.batch_calls.borrow() - before_rfk <= 120,
            "run_essential_rfk_8852c batches={}",
            *io.batch_calls.borrow() - before_rfk
        );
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
