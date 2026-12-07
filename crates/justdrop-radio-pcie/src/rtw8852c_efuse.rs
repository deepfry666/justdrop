// SPDX-License-Identifier: BSD-3-Clause
//! Realtek **RTL8852CE (`10EC:C852`)** physical & logical eFuse reader and parser.
//!
//! Implements the upstream Linux `drivers/net/wireless/realtek/rtw89/` DDV eFuse dump
//! (`efuse.c`: `rtw89_dump_physical_efuse_map_ddv`, `rtw89_dump_logical_efuse_map`,
//! `rtw89_parse_efuse_map_ax`) and RTL8852C logical map decoding (`rtw8852c.c`:
//! `rtw8852c_read_efuse`, `rtw8852c_efuse_parsing_tssi`,
//! `rtw8852c_efuse_parsing_gain_offset`, `rtw8852c_phycap_parsing_tssi`) strictly
//! under the **BSD-3-Clause** license option (`GPL-2.0 OR BSD-3-Clause`).

use crate::device::PcieChipset;
use crate::error::{PcieRadioError, Result};
use crate::rtw89_chip::{ChipProfile, MacGen, chip_profile};
use crate::rtw8852c_regs::{
    B_AX_ISO_EB2CORE, B_AX_PWC_EV2EF_B14, B_AX_PWC_EV2EF_B15, B_AX_SYSON_DIS_PMCR_AX_WRMSK,
    R_AX_PMC_DBG_CTRL2, R_AX_SYS_ISO_CTRL,
};
use crate::rtw8852c_rfk::Rtw89Mmio;

// ---------------------------------------------------------------------------
// RTL8852C eFuse Geometry & MMIO Registers (upstream `rtw8852c.c` & `reg.h`)
// ---------------------------------------------------------------------------

/// Physical Wi-Fi eFuse dump size in bytes (`rtw8852c_chip_info.physical_efuse_size`).
pub const RTW8852C_PHYSICAL_EFUSE_SIZE: usize = 1216;
/// Logical Wi-Fi eFuse map size in bytes (`rtw8852c_chip_info.logical_efuse_size`).
pub const RTW8852C_LOGICAL_EFUSE_SIZE: usize = 2048;
/// Security-control reserved bytes at start & end of physical eFuse (`sec_ctrl_efuse_size`).
pub const RTW8852C_SEC_CTRL_EFUSE_SIZE: usize = 4;
/// Phycap physical eFuse start address (`rtw8852c_chip_info.phycap_addr`).
pub const RTW8852C_PHYCAP_ADDR: u32 = 0x0590;
/// Phycap physical eFuse size in bytes (`rtw8852c_chip_info.phycap_size`).
pub const RTW8852C_PHYCAP_SIZE: usize = 0x60;

/// Number of RF paths on RTL8852CE (`RF_PATH_NUM_8852C`).
pub const RTW8852C_RF_PATH_NUM: usize = 2;
/// Number of RX gain offset bands parsed from eFuse (`2G CCK/OFDM`, `5G L/M/H`, `6G L0..UH1`).
pub const RTW8852C_GAIN_OFFSET_BANDS: usize = 13;

/// System WLAN eFuse autoload status (`R_AX_SYS_WL_EFUSE_CTRL`, 16-bit).
const R_AX_SYS_WL_EFUSE_CTRL: u32 = 0x000A;
/// `R_AX_SYS_WL_EFUSE_CTRL`: autoload succeeded (`BIT(5)`).
const B_AX_AUTOLOAD_SUS: u16 = 1 << 5;

/// DDV eFuse read/write control register (`R_AX_EFUSE_CTRL`, 32-bit).
const R_AX_EFUSE_CTRL: u32 = 0x0030;
/// `R_AX_EFUSE_CTRL`: ready flag (`BIT(29)`).
const B_AX_EF_RDY: u32 = 1 << 29;
/// `R_AX_EFUSE_CTRL`: address field shift (`bits [26:16]`).
const B_AX_EF_ADDR_SHIFT: u32 = 16;
/// `R_AX_EFUSE_CTRL`: address field mask (`bits [26:16]`).
const B_AX_EF_ADDR_MASK: u32 = 0x07FF_0000;

// Exact byte offsets inside packed `struct rtw8852c_efuse` (`rtw8852c.h`).
const OFF_PATH_A_TSSI_CCK: usize = 0x210;
const OFF_PATH_A_TSSI_MCS_2G: usize = 0x216;
const OFF_PATH_A_TSSI_MCS_5G: usize = 0x222;
const OFF_PATH_B_TSSI_CCK: usize = 0x23A;
const OFF_PATH_B_TSSI_MCS_2G: usize = 0x240;
const OFF_PATH_B_TSSI_MCS_5G: usize = 0x24C;
const OFF_CHANNEL_PLAN: usize = 0x2B8;
const OFF_XTAL_K: usize = 0x2B9;
const OFF_BOARD_COEX_INFO: usize = 0x2C3;
const OFF_RFE_TYPE: usize = 0x2CA;
const OFF_COUNTRY_CODE: usize = 0x2CB;
const OFF_PATH_A_THERM: usize = 0x2D0;
const OFF_PATH_B_THERM: usize = 0x2D1;
const OFF_RX_GAIN_2G_OFDM: usize = 0x2D4;
const OFF_RX_GAIN_2G_CCK: usize = 0x2D6;
const OFF_RX_GAIN_5G_LOW: usize = 0x2D8;
const OFF_RX_GAIN_5G_MID: usize = 0x2DA;
const OFF_RX_GAIN_5G_HIGH: usize = 0x2DC;
const OFF_TSSI_6G_A: usize = 0x300;
const OFF_TSSI_6G_B: usize = 0x32A;
const OFF_RX_GAIN_6G_L0: usize = 0x3A8;
const OFF_PCIE_MAC_ADDR: usize = 0x400;

/// Gain-offset subband indices matching upstream `enum rtw89_gain_offset`.
pub mod gain_offset_idx {
    /// 2.4 GHz CCK gain offset index.
    pub const BAND_2G_CCK: usize = 0;
    /// 2.4 GHz OFDM gain offset index.
    pub const BAND_2G_OFDM: usize = 1;
    /// 5 GHz low (ch 36..64) gain offset index.
    pub const BAND_5G_LOW: usize = 2;
    /// 5 GHz mid (ch 100..144) gain offset index.
    pub const BAND_5G_MID: usize = 3;
    /// 5 GHz high (ch 149..177) gain offset index.
    pub const BAND_5G_HIGH: usize = 4;
    /// 6 GHz L0 gain offset index.
    pub const BAND_6G_L0: usize = 5;
    /// 6 GHz L1 gain offset index.
    pub const BAND_6G_L1: usize = 6;
    /// 6 GHz M0 gain offset index.
    pub const BAND_6G_M0: usize = 7;
    /// 6 GHz M1 gain offset index.
    pub const BAND_6G_M1: usize = 8;
    /// 6 GHz H0 gain offset index.
    pub const BAND_6G_H0: usize = 9;
    /// 6 GHz H1 gain offset index.
    pub const BAND_6G_H1: usize = 10;
    /// 6 GHz UH0 gain offset index.
    pub const BAND_6G_UH0: usize = 11;
    /// 6 GHz UH1 gain offset index.
    pub const BAND_6G_UH1: usize = 12;
}

/// Safe fallback MAC address used only under `MockRegProxyTransport` or blank eFuse.
pub const DEFAULT_FALLBACK_MAC: [u8; 6] = [0x02, 0x88, 0x52, 0xCE, 0x00, 0x01];
/// Safe fallback RFE type (`0x05`: common RTL8852CE 2-antenna internal PA/LNA module).
pub const DEFAULT_FALLBACK_RFE_TYPE: u8 = 0x05;
/// Safe fallback thermal calibration meter value (`0x20` = 32, matching upstream `rtw8852c_rfk.c`).
pub const DEFAULT_FALLBACK_THERMAL: u8 = 0x20;

/// Parsed RTL8852CE eFuse calibration, identity, and RF front-end parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtl8852cEfuse {
    /// `true` when hardware eFuse autoload succeeded and valid calibration data was decoded.
    pub valid: bool,
    /// Permanent unicast PCIe station MAC address (from logical offset `0x400`).
    pub mac_addr: [u8; 6],
    /// RF Front-End (`rfe_type`) module identifier (odd = 2-ant shared BTG, even >0 = 3-ant).
    pub rfe_type: u8,
    /// Crystal oscillator load-capacitance trim (`xtal_k`, 7-bit `0x00..=0x7F`).
    pub xtal_k: u8,
    /// Factory thermal meter reference for RF Path A (`0xFF` means unprogrammed).
    pub thermal_a: u8,
    /// Factory thermal meter reference for RF Path B (`0xFF` means unprogrammed).
    pub thermal_b: u8,
    /// Two-character regulatory country code from eFuse (e.g. `b"US"`, `b"CN"`, `b"00"`).
    pub country_code: [u8; 2],
    /// Regulatory channel plan byte (`map->channel_plan`).
    pub channel_plan: u8,
    /// Packed board/coex flags byte (`shared_ant`, `coex_type`, `ant_iso`, `radio_on_off`).
    pub board_type: u8,
    /// `true` if at least one non-`0xFF` RX gain offset byte was programmed in eFuse.
    pub rx_gain_offset_valid: bool,
    /// Signed 4-bit RX gain offsets indexed as `[path][band_idx]`.
    pub rx_gain_offset: [[i8; RTW8852C_GAIN_OFFSET_BANDS]; RTW8852C_RF_PATH_NUM],
    /// Signed TSSI delta-E offsets for 2.4 GHz CCK (`[path][6]`).
    pub tssi_cck: [[i8; 6]; RTW8852C_RF_PATH_NUM],
    /// Signed TSSI delta-E offsets for 2.4 GHz MCS (`[path][5]`).
    pub tssi_mcs_2g: [[i8; 5]; RTW8852C_RF_PATH_NUM],
    /// Signed TSSI delta-E offsets for 5 GHz MCS (`[path][14]`).
    pub tssi_mcs_5g: [[i8; 14]; RTW8852C_RF_PATH_NUM],
    /// Signed TSSI delta-E offsets for 6 GHz MCS (`[path][32]`).
    pub tssi_mcs_6g: [[i8; 32]; RTW8852C_RF_PATH_NUM],
}

impl Default for Rtl8852cEfuse {
    fn default() -> Self {
        Self {
            valid: false,
            mac_addr: DEFAULT_FALLBACK_MAC,
            rfe_type: DEFAULT_FALLBACK_RFE_TYPE,
            xtal_k: 0x00,
            thermal_a: DEFAULT_FALLBACK_THERMAL,
            thermal_b: DEFAULT_FALLBACK_THERMAL,
            country_code: *b"00",
            channel_plan: 0x7F,
            board_type: 0x01, // shared_ant = 1
            rx_gain_offset_valid: false,
            rx_gain_offset: [[0; RTW8852C_GAIN_OFFSET_BANDS]; RTW8852C_RF_PATH_NUM],
            tssi_cck: [[0; 6]; RTW8852C_RF_PATH_NUM],
            tssi_mcs_2g: [[0; 5]; RTW8852C_RF_PATH_NUM],
            tssi_mcs_5g: [[0; 14]; RTW8852C_RF_PATH_NUM],
            tssi_mcs_6g: [[0; 32]; RTW8852C_RF_PATH_NUM],
        }
    }
}

impl Rtl8852cEfuse {
    /// Returns `true` if `mac_addr` is a non-zero, non-broadcast, unicast IEEE 802 MAC address.
    #[must_use]
    pub fn is_valid_unicast_mac(&self) -> bool {
        is_valid_unicast_mac(&self.mac_addr)
    }

    /// Returns `true` if this module uses a 2-antenna BT-shared front-end (`BTC_ANT_SHARED`),
    /// matching upstream `rtw8852c_btc_set_rfe`.
    #[must_use]
    pub const fn is_shared_antenna(&self) -> bool {
        if self.rfe_type > 0 {
            (self.rfe_type % 2) == 1
        } else {
            true
        }
    }
}

/// Returns `true` if `mac` is a non-zero, non-broadcast, unicast MAC address.
#[inline]
fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
    let all_zero = mac.iter().all(|&b| b == 0x00);
    let all_ff = mac.iter().all(|&b| b == 0xFF);
    let multicast = (mac[0] & 0x01) != 0;
    !all_zero && !all_ff && !multicast
}

/// Sign-extends a 4-bit two's-complement nibble (`0x0..=0xF`) to `i8` (`-8..=+7`),
/// matching Linux `FIELD_GET_SIGNED(GENMASK(3, 0), ...)`.
#[inline]
fn sign_extend_4bit(nibble: u8) -> i8 {
    let v = nibble & 0x0F;
    if (v & 0x08) != 0 {
        (v | 0xF0) as i8
    } else {
        v as i8
    }
}

/// Decodes a packed eFuse RX gain byte (`high` = Path A `[7:4]`, `low` = Path B `[3:0]`),
/// returning `true` if programmed (`data != 0xFF`).
#[inline]
fn decode_efuse_gain(data: u8) -> (bool, i8, i8) {
    if data == 0xFF {
        (false, 0, 0)
    } else {
        let high = sign_extend_4bit(data >> 4);
        let low = sign_extend_4bit(data & 0x0F);
        (true, high, low)
    }
}

/// Converts an unprogrammed `0xFF` TSSI eFuse byte to `0i8`, otherwise preserves signed `i8`.
#[inline]
fn decode_tssi_byte(b: u8) -> i8 {
    if b == 0xFF { 0 } else { b as i8 }
}

/// Enables or disables DDV eFuse power-cut and EB-to-core isolation (`rtw89_*_efuse_pwr_cut_ddv`).
fn set_efuse_pwr_cut_ddv<M: Rtw89Mmio + ?Sized>(io: &M, enable: bool) -> Result<()> {
    let wrmsk = B_AX_SYSON_DIS_PMCR_AX_WRMSK as u8;
    let (eb2core, b14, b15) = (
        B_AX_ISO_EB2CORE as u16,
        B_AX_PWC_EV2EF_B14 as u16,
        B_AX_PWC_EV2EF_B15 as u16,
    );
    if enable {
        let pmc = io.read8(R_AX_PMC_DBG_CTRL2)?;
        io.write8(R_AX_PMC_DBG_CTRL2, pmc | wrmsk)?;
        let iso = io.read16(R_AX_SYS_ISO_CTRL)?;
        io.write16(R_AX_SYS_ISO_CTRL, iso | b14)?;
        io.delay_us(1000);
        let iso = io.read16(R_AX_SYS_ISO_CTRL)?;
        io.write16(R_AX_SYS_ISO_CTRL, (iso | b15) & !eb2core)?;
    } else {
        let iso = io.read16(R_AX_SYS_ISO_CTRL)?;
        io.write16(R_AX_SYS_ISO_CTRL, (iso | eb2core) & !b15)?;
        io.delay_us(1000);
        let iso = io.read16(R_AX_SYS_ISO_CTRL)?;
        io.write16(R_AX_SYS_ISO_CTRL, iso & !b14)?;
        let pmc = io.read8(R_AX_PMC_DBG_CTRL2)?;
        io.write8(R_AX_PMC_DBG_CTRL2, pmc & !wrmsk)?;
    }
    Ok(())
}

/// Dumps `dump_size` bytes from DDV physical eFuse starting at `dump_addr`
/// (`rtw89_dump_physical_efuse_map_ddv`).
pub fn dump_physical_efuse_ddv<M: Rtw89Mmio + ?Sized>(
    io: &M,
    dump_addr: u32,
    dump_size: usize,
) -> Result<Vec<u8>> {
    set_efuse_pwr_cut_ddv(io, true)?;

    let res = (|| -> Result<Vec<u8>> {
        let mut map = vec![0xFFu8; dump_size];
        for (idx, slot) in map.iter_mut().enumerate() {
            let addr = dump_addr.saturating_add(idx as u32);
            let cmd = ((addr << B_AX_EF_ADDR_SHIFT) & B_AX_EF_ADDR_MASK) & !B_AX_EF_RDY;
            io.write32(R_AX_EFUSE_CTRL, cmd)?;

            let mut ready_val = None;
            for attempt in 0..2000u32 {
                let ctl = io.read32(R_AX_EFUSE_CTRL)?;
                if (ctl & B_AX_EF_RDY) != 0 {
                    ready_val = Some((ctl & 0xFF) as u8);
                    break;
                }
                if attempt >= 4 {
                    io.delay_us(5);
                }
            }

            let Some(byte) = ready_val else {
                return Err(PcieRadioError::Transport(format!(
                    "RTL8852CE eFuse read timeout at physical address 0x{addr:04X}"
                )));
            };
            *slot = byte;
        }
        Ok(map)
    })();

    let _ = set_efuse_pwr_cut_ddv(io, false);
    res
}

/// Parses a compressed RTL8852C physical eFuse dump into the 2048-byte logical eFuse map
/// (`rtw89_dump_logical_efuse_map` in upstream `efuse.c`).
pub fn parse_logical_efuse_map_8852c(phy_map: &[u8]) -> Result<Vec<u8>> {
    let physical_size = phy_map.len();
    let sec_ctrl = RTW8852C_SEC_CTRL_EFUSE_SIZE;
    let mut log_map = vec![0xFFu8; RTW8852C_LOGICAL_EFUSE_SIZE];

    if physical_size <= sec_ctrl * 2 {
        return Ok(log_map);
    }

    let limit = physical_size - sec_ctrl;
    let mut phy_idx = sec_ctrl;

    while phy_idx + 1 < limit {
        let hdr1 = phy_map[phy_idx];
        let hdr2 = phy_map[phy_idx + 1];
        if hdr1 == 0xFF || hdr2 == 0xFF {
            break;
        }

        let blk_idx = usize::from(((hdr2 & 0xF0) >> 4) | ((hdr1 & 0x0F) << 4));
        let word_en = hdr2 & 0x0F;
        phy_idx += 2;

        for word in 0..4usize {
            if (word_en & (1u8 << word)) != 0 {
                continue;
            }
            let log_idx = (blk_idx << 3) + (word << 1);
            if phy_idx + 1 >= limit || log_idx + 1 >= RTW8852C_LOGICAL_EFUSE_SIZE {
                return Err(PcieRadioError::Descriptor(format!(
                    "RTL8852CE eFuse logical map overflow (phy_idx=0x{phy_idx:X}, log_idx=0x{log_idx:X})"
                )));
            }
            log_map[log_idx] = phy_map[phy_idx];
            log_map[log_idx + 1] = phy_map[phy_idx + 1];
            phy_idx += 2;
        }
    }

    Ok(log_map)
}

/// Decodes an RTL8852CE 2048-byte logical eFuse map into [`Rtl8852cEfuse`]
/// (`rtw8852c_read_efuse` in upstream `rtw8852c.c`).
#[must_use]
pub fn parse_efuse_8852c(log_map: &[u8], autoload_ok: bool) -> Rtl8852cEfuse {
    let mut efuse = Rtl8852cEfuse::default();
    if log_map.len() < OFF_PCIE_MAC_ADDR + 6 {
        return efuse;
    }

    let mut raw_mac = [0u8; 6];
    raw_mac.copy_from_slice(&log_map[OFF_PCIE_MAC_ADDR..OFF_PCIE_MAC_ADDR + 6]);
    let mac_valid = is_valid_unicast_mac(&raw_mac);
    if mac_valid {
        efuse.mac_addr = raw_mac;
    }

    let rfe = log_map[OFF_RFE_TYPE];
    if rfe != 0xFF {
        efuse.rfe_type = rfe;
    }

    let xtal = log_map[OFF_XTAL_K];
    if xtal != 0xFF {
        efuse.xtal_k = xtal & 0x7F;
    }

    let th_a = log_map[OFF_PATH_A_THERM];
    if th_a != 0xFF {
        efuse.thermal_a = th_a;
    }
    let th_b = log_map[OFF_PATH_B_THERM];
    if th_b != 0xFF {
        efuse.thermal_b = th_b;
    }

    let cc = [log_map[OFF_COUNTRY_CODE], log_map[OFF_COUNTRY_CODE + 1]];
    if cc[0].is_ascii_alphanumeric() && cc[1].is_ascii_alphanumeric() {
        efuse.country_code = cc;
    }

    let ch_plan = log_map[OFF_CHANNEL_PLAN];
    if ch_plan != 0xFF {
        efuse.channel_plan = ch_plan;
    }

    let board = log_map[OFF_BOARD_COEX_INFO];
    if board != 0xFF {
        efuse.board_type = board;
    }

    // Parse TSSI delta-E offsets (Path A and Path B).
    let tssi_bases = [
        (
            OFF_PATH_A_TSSI_CCK,
            OFF_PATH_A_TSSI_MCS_2G,
            OFF_PATH_A_TSSI_MCS_5G,
            OFF_TSSI_6G_A,
        ),
        (
            OFF_PATH_B_TSSI_CCK,
            OFF_PATH_B_TSSI_MCS_2G,
            OFF_PATH_B_TSSI_MCS_5G,
            OFF_TSSI_6G_B,
        ),
    ];
    for (path, &(cck_off, m2g_off, m5g_off, m6g_off)) in tssi_bases.iter().enumerate() {
        for j in 0..6 {
            efuse.tssi_cck[path][j] = decode_tssi_byte(log_map[cck_off + j]);
        }
        for j in 0..5 {
            efuse.tssi_mcs_2g[path][j] = decode_tssi_byte(log_map[m2g_off + j]);
        }
        for j in 0..14 {
            efuse.tssi_mcs_5g[path][j] = decode_tssi_byte(log_map[m5g_off + j]);
        }
        for j in 0..32 {
            efuse.tssi_mcs_6g[path][j] = decode_tssi_byte(log_map[m6g_off + j]);
        }
    }

    // Parse RX gain offsets (`rtw8852c_efuse_parsing_gain_offset`).
    let gain_fields = [
        (gain_offset_idx::BAND_2G_CCK, OFF_RX_GAIN_2G_CCK),
        (gain_offset_idx::BAND_2G_OFDM, OFF_RX_GAIN_2G_OFDM),
        (gain_offset_idx::BAND_5G_LOW, OFF_RX_GAIN_5G_LOW),
        (gain_offset_idx::BAND_5G_MID, OFF_RX_GAIN_5G_MID),
        (gain_offset_idx::BAND_5G_HIGH, OFF_RX_GAIN_5G_HIGH),
        (gain_offset_idx::BAND_6G_L0, OFF_RX_GAIN_6G_L0),
        (gain_offset_idx::BAND_6G_L1, OFF_RX_GAIN_6G_L0 + 2),
        (gain_offset_idx::BAND_6G_M0, OFF_RX_GAIN_6G_L0 + 4),
        (gain_offset_idx::BAND_6G_M1, OFF_RX_GAIN_6G_L0 + 6),
        (gain_offset_idx::BAND_6G_H0, OFF_RX_GAIN_6G_L0 + 8),
        (gain_offset_idx::BAND_6G_H1, OFF_RX_GAIN_6G_L0 + 10),
        (gain_offset_idx::BAND_6G_UH0, OFF_RX_GAIN_6G_L0 + 12),
        (gain_offset_idx::BAND_6G_UH1, OFF_RX_GAIN_6G_L0 + 14),
    ];
    let mut gain_valid = false;
    for (band_idx, off) in gain_fields {
        let (ok, path_a, path_b) = decode_efuse_gain(log_map[off]);
        gain_valid |= ok;
        efuse.rx_gain_offset[0][band_idx] = path_a;
        efuse.rx_gain_offset[1][band_idx] = path_b;
    }
    efuse.rx_gain_offset_valid = gain_valid;

    efuse.valid = autoload_ok && (mac_valid || rfe != 0xFF || xtal != 0xFF);
    efuse
}

/// Reads and parses the RTL8852CE eFuse via BAR2 MMIO (`R_AX_EFUSE_CTRL`).
///
/// When running under `MockRegProxyTransport` (or if `R_AX_EFUSE_CTRL` is unimplemented /
/// blank in a synthetic mock), safely returns [`Rtl8852cEfuse::default()`] with `valid = false`
/// instead of hanging or failing startup.
pub fn read_efuse_8852c<M: Rtw89Mmio + ?Sized>(io: &M) -> Result<Rtl8852cEfuse> {
    if io.is_mock() {
        tracing::debug!("rtw8852c_efuse: mock transport detected, using safe default eFuse");
        return Ok(Rtl8852cEfuse::default());
    }

    let autoload_reg = io.read16(R_AX_SYS_WL_EFUSE_CTRL)?;
    let autoload_ok = (autoload_reg & B_AX_AUTOLOAD_SUS) != 0;
    if !autoload_ok {
        tracing::warn!(
            autoload_reg = format_args!("0x{autoload_reg:04X}"),
            "rtw8852c_efuse: B_AX_AUTOLOAD_SUS not set; attempting DDV dump anyway"
        );
    }

    let mut last_err = None;
    let mut phy_map = None;
    for retry in 0..3u8 {
        match dump_physical_efuse_ddv(io, 0, RTW8852C_PHYSICAL_EFUSE_SIZE) {
            Ok(map) => {
                phy_map = Some(map);
                break;
            }
            Err(err) => {
                tracing::warn!(retry, %err, "rtw8852c_efuse: DDV physical dump failed");
                last_err = Some(err);
            }
        }
    }

    let Some(phy_map) = phy_map else {
        if !autoload_ok {
            tracing::warn!(
                err = ?last_err,
                "rtw8852c_efuse: falling back to default eFuse (unprogrammed or mock BAR)"
            );
            return Ok(Rtl8852cEfuse::default());
        }
        return Err(last_err.unwrap_or_else(|| {
            PcieRadioError::Transport("RTL8852CE eFuse DDV dump failed".to_string())
        }));
    };

    // Detect completely zeroed mock memory (all 0x00 bytes -> header 0x00, 0x00 repeats).
    if phy_map.iter().all(|&b| b == 0x00) || phy_map.iter().all(|&b| b == 0xFF) {
        tracing::warn!(
            "rtw8852c_efuse: physical eFuse map is blank (all 0x00/0xFF); using safe defaults"
        );
        return Ok(Rtl8852cEfuse::default());
    }

    let log_map = parse_logical_efuse_map_8852c(&phy_map)?;
    let efuse = parse_efuse_8852c(&log_map, autoload_ok);

    tracing::info!(
        valid = efuse.valid,
        mac = format_args!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            efuse.mac_addr[0],
            efuse.mac_addr[1],
            efuse.mac_addr[2],
            efuse.mac_addr[3],
            efuse.mac_addr[4],
            efuse.mac_addr[5]
        ),
        rfe_type = format_args!("0x{:02X}", efuse.rfe_type),
        xtal_k = format_args!("0x{:02X}", efuse.xtal_k),
        thermal_a = efuse.thermal_a,
        thermal_b = efuse.thermal_b,
        country = format_args!(
            "{}{}",
            efuse.country_code[0] as char, efuse.country_code[1] as char
        ),
        shared_ant = efuse.is_shared_antenna(),
        rx_gain_offset_valid = efuse.rx_gain_offset_valid,
        "rtw8852c_efuse: parsed hardware eFuse"
    );

    Ok(efuse)
}

/// Reads the 6-byte PCIe MAC address directly from BE-MAC MMIO (`rtw8922a_read_efuse_mac_addr`,
/// `0x3104..0x3109` on RTL8922AE).
pub fn read_efuse_mac_mmio_be<M: Rtw89Mmio + ?Sized>(io: &M, base_addr: u32) -> Result<[u8; 6]> {
    let mut mac = [0u8; 6];
    for i in 0..3usize {
        let val = io.read16(base_addr + (i as u32) * 2)?;
        mac[i * 2] = (val & 0xFF) as u8;
        mac[i * 2 + 1] = (val >> 8) as u8;
    }
    Ok(mac)
}

/// Dumps `dump_size` bytes from BE-MAC DDV physical eFuse (`rtw89_dump_physical_efuse_map_ddv_be`:
/// 4-byte steps via `R_BE_EFUSE_CTRL = 0x0030` + `R_BE_EFUSE_CTRL_1_V1 = 0x0034`).
pub fn dump_physical_efuse_ddv_be<M: Rtw89Mmio + ?Sized>(
    io: &M,
    dump_addr: u32,
    dump_size: usize,
) -> Result<Vec<u8>> {
    const R_BE_EFUSE_CTRL: u32 = 0x0030;
    const R_BE_EFUSE_CTRL_1_V1: u32 = 0x0034;
    const B_BE_EF_RDY: u32 = 1 << 29;
    const B_BE_EF_ADDR_MASK: u32 = 0x0000_FFFF;

    set_efuse_pwr_cut_ddv(io, true)?;
    let res = (|| -> Result<Vec<u8>> {
        let mut map = vec![0xFFu8; dump_size];
        let mut offset = 0usize;
        while offset + 4 <= dump_size {
            let addr = dump_addr.saturating_add(offset as u32);
            let cmd = (addr & B_BE_EF_ADDR_MASK) & !B_BE_EF_RDY;
            io.write32(R_BE_EFUSE_CTRL, cmd)?;
            let mut ready = false;
            for attempt in 0..2000u32 {
                if (io.read32(R_BE_EFUSE_CTRL)? & B_BE_EF_RDY) != 0 {
                    ready = true;
                    break;
                }
                if attempt >= 4 {
                    io.delay_us(5);
                }
            }
            if !ready {
                return Err(PcieRadioError::Transport(format!(
                    "RTL8922AE BE eFuse read timeout at 0x{addr:04X}"
                )));
            }
            let word = io.read32(R_BE_EFUSE_CTRL_1_V1)?;
            map[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
            offset += 4;
        }
        Ok(map)
    })();
    let _ = set_efuse_pwr_cut_ddv(io, false);
    res
}

/// Decodes a logical eFuse map using a table-driven [`ChipProfile`] (`RTL8852CE`, `RTL8852BE`,
/// or `RTL8922AE`).
///
/// For `RTL8852CE`, delegates directly to [`parse_efuse_8852c`] so its proven hardware path is
/// completely unchanged.
#[must_use]
pub fn parse_efuse_for_profile(
    profile: &ChipProfile,
    log_map: &[u8],
    autoload_ok: bool,
) -> Rtl8852cEfuse {
    if profile.chipset == PcieChipset::Rtl8852ce {
        return parse_efuse_8852c(log_map, autoload_ok);
    }

    let ep = &profile.efuse;
    let mut efuse = Rtl8852cEfuse {
        mac_addr: ep.fallback_mac,
        ..Rtl8852cEfuse::default()
    };

    let mut mac_valid = false;
    if ep.pcie_mac_mmio_reg.is_none() && log_map.len() >= ep.mac_addr_off + 6 {
        let mut raw_mac = [0u8; 6];
        raw_mac.copy_from_slice(&log_map[ep.mac_addr_off..ep.mac_addr_off + 6]);
        if is_valid_unicast_mac(&raw_mac) {
            efuse.mac_addr = raw_mac;
            mac_valid = true;
        }
    }

    let get = |off: usize| -> u8 { log_map.get(off).copied().unwrap_or(0xFF) };
    let rfe = get(ep.rfe_type_off);
    if rfe != 0xFF {
        efuse.rfe_type = rfe;
    }
    let xtal = get(ep.xtal_k_off);
    if xtal != 0xFF {
        efuse.xtal_k = xtal & 0x7F;
    }
    let th_a = get(ep.therm_a_off);
    if th_a != 0xFF {
        efuse.thermal_a = th_a;
    }
    let th_b = get(ep.therm_a_off + 1);
    if th_b != 0xFF {
        efuse.thermal_b = th_b;
    }
    let cc = [get(ep.country_code_off), get(ep.country_code_off + 1)];
    if cc[0].is_ascii_alphanumeric() && cc[1].is_ascii_alphanumeric() {
        efuse.country_code = cc;
    }
    let ch_plan = get(ep.channel_plan_off);
    if ch_plan != 0xFF {
        efuse.channel_plan = ch_plan;
    }

    // RTL8852BE shares AX-MAC 2.4/5 GHz TSSI & RX gain offsets (no 6 GHz section).
    if profile.chipset == PcieChipset::Rtl8852be && log_map.len() > OFF_RX_GAIN_5G_HIGH {
        let board = get(OFF_BOARD_COEX_INFO);
        if board != 0xFF {
            efuse.board_type = board;
        }
        for (path, &(cck_off, m2g_off, m5g_off)) in [
            (
                OFF_PATH_A_TSSI_CCK,
                OFF_PATH_A_TSSI_MCS_2G,
                OFF_PATH_A_TSSI_MCS_5G,
            ),
            (
                OFF_PATH_B_TSSI_CCK,
                OFF_PATH_B_TSSI_MCS_2G,
                OFF_PATH_B_TSSI_MCS_5G,
            ),
        ]
        .iter()
        .enumerate()
        {
            for j in 0..6 {
                efuse.tssi_cck[path][j] = decode_tssi_byte(log_map[cck_off + j]);
            }
            for j in 0..5 {
                efuse.tssi_mcs_2g[path][j] = decode_tssi_byte(log_map[m2g_off + j]);
            }
            for j in 0..14 {
                efuse.tssi_mcs_5g[path][j] = decode_tssi_byte(log_map[m5g_off + j]);
            }
        }
        let mut gain_valid = false;
        for (band_idx, off) in [
            (gain_offset_idx::BAND_2G_CCK, OFF_RX_GAIN_2G_CCK),
            (gain_offset_idx::BAND_2G_OFDM, OFF_RX_GAIN_2G_OFDM),
            (gain_offset_idx::BAND_5G_LOW, OFF_RX_GAIN_5G_LOW),
            (gain_offset_idx::BAND_5G_MID, OFF_RX_GAIN_5G_MID),
            (gain_offset_idx::BAND_5G_HIGH, OFF_RX_GAIN_5G_HIGH),
        ] {
            let (ok, pa, pb) = decode_efuse_gain(log_map[off]);
            gain_valid |= ok;
            efuse.rx_gain_offset[0][band_idx] = pa;
            efuse.rx_gain_offset[1][band_idx] = pb;
        }
        efuse.rx_gain_offset_valid = gain_valid;
    }

    efuse.valid = autoload_ok && (mac_valid || rfe != 0xFF || xtal != 0xFF);
    efuse
}

/// Reads and parses hardware eFuse for any supported [`PcieChipset`].
///
/// - `RTL8852CE`: runs the proven [`read_efuse_8852c`] implementation directly.
/// - `RTL8852BE`: reads DDV eFuse (`0x0030`) and parses the AX 8852B logical map.
/// - `RTL8922AE`: reads the PCIe MAC directly from MMIO `0x3104..0x3109` and dumps BE eFuse.
pub fn read_efuse_for_chip<M: Rtw89Mmio + ?Sized>(
    io: &M,
    chipset: PcieChipset,
) -> Result<Rtl8852cEfuse> {
    if chipset == PcieChipset::Rtl8852ce {
        return read_efuse_8852c(io);
    }
    let profile = chip_profile(chipset);
    let fallback = Rtl8852cEfuse {
        mac_addr: profile.efuse.fallback_mac,
        ..Rtl8852cEfuse::default()
    };
    if io.is_mock() {
        tracing::debug!(%chipset, "rtw89_efuse: mock transport detected, using chip fallback eFuse");
        return Ok(fallback);
    }

    let autoload_reg = io.read16(profile.efuse.sys_wl_efuse_ctrl)?;
    let autoload_ok = (autoload_reg & profile.efuse.autoload_ok_bit) != 0;

    match profile.mac_gen {
        MacGen::AxV0 => {
            let Ok(phy_map) = dump_physical_efuse_ddv(io, 0, profile.efuse.physical_size) else {
                return Ok(fallback);
            };
            if phy_map.iter().all(|&b| b == 0x00) || phy_map.iter().all(|&b| b == 0xFF) {
                return Ok(fallback);
            }
            let log_map = parse_logical_efuse_map_8852c(&phy_map)?;
            Ok(parse_efuse_for_profile(profile, &log_map, autoload_ok))
        }
        MacGen::Be => {
            // BE physical OTP (`0x1300` bytes) uses BE-specific packed RF/MAC blocks rather than
            // raw logical offsets; never feed physical bytes directly into logical-offset parsing.
            // Use verified hardware PCIe MAC directly from MMIO (`R_BE_PCIE_EFUSE_MAC_ADDR = 0x3104`)
            // combined with safe BE bringup defaults until full BE RF-block logical decoding is wired.
            let mut efuse = fallback;
            if let Some(mac_reg) = profile.efuse.pcie_mac_mmio_reg
                && let Ok(mmio_mac) = read_efuse_mac_mmio_be(io, mac_reg)
                && is_valid_unicast_mac(&mmio_mac)
            {
                efuse.mac_addr = mmio_mac;
                efuse.valid = autoload_ok;
            }
            Ok(efuse)
        }
        MacGen::AxV1 => read_efuse_8852c(io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes a single 2-byte word at `logical_offset` (must be even) into a physical eFuse stream.
    fn push_efuse_word(phy: &mut Vec<u8>, logical_offset: usize, lo: u8, hi: u8) {
        assert_eq!(logical_offset % 2, 0);
        let blk_idx = logical_offset >> 3;
        let word = (logical_offset >> 1) & 0x3;
        let hdr1 = ((blk_idx >> 4) & 0x0F) as u8;
        let hdr2 = (((blk_idx & 0x0F) << 4) as u8) | (!(1u8 << word) & 0x0F);
        phy.push(hdr1);
        phy.push(hdr2);
        phy.push(lo);
        phy.push(hi);
    }

    #[test]
    fn logical_efuse_parser_decodes_real_pcie_mac_and_rf_fields() {
        let mut phy = vec![0x00u8; RTW8852C_SEC_CTRL_EFUSE_SIZE];
        // Write MAC BC:C7:46:A3:19:30 at logical 0x400..0x406.
        push_efuse_word(&mut phy, 0x400, 0xBC, 0xC7);
        push_efuse_word(&mut phy, 0x402, 0x46, 0xA3);
        push_efuse_word(&mut phy, 0x404, 0x19, 0x30);
        // Write channel_plan=0x7F, xtal_k=0x52 at 0x2B8..0x2BA.
        push_efuse_word(&mut phy, 0x2B8, 0x7F, 0x52);
        // Write rfe_type=0x05, country_code[0]='U' at 0x2CA..0x2CC, country_code[1]='S' at 0x2CC..0x2CE.
        push_efuse_word(&mut phy, 0x2CA, 0x05, b'U');
        push_efuse_word(&mut phy, 0x2CC, b'S', 0xFF);
        // Write thermal_a=0x24, thermal_b=0x26 at 0x2D0..0x2D2.
        push_efuse_word(&mut phy, 0x2D0, 0x24, 0x26);
        // Write rx_gain_5g_high = 0xE2 (Path A = -2, Path B = +2) at 0x2DC.
        push_efuse_word(&mut phy, 0x2DC, 0xE2, 0xFF);
        // Terminate with 0xFF, 0xFF and pad to physical size.
        phy.resize(RTW8852C_PHYSICAL_EFUSE_SIZE, 0xFF);

        let log_map = parse_logical_efuse_map_8852c(&phy).expect("logical parse");
        let efuse = parse_efuse_8852c(&log_map, true);

        assert!(efuse.valid);
        assert_eq!(efuse.mac_addr, [0xBC, 0xC7, 0x46, 0xA3, 0x19, 0x30]);
        assert!(efuse.is_valid_unicast_mac());
        assert_eq!(efuse.rfe_type, 0x05);
        assert!(efuse.is_shared_antenna());
        assert_eq!(efuse.xtal_k, 0x52);
        assert_eq!(efuse.thermal_a, 0x24);
        assert_eq!(efuse.thermal_b, 0x26);
        assert_eq!(efuse.country_code, *b"US");
        assert!(efuse.rx_gain_offset_valid);
        assert_eq!(efuse.rx_gain_offset[0][gain_offset_idx::BAND_5G_HIGH], -2);
        assert_eq!(efuse.rx_gain_offset[1][gain_offset_idx::BAND_5G_HIGH], 2);
    }

    #[test]
    fn blank_efuse_falls_back_to_safe_defaults() {
        let log_map = vec![0xFFu8; RTW8852C_LOGICAL_EFUSE_SIZE];
        let efuse = parse_efuse_8852c(&log_map, false);
        assert!(!efuse.valid);
        assert_eq!(efuse.mac_addr, DEFAULT_FALLBACK_MAC);
        assert_eq!(efuse.rfe_type, DEFAULT_FALLBACK_RFE_TYPE);
        assert_eq!(efuse.thermal_a, DEFAULT_FALLBACK_THERMAL);
        assert_eq!(efuse.thermal_b, DEFAULT_FALLBACK_THERMAL);
    }
}
