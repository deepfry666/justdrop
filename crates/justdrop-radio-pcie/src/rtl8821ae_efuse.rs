//! Strictly read-only Realtek RTL8821AE (`10EC:8821`) hardware probe and eFuse reader.
//!
//! Designed for Phase 1 hardware bring-up over UMDF 2 `driver/regproxy` with **zero DMA
//! allocations** and a compile-time/runtime guarantee that eFuse programming is never invoked:
//! every write to [`REG_EFUSE_CTRL`] explicitly masks off [`EFUSE_CTRL_VALID`] (bit 31 = `0`),
//! and [`REG_EFUSE_ACCESS`] is always restored to [`EFUSE_ACCESS_OFF`] on exit.

use crate::abi::RegProxyBatchOp;
use crate::error::{PcieRadioError, Result};
use crate::regproxy::RegProxyTransport;
use crate::rtl8821ae_regs::{
    EFUSE_ACCESS_OFF, EFUSE_ACCESS_ON, EFUSE_CTRL_ADDR_MASK, EFUSE_CTRL_ADDR_SHIFT,
    EFUSE_CTRL_DATA_MASK, EFUSE_CTRL_VALID, EFUSE_LOGICAL_MAP_LEN, EFUSE_MAX_PHYSICAL_LEN,
    EFUSE_OFF_CHANNEL_PLAN, EFUSE_OFF_CRYSTAL_CAP, EFUSE_OFF_LNA_TYPE_2G, EFUSE_OFF_LNA_TYPE_5G,
    EFUSE_OFF_PA_TYPE, EFUSE_OFF_PCI_DID, EFUSE_OFF_PCI_MAC_ADDR, EFUSE_OFF_PCI_SMID,
    EFUSE_OFF_PCI_SVID, EFUSE_OFF_PCI_VID, EFUSE_OFF_RF_BOARD_OPT, EFUSE_OFF_RF_BT_OPT,
    EFUSE_OFF_RFE_OPTION, EFUSE_OFF_THERMAL_METER, EFUSE_OFF_TX_BBSWING_2G,
    EFUSE_OFF_TX_BBSWING_5G, EFUSE_OFF_TX_PWR_2G_BW20_OFDM_DIFF, EFUSE_OFF_TX_PWR_2G_CCK,
    EFUSE_OFF_TX_PWR_2G_HT40, EFUSE_OFF_TX_PWR_5G_BW20_OFDM_DIFF,
    EFUSE_OFF_TX_PWR_5G_BW80_BW160_DIFF, EFUSE_OFF_TX_PWR_5G_HT40, R21A_DEFAULT_TX_PWR_INDEX,
    R21A_MAX_TX_PWR_INDEX, REG_CR, REG_EFUSE_ACCESS, REG_EFUSE_CTRL, REG_HIMR0, REG_HIMR1,
    REG_HISR0, REG_HISR1, REG_MACID0, REG_PCIE_CTRL_REG, REG_SYS_CFG, REG_SYS_CLKR,
    REG_SYS_FUNC_EN, SYS_CFG_BT_FUNC, SYS_CFG_CHIP_VER_MASK, SYS_CFG_CHIP_VER_SHIFT,
    SYS_CFG_VENDOR_UMC, SYS_CLKR_ANA8M, SYS_CLKR_LOADER_EN, SYS_FUNC_EN_ELDR,
};
use crate::rtw89_pci::compute_8852c_channel_config;
use justdrop_radio_proto::ChannelBandwidth;
use serde::Serialize;
use std::thread;
use std::time::Duration;

/// Maximum polling iterations when reading a single physical eFuse byte.
const EFUSE_READ_POLL_LIMIT: usize = 200;

/// Parsed Path A 2.4 GHz and 5 GHz TX power calibration tables from RTL8821AE logical eFuse
/// (`struct r12a_rom` in FreeBSD `sys/dev/rtwn/rtl8812a/r12a_rom_image.h` and `r12a_rom.c`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rtl8821aeTxPowerCal {
    /// Path A 2.4 GHz CCK base TX power indices (`0x0010..=0x0015`, 6 channel groups).
    pub cck_txpwr: [u8; 6],
    /// Path A 2.4 GHz HT40 base TX power indices (`0x0016..=0x001A`, 5 channel groups).
    pub ht40_txpwr_2g: [u8; 5],
    /// Path A 2.4 GHz 1SS BW20 power differential relative to HT40 (`0x001B[7:4]`, signed 4-bit).
    pub bw20_diff_2g: i8,
    /// Path A 2.4 GHz 1SS OFDM power differential relative to HT40 (`0x001B[3:0]`, signed 4-bit).
    pub ofdm_diff_2g: i8,
    /// Path A 5 GHz HT40 base TX power indices (`0x0022..=0x002F`, 14 channel groups).
    pub ht40_txpwr_5g: [u8; 14],
    /// Path A 5 GHz 1SS BW20 power differential relative to HT40 (`0x0030[7:4]`, signed 4-bit).
    pub bw20_diff_5g: i8,
    /// Path A 5 GHz 1SS OFDM power differential relative to HT40 (`0x0030[3:0]`, signed 4-bit).
    pub ofdm_diff_5g: i8,
    /// Path A 5 GHz 1SS VHT80 power differential relative to HT40 (`0x0036[7:4]`, signed 4-bit).
    pub bw80_diff_5g: i8,
    /// Path A 5 GHz 1SS VHT160 power differential relative to HT40 (`0x0036[3:0]`, signed 4-bit).
    pub bw160_diff_5g: i8,
    /// 2.4 GHz baseband TX swing selector (`0x00C6`, `0` when unprogrammed `0xFF`).
    pub tx_bbswing_2g: u8,
    /// 5 GHz baseband TX swing selector (`0x00C7`, `0` when unprogrammed `0xFF`).
    pub tx_bbswing_5g: u8,
    /// Regulatory domain index decoded from `rf_board_opt` (`0x00C1[2:0]`).
    pub regulatory: u8,
}

impl Default for Rtl8821aeTxPowerCal {
    fn default() -> Self {
        Self {
            cck_txpwr: [R21A_DEFAULT_TX_PWR_INDEX; 6],
            ht40_txpwr_2g: [R21A_DEFAULT_TX_PWR_INDEX; 5],
            bw20_diff_2g: 0,
            ofdm_diff_2g: 0,
            ht40_txpwr_5g: [R21A_DEFAULT_TX_PWR_INDEX; 14],
            bw20_diff_5g: 0,
            ofdm_diff_5g: 0,
            bw80_diff_5g: 0,
            bw160_diff_5g: 0,
            tx_bbswing_2g: 0,
            tx_bbswing_5g: 0,
            regulatory: 0,
        }
    }
}

/// Resolved per-rate-class Path A TXAGC power indices (`0..=63`) for one channel and bandwidth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtl8821aeChannelTxPower {
    /// Center channel used for power-group lookup.
    pub center_channel: u16,
    /// Power group index within the 2.4 GHz (`0..=4`) or 5 GHz (`0..=13`) table.
    pub group: u8,
    /// `true` when operating in the 5 GHz band (`center_channel > 14`).
    pub is_5ghz: bool,
    /// CCK 1/2/5.5/11 Mbps TXAGC index (2.4 GHz only; `0` on 5 GHz).
    pub cck: u8,
    /// Legacy OFDM 6..54 Mbps TXAGC index.
    pub ofdm: u8,
    /// 802.11n HT 1SS MCS0..7 TXAGC index.
    pub ht_mcs: u8,
    /// 802.11ac VHT 1SS MCS0..9 TXAGC index.
    pub vht_1ss: u8,
    /// Baseband TX swing register value (`0x200`, `0x16A`, `0x101`, or `0x0B6`) for Path A.
    pub bb_swing_a: u16,
    /// Baseband TX swing register value (`0x200`, `0x16A`, `0x101`, or `0x0B6`) for Path B.
    pub bb_swing_b: u16,
}

/// Sign-extends a 4-bit two's-complement nibble (`0x0..=0xF`) into `i8` (`-8..=+7`),
/// matching FreeBSD `RTWN_SIGN4TO8` (`r92c_rom_defs.h`).
#[inline]
pub const fn sign4_to_i8(nibble: u8) -> i8 {
    let n = nibble & 0x0F;
    if (n & 0x08) != 0 {
        (n | 0xF0) as i8
    } else {
        n as i8
    }
}

/// Decodes a 2-bit BB TX swing selector (`0..=3`) for `path` (`0` = Path A, `1` = Path B) into the
/// 11-bit `REG_BB_TX_SCALE_*[31:21]` scale factor (`r12a_chan.c:r12a_set_band`).
#[inline]
pub const fn decode_bb_swing_scale(swing_byte: u8, path: u8) -> u16 {
    match (swing_byte >> (path * 2)) & 0x03 {
        1 => 0x16A, // -3 dB
        2 => 0x101, // -6 dB
        3 => 0x0B6, // -9 dB
        _ => 0x200, //  0 dB
    }
}

/// Maps a 2.4 GHz center channel (`1..=14`) to its 5-entry HT40/OFDM power group (`0..=4`),
/// matching FreeBSD `r12a_chan.c:r12a_get_power_group`.
#[inline]
pub const fn power_group_2g(center_channel: u16) -> usize {
    match center_channel {
        0..=2 => 0,
        3..=5 => 1,
        6..=8 => 2,
        9..=11 => 3,
        _ => 4,
    }
}

/// Maps a 2.4 GHz center channel (`1..=14`) to its 6-entry CCK power group (`0..=5`).
#[inline]
pub const fn cck_power_group_2g(center_channel: u16) -> usize {
    match center_channel {
        0..=2 => 0,
        3..=5 => 1,
        6..=8 => 2,
        9..=11 => 3,
        12..=13 => 4,
        _ => 5,
    }
}

/// Maps a 5 GHz center channel (`36..=177`) to its 14-entry HT40/VHT power group (`0..=13`),
/// matching FreeBSD `r12a_chan.c:r12a_get_power_group`.
#[inline]
pub const fn power_group_5g(center_channel: u16) -> usize {
    match center_channel {
        0..=42 => 0,
        43..=48 => 1,
        49..=58 => 2,
        59..=64 => 3,
        65..=106 => 4,
        107..=114 => 5,
        115..=122 => 6,
        123..=130 => 7,
        131..=138 => 8,
        139..=144 => 9,
        145..=155 => 10,
        156..=161 => 11,
        162..=171 => 12,
        _ => 13,
    }
}

#[inline]
fn clamp_tx_pwr(base: u8, diff: i8) -> u8 {
    (i16::from(base) + i16::from(diff)).clamp(0, i16::from(R21A_MAX_TX_PWR_INDEX)) as u8
}

#[inline]
fn decode_diff_pair(raw: u8) -> (i8, i8) {
    if raw == 0xFF {
        (0, 0)
    } else {
        (sign4_to_i8(raw >> 4), sign4_to_i8(raw & 0x0F))
    }
}

/// Parses Path A 2.4 GHz / 5 GHz TX power calibration tables from a decoded 512-byte logical
/// eFuse map (`r12a_rom.c:r12a_parse_rom_common`), falling back to [`R21A_DEFAULT_TX_PWR_INDEX`]
/// (`0x28`) and `0` diffs whenever an eFuse byte is unprogrammed (`0xFF`).
pub fn parse_tx_power_cal(map: &[u8; EFUSE_LOGICAL_MAP_LEN]) -> Rtl8821aeTxPowerCal {
    let rom_or_default = |b: u8, def: u8| if b == 0xFF { def } else { b };

    let mut cck_txpwr = [R21A_DEFAULT_TX_PWR_INDEX; 6];
    for (idx, dst) in cck_txpwr.iter_mut().enumerate() {
        *dst = rom_or_default(
            map[EFUSE_OFF_TX_PWR_2G_CCK + idx],
            R21A_DEFAULT_TX_PWR_INDEX,
        );
    }

    let mut ht40_txpwr_2g = [R21A_DEFAULT_TX_PWR_INDEX; 5];
    for (idx, dst) in ht40_txpwr_2g.iter_mut().enumerate() {
        *dst = rom_or_default(
            map[EFUSE_OFF_TX_PWR_2G_HT40 + idx],
            R21A_DEFAULT_TX_PWR_INDEX,
        );
    }

    let (bw20_diff_2g, ofdm_diff_2g) = decode_diff_pair(map[EFUSE_OFF_TX_PWR_2G_BW20_OFDM_DIFF]);

    let mut ht40_txpwr_5g = [R21A_DEFAULT_TX_PWR_INDEX; 14];
    for (idx, dst) in ht40_txpwr_5g.iter_mut().enumerate() {
        *dst = rom_or_default(
            map[EFUSE_OFF_TX_PWR_5G_HT40 + idx],
            R21A_DEFAULT_TX_PWR_INDEX,
        );
    }

    let (bw20_diff_5g, ofdm_diff_5g) = decode_diff_pair(map[EFUSE_OFF_TX_PWR_5G_BW20_OFDM_DIFF]);
    let (bw80_diff_5g, bw160_diff_5g) = decode_diff_pair(map[EFUSE_OFF_TX_PWR_5G_BW80_BW160_DIFF]);

    let tx_bbswing_2g = rom_or_default(map[EFUSE_OFF_TX_BBSWING_2G], 0);
    let tx_bbswing_5g = rom_or_default(map[EFUSE_OFF_TX_BBSWING_5G], 0);
    let rf_board_opt = map[EFUSE_OFF_RF_BOARD_OPT];
    let regulatory = if rf_board_opt == 0xFF {
        0
    } else {
        rf_board_opt & 0x07
    };

    Rtl8821aeTxPowerCal {
        cck_txpwr,
        ht40_txpwr_2g,
        bw20_diff_2g,
        ofdm_diff_2g,
        ht40_txpwr_5g,
        bw20_diff_5g,
        ofdm_diff_5g,
        bw80_diff_5g,
        bw160_diff_5g,
        tx_bbswing_2g,
        tx_bbswing_5g,
        regulatory,
    }
}

impl Rtl8821aeTxPowerCal {
    /// Computes clamped (`0..=63`) Path A per-rate TXAGC indices for `channel` and `bw`,
    /// matching FreeBSD `r12a_chan.c:r12a_get_txpower`.
    pub fn txpower_for_channel(
        &self,
        channel: u16,
        bw: ChannelBandwidth,
    ) -> Rtl8821aeChannelTxPower {
        let center_channel = compute_8852c_channel_config(channel, bw)
            .map(|c| c.center_ch)
            .unwrap_or(channel);
        let is_5ghz = center_channel > 14;

        if !is_5ghz {
            let cck_grp = cck_power_group_2g(center_channel);
            let ht_grp = power_group_2g(center_channel);
            let base = self.ht40_txpwr_2g[ht_grp];
            let cck = clamp_tx_pwr(self.cck_txpwr[cck_grp], 0);
            let ofdm = clamp_tx_pwr(base, self.ofdm_diff_2g);
            let bw_diff = match bw {
                ChannelBandwidth::Mhz20 => self.bw20_diff_2g,
                ChannelBandwidth::Mhz40 | ChannelBandwidth::Mhz80 => 0,
            };
            let ht_mcs = clamp_tx_pwr(base, bw_diff);
            Rtl8821aeChannelTxPower {
                center_channel,
                group: ht_grp as u8,
                is_5ghz: false,
                cck,
                ofdm,
                ht_mcs,
                vht_1ss: ht_mcs,
                bb_swing_a: decode_bb_swing_scale(self.tx_bbswing_2g, 0),
                bb_swing_b: decode_bb_swing_scale(self.tx_bbswing_2g, 1),
            }
        } else {
            let grp = power_group_5g(center_channel);
            let base = self.ht40_txpwr_5g[grp];
            let ofdm = clamp_tx_pwr(base, self.ofdm_diff_5g);
            let bw_diff = match bw {
                ChannelBandwidth::Mhz20 => self.bw20_diff_5g,
                ChannelBandwidth::Mhz40 => 0,
                ChannelBandwidth::Mhz80 => self.bw80_diff_5g,
            };
            let ht_vht = clamp_tx_pwr(base, bw_diff);
            Rtl8821aeChannelTxPower {
                center_channel,
                group: grp as u8,
                is_5ghz: true,
                cck: 0,
                ofdm,
                ht_mcs: ht_vht,
                vht_1ss: ht_vht,
                bb_swing_a: decode_bb_swing_scale(self.tx_bbswing_5g, 0),
                bb_swing_b: decode_bb_swing_scale(self.tx_bbswing_5g, 1),
            }
        }
    }
}

/// Parsed read-only RTL8821AE logical eFuse summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rtl8821aeEfuse {
    /// Permanent 6-byte hardware MAC address decoded from logical offset `0x00D0`, if valid.
    pub mac_address: Option<[u8; 6]>,
    /// Formatted `XX:XX:XX:XX:XX:XX` representation of [`Self::mac_address`].
    pub mac_address_display: Option<String>,
    /// PCI Vendor ID stored at logical offset `0x00D6`.
    pub pci_vid: u16,
    /// PCI Device ID stored at logical offset `0x00D8`.
    pub pci_did: u16,
    /// PCI Subsystem Vendor ID stored at logical offset `0x00DA`.
    pub pci_svid: u16,
    /// PCI Subsystem Device ID stored at logical offset `0x00DC`.
    pub pci_smid: u16,
    /// Regulatory channel plan byte (`0x00B8`).
    pub channel_plan: u8,
    /// Crystal calibration value (`0x00B9`, default `0x20` when unprogrammed `0xFF`).
    pub crystal_cap: u8,
    /// Thermal meter reference (`0x00BA`).
    pub thermal_meter: u8,
    /// External PA type byte (`0x00BC`).
    pub pa_type: u8,
    /// External 2.4 GHz LNA type byte (`0x00BD`).
    pub lna_type_2g: u8,
    /// External 5 GHz LNA type byte (`0x00BF`).
    pub lna_type_5g: u8,
    /// RF board and regulatory option byte (`0x00C1`).
    pub rf_board_opt: u8,
    /// BT coexistence option byte (`0x00C3`, bit 0 = single-antenna shared BT).
    pub rf_bt_opt: u8,
    /// RF front-end option byte (`0x00CA`).
    pub rfe_option: u8,
    /// Decoded Path A 2.4 GHz / 5 GHz per-channel TX power calibration tables.
    pub tx_power: Rtl8821aeTxPowerCal,
    /// Number of physical eFuse bytes consumed before hitting the `0xFF` end marker.
    pub physical_bytes_read: usize,
}

/// Complete zero-DMA, read-only RTL8821AE hardware probe snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rtl8821aeHardwareProbe {
    /// Windows device interface path (or mock identifier).
    pub device_path: String,
    /// PCI Vendor ID reported by `regproxy`.
    pub vendor_id: u16,
    /// PCI Device ID reported by `regproxy`.
    pub device_id: u16,
    /// PCI Subsystem Vendor ID reported by `regproxy`.
    pub subsystem_vendor_id: u16,
    /// PCI Subsystem Device ID reported by `regproxy`.
    pub subsystem_device_id: u16,
    /// PCI Revision ID reported by `regproxy`.
    pub revision_id: u8,
    /// Primary mapped BAR index.
    pub bar_index: u8,
    /// Primary mapped BAR aperture length in bytes.
    pub bar_length: u64,
    /// Raw `REG_SYS_CFG` (`0x00F0`) value.
    pub sys_cfg: u32,
    /// Decoded chip cut revision nibble (`(sys_cfg >> 12) & 0xF`).
    pub chip_cut: u8,
    /// `true` if `SYS_CFG_VENDOR_UMC` is set (UMC foundry); `false` for TSMC.
    pub vendor_umc: bool,
    /// `true` if `SYS_CFG_BT_FUNC` strap indicates a BT-combo die.
    pub bt_combo: bool,
    /// Raw `REG_SYS_FUNC_EN` (`0x0002`) snapshot.
    pub sys_func_en: u16,
    /// Raw `REG_CR` (`0x0100`) snapshot.
    pub cr: u16,
    /// Raw `REG_PCIE_CTRL_REG` (`0x0300`) snapshot.
    pub pcie_ctrl: u32,
    /// Raw `REG_HIMR0` / `REG_HISR0` / `REG_HIMR1` / `REG_HISR1` snapshot.
    pub irq_regs: [u32; 4],
    /// Currently latched `REG_MACID0` (`0x0610..0x0615`) bytes, if valid unicast.
    pub macid0_register: Option<String>,
    /// Decoded logical eFuse fields.
    pub efuse: Rtl8821aeEfuse,
}

/// Returns `true` if `mac` is a plausible non-zero, non-broadcast, unicast IEEE MAC address.
pub fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    let all_zero = mac == [0u8; 6];
    let all_ff = mac == [0xFFu8; 6];
    let multicast = (mac[0] & 0x01) != 0;
    !all_zero && !all_ff && !multicast
}

/// Formats a 6-byte MAC address as uppercase colon-delimited hex (`AA:BB:CC:DD:EE:FF`).
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Builds the read-only `REG_EFUSE_CTRL` value for reading physical byte `phys_addr`.
///
/// Always forces bit 31 (`EFUSE_CTRL_VALID`) to `0` so the controller performs a read and can
/// never trigger an eFuse write/program cycle.
#[inline]
pub fn encode_efuse_read_cmd(current_ctrl: u32, phys_addr: u16) -> u32 {
    let addr_bits = ((phys_addr as u32) << EFUSE_CTRL_ADDR_SHIFT) & EFUSE_CTRL_ADDR_MASK;
    (current_ctrl & !(EFUSE_CTRL_ADDR_MASK | EFUSE_CTRL_VALID)) | addr_bits
}

/// Reads a single physical eFuse byte at `phys_addr` (`0..EFUSE_MAX_PHYSICAL_LEN`).
pub fn read_efuse_physical_byte<T: RegProxyTransport + ?Sized>(
    transport: &T,
    phys_addr: u16,
) -> Result<u8> {
    if (phys_addr as usize) >= EFUSE_MAX_PHYSICAL_LEN {
        return Err(PcieRadioError::InvalidState(format!(
            "RTL8821AE eFuse physical address {phys_addr:#x} out of range (max {EFUSE_MAX_PHYSICAL_LEN})"
        )));
    }

    let current = transport.read32(REG_EFUSE_CTRL)?;
    let cmd = encode_efuse_read_cmd(current, phys_addr);
    debug_assert_eq!(
        cmd & EFUSE_CTRL_VALID,
        0,
        "EFUSE_CTRL_VALID bit must never be set on write"
    );
    transport.write32(REG_EFUSE_CTRL, cmd)?;

    for _ in 0..EFUSE_READ_POLL_LIMIT {
        let reg = transport.read32(REG_EFUSE_CTRL)?;
        if (reg & EFUSE_CTRL_VALID) != 0 {
            return Ok((reg & EFUSE_CTRL_DATA_MASK) as u8);
        }
        if !transport.is_mock() {
            thread::sleep(Duration::from_micros(20));
        }
    }

    Err(PcieRadioError::Transport(format!(
        "timed out reading RTL8821AE physical eFuse byte at {phys_addr:#05x}"
    )))
}

/// Decodes a 512-byte RTL8821AE logical eFuse map from a physical byte reader closure.
///
/// Implements the standard Realtek extended-header packet encoding (`(hdr & 0x1F) == 0x0F`
/// 2-byte extended header, otherwise 1-byte `(offset_nibble << 4) | word_enable_mask`).
pub fn decode_logical_efuse_map<F>(
    mut read_phys_byte: F,
) -> Result<([u8; EFUSE_LOGICAL_MAP_LEN], usize)>
where
    F: FnMut(u16) -> Result<u8>,
{
    let mut map = [0xFFu8; EFUSE_LOGICAL_MAP_LEN];
    let mut phys_addr: usize = 0;

    while phys_addr < EFUSE_MAX_PHYSICAL_LEN {
        let hdr = read_phys_byte(phys_addr as u16)?;
        phys_addr += 1;
        if hdr == 0xFF {
            break;
        }

        let (block_offset, word_mask) = if (hdr & 0x1F) == 0x0F {
            if phys_addr >= EFUSE_MAX_PHYSICAL_LEN {
                break;
            }
            let ext = read_phys_byte(phys_addr as u16)?;
            phys_addr += 1;
            if (ext & 0x0F) == 0x0F {
                continue;
            }
            let offset = (((ext & 0xF0) >> 1) | (hdr >> 5)) as usize;
            (offset, ext & 0x0F)
        } else {
            ((hdr >> 4) as usize, hdr & 0x0F)
        };

        for word_idx in 0..4usize {
            if (word_mask & (1u8 << word_idx)) != 0 {
                continue;
            }
            let logical_addr = block_offset * 8 + word_idx * 2;
            if logical_addr + 1 >= EFUSE_LOGICAL_MAP_LEN || phys_addr + 1 >= EFUSE_MAX_PHYSICAL_LEN
            {
                return Err(PcieRadioError::InvalidState(format!(
                    "RTL8821AE eFuse entry out of bounds: logical={logical_addr:#x} phys={phys_addr:#x}"
                )));
            }
            let lo = read_phys_byte(phys_addr as u16)?;
            phys_addr += 1;
            let hi = read_phys_byte(phys_addr as u16)?;
            phys_addr += 1;
            map[logical_addr] = lo;
            map[logical_addr + 1] = hi;
        }
    }

    Ok((map, phys_addr))
}

/// Parses an [`Rtl8821aeEfuse`] summary from a decoded 512-byte logical eFuse map.
pub fn parse_logical_efuse_map(
    map: &[u8; EFUSE_LOGICAL_MAP_LEN],
    physical_bytes_read: usize,
) -> Rtl8821aeEfuse {
    let mut raw_mac = [0u8; 6];
    raw_mac.copy_from_slice(&map[EFUSE_OFF_PCI_MAC_ADDR..EFUSE_OFF_PCI_MAC_ADDR + 6]);
    let mac_address = is_valid_unicast_mac(raw_mac).then_some(raw_mac);
    let mac_address_display = mac_address.map(format_mac);

    let read_le16 = |off: usize| u16::from_le_bytes([map[off], map[off + 1]]);
    let raw_crystal = map[EFUSE_OFF_CRYSTAL_CAP];
    let crystal_cap = if raw_crystal == 0xFF {
        0x20
    } else {
        raw_crystal & 0x3F
    };

    let tx_power = parse_tx_power_cal(map);

    Rtl8821aeEfuse {
        mac_address,
        mac_address_display,
        pci_vid: read_le16(EFUSE_OFF_PCI_VID),
        pci_did: read_le16(EFUSE_OFF_PCI_DID),
        pci_svid: read_le16(EFUSE_OFF_PCI_SVID),
        pci_smid: read_le16(EFUSE_OFF_PCI_SMID),
        channel_plan: map[EFUSE_OFF_CHANNEL_PLAN],
        crystal_cap,
        thermal_meter: map[EFUSE_OFF_THERMAL_METER],
        pa_type: map[EFUSE_OFF_PA_TYPE],
        lna_type_2g: map[EFUSE_OFF_LNA_TYPE_2G],
        lna_type_5g: map[EFUSE_OFF_LNA_TYPE_5G],
        rf_board_opt: map[EFUSE_OFF_RF_BOARD_OPT],
        rf_bt_opt: map[EFUSE_OFF_RF_BT_OPT],
        rfe_option: map[EFUSE_OFF_RFE_OPTION],
        tx_power,
        physical_bytes_read,
    }
}

/// Reads the RTL8821AE logical eFuse map over `transport` in strictly read-only mode.
///
/// Enables the eFuse read gate (`REG_EFUSE_ACCESS = 0x69`) and loader/8 MHz clocks if needed,
/// prefetches physical eFuse bytes in 64-byte `batch_reg` chunks until the `0xFF` sentinel
/// (falling back to single-byte polling if any byte isn't ready within 20 us), and
/// unconditionally restores `REG_EFUSE_ACCESS = 0x00`.
pub fn read_rtl8821ae_efuse<T: RegProxyTransport + ?Sized>(
    transport: &T,
) -> Result<Rtl8821aeEfuse> {
    let needed_clks = SYS_CLKR_LOADER_EN | SYS_CLKR_ANA8M;
    let mut open_ops = [
        RegProxyBatchOp::write8(REG_EFUSE_ACCESS, EFUSE_ACCESS_ON),
        RegProxyBatchOp::mask_write16(REG_SYS_FUNC_EN, SYS_FUNC_EN_ELDR, SYS_FUNC_EN_ELDR),
        RegProxyBatchOp::mask_write16(REG_SYS_CLKR, needed_clks, needed_clks),
        RegProxyBatchOp::read32(REG_EFUSE_CTRL),
    ];
    transport.batch_reg(&mut open_ops)?;

    let res = (|| -> Result<Rtl8821aeEfuse> {
        const CHUNK: usize = 64;
        let ctrl_base = open_ops[3].value;
        let mut cache = [0u8; CHUNK];
        let mut cache_start = usize::MAX;
        let mut ops = Vec::with_capacity(CHUNK * 3);

        let (map, phys_bytes) = decode_logical_efuse_map(|addr| {
            let a = addr as usize;
            if a >= EFUSE_MAX_PHYSICAL_LEN {
                return Err(PcieRadioError::InvalidState(format!(
                    "RTL8821AE eFuse physical address {addr:#x} out of range (max {EFUSE_MAX_PHYSICAL_LEN})"
                )));
            }
            if cache_start == usize::MAX || a < cache_start || a >= cache_start + CHUNK {
                let start = (a / CHUNK) * CHUNK;
                let count = CHUNK.min(EFUSE_MAX_PHYSICAL_LEN - start);
                ops.clear();
                for i in 0..count {
                    let cmd = encode_efuse_read_cmd(ctrl_base, (start + i) as u16);
                    debug_assert_eq!(cmd & EFUSE_CTRL_VALID, 0);
                    ops.push(RegProxyBatchOp::write32(REG_EFUSE_CTRL, cmd));
                    ops.push(RegProxyBatchOp::delay_us(20));
                    ops.push(RegProxyBatchOp::read32(REG_EFUSE_CTRL));
                }
                transport.batch_reg(&mut ops)?;
                for i in 0..count {
                    let reg = ops[i * 3 + 2].value;
                    cache[i] = if (reg & EFUSE_CTRL_VALID) != 0 {
                        (reg & EFUSE_CTRL_DATA_MASK) as u8
                    } else {
                        read_efuse_physical_byte(transport, (start + i) as u16)?
                    };
                }
                cache_start = start;
            }
            Ok(cache[a - cache_start])
        })?;
        Ok(parse_logical_efuse_map(&map, phys_bytes))
    })();

    // Always close the eFuse access gate even if a read error occurred.
    let _ = transport.write8(REG_EFUSE_ACCESS, EFUSE_ACCESS_OFF);
    res
}

/// Runs the Phase 1 zero-DMA, read-only RTL8821AE hardware probe over `transport`.
///
/// Verifies BAR reachability, captures chip version (`REG_SYS_CFG`), MAC/PCIe status registers,
/// and decodes the hardware MAC address and calibration metadata from eFuse without touching DMA.
pub fn probe_rtl8821ae_hardware<T: RegProxyTransport + ?Sized>(
    transport: &T,
) -> Result<Rtl8821aeHardwareProbe> {
    let info = transport.device_info()?;
    let mut snap = [
        RegProxyBatchOp::read32(REG_SYS_CFG),
        RegProxyBatchOp::read16(REG_SYS_FUNC_EN),
        RegProxyBatchOp::read16(REG_CR),
        RegProxyBatchOp::read32(REG_PCIE_CTRL_REG),
        RegProxyBatchOp::read32(REG_HIMR0),
        RegProxyBatchOp::read32(REG_HISR0),
        RegProxyBatchOp::read32(REG_HIMR1),
        RegProxyBatchOp::read32(REG_HISR1),
        RegProxyBatchOp::read32(REG_MACID0),
        RegProxyBatchOp::read16(REG_MACID0 + 4),
    ];
    transport.batch_reg(&mut snap)?;

    let sys_cfg = snap[0].value;
    if sys_cfg == 0xFFFF_FFFF {
        return Err(PcieRadioError::Transport(
            "RTL8821AE BAR read returned 0xFFFFFFFF (PCIe link down or BAR unmapped)".to_string(),
        ));
    }

    let mac_lo = snap[8].value.to_le_bytes();
    let mac_hi = (snap[9].value as u16).to_le_bytes();
    let reg_mac = [
        mac_lo[0], mac_lo[1], mac_lo[2], mac_lo[3], mac_hi[0], mac_hi[1],
    ];
    let macid0_register = is_valid_unicast_mac(reg_mac).then(|| format_mac(reg_mac));
    let efuse = read_rtl8821ae_efuse(transport)?;

    Ok(Rtl8821aeHardwareProbe {
        device_path: transport.device_path().to_string(),
        vendor_id: info.vendor_id,
        device_id: info.device_id,
        subsystem_vendor_id: info.subsystem_vendor_id,
        subsystem_device_id: info.subsystem_device_id,
        revision_id: info.revision_id,
        bar_index: info.bar_index,
        bar_length: info.bar_length,
        sys_cfg,
        chip_cut: ((sys_cfg & SYS_CFG_CHIP_VER_MASK) >> SYS_CFG_CHIP_VER_SHIFT) as u8,
        vendor_umc: (sys_cfg & SYS_CFG_VENDOR_UMC) != 0,
        bt_combo: (sys_cfg & SYS_CFG_BT_FUNC) != 0,
        sys_func_en: snap[1].value as u16,
        cr: snap[2].value as u16,
        pcie_ctrl: snap[3].value,
        irq_regs: [snap[4].value, snap[5].value, snap[6].value, snap[7].value],
        macid0_register,
        efuse,
    })
}

/// Builds a synthetic RTL8821AE physical eFuse stream encoding `mac`, PCI VID/DID, crystal cap,
/// and RFE option for hardware-free unit tests and `--mock --mock-chipset rtl8821ae`.
pub fn build_synthetic_efuse_stream(mac: [u8; 6]) -> Vec<u8> {
    let mut stream = Vec::new();
    // Helper to append an extended-header 8-byte block entry at `logical_block_idx` (`offset / 8`).
    let mut push_ext_block = |block_idx: u8, word_mask: u8, words: &[[u8; 2]]| {
        debug_assert!(block_idx < 64);
        let hdr = ((block_idx & 0x07) << 5) | 0x0F;
        let ext = ((block_idx & 0x38) << 1) | (word_mask & 0x0F);
        stream.push(hdr);
        stream.push(ext);
        for w in words {
            stream.push(w[0]);
            stream.push(w[1]);
        }
    };

    // Block 0x02 (logical 0x0010..0x0017): Path A 2.4 GHz CCK[0..6] + HT40[0..2] (mask = 0x00)
    push_ext_block(
        0x02,
        0x00,
        &[[0x2B, 0x2C], [0x2D, 0x2C], [0x2B, 0x2A], [0x29, 0x2A]],
    );

    // Block 0x03 (logical 0x0018..0x001F): Path A 2.4 GHz HT40[2..5] + BW20/OFDM diff (0xE2: -2/+2)
    // Enable words 0 (0x18..0x19) and 1 (0x1A..0x1B) -> mask = 0b1100 = 0x0C
    push_ext_block(0x03, 0x0C, &[[0x2B, 0x2A], [0x29, 0xE2]]);

    // Block 0x04 (logical 0x0020..0x0027): Path A 5 GHz HT40[0..6] (0x22..0x27) -> mask = 0x01
    push_ext_block(0x04, 0x01, &[[0x26, 0x27], [0x28, 0x29], [0x2A, 0x2B]]);

    // Block 0x05 (logical 0x0028..0x002F): Path A 5 GHz HT40[6..14] -> mask = 0x00
    push_ext_block(
        0x05,
        0x00,
        &[[0x2B, 0x2C], [0x2C, 0x2D], [0x2E, 0x2D], [0x2C, 0x2B]],
    );

    // Block 0x06 (logical 0x0030..0x0037): 5G BW20/OFDM diff (0x30 = 0xF1: -1/+1) and
    // 5G BW80/BW160 diff (0x36 = 0xE0: -2/0) -> words 0 & 3 (mask = 0b0110 = 0x06)
    push_ext_block(0x06, 0x06, &[[0xF1, 0x00], [0xE0, 0x00]]);

    // Block 0x17 (logical 0x00B8..0x00BF): channel_plan=0x21, crystal_cap=0x24, thermal=0x1C, pa=0x00
    // Enable words 0 (0xB8..0xB9), 1 (0xBA..0xBB), 2 (0xBC..0xBD) -> mask = 0b1000 = 0x08
    push_ext_block(0x17, 0x08, &[[0x21, 0x24], [0x1C, 0x00], [0x00, 0x00]]);

    // Block 0x18 (logical 0x00C0..0x00C7): rf_board_opt=0x41 (reg=1), rf_bt_opt=0x01, bbswing=0
    // Enable words 0 (0xC0..0xC1), 1 (0xC2..0xC3), 3 (0xC6..0xC7) -> mask = 0b0100 = 0x04
    push_ext_block(0x18, 0x04, &[[0xFF, 0x41], [0x00, 0x01], [0x00, 0x00]]);

    // Block 0x19 (logical 0x00C8..0x00CF): word 1 = 0xCA..0xCB (rfe_option = 0x02) -> mask = 0b1101 = 0x0D
    push_ext_block(0x19, 0x0D, &[[0x02, 0xFF]]);

    // Block 0x1A (logical 0x00D0..0x00D7): MAC[0..6] + PCI VID (0x10EC) -> all 4 words enabled (mask = 0x00)
    push_ext_block(
        0x1A,
        0x00,
        &[
            [mac[0], mac[1]],
            [mac[2], mac[3]],
            [mac[4], mac[5]],
            [0xEC, 0x10],
        ],
    );

    // Block 0x1B (logical 0x00D8..0x00DF): PCI DID (0x8821), SVID (0x10EC), SMID (0x8821) -> words 0,1,2 (mask = 0x08)
    push_ext_block(0x1B, 0x08, &[[0x21, 0x88], [0xEC, 0x10], [0x21, 0x88]]);

    // End-of-eFuse sentinel
    stream.push(0xFF);
    stream
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::PcieChipset;
    use crate::regproxy::MockRegProxyTransport;

    #[test]
    fn encode_efuse_read_cmd_always_clears_write_trigger_bit() {
        let cmd = encode_efuse_read_cmd(0xFFFF_FFFF, 0x01AB);
        assert_eq!(cmd & EFUSE_CTRL_VALID, 0);
        assert_eq!(
            (cmd & EFUSE_CTRL_ADDR_MASK) >> EFUSE_CTRL_ADDR_SHIFT,
            0x01AB
        );
    }

    #[test]
    fn decode_synthetic_efuse_stream_extracts_pcie_mac_and_ids() {
        let expected_mac = [0x00, 0xE0, 0x4C, 0x87, 0x2B, 0x01];
        let stream = build_synthetic_efuse_stream(expected_mac);
        let (map, consumed) =
            decode_logical_efuse_map(|addr| Ok(*stream.get(addr as usize).unwrap_or(&0xFF)))
                .unwrap();
        assert_eq!(consumed, stream.len());

        let parsed = parse_logical_efuse_map(&map, consumed);
        assert_eq!(parsed.mac_address, Some(expected_mac));
        assert_eq!(
            parsed.mac_address_display.as_deref(),
            Some("00:E0:4C:87:2B:01")
        );
        assert_eq!(parsed.pci_vid, 0x10EC);
        assert_eq!(parsed.pci_did, 0x8821);
        assert_eq!(parsed.pci_svid, 0x10EC);
        assert_eq!(parsed.pci_smid, 0x8821);
        assert_eq!(parsed.channel_plan, 0x21);
        assert_eq!(parsed.crystal_cap, 0x24);
        assert_eq!(parsed.rf_board_opt, 0x41);
        assert_eq!(parsed.rf_bt_opt, 0x01);
        assert_eq!(parsed.rfe_option, 0x02);
        assert_eq!(
            parsed.tx_power.cck_txpwr,
            [0x2B, 0x2C, 0x2D, 0x2C, 0x2B, 0x2A]
        );
        assert_eq!(
            parsed.tx_power.ht40_txpwr_2g,
            [0x29, 0x2A, 0x2B, 0x2A, 0x29]
        );
        assert_eq!(parsed.tx_power.bw20_diff_2g, -2);
        assert_eq!(parsed.tx_power.ofdm_diff_2g, 2);
        assert_eq!(parsed.tx_power.ht40_txpwr_5g[0], 0x26);
        assert_eq!(parsed.tx_power.ht40_txpwr_5g[10], 0x2E);
        assert_eq!(parsed.tx_power.bw20_diff_5g, -1);
        assert_eq!(parsed.tx_power.ofdm_diff_5g, 1);
        assert_eq!(parsed.tx_power.bw80_diff_5g, -2);
        assert_eq!(parsed.tx_power.bw160_diff_5g, 0);
        assert_eq!(parsed.tx_power.regulatory, 1);
    }

    #[test]
    fn txpower_parsing_handles_unprogrammed_ff_and_negative_4bit_diffs() {
        // All-0xFF unprogrammed logical eFuse falls back safely to 0x28 index and 0 diffs.
        let blank_map = [0xFFu8; EFUSE_LOGICAL_MAP_LEN];
        let blank = parse_logical_efuse_map(&blank_map, 1);
        assert_eq!(blank.crystal_cap, 0x20);
        assert_eq!(blank.tx_power, Rtl8821aeTxPowerCal::default());
        let p_blank = blank
            .tx_power
            .txpower_for_channel(149, ChannelBandwidth::Mhz80);
        assert_eq!(
            (p_blank.ofdm, p_blank.ht_mcs, p_blank.vht_1ss),
            (0x28, 0x28, 0x28)
        );
        assert_eq!((p_blank.bb_swing_a, p_blank.bb_swing_b), (0x200, 0x200));

        // Explicit sign4_to_i8 edge cases (-8..=+7) and clamping at 0..=63.
        assert_eq!(sign4_to_i8(0x0), 0);
        assert_eq!(sign4_to_i8(0x7), 7);
        assert_eq!(sign4_to_i8(0x8), -8);
        assert_eq!(sign4_to_i8(0xE), -2);
        assert_eq!(sign4_to_i8(0xF), -1);

        let mut map = [0xFFu8; EFUSE_LOGICAL_MAP_LEN];
        map[EFUSE_OFF_TX_PWR_2G_CCK + 2] = 0x3E; // ch 6..8 CCK
        map[EFUSE_OFF_TX_PWR_2G_HT40 + 2] = 0x03; // ch 6..8 HT40 (low base to test floor clamp)
        map[EFUSE_OFF_TX_PWR_2G_BW20_OFDM_DIFF] = 0x87; // BW20 = -8 (clamps to 0), OFDM = +7
        map[EFUSE_OFF_TX_PWR_5G_HT40] = 0x3E; // ch 36..42 (incl. ch 44 @ 80MHz center 42)
        map[EFUSE_OFF_TX_PWR_5G_HT40 + 10] = 0x3C; // ch 145..155 (ch 149 @ 80MHz center 155)
        map[EFUSE_OFF_TX_PWR_5G_BW20_OFDM_DIFF] = 0x7E; // BW20 = +7 (clamps to 63), OFDM = -2
        map[EFUSE_OFF_TX_PWR_5G_BW80_BW160_DIFF] = 0xC9; // BW80 = -4, BW160 = -7
        map[EFUSE_OFF_TX_BBSWING_5G] = 0x09; // Path A = 1 (-3dB = 0x16A), Path B = 2 (-6dB = 0x101)

        let cal = parse_tx_power_cal(&map);
        let p6 = cal.txpower_for_channel(6, ChannelBandwidth::Mhz20);
        assert!(!p6.is_5ghz);
        assert_eq!((p6.cck, p6.ofdm, p6.ht_mcs), (0x3E, 0x0A, 0));

        let p44_80 = cal.txpower_for_channel(44, ChannelBandwidth::Mhz80);
        assert!(p44_80.is_5ghz);
        assert_eq!((p44_80.center_channel, p44_80.group), (42, 0));
        assert_eq!((p44_80.cck, p44_80.ofdm, p44_80.vht_1ss), (0, 0x3C, 0x3A));
        assert_eq!((p44_80.bb_swing_a, p44_80.bb_swing_b), (0x16A, 0x101));

        let p149_20 = cal.txpower_for_channel(149, ChannelBandwidth::Mhz20);
        assert_eq!((p149_20.center_channel, p149_20.group), (149, 10));
        assert_eq!(p149_20.vht_1ss, R21A_MAX_TX_PWR_INDEX); // 0x3C + 7 = 67 -> clamped to 63

        let p149_80 = cal.txpower_for_channel(149, ChannelBandwidth::Mhz80);
        assert_eq!((p149_80.center_channel, p149_80.group), (155, 10));
        assert_eq!(
            (p149_80.ofdm, p149_80.ht_mcs, p149_80.vht_1ss),
            (0x3A, 0x38, 0x38)
        );
    }

    #[test]
    fn mock_rtl8821ae_hardware_probe_reads_sys_cfg_and_efuse_without_dma() {
        let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
        let probe = probe_rtl8821ae_hardware(&mock).unwrap();
        assert_eq!(probe.vendor_id, 0x10EC);
        assert_eq!(probe.device_id, 0x8821);
        assert_eq!(probe.bar_length, 0x4000);
        assert_eq!(
            probe.efuse.mac_address_display.as_deref(),
            Some("02:00:88:21:AE:01")
        );
        assert_eq!(probe.efuse.pci_vid, 0x10EC);
        assert_eq!(probe.efuse.pci_did, 0x8821);
        // Zero DMA buffers should ever be allocated during read-only Phase 1 probe.
        assert_eq!(mock.active_dma_count(), 0);
        // eFuse access gate must be closed again after probe completes.
        assert_eq!(mock.peek_reg8(REG_EFUSE_ACCESS), EFUSE_ACCESS_OFF);
    }
}
