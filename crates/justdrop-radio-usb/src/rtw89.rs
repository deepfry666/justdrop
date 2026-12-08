// SPDX-License-Identifier: MIT OR BSD-3-Clause
//! Hardware-bringup-ready BSD-3-Clause driver for Realtek RTL8912AU / RTL8922AU (`rtw89`).
//!
//! Register offsets, power-on/power-off sequences, DDV eFuse parsing, 5 GHz 80 MHz channel
//! tuning, tight AWDL RX filtering, 48-byte USB TXWD V1 framing (`24B body + 24B info`),
//! and 32-byte long RXD + `PPDU_STAT` PHY status parsing follow upstream Linux
//! `drivers/net/wireless/realtek/rtw89/` strictly under its **BSD-3-Clause** license option
//! (see `NOTICE.md`).

use crate::device::UsbChipset;
use crate::driver::{
    ChipInfo, HT_BASE_MBPS, LEGACY_RATES_MBPS, RxParsedDesc, UsbRadioDriver, VHT_BASE_MBPS,
    build_usb_capabilities, bw_multiplier, compute_channel_config, decode_rtw89_logical_efuse,
    decode_rx_packets, encode_block_ack_regs, encode_legacy_ofdm_rate, receive_usb_frames,
    rtw_tx_desc_checksum, split_mac_le, transmit_usb_frame,
};
use crate::error::{Result, UsbRadioError};
use crate::firmware::VerifiedFirmware;
use crate::usb::UsbTransport;
use justdrop_radio_proto::rtw89_desc::{RTW89_PHY_STS_HDR_SIZE, Rtw89PhyStsHdr, Rtw89RxDescV1};
use justdrop_radio_proto::{
    AWDL_BSSID, BlockAckConfig, ChannelBandwidth, FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN,
    RadioCapabilities, RadioFrame, validate_unicast_mac,
};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU8, AtomicU16, Ordering};
use std::time::Duration;

/// Fixed size of an `rtw89` USB TX descriptor (24-byte TXWD body + 24-byte TXWD info = 48 bytes).
pub const RTW89_TX_DESC_SIZE: usize = 48;

/// Fixed size of an `rtw89` short USB RX descriptor (16 bytes = 4 little-endian `u32` words,
/// emitted by AX/BE hardware for `PPDU_STAT` / `C2H` packets).
pub const RTW89_RX_DESC_SHORT_SIZE: usize =
    justdrop_radio_proto::rtw89_desc::RTW89_RX_DESC_SHORT_SIZE;

/// Fixed size of an `rtw89` long USB RX descriptor (32 bytes = 8 little-endian `u32` words).
pub const RTW89_RX_DESC_SIZE: usize = 32;

/// Maximum USB Bulk IN RX aggregation transfer size (64 KiB for Wi-Fi 6 A-MPDU bursts).
pub const RTW89_RX_BUF_SIZE: usize = 64 * 1024;

/// Realtek `rtw89` USB vendor control request opcode (`RTW89_USB_CMD_REQ`).
pub const RTW89_USB_CMD_REQ: u8 = 0x05;

/// Realtek `rtw89` USB vendor control request index.
pub const RTW89_USB_CMD_IDX: u16 = 0x0000;

/// Maximum firmware chunk size downloaded per Bulk OUT transfer (4 KiB).
const RTW89_FW_CHUNK_BYTES: usize = 4096;

/// Default bounded hardware retry limit for unicast AWDL data frames.
pub const RTW89_AWDL_UNICAST_RETRY_LIMIT: u8 = 4;

/// Default lowest fallback rate for 5 GHz AWDL retries (`0x004` = OFDM 6 Mbps).
pub const RTW89_RATE_OFDM_6M: u16 = 0x004;

/// `rtw89` physical Wi-Fi eFuse dump size in bytes.
pub const RTW89_PHYSICAL_EFUSE_SIZE: usize = 1216;
/// `rtw89` logical Wi-Fi eFuse map size in bytes.
pub const RTW89_LOGICAL_EFUSE_SIZE: usize = 2048;
/// Security-control reserved bytes at start and end of physical eFuse.
pub const RTW89_SEC_CTRL_EFUSE_SIZE: usize = 4;

/// Fallback locally administered unicast MAC address used on blank eFuse or mock transport.
pub const RTW89_DEFAULT_MAC: [u8; 6] = [0x02, 0x00, 0x89, 0x12, 0xA0, 0x01];

/// `rtw89` AX/BE-MAC hardware register addresses and bitmasks (RTL8922A / RTL8912AU family).
pub mod regs {
    // --- Power, System & eFuse (0x0000..0x02FF) ---
    /// System isolation control (`R_AX_SYS_ISO_CTRL`).
    pub const R_AX_SYS_ISO_CTRL: u16 = 0x0000;
    /// System function enable register (`R_AX_SYS_FUNC_EN`).
    pub const R_AX_SYS_FUNC_EN: u16 = 0x0002;
    /// System power state machine control (`R_AX_SYS_PW_CTRL`).
    pub const R_AX_SYS_PW_CTRL: u16 = 0x0004;
    /// System clock control (`R_AX_SYS_CLK_CTRL`).
    pub const R_AX_SYS_CLK_CTRL: u16 = 0x0008;
    /// System WLAN eFuse autoload status (`R_AX_SYS_WL_EFUSE_CTRL`).
    pub const R_AX_SYS_WL_EFUSE_CTRL: u16 = 0x000A;
    /// DDV physical eFuse controller (`R_AX_EFUSE_CTRL`).
    pub const R_AX_EFUSE_CTRL: u16 = 0x0030;
    /// Platform / WCPU enable register (`R_AX_PLATFORM_ENABLE`).
    pub const R_AX_PLATFORM_ENABLE: u16 = 0x0088;
    /// Power management controller debug control 2 (`R_AX_PMC_DBG_CTRL2`).
    pub const R_AX_PMC_CTRL: u16 = 0x00CC;
    /// Firmware download control & CPU status (`R_AX_WCPU_FW_CTRL`).
    pub const R_AX_WCPU_FW_CTRL: u16 = 0x01E0;

    // --- CMAC, Channel Tuning & RX Filtering (0xC000..0xCEFF) ---
    /// CMAC band 0 function enable (`R_AX_CMAC_FUNC_EN`).
    pub const R_AX_CMAC_FUNC_EN: u16 = 0xC000;
    /// CMAC band 0 clock enable (`R_AX_CK_EN`).
    pub const R_AX_CK_EN: u16 = 0xC004;
    /// WMAC RF bandwidth mode (`R_AX_WMAC_RFMOD`, 8-bit: `0`=20M, `1`=40M, `2`=80M).
    pub const R_AX_WMAC_RFMOD: u16 = 0xC010;
    /// TX sub-carrier primary-channel encoding (`R_AX_TX_SUB_CARRIER_VALUE`).
    pub const R_AX_TX_SUB_CARRIER_VALUE: u16 = 0xC088;
    /// Operating channel & bandwidth summary register (`R_AX_CH_INFO`).
    pub const R_AX_CH_INFO: u16 = 0xC120;
    /// Band 0 CCA control (`R_AX_CCA_CONTROL`).
    pub const R_AX_CCA_CONTROL: u16 = 0xC390;
    /// Port 0 configuration (`R_AX_PORT_CFG_P0`).
    pub const R_AX_PORT_CFG_P0: u16 = 0xC400;
    /// PTCL common setting 0 (`R_AX_PTCL_COMMON_SETTING_0`).
    pub const R_AX_PTCL_COMMON_SETTING_0: u16 = 0xC600;
    /// Station MAC address low 32 bits (`R_AX_A1_L1`).
    pub const R_AX_A1_L1: u16 = 0xC610;
    /// Station MAC address high 16 bits (`R_AX_A1_H1`).
    pub const R_AX_A1_H1: u16 = 0xC614;
    /// BSSID low 32 bits (`R_AX_BSSID_L1`).
    pub const R_AX_BSSID_L1: u16 = 0xC618;
    /// BSSID high 16 bits (`R_AX_BSSID_H1`).
    pub const R_AX_BSSID_H1: u16 = 0xC61C;
    /// TX rate check & band mode (`R_AX_TXRATE_CHK`, 8-bit).
    pub const R_AX_TXRATE_CHK: u16 = 0xC628;
    /// Block Ack CAM control register (`R_AX_BA_CAM_CTRL`).
    pub const R_AX_BA_CAM_CTRL: u16 = 0xCA10;
    /// Block Ack CAM parameter register (`R_AX_BA_CAM_PARAM`).
    pub const R_AX_BA_CAM_PARAM: u16 = 0xCA14;
    /// Band 0 RX control register (`R_AX_RCR`).
    pub const R_AX_RCR: u16 = 0xCE00;
    /// Band 0 PLCP header filter (`R_AX_PLCP_HDR_FLTR`).
    pub const R_AX_PLCP_HDR_FLTR: u16 = 0xCE04;
    /// Band 0 RX filter option register (`R_AX_RX_FLTR_OPT`).
    pub const R_AX_RX_FLTR_OPT: u16 = 0xCE20;
    /// Band 0 control frame RX routing (`R_AX_CTRL_FLTR`).
    pub const R_AX_CTRL_FLTR: u16 = 0xCE24;
    /// Band 0 management frame RX routing (`R_AX_MGNT_FLTR`).
    pub const R_AX_MGNT_FLTR: u16 = 0xCE28;
    /// Band 0 data frame RX routing (`R_AX_DATA_FLTR`).
    pub const R_AX_DATA_FLTR: u16 = 0xCE2C;
    /// Band 0 Address CAM control (`R_AX_ADDR_CAM_CTRL`).
    pub const R_AX_ADDR_CAM_CTRL: u16 = 0xCE34;
    /// Band 0 Responder BA CAM control (`R_AX_RESPBA_CAM_CTRL`).
    pub const R_AX_RESPBA_CAM_CTRL: u16 = 0xCE3C;
    /// Band 0 PPDU status report control (`R_AX_PPDU_STAT`).
    pub const R_AX_PPDU_STAT: u16 = 0xCE40;

    // --- Bitmasks & Verified Values ---
    /// `R_AX_SYS_ISO_CTRL`: power-cut EV2EF bit 15 (`BIT(15)`).
    pub const B_AX_PWC_EV2EF_B15: u16 = 1 << 15;
    /// `R_AX_SYS_ISO_CTRL`: power-cut EV2EF bit 14 (`BIT(14)`).
    pub const B_AX_PWC_EV2EF_B14: u16 = 1 << 14;
    /// `R_AX_SYS_ISO_CTRL`: isolate EB to core (`BIT(8)`).
    pub const B_AX_ISO_EB2CORE: u16 = 1 << 8;
    /// `R_AX_SYS_PW_CTRL`: trigger MAC power-on FSM (`BIT(8)`, self-clearing).
    pub const B_AX_APFN_ONMAC: u32 = 1 << 8;
    /// `R_AX_SYS_PW_CTRL`: trigger MAC power-off FSM (`BIT(9)`, self-clearing).
    pub const B_AX_APFM_OFFMAC: u32 = 1 << 9;
    /// `R_AX_SYS_PW_CTRL`: enable WLAN power-on domain (`BIT(16)`).
    pub const B_AX_EN_WLON: u32 = 1 << 16;
    /// `R_AX_SYS_PW_CTRL`: system power ready status flag (`BIT(17)`).
    pub const B_AX_RDY_SYSPWR: u32 = 1 << 17;
    /// `R_AX_EFUSE_CTRL`: DDV eFuse byte ready flag (`BIT(29)`).
    pub const B_AX_EF_RDY: u32 = 1 << 29;
    /// `R_AX_WCPU_FW_CTRL` ready mask (`INIT_RDY(7) << 5 | FWDL_PATH | H2C_PATH | FWDL_EN`).
    pub const WCPU_FW_READY: u32 = (7 << 5) | (1 << 2) | (1 << 1) | (1 << 0);
    /// `R_AX_CMAC_FUNC_EN` all CMAC0 TX/RX/PHY/scheduler blocks enabled.
    pub const CMAC_ENABLE_ALL: u32 = (1 << 30)
        | (1 << 29)
        | (1 << 28)
        | (1 << 15)
        | (1 << 5)
        | (1 << 4)
        | (1 << 3)
        | (1 << 2)
        | (1 << 1)
        | (1 << 0);
    /// `R_AX_CK_EN` all CMAC0 clocks enabled.
    pub const CMAC_CLK_EN_ALL: u32 =
        (1 << 30) | (1 << 5) | (1 << 4) | (1 << 3) | (1 << 2) | (1 << 1) | (1 << 0);

    // `R_AX_RX_FLTR_OPT` flags (exact upstream `rtw89` AX/BE layout):
    /// `R_AX_RX_FLTR_OPT`: promiscuous sniffer mode (`BIT(0)`).
    pub const B_AX_SNIFFER_MODE: u32 = 1 << 0;
    /// `R_AX_RX_FLTR_OPT`: accept A1 unicast match (`BIT(1)`).
    pub const B_AX_A_A1_MATCH: u32 = 1 << 1;
    /// `R_AX_RX_FLTR_OPT`: accept UC CAM match (`BIT(4)`).
    pub const B_AX_A_UC_CAM_MATCH: u32 = 1 << 4;
    /// `R_AX_RX_FLTR_OPT`: accept BC CAM match (`BIT(5)` — cleared to allow broadcast PSF!).
    pub const B_AX_A_BC_CAM_MATCH: u32 = 1 << 5;
    /// `R_AX_RX_FLTR_OPT`: accept MC list CAM match (`BIT(6)` — cleared to allow IPv6 mDNS `33:33:...`!).
    pub const B_AX_A_MC_LIST_CAM_MATCH: u32 = 1 << 6;
    /// `R_AX_RX_FLTR_OPT`: accept power management frames (`BIT(10)`).
    pub const B_AX_A_PWR_MGNT: u32 = 1 << 10;
    /// `R_AX_RX_FLTR_OPT`: accept FTM requests (`BIT(14)`).
    pub const B_AX_A_FTM_REQ: u32 = 1 << 14;
    /// `R_AX_RX_FLTR_OPT`: default max MPDU length field (`0x3F << 16`).
    pub const B_AX_RX_MPDU_MAX_LEN_DEFAULT: u32 = 0x3F << 16;
    /// `R_AX_RX_FLTR_OPT`: default UID filter field (`3 << 24`).
    pub const B_AX_UID_FILTER_DEFAULT: u32 = 3 << 24;

    /// Tight AWDL RX filter for `R_AX_RX_FLTR_OPT`: filters foreign unicast via
    /// `B_AX_A_A1_MATCH | B_AX_A_UC_CAM_MATCH` without `B_AX_SNIFFER_MODE`, while leaving
    /// `B_AX_A_BC_CAM_MATCH` and `B_AX_A_MC_LIST_CAM_MATCH` cleared so IPv6 mDNS multicast
    /// (`33:33:...`) and broadcast AWDL PSF (`ff:ff:ff:ff:ff:ff`) pass unhindered.
    pub const RX_FLTR_AWDL_MONITOR: u32 = B_AX_A_A1_MATCH
        | B_AX_A_UC_CAM_MATCH
        | B_AX_A_PWR_MGNT
        | B_AX_A_FTM_REQ
        | B_AX_RX_MPDU_MAX_LEN_DEFAULT
        | B_AX_UID_FILTER_DEFAULT;

    /// Promiscuous sniffer filter (`RX_FLTR_AWDL_MONITOR | B_AX_SNIFFER_MODE`) for diagnostics.
    pub const RX_FLTR_AWDL_SNIFFER: u32 = RX_FLTR_AWDL_MONITOR | B_AX_SNIFFER_MODE;

    /// `R_AX_CTRL_FLTR`: drop Control frames to host (HW still processes ACK/Block Ack).
    pub const RX_FLTR_CTRL_NONE: u32 = 0x0000_0000;
    /// `R_AX_MGNT_FLTR`: route Action frames (subtype 13: AWDL PSF/MIF/ADDBA/DELBA) to host.
    pub const RX_FLTR_MGNT_ACTION_ONLY: u32 = 0x0400_0000;
    /// `R_AX_DATA_FLTR`: route Data (subtype 0) + QoS Data (subtype 8) frames to host.
    pub const RX_FLTR_DATA_ONLY: u32 = 0x0001_0001;
    /// `R_AX_PLCP_HDR_FLTR`: standard CRC/parity validation (excluding VHT SU SIG-B).
    pub const PLCP_HDR_FLTR_DEFAULT: u16 =
        (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6);
    /// `R_AX_PPDU_STAT`: enable PPDU status reporting (`BIT(0) | BIT(1) | BIT(2)`).
    pub const PPDU_STAT_EN_ALL: u32 = (1 << 0) | (1 << 1) | (1 << 2);
}

// ---------------------------------------------------------------------------
// RTL8912AU / RTL8922AU eFuse Structure & Parser
// ---------------------------------------------------------------------------

mod efuse_off {
    pub const CHANNEL_PLAN: usize = 0x2B8;
    pub const XTAL_K: usize = 0x2B9;
    pub const RFE_TYPE: usize = 0x2CA;
    pub const COUNTRY_CODE: usize = 0x2CB;
    pub const MAC_ADDR: usize = 0x400;
}

/// Parsed RTL8912AU / RTL8922AU eFuse calibration and identity parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtw89Efuse {
    /// `true` when hardware eFuse was read and yielded valid factory parameters.
    pub valid: bool,
    /// Permanent unicast station MAC address (from logical offset `0x400`).
    pub mac_addr: [u8; 6],
    /// RF Front-End (`rfe_type`) module identifier.
    pub rfe_type: u8,
    /// 7-bit crystal trim (`xtal_k & 0x7F`).
    pub xtal_k: u8,
    /// Regulatory channel plan byte.
    pub channel_plan: u8,
    /// Two-byte ASCII country code.
    pub country_code: [u8; 2],
}

impl Default for Rtw89Efuse {
    fn default() -> Self {
        Self {
            valid: false,
            mac_addr: RTW89_DEFAULT_MAC,
            rfe_type: 0x05,
            xtal_k: 0x00,
            channel_plan: 0x7F,
            country_code: *b"00",
        }
    }
}

/// Parses an `rtw89` 2048-byte logical eFuse map into [`Rtw89Efuse`] with graceful fallback
/// on unprogrammed (`0xFF`) fields.
#[must_use]
pub fn parse_rtw89_logical_efuse(logical: &[u8]) -> Rtw89Efuse {
    let mut efuse = Rtw89Efuse::default();
    if logical.len() < efuse_off::MAC_ADDR + 6 {
        return efuse;
    }

    let mut mac = [0u8; 6];
    mac.copy_from_slice(&logical[efuse_off::MAC_ADDR..efuse_off::MAC_ADDR + 6]);
    let has_valid_mac = validate_unicast_mac(mac).is_ok();
    if has_valid_mac {
        efuse.mac_addr = mac;
    }

    let rfe = logical[efuse_off::RFE_TYPE];
    if rfe != 0xFF {
        efuse.rfe_type = rfe;
    }

    let xtal = logical[efuse_off::XTAL_K];
    if xtal != 0xFF {
        efuse.xtal_k = xtal & 0x7F;
    }

    let plan = logical[efuse_off::CHANNEL_PLAN];
    if plan != 0xFF {
        efuse.channel_plan = plan;
    }

    let cc0 = logical[efuse_off::COUNTRY_CODE];
    let cc1 = logical[efuse_off::COUNTRY_CODE + 1];
    if cc0.is_ascii_alphanumeric() && cc1.is_ascii_alphanumeric() {
        efuse.country_code = [cc0, cc1];
    }

    efuse.valid = has_valid_mac || rfe != 0xFF || xtal != 0xFF;
    efuse
}

// ---------------------------------------------------------------------------
// 48-byte `rtw89` USB TXWD V1 Framing (`24B body + 24B info`, BSD-3-Clause)
// ---------------------------------------------------------------------------

/// `rtw89` TX DMA channel / queue identifiers (`ch_dma`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Rtw89ChDma {
    /// Best-effort data channel (`ACH0`).
    Ch0Be = 0,
    /// Video data channel (`ACH2`).
    Ch2Vi = 2,
    /// Voice data channel (`ACH3`).
    Ch3Vo = 3,
    /// Management / AWDL Action channel (`CH8`).
    Ch8Mgmt = 8,
    /// Firmware download / H2C channel (`CH12`).
    Ch12Fw = 12,
}

/// Structured representation of the 48-byte little-endian `rtw89` USB TXWD descriptor
/// (`24B rtw89_txwd_body` + `24B rtw89_txwd_info`, matching upstream `rtw89/txrx.h`).
///
/// Wire layout:
/// - `body0`: `wp_offset[31:24]` (`48`), `wdinfo_en[22]`, `fw_dl[20]`, `ch_dma[19:16]`,
///   `hdr_llc_len[15:11]`
/// - `body2`: `mac_id[30:24]`, `tid_indicate[23]`, `qsel[22:17]`, `txpktsize[13:0]`
/// - `body3`: `bk[13]`, `agg_en[12]`, `sw_seq[11:0]`
/// - `body5`: `checksum[15:0]` (16-bit XOR checksum over 24-byte body)
/// - `info0`: `use_rate[30]`, `data_bw[29:28]`, `gi_ltf[27:25]`, `data_rate[24:16]`,
///   `stbc[12]`, `ldpc[11]`, `disdatafb[10]`, `port[6:4]`
/// - `info1`: `tx_cnt_lmt_en[31]`, `tx_cnt_lmt[30:25]`, `data_retry_lowest_rate[24:16]`,
///   `ampdu_num[7:0]`
/// - `info2`: `ampdu_density[20:18]`
/// - `info3`: `no_ack[12]`, `spe_rpt[10]`
/// - `info4`: `hw_rts_en[31]`, `rts_en[27]`, `sw_define[3:0]`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89TxDesc {
    /// Raw 802.11 payload length in bytes (`body2[13:0]`).
    pub txpktsize: u16,
    /// Payload byte offset from start of descriptor (`body0[31:24]`, always `48` for USB).
    pub wp_offset: u8,
    /// 802.11 header + LLC length in 2-byte units (`body0[15:11]`).
    pub hdr_llc_len: u8,
    /// Firmware download packet flag (`body0 BIT(20)`).
    pub fw_dl: bool,
    /// Queue selector (`body2[22:17]`: `0x00` = BE0, `0x12` = B0_MGMT).
    pub qsel: u8,
    /// Hardware MACID (`body2[30:24]`).
    pub mac_id: u8,
    /// `true` when the 24-byte TXWD info extension is present (`body0 BIT(22)`).
    pub wdinfo_en: bool,
    /// DMA channel (`body0[19:16]`).
    pub ch_dma: u8,
    /// Enable A-MPDU aggregation (`body3 BIT(12)`).
    pub agg_en: bool,
    /// Disable hardware rate fallback (`info0 BIT(10)`).
    pub disdatafb: bool,
    /// Enable LDPC coding (`info0 BIT(11)`).
    pub ldpc: bool,
    /// Force explicit `data_rate` (`info0 BIT(30)`).
    pub use_rate: bool,
    /// 9-bit `rtw89` hardware rate code (`info0[24:16]`: Legacy/HT/VHT/HE).
    pub data_rate: u16,
    /// Channel bandwidth (`info0[29:28]`: `0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub data_bw: u8,
    /// Guard interval / LTF mode (`info0[27:25]`: `0` = normal, `1` = SGI / 0.8us HE).
    pub gi_ltf: u8,
    /// Bounded retry count limit enable (`info1 BIT(31)`).
    pub tx_cnt_lmt_en: bool,
    /// Bounded retry count limit (`info1[30:25]`, e.g. `4` for unicast AWDL data).
    pub tx_cnt_lmt: u8,
    /// Lowest fallback retry rate (`info1[24:16]`, `0x004` = OFDM 6 Mbps on 5 GHz).
    pub data_retry_lowest_rate: u16,
    /// Max A-MPDU aggregation count (`info1[7:0]`).
    pub ampdu_num: u8,
    /// A-MPDU density (`info2[20:18]`).
    pub ampdu_density: u8,
    /// Suppress MAC ACK wait (`info3 BIT(12)`).
    pub no_ack: bool,
    /// Enable software RTS (`info4 BIT(27)` — always `false` for AWDL frames).
    pub rts_en: bool,
    /// Enable hardware RTS (`info4 BIT(31)` — always `false` for AWDL frames).
    pub hw_rts_en: bool,
    /// 12-bit software sequence number (`body3[11:0]`).
    pub sw_seq: u16,
    /// 16-bit XOR checksum over the 24-byte TXWD body (`body5[15:0]`).
    pub checksum: u16,
}

impl Rtw89TxDesc {
    /// Builds an [`Rtw89TxDesc`] from RAL [`FrameMeta`] and raw 802.11 `payload`.
    ///
    /// Enforces AWDL TX invariants: `rts_en = false`, `hw_rts_en = false`, bounded retry limit
    /// (`tx_cnt_lmt_en = true`, `tx_cnt_lmt = 4`) for unicast data frames, and 5 GHz OFDM
    /// lowest retry rate (`0x004`).
    pub fn from_frame_meta(meta: &FrameMeta, payload: &[u8]) -> Result<Self> {
        if payload.is_empty() || payload.len() > MAX_FRAME_PAYLOAD_LEN || payload.len() > 0x3FFF {
            return Err(UsbRadioError::Descriptor(format!(
                "invalid rtw89 TX payload length: {}",
                payload.len()
            )));
        }
        let fc0 = payload[0];
        let is_mgmt = (fc0 & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
        let bmc = payload.len() >= 5 && (payload[4] & 0x01) != 0;
        let no_ack = meta.flags.contains(FrameFlags::INJECT_NO_ACK) || bmc;
        let bounded_uc = !is_mgmt && !no_ack;
        let ch_dma = if is_mgmt {
            Rtw89ChDma::Ch8Mgmt as u8
        } else {
            Rtw89ChDma::Ch0Be as u8
        };
        let hdr_llc_len = if !is_mgmt && (fc0 & 0x8C) == 0x88 {
            13 // 26-byte QoS Data header / 2
        } else {
            12 // 24-byte Mgmt/Data header / 2
        };
        let data_rate = rtw89_encode_rate(meta);
        let ldpc = bounded_uc
            && (meta.flags.contains(FrameFlags::VHT) || meta.flags.contains(FrameFlags::HE));

        Ok(Self {
            txpktsize: payload.len() as u16,
            wp_offset: RTW89_TX_DESC_SIZE as u8,
            hdr_llc_len,
            fw_dl: false,
            qsel: if is_mgmt { 0x12 } else { 0x00 },
            mac_id: 0,
            wdinfo_en: true,
            ch_dma,
            agg_en: bounded_uc,
            disdatafb: is_mgmt,
            ldpc,
            use_rate: meta.rate_mbps > 0 || is_mgmt,
            data_rate,
            data_bw: meta.bandwidth.to_wire_byte(),
            gi_ltf: u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
            tx_cnt_lmt_en: bounded_uc || meta.flags.contains(FrameFlags::INJECT_NO_ACK),
            tx_cnt_lmt: if bounded_uc {
                RTW89_AWDL_UNICAST_RETRY_LIMIT
            } else {
                0
            },
            data_retry_lowest_rate: RTW89_RATE_OFDM_6M,
            ampdu_num: if bounded_uc { 0x3F } else { 0 },
            ampdu_density: if bounded_uc { 2 } else { 0 },
            no_ack,
            rts_en: false,
            hw_rts_en: false,
            sw_seq: 0,
            checksum: 0,
        })
    }

    /// Serializes this 48-byte `rtw89` USB TXWD (`24B body + 24B info`) with computed XOR checksum.
    pub fn encode(&self) -> [u8; RTW89_TX_DESC_SIZE] {
        let mut w = [0u32; 12];

        // TXWD Body (Words 0..6, 24 bytes — upstream `rtw89_txwd_body`)
        w[0] = ((self.wp_offset as u32) << 24)
            | ((self.wdinfo_en as u32) << 22)
            | ((self.fw_dl as u32) << 20)
            | (((self.ch_dma as u32) & 0x0F) << 16)
            | (((self.hdr_llc_len as u32) & 0x1F) << 11);
        w[2] = ((self.txpktsize as u32) & 0x3FFF)
            | (((self.qsel as u32) & 0x3F) << 17)
            | (((self.mac_id as u32) & 0x7F) << 24);
        w[3] = ((self.sw_seq as u32) & 0x0FFF) | ((self.agg_en as u32) << 12);

        // TXWD Info extension (Words 6..12, 24 bytes — upstream `rtw89_txwd_info`)
        if self.wdinfo_en {
            w[6] = ((self.disdatafb as u32) << 10)
                | ((self.ldpc as u32) << 11)
                | (((self.data_rate as u32) & 0x01FF) << 16)
                | (((self.gi_ltf as u32) & 0x07) << 25)
                | (((self.data_bw as u32) & 0x03) << 28)
                | ((self.use_rate as u32) << 30);
            w[7] = (self.ampdu_num as u32)
                | (((self.data_retry_lowest_rate as u32) & 0x01FF) << 16)
                | (((self.tx_cnt_lmt as u32) & 0x3F) << 25)
                | ((self.tx_cnt_lmt_en as u32) << 31);
            w[8] = ((self.ampdu_density as u32) & 0x07) << 18;
            w[9] = (self.no_ack as u32) << 12;
            w[10] = ((self.rts_en as u32) << 27) | ((self.hw_rts_en as u32) << 31);
        }

        let mut buf = [0u8; RTW89_TX_DESC_SIZE];
        for (i, word) in w.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }

        // Body Word 5 low 16 bits holds the 16-bit XOR checksum over the 24-byte TXWD body.
        let csum = rtw_tx_desc_checksum(&buf[..24]);
        buf[20..22].copy_from_slice(&csum.to_le_bytes());
        buf
    }

    /// Decodes a 48-byte little-endian `rtw89` USB TXWD descriptor and verifies its XOR checksum.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_TX_DESC_SIZE {
            return Err(UsbRadioError::Descriptor(format!(
                "truncated rtw89 TX descriptor: {} < {RTW89_TX_DESC_SIZE}",
                raw.len()
            )));
        }

        let mut w = [0u32; 12];
        for (i, slot) in w.iter_mut().enumerate() {
            let off = i * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }

        let checksum = (w[5] & 0xFFFF) as u16;
        let mut body_copy = [0u8; 24];
        body_copy.copy_from_slice(&raw[..24]);
        body_copy[20] = 0;
        body_copy[21] = 0;
        let expected_csum = rtw_tx_desc_checksum(&body_copy);
        if checksum != expected_csum {
            return Err(UsbRadioError::Descriptor(format!(
                "rtw89 TX descriptor checksum mismatch: expected 0x{expected_csum:04x}, got 0x{checksum:04x}"
            )));
        }

        let wp_offset = ((w[0] >> 24) & 0xFF) as u8;
        if (wp_offset as usize) < RTW89_TX_DESC_SIZE {
            return Err(UsbRadioError::Descriptor(format!(
                "invalid rtw89 TX descriptor offset: {wp_offset}"
            )));
        }

        let wdinfo_en = ((w[0] >> 22) & 1) != 0;
        Ok(Self {
            txpktsize: (w[2] & 0x3FFF) as u16,
            wp_offset,
            hdr_llc_len: ((w[0] >> 11) & 0x1F) as u8,
            fw_dl: ((w[0] >> 20) & 1) != 0,
            qsel: ((w[2] >> 17) & 0x3F) as u8,
            mac_id: ((w[2] >> 24) & 0x7F) as u8,
            wdinfo_en,
            ch_dma: ((w[0] >> 16) & 0x0F) as u8,
            agg_en: ((w[3] >> 12) & 1) != 0,
            disdatafb: wdinfo_en && ((w[6] >> 10) & 1) != 0,
            ldpc: wdinfo_en && ((w[6] >> 11) & 1) != 0,
            use_rate: wdinfo_en && ((w[6] >> 30) & 1) != 0,
            data_rate: if wdinfo_en {
                ((w[6] >> 16) & 0x01FF) as u16
            } else {
                0
            },
            data_bw: if wdinfo_en {
                ((w[6] >> 28) & 0x03) as u8
            } else {
                0
            },
            gi_ltf: if wdinfo_en {
                ((w[6] >> 25) & 0x07) as u8
            } else {
                0
            },
            tx_cnt_lmt_en: wdinfo_en && ((w[7] >> 31) & 1) != 0,
            tx_cnt_lmt: if wdinfo_en {
                ((w[7] >> 25) & 0x3F) as u8
            } else {
                0
            },
            data_retry_lowest_rate: if wdinfo_en {
                ((w[7] >> 16) & 0x01FF) as u16
            } else {
                0
            },
            ampdu_num: if wdinfo_en { (w[7] & 0xFF) as u8 } else { 0 },
            ampdu_density: if wdinfo_en {
                ((w[8] >> 18) & 0x07) as u8
            } else {
                0
            },
            no_ack: wdinfo_en && ((w[9] >> 12) & 1) != 0,
            rts_en: wdinfo_en && ((w[10] >> 27) & 1) != 0,
            hw_rts_en: wdinfo_en && ((w[10] >> 31) & 1) != 0,
            sw_seq: (w[3] & 0x0FFF) as u16,
            checksum,
        })
    }
}

// ---------------------------------------------------------------------------
// 32-byte `rtw89` Long RX Descriptor (exact upstream AX/BE `Rtw89RxDescV1`)
// ---------------------------------------------------------------------------

/// Structured representation of the 32-byte little-endian `rtw89` long RX descriptor
/// backed directly by [`justdrop_radio_proto::rtw89_desc::Rtw89RxDescV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89RxDesc {
    /// Received 802.11 payload length in bytes (`dw0[13:0]`, may include 4-byte FCS).
    pub rxd_len: u16,
    /// Padding shift in 2-byte units between `drv_info` and 802.11 payload (`dw0[15:14]`, byte shift = `shift * 2`).
    pub shift: u8,
    /// Driver info length in 8-byte units (`dw0[30:28]`).
    pub drv_info_size: u8,
    /// Packet type (`dw0[27:24]`: `0`=Wi-Fi, `1`=PPDU_STAT, `6`=TX_RPT, `10`=C2H).
    pub rpkttype: u8,
    /// `true` for 32-byte long RXD (`dw0 BIT(31)`).
    pub long_rxd: bool,
    /// `true` if the hardware flagged a CRC-32 / FCS error (`dw3 BIT(9)`).
    pub crc32_err: bool,
    /// `true` if the hardware flagged an ICV decryption error (`dw3 BIT(10)`).
    pub icv_err: bool,
    /// Channel bandwidth (`dw1[31:29]`: `0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub bw: u8,
    /// Guard interval / LTF mode (`dw1[27:25]`).
    pub gi_ltf: u8,
    /// 9-bit `rtw89` hardware RX rate code (`dw1[24:16]`).
    pub data_rate: u16,
    /// 32-bit free-running microsecond hardware timestamp (`dw2[31:0]`).
    pub freerun_cnt: u32,
    /// Frame was received inside an A-MPDU (`dw3 BIT(3)`).
    pub ampdu: bool,
    /// Address-1 unicast match (`dw3 BIT(0)`).
    pub a1_match: bool,
}

impl Rtw89RxDesc {
    /// Returns the wire descriptor length in bytes (`32` for long RXD, `16` for short RXD).
    pub const fn rxd_size(&self) -> usize {
        if self.long_rxd {
            RTW89_RX_DESC_SIZE
        } else {
            RTW89_RX_DESC_SHORT_SIZE
        }
    }

    /// Serializes this descriptor into its exact 32-byte little-endian upstream AX/BE long RXD wire layout.
    pub fn encode(&self) -> [u8; RTW89_RX_DESC_SIZE] {
        Rtw89RxDescV1 {
            pkt_size: self.rxd_len,
            shift: self.shift,
            drv_info_size: self.drv_info_size,
            pkt_type: self.rpkttype,
            long_rxd: self.long_rxd,
            crc32_err: self.crc32_err,
            icv_err: self.icv_err,
            bw: self.bw,
            gi_ltf: self.gi_ltf,
            data_rate: self.data_rate,
            freerun_cnt: self.freerun_cnt,
            ampdu: self.ampdu,
            a1_match: self.a1_match,
            ..Rtw89RxDescV1::default()
        }
        .encode_long()
    }

    /// Serializes this descriptor into its exact 16-byte little-endian upstream AX/BE short RXD wire layout
    /// (`long_rxd` cleared, matching hardware `PPDU_STAT` / `C2H` descriptors).
    pub fn encode_short(&self) -> [u8; RTW89_RX_DESC_SHORT_SIZE] {
        let full = Rtw89RxDescV1 {
            pkt_size: self.rxd_len,
            shift: self.shift,
            drv_info_size: self.drv_info_size,
            pkt_type: self.rpkttype,
            long_rxd: false,
            crc32_err: self.crc32_err,
            icv_err: self.icv_err,
            bw: self.bw,
            gi_ltf: self.gi_ltf,
            data_rate: self.data_rate,
            freerun_cnt: self.freerun_cnt,
            ampdu: self.ampdu,
            a1_match: self.a1_match,
            ..Rtw89RxDescV1::default()
        }
        .encode_long();
        let mut out = [0u8; RTW89_RX_DESC_SHORT_SIZE];
        out.copy_from_slice(&full[..RTW89_RX_DESC_SHORT_SIZE]);
        out
    }

    /// Decodes a 16-byte short (`long_rxd == false`) or 32-byte long (`long_rxd == true`)
    /// little-endian `rtw89` AX/BE RX descriptor.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let d = Rtw89RxDescV1::decode(raw).map_err(UsbRadioError::Descriptor)?;
        Ok(Self {
            rxd_len: d.pkt_size,
            shift: d.shift,
            drv_info_size: d.drv_info_size,
            rpkttype: d.pkt_type,
            long_rxd: d.long_rxd,
            crc32_err: d.crc32_err,
            icv_err: d.icv_err,
            bw: d.bw,
            gi_ltf: d.gi_ltf,
            data_rate: d.data_rate,
            freerun_cnt: d.freerun_cnt,
            ampdu: d.ampdu,
            a1_match: d.a1_match,
        })
    }
}

// ---------------------------------------------------------------------------
// Realtek RTL8912AU / RTL8922AU Driver Implementation
// ---------------------------------------------------------------------------

/// Environment variable enabling experimental radio backends whose silicon BB/RF/PLL bringup
/// is incomplete (`RTL8912AU` USB). Set `JUSTDROP_EXPERIMENTAL_RADIO=1` to bypass the fail-fast
/// guard during lab bringup.
pub const EXPERIMENTAL_RADIO_ENV: &str = "JUSTDROP_EXPERIMENTAL_RADIO";

/// Returns `true` if [`EXPERIMENTAL_RADIO_ENV`] is explicitly set to a truthy value
/// (`1`, `true`, `yes`, or `on`, case-insensitive).
pub fn is_experimental_radio_enabled() -> bool {
    matches!(
        std::env::var(EXPERIMENTAL_RADIO_ENV)
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// Realtek RTL8912AU / RTL8922AU (`rtw89`, Wi-Fi 6/7) user-mode WinUSB radio driver.
///
/// **Bringup notice**: Realtek RTL8912AU USB BB/RF/PLL initialization and channel tuning are
/// incomplete on live silicon. By default, [`UsbRadioDriver::init_and_load_firmware`],
/// [`UsbRadioDriver::set_channel`], and [`UsbRadioDriver::start`] fail fast with an explicit
/// error unless opted in via [`Self::with_experimental`] or `JUSTDROP_EXPERIMENTAL_RADIO=1`.
pub struct Rtl8912auDriver<T: UsbTransport> {
    transport: T,
    initialized: AtomicBool,
    powered_on: AtomicBool,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    last_rssi_dbm: AtomicI8,
    mac_address: Mutex<[u8; 6]>,
    efuse: Mutex<Rtw89Efuse>,
    strip_fcs: bool,
    experimental_enabled: bool,
}

impl<T: UsbTransport> Rtl8912auDriver<T> {
    /// Creates a new [`Rtl8912auDriver`] wrapping `transport`.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            initialized: AtomicBool::new(false),
            powered_on: AtomicBool::new(false),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            last_rssi_dbm: AtomicI8::new(-55),
            mac_address: Mutex::new(RTW89_DEFAULT_MAC),
            efuse: Mutex::new(Rtw89Efuse::default()),
            strip_fcs: true,
            experimental_enabled: false,
        }
    }

    /// Explicitly enables or disables experimental bringup-incomplete operations for this
    /// driver instance (equivalent to setting `JUSTDROP_EXPERIMENTAL_RADIO=1` for lab/CI use).
    pub fn with_experimental(mut self, enabled: bool) -> Self {
        self.experimental_enabled = enabled;
        self
    }

    /// Returns `true` if experimental bringup mode is enabled via [`Self::with_experimental`]
    /// or `JUSTDROP_EXPERIMENTAL_RADIO=1`.
    pub fn is_experimental_enabled(&self) -> bool {
        self.experimental_enabled || is_experimental_radio_enabled()
    }

    fn ensure_experimental_bringup_allowed(&self, operation: &str) -> Result<()> {
        if self.is_experimental_enabled() {
            return Ok(());
        }
        Err(UsbRadioError::InvalidState(format!(
            "RTL8912AU USB radio bringup is incomplete (BE-MAC BB/RF/PLL initialization and RF channel \
             tuning are not yet verified on live silicon; refusing '{operation}' to avoid silent \
             no-op operation). Use a hardware-verified RTL8812BU / RTL8822BU Tier 1 USB adapter, \
             or set {EXPERIMENTAL_RADIO_ENV}=1 for experimental lab bringup."
        )))
    }

    /// Borrows the underlying [`UsbTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns the parsed eFuse parameters (populated during `init_and_load_firmware` or `read_efuse`).
    pub fn efuse(&self) -> Rtw89Efuse {
        self.efuse.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns `true` if the adapter is currently powered on.
    pub fn is_powered_on(&self) -> bool {
        self.powered_on.load(Ordering::Acquire)
    }

    /// Reads an 8-bit register via `RTW89_USB_CMD_REQ`.
    pub fn read8(&self, addr: u16) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.transport
            .vendor_read(RTW89_USB_CMD_REQ, addr, RTW89_USB_CMD_IDX, &mut buf)?;
        Ok(buf[0])
    }

    /// Reads a 16-bit little-endian register via `RTW89_USB_CMD_REQ`.
    pub fn read16(&self, addr: u16) -> Result<u16> {
        let mut buf = [0u8; 2];
        self.transport
            .vendor_read(RTW89_USB_CMD_REQ, addr, RTW89_USB_CMD_IDX, &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }

    /// Reads a 32-bit little-endian register via `RTW89_USB_CMD_REQ`.
    pub fn read32(&self, addr: u16) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.transport
            .vendor_read(RTW89_USB_CMD_REQ, addr, RTW89_USB_CMD_IDX, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Writes an 8-bit register via `RTW89_USB_CMD_REQ`.
    pub fn write8(&self, addr: u16, val: u8) -> Result<()> {
        self.transport
            .vendor_write(RTW89_USB_CMD_REQ, addr, RTW89_USB_CMD_IDX, &[val])?;
        Ok(())
    }

    /// Writes a 16-bit little-endian register via `RTW89_USB_CMD_REQ`.
    pub fn write16(&self, addr: u16, val: u16) -> Result<()> {
        self.transport.vendor_write(
            RTW89_USB_CMD_REQ,
            addr,
            RTW89_USB_CMD_IDX,
            &val.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Writes a 32-bit little-endian register via `RTW89_USB_CMD_REQ`.
    pub fn write32(&self, addr: u16, val: u32) -> Result<()> {
        self.transport.vendor_write(
            RTW89_USB_CMD_REQ,
            addr,
            RTW89_USB_CMD_IDX,
            &val.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Runs the verified BSD-3-Clause `rtw89` USB power-on sequence.
    pub fn power_on(&mut self) -> Result<()> {
        // Release EB2CORE isolation, assert WLON & trigger MAC power-on FSM.
        let iso = self.read16(regs::R_AX_SYS_ISO_CTRL)?;
        self.write16(regs::R_AX_SYS_ISO_CTRL, iso & !regs::B_AX_ISO_EB2CORE)?;

        let pw = self.read32(regs::R_AX_SYS_PW_CTRL)?;
        self.write32(
            regs::R_AX_SYS_PW_CTRL,
            pw | regs::B_AX_EN_WLON | regs::B_AX_APFN_ONMAC,
        )?;
        let mut ready = false;
        for attempt in 0..200u32 {
            let cur = self.read32(regs::R_AX_SYS_PW_CTRL)?;
            if (cur & regs::B_AX_APFN_ONMAC) == 0 && (cur & regs::B_AX_RDY_SYSPWR) != 0 {
                ready = true;
                break;
            }
            if attempt >= 4 {
                std::thread::sleep(Duration::from_micros(50));
            }
        }
        if !ready {
            return Err(UsbRadioError::Transport(
                "RTL8912AU power-on FSM timeout (R_AX_SYS_PW_CTRL)".to_string(),
            ));
        }

        // Enable WCPU clock, release BB resets, and enable platform / WCPU.
        let clk = self.read32(regs::R_AX_SYS_CLK_CTRL)?;
        self.write32(regs::R_AX_SYS_CLK_CTRL, clk | (1 << 14))?;
        self.write16(regs::R_AX_SYS_FUNC_EN, 0xF7FF)?;
        self.write8(regs::R_AX_PLATFORM_ENABLE, 0x0F)?;
        self.powered_on.store(true, Ordering::Release);
        Ok(())
    }

    /// Runs the verified BSD-3-Clause `rtw89` USB power-off sequence.
    pub fn power_off(&mut self) -> Result<()> {
        self.running.store(false, Ordering::Release);
        self.transport.set_rx_streaming(false);
        self.write32(regs::R_AX_RX_FLTR_OPT, 0)?;
        self.write32(regs::R_AX_CTRL_FLTR, 0)?;
        self.write32(regs::R_AX_MGNT_FLTR, 0)?;
        self.write32(regs::R_AX_DATA_FLTR, 0)?;
        self.write32(regs::R_AX_CMAC_FUNC_EN, 0)?;

        let pw = self.read32(regs::R_AX_SYS_PW_CTRL)?;
        self.write32(regs::R_AX_SYS_PW_CTRL, pw | regs::B_AX_APFM_OFFMAC)?;
        for attempt in 0..200u32 {
            let cur = self.read32(regs::R_AX_SYS_PW_CTRL)?;
            if (cur & regs::B_AX_APFM_OFFMAC) == 0 {
                break;
            }
            if attempt >= 4 {
                std::thread::sleep(Duration::from_micros(50));
            }
        }
        self.powered_on.store(false, Ordering::Release);
        Ok(())
    }

    fn set_efuse_pwr_cut_ddv(&self, enable: bool) -> Result<()> {
        if enable {
            let pmc = self.read8(regs::R_AX_PMC_CTRL)?;
            self.write8(regs::R_AX_PMC_CTRL, pmc | (1 << 2))?;
            let iso = self.read16(regs::R_AX_SYS_ISO_CTRL)?;
            self.write16(regs::R_AX_SYS_ISO_CTRL, iso | regs::B_AX_PWC_EV2EF_B14)?;
            let iso = self.read16(regs::R_AX_SYS_ISO_CTRL)?;
            self.write16(
                regs::R_AX_SYS_ISO_CTRL,
                (iso | regs::B_AX_PWC_EV2EF_B15) & !regs::B_AX_ISO_EB2CORE,
            )?;
        } else {
            let iso = self.read16(regs::R_AX_SYS_ISO_CTRL)?;
            self.write16(
                regs::R_AX_SYS_ISO_CTRL,
                (iso | regs::B_AX_ISO_EB2CORE) & !regs::B_AX_PWC_EV2EF_B15,
            )?;
            let iso = self.read16(regs::R_AX_SYS_ISO_CTRL)?;
            self.write16(regs::R_AX_SYS_ISO_CTRL, iso & !regs::B_AX_PWC_EV2EF_B14)?;
            let pmc = self.read8(regs::R_AX_PMC_CTRL)?;
            self.write8(regs::R_AX_PMC_CTRL, pmc & !(1 << 2))?;
        }
        Ok(())
    }

    fn read_physical_efuse_byte(&self, addr: u16) -> Result<Option<u8>> {
        let cmd = (((addr as u32) & 0x07FF) << 16) & !regs::B_AX_EF_RDY;
        self.write32(regs::R_AX_EFUSE_CTRL, cmd)?;
        for attempt in 0..32u32 {
            let ctl = self.read32(regs::R_AX_EFUSE_CTRL)?;
            if (ctl & regs::B_AX_EF_RDY) != 0 {
                return Ok(Some((ctl & 0xFF) as u8));
            }
            if attempt >= 4 {
                std::thread::sleep(Duration::from_micros(20));
            }
        }
        Ok(None)
    }

    /// Reads and parses the `rtw89` DDV physical/logical eFuse map (MAC address, RFE type,
    /// crystal trim), falling back gracefully to safe defaults on blank mock transport.
    pub fn read_efuse(&mut self) -> Result<Rtw89Efuse> {
        self.set_efuse_pwr_cut_ddv(true)?;
        let res = (|| -> Result<Rtw89Efuse> {
            let sec = RTW89_SEC_CTRL_EFUSE_SIZE;
            let limit = RTW89_PHYSICAL_EFUSE_SIZE - sec;
            let mut phy = vec![0x00u8; sec];
            let mut addr = sec;

            while addr + 1 < limit {
                let Some(hdr1) = self.read_physical_efuse_byte(addr as u16)? else {
                    return Ok(Rtw89Efuse::default());
                };
                let Some(hdr2) = self.read_physical_efuse_byte((addr + 1) as u16)? else {
                    return Ok(Rtw89Efuse::default());
                };
                phy.push(hdr1);
                phy.push(hdr2);
                addr += 2;
                if hdr1 == 0xFF || hdr2 == 0xFF {
                    break;
                }
                let active_words = (!(hdr2 & 0x0F) & 0x0F).count_ones() as usize;
                for _ in 0..(active_words * 2) {
                    if addr >= limit {
                        break;
                    }
                    let Some(b) = self.read_physical_efuse_byte(addr as u16)? else {
                        return Ok(Rtw89Efuse::default());
                    };
                    phy.push(b);
                    addr += 1;
                }
            }
            // Detect completely blank (all 0x00 or all 0xFF) physical eFuse -> safe defaults.
            let payload_region = &phy[sec..];
            if payload_region.is_empty()
                || payload_region.iter().all(|&b| b == 0x00)
                || payload_region.iter().all(|&b| b == 0xFF)
            {
                return Ok(Rtw89Efuse::default());
            }
            phy.resize(phy.len() + sec, 0xFF);

            let logical = decode_rtw89_logical_efuse(&phy, sec, RTW89_LOGICAL_EFUSE_SIZE)?;
            Ok(parse_rtw89_logical_efuse(&logical))
        })();
        let _ = self.set_efuse_pwr_cut_ddv(false);

        let parsed = res?;
        if let Ok(mut guard) = self.efuse.lock() {
            *guard = parsed.clone();
        }
        if parsed.valid
            && validate_unicast_mac(parsed.mac_addr).is_ok()
            && let Ok(mut mac_guard) = self.mac_address.lock()
        {
            *mac_guard = parsed.mac_addr;
        }
        Ok(parsed)
    }

    /// Applies the proven tight AWDL RX filter configuration (preserving IPv6 mDNS multicast
    /// `33:33:...`, broadcast AWDL PSF, and unicast AWDL Action/Data while dropping foreign
    /// unicast and Control noise).
    fn apply_awdl_rx_filter(&self) -> Result<()> {
        self.write8(regs::R_AX_RCR, 0x01)?;
        self.write16(regs::R_AX_PLCP_HDR_FLTR, regs::PLCP_HDR_FLTR_DEFAULT)?;
        self.write32(regs::R_AX_CTRL_FLTR, regs::RX_FLTR_CTRL_NONE)?;
        self.write32(regs::R_AX_MGNT_FLTR, regs::RX_FLTR_MGNT_ACTION_ONLY)?;
        self.write32(regs::R_AX_DATA_FLTR, regs::RX_FLTR_DATA_ONLY)?;
        self.write32(regs::R_AX_RX_FLTR_OPT, regs::RX_FLTR_AWDL_MONITOR)?;
        self.write32(regs::R_AX_PPDU_STAT, regs::PPDU_STAT_EN_ALL)?;
        Ok(())
    }

    fn cmac_init(&self) -> Result<()> {
        self.write32(regs::R_AX_CMAC_FUNC_EN, regs::CMAC_ENABLE_ALL)?;
        self.write32(regs::R_AX_CK_EN, regs::CMAC_CLK_EN_ALL)?;
        self.write8(regs::R_AX_PTCL_COMMON_SETTING_0, 0x1F)?;
        // Enable Port 0 TSF & Address CAM (128 entries).
        self.write32(regs::R_AX_PORT_CFG_P0, (1 << 2) | (1 << 3))?;
        self.write32(regs::R_AX_ADDR_CAM_CTRL, (0x7F << 16) | 1)?;
        self.write32(regs::R_AX_CCA_CONTROL, 0x7121_00FF)?;
        self.apply_awdl_rx_filter()
    }

    /// Builds a synthetic `rtw89` USB Bulk IN packet (32-byte long AX/BE RXD + 8-byte
    /// `Rtw89PhyStsHdr` carrying `rssi_dbm` + 802.11 payload + optional 4-byte dummy FCS)
    /// for testing and simulation.
    pub fn build_rx_packet(meta: &FrameMeta, payload: &[u8], append_fcs: bool) -> Vec<u8> {
        Self::build_rx_packet_with_shift(meta, payload, 0, append_fcs)
    }

    /// Builds a synthetic `rtw89` USB Bulk IN packet with explicit `shift` (`0..=3`, 2-byte units).
    pub fn build_rx_packet_with_shift(
        meta: &FrameMeta,
        payload: &[u8],
        shift: u8,
        append_fcs: bool,
    ) -> Vec<u8> {
        let shift = shift & 0x03;
        let shift_bytes = (shift as usize) * 2;
        let rxd_len = payload.len() + if append_fcs { 4 } else { 0 };
        let desc = Rtw89RxDesc {
            rxd_len: rxd_len as u16,
            shift,
            drv_info_size: 1, // 1 * 8 = 8-byte Rtw89PhyStsHdr
            rpkttype: 0,      // Wi-Fi data/mgmt frame
            long_rxd: true,
            crc32_err: false,
            icv_err: false,
            bw: meta.bandwidth.to_wire_byte(),
            gi_ltf: u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
            data_rate: rtw89_encode_rate(meta),
            freerun_cnt: meta.timestamp_us as u32,
            ampdu: false,
            a1_match: true,
        };
        let rssi_raw = (((meta.rssi_dbm as i16 + 110).clamp(0, 110) as u16) << 1).min(255) as u8;
        let phy_hdr = Rtw89PhyStsHdr {
            ie_map: 0x01,
            hdr_2_en: false,
            valid: true,
            len_8b: 1,
            rssi_avg: rssi_raw,
            rssi_a: rssi_raw,
            rssi_b: rssi_raw,
        };

        let mut out =
            Vec::with_capacity(RTW89_RX_DESC_SIZE + RTW89_PHY_STS_HDR_SIZE + shift_bytes + rxd_len);
        out.extend_from_slice(&desc.encode());
        out.extend_from_slice(&phy_hdr.encode());
        out.resize(out.len() + shift_bytes, 0);
        out.extend_from_slice(payload);
        if append_fcs {
            out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        }
        out
    }

    /// Builds a synthetic `rtw89` `PPDU_STAT` (`rpkttype = 1`) Bulk IN packet carrying a 16-byte
    /// short RXD (`long_rxd = false`, matching real AX/BE silicon) and an `Rtw89PhyStsHdr` RSSI
    /// update (for testing real-hardware PPDU status filtering & RSSI).
    pub fn build_ppdu_stat_packet(rssi_dbm: i8) -> Vec<u8> {
        let rssi_raw = (((rssi_dbm as i16 + 110).clamp(0, 110) as u16) << 1).min(255) as u8;
        let phy_hdr = Rtw89PhyStsHdr {
            ie_map: 0x01,
            hdr_2_en: false,
            valid: true,
            len_8b: 1,
            rssi_avg: rssi_raw,
            rssi_a: rssi_raw,
            rssi_b: rssi_raw,
        };
        let desc = Rtw89RxDesc {
            rxd_len: RTW89_PHY_STS_HDR_SIZE as u16,
            shift: 0,
            drv_info_size: 0,
            rpkttype: 1, // RTW89_RX_TYPE_PPDU_STAT
            long_rxd: false,
            crc32_err: false,
            icv_err: false,
            bw: 2,
            gi_ltf: 0,
            data_rate: 0,
            freerun_cnt: 0,
            ampdu: false,
            a1_match: false,
        };
        let mut out = Vec::with_capacity(RTW89_RX_DESC_SHORT_SIZE + RTW89_PHY_STS_HDR_SIZE);
        out.extend_from_slice(&desc.encode_short());
        out.extend_from_slice(&phy_hdr.encode());
        out
    }
}

impl<T: UsbTransport> UsbRadioDriver for Rtl8912auDriver<T> {
    fn chip_info(&self) -> ChipInfo {
        let info = self.transport.device_info();
        ChipInfo {
            chipset: UsbChipset::Rtl8912au,
            name: "RTL8912AU",
            family: "rtw89",
            tx_desc_size: RTW89_TX_DESC_SIZE,
            rx_desc_size: RTW89_RX_DESC_SIZE,
            vid: info.vid,
            pid: info.pid,
            supports_he: true,
        }
    }

    fn capabilities(&self) -> RadioCapabilities {
        let mac = self
            .mac_address
            .lock()
            .map(|g| *g)
            .unwrap_or(RTW89_DEFAULT_MAC);
        build_usb_capabilities("RTL8912AU", true, 4_194_303, mac)
    }

    fn init_and_load_firmware(&mut self, fw: &VerifiedFirmware) -> Result<()> {
        self.ensure_experimental_bringup_allowed("init_and_load_firmware")?;
        if fw.chipset != UsbChipset::Rtl8912au {
            return Err(UsbRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!("expected RTL8912AU firmware, got {}", fw.chipset),
            });
        }

        // 1. Power-on AX/BE-MAC and read DDV eFuse.
        self.power_on()?;
        let _efuse = self.read_efuse()?;

        // 2. Prepare WCPU and stream firmware chunks wrapped with 48-byte TXWD over Bulk OUT.
        self.write32(regs::R_AX_WCPU_FW_CTRL, 0x0000_0003)?;
        let fw_pipe = self
            .transport
            .endpoints()
            .bulk_out_hi
            .unwrap_or(self.transport.endpoints().bulk_out_be);

        for chunk in fw.data.chunks(RTW89_FW_CHUNK_BYTES) {
            let mut packet = Vec::with_capacity(RTW89_TX_DESC_SIZE + chunk.len());
            let fw_desc = Rtw89TxDesc {
                txpktsize: chunk.len() as u16,
                wp_offset: RTW89_TX_DESC_SIZE as u8,
                fw_dl: true,
                wdinfo_en: true,
                ch_dma: Rtw89ChDma::Ch12Fw as u8,
                no_ack: true,
                ..Default::default()
            };
            packet.extend_from_slice(&fw_desc.encode());
            packet.extend_from_slice(chunk);
            let written = self.transport.bulk_out(fw_pipe, &packet)?;
            if written != packet.len() {
                return Err(UsbRadioError::Transport(format!(
                    "short RTL8912AU firmware Bulk OUT write: {written}/{} bytes",
                    packet.len()
                )));
            }
        }

        // 3. Poll real WCPU firmware-ready handshake (NEVER self-write `WCPU_FW_READY` from host).
        let mut fw_ready = false;
        let mut last_status = 0u32;
        for attempt in 0..200u32 {
            let status = self.read32(regs::R_AX_WCPU_FW_CTRL)?;
            last_status = status;
            if (status & regs::WCPU_FW_READY) == regs::WCPU_FW_READY {
                fw_ready = true;
                break;
            }
            if attempt >= 4 {
                std::thread::sleep(Duration::from_micros(250));
            }
        }
        if !fw_ready {
            return Err(UsbRadioError::Transport(format!(
                "RTL8912AU WCPU firmware failed to reach WCPU_FW_READY \
                 (R_AX_WCPU_FW_CTRL=0x{last_status:08X}, expected mask 0x{:08X}); \
                 BE-MAC firmware boot / MFW bringup is incomplete on this adapter",
                regs::WCPU_FW_READY
            )));
        }

        self.cmac_init()?;

        let mac = self
            .mac_address
            .lock()
            .map(|g| *g)
            .unwrap_or(RTW89_DEFAULT_MAC);
        self.set_mac_address(mac)?;
        let ch = self.channel.load(Ordering::Acquire);
        let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        self.set_channel(ch, bw)?;

        self.initialized.store(true, Ordering::Release);
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        self.ensure_experimental_bringup_allowed("set_channel")?;
        let cfg = compute_channel_config(channel, bw)?;
        let bw_code = bw.to_wire_byte();

        // Program WMAC RF bandwidth mode (`R_AX_WMAC_RFMOD`: 0=20M, 1=40M, 2=80M).
        self.write8(regs::R_AX_WMAC_RFMOD, bw_code & 0x03)?;

        // Program TX sub-carrier primary-channel encoding (`R_AX_TX_SUB_CARRIER_VALUE`,
        // bits [3:0] = TXSC_20M, bits [7:4] = TXSC_40M, bits [15:8] reserved/0 for <=80 MHz).
        let txsc = match cfg.bw {
            ChannelBandwidth::Mhz20 => 0,
            ChannelBandwidth::Mhz40 => u32::from(cfg.txsc20 & 0x0F),
            ChannelBandwidth::Mhz80 => {
                u32::from(cfg.txsc20 & 0x0F) | (u32::from(cfg.txsc40 & 0x0F) << 4)
            }
        };
        self.write32(regs::R_AX_TX_SUB_CARRIER_VALUE, txsc)?;

        // Program band & CCK rate check (`R_AX_TXRATE_CHK`: disable CCK & limit RTS to OFDM 6M on 5 GHz).
        let rate_chk: u8 = if cfg.is_2g {
            1 << 4
        } else {
            (1 << 1) | (1 << 0)
        };
        self.write8(regs::R_AX_TXRATE_CHK, rate_chk)?;

        // Program operating channel summary (`R_AX_CH_INFO`: band | pri_idx | bw | center | primary).
        let ch_reg: u32 = ((u32::from(!cfg.is_2g)) << 24)
            | (((cfg.pri_ch_idx_89 as u32) & 0x0F) << 20)
            | (((bw_code as u32) & 0x03) << 16)
            | (((cfg.center_ch as u32) & 0xFF) << 8)
            | ((cfg.primary_ch as u32) & 0xFF);
        self.write32(regs::R_AX_CH_INFO, ch_reg)?;

        self.channel.store(channel, Ordering::Release);
        self.bandwidth.store(bw_code, Ordering::Release);
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        let (lo, hi) = split_mac_le(mac)?;
        self.write32(regs::R_AX_A1_L1, lo)?;
        self.write16(regs::R_AX_A1_H1, hi)?;
        // Program AWDL BSSID (`00:25:00:ff:94:73`) into BSSID CAM register.
        let bssid_lo =
            u32::from_le_bytes([AWDL_BSSID[0], AWDL_BSSID[1], AWDL_BSSID[2], AWDL_BSSID[3]]);
        let bssid_hi = u16::from_le_bytes([AWDL_BSSID[4], AWDL_BSSID[5]]);
        self.write32(regs::R_AX_BSSID_L1, bssid_lo)?;
        self.write16(regs::R_AX_BSSID_H1, bssid_hi)?;
        if let Ok(mut guard) = self.mac_address.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn configure_block_ack(&mut self, config: BlockAckConfig) -> Result<()> {
        let (peer_lo, ctrl) = encode_block_ack_regs(&config)?;
        self.write32(regs::R_AX_BA_CAM_PARAM, peer_lo)?;
        self.write32(regs::R_AX_BA_CAM_CTRL, ctrl)?;
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        self.ensure_experimental_bringup_allowed("start")?;
        if !self.powered_on.load(Ordering::Acquire) {
            self.power_on()?;
            self.cmac_init()?;
            let mac = self
                .mac_address
                .lock()
                .map(|g| *g)
                .unwrap_or(RTW89_DEFAULT_MAC);
            self.set_mac_address(mac)?;
            let ch = self.channel.load(Ordering::Acquire);
            let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
                .unwrap_or(ChannelBandwidth::Mhz80);
            self.set_channel(ch, bw)?;
        } else {
            self.write32(regs::R_AX_CMAC_FUNC_EN, regs::CMAC_ENABLE_ALL)?;
            self.apply_awdl_rx_filter()?;
        }
        self.transport.set_rx_streaming(true);
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.power_off()
    }

    fn encode_tx_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<Vec<u8>> {
        let desc = Rtw89TxDesc::from_frame_meta(meta, payload)?;
        let mut out = Vec::with_capacity(RTW89_TX_DESC_SIZE + payload.len());
        out.extend_from_slice(&desc.encode());
        out.extend_from_slice(payload);
        Ok(out)
    }

    fn decode_rx_frame(&self, raw_usb_packet: &[u8]) -> Result<Vec<RadioFrame>> {
        let active_channel = self.channel.load(Ordering::Acquire);
        let active_bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        decode_rx_packets(
            RTW89_RX_DESC_SHORT_SIZE,
            "rtw89",
            self.strip_fcs,
            raw_usb_packet,
            |remaining| {
                let desc = Rtw89RxDesc::decode(remaining)?;
                let desc_size = desc.rxd_size();
                let drv_info_bytes = (desc.drv_info_size as usize) * 8;
                // Upstream `rtw89` AX/BE RXD `shift` is in 2-byte units (`shift * 2`).
                let shift_bytes = (desc.shift as usize) * 2;
                let payload_start = desc_size + drv_info_bytes + shift_bytes;
                let payload_end = payload_start + (desc.rxd_len as usize);

                // Update RSSI cache when a complete hardware `PPDU_STAT` (`rpkttype == 1`) arrives.
                if desc.rpkttype == 1
                    && payload_end <= remaining.len()
                    && (desc.rxd_len as usize) >= RTW89_PHY_STS_HDR_SIZE
                    && let Some(phy) = Rtw89PhyStsHdr::decode(&remaining[payload_start..])
                    && let Some(dbm) = phy.rssi_dbm()
                {
                    self.last_rssi_dbm.store(dbm, Ordering::Relaxed);
                }

                // `rpkttype == 0` denotes an 802.11 Wi-Fi frame (non-zero is PPDU_STAT / TX_RPT / C2H).
                let meta = (desc.rpkttype == 0 && !desc.crc32_err && !desc.icv_err).then(|| {
                    let bw = ChannelBandwidth::from_wire_byte(desc.bw).unwrap_or(active_bw);
                    let (rate_mbps, mut flags) = rtw89_decode_rate(desc.data_rate, bw);
                    if desc.gi_ltf > 0 {
                        flags |= FrameFlags::SHORT_GI;
                    }
                    // Extract inline `Rtw89PhyStsHdr` from `drv_info` if present, otherwise use last PPDU RSSI.
                    let inline_rssi = if drv_info_bytes >= RTW89_PHY_STS_HDR_SIZE
                        && remaining.len() >= desc_size + RTW89_PHY_STS_HDR_SIZE
                    {
                        Rtw89PhyStsHdr::decode(&remaining[desc_size..]).and_then(|h| h.rssi_dbm())
                    } else {
                        None
                    };
                    let rssi_dbm = if let Some(dbm) = inline_rssi {
                        self.last_rssi_dbm.store(dbm, Ordering::Relaxed);
                        dbm
                    } else {
                        self.last_rssi_dbm.load(Ordering::Relaxed)
                    };
                    FrameMeta {
                        timestamp_us: desc.freerun_cnt as u64,
                        channel: active_channel,
                        bandwidth: bw,
                        rssi_dbm,
                        rate_mbps,
                        flags,
                        payload_len: 0,
                        crc32: 0,
                    }
                });
                Ok(RxParsedDesc {
                    desc_size,
                    drv_info_bytes,
                    shift_bytes,
                    pkt_len: desc.rxd_len as usize,
                    meta,
                })
            },
        )
    }

    fn transmit_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()> {
        transmit_usb_frame(
            self,
            &self.transport,
            &self.running,
            "RTL8912AU",
            meta,
            payload,
        )
    }

    fn transmit_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, UsbRadioError)> {
        if frames.is_empty() {
            return Ok(0);
        }
        if !self.running.load(Ordering::Acquire) {
            return Err((
                0,
                UsbRadioError::InvalidState("RTL8912AU driver is not running".to_string()),
            ));
        }
        let eps = self.transport.endpoints();
        let mut scratch = Vec::with_capacity(RTW89_TX_DESC_SIZE + 1600);
        for (idx, (meta, payload)) in frames.iter().enumerate() {
            let desc = match Rtw89TxDesc::from_frame_meta(meta, payload) {
                Ok(d) => d,
                Err(err) => return Err((idx, err)),
            };
            scratch.clear();
            scratch.extend_from_slice(&desc.encode());
            scratch.extend_from_slice(payload);
            let is_mgmt =
                (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
            let pipe = if is_mgmt {
                eps.bulk_out_hi.unwrap_or(eps.bulk_out_be)
            } else {
                eps.bulk_out_be
            };
            match self.transport.bulk_out(pipe, &scratch) {
                Ok(written) if written == scratch.len() => {}
                Ok(written) => {
                    return Err((
                        idx,
                        UsbRadioError::Transport(format!(
                            "short RTL8912AU Bulk OUT write: {written}/{} bytes",
                            scratch.len()
                        )),
                    ));
                }
                Err(err) => return Err((idx, err)),
            }
        }
        Ok(frames.len())
    }

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        receive_usb_frames(self, &self.transport, &self.running, RTW89_RX_BUF_SIZE)
    }
}

const HE_BASE_MBPS: [u16; 12] = [9, 17, 26, 34, 52, 69, 77, 86, 103, 115, 129, 143];

/// Maps RAL [`FrameMeta`] onto a 9-bit Realtek `rtw89` hardware rate code.
///
/// Encoding layout (matching `rtw89` `RTW89_HW_RATE_*` conventions):
/// - `0x000..=0x00B`: Legacy CCK/OFDM (`0x004` = 6 Mbps OFDM, `0x00B` = 54 Mbps)
/// - `0x080..=0x09F`: HT MCS 0..31 (1SS `0x080..=0x087`, 2SS `0x088..=0x08F`)
/// - `0x100..=0x11F`: VHT NSS/MCS (1SS `0x100..=0x109`, 2SS `0x110..=0x119`)
/// - `0x180..=0x1BF`: HE (802.11ax) NSS/MCS (1SS `0x180..=0x18B`, 2SS `0x190..=0x19B`)
pub fn rtw89_encode_rate(meta: &FrameMeta) -> u16 {
    if meta.flags.contains(FrameFlags::HE) {
        if meta.rate_mbps > 600 {
            let mcs = match meta.rate_mbps {
                601..=800 => 7,
                801..=1000 => 9,
                _ => 11,
            };
            0x190 | mcs
        } else {
            let mcs = match meta.rate_mbps {
                0..=60 => 0,
                61..=150 => 3,
                151..=300 => 5,
                301..=500 => 7,
                501..=580 => 9,
                _ => 11,
            };
            0x180 | mcs
        }
    } else if meta.flags.contains(FrameFlags::VHT) {
        if meta.rate_mbps > 433 {
            let mcs = match meta.rate_mbps {
                434..=520 => 5,
                521..=650 => 7,
                651..=780 => 8,
                _ => 9,
            };
            0x110 | mcs
        } else {
            let mcs = match meta.rate_mbps {
                0..=50 => 0,
                51..=150 => 4,
                151..=320 => 7,
                _ => 9,
            };
            0x100 | mcs
        }
    } else if meta.flags.contains(FrameFlags::HT) {
        if meta.rate_mbps > 150 {
            let mcs = match meta.rate_mbps {
                151..=200 => 4,
                201..=260 => 6,
                _ => 7,
            };
            0x088 | mcs
        } else {
            let mcs = match meta.rate_mbps {
                0..=20 => 0,
                21..=50 => 4,
                _ => 7,
            };
            0x080 | mcs
        }
    } else {
        encode_legacy_ofdm_rate(meta.rate_mbps) as u16
    }
}

/// Decodes a 9-bit Realtek `rtw89` hardware RX rate code into `(rate_mbps, FrameFlags)`.
pub fn rtw89_decode_rate(hw_rate: u16, bw: ChannelBandwidth) -> (u16, FrameFlags) {
    let bw_mult = bw_multiplier(bw);
    match hw_rate {
        0x000..=0x00B => (LEGACY_RATES_MBPS[hw_rate as usize], FrameFlags::NONE),
        0x080..=0x09F => {
            let streams = if hw_rate >= 0x088 { 2 } else { 1 };
            let base = HT_BASE_MBPS[((hw_rate - 0x080) % 8) as usize];
            (base * streams * bw_mult.min(2), FrameFlags::HT)
        }
        0x100..=0x11F => {
            let mcs = ((hw_rate - 0x100) & 0x0F).min(9) as usize;
            let streams = if ((hw_rate - 0x100) >> 4) >= 1 { 2 } else { 1 };
            (VHT_BASE_MBPS[mcs] * streams * bw_mult, FrameFlags::VHT)
        }
        0x180..=0x1BF => {
            let mcs = ((hw_rate - 0x180) & 0x0F).min(11) as usize;
            let streams = if ((hw_rate - 0x180) >> 4) >= 1 { 2 } else { 1 };
            (HE_BASE_MBPS[mcs] * streams * bw_mult, FrameFlags::HE)
        }
        _ => (6, FrameFlags::NONE),
    }
}
