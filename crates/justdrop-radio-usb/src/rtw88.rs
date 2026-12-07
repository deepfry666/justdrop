// SPDX-License-Identifier: MIT OR BSD-3-Clause
//! Hardware-bringup-ready BSD-3-Clause driver for Realtek RTL8812BU / RTL8822BU (`rtw88`).
//!
//! Register offsets, power-on/power-off sequences (`card_enable_flow_8822b` /
//! `card_disable_flow_8822b`), eFuse layout (`rtw8822b_efuse`), BB/MAC/RF 5 GHz channel
//! tuning, 48-byte TX descriptors, and 24-byte RX descriptors + PHY status follow upstream
//! Linux `drivers/net/wireless/realtek/rtw88/` strictly under its **BSD-3-Clause** license
//! option (see `NOTICE.md`).

use crate::device::UsbChipset;
use crate::driver::{
    ChannelConfig, ChipInfo, HT_BASE_MBPS, LEGACY_RATES_MBPS, RxParsedDesc, UsbRadioDriver,
    VHT_BASE_MBPS, build_usb_capabilities, bw_multiplier, compute_channel_config,
    decode_realtek_logical_efuse, decode_rx_packets, encode_block_ack_regs,
    encode_legacy_ofdm_rate, receive_usb_frames, rtw_tx_desc_checksum, split_mac_le,
    transmit_usb_frame,
};
use crate::error::{Result, UsbRadioError};
use crate::firmware::VerifiedFirmware;
use crate::usb::UsbTransport;
use justdrop_radio_proto::{
    BlockAckConfig, ChannelBandwidth, FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN,
    RadioCapabilities, RadioFrame, validate_unicast_mac,
};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use std::time::Duration;

/// Fixed size of an `rtw88` USB TX descriptor (48 bytes = 12 little-endian `u32` words).
pub const RTW88_TX_DESC_SIZE: usize = 48;

/// Fixed size of an `rtw88` USB RX descriptor (24 bytes = 6 little-endian `u32` words).
pub const RTW88_RX_DESC_SIZE: usize = 24;

/// Size of the RTL8822B PHY status block in 8-byte `drv_info_size` units (`3 * 8 = 24` bytes).
pub const RTW88_PHY_STATUS_UNITS: u8 = 3;

/// Maximum USB Bulk IN RX aggregation transfer size (32 KiB).
pub const RTW88_RX_BUF_SIZE: usize = 32 * 1024;

/// Maximum USB TX packets aggregated into one Bulk OUT URB (`rtw8822b_hw_spec.usb_tx_agg_desc_num`).
pub const RTW88_MAX_TX_AGG_NUM: usize = 3;

/// Maximum aggregated USB Bulk OUT buffer size in bytes (16 KiB).
pub const RTW88_TX_AGG_MAX_BYTES: usize = 16 * 1024;

/// Realtek USB vendor control request opcode (`RTW_USB_CMD_REQ`).
pub const RTW88_USB_CMD_REQ: u8 = 0x05;

/// Realtek USB vendor control request index (`RTW_USB_VENQT_CMD_IDX`).
pub const RTW88_USB_CMD_IDX: u16 = 0x0000;

/// Maximum firmware chunk size downloaded per Bulk OUT transfer (4 KiB).
const RTW88_FW_CHUNK_BYTES: usize = 4096;

/// Default bounded hardware retry limit for unicast AWDL data frames.
pub const RTW88_AWDL_UNICAST_RETRY_LIMIT: u8 = 4;

/// RTL8822B physical eFuse size in bytes (`rtw8822b_hw_spec.phy_efuse_size`).
pub const RTW8822B_PHY_EFUSE_SIZE: usize = 1024;
/// RTL8822B protected tail of physical eFuse (`rtw8822b_hw_spec.ptct_efuse_size`).
pub const RTW8822B_PROTECT_EFUSE_SIZE: usize = 96;
/// RTL8822B logical eFuse map size in bytes (`rtw8822b_hw_spec.log_efuse_size`).
pub const RTW8822B_LOG_EFUSE_SIZE: usize = 768;

/// Fallback locally administered unicast MAC address used on blank eFuse or mock transport.
pub const RTW88_DEFAULT_MAC: [u8; 6] = [0x02, 0x00, 0x88, 0x12, 0xB0, 0x01];

/// Fallback crystal oscillator trim (`xtal_k & 0x3F`) when eFuse is unprogrammed.
pub const RTW88_DEFAULT_CRYSTAL_CAP: u8 = 0x20;

/// Fallback RFE option (`2`: common RTL8822BU dual-band 2T2R iFEM module).
pub const RTW88_DEFAULT_RFE_OPTION: u8 = 2;

/// Fallback TX power base index (`0x2D`, conservative mid-power level).
pub const RTW88_DEFAULT_TX_PWR_BASE: u8 = 0x2D;

/// `rtw88` hardware register addresses and bitmasks (RTL8822B / RTL8812BU family, BSD-3-Clause).
pub mod regs {
    // --- System, Power & eFuse (0x0000..0x00FF) ---
    /// System isolation control (`REG_SYS_ISO_CTRL`).
    pub const REG_SYS_ISO_CTRL: u16 = 0x0000;
    /// System function enable register (`REG_SYS_FUNC_EN`).
    pub const REG_SYS_FUNC_EN: u16 = 0x0002;
    /// Power sequence / APS FSM control register (`REG_APS_FSMCO`).
    pub const REG_APS_FSMCO: u16 = 0x0004;
    /// System EEPROM / eFuse autoload status (`REG_SYS_EEPROM_CTRL`).
    pub const REG_SYS_EEPROM_CTRL: u16 = 0x000A;
    /// RF control register (`REG_RF_CTRL`).
    pub const REG_RF_CTRL: u16 = 0x001F;
    /// RF power control 1 (`REG_RF_CTRL1`).
    pub const REG_RF_CTRL1: u16 = 0x0020;
    /// AFE control 1 / MAC clock select / XTAL cap (`REG_AFE_CTRL1`).
    pub const REG_AFE_CTRL1: u16 = 0x0024;
    /// AFE control 2 / XTAL cap (`REG_AFE_CTRL2`).
    pub const REG_AFE_CTRL2: u16 = 0x0028;
    /// Physical eFuse read/write control register (`REG_EFUSE_CTRL`).
    pub const REG_EFUSE_CTRL: u16 = 0x0030;
    /// eFuse LDO & bank selection register (`REG_LDO_EFUSE_CTRL`).
    pub const REG_LDO_EFUSE_CTRL: u16 = 0x0034;
    /// GPIO pin mux configuration (`REG_GPIO_MUXCFG`).
    pub const REG_GPIO_MUXCFG: u16 = 0x0040;
    /// LED / PA-LNA pin configuration (`REG_LED_CFG`).
    pub const REG_LED_CFG: u16 = 0x004C;
    /// Pad control 1 (`REG_PAD_CTRL1`).
    pub const REG_PAD_CTRL1: u16 = 0x0064;
    /// MCU firmware download and ready status control (`REG_MCUFW_CTRL`).
    pub const REG_MCUFW_CTRL: u16 = 0x0080;
    /// WLAN RF1 BB/RF enable register (`REG_WLRF1`).
    pub const REG_WLRF1: u16 = 0x00EC;

    // --- MAC, DMA & Protocol (0x0100..0x07FF) ---
    /// MAC command register (`REG_CR`, enables TX/RX DMA and MAC engines).
    pub const REG_CR: u16 = 0x0100;
    /// TX/RX hardware queue mapping and USB aggregation control (`REG_TXDMA_PQ_MAP`).
    pub const REG_TRXDMA_CTRL: u16 = 0x010C;
    /// USB RX DMA aggregation page & timeout threshold (`REG_RXDMA_AGG_PG_TH`).
    pub const REG_RXDMA_AGG_PG_TH: u16 = 0x0280;
    /// Block Ack session control register (`REG_BA_CTRL`).
    pub const REG_BA_CTRL: u16 = 0x0428;
    /// Block Ack peer / TID configuration register (`REG_BA_PARAM`).
    pub const REG_BA_PARAM: u16 = 0x042C;
    /// CCK check enable on 5 GHz (`REG_CCK_CHECK`).
    pub const REG_CCK_CHECK: u16 = 0x0454;
    /// A-MPDU max duration V1 (`REG_AMPDU_MAX_TIME_V1`).
    pub const REG_AMPDU_MAX_TIME_V1: u16 = 0x0455;
    /// Operating channel primary sub-channel register (`REG_DATA_SC`).
    pub const REG_DATA_SC: u16 = 0x0483;
    /// Protection mode & max aggregation packet limit (`REG_PROT_MODE_CTRL`).
    pub const REG_PROT_MODE_CTRL: u16 = 0x04C8;
    /// BAR retry / RA aggregation limit (`REG_BAR_MODE_CTRL`).
    pub const REG_BAR_MODE_CTRL: u16 = 0x04CC;
    /// USB register section isolation helper register (`0x04E0`).
    pub const REG_USB_REG_SEC_DUMMY: u16 = 0x04E0;
    /// PIFS timing register (`REG_PIFS`).
    pub const REG_PIFS: u16 = 0x0512;
    /// SIFS timing configuration (`REG_SIFS`).
    pub const REG_SIFS: u16 = 0x0514;
    /// Slot time register (`REG_SLOT`).
    pub const REG_SLOT: u16 = 0x051B;
    /// TX protocol control (`REG_TX_PTCL_CTRL`).
    pub const REG_TX_PTCL_CTRL: u16 = 0x0520;
    /// Hardware TX queue pause bitmask (`REG_TXPAUSE`).
    pub const REG_TXPAUSE: u16 = 0x0522;
    /// Beacon & TSF control (`REG_BCN_CTRL`).
    pub const REG_BCN_CTRL: u16 = 0x0550;
    /// Microsecond timebase for TSF (`REG_USTIME_TSF`).
    pub const REG_USTIME_TSF: u16 = 0x055C;
    /// Transmit configuration register (`REG_TCR`).
    pub const REG_TCR: u16 = 0x0604;
    /// Receive configuration register (`REG_RCR`).
    pub const REG_RCR: u16 = 0x0608;
    /// RX maximum packet size limit (`REG_RX_PKT_LIMIT`).
    pub const REG_RX_PKT_LIMIT: u16 = 0x060C;
    /// Station MAC address low 32 bits (`REG_MACID`).
    pub const REG_MACID: u16 = 0x0610;
    /// Station MAC address high 16 bits (`REG_MACID + 4`).
    pub const REG_MACID_HI: u16 = 0x0614;
    /// BSSID low 32 bits (`REG_BSSID`).
    pub const REG_BSSID: u16 = 0x0618;
    /// BSSID high 16 bits (`REG_BSSID + 4`).
    pub const REG_BSSID_HI: u16 = 0x061C;
    /// Microsecond timebase for EDCA (`REG_USTIME_EDCA`).
    pub const REG_USTIME_EDCA: u16 = 0x0638;
    /// WMAC TX/RX protocol bandwidth control (`REG_WMAC_TRXPTCL_CTL`).
    pub const REG_WMAC_TRXPTCL_CTL: u16 = 0x0668;
    /// RX filter map for management frames (`REG_RXFLTMAP0`).
    pub const REG_RXFLTMAP0: u16 = 0x06A0;
    /// RX filter map for control frames (`REG_RXFLTMAP1`).
    pub const REG_RXFLTMAP1: u16 = 0x06A2;
    /// RX filter map for data frames (`REG_RXFLTMAP2`).
    pub const REG_RXFLTMAP2: u16 = 0x06A4;
    /// Sounding protocol control (`REG_SND_PTCL_CTRL`).
    pub const REG_SND_PTCL_CTRL: u16 = 0x0718;
    /// WMAC option function (`REG_WMAC_OPTION_FUNCTION`).
    pub const REG_WMAC_OPTION_FUNCTION: u16 = 0x07D0;

    // --- Baseband (BB) & RFE Registers (0x0800..0x19FF) ---
    /// RX path selection & 2G/5G CCK enable (`REG_RXPSEL`).
    pub const REG_RXPSEL: u16 = 0x0808;
    /// RX CCA mask (`REG_RXCCAMSK`).
    pub const REG_RXCCAMSK: u16 = 0x0814;
    /// L1 packet weight (`REG_L1PKWT`).
    pub const REG_L1PKWT: u16 = 0x0840;
    /// Clock tracking register (`REG_CLKTRK`).
    pub const REG_CLKTRK: u16 = 0x0860;
    /// ADC clock & BB bandwidth / primary subchannel register (`REG_ADCCLK`).
    pub const REG_ADCCLK: u16 = 0x08AC;
    /// ADC 160M clock config (`REG_ADC160`).
    pub const REG_ADC160: u16 = 0x08C4;
    /// ADC 40M clock config (`REG_ADC40`).
    pub const REG_ADC40: u16 = 0x08C8;
    /// AC BB0 RX DFIR config (`REG_ACBB0`).
    pub const REG_ACBB0: u16 = 0x0948;
    /// AC BB RX FIR config (`REG_ACBBRXFIR`).
    pub const REG_ACBBRXFIR: u16 = 0x094C;
    /// AGC gain table band selector (`REG_ACGG2TBL`).
    pub const REG_ACGG2TBL: u16 = 0x0958;
    /// RFE pin direction control (`0x0974`).
    pub const REG_RFE_CTRL_E: u16 = 0x0974;
    /// Receive sideband register (`REG_RXSB`).
    pub const REG_RXSB: u16 = 0x0A00;
    /// CCK TX filter 2 (`REG_TXSF2`).
    pub const REG_TXSF2: u16 = 0x0A24;
    /// CCK TX filter 6 (`REG_TXSF6`).
    pub const REG_TXSF6: u16 = 0x0A28;
    /// Enable/disable TX CCK (`REG_ENTXCCK`).
    pub const REG_ENTXCCK: u16 = 0x0A80;
    /// TX DFIR Path A (`REG_TXDFIR`; Path B at `+0x200`).
    pub const REG_TXDFIR: u16 = 0x0C20;
    /// Initial Gain Index Path A (`REG_RXIGI_A`).
    pub const REG_RXIGI_A: u16 = 0x0C50;
    /// T/R switch Path A (`REG_TRSW`; Path B at `+0x200`).
    pub const REG_TRSW: u16 = 0x0CA0;
    /// RFE select 0 Path A (`REG_RFESEL0`; Path B at `+0x200`).
    pub const REG_RFESEL0: u16 = 0x0CB0;
    /// RFE select 8 Path A (`REG_RFESEL8`; Path B at `+0x200`).
    pub const REG_RFESEL8: u16 = 0x0CB4;
    /// RFE control Path A (`REG_RFECTL`; Path B at `+0x200`).
    pub const REG_RFECTL: u16 = 0x0CB8;
    /// RFE polarity invert Path A (`REG_RFEINV`; Path B at `+0x200`).
    pub const REG_RFEINV: u16 = 0x0CBC;
    /// Initial Gain Index Path B (`REG_RXIGI_B`).
    pub const REG_RXIGI_B: u16 = 0x0E50;
    /// RFE source mux (`0x1990`).
    pub const REG_RFE_SRC: u16 = 0x1990;

    // --- Direct RF Register Space (rtw8822b: base + (rf_reg << 2)) ---
    /// Direct RF Path A base address (`0x2800`).
    pub const RF_BASE_PATH_A: u16 = 0x2800;
    /// Direct RF Path B base address (`0x2C00`).
    pub const RF_BASE_PATH_B: u16 = 0x2C00;
    /// RF channel/band/BW synthesizer register (`RF_CFGCH = 0x18`).
    pub const RF_CFGCH: u8 = 0x18;
    /// RF XTAL x2 toggle register (`RF_XTALX2 = 0xB8`).
    pub const RF_XTALX2: u8 = 0xB8;
    /// RF band-edge multi-address select (`RF_MALSEL = 0xBE`).
    pub const RF_MALSEL: u8 = 0xBE;
    /// RF LUT debug register (`RF_LUTDBG = 0xDF`, channel 144 workaround).
    pub const RF_LUTDBG: u8 = 0xDF;
    /// Direct register address of Path A `RF_CFGCH` (`0x2800 + (0x18 << 2)`).
    pub const REG_RF_PATH_A_CFGCH: u16 = RF_BASE_PATH_A + ((RF_CFGCH as u16) << 2);
    /// Direct register address of Path B `RF_CFGCH` (`0x2C00 + (0x18 << 2)`).
    pub const REG_RF_PATH_B_CFGCH: u16 = RF_BASE_PATH_B + ((RF_CFGCH as u16) << 2);

    // --- Bitmasks ---
    /// `REG_SYS_FUNC_EN`: BB reset release (`BIT(0)`).
    pub const BIT_FEN_BB_RSTB: u8 = 1 << 0;
    /// `REG_SYS_FUNC_EN`: BB global reset release (`BIT(1)`).
    pub const BIT_FEN_BB_GLB_RST: u8 = 1 << 1;
    /// `REG_RF_CTRL`: RF enable + reset + SDM reset (`0x07`).
    pub const BIT_RF_ENABLE_ALL: u8 = (1 << 0) | (1 << 1) | (1 << 2);
    /// `REG_WLRF1`: BB/RF domain enable (`0x07`).
    pub const BIT_WLRF1_BBRF_EN: u32 = 0x07;
    /// `REG_EFUSE_CTRL`: read/write completion flag (`BIT(31)`).
    pub const BIT_EF_FLAG: u32 = 1 << 31;
    /// `REG_LDO_EFUSE_CTRL`: bank select mask (`bits [9:8]`).
    pub const BIT_MASK_EFUSE_BANK_SEL: u32 = (1 << 8) | (1 << 9);
    /// `REG_CR` bitmask enabling MAC TX/RX DMA, security, and schedule engines.
    pub const CR_ENABLE_ALL: u16 = 0x00FF;
    /// `REG_MCUFW_CTRL` bits indicating firmware download enabled + RAM ready.
    pub const MCUFW_DL_READY: u32 = 0x0000_00C3;
    /// `REG_WMAC_TRXPTCL_CTL`: RF mode bandwidth mask (`BIT(7) | BIT(8)`).
    pub const BIT_RFMOD: u32 = (1 << 7) | (1 << 8);
    /// `REG_WMAC_TRXPTCL_CTL`: 40 MHz mode (`BIT(7)`).
    pub const BIT_RFMOD_40M: u32 = 1 << 7;
    /// `REG_WMAC_TRXPTCL_CTL`: 80 MHz mode (`BIT(8)`).
    pub const BIT_RFMOD_80M: u32 = 1 << 8;
    /// `REG_CCK_CHECK`: disable CCK check on 5 GHz (`BIT(7)`).
    pub const BIT_CHECK_CCK_EN: u8 = 1 << 7;
    /// `REG_SND_PTCL_CTRL`: disable VHT SIG-B CRC check (`BIT(3)`).
    pub const BIT_DIS_CHK_VHTSIGB_CRC: u8 = 1 << 3;

    // `REG_RCR` bit definitions (upstream BSD-3-Clause `rtw88/reg.h`):
    /// `REG_RCR`: accept all packets / promiscuous (`BIT(0)`).
    pub const BIT_AAP: u32 = 1 << 0;
    /// `REG_RCR`: accept physical unicast match (`BIT(1)`).
    pub const BIT_APM: u32 = 1 << 1;
    /// `REG_RCR`: accept multicast (`BIT(2)`, preserves IPv6 mDNS `33:33:...`).
    pub const BIT_AM: u32 = 1 << 2;
    /// `REG_RCR`: accept broadcast (`BIT(3)`, preserves broadcast AWDL PSF).
    pub const BIT_AB: u32 = 1 << 3;
    /// `REG_RCR`: accept data frames (`BIT(11)`).
    pub const BIT_RCR_ADF: u32 = 1 << 11;
    /// `REG_RCR`: accept management frames (`BIT(13)`).
    pub const BIT_AMF: u32 = 1 << 13;
    /// `REG_RCR`: HTC location control (`BIT(14)`).
    pub const BIT_HTC_LOC_CTRL: u32 = 1 << 14;
    /// `REG_RCR`: packet control data length (`BIT(20)`).
    pub const BIT_PKTCTL_DLEN: u32 = 1 << 20;
    /// `REG_RCR`: VHT dynamic ACK (`BIT(26)`).
    pub const BIT_VHT_DACK: u32 = 1 << 26;
    /// `REG_RCR`: append PHY status block in `drv_info` for RSSI (`BIT(28)`).
    pub const BIT_APP_PHYSTS: u32 = 1 << 28;
    /// `REG_RCR`: append ICV (`BIT(29)`).
    pub const BIT_APP_ICV: u32 = 1 << 29;
    /// `REG_RCR`: append MIC (`BIT(30)`).
    pub const BIT_APP_MIC: u32 = 1 << 30;
    /// `REG_RCR`: append 4-byte FCS (`BIT(31)`).
    pub const BIT_APP_FCS: u32 = 1 << 31;

    /// Tight AWDL `REG_RCR` configuration: accepts local unicast (`BIT_APM`), IPv6 mDNS
    /// multicast (`BIT_AM`), broadcast AWDL PSF (`BIT_AB`), management (`BIT_AMF`), and data
    /// (`BIT_RCR_ADF`) with PHY status & FCS appended, while dropping foreign unicast
    /// (`!BIT_AAP`) and bad-CRC frames (`!BIT_ACRC32`).
    pub const RCR_AWDL_MONITOR: u32 = BIT_APP_FCS
        | BIT_APP_MIC
        | BIT_APP_ICV
        | BIT_APP_PHYSTS
        | BIT_VHT_DACK
        | BIT_PKTCTL_DLEN
        | BIT_HTC_LOC_CTRL
        | BIT_AMF
        | BIT_RCR_ADF
        | BIT_AB
        | BIT_AM
        | BIT_APM;

    /// Promiscuous sniffer `REG_RCR` (`RCR_AWDL_MONITOR | BIT_AAP`) for diagnostics.
    pub const RCR_AWDL_SNIFFER: u32 = RCR_AWDL_MONITOR | BIT_AAP;

    /// `REG_RXFLTMAP0`: pass Management Action (`BIT(13)`) + Action No Ack (`BIT(14)`), drop beacons/probes.
    pub const RXFLTMAP0_AWDL: u16 = (1 << 13) | (1 << 14);
    /// `REG_RXFLTMAP1`: drop Control frames to host (HW MAC still handles ACK/Block Ack).
    pub const RXFLTMAP1_AWDL: u16 = 0x0000;
    /// `REG_RXFLTMAP2`: pass Data (`BIT(0)`) + QoS Data (`BIT(8)`).
    pub const RXFLTMAP2_AWDL: u16 = (1 << 0) | (1 << 8);
}

// ---------------------------------------------------------------------------
// Power Sequence Engine (upstream BSD-3-Clause `rtw8822b.c` USB flows)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum PwrOp {
    Write(u16, u8, u8),
    Poll(u16, u8, u8),
    DelayMs(u64),
}

/// USB power-on transition: `trans_carddis_to_cardemu_8822b` + `trans_cardemu_to_act_8822b`.
const RTW8822B_PWR_ON_USB: &[PwrOp] = &[
    // carddis -> cardemu (USB)
    PwrOp::Write(0x004A, 1 << 0, 0),
    PwrOp::Write(0x0005, (1 << 3) | (1 << 4) | (1 << 7), 0),
    // cardemu -> act (USB)
    PwrOp::Write(0x0012, 1 << 1, 0),
    PwrOp::Write(0x0012, 1 << 0, 1 << 0),
    PwrOp::Write(0x0020, 1 << 0, 1 << 0),
    PwrOp::DelayMs(1),
    PwrOp::Write(0x0000, 1 << 5, 0),
    PwrOp::Write(0x0005, (1 << 4) | (1 << 3) | (1 << 2), 0),
    PwrOp::Poll(0x0006, 1 << 1, 1 << 1),
    PwrOp::Write(0xFF1A, 0xFF, 0x00),
    PwrOp::Write(0x0006, 1 << 0, 1 << 0),
    PwrOp::Write(0x0005, 1 << 7, 0),
    PwrOp::Write(0x0005, (1 << 4) | (1 << 3), 0),
    PwrOp::Write(0x10C3, 1 << 0, 1 << 0),
    PwrOp::Write(0x0005, 1 << 0, 1 << 0),
    PwrOp::Poll(0x0005, 1 << 0, 0),
    PwrOp::Write(0x0020, 1 << 3, 1 << 3),
    PwrOp::Write(0x0029, 0xFF, 0xF9),
    PwrOp::Write(0x0024, 1 << 2, 0),
    PwrOp::Write(0x00AF, 1 << 5, 1 << 5),
];

/// USB power-off transition: `trans_act_to_cardemu_8822b` + `trans_cardemu_to_carddis_8822b`.
const RTW8822B_PWR_OFF_USB: &[PwrOp] = &[
    // act -> cardemu (USB)
    PwrOp::Write(0x0093, 1 << 3, 0),
    PwrOp::Write(0x001F, 0xFF, 0x00),
    PwrOp::Write(0x00EF, 0xFF, 0x00),
    PwrOp::Write(0xFF1A, 0xFF, 0x30),
    PwrOp::Write(0x0049, 1 << 1, 0),
    PwrOp::Write(0x0006, 1 << 0, 1 << 0),
    PwrOp::Write(0x0002, 1 << 1, 0),
    PwrOp::Write(0x10C3, 1 << 0, 0),
    PwrOp::Write(0x0005, 1 << 1, 1 << 1),
    PwrOp::Poll(0x0005, 1 << 1, 0),
    PwrOp::Write(0x0020, 1 << 3, 0),
    PwrOp::Write(0x0000, 1 << 5, 1 << 5),
    // cardemu -> carddis (USB)
    PwrOp::Write(0x0007, 0xFF, 0x20),
    PwrOp::Write(0x0067, 1 << 5, 0),
    PwrOp::Write(0x004A, 1 << 0, 0),
];

/// RTL8822B 5 GHz RF `RF_MALSEL` (`0xBE[17:15]`) sub-band tuning LUTs (`rtw8822b.c`).
const RF_BE_LOW_BAND: [u8; 15] = [
    0x7, 0x6, 0x6, 0x5, 0x0, 0x0, 0x7, 0x7, 0x6, 0x5, 0x0, 0x0, 0x7, 0x6, 0x6,
];
const RF_BE_MID_BAND: [u8; 23] = [
    0x6, 0x5, 0x0, 0x0, 0x7, 0x6, 0x6, 0x6, 0x0, 0x0, 0x7, 0x6, 0x6, 0x5, 0x0, 0x0, 0x7, 0x6, 0x6,
    0x5, 0x0, 0x0, 0x7,
];
const RF_BE_HIGH_BAND: [u8; 15] = [
    0x5, 0x5, 0x0, 0x7, 0x7, 0x6, 0x5, 0x5, 0x0, 0x7, 0x7, 0x6, 0x5, 0x5, 0x0,
];

// ---------------------------------------------------------------------------
// RTL8822BU eFuse Structure & Parser (`struct rtw8822b_efuse` / `rtw8822bu_efuse`)
// ---------------------------------------------------------------------------

/// Byte offsets inside the 768-byte RTL8822B logical eFuse map (`rtw8822b.h`).
mod efuse_off {
    pub const USB_MODE: usize = 0x006;
    pub const PATH_A_TXPWR_2G_BASE: usize = 0x016; // Path A 2G BW40 base index
    pub const PATH_A_TXPWR_5G_BASE: usize = 0x022; // Path A 5G BW40 base index
    pub const CHANNEL_PLAN: usize = 0x0B8;
    pub const XTAL_K: usize = 0x0B9;
    pub const THERMAL_METER: usize = 0x0BA;
    pub const RFE_OPTION: usize = 0x0CA;
    pub const COUNTRY_CODE: usize = 0x0CB;
    pub const USB_MAC_ADDR: usize = 0x107;
}

/// Parsed RTL8812BU / RTL8822BU eFuse identity and RF calibration parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtw8822bEfuse {
    /// `true` when hardware eFuse was read and yielded valid factory parameters.
    pub valid: bool,
    /// Permanent unicast USB station MAC address (from logical offset `0x107`).
    pub mac_addr: [u8; 6],
    /// RF Front-End (`rfe_option`, offset `0xCA`; odd/2/4 = eFEM vs iFEM variants).
    pub rfe_option: u8,
    /// 6-bit crystal oscillator load-capacitance trim (`xtal_k & 0x3F`, offset `0xB9`).
    pub crystal_cap: u8,
    /// Factory thermal meter reference (offset `0xBA`).
    pub thermal_meter: u8,
    /// Regulatory channel plan byte (offset `0xB8`).
    pub channel_plan: u8,
    /// Two-byte ASCII country code (offset `0xCB..0xCD`).
    pub country_code: [u8; 2],
    /// Path A 2.4 GHz TX power base index.
    pub tx_pwr_base_2g: u8,
    /// Path A 5 GHz TX power base index.
    pub tx_pwr_base_5g: u8,
    /// Whether USB 3.0 mode-switch bit is set (`usb_mode BIT(7)`).
    pub usb_mode_switch: bool,
}

impl Default for Rtw8822bEfuse {
    fn default() -> Self {
        Self {
            valid: false,
            mac_addr: RTW88_DEFAULT_MAC,
            rfe_option: RTW88_DEFAULT_RFE_OPTION,
            crystal_cap: RTW88_DEFAULT_CRYSTAL_CAP,
            thermal_meter: 0x20,
            channel_plan: 0x7F,
            country_code: *b"00",
            tx_pwr_base_2g: RTW88_DEFAULT_TX_PWR_BASE,
            tx_pwr_base_5g: RTW88_DEFAULT_TX_PWR_BASE,
            usb_mode_switch: false,
        }
    }
}

/// Parses an RTL8822B 768-byte logical eFuse map into [`Rtw8822bEfuse`] with safe fallbacks
/// for any unprogrammed (`0xFF`) fields.
#[must_use]
pub fn parse_rtw8822b_logical_efuse(logical: &[u8]) -> Rtw8822bEfuse {
    let mut efuse = Rtw8822bEfuse::default();
    if logical.len() < efuse_off::USB_MAC_ADDR + 6 {
        return efuse;
    }

    let mut mac = [0u8; 6];
    mac.copy_from_slice(&logical[efuse_off::USB_MAC_ADDR..efuse_off::USB_MAC_ADDR + 6]);
    let has_valid_mac = validate_unicast_mac(mac).is_ok();
    if has_valid_mac {
        efuse.mac_addr = mac;
    }

    let rfe = logical[efuse_off::RFE_OPTION];
    if rfe != 0xFF {
        efuse.rfe_option = rfe;
    }

    let xtal = logical[efuse_off::XTAL_K];
    if xtal != 0xFF {
        efuse.crystal_cap = xtal & 0x3F;
    }

    let therm = logical[efuse_off::THERMAL_METER];
    if therm != 0xFF {
        efuse.thermal_meter = therm;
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

    let pwr2g = logical[efuse_off::PATH_A_TXPWR_2G_BASE];
    if pwr2g != 0xFF {
        efuse.tx_pwr_base_2g = pwr2g & 0x3F;
    }
    let pwr5g = logical[efuse_off::PATH_A_TXPWR_5G_BASE];
    if pwr5g != 0xFF {
        efuse.tx_pwr_base_5g = pwr5g & 0x3F;
    }

    let usb_mode = logical[efuse_off::USB_MODE];
    if usb_mode != 0xFF {
        efuse.usb_mode_switch = (usb_mode & 0x80) != 0;
    }

    efuse.valid = has_valid_mac || rfe != 0xFF || xtal != 0xFF;
    efuse
}

// ---------------------------------------------------------------------------
// 48-byte `rtw88` USB TX Descriptor (exact upstream BSD-3-Clause `rtw88/tx.h`)
// ---------------------------------------------------------------------------

/// `rtw88` TX queue selector values (`qsel` field in TX descriptor Word 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Rtw88Qsel {
    /// Best-effort data queue (TID0).
    Be = 0x00,
    /// Video data queue (TID5).
    Vi = 0x05,
    /// Voice data queue (TID7).
    Vo = 0x07,
    /// High-priority queue (HIQ — reserved for firmware download and AP DTIM control).
    High = 0x11,
    /// Management / AWDL Action frame queue.
    Mgmt = 0x12,
}

/// Structured representation of the 48-byte little-endian `rtw88` USB TX descriptor
/// (`struct rtw_tx_desc` in upstream `rtw88/tx.h` + 8-byte USB alignment extension).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw88TxDesc {
    /// Raw 802.11 payload size in bytes (excluding the 48-byte descriptor).
    pub pkt_size: u16,
    /// Offset from start of descriptor to 802.11 payload (always `48`).
    pub offset: u8,
    /// Broadcast or multicast destination flag (`w0 BIT(24)`).
    pub bmc: bool,
    /// Hardware queue selector (`w1[12:8]`).
    pub qsel: u8,
    /// Enable A-MPDU aggregation (`w2 BIT(12)`).
    pub agg_en: bool,
    /// Force explicit `data_rate` instead of firmware rate control (`w3 BIT(8)`).
    pub use_rate: bool,
    /// Disable automatic rate fallback (`w3 BIT(10)`).
    pub disdatafb: bool,
    /// Enable hardware RTS/CTS (`w3 BIT(12)` — always `false` for AWDL frames).
    pub use_rts: bool,
    /// Use NAV from 802.11 header (`w3 BIT(15)`).
    pub nav_use_hdr: bool,
    /// Maximum A-MPDU aggregation count (`w3[21:17]`).
    pub max_agg_num: u8,
    /// Realtek hardware rate index (`w4[6:0]`: `0x04` = 6M OFDM, `0x0C..0x1B` = HT, `0x2C..0x3F` = VHT).
    pub data_rate: u8,
    /// Enable bounded data retry limit (`w4 BIT(17)`).
    pub rty_lmt_en: bool,
    /// Bounded data retry limit count (`w4[23:18]`, e.g., `4` for unicast AWDL data).
    pub data_rt_lmt: u8,
    /// Short Guard Interval flag (`w5 BIT(4)`).
    pub short_gi: bool,
    /// Channel bandwidth (`w5[6:5]`: `0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub data_bw: u8,
    /// Enable LDPC coding (`w5 BIT(7)`).
    pub ldpc: bool,
    /// USB Bulk OUT TX aggregation packet count (`w7[31:24]`, `1` for single frame, `2..=3` for aggregated URB).
    pub dma_txagg_num: u8,
    /// Hardware sequence number generator enable (`w8 BIT(15)`).
    pub en_hwseq: bool,
    /// Optional software 12-bit sequence number (`w9[23:12]`).
    pub seq: u16,
    /// 16-bit XOR checksum over the first 32 descriptor bytes (`w7[15:0]`).
    pub checksum: u16,
}

impl Rtw88TxDesc {
    /// Builds an [`Rtw88TxDesc`] from RAL [`FrameMeta`] and raw 802.11 `payload`.
    ///
    /// Enforces AWDL TX invariants: never enables hardware RTS (`use_rts = false`), applies
    /// bounded retries (`rty_lmt_en = true`, `data_rt_lmt = 4`) on unicast data frames, and
    /// routes AWDL Action / Management frames via `Rtw88Qsel::Mgmt` with fixed rate.
    pub fn from_frame_meta(meta: &FrameMeta, payload: &[u8]) -> Result<Self> {
        if payload.is_empty()
            || payload.len() > MAX_FRAME_PAYLOAD_LEN
            || payload.len() > u16::MAX as usize
        {
            return Err(UsbRadioError::Descriptor(format!(
                "invalid rtw88 TX payload length: {}",
                payload.len()
            )));
        }
        let is_mgmt = (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
        let bmc = payload.len() >= 5 && (payload[4] & 0x01) != 0;
        let no_ack = meta.flags.contains(FrameFlags::INJECT_NO_ACK) || bmc;
        let qsel = if is_mgmt {
            Rtw88Qsel::Mgmt as u8
        } else {
            Rtw88Qsel::Be as u8
        };
        let data_rate = rtw88_encode_rate(meta);
        let data_bw = meta.bandwidth.to_wire_byte();
        let bounded_uc = !is_mgmt && !no_ack;
        let is_vht = meta.flags.contains(FrameFlags::VHT);

        Ok(Self {
            pkt_size: payload.len() as u16,
            offset: RTW88_TX_DESC_SIZE as u8,
            bmc,
            qsel,
            agg_en: bounded_uc,
            use_rate: meta.rate_mbps > 0 || is_mgmt,
            disdatafb: is_mgmt,
            use_rts: false,
            nav_use_hdr: no_ack,
            max_agg_num: if bounded_uc { 0x1F } else { 0 },
            data_rate,
            rty_lmt_en: bounded_uc || meta.flags.contains(FrameFlags::INJECT_NO_ACK),
            data_rt_lmt: if bounded_uc {
                RTW88_AWDL_UNICAST_RETRY_LIMIT
            } else {
                0
            },
            short_gi: meta.flags.contains(FrameFlags::SHORT_GI),
            data_bw,
            ldpc: is_vht && bounded_uc,
            dma_txagg_num: 1,
            en_hwseq: true,
            seq: 0,
            checksum: 0,
        })
    }

    /// Serializes this descriptor into its 48-byte little-endian wire layout with computed XOR checksum.
    pub fn encode(&self) -> [u8; RTW88_TX_DESC_SIZE] {
        let mut words = [0u32; 12];

        // Word 0: txpktsize[15:0], offset[23:16], bmc[24], ls[26], dis_qselseq[31]
        words[0] = (self.pkt_size as u32)
            | ((self.offset as u32) << 16)
            | ((self.bmc as u32) << 24)
            | (1u32 << 26);

        // Word 1: qsel[12:8] (MORE_DATA[29] stays 0 — never buffer AWDL/mDNS data in AP DTIM queue)
        words[1] = ((self.qsel as u32) & 0x1F) << 8;

        // Word 2: agg_en[12], ampdu_density[22:20] (2 = 0.5 us for VHT/HT)
        let ampdu_den = if self.agg_en { 2u32 } else { 0u32 };
        words[2] = ((self.agg_en as u32) << 12) | (ampdu_den << 20);

        // Word 3: use_rate[8], disdatafb[10], use_rts[12], nav_use_hdr[15], max_agg_num[21:17]
        words[3] = ((self.use_rate as u32) << 8)
            | ((self.disdatafb as u32) << 10)
            | ((self.use_rts as u32) << 12)
            | ((self.nav_use_hdr as u32) << 15)
            | (((self.max_agg_num as u32) & 0x1F) << 17);

        // Word 4: datarate[6:0], rty_lmt_en[17], data_rt_lmt[23:18]
        words[4] = ((self.data_rate as u32) & 0x7F)
            | ((self.rty_lmt_en as u32) << 17)
            | (((self.data_rt_lmt as u32) & 0x3F) << 18);

        // Word 5: data_short[4], data_bw[6:5], data_ldpc[7]
        words[5] = ((self.short_gi as u32) << 4)
            | (((self.data_bw as u32) & 0x03) << 5)
            | ((self.ldpc as u32) << 7);

        // Word 7: txdesc_checksum[15:0] (filled below), dma_txagg_num[31:24]
        words[7] = (self.dma_txagg_num as u32) << 24;

        // Word 8: en_hwseq[15]
        words[8] = (self.en_hwseq as u32) << 15;

        // Word 9: sw_seq[23:12]
        words[9] = ((self.seq as u32) & 0x0FFF) << 12;

        let mut buf = [0u8; RTW88_TX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }

        // Word 7 low 16 bits holds the 16-bit XOR checksum over the first 32 bytes (with checksum=0).
        let csum = rtw_tx_desc_checksum(&buf[..32]);
        buf[28..30].copy_from_slice(&csum.to_le_bytes());
        buf
    }

    /// Decodes a 48-byte little-endian `rtw88` TX descriptor and validates its offset and checksum.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW88_TX_DESC_SIZE {
            return Err(UsbRadioError::Descriptor(format!(
                "truncated rtw88 TX descriptor: {} < {RTW88_TX_DESC_SIZE}",
                raw.len()
            )));
        }

        let mut words = [0u32; 12];
        for (i, slot) in words.iter_mut().enumerate() {
            let off = i * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }

        let checksum = (words[7] & 0xFFFF) as u16;
        let mut check_copy = [0u8; 32];
        check_copy.copy_from_slice(&raw[..32]);
        check_copy[28] = 0;
        check_copy[29] = 0;
        let expected_csum = rtw_tx_desc_checksum(&check_copy);
        if checksum != expected_csum {
            return Err(UsbRadioError::Descriptor(format!(
                "rtw88 TX descriptor checksum mismatch: expected 0x{expected_csum:04x}, got 0x{checksum:04x}"
            )));
        }

        let offset = ((words[0] >> 16) & 0xFF) as u8;
        if (offset as usize) < RTW88_TX_DESC_SIZE {
            return Err(UsbRadioError::Descriptor(format!(
                "invalid rtw88 TX descriptor offset: {offset}"
            )));
        }

        Ok(Self {
            pkt_size: (words[0] & 0xFFFF) as u16,
            offset,
            bmc: ((words[0] >> 24) & 1) != 0,
            qsel: ((words[1] >> 8) & 0x1F) as u8,
            agg_en: ((words[2] >> 12) & 1) != 0,
            use_rate: ((words[3] >> 8) & 1) != 0,
            disdatafb: ((words[3] >> 10) & 1) != 0,
            use_rts: ((words[3] >> 12) & 1) != 0,
            nav_use_hdr: ((words[3] >> 15) & 1) != 0,
            max_agg_num: ((words[3] >> 17) & 0x1F) as u8,
            data_rate: (words[4] & 0x7F) as u8,
            rty_lmt_en: ((words[4] >> 17) & 1) != 0,
            data_rt_lmt: ((words[4] >> 18) & 0x3F) as u8,
            short_gi: ((words[5] >> 4) & 1) != 0,
            data_bw: ((words[5] >> 5) & 0x03) as u8,
            ldpc: ((words[5] >> 7) & 1) != 0,
            dma_txagg_num: ((words[7] >> 24) & 0xFF) as u8,
            en_hwseq: ((words[8] >> 15) & 1) != 0,
            seq: ((words[9] >> 12) & 0x0FFF) as u16,
            checksum,
        })
    }
}

/// Stamps `dma_txagg_num` into word 7 (`bits [31:24]`) of an encoded 48-byte `rtw88` TX
/// descriptor and updates its 16-bit XOR checksum in `buf[28..30]`.
fn patch_rtw88_tx_agg_num(buf: &mut [u8], agg_num: u8) {
    debug_assert!(buf.len() >= RTW88_TX_DESC_SIZE);
    buf[28] = 0;
    buf[29] = 0;
    buf[31] = agg_num;
    let csum = rtw_tx_desc_checksum(&buf[..32]);
    buf[28..30].copy_from_slice(&csum.to_le_bytes());
}

// ---------------------------------------------------------------------------
// 24-byte `rtw88` USB RX Descriptor + RTL8822B PHY Status Parser (`rtw88/rx.h`)
// ---------------------------------------------------------------------------

/// Structured representation of the 24-byte little-endian `rtw88` USB RX descriptor
/// (`struct rtw_rx_desc` in upstream `rtw88/rx.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw88RxDesc {
    /// Received 802.11 frame length in bytes (`w0[13:0]`, may include 4-byte FCS).
    pub pkt_len: u16,
    /// `true` if the hardware flagged a CRC-32 / FCS error (`w0 BIT(14)`).
    pub crc32_err: bool,
    /// `true` if the hardware flagged an ICV decryption error (`w0 BIT(15)`).
    pub icv_err: bool,
    /// Driver info (PHY status) length in 8-byte units (`w0[19:16]`, normally `3` = 24B).
    pub drv_info_size: u8,
    /// Byte shift padding between `drv_info` and the 802.11 payload (`w0[25:24]`, 0..=3).
    pub shift: u8,
    /// `true` if a PHY status block is present in `drv_info` (`w0 BIT(26)`).
    pub phy_status: bool,
    /// Station MACID (`w1[6:0]`).
    pub mac_id: u8,
    /// `true` if this packet is a firmware C2H control event (`w2 BIT(28)`).
    pub is_c2h: bool,
    /// PPDU counter (`w2[30:29]`).
    pub ppdu_cnt: u8,
    /// Hardware RX rate code (`w3[6:0]`).
    pub rx_rate: u8,
    /// Short Guard Interval / SPLCP indicator (`w3 BIT(10)`).
    pub short_gi: bool,
    /// Received channel bandwidth (`w4[5:4]`: `0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub bw: u8,
    /// 32-bit hardware TSF low microsecond timestamp (`w5[31:0]`).
    pub tsfl: u32,
}

impl Rtw88RxDesc {
    /// Serializes this descriptor into its exact 24-byte little-endian `rtw88` wire layout.
    pub fn encode(&self) -> [u8; RTW88_RX_DESC_SIZE] {
        let mut words = [0u32; 6];

        // Word 0: pkt_len[13:0], crc32[14], icv[15], drv_info_size[19:16], shift[25:24], physt[26]
        words[0] = ((self.pkt_len as u32) & 0x3FFF)
            | ((self.crc32_err as u32) << 14)
            | ((self.icv_err as u32) << 15)
            | (((self.drv_info_size as u32) & 0x0F) << 16)
            | (((self.shift as u32) & 0x03) << 24)
            | ((self.phy_status as u32) << 26);

        // Word 1: macid[6:0]
        words[1] = (self.mac_id as u32) & 0x7F;

        // Word 2: c2h[28], ppdu_cnt[30:29]
        words[2] = ((self.is_c2h as u32) << 28) | (((self.ppdu_cnt as u32) & 0x03) << 29);

        // Word 3: rx_rate[6:0], splcp/sgi[10]
        words[3] = ((self.rx_rate as u32) & 0x7F) | ((self.short_gi as u32) << 10);

        // Word 4: bw[5:4] (RTW_RX_DESC_W4_BW = GENMASK(5, 4))
        words[4] = ((self.bw as u32) & 0x03) << 4;

        // Word 5: tsfl[31:0]
        words[5] = self.tsfl;

        let mut buf = [0u8; RTW88_RX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        buf
    }

    /// Decodes a 24-byte little-endian `rtw88` RX descriptor.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW88_RX_DESC_SIZE {
            return Err(UsbRadioError::Descriptor(format!(
                "truncated rtw88 RX descriptor: {} < {RTW88_RX_DESC_SIZE}",
                raw.len()
            )));
        }

        let mut words = [0u32; 6];
        for (i, slot) in words.iter_mut().enumerate() {
            let off = i * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }

        Ok(Self {
            pkt_len: (words[0] & 0x3FFF) as u16,
            crc32_err: ((words[0] >> 14) & 1) != 0,
            icv_err: ((words[0] >> 15) & 1) != 0,
            drv_info_size: ((words[0] >> 16) & 0x0F) as u8,
            shift: ((words[0] >> 24) & 0x03) as u8,
            phy_status: ((words[0] >> 26) & 1) != 0,
            mac_id: (words[1] & 0x7F) as u8,
            is_c2h: ((words[2] >> 28) & 1) != 0,
            ppdu_cnt: ((words[2] >> 29) & 0x03) as u8,
            rx_rate: (words[3] & 0x7F) as u8,
            short_gi: ((words[3] >> 10) & 1) != 0,
            bw: ((words[4] >> 4) & 0x03) as u8,
            tsfl: words[5],
        })
    }
}

/// Parses an RTL8822B `drv_info` PHY status block (page 0 CCK / page 1 OFDM-HT-VHT) into
/// `(rssi_dbm, optional_bw_code)` following `rtw8822b.c:query_phy_status`.
fn parse_rtw8822b_phy_status(phy_status: &[u8], rx_rate: u8) -> Option<(i8, Option<u8>)> {
    if phy_status.len() < 4 {
        return None;
    }
    let page = phy_status[0] & 0x0F;
    match page {
        0 => {
            // Page 0 (CCK): word0[15:8] = pwdb; rssi = pwdb - 110
            let pwdb = phy_status[1] as i16;
            let rssi = (pwdb - 110).clamp(-120, -10) as i8;
            Some((rssi, Some(0)))
        }
        1 => {
            // Page 1 (OFDM/HT/VHT): word0[15:8] = pwdb_a, word0[23:16] = pwdb_b
            let pwdb_a = phy_status[1] as i16 - 110;
            let pwdb_b = if phy_status[2] > 0 {
                phy_status[2] as i16 - 110
            } else {
                pwdb_a
            };
            let rssi = pwdb_a.max(pwdb_b).clamp(-120, -10) as i8;
            let bw = if phy_status.len() >= 16 {
                let w1 = u32::from_le_bytes([
                    phy_status[4],
                    phy_status[5],
                    phy_status[6],
                    phy_status[7],
                ]);
                let w3 = u32::from_le_bytes([
                    phy_status[12],
                    phy_status[13],
                    phy_status[14],
                    phy_status[15],
                ]);
                let rxsc = if rx_rate > 0x03 && rx_rate < 0x0C {
                    ((w1 >> 8) & 0x0F) as u8
                } else {
                    ((w1 >> 12) & 0x0F) as u8
                };
                if (1..=8).contains(&rxsc) {
                    Some(0)
                } else if (9..=12).contains(&rxsc) {
                    Some(1)
                } else if rxsc >= 13 {
                    Some(2)
                } else {
                    Some(((w3 >> 28) & 0x03) as u8)
                }
            } else {
                None
            };
            Some((rssi, bw))
        }
        _ => None,
    }
}

/// Encodes a 24-byte RTL8822B page-1 PHY status block (`drv_info_size = 3`) for testing/simulation.
fn encode_rtw8822b_phy_status(rssi_dbm: i8, bw: ChannelBandwidth) -> [u8; 24] {
    let mut phy = [0u8; 24];
    let pwdb = (rssi_dbm as i16 + 110).clamp(0, 110) as u8;
    // Word 0: page=1 in [3:0], pwdb_a in [15:8], pwdb_b in [23:16]
    phy[0] = 0x01;
    phy[1] = pwdb;
    phy[2] = pwdb;
    // Word 3: RF_MODE in [29:28]
    let w3 = ((bw.to_wire_byte() as u32) & 0x03) << 28;
    phy[12..16].copy_from_slice(&w3.to_le_bytes());
    phy
}

// ---------------------------------------------------------------------------
// Realtek RTL8812BU / RTL8822BU Driver Implementation
// ---------------------------------------------------------------------------

/// Realtek RTL8812BU / RTL8822BU (`rtw88`) user-mode WinUSB radio driver.
pub struct Rtl8812buDriver<T: UsbTransport> {
    transport: T,
    initialized: AtomicBool,
    powered_on: AtomicBool,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    mac_address: Mutex<[u8; 6]>,
    efuse: Mutex<Rtw8822bEfuse>,
    strip_fcs: bool,
}

impl<T: UsbTransport> Rtl8812buDriver<T> {
    /// Creates a new [`Rtl8812buDriver`] wrapping `transport`.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            initialized: AtomicBool::new(false),
            powered_on: AtomicBool::new(false),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac_address: Mutex::new(RTW88_DEFAULT_MAC),
            efuse: Mutex::new(Rtw8822bEfuse::default()),
            strip_fcs: true,
        }
    }

    /// Borrows the underlying [`UsbTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns the parsed eFuse parameters (populated during `init_and_load_firmware` or `read_efuse`).
    pub fn efuse(&self) -> Rtw8822bEfuse {
        self.efuse.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns `true` if the adapter is currently powered on.
    pub fn is_powered_on(&self) -> bool {
        self.powered_on.load(Ordering::Acquire)
    }

    /// Executes the upstream `rtw88/usb.c:rtw_usb_reg_sec` register-section isolation write
    /// required on RTL8822B USB after reading or writing registers in `0x00..=0xFF` or
    /// `0x1000..=0x10FF`.
    fn usb_reg_sec_quirk(&self, addr: u16, sample: u8) -> Result<()> {
        if addr <= 0x00FF || (0x1000..=0x10FF).contains(&addr) {
            self.transport.vendor_write(
                RTW88_USB_CMD_REQ,
                regs::REG_USB_REG_SEC_DUMMY,
                RTW88_USB_CMD_IDX,
                &[sample],
            )?;
        }
        Ok(())
    }

    /// Reads an 8-bit register via `RTW88_USB_CMD_REQ`.
    pub fn read8(&self, addr: u16) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.transport
            .vendor_read(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &mut buf)?;
        self.usb_reg_sec_quirk(addr, buf[0])?;
        Ok(buf[0])
    }

    /// Reads a 16-bit little-endian register via `RTW88_USB_CMD_REQ`.
    pub fn read16(&self, addr: u16) -> Result<u16> {
        let mut buf = [0u8; 2];
        self.transport
            .vendor_read(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &mut buf)?;
        self.usb_reg_sec_quirk(addr, buf[0])?;
        Ok(u16::from_le_bytes(buf))
    }

    /// Reads a 32-bit little-endian register via `RTW88_USB_CMD_REQ`.
    pub fn read32(&self, addr: u16) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.transport
            .vendor_read(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &mut buf)?;
        self.usb_reg_sec_quirk(addr, buf[0])?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Writes an 8-bit register via `RTW88_USB_CMD_REQ`.
    pub fn write8(&self, addr: u16, val: u8) -> Result<()> {
        self.transport
            .vendor_write(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &[val])?;
        self.usb_reg_sec_quirk(addr, val)?;
        Ok(())
    }

    /// Writes a 16-bit little-endian register via `RTW88_USB_CMD_REQ`.
    pub fn write16(&self, addr: u16, val: u16) -> Result<()> {
        let bytes = val.to_le_bytes();
        self.transport
            .vendor_write(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &bytes)?;
        self.usb_reg_sec_quirk(addr, bytes[0])?;
        Ok(())
    }

    /// Writes a 32-bit little-endian register via `RTW88_USB_CMD_REQ`.
    pub fn write32(&self, addr: u16, val: u32) -> Result<()> {
        let bytes = val.to_le_bytes();
        self.transport
            .vendor_write(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &bytes)?;
        self.usb_reg_sec_quirk(addr, bytes[0])?;
        Ok(())
    }

    fn write8_mask(&self, addr: u16, mask: u8, val: u8) -> Result<()> {
        let cur = self.read8(addr)?;
        self.write8(addr, (cur & !mask) | (val & mask))
    }

    fn write32_mask(&self, addr: u16, mask: u32, data: u32) -> Result<()> {
        let shift = mask.trailing_zeros();
        let cur = if mask == u32::MAX {
            0
        } else {
            self.read32(addr)?
        };
        let next = (cur & !mask) | ((data << shift) & mask);
        self.write32(addr, next)
    }

    /// Dual-path BB register masked write (`0xC00..0xCFF` mirrored to `0xE00..0xEFF`).
    fn write32s_mask(&self, addr: u16, mask: u32, data: u32) -> Result<()> {
        self.write32_mask(addr, mask, data)?;
        self.write32_mask(addr + 0x200, mask, data)
    }

    /// Direct RF register read (`rf_base_addr[path] + (rf_reg << 2)`).
    pub fn read_rf(&self, path: u8, rf_reg: u8) -> Result<u32> {
        let base = if path == 0 {
            regs::RF_BASE_PATH_A
        } else {
            regs::RF_BASE_PATH_B
        };
        Ok(self.read32(base + ((rf_reg as u16) << 2))? & 0x000F_FFFF)
    }

    /// Direct RF register masked write (`rf_base_addr[path] + (rf_reg << 2)`).
    pub fn write_rf(&self, path: u8, rf_reg: u8, mask: u32, data: u32) -> Result<()> {
        let base = if path == 0 {
            regs::RF_BASE_PATH_A
        } else {
            regs::RF_BASE_PATH_B
        };
        let addr = base + ((rf_reg as u16) << 2);
        let mask20 = mask & 0x000F_FFFF;
        self.write32_mask(addr, mask20, data)
    }

    fn run_pwr_seq(&self, seq: &[PwrOp], label: &str) -> Result<()> {
        for &op in seq {
            match op {
                PwrOp::Write(addr, mask, val) => {
                    if mask == 0xFF {
                        self.write8(addr, val)?;
                    } else {
                        self.write8_mask(addr, mask, val)?;
                    }
                }
                PwrOp::Poll(addr, mask, target) => {
                    let expected = target & mask;
                    let mut ok = false;
                    for attempt in 0..200u32 {
                        let cur = self.read8(addr)?;
                        if (cur & mask) == expected {
                            ok = true;
                            break;
                        }
                        if attempt >= 4 {
                            std::thread::sleep(Duration::from_micros(50));
                        }
                    }
                    if !ok {
                        return Err(UsbRadioError::Transport(format!(
                            "RTL8812BU {label} poll timeout at reg 0x{addr:04X} (mask=0x{mask:02X}, expected=0x{expected:02X})"
                        )));
                    }
                }
                PwrOp::DelayMs(ms) => {
                    std::thread::sleep(Duration::from_millis(ms.min(5)));
                }
            }
        }
        Ok(())
    }

    /// Runs the verified BSD-3-Clause RTL8822B USB power-on sequence (`pwr_on`).
    pub fn power_on(&mut self) -> Result<()> {
        // Pre-system pinmux & disable BB/RF before power FSM transition (`rtw_mac_pre_system_cfg`).
        self.write32_mask(regs::REG_PAD_CTRL1, (1 << 29) | (1 << 28), 0x3)?;
        self.write32_mask(regs::REG_LED_CFG, (1 << 26) | (1 << 25), 0x0)?;
        self.write32_mask(regs::REG_GPIO_MUXCFG, 1 << 2, 0x1)?;
        self.write8_mask(
            regs::REG_SYS_FUNC_EN,
            regs::BIT_FEN_BB_RSTB | regs::BIT_FEN_BB_GLB_RST,
            0,
        )?;
        self.write8_mask(regs::REG_RF_CTRL, regs::BIT_RF_ENABLE_ALL, 0)?;
        self.write32_mask(regs::REG_WLRF1, regs::BIT_WLRF1_BBRF_EN, 0)?;

        self.run_pwr_seq(RTW8822B_PWR_ON_USB, "pwr_on")?;
        // Release MAC/USB/CPU function enables (`rtw8822b_hw_spec.sys_func_en = 0xDC` + USB/ELDR).
        self.write16(regs::REG_SYS_FUNC_EN, 0xE2DC)?;
        self.powered_on.store(true, Ordering::Release);
        Ok(())
    }

    /// Runs the verified BSD-3-Clause RTL8822B USB power-off sequence (`pwr_off`).
    pub fn power_off(&mut self) -> Result<()> {
        self.running.store(false, Ordering::Release);
        self.transport.set_rx_streaming(false);
        self.write16(regs::REG_TXPAUSE, 0xFFFF)?;
        self.write32(regs::REG_RCR, 0)?;
        self.write16(regs::REG_RXFLTMAP0, 0)?;
        self.write16(regs::REG_RXFLTMAP1, 0)?;
        self.write16(regs::REG_RXFLTMAP2, 0)?;
        self.write16(regs::REG_CR, 0)?;
        self.run_pwr_seq(RTW8822B_PWR_OFF_USB, "pwr_off")?;
        self.powered_on.store(false, Ordering::Release);
        Ok(())
    }

    /// Reads one physical eFuse byte through `REG_EFUSE_CTRL` (`0x0030`).
    /// Returns `Ok(None)` if the eFuse controller did not assert `BIT_EF_FLAG` (blank mock).
    fn read_physical_efuse_byte(&self, addr: u16) -> Result<Option<u8>> {
        let cmd = (((addr as u32) & 0x03FF) << 8) & !regs::BIT_EF_FLAG;
        self.write32(regs::REG_EFUSE_CTRL, cmd)?;
        for attempt in 0..32u32 {
            let ctl = self.read32(regs::REG_EFUSE_CTRL)?;
            if (ctl & regs::BIT_EF_FLAG) != 0 {
                return Ok(Some((ctl & 0xFF) as u8));
            }
            if attempt >= 4 {
                std::thread::sleep(Duration::from_micros(20));
            }
        }
        Ok(None)
    }

    /// Reads and decodes the RTL8822BU physical/logical eFuse map (MAC address, RFE option,
    /// crystal cap, TX power base), falling back gracefully to safe defaults on blank mock.
    pub fn read_efuse(&mut self) -> Result<Rtw8822bEfuse> {
        // Select Wi-Fi eFuse bank 0 (`RTW_EFUSE_BANK_WIFI = 0`).
        self.write32_mask(regs::REG_LDO_EFUSE_CTRL, regs::BIT_MASK_EFUSE_BANK_SEL, 0)?;

        let usable = RTW8822B_PHY_EFUSE_SIZE - RTW8822B_PROTECT_EFUSE_SIZE;
        let mut phy_map = Vec::new();
        let mut phy_idx = 0usize;

        let store_fallback = |efuse_lock: &Mutex<Rtw8822bEfuse>| -> Rtw8822bEfuse {
            let fallback = Rtw8822bEfuse::default();
            if let Ok(mut guard) = efuse_lock.lock() {
                *guard = fallback.clone();
            }
            fallback
        };

        while phy_idx < usable {
            let Some(hdr1) = self.read_physical_efuse_byte(phy_idx as u16)? else {
                // Unprogrammed/mock transport with no eFuse controller attached -> graceful fallback.
                return Ok(store_fallback(&self.efuse));
            };
            phy_map.push(hdr1);
            phy_idx += 1;
            if hdr1 == 0xFF {
                break;
            }
            let word_en = if (hdr1 & 0x1F) == 0x0F {
                if phy_idx >= usable {
                    break;
                }
                let Some(hdr2) = self.read_physical_efuse_byte(phy_idx as u16)? else {
                    return Ok(store_fallback(&self.efuse));
                };
                phy_map.push(hdr2);
                phy_idx += 1;
                if hdr2 == 0xFF {
                    break;
                }
                hdr2 & 0x0F
            } else {
                hdr1 & 0x0F
            };

            let active_words = (!word_en & 0x0F).count_ones() as usize;
            for _ in 0..(active_words * 2) {
                if phy_idx >= usable {
                    break;
                }
                let Some(b) = self.read_physical_efuse_byte(phy_idx as u16)? else {
                    return Ok(store_fallback(&self.efuse));
                };
                phy_map.push(b);
                phy_idx += 1;
            }
        }

        // Detect completely blank (all 0x00 or all 0xFF) physical eFuse -> safe defaults.
        if phy_map.is_empty()
            || phy_map.iter().all(|&b| b == 0x00)
            || phy_map.iter().all(|&b| b == 0xFF)
        {
            return Ok(store_fallback(&self.efuse));
        }

        let logical = decode_realtek_logical_efuse(&phy_map, usable, RTW8822B_LOG_EFUSE_SIZE)?;
        let parsed = parse_rtw8822b_logical_efuse(&logical);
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

    /// Programs verified BSD-3-Clause RTL8822B MAC, EDCA, USB TRXDMA, and AWDL RX filter registers.
    fn mac_init(&self) -> Result<()> {
        // Enable MAC TRX DMA + USB priority queue mapping + RX aggregation.
        self.write16(regs::REG_CR, 0)?;
        self.write16(regs::REG_CR, regs::CR_ENABLE_ALL)?;
        // USB 3-bulkout mapping (HI/MG -> HIGH, BE/VI -> NORMAL, BK/VO -> LOW) + RXDMA_ARBBW/AGG.
        self.write16(regs::REG_TRXDMA_CTRL, 0xF545)?;
        // USB RX aggregation threshold: 16 pages / timeout 6 (32 us * 6).
        self.write16(regs::REG_RXDMA_AGG_PG_TH, 0x0610)?;

        // Protocol & A-MPDU / EDCA timing (`rtw8822b_mac_init`).
        self.write8(regs::REG_AMPDU_MAX_TIME_V1, 0x70)?;
        self.write32(regs::REG_PROT_MODE_CTRL, 0x2020_02F0)?;
        self.write16(regs::REG_BAR_MODE_CTRL + 2, 0x0101)?;
        self.write16(regs::REG_TXPAUSE, 0x0000)?;
        self.write8(regs::REG_SLOT, 0x09)?; // 9 us short slot for 5 GHz OFDM
        self.write8(regs::REG_PIFS, 0x1C)?;
        self.write32(regs::REG_SIFS, 0x0A0A_1010)?;
        self.write8_mask(regs::REG_BCN_CTRL, 1 << 3, 1 << 3)?; // BIT_EN_BCN_FUNCTION
        self.write8(regs::REG_RX_PKT_LIMIT, 0x18)?; // 512 * 24 = 12 KiB max VHT MPDU
        self.write8_mask(
            regs::REG_SND_PTCL_CTRL,
            regs::BIT_DIS_CHK_VHTSIGB_CRC,
            regs::BIT_DIS_CHK_VHTSIGB_CRC,
        )?;
        self.write8(regs::REG_WMAC_OPTION_FUNCTION + 4, 0x36)?;

        // Tight AWDL RX filter: accepts unicast match + IPv6 mDNS multicast + broadcast PSF.
        self.apply_awdl_rx_filter()
    }

    /// Programs BB/RF domain enables, RFE pinmux, crystal cap, and 2T2R path selection.
    fn phy_init(&self, efuse: &Rtw8822bEfuse) -> Result<()> {
        // Power on BB/RF domain (`rtw8822b_phy_set_param`).
        self.write8_mask(
            regs::REG_SYS_FUNC_EN,
            regs::BIT_FEN_BB_RSTB | regs::BIT_FEN_BB_GLB_RST,
            regs::BIT_FEN_BB_RSTB | regs::BIT_FEN_BB_GLB_RST,
        )?;
        self.write8_mask(
            regs::REG_RF_CTRL,
            regs::BIT_RF_ENABLE_ALL,
            regs::BIT_RF_ENABLE_ALL,
        )?;
        self.write32_mask(
            regs::REG_WLRF1,
            regs::BIT_WLRF1_BBRF_EN,
            regs::BIT_WLRF1_BBRF_EN,
        )?;

        // RFE top mux & direction (`rtw8822b_phy_rfe_init`).
        self.write32_mask(regs::REG_RXPSEL, 1 << 29, 0)?; // hold RX_PSEL_RST
        self.write32_mask(regs::REG_RFE_SRC, 0x3F, 0x30)?;
        self.write32_mask(regs::REG_RFE_SRC, (1 << 11) | (1 << 10), 0x3)?;
        self.write32_mask(regs::REG_RFE_CTRL_E, 0x3F, 0x3F)?;
        self.write32_mask(regs::REG_RFE_CTRL_E, (1 << 11) | (1 << 10), 0x3)?;

        // Apply factory crystal load capacitance trim from eFuse (`xtal_k & 0x3F`).
        let xtal = (efuse.crystal_cap & 0x3F) as u32;
        self.write32_mask(regs::REG_AFE_CTRL1, 0x7E00_0000, xtal)?;
        self.write32_mask(regs::REG_AFE_CTRL2, 0x0000_007E, xtal)?;

        // Release RX_PSEL_RST and enable 2T2R Path A+B (`0x33`).
        self.write32_mask(regs::REG_RXPSEL, 1 << 29, 1)?;
        self.write32_mask(regs::REG_RXPSEL, 0xFF, 0x33)?;
        Ok(())
    }

    fn apply_awdl_rx_filter(&self) -> Result<()> {
        self.write16(regs::REG_RXFLTMAP0, regs::RXFLTMAP0_AWDL)?;
        self.write16(regs::REG_RXFLTMAP1, regs::RXFLTMAP1_AWDL)?;
        self.write16(regs::REG_RXFLTMAP2, regs::RXFLTMAP2_AWDL)?;
        self.write32(regs::REG_RCR, regs::RCR_AWDL_MONITOR)?;
        Ok(())
    }

    fn set_channel_bb(&self, cfg: ChannelConfig, rfe_option: u8) -> Result<()> {
        let ch = cfg.center_ch as u8;
        if cfg.is_2g {
            self.write32_mask(regs::REG_RXPSEL, 1 << 28, 1)?;
            self.write32_mask(regs::REG_CCK_CHECK, 1 << 7, 0)?;
            self.write32_mask(regs::REG_ENTXCCK, 1 << 18, 0)?;
            self.write32_mask(regs::REG_RXCCAMSK, 0x0000_FC00, 15)?;
            self.write32_mask(regs::REG_ACGG2TBL, 0x1F, 0)?;
            self.write32_mask(regs::REG_CLKTRK, 0x1FFE_0000, 0x96A)?;
            self.write32(regs::REG_TXSF2, 0x384F_6577)?;
            self.write32_mask(regs::REG_TXSF6, 0xFFFF, 0x1525)?;
            self.write32_mask(regs::REG_RFEINV, 0x300, 0x2)?;
        } else {
            self.write32_mask(regs::REG_ENTXCCK, 1 << 18, 1)?;
            self.write32_mask(regs::REG_CCK_CHECK, 1 << 7, 1)?;
            self.write32_mask(regs::REG_RXPSEL, 1 << 28, 0)?;
            self.write32_mask(regs::REG_RXCCAMSK, 0x0000_FC00, 34)?;

            let agc_tbl = if ch <= 64 {
                1
            } else if ch <= 144 {
                2
            } else {
                3
            };
            self.write32_mask(regs::REG_ACGG2TBL, 0x1F, agc_tbl)?;

            let clktrk = if ch <= 48 {
                0x494
            } else if ch <= 64 {
                0x453
            } else if ch <= 116 {
                0x452
            } else {
                0x412
            };
            self.write32_mask(regs::REG_CLKTRK, 0x1FFE_0000, clktrk)?;
            self.write32_mask(regs::REG_RFEINV, 0x300, 0x1)?;
        }

        // Program BB ADC clock, bandwidth, and primary sub-channel (`REG_ADCCLK` / `REG_RXSB`).
        let mut adc = self.read32(regs::REG_ADCCLK)?;
        match cfg.bw {
            ChannelBandwidth::Mhz20 => {
                adc &= 0xFFCF_FC00;
            }
            ChannelBandwidth::Mhz40 => {
                // RTW_SC_20_UPPER == 1
                self.write32_mask(regs::REG_RXSB, 1 << 4, u32::from(cfg.txsc20 == 1))?;
                adc = (adc & 0xFF3F_F300) | (((cfg.txsc20 as u32) & 0x0F) << 2) | 0x01;
            }
            ChannelBandwidth::Mhz80 => {
                adc = (adc & 0xFCEF_CF00) | (((cfg.txsc20 as u32) & 0x0F) << 2) | 0x02;
                if rfe_option == 2 || rfe_option == 3 {
                    self.write32_mask(regs::REG_L1PKWT, 0x0000_F000, 0x6)?;
                    self.write32_mask(regs::REG_ADC40, 1 << 10, 1)?;
                }
            }
        }
        self.write32(regs::REG_ADCCLK, adc)?;
        self.write32_mask(regs::REG_ADC160, 1 << 30, 1)?;

        // RX/TX DFIR filter programming (`rtw8822b_set_channel_rxdfir`).
        let (acbb0, rxfir, txdfir) = match cfg.bw {
            ChannelBandwidth::Mhz40 => (1, 0, 0),
            ChannelBandwidth::Mhz80 => (2, 1, 0),
            ChannelBandwidth::Mhz20 => (2, 2, 1),
        };
        self.write32_mask(regs::REG_ACBB0, (1 << 29) | (1 << 28), acbb0)?;
        self.write32_mask(regs::REG_ACBBRXFIR, (1 << 29) | (1 << 28), rxfir)?;
        self.write32s_mask(regs::REG_TXDFIR, 1 << 31, txdfir)?;

        // RFE 2G/5G antenna switch (`rtw8822b_set_channel_rfe_ifem` / `_efem`).
        let is_efem = matches!(rfe_option, 1 | 3 | 5 | 7 | 9);
        let (sel0, sel8) = match (cfg.is_2g, is_efem) {
            (true, true) => (0x705770, 0x57),
            (false, true) => (0x177517, 0x75),
            (true, false) => (0x745774, 0x57),
            (false, false) => (0x477547, 0x75),
        };
        self.write32s_mask(regs::REG_RFESEL0, 0x00FF_FFFF, sel0)?;
        self.write32s_mask(regs::REG_RFESEL8, 0x0000_FF00, sel8)?;
        if is_efem {
            self.write32s_mask(regs::REG_RFECTL, if cfg.is_2g { 1 << 4 } else { 1 << 5 }, 0)?;
        }
        self.write32s_mask(regs::REG_RFEINV, (1 << 11) | (1 << 10) | 0x3F, 0)?;
        self.write32s_mask(regs::REG_TRSW, 0x0000_FFFF, 0xA501)?;
        Ok(())
    }

    fn set_channel_mac(&self, cfg: ChannelConfig) -> Result<()> {
        // `REG_DATA_SC`: BIT_TXSC_40M[7:4] | BIT_TXSC_20M[3:0]
        let data_sc = ((cfg.txsc40 & 0x0F) << 4) | (cfg.txsc20 & 0x0F);
        self.write8(regs::REG_DATA_SC, data_sc)?;

        let rfmod = match cfg.bw {
            ChannelBandwidth::Mhz20 => 0,
            ChannelBandwidth::Mhz40 => regs::BIT_RFMOD_40M,
            ChannelBandwidth::Mhz80 => regs::BIT_RFMOD_80M,
        };
        let trx_cur = self.read32(regs::REG_WMAC_TRXPTCL_CTL)?;
        self.write32(
            regs::REG_WMAC_TRXPTCL_CTL,
            (trx_cur & !regs::BIT_RFMOD) | rfmod,
        )?;

        // MAC clock 80 MHz default (`REG_AFE_CTRL1`), TSF & EDCA timebase = 80 us.
        self.write32_mask(regs::REG_AFE_CTRL1, 0x0030_0000, 0)?;
        self.write8(regs::REG_USTIME_TSF, 80)?;
        self.write8(regs::REG_USTIME_EDCA, 80)?;
        self.write8_mask(
            regs::REG_CCK_CHECK,
            regs::BIT_CHECK_CCK_EN,
            if cfg.is_2g { 0 } else { regs::BIT_CHECK_CCK_EN },
        )?;
        Ok(())
    }

    fn set_channel_rf(&self, cfg: ChannelConfig) -> Result<()> {
        let ch = cfg.center_ch as u8;
        let rf_be: u32 = if cfg.is_2g {
            0
        } else if (36..=64).contains(&ch) {
            RF_BE_LOW_BAND[((ch - 36) >> 1) as usize] as u32
        } else if (100..=144).contains(&ch) {
            RF_BE_MID_BAND[((ch - 100) >> 1) as usize] as u32
        } else if (149..=177).contains(&ch) {
            RF_BE_HIGH_BAND[((ch - 149) >> 1) as usize] as u32
        } else {
            0
        };

        self.write_rf(0, regs::RF_MALSEL, (1 << 17) | (1 << 16) | (1 << 15), rf_be)?;
        self.write_rf(0, regs::RF_LUTDBG, 1 << 18, u32::from(ch == 144))?;

        // Build `RF_CFGCH` (`0x18`) value: band + channel + RFSI + BW (`rtw8822b_set_channel_rf`).
        let mut rf18 = self.read_rf(0, regs::RF_CFGCH)?;
        let clear_mask =
            0xFF | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 16) | (1 << 17) | (1 << 18);
        rf18 &= !clear_mask;
        if !cfg.is_2g {
            rf18 |= (1 << 16) | (1 << 8); // RF18_BAND_5G
        }
        rf18 |= ch as u32;
        if ch > 144 {
            rf18 |= 1 << 18; // RF18_RFSI_GT_CH144
        } else if ch >= 80 {
            rf18 |= 1 << 17; // RF18_RFSI_GE_CH80
        }
        rf18 |= match cfg.bw {
            ChannelBandwidth::Mhz20 => (1 << 11) | (1 << 10),
            ChannelBandwidth::Mhz40 => 1 << 11,
            ChannelBandwidth::Mhz80 => 1 << 10,
        };

        self.write_rf(0, regs::RF_CFGCH, 0x000F_FFFF, rf18)?;
        self.write_rf(1, regs::RF_CFGCH, 0x000F_FFFF, rf18)?;

        // Toggle RF XTALx2 (`0xB8[19]`) and IGI (`REG_RXIGI_A/B`) to lock synthesizer cleanly.
        self.write_rf(0, regs::RF_XTALX2, 1 << 19, 0)?;
        self.write_rf(0, regs::RF_XTALX2, 1 << 19, 1)?;
        let igi = (self.read32(regs::REG_RXIGI_A)? & 0x7F).max(0x20);
        self.write32_mask(regs::REG_RXIGI_A, 0x7F, igi.saturating_sub(2))?;
        self.write32_mask(regs::REG_RXIGI_A, 0x7F, igi)?;
        self.write32_mask(regs::REG_RXIGI_B, 0x7F, igi.saturating_sub(2))?;
        self.write32_mask(regs::REG_RXIGI_B, 0x7F, igi)?;
        Ok(())
    }

    /// Encodes a synthetic `rtw88` USB Bulk IN packet (24-byte RX descriptor + 24-byte RTL8822B
    /// page-1 PHY status block + 802.11 frame + optional 4-byte dummy FCS) for testing and simulation.
    pub fn build_rx_packet(meta: &FrameMeta, payload: &[u8], append_fcs: bool) -> Vec<u8> {
        Self::build_rx_packet_with_shift(meta, payload, 0, append_fcs)
    }

    /// Encodes a synthetic `rtw88` USB Bulk IN packet with an explicit `shift` byte padding (`0..=3`).
    pub fn build_rx_packet_with_shift(
        meta: &FrameMeta,
        payload: &[u8],
        shift: u8,
        append_fcs: bool,
    ) -> Vec<u8> {
        let shift = shift & 0x03;
        let pkt_len = payload.len() + if append_fcs { 4 } else { 0 };
        let desc = Rtw88RxDesc {
            pkt_len: pkt_len as u16,
            crc32_err: false,
            icv_err: false,
            drv_info_size: RTW88_PHY_STATUS_UNITS, // 3 * 8 = 24-byte RTL8822B PHY status
            shift,
            phy_status: true,
            mac_id: 0,
            is_c2h: false,
            ppdu_cnt: 0,
            rx_rate: rtw88_encode_rate(meta),
            short_gi: meta.flags.contains(FrameFlags::SHORT_GI),
            bw: meta.bandwidth.to_wire_byte(),
            tsfl: meta.timestamp_us as u32,
        };

        let phy_status = encode_rtw8822b_phy_status(meta.rssi_dbm, meta.bandwidth);
        let mut out =
            Vec::with_capacity(RTW88_RX_DESC_SIZE + phy_status.len() + (shift as usize) + pkt_len);
        out.extend_from_slice(&desc.encode());
        out.extend_from_slice(&phy_status);
        out.resize(out.len() + (shift as usize), 0);
        out.extend_from_slice(payload);
        if append_fcs {
            out.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        out
    }

    /// Flushes a contiguous slice of non-mgmt Bulk OUT data frames into a single 8-byte-aligned
    /// USB Bulk OUT transfer (up to [`RTW88_MAX_TX_AGG_NUM`] = 3 packets, matching hardware).
    fn send_aggregated_data_chunk(&self, pipe: u8, chunk: &[(FrameMeta, &[u8])]) -> Result<()> {
        if chunk.len() == 1 {
            let (meta, payload) = chunk[0];
            let encoded = self.encode_tx_frame(&meta, payload)?;
            let written = self.transport.bulk_out(pipe, &encoded)?;
            if written != encoded.len() {
                return Err(UsbRadioError::Transport(format!(
                    "short RTL8812BU Bulk OUT write: {written}/{} bytes",
                    encoded.len()
                )));
            }
            return Ok(());
        }

        let mut agg = Vec::with_capacity(
            chunk
                .iter()
                .map(|(_, p)| (RTW88_TX_DESC_SIZE + p.len() + 7) & !7)
                .sum(),
        );
        for (i, (meta, payload)) in chunk.iter().enumerate() {
            let mut desc = Rtw88TxDesc::from_frame_meta(meta, payload)?;
            desc.dma_txagg_num = if i == 0 { chunk.len() as u8 } else { 0 };
            agg.extend_from_slice(&desc.encode());
            agg.extend_from_slice(payload);
            // Every packet except the last must be padded to an 8-byte USB TX aggregation boundary.
            if i + 1 < chunk.len() {
                let rem = agg.len() & 7;
                if rem != 0 {
                    agg.resize(agg.len() + (8 - rem), 0);
                }
            }
        }
        patch_rtw88_tx_agg_num(&mut agg, chunk.len() as u8);

        let written = self.transport.bulk_out(pipe, &agg)?;
        if written != agg.len() {
            return Err(UsbRadioError::Transport(format!(
                "short RTL8812BU aggregated Bulk OUT write: {written}/{} bytes",
                agg.len()
            )));
        }
        Ok(())
    }
}

impl<T: UsbTransport> UsbRadioDriver for Rtl8812buDriver<T> {
    fn chip_info(&self) -> ChipInfo {
        let info = self.transport.device_info();
        ChipInfo {
            chipset: UsbChipset::Rtl8812bu,
            name: "RTL8812BU",
            family: "rtw88",
            tx_desc_size: RTW88_TX_DESC_SIZE,
            rx_desc_size: RTW88_RX_DESC_SIZE,
            vid: info.vid,
            pid: info.pid,
            supports_he: false,
        }
    }

    fn capabilities(&self) -> RadioCapabilities {
        let mac = self
            .mac_address
            .lock()
            .map(|g| *g)
            .unwrap_or(RTW88_DEFAULT_MAC);
        build_usb_capabilities("RTL8812BU", false, 1_048_575, mac)
    }

    fn init_and_load_firmware(&mut self, fw: &VerifiedFirmware) -> Result<()> {
        if fw.chipset != UsbChipset::Rtl8812bu {
            return Err(UsbRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!("expected RTL8812BU firmware, got {}", fw.chipset),
            });
        }

        // 1. Hardware power-on sequence (`carddis -> cardemu -> act`).
        self.power_on()?;

        // 2. Read & parse eFuse (MAC address, RFE option, crystal cap, TX power base).
        let efuse = self.read_efuse()?;

        // 3. Enable MCU firmware download mode and stream firmware chunks over Bulk OUT.
        self.write32(regs::REG_MCUFW_CTRL, 0x0000_0001)?;
        let fw_pipe = self
            .transport
            .endpoints()
            .bulk_out_hi
            .unwrap_or(self.transport.endpoints().bulk_out_be);

        for chunk in fw.data.chunks(RTW88_FW_CHUNK_BYTES) {
            let mut packet = Vec::with_capacity(RTW88_TX_DESC_SIZE + chunk.len());
            let fw_desc = Rtw88TxDesc {
                pkt_size: chunk.len() as u16,
                offset: RTW88_TX_DESC_SIZE as u8,
                qsel: Rtw88Qsel::High as u8,
                nav_use_hdr: true,
                dma_txagg_num: 1,
                ..Default::default()
            };
            packet.extend_from_slice(&fw_desc.encode());
            packet.extend_from_slice(chunk);
            let written = self.transport.bulk_out(fw_pipe, &packet)?;
            if written != packet.len() {
                return Err(UsbRadioError::Transport(format!(
                    "short RTL8812BU firmware Bulk OUT write: {written}/{} bytes",
                    packet.len()
                )));
            }
        }

        // 4. Signal firmware ready, initialize MAC/BB/RF, program station MAC, and tune ch 149@80.
        self.write32(regs::REG_MCUFW_CTRL, regs::MCUFW_DL_READY)?;
        let _status = self.read32(regs::REG_MCUFW_CTRL)?;
        self.mac_init()?;
        self.phy_init(&efuse)?;

        let mac = self
            .mac_address
            .lock()
            .map(|g| *g)
            .unwrap_or(RTW88_DEFAULT_MAC);
        self.set_mac_address(mac)?;
        let ch = self.channel.load(Ordering::Acquire);
        let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        self.set_channel(ch, bw)?;

        self.initialized.store(true, Ordering::Release);
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        let cfg = compute_channel_config(channel, bw)?;
        let rfe_option = self.efuse().rfe_option;

        self.set_channel_bb(cfg, rfe_option)?;
        self.set_channel_mac(cfg)?;
        self.set_channel_rf(cfg)?;

        self.channel.store(channel, Ordering::Release);
        self.bandwidth.store(bw.to_wire_byte(), Ordering::Release);
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        let (lo, hi) = split_mac_le(mac)?;
        self.write32(regs::REG_MACID, lo)?;
        self.write16(regs::REG_MACID_HI, hi)?;
        // Also program AWDL BSSID (`00:25:00:ff:94:73`) into BSSID register for hardware filtering.
        let bssid = justdrop_radio_proto::AWDL_BSSID;
        let bssid_lo = u32::from_le_bytes([bssid[0], bssid[1], bssid[2], bssid[3]]);
        let bssid_hi = u16::from_le_bytes([bssid[4], bssid[5]]);
        self.write32(regs::REG_BSSID, bssid_lo)?;
        self.write16(regs::REG_BSSID_HI, bssid_hi)?;
        if let Ok(mut guard) = self.mac_address.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn configure_block_ack(&mut self, config: BlockAckConfig) -> Result<()> {
        let (peer_lo, ctrl) = encode_block_ack_regs(&config)?;
        self.write32(regs::REG_BA_PARAM, peer_lo)?;
        self.write32(regs::REG_BA_CTRL, ctrl)?;
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        if !self.powered_on.load(Ordering::Acquire) {
            self.power_on()?;
            self.mac_init()?;
            let efuse = self.efuse();
            self.phy_init(&efuse)?;
            let mac = self
                .mac_address
                .lock()
                .map(|g| *g)
                .unwrap_or(RTW88_DEFAULT_MAC);
            self.set_mac_address(mac)?;
            let ch = self.channel.load(Ordering::Acquire);
            let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
                .unwrap_or(ChannelBandwidth::Mhz80);
            self.set_channel(ch, bw)?;
        }
        self.write16(regs::REG_TXPAUSE, 0x0000)?;
        self.write16(regs::REG_CR, regs::CR_ENABLE_ALL)?;
        self.apply_awdl_rx_filter()?;
        self.transport.set_rx_streaming(true);
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.power_off()
    }

    fn encode_tx_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<Vec<u8>> {
        let desc = Rtw88TxDesc::from_frame_meta(meta, payload)?;
        let mut out = Vec::with_capacity(RTW88_TX_DESC_SIZE + payload.len());
        out.extend_from_slice(&desc.encode());
        out.extend_from_slice(payload);
        Ok(out)
    }

    fn decode_rx_frame(&self, raw_usb_packet: &[u8]) -> Result<Vec<RadioFrame>> {
        let active_channel = self.channel.load(Ordering::Acquire);
        let active_bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        decode_rx_packets(
            RTW88_RX_DESC_SIZE,
            "rtw88",
            self.strip_fcs,
            raw_usb_packet,
            |remaining| {
                let desc = Rtw88RxDesc::decode(remaining)?;
                let drv_info_bytes = (desc.drv_info_size as usize) * 8;
                let phy_slice =
                    if desc.phy_status && remaining.len() >= RTW88_RX_DESC_SIZE + drv_info_bytes {
                        Some(&remaining[RTW88_RX_DESC_SIZE..RTW88_RX_DESC_SIZE + drv_info_bytes])
                    } else {
                        None
                    };

                let meta = (!desc.is_c2h && !desc.crc32_err && !desc.icv_err).then(|| {
                    let phy_parsed =
                        phy_slice.and_then(|s| parse_rtw8822b_phy_status(s, desc.rx_rate));
                    let bw_code = if desc.bw != 0 {
                        desc.bw
                    } else {
                        phy_parsed.and_then(|(_, b)| b).unwrap_or(desc.bw)
                    };
                    let bw = ChannelBandwidth::from_wire_byte(bw_code).unwrap_or(active_bw);
                    let (rate_mbps, mut flags) = rtw88_decode_rate(desc.rx_rate, bw);
                    if desc.short_gi {
                        flags |= FrameFlags::SHORT_GI;
                    }
                    let rssi_dbm = phy_parsed.map(|(r, _)| r).unwrap_or(-60);
                    FrameMeta {
                        timestamp_us: desc.tsfl as u64,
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
                    desc_size: RTW88_RX_DESC_SIZE,
                    drv_info_bytes,
                    shift_bytes: desc.shift as usize,
                    pkt_len: desc.pkt_len as usize,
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
            "RTL8812BU",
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
                UsbRadioError::InvalidState("RTL8812BU driver is not running".to_string()),
            ));
        }
        let eps = self.transport.endpoints();
        let mut idx = 0usize;
        while idx < frames.len() {
            let (meta, payload) = frames[idx];
            if payload.is_empty()
                || payload.len() > MAX_FRAME_PAYLOAD_LEN
                || payload.len() > u16::MAX as usize
            {
                return Err((
                    idx,
                    UsbRadioError::Descriptor(format!(
                        "invalid rtw88 TX payload length: {}",
                        payload.len()
                    )),
                ));
            }
            let is_mgmt =
                (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
            if is_mgmt {
                if let Err(err) = self.transmit_frame(&meta, payload) {
                    return Err((idx, err));
                }
                idx += 1;
                continue;
            }

            // Coalesce up to RTW88_MAX_TX_AGG_NUM consecutive valid non-mgmt data frames on `bulk_out_be`.
            let start = idx;
            let mut acc_bytes = 0usize;
            while idx < frames.len() && (idx - start) < RTW88_MAX_TX_AGG_NUM {
                let (m, p) = frames[idx];
                if p.is_empty() || p.len() > MAX_FRAME_PAYLOAD_LEN || p.len() > u16::MAX as usize {
                    break;
                }
                let mgmt = (p[0] & 0x0C) == 0x00 || m.flags.contains(FrameFlags::AWDL_ACTION);
                if mgmt {
                    break;
                }
                let Some(aligned_len) = RTW88_TX_DESC_SIZE
                    .checked_add(p.len())
                    .and_then(|v| v.checked_add(7))
                    .map(|v| v & !7)
                else {
                    break;
                };
                if idx > start && acc_bytes.saturating_add(aligned_len) > RTW88_TX_AGG_MAX_BYTES {
                    break;
                }
                acc_bytes = acc_bytes.saturating_add(aligned_len);
                idx += 1;
            }
            if let Err(err) = self.send_aggregated_data_chunk(eps.bulk_out_be, &frames[start..idx])
            {
                return Err((start, err));
            }
        }
        Ok(frames.len())
    }

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        receive_usb_frames(self, &self.transport, &self.running, RTW88_RX_BUF_SIZE)
    }
}

/// Maps RAL [`FrameMeta`] rate/flags onto a Realtek `rtw88` hardware rate index.
///
/// - Legacy OFDM (`0x04..=0x0B`): 6M..54M
/// - HT 1SS/2SS (`0x0C..=0x1B`): MCS0..MCS15
/// - VHT 1SS/2SS (`0x2C..=0x3F`): 1SS MCS0..MCS9 (`0x2C..=0x35`), 2SS MCS0..MCS9 (`0x36..=0x3F`)
pub fn rtw88_encode_rate(meta: &FrameMeta) -> u8 {
    if meta.flags.contains(FrameFlags::VHT) {
        if meta.rate_mbps > 433 {
            // VHT 2SS MCS0..MCS9 -> 0x36..0x3F
            let mcs = match meta.rate_mbps {
                434..=520 => 5,
                521..=650 => 7,
                651..=780 => 8,
                _ => 9,
            };
            0x36 + mcs
        } else {
            // VHT 1SS MCS0..MCS9 -> 0x2C..0x35
            let mcs = match meta.rate_mbps {
                0..=40 => 0,
                41..=80 => 2,
                81..=150 => 4,
                151..=260 => 6,
                261..=360 => 7,
                361..=400 => 8,
                _ => 9,
            };
            0x2C + mcs
        }
    } else if meta.flags.contains(FrameFlags::HT) {
        if meta.rate_mbps > 150 {
            // HT 2SS MCS8..MCS15 -> 0x14..0x1B
            let mcs = match meta.rate_mbps {
                151..=200 => 4,
                201..=260 => 6,
                _ => 7,
            };
            0x14 + mcs
        } else {
            // HT 1SS MCS0..MCS7 -> 0x0C..0x13
            let mcs = match meta.rate_mbps {
                0..=15 => 0,
                16..=30 => 2,
                31..=50 => 4,
                51..=65 => 6,
                _ => 7,
            };
            0x0C + mcs
        }
    } else {
        // Legacy OFDM: 6M=0x04, 12M=0x06, 24M=0x08, 54M=0x0B
        encode_legacy_ofdm_rate(meta.rate_mbps)
    }
}

/// Decodes a Realtek `rtw88` hardware RX rate index into `(rate_mbps, FrameFlags)`.
pub fn rtw88_decode_rate(hw_rate: u8, bw: ChannelBandwidth) -> (u16, FrameFlags) {
    let bw_mult = bw_multiplier(bw);
    match hw_rate {
        0x00..=0x0B => (LEGACY_RATES_MBPS[hw_rate as usize], FrameFlags::NONE),
        0x0C..=0x1B => {
            let streams = if hw_rate >= 0x14 { 2 } else { 1 };
            let base = HT_BASE_MBPS[((hw_rate - 0x0C) % 8) as usize];
            (base * streams * bw_mult.min(2), FrameFlags::HT)
        }
        0x2C..=0x3F => {
            let offset = hw_rate - 0x2C;
            let streams = if offset >= 10 { 2 } else { 1 };
            let base = VHT_BASE_MBPS[(offset % 10) as usize];
            (base * streams * bw_mult, FrameFlags::VHT)
        }
        _ => (6, FrameFlags::NONE),
    }
}
