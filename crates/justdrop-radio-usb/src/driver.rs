//! Shared USB radio driver trait, chipset metadata, and IEEE 802.11 channel validation helpers.

use crate::device::UsbChipset;
use crate::error::{Result, UsbRadioError};
use crate::firmware::VerifiedFirmware;
use crate::usb::UsbTransport;
use justdrop_radio_proto::{
    BackendKind, Band, BlockAckConfig, BlockAckDirection, ChannelBandwidth, DEFAULT_RING_CAPACITY,
    FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN, RadioCapabilities, RadioFrame,
    validate_unicast_mac,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};

/// Supported 2.4 GHz IEEE 802.11 channels (incl. AWDL channel 6).
pub const CHANNELS_2_4GHZ: &[u16] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];

/// Supported 5 GHz IEEE 802.11 channels (incl. primary AWDL channels 44 and 149).
pub const CHANNELS_5GHZ: &[u16] = &[
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165,
];

/// Primary AWDL rendezvous channels.
pub const AWDL_CHANNELS: &[u16] = &[6, 44, 149];

/// Static identity and driver metadata for a Realtek USB Wi-Fi chipset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChipInfo {
    /// Chipset enum variant.
    pub chipset: UsbChipset,
    /// Marketing / driver name (e.g., `"RTL8812BU"`, `"RTL8912AU"`).
    pub name: &'static str,
    /// BSD-3-Clause upstream driver family (`"rtw88"` or `"rtw89"`).
    pub family: &'static str,
    /// Fixed USB TX descriptor size in bytes.
    pub tx_desc_size: usize,
    /// Fixed USB RX descriptor size in bytes.
    pub rx_desc_size: usize,
    /// USB Vendor ID of the opened adapter.
    pub vid: u16,
    /// USB Product ID of the opened adapter.
    pub pid: u16,
    /// Whether Wi-Fi 6 (802.11ax HE) is supported.
    pub supports_he: bool,
}

/// Maximum number of packets aggregated in a single `rtw88` USB Bulk OUT transfer.
pub const MAX_USB_TX_BATCH: usize = 32;

/// Resolved IEEE 802.11 channel, center frequency, and primary sub-channel geometry
/// shared by `rtw88` and `rtw89` hardware channel programming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelConfig {
    /// Primary 20 MHz IEEE 802.11 channel number (e.g., `6`, `44`, `149`).
    pub primary_ch: u16,
    /// Center channel number for the configured bandwidth (e.g., `42` for ch 44@80, `155` for ch 149@80).
    pub center_ch: u16,
    /// Center frequency in MHz (e.g., `2437`, `5210`, `5775`).
    pub center_freq_mhz: u16,
    /// Channel bandwidth.
    pub bw: ChannelBandwidth,
    /// `true` for 2.4 GHz, `false` for 5 GHz.
    pub is_2g: bool,
    /// Realtek 20 MHz primary sub-channel offset (`RTW_SC_DONT_CARE=0`, `UPPER=1`, `LOWER=2`, `UPMOST=3`, `LOWEST=4`).
    pub txsc20: u8,
    /// Realtek 40 MHz primary sub-channel offset (`0` for 20/40 MHz, `9=UPPER`, `10=LOWER` for 80 MHz).
    pub txsc40: u8,
    /// `rtw89` primary 20 MHz sub-channel index (`0..=3`).
    pub pri_ch_idx_89: u8,
}

/// Computes exact IEEE 802.11 center channel, frequency, and Realtek sub-channel codes
/// for `(channel, bw)` (including AWDL channels 6, 44, and 149 at 20/40/80 MHz).
pub fn compute_channel_config(channel: u16, bw: ChannelBandwidth) -> Result<ChannelConfig> {
    validate_channel_bandwidth(channel, bw)?;
    let is_2g = channel <= 14;
    let invalid = || UsbRadioError::InvalidChannel {
        channel,
        bandwidth: bw,
    };

    let (center_ch, pri_ch_idx_89, txsc20, txsc40) = match (is_2g, bw) {
        (_, ChannelBandwidth::Mhz20) => (channel, 0, 0, 0),
        (true, ChannelBandwidth::Mhz40) if channel <= 7 => (channel + 2, 1, 2, 0),
        (true, ChannelBandwidth::Mhz40) => (channel - 2, 0, 1, 0),
        (true, ChannelBandwidth::Mhz80) => return Err(invalid()),
        (false, ChannelBandwidth::Mhz40) => {
            let base = if channel <= 64 {
                36 + ((channel - 36) / 8) * 8
            } else if channel <= 144 {
                100 + ((channel - 100) / 8) * 8
            } else {
                149 + ((channel - 149) / 8) * 8
            };
            let is_lower = channel < base + 2;
            (
                base + 2,
                u8::from(is_lower),
                if is_lower { 2 } else { 1 },
                0,
            )
        }
        (false, ChannelBandwidth::Mhz80) => {
            let (center, pos) = match channel {
                36..=48 => (42, ((channel - 36) / 4) as u8),
                52..=64 => (58, ((channel - 52) / 4) as u8),
                100..=112 => (106, ((channel - 100) / 4) as u8),
                116..=128 => (122, ((channel - 116) / 4) as u8),
                132..=144 => (138, ((channel - 132) / 4) as u8),
                149..=161 => (155, ((channel - 149) / 4) as u8),
                _ => return Err(invalid()),
            };
            let (pri89, sc20, sc40) = match pos {
                0 => (3, 4, 10), // lowest 20M inside lower 40M (e.g. ch 36, 149)
                1 => (1, 2, 10), // upper-low 20M inside lower 40M (e.g. ch 40, 153)
                2 => (0, 1, 9),  // lower-high 20M inside upper 40M (e.g. ch 44, 157)
                _ => (2, 3, 9),  // upmost 20M inside upper 40M (e.g. ch 48, 161)
            };
            (center, pri89, sc20, sc40)
        }
    };

    let center_freq_mhz = if is_2g {
        if center_ch == 14 {
            2484
        } else {
            2407 + center_ch * 5
        }
    } else {
        5000 + center_ch * 5
    };

    Ok(ChannelConfig {
        primary_ch: channel,
        center_ch,
        center_freq_mhz,
        bw,
        is_2g,
        txsc20,
        txsc40,
        pri_ch_idx_89,
    })
}

/// Detects an IEEE 802.11 Apple AWDL Action frame (`subtype = 0xD0` + AWDL BSSID or Apple OUI `00:17:F2`).
pub fn is_awdl_action_frame(frame: &[u8]) -> bool {
    if frame.len() < 24 || (frame[0] & 0xFC) != 0xD0 {
        return false;
    }
    frame[16..22] == justdrop_radio_proto::AWDL_BSSID
        || (frame.len() >= 28 && frame[25..28] == [0x00, 0x17, 0xF2])
}

/// Decodes a Realtek physical eFuse byte stream (1-byte / 2-byte TLV block headers) into a
/// `logical_size`-byte logical eFuse map (pre-filled with `0xFF`), matching upstream BSD-3-Clause
/// `rtw88/efuse.c:rtw_dump_logical_efuse_map` and `rtw89/efuse.c:rtw89_dump_logical_efuse_map`.
pub fn decode_realtek_logical_efuse(
    physical: &[u8],
    usable_len: usize,
    logical_size: usize,
) -> Result<Vec<u8>> {
    let mut logical = vec![0xFFu8; logical_size];
    let limit = physical.len().min(usable_len);
    let mut phy_idx = 0usize;

    while phy_idx < limit {
        let hdr1 = physical[phy_idx];
        if hdr1 == 0xFF {
            break;
        }
        let (blk_idx, word_en) = if (hdr1 & 0x1F) == 0x0F {
            if phy_idx + 1 >= limit {
                break;
            }
            let hdr2 = physical[phy_idx + 1];
            if hdr2 == 0xFF {
                break;
            }
            let blk = (((hdr2 & 0xF0) >> 1) | ((hdr1 >> 5) & 0x07)) as usize;
            phy_idx += 2;
            (blk, hdr2 & 0x0F)
        } else {
            let blk = ((hdr1 & 0xF0) >> 4) as usize;
            phy_idx += 1;
            (blk, hdr1 & 0x0F)
        };

        for word in 0..4usize {
            if (word_en & (1 << word)) != 0 {
                continue;
            }
            let log_idx = (blk_idx << 3) + (word << 1);
            if phy_idx + 2 > limit || log_idx + 2 > logical_size {
                return Err(UsbRadioError::Descriptor(format!(
                    "malformed Realtek physical eFuse at phy=0x{phy_idx:x}, log=0x{log_idx:x}"
                )));
            }
            logical[log_idx] = physical[phy_idx];
            logical[log_idx + 1] = physical[phy_idx + 1];
            phy_idx += 2;
        }
    }

    Ok(logical)
}

/// Encodes `(logical_offset, bytes)` entries into a Realtek physical eFuse TLV byte stream
/// (1-byte headers for blocks `< 16`, 2-byte extended headers for blocks `>= 16`).
///
/// Useful for building realistic eFuse fixtures in hardware-free tests.
pub fn encode_realtek_physical_efuse(logical: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let num_blocks = logical.len().div_ceil(8);
    for blk in 0..num_blocks {
        let base = blk * 8;
        let mut word_en = 0x0Fu8;
        let mut words = Vec::new();
        for w in 0..4usize {
            let off = base + w * 2;
            let b0 = logical.get(off).copied().unwrap_or(0xFF);
            let b1 = logical.get(off + 1).copied().unwrap_or(0xFF);
            if b0 != 0xFF || b1 != 0xFF {
                word_en &= !(1u8 << w);
                words.push((b0, b1));
            }
        }
        if word_en == 0x0F {
            continue;
        }
        if blk < 16 && (blk as u8) != 0x0F {
            out.push(((blk as u8) << 4) | (word_en & 0x0F));
        } else {
            let hdr1 = (((blk as u8) & 0x07) << 5) | 0x0F;
            let hdr2 = ((((blk >> 3) as u8) & 0x0F) << 4) | (word_en & 0x0F);
            out.push(hdr1);
            out.push(hdr2);
        }
        for (b0, b1) in words {
            out.push(b0);
            out.push(b1);
        }
    }
    out.push(0xFF);
    out
}

/// Decodes a Realtek `rtw89` 2-byte-header physical eFuse stream (skipping `sec_ctrl` prefix/suffix)
/// into a `logical_size`-byte logical eFuse map (pre-filled with `0xFF`), matching upstream
/// BSD-3-Clause `rtw89/efuse.c:rtw89_dump_logical_efuse_map`.
pub fn decode_rtw89_logical_efuse(
    physical: &[u8],
    sec_ctrl_size: usize,
    logical_size: usize,
) -> Result<Vec<u8>> {
    let mut logical = vec![0xFFu8; logical_size];
    if physical.len() <= sec_ctrl_size.saturating_mul(2) {
        return Ok(logical);
    }
    let limit = physical.len() - sec_ctrl_size;
    let mut phy_idx = sec_ctrl_size;

    while phy_idx + 1 < limit {
        let hdr1 = physical[phy_idx];
        let hdr2 = physical[phy_idx + 1];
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
            if phy_idx + 2 > limit || log_idx + 2 > logical_size {
                return Err(UsbRadioError::Descriptor(format!(
                    "malformed rtw89 physical eFuse at phy=0x{phy_idx:x}, log=0x{log_idx:x}"
                )));
            }
            logical[log_idx] = physical[phy_idx];
            logical[log_idx + 1] = physical[phy_idx + 1];
            phy_idx += 2;
        }
    }

    Ok(logical)
}

/// Encodes a logical `rtw89` eFuse map into the 2-byte-header physical stream with `sec_ctrl_size`
/// prefix/suffix bytes for hardware-free eFuse tests.
pub fn encode_rtw89_physical_efuse(logical: &[u8], sec_ctrl_size: usize) -> Vec<u8> {
    let mut out = vec![0x00u8; sec_ctrl_size];
    let num_blocks = logical.len().div_ceil(8).min(256);
    for blk in 0..num_blocks {
        let base = blk * 8;
        let mut word_en = 0x0Fu8;
        let mut words = Vec::new();
        for w in 0..4usize {
            let off = base + w * 2;
            let b0 = logical.get(off).copied().unwrap_or(0xFF);
            let b1 = logical.get(off + 1).copied().unwrap_or(0xFF);
            if b0 != 0xFF || b1 != 0xFF {
                word_en &= !(1u8 << w);
                words.push((b0, b1));
            }
        }
        if word_en == 0x0F {
            continue;
        }
        let hdr1 = ((blk >> 4) as u8) & 0x0F;
        let hdr2 = (((blk & 0x0F) as u8) << 4) | (word_en & 0x0F);
        out.push(hdr1);
        out.push(hdr2);
        for (b0, b1) in words {
            out.push(b0);
            out.push(b1);
        }
    }
    out.push(0xFF);
    out.push(0xFF);
    out.resize(out.len() + sec_ctrl_size, 0xFF);
    out
}

/// Unified chipset driver interface implemented by [`crate::rtw88::Rtl8812buDriver`] (`rtw88`)
/// and [`crate::rtw89::Rtl8912auDriver`] (`rtw89`).
pub trait UsbRadioDriver: Send + Sync {
    /// Returns static chipset and descriptor metadata.
    fn chip_info(&self) -> ChipInfo;

    /// Returns RAL [`RadioCapabilities`] advertised over `ProbeCapabilities`.
    fn capabilities(&self) -> RadioCapabilities;

    /// Powers on the adapter, downloads the verified firmware image, and brings MAC/BB/RF online.
    fn init_and_load_firmware(&mut self, fw: &VerifiedFirmware) -> Result<()>;

    /// Tunes the adapter to `channel` and `bw` (supporting AWDL channels 6, 44, 149 at 20/40/80 MHz).
    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()>;

    /// Programs the station / AWDL MAC address into hardware MAC registers.
    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()>;

    /// Configures or removes an 802.11 Block Ack (ADDBA/DELBA) hardware session.
    fn configure_block_ack(&mut self, config: BlockAckConfig) -> Result<()>;

    /// Enables active 802.11 monitor/AWDL TX and RX on the adapter.
    fn start(&mut self) -> Result<()>;

    /// Disables TX/RX and places the adapter into low-power idle state.
    fn stop(&mut self) -> Result<()>;

    /// Encodes a raw 802.11 frame + [`FrameMeta`] into a USB Bulk OUT buffer prefixed with the
    /// chipset's little-endian TX descriptor.
    fn encode_tx_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<Vec<u8>>;

    /// Decodes one or more aggregated USB Bulk IN frames into [`RadioFrame`] values with
    /// Radiotap-equivalent [`FrameMeta`] (RSSI, rate, channel, bandwidth) and optional FCS stripping.
    fn decode_rx_frame(&self, raw_usb_packet: &[u8]) -> Result<Vec<RadioFrame>>;

    /// Encodes and transmits a raw 802.11 frame over USB Bulk OUT.
    fn transmit_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()>;

    /// Encodes and transmits a FIFO batch of raw 802.11 frames over USB Bulk OUT,
    /// avoiding per-frame lock overhead and enabling hardware USB TX aggregation where supported.
    ///
    /// Returns `Ok(frames.len())` on full acceptance, or `Err((sent_so_far, err))` on partial stop.
    fn transmit_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, UsbRadioError)> {
        for (idx, (meta, payload)) in frames.iter().enumerate() {
            if let Err(err) = self.transmit_frame(meta, payload) {
                return Err((idx, err));
            }
        }
        Ok(frames.len())
    }

    /// Reads one USB Bulk IN transfer and decodes any received 802.11 frames.
    ///
    /// Returns an empty `Vec` if no packets arrived before the Bulk IN timeout.
    fn receive_frames(&self) -> Result<Vec<RadioFrame>>;
}

/// Validates whether `(channel, bw)` is a legal 2.4 GHz or 5 GHz Wi-Fi combination.
///
/// - 2.4 GHz channels (1–13, incl. AWDL ch 6): supports 20 MHz and 40 MHz.
/// - 5 GHz channels (36–165, incl. AWDL ch 44 & 149): supports 20 MHz, 40 MHz, and 80 MHz
///   (except ch 165 which is 20 MHz only).
pub fn validate_channel_bandwidth(channel: u16, bw: ChannelBandwidth) -> Result<()> {
    if CHANNELS_2_4GHZ.contains(&channel) {
        return match bw {
            ChannelBandwidth::Mhz20 | ChannelBandwidth::Mhz40 => Ok(()),
            ChannelBandwidth::Mhz80 => Err(UsbRadioError::InvalidChannel {
                channel,
                bandwidth: bw,
            }),
        };
    }

    if CHANNELS_5GHZ.contains(&channel) {
        if channel == 165 && bw != ChannelBandwidth::Mhz20 {
            return Err(UsbRadioError::InvalidChannel {
                channel,
                bandwidth: bw,
            });
        }
        return Ok(());
    }

    Err(UsbRadioError::InvalidChannel {
        channel,
        bandwidth: bw,
    })
}

/// Returns the combined list of supported 2.4 GHz + 5 GHz channels.
pub fn all_dual_band_channels() -> Vec<u16> {
    let mut channels = Vec::with_capacity(CHANNELS_2_4GHZ.len() + CHANNELS_5GHZ.len());
    channels.extend_from_slice(CHANNELS_2_4GHZ);
    channels.extend_from_slice(CHANNELS_5GHZ);
    channels
}

/// Computes the 16-bit XOR checksum over an even-length slice of little-endian 16-bit words,
/// as required by Realtek `rtw88` / `rtw89` USB TX descriptors.
pub use justdrop_radio_proto::rtw89_desc::tx_desc_checksum as rtw_tx_desc_checksum;

/// Strips a trailing 4-byte IEEE 802.11 FCS if present (`payload.len() >= 14`).
pub fn strip_fcs_if_present(payload: &[u8], has_fcs: bool) -> &[u8] {
    if has_fcs && payload.len() >= 14 {
        &payload[..payload.len() - 4]
    } else {
        payload
    }
}

pub(crate) const LEGACY_RATES_MBPS: [u16; 12] = [1, 2, 5, 11, 6, 9, 12, 18, 24, 36, 48, 54];
pub(crate) const HT_BASE_MBPS: [u16; 8] = [7, 14, 22, 29, 43, 58, 65, 72];
pub(crate) const VHT_BASE_MBPS: [u16; 10] = [8, 17, 26, 34, 52, 69, 78, 86, 104, 108];

pub(crate) const fn bw_multiplier(bw: ChannelBandwidth) -> u16 {
    match bw {
        ChannelBandwidth::Mhz20 => 1,
        ChannelBandwidth::Mhz40 => 2,
        ChannelBandwidth::Mhz80 => 4,
    }
}

pub(crate) fn rate_step<T: Copy>(rate: u16, steps: &[(u16, T)], max: T) -> T {
    steps
        .iter()
        .find(|&&(m, _)| rate <= m)
        .map_or(max, |&(_, c)| c)
}

pub(crate) const fn encode_legacy_ofdm_rate(rate_mbps: u16) -> u8 {
    match rate_mbps {
        0..=6 => 0x04,
        7..=12 => 0x06,
        13..=24 => 0x08,
        25..=36 => 0x09,
        37..=48 => 0x0A,
        _ => 0x0B,
    }
}

pub(crate) fn build_usb_capabilities(
    chip_name: &str,
    supports_he: bool,
    max_ampdu_len: u32,
    mac_address: [u8; 6],
) -> RadioCapabilities {
    RadioCapabilities {
        chip_name: chip_name.to_string(),
        backend_kind: BackendKind::Usb,
        driver_version: env!("CARGO_PKG_VERSION").to_string(),
        supported_bands: vec![Band::Band2_4Ghz, Band::Band5Ghz],
        supported_channels: all_dual_band_channels(),
        supported_bandwidths: vec![
            ChannelBandwidth::Mhz20,
            ChannelBandwidth::Mhz40,
            ChannelBandwidth::Mhz80,
        ],
        supports_ht: true,
        supports_vht: true,
        supports_he,
        max_ampdu_len,
        max_frame_size: MAX_FRAME_PAYLOAD_LEN as u32,
        tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
        rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
        mac_address,
    }
}

pub(crate) fn split_mac_le(mac: [u8; 6]) -> Result<(u32, u16)> {
    validate_unicast_mac(mac).map_err(|_| UsbRadioError::InvalidMacAddress)?;
    Ok((
        u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
        u16::from_le_bytes([mac[4], mac[5]]),
    ))
}

pub(crate) fn encode_block_ack_regs(config: &BlockAckConfig) -> Result<(u32, u32)> {
    if config.tid > 15 {
        return Err(UsbRadioError::InvalidState(format!(
            "invalid Block Ack TID {} (expected 0..=15)",
            config.tid
        )));
    }
    let dir_bit = match config.direction {
        BlockAckDirection::Tx => 0,
        BlockAckDirection::Rx => 1 << 30,
    };
    let en_bit = if config.enabled { 1 << 31 } else { 0 };
    let ctrl = en_bit
        | dir_bit
        | (((config.tid as u32) & 0x0F) << 24)
        | (((config.window_size as u32) & 0x0FFF) << 12)
        | ((config.start_seq as u32) & 0x0FFF);
    let peer_lo = u32::from_le_bytes([
        config.peer_mac[0],
        config.peer_mac[1],
        config.peer_mac[2],
        config.peer_mac[3],
    ]);
    Ok((peer_lo, ctrl))
}

pub(crate) fn transmit_usb_frame<T: UsbTransport>(
    driver: &impl UsbRadioDriver,
    transport: &T,
    running: &AtomicBool,
    name: &str,
    meta: &FrameMeta,
    payload: &[u8],
) -> Result<()> {
    if !running.load(Ordering::Acquire) {
        return Err(UsbRadioError::InvalidState(format!(
            "{name} driver is not running"
        )));
    }
    let encoded = driver.encode_tx_frame(meta, payload)?;
    let eps = transport.endpoints();
    let is_mgmt = (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
    let pipe = if is_mgmt {
        eps.bulk_out_hi.unwrap_or(eps.bulk_out_be)
    } else {
        eps.bulk_out_be
    };
    let written = transport.bulk_out(pipe, &encoded)?;
    if written != encoded.len() {
        return Err(UsbRadioError::Transport(format!(
            "short {name} Bulk OUT write: {written}/{} bytes",
            encoded.len()
        )));
    }
    Ok(())
}

pub(crate) fn receive_usb_frames<T: UsbTransport>(
    driver: &impl UsbRadioDriver,
    transport: &T,
    running: &AtomicBool,
    buf_size: usize,
) -> Result<Vec<RadioFrame>> {
    if !running.load(Ordering::Acquire) {
        return Ok(Vec::new());
    }
    let Some(raw) = transport.try_recv_bulk_in(transport.endpoints().bulk_in, buf_size)? else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    driver.decode_rx_frame(&raw)
}

pub(crate) struct RxParsedDesc {
    pub desc_size: usize,
    pub drv_info_bytes: usize,
    pub shift_bytes: usize,
    pub pkt_len: usize,
    pub meta: Option<FrameMeta>,
}

pub(crate) fn decode_rx_packets(
    min_desc_size: usize,
    family: &str,
    strip_fcs: bool,
    raw_usb_packet: &[u8],
    mut parse_desc: impl FnMut(&[u8]) -> Result<RxParsedDesc>,
) -> Result<Vec<RadioFrame>> {
    let mut frames = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw_usb_packet.len() {
        let remaining = &raw_usb_packet[cursor..];
        if remaining.len() < min_desc_size {
            if cursor == 0 {
                return Err(UsbRadioError::Descriptor(format!(
                    "truncated {family} RX buffer: {} bytes remaining",
                    remaining.len()
                )));
            }
            break;
        }
        let parsed = parse_desc(remaining)?;
        let payload_start = parsed
            .desc_size
            .checked_add(parsed.drv_info_bytes)
            .and_then(|v| v.checked_add(parsed.shift_bytes))
            .ok_or_else(|| UsbRadioError::Descriptor(format!("{family} RX offset overflow")))?;
        let payload_end = payload_start
            .checked_add(parsed.pkt_len)
            .ok_or_else(|| UsbRadioError::Descriptor(format!("{family} RX length overflow")))?;
        if payload_end > remaining.len() {
            return Err(UsbRadioError::Descriptor(format!(
                "{family} RX frame extends past USB transfer ({payload_end} > {})",
                remaining.len()
            )));
        }
        if let Some(mut meta) = parsed.meta
            && parsed.pkt_len > 0
        {
            let clean = strip_fcs_if_present(&remaining[payload_start..payload_end], strip_fcs);
            if !strip_fcs {
                meta.flags |= FrameFlags::HAS_FCS;
            }
            if is_awdl_action_frame(clean) {
                meta.flags |= FrameFlags::AWDL_ACTION;
            }
            meta.payload_len = clean.len() as u32;
            frames.push(RadioFrame::new(meta, clean.to_vec()));
        }
        let next_offset = payload_end
            .checked_add(7)
            .map(|v| v & !7)
            .ok_or_else(|| UsbRadioError::Descriptor(format!("{family} RX alignment overflow")))?;
        if next_offset == 0 {
            break;
        }
        cursor = cursor.saturating_add(next_offset);
    }
    Ok(frames)
}
