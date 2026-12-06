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
    let mut buf = vec![0u8; buf_size];
    let n = transport.bulk_in(transport.endpoints().bulk_in, &mut buf)?;
    if n == 0 {
        return Ok(Vec::new());
    }
    driver.decode_rx_frame(&buf[..n])
}

pub(crate) struct RxParsedDesc {
    pub drv_info_bytes: usize,
    pub shift_bytes: usize,
    pub pkt_len: usize,
    pub meta: Option<FrameMeta>,
}

pub(crate) fn decode_rx_packets(
    desc_size: usize,
    family: &str,
    strip_fcs: bool,
    raw_usb_packet: &[u8],
    mut parse_desc: impl FnMut(&[u8]) -> Result<RxParsedDesc>,
) -> Result<Vec<RadioFrame>> {
    let mut frames = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw_usb_packet.len() {
        let remaining = &raw_usb_packet[cursor..];
        if remaining.len() < desc_size {
            if frames.is_empty() {
                return Err(UsbRadioError::Descriptor(format!(
                    "truncated {family} RX buffer: {} bytes remaining",
                    remaining.len()
                )));
            }
            break;
        }
        let parsed = parse_desc(remaining)?;
        let payload_start = desc_size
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
            meta.payload_len = clean.len() as u32;
            frames.push(RadioFrame::new(meta, clean.to_vec()));
        }
        let next_offset = (payload_end + 7) & !7;
        if next_offset == 0 {
            break;
        }
        cursor = cursor.saturating_add(next_offset);
    }
    Ok(frames)
}
