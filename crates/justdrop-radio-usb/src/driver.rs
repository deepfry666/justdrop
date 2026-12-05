//! Shared USB radio driver trait, chipset metadata, and IEEE 802.11 channel validation helpers.

use crate::device::UsbChipset;
use crate::error::{Result, UsbRadioError};
use crate::firmware::VerifiedFirmware;
use justdrop_radio_proto::{
    BlockAckConfig, ChannelBandwidth, FrameMeta, RadioCapabilities, RadioFrame,
};
use serde::{Deserialize, Serialize};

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
pub fn rtw_tx_desc_checksum(desc: &[u8]) -> u16 {
    let mut checksum = 0u16;
    let (chunks, _) = desc.as_chunks::<2>();
    for chunk in chunks {
        let word = u16::from_le_bytes(*chunk);
        checksum ^= word;
    }
    checksum
}

/// Strips a trailing 4-byte IEEE 802.11 FCS if present (`payload.len() >= 14`).
pub fn strip_fcs_if_present(payload: &[u8], has_fcs: bool) -> &[u8] {
    if has_fcs && payload.len() >= 14 {
        &payload[..payload.len() - 4]
    } else {
        payload
    }
}
