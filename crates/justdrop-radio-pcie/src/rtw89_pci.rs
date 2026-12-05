//! Clean BSD-3-Clause PCIe register, DMA ring, and descriptor driver for Realtek
//! **RTL8852CE (`10EC:C852`, Wi-Fi 6E)** and **RTL8922AE (`10EC:8922`, Wi-Fi 7)** (`rtw89`).
//!
//! PCIe BAR register offsets, TXBD/RXBD descriptor rings, and 48-byte TXWD / 32-byte long RXD
//! bit-field layouts follow Realtek's `rtw89` conventions under the **BSD-3-Clause** license
//! option (see `NOTICE.md`).

use crate::abi::REGPROXY_ABI_VERSION;
use crate::device::{PcieChipset, lookup_pcie_device};
use crate::error::{PcieRadioError, Result};
use crate::firmware::VerifiedPcieFirmware;
use crate::regproxy::{DmaAllocation, MockRegProxyTransport, RegProxyTransport};
use justdrop_radio_proto::{
    BackendKind, Band, BlockAckConfig, BlockAckDirection, ChannelBandwidth, DEFAULT_RING_CAPACITY,
    FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN, RadioCapabilities, RadioFrame,
    validate_unicast_mac,
};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};

/// Fixed size of an `rtw89` TXWD descriptor (24-byte TXWD body + 24-byte TXWD info = 48 bytes).
pub const RTW89_TX_DESC_SIZE: usize = 48;

/// Fixed size of an `rtw89` long RX descriptor (32 bytes = 8 little-endian `u32` words).
pub const RTW89_RX_DESC_SIZE: usize = 32;

/// Fixed size of an `rtw89` 64-bit PCIe TX Buffer Descriptor (`TXBD`, 16 bytes).
pub const RTW89_PCI_TXBD_SIZE: usize = 16;

/// Fixed size of an `rtw89` 64-bit PCIe RX Buffer Descriptor (`RXBD`, 16 bytes).
pub const RTW89_PCI_RXBD_SIZE: usize = 16;

/// Number of descriptors in the Best-Effort (BE) PCIe TXBD ring.
pub const TX_BE_RING_LEN: u16 = 64;

/// Number of descriptors in the Management / AWDL Action PCIe TXBD ring.
pub const TX_MGMT_RING_LEN: u16 = 32;

/// Number of descriptors in the PCIe RXQ RXBD ring.
pub const RX_RING_LEN: u16 = 64;

/// Per-slot DMA buffer size in bytes (4 KiB, accommodates 48B TXWD/32B RXD + max 802.11 frame).
pub const DMA_SLOT_BYTES: usize = 4096;

/// Maximum firmware chunk size uploaded per DMA transfer (4 KiB).
const RTW89_FW_CHUNK_BYTES: usize = 4096;

/// Supported 2.4 GHz IEEE 802.11 channels (incl. AWDL channel 6).
pub const CHANNELS_2_4GHZ: &[u16] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];

/// Supported 5 GHz IEEE 802.11 channels (incl. primary AWDL channels 44 and 149).
pub const CHANNELS_5GHZ: &[u16] = &[
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165,
];

/// Primary AWDL rendezvous channels.
pub const AWDL_CHANNELS: &[u16] = &[6, 44, 149];

/// `rtw89` AX/BE-MAC PCIe BAR hardware register addresses (RTL8852CE / RTL8922AE family).
pub mod regs {
    /// System function enable register (`R_AX_SYS_FUNC_EN`).
    pub const R_AX_SYS_FUNC_EN: u32 = 0x0002;
    /// Power management control (`R_AX_PMC_DBG_CTRL2`).
    pub const R_AX_PMC_DBG_CTRL2: u32 = 0x0008;
    /// Firmware download control & WCPU status (`R_AX_WCPU_FW_CTRL`).
    pub const R_AX_WCPU_FW_CTRL: u32 = 0x01E0;

    /// PCIe HCI DMA init & enable control (`R_AX_PCIE_INIT_CFG1`).
    pub const R_AX_PCIE_INIT_CFG1: u32 = 0x1000;
    /// PCIe DMA channel stop register (`R_AX_PCIE_DMA_STOP1`).
    pub const R_AX_PCIE_DMA_STOP1: u32 = 0x1010;
    /// PCIe DMA channel busy status register (`R_AX_PCIE_DMA_BUSY1`).
    pub const R_AX_PCIE_DMA_BUSY1: u32 = 0x101C;

    /// Best-Effort (CH0) TXBD host/hw index doorbell (`R_AX_ACH0_TXBD_IDX`).
    pub const R_AX_ACH0_TXBD_IDX: u32 = 0x1050;
    /// RXQ RXBD host/hw index register (`R_AX_RXQ_RXBD_IDX`: bits `[15:0]` host, `[31:16]` hw).
    pub const R_AX_RXQ_RXBD_IDX: u32 = 0x1054;
    /// Management / AWDL (CH8) TXBD host/hw index doorbell (`R_AX_CH8_TXBD_IDX`).
    pub const R_AX_CH8_TXBD_IDX: u32 = 0x1070;
    /// Firmware download (CH12) TXBD host/hw index doorbell (`R_AX_CH12_TXBD_IDX`).
    pub const R_AX_CH12_TXBD_IDX: u32 = 0x1078;

    /// Host Interrupt Mask Register (`R_AX_PCIE_HIMR00`).
    pub const R_AX_PCIE_HIMR00: u32 = 0x10B0;
    /// Host Interrupt Status Register (`R_AX_PCIE_HISR00`).
    pub const R_AX_PCIE_HISR00: u32 = 0x10B4;

    /// RXQ RXBD ring base DMA address low 32 bits (`R_AX_RXQ_RXBD_DESA_L`).
    pub const R_AX_RXQ_RXBD_DESA_L: u32 = 0x1100;
    /// RXQ RXBD ring base DMA address high 32 bits (`R_AX_RXQ_RXBD_DESA_H`).
    pub const R_AX_RXQ_RXBD_DESA_H: u32 = 0x1104;
    /// RXQ RXBD ring descriptor count (`R_AX_RXQ_RXBD_NUM`).
    pub const R_AX_RXQ_RXBD_NUM: u32 = 0x1108;

    /// ACH0 (BE) TXBD ring base DMA address low 32 bits (`R_AX_ACH0_TXBD_DESA_L`).
    pub const R_AX_ACH0_TXBD_DESA_L: u32 = 0x1110;
    /// ACH0 (BE) TXBD ring base DMA address high 32 bits (`R_AX_ACH0_TXBD_DESA_H`).
    pub const R_AX_ACH0_TXBD_DESA_H: u32 = 0x1114;
    /// ACH0 (BE) TXBD ring descriptor count (`R_AX_ACH0_TXBD_NUM`).
    pub const R_AX_ACH0_TXBD_NUM: u32 = 0x1118;

    /// CH8 (Mgmt/AWDL) TXBD ring base DMA address low 32 bits (`R_AX_CH8_TXBD_DESA_L`).
    pub const R_AX_CH8_TXBD_DESA_L: u32 = 0x1150;
    /// CH8 (Mgmt/AWDL) TXBD ring base DMA address high 32 bits (`R_AX_CH8_TXBD_DESA_H`).
    pub const R_AX_CH8_TXBD_DESA_H: u32 = 0x1154;
    /// CH8 (Mgmt/AWDL) TXBD ring descriptor count (`R_AX_CH8_TXBD_NUM`).
    pub const R_AX_CH8_TXBD_NUM: u32 = 0x1158;

    /// CH12 (FW H2C) TXBD ring base DMA address low 32 bits (`R_AX_CH12_TXBD_DESA_L`).
    pub const R_AX_CH12_TXBD_DESA_L: u32 = 0x1170;
    /// CH12 (FW H2C) TXBD ring base DMA address high 32 bits (`R_AX_CH12_TXBD_DESA_H`).
    pub const R_AX_CH12_TXBD_DESA_H: u32 = 0x1174;
    /// CH12 (FW H2C) TXBD ring descriptor count (`R_AX_CH12_TXBD_NUM`).
    pub const R_AX_CH12_TXBD_NUM: u32 = 0x1178;

    /// CMAC function enable (`R_AX_CMAC_FUNC_EN`).
    pub const R_AX_CMAC_FUNC_EN: u32 = 0xC000;
    /// Operating channel & bandwidth configuration (`R_AX_CH_INFO`).
    pub const R_AX_CH_INFO: u32 = 0xC120;
    /// Baseband (BB) initialization control (`R_AX_BB_CTL`).
    pub const R_AX_BB_CTL: u32 = 0xC200;
    /// Radio Frequency (RF) initialization control (`R_AX_RF_CTL`).
    pub const R_AX_RF_CTL: u32 = 0xC210;
    /// Station MAC address low 32 bits (`R_AX_A1_L1`).
    pub const R_AX_A1_L1: u32 = 0xC610;
    /// Station MAC address high 16 bits (`R_AX_A1_H1`).
    pub const R_AX_A1_H1: u32 = 0xC614;
    /// BSSID low 32 bits (`R_AX_BSSID_L1`).
    pub const R_AX_BSSID_L1: u32 = 0xC618;
    /// BSSID high 16 bits (`R_AX_BSSID_H1`).
    pub const R_AX_BSSID_H1: u32 = 0xC61C;
    /// RX filter option register (`R_AX_RX_FLTR_OPT`).
    pub const R_AX_RX_FLTR_OPT: u32 = 0xC820;
    /// Block Ack CAM control register (`R_AX_BA_CAM_CTRL`).
    pub const R_AX_BA_CAM_CTRL: u32 = 0xCA10;
    /// Block Ack CAM parameter register (`R_AX_BA_CAM_PARAM`).
    pub const R_AX_BA_CAM_PARAM: u32 = 0xCA14;

    /// `R_AX_PCIE_INIT_CFG1` TX HCI DMA enable bit (aligned with `driver/regproxy/include/regproxy_core.h`).
    pub const B_AX_TXHCI_EN: u32 = 1 << 8;
    /// `R_AX_PCIE_INIT_CFG1` RX HCI DMA enable bit (aligned with `driver/regproxy/include/regproxy_core.h`).
    pub const B_AX_RXHCI_EN: u32 = 1 << 9;
    /// `R_AX_PCIE_INIT_CFG1` stop PCIe I/O kill bit.
    pub const B_AX_STOP_PCIEIO: u32 = 1 << 20;

    /// `R_AX_PCIE_DMA_STOP1` mask stopping all TX/RX DMA channels.
    pub const PCIE_DMA_STOP_ALL: u32 = 0xFFFF_FFFF;

    /// `R_AX_PCIE_HIMR00` / `HISR00` RX packet completion interrupt bit.
    pub const B_AX_RX_DONE_INT: u32 = 1 << 0;
    /// `R_AX_PCIE_HIMR00` / `HISR00` TX packet completion interrupt bit.
    pub const B_AX_TX_DONE_INT: u32 = 1 << 1;

    /// `R_AX_WCPU_FW_CTRL` ready mask after firmware download.
    pub const WCPU_FW_READY: u32 = 0x0000_00F7;
    /// `R_AX_CMAC_FUNC_EN` all MAC TX/RX/PHY blocks enabled.
    pub const CMAC_ENABLE_ALL: u32 = 0x0000_FFFF;
    /// `R_AX_BB_CTL` baseband active enable value.
    pub const BB_ENABLE: u32 = 0x0000_0003;
    /// `R_AX_RF_CTL` RF front-end active enable value.
    pub const RF_ENABLE: u32 = 0x0000_0003;
    /// `R_AX_RX_FLTR_OPT` monitor/AWDL capture flags.
    pub const RX_FLTR_AWDL_MONITOR: u32 = 0x0007_FFFF;
}

/// Static identity and descriptor metadata for a PCIe Wi-Fi chipset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieChipInfo {
    /// Chipset enum variant.
    pub chipset: PcieChipset,
    /// Human-readable chipset name (`"RTL8852CE"` or `"RTL8922AE"`).
    pub name: &'static str,
    /// Upstream BSD-3-Clause driver family (`"rtw89"`).
    pub family: &'static str,
    /// PCI Vendor ID.
    pub vendor_id: u16,
    /// PCI Device ID.
    pub device_id: u16,
    /// Fixed TXWD size in bytes (`48`).
    pub tx_desc_size: usize,
    /// Fixed long RXD size in bytes (`32`).
    pub rx_desc_size: usize,
    /// Fixed PCIe TXBD size in bytes (`16`).
    pub txbd_size: usize,
    /// Fixed PCIe RXBD size in bytes (`16`).
    pub rxbd_size: usize,
    /// Whether Wi-Fi 6 / 6E (802.11ax HE) is supported.
    pub supports_he: bool,
    /// Whether Wi-Fi 7 (802.11be EHT) is supported.
    pub supports_eht: bool,
}

/// Unified PCIe chipset driver interface consumed by [`crate::daemon::PcieRadioAdapter`].
pub trait PcieRadioDriver: Send + Sync {
    /// Returns static chipset, PCI ID, and descriptor metadata.
    fn chip_info(&self) -> PcieChipInfo;

    /// Returns RAL [`RadioCapabilities`] advertised over `ProbeCapabilities`.
    fn capabilities(&self) -> RadioCapabilities;

    /// Powers on MAC/BB/RF, allocates PCIe TXBD/RXBD DMA rings, and uploads verified firmware.
    fn init_and_load_firmware(&mut self, fw: &VerifiedPcieFirmware) -> Result<()>;

    /// Tunes the adapter to `channel` and `bw` (supporting AWDL ch 6, 44, 149 at 20/40/80 MHz).
    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()>;

    /// Programs the station / AWDL unicast MAC address into hardware MAC registers.
    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()>;

    /// Configures or removes an 802.11 Block Ack (ADDBA/DELBA) hardware CAM entry.
    fn configure_block_ack(&mut self, config: BlockAckConfig) -> Result<()>;

    /// Enables active 802.11 monitor/AWDL TX and RX DMA operation.
    fn start(&mut self) -> Result<()>;

    /// Stops PCIe TX/RX DMA engines, masks interrupts, frees DMA rings, and issues `reset_dma()`.
    fn stop(&mut self) -> Result<()>;

    /// Encodes a raw 802.11 frame + [`FrameMeta`] into a 48-byte TXWD-prefixed buffer.
    fn encode_tx_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<Vec<u8>>;

    /// Decodes a raw RX DMA buffer (32-byte long RXD + 802.11 payload) into [`RadioFrame`]s.
    fn decode_rx_frame(&self, raw_dma_packet: &[u8]) -> Result<Vec<RadioFrame>>;

    /// Packs a frame into the PCIe TXBD ring and rings the hardware TX doorbell register.
    fn transmit_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()>;

    /// Drains any completed RXBD slots from the PCIe RX ring and decodes received 802.11 frames.
    fn receive_frames(&self) -> Result<Vec<RadioFrame>>;
}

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

/// 16-byte little-endian `rtw89` 64-bit PCIe TX Buffer Descriptor (`TXBD`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciTxBd {
    /// Byte length of the TXWD + 802.11 frame buffer (`bits 13:0`).
    pub length: u16,
    /// Descriptor option flags (`bit 15` = last segment `LS`).
    pub option: u16,
    /// 64-bit PCIe DMA physical/bus address of the TX payload slot.
    pub dma_addr: u64,
    /// Reserved / WP sequence metadata.
    pub reserved: u32,
}

impl Rtw89PciTxBd {
    /// Option flag marking the last buffer segment of a TX packet (`LS`).
    pub const OPT_LAST_SEGMENT: u16 = 0x8000;

    /// Encodes this TXBD into its 16-byte little-endian DMA wire representation.
    pub fn encode(&self) -> [u8; RTW89_PCI_TXBD_SIZE] {
        let mut out = [0u8; RTW89_PCI_TXBD_SIZE];
        let dma_lo = (self.dma_addr & 0xFFFF_FFFF) as u32;
        let dma_hi = (self.dma_addr >> 32) as u32;
        out[0..2].copy_from_slice(&(self.length & 0x3FFF).to_le_bytes());
        out[2..4].copy_from_slice(&self.option.to_le_bytes());
        out[4..8].copy_from_slice(&dma_lo.to_le_bytes());
        out[8..12].copy_from_slice(&dma_hi.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian PCIe TXBD.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_PCI_TXBD_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "truncated rtw89 PCIe TXBD: {} < {RTW89_PCI_TXBD_SIZE}",
                raw.len()
            )));
        }
        let length = u16::from_le_bytes([raw[0], raw[1]]) & 0x3FFF;
        let option = u16::from_le_bytes([raw[2], raw[3]]);
        let dma_lo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
        let dma_hi = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as u64;
        let reserved = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        Ok(Self {
            length,
            option,
            dma_addr: dma_lo | (dma_hi << 32),
            reserved,
        })
    }
}

/// 16-byte little-endian `rtw89` 64-bit PCIe RX Buffer Descriptor (`RXBD`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciRxBd {
    /// Maximum receive buffer capacity in bytes (`bits 13:0`).
    pub buf_size: u16,
    /// Descriptor option flags.
    pub option: u16,
    /// 64-bit PCIe DMA physical/bus address of the RX buffer slot.
    pub dma_addr: u64,
    /// Reserved.
    pub reserved: u32,
}

impl Rtw89PciRxBd {
    /// Encodes this RXBD into its 16-byte little-endian DMA wire representation.
    pub fn encode(&self) -> [u8; RTW89_PCI_RXBD_SIZE] {
        let mut out = [0u8; RTW89_PCI_RXBD_SIZE];
        let dma_lo = (self.dma_addr & 0xFFFF_FFFF) as u32;
        let dma_hi = (self.dma_addr >> 32) as u32;
        out[0..2].copy_from_slice(&(self.buf_size & 0x3FFF).to_le_bytes());
        out[2..4].copy_from_slice(&self.option.to_le_bytes());
        out[4..8].copy_from_slice(&dma_lo.to_le_bytes());
        out[8..12].copy_from_slice(&dma_hi.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian PCIe RXBD.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_PCI_RXBD_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "truncated rtw89 PCIe RXBD: {} < {RTW89_PCI_RXBD_SIZE}",
                raw.len()
            )));
        }
        let buf_size = u16::from_le_bytes([raw[0], raw[1]]) & 0x3FFF;
        let option = u16::from_le_bytes([raw[2], raw[3]]);
        let dma_lo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
        let dma_hi = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as u64;
        let reserved = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        Ok(Self {
            buf_size,
            option,
            dma_addr: dma_lo | (dma_hi << 32),
            reserved,
        })
    }
}

/// Decoded / structured representation of the 48-byte little-endian `rtw89` TXWD descriptor
/// (24-byte TXWD body + 24-byte TXWD info).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89TxDesc {
    /// Raw 802.11 payload length in bytes.
    pub txpktsize: u16,
    /// Payload byte offset from start of descriptor (always `48`).
    pub wp_offset: u8,
    /// Queue selector (`qsel`).
    pub qsel: u8,
    /// `true` when the 24-byte TXWD info extension is present.
    pub wdinfo_en: bool,
    /// DMA channel (`ch_dma`).
    pub ch_dma: u8,
    /// Enable A-MPDU aggregation (`agg_en`).
    pub agg_en: bool,
    /// Disable hardware rate fallback (`disdatafb`).
    pub disdatafb: bool,
    /// Force explicit `data_rate` (`use_rate`).
    pub use_rate: bool,
    /// 9-bit `rtw89` hardware rate code (Legacy/HT/VHT/HE).
    pub data_rate: u16,
    /// Channel bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub data_bw: u8,
    /// Guard interval / LTF mode (`0` = normal, `1` = SGI / 0.8us HE).
    pub gi_ltf: u8,
    /// Suppress MAC ACK wait.
    pub no_ack: bool,
    /// 12-bit software sequence number.
    pub sw_seq: u16,
    /// 16-bit XOR checksum over the 24-byte TXWD body.
    pub checksum: u16,
}

impl Rtw89TxDesc {
    /// Builds an [`Rtw89TxDesc`] from RAL [`FrameMeta`] and raw 802.11 `payload`.
    pub fn from_frame_meta(meta: &FrameMeta, payload: &[u8]) -> Result<Self> {
        let max_slot_payload = DMA_SLOT_BYTES - RTW89_TX_DESC_SIZE;
        if payload.is_empty()
            || payload.len() > MAX_FRAME_PAYLOAD_LEN
            || payload.len() > max_slot_payload
        {
            return Err(PcieRadioError::Descriptor(format!(
                "invalid rtw89 PCIe TX payload length: {}",
                payload.len()
            )));
        }
        let is_mgmt = (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
        let bmc = payload.len() >= 5 && (payload[4] & 0x01) != 0;
        let ch_dma = if is_mgmt {
            Rtw89ChDma::Ch8Mgmt as u8
        } else {
            Rtw89ChDma::Ch0Be as u8
        };

        Ok(Self {
            txpktsize: payload.len() as u16,
            wp_offset: RTW89_TX_DESC_SIZE as u8,
            qsel: if is_mgmt { 0x12 } else { 0x00 },
            wdinfo_en: true,
            ch_dma,
            agg_en: !is_mgmt && !bmc,
            disdatafb: is_mgmt,
            use_rate: meta.rate_mbps > 0 || is_mgmt,
            data_rate: rtw89_encode_rate(meta),
            data_bw: meta.bandwidth.to_wire_byte(),
            gi_ltf: u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
            no_ack: meta.flags.contains(FrameFlags::INJECT_NO_ACK) || bmc,
            sw_seq: 0,
            checksum: 0,
        })
    }

    /// Serializes this descriptor into its 48-byte little-endian wire layout with XOR checksum.
    pub fn encode(&self) -> [u8; RTW89_TX_DESC_SIZE] {
        let mut words = [0u32; 12];

        words[0] = (self.txpktsize as u32)
            | ((self.wp_offset as u32) << 16)
            | (((self.qsel as u32) & 0x3F) << 24)
            | ((self.wdinfo_en as u32) << 31);
        words[1] = (self.ch_dma as u32) & 0x0F;
        words[2] = (self.agg_en as u32) | ((self.disdatafb as u32) << 23);
        words[3] = ((self.data_rate as u32) & 0x01FF)
            | (((self.data_bw as u32) & 0x03) << 16)
            | (((self.gi_ltf as u32) & 0x07) << 18)
            | ((self.use_rate as u32) << 30);
        words[4] = ((self.sw_seq as u32) & 0x0FFF) | ((self.no_ack as u32) << 12);

        // TXWD Info extension (Words 6..12)
        words[6] = ((self.data_rate as u32) & 0x01FF) | ((self.use_rate as u32) << 30);
        words[7] = (((self.data_bw as u32) & 0x03) << 16) | (((self.gi_ltf as u32) & 0x07) << 18);
        words[8] = (self.agg_en as u32) | ((self.no_ack as u32) << 12);

        let mut buf = [0u8; RTW89_TX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }

        let csum = rtw_tx_desc_checksum(&buf[..24]);
        buf[20..22].copy_from_slice(&csum.to_le_bytes());
        buf
    }

    /// Decodes a 48-byte little-endian `rtw89` TXWD descriptor and verifies its XOR checksum.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_TX_DESC_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "truncated rtw89 TX descriptor: {} < {RTW89_TX_DESC_SIZE}",
                raw.len()
            )));
        }

        let mut words = [0u32; 12];
        for (i, slot) in words.iter_mut().enumerate() {
            let off = i * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }

        let checksum = (words[5] & 0xFFFF) as u16;
        let mut body_copy = [0u8; 24];
        body_copy.copy_from_slice(&raw[..24]);
        body_copy[20] = 0;
        body_copy[21] = 0;
        let expected_csum = rtw_tx_desc_checksum(&body_copy);
        if checksum != expected_csum {
            return Err(PcieRadioError::Descriptor(format!(
                "rtw89 TX descriptor checksum mismatch: expected 0x{expected_csum:04x}, got 0x{checksum:04x}"
            )));
        }

        let wp_offset = ((words[0] >> 16) & 0xFF) as u8;
        if (wp_offset as usize) < RTW89_TX_DESC_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "invalid rtw89 TX descriptor offset: {wp_offset}"
            )));
        }

        Ok(Self {
            txpktsize: (words[0] & 0xFFFF) as u16,
            wp_offset,
            qsel: ((words[0] >> 24) & 0x3F) as u8,
            wdinfo_en: ((words[0] >> 31) & 1) != 0,
            ch_dma: (words[1] & 0x0F) as u8,
            agg_en: (words[2] & 1) != 0,
            disdatafb: ((words[2] >> 23) & 1) != 0,
            use_rate: ((words[3] >> 30) & 1) != 0,
            data_rate: (words[3] & 0x01FF) as u16,
            data_bw: ((words[3] >> 16) & 0x03) as u8,
            gi_ltf: ((words[3] >> 18) & 0x07) as u8,
            no_ack: ((words[4] >> 12) & 1) != 0,
            sw_seq: (words[4] & 0x0FFF) as u16,
            checksum,
        })
    }
}

/// Decoded / structured representation of the 32-byte little-endian `rtw89` long RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89RxDesc {
    /// Received 802.11 payload length in bytes (may include trailing 4-byte FCS).
    pub rxd_len: u16,
    /// Padding shift bytes between `drv_info` and 802.11 payload (`0..=3`).
    pub shift: u8,
    /// Driver info length in 8-byte units.
    pub drv_info_size: u8,
    /// Packet type (`0` = Wi-Fi frame, non-zero = C2H / PPDU status).
    pub rpkttype: u8,
    /// `true` for 32-byte long RXD.
    pub long_rxd: bool,
    /// `true` if the hardware flagged a CRC-32 / FCS error.
    pub crc32_err: bool,
    /// `true` if the hardware flagged an ICV decryption error.
    pub icv_err: bool,
    /// Channel bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub bw: u8,
    /// Guard interval / LTF mode.
    pub gi_ltf: u8,
    /// 9-bit `rtw89` hardware RX rate code.
    pub data_rate: u16,
    /// 32-bit free-running microsecond hardware timestamp.
    pub freerun_cnt: u32,
    /// Signed RSSI in dBm.
    pub rssi_dbm: i8,
    /// IEEE 802.11 channel number (`0` = fall back to active driver channel).
    pub channel: u16,
}

impl Rtw89RxDesc {
    /// Serializes this descriptor into its 32-byte little-endian wire layout.
    pub fn encode(&self) -> [u8; RTW89_RX_DESC_SIZE] {
        let mut words = [0u32; 8];

        words[0] = ((self.rxd_len as u32) & 0x3FFF)
            | (((self.shift as u32) & 0x03) << 14)
            | (((self.drv_info_size as u32) & 0x07) << 16)
            | (((self.rpkttype as u32) & 0x0F) << 24)
            | ((self.long_rxd as u32) << 31);
        words[1] = ((self.crc32_err as u32) << 15)
            | ((self.icv_err as u32) << 16)
            | (((self.bw as u32) & 0x03) << 26)
            | (((self.gi_ltf as u32) & 0x07) << 28);
        words[2] = (self.data_rate as u32) & 0x01FF;
        words[3] = self.freerun_cnt;
        words[4] = (self.rssi_dbm as u8 as u32) | ((self.channel as u32) << 8);

        let mut buf = [0u8; RTW89_RX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        buf
    }

    /// Decodes a 32-byte little-endian `rtw89` long RX descriptor.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_RX_DESC_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "truncated rtw89 RX descriptor: {} < {RTW89_RX_DESC_SIZE}",
                raw.len()
            )));
        }

        let mut words = [0u32; 8];
        for (i, slot) in words.iter_mut().enumerate() {
            let off = i * 4;
            *slot = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        }

        Ok(Self {
            rxd_len: (words[0] & 0x3FFF) as u16,
            shift: ((words[0] >> 14) & 0x03) as u8,
            drv_info_size: ((words[0] >> 16) & 0x07) as u8,
            rpkttype: ((words[0] >> 24) & 0x0F) as u8,
            long_rxd: ((words[0] >> 31) & 1) != 0,
            crc32_err: ((words[1] >> 15) & 1) != 0,
            icv_err: ((words[1] >> 16) & 1) != 0,
            bw: ((words[1] >> 26) & 0x03) as u8,
            gi_ltf: ((words[1] >> 28) & 0x07) as u8,
            data_rate: (words[2] & 0x01FF) as u16,
            freerun_cnt: words[3],
            rssi_dbm: (words[4] & 0xFF) as u8 as i8,
            channel: ((words[4] >> 8) & 0xFFFF) as u16,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct DmaRingPair {
    bd_ring: DmaAllocation,
    data_pool: DmaAllocation,
    ring_len: u16,
    host_idx: u16,
}

#[derive(Debug, Default)]
struct PcieRings {
    tx_be: Option<DmaRingPair>,
    tx_mgmt: Option<DmaRingPair>,
    rx: Option<DmaRingPair>,
    sw_seq: u16,
}

/// Realtek `RTL8852CE` (`10EC:C852`) & `RTL8922AE` (`10EC:8922`) user-mode PCIe `rtw89` driver
/// operating over [`RegProxyTransport`].
pub struct Rtw89PcieDriver<T: RegProxyTransport> {
    transport: T,
    chipset: PcieChipset,
    vendor_id: u16,
    device_id: u16,
    initialized: AtomicBool,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    mac_address: Mutex<[u8; 6]>,
    rings: Mutex<PcieRings>,
    strip_fcs: bool,
}

impl<T: RegProxyTransport> Rtw89PcieDriver<T> {
    /// Probes `transport`'s PCI identity via `device_info()`, validates ABI version `1`,
    /// matches against the supported `rtw89` PCIe catalog (`10EC:C852` / `10EC:8922`),
    /// and constructs an uninitialized [`Rtw89PcieDriver`].
    pub fn open(transport: T) -> Result<Self> {
        let info = transport.device_info()?;
        if info.abi_version != REGPROXY_ABI_VERSION {
            return Err(PcieRadioError::AbiMismatch {
                expected: REGPROXY_ABI_VERSION,
                actual: info.abi_version,
            });
        }
        let entry = lookup_pcie_device(info.vendor_id, info.device_id).ok_or(
            PcieRadioError::UnsupportedDevice {
                vendor_id: info.vendor_id,
                device_id: info.device_id,
            },
        )?;

        let default_mac = match entry.chipset {
            PcieChipset::Rtl8852ce => [0x02, 0x00, 0x88, 0x52, 0xCE, 0x01],
            PcieChipset::Rtl8922ae => [0x02, 0x00, 0x89, 0x22, 0xAE, 0x01],
        };

        Ok(Self {
            transport,
            chipset: entry.chipset,
            vendor_id: info.vendor_id,
            device_id: info.device_id,
            initialized: AtomicBool::new(false),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac_address: Mutex::new(default_mac),
            rings: Mutex::new(PcieRings::default()),
            strip_fcs: true,
        })
    }

    /// Borrows the underlying [`RegProxyTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns the detected [`PcieChipset`].
    pub fn chipset(&self) -> PcieChipset {
        self.chipset
    }

    /// Returns `true` if DMA rings are allocated and firmware has been loaded.
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    /// Builds a synthetic `rtw89` PCIe RX DMA packet (32-byte long RXD + 802.11 payload
    /// + optional trailing 4-byte FCS) for testing and simulation.
    pub fn build_rx_packet(meta: &FrameMeta, payload: &[u8], append_fcs: bool) -> Vec<u8> {
        let rxd_len = payload.len() + if append_fcs { 4 } else { 0 };
        let desc = Rtw89RxDesc {
            rxd_len: rxd_len as u16,
            shift: 0,
            drv_info_size: 0,
            rpkttype: 0,
            long_rxd: true,
            crc32_err: false,
            icv_err: false,
            bw: meta.bandwidth.to_wire_byte(),
            gi_ltf: u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
            data_rate: rtw89_encode_rate(meta),
            freerun_cnt: meta.timestamp_us as u32,
            rssi_dbm: meta.rssi_dbm,
            channel: meta.channel,
        };
        let mut out = Vec::with_capacity(RTW89_RX_DESC_SIZE + rxd_len);
        out.extend_from_slice(&desc.encode());
        out.extend_from_slice(payload);
        if append_fcs {
            out.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        out
    }

    fn allocate_and_program_rings(&self) -> Result<()> {
        let mut rings = self
            .rings
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("DMA rings lock poisoned".to_string()))?;

        // Free any previously allocated rings first.
        self.free_rings_locked(&mut rings);

        let tx_be = self.alloc_ring_pair(TX_BE_RING_LEN, RTW89_PCI_TXBD_SIZE)?;
        let tx_mgmt = self.alloc_ring_pair(TX_MGMT_RING_LEN, RTW89_PCI_TXBD_SIZE)?;
        let rx = self.alloc_ring_pair(RX_RING_LEN, RTW89_PCI_RXBD_SIZE)?;

        // Populate RXBD descriptors pointing each entry to its 4 KiB slot in `rx.data_pool`.
        let mut rxbd_table = Vec::with_capacity((RX_RING_LEN as usize) * RTW89_PCI_RXBD_SIZE);
        for slot in 0..RX_RING_LEN {
            let slot_addr = rx
                .data_pool
                .device_addr
                .saturating_add((slot as u64) * (DMA_SLOT_BYTES as u64));
            let bd = Rtw89PciRxBd {
                buf_size: DMA_SLOT_BYTES as u16,
                option: 0,
                dma_addr: slot_addr,
                reserved: 0,
            };
            rxbd_table.extend_from_slice(&bd.encode());
        }
        self.transport
            .write_dma(rx.bd_ring.handle, 0, &rxbd_table)?;

        // Program PCIe BAR DMA ring base addresses, lengths, and zero indices.
        self.program_ring_regs(
            regs::R_AX_ACH0_TXBD_DESA_L,
            regs::R_AX_ACH0_TXBD_DESA_H,
            regs::R_AX_ACH0_TXBD_NUM,
            regs::R_AX_ACH0_TXBD_IDX,
            tx_be.bd_ring.device_addr,
            tx_be.ring_len,
        )?;
        self.program_ring_regs(
            regs::R_AX_CH8_TXBD_DESA_L,
            regs::R_AX_CH8_TXBD_DESA_H,
            regs::R_AX_CH8_TXBD_NUM,
            regs::R_AX_CH8_TXBD_IDX,
            tx_mgmt.bd_ring.device_addr,
            tx_mgmt.ring_len,
        )?;
        self.program_ring_regs(
            regs::R_AX_RXQ_RXBD_DESA_L,
            regs::R_AX_RXQ_RXBD_DESA_H,
            regs::R_AX_RXQ_RXBD_NUM,
            regs::R_AX_RXQ_RXBD_IDX,
            rx.bd_ring.device_addr,
            rx.ring_len,
        )?;

        rings.tx_be = Some(tx_be);
        rings.tx_mgmt = Some(tx_mgmt);
        rings.rx = Some(rx);
        Ok(())
    }

    fn alloc_ring_pair(&self, ring_len: u16, bd_size: usize) -> Result<DmaRingPair> {
        let bd_bytes = ((ring_len as usize) * bd_size) as u32;
        let data_bytes = ((ring_len as usize) * DMA_SLOT_BYTES) as u32;
        let bd_ring = self.transport.alloc_dma(bd_bytes, 4096, 0)?;
        let data_pool = match self.transport.alloc_dma(data_bytes, 4096, 0) {
            Ok(alloc) => alloc,
            Err(err) => {
                let _ = self.transport.free_dma(bd_ring.handle);
                return Err(err);
            }
        };
        Ok(DmaRingPair {
            bd_ring,
            data_pool,
            ring_len,
            host_idx: 0,
        })
    }

    fn program_ring_regs(
        &self,
        desa_l: u32,
        desa_h: u32,
        num_reg: u32,
        idx_reg: u32,
        device_addr: u64,
        ring_len: u16,
    ) -> Result<()> {
        let lo = (device_addr & 0xFFFF_FFFF) as u32;
        let hi = (device_addr >> 32) as u32;
        self.transport.write32(desa_l, lo)?;
        self.transport.write32(desa_h, hi)?;
        self.transport.write32(num_reg, ring_len as u32)?;
        self.transport.write32(idx_reg, 0)?;
        Ok(())
    }

    fn free_rings_locked(&self, rings: &mut PcieRings) {
        for pair in [rings.tx_be.take(), rings.tx_mgmt.take(), rings.rx.take()]
            .into_iter()
            .flatten()
        {
            let _ = self.transport.free_dma(pair.bd_ring.handle);
            let _ = self.transport.free_dma(pair.data_pool.handle);
        }
    }

    fn stop_hardware_and_reset_dma(&self) -> Result<()> {
        self.running.store(false, Ordering::Release);
        self.initialized.store(false, Ordering::Release);

        // 1. Mask PCIe host interrupts and disable monitor RX filter.
        let _ = self.transport.write32(regs::R_AX_PCIE_HIMR00, 0);
        let _ = self.transport.write32(regs::R_AX_RX_FLTR_OPT, 0);

        // 2. Stop all PCIe TX/RX DMA channels and assert STOP_PCIEIO kill bit.
        let _ = self
            .transport
            .write32(regs::R_AX_PCIE_DMA_STOP1, regs::PCIE_DMA_STOP_ALL);
        let _ = self
            .transport
            .write32(regs::R_AX_PCIE_INIT_CFG1, regs::B_AX_STOP_PCIEIO);

        // 3. Free DMA ring allocations cleanly.
        if let Ok(mut rings) = self.rings.lock() {
            self.free_rings_locked(&mut rings);
        }

        // 4. Invoke UMDF `IOCTL_REGPROXY_RESET_DMA` hardware DMA kill-switch.
        self.transport.reset_dma()
    }
}

impl<T: RegProxyTransport> Drop for Rtw89PcieDriver<T> {
    fn drop(&mut self) {
        let _ = self.stop_hardware_and_reset_dma();
    }
}

impl<T: RegProxyTransport> PcieRadioDriver for Rtw89PcieDriver<T> {
    fn chip_info(&self) -> PcieChipInfo {
        PcieChipInfo {
            chipset: self.chipset,
            name: self.chipset.name(),
            family: self.chipset.family(),
            vendor_id: self.vendor_id,
            device_id: self.device_id,
            tx_desc_size: RTW89_TX_DESC_SIZE,
            rx_desc_size: RTW89_RX_DESC_SIZE,
            txbd_size: RTW89_PCI_TXBD_SIZE,
            rxbd_size: RTW89_PCI_RXBD_SIZE,
            supports_he: true,
            supports_eht: self.chipset.supports_eht(),
        }
    }

    fn capabilities(&self) -> RadioCapabilities {
        let mac = self
            .mac_address
            .lock()
            .map(|g| *g)
            .unwrap_or([0x02, 0x00, 0x88, 0x52, 0xCE, 0x01]);
        let mut supported_bands = vec![Band::Band2_4Ghz, Band::Band5Ghz];
        if self.chipset.supports_6ghz() {
            supported_bands.push(Band::Band6Ghz);
        }
        RadioCapabilities {
            chip_name: self.chipset.name().to_string(),
            backend_kind: BackendKind::Pcie,
            driver_version: env!("CARGO_PKG_VERSION").to_string(),
            supported_bands,
            supported_channels: all_dual_band_channels(),
            supported_bandwidths: vec![
                ChannelBandwidth::Mhz20,
                ChannelBandwidth::Mhz40,
                ChannelBandwidth::Mhz80,
            ],
            supports_ht: true,
            supports_vht: true,
            supports_he: true,
            max_ampdu_len: 4_194_303,
            max_frame_size: MAX_FRAME_PAYLOAD_LEN as u32,
            tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            mac_address: mac,
        }
    }

    fn init_and_load_firmware(&mut self, fw: &VerifiedPcieFirmware) -> Result<()> {
        if fw.chipset != self.chipset {
            return Err(PcieRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!("expected {} firmware, got {}", self.chipset, fw.chipset),
            });
        }

        // 1. Power-on AX-MAC and prepare WCPU for PCIe firmware upload.
        self.transport.write16(regs::R_AX_SYS_FUNC_EN, 0xF7FF)?;
        self.transport
            .write32(regs::R_AX_PMC_DBG_CTRL2, 0x0000_0001)?;
        self.transport
            .write32(regs::R_AX_WCPU_FW_CTRL, 0x0000_0003)?;

        // 2. Allocate and program TXBD/RXBD PCIe DMA rings.
        self.allocate_and_program_rings()?;

        // 3. Stream verified firmware chunks through a temporary CH12 FW DMA buffer.
        let fw_bd_buf = self
            .transport
            .alloc_dma(RTW89_PCI_TXBD_SIZE as u32, 4096, 0)?;
        let fw_data_buf = match self.transport.alloc_dma(
            (RTW89_TX_DESC_SIZE + RTW89_FW_CHUNK_BYTES) as u32,
            4096,
            0,
        ) {
            Ok(buf) => buf,
            Err(err) => {
                let _ = self.transport.free_dma(fw_bd_buf.handle);
                return Err(err);
            }
        };

        let fw_upload_res = (|| -> Result<()> {
            self.program_ring_regs(
                regs::R_AX_CH12_TXBD_DESA_L,
                regs::R_AX_CH12_TXBD_DESA_H,
                regs::R_AX_CH12_TXBD_NUM,
                regs::R_AX_CH12_TXBD_IDX,
                fw_bd_buf.device_addr,
                1,
            )?;

            let mut chunk_idx: u16 = 0;
            for chunk in fw.data.chunks(RTW89_FW_CHUNK_BYTES) {
                let fw_desc = Rtw89TxDesc {
                    txpktsize: chunk.len() as u16,
                    wp_offset: RTW89_TX_DESC_SIZE as u8,
                    qsel: 0x00,
                    wdinfo_en: true,
                    ch_dma: Rtw89ChDma::Ch12Fw as u8,
                    agg_en: false,
                    disdatafb: false,
                    use_rate: false,
                    data_rate: 0,
                    data_bw: 0,
                    gi_ltf: 0,
                    no_ack: true,
                    sw_seq: chunk_idx & 0x0FFF,
                    checksum: 0,
                };
                let mut packet = Vec::with_capacity(RTW89_TX_DESC_SIZE + chunk.len());
                packet.extend_from_slice(&fw_desc.encode());
                packet.extend_from_slice(chunk);

                self.transport.write_dma(fw_data_buf.handle, 0, &packet)?;
                let txbd = Rtw89PciTxBd {
                    length: packet.len() as u16,
                    option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
                    dma_addr: fw_data_buf.device_addr,
                    reserved: chunk_idx as u32,
                };
                self.transport
                    .write_dma(fw_bd_buf.handle, 0, &txbd.encode())?;
                chunk_idx = chunk_idx.wrapping_add(1);
                self.transport
                    .write32(regs::R_AX_CH12_TXBD_IDX, chunk_idx as u32)?;
            }
            Ok(())
        })();

        let _ = self.transport.free_dma(fw_data_buf.handle);
        let _ = self.transport.free_dma(fw_bd_buf.handle);
        fw_upload_res?;

        // 4. Bring WCPU, CMAC, Baseband, RF, and AWDL monitor filter online.
        self.transport
            .write32(regs::R_AX_WCPU_FW_CTRL, regs::WCPU_FW_READY)?;
        self.transport
            .write32(regs::R_AX_CMAC_FUNC_EN, regs::CMAC_ENABLE_ALL)?;
        self.transport.write32(regs::R_AX_BB_CTL, regs::BB_ENABLE)?;
        self.transport.write32(regs::R_AX_RF_CTL, regs::RF_ENABLE)?;
        self.transport
            .write32(regs::R_AX_RX_FLTR_OPT, regs::RX_FLTR_AWDL_MONITOR)?;

        // 5. Release DMA stop mask and enable PCIe TX/RX HCI DMA engines.
        self.transport.write32(regs::R_AX_PCIE_DMA_STOP1, 0)?;
        self.transport.write32(
            regs::R_AX_PCIE_INIT_CFG1,
            regs::B_AX_TXHCI_EN | regs::B_AX_RXHCI_EN,
        )?;
        let _fw_status = self.transport.read32(regs::R_AX_WCPU_FW_CTRL)?;

        self.initialized.store(true, Ordering::Release);
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        validate_channel_bandwidth(channel, bw)?;
        let bw_code = bw.to_wire_byte();
        let band_bits: u32 = if channel <= 14 { 0 } else { 1 << 16 };
        let ch_reg: u32 = band_bits | ((bw_code as u32) << 8) | (channel as u32);

        self.transport.write32(regs::R_AX_CH_INFO, ch_reg)?;
        self.channel.store(channel, Ordering::Release);
        self.bandwidth.store(bw_code, Ordering::Release);
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        validate_unicast_mac(mac).map_err(|_| PcieRadioError::InvalidMacAddress)?;
        let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let hi = u16::from_le_bytes([mac[4], mac[5]]);

        self.transport.write32(regs::R_AX_A1_L1, lo)?;
        self.transport.write16(regs::R_AX_A1_H1, hi)?;
        self.transport.write32(regs::R_AX_BSSID_L1, lo)?;
        self.transport.write16(regs::R_AX_BSSID_H1, hi)?;

        if let Ok(mut guard) = self.mac_address.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn configure_block_ack(&mut self, config: BlockAckConfig) -> Result<()> {
        if config.tid > 15 {
            return Err(PcieRadioError::InvalidState(format!(
                "invalid Block Ack TID {} (expected 0..=15)",
                config.tid
            )));
        }
        let dir_bit: u32 = match config.direction {
            BlockAckDirection::Tx => 0,
            BlockAckDirection::Rx => 1 << 30,
        };
        let en_bit: u32 = if config.enabled { 1 << 31 } else { 0 };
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
        self.transport.write32(regs::R_AX_BA_CAM_PARAM, peer_lo)?;
        self.transport.write32(regs::R_AX_BA_CAM_CTRL, ctrl)?;
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        if !self.initialized.load(Ordering::Acquire) {
            return Err(PcieRadioError::InvalidState(
                "PCIe driver must initialize and load firmware before start()".to_string(),
            ));
        }
        self.transport
            .write32(regs::R_AX_CMAC_FUNC_EN, regs::CMAC_ENABLE_ALL)?;
        self.transport
            .write32(regs::R_AX_RX_FLTR_OPT, regs::RX_FLTR_AWDL_MONITOR)?;
        self.transport.write32(regs::R_AX_PCIE_DMA_STOP1, 0)?;
        self.transport.write32(
            regs::R_AX_PCIE_INIT_CFG1,
            regs::B_AX_TXHCI_EN | regs::B_AX_RXHCI_EN,
        )?;
        self.transport.write32(
            regs::R_AX_PCIE_HIMR00,
            regs::B_AX_RX_DONE_INT | regs::B_AX_TX_DONE_INT,
        )?;
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.stop_hardware_and_reset_dma()
    }

    fn encode_tx_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<Vec<u8>> {
        let desc = Rtw89TxDesc::from_frame_meta(meta, payload)?;
        let mut out = Vec::with_capacity(RTW89_TX_DESC_SIZE + payload.len());
        out.extend_from_slice(&desc.encode());
        out.extend_from_slice(payload);
        Ok(out)
    }

    fn decode_rx_frame(&self, raw_dma_packet: &[u8]) -> Result<Vec<RadioFrame>> {
        let mut frames = Vec::new();
        let mut cursor = 0usize;
        let active_channel = self.channel.load(Ordering::Acquire);
        let active_bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);

        while cursor < raw_dma_packet.len() {
            let remaining = &raw_dma_packet[cursor..];
            if remaining.len() < RTW89_RX_DESC_SIZE {
                if frames.is_empty() {
                    return Err(PcieRadioError::Descriptor(format!(
                        "truncated rtw89 PCIe RX buffer: {} bytes remaining",
                        remaining.len()
                    )));
                }
                break;
            }

            let desc = Rtw89RxDesc::decode(remaining)?;
            if desc.rxd_len == 0 && !desc.long_rxd {
                break;
            }

            let drv_info_bytes = (desc.drv_info_size as usize) * 8;
            let shift_bytes = desc.shift as usize;
            let rxd_len = desc.rxd_len as usize;

            let payload_start = RTW89_RX_DESC_SIZE
                .checked_add(drv_info_bytes)
                .and_then(|v| v.checked_add(shift_bytes))
                .ok_or_else(|| {
                    PcieRadioError::Descriptor("rtw89 RX offset overflow".to_string())
                })?;
            let payload_end = payload_start.checked_add(rxd_len).ok_or_else(|| {
                PcieRadioError::Descriptor("rtw89 RX length overflow".to_string())
            })?;

            if payload_end > remaining.len() {
                return Err(PcieRadioError::Descriptor(format!(
                    "rtw89 PCIe RX frame extends past DMA slot ({payload_end} > {})",
                    remaining.len()
                )));
            }

            if desc.rpkttype == 0 && !desc.crc32_err && !desc.icv_err && rxd_len > 0 {
                let raw_payload = &remaining[payload_start..payload_end];
                let clean_payload = strip_fcs_if_present(raw_payload, self.strip_fcs);
                let bw = ChannelBandwidth::from_wire_byte(desc.bw).unwrap_or(active_bw);
                let (rate_mbps, mut flags) = rtw89_decode_rate(desc.data_rate, bw);
                if desc.gi_ltf > 0 {
                    flags |= FrameFlags::SHORT_GI;
                }
                if !self.strip_fcs {
                    flags |= FrameFlags::HAS_FCS;
                }

                let meta = FrameMeta {
                    timestamp_us: desc.freerun_cnt as u64,
                    channel: if desc.channel != 0 {
                        desc.channel
                    } else {
                        active_channel
                    },
                    bandwidth: bw,
                    rssi_dbm: if desc.rssi_dbm != 0 {
                        desc.rssi_dbm
                    } else {
                        -52
                    },
                    rate_mbps,
                    flags,
                    payload_len: clean_payload.len() as u32,
                    crc32: 0,
                };
                frames.push(RadioFrame::new(meta, clean_payload.to_vec()));
            }

            let next_offset = (payload_end + 7) & !7;
            if next_offset == 0 {
                break;
            }
            cursor = cursor.saturating_add(next_offset);
            // Stop scanning zero-padded DMA tail inside a fixed 4 KiB slot.
            if cursor < raw_dma_packet.len() && raw_dma_packet[cursor..].iter().all(|&b| b == 0) {
                break;
            }
        }

        Ok(frames)
    }

    fn transmit_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()> {
        if !self.running.load(Ordering::Acquire) {
            return Err(PcieRadioError::InvalidState(format!(
                "{} PCIe driver is not running",
                self.chipset
            )));
        }

        let is_mgmt = (payload.first().copied().unwrap_or(0) & 0x0C) == 0x00
            || meta.flags.contains(FrameFlags::AWDL_ACTION);

        let mut rings = self
            .rings
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("DMA rings lock poisoned".to_string()))?;

        let seq = rings.sw_seq & 0x0FFF;
        rings.sw_seq = rings.sw_seq.wrapping_add(1) & 0x0FFF;

        let mut desc = Rtw89TxDesc::from_frame_meta(meta, payload)?;
        desc.sw_seq = seq;

        let mut encoded = Vec::with_capacity(RTW89_TX_DESC_SIZE + payload.len());
        encoded.extend_from_slice(&desc.encode());
        encoded.extend_from_slice(payload);

        let (ring, doorbell_reg) = if is_mgmt {
            (
                rings.tx_mgmt.as_mut().ok_or_else(|| {
                    PcieRadioError::Dma("Mgmt TXBD ring is not allocated".to_string())
                })?,
                regs::R_AX_CH8_TXBD_IDX,
            )
        } else {
            (
                rings.tx_be.as_mut().ok_or_else(|| {
                    PcieRadioError::Dma("BE TXBD ring is not allocated".to_string())
                })?,
                regs::R_AX_ACH0_TXBD_IDX,
            )
        };

        let slot = ring.host_idx % ring.ring_len;
        let data_offset = (slot as u32) * (DMA_SLOT_BYTES as u32);
        let bd_offset = (slot as u32) * (RTW89_PCI_TXBD_SIZE as u32);
        let slot_device_addr = ring
            .data_pool
            .device_addr
            .saturating_add(data_offset as u64);

        // 1. Write 48-byte TXWD + 802.11 payload into the DMA TX slot.
        self.transport
            .write_dma(ring.data_pool.handle, data_offset, &encoded)?;

        // 2. Write 16-byte TXBD pointing to that DMA slot.
        let txbd = Rtw89PciTxBd {
            length: encoded.len() as u16,
            option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
            dma_addr: slot_device_addr,
            reserved: seq as u32,
        };
        self.transport
            .write_dma(ring.bd_ring.handle, bd_offset, &txbd.encode())?;

        // 3. Advance host index and ring the PCIe TX doorbell register.
        ring.host_idx = (slot + 1) % ring.ring_len;
        self.transport.write32(doorbell_reg, ring.host_idx as u32)?;
        Ok(())
    }

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        if !self.running.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }

        let idx_reg = self.transport.read32(regs::R_AX_RXQ_RXBD_IDX)?;
        let hw_idx = ((idx_reg >> 16) & 0xFFFF) as u16;

        let mut rings = self
            .rings
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("DMA rings lock poisoned".to_string()))?;
        let Some(rx_ring) = rings.rx.as_mut() else {
            return Ok(Vec::new());
        };

        let target_hw = hw_idx % rx_ring.ring_len;
        let mut all_frames = Vec::new();
        let mut slot_buf = vec![0u8; DMA_SLOT_BYTES];
        let mut drained = 0u16;

        while rx_ring.host_idx != target_hw && drained < rx_ring.ring_len {
            let slot = rx_ring.host_idx % rx_ring.ring_len;
            let data_offset = (slot as u32) * (DMA_SLOT_BYTES as u32);
            self.transport
                .read_dma(rx_ring.data_pool.handle, data_offset, &mut slot_buf)?;

            let decoded = self.decode_rx_frame(&slot_buf)?;
            all_frames.extend(decoded);

            rx_ring.host_idx = (slot + 1) % rx_ring.ring_len;
            drained += 1;
        }

        if drained > 0 {
            // Preserve hardware upper 16 bits while updating host read index in lower 16 bits.
            let updated = ((target_hw as u32) << 16) | (rx_ring.host_idx as u32);
            self.transport.write32(regs::R_AX_RXQ_RXBD_IDX, updated)?;
        }

        Ok(all_frames)
    }
}

/// Simulates hardware DMA delivery of an incoming 802.11 frame into the active PCIe RXBD ring
/// of a [`MockRegProxyTransport`] (following `R_AX_RXQ_RXBD_DESA_L/H` -> `Rtw89PciRxBd` ->
/// physical RX slot address, advancing `hw_idx`, and signaling `B_AX_RX_DONE_INT`).
pub fn inject_mock_rx_frame(
    mock: &MockRegProxyTransport,
    meta: &FrameMeta,
    payload: &[u8],
    append_fcs: bool,
) -> Result<()> {
    let desa_lo = mock.peek_reg32(regs::R_AX_RXQ_RXBD_DESA_L) as u64;
    let desa_hi = mock.peek_reg32(regs::R_AX_RXQ_RXBD_DESA_H) as u64;
    let ring_base = desa_lo | (desa_hi << 32);
    let ring_len = mock.peek_reg32(regs::R_AX_RXQ_RXBD_NUM) as u16;
    if ring_base == 0 || ring_len == 0 {
        return Err(PcieRadioError::Dma(
            "mock RXBD ring is not programmed".to_string(),
        ));
    }

    let idx_reg = mock.peek_reg32(regs::R_AX_RXQ_RXBD_IDX);
    let host_idx = (idx_reg & 0xFFFF) as u16;
    let hw_idx = ((idx_reg >> 16) & 0xFFFF) as u16;
    let next_hw = (hw_idx + 1) % ring_len;
    if next_hw == host_idx {
        return Err(PcieRadioError::Dma("mock RXBD ring is full".to_string()));
    }

    let bd_addr = ring_base.saturating_add((hw_idx as u64) * (RTW89_PCI_RXBD_SIZE as u64));
    let bd_bytes = mock
        .read_dma_phys(bd_addr, RTW89_PCI_RXBD_SIZE)
        .ok_or_else(|| PcieRadioError::Dma("failed to read RXBD from mock DMA".to_string()))?;
    let rxbd = Rtw89PciRxBd::decode(&bd_bytes)?;

    let rx_packet =
        Rtw89PcieDriver::<MockRegProxyTransport>::build_rx_packet(meta, payload, append_fcs);
    if rx_packet.len() > rxbd.buf_size as usize {
        return Err(PcieRadioError::Dma(format!(
            "RX packet {} exceeds RXBD slot size {}",
            rx_packet.len(),
            rxbd.buf_size
        )));
    }

    // Zero slot before writing to emulate clean DMA buffer overwrite.
    let mut slot_img = vec![0u8; DMA_SLOT_BYTES];
    slot_img[..rx_packet.len()].copy_from_slice(&rx_packet);
    if !mock.write_dma_phys(rxbd.dma_addr, &slot_img) {
        return Err(PcieRadioError::Dma(
            "failed to write RX frame to RXBD target DMA address".to_string(),
        ));
    }

    let new_idx = ((next_hw as u32) << 16) | (host_idx as u32);
    mock.poke_reg32(regs::R_AX_RXQ_RXBD_IDX, new_idx);
    mock.signal_irq(regs::B_AX_RX_DONE_INT, meta.timestamp_us);
    Ok(())
}

/// Reads back a transmitted TXBD entry and its referenced DMA frame bytes (48B TXWD + 802.11
/// payload) from a [`MockRegProxyTransport`] by following the programmed PCIe ring registers.
pub fn read_mock_tx_slot(
    mock: &MockRegProxyTransport,
    mgmt_queue: bool,
    bd_index: u16,
) -> Result<(Rtw89PciTxBd, Vec<u8>)> {
    let (desa_l, desa_h, num_reg) = if mgmt_queue {
        (
            regs::R_AX_CH8_TXBD_DESA_L,
            regs::R_AX_CH8_TXBD_DESA_H,
            regs::R_AX_CH8_TXBD_NUM,
        )
    } else {
        (
            regs::R_AX_ACH0_TXBD_DESA_L,
            regs::R_AX_ACH0_TXBD_DESA_H,
            regs::R_AX_ACH0_TXBD_NUM,
        )
    };
    let ring_base = (mock.peek_reg32(desa_l) as u64) | ((mock.peek_reg32(desa_h) as u64) << 32);
    let ring_len = mock.peek_reg32(num_reg) as u16;
    if ring_base == 0 || ring_len == 0 || bd_index >= ring_len {
        return Err(PcieRadioError::Dma(
            "mock TXBD ring not programmed or index out of bounds".to_string(),
        ));
    }

    let bd_addr = ring_base.saturating_add((bd_index as u64) * (RTW89_PCI_TXBD_SIZE as u64));
    let bd_raw = mock
        .read_dma_phys(bd_addr, RTW89_PCI_TXBD_SIZE)
        .ok_or_else(|| PcieRadioError::Dma("failed to read TXBD from mock DMA".to_string()))?;
    let txbd = Rtw89PciTxBd::decode(&bd_raw)?;
    let frame_raw = mock
        .read_dma_phys(txbd.dma_addr, txbd.length as usize)
        .ok_or_else(|| {
            PcieRadioError::Dma("failed to read TX payload from mock DMA".to_string())
        })?;
    Ok((txbd, frame_raw))
}

/// Validates whether `(channel, bw)` is a legal 2.4 GHz or 5 GHz Wi-Fi combination.
pub fn validate_channel_bandwidth(channel: u16, bw: ChannelBandwidth) -> Result<()> {
    if CHANNELS_2_4GHZ.contains(&channel) {
        return match bw {
            ChannelBandwidth::Mhz20 | ChannelBandwidth::Mhz40 => Ok(()),
            ChannelBandwidth::Mhz80 => Err(PcieRadioError::InvalidChannel {
                channel,
                bandwidth: bw,
            }),
        };
    }

    if CHANNELS_5GHZ.contains(&channel) {
        if channel == 165 && bw != ChannelBandwidth::Mhz20 {
            return Err(PcieRadioError::InvalidChannel {
                channel,
                bandwidth: bw,
            });
        }
        return Ok(());
    }

    Err(PcieRadioError::InvalidChannel {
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

/// Computes the 16-bit XOR checksum over an even-length slice of little-endian 16-bit words.
pub fn rtw_tx_desc_checksum(desc: &[u8]) -> u16 {
    let mut checksum = 0u16;
    let (chunks, _) = desc.as_chunks::<2>();
    for chunk in chunks {
        checksum ^= u16::from_le_bytes(*chunk);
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

/// Maps RAL [`FrameMeta`] onto a 9-bit Realtek `rtw89` hardware rate code.
pub fn rtw89_encode_rate(meta: &FrameMeta) -> u16 {
    if meta.flags.contains(FrameFlags::HE) {
        let mcs = match meta.rate_mbps {
            0..=60 => 0,
            61..=150 => 3,
            151..=300 => 5,
            301..=500 => 7,
            501..=700 => 9,
            _ => 11,
        };
        0x180 | mcs
    } else if meta.flags.contains(FrameFlags::VHT) {
        let mcs = match meta.rate_mbps {
            0..=50 => 0,
            51..=150 => 4,
            151..=320 => 7,
            _ => 9,
        };
        0x100 | mcs
    } else if meta.flags.contains(FrameFlags::HT) {
        let mcs = match meta.rate_mbps {
            0..=20 => 0,
            21..=50 => 4,
            _ => 7,
        };
        0x080 | mcs
    } else {
        match meta.rate_mbps {
            0..=6 => 0x004,
            7..=12 => 0x006,
            13..=24 => 0x008,
            25..=36 => 0x009,
            37..=48 => 0x00A,
            _ => 0x00B,
        }
    }
}

/// Decodes a 9-bit Realtek `rtw89` hardware RX rate code into `(rate_mbps, FrameFlags)`.
pub fn rtw89_decode_rate(hw_rate: u16, bw: ChannelBandwidth) -> (u16, FrameFlags) {
    let bw_mult: u16 = match bw {
        ChannelBandwidth::Mhz20 => 1,
        ChannelBandwidth::Mhz40 => 2,
        ChannelBandwidth::Mhz80 => 4,
    };
    match hw_rate {
        0x000..=0x00B => {
            let mbps = match hw_rate {
                0x000 => 1,
                0x001 => 2,
                0x002 => 5,
                0x003 => 11,
                0x004 => 6,
                0x005 => 9,
                0x006 => 12,
                0x007 => 18,
                0x008 => 24,
                0x009 => 36,
                0x00A => 48,
                _ => 54,
            };
            (mbps, FrameFlags::NONE)
        }
        0x080..=0x09F => {
            let mcs = hw_rate & 0x1F;
            let base = 7 + (mcs * 8);
            (base * bw_mult.min(2), FrameFlags::HT)
        }
        0x100..=0x11F => {
            let mcs = hw_rate & 0x0F;
            let base = 8 + (mcs * 10);
            (base * bw_mult, FrameFlags::VHT)
        }
        0x180..=0x19F => {
            let mcs = hw_rate & 0x0F;
            let base = 9 + (mcs * 12);
            (base * bw_mult, FrameFlags::HE)
        }
        _ => (6, FrameFlags::NONE),
    }
}
