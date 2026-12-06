//! Clean BSD-3-Clause PCIe V1 register, DMA ring, FWDL, H2C, BB/RF channel-tuning, and
//! descriptor driver for Realtek **RTL8852CE (`10EC:C852`, Wi-Fi 6E)** and
//! **RTL8922AE (`10EC:8922`, Wi-Fi 7)** (`rtw89`).
//!
//! All RTL8852CE V1 HAXI PCIe BAR register offsets, 8-byte truncated TXBD/RXBD descriptor
//! rings (`MAC_AX_BD_TRUNC`), CH12 firmware download + H2C command framing, MAC/BB/RF
//! channel-switch sequences, and 48-byte TXWD / 32-byte long RXD layouts follow Realtek's
//! `rtw89` wireless driver under its **BSD-3-Clause** license option (see `NOTICE.md`).

use crate::abi::REGPROXY_ABI_VERSION;
use crate::device::{PcieChipset, lookup_pcie_device};
use crate::error::{PcieRadioError, Result};
use crate::firmware::VerifiedPcieFirmware;
use crate::regproxy::{DmaAllocation, MockRegProxyTransport, RegProxyTransport};
use crate::rtw89_fw::{RTW89_FW_HDR_V0_SIZE, build_synthetic_fw_subimage_v0, parse_firmware_image};
use crate::rtw89_h2c::{
    self, H2C_CAT_MAC, H2C_CL_BA_CAM, H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_CL_MAC_MEDIA_RPT,
    H2C_FUNC_MAC_ADDR_CAM_UPD, H2C_FUNC_MAC_BA_CAM, H2C_FUNC_MAC_FWROLE_MAINTAIN,
    RTW89_RX_TYPE_WIFI, build_fwdl_chunk_packet, build_h2c_addr_cam_v0_payload,
    build_h2c_ba_cam_payload, build_h2c_fwdl_header_packet, build_h2c_packet,
    build_h2c_role_maintain_payload,
};
use crate::rtw8852c_regs;
use justdrop_radio_proto::{
    AWDL_BSSID, BackendKind, Band, BlockAckConfig, ChannelBandwidth, DEFAULT_RING_CAPACITY,
    FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN, RadioCapabilities, RadioFrame,
    validate_unicast_mac,
};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use std::time::{Duration, Instant};

/// Fixed size of an `rtw89` TXWD descriptor (24-byte TXWD body + 24-byte TXWD info = 48 bytes).
pub const RTW89_TX_DESC_SIZE: usize = 48;

/// Fixed size of an `rtw89` long RX descriptor (32 bytes = 8 little-endian `u32` words).
pub const RTW89_RX_DESC_SIZE: usize = 32;

/// Fixed size of an `rtw89` truncated PCIe TX Buffer Descriptor (`rtw89_pci_tx_bd_32`, 8 bytes).
pub const RTW89_PCI_TXBD_SIZE: usize = 8;

/// Fixed size of an `rtw89` truncated PCIe RX Buffer Descriptor (`rtw89_pci_rx_bd_32`, 8 bytes).
pub const RTW89_PCI_RXBD_SIZE: usize = 8;

/// Number of descriptors in the Best-Effort (BE / `ACH0`) PCIe TXBD ring.
pub const TX_BE_RING_LEN: u16 = 64;

/// Number of descriptors in the Management / AWDL Action (`CH8`) PCIe TXBD ring.
pub const TX_MGMT_RING_LEN: u16 = 32;

/// Number of descriptors in the Firmware Download & H2C (`CH12`) PCIe TXBD ring.
pub const TX_FW_RING_LEN: u16 = 32;

/// Number of descriptors in the PCIe `RXQ` RXBD ring.
pub const RX_RING_LEN: u16 = 64;

/// Per-slot DMA buffer size in bytes (4 KiB, accommodates descriptors + max 802.11 / FWDL packet).
pub const DMA_SLOT_BYTES: usize = 4096;

/// Supported 2.4 GHz IEEE 802.11 channels (incl. AWDL channel 6).
pub const CHANNELS_2_4GHZ: &[u16] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];

/// Supported 5 GHz IEEE 802.11 channels (incl. primary AWDL channels 44 and 149).
pub const CHANNELS_5GHZ: &[u16] = &[
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165,
];

/// Primary AWDL rendezvous channels.
pub const AWDL_CHANNELS: &[u16] = &[6, 44, 149];

/// Hardware-verified RTL8852CE (`10EC:C852`, PCIe V1 / AX-MAC) BAR register addresses & masks.
pub mod regs {
    pub use crate::rtw8852c_regs::{
        B_AX_DMA_STOP1_ALL as PCIE_DMA_STOP_ALL, B_AX_FWDL_PATH_RDY, B_AX_H2C_PATH_RDY,
        B_AX_HCI_AXIDMA_INT_EN, B_AX_HS0ISR_IND_INT_EN, B_AX_HS1ISR_IND_INT_EN,
        B_AX_RPQDMA_INT_EN as B_AX_TX_DONE_INT, B_AX_RXBD_CLR_ALL,
        B_AX_RXDMA_INT_EN as B_AX_RX_DONE_INT, B_AX_RXHCI_EN_V1 as B_AX_RXHCI_EN,
        B_AX_STOP_AXI_MST as B_AX_STOP_PCIEIO, B_AX_TX_STOP2_ALL, B_AX_TXBD_CLR1_ALL,
        B_AX_TXBD_CLR2_ALL, B_AX_TXHCI_EN_V1 as B_AX_TXHCI_EN, B_AX_WCPU_FWDL_EN,
        B_AX_WCPU_FWDL_STS_MASK, BB_CR_BASE, CMAC_FUNC_EN_8852C as CMAC_ENABLE_ALL,
        DMAC_FUNC_EN_8852C, R_AX_ACH0_BDRAM_CTRL_V1,
        R_AX_ACH0_TXBD_DESA_H_V1 as R_AX_ACH0_TXBD_DESA_H,
        R_AX_ACH0_TXBD_DESA_L_V1 as R_AX_ACH0_TXBD_DESA_L, R_AX_ACH0_TXBD_IDX, R_AX_ACH0_TXBD_NUM,
        R_AX_ADDR_CAM_CTRL, R_AX_CH8_BDRAM_CTRL_V1,
        R_AX_CH8_TXBD_DESA_H_V1 as R_AX_CH8_TXBD_DESA_H,
        R_AX_CH8_TXBD_DESA_L_V1 as R_AX_CH8_TXBD_DESA_L, R_AX_CH8_TXBD_IDX, R_AX_CH8_TXBD_NUM,
        R_AX_CH12_BDRAM_CTRL_V1, R_AX_CH12_TXBD_DESA_H_V1 as R_AX_CH12_TXBD_DESA_H,
        R_AX_CH12_TXBD_DESA_L_V1 as R_AX_CH12_TXBD_DESA_L, R_AX_CH12_TXBD_IDX, R_AX_CH12_TXBD_NUM,
        R_AX_CK_EN, R_AX_CMAC_FUNC_EN, R_AX_CTRL_FLTR, R_AX_DATA_FLTR, R_AX_DMAC_CLK_EN,
        R_AX_DMAC_FUNC_EN, R_AX_HAXI_DMA_BUSY1 as R_AX_PCIE_DMA_BUSY1, R_AX_HAXI_DMA_BUSY2,
        R_AX_HAXI_DMA_BUSY3, R_AX_HAXI_DMA_STOP1 as R_AX_PCIE_DMA_STOP1,
        R_AX_HAXI_DMA_STOP2 as R_AX_PCIE_DMA_STOP2, R_AX_HAXI_EXP_CTRL,
        R_AX_HAXI_HIMR00 as R_AX_PCIE_HIMR00, R_AX_HAXI_HIMR10,
        R_AX_HAXI_HISR00 as R_AX_PCIE_HISR00, R_AX_HAXI_INIT_CFG1 as R_AX_PCIE_INIT_CFG1,
        R_AX_HIMR0, R_AX_HISR0, R_AX_MGNT_FLTR, R_AX_PCIE_HIMR00_V1, R_AX_PCIE_HISR00_V1,
        R_AX_PMC_DBG_CTRL2, R_AX_RX_FLTR_OPT, R_AX_RXBD_RWPTR_CLR_V1,
        R_AX_RXQ_RXBD_DESA_H_V1 as R_AX_RXQ_RXBD_DESA_H,
        R_AX_RXQ_RXBD_DESA_L_V1 as R_AX_RXQ_RXBD_DESA_L, R_AX_RXQ_RXBD_IDX_V1 as R_AX_RXQ_RXBD_IDX,
        R_AX_RXQ_RXBD_NUM_V1 as R_AX_RXQ_RXBD_NUM, R_AX_SYS_CFG1, R_AX_SYS_FUNC_EN,
        R_AX_SYS_PW_CTRL, R_AX_TX_SUB_CARRIER_VALUE, R_AX_TXBD_RWPTR_CLR1, R_AX_TXBD_RWPTR_CLR2_V1,
        R_AX_TXRATE_CHK, R_AX_WCPU_FW_CTRL, R_AX_WLAN_XTAL_SI_CTRL, R_AX_WMAC_RFMOD,
        RTW89_FWDL_WCPU_FW_INIT_RDY, RX_FLTR_AWDL_MONITOR, RX_FLTR_FRAME_TO_HOST, WCPU_FW_READY,
    };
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
    /// Fixed PCIe TXBD size in bytes (`8`, `MAC_AX_BD_TRUNC`).
    pub txbd_size: usize,
    /// Fixed PCIe RXBD size in bytes (`8`, `MAC_AX_BD_TRUNC`).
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

    /// Programs the station / AWDL unicast MAC address into hardware Address/BSSID CAM.
    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()>;

    /// Configures or removes an 802.11 Block Ack (ADDBA/DELBA) hardware BA CAM entry.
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

/// 8-byte little-endian `rtw89` truncated PCIe TX Buffer Descriptor (`rtw89_pci_tx_bd_32`).
///
/// Matches RTL8852CE (`MAC_AX_BD_TRUNC`):
/// - `bytes[0..2]`: `length` (`bits [13:0]`)
/// - `bytes[2..4]`: `option` (`BIT(14)` = `LS`, `bits [13:6]` = `dma_addr[39:32]`)
/// - `bytes[4..8]`: `dma_addr[31:0]`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciTxBd {
    /// Byte length of the TX buffer (`bits 13:0`).
    pub length: u16,
    /// Descriptor option flags (`BIT(14)` = last segment `LS`).
    pub option: u16,
    /// 40-bit PCIe DMA physical/bus address of the TX payload slot.
    pub dma_addr: u64,
    /// Optional software metadata (not written in 8-byte `MAC_AX_BD_TRUNC` wire format).
    pub reserved: u32,
}

impl Rtw89PciTxBd {
    /// Option flag marking the last buffer segment of a TX packet (`RTW89_PCI_TXBD_OPT_LS = BIT(14)`).
    pub const OPT_LAST_SEGMENT: u16 = 0x4000;
    /// Bitmask inside `opt` carrying upper DMA bus address bits `[39:32]` (`GENMASK(13, 6)`).
    pub const OPT_DMA_HI_MASK: u16 = 0x3FC0;

    /// Encodes this TXBD into its 8-byte little-endian `rtw89_pci_tx_bd_32` wire representation.
    pub fn encode(&self) -> [u8; RTW89_PCI_TXBD_SIZE] {
        let mut out = [0u8; RTW89_PCI_TXBD_SIZE];
        let dma_lo = (self.dma_addr & 0xFFFF_FFFF) as u32;
        let dma_hi = ((self.dma_addr >> 32) & 0xFF) as u16;
        let opt = (self.option & !Self::OPT_DMA_HI_MASK) | (dma_hi << 6);
        out[0..2].copy_from_slice(&(self.length & 0x3FFF).to_le_bytes());
        out[2..4].copy_from_slice(&opt.to_le_bytes());
        out[4..8].copy_from_slice(&dma_lo.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian `rtw89_pci_tx_bd_32`.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_PCI_TXBD_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "truncated rtw89 PCIe TXBD: {} < {RTW89_PCI_TXBD_SIZE}",
                raw.len()
            )));
        }
        let length = u16::from_le_bytes([raw[0], raw[1]]) & 0x3FFF;
        let opt_raw = u16::from_le_bytes([raw[2], raw[3]]);
        let dma_hi = ((opt_raw & Self::OPT_DMA_HI_MASK) >> 6) as u64;
        let option = opt_raw & !Self::OPT_DMA_HI_MASK;
        let dma_lo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
        Ok(Self {
            length,
            option,
            dma_addr: dma_lo | (dma_hi << 32),
            reserved: 0,
        })
    }
}

/// 8-byte little-endian `rtw89` truncated PCIe RX Buffer Descriptor (`rtw89_pci_rx_bd_32`).
///
/// Matches RTL8852CE (`MAC_AX_BD_TRUNC`):
/// - `bytes[0..2]`: `buf_size` (`bits [13:0]`)
/// - `bytes[2..4]`: `option` (`bits [13:6]` = `dma_addr[39:32]`)
/// - `bytes[4..8]`: `dma_addr[31:0]`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciRxBd {
    /// Maximum receive buffer capacity in bytes (`bits 13:0`).
    pub buf_size: u16,
    /// Descriptor option flags.
    pub option: u16,
    /// 40-bit PCIe DMA physical/bus address of the RX buffer slot.
    pub dma_addr: u64,
    /// Optional software metadata (not written in 8-byte `MAC_AX_BD_TRUNC` wire format).
    pub reserved: u32,
}

impl Rtw89PciRxBd {
    /// Bitmask inside `opt` carrying upper DMA bus address bits `[39:32]` (`GENMASK(13, 6)`).
    pub const OPT_DMA_HI_MASK: u16 = 0x3FC0;

    /// Encodes this RXBD into its 8-byte little-endian `rtw89_pci_rx_bd_32` wire representation.
    pub fn encode(&self) -> [u8; RTW89_PCI_RXBD_SIZE] {
        let mut out = [0u8; RTW89_PCI_RXBD_SIZE];
        let dma_lo = (self.dma_addr & 0xFFFF_FFFF) as u32;
        let dma_hi = ((self.dma_addr >> 32) & 0xFF) as u16;
        let opt = (self.option & !Self::OPT_DMA_HI_MASK) | (dma_hi << 6);
        out[0..2].copy_from_slice(&(self.buf_size & 0x3FFF).to_le_bytes());
        out[2..4].copy_from_slice(&opt.to_le_bytes());
        out[4..8].copy_from_slice(&dma_lo.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian `rtw89_pci_rx_bd_32`.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_PCI_RXBD_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "truncated rtw89 PCIe RXBD: {} < {RTW89_PCI_RXBD_SIZE}",
                raw.len()
            )));
        }
        let buf_size = u16::from_le_bytes([raw[0], raw[1]]) & 0x3FFF;
        let opt_raw = u16::from_le_bytes([raw[2], raw[3]]);
        let dma_hi = ((opt_raw & Self::OPT_DMA_HI_MASK) >> 6) as u64;
        let option = opt_raw & !Self::OPT_DMA_HI_MASK;
        let dma_lo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
        Ok(Self {
            buf_size,
            option,
            dma_addr: dma_lo | (dma_hi << 32),
            reserved: 0,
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
        justdrop_radio_proto::rtw89_desc::Rtw89TxDescRaw {
            txpktsize: self.txpktsize,
            wp_offset: self.wp_offset,
            qsel: self.qsel,
            wdinfo_en: self.wdinfo_en,
            ch_dma: self.ch_dma,
            agg_en: self.agg_en,
            disdatafb: self.disdatafb,
            use_rate: self.use_rate,
            data_rate: self.data_rate,
            data_bw: self.data_bw,
            gi_ltf: self.gi_ltf,
            no_ack: self.no_ack,
            sw_seq: self.sw_seq,
            checksum: self.checksum,
        }
        .encode()
    }

    /// Decodes a 48-byte little-endian `rtw89` TXWD descriptor and verifies its XOR checksum.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let d = justdrop_radio_proto::rtw89_desc::Rtw89TxDescRaw::decode(raw)
            .map_err(PcieRadioError::Descriptor)?;
        Ok(Self {
            txpktsize: d.txpktsize,
            wp_offset: d.wp_offset,
            qsel: d.qsel,
            wdinfo_en: d.wdinfo_en,
            ch_dma: d.ch_dma,
            agg_en: d.agg_en,
            disdatafb: d.disdatafb,
            use_rate: d.use_rate,
            data_rate: d.data_rate,
            data_bw: d.data_bw,
            gi_ltf: d.gi_ltf,
            no_ack: d.no_ack,
            sw_seq: d.sw_seq,
            checksum: d.checksum,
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
    /// Packet type (`0` = Wi-Fi frame, `1` = PPDU status, `10` = C2H, etc.).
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
        justdrop_radio_proto::rtw89_desc::Rtw89RxDescRaw {
            rxd_len: self.rxd_len,
            shift: self.shift,
            drv_info_size: self.drv_info_size,
            rpkttype: self.rpkttype,
            long_rxd: self.long_rxd,
            crc32_err: self.crc32_err,
            icv_err: self.icv_err,
            bw: self.bw,
            gi_ltf: self.gi_ltf,
            data_rate: self.data_rate,
            freerun_cnt: self.freerun_cnt,
            rssi_dbm: self.rssi_dbm,
            channel: self.channel,
        }
        .encode()
    }

    /// Decodes a 32-byte little-endian `rtw89` long RX descriptor.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let d = justdrop_radio_proto::rtw89_desc::Rtw89RxDescRaw::decode(raw)
            .map_err(PcieRadioError::Descriptor)?;
        Ok(Self {
            rxd_len: d.rxd_len,
            shift: d.shift,
            drv_info_size: d.drv_info_size,
            rpkttype: d.rpkttype,
            long_rxd: d.long_rxd,
            crc32_err: d.crc32_err,
            icv_err: d.icv_err,
            bw: d.bw,
            gi_ltf: d.gi_ltf,
            data_rate: d.data_rate,
            freerun_cnt: d.freerun_cnt,
            rssi_dbm: d.rssi_dbm,
            channel: d.channel,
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
    tx_fw: Option<DmaRingPair>,
    rx: Option<DmaRingPair>,
    sw_seq: u16,
    h2c_seq: u8,
}

/// Realtek `RTL8852CE` (`10EC:C852`) & `RTL8922AE` (`10EC:8922`) user-mode PCIe V1 `rtw89`
/// driver operating over [`RegProxyTransport`].
pub struct Rtw89PcieDriver<T: RegProxyTransport> {
    transport: T,
    chipset: PcieChipset,
    vendor_id: u16,
    device_id: u16,
    bar_length: u64,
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
            bar_length: info.bar_length,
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
            rpkttype: RTW89_RX_TYPE_WIFI,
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

    // -----------------------------------------------------------------------
    // Low-level BAR / BB / RF / XTAL-SI Register Helpers
    // -----------------------------------------------------------------------

    fn write32_set(&self, offset: u32, bits: u32) -> Result<()> {
        let val = self.transport.read32(offset)?;
        self.transport.write32(offset, val | bits)
    }

    fn write32_clr(&self, offset: u32, bits: u32) -> Result<()> {
        let val = self.transport.read32(offset)?;
        self.transport.write32(offset, val & !bits)
    }

    fn write32_mask(&self, offset: u32, mask: u32, value: u32) -> Result<()> {
        let shift = mask.trailing_zeros();
        let orig = self.transport.read32(offset)?;
        let updated = (orig & !mask) | ((value << shift) & mask);
        self.transport.write32(offset, updated)
    }

    fn write8_set(&self, offset: u32, bits: u8) -> Result<()> {
        let val = self.transport.read8(offset)?;
        self.transport.write8(offset, val | bits)
    }

    fn write8_clr(&self, offset: u32, bits: u8) -> Result<()> {
        let val = self.transport.read8(offset)?;
        self.transport.write8(offset, val & !bits)
    }

    fn write8_mask(&self, offset: u32, mask: u8, value: u8) -> Result<()> {
        let shift = mask.trailing_zeros();
        let orig = self.transport.read8(offset)?;
        let updated = (orig & !mask) | ((value << shift) & mask);
        self.transport.write8(offset, updated)
    }

    fn poll_reg32<F>(&self, offset: u32, timeout_ms: u64, label: &str, mut pred: F) -> Result<u32>
    where
        F: FnMut(u32) -> bool,
    {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let val = self.transport.read32(offset)?;
            if pred(val) {
                return Ok(val);
            }
            if Instant::now() >= deadline {
                return Err(PcieRadioError::Transport(format!(
                    "timeout polling {label} (reg 0x{offset:04X}, last=0x{val:08X})"
                )));
            }
            std::thread::sleep(Duration::from_micros(50));
        }
    }

    fn write_xtal_si(&self, addr: u8, data: u8, mask: u8) -> Result<()> {
        let cmd: u32 = (addr as u32)
            | ((data as u32) << 8)
            | ((mask as u32) << 16)
            | (rtw8852c_regs::XTAL_SI_NORMAL_WRITE << 24)
            | rtw8852c_regs::B_AX_WL_XTAL_SI_CMD_POLL;
        self.transport
            .write32(rtw8852c_regs::R_AX_WLAN_XTAL_SI_CTRL, cmd)?;
        self.poll_reg32(
            rtw8852c_regs::R_AX_WLAN_XTAL_SI_CTRL,
            50,
            "XTAL_SI_CMD_POLL",
            |v| (v & rtw8852c_regs::B_AX_WL_XTAL_SI_CMD_POLL) == 0,
        )?;
        Ok(())
    }

    fn has_bb_bar_space(&self, bb_offset: u32) -> bool {
        let addr = (rtw8852c_regs::BB_CR_BASE as u64).saturating_add(bb_offset as u64);
        addr.saturating_add(4) <= self.bar_length
    }

    fn phy_write32_mask(&self, bb_offset: u32, mask: u32, value: u32) -> Result<()> {
        if !self.has_bb_bar_space(bb_offset) {
            return Ok(());
        }
        let addr = rtw8852c_regs::BB_CR_BASE + bb_offset;
        if mask == u32::MAX {
            self.transport.write32(addr, value)
        } else {
            self.write32_mask(addr, mask, value)
        }
    }

    fn phy_write_rf_v1(&self, rf_path: u8, rf_addr: u32, mask: u32, data: u32) -> Result<()> {
        if !self.has_bb_bar_space(rtw8852c_regs::R_SWSI_V1) {
            return Ok(());
        }
        let status_addr = rtw8852c_regs::BB_CR_BASE + rtw8852c_regs::R_SWSI_V1;
        let _ = self.poll_reg32(status_addr, 5, "R_SWSI_W_BUSY_V1", |v| {
            (v & rtw8852c_regs::B_SWSI_W_BUSY_V1) == 0
        })?;

        let eff_mask = mask & rtw8852c_regs::RFREG_MASK;
        let mut eff_data = data & rtw8852c_regs::RFREG_MASK;
        let mut mask_en = false;
        if eff_mask != rtw8852c_regs::RFREG_MASK {
            mask_en = true;
            self.phy_write32_mask(
                rtw8852c_regs::R_SWSI_BIT_MASK_V1,
                rtw8852c_regs::RFREG_MASK,
                eff_mask,
            )?;
            let shift = eff_mask.trailing_zeros();
            eff_data = (eff_data << shift) & rtw8852c_regs::RFREG_MASK;
        }

        let cmd: u32 = ((mask_en as u32) << 31)
            | (((rf_path as u32) & 0x07) << 28)
            | ((rf_addr & 0xFF) << 20)
            | eff_data;
        self.phy_write32_mask(rtw8852c_regs::R_SWSI_DATA_V1, u32::MAX, cmd)
    }

    // -----------------------------------------------------------------------
    // RTL8852CE Power-On, PCIe V1 Pre-Init, FWDL & H2C
    // -----------------------------------------------------------------------

    /// Real BSD-3-Clause `rtw8852c_pwr_on_func`: LDO/AON, SYSPWR/ONMAC handshake,
    /// `R_AX_PLATFORM_ENABLE` reset pulse, XTAL-SI analog WLAN bring-up, DMAC & CMAC enable.
    fn pwr_on_8852c(&self) -> Result<()> {
        let hci_sel = (self.transport.read32(rtw8852c_regs::R_AX_SYS_STATUS1)?
            & rtw8852c_regs::B_AX_PAD_HCI_SEL_V2_MASK)
            >> 3;
        if hci_sel == rtw8852c_regs::MAC_AX_HCI_SEL_PCIE_USB {
            self.write32_set(
                rtw8852c_regs::R_AX_LDO_AON_CTRL0,
                rtw8852c_regs::B_AX_PD_REGU_L,
            )?;
        }

        self.write32_clr(
            rtw8852c_regs::R_AX_SYS_PW_CTRL,
            rtw8852c_regs::B_AX_AFSM_WLSUS_EN | rtw8852c_regs::B_AX_AFSM_PCIE_SUS_EN,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_PW_CTRL,
            rtw8852c_regs::B_AX_DIS_WLBT_PDNSUSEN_SOPC,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_WLLPS_CTRL,
            rtw8852c_regs::B_AX_DIS_WLBT_LPSEN_LOPC,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_SYS_PW_CTRL,
            rtw8852c_regs::B_AX_APDM_HPDN | rtw8852c_regs::B_AX_APFM_SWLPS,
        )?;
        self.write32_mask(
            rtw8852c_regs::R_AX_SPS_DIG_ON_CTRL0,
            rtw8852c_regs::B_AX_OCP_L1_MASK,
            0x7,
        )?;

        self.poll_reg32(
            rtw8852c_regs::R_AX_SYS_PW_CTRL,
            20,
            "B_AX_RDY_SYSPWR",
            |v| (v & rtw8852c_regs::B_AX_RDY_SYSPWR) != 0,
        )?;

        self.write32_set(rtw8852c_regs::R_AX_SYS_PW_CTRL, rtw8852c_regs::B_AX_EN_WLON)?;
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_PW_CTRL,
            rtw8852c_regs::B_AX_APFN_ONMAC,
        )?;
        self.poll_reg32(
            rtw8852c_regs::R_AX_SYS_PW_CTRL,
            20,
            "B_AX_APFN_ONMAC",
            |v| (v & rtw8852c_regs::B_AX_APFN_ONMAC) == 0,
        )?;

        // Platform reset toggle sequence required by 8852C (`rtw8852c_pwr_on_func`).
        // CRITICAL: Leave `B_AX_WCPU_EN` cleared here — `mac_enable_cpu_ax()` must enable
        // `B_AX_CPU_CLK_EN` (`R_AX_SYS_CLK_CTRL`) and arm `R_AX_WCPU_FW_CTRL` BEFORE setting
        // `B_AX_WCPU_EN` so WCPU ROM boots cleanly into FWDL and asserts `B_AX_H2C_PATH_RDY`.
        self.write8_set(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_PLATFORM_EN,
        )?;
        self.write8_clr(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_PLATFORM_EN,
        )?;
        self.write8_set(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_PLATFORM_EN,
        )?;
        self.write8_clr(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_PLATFORM_EN,
        )?;
        self.write8_set(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_PLATFORM_EN,
        )?;

        self.write32_clr(
            rtw8852c_regs::R_AX_SYS_SDIO_CTRL,
            rtw8852c_regs::B_AX_PCIE_CALIB_EN_V1,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_SYS_ISO_CTRL_EXTEND,
            rtw8852c_regs::B_AX_CMAC1_FEN,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_ISO_CTRL_EXTEND,
            rtw8852c_regs::B_AX_R_SYM_ISO_CMAC12PP,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_AFE_CTRL1,
            rtw8852c_regs::B_AX_WLCMAC1_PC_MASK,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_ADIE_PAD_PWR_CTRL,
            rtw8852c_regs::B_AX_SYM_PADPDN_WL_PTA_1P3,
        )?;

        // XTAL-SI analog WLAN/RFC power-on sequence for RTL8852CE.
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            rtw8852c_regs::XTAL_SI_GND_SHDN_WL,
            rtw8852c_regs::XTAL_SI_GND_SHDN_WL,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_ADIE_PAD_PWR_CTRL,
            rtw8852c_regs::B_AX_SYM_PADPDN_WL_RFC_1P3,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            rtw8852c_regs::XTAL_SI_SHDN_WL,
            rtw8852c_regs::XTAL_SI_SHDN_WL,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            rtw8852c_regs::XTAL_SI_OFF_WEI,
            rtw8852c_regs::XTAL_SI_OFF_WEI,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            rtw8852c_regs::XTAL_SI_OFF_EI,
            rtw8852c_regs::XTAL_SI_OFF_EI,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            0,
            rtw8852c_regs::XTAL_SI_RFC2RF,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            rtw8852c_regs::XTAL_SI_PON_WEI,
            rtw8852c_regs::XTAL_SI_PON_WEI,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            rtw8852c_regs::XTAL_SI_PON_EI,
            rtw8852c_regs::XTAL_SI_PON_EI,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_ANAPAR_WL,
            0,
            rtw8852c_regs::XTAL_SI_SRAM2RFC,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_XTAL_XMD_2,
            0x10,
            rtw8852c_regs::XTAL_SI_LDO_LPS,
        )?;
        self.write_xtal_si(
            rtw8852c_regs::XTAL_SI_XTAL_XMD_4,
            0,
            rtw8852c_regs::XTAL_SI_LPS_CAP,
        )?;

        self.write32_set(
            rtw8852c_regs::R_AX_PMC_DBG_CTRL2,
            rtw8852c_regs::B_AX_SYSON_DIS_PMCR_AX_WRMSK,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_ISO_CTRL,
            rtw8852c_regs::B_AX_ISO_EB2CORE,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_SYS_ISO_CTRL,
            rtw8852c_regs::B_AX_PWC_EV2EF_B15,
        )?;
        std::thread::sleep(Duration::from_millis(1));
        self.write32_clr(
            rtw8852c_regs::R_AX_SYS_ISO_CTRL,
            rtw8852c_regs::B_AX_PWC_EV2EF_B14,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_PMC_DBG_CTRL2,
            rtw8852c_regs::B_AX_SYSON_DIS_PMCR_AX_WRMSK,
        )?;

        self.write32_set(
            rtw8852c_regs::R_AX_GPIO0_15_EECS_EESK_LED1_PULL_LOW_EN,
            rtw8852c_regs::B_AX_EECS_EESK_LED1_PULL_LOW,
        )?;

        // Enable DMAC, CMAC, and clocks.
        self.write32_set(
            rtw8852c_regs::R_AX_DMAC_FUNC_EN,
            rtw8852c_regs::DMAC_FUNC_EN_8852C,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_DMAC_CLK_EN,
            rtw8852c_regs::DMAC_CLK_EN_8852C,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_CMAC_FUNC_EN,
            rtw8852c_regs::CMAC_FUNC_EN_8852C,
        )?;
        self.write32_set(rtw8852c_regs::R_AX_CK_EN, rtw8852c_regs::CMAC_CLK_EN_ALL)?;
        self.write32_mask(
            rtw8852c_regs::R_AX_LED1_FUNC_SEL,
            rtw8852c_regs::B_AX_PINMUX_EESK_FUNC_SEL_V1_MASK,
            rtw8852c_regs::PINMUX_EESK_FUNC_SEL_BT_LOG,
        )?;

        Ok(())
    }

    /// Enables/disables RTL8852CE HCI TX/RX DMA via `R_AX_HCI_FUNC_EN_V1` (`0x7880`).
    fn mac_ctrl_hci_dma_trx(&self, enable: bool) -> Result<()> {
        let bits = rtw8852c_regs::B_AX_HCI_TXDMA_EN | rtw8852c_regs::B_AX_HCI_RXDMA_EN;
        if enable {
            self.write32_set(rtw8852c_regs::R_AX_HCI_FUNC_EN_V1, bits)
        } else {
            self.write32_clr(rtw8852c_regs::R_AX_HCI_FUNC_EN_V1, bits)
        }
    }

    /// Programs RTL8852CE DLE (WDE + PLE) packet-buffer memory & quotas (`rtw89_mac_dle_init`),
    /// for either `RTW89_QTA_DLFW` (`dlfw_mode = true`) or `RTW89_QTA_SCC` (`dlfw_mode = false`).
    fn mac_dle_init_8852c(&self, dlfw_mode: bool) -> Result<()> {
        self.write32_clr(
            rtw8852c_regs::R_AX_DMAC_FUNC_EN,
            rtw8852c_regs::B_AX_DLE_WDE_PLE_EN,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_DMAC_CLK_EN,
            rtw8852c_regs::B_AX_DLE_WDE_PLE_CLK_EN,
        )?;

        if dlfw_mode {
            // `wde_size18` = {64B, lnk=0, unlnk=2048}, `ple_size18` = {128B, lnk=2544, unlnk=16}.
            let wde_cfg =
                rtw8852c_regs::encode_dle_pktbuf_cfg(rtw8852c_regs::S_AX_WDE_PAGE_SEL_64, 0, 0);
            let ple_bound = (2048u32 * 64) / rtw8852c_regs::DLE_BOUND_UNIT; // 16
            let ple_cfg = rtw8852c_regs::encode_dle_pktbuf_cfg(
                rtw8852c_regs::S_AX_PLE_PAGE_SEL_128,
                ple_bound,
                2544,
            );
            self.transport
                .write32(rtw8852c_regs::R_AX_WDE_PKTBUF_CFG, wde_cfg)?;
            self.transport
                .write32(rtw8852c_regs::R_AX_PLE_PKTBUF_CFG, ple_cfg)?;

            let wde_regs = [
                rtw8852c_regs::R_AX_WDE_QTA0_CFG,
                rtw8852c_regs::R_AX_WDE_QTA1_CFG,
                rtw8852c_regs::R_AX_WDE_QTA3_CFG,
                rtw8852c_regs::R_AX_WDE_QTA4_CFG,
            ];
            for (idx, &reg) in wde_regs.iter().enumerate() {
                let val = rtw8852c_regs::encode_dle_quota(
                    rtw8852c_regs::WDE_QT_DLFW_8852C_MIN[idx],
                    rtw8852c_regs::WDE_QT_DLFW_8852C_MAX[idx],
                );
                self.transport.write32(reg, val)?;
            }
            for i in 0..12usize {
                let val = rtw8852c_regs::encode_dle_quota(
                    rtw8852c_regs::PLE_QT_DLFW_8852C_MIN[i],
                    rtw8852c_regs::PLE_QT_DLFW_8852C_MAX[i],
                );
                self.transport
                    .write32(rtw8852c_regs::R_AX_PLE_QTA0_CFG + (i as u32) * 4, val)?;
            }
        } else {
            // `wde_size19` = {64B, lnk=3328, unlnk=0}, `ple_size19` = {128B, lnk=1904, unlnk=16}.
            let wde_cfg =
                rtw8852c_regs::encode_dle_pktbuf_cfg(rtw8852c_regs::S_AX_WDE_PAGE_SEL_64, 0, 3328);
            let ple_bound = (3328u32 * 64) / rtw8852c_regs::DLE_BOUND_UNIT; // 26
            let ple_cfg = rtw8852c_regs::encode_dle_pktbuf_cfg(
                rtw8852c_regs::S_AX_PLE_PAGE_SEL_128,
                ple_bound,
                1904,
            );
            self.transport
                .write32(rtw8852c_regs::R_AX_WDE_PKTBUF_CFG, wde_cfg)?;
            self.transport
                .write32(rtw8852c_regs::R_AX_PLE_PKTBUF_CFG, ple_cfg)?;

            let wde_regs = [
                rtw8852c_regs::R_AX_WDE_QTA0_CFG,
                rtw8852c_regs::R_AX_WDE_QTA1_CFG,
                rtw8852c_regs::R_AX_WDE_QTA3_CFG,
                rtw8852c_regs::R_AX_WDE_QTA4_CFG,
            ];
            for (idx, &reg) in wde_regs.iter().enumerate() {
                let qt = rtw8852c_regs::WDE_QT_SCC_8852C[idx];
                self.transport
                    .write32(reg, rtw8852c_regs::encode_dle_quota(qt, qt))?;
            }
            for i in 0..12usize {
                let val = rtw8852c_regs::encode_dle_quota(
                    rtw8852c_regs::PLE_QT_SCC_8852C_MIN[i],
                    rtw8852c_regs::PLE_QT_SCC_8852C_MAX[i],
                );
                self.transport
                    .write32(rtw8852c_regs::R_AX_PLE_QTA0_CFG + (i as u32) * 4, val)?;
            }
        }

        self.write32_set(
            rtw8852c_regs::R_AX_DMAC_FUNC_EN,
            rtw8852c_regs::B_AX_DLE_WDE_PLE_EN,
        )?;
        self.poll_reg32(
            rtw8852c_regs::R_AX_WDE_INI_STATUS,
            20,
            "WDE_MGN_INI_RDY",
            |v| (v & rtw8852c_regs::WDE_MGN_INI_RDY) == rtw8852c_regs::WDE_MGN_INI_RDY,
        )?;
        self.poll_reg32(
            rtw8852c_regs::R_AX_PLE_INI_STATUS,
            20,
            "PLE_MGN_INI_RDY",
            |v| (v & rtw8852c_regs::PLE_MGN_INI_RDY) == rtw8852c_regs::PLE_MGN_INI_RDY,
        )?;
        Ok(())
    }

    /// Programs RTL8852CE V1 HCI Flow Control (`rtw89_mac_hfc_init` on `0x1700..0x17A4`).
    fn mac_hfc_init_8852c(&self, en: bool, h2c_en: bool) -> Result<()> {
        self.write32_clr(
            rtw8852c_regs::R_AX_HCI_FC_CTRL_V1,
            rtw8852c_regs::B_AX_HCI_FC_EN | rtw8852c_regs::B_AX_HCI_FC_CH12_EN,
        )?;

        if !en && h2c_en {
            // DLFW pre-init: only CH12 H2C/FWDL precaution (`h2c_prec = 40`) is armed.
            self.transport
                .write32(rtw8852c_regs::R_AX_CH_PAGE_CTRL_V1, 40u32 << 16)?;
            self.write32_mask(
                rtw8852c_regs::R_AX_HCI_FC_CTRL_V1,
                rtw8852c_regs::B_AX_HCI_FC_CH12_FULL_COND_MASK,
                0,
            )?;
            self.write32_set(
                rtw8852c_regs::R_AX_HCI_FC_CTRL_V1,
                rtw8852c_regs::B_AX_HCI_FC_CH12_EN,
            )?;
            return Ok(());
        }

        // Full PCIe SCC HFC init (`rtw8852c_hfc_chcfg_pcie` + `rtw8852c_hfc_pubcfg_pcie`).
        for (ch, &(min_pg, max_pg, grp1)) in rtw8852c_regs::HFC_CHCFG_PCIE_8852C.iter().enumerate()
        {
            let val = ((min_pg as u32) & 0x1FFF)
                | (((max_pg as u32) & 0x1FFF) << 16)
                | if grp1 {
                    rtw8852c_regs::B_AX_HFC_GRP1
                } else {
                    0
                };
            self.transport
                .write32(rtw8852c_regs::R_AX_ACH0_PAGE_CTRL_V1 + (ch as u32) * 4, val)?;
        }
        self.transport.write32(
            rtw8852c_regs::R_AX_PUB_PAGE_CTRL1_V1,
            1614u32 | (1614u32 << 16),
        )?;
        self.transport
            .write32(rtw8852c_regs::R_AX_PUB_PAGE_CTRL2_V1, 3228)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_WP_PAGE_CTRL1_V1, 0)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_WP_PAGE_CTRL2_V1, 0)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_CH_PAGE_CTRL_V1, 2u32 | (40u32 << 16))?;

        let mut fc_ctrl = self.transport.read32(rtw8852c_regs::R_AX_HCI_FC_CTRL_V1)?;
        fc_ctrl &= !(rtw8852c_regs::B_AX_HCI_FC_MODE_MASK
            | rtw8852c_regs::B_AX_HCI_FC_WD_FULL_COND_MASK
            | rtw8852c_regs::B_AX_HCI_FC_CH12_FULL_COND_MASK
            | rtw8852c_regs::B_AX_HCI_FC_WP_CH07_FULL_COND_MASK
            | rtw8852c_regs::B_AX_HCI_FC_WP_CH811_FULL_COND_MASK
            | rtw8852c_regs::B_AX_HCI_FC_EN
            | rtw8852c_regs::B_AX_HCI_FC_CH12_EN);
        // `mode = RTW89_HCIFC_POH (0)`, `ch011_full_cond = 1` (`hfc_preccfg_pcie`).
        fc_ctrl |= 1u32 << 4;
        if en {
            fc_ctrl |= rtw8852c_regs::B_AX_HCI_FC_EN;
        }
        if h2c_en {
            fc_ctrl |= rtw8852c_regs::B_AX_HCI_FC_CH12_EN;
        }
        self.transport
            .write32(rtw8852c_regs::R_AX_HCI_FC_CTRL_V1, fc_ctrl)?;
        Ok(())
    }

    /// Real BSD-3-Clause `rtw89_mac_dmac_pre_init` for RTL8852CE: enables DMAC + `H_AXIDMA`,
    /// programs PCIe 1B DMA mode + `B_AX_AXIDMA_EN`, initializes DLE (`RTW89_QTA_DLFW`),
    /// and enables CH12 HCI flow control before `pci_mac_pre_init_v1` & FWDL.
    fn mac_dmac_pre_init_8852c(&self) -> Result<()> {
        self.transport.write32(
            rtw8852c_regs::R_AX_DMAC_FUNC_EN,
            rtw8852c_regs::DMAC_FUNC_PRE_EN_8852C,
        )?;
        self.transport.write32(
            rtw8852c_regs::R_AX_DMAC_CLK_EN,
            rtw8852c_regs::B_AX_DISPATCHER_CLK_EN,
        )?;

        let mut haxi = self.transport.read32(rtw8852c_regs::R_AX_HAXI_INIT_CFG1)?;
        haxi &= !(rtw8852c_regs::B_AX_DMA_MODE_MASK | rtw8852c_regs::B_AX_STOP_AXI_MST);
        haxi |= rtw8852c_regs::B_AX_TXHCI_EN_V1
            | rtw8852c_regs::B_AX_RXHCI_EN_V1
            | (rtw8852c_regs::DMA_MOD_PCIE_1B << 18);
        self.transport
            .write32(rtw8852c_regs::R_AX_HAXI_INIT_CFG1, haxi)?;

        self.write32_clr(
            rtw8852c_regs::R_AX_HAXI_DMA_STOP1,
            rtw8852c_regs::B_AX_TX_STOP1_ALL,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_HAXI_DMA_STOP2,
            rtw8852c_regs::B_AX_TX_STOP2_ALL,
        )?;
        self.write8_set(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_AXIDMA_EN,
        )?;

        self.mac_dle_init_8852c(true)?;
        self.mac_hfc_init_8852c(false, true)?;
        Ok(())
    }

    /// Indirect MAC memory write (`rtw89_mac_mem_write`) via `R_AX_FILTER_MODEL_ADDR` /
    /// `R_AX_INDIR_ACCESS_ENTRY` (`0x40000`), skipped cleanly when BAR2 is smaller than 256 KiB.
    fn mac_mem_write_cpu_local(&self, offset: u32, val: u32) -> Result<()> {
        if (rtw8852c_regs::R_AX_INDIR_ACCESS_ENTRY as u64) + 4 > self.bar_length {
            return Ok(());
        }
        self.transport.write32(
            rtw8852c_regs::R_AX_FILTER_MODEL_ADDR,
            rtw8852c_regs::CPU_LOCAL_BASE_ADDR + offset,
        )?;
        self.transport
            .write32(rtw8852c_regs::R_AX_INDIR_ACCESS_ENTRY, val)
    }

    /// Indirect MAC memory read (`rtw89_mac_mem_read`) from `CPU_LOCAL`.
    fn mac_mem_read_cpu_local(&self, offset: u32) -> Result<Option<u32>> {
        if (rtw8852c_regs::R_AX_INDIR_ACCESS_ENTRY as u64) + 4 > self.bar_length {
            return Ok(None);
        }
        self.transport.write32(
            rtw8852c_regs::R_AX_FILTER_MODEL_ADDR,
            rtw8852c_regs::CPU_LOCAL_BASE_ADDR + offset,
        )?;
        self.transport
            .read32(rtw8852c_regs::R_AX_INDIR_ACCESS_ENTRY)
            .map(Some)
    }

    /// Real BSD-3-Clause `rtw89_mac_disable_cpu_ax`: stops WCPU, clears FWDL status bits,
    /// disables `B_AX_CPU_CLK_EN`, disables the WCPU watchdog, and pulses `B_AX_PLATFORM_EN`.
    fn mac_disable_cpu_ax(&self) -> Result<()> {
        self.write8_clr(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_WCPU_EN,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_WCPU_FW_CTRL,
            rtw8852c_regs::B_AX_WCPU_FWDL_EN
                | rtw8852c_regs::B_AX_H2C_PATH_RDY
                | rtw8852c_regs::B_AX_FWDL_PATH_RDY,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_SYS_CLK_CTRL,
            rtw8852c_regs::B_AX_CPU_CLK_EN,
        )?;

        // Disable WCPU watchdog (`rtw89_disable_fw_watchdog`) on full 1 MiB hardware BAR2.
        self.mac_mem_write_cpu_local(rtw8852c_regs::R_AX_WDT_CTRL, 0)?;
        if let Some(mut wdt_sts) = self.mac_mem_read_cpu_local(rtw8852c_regs::R_AX_WDT_STATUS)? {
            wdt_sts |= rtw8852c_regs::B_AX_FS_WDT_INT;
            wdt_sts &= !rtw8852c_regs::B_AX_FS_WDT_INT_MSK;
            self.mac_mem_write_cpu_local(rtw8852c_regs::R_AX_WDT_STATUS, wdt_sts)?;
        }

        self.write8_clr(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_PLATFORM_EN,
        )?;
        self.write8_set(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_PLATFORM_EN,
        )?;
        Ok(())
    }

    /// Real BSD-3-Clause `rtw89_mac_enable_cpu_ax`: clears UDM/HALT regs, enables
    /// `B_AX_CPU_CLK_EN` (`R_AX_SYS_CLK_CTRL`), arms `R_AX_WCPU_FW_CTRL` for FWDL,
    /// writes `R_AX_BOOT_REASON`, and finally sets `B_AX_WCPU_EN` (`R_AX_PLATFORM_ENABLE`).
    fn mac_enable_cpu_ax(&self, boot_reason: u16, dlfw: bool) -> Result<()> {
        let plat = self.transport.read8(rtw8852c_regs::R_AX_PLATFORM_ENABLE)?;
        if (plat & rtw8852c_regs::B_AX_WCPU_EN) != 0 {
            return Err(PcieRadioError::InvalidState(
                "B_AX_WCPU_EN unexpectedly still set before mac_enable_cpu_ax".to_string(),
            ));
        }

        self.transport.write32(rtw8852c_regs::R_AX_UDM1, 0)?;
        self.transport.write32(rtw8852c_regs::R_AX_UDM2, 0)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HALT_H2C_CTRL, 0)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HALT_C2H_CTRL, 0)?;
        self.transport.write32(rtw8852c_regs::R_AX_HALT_H2C, 0)?;
        self.transport.write32(rtw8852c_regs::R_AX_HALT_C2H, 0)?;

        // CRITICAL: Enable WCPU clock BEFORE releasing WCPU reset (`B_AX_WCPU_EN`).
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_CLK_CTRL,
            rtw8852c_regs::B_AX_CPU_CLK_EN,
        )?;

        let mut fw_ctrl = self.transport.read32(rtw8852c_regs::R_AX_WCPU_FW_CTRL)?;
        fw_ctrl &= !(rtw8852c_regs::B_AX_WCPU_FWDL_EN
            | rtw8852c_regs::B_AX_H2C_PATH_RDY
            | rtw8852c_regs::B_AX_FWDL_PATH_RDY
            | rtw8852c_regs::B_AX_WCPU_FWDL_STS_MASK);
        if dlfw {
            fw_ctrl |= rtw8852c_regs::B_AX_WCPU_FWDL_EN;
        }
        self.transport
            .write32(rtw8852c_regs::R_AX_WCPU_FW_CTRL, fw_ctrl)?;

        let mut br = self.transport.read16(rtw8852c_regs::R_AX_BOOT_REASON)?;
        br = (br & !rtw8852c_regs::B_AX_BOOT_REASON_MASK)
            | (boot_reason & rtw8852c_regs::B_AX_BOOT_REASON_MASK);
        self.transport
            .write16(rtw8852c_regs::R_AX_BOOT_REASON, br)?;

        // Release WCPU reset last — ROM now boots with CPU clock active and sets `B_AX_H2C_PATH_RDY`.
        self.write8_set(
            rtw8852c_regs::R_AX_PLATFORM_ENABLE,
            rtw8852c_regs::B_AX_WCPU_EN,
        )?;
        Ok(())
    }

    /// Real BSD-3-Clause `rtw8852c_mac_enable_bb_rf`: releases BB resets, pulses `B_AX_AFC_AFEDIG`,
    /// configures S0/S1 AFE LDOs, enables PHY register cycles, and runs XTAL-SI RF bring-up.
    fn mac_enable_bb_rf_8852c(&self) -> Result<()> {
        let func_en = self.transport.read16(rtw8852c_regs::R_AX_SYS_FUNC_EN)?;
        self.transport.write16(
            rtw8852c_regs::R_AX_SYS_FUNC_EN,
            func_en | rtw8852c_regs::B_AX_FEN_BB_GLB_RSTN | rtw8852c_regs::B_AX_FEN_BBRSTB,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_SYS_ISO_CTRL_EXTEND,
            rtw8852c_regs::B_AX_R_SYM_FEN_WLBBGLB_1 | rtw8852c_regs::B_AX_R_SYM_FEN_WLBBFUN_1,
        )?;

        self.write32_set(
            rtw8852c_regs::R_AX_WLRF_CTRL,
            rtw8852c_regs::B_AX_AFC_AFEDIG,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_WLRF_CTRL,
            rtw8852c_regs::B_AX_AFC_AFEDIG,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_WLRF_CTRL,
            rtw8852c_regs::B_AX_AFC_AFEDIG,
        )?;

        self.write32_mask(
            rtw8852c_regs::R_AX_AFE_OFF_CTRL1,
            rtw8852c_regs::B_AX_S0_LDO_VSEL_F_MASK,
            0x1,
        )?;
        self.write32_mask(
            rtw8852c_regs::R_AX_AFE_OFF_CTRL1,
            rtw8852c_regs::B_AX_S1_LDO_VSEL_F_MASK,
            0x1,
        )?;
        self.write8_set(
            rtw8852c_regs::R_AX_PHYREG_SET,
            rtw8852c_regs::PHYREG_SET_ALL_CYCLE,
        )?;

        self.write_xtal_si(rtw8852c_regs::XTAL_SI_XTAL0, 0x07, 0xFF)?;
        self.write_xtal_si(rtw8852c_regs::XTAL_SI_ANAPAR_WL, 0x6C, 0xFF)?;
        self.write_xtal_si(rtw8852c_regs::XTAL_SI_WL_RFC_S0, 0xC7, 0xFF)?;
        self.write_xtal_si(rtw8852c_regs::XTAL_SI_WL_RFC_S1, 0xC7, 0xFF)?;
        self.write_xtal_si(rtw8852c_regs::XTAL_SI_XTAL3, 0x0D, 0xFF)?;
        Ok(())
    }

    /// Real RTL8852CE PCIe V1 pre-init: quiesce DMA, clear V1 RW pointers, configure HAXI burst
    /// & tag modes, allocate & program V1 rings + BDRAM, reset BDRAM, enable CH12 + HCI DMA.
    fn pci_mac_pre_init_v1(&self) -> Result<()> {
        // 1. Quiesce WPDMA & all TX/RX channels and disable TXHCI_V1 / RXHCI_V1.
        self.write32_set(
            rtw8852c_regs::R_AX_HAXI_DMA_STOP1,
            rtw8852c_regs::B_AX_STOP_WPDMA | rtw8852c_regs::B_AX_TX_STOP1_ALL,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_HAXI_DMA_STOP2,
            rtw8852c_regs::B_AX_TX_STOP2_ALL,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_TXHCI_EN_V1 | rtw8852c_regs::B_AX_RXHCI_EN_V1,
        )?;

        self.poll_reg32(
            rtw8852c_regs::R_AX_HAXI_DMA_BUSY1,
            10,
            "HAXI_DMA_BUSY1",
            |v| (v & rtw8852c_regs::B_AX_DMA_BUSY1_TX_MASK) == 0,
        )?;
        self.poll_reg32(
            rtw8852c_regs::R_AX_HAXI_DMA_BUSY2,
            10,
            "HAXI_DMA_BUSY2",
            |v| (v & rtw8852c_regs::B_AX_TX_STOP2_ALL) == 0,
        )?;
        self.poll_reg32(
            rtw8852c_regs::R_AX_HAXI_DMA_BUSY3,
            10,
            "HAXI_DMA_BUSY3",
            |v| (v & rtw8852c_regs::B_AX_RXDMA_BUSY_MASK) == 0,
        )?;

        // 2. Clear all V1 TXBD & RXBD read/write pointers.
        self.write32_set(
            rtw8852c_regs::R_AX_TXBD_RWPTR_CLR1,
            rtw8852c_regs::B_AX_TXBD_CLR1_ALL,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_TXBD_RWPTR_CLR2_V1,
            rtw8852c_regs::B_AX_TXBD_CLR2_ALL,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_RXBD_RWPTR_CLR_V1,
            rtw8852c_regs::B_AX_RXBD_CLR_ALL,
        )?;

        // 3. Configure RTL8852CE HAXI mode (packet RXBD mode, 256B TX / 128B RX burst, 8 tags,
        //    256ns WD intervals, truncated 8B host addr info).
        self.write32_clr(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_RXBD_MODE_V1 | rtw8852c_regs::B_AX_STOP_AXI_MST,
        )?;
        self.write32_mask(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_HAXI_MAX_TXDMA_MASK,
            rtw8852c_regs::MAC_AX_TX_BURST_V1_256B,
        )?;
        self.write32_mask(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_HAXI_MAX_RXDMA_MASK,
            rtw8852c_regs::MAC_AX_RX_BURST_V1_128B,
        )?;
        self.write32_mask(
            rtw8852c_regs::R_AX_HAXI_EXP_CTRL,
            rtw8852c_regs::B_AX_MAX_TAG_NUM_V1_MASK,
            rtw8852c_regs::MAC_AX_TAG_NUM_8,
        )?;
        self.write32_mask(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_WD_ITVL_IDLE_V1_MASK,
            rtw8852c_regs::MAC_AX_WD_DMA_INTVL_256NS,
        )?;
        self.write32_mask(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_WD_ITVL_ACT_V1_MASK,
            rtw8852c_regs::MAC_AX_WD_DMA_INTVL_256NS,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_TX_ADDRESS_INFO_MODE_SETTING,
            rtw8852c_regs::B_AX_HOST_ADDR_INFO_8B_SEL,
        )?;
        self.write32_clr(
            rtw8852c_regs::R_AX_PKTIN_SETTING,
            rtw8852c_regs::B_AX_WD_ADDR_INFO_LENGTH,
        )?;

        // 4. Allocate & program V1 TXBD/RXBD rings, BDRAM table, and WP high-addr selectors.
        self.allocate_and_program_rings()?;

        // 5. Reset BDRAM and wait for hardware clear.
        self.write32_set(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_RST_BDRAM,
        )?;
        self.poll_reg32(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            20,
            "B_AX_RST_BDRAM",
            |v| (v & rtw8852c_regs::B_AX_RST_BDRAM) == 0,
        )?;

        // 6. Keep all TX data queues stopped during FWDL except CH12, then arm TXHCI/RXHCI V1.
        self.transport.write32(
            rtw8852c_regs::R_AX_HAXI_DMA_STOP1,
            rtw8852c_regs::B_AX_TX_STOP1_ALL & !rtw8852c_regs::B_AX_STOP_CH12,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_TXHCI_EN_V1 | rtw8852c_regs::B_AX_RXHCI_EN_V1,
        )?;
        Ok(())
    }

    /// Submits one packet (FWDL chunk or H2C command, already prefixed with its 16-byte FWCMD
    /// TXWD V1) over the persistent CH12 ring and rings `R_AX_CH12_TXBD_IDX`.
    fn submit_ch12_packet(&self, packet: &[u8]) -> Result<()> {
        if packet.is_empty() || packet.len() > DMA_SLOT_BYTES {
            return Err(PcieRadioError::Dma(format!(
                "invalid CH12 packet size {} (expected 1..={DMA_SLOT_BYTES})",
                packet.len()
            )));
        }

        let mut rings = self
            .rings
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("DMA rings lock poisoned".to_string()))?;
        let ch12 = rings.tx_fw.as_mut().ok_or_else(|| {
            PcieRadioError::Dma("CH12 FWCMD TXBD ring is not allocated".to_string())
        })?;

        // Wait if CH12 ring is full (`next_host == hw_idx`).
        let slot = ch12.host_idx % ch12.ring_len;
        let next_host = (slot + 1) % ch12.ring_len;
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            let idx_reg = self.transport.read32(rtw8852c_regs::R_AX_CH12_TXBD_IDX)?;
            let hw_idx = ((idx_reg >> 16) & 0x0FFF) as u16 % ch12.ring_len;
            if next_host != hw_idx {
                break;
            }
            if Instant::now() >= deadline {
                return Err(PcieRadioError::Dma(format!(
                    "CH12 TXBD ring full (host={}, hw={hw_idx})",
                    ch12.host_idx
                )));
            }
            std::thread::sleep(Duration::from_micros(50));
        }

        let data_offset = (slot as u32) * (DMA_SLOT_BYTES as u32);
        let bd_offset = (slot as u32) * (RTW89_PCI_TXBD_SIZE as u32);
        let slot_addr = ch12
            .data_pool
            .device_addr
            .saturating_add(data_offset as u64);

        self.transport
            .write_dma(ch12.data_pool.handle, data_offset, packet)?;
        let txbd = Rtw89PciTxBd {
            length: packet.len() as u16,
            option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
            dma_addr: slot_addr,
            reserved: 0,
        };
        self.transport
            .write_dma(ch12.bd_ring.handle, bd_offset, &txbd.encode())?;

        ch12.host_idx = next_host;
        self.transport
            .write16(rtw8852c_regs::R_AX_CH12_TXBD_IDX, ch12.host_idx)?;
        Ok(())
    }

    /// Sends a framed H2C command over CH12 with an incrementing rolling `h2c_seq`.
    pub fn send_h2c_cmd(
        &self,
        cat: u8,
        class: u8,
        func: u8,
        rec_ack: bool,
        done_ack: bool,
        payload: &[u8],
    ) -> Result<()> {
        let seq = {
            let mut rings = self
                .rings
                .lock()
                .map_err(|_| PcieRadioError::InvalidState("DMA rings lock poisoned".to_string()))?;
            let current = rings.h2c_seq;
            rings.h2c_seq = rings.h2c_seq.wrapping_add(1);
            current
        };
        let effective_rec_ack = rec_ack || (seq.is_multiple_of(4));
        let pkt = build_h2c_packet(cat, class, func, seq, effective_rec_ack, done_ack, payload);
        self.submit_ch12_packet(&pkt)
    }

    /// Parses and uploads real `rtw89` firmware (MFW container or standalone `rtw89_fw_hdr`,
    /// or synthetic mock blob wrapped into a valid V0 header) over CH12 with real
    /// `R_AX_WCPU_FW_CTRL` handshake polling.
    fn upload_firmware_ch12(&self, fw: &VerifiedPcieFirmware) -> Result<()> {
        let chip_cv = ((self.transport.read32(rtw8852c_regs::R_AX_SYS_CFG1)?
            & rtw8852c_regs::B_AX_CHIP_VER_MASK)
            >> rtw8852c_regs::B_AX_CHIP_VER_SHIFT) as u8;

        let is_mock_source = fw.source_path.to_string_lossy().starts_with("<mock>");
        let synthetic_wrapped: Option<Vec<u8>> = match parse_firmware_image(&fw.data, chip_cv) {
            Ok(_) => None,
            Err(_) if is_mock_source => Some(build_synthetic_fw_subimage_v0(
                (0, 27, 122, 0),
                &[(0x0010_0000, 2, &fw.data)],
            )),
            Err(err) => return Err(err),
        };
        let effective_bytes: &[u8] = synthetic_wrapped.as_deref().unwrap_or(&fw.data);
        let parsed = parse_firmware_image(effective_bytes, chip_cv)?;
        let ax_chip = matches!(self.chipset, PcieChipset::Rtl8852ce);

        // 1. Upstream `__rtw89_fw_download`: reset WCPU (`disable_cpu`) -> enable CPU clock +
        //    arm FWDL + release WCPU reset (`enable_cpu(boot_reason=0, dlfw=true)`) -> poll
        //    `B_AX_H2C_PATH_RDY`, download header + sections, and poll `WCPU_FW_INIT_RDY (7)`.
        let mut last_err: Option<PcieRadioError> = None;
        for attempt in 0..2u8 {
            if attempt > 0 {
                tracing::warn!(
                    attempt = attempt + 1,
                    "retrying RTL8852CE WCPU firmware download after resetting CPU, DLE, and CH12"
                );
                let _ = self.mac_disable_cpu_ax();
                self.mac_dmac_pre_init_8852c()?;
                self.pci_mac_pre_init_v1()?;
            }
            match self.try_upload_firmware_once(fw, &parsed, ax_chip) {
                Ok(()) => {
                    tracing::info!(
                        chip = %self.chipset,
                        fw_ver = ?parsed.header.version,
                        sections = parsed.header.sections.len(),
                        cv = chip_cv,
                        "RTL8852CE WCPU firmware download ready"
                    );
                    return Ok(());
                }
                Err(err) => {
                    let fw_ctrl = self
                        .transport
                        .read32(rtw8852c_regs::R_AX_WCPU_FW_CTRL)
                        .unwrap_or(0);
                    let udm1 = self.transport.read32(rtw8852c_regs::R_AX_UDM1).unwrap_or(0);
                    let udm2 = self.transport.read32(rtw8852c_regs::R_AX_UDM2).unwrap_or(0);
                    let ch12_idx = self
                        .transport
                        .read32(rtw8852c_regs::R_AX_CH12_TXBD_IDX)
                        .unwrap_or(0);
                    tracing::warn!(
                        attempt = attempt + 1,
                        fw_ctrl = format_args!("{fw_ctrl:#010x}"),
                        udm1 = format_args!("{udm1:#010x}"),
                        udm2 = format_args!("{udm2:#010x}"),
                        ch12_idx = format_args!("{ch12_idx:#010x}"),
                        "RTL8852CE FWDL attempt failed: {err}"
                    );
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.expect("at least one FWDL attempt executed"))
    }

    fn try_upload_firmware_once(
        &self,
        fw: &VerifiedPcieFirmware,
        parsed: &crate::rtw89_fw::ParsedRtw89Firmware<'_>,
        ax_chip: bool,
    ) -> Result<()> {
        self.mac_disable_cpu_ax()?;
        self.mac_enable_cpu_ax(0, true)?;

        self.poll_reg32(
            rtw8852c_regs::R_AX_WCPU_FW_CTRL,
            500,
            "B_AX_H2C_PATH_RDY",
            |v| (v & rtw8852c_regs::B_AX_H2C_PATH_RDY) != 0,
        )?;

        // 2. Download tweaked base firmware header via `H2C_FUNC_MAC_FWHDR_DL` on CH12.
        let dl_hdr = parsed.build_download_header(ax_chip);
        debug_assert!(dl_hdr.len() >= RTW89_FW_HDR_V0_SIZE);
        let h2c_hdr_pkt = build_h2c_fwdl_header_packet(&dl_hdr, 0);
        self.submit_ch12_packet(&h2c_hdr_pkt)?;

        // 3. Poll `B_AX_FWDL_PATH_RDY` and clear HALT H2C/C2H controls.
        self.poll_reg32(
            rtw8852c_regs::R_AX_WCPU_FW_CTRL,
            500,
            "B_AX_FWDL_PATH_RDY",
            |v| (v & rtw8852c_regs::B_AX_FWDL_PATH_RDY) != 0,
        )?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HALT_H2C_CTRL, 0)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HALT_C2H_CTRL, 0)?;

        // 4. Stream each firmware section in `part_size` chunks (`RTW89_RX_TYPE_FWDL`).
        let chunk_len = parsed.chunk_size(ax_chip);
        for section in &parsed.header.sections {
            if section.ignore {
                continue;
            }
            let payload = parsed.section_payload(section)?;
            for chunk in payload.chunks(chunk_len) {
                let pkt = build_fwdl_chunk_packet(chunk);
                self.submit_ch12_packet(&pkt)?;
            }
        }

        // 5. Poll `B_AX_WCPU_FWDL_STS_MASK == RTW89_FWDL_WCPU_FW_INIT_RDY (7)`.
        //    Per upstream `rtw89/fw.h`:
        //      0 = INITIAL, 1 = ONGOING, 5 = RSVD0, 6 = WCPU_FWDL_RDY (verified; booting FreeRTOS!)
        //      2 = CHECKSUM_FAIL, 3 = SECURITY_FAIL, 4 = CV_NOT_MATCH (hard rejections)
        //      7 = WCPU_FW_INIT_RDY (FreeRTOS booted and ready for H2C)
        let status_reg = self.poll_reg32(
            rtw8852c_regs::R_AX_WCPU_FW_CTRL,
            2000,
            "WCPU_FW_INIT_RDY",
            |v| {
                let sts = ((v & rtw8852c_regs::B_AX_WCPU_FWDL_STS_MASK)
                    >> rtw8852c_regs::B_AX_WCPU_FWDL_STS_SHIFT) as u8;
                sts == rtw8852c_regs::RTW89_FWDL_WCPU_FW_INIT_RDY
                    || matches!(
                        sts,
                        rtw8852c_regs::RTW89_FWDL_CHECKSUM_FAIL
                            | rtw8852c_regs::RTW89_FWDL_SECURITY_FAIL
                            | rtw8852c_regs::RTW89_FWDL_CV_NOT_MATCH
                    )
            },
        )?;
        let final_sts = ((status_reg & rtw8852c_regs::B_AX_WCPU_FWDL_STS_MASK)
            >> rtw8852c_regs::B_AX_WCPU_FWDL_STS_SHIFT) as u8;
        if final_sts != rtw8852c_regs::RTW89_FWDL_WCPU_FW_INIT_RDY {
            let detail = match final_sts {
                rtw8852c_regs::RTW89_FWDL_CHECKSUM_FAIL => "CHECKSUM_FAIL (2)",
                rtw8852c_regs::RTW89_FWDL_SECURITY_FAIL => "SECURITY_FAIL (3)",
                rtw8852c_regs::RTW89_FWDL_CV_NOT_MATCH => "CV_NOT_MATCH (4)",
                other => {
                    return Err(PcieRadioError::FirmwareInvalid {
                        path: fw.source_path.clone(),
                        reason: format!(
                            "WCPU unexpected FWDL status {other} (R_AX_WCPU_FW_CTRL=0x{status_reg:08X})"
                        ),
                    });
                }
            };
            return Err(PcieRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!(
                    "WCPU rejected firmware image: {detail} (R_AX_WCPU_FW_CTRL=0x{status_reg:08X})"
                ),
            });
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // RTL8852CE MAC / BB / RF Channel Tuning
    // -----------------------------------------------------------------------

    fn set_channel_mac_8852c(&self, ch_cfg: &Rtw8852cChannelConfig) -> Result<()> {
        let rf_mod: u8 = match ch_cfg.bw {
            ChannelBandwidth::Mhz20 => 0,
            ChannelBandwidth::Mhz40 => 1,
            ChannelBandwidth::Mhz80 => 2,
        };
        let txsc: u32 = ((ch_cfg.txsc20 as u32) & 0x0F) | (((ch_cfg.txsc40 as u32) & 0x0F) << 4);

        self.write8_mask(
            rtw8852c_regs::R_AX_WMAC_RFMOD,
            rtw8852c_regs::B_AX_WMAC_RFMOD_MASK,
            rf_mod,
        )?;
        self.transport
            .write32(rtw8852c_regs::R_AX_TX_SUB_CARRIER_VALUE, txsc)?;

        self.write8_clr(
            rtw8852c_regs::R_AX_TXRATE_CHK,
            rtw8852c_regs::B_AX_BAND_MODE
                | rtw8852c_regs::B_AX_CHECK_CCK_EN
                | rtw8852c_regs::B_AX_RTS_LIMIT_IN_OFDM6,
        )?;
        let rate_chk = if ch_cfg.is_2g {
            rtw8852c_regs::B_AX_BAND_MODE
        } else {
            rtw8852c_regs::B_AX_CHECK_CCK_EN | rtw8852c_regs::B_AX_RTS_LIMIT_IN_OFDM6
        };
        self.write8_set(rtw8852c_regs::R_AX_TXRATE_CHK, rate_chk)?;
        Ok(())
    }

    fn set_channel_bb_8852c(&self, ch_cfg: &Rtw8852cChannelConfig) -> Result<()> {
        if !self.has_bb_bar_space(rtw8852c_regs::R_PATH1_BW_SEL_V1) {
            return Ok(());
        }

        // 1. 2.4 GHz SCO Barker/CCK coefficients.
        if ch_cfg.is_2g {
            let idx = (ch_cfg.center_ch.saturating_sub(1) as usize)
                .min(rtw8852c_regs::SCO_BARKER_THRESHOLD_2G.len() - 1);
            self.phy_write32_mask(
                rtw8852c_regs::R_BK_FC0_INV_V1,
                rtw8852c_regs::B_SCO_FC0_INV_MSK_V1,
                rtw8852c_regs::SCO_BARKER_THRESHOLD_2G[idx],
            )?;
            self.phy_write32_mask(
                rtw8852c_regs::R_CCK_FC0_INV_V1,
                rtw8852c_regs::B_SCO_FC0_INV_MSK_V1,
                rtw8852c_regs::SCO_CCK_THRESHOLD_2G[idx],
            )?;
        }

        // 2. Band select & SCO FC0 center frequency.
        let band_sel = u32::from(ch_cfg.is_2g);
        self.phy_write32_mask(
            rtw8852c_regs::R_PATH0_BAND_SEL_V1,
            rtw8852c_regs::B_PATH0_BAND_SEL_MSK_V1,
            band_sel,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_PATH1_BAND_SEL_V1,
            rtw8852c_regs::B_PATH1_BAND_SEL_MSK_V1,
            band_sel,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_2P4G_BAND,
            rtw8852c_regs::B_2P4G_BAND_SEL,
            0,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_FC0_V1,
            rtw8852c_regs::B_FC0_MSK_V1,
            ch_cfg.center_freq_mhz as u32,
        )?;
        let sco =
            ((1u32 << 18) + (ch_cfg.center_freq_mhz as u32 / 2)) / (ch_cfg.center_freq_mhz as u32);
        self.phy_write32_mask(rtw8852c_regs::R_FC0_BW, rtw8852c_regs::B_FC0_BW_INV, sco)?;
        self.phy_write32_mask(
            rtw8852c_regs::R_MAC_PIN_SEL,
            rtw8852c_regs::B_CH_IDX_SEG0,
            ch_cfg.chan_idx as u32,
        )?;

        // 3. Bandwidth & sample delay / path filter settings (`rtw8852c_ctrl_bw`).
        let (fc0_bw, pri_ch, sampl_dly, bw_sel) = match ch_cfg.bw {
            ChannelBandwidth::Mhz20 => (0u32, 0u32, 0x3u32, 0xFu32),
            ChannelBandwidth::Mhz40 => (1u32, ch_cfg.pri_ch_idx as u32, 0x3u32, 0xFu32),
            ChannelBandwidth::Mhz80 => (2u32, ch_cfg.pri_ch_idx as u32, 0x2u32, 0xDu32),
        };
        self.phy_write32_mask(rtw8852c_regs::R_FC0_BW, rtw8852c_regs::B_FC0_BW_SET, fc0_bw)?;
        self.phy_write32_mask(rtw8852c_regs::R_CHBW_MOD, rtw8852c_regs::B_CHBW_MOD_SBW, 0)?;
        self.phy_write32_mask(
            rtw8852c_regs::R_CHBW_MOD,
            rtw8852c_regs::B_CHBW_MOD_PRICH,
            pri_ch,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_PATH0_SAMPL_DLY_T_V1,
            rtw8852c_regs::B_PATH_SAMPL_DLY_T_MSK_V1,
            sampl_dly,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_PATH1_SAMPL_DLY_T_V1,
            rtw8852c_regs::B_PATH_SAMPL_DLY_T_MSK_V1,
            sampl_dly,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_PATH0_BW_SEL_V1,
            rtw8852c_regs::B_PATH_BW_SEL_MSK_V1,
            bw_sel,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_PATH1_BW_SEL_V1,
            rtw8852c_regs::B_PATH_BW_SEL_MSK_V1,
            bw_sel,
        )?;

        // 4. CCK demodulator / RXCCA / PD arbiter gate.
        self.phy_write32_mask(
            rtw8852c_regs::R_UPD_CLK_ADC,
            rtw8852c_regs::B_ENABLE_CCK,
            u32::from(ch_cfg.is_2g),
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_RXCCA_V1,
            rtw8852c_regs::B_RXCCA_DIS_V1,
            u32::from(!ch_cfg.is_2g),
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_PD_ARBITER_OFF,
            rtw8852c_regs::B_PD_ARBITER_OFF,
            u32::from(!ch_cfg.is_2g),
        )?;

        // 5. TX power reset toggle (Path 0 & Path 1) + BB async reset pulse.
        for reg in [rtw8852c_regs::R_P0_TXPW_RSTB, rtw8852c_regs::R_P1_TXPW_RSTB] {
            self.phy_write32_mask(reg, rtw8852c_regs::B_TXPW_RSTB_TSSI_MANON, 0x1)?;
            self.phy_write32_mask(reg, rtw8852c_regs::B_TXPW_RSTB_TSSI_MANON, 0x3)?;
        }
        self.phy_write32_mask(
            rtw8852c_regs::R_RSTB_ASYNC,
            rtw8852c_regs::B_RSTB_ASYNC_ALL,
            0,
        )?;
        self.phy_write32_mask(
            rtw8852c_regs::R_RSTB_ASYNC,
            rtw8852c_regs::B_RSTB_ASYNC_ALL,
            1,
        )?;
        Ok(())
    }

    fn set_channel_rf_8852c(&self, ch_cfg: &Rtw8852cChannelConfig) -> Result<()> {
        if !self.has_bb_bar_space(rtw8852c_regs::R_SWSI_V1) {
            return Ok(());
        }

        let (band0, band1) = if ch_cfg.is_2g {
            (0u32, 0u32)
        } else {
            (1u32, 1u32)
        };
        let rf_bw = match ch_cfg.bw {
            ChannelBandwidth::Mhz20 => 3u32,
            ChannelBandwidth::Mhz40 => 2u32,
            ChannelBandwidth::Mhz80 => 1u32,
        };
        let rxbb_val = match ch_cfg.bw {
            ChannelBandwidth::Mhz20 => 0x1Bu32,
            ChannelBandwidth::Mhz40 => 0x13u32,
            ChannelBandwidth::Mhz80 => 0x0Bu32,
        };
        let cfgch_val: u32 =
            (ch_cfg.center_ch as u32 & 0xFF) | (band0 << 8) | (rf_bw << 10) | (band1 << 16);
        let cfgch_mask: u32 = rtw8852c_regs::RR_CFGCH_CH
            | rtw8852c_regs::RR_CFGCH_BAND0
            | rtw8852c_regs::RR_CFGCH_BW
            | rtw8852c_regs::RR_CFGCH_BAND1;

        for rf_path in 0u8..2u8 {
            self.phy_write_rf_v1(rf_path, rtw8852c_regs::RR_CFGCH, cfgch_mask, cfgch_val)?;
            // RXBB BW LUT update (`_set_rxbb_bw` & `_set_tia_bw`).
            self.phy_write_rf_v1(rf_path, rtw8852c_regs::RR_LUTWE2, 1 << 2, 0x1)?;
            self.phy_write_rf_v1(rf_path, rtw8852c_regs::RR_LUTWA, 0x1F, 0xA)?;
            self.phy_write_rf_v1(rf_path, rtw8852c_regs::RR_LUTWD0, 0x3F, rxbb_val)?;
            self.phy_write_rf_v1(rf_path, rtw8852c_regs::RR_LUTWE2, 1 << 2, 0x0)?;
            self.phy_write_rf_v1(rf_path, rtw8852c_regs::RR_RXBB2, 0x60, 0x2)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // PCIe V1 DMA Ring Allocation & Teardown
    // -----------------------------------------------------------------------

    fn allocate_and_program_rings(&self) -> Result<()> {
        let mut rings = self
            .rings
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("DMA rings lock poisoned".to_string()))?;

        // Free any previously allocated rings first.
        self.free_rings_locked(&mut rings);

        let tx_be = self.alloc_ring_pair(TX_BE_RING_LEN, RTW89_PCI_TXBD_SIZE)?;
        let tx_mgmt = self.alloc_ring_pair(TX_MGMT_RING_LEN, RTW89_PCI_TXBD_SIZE)?;
        let tx_fw = self.alloc_ring_pair(TX_FW_RING_LEN, RTW89_PCI_TXBD_SIZE)?;
        let rx = self.alloc_ring_pair(RX_RING_LEN, RTW89_PCI_RXBD_SIZE)?;

        // Populate 8-byte RXBD descriptors pointing each entry to its 4 KiB slot in `rx.data_pool`.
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

        // Program RTL8852CE V1 PCIe BAR DMA ring registers (`NUM` 16-bit, `BDRAM`, `DESA_L/H_V1`, `IDX`).
        self.program_tx_ring_v1(
            rtw8852c_regs::R_AX_ACH0_TXBD_DESA_L_V1,
            rtw8852c_regs::R_AX_ACH0_TXBD_DESA_H_V1,
            rtw8852c_regs::R_AX_ACH0_TXBD_NUM,
            rtw8852c_regs::R_AX_ACH0_TXBD_IDX,
            rtw8852c_regs::R_AX_ACH0_BDRAM_CTRL_V1,
            rtw8852c_regs::encode_bdram(0, 5, 2),
            tx_be.bd_ring.device_addr,
            tx_be.ring_len,
        )?;
        self.program_tx_ring_v1(
            rtw8852c_regs::R_AX_CH8_TXBD_DESA_L_V1,
            rtw8852c_regs::R_AX_CH8_TXBD_DESA_H_V1,
            rtw8852c_regs::R_AX_CH8_TXBD_NUM,
            rtw8852c_regs::R_AX_CH8_TXBD_IDX,
            rtw8852c_regs::R_AX_CH8_BDRAM_CTRL_V1,
            rtw8852c_regs::encode_bdram(40, 5, 1),
            tx_mgmt.bd_ring.device_addr,
            tx_mgmt.ring_len,
        )?;
        self.program_tx_ring_v1(
            rtw8852c_regs::R_AX_CH12_TXBD_DESA_L_V1,
            rtw8852c_regs::R_AX_CH12_TXBD_DESA_H_V1,
            rtw8852c_regs::R_AX_CH12_TXBD_NUM,
            rtw8852c_regs::R_AX_CH12_TXBD_IDX,
            rtw8852c_regs::R_AX_CH12_BDRAM_CTRL_V1,
            rtw8852c_regs::encode_bdram(60, 4, 1),
            tx_fw.bd_ring.device_addr,
            tx_fw.ring_len,
        )?;
        self.program_rx_ring_v1(
            rtw8852c_regs::R_AX_RXQ_RXBD_DESA_L_V1,
            rtw8852c_regs::R_AX_RXQ_RXBD_DESA_H_V1,
            rtw8852c_regs::R_AX_RXQ_RXBD_NUM_V1,
            rtw8852c_regs::R_AX_RXQ_RXBD_IDX_V1,
            rx.bd_ring.device_addr,
            rx.ring_len,
        )?;

        // Initialize 16-entry WP high-address selector map (`rtw89_pci_init_wp_16sel`).
        for i in (0u32..16u32).step_by(4) {
            let val = i | ((i + 1) << 8) | ((i + 2) << 16) | ((i + 3) << 24);
            self.transport
                .write32(rtw8852c_regs::R_AX_WP_ADDR_H_SEL0_3 + i, val)?;
        }

        rings.tx_be = Some(tx_be);
        rings.tx_mgmt = Some(tx_mgmt);
        rings.tx_fw = Some(tx_fw);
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

    #[allow(clippy::too_many_arguments)]
    fn program_tx_ring_v1(
        &self,
        desa_l: u32,
        desa_h: u32,
        num_reg: u32,
        idx_reg: u32,
        bdram_reg: u32,
        bdram_val: u32,
        device_addr: u64,
        ring_len: u16,
    ) -> Result<()> {
        let lo = (device_addr & 0xFFFF_FFFF) as u32;
        let hi = (device_addr >> 32) as u32;
        self.transport.write16(num_reg, ring_len)?;
        self.transport.write32(bdram_reg, bdram_val)?;
        self.transport.write32(desa_l, lo)?;
        self.transport.write32(desa_h, hi)?;
        self.transport.write32(idx_reg, 0)?;
        Ok(())
    }

    fn program_rx_ring_v1(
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
        self.transport.write16(num_reg, ring_len)?;
        self.transport.write32(desa_l, lo)?;
        self.transport.write32(desa_h, hi)?;
        self.transport.write32(idx_reg, 0)?;
        Ok(())
    }

    fn free_rings_locked(&self, rings: &mut PcieRings) {
        for pair in [
            rings.tx_be.take(),
            rings.tx_mgmt.take(),
            rings.tx_fw.take(),
            rings.rx.take(),
        ]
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

        // 1. Mask all RTL8852CE V1 PCIe/HAXI host interrupts and clear RX filter.
        let _ = self
            .transport
            .write32(rtw8852c_regs::R_AX_PCIE_HIMR00_V1, 0);
        let _ = self.transport.write32(rtw8852c_regs::R_AX_HAXI_HIMR00, 0);
        let _ = self.transport.write32(rtw8852c_regs::R_AX_HAXI_HIMR10, 0);
        let _ = self.transport.write32(rtw8852c_regs::R_AX_HIMR0, 0);
        let _ = self.transport.write32(rtw8852c_regs::R_AX_RX_FLTR_OPT, 0);

        // 2. Stop all V1 PCIe TX/RX DMA channels and assert B_AX_STOP_AXI_MST (clearing TXHCI/RXHCI).
        let _ = self.transport.write32(
            rtw8852c_regs::R_AX_HAXI_DMA_STOP1,
            rtw8852c_regs::B_AX_DMA_STOP1_ALL,
        );
        let _ = self.transport.write32(
            rtw8852c_regs::R_AX_HAXI_DMA_STOP2,
            rtw8852c_regs::B_AX_TX_STOP2_ALL,
        );
        let _ = self.transport.write32(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_STOP_AXI_MST,
        );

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

        // 1. Power on RTL8852CE AON/XTAL/DMAC/CMAC subsystems (`rtw8852c_pwr_on_func`).
        self.pwr_on_8852c()?;

        // 2. Enable HCI TX/RX DMA (`R_AX_HCI_FUNC_EN_V1 = 0x7880`) and run `mac_dmac_pre_init`
        //    (DMAC + `H_AXIDMA` + DLE `RTW89_QTA_DLFW` + V1 HFC CH12 flow control).
        self.mac_ctrl_hci_dma_trx(true)?;
        self.mac_dmac_pre_init_8852c()?;

        // 3. Quiesce DMA, allocate & program V1 64-bit rings, reset BDRAM, arm CH12 + HCI DMA.
        self.pci_mac_pre_init_v1()?;

        // 4. Disable/enable WCPU with `B_AX_CPU_CLK_EN` + `R_AX_WCPU_FW_CTRL` + `B_AX_WCPU_EN`,
        //    parse MFW/V0 firmware container, and upload header + sections via CH12 with WCPU poll.
        self.upload_firmware_ch12(fw)?;

        // 5. Post-FWDL bring-up (`rtw8852c_mac_enable_bb_rf` + DLE `RTW89_QTA_SCC` + full HFC +
        //    full DMAC/CMAC clocks + unstop all PCIe TX queues + AWDL RX filter & CAM).
        self.mac_enable_bb_rf_8852c()?;
        self.write32_set(
            rtw8852c_regs::R_AX_DMAC_FUNC_EN,
            rtw8852c_regs::DMAC_FUNC_EN_8852C,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_DMAC_CLK_EN,
            rtw8852c_regs::DMAC_CLK_EN_8852C,
        )?;
        self.mac_dle_init_8852c(false)?;
        self.mac_hfc_init_8852c(true, true)?;
        self.write32_set(
            rtw8852c_regs::R_AX_CMAC_FUNC_EN,
            rtw8852c_regs::CMAC_FUNC_EN_8852C,
        )?;
        self.write32_set(rtw8852c_regs::R_AX_CK_EN, rtw8852c_regs::CMAC_CLK_EN_ALL)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HAXI_DMA_STOP1, 0)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HAXI_DMA_STOP2, 0)?;

        self.transport.write32(
            rtw8852c_regs::R_AX_RX_FLTR_OPT,
            rtw8852c_regs::RX_FLTR_AWDL_MONITOR,
        )?;
        self.transport.write32(
            rtw8852c_regs::R_AX_CTRL_FLTR,
            rtw8852c_regs::RX_FLTR_FRAME_TO_HOST,
        )?;
        self.transport.write32(
            rtw8852c_regs::R_AX_MGNT_FLTR,
            rtw8852c_regs::RX_FLTR_FRAME_TO_HOST,
        )?;
        self.transport.write32(
            rtw8852c_regs::R_AX_DATA_FLTR,
            rtw8852c_regs::RX_FLTR_FRAME_TO_HOST,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_ADDR_CAM_CTRL,
            rtw8852c_regs::B_AX_ADDR_CAM_EN,
        )?;

        // 5. Register default MACID 0 role & Address/BSSID CAM with WCPU via H2C.
        let role_payload = build_h2c_role_maintain_payload(0, 0, 0, 1, 0, 0);
        self.send_h2c_cmd(
            H2C_CAT_MAC,
            H2C_CL_MAC_MEDIA_RPT,
            H2C_FUNC_MAC_FWROLE_MAINTAIN,
            false,
            true,
            &role_payload,
        )?;
        let initial_mac = self
            .mac_address
            .lock()
            .map(|g| *g)
            .unwrap_or([0x02, 0x00, 0x88, 0x52, 0xCE, 0x01]);
        let cam_payload = build_h2c_addr_cam_v0_payload(initial_mac, AWDL_BSSID, 0, 0, true);
        self.send_h2c_cmd(
            H2C_CAT_MAC,
            H2C_CL_MAC_ADDR_CAM_UPDATE,
            H2C_FUNC_MAC_ADDR_CAM_UPD,
            false,
            true,
            &cam_payload,
        )?;

        self.initialized.store(true, Ordering::Release);

        // 6. Program initial AWDL rendezvous channel (149 @ 80 MHz).
        let ch = self.channel.load(Ordering::Acquire);
        let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        self.set_channel(ch, bw)?;
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        validate_channel_bandwidth(channel, bw)?;
        let ch_cfg = compute_8852c_channel_config(channel, bw)?;
        self.set_channel_mac_8852c(&ch_cfg)?;
        self.set_channel_bb_8852c(&ch_cfg)?;
        self.set_channel_rf_8852c(&ch_cfg)?;

        self.channel.store(channel, Ordering::Release);
        self.bandwidth.store(bw.to_wire_byte(), Ordering::Release);
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        validate_unicast_mac(mac).map_err(|_| PcieRadioError::InvalidMacAddress)?;
        if self.initialized.load(Ordering::Acquire) {
            let cam_payload = build_h2c_addr_cam_v0_payload(mac, AWDL_BSSID, 0, 0, true);
            self.send_h2c_cmd(
                H2C_CAT_MAC,
                H2C_CL_MAC_ADDR_CAM_UPDATE,
                H2C_FUNC_MAC_ADDR_CAM_UPD,
                false,
                true,
                &cam_payload,
            )?;
        }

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
        if self.initialized.load(Ordering::Acquire) {
            let entry_idx = config.tid & 0x0F;
            let ba_payload = build_h2c_ba_cam_payload(&config, 0, entry_idx, 0);
            self.send_h2c_cmd(
                H2C_CAT_MAC,
                H2C_CL_BA_CAM,
                H2C_FUNC_MAC_BA_CAM,
                false,
                true,
                &ba_payload,
            )?;
        }
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        if !self.initialized.load(Ordering::Acquire) {
            return Err(PcieRadioError::InvalidState(
                "PCIe driver must initialize and load firmware before start()".to_string(),
            ));
        }
        self.write32_set(
            rtw8852c_regs::R_AX_CMAC_FUNC_EN,
            rtw8852c_regs::CMAC_FUNC_EN_8852C,
        )?;
        self.transport.write32(
            rtw8852c_regs::R_AX_RX_FLTR_OPT,
            rtw8852c_regs::RX_FLTR_AWDL_MONITOR,
        )?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HAXI_DMA_STOP1, 0)?;
        self.transport
            .write32(rtw8852c_regs::R_AX_HAXI_DMA_STOP2, 0)?;
        self.write32_clr(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_STOP_AXI_MST,
        )?;
        self.write32_set(
            rtw8852c_regs::R_AX_HAXI_INIT_CFG1,
            rtw8852c_regs::B_AX_TXHCI_EN_V1 | rtw8852c_regs::B_AX_RXHCI_EN_V1,
        )?;

        // Enable RTL8852CE V1 PCIe & HAXI interrupts (`rtw89_pci_enable_intr_v1`).
        self.transport.write32(
            rtw8852c_regs::R_AX_PCIE_HIMR00_V1,
            rtw8852c_regs::B_AX_HCI_AXIDMA_INT_EN
                | rtw8852c_regs::B_AX_HS1ISR_IND_INT_EN
                | rtw8852c_regs::B_AX_HS0ISR_IND_INT_EN,
        )?;
        self.transport.write32(
            rtw8852c_regs::R_AX_HAXI_HIMR00,
            rtw8852c_regs::B_AX_RXDMA_INT_EN
                | rtw8852c_regs::B_AX_RPQDMA_INT_EN
                | rtw8852c_regs::B_AX_RDU_INT_EN
                | rtw8852c_regs::B_AX_RPQBD_FULL_INT_EN,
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

            // Filter out C2H (10), PPDU_STAT (1), TX_REPORT (6), etc.; emit only clean Wi-Fi frames.
            if desc.rpkttype == RTW89_RX_TYPE_WIFI
                && !desc.crc32_err
                && !desc.icv_err
                && rxd_len > 0
            {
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
            } else if desc.rpkttype == rtw89_h2c::RTW89_RX_TYPE_C2H {
                tracing::trace!(len = rxd_len, "filtered C2H firmware event packet on RXQ");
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
                rtw8852c_regs::R_AX_CH8_TXBD_IDX,
            )
        } else {
            (
                rings.tx_be.as_mut().ok_or_else(|| {
                    PcieRadioError::Dma("BE TXBD ring is not allocated".to_string())
                })?,
                rtw8852c_regs::R_AX_ACH0_TXBD_IDX,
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

        // 2. Write 8-byte `rtw89_pci_tx_bd_32` (`MAC_AX_BD_TRUNC`) pointing to that DMA slot.
        let txbd = Rtw89PciTxBd {
            length: encoded.len() as u16,
            option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
            dma_addr: slot_device_addr,
            reserved: 0,
        };
        self.transport
            .write_dma(ring.bd_ring.handle, bd_offset, &txbd.encode())?;

        // 3. Advance host index and ring the RTL8852CE PCIe TX doorbell register (16-bit write).
        ring.host_idx = (slot + 1) % ring.ring_len;
        self.transport.write16(doorbell_reg, ring.host_idx)?;
        Ok(())
    }

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        if !self.running.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }

        let idx_reg = self.transport.read32(rtw8852c_regs::R_AX_RXQ_RXBD_IDX_V1)?;
        let hw_idx = ((idx_reg >> 16) & 0x0FFF) as u16;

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
            // Update lower 16-bit host index only, preserving hardware-owned upper 16 bits.
            self.transport
                .write16(rtw8852c_regs::R_AX_RXQ_RXBD_IDX_V1, rx_ring.host_idx)?;
        }

        Ok(all_frames)
    }
}

/// Resolved RTL8852CE channel/center-frequency/subcarrier parameters for MAC, BB, and RF tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw8852cChannelConfig {
    /// Primary 20 MHz IEEE 802.11 channel number.
    pub primary_ch: u16,
    /// Center channel number for the configured bandwidth.
    pub center_ch: u16,
    /// Center frequency in MHz (e.g., `2437` for ch 6, `5210` for ch 44@80MHz, `5775` for ch 149@80MHz).
    pub center_freq_mhz: u16,
    /// Channel bandwidth.
    pub bw: ChannelBandwidth,
    /// `true` for 2.4 GHz, `false` for 5 GHz.
    pub is_2g: bool,
    /// Primary 20 MHz subchannel position inside 40/80 MHz (`pri_ch_idx`, 0..=3).
    pub pri_ch_idx: u8,
    /// MAC `R_AX_TX_SUB_CARRIER_VALUE` 20 MHz sub-carrier code.
    pub txsc20: u8,
    /// MAC `R_AX_TX_SUB_CARRIER_VALUE` 40 MHz sub-carrier code.
    pub txsc40: u8,
    /// Encoded segment-0 channel index (`R_MAC_PIN_SEL` `B_CH_IDX_SEG0`).
    pub chan_idx: u8,
}

/// Computes the exact RTL8852CE center channel, center frequency (MHz), primary sub-channel
/// index, and MAC TXSC values for `(channel, bw)` (including AWDL channels 6, 44, 149).
pub fn compute_8852c_channel_config(
    channel: u16,
    bw: ChannelBandwidth,
) -> Result<Rtw8852cChannelConfig> {
    validate_channel_bandwidth(channel, bw)?;
    let is_2g = channel <= 14;

    let (center_ch, pri_ch_idx, txsc20, txsc40) = if is_2g {
        match bw {
            ChannelBandwidth::Mhz20 => (channel, 0, 0, 0),
            ChannelBandwidth::Mhz40 => {
                // Primary lower (ch <= 7) -> center = ch + 2, else primary upper -> center = ch - 2.
                if channel <= 7 {
                    (channel + 2, 1, 2, 0)
                } else {
                    (channel - 2, 0, 1, 0)
                }
            }
            ChannelBandwidth::Mhz80 => {
                return Err(PcieRadioError::InvalidChannel {
                    channel,
                    bandwidth: bw,
                });
            }
        }
    } else {
        match bw {
            ChannelBandwidth::Mhz20 => (channel, 0, 0, 0),
            ChannelBandwidth::Mhz40 => {
                let block_base = if channel <= 64 {
                    36 + ((channel - 36) / 8) * 8
                } else if channel <= 144 {
                    100 + ((channel - 100) / 8) * 8
                } else {
                    149 + ((channel - 149) / 8) * 8
                };
                let center = block_base + 2;
                let is_lower = channel < center;
                (
                    center,
                    if is_lower { 1 } else { 0 },
                    if is_lower { 2 } else { 1 },
                    0,
                )
            }
            ChannelBandwidth::Mhz80 => {
                let (center, pos) = match channel {
                    36..=48 => (42, ((channel - 36) / 4) as u8),
                    52..=64 => (58, ((channel - 52) / 4) as u8),
                    100..=112 => (106, ((channel - 100) / 4) as u8),
                    116..=128 => (122, ((channel - 116) / 4) as u8),
                    132..=144 => (138, ((channel - 132) / 4) as u8),
                    149..=161 => (155, ((channel - 149) / 4) as u8),
                    _ => {
                        return Err(PcieRadioError::InvalidChannel {
                            channel,
                            bandwidth: bw,
                        });
                    }
                };
                // rtw89 primary subchannel encoding for 80 MHz: pos 0..3 -> pri_ch_idx 3,1,0,2
                let (pri, sc20, sc40) = match pos {
                    0 => (3, 4, 10),
                    1 => (1, 2, 10),
                    2 => (0, 1, 9),
                    _ => (2, 3, 9),
                };
                (center, pri, sc20, sc40)
            }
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

    let chan_idx = if is_2g {
        channel as u8
    } else {
        (channel as u8).saturating_add(16)
    };

    Ok(Rtw8852cChannelConfig {
        primary_ch: channel,
        center_ch,
        center_freq_mhz,
        bw,
        is_2g,
        pri_ch_idx,
        txsc20,
        txsc40,
        chan_idx,
    })
}

/// Simulates hardware DMA delivery of an incoming 802.11 frame into the active PCIe V1 RXBD ring
/// of a [`MockRegProxyTransport`] (following `R_AX_RXQ_RXBD_DESA_L_V1/H_V1` -> `Rtw89PciRxBd` ->
/// physical RX slot address, advancing `hw_idx`, and signaling `B_AX_RX_DONE_INT`).
pub fn inject_mock_rx_frame(
    mock: &MockRegProxyTransport,
    meta: &FrameMeta,
    payload: &[u8],
    append_fcs: bool,
) -> Result<()> {
    let rx_packet =
        Rtw89PcieDriver::<MockRegProxyTransport>::build_rx_packet(meta, payload, append_fcs);
    inject_mock_raw_rx_packet(mock, &rx_packet, meta.timestamp_us)
}

/// Injects a raw RXD-prefixed DMA packet (Wi-Fi frame or C2H/PPDU packet) directly into the
/// programmed RTL8852CE V1 RXBD ring of a [`MockRegProxyTransport`].
pub fn inject_mock_raw_rx_packet(
    mock: &MockRegProxyTransport,
    rx_packet: &[u8],
    timestamp_us: u64,
) -> Result<()> {
    let desa_lo = mock.peek_reg32(rtw8852c_regs::R_AX_RXQ_RXBD_DESA_L_V1) as u64;
    let desa_hi = mock.peek_reg32(rtw8852c_regs::R_AX_RXQ_RXBD_DESA_H_V1) as u64;
    let ring_base = desa_lo | (desa_hi << 32);
    let ring_len = mock.peek_reg16(rtw8852c_regs::R_AX_RXQ_RXBD_NUM_V1);
    if ring_base == 0 || ring_len == 0 {
        return Err(PcieRadioError::Dma(
            "mock RXBD ring is not programmed".to_string(),
        ));
    }

    let idx_reg = mock.peek_reg32(rtw8852c_regs::R_AX_RXQ_RXBD_IDX_V1);
    let host_idx = (idx_reg & 0x0FFF) as u16;
    let hw_idx = ((idx_reg >> 16) & 0x0FFF) as u16;
    let next_hw = (hw_idx + 1) % ring_len;
    if next_hw == host_idx {
        return Err(PcieRadioError::Dma("mock RXBD ring is full".to_string()));
    }

    let bd_addr = ring_base.saturating_add((hw_idx as u64) * (RTW89_PCI_RXBD_SIZE as u64));
    let bd_bytes = mock
        .read_dma_phys(bd_addr, RTW89_PCI_RXBD_SIZE)
        .ok_or_else(|| PcieRadioError::Dma("failed to read RXBD from mock DMA".to_string()))?;
    let rxbd = Rtw89PciRxBd::decode(&bd_bytes)?;

    if rx_packet.len() > rxbd.buf_size as usize {
        return Err(PcieRadioError::Dma(format!(
            "RX packet {} exceeds RXBD slot size {}",
            rx_packet.len(),
            rxbd.buf_size
        )));
    }

    let mut slot_img = vec![0u8; DMA_SLOT_BYTES];
    slot_img[..rx_packet.len()].copy_from_slice(rx_packet);
    if !mock.write_dma_phys(rxbd.dma_addr, &slot_img) {
        return Err(PcieRadioError::Dma(
            "failed to write RX frame to RXBD target DMA address".to_string(),
        ));
    }

    let new_idx = ((next_hw as u32) << 16) | (host_idx as u32);
    mock.poke_reg32(rtw8852c_regs::R_AX_RXQ_RXBD_IDX_V1, new_idx);
    mock.signal_irq(rtw8852c_regs::B_AX_RXDMA_INT_EN, timestamp_us);
    Ok(())
}

/// Reads back a transmitted TXBD entry and its referenced DMA frame bytes from a
/// [`MockRegProxyTransport`] by following the programmed RTL8852CE V1 PCIe ring registers.
pub fn read_mock_tx_slot(
    mock: &MockRegProxyTransport,
    mgmt_queue: bool,
    bd_index: u16,
) -> Result<(Rtw89PciTxBd, Vec<u8>)> {
    let (desa_l, desa_h, num_reg) = if mgmt_queue {
        (
            rtw8852c_regs::R_AX_CH8_TXBD_DESA_L_V1,
            rtw8852c_regs::R_AX_CH8_TXBD_DESA_H_V1,
            rtw8852c_regs::R_AX_CH8_TXBD_NUM,
        )
    } else {
        (
            rtw8852c_regs::R_AX_ACH0_TXBD_DESA_L_V1,
            rtw8852c_regs::R_AX_ACH0_TXBD_DESA_H_V1,
            rtw8852c_regs::R_AX_ACH0_TXBD_NUM,
        )
    };
    read_mock_tx_ring_slot(mock, desa_l, desa_h, num_reg, bd_index)
}

/// Reads back a transmitted CH12 (FWDL / H2C) TXBD entry and its referenced DMA bytes
/// from a [`MockRegProxyTransport`].
pub fn read_mock_ch12_slot(
    mock: &MockRegProxyTransport,
    bd_index: u16,
) -> Result<(Rtw89PciTxBd, Vec<u8>)> {
    read_mock_tx_ring_slot(
        mock,
        rtw8852c_regs::R_AX_CH12_TXBD_DESA_L_V1,
        rtw8852c_regs::R_AX_CH12_TXBD_DESA_H_V1,
        rtw8852c_regs::R_AX_CH12_TXBD_NUM,
        bd_index,
    )
}

fn read_mock_tx_ring_slot(
    mock: &MockRegProxyTransport,
    desa_l: u32,
    desa_h: u32,
    num_reg: u32,
    bd_index: u16,
) -> Result<(Rtw89PciTxBd, Vec<u8>)> {
    let ring_base = (mock.peek_reg32(desa_l) as u64) | ((mock.peek_reg32(desa_h) as u64) << 32);
    let ring_len = mock.peek_reg16(num_reg);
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
pub use justdrop_radio_proto::rtw89_desc::tx_desc_checksum as rtw_tx_desc_checksum;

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
