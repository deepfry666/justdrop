//! Clean BSD-3-Clause register and descriptor driver for Realtek RTL8912AU / RTL8922AU (`rtw89`).
//!
//! Register offsets and 48-byte TXWD / 32-byte long RXD bit-field layouts follow Realtek's
//! `rtw89` conventions under the **BSD-3-Clause** license option (see `NOTICE.md`).

use crate::device::UsbChipset;
use crate::driver::{
    ChipInfo, UsbRadioDriver, all_dual_band_channels, rtw_tx_desc_checksum, strip_fcs_if_present,
    validate_channel_bandwidth,
};
use crate::error::{Result, UsbRadioError};
use crate::firmware::VerifiedFirmware;
use crate::usb::UsbTransport;
use justdrop_radio_proto::{
    BackendKind, Band, BlockAckConfig, BlockAckDirection, ChannelBandwidth, DEFAULT_RING_CAPACITY,
    FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN, RadioCapabilities, RadioFrame,
    validate_unicast_mac,
};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};

/// Fixed size of an `rtw89` USB TX descriptor (24-byte TXWD body + 24-byte TXWD info = 48 bytes).
pub const RTW89_TX_DESC_SIZE: usize = 48;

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

/// `rtw89` AX/BE-MAC hardware register addresses (RTL8922A / RTL8912AU family).
pub mod regs {
    /// System function enable register (`R_AX_SYS_FUNC_EN`).
    pub const R_AX_SYS_FUNC_EN: u16 = 0x0002;
    /// Power management control (`R_AX_PMC_DBG_CTRL2`).
    pub const R_AX_PMC_CTRL: u16 = 0x0008;
    /// Firmware download control & CPU status (`R_AX_WCPU_FW_CTRL`).
    pub const R_AX_WCPU_FW_CTRL: u16 = 0x01E0;
    /// CMAC function enable (`R_AX_CMAC_FUNC_EN`).
    pub const R_AX_CMAC_FUNC_EN: u16 = 0xC000;
    /// Operating channel & bandwidth configuration (`R_AX_CH_INFO`).
    pub const R_AX_CH_INFO: u16 = 0xC120;
    /// Station MAC address low 32 bits (`R_AX_A1_L1`).
    pub const R_AX_A1_L1: u16 = 0xC610;
    /// Station MAC address high 16 bits (`R_AX_A1_H1`).
    pub const R_AX_A1_H1: u16 = 0xC614;
    /// BSSID low 32 bits (`R_AX_BSSID_L1`).
    pub const R_AX_BSSID_L1: u16 = 0xC618;
    /// BSSID high 16 bits (`R_AX_BSSID_H1`).
    pub const R_AX_BSSID_H1: u16 = 0xC61C;
    /// RX filter option register (`R_AX_RX_FLTR_OPT`).
    pub const R_AX_RX_FLTR_OPT: u16 = 0xC820;
    /// Block Ack CAM control register (`R_AX_BA_CAM_CTRL`).
    pub const R_AX_BA_CAM_CTRL: u16 = 0xCA10;
    /// Block Ack CAM parameter register (`R_AX_BA_CAM_PARAM`).
    pub const R_AX_BA_CAM_PARAM: u16 = 0xCA14;

    /// `R_AX_WCPU_FW_CTRL` ready mask after firmware download.
    pub const WCPU_FW_READY: u32 = 0x0000_00F7;
    /// `R_AX_CMAC_FUNC_EN` all MAC TX/RX/PHY blocks enabled.
    pub const CMAC_ENABLE_ALL: u32 = 0x0000_FFFF;
    /// `R_AX_RX_FLTR_OPT` monitor/AWDL capture flags.
    pub const RX_FLTR_AWDL_MONITOR: u32 = 0x0007_FFFF;
}

/// `rtw89` TX DMA channel / queue identifiers (`ch_dma`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Rtw89ChDma {
    /// Best-effort data channel.
    Ch0Be = 0,
    /// Video data channel.
    Ch2Vi = 2,
    /// Voice data channel.
    Ch3Vo = 3,
    /// Management / AWDL Action channel.
    Ch8Mgmt = 8,
    /// Firmware download / H2C channel.
    Ch12Fw = 12,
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
    /// `true` when the 24-byte TXWD info extension is present (always `true` for 48-byte desc).
    pub wdinfo_en: bool,
    /// DMA channel (`ch_dma`).
    pub ch_dma: u8,
    /// Enable A-MPDU aggregation (`agg_en`).
    pub agg_en: bool,
    /// Disable hardware rate fallback (`disdatafb`).
    pub disdatafb: bool,
    /// Force explicit `data_rate` (`use_rate`).
    pub use_rate: bool,
    /// 9-bit `rtw89` hardware rate code (supports Legacy/HT/VHT/HE).
    pub data_rate: u16,
    /// Channel bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub data_bw: u8,
    /// Guard interval / LTF mode (`0` = normal, `1` = SGI / 0.8us HE).
    pub gi_ltf: u8,
    /// Suppress MAC ACK wait.
    pub no_ack: bool,
    /// 12-bit software sequence number.
    pub sw_seq: u16,
    /// 16-bit XOR checksum over the TXWD body halfwords.
    pub checksum: u16,
}

impl Rtw89TxDesc {
    /// Builds an [`Rtw89TxDesc`] from RAL [`FrameMeta`] and raw 802.11 `payload`.
    pub fn from_frame_meta(meta: &FrameMeta, payload: &[u8]) -> Result<Self> {
        if payload.is_empty()
            || payload.len() > MAX_FRAME_PAYLOAD_LEN
            || payload.len() > u16::MAX as usize
        {
            return Err(UsbRadioError::Descriptor(format!(
                "invalid rtw89 TX payload length: {}",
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

    /// Serializes this descriptor into its 48-byte little-endian wire layout with computed XOR checksum.
    pub fn encode(&self) -> [u8; RTW89_TX_DESC_SIZE] {
        let mut words = [0u32; 12];

        // TXWD Body (Words 0..6, 24 bytes)
        // Word 0: txpktsize[15:0], wp_offset[23:16], qsel[29:24], wdinfo_en[31]
        words[0] = (self.txpktsize as u32)
            | ((self.wp_offset as u32) << 16)
            | (((self.qsel as u32) & 0x3F) << 24)
            | ((self.wdinfo_en as u32) << 31);

        // Word 1: ch_dma[3:0]
        words[1] = (self.ch_dma as u32) & 0x0F;

        // Word 2: agg_en[0], disdatafb[23]
        words[2] = (self.agg_en as u32) | ((self.disdatafb as u32) << 23);

        // Word 3: data_rate[8:0], data_bw[17:16], gi_ltf[20:18], use_rate[30]
        words[3] = ((self.data_rate as u32) & 0x01FF)
            | (((self.data_bw as u32) & 0x03) << 16)
            | (((self.gi_ltf as u32) & 0x07) << 18)
            | ((self.use_rate as u32) << 30);

        // Word 4: sw_seq[11:0], no_ack[12]
        words[4] = ((self.sw_seq as u32) & 0x0FFF) | ((self.no_ack as u32) << 12);

        // TXWD Info extension (Words 6..12, 24 bytes): mirror rate & agg fields for AX hardware.
        words[6] = ((self.data_rate as u32) & 0x01FF) | ((self.use_rate as u32) << 30);
        words[7] = (((self.data_bw as u32) & 0x03) << 16) | (((self.gi_ltf as u32) & 0x07) << 18);
        words[8] = (self.agg_en as u32) | ((self.no_ack as u32) << 12);

        let mut buf = [0u8; RTW89_TX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }

        // Word 5 low 16 bits holds the 16-bit XOR checksum over the 24-byte TXWD body.
        let csum = rtw_tx_desc_checksum(&buf[..24]);
        buf[20..22].copy_from_slice(&csum.to_le_bytes());
        buf
    }

    /// Decodes a 48-byte little-endian `rtw89` TXWD descriptor and verifies its checksum.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < RTW89_TX_DESC_SIZE {
            return Err(UsbRadioError::Descriptor(format!(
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
            return Err(UsbRadioError::Descriptor(format!(
                "rtw89 TX descriptor checksum mismatch: expected 0x{expected_csum:04x}, got 0x{checksum:04x}"
            )));
        }

        let wp_offset = ((words[0] >> 16) & 0xFF) as u8;
        if (wp_offset as usize) < RTW89_TX_DESC_SIZE {
            return Err(UsbRadioError::Descriptor(format!(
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
    /// Padding shift bytes between `drv_info` and 802.11 payload (0..=3).
    pub shift: u8,
    /// Driver info length in 8-byte units.
    pub drv_info_size: u8,
    /// Packet type (`0` = Wi-Fi frame, non-zero = C2H / PPDU status).
    pub rpkttype: u8,
    /// `true` for 32-byte long RXD (always `true` here).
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

        // Word 0: rxd_len[13:0], shift[15:14], drv_info_size[18:16], rpkttype[27:24], long_rxd[31]
        words[0] = ((self.rxd_len as u32) & 0x3FFF)
            | (((self.shift as u32) & 0x03) << 14)
            | (((self.drv_info_size as u32) & 0x07) << 16)
            | (((self.rpkttype as u32) & 0x0F) << 24)
            | ((self.long_rxd as u32) << 31);

        // Word 1: crc32_err[15], icv_err[16], bw[27:26], gi_ltf[30:28]
        words[1] = ((self.crc32_err as u32) << 15)
            | ((self.icv_err as u32) << 16)
            | (((self.bw as u32) & 0x03) << 26)
            | (((self.gi_ltf as u32) & 0x07) << 28);

        // Word 2: data_rate[8:0]
        words[2] = (self.data_rate as u32) & 0x01FF;

        // Word 3: freerun_cnt[31:0]
        words[3] = self.freerun_cnt;

        // Word 4: rssi_dbm[7:0], channel[23:8]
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
            return Err(UsbRadioError::Descriptor(format!(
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

/// Realtek RTL8912AU / RTL8922AU (`rtw89`, Wi-Fi 6 802.11ax) user-mode WinUSB radio driver.
pub struct Rtl8912auDriver<T: UsbTransport> {
    transport: T,
    initialized: AtomicBool,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    mac_address: std::sync::Mutex<[u8; 6]>,
    strip_fcs: bool,
}

impl<T: UsbTransport> Rtl8912auDriver<T> {
    /// Creates a new [`Rtl8912auDriver`] wrapping `transport`.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            initialized: AtomicBool::new(false),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac_address: std::sync::Mutex::new([0x02, 0x00, 0x89, 0x12, 0xA0, 0x01]),
            strip_fcs: true,
        }
    }

    /// Borrows the underlying [`UsbTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Reads a 32-bit little-endian register via `RTW89_USB_CMD_REQ`.
    pub fn read32(&self, addr: u16) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.transport
            .vendor_read(RTW89_USB_CMD_REQ, addr, RTW89_USB_CMD_IDX, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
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

    /// Builds a synthetic `rtw89` USB Bulk IN packet (32-byte long RX descriptor + 802.11 payload
    /// + optional 4-byte dummy FCS) for testing and simulation.
    pub fn build_rx_packet(meta: &FrameMeta, payload: &[u8], append_fcs: bool) -> Vec<u8> {
        let rxd_len = payload.len() + if append_fcs { 4 } else { 0 };
        let desc = Rtw89RxDesc {
            rxd_len: rxd_len as u16,
            shift: 0,
            drv_info_size: 0,
            rpkttype: 0, // Wi-Fi data/mgmt frame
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
            out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        }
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
            .unwrap_or([0x02, 0x00, 0x89, 0x12, 0xA0, 0x01]);
        RadioCapabilities {
            chip_name: "RTL8912AU".to_string(),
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
            supports_he: true,
            max_ampdu_len: 4_194_303,
            max_frame_size: MAX_FRAME_PAYLOAD_LEN as u32,
            tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            mac_address: mac,
        }
    }

    fn init_and_load_firmware(&mut self, fw: &VerifiedFirmware) -> Result<()> {
        if fw.chipset != UsbChipset::Rtl8912au {
            return Err(UsbRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!("expected RTL8912AU firmware, got {}", fw.chipset),
            });
        }

        // 1. Power-on AX-MAC and prepare WCPU for firmware download.
        self.write16(regs::R_AX_SYS_FUNC_EN, 0xF7FF)?;
        self.write32(regs::R_AX_PMC_CTRL, 0x0000_0001)?;
        self.write32(regs::R_AX_WCPU_FW_CTRL, 0x0000_0003)?;

        // 2. Stream firmware chunks wrapped with 48-byte TXWD over Bulk OUT.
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
                sw_seq: 0,
                checksum: 0,
            };
            packet.extend_from_slice(&fw_desc.encode());
            packet.extend_from_slice(chunk);
            self.transport.bulk_out(fw_pipe, &packet)?;
        }

        // 3. Bring CMAC online and configure AWDL monitor filter.
        self.write32(regs::R_AX_WCPU_FW_CTRL, regs::WCPU_FW_READY)?;
        self.write32(regs::R_AX_CMAC_FUNC_EN, regs::CMAC_ENABLE_ALL)?;
        self.write32(regs::R_AX_RX_FLTR_OPT, regs::RX_FLTR_AWDL_MONITOR)?;

        let _status = self.read32(regs::R_AX_WCPU_FW_CTRL)?;
        self.initialized.store(true, Ordering::Release);
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        validate_channel_bandwidth(channel, bw)?;
        let bw_code = bw.to_wire_byte();
        let band_bits: u32 = if channel <= 14 { 0 } else { 1 << 16 };
        let ch_reg: u32 = band_bits | ((bw_code as u32) << 8) | (channel as u32);

        self.write32(regs::R_AX_CH_INFO, ch_reg)?;
        self.channel.store(channel, Ordering::Release);
        self.bandwidth.store(bw_code, Ordering::Release);
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        validate_unicast_mac(mac).map_err(|_| UsbRadioError::InvalidMacAddress)?;
        let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let hi = u16::from_le_bytes([mac[4], mac[5]]);

        self.write32(regs::R_AX_A1_L1, lo)?;
        self.write16(regs::R_AX_A1_H1, hi)?;
        self.write32(regs::R_AX_BSSID_L1, lo)?;
        self.write16(regs::R_AX_BSSID_H1, hi)?;

        if let Ok(mut guard) = self.mac_address.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn configure_block_ack(&mut self, config: BlockAckConfig) -> Result<()> {
        if config.tid > 15 {
            return Err(UsbRadioError::InvalidState(format!(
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
        self.write32(regs::R_AX_BA_CAM_PARAM, peer_lo)?;
        self.write32(regs::R_AX_BA_CAM_CTRL, ctrl)?;
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        self.write32(regs::R_AX_CMAC_FUNC_EN, regs::CMAC_ENABLE_ALL)?;
        self.write32(regs::R_AX_RX_FLTR_OPT, regs::RX_FLTR_AWDL_MONITOR)?;
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.running.store(false, Ordering::Release);
        self.write32(regs::R_AX_RX_FLTR_OPT, 0)?;
        Ok(())
    }

    fn encode_tx_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<Vec<u8>> {
        let desc = Rtw89TxDesc::from_frame_meta(meta, payload)?;
        let mut out = Vec::with_capacity(RTW89_TX_DESC_SIZE + payload.len());
        out.extend_from_slice(&desc.encode());
        out.extend_from_slice(payload);
        Ok(out)
    }

    fn decode_rx_frame(&self, raw_usb_packet: &[u8]) -> Result<Vec<RadioFrame>> {
        let mut frames = Vec::new();
        let mut cursor = 0usize;
        let active_channel = self.channel.load(Ordering::Acquire);
        let active_bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);

        while cursor < raw_usb_packet.len() {
            let remaining = &raw_usb_packet[cursor..];
            if remaining.len() < RTW89_RX_DESC_SIZE {
                if frames.is_empty() {
                    return Err(UsbRadioError::Descriptor(format!(
                        "truncated rtw89 RX buffer: {} bytes remaining",
                        remaining.len()
                    )));
                }
                break;
            }

            let desc = Rtw89RxDesc::decode(remaining)?;
            let drv_info_bytes = (desc.drv_info_size as usize) * 8;
            let shift_bytes = desc.shift as usize;
            let rxd_len = desc.rxd_len as usize;

            let payload_start = RTW89_RX_DESC_SIZE
                .checked_add(drv_info_bytes)
                .and_then(|v| v.checked_add(shift_bytes))
                .ok_or_else(|| UsbRadioError::Descriptor("rtw89 RX offset overflow".to_string()))?;
            let payload_end = payload_start
                .checked_add(rxd_len)
                .ok_or_else(|| UsbRadioError::Descriptor("rtw89 RX length overflow".to_string()))?;

            if payload_end > remaining.len() {
                return Err(UsbRadioError::Descriptor(format!(
                    "rtw89 RX frame extends past USB transfer ({payload_end} > {})",
                    remaining.len()
                )));
            }

            // rpkttype == 0 denotes an 802.11 Wi-Fi frame (non-zero is C2H / PPDU status).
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
                        -55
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
        }

        Ok(frames)
    }

    fn transmit_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()> {
        if !self.running.load(Ordering::Acquire) {
            return Err(UsbRadioError::InvalidState(
                "RTL8912AU driver is not running".to_string(),
            ));
        }
        let encoded = self.encode_tx_frame(meta, payload)?;
        let eps = self.transport.endpoints();
        let is_mgmt = (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
        let pipe = if is_mgmt {
            eps.bulk_out_hi.unwrap_or(eps.bulk_out_be)
        } else {
            eps.bulk_out_be
        };
        let written = self.transport.bulk_out(pipe, &encoded)?;
        if written != encoded.len() {
            return Err(UsbRadioError::Transport(format!(
                "short RTL8912AU Bulk OUT write: {written}/{} bytes",
                encoded.len()
            )));
        }
        Ok(())
    }

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        if !self.running.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; RTW89_RX_BUF_SIZE];
        let n = self
            .transport
            .bulk_in(self.transport.endpoints().bulk_in, &mut buf)?;
        if n == 0 {
            return Ok(Vec::new());
        }
        self.decode_rx_frame(&buf[..n])
    }
}

/// Maps RAL [`FrameMeta`] onto a 9-bit Realtek `rtw89` hardware rate code.
///
/// Encoding layout (matching `rtw89` `RTW89_HW_RATE_*` conventions):
/// - `0x000..=0x00B`: Legacy CCK/OFDM (`0x004` = 6 Mbps OFDM, `0x00B` = 54 Mbps)
/// - `0x080..=0x09F`: HT MCS 0..31
/// - `0x100..=0x11F`: VHT NSS/MCS
/// - `0x180..=0x19F`: HE (802.11ax) NSS/MCS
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
            let mcs = (hw_rate - 0x080) % 8;
            let streams = if hw_rate >= 0x088 { 2 } else { 1 };
            let base = match mcs {
                0 => 7,
                1 => 14,
                2 => 22,
                3 => 29,
                4 => 43,
                5 => 58,
                6 => 65,
                _ => 72,
            };
            (base * streams * bw_mult.min(2), FrameFlags::HT)
        }
        0x100..=0x11F => {
            let mcs = (hw_rate - 0x100) & 0x0F;
            let streams = if ((hw_rate - 0x100) >> 4) >= 1 { 2 } else { 1 };
            let base = match mcs {
                0 => 8,
                1 => 17,
                2 => 26,
                3 => 34,
                4 => 52,
                5 => 69,
                6 => 78,
                7 => 86,
                8 => 104,
                _ => 108,
            };
            (base * streams * bw_mult, FrameFlags::VHT)
        }
        0x180..=0x1BF => {
            let mcs = (hw_rate - 0x180) & 0x0F;
            let streams = if ((hw_rate - 0x180) >> 4) >= 1 { 2 } else { 1 };
            let base = match mcs {
                0 => 9,
                1 => 17,
                2 => 26,
                3 => 34,
                4 => 52,
                5 => 69,
                6 => 77,
                7 => 86,
                8 => 103,
                9 => 115,
                10 => 129,
                _ => 143,
            };
            (base * streams * bw_mult, FrameFlags::HE)
        }
        _ => (6, FrameFlags::NONE),
    }
}
