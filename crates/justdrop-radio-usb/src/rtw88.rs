//! Clean BSD-3-Clause register and descriptor driver for Realtek RTL8812BU / RTL8822BU (`rtw88`).
//!
//! Register offsets and 48-byte TX / 24-byte RX descriptor bit-field layouts follow Realtek's
//! `rtw88` conventions under the **BSD-3-Clause** license option (see `NOTICE.md`).

use crate::device::UsbChipset;
use crate::driver::{
    ChipInfo, HT_BASE_MBPS, LEGACY_RATES_MBPS, RxParsedDesc, UsbRadioDriver, VHT_BASE_MBPS,
    build_usb_capabilities, bw_multiplier, decode_rx_packets, encode_block_ack_regs,
    encode_legacy_ofdm_rate, receive_usb_frames, rtw_tx_desc_checksum, split_mac_le,
    transmit_usb_frame, validate_channel_bandwidth,
};
use crate::error::{Result, UsbRadioError};
use crate::firmware::VerifiedFirmware;
use crate::usb::UsbTransport;
use justdrop_radio_proto::{
    BlockAckConfig, ChannelBandwidth, FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN,
    RadioCapabilities, RadioFrame,
};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};

/// Fixed size of an `rtw88` USB TX descriptor (48 bytes = 12 little-endian `u32` words).
pub const RTW88_TX_DESC_SIZE: usize = 48;

/// Fixed size of an `rtw88` USB RX descriptor (24 bytes = 6 little-endian `u32` words).
pub const RTW88_RX_DESC_SIZE: usize = 24;

/// Maximum USB Bulk IN RX aggregation transfer size (32 KiB).
pub const RTW88_RX_BUF_SIZE: usize = 32 * 1024;

/// Realtek USB vendor control request opcode (`RTW_USB_CMD_REQ`).
pub const RTW88_USB_CMD_REQ: u8 = 0x05;

/// Realtek USB vendor control request index (`RTW_USB_VENQT_CMD_IDX`).
pub const RTW88_USB_CMD_IDX: u16 = 0x0000;

/// Maximum firmware chunk size downloaded per Bulk OUT transfer (4 KiB).
const RTW88_FW_CHUNK_BYTES: usize = 4096;

/// `rtw88` hardware register addresses (RTL8822B / RTL8812BU family).
pub mod regs {
    /// System function enable register (`SYS_FUNC_EN`).
    pub const REG_SYS_FUNC_EN: u16 = 0x0002;
    /// Power sequence / APS FSM control register (`APS_FSMCO`).
    pub const REG_APS_FSMCO: u16 = 0x0004;
    /// RF control register (`RF_CTRL`).
    pub const REG_RF_CTRL: u16 = 0x001F;
    /// MCU firmware download and ready status control (`MCUFW_CTRL`).
    pub const REG_MCUFW_CTRL: u16 = 0x0080;
    /// MAC command register (`CR`, enables TX/RX DMA and MAC engines).
    pub const REG_CR: u16 = 0x0100;
    /// TX/RX hardware queue mapping and USB aggregation control (`TRXDMA_CTRL`).
    pub const REG_TRXDMA_CTRL: u16 = 0x010C;
    /// RF channel / bandwidth baseband configuration (`WMAC_TRXPTCL_CTL`).
    pub const REG_WMAC_TRXPTCL_CTL: u16 = 0x0668;
    /// Receive configuration register (`RCR`: monitor / promiscuous / A-MPDU / FCS).
    pub const REG_RCR: u16 = 0x0608;
    /// Station MAC address low 32 bits (`MACID`).
    pub const REG_MACID: u16 = 0x0610;
    /// Station MAC address high 16 bits (`MACID + 4`).
    pub const REG_MACID_HI: u16 = 0x0614;
    /// BSSID low 32 bits (`BSSID`).
    pub const REG_BSSID: u16 = 0x0618;
    /// BSSID high 16 bits (`BSSID + 4`).
    pub const REG_BSSID_HI: u16 = 0x061C;
    /// RX filter map for management frames (`RXFLTMAP0`).
    pub const REG_RXFLTMAP0: u16 = 0x06A0;
    /// RX filter map for control frames (`RXFLTMAP1`).
    pub const REG_RXFLTMAP1: u16 = 0x06A2;
    /// RX filter map for data frames (`RXFLTMAP2`).
    pub const REG_RXFLTMAP2: u16 = 0x06A4;
    /// Operating channel / primary subchannel register (`DATA_SC` / `RF_CH_CFG`).
    pub const REG_DATA_SC: u16 = 0x0483;
    /// RF operating channel shadow register (`RF_MOD_CH`).
    pub const REG_RF_CH: u16 = 0x0818;
    /// Block Ack session control register (`BA_CTRL`).
    pub const REG_BA_CTRL: u16 = 0x0428;
    /// Block Ack peer / TID configuration register (`BA_PARAM`).
    pub const REG_BA_PARAM: u16 = 0x042C;

    /// `REG_CR` bitmask enabling MAC TX/RX DMA, security, and schedule engines.
    pub const CR_ENABLE_ALL: u16 = 0x00FF;
    /// `REG_RCR` monitor/AWDL capture flags (accept all unicast/multicast/broadcast/mgmt/data/ctrl).
    pub const RCR_AWDL_MONITOR: u32 = 0x7000_600F;
    /// `REG_MCUFW_CTRL` bits indicating firmware download enabled + RAM ready.
    pub const MCUFW_DL_READY: u32 = 0x0000_00C3;
}

/// `rtw88` TX queue selector values (`qsel` field in TX descriptor Word 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Rtw88Qsel {
    /// Best-effort data queue.
    Be = 0x00,
    /// Video data queue.
    Vi = 0x05,
    /// Voice data queue.
    Vo = 0x07,
    /// High-priority broadcast / multicast queue.
    High = 0x11,
    /// Management / AWDL Action frame queue.
    Mgmt = 0x12,
}

/// Decoded / structured representation of the 48-byte little-endian `rtw88` USB TX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw88TxDesc {
    /// Raw 802.11 payload size in bytes (excluding the 48-byte descriptor).
    pub pkt_size: u16,
    /// Offset from start of descriptor to 802.11 payload (always `48`).
    pub offset: u8,
    /// Broadcast or multicast destination flag (`bmc`).
    pub bmc: bool,
    /// Hardware queue selector (`qsel`).
    pub qsel: u8,
    /// Enable A-MPDU aggregation (`agg_en`).
    pub agg_en: bool,
    /// Force explicit `data_rate` instead of firmware rate control (`use_rate`).
    pub use_rate: bool,
    /// Disable automatic rate fallback (`disdatafb`).
    pub disdatafb: bool,
    /// Suppress MAC ACK wait (`no_ack` / `sw_define`).
    pub no_ack: bool,
    /// Realtek hardware rate index (`0x04` = 6 Mbps OFDM, `0x0C..0x1B` = HT, `0x2C..0x35` = VHT).
    pub data_rate: u8,
    /// Channel bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub data_bw: u8,
    /// Short Guard Interval flag.
    pub short_gi: bool,
    /// Hardware sequence number generator enable.
    pub en_hwseq: bool,
    /// Optional software 12-bit sequence number.
    pub seq: u16,
    /// 16-bit XOR checksum over the descriptor halfwords.
    pub checksum: u16,
}

impl Rtw88TxDesc {
    /// Builds an [`Rtw88TxDesc`] from RAL [`FrameMeta`] and raw 802.11 `payload`.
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
        let qsel = if is_mgmt {
            Rtw88Qsel::Mgmt as u8
        } else if bmc {
            Rtw88Qsel::High as u8
        } else {
            Rtw88Qsel::Be as u8
        };
        let data_rate = rtw88_encode_rate(meta);
        let data_bw = meta.bandwidth.to_wire_byte();

        Ok(Self {
            pkt_size: payload.len() as u16,
            offset: RTW88_TX_DESC_SIZE as u8,
            bmc,
            qsel,
            agg_en: !is_mgmt && !bmc,
            use_rate: meta.rate_mbps > 0 || is_mgmt,
            disdatafb: is_mgmt,
            no_ack: meta.flags.contains(FrameFlags::INJECT_NO_ACK) || bmc,
            data_rate,
            data_bw,
            short_gi: meta.flags.contains(FrameFlags::SHORT_GI),
            en_hwseq: true,
            seq: 0,
            checksum: 0,
        })
    }

    /// Serializes this descriptor into its 48-byte little-endian wire layout with computed XOR checksum.
    pub fn encode(&self) -> [u8; RTW88_TX_DESC_SIZE] {
        let mut words = [0u32; 12];

        // Word 0: pkt_size[15:0], offset[23:16], bmc[24], ls[26], fs[27]
        words[0] = (self.pkt_size as u32)
            | ((self.offset as u32) << 16)
            | ((self.bmc as u32) << 24)
            | (1u32 << 26)
            | (1u32 << 27);

        // Word 1: qsel[12:8]
        words[1] = ((self.qsel as u32) & 0x1F) << 8;

        // Word 2: agg_en[12]
        words[2] = (self.agg_en as u32) << 12;

        // Word 3: use_rate[8], disdatafb[10], no_ack[15]
        words[3] = ((self.use_rate as u32) << 8)
            | ((self.disdatafb as u32) << 10)
            | ((self.no_ack as u32) << 15);

        // Word 4: data_rate[6:0], data_short[24], data_bw[26:25]
        words[4] = ((self.data_rate as u32) & 0x7F)
            | ((self.short_gi as u32) << 24)
            | (((self.data_bw as u32) & 0x03) << 25);

        // Word 8: en_hwseq[15]
        words[8] = (self.en_hwseq as u32) << 15;

        // Word 9: seq[23:12]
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
            no_ack: ((words[3] >> 15) & 1) != 0,
            data_rate: (words[4] & 0x7F) as u8,
            data_bw: ((words[4] >> 25) & 0x03) as u8,
            short_gi: ((words[4] >> 24) & 1) != 0,
            en_hwseq: ((words[8] >> 15) & 1) != 0,
            seq: ((words[9] >> 12) & 0x0FFF) as u16,
            checksum,
        })
    }
}

/// Decoded / structured representation of the 24-byte little-endian `rtw88` USB RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw88RxDesc {
    /// Received 802.11 frame length in bytes (may include 4-byte FCS).
    pub pkt_len: u16,
    /// `true` if the hardware flagged a CRC-32 / FCS error.
    pub crc32_err: bool,
    /// `true` if the hardware flagged an ICV decryption error.
    pub icv_err: bool,
    /// Driver info (PHY status) length in 8-byte units.
    pub drv_info_size: u8,
    /// Byte shift padding between `drv_info` and the 802.11 payload (0..=3).
    pub shift: u8,
    /// `true` if a PHY status block is present in `drv_info`.
    pub phy_status: bool,
    /// `true` if this packet is a firmware C2H control event rather than an 802.11 frame.
    pub is_c2h: bool,
    /// Hardware RX rate code.
    pub rx_rate: u8,
    /// Received channel bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub bw: u8,
    /// Short Guard Interval flag.
    pub short_gi: bool,
    /// Signed RSSI in dBm (e.g., `-48`).
    pub rssi_dbm: i8,
    /// Channel hint carried in extended metadata (0 = use active driver channel).
    pub channel: u16,
    /// 32-bit hardware TSF low microsecond timestamp.
    pub tsfl: u32,
}

impl Rtw88RxDesc {
    /// Serializes this descriptor into its 24-byte little-endian wire layout.
    pub fn encode(&self) -> [u8; RTW88_RX_DESC_SIZE] {
        let mut words = [0u32; 6];

        // Word 0: pkt_len[13:0], crc32[14], icv[15], drv_info_size[19:16], shift[25:24], phy_status[26]
        words[0] = ((self.pkt_len as u32) & 0x3FFF)
            | ((self.crc32_err as u32) << 14)
            | ((self.icv_err as u32) << 15)
            | (((self.drv_info_size as u32) & 0x0F) << 16)
            | (((self.shift as u32) & 0x03) << 24)
            | ((self.phy_status as u32) << 26);

        // Word 2: c2h[28]
        words[2] = (self.is_c2h as u32) << 28;

        // Word 3: rx_rate[6:0], bw[21:20], sgi[22]
        words[3] = ((self.rx_rate as u32) & 0x7F)
            | (((self.bw as u32) & 0x03) << 20)
            | ((self.short_gi as u32) << 22);

        // Word 4: rssi_dbm[7:0], channel[23:8]
        words[4] = (self.rssi_dbm as u8 as u32) | ((self.channel as u32) << 8);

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
            is_c2h: ((words[2] >> 28) & 1) != 0,
            rx_rate: (words[3] & 0x7F) as u8,
            bw: ((words[3] >> 20) & 0x03) as u8,
            short_gi: ((words[3] >> 22) & 1) != 0,
            rssi_dbm: (words[4] & 0xFF) as u8 as i8,
            channel: ((words[4] >> 8) & 0xFFFF) as u16,
            tsfl: words[5],
        })
    }
}

/// Realtek RTL8812BU / RTL8822BU (`rtw88`) user-mode WinUSB radio driver.
pub struct Rtl8812buDriver<T: UsbTransport> {
    transport: T,
    initialized: AtomicBool,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    mac_address: std::sync::Mutex<[u8; 6]>,
    strip_fcs: bool,
}

impl<T: UsbTransport> Rtl8812buDriver<T> {
    /// Creates a new [`Rtl8812buDriver`] wrapping `transport`.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            initialized: AtomicBool::new(false),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            mac_address: std::sync::Mutex::new([0x02, 0x00, 0x88, 0x12, 0xB0, 0x01]),
            strip_fcs: true,
        }
    }

    /// Borrows the underlying [`UsbTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Reads an 8-bit register via `RTW88_USB_CMD_REQ`.
    pub fn read8(&self, addr: u16) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.transport
            .vendor_read(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &mut buf)?;
        Ok(buf[0])
    }

    /// Reads a 32-bit little-endian register via `RTW88_USB_CMD_REQ`.
    pub fn read32(&self, addr: u16) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.transport
            .vendor_read(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Writes an 8-bit register via `RTW88_USB_CMD_REQ`.
    pub fn write8(&self, addr: u16, val: u8) -> Result<()> {
        self.transport
            .vendor_write(RTW88_USB_CMD_REQ, addr, RTW88_USB_CMD_IDX, &[val])?;
        Ok(())
    }

    /// Writes a 16-bit little-endian register via `RTW88_USB_CMD_REQ`.
    pub fn write16(&self, addr: u16, val: u16) -> Result<()> {
        self.transport.vendor_write(
            RTW88_USB_CMD_REQ,
            addr,
            RTW88_USB_CMD_IDX,
            &val.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Writes a 32-bit little-endian register via `RTW88_USB_CMD_REQ`.
    pub fn write32(&self, addr: u16, val: u32) -> Result<()> {
        self.transport.vendor_write(
            RTW88_USB_CMD_REQ,
            addr,
            RTW88_USB_CMD_IDX,
            &val.to_le_bytes(),
        )?;
        Ok(())
    }

    /// Encodes a synthetic `rtw88` USB Bulk IN packet (24-byte RX descriptor + optional 8-byte
    /// PHY status + 802.11 frame + optional 4-byte dummy FCS) for testing and simulation.
    pub fn build_rx_packet(meta: &FrameMeta, payload: &[u8], append_fcs: bool) -> Vec<u8> {
        let pkt_len = payload.len() + if append_fcs { 4 } else { 0 };
        let desc = Rtw88RxDesc {
            pkt_len: pkt_len as u16,
            crc32_err: false,
            icv_err: false,
            drv_info_size: 1, // 8-byte PHY status block
            shift: 0,
            phy_status: true,
            is_c2h: false,
            rx_rate: rtw88_encode_rate(meta),
            bw: meta.bandwidth.to_wire_byte(),
            short_gi: meta.flags.contains(FrameFlags::SHORT_GI),
            rssi_dbm: meta.rssi_dbm,
            channel: meta.channel,
            tsfl: meta.timestamp_us as u32,
        };

        let mut out = Vec::with_capacity(RTW88_RX_DESC_SIZE + 8 + pkt_len);
        out.extend_from_slice(&desc.encode());
        // 8-byte PHY status block (byte 0 encodes RSSI raw gain for diagnostic parity)
        let mut phy_info = [0u8; 8];
        phy_info[0] = meta.rssi_dbm as u8;
        out.extend_from_slice(&phy_info);
        out.extend_from_slice(payload);
        if append_fcs {
            out.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        out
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
            .unwrap_or([0x02, 0x00, 0x88, 0x12, 0xB0, 0x01]);
        build_usb_capabilities("RTL8812BU", false, 1_048_575, mac)
    }

    fn init_and_load_firmware(&mut self, fw: &VerifiedFirmware) -> Result<()> {
        if fw.chipset != UsbChipset::Rtl8812bu {
            return Err(UsbRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!("expected RTL8812BU firmware, got {}", fw.chipset),
            });
        }

        // 1. Power-on sequence and enable MAC/BB/RF clocks.
        self.write16(regs::REG_SYS_FUNC_EN, 0xE2FC)?;
        self.write32(regs::REG_APS_FSMCO, 0x0001_0000)?;
        self.write8(regs::REG_RF_CTRL, 0x07)?;

        // 2. Enable MCU firmware download mode and stream firmware chunks over Bulk OUT.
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
                bmc: false,
                qsel: Rtw88Qsel::High as u8,
                agg_en: false,
                use_rate: false,
                disdatafb: false,
                no_ack: true,
                data_rate: 0,
                data_bw: 0,
                short_gi: false,
                en_hwseq: false,
                seq: 0,
                checksum: 0,
            };
            packet.extend_from_slice(&fw_desc.encode());
            packet.extend_from_slice(chunk);
            self.transport.bulk_out(fw_pipe, &packet)?;
        }

        // 3. Signal firmware download complete and initialize MAC DMA / RX filters.
        self.write32(regs::REG_MCUFW_CTRL, regs::MCUFW_DL_READY)?;
        self.write16(regs::REG_CR, regs::CR_ENABLE_ALL)?;
        self.write16(regs::REG_TRXDMA_CTRL, 0x0104)?;
        self.write32(regs::REG_RCR, regs::RCR_AWDL_MONITOR)?;
        self.write16(regs::REG_RXFLTMAP0, 0xFFFF)?;
        self.write16(regs::REG_RXFLTMAP1, 0xFFFF)?;
        self.write16(regs::REG_RXFLTMAP2, 0xFFFF)?;

        let _status = self.read32(regs::REG_MCUFW_CTRL)?;
        self.initialized.store(true, Ordering::Release);
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        validate_channel_bandwidth(channel, bw)?;

        let bw_code = bw.to_wire_byte();
        let trx_bw_reg: u32 = match bw {
            ChannelBandwidth::Mhz20 => 0x0000_0000,
            ChannelBandwidth::Mhz40 => 0x0000_0080,
            ChannelBandwidth::Mhz80 => 0x0000_0100,
        };
        let band_bit: u32 = if channel <= 14 { 0 } else { 1 << 16 };
        let rf_ch_val: u32 = band_bit | ((bw_code as u32) << 8) | (channel as u32);

        self.write8(regs::REG_DATA_SC, bw_code)?;
        self.write32(regs::REG_WMAC_TRXPTCL_CTL, trx_bw_reg)?;
        self.write32(regs::REG_RF_CH, rf_ch_val)?;

        self.channel.store(channel, Ordering::Release);
        self.bandwidth.store(bw_code, Ordering::Release);
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        let (lo, hi) = split_mac_le(mac)?;
        self.write32(regs::REG_MACID, lo)?;
        self.write16(regs::REG_MACID_HI, hi)?;
        // Also sync BSSID register for AWDL wildcard / local MAC matching.
        self.write32(regs::REG_BSSID, lo)?;
        self.write16(regs::REG_BSSID_HI, hi)?;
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
        self.write16(regs::REG_CR, regs::CR_ENABLE_ALL)?;
        self.write32(regs::REG_RCR, regs::RCR_AWDL_MONITOR)?;
        self.running.store(true, Ordering::Release);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.running.store(false, Ordering::Release);
        // Mask RX reception while keeping USB control registers accessible.
        self.write32(regs::REG_RCR, 0)?;
        Ok(())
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
                let meta = (!desc.is_c2h && !desc.crc32_err && !desc.icv_err).then(|| {
                    let bw = ChannelBandwidth::from_wire_byte(desc.bw).unwrap_or(active_bw);
                    let (rate_mbps, mut flags) = rtw88_decode_rate(desc.rx_rate, bw);
                    if desc.short_gi {
                        flags |= FrameFlags::SHORT_GI;
                    }
                    let rssi_dbm = if desc.rssi_dbm != 0 {
                        desc.rssi_dbm
                    } else if desc.phy_status && drv_info_bytes >= 1 {
                        remaining.get(RTW88_RX_DESC_SIZE).copied().unwrap_or(0) as i8
                    } else {
                        -60
                    };
                    FrameMeta {
                        timestamp_us: desc.tsfl as u64,
                        channel: if desc.channel != 0 {
                            desc.channel
                        } else {
                            active_channel
                        },
                        bandwidth: bw,
                        rssi_dbm,
                        rate_mbps,
                        flags,
                        payload_len: 0,
                        crc32: 0,
                    }
                });
                Ok(RxParsedDesc {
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

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        receive_usb_frames(self, &self.transport, &self.running, RTW88_RX_BUF_SIZE)
    }
}

/// Maps RAL [`FrameMeta`] rate/flags onto a Realtek `rtw88` hardware rate index.
pub fn rtw88_encode_rate(meta: &FrameMeta) -> u8 {
    if meta.flags.contains(FrameFlags::VHT) {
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
    } else if meta.flags.contains(FrameFlags::HT) {
        // HT MCS0..MCS7 -> 0x0C..0x13
        let mcs = match meta.rate_mbps {
            0..=15 => 0,
            16..=30 => 2,
            31..=50 => 4,
            51..=65 => 6,
            _ => 7,
        };
        0x0C + mcs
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
