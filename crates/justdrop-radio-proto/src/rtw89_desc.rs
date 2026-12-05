//! Shared Realtek `rtw89` (RTL8852CE / RTL8922AE / RTL8912AU) 48-byte TXWD & 32-byte RXD
//! little-endian descriptor wire codec.
//!
//! Pure clean-room bitfield packing/unpacking shared between `justdrop-radio-usb` and
//! `justdrop-radio-pcie` (reference hardware bitfields attributed under BSD-3-Clause to
//! Realtek Semiconductor Corporation in `crates/justdrop-radio-proto/NOTICE.md`).

/// Size in bytes of the `rtw89` TXWD descriptor (24-byte TXWD body + 24-byte TXWD info).
pub const RTW89_TX_DESC_SIZE: usize = 48;

/// Size in bytes of the `rtw89` long RX descriptor.
pub const RTW89_RX_DESC_SIZE: usize = 32;

/// Computes the 16-bit XOR checksum over the little-endian 16-bit halfwords of a Realtek
/// TX descriptor header (excluding the checksum field itself).
pub fn tx_desc_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u16;
    for chunk in bytes.chunks_exact(2) {
        sum ^= u16::from_le_bytes([chunk[0], chunk[1]]);
    }
    sum
}

/// Pure wire fields for the 48-byte little-endian `rtw89` TXWD descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89TxDescRaw {
    /// Raw 802.11 payload length in bytes.
    pub txpktsize: u16,
    /// Payload byte offset from start of descriptor (normally `48`).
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
    /// 9-bit `rtw89` hardware rate code.
    pub data_rate: u16,
    /// Channel bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz).
    pub data_bw: u8,
    /// Guard interval / LTF mode.
    pub gi_ltf: u8,
    /// Suppress MAC ACK wait.
    pub no_ack: bool,
    /// 12-bit software sequence number.
    pub sw_seq: u16,
    /// 16-bit XOR checksum over the 24-byte TXWD body.
    pub checksum: u16,
}

impl Rtw89TxDescRaw {
    /// Encodes the descriptor into its 48-byte little-endian wire layout with computed XOR checksum.
    pub fn encode(&self) -> [u8; RTW89_TX_DESC_SIZE] {
        let mut words = [0u32; 12];

        // TXWD Body (Words 0..6, 24 bytes)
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

        // TXWD Info extension (Words 6..12, 24 bytes)
        words[6] = ((self.data_rate as u32) & 0x01FF) | ((self.use_rate as u32) << 30);
        words[7] = (((self.data_bw as u32) & 0x03) << 16) | (((self.gi_ltf as u32) & 0x07) << 18);
        words[8] = (self.agg_en as u32) | ((self.no_ack as u32) << 12);

        let mut buf = [0u8; RTW89_TX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }

        let csum = tx_desc_checksum(&buf[..24]);
        buf[20..22].copy_from_slice(&csum.to_le_bytes());
        buf
    }

    /// Decodes a 48-byte little-endian `rtw89` TXWD descriptor and verifies its XOR checksum.
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_TX_DESC_SIZE {
            return Err(format!(
                "truncated rtw89 TX descriptor: {} < {RTW89_TX_DESC_SIZE}",
                raw.len()
            ));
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
        let expected_csum = tx_desc_checksum(&body_copy);
        if checksum != expected_csum {
            return Err(format!(
                "rtw89 TX descriptor checksum mismatch: expected 0x{expected_csum:04x}, got 0x{checksum:04x}"
            ));
        }

        let wp_offset = ((words[0] >> 16) & 0xFF) as u8;
        if (wp_offset as usize) < RTW89_TX_DESC_SIZE {
            return Err(format!("invalid rtw89 TX descriptor offset: {wp_offset}"));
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

/// Pure wire fields for the 32-byte little-endian `rtw89` long RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89RxDescRaw {
    /// Received 802.11 payload length in bytes.
    pub rxd_len: u16,
    /// Padding shift bytes (`0..=3`).
    pub shift: u8,
    /// Driver info length in 8-byte units.
    pub drv_info_size: u8,
    /// Packet type (`0` = Wi-Fi frame).
    pub rpkttype: u8,
    /// `true` for 32-byte long RXD.
    pub long_rxd: bool,
    /// Hardware CRC-32 / FCS error flag.
    pub crc32_err: bool,
    /// Hardware ICV decryption error flag.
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
    /// IEEE 802.11 channel number.
    pub channel: u16,
}

impl Rtw89RxDescRaw {
    /// Encodes the descriptor into its 32-byte little-endian wire layout.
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
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_RX_DESC_SIZE {
            return Err(format!(
                "truncated rtw89 RX descriptor: {} < {RTW89_RX_DESC_SIZE}",
                raw.len()
            ));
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
