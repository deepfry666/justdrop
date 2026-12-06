//! Shared Realtek `rtw89` (RTL8852CE / RTL8922AE / RTL8912AU) TXWD, PCIe V1 WD-page,
//! RPQ release-report, RXBD info, and AX short/long RXD little-endian descriptor wire codecs.
//!
//! Pure clean-room bitfield packing/unpacking shared between `justdrop-radio-usb` and
//! `justdrop-radio-pcie` (reference hardware bitfields attributed under BSD-3-Clause to
//! Realtek Semiconductor Corporation in `crates/justdrop-radio-proto/NOTICE.md`).
//!
//! ## Upstream BSD-3-Clause RTL8852CE (`rtw8852ce`, PCIe V1 / AX-MAC) Wire Layouts
//! - **TX WD page (`128` B)** submitted via `ACH0` / `CH8` TXBD (`rtw89/core.c:rtw89_core_fill_txdesc_v1`
//!   & `rtw89/pci.c:rtw89_pci_txwd_submit`):
//!   `[32B rtw89_txwd_body_v1][24B rtw89_txwd_info][8B rtw89_pci_tx_wp_info][6B * N rtw89_pci_tx_addr_info_32_v1]`
//!   where each `addr_info_32_v1` points to a separate DMA buffer holding the 802.11 MPDU payload
//!   (max `2044` bytes per `addr_info` entry, `LS = BIT(15)` on the final entry).
//! - **RXQ buffer** (`rtw89/pci.c:rtw89_pci_rxbd_deliver_skbs` & `rtw89/core.c:rtw89_core_query_rxdesc`):
//!   `[4B rtw89_pci_rxbd_info][16B short or 32B long AX RXD][drv_info (drv_info_size * 8B)][shift * 2B][payload]`
//! - **RPQ buffer** (`rtw89/pci.c:rtw89_pci_release_tx_skbs` & `rtw89_pci_parse_rpp`):
//!   `[4B rtw89_pci_rxbd_info][16B/32B AX RXD][4B * M rtw89_pci_rpp_fmt]`

/// Size in bytes of the legacy 48-byte `rtw89` V0 TXWD descriptor (24B body + 24B info).
pub const RTW89_TX_DESC_SIZE: usize = 48;

/// Size in bytes of the `rtw89` AX long RX descriptor (`sizeof(struct rtw89_rxdesc_long)`).
pub const RTW89_RX_DESC_SIZE: usize = 32;

/// Size in bytes of the `rtw89` AX short RX descriptor (`sizeof(struct rtw89_rxdesc_short)`).
pub const RTW89_RX_DESC_SHORT_SIZE: usize = 16;

/// Size in bytes of the RTL8852C TXWD V1 body (`sizeof(struct rtw89_txwd_body_v1)` = 8 × `u32`).
pub const RTW89_TXWD_BODY_V1_SIZE: usize = 32;

/// Size in bytes of the `rtw89` TXWD info extension (`sizeof(struct rtw89_txwd_info)` = 6 × `u32`).
pub const RTW89_TXWD_INFO_SIZE: usize = 24;

/// Combined size in bytes of RTL8852C TXWD V1 body + TXWD info (`32 + 24 = 56`).
pub const RTW89_TXWD_V1_FULL_SIZE: usize = RTW89_TXWD_BODY_V1_SIZE + RTW89_TXWD_INFO_SIZE;

/// Size in bytes of `struct rtw89_pci_tx_wp_info` (`seq0..seq3`, 4 × `u16`).
pub const RTW89_PCI_TXWP_INFO_SIZE: usize = 8;

/// Valid bit inside `rtw89_pci_tx_wp_info::seq0` (`RTW89_PCI_TXWP_VALID = BIT(15)`).
pub const RTW89_PCI_TXWP_VALID: u16 = 1 << 15;

/// Size in bytes of `struct rtw89_pci_tx_addr_info_32_v1` (RTL8852CE PCIe V1, 3 × `u16`).
pub const RTW89_PCI_TXADDR_INFO_V1_SIZE: usize = 6;

/// Maximum `rtw89_pci_tx_addr_info_32_v1` entries per WD page (`RTW89_TXADDR_INFO_NR_V1`).
pub const RTW89_TXADDR_INFO_NR_V1: usize = 10;

/// Maximum payload bytes per `rtw89_pci_tx_addr_info_32_v1` entry (`ALIGN_DOWN(BIT(11) - 1, 4)`).
pub const RTW89_TXADDR_INFO_LEN_V1_MAX: usize = 2044;

/// Fixed size of one PCIe TXWD page (`RTW89_PCI_TXWD_PAGE_SIZE = 128`).
pub const RTW89_PCI_TXWD_PAGE_SIZE: usize = 128;

/// Size in bytes of `struct rtw89_pci_rxbd_info` prepended by hardware to RXQ/RPQ DMA buffers.
pub const RTW89_PCI_RXBD_INFO_SIZE: usize = 4;

/// Size in bytes of `struct rtw89_pci_rpp_fmt` (RTL8852CE RPQ TX-release entry).
pub const RTW89_PCI_RPP_FMT_SIZE: usize = 4;

/// Size in bytes of `struct rtw89_phy_sts_hdr` (AX PPDU status report header).
pub const RTW89_PHY_STS_HDR_SIZE: usize = 8;

/// Computes the 16-bit XOR checksum over the little-endian 16-bit halfwords of a Realtek
/// TX descriptor header (excluding the checksum field itself).
pub fn tx_desc_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u16;
    for chunk in bytes.chunks_exact(2) {
        sum ^= u16::from_le_bytes([chunk[0], chunk[1]]);
    }
    sum
}

// ---------------------------------------------------------------------------
// 1. RTL8852CE (`rtw8852ce`, PCIe V1) TXWD V1, WP Info & Addr Info V1 Codecs
// ---------------------------------------------------------------------------

/// Upstream BSD-3-Clause RTL8852CE (`rtw89_core_fill_txdesc_v1`) 56-byte TXWD V1 descriptor
/// (`32B rtw89_txwd_body_v1` + `24B rtw89_txwd_info`).
///
/// Exact bitfield layout from Linux `rtw89/txrx.h` & `rtw89/core.c`:
/// - `body.dword0`: `wp_offset[28:24]`, `wd_info_en[22]`, `fw_dl[20]`, `ch_dma[19:16]`,
///   `hdr_llc_len[15:11]`, `wd_page[7]`
/// - `body.dword1`: `addr_info_nr[31:26]`, `sec_keyid[5:4]`, `sec_type[3:0]`
/// - `body.dword2`: `mac_id[30:24]`, `tid_indicate[23]`, `qsel[22:17]`, `pkt_size[13:0]`
/// - `body.dword3`: `bk[13]`, `agg_en[12]`, `seq[11:0]`
/// - `body.dword7`: `use_rate[31]`, `data_bw[29:28]`, `gi_ltf[27:25]`, `data_rate[24:16]`
/// - `info.dword0`: `stbc[12]`, `ldpc[11]`, `dis_data_fb[10]`, `port[6:4]`, `er_cap[15]`
/// - `info.dword1`: `tx_cnt_lmt_en[31]`, `tx_cnt_lmt[30:25]`, `data_retry_lowest_rate[24:16]`,
///   `a_ctrl_bsr[14]`, `ampdu_num[7:0]`
/// - `info.dword2`: `ampdu_density[20:18]`, `force_key_en[8]`, `sec_cam_idx[7:0]`
/// - `info.dword3`: `spe_rpt[10]`
/// - `info.dword4`: `hw_rts_en[31]`, `rts_en[27]`, `sw_define[3:0]`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89TxWdV1 {
    /// Raw 802.11 payload length in bytes (`body2[13:0]`).
    pub pkt_size: u16,
    /// WP offset in 8-byte units for hardware security header (`0` when unencrypted, `body0[28:24]`).
    pub wp_offset: u8,
    /// Include 24-byte `rtw89_txwd_info` (`body0 BIT(22)`).
    pub en_wd_info: bool,
    /// DMA channel (`0` = ACH0 BE, `8` = CH8 Mgmt, `body0[19:16]`).
    pub ch_dma: u8,
    /// 802.11 header + LLC length in 2-byte units (`body0[15:11]`).
    pub hdr_llc_len: u8,
    /// `true` for PCIe WD-page submission (`body0 BIT(7)`).
    pub wd_page: bool,
    /// `true` for firmware download (`body0 BIT(20)`).
    pub fw_dl: bool,
    /// Number of `rtw89_pci_tx_addr_info_32_v1` entries following `tx_wp_info` (`body1[31:26]`).
    pub addr_info_nr: u8,
    /// Hardware MACID (`body2[30:24]`).
    pub mac_id: u8,
    /// TID odd/even indicator (`body2 BIT(23)`).
    pub tid_indicate: bool,
    /// Hardware queue selector (`0x00` = BE0, `0x12` = B0_MGMT, `body2[22:17]`).
    pub qsel: u8,
    /// Break A-MPDU flag (`body3 BIT(13)`).
    pub bk: bool,
    /// Enable A-MPDU aggregation (`body3 BIT(12)`).
    pub agg_en: bool,
    /// 12-bit 802.11 sequence number (`body3[11:0]`).
    pub sw_seq: u16,
    /// Force explicit `data_rate` in `body7` (`body7 BIT(31)`).
    pub use_rate: bool,
    /// Data bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz, `body7[29:28]`).
    pub data_bw: u8,
    /// Guard interval / LTF (`body7[27:25]`).
    pub gi_ltf: u8,
    /// 9-bit `rtw89` hardware TX rate code (`body7[24:16]`).
    pub data_rate: u16,
    /// Disable hardware data rate fallback (`info0 BIT(10)`).
    pub dis_data_fb: bool,
    /// Multi-port ID (`0..=4`, `info0[6:4]`).
    pub port: u8,
    /// Enable LDPC coding (`info0 BIT(11)`).
    pub ldpc: bool,
    /// Enable STBC (`info0 BIT(12)`).
    pub stbc: bool,
    /// Lowest fallback retry rate (`info1[24:16]`, e.g. `0x004` = OFDM 6 Mbps on 5 GHz).
    pub data_retry_lowest_rate: u16,
    /// Max A-MPDU aggregation count (`info1[7:0]`).
    pub ampdu_num: u8,
    /// TX retry count limit enable (`info1 BIT(31)`).
    pub tx_cnt_lmt_en: bool,
    /// TX retry count limit (`info1[30:25]`).
    pub tx_cnt_lmt: u8,
    /// A-MPDU density (`info2[20:18]`).
    pub ampdu_density: u8,
    /// Enable RTS for unicast frames (`info4 BIT(27)`).
    pub rts_en: bool,
    /// Enable hardware RTS (`info4 BIT(31)`).
    pub hw_rts_en: bool,
    /// Software-defined tag (`info4[3:0]`).
    pub sw_define: u8,
}

impl Rtw89TxWdV1 {
    /// Encodes the 32-byte `rtw89_txwd_body_v1` + 24-byte `rtw89_txwd_info` (`56` bytes total).
    pub fn encode(&self) -> [u8; RTW89_TXWD_V1_FULL_SIZE] {
        let mut body = [0u32; 8];
        body[0] = (((self.wp_offset as u32) & 0x1F) << 24)
            | ((self.en_wd_info as u32) << 22)
            | ((self.fw_dl as u32) << 20)
            | (((self.ch_dma as u32) & 0x0F) << 16)
            | (((self.hdr_llc_len as u32) & 0x1F) << 11)
            | ((self.wd_page as u32) << 7);
        body[1] = ((self.addr_info_nr as u32) & 0x3F) << 26;
        body[2] = ((self.pkt_size as u32) & 0x3FFF)
            | (((self.qsel as u32) & 0x3F) << 17)
            | ((self.tid_indicate as u32) << 23)
            | (((self.mac_id as u32) & 0x7F) << 24);
        body[3] = ((self.sw_seq as u32) & 0x0FFF)
            | ((self.agg_en as u32) << 12)
            | ((self.bk as u32) << 13);
        body[7] = (((self.data_rate as u32) & 0x01FF) << 16)
            | (((self.gi_ltf as u32) & 0x07) << 25)
            | (((self.data_bw as u32) & 0x03) << 28)
            | ((self.use_rate as u32) << 31);

        let mut info = [0u32; 6];
        if self.en_wd_info {
            info[0] = (((self.port as u32) & 0x07) << 4)
                | ((self.dis_data_fb as u32) << 10)
                | ((self.ldpc as u32) << 11)
                | ((self.stbc as u32) << 12);
            info[1] = (self.ampdu_num as u32)
                | (((self.data_retry_lowest_rate as u32) & 0x01FF) << 16)
                | (((self.tx_cnt_lmt as u32) & 0x3F) << 25)
                | ((self.tx_cnt_lmt_en as u32) << 31);
            info[2] = ((self.ampdu_density as u32) & 0x07) << 18;
            info[4] = ((self.sw_define as u32) & 0x0F)
                | ((self.rts_en as u32) << 27)
                | ((self.hw_rts_en as u32) << 31);
        }

        let mut out = [0u8; RTW89_TXWD_V1_FULL_SIZE];
        for (i, w) in body.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        for (i, w) in info.iter().enumerate() {
            let off = RTW89_TXWD_BODY_V1_SIZE + i * 4;
            out[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Decodes a 32-byte (`en_wd_info == false`) or 56-byte (`en_wd_info == true`) RTL8852C TXWD V1.
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_TXWD_BODY_V1_SIZE {
            return Err(format!(
                "truncated rtw89 TXWD V1 body: {} < {RTW89_TXWD_BODY_V1_SIZE}",
                raw.len()
            ));
        }
        let rd = |idx: usize| -> u32 {
            let off = idx * 4;
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        let b0 = rd(0);
        let b1 = rd(1);
        let b2 = rd(2);
        let b3 = rd(3);
        let b7 = rd(7);
        let en_wd_info = ((b0 >> 22) & 1) != 0;

        let (info0, info1, info2, info4) = if en_wd_info {
            if raw.len() < RTW89_TXWD_V1_FULL_SIZE {
                return Err(format!(
                    "truncated rtw89 TXWD V1 info: {} < {RTW89_TXWD_V1_FULL_SIZE}",
                    raw.len()
                ));
            }
            (rd(8), rd(9), rd(10), rd(12))
        } else {
            (0, 0, 0, 0)
        };

        Ok(Self {
            pkt_size: (b2 & 0x3FFF) as u16,
            wp_offset: ((b0 >> 24) & 0x1F) as u8,
            en_wd_info,
            ch_dma: ((b0 >> 16) & 0x0F) as u8,
            hdr_llc_len: ((b0 >> 11) & 0x1F) as u8,
            wd_page: ((b0 >> 7) & 1) != 0,
            fw_dl: ((b0 >> 20) & 1) != 0,
            addr_info_nr: ((b1 >> 26) & 0x3F) as u8,
            mac_id: ((b2 >> 24) & 0x7F) as u8,
            tid_indicate: ((b2 >> 23) & 1) != 0,
            qsel: ((b2 >> 17) & 0x3F) as u8,
            bk: ((b3 >> 13) & 1) != 0,
            agg_en: ((b3 >> 12) & 1) != 0,
            sw_seq: (b3 & 0x0FFF) as u16,
            use_rate: ((b7 >> 31) & 1) != 0,
            data_bw: ((b7 >> 28) & 0x03) as u8,
            gi_ltf: ((b7 >> 25) & 0x07) as u8,
            data_rate: ((b7 >> 16) & 0x01FF) as u16,
            dis_data_fb: ((info0 >> 10) & 1) != 0,
            port: ((info0 >> 4) & 0x07) as u8,
            ldpc: ((info0 >> 11) & 1) != 0,
            stbc: ((info0 >> 12) & 1) != 0,
            data_retry_lowest_rate: ((info1 >> 16) & 0x01FF) as u16,
            ampdu_num: (info1 & 0xFF) as u8,
            tx_cnt_lmt_en: ((info1 >> 31) & 1) != 0,
            tx_cnt_lmt: ((info1 >> 25) & 0x3F) as u8,
            ampdu_density: ((info2 >> 18) & 0x07) as u8,
            rts_en: ((info4 >> 27) & 1) != 0,
            hw_rts_en: ((info4 >> 31) & 1) != 0,
            sw_define: (info4 & 0x0F) as u8,
        })
    }
}

/// 8-byte `struct rtw89_pci_tx_wp_info` written inside a TXWD page immediately after
/// `rtw89_txwd_body_v1` (+ `rtw89_txwd_info`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciTxWpInfo {
    /// Primary WP sequence slot (`seq | RTW89_PCI_TXWP_VALID`).
    pub seq0: u16,
    /// Secondary WP sequence slot (0 for single-MPDU submission).
    pub seq1: u16,
    /// Tertiary WP sequence slot (0 for single-MPDU submission).
    pub seq2: u16,
    /// Quaternary WP sequence slot (0 for single-MPDU submission).
    pub seq3: u16,
}

impl Rtw89PciTxWpInfo {
    /// Constructs a valid single-MPDU WP info entry for sequence `seq` (`0..=0x7FFF`).
    pub const fn single_valid(seq: u16) -> Self {
        Self {
            seq0: (seq & 0x7FFF) | RTW89_PCI_TXWP_VALID,
            seq1: 0,
            seq2: 0,
            seq3: 0,
        }
    }

    /// Returns `true` when `seq0` has `RTW89_PCI_TXWP_VALID` set.
    pub const fn is_valid(&self) -> bool {
        (self.seq0 & RTW89_PCI_TXWP_VALID) != 0
    }

    /// Returns the 15-bit WP sequence number stored in `seq0`.
    pub const fn seq(&self) -> u16 {
        self.seq0 & 0x7FFF
    }

    /// Encodes into 8 little-endian bytes.
    pub const fn encode(&self) -> [u8; RTW89_PCI_TXWP_INFO_SIZE] {
        let s0 = self.seq0.to_le_bytes();
        let s1 = self.seq1.to_le_bytes();
        let s2 = self.seq2.to_le_bytes();
        let s3 = self.seq3.to_le_bytes();
        [s0[0], s0[1], s1[0], s1[1], s2[0], s2[1], s3[0], s3[1]]
    }

    /// Decodes 8 little-endian bytes.
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_PCI_TXWP_INFO_SIZE {
            return Err(format!(
                "truncated rtw89 PCIe tx_wp_info: {} < {RTW89_PCI_TXWP_INFO_SIZE}",
                raw.len()
            ));
        }
        Ok(Self {
            seq0: u16::from_le_bytes([raw[0], raw[1]]),
            seq1: u16::from_le_bytes([raw[2], raw[3]]),
            seq2: u16::from_le_bytes([raw[4], raw[5]]),
            seq3: u16::from_le_bytes([raw[6], raw[7]]),
        })
    }
}

/// 6-byte `struct rtw89_pci_tx_addr_info_32_v1` used by RTL8852CE (`rtw89_pci_fill_txaddr_info_v1`).
///
/// Layout:
/// - `length_opt` (`u16`): `length[10:0]` (max `2044`), `high_sel[14:11]` (`dma[35:32]`), `ls[15]`
/// - `dma_low_lsb` (`u16`): `dma[15:0]`
/// - `dma_low_msb` (`u16`): `dma[31:16]`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciTxAddrInfoV1 {
    /// Segment byte length (`1..=2044`, `bits [10:0]`).
    pub length: u16,
    /// Upper 4-bit DMA address selector (`dma[35:32]`, mapped via `R_AX_WP_ADDR_H_SEL0_3..12_15`).
    pub high_sel: u8,
    /// Last segment flag (`BIT(15)`).
    pub last_segment: bool,
    /// Lower 32 bits of the payload DMA physical/bus address.
    pub dma_low: u32,
}

impl Rtw89PciTxAddrInfoV1 {
    /// Reconstructs the 36-bit DMA physical address from `high_sel` and `dma_low`.
    pub const fn dma_addr(&self) -> u64 {
        (self.dma_low as u64) | (((self.high_sel as u64) & 0x0F) << 32)
    }

    /// Encodes into 6 little-endian bytes matching `rtw89_pci_tx_addr_info_32_v1`.
    pub const fn encode(&self) -> [u8; RTW89_PCI_TXADDR_INFO_V1_SIZE] {
        let length_opt: u16 = (self.length & 0x07FF)
            | (((self.high_sel as u16) & 0x0F) << 11)
            | ((self.last_segment as u16) << 15);
        let lo_lsb = (self.dma_low & 0xFFFF) as u16;
        let lo_msb = ((self.dma_low >> 16) & 0xFFFF) as u16;
        let a = length_opt.to_le_bytes();
        let b = lo_lsb.to_le_bytes();
        let c = lo_msb.to_le_bytes();
        [a[0], a[1], b[0], b[1], c[0], c[1]]
    }

    /// Decodes 6 little-endian bytes of `rtw89_pci_tx_addr_info_32_v1`.
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_PCI_TXADDR_INFO_V1_SIZE {
            return Err(format!(
                "truncated rtw89 PCIe tx_addr_info_v1: {} < {RTW89_PCI_TXADDR_INFO_V1_SIZE}",
                raw.len()
            ));
        }
        let length_opt = u16::from_le_bytes([raw[0], raw[1]]);
        let lo_lsb = u16::from_le_bytes([raw[2], raw[3]]) as u32;
        let lo_msb = u16::from_le_bytes([raw[4], raw[5]]) as u32;
        Ok(Self {
            length: length_opt & 0x07FF,
            high_sel: ((length_opt >> 11) & 0x0F) as u8,
            last_segment: ((length_opt >> 15) & 1) != 0,
            dma_low: lo_lsb | (lo_msb << 16),
        })
    }
}

/// Zero-allocation stack helper that splits a contiguous DMA payload
/// `[dma_addr .. dma_addr + payload_len)` into 1..=10 `rtw89_pci_tx_addr_info_32_v1` segments
/// (`<= 2044` bytes each, `last_segment = true` on final) directly into `out`.
///
/// Returns `(bytes_written, entry_count)`, matching upstream `rtw89_pci_fill_txaddr_info_v1`.
pub fn encode_txaddr_info_v1_into(
    dma_addr: u64,
    payload_len: usize,
    out: &mut [u8; 60],
) -> std::result::Result<(usize, u8), String> {
    if payload_len == 0 {
        return Err("TX payload length cannot be zero".to_string());
    }
    let mut remain = payload_len;
    let mut cur_dma = dma_addr;
    let mut offset = 0usize;
    let mut count = 0u8;

    while remain > 0 && (count as usize) < RTW89_TXADDR_INFO_NR_V1 {
        let seg_len = remain.min(RTW89_TXADDR_INFO_LEN_V1_MAX);
        remain -= seg_len;
        let entry = Rtw89PciTxAddrInfoV1 {
            length: seg_len as u16,
            high_sel: ((cur_dma >> 32) & 0x0F) as u8,
            last_segment: remain == 0,
            dma_low: (cur_dma & 0xFFFF_FFFF) as u32,
        };
        out[offset..offset + RTW89_PCI_TXADDR_INFO_V1_SIZE].copy_from_slice(&entry.encode());
        offset += RTW89_PCI_TXADDR_INFO_V1_SIZE;
        cur_dma = cur_dma.wrapping_add(seg_len as u64);
        count += 1;
    }

    if remain != 0 {
        return Err(format!(
            "TX payload length {payload_len} exceeds {} x {RTW89_TXADDR_INFO_LEN_V1_MAX}B V1 addr_info limit",
            RTW89_TXADDR_INFO_NR_V1
        ));
    }
    Ok((offset, count))
}

/// Splits a contiguous DMA payload `[dma_addr .. dma_addr + total_len)` into 1..=10
/// `rtw89_pci_tx_addr_info_32_v1` segments (`<= 2044` bytes each, `last_segment = true` on final),
/// matching upstream `rtw89_pci_fill_txaddr_info_v1`.
pub fn encode_txaddr_info_v1_list(
    dma_addr: u64,
    total_len: usize,
) -> std::result::Result<(Vec<u8>, u8), String> {
    let mut buf = [0u8; 60];
    let (written, count) = encode_txaddr_info_v1_into(dma_addr, total_len, &mut buf)?;
    Ok((buf[..written].to_vec(), count))
}

// ---------------------------------------------------------------------------
// 2. RTL8852CE PCIe RXBD Info, RPQ Release Report (RPP), AX RXD & PHY STS
// ---------------------------------------------------------------------------

/// 4-byte `struct rtw89_pci_rxbd_info` prepended by RTL8852CE hardware at byte 0 of every
/// completed RXQ and RPQ DMA buffer (`rtw89/pci.h:1536-1543`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciRxbdInfo {
    /// Total bytes written by hardware into the RX buffer (including RXD + drv_info + shift + payload,
    /// `bits [13:0]`).
    pub hw_size: u16,
    /// Last segment flag (`BIT(14)`).
    pub ls: bool,
    /// First segment flag (`BIT(15)`).
    pub fs: bool,
    /// 13-bit hardware RX tag (`bits [28:16]`).
    pub tag: u16,
}

impl Rtw89PciRxbdInfo {
    /// Encodes into 4 little-endian bytes.
    pub const fn encode(&self) -> [u8; RTW89_PCI_RXBD_INFO_SIZE] {
        let dword: u32 = ((self.hw_size as u32) & 0x3FFF)
            | ((self.ls as u32) << 14)
            | ((self.fs as u32) << 15)
            | (((self.tag as u32) & 0x1FFF) << 16);
        dword.to_le_bytes()
    }

    /// Decodes 4 little-endian bytes from the start of an RXQ/RPQ DMA buffer.
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_PCI_RXBD_INFO_SIZE {
            return Err(format!(
                "truncated rtw89 PCIe rxbd_info: {} < {RTW89_PCI_RXBD_INFO_SIZE}",
                raw.len()
            ));
        }
        let dword = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        Ok(Self {
            hw_size: (dword & 0x3FFF) as u16,
            ls: ((dword >> 14) & 1) != 0,
            fs: ((dword >> 15) & 1) != 0,
            tag: ((dword >> 16) & 0x1FFF) as u16,
        })
    }
}

/// 4-byte `struct rtw89_pci_rpp_fmt` TX release entry carried inside RPQ buffers on RTL8852CE
/// (`rtw89/pci.h:1506-1514` & `rtw89_pci_parse_rpp`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PciRppFmt {
    /// Station MACID (`bits [7:0]`).
    pub mac_id: u8,
    /// Queue selector (`bits [12:8]`: `0x00` = BE0 -> ACH0, `0x12` = B0_MGMT -> CH8).
    pub qsel: u8,
    /// Hardware TX status (`bits [15:13]`: `0` = OK/acked, `1` = retry limit, `2` = lifetime, `5` = macid drop).
    pub tx_status: u8,
    /// Released WP sequence number (`bits [30:16]`).
    pub seq: u16,
    /// Polluted entry flag (`BIT(31)`).
    pub polluted: bool,
}

impl Rtw89PciRppFmt {
    /// TX status code indicating successful transmission / ACK (`RTW89_TX_DONE = 0`).
    pub const TX_STATUS_DONE: u8 = 0;
    /// TX status code indicating retry limit exceeded (`RTW89_TX_RETRY_LIMIT = 1`).
    pub const TX_STATUS_RETRY_LIMIT: u8 = 1;
    /// TX status code indicating lifetime expired (`RTW89_TX_LIFE_TIME = 2`).
    pub const TX_STATUS_LIFE_TIME: u8 = 2;
    /// TX status code indicating MACID dropped (`RTW89_TX_MACID_DROP = 5`).
    pub const TX_STATUS_MACID_DROP: u8 = 5;

    /// Encodes into 4 little-endian bytes.
    pub const fn encode(&self) -> [u8; RTW89_PCI_RPP_FMT_SIZE] {
        let dword: u32 = (self.mac_id as u32)
            | (((self.qsel as u32) & 0x1F) << 8)
            | (((self.tx_status as u32) & 0x07) << 13)
            | (((self.seq as u32) & 0x7FFF) << 16)
            | ((self.polluted as u32) << 31);
        dword.to_le_bytes()
    }

    /// Decodes 4 little-endian bytes.
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_PCI_RPP_FMT_SIZE {
            return Err(format!(
                "truncated rtw89 PCIe RPP entry: {} < {RTW89_PCI_RPP_FMT_SIZE}",
                raw.len()
            ));
        }
        let dword = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        Ok(Self {
            mac_id: (dword & 0xFF) as u8,
            qsel: ((dword >> 8) & 0x1F) as u8,
            tx_status: ((dword >> 13) & 0x07) as u8,
            seq: ((dword >> 16) & 0x7FFF) as u16,
            polluted: ((dword >> 31) & 1) != 0,
        })
    }

    /// Maps `qsel` onto the RTL8852CE PCIe TX DMA channel (`ACH0 = 0`, `CH8 = 8`, etc.).
    pub const fn tx_dma_channel(&self) -> u8 {
        match self.qsel {
            0x00 => 0,  // BE_0 -> ACH0
            0x01 => 1,  // BK_0 -> ACH1
            0x02 => 2,  // VI_0 -> ACH2
            0x03 => 3,  // VO_0 -> ACH3
            0x12 => 8,  // B0_MGMT -> CH8
            0x11 => 9,  // B0_HI -> CH9
            0x1A => 10, // B1_MGMT -> CH10
            0x19 => 11, // B1_HI -> CH11
            _ => 0,
        }
    }
}

/// Upstream BSD-3-Clause RTL8852C AX short (`16` B) / long (`32` B) RX descriptor
/// (`rtw89/txrx.h:344-428` & `rtw89/core.c:rtw89_core_query_rxdesc`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89RxDescV1 {
    /// Received payload length in bytes (`dw0[13:0]`).
    pub pkt_size: u16,
    /// Padding shift in 2-byte units (`dw0[15:14]`, byte shift = `shift * 2`).
    pub shift: u8,
    /// WLAN header + IV length (`dw0[21:16]`).
    pub wl_hd_iv_len: u8,
    /// Baseband path select (`dw0 BIT(22)`).
    pub bb_sel: bool,
    /// MAC info valid (`dw0 BIT(23)`).
    pub mac_info_valid: bool,
    /// Packet type (`dw0[27:24]`: `0`=Wi-Fi, `1`=PPDU_STAT, `6`=TX_RPT, `10`=C2H).
    pub pkt_type: u8,
    /// Driver info size in 8-byte units (`dw0[30:28]`, byte len = `drv_info_size * 8`).
    pub drv_info_size: u8,
    /// `true` for 32-byte long RXD, `false` for 16-byte short RXD (`dw0 BIT(31)`).
    pub long_rxd: bool,
    /// PPDU type (`dw1[3:0]`).
    pub ppdu_type: u8,
    /// PPDU counter (`dw1[6:4]`).
    pub ppdu_cnt: u8,
    /// Spatial reuse enabled (`dw1 BIT(7)`).
    pub sr_en: bool,
    /// User ID (`dw1[13:8]` on RTL8852C).
    pub user_id: u8,
    /// 9-bit `rtw89` hardware RX data rate (`dw1[24:16]`).
    pub data_rate: u16,
    /// Guard interval / LTF (`dw1[27:25]`).
    pub gi_ltf: u8,
    /// Bandwidth (`dw1[31:29]` on RTL8852C via `AX_RXD_BW_v1_MASK`: `0`=20M, `1`=40M, `2`=80M, `3`=160M).
    pub bw: u8,
    /// 32-bit free-running hardware microsecond counter (`dw2[31:0]`).
    pub freerun_cnt: u32,
    /// Address-1 unicast match (`dw3 BIT(0)`).
    pub a1_match: bool,
    /// Software decryption required (`dw3 BIT(1)`).
    pub sw_dec: bool,
    /// Hardware decrypted (`dw3 BIT(2)`).
    pub hw_dec: bool,
    /// Frame was part of an A-MPDU (`dw3 BIT(3)`).
    pub ampdu: bool,
    /// Hardware CRC-32 / FCS error (`dw3 BIT(9)`).
    pub crc32_err: bool,
    /// Hardware ICV error (`dw3 BIT(10)`).
    pub icv_err: bool,
    /// 802.11 frame type (`dw4[1:0]`, valid when `long_rxd == true`).
    pub frame_type: u8,
    /// Multicast flag (`dw4 BIT(2)`, valid when `long_rxd == true`).
    pub mc: bool,
    /// Broadcast flag (`dw4 BIT(3)`, valid when `long_rxd == true`).
    pub bc: bool,
    /// 12-bit 802.11 sequence number (`dw4[27:16]`, valid when `long_rxd == true`).
    pub seq: u16,
    /// Address CAM index (`dw5[15:8]`, valid when `long_rxd == true`).
    pub addr_cam_id: u8,
    /// Hardware MACID (`dw5[23:16]`, valid when `long_rxd == true`).
    pub mac_id: u8,
    /// Address CAM hit valid (`dw5 BIT(28)`, valid when `long_rxd == true`).
    pub addr_cam_valid: bool,
    /// Security cipher type (`dw7[20:17]`, valid when `long_rxd == true`).
    pub sec_type: u8,
}

impl Rtw89RxDescV1 {
    /// Returns the RX descriptor size in bytes (`32` for long RXD, `16` for short RXD).
    pub const fn rxd_size(&self) -> usize {
        if self.long_rxd {
            RTW89_RX_DESC_SIZE
        } else {
            RTW89_RX_DESC_SHORT_SIZE
        }
    }

    /// Returns the total byte offset from the start of this RXD to the payload start:
    /// `rxd_size + drv_info_size * 8 + shift * 2`.
    pub const fn payload_offset_from_rxd(&self) -> usize {
        self.rxd_size() + ((self.drv_info_size as usize) << 3) + ((self.shift as usize) << 1)
    }

    /// Encodes a 32-byte long AX RXD (`long_rxd` forced/preserved as set in `self.long_rxd`).
    pub fn encode_long(&self) -> [u8; RTW89_RX_DESC_SIZE] {
        let mut w = [0u32; 8];
        w[0] = ((self.pkt_size as u32) & 0x3FFF)
            | (((self.shift as u32) & 0x03) << 14)
            | (((self.wl_hd_iv_len as u32) & 0x3F) << 16)
            | ((self.bb_sel as u32) << 22)
            | ((self.mac_info_valid as u32) << 23)
            | (((self.pkt_type as u32) & 0x0F) << 24)
            | (((self.drv_info_size as u32) & 0x07) << 28)
            | ((self.long_rxd as u32) << 31);
        w[1] = ((self.ppdu_type as u32) & 0x0F)
            | (((self.ppdu_cnt as u32) & 0x07) << 4)
            | ((self.sr_en as u32) << 7)
            | (((self.user_id as u32) & 0x3F) << 8)
            | (((self.data_rate as u32) & 0x01FF) << 16)
            | (((self.gi_ltf as u32) & 0x07) << 25)
            | (((self.bw as u32) & 0x07) << 29);
        w[2] = self.freerun_cnt;
        w[3] = (self.a1_match as u32)
            | ((self.sw_dec as u32) << 1)
            | ((self.hw_dec as u32) << 2)
            | ((self.ampdu as u32) << 3)
            | ((self.crc32_err as u32) << 9)
            | ((self.icv_err as u32) << 10);
        if self.long_rxd {
            w[4] = ((self.frame_type as u32) & 0x03)
                | ((self.mc as u32) << 2)
                | ((self.bc as u32) << 3)
                | (((self.seq as u32) & 0x0FFF) << 16);
            w[5] = ((self.addr_cam_id as u32) << 8)
                | ((self.mac_id as u32) << 16)
                | ((self.addr_cam_valid as u32) << 28);
            w[7] = ((self.sec_type as u32) & 0x0F) << 17;
        }
        let mut out = [0u8; RTW89_RX_DESC_SIZE];
        for (i, word) in w.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Decodes a 16-byte short or 32-byte long RTL8852C AX RXD.
    pub fn decode(raw: &[u8]) -> std::result::Result<Self, String> {
        if raw.len() < RTW89_RX_DESC_SHORT_SIZE {
            return Err(format!(
                "truncated rtw89 AX RXD: {} < {RTW89_RX_DESC_SHORT_SIZE}",
                raw.len()
            ));
        }
        let rd = |idx: usize| -> u32 {
            let off = idx * 4;
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        let dw0 = rd(0);
        let dw1 = rd(1);
        let dw2 = rd(2);
        let dw3 = rd(3);
        let long_rxd = ((dw0 >> 31) & 1) != 0;

        let (frame_type, mc, bc, seq, addr_cam_id, mac_id, addr_cam_valid, sec_type) = if long_rxd {
            if raw.len() < RTW89_RX_DESC_SIZE {
                return Err(format!(
                    "truncated rtw89 AX long RXD: {} < {RTW89_RX_DESC_SIZE}",
                    raw.len()
                ));
            }
            let dw4 = rd(4);
            let dw5 = rd(5);
            let dw7 = rd(7);
            (
                (dw4 & 0x03) as u8,
                ((dw4 >> 2) & 1) != 0,
                ((dw4 >> 3) & 1) != 0,
                ((dw4 >> 16) & 0x0FFF) as u16,
                ((dw5 >> 8) & 0xFF) as u8,
                ((dw5 >> 16) & 0xFF) as u8,
                ((dw5 >> 28) & 1) != 0,
                ((dw7 >> 17) & 0x0F) as u8,
            )
        } else {
            (0, false, false, 0, 0, 0, false, 0)
        };

        Ok(Self {
            pkt_size: (dw0 & 0x3FFF) as u16,
            shift: ((dw0 >> 14) & 0x03) as u8,
            wl_hd_iv_len: ((dw0 >> 16) & 0x3F) as u8,
            bb_sel: ((dw0 >> 22) & 1) != 0,
            mac_info_valid: ((dw0 >> 23) & 1) != 0,
            pkt_type: ((dw0 >> 24) & 0x0F) as u8,
            drv_info_size: ((dw0 >> 28) & 0x07) as u8,
            long_rxd,
            ppdu_type: (dw1 & 0x0F) as u8,
            ppdu_cnt: ((dw1 >> 4) & 0x07) as u8,
            sr_en: ((dw1 >> 7) & 1) != 0,
            user_id: ((dw1 >> 8) & 0x3F) as u8,
            data_rate: ((dw1 >> 16) & 0x01FF) as u16,
            gi_ltf: ((dw1 >> 25) & 0x07) as u8,
            bw: ((dw1 >> 29) & 0x07) as u8,
            freerun_cnt: dw2,
            a1_match: (dw3 & 1) != 0,
            sw_dec: ((dw3 >> 1) & 1) != 0,
            hw_dec: ((dw3 >> 2) & 1) != 0,
            ampdu: ((dw3 >> 3) & 1) != 0,
            crc32_err: ((dw3 >> 9) & 1) != 0,
            icv_err: ((dw3 >> 10) & 1) != 0,
            frame_type,
            mc,
            bc,
            seq,
            addr_cam_id,
            mac_id,
            addr_cam_valid,
            sec_type,
        })
    }
}

/// 8-byte `struct rtw89_phy_sts_hdr` carried inside `RTW89_RX_TYPE_PPDU_STAT` packets for
/// hardware RSSI extraction (`rtw89/txrx.h:460-473`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtw89PhyStsHdr {
    /// IE bitmap (`w0[4:0]`).
    pub ie_map: u8,
    /// Header v2 present (`w0 BIT(5)`).
    pub hdr_2_en: bool,
    /// Valid PHY status (`w0 BIT(7)`).
    pub valid: bool,
    /// Total status length in 8-byte units (`w0[15:8]`).
    pub len_8b: u8,
    /// Raw average RSSI (`w0[31:24]`, dBm = `(rssi_avg >> 1) - 110`).
    pub rssi_avg: u8,
    /// Path A raw RSSI (`w1[7:0]`).
    pub rssi_a: u8,
    /// Path B raw RSSI (`w1[15:8]`).
    pub rssi_b: u8,
}

impl Rtw89PhyStsHdr {
    /// Encodes an 8-byte `rtw89_phy_sts_hdr`.
    pub const fn encode(&self) -> [u8; RTW89_PHY_STS_HDR_SIZE] {
        let w0 = ((self.ie_map as u32) & 0x1F)
            | ((self.hdr_2_en as u32) << 5)
            | ((self.valid as u32) << 7)
            | ((self.len_8b as u32) << 8)
            | ((self.rssi_avg as u32) << 24);
        let w1 = (self.rssi_a as u32) | ((self.rssi_b as u32) << 8);
        let b0 = w0.to_le_bytes();
        let b1 = w1.to_le_bytes();
        [b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3]]
    }

    /// Decodes an 8-byte `rtw89_phy_sts_hdr`.
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < RTW89_PHY_STS_HDR_SIZE {
            return None;
        }
        let w0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let w1 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self {
            ie_map: (w0 & 0x1F) as u8,
            hdr_2_en: ((w0 >> 5) & 1) != 0,
            valid: ((w0 >> 7) & 1) != 0,
            len_8b: ((w0 >> 8) & 0xFF) as u8,
            rssi_avg: ((w0 >> 24) & 0xFF) as u8,
            rssi_a: (w1 & 0xFF) as u8,
            rssi_b: ((w1 >> 8) & 0xFF) as u8,
        })
    }

    /// Converts `rssi_avg` into signed dBm using upstream `RTW89_RSSI_RAW_TO_DBM`.
    pub fn rssi_dbm(&self) -> Option<i8> {
        if !self.valid || self.rssi_avg == 0 {
            return None;
        }
        let dbm = ((self.rssi_avg >> 1) as i16 - 110).clamp(-110, -10);
        Some(dbm as i8)
    }
}

// ---------------------------------------------------------------------------
// 3. Shared Legacy USB/RAL Codec (`Rtw89TxDescRaw` / `Rtw89RxDescRaw`)
// ---------------------------------------------------------------------------

/// Pure wire fields for the 48-byte little-endian `rtw89` TXWD descriptor (kept for
/// `justdrop-radio-usb` and backward-compatible RAL tests).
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
///
/// Words 0..3 follow the exact upstream `rtw89/txrx.h` AX RXD bitfields:
/// - `dw0`: `rxd_len[13:0]`, `shift[15:14]`, `rpkttype[27:24]`, `drv_info_size[30:28]`, `long_rxd[31]`
/// - `dw1`: `data_rate[24:16]`, `gi_ltf[27:25]`, `bw[31:29]` (`AX_RXD_BW_v1_MASK` on 8852C)
/// - `dw2`: `freerun_cnt[31:0]`
/// - `dw3`: `crc32_err BIT(9)`, `icv_err BIT(10)`
/// - `dw6`: software-populated `rssi_dbm` & `channel` for synthetic/mock loopback compatibility
///   (real hardware carries RSSI in `PPDU_STAT` [`Rtw89PhyStsHdr`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89RxDescRaw {
    /// Received 802.11 payload length in bytes.
    pub rxd_len: u16,
    /// Padding shift (`0..=3`, 2-byte units on AX hardware).
    pub shift: u8,
    /// Driver info length in 8-byte units (`0..=7`).
    pub drv_info_size: u8,
    /// Packet type (`0` = Wi-Fi frame).
    pub rpkttype: u8,
    /// `true` for 32-byte long RXD.
    pub long_rxd: bool,
    /// Hardware CRC-32 / FCS error flag (`dw3 BIT(9)`).
    pub crc32_err: bool,
    /// Hardware ICV decryption error flag (`dw3 BIT(10)`).
    pub icv_err: bool,
    /// Channel bandwidth (`0` = 20 MHz, `1` = 40 MHz, `2` = 80 MHz, `dw1[31:29]`).
    pub bw: u8,
    /// Guard interval / LTF mode (`dw1[27:25]`).
    pub gi_ltf: u8,
    /// 9-bit `rtw89` hardware RX rate code (`dw1[24:16]`).
    pub data_rate: u16,
    /// 32-bit free-running microsecond hardware timestamp (`dw2[31:0]`).
    pub freerun_cnt: u32,
    /// Signed RSSI in dBm (synthetic loopback metadata; `0` on raw hardware RXD).
    pub rssi_dbm: i8,
    /// IEEE 802.11 channel number (synthetic loopback metadata; `0` on raw hardware RXD).
    pub channel: u16,
}

impl Rtw89RxDescRaw {
    /// Encodes the descriptor into its 32-byte little-endian upstream AX RXD wire layout.
    pub fn encode(&self) -> [u8; RTW89_RX_DESC_SIZE] {
        let mut words = [0u32; 8];

        words[0] = ((self.rxd_len as u32) & 0x3FFF)
            | (((self.shift as u32) & 0x03) << 14)
            | (((self.rpkttype as u32) & 0x0F) << 24)
            | (((self.drv_info_size as u32) & 0x07) << 28)
            | ((self.long_rxd as u32) << 31);
        words[1] = (((self.data_rate as u32) & 0x01FF) << 16)
            | (((self.gi_ltf as u32) & 0x07) << 25)
            | (((self.bw as u32) & 0x07) << 29);
        words[2] = self.freerun_cnt;
        words[3] = ((self.crc32_err as u32) << 9) | ((self.icv_err as u32) << 10);
        // Word 6 stores synthetic RSSI/channel only for loopback helpers (real silicon leaves it
        // as MAC addr / unused by decoder when `Rtw89RxDescV1` is used).
        words[6] = (self.rssi_dbm as u8 as u32) | ((self.channel as u32) << 8);

        let mut buf = [0u8; RTW89_RX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        buf
    }

    /// Decodes a 32-byte little-endian `rtw89` long RX descriptor using upstream AX bitfields.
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
            drv_info_size: ((words[0] >> 28) & 0x07) as u8,
            rpkttype: ((words[0] >> 24) & 0x0F) as u8,
            long_rxd: ((words[0] >> 31) & 1) != 0,
            crc32_err: ((words[3] >> 9) & 1) != 0,
            icv_err: ((words[3] >> 10) & 1) != 0,
            bw: ((words[1] >> 29) & 0x07) as u8,
            gi_ltf: ((words[1] >> 25) & 0x07) as u8,
            data_rate: ((words[1] >> 16) & 0x01FF) as u16,
            freerun_cnt: words[2],
            rssi_dbm: (words[6] & 0xFF) as u8 as i8,
            channel: ((words[6] >> 8) & 0xFFFF) as u16,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txwd_v1_bitfields_match_upstream_rtw89() {
        let wd = Rtw89TxWdV1 {
            pkt_size: 148,
            wp_offset: 0,
            en_wd_info: true,
            ch_dma: 8,
            hdr_llc_len: 12,
            wd_page: true,
            fw_dl: false,
            addr_info_nr: 1,
            mac_id: 3,
            tid_indicate: false,
            qsel: 0x12,
            bk: false,
            agg_en: false,
            sw_seq: 0x1AB,
            use_rate: true,
            data_bw: 2,
            gi_ltf: 1,
            data_rate: 0x008,
            dis_data_fb: true,
            port: 0,
            ldpc: false,
            stbc: false,
            data_retry_lowest_rate: 0x004,
            ampdu_num: 0,
            tx_cnt_lmt_en: false,
            tx_cnt_lmt: 0,
            ampdu_density: 0,
            rts_en: false,
            hw_rts_en: true,
            sw_define: 5,
        };
        let raw = wd.encode();
        assert_eq!(raw.len(), RTW89_TXWD_V1_FULL_SIZE);

        let w = |idx: usize| {
            u32::from_le_bytes([
                raw[idx * 4],
                raw[idx * 4 + 1],
                raw[idx * 4 + 2],
                raw[idx * 4 + 3],
            ])
        };
        // body0: WD_INFO_EN(22) | CH_DMA=8(19:16) | HDR_LLC_LEN=12(15:11) | WD_PAGE(7)
        assert_eq!(w(0), (1 << 22) | (8 << 16) | (12 << 11) | (1 << 7));
        // body1: ADDR_INFO_NUM=1(31:26)
        assert_eq!(w(1), 1 << 26);
        // body2: MACID=3(30:24) | QSEL=0x12(22:17) | TXPKT_SIZE=148(13:0)
        assert_eq!(w(2), (3 << 24) | (0x12 << 17) | 148);
        // body3: SW_SEQ=0x1AB(11:0)
        assert_eq!(w(3), 0x1AB);
        // body7: USE_RATE_V1(31) | DATA_BW=2(29:28) | GI_LTF=1(27:25) | DATA_RATE=8(24:16)
        assert_eq!(w(7), (1 << 31) | (2 << 28) | (1 << 25) | (8 << 16));
        // info0: DISDATAFB(10)
        assert_eq!(w(8), 1 << 10);
        // info1: DATA_RTY_LOWEST_RATE=4(24:16)
        assert_eq!(w(9), 4 << 16);
        // info4: HW_RTS_EN(31) | SW_DEFINE=5(3:0)
        assert_eq!(w(12), (1 << 31) | 5);

        assert_eq!(Rtw89TxWdV1::decode(&raw).expect("decode txwd v1"), wd);
    }

    #[test]
    fn tx_wp_info_and_addr_info_v1_match_upstream_rtw89() {
        let wp = Rtw89PciTxWpInfo::single_valid(42);
        let wp_raw = wp.encode();
        assert_eq!(wp_raw.len(), 8);
        assert_eq!(u16::from_le_bytes([wp_raw[0], wp_raw[1]]), 42 | (1 << 15));
        let wp_dec = Rtw89PciTxWpInfo::decode(&wp_raw).expect("decode wp");
        assert!(wp_dec.is_valid());
        assert_eq!(wp_dec.seq(), 42);

        // Multi-segment > 2044 bytes splits cleanly into 2 entries with LS on entry 1.
        let dma = 0x0000_0003_1234_5000u64;
        let mut stack_buf = [0u8; 60];
        let (written, stack_nr) =
            encode_txaddr_info_v1_into(dma, 2500, &mut stack_buf).expect("stack encode");
        let (encoded, nr) = encode_txaddr_info_v1_list(dma, 2500).expect("encode addr_info");
        assert_eq!((written, stack_nr), (12, 2));
        assert_eq!(nr, 2);
        assert_eq!(&stack_buf[..written], encoded.as_slice());
        assert!(encode_txaddr_info_v1_into(dma, 0, &mut stack_buf).is_err());
        assert!(encode_txaddr_info_v1_into(dma, 20_441, &mut stack_buf).is_err());
        let e0 = Rtw89PciTxAddrInfoV1::decode(&encoded[0..6]).expect("e0");
        let e1 = Rtw89PciTxAddrInfoV1::decode(&encoded[6..12]).expect("e1");
        assert_eq!(e0.length, 2044);
        assert!(!e0.last_segment);
        assert_eq!(e0.dma_addr(), dma);
        assert_eq!(e1.length, 456);
        assert!(e1.last_segment);
        assert_eq!(e1.dma_addr(), dma + 2044);
    }

    #[test]
    fn rxbd_info_rpp_and_rxd_v1_match_upstream_rtw89() {
        let rxbd_info = Rtw89PciRxbdInfo {
            hw_size: 256,
            ls: true,
            fs: true,
            tag: 0x123,
        };
        let info_raw = rxbd_info.encode();
        assert_eq!(info_raw.len(), 4);
        assert_eq!(
            u32::from_le_bytes(info_raw),
            256 | (1 << 14) | (1 << 15) | (0x123 << 16)
        );
        assert_eq!(Rtw89PciRxbdInfo::decode(&info_raw).expect("dec"), rxbd_info);

        let rpp = Rtw89PciRppFmt {
            mac_id: 2,
            qsel: 0x12,
            tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
            seq: 17,
            polluted: false,
        };
        let rpp_raw = rpp.encode();
        assert_eq!(rpp_raw.len(), 4);
        assert_eq!(Rtw89PciRppFmt::decode(&rpp_raw).expect("dec rpp"), rpp);
        assert_eq!(rpp.tx_dma_channel(), 8);

        let rxd = Rtw89RxDescV1 {
            pkt_size: 300,
            shift: 1,
            wl_hd_iv_len: 24,
            bb_sel: false,
            mac_info_valid: true,
            pkt_type: 0,
            drv_info_size: 2,
            long_rxd: true,
            ppdu_type: 3,
            ppdu_cnt: 5,
            sr_en: false,
            user_id: 1,
            data_rate: 0x189,
            gi_ltf: 2,
            bw: 2,
            freerun_cnt: 0x1234_5678,
            a1_match: true,
            sw_dec: false,
            hw_dec: false,
            ampdu: true,
            crc32_err: true,
            icv_err: false,
            frame_type: 2,
            mc: false,
            bc: false,
            seq: 99,
            addr_cam_id: 1,
            mac_id: 0,
            addr_cam_valid: true,
            sec_type: 0,
        };
        let rxd_raw = rxd.encode_long();
        let dw0 = u32::from_le_bytes([rxd_raw[0], rxd_raw[1], rxd_raw[2], rxd_raw[3]]);
        let dw1 = u32::from_le_bytes([rxd_raw[4], rxd_raw[5], rxd_raw[6], rxd_raw[7]]);
        let dw2 = u32::from_le_bytes([rxd_raw[8], rxd_raw[9], rxd_raw[10], rxd_raw[11]]);
        let dw3 = u32::from_le_bytes([rxd_raw[12], rxd_raw[13], rxd_raw[14], rxd_raw[15]]);
        assert_eq!((dw0 >> 28) & 0x07, 2); // DRV_INFO_SIZE = dw0[30:28]
        assert_eq!((dw0 >> 24) & 0x0F, 0); // RPKT_TYPE = dw0[27:24]
        assert_eq!((dw0 >> 14) & 0x03, 1); // SHIFT = dw0[15:14]
        assert_eq!((dw1 >> 16) & 0x01FF, 0x189); // DATA_RATE = dw1[24:16]
        assert_eq!((dw1 >> 29) & 0x07, 2); // BW_v1 = dw1[31:29]
        assert_eq!(dw2, 0x1234_5678); // FREERUN = dw2
        assert_eq!((dw3 >> 9) & 1, 1); // CRC32_ERR = dw3 BIT(9)
        assert_eq!(rxd.payload_offset_from_rxd(), 32 + 16 + 2);
        assert_eq!(Rtw89RxDescV1::decode(&rxd_raw).expect("dec rxd"), rxd);
    }
}
