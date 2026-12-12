// SPDX-License-Identifier: BSD-2-Clause
//! Clean-room BSD-2-Clause Realtek **RTL8821AE (`10EC:8821`, 802.11ac 1x1 PCIe)** user-mode
//! PCIe radio driver implementing [`PcieRadioDriver`] over UMDF 2 `driver/regproxy`.
//!
//! ## Key Hardware Invariants
//! - **Strict 32-bit (`< 4 GiB`) DMA**: All descriptor rings and packet slots are allocated via
//!   [`RegProxyTransport::alloc_dma_32bit`] and individually sized `<= 4,096` bytes so both
//!   Windows 11 2 MiB AWE and fragmented Windows 10 single-page 4 KiB AWE slabs succeed.
//! - **64-byte PCIe TX Descriptor (`r21ae_tx_desc`)**: 10 software DWORDs (`0x00..0x27`, with
//!   `txbufsize` at DW7 `[15:0]`) followed by PCIe DMA `txbufaddr` at DW10 (`0x28`) and
//!   `nextdescaddr` at DW12 (`0x30`).
//! - **32-byte PCIe RX Descriptor (`rtwn_rx_stat_pci`)**: 6 MAC status DWORDs (`0x00..0x17`)
//!   followed by `rxbufaddr` at DW6 (`0x18`) and `rxbufaddr64 = 0` at DW7 (`0x1C`). C2H reports
//!   (`RXDW2_RPT_C2H`) are filtered out before 802.11 delivery.
//! - **Hardware DMA Kill-Switch**: [`Rtl8821aePcieDriver::stop`] and [`Drop`] always disable
//!   interrupts (`0x0B0`/`0x0B8`), stop PCIe queues (`0x0301 = 0xFF`), clear `REG_CR`, power off,
//!   and invoke [`RegProxyTransport::reset_dma`] before freeing any DMA memory.

use crate::abi::{
    REGPROXY_DMA_FLAG_ZERO_INIT, REGPROXY_FLAG_BATCH_IOCTL, REGPROXY_FLAG_IRQ_SUPPORTED,
    REGPROXY_IRQ_SIGNALED, RegProxyBatchOp,
};
use crate::device::{ChipSupportTier, PcieChipset, REALTEK_PCI_VENDOR_ID, RTL8821AE_PCI_DEVICE_ID};
use crate::error::{PcieRadioError, Result};
use crate::firmware::VerifiedPcieFirmware;
use crate::regproxy::{DmaAllocation, MockRegProxyTransport, RegProxyTransport};
use crate::rtl8821ae_efuse::{Rtl8821aeEfuse, is_valid_unicast_mac, read_rtl8821ae_efuse};
use crate::rtl8821ae_regs::{
    HIMR0_BEDOK, HIMR0_MGNTDOK, HIMR0_RDU, HIMR0_ROK, HIMR1_RXERR, HIMR1_RXFOVW, PCIE_POLL_BEQ,
    PCIE_POLL_MGQ, R21AE_PHY_STATUS_BYTES, R21AE_RX_DESC_SIZE, R21AE_TX_DESC_SIZE,
    R21AE_TX_SW_DESC_SIZE, RCR_AAP, RCR_AB, RCR_ACF, RCR_ADF, RCR_AM, RCR_AMF, RCR_APM,
    RCR_APP_ICV, RCR_APP_MIC, RCR_APP_PHYSTS, RCR_APPFCS, RCR_DIS_CHK_14, RCR_HTC_LOC_CTRL,
    RCR_VHT_ACK, REG_BCNQ_DESA, REG_BEQ_DESA, REG_BKQ_DESA, REG_BSSID0, REG_HIMR0, REG_HIMR1,
    REG_HISR0, REG_HISR1, REG_HQ_DESA, REG_MACID0, REG_MAR, REG_MGQ_DESA, REG_PCIE_CTRL_REG,
    REG_RCR, REG_RX_DESA, REG_RXFLTMAP0, REG_RXFLTMAP1, REG_RXFLTMAP2, REG_VIQ_DESA, REG_VOQ_DESA,
    RIDX_HT_MCS0, RIDX_OFDM6, RIDX_OFDM12, RIDX_OFDM24, RIDX_OFDM54, RIDX_VHT_1SS_MCS0,
    RXDW0_CRCERR, RXDW0_EOR, RXDW0_ICVERR, RXDW0_INFOSZ_MASK, RXDW0_INFOSZ_SHIFT, RXDW0_OWN,
    RXDW0_PHYST, RXDW0_PKTLEN_MASK, RXDW0_SHIFT_MASK, RXDW0_SHIFT_SHIFT, RXDW2_RPT_C2H,
    RXDW3_RATE_MASK, RXDW4_BW_MASK, RXDW4_BW_SHIFT, TX_FLAGS0_BMCAST, TX_FLAGS0_FSG, TX_FLAGS0_LSG,
    TX_FLAGS0_OWN, TXDW1_QSEL_BE, TXDW1_QSEL_MGNT, TXDW1_RAID_11AC_1, TXDW1_RAID_11G,
    TXDW1_RAID_11GN_1, TXDW2_AGGBK, TXDW3_DISDATAFB, TXDW3_DRVRATE, TXDW4_RETRY_LMT_ENA,
    TXDW5_DATA_BW_SHIFT, TXDW5_DATA_SHORT,
};
use crate::rtl8821ae_rf::{
    Rtl8821aeFwHeader, board_config_from_efuse, extend_rx_tsf_us, init_bb_and_rf_rtl8821ae,
    init_mac_and_llt_rtl8821ae, load_firmware_rtl8821ae, power_off_rtl8821ae, power_on_rtl8821ae,
    read_tsf_us_rtl8821ae, run_iq_calib_rtl8821ae, set_rfe_type_rtl8821ae, tune_channel_rtl8821ae,
};
use crate::rtl8821ae_tables::Rtl8821aeBoardConfig;
use crate::rtw89_pci::{
    PcieChipInfo, PcieRadioCounters, PcieRadioDriver, all_dual_band_channels, is_awdl_action_frame,
    strip_fcs_if_present, validate_channel_bandwidth,
};
use justdrop_radio_proto::{
    AWDL_BSSID, BackendKind, Band, BlockAckConfig, ChannelBandwidth, DEFAULT_RING_CAPACITY,
    FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN, RadioCapabilities, RadioFrame,
    validate_unicast_mac,
};
use std::sync::Mutex;

/// Compact per-slot DMA buffer size (exact 4 KiB page for Windows 10 4 KiB AWE compatibility).
pub const RTL8821AE_DMA_SLOT_BYTES: usize = 4096;

/// Number of RX descriptor slots (`32 * 32B = 1 KiB` desc ring + `32 * 4 KiB` buffers).
pub const RTL8821AE_RX_RING_LEN: usize = 32;

/// Number of Management / AWDL Action TX descriptor slots (`8 * 64B = 512B` desc ring + `8 * 4 KiB`).
pub const RTL8821AE_TX_MGMT_RING_LEN: usize = 8;

/// Number of Best-Effort Data TX descriptor slots (`16 * 64B = 1 KiB` desc ring + `16 * 4 KiB`).
pub const RTL8821AE_TX_BE_RING_LEN: usize = 16;

/// Default locally-administered fallback station MAC when eFuse MAC is unprogrammed.
const FALLBACK_STATION_MAC: [u8; 6] = [0x02, 0x00, 0x88, 0x21, 0xAE, 0x01];

/// Enabled primary interrupt mask on `REG_HIMR0` (`0x00B0`).
const RTL8821AE_HIMR0_ENABLE: u32 = HIMR0_ROK | HIMR0_RDU | HIMR0_BEDOK | HIMR0_MGNTDOK;

/// Enabled extended interrupt mask on `REG_HIMR1` (`0x00B8`).
const RTL8821AE_HIMR1_ENABLE: u32 = HIMR1_RXFOVW | HIMR1_RXERR;

/// Hardware-accurate 64-byte RTL8821AE PCIe TX descriptor (`struct r21ae_tx_desc`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtl8821aeTxDesc {
    /// DW0 bits `[15:0]`: 802.11 payload byte length.
    pub pktlen: u16,
    /// DW0 bits `[23:16]`: MAC TX descriptor header offset (`40` bytes = 10 DWORDs).
    pub offset: u8,
    /// DW0 bits `[31:24]`: ownership and segmentation flags (`OWN | FSG | LSG | BMCAST`).
    pub flags0: u8,
    /// DW1: MACID `[5:0]`, QSEL `[12:8]`, RAID `[20:16]`, CIPHER `[23:22]`.
    pub txdw1: u32,
    /// DW2: aggregation control (`AGGBK`).
    pub txdw2: u32,
    /// DW3: driver rate override (`DRVRATE`), fallback disable (`DISDATAFB`).
    pub txdw3: u32,
    /// DW4: data rate index `[6:0]`, fallback limit `[12:8]`, retry limit.
    pub txdw4: u32,
    /// DW5: data bandwidth `[6:5]` (`0=20M, 1=40M, 2=80M`), short GI (`bit 4`).
    pub txdw5: u32,
    /// DW6: MBSSID `[15:12]`.
    pub txdw6: u32,
    /// DW7 bits `[15:0]`: DMA TX buffer byte length (`== pktlen`).
    pub txbufsize: u16,
    /// DW7 bits `[31:16]`: upper 16 bits of DW7.
    pub txdw7_hi: u16,
    /// DW8: hardware sequence enable (`bit 15`).
    pub txdw8: u32,
    /// DW9: explicit 12-bit 802.11 sequence number in bits `[23:12]`.
    pub txdw9: u32,
    /// DW10 (`offset 0x28`): 32-bit physical PCIe DMA address of TX payload buffer.
    pub txbufaddr: u32,
    /// DW11 (`offset 0x2C`): high 32 bits of TX buffer address (always `0` on 32-bit RTL8821AE).
    pub txbufaddr64: u32,
    /// DW12 (`offset 0x30`): 32-bit physical PCIe DMA address of next TX descriptor in ring.
    pub nextdescaddr: u32,
    /// DW13 (`offset 0x34`): high 32 bits of next descriptor address (always `0`).
    pub nextdescaddr64: u32,
}

impl Rtl8821aeTxDesc {
    /// Serializes this descriptor into the exact 64-byte little-endian hardware layout.
    pub fn to_le_bytes(&self) -> [u8; R21AE_TX_DESC_SIZE] {
        let dw0 =
            (self.pktlen as u32) | ((self.offset as u32) << 16) | ((self.flags0 as u32) << 24);
        let dw7 = (self.txbufsize as u32) | ((self.txdw7_hi as u32) << 16);
        let words = [
            dw0,
            self.txdw1,
            self.txdw2,
            self.txdw3,
            self.txdw4,
            self.txdw5,
            self.txdw6,
            dw7,
            self.txdw8,
            self.txdw9,
            self.txbufaddr,
            self.txbufaddr64,
            self.nextdescaddr,
            self.nextdescaddr64,
        ];
        let mut out = [0u8; R21AE_TX_DESC_SIZE];
        for (i, w) in words.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Parses a 64-byte little-endian RTL8821AE PCIe TX descriptor.
    pub fn from_le_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() < R21AE_TX_DESC_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "short RTL8821AE TX descriptor: {} < {R21AE_TX_DESC_SIZE}",
                raw.len()
            )));
        }
        let dw = |idx: usize| -> u32 {
            let off = idx * 4;
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        let dw0 = dw(0);
        let dw7 = dw(7);
        Ok(Self {
            pktlen: (dw0 & 0xFFFF) as u16,
            offset: ((dw0 >> 16) & 0xFF) as u8,
            flags0: ((dw0 >> 24) & 0xFF) as u8,
            txdw1: dw(1),
            txdw2: dw(2),
            txdw3: dw(3),
            txdw4: dw(4),
            txdw5: dw(5),
            txdw6: dw(6),
            txbufsize: (dw7 & 0xFFFF) as u16,
            txdw7_hi: ((dw7 >> 16) & 0xFFFF) as u16,
            txdw8: dw(8),
            txdw9: dw(9),
            txbufaddr: dw(10),
            txbufaddr64: dw(11),
            nextdescaddr: dw(12),
            nextdescaddr64: dw(13),
        })
    }
}

/// Hardware-accurate 32-byte RTL8821AE PCIe RX descriptor (`struct rtwn_rx_stat_pci`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rtl8821aeRxDesc {
    /// DW0: packet length `[13:0]`, CRC/ICV error, info size `[19:16]`, shift `[25:24]`, PHYST, EOR, OWN.
    pub rxdw0: u32,
    /// DW1: MACID, AMSDU, AMPDU, multicast/broadcast flags.
    pub rxdw1: u32,
    /// DW2: sequence/frag info and `R12A_RXDW2_RPT_C2H` (`bit 28`).
    pub rxdw2: u32,
    /// DW3: hardware RX rate index `[6:0]`.
    pub rxdw3: u32,
    /// DW4: short GI/preamble, LDPC, STBC, bandwidth `[5:4]`.
    pub rxdw4: u32,
    /// DW5: 32-bit low TSF microsecond timestamp.
    pub tsf_low: u32,
    /// DW6 (`offset 0x18`): 32-bit physical PCIe DMA address of RX data buffer.
    pub rxbufaddr: u32,
    /// DW7 (`offset 0x1C`): high 32 bits of RX buffer address (always `0`).
    pub rxbufaddr64: u32,
}

impl Rtl8821aeRxDesc {
    /// Serializes this RX descriptor into its 32-byte little-endian hardware layout.
    pub fn to_le_bytes(&self) -> [u8; R21AE_RX_DESC_SIZE] {
        let mut out = [0u8; R21AE_RX_DESC_SIZE];
        out[0..4].copy_from_slice(&self.rxdw0.to_le_bytes());
        out[4..8].copy_from_slice(&self.rxdw1.to_le_bytes());
        out[8..12].copy_from_slice(&self.rxdw2.to_le_bytes());
        out[12..16].copy_from_slice(&self.rxdw3.to_le_bytes());
        out[16..20].copy_from_slice(&self.rxdw4.to_le_bytes());
        out[20..24].copy_from_slice(&self.tsf_low.to_le_bytes());
        out[24..28].copy_from_slice(&self.rxbufaddr.to_le_bytes());
        out[28..32].copy_from_slice(&self.rxbufaddr64.to_le_bytes());
        out
    }

    /// Parses a 32-byte little-endian RTL8821AE PCIe RX descriptor.
    pub fn from_le_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() < R21AE_RX_DESC_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "short RTL8821AE RX descriptor: {} < {R21AE_RX_DESC_SIZE}",
                raw.len()
            )));
        }
        let dw = |idx: usize| -> u32 {
            let off = idx * 4;
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        Ok(Self {
            rxdw0: dw(0),
            rxdw1: dw(1),
            rxdw2: dw(2),
            rxdw3: dw(3),
            rxdw4: dw(4),
            tsf_low: dw(5),
            rxbufaddr: dw(6),
            rxbufaddr64: dw(7),
        })
    }

    /// Creates an armed RX descriptor owned by hardware (`OWN = 1`).
    pub const fn armed(buf_phys_32: u32, buf_len: usize, is_end_of_ring: bool) -> Self {
        let eor = if is_end_of_ring { RXDW0_EOR } else { 0 };
        Self {
            rxdw0: ((buf_len as u32) & RXDW0_PKTLEN_MASK) | eor | RXDW0_OWN,
            rxdw1: 0,
            rxdw2: 0,
            rxdw3: 0,
            rxdw4: 0,
            tsf_low: 0,
            rxbufaddr: buf_phys_32,
            rxbufaddr64: 0,
        }
    }
}

/// Maps RAL [`FrameMeta`] to an RTL8821AE hardware rate index (`if_rtwn_ridx.h`) and RAID.
pub fn rtl8821ae_encode_rate(meta: &FrameMeta, is_mgmt_or_mcast: bool) -> (u8, u32) {
    if is_mgmt_or_mcast || meta.flags.contains(FrameFlags::AWDL_ACTION) {
        let ridx = match meta.rate_mbps {
            0..=6 => RIDX_OFDM6,
            7..=12 => RIDX_OFDM12,
            13..=24 => RIDX_OFDM24,
            _ => RIDX_OFDM12,
        };
        return (ridx, TXDW1_RAID_11G);
    }
    if meta.flags.contains(FrameFlags::VHT) {
        let mcs = match meta.rate_mbps {
            0..=30 => 0,
            31..=65 => 1,
            66..=100 => 2,
            101..=140 => 3,
            141..=190 => 4,
            191..=250 => 5,
            251..=300 => 6,
            301..=360 => 7,
            361..=410 => 8,
            _ => 9,
        };
        return (RIDX_VHT_1SS_MCS0 + mcs, TXDW1_RAID_11AC_1);
    }
    if meta.flags.contains(FrameFlags::HT) {
        let mcs = match meta.rate_mbps {
            0..=15 => 0,
            16..=30 => 1,
            31..=45 => 2,
            46..=65 => 3,
            66..=90 => 4,
            91..=115 => 5,
            116..=135 => 6,
            _ => 7,
        };
        return (RIDX_HT_MCS0 + mcs, TXDW1_RAID_11GN_1);
    }
    let ridx = match meta.rate_mbps {
        0..=6 => RIDX_OFDM6,
        7..=12 => RIDX_OFDM12,
        13..=24 => RIDX_OFDM24,
        25..=54 => RIDX_OFDM54,
        _ => RIDX_OFDM24,
    };
    (ridx, TXDW1_RAID_11G)
}

/// Converts an RTL8821AE hardware rate index + bandwidth to approximate Mbps for [`FrameMeta`].
pub fn rtl8821ae_decode_rate_mbps(ridx: u8, bw: ChannelBandwidth) -> u16 {
    let bw_mult = match bw {
        ChannelBandwidth::Mhz20 => 1u16,
        ChannelBandwidth::Mhz40 => 2u16,
        ChannelBandwidth::Mhz80 => 4u16,
    };
    match ridx {
        0 => 1,
        1 => 2,
        2 => 6,
        3 => 11,
        4 => 6,
        5 => 9,
        6 => 12,
        7 => 18,
        8 => 24,
        9 => 36,
        10 => 48,
        11 => 54,
        12..=19 => {
            const HT_20: [u16; 8] = [7, 14, 21, 28, 43, 57, 65, 72];
            HT_20[(ridx - 12) as usize] * bw_mult.min(2)
        }
        44..=53 => {
            const VHT_20: [u16; 10] = [7, 14, 21, 28, 43, 57, 65, 72, 86, 96];
            VHT_20[(ridx - 44) as usize] * bw_mult
        }
        _ => 12,
    }
}

/// Extracts RSSI in dBm from a 32-byte RTL8821A RX PHY status block (`r21a_get_rssi_cck` /
/// `r88e_get_rssi_ofdm`).
pub fn decode_rtl8821ae_rssi_dbm(physt: &[u8], ridx: u8) -> i8 {
    if physt.len() < 6 {
        return -52;
    }
    if ridx <= 3 {
        // CCK RSSI (`r21a_rx.c:r21a_get_rssi_cck`): cfosho[0] is at byte offset 5.
        let b = physt[5];
        let lna_idx = (b & 0xE0) >> 5;
        let mut rssi = -6i16 - 2 * ((b & 0x1F) as i16);
        match lna_idx {
            5 => rssi -= 32,
            4 => rssi -= 24,
            2 => rssi -= 11,
            1 => rssi += 5,
            0 => rssi += 21,
            _ => {}
        }
        rssi.clamp(-100, 0) as i8
    } else {
        // OFDM/HT/VHT RSSI (`r88e_rx.c:r88e_get_rssi_ofdm`): pwdb_all at byte offset 4.
        let raw = ((physt[4] >> 1) & 0x7F) as i16 - 110;
        raw.clamp(-100, 0) as i8
    }
}

/// Builds a 64-byte [`Rtl8821aeTxDesc`] for `payload` + `meta` without requiring ring state.
pub fn build_rtl8821ae_tx_desc(
    meta: &FrameMeta,
    payload: &[u8],
    txbufaddr: u32,
    nextdescaddr: u32,
    set_own: bool,
) -> Result<(Rtl8821aeTxDesc, bool)> {
    if payload.len() < 10
        || payload.len() > MAX_FRAME_PAYLOAD_LEN
        || payload.len() > RTL8821AE_DMA_SLOT_BYTES
    {
        return Err(PcieRadioError::Descriptor(format!(
            "invalid RTL8821AE TX payload length {} (expected 10..={})",
            payload.len(),
            MAX_FRAME_PAYLOAD_LEN.min(RTL8821AE_DMA_SLOT_BYTES)
        )));
    }
    let fc0 = payload[0];
    let frame_type = (fc0 >> 2) & 0x03;
    let is_mgmt = frame_type == 0 || frame_type == 1;
    let is_mcast = (payload[4] & 0x01) != 0;
    let use_mgmt_q = is_mgmt || is_mcast || meta.flags.contains(FrameFlags::AWDL_ACTION);

    let (ridx, raid) = rtl8821ae_encode_rate(meta, use_mgmt_q);
    let qsel = if use_mgmt_q {
        TXDW1_QSEL_MGNT
    } else {
        TXDW1_QSEL_BE
    };
    let macid: u32 = if is_mcast { 1 } else { 0 };

    let mut flags0 = TX_FLAGS0_FSG | TX_FLAGS0_LSG;
    if is_mcast {
        flags0 |= TX_FLAGS0_BMCAST;
    }
    if set_own {
        flags0 |= TX_FLAGS0_OWN;
    }

    let txdw1 = (macid & 0x3F) | ((qsel & 0x1F) << 8) | ((raid & 0x1F) << 16);
    let txdw2 = TXDW2_AGGBK;
    let mut txdw3 = TXDW3_DRVRATE;
    if meta.flags.contains(FrameFlags::INJECT_NO_ACK) || is_mcast {
        txdw3 |= TXDW3_DISDATAFB;
    }

    let mut txdw4 = (ridx as u32 & 0x7F) | (0x1F << 8);
    if !is_mcast && !meta.flags.contains(FrameFlags::INJECT_NO_ACK) {
        txdw4 |= TXDW4_RETRY_LMT_ENA | (7u32 << 18);
    }

    let bw_code: u32 = if use_mgmt_q || ridx < RIDX_HT_MCS0 {
        0
    } else {
        match meta.bandwidth {
            ChannelBandwidth::Mhz20 => 0,
            ChannelBandwidth::Mhz40 => 1,
            ChannelBandwidth::Mhz80 => {
                if ridx >= RIDX_VHT_1SS_MCS0 {
                    2
                } else {
                    1
                }
            }
        }
    };
    let mut txdw5 = bw_code << TXDW5_DATA_BW_SHIFT;
    if meta.flags.contains(FrameFlags::SHORT_GI) && ridx >= RIDX_HT_MCS0 {
        txdw5 |= TXDW5_DATA_SHORT;
    }

    let seqno = if payload.len() >= 24 {
        (u16::from_le_bytes([payload[22], payload[23]]) >> 4) & 0x0FFF
    } else {
        0
    };
    let txdw9 = (seqno as u32) << 12;

    let desc = Rtl8821aeTxDesc {
        pktlen: payload.len() as u16,
        offset: R21AE_TX_SW_DESC_SIZE as u8,
        flags0,
        txdw1,
        txdw2,
        txdw3,
        txdw4,
        txdw5,
        txdw6: 0,
        txbufsize: payload.len() as u16,
        txdw7_hi: 0,
        txdw8: 0,
        txdw9,
        txbufaddr,
        txbufaddr64: 0,
        nextdescaddr,
        nextdescaddr64: 0,
    };
    Ok((desc, use_mgmt_q))
}

struct TxRingState {
    desc_ring: DmaAllocation,
    slots: Vec<DmaAllocation>,
    head: usize,
    tail: usize,
    queued: usize,
}

impl TxRingState {
    fn len(&self) -> usize {
        self.slots.len()
    }

    fn desc_phys_at(&self, idx: usize) -> u32 {
        (self.desc_ring.device_addr + (idx * R21AE_TX_DESC_SIZE) as u64) as u32
    }
}

struct RxRingState {
    desc_ring: DmaAllocation,
    slots: Vec<DmaAllocation>,
    cur: usize,
}

struct Rtl8821aeRings {
    rx: RxRingState,
    tx_mgmt: TxRingState,
    tx_be: TxRingState,
    dummy_tx_desc: DmaAllocation,
}

struct Rtl8821aeRuntime {
    rings: Option<Rtl8821aeRings>,
    counters: PcieRadioCounters,
    current_channel: u16,
    current_bw: ChannelBandwidth,
    station_mac: [u8; 6],
    sniffer_mode: bool,
    fw_loaded: bool,
    running: bool,
    last_iqk_band_5ghz: Option<bool>,
    iqk_runs: u64,
    hisr_rdu_count: u64,
    hisr_rxfovw_count: u64,
}

/// Clean-room BSD-2-Clause Realtek **RTL8821AE (`10EC:8821`)** PCIe driver over UMDF 2 `regproxy`.
pub struct Rtl8821aePcieDriver<T: RegProxyTransport> {
    transport: T,
    bar_index: u8,
    bar_length: u64,
    supports_batch_ioctl: bool,
    supports_irq: bool,
    efuse: Rtl8821aeEfuse,
    board: Rtl8821aeBoardConfig,
    fw_header: Option<Rtl8821aeFwHeader>,
    runtime: Mutex<Rtl8821aeRuntime>,
}

impl<T: RegProxyTransport> Rtl8821aePcieDriver<T> {
    /// Opens an RTL8821AE (`10EC:8821`) adapter over `transport`, verifies PCI IDs, and reads
    /// its hardware eFuse metadata without allocating any DMA buffers yet.
    pub fn open(transport: T) -> Result<Self> {
        let info = transport.device_info()?;
        if info.vendor_id != REALTEK_PCI_VENDOR_ID || info.device_id != RTL8821AE_PCI_DEVICE_ID {
            return Err(PcieRadioError::UnsupportedDevice {
                vendor_id: info.vendor_id,
                device_id: info.device_id,
            });
        }

        let efuse = read_rtl8821ae_efuse(&transport)?;
        let board = board_config_from_efuse(&transport, &efuse)?;
        let station_mac = efuse.mac_address.unwrap_or(FALLBACK_STATION_MAC);
        let counters = PcieRadioCounters {
            last_rssi_dbm: -52,
            ..Default::default()
        };

        Ok(Self {
            transport,
            bar_index: info.bar_index,
            bar_length: info.bar_length,
            supports_batch_ioctl: (info.flags & REGPROXY_FLAG_BATCH_IOCTL) != 0,
            supports_irq: (info.flags & REGPROXY_FLAG_IRQ_SUPPORTED) != 0,
            efuse,
            board,
            fw_header: None,
            runtime: Mutex::new(Rtl8821aeRuntime {
                rings: None,
                counters,
                current_channel: 149,
                current_bw: ChannelBandwidth::Mhz80,
                station_mac,
                sniffer_mode: false,
                fw_loaded: false,
                running: false,
                last_iqk_band_5ghz: None,
                iqk_runs: 0,
                hisr_rdu_count: 0,
                hisr_rxfovw_count: 0,
            }),
        })
    }

    /// Returns the chipset enum variant (`PcieChipset::Rtl8821ae`).
    pub const fn chipset(&self) -> PcieChipset {
        PcieChipset::Rtl8821ae
    }

    /// Borrows the underlying `RegProxyTransport`.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns the mapped primary BAR index.
    pub const fn bar_index(&self) -> u8 {
        self.bar_index
    }

    /// Returns the mapped primary BAR length in bytes.
    pub const fn bar_length(&self) -> u64 {
        self.bar_length
    }

    /// Returns whether `IOCTL_REGPROXY_BATCH_REG` is supported by the transport.
    pub const fn supports_batch_ioctl(&self) -> bool {
        self.supports_batch_ioctl
    }

    /// Returns whether `IOCTL_REGPROXY_WAIT_IRQ` is supported by the transport.
    pub const fn supports_irq(&self) -> bool {
        self.supports_irq
    }

    /// Borrows the parsed hardware eFuse snapshot (including per-channel TX power tables).
    pub const fn efuse(&self) -> &Rtl8821aeEfuse {
        &self.efuse
    }

    /// Borrows the resolved RF board configuration (external PA/LNA, BT coex, RFE option).
    pub const fn board_config(&self) -> &Rtl8821aeBoardConfig {
        &self.board
    }

    /// Returns the number of Path A IQ calibrations executed since open (initial + band switches).
    pub fn iqk_runs(&self) -> u64 {
        self.runtime.lock().map(|r| r.iqk_runs).unwrap_or(0)
    }

    /// Returns observed `(HIMR0_RDU, HIMR1_RXFOVW)` RX descriptor/FIFO overflow interrupt counts.
    pub fn rx_overflow_counters(&self) -> (u64, u64) {
        self.runtime
            .lock()
            .map(|r| (r.hisr_rdu_count, r.hisr_rxfovw_count))
            .unwrap_or((0, 0))
    }

    /// Waits up to `timeout_ms` ms for an RTL8821AE RX interrupt
    /// (`HIMR0_ROK | HIMR0_RDU | HIMR1_RXFOVW`) via [`RegProxyTransport::wait_irq`] when
    /// [`REGPROXY_FLAG_IRQ_SUPPORTED`] is advertised.
    ///
    /// Returns `Ok(true)` if an RX interrupt was signaled, or `Ok(false)` on timeout or when
    /// interrupt delivery is unsupported by the underlying transport.
    pub fn wait_for_rx_irq(&self, timeout_ms: u32) -> Result<bool> {
        self.wait_for_rx_irq_impl(timeout_ms)
    }

    fn wait_for_rx_irq_impl(&self, timeout_ms: u32) -> Result<bool> {
        if !self.supports_irq {
            return Ok(false);
        }
        let mask = HIMR0_ROK | HIMR0_RDU | HIMR1_RXFOVW;
        let irq = self.transport.wait_irq(timeout_ms, mask)?;
        if irq.status == REGPROXY_IRQ_SIGNALED {
            if (irq.isr_value & (HIMR0_RDU | HIMR1_RXFOVW)) != 0
                && let Ok(mut rt) = self.runtime.lock()
            {
                if (irq.isr_value & HIMR0_RDU) != 0 {
                    rt.hisr_rdu_count = rt.hisr_rdu_count.saturating_add(1);
                }
                if (irq.isr_value & HIMR1_RXFOVW) != 0 {
                    rt.hisr_rxfovw_count = rt.hisr_rxfovw_count.saturating_add(1);
                }
            }
            return Ok((irq.isr_value & mask) != 0);
        }
        Ok(false)
    }

    /// Returns the permanent MAC decoded from eFuse, if valid.
    pub fn efuse_mac(&self) -> Option<[u8; 6]> {
        self.efuse.mac_address
    }

    /// Returns the currently active station MAC address.
    pub fn station_mac(&self) -> [u8; 6] {
        self.runtime
            .lock()
            .map(|r| r.station_mac)
            .unwrap_or(FALLBACK_STATION_MAC)
    }

    /// Returns the RFE option byte decoded from eFuse.
    pub const fn rfe_type(&self) -> u8 {
        self.board.rfe_option
    }

    /// Returns the parsed 8051 firmware header after [`Self::init_and_load_firmware`].
    pub const fn firmware_header(&self) -> Option<Rtl8821aeFwHeader> {
        self.fw_header
    }

    /// Enables or disables RF sniffer/monitor mode (also accepting control frames if enabled).
    pub fn set_sniffer_mode(&mut self, enabled: bool) {
        if let Ok(mut rt) = self.runtime.lock() {
            rt.sniffer_mode = enabled;
        }
    }

    fn free_dma_handles(&self, desc: DmaAllocation, slots: &[DmaAllocation]) {
        let _ = self.transport.free_dma(desc.handle);
        for slot in slots {
            let _ = self.transport.free_dma(slot.handle);
        }
    }

    fn alloc_ring_buffers(
        &self,
        ring_len: usize,
        desc_size: usize,
    ) -> Result<(DmaAllocation, Vec<DmaAllocation>)> {
        let desc_ring = self.transport.alloc_dma_32bit(
            (ring_len * desc_size) as u32,
            256,
            REGPROXY_DMA_FLAG_ZERO_INIT,
        )?;
        let mut slots = Vec::with_capacity(ring_len);
        for _ in 0..ring_len {
            match self.transport.alloc_dma_32bit(
                RTL8821AE_DMA_SLOT_BYTES as u32,
                256,
                REGPROXY_DMA_FLAG_ZERO_INIT,
            ) {
                Ok(slot) => slots.push(slot),
                Err(err) => {
                    self.free_dma_handles(desc_ring, &slots);
                    return Err(err);
                }
            }
        }
        Ok((desc_ring, slots))
    }

    fn alloc_tx_ring(&self, ring_len: usize) -> Result<TxRingState> {
        let (desc_ring, slots) = self.alloc_ring_buffers(ring_len, R21AE_TX_DESC_SIZE)?;
        // Link every descriptor's DW12 (`nextdescaddr`) into a closed 32-bit ring in ONE DMA write.
        let mut table = Vec::with_capacity(ring_len * R21AE_TX_DESC_SIZE);
        for idx in 0..ring_len {
            let next_phys = (desc_ring.device_addr
                + (((idx + 1) % ring_len) * R21AE_TX_DESC_SIZE) as u64)
                as u32;
            table.extend_from_slice(
                &Rtl8821aeTxDesc {
                    nextdescaddr: next_phys,
                    ..Default::default()
                }
                .to_le_bytes(),
            );
        }
        if let Err(err) = self.transport.write_dma(desc_ring.handle, 0, &table) {
            self.free_dma_handles(desc_ring, &slots);
            return Err(err);
        }
        Ok(TxRingState {
            desc_ring,
            slots,
            head: 0,
            tail: 0,
            queued: 0,
        })
    }

    /// Publishes descriptor tail words (DW1+) BEFORE DW0 (`OWN = 1`), matching FreeBSD
    /// `rtwn_pci_setup_rx_desc` / `r21ae_tx_postsetup` so DMA never sees `OWN` prematurely.
    fn write_desc_ordered(&self, desc_handle: u32, desc_off: u32, bytes: &[u8]) -> Result<()> {
        self.transport
            .write_dma(desc_handle, desc_off + 4, &bytes[4..])?;
        self.transport
            .write_dma(desc_handle, desc_off, &bytes[0..4])?;
        Ok(())
    }

    fn write_rx_desc_ordered(
        &self,
        desc_handle: u32,
        desc_off: u32,
        desc: &Rtl8821aeRxDesc,
    ) -> Result<()> {
        self.write_desc_ordered(desc_handle, desc_off, &desc.to_le_bytes())
    }

    fn write_tx_desc_ordered(
        &self,
        desc_handle: u32,
        desc_off: u32,
        desc: &Rtl8821aeTxDesc,
    ) -> Result<()> {
        self.write_desc_ordered(desc_handle, desc_off, &desc.to_le_bytes())
    }

    fn alloc_rx_ring(&self, ring_len: usize) -> Result<RxRingState> {
        let (desc_ring, slots) = self.alloc_ring_buffers(ring_len, R21AE_RX_DESC_SIZE)?;
        // Hardware RX DMA is disabled during ring init, so arm the full RX ring in ONE DMA write.
        let mut table = Vec::with_capacity(ring_len * R21AE_RX_DESC_SIZE);
        for (idx, slot) in slots.iter().enumerate() {
            let desc = Rtl8821aeRxDesc::armed(
                slot.device_addr as u32,
                RTL8821AE_DMA_SLOT_BYTES,
                idx + 1 == ring_len,
            );
            table.extend_from_slice(&desc.to_le_bytes());
        }
        if let Err(err) = self.transport.write_dma(desc_ring.handle, 0, &table) {
            self.free_dma_handles(desc_ring, &slots);
            return Err(err);
        }
        Ok(RxRingState {
            desc_ring,
            slots,
            cur: 0,
        })
    }

    fn allocate_all_rings(&self) -> Result<Rtl8821aeRings> {
        let rx = self.alloc_rx_ring(RTL8821AE_RX_RING_LEN)?;
        let tx_mgmt = match self.alloc_tx_ring(RTL8821AE_TX_MGMT_RING_LEN) {
            Ok(r) => r,
            Err(err) => {
                self.free_dma_handles(rx.desc_ring, &rx.slots);
                return Err(err);
            }
        };
        let tx_be = match self.alloc_tx_ring(RTL8821AE_TX_BE_RING_LEN) {
            Ok(r) => r,
            Err(err) => {
                self.free_dma_handles(rx.desc_ring, &rx.slots);
                self.free_dma_handles(tx_mgmt.desc_ring, &tx_mgmt.slots);
                return Err(err);
            }
        };
        let dummy_res = (|| -> Result<DmaAllocation> {
            let dummy_tx_desc = self.transport.alloc_dma_32bit(
                R21AE_TX_DESC_SIZE as u32,
                256,
                REGPROXY_DMA_FLAG_ZERO_INIT,
            )?;
            let dummy = Rtl8821aeTxDesc {
                nextdescaddr: dummy_tx_desc.device_addr as u32,
                ..Default::default()
            };
            if let Err(err) =
                self.transport
                    .write_dma(dummy_tx_desc.handle, 0, &dummy.to_le_bytes())
            {
                let _ = self.transport.free_dma(dummy_tx_desc.handle);
                return Err(err);
            }
            Ok(dummy_tx_desc)
        })();
        let dummy_tx_desc = match dummy_res {
            Ok(d) => d,
            Err(err) => {
                self.free_dma_handles(rx.desc_ring, &rx.slots);
                self.free_dma_handles(tx_mgmt.desc_ring, &tx_mgmt.slots);
                self.free_dma_handles(tx_be.desc_ring, &tx_be.slots);
                return Err(err);
            }
        };
        Ok(Rtl8821aeRings {
            rx,
            tx_mgmt,
            tx_be,
            dummy_tx_desc,
        })
    }

    fn program_ring_base_addrs(&self, rings: &Rtl8821aeRings) -> Result<()> {
        let dummy_addr = rings.dummy_tx_desc.device_addr as u32;
        let pairs = [
            (REG_BCNQ_DESA, dummy_addr),
            (REG_HQ_DESA, dummy_addr),
            (REG_MGQ_DESA, rings.tx_mgmt.desc_ring.device_addr as u32),
            (REG_VOQ_DESA, dummy_addr),
            (REG_VIQ_DESA, dummy_addr),
            (REG_BEQ_DESA, rings.tx_be.desc_ring.device_addr as u32),
            (REG_BKQ_DESA, dummy_addr),
            (REG_RX_DESA, rings.rx.desc_ring.device_addr as u32),
        ];
        // Clear upper 32-bit DESA half (`reg + 4`) first so a warm driver switch from a
        // 64-bit OEM driver never leaves stale high address bits active; execute in 1 batch IOCTL.
        let mut ops = [RegProxyBatchOp::default(); 16];
        for (i, &(reg, low_addr)) in pairs.iter().enumerate() {
            ops[i * 2] = RegProxyBatchOp::write32(reg + 4, 0);
            ops[i * 2 + 1] = RegProxyBatchOp::write32(reg, low_addr);
        }
        self.transport.batch_reg(&mut ops)
    }

    fn program_mac_and_rx_filter(&self, mac: [u8; 6], sniffer_mode: bool) -> Result<()> {
        let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let hi = u16::from_le_bytes([mac[4], mac[5]]);
        let bssid_lo =
            u32::from_le_bytes([AWDL_BSSID[0], AWDL_BSSID[1], AWDL_BSSID[2], AWDL_BSSID[3]]);
        let bssid_hi = u16::from_le_bytes([AWDL_BSSID[4], AWDL_BSSID[5]]);
        let mut rcr = RCR_DIS_CHK_14
            | RCR_VHT_ACK
            | RCR_AAP
            | RCR_APM
            | RCR_AM
            | RCR_AB
            | RCR_ADF
            | RCR_AMF
            | RCR_HTC_LOC_CTRL
            | RCR_APP_PHYSTS
            | RCR_APP_ICV
            | RCR_APP_MIC
            | RCR_APPFCS;
        if sniffer_mode {
            rcr |= RCR_ACF;
        }
        let mut ops = [
            RegProxyBatchOp::write32(REG_MACID0, lo),
            RegProxyBatchOp::write16(REG_MACID0 + 4, hi),
            RegProxyBatchOp::write32(REG_BSSID0, bssid_lo),
            RegProxyBatchOp::write16(REG_BSSID0 + 4, bssid_hi),
            RegProxyBatchOp::write32(REG_MAR, 0xFFFF_FFFF),
            RegProxyBatchOp::write32(REG_MAR + 4, 0xFFFF_FFFF),
            RegProxyBatchOp::write16(REG_RXFLTMAP0, 0xFFFF),
            RegProxyBatchOp::write16(REG_RXFLTMAP1, if sniffer_mode { 0xFFFF } else { 0x0000 }),
            RegProxyBatchOp::write16(REG_RXFLTMAP2, 0xFFFF),
            RegProxyBatchOp::write32(REG_RCR, rcr),
        ];
        self.transport.batch_reg(&mut ops)
    }

    fn reclaim_tx_ring(&self, ring: &mut TxRingState) -> Result<usize> {
        let mut reclaimed = 0usize;
        let mut raw = [0u8; 4];
        while ring.queued > 0 {
            let off = (ring.tail * R21AE_TX_DESC_SIZE) as u32;
            self.transport
                .read_dma(ring.desc_ring.handle, off, &mut raw)?;
            if (raw[3] & TX_FLAGS0_OWN) != 0 {
                break;
            }
            ring.tail = (ring.tail + 1) % ring.len();
            ring.queued -= 1;
            reclaimed += 1;
        }
        Ok(reclaimed)
    }

    fn free_rings_locked(&self, rings: Rtl8821aeRings) {
        self.free_dma_handles(rings.rx.desc_ring, &rings.rx.slots);
        self.free_dma_handles(rings.tx_mgmt.desc_ring, &rings.tx_mgmt.slots);
        self.free_dma_handles(rings.tx_be.desc_ring, &rings.tx_be.slots);
        let _ = self.transport.free_dma(rings.dummy_tx_desc.handle);
    }

    fn decode_rx_packet_parts(
        desc: &Rtl8821aeRxDesc,
        buf: &[u8],
        channel: u16,
        hw_tsf_us: u64,
        counters: Option<&mut PcieRadioCounters>,
    ) -> Result<Option<RadioFrame>> {
        if (desc.rxdw2 & RXDW2_RPT_C2H) != 0 {
            if let Some(c) = counters {
                c.c2h_packets = c.c2h_packets.saturating_add(1);
            }
            return Ok(None);
        }
        if (desc.rxdw0 & (RXDW0_CRCERR | RXDW0_ICVERR)) != 0 {
            if let Some(c) = counters {
                c.crc_err_packets = c.crc_err_packets.saturating_add(1);
            }
            return Ok(None);
        }
        let pktlen = (desc.rxdw0 & RXDW0_PKTLEN_MASK) as usize;
        let infosz = (((desc.rxdw0 & RXDW0_INFOSZ_MASK) >> RXDW0_INFOSZ_SHIFT) as usize) * 8;
        let shift = ((desc.rxdw0 & RXDW0_SHIFT_MASK) >> RXDW0_SHIFT_SHIFT) as usize;
        let frame_start = shift + infosz;
        let frame_end = frame_start.saturating_add(pktlen);
        if pktlen < 10 || frame_end > buf.len() {
            return Err(PcieRadioError::Descriptor(format!(
                "RTL8821AE RX length out of bounds: shift={shift} infosz={infosz} pktlen={pktlen} buf={}",
                buf.len()
            )));
        }

        let ridx = (desc.rxdw3 & RXDW3_RATE_MASK) as u8;
        let bw = match (desc.rxdw4 & RXDW4_BW_MASK) >> RXDW4_BW_SHIFT {
            1 => ChannelBandwidth::Mhz40,
            2 => ChannelBandwidth::Mhz80,
            _ => ChannelBandwidth::Mhz20,
        };
        let has_physt = (desc.rxdw0 & RXDW0_PHYST) != 0 && infosz >= 6;
        let rssi_dbm = if has_physt {
            decode_rtl8821ae_rssi_dbm(&buf[shift..shift + infosz], ridx)
        } else {
            -52
        };

        let raw_dot11 = &buf[frame_start..frame_end];
        let payload = strip_fcs_if_present(raw_dot11, true).to_vec();
        let is_awdl = is_awdl_action_frame(&payload);

        let mut flags = FrameFlags::NONE;
        if is_awdl {
            flags |= FrameFlags::AWDL_ACTION;
        }
        if ridx >= RIDX_VHT_1SS_MCS0 {
            flags |= FrameFlags::VHT;
        } else if ridx >= RIDX_HT_MCS0 {
            flags |= FrameFlags::HT;
        }

        if let Some(c) = counters {
            c.rx_packets = c.rx_packets.saturating_add(1);
            if is_awdl {
                c.awdl_action_frames = c.awdl_action_frames.saturating_add(1);
            }
            if has_physt {
                c.ppdu_stat_packets = c.ppdu_stat_packets.saturating_add(1);
                c.last_rssi_dbm = rssi_dbm;
            }
        }

        let meta = FrameMeta {
            timestamp_us: extend_rx_tsf_us(hw_tsf_us, desc.tsf_low),
            channel,
            bandwidth: bw,
            rssi_dbm,
            rate_mbps: rtl8821ae_decode_rate_mbps(ridx, bw),
            flags,
            payload_len: payload.len() as u32,
            crc32: 0,
        };
        Ok(Some(RadioFrame { meta, payload }))
    }
}

impl<T: RegProxyTransport> Drop for Rtl8821aePcieDriver<T> {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl<T: RegProxyTransport> PcieRadioDriver for Rtl8821aePcieDriver<T> {
    fn chip_info(&self) -> PcieChipInfo {
        PcieChipInfo {
            chipset: PcieChipset::Rtl8821ae,
            name: "RTL8821AE",
            family: "rtwn",
            vendor_id: REALTEK_PCI_VENDOR_ID,
            device_id: RTL8821AE_PCI_DEVICE_ID,
            tx_desc_size: R21AE_TX_DESC_SIZE,
            rx_desc_size: R21AE_RX_DESC_SIZE,
            txbd_size: R21AE_TX_DESC_SIZE,
            rxbd_size: R21AE_RX_DESC_SIZE,
            supports_he: false,
            supports_eht: false,
            support_tier: ChipSupportTier::BringupReady,
        }
    }

    fn capabilities(&self) -> RadioCapabilities {
        RadioCapabilities {
            chip_name: "Realtek RTL8821AE (10EC:8821, Experimental)".to_string(),
            backend_kind: BackendKind::Pcie,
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
            supports_he: false,
            max_ampdu_len: 65_535,
            max_frame_size: RTL8821AE_DMA_SLOT_BYTES as u32,
            tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            mac_address: self.station_mac(),
        }
    }

    fn init_and_load_firmware(&mut self, fw: &VerifiedPcieFirmware) -> Result<()> {
        if fw.chipset != PcieChipset::Rtl8821ae {
            return Err(PcieRadioError::InvalidState(format!(
                "RTL8821AE driver cannot load {} firmware",
                fw.chipset
            )));
        }

        // Stop any stale PCIe DMA queues before power/init cycle.
        let _ = self.transport.write8(REG_PCIE_CTRL_REG + 1, 0xFF);
        power_on_rtl8821ae(&self.transport)?;
        let hdr = load_firmware_rtl8821ae(&self.transport, &fw.data)?;
        self.fw_header = Some(hdr);

        init_mac_and_llt_rtl8821ae(&self.transport)?;
        init_bb_and_rf_rtl8821ae(&self.transport, &self.board)?;
        set_rfe_type_rtl8821ae(&self.transport, &self.board)?;

        let (channel, bw, mac, sniffer) = {
            let rt = self
                .runtime
                .lock()
                .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
            (
                rt.current_channel,
                rt.current_bw,
                rt.station_mac,
                rt.sniffer_mode,
            )
        };

        self.program_mac_and_rx_filter(mac, sniffer)?;
        tune_channel_rtl8821ae(
            &self.transport,
            &self.board,
            &self.efuse.tx_power,
            channel,
            bw,
        )?;
        let is_5ghz = channel > 14;
        let iqk_ok = run_iq_calib_rtl8821ae(&self.transport, is_5ghz)?;
        // FreeBSD `r21a_pci_attach.c` sets `sc_lc_calib = rtwn_nop_softc` on RTL8821AE because
        // `init_bb_and_rf_rtl8821ae` already executed RTL8821A's RF-table LC calibration in
        // `RTL8821A_RF_SEG5` (`0xB4 = 0x1214C`, `0x18 = 0x1F12A`, 100 ms, `0x18 = 0x1712A`).

        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
        rt.fw_loaded = true;
        if iqk_ok {
            rt.last_iqk_band_5ghz = Some(is_5ghz);
            rt.iqk_runs = rt.iqk_runs.saturating_add(1);
        }
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        validate_channel_bandwidth(channel, bw)?;
        let (fw_loaded, last_iqk_band_5ghz) = {
            let rt = self
                .runtime
                .lock()
                .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
            (rt.fw_loaded, rt.last_iqk_band_5ghz)
        };
        let is_5ghz = channel > 14;
        let mut ran_iqk = false;
        if fw_loaded {
            tune_channel_rtl8821ae(
                &self.transport,
                &self.board,
                &self.efuse.tx_power,
                channel,
                bw,
            )?;
            if last_iqk_band_5ghz != Some(is_5ghz) {
                ran_iqk = run_iq_calib_rtl8821ae(&self.transport, is_5ghz)?;
            }
        }
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
        rt.current_channel = channel;
        rt.current_bw = bw;
        if ran_iqk {
            rt.last_iqk_band_5ghz = Some(is_5ghz);
            rt.iqk_runs = rt.iqk_runs.saturating_add(1);
        }
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        validate_unicast_mac(mac).map_err(|e| PcieRadioError::InvalidState(e.to_string()))?;
        if !is_valid_unicast_mac(mac) {
            return Err(PcieRadioError::InvalidState(
                "invalid unicast MAC address".to_string(),
            ));
        }
        let (fw_loaded, sniffer) = {
            let mut rt = self
                .runtime
                .lock()
                .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
            rt.station_mac = mac;
            (rt.fw_loaded, rt.sniffer_mode)
        };
        if fw_loaded {
            self.program_mac_and_rx_filter(mac, sniffer)?;
        }
        Ok(())
    }

    fn configure_block_ack(&mut self, _config: BlockAckConfig) -> Result<()> {
        // RTL8821AE transmits single MPDUs (`TXDW2_AGGBK`) and relies on host-side reorder.
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
        if !rt.fw_loaded {
            return Err(PcieRadioError::InvalidState(
                "RTL8821AE firmware must be loaded before start()".to_string(),
            ));
        }
        if rt.running {
            return Ok(());
        }

        // Keep all PCIe queues paused while programming ring base addresses.
        self.transport.write8(REG_PCIE_CTRL_REG + 1, 0xFF)?;
        let rings = self.allocate_all_rings()?;
        let arm_res = (|| -> Result<()> {
            self.program_ring_base_addrs(&rings)?;
            self.program_mac_and_rx_filter(rt.station_mac, rt.sniffer_mode)?;
            let mut enable_ops = [
                RegProxyBatchOp::write32(REG_HISR0, 0xFFFF_FFFF),
                RegProxyBatchOp::write32(REG_HISR1, 0xFFFF_FFFF),
                RegProxyBatchOp::write32(REG_HIMR0, RTL8821AE_HIMR0_ENABLE),
                RegProxyBatchOp::write32(REG_HIMR1, RTL8821AE_HIMR1_ENABLE),
                RegProxyBatchOp::write8(REG_PCIE_CTRL_REG + 1, 0x00),
            ];
            self.transport.batch_reg(&mut enable_ops)
        })();
        if let Err(err) = arm_res {
            let _ = self.transport.write8(REG_PCIE_CTRL_REG + 1, 0xFF);
            self.free_rings_locked(rings);
            return Err(err);
        }

        rt.rings = Some(rings);
        rt.running = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
        let was_active = rt.running || rt.rings.is_some();
        rt.running = false;
        rt.last_iqk_band_5ghz = None;
        let rings = rt.rings.take();
        drop(rt);

        if was_active {
            let _ = power_off_rtl8821ae(&self.transport);
            let reset_res = self.transport.reset_dma();
            if let Some(r) = rings {
                self.free_rings_locked(r);
            }
            reset_res?;
        }
        Ok(())
    }

    fn encode_tx_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<Vec<u8>> {
        let (desc, _use_mgmt) = build_rtl8821ae_tx_desc(meta, payload, 0, 0, true)?;
        let mut buf = Vec::with_capacity(R21AE_TX_DESC_SIZE + payload.len());
        buf.extend_from_slice(&desc.to_le_bytes());
        buf.extend_from_slice(payload);
        Ok(buf)
    }

    fn decode_rx_frame(&self, raw_dma_packet: &[u8]) -> Result<Vec<RadioFrame>> {
        if raw_dma_packet.len() < R21AE_RX_DESC_SIZE {
            return Err(PcieRadioError::Descriptor(format!(
                "short RTL8821AE RX packet: {} < {R21AE_RX_DESC_SIZE}",
                raw_dma_packet.len()
            )));
        }
        let desc = Rtl8821aeRxDesc::from_le_bytes(&raw_dma_packet[..R21AE_RX_DESC_SIZE])?;
        let ch = self
            .runtime
            .lock()
            .map(|r| r.current_channel)
            .unwrap_or(149);
        let hw_tsf_us = read_tsf_us_rtl8821ae(&self.transport).unwrap_or(0);
        match Self::decode_rx_packet_parts(
            &desc,
            &raw_dma_packet[R21AE_RX_DESC_SIZE..],
            ch,
            hw_tsf_us,
            None,
        )? {
            Some(frame) => Ok(vec![frame]),
            None => Ok(Vec::new()),
        }
    }

    fn transmit_frame(&self, meta: &FrameMeta, payload: &[u8]) -> Result<()> {
        self.transmit_frames_batch(&[(*meta, payload)])
            .map(|_| ())
            .map_err(|(_, e)| e)
    }

    fn transmit_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, PcieRadioError)> {
        if frames.is_empty() {
            return Ok(0);
        }
        let mut rt = self.runtime.lock().map_err(|_| {
            (
                0,
                PcieRadioError::InvalidState("runtime lock poisoned".to_string()),
            )
        })?;
        if !rt.running {
            return Err((
                0,
                PcieRadioError::InvalidState("RTL8821AE driver is not started".to_string()),
            ));
        }

        // First reclaim any completed descriptors across both rings.
        if let Some(ref mut rings) = rt.rings {
            let mgmt_done = self
                .reclaim_tx_ring(&mut rings.tx_mgmt)
                .map_err(|e| (0, e))?;
            let be_done = self.reclaim_tx_ring(&mut rings.tx_be).map_err(|e| (0, e))?;
            let done_total = (mgmt_done + be_done) as u64;
            rt.counters.rpq_reclaimed = rt.counters.rpq_reclaimed.saturating_add(done_total);
            rt.counters.rpq_tx_done = rt.counters.rpq_tx_done.saturating_add(done_total);
        }

        let mut submitted = 0usize;
        let mut kick_mask: u16 = 0;

        for (meta, payload) in frames {
            let (preview_desc, use_mgmt_q) =
                build_rtl8821ae_tx_desc(meta, payload, 0, 0, true).map_err(|e| (submitted, e))?;
            let rings = rt.rings.as_mut().ok_or_else(|| {
                (
                    submitted,
                    PcieRadioError::InvalidState("RTL8821AE rings not allocated".to_string()),
                )
            })?;
            let ring = if use_mgmt_q {
                &mut rings.tx_mgmt
            } else {
                &mut rings.tx_be
            };
            if ring.queued >= ring.len() - 1 {
                rt.counters.tx_ring_full = rt.counters.tx_ring_full.saturating_add(1);
                if kick_mask != 0 {
                    let _ = self.transport.write16(REG_PCIE_CTRL_REG, kick_mask);
                }
                return Err((submitted, PcieRadioError::RingFull));
            }

            let idx = ring.head;
            let next_idx = (idx + 1) % ring.len();
            let slot = ring.slots[idx];
            let next_phys = ring.desc_phys_at(next_idx);

            // 1. Copy 802.11 frame bytes into the 32-bit DMA payload slot.
            self.transport
                .write_dma(slot.handle, 0, payload)
                .map_err(|e| (submitted, e))?;

            // 2. Write 64-byte TX descriptor publishing DW1..DW15 before DW0 (`OWN = 1`).
            let mut desc = preview_desc;
            desc.txbufaddr = slot.device_addr as u32;
            desc.nextdescaddr = next_phys;
            self.write_tx_desc_ordered(
                ring.desc_ring.handle,
                (idx * R21AE_TX_DESC_SIZE) as u32,
                &desc,
            )
            .map_err(|e| (submitted, e))?;

            ring.head = next_idx;
            ring.queued += 1;
            submitted += 1;

            kick_mask |= if use_mgmt_q {
                PCIE_POLL_MGQ
            } else {
                PCIE_POLL_BEQ
            };
            rt.counters.tx_ok = rt.counters.tx_ok.saturating_add(1);
            if use_mgmt_q {
                rt.counters.tx_mgmt_ok = rt.counters.tx_mgmt_ok.saturating_add(1);
            } else {
                rt.counters.tx_be_ok = rt.counters.tx_be_ok.saturating_add(1);
            }
        }

        if kick_mask != 0 {
            self.transport
                .write16(REG_PCIE_CTRL_REG, kick_mask)
                .map_err(|e| (submitted, e))?;
        }
        Ok(submitted)
    }

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("runtime lock poisoned".to_string()))?;
        if !rt.running {
            return Ok(Vec::new());
        }

        // Read & write-1-to-clear (`W1C`) pending interrupt status (`r88ee_get_intr_status`).
        let mut hisr_ops = [
            RegProxyBatchOp::read32(REG_HISR0),
            RegProxyBatchOp::read32(REG_HISR1),
        ];
        self.transport.batch_reg(&mut hisr_ops)?;
        let hisr0 = hisr_ops[0].value;
        let hisr1 = hisr_ops[1].value;
        let mut ack_ops = [RegProxyBatchOp::default(); 2];
        let mut ack_len = 0usize;
        if hisr0 != 0 && hisr0 != 0xFFFF_FFFF {
            ack_ops[ack_len] = RegProxyBatchOp::write32(REG_HISR0, hisr0);
            ack_len += 1;
            if (hisr0 & HIMR0_RDU) != 0 {
                rt.hisr_rdu_count = rt.hisr_rdu_count.saturating_add(1);
                tracing::debug!(
                    hisr0 = format_args!("{hisr0:#010x}"),
                    rdu_count = rt.hisr_rdu_count,
                    "RTL8821AE RX descriptor unavailable (HIMR0_RDU)"
                );
            }
        }
        if hisr1 != 0 && hisr1 != 0xFFFF_FFFF {
            ack_ops[ack_len] = RegProxyBatchOp::write32(REG_HISR1, hisr1);
            ack_len += 1;
            if (hisr1 & HIMR1_RXFOVW) != 0 {
                rt.hisr_rxfovw_count = rt.hisr_rxfovw_count.saturating_add(1);
                tracing::debug!(
                    hisr1 = format_args!("{hisr1:#010x}"),
                    rxfovw_count = rt.hisr_rxfovw_count,
                    "RTL8821AE RX FIFO overflow (HIMR1_RXFOVW)"
                );
            }
        }
        if ack_len > 0 {
            self.transport.batch_reg(&mut ack_ops[..ack_len])?;
        }

        let channel = rt.current_channel;
        let mut frames = Vec::new();
        let mut desc_raw = [0u8; R21AE_RX_DESC_SIZE];
        let mut slot_buf = [0u8; RTL8821AE_DMA_SLOT_BYTES];
        let mut hw_tsf_us: Option<u64> = None;

        for _ in 0..RTL8821AE_RX_RING_LEN {
            let (cur, desc_handle, slot_handle, slot_phys, ring_len) = {
                let Some(ref rings) = rt.rings else {
                    break;
                };
                let cur = rings.rx.cur;
                let slot = rings.rx.slots[cur];
                (
                    cur,
                    rings.rx.desc_ring.handle,
                    slot.handle,
                    slot.device_addr as u32,
                    rings.rx.slots.len(),
                )
            };

            let desc_off = (cur * R21AE_RX_DESC_SIZE) as u32;
            self.transport
                .read_dma(desc_handle, desc_off, &mut desc_raw)?;
            let desc = Rtl8821aeRxDesc::from_le_bytes(&desc_raw)?;
            if (desc.rxdw0 & RXDW0_OWN) != 0 {
                break;
            }

            let tsf_now = match hw_tsf_us {
                Some(tsf) => tsf,
                None => {
                    let tsf = read_tsf_us_rtl8821ae(&self.transport)?;
                    hw_tsf_us = Some(tsf);
                    tsf
                }
            };

            let pktlen = (desc.rxdw0 & RXDW0_PKTLEN_MASK) as usize;
            let infosz = (((desc.rxdw0 & RXDW0_INFOSZ_MASK) >> RXDW0_INFOSZ_SHIFT) as usize) * 8;
            let shift = ((desc.rxdw0 & RXDW0_SHIFT_MASK) >> RXDW0_SHIFT_SHIFT) as usize;
            let total_len = shift.saturating_add(infosz).saturating_add(pktlen);
            if total_len > 0 && total_len <= slot_buf.len() {
                self.transport
                    .read_dma(slot_handle, 0, &mut slot_buf[..total_len])?;
                if let Ok(Some(frame)) = Self::decode_rx_packet_parts(
                    &desc,
                    &slot_buf[..total_len],
                    channel,
                    tsf_now,
                    Some(&mut rt.counters),
                ) {
                    frames.push(frame);
                }
            }

            // Re-arm descriptor back to hardware ownership (DW1..DW7 before DW0 `OWN = 1`).
            let rearmed =
                Rtl8821aeRxDesc::armed(slot_phys, RTL8821AE_DMA_SLOT_BYTES, cur + 1 == ring_len);
            self.write_rx_desc_ordered(desc_handle, desc_off, &rearmed)?;

            if let Some(ref mut rings) = rt.rings {
                rings.rx.cur = (cur + 1) % ring_len;
                rt.counters.rxq_hw_idx = rings.rx.cur as u16;
            }
        }

        Ok(frames)
    }

    fn supports_irq(&self) -> bool {
        self.supports_irq
    }

    fn wait_for_rx_irq(&self, timeout_ms: u32) -> Result<bool> {
        self.wait_for_rx_irq_impl(timeout_ms)
    }

    fn counters(&self) -> PcieRadioCounters {
        self.runtime.lock().map(|r| r.counters).unwrap_or_default()
    }
}

/// Injects a simulated RTL8821AE RX frame (32-byte RX descriptor + 32-byte PHY status + payload +
/// 4-byte synthetic FCS) into the active RX ring of `mock` for hardware-free testing.
pub fn inject_mock_rtl8821ae_rx_frame(
    mock: &MockRegProxyTransport,
    slot_idx: usize,
    payload: &[u8],
    rssi_dbm: i8,
    rate_ridx: u8,
    bw: ChannelBandwidth,
    is_c2h: bool,
) -> Result<()> {
    let rx_desa = mock.peek_reg32(REG_RX_DESA) as u64;
    if rx_desa == 0 {
        return Err(PcieRadioError::InvalidState(
            "RTL8821AE RX_DESA is zero (driver not started)".to_string(),
        ));
    }
    let desc_phys = rx_desa + (slot_idx * R21AE_RX_DESC_SIZE) as u64;
    let raw_desc = mock
        .read_dma_phys(desc_phys, R21AE_RX_DESC_SIZE)
        .ok_or_else(|| {
            PcieRadioError::Dma(format!("cannot read mock RX desc at {desc_phys:#x}"))
        })?;
    let mut desc = Rtl8821aeRxDesc::from_le_bytes(&raw_desc)?;
    let buf_phys = desc.rxbufaddr as u64;

    let mut wire_buf = vec![0u8; R21AE_PHY_STATUS_BYTES + payload.len() + 4];
    // Encode OFDM pwdb_all at byte 4 so `((pwdb >> 1) & 0x7f) - 110 == rssi_dbm`.
    let pwdb = (((rssi_dbm as i16 + 110).clamp(0, 127) as u8) << 1) & 0xFE;
    wire_buf[4] = pwdb;
    wire_buf[R21AE_PHY_STATUS_BYTES..R21AE_PHY_STATUS_BYTES + payload.len()]
        .copy_from_slice(payload);
    wire_buf[R21AE_PHY_STATUS_BYTES + payload.len()..].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    if !mock.write_dma_phys(buf_phys, &wire_buf) {
        return Err(PcieRadioError::Dma(format!(
            "cannot write mock RX payload at {buf_phys:#x}"
        )));
    }

    let pktlen = (payload.len() + 4) as u32;
    let infosz_units = (R21AE_PHY_STATUS_BYTES / 8) as u32;
    let eor = desc.rxdw0 & RXDW0_EOR;
    desc.rxdw0 = (pktlen & RXDW0_PKTLEN_MASK)
        | ((infosz_units << RXDW0_INFOSZ_SHIFT) & RXDW0_INFOSZ_MASK)
        | RXDW0_PHYST
        | eor;
    // Clear OWN (bit 31 = 0) so driver sees hardware completion.
    desc.rxdw2 = if is_c2h { RXDW2_RPT_C2H } else { 0 };
    desc.rxdw3 = (rate_ridx as u32) & RXDW3_RATE_MASK;
    let bw_bits: u32 = match bw {
        ChannelBandwidth::Mhz20 => 0,
        ChannelBandwidth::Mhz40 => 1,
        ChannelBandwidth::Mhz80 => 2,
    };
    desc.rxdw4 = (bw_bits << RXDW4_BW_SHIFT) & RXDW4_BW_MASK;
    desc.tsf_low = 123_456;

    if !mock.write_dma_phys(desc_phys, &desc.to_le_bytes()) {
        return Err(PcieRadioError::Dma(format!(
            "cannot update mock RX desc at {desc_phys:#x}"
        )));
    }
    Ok(())
}
