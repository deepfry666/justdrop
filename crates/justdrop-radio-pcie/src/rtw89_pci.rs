//! Clean BSD-3-Clause table-driven PCIe (`V0` / `V1` / `BE`) register, DMA ring, FWDL, H2C,
//! BTC coexistence, BB/RF channel-tuning, and descriptor driver for Realtek:
//! - **RTL8852CE (`10EC:C852`, Wi-Fi 6E, AX-MAC PCIe V1 — hardware-verified)**
//! - **RTL8852BE (`10EC:B852`, Wi-Fi 6, AX-MAC PCIe V0 — bringup-ready)**
//! - **RTL8922AE (`10EC:8922`, Wi-Fi 7, BE-MAC PCIe V2 — bringup-ready)**
//!
//! All BAR register offsets, 8-byte truncated TXBD/RXBD descriptor rings (`MAC_AX_BD_TRUNC`),
//! CH12 firmware download + H2C/BTC command framing, MAC/BB/RF channel-switch sequences, and
//! TXWD/RXD layouts follow Realtek's `rtw89` wireless driver under its **BSD-3-Clause** license
//! option (see `NOTICE.md`).

use crate::abi::{REGPROXY_ABI_VERSION, REGPROXY_FLAG_BATCH_IOCTL, RegProxyBatchOp};
use crate::device::{ChipSupportTier, PcieChipset, lookup_pcie_device};
use crate::error::{PcieRadioError, Result};
use crate::firmware::VerifiedPcieFirmware;
use crate::regproxy::{DmaAllocation, MockRegProxyTransport, RegProxyTransport};
use crate::rtw89_chip::{
    B_AX_RX_TRUNC_MODE_V0, B_AX_TX_TRUNC_MODE_V0, B_BE_DLFW_PATH_RDY, B_BE_H2C_PATH_RDY,
    B_BE_HOLD_AFTER_RESET, B_BE_WCPU_FWDL_STATUS_MASK, B_BE_WCPU_FWDL_STATUS_SHIFT,
    B_BE_WLANCPU_FWDL_EN, BE_FWDL_STATUS_CHECKSUM_FAIL, BE_FWDL_STATUS_CV_NOT_MATCH,
    BE_FWDL_STATUS_INIT_RDY, BE_FWDL_STATUS_SEC_FAIL_0, BE_FWDL_STATUS_SEC_FAIL_1,
    BE_RX_FLTR_CTRL_NONE, BE_RX_FLTR_DATA_ONLY, BE_RX_FLTR_FRAME_TO_HOST,
    BE_RX_FLTR_MGNT_ACTION_ONLY, ChipProfile, MacGen, R_AX_ACH0_PAGE_CTRL_V0, R_AX_CH_PAGE_CTRL_V0,
    R_AX_PUB_PAGE_CTRL1_V0, R_AX_PUB_PAGE_CTRL2_V0, R_AX_WP_PAGE_CTRL1_V0, R_AX_WP_PAGE_CTRL2_V0,
    RTW89_FWCMD_TXDESC_V0_SIZE, RTW89_PCI_TXADDR_INFO_V0_SIZE, RTW89_RX_DESC_V2_SHORT_SIZE,
    RTW89_TXWD_V0_FULL_SIZE, RTW89_TXWD_V2_FULL_SIZE, RxDescFormat, TxWdFormat, chip_profile,
    decode_rxd_v2, encode_fwcmd_txdesc_v0, encode_fwcmd_txdesc_v2, encode_rxd_v2_long,
    encode_tx_wd_page_for_fmt,
};
use crate::rtw89_fw::{RTW89_FW_HDR_V0_SIZE, build_synthetic_fw_subimage_v0, parse_firmware_image};
use crate::rtw89_h2c::{
    self, BTC_WRFK_START, BTC_WRFK_STOP, H2C_CAT_MAC, H2C_CAT_OUTSRC, H2C_CL_BA_CAM,
    H2C_CL_BTC_SET, H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_CL_MAC_FR_EXCHG, H2C_CL_MAC_FW_OFLD,
    H2C_CL_MAC_MEDIA_RPT, H2C_FUNC_BTC_SET_DRV_INFO, H2C_FUNC_MAC_ADDR_CAM_UPD,
    H2C_FUNC_MAC_BA_CAM, H2C_FUNC_MAC_CCTLINFO_UD, H2C_FUNC_MAC_CCTLINFO_UD_V1,
    H2C_FUNC_MAC_FWROLE_MAINTAIN, H2C_FUNC_MAC_JOININFO, H2C_FUNC_MAC_MACID_PAUSE,
    H2C_FUNC_USR_EDCA, RTW89_FWCMD_TXDESC_V1_SIZE, RTW89_RX_TYPE_C2H, RTW89_RX_TYPE_PPDU_STAT,
    RTW89_RX_TYPE_WIFI, build_h2c_addr_cam_v0_entry_payload, build_h2c_addr_cam_v0_payload,
    build_h2c_ba_cam_payload, build_h2c_btc_ctrl_payload, build_h2c_btc_init_payload,
    build_h2c_btc_rfk_payload, build_h2c_btc_role_v101_payload, build_h2c_cctlinfo_ud_payload,
    build_h2c_edca_payload, build_h2c_fwdl_header_packet_for_fmt, build_h2c_join_info_payload,
    build_h2c_macid_pause_payload, build_h2c_packet_for_fmt, build_h2c_role_maintain_payload,
    encode_fwcmd_txdesc_v1,
};
use crate::rtw8852c_regs as r;
use justdrop_radio_proto::rtw89_desc::{
    RTW89_PCI_RPP_FMT_SIZE, RTW89_PCI_RXBD_INFO_SIZE, RTW89_PCI_TXADDR_INFO_V1_SIZE,
    RTW89_PCI_TXWD_PAGE_SIZE, RTW89_PCI_TXWP_INFO_SIZE, RTW89_RX_DESC_SHORT_SIZE,
    RTW89_TXWD_V1_FULL_SIZE, Rtw89PciRppFmt, Rtw89PciRxbdInfo, Rtw89PciTxAddrInfoV1,
    Rtw89PciTxWpInfo, Rtw89PhyStsHdr, Rtw89RxDescRaw, Rtw89RxDescV1, Rtw89TxDescRaw, Rtw89TxWdV1,
};
use justdrop_radio_proto::{
    AWDL_BSSID, BackendKind, Band, BlockAckConfig, BlockAckDirection, ChannelBandwidth,
    DEFAULT_RING_CAPACITY, FrameFlags, FrameMeta, MAX_FRAME_PAYLOAD_LEN, RadioCapabilities,
    RadioFrame, validate_unicast_mac,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Fixed size of the legacy V0 `rtw89` TXWD descriptor (`48` bytes).
pub const RTW89_TX_DESC_SIZE: usize = 48;

/// Fixed size of an `rtw89` long RX descriptor (`32` bytes = 8 little-endian `u32` words).
pub const RTW89_RX_DESC_SIZE: usize = 32;

/// Fixed size of an `rtw89` truncated PCIe TX Buffer Descriptor (`rtw89_pci_tx_bd_32`, 8 bytes).
pub const RTW89_PCI_TXBD_SIZE: usize = 8;

/// Fixed size of an `rtw89` truncated PCIe RX Buffer Descriptor (`rtw89_pci_rx_bd_32`, 8 bytes).
pub const RTW89_PCI_RXBD_SIZE: usize = 8;

/// Number of descriptors in the Best-Effort (BE / `ACH0`) PCIe TXBD ring.
///
/// Sized at 128 slots (512 KiB payload pool + 16 KiB WD pool + 1 KiB BD ring) so all three TX
/// rings fit comfortably inside the first `< 4 GiB` 2 MiB AWE slab block (`<= 4 MiB` regproxy max).
pub const TX_BE_RING_LEN: u16 = 128;

/// Maximum outstanding in-flight Best-Effort (`ACH0`) WP slots permitted simultaneously before
/// returning [`PcieRadioError::RingFull`].
///
/// Sized at 96 slots (`TX_BE_RING_LEN = 128`) so full 64-MPDU VHT80 A-MPDU bursts stay fed
/// continuously without premature backpressure while keeping 32 headroom slots for RPQ pipelining.
pub const TX_BE_INFLIGHT_CAP: u16 = 96;

/// Default age threshold after which an unreleased TX WP slot whose TXBD ring has completely
/// drained (`hw_idx == host_idx`) is force-reclaimed when the WP pool is full.
///
/// 500 ms is far beyond 4 bounded MAC retries (~2–10 ms) and prevents permanent TX deadlock if
/// hardware drops or pollutes an RPQ release report under load.
pub const DEFAULT_TX_WP_STALE_TIMEOUT: Duration = Duration::from_millis(500);

/// Number of descriptors in the Management / AWDL Action (`CH8`) PCIe TXBD ring.
pub const TX_MGMT_RING_LEN: u16 = 32;

/// Number of descriptors in the Firmware Download & H2C (`CH12`) PCIe TXBD ring.
pub const TX_FW_RING_LEN: u16 = 32;

/// Number of descriptors in the PCIe `RXQ` RXBD ring (1 MiB payload pool, `<= 2 MiB` AWE block).
pub const RX_RING_LEN: u16 = 256;

/// Number of descriptors in the PCIe `RPQ` (TX Release Packet Queue) RXBD ring (1 MiB payload pool).
pub const RPQ_RING_LEN: u16 = 256;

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
        R_AX_PMC_DBG_CTRL2, R_AX_PORT_CFG_P0, R_AX_PPDU_STAT, R_AX_RESPBA_CAM_CTRL,
        R_AX_RPQ_RXBD_DESA_H_V1, R_AX_RPQ_RXBD_DESA_L_V1, R_AX_RPQ_RXBD_IDX_V1,
        R_AX_RPQ_RXBD_NUM_V1, R_AX_RX_FLTR_OPT, R_AX_RXBD_RWPTR_CLR_V1,
        R_AX_RXQ_RXBD_DESA_H_V1 as R_AX_RXQ_RXBD_DESA_H,
        R_AX_RXQ_RXBD_DESA_L_V1 as R_AX_RXQ_RXBD_DESA_L, R_AX_RXQ_RXBD_IDX_V1 as R_AX_RXQ_RXBD_IDX,
        R_AX_RXQ_RXBD_NUM_V1 as R_AX_RXQ_RXBD_NUM, R_AX_SS_CTRL, R_AX_SYS_CFG1, R_AX_SYS_FUNC_EN,
        R_AX_SYS_PW_CTRL, R_AX_TX_SUB_CARRIER_VALUE, R_AX_TXBD_RWPTR_CLR1, R_AX_TXBD_RWPTR_CLR2_V1,
        R_AX_TXRATE_CHK, R_AX_WCPU_FW_CTRL, R_AX_WDRLS_CFG, R_AX_WLAN_XTAL_SI_CTRL,
        R_AX_WMAC_RFMOD, RTW89_FWDL_WCPU_FW_INIT_RDY, RX_FLTR_AWDL_MONITOR, RX_FLTR_AWDL_SNIFFER,
        RX_FLTR_CTRL_NONE, RX_FLTR_DATA_ONLY, RX_FLTR_FRAME_TO_HOST, RX_FLTR_MGNT_ACTION_ONLY,
        WCPU_FW_READY,
    };
}

/// Adaptive TX rate control mode configured via `JUSTDROP_PCIE_RATE_MODE` or
/// [`Rtw89PcieDriver::set_rate_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PcieRateMode {
    /// Automatic 12-rung adaptive ladder (HT20 MCS7 -> VHT80 1SS -> VHT80 2SS up to 866.7 Mbps).
    Auto = 0,
    /// Immediate VHT80 adaptive ladder starting at VHT80 1SS MCS4 (still steps down on RPQ fail).
    Vht80 = 1,
    /// Cap unicast data frames at HT20 MCS7 (`0x087`, `data_bw=0`, no VHT80 promotion).
    Ht20 = 2,
    /// Force conservative legacy OFDM 24 Mbps (`0x008`, `data_bw=0`, no LDPC/SGI).
    Legacy = 3,
}

impl PcieRateMode {
    fn from_env() -> Self {
        match std::env::var("JUSTDROP_PCIE_RATE_MODE")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("vht80") => Self::Vht80,
            Some("ht20") => Self::Ht20,
            Some("legacy") => Self::Legacy,
            _ => Self::Auto,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Vht80,
            2 => Self::Ht20,
            3 => Self::Legacy,
            _ => Self::Auto,
        }
    }
}

fn ampdu_enabled_from_env() -> bool {
    !matches!(
        std::env::var("JUSTDROP_PCIE_AMPDU")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("0" | "false" | "off" | "no")
    )
}

/// 12-rung adaptive unicast TX rate ladder (`0..=11`): `(hw_rate, bw, ldpc, gi_ltf)`.
/// - `0`: OFDM 24M (`0x008`)
/// - `1..=2`: HT20 MCS4/7 SGI (`0x084`, `0x087`)
/// - `3..=7`: VHT80 1SS MCS4/6/7/8/9 LDPC SGI (`0x104..=0x109`, up to 433.3 Mbps)
/// - `8..=11`: VHT80 2SS MCS6/7/8/9 LDPC SGI (`0x116..=0x119`, up to 866.7 Mbps)
const RATE_LADDER: [(u16, u8, bool, u8); 12] = [
    (0x008, 0, false, 0),
    (0x084, 0, false, 1),
    (0x087, 0, false, 1),
    (0x104, 2, true, 1),
    (0x106, 2, true, 1),
    (0x107, 2, true, 1),
    (0x108, 2, true, 1),
    (0x109, 2, true, 1),
    (0x116, 2, true, 1),
    (0x117, 2, true, 1),
    (0x118, 2, true, 1),
    (0x119, 2, true, 1),
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum TxBaState {
    #[default]
    Idle,
    Requested(u8),
    Active {
        win_size: u16,
        amsdu: bool,
    },
    Disabled,
}

#[derive(Debug, Clone, Copy)]
struct PendingRxAddba {
    tid: u8,
    win_size: u16,
    ssn: u16,
}

#[derive(Debug, Clone, Default)]
struct PeerLinkState {
    mac_id: u8,
    rssi_dbm: i8,
    vht_seen: bool,
    nss2_seen: bool,
    stepped_down: bool,
    nss2_cooldown: u16,
    tx_tid0_seq: u16,
    tx_ba: TxBaState,
    pending_rx_addba: Option<PendingRxAddba>,
    total_tx_done: u64,
    win_tx_done: u16,
    win_tx_fail: u16,
    consec_fail: u8,
    ba_consec_fail: u8,
    rate_rung: u8,
    next_dialog_token: u8,
}

impl PeerLinkState {
    fn new(mac_id: u8, rssi_dbm: i8, mode: PcieRateMode) -> Self {
        let start_vht = mode == PcieRateMode::Vht80;
        Self {
            mac_id,
            rssi_dbm,
            vht_seen: start_vht,
            rate_rung: if start_vht { 3 } else { 2 },
            next_dialog_token: 1,
            ..Self::default()
        }
    }

    fn on_rx(&mut self, rxd_rate: u16, rssi_dbm: i8, mode: PcieRateMode) {
        if rssi_dbm < 0 {
            self.rssi_dbm = rssi_dbm;
            if self.rate_rung >= 8 && rssi_dbm < -66 {
                self.rate_rung = 7;
            }
        }
        // Only genuine VHT (0x100..=0x13F) or HE (0x180..=0x1BF) frames prove VHT80 support.
        if rxd_rate >= 0x100 {
            let was_vht_seen = self.vht_seen;
            self.vht_seen = true;
            if ((rxd_rate >> 4) & 0x03) >= 1 {
                self.nss2_seen = true;
            }
            // Fast-start jump into VHT80 1SS MCS4 ONLY on the very first VHT RX sighting when
            // mode allows VHT80 and never after an RPQ step-down (prevents fail/snap oscillation).
            if !was_vht_seen
                && !self.stepped_down
                && matches!(mode, PcieRateMode::Auto | PcieRateMode::Vht80)
                && self.rate_rung < 3
                && self.consec_fail == 0
            {
                self.rate_rung = 3;
            }
        }
    }

    fn on_rpq(&mut self, tx_done: bool, mode: PcieRateMode) {
        if tx_done {
            self.total_tx_done = self.total_tx_done.saturating_add(1);
            self.win_tx_done = self.win_tx_done.saturating_add(1);
            self.consec_fail = 0;
            self.ba_consec_fail = 0;
            self.nss2_cooldown = self.nss2_cooldown.saturating_sub(1);
        } else {
            self.win_tx_fail = self.win_tx_fail.saturating_add(1);
            self.consec_fail = self.consec_fail.saturating_add(1);
            if matches!(self.tx_ba, TxBaState::Active { .. }) {
                self.ba_consec_fail = self.ba_consec_fail.saturating_add(1);
                if self.ba_consec_fail >= 16 {
                    self.tx_ba = TxBaState::Disabled;
                }
            }
        }

        let win_total = u32::from(self.win_tx_done) + u32::from(self.win_tx_fail);
        let high_fail = win_total >= 8 && u32::from(self.win_tx_fail) * 100 > win_total * 15;
        if self.consec_fail >= 2 || high_fail {
            if self.rate_rung >= 8 {
                self.nss2_cooldown = 64;
            }
            self.stepped_down = true;
            self.rate_rung = self.rate_rung.saturating_sub(2);
            self.win_tx_done = 0;
            self.win_tx_fail = 0;
            self.consec_fail = 0;
            return;
        }

        let max_rung = match mode {
            PcieRateMode::Legacy => 0,
            PcieRateMode::Ht20 => 2,
            PcieRateMode::Auto if !self.vht_seen => 2,
            PcieRateMode::Auto if !self.nss2_seen => 7,
            PcieRateMode::Auto | PcieRateMode::Vht80 if self.nss2_cooldown > 0 => 7,
            PcieRateMode::Auto | PcieRateMode::Vht80 => (RATE_LADDER.len() - 1) as u8,
        };
        if tx_done && self.rate_rung < max_rung {
            let promote = if self.rate_rung < 7 {
                win_total >= 8 && u32::from(self.win_tx_fail) * 100 < win_total * 5
            } else {
                self.rssi_dbm >= -62
                    && win_total >= 16
                    && u32::from(self.win_tx_fail) * 100 < win_total * 2
            };
            if promote {
                self.rate_rung += 1;
                self.win_tx_done = 0;
                self.win_tx_fail = 0;
            }
        } else if win_total >= 64 {
            self.win_tx_done >>= 1;
            self.win_tx_fail >>= 1;
        }
    }
}

#[derive(Debug, Default)]
struct PeerTable {
    by_mac: HashMap<[u8; 6], PeerLinkState>,
    mac_by_id: [Option<[u8; 6]>; 32],
    ba_cam_slots: [Option<(u8, u8)>; 16],
}

impl PeerTable {
    fn clear(&mut self) {
        self.by_mac.clear();
        self.mac_by_id = [None; 32];
        self.ba_cam_slots = [None; 16];
    }

    fn get_by_id_mut(&mut self, mac_id: u8) -> Option<&mut PeerLinkState> {
        let mac = (*self.mac_by_id.get(mac_id as usize)?)?;
        self.by_mac.get_mut(&mac)
    }

    fn alloc_ba_cam_idx(&mut self, mac_id: u8, tid: u8) -> Option<u8> {
        let k = Some((mac_id, tid));
        let i = self
            .ba_cam_slots
            .iter()
            .position(|s| *s == k)
            .or_else(|| self.ba_cam_slots.iter().position(Option::is_none))?;
        self.ba_cam_slots[i] = k;
        Some(i as u8)
    }

    fn free_ba_cam_idx(&mut self, mac_id: u8, tid: u8) -> Option<u8> {
        let i = self
            .ba_cam_slots
            .iter()
            .position(|s| *s == Some((mac_id, tid)))?;
        self.ba_cam_slots[i] = None;
        Some(i as u8)
    }
}

#[derive(Debug, Clone, Copy)]
enum BaAction {
    AddbaReq {
        tid: u8,
        win_size: u16,
        ssn: u16,
    },
    AddbaResp {
        tok: u8,
        st: u16,
        tid: u8,
        win: u16,
        imm: bool,
        amsdu: bool,
    },
    Delba {
        initiator: bool,
        tid: u8,
    },
}

struct RxPeerEvent {
    sa: [u8; 6],
    rxd_rate: u16,
    rssi_dbm: i8,
    ba_action: Option<BaAction>,
}

fn mac_at(frame: &[u8], off: usize) -> [u8; 6] {
    frame[off..off + 6].try_into().unwrap()
}

fn parse_ba_action(frame: &[u8]) -> Option<BaAction> {
    if frame.len() < 30 || (frame[0] & 0xFC) != 0xD0 || frame[24] != 3 {
        return None;
    }
    match frame[25] {
        0 if frame.len() >= 33 => {
            let param = u16::from_le_bytes([frame[27], frame[28]]);
            let ssc = u16::from_le_bytes([frame[31], frame[32]]);
            Some(BaAction::AddbaReq {
                tid: ((param >> 2) & 0x0F) as u8,
                win_size: (param >> 6) & 0x03FF,
                ssn: (ssc >> 4) & 0x0FFF,
            })
        }
        1 if frame.len() >= 33 => {
            let st = u16::from_le_bytes([frame[27], frame[28]]);
            let p = u16::from_le_bytes([frame[29], frame[30]]);
            Some(BaAction::AddbaResp {
                tok: frame[26],
                st,
                tid: ((p >> 2) & 0x0F) as u8,
                win: (p >> 6) & 0x03FF,
                imm: (p & 0x0002) != 0,
                amsdu: (p & 0x0001) != 0,
            })
        }
        2 => {
            let p = u16::from_le_bytes([frame[26], frame[27]]);
            Some(BaAction::Delba {
                initiator: ((p >> 11) & 1) != 0,
                tid: ((p >> 12) & 0x0F) as u8,
            })
        }
        _ => None,
    }
}

fn build_addba_request_frame(
    dst: [u8; 6],
    src: [u8; 6],
    tok: u8,
    tid: u8,
    win_size: u16,
    ssn: u16,
) -> [u8; 33] {
    let mut f = [0u8; 33];
    f[0..2].copy_from_slice(&0x00D0u16.to_le_bytes());
    f[4..10].copy_from_slice(&dst);
    f[10..16].copy_from_slice(&src);
    f[16..22].copy_from_slice(&AWDL_BSSID);
    f[22..24].copy_from_slice(&((u16::from(tok).max(1) & 0x0FFF) << 4).to_le_bytes());
    f[24] = 3; // Category: Block Ack
    f[25] = 0; // Action: ADDBA Request
    f[26] = tok;
    let param: u16 = 0x0003 | ((u16::from(tid) & 0x0F) << 2) | ((win_size & 0x03FF) << 6);
    f[27..29].copy_from_slice(&param.to_le_bytes());
    f[31..33].copy_from_slice(&((ssn & 0x0FFF) << 4).to_le_bytes());
    f
}

/// Live hardware data-plane telemetry snapshot from [`Rtw89PcieDriver::counters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieRadioCounters {
    /// Current hardware write index read from `R_AX_RXQ_RXBD_IDX_V1` (`bits [27:16]`).
    pub rxq_hw_idx: u16,
    /// Current hardware write index read from `R_AX_RPQ_RXBD_IDX_V1` (`bits [27:16]`).
    pub rpq_hw_idx: u16,
    /// Valid Wi-Fi 802.11 frames decoded from `RXQ`.
    pub rx_packets: u64,
    /// AWDL Action frames (`0x00D0` + Apple OUI `00:17:F2` or AWDL BSSID) decoded from `RXQ`.
    pub awdl_action_frames: u64,
    /// C2H firmware event packets observed on `RXQ`.
    pub c2h_packets: u64,
    /// PPDU PHY status reports observed on `RXQ`.
    pub ppdu_stat_packets: u64,
    /// Received frames dropped due to CRC-32 or ICV errors.
    pub crc_err_packets: u64,
    /// Total 802.11 frames submitted to `ACH0` + `CH8` TXWD rings.
    pub tx_ok: u64,
    /// Management / AWDL Action frames submitted to `CH8`.
    pub tx_mgmt_ok: u64,
    /// Best-effort data frames submitted to `ACH0`.
    pub tx_be_ok: u64,
    /// TX submissions rejected with [`PcieRadioError::RingFull`] because either the hardware
    /// TXBD ring or the WP sequence pool had no free slots.
    pub tx_ring_full: u64,
    /// Stale unreleased TX WP slots force-reclaimed after `hw_idx == host_idx` and exceeding the
    /// WP stale timeout (liveness guard against missed/polluted RPQ reports).
    pub tx_wp_stale_reclaimed: u64,
    /// TX WP sequences reclaimed from `RPQ` release reports.
    pub rpq_reclaimed: u64,
    /// RPQ release reports with `TX_STATUS_DONE` (`0`).
    pub rpq_tx_done: u64,
    /// RPQ release reports with non-zero TX failure status (retry limit, lifetime, drop).
    pub rpq_tx_fail: u64,
    /// Most recent measured RSSI in dBm from `PPDU_STAT` (or `-52` default before first report).
    pub last_rssi_dbm: i8,
}

/// Thin MMIO adapter wrapping any [`RegProxyTransport`] and implementing
/// [`crate::rtw8852c_rfk::Rtw89Mmio`] (using `IOCTL_REGPROXY_BATCH_REG` for `batch_write32`).
pub struct TransportMmioAdapter<'a, T: RegProxyTransport + ?Sized> {
    transport: &'a T,
    bar_length: u64,
}

impl<'a, T: RegProxyTransport + ?Sized> TransportMmioAdapter<'a, T> {
    /// Creates a new MMIO adapter over `transport` with mapped BAR length `bar_length`.
    pub const fn new(transport: &'a T, bar_length: u64) -> Self {
        Self {
            transport,
            bar_length,
        }
    }
}

impl<T: RegProxyTransport + ?Sized> crate::rtw8852c_rfk::Rtw89Mmio for TransportMmioAdapter<'_, T> {
    fn read32(&self, off: u32) -> Result<u32> {
        self.transport.read32(off)
    }

    fn write32(&self, off: u32, val: u32) -> Result<()> {
        self.transport.write32(off, val)
    }

    fn write16(&self, off: u32, val: u16) -> Result<()> {
        self.transport.write16(off, val)
    }

    fn write8(&self, off: u32, val: u8) -> Result<()> {
        self.transport.write8(off, val)
    }

    fn read8(&self, off: u32) -> Result<u8> {
        self.transport.read8(off)
    }

    fn read16(&self, off: u32) -> Result<u16> {
        self.transport.read16(off)
    }

    fn write32_mask(&self, off: u32, mask: u32, val: u32) -> Result<()> {
        if mask == 0 {
            return Ok(());
        }
        let shifted = val.wrapping_shl(mask.trailing_zeros()) & mask;
        self.transport
            .batch_reg(&mut [RegProxyBatchOp::mask_write32(off, mask, shifted)])
    }

    fn batch_write32(&self, ops: &[(u32, u32)]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut batch: Vec<RegProxyBatchOp> = ops
            .iter()
            .filter(|&&(off, _)| (off as u64).saturating_add(4) <= self.bar_length)
            .map(|&(off, val)| RegProxyBatchOp::write32(off, val))
            .collect();
        if batch.is_empty() {
            return Ok(());
        }
        self.transport.batch_reg(&mut batch)
    }

    fn batch_ops(&self, ops: &mut [RegProxyBatchOp]) -> Result<()> {
        self.transport.batch_reg(ops)
    }

    fn delay_us(&self, us: u32) {
        if us == 0 || self.transport.is_mock() {
            return;
        }
        if us <= 2_000 {
            let start = Instant::now();
            let target = Duration::from_micros(us as u64);
            while start.elapsed() < target {
                std::hint::spin_loop();
            }
        } else {
            std::thread::sleep(Duration::from_micros(us as u64));
        }
    }

    fn bar_length(&self) -> u64 {
        self.bar_length
    }

    fn is_mock(&self) -> bool {
        self.transport.is_mock()
    }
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
    /// Hardware validation tier (`HardwareVerified` for `RTL8852CE`, `BringupReady` for
    /// `RTL8852BE` and `RTL8922AE`).
    pub support_tier: ChipSupportTier,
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

    /// Packs a batch of frames into the PCIe TXBD ring(s) and rings each touched TX doorbell once.
    ///
    /// Returns the number of submitted frames on success, or `(submitted, err)` if submission
    /// stops mid-batch (e.g., [`PcieRadioError::RingFull`]).
    fn transmit_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, PcieRadioError)> {
        for (idx, (meta, payload)) in frames.iter().enumerate() {
            if let Err(err) = self.transmit_frame(meta, payload) {
                return Err((idx, err));
            }
        }
        Ok(frames.len())
    }

    /// Drains any completed RXBD slots from the PCIe RX ring and decodes received 802.11 frames.
    fn receive_frames(&self) -> Result<Vec<RadioFrame>>;

    /// Returns `true` when the driver supports interrupt-driven RX waiting via
    /// [`Self::wait_for_rx_irq`].
    fn supports_irq(&self) -> bool {
        false
    }

    /// Waits up to `timeout_ms` milliseconds for a hardware RX interrupt when supported.
    ///
    /// Returns `Ok(true)` if an RX interrupt was signaled, or `Ok(false)` on timeout or when
    /// interrupt delivery is unsupported by this driver/transport.
    fn wait_for_rx_irq(&self, _timeout_ms: u32) -> Result<bool> {
        Ok(false)
    }

    /// Returns a live snapshot of hardware ring indices and TX/RX/RPQ telemetry counters.
    fn counters(&self) -> PcieRadioCounters {
        PcieRadioCounters::default()
    }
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

const BD_OPT_DMA_HI_MASK: u16 = 0x3FC0;

fn encode_trunc_bd(len: u16, option: u16, dma_addr: u64) -> [u8; 8] {
    let mut out = [0u8; 8];
    let dma_lo = (dma_addr & 0xFFFF_FFFF) as u32;
    let dma_hi = ((dma_addr >> 32) & 0xFF) as u16;
    let opt = (option & !BD_OPT_DMA_HI_MASK) | (dma_hi << 6);
    out[0..2].copy_from_slice(&(len & 0x3FFF).to_le_bytes());
    out[2..4].copy_from_slice(&opt.to_le_bytes());
    out[4..8].copy_from_slice(&dma_lo.to_le_bytes());
    out
}

fn decode_trunc_bd(raw: &[u8], kind: &str) -> Result<(u16, u16, u64)> {
    if raw.len() < 8 {
        return Err(PcieRadioError::Descriptor(format!(
            "truncated rtw89 PCIe {kind}: {} < 8",
            raw.len()
        )));
    }
    let len = u16::from_le_bytes([raw[0], raw[1]]) & 0x3FFF;
    let opt_raw = u16::from_le_bytes([raw[2], raw[3]]);
    let dma_hi = ((opt_raw & BD_OPT_DMA_HI_MASK) >> 6) as u64;
    let dma_lo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
    Ok((len, opt_raw & !BD_OPT_DMA_HI_MASK, dma_lo | (dma_hi << 32)))
}

/// 8-byte little-endian `rtw89` truncated PCIe TX Buffer Descriptor (`rtw89_pci_tx_bd_32`).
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
    pub const OPT_DMA_HI_MASK: u16 = BD_OPT_DMA_HI_MASK;

    /// Encodes this TXBD into its 8-byte little-endian `rtw89_pci_tx_bd_32` wire representation.
    pub fn encode(&self) -> [u8; RTW89_PCI_TXBD_SIZE] {
        encode_trunc_bd(self.length, self.option, self.dma_addr)
    }

    /// Decodes an 8-byte little-endian `rtw89_pci_tx_bd_32`.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let (length, option, dma_addr) = decode_trunc_bd(raw, "TXBD")?;
        Ok(Self {
            length,
            option,
            dma_addr,
            reserved: 0,
        })
    }
}

/// 8-byte little-endian `rtw89` truncated PCIe RX Buffer Descriptor (`rtw89_pci_rx_bd_32`).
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
    pub const OPT_DMA_HI_MASK: u16 = BD_OPT_DMA_HI_MASK;

    /// Encodes this RXBD into its 8-byte little-endian `rtw89_pci_rx_bd_32` wire representation.
    pub fn encode(&self) -> [u8; RTW89_PCI_RXBD_SIZE] {
        encode_trunc_bd(self.buf_size, self.option, self.dma_addr)
    }

    /// Decodes an 8-byte little-endian `rtw89_pci_rx_bd_32`.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let (buf_size, option, dma_addr) = decode_trunc_bd(raw, "RXBD")?;
        Ok(Self {
            buf_size,
            option,
            dma_addr,
            reserved: 0,
        })
    }
}

/// Decoded / structured representation of the 48-byte little-endian `rtw89` TXWD descriptor.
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

macro_rules! copy_struct {
    ($src:expr => $dst:ident { $($f:ident),+ $(,)? }) => {
        $dst { $($f: $src.$f),+ }
    };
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
        Ok(Self {
            txpktsize: payload.len() as u16,
            wp_offset: RTW89_TX_DESC_SIZE as u8,
            qsel: if is_mgmt { 0x12 } else { 0x00 },
            wdinfo_en: true,
            ch_dma: if is_mgmt {
                Rtw89ChDma::Ch8Mgmt
            } else {
                Rtw89ChDma::Ch0Be
            } as u8,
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
        copy_struct!(self => Rtw89TxDescRaw {
            txpktsize, wp_offset, qsel, wdinfo_en, ch_dma, agg_en, disdatafb,
            use_rate, data_rate, data_bw, gi_ltf, no_ack, sw_seq, checksum
        })
        .encode()
    }

    /// Decodes a 48-byte little-endian `rtw89` TXWD descriptor and verifies its XOR checksum.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let d = Rtw89TxDescRaw::decode(raw).map_err(PcieRadioError::Descriptor)?;
        Ok(copy_struct!(d => Self {
            txpktsize, wp_offset, qsel, wdinfo_en, ch_dma, agg_en, disdatafb,
            use_rate, data_rate, data_bw, gi_ltf, no_ack, sw_seq, checksum
        }))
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
        copy_struct!(self => Rtw89RxDescRaw {
            rxd_len, shift, drv_info_size, rpkttype, long_rxd, crc32_err,
            icv_err, bw, gi_ltf, data_rate, freerun_cnt, rssi_dbm, channel
        })
        .encode()
    }

    /// Decodes a 32-byte little-endian `rtw89` long RX descriptor.
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let d = Rtw89RxDescRaw::decode(raw).map_err(PcieRadioError::Descriptor)?;
        Ok(copy_struct!(d => Self {
            rxd_len, shift, drv_info_size, rpkttype, long_rxd, crc32_err,
            icv_err, bw, gi_ltf, data_rate, freerun_cnt, rssi_dbm, channel
        }))
    }
}

#[derive(Debug, Clone, Copy)]
struct DmaRingPair {
    bd_ring: DmaAllocation,
    data_pool: DmaAllocation,
    ring_len: u16,
    host_idx: u16,
}

/// Real RTL8852CE PCIe V1 data/mgmt TX ring (`ACH0` / `CH8`):
/// `bd_ring` (8B TXBDs) -> `wd_pool` (128B WD pages) -> `data_pool` (4 KiB payload slots),
/// with `wp_submitted_at[wp].is_some()` tracking in-flight WP sequences reclaimed by `RPQ`.
#[derive(Debug)]
struct TxWdRing {
    bd_ring: DmaAllocation,
    wd_pool: DmaAllocation,
    data_pool: DmaAllocation,
    ring_len: u16,
    inflight_cap: u16,
    inflight_count: u16,
    host_idx: u16,
    cached_hw_idx: u16,
    next_wp_seq: u16,
    wp_submitted_at: Vec<Option<Instant>>,
}

impl TxWdRing {
    fn cached_free_bds(&self) -> u16 {
        let host = self.host_idx % self.ring_len;
        let hw = self.cached_hw_idx % self.ring_len;
        let used = (host + self.ring_len - hw) % self.ring_len;
        self.ring_len.saturating_sub(1).saturating_sub(used)
    }

    fn alloc_wp_seq(&mut self, now: Instant) -> Option<u16> {
        if self.inflight_count >= self.inflight_cap {
            return None;
        }
        let n = self.ring_len as usize;
        for step in 0..n {
            let candidate = ((self.next_wp_seq as usize) + step) % n;
            if self.wp_submitted_at[candidate].is_none() {
                self.wp_submitted_at[candidate] = Some(now);
                self.inflight_count = self.inflight_count.saturating_add(1);
                self.next_wp_seq = ((candidate + 1) % n) as u16;
                return Some(candidate as u16);
            }
        }
        None
    }

    fn release_wp_seq(&mut self, seq: u16) -> bool {
        if let Some(slot) = self.wp_submitted_at.get_mut(seq as usize)
            && slot.take().is_some()
        {
            self.inflight_count = self.inflight_count.saturating_sub(1);
            true
        } else {
            false
        }
    }

    /// Finds the single oldest in-flight WP slot whose age is `>= stale_timeout` and releases it.
    fn reclaim_oldest_stale(&mut self, now: Instant, stale_timeout: Duration) -> Option<u16> {
        let oldest_idx = self
            .wp_submitted_at
            .iter()
            .enumerate()
            .filter_map(|(idx, &ts)| {
                ts.filter(|t| now.saturating_duration_since(*t) >= stale_timeout)
                    .map(|t| (idx, t))
            })
            .min_by_key(|&(_, ts)| ts)
            .map(|(idx, _)| idx)?;
        self.release_wp_seq(oldest_idx as u16);
        Some(oldest_idx as u16)
    }
}

#[derive(Debug, Default)]
struct PcieRings {
    tx_be: Option<TxWdRing>,
    tx_mgmt: Option<TxWdRing>,
    tx_fw: Option<DmaRingPair>,
    rx: Option<DmaRingPair>,
    rpq: Option<DmaRingPair>,
    sw_seq: u16,
    h2c_seq: u8,
}

#[derive(Debug, Default)]
struct AtomicRadioCounters {
    rx_packets: AtomicU64,
    awdl_action_frames: AtomicU64,
    c2h_packets: AtomicU64,
    ppdu_stat_packets: AtomicU64,
    crc_err_packets: AtomicU64,
    tx_ok: AtomicU64,
    tx_mgmt_ok: AtomicU64,
    tx_be_ok: AtomicU64,
    tx_ring_full: AtomicU64,
    tx_wp_stale_reclaimed: AtomicU64,
    rpq_reclaimed: AtomicU64,
    rpq_tx_done: AtomicU64,
    rpq_tx_fail: AtomicU64,
    last_rssi_dbm: AtomicI8,
}

#[derive(Clone, Copy)]
enum RegOp {
    W(u32, u32),
    W16(u32, u16),
    Set(u32, u32),
    Clr(u32, u32),
    Mask(u32, u32, u32),
    Rmw(u32, u32, u32),
    Rmw16(u32, u16, u16),
    Set8(u32, u8),
    Clr8(u32, u8),
    Mask8(u32, u8, u8),
}

/// Environment variable enabling experimental PCIe radio chipsets whose silicon BB/RF/PLL
/// bringup is incomplete (`RTL8852BE` and `RTL8922AE`). Set `JUSTDROP_EXPERIMENTAL_RADIO=1`
/// to bypass the fail-fast guard during lab bringup.
pub const EXPERIMENTAL_RADIO_ENV: &str = "JUSTDROP_EXPERIMENTAL_RADIO";

/// Returns `true` if [`EXPERIMENTAL_RADIO_ENV`] is explicitly set to a truthy value
/// (`1`, `true`, `yes`, or `on`, case-insensitive).
pub fn is_experimental_radio_enabled() -> bool {
    matches!(
        std::env::var(EXPERIMENTAL_RADIO_ENV)
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// Realtek `RTL8852CE` (`10EC:C852`), `RTL8852BE` (`10EC:B852`), & `RTL8922AE` (`10EC:8922`)
/// user-mode PCIe `rtw89` driver operating over [`RegProxyTransport`].
pub struct Rtw89PcieDriver<T: RegProxyTransport> {
    transport: T,
    chipset: PcieChipset,
    profile: &'static ChipProfile,
    vendor_id: u16,
    device_id: u16,
    bar_index: u8,
    bar_length: u64,
    device_flags: u32,
    initialized: AtomicBool,
    running: AtomicBool,
    channel: AtomicU16,
    bandwidth: AtomicU8,
    rate_mode: AtomicU8,
    ampdu_enabled: AtomicBool,
    sniffer_mode: AtomicBool,
    mac_address: Mutex<[u8; 6]>,
    efuse_mac: Mutex<Option<[u8; 6]>>,
    efuse: Mutex<crate::rtw8852c_efuse::Rtl8852cEfuse>,
    rfe_type: AtomicU8,
    peers: Mutex<PeerTable>,
    rings: Mutex<PcieRings>,
    counters: AtomicRadioCounters,
    tx_wp_stale_timeout_us: AtomicU64,
    strip_fcs: bool,
    experimental_enabled: bool,
}

impl<T: RegProxyTransport> Rtw89PcieDriver<T> {
    /// Probes `transport`'s PCI identity via `device_info()`, validates ABI version `1`,
    /// matches against the supported `rtw89` PCIe catalog (`10EC:C852` / `10EC:B852` /
    /// `10EC:8922`), and constructs an uninitialized [`Rtw89PcieDriver`].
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
        if entry.chipset == PcieChipset::Rtl8821ae {
            return Err(PcieRadioError::InvalidState(
                "RTL8821AE (10EC:8821) uses the experimental rtlwifi backend, not Rtw89PcieDriver"
                    .to_string(),
            ));
        }
        let profile = chip_profile(entry.chipset);

        let rate_mode = PcieRateMode::from_env();
        let ampdu_enabled = ampdu_enabled_from_env();
        tracing::info!(
            chip = %entry.chipset,
            support_tier = %profile.support_tier,
            mac_gen = ?profile.mac_gen,
            vendor_id = format_args!("{:#06x}", info.vendor_id),
            device_id = format_args!("{:#06x}", info.device_id),
            bar_index = info.bar_index,
            bar_length = format_args!("{:#x}", info.bar_length),
            flags = format_args!("{:#x}", info.flags),
            batch_ioctl = (info.flags & REGPROXY_FLAG_BATCH_IOCTL) != 0,
            ?rate_mode,
            ampdu_enabled,
            "opened Rtw89PcieDriver"
        );

        let default_mac = match entry.chipset {
            PcieChipset::Rtl8852ce => [0x02, 0x00, 0x88, 0x52, 0xCE, 0x01],
            PcieChipset::Rtl8852be => [0x02, 0x00, 0x88, 0x52, 0xBE, 0x01],
            PcieChipset::Rtl8922ae => [0x02, 0x00, 0x89, 0x22, 0xAE, 0x01],
            PcieChipset::Rtl8821ae => {
                return Err(PcieRadioError::InvalidState(
                    "RTL8821AE (10EC:8821) uses the experimental rtlwifi backend, not Rtw89PcieDriver"
                        .to_string(),
                ));
            }
        };
        let counters = AtomicRadioCounters::default();
        counters.last_rssi_dbm.store(-52, Ordering::Relaxed);

        Ok(Self {
            transport,
            chipset: entry.chipset,
            profile,
            vendor_id: info.vendor_id,
            device_id: info.device_id,
            bar_index: info.bar_index,
            bar_length: info.bar_length,
            device_flags: info.flags,
            initialized: AtomicBool::new(false),
            running: AtomicBool::new(false),
            channel: AtomicU16::new(149),
            bandwidth: AtomicU8::new(ChannelBandwidth::Mhz80.to_wire_byte()),
            rate_mode: AtomicU8::new(rate_mode as u8),
            ampdu_enabled: AtomicBool::new(ampdu_enabled),
            sniffer_mode: AtomicBool::new(false),
            mac_address: Mutex::new(default_mac),
            efuse_mac: Mutex::new(None),
            efuse: Mutex::new(crate::rtw8852c_efuse::Rtl8852cEfuse::default()),
            rfe_type: AtomicU8::new(0x05),
            peers: Mutex::new(PeerTable::default()),
            rings: Mutex::new(PcieRings::default()),
            counters,
            tx_wp_stale_timeout_us: AtomicU64::new(DEFAULT_TX_WP_STALE_TIMEOUT.as_micros() as u64),
            strip_fcs: true,
            experimental_enabled: false,
        })
    }

    /// Explicitly enables or disables experimental bringup-incomplete operations for
    /// `RTL8852BE` / `RTL8922AE` (equivalent to setting `JUSTDROP_EXPERIMENTAL_RADIO=1`).
    pub fn with_experimental(mut self, enabled: bool) -> Self {
        self.experimental_enabled = enabled;
        self
    }

    /// Returns `true` if experimental bringup mode is enabled via [`Self::with_experimental`]
    /// or `JUSTDROP_EXPERIMENTAL_RADIO=1`.
    pub fn is_experimental_enabled(&self) -> bool {
        self.experimental_enabled || is_experimental_radio_enabled()
    }

    fn ensure_bringup_ready(&self, operation: &str) -> Result<()> {
        if matches!(
            self.chipset,
            PcieChipset::Rtl8852be | PcieChipset::Rtl8922ae
        ) && !self.is_experimental_enabled()
        {
            return Err(PcieRadioError::InvalidState(format!(
                "{} PCIe radio bringup is incomplete (BB/RF/PLL initialization and RF channel \
                 tuning are not yet verified on live silicon; refusing '{operation}' to avoid \
                 silent no-op operation). Use a hardware-verified RTL8852CE PCIe card or a \
                 Tier 1 RTL8812BU USB adapter, or set {EXPERIMENTAL_RADIO_ENV}=1 for \
                 experimental lab bringup.",
                self.chipset
            )));
        }
        Ok(())
    }

    /// Returns the static table-driven [`ChipProfile`] active for this adapter.
    pub const fn profile(&self) -> &'static ChipProfile {
        self.profile
    }

    /// Borrows the underlying [`RegProxyTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns a [`TransportMmioAdapter`] matching `rtw8852c_rfk::Rtw89Mmio` for PHY/efuse/RFK modules.
    pub fn mmio_adapter(&self) -> TransportMmioAdapter<'_, T> {
        TransportMmioAdapter::new(&self.transport, self.bar_length)
    }

    /// Returns the detected [`PcieChipset`].
    pub fn chipset(&self) -> PcieChipset {
        self.chipset
    }

    /// Returns the mapped primary BAR index reported by `regproxy`.
    pub fn bar_index(&self) -> u8 {
        self.bar_index
    }

    /// Returns the mapped primary BAR length in bytes reported by `regproxy`.
    pub fn bar_length(&self) -> u64 {
        self.bar_length
    }

    /// Returns `true` when the underlying `regproxy` driver advertises `REGPROXY_FLAG_BATCH_IOCTL`.
    pub fn supports_batch_ioctl(&self) -> bool {
        (self.device_flags & REGPROXY_FLAG_BATCH_IOCTL) != 0
    }

    /// Returns the hardware efuse MAC address if loaded, or `None` when running with fallback MAC.
    pub fn efuse_mac(&self) -> Option<[u8; 6]> {
        self.efuse_mac.lock().ok().and_then(|g| *g)
    }

    /// Returns the currently active station / AWDL MAC address.
    pub fn station_mac(&self) -> [u8; 6] {
        self.mac_address
            .lock()
            .map(|g| *g)
            .unwrap_or([0x02, 0x00, 0x88, 0x52, 0xCE, 0x01])
    }

    /// Returns the active RFE type (read from efuse on silicon; `0x05` fallback on mock).
    pub fn rfe_type(&self) -> u8 {
        self.rfe_type.load(Ordering::Acquire)
    }

    /// Records hardware efuse identity (`mac_addr` & `rfe_type`) loaded by `rtw8852c_efuse`.
    pub fn apply_efuse_identity(&self, mac_addr: Option<[u8; 6]>, rfe_type: u8) {
        self.rfe_type.store(rfe_type, Ordering::Release);
        if let Some(mac) = mac_addr
            && validate_unicast_mac(mac).is_ok()
        {
            if let Ok(mut g) = self.efuse_mac.lock() {
                *g = Some(mac);
            }
            if let Ok(mut g) = self.mac_address.lock() {
                *g = mac;
            }
        }
    }

    /// Returns `true` if DMA rings are allocated and firmware has been loaded.
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    /// Configures the adaptive TX rate mode (`Auto`, `Vht80`, `Ht20`, or `Legacy`).
    pub fn set_rate_mode(&self, mode: PcieRateMode) {
        self.rate_mode.store(mode as u8, Ordering::Release);
        if mode == PcieRateMode::Vht80
            && let Ok(mut peers) = self.peers.lock()
        {
            for p in peers.by_mac.values_mut() {
                p.vht_seen = true;
                if p.rate_rung < 3 {
                    p.rate_rung = 3;
                }
            }
        }
    }

    /// Returns the currently active [`PcieRateMode`].
    pub fn rate_mode(&self) -> PcieRateMode {
        PcieRateMode::from_u8(self.rate_mode.load(Ordering::Acquire))
    }

    /// Enables or disables automatic TX ADDBA negotiation and A-MPDU aggregation.
    pub fn set_ampdu_enabled(&self, enabled: bool) {
        self.ampdu_enabled.store(enabled, Ordering::Release);
    }

    /// Returns `true` when TX A-MPDU / ADDBA negotiation is enabled.
    pub fn ampdu_enabled(&self) -> bool {
        self.ampdu_enabled.load(Ordering::Acquire)
    }

    /// Enables or disables promiscuous `--sniff` RX filtering (`RX_FLTR_AWDL_SNIFFER`).
    pub fn set_sniffer_mode(&self, enabled: bool) {
        self.sniffer_mode.store(enabled, Ordering::Release);
    }

    /// Returns `true` when promiscuous `--sniff` RX filtering is enabled.
    pub fn sniffer_mode(&self) -> bool {
        self.sniffer_mode.load(Ordering::Acquire)
    }

    /// Returns the assigned hardware MACID (`1..=31`) for `mac` if already registered.
    pub fn peer_macid(&self, mac: [u8; 6]) -> Option<u8> {
        self.peers
            .lock()
            .ok()
            .and_then(|p| p.by_mac.get(&mac).map(|st| st.mac_id))
    }

    /// Configures the age threshold after which an unreleased TX WP slot is force-reclaimed
    /// when the WP pool is full and hardware has fetched all submitted TXBDs (`hw_idx == host_idx`).
    pub fn set_tx_wp_stale_timeout(&self, timeout: Duration) {
        let us = timeout.as_micros().clamp(1, u64::MAX as u128) as u64;
        self.tx_wp_stale_timeout_us.store(us, Ordering::Relaxed);
    }

    /// Returns the currently configured TX WP stale-reclamation timeout.
    pub fn tx_wp_stale_timeout(&self) -> Duration {
        Duration::from_micros(self.tx_wp_stale_timeout_us.load(Ordering::Relaxed))
    }

    /// Returns a live snapshot of hardware ring indices and TX/RX/RPQ counters.
    pub fn counters(&self) -> PcieRadioCounters {
        let mut ops = [
            RegProxyBatchOp::read32(self.profile.rxq.idx),
            RegProxyBatchOp::read32(self.profile.rpq.idx),
        ];
        let (rxq_hw_idx, rpq_hw_idx) = if self.transport.batch_reg(&mut ops).is_ok() {
            (
                ((ops[0].value >> 16) & 0x0FFF) as u16,
                ((ops[1].value >> 16) & 0x0FFF) as u16,
            )
        } else {
            (0, 0)
        };
        PcieRadioCounters {
            rxq_hw_idx,
            rpq_hw_idx,
            rx_packets: self.counters.rx_packets.load(Ordering::Relaxed),
            awdl_action_frames: self.counters.awdl_action_frames.load(Ordering::Relaxed),
            c2h_packets: self.counters.c2h_packets.load(Ordering::Relaxed),
            ppdu_stat_packets: self.counters.ppdu_stat_packets.load(Ordering::Relaxed),
            crc_err_packets: self.counters.crc_err_packets.load(Ordering::Relaxed),
            tx_ok: self.counters.tx_ok.load(Ordering::Relaxed),
            tx_mgmt_ok: self.counters.tx_mgmt_ok.load(Ordering::Relaxed),
            tx_be_ok: self.counters.tx_be_ok.load(Ordering::Relaxed),
            tx_ring_full: self.counters.tx_ring_full.load(Ordering::Relaxed),
            tx_wp_stale_reclaimed: self.counters.tx_wp_stale_reclaimed.load(Ordering::Relaxed),
            rpq_reclaimed: self.counters.rpq_reclaimed.load(Ordering::Relaxed),
            rpq_tx_done: self.counters.rpq_tx_done.load(Ordering::Relaxed),
            rpq_tx_fail: self.counters.rpq_tx_fail.load(Ordering::Relaxed),
            last_rssi_dbm: self.counters.last_rssi_dbm.load(Ordering::Relaxed),
        }
    }

    /// Builds a hardware-accurate RTL8852CE PCIe RXQ DMA packet:
    /// `[4B Rtw89PciRxbdInfo][32B Rtw89RxDesc (AX long RXD)][802.11 payload][optional 4B FCS]`.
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
        let total_hw_size = RTW89_PCI_RXBD_INFO_SIZE + RTW89_RX_DESC_SIZE + rxd_len;
        let rxbd_info = Rtw89PciRxbdInfo {
            hw_size: total_hw_size as u16,
            ls: true,
            fs: true,
            tag: 1,
        };
        let mut out = Vec::with_capacity(total_hw_size);
        out.extend_from_slice(&rxbd_info.encode());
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

    fn lock_rings(&self) -> Result<std::sync::MutexGuard<'_, PcieRings>> {
        self.rings
            .lock()
            .map_err(|_| PcieRadioError::InvalidState("DMA rings lock poisoned".to_string()))
    }

    fn write32_mask(&self, offset: u32, mask: u32, value: u32) -> Result<()> {
        let orig = self.transport.read32(offset)?;
        self.transport.write32(
            offset,
            (orig & !mask) | ((value << mask.trailing_zeros()) & mask),
        )
    }

    fn apply_reg_ops(&self, ops: &[RegOp]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut batch: Vec<RegProxyBatchOp> = Vec::with_capacity(ops.len());
        for &op in ops {
            batch.push(match op {
                RegOp::W(reg, val) => RegProxyBatchOp::write32(reg, val),
                RegOp::W16(reg, val) => RegProxyBatchOp::write16(reg, val),
                RegOp::Set(reg, bits) => RegProxyBatchOp::mask_write32(reg, bits, bits),
                RegOp::Clr(reg, bits) => RegProxyBatchOp::mask_write32(reg, bits, 0),
                RegOp::Mask(reg, mask, val) => RegProxyBatchOp::mask_write32(
                    reg,
                    mask,
                    val.wrapping_shl(mask.trailing_zeros()),
                ),
                RegOp::Rmw(reg, mask, val) => RegProxyBatchOp::mask_write32(reg, mask, val),
                RegOp::Rmw16(reg, mask, val) => RegProxyBatchOp::mask_write16(reg, mask, val),
                RegOp::Set8(reg, bits) => RegProxyBatchOp::mask_write8(reg, bits, bits),
                RegOp::Clr8(reg, bits) => RegProxyBatchOp::mask_write8(reg, bits, 0),
                RegOp::Mask8(reg, mask, val) => {
                    RegProxyBatchOp::mask_write8(reg, mask, val.wrapping_shl(mask.trailing_zeros()))
                }
            });
        }
        self.transport.batch_reg(&mut batch)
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

    fn write_xtal_si_seq(&self, ops: &[(u8, u8, u8)]) -> Result<()> {
        let mmio = self.mmio_adapter();
        for &(addr, data, mask) in ops {
            crate::rtw8852c_rfk::write_xtal_si(&mmio, addr, data, mask)?;
        }
        Ok(())
    }

    fn send_h2c_done(&self, class: u8, func: u8, payload: &[u8]) -> Result<()> {
        self.send_h2c_cmd(H2C_CAT_MAC, class, func, false, true, payload)
    }

    fn apply_rx_filter(&self) -> Result<()> {
        use r::*;
        if (self.profile.data_fltr as u64).saturating_add(4) > self.bar_length {
            return Ok(());
        }
        let (ctrl, mgnt, data, opt) = match (self.profile.mac_gen, self.sniffer_mode()) {
            // BE-MAC subtype filters use 1 bit per subtype in [15:0] (reg.h:8217-8229).
            (MacGen::Be, true) => (
                BE_RX_FLTR_FRAME_TO_HOST,
                BE_RX_FLTR_FRAME_TO_HOST,
                BE_RX_FLTR_FRAME_TO_HOST,
                RX_FLTR_AWDL_SNIFFER,
            ),
            (MacGen::Be, false) => (
                BE_RX_FLTR_CTRL_NONE,
                BE_RX_FLTR_MGNT_ACTION_ONLY,
                BE_RX_FLTR_DATA_ONLY,
                RX_FLTR_AWDL_MONITOR,
            ),
            (_, true) => (
                RX_FLTR_FRAME_TO_HOST,
                RX_FLTR_FRAME_TO_HOST,
                RX_FLTR_FRAME_TO_HOST,
                RX_FLTR_AWDL_SNIFFER,
            ),
            (_, false) => (
                RX_FLTR_CTRL_NONE,
                RX_FLTR_MGNT_ACTION_ONLY,
                RX_FLTR_DATA_ONLY,
                RX_FLTR_AWDL_MONITOR,
            ),
        };
        self.transport.batch_reg(&mut [
            RegProxyBatchOp::write32(self.profile.ctrl_fltr, ctrl),
            RegProxyBatchOp::write32(self.profile.mgnt_fltr, mgnt),
            RegProxyBatchOp::write32(self.profile.data_fltr, data),
            RegProxyBatchOp::write32(self.profile.rx_fltr_opt, opt),
        ])
    }

    // -----------------------------------------------------------------------
    // RTL8852CE Power-On, PCIe V1 Pre-Init, FWDL & H2C
    // -----------------------------------------------------------------------

    /// Real BSD-3-Clause `rtw8852c_pwr_on_func`: LDO/AON, SYSPWR/ONMAC handshake,
    /// `R_AX_PLATFORM_ENABLE` reset pulse, XTAL-SI analog WLAN bring-up, DMAC & CMAC enable.
    fn pwr_on_8852c(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        let hci_sel = (self.transport.read32(R_AX_SYS_STATUS1)? & B_AX_PAD_HCI_SEL_V2_MASK) >> 3;
        if hci_sel == MAC_AX_HCI_SEL_PCIE_USB {
            self.apply_reg_ops(&[Set(R_AX_LDO_AON_CTRL0, B_AX_PD_REGU_L)])?;
        }
        self.apply_reg_ops(&[
            Clr(R_AX_SYS_PW_CTRL, B_AX_AFSM_WLSUS_EN | B_AX_AFSM_PCIE_SUS_EN),
            Set(R_AX_SYS_PW_CTRL, B_AX_DIS_WLBT_PDNSUSEN_SOPC),
            Set(R_AX_WLLPS_CTRL, B_AX_DIS_WLBT_LPSEN_LOPC),
            Clr(R_AX_SYS_PW_CTRL, B_AX_APDM_HPDN | B_AX_APFM_SWLPS),
            Mask(R_AX_SPS_DIG_ON_CTRL0, B_AX_OCP_L1_MASK, 0x7),
        ])?;
        self.poll_reg32(R_AX_SYS_PW_CTRL, 20, "B_AX_RDY_SYSPWR", |v| {
            (v & B_AX_RDY_SYSPWR) != 0
        })?;
        self.apply_reg_ops(&[
            Set(R_AX_SYS_PW_CTRL, B_AX_EN_WLON),
            Set(R_AX_SYS_PW_CTRL, B_AX_APFN_ONMAC),
        ])?;
        self.poll_reg32(R_AX_SYS_PW_CTRL, 20, "B_AX_APFN_ONMAC", |v| {
            (v & B_AX_APFN_ONMAC) == 0
        })?;

        // Platform reset toggle sequence (`rtw8852c_pwr_on_func`), keeping `B_AX_WCPU_EN` cleared.
        self.apply_reg_ops(&[
            Set8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN),
            Clr8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN),
            Set8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN),
            Clr8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN),
            Set8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN),
            Clr(R_AX_SYS_SDIO_CTRL, B_AX_PCIE_CALIB_EN_V1),
            Clr(R_AX_SYS_ISO_CTRL_EXTEND, B_AX_CMAC1_FEN),
            Set(R_AX_SYS_ISO_CTRL_EXTEND, B_AX_R_SYM_ISO_CMAC12PP),
            Clr(R_AX_AFE_CTRL1, B_AX_WLCMAC1_PC_MASK),
            Set(R_AX_SYS_ADIE_PAD_PWR_CTRL, B_AX_SYM_PADPDN_WL_PTA_1P3),
        ])?;

        self.write_xtal_si_seq(&[(XTAL_SI_ANAPAR_WL, XTAL_SI_GND_SHDN_WL, XTAL_SI_GND_SHDN_WL)])?;
        self.apply_reg_ops(&[Set(R_AX_SYS_ADIE_PAD_PWR_CTRL, B_AX_SYM_PADPDN_WL_RFC_1P3)])?;
        self.write_xtal_si_seq(&[
            (XTAL_SI_ANAPAR_WL, XTAL_SI_SHDN_WL, XTAL_SI_SHDN_WL),
            (XTAL_SI_ANAPAR_WL, XTAL_SI_OFF_WEI, XTAL_SI_OFF_WEI),
            (XTAL_SI_ANAPAR_WL, XTAL_SI_OFF_EI, XTAL_SI_OFF_EI),
            (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_RFC2RF),
            (XTAL_SI_ANAPAR_WL, XTAL_SI_PON_WEI, XTAL_SI_PON_WEI),
            (XTAL_SI_ANAPAR_WL, XTAL_SI_PON_EI, XTAL_SI_PON_EI),
            (XTAL_SI_ANAPAR_WL, 0, XTAL_SI_SRAM2RFC),
            (XTAL_SI_XTAL_XMD_2, 0x10, XTAL_SI_LDO_LPS),
            (XTAL_SI_XTAL_XMD_4, 0, XTAL_SI_LPS_CAP),
        ])?;

        self.apply_reg_ops(&[
            Set(R_AX_PMC_DBG_CTRL2, B_AX_SYSON_DIS_PMCR_AX_WRMSK),
            Set(R_AX_SYS_ISO_CTRL, B_AX_ISO_EB2CORE),
            Clr(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B15),
        ])?;
        if !self.transport.is_mock() {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.apply_reg_ops(&[
            Clr(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B14),
            Clr(R_AX_PMC_DBG_CTRL2, B_AX_SYSON_DIS_PMCR_AX_WRMSK),
            Set(
                R_AX_GPIO0_15_EECS_EESK_LED1_PULL_LOW_EN,
                B_AX_EECS_EESK_LED1_PULL_LOW,
            ),
            Set(R_AX_DMAC_FUNC_EN, DMAC_FUNC_EN_8852C),
            Set(R_AX_DMAC_CLK_EN, DMAC_CLK_EN_8852C),
            Set(R_AX_CMAC_FUNC_EN, CMAC_FUNC_EN_8852C),
            Set(R_AX_CK_EN, CMAC_CLK_EN_ALL),
            Mask(
                R_AX_LED1_FUNC_SEL,
                B_AX_PINMUX_EESK_FUNC_SEL_V1_MASK,
                PINMUX_EESK_FUNC_SEL_BT_LOG,
            ),
        ])
    }

    fn mac_ctrl_hci_dma_trx(&self, enable: bool) -> Result<()> {
        let bits = r::B_AX_HCI_TXDMA_EN | r::B_AX_HCI_RXDMA_EN;
        let op = if enable {
            RegOp::Set(self.profile.hci_func_en, bits)
        } else {
            RegOp::Clr(self.profile.hci_func_en, bits)
        };
        self.apply_reg_ops(&[op])
    }

    /// Programs AX-MAC DLE (WDE + PLE) packet-buffer memory & quotas in a single batched IOCTL.
    #[allow(clippy::too_many_arguments)]
    fn mac_dle_init_ax(
        &self,
        wde_lnk: u32,
        wde_total: u32,
        ple_lnk: u32,
        wde_min: &[u16; 4],
        wde_max: &[u16; 4],
        ple_min: &[u16; 12],
        ple_max: &[u16; 12],
    ) -> Result<()> {
        use r::*;
        let mut batch = Vec::with_capacity(21);
        batch.push(RegProxyBatchOp::mask_write32(
            R_AX_DMAC_FUNC_EN,
            B_AX_DLE_WDE_PLE_EN,
            0,
        ));
        batch.push(RegProxyBatchOp::mask_write32(
            R_AX_DMAC_CLK_EN,
            B_AX_DLE_WDE_PLE_CLK_EN,
            B_AX_DLE_WDE_PLE_CLK_EN,
        ));
        batch.push(RegProxyBatchOp::write32(
            R_AX_WDE_PKTBUF_CFG,
            encode_dle_pktbuf_cfg(S_AX_WDE_PAGE_SEL_64, 0, wde_lnk),
        ));
        batch.push(RegProxyBatchOp::write32(
            R_AX_PLE_PKTBUF_CFG,
            encode_dle_pktbuf_cfg(
                S_AX_PLE_PAGE_SEL_128,
                (wde_total * 64) / DLE_BOUND_UNIT,
                ple_lnk,
            ),
        ));
        for (i, &reg) in [
            R_AX_WDE_QTA0_CFG,
            R_AX_WDE_QTA1_CFG,
            R_AX_WDE_QTA3_CFG,
            R_AX_WDE_QTA4_CFG,
        ]
        .iter()
        .enumerate()
        {
            batch.push(RegProxyBatchOp::write32(
                reg,
                encode_dle_quota(wde_min[i], wde_max[i]),
            ));
        }
        for i in 0..12usize {
            batch.push(RegProxyBatchOp::write32(
                R_AX_PLE_QTA0_CFG + (i as u32) * 4,
                encode_dle_quota(ple_min[i], ple_max[i]),
            ));
        }
        batch.push(RegProxyBatchOp::mask_write32(
            R_AX_DMAC_FUNC_EN,
            B_AX_DLE_WDE_PLE_EN,
            B_AX_DLE_WDE_PLE_EN,
        ));
        self.transport.batch_reg(&mut batch)?;
        self.poll_reg32(R_AX_WDE_INI_STATUS, 20, "WDE_MGN_INI_RDY", |v| {
            (v & WDE_MGN_INI_RDY) == WDE_MGN_INI_RDY
        })?;
        self.poll_reg32(R_AX_PLE_INI_STATUS, 20, "PLE_MGN_INI_RDY", |v| {
            (v & PLE_MGN_INI_RDY) == PLE_MGN_INI_RDY
        })?;
        Ok(())
    }

    /// Programs RTL8852CE DLE quotas (`RTW89_QTA_DLFW` or `RTW89_QTA_SCC`).
    fn mac_dle_init_8852c(&self, dlfw_mode: bool) -> Result<()> {
        use r::*;
        if dlfw_mode {
            self.mac_dle_init_ax(
                0,
                2048,
                2544,
                &WDE_QT_DLFW_8852C_MIN,
                &WDE_QT_DLFW_8852C_MAX,
                &PLE_QT_DLFW_8852C_MIN,
                &PLE_QT_DLFW_8852C_MAX,
            )
        } else {
            self.mac_dle_init_ax(
                3328,
                3328,
                1904,
                &WDE_QT_SCC_8852C,
                &WDE_QT_SCC_8852C,
                &PLE_QT_SCC_8852C_MIN,
                &PLE_QT_SCC_8852C_MAX,
            )
        }
    }

    /// Programs RTL8852BE (AX-MAC V0) 192 KiB DLE quotas (`rtw8852b_dle_mem_pcie`).
    fn mac_dle_init_8852b(&self, dlfw_mode: bool) -> Result<()> {
        const WDE_QT4: [u16; 4] = [0, 0, 0, 0];
        const WDE_QT7: [u16; 4] = [446, 48, 0, 16];
        const PLE_QT13: [u16; 12] = [0, 0, 16, 48, 0, 0, 0, 0, 0, 0, 0, 0];
        const PLE_QT18: [u16; 12] = [147, 0, 16, 20, 17, 13, 89, 0, 32, 14, 8, 0];
        const PLE_QT58: [u16; 12] = [147, 0, 16, 20, 157, 13, 229, 0, 172, 14, 24, 0];
        if dlfw_mode {
            self.mac_dle_init_ax(0, 1024, 64, &WDE_QT4, &WDE_QT4, &PLE_QT13, &PLE_QT13)
        } else {
            self.mac_dle_init_ax(510, 512, 496, &WDE_QT7, &WDE_QT7, &PLE_QT18, &PLE_QT58)
        }
    }

    /// Programs AX-MAC HCI Flow Control (V1 8852CE or V0 8852BE) in a single batched IOCTL.
    #[allow(clippy::too_many_arguments)]
    fn mac_hfc_init_ax(
        &self,
        fc_ctrl_reg: u32,
        ch_page_reg: u32,
        ach0_reg: u32,
        pub1: (u32, u32),
        pub2: (u32, u32),
        wp1: u32,
        wp2: u32,
        chcfg: &[(u16, u16, bool)],
        en: bool,
        h2c_en: bool,
    ) -> Result<()> {
        use r::*;
        let mut batch = Vec::with_capacity(20);
        batch.push(RegProxyBatchOp::mask_write32(
            fc_ctrl_reg,
            B_AX_HCI_FC_EN | B_AX_HCI_FC_CH12_EN,
            0,
        ));
        if !en && h2c_en {
            batch.push(RegProxyBatchOp::write32(ch_page_reg, 40u32 << 16));
            batch.push(RegProxyBatchOp::mask_write32(
                fc_ctrl_reg,
                B_AX_HCI_FC_CH12_FULL_COND_MASK | B_AX_HCI_FC_CH12_EN,
                B_AX_HCI_FC_CH12_EN,
            ));
            return self.transport.batch_reg(&mut batch);
        }
        for (ch, &(min_pg, max_pg, grp1)) in chcfg.iter().enumerate() {
            let val = ((min_pg as u32) & 0x1FFF)
                | (((max_pg as u32) & 0x1FFF) << 16)
                | if grp1 { B_AX_HFC_GRP1 } else { 0 };
            batch.push(RegProxyBatchOp::write32(ach0_reg + (ch as u32) * 4, val));
        }
        batch.push(RegProxyBatchOp::write32(pub1.0, pub1.1));
        batch.push(RegProxyBatchOp::write32(pub2.0, pub2.1));
        batch.push(RegProxyBatchOp::write32(wp1, 0));
        batch.push(RegProxyBatchOp::write32(wp2, 0));
        batch.push(RegProxyBatchOp::write32(ch_page_reg, 2u32 | (40u32 << 16)));
        let fc_mask = B_AX_HCI_FC_MODE_MASK
            | B_AX_HCI_FC_WD_FULL_COND_MASK
            | B_AX_HCI_FC_CH12_FULL_COND_MASK
            | B_AX_HCI_FC_WP_CH07_FULL_COND_MASK
            | B_AX_HCI_FC_WP_CH811_FULL_COND_MASK
            | B_AX_HCI_FC_EN
            | B_AX_HCI_FC_CH12_EN;
        let fc_val = (1u32 << 4)
            | if en { B_AX_HCI_FC_EN } else { 0 }
            | if h2c_en { B_AX_HCI_FC_CH12_EN } else { 0 };
        batch.push(RegProxyBatchOp::mask_write32(fc_ctrl_reg, fc_mask, fc_val));
        self.transport.batch_reg(&mut batch)
    }

    /// Programs RTL8852CE V1 HCI Flow Control (`0x1700..0x17A4`).
    fn mac_hfc_init_8852c(&self, en: bool, h2c_en: bool) -> Result<()> {
        use r::*;
        self.mac_hfc_init_ax(
            R_AX_HCI_FC_CTRL_V1,
            R_AX_CH_PAGE_CTRL_V1,
            R_AX_ACH0_PAGE_CTRL_V1,
            (R_AX_PUB_PAGE_CTRL1_V1, 1614u32 | (1614u32 << 16)),
            (R_AX_PUB_PAGE_CTRL2_V1, 3228),
            R_AX_WP_PAGE_CTRL1_V1,
            R_AX_WP_PAGE_CTRL2_V1,
            &HFC_CHCFG_PCIE_8852C,
            en,
            h2c_en,
        )
    }

    /// Programs RTL8852BE V0 HCI Flow Control (`0x8A00..0x8AA4`).
    fn mac_hfc_init_8852b(&self, en: bool, h2c_en: bool) -> Result<()> {
        const HFC_CHCFG_PCIE_8852B: [(u16, u16, bool); 12] = [
            (5, 341, false),
            (5, 341, false),
            (4, 342, false),
            (4, 342, false),
            (0, 0, false),
            (0, 0, false),
            (0, 0, false),
            (0, 0, false),
            (4, 342, false),
            (4, 342, false),
            (0, 0, false),
            (0, 0, false),
        ];
        self.mac_hfc_init_ax(
            self.profile.hci_fc_ctrl,
            R_AX_CH_PAGE_CTRL_V0,
            R_AX_ACH0_PAGE_CTRL_V0,
            (R_AX_PUB_PAGE_CTRL1_V0, 446),
            (R_AX_PUB_PAGE_CTRL2_V0, 446),
            R_AX_WP_PAGE_CTRL1_V0,
            R_AX_WP_PAGE_CTRL2_V0,
            &HFC_CHCFG_PCIE_8852B,
            en,
            h2c_en,
        )
    }

    fn mac_dmac_pre_init_for_chip(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        let p = self.profile;
        match p.mac_gen {
            MacGen::AxV1 => {
                self.apply_reg_ops(&[
                    W(R_AX_DMAC_FUNC_EN, DMAC_FUNC_PRE_EN_8852C),
                    W(R_AX_DMAC_CLK_EN, B_AX_DISPATCHER_CLK_EN),
                    Rmw(
                        R_AX_HAXI_INIT_CFG1,
                        B_AX_DMA_MODE_MASK
                            | B_AX_STOP_AXI_MST
                            | B_AX_TXHCI_EN_V1
                            | B_AX_RXHCI_EN_V1,
                        B_AX_TXHCI_EN_V1 | B_AX_RXHCI_EN_V1 | (DMA_MOD_PCIE_1B << 18),
                    ),
                    Clr(R_AX_HAXI_DMA_STOP1, B_AX_TX_STOP1_ALL),
                    Clr(R_AX_HAXI_DMA_STOP2, B_AX_TX_STOP2_ALL),
                    Set8(R_AX_PLATFORM_ENABLE, B_AX_AXIDMA_EN),
                ])?;
                self.mac_dle_init_8852c(true)?;
                self.mac_hfc_init_8852c(false, true)
            }
            MacGen::AxV0 => {
                let set_bits =
                    B_AX_TX_TRUNC_MODE_V0 | B_AX_RX_TRUNC_MODE_V0 | p.txhci_en_bit | p.rxhci_en_bit;
                self.apply_reg_ops(&[
                    W(R_AX_DMAC_FUNC_EN, DMAC_FUNC_PRE_EN_8852C),
                    W(R_AX_DMAC_CLK_EN, B_AX_DISPATCHER_CLK_EN),
                    Rmw(p.init_cfg1, p.rxbd_mode_bit | set_bits, set_bits),
                    Clr(p.dma_stop1_reg, p.dma_stop1_tx_mask | p.dma_io_stop_bit),
                    Set8(R_AX_PLATFORM_ENABLE, B_AX_AXIDMA_EN),
                ])?;
                self.mac_dle_init_8852b(true)?;
                self.mac_hfc_init_8852b(false, true)
            }
            MacGen::Be => self.apply_reg_ops(&[
                W(p.dmac_func_en, DMAC_FUNC_PRE_EN_8852C),
                W(R_AX_DMAC_CLK_EN, B_AX_DISPATCHER_CLK_EN),
                Rmw(
                    p.init_cfg1,
                    p.dma_io_stop_bit | p.txhci_en_bit | p.rxhci_en_bit,
                    p.txhci_en_bit | p.rxhci_en_bit,
                ),
                Clr(p.dma_stop1_reg, p.dma_stop1_tx_mask),
                Set8(R_AX_PLATFORM_ENABLE, B_AX_AXIDMA_EN),
            ]),
        }
    }

    fn mac_mem_write_cpu_local(&self, offset: u32, val: u32) -> Result<()> {
        if (r::R_AX_INDIR_ACCESS_ENTRY as u64) + 4 > self.bar_length {
            return Ok(());
        }
        self.transport
            .write32(r::R_AX_FILTER_MODEL_ADDR, r::CPU_LOCAL_BASE_ADDR + offset)?;
        self.transport.write32(r::R_AX_INDIR_ACCESS_ENTRY, val)
    }

    fn mac_mem_read_cpu_local(&self, offset: u32) -> Result<Option<u32>> {
        if (r::R_AX_INDIR_ACCESS_ENTRY as u64) + 4 > self.bar_length {
            return Ok(None);
        }
        self.transport
            .write32(r::R_AX_FILTER_MODEL_ADDR, r::CPU_LOCAL_BASE_ADDR + offset)?;
        self.transport.read32(r::R_AX_INDIR_ACCESS_ENTRY).map(Some)
    }

    fn mac_disable_cpu_ax(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        self.apply_reg_ops(&[
            Clr8(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN),
            Clr(
                R_AX_WCPU_FW_CTRL,
                B_AX_WCPU_FWDL_EN | B_AX_H2C_PATH_RDY | B_AX_FWDL_PATH_RDY,
            ),
            Clr(R_AX_SYS_CLK_CTRL, B_AX_CPU_CLK_EN),
        ])?;
        self.mac_mem_write_cpu_local(R_AX_WDT_CTRL, 0)?;
        if let Some(wdt_sts) = self.mac_mem_read_cpu_local(R_AX_WDT_STATUS)? {
            self.mac_mem_write_cpu_local(
                R_AX_WDT_STATUS,
                (wdt_sts | B_AX_FS_WDT_INT) & !B_AX_FS_WDT_INT_MSK,
            )?;
        }
        self.apply_reg_ops(&[
            Clr8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN),
            Set8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN),
        ])
    }

    fn mac_enable_cpu_ax(&self, boot_reason: u16, dlfw: bool) -> Result<()> {
        use RegOp::*;
        use r::*;
        if (self.transport.read8(R_AX_PLATFORM_ENABLE)? & B_AX_WCPU_EN) != 0 {
            return Err(PcieRadioError::InvalidState(
                "B_AX_WCPU_EN unexpectedly still set before mac_enable_cpu_ax".to_string(),
            ));
        }
        let fw_ctrl_mask =
            B_AX_WCPU_FWDL_EN | B_AX_H2C_PATH_RDY | B_AX_FWDL_PATH_RDY | B_AX_WCPU_FWDL_STS_MASK;
        self.apply_reg_ops(&[
            W(R_AX_UDM1, 0),
            W(R_AX_UDM2, 0),
            W(R_AX_HALT_H2C_CTRL, 0),
            W(R_AX_HALT_C2H_CTRL, 0),
            W(R_AX_HALT_H2C, 0),
            W(R_AX_HALT_C2H, 0),
            Set(R_AX_SYS_CLK_CTRL, B_AX_CPU_CLK_EN),
            Rmw(
                R_AX_WCPU_FW_CTRL,
                fw_ctrl_mask,
                if dlfw { B_AX_WCPU_FWDL_EN } else { 0 },
            ),
            Rmw16(
                R_AX_BOOT_REASON,
                B_AX_BOOT_REASON_MASK,
                boot_reason & B_AX_BOOT_REASON_MASK,
            ),
            Set8(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN),
        ])
    }

    fn mac_disable_cpu_be(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        // Upstream `mac_be.c:rtw89_mac_disable_cpu_be`: assert HOLD_AFTER_RESET around WCPU_EN.
        self.apply_reg_ops(&[
            Clr(R_AX_PLATFORM_ENABLE, u32::from(B_AX_WCPU_EN)),
            Set(R_AX_PLATFORM_ENABLE, B_BE_HOLD_AFTER_RESET),
            Set(R_AX_PLATFORM_ENABLE, u32::from(B_AX_WCPU_EN)),
            Clr(
                self.profile.wcpu_fw_ctrl,
                B_BE_WLANCPU_FWDL_EN
                    | B_BE_H2C_PATH_RDY
                    | B_BE_DLFW_PATH_RDY
                    | B_BE_WCPU_FWDL_STATUS_MASK,
            ),
            W(R_AX_HALT_C2H, 0),
            W(R_AX_UDM2, 0),
        ])
    }

    fn mac_enable_cpu_be(&self, dlfw: bool) -> Result<()> {
        use RegOp::*;
        use r::*;
        self.apply_reg_ops(&[
            Set(R_AX_SYS_CLK_CTRL, B_AX_CPU_CLK_EN),
            if dlfw {
                Set(self.profile.wcpu_fw_ctrl, B_BE_WLANCPU_FWDL_EN)
            } else {
                Clr(self.profile.wcpu_fw_ctrl, B_BE_WLANCPU_FWDL_EN)
            },
            Clr(R_AX_PLATFORM_ENABLE, B_BE_HOLD_AFTER_RESET),
            Set(R_AX_PLATFORM_ENABLE, u32::from(B_AX_WCPU_EN)),
        ])
    }

    fn mac_enable_bb_rf_8852c(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        let bb_rst = B_AX_FEN_BB_GLB_RSTN | B_AX_FEN_BBRSTB;
        self.apply_reg_ops(&[
            Rmw16(R_AX_SYS_FUNC_EN, bb_rst, bb_rst),
            Set(
                R_AX_SYS_ISO_CTRL_EXTEND,
                B_AX_R_SYM_FEN_WLBBGLB_1 | B_AX_R_SYM_FEN_WLBBFUN_1,
            ),
            Set(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG),
            Clr(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG),
            Set(R_AX_WLRF_CTRL, B_AX_AFC_AFEDIG),
            Mask(R_AX_AFE_OFF_CTRL1, B_AX_S0_LDO_VSEL_F_MASK, 0x1),
            Mask(R_AX_AFE_OFF_CTRL1, B_AX_S1_LDO_VSEL_F_MASK, 0x1),
            Set8(R_AX_PHYREG_SET, PHYREG_SET_ALL_CYCLE),
        ])?;
        self.write_xtal_si_seq(&[
            (XTAL_SI_XTAL0, 0x07, 0xFF),
            (XTAL_SI_ANAPAR_WL, 0x6C, 0xFF),
            (XTAL_SI_WL_RFC_S0, 0xC7, 0xFF),
            (XTAL_SI_WL_RFC_S1, 0xC7, 0xFF),
            (XTAL_SI_XTAL3, 0x0D, 0xFF),
        ])
    }

    fn pci_mac_pre_init_v1(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        let p = self.profile;
        let mut stop_ops = vec![
            Set(p.dma_stop1_reg, p.dma_stop1_tx_mask),
            Clr(p.init_cfg1, p.txhci_en_bit | p.rxhci_en_bit),
        ];
        if let Some(stop2) = p.dma_stop2_reg {
            stop_ops.push(Set(stop2, p.dma_stop2_all_mask));
        }
        self.apply_reg_ops(&stop_ops)?;
        self.poll_reg32(p.dma_busy1_reg, 10, "DMA_BUSY1", |v| {
            (v & p.dma_busy1_tx_mask) == 0
        })?;
        if let Some(busy2) = p.dma_busy2_reg {
            self.poll_reg32(busy2, 10, "DMA_BUSY2", |v| (v & p.dma_busy2_mask) == 0)?;
        }
        self.poll_reg32(p.dma_busy3_reg, 10, "DMA_BUSY3", |v| {
            (v & p.dma_busy3_rx_mask) == 0
        })?;

        let mut cfg_ops = Vec::with_capacity(12);
        cfg_ops.push(Set(p.txbd_clr1_reg, p.txbd_clr1_all));
        if let Some(clr2) = p.txbd_clr2_reg {
            cfg_ops.push(Set(clr2, p.txbd_clr2_all));
        }
        cfg_ops.extend_from_slice(&[
            Set(p.rxbd_clr_reg, p.rxbd_clr_all),
            Clr(p.init_cfg1, p.rxbd_mode_bit),
            Clr(p.dma_io_stop_reg, p.dma_io_stop_bit),
            Mask(p.exp_ctrl_reg, p.max_tag_num_mask, MAC_AX_TAG_NUM_8),
        ]);
        match p.mac_gen {
            MacGen::AxV1 => cfg_ops.extend_from_slice(&[
                Mask(
                    R_AX_HAXI_INIT_CFG1,
                    B_AX_HAXI_MAX_TXDMA_MASK,
                    MAC_AX_TX_BURST_V1_256B,
                ),
                Mask(
                    R_AX_HAXI_INIT_CFG1,
                    B_AX_HAXI_MAX_RXDMA_MASK,
                    MAC_AX_RX_BURST_V1_128B,
                ),
                Mask(
                    R_AX_HAXI_INIT_CFG1,
                    B_AX_WD_ITVL_IDLE_V1_MASK,
                    MAC_AX_WD_DMA_INTVL_256NS,
                ),
                Mask(
                    R_AX_HAXI_INIT_CFG1,
                    B_AX_WD_ITVL_ACT_V1_MASK,
                    MAC_AX_WD_DMA_INTVL_256NS,
                ),
                Set(
                    R_AX_TX_ADDRESS_INFO_MODE_SETTING,
                    B_AX_HOST_ADDR_INFO_8B_SEL,
                ),
                Clr(R_AX_PKTIN_SETTING, B_AX_WD_ADDR_INFO_LENGTH),
            ]),
            MacGen::AxV0 => {
                cfg_ops.push(Set(
                    p.init_cfg1,
                    B_AX_TX_TRUNC_MODE_V0 | B_AX_RX_TRUNC_MODE_V0,
                ));
            }
            MacGen::Be => {}
        }
        self.apply_reg_ops(&cfg_ops)?;

        self.allocate_and_program_rings()?;

        if p.rst_bdram_bit != 0 {
            self.apply_reg_ops(&[Set(p.init_cfg1, p.rst_bdram_bit)])?;
            self.poll_reg32(p.init_cfg1, 20, "RST_BDRAM", |v| (v & p.rst_bdram_bit) == 0)?;
        }
        self.apply_reg_ops(&[
            W(p.dma_stop1_reg, p.dma_stop1_tx_mask & !p.dma_stop1_ch12_bit),
            Set(p.init_cfg1, p.txhci_en_bit | p.rxhci_en_bit),
        ])
    }

    fn submit_ch12_packet(&self, packet: &[u8]) -> Result<()> {
        if packet.is_empty() || packet.len() > DMA_SLOT_BYTES {
            return Err(PcieRadioError::Dma(format!(
                "invalid CH12 packet size {} (expected 1..={DMA_SLOT_BYTES})",
                packet.len()
            )));
        }
        let mut rings = self.lock_rings()?;
        let ch12 = rings.tx_fw.as_mut().ok_or_else(|| {
            PcieRadioError::Dma("CH12 FWCMD TXBD ring is not allocated".to_string())
        })?;
        let ch12_idx_reg = self.profile.ch12.idx;

        let slot = ch12.host_idx % ch12.ring_len;
        let next_host = (slot + 1) % ch12.ring_len;
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            let hw_idx =
                ((self.transport.read32(ch12_idx_reg)? >> 16) & 0x0FFF) as u16 % ch12.ring_len;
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
        self.transport.write16(ch12_idx_reg, ch12.host_idx)
    }

    /// Pipelines firmware section chunks onto the CH12 TXBD ring with a single stack buffer,
    /// cached `hw_idx`, and batched doorbell writes (up to `ring_len / 2` chunks per doorbell).
    fn submit_ch12_fwdl_chunks<'a, I>(&self, fmt: TxWdFormat, chunks: I) -> Result<()>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut rings = self.lock_rings()?;
        let ch12 = rings.tx_fw.as_mut().ok_or_else(|| {
            PcieRadioError::Dma("CH12 FWCMD TXBD ring is not allocated".to_string())
        })?;
        let ch12_idx_reg = self.profile.ch12.idx;
        let ring_len = ch12.ring_len;
        let batch_cap = (ring_len / 2).max(1);
        let mut hw_idx = ((self.transport.read32(ch12_idx_reg)? >> 16) & 0x0FFF) as u16 % ring_len;
        let mut pkt_buf = [0u8; DMA_SLOT_BYTES];
        let mut pending = 0u16;

        for chunk in chunks {
            let hdr_len = match fmt {
                TxWdFormat::V0 => {
                    pkt_buf[..RTW89_FWCMD_TXDESC_V0_SIZE]
                        .copy_from_slice(&encode_fwcmd_txdesc_v0(chunk.len() as u16, true));
                    RTW89_FWCMD_TXDESC_V0_SIZE
                }
                TxWdFormat::V1 => {
                    pkt_buf[..RTW89_FWCMD_TXDESC_V1_SIZE]
                        .copy_from_slice(&encode_fwcmd_txdesc_v1(chunk.len() as u16, true));
                    RTW89_FWCMD_TXDESC_V1_SIZE
                }
                TxWdFormat::V2 => {
                    pkt_buf[..RTW89_RX_DESC_V2_SHORT_SIZE]
                        .copy_from_slice(&encode_fwcmd_txdesc_v2(chunk.len() as u16, true));
                    RTW89_RX_DESC_V2_SHORT_SIZE
                }
            };
            let pkt_len = hdr_len + chunk.len();
            if chunk.is_empty() || pkt_len > DMA_SLOT_BYTES {
                return Err(PcieRadioError::Dma(format!(
                    "invalid CH12 FWDL chunk size {} (total {pkt_len} > {DMA_SLOT_BYTES})",
                    chunk.len()
                )));
            }
            pkt_buf[hdr_len..pkt_len].copy_from_slice(chunk);

            let slot = ch12.host_idx % ring_len;
            let next_host = (slot + 1) % ring_len;
            if next_host == hw_idx {
                if pending > 0 {
                    self.transport.write16(ch12_idx_reg, ch12.host_idx)?;
                    pending = 0;
                }
                let deadline = Instant::now() + Duration::from_millis(200);
                loop {
                    hw_idx =
                        ((self.transport.read32(ch12_idx_reg)? >> 16) & 0x0FFF) as u16 % ring_len;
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
            }

            let data_offset = (slot as u32) * (DMA_SLOT_BYTES as u32);
            let bd_offset = (slot as u32) * (RTW89_PCI_TXBD_SIZE as u32);
            let slot_addr = ch12
                .data_pool
                .device_addr
                .saturating_add(data_offset as u64);
            self.transport
                .write_dma(ch12.data_pool.handle, data_offset, &pkt_buf[..pkt_len])?;
            let txbd = Rtw89PciTxBd {
                length: pkt_len as u16,
                option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
                dma_addr: slot_addr,
                reserved: 0,
            };
            self.transport
                .write_dma(ch12.bd_ring.handle, bd_offset, &txbd.encode())?;
            ch12.host_idx = next_host;
            pending += 1;
            if pending >= batch_cap {
                self.transport.write16(ch12_idx_reg, ch12.host_idx)?;
                pending = 0;
            }
        }
        if pending > 0 {
            self.transport.write16(ch12_idx_reg, ch12.host_idx)?;
        }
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
            let mut rings = self.lock_rings()?;
            let current = rings.h2c_seq;
            rings.h2c_seq = rings.h2c_seq.wrapping_add(1);
            current
        };
        let pkt = build_h2c_packet_for_fmt(
            self.profile.txwd_fmt,
            cat,
            class,
            func,
            seq,
            rec_ack || seq.is_multiple_of(4),
            done_ack,
            payload,
        );
        self.submit_ch12_packet(&pkt)
    }

    /// Sends upstream BSD-3-Clause `rtw89` BTC firmware initialization & control H2C commands
    /// (`CXDRVINFO_INIT`, `CXDRVINFO_CTRL` with `always_freerun = true`) over CH12 on `RTL8852CE`
    /// (`MacGen::AxV1`) so firmware coordinates 2.4 GHz Bluetooth audio/HID smoothly alongside
    /// 5 GHz AWDL bursts without imposing an unconfigured TDMA slot table.
    ///
    /// No-op on `RTL8852BE` / `RTL8922AE`, whose firmware versions use chip-specific BTC v7/v8
    /// 3-byte `cxhdr_v7` schemas (hardware WL->BT scoreboard updates still apply on all chips).
    pub fn send_btc_init_and_ctrl_h2c(
        &self,
        efuse: &crate::rtw8852c_efuse::Rtl8852cEfuse,
        chip_cv: u8,
    ) -> Result<()> {
        if self.profile.mac_gen != MacGen::AxV1 {
            return Ok(());
        }
        let init_pl =
            build_h2c_btc_init_payload(efuse.rfe_type, chip_cv, efuse.is_shared_antenna(), true);
        self.send_h2c_cmd(
            H2C_CAT_OUTSRC,
            H2C_CL_BTC_SET,
            H2C_FUNC_BTC_SET_DRV_INFO,
            false,
            false,
            &init_pl,
        )?;
        // `always_freerun = true`: preserves proven 5 GHz FREERUN GNT coexistence without
        // requiring separate `SET_SLOT_TABLE` / `SET_CX_POLICY` H2Cs.
        let ctrl_pl = build_h2c_btc_ctrl_payload(false, false, true);
        self.send_h2c_cmd(
            H2C_CAT_OUTSRC,
            H2C_CL_BTC_SET,
            H2C_FUNC_BTC_SET_DRV_INFO,
            false,
            false,
            &ctrl_pl,
        )
    }

    /// Sends an upstream BSD-3-Clause `rtw89` BTC role/channel update H2C command
    /// (`CXDRVINFO_ROLE` v101) over CH12 on `RTL8852CE` (`MacGen::AxV1`).
    /// (`connected = false` notifies `BTC_WLINK_V0_NOLINK` on teardown; no-op on non-AxV1 chips.)
    pub fn send_btc_role_h2c(
        &self,
        connected: bool,
        channel: u16,
        bw: ChannelBandwidth,
    ) -> Result<()> {
        if self.profile.mac_gen != MacGen::AxV1 {
            return Ok(());
        }
        let bw_code = match bw {
            ChannelBandwidth::Mhz20 => 0u8,
            ChannelBandwidth::Mhz40 => 1u8,
            ChannelBandwidth::Mhz80 => 2u8,
        };
        // RTW89_WIFI_ROLE_STATION = 1
        let role_pl = build_h2c_btc_role_v101_payload(connected, channel, bw_code, 1);
        self.send_h2c_cmd(
            H2C_CAT_OUTSRC,
            H2C_CL_BTC_SET,
            H2C_FUNC_BTC_SET_DRV_INFO,
            false,
            false,
            &role_pl,
        )
    }

    /// Sends an upstream BSD-3-Clause `rtw89` BTC RFK notification H2C command (`CXDRVINFO_RFK`:
    /// `BTC_WRFK_START` before RFK, `BTC_WRFK_STOP` after RFK) on `RTL8852CE` (`MacGen::AxV1`).
    pub fn send_btc_rfk_h2c(&self, starting: bool, channel: u16) -> Result<()> {
        if self.profile.mac_gen != MacGen::AxV1 {
            return Ok(());
        }
        let state = if starting {
            BTC_WRFK_START
        } else {
            BTC_WRFK_STOP
        };
        let band = if channel <= 14 { 0u8 } else { 1u8 };
        // path_map=0x03 (Path A+B), phy_map=0x01 (PHY0), rfk_type=0 (IQK/general RFK)
        let rfk_pl = build_h2c_btc_rfk_payload(state, 0x03, 0x01, band, 0);
        self.send_h2c_cmd(
            H2C_CAT_OUTSRC,
            H2C_CL_BTC_SET,
            H2C_FUNC_BTC_SET_DRV_INFO,
            false,
            false,
            &rfk_pl,
        )
    }

    fn upload_firmware_ch12(&self, fw: &VerifiedPcieFirmware) -> Result<()> {
        let chip_cv = ((self.transport.read32(r::R_AX_SYS_CFG1)? & r::B_AX_CHIP_VER_MASK)
            >> r::B_AX_CHIP_VER_SHIFT) as u8;
        let is_mock_source = fw.source_path.to_string_lossy().starts_with("<mock>");
        let synthetic_wrapped = match parse_firmware_image(&fw.data, chip_cv) {
            Ok(_) => None,
            Err(_) if is_mock_source => Some(build_synthetic_fw_subimage_v0(
                (0, 27, 122, 0),
                &[(0x0010_0000, 2, &fw.data)],
            )),
            Err(err) => return Err(err),
        };
        let parsed =
            parse_firmware_image(synthetic_wrapped.as_deref().unwrap_or(&fw.data), chip_cv)?;
        let ax_chip = !matches!(self.profile.mac_gen, MacGen::Be);

        let mut last_err = None;
        for attempt in 0..2u8 {
            if attempt > 0 {
                tracing::warn!(attempt = attempt + 1, chip = %self.chipset, "retrying rtw89 WCPU FWDL");
                if ax_chip {
                    let _ = self.mac_disable_cpu_ax();
                } else {
                    let _ = self.mac_disable_cpu_be();
                }
                self.mac_dmac_pre_init_for_chip()?;
                self.pci_mac_pre_init_v1()?;
            }
            match self.try_upload_firmware_once(fw, &parsed, ax_chip) {
                Ok(()) => {
                    tracing::info!(
                        chip = %self.chipset,
                        fw_ver = ?parsed.header.version,
                        sections = parsed.header.sections.len(),
                        cv = chip_cv,
                        "rtw89 WCPU firmware download ready"
                    );
                    return Ok(());
                }
                Err(err) => {
                    tracing::warn!(
                        attempt = attempt + 1,
                        chip = %self.chipset,
                        fw_ctrl = format_args!(
                            "{:#010x}",
                            self.transport.read32(self.profile.wcpu_fw_ctrl).unwrap_or(0)
                        ),
                        udm1 = format_args!(
                            "{:#010x}",
                            self.transport.read32(r::R_AX_UDM1).unwrap_or(0)
                        ),
                        udm2 = format_args!(
                            "{:#010x}",
                            self.transport.read32(r::R_AX_UDM2).unwrap_or(0)
                        ),
                        ch12_idx = format_args!(
                            "{:#010x}",
                            self.transport.read32(self.profile.ch12.idx).unwrap_or(0)
                        ),
                        "rtw89 FWDL attempt failed: {err}"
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
        let fw_ctrl_reg = self.profile.wcpu_fw_ctrl;
        let fmt = self.profile.txwd_fmt;
        if ax_chip {
            self.mac_disable_cpu_ax()?;
            self.mac_enable_cpu_ax(0, true)?;
            self.poll_reg32(fw_ctrl_reg, 500, "B_AX_H2C_PATH_RDY", |v| {
                (v & r::B_AX_H2C_PATH_RDY) != 0
            })?;
        } else {
            self.mac_disable_cpu_be()?;
            self.mac_enable_cpu_be(true)?;
            self.poll_reg32(fw_ctrl_reg, 500, "B_BE_H2C_PATH_RDY", |v| {
                (v & B_BE_H2C_PATH_RDY) != 0
            })?;
        }

        let dl_hdr = parsed.build_download_header(ax_chip);
        debug_assert!(dl_hdr.len() >= RTW89_FW_HDR_V0_SIZE);
        self.submit_ch12_packet(&build_h2c_fwdl_header_packet_for_fmt(fmt, &dl_hdr, 0))?;

        if ax_chip {
            self.poll_reg32(fw_ctrl_reg, 500, "B_AX_FWDL_PATH_RDY", |v| {
                (v & r::B_AX_FWDL_PATH_RDY) != 0
            })?;
        } else {
            self.poll_reg32(fw_ctrl_reg, 500, "B_BE_DLFW_PATH_RDY", |v| {
                (v & B_BE_DLFW_PATH_RDY) != 0
            })?;
        }
        self.transport.batch_reg(&mut [
            RegProxyBatchOp::write32(r::R_AX_HALT_H2C_CTRL, 0),
            RegProxyBatchOp::write32(r::R_AX_HALT_C2H_CTRL, 0),
        ])?;

        let chunk_len = parsed.chunk_size(ax_chip);
        for section in parsed.header.sections.iter().filter(|s| !s.ignore) {
            self.submit_ch12_fwdl_chunks(fmt, parsed.section_payload(section)?.chunks(chunk_len))?;
        }

        let (mask, shift, ready, csum_fail, sec_fail_a, sec_fail_b, cv_fail, label) = if ax_chip {
            (
                r::B_AX_WCPU_FWDL_STS_MASK,
                r::B_AX_WCPU_FWDL_STS_SHIFT,
                r::RTW89_FWDL_WCPU_FW_INIT_RDY,
                r::RTW89_FWDL_CHECKSUM_FAIL,
                r::RTW89_FWDL_SECURITY_FAIL,
                r::RTW89_FWDL_SECURITY_FAIL,
                r::RTW89_FWDL_CV_NOT_MATCH,
                "WCPU_FW_INIT_RDY",
            )
        } else {
            (
                B_BE_WCPU_FWDL_STATUS_MASK,
                B_BE_WCPU_FWDL_STATUS_SHIFT,
                BE_FWDL_STATUS_INIT_RDY,
                BE_FWDL_STATUS_CHECKSUM_FAIL,
                BE_FWDL_STATUS_SEC_FAIL_0,
                BE_FWDL_STATUS_SEC_FAIL_1,
                BE_FWDL_STATUS_CV_NOT_MATCH,
                "BE_WCPU_FW_INIT_RDY",
            )
        };
        let status_reg = self.poll_reg32(fw_ctrl_reg, 2000, label, |v| {
            let sts = ((v & mask) >> shift) as u8;
            sts == ready
                || sts == csum_fail
                || sts == sec_fail_a
                || sts == sec_fail_b
                || sts == cv_fail
        })?;
        let final_sts = ((status_reg & mask) >> shift) as u8;
        if final_sts != ready {
            let reason = if final_sts == csum_fail {
                "CHECKSUM_FAIL"
            } else if final_sts == sec_fail_a || final_sts == sec_fail_b {
                "SECURITY_FAIL"
            } else if final_sts == cv_fail {
                "CV_NOT_MATCH"
            } else {
                "UNEXPECTED"
            };
            return Err(PcieRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!(
                    "WCPU rejected firmware image: {reason} ({final_sts}) (WCPU_FW_CTRL=0x{status_reg:08X})"
                ),
            });
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // RTL8852CE Complete DMAC / CMAC / Port0 / CCTL / EDCA / Peer MACID Init
    // -----------------------------------------------------------------------

    /// Shared AX-MAC DMAC init for RTL8852BE (`is_v1 = false`) and RTL8852CE (`is_v1 = true`).
    fn dmac_init_ax(&self, is_v1: bool) -> Result<()> {
        use RegOp::*;
        use r::*;
        self.apply_reg_ops(&[
            Set(R_AX_DMAC_FUNC_EN, DMAC_FUNC_EN_8852C),
            Set(R_AX_DMAC_CLK_EN, DMAC_CLK_EN_8852C),
        ])?;
        if is_v1 {
            self.mac_dle_init_8852c(false)?;
            self.apply_reg_ops(&[
                Mask(
                    R_AX_TXPKTCTL_B0_PRELD_CFG0,
                    B_AX_B0_PRELD_USEMAXSZ_MASK,
                    PRELD_B0_MAX_SIZE_8852C,
                ),
                Set(R_AX_TXPKTCTL_B0_PRELD_CFG0, B_AX_B0_PRELD_FEN),
                Mask(
                    R_AX_TXPKTCTL_B0_PRELD_CFG1,
                    B_AX_B0_PRELD_NXT_TXENDWIN_MASK,
                    PRELD_NEXT_WND,
                ),
                Mask(
                    R_AX_TXPKTCTL_B0_PRELD_CFG1,
                    B_AX_B0_PRELD_NXT_RSVMINSZ_MASK,
                    PRELD_AMSDU_SIZE,
                ),
            ])?;
            self.mac_hfc_init_8852c(true, true)?;
        } else {
            self.mac_dle_init_8852b(false)?;
            self.mac_hfc_init_8852b(true, true)?;
        }
        self.apply_reg_ops(&[Set8(R_AX_SS_CTRL, B_AX_SS_EN as u8)])?;
        self.poll_reg32(R_AX_SS_CTRL, 50, "B_AX_SS_INIT_DONE_1", |v| {
            (v & B_AX_SS_INIT_DONE_1) != 0
        })?;
        let mut tail = vec![
            Set(R_AX_SS_CTRL, B_AX_SS_WARM_INIT_FLG),
            Clr(R_AX_SS_CTRL, B_AX_SS_NONEMPTY_SS2FINFO_EN),
            Mask(R_AX_SS2FINFO_PATH, B_AX_SS_DEST_QUEUE_MASK, SS2F_PATH_WLCPU),
            W(R_AX_ACTION_FWD0, TRXCFG_MPDU_PROC_ACT_FRWD),
            W(R_AX_TF_FWD, TRXCFG_MPDU_PROC_TF_FRWD),
            Set(R_AX_MPDU_PROC, B_AX_APPEND_FCS | B_AX_A_ICV_ERR),
        ];
        if is_v1 {
            let sec_bits = B_AX_CLK_EN_CGCMP
                | B_AX_CLK_EN_WAPI
                | B_AX_CLK_EN_WEP_TKIP
                | B_AX_SEC_TX_ENC
                | B_AX_SEC_RX_DEC
                | B_AX_MC_DEC
                | B_AX_BC_DEC
                | B_AX_UC_MGNT_DEC;
            tail.extend_from_slice(&[
                W(R_AX_CUT_AMSDU_CTRL, TRXCFG_MPDU_PROC_CUT_CTRL),
                Set(R_AX_SEC_ENG_CTRL, sec_bits),
                Set(R_AX_SEC_MPDU_PROC, B_AX_APPEND_ICV | B_AX_APPEND_MIC),
                Mask(R_AX_SEC_DEBUG1, B_AX_TX_TIMEOUT_SEL_MASK, AX_TX_TO_VAL),
            ]);
        }
        tail.extend_from_slice(&[
            Mask(R_AX_WDRLS_CFG, B_AX_WDRLS_MODE_MASK, RTW89_RPR_MODE_POH),
            Set(R_AX_RLSRPT0_CFG0, B_AX_RLSRPT0_FLTR_MAP_MASK),
            Mask(R_AX_RLSRPT0_CFG1, B_AX_RLSRPT0_AGGNUM_MASK, 30),
            Mask(R_AX_RLSRPT0_CFG1, B_AX_RLSRPT0_TO_MASK, 255),
        ]);
        self.apply_reg_ops(&tail)
    }

    fn cmac_init_8852c(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        self.apply_reg_ops(&[
            Set(R_AX_CMAC_FUNC_EN, CMAC_FUNC_EN_8852C),
            Set(R_AX_CK_EN, CMAC_CLK_EN_ALL),
            Mask(
                R_AX_PREBKF_CFG_1,
                B_AX_SIFS_MACTXEN_T1_MASK,
                SIFS_MACTXEN_T1_V1,
            ),
            Clr(R_AX_CCA_CFG_0, B_AX_BTCCA_EN),
        ])?;
        if (self.transport.read32(R_AX_SEC_ENG_CTRL)? & B_AX_TX_PARTIAL_MODE) == 0 {
            self.write32_mask(R_AX_PREBKF_CFG_0, B_AX_PREBKF_TIME_MASK, SCH_PREBKF_24US)?;
        }
        self.apply_reg_ops(&[
            Set(R_AX_CTN_TXEN, B_AX_CTN_TXEN_ALL_MASK),
            Set(
                R_AX_ADDR_CAM_CTRL,
                (0x7Fu32 << 16) | B_AX_ADDR_CAM_CLR | B_AX_ADDR_CAM_EN,
            ),
        ])?;
        self.poll_reg32(R_AX_ADDR_CAM_CTRL, 50, "B_AX_ADDR_CAM_CLR", |v| {
            (v & B_AX_ADDR_CAM_CLR) == 0
        })?;

        self.apply_rx_filter()?;
        self.apply_reg_ops(&[
            W16(R_AX_PLCP_HDR_FLTR, PLCP_HDR_FLTR_8852C),
            Set(R_AX_PPDU_STAT, B_AX_PPDU_STAT_RPT_EN_ALL),
            Rmw(
                R_AX_CCA_CONTROL,
                CCA_CONTROL_SET_AX | CCA_CONTROL_CLR_AX,
                CCA_CONTROL_SET_AX & !CCA_CONTROL_CLR_AX,
            ),
            Set(R_AX_RSP_CHK_SIG, B_AX_RSP_CHK_NAV_ALL),
            Set(R_AX_TRXPTCL_RESP_0, B_AX_RSP_CHK_CCA_ALL),
            Set(R_AX_WMAC_NAV_CTL, B_AX_WMAC_NAV_EN_ALL),
            Mask(R_AX_WMAC_NAV_CTL, B_AX_WMAC_NAV_UPPER_MASK, 0xC4),
            Clr8(R_AX_RX_SR_CTRL, B_AX_SR_EN),
            Set8(R_AX_BSSID_SRC_CTRL, B_AX_PLCP_SRC_EN),
            Clr(R_AX_MAC_LOOPBACK, B_AX_MACLBK_EN),
            Mask(R_AX_TCR0, B_AX_TCR_UDF_THSD_MASK, 6),
            Mask(R_AX_TXD_FIFO_CTRL, B_AX_TXDFIFO_HIGH_MCS_THRE_MASK, 7),
            Mask(R_AX_TXD_FIFO_CTRL, B_AX_TXDFIFO_LOW_MCS_THRE_MASK, 7),
            Mask(R_AX_TRXPTCL_RESP_0, B_AX_WMAC_SPEC_SIFS_CCK_MASK, 0x0A),
            Mask(R_AX_TRXPTCL_RESP_0, B_AX_WMAC_SPEC_SIFS_OFDM_MASK, 0x11),
            Set(R_AX_RXTRIG_TEST_USER_2, B_AX_RXTRIG_FCSCHK_EN),
            Clr(R_AX_TRXPTCL_RRSR_CTL_0, B_AX_WMAC_RESP_REF_RATE_SEL),
            Mask(R_AX_PTCL_RRSR1, B_AX_RSC_MASK, 2),
            Mask(
                R_AX_RESPBA_CAM_CTRL,
                B_AX_BACAM_RST_MASK,
                S_AX_BACAM_RST_ALL,
            ),
        ])?;
        let _ = self.poll_reg32(R_AX_RESPBA_CAM_CTRL, 20, "B_AX_BACAM_RST_MASK", |v| {
            (v & B_AX_BACAM_RST_MASK) == 0
        });
        self.apply_reg_ops(&[
            Rmw16(R_AX_DLK_PROTECT_CTL, 0xFFF0, (15 << 4) | (32 << 8)),
            Set8(R_AX_RESPBA_CAM_CTRL, B_AX_SSN_SEL),
            Mask8(R_AX_RCR, B_AX_CH_EN_MASK, 0x1),
            Rmw(
                R_AX_SIFS_SETTING,
                B_AX_HW_CTS2SELF_PKT_LEN_TH_MASK
                    | B_AX_HW_CTS2SELF_PKT_LEN_TH_TWW_MASK
                    | B_AX_HW_CTS2SELF_EN,
                (4 << 24) | (1 << 18) | B_AX_HW_CTS2SELF_EN,
            ),
            Rmw(
                R_AX_PTCL_FSM_MON,
                B_AX_PTCL_TX_ARB_TO_THR_MASK | B_AX_PTCL_TX_ARB_TO_MODE,
                0x3F,
            ),
            Set8(
                R_AX_PTCL_COMMON_SETTING_0,
                B_AX_CMAC_TX_MODE_0 | B_AX_CMAC_TX_MODE_1,
            ),
            Clr8(R_AX_PTCL_COMMON_SETTING_0, B_AX_PTCL_TRIGGER_SS_ALL),
            Mask8(R_AX_PTCLRPT_FULL_HDL, B_AX_SPE_RPT_PATH_MASK, 1),
        ])
    }

    fn mac_dmac_cmac_tbl_init(&self, mac_id: u8) -> Result<()> {
        if (r::R_AX_INDIR_ACCESS_ENTRY as u64) + 32 > self.bar_length {
            return Ok(());
        }
        // DW3 sets `max_agg_num = 63` (up to 64 MPDUs per A-MPDU) with `max_agg_num_sel = 0`.
        const CMAC_INIT_VALS: [u32; 8] = [
            0x0000_0004,
            0x400A_0004,
            0x0000_0000,
            0x0000_003F,
            0x0000_0000,
            0x0E43_000B,
            0x0000_0000,
            0x000B_8109,
        ];
        let dmac_base = r::DMAC_TBL_BASE_ADDR + ((mac_id as u32) << 4);
        let cmac_base = r::CMAC_TBL_BASE_ADDR + (mac_id as u32) * r::CCTL_INFO_SIZE;
        let mut ops = [RegProxyBatchOp::default(); 17];
        for i in 0..4usize {
            ops[i * 2] =
                RegProxyBatchOp::write32(r::R_AX_FILTER_MODEL_ADDR, dmac_base + (i as u32) * 4);
            ops[i * 2 + 1] = RegProxyBatchOp::write32(r::R_AX_INDIR_ACCESS_ENTRY, 0);
        }
        ops[8] = RegProxyBatchOp::write32(r::R_AX_FILTER_MODEL_ADDR, cmac_base);
        for (i, &val) in CMAC_INIT_VALS.iter().enumerate() {
            ops[9 + i] = RegProxyBatchOp::write32(r::R_AX_INDIR_ACCESS_ENTRY + (i as u32) * 4, val);
        }
        self.transport.batch_reg(&mut ops)
    }

    fn mac_vif_init_8852c(&self, station_mac: [u8; 6]) -> Result<()> {
        use RegOp::*;
        use r::*;
        self.apply_reg_ops(&[
            Clr(R_AX_PORT_CFG_P0, B_AX_PORT_FUNC_EN | B_AX_BRK_SETUP),
            Set(R_AX_PORT_CFG_P0, B_AX_TSFTR_RST),
            Mask(R_AX_PORT_CFG_P0, B_AX_NET_TYPE_MASK, 1),
            Set(
                R_AX_PORT_CFG_P0,
                B_AX_RX_BSSID_FIT_EN | B_AX_TSF_UDT_EN | B_AX_PORT_FUNC_EN,
            ),
        ])?;

        self.mac_dmac_cmac_tbl_init(0)?;
        self.send_h2c_cmd(
            H2C_CAT_MAC,
            H2C_CL_MAC_FW_OFLD,
            H2C_FUNC_MAC_MACID_PAUSE,
            true,
            false,
            &build_h2c_macid_pause_payload(0, false),
        )?;
        self.send_h2c_done(
            H2C_CL_MAC_MEDIA_RPT,
            H2C_FUNC_MAC_FWROLE_MAINTAIN,
            &build_h2c_role_maintain_payload(0, 0, 0, 1, 0, 0),
        )?;
        self.send_h2c_done(
            H2C_CL_MAC_MEDIA_RPT,
            H2C_FUNC_MAC_JOININFO,
            &build_h2c_join_info_payload(0, false, 0, 0, 0, 1, 1, 0),
        )?;
        self.send_h2c_done(
            H2C_CL_MAC_ADDR_CAM_UPDATE,
            H2C_FUNC_MAC_ADDR_CAM_UPD,
            &build_h2c_addr_cam_v0_payload(station_mac, AWDL_BSSID, 0, 0, true),
        )?;
        self.send_cctl_for_macid(0)?;

        // 5 GHz 802.11a/ax EDCA timing (slot = 9 us, SIFS = 16 us: aifs = aifsn * 9 + 16).
        for (ac, aifs, cwmin, cwmax, txop) in [
            (0u8, 43u8, 4u8, 10u8, 0u16),
            (1, 79, 4, 10, 0),
            (2, 34, 3, 4, 94),
            (3, 34, 2, 3, 47),
        ] {
            self.send_h2c_done(
                H2C_CL_MAC_FW_OFLD,
                H2C_FUNC_USR_EDCA,
                &build_h2c_edca_payload(0, 0, ac, aifs, cwmin, cwmax, txop),
            )?;
        }
        Ok(())
    }

    fn send_cctl_for_macid(&self, mac_id: u8) -> Result<()> {
        let cctl = build_h2c_cctlinfo_ud_payload(mac_id, 0x03, 0, 1, 0x004, 0x004, false);
        self.send_h2c_done(H2C_CL_MAC_FR_EXCHG, H2C_FUNC_MAC_CCTLINFO_UD_V1, &cctl)?;
        self.send_h2c_done(H2C_CL_MAC_FR_EXCHG, H2C_FUNC_MAC_CCTLINFO_UD, &cctl)
    }

    fn program_ba_cam(&self, config: &BlockAckConfig) -> Result<()> {
        if config.tid > 15 {
            return Err(PcieRadioError::InvalidState(format!(
                "invalid Block Ack TID {} (expected 0..=15)",
                config.tid
            )));
        }
        if !self.initialized.load(Ordering::Acquire) {
            return Ok(());
        }
        let mac_id = if config.enabled {
            self.register_peer_macid(config.peer_mac).unwrap_or(0)
        } else {
            self.peer_macid(config.peer_mac).unwrap_or(0)
        };
        let entry_idx = {
            let mut peers = self
                .peers
                .lock()
                .map_err(|_| PcieRadioError::InvalidState("peers lock poisoned".to_string()))?;
            if config.enabled {
                peers.alloc_ba_cam_idx(mac_id, config.tid).ok_or_else(|| {
                    PcieRadioError::InvalidState("RX BA CAM full (16 entries)".to_string())
                })?
            } else {
                let Some(i) = peers.free_ba_cam_idx(mac_id, config.tid) else {
                    return Ok(());
                };
                i
            }
        };
        let ba = build_h2c_ba_cam_payload(config, mac_id, entry_idx, 0);
        self.send_h2c_done(H2C_CL_BA_CAM, H2C_FUNC_MAC_BA_CAM, &ba)
    }

    /// Allocates or returns a dedicated per-peer hardware MACID (`1..=31`) and installs its
    /// `ADDR_CAM` + `CCTLINFO_UD` entries so unicast frames to/from `peer_mac` get 16 µs HW ACKs.
    ///
    /// **Lock invariant**: MUST be called strictly outside `self.rings.lock()`.
    pub fn register_peer_macid(&self, peer_mac: [u8; 6]) -> Result<u8> {
        if validate_unicast_mac(peer_mac).is_err() {
            return Ok(0);
        }
        let assigned = {
            let mut peers = self
                .peers
                .lock()
                .map_err(|_| PcieRadioError::InvalidState("peers lock poisoned".to_string()))?;
            if let Some(existing) = peers.by_mac.get(&peer_mac) {
                return Ok(existing.mac_id);
            }
            if peers.by_mac.len() >= 31 {
                return Ok(0);
            }
            let next = (peers.by_mac.len() as u8) + 1;
            let rssi = self.counters.last_rssi_dbm.load(Ordering::Relaxed);
            peers
                .by_mac
                .insert(peer_mac, PeerLinkState::new(next, rssi, self.rate_mode()));
            peers.mac_by_id[next as usize] = Some(peer_mac);
            next
        };

        if self.initialized.load(Ordering::Acquire) {
            let station_mac = self.station_mac();
            let _ = self.mac_dmac_cmac_tbl_init(assigned);
            let _ = self.send_h2c_cmd(
                H2C_CAT_MAC,
                H2C_CL_MAC_FW_OFLD,
                H2C_FUNC_MAC_MACID_PAUSE,
                true,
                false,
                &build_h2c_macid_pause_payload(assigned, false),
            );
            let _ = self.send_h2c_done(
                H2C_CL_MAC_MEDIA_RPT,
                H2C_FUNC_MAC_FWROLE_MAINTAIN,
                &build_h2c_role_maintain_payload(assigned, 0, 0, 1, 0, 0),
            );
            let cam = build_h2c_addr_cam_v0_entry_payload(
                station_mac,
                peer_mac,
                AWDL_BSSID,
                assigned,
                assigned,
                0,
                false,
                true,
            );
            let _ = self.send_h2c_done(H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_FUNC_MAC_ADDR_CAM_UPD, &cam);
            let _ = self.send_cctl_for_macid(assigned);
        }
        Ok(assigned)
    }

    fn pci_mac_post_init_v1(&self) -> Result<()> {
        use RegOp::*;
        use r::*;
        let mut ops = Vec::with_capacity(8);
        if self.profile.mac_gen == MacGen::AxV1 {
            ops.extend_from_slice(&[
                Set(
                    R_AX_TX_ADDRESS_INFO_MODE_SETTING,
                    B_AX_HOST_ADDR_INFO_8B_SEL,
                ),
                Clr(R_AX_PKTIN_SETTING, B_AX_WD_ADDR_INFO_LENGTH),
            ]);
        }
        if let Some(wp_base) = self.profile.wp_sel_base {
            for i in (0u32..16u32).step_by(4) {
                ops.push(W(
                    wp_base + i,
                    i | ((i + 1) << 8) | ((i + 2) << 16) | ((i + 3) << 24),
                ));
            }
        }
        ops.push(W(self.profile.dma_stop1_reg, 0));
        if let Some(stop2) = self.profile.dma_stop2_reg {
            ops.push(W(stop2, 0));
        }
        self.apply_reg_ops(&ops)
    }

    fn drain_rpq_locked(
        &self,
        rings: &mut PcieRings,
        rpq_hw_idx: u16,
    ) -> Result<(u64, Option<u16>)> {
        let Some(rpq_ring) = rings.rpq.as_ref() else {
            return Ok((0, None));
        };
        let ring_len = rpq_ring.ring_len;
        let target_hw = rpq_hw_idx % ring_len;
        if rpq_ring.host_idx == target_hw {
            return Ok((0, None));
        }

        let rpq_handle = rpq_ring.data_pool.handle;
        let mut cur_host = rpq_ring.host_idx;
        let mut slot_buf = [0u8; DMA_SLOT_BYTES];
        let mut drained_bds = 0u16;
        let mut reclaimed_total = 0u64;
        let mut tx_done_batch = 0u64;
        let mut tx_fail_batch = 0u64;
        let rate_mode = self.rate_mode();
        const RPQ_INITIAL_READ: usize = 256;

        while cur_host != target_hw && drained_bds < ring_len {
            let slot = cur_host % ring_len;
            let data_offset = (slot as u32) * (DMA_SLOT_BYTES as u32);
            self.transport
                .read_dma(rpq_handle, data_offset, &mut slot_buf[..RPQ_INITIAL_READ])?;

            if let Ok(rxbd_info) = Rtw89PciRxbdInfo::decode(&slot_buf)
                && rxbd_info.ls
                && (self.profile.no_rxbd_fs || rxbd_info.fs)
            {
                let hw_end = (rxbd_info.hw_size as usize).min(DMA_SLOT_BYTES);
                if hw_end > RPQ_INITIAL_READ {
                    self.transport.read_dma(
                        rpq_handle,
                        data_offset + (RPQ_INITIAL_READ as u32),
                        &mut slot_buf[RPQ_INITIAL_READ..hw_end],
                    )?;
                }
                let rpp_start = match self.profile.rxd_fmt {
                    RxDescFormat::AxV1
                        if hw_end >= RTW89_PCI_RXBD_INFO_SIZE + RTW89_RX_DESC_SHORT_SIZE =>
                    {
                        Rtw89RxDescV1::decode(&slot_buf[RTW89_PCI_RXBD_INFO_SIZE..])
                            .ok()
                            .map(|rxd| RTW89_PCI_RXBD_INFO_SIZE + rxd.payload_offset_from_rxd())
                    }
                    RxDescFormat::BeV2
                        if hw_end >= RTW89_PCI_RXBD_INFO_SIZE + RTW89_RX_DESC_V2_SHORT_SIZE =>
                    {
                        decode_rxd_v2(&slot_buf[RTW89_PCI_RXBD_INFO_SIZE..])
                            .ok()
                            .map(|(_, pay_off)| RTW89_PCI_RXBD_INFO_SIZE + pay_off)
                    }
                    _ => None,
                };
                if let Some(mut off) = rpp_start {
                    let mut peer_updates: [(u8, bool); 64] = [(0, false); 64];
                    let mut peer_n = 0usize;
                    while off + RTW89_PCI_RPP_FMT_SIZE <= hw_end {
                        if let Ok(rpp) = Rtw89PciRppFmt::decode(&slot_buf[off..])
                            && !rpp.polluted
                        {
                            let txch = rpp.tx_dma_channel();
                            if txch == Rtw89ChDma::Ch8Mgmt as u8 {
                                if let Some(ref mut mgmt) = rings.tx_mgmt {
                                    mgmt.release_wp_seq(rpp.seq);
                                }
                            } else if let Some(ref mut be) = rings.tx_be {
                                be.release_wp_seq(rpp.seq);
                            }
                            reclaimed_total += 1;
                            let is_done = rpp.tx_status == Rtw89PciRppFmt::TX_STATUS_DONE;
                            if is_done {
                                tx_done_batch += 1;
                            } else {
                                tx_fail_batch += 1;
                            }
                            if (1..=31).contains(&rpp.mac_id) && txch != Rtw89ChDma::Ch8Mgmt as u8 {
                                if peer_n == peer_updates.len() {
                                    self.apply_peer_rpq_updates(&peer_updates[..peer_n], rate_mode);
                                    peer_n = 0;
                                }
                                peer_updates[peer_n] = (rpp.mac_id, is_done);
                                peer_n += 1;
                            }
                        }
                        off += RTW89_PCI_RPP_FMT_SIZE;
                    }
                    if peer_n > 0 {
                        self.apply_peer_rpq_updates(&peer_updates[..peer_n], rate_mode);
                    }
                }
            }
            cur_host = (slot + 1) % ring_len;
            drained_bds += 1;
        }

        if reclaimed_total > 0 {
            self.counters
                .rpq_reclaimed
                .fetch_add(reclaimed_total, Ordering::Relaxed);
        }
        if tx_done_batch > 0 {
            self.counters
                .rpq_tx_done
                .fetch_add(tx_done_batch, Ordering::Relaxed);
        }
        if tx_fail_batch > 0 {
            self.counters
                .rpq_tx_fail
                .fetch_add(tx_fail_batch, Ordering::Relaxed);
        }
        if let Some(ref mut rpq_ring) = rings.rpq {
            rpq_ring.host_idx = cur_host;
        }
        Ok((reclaimed_total, (drained_bds > 0).then_some(cur_host)))
    }

    fn apply_peer_rpq_updates(&self, updates: &[(u8, bool)], mode: PcieRateMode) {
        if let Ok(mut peers) = self.peers.lock() {
            for &(mac_id, tx_done) in updates {
                if let Some(peer) = peers.get_by_id_mut(mac_id) {
                    peer.on_rpq(tx_done, mode);
                }
            }
        }
    }

    /// Drains all completed TX Release Packet Queue (`RPQ`) buffers,
    /// reclaiming completed WP sequence slots in `ACH0` and `CH8` and updating RPQ counters.
    pub fn drain_rpq(&self) -> Result<u64> {
        let rpq_idx_reg = self.profile.rpq.idx;
        let hw_idx = ((self.transport.read32(rpq_idx_reg)? >> 16) & 0x0FFF) as u16;
        let (reclaimed, new_host) = {
            let mut rings = self.lock_rings()?;
            self.drain_rpq_locked(&mut rings, hw_idx)?
        };
        if let Some(host) = new_host {
            self.transport.write16(rpq_idx_reg, host)?;
        }
        Ok(reclaimed)
    }

    // -----------------------------------------------------------------------
    // PCIe DMA Ring Allocation & Suspend-Safe Teardown
    // -----------------------------------------------------------------------

    fn allocate_and_program_rings(&self) -> Result<()> {
        let p = self.profile;
        let mut rings = self.lock_rings()?;
        self.free_rings_locked(&mut rings);

        // Assign each ring into `rings` immediately and clean up all allocated DMA buffers on error.
        let res = (|| -> Result<()> {
            rings.tx_be = Some(self.alloc_tx_wd_ring(TX_BE_RING_LEN, TX_BE_INFLIGHT_CAP)?);
            rings.tx_mgmt = Some(self.alloc_tx_wd_ring(TX_MGMT_RING_LEN, TX_MGMT_RING_LEN)?);
            rings.tx_fw = Some(self.alloc_ring_pair(TX_FW_RING_LEN, RTW89_PCI_TXBD_SIZE)?);
            rings.rx = Some(self.alloc_ring_pair(RX_RING_LEN, RTW89_PCI_RXBD_SIZE)?);
            rings.rpq = Some(self.alloc_ring_pair(RPQ_RING_LEN, RTW89_PCI_RXBD_SIZE)?);
            self.populate_rxbd_ring(rings.rx.as_ref().unwrap())?;
            self.populate_rxbd_ring(rings.rpq.as_ref().unwrap())?;

            let ring_cfgs = [
                (
                    p.ach0,
                    rings.tx_be.as_ref().unwrap().bd_ring.device_addr,
                    TX_BE_RING_LEN,
                ),
                (
                    p.ch8,
                    rings.tx_mgmt.as_ref().unwrap().bd_ring.device_addr,
                    TX_MGMT_RING_LEN,
                ),
                (
                    p.ch12,
                    rings.tx_fw.as_ref().unwrap().bd_ring.device_addr,
                    TX_FW_RING_LEN,
                ),
                (
                    p.rxq,
                    rings.rx.as_ref().unwrap().bd_ring.device_addr,
                    RX_RING_LEN,
                ),
                (
                    p.rpq,
                    rings.rpq.as_ref().unwrap().bd_ring.device_addr,
                    RPQ_RING_LEN,
                ),
            ];
            let mut batch = Vec::with_capacity(32);
            for (rr, addr, len) in ring_cfgs {
                if let Some((bdram_reg, bdram_val)) = rr.bdram {
                    batch.push(RegProxyBatchOp::write32(bdram_reg, bdram_val));
                }
                batch.push(RegProxyBatchOp::write16(rr.num, len));
                batch.push(RegProxyBatchOp::write32(rr.desa_l, addr as u32));
                batch.push(RegProxyBatchOp::write32(rr.desa_l + 4, (addr >> 32) as u32));
                batch.push(RegProxyBatchOp::write32(rr.idx, 0));
            }
            if let Some(wp_base) = p.wp_sel_base {
                for i in (0u32..16u32).step_by(4) {
                    let val = i | ((i + 1) << 8) | ((i + 2) << 16) | ((i + 3) << 24);
                    batch.push(RegProxyBatchOp::write32(wp_base + i, val));
                }
            }
            self.transport.batch_reg(&mut batch)
        })();
        if res.is_err() {
            self.free_rings_locked(&mut rings);
        }
        res
    }

    fn populate_rxbd_ring(&self, ring: &DmaRingPair) -> Result<()> {
        let mut table = Vec::with_capacity((ring.ring_len as usize) * RTW89_PCI_RXBD_SIZE);
        for slot in 0..ring.ring_len {
            let addr = ring
                .data_pool
                .device_addr
                .saturating_add((slot as u64) * (DMA_SLOT_BYTES as u64));
            table.extend_from_slice(&encode_trunc_bd(DMA_SLOT_BYTES as u16, 0, addr));
        }
        self.transport.write_dma(ring.bd_ring.handle, 0, &table)?;
        Ok(())
    }

    fn alloc_tx_wd_ring(&self, ring_len: u16, inflight_cap: u16) -> Result<TxWdRing> {
        let pair = self.alloc_ring_pair(ring_len, RTW89_PCI_TXBD_SIZE)?;
        let wd_pool = match self.transport.alloc_dma(
            ((ring_len as usize) * RTW89_PCI_TXWD_PAGE_SIZE) as u32,
            4096,
            0,
        ) {
            Ok(alloc) => alloc,
            Err(err) => {
                let _ = self.transport.free_dma(pair.bd_ring.handle);
                let _ = self.transport.free_dma(pair.data_pool.handle);
                return Err(err);
            }
        };
        Ok(TxWdRing {
            bd_ring: pair.bd_ring,
            wd_pool,
            data_pool: pair.data_pool,
            ring_len,
            inflight_cap: inflight_cap.min(ring_len).max(1),
            inflight_count: 0,
            host_idx: 0,
            cached_hw_idx: 0,
            next_wp_seq: 0,
            wp_submitted_at: vec![None; ring_len as usize],
        })
    }

    fn alloc_ring_pair(&self, ring_len: u16, bd_size: usize) -> Result<DmaRingPair> {
        let bd_ring = self
            .transport
            .alloc_dma(((ring_len as usize) * bd_size) as u32, 4096, 0)?;
        let data_pool =
            match self
                .transport
                .alloc_dma(((ring_len as usize) * DMA_SLOT_BYTES) as u32, 4096, 0)
            {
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

    fn free_rings_locked(&self, rings: &mut PcieRings) {
        for wd_ring in [rings.tx_be.take(), rings.tx_mgmt.take()]
            .into_iter()
            .flatten()
        {
            let _ = self.transport.free_dma(wd_ring.bd_ring.handle);
            let _ = self.transport.free_dma(wd_ring.wd_pool.handle);
            let _ = self.transport.free_dma(wd_ring.data_pool.handle);
        }
        for pair in [rings.tx_fw.take(), rings.rx.take(), rings.rpq.take()]
            .into_iter()
            .flatten()
        {
            let _ = self.transport.free_dma(pair.bd_ring.handle);
            let _ = self.transport.free_dma(pair.data_pool.handle);
        }
    }

    /// Suspend-safe, S3/S0ix & OEM Wi-Fi handback hardware teardown:
    /// 1. Notifies Bluetooth firmware (`CXDRVINFO_ROLE` `NOLINK` + hardware scoreboard `WL_OFF`)
    ///    and releases PTA SW GNT overrides so 2.4 GHz Bluetooth audio/HID regains full RF control.
    /// 2. Masks all PCIe/HAXI/MAC host interrupts and disables the RX frame filter.
    /// 3. Asserts TX & RX DMA channel stops and clears `TXHCI_EN | RXHCI_EN`.
    /// 4. Boundedly polls DMA busy registers (`DMA_BUSY1/2/3`) to quiesce in-flight transactions.
    /// 5. Asserts PCIe AXI/IO stop (`STOP_AXI_MST` / `STOP_PCIEIO`), clears latched HISR bits,
    ///    and executes a posting read to flush posted PCIe writes BEFORE releasing DMA RAM.
    /// 6. Frees all DMA ring allocations and triggers `transport.reset_dma()` (idempotent).
    fn stop_hardware_and_reset_dma(&self) -> Result<()> {
        let p = self.profile;
        let was_initialized = self.initialized.swap(false, Ordering::AcqRel);
        self.running.store(false, Ordering::Release);

        // 1. Best-effort Bluetooth coexistence handoff (`WL_OFF`) before stopping CH12 & DMA.
        if was_initialized {
            let ch = self.channel.load(Ordering::Acquire);
            let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
                .unwrap_or(ChannelBandwidth::Mhz80);
            let _ = self.send_btc_role_h2c(false, ch, bw);
            let mmio = self.mmio_adapter();
            let _ = crate::rtw8852c_rfk::notify_btc_wl_off(&mmio, p.scoreboard_reg, p.mac_gen);
        }

        // 2-3. Mask all host interrupts, silence RX filter, assert DMA stops, clear HCI enable.
        let mut stop_ops = Vec::with_capacity(10);
        for reg in [
            p.pcie_himr0.map(|(r, _)| r),
            p.pcie_dma_himr.map(|(r, _)| r),
            Some(p.haxi_himr00),
            p.haxi_himr10,
            Some(p.mac_himr0),
            ((p.rx_fltr_opt as u64).saturating_add(4) <= self.bar_length).then_some(p.rx_fltr_opt),
        ]
        .into_iter()
        .flatten()
        {
            stop_ops.push(RegProxyBatchOp::write32(reg, 0));
        }
        stop_ops.push(RegProxyBatchOp::write32(
            p.dma_stop1_reg,
            p.dma_stop1_all_mask,
        ));
        if let Some(stop2) = p.dma_stop2_reg {
            stop_ops.push(RegProxyBatchOp::write32(stop2, p.dma_stop2_all_mask));
        }
        stop_ops.push(RegProxyBatchOp::mask_write32(
            p.init_cfg1,
            p.txhci_en_bit | p.rxhci_en_bit,
            0,
        ));
        let _ = self.transport.batch_reg(&mut stop_ops);

        // 4. Quiesce in-flight bus-mastering DMA (bounded non-fatal poll for S3/S0ix / removal).
        let quiesce = |reg: u32, mask: u32| {
            let deadline = Instant::now() + Duration::from_millis(5);
            loop {
                match self.transport.read32(reg) {
                    Ok(v) if (v & mask) == 0 => break,
                    Err(_) => break,
                    Ok(_) if self.transport.is_mock() || Instant::now() >= deadline => break,
                    Ok(_) => std::thread::sleep(Duration::from_micros(50)),
                }
            }
        };
        quiesce(p.dma_busy1_reg, p.dma_busy1_tx_mask);
        if let Some(busy2) = p.dma_busy2_reg {
            quiesce(busy2, p.dma_busy2_mask);
        }
        quiesce(p.dma_busy3_reg, p.dma_busy3_rx_mask);

        // 5. Assert AXI/PCIe IO master stop, ack latched HISR, and posting-read flush.
        stop_ops.clear();
        stop_ops.push(RegProxyBatchOp::mask_write32(
            p.dma_io_stop_reg,
            p.dma_io_stop_bit,
            p.dma_io_stop_bit,
        ));
        for reg in [
            p.pcie_hisr0,
            p.pcie_dma_hisr,
            Some(p.haxi_hisr00),
            p.haxi_hisr10,
        ]
        .into_iter()
        .flatten()
        {
            stop_ops.push(RegProxyBatchOp::write32(reg, 0xFFFF_FFFF));
        }
        stop_ops.push(RegProxyBatchOp::read32(p.init_cfg1));
        let _ = self.transport.batch_reg(&mut stop_ops);

        // 6. Free DMA common buffers AFTER hardware bus-master DMA is quiesced and halted.
        if let Ok(mut rings) = self.rings.lock() {
            self.free_rings_locked(&mut rings);
        }
        self.transport.reset_dma()
    }

    // -----------------------------------------------------------------------
    // Hot-Path TX Batching, Peer Rate Adaptation & Bidirectional ADDBA
    // -----------------------------------------------------------------------

    fn ensure_peer_registered(&self, mac: [u8; 6]) {
        if !self
            .peers
            .lock()
            .ok()
            .is_some_and(|p| p.by_mac.contains_key(&mac))
        {
            let _ = self.register_peer_macid(mac);
        }
    }

    fn clear_rx_ba_cam(&self, peer_mac: [u8; 6], tid: u8) {
        let _ = self.program_ba_cam(&BlockAckConfig {
            peer_mac,
            tid,
            window_size: 0,
            start_seq: 0,
            direction: BlockAckDirection::Rx,
            enabled: false,
        });
    }

    fn write_reg16_pair(&self, a: (u32, Option<u16>), b: (u32, Option<u16>)) -> Result<()> {
        match (a.1, b.1) {
            (Some(va), Some(vb)) => self.transport.batch_reg(&mut [
                RegProxyBatchOp::write16(a.0, va),
                RegProxyBatchOp::write16(b.0, vb),
            ]),
            (Some(va), None) => self.transport.write16(a.0, va),
            (None, Some(vb)) => self.transport.write16(b.0, vb),
            (None, None) => Ok(()),
        }
    }

    fn drain_rpq_in_lock(&self, rings: &mut PcieRings) {
        let rpq_idx_reg = self.profile.rpq.idx;
        if let Ok(idx_reg) = self.transport.read32(rpq_idx_reg) {
            let rpq_hw = ((idx_reg >> 16) & 0x0FFF) as u16;
            if let Ok((_, Some(new_host))) = self.drain_rpq_locked(rings, rpq_hw) {
                let _ = self.transport.write16(rpq_idx_reg, new_host);
            }
        }
    }

    fn prepass_tx_batch(&self, frames: &[(FrameMeta, &[u8])]) {
        let station_mac = self.station_mac();
        let initialized = self.initialized.load(Ordering::Acquire);
        let ampdu_on = self.ampdu_enabled();

        for (meta, payload) in frames {
            if payload.is_empty() || payload.len() > MAX_FRAME_PAYLOAD_LEN.min(DMA_SLOT_BYTES) {
                break;
            }
            let is_mgmt =
                (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
            let is_bmc = payload.len() >= 5 && (payload[4] & 0x01) != 0;
            if is_bmc || payload.len() < 10 {
                continue;
            }
            let dst = mac_at(payload, 4);
            if dst == station_mac || validate_unicast_mac(dst).is_err() {
                continue;
            }
            // Single lock checks registration AND (for unicast data) auto-ADDBA eligibility.
            let mut needs_register = false;
            let mut addba_trigger = None;
            if let Ok(mut peers) = self.peers.lock() {
                if let Some(peer) = peers.by_mac.get_mut(&dst) {
                    if !is_mgmt
                        && ampdu_on
                        && initialized
                        && peer.total_tx_done >= 8
                        && peer.tx_ba == TxBaState::Idle
                    {
                        let token = peer.next_dialog_token;
                        peer.next_dialog_token = token.wrapping_add(1).max(1);
                        let ssn = peer.tx_tid0_seq;
                        peer.tx_ba = TxBaState::Requested(token);
                        addba_trigger = Some((token, ssn));
                    }
                } else {
                    needs_register = true;
                }
            }
            if needs_register {
                let _ = self.register_peer_macid(dst);
            }

            // Snoop outgoing Block Ack Action frames (ADDBA Response / DELBA) -> RX BA_CAM.
            if is_mgmt && let Some(action) = parse_ba_action(payload) {
                match action {
                    BaAction::AddbaResp {
                        st: 0,
                        tid,
                        win,
                        imm: true,
                        ..
                    } => {
                        let pending = self
                            .peers
                            .lock()
                            .ok()
                            .and_then(|p| p.by_mac.get(&dst).and_then(|s| s.pending_rx_addba));
                        let ssn = pending.filter(|p| p.tid == tid).map(|p| p.ssn).unwrap_or(0);
                        let eff_win = if win > 0 {
                            win
                        } else {
                            pending.map(|p| p.win_size).unwrap_or(64)
                        }
                        .clamp(1, 64);
                        let _ = self.program_ba_cam(&BlockAckConfig {
                            peer_mac: dst,
                            tid,
                            window_size: eff_win,
                            start_seq: ssn,
                            direction: BlockAckDirection::Rx,
                            enabled: true,
                        });
                    }
                    BaAction::Delba {
                        initiator: true,
                        tid: 0,
                    } => {
                        if let Ok(mut peers) = self.peers.lock()
                            && let Some(peer) = peers.by_mac.get_mut(&dst)
                        {
                            peer.tx_ba = TxBaState::Disabled;
                        }
                    }
                    BaAction::Delba {
                        initiator: false,
                        tid,
                    } => self.clear_rx_ba_cam(dst, tid),
                    _ => {}
                }
            }

            // Auto-initiate TX ADDBA Request on CH8 after >=8 clean RPQ TX completions.
            if let Some((tok, ssn)) = addba_trigger {
                let req = build_addba_request_frame(dst, station_mac, tok, 0, 64, ssn);
                let req_meta = FrameMeta {
                    timestamp_us: 0,
                    channel: self.channel.load(Ordering::Acquire),
                    bandwidth: ChannelBandwidth::Mhz20,
                    rssi_dbm: -50,
                    rate_mbps: 12,
                    flags: FrameFlags::NONE,
                    payload_len: req.len() as u32,
                    crc32: 0,
                };
                if self
                    .transmit_frames_batch_inner(&[(req_meta, &req)])
                    .is_err()
                    && let Ok(mut peers) = self.peers.lock()
                    && let Some(peer) = peers.by_mac.get_mut(&dst)
                    && matches!(peer.tx_ba, TxBaState::Requested(_))
                {
                    peer.tx_ba = TxBaState::Idle;
                }
            }
        }
    }

    fn reserve_tx_slot(
        &self,
        rings: &mut PcieRings,
        is_mgmt: bool,
        now: Instant,
        stale_timeout: Duration,
        drained_rpq: &mut bool,
    ) -> Result<(u16, u16, u16)> {
        let (doorbell_reg, ch_dma) = if is_mgmt {
            (self.profile.ch8.idx, Rtw89ChDma::Ch8Mgmt as u8)
        } else {
            (self.profile.ach0.idx, Rtw89ChDma::Ch0Be as u8)
        };
        fn get_ring(rings: &mut PcieRings, is_mgmt: bool) -> Result<&mut TxWdRing> {
            if is_mgmt {
                rings.tx_mgmt.as_mut().ok_or_else(|| {
                    PcieRadioError::Dma("Mgmt TXBD ring is not allocated".to_string())
                })
            } else {
                rings
                    .tx_be
                    .as_mut()
                    .ok_or_else(|| PcieRadioError::Dma("BE TXBD ring is not allocated".to_string()))
            }
        }
        let (bd_slot, next_host, mut wp_opt) = {
            let ring = get_ring(rings, is_mgmt)?;
            let bd_slot = ring.host_idx % ring.ring_len;
            let next_host = (bd_slot + 1) % ring.ring_len;
            if ring.cached_free_bds() == 0 {
                let idx_reg = self.transport.read32(doorbell_reg)?;
                ring.cached_hw_idx = ((idx_reg >> 16) & 0x0FFF) as u16 % ring.ring_len;
                if next_host == ring.cached_hw_idx {
                    self.counters.tx_ring_full.fetch_add(1, Ordering::Relaxed);
                    return Err(PcieRadioError::RingFull);
                }
            }
            (bd_slot, next_host, ring.alloc_wp_seq(now))
        };
        if wp_opt.is_none() && !*drained_rpq {
            self.drain_rpq_in_lock(rings);
            *drained_rpq = true;
            wp_opt = get_ring(rings, is_mgmt)?.alloc_wp_seq(now);
        }
        if let Some(seq) = wp_opt {
            return Ok((bd_slot, next_host, seq));
        }
        let ring = get_ring(rings, is_mgmt)?;
        let fresh_hw =
            ((self.transport.read32(doorbell_reg)? >> 16) & 0x0FFF) as u16 % ring.ring_len;
        ring.cached_hw_idx = fresh_hw;
        if fresh_hw == bd_slot
            && let Some(reclaimed_seq) = ring.reclaim_oldest_stale(now, stale_timeout)
        {
            self.counters
                .tx_wp_stale_reclaimed
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                ch_dma,
                reclaimed_seq,
                stale_ms = stale_timeout.as_millis() as u64,
                "force-reclaimed stale unreleased PCIe TX WP slot after RPQ timeout"
            );
            if let Some(seq) = ring.alloc_wp_seq(now) {
                return Ok((bd_slot, next_host, seq));
            }
        }
        self.counters.tx_ring_full.fetch_add(1, Ordering::Relaxed);
        Err(PcieRadioError::RingFull)
    }

    fn transmit_frames_batch_inner(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, PcieRadioError)> {
        let mut rings_guard = self.lock_rings().map_err(|e| (0, e))?;
        let rings = &mut *rings_guard;

        let (mut be_needed, mut mgmt_needed) = (0u16, 0u16);
        for (meta, payload) in frames {
            if !payload.is_empty() {
                if (payload[0] & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION) {
                    mgmt_needed = mgmt_needed.saturating_add(1);
                } else {
                    be_needed = be_needed.saturating_add(1);
                }
            }
        }

        // Lazy RPQ drain only when either touched ring is >= half full or cannot fit the batch.
        let ring_needs_rpq = |opt: &Option<TxWdRing>, need: u16| {
            need > 0
                && opt.as_ref().is_some_and(|r| {
                    r.inflight_count >= r.inflight_cap / 2
                        || r.inflight_count.saturating_add(need) > r.inflight_cap
                })
        };
        let mut drained_rpq = false;
        if ring_needs_rpq(&rings.tx_be, be_needed) || ring_needs_rpq(&rings.tx_mgmt, mgmt_needed) {
            self.drain_rpq_in_lock(rings);
            drained_rpq = true;
        }

        // In mock mode refresh cached hw_idx once per batch so synthetic `poke_reg32` stalls work.
        if self.transport.is_mock() {
            let mut ops = [
                RegProxyBatchOp::read32(self.profile.ach0.idx),
                RegProxyBatchOp::read32(self.profile.ch8.idx),
            ];
            if self.transport.batch_reg(&mut ops).is_ok() {
                if let Some(ref mut be) = rings.tx_be {
                    be.cached_hw_idx = ((ops[0].value >> 16) & 0x0FFF) as u16 % be.ring_len;
                }
                if let Some(ref mut mg) = rings.tx_mgmt {
                    mg.cached_hw_idx = ((ops[1].value >> 16) & 0x0FFF) as u16 % mg.ring_len;
                }
            }
        }

        let active_bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        let rate_mode = self.rate_mode();
        let ampdu_on = self.ampdu_enabled();
        let stale_timeout = self.tx_wp_stale_timeout();
        let now = Instant::now();

        let mut qos_buf = [0u8; DMA_SLOT_BYTES];
        let mut wd_page = [0u8; RTW89_PCI_TXWD_PAGE_SIZE];
        let orig_be_host = rings.tx_be.as_ref().map(|r| r.host_idx);
        let orig_mgmt_host = rings.tx_mgmt.as_ref().map(|r| r.host_idx);
        let orig_sw_seq = rings.sw_seq;
        let (mut be_db, mut mgmt_db) = (None, None);
        let (mut submitted, mut be_sent, mut mgmt_sent) = (0usize, 0u64, 0u64);
        let mut batch_err: Option<PcieRadioError> = None;
        let mut ba_orig: [([u8; 6], u16); 32] = [([0; 6], 0); 32];
        let mut ba_orig_len = 0usize;
        let mut submitted_wps: [(bool, u16); 128] = [(false, 0); 128];
        let mut submitted_wps_len = 0usize;

        for (meta, payload) in frames {
            if payload.is_empty() || payload.len() > MAX_FRAME_PAYLOAD_LEN.min(DMA_SLOT_BYTES) {
                batch_err = Some(PcieRadioError::Descriptor(format!(
                    "invalid rtw89 PCIe TX payload length: {}",
                    payload.len()
                )));
                break;
            }
            let fc0 = payload[0];
            let fc1 = payload.get(1).copied().unwrap_or(0);
            let is_mgmt = (fc0 & 0x0C) == 0x00 || meta.flags.contains(FrameFlags::AWDL_ACTION);
            let is_bmc = payload.len() >= 5 && (payload[4] & 0x01) != 0;
            let (ch_dma, qsel) = if is_mgmt {
                (Rtw89ChDma::Ch8Mgmt as u8, 0x12u8)
            } else {
                (Rtw89ChDma::Ch0Be as u8, 0x00u8)
            };

            let (bd_slot, next_host, wp_seq) =
                match self.reserve_tx_slot(rings, is_mgmt, now, stale_timeout, &mut drained_rpq) {
                    Ok(slot) => slot,
                    Err(e) => {
                        batch_err = Some(e);
                        break;
                    }
                };

            let is_plain_data =
                fc0 == 0x08 && payload.len() >= 24 && payload.len() + 2 <= DMA_SLOT_BYTES;
            let is_qos_tid0 = fc0 == 0x88 && payload.len() >= 26 && (payload[24] & 0x0F) == 0;
            let is_ba_eligible = !is_mgmt
                && !is_bmc
                && (is_plain_data || is_qos_tid0)
                && (fc1 & 0x03) != 0x03
                && (fc1 & 0x04) == 0
                && (payload[22] & 0x0F) == 0;
            let (mac_id, peer_rung, active_ba) = if !is_bmc && payload.len() >= 10 {
                let dst = mac_at(payload, 4);
                self.peers
                    .lock()
                    .ok()
                    .and_then(|mut peers| {
                        let peer = peers.by_mac.get_mut(&dst)?;
                        let ba_info = if is_ba_eligible
                            && ampdu_on
                            && let TxBaState::Active { win_size, amsdu } = peer.tx_ba
                            && !(is_qos_tid0 && (payload[24] & 0x80) != 0 && !amsdu)
                        {
                            let seq = peer.tx_tid0_seq;
                            // Speculatively advance seq inside this single lock (rolled back on error).
                            peer.tx_tid0_seq = (seq + 1) & 0x0FFF;
                            Some((dst, win_size, seq))
                        } else {
                            None
                        };
                        Some((peer.mac_id, Some(peer.rate_rung), ba_info))
                    })
                    .unwrap_or((0, None, None))
            } else {
                (0, None, None)
            };

            let (tx_payload, hdr_llc_len, sw_seq, agg_en, ampdu_num, ampdu_density, used_fallback) =
                if let Some((_, win_size, seq)) = active_ba {
                    let tx_len = if is_qos_tid0 {
                        qos_buf[..payload.len()].copy_from_slice(payload);
                        qos_buf[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
                        payload.len()
                    } else {
                        qos_buf[..24].copy_from_slice(&payload[..24]);
                        qos_buf[0] |= 0x80; // Upgrade 0x0008 -> 0x0088 QoS Data
                        qos_buf[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
                        qos_buf[24..26].copy_from_slice(&[0x00, 0x00]);
                        qos_buf[26..payload.len() + 2].copy_from_slice(&payload[24..]);
                        payload.len() + 2
                    };
                    (
                        &qos_buf[..tx_len],
                        13u8,
                        seq,
                        true,
                        win_size.saturating_sub(1).min(63) as u8,
                        5u8,
                        false,
                    )
                } else {
                    let hdr_seq = if payload.len() >= 24 {
                        (u16::from_le_bytes([payload[22], payload[23]]) >> 4) & 0x0FFF
                    } else {
                        0
                    };
                    let (sw_seq, fb) = if hdr_seq != 0 {
                        (hdr_seq, false)
                    } else {
                        (rings.sw_seq & 0x0FFF, true)
                    };
                    let hdr_llc = if !is_mgmt && (fc0 & 0x8C) == 0x88 {
                        13
                    } else {
                        12
                    };
                    (*payload, hdr_llc, sw_seq, false, 0, 0, fb)
                };

            let (data_rate, tx_data_bw, ldpc, gi_ltf) =
                resolve_tx_rate(meta, is_mgmt, is_bmc, active_bw, rate_mode, peer_rung);
            let bounded_uc = !is_bmc && !is_mgmt;
            let ring = if is_mgmt {
                rings.tx_mgmt.as_mut().unwrap()
            } else {
                rings.tx_be.as_mut().unwrap()
            };

            let submit_res = (|| -> Result<()> {
                let data_off = (wp_seq as u32) * (DMA_SLOT_BYTES as u32);
                let data_addr = ring.data_pool.device_addr.saturating_add(data_off as u64);
                self.transport
                    .write_dma(ring.data_pool.handle, data_off, tx_payload)?;

                let mut txwd = Rtw89TxWdV1 {
                    pkt_size: tx_payload.len() as u16,
                    wp_offset: 0,
                    en_wd_info: true,
                    ch_dma,
                    hdr_llc_len,
                    wd_page: true,
                    fw_dl: false,
                    addr_info_nr: 1,
                    mac_id,
                    tid_indicate: false,
                    qsel,
                    bk: false,
                    agg_en,
                    sw_seq,
                    use_rate: true,
                    data_bw: tx_data_bw,
                    gi_ltf,
                    data_rate,
                    dis_data_fb: is_mgmt
                        && (meta.flags.contains(FrameFlags::AWDL_ACTION) || is_bmc),
                    port: 0,
                    ldpc,
                    stbc: false,
                    data_retry_lowest_rate: if bounded_uc && data_rate >= 0x008 {
                        0x008
                    } else {
                        0x004
                    },
                    ampdu_num,
                    tx_cnt_lmt_en: bounded_uc,
                    tx_cnt_lmt: if bounded_uc { 4 } else { 0 },
                    ampdu_density,
                    rts_en: false,
                    hw_rts_en: false,
                    sw_define: (wp_seq & 0x0F) as u8,
                };
                let wd_len = encode_tx_wd_page_for_fmt(
                    self.profile.txwd_fmt,
                    &mut txwd,
                    wp_seq,
                    data_addr,
                    tx_payload.len(),
                    &mut wd_page,
                )?;

                let wd_off = (wp_seq as u32) * (RTW89_PCI_TXWD_PAGE_SIZE as u32);
                let wd_addr = ring.wd_pool.device_addr.saturating_add(wd_off as u64);
                self.transport
                    .write_dma(ring.wd_pool.handle, wd_off, &wd_page[..wd_len])?;
                let txbd = encode_trunc_bd(wd_len as u16, Rtw89PciTxBd::OPT_LAST_SEGMENT, wd_addr);
                self.transport.write_dma(
                    ring.bd_ring.handle,
                    (bd_slot as u32) * (RTW89_PCI_TXBD_SIZE as u32),
                    &txbd,
                )?;
                Ok(())
            })();

            if let Err(err) = submit_res {
                ring.release_wp_seq(wp_seq);
                if let Some((dst, _, orig_seq)) = active_ba
                    && let Ok(mut peers) = self.peers.lock()
                    && let Some(peer) = peers.by_mac.get_mut(&dst)
                {
                    peer.tx_tid0_seq = orig_seq;
                }
                batch_err = Some(err);
                break;
            }
            if let Some((dst, _, orig_seq)) = active_ba
                && !ba_orig[..ba_orig_len].iter().any(|(m, _)| *m == dst)
                && ba_orig_len < ba_orig.len()
            {
                ba_orig[ba_orig_len] = (dst, orig_seq);
                ba_orig_len += 1;
            }
            if submitted_wps_len < submitted_wps.len() {
                submitted_wps[submitted_wps_len] = (is_mgmt, wp_seq);
                submitted_wps_len += 1;
            }
            ring.host_idx = next_host;
            if is_mgmt {
                mgmt_db = Some(next_host);
                mgmt_sent += 1;
            } else {
                be_db = Some(next_host);
                be_sent += 1;
            }
            if used_fallback {
                rings.sw_seq = rings.sw_seq.wrapping_add(1) & 0x0FFF;
            }
            submitted += 1;
        }

        if let Err(err) = self.write_reg16_pair(
            (self.profile.ach0.idx, be_db),
            (self.profile.ch8.idx, mgmt_db),
        ) {
            // Roll back all ring indices, WP slots, sw_seq, and BA TID0 sequence numbers.
            for &(is_mgmt, wp_seq) in &submitted_wps[..submitted_wps_len] {
                if is_mgmt {
                    if let Some(ref mut mgmt) = rings.tx_mgmt {
                        mgmt.release_wp_seq(wp_seq);
                    }
                } else if let Some(ref mut be) = rings.tx_be {
                    be.release_wp_seq(wp_seq);
                }
            }
            if let (Some(be), Some(h)) = (rings.tx_be.as_mut(), orig_be_host) {
                be.host_idx = h;
            }
            if let (Some(mg), Some(h)) = (rings.tx_mgmt.as_mut(), orig_mgmt_host) {
                mg.host_idx = h;
            }
            rings.sw_seq = orig_sw_seq;
            if ba_orig_len > 0
                && let Ok(mut peers) = self.peers.lock()
            {
                for &(dst, orig_seq) in &ba_orig[..ba_orig_len] {
                    if let Some(peer) = peers.by_mac.get_mut(&dst) {
                        peer.tx_tid0_seq = orig_seq;
                    }
                }
            }
            return Err((0, err));
        }
        if submitted > 0 {
            self.counters
                .tx_ok
                .fetch_add(submitted as u64, Ordering::Relaxed);
        }
        if be_sent > 0 {
            self.counters.tx_be_ok.fetch_add(be_sent, Ordering::Relaxed);
        }
        if mgmt_sent > 0 {
            self.counters
                .tx_mgmt_ok
                .fetch_add(mgmt_sent, Ordering::Relaxed);
        }
        match batch_err {
            Some(err) => Err((submitted, err)),
            None => Ok(submitted),
        }
    }

    fn process_rx_peer_events(&self, events: &[RxPeerEvent]) {
        let station_mac = self.station_mac();
        let mode = self.rate_mode();
        for ev in events {
            if ev.sa == station_mac || validate_unicast_mac(ev.sa).is_err() {
                continue;
            }
            self.ensure_peer_registered(ev.sa);
            let mut clear_rx_ba_tid = None;
            if let Ok(mut peers) = self.peers.lock()
                && let Some(peer) = peers.by_mac.get_mut(&ev.sa)
            {
                peer.on_rx(ev.rxd_rate, ev.rssi_dbm, mode);
                match ev.ba_action {
                    Some(BaAction::AddbaReq { tid, win_size, ssn }) => {
                        peer.pending_rx_addba = Some(PendingRxAddba { tid, win_size, ssn });
                    }
                    Some(BaAction::AddbaResp {
                        tok,
                        st,
                        tid: 0,
                        win,
                        imm,
                        amsdu,
                    }) if peer.tx_ba == TxBaState::Requested(tok) => {
                        peer.tx_ba = if st == 0 && imm {
                            peer.ba_consec_fail = 0;
                            TxBaState::Active {
                                win_size: if win == 0 { 64 } else { win.min(64) },
                                amsdu,
                            }
                        } else {
                            TxBaState::Disabled
                        };
                    }
                    Some(BaAction::Delba {
                        initiator: true,
                        tid,
                    }) => clear_rx_ba_tid = Some(tid),
                    Some(BaAction::Delba {
                        initiator: false,
                        tid: 0,
                    }) => {
                        peer.tx_ba = TxBaState::Disabled;
                    }
                    _ => {}
                }
            }
            if let Some(tid) = clear_rx_ba_tid {
                self.clear_rx_ba_cam(ev.sa, tid);
            }
        }
    }
}

fn rate_step(rate: u16, steps: &[(u16, u16)], max: u16) -> u16 {
    steps
        .iter()
        .find(|&&(m, _)| rate <= m)
        .map_or(max, |&(_, c)| c)
}

fn encode_legacy_ofdm_rate(rate_mbps: u16) -> u16 {
    const TABLE: [(u16, u16); 7] = [(6, 4), (9, 5), (12, 6), (18, 7), (24, 8), (36, 9), (48, 10)];
    rate_step(rate_mbps, &TABLE, 0x00B)
}

fn resolve_tx_rate(
    meta: &FrameMeta,
    is_mgmt: bool,
    is_bmc: bool,
    active_bw: ChannelBandwidth,
    mode: PcieRateMode,
    peer_rung: Option<u8>,
) -> (u16, u8, bool, u8) {
    // Management (`CH8`) & broadcast/multicast ALWAYS use legacy OFDM (never HT/VHT/HE/wide/LDPC/SGI).
    if is_mgmt || is_bmc {
        return (encode_legacy_ofdm_rate(meta.rate_mbps), 0, false, 0);
    }

    // Explicit VHT/HE frames from upper layers honor requested BW unless overridden by kill-switch.
    if meta.flags.contains(FrameFlags::VHT) || meta.flags.contains(FrameFlags::HE) {
        return match mode {
            PcieRateMode::Legacy => (0x008, 0, false, 0),
            PcieRateMode::Ht20 => (
                0x087,
                0,
                false,
                u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
            ),
            PcieRateMode::Auto | PcieRateMode::Vht80 => (
                rtw89_encode_rate(meta),
                meta.bandwidth.to_wire_byte().min(active_bw.to_wire_byte()),
                true,
                u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
            ),
        };
    }

    // Unicast HT Data frames use the 12-rung adaptive ladder (promoting to VHT80 only on 80 MHz).
    if meta.flags.contains(FrameFlags::HT) {
        if mode == PcieRateMode::Legacy {
            return (0x008, 0, false, 0);
        }
        let raw_rung = peer_rung.unwrap_or(if mode == PcieRateMode::Vht80 { 3 } else { 2 });
        let max_rung = if mode == PcieRateMode::Ht20 || active_bw != ChannelBandwidth::Mhz80 {
            2
        } else {
            (RATE_LADDER.len() - 1) as u8
        };
        let rung_idx = raw_rung.min(max_rung) as usize;
        if rung_idx == 2 && meta.rate_mbps < 50 {
            return (
                rtw89_encode_rate(meta),
                0,
                false,
                u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
            );
        }
        return RATE_LADDER[rung_idx];
    }

    // Explicit legacy OFDM unicast data fallback (e.g. 12 Mbps).
    (rtw89_encode_rate(meta), 0, false, 0)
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
            tx_desc_size: self.profile.info_tx_desc_size,
            rx_desc_size: self.profile.rx_desc_size,
            txbd_size: RTW89_PCI_TXBD_SIZE,
            rxbd_size: RTW89_PCI_RXBD_SIZE,
            supports_he: true,
            supports_eht: self.chipset.supports_eht(),
            support_tier: self.profile.support_tier,
        }
    }

    fn capabilities(&self) -> RadioCapabilities {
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
            mac_address: self.station_mac(),
        }
    }

    fn init_and_load_firmware(&mut self, fw: &VerifiedPcieFirmware) -> Result<()> {
        self.ensure_bringup_ready("init_and_load_firmware")?;
        if fw.chipset != self.chipset {
            return Err(PcieRadioError::FirmwareInvalid {
                path: fw.source_path.clone(),
                reason: format!("expected {} firmware, got {}", self.chipset, fw.chipset),
            });
        }

        let p = self.profile;
        match p.mac_gen {
            MacGen::AxV1 | MacGen::AxV0 => {
                self.pwr_on_8852c()?;
                self.mac_ctrl_hci_dma_trx(true)?;
                self.mac_dmac_pre_init_for_chip()?;
                self.pci_mac_pre_init_v1()?;
                self.upload_firmware_ch12(fw)?;
                self.mac_enable_bb_rf_8852c()?;
                self.dmac_init_ax(p.mac_gen == MacGen::AxV1)?;
                self.cmac_init_8852c()?;
                self.pci_mac_post_init_v1()?;
            }
            MacGen::Be => {
                // Clean BE-MAC power-on (`R_BE_SYS_PW_CTRL = 0x0004`, `R_BE_PLATFORM_ENABLE = 0x0088`).
                use RegOp::*;
                use r::*;
                self.apply_reg_ops(&[Clr(R_AX_SYS_PW_CTRL, B_AX_APDM_HPDN | B_AX_APFM_SWLPS)])?;
                self.poll_reg32(R_AX_SYS_PW_CTRL, 20, "B_BE_RDY_SYSPWR", |v| {
                    (v & B_AX_RDY_SYSPWR) != 0
                })?;
                self.apply_reg_ops(&[
                    Set(R_AX_SYS_PW_CTRL, B_AX_EN_WLON),
                    Set(R_AX_SYS_PW_CTRL, B_AX_APFN_ONMAC),
                ])?;
                self.poll_reg32(R_AX_SYS_PW_CTRL, 20, "B_BE_APFN_ONMAC", |v| {
                    (v & B_AX_APFN_ONMAC) == 0
                })?;
                self.apply_reg_ops(&[Set8(R_AX_PLATFORM_ENABLE, B_AX_PLATFORM_EN)])?;
                self.mac_ctrl_hci_dma_trx(true)?;
                self.mac_dmac_pre_init_for_chip()?;
                self.pci_mac_pre_init_v1()?;
                self.upload_firmware_ch12(fw)?;
                if (p.cmac_func_en as u64).saturating_add(4) <= self.bar_length {
                    self.apply_reg_ops(&[Set(p.cmac_func_en, p.cmac_func_en_val)])?;
                }
                self.apply_rx_filter()?;
                self.pci_mac_post_init_v1()?;
            }
        }

        if let Ok(mut peers) = self.peers.lock() {
            peers.clear();
        }

        let chip_cv = ((self.transport.read32(r::R_AX_SYS_CFG1)? & r::B_AX_CHIP_VER_MASK)
            >> r::B_AX_CHIP_VER_SHIFT) as u8;
        let efuse = {
            let mmio = self.mmio_adapter();
            let efuse = crate::rtw8852c_efuse::read_efuse_for_chip(&mmio, self.chipset)?;
            self.apply_efuse_identity(efuse.valid.then_some(efuse.mac_addr), efuse.rfe_type);
            if let Ok(mut g) = self.efuse.lock() {
                *g = efuse.clone();
            }
            match p.mac_gen {
                MacGen::AxV1 => {
                    crate::rtw8852c_rfk::init_bb_and_rf_8852c(&mmio, &efuse)?;
                    crate::rtw8852c_rfk::init_5g_min_btc_8852c(&mmio, &efuse)?;
                }
                MacGen::AxV0 => {
                    crate::rtw8852c_rfk::notify_btc_channel_state(
                        &mmio,
                        p.scoreboard_reg,
                        self.channel.load(Ordering::Acquire),
                        efuse.is_shared_antenna(),
                        MacGen::AxV0,
                    )?;
                }
                MacGen::Be => {
                    crate::rtw8852c_rfk::set_btc_scoreboard(
                        &mmio,
                        p.scoreboard_reg,
                        crate::rtw8852c_rfk::BTC_WSCB_ACTIVE | crate::rtw8852c_rfk::BTC_WSCB_ON,
                    )?;
                }
            }
            efuse
        };

        let initial_mac = self.station_mac();
        if p.mac_gen == MacGen::Be {
            // BE bringup-ready VIF registration via CH12 H2C (avoids AX-only port/MAC registers).
            self.send_h2c_done(
                H2C_CL_MAC_FW_OFLD,
                H2C_FUNC_MAC_MACID_PAUSE,
                &build_h2c_macid_pause_payload(0, false),
            )?;
            self.send_h2c_done(
                H2C_CL_MAC_MEDIA_RPT,
                H2C_FUNC_MAC_FWROLE_MAINTAIN,
                &build_h2c_role_maintain_payload(0, 0, 0, 1, 0, 0),
            )?;
            self.send_h2c_done(
                H2C_CL_MAC_ADDR_CAM_UPDATE,
                H2C_FUNC_MAC_ADDR_CAM_UPD,
                &build_h2c_addr_cam_v0_payload(initial_mac, AWDL_BSSID, 0, 0, true),
            )?;
        } else {
            self.mac_vif_init_8852c(initial_mac)?;
        }

        // Best-effort upstream BSD-3-Clause BTC firmware init & control H2C commands over CH12
        // (RTL8852CE AxV1 only; non-fatal so BTC H2C can never break Wi-Fi bring-up).
        if let Err(err) = self.send_btc_init_and_ctrl_h2c(&efuse, chip_cv) {
            tracing::warn!(chip = %self.chipset, "non-fatal BTC init/ctrl H2C error: {err}");
        }
        self.initialized.store(true, Ordering::Release);

        let ch = self.channel.load(Ordering::Acquire);
        let bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        // `set_channel` tunes MAC/BB/RF, updates hardware scoreboard/PTA GNT, and sends `CXDRVINFO_ROLE`.
        self.set_channel(ch, bw)?;

        let rfk = if p.mac_gen == MacGen::AxV1 {
            let run_live_rfk = !self.transport.is_mock() && self.bar_length >= 0x1_C254;
            if run_live_rfk {
                let _ = self.send_btc_rfk_h2c(true, ch);
            }
            let rfk_res =
                crate::rtw8852c_rfk::run_essential_rfk_8852c(&self.mmio_adapter(), &efuse, ch, bw);
            if run_live_rfk {
                let _ = self.send_btc_rfk_h2c(false, ch);
            }
            rfk_res?
        } else {
            crate::rtw8852c_rfk::Rtl8852cRfkSummary {
                skipped_mock: true,
                ..Default::default()
            }
        };

        tracing::info!(
            chip = %self.chipset,
            support_tier = %p.support_tier,
            efuse_valid = efuse.valid,
            rfe_type = format_args!("0x{:02X}", efuse.rfe_type),
            xtal_k = format_args!("0x{:02X}", efuse.xtal_k),
            mac = format_args!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                initial_mac[0],
                initial_mac[1],
                initial_mac[2],
                initial_mac[3],
                initial_mac[4],
                initial_mac[5]
            ),
            rfk_rck = rfk.rck_done,
            rfk_dack = rfk.dack_done,
            rfk_rxdck = rfk.rxdck_done,
            rfk_iqk = rfk.iqk_done,
            rfk_tssi = rfk.tssi_done,
            rfk_skipped_mock = rfk.skipped_mock,
            "rtw89 PHY/eFuse/BTC/RFK bring-up complete"
        );
        Ok(())
    }

    fn set_channel(&mut self, channel: u16, bw: ChannelBandwidth) -> Result<()> {
        self.ensure_bringup_ready("set_channel")?;
        validate_channel_bandwidth(channel, bw)?;
        let efuse = self.efuse.lock().map(|g| g.clone()).unwrap_or_default();
        let mmio = self.mmio_adapter();
        match self.profile.mac_gen {
            MacGen::AxV1 => {
                crate::rtw8852c_rfk::tune_channel_8852c(&mmio, &efuse, channel, bw)?;
                crate::rtw8852c_rfk::notify_btc_channel_state(
                    &mmio,
                    self.profile.scoreboard_reg,
                    channel,
                    efuse.is_shared_antenna(),
                    MacGen::AxV1,
                )?;
            }
            MacGen::AxV0 => {
                crate::rtw8852c_rfk::tune_channel_8852b(&mmio, &efuse, channel, bw)?;
            }
            MacGen::Be => {
                crate::rtw8852c_rfk::tune_channel_8922a(&mmio, &efuse, channel, bw)?;
            }
        }
        self.channel.store(channel, Ordering::Release);
        self.bandwidth.store(bw.to_wire_byte(), Ordering::Release);
        if self.initialized.load(Ordering::Acquire)
            && let Err(err) = self.send_btc_role_h2c(true, channel, bw)
        {
            tracing::warn!(chip = %self.chipset, channel, "non-fatal BTC role H2C error: {err}");
        }
        Ok(())
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> Result<()> {
        validate_unicast_mac(mac).map_err(|_| PcieRadioError::InvalidMacAddress)?;
        if self.initialized.load(Ordering::Acquire) {
            self.send_h2c_done(
                H2C_CL_MAC_ADDR_CAM_UPDATE,
                H2C_FUNC_MAC_ADDR_CAM_UPD,
                &build_h2c_addr_cam_v0_payload(mac, AWDL_BSSID, 0, 0, true),
            )?;
        }
        if let Ok(mut guard) = self.mac_address.lock() {
            *guard = mac;
        }
        Ok(())
    }

    fn configure_block_ack(&mut self, config: BlockAckConfig) -> Result<()> {
        self.program_ba_cam(&config)
    }

    fn start(&mut self) -> Result<()> {
        use RegOp::*;
        self.ensure_bringup_ready("start")?;
        if !self.initialized.load(Ordering::Acquire) {
            return Err(PcieRadioError::InvalidState(
                "PCIe driver must initialize and load firmware before start()".to_string(),
            ));
        }
        let p = self.profile;
        self.apply_rx_filter()?;
        let mut ops = Vec::with_capacity(8);
        if (p.cmac_func_en as u64).saturating_add(4) <= self.bar_length {
            ops.push(Set(p.cmac_func_en, p.cmac_func_en_val));
        }
        ops.extend_from_slice(&[
            W(p.dma_stop1_reg, 0),
            Clr(p.dma_io_stop_reg, p.dma_io_stop_bit),
            Set(p.init_cfg1, p.txhci_en_bit | p.rxhci_en_bit),
        ]);
        if let Some(stop2) = p.dma_stop2_reg {
            ops.push(W(stop2, 0));
        }
        for (reg, val) in [
            p.pcie_himr0,
            p.pcie_dma_himr,
            Some((p.haxi_himr00, p.haxi_himr00_val)),
        ]
        .into_iter()
        .flatten()
        {
            ops.push(W(reg, val));
        }
        self.apply_reg_ops(&ops)?;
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
        let active_channel = self.channel.load(Ordering::Acquire);
        let active_bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        self.decode_rx_into(raw_dma_packet, active_channel, active_bw, &mut frames, None)?;
        Ok(frames)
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
        if !self.running.load(Ordering::Acquire) {
            return Err((
                0,
                PcieRadioError::InvalidState(format!(
                    "{} PCIe driver is not running",
                    self.chipset
                )),
            ));
        }
        self.prepass_tx_batch(frames);
        self.transmit_frames_batch_inner(frames)
    }

    fn receive_frames(&self) -> Result<Vec<RadioFrame>> {
        if !self.running.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }

        // Combine RPQ + RXQ hardware write-index reads into ONE batch IOCTL.
        let rpq_idx_reg = self.profile.rpq.idx;
        let rxq_idx_reg = self.profile.rxq.idx;
        let min_rxd_len = match self.profile.rxd_fmt {
            RxDescFormat::AxV1 => RTW89_RX_DESC_SHORT_SIZE,
            RxDescFormat::BeV2 => RTW89_RX_DESC_V2_SHORT_SIZE,
        };
        let mut idx_ops = [
            RegProxyBatchOp::read32(rpq_idx_reg),
            RegProxyBatchOp::read32(rxq_idx_reg),
        ];
        self.transport.batch_reg(&mut idx_ops)?;
        let rpq_hw_idx = ((idx_ops[0].value >> 16) & 0x0FFF) as u16;
        let rxq_hw_idx = ((idx_ops[1].value >> 16) & 0x0FFF) as u16;

        let active_channel = self.channel.load(Ordering::Acquire);
        let active_bw = ChannelBandwidth::from_wire_byte(self.bandwidth.load(Ordering::Acquire))
            .unwrap_or(ChannelBandwidth::Mhz80);
        let mut all_frames = Vec::new();
        let mut rx_events = Vec::new();
        let (new_rpq_host, new_rxq_host) = {
            let mut rings = self.lock_rings()?;
            let (_, new_rpq_host) = match self.drain_rpq_locked(&mut rings, rpq_hw_idx) {
                Ok(res) => res,
                Err(e @ PcieRadioError::Disconnected(_)) => return Err(e),
                Err(_) => (0, None),
            };

            let mut new_rxq_host = None;
            if let Some(rx_ring) = rings.rx.as_mut() {
                let target_hw = rxq_hw_idx % rx_ring.ring_len;
                if rx_ring.host_idx != target_hw {
                    const RXQ_HEAD_READ: usize = 128;
                    let mut slot_buf = [0u8; DMA_SLOT_BYTES];
                    let mut drained = 0u16;

                    while rx_ring.host_idx != target_hw && drained < rx_ring.ring_len {
                        let slot = rx_ring.host_idx % rx_ring.ring_len;
                        let data_offset = (slot as u32) * (DMA_SLOT_BYTES as u32);
                        // 2-stage RXQ DMA read: fetch 128B head first, then only `hw_size` remainder.
                        self.transport.read_dma(
                            rx_ring.data_pool.handle,
                            data_offset,
                            &mut slot_buf[..RXQ_HEAD_READ],
                        )?;
                        let pkt_len = if let Ok(info) = Rtw89PciRxbdInfo::decode(&slot_buf)
                            && info.ls
                            && (self.profile.no_rxbd_fs || info.fs)
                            && (info.hw_size as usize) >= RTW89_PCI_RXBD_INFO_SIZE + min_rxd_len
                            && (info.hw_size as usize) <= DMA_SLOT_BYTES
                        {
                            let hw_end = info.hw_size as usize;
                            if hw_end > RXQ_HEAD_READ {
                                self.transport.read_dma(
                                    rx_ring.data_pool.handle,
                                    data_offset + (RXQ_HEAD_READ as u32),
                                    &mut slot_buf[RXQ_HEAD_READ..hw_end],
                                )?;
                            }
                            hw_end
                        } else {
                            self.transport.read_dma(
                                rx_ring.data_pool.handle,
                                data_offset + (RXQ_HEAD_READ as u32),
                                &mut slot_buf[RXQ_HEAD_READ..DMA_SLOT_BYTES],
                            )?;
                            DMA_SLOT_BYTES
                        };

                        if let Err(err) = self.decode_rx_into(
                            &slot_buf[..pkt_len],
                            active_channel,
                            active_bw,
                            &mut all_frames,
                            Some(&mut rx_events),
                        ) {
                            tracing::debug!(slot, "skipped malformed RXQ DMA slot: {err}");
                        }
                        rx_ring.host_idx = (slot + 1) % rx_ring.ring_len;
                        drained += 1;
                    }
                    if drained > 0 {
                        new_rxq_host = Some(rx_ring.host_idx);
                    }
                }
            }
            (new_rpq_host, new_rxq_host)
        };

        // Combine RPQ + RXQ host index updates into ONE batch IOCTL (or single write16).
        self.write_reg16_pair((rpq_idx_reg, new_rpq_host), (rxq_idx_reg, new_rxq_host))?;

        // Process peer auto-MACID & ADDBA/DELBA state transitions strictly outside `rings` lock.
        if !rx_events.is_empty() {
            self.process_rx_peer_events(&rx_events);
        }
        Ok(all_frames)
    }

    fn counters(&self) -> PcieRadioCounters {
        Rtw89PcieDriver::counters(self)
    }
}

impl<T: RegProxyTransport> Rtw89PcieDriver<T> {
    fn decode_rx_into(
        &self,
        raw_dma_packet: &[u8],
        active_channel: u16,
        active_bw: ChannelBandwidth,
        out_frames: &mut Vec<RadioFrame>,
        mut rx_events: Option<&mut Vec<RxPeerEvent>>,
    ) -> Result<()> {
        let min_rxd_len = match self.profile.rxd_fmt {
            RxDescFormat::AxV1 => RTW89_RX_DESC_SHORT_SIZE,
            RxDescFormat::BeV2 => RTW89_RX_DESC_V2_SHORT_SIZE,
        };
        if raw_dma_packet.len() >= RTW89_PCI_RXBD_INFO_SIZE + min_rxd_len
            && let Ok(rxbd_info) = Rtw89PciRxbdInfo::decode(raw_dma_packet)
            && rxbd_info.ls
            && (self.profile.no_rxbd_fs || rxbd_info.fs)
            && (rxbd_info.hw_size as usize) >= RTW89_PCI_RXBD_INFO_SIZE + min_rxd_len
            && (rxbd_info.hw_size as usize) <= raw_dma_packet.len()
        {
            let slice = &raw_dma_packet[RTW89_PCI_RXBD_INFO_SIZE..rxbd_info.hw_size as usize];
            if let Some(frame) = self.decode_single_rxd_v1(
                slice,
                active_channel,
                active_bw,
                rx_events.as_deref_mut(),
            )? {
                out_frames.push(frame);
            }
            return Ok(());
        }

        let start_len = out_frames.len();
        let mut cursor = 0usize;
        while cursor < raw_dma_packet.len() {
            let remaining = &raw_dma_packet[cursor..];
            if remaining.len() < min_rxd_len {
                if out_frames.len() == start_len {
                    return Err(PcieRadioError::Descriptor(format!(
                        "truncated rtw89 PCIe RX buffer: {} bytes remaining",
                        remaining.len()
                    )));
                }
                break;
            }
            let (rxd, payload_start) = match self.profile.rxd_fmt {
                RxDescFormat::AxV1 => {
                    let d = Rtw89RxDescV1::decode(remaining).map_err(PcieRadioError::Descriptor)?;
                    let off = d.payload_offset_from_rxd();
                    (d, off)
                }
                RxDescFormat::BeV2 => decode_rxd_v2(remaining)?,
            };
            if rxd.pkt_size == 0 && !rxd.long_rxd {
                break;
            }
            let payload_end = payload_start
                .checked_add(rxd.pkt_size as usize)
                .ok_or_else(|| {
                    PcieRadioError::Descriptor("rtw89 RX length overflow".to_string())
                })?;
            if payload_end > remaining.len() {
                return Err(PcieRadioError::Descriptor(format!(
                    "rtw89 PCIe RX frame extends past DMA slot ({payload_end} > {})",
                    remaining.len()
                )));
            }
            if let Some(frame) = self.decode_single_rxd_v1(
                &remaining[..payload_end],
                active_channel,
                active_bw,
                rx_events.as_deref_mut(),
            )? {
                out_frames.push(frame);
            }
            let next_offset = (payload_end + 7) & !7;
            if next_offset == 0 {
                break;
            }
            cursor = cursor.saturating_add(next_offset);
            if cursor < raw_dma_packet.len() && raw_dma_packet[cursor..].iter().all(|&b| b == 0) {
                break;
            }
        }
        Ok(())
    }

    fn decode_single_rxd_v1(
        &self,
        rxd_and_payload: &[u8],
        active_channel: u16,
        active_bw: ChannelBandwidth,
        rx_events: Option<&mut Vec<RxPeerEvent>>,
    ) -> Result<Option<RadioFrame>> {
        let (rxd, payload_start) = match self.profile.rxd_fmt {
            RxDescFormat::AxV1 => {
                let d =
                    Rtw89RxDescV1::decode(rxd_and_payload).map_err(PcieRadioError::Descriptor)?;
                let off = d.payload_offset_from_rxd();
                (d, off)
            }
            RxDescFormat::BeV2 => decode_rxd_v2(rxd_and_payload)?,
        };
        let pkt_size = rxd.pkt_size as usize;
        let payload_end = payload_start
            .checked_add(pkt_size)
            .ok_or_else(|| PcieRadioError::Descriptor("rtw89 RX length overflow".to_string()))?;
        if payload_end > rxd_and_payload.len() {
            return Err(PcieRadioError::Descriptor(format!(
                "rtw89 PCIe RX frame extends past buffer ({payload_end} > {})",
                rxd_and_payload.len()
            )));
        }

        match rxd.pkt_type {
            RTW89_RX_TYPE_WIFI => {
                if rxd.crc32_err || rxd.icv_err {
                    self.counters
                        .crc_err_packets
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(None);
                }
                if pkt_size == 0 {
                    return Ok(None);
                }
                let clean = strip_fcs_if_present(
                    &rxd_and_payload[payload_start..payload_end],
                    self.strip_fcs,
                );
                let bw = ChannelBandwidth::from_wire_byte(rxd.bw).unwrap_or(active_bw);
                let (rate_mbps, mut flags) = rtw89_decode_rate(rxd.data_rate, bw);
                if rxd.gi_ltf > 0 {
                    flags |= FrameFlags::SHORT_GI;
                }
                if !self.strip_fcs {
                    flags |= FrameFlags::HAS_FCS;
                }

                let (rssi_dbm, channel) = if self.transport.is_mock()
                    && rxd.long_rxd
                    && self.profile.rxd_fmt == RxDescFormat::AxV1
                {
                    let w6 = u32::from_le_bytes([
                        rxd_and_payload[24],
                        rxd_and_payload[25],
                        rxd_and_payload[26],
                        rxd_and_payload[27],
                    ]);
                    let syn_rssi = (w6 & 0xFF) as u8 as i8;
                    let syn_ch = ((w6 >> 8) & 0xFFFF) as u16;
                    (
                        if syn_rssi != 0 {
                            syn_rssi
                        } else {
                            self.counters.last_rssi_dbm.load(Ordering::Relaxed)
                        },
                        if syn_ch != 0 { syn_ch } else { active_channel },
                    )
                } else {
                    (
                        self.counters.last_rssi_dbm.load(Ordering::Relaxed),
                        active_channel,
                    )
                };

                self.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                let awdl_action = is_awdl_action_frame(clean);
                if awdl_action {
                    flags |= FrameFlags::AWDL_ACTION;
                    self.counters
                        .awdl_action_frames
                        .fetch_add(1, Ordering::Relaxed);
                }

                if let Some(events) = rx_events
                    && clean.len() >= 22
                {
                    let da = mac_at(clean, 4);
                    let sa = mac_at(clean, 10);
                    let bssid = mac_at(clean, 16);
                    if validate_unicast_mac(sa).is_ok()
                        && (awdl_action || bssid == AWDL_BSSID || da == self.station_mac())
                    {
                        events.push(RxPeerEvent {
                            sa,
                            rxd_rate: rxd.data_rate,
                            rssi_dbm,
                            ba_action: parse_ba_action(clean),
                        });
                    }
                }

                let meta = FrameMeta {
                    timestamp_us: rxd.freerun_cnt as u64,
                    channel,
                    bandwidth: bw,
                    rssi_dbm,
                    rate_mbps,
                    flags,
                    payload_len: clean.len() as u32,
                    crc32: 0,
                };
                Ok(Some(RadioFrame::new(meta, clean.to_vec())))
            }
            RTW89_RX_TYPE_PPDU_STAT => {
                self.counters
                    .ppdu_stat_packets
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(phy) = Rtw89PhyStsHdr::decode(&rxd_and_payload[payload_start..])
                    && let Some(dbm) = phy.rssi_dbm()
                {
                    self.counters.last_rssi_dbm.store(dbm, Ordering::Relaxed);
                }
                Ok(None)
            }
            RTW89_RX_TYPE_C2H => {
                self.counters.c2h_packets.fetch_add(1, Ordering::Relaxed);
                tracing::trace!(len = pkt_size, "filtered C2H firmware event packet on RXQ");
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

/// Detects an IEEE 802.11 AWDL Action frame (`subtype = 0xD0` + Apple OUI `00:17:F2` or AWDL BSSID).
pub fn is_awdl_action_frame(frame: &[u8]) -> bool {
    if frame.len() < 24 || (frame[0] & 0xFC) != 0xD0 {
        return false;
    }
    frame[16..22] == AWDL_BSSID || (frame.len() >= 28 && frame[25..28] == [0x00, 0x17, 0xF2])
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
    let invalid = || PcieRadioError::InvalidChannel {
        channel,
        bandwidth: bw,
    };

    let (center_ch, pri_ch_idx, txsc20, txsc40) = match (is_2g, bw) {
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
            let (pri, sc20, sc40) = match pos {
                0 => (3, 4, 10),
                1 => (1, 2, 10),
                2 => (0, 1, 9),
                _ => (2, 3, 9),
            };
            (center, pri, sc20, sc40)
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

fn mock_chip_profile(mock: &MockRegProxyTransport) -> &'static ChipProfile {
    let chipset = mock
        .pcie_device_info()
        .map(|i| i.chipset)
        .unwrap_or(PcieChipset::Rtl8852ce);
    chip_profile(chipset)
}

/// Simulates hardware DMA delivery of an incoming 802.11 frame into the active PCIe RXBD ring
/// of a [`MockRegProxyTransport`] (supports `RTL8852CE`, `RTL8852BE`, and `RTL8922AE`).
pub fn inject_mock_rx_frame(
    mock: &MockRegProxyTransport,
    meta: &FrameMeta,
    payload: &[u8],
    append_fcs: bool,
) -> Result<()> {
    let p = mock_chip_profile(mock);
    let rx_packet = match p.rxd_fmt {
        RxDescFormat::AxV1 => {
            Rtw89PcieDriver::<MockRegProxyTransport>::build_rx_packet(meta, payload, append_fcs)
        }
        RxDescFormat::BeV2 => {
            let rxd_len = payload.len() + if append_fcs { 4 } else { 0 };
            let rxd = encode_rxd_v2_long(
                rxd_len as u16,
                RTW89_RX_TYPE_WIFI,
                meta.bandwidth.to_wire_byte(),
                u8::from(meta.flags.contains(FrameFlags::SHORT_GI)),
                rtw89_encode_rate(meta),
                meta.timestamp_us as u32,
                false,
            );
            let hw_size = RTW89_PCI_RXBD_INFO_SIZE + rxd.len() + rxd_len;
            let rxbd_info = Rtw89PciRxbdInfo {
                hw_size: hw_size as u16,
                ls: true,
                fs: false, // BE `no_rxbd_fs = true` sets `ls` without requiring `fs`
                tag: 1,
            };
            let mut pkt = Vec::with_capacity(hw_size);
            pkt.extend_from_slice(&rxbd_info.encode());
            pkt.extend_from_slice(&rxd);
            pkt.extend_from_slice(payload);
            if append_fcs {
                pkt.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            }
            pkt
        }
    };
    inject_mock_raw_rx_packet(mock, &rx_packet, meta.timestamp_us)
}

fn inject_mock_rx_ring_packet(
    mock: &MockRegProxyTransport,
    (desa_l, num_reg, idx_reg): (u32, u32, u32),
    irq_mask: u32,
    ring_name: &str,
    packet: &[u8],
    timestamp_us: u64,
) -> Result<()> {
    let ring_base = (mock.peek_reg32(desa_l) as u64) | ((mock.peek_reg32(desa_l + 4) as u64) << 32);
    let ring_len = mock.peek_reg16(num_reg);
    if ring_base == 0 || ring_len == 0 {
        return Err(PcieRadioError::Dma(format!(
            "mock {ring_name} ring is not programmed"
        )));
    }
    let idx = mock.peek_reg32(idx_reg);
    let host_idx = (idx & 0x0FFF) as u16;
    let hw_idx = ((idx >> 16) & 0x0FFF) as u16;
    let next_hw = (hw_idx + 1) % ring_len;
    if next_hw == host_idx {
        return Err(PcieRadioError::Dma(format!(
            "mock {ring_name} ring is full"
        )));
    }

    let bd_addr = ring_base.saturating_add((hw_idx as u64) * (RTW89_PCI_RXBD_SIZE as u64));
    let bd_bytes = mock
        .read_dma_phys(bd_addr, RTW89_PCI_RXBD_SIZE)
        .ok_or_else(|| PcieRadioError::Dma(format!("failed to read {ring_name} from mock DMA")))?;
    let rxbd = Rtw89PciRxBd::decode(&bd_bytes)?;
    if packet.len() > rxbd.buf_size as usize {
        return Err(PcieRadioError::Dma(format!(
            "{ring_name} packet {} exceeds slot size {}",
            packet.len(),
            rxbd.buf_size
        )));
    }

    let mut slot_img = vec![0u8; DMA_SLOT_BYTES];
    slot_img[..packet.len()].copy_from_slice(packet);
    if !mock.write_dma_phys(rxbd.dma_addr, &slot_img) {
        return Err(PcieRadioError::Dma(format!(
            "failed to write {ring_name} buffer to mock DMA"
        )));
    }
    mock.poke_reg32(idx_reg, ((next_hw as u32) << 16) | (host_idx as u32));
    mock.signal_irq(irq_mask, timestamp_us);
    Ok(())
}

/// Injects a raw RXD-prefixed DMA packet (Wi-Fi frame or C2H/PPDU packet) directly into the
/// programmed RXBD ring of a [`MockRegProxyTransport`].
pub fn inject_mock_raw_rx_packet(
    mock: &MockRegProxyTransport,
    rx_packet: &[u8],
    timestamp_us: u64,
) -> Result<()> {
    let p = mock_chip_profile(mock);
    inject_mock_rx_ring_packet(
        mock,
        (p.rxq.desa_l, p.rxq.num, p.rxq.idx),
        r::B_AX_RXDMA_INT_EN,
        "RXBD",
        rx_packet,
        timestamp_us,
    )
}

/// Decoded mock WD-page TXBD entry, TXWD V1 header, WP info, address info list, and 802.11 payload.
pub type MockTxWdFrame = (
    Rtw89PciTxBd,
    Rtw89TxWdV1,
    Rtw89PciTxWpInfo,
    Vec<Rtw89PciTxAddrInfoV1>,
    Vec<u8>,
);

fn read_mock_v1_addr_infos(
    mock: &MockRegProxyTransport,
    wd_bytes: &[u8],
    start_off: usize,
    count: u8,
) -> Result<(Vec<Rtw89PciTxAddrInfoV1>, Vec<u8>)> {
    let mut addr_infos = Vec::with_capacity(count as usize);
    let mut payload = Vec::new();
    let mut off = start_off;
    for _ in 0..count {
        let ai =
            Rtw89PciTxAddrInfoV1::decode(&wd_bytes[off..]).map_err(PcieRadioError::Descriptor)?;
        let seg = mock
            .read_dma_phys(ai.dma_addr(), ai.length as usize)
            .ok_or_else(|| {
                PcieRadioError::Dma("failed to read separate TX payload DMA segment".to_string())
            })?;
        payload.extend_from_slice(&seg);
        addr_infos.push(ai);
        off += RTW89_PCI_TXADDR_INFO_V1_SIZE;
    }
    Ok((addr_infos, payload))
}

/// Reads back a transmitted WD-page TXBD entry, decodes the chip's TXWD header (`V0` / `V1` /
/// `V2`), `Rtw89PciTxWpInfo`, address info entries, and follows the separate DMA payload
/// pointer(s) to reassemble the exact transmitted 802.11 payload bytes from a
/// [`MockRegProxyTransport`].
pub fn read_mock_tx_wd_frame(
    mock: &MockRegProxyTransport,
    mgmt_queue: bool,
    bd_index: u16,
) -> Result<MockTxWdFrame> {
    let p = mock_chip_profile(mock);
    let (txbd, wd_bytes) = read_mock_tx_slot(mock, mgmt_queue, bd_index)?;
    let w = |idx: usize| -> u32 {
        let o = idx * 4;
        u32::from_le_bytes([
            wd_bytes[o],
            wd_bytes[o + 1],
            wd_bytes[o + 2],
            wd_bytes[o + 3],
        ])
    };
    match p.txwd_fmt {
        TxWdFormat::V1 => {
            let txwd = Rtw89TxWdV1::decode(&wd_bytes).map_err(PcieRadioError::Descriptor)?;
            let wp_off = RTW89_TXWD_V1_FULL_SIZE;
            let wp_info = Rtw89PciTxWpInfo::decode(&wd_bytes[wp_off..])
                .map_err(PcieRadioError::Descriptor)?;
            let (addr_infos, payload) = read_mock_v1_addr_infos(
                mock,
                &wd_bytes,
                wp_off + RTW89_PCI_TXWP_INFO_SIZE,
                txwd.addr_info_nr,
            )?;
            Ok((txbd, txwd, wp_info, addr_infos, payload))
        }
        TxWdFormat::V0 => {
            if wd_bytes.len()
                < RTW89_TXWD_V0_FULL_SIZE + RTW89_PCI_TXWP_INFO_SIZE + RTW89_PCI_TXADDR_INFO_V0_SIZE
            {
                return Err(PcieRadioError::Descriptor(
                    "truncated V0 TXWD page".to_string(),
                ));
            }
            let (w0, w2, w3) = (w(0), w(2), w(3));
            let (info0, info1, info2, info4) = (w(6), w(7), w(8), w(10));
            let wp_off = RTW89_TXWD_V0_FULL_SIZE;
            let wp_info = Rtw89PciTxWpInfo::decode(&wd_bytes[wp_off..])
                .map_err(PcieRadioError::Descriptor)?;
            let ai_off = wp_off + RTW89_PCI_TXWP_INFO_SIZE;
            let ai_len = u16::from_le_bytes([wd_bytes[ai_off], wd_bytes[ai_off + 1]]);
            let ai_opt = u16::from_le_bytes([wd_bytes[ai_off + 2], wd_bytes[ai_off + 3]]);
            let dma_lo = u32::from_le_bytes(wd_bytes[ai_off + 4..ai_off + 8].try_into().unwrap());
            let dma_hi = ((ai_opt >> 6) & 0xFF) as u64;
            let payload = mock
                .read_dma_phys((dma_hi << 32) | (dma_lo as u64), ai_len as usize)
                .ok_or_else(|| {
                    PcieRadioError::Dma("failed to read V0 TX payload DMA segment".to_string())
                })?;
            let txwd = Rtw89TxWdV1 {
                pkt_size: (w2 & 0x3FFF) as u16,
                wp_offset: ((w0 >> 24) & 0xFF) as u8,
                en_wd_info: ((w0 >> 22) & 1) != 0,
                ch_dma: ((w0 >> 16) & 0x0F) as u8,
                hdr_llc_len: ((w0 >> 11) & 0x1F) as u8,
                wd_page: ((w0 >> 7) & 1) != 0,
                fw_dl: ((w0 >> 20) & 1) != 0,
                addr_info_nr: 1,
                mac_id: ((w2 >> 24) & 0x7F) as u8,
                tid_indicate: ((w2 >> 23) & 1) != 0,
                qsel: ((w2 >> 17) & 0x3F) as u8,
                bk: ((w3 >> 13) & 1) != 0,
                agg_en: ((w3 >> 12) & 1) != 0,
                sw_seq: (w3 & 0x0FFF) as u16,
                use_rate: ((info0 >> 30) & 1) != 0,
                data_bw: ((info0 >> 28) & 0x03) as u8,
                gi_ltf: ((info0 >> 25) & 0x07) as u8,
                data_rate: ((info0 >> 16) & 0x01FF) as u16,
                stbc: ((info0 >> 12) & 1) != 0,
                ldpc: ((info0 >> 11) & 1) != 0,
                dis_data_fb: ((info0 >> 10) & 1) != 0,
                port: ((info0 >> 4) & 0x07) as u8,
                ampdu_num: (info1 & 0xFF) as u8,
                data_retry_lowest_rate: ((info1 >> 16) & 0x01FF) as u16,
                tx_cnt_lmt: ((info1 >> 25) & 0x3F) as u8,
                tx_cnt_lmt_en: ((info1 >> 31) & 1) != 0,
                ampdu_density: ((info2 >> 18) & 0x07) as u8,
                sw_define: (info4 & 0x0F) as u8,
                rts_en: ((info4 >> 27) & 1) != 0,
                hw_rts_en: ((info4 >> 31) & 1) != 0,
            };
            let ai_v1 = Rtw89PciTxAddrInfoV1 {
                length: ai_len,
                high_sel: (dma_hi & 0x0F) as u8,
                last_segment: (ai_opt & 0x8000) != 0,
                dma_low: dma_lo,
            };
            Ok((txbd, txwd, wp_info, vec![ai_v1], payload))
        }
        TxWdFormat::V2 => {
            if wd_bytes.len() < RTW89_TXWD_V2_FULL_SIZE + RTW89_PCI_TXWP_INFO_SIZE {
                return Err(PcieRadioError::Descriptor(
                    "truncated V2 TXWD page".to_string(),
                ));
            }
            let (w0, w1, w2, w3, w7) = (w(0), w(1), w(2), w(3), w(7));
            let addr_info_nr = ((w1 >> 26) & 0x3F) as u8;
            let wp_off = RTW89_TXWD_V2_FULL_SIZE;
            let wp_info = Rtw89PciTxWpInfo::decode(&wd_bytes[wp_off..])
                .map_err(PcieRadioError::Descriptor)?;
            let (addr_infos, payload) = read_mock_v1_addr_infos(
                mock,
                &wd_bytes,
                wp_off + RTW89_PCI_TXWP_INFO_SIZE,
                addr_info_nr,
            )?;
            let txwd = Rtw89TxWdV1 {
                pkt_size: (w2 & 0x3FFF) as u16,
                wp_offset: ((w0 >> 24) & 0x0F) as u8,
                en_wd_info: ((w0 >> 22) & 1) != 0,
                ch_dma: ((w0 >> 16) & 0x0F) as u8,
                hdr_llc_len: ((w0 >> 11) & 0x1F) as u8,
                wd_page: ((w0 >> 7) & 1) != 0,
                fw_dl: false,
                addr_info_nr,
                mac_id: ((w2 >> 24) & 0xFF) as u8,
                tid_indicate: ((w2 >> 23) & 1) != 0,
                qsel: ((w2 >> 17) & 0x3F) as u8,
                bk: ((w2 >> 15) & 1) != 0,
                agg_en: ((w2 >> 14) & 1) != 0,
                sw_seq: (w3 & 0x0FFF) as u16,
                use_rate: ((w7 >> 31) & 1) != 0,
                data_bw: ((w7 >> 28) & 0x07) as u8,
                gi_ltf: ((w7 >> 13) & 0x07) as u8,
                data_rate: crate::rtw89_chip::be_to_ax_hw_rate(((w7 >> 16) & 0x0FFF) as u16),
                ..Default::default()
            };
            Ok((txbd, txwd, wp_info, addr_infos, payload))
        }
    }
}

/// Simulates hardware delivery of an RPQ TX release packet into the programmed RPQ RXBD ring of a
/// [`MockRegProxyTransport`] (chip-aware across `RTL8852CE`, `RTL8852BE`, and `RTL8922AE`).
pub fn inject_mock_rpq_release(
    mock: &MockRegProxyTransport,
    entries: &[Rtw89PciRppFmt],
    timestamp_us: u64,
) -> Result<()> {
    let p = mock_chip_profile(mock);
    let rpp_bytes_len = entries.len() * RTW89_PCI_RPP_FMT_SIZE;
    let short_rxd_len = match p.rxd_fmt {
        RxDescFormat::AxV1 => RTW89_RX_DESC_SHORT_SIZE,
        RxDescFormat::BeV2 => RTW89_RX_DESC_V2_SHORT_SIZE,
    };
    let hw_size = RTW89_PCI_RXBD_INFO_SIZE + short_rxd_len + rpp_bytes_len;
    let rxbd_info = Rtw89PciRxbdInfo {
        hw_size: hw_size as u16,
        ls: true,
        fs: !p.no_rxbd_fs,
        tag: 1,
    };
    let mut pkt = Vec::with_capacity(hw_size);
    pkt.extend_from_slice(&rxbd_info.encode());
    match p.rxd_fmt {
        RxDescFormat::AxV1 => {
            let short_rxd = Rtw89RxDescV1 {
                pkt_size: rpp_bytes_len as u16,
                pkt_type: rtw89_h2c::RTW89_RX_TYPE_TX_REPORT,
                long_rxd: false,
                ..Default::default()
            };
            pkt.extend_from_slice(&short_rxd.encode_long()[..RTW89_RX_DESC_SHORT_SIZE]);
        }
        RxDescFormat::BeV2 => {
            let mut short_v2 = [0u8; RTW89_RX_DESC_V2_SHORT_SIZE];
            let w0: u32 = ((rpp_bytes_len as u32) & 0x3FFF)
                | ((u32::from(rtw89_h2c::RTW89_RX_TYPE_TX_REPORT) & 0x3F) << 24);
            short_v2[0..4].copy_from_slice(&w0.to_le_bytes());
            pkt.extend_from_slice(&short_v2);
        }
    }
    for rpp in entries {
        pkt.extend_from_slice(&rpp.encode());
    }
    inject_mock_rx_ring_packet(
        mock,
        (p.rpq.desa_l, p.rpq.num, p.rpq.idx),
        r::B_AX_RPQDMA_INT_EN,
        "RPQ RXBD",
        &pkt,
        timestamp_us,
    )
}

/// Reads back a transmitted TXBD entry and its referenced DMA frame bytes from a
/// [`MockRegProxyTransport`] by following the active chip's programmed PCIe ring registers.
pub fn read_mock_tx_slot(
    mock: &MockRegProxyTransport,
    mgmt_queue: bool,
    bd_index: u16,
) -> Result<(Rtw89PciTxBd, Vec<u8>)> {
    let p = mock_chip_profile(mock);
    let regs = if mgmt_queue {
        (p.ch8.desa_l, p.ch8.num)
    } else {
        (p.ach0.desa_l, p.ach0.num)
    };
    read_mock_tx_ring_slot(mock, regs, bd_index)
}

/// Reads back a transmitted CH12 (FWDL / H2C) TXBD entry and its referenced DMA bytes
/// from a [`MockRegProxyTransport`].
pub fn read_mock_ch12_slot(
    mock: &MockRegProxyTransport,
    bd_index: u16,
) -> Result<(Rtw89PciTxBd, Vec<u8>)> {
    let p = mock_chip_profile(mock);
    read_mock_tx_ring_slot(mock, (p.ch12.desa_l, p.ch12.num), bd_index)
}

fn read_mock_tx_ring_slot(
    mock: &MockRegProxyTransport,
    (desa_l, num_reg): (u32, u32),
    bd_index: u16,
) -> Result<(Rtw89PciTxBd, Vec<u8>)> {
    let ring_base = (mock.peek_reg32(desa_l) as u64) | ((mock.peek_reg32(desa_l + 4) as u64) << 32);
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
    let invalid = || PcieRadioError::InvalidChannel {
        channel,
        bandwidth: bw,
    };
    if CHANNELS_2_4GHZ.contains(&channel) {
        return match bw {
            ChannelBandwidth::Mhz20 | ChannelBandwidth::Mhz40 => Ok(()),
            ChannelBandwidth::Mhz80 => Err(invalid()),
        };
    }
    if CHANNELS_5GHZ.contains(&channel) {
        return if channel == 165 && bw != ChannelBandwidth::Mhz20 {
            Err(invalid())
        } else {
            Ok(())
        };
    }
    Err(invalid())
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
        0x180
            | rate_step(
                meta.rate_mbps,
                &[(60, 0), (150, 3), (300, 5), (500, 7), (700, 9)],
                11,
            )
    } else if meta.flags.contains(FrameFlags::VHT) {
        0x100 | rate_step(meta.rate_mbps, &[(50, 0), (150, 4), (320, 7)], 9)
    } else if meta.flags.contains(FrameFlags::HT) {
        0x080 | (meta.rate_mbps.saturating_sub(1) / 7).min(7)
    } else {
        encode_legacy_ofdm_rate(meta.rate_mbps)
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
            const LEGACY_MBPS: [u16; 12] = [1, 2, 5, 11, 6, 9, 12, 18, 24, 36, 48, 54];
            (LEGACY_MBPS[hw_rate as usize], FrameFlags::NONE)
        }
        0x080..=0x09F => {
            let mcs = hw_rate & 0x1F;
            ((mcs + 1) * 7 * bw_mult.min(2), FrameFlags::HT)
        }
        0x100..=0x13F => {
            let nss = ((hw_rate >> 4) & 0x03) + 1;
            let mcs = hw_rate & 0x0F;
            ((8 + mcs * 10) * bw_mult * nss, FrameFlags::VHT)
        }
        0x180..=0x1BF => {
            let nss = ((hw_rate >> 4) & 0x03) + 1;
            let mcs = hw_rate & 0x0F;
            ((9 + mcs * 12) * bw_mult * nss, FrameFlags::HE)
        }
        _ => (6, FrameFlags::NONE),
    }
}
