//! Realtek `rtw89` Host-to-Chip (H2C) command framing and CH12 FWCMD TXWD V1 encoder
//! (BSD-3-Clause lineage).
//!
//! Encodes the exact 16-byte `rtw89_rxdesc_short` FWCMD TXWD used by RTL8852CE (`rtw8852ce`)
//! on DMA channel 12 (`CH12`), the 8-byte `fwcmd_hdr` H2C command header, and concrete H2C
//! payloads for:
//! - Firmware header download (`H2C_CL_MAC_FWDL` / `H2C_FUNC_MAC_FWHDR_DL`)
//! - MAC Role Maintenance (`H2C_CL_MAC_MEDIA_RPT` / `H2C_FUNC_MAC_FWROLE_MAINTAIN`)
//! - Address & BSSID CAM update (`H2C_CL_MAC_ADDR_CAM_UPDATE` / `H2C_FUNC_MAC_ADDR_CAM_UPD`)
//! - Block Ack CAM configuration (`H2C_CL_BA_CAM` / `H2C_FUNC_MAC_BA_CAM`)

use crate::rtw89_chip::{TxWdFormat, encode_fwcmd_txdesc_v0, encode_fwcmd_txdesc_v2};
use justdrop_radio_proto::BlockAckConfig;

/// Fixed byte length of the RTL8852CE CH12 FWCMD TX descriptor (`sizeof(rtw89_rxdesc_short)`).
pub const RTW89_FWCMD_TXDESC_V1_SIZE: usize = 16;

/// Fixed byte length of an `rtw89` H2C command header (`H2C_HEADER_LEN`).
pub const RTW89_H2C_HEADER_LEN: usize = 8;

/// `rtw89_core_rx_type`: Wi-Fi 802.11 frame (`0`).
pub const RTW89_RX_TYPE_WIFI: u8 = 0;
/// `rtw89_core_rx_type`: PPDU status report (`1`).
pub const RTW89_RX_TYPE_PPDU_STAT: u8 = 1;
/// `rtw89_core_rx_type`: TX report (`6`).
pub const RTW89_RX_TYPE_TX_REPORT: u8 = 6;
/// `rtw89_core_rx_type`: Chip-to-Host firmware event (`10`).
pub const RTW89_RX_TYPE_C2H: u8 = 10;
/// `rtw89_core_rx_type`: Host-to-Chip command on CH12 (`13`).
pub const RTW89_RX_TYPE_H2C: u8 = 13;
/// `rtw89_core_rx_type`: Firmware download chunk on CH12 (`14`).
pub const RTW89_RX_TYPE_FWDL: u8 = 14;

/// H2C delivery type: standard H2C (`FWCMD_TYPE_H2C = 0`).
pub const FWCMD_TYPE_H2C: u8 = 0;

/// H2C category: MAC firmware commands (`H2C_CAT_MAC = 1`).
pub const H2C_CAT_MAC: u8 = 1;
/// H2C category: Outsource / PHY / Bluetooth Coexistence commands (`H2C_CAT_OUTSRC = 2`).
pub const H2C_CAT_OUTSRC: u8 = 2;

/// H2C class (under `H2C_CAT_OUTSRC`): Bluetooth Coexistence Set (`BTFC_SET = 0x10`).
pub const H2C_CL_BTC_SET: u8 = 0x10;
/// H2C function (under `BTFC_SET`): Driver info update (`SET_DRV_INFO = 0x05`).
pub const H2C_FUNC_BTC_SET_DRV_INFO: u8 = 0x05;

/// `rtw89_btc_cxdrvinfo`: BTC initialization & module/antenna geometry (`CXDRVINFO_INIT = 0`).
pub const CXDRVINFO_INIT: u8 = 0;
/// `rtw89_btc_cxdrvinfo`: Active Wi-Fi role / channel / BW report (`CXDRVINFO_ROLE = 1`).
pub const CXDRVINFO_ROLE: u8 = 1;
/// `rtw89_btc_cxdrvinfo`: RF calibration start/stop notification (`CXDRVINFO_RFK = 4`).
pub const CXDRVINFO_RFK: u8 = 4;
/// `rtw89_btc_cxdrvinfo`: BTC control flags (`manual`, `ignore_bt`, `always_freerun`, `CXDRVINFO_CTRL = 6`).
pub const CXDRVINFO_CTRL: u8 = 6;

/// `btc_wl_link_mode_v0`: No active Wi-Fi link (`BTC_WLINK_V0_NOLINK = 0`).
pub const BTC_WLINK_V0_NOLINK: u8 = 0;
/// `btc_wl_link_mode_v0`: 2.4 GHz station/peer link (`BTC_WLINK_V0_2G_STA = 1`).
pub const BTC_WLINK_V0_2G_STA: u8 = 1;
/// `btc_wl_link_mode_v0`: 5 GHz / 6 GHz link (`BTC_WLINK_V0_5G = 9`).
pub const BTC_WLINK_V0_5G: u8 = 9;

/// `btc_wl_rfk_state`: RFK finished (`BTC_WRFK_STOP = 0`).
pub const BTC_WRFK_STOP: u8 = 0;
/// `btc_wl_rfk_state`: RFK starting (`BTC_WRFK_START = 1`).
pub const BTC_WRFK_START: u8 = 1;

/// `btc_ant_type`: shared WL/BT 2.4 GHz antenna (`BTC_ANT_SHARED = 0`, `coex.h`).
pub const BTC_ANT_SHARED: u8 = 0;
/// `btc_ant_type`: dedicated separate BT antenna (`BTC_ANT_DEDICATED = 1`, `coex.h`).
pub const BTC_ANT_DEDICATED: u8 = 1;

/// Byte size of `struct rtw89_h2c_cxinit` (`2B cxhdr + 12B payload = 14` bytes).
pub const RTW89_H2C_BTC_INIT_LEN: usize = 14;
/// Byte size of `CXDRVINFO_CTRL` (`2B cxhdr + 4B payload = 6` bytes).
pub const RTW89_H2C_BTC_CTRL_LEN: usize = 6;
/// Byte size of `struct rtw89_h2c_cxrole_v101` (`2B cxhdr + 4B hdr + 5*8B roles + 12B tail = 58` bytes).
pub const RTW89_H2C_BTC_ROLE_V101_LEN: usize = 58;
/// Byte size of `CXDRVINFO_RFK` (`2B cxhdr + 4B payload = 6` bytes).
pub const RTW89_H2C_BTC_RFK_LEN: usize = 6;

/// H2C class: Firmware Download (`H2C_CL_MAC_FWDL = 3`).
pub const H2C_CL_MAC_FWDL: u8 = 3;
/// H2C function: Download firmware header (`H2C_FUNC_MAC_FWHDR_DL = 0`).
pub const H2C_FUNC_MAC_FWHDR_DL: u8 = 0;

/// H2C class: Frame Exchange / CMAC Control Table (`H2C_CL_MAC_FR_EXCHG = 5`).
pub const H2C_CL_MAC_FR_EXCHG: u8 = 5;
/// H2C function: Update CMAC control table V0 (`H2C_FUNC_MAC_CCTLINFO_UD = 2`, TX path / power).
pub const H2C_FUNC_MAC_CCTLINFO_UD: u8 = 2;
/// H2C function: Update CMAC control table V1 (`H2C_FUNC_MAC_CCTLINFO_UD_V1 = 10`, RTL8852C default).
pub const H2C_FUNC_MAC_CCTLINFO_UD_V1: u8 = 10;

/// H2C class: Address & BSSID CAM update (`H2C_CL_MAC_ADDR_CAM_UPDATE = 6`).
pub const H2C_CL_MAC_ADDR_CAM_UPDATE: u8 = 6;
/// H2C function: Update Address/BSSID CAM (`H2C_FUNC_MAC_ADDR_CAM_UPD = 0`).
pub const H2C_FUNC_MAC_ADDR_CAM_UPD: u8 = 0;

/// H2C class: Media Status Report (`H2C_CL_MAC_MEDIA_RPT = 8`).
pub const H2C_CL_MAC_MEDIA_RPT: u8 = 8;
/// H2C function: Join/leave station info (`H2C_FUNC_MAC_JOININFO = 0`).
pub const H2C_FUNC_MAC_JOININFO: u8 = 0;
/// H2C function: Firmware role maintain (`H2C_FUNC_MAC_FWROLE_MAINTAIN = 4`).
pub const H2C_FUNC_MAC_FWROLE_MAINTAIN: u8 = 4;

/// H2C class: Firmware offload (`H2C_CL_MAC_FW_OFLD = 9`).
pub const H2C_CL_MAC_FW_OFLD: u8 = 9;
/// H2C function: MACID pause/unpause (`H2C_FUNC_MAC_MACID_PAUSE = 8`).
pub const H2C_FUNC_MAC_MACID_PAUSE: u8 = 8;
/// H2C function: User EDCA parameters (`H2C_FUNC_USR_EDCA = 15`).
pub const H2C_FUNC_USR_EDCA: u8 = 15;

/// H2C class: Block Ack CAM (`H2C_CL_BA_CAM = 12`).
pub const H2C_CL_BA_CAM: u8 = 12;
/// H2C function: Update BA CAM entry (`H2C_FUNC_MAC_BA_CAM = 0`).
pub const H2C_FUNC_MAC_BA_CAM: u8 = 0;

/// Byte size of `struct rtw89_h2c_addr_cam_v0` (15 × `u32` = 60 bytes).
pub const RTW89_H2C_ADDR_CAM_V0_LEN: usize = 60;

/// Byte size of `struct rtw89_h2c_role_maintain` (1 × `u32` = 4 bytes).
pub const RTW89_H2C_ROLE_MAINTAIN_LEN: usize = 4;

/// Byte size of `struct rtw89_h2c_join` (1 × `u32` = 4 bytes).
pub const RTW89_H2C_JOIN_INFO_LEN: usize = 4;

/// Byte size of `H2C_CMC_TBL_LEN` (`CCTLINFO_UD` / `CCTLINFO_UD_V1`, 17 × `u32` = 68 bytes).
pub const RTW89_H2C_CMC_TBL_LEN: usize = 68;

/// Byte size of `struct rtw89_fw_macid_pause_grp` (8 × `u32` = 32 bytes).
pub const RTW89_H2C_MACID_PAUSE_LEN: usize = 32;

/// Byte size of `H2C_EDCA_LEN` (`H2C_FUNC_USR_EDCA`, 2 × `u32` = 8 bytes).
pub const RTW89_H2C_EDCA_LEN: usize = 8;

/// Byte size of `struct rtw89_h2c_ba_cam` (2 × `u32` = 8 bytes).
pub const RTW89_H2C_BA_CAM_LEN: usize = 8;

/// 8-byte `rtw89` H2C command header (`struct fwcmd_hdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89H2cHeader {
    /// Category (`bits [1:0]`, e.g., `H2C_CAT_MAC = 1`).
    pub cat: u8,
    /// Class (`bits [7:2]`).
    pub class: u8,
    /// Function (`bits [15:8]`).
    pub func: u8,
    /// Delivery type (`bits [19:16]`, `FWCMD_TYPE_H2C = 0`).
    pub del_type: u8,
    /// Rolling 8-bit H2C sequence number (`bits [31:24]`).
    pub h2c_seq: u8,
    /// Total H2C length in bytes (`8 + payload.len()`, `bits [13:0]`).
    pub total_len: u16,
    /// Request firmware receive ACK (`BIT(14)`).
    pub rec_ack: bool,
    /// Request firmware execution-done ACK (`BIT(15)`).
    pub done_ack: bool,
}

impl Rtw89H2cHeader {
    /// Encodes this 8-byte H2C header in little-endian wire order.
    pub const fn encode(self) -> [u8; RTW89_H2C_HEADER_LEN] {
        let hdr0: u32 = ((self.cat as u32) & 0x03)
            | (((self.class as u32) & 0x3F) << 2)
            | ((self.func as u32) << 8)
            | (((self.del_type as u32) & 0x0F) << 16)
            | ((self.h2c_seq as u32) << 24);
        let hdr1: u32 = ((self.total_len as u32) & 0x3FFF)
            | ((self.rec_ack as u32) << 14)
            | ((self.done_ack as u32) << 15);
        let b0 = hdr0.to_le_bytes();
        let b1 = hdr1.to_le_bytes();
        [b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3]]
    }

    /// Decodes an 8-byte little-endian H2C header.
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < RTW89_H2C_HEADER_LEN {
            return None;
        }
        let hdr0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let hdr1 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        Some(Self {
            cat: (hdr0 & 0x03) as u8,
            class: ((hdr0 >> 2) & 0x3F) as u8,
            func: ((hdr0 >> 8) & 0xFF) as u8,
            del_type: ((hdr0 >> 16) & 0x0F) as u8,
            h2c_seq: ((hdr0 >> 24) & 0xFF) as u8,
            total_len: (hdr1 & 0x3FFF) as u16,
            rec_ack: ((hdr1 >> 14) & 1) != 0,
            done_ack: ((hdr1 >> 15) & 1) != 0,
        })
    }
}

/// Encodes the 16-byte RTL8852CE CH12 FWCMD TXWD (`rtw89_core_fill_txdesc_fwcmd_v1`).
///
/// Word 0 packs `pkt_size` (`bits [13:0]`) and packet type (`RTW89_RX_TYPE_FWDL = 14` for raw
/// firmware section chunks or `RTW89_RX_TYPE_H2C = 13` for H2C commands in `bits [27:24]`).
pub const fn encode_fwcmd_txdesc_v1(
    pkt_size: u16,
    is_fwdl: bool,
) -> [u8; RTW89_FWCMD_TXDESC_V1_SIZE] {
    let pkt_type = if is_fwdl {
        RTW89_RX_TYPE_FWDL
    } else {
        RTW89_RX_TYPE_H2C
    };
    let dword0: u32 = ((pkt_size as u32) & 0x3FFF) | (((pkt_type as u32) & 0x0F) << 24);
    let b0 = dword0.to_le_bytes();
    [
        b0[0], b0[1], b0[2], b0[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

/// Wraps an H2C payload with the 16-byte CH12 FWCMD TXWD + 8-byte `fwcmd_hdr`.
pub fn build_h2c_packet(
    cat: u8,
    class: u8,
    func: u8,
    h2c_seq: u8,
    rec_ack: bool,
    done_ack: bool,
    payload: &[u8],
) -> Vec<u8> {
    let h2c_total_len = (RTW89_H2C_HEADER_LEN + payload.len()) as u16;
    let txdesc = encode_fwcmd_txdesc_v1(h2c_total_len, false);
    let hdr = Rtw89H2cHeader {
        cat,
        class,
        func,
        del_type: FWCMD_TYPE_H2C,
        h2c_seq,
        total_len: h2c_total_len,
        rec_ack,
        done_ack,
    }
    .encode();

    let mut out = Vec::with_capacity(RTW89_FWCMD_TXDESC_V1_SIZE + h2c_total_len as usize);
    out.extend_from_slice(&txdesc);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out
}

/// Wraps a raw firmware section chunk with the 16-byte CH12 FWCMD TXWD (`RTW89_RX_TYPE_FWDL`).
pub fn build_fwdl_chunk_packet(chunk: &[u8]) -> Vec<u8> {
    let txdesc = encode_fwcmd_txdesc_v1(chunk.len() as u16, true);
    let mut out = Vec::with_capacity(RTW89_FWCMD_TXDESC_V1_SIZE + chunk.len());
    out.extend_from_slice(&txdesc);
    out.extend_from_slice(chunk);
    out
}

/// Builds the CH12 H2C packet uploading the tweaked firmware header (`H2C_FUNC_MAC_FWHDR_DL`).
pub fn build_h2c_fwdl_header_packet(fw_hdr_bytes: &[u8], h2c_seq: u8) -> Vec<u8> {
    build_h2c_packet(
        H2C_CAT_MAC,
        H2C_CL_MAC_FWDL,
        H2C_FUNC_MAC_FWHDR_DL,
        h2c_seq,
        false,
        false,
        fw_hdr_bytes,
    )
}

/// Builds a 4-byte `rtw89_h2c_role_maintain` payload (`H2C_FUNC_MAC_FWROLE_MAINTAIN`)
/// registering a MACID / port role with the WCPU firmware.
pub fn build_h2c_role_maintain_payload(
    mac_id: u8,
    self_role: u8,
    upd_mode: u8,
    wifi_role: u8,
    band: u8,
    port: u8,
) -> [u8; RTW89_H2C_ROLE_MAINTAIN_LEN] {
    let w0: u32 = (mac_id as u32)
        | (((self_role as u32) & 0x03) << 8)
        | (((upd_mode as u32) & 0x07) << 10)
        | (((wifi_role as u32) & 0x0F) << 13)
        | (((band as u32) & 0x03) << 17)
        | (((port as u32) & 0x07) << 19);
    w0.to_le_bytes()
}

/// Computes the 8-bit `rtw89` Address CAM MAC hash used in `ADDR_CAM_W2_SMA_HASH` / `TMA_HASH`.
pub fn addr_cam_mac_hash(mac: [u8; 6]) -> u8 {
    let mut hash = 0u8;
    for b in mac {
        hash ^= b;
    }
    hash
}

/// Builds a 60-byte `rtw89_h2c_addr_cam_v0` payload (`H2C_FUNC_MAC_ADDR_CAM_UPD`)
/// programming station MAC (`sma`) and AWDL BSSID (`bssid`) into hardware Address & BSSID CAM.
pub fn build_h2c_addr_cam_v0_payload(
    station_mac: [u8; 6],
    bssid: [u8; 6],
    mac_id: u8,
    port: u8,
    valid: bool,
) -> [u8; RTW89_H2C_ADDR_CAM_V0_LEN] {
    build_h2c_addr_cam_v0_entry_payload(station_mac, bssid, bssid, 0, mac_id, port, true, valid)
}

/// Builds a 60-byte `rtw89_h2c_addr_cam_v0` payload for an arbitrary Address CAM slot `addr_cam_idx`
/// (`station_mac` = our SMA, `target_mac` = peer MAC or AWDL BSSID, `bssid` = AWDL BSSID).
///
/// Matches upstream `rtw89_cam_fill_addr_cam_info` & `rtw89_cam_fill_bssid_cam_info` (`cam.c:785-920`)
/// with `net_type = 1` (`RTW89_NET_TYPE_AD_HOC` for peer-to-peer AWDL hardware ACK on A1 match)
/// and `hit_rule = 0` (`A1_MATCH`).
#[allow(clippy::too_many_arguments)]
pub fn build_h2c_addr_cam_v0_entry_payload(
    station_mac: [u8; 6],
    target_mac: [u8; 6],
    bssid: [u8; 6],
    addr_cam_idx: u8,
    mac_id: u8,
    port: u8,
    update_bssid_cam: bool,
    valid: bool,
) -> [u8; RTW89_H2C_ADDR_CAM_V0_LEN] {
    let mut words = [0u32; 15];

    // w0: addr_cam_update = BIT(0), bssid_cam_update = BIT(1)
    words[0] = 0x0000_0001 | if update_bssid_cam { 0x0000_0002 } else { 0 };
    // w1: addr_cam idx[7:0], offset=0[15:8], len=40 (0x28)[23:16]
    words[1] = (addr_cam_idx as u32) | (40u32 << 16);
    // w2: valid[0], net_type=1 (AD_HOC/AWDL)[2:1], hit_rule=0 (A1)[6:5], sma_hash[23:16], tma_hash[31:24]
    let sma_hash = addr_cam_mac_hash(station_mac) as u32;
    let tma_hash = addr_cam_mac_hash(target_mac) as u32;
    words[2] = (valid as u32)
        | (1u32 << 1) // net_type = AD_HOC (enables 16 us HW ACK on unicast A1 match)
        | (sma_hash << 16)
        | (tma_hash << 24);
    // w3: bssid_cam_idx = 0
    words[3] = 0;
    // w4: SMA[0..4]
    words[4] = u32::from_le_bytes([
        station_mac[0],
        station_mac[1],
        station_mac[2],
        station_mac[3],
    ]);
    // w5: SMA[4..6] | TMA[0..2]
    words[5] = (station_mac[4] as u32)
        | ((station_mac[5] as u32) << 8)
        | ((target_mac[0] as u32) << 16)
        | ((target_mac[1] as u32) << 24);
    // w6: TMA[2..6]
    words[6] = u32::from_le_bytes([target_mac[2], target_mac[3], target_mac[4], target_mac[5]]);
    // w8: macid[7:0], port_int[10:8], tsf_sync[13:11]
    words[8] = (mac_id as u32) | (((port as u32) & 0x07) << 8) | (((port as u32) & 0x07) << 11);
    if update_bssid_cam {
        // w12: bssid_cam idx=0, offset=0, len=8
        words[12] = 8u32 << 16;
        // w13: bssid_valid[0], bssid_mask=0x3F[7:2], bssid[0..2]
        words[13] =
            (valid as u32) | (0x3Fu32 << 2) | ((bssid[0] as u32) << 16) | ((bssid[1] as u32) << 24);
        // w14: bssid[2..6]
        words[14] = u32::from_le_bytes([bssid[2], bssid[3], bssid[4], bssid[5]]);
    }

    let mut out = [0u8; RTW89_H2C_ADDR_CAM_V0_LEN];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Builds a 4-byte `rtw89_h2c_join` payload (`H2C_CL_MAC_MEDIA_RPT` / `H2C_FUNC_MAC_JOININFO`).
///
/// Matches `rtw89_fw_h2c_join_info` (`fw.c:5440-5485`):
/// `mac_id[7:0]`, `op (dis_conn)[8]`, `band[9]`, `wmm[11:10]`, `port[23:21]`,
/// `net_type[25:24]`, `wifi_role[29:26]`, `self_role[31:30]`.
#[allow(clippy::too_many_arguments)]
pub fn build_h2c_join_info_payload(
    mac_id: u8,
    dis_conn: bool,
    band: u8,
    wmm: u8,
    port: u8,
    net_type: u8,
    wifi_role: u8,
    self_role: u8,
) -> [u8; RTW89_H2C_JOIN_INFO_LEN] {
    let w0: u32 = (mac_id as u32)
        | ((dis_conn as u32) << 8)
        | (((band as u32) & 0x01) << 9)
        | (((wmm as u32) & 0x03) << 10)
        | (((port as u32) & 0x07) << 21)
        | (((net_type as u32) & 0x03) << 24)
        | (((wifi_role as u32) & 0x0F) << 26)
        | (((self_role as u32) & 0x03) << 30);
    w0.to_le_bytes()
}

/// Builds a 32-byte `rtw89_fw_macid_pause_grp` payload (`H2C_CL_MAC_FW_OFLD` / `H2C_FUNC_MAC_MACID_PAUSE`)
/// pausing or unpausing `mac_id`.
pub fn build_h2c_macid_pause_payload(mac_id: u8, pause: bool) -> [u8; RTW89_H2C_MACID_PAUSE_LEN] {
    let grp = ((mac_id >> 5) & 0x03) as usize;
    let bit = 1u32 << (mac_id & 0x1F);
    let mut words = [0u32; 8];
    if pause {
        words[grp] = bit;
    }
    words[4 + grp] = bit;
    let mut out = [0u8; RTW89_H2C_MACID_PAUSE_LEN];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Builds a 68-byte `H2C_CMC_TBL_LEN` CMAC control table update payload (`H2C_CL_MAC_FR_EXCHG` /
/// `H2C_FUNC_MAC_CCTLINFO_UD` or `H2C_FUNC_MAC_CCTLINFO_UD_V1`) configuring `ntx_path_en`,
/// `path_map_a/b`, `data_rate`, `disdatafb`, `rts_rty_lowest_rate`, and `multi_port_id`.
///
/// Exact word/mask layout from upstream `rtw89/fw.h:734-1230` (`SET_CMC_TBL_*`):
/// - `w[0]`: `mac_id[6:0]`, `operation=1[7]`
/// - `w[1]` / mask `w[9]`: `data_rate[8:0]`, `disrtsfb[25]`, `disdatafb[26]`
/// - `w[2]` / mask `w[10]`: `data_rty_lowest_rate[8:0]`, `rts_rty_lowest_rate[24:16]`
/// - `w[5]` / mask `w[13]`: `multi_port_id[2:0]`? (per `fw.h`: `ntx_path_en` is `w[6][19:16]`,
///   `path_map_a` `w[6][21:20]`, `path_map_b` `w[6][23:22]`, `path_map_c` `w[6][25:24]`,
///   `path_map_d` `w[6][27:26]`, `antsel_a..d` `w[6][31:28]`).
pub fn build_h2c_cctlinfo_ud_payload(
    mac_id: u8,
    ntx_path_en: u8,
    path_map_a: u8,
    path_map_b: u8,
    data_rate: u16,
    lowest_rate: u16,
    dis_data_fb: bool,
) -> [u8; RTW89_H2C_CMC_TBL_LEN] {
    let mut w = [0u32; 17];
    // w[0]: mac_id[6:0] | operation=1 (BIT(7))
    w[0] = ((mac_id as u32) & 0x7F) | (1 << 7);

    // w[1] & mask w[9]: data_rate[8:0], disrtsfb[25]=1, disdatafb[26]
    w[1] |= (data_rate as u32) & 0x01FF;
    w[9] |= 0x01FF;
    w[1] |= (1 << 25) | ((dis_data_fb as u32) << 26);
    w[9] |= (1 << 25) | (1 << 26);

    // w[2] & mask w[10]: data_rty_lowest_rate[8:0]
    w[2] |= (lowest_rate as u32) & 0x01FF;
    w[10] |= 0x01FF;

    // w[3] & mask w[11]: max_agg_num_sel[7] = 0 (honor per-frame TXWD `ampdu_num`).
    w[11] |= 1 << 7;

    // w[4] & mask w[12]: max_agg_num[7:0] = 63 (up to 64 MPDUs/A-MPDU), ba_bmap[9:8] = 0 (64-bit BA).
    w[4] |= 63u32;
    w[12] |= 0x03FF;

    // w[6] & mask w[14]: ntx_path_en[19:16], path_map_a[21:20], path_map_b[23:22],
    //                    path_map_c[25:24], path_map_d[27:26], antsel_a..d[31:28] = 0
    w[6] |= (((ntx_path_en as u32) & 0x0F) << 16)
        | (((path_map_a as u32) & 0x03) << 20)
        | (((path_map_b as u32) & 0x03) << 22);
    w[14] |= 0xFFFF_0000;

    let mut out = [0u8; RTW89_H2C_CMC_TBL_LEN];
    for (i, word) in w.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Builds an 8-byte `H2C_FUNC_USR_EDCA` payload (`H2C_CL_MAC_FW_OFLD` / `H2C_FUNC_USR_EDCA`)
/// configuring WMM EDCA timing for `ac` (`0`=BE, `1`=BK, `2`=VI, `3`=VO).
pub fn build_h2c_edca_payload(
    band: u8,
    wmm: u8,
    ac: u8,
    aifs: u8,
    ecw_min: u8,
    ecw_max: u8,
    txop_limit: u16,
) -> [u8; RTW89_H2C_EDCA_LEN] {
    let w0: u32 =
        (((band as u32) & 0x01) << 3) | (((wmm as u32) & 0x01) << 4) | (((ac as u32) & 0x03) << 5);
    let w1: u32 = (aifs as u32)
        | (((ecw_min as u32) & 0x0F) << 8)
        | (((ecw_max as u32) & 0x0F) << 12)
        | (((txop_limit as u32) & 0x07FF) << 16);
    let mut out = [0u8; RTW89_H2C_EDCA_LEN];
    out[0..4].copy_from_slice(&w0.to_le_bytes());
    out[4..8].copy_from_slice(&w1.to_le_bytes());
    out
}

/// Wraps an H2C payload with the chip-appropriate CH12 FWCMD TXWD (`V0` 24B, `V1` 16B, or
/// `V2` 24B) + 8-byte `fwcmd_hdr`.
#[allow(clippy::too_many_arguments)]
pub fn build_h2c_packet_for_fmt(
    fmt: TxWdFormat,
    cat: u8,
    class: u8,
    func: u8,
    h2c_seq: u8,
    rec_ack: bool,
    done_ack: bool,
    payload: &[u8],
) -> Vec<u8> {
    let h2c_total_len = (RTW89_H2C_HEADER_LEN + payload.len()) as u16;
    let hdr = Rtw89H2cHeader {
        cat,
        class,
        func,
        del_type: FWCMD_TYPE_H2C,
        h2c_seq,
        total_len: h2c_total_len,
        rec_ack,
        done_ack,
    }
    .encode();

    let mut out = Vec::with_capacity(24 + h2c_total_len as usize);
    match fmt {
        TxWdFormat::V0 => out.extend_from_slice(&encode_fwcmd_txdesc_v0(h2c_total_len, false)),
        TxWdFormat::V1 => out.extend_from_slice(&encode_fwcmd_txdesc_v1(h2c_total_len, false)),
        TxWdFormat::V2 => out.extend_from_slice(&encode_fwcmd_txdesc_v2(h2c_total_len, false)),
    }
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out
}

/// Wraps a raw firmware section chunk with the chip-appropriate CH12 FWCMD TXWD.
pub fn build_fwdl_chunk_packet_for_fmt(fmt: TxWdFormat, chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + chunk.len());
    match fmt {
        TxWdFormat::V0 => out.extend_from_slice(&encode_fwcmd_txdesc_v0(chunk.len() as u16, true)),
        TxWdFormat::V1 => out.extend_from_slice(&encode_fwcmd_txdesc_v1(chunk.len() as u16, true)),
        TxWdFormat::V2 => out.extend_from_slice(&encode_fwcmd_txdesc_v2(chunk.len() as u16, true)),
    }
    out.extend_from_slice(chunk);
    out
}

/// Builds the CH12 H2C packet uploading the tweaked firmware header for `fmt`.
pub fn build_h2c_fwdl_header_packet_for_fmt(
    fmt: TxWdFormat,
    fw_hdr_bytes: &[u8],
    h2c_seq: u8,
) -> Vec<u8> {
    build_h2c_packet_for_fmt(
        fmt,
        H2C_CAT_MAC,
        H2C_CL_MAC_FWDL,
        H2C_FUNC_MAC_FWHDR_DL,
        h2c_seq,
        false,
        false,
        fw_hdr_bytes,
    )
}

/// Builds the 14-byte `CXDRVINFO_INIT` (`struct rtw89_h2c_cxinit`) BTC H2C payload
/// (`fw.c:rtw89_fw_h2c_cxdrv_init`).
pub fn build_h2c_btc_init_payload(
    rfe_type: u8,
    chip_cv: u8,
    shared_ant: bool,
    wl_init_ok: bool,
) -> [u8; RTW89_H2C_BTC_INIT_LEN] {
    // Upstream `coex.h`: `BTC_ANT_SHARED = 0`, `BTC_ANT_DEDICATED = 1`.
    let ant_type = if shared_ant {
        BTC_ANT_SHARED
    } else {
        BTC_ANT_DEDICATED
    };
    let ant_num = if shared_ant { 2u8 } else { 3u8 };
    let ant_iso = if shared_ant { 10u8 } else { 30u8 };
    // ant_info: single_pos[0]=0, diversity[1]=0, btg_pos[3:2]=1 (S1), stream_cnt[7:4]=2 (2SS)
    let ant_info = (1u8 << 2) | (2u8 << 4);
    // info: wl_only[0]=0, wl_init_ok[1], dbcc_en[2]=0, cx_other[3]=0, bt_only[4]=0
    let info = (wl_init_ok as u8) << 1;

    [
        CXDRVINFO_INIT,
        (RTW89_H2C_BTC_INIT_LEN - 2) as u8,
        ant_type,
        ant_num,
        ant_iso,
        ant_info,
        rfe_type,
        chip_cv,
        0, // mod_info
        0, // mod_adie_kt
        0, // wl_gch
        info,
        0, // rsvd
        0, // rsvd1
    ]
}

/// Builds the 6-byte `CXDRVINFO_CTRL` BTC H2C payload (`fw.c:rtw89_fw_h2c_cxdrv_ctrl`).
pub fn build_h2c_btc_ctrl_payload(
    manual: bool,
    ignore_bt: bool,
    always_freerun: bool,
) -> [u8; RTW89_H2C_BTC_CTRL_LEN] {
    let w0: u32 = (manual as u32) | ((ignore_bt as u32) << 1) | ((always_freerun as u32) << 2);
    let b = w0.to_le_bytes();
    [
        CXDRVINFO_CTRL,
        (RTW89_H2C_BTC_CTRL_LEN - 2) as u8,
        b[0],
        b[1],
        b[2],
        b[3],
    ]
}

/// Builds the 58-byte `CXDRVINFO_ROLE` (`struct rtw89_h2c_cxrole_v101`) BTC H2C payload
/// (`fw.c:rtw89_fw_h2c_cxdrv_role_v101`), notifying firmware of active Wi-Fi role, band, channel,
/// and bandwidth so 2.4 GHz Bluetooth audio/HID stays smooth during 5 GHz AWDL bursts.
///
/// Pass `connected = false` on teardown to notify firmware of `BTC_WLINK_V0_NOLINK`.
pub fn build_h2c_btc_role_v101_payload(
    connected: bool,
    channel: u16,
    bw_code: u8,
    wifi_role: u8,
) -> [u8; RTW89_H2C_BTC_ROLE_V101_LEN] {
    let mut out = [0u8; RTW89_H2C_BTC_ROLE_V101_LEN];
    out[0] = CXDRVINFO_ROLE;
    out[1] = (RTW89_H2C_BTC_ROLE_V101_LEN - 2) as u8;

    let rf_band: u8 = if channel <= 14 { 0 } else { 1 }; // RTW89_BAND_2G=0, RTW89_BAND_5G=1
    if connected {
        out[2] = 1; // connect_cnt
        out[3] = if rf_band == 0 {
            BTC_WLINK_V0_2G_STA
        } else {
            BTC_WLINK_V0_5G
        };
        let role_map: u16 = 1u16.wrapping_shl(u32::from(wifi_role & 0x0F));
        out[4..6].copy_from_slice(&role_map.to_le_bytes());

        // Port 0 active role (`struct rtw89_btc_wl_active_role_v101`, bytes 6..14):
        // map_role_status: connected[0] | pid[3:1]=0 | phy[4]=0 | noa[5]=0 | rf_band[7:6]
        out[6] = 1u8 | ((rf_band & 0x03) << 6);
        // map_clips_bw: client_ps[0]=0 | bw[7:1]
        out[7] = (bw_code & 0x7F) << 1;
        out[8] = wifi_role;
        out[9] = channel as u8;
    } else {
        out[2] = 0; // connect_cnt
        out[3] = BTC_WLINK_V0_NOLINK;
    }
    out
}

/// Builds the 6-byte `CXDRVINFO_RFK` BTC H2C payload (`fw.c:rtw89_fw_h2c_cxdrv_rfk`).
pub fn build_h2c_btc_rfk_payload(
    state: u8,
    path_map: u8,
    phy_map: u8,
    band: u8,
    rfk_type: u8,
) -> [u8; RTW89_H2C_BTC_RFK_LEN] {
    let w0: u32 = (u32::from(state) & 0x03)
        | ((u32::from(path_map) & 0x0F) << 2)
        | ((u32::from(phy_map) & 0x03) << 6)
        | ((u32::from(band) & 0x03) << 8)
        | (u32::from(rfk_type) << 10);
    let b = w0.to_le_bytes();
    [
        CXDRVINFO_RFK,
        (RTW89_H2C_BTC_RFK_LEN - 2) as u8,
        b[0],
        b[1],
        b[2],
        b[3],
    ]
}

/// Builds an 8-byte `rtw89_h2c_ba_cam` payload (`H2C_FUNC_MAC_BA_CAM`) using the
/// RTL8852C `RTW89_BACAM_V0_EXT` layout.
pub fn build_h2c_ba_cam_payload(
    config: &BlockAckConfig,
    mac_id: u8,
    entry_idx: u8,
    band: u8,
) -> [u8; RTW89_H2C_BA_CAM_LEN] {
    let mut w0: u32 = ((mac_id as u32) & 0xFF) << 8;
    let mut w1: u32 = (((entry_idx as u32) & 0x0F) << 28) | (((band as u32) & 0x01) << 9);

    if config.enabled {
        let bmap_size: u32 = if config.window_size > 64 { 4 } else { 0 };
        w0 |= 1u32 // VALID
            | (1u32 << 1) // INIT_REQ
            | (((config.tid as u32) & 0x0F) << 4)
            | ((bmap_size & 0x0F) << 16)
            | (((config.start_seq as u32) & 0x0FFF) << 20);
        w1 |= 1u32 << 8; // STD_EN
    }

    let mut out = [0u8; RTW89_H2C_BA_CAM_LEN];
    out[0..4].copy_from_slice(&w0.to_le_bytes());
    out[4..8].copy_from_slice(&w1.to_le_bytes());
    out
}
