//! Integration tests for `justdrop-radio-pcie` covering ABI parity, PCIe catalog matching,
//! real upstream `linux-firmware` SHA-256 & MFW container parsing, RTL8852CE PCIe V1 register
//! layout, CH12 FWDL & H2C framing, BB/RF AWDL channel tuning, TXBD/RXBD + TXWD/RXD framing,
//! C2H filtering, VHT80 2SS adaptive rate ladder, auto peer MACID, bidirectional ADDBA/A-MPDU,
//! batched single-doorbell TX, tight AWDL RX filtering, hardware DMA kill-switch on stop/drop,
//! and full `PcieRadioDaemon` <-> `IpcRadioClient` loopback.

use justdrop_radio_pcie::rtw89_chip::{
    B_AX_RX_TRUNC_MODE_V0, B_AX_RXHCI_EN_V0, B_AX_STOP_PCIEIO_V0, B_AX_TX_TRUNC_MODE_V0,
    B_AX_TXBD_CLR1_ALL_V0, B_AX_TXHCI_EN_V0, B_BE_DLFW_PATH_RDY, B_BE_H2C_PATH_RDY,
    B_BE_HCI_AXIDMA_INT_EN0, B_BE_RXDMA_EN, B_BE_RXQ_RXBD_MODE_MASK, B_BE_STOP_AXI_MST,
    B_BE_TX_STOP1_MASK, B_BE_TXDMA_EN, B_BE_WCPU_FWDL_STATUS_MASK, B_BE_WCPU_FWDL_STATUS_SHIFT,
    B_BE_WLANCPU_FWDL_EN, BE_FWDL_STATUS_INIT_RDY, BE_RX_FLTR_CTRL_NONE, BE_RX_FLTR_DATA_ONLY,
    BE_RX_FLTR_FRAME_TO_HOST, BE_RX_FLTR_MGNT_ACTION_ONLY, R_AX_HCI_FC_CTRL_V0,
    R_AX_HCI_FUNC_EN_V0, R_AX_PUB_PAGE_CTRL1_V0, R_AX_PUB_PAGE_CTRL2_V0, R_BE_WMAC_RFMOD,
};
use justdrop_radio_pcie::rtw89_pci::regs;
use justdrop_radio_pcie::rtw8852c_regs as r;
use justdrop_radio_pcie::{
    BTC_ANT_DEDICATED, BTC_ANT_SHARED, BTC_WLINK_V0_2G_STA, BTC_WLINK_V0_5G, BTC_WLINK_V0_NOLINK,
    BTC_WRFK_START, BTC_WRFK_STOP, BTC_WSCB_5GHICH, BTC_WSCB_ACTIVE, BTC_WSCB_ON, BTC_WSCB_WL_OFF,
    CXDRVINFO_CTRL, CXDRVINFO_INIT, CXDRVINFO_RFK, CXDRVINFO_ROLE, ChipSupportTier,
    DEFAULT_TX_WP_STALE_TIMEOUT, DMA_SLOT_BYTES, EXPERIMENTAL_RADIO_ENV, FirmwareSpec,
    GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR, H2C_CAT_MAC, H2C_CAT_OUTSRC, H2C_CL_BA_CAM,
    H2C_CL_BTC_SET, H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_CL_MAC_FR_EXCHG, H2C_CL_MAC_FW_OFLD,
    H2C_CL_MAC_FWDL, H2C_CL_MAC_MEDIA_RPT, H2C_FUNC_BTC_SET_DRV_INFO, H2C_FUNC_MAC_ADDR_CAM_UPD,
    H2C_FUNC_MAC_BA_CAM, H2C_FUNC_MAC_CCTLINFO_UD, H2C_FUNC_MAC_CCTLINFO_UD_V1,
    H2C_FUNC_MAC_FWHDR_DL, H2C_FUNC_MAC_FWROLE_MAINTAIN, H2C_FUNC_MAC_JOININFO,
    H2C_FUNC_MAC_MACID_PAUSE, H2C_FUNC_USR_EDCA, IOCTL_REGPROXY_ALLOC_DMA,
    IOCTL_REGPROXY_BATCH_REG, IOCTL_REGPROXY_FREE_DMA, IOCTL_REGPROXY_GET_DEVICE_INFO,
    IOCTL_REGPROXY_READ_DMA, IOCTL_REGPROXY_READ_REG, IOCTL_REGPROXY_RESET_DMA,
    IOCTL_REGPROXY_WAIT_IRQ, IOCTL_REGPROXY_WRITE_DMA, IOCTL_REGPROXY_WRITE_REG, MacGen,
    MockRegProxyTransport, MockTxWdFrame, PROFILE_RTL8852BE, PROFILE_RTL8852CE, PROFILE_RTL8922AE,
    PcieChipset, PcieFirmwareStore, PcieRadioAdapter, PcieRadioDaemon, PcieRadioDriver,
    PcieRadioError, PcieRateMode, REALTEK_FIRMWARE_LICENSE_FILE, REALTEK_PCI_VENDOR_ID,
    REGPROXY_ABI_VERSION, REGPROXY_FLAG_BATCH_IOCTL, REGPROXY_IRQ_SIGNALED, REGPROXY_IRQ_TIMEOUT,
    RPQ_RING_LEN, RTL8852BE_PCI_DEVICE_ID, RTL8852CE_PCI_DEVICE_ID, RTL8922AE_PCI_DEVICE_ID,
    RTW89_8852B_FW_PATH, RTW89_8852B_FW_SHA256, RTW89_8852C_FW_PATH, RTW89_8852C_FW_SHA256,
    RTW89_8922A_FW_PATH, RTW89_8922A_FW_SHA256, RTW89_FWCMD_TXDESC_V0_SIZE, RTW89_H2C_HEADER_LEN,
    RTW89_PCI_RXBD_SIZE, RTW89_PCI_TXADDR_INFO_V0_SIZE, RTW89_PCI_TXBD_SIZE, RTW89_RX_DESC_SIZE,
    RTW89_RX_TYPE_C2H, RTW89_RX_TYPE_FWDL, RTW89_RX_TYPE_H2C, RTW89_RX_TYPE_PPDU_STAT,
    RTW89_TX_DESC_SIZE, RTW89_TXWD_V0_FULL_SIZE, RTW89_TXWD_V2_FULL_SIZE, RX_RING_LEN,
    RegProxyBatchOp, RegProxyDeviceInfo, RegProxyDmaAllocReq, RegProxyDmaAllocResp,
    RegProxyDmaFreeReq, RegProxyDmaIoHeader, RegProxyRegAccess, RegProxyTransport,
    RegProxyWaitIrqReq, RegProxyWaitIrqResp, Rtw89ChDma, Rtw89H2cHeader, Rtw89Mmio, Rtw89PciRxBd,
    Rtw89PciTxBd, Rtw89PcieDriver, Rtw89RxDesc, Rtw89TxDesc, RxDescFormat, TX_BE_INFLIGHT_CAP,
    TX_BE_RING_LEN, TX_FW_RING_LEN, TX_MGMT_RING_LEN, TxWdFormat, VerifiedPcieFirmware,
    ax_to_be_hw_rate, be_to_ax_hw_rate, build_h2c_btc_init_payload, build_synthetic_mfw_image,
    chip_profile, compute_8852c_channel_config, compute_sha256_hex, encode_txwd_v0,
    inject_mock_raw_rx_packet, inject_mock_rpq_release, inject_mock_rx_frame, lookup_pcie_device,
    parse_efuse_for_profile, parse_firmware_image, parse_pci_ven_dev_from_path,
    read_efuse_for_chip, read_efuse_mac_mmio_be, read_mock_ch12_slot, read_mock_tx_wd_frame,
    rtw89_decode_rate, rtw89_encode_rate, validate_relative_firmware_path,
};
use justdrop_radio_proto::rtw89_desc::{
    RTW89_PCI_RXBD_INFO_SIZE, RTW89_PCI_TXADDR_INFO_V1_SIZE, RTW89_PCI_TXWP_INFO_SIZE,
    RTW89_TXWD_V1_FULL_SIZE, Rtw89PciRppFmt, Rtw89PciRxbdInfo, Rtw89PhyStsHdr, Rtw89TxWdV1,
};
use justdrop_radio_proto::{
    AWDL_BSSID, BackendKind, Band, BlockAckConfig, BlockAckDirection, ChannelBandwidth,
    DEFAULT_MAX_TX_QUEUED_BYTES, FrameFlags, FrameMeta, InMemoryControlChannel, IpcRadioClient,
    IpcRadioServer, RadioBackend, RadioError, build_dot11_frame, create_default_duplex_rings,
};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tempfile::TempDir;

type Mock = Arc<MockRegProxyTransport>;
type MockDriver = Rtw89PcieDriver<Mock>;

const PEER_A: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
const PEER_B: [u8; 6] = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
const QSEL_BE: u8 = 0x00;
const QSEL_MGMT: u8 = 0x12;

fn open_init_driver(bar_len: usize, secs: &[(u32, u8, &[u8])]) -> (Mock, MockDriver) {
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        bar_len,
    ));
    let mut drv = Rtw89PcieDriver::open(Arc::clone(&mock)).unwrap();
    let mfw = build_synthetic_mfw_image((0, 27, 122, 0), secs);
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();
    (mock, drv)
}

fn open_started_driver() -> (Mock, MockDriver) {
    let (mock, mut drv) = open_init_driver(0x10_0000, &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    drv.start().unwrap();
    (mock, drv)
}

fn test_meta(ts: u64, rate: u16, flags: FrameFlags, len: usize) -> FrameMeta {
    FrameMeta {
        timestamp_us: ts,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -38,
        rate_mbps: rate,
        flags,
        payload_len: len as u32,
        crc32: 0,
    }
}

fn ht_meta(ts: u64, len: usize) -> FrameMeta {
    let f = FrameFlags::HT | FrameFlags::SHORT_GI | FrameFlags::INJECT_NO_ACK;
    test_meta(ts, 56, f, len)
}

fn act_meta(ts: u64, len: usize) -> FrameMeta {
    test_meta(
        ts,
        24,
        FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
        len,
    )
}

fn df(da: [u8; 6], sa: [u8; 6], body: &[u8]) -> Vec<u8> {
    build_dot11_frame(0x0008, da, sa, AWDL_BSSID, body)
}

fn mf(da: [u8; 6], sa: [u8; 6], body: &[u8]) -> Vec<u8> {
    build_dot11_frame(0x00D0, da, sa, AWDL_BSSID, body)
}

fn rpp_entry(mac_id: u8, qsel: u8, seq: u16, tx_status: u8) -> Rtw89PciRppFmt {
    Rtw89PciRppFmt {
        mac_id,
        qsel,
        tx_status,
        seq,
        polluted: false,
    }
}

fn rpp_ok(mac_id: u8, qsel: u8, seq: u16) -> Rtw89PciRppFmt {
    rpp_entry(mac_id, qsel, seq, Rtw89PciRppFmt::TX_STATUS_DONE)
}

fn rpp_fail(mac_id: u8, qsel: u8, seq: u16) -> Rtw89PciRppFmt {
    rpp_entry(mac_id, qsel, seq, Rtw89PciRppFmt::TX_STATUS_RETRY_LIMIT)
}

fn rx_in(mock: &Mock, meta: FrameMeta, frame: &[u8]) {
    inject_mock_rx_frame(mock, &meta, frame, true).unwrap();
}

fn rx_in_hw_rate(mock: &Mock, meta: FrameMeta, hw_rate: u16, frame: &[u8]) {
    let mut pkt = Rtw89PcieDriver::<Mock>::build_rx_packet(&meta, frame, true);
    let mut dw1 = u32::from_le_bytes(pkt[8..12].try_into().unwrap());
    dw1 = (dw1 & !(0x01FF << 16)) | ((u32::from(hw_rate) & 0x01FF) << 16);
    pkt[8..12].copy_from_slice(&dw1.to_le_bytes());
    inject_mock_raw_rx_packet(mock, &pkt, meta.timestamp_us).unwrap();
}

fn rpq_in(mock: &Mock, entries: &[Rtw89PciRppFmt], ts: u64) {
    inject_mock_rpq_release(mock, entries, ts).unwrap();
}

fn wd_be(mock: &Mock, slot: u16) -> MockTxWdFrame {
    read_mock_tx_wd_frame(mock, false, slot).unwrap()
}

fn wd_mg(mock: &Mock, slot: u16) -> MockTxWdFrame {
    read_mock_tx_wd_frame(mock, true, slot).unwrap()
}

fn assert_ch12_h2c_cat_slot(mock: &Mock, slot: u16, cat: u8, class: u8, func: u8) -> Vec<u8> {
    let info = mock.device_info().unwrap();
    let cs = lookup_pcie_device(info.vendor_id, info.device_id)
        .unwrap()
        .chipset;
    let fwcmd_sz = chip_profile(cs).fwcmd_desc_size;
    let (_bd, pkt) = read_mock_ch12_slot(mock, slot).unwrap();
    let h2c = Rtw89H2cHeader::decode(&pkt[fwcmd_sz..]).unwrap();
    assert_eq!((h2c.cat, h2c.class, h2c.func), (cat, class, func));
    pkt[fwcmd_sz + RTW89_H2C_HEADER_LEN..].to_vec()
}

fn assert_ch12_h2c_slot(mock: &Mock, slot: u16, class: u8, func: u8) -> Vec<u8> {
    assert_ch12_h2c_cat_slot(mock, slot, H2C_CAT_MAC, class, func)
}

fn assert_ch12_fwdl_slot(mock: &Mock, slot: u16, expected_len: u32) {
    let (_bd, pkt) = read_mock_ch12_slot(mock, slot).unwrap();
    let w0 = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    assert_eq!(
        (((w0 >> 24) & 0x0F) as u8, w0 & 0x3FFF),
        (RTW89_RX_TYPE_FWDL, expected_len)
    );
}

fn addba_req(da: [u8; 6], sa: [u8; 6], tok: u8, tid: u8, win: u16, ssn: u16) -> Vec<u8> {
    let p = 0x0003u16 | ((u16::from(tid) & 0x0F) << 2) | ((win & 0x03FF) << 6);
    let mut b = vec![3, 0, tok];
    b.extend_from_slice(&p.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&((ssn & 0x0FFF) << 4).to_le_bytes());
    mf(da, sa, &b)
}

fn addba_resp_param(da: [u8; 6], sa: [u8; 6], tok: u8, st: u16, param: u16) -> Vec<u8> {
    let mut b = vec![3, 1, tok];
    b.extend_from_slice(&st.to_le_bytes());
    b.extend_from_slice(&param.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    mf(da, sa, &b)
}

fn addba_resp(da: [u8; 6], sa: [u8; 6], tok: u8, st: u16, tid: u8, win: u16) -> Vec<u8> {
    let p = 0x0003u16 | ((u16::from(tid) & 0x0F) << 2) | ((win & 0x03FF) << 6);
    addba_resp_param(da, sa, tok, st, p)
}

fn delba(da: [u8; 6], sa: [u8; 6], init: bool, tid: u8) -> Vec<u8> {
    let p = (u16::from(init) << 11) | ((u16::from(tid) & 0x0F) << 12);
    let mut b = vec![3, 2];
    b.extend_from_slice(&p.to_le_bytes());
    b.extend_from_slice(&37u16.to_le_bytes());
    mf(da, sa, &b)
}

#[test]
fn abi_contract_matches_driver_regproxy_and_rtl8852ce_v1_exact_values() {
    let guid = "{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}";
    assert_eq!(GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR, guid);
    assert_eq!(
        (REGPROXY_ABI_VERSION, REGPROXY_FLAG_BATCH_IOCTL),
        (1, 1 << 5)
    );

    for (actual, expected) in [
        (IOCTL_REGPROXY_GET_DEVICE_INFO, 0x8000_E000),
        (IOCTL_REGPROXY_READ_REG, 0x8000_E004),
        (IOCTL_REGPROXY_WRITE_REG, 0x8000_E008),
        (IOCTL_REGPROXY_ALLOC_DMA, 0x8000_E00C),
        (IOCTL_REGPROXY_FREE_DMA, 0x8000_E010),
        (IOCTL_REGPROXY_READ_DMA, 0x8000_E014),
        (IOCTL_REGPROXY_WRITE_DMA, 0x8000_E018),
        (IOCTL_REGPROXY_RESET_DMA, 0x8000_E01C),
        (IOCTL_REGPROXY_WAIT_IRQ, 0x8000_E020),
        (IOCTL_REGPROXY_BATCH_REG, 0x8000_E024),
        (regs::R_AX_PCIE_INIT_CFG1, 0x1000),
        (regs::B_AX_TXHCI_EN, 0x0000_0080),
        (regs::B_AX_RXHCI_EN, 0x0000_8000),
        (regs::B_AX_STOP_PCIEIO, 0x0002_0000),
        (regs::R_AX_PCIE_DMA_STOP1, 0x1010),
        (regs::R_AX_PCIE_DMA_STOP2, 0x11C0),
        (regs::R_AX_TXBD_RWPTR_CLR1, 0x1014),
        (regs::R_AX_TXBD_RWPTR_CLR2_V1, 0x11C4),
        (regs::R_AX_RXBD_RWPTR_CLR_V1, 0x1200),
        (regs::R_AX_ACH0_TXBD_NUM, 0x1024),
        (regs::R_AX_CH8_TXBD_NUM, 0x1034),
        (regs::R_AX_CH12_TXBD_NUM, 0x1038),
        (regs::R_AX_ACH0_TXBD_IDX, 0x1058),
        (regs::R_AX_CH8_TXBD_IDX, 0x1078),
        (regs::R_AX_CH12_TXBD_IDX, 0x1080),
        (regs::R_AX_RXQ_RXBD_NUM, 0x1210),
        (regs::R_AX_RXQ_RXBD_IDX, 0x1218),
        (regs::R_AX_RXQ_RXBD_DESA_L, 0x1220),
        (regs::R_AX_ACH0_TXBD_DESA_L, 0x1230),
        (regs::R_AX_CH8_TXBD_DESA_L, 0x1270),
        (regs::R_AX_CH12_TXBD_DESA_L, 0x1280),
        (regs::R_AX_ACH0_BDRAM_CTRL_V1, 0x1300),
        (regs::R_AX_CH8_BDRAM_CTRL_V1, 0x1320),
        (regs::R_AX_CH12_BDRAM_CTRL_V1, 0x1328),
        (regs::R_AX_PCIE_HIMR00, 0x10B0),
        (regs::R_AX_PCIE_HIMR00_V1, 0x30B0),
        (regs::R_AX_PCIE_HISR00_V1, 0x30B4),
        (regs::R_AX_RX_FLTR_OPT, 0xCE20),
    ] {
        assert_eq!(actual, expected);
    }

    let sizes = [
        (size_of::<RegProxyDeviceInfo>(), 32),
        (size_of::<RegProxyRegAccess>(), 16),
        (size_of::<RegProxyDmaAllocReq>(), 16),
        (size_of::<RegProxyDmaAllocResp>(), 24),
        (size_of::<RegProxyDmaFreeReq>(), 8),
        (size_of::<RegProxyDmaIoHeader>(), 16),
        (size_of::<RegProxyWaitIrqReq>(), 8),
        (size_of::<RegProxyWaitIrqResp>(), 16),
        (size_of::<RegProxyBatchOp>(), 16),
    ];
    for (a, b) in sizes {
        assert_eq!(a, b);
    }
    let hdr = RegProxyDmaIoHeader {
        handle: 7,
        offset: 4096,
        length: 512,
        reserved: 0,
    };
    assert_eq!(RegProxyDmaIoHeader::from_le_bytes(hdr.to_le_bytes()), hdr);
}

#[test]
fn pcie_catalog_matches_rtl8852ce_and_rtl8922ae_and_parses_paths() {
    let e8852 = lookup_pcie_device(REALTEK_PCI_VENDOR_ID, RTL8852CE_PCI_DEVICE_ID).unwrap();
    assert_eq!(e8852.chipset, PcieChipset::Rtl8852ce);
    assert_eq!(e8852.chipset.firmware_rel_path(), RTW89_8852C_FW_PATH);
    assert_eq!(e8852.wifi_generation, "Wi-Fi 6E");
    assert_eq!(e8852.support_tier, ChipSupportTier::HardwareVerified);
    assert!(e8852.chipset.is_hardware_verified());

    let e8852b = lookup_pcie_device(REALTEK_PCI_VENDOR_ID, RTL8852BE_PCI_DEVICE_ID).unwrap();
    assert_eq!(e8852b.chipset, PcieChipset::Rtl8852be);
    assert_eq!(e8852b.chipset.firmware_rel_path(), RTW89_8852B_FW_PATH);
    assert_eq!(e8852b.wifi_generation, "Wi-Fi 6");
    assert_eq!(e8852b.support_tier, ChipSupportTier::BringupReady);
    assert!(!e8852b.chipset.is_hardware_verified());

    let e8922 = lookup_pcie_device(REALTEK_PCI_VENDOR_ID, RTL8922AE_PCI_DEVICE_ID).unwrap();
    assert_eq!(e8922.chipset, PcieChipset::Rtl8922ae);
    assert_eq!(e8922.chipset.firmware_rel_path(), RTW89_8922A_FW_PATH);
    assert_eq!(e8922.wifi_generation, "Wi-Fi 7");
    assert_eq!(e8922.support_tier, ChipSupportTier::BringupReady);
    assert!(!e8922.chipset.is_hardware_verified());

    assert!(lookup_pcie_device(0x8086, 0x2725).is_none());
    let p1 = r"\\?\pci#ven_10ec&dev_c852&subsys_c85210ec&rev_01#4&123456&0&00e0#{8b6e4a10-3c7d-4e5f-9a2b-1c0d8e7f6a52}";
    assert_eq!(parse_pci_ven_dev_from_path(p1), Some((0x10EC, 0xC852)));
    let pb = r"PCI\VEN_10EC&DEV_B852&SUBSYS_B85210EC";
    assert_eq!(parse_pci_ven_dev_from_path(pb), Some((0x10EC, 0xB852)));
    let p2 = r"PCI\VEN_10EC&DEV_8922&SUBSYS_892210EC";
    assert_eq!(parse_pci_ven_dev_from_path(p2), Some((0x10EC, 0x8922)));
    assert_eq!(parse_pci_ven_dev_from_path(r"USB\VID_0BDA&PID_8912"), None);
}

#[test]
fn firmware_store_pins_real_upstream_sha256_and_rejects_tampered_traversal_and_symlinks() {
    let s1 = FirmwareSpec::default_for_chipset(PcieChipset::Rtl8852ce);
    assert_eq!(s1.allowed_sha256, vec![RTW89_8852C_FW_SHA256]);
    assert_eq!(
        RTW89_8852C_FW_SHA256,
        "95e4226f7a4c2a506a5ea2bb8b6247842dd12fc312639750881c5bfdec7bbec5"
    );
    let sb = FirmwareSpec::default_for_chipset(PcieChipset::Rtl8852be);
    assert_eq!(sb.allowed_sha256, vec![RTW89_8852B_FW_SHA256]);
    assert_eq!(
        RTW89_8852B_FW_SHA256,
        "5b68415e3bfe72715d63a70703d4471b04b5475b8ff69cfdc8cdf48233cd5d3a"
    );
    let s2 = FirmwareSpec::default_for_chipset(PcieChipset::Rtl8922ae);
    assert_eq!(s2.allowed_sha256, vec![RTW89_8922A_FW_SHA256]);
    assert_eq!(
        RTW89_8922A_FW_SHA256,
        "d11927f593c82879bd0437435475d7915a60932374747984b3dc906a23009dea"
    );

    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("rtw89")).unwrap();
    fs::create_dir_all(dir.path().join("LICENSES")).unwrap();
    let valid_blob = vec![0x42u8; 8192];
    let valid_hash = compute_sha256_hex(&valid_blob);
    let fw_file = dir.path().join(RTW89_8852C_FW_PATH);
    fs::write(&fw_file, &valid_blob).unwrap();
    let lic = dir
        .path()
        .join("LICENSES")
        .join(REALTEK_FIRMWARE_LICENSE_FILE);
    fs::write(lic, "Realtek firmware redistribution notice").unwrap();

    let mut store = PcieFirmwareStore::new(vec![dir.path().to_path_buf()]);
    store
        .allow_sha256(PcieChipset::Rtl8852ce, &valid_hash)
        .unwrap();
    let v = store.load_verified(PcieChipset::Rtl8852ce).unwrap();
    assert_eq!(v.chipset, PcieChipset::Rtl8852ce);
    assert_eq!(
        (v.sha256_hex, v.data.len(), v.license_file_present),
        (valid_hash.clone(), 8192, true)
    );

    let mut bad_blob = valid_blob.clone();
    bad_blob[512] ^= 0xFF;
    fs::write(&fw_file, &bad_blob).unwrap();
    let e = store.load_verified(PcieChipset::Rtl8852ce);
    assert!(matches!(
        e,
        Err(PcieRadioError::FirmwareHashMismatch { .. })
    ));

    for p in [
        "../etc/passwd",
        "rtw89/../../secret.bin",
        "/etc/passwd",
        r"rtw89\rtw8852c_fw-1.bin",
    ] {
        assert!(validate_relative_firmware_path(p).is_err());
    }
    let bad_spec = FirmwareSpec {
        relative_path: "../escape.bin".into(),
        min_bytes: 1024,
        max_bytes: 65536,
        exact_bytes: None,
        allowed_sha256: vec![valid_hash],
    };
    assert!(
        store
            .set_chipset_spec(PcieChipset::Rtl8852ce, bad_spec)
            .is_err()
    );

    fs::write(&fw_file, vec![0x11u8; 64]).unwrap();
    let e = store.load_verified(PcieChipset::Rtl8852ce);
    assert!(matches!(e, Err(PcieRadioError::FirmwareInvalid { .. })));

    #[cfg(unix)]
    {
        let target = dir.path().join("outside_blob.bin");
        fs::write(&target, &valid_blob).unwrap();
        fs::remove_file(&fw_file).unwrap();
        std::os::unix::fs::symlink(&target, &fw_file).unwrap();
        let e = store.load_verified(PcieChipset::Rtl8852ce);
        assert!(matches!(e, Err(PcieRadioError::FirmwareInvalid { .. })));
    }
}

#[test]
fn rtw89_mfw_container_and_section_parser_roundtrip_and_validation() {
    let (imem, dmem, sec) = (vec![0x11u8; 4096], vec![0x22u8; 1024], vec![0x33u8; 384]);
    let secs = [
        (0x0010_0000, 2, imem.as_slice()),
        (0x0021_B000, 1, &dmem),
        (0x0023_7C00, 9, &sec),
    ];
    let mfw = build_synthetic_mfw_image((0, 27, 122, 0), &secs);
    let p = parse_firmware_image(&mfw, 0).unwrap();
    assert!(p.mfw.is_some());
    assert_eq!(
        (p.selected_cv, p.header.hdr_ver, p.header.version),
        (Some(0), 0, (0, 27, 122, 0))
    );
    assert_eq!(p.header.sections.len(), 3);
    assert_eq!(
        (
            p.header.sections[0].dl_addr,
            p.header.sections[0].section_type
        ),
        (0x0010_0000, 2)
    );
    for (i, (_, _, exp)) in secs.iter().enumerate() {
        assert_eq!(p.section_payload(&p.header.sections[i]).unwrap(), *exp);
    }
    assert_eq!(
        (p.build_download_header(true).len(), p.chunk_size(true)),
        (80, 2020)
    );
    assert!(parse_firmware_image(&mfw[..40], 0).is_err());
}

#[test]
fn mock_regproxy_enforces_bar_alignment_bounds_and_irq_signaling() {
    let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8852ce);
    let e1 = mock.write32(0x1002, 0xDEAD_BEEF);
    assert!(matches!(
        e1,
        Err(PcieRadioError::InvalidRegisterAccess { .. })
    ));
    let e2 = mock.read32(0x10000);
    assert!(matches!(
        e2,
        Err(PcieRadioError::InvalidRegisterAccess { .. })
    ));

    mock.write32(0x1000, 0x1234_5678).unwrap();
    assert_eq!(mock.read32(0x1000).unwrap(), 0x1234_5678);
    assert_eq!(
        (mock.read16(0x1000).unwrap(), mock.read8(0x1003).unwrap()),
        (0x5678, 0x12)
    );

    let t = mock.wait_irq(5, regs::B_AX_RX_DONE_INT).unwrap();
    assert_eq!(t.status, REGPROXY_IRQ_TIMEOUT);
    mock.signal_irq(regs::B_AX_RX_DONE_INT, 987_654);
    let s = mock.wait_irq(5, regs::B_AX_RX_DONE_INT).unwrap();
    assert_eq!(
        (s.status, s.isr_value, s.timestamp_us),
        (REGPROXY_IRQ_SIGNALED, regs::B_AX_RX_DONE_INT, 987_654)
    );
}

#[test]
fn rtw89_pcie_v1_bringup_fwdl_h2c_bb_rf_channel_and_c2h_filtering() {
    let secs = [
        (0x0010_0000, 2, &[0xA5u8; 3000][..]),
        (0x0021_B000, 1, &[0x5Au8; 512]),
    ];
    let (mock, mut drv) = open_init_driver(0x40000, &secs);

    assert_eq!(mock.active_dma_count(), 12);
    for (reg, exp) in [
        (regs::R_AX_ACH0_TXBD_NUM, TX_BE_RING_LEN),
        (regs::R_AX_CH8_TXBD_NUM, TX_MGMT_RING_LEN),
        (regs::R_AX_CH12_TXBD_NUM, TX_FW_RING_LEN),
        (regs::R_AX_RXQ_RXBD_NUM, RX_RING_LEN),
        (r::R_AX_RPQ_RXBD_NUM_V1, RPQ_RING_LEN),
    ] {
        assert_eq!(mock.peek_reg16(reg), exp);
    }
    assert_eq!(
        mock.peek_reg32(regs::R_AX_WCPU_FW_CTRL),
        regs::WCPU_FW_READY
    );
    assert_ne!(
        mock.peek_reg32(r::R_AX_SYS_CLK_CTRL) & r::B_AX_CPU_CLK_EN,
        0
    );
    let plat = r::B_AX_PLATFORM_EN | r::B_AX_WCPU_EN | r::B_AX_AXIDMA_EN;
    assert_eq!(mock.peek_reg8(r::R_AX_PLATFORM_ENABLE) & plat, plat);
    let hci = r::B_AX_HCI_TXDMA_EN | r::B_AX_HCI_RXDMA_EN;
    assert_eq!(mock.peek_reg32(r::R_AX_HCI_FUNC_EN_V1) & hci, hci);
    assert_eq!(
        mock.peek_reg32(r::R_AX_WDE_INI_STATUS) & r::WDE_MGN_INI_RDY,
        r::WDE_MGN_INI_RDY
    );
    assert_eq!(
        mock.peek_reg32(r::R_AX_PLE_INI_STATUS) & r::PLE_MGN_INI_RDY,
        r::PLE_MGN_INI_RDY
    );
    let fc = r::B_AX_HCI_FC_EN | r::B_AX_HCI_FC_CH12_EN;
    assert_eq!(mock.peek_reg32(r::R_AX_HCI_FC_CTRL_V1) & fc, fc);
    assert_eq!(
        mock.peek_reg32(regs::R_AX_DMAC_FUNC_EN) & regs::DMAC_FUNC_EN_8852C,
        regs::DMAC_FUNC_EN_8852C
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_CMAC_FUNC_EN) & regs::CMAC_ENABLE_ALL,
        regs::CMAC_ENABLE_ALL
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_RX_FLTR_OPT),
        regs::RX_FLTR_AWDL_MONITOR
    );

    let (bd0, pkt0) = read_mock_ch12_slot(&mock, 0).unwrap();
    assert_eq!(bd0.option, Rtw89PciTxBd::OPT_LAST_SEGMENT);
    let w0 = u32::from_le_bytes([pkt0[0], pkt0[1], pkt0[2], pkt0[3]]);
    assert_eq!(((w0 >> 24) & 0x0F) as u8, RTW89_RX_TYPE_H2C);
    assert_ch12_h2c_slot(&mock, 0, H2C_CL_MAC_FWDL, H2C_FUNC_MAC_FWHDR_DL);
    assert_ch12_fwdl_slot(&mock, 1, 2020);
    assert_ch12_fwdl_slot(&mock, 2, 980);
    assert_ch12_fwdl_slot(&mock, 3, 512);

    for (slot, cl, func) in [
        (4, H2C_CL_MAC_FW_OFLD, H2C_FUNC_MAC_MACID_PAUSE),
        (5, H2C_CL_MAC_MEDIA_RPT, H2C_FUNC_MAC_FWROLE_MAINTAIN),
        (6, H2C_CL_MAC_MEDIA_RPT, H2C_FUNC_MAC_JOININFO),
        (7, H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_FUNC_MAC_ADDR_CAM_UPD),
        (8, H2C_CL_MAC_FR_EXCHG, H2C_FUNC_MAC_CCTLINFO_UD_V1),
        (9, H2C_CL_MAC_FR_EXCHG, H2C_FUNC_MAC_CCTLINFO_UD),
        (10, H2C_CL_MAC_FW_OFLD, H2C_FUNC_USR_EDCA),
        (11, H2C_CL_MAC_FW_OFLD, H2C_FUNC_USR_EDCA),
        (12, H2C_CL_MAC_FW_OFLD, H2C_FUNC_USR_EDCA),
        (13, H2C_CL_MAC_FW_OFLD, H2C_FUNC_USR_EDCA),
    ] {
        assert_ch12_h2c_slot(&mock, slot, cl, func);
    }
    // Slots 14..=16: BTC firmware init, ctrl, and initial 5 GHz role info H2C.
    for (slot, sub_type) in [
        (14, CXDRVINFO_INIT),
        (15, CXDRVINFO_CTRL),
        (16, CXDRVINFO_ROLE),
    ] {
        let pl = assert_ch12_h2c_cat_slot(
            &mock,
            slot,
            H2C_CAT_OUTSRC,
            H2C_CL_BTC_SET,
            H2C_FUNC_BTC_SET_DRV_INFO,
        );
        assert_eq!(pl[0], sub_type);
    }

    drv.set_mac_address(PEER_B).unwrap();
    let cam = assert_ch12_h2c_slot(
        &mock,
        17,
        H2C_CL_MAC_ADDR_CAM_UPDATE,
        H2C_FUNC_MAC_ADDR_CAM_UPD,
    );
    assert_eq!((&cam[16..22], &cam[54..60]), (&PEER_B[..], &AWDL_BSSID[..]));

    let ba = BlockAckConfig {
        peer_mac: PEER_A,
        tid: 3,
        window_size: 64,
        start_seq: 42,
        direction: BlockAckDirection::Tx,
        enabled: true,
    };
    drv.configure_block_ack(ba).unwrap();
    assert_ch12_h2c_slot(
        &mock,
        20,
        H2C_CL_MAC_ADDR_CAM_UPDATE,
        H2C_FUNC_MAC_ADDR_CAM_UPD,
    );
    assert_ch12_h2c_slot(&mock, 23, H2C_CL_BA_CAM, H2C_FUNC_MAC_BA_CAM);

    let fc0_reg = r::BB_CR_BASE + r::R_FC0_V1;
    let cck_reg = r::BB_CR_BASE + r::R_UPD_CLK_ADC;
    for (ch, bw, cch, freq, rfmod, cck_on) in [
        (6, ChannelBandwidth::Mhz20, 6, 2437, 0u8, true),
        (44, ChannelBandwidth::Mhz80, 42, 5210, 2, false),
        (149, ChannelBandwidth::Mhz80, 155, 5775, 2, false),
    ] {
        let cfg = compute_8852c_channel_config(ch, bw).unwrap();
        assert_eq!(
            (cfg.center_ch, cfg.center_freq_mhz, cfg.is_2g),
            (cch, freq, cck_on)
        );
        drv.set_channel(ch, bw).unwrap();
        assert_eq!(mock.peek_reg8(r::R_AX_WMAC_RFMOD) & 0x03, rfmod);
        assert_eq!(mock.peek_reg32(fc0_reg) & 0x1FFF, u32::from(freq));
        assert_eq!((mock.peek_reg32(cck_reg) & r::B_ENABLE_CCK) != 0, cck_on);
    }
    assert_ne!(mock.peek_reg32(r::BB_CR_BASE + r::R_SWSI_DATA_V1), 0);

    drv.start().unwrap();
    assert_ne!(mock.peek_reg32(regs::R_AX_PCIE_HIMR00_V1), 0);

    let base_desc = Rtw89RxDesc {
        rxd_len: 16,
        shift: 0,
        drv_info_size: 0,
        rpkttype: RTW89_RX_TYPE_C2H,
        long_rxd: true,
        crc32_err: false,
        icv_err: false,
        bw: 0,
        gi_ltf: 0,
        data_rate: 0,
        freerun_cnt: 100,
        rssi_dbm: -40,
        channel: 149,
    };
    let inject_aux = |rpkttype: u8, tag: u16, body: &[u8], ts: u64| {
        let sz = (RTW89_PCI_RXBD_INFO_SIZE + RTW89_RX_DESC_SIZE + body.len()) as u16;
        let bd = Rtw89PciRxbdInfo {
            hw_size: sz,
            fs: true,
            ls: true,
            tag,
        };
        let desc = Rtw89RxDesc {
            rxd_len: body.len() as u16,
            rpkttype,
            ..base_desc
        };
        let mut pkt = bd.encode().to_vec();
        pkt.extend_from_slice(&desc.encode());
        pkt.extend_from_slice(body);
        inject_mock_raw_rx_packet(&mock, &pkt, ts).unwrap();
    };
    inject_aux(RTW89_RX_TYPE_C2H, 1, &[0xCCu8; 16], 100);
    let phy = Rtw89PhyStsHdr {
        ie_map: 0,
        hdr_2_en: false,
        valid: true,
        len_8b: 1,
        rssi_avg: 148,
        rssi_a: 148,
        rssi_b: 148,
    };
    inject_aux(RTW89_RX_TYPE_PPDU_STAT, 2, &phy.encode(), 101);

    let wf = mf(
        PEER_B,
        [0x02, 0x99, 0x88, 0x77, 0x66, 0x55],
        b"REAL_AWDL_PSF_AFTER_C2H",
    );
    let mut wm = test_meta(200, 24, FrameFlags::AWDL_ACTION, wf.len());
    wm.rssi_dbm = -37;
    rx_in(&mock, wm, &wf);

    let rx = drv.receive_frames().unwrap();
    assert_eq!((rx.len(), rx[0].payload.as_slice()), (1, wf.as_slice()));
    let c = drv.counters();
    assert_eq!(
        (c.c2h_packets, c.ppdu_stat_packets, c.rx_packets),
        (1, 1, 1)
    );
    assert_eq!((c.awdl_action_frames, c.last_rssi_dbm), (1, -36));

    drv.stop().unwrap();
    assert_eq!(
        (
            mock.peek_reg32(regs::R_AX_PCIE_HIMR00_V1),
            mock.active_dma_count()
        ),
        (0, 0)
    );
}

#[test]
fn rtw89_pcie_descriptors_and_dma_ring_framing_roundtrip() {
    let txbd = Rtw89PciTxBd {
        length: 148,
        option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
        dma_addr: 0x0000_0001_2345_6000,
        reserved: 0,
    };
    assert_eq!(txbd.encode().len(), RTW89_PCI_TXBD_SIZE);
    assert_eq!(Rtw89PciTxBd::decode(&txbd.encode()).unwrap(), txbd);

    let rxbd = Rtw89PciRxBd {
        buf_size: DMA_SLOT_BYTES as u16,
        option: 0x0001,
        dma_addr: 0x0000_0002_CAFE_0000,
        reserved: 0,
    };
    assert_eq!(rxbd.encode().len(), RTW89_PCI_RXBD_SIZE);
    assert_eq!(Rtw89PciRxBd::decode(&rxbd.encode()).unwrap(), rxbd);

    let mgmt = mf(
        [0xFF; 6],
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        b"AWDL_PSF_PAYLOAD_TEST",
    );
    let tm = act_meta(12_345, mgmt.len());
    let td = Rtw89TxDesc::from_frame_meta(&tm, &mgmt).unwrap();
    assert_eq!(td.ch_dma, Rtw89ChDma::Ch8Mgmt as u8);
    let mut raw = td.encode();
    assert_eq!(raw.len(), RTW89_TX_DESC_SIZE);
    let dt = Rtw89TxDesc::decode(&raw).unwrap();
    assert_eq!(
        (dt.txpktsize as usize, dt.ch_dma),
        (mgmt.len(), Rtw89ChDma::Ch8Mgmt as u8)
    );
    raw[0] ^= 0x01;
    assert!(Rtw89TxDesc::decode(&raw).is_err());

    let rd = Rtw89RxDesc {
        rxd_len: 128,
        shift: 0,
        drv_info_size: 0,
        rpkttype: 0,
        long_rxd: true,
        crc32_err: false,
        icv_err: false,
        bw: 2,
        gi_ltf: 1,
        data_rate: 0x189,
        freerun_cnt: 777_888,
        rssi_dbm: -38,
        channel: 149,
    };
    assert_eq!(rd.encode().len(), RTW89_RX_DESC_SIZE);
    assert_eq!(Rtw89RxDesc::decode(&rd.encode()).unwrap(), rd);

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8852ce,
    ));
    let mut drv = Rtw89PcieDriver::open(Arc::clone(&mock)).unwrap();
    let fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0xA5; 8192]).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();
    assert_eq!(mock.active_dma_count(), 12);
    assert_eq!(
        mock.peek_reg32(regs::R_AX_WCPU_FW_CTRL),
        regs::WCPU_FW_READY
    );

    drv.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    drv.set_channel(6, ChannelBandwidth::Mhz40).unwrap();
    assert!(drv.set_channel(6, ChannelBandwidth::Mhz80).is_err());
    drv.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert!(drv.set_channel(165, ChannelBandwidth::Mhz40).is_err());

    drv.set_mac_address(PEER_B).unwrap();
    assert!(drv.set_mac_address([0xFF; 6]).is_err());
    let ba = BlockAckConfig {
        peer_mac: PEER_A,
        tid: 0,
        window_size: 64,
        start_seq: 1,
        direction: BlockAckDirection::Tx,
        enabled: true,
    };
    drv.configure_block_ack(ba).unwrap();
    drv.start().unwrap();

    let exp_wd =
        (RTW89_TXWD_V1_FULL_SIZE + RTW89_PCI_TXWP_INFO_SIZE + RTW89_PCI_TXADDR_INFO_V1_SIZE) as u16;
    drv.transmit_frame(&tm, &mgmt).unwrap();
    assert_eq!(mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX), 1);
    let (mbd, mwd, mwp, mai, mpay) = wd_mg(&mock, 0);
    assert_eq!(
        (mbd.option, mbd.length),
        (Rtw89PciTxBd::OPT_LAST_SEGMENT, exp_wd)
    );
    assert!(mwd.wd_page && mwd.wp_offset == 0 && mwd.ch_dma == Rtw89ChDma::Ch8Mgmt as u8);
    assert_eq!(mwd.pkt_size as usize, mgmt.len());
    assert!(mwp.is_valid() && mai.len() == 1 && mai[0].last_segment && mpay == mgmt);

    let data = df(PEER_A, PEER_B, b"AIRDROP_HTTPS_DATA_SEGMENT_80211AX");
    let dm = test_meta(
        22_000,
        600,
        FrameFlags::HE | FrameFlags::SHORT_GI,
        data.len(),
    );
    drv.transmit_frame(&dm, &data).unwrap();
    assert_eq!(mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX), 1);
    let (bbd, bwd, bwp, bai, bpay) = wd_be(&mock, 0);
    assert_eq!((bbd.length, bwd.data_bw), (exp_wd, 2));
    assert!(bwd.wd_page && bwd.ch_dma == Rtw89ChDma::Ch0Be as u8 && !bwd.agg_en);
    assert!(bwp.is_valid() && bai.len() == 1 && bai[0].last_segment && bpay == data);

    let mut rm = test_meta(
        55_555,
        433,
        FrameFlags::HE | FrameFlags::SHORT_GI,
        data.len(),
    );
    rm.rssi_dbm = -41;
    rx_in(&mock, rm, &data);
    let rxf = drv.receive_frames().unwrap();
    assert_eq!((rxf.len(), rxf[0].payload.as_slice()), (1, data.as_slice()));
    assert_eq!(
        (
            rxf[0].meta.channel,
            rxf[0].meta.bandwidth,
            rxf[0].meta.rssi_dbm
        ),
        (149, ChannelBandwidth::Mhz80, -41)
    );
    assert!(
        rxf[0]
            .meta
            .flags
            .contains(FrameFlags::HE | FrameFlags::SHORT_GI)
    );
    assert!(!rxf[0].meta.flags.contains(FrameFlags::HAS_FCS));

    drv.stop().unwrap();
    for (reg, exp) in [
        (regs::R_AX_PCIE_HIMR00_V1, 0),
        (regs::R_AX_PCIE_HIMR00, 0),
        (regs::R_AX_RX_FLTR_OPT, 0),
        (regs::R_AX_PCIE_DMA_STOP1, regs::PCIE_DMA_STOP_ALL),
        (regs::R_AX_PCIE_DMA_STOP2, regs::B_AX_TX_STOP2_ALL),
    ] {
        assert_eq!(mock.peek_reg32(reg), exp);
    }
    let init_cfg1 = mock.peek_reg32(regs::R_AX_PCIE_INIT_CFG1);
    assert_ne!(init_cfg1 & regs::B_AX_STOP_PCIEIO, 0);
    assert_eq!(init_cfg1 & (regs::B_AX_TXHCI_EN | regs::B_AX_RXHCI_EN), 0);
    assert_eq!(
        mock.peek_reg32(PROFILE_RTL8852CE.scoreboard_reg) & 0x00FF_FFFF,
        BTC_WSCB_WL_OFF
    );
    assert_eq!(mock.active_dma_count(), 0);
    assert!(mock.reset_dma_calls() >= 1);
}

#[test]
fn register_and_dma_kill_switch_triggers_automatically_on_drop() {
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8852ce,
    ));
    {
        let mut drv = Rtw89PcieDriver::open(Arc::clone(&mock)).unwrap();
        let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0x77; 4096])
            .unwrap();
        drv.init_and_load_firmware(&fw).unwrap();
        drv.start().unwrap();
        assert_eq!((mock.active_dma_count(), mock.reset_dma_calls()), (12, 0));
    }
    for (reg, exp) in [
        (regs::R_AX_PCIE_HIMR00_V1, 0),
        (regs::R_AX_PCIE_HIMR00, 0),
        (regs::R_AX_RX_FLTR_OPT, 0),
        (regs::R_AX_PCIE_DMA_STOP1, regs::PCIE_DMA_STOP_ALL),
    ] {
        assert_eq!(mock.peek_reg32(reg), exp);
    }
    let init_cfg1 = mock.peek_reg32(regs::R_AX_PCIE_INIT_CFG1);
    assert_ne!(init_cfg1 & regs::B_AX_STOP_PCIEIO, 0);
    assert_eq!(init_cfg1 & (regs::B_AX_TXHCI_EN | regs::B_AX_RXHCI_EN), 0);
    assert_eq!(
        mock.peek_reg32(PROFILE_RTL8852CE.scoreboard_reg) & 0x00FF_FFFF,
        BTC_WSCB_WL_OFF
    );
    assert_eq!((mock.active_dma_count(), mock.reset_dma_calls()), (0, 1));
}

#[test]
fn rtl8922ae_wifi7_driver_capabilities_and_firmware_mismatch_guard() {
    let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8922ae);
    let mut drv = Rtw89PcieDriver::open(mock).unwrap().with_experimental(true);
    let i = drv.chip_info();
    assert_eq!(
        (i.name, i.vendor_id, i.device_id),
        ("RTL8922AE", REALTEK_PCI_VENDOR_ID, RTL8922AE_PCI_DEVICE_ID)
    );
    assert!(i.supports_he && i.supports_eht);
    let c = drv.capabilities();
    assert_eq!(
        (c.chip_name.as_str(), c.backend_kind),
        ("RTL8922AE", BackendKind::Pcie)
    );
    assert!(c.supported_bands.contains(&Band::Band6Ghz));

    let wrong =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0x33; 4096]).unwrap();
    assert!(drv.init_and_load_firmware(&wrong).is_err());
    let right =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8922ae, vec![0x33; 4096]).unwrap();
    drv.init_and_load_firmware(&right).unwrap();
    drv.start().unwrap();
    drv.stop().unwrap();
}

#[test]
fn full_pcie_radio_daemon_ipc_client_loopback_for_rtl8852ce() {
    let (mock, drv) = open_init_driver(0x10000, &[(0x0010_0000, 2, &[0x99u8; 4096])]);
    let (ctrl_c, ctrl_s) = InMemoryControlChannel::pair();
    let (host_r, radio_r) = create_default_duplex_rings().unwrap();

    let mut daemon = PcieRadioDaemon::new(ctrl_s, radio_r, drv);
    let shutdown = daemon.shutdown_handle();
    let thr = std::thread::spawn(move || daemon.run(Duration::from_millis(5), 32));
    let client = IpcRadioClient::connect(ctrl_c, host_r).unwrap();

    let caps = client.capabilities().unwrap();
    assert_eq!(
        (caps.chip_name.as_str(), caps.backend_kind, caps.supports_he),
        ("RTL8852CE", BackendKind::Pcie, true)
    );
    assert!(
        caps.supported_bands.contains(&Band::Band5Ghz)
            && caps.supported_bands.contains(&Band::Band6Ghz)
    );

    client.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(client.current_channel(), (149, ChannelBandwidth::Mhz80));
    let sta = [0x02, 0x88, 0x52, 0xCE, 0x10, 0xEC];
    client.set_mac_address(sta).unwrap();
    assert_eq!(client.mac_address(), sta);
    let ba = BlockAckConfig {
        peer_mac: [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01],
        tid: 0,
        window_size: 64,
        start_seq: 10,
        direction: BlockAckDirection::Tx,
        enabled: true,
    };
    client.configure_block_ack(ba).unwrap();
    client.start().unwrap();
    assert!(client.is_running());
    assert_eq!(client.heartbeat(42, 123_456).unwrap().0, 42);

    let act = mf([0xFF; 6], sta, b"JUSTDROP_PCIE_RTL8852CE_TX_FRAME");
    client
        .send_frame(&act_meta(100_000, act.len()), &act)
        .unwrap();
    let dl = std::time::Instant::now() + Duration::from_secs(2);
    while mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX) == 0 && std::time::Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX), 1);
    let (_, tw, wp, _, pay) = wd_mg(&mock, 0);
    assert!(tw.wd_page && wp.is_valid() && pay == act);

    let peer_f = mf(
        sta,
        [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01],
        b"IPHONE_PEER_AWDL_MIF_RESPONSE",
    );
    let mut rm = test_meta(200_000, 24, FrameFlags::AWDL_ACTION, peer_f.len());
    rm.rssi_dbm = -39;
    rx_in(&mock, rm, &peer_f);
    let rx = client
        .recv_frame_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap();
    assert_eq!(
        (rx.payload, rx.meta.channel, rx.meta.rssi_dbm),
        (peer_f, 149, -39)
    );

    let st = client.stats().unwrap();
    assert!(st.tx_frames >= 1 && st.rx_frames >= 1 && st.channel_switches >= 1);
    client.stop().unwrap();
    assert!(!client.is_running());
    drop(client);

    shutdown.store(true, Ordering::Release);
    let sum = thr.join().unwrap();
    assert!(sum.control_requests >= 8 && sum.tx_forwarded >= 1 && sum.rx_forwarded >= 1);
    assert_eq!((sum.pump_errors, mock.active_dma_count()), (0, 0));
    assert!(mock.reset_dma_calls() >= 1);
}

#[test]
fn batch_reg_ioctl_abi_execution_validation_and_fallback() {
    let mock =
        MockRegProxyTransport::new_for_chipset_with_bar_len(PcieChipset::Rtl8852ce, 0x10_0000);
    assert_ne!(
        mock.device_info().unwrap().flags & REGPROXY_FLAG_BATCH_IOCTL,
        0
    );

    let mut ops = [
        RegProxyBatchOp::write32(0x1000, 0x1234_5678),
        RegProxyBatchOp::mask_write32(0x1000, 0x0000_FF00, 0x0000_AB00),
        RegProxyBatchOp::delay_us(50),
        RegProxyBatchOp::read32(0x1000),
        RegProxyBatchOp::write16(0x1004, 0xBEEF),
        RegProxyBatchOp::read16(0x1004),
        RegProxyBatchOp::write8(0x1006, 0x5A),
        RegProxyBatchOp::read8(0x1006),
    ];
    mock.batch_reg(&mut ops).unwrap();
    assert_eq!(
        (ops[3].value, ops[5].value, ops[7].value),
        (0x1234_AB78, 0xBEEF, 0x5A)
    );

    mock.write32(0x1008, 0x1111_2222).unwrap();
    let mut bad = [
        RegProxyBatchOp::write32(0x1008, 0x9999_9999),
        RegProxyBatchOp::write32(0x1002, 0xDEAD_BEEF),
    ];
    assert!(mock.batch_reg(&mut bad).is_err());
    assert_eq!(mock.read32(0x1008).unwrap(), 0x1111_2222);
    assert!(
        mock.batch_reg(&mut [RegProxyBatchOp::delay_us(5001)])
            .is_err()
    );

    let mut fb = [
        RegProxyBatchOp::write32(0x1010, 0xCAFE_0001),
        RegProxyBatchOp::mask_write32(0x1010, 0x0000_00FF, 0x0000_0042),
        RegProxyBatchOp::read32(0x1010),
    ];
    justdrop_radio_pcie::execute_batch_fallback(&mock, &mut fb).unwrap();
    assert_eq!(fb[2].value, 0xCAFE_0042);
}

#[test]
fn rpq_release_reclamation_and_wp_slot_recycling() {
    let (mock, mut drv) = open_started_driver();
    let f = mf([0xFF; 6], drv.station_mac(), b"AWDL_RPQ_RECLAIM_TEST");
    let m = act_meta(1000, f.len());

    let mut seqs = Vec::new();
    for slot in 0..3u16 {
        drv.transmit_frame(&m, &f).unwrap();
        let (_, _, wp, _, pay) = wd_mg(&mock, slot);
        assert!(wp.is_valid() && pay == f);
        seqs.push(wp.seq());
    }
    let c0 = drv.counters();
    assert_eq!((c0.tx_ok, c0.tx_mgmt_ok, c0.rpq_reclaimed), (3, 3, 0));

    let rpps = [
        rpp_ok(0, QSEL_MGMT, seqs[0]),
        rpp_ok(0, QSEL_MGMT, seqs[1]),
        rpp_fail(0, QSEL_MGMT, seqs[2]),
    ];
    rpq_in(&mock, &rpps, 10_000);
    assert_eq!(drv.drain_rpq().unwrap(), 3);
    let c1 = drv.counters();
    assert_eq!(
        (
            c1.rpq_reclaimed,
            c1.rpq_tx_done,
            c1.rpq_tx_fail,
            c1.rpq_hw_idx
        ),
        (3, 2, 1, 1)
    );
    drv.stop().unwrap();
}

#[test]
fn dmac_cmac_port0_cctl_respba_and_mmio_adapter_verification() {
    let (mock, mut drv) = open_init_driver(0x10_0000, &[(0x0010_0000, 2, &[0xA5u8; 1024])]);
    assert_eq!(drv.bar_length(), 0x10_0000);
    assert!(drv.supports_batch_ioctl());

    assert_eq!(
        mock.peek_reg32(r::R_AX_WDRLS_CFG) & r::B_AX_WDRLS_MODE_MASK,
        r::RTW89_RPR_MODE_POH
    );
    assert_ne!(mock.peek_reg32(r::R_AX_RLSRPT0_CFG1), 0);
    assert_ne!(mock.peek_reg32(r::R_AX_SS_CTRL) & r::B_AX_SS_EN, 0);
    let p0 = mock.peek_reg32(r::R_AX_PORT_CFG_P0);
    assert_ne!(p0 & r::B_AX_PORT_FUNC_EN, 0);
    assert_eq!(
        (p0 & r::B_AX_NET_TYPE_MASK) >> r::B_AX_NET_TYPE_MASK.trailing_zeros(),
        1
    );
    assert_eq!(
        mock.peek_reg8(r::R_AX_CTN_TXEN),
        r::B_AX_CTN_TXEN_ALL_MASK as u8
    );
    assert_ne!(
        mock.peek_reg32(r::R_AX_TRXPTCL_RESP_0) & r::B_AX_WMAC_SPEC_SIFS_OFDM_MASK,
        0
    );
    assert_ne!(mock.peek_reg8(r::R_AX_RCR) & r::B_AX_CH_EN_MASK, 0);
    assert_ne!(
        mock.peek_reg32(r::R_AX_TX_ADDRESS_INFO_MODE_SETTING) & r::B_AX_HOST_ADDR_INFO_8B_SEL,
        0
    );
    assert_eq!(
        mock.peek_reg32(r::R_AX_PKTIN_SETTING) & r::B_AX_WD_ADDR_INFO_LENGTH,
        0
    );

    let mmio = drv.mmio_adapter();
    mmio.write32(0x02_1000, 0xAAAA_0000).unwrap();
    mmio.write32_mask(0x02_1000, 0x0000_00F0, 0x0A).unwrap();
    assert_eq!(mmio.read32(0x02_1000).unwrap(), 0xAAAA_00A0);
    mmio.batch_write32(&[(0x02_1004, 0x1122_3344), (0x02_1008, 0x5566_7788)])
        .unwrap();
    assert_eq!(
        (
            mmio.read32(0x02_1004).unwrap(),
            mmio.read32(0x02_1008).unwrap()
        ),
        (0x1122_3344, 0x5566_7788)
    );
    drv.stop().unwrap();
}

#[test]
fn tx_be_ring_full_backpressure_preserves_in_flight_slots_and_resumes_after_rpq_release() {
    assert_eq!((TX_BE_RING_LEN, TX_BE_INFLIGHT_CAP), (128, 96));
    assert_eq!((RX_RING_LEN, RPQ_RING_LEN), (256, 256));
    let (mock, mut drv) = open_started_driver();
    let sta = drv.station_mac();
    let mk = |tag: u16| {
        let mut b = b"BE_TX_RING_FLOW_CONTROL_PAYLOAD_".to_vec();
        b.extend_from_slice(&tag.to_le_bytes());
        let f = df(PEER_A, sta, &b);
        (ht_meta(1000 + u64::from(tag), f.len()), f)
    };

    let mut wps = Vec::with_capacity(TX_BE_INFLIGHT_CAP as usize);
    for idx in 0..TX_BE_INFLIGHT_CAP {
        let (m, f) = mk(idx);
        drv.transmit_frame(&m, &f).unwrap();
        let (_, _, wp, _, pay) = wd_be(&mock, idx);
        assert!(wp.is_valid() && pay == f);
        wps.push(wp.seq());
    }
    let snap0 = wd_be(&mock, 0);

    let (om, of) = mk(999);
    assert!(matches!(
        drv.transmit_frame(&om, &of),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(drv.counters().tx_ring_full, 1);
    assert_eq!(drv.counters().tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP));
    assert_eq!(wd_be(&mock, 0), snap0);

    // Duplicate seq 0 release must not underflow/double-count inflight_count.
    rpq_in(
        &mock,
        &[rpp_ok(0, QSEL_BE, wps[0]), rpp_ok(0, QSEL_BE, wps[0])],
        50_000,
    );
    drv.transmit_frame(&om, &of).unwrap();
    assert_eq!(wd_be(&mock, TX_BE_INFLIGHT_CAP).4, of);
    assert!(matches!(
        drv.transmit_frame(&om, &of),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(drv.counters().tx_ring_full, 2);

    // Independent BD-ring-full check (`next_host == hw_idx`).
    rpq_in(&mock, &[rpp_ok(0, QSEL_BE, wps[1])], 51_000);
    let host = TX_BE_INFLIGHT_CAP + 1;
    assert_eq!(mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX), host);
    let stalled = (host + 1) % TX_BE_RING_LEN;
    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(stalled) << 16) | u32::from(host),
    );
    let (sm, sf) = mk(1000);
    assert!(matches!(
        drv.transmit_frame(&sm, &sf),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(drv.counters().tx_ring_full, 3);

    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(host) << 16) | u32::from(host),
    );
    drv.transmit_frame(&sm, &sf).unwrap();
    assert_eq!(drv.counters().tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP) + 2);

    let mut live: Vec<u16> = (2..=(TX_BE_INFLIGHT_CAP + 1)).collect();
    for b in 0u16..10 {
        let rel: Vec<_> = live.drain(..16).map(|s| rpp_ok(0, QSEL_BE, s)).collect();
        rpq_in(&mock, &rel, 60_000 + u64::from(b) * 1000);
        for o in 0u16..16 {
            let (m, f) = mk(2000 + b * 16 + o);
            let slot = mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX) % TX_BE_RING_LEN;
            drv.transmit_frame(&m, &f).unwrap();
            let (_, _, wp, _, pay) = wd_be(&mock, slot);
            assert_eq!(pay, f);
            live.push(wp.seq());
        }
    }
    assert_eq!(drv.counters().tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP) + 162);
    drv.stop().unwrap();

    assert!(matches!(
        RadioError::from(PcieRadioError::RingFull),
        RadioError::RingFull
    ));
    let (mock2, drv2) = open_init_driver(0x10_0000, &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let ad = PcieRadioAdapter::new(drv2);
    ad.start().unwrap();
    mock2.poke_reg32(regs::R_AX_ACH0_TXBD_IDX, 1u32 << 16);
    assert!(matches!(ad.send_frame(&sm, &sf), Err(RadioError::RingFull)));
    let st = ad.snapshot_stats();
    assert_eq!((st.tx_drops, st.tx_ring_overruns), (0, 1));
    mock2.poke_reg32(regs::R_AX_ACH0_TXBD_IDX, 0);
    ad.send_frame(&sm, &sf).unwrap();
    assert_eq!(ad.snapshot_stats().tx_frames, 1);
    ad.stop().unwrap();
}

#[test]
fn tx_be_stale_wp_slots_reclaimed_only_when_aged_and_hw_caught_up() {
    assert_eq!(DEFAULT_TX_WP_STALE_TIMEOUT, Duration::from_millis(500));
    let (mock, mut drv) = open_started_driver();
    assert_eq!(drv.tx_wp_stale_timeout(), DEFAULT_TX_WP_STALE_TIMEOUT);
    drv.set_tx_wp_stale_timeout(Duration::from_millis(35));
    assert_eq!(drv.tx_wp_stale_timeout(), Duration::from_millis(35));

    let sta = drv.station_mac();
    let mk = |tag: u16| {
        let mut b = b"STALE_WP_LIVENESS_PAYLOAD_".to_vec();
        b.extend_from_slice(&tag.to_le_bytes());
        let f = df(PEER_A, sta, &b);
        (ht_meta(2000 + u64::from(tag), f.len()), f)
    };

    for idx in 0..TX_BE_INFLIGHT_CAP {
        let (m, f) = mk(idx);
        drv.transmit_frame(&m, &f).unwrap();
    }
    let snap0 = wd_be(&mock, 0);
    let (em, ef) = mk(500);
    assert!(matches!(
        drv.transmit_frame(&em, &ef),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(
        (
            drv.counters().tx_wp_stale_reclaimed,
            drv.counters().tx_ring_full
        ),
        (0, 1)
    );
    assert_eq!(wd_be(&mock, 0), snap0);

    std::thread::sleep(Duration::from_millis(50));
    let host = TX_BE_INFLIGHT_CAP;
    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(host - 2) << 16) | u32::from(host),
    );
    assert!(matches!(
        drv.transmit_frame(&em, &ef),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(
        (
            drv.counters().tx_wp_stale_reclaimed,
            drv.counters().tx_ring_full
        ),
        (0, 2)
    );

    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(host) << 16) | u32::from(host),
    );
    drv.transmit_frame(&em, &ef).unwrap();
    assert_eq!(drv.counters().tx_wp_stale_reclaimed, 1);
    assert_eq!(drv.counters().tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP) + 1);
    assert_eq!(wd_be(&mock, host).4, ef);

    for i in 1..TX_BE_INFLIGHT_CAP {
        let (m, f) = mk(600 + i);
        drv.transmit_frame(&m, &f).unwrap();
    }
    assert_eq!(
        drv.counters().tx_wp_stale_reclaimed,
        u64::from(TX_BE_INFLIGHT_CAP)
    );
    let (fm, ff) = mk(999);
    assert!(matches!(
        drv.transmit_frame(&fm, &ff),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(
        drv.counters().tx_wp_stale_reclaimed,
        u64::from(TX_BE_INFLIGHT_CAP)
    );
    drv.stop().unwrap();
}

#[test]
fn rtw89_encode_and_decode_rate_exact_ht_mcs_legacy_ofdm_and_vht_he_2ss() {
    let mk = |mbps, flags| FrameMeta {
        bandwidth: ChannelBandwidth::Mhz20,
        ..test_meta(0, mbps, flags, 100)
    };
    for mcs in 0u16..=7 {
        let (mbps, hw) = ((mcs + 1) * 7, 0x080 | mcs);
        assert_eq!(rtw89_encode_rate(&mk(mbps, FrameFlags::HT)), hw);
        let (dm, df) = rtw89_decode_rate(hw, ChannelBandwidth::Mhz20);
        assert_eq!(
            (dm, df, rtw89_encode_rate(&mk(dm, df))),
            (mbps, FrameFlags::HT, hw)
        );
    }
    let ht_sgi = FrameFlags::HT | FrameFlags::SHORT_GI;
    for mcs in 0u16..=7 {
        let lo = if mcs == 0 { 0 } else { mcs * 7 + 1 };
        let hi = if mcs == 7 { 72 } else { (mcs + 1) * 7 };
        assert_eq!(rtw89_encode_rate(&mk(lo, ht_sgi)), 0x080 | mcs);
        assert_eq!(rtw89_encode_rate(&mk(hi, ht_sgi)), 0x080 | mcs);
    }
    let leg = [
        (6, 0x004),
        (9, 0x005),
        (12, 0x006),
        (18, 0x007),
        (24, 0x008),
        (36, 0x009),
        (48, 0x00A),
        (54, 0x00B),
    ];
    for (mbps, hw) in leg {
        assert_eq!(rtw89_encode_rate(&mk(mbps, FrameFlags::NONE)), hw);
        assert_eq!(
            rtw89_decode_rate(hw, ChannelBandwidth::Mhz20),
            (mbps, FrameFlags::NONE)
        );
    }
    for (mbps, hw) in [
        (1, 0x004),
        (7, 0x005),
        (10, 0x006),
        (13, 0x007),
        (19, 0x008),
        (25, 0x009),
        (37, 0x00A),
        (49, 0x00B),
        (100, 0x00B),
    ] {
        assert_eq!(rtw89_encode_rate(&mk(mbps, FrameFlags::NONE)), hw);
    }

    let (v1, vf1) = rtw89_decode_rate(0x109, ChannelBandwidth::Mhz80);
    let (v2, vf2) = rtw89_decode_rate(0x119, ChannelBandwidth::Mhz80);
    assert_eq!((vf1, vf2, v2), (FrameFlags::VHT, FrameFlags::VHT, v1 * 2));
    let (h1, hf1) = rtw89_decode_rate(0x189, ChannelBandwidth::Mhz80);
    let (h2, hf2) = rtw89_decode_rate(0x199, ChannelBandwidth::Mhz80);
    assert_eq!((hf1, hf2, h2), (FrameFlags::HE, FrameFlags::HE, h1 * 2));
}

#[test]
fn txwd_v1_unicast_data_uses_bounded_retries_rate_fallback_and_ht20_bw() {
    let (mock, mut drv) = open_started_driver();
    let sta = drv.station_mac();

    let uc = df(PEER_B, sta, b"UNICAST_HT20_DATA_BOUNDED_RETRY");
    drv.transmit_frame(&ht_meta(10_000, uc.len()), &uc).unwrap();
    let (_, w, _, _, pay) = wd_be(&mock, 0);
    assert_eq!(pay, uc);
    assert!(w.tx_cnt_lmt_en && w.tx_cnt_lmt == 4 && !w.dis_data_fb);
    assert_eq!(
        (w.data_retry_lowest_rate, w.data_bw, w.data_rate, w.gi_ltf),
        (0x008, 0, 0x087, 1)
    );
    assert!(!w.rts_en && !w.hw_rts_en && !w.agg_en);

    drv.transmit_frame(
        &test_meta(10_050, 12, FrameFlags::INJECT_NO_ACK, uc.len()),
        &uc,
    )
    .unwrap();
    let (_, w1, _, _, _) = wd_be(&mock, 1);
    assert!(w1.tx_cnt_lmt_en && w1.tx_cnt_lmt == 4);
    assert_eq!(
        (w1.data_rate, w1.data_retry_lowest_rate, w1.data_bw),
        (0x006, 0x004, 0)
    );

    let bc = df([0xFF; 6], sta, b"BROADCAST_DATA_NO_RETRY");
    drv.transmit_frame(
        &test_meta(10_100, 12, FrameFlags::INJECT_NO_ACK, bc.len()),
        &bc,
    )
    .unwrap();
    let (_, wb, _, _, _) = wd_be(&mock, 2);
    assert!(!wb.tx_cnt_lmt_en && wb.tx_cnt_lmt == 0 && !wb.dis_data_fb && wb.data_bw == 0);

    let mg = mf(PEER_B, sta, b"AWDL_ACTION_MGMT");
    drv.transmit_frame(&act_meta(10_200, mg.len()), &mg)
        .unwrap();
    let (_, wm, _, _, _) = wd_mg(&mock, 0);
    assert!(!wm.tx_cnt_lmt_en && wm.tx_cnt_lmt == 0 && wm.dis_data_fb && wm.data_bw == 0);
    drv.stop().unwrap();
}

#[test]
fn sustained_500_frame_burst_ipc_pcie_backpressure_fifo_and_rx_ack_delivery() {
    const TOTAL: u32 = 500;
    const FLEN: usize = 1500;
    let (mock, drv) = open_init_driver(0x10_0000, &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let sta = drv.station_mac();
    let (ctrl_c, ctrl_s) = InMemoryControlChannel::pair();
    let (host_r, radio_r) = create_default_duplex_rings().unwrap();
    let mut srv = IpcRadioServer::new(ctrl_s, radio_r, PcieRadioAdapter::new(drv));

    let client = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let c = IpcRadioClient::connect(ctrl_c, host_r).unwrap();
            assert_eq!(c.max_tx_queued_bytes(), DEFAULT_MAX_TX_QUEUED_BYTES);
            c.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
            c.start().unwrap();
            c
        });
        for _ in 0..3 {
            assert!(srv.poll_control(Duration::from_secs(2)).unwrap());
        }
        h.join().unwrap()
    });

    let mk_data = |i: u32| {
        let mut b = vec![0u8; FLEN - 24];
        b[0..4].copy_from_slice(b"JD50");
        b[4..8].copy_from_slice(&i.to_le_bytes());
        b[8..1472].fill(((i ^ 0xA5) & 0xFF) as u8);
        b[1472..1476].copy_from_slice(&i.to_le_bytes());
        let mut f = df(PEER_A, sta, &b);
        f[22..24].copy_from_slice(&(((i + 1) as u16) << 4).to_le_bytes());
        (ht_meta(100_000 + u64::from(i) * 200, f.len()), f)
    };

    let (mut next_send, mut next_be, mut be_seen, mut mg_seen) = (0u32, 0u32, 0u64, 0u64);
    let mut live_be: VecDeque<(u32, u16, u16, MockTxWdFrame)> = VecDeque::new();
    let mut live_wps: HashSet<u16> = HashSet::new();
    let mut done_order = Vec::with_capacity(TOTAL as usize);
    let (mut hwm_full, mut cli_full, mut sat, mut ack_sat) = (0usize, 0usize, false, false);
    let (mut next_ack, mut next_act, mut v_acts) = (0u32, 0u32, 0usize);
    let mut got_acks: Vec<(u32, u64)> = Vec::new();
    let mut pend_acts: VecDeque<Vec<u8>> = VecDeque::new();

    for tick in 0u64..400 {
        if sat && !live_be.is_empty() {
            let n = live_be.len().min(12);
            let mut rpps = Vec::with_capacity(n);
            for _ in 0..n {
                let (idx, slot, wp, snap) = live_be.pop_front().unwrap();
                assert_eq!(wd_be(&mock, slot), snap);
                assert!(live_wps.remove(&wp));
                done_order.push(idx);
                rpps.push(rpp_ok(0, QSEL_BE, wp));
            }
            rpq_in(&mock, &rpps, 500_000 + tick * 1_000);
        }

        while next_send < TOTAL {
            let (m, f) = mk_data(next_send);
            match client.send_frame(&m, &f) {
                Ok(()) => next_send += 1,
                Err(RadioError::RingFull) => {
                    cli_full += 1;
                    if !srv.has_pending_tx() {
                        hwm_full += 1;
                        assert!(client.tx_queued_bytes() <= DEFAULT_MAX_TX_QUEUED_BYTES);
                    }
                    break;
                }
                Err(e) => panic!("unexpected send_frame err: {e}"),
            }
        }

        if !sat || (tick % 6 == 0 && (next_send < TOTAL || !live_be.is_empty())) {
            let mut b = b"AWDL_PSF_SYNC_".to_vec();
            b.extend_from_slice(&next_act.to_le_bytes());
            let act = mf([0xFF; 6], sta, &b);
            client
                .send_frame(
                    &act_meta(300_000 + u64::from(next_act) * 1000, act.len()),
                    &act,
                )
                .unwrap();
            pend_acts.push_back(act);
            next_act += 1;
        }

        let mut exp_acks = Vec::new();
        if !sat || (tick % 4 == 0 && (next_send < TOTAL || !live_be.is_empty())) {
            let mut b = b"IPHONE_TCP_ACK_".to_vec();
            b.extend_from_slice(&next_ack.to_le_bytes());
            let ack = df(sta, PEER_A, &b);
            let am = test_meta(
                200_000 + u64::from(next_ack) * 500,
                56,
                FrameFlags::HT | FrameFlags::SHORT_GI,
                ack.len(),
            );
            rx_in(&mock, am, &ack);
            exp_acks.push((next_ack, ack));
            next_ack += 1;
        }

        srv.pump_data(160).unwrap();
        let hw = srv.backend().with_driver(|d| d.counters()).unwrap();

        for abs in be_seen..hw.tx_be_ok {
            let slot = (abs % u64::from(TX_BE_RING_LEN)) as u16;
            let snap = wd_be(&mock, slot);
            let (_, w, wp, _, pay) = &snap;
            assert!(wp.is_valid() && live_wps.insert(wp.seq()));
            assert_eq!(
                (w.sw_seq, w.data_rate, w.gi_ltf, w.data_bw),
                ((next_be + 1) as u16, 0x087, 1, 0)
            );
            assert!(
                w.tx_cnt_lmt_en
                    && w.tx_cnt_lmt == 4
                    && !w.dis_data_fb
                    && w.data_retry_lowest_rate == 0x008
            );
            assert!(!w.rts_en && !w.hw_rts_en && !w.agg_en && *pay == mk_data(next_be).1);
            live_be.push_back((next_be, slot, wp.seq(), snap));
            assert!(live_be.len() <= usize::from(TX_BE_INFLIGHT_CAP));
            next_be += 1;
        }
        be_seen = hw.tx_be_ok;

        let mut mrpps = Vec::new();
        for abs in mg_seen..hw.tx_mgmt_ok {
            let slot = (abs % u64::from(TX_MGMT_RING_LEN)) as u16;
            let (_, w, wp, _, pay) = wd_mg(&mock, slot);
            assert!(wp.is_valid() && w.ch_dma == Rtw89ChDma::Ch8Mgmt as u8);
            assert_eq!(pay, pend_acts.pop_front().unwrap());
            mrpps.push(rpp_ok(0, QSEL_MGMT, wp.seq()));
            v_acts += 1;
        }
        if !mrpps.is_empty() {
            rpq_in(&mock, &mrpps, 600_000 + tick * 1_000);
        }
        mg_seen = hw.tx_mgmt_ok;
        assert!(pend_acts.is_empty());

        let just_sat = !sat && hw.tx_ring_full >= 1;
        if just_sat {
            assert!(srv.has_pending_tx() && live_be.len() == usize::from(TX_BE_INFLIGHT_CAP));
            for (_, slot, _, snap) in &live_be {
                assert_eq!(&wd_be(&mock, *slot), snap);
            }
            sat = true;
        }

        for (seq, exp) in exp_acks {
            let rx = client.try_recv_frame().unwrap().expect("RX ACK starved");
            assert_eq!(
                (rx.payload, rx.meta.channel, rx.meta.rssi_dbm),
                (exp, 149, -38)
            );
            got_acks.push((seq, be_seen));
            if just_sat {
                ack_sat = true;
            }
        }
        assert!(client.try_recv_frame().unwrap().is_none());
        if next_send == TOTAL
            && !srv.has_pending_tx()
            && client.tx_pending_frames() == 0
            && live_be.is_empty()
        {
            break;
        }
    }

    let fc = srv
        .backend()
        .with_driver(|d| {
            let _ = d.drain_rpq();
            d.counters()
        })
        .unwrap();
    let fs = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let st = client.stats().unwrap();
            client.stop().unwrap();
            st
        });
        for _ in 0..2 {
            assert!(srv.poll_control(Duration::from_secs(2)).unwrap());
        }
        h.join().unwrap()
    });

    assert!(hwm_full >= 2 && cli_full >= 10 && sat && ack_sat);
    assert!(fc.tx_ring_full >= 1 && fs.tx_ring_overruns >= 1);
    assert_eq!(
        (fs.tx_drops, fs.rx_drops, next_send, next_be),
        (0, 0, TOTAL, TOTAL)
    );
    assert_eq!((fc.tx_be_ok, fc.rpq_tx_fail), (u64::from(TOTAL), 0));
    assert_eq!(fc.rpq_reclaimed, u64::from(TOTAL) + v_acts as u64);
    assert_eq!(done_order, (0..TOTAL).collect::<Vec<_>>());
    assert!(v_acts >= 5 && got_acks.len() == next_ack as usize && got_acks.len() >= 10);
    assert!(got_acks.iter().any(|&(_, t)| t > 0 && t < 100));
    assert!(got_acks.iter().any(|&(_, t)| (100..400).contains(&t)));
    assert!(got_acks.iter().any(|&(_, t)| t >= 400));
    assert_eq!(mock.active_dma_count(), 0);
}

#[test]
fn p0_1_auto_peer_macid_and_vht80_2ss_adaptive_rate_ladder_and_fallback() {
    let (mock, mut drv) = open_started_driver();
    drv.set_ampdu_enabled(false);
    let sta = drv.station_mac();

    // 1. Auto-register peer on AWDL RX & first unicast TX (`mac_id` 1 & 2).
    let rx_peer = [0x02, 0x31, 0x32, 0x33, 0x34, 0x35];
    let rx_act = mf(sta, rx_peer, b"AWDL_PEER_PSF");
    rx_in(
        &mock,
        test_meta(100, 24, FrameFlags::AWDL_ACTION, rx_act.len()),
        &rx_act,
    );
    assert_eq!(
        (drv.receive_frames().unwrap().len(), drv.peer_macid(rx_peer)),
        (1, Some(1))
    );

    let data = df(PEER_A, sta, b"ADAPTIVE_LADDER_FRAME");
    let hm = ht_meta(200, data.len());
    let tx = |d: &mut Rtw89PcieDriver<Mock>, m: &FrameMeta, f: &[u8]| {
        let s = mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX);
        d.transmit_frame(m, f).unwrap();
        wd_be(&mock, s).1
    };
    let w0 = tx(&mut drv, &hm, &data);
    let mid = drv.peer_macid(PEER_A).unwrap();
    assert_eq!(mid, 2);
    assert_eq!(
        (
            w0.mac_id,
            w0.data_rate,
            w0.data_bw,
            w0.ldpc,
            w0.gi_ltf,
            w0.use_rate
        ),
        (mid, 0x087, 0, false, 1, true)
    );

    let feed = |d: &mut Rtw89PcieDriver<Mock>, n: usize, ok: bool, ts: u64| {
        let mk = |i| {
            if ok {
                rpp_ok(mid, QSEL_BE, (i % 16) as u16)
            } else {
                rpp_fail(mid, QSEL_BE, (i % 16) as u16)
            }
        };
        rpq_in(&mock, &(0..n).map(mk).collect::<Vec<_>>(), ts);
        d.drain_rpq().unwrap();
    };
    let vht_ok = |w: Rtw89TxWdV1, exp| {
        assert_eq!(
            (w.data_rate, w.data_bw, w.ldpc, w.gi_ltf),
            (exp, 2, true, 1)
        )
    };
    let leg_ok = |w: Rtw89TxWdV1| {
        assert!(
            w.data_rate <= 0x00B
                && w.use_rate
                && (w.data_bw, w.ldpc, w.gi_ltf, w.agg_en) == (0, false, 0, false)
        )
    };

    // 1b. Non-VHT peer stays <= rung 2 (HT20 MCS7) even after 32 clean RPQs.
    feed(&mut drv, 32, true, 250);
    let w = tx(&mut drv, &hm, &data);
    assert_eq!((w.data_rate, w.data_bw), (0x087, 0));

    // 2. 1SS VHT80 RX (`0x109`) jumps to `0x104`, climbs to `0x109`, caps at rung 7 without 2SS evidence.
    let pvht = df(sta, PEER_A, b"IPHONE_VHT80_FRAME");
    let mut vr = test_meta(300, 433, FrameFlags::VHT | FrameFlags::SHORT_GI, pvht.len());
    let mut rx_r = |d: &mut Rtw89PcieDriver<Mock>, rate: u16, rssi: i8| {
        vr.rssi_dbm = rssi;
        rx_in_hw_rate(&mock, vr, rate, &pvht);
        d.receive_frames().unwrap();
    };
    rx_r(&mut drv, 0x109, -55);
    vht_ok(tx(&mut drv, &hm, &data), 0x104);
    for (i, &(n, exp)) in [(8, 0x106), (8, 0x107), (8, 0x108), (8, 0x109), (32, 0x109)]
        .iter()
        .enumerate()
    {
        feed(&mut drv, n, true, 1000 + i as u64);
        vht_ok(tx(&mut drv, &hm, &data), exp);
    }

    // 3. 2SS VHT80 RX (`0x119`) unlocks 2SS climbing (`0x116` -> `0x119`).
    rx_r(&mut drv, 0x119, -55);
    for (i, &(n, exp)) in [(16, 0x116), (16, 0x117), (16, 0x118), (16, 0x119)]
        .iter()
        .enumerate()
    {
        feed(&mut drv, n, true, 1100 + i as u64);
        vht_ok(tx(&mut drv, &hm, &data), exp);
    }

    // 4. Broadcast/mgmt ALWAYS legacy OFDM (<=0x00B), bw=0, ldpc=0, sgi=0, agg=0; rate_mbps==0 sets use_rate.
    let bc = df([0xFF; 6], sta, b"BCAST_SAFE");
    leg_ok(tx(&mut drv, &ht_meta(2000, bc.len()), &bc));
    let mg = mf(PEER_A, sta, b"MGMT_SAFE");
    let mg_f = FrameFlags::AWDL_ACTION | FrameFlags::VHT | FrameFlags::SHORT_GI;
    drv.transmit_frame(&test_meta(2001, 24, mg_f, mg.len()), &mg)
        .unwrap();
    leg_ok(wd_mg(&mock, 0).1);
    let mut zr = ht_meta(2002, data.len());
    zr.rate_mbps = 0;
    assert!(tx(&mut drv, &zr, &data).use_rate);

    // 5. 2-rung step-down (11->9->7), 2SS cooldown (stays 0x109), and no ping-pong below rung 3 on VHT RX.
    feed(&mut drv, 2, false, 3000);
    assert_eq!(tx(&mut drv, &hm, &data).data_rate, 0x117);
    let mut mix = vec![rpp_ok(mid, QSEL_BE, 0); 6];
    mix.insert(3, rpp_fail(mid, QSEL_BE, 0));
    mix.push(rpp_fail(mid, QSEL_BE, 0));
    rpq_in(&mock, &mix, 3100);
    drv.drain_rpq().unwrap();
    assert_eq!(tx(&mut drv, &hm, &data).data_rate, 0x109);
    feed(&mut drv, 16, true, 3150);
    assert_eq!(tx(&mut drv, &hm, &data).data_rate, 0x109);
    for t in 0..3u64 {
        feed(&mut drv, 2, false, 3160 + t);
    }
    rx_r(&mut drv, 0x119, -55);
    let w = tx(&mut drv, &hm, &data);
    assert_eq!((w.data_rate, w.data_bw), (0x084, 0));

    // 6. Weak RSSI (-70 < -62 dBm) blocks 2SS promotion past 1SS MCS9 (`0x109`).
    rx_r(&mut drv, 0x119, -70);
    for t in 0..8u64 {
        feed(&mut drv, 8, true, 3200 + t);
    }
    feed(&mut drv, 32, true, 3250);
    assert_eq!(tx(&mut drv, &hm, &data).data_rate, 0x109);

    // 7. Rate-mode kill-switches (`Ht20` & `Legacy`).
    drv.set_rate_mode(PcieRateMode::Ht20);
    let wh = tx(&mut drv, &hm, &data);
    assert_eq!((wh.data_rate, wh.data_bw, wh.ldpc), (0x087, 0, false));
    drv.set_rate_mode(PcieRateMode::Legacy);
    let wl = tx(&mut drv, &hm, &data);
    assert_eq!(
        (wl.data_rate, wl.data_bw, wl.ldpc, wl.gi_ltf),
        (0x008, 0, false, 0)
    );
    drv.stop().unwrap();
}

#[test]
fn p0_2_bidirectional_addba_qos_upgrade_ssn_continuity_and_ampdu_disable() {
    let (mock, mut drv) = open_started_driver();
    let sta = drv.station_mac();
    let le16 = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let rx_m = |d: &mut Rtw89PcieDriver<Mock>, ts: u64, f: &[u8]| {
        rx_in(&mock, test_meta(ts, 24, FrameFlags::NONE, f.len()), f);
        d.receive_frames().unwrap().len()
    };
    let tx_be = |d: &mut Rtw89PcieDriver<Mock>, m: &FrameMeta, f: &[u8]| {
        let s = mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX);
        d.transmit_frame(m, f).unwrap();
        wd_be(&mock, s)
    };
    let ba_h2c = |slot: u16| {
        let p = assert_ch12_h2c_slot(&mock, slot, H2C_CL_BA_CAM, H2C_FUNC_MAC_BA_CAM);
        (
            u32::from_le_bytes(p[0..4].try_into().unwrap()),
            u32::from_le_bytes(p[4..8].try_into().unwrap()),
        )
    };
    let trigger_ba =
        |d: &mut Rtw89PcieDriver<Mock>, peer: [u8; 6], f: &[u8], m: &FrameMeta, ts: u64| {
            if d.peer_macid(peer).is_none() {
                d.transmit_frame(m, f).unwrap();
            }
            let id = d.peer_macid(peer).unwrap();
            rpq_in(&mock, &[rpp_ok(id, QSEL_BE, 0); 8], ts);
            d.drain_rpq().unwrap();
            let ch8 = mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX);
            d.transmit_frame(m, f).unwrap();
            (id, ch8)
        };

    // 1. Multi-peer RX BA_CAM distinct slots (PEER_A->0, PEER_B->1); PEER_B DELBA clears only slot 1.
    assert_eq!(
        rx_m(&mut drv, 100, &addba_req(sta, PEER_A, 7, 0, 64, 123)),
        1
    );
    let mid = drv.peer_macid(PEER_A).unwrap();
    let (c0, resp) = (
        mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX),
        addba_resp(PEER_A, sta, 7, 0, 0, 64),
    );
    drv.transmit_frame(&test_meta(200, 24, FrameFlags::NONE, resp.len()), &resp)
        .unwrap();
    let (w0, w1) = ba_h2c(c0);
    assert_eq!(
        (
            w0 & 0x03,
            ((w0 >> 8) & 0xFF) as u8,
            ((w0 >> 20) & 0x0FFF) as u16,
            (w1 >> 28) & 0x0F
        ),
        (0x03, mid, 123, 0)
    );

    rx_m(&mut drv, 210, &addba_req(sta, PEER_B, 9, 0, 64, 55));
    let (c1, resp_b) = (
        mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX),
        addba_resp(PEER_B, sta, 9, 0, 0, 64),
    );
    drv.transmit_frame(&test_meta(220, 24, FrameFlags::NONE, resp_b.len()), &resp_b)
        .unwrap();
    assert_eq!((ba_h2c(c1).1 >> 28) & 0x0F, 1);
    let cd = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    rx_m(&mut drv, 230, &delba(sta, PEER_B, true, 0));
    let (dw0, dw1) = ba_h2c(cd);
    assert_eq!((dw0 & 0x01, (dw1 >> 28) & 0x0F), (0, 1));
    rx_m(&mut drv, 240, &addba_resp(sta, PEER_A, 1, 0, 0, 64)); // unsolicited while Idle -> ignored

    // 2. >=8 rpq_tx_done triggers 33B ADDBA Req on CH8 (12 Mbps, fallback on, non-zero seq).
    let mut d0 = df(PEER_A, sta, b"PRE_BA_DATA_0");
    d0[22..24].copy_from_slice(&(50u16 << 4).to_le_bytes());
    let dm = ht_meta(400, d0.len());
    let (_, ch8_pre) = trigger_ba(&mut drv, PEER_A, &d0, &dm, 300);
    assert_eq!(mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX), ch8_pre + 1);
    let (_, rwd, _, _, rb) = wd_mg(&mock, ch8_pre);
    assert_eq!(
        (
            rwd.ch_dma,
            rwd.data_rate,
            rwd.dis_data_fb,
            rb.len(),
            rb[24],
            rb[25]
        ),
        (Rtw89ChDma::Ch8Mgmt as u8, 0x006, false, 33, 3, 0)
    );
    assert!(le16(&rb, 22) >> 4 != 0 && le16(&rb, 27) == 0x1003 && le16(&rb, 31) >> 4 == 0);

    // 2b. Mismatched dialog_token AddbaResp must be ignored.
    rx_m(
        &mut drv,
        450,
        &addba_resp(sta, PEER_A, rb[26].wrapping_add(1), 0, 0, 64),
    );
    assert!(!tx_be(&mut drv, &dm, &d0).1.agg_en);

    // 3. Matching RX ADDBA Resp (amsdu=false: 0x1002) upgrades 0x0008->0x0088 QoS with gap-free SSN 0,1,2.
    rx_m(
        &mut drv,
        500,
        &addba_resp_param(sta, PEER_A, rb[26], 0, 0x1002),
    );
    for (exp_seq, up_seq) in [(0u16, 50u16), (1, 99), (2, 200)] {
        let mut f = df(PEER_A, sta, b"AMPDU_QOS_UPGRADE_PAYLOAD");
        f[22..24].copy_from_slice(&(up_seq << 4).to_le_bytes());
        let (_, w, _, _, s) = tx_be(&mut drv, &ht_meta(600 + u64::from(exp_seq), f.len()), &f);
        assert!(w.agg_en && s.len() == f.len() + 2);
        assert_eq!(
            (w.ampdu_num, w.ampdu_density, w.hdr_llc_len, w.sw_seq),
            (63, 5, 13, exp_seq)
        );
        assert_eq!(
            (le16(&s, 0), le16(&s, 22) >> 4, &s[24..26], &s[26..]),
            (0x0088, exp_seq, &[0u8, 0][..], &f[24..])
        );
    }

    // 3b. P0 #3 & P1 #5: ineligible frames & failed submit must NOT aggregate, corrupt, or leak SSN (next=3).
    let (mut fa, mut fm, mut fnm) = (
        df(PEER_A, sta, b"FOUR_ADDR"),
        df(PEER_A, sta, b"FRAG_MF"),
        df(PEER_A, sta, b"FRAG_N"),
    );
    fa[1] |= 0x03;
    fm[1] |= 0x04;
    fnm[22] |= 0x01;
    let mut tid5 = build_dot11_frame(0x0088, PEER_A, sta, AWDL_BSSID, b"\x05\x00TID5");
    tid5[22..24].copy_from_slice(&(77u16 << 4).to_le_bytes());
    let bads = [
        build_dot11_frame(0x0048, PEER_A, sta, AWDL_BSSID, &[]),
        build_dot11_frame(0x00C8, PEER_A, sta, AWDL_BSSID, &[0, 0]),
        fa,
        fm,
        fnm,
        tid5,
        build_dot11_frame(0x0088, PEER_A, sta, AWDL_BSSID, b"\x80\x00AMSDU"),
    ];
    for bad in &bads {
        let (_, w, _, _, s) = tx_be(&mut drv, &ht_meta(650, bad.len()), bad);
        assert!(!w.agg_en && s == *bad, "ineligible fc0={:#04x}", bad[0]);
    }
    mock.set_disconnected(true);
    assert!(drv.transmit_frame(&dm, &d0).is_err());
    mock.set_disconnected(false);
    let w3 = tx_be(&mut drv, &dm, &d0).1;
    assert!(w3.agg_en && w3.sw_seq == 3);

    // 4. RX DELBA disables TX BA immediately.
    rx_m(&mut drv, 700, &delba(sta, PEER_A, false, 0));
    let (_, wp, _, _, sp) = tx_be(&mut drv, &dm, &d0);
    assert!(!wp.agg_en && sp == d0);

    // 5. 16 consecutive RPQ failures auto-disable TX BA (PEER_B); Delayed-BA disables TX BA (peer_c).
    let (db, dmb) = (df(PEER_B, sta, b"PEER_B_FAIL_BA"), ht_meta(800, 38));
    let (mb, ch8_b) = trigger_ba(&mut drv, PEER_B, &db, &dmb, 810);
    rx_m(
        &mut drv,
        820,
        &addba_resp(sta, PEER_B, wd_mg(&mock, ch8_b).4[26], 0, 0, 64),
    );
    assert!(tx_be(&mut drv, &dmb, &db).1.agg_en);
    rpq_in(&mock, &[rpp_fail(mb, QSEL_BE, 0); 16], 830);
    drv.drain_rpq().unwrap();
    assert!(!tx_be(&mut drv, &dmb, &db).1.agg_en);

    let peer_c = [0x02, 0xCC, 0xCC, 0xCC, 0xCC, 0x03];
    let (dc, dmc) = (df(peer_c, sta, b"PEER_C_DELAYED_BA"), ht_meta(840, 41));
    let (_, ch8_c) = trigger_ba(&mut drv, peer_c, &dc, &dmc, 845);
    rx_m(
        &mut drv,
        850,
        &addba_resp_param(sta, peer_c, wd_mg(&mock, ch8_c).4[26], 0, 0x1001),
    );
    assert!(!tx_be(&mut drv, &dmc, &dc).1.agg_en);
    drv.stop().unwrap();
}

#[test]
fn p0_3_batched_tx_single_doorbell_and_partial_ring_full() {
    let (mock, mut drv) = open_started_driver();
    let sta = drv.station_mac();
    let pays: Vec<Vec<u8>> = (0..16u16)
        .map(|i| df(PEER_A, sta, format!("BATCH_{i:02}").as_bytes()))
        .collect();
    let metas: Vec<_> = pays
        .iter()
        .enumerate()
        .map(|(i, p)| ht_meta(1000 + i as u64, p.len()))
        .collect();
    let batch: Vec<_> = metas
        .iter()
        .copied()
        .zip(pays.iter().map(Vec::as_slice))
        .collect();

    let w_pre = mock.register_writes().len();
    assert_eq!(drv.transmit_frames_batch(&batch).unwrap(), 16);
    let log = mock.register_writes();
    let dbs: Vec<_> = log[w_pre..]
        .iter()
        .filter(|e| e.offset == regs::R_AX_ACH0_TXBD_IDX)
        .collect();
    assert_eq!(dbs.len(), 1, "16-frame batch must ring ACH0 doorbell ONCE");
    assert_eq!((dbs[0].width, dbs[0].value), (2, 16));
    for (i, p) in pays.iter().enumerate() {
        assert_eq!(&wd_be(&mock, i as u16).4, p);
    }
    drv.stop().unwrap();

    let (_, drv2) = open_init_driver(0x10_0000, &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let ad = PcieRadioAdapter::new(drv2);
    ad.start().unwrap();
    let big: Vec<_> = (0..(TX_BE_INFLIGHT_CAP as usize + 5))
        .map(|i| (metas[i % 16], pays[i % 16].as_slice()))
        .collect();
    let (sent, err) = ad.send_frames_batch(&big).expect_err("must hit RingFull");
    assert_eq!(sent, usize::from(TX_BE_INFLIGHT_CAP));
    assert!(matches!(err, RadioError::RingFull));
    let st = ad.snapshot_stats();
    assert_eq!(
        (st.tx_frames, st.tx_drops, st.tx_ring_overruns),
        (u64::from(TX_BE_INFLIGHT_CAP), 0, 1)
    );
    ad.stop().unwrap();
}

#[test]
fn p0_5_tight_awdl_rx_filter_vs_sniffer_mode() {
    let (mock, mut drv) = open_started_driver();
    let opt = mock.peek_reg32(regs::R_AX_RX_FLTR_OPT);
    assert_eq!(opt, regs::RX_FLTR_AWDL_MONITOR);
    // Sniffer off, unicast A1/UC CAM match ON, and MC/BC CAM filter bits OFF so mDNS (33:33:...)
    // and broadcast PSF (ff:ff:ff:ff:ff:ff) pass to host RXQ unhindered.
    assert_eq!(
        opt & (r::B_AX_SNIFFER_MODE
            | r::B_AX_A_BC
            | r::B_AX_A_MC
            | r::B_AX_A_BC_CAM_MATCH
            | r::B_AX_A_MC_LIST_CAM_MATCH),
        0
    );
    assert_eq!(
        opt & (r::B_AX_A_A1_MATCH | r::B_AX_A_UC_CAM_MATCH),
        r::B_AX_A_A1_MATCH | r::B_AX_A_UC_CAM_MATCH
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_CTRL_FLTR),
        regs::RX_FLTR_CTRL_NONE
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_MGNT_FLTR),
        regs::RX_FLTR_MGNT_ACTION_ONLY
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_DATA_FLTR),
        regs::RX_FLTR_DATA_ONLY
    );

    drv.set_sniffer_mode(true);
    drv.start().unwrap();
    assert_eq!(
        mock.peek_reg32(regs::R_AX_RX_FLTR_OPT),
        regs::RX_FLTR_AWDL_SNIFFER
    );
    assert_ne!(
        mock.peek_reg32(regs::R_AX_RX_FLTR_OPT) & r::B_AX_SNIFFER_MODE,
        0
    );
    for reg in [
        regs::R_AX_CTRL_FLTR,
        regs::R_AX_MGNT_FLTR,
        regs::R_AX_DATA_FLTR,
    ] {
        assert_eq!(mock.peek_reg32(reg), regs::RX_FLTR_FRAME_TO_HOST);
    }
    drv.stop().unwrap();
}

#[test]
fn rtl8852be_pcie_v0_bringup_efuse_tx_rx_rpq_and_teardown() {
    let p = chip_profile(PcieChipset::Rtl8852be);
    assert_eq!(*p, PROFILE_RTL8852BE);
    assert_eq!(
        (p.support_tier, p.mac_gen, p.txwd_fmt, p.rxd_fmt),
        (
            ChipSupportTier::BringupReady,
            MacGen::AxV0,
            TxWdFormat::V0,
            RxDescFormat::AxV1
        )
    );
    assert_eq!(
        (p.tx_wd_size, p.fwcmd_desc_size, p.no_rxbd_fs),
        (RTW89_TXWD_V0_FULL_SIZE, RTW89_FWCMD_TXDESC_V0_SIZE, false)
    );

    // Verify 8852B logical eFuse parsing (MAC at 0x400, rfe_type at 0xCA, xtal_k at 0xC9).
    let mut logical = vec![0xFFu8; p.efuse.logical_size];
    let mac_efuse = [0x02, 0x88, 0x52, 0xBE, 0x10, 0xEC];
    logical[p.efuse.mac_addr_off..p.efuse.mac_addr_off + 6].copy_from_slice(&mac_efuse);
    logical[p.efuse.channel_plan_off] = 0x7F;
    logical[p.efuse.xtal_k_off] = 0x4A;
    logical[p.efuse.rfe_type_off] = 0x05;
    logical[p.efuse.country_code_off..p.efuse.country_code_off + 2].copy_from_slice(b"US");
    logical[p.efuse.therm_a_off] = 0x24;
    logical[p.efuse.therm_a_off + 1] = 0x26;
    let parsed_efuse = parse_efuse_for_profile(p, &logical, true);
    assert!(parsed_efuse.valid);
    assert_eq!(parsed_efuse.mac_addr, mac_efuse);
    assert_eq!(
        (
            parsed_efuse.rfe_type,
            parsed_efuse.xtal_k,
            parsed_efuse.channel_plan,
            parsed_efuse.country_code,
            parsed_efuse.thermal_a,
            parsed_efuse.thermal_b
        ),
        (0x05, 0x4A, 0x7F, *b"US", 0x24, 0x26)
    );

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852be,
        0x4_0000,
    ));
    let mut drv = Rtw89PcieDriver::open(Arc::clone(&mock))
        .unwrap()
        .with_experimental(true);
    let info = drv.chip_info();
    assert_eq!(
        (
            info.name,
            info.vendor_id,
            info.device_id,
            info.support_tier,
            info.supports_he,
            info.supports_eht
        ),
        (
            "RTL8852BE",
            REALTEK_PCI_VENDOR_ID,
            RTL8852BE_PCI_DEVICE_ID,
            ChipSupportTier::BringupReady,
            true,
            false
        )
    );
    let caps = drv.capabilities();
    assert!(caps.supported_bands.contains(&Band::Band5Ghz));
    assert!(!caps.supported_bands.contains(&Band::Band6Ghz));

    // Reject wrong chipset firmware.
    let wrong_fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0x11; 4096]).unwrap();
    assert!(drv.init_and_load_firmware(&wrong_fw).is_err());

    let mfw = build_synthetic_mfw_image((0, 29, 29, 0), &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852be, mfw).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();

    // Verify V0 ring lengths, BDRAM, TX/RX_TRUNC_MODE, 192 KiB DLE, V0 HFC, and V0 LTE GNT
    // (must NOT touch V1 HFC 0x1700 or V1 GNT 0xDA10, and must NOT emit AxV1 BTC H2Cs).
    assert_eq!(p.txbd_clr1_all, B_AX_TXBD_CLR1_ALL_V0);
    for (reg, exp) in [
        (p.ach0.num, TX_BE_RING_LEN),
        (p.ch8.num, TX_MGMT_RING_LEN),
        (p.ch12.num, TX_FW_RING_LEN),
        (p.rxq.num, RX_RING_LEN),
        (p.rpq.num, RPQ_RING_LEN),
    ] {
        assert_eq!(mock.peek_reg16(reg), exp);
    }
    for bdram in [p.ach0.bdram, p.ch8.bdram, p.ch12.bdram] {
        let (reg, val) = bdram.expect("V0 chip uses BDRAM");
        assert_eq!(mock.peek_reg32(reg), val);
    }
    assert_eq!(
        mock.peek_reg32(p.init_cfg1) & (B_AX_TX_TRUNC_MODE_V0 | B_AX_RX_TRUNC_MODE_V0),
        B_AX_TX_TRUNC_MODE_V0 | B_AX_RX_TRUNC_MODE_V0
    );
    assert_ne!(mock.peek_reg32(R_AX_HCI_FUNC_EN_V0), 0);
    assert_ne!(mock.peek_reg32(R_AX_HCI_FC_CTRL_V0), 0);
    assert_eq!(mock.peek_reg32(R_AX_PUB_PAGE_CTRL1_V0), 446);
    assert_eq!(mock.peek_reg32(R_AX_PUB_PAGE_CTRL2_V0), 446);
    // 8852B 192 KiB DLE WDE QTA0 = 446/446 (0x01BE_01BE), NOT 8852C's 3228.
    assert_eq!(mock.peek_reg32(r::R_AX_WDE_QTA0_CFG), 0x01BE_01BE);
    // V0 must never write V1 HFC (0x1700) or V1 R_AX_GNT_SW_CTRL (0xDA48); uses LTE 0xDAF0/0xDAF4.
    assert!(
        !mock
            .register_writes()
            .iter()
            .any(|w| w.offset == r::R_AX_HCI_FC_CTRL_V1 || w.offset == 0xDA48)
    );
    assert!(mock.register_writes().iter().any(|w| w.offset == 0xDAF0));
    // Verify V0 24-byte CH12 FWCMD framing on slot 0 (FWHDR_DL) and NO incompatible AxV1 BTC H2C.
    assert_ch12_h2c_slot(&mock, 0, H2C_CL_MAC_FWDL, H2C_FUNC_MAC_FWHDR_DL);
    let ch12_after_init = mock.peek_reg16(p.ch12.idx);
    assert_eq!(ch12_after_init, 12); // 1 FWHDR + 1 chunk + 10 VIF H2Cs (0 BTC v101 H2Cs)

    // Verify exact `encode_txwd_v0` info1..info5 bitfield parity with `Rtw89TxWdV1::encode`.
    let sample_wd = Rtw89TxWdV1 {
        pkt_size: 256,
        wp_offset: 0,
        en_wd_info: true,
        ch_dma: Rtw89ChDma::Ch0Be as u8,
        hdr_llc_len: 13,
        wd_page: true,
        fw_dl: false,
        addr_info_nr: 1,
        mac_id: 2,
        tid_indicate: true,
        qsel: 0,
        bk: false,
        agg_en: true,
        sw_seq: 0x0123,
        use_rate: true,
        data_bw: 2,
        gi_ltf: 1,
        data_rate: 0x109,
        dis_data_fb: true,
        port: 1,
        ldpc: true,
        stbc: true,
        data_retry_lowest_rate: 0x008,
        ampdu_num: 63,
        tx_cnt_lmt_en: true,
        tx_cnt_lmt: 4,
        ampdu_density: 5,
        rts_en: true,
        hw_rts_en: true,
        sw_define: 0x0A,
    };
    let v0_bytes = encode_txwd_v0(&sample_wd);
    let v1_bytes = sample_wd.encode();
    // `info1..info5` (`v0[28..48]` vs `v1[36..56]`) share identical upstream `struct rtw89_txwd_info`.
    assert_eq!(&v0_bytes[28..48], &v1_bytes[36..56]);
    assert_eq!(&v0_bytes[36..40], &[0, 0, 0, 0]); // info3 == 0

    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(mock.peek_reg8(p.wmac_rfmod) & 0x03, 2);
    drv.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    assert_eq!(mock.peek_reg8(p.wmac_rfmod) & 0x03, 0);
    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    // BTC H2C helpers are no-ops on AxV0 (CH12 index unchanged across channel switches & RFK).
    drv.send_btc_rfk_h2c(true, 149).unwrap();
    assert_eq!(mock.peek_reg16(p.ch12.idx), ch12_after_init);

    drv.start().unwrap();
    assert_ne!(mock.peek_reg32(p.haxi_himr00), 0);

    let sta = drv.station_mac();
    let exp_v0_wd =
        (RTW89_TXWD_V0_FULL_SIZE + RTW89_PCI_TXWP_INFO_SIZE + RTW89_PCI_TXADDR_INFO_V0_SIZE) as u16;
    let mgmt = mf([0xFF; 6], sta, b"RTL8852BE_V0_AWDL_PSF");
    drv.transmit_frame(&act_meta(10_000, mgmt.len()), &mgmt)
        .unwrap();
    let (mbd, mwd, mwp, mai, mpay) = wd_mg(&mock, 0);
    assert_eq!(
        (mbd.length, mwd.ch_dma),
        (exp_v0_wd, Rtw89ChDma::Ch8Mgmt as u8)
    );
    assert!(mwd.wd_page && mwp.is_valid() && mai.len() == 1 && mai[0].last_segment && mpay == mgmt);

    let data = df(PEER_A, sta, b"RTL8852BE_V0_UNICAST_DATA");
    drv.transmit_frame(&ht_meta(11_000, data.len()), &data)
        .unwrap();
    let (bbd, bwd, bwp, bai, bpay) = wd_be(&mock, 0);
    assert_eq!(
        (bbd.length, bwd.ch_dma),
        (exp_v0_wd, Rtw89ChDma::Ch0Be as u8)
    );
    assert!(bwd.wd_page && bwp.is_valid() && bai.len() == 1 && bpay == data);
    assert!(bwd.tx_cnt_lmt_en && bwd.tx_cnt_lmt == 4 && bwd.data_retry_lowest_rate == 0x008);

    // RX & RPQ roundtrip on V0 rings.
    rx_in(&mock, act_meta(12_000, mgmt.len()), &mgmt);
    let rxf = drv.receive_frames().unwrap();
    assert_eq!((rxf.len(), rxf[0].payload.as_slice()), (1, mgmt.as_slice()));
    rpq_in(
        &mock,
        &[
            rpp_ok(0, QSEL_MGMT, mwp.seq()),
            rpp_ok(0, QSEL_BE, bwp.seq()),
        ],
        13_000,
    );
    assert_eq!(drv.drain_rpq().unwrap(), 2);

    // Suspend-safe V0 teardown.
    drv.stop().unwrap();
    assert_eq!(mock.peek_reg32(p.haxi_himr00), 0);
    assert_eq!(mock.peek_reg32(p.haxi_himr10.unwrap()), 0);
    assert_ne!(mock.peek_reg32(p.dma_stop1_reg) & B_AX_STOP_PCIEIO_V0, 0);
    assert_eq!(
        mock.peek_reg32(p.init_cfg1) & (B_AX_TXHCI_EN_V0 | B_AX_RXHCI_EN_V0),
        0
    );
    assert_eq!(mock.peek_reg32(p.haxi_hisr00), 0xFFFF_FFFF);
    assert_eq!(mock.peek_reg32(p.haxi_hisr10.unwrap()), 0xFFFF_FFFF);
    assert_eq!(
        mock.peek_reg32(p.scoreboard_reg) & 0x00FF_FFFF,
        BTC_WSCB_WL_OFF
    );
    assert_eq!(mock.active_dma_count(), 0);
    assert!(mock.reset_dma_calls() >= 1);
}

#[test]
fn rtl8922ae_be_mac_v2_bringup_efuse_tx_rx_rpq_and_teardown() {
    let p = chip_profile(PcieChipset::Rtl8922ae);
    assert_eq!(*p, PROFILE_RTL8922AE);
    assert_eq!(
        (
            p.support_tier,
            p.mac_gen,
            p.txwd_fmt,
            p.rxd_fmt,
            p.no_rxbd_fs
        ),
        (
            ChipSupportTier::BringupReady,
            MacGen::Be,
            TxWdFormat::V2,
            RxDescFormat::BeV2,
            true
        )
    );

    // Verify AX <-> BE hardware rate translation roundtrip across OFDM, HT, VHT 1SS/2SS, HE 1SS/2SS.
    for ax_rate in [
        0x004u16, 0x008, 0x080, 0x087, 0x104, 0x109, 0x119, 0x189, 0x199,
    ] {
        let be = ax_to_be_hw_rate(ax_rate);
        assert_eq!(be_to_ax_hw_rate(be), ax_rate);
    }

    // 128 KiB BAR maps BE CMAC registers (0x10000..0x1142C) as well as HAXI (0xB000..0xB420).
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8922ae,
        0x2_0000,
    ));
    // Populate BE direct MMIO PCIe MAC at 0x3104..0x3109.
    let expected_mac = [0x02, 0x89, 0x22, 0xAE, 0x10, 0xEC];
    let mmio_reg = p.efuse.pcie_mac_mmio_reg.expect("BE has MMIO MAC reg");
    mock.poke_reg32(
        mmio_reg,
        u32::from_le_bytes(expected_mac[0..4].try_into().unwrap()),
    );
    mock.poke_reg32(
        mmio_reg + 4,
        u32::from_le_bytes([expected_mac[4], expected_mac[5], 0, 0]),
    );

    // Verify BE RF eFuse logical map + MMIO MAC helper.
    let mut drv = Rtw89PcieDriver::open(Arc::clone(&mock))
        .unwrap()
        .with_experimental(true);
    let mmio = drv.mmio_adapter();
    assert_eq!(
        read_efuse_mac_mmio_be(&mmio, mmio_reg).unwrap(),
        expected_mac
    );
    let mut be_logical = vec![0xFFu8; p.efuse.logical_size];
    be_logical[p.efuse.xtal_k_off] = 0x55;
    be_logical[p.efuse.rfe_type_off] = 0x01;
    be_logical[p.efuse.therm_a_off] = 0x20;
    be_logical[p.efuse.therm_a_off + 1] = 0x22;
    let be_efuse = parse_efuse_for_profile(p, &be_logical, true);
    assert_eq!(
        (
            be_efuse.rfe_type,
            be_efuse.xtal_k,
            be_efuse.thermal_a,
            be_efuse.thermal_b
        ),
        (0x01, 0x55, 0x20, 0x22)
    );

    // Verify BE profile hardware constants (rxbd_mode_bit, pcie_himr0, eFuse autoload BIT(11)).
    assert_eq!(p.rxbd_mode_bit, B_BE_RXQ_RXBD_MODE_MASK);
    assert_eq!(p.pcie_himr0, Some((0x30B0, B_BE_HCI_AXIDMA_INT_EN0)));
    assert_eq!(
        (p.efuse.physical_size, p.efuse.autoload_ok_bit),
        (0x1300, 1 << 11)
    );

    // Verify BE `R_BE_HAXI_INIT_CFG1` mock preserves BIT(6) (`B_BE_RXDMA_ALIGN64B_EN`).
    mock.write32(p.init_cfg1, 1 << 6).unwrap();
    assert_eq!(mock.peek_reg32(p.init_cfg1) & (1 << 6), 1 << 6);

    let mfw = build_synthetic_mfw_image((0, 35, 36, 0), &[(0x0010_0000, 2, &[0x3Cu8; 1024])]);
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8922ae, mfw).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();

    // Verify BE pre-init stopped CH0/CH1 (`B_BE_TX_STOP1_MASK` = 0x7FFF on 0xB010).
    assert!(mock.register_writes().iter().any(
        |w| w.offset == p.dma_stop1_reg && (w.value & B_BE_TX_STOP1_MASK) == B_BE_TX_STOP1_MASK
    ));
    // Verify BE WCPU FWDL used BE bits (BIT(9) enable, BIT(0)|BIT(1) ready, GENMASK(29,26) == 3).
    let be_fw_ctrl = mock.peek_reg32(p.wcpu_fw_ctrl);
    assert_ne!(be_fw_ctrl & B_BE_WLANCPU_FWDL_EN, 0);
    assert_eq!(
        be_fw_ctrl & (B_BE_DLFW_PATH_RDY | B_BE_H2C_PATH_RDY),
        B_BE_DLFW_PATH_RDY | B_BE_H2C_PATH_RDY
    );
    assert_eq!(
        ((be_fw_ctrl & B_BE_WCPU_FWDL_STATUS_MASK) >> B_BE_WCPU_FWDL_STATUS_SHIFT) as u8,
        BE_FWDL_STATUS_INIT_RDY
    );

    // Verify BE HAXI ring registers (0xB100..0xB160), no BDRAM, BE CMAC & 1-bit RX filters, V2 CH12.
    for (reg, exp) in [
        (p.ach0.num, TX_BE_RING_LEN),
        (p.ch8.num, TX_MGMT_RING_LEN),
        (p.ch12.num, TX_FW_RING_LEN),
        (p.rxq.num, RX_RING_LEN),
        (p.rpq.num, RPQ_RING_LEN),
    ] {
        assert_eq!(mock.peek_reg16(reg), exp);
    }
    assert!(p.ach0.bdram.is_none() && p.ch8.bdram.is_none() && p.ch12.bdram.is_none());
    assert_eq!(
        mock.peek_reg32(p.init_cfg1) & (B_BE_TXDMA_EN | B_BE_RXDMA_EN),
        B_BE_TXDMA_EN | B_BE_RXDMA_EN
    );
    assert_eq!(mock.peek_reg32(p.cmac_func_en), p.cmac_func_en_val);
    assert_eq!(mock.peek_reg32(p.rx_fltr_opt), regs::RX_FLTR_AWDL_MONITOR);
    assert_eq!(mock.peek_reg32(p.ctrl_fltr), BE_RX_FLTR_CTRL_NONE);
    assert_eq!(mock.peek_reg32(p.mgnt_fltr), BE_RX_FLTR_MGNT_ACTION_ONLY);
    assert_eq!(mock.peek_reg32(p.data_fltr), BE_RX_FLTR_DATA_ONLY);
    assert_ch12_h2c_slot(&mock, 0, H2C_CL_MAC_FWDL, H2C_FUNC_MAC_FWHDR_DL);
    // BE must NOT emit incompatible 2-byte `cxhdr` AxV1 BTC H2C commands on CH12.
    let be_ch12_after_init = mock.peek_reg16(p.ch12.idx);
    assert_eq!(be_ch12_after_init, 5); // 1 FWHDR + 1 chunk + 3 BE VIF H2Cs (0 BTC v101 H2Cs)

    // Tune 5 GHz AWDL channels and verify BE WMAC_RFMOD (0x10010).
    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(mock.peek_reg8(R_BE_WMAC_RFMOD) & 0x07, 2);
    drv.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(mock.peek_reg8(R_BE_WMAC_RFMOD) & 0x07, 2);
    assert_eq!(mock.peek_reg16(p.ch12.idx), be_ch12_after_init);

    // Sniffer mode uses BE 16-bit 0xFFFF subtype masks, then restore tight AWDL filter.
    drv.set_sniffer_mode(true);
    drv.start().unwrap();
    assert_eq!(mock.peek_reg32(p.mgnt_fltr), BE_RX_FLTR_FRAME_TO_HOST);
    assert_eq!(mock.peek_reg32(p.data_fltr), BE_RX_FLTR_FRAME_TO_HOST);
    drv.set_sniffer_mode(false);
    drv.start().unwrap();
    assert_eq!(mock.peek_reg32(p.mgnt_fltr), BE_RX_FLTR_MGNT_ACTION_ONLY);
    assert_eq!(mock.peek_reg32(p.data_fltr), BE_RX_FLTR_DATA_ONLY);
    assert_eq!(
        mock.peek_reg32(p.pcie_himr0.unwrap().0),
        B_BE_HCI_AXIDMA_INT_EN0
    );
    assert_ne!(mock.peek_reg32(p.pcie_dma_himr.unwrap().0), 0);
    assert_ne!(mock.peek_reg32(p.haxi_himr00), 0);

    // Non-mock BE eFuse reader checks BIT(11) autoload & MMIO MAC without physical-as-logical corruption.
    struct BeNonMockMmio {
        autoload: u16,
        mac: [u8; 6],
    }
    impl Rtw89Mmio for BeNonMockMmio {
        fn is_mock(&self) -> bool {
            false
        }
        fn bar_length(&self) -> u64 {
            0x2_0000
        }
        fn read8(&self, offset: u32) -> justdrop_radio_pcie::Result<u8> {
            Ok(match offset {
                0x3104..=0x3109 => self.mac[(offset - 0x3104) as usize],
                _ => 0xAA,
            })
        }
        fn read16(&self, offset: u32) -> justdrop_radio_pcie::Result<u16> {
            Ok(match offset {
                0x000A => self.autoload,
                0x3104 => u16::from_le_bytes([self.mac[0], self.mac[1]]),
                0x3106 => u16::from_le_bytes([self.mac[2], self.mac[3]]),
                0x3108 => u16::from_le_bytes([self.mac[4], self.mac[5]]),
                _ => 0xAAAA,
            })
        }
        fn read32(&self, offset: u32) -> justdrop_radio_pcie::Result<u32> {
            Ok(match offset {
                0x3104 => u32::from_le_bytes(self.mac[0..4].try_into().unwrap()),
                0x3108 => u32::from_le_bytes([self.mac[4], self.mac[5], 0, 0]),
                _ => 0xAAAA_AAAA,
            })
        }
        fn write8(&self, _offset: u32, _value: u8) -> justdrop_radio_pcie::Result<()> {
            Ok(())
        }
        fn write16(&self, _offset: u32, _value: u16) -> justdrop_radio_pcie::Result<()> {
            Ok(())
        }
        fn write32(&self, _offset: u32, _value: u32) -> justdrop_radio_pcie::Result<()> {
            Ok(())
        }
        fn write32_mask(
            &self,
            _offset: u32,
            _mask: u32,
            _data: u32,
        ) -> justdrop_radio_pcie::Result<()> {
            Ok(())
        }
        fn batch_write32(&self, _ops: &[(u32, u32)]) -> justdrop_radio_pcie::Result<()> {
            Ok(())
        }
        fn delay_us(&self, _us: u32) {}
    }
    let be_ok = read_efuse_for_chip(
        &BeNonMockMmio {
            autoload: 1 << 11,
            mac: expected_mac,
        },
        PcieChipset::Rtl8922ae,
    )
    .unwrap();
    assert!(be_ok.valid);
    assert_eq!(be_ok.mac_addr, expected_mac);
    assert_ne!(be_ok.rfe_type, 0xAA); // never corrupted by raw physical dump bytes
    let be_ax_bit_only = read_efuse_for_chip(
        &BeNonMockMmio {
            autoload: 1 << 5, // AX bit only, NOT BE BIT(11)
            mac: expected_mac,
        },
        PcieChipset::Rtl8922ae,
    )
    .unwrap();
    assert!(!be_ax_bit_only.valid);

    let sta = drv.station_mac();
    let exp_v2_wd =
        (RTW89_TXWD_V2_FULL_SIZE + RTW89_PCI_TXWP_INFO_SIZE + RTW89_PCI_TXADDR_INFO_V1_SIZE) as u16;
    let mgmt = mf([0xFF; 6], sta, b"RTL8922AE_V2_AWDL_PSF");
    drv.transmit_frame(&act_meta(20_000, mgmt.len()), &mgmt)
        .unwrap();
    let (mbd, mwd, mwp, mai, mpay) = wd_mg(&mock, 0);
    assert_eq!(
        (mbd.length, mwd.ch_dma),
        (exp_v2_wd, Rtw89ChDma::Ch8Mgmt as u8)
    );
    assert!(mwd.wd_page && mwp.is_valid() && mai.len() == 1 && mai[0].last_segment && mpay == mgmt);

    let data = df(PEER_A, sta, b"RTL8922AE_V2_UNICAST_DATA");
    drv.transmit_frame(&ht_meta(21_000, data.len()), &data)
        .unwrap();
    let (bbd, bwd, bwp, bai, bpay) = wd_be(&mock, 0);
    assert_eq!(
        (bbd.length, bwd.ch_dma),
        (exp_v2_wd, Rtw89ChDma::Ch0Be as u8)
    );
    assert!(bwd.wd_page && bwp.is_valid() && bai.len() == 1 && bpay == data);

    // BE RX V2 (40B long RXD, fs=false/ls=true per no_rxbd_fs=true) + BE RPQ V2 reclamation.
    let mut rx_meta = test_meta(
        22_000,
        433,
        FrameFlags::VHT | FrameFlags::SHORT_GI,
        data.len(),
    );
    rx_meta.channel = 44;
    rx_in(&mock, rx_meta, &data);
    let rxf = drv.receive_frames().unwrap();
    assert_eq!(
        (rxf.len(), rxf[0].payload.as_slice(), rxf[0].meta.channel),
        (1, data.as_slice(), 44)
    );
    rpq_in(
        &mock,
        &[
            rpp_ok(0, QSEL_MGMT, mwp.seq()),
            rpp_ok(0, QSEL_BE, bwp.seq()),
        ],
        23_000,
    );
    assert_eq!(drv.drain_rpq().unwrap(), 2);

    // Suspend-safe BE teardown.
    drv.stop().unwrap();
    assert_eq!(mock.peek_reg32(p.pcie_himr0.unwrap().0), 0);
    assert_eq!(mock.peek_reg32(p.pcie_dma_himr.unwrap().0), 0);
    assert_eq!(mock.peek_reg32(p.haxi_himr00), 0);
    assert_eq!(mock.peek_reg32(p.rx_fltr_opt), 0);
    assert_eq!(mock.peek_reg32(p.dma_stop1_reg), p.dma_stop1_all_mask);
    let be_cfg = mock.peek_reg32(p.init_cfg1);
    assert_eq!(be_cfg & (B_BE_TXDMA_EN | B_BE_RXDMA_EN), 0);
    assert_ne!(be_cfg & B_BE_STOP_AXI_MST, 0);
    assert_eq!(mock.peek_reg32(p.pcie_hisr0.unwrap()), 0xFFFF_FFFF);
    assert_eq!(mock.peek_reg32(p.pcie_dma_hisr.unwrap()), 0xFFFF_FFFF);
    assert_eq!(mock.peek_reg32(p.haxi_hisr00), 0xFFFF_FFFF);
    assert_eq!(
        mock.peek_reg32(p.scoreboard_reg) & 0x00FF_FFFF,
        BTC_WSCB_WL_OFF
    );
    assert_eq!(mock.active_dma_count(), 0);
    assert!(mock.reset_dma_calls() >= 1);
}

#[test]
fn rtl8852ce_btc_h2c_lifecycle_and_scoreboard_transitions() {
    // 1 section (1024B): slot 0 = FWHDR_DL, slot 1 = chunk, slots 2..=11 = 10 VIF H2Cs,
    // slots 12..=14 = BTC INIT / CTRL / ROLE.
    let (mock, mut drv) = open_init_driver(0x4_0000, &[(0x0010_0000, 2, &[0xA5u8; 1024])]);
    assert_eq!(*drv.profile(), PROFILE_RTL8852CE);

    // Verify upstream `coex.h` BTC_ANT_SHARED = 0, BTC_ANT_DEDICATED = 1 (not inverted).
    assert_eq!(
        build_h2c_btc_init_payload(0x05, 0, true, true)[2],
        BTC_ANT_SHARED
    );
    assert_eq!(
        build_h2c_btc_init_payload(0x05, 0, false, true)[2],
        BTC_ANT_DEDICATED
    );

    // 1. Verify initial BTC H2C commands emitted on CH12 (INIT, CTRL always_freerun, ROLE 5G ch149).
    let init_pl = assert_ch12_h2c_cat_slot(
        &mock,
        12,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (init_pl[0], init_pl[1], init_pl[2], init_pl.len()),
        (CXDRVINFO_INIT, 12, BTC_ANT_SHARED, 14)
    );
    let ctrl_pl = assert_ch12_h2c_cat_slot(
        &mock,
        13,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (ctrl_pl[0], ctrl_pl[1], ctrl_pl[2], ctrl_pl.len()),
        (CXDRVINFO_CTRL, 4, 0x04, 6) // always_freerun = BIT(2)
    );
    let role_init = assert_ch12_h2c_cat_slot(
        &mock,
        14,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (role_init[0], role_init[1], role_init.len()),
        (CXDRVINFO_ROLE, 56, 58)
    );
    assert_eq!(role_init[2], 1); // connect_cnt = 1
    assert_eq!(role_init[3], BTC_WLINK_V0_5G);
    assert_eq!(role_init[9], 149); // primary channel 149

    // Hardware WL->BT scoreboard reflects 5 GHz high-band active state with toggle bit set.
    let scb_reg = PROFILE_RTL8852CE.scoreboard_reg;
    let scb_5g = mock.peek_reg32(scb_reg);
    assert_ne!(scb_5g & (1 << 31), 0);
    assert_eq!(
        scb_5g & (BTC_WSCB_ACTIVE | BTC_WSCB_ON | BTC_WSCB_5GHICH),
        BTC_WSCB_ACTIVE | BTC_WSCB_ON | BTC_WSCB_5GHICH
    );

    // 2. Switch to 2.4 GHz ch6 -> emits CXDRVINFO_ROLE (2G_STA) and clears 5GHICH scoreboard bit.
    let slot_2g = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    drv.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    let role_2g = assert_ch12_h2c_cat_slot(
        &mock,
        slot_2g,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (role_2g[0], role_2g[2], role_2g[3], role_2g[9]),
        (CXDRVINFO_ROLE, 1, BTC_WLINK_V0_2G_STA, 6)
    );
    let scb_2g = mock.peek_reg32(scb_reg);
    assert_eq!(
        scb_2g & (BTC_WSCB_ACTIVE | BTC_WSCB_ON),
        BTC_WSCB_ACTIVE | BTC_WSCB_ON
    );
    assert_eq!(scb_2g & BTC_WSCB_5GHICH, 0);

    // 3. Switch back to 5 GHz high-band ch149 @ 80 MHz -> restores 5G link mode and 5GHICH bit.
    let slot_149 = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    let role_149 = assert_ch12_h2c_cat_slot(
        &mock,
        slot_149,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (role_149[0], role_149[2], role_149[3], role_149[9]),
        (CXDRVINFO_ROLE, 1, BTC_WLINK_V0_5G, 149)
    );
    assert_ne!(mock.peek_reg32(scb_reg) & BTC_WSCB_5GHICH, 0);

    // 4. Verify BTC RFK start/stop H2C notifications + NOLINK role payload format.
    let slot_rfk_start = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    drv.send_btc_rfk_h2c(true, 149).unwrap();
    let rfk_start = assert_ch12_h2c_cat_slot(
        &mock,
        slot_rfk_start,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (rfk_start[0], rfk_start[1], rfk_start[2] & 0x03),
        (CXDRVINFO_RFK, 4, BTC_WRFK_START)
    );

    let slot_rfk_stop = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    drv.send_btc_rfk_h2c(false, 149).unwrap();
    let rfk_stop = assert_ch12_h2c_cat_slot(
        &mock,
        slot_rfk_stop,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (rfk_stop[0], rfk_stop[1], rfk_stop[2] & 0x03),
        (CXDRVINFO_RFK, 4, BTC_WRFK_STOP)
    );

    let slot_nolink = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    drv.send_btc_role_h2c(false, 149, ChannelBandwidth::Mhz80)
        .unwrap();
    let role_off = assert_ch12_h2c_cat_slot(
        &mock,
        slot_nolink,
        H2C_CAT_OUTSRC,
        H2C_CL_BTC_SET,
        H2C_FUNC_BTC_SET_DRV_INFO,
    );
    assert_eq!(
        (role_off[0], role_off[2], role_off[3]),
        (CXDRVINFO_ROLE, 0, BTC_WLINK_V0_NOLINK)
    );

    // 5. Stop -> emits CXDRVINFO_ROLE NOLINK on CH12 and clears WL->BT scoreboard to WL_OFF.
    let slot_stop = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    drv.stop().unwrap();
    assert_eq!(
        mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX),
        (slot_stop + 1) % TX_FW_RING_LEN
    );
    let scb_off = mock.peek_reg32(scb_reg);
    assert_ne!(scb_off & (1 << 31), 0);
    assert_eq!(scb_off & 0x00FF_FFFF, BTC_WSCB_WL_OFF);
}

#[test]
fn suspend_safe_teardown_quiesces_dma_masks_irqs_clears_hisr_and_is_idempotent() {
    let (mock, mut drv) = open_started_driver();
    let log_start = mock.register_writes().len();

    drv.stop().unwrap();

    let writes = mock.register_writes();
    let stop_writes = &writes[log_start..];
    let first_pos = |reg: u32, val_pred: &dyn Fn(u32) -> bool| -> usize {
        stop_writes
            .iter()
            .position(|e| e.offset == reg && val_pred(e.value))
            .unwrap_or_else(|| panic!("expected write to {reg:#x} during stop"))
    };

    let pos_scb_off = first_pos(PROFILE_RTL8852CE.scoreboard_reg, &|v| {
        (v & 0x00FF_FFFF) == BTC_WSCB_WL_OFF && (v & (1 << 31)) != 0
    });
    let pos_himr_v1 = first_pos(regs::R_AX_PCIE_HIMR00_V1, &|v| v == 0);
    let pos_himr_00 = first_pos(regs::R_AX_PCIE_HIMR00, &|v| v == 0);
    let pos_himr_10 = first_pos(r::R_AX_HAXI_HIMR10, &|v| v == 0);
    let pos_dma_stop1 = first_pos(regs::R_AX_PCIE_DMA_STOP1, &|v| v == regs::PCIE_DMA_STOP_ALL);
    let pos_hci_clr = first_pos(regs::R_AX_PCIE_INIT_CFG1, &|v| {
        (v & (regs::B_AX_TXHCI_EN | regs::B_AX_RXHCI_EN)) == 0 && (v & regs::B_AX_STOP_PCIEIO) == 0
    });
    let pos_axi_stop = first_pos(regs::R_AX_PCIE_INIT_CFG1, &|v| {
        (v & regs::B_AX_STOP_PCIEIO) != 0
    });
    let pos_hisr_v1 = first_pos(regs::R_AX_PCIE_HISR00_V1, &|v| v == 0xFFFF_FFFF);
    let pos_hisr_00 = first_pos(regs::R_AX_PCIE_HISR00, &|v| v == 0xFFFF_FFFF);
    let pos_hisr_10 = first_pos(PROFILE_RTL8852CE.haxi_hisr10.unwrap(), &|v| {
        v == 0xFFFF_FFFF
    });

    // Strict suspend-safe ordering:
    // 1. BTC WL_OFF before masking IRQs & stopping DMA
    assert!(pos_scb_off < pos_himr_v1);
    assert!(
        pos_himr_v1 < pos_dma_stop1 && pos_himr_00 < pos_dma_stop1 && pos_himr_10 < pos_dma_stop1
    );
    // 2. DMA channel stop + TX/RX HCI disable before STOP_AXI_MST & HISR ack
    assert!(pos_dma_stop1 < pos_hci_clr && pos_hci_clr < pos_axi_stop);
    assert!(pos_axi_stop < pos_hisr_v1 && pos_axi_stop < pos_hisr_00 && pos_axi_stop < pos_hisr_10);
    assert_eq!((mock.active_dma_count(), mock.reset_dma_calls()), (0, 1));

    // Second stop() + Drop are idempotent and must not ring CH12 again after de-init.
    let ch12_after_stop1 = mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX);
    drv.stop().unwrap();
    assert_eq!(mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX), ch12_after_stop1);
    assert_eq!(mock.active_dma_count(), 0);
    drop(drv);
    assert_eq!(mock.peek_reg16(regs::R_AX_CH12_TXBD_IDX), ch12_after_stop1);
    assert_eq!(mock.peek_reg32(regs::R_AX_PCIE_HIMR00_V1), 0);
    assert_ne!(
        mock.peek_reg32(regs::R_AX_PCIE_INIT_CFG1) & regs::B_AX_STOP_PCIEIO,
        0
    );
    assert_eq!(mock.active_dma_count(), 0);
}

#[test]
fn rtl8821ae_phase0_32bit_dma_guard_and_phase1_readonly_probe() {
    use justdrop_radio_pcie::{
        RTL8821AE_PCI_DEVICE_ID, RTLWIFI_8821AE_FW_PATH, RTLWIFI_8821AE_FW_SHA256,
        probe_rtl8821ae_hardware,
    };

    // Catalog lookup & metadata
    let entry = lookup_pcie_device(REALTEK_PCI_VENDOR_ID, RTL8821AE_PCI_DEVICE_ID)
        .expect("RTL8821AE must be registered in experimental PCIe catalog");
    assert_eq!(entry.chipset, PcieChipset::Rtl8821ae);
    assert_eq!(entry.chipset.family(), "rtlwifi");
    assert!(entry.chipset.requires_32bit_dma());
    assert!(entry.chipset.is_experimental());

    // Verified upstream firmware specification
    let fw_spec = FirmwareSpec::default_for_chipset(PcieChipset::Rtl8821ae);
    assert_eq!(fw_spec.relative_path, RTLWIFI_8821AE_FW_PATH);
    assert!(
        fw_spec
            .allowed_sha256
            .contains(&RTLWIFI_8821AE_FW_SHA256.to_string())
    );

    // Rtw89PcieDriver must explicitly reject RTL8821AE rather than mis-driving rtw89 registers
    let mock_for_reject = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
    assert!(Rtw89PcieDriver::open(mock_for_reject).is_err());

    // Phase 0: 32-bit DMA guard accepts < 4 GiB and rejects >= 4 GiB
    let mock_8821 = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
    let alloc32 = mock_8821.alloc_dma_32bit(4096, 4096, 0).unwrap();
    assert!(alloc32.device_addr + alloc32.size as u64 <= (1u64 << 32));
    mock_8821.free_dma(alloc32.handle).unwrap();

    // High 64-bit transport (RTL8852CE mock starts at 0x1_0000_0000) must be rejected by alloc_dma_32bit
    let mock_64 = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8852ce);
    assert!(mock_64.alloc_dma_32bit(4096, 4096, 0).is_err());
    assert_eq!(
        mock_64.active_dma_count(),
        0,
        "rejected >=4 GiB allocation must be freed immediately"
    );

    // Phase 1: Zero-DMA read-only hardware probe reads SYS_CFG + eFuse MAC cleanly
    let probe = probe_rtl8821ae_hardware(&mock_8821).unwrap();
    assert_eq!(probe.vendor_id, REALTEK_PCI_VENDOR_ID);
    assert_eq!(probe.device_id, RTL8821AE_PCI_DEVICE_ID);
    assert_eq!(probe.bar_length, 0x4000);
    assert_eq!(probe.chip_cut, 1);
    assert!(probe.vendor_umc);
    assert_eq!(
        probe.efuse.mac_address_display.as_deref(),
        Some("02:00:88:21:AE:01")
    );
    assert_eq!(mock_8821.active_dma_count(), 0);
}

#[test]
fn rtl8821ae_phase2_bringup_channel_tuning_and_32bit_dma_rings() {
    use justdrop_radio_pcie::{
        RTL8821AE_RX_RING_LEN, RTL8821AE_TX_BE_RING_LEN, RTL8821AE_TX_MGMT_RING_LEN,
        Rtl8821aePcieDriver, build_synthetic_rtl8821ae_fw_image, rtl8821ae_regs,
    };

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8821ae,
    ));
    let mut drv = Rtl8821aePcieDriver::open(Arc::clone(&mock)).unwrap();
    assert_eq!(drv.chipset(), PcieChipset::Rtl8821ae);
    assert_eq!(drv.chip_info().tx_desc_size, 64);
    assert_eq!(drv.chip_info().rx_desc_size, 32);
    assert_eq!(drv.station_mac(), [0x02, 0x00, 0x88, 0x21, 0xAE, 0x01]);

    // Wrong chipset firmware must be rejected cleanly.
    let wrong_fw = VerifiedPcieFirmware::synthetic_for_mock(
        PcieChipset::Rtl8852ce,
        build_synthetic_mfw_image((0, 27, 122, 0), &[(0x0010_0000, 1, &[0x11; 1024])]),
    )
    .unwrap();
    assert!(drv.init_and_load_firmware(&wrong_fw).is_err());

    // Multi-page synthetic 8051 firmware (header + 4608B = 2 pages across REG_MCUFWDL_PAGE).
    let fw_bytes = build_synthetic_rtl8821ae_fw_image(29, 3, &[0x90u8; 4608]);
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8821ae, fw_bytes).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();
    let hdr = drv.firmware_header().expect("parsed 8051 header");
    assert_eq!(hdr.version, 29);
    assert_eq!(hdr.subversion, 3);
    assert_ne!(
        mock.peek_reg32(rtl8821ae_regs::REG_MCUFWDL) & rtl8821ae_regs::MCUFWDL_WINTINI_RDY,
        0
    );

    // Tune AWDL 5 GHz ch 149 @ 80 MHz -> center channel 155, RF BW bits = 0x000.
    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    let rf18_149 = mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
    assert_eq!(rf18_149 & 0xFF, 155);
    assert_eq!(rf18_149 & 0xC00, 0x000);
    assert_eq!(
        mock.peek_reg8(rtl8821ae_regs::REG_CCK_CHECK),
        rtl8821ae_regs::CCK_CHECK_5GHZ
    );

    // Tune AWDL 5 GHz ch 44 @ 80 MHz -> center channel 42, DATA_SEC = (9 << 4) | 1 = 0x91.
    drv.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    let rf18_44 = mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
    assert_eq!(rf18_44 & 0xFF, 42);
    assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_DATA_SEC), 0x91);

    // Tune 2.4 GHz ch 6 @ 20 MHz -> center channel 6, RF BW bits = 0xC00, CCK_CHECK = 0.
    drv.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    let rf18_6 = mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
    assert_eq!(rf18_6 & 0xFF, 6);
    assert_eq!(rf18_6 & 0xC00, 0xC00);
    assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_CCK_CHECK), 0);

    // Start allocates all 32-bit rings + 4 KiB slot buffers (60 handles <= 64) strictly < 4 GiB.
    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    drv.start().unwrap();
    let expected_handles = 1
        + RTL8821AE_RX_RING_LEN
        + 1
        + RTL8821AE_TX_MGMT_RING_LEN
        + 1
        + RTL8821AE_TX_BE_RING_LEN
        + 1;
    assert_eq!(mock.active_dma_count(), expected_handles);
    assert!(expected_handles <= 64);
    assert_ne!(mock.peek_reg32(rtl8821ae_regs::REG_RX_DESA), 0);
    assert_ne!(mock.peek_reg32(rtl8821ae_regs::REG_MGQ_DESA), 0);
    assert_ne!(mock.peek_reg32(rtl8821ae_regs::REG_BEQ_DESA), 0);
    assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_PCIE_CTRL_REG + 1), 0x00);

    // Stop runs power-off + hardware DMA kill-switch and releases every DMA buffer.
    drv.stop().unwrap();
    assert_eq!(mock.active_dma_count(), 0);
    assert!(mock.reset_dma_calls() >= 1);
    assert_eq!(mock.peek_reg32(rtl8821ae_regs::REG_HIMR0), 0);
    assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_PCIE_CTRL_REG + 1), 0xFF);
}

#[test]
fn rtl8821ae_phase3_tx_rx_descriptors_and_ipc_daemon_roundtrip() {
    use justdrop_radio_pcie::{
        Rtl8821aePcieDriver, Rtl8821aeTxDesc, build_synthetic_rtl8821ae_fw_image,
        inject_mock_rtl8821ae_rx_frame, rtl8821ae_regs,
    };

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8821ae,
    ));
    let mut drv = Rtl8821aePcieDriver::open(Arc::clone(&mock)).unwrap();
    let fw_bytes = build_synthetic_rtl8821ae_fw_image(29, 0, &[0x90u8; 2048]);
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8821ae, fw_bytes).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (host_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let mut daemon = PcieRadioDaemon::new(ctrl_server, radio_rings, drv);
    let shutdown = daemon.shutdown_handle();
    let server_thread = std::thread::spawn(move || daemon.run(Duration::from_millis(2), 32));

    let client = IpcRadioClient::connect(ctrl_client, host_rings).unwrap();
    let caps = client.capabilities().unwrap();
    assert_eq!(caps.backend_kind, BackendKind::Pcie);
    assert!(caps.supported_bands.contains(&Band::Band5Ghz));
    assert!(caps.supported_bandwidths.contains(&ChannelBandwidth::Mhz80));
    assert!(caps.supports_ht);
    assert!(caps.supports_vht);
    assert!(!caps.supports_he);
    assert!(caps.chip_name.contains("RTL8821AE"));

    client.start().unwrap();
    client.set_channel(149, ChannelBandwidth::Mhz80).unwrap();

    // 1. Transmit an AWDL Action PSF frame (MGMT queue, QSEL=0x12) and a QoS Data VHT frame (BE queue).
    let awdl_body = [
        0x7F, 0x00, 0x17, 0xF2, 0x08, 0x08, 0x10, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
    ];
    let awdl_frame = build_dot11_frame(
        0x00D0,
        [0xFF; 6],
        [0x02, 0x00, 0x88, 0x21, 0xAE, 0x01],
        AWDL_BSSID,
        &awdl_body,
    );
    let mgmt_meta = FrameMeta {
        timestamp_us: 100,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -35,
        rate_mbps: 12,
        flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
        payload_len: awdl_frame.len() as u32,
        crc32: 0,
    };
    client.send_frame(&mgmt_meta, &awdl_frame).unwrap();

    let data_frame = build_dot11_frame(
        0x0088,
        [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02],
        [0x02, 0x00, 0x88, 0x21, 0xAE, 0x01],
        AWDL_BSSID,
        &[0xAA, 0xAA, 0x03, 0x00, 0x17, 0xF2, 0x08, 0x00, 0x60, 0x00],
    );
    let data_meta = FrameMeta {
        timestamp_us: 200,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -35,
        rate_mbps: 292,
        flags: FrameFlags::VHT | FrameFlags::SHORT_GI,
        payload_len: data_frame.len() as u32,
        crc32: 0,
    };
    client.send_frame(&data_meta, &data_frame).unwrap();

    // Wait briefly for daemon TX pump to push both frames to mock PCIe rings.
    std::thread::sleep(Duration::from_millis(30));

    // Verify 64-byte MGMT TX descriptor layout (DW0/DW1/DW7/DW10/DW12) and DMA payload bytes.
    let mgq_base = mock.peek_reg32(rtl8821ae_regs::REG_MGQ_DESA) as u64;
    let mgq_raw = mock
        .read_dma_phys(mgq_base, rtl8821ae_regs::R21AE_TX_DESC_SIZE)
        .expect("MGQ desc 0 readable");
    let mgq_desc = Rtl8821aeTxDesc::from_le_bytes(&mgq_raw).unwrap();
    assert_eq!(mgq_desc.pktlen as usize, awdl_frame.len());
    assert_eq!(
        mgq_desc.offset as usize,
        rtl8821ae_regs::R21AE_TX_SW_DESC_SIZE
    );
    assert_eq!(mgq_desc.txbufsize as usize, awdl_frame.len());
    assert_eq!(
        (mgq_desc.txdw1 >> 8) & 0x1F,
        rtl8821ae_regs::TXDW1_QSEL_MGNT
    );
    assert_ne!(mgq_desc.txbufaddr, 0);
    assert_eq!(mgq_desc.txbufaddr64, 0);
    assert_eq!(
        mgq_desc.nextdescaddr,
        (mgq_base as u32) + rtl8821ae_regs::R21AE_TX_DESC_SIZE as u32
    );
    let dma_payload = mock
        .read_dma_phys(mgq_desc.txbufaddr as u64, awdl_frame.len())
        .expect("MGQ DMA payload readable");
    assert_eq!(dma_payload, awdl_frame);

    // Verify BE TX descriptor routed to QSEL=0x00 with VHT 80 MHz BW (DW5[6:5] == 2).
    let beq_base = mock.peek_reg32(rtl8821ae_regs::REG_BEQ_DESA) as u64;
    let beq_raw = mock
        .read_dma_phys(beq_base, rtl8821ae_regs::R21AE_TX_DESC_SIZE)
        .expect("BEQ desc 0 readable");
    let beq_desc = Rtl8821aeTxDesc::from_le_bytes(&beq_raw).unwrap();
    assert_eq!(beq_desc.pktlen as usize, data_frame.len());
    assert_eq!((beq_desc.txdw1 >> 8) & 0x1F, rtl8821ae_regs::TXDW1_QSEL_BE);
    assert_eq!(
        (beq_desc.txdw5 >> rtl8821ae_regs::TXDW5_DATA_BW_SHIFT) & 0x03,
        2
    );

    // 2. Inject a C2H report on slot 0 (must be filtered!) and an AWDL Action frame on slot 1.
    inject_mock_rtl8821ae_rx_frame(
        &mock,
        0,
        &[0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        -40,
        rtl8821ae_regs::RIDX_OFDM6,
        ChannelBandwidth::Mhz20,
        true,
    )
    .unwrap();
    inject_mock_rtl8821ae_rx_frame(
        &mock,
        1,
        &awdl_frame,
        -42,
        rtl8821ae_regs::RIDX_OFDM12,
        ChannelBandwidth::Mhz80,
        false,
    )
    .unwrap();

    let rx = client
        .recv_frame_timeout(Duration::from_millis(500))
        .unwrap()
        .expect("AWDL Action frame should arrive over IPC while C2H is filtered");
    assert_eq!(rx.payload, awdl_frame);
    assert_eq!(rx.meta.rssi_dbm, -42);
    assert_eq!(rx.meta.rate_mbps, 12);
    assert_eq!(rx.meta.bandwidth, ChannelBandwidth::Mhz80);
    assert!(rx.meta.flags.contains(FrameFlags::AWDL_ACTION));

    client.stop().unwrap();
    drop(client);
    shutdown.store(true, std::sync::atomic::Ordering::Release);
    let _summary = server_thread.join().unwrap();
    assert_eq!(mock.active_dma_count(), 0);
}

#[test]
fn rtl8821ae_phase4_efuse_txpower_rfe_iqk_tsf_and_hisr_w1c() {
    use justdrop_radio_pcie::{
        Rtl8821aePcieDriver, build_synthetic_rtl8821ae_fw_image, inject_mock_rtl8821ae_rx_frame,
        rtl8821ae_regs,
    };

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8821ae,
    ));
    let mut drv = Rtl8821aePcieDriver::open(Arc::clone(&mock)).unwrap();
    let fw_bytes = build_synthetic_rtl8821ae_fw_image(29, 3, &[0x90u8; 2048]);
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8821ae, fw_bytes).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();

    // 1. Initial bring-up tuned 5 GHz ch 149 @ 80 MHz, ran IQK once, and wrote eFuse TXAGC.
    assert_eq!(drv.iqk_runs(), 1);
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_OFDM18_6_A),
        0x2F2F_2F2F
    );
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_NSS1_3_0_A),
        0x2C2C_2C2C
    );
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_NSS2_1_1_8_A),
        0x0000_2C2C
    );
    assert_eq!(
        mock.peek_rtl8821ae_page_c1_reg(rtl8821ae_regs::REG_BB_IQK_MATRIX_1_A),
        0x3C00_0000
    );
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_TABLE_SELECT)
            & rtl8821ae_regs::BB_PAGE_C1_SELECT,
        0
    );

    // 2. Same-band AWDL hop (ch 149 -> ch 44 @ 80 MHz) skips redundant IQK but updates TXAGC.
    drv.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(drv.iqk_runs(), 1);
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_OFDM18_6_A),
        0x2727_2727
    );
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_NSS1_3_0_A),
        0x2424_2424
    );

    // 3. Cross-band switch (5 GHz -> 2.4 GHz ch 6 @ 20 MHz) triggers IQK, RFE 2G pinmux, CCK TXAGC.
    drv.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    assert_eq!(drv.iqk_runs(), 2);
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_CCK11_1_A),
        0x2D2D_2D2D
    );
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_OFDM18_6_A),
        0x2D2D_2D2D
    );
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_TXAGC_MCS3_0_A),
        0x2929_2929
    );
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_RFE_PINMUX_A) & 0x0000_FFFF,
        0x7777
    );

    // 4. Switching back to 5 GHz (ch 149 @ 80 MHz) runs IQK again and switches RFE to 5 GHz.
    drv.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(drv.iqk_runs(), 3);
    assert_eq!(
        mock.peek_reg32(rtl8821ae_regs::REG_BB_RFE_PINMUX_A) & 0x0000_FFFF,
        0x5747
    );

    // 5. Start DMA, verify wait_for_rx_irq, HISR0/HISR1 W1C ack, and full 64-bit TSF assembly.
    drv.start().unwrap();
    assert!(drv.supports_irq());
    assert!(!drv.wait_for_rx_irq(1).unwrap());
    mock.signal_irq(rtl8821ae_regs::HIMR0_ROK, 555_000);
    assert!(drv.wait_for_rx_irq(1).unwrap());

    mock.set_rtl8821ae_tsf_us(0x0000_0012_0002_0000);
    mock.poke_reg32(
        rtl8821ae_regs::REG_HISR0,
        rtl8821ae_regs::HIMR0_ROK | rtl8821ae_regs::HIMR0_RDU,
    );
    mock.poke_reg32(rtl8821ae_regs::REG_HISR1, rtl8821ae_regs::HIMR1_RXFOVW);

    let awdl_frame = build_dot11_frame(
        0x00D0,
        [0xFF; 6],
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        AWDL_BSSID,
        &[0x7F, 0x00, 0x17, 0xF2, 0x08, 0x08, 0x10, 0x00],
    );
    inject_mock_rtl8821ae_rx_frame(
        &mock,
        0,
        &awdl_frame,
        -39,
        rtl8821ae_regs::RIDX_OFDM12,
        ChannelBandwidth::Mhz80,
        false,
    )
    .unwrap();

    let rx = drv.receive_frames().unwrap();
    assert_eq!(rx.len(), 1);
    assert_eq!(rx[0].meta.timestamp_us, (0x0000_0012u64 << 32) | 123_456);
    // HISR0 and HISR1 were write-1-to-cleared and overflow counters recorded RDU + RXFOVW.
    assert_eq!(mock.peek_reg32(rtl8821ae_regs::REG_HISR0), 0);
    assert_eq!(mock.peek_reg32(rtl8821ae_regs::REG_HISR1), 0);
    assert_eq!(drv.rx_overflow_counters(), (1, 1));

    drv.stop().unwrap();
    assert_eq!(mock.active_dma_count(), 0);
}

#[test]
fn rtl8821ae_phase5_hardware_audit_lc_calib_dma_safety_and_irq_trait() {
    use justdrop_radio_pcie::{
        Rtl8821aePcieDriver, build_synthetic_rtl8821ae_fw_image, rf_write_rtl8821ae,
        rtl8821ae_regs, run_lc_calib_rtl8821ae,
    };

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8821ae,
    ));
    let mut drv = Rtl8821aePcieDriver::open(Arc::clone(&mock)).unwrap();
    let fw_bytes = build_synthetic_rtl8821ae_fw_image(29, 3, &[0x90u8; 2048]);
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8821ae, fw_bytes).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();

    // 1. LC calibration audit: init_and_load_firmware skips redundant r12a_lc_calib (matching
    // FreeBSD r21a_pci_attach.c `sc_lc_calib = rtwn_nop_softc`), so LCSTART is never stuck set.
    let rf18_after_init = mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
    assert_eq!(rf18_after_init & rtl8821ae_regs::RF_CHNLBW_LCSTART, 0);
    assert_eq!(
        mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_LCK) & rtl8821ae_regs::RF_LCK_MODE,
        0
    );

    // Explicit `run_lc_calib_rtl8821ae` follows `r12a_lc_calib`: preserves RF_REG_AC, restores
    // RF_REG_CHNLBW without leaving LCSTART stuck set, clears RF_LCK_MODE, and unpauses TX.
    rf_write_rtl8821ae(&*mock, rtl8821ae_regs::RF_REG_AC, 0x3210A).unwrap();
    run_lc_calib_rtl8821ae(&*mock).unwrap();
    assert_eq!(
        mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_AC),
        0x3210A
    );
    let rf18_after_lck = mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
    assert_eq!(rf18_after_lck, rf18_after_init);
    assert_eq!(rf18_after_lck & rtl8821ae_regs::RF_CHNLBW_LCSTART, 0);
    assert_eq!(
        mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_LCK) & rtl8821ae_regs::RF_LCK_MODE,
        0
    );
    assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_TXPAUSE), 0);

    // 2. PCIe DMA safety: queues stay paused (`0x0301 == 0xFF`) across power-on/init until start().
    assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_PCIE_CTRL_REG + 1), 0xFF);
    assert_eq!(mock.peek_reg32(rtl8821ae_regs::REG_INT_MIG), 0);
    assert_eq!(mock.peek_reg32(rtl8821ae_regs::REG_MCUTST_1), 0);

    // Simulate stale upper 32-bit DESA values from a 64-bit OEM driver before start().
    for reg in [
        rtl8821ae_regs::REG_BCNQ_DESA,
        rtl8821ae_regs::REG_HQ_DESA,
        rtl8821ae_regs::REG_MGQ_DESA,
        rtl8821ae_regs::REG_VOQ_DESA,
        rtl8821ae_regs::REG_VIQ_DESA,
        rtl8821ae_regs::REG_BEQ_DESA,
        rtl8821ae_regs::REG_BKQ_DESA,
        rtl8821ae_regs::REG_RX_DESA,
    ] {
        mock.poke_reg32(reg + 4, 0xDEAD_BEEF);
    }

    drv.start().unwrap();
    for reg in [
        rtl8821ae_regs::REG_BCNQ_DESA,
        rtl8821ae_regs::REG_HQ_DESA,
        rtl8821ae_regs::REG_MGQ_DESA,
        rtl8821ae_regs::REG_VOQ_DESA,
        rtl8821ae_regs::REG_VIQ_DESA,
        rtl8821ae_regs::REG_BEQ_DESA,
        rtl8821ae_regs::REG_BKQ_DESA,
        rtl8821ae_regs::REG_RX_DESA,
    ] {
        assert_ne!(mock.peek_reg32(reg), 0);
        assert_eq!(mock.peek_reg32(reg + 4), 0);
    }
    assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_PCIE_CTRL_REG + 1), 0x00);

    let rcr = mock.peek_reg32(rtl8821ae_regs::REG_RCR);
    assert_ne!(rcr & rtl8821ae_regs::RCR_APPFCS, 0);
    assert_ne!(rcr & rtl8821ae_regs::RCR_APP_ICV, 0);
    assert_ne!(rcr & rtl8821ae_regs::RCR_APP_MIC, 0);
    assert_ne!(rcr & rtl8821ae_regs::RCR_APP_PHYSTS, 0);
    assert_eq!(rcr & rtl8821ae_regs::RCR_TCP_OFFLD_EN, 0);

    // 3. PcieRadioDriver trait IRQ dispatch + overflow accounting on RDU/RXFOVW IRQ.
    let dyn_drv: &dyn PcieRadioDriver = &drv;
    assert!(dyn_drv.supports_irq());
    assert!(!dyn_drv.wait_for_rx_irq(1).unwrap());
    mock.signal_irq(
        rtl8821ae_regs::HIMR0_RDU | rtl8821ae_regs::HIMR1_RXFOVW,
        777_000,
    );
    assert!(dyn_drv.wait_for_rx_irq(1).unwrap());
    assert_eq!(drv.rx_overflow_counters(), (1, 1));

    // Rtw89PcieDriver uses default non-IRQ trait methods (`false` / `Ok(false)`).
    let rtw89_mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8852ce);
    let rtw89_drv = Rtw89PcieDriver::open(rtw89_mock).unwrap();
    let dyn_rtw89: &dyn PcieRadioDriver = &rtw89_drv;
    assert!(!dyn_rtw89.supports_irq());
    assert!(!dyn_rtw89.wait_for_rx_irq(1).unwrap());

    drv.stop().unwrap();
    assert_eq!(mock.active_dma_count(), 0);
}

#[test]
fn id01_pcie_firmware_missing_error_lists_searched_dirs_and_guidance() {
    let d1 = TempDir::new().unwrap();
    let d2 = TempDir::new().unwrap();
    let store = PcieFirmwareStore::new(vec![d1.path().to_path_buf(), d2.path().to_path_buf()]);
    let err = store.load_verified(PcieChipset::Rtl8852ce).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains(RTW89_8852C_FW_PATH), "msg={msg}");
    assert!(msg.contains(&d1.path().display().to_string()), "msg={msg}");
    assert!(msg.contains(&d2.path().display().to_string()), "msg={msg}");
    assert!(msg.contains("verify-firmware.ps1"), "msg={msg}");
}

#[test]
fn id08_rtl8852be_and_rtl8922ae_fail_fast_without_experimental_flag() {
    for chipset in [PcieChipset::Rtl8852be, PcieChipset::Rtl8922ae] {
        let mock = MockRegProxyTransport::new_for_chipset(chipset);
        let mut drv = Rtw89PcieDriver::open(mock).unwrap();
        let fw = VerifiedPcieFirmware::synthetic_for_mock(chipset, vec![0x55; 4096]).unwrap();

        for res in [
            drv.init_and_load_firmware(&fw),
            drv.set_channel(149, ChannelBandwidth::Mhz80),
            drv.start(),
        ] {
            let err = res.expect_err("bringup-incomplete PCIe chip must fail fast by default");
            assert!(
                matches!(err, PcieRadioError::InvalidState(_)),
                "chip={chipset} err={err:?}"
            );
            assert!(
                err.to_string().contains(EXPERIMENTAL_RADIO_ENV),
                "chip={chipset} err={err}"
            );
        }
    }

    // Hardware-verified RTL8852CE must continue working without any experimental flag.
    let (_mock, mut drv_ce) = open_init_driver(0x10000, &[(0x0010_0000, 2, &[0x99u8; 4096])]);
    drv_ce.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    drv_ce.start().unwrap();
    drv_ce.stop().unwrap();
}

#[test]
fn audit_batching_bounds_short_txwd_safety_and_irq_mask_zero_parity() {
    use justdrop_radio_pcie::{
        REGPROXY_IRQ_SIGNALED, TxWdFormat, encode_tx_wd_page_for_fmt, init_mac_and_llt_rtl8821ae,
        probe_rtl8821ae_hardware,
    };

    // 1. Short output buffer never panics for V0/V1/V2 TXWD encoding.
    let mut wd = Rtw89TxWdV1::default();
    let mut tiny = [0u8; 8];
    for fmt in [TxWdFormat::V0, TxWdFormat::V1, TxWdFormat::V2] {
        assert!(matches!(
            encode_tx_wd_page_for_fmt(fmt, &mut wd, 0, 0x1000, 64, &mut tiny),
            Err(PcieRadioError::Descriptor(_))
        ));
    }

    // 2. Mock wait_irq(mask=0) matches any pending bit (ABI parity with UMDF queue.cpp).
    let mock21 = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
    mock21.signal_irq(0x04, 123);
    let irq = mock21.wait_irq(0, 0).unwrap();
    assert_eq!(
        (irq.status, irq.isr_value, irq.timestamp_us),
        (REGPROXY_IRQ_SIGNALED, 0x04, 123)
    );

    // 3. Batched register IOCTL budgets (10x-100x fewer syscalls than unbatched MMIO).
    mock21.reset_reg_ioctl_calls();
    probe_rtl8821ae_hardware(&mock21).unwrap();
    assert!(
        mock21.reg_ioctl_calls() < 20,
        "probe IOCTLs={}",
        mock21.reg_ioctl_calls()
    );

    mock21.reset_reg_ioctl_calls();
    init_mac_and_llt_rtl8821ae(&mock21).unwrap();
    assert!(
        mock21.reg_ioctl_calls() < 10,
        "LLT+MAC IOCTLs={}",
        mock21.reg_ioctl_calls()
    );

    let (mock52, mut drv52) = open_init_driver(0x10000, &[(0x0010_0000, 2, &[0x99u8; 8192])]);
    assert!(
        mock52.reg_ioctl_calls() < 160,
        "RTL8852CE full bring-up + 8KB FWDL IOCTLs={}",
        mock52.reg_ioctl_calls()
    );
    drv52.stop().unwrap();
}
