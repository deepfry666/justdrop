//! Integration tests for `justdrop-radio-pcie` covering ABI parity, PCIe catalog matching,
//! firmware SHA-256 & path-safety verification, `rtw89` PCIe TXBD/RXBD + TXWD/RXD framing,
//! hardware DMA kill-switch on stop/drop, and full `PcieRadioDaemon` <-> `IpcRadioClient`
//! loopback for `RTL8852CE` (`10EC:C852`).

use justdrop_radio_pcie::rtw89_pci::regs;
use justdrop_radio_pcie::{
    DMA_SLOT_BYTES, FirmwareSpec, GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR,
    IOCTL_REGPROXY_ALLOC_DMA, IOCTL_REGPROXY_FREE_DMA, IOCTL_REGPROXY_GET_DEVICE_INFO,
    IOCTL_REGPROXY_READ_DMA, IOCTL_REGPROXY_READ_REG, IOCTL_REGPROXY_RESET_DMA,
    IOCTL_REGPROXY_WAIT_IRQ, IOCTL_REGPROXY_WRITE_DMA, IOCTL_REGPROXY_WRITE_REG,
    MockRegProxyTransport, PcieChipset, PcieFirmwareStore, PcieRadioDaemon, PcieRadioDriver,
    PcieRadioError, REALTEK_FIRMWARE_LICENSE_FILE, REALTEK_PCI_VENDOR_ID, REGPROXY_ABI_VERSION,
    REGPROXY_IRQ_SIGNALED, REGPROXY_IRQ_TIMEOUT, RTL8852CE_PCI_DEVICE_ID, RTL8922AE_PCI_DEVICE_ID,
    RTW89_8852C_FW_PATH, RTW89_8922A_FW_PATH, RTW89_PCI_RXBD_SIZE, RTW89_PCI_TXBD_SIZE,
    RTW89_RX_DESC_SIZE, RTW89_TX_DESC_SIZE, RX_RING_LEN, RegProxyDeviceInfo, RegProxyDmaAllocReq,
    RegProxyDmaAllocResp, RegProxyDmaFreeReq, RegProxyDmaIoHeader, RegProxyRegAccess,
    RegProxyTransport, RegProxyWaitIrqReq, RegProxyWaitIrqResp, Rtw89ChDma, Rtw89PciRxBd,
    Rtw89PciTxBd, Rtw89PcieDriver, Rtw89RxDesc, Rtw89TxDesc, TX_BE_RING_LEN, TX_MGMT_RING_LEN,
    VerifiedPcieFirmware, compute_sha256_hex, inject_mock_rx_frame, lookup_pcie_device,
    parse_pci_ven_dev_from_path, read_mock_tx_slot, validate_relative_firmware_path,
};
use justdrop_radio_proto::{
    AWDL_BSSID, BackendKind, Band, BlockAckConfig, BlockAckDirection, ChannelBandwidth, FrameFlags,
    FrameMeta, InMemoryControlChannel, IpcRadioClient, RadioBackend, build_dot11_frame,
    create_default_duplex_rings,
};
use std::fs;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn abi_contract_matches_driver_regproxy_exact_values() {
    assert_eq!(
        GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR,
        "{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}"
    );
    assert_eq!(REGPROXY_ABI_VERSION, 1);

    assert_eq!(IOCTL_REGPROXY_GET_DEVICE_INFO, 0x8000_E000);
    assert_eq!(IOCTL_REGPROXY_READ_REG, 0x8000_E004);
    assert_eq!(IOCTL_REGPROXY_WRITE_REG, 0x8000_E008);
    assert_eq!(IOCTL_REGPROXY_ALLOC_DMA, 0x8000_E00C);
    assert_eq!(IOCTL_REGPROXY_FREE_DMA, 0x8000_E010);
    assert_eq!(IOCTL_REGPROXY_READ_DMA, 0x8000_E014);
    assert_eq!(IOCTL_REGPROXY_WRITE_DMA, 0x8000_E018);
    assert_eq!(IOCTL_REGPROXY_RESET_DMA, 0x8000_E01C);
    assert_eq!(IOCTL_REGPROXY_WAIT_IRQ, 0x8000_E020);

    // Register bit-position parity with `driver/regproxy/include/regproxy_core.h` (`rtw8852ce_regs`).
    assert_eq!(regs::R_AX_PCIE_INIT_CFG1, 0x1000);
    assert_eq!(regs::B_AX_TXHCI_EN, 0x0000_0100);
    assert_eq!(regs::B_AX_RXHCI_EN, 0x0000_0200);

    assert_eq!(size_of::<RegProxyDeviceInfo>(), 32);
    assert_eq!(size_of::<RegProxyRegAccess>(), 16);
    assert_eq!(size_of::<RegProxyDmaAllocReq>(), 16);
    assert_eq!(size_of::<RegProxyDmaAllocResp>(), 24);
    assert_eq!(size_of::<RegProxyDmaFreeReq>(), 8);
    assert_eq!(size_of::<RegProxyDmaIoHeader>(), 16);
    assert_eq!(size_of::<RegProxyWaitIrqReq>(), 8);
    assert_eq!(size_of::<RegProxyWaitIrqResp>(), 16);

    let hdr = RegProxyDmaIoHeader {
        handle: 7,
        offset: 4096,
        length: 512,
        reserved: 0,
    };
    let encoded = hdr.to_le_bytes();
    assert_eq!(RegProxyDmaIoHeader::from_le_bytes(encoded), hdr);
}

#[test]
fn pcie_catalog_matches_rtl8852ce_and_rtl8922ae_and_parses_paths() {
    let e8852 = lookup_pcie_device(REALTEK_PCI_VENDOR_ID, RTL8852CE_PCI_DEVICE_ID)
        .expect("10EC:C852 must match RTL8852CE");
    assert_eq!(e8852.chipset, PcieChipset::Rtl8852ce);
    assert_eq!(e8852.chipset.firmware_rel_path(), RTW89_8852C_FW_PATH);
    assert_eq!(e8852.wifi_generation, "Wi-Fi 6E");

    let e8922 = lookup_pcie_device(REALTEK_PCI_VENDOR_ID, RTL8922AE_PCI_DEVICE_ID)
        .expect("10EC:8922 must match RTL8922AE");
    assert_eq!(e8922.chipset, PcieChipset::Rtl8922ae);
    assert_eq!(e8922.chipset.firmware_rel_path(), RTW89_8922A_FW_PATH);
    assert_eq!(e8922.wifi_generation, "Wi-Fi 7");

    assert!(lookup_pcie_device(0x8086, 0x2725).is_none());

    assert_eq!(
        parse_pci_ven_dev_from_path(
            r"\\?\pci#ven_10ec&dev_c852&subsys_c85210ec&rev_01#4&123456&0&00e0#{8b6e4a10-3c7d-4e5f-9a2b-1c0d8e7f6a52}"
        ),
        Some((0x10EC, 0xC852))
    );
    assert_eq!(
        parse_pci_ven_dev_from_path(r"PCI\VEN_10EC&DEV_8922&SUBSYS_892210EC"),
        Some((0x10EC, 0x8922))
    );
    assert_eq!(parse_pci_ven_dev_from_path(r"USB\VID_0BDA&PID_8912"), None);
}

#[test]
fn firmware_store_verifies_sha256_and_rejects_tampered_traversal_and_symlinks() {
    let dir = TempDir::new().expect("tempdir");
    let fw_dir = dir.path().join("rtw89");
    fs::create_dir_all(&fw_dir).expect("mkdir rtw89");

    let valid_blob = vec![0x42u8; 8192];
    let valid_hash = compute_sha256_hex(&valid_blob);
    let fw_file = dir.path().join(RTW89_8852C_FW_PATH);
    fs::write(&fw_file, &valid_blob).expect("write fw");
    fs::write(
        dir.path().join(REALTEK_FIRMWARE_LICENSE_FILE),
        "Realtek firmware redistribution notice",
    )
    .expect("write license");

    let mut store = PcieFirmwareStore::new(vec![dir.path().to_path_buf()]);
    store
        .allow_sha256(PcieChipset::Rtl8852ce, &valid_hash)
        .expect("allow sha256");

    let verified = store
        .load_verified(PcieChipset::Rtl8852ce)
        .expect("valid firmware must pass");
    assert_eq!(verified.chipset, PcieChipset::Rtl8852ce);
    assert_eq!(verified.sha256_hex, valid_hash);
    assert_eq!(verified.data.len(), 8192);
    assert!(verified.license_file_present);

    // Tampered firmware must fail with FirmwareHashMismatch.
    let mut tampered = valid_blob.clone();
    tampered[512] ^= 0xFF;
    fs::write(&fw_file, &tampered).expect("write tampered");
    let err = store
        .load_verified(PcieChipset::Rtl8852ce)
        .expect_err("tampered firmware must fail");
    assert!(matches!(err, PcieRadioError::FirmwareHashMismatch { .. }));

    // Path traversal / absolute / backslash paths must be rejected.
    assert!(validate_relative_firmware_path("../etc/passwd").is_err());
    assert!(validate_relative_firmware_path("rtw89/../../secret.bin").is_err());
    assert!(validate_relative_firmware_path("/etc/passwd").is_err());
    assert!(validate_relative_firmware_path(r"rtw89\rtw8852c_fw-1.bin").is_err());
    assert!(
        store
            .set_chipset_spec(
                PcieChipset::Rtl8852ce,
                FirmwareSpec {
                    relative_path: "../escape.bin".to_string(),
                    min_bytes: 1024,
                    max_bytes: 65536,
                    exact_bytes: None,
                    allowed_sha256: vec![valid_hash.clone()],
                },
            )
            .is_err()
    );

    // Undersized firmware must be rejected.
    fs::write(&fw_file, vec![0x11u8; 64]).expect("write tiny fw");
    let err = store
        .load_verified(PcieChipset::Rtl8852ce)
        .expect_err("undersized firmware must fail");
    assert!(matches!(err, PcieRadioError::FirmwareInvalid { .. }));

    // Symlink firmware file must be rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_target = dir.path().join("outside_blob.bin");
        fs::write(&real_target, &valid_blob).expect("write target");
        fs::remove_file(&fw_file).expect("rm fw");
        symlink(&real_target, &fw_file).expect("symlink fw");

        let err = store
            .load_verified(PcieChipset::Rtl8852ce)
            .expect_err("symlink firmware must be rejected");
        assert!(matches!(err, PcieRadioError::FirmwareInvalid { .. }));
    }
}

#[test]
fn mock_regproxy_enforces_bar_alignment_bounds_and_irq_signaling() {
    let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8852ce);

    // Unaligned 32-bit write rejected.
    assert!(matches!(
        mock.write32(0x1002, 0xDEAD_BEEF),
        Err(PcieRadioError::InvalidRegisterAccess { .. })
    ));
    // Out-of-bounds BAR access rejected.
    assert!(matches!(
        mock.read32(0x10000),
        Err(PcieRadioError::InvalidRegisterAccess { .. })
    ));

    // Aligned 8/16/32-bit roundtrip.
    mock.write32(0x1000, 0x1234_5678).expect("write32");
    assert_eq!(mock.read32(0x1000).expect("read32"), 0x1234_5678);
    assert_eq!(mock.read16(0x1000).expect("read16"), 0x5678);
    assert_eq!(mock.read8(0x1003).expect("read8"), 0x12);

    // IRQ wait timeout then signaled.
    let timeout = mock.wait_irq(5, regs::B_AX_RX_DONE_INT).expect("wait_irq");
    assert_eq!(timeout.status, REGPROXY_IRQ_TIMEOUT);

    mock.signal_irq(regs::B_AX_RX_DONE_INT, 987_654);
    let sig = mock.wait_irq(5, regs::B_AX_RX_DONE_INT).expect("wait_irq");
    assert_eq!(sig.status, REGPROXY_IRQ_SIGNALED);
    assert_eq!(sig.isr_value, regs::B_AX_RX_DONE_INT);
    assert_eq!(sig.timestamp_us, 987_654);
}

#[test]
fn rtw89_pcie_descriptors_and_dma_ring_framing_roundtrip() {
    // 1. 16-byte TXBD & RXBD encode/decode roundtrip.
    let txbd = Rtw89PciTxBd {
        length: 148,
        option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
        dma_addr: 0x0000_0001_2345_6000,
        reserved: 42,
    };
    let txbd_raw = txbd.encode();
    assert_eq!(txbd_raw.len(), RTW89_PCI_TXBD_SIZE);
    assert_eq!(Rtw89PciTxBd::decode(&txbd_raw).expect("decode txbd"), txbd);

    let rxbd = Rtw89PciRxBd {
        buf_size: DMA_SLOT_BYTES as u16,
        option: 0x0001,
        dma_addr: 0x0000_0002_CAFE_0000,
        reserved: 0,
    };
    let rxbd_raw = rxbd.encode();
    assert_eq!(rxbd_raw.len(), RTW89_PCI_RXBD_SIZE);
    assert_eq!(Rtw89PciRxBd::decode(&rxbd_raw).expect("decode rxbd"), rxbd);

    // 2. 48-byte TXWD & 32-byte RXD encode/decode + checksum validation.
    let dot11_mgmt = build_dot11_frame(
        0x00D0, // Action (AWDL)
        [0xFF; 6],
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        AWDL_BSSID,
        b"AWDL_PSF_PAYLOAD_TEST",
    );
    let tx_meta = FrameMeta {
        timestamp_us: 12_345,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -42,
        rate_mbps: 24,
        flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
        payload_len: dot11_mgmt.len() as u32,
        crc32: 0,
    };
    let tx_desc = Rtw89TxDesc::from_frame_meta(&tx_meta, &dot11_mgmt).expect("tx_desc");
    assert_eq!(tx_desc.ch_dma, Rtw89ChDma::Ch8Mgmt as u8);
    let mut tx_raw = tx_desc.encode();
    assert_eq!(tx_raw.len(), RTW89_TX_DESC_SIZE);
    let decoded_tx = Rtw89TxDesc::decode(&tx_raw).expect("decode txwd");
    assert_eq!(decoded_tx.txpktsize as usize, dot11_mgmt.len());
    assert_eq!(decoded_tx.ch_dma, Rtw89ChDma::Ch8Mgmt as u8);

    // Flipping a bit in TXWD body must trigger XOR checksum mismatch.
    tx_raw[0] ^= 0x01;
    assert!(Rtw89TxDesc::decode(&tx_raw).is_err());

    let rx_desc = Rtw89RxDesc {
        rxd_len: 128,
        shift: 0,
        drv_info_size: 0,
        rpkttype: 0,
        long_rxd: true,
        crc32_err: false,
        icv_err: false,
        bw: ChannelBandwidth::Mhz80.to_wire_byte(),
        gi_ltf: 1,
        data_rate: 0x189, // HE MCS 9
        freerun_cnt: 777_888,
        rssi_dbm: -38,
        channel: 149,
    };
    let rx_raw = rx_desc.encode();
    assert_eq!(rx_raw.len(), RTW89_RX_DESC_SIZE);
    assert_eq!(Rtw89RxDesc::decode(&rx_raw).expect("decode rxd"), rx_desc);

    // 3. Full driver TXBD + RXBD DMA ring verification on RTL8852CE.
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8852ce,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open rtl8852ce");
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0xA5; 8192])
        .expect("synthetic fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");

    // 3 ring pairs = 6 persistent DMA allocations (FW temporary buffers freed).
    assert_eq!(mock.active_dma_count(), 6);
    assert_eq!(
        mock.peek_reg32(regs::R_AX_ACH0_TXBD_NUM),
        TX_BE_RING_LEN as u32
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_CH8_TXBD_NUM),
        TX_MGMT_RING_LEN as u32
    );
    assert_eq!(mock.peek_reg32(regs::R_AX_RXQ_RXBD_NUM), RX_RING_LEN as u32);
    assert_eq!(
        mock.peek_reg32(regs::R_AX_WCPU_FW_CTRL),
        regs::WCPU_FW_READY
    );

    // AWDL channel tuning checks (6 @ 20/40, 44 & 149 @ 20/40/80; reject 6 @ 80 and 165 @ 40).
    driver
        .set_channel(6, ChannelBandwidth::Mhz20)
        .expect("ch 6 20MHz");
    driver
        .set_channel(6, ChannelBandwidth::Mhz40)
        .expect("ch 6 40MHz");
    assert!(driver.set_channel(6, ChannelBandwidth::Mhz80).is_err());
    driver
        .set_channel(44, ChannelBandwidth::Mhz80)
        .expect("ch 44 80MHz");
    driver
        .set_channel(149, ChannelBandwidth::Mhz80)
        .expect("ch 149 80MHz");
    assert!(driver.set_channel(165, ChannelBandwidth::Mhz40).is_err());

    // MAC & Block Ack programming.
    let mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    driver.set_mac_address(mac).expect("set_mac");
    assert!(driver.set_mac_address([0xFF; 6]).is_err());
    driver
        .configure_block_ack(BlockAckConfig {
            peer_mac: [0x02, 0x10, 0x20, 0x30, 0x40, 0x50],
            tid: 0,
            window_size: 64,
            start_seq: 1,
            direction: BlockAckDirection::Tx,
            enabled: true,
        })
        .expect("ba config");

    driver.start().expect("start");

    // Transmit an AWDL Action frame (goes to CH8 Mgmt TXBD ring) and a Data frame (goes to ACH0 BE TXBD ring).
    driver
        .transmit_frame(&tx_meta, &dot11_mgmt)
        .expect("tx mgmt");
    assert_eq!(mock.peek_reg32(regs::R_AX_CH8_TXBD_IDX), 1);

    let (mgmt_bd, mgmt_dma_bytes) = read_mock_tx_slot(&mock, true, 0).expect("read mgmt tx slot");
    assert_eq!(mgmt_bd.option, Rtw89PciTxBd::OPT_LAST_SEGMENT);
    assert_eq!(
        mgmt_bd.length as usize,
        RTW89_TX_DESC_SIZE + dot11_mgmt.len()
    );
    let mgmt_txwd = Rtw89TxDesc::decode(&mgmt_dma_bytes[..RTW89_TX_DESC_SIZE]).expect("txwd");
    assert_eq!(mgmt_txwd.ch_dma, Rtw89ChDma::Ch8Mgmt as u8);
    assert_eq!(&mgmt_dma_bytes[RTW89_TX_DESC_SIZE..], dot11_mgmt.as_slice());

    let dot11_data = build_dot11_frame(
        0x0008, // Data
        [0x02, 0x10, 0x20, 0x30, 0x40, 0x50],
        mac,
        AWDL_BSSID,
        b"AIRDROP_HTTPS_DATA_SEGMENT_80211AX",
    );
    let data_meta = FrameMeta {
        timestamp_us: 22_000,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -35,
        rate_mbps: 600,
        flags: FrameFlags::HE | FrameFlags::SHORT_GI,
        payload_len: dot11_data.len() as u32,
        crc32: 0,
    };
    driver
        .transmit_frame(&data_meta, &dot11_data)
        .expect("tx data");
    assert_eq!(mock.peek_reg32(regs::R_AX_ACH0_TXBD_IDX), 1);
    let (_be_bd, be_dma_bytes) = read_mock_tx_slot(&mock, false, 0).expect("read be tx slot");
    let be_txwd = Rtw89TxDesc::decode(&be_dma_bytes[..RTW89_TX_DESC_SIZE]).expect("be txwd");
    assert_eq!(be_txwd.ch_dma, Rtw89ChDma::Ch0Be as u8);
    assert!(be_txwd.agg_en);
    assert_eq!(&be_dma_bytes[RTW89_TX_DESC_SIZE..], dot11_data.as_slice());

    // Inject an incoming peer frame with 4-byte FCS into the RXBD ring and verify decode + FCS stripping.
    let rx_meta = FrameMeta {
        timestamp_us: 55_555,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -41,
        rate_mbps: 433,
        flags: FrameFlags::HE | FrameFlags::SHORT_GI,
        payload_len: dot11_data.len() as u32,
        crc32: 0,
    };
    inject_mock_rx_frame(&mock, &rx_meta, &dot11_data, true).expect("inject rx");

    let rx_frames = driver.receive_frames().expect("receive_frames");
    assert_eq!(rx_frames.len(), 1);
    assert_eq!(rx_frames[0].payload, dot11_data);
    assert_eq!(rx_frames[0].meta.channel, 149);
    assert_eq!(rx_frames[0].meta.bandwidth, ChannelBandwidth::Mhz80);
    assert_eq!(rx_frames[0].meta.rssi_dbm, -41);
    assert!(rx_frames[0].meta.flags.contains(FrameFlags::HE));
    assert!(rx_frames[0].meta.flags.contains(FrameFlags::SHORT_GI));
    assert!(!rx_frames[0].meta.flags.contains(FrameFlags::HAS_FCS));

    // Verify clean DMA stop + reset_dma on stop().
    driver.stop().expect("stop");
    assert_eq!(mock.peek_reg32(regs::R_AX_PCIE_HIMR00), 0);
    assert_eq!(mock.peek_reg32(regs::R_AX_RX_FLTR_OPT), 0);
    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_DMA_STOP1),
        regs::PCIE_DMA_STOP_ALL
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_INIT_CFG1),
        regs::B_AX_STOP_PCIEIO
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
        let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open");
        let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0x77; 4096])
            .expect("fw");
        driver.init_and_load_firmware(&fw).expect("init");
        driver.start().expect("start");
        assert_eq!(mock.active_dma_count(), 6);
        assert_eq!(mock.reset_dma_calls(), 0);
        // Intentionally drop driver WITHOUT calling stop()!
    }

    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_HIMR00),
        0,
        "IRQs must be masked on drop"
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_RX_FLTR_OPT),
        0,
        "RX filter must be cleared on drop"
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_DMA_STOP1),
        regs::PCIE_DMA_STOP_ALL,
        "all PCIe DMA channels must be stopped on drop"
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_INIT_CFG1),
        regs::B_AX_STOP_PCIEIO,
        "STOP_PCIEIO must be asserted on drop"
    );
    assert_eq!(
        mock.active_dma_count(),
        0,
        "all DMA buffers must be released on drop"
    );
    assert_eq!(
        mock.reset_dma_calls(),
        1,
        "IOCTL_REGPROXY_RESET_DMA must be invoked on drop"
    );
}

#[test]
fn rtl8922ae_wifi7_driver_capabilities_and_firmware_mismatch_guard() {
    let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8922ae);
    let mut driver = Rtw89PcieDriver::open(mock).expect("open rtl8922ae");
    let info = driver.chip_info();
    assert_eq!(info.name, "RTL8922AE");
    assert_eq!(info.vendor_id, REALTEK_PCI_VENDOR_ID);
    assert_eq!(info.device_id, RTL8922AE_PCI_DEVICE_ID);
    assert!(info.supports_he);
    assert!(info.supports_eht);

    let caps = driver.capabilities();
    assert_eq!(caps.chip_name, "RTL8922AE");
    assert_eq!(caps.backend_kind, BackendKind::Pcie);
    assert!(caps.supported_bands.contains(&Band::Band6Ghz));

    // Passing RTL8852CE firmware to RTL8922AE driver must fail cleanly.
    let wrong_fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0x33; 4096])
            .expect("fw");
    assert!(driver.init_and_load_firmware(&wrong_fw).is_err());

    let right_fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8922ae, vec![0x33; 4096])
            .expect("fw");
    driver.init_and_load_firmware(&right_fw).expect("init 8922");
    driver.start().expect("start 8922");
    driver.stop().expect("stop 8922");
}

#[test]
fn full_pcie_radio_daemon_ipc_client_loopback_for_rtl8852ce() {
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8852ce,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open rtl8852ce");
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0x99; 4096])
        .expect("fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (host_rings, radio_rings) = create_default_duplex_rings().expect("duplex rings");

    let mut daemon = PcieRadioDaemon::new(ctrl_server, radio_rings, driver);
    let shutdown = daemon.shutdown_handle();

    let server_thread = std::thread::spawn(move || daemon.run(Duration::from_millis(5), 32));

    let client = IpcRadioClient::connect(ctrl_client, host_rings).expect("connect IPC client");

    // 1. ProbeCapabilities
    let caps = client.capabilities().expect("ProbeCapabilities");
    assert_eq!(caps.chip_name, "RTL8852CE");
    assert_eq!(caps.backend_kind, BackendKind::Pcie);
    assert!(caps.supports_he);
    assert!(caps.supported_bands.contains(&Band::Band5Ghz));
    assert!(caps.supported_bands.contains(&Band::Band6Ghz));

    // 2. SetChannel (AWDL channel 149 @ 80 MHz)
    client
        .set_channel(149, ChannelBandwidth::Mhz80)
        .expect("SetChannel 149/80");
    assert_eq!(client.current_channel(), (149, ChannelBandwidth::Mhz80));

    // 3. SetMacAddress
    let station_mac = [0x02, 0x88, 0x52, 0xCE, 0x10, 0xEC];
    client.set_mac_address(station_mac).expect("SetMacAddress");
    assert_eq!(client.mac_address(), station_mac);

    // 4. ConfigureBlockAck
    client
        .configure_block_ack(BlockAckConfig {
            peer_mac: [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01],
            tid: 0,
            window_size: 64,
            start_seq: 10,
            direction: BlockAckDirection::Tx,
            enabled: true,
        })
        .expect("ConfigureBlockAck");

    // 5. StartRadio
    client.start().expect("StartRadio");
    assert!(client.is_running());

    // 6. Heartbeat
    let (seq, _ts) = client.heartbeat(42, 123_456).expect("Heartbeat");
    assert_eq!(seq, 42);

    // 7. TX frame over 4 MiB SPSC ring -> PCIe TXBD DMA ring
    let awdl_action = build_dot11_frame(
        0x00D0,
        [0xFF; 6],
        station_mac,
        AWDL_BSSID,
        b"JUSTDROP_PCIE_RTL8852CE_TX_FRAME",
    );
    let tx_meta = FrameMeta {
        timestamp_us: 100_000,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -30,
        rate_mbps: 24,
        flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
        payload_len: awdl_action.len() as u32,
        crc32: 0,
    };
    client
        .send_frame(&tx_meta, &awdl_action)
        .expect("send_frame over SPSC");

    // Wait briefly for daemon pump to land the TX frame into CH8 Mgmt TXBD ring.
    let tx_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while mock.peek_reg32(regs::R_AX_CH8_TXBD_IDX) == 0 && std::time::Instant::now() < tx_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(mock.peek_reg32(regs::R_AX_CH8_TXBD_IDX), 1);
    let (_bd, dma_tx_bytes) = read_mock_tx_slot(&mock, true, 0).expect("read DMA TX slot");
    assert_eq!(&dma_tx_bytes[RTW89_TX_DESC_SIZE..], awdl_action.as_slice());

    // 8. Inject RX frame into PCIe RXBD DMA ring -> daemon -> 4 MiB RX SPSC ring -> IpcRadioClient
    let peer_frame = build_dot11_frame(
        0x00D0,
        station_mac,
        [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01],
        AWDL_BSSID,
        b"IPHONE_PEER_AWDL_MIF_RESPONSE",
    );
    let rx_meta = FrameMeta {
        timestamp_us: 200_000,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -39,
        rate_mbps: 24,
        flags: FrameFlags::AWDL_ACTION,
        payload_len: peer_frame.len() as u32,
        crc32: 0,
    };
    inject_mock_rx_frame(&mock, &rx_meta, &peer_frame, true).expect("inject RX");

    let received = client
        .recv_frame_timeout(Duration::from_secs(2))
        .expect("recv_frame_timeout")
        .expect("must receive injected PCIe RX frame");
    assert_eq!(received.payload, peer_frame);
    assert_eq!(received.meta.channel, 149);
    assert_eq!(received.meta.rssi_dbm, -39);

    // 9. GetStats
    let stats = client.stats().expect("GetStats");
    assert!(stats.tx_frames >= 1);
    assert!(stats.rx_frames >= 1);
    assert!(stats.channel_switches >= 1);

    // 10. StopRadio & clean teardown
    client.stop().expect("StopRadio");
    assert!(!client.is_running());
    drop(client);

    shutdown.store(true, Ordering::Release);
    let summary = server_thread.join().expect("daemon thread join");
    assert!(summary.control_requests >= 8);
    assert!(summary.tx_forwarded >= 1);
    assert!(summary.rx_forwarded >= 1);
    assert_eq!(summary.pump_errors, 0);

    // Confirm DMA kill-switch cleaned up all DMA allocations.
    assert_eq!(mock.active_dma_count(), 0);
    assert!(mock.reset_dma_calls() >= 1);
}
