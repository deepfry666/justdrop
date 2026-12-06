//! Integration tests for `justdrop-radio-pcie` covering ABI parity, PCIe catalog matching,
//! real upstream `linux-firmware` SHA-256 & MFW container parsing, RTL8852CE PCIe V1 register
//! layout, CH12 FWDL & H2C framing, BB/RF AWDL channel tuning, TXBD/RXBD + TXWD/RXD framing,
//! C2H filtering, hardware DMA kill-switch on stop/drop, and full `PcieRadioDaemon` <->
//! `IpcRadioClient` loopback for `RTL8852CE` (`10EC:C852`).

use justdrop_radio_pcie::rtw89_pci::regs;
use justdrop_radio_pcie::rtw8852c_regs;
use justdrop_radio_pcie::{
    DEFAULT_TX_WP_STALE_TIMEOUT, DMA_SLOT_BYTES, FirmwareSpec,
    GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR, H2C_CAT_MAC, H2C_CL_BA_CAM,
    H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_CL_MAC_FR_EXCHG, H2C_CL_MAC_FW_OFLD, H2C_CL_MAC_FWDL,
    H2C_CL_MAC_MEDIA_RPT, H2C_FUNC_MAC_ADDR_CAM_UPD, H2C_FUNC_MAC_BA_CAM, H2C_FUNC_MAC_CCTLINFO_UD,
    H2C_FUNC_MAC_CCTLINFO_UD_V1, H2C_FUNC_MAC_FWHDR_DL, H2C_FUNC_MAC_FWROLE_MAINTAIN,
    H2C_FUNC_MAC_JOININFO, H2C_FUNC_MAC_MACID_PAUSE, H2C_FUNC_USR_EDCA, IOCTL_REGPROXY_ALLOC_DMA,
    IOCTL_REGPROXY_BATCH_REG, IOCTL_REGPROXY_FREE_DMA, IOCTL_REGPROXY_GET_DEVICE_INFO,
    IOCTL_REGPROXY_READ_DMA, IOCTL_REGPROXY_READ_REG, IOCTL_REGPROXY_RESET_DMA,
    IOCTL_REGPROXY_WAIT_IRQ, IOCTL_REGPROXY_WRITE_DMA, IOCTL_REGPROXY_WRITE_REG,
    MockRegProxyTransport, MockTxWdFrame, PcieChipset, PcieFirmwareStore, PcieRadioAdapter,
    PcieRadioDaemon, PcieRadioDriver, PcieRadioError, REALTEK_FIRMWARE_LICENSE_FILE,
    REALTEK_PCI_VENDOR_ID, REGPROXY_ABI_VERSION, REGPROXY_FLAG_BATCH_IOCTL, REGPROXY_IRQ_SIGNALED,
    REGPROXY_IRQ_TIMEOUT, RPQ_RING_LEN, RTL8852CE_PCI_DEVICE_ID, RTL8922AE_PCI_DEVICE_ID,
    RTW89_8852C_FW_PATH, RTW89_8852C_FW_SHA256, RTW89_8922A_FW_PATH, RTW89_8922A_FW_SHA256,
    RTW89_FWCMD_TXDESC_V1_SIZE, RTW89_H2C_HEADER_LEN, RTW89_PCI_RXBD_SIZE, RTW89_PCI_TXBD_SIZE,
    RTW89_RX_DESC_SIZE, RTW89_RX_TYPE_C2H, RTW89_RX_TYPE_FWDL, RTW89_RX_TYPE_H2C,
    RTW89_RX_TYPE_PPDU_STAT, RTW89_TX_DESC_SIZE, RX_RING_LEN, RegProxyBatchOp, RegProxyDeviceInfo,
    RegProxyDmaAllocReq, RegProxyDmaAllocResp, RegProxyDmaFreeReq, RegProxyDmaIoHeader,
    RegProxyRegAccess, RegProxyTransport, RegProxyWaitIrqReq, RegProxyWaitIrqResp, Rtw89ChDma,
    Rtw89H2cHeader, Rtw89PciRxBd, Rtw89PciTxBd, Rtw89PcieDriver, Rtw89RxDesc, Rtw89TxDesc,
    TX_BE_INFLIGHT_CAP, TX_BE_RING_LEN, TX_FW_RING_LEN, TX_MGMT_RING_LEN, VerifiedPcieFirmware,
    build_synthetic_mfw_image, compute_8852c_channel_config, compute_sha256_hex,
    inject_mock_raw_rx_packet, inject_mock_rpq_release, inject_mock_rx_frame, lookup_pcie_device,
    parse_firmware_image, parse_pci_ven_dev_from_path, read_mock_ch12_slot, read_mock_tx_wd_frame,
    rtw89_decode_rate, rtw89_encode_rate, validate_relative_firmware_path,
};
use justdrop_radio_proto::rtw89_desc::{
    RTW89_PCI_RXBD_INFO_SIZE, RTW89_PCI_TXADDR_INFO_V1_SIZE, RTW89_PCI_TXWP_INFO_SIZE,
    RTW89_TXWD_V1_FULL_SIZE, Rtw89PciRppFmt, Rtw89PciRxbdInfo, Rtw89PhyStsHdr,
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

#[test]
fn abi_contract_matches_driver_regproxy_and_rtl8852ce_v1_exact_values() {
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
    assert_eq!(IOCTL_REGPROXY_BATCH_REG, 0x8000_E024);
    assert_eq!(REGPROXY_FLAG_BATCH_IOCTL, 1 << 5);

    // Hardware-verified RTL8852CE PCIe V1 register offsets & bitmasks (`rtw8852ce.c` / `pci.h` / `reg.h`).
    assert_eq!(regs::R_AX_PCIE_INIT_CFG1, 0x1000);
    assert_eq!(regs::B_AX_TXHCI_EN, 0x0000_0080); // BIT(7)
    assert_eq!(regs::B_AX_RXHCI_EN, 0x0000_8000); // BIT(15)
    assert_eq!(regs::B_AX_STOP_PCIEIO, 0x0002_0000); // BIT(17) B_AX_STOP_AXI_MST
    assert_eq!(regs::R_AX_PCIE_DMA_STOP1, 0x1010);
    assert_eq!(regs::R_AX_PCIE_DMA_STOP2, 0x11C0);
    assert_eq!(regs::R_AX_TXBD_RWPTR_CLR1, 0x1014);
    assert_eq!(regs::R_AX_TXBD_RWPTR_CLR2_V1, 0x11C4);
    assert_eq!(regs::R_AX_RXBD_RWPTR_CLR_V1, 0x1200);
    assert_eq!(regs::R_AX_ACH0_TXBD_NUM, 0x1024);
    assert_eq!(regs::R_AX_CH8_TXBD_NUM, 0x1034);
    assert_eq!(regs::R_AX_CH12_TXBD_NUM, 0x1038);
    assert_eq!(regs::R_AX_ACH0_TXBD_IDX, 0x1058);
    assert_eq!(regs::R_AX_CH8_TXBD_IDX, 0x1078);
    assert_eq!(regs::R_AX_CH12_TXBD_IDX, 0x1080);
    assert_eq!(regs::R_AX_RXQ_RXBD_NUM, 0x1210);
    assert_eq!(regs::R_AX_RXQ_RXBD_IDX, 0x1218);
    assert_eq!(regs::R_AX_RXQ_RXBD_DESA_L, 0x1220);
    assert_eq!(regs::R_AX_ACH0_TXBD_DESA_L, 0x1230);
    assert_eq!(regs::R_AX_CH8_TXBD_DESA_L, 0x1270);
    assert_eq!(regs::R_AX_CH12_TXBD_DESA_L, 0x1280);
    assert_eq!(regs::R_AX_ACH0_BDRAM_CTRL_V1, 0x1300);
    assert_eq!(regs::R_AX_CH8_BDRAM_CTRL_V1, 0x1320);
    assert_eq!(regs::R_AX_CH12_BDRAM_CTRL_V1, 0x1328);
    assert_eq!(regs::R_AX_PCIE_HIMR00, 0x10B0);
    assert_eq!(regs::R_AX_PCIE_HIMR00_V1, 0x30B0);
    assert_eq!(regs::R_AX_PCIE_HISR00_V1, 0x30B4);
    assert_eq!(regs::R_AX_RX_FLTR_OPT, 0xCE20);

    assert_eq!(size_of::<RegProxyDeviceInfo>(), 32);
    assert_eq!(size_of::<RegProxyRegAccess>(), 16);
    assert_eq!(size_of::<RegProxyDmaAllocReq>(), 16);
    assert_eq!(size_of::<RegProxyDmaAllocResp>(), 24);
    assert_eq!(size_of::<RegProxyDmaFreeReq>(), 8);
    assert_eq!(size_of::<RegProxyDmaIoHeader>(), 16);
    assert_eq!(size_of::<RegProxyWaitIrqReq>(), 8);
    assert_eq!(size_of::<RegProxyWaitIrqResp>(), 16);
    assert_eq!(size_of::<RegProxyBatchOp>(), 16);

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
fn firmware_store_pins_real_upstream_sha256_and_rejects_tampered_traversal_and_symlinks() {
    // Verify default allowlist pins real upstream linux-firmware SHA-256 digests (NOT placeholder!).
    let spec_8852c = FirmwareSpec::default_for_chipset(PcieChipset::Rtl8852ce);
    assert_eq!(spec_8852c.allowed_sha256, vec![RTW89_8852C_FW_SHA256]);
    assert_eq!(
        RTW89_8852C_FW_SHA256,
        "95e4226f7a4c2a506a5ea2bb8b6247842dd12fc312639750881c5bfdec7bbec5"
    );
    let spec_8922a = FirmwareSpec::default_for_chipset(PcieChipset::Rtl8922ae);
    assert_eq!(spec_8922a.allowed_sha256, vec![RTW89_8922A_FW_SHA256]);
    assert_eq!(
        RTW89_8922A_FW_SHA256,
        "d11927f593c82879bd0437435475d7915a60932374747984b3dc906a23009dea"
    );

    let dir = TempDir::new().expect("tempdir");
    let fw_dir = dir.path().join("rtw89");
    let lic_dir = dir.path().join("LICENSES");
    fs::create_dir_all(&fw_dir).expect("mkdir rtw89");
    fs::create_dir_all(&lic_dir).expect("mkdir LICENSES");

    let valid_blob = vec![0x42u8; 8192];
    let valid_hash = compute_sha256_hex(&valid_blob);
    let fw_file = dir.path().join(RTW89_8852C_FW_PATH);
    fs::write(&fw_file, &valid_blob).expect("write fw");
    fs::write(
        lic_dir.join(REALTEK_FIRMWARE_LICENSE_FILE),
        "Realtek firmware redistribution notice",
    )
    .expect("write license in LICENSES/");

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
fn rtw89_mfw_container_and_section_parser_roundtrip_and_validation() {
    let imem = vec![0x11u8; 4096];
    let dmem = vec![0x22u8; 1024];
    let sec = vec![0x33u8; 384];
    let mfw_blob = build_synthetic_mfw_image(
        (0, 27, 122, 0),
        &[
            (0x0010_0000, 2, &imem),
            (0x0021_B000, 1, &dmem),
            (0x0023_7C00, 9, &sec),
        ],
    );

    let parsed = parse_firmware_image(&mfw_blob, 0).expect("parse MFW image");
    assert!(parsed.mfw.is_some());
    assert_eq!(parsed.selected_cv, Some(0));
    assert_eq!(parsed.header.hdr_ver, 0);
    assert_eq!(parsed.header.version, (0, 27, 122, 0));
    assert_eq!(parsed.header.sections.len(), 3);
    assert_eq!(parsed.header.sections[0].dl_addr, 0x0010_0000);
    assert_eq!(parsed.header.sections[0].section_type, 2);
    assert_eq!(
        parsed
            .section_payload(&parsed.header.sections[0])
            .expect("sec0"),
        imem.as_slice()
    );
    assert_eq!(
        parsed
            .section_payload(&parsed.header.sections[1])
            .expect("sec1"),
        dmem.as_slice()
    );
    assert_eq!(
        parsed
            .section_payload(&parsed.header.sections[2])
            .expect("sec2"),
        sec.as_slice()
    );

    let dl_hdr = parsed.build_download_header(true);
    assert_eq!(dl_hdr.len(), 32 + 3 * 16);
    assert_eq!(parsed.chunk_size(true), 2020);

    // Truncated MFW blob must be rejected cleanly.
    assert!(parse_firmware_image(&mfw_blob[..40], 0).is_err());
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
fn rtw89_pcie_v1_bringup_fwdl_h2c_bb_rf_channel_and_c2h_filtering() {
    // 256 KiB BAR2 matching real RTL8852CE hardware (covers MAC 0x0000..0xFFFF + BB/RF 0x10000..0x1FFFF).
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x40000,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open rtl8852ce");

    // Upload a real MFW-structured image with 2 sections (IMEM 3000B + DMEM 512B).
    let mfw_blob = build_synthetic_mfw_image(
        (0, 27, 122, 0),
        &[
            (0x0010_0000, 2, &[0xA5u8; 3000]),
            (0x0021_B000, 1, &[0x5Au8; 512]),
        ],
    );
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw_blob)
        .expect("synthetic mfw");
    driver.init_and_load_firmware(&fw).expect("init+fw");

    // 5 persistent rings: ACH0 (3: BD+WD+Data), CH8 (3: BD+WD+Data), CH12 (2), RXQ (2), RPQ (2) = 12 DMA allocations.
    assert_eq!(mock.active_dma_count(), 12);
    assert_eq!(mock.peek_reg16(regs::R_AX_ACH0_TXBD_NUM), TX_BE_RING_LEN);
    assert_eq!(mock.peek_reg16(regs::R_AX_CH8_TXBD_NUM), TX_MGMT_RING_LEN);
    assert_eq!(mock.peek_reg16(regs::R_AX_CH12_TXBD_NUM), TX_FW_RING_LEN);
    assert_eq!(mock.peek_reg16(regs::R_AX_RXQ_RXBD_NUM), RX_RING_LEN);
    assert_eq!(
        mock.peek_reg16(rtw8852c_regs::R_AX_RPQ_RXBD_NUM_V1),
        RPQ_RING_LEN
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_WCPU_FW_CTRL),
        regs::WCPU_FW_READY
    );
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::R_AX_SYS_CLK_CTRL) & rtw8852c_regs::B_AX_CPU_CLK_EN,
        0,
        "B_AX_CPU_CLK_EN must be enabled for WCPU ROM FWDL boot"
    );
    assert_eq!(
        mock.peek_reg8(rtw8852c_regs::R_AX_PLATFORM_ENABLE)
            & (rtw8852c_regs::B_AX_PLATFORM_EN
                | rtw8852c_regs::B_AX_WCPU_EN
                | rtw8852c_regs::B_AX_AXIDMA_EN),
        rtw8852c_regs::B_AX_PLATFORM_EN
            | rtw8852c_regs::B_AX_WCPU_EN
            | rtw8852c_regs::B_AX_AXIDMA_EN
    );
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::R_AX_HCI_FUNC_EN_V1)
            & (rtw8852c_regs::B_AX_HCI_TXDMA_EN | rtw8852c_regs::B_AX_HCI_RXDMA_EN),
        rtw8852c_regs::B_AX_HCI_TXDMA_EN | rtw8852c_regs::B_AX_HCI_RXDMA_EN
    );
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::R_AX_WDE_INI_STATUS) & rtw8852c_regs::WDE_MGN_INI_RDY,
        rtw8852c_regs::WDE_MGN_INI_RDY
    );
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::R_AX_PLE_INI_STATUS) & rtw8852c_regs::PLE_MGN_INI_RDY,
        rtw8852c_regs::PLE_MGN_INI_RDY
    );
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::R_AX_HCI_FC_CTRL_V1)
            & (rtw8852c_regs::B_AX_HCI_FC_EN | rtw8852c_regs::B_AX_HCI_FC_CH12_EN),
        rtw8852c_regs::B_AX_HCI_FC_EN | rtw8852c_regs::B_AX_HCI_FC_CH12_EN
    );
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

    // Inspect CH12 DMA ring:
    // Slot 0 = H2C FWDL header (`RTW89_RX_TYPE_H2C = 13`, `H2C_CL_MAC_FWDL`, `H2C_FUNC_MAC_FWHDR_DL`).
    let (bd0, pkt0) = read_mock_ch12_slot(&mock, 0).expect("ch12 slot 0");
    assert_eq!(bd0.option, Rtw89PciTxBd::OPT_LAST_SEGMENT);
    let txwd0 = u32::from_le_bytes([pkt0[0], pkt0[1], pkt0[2], pkt0[3]]);
    assert_eq!(((txwd0 >> 24) & 0x0F) as u8, RTW89_RX_TYPE_H2C);
    let h2c0 = Rtw89H2cHeader::decode(&pkt0[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c0");
    assert_eq!(h2c0.cat, H2C_CAT_MAC);
    assert_eq!(h2c0.class, H2C_CL_MAC_FWDL);
    assert_eq!(h2c0.func, H2C_FUNC_MAC_FWHDR_DL);

    // Slot 1 & 2 = IMEM 3000B split into 2020B + 980B (`RTW89_RX_TYPE_FWDL = 14`), Slot 3 = DMEM 512B.
    let (_bd1, pkt1) = read_mock_ch12_slot(&mock, 1).expect("ch12 slot 1");
    let txwd1 = u32::from_le_bytes([pkt1[0], pkt1[1], pkt1[2], pkt1[3]]);
    assert_eq!(((txwd1 >> 24) & 0x0F) as u8, RTW89_RX_TYPE_FWDL);
    assert_eq!(txwd1 & 0x3FFF, 2020);

    let (_bd2, pkt2) = read_mock_ch12_slot(&mock, 2).expect("ch12 slot 2");
    let txwd2 = u32::from_le_bytes([pkt2[0], pkt2[1], pkt2[2], pkt2[3]]);
    assert_eq!(((txwd2 >> 24) & 0x0F) as u8, RTW89_RX_TYPE_FWDL);
    assert_eq!(txwd2 & 0x3FFF, 980);

    let (_bd3, pkt3) = read_mock_ch12_slot(&mock, 3).expect("ch12 slot 3");
    let txwd3 = u32::from_le_bytes([pkt3[0], pkt3[1], pkt3[2], pkt3[3]]);
    assert_eq!(((txwd3 >> 24) & 0x0F) as u8, RTW89_RX_TYPE_FWDL);
    assert_eq!(txwd3 & 0x3FFF, 512);

    // Slot 4 = MACID_PAUSE (unpause 0), Slot 5 = FWROLE_MAINTAIN, Slot 6 = JOININFO,
    // Slot 7 = ADDR_CAM, Slot 8 = CCTLINFO_UD_V1, Slot 9 = CCTLINFO_UD, Slots 10..=13 = USR_EDCA.
    let (_bd4, pkt4) = read_mock_ch12_slot(&mock, 4).expect("ch12 slot 4");
    let h2c4 = Rtw89H2cHeader::decode(&pkt4[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c4");
    assert_eq!(h2c4.class, H2C_CL_MAC_FW_OFLD);
    assert_eq!(h2c4.func, H2C_FUNC_MAC_MACID_PAUSE);

    let (_bd5, pkt5) = read_mock_ch12_slot(&mock, 5).expect("ch12 slot 5");
    let h2c5 = Rtw89H2cHeader::decode(&pkt5[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c5");
    assert_eq!(h2c5.class, H2C_CL_MAC_MEDIA_RPT);
    assert_eq!(h2c5.func, H2C_FUNC_MAC_FWROLE_MAINTAIN);

    let (_bd6, pkt6) = read_mock_ch12_slot(&mock, 6).expect("ch12 slot 6");
    let h2c6 = Rtw89H2cHeader::decode(&pkt6[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c6");
    assert_eq!(h2c6.class, H2C_CL_MAC_MEDIA_RPT);
    assert_eq!(h2c6.func, H2C_FUNC_MAC_JOININFO);

    let (_bd7, pkt7) = read_mock_ch12_slot(&mock, 7).expect("ch12 slot 7");
    let h2c7 = Rtw89H2cHeader::decode(&pkt7[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c7");
    assert_eq!(h2c7.class, H2C_CL_MAC_ADDR_CAM_UPDATE);
    assert_eq!(h2c7.func, H2C_FUNC_MAC_ADDR_CAM_UPD);

    let (_bd8, pkt8) = read_mock_ch12_slot(&mock, 8).expect("ch12 slot 8");
    let h2c8 = Rtw89H2cHeader::decode(&pkt8[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c8");
    assert_eq!(h2c8.class, H2C_CL_MAC_FR_EXCHG);
    assert_eq!(h2c8.func, H2C_FUNC_MAC_CCTLINFO_UD_V1);

    let (_bd9, pkt9) = read_mock_ch12_slot(&mock, 9).expect("ch12 slot 9");
    let h2c9 = Rtw89H2cHeader::decode(&pkt9[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c9");
    assert_eq!(h2c9.class, H2C_CL_MAC_FR_EXCHG);
    assert_eq!(h2c9.func, H2C_FUNC_MAC_CCTLINFO_UD);

    for slot in 10..=13 {
        let (_bd, pkt) = read_mock_ch12_slot(&mock, slot).expect("edca ch12 slot");
        let h2c = Rtw89H2cHeader::decode(&pkt[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("edca h2c");
        assert_eq!(h2c.class, H2C_CL_MAC_FW_OFLD);
        assert_eq!(h2c.func, H2C_FUNC_USR_EDCA);
    }

    // Program custom station MAC -> emits ADDR_CAM (slot 14).
    let custom_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    driver.set_mac_address(custom_mac).expect("set_mac");
    let (_bd14, pkt14) = read_mock_ch12_slot(&mock, 14).expect("ch12 slot 14");
    let h2c14 = Rtw89H2cHeader::decode(&pkt14[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c14");
    assert_eq!(h2c14.class, H2C_CL_MAC_ADDR_CAM_UPDATE);
    let cam_payload = &pkt14[RTW89_FWCMD_TXDESC_V1_SIZE + RTW89_H2C_HEADER_LEN..];
    // Verify SMA (w4..w5) and AWDL BSSID 00:25:00:ff:94:73 (w13..w14) inside ADDR_CAM payload.
    assert_eq!(&cam_payload[16..22], &custom_mac);
    assert_eq!(&cam_payload[54..60], &AWDL_BSSID);

    // Block Ack for a new peer registers peer MACID 1 (slots 15..=19) then emits BA_CAM (slot 20).
    driver
        .configure_block_ack(BlockAckConfig {
            peer_mac: [0x02, 0x10, 0x20, 0x30, 0x40, 0x50],
            tid: 3,
            window_size: 64,
            start_seq: 42,
            direction: BlockAckDirection::Tx,
            enabled: true,
        })
        .expect("ba config");
    let (_bd17, pkt17) = read_mock_ch12_slot(&mock, 17).expect("peer addr_cam slot 17");
    let h2c17 = Rtw89H2cHeader::decode(&pkt17[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c17");
    assert_eq!(h2c17.class, H2C_CL_MAC_ADDR_CAM_UPDATE);
    let (_bd20, pkt20) = read_mock_ch12_slot(&mock, 20).expect("ba_cam slot 20");
    let h2c20 = Rtw89H2cHeader::decode(&pkt20[RTW89_FWCMD_TXDESC_V1_SIZE..]).expect("h2c20");
    assert_eq!(h2c20.class, H2C_CL_BA_CAM);
    assert_eq!(h2c20.func, H2C_FUNC_MAC_BA_CAM);

    // Verify AWDL channel tuning writes real MAC + BB (0x10000+) + RF SWSI V1 registers.
    let cfg6 = compute_8852c_channel_config(6, ChannelBandwidth::Mhz20).expect("ch6");
    assert_eq!(cfg6.center_freq_mhz, 2437);
    assert!(cfg6.is_2g);
    driver
        .set_channel(6, ChannelBandwidth::Mhz20)
        .expect("tune ch 6 20MHz");
    assert_eq!(mock.peek_reg8(rtw8852c_regs::R_AX_WMAC_RFMOD) & 0x03, 0);
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::BB_CR_BASE + rtw8852c_regs::R_FC0_V1) & 0x1FFF,
        2437
    );
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::BB_CR_BASE + rtw8852c_regs::R_UPD_CLK_ADC)
            & rtw8852c_regs::B_ENABLE_CCK,
        0
    );

    let cfg44 = compute_8852c_channel_config(44, ChannelBandwidth::Mhz80).expect("ch44");
    assert_eq!(cfg44.center_ch, 42);
    assert_eq!(cfg44.center_freq_mhz, 5210);
    driver
        .set_channel(44, ChannelBandwidth::Mhz80)
        .expect("tune ch 44 80MHz");
    assert_eq!(mock.peek_reg8(rtw8852c_regs::R_AX_WMAC_RFMOD) & 0x03, 2);
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::BB_CR_BASE + rtw8852c_regs::R_FC0_V1) & 0x1FFF,
        5210
    );

    let cfg149 = compute_8852c_channel_config(149, ChannelBandwidth::Mhz80).expect("ch149");
    assert_eq!(cfg149.center_ch, 155);
    assert_eq!(cfg149.center_freq_mhz, 5775);
    driver
        .set_channel(149, ChannelBandwidth::Mhz80)
        .expect("tune ch 149 80MHz");
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::BB_CR_BASE + rtw8852c_regs::R_FC0_V1) & 0x1FFF,
        5775
    );
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::BB_CR_BASE + rtw8852c_regs::R_UPD_CLK_ADC)
            & rtw8852c_regs::B_ENABLE_CCK,
        0
    );
    // Confirm RF SWSI V1 writes landed.
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::BB_CR_BASE + rtw8852c_regs::R_SWSI_DATA_V1),
        0
    );

    driver.start().expect("start");
    assert_ne!(mock.peek_reg32(regs::R_AX_PCIE_HIMR00_V1), 0);

    // Inject a C2H packet (rpkttype=10) + PPDU_STAT packet (rpkttype=1) + valid Wi-Fi frame:
    // ONLY the valid Wi-Fi frame must be returned by `receive_frames()`, and PPDU_STAT updates RSSI!
    let c2h_desc = Rtw89RxDesc {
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
    let c2h_hw_size = RTW89_PCI_RXBD_INFO_SIZE + RTW89_RX_DESC_SIZE + 16;
    let c2h_bd = Rtw89PciRxbdInfo {
        hw_size: c2h_hw_size as u16,
        fs: true,
        ls: true,
        tag: 1,
    };
    let mut c2h_pkt = c2h_bd.encode().to_vec();
    c2h_pkt.extend_from_slice(&c2h_desc.encode());
    c2h_pkt.extend_from_slice(&[0xCCu8; 16]);
    inject_mock_raw_rx_packet(&mock, &c2h_pkt, 100).expect("inject c2h");

    // PPDU_STAT with rssi_avg = 148 -> (148 >> 1) - 110 = -36 dBm.
    let ppdu_desc = Rtw89RxDesc {
        rxd_len: 8,
        rpkttype: RTW89_RX_TYPE_PPDU_STAT,
        ..c2h_desc
    };
    let ppdu_bd = Rtw89PciRxbdInfo {
        hw_size: (RTW89_PCI_RXBD_INFO_SIZE + RTW89_RX_DESC_SIZE + 8) as u16,
        fs: true,
        ls: true,
        tag: 2,
    };
    let mut ppdu_pkt = ppdu_bd.encode().to_vec();
    ppdu_pkt.extend_from_slice(&ppdu_desc.encode());
    ppdu_pkt.extend_from_slice(
        &Rtw89PhyStsHdr {
            ie_map: 0,
            hdr_2_en: false,
            valid: true,
            len_8b: 1,
            rssi_avg: 148,
            rssi_a: 148,
            rssi_b: 148,
        }
        .encode(),
    );
    inject_mock_raw_rx_packet(&mock, &ppdu_pkt, 101).expect("inject ppdu");

    let wifi_frame = build_dot11_frame(
        0x00D0,
        custom_mac,
        [0x02, 0x99, 0x88, 0x77, 0x66, 0x55],
        AWDL_BSSID,
        b"REAL_AWDL_PSF_AFTER_C2H",
    );
    let wifi_meta = FrameMeta {
        timestamp_us: 200,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -37,
        rate_mbps: 24,
        flags: FrameFlags::AWDL_ACTION,
        payload_len: wifi_frame.len() as u32,
        crc32: 0,
    };
    inject_mock_rx_frame(&mock, &wifi_meta, &wifi_frame, true).expect("inject wifi");

    let rx = driver.receive_frames().expect("receive_frames");
    assert_eq!(rx.len(), 1, "C2H and PPDU_STAT must be filtered out");
    assert_eq!(rx[0].payload, wifi_frame);
    let counters = driver.counters();
    assert_eq!(counters.c2h_packets, 1);
    assert_eq!(counters.ppdu_stat_packets, 1);
    assert_eq!(counters.rx_packets, 1);
    assert_eq!(counters.awdl_action_frames, 1);
    assert_eq!(counters.last_rssi_dbm, -36);

    driver.stop().expect("stop");
    assert_eq!(mock.peek_reg32(regs::R_AX_PCIE_HIMR00_V1), 0);
    assert_eq!(mock.active_dma_count(), 0);
}

#[test]
fn rtw89_pcie_descriptors_and_dma_ring_framing_roundtrip() {
    // 1. 8-byte truncated TXBD & RXBD encode/decode roundtrip (with 40-bit DMA addresses).
    let txbd = Rtw89PciTxBd {
        length: 148,
        option: Rtw89PciTxBd::OPT_LAST_SEGMENT,
        dma_addr: 0x0000_0001_2345_6000,
        reserved: 0,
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

    // 3. Full driver TXBD + RXBD DMA ring verification on RTL8852CE (64 KiB mock BAR).
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
        PcieChipset::Rtl8852ce,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open rtl8852ce");
    let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, vec![0xA5; 8192])
        .expect("synthetic fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");

    // 5 ring sets (ACH0, CH8, CH12, RXQ, RPQ) = 12 persistent DMA allocations.
    assert_eq!(mock.active_dma_count(), 12);
    assert_eq!(mock.peek_reg16(regs::R_AX_ACH0_TXBD_NUM), TX_BE_RING_LEN);
    assert_eq!(mock.peek_reg16(regs::R_AX_CH8_TXBD_NUM), TX_MGMT_RING_LEN);
    assert_eq!(mock.peek_reg16(regs::R_AX_CH12_TXBD_NUM), TX_FW_RING_LEN);
    assert_eq!(mock.peek_reg16(regs::R_AX_RXQ_RXBD_NUM), RX_RING_LEN);
    assert_eq!(
        mock.peek_reg16(rtw8852c_regs::R_AX_RPQ_RXBD_NUM_V1),
        RPQ_RING_LEN
    );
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
    // Verify real RTL8852CE WD-page format: 56B TXWD V1 + 8B WP_INFO + 6B ADDR_INFO_V1 -> separate payload DMA!
    let expected_wd_len =
        (RTW89_TXWD_V1_FULL_SIZE + RTW89_PCI_TXWP_INFO_SIZE + RTW89_PCI_TXADDR_INFO_V1_SIZE) as u16;
    driver
        .transmit_frame(&tx_meta, &dot11_mgmt)
        .expect("tx mgmt");
    assert_eq!(mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX), 1);

    let (mgmt_bd, mgmt_txwd, mgmt_wp, mgmt_addrs, mgmt_payload) =
        read_mock_tx_wd_frame(&mock, true, 0).expect("read mgmt WD page");
    assert_eq!(mgmt_bd.option, Rtw89PciTxBd::OPT_LAST_SEGMENT);
    assert_eq!(mgmt_bd.length, expected_wd_len);
    assert!(mgmt_txwd.wd_page);
    assert_eq!(mgmt_txwd.wp_offset, 0);
    assert_eq!(mgmt_txwd.ch_dma, Rtw89ChDma::Ch8Mgmt as u8);
    assert_eq!(mgmt_txwd.pkt_size as usize, dot11_mgmt.len());
    assert!(mgmt_wp.is_valid());
    assert_eq!(mgmt_addrs.len(), 1);
    assert!(mgmt_addrs[0].last_segment);
    assert_eq!(mgmt_payload, dot11_mgmt);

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
    assert_eq!(mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX), 1);
    let (be_bd, be_txwd, be_wp, be_addrs, be_payload) =
        read_mock_tx_wd_frame(&mock, false, 0).expect("read be WD page");
    assert_eq!(be_bd.length, expected_wd_len);
    assert!(be_txwd.wd_page);
    assert_eq!(be_txwd.ch_dma, Rtw89ChDma::Ch0Be as u8);
    assert!(!be_txwd.agg_en);
    assert_eq!(be_txwd.data_bw, ChannelBandwidth::Mhz80.to_wire_byte());
    assert!(be_wp.is_valid());
    assert_eq!(be_addrs.len(), 1);
    assert!(be_addrs[0].last_segment);
    assert_eq!(be_payload, dot11_data);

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
    assert_eq!(mock.peek_reg32(regs::R_AX_PCIE_HIMR00_V1), 0);
    assert_eq!(mock.peek_reg32(regs::R_AX_PCIE_HIMR00), 0);
    assert_eq!(mock.peek_reg32(regs::R_AX_RX_FLTR_OPT), 0);
    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_DMA_STOP1),
        regs::PCIE_DMA_STOP_ALL
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_DMA_STOP2),
        regs::B_AX_TX_STOP2_ALL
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
        assert_eq!(mock.active_dma_count(), 12);
        assert_eq!(mock.reset_dma_calls(), 0);
        // Intentionally drop driver WITHOUT calling stop()!
    }

    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_HIMR00_V1),
        0,
        "V1 PCIe IRQs must be masked on drop"
    );
    assert_eq!(
        mock.peek_reg32(regs::R_AX_PCIE_HIMR00),
        0,
        "HAXI IRQs must be masked on drop"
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
        "B_AX_STOP_AXI_MST must be asserted on drop"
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
    while mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX) == 0 && std::time::Instant::now() < tx_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(mock.peek_reg16(regs::R_AX_CH8_TXBD_IDX), 1);
    let (_bd, txwd, wp, _addrs, dma_payload) =
        read_mock_tx_wd_frame(&mock, true, 0).expect("read DMA WD TX slot");
    assert!(txwd.wd_page);
    assert!(wp.is_valid());
    assert_eq!(dma_payload, awdl_action);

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

#[test]
fn batch_reg_ioctl_abi_execution_validation_and_fallback() {
    let mock =
        MockRegProxyTransport::new_for_chipset_with_bar_len(PcieChipset::Rtl8852ce, 0x10_0000);
    assert_ne!(
        mock.device_info().expect("device_info").flags & REGPROXY_FLAG_BATCH_IOCTL,
        0,
        "mock transport must advertise REGPROXY_FLAG_BATCH_IOCTL (bit 5)"
    );

    // 1. Mixed WRITE -> MASK_WRITE -> DELAY_US -> READ batch executes atomically in order.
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
    mock.batch_reg(&mut ops).expect("batch_reg must succeed");
    assert_eq!(ops[3].value, 0x1234_AB78);
    assert_eq!(ops[5].value, 0xBEEF);
    assert_eq!(ops[7].value, 0x5A);

    // 2. Atomic fail-closed: an invalid op in the batch must NOT execute earlier writes.
    mock.write32(0x1008, 0x1111_2222).expect("seed");
    let mut bad_ops = [
        RegProxyBatchOp::write32(0x1008, 0x9999_9999),
        RegProxyBatchOp::write32(0x1002, 0xDEAD_BEEF), // unaligned 32-bit!
    ];
    assert!(mock.batch_reg(&mut bad_ops).is_err());
    assert_eq!(
        mock.read32(0x1008).expect("read"),
        0x1111_2222,
        "failed batch must not partially apply earlier writes"
    );

    // 3. Reject delay exceeding REGPROXY_MAX_BATCH_DELAY_US (5000 us).
    let mut too_long_delay = [RegProxyBatchOp::delay_us(5001)];
    assert!(mock.batch_reg(&mut too_long_delay).is_err());

    // 4. Fallback path when REGPROXY_FLAG_BATCH_IOCTL is cleared.
    let mut fb_ops = [
        RegProxyBatchOp::write32(0x1010, 0xCAFE_0001),
        RegProxyBatchOp::mask_write32(0x1010, 0x0000_00FF, 0x0000_0042),
        RegProxyBatchOp::read32(0x1010),
    ];
    justdrop_radio_pcie::execute_batch_fallback(&mock, &mut fb_ops)
        .expect("execute_batch_fallback");
    assert_eq!(fb_ops[2].value, 0xCAFE_0042);
}

#[test]
fn rpq_release_reclamation_and_wp_slot_recycling() {
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x10_0000,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open");
    let mfw_blob = build_synthetic_mfw_image((0, 27, 122, 0), &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw_blob).expect("fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");
    driver.start().expect("start");

    let frame = build_dot11_frame(
        0x00D0,
        [0xFF; 6],
        driver.station_mac(),
        AWDL_BSSID,
        b"AWDL_RPQ_RECLAIM_TEST",
    );
    let meta = FrameMeta {
        timestamp_us: 1000,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -35,
        rate_mbps: 24,
        flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
        payload_len: frame.len() as u32,
        crc32: 0,
    };

    // Transmit 3 management frames on CH8 and collect their assigned WP sequence numbers.
    let mut wp_seqs = Vec::new();
    for slot in 0..3u16 {
        driver.transmit_frame(&meta, &frame).expect("tx");
        let (_bd, _txwd, wp, _addrs, payload) =
            read_mock_tx_wd_frame(&mock, true, slot).expect("read WD");
        assert!(wp.is_valid());
        assert_eq!(payload, frame);
        wp_seqs.push(wp.seq());
    }
    assert_eq!(driver.counters().tx_ok, 3);
    assert_eq!(driver.counters().tx_mgmt_ok, 3);
    assert_eq!(driver.counters().rpq_reclaimed, 0);

    // Inject 2 TX_DONE + 1 TX_FAIL release reports into RPQ (`R_AX_RPQ_RXBD_*_V1`).
    inject_mock_rpq_release(
        &mock,
        &[
            Rtw89PciRppFmt {
                mac_id: 0,
                qsel: Rtw89ChDma::Ch8Mgmt as u8,
                tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
                seq: wp_seqs[0],
                polluted: false,
            },
            Rtw89PciRppFmt {
                mac_id: 0,
                qsel: Rtw89ChDma::Ch8Mgmt as u8,
                tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
                seq: wp_seqs[1],
                polluted: false,
            },
            Rtw89PciRppFmt {
                mac_id: 0,
                qsel: Rtw89ChDma::Ch8Mgmt as u8,
                tx_status: Rtw89PciRppFmt::TX_STATUS_RETRY_LIMIT,
                seq: wp_seqs[2],
                polluted: false,
            },
        ],
        10_000,
    )
    .expect("inject RPQ");

    let reclaimed = driver.drain_rpq().expect("drain_rpq");
    assert_eq!(reclaimed, 3);
    let counters = driver.counters();
    assert_eq!(counters.rpq_reclaimed, 3);
    assert_eq!(counters.rpq_tx_done, 2);
    assert_eq!(counters.rpq_tx_fail, 1);
    assert_eq!(counters.rpq_hw_idx, 1);

    driver.stop().expect("stop");
}

#[test]
fn dmac_cmac_port0_cctl_respba_and_mmio_adapter_verification() {
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x10_0000,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open");
    assert_eq!(driver.bar_length(), 0x10_0000);
    assert!(driver.supports_batch_ioctl());

    let mfw_blob = build_synthetic_mfw_image((0, 27, 122, 0), &[(0x0010_0000, 2, &[0xA5u8; 1024])]);
    let fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw_blob).expect("fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");

    // Verify DMAC WDRLS/RPQ, STA-SCH, MPDU-PROC, CMAC PTCL/TRXPTCL/RMAC/NAV, Port 0, and RESPBA CAM.
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::R_AX_WDRLS_CFG) & rtw8852c_regs::B_AX_WDRLS_MODE_MASK,
        rtw8852c_regs::RTW89_RPR_MODE_POH,
        "WDRLS must be configured in POH mode (0) for RPQ release reports"
    );
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::R_AX_RLSRPT0_CFG1),
        0,
        "RLSRPT0 aggnum & timeout must be configured for RPQ release reports"
    );
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::R_AX_SS_CTRL) & rtw8852c_regs::B_AX_SS_EN,
        0,
        "STA scheduler must be enabled"
    );
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::R_AX_PORT_CFG_P0) & rtw8852c_regs::B_AX_PORT_FUNC_EN,
        0,
        "Port 0 must be enabled"
    );
    assert_eq!(
        (mock.peek_reg32(rtw8852c_regs::R_AX_PORT_CFG_P0) & rtw8852c_regs::B_AX_NET_TYPE_MASK)
            >> rtw8852c_regs::B_AX_NET_TYPE_MASK.trailing_zeros(),
        1,
        "Port 0 net_type must be AD_HOC (1) for AWDL"
    );
    assert_eq!(
        mock.peek_reg8(rtw8852c_regs::R_AX_CTN_TXEN),
        rtw8852c_regs::B_AX_CTN_TXEN_ALL_MASK as u8,
        "CMAC contention TX queues must all be enabled"
    );
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::R_AX_TRXPTCL_RESP_0)
            & rtw8852c_regs::B_AX_WMAC_SPEC_SIFS_OFDM_MASK,
        0,
        "TRXPTCL 16 us OFDM SIFS must be programmed for HW ACKs"
    );
    assert_ne!(
        mock.peek_reg8(rtw8852c_regs::R_AX_RCR) & rtw8852c_regs::B_AX_CH_EN_MASK,
        0,
        "RMAC RCR must enable CH0 RX"
    );
    // Verify RTL8852CE programs `rtw89_pci_mode_op` for `MAC_AX_BD_TRUNC`:
    // `B_AX_HOST_ADDR_INFO_8B_SEL` set in `R_AX_TX_ADDRESS_INFO_MODE_SETTING` (`0x8810`)
    // and `B_AX_WD_ADDR_INFO_LENGTH` cleared in `R_AX_PKTIN_SETTING` (`0x9A14`).
    assert_ne!(
        mock.peek_reg32(rtw8852c_regs::R_AX_TX_ADDRESS_INFO_MODE_SETTING)
            & rtw8852c_regs::B_AX_HOST_ADDR_INFO_8B_SEL,
        0,
        "RTL8852CE must set B_AX_HOST_ADDR_INFO_8B_SEL per rtw89_pci_mode_op (MAC_AX_BD_TRUNC)"
    );
    assert_eq!(
        mock.peek_reg32(rtw8852c_regs::R_AX_PKTIN_SETTING)
            & rtw8852c_regs::B_AX_WD_ADDR_INFO_LENGTH,
        0,
        "RTL8852CE must clear B_AX_WD_ADDR_INFO_LENGTH in R_AX_PKTIN_SETTING"
    );

    // Verify `TransportMmioAdapter::write32_mask` uses Linux `rtw89_write32_mask` UNSHIFTED val semantics!
    let mmio = driver.mmio_adapter();
    mmio.write32(0x02_1000, 0xAAAA_0000).expect("write32");
    mmio.write32_mask(0x02_1000, 0x0000_00F0, 0x0A)
        .expect("write32_mask");
    assert_eq!(
        mmio.read32(0x02_1000).expect("read32"),
        0xAAAA_00A0,
        "TransportMmioAdapter::write32_mask must shift val by mask.trailing_zeros()"
    );
    mmio.batch_write32(&[(0x02_1004, 0x1122_3344), (0x02_1008, 0x5566_7788)])
        .expect("batch_write32");
    assert_eq!(mmio.read32(0x02_1004).expect("r1"), 0x1122_3344);
    assert_eq!(mmio.read32(0x02_1008).expect("r2"), 0x5566_7788);

    driver.stop().expect("stop");
}

#[test]
fn tx_be_ring_full_backpressure_preserves_in_flight_slots_and_resumes_after_rpq_release() {
    assert_eq!(TX_BE_RING_LEN, 128);
    assert_eq!(TX_BE_INFLIGHT_CAP, 32);
    assert_eq!(RX_RING_LEN, 256);
    assert_eq!(RPQ_RING_LEN, 256);

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x10_0000,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open");
    let mfw_blob = build_synthetic_mfw_image((0, 27, 122, 0), &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw_blob).expect("fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");
    driver.start().expect("start");

    let station_mac = driver.station_mac();
    let peer_mac = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];

    let make_data_frame = |seq_tag: u16| -> (FrameMeta, Vec<u8>) {
        let mut body = b"BE_TX_RING_FLOW_CONTROL_PAYLOAD_".to_vec();
        body.extend_from_slice(&seq_tag.to_le_bytes());
        let frame = build_dot11_frame(0x0008, peer_mac, station_mac, AWDL_BSSID, &body);
        let meta = FrameMeta {
            timestamp_us: 1000 + u64::from(seq_tag),
            channel: 149,
            bandwidth: ChannelBandwidth::Mhz80,
            rssi_dbm: -40,
            rate_mbps: 56, // HT20 MCS7
            flags: FrameFlags::HT | FrameFlags::SHORT_GI | FrameFlags::INJECT_NO_ACK,
            payload_len: frame.len() as u32,
            crc32: 0,
        };
        (meta, frame)
    };

    // 1. Fill all `TX_BE_INFLIGHT_CAP` (32) outstanding BE slots without any RPQ release.
    let mut wp_seqs = Vec::with_capacity(TX_BE_INFLIGHT_CAP as usize);
    for idx in 0..TX_BE_INFLIGHT_CAP {
        let (meta, frame) = make_data_frame(idx);
        driver
            .transmit_frame(&meta, &frame)
            .unwrap_or_else(|e| panic!("slot {idx} should fit within BE inflight cap: {e}"));
        let (_bd, _txwd, wp, _addrs, dma_payload) =
            read_mock_tx_wd_frame(&mock, false, idx).expect("read BE WD slot");
        assert!(wp.is_valid());
        assert_eq!(dma_payload, frame);
        wp_seqs.push(wp.seq());
    }
    assert_eq!(driver.counters().tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP));
    assert_eq!(driver.counters().tx_ring_full, 0);

    // Snapshot slot 0 WD page & payload before triggering RingFull.
    let slot0_before = read_mock_tx_wd_frame(&mock, false, 0).expect("snapshot slot 0");

    // 2. Next submission MUST fail with `PcieRadioError::RingFull` (and NEVER overwrite slot 0!).
    let (overflow_meta, overflow_frame) = make_data_frame(999);
    let err = driver
        .transmit_frame(&overflow_meta, &overflow_frame)
        .expect_err("33rd frame without RPQ release must hit BE inflight cap and return RingFull");
    assert!(matches!(err, PcieRadioError::RingFull));
    assert_eq!(driver.counters().tx_ring_full, 1);
    assert_eq!(driver.counters().tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP));

    let slot0_after = read_mock_tx_wd_frame(&mock, false, 0).expect("re-read slot 0");
    assert_eq!(
        slot0_after, slot0_before,
        "RingFull MUST leave in-flight slot 0 WD page and DMA payload completely intact"
    );

    // 3. Inject RPQ release for WP seq 0 (BE0 qsel=0x00) -> next transmit_frame MUST succeed!
    //    Include a duplicate release for seq 0 to prove `inflight_count` cannot underflow/double-count.
    inject_mock_rpq_release(
        &mock,
        &[
            Rtw89PciRppFmt {
                mac_id: 0,
                qsel: 0x00, // RTW89_TX_QSEL_BE_0 -> ACH0
                tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
                seq: wp_seqs[0],
                polluted: false,
            },
            Rtw89PciRppFmt {
                mac_id: 0,
                qsel: 0x00,
                tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
                seq: wp_seqs[0],
                polluted: false,
            },
        ],
        50_000,
    )
    .expect("inject RPQ release for slot 0");

    driver
        .transmit_frame(&overflow_meta, &overflow_frame)
        .expect("transmit after RPQ release must succeed");
    let counters = driver.counters();
    assert_eq!(counters.tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP) + 1);
    let (_bd, _txwd, wp_new, _addrs, payload_new) =
        read_mock_tx_wd_frame(&mock, false, TX_BE_INFLIGHT_CAP).expect("read new BD slot 32");
    assert_eq!(wp_new.seq(), TX_BE_INFLIGHT_CAP);
    assert_eq!(payload_new, overflow_frame);
    // Still at cap (32 in flight: seqs 1..=32) even despite duplicate seq 0 RPP!
    assert!(matches!(
        driver.transmit_frame(&overflow_meta, &overflow_frame),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(driver.counters().tx_ring_full, 2);

    // 4. Verify hardware TXBD BD-ring-full check (`next_host == hw_idx`) independently of WP pool:
    //    release WP seq 1 via RPQ so WP pool has space, then stall `R_AX_ACH0_TXBD_IDX` hw_idx
    //    at `next_host` (`34`) while host_idx is `33`.
    inject_mock_rpq_release(
        &mock,
        &[Rtw89PciRppFmt {
            mac_id: 0,
            qsel: 0x00,
            tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
            seq: wp_seqs[1],
            polluted: false,
        }],
        51_000,
    )
    .expect("inject RPQ release for slot 1");
    let cur_host = TX_BE_INFLIGHT_CAP + 1;
    assert_eq!(mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX), cur_host);
    let stalled_hw = (cur_host + 1) % TX_BE_RING_LEN;
    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(stalled_hw) << 16) | u32::from(cur_host),
    );

    let (stalled_meta, stalled_frame) = make_data_frame(1000);
    let bd_full_err = driver
        .transmit_frame(&stalled_meta, &stalled_frame)
        .expect_err("stalled TXBD hw_idx == next_host must return RingFull");
    assert!(matches!(bd_full_err, PcieRadioError::RingFull));
    assert_eq!(driver.counters().tx_ring_full, 3);

    // Unstall `hw_idx` so hardware catches up to `cur_host`: next transmit succeeds using freed capacity.
    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(cur_host) << 16) | u32::from(cur_host),
    );
    driver
        .transmit_frame(&stalled_meta, &stalled_frame)
        .expect("transmit after TXBD hw_idx advances must succeed");
    assert_eq!(
        driver.counters().tx_be_ok,
        u64::from(TX_BE_INFLIGHT_CAP) + 2
    );

    // 5. Wrap-around test past `TX_BE_RING_LEN` (128): release in 16-frame batches and stream 160
    //    more frames so WP seqs 0..127 recycle cleanly without dropping or overwriting in-flight slots.
    let mut in_flight: Vec<u16> = (2..=(TX_BE_INFLIGHT_CAP + 1)).collect();
    for batch_idx in 0u16..10 {
        let release_entries: Vec<Rtw89PciRppFmt> = in_flight
            .drain(..16)
            .map(|seq| Rtw89PciRppFmt {
                mac_id: 0,
                qsel: 0x00,
                tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
                seq,
                polluted: false,
            })
            .collect();
        inject_mock_rpq_release(
            &mock,
            &release_entries,
            60_000 + u64::from(batch_idx) * 1000,
        )
        .expect("inject batch RPQ");
        for offset in 0u16..16 {
            let tag = 2000 + batch_idx * 16 + offset;
            let (meta, frame) = make_data_frame(tag);
            let bd_slot = mock.peek_reg16(regs::R_AX_ACH0_TXBD_IDX) % TX_BE_RING_LEN;
            driver.transmit_frame(&meta, &frame).expect("batch tx");
            let (_bd, _txwd, wp, _addrs, payload) =
                read_mock_tx_wd_frame(&mock, false, bd_slot).expect("read wrapped slot");
            assert_eq!(payload, frame);
            in_flight.push(wp.seq());
        }
    }
    assert_eq!(
        driver.counters().tx_be_ok,
        u64::from(TX_BE_INFLIGHT_CAP) + 2 + 160
    );
    driver.stop().expect("stop");

    // 6. Verify `PcieRadioError::RingFull` -> `RadioError::RingFull` mapping through `PcieRadioAdapter`
    //    without falsely incrementing `tx_drops`.
    assert!(matches!(
        RadioError::from(PcieRadioError::RingFull),
        RadioError::RingFull
    ));
    let mock2 = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x10_0000,
    ));
    let mut driver2 = Rtw89PcieDriver::open(Arc::clone(&mock2)).expect("open2");
    driver2.init_and_load_firmware(&fw).expect("init2");
    let adapter2 = PcieRadioAdapter::new(driver2);
    adapter2.start().expect("adapter2 start");
    // Stall ACH0 TXBD ring at slot 0 (`host_idx=0, hw_idx=1 == next_host`).
    mock2.poke_reg32(regs::R_AX_ACH0_TXBD_IDX, 1u32 << 16);
    let err2 = adapter2
        .send_frame(&stalled_meta, &stalled_frame)
        .expect_err("adapter2 send_frame must surface RadioError::RingFull");
    assert!(matches!(err2, RadioError::RingFull));
    let stats2 = adapter2.snapshot_stats();
    assert_eq!(stats2.tx_drops, 0, "RingFull backpressure is not a drop");
    assert_eq!(stats2.tx_ring_overruns, 1);
    // Unstall hw_idx -> send_frame succeeds!
    mock2.poke_reg32(regs::R_AX_ACH0_TXBD_IDX, 0);
    adapter2
        .send_frame(&stalled_meta, &stalled_frame)
        .expect("send_frame after hw_idx advances must succeed");
    assert_eq!(adapter2.snapshot_stats().tx_frames, 1);
    adapter2.stop().expect("adapter2 stop");
}

#[test]
fn tx_be_stale_wp_slots_reclaimed_only_when_aged_and_hw_caught_up() {
    assert_eq!(DEFAULT_TX_WP_STALE_TIMEOUT, Duration::from_millis(500));

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x10_0000,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open");
    assert_eq!(driver.tx_wp_stale_timeout(), DEFAULT_TX_WP_STALE_TIMEOUT);

    // Use a fast 35 ms stale threshold for deterministic unit testing.
    driver.set_tx_wp_stale_timeout(Duration::from_millis(35));
    assert_eq!(driver.tx_wp_stale_timeout(), Duration::from_millis(35));

    let mfw_blob = build_synthetic_mfw_image((0, 27, 122, 0), &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw_blob).expect("fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");
    driver.start().expect("start");

    let station_mac = driver.station_mac();
    let peer_mac = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
    let make_data_frame = |seq_tag: u16| -> (FrameMeta, Vec<u8>) {
        let mut body = b"STALE_WP_LIVENESS_PAYLOAD_".to_vec();
        body.extend_from_slice(&seq_tag.to_le_bytes());
        let frame = build_dot11_frame(0x0008, peer_mac, station_mac, AWDL_BSSID, &body);
        let meta = FrameMeta {
            timestamp_us: 2000 + u64::from(seq_tag),
            channel: 149,
            bandwidth: ChannelBandwidth::Mhz80,
            rssi_dbm: -40,
            rate_mbps: 56,
            flags: FrameFlags::HT | FrameFlags::SHORT_GI | FrameFlags::INJECT_NO_ACK,
            payload_len: frame.len() as u32,
            crc32: 0,
        };
        (meta, frame)
    };

    // 1. Fill all 32 in-flight BE slots without any RPQ release (`hw_idx == host_idx == 32`).
    for idx in 0..TX_BE_INFLIGHT_CAP {
        let (meta, frame) = make_data_frame(idx);
        driver.transmit_frame(&meta, &frame).expect("fill BE cap");
    }
    let slot0_snapshot = read_mock_tx_wd_frame(&mock, false, 0).expect("snapshot slot 0");

    // 2. Young slots MUST NOT be force-reclaimed even though `hw_idx == host_idx`.
    let (extra_meta, extra_frame) = make_data_frame(500);
    let err_young = driver
        .transmit_frame(&extra_meta, &extra_frame)
        .expect_err("young in-flight slots must not be force-reclaimed");
    assert!(matches!(err_young, PcieRadioError::RingFull));
    assert_eq!(driver.counters().tx_wp_stale_reclaimed, 0);
    assert_eq!(driver.counters().tx_ring_full, 1);
    assert_eq!(
        read_mock_tx_wd_frame(&mock, false, 0).expect("slot 0 intact"),
        slot0_snapshot
    );

    // 3. Age all 32 slots past the 35 ms threshold.
    std::thread::sleep(Duration::from_millis(50));

    // 4. If hardware has NOT yet fetched all BDs (`hw_idx != host_idx`), aged slots MUST NOT be
    //    force-reclaimed (hardware DMA could still be reading them!).
    let cur_host = TX_BE_INFLIGHT_CAP;
    let lagging_hw = cur_host - 2;
    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(lagging_hw) << 16) | u32::from(cur_host),
    );
    let err_lagging = driver
        .transmit_frame(&extra_meta, &extra_frame)
        .expect_err("must not reclaim stale WP slots while hw_idx != host_idx");
    assert!(matches!(err_lagging, PcieRadioError::RingFull));
    assert_eq!(driver.counters().tx_wp_stale_reclaimed, 0);
    assert_eq!(driver.counters().tx_ring_full, 2);

    // 5. Advance mock `hw_idx` to `host_idx`: now the single oldest stale slot is force-reclaimed
    //    and `transmit_frame` succeeds with `tx_wp_stale_reclaimed == 1`.
    mock.poke_reg32(
        regs::R_AX_ACH0_TXBD_IDX,
        (u32::from(cur_host) << 16) | u32::from(cur_host),
    );
    driver
        .transmit_frame(&extra_meta, &extra_frame)
        .expect("aged WP slot with hw_idx == host_idx must be force-reclaimed");
    let c1 = driver.counters();
    assert_eq!(c1.tx_wp_stale_reclaimed, 1);
    assert_eq!(c1.tx_be_ok, u64::from(TX_BE_INFLIGHT_CAP) + 1);
    let (_bd, _txwd, _wp, _addrs, dma_payload) =
        read_mock_tx_wd_frame(&mock, false, cur_host).expect("read newly transmitted slot");
    assert_eq!(dma_payload, extra_frame);

    // 6. Reclaim the remaining 31 aged slots one by one; once all 32 in-flight slots are fresh
    //    again, the 33rd submission hits `RingFull` without reclaiming any young slot!
    for i in 1..TX_BE_INFLIGHT_CAP {
        let (m, f) = make_data_frame(600 + i);
        driver
            .transmit_frame(&m, &f)
            .expect("each remaining aged slot should reclaim 1-by-1");
    }
    assert_eq!(
        driver.counters().tx_wp_stale_reclaimed,
        u64::from(TX_BE_INFLIGHT_CAP)
    );
    let (fresh_meta, fresh_frame) = make_data_frame(999);
    assert!(matches!(
        driver.transmit_frame(&fresh_meta, &fresh_frame),
        Err(PcieRadioError::RingFull)
    ));
    assert_eq!(
        driver.counters().tx_wp_stale_reclaimed,
        u64::from(TX_BE_INFLIGHT_CAP),
        "newly submitted young slots must not be force-reclaimed"
    );

    driver.stop().expect("stop");
}

#[test]
fn rtw89_encode_and_decode_rate_exact_ht_mcs_and_legacy_ofdm() {
    let make_meta = |rate_mbps: u16, flags: FrameFlags| FrameMeta {
        timestamp_us: 0,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz20,
        rssi_dbm: -40,
        rate_mbps,
        flags,
        payload_len: 100,
        crc32: 0,
    };

    // Exact 1:1 HT20 1SS MCS 0..=7 encoding (`(mcs + 1) * 7` Mbps from `justdrop-core/src/awdl.rs`)
    // and round-trip through `rtw89_decode_rate`.
    for mcs in 0u16..=7 {
        let hinted_mbps = (mcs + 1) * 7;
        let expected_hw = 0x080 | mcs;
        let encoded = rtw89_encode_rate(&make_meta(hinted_mbps, FrameFlags::HT));
        assert_eq!(
            encoded, expected_hw,
            "HT MCS{mcs} ({hinted_mbps} Mbps) must encode to 0x{expected_hw:03X}"
        );
        let (decoded_mbps, decoded_flags) = rtw89_decode_rate(encoded, ChannelBandwidth::Mhz20);
        assert_eq!(decoded_mbps, hinted_mbps);
        assert_eq!(decoded_flags, FrameFlags::HT);
        assert_eq!(
            rtw89_encode_rate(&make_meta(decoded_mbps, decoded_flags)),
            expected_hw,
            "HT MCS{mcs} round-trip mismatch"
        );
    }

    // Boundary checks for HT MCS buckets.
    let ht_boundaries: &[(u16, u16)] = &[
        (0, 0x080),
        (7, 0x080),
        (8, 0x081),
        (14, 0x081),
        (15, 0x082),
        (21, 0x082),
        (22, 0x083),
        (28, 0x083),
        (29, 0x084),
        (35, 0x084),
        (36, 0x085),
        (42, 0x085),
        (43, 0x086),
        (49, 0x086),
        (50, 0x087),
        (65, 0x087),
        (72, 0x087),
    ];
    for &(mbps, expected) in ht_boundaries {
        assert_eq!(
            rtw89_encode_rate(&make_meta(mbps, FrameFlags::HT | FrameFlags::SHORT_GI)),
            expected,
            "HT boundary {mbps} Mbps"
        );
    }

    // Exact Legacy 5 GHz OFDM encoding for 6/9/12/18/24/36/48/54 Mbps and round-trip.
    let legacy_rates: &[(u16, u16)] = &[
        (6, 0x004),
        (9, 0x005),
        (12, 0x006),
        (18, 0x007),
        (24, 0x008),
        (36, 0x009),
        (48, 0x00A),
        (54, 0x00B),
    ];
    for &(mbps, expected_hw) in legacy_rates {
        let encoded = rtw89_encode_rate(&make_meta(mbps, FrameFlags::NONE));
        assert_eq!(
            encoded, expected_hw,
            "Legacy {mbps} Mbps must encode to 0x{expected_hw:03X}"
        );
        let (decoded_mbps, decoded_flags) = rtw89_decode_rate(encoded, ChannelBandwidth::Mhz20);
        assert_eq!(decoded_mbps, mbps);
        assert_eq!(decoded_flags, FrameFlags::NONE);
    }

    // Legacy boundary checks.
    let legacy_boundaries: &[(u16, u16)] = &[
        (1, 0x004),
        (7, 0x005),
        (10, 0x006),
        (13, 0x007),
        (19, 0x008),
        (25, 0x009),
        (37, 0x00A),
        (49, 0x00B),
        (100, 0x00B),
    ];
    for &(mbps, expected) in legacy_boundaries {
        assert_eq!(
            rtw89_encode_rate(&make_meta(mbps, FrameFlags::NONE)),
            expected,
            "Legacy boundary {mbps} Mbps"
        );
    }
}

#[test]
fn txwd_v1_unicast_data_uses_bounded_retries_rate_fallback_and_ht20_bw() {
    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x10_0000,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open");
    let mfw_blob = build_synthetic_mfw_image((0, 27, 122, 0), &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw_blob).expect("fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");
    driver.start().expect("start");

    let station_mac = driver.station_mac();
    let peer_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

    // 1. Unicast HT20 data frame (even with `INJECT_NO_ACK` and 80 MHz radio bandwidth metadata).
    let unicast_data = build_dot11_frame(
        0x0008,
        peer_mac,
        station_mac,
        AWDL_BSSID,
        b"UNICAST_HT20_DATA_BOUNDED_RETRY",
    );
    let unicast_meta = FrameMeta {
        timestamp_us: 10_000,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -38,
        rate_mbps: 56, // HT20 MCS7
        flags: FrameFlags::HT | FrameFlags::SHORT_GI | FrameFlags::INJECT_NO_ACK,
        payload_len: unicast_data.len() as u32,
        crc32: 0,
    };
    driver
        .transmit_frame(&unicast_meta, &unicast_data)
        .expect("tx unicast data");

    let (_bd, txwd, _wp, _addrs, payload) =
        read_mock_tx_wd_frame(&mock, false, 0).expect("read unicast TXWD V1");
    assert_eq!(payload, unicast_data);
    assert!(
        txwd.tx_cnt_lmt_en,
        "unicast data must enable bounded retry limit"
    );
    assert_eq!(txwd.tx_cnt_lmt, 4, "unicast data retry limit must be 4");
    assert!(
        !txwd.dis_data_fb,
        "unicast data must allow hardware rate fallback"
    );
    assert_eq!(
        txwd.data_retry_lowest_rate, 0x008,
        "HT/VHT/HE unicast data retry floor must be OFDM 24 Mbps (0x008)"
    );
    assert!(!txwd.rts_en, "RTS must stay disabled on AWDL peer frames");
    assert!(
        !txwd.hw_rts_en,
        "HW RTS must stay disabled on AWDL peer frames"
    );
    assert!(!txwd.agg_en, "agg_en must stay false without negotiated BA");
    assert_eq!(txwd.data_bw, 0, "HT20 must use data_bw=0 (20 MHz)");
    assert_eq!(txwd.data_rate, 0x087, "HT MCS7 must encode to 0x087");
    assert_eq!(txwd.gi_ltf, 1, "SHORT_GI must set gi_ltf=1");

    // 1b. Low-rate legacy 12 Mbps unicast data fallback keeps retry floor at 6 Mbps (0x004) <= data_rate.
    let legacy12_meta = FrameMeta {
        timestamp_us: 10_050,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -38,
        rate_mbps: 12,
        flags: FrameFlags::INJECT_NO_ACK,
        payload_len: unicast_data.len() as u32,
        crc32: 0,
    };
    driver
        .transmit_frame(&legacy12_meta, &unicast_data)
        .expect("tx legacy 12M unicast data");
    let (_bd_l12, txwd_l12, _wp_l12, _addrs_l12, _) =
        read_mock_tx_wd_frame(&mock, false, 1).expect("read legacy 12M TXWD V1");
    assert!(txwd_l12.tx_cnt_lmt_en);
    assert_eq!(txwd_l12.tx_cnt_lmt, 4);
    assert_eq!(txwd_l12.data_rate, 0x006);
    assert_eq!(txwd_l12.data_retry_lowest_rate, 0x004);
    assert_eq!(txwd_l12.data_bw, 0);

    // 2. Broadcast data frame must NOT set tx_cnt_lmt_en.
    let bcast_data = build_dot11_frame(
        0x0008,
        [0xFF; 6],
        station_mac,
        AWDL_BSSID,
        b"BROADCAST_DATA_NO_RETRY",
    );
    let bcast_meta = FrameMeta {
        timestamp_us: 10_100,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -38,
        rate_mbps: 12,
        flags: FrameFlags::INJECT_NO_ACK,
        payload_len: bcast_data.len() as u32,
        crc32: 0,
    };
    driver
        .transmit_frame(&bcast_meta, &bcast_data)
        .expect("tx bcast data");
    let (_bd_bc, txwd_bc, _wp_bc, _addrs_bc, _) =
        read_mock_tx_wd_frame(&mock, false, 2).expect("read bcast TXWD V1");
    assert!(!txwd_bc.tx_cnt_lmt_en);
    assert_eq!(txwd_bc.tx_cnt_lmt, 0);
    assert!(!txwd_bc.dis_data_fb);
    assert_eq!(txwd_bc.data_bw, 0);

    // 3. Management / AWDL Action frame must disable data fallback and not set tx_cnt_lmt_en.
    let mgmt_frame = build_dot11_frame(
        0x00D0,
        peer_mac,
        station_mac,
        AWDL_BSSID,
        b"AWDL_ACTION_MGMT",
    );
    let mgmt_meta = FrameMeta {
        timestamp_us: 10_200,
        channel: 149,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm: -38,
        rate_mbps: 12,
        flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
        payload_len: mgmt_frame.len() as u32,
        crc32: 0,
    };
    driver
        .transmit_frame(&mgmt_meta, &mgmt_frame)
        .expect("tx mgmt");
    let (_bd_mg, txwd_mg, _wp_mg, _addrs_mg, _) =
        read_mock_tx_wd_frame(&mock, true, 0).expect("read mgmt TXWD V1");
    assert!(!txwd_mg.tx_cnt_lmt_en);
    assert_eq!(txwd_mg.tx_cnt_lmt, 0);
    assert!(txwd_mg.dis_data_fb);
    assert_eq!(txwd_mg.data_bw, 0);

    driver.stop().expect("stop");
}

#[test]
fn sustained_500_frame_burst_ipc_pcie_backpressure_fifo_and_rx_ack_delivery() {
    const TOTAL_DATA_FRAMES: u32 = 500;
    const DATA_FRAME_LEN: usize = 1500;
    const AIR_DRAIN_BATCH: usize = 12;

    struct InFlightBeFrame {
        frame_idx: u32,
        bd_slot: u16,
        wp_seq: u16,
        snapshot: MockTxWdFrame,
    }

    let mock = Arc::new(MockRegProxyTransport::new_for_chipset_with_bar_len(
        PcieChipset::Rtl8852ce,
        0x10_0000,
    ));
    let mut driver = Rtw89PcieDriver::open(Arc::clone(&mock)).expect("open rtl8852ce");
    let mfw_blob = build_synthetic_mfw_image((0, 27, 122, 0), &[(0x0010_0000, 2, &[0x5Au8; 1024])]);
    let fw =
        VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8852ce, mfw_blob).expect("fw");
    driver.init_and_load_firmware(&fw).expect("init+fw");
    let station_mac = driver.station_mac();
    let peer_mac = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (host_rings, radio_rings) = create_default_duplex_rings().expect("duplex rings");
    let adapter = PcieRadioAdapter::new(driver);
    let mut server = IpcRadioServer::new(ctrl_server, radio_rings, adapter);

    // Connect, tune to AWDL ch 149 @ 80 MHz, and start radio through real RAL control RPCs.
    let client = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let client =
                IpcRadioClient::connect(ctrl_client, host_rings).expect("connect IPC client");
            assert_eq!(client.max_tx_queued_bytes(), DEFAULT_MAX_TX_QUEUED_BYTES);
            client
                .set_channel(149, ChannelBandwidth::Mhz80)
                .expect("SetChannel 149/80");
            client.start().expect("StartRadio");
            client
        });
        for _ in 0..3 {
            assert!(
                server
                    .poll_control(Duration::from_secs(2))
                    .expect("poll_control"),
                "expected initial RAL setup RPC"
            );
        }
        handle.join().expect("client setup thread")
    });

    let make_data_frame = |seq_idx: u32| -> (FrameMeta, Vec<u8>) {
        let mut body = vec![0u8; DATA_FRAME_LEN - 24];
        body[0..4].copy_from_slice(b"JD50");
        body[4..8].copy_from_slice(&seq_idx.to_le_bytes());
        body[8..1472].fill(((seq_idx ^ 0xA5) & 0xFF) as u8);
        body[1472..1476].copy_from_slice(&seq_idx.to_le_bytes());

        let mut frame = build_dot11_frame(0x0008, peer_mac, station_mac, AWDL_BSSID, &body);
        assert_eq!(frame.len(), DATA_FRAME_LEN);
        let hdr_seq = (seq_idx + 1) as u16;
        frame[22..24].copy_from_slice(&(hdr_seq << 4).to_le_bytes());

        let meta = FrameMeta {
            timestamp_us: 100_000 + u64::from(seq_idx) * 200,
            channel: 149,
            bandwidth: ChannelBandwidth::Mhz80,
            rssi_dbm: -36,
            rate_mbps: 56, // HT20 MCS7
            flags: FrameFlags::HT | FrameFlags::SHORT_GI | FrameFlags::INJECT_NO_ACK,
            payload_len: frame.len() as u32,
            crc32: 0,
        };
        (meta, frame)
    };

    let make_rx_ack_frame = |ack_seq: u32| -> (FrameMeta, Vec<u8>) {
        let mut body = b"IPHONE_TCP_ACK_".to_vec();
        body.extend_from_slice(&ack_seq.to_le_bytes());
        let frame = build_dot11_frame(0x0008, station_mac, peer_mac, AWDL_BSSID, &body);
        let meta = FrameMeta {
            timestamp_us: 200_000 + u64::from(ack_seq) * 500,
            channel: 149,
            bandwidth: ChannelBandwidth::Mhz80,
            rssi_dbm: -38,
            rate_mbps: 56,
            flags: FrameFlags::HT | FrameFlags::SHORT_GI,
            payload_len: frame.len() as u32,
            crc32: 0,
        };
        (meta, frame)
    };

    let make_action_frame = |action_seq: u32| -> (FrameMeta, Vec<u8>) {
        let mut body = b"AWDL_PSF_SYNC_".to_vec();
        body.extend_from_slice(&action_seq.to_le_bytes());
        let frame = build_dot11_frame(0x00D0, [0xFF; 6], station_mac, AWDL_BSSID, &body);
        let meta = FrameMeta {
            timestamp_us: 300_000 + u64::from(action_seq) * 1000,
            channel: 149,
            bandwidth: ChannelBandwidth::Mhz80,
            rssi_dbm: -35,
            rate_mbps: 12,
            flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
            payload_len: frame.len() as u32,
            crc32: 0,
        };
        (meta, frame)
    };

    let mut next_data_to_send = 0u32;
    let mut next_expected_be_tx = 0u32;
    let mut tx_be_seen = 0u64;
    let mut tx_mgmt_seen = 0u64;

    let mut in_flight_be: VecDeque<InFlightBeFrame> = VecDeque::new();
    let mut in_flight_be_wps: HashSet<u16> = HashSet::new();
    let mut completed_be_order: Vec<u32> = Vec::with_capacity(TOTAL_DATA_FRAMES as usize);

    let mut shm_hwm_ring_full_count = 0usize;
    let mut client_ring_full_count = 0usize;
    let mut saw_hw_ring_full = false;
    let mut saw_ack_during_hw_saturation = false;

    let mut next_ack_seq = 0u32;
    let mut received_acks: Vec<(u32, u64)> = Vec::new();
    let mut next_action_seq = 0u32;
    let mut pending_expected_actions: VecDeque<(u32, Vec<u8>)> = VecDeque::new();
    let mut verified_action_count = 0usize;

    let inspect_new_be_tx = |mock: &MockRegProxyTransport,
                             prev_count: u64,
                             new_count: u64,
                             next_expected: &mut u32,
                             in_flight: &mut VecDeque<InFlightBeFrame>,
                             in_flight_wps: &mut HashSet<u16>| {
        for abs_idx in prev_count..new_count {
            let bd_slot = (abs_idx % u64::from(TX_BE_RING_LEN)) as u16;
            let snapshot =
                read_mock_tx_wd_frame(mock, false, bd_slot).expect("read BE WD DMA slot");
            let (_bd, txwd, wp, _addrs, payload) = &snapshot;

            assert!(wp.is_valid(), "WP entry must be valid at bd_slot={bd_slot}");
            assert!(
                in_flight_wps.insert(wp.seq()),
                "in-flight WP slot {} was overwritten before RPQ release at frame {}",
                wp.seq(),
                *next_expected
            );

            let expected_idx = *next_expected;
            let expected_sw_seq = (expected_idx + 1) as u16;
            assert_eq!(
                txwd.sw_seq, expected_sw_seq,
                "strict FIFO sw_seq mismatch at frame {expected_idx}"
            );
            assert_eq!(txwd.data_rate, 0x087, "HT MCS7 must encode to 0x087");
            assert_eq!(txwd.gi_ltf, 1, "SHORT_GI must set gi_ltf=1");
            assert_eq!(txwd.data_bw, 0, "HT20 must use data_bw=0");
            assert!(txwd.tx_cnt_lmt_en);
            assert_eq!(txwd.tx_cnt_lmt, 4);
            assert!(!txwd.dis_data_fb);
            assert_eq!(txwd.data_retry_lowest_rate, 0x008);
            assert!(!txwd.rts_en);
            assert!(!txwd.hw_rts_en);
            assert!(!txwd.agg_en);

            let (_exp_meta, exp_payload) = make_data_frame(expected_idx);
            assert_eq!(
                payload.len(),
                DATA_FRAME_LEN,
                "transmitted payload length must stay 1500B"
            );
            assert_eq!(
                &payload[24..28],
                b"JD50",
                "payload magic corrupted at frame {expected_idx}"
            );
            let actual_tag = u32::from_le_bytes(payload[28..32].try_into().unwrap());
            assert_eq!(
                actual_tag, expected_idx,
                "strict FIFO payload tag mismatch: expected {expected_idx}, got {actual_tag}"
            );
            assert_eq!(
                *payload, exp_payload,
                "full 1500B payload mismatch at frame {expected_idx}"
            );

            in_flight.push_back(InFlightBeFrame {
                frame_idx: expected_idx,
                bd_slot,
                wp_seq: wp.seq(),
                snapshot,
            });
            assert!(
                in_flight.len() <= usize::from(TX_BE_INFLIGHT_CAP),
                "in-flight BE frames {} exceeded TX_BE_INFLIGHT_CAP ({})",
                in_flight.len(),
                TX_BE_INFLIGHT_CAP
            );
            *next_expected += 1;
        }
    };

    let inspect_and_release_mgmt_tx = |mock: &MockRegProxyTransport,
                                       prev_count: u64,
                                       new_count: u64,
                                       expected_actions: &mut VecDeque<(u32, Vec<u8>)>,
                                       verified: &mut usize,
                                       ts_base: u64| {
        let mut mgmt_rpps = Vec::new();
        for abs_idx in prev_count..new_count {
            let bd_slot = (abs_idx % u64::from(TX_MGMT_RING_LEN)) as u16;
            let (_bd, txwd, wp, _addrs, payload) =
                read_mock_tx_wd_frame(mock, true, bd_slot).expect("read CH8 mgmt WD slot");
            assert!(wp.is_valid());
            assert_eq!(txwd.ch_dma, Rtw89ChDma::Ch8Mgmt as u8);
            let (action_seq, exp_payload) = expected_actions
                .pop_front()
                .expect("unexpected CH8 action frame");
            assert_eq!(
                payload, exp_payload,
                "CH8 AWDL Action frame {action_seq} payload mismatch"
            );
            mgmt_rpps.push(Rtw89PciRppFmt {
                mac_id: 0,
                qsel: Rtw89ChDma::Ch8Mgmt as u8,
                tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
                seq: wp.seq(),
                polluted: false,
            });
            *verified += 1;
        }
        if !mgmt_rpps.is_empty() {
            inject_mock_rpq_release(mock, &mgmt_rpps, ts_base).expect("release CH8 RPQ");
        }
    };

    let release_be_air_batch = |mock: &MockRegProxyTransport,
                                batch_size: usize,
                                in_flight: &mut VecDeque<InFlightBeFrame>,
                                in_flight_wps: &mut HashSet<u16>,
                                completed: &mut Vec<u32>,
                                ts_us: u64| {
        let count = in_flight.len().min(batch_size);
        if count == 0 {
            return;
        }
        let mut rpps = Vec::with_capacity(count);
        for _ in 0..count {
            let entry = in_flight.pop_front().unwrap();
            // Re-read DMA before releasing to prove zero in-flight slots were overwritten.
            let current = read_mock_tx_wd_frame(mock, false, entry.bd_slot)
                .expect("re-read in-flight BE WD slot before RPQ release");
            assert_eq!(
                current, entry.snapshot,
                "in-flight BE frame {} (bd_slot={}, wp_seq={}) was overwritten before RPQ release",
                entry.frame_idx, entry.bd_slot, entry.wp_seq
            );
            assert!(in_flight_wps.remove(&entry.wp_seq));
            completed.push(entry.frame_idx);
            rpps.push(Rtw89PciRppFmt {
                mac_id: 0,
                qsel: 0x00, // RTW89_TX_QSEL_BE_0 -> ACH0
                tx_status: Rtw89PciRppFmt::TX_STATUS_DONE,
                seq: entry.wp_seq,
                polluted: false,
            });
        }
        inject_mock_rpq_release(mock, &rpps, ts_us).expect("inject BE RPQ batch release");
    };

    // Drive sustained 500-frame burst across:
    // IpcRadioClient (48 KiB HWM) -> SHM DuplexRingEndpoint -> IpcRadioServer ->
    // PcieRadioAdapter -> Rtw89PcieDriver<MockRegProxyTransport>.
    for tick in 0u64..400 {
        // Phase A (ticks 0..=1): hold off RPQ releases so both SHM HWM and hardware BE TX
        // ring (`TX_BE_INFLIGHT_CAP = 32`) fill and engage backpressure cleanly.
        // Phase B (ticks >= 2): release RPQ slots incrementally in batches (simulating air drain).
        if tick >= 2 {
            release_be_air_batch(
                &mock,
                AIR_DRAIN_BATCH,
                &mut in_flight_be,
                &mut in_flight_be_wps,
                &mut completed_be_order,
                500_000 + tick * 1_000,
            );
        }

        // 1. Producer pushes 1500B HT MCS7+SGI frames until SHM HWM or consumer backpressure fires.
        while next_data_to_send < TOTAL_DATA_FRAMES {
            let (meta, payload) = make_data_frame(next_data_to_send);
            match client.send_frame(&meta, &payload) {
                Ok(()) => next_data_to_send += 1,
                Err(RadioError::RingFull) => {
                    client_ring_full_count += 1;
                    if !server.has_pending_tx() {
                        shm_hwm_ring_full_count += 1;
                        assert!(
                            client.tx_queued_bytes() <= DEFAULT_MAX_TX_QUEUED_BYTES,
                            "SHM HWM exceeded: {} > {}",
                            client.tx_queued_bytes(),
                            DEFAULT_MAX_TX_QUEUED_BYTES
                        );
                    }
                    break;
                }
                Err(err) => panic!("unexpected client send_frame error: {err}"),
            }
        }

        // 2. Periodically send priority AWDL Action (PSF/MIF) frames even while data is backpressured;
        //    they must bypass both the 48 KiB SHM HWM and blocked BE data to reach CH8 immediately.
        let inject_action =
            tick == 1 || (tick >= 4 && tick % 8 == 0 && next_data_to_send < TOTAL_DATA_FRAMES);
        if inject_action {
            let (act_meta, act_payload) = make_action_frame(next_action_seq);
            client
                .send_frame(&act_meta, &act_payload)
                .expect("AWDL_ACTION must bypass data HWM and BE backpressure");
            pending_expected_actions.push_back((next_action_seq, act_payload));
            next_action_seq += 1;
        }

        // 3. Periodically inject mock RX ACK frames throughout early, saturated, and mid/late TX burst.
        let mut expected_acks_this_tick: Vec<(u32, Vec<u8>)> = Vec::new();
        let inject_ack = tick <= 2
            || (tick % 4 == 0
                && (next_data_to_send < TOTAL_DATA_FRAMES || !in_flight_be.is_empty()));
        if inject_ack {
            let (ack_meta, ack_payload) = make_rx_ack_frame(next_ack_seq);
            inject_mock_rx_frame(&mock, &ack_meta, &ack_payload, true)
                .expect("inject mock RX ACK frame");
            expected_acks_this_tick.push((next_ack_seq, ack_payload));
            next_ack_seq += 1;
        }

        // 4. Server pumps TX and RX across SHM -> PcieRadioAdapter -> Rtw89PcieDriver.
        let (_pumped_tx, _pumped_rx) = server.pump_data(64).expect("server.pump_data");

        // 5. Inspect hardware DMA rings for strict FIFO order, zero overwrite, and CH8 action bypass.
        let hw_counters = server
            .backend()
            .with_driver(|d| d.counters())
            .expect("driver counters");
        inspect_new_be_tx(
            &mock,
            tx_be_seen,
            hw_counters.tx_be_ok,
            &mut next_expected_be_tx,
            &mut in_flight_be,
            &mut in_flight_be_wps,
        );
        tx_be_seen = hw_counters.tx_be_ok;

        inspect_and_release_mgmt_tx(
            &mock,
            tx_mgmt_seen,
            hw_counters.tx_mgmt_ok,
            &mut pending_expected_actions,
            &mut verified_action_count,
            600_000 + tick * 1_000,
        );
        tx_mgmt_seen = hw_counters.tx_mgmt_ok;
        assert!(
            pending_expected_actions.is_empty(),
            "AWDL_ACTION frame was delayed behind blocked BE data on tick {tick}"
        );

        if tick == 1 {
            // Confirm hardware TX ring backpressure engaged cleanly at TX_BE_INFLIGHT_CAP
            // AND every single one of the 32 in-flight DMA slots remained completely untouched.
            assert!(
                hw_counters.tx_ring_full >= 1,
                "hardware BE TX ring must return RingFull once TX_BE_INFLIGHT_CAP is reached"
            );
            assert!(
                server.has_pending_tx(),
                "IpcRadioServer must park overflow data frames instead of dropping them"
            );
            assert_eq!(in_flight_be.len(), usize::from(TX_BE_INFLIGHT_CAP));
            for entry in &in_flight_be {
                let current = read_mock_tx_wd_frame(&mock, false, entry.bd_slot)
                    .expect("verify saturated in-flight BE slot");
                assert_eq!(
                    current, entry.snapshot,
                    "saturated RingFull corrupted in-flight BE slot {}",
                    entry.bd_slot
                );
            }
            saw_hw_ring_full = true;
        }

        // 6. Verify every mock RX ACK injected on this tick arrives on THIS EXACT pump cycle
        //    with zero starvation behind the active TX burst.
        for (expected_ack_seq, expected_ack_payload) in expected_acks_this_tick {
            let rx_frame = client
                .try_recv_frame()
                .expect("client try_recv_frame")
                .unwrap_or_else(|| {
                    panic!(
                        "mock RX ACK {expected_ack_seq} was starved during TX burst on tick {tick}"
                    )
                });
            assert_eq!(rx_frame.payload, expected_ack_payload);
            assert_eq!(rx_frame.meta.channel, 149);
            assert_eq!(rx_frame.meta.rssi_dbm, -38);
            received_acks.push((expected_ack_seq, tx_be_seen));
            if tick == 1 {
                saw_ack_during_hw_saturation = true;
            }
        }
        assert!(
            client.try_recv_frame().expect("drain check").is_none(),
            "unexpected extra RX frame on tick {tick}"
        );

        if next_data_to_send == TOTAL_DATA_FRAMES
            && !server.has_pending_tx()
            && client.tx_pending_frames() == 0
            && in_flight_be.is_empty()
        {
            break;
        }
    }

    // Drain any final RPQ notifications in driver counters before closing.
    let final_counters = server
        .backend()
        .with_driver(|d| {
            let _ = d.drain_rpq();
            d.counters()
        })
        .expect("final driver counters");

    // Fetch stats and cleanly stop radio over real RAL control RPCs.
    let final_stats = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let stats = client.stats().expect("GetStats");
            client.stop().expect("StopRadio");
            stats
        });
        for _ in 0..2 {
            assert!(
                server
                    .poll_control(Duration::from_secs(2))
                    .expect("poll_control teardown"),
                "expected teardown control RPC"
            );
        }
        handle.join().expect("client teardown thread")
    });

    // Assert both backpressure layers engaged cleanly.
    assert!(
        shm_hwm_ring_full_count >= 2,
        "SHM 48 KiB HWM backpressure must engage cleanly, count={shm_hwm_ring_full_count}"
    );
    assert!(
        client_ring_full_count >= 10,
        "expected sustained client-side RingFull backpressure, count={client_ring_full_count}"
    );
    assert!(saw_hw_ring_full);
    assert!(
        final_counters.tx_ring_full >= 1,
        "hardware TX ring backpressure counter must increment"
    );
    assert!(
        final_stats.tx_ring_overruns >= 1,
        "PcieRadioAdapter must report hardware RingFull as tx_ring_overruns"
    );

    // Assert 0 frames dropped and all 500 frames transmitted & reclaimed in strict FIFO order.
    assert_eq!(final_stats.tx_drops, 0, "zero TX frames may be dropped");
    assert_eq!(final_stats.rx_drops, 0, "zero RX frames may be dropped");
    assert_eq!(next_data_to_send, TOTAL_DATA_FRAMES);
    assert_eq!(next_expected_be_tx, TOTAL_DATA_FRAMES);
    assert_eq!(final_counters.tx_be_ok, u64::from(TOTAL_DATA_FRAMES));
    assert_eq!(
        final_counters.rpq_reclaimed,
        u64::from(TOTAL_DATA_FRAMES) + verified_action_count as u64
    );
    assert_eq!(final_counters.rpq_tx_fail, 0);
    let expected_fifo: Vec<u32> = (0..TOTAL_DATA_FRAMES).collect();
    assert_eq!(
        completed_be_order, expected_fifo,
        "all 500 frames must complete in strict FIFO order with zero drops"
    );

    // Assert AWDL Action frames bypassed blocked BE data throughout the burst.
    assert!(
        verified_action_count >= 5,
        "expected multiple mid-burst AWDL Action bypasses, got {verified_action_count}"
    );

    // Assert mock RX ACKs were delivered promptly throughout the TX burst without starvation.
    assert!(saw_ack_during_hw_saturation);
    assert_eq!(received_acks.len(), next_ack_seq as usize);
    assert!(
        received_acks.len() >= 10,
        "expected >= 10 interleaved RX ACKs across 500-frame burst, got {}",
        received_acks.len()
    );
    assert!(
        received_acks
            .iter()
            .any(|&(_, tx_at_rx)| tx_at_rx > 0 && tx_at_rx < 100),
        "RX ACKs must arrive early during TX burst"
    );
    assert!(
        received_acks
            .iter()
            .any(|&(_, tx_at_rx)| (100..400).contains(&tx_at_rx)),
        "RX ACKs must arrive mid-burst without starvation"
    );
    assert!(
        received_acks.iter().any(|&(_, tx_at_rx)| tx_at_rx >= 400),
        "RX ACKs must continue arriving through end of TX burst"
    );
    assert_eq!(mock.active_dma_count(), 0, "stop() must free all DMA rings");
}
