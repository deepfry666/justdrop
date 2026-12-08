//! Comprehensive unit & integration tests for `justdrop-radio-usb`.

use justdrop_radio_proto::{
    AWDL_BSSID, BROADCAST_MAC, BackendKind, Band, BlockAckConfig, BlockAckDirection,
    ChannelBandwidth, ControlEvent, DEFAULT_RING_CAPACITY, FrameFlags, FrameMeta,
    InMemoryControlChannel, InMemoryControlClient, IpcRadioClient, MAX_FRAME_PAYLOAD_LEN,
    RadioBackend, RadioError, build_dot11_frame, create_default_duplex_rings,
};
use justdrop_radio_usb::{
    AsyncRxPump, CBW_SIGNATURE, CBW_SIZE, CSW_SIGNATURE, CSW_SIZE, DaemonSummary,
    EXPERIMENTAL_RADIO_ENV, FirmwareManifest, FirmwareSpec, FirmwareStore, MockUsbTransport,
    REALTEK_FIRMWARE_LICENSE_FILE, RTW88_8822B_FW_PATH, RTW88_8822B_FW_SHA256,
    RTW88_MAX_TX_AGG_NUM, RTW88_PHY_STATUS_UNITS, RTW88_RX_DESC_SIZE, RTW88_TX_DESC_SIZE,
    RTW89_8922A_FW_PATH, RTW89_8922A_FW_SHA256, RTW89_RX_DESC_SHORT_SIZE, RTW89_RX_DESC_SIZE,
    RTW89_TX_DESC_SIZE, Rtl8812buDriver, Rtl8912auDriver, Rtw88Qsel, Rtw88RxDesc, Rtw88TxDesc,
    Rtw89ChDma, Rtw89RxDesc, Rtw89TxDesc, UsbChipset, UsbDeviceInfo, UsbEndpointInfo,
    UsbRadioAdapter, UsbRadioDaemon, UsbRadioDriver, UsbRadioError, UsbTransport, VendorDirection,
    VerifiedFirmware, build_realtek_modeswitch_cbw, build_scsi_eject_cbw, compute_channel_config,
    compute_sha256_hex, decode_realtek_logical_efuse, decode_rtw89_logical_efuse,
    encode_realtek_physical_efuse, encode_rtw89_physical_efuse, format_non_winusb_driver_error,
    is_disconnect_win32_code, lookup_usb_device, modeswitch_device, parse_vid_pid_from_path, rtw88,
    rtw89,
};
use std::fs;
use std::time::Duration;
use tempfile::TempDir;

fn test_meta(
    timestamp_us: u64,
    channel: u16,
    rssi_dbm: i8,
    rate_mbps: u16,
    flags: FrameFlags,
    payload: &[u8],
) -> FrameMeta {
    FrameMeta {
        timestamp_us,
        channel,
        bandwidth: ChannelBandwidth::Mhz80,
        rssi_dbm,
        rate_mbps,
        flags,
        payload_len: payload.len() as u32,
        crc32: 0,
    }
}

// ---------------------------------------------------------------------------
// 1. Tier 1 VID/PID Catalog & Pre-Modeswitch CBW Tests
// ---------------------------------------------------------------------------

#[test]
fn tier1_vid_pid_catalog_matches_expected_adapters() {
    let rtw88_ids = [
        (0x0BDA, 0xB812),
        (0x0BDA, 0xB82C),
        (0x2357, 0x012D),
        (0x2357, 0x012E),
        (0x2357, 0x0138),
        (0x2357, 0x0115),
        (0x0B05, 0x184C),
        (0x0846, 0x9055),
    ];
    for (vid, pid) in rtw88_ids {
        let entry = lookup_usb_device(vid, pid)
            .unwrap_or_else(|| panic!("expected RTL8812BU entry for {vid:04X}:{pid:04X}"));
        assert_eq!(entry.chipset, UsbChipset::Rtl8812bu);
        assert!(entry.chipset.is_ready_radio());
        assert!(!entry.chipset.needs_modeswitch());
    }

    let rtw89_entry = lookup_usb_device(0x0BDA, 0x8912).expect("RTL8912AU entry must exist");
    assert_eq!(rtw89_entry.chipset, UsbChipset::Rtl8912au);
    assert_eq!(
        rtw89_entry.chipset.firmware_rel_path(),
        Some(RTW89_8922A_FW_PATH)
    );

    for pid in [0x1A2B, 0x1A2C] {
        let cdrom = lookup_usb_device(0x0BDA, pid).expect("pre-modeswitch CD-ROM entry must exist");
        assert_eq!(cdrom.chipset, UsbChipset::PreModeswitchCdrom);
        assert!(cdrom.chipset.needs_modeswitch());
        assert!(!cdrom.chipset.is_ready_radio());
    }

    assert!(lookup_usb_device(0x1234, 0x5678).is_none());

    // Case-insensitive Windows device interface path parsing
    assert_eq!(
        parse_vid_pid_from_path(r"\\?\usb#vid_2357&pid_012e#00e04c0001#{a5dcbf10-6530-11d2}"),
        Some((0x2357, 0x012E))
    );
    assert_eq!(
        parse_vid_pid_from_path(r"USB\VID_0BDA&PID_8912&REV_0000"),
        Some((0x0BDA, 0x8912))
    );
    assert_eq!(parse_vid_pid_from_path(r"PCI\VEN_8086&DEV_2725"), None);
}

#[test]
fn pre_modeswitch_cbw_packets_and_transport_execution() {
    let eject = build_scsi_eject_cbw(0x1122_3344);
    assert_eq!(eject.len(), CBW_SIZE);
    assert_eq!(
        u32::from_le_bytes(eject[0..4].try_into().unwrap()),
        CBW_SIGNATURE
    );
    assert_eq!(
        u32::from_le_bytes(eject[4..8].try_into().unwrap()),
        0x1122_3344
    );
    assert_eq!(eject[14], 6); // 6-byte SCSI CDB
    assert_eq!(eject[15], 0x1B); // SCSI START STOP UNIT
    assert_eq!(eject[19], 0x02); // LoEj=1 (eject)

    let rtk = build_realtek_modeswitch_cbw(0xA9D9_6008);
    assert_eq!(rtk.len(), CBW_SIZE);
    assert_eq!(
        u32::from_le_bytes(rtk[0..4].try_into().unwrap()),
        CBW_SIGNATURE
    );
    assert_eq!(rtk[12], 0x80); // device-to-host flag
    assert_eq!(rtk[14], 6);
    assert_eq!(rtk[15], 0xE0); // Realtek switch opcode

    let mock = MockUsbTransport::new_for_chipset(UsbChipset::PreModeswitchCdrom);
    let mut csw = [0u8; CSW_SIZE];
    csw[0..4].copy_from_slice(&CSW_SIGNATURE.to_le_bytes());
    mock.push_bulk_in(csw.to_vec());
    mock.push_bulk_in(csw.to_vec());

    let outcome = modeswitch_device(&mock).expect("modeswitch should succeed");
    assert_eq!(outcome.vid, 0x0BDA);
    assert_eq!(outcome.pid, 0x1A2B);
    assert_eq!(outcome.cbws_sent, 2);
    assert!(outcome.csw_received);

    let outs = mock.bulk_out_transfers();
    assert_eq!(outs.len(), 2);
    assert_eq!(outs[0].data[15], 0xE0);
    assert_eq!(outs[1].data[15], 0x1B);

    // Reject modeswitch on already-switched Wi-Fi adapter
    let wifi = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    assert!(matches!(
        modeswitch_device(&wifi),
        Err(UsbRadioError::ModeswitchFailed { .. })
    ));
}

// ---------------------------------------------------------------------------
// 2. Firmware Store SHA-256 Verification & Hygiene Tests
// ---------------------------------------------------------------------------

#[test]
fn firmware_store_verifies_valid_and_rejects_tampered_blobs() {
    let dir = TempDir::new().expect("tempdir");
    let rtw88_path = dir.path().join(RTW88_8822B_FW_PATH);
    let rtw89_path = dir.path().join(RTW89_8922A_FW_PATH);
    fs::create_dir_all(rtw88_path.parent().unwrap()).unwrap();
    fs::create_dir_all(rtw89_path.parent().unwrap()).unwrap();

    let fw88_bytes = vec![0x5A; 8192];
    let fw89_bytes = vec![0xC3; 16384];
    fs::write(&rtw88_path, &fw88_bytes).unwrap();
    fs::write(&rtw89_path, &fw89_bytes).unwrap();
    fs::write(
        dir.path().join(REALTEK_FIRMWARE_LICENSE_FILE),
        "Realtek redistributable firmware license placeholder",
    )
    .unwrap();

    let hash88 = compute_sha256_hex(&fw88_bytes);
    let hash89 = compute_sha256_hex(&fw89_bytes);

    let mut store = FirmwareStore::new(vec![dir.path().to_path_buf()]);
    // Before allowlisting, unknown test fixture hash must be rejected!
    assert!(matches!(
        store.load_verified(UsbChipset::Rtl8812bu),
        Err(UsbRadioError::FirmwareHashMismatch { .. })
    ));

    store.allow_sha256(UsbChipset::Rtl8812bu, &hash88).unwrap();
    store.allow_sha256(UsbChipset::Rtl8912au, &hash89).unwrap();

    let loaded88 = store.load_verified(UsbChipset::Rtl8812bu).unwrap();
    assert_eq!(loaded88.data, fw88_bytes);
    assert_eq!(loaded88.sha256_hex, hash88);
    assert!(loaded88.license_file_present);

    let loaded89 = store.load_verified(UsbChipset::Rtl8912au).unwrap();
    assert_eq!(loaded89.data, fw89_bytes);
    assert_eq!(loaded89.sha256_hex, hash89);
    assert!(loaded89.license_file_present);

    // Tamper 1 byte -> must fail SHA-256 verification
    let mut tampered = fw88_bytes.clone();
    tampered[4095] ^= 0x01;
    fs::write(&rtw88_path, &tampered).unwrap();
    assert!(matches!(
        store.load_verified(UsbChipset::Rtl8812bu),
        Err(UsbRadioError::FirmwareHashMismatch { .. })
    ));

    // Undersized file -> rejected as FirmwareInvalid
    fs::write(&rtw88_path, vec![0u8; 64]).unwrap();
    assert!(matches!(
        store.load_verified(UsbChipset::Rtl8812bu),
        Err(UsbRadioError::FirmwareInvalid { .. })
    ));

    // Manifest JSON roundtrip + traversal rejection
    let mut manifest = FirmwareManifest::default_tier1();
    manifest.entries.insert(
        UsbChipset::Rtl8812bu.name().to_string(),
        FirmwareSpec {
            relative_path: "../escape.bin".to_string(),
            min_bytes: 1024,
            max_bytes: 65536,
            exact_bytes: None,
            allowed_sha256: vec![hash88],
        },
    );
    let manifest_path = dir.path().join("manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        FirmwareManifest::load_from_path(&manifest_path),
        Err(UsbRadioError::FirmwareInvalid { .. })
    ));
}

// ---------------------------------------------------------------------------
// 3. rtw88 & rtw89 TX/RX Descriptor Roundtrip Tests
// ---------------------------------------------------------------------------

#[test]
fn rtw88_tx_and_rx_descriptor_roundtrip_and_aggregation() {
    let payload = build_dot11_frame(
        0x00D0,
        BROADCAST_MAC,
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        AWDL_BSSID,
        b"AWDL-PSF-88",
    );
    let meta = test_meta(
        123_456,
        149,
        -42,
        433,
        FrameFlags::VHT | FrameFlags::SHORT_GI | FrameFlags::AWDL_ACTION,
        &payload,
    );

    let tx_desc = Rtw88TxDesc::from_frame_meta(&meta, &payload).unwrap();
    let encoded_desc = tx_desc.encode();
    assert_eq!(encoded_desc.len(), RTW88_TX_DESC_SIZE);

    let decoded_tx = Rtw88TxDesc::decode(&encoded_desc).unwrap();
    assert_eq!(decoded_tx.pkt_size as usize, payload.len());
    assert_eq!(decoded_tx.offset as usize, RTW88_TX_DESC_SIZE);
    assert_eq!(decoded_tx.qsel, Rtw88Qsel::Mgmt as u8);
    assert_eq!(decoded_tx.data_bw, ChannelBandwidth::Mhz80.to_wire_byte());
    assert!(decoded_tx.short_gi);
    assert!(decoded_tx.bmc);
    assert!(!decoded_tx.use_rts);

    // Unicast AWDL QoS Data frame: verify bounded retry limit, no RTS, VHT 2SS rate, word-level bits.
    let uc_data = build_dot11_frame(
        0x0088,
        [0x02, 0x99, 0x88, 0x77, 0x66, 0x55],
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        AWDL_BSSID,
        b"AWDL-UNICAST-DATA-88",
    );
    let uc_meta = test_meta(
        200_000,
        149,
        -45,
        866,
        FrameFlags::VHT | FrameFlags::SHORT_GI,
        &uc_data,
    );
    let uc_raw = Rtw88TxDesc::from_frame_meta(&uc_meta, &uc_data)
        .unwrap()
        .encode();
    let uc_dec = Rtw88TxDesc::decode(&uc_raw).unwrap();
    assert_eq!(uc_dec.qsel, Rtw88Qsel::Be as u8);
    assert!(uc_dec.agg_en);
    assert!(uc_dec.ldpc);
    assert!(uc_dec.rty_lmt_en);
    assert_eq!(uc_dec.data_rt_lmt, rtw88::RTW88_AWDL_UNICAST_RETRY_LIMIT);
    assert!(!uc_dec.use_rts);
    assert_eq!(uc_dec.data_rate, 0x3F); // VHT 2SS MCS9
    let w4 = u32::from_le_bytes(uc_raw[16..20].try_into().unwrap());
    let w5 = u32::from_le_bytes(uc_raw[20..24].try_into().unwrap());
    assert_ne!(w4 & (1 << 17), 0); // RTY_LMT_EN
    assert_eq!((w4 >> 18) & 0x3F, 4); // DATA_RT_LMT
    assert_ne!(w5 & (1 << 4), 0); // DATA_SHORT (SGI)
    assert_eq!((w5 >> 5) & 0x03, 2); // DATA_BW = 80 MHz
    assert_ne!(w5 & (1 << 7), 0); // DATA_LDPC

    // Corrupted checksum must be rejected
    let mut bad_desc = encoded_desc;
    bad_desc[0] ^= 0xFF;
    assert!(matches!(
        Rtw88TxDesc::decode(&bad_desc),
        Err(UsbRadioError::Descriptor(_))
    ));

    // RX descriptor roundtrip (exact upstream `rtw88/rx.h` bitfields)
    let rx_desc = Rtw88RxDesc {
        pkt_len: (payload.len() + 4) as u16,
        crc32_err: false,
        icv_err: false,
        drv_info_size: RTW88_PHY_STATUS_UNITS,
        shift: 2,
        phy_status: true,
        mac_id: 3,
        is_c2h: false,
        ppdu_cnt: 2,
        rx_rate: 0x35, // VHT 1SS MCS9
        short_gi: true,
        bw: ChannelBandwidth::Mhz80.to_wire_byte(),
        tsfl: 987_654,
    };
    let rx_bytes = rx_desc.encode();
    assert_eq!(rx_bytes.len(), RTW88_RX_DESC_SIZE);
    let rx_w4 = u32::from_le_bytes(rx_bytes[16..20].try_into().unwrap());
    assert_eq!((rx_w4 >> 4) & 0x03, 2); // RTW_RX_DESC_W4_BW
    assert_eq!(Rtw88RxDesc::decode(&rx_bytes).unwrap(), rx_desc);

    // Multi-packet aggregated USB Bulk IN demux with non-zero shift, 24B PHY status,
    // CRC-errored frame, C2H firmware event, and FCS stripping.
    let transport = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let driver = Rtl8812buDriver::new(transport);

    let pkt1 =
        Rtl8812buDriver::<MockUsbTransport>::build_rx_packet_with_shift(&meta, &payload, 2, true);
    let mut pkt2_meta = meta;
    pkt2_meta.rssi_dbm = -51;
    let payload2 = build_dot11_frame(
        0x00D0,
        BROADCAST_MAC,
        [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
        AWDL_BSSID,
        b"AWDL-MIF-88",
    );
    let pkt2 = Rtl8812buDriver::<MockUsbTransport>::build_rx_packet_with_shift(
        &pkt2_meta, &payload2, 1, true,
    );

    let mut agg = Vec::new();
    agg.extend_from_slice(&pkt1);
    while !agg.len().is_multiple_of(8) {
        agg.push(0);
    }
    let bad_rx_desc = Rtw88RxDesc {
        crc32_err: true,
        pkt_len: 16,
        drv_info_size: 0,
        shift: 0,
        phy_status: false,
        ..rx_desc
    };
    agg.extend_from_slice(&bad_rx_desc.encode());
    agg.extend_from_slice(&[0xEE; 16]);
    while !agg.len().is_multiple_of(8) {
        agg.push(0);
    }
    let c2h_desc = Rtw88RxDesc {
        is_c2h: true,
        pkt_len: 12,
        drv_info_size: 0,
        shift: 0,
        phy_status: false,
        ..rx_desc
    };
    agg.extend_from_slice(&c2h_desc.encode());
    agg.extend_from_slice(&[0x55; 12]);
    while !agg.len().is_multiple_of(8) {
        agg.push(0);
    }
    agg.extend_from_slice(&pkt2);

    let decoded_frames = driver.decode_rx_frame(&agg).unwrap();
    assert_eq!(decoded_frames.len(), 2);
    assert_eq!(decoded_frames[0].payload, payload); // FCS stripped!
    assert_eq!(decoded_frames[0].meta.channel, 149);
    assert_eq!(decoded_frames[0].meta.bandwidth, ChannelBandwidth::Mhz80);
    assert_eq!(decoded_frames[0].meta.rssi_dbm, -42);
    assert!(decoded_frames[0].meta.flags.contains(FrameFlags::VHT));
    assert!(
        decoded_frames[0]
            .meta
            .flags
            .contains(FrameFlags::AWDL_ACTION)
    );
    assert_eq!(decoded_frames[1].payload, payload2);
    assert_eq!(decoded_frames[1].meta.rssi_dbm, -51);
}

#[test]
fn rtw89_tx_and_rx_descriptor_roundtrip_with_he_rates() {
    let payload = build_dot11_frame(
        0x0088,
        [0x02, 0x99, 0x88, 0x77, 0x66, 0x55],
        [0x02, 0x10, 0x20, 0x30, 0x40, 0x50],
        AWDL_BSSID,
        b"AWDL-HE-DATA-89",
    );
    let meta = test_meta(
        555_000,
        44,
        -38,
        600,
        FrameFlags::HE | FrameFlags::SHORT_GI,
        &payload,
    );

    let tx_desc = Rtw89TxDesc::from_frame_meta(&meta, &payload).unwrap();
    let encoded_desc = tx_desc.encode();
    assert_eq!(encoded_desc.len(), RTW89_TX_DESC_SIZE);

    let decoded_tx = Rtw89TxDesc::decode(&encoded_desc).unwrap();
    assert_eq!(decoded_tx.txpktsize as usize, payload.len());
    assert_eq!(decoded_tx.wp_offset as usize, RTW89_TX_DESC_SIZE);
    assert!(decoded_tx.wdinfo_en);
    assert_eq!(decoded_tx.ch_dma, Rtw89ChDma::Ch0Be as u8);
    assert_eq!(decoded_tx.hdr_llc_len, 13); // QoS Data 26B / 2
    assert_eq!(decoded_tx.data_bw, ChannelBandwidth::Mhz80.to_wire_byte());
    assert_eq!(decoded_tx.gi_ltf, 1);
    assert!(decoded_tx.ldpc);
    assert!(decoded_tx.tx_cnt_lmt_en);
    assert_eq!(decoded_tx.tx_cnt_lmt, rtw89::RTW89_AWDL_UNICAST_RETRY_LIMIT);
    assert_eq!(decoded_tx.data_retry_lowest_rate, rtw89::RTW89_RATE_OFDM_6M);
    assert!(!decoded_tx.rts_en);
    assert!(!decoded_tx.hw_rts_en);

    // Corrupted checksum must be rejected
    let mut bad = encoded_desc;
    bad[8] ^= 0x80;
    assert!(matches!(
        Rtw89TxDesc::decode(&bad),
        Err(UsbRadioError::Descriptor(_))
    ));

    let rx_desc = Rtw89RxDesc {
        rxd_len: (payload.len() + 4) as u16,
        shift: 1,
        drv_info_size: 1,
        rpkttype: 0,
        long_rxd: true,
        crc32_err: false,
        icv_err: false,
        bw: ChannelBandwidth::Mhz80.to_wire_byte(),
        gi_ltf: 1,
        data_rate: 0x189, // HE MCS9
        freerun_cnt: 555_000,
        ampdu: true,
        a1_match: true,
    };
    let rx_raw = rx_desc.encode();
    assert_eq!(rx_raw.len(), RTW89_RX_DESC_SIZE);
    assert_eq!(Rtw89RxDesc::decode(&rx_raw).unwrap(), rx_desc);

    let transport = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let mut driver = Rtl8912auDriver::new(transport).with_experimental(true);
    driver.set_channel(44, ChannelBandwidth::Mhz80).unwrap();

    // Aggregated Bulk IN buffer with PPDU_STAT + valid frame (shift=1 => 2B pad) + CRC error frame.
    let ppdu = Rtl8912auDriver::<MockUsbTransport>::build_ppdu_stat_packet(-36);
    let usb_pkt =
        Rtl8912auDriver::<MockUsbTransport>::build_rx_packet_with_shift(&meta, &payload, 1, true);
    let mut agg = Vec::new();
    agg.extend_from_slice(&ppdu);
    while !agg.len().is_multiple_of(8) {
        agg.push(0);
    }
    agg.extend_from_slice(&usb_pkt);
    while !agg.len().is_multiple_of(8) {
        agg.push(0);
    }
    let bad_rxd = Rtw89RxDesc {
        crc32_err: true,
        rxd_len: 16,
        drv_info_size: 0,
        shift: 0,
        ..rx_desc
    };
    agg.extend_from_slice(&bad_rxd.encode());
    agg.extend_from_slice(&[0xAA; 16]);

    let frames = driver.decode_rx_frame(&agg).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].payload, payload);
    assert_eq!(frames[0].meta.channel, 44);
    assert_eq!(frames[0].meta.bandwidth, ChannelBandwidth::Mhz80);
    assert_eq!(frames[0].meta.rssi_dbm, -38);
    assert!(frames[0].meta.flags.contains(FrameFlags::HE));
    assert!(frames[0].meta.flags.contains(FrameFlags::SHORT_GI));
    assert!(frames[0].meta.rate_mbps >= 400);
}

// ---------------------------------------------------------------------------
// 4. Power-On, eFuse, Channel Tuning, MAC, BlockAck & Firmware via MockUsbTransport
// ---------------------------------------------------------------------------

#[test]
fn rtw88_and_rtw89_register_programming_over_mock_usb() {
    // RTL8812BU
    let mock88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let mut drv88 = Rtl8812buDriver::new(mock88);
    let fw88 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x11; 6000]).unwrap();
    drv88.init_and_load_firmware(&fw88).unwrap();
    assert!(drv88.is_powered_on());
    // Blank mock falls back cleanly without panicking or erroring.
    assert!(!drv88.efuse().valid);

    // Firmware downloaded in 2 chunks (4096 + 1904)
    assert_eq!(drv88.transport().bulk_out_transfers().len(), 2);
    assert_eq!(
        drv88
            .transport()
            .read_register_u32(rtw88::regs::REG_MCUFW_CTRL, 0),
        rtw88::regs::MCUFW_DL_READY
    );

    // Verify AWDL RCR preserves IPv6 mDNS multicast (BIT_AM) and broadcast PSF (BIT_AB),
    // while keeping promiscuous BIT_AAP cleared.
    let rcr88 = drv88.transport().read_register_u32(rtw88::regs::REG_RCR, 0);
    assert_eq!(rcr88, rtw88::regs::RCR_AWDL_MONITOR);
    assert_ne!(rcr88 & rtw88::regs::BIT_AM, 0);
    assert_ne!(rcr88 & rtw88::regs::BIT_AB, 0);
    assert_ne!(rcr88 & rtw88::regs::BIT_APM, 0);
    assert_ne!(rcr88 & rtw88::regs::BIT_APP_PHYSTS, 0);
    assert_eq!(rcr88 & rtw88::regs::BIT_AAP, 0);

    // AWDL channels 6 (20/40 MHz), 44 & 149 (80 MHz)
    drv88.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    assert_eq!(
        drv88
            .transport()
            .read_register_u32(rtw88::regs::REG_RF_PATH_A_CFGCH, 0)
            & 0xFF,
        6
    );
    drv88.set_channel(6, ChannelBandwidth::Mhz40).unwrap();
    assert!(matches!(
        drv88.set_channel(6, ChannelBandwidth::Mhz80),
        Err(UsbRadioError::InvalidChannel { .. })
    ));
    drv88.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(
        drv88
            .transport()
            .read_register_u32(rtw88::regs::REG_RF_PATH_A_CFGCH, 0)
            & 0xFF,
        42 // 80 MHz center channel for ch 44
    );

    // Ch 149 @ 80 MHz -> center ch 155, 5G band bits, RFSI_GT_CH144, BW_80M, DATA_SC = 0xA4
    drv88.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    let rf18_a = drv88
        .transport()
        .read_register_u32(rtw88::regs::REG_RF_PATH_A_CFGCH, 0);
    let rf18_b = drv88
        .transport()
        .read_register_u32(rtw88::regs::REG_RF_PATH_B_CFGCH, 0);
    assert_eq!(rf18_a, rf18_b);
    assert_eq!(rf18_a & 0xFF, 155); // center channel for 149@80
    assert_ne!(rf18_a & ((1 << 16) | (1 << 8)), 0); // RF18_BAND_5G
    assert_ne!(rf18_a & (1 << 18), 0); // RF18_RFSI_GT_CH144
    assert_eq!((rf18_a >> 10) & 0x03, 0x01); // RF18_BW_80M
    assert_eq!(
        drv88
            .transport()
            .read_register_u8(rtw88::regs::REG_DATA_SC, 0),
        (10 << 4) | 4 // txsc40=LOWER(10), txsc20=LOWEST(4)
    );
    assert_ne!(
        drv88
            .transport()
            .read_register_u32(rtw88::regs::REG_WMAC_TRXPTCL_CTL, 0)
            & rtw88::regs::BIT_RFMOD_80M,
        0
    );
    assert_eq!(
        drv88
            .transport()
            .read_register_u32(rtw88::regs::REG_ADCCLK, 0)
            & 0x3F,
        (4 << 2) | 0x02 // pri_ch_idx=4, BW80=2
    );

    let mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
    drv88.set_mac_address(mac).unwrap();
    assert_eq!(
        drv88
            .transport()
            .read_register_bytes(rtw88::regs::REG_MACID, 0, 6),
        mac
    );
    assert_eq!(
        drv88
            .transport()
            .read_register_bytes(rtw88::regs::REG_BSSID, 0, 6),
        AWDL_BSSID
    );
    // Multicast MAC rejected
    assert!(matches!(
        drv88.set_mac_address([0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB]),
        Err(UsbRadioError::InvalidMacAddress)
    ));

    // Clean stop / power-off & restart cycle (simulate power-cut wiping MAC/BSSID registers)
    drv88.start().unwrap();
    drv88.stop().unwrap();
    assert!(!drv88.is_powered_on());
    assert_eq!(
        drv88.transport().read_register_u32(rtw88::regs::REG_RCR, 0),
        0
    );
    drv88
        .transport()
        .set_register_u32(rtw88::regs::REG_MACID, 0, 0);
    drv88
        .transport()
        .set_register_u32(rtw88::regs::REG_MACID_HI, 0, 0);
    drv88
        .transport()
        .set_register_u32(rtw88::regs::REG_BSSID, 0, 0);
    drv88
        .transport()
        .set_register_u32(rtw88::regs::REG_BSSID_HI, 0, 0);
    drv88.start().unwrap();
    assert!(drv88.is_powered_on());
    assert_eq!(
        drv88.transport().read_register_u32(rtw88::regs::REG_RCR, 0),
        rtw88::regs::RCR_AWDL_MONITOR
    );
    assert_eq!(
        drv88
            .transport()
            .read_register_bytes(rtw88::regs::REG_MACID, 0, 6),
        mac
    );
    assert_eq!(
        drv88
            .transport()
            .read_register_bytes(rtw88::regs::REG_BSSID, 0, 6),
        AWDL_BSSID
    );

    // RTL8912AU
    let mock89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let mut drv89 = Rtl8912auDriver::new(mock89).with_experimental(true);
    let fw89 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0x22; 5000]).unwrap();
    // Wrong chipset firmware rejected
    assert!(drv89.init_and_load_firmware(&fw88).is_err());
    drv89.init_and_load_firmware(&fw89).unwrap();
    assert!(drv89.is_powered_on());
    assert_eq!(drv89.transport().bulk_out_transfers().len(), 2);
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_WCPU_FW_CTRL, 0),
        rtw89::regs::WCPU_FW_READY
    );

    // Verify tight AWDL RX filter preserves mDNS multicast & broadcast PSF (BC/MC CAM filter bits cleared!)
    let fltr89 = drv89
        .transport()
        .read_register_u32(rtw89::regs::R_AX_RX_FLTR_OPT, 0);
    assert_eq!(fltr89, rtw89::regs::RX_FLTR_AWDL_MONITOR);
    assert_eq!(fltr89 & rtw89::regs::B_AX_SNIFFER_MODE, 0);
    assert_eq!(fltr89 & rtw89::regs::B_AX_A_BC_CAM_MATCH, 0);
    assert_eq!(fltr89 & rtw89::regs::B_AX_A_MC_LIST_CAM_MATCH, 0);
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_CTRL_FLTR, 0),
        rtw89::regs::RX_FLTR_CTRL_NONE
    );
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_MGNT_FLTR, 0),
        rtw89::regs::RX_FLTR_MGNT_ACTION_ONLY
    );
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_DATA_FLTR, 0),
        rtw89::regs::RX_FLTR_DATA_ONLY
    );

    // Verify R_AX_TX_SUB_CARRIER_VALUE across 20/40/80 MHz (bits [15:8] strictly 0).
    drv89.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_TX_SUB_CARRIER_VALUE, 0),
        0x0000
    );
    drv89.set_channel(6, ChannelBandwidth::Mhz40).unwrap();
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_TX_SUB_CARRIER_VALUE, 0),
        0x0002
    );
    drv89.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_TX_SUB_CARRIER_VALUE, 0),
        0x0091
    );

    drv89.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_TX_SUB_CARRIER_VALUE, 0),
        0x00A4
    );
    let ch_info = drv89
        .transport()
        .read_register_u32(rtw89::regs::R_AX_CH_INFO, 0);
    assert_eq!(ch_info & 0xFF, 149); // primary channel
    assert_eq!((ch_info >> 8) & 0xFF, 155); // center channel
    assert_eq!((ch_info >> 16) & 0x03, 2); // 80 MHz
    assert_eq!(
        drv89
            .transport()
            .read_register_u8(rtw89::regs::R_AX_WMAC_RFMOD, 0),
        2
    );
    assert_eq!(
        drv89
            .transport()
            .read_register_u8(rtw89::regs::R_AX_TXRATE_CHK, 0),
        0x03 // 5 GHz: RTS_LIMIT_IN_OFDM6 | CHECK_CCK_EN
    );

    let mac89 = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x02];
    drv89.set_mac_address(mac89).unwrap();
    assert_eq!(
        drv89
            .transport()
            .read_register_bytes(rtw89::regs::R_AX_A1_L1, 0, 6),
        mac89
    );

    drv89
        .configure_block_ack(BlockAckConfig {
            peer_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            tid: 0,
            window_size: 256,
            start_seq: 12,
            direction: BlockAckDirection::Tx,
            enabled: true,
        })
        .unwrap();
    assert_ne!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_BA_CAM_CTRL, 0)
            & (1 << 31),
        0
    );

    // Clean stop / power-off & restart cycle on rtw89 (simulate power-cut wiping MAC/BSSID)
    drv89.start().unwrap();
    drv89.stop().unwrap();
    assert!(!drv89.is_powered_on());
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_RX_FLTR_OPT, 0),
        0
    );
    drv89
        .transport()
        .set_register_u32(rtw89::regs::R_AX_A1_L1, 0, 0);
    drv89
        .transport()
        .set_register_u32(rtw89::regs::R_AX_A1_H1, 0, 0);
    drv89
        .transport()
        .set_register_u32(rtw89::regs::R_AX_BSSID_L1, 0, 0);
    drv89
        .transport()
        .set_register_u32(rtw89::regs::R_AX_BSSID_H1, 0, 0);
    drv89.start().unwrap();
    assert!(drv89.is_powered_on());
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_RX_FLTR_OPT, 0),
        rtw89::regs::RX_FLTR_AWDL_MONITOR
    );
    assert_eq!(
        drv89
            .transport()
            .read_register_bytes(rtw89::regs::R_AX_A1_L1, 0, 6),
        mac89
    );
    assert_eq!(
        drv89
            .transport()
            .read_register_bytes(rtw89::regs::R_AX_BSSID_L1, 0, 6),
        AWDL_BSSID
    );
}

#[test]
fn rtw88_and_rtw89_efuse_read_extracts_factory_mac_and_rf_calibration() {
    // 1. RTL8812BU / RTL8822BU programmed physical eFuse over REG_EFUSE_CTRL (0x0030)
    let mut log88 = vec![0xFFu8; rtw88::RTW8822B_LOG_EFUSE_SIZE];
    let factory_mac88 = [0x00, 0xE0, 0x4C, 0x88, 0x22, 0xB1];
    log88[0x006] = 0x80; // usb_mode_switch = true
    log88[0x016] = 0x2E; // 2G TX power base
    log88[0x022] = 0x31; // 5G TX power base
    log88[0x0B8] = 0x20; // channel_plan
    log88[0x0B9] = 0x27; // xtal_k
    log88[0x0BA] = 0x24; // thermal_meter
    log88[0x0CA] = 0x05; // rfe_option (eFEM)
    log88[0x0CB] = b'U';
    log88[0x0CC] = b'S';
    log88[0x107..0x10D].copy_from_slice(&factory_mac88);

    let phy88 = encode_realtek_physical_efuse(&log88);
    let mock88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    mock88.set_physical_efuse(phy88);
    let mut drv88 = Rtl8812buDriver::new(mock88);
    let fw88 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x33; 4096]).unwrap();
    drv88.init_and_load_firmware(&fw88).unwrap();

    let ef88 = drv88.efuse();
    assert!(ef88.valid);
    assert_eq!(ef88.mac_addr, factory_mac88);
    assert_eq!(ef88.rfe_option, 0x05);
    assert_eq!(ef88.crystal_cap, 0x27);
    assert_eq!(ef88.tx_pwr_base_2g, 0x2E);
    assert_eq!(ef88.tx_pwr_base_5g, 0x31);
    assert_eq!(ef88.country_code, *b"US");
    assert!(ef88.usb_mode_switch);
    // Driver capabilities & hardware REG_MACID must automatically adopt the eFuse MAC.
    assert_eq!(drv88.capabilities().mac_address, factory_mac88);
    assert_eq!(
        drv88
            .transport()
            .read_register_bytes(rtw88::regs::REG_MACID, 0, 6),
        factory_mac88
    );

    // 2. RTL8912AU / RTL8922AU programmed DDV physical eFuse over R_AX_EFUSE_CTRL (0x0030)
    let mut log89 = vec![0xFFu8; rtw89::RTW89_LOGICAL_EFUSE_SIZE];
    let factory_mac89 = [0x00, 0xE0, 0x4C, 0x89, 0x22, 0xA2];
    log89[0x2B8] = 0x7F;
    log89[0x2B9] = 0x35;
    log89[0x2CA] = 0x03;
    log89[0x2CB] = b'C';
    log89[0x2CC] = b'N';
    log89[0x400..0x406].copy_from_slice(&factory_mac89);

    let phy89 = encode_rtw89_physical_efuse(&log89, rtw89::RTW89_SEC_CTRL_EFUSE_SIZE);
    let mock89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    mock89.set_physical_efuse(phy89);
    let mut drv89 = Rtl8912auDriver::new(mock89).with_experimental(true);
    let fw89 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0x44; 4096]).unwrap();
    drv89.init_and_load_firmware(&fw89).unwrap();

    let ef89 = drv89.efuse();
    assert!(ef89.valid);
    assert_eq!(ef89.mac_addr, factory_mac89);
    assert_eq!(ef89.rfe_type, 0x03);
    assert_eq!(ef89.xtal_k, 0x35);
    assert_eq!(ef89.country_code, *b"CN");
    assert_eq!(drv89.capabilities().mac_address, factory_mac89);
    assert_eq!(
        drv89
            .transport()
            .read_register_bytes(rtw89::regs::R_AX_A1_L1, 0, 6),
        factory_mac89
    );
}

#[test]
fn awdl_action_and_data_batch_send_aggregates_rtw88_and_dispatches_rtw89() {
    let dst = [0x02, 0x55, 0x44, 0x33, 0x22, 0x11];
    let src = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let d1 = build_dot11_frame(0x0088, dst, src, AWDL_BSSID, b"DATA-PKT-1-PAYLOAD");
    let d2 = build_dot11_frame(0x0088, dst, src, AWDL_BSSID, b"DATA-PKT-2-PAYLOAD!!");
    let d3 = build_dot11_frame(0x0088, dst, src, AWDL_BSSID, b"DATA-PKT-3");
    let action = build_dot11_frame(0x00D0, BROADCAST_MAC, src, AWDL_BSSID, b"AWDL-PSF-ACTION");
    let d4 = build_dot11_frame(0x0088, dst, src, AWDL_BSSID, b"DATA-PKT-4-TRAILING");

    let dm1 = test_meta(10, 149, 0, 433, FrameFlags::VHT | FrameFlags::SHORT_GI, &d1);
    let dm2 = test_meta(11, 149, 0, 433, FrameFlags::VHT | FrameFlags::SHORT_GI, &d2);
    let dm3 = test_meta(12, 149, 0, 433, FrameFlags::VHT | FrameFlags::SHORT_GI, &d3);
    let am = test_meta(13, 149, 0, 6, FrameFlags::AWDL_ACTION, &action);
    let dm4 = test_meta(14, 149, 0, 433, FrameFlags::VHT | FrameFlags::SHORT_GI, &d4);

    // --- RTL8812BU: 3 consecutive data frames coalesce into 1 aggregated Bulk OUT URB ---
    let mock88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let mut drv88 = Rtl8812buDriver::new(mock88.clone());
    let fw88 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x77; 4096]).unwrap();
    drv88.init_and_load_firmware(&fw88).unwrap();
    mock88.take_bulk_out_transfers();

    let adapter88 = UsbRadioAdapter::new(drv88);
    adapter88.start().unwrap();

    let batch = [
        (dm1, d1.as_slice()),
        (dm2, d2.as_slice()),
        (dm3, d3.as_slice()),
        (am, action.as_slice()),
        (dm4, d4.as_slice()),
    ];
    let sent = adapter88.send_frames_batch(&batch).unwrap();
    assert_eq!(sent, 5);

    let urbs88 = mock88.take_bulk_out_transfers();
    let eps88 = mock88.endpoints();
    // 3 Bulk OUT transfers total: [d1+d2+d3 aggregated on BE], [action on HI], [d4 on BE].
    assert_eq!(urbs88.len(), 3);
    assert_eq!(urbs88[0].pipe_id, eps88.bulk_out_be);
    assert_eq!(urbs88[1].pipe_id, eps88.bulk_out_hi.unwrap());
    assert_eq!(urbs88[2].pipe_id, eps88.bulk_out_be);

    // Parse all 3 aggregated frames back out of URB 0 and verify checksums & 8-byte alignment!
    let mut off = 0usize;
    let expected_payloads = [d1.as_slice(), d2.as_slice(), d3.as_slice()];
    for (i, exp_p) in expected_payloads.iter().enumerate() {
        let dec = Rtw88TxDesc::decode(&urbs88[0].data[off..off + RTW88_TX_DESC_SIZE]).unwrap();
        assert_eq!(dec.pkt_size as usize, exp_p.len());
        assert!(!dec.use_rts);
        assert!(dec.rty_lmt_en);
        assert_eq!(dec.data_rt_lmt, rtw88::RTW88_AWDL_UNICAST_RETRY_LIMIT);
        if i == 0 {
            assert_eq!(dec.dma_txagg_num as usize, RTW88_MAX_TX_AGG_NUM);
        }
        let p_start = off + RTW88_TX_DESC_SIZE;
        let p_end = p_start + exp_p.len();
        assert_eq!(&urbs88[0].data[p_start..p_end], *exp_p);
        off = if i + 1 < expected_payloads.len() {
            (p_end + 7) & !7
        } else {
            p_end
        };
    }
    assert_eq!(off, urbs88[0].data.len());

    let act_dec = Rtw88TxDesc::decode(&urbs88[1].data[..RTW88_TX_DESC_SIZE]).unwrap();
    assert_eq!(act_dec.qsel, Rtw88Qsel::Mgmt as u8);
    assert!(!act_dec.use_rts);
    assert_eq!(&urbs88[1].data[RTW88_TX_DESC_SIZE..], action.as_slice());

    let stats88 = adapter88.snapshot_stats();
    assert_eq!(stats88.tx_frames, 5);
    assert_eq!(
        stats88.tx_bytes,
        (d1.len() + d2.len() + d3.len() + action.len() + d4.len()) as u64
    );

    // --- RTL8912AU: single-lock batch send routing Data -> BE and AWDL Action -> HI ---
    let mock89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let mut drv89 = Rtl8912auDriver::new(mock89.clone()).with_experimental(true);
    let fw89 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0x88; 4096]).unwrap();
    drv89.init_and_load_firmware(&fw89).unwrap();
    mock89.take_bulk_out_transfers();

    let adapter89 = UsbRadioAdapter::new(drv89);
    adapter89.start().unwrap();
    let batch89 = [
        (dm1, d1.as_slice()),
        (am, action.as_slice()),
        (dm2, d2.as_slice()),
    ];
    assert_eq!(adapter89.send_frames_batch(&batch89).unwrap(), 3);

    let urbs89 = mock89.take_bulk_out_transfers();
    let eps89 = mock89.endpoints();
    assert_eq!(urbs89.len(), 3);
    assert_eq!(urbs89[0].pipe_id, eps89.bulk_out_be);
    assert_eq!(urbs89[1].pipe_id, eps89.bulk_out_hi.unwrap());
    assert_eq!(urbs89[2].pipe_id, eps89.bulk_out_be);

    let d0_tx = Rtw89TxDesc::decode(&urbs89[0].data[..RTW89_TX_DESC_SIZE]).unwrap();
    assert_eq!(d0_tx.ch_dma, Rtw89ChDma::Ch0Be as u8);
    assert!(d0_tx.tx_cnt_lmt_en);
    assert_eq!(d0_tx.tx_cnt_lmt, 4);
    assert!(!d0_tx.rts_en && !d0_tx.hw_rts_en);

    let act89_tx = Rtw89TxDesc::decode(&urbs89[1].data[..RTW89_TX_DESC_SIZE]).unwrap();
    assert_eq!(act89_tx.ch_dma, Rtw89ChDma::Ch8Mgmt as u8);
    assert_eq!(act89_tx.qsel, 0x12);
    assert!(!act89_tx.rts_en && !act89_tx.hw_rts_en);

    let stats89 = adapter89.snapshot_stats();
    assert_eq!(stats89.tx_frames, 3);
    assert_eq!(
        stats89.tx_bytes,
        (d1.len() + action.len() + d2.len()) as u64
    );

    // Channel geometry sanity checks for AWDL channels 6, 44, 149.
    let ch6 = compute_channel_config(6, ChannelBandwidth::Mhz20).unwrap();
    assert_eq!(
        (ch6.center_ch, ch6.center_freq_mhz, ch6.is_2g),
        (6, 2437, true)
    );
    let ch44 = compute_channel_config(44, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(
        (
            ch44.center_ch,
            ch44.center_freq_mhz,
            ch44.txsc20,
            ch44.txsc40
        ),
        (42, 5210, 1, 9)
    );
    let ch149 = compute_channel_config(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(
        (
            ch149.center_ch,
            ch149.center_freq_mhz,
            ch149.txsc20,
            ch149.txsc40
        ),
        (155, 5775, 4, 10)
    );
}

// ---------------------------------------------------------------------------
// 5. Full UsbRadioDaemon <-> IpcRadioClient Loopback Over justdrop-radio-proto
// ---------------------------------------------------------------------------

fn spawn_usb_daemon<D: UsbRadioDriver + 'static>(
    chipset: UsbChipset,
    make_driver: impl FnOnce(MockUsbTransport) -> D,
    fw_fill: u8,
    clear_fw_tx: bool,
    batch: usize,
) -> (
    MockUsbTransport,
    IpcRadioClient<InMemoryControlClient>,
    std::thread::JoinHandle<DaemonSummary>,
) {
    let mock = MockUsbTransport::new_for_chipset(chipset);
    let mut driver = make_driver(mock.clone());
    let fw = VerifiedFirmware::synthetic_for_mock(chipset, vec![fw_fill; 4096]).unwrap();
    driver.init_and_load_firmware(&fw).unwrap();
    if clear_fw_tx {
        mock.take_bulk_out_transfers();
    }
    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (host_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let mut daemon = UsbRadioDaemon::new(ctrl_server, radio_rings, driver);
    let thread = std::thread::spawn(move || daemon.run(Duration::from_millis(2), batch));
    let client = IpcRadioClient::connect(ctrl_client, host_rings).unwrap();
    (mock, client, thread)
}

#[allow(clippy::too_many_arguments)]
fn run_usb_daemon_loopback(
    chipset: UsbChipset,
    fw_fill: u8,
    ch: u16,
    tx: (&[u8], &FrameMeta),
    rx: (&[u8], &FrameMeta),
    corrupt_rx: bool,
    pre_start: impl FnOnce(&IpcRadioClient<InMemoryControlClient>),
    post_rx: impl FnOnce(&IpcRadioClient<InMemoryControlClient>),
) -> DaemonSummary {
    let is_89 = chipset == UsbChipset::Rtl8912au;
    let (mock, client, thread) = if is_89 {
        spawn_usb_daemon(
            chipset,
            |t| Rtl8912auDriver::new(t).with_experimental(true),
            fw_fill,
            true,
            32,
        )
    } else {
        spawn_usb_daemon(chipset, Rtl8812buDriver::new, fw_fill, true, 32)
    };
    let (chip_name, desc_sz, rx_reg) = if is_89 {
        (
            "RTL8912AU",
            RTW89_TX_DESC_SIZE,
            rtw89::regs::R_AX_RX_FLTR_OPT,
        )
    } else {
        ("RTL8812BU", RTW88_TX_DESC_SIZE, rtw88::regs::REG_RCR)
    };

    let caps = client.capabilities().unwrap();
    assert_eq!(
        (caps.chip_name.as_str(), caps.backend_kind),
        (chip_name, BackendKind::Usb)
    );
    assert!(caps.supports_vht && caps.supports_he == is_89);
    assert!(caps.supported_bands.contains(&Band::Band5Ghz));
    assert!(caps.supported_channels.contains(&ch));
    assert_eq!(caps.tx_ring_capacity as usize, DEFAULT_RING_CAPACITY);
    assert_eq!(caps.rx_ring_capacity as usize, DEFAULT_RING_CAPACITY);

    pre_start(&client);
    client.start().unwrap();
    assert!(client.is_running());
    client.send_frame(tx.1, tx.0).unwrap();

    let observed_tx = (0..100)
        .find_map(|_| {
            let t = mock.bulk_out_transfers();
            if t.is_empty() {
                std::thread::sleep(Duration::from_millis(5));
                None
            } else {
                Some(t)
            }
        })
        .unwrap_or_default();
    assert_eq!(observed_tx.len(), 1);
    assert_eq!(observed_tx[0].data.len(), desc_sz + tx.0.len());
    let decoded_len = if is_89 {
        Rtw89TxDesc::decode(&observed_tx[0].data[..desc_sz])
            .unwrap()
            .txpktsize as usize
    } else {
        Rtw88TxDesc::decode(&observed_tx[0].data[..desc_sz])
            .unwrap()
            .pkt_size as usize
    };
    assert_eq!(decoded_len, tx.0.len());
    assert_eq!(&observed_tx[0].data[desc_sz..], tx.0);

    let rx_pkt = if is_89 {
        Rtl8912auDriver::<MockUsbTransport>::build_rx_packet(rx.1, rx.0, true)
    } else {
        Rtl8812buDriver::<MockUsbTransport>::build_rx_packet(rx.1, rx.0, true)
    };
    mock.push_bulk_in(rx_pkt);
    if corrupt_rx {
        mock.push_bulk_in(vec![0xFF; 5]);
    }
    let got = client
        .recv_frame_timeout(Duration::from_secs(2))
        .unwrap()
        .expect("expected RX frame");
    assert_eq!(got.payload, rx.0);
    assert_eq!(
        (got.meta.channel, got.meta.bandwidth, got.meta.rssi_dbm),
        (ch, ChannelBandwidth::Mhz80, rx.1.rssi_dbm)
    );
    if is_89 {
        assert!(got.meta.flags.contains(FrameFlags::HE));
    }

    post_rx(&client);
    client.stop().unwrap();
    assert!(!client.is_running());
    assert_eq!(mock.read_register_u32(rx_reg, 0), 0);

    drop(client);
    let summary = thread.join().expect("daemon thread exited cleanly");
    assert_eq!((summary.tx_forwarded, summary.rx_forwarded), (1, 1));
    summary
}

#[test]
fn full_ral_daemon_ipc_loopback_rtl8912au() {
    let mac = [0x02, 0x4A, 0x55, 0x53, 0x54, 0x01];
    let tx_p = build_dot11_frame(0x00D0, BROADCAST_MAC, mac, AWDL_BSSID, b"AWDL-HELLO-8912");
    let tx_m = test_meta(
        777,
        149,
        0,
        600,
        FrameFlags::HE | FrameFlags::AWDL_ACTION,
        &tx_p,
    );
    let rx_p = build_dot11_frame(
        0x00D0,
        mac,
        [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
        AWDL_BSSID,
        b"IPHONE-AWDL-REPLY",
    );
    let rx_m = test_meta(
        99_001,
        149,
        -41,
        600,
        FrameFlags::HE | FrameFlags::SHORT_GI,
        &rx_p,
    );

    let summary = run_usb_daemon_loopback(
        UsbChipset::Rtl8912au,
        0xAB,
        149,
        (&tx_p, &tx_m),
        (&rx_p, &rx_m),
        true,
        |c| {
            assert_eq!(c.heartbeat(42, 1000).unwrap().0, 42);
            c.set_mac_address(mac).unwrap();
            assert_eq!(c.mac_address(), mac);
            c.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
            c.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
            c.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
            assert_eq!(c.current_channel(), (149, ChannelBandwidth::Mhz80));
            c.configure_block_ack(BlockAckConfig {
                peer_mac: [0x02, 0x99, 0x88, 0x77, 0x66, 0x55],
                tid: 3,
                window_size: 256,
                start_seq: 1,
                direction: BlockAckDirection::Rx,
                enabled: true,
            })
            .unwrap();
            assert!(matches!(
                c.send_frame(&tx_m, &tx_p),
                Err(RadioError::NotRunning)
            ));
        },
        |c| {
            std::thread::sleep(Duration::from_millis(30));
            let s = c.stats().unwrap();
            assert_eq!(s.tx_frames, 1);
            assert_eq!(s.tx_bytes, tx_p.len() as u64);
            assert_eq!(s.rx_frames, 1);
            assert_eq!(s.rx_bytes, rx_p.len() as u64);
            assert_eq!(s.rx_drops, 1);
            assert_eq!(s.channel_switches, 3);
        },
    );
    assert!(summary.control_requests >= 9);
}

#[test]
fn full_ral_daemon_ipc_loopback_rtl8812bu() {
    let tx_p = build_dot11_frame(
        0x0008,
        BROADCAST_MAC,
        [0x02, 0x01, 0x02, 0x03, 0x04, 0x05],
        AWDL_BSSID,
        b"RTL8812BU-FRAME",
    );
    let m = test_meta(1234, 44, -47, 433, FrameFlags::VHT, &tx_p);
    run_usb_daemon_loopback(
        UsbChipset::Rtl8812bu,
        0x77,
        44,
        (&tx_p, &m),
        (&tx_p, &m),
        false,
        |c| c.set_channel(44, ChannelBandwidth::Mhz80).unwrap(),
        |_| {},
    );
}

#[test]
fn usb_disconnect_stops_daemon_cleanly() {
    let (mock, client, server_thread) = spawn_usb_daemon(
        UsbChipset::Rtl8912au,
        |t| Rtl8912auDriver::new(t).with_experimental(true),
        0x33,
        false,
        16,
    );
    client.start().unwrap();

    // Simulate physical USB unplug; daemon must emit DeviceDisconnected and exit cleanly.
    mock.set_disconnected(true);
    let summary = server_thread
        .join()
        .expect("daemon exited cleanly on USB unplug");
    assert!(summary.device_disconnected);
    assert!(matches!(
        client.try_recv_event().unwrap(),
        Some(ControlEvent::DeviceDisconnected { .. })
    ));
}

#[test]
fn cli_binary_probe_and_mock_smoke() {
    let bin = env!("CARGO_BIN_EXE_justdrop-radio-usb");

    let probe = std::process::Command::new(bin)
        .args(["--probe", "--mock", "--radio-id", "usb-test"])
        .output()
        .expect("run --probe --mock");
    assert!(
        probe.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&probe.stdout).expect("probe output must be valid JSON");
    assert_eq!(json["radio_id"], "usb-test");
    assert_eq!(json["mock_mode"], true);
    assert_eq!(json["devices"][0]["chipset"], "rtl8912au");

    let mock_run = std::process::Command::new(bin)
        .args([
            "--mock",
            "--radio-id",
            "usb-ci",
            "--mock-chipset",
            "rtl8812bu",
        ])
        .output()
        .expect("run --mock");
    assert!(
        mock_run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mock_run.stderr)
    );

    // Invalid radio-id with path traversal must fail
    let bad_id = std::process::Command::new(bin)
        .args(["--probe", "--mock", "--radio-id", "../escape"])
        .output()
        .expect("run bad radio-id");
    assert!(!bad_id.status.success());
}

#[test]
fn rate_encoding_roundtrip_and_no_rts_across_awdl_frame_classes() {
    let mdns_dst = [0x33, 0x33, 0x00, 0x00, 0x00, 0xFB];
    let uc_dst = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let src = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

    let frames = [
        (
            build_dot11_frame(0x00D0, BROADCAST_MAC, src, AWDL_BSSID, b"PSF"),
            FrameFlags::AWDL_ACTION,
            6u16,
        ),
        (
            build_dot11_frame(0x0008, mdns_dst, src, AWDL_BSSID, b"MDNS-IPV6"),
            FrameFlags::NONE,
            24u16,
        ),
        (
            build_dot11_frame(0x0088, uc_dst, src, AWDL_BSSID, b"HT-DATA"),
            FrameFlags::HT | FrameFlags::SHORT_GI,
            270u16,
        ),
        (
            build_dot11_frame(0x0088, uc_dst, src, AWDL_BSSID, b"VHT-DATA"),
            FrameFlags::VHT | FrameFlags::SHORT_GI,
            866u16,
        ),
        (
            build_dot11_frame(0x0088, uc_dst, src, AWDL_BSSID, b"HE-DATA"),
            FrameFlags::HE | FrameFlags::SHORT_GI,
            960u16,
        ),
    ];

    for (payload, flags, rate_mbps) in frames {
        let meta = test_meta(100, 149, -40, rate_mbps, flags, &payload);
        let d88 = Rtw88TxDesc::decode(
            &Rtw88TxDesc::from_frame_meta(&meta, &payload)
                .unwrap()
                .encode(),
        )
        .unwrap();
        assert!(!d88.use_rts, "rtw88 must never enable RTS on AWDL frames");
        let (dec_rate88, _) = rtw88::rtw88_decode_rate(d88.data_rate, ChannelBandwidth::Mhz80);
        assert!(dec_rate88 >= 6);

        let d89 = Rtw89TxDesc::decode(
            &Rtw89TxDesc::from_frame_meta(&meta, &payload)
                .unwrap()
                .encode(),
        )
        .unwrap();
        assert!(
            !d89.rts_en && !d89.hw_rts_en,
            "rtw89 must never enable RTS on AWDL frames"
        );
        let (dec_rate89, _) = rtw89::rtw89_decode_rate(d89.data_rate, ChannelBandwidth::Mhz80);
        assert!(dec_rate89 >= 6);
    }
}

#[test]
fn batch_send_partial_error_and_ipc_burst_over_spsc_rings() {
    let dst = [0x02, 0x22, 0x33, 0x44, 0x55, 0x66];
    let src = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
    let valid_frame = build_dot11_frame(0x0088, dst, src, AWDL_BSSID, b"BURST-DATA-PAYLOAD");
    let valid_meta = test_meta(
        42,
        149,
        0,
        433,
        FrameFlags::VHT | FrameFlags::SHORT_GI,
        &valid_frame,
    );

    // Partial error reporting on send_frames_batch when encountering an empty frame after valid ones.
    let mock89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let mut drv89 = Rtl8912auDriver::new(mock89.clone()).with_experimental(true);
    let fw89 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0x99; 4096]).unwrap();
    drv89.init_and_load_firmware(&fw89).unwrap();
    mock89.take_bulk_out_transfers();

    let adapter = UsbRadioAdapter::new(drv89);
    // Not running -> Err((0, NotRunning))
    assert!(matches!(
        adapter.send_frames_batch(&[(valid_meta, valid_frame.as_slice())]),
        Err((0, RadioError::NotRunning))
    ));
    adapter.start().unwrap();
    let res = adapter.send_frames_batch(&[
        (valid_meta, valid_frame.as_slice()),
        (valid_meta, valid_frame.as_slice()),
        (valid_meta, &[]),
    ]);
    assert!(matches!(res, Err((2, RadioError::Backend(_)))));
    let st = adapter.snapshot_stats();
    assert_eq!(st.tx_frames, 2);
    assert_eq!(st.tx_bytes, (valid_frame.len() * 2) as u64);
    assert_eq!(st.tx_drops, 2); // 1 NotRunning + 1 partial error

    // End-to-end IpcRadioClient <-> UsbRadioDaemon SPSC burst on RTL8812BU (12 data frames ->
    // coalesced via IpcRadioServer::pump_data -> UsbRadioAdapter::send_frames_batch -> 4 aggregated URBs).
    let (mock88, client, thread) =
        spawn_usb_daemon(UsbChipset::Rtl8812bu, Rtl8812buDriver::new, 0x55, true, 32);
    client.start().unwrap();
    for _ in 0..12 {
        client.send_frame(&valid_meta, &valid_frame).unwrap();
    }

    let total_decoded = (0..100)
        .find_map(|_| {
            let stats = client.stats().unwrap();
            if stats.tx_frames >= 12 {
                Some(stats.tx_frames)
            } else {
                std::thread::sleep(Duration::from_millis(5));
                None
            }
        })
        .unwrap_or(0);
    assert_eq!(total_decoded, 12);

    let urbs = mock88.bulk_out_transfers();
    assert!(!urbs.is_empty() && urbs.len() <= 12);

    client.stop().unwrap();
    drop(client);
    let summary = thread.join().expect("daemon joined cleanly");
    assert_eq!(summary.tx_forwarded, 12);
}

// ---------------------------------------------------------------------------
// 6. Hardware-Correctness Regression Tests (Quirks, Queues, eFuse, Short RXD, Batching)
// ---------------------------------------------------------------------------

#[test]
fn rtw88_usb_reg_sec_quirk_fires_on_both_reads_and_writes() {
    let mock = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let drv = Rtl8812buDriver::new(mock.clone());

    drv.write8(0x0002, 0xAB).unwrap();
    drv.write16(0x0030, 0x1234).unwrap();
    drv.write32(0x1020, 0xDEAD_BEEF).unwrap();
    drv.write32(0x0608, 0xCAFE_BABE).unwrap();
    let _ = drv.read8(0x0002).unwrap();
    let _ = drv.read32(0x1020).unwrap();
    let _ = drv.read32(0x0608).unwrap();

    let log = mock.vendor_requests();
    // Helper: check that an op at `idx` was immediately followed by a 1-byte `0x04E0` quirk write.
    let assert_followed_by_quirk = |idx: usize, expected_byte: u8| {
        let next = log
            .get(idx + 1)
            .expect("expected follow-up 0x04E0 quirk write");
        assert_eq!(next.direction, VendorDirection::Write);
        assert_eq!(next.value, rtw88::regs::REG_USB_REG_SEC_DUMMY);
        assert_eq!(next.data, vec![expected_byte]);
    };

    // 0: write8(0x0002, 0xAB) + 1: quirk(0x4E0, [0xAB])
    assert_eq!(
        (log[0].direction, log[0].value),
        (VendorDirection::Write, 0x0002)
    );
    assert_followed_by_quirk(0, 0xAB);
    // 2: write16(0x0030, 0x1234) + 3: quirk(0x4E0, [0x34])
    assert_eq!(
        (log[2].direction, log[2].value),
        (VendorDirection::Write, 0x0030)
    );
    assert_followed_by_quirk(2, 0x34);
    // 4: write32(0x1020, 0xDEAD_BEEF) + 5: quirk(0x4E0, [0xEF])
    assert_eq!(
        (log[4].direction, log[4].value),
        (VendorDirection::Write, 0x1020)
    );
    assert_followed_by_quirk(4, 0xEF);
    // 6: write32(0x0608) — outside quirk range, so 7 must be read8(0x0002), NOT 0x04E0!
    assert_eq!(
        (log[6].direction, log[6].value),
        (VendorDirection::Write, 0x0608)
    );
    assert_eq!(
        (log[7].direction, log[7].value),
        (VendorDirection::Read, 0x0002)
    );
    assert_followed_by_quirk(7, 0xAB);
    // 9: read32(0x1020) + 10: quirk(0x4E0, [0xEF])
    assert_eq!(
        (log[9].direction, log[9].value),
        (VendorDirection::Read, 0x1020)
    );
    assert_followed_by_quirk(9, 0xEF);
    // 11: read32(0x0608) — no trailing quirk write
    assert_eq!(
        (log[11].direction, log[11].value),
        (VendorDirection::Read, 0x0608)
    );
    assert_eq!(log.len(), 12);
}

#[test]
fn rtw88_mdns_multicast_data_uses_be_queue_without_more_data() {
    let mdns_dst = [0x33, 0x33, 0x00, 0x00, 0x00, 0xFB];
    let src = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let mdns_payload = build_dot11_frame(0x0088, mdns_dst, src, AWDL_BSSID, b"IPV6-MDNS-AWDL");
    let meta = test_meta(99, 149, 0, 24, FrameFlags::NONE, &mdns_payload);

    let raw = Rtw88TxDesc::from_frame_meta(&meta, &mdns_payload)
        .unwrap()
        .encode();
    let dec = Rtw88TxDesc::decode(&raw).unwrap();
    assert_eq!(dec.qsel, Rtw88Qsel::Be as u8);
    assert!(dec.bmc);
    assert!(dec.nav_use_hdr);
    assert!(!dec.agg_en);
    assert!(!dec.use_rts);
    // Word 1 BIT(29) (`MORE_DATA`) must be 0 so hardware does not park mDNS in AP DTIM HIQ.
    let w1 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    assert_eq!(w1 & (1 << 29), 0);

    // Verify `rtw89` matches on BE queue (`qsel = 0x00`, `ch_dma = Ch0Be`, `no_ack = true`).
    let raw89 = Rtw89TxDesc::from_frame_meta(&meta, &mdns_payload)
        .unwrap()
        .encode();
    let dec89 = Rtw89TxDesc::decode(&raw89).unwrap();
    assert_eq!(dec89.qsel, 0x00);
    assert_eq!(dec89.ch_dma, Rtw89ChDma::Ch0Be as u8);
    assert!(dec89.no_ack);
    assert!(!dec89.rts_en && !dec89.hw_rts_en);

    // Transmitting mDNS data via `rtw88` batch sends on `bulk_out_be` with `Qsel::Be`.
    let mock = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let mut drv = Rtl8812buDriver::new(mock.clone());
    let fw = VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x42; 4096]).unwrap();
    drv.init_and_load_firmware(&fw).unwrap();
    drv.start().unwrap();
    mock.take_bulk_out_transfers();

    assert_eq!(
        drv.transmit_frames_batch(&[(meta, mdns_payload.as_slice())])
            .unwrap(),
        1
    );
    let urbs = mock.take_bulk_out_transfers();
    assert_eq!(urbs.len(), 1);
    assert_eq!(urbs[0].pipe_id, mock.endpoints().bulk_out_be);
    let wire_desc = Rtw88TxDesc::decode(&urbs[0].data[..RTW88_TX_DESC_SIZE]).unwrap();
    assert_eq!(wire_desc.qsel, Rtw88Qsel::Be as u8);
}

#[test]
fn rtw88_and_rtw89_efuse_handles_blank_zero_ff_and_rejects_malformed() {
    let fw88 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x11; 4096]).unwrap();
    let fw89 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0x22; 4096]).unwrap();

    // 1. All-0x00 and all-0xFF physical eFuse must gracefully fall back to safe defaults.
    for fill in [0x00u8, 0xFFu8] {
        let mock88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
        mock88.set_physical_efuse(vec![fill; rtw88::RTW8822B_PHY_EFUSE_SIZE]);
        let mut drv88 = Rtl8812buDriver::new(mock88);
        drv88.init_and_load_firmware(&fw88).unwrap();
        assert!(!drv88.efuse().valid);
        assert_eq!(drv88.capabilities().mac_address, rtw88::RTW88_DEFAULT_MAC);

        let mock89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
        mock89.set_physical_efuse(vec![fill; rtw89::RTW89_PHYSICAL_EFUSE_SIZE]);
        let mut drv89 = Rtl8912auDriver::new(mock89).with_experimental(true);
        drv89.init_and_load_firmware(&fw89).unwrap();
        assert!(!drv89.efuse().valid);
        assert_eq!(drv89.capabilities().mac_address, rtw89::RTW89_DEFAULT_MAC);
    }

    // 2. Truncated/malformed physical eFuse streams must return `Err(Descriptor)`.
    assert!(matches!(
        decode_realtek_logical_efuse(&[0x10, 0xAA, 0xBB], 3, rtw88::RTW8822B_LOG_EFUSE_SIZE),
        Err(UsbRadioError::Descriptor(_))
    ));
    assert!(matches!(
        decode_rtw89_logical_efuse(
            &[0, 0, 0, 0, 0x01, 0x00, 0xAA, 0xFF, 0xFF, 0xFF, 0xFF],
            4,
            rtw89::RTW89_LOGICAL_EFUSE_SIZE,
        ),
        Err(UsbRadioError::Descriptor(_))
    ));
    // Huge `sec_ctrl_size` must not overflow `sec_ctrl_size * 2`.
    let safe_empty =
        decode_rtw89_logical_efuse(&[0u8; 16], usize::MAX, rtw89::RTW89_LOGICAL_EFUSE_SIZE)
            .unwrap();
    assert!(safe_empty.iter().all(|&b| b == 0xFF));

    // Malformed non-blank eFuse delivered through hardware eFuse controller fails cleanly.
    let mut bad88 = vec![0x00u8; rtw88::RTW8822B_PHY_EFUSE_SIZE];
    bad88[0] = 0x10; // non-blank block 1, followed by all-0x00 blocks truncating at `usable`
    let mock_bad88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    mock_bad88.set_physical_efuse(bad88);
    let mut drv_bad88 = Rtl8812buDriver::new(mock_bad88);
    assert!(matches!(
        drv_bad88.read_efuse(),
        Err(UsbRadioError::Descriptor(_))
    ));

    let mut bad89 = vec![0x00u8; rtw89::RTW89_PHYSICAL_EFUSE_SIZE];
    bad89[rtw89::RTW89_SEC_CTRL_EFUSE_SIZE] = 0x01; // non-blank block 16, truncates at `limit`
    let mock_bad89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    mock_bad89.set_physical_efuse(bad89);
    let mut drv_bad89 = Rtl8912auDriver::new(mock_bad89);
    assert!(matches!(
        drv_bad89.read_efuse(),
        Err(UsbRadioError::Descriptor(_))
    ));

    // Mid-block `Ok(None)` timeout during `rtw88::read_efuse` falls back to default instead of erroring.
    struct MidBlockEfuseDrop(MockUsbTransport);
    impl UsbTransport for MidBlockEfuseDrop {
        fn vendor_read(
            &self,
            req: u8,
            val: u16,
            idx: u16,
            buf: &mut [u8],
        ) -> justdrop_radio_usb::Result<usize> {
            self.0.vendor_read(req, val, idx, buf)
        }
        fn vendor_write(
            &self,
            req: u8,
            val: u16,
            idx: u16,
            data: &[u8],
        ) -> justdrop_radio_usb::Result<usize> {
            let n = self.0.vendor_write(req, val, idx, data)?;
            if val == rtw88::regs::REG_EFUSE_CTRL && data.len() == 4 {
                let raw = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                let addr = (raw >> 8) & 0x03FF;
                if addr > 0 {
                    // Clear BIT_EF_FLAG so addr >= 1 times out mid-block -> `Ok(None)`.
                    self.0
                        .set_register_u32(rtw88::regs::REG_EFUSE_CTRL, 0, raw & !(1u32 << 31));
                }
            }
            Ok(n)
        }
        fn bulk_in(&self, pipe_id: u8, buf: &mut [u8]) -> justdrop_radio_usb::Result<usize> {
            self.0.bulk_in(pipe_id, buf)
        }
        fn bulk_out(&self, pipe_id: u8, data: &[u8]) -> justdrop_radio_usb::Result<usize> {
            self.0.bulk_out(pipe_id, data)
        }
        fn reset_pipe(&self, pipe_id: u8) -> justdrop_radio_usb::Result<()> {
            self.0.reset_pipe(pipe_id)
        }
        fn endpoints(&self) -> UsbEndpointInfo {
            self.0.endpoints()
        }
        fn device_info(&self) -> &UsbDeviceInfo {
            self.0.device_info()
        }
    }
    let mock_drop = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    mock_drop.set_physical_efuse(vec![0x10, 0xAA, 0xBB, 0xCC]);
    let mut drv_drop = Rtl8812buDriver::new(MidBlockEfuseDrop(mock_drop));
    let ef_drop = drv_drop.read_efuse().unwrap();
    assert!(!ef_drop.valid);
    assert_eq!(ef_drop.mac_addr, rtw88::RTW88_DEFAULT_MAC);
}

#[test]
fn rtw89_short_rxd_ppdu_stat_demux_and_filtered_only_trailing_padding() {
    let mock89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let mut drv89 = Rtl8912auDriver::new(mock89).with_experimental(true);
    drv89.set_channel(149, ChannelBandwidth::Mhz80).unwrap();

    // Verify 16-byte short RXD roundtrip.
    let short_ppdu = Rtl8912auDriver::<MockUsbTransport>::build_ppdu_stat_packet(-33);
    assert_eq!(short_ppdu.len(), RTW89_RX_DESC_SHORT_SIZE + 8);
    let short_dec = Rtw89RxDesc::decode(&short_ppdu).unwrap();
    assert!(!short_dec.long_rxd);
    assert_eq!(short_dec.rxd_size(), RTW89_RX_DESC_SHORT_SIZE);
    assert_eq!(short_dec.rpkttype, 1);

    // Build a 32-byte long-RXD Wi-Fi frame with `drv_info_size = 0` (no inline PHY status)
    // so it must inherit `-33` dBm from the preceding 16-byte short-RXD `PPDU_STAT`.
    let wifi_payload = build_dot11_frame(
        0x0088,
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
        AWDL_BSSID,
        b"SHORT-RXD-FOLLOWUP-FRAME",
    );
    let wifi_desc = Rtw89RxDesc {
        rxd_len: (wifi_payload.len() + 4) as u16,
        shift: 0,
        drv_info_size: 0,
        rpkttype: 0,
        long_rxd: true,
        crc32_err: false,
        icv_err: false,
        bw: ChannelBandwidth::Mhz80.to_wire_byte(),
        gi_ltf: 1,
        data_rate: 0x189, // HE MCS9
        freerun_cnt: 777_000,
        ampdu: false,
        a1_match: true,
    };
    let c2h_desc = Rtw89RxDesc {
        rxd_len: 12,
        shift: 0,
        drv_info_size: 0,
        rpkttype: 10, // C2H
        long_rxd: false,
        crc32_err: false,
        icv_err: false,
        bw: 0,
        gi_ltf: 0,
        data_rate: 0,
        freerun_cnt: 0,
        ampdu: false,
        a1_match: false,
    };

    let mut agg = Vec::new();
    agg.extend_from_slice(&short_ppdu);
    agg.extend_from_slice(&wifi_desc.encode());
    agg.extend_from_slice(&wifi_payload);
    agg.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // FCS
    while !agg.len().is_multiple_of(8) {
        agg.push(0);
    }
    agg.extend_from_slice(&c2h_desc.encode_short());
    agg.extend_from_slice(&[0x55; 12]);

    let decoded = drv89.decode_rx_frame(&agg).unwrap();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].payload, wifi_payload);
    assert_eq!(decoded[0].meta.rssi_dbm, -33);
    assert!(decoded[0].meta.flags.contains(FrameFlags::HE));

    // Bulk IN URB with ONLY filtered packets (`PPDU_STAT` / `C2H`) + `< 16B` trailing padding
    // must return `Ok(empty)` rather than `Err(Descriptor)`!
    let mut filtered_only_89 = short_ppdu;
    filtered_only_89.extend_from_slice(&[0u8; 4]);
    assert!(drv89.decode_rx_frame(&filtered_only_89).unwrap().is_empty());

    // Truncated URB at `cursor == 0` (`< 16B`) must still fail with `Err(Descriptor)`.
    assert!(matches!(
        drv89.decode_rx_frame(&[0xFF; 5]),
        Err(UsbRadioError::Descriptor(_))
    ));

    // Same filtered-only + trailing padding verification on `rtw88`.
    let mock88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let drv88 = Rtl8812buDriver::new(mock88);
    let bad_crc88 = Rtw88RxDesc {
        pkt_len: 16,
        crc32_err: true,
        icv_err: false,
        drv_info_size: 0,
        shift: 0,
        phy_status: false,
        mac_id: 0,
        is_c2h: false,
        ppdu_cnt: 0,
        rx_rate: 0x04,
        short_gi: false,
        bw: 0,
        tsfl: 0,
    };
    let mut filtered_only_88 = Vec::new();
    filtered_only_88.extend_from_slice(&bad_crc88.encode());
    filtered_only_88.extend_from_slice(&[0xEE; 16]);
    filtered_only_88.extend_from_slice(&[0u8; 8]); // < 24B trailing padding
    assert!(drv88.decode_rx_frame(&filtered_only_88).unwrap().is_empty());
    assert!(matches!(
        drv88.decode_rx_frame(&[0xFF; 5]),
        Err(UsbRadioError::Descriptor(_))
    ));
}

#[test]
fn rtw88_batch_send_flushes_valid_frames_before_oversized_frame() {
    let dst = [0x02, 0x22, 0x33, 0x44, 0x55, 0x66];
    let src = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
    let valid0 = build_dot11_frame(0x0088, dst, src, AWDL_BSSID, b"VALID-FRAME-0");
    let valid1 = build_dot11_frame(0x0088, dst, src, AWDL_BSSID, b"VALID-FRAME-1!!");
    let oversized = vec![0x88u8; MAX_FRAME_PAYLOAD_LEN + 1];

    let meta0 = test_meta(
        10,
        149,
        0,
        433,
        FrameFlags::VHT | FrameFlags::SHORT_GI,
        &valid0,
    );
    let meta1 = test_meta(
        11,
        149,
        0,
        433,
        FrameFlags::VHT | FrameFlags::SHORT_GI,
        &valid1,
    );
    let meta_bad = test_meta(12, 149, 0, 433, FrameFlags::VHT, &valid0);

    let mock88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let mut drv88 = Rtl8812buDriver::new(mock88.clone());
    let fw88 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x66; 4096]).unwrap();
    drv88.init_and_load_firmware(&fw88).unwrap();
    mock88.take_bulk_out_transfers();

    let adapter = UsbRadioAdapter::new(drv88);
    adapter.start().unwrap();

    let res = adapter.send_frames_batch(&[
        (meta0, valid0.as_slice()),
        (meta1, valid1.as_slice()),
        (meta_bad, oversized.as_slice()),
    ]);
    // Must flush [valid0, valid1] first and report exact failing index 2 (NOT 0!).
    assert!(matches!(res, Err((2, RadioError::Backend(_)))));

    let urbs = mock88.take_bulk_out_transfers();
    assert_eq!(urbs.len(), 1);
    let d0 = Rtw88TxDesc::decode(&urbs[0].data[..RTW88_TX_DESC_SIZE]).unwrap();
    assert_eq!(d0.dma_txagg_num, 2);
    assert_eq!(d0.pkt_size as usize, valid0.len());
    let p0_end = RTW88_TX_DESC_SIZE + valid0.len();
    assert_eq!(&urbs[0].data[RTW88_TX_DESC_SIZE..p0_end], valid0.as_slice());
    let off1 = (p0_end + 7) & !7;
    let d1 = Rtw88TxDesc::decode(&urbs[0].data[off1..off1 + RTW88_TX_DESC_SIZE]).unwrap();
    assert_eq!(d1.pkt_size as usize, valid1.len());
    assert_eq!(
        &urbs[0].data[off1 + RTW88_TX_DESC_SIZE..off1 + RTW88_TX_DESC_SIZE + valid1.len()],
        valid1.as_slice()
    );

    let st = adapter.snapshot_stats();
    assert_eq!(st.tx_frames, 2);
    assert_eq!(st.tx_bytes, (valid0.len() + valid1.len()) as u64);
    assert_eq!(st.tx_drops, 1);

    // Oversized frame at index 0 sends zero URBs and returns `Err((0, _))`.
    assert!(matches!(
        adapter.send_frames_batch(&[(meta_bad, oversized.as_slice())]),
        Err((0, RadioError::Backend(_)))
    ));
    assert!(mock88.take_bulk_out_transfers().is_empty());
}

#[test]
fn firmware_download_rejects_short_bulk_out_writes() {
    struct ShortBulkOutWrapper(MockUsbTransport);

    impl UsbTransport for ShortBulkOutWrapper {
        fn vendor_read(
            &self,
            req: u8,
            val: u16,
            idx: u16,
            buf: &mut [u8],
        ) -> justdrop_radio_usb::Result<usize> {
            self.0.vendor_read(req, val, idx, buf)
        }
        fn vendor_write(
            &self,
            req: u8,
            val: u16,
            idx: u16,
            data: &[u8],
        ) -> justdrop_radio_usb::Result<usize> {
            self.0.vendor_write(req, val, idx, data)
        }
        fn bulk_in(&self, pipe_id: u8, buf: &mut [u8]) -> justdrop_radio_usb::Result<usize> {
            self.0.bulk_in(pipe_id, buf)
        }
        fn bulk_out(&self, pipe_id: u8, data: &[u8]) -> justdrop_radio_usb::Result<usize> {
            let n = self.0.bulk_out(pipe_id, data)?;
            Ok(n.saturating_sub(1))
        }
        fn reset_pipe(&self, pipe_id: u8) -> justdrop_radio_usb::Result<()> {
            self.0.reset_pipe(pipe_id)
        }
        fn endpoints(&self) -> UsbEndpointInfo {
            self.0.endpoints()
        }
        fn device_info(&self) -> &UsbDeviceInfo {
            self.0.device_info()
        }
    }

    let fw88 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x11; 4096]).unwrap();
    let mut drv88 = Rtl8812buDriver::new(ShortBulkOutWrapper(MockUsbTransport::new_for_chipset(
        UsbChipset::Rtl8812bu,
    )));
    assert!(matches!(
        drv88.init_and_load_firmware(&fw88),
        Err(UsbRadioError::Transport(_))
    ));

    let fw89 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0x22; 4096]).unwrap();
    let mut drv89 = Rtl8912auDriver::new(ShortBulkOutWrapper(MockUsbTransport::new_for_chipset(
        UsbChipset::Rtl8912au,
    )))
    .with_experimental(true);
    assert!(matches!(
        drv89.init_and_load_firmware(&fw89),
        Err(UsbRadioError::Transport(_))
    ));
}

#[test]
fn id01_usb_firmware_hashes_match_upstream_and_missing_error_lists_dirs() {
    // Verified upstream linux-firmware SHA-256 digests (rtw8922a matches justdrop-radio-pcie).
    assert_eq!(
        RTW88_8822B_FW_SHA256,
        "a72da690597bfa99d8eb6fc2ab090d18d8ad92ac2befd35db1c9e3662d8d8418"
    );
    assert_eq!(
        RTW89_8922A_FW_SHA256,
        "d11927f593c82879bd0437435475d7915a60932374747984b3dc906a23009dea"
    );
    let spec88 = FirmwareSpec::default_for_chipset(UsbChipset::Rtl8812bu).unwrap();
    assert_eq!(spec88.allowed_sha256, vec![RTW88_8822B_FW_SHA256]);
    let spec89 = FirmwareSpec::default_for_chipset(UsbChipset::Rtl8912au).unwrap();
    assert_eq!(spec89.allowed_sha256, vec![RTW89_8922A_FW_SHA256]);

    let d1 = TempDir::new().unwrap();
    let d2 = TempDir::new().unwrap();
    let store = FirmwareStore::new(vec![d1.path().to_path_buf(), d2.path().to_path_buf()]);
    let err = store.load_verified(UsbChipset::Rtl8812bu).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains(RTW88_8822B_FW_PATH), "msg={msg}");
    assert!(msg.contains(&d1.path().display().to_string()), "msg={msg}");
    assert!(msg.contains(&d2.path().display().to_string()), "msg={msg}");
    assert!(msg.contains("verify-firmware.ps1"), "msg={msg}");
}

#[test]
fn id05_tier1_usb_catalog_includes_all_diag_recommended_rtl8912au_ids() {
    for (vid, pid) in [
        (0x0BDA, 0x8912),
        (0x2357, 0x0146), // TP-Link BE6500UA
        (0x2357, 0x0141), // TP-Link Archer TXE (RTL8912AU OEM)
        (0x35BC, 0x0108), // OEM RTL8912AU
    ] {
        let entry = lookup_usb_device(vid, pid)
            .unwrap_or_else(|| panic!("expected {vid:04X}:{pid:04X} in TIER1_USB_CATALOG"));
        assert_eq!(entry.chipset, UsbChipset::Rtl8912au);
    }
}

#[test]
fn id06_non_winusb_driver_error_guidance_for_usbstor_and_vendor_drivers() {
    let cdrom =
        UsbDeviceInfo::from_vid_pid(0x0BDA, 0x1A2B, r"\\?\usb#vid_0bda&pid_1a2b#0").unwrap();
    let err = format_non_winusb_driver_error(&cdrom, Some("USBSTOR"), "not winusb");
    assert!(matches!(err, UsbRadioError::ModeswitchFailed { .. }));
    let msg = err.to_string();
    assert!(
        msg.contains("USBSTOR") && msg.contains("CD-ROM"),
        "msg={msg}"
    );

    let wifi = UsbDeviceInfo::from_vid_pid(0x2357, 0x012E, r"\\?\usb#vid_2357&pid_012e#0").unwrap();
    let err = format_non_winusb_driver_error(&wifi, Some("rtwlanu"), "WinUsb_Initialize failed");
    assert!(matches!(err, UsbRadioError::Transport(_)));
    let msg = err.to_string();
    assert!(
        msg.contains("rtwlanu") && msg.contains("winusb.sys"),
        "msg={msg}"
    );
}

#[test]
fn id07_async_rx_pump_is_non_blocking_and_propagates_unplug() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    let unplug = Arc::new(AtomicBool::new(false));
    let send_pkt = Arc::new(AtomicBool::new(false));
    let abort_calls = Arc::new(AtomicUsize::new(0));

    let u = Arc::clone(&unplug);
    let s = Arc::clone(&send_pkt);
    let a = Arc::clone(&abort_calls);

    let pump = AsyncRxPump::spawn(
        4096,
        move |buf| {
            if u.load(Ordering::Acquire) {
                return Err(UsbRadioError::Disconnected("unplugged".to_string()));
            }
            if s.swap(false, Ordering::AcqRel) {
                let data = b"AWDL-FRAME-PAYLOAD";
                buf[..data.len()].copy_from_slice(data);
                return Ok(data.len());
            }
            // Simulate a slow 250 ms blocking WinUsb_ReadPipe idle wait on the background thread.
            std::thread::sleep(Duration::from_millis(40));
            Ok(0)
        },
        move || {
            a.fetch_add(1, Ordering::Relaxed);
        },
    );

    pump.set_streaming(true);

    // Caller must NEVER block waiting on the background reader thread.
    let start = Instant::now();
    assert_eq!(pump.try_pop(4096).unwrap(), None);
    assert!(
        start.elapsed() < Duration::from_millis(15),
        "try_pop must be non-blocking, took {:?}",
        start.elapsed()
    );

    // Background thread pushes a packet into the bounded queue.
    send_pkt.store(true, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut got = None;
    while Instant::now() < deadline {
        if let Some(pkt) = pump.try_pop(4096).unwrap() {
            got = Some(pkt);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(got.as_deref(), Some(b"AWDL-FRAME-PAYLOAD".as_slice()));

    // Disabling streaming invokes abort hook and clears streaming cleanly without disconnect.
    pump.set_streaming(false);
    assert!(abort_calls.load(Ordering::Relaxed) >= 1);
    assert!(!pump.has_fatal_disconnect());

    // Re-enabling streaming and triggering unplug latches Disconnected cleanly.
    pump.set_streaming(true);
    unplug.store(true, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut saw_disconnect = false;
    while Instant::now() < deadline {
        if matches!(pump.try_pop(4096), Err(UsbRadioError::Disconnected(_))) {
            saw_disconnect = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_disconnect, "expected Disconnected from AsyncRxPump");
}

#[test]
fn id08_rtl8912au_fails_fast_by_default_and_polls_real_wcpu_ready() {
    let mock = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let fw = VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0xAA; 4096]).unwrap();
    let mut drv = Rtl8912auDriver::new(mock.clone());

    // Without experimental flag, init / set_channel / start all fail fast with actionable error.
    for res in [
        drv.init_and_load_firmware(&fw),
        drv.set_channel(149, ChannelBandwidth::Mhz80),
        drv.start(),
    ] {
        let err = res.expect_err("RTL8912AU must fail fast without experimental opt-in");
        assert!(matches!(err, UsbRadioError::InvalidState(_)), "err={err:?}");
        assert!(
            err.to_string().contains(EXPERIMENTAL_RADIO_ENV),
            "err={err}"
        );
    }

    // Even with experimental opt-in, host must NEVER fake WCPU_FW_READY: if hardware never
    // asserts R_AX_WCPU_FW_CTRL ready bits, init_and_load_firmware fails with a timeout error.
    mock.set_auto_fw_ready(false);
    let mut exp_drv = Rtl8912auDriver::new(mock).with_experimental(true);
    let err = exp_drv
        .init_and_load_firmware(&fw)
        .expect_err("must fail when WCPU never sets WCPU_FW_READY");
    assert!(matches!(err, UsbRadioError::Transport(_)), "err={err:?}");
    assert!(err.to_string().contains("WCPU_FW_READY"), "err={err}");
}

#[test]
fn id13_disconnect_win32_codes_cover_all_hot_unplug_errors() {
    for code in [
        2,    // ERROR_FILE_NOT_FOUND
        21,   // ERROR_NOT_READY
        22,   // ERROR_BAD_COMMAND
        31,   // ERROR_GEN_FAILURE
        433,  // ERROR_NO_SUCH_DEVICE
        995,  // ERROR_OPERATION_ABORTED
        1167, // ERROR_DEVICE_NOT_CONNECTED
    ] {
        assert!(
            is_disconnect_win32_code(code),
            "Win32 code {code} must map to Disconnected"
        );
    }
    assert!(!is_disconnect_win32_code(121)); // ERROR_SEM_TIMEOUT is normal idle timeout
    assert!(!is_disconnect_win32_code(5)); // ERROR_ACCESS_DENIED is not hot unplug
}
