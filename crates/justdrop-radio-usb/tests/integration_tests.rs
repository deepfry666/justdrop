//! Comprehensive unit & integration tests for `justdrop-radio-usb`.

use justdrop_radio_proto::{
    AWDL_BSSID, BROADCAST_MAC, BackendKind, Band, BlockAckConfig, BlockAckDirection,
    ChannelBandwidth, DEFAULT_RING_CAPACITY, FrameFlags, FrameMeta, InMemoryControlChannel,
    InMemoryControlClient, IpcRadioClient, RadioBackend, RadioError, build_dot11_frame,
    create_default_duplex_rings,
};
use justdrop_radio_usb::{
    CBW_SIGNATURE, CBW_SIZE, CSW_SIGNATURE, CSW_SIZE, DaemonSummary, FirmwareManifest,
    FirmwareSpec, FirmwareStore, MockUsbTransport, REALTEK_FIRMWARE_LICENSE_FILE,
    RTW88_8822B_FW_PATH, RTW88_RX_DESC_SIZE, RTW88_TX_DESC_SIZE, RTW89_8922A_FW_PATH,
    RTW89_RX_DESC_SIZE, RTW89_TX_DESC_SIZE, Rtl8812buDriver, Rtl8912auDriver, Rtw88RxDesc,
    Rtw88TxDesc, Rtw89RxDesc, Rtw89TxDesc, UsbChipset, UsbRadioDaemon, UsbRadioDriver,
    UsbRadioError, VerifiedFirmware, build_realtek_modeswitch_cbw, build_scsi_eject_cbw,
    compute_sha256_hex, lookup_usb_device, modeswitch_device, parse_vid_pid_from_path, rtw88,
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
    assert_eq!(decoded_tx.data_bw, ChannelBandwidth::Mhz80.to_wire_byte());
    assert!(decoded_tx.short_gi);
    assert!(decoded_tx.bmc);

    // Corrupted checksum must be rejected
    let mut bad_desc = encoded_desc;
    bad_desc[0] ^= 0xFF;
    assert!(matches!(
        Rtw88TxDesc::decode(&bad_desc),
        Err(UsbRadioError::Descriptor(_))
    ));

    // RX descriptor roundtrip + aggregated multi-frame decode + FCS stripping + CRC error drop
    let rx_desc = Rtw88RxDesc {
        pkt_len: (payload.len() + 4) as u16,
        crc32_err: false,
        icv_err: false,
        drv_info_size: 1,
        shift: 0,
        phy_status: true,
        is_c2h: false,
        rx_rate: 0x35, // VHT MCS9
        bw: ChannelBandwidth::Mhz80.to_wire_byte(),
        short_gi: true,
        rssi_dbm: -44,
        channel: 149,
        tsfl: 987_654,
    };
    let rx_bytes = rx_desc.encode();
    assert_eq!(rx_bytes.len(), RTW88_RX_DESC_SIZE);
    assert_eq!(Rtw88RxDesc::decode(&rx_bytes).unwrap(), rx_desc);

    let transport = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let driver = Rtl8812buDriver::new(transport);

    let pkt1 = Rtl8812buDriver::<MockUsbTransport>::build_rx_packet(&meta, &payload, true);
    let mut pkt2_meta = meta;
    pkt2_meta.channel = 44;
    pkt2_meta.rssi_dbm = -51;
    let payload2 = build_dot11_frame(
        0x00D0,
        BROADCAST_MAC,
        [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE],
        AWDL_BSSID,
        b"AWDL-MIF-88",
    );
    let pkt2 = Rtl8812buDriver::<MockUsbTransport>::build_rx_packet(&pkt2_meta, &payload2, true);

    // Build an 8-byte aligned aggregated USB Bulk IN buffer with 2 valid frames + 1 CRC-errored frame
    let mut agg = Vec::new();
    agg.extend_from_slice(&pkt1);
    while !agg.len().is_multiple_of(8) {
        agg.push(0);
    }
    let bad_rx_desc = Rtw88RxDesc {
        crc32_err: true,
        pkt_len: 16,
        drv_info_size: 0,
        ..rx_desc
    };
    agg.extend_from_slice(&bad_rx_desc.encode());
    agg.extend_from_slice(&[0xEE; 16]);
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
    assert_eq!(decoded_frames[1].payload, payload2);
    assert_eq!(decoded_frames[1].meta.channel, 44);
    assert_eq!(decoded_frames[1].meta.rssi_dbm, -51);
}

#[test]
fn rtw89_tx_and_rx_descriptor_roundtrip_with_he_rates() {
    let payload = build_dot11_frame(
        0x0008,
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
    assert_eq!(decoded_tx.data_bw, ChannelBandwidth::Mhz80.to_wire_byte());
    assert_eq!(decoded_tx.gi_ltf, 1);

    // Corrupted checksum must be rejected
    let mut bad = encoded_desc;
    bad[4] ^= 0x80;
    assert!(matches!(
        Rtw89TxDesc::decode(&bad),
        Err(UsbRadioError::Descriptor(_))
    ));

    let rx_desc = Rtw89RxDesc {
        rxd_len: (payload.len() + 4) as u16,
        shift: 0,
        drv_info_size: 0,
        rpkttype: 0,
        long_rxd: true,
        crc32_err: false,
        icv_err: false,
        bw: ChannelBandwidth::Mhz80.to_wire_byte(),
        gi_ltf: 1,
        data_rate: 0x189, // HE MCS9
        freerun_cnt: 555_000,
        rssi_dbm: -38,
        channel: 44,
    };
    let rx_raw = rx_desc.encode();
    assert_eq!(rx_raw.len(), RTW89_RX_DESC_SIZE);
    assert_eq!(Rtw89RxDesc::decode(&rx_raw).unwrap(), rx_desc);

    let transport = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let driver = Rtl8912auDriver::new(transport);
    let usb_pkt = Rtl8912auDriver::<MockUsbTransport>::build_rx_packet(&meta, &payload, true);
    let frames = driver.decode_rx_frame(&usb_pkt).unwrap();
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
// 4. Channel, MAC, BlockAck & Firmware Programming via MockUsbTransport
// ---------------------------------------------------------------------------

#[test]
fn rtw88_and_rtw89_register_programming_over_mock_usb() {
    // RTL8812BU
    let mock88 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu);
    let mut drv88 = Rtl8812buDriver::new(mock88);
    let fw88 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8812bu, vec![0x11; 6000]).unwrap();
    drv88.init_and_load_firmware(&fw88).unwrap();

    // Firmware downloaded in 2 chunks (4096 + 1904)
    assert_eq!(drv88.transport().bulk_out_transfers().len(), 2);
    assert_eq!(
        drv88
            .transport()
            .read_register_u32(rtw88::regs::REG_MCUFW_CTRL, 0),
        rtw88::regs::MCUFW_DL_READY
    );

    // AWDL channels 6 (20/40 MHz), 44 & 149 (80 MHz)
    drv88.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    drv88.set_channel(6, ChannelBandwidth::Mhz40).unwrap();
    assert!(matches!(
        drv88.set_channel(6, ChannelBandwidth::Mhz80),
        Err(UsbRadioError::InvalidChannel { .. })
    ));
    drv88.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    drv88.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(
        drv88
            .transport()
            .read_register_u32(rtw88::regs::REG_RF_CH, 0)
            & 0xFF,
        149
    );

    let mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
    drv88.set_mac_address(mac).unwrap();
    assert_eq!(
        drv88
            .transport()
            .read_register_bytes(rtw88::regs::REG_MACID, 0, 6),
        mac
    );
    // Multicast MAC rejected
    assert!(matches!(
        drv88.set_mac_address([0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB]),
        Err(UsbRadioError::InvalidMacAddress)
    ));

    // RTL8912AU
    let mock89 = MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au);
    let mut drv89 = Rtl8912auDriver::new(mock89);
    let fw89 =
        VerifiedFirmware::synthetic_for_mock(UsbChipset::Rtl8912au, vec![0x22; 5000]).unwrap();
    // Wrong chipset firmware rejected
    assert!(drv89.init_and_load_firmware(&fw88).is_err());
    drv89.init_and_load_firmware(&fw89).unwrap();
    assert_eq!(drv89.transport().bulk_out_transfers().len(), 2);
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_WCPU_FW_CTRL, 0),
        rtw89::regs::WCPU_FW_READY
    );

    drv89.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(
        drv89
            .transport()
            .read_register_u32(rtw89::regs::R_AX_CH_INFO, 0)
            & 0xFF,
        149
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
        spawn_usb_daemon(chipset, Rtl8912auDriver::new, fw_fill, true, 32)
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
    let (mock, client, server_thread) =
        spawn_usb_daemon(UsbChipset::Rtl8912au, Rtl8912auDriver::new, 0x33, false, 16);
    client.start().unwrap();

    // Simulate physical USB unplug; daemon must exit its loop cleanly without panicking.
    mock.set_disconnected(true);
    let _summary = server_thread
        .join()
        .expect("daemon exited cleanly on USB unplug");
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
