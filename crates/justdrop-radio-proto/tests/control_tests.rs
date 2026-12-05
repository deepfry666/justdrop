use justdrop_radio_proto::{
    control_pipe_path, create_default_duplex_rings, decode_control_packet, encode_control_packet,
    read_framed_packet, shm_event_name_for, shm_rx_event_name, shm_rx_name, shm_tx_event_name,
    shm_tx_name, validate_radio_id, write_framed_packet, BackendKind, Band, BlockAckConfig,
    BlockAckDirection, ChannelBandwidth, ControlClient, ControlEvent, ControlPacket,
    ControlRequest, ControlResponse, ControlServer, ErrorCode, FrameFlags, FrameMeta,
    FramedControlStream, InMemoryControlChannel, IpcRadioClient, IpcRadioServer, MockAirConfig,
    MockAirMedium, RadioBackend, RadioCapabilities, RadioError, RadioState, RadioStats,
    RingDirection, CONTROL_FRAME_HEADER_SIZE, DEFAULT_RING_CAPACITY, MAX_CONTROL_MESSAGE_BYTES,
    PROTOCOL_VERSION,
};
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[test]
fn pipe_and_shm_path_helpers_and_validation() {
    assert_eq!(
        control_pipe_path("usb-0").unwrap(),
        r"\\.\pipe\JustDrop.Radio.usb-0.v1"
    );
    let tx_shm = shm_tx_name("usb-0").unwrap();
    let rx_shm = shm_rx_name("usb-0").unwrap();
    assert_eq!(tx_shm, r"Local\JustDrop.Radio.usb-0.Tx.v1");
    assert_eq!(rx_shm, r"Local\JustDrop.Radio.usb-0.Rx.v1");
    assert_eq!(
        shm_tx_event_name("usb-0").unwrap(),
        r"Local\JustDrop.Radio.usb-0.Tx.v1.Event"
    );
    assert_eq!(
        shm_rx_event_name("usb-0").unwrap(),
        r"Local\JustDrop.Radio.usb-0.Rx.v1.Event"
    );
    // Verify agreement between control path helpers and ShmRegion default event naming.
    assert_eq!(
        shm_tx_event_name("usb-0").unwrap(),
        shm_event_name_for(&tx_shm)
    );
    assert_eq!(
        shm_rx_event_name("usb-0").unwrap(),
        shm_event_name_for(&rx_shm)
    );

    // Reject path traversal, separators, empty, oversized, and non-ASCII IDs.
    assert!(validate_radio_id("").is_err());
    assert!(validate_radio_id("../evil").is_err());
    assert!(validate_radio_id(r"a\b").is_err());
    assert!(validate_radio_id("a/b").is_err());
    assert!(validate_radio_id("radio..1").is_err());
    assert!(validate_radio_id("radio\0id").is_err());
    assert!(validate_radio_id("radio 1").is_err());
    assert!(validate_radio_id(&"a".repeat(65)).is_err());
    assert!(validate_radio_id(&"a".repeat(64)).is_ok());
}

#[test]
fn control_framing_roundtrip_all_variants() {
    let sample_caps = RadioCapabilities {
        chip_name: "RTL8912AU".to_string(),
        backend_kind: BackendKind::Usb,
        driver_version: "0.1.0".to_string(),
        supported_bands: vec![Band::Band2_4Ghz, Band::Band5Ghz],
        supported_channels: vec![6, 44, 149],
        supported_bandwidths: vec![
            ChannelBandwidth::Mhz20,
            ChannelBandwidth::Mhz40,
            ChannelBandwidth::Mhz80,
        ],
        supports_ht: true,
        supports_vht: true,
        supports_he: true,
        max_ampdu_len: 65_535,
        max_frame_size: 16_384,
        tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
        rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
        mac_address: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
    };

    let sample_stats = RadioStats {
        tx_frames: 1000,
        rx_frames: 950,
        tx_bytes: 1_234_567,
        rx_bytes: 1_111_222,
        tx_drops: 2,
        rx_drops: 1,
        tx_ring_overruns: 0,
        rx_ring_overruns: 1,
        channel_switches: 42,
        uptime_ms: 98_765,
    };

    let packets = vec![
        ControlPacket::request(1, ControlRequest::ProbeCapabilities),
        ControlPacket::request(
            2,
            ControlRequest::SetChannel {
                channel: 149,
                bandwidth: ChannelBandwidth::Mhz80,
            },
        ),
        ControlPacket::request(
            3,
            ControlRequest::SetMacAddress([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]),
        ),
        ControlPacket::request(
            4,
            ControlRequest::ConfigureBlockAck(BlockAckConfig {
                peer_mac: [0x02, 0x01, 0x02, 0x03, 0x04, 0x05],
                tid: 0,
                window_size: 64,
                start_seq: 12,
                direction: BlockAckDirection::Tx,
                enabled: true,
            }),
        ),
        ControlPacket::request(5, ControlRequest::StartRadio),
        ControlPacket::request(6, ControlRequest::StopRadio),
        ControlPacket::request(7, ControlRequest::GetStats),
        ControlPacket::request(
            8,
            ControlRequest::Heartbeat {
                seq: 99,
                timestamp_us: 123_456_789,
            },
        ),
        ControlPacket::response(1, ControlResponse::Capabilities(sample_caps)),
        ControlPacket::response(2, ControlResponse::Ack),
        ControlPacket::response(7, ControlResponse::Stats(sample_stats)),
        ControlPacket::response(
            8,
            ControlResponse::HeartbeatAck {
                seq: 99,
                server_timestamp_us: 123_456_999,
            },
        ),
        ControlPacket::response(
            9,
            ControlResponse::Error {
                code: ErrorCode::InvalidChannel,
                message: "channel 999 not supported".to_string(),
            },
        ),
        ControlPacket::event(ControlEvent::StateChanged {
            state: RadioState::Running,
            reason: Some("started".to_string()),
        }),
        ControlPacket::event(ControlEvent::ChannelChanged {
            channel: 44,
            bandwidth: ChannelBandwidth::Mhz80,
        }),
        ControlPacket::event(ControlEvent::DeviceDisconnected {
            reason: "USB unplugged".to_string(),
        }),
        ControlPacket::event(ControlEvent::RingOverrun {
            direction: RingDirection::Rx,
            dropped: 5,
        }),
    ];

    // Slice codec roundtrip
    for pkt in &packets {
        let encoded = encode_control_packet(pkt).unwrap();
        let decoded = decode_control_packet(&encoded).unwrap();
        assert_eq!(&decoded, pkt);
        assert_eq!(decoded.version, PROTOCOL_VERSION);
    }

    // Stream framing roundtrip via FramedControlStream
    let mut wire = Vec::new();
    {
        let mut framed = FramedControlStream::new(&mut wire);
        for pkt in &packets {
            framed.send_packet(pkt).unwrap();
        }
    }

    let mut cursor = Cursor::new(wire);
    let mut reader = FramedControlStream::new(&mut cursor);
    for expected in &packets {
        let got = reader.recv_packet().unwrap();
        assert_eq!(&got, expected);
    }
    assert!(matches!(
        reader.recv_packet(),
        Err(RadioError::Disconnected)
    ));
}

#[test]
fn control_framing_rejects_corrupt_and_incompatible_frames() {
    let pkt = ControlPacket::request(1, ControlRequest::StartRadio);
    let valid = encode_control_packet(&pkt).unwrap();

    // Bad magic
    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        decode_control_packet(&bad_magic),
        Err(RadioError::InvalidMagic { .. })
    ));

    // Bit flip in payload -> CRC mismatch
    let mut bad_crc = valid.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x01;
    assert!(matches!(
        decode_control_packet(&bad_crc),
        Err(RadioError::CrcMismatch { .. })
    ));

    // Version mismatch (properly CRC'd v2 packet)
    let mut v2_pkt = pkt.clone();
    v2_pkt.version = PROTOCOL_VERSION + 1;
    let v2_wire = encode_control_packet(&v2_pkt).unwrap();
    assert!(matches!(
        decode_control_packet(&v2_wire),
        Err(RadioError::ProtocolVersionMismatch {
            expected: 1,
            actual: 2
        })
    ));

    // Oversized length field in header
    let mut huge = valid.clone();
    let too_big = (MAX_CONTROL_MESSAGE_BYTES as u32) + 1;
    huge[8..12].copy_from_slice(&too_big.to_le_bytes());
    let mut cursor = Cursor::new(huge);
    assert!(matches!(
        read_framed_packet(&mut cursor),
        Err(RadioError::FrameTooLarge { .. })
    ));

    // Truncated header
    assert!(matches!(
        decode_control_packet(&valid[..CONTROL_FRAME_HEADER_SIZE - 1]),
        Err(RadioError::InvalidHeader(_))
    ));

    // Stream write/read helper check
    let mut buf = Vec::new();
    write_framed_packet(&mut buf, &pkt).unwrap();
    let mut rd = Cursor::new(buf);
    assert_eq!(read_framed_packet(&mut rd).unwrap(), pkt);
}

#[test]
fn in_memory_control_channel_handles_interleaved_events() {
    let (client, server) = InMemoryControlChannel::pair();

    let server_thread = thread::spawn(move || {
        // Send an unsolicited event before answering the first RPC.
        server
            .send_event(ControlEvent::StateChanged {
                state: RadioState::Stopped,
                reason: None,
            })
            .unwrap();

        let (id, req) = server.recv_request().unwrap();
        assert_eq!(req, ControlRequest::StartRadio);

        // Send another unsolicited event right before the response.
        server
            .send_event(ControlEvent::StateChanged {
                state: RadioState::Running,
                reason: Some("active".to_string()),
            })
            .unwrap();
        server.send_response(id, ControlResponse::Ack).unwrap();

        let (id2, req2) = server.recv_request().unwrap();
        assert!(matches!(req2, ControlRequest::Heartbeat { seq: 7, .. }));
        server
            .send_response(
                id2,
                ControlResponse::HeartbeatAck {
                    seq: 7,
                    server_timestamp_us: 42_000,
                },
            )
            .unwrap();
    });

    client.start_radio().unwrap();
    let (seq, ts) = client.heartbeat(7, 10_000).unwrap();
    assert_eq!(seq, 7);
    assert_eq!(ts, 42_000);

    // Both interleaved events should have been buffered in order.
    assert_eq!(
        client.try_recv_event().unwrap(),
        Some(ControlEvent::StateChanged {
            state: RadioState::Stopped,
            reason: None,
        })
    );
    assert_eq!(
        client.try_recv_event().unwrap(),
        Some(ControlEvent::StateChanged {
            state: RadioState::Running,
            reason: Some("active".to_string()),
        })
    );
    assert_eq!(client.try_recv_event().unwrap(), None);

    server_thread.join().unwrap();
}

#[test]
fn ipc_radio_client_and_server_end_to_end_with_4mib_rings() {
    let (mock_a, mock_b) = MockAirMedium::pair_with_config(MockAirConfig::compact()).unwrap();
    mock_b.start().unwrap();

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);

    let bg = thread::spawn(move || {
        let mut server = IpcRadioServer::new(ctrl_server, radio_rings, mock_a);
        while !stop_bg.load(Ordering::Acquire) {
            match server.poll_control(Duration::from_millis(2)) {
                Ok(_) => {}
                Err(RadioError::Disconnected) => break,
                Err(e) => panic!("control error: {e}"),
            }
            server.pump_data(64).unwrap();
        }
    });

    let client = IpcRadioClient::connect(ctrl_client, svc_rings).unwrap();
    let caps = client.capabilities().unwrap();
    assert_eq!(caps.backend_kind, BackendKind::Mock);

    client.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    mock_b.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    client.start().unwrap();

    let (hb_seq, _ts) = client.heartbeat(1, 100).unwrap();
    assert_eq!(hb_seq, 1);

    // Send frame through IPC TX 4 MiB ring -> IpcRadioServer -> MockAirMedium -> mock_b
    let payload = b"AWDL-IPC-LOOPBACK-PAYLOAD".to_vec();
    let mut meta = FrameMeta::new(44, ChannelBandwidth::Mhz80);
    meta.flags = FrameFlags::AWDL_ACTION | FrameFlags::VHT;
    client.send_frame(&meta, &payload).unwrap();

    let received_b = mock_b
        .recv_frame_timeout(Duration::from_millis(500))
        .unwrap()
        .expect("mock_b should receive frame sent via IpcRadioClient");
    assert_eq!(received_b.payload, payload);
    assert_eq!(received_b.meta.channel, 44);
    assert!(received_b.meta.flags.contains(FrameFlags::AWDL_ACTION));

    // Reply from mock_b -> MockAirMedium -> IpcRadioServer -> IPC RX 4 MiB ring -> client
    let reply = b"AWDL-IPC-REPLY".to_vec();
    mock_b.send_frame(&meta, &reply).unwrap();

    let received_a = client
        .recv_frame_timeout(Duration::from_millis(500))
        .unwrap()
        .expect("IpcRadioClient should receive reply via RX SPSC ring");
    assert_eq!(received_a.payload, reply);

    let stats = client.stats().unwrap();
    assert_eq!(stats.tx_frames, 1);
    assert_eq!(stats.rx_frames, 1);

    client.stop().unwrap();
    stop_flag.store(true, Ordering::Release);
    drop(client);
    bg.join().unwrap();
}
