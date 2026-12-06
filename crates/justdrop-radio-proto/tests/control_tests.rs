use justdrop_radio_proto::{
    control_pipe_path, create_default_duplex_rings, decode_control_packet, encode_control_packet,
    encoded_record_len, read_framed_packet, shm_event_name_for, shm_rx_event_name, shm_rx_name,
    shm_tx_event_name, shm_tx_name, validate_radio_id, write_framed_packet, BackendKind, Band,
    BlockAckConfig, BlockAckDirection, ChannelBandwidth, ControlClient, ControlEvent,
    ControlPacket, ControlRequest, ControlResponse, ControlServer, ErrorCode, FrameFlags,
    FrameMeta, FramedControlStream, InMemoryControlChannel, IpcRadioClient, IpcRadioServer,
    MockAirConfig, MockAirMedium, RadioBackend, RadioCapabilities, RadioError, RadioFrame,
    RadioState, RadioStats, RingDirection, CONTROL_FRAME_HEADER_SIZE, DEFAULT_MAX_TX_QUEUED_BYTES,
    DEFAULT_RING_CAPACITY, MAX_CONTROL_MESSAGE_BYTES, PROTOCOL_VERSION, TX_RX_INTERLEAVE_STRIDE,
};
use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IoEvent {
    Tx(u32),
    Rx(u32),
}

struct BackpressureMockBackendState {
    running: bool,
    channel: u16,
    bandwidth: ChannelBandwidth,
    mac: [u8; 6],
    tx_capacity: usize,
    in_flight_tx: VecDeque<RadioFrame>,
    completed_tx: Vec<RadioFrame>,
    completed_action_tx: Vec<RadioFrame>,
    rx_queue: VecDeque<RadioFrame>,
    events: Vec<IoEvent>,
    auto_ack_every: Option<usize>,
    tx_submitted_total: usize,
}

#[derive(Clone)]
struct BackpressureMockBackend {
    state: Arc<Mutex<BackpressureMockBackendState>>,
}

impl BackpressureMockBackend {
    fn new(tx_capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(BackpressureMockBackendState {
                running: false,
                channel: 149,
                bandwidth: ChannelBandwidth::Mhz80,
                mac: [0x02, 0x4A, 0x44, 0x00, 0x00, 0x99],
                tx_capacity,
                in_flight_tx: VecDeque::new(),
                completed_tx: Vec::new(),
                completed_action_tx: Vec::new(),
                rx_queue: VecDeque::new(),
                events: Vec::new(),
                auto_ack_every: None,
                tx_submitted_total: 0,
            })),
        }
    }

    fn set_auto_ack_every(&self, stride: usize) {
        self.state.lock().unwrap().auto_ack_every = Some(stride);
    }

    fn drain_hw_tx(&self, count: usize) -> usize {
        let mut st = self.state.lock().unwrap();
        let mut drained = 0usize;
        while drained < count {
            let Some(frame) = st.in_flight_tx.pop_front() else {
                break;
            };
            st.completed_tx.push(frame);
            drained += 1;
        }
        drained
    }

    fn push_rx(&self, seq: u32) {
        let mut st = self.state.lock().unwrap();
        let meta = FrameMeta::new(st.channel, st.bandwidth);
        st.rx_queue
            .push_back(RadioFrame::new(meta, seq.to_le_bytes().to_vec()));
    }

    fn completed_tx_seqs(&self) -> Vec<u32> {
        let st = self.state.lock().unwrap();
        st.completed_tx
            .iter()
            .chain(st.in_flight_tx.iter())
            .map(|f| u32::from_le_bytes(f.payload[0..4].try_into().unwrap()))
            .collect()
    }

    fn completed_action_seqs(&self) -> Vec<u32> {
        let st = self.state.lock().unwrap();
        st.completed_action_tx
            .iter()
            .map(|f| u32::from_le_bytes(f.payload[0..4].try_into().unwrap()))
            .collect()
    }

    fn events(&self) -> Vec<IoEvent> {
        self.state.lock().unwrap().events.clone()
    }
}

impl RadioBackend for BackpressureMockBackend {
    fn capabilities(&self) -> justdrop_radio_proto::Result<RadioCapabilities> {
        let st = self.state.lock().unwrap();
        Ok(RadioCapabilities {
            chip_name: "BackpressureMock".to_string(),
            backend_kind: BackendKind::Mock,
            driver_version: "0.1.0".to_string(),
            supported_bands: vec![Band::Band5Ghz],
            supported_channels: vec![149],
            supported_bandwidths: vec![ChannelBandwidth::Mhz80],
            supports_ht: true,
            supports_vht: true,
            supports_he: false,
            max_ampdu_len: 65_535,
            max_frame_size: 4096,
            tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
            mac_address: st.mac,
        })
    }

    fn start(&self) -> justdrop_radio_proto::Result<()> {
        self.state.lock().unwrap().running = true;
        Ok(())
    }

    fn stop(&self) -> justdrop_radio_proto::Result<()> {
        self.state.lock().unwrap().running = false;
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.state.lock().unwrap().running
    }

    fn set_channel(
        &self,
        channel: u16,
        bandwidth: ChannelBandwidth,
    ) -> justdrop_radio_proto::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.channel = channel;
        st.bandwidth = bandwidth;
        Ok(())
    }

    fn current_channel(&self) -> (u16, ChannelBandwidth) {
        let st = self.state.lock().unwrap();
        (st.channel, st.bandwidth)
    }

    fn set_mac_address(&self, mac: [u8; 6]) -> justdrop_radio_proto::Result<()> {
        self.state.lock().unwrap().mac = mac;
        Ok(())
    }

    fn mac_address(&self) -> [u8; 6] {
        self.state.lock().unwrap().mac
    }

    fn configure_block_ack(&self, _config: BlockAckConfig) -> justdrop_radio_proto::Result<()> {
        Ok(())
    }

    fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> justdrop_radio_proto::Result<()> {
        let mut st = self.state.lock().unwrap();
        if !st.running {
            return Err(RadioError::NotRunning);
        }
        let seq = if payload.len() >= 4 {
            u32::from_le_bytes(payload[0..4].try_into().unwrap())
        } else {
            0
        };
        // Simulate hardware CH8 management ring being independent of the ACH0 BE data ring.
        if meta.flags.contains(FrameFlags::AWDL_ACTION) {
            st.completed_action_tx
                .push(RadioFrame::new(*meta, payload.to_vec()));
            st.events.push(IoEvent::Tx(seq));
            return Ok(());
        }
        if st.in_flight_tx.len() >= st.tx_capacity {
            return Err(RadioError::RingFull);
        }
        st.in_flight_tx
            .push_back(RadioFrame::new(*meta, payload.to_vec()));
        st.events.push(IoEvent::Tx(seq));
        st.tx_submitted_total += 1;
        if let Some(stride) = st.auto_ack_every {
            if st.tx_submitted_total % stride == 0 {
                let ack_seq = (st.tx_submitted_total / stride) as u32;
                let rx_meta = FrameMeta::new(st.channel, st.bandwidth);
                st.rx_queue
                    .push_back(RadioFrame::new(rx_meta, ack_seq.to_le_bytes().to_vec()));
            }
        }
        Ok(())
    }

    fn try_recv_frame(&self) -> justdrop_radio_proto::Result<Option<RadioFrame>> {
        let mut st = self.state.lock().unwrap();
        let frame = st.rx_queue.pop_front();
        if let Some(ref f) = frame {
            let seq = if f.payload.len() >= 4 {
                u32::from_le_bytes(f.payload[0..4].try_into().unwrap())
            } else {
                0
            };
            st.events.push(IoEvent::Rx(seq));
        }
        Ok(frame)
    }

    fn recv_frame_timeout(
        &self,
        _timeout: Duration,
    ) -> justdrop_radio_proto::Result<Option<RadioFrame>> {
        self.try_recv_frame()
    }

    fn stats(&self) -> justdrop_radio_proto::Result<RadioStats> {
        let st = self.state.lock().unwrap();
        Ok(RadioStats {
            tx_frames: (st.completed_tx.len() + st.in_flight_tx.len()) as u64,
            ..RadioStats::default()
        })
    }
}

#[test]
fn ipc_radio_server_preserves_fifo_with_zero_drops_on_backend_ring_full() {
    const TOTAL_FRAMES: u32 = 200;
    const HW_RING_DEPTH: usize = 8;

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = BackpressureMockBackend::new(HW_RING_DEPTH);
    let mut server = IpcRadioServer::new(ctrl_server, radio_rings, backend.clone());

    let client = IpcRadioClient::from_parts(
        ctrl_client,
        svc_rings.tx,
        svc_rings.rx,
        [0x02, 0x4A, 0x44, 0x00, 0x00, 0x99],
    );
    // Start directly via control channel.
    let start_thread = thread::spawn(move || {
        client.start().unwrap();
        client
    });
    assert!(server.poll_control(Duration::from_secs(1)).unwrap());
    let client = start_thread.join().unwrap();

    let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    let mut next_to_send = 0u32;
    let mut saw_client_ring_full = false;
    let mut saw_server_pending_tx = false;

    // Drive 200 frames through the full IPC client -> SHM ring -> IpcRadioServer -> bounded backend
    // pipeline, releasing only 5 hardware TX slots per cycle to exercise both server `pending_tx`
    // and client soft high-water backpressure simultaneously.
    for _tick in 0..500 {
        while next_to_send < TOTAL_FRAMES {
            let mut payload = vec![0u8; 1540];
            payload[0..4].copy_from_slice(&next_to_send.to_le_bytes());
            payload[4] = (next_to_send & 0xFF) as u8;
            match client.send_frame(&meta, &payload) {
                Ok(()) => next_to_send += 1,
                Err(RadioError::RingFull) => {
                    saw_client_ring_full = true;
                    break;
                }
                Err(err) => panic!("unexpected send_frame error: {err}"),
            }
        }

        let (_tx, _rx) = server.pump_data(64).unwrap();
        if server.has_pending_tx() {
            saw_server_pending_tx = true;
        }
        backend.drain_hw_tx(5);

        if next_to_send == TOTAL_FRAMES
            && !server.has_pending_tx()
            && client.tx_pending_frames() == 0
        {
            break;
        }
    }

    // Drain any remaining in-flight frames in the mock hardware ring.
    backend.drain_hw_tx(HW_RING_DEPTH);

    assert!(
        saw_server_pending_tx,
        "expected IpcRadioServer pending_tx slot to engage when backend returned RingFull"
    );
    assert!(
        saw_client_ring_full,
        "expected IpcRadioClient high-water mark to propagate RingFull backpressure"
    );

    let delivered = backend.completed_tx_seqs();
    let expected: Vec<u32> = (0..TOTAL_FRAMES).collect();
    assert_eq!(
        delivered, expected,
        "all 200 frames must arrive in strict FIFO order with zero drops"
    );
}

#[test]
fn ipc_radio_client_high_water_mark_returns_ring_full_and_resumes_after_pump() {
    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = BackpressureMockBackend::new(1024);
    let mut server = IpcRadioServer::new(ctrl_server, radio_rings, backend.clone());

    let client = IpcRadioClient::from_parts(
        ctrl_client,
        svc_rings.tx,
        svc_rings.rx,
        [0x02, 0x4A, 0x44, 0x00, 0x00, 0x99],
    );
    assert_eq!(client.max_tx_queued_bytes(), DEFAULT_MAX_TX_QUEUED_BYTES);

    let start_thread = thread::spawn(move || {
        client.start().unwrap();
        client
    });
    assert!(server.poll_control(Duration::from_secs(1)).unwrap());
    let client = start_thread.join().unwrap();

    // 1. Verify default 48 KiB high-water mark caps a 4 MiB SHM ring to ~30 full 1540B frames.
    let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    let frame_payload = vec![0xA5u8; 1540];
    let rec_len = encoded_record_len(frame_payload.len());
    let expected_cap_frames = DEFAULT_MAX_TX_QUEUED_BYTES / rec_len;
    assert!((28..=32).contains(&expected_cap_frames));

    for i in 0..expected_cap_frames {
        let mut p = frame_payload.clone();
        p[0..4].copy_from_slice(&(i as u32).to_le_bytes());
        client
            .send_frame(&meta, &p)
            .expect("frame under high-water mark must succeed");
    }
    assert_eq!(client.tx_pending_frames(), expected_cap_frames as u64);
    assert!(client.tx_queued_bytes() <= DEFAULT_MAX_TX_QUEUED_BYTES);

    // Next frame exceeds DEFAULT_MAX_TX_QUEUED_BYTES -> RingFull even though SHM ring is 4 MiB!
    let mut overflow = frame_payload.clone();
    overflow[0..4].copy_from_slice(&(expected_cap_frames as u32).to_le_bytes());
    assert!(matches!(
        client.send_frame(&meta, &overflow),
        Err(RadioError::RingFull)
    ));

    // As soon as the server pumps a batch, client resumes cleanly with no dropped frames.
    let (pumped_tx, _) = server.pump_data(4).unwrap();
    assert_eq!(pumped_tx, 4);
    client
        .send_frame(&meta, &overflow)
        .expect("send_frame must resume immediately after server drains TX ring");

    // Drain remaining frames and verify strict FIFO count.
    let (pumped_rest, _) = server.pump_data(64).unwrap();
    assert_eq!(pumped_tx + pumped_rest, expected_cap_frames + 1);
    assert_eq!(client.tx_pending_frames(), 0);
    assert_eq!(client.tx_queued_bytes(), 0);

    // 2. Verify configurable setter works as well.
    client.set_max_tx_queued_bytes(4 * 1024);
    assert_eq!(client.max_tx_queued_bytes(), 4 * 1024);
    let mut accepted = 0usize;
    for i in 0..10u32 {
        let mut p = vec![0x55u8; 1000];
        p[0..4].copy_from_slice(&i.to_le_bytes());
        match client.send_frame(&meta, &p) {
            Ok(()) => accepted += 1,
            Err(RadioError::RingFull) => break,
            Err(err) => panic!("unexpected error: {err}"),
        }
    }
    assert_eq!(accepted, 3, "3 * 1032B <= 4096B < 4 * 1032B");
    assert_eq!(server.pump_data(64).unwrap().0, 3);
}

#[test]
fn ipc_radio_server_interleaves_rx_acks_during_continuous_tx_burst() {
    const BURST_TX: u32 = 40;

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = BackpressureMockBackend::new(256);
    // Emit one simulated iPhone TCP ACK every 4 TX frames, plus pre-seed an initial ACK.
    backend.set_auto_ack_every(4);
    backend.push_rx(0);
    let mut server = IpcRadioServer::new(ctrl_server, radio_rings, backend.clone());

    let client = IpcRadioClient::from_parts(
        ctrl_client,
        svc_rings.tx,
        svc_rings.rx,
        [0x02, 0x4A, 0x44, 0x00, 0x00, 0x99],
    );
    // Raise high-water mark so all 40 burst frames sit queued in the TX ring before a single pump.
    client.set_max_tx_queued_bytes(256 * 1024);

    let start_thread = thread::spawn(move || {
        client.start().unwrap();
        client
    });
    assert!(server.poll_control(Duration::from_secs(1)).unwrap());
    let client = start_thread.join().unwrap();

    let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    for seq in 0..BURST_TX {
        let mut payload = vec![0x11u8; 512];
        payload[0..4].copy_from_slice(&seq.to_le_bytes());
        client.send_frame(&meta, &payload).unwrap();
    }

    // One single pump_data(64) processes all 40 TX frames AND interleaves RX drains every 8 TX!
    let (tx_done, rx_done) = server.pump_data(64).unwrap();
    assert_eq!(tx_done, BURST_TX as usize);
    assert_eq!(
        rx_done,
        1 + (BURST_TX as usize / 4),
        "all initial + mid-burst RX ACKs must be delivered"
    );

    // Verify RX servicing occurred mid-burst (immediately after the first TX_RX_INTERLEAVE_STRIDE
    // TX frames), NOT starved until after all 40 TX frames completed.
    let events = backend.events();
    let first_rx_pos = events
        .iter()
        .position(|e| matches!(e, IoEvent::Rx(_)))
        .expect("expected RX events during pump_data");
    assert_eq!(
        first_rx_pos, TX_RX_INTERLEAVE_STRIDE,
        "first RX drain must occur after {TX_RX_INTERLEAVE_STRIDE} TX frames, got event log: {events:?}"
    );
    let last_tx_pos = events
        .iter()
        .rposition(|e| matches!(e, IoEvent::Tx(_)))
        .unwrap();
    let rx_before_last_tx = events[..last_tx_pos]
        .iter()
        .filter(|e| matches!(e, IoEvent::Rx(_)))
        .count();
    assert!(
        rx_before_last_tx >= 9,
        "expected interleaved RX frames throughout TX burst, only saw {rx_before_last_tx} before last TX"
    );

    // Confirm client receives every interleaved RX ACK in strict FIFO order.
    let mut received_acks = Vec::new();
    while let Some(frame) = client.try_recv_frame().unwrap() {
        received_acks.push(u32::from_le_bytes(frame.payload[0..4].try_into().unwrap()));
    }
    let expected_acks: Vec<u32> = (0..=(BURST_TX / 4)).collect();
    assert_eq!(received_acks, expected_acks);
}

#[test]
fn ipc_radio_client_allows_awdl_action_frames_when_data_hwm_is_full() {
    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = BackpressureMockBackend::new(1024);
    let mut server = IpcRadioServer::new(ctrl_server, radio_rings, backend.clone());

    let client = IpcRadioClient::from_parts(
        ctrl_client,
        svc_rings.tx,
        svc_rings.rx,
        [0x02, 0x4A, 0x44, 0x00, 0x00, 0x99],
    );
    let start_thread = thread::spawn(move || {
        client.start().unwrap();
        client
    });
    assert!(server.poll_control(Duration::from_secs(1)).unwrap());
    let client = start_thread.join().unwrap();

    // Fill the TX SHM ring to the 48 KiB data HWM.
    let data_meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    let mut data_sent = 0u32;
    loop {
        let mut p = vec![0xAAu8; 1540];
        p[0..4].copy_from_slice(&data_sent.to_le_bytes());
        match client.send_frame(&data_meta, &p) {
            Ok(()) => data_sent += 1,
            Err(RadioError::RingFull) => break,
            Err(err) => panic!("unexpected data send error: {err}"),
        }
    }
    assert!(data_sent >= 28);

    // Additional data frame is still rejected at HWM.
    assert!(matches!(
        client.send_frame(&data_meta, &vec![0xBBu8; 1540]),
        Err(RadioError::RingFull)
    ));

    // Time-critical AWDL Action frame (PSF/MIF) MUST bypass the data HWM and succeed!
    let mut action_meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    action_meta.flags = FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK;
    let mut action_payload = vec![0xD0u8; 220];
    action_payload[0..4].copy_from_slice(&777u32.to_le_bytes());
    client
        .send_frame(&action_meta, &action_payload)
        .expect("AWDL_ACTION frame must bypass data HWM so PSF/MIF sync frames never drop");

    // Pump everything through and confirm both data and action frames arrived intact.
    let (tx_done, _) = server.pump_data(64).unwrap();
    assert_eq!(tx_done, data_sent as usize + 1);
    assert_eq!(backend.completed_action_seqs(), vec![777]);
    assert_eq!(
        backend.completed_tx_seqs(),
        (0..data_sent).collect::<Vec<_>>()
    );
}

#[test]
fn ipc_radio_server_bypasses_blocked_data_to_deliver_awdl_action_preserving_fifo() {
    const BE_CAPACITY: usize = 4;
    const DATA_FRAMES: u32 = 12;

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = BackpressureMockBackend::new(BE_CAPACITY);
    let mut server = IpcRadioServer::new(ctrl_server, radio_rings, backend.clone());

    let client = IpcRadioClient::from_parts(
        ctrl_client,
        svc_rings.tx,
        svc_rings.rx,
        [0x02, 0x4A, 0x44, 0x00, 0x00, 0x99],
    );
    let start_thread = thread::spawn(move || {
        client.start().unwrap();
        client
    });
    assert!(server.poll_control(Duration::from_secs(1)).unwrap());
    let client = start_thread.join().unwrap();

    let data_meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    let mut action_meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    action_meta.flags = FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK;

    // Queue 12 data frames followed by an AWDL Action frame (seq 100) behind them in the SHM ring.
    for seq in 0..DATA_FRAMES {
        let mut p = vec![0x33u8; 1500];
        p[0..4].copy_from_slice(&seq.to_le_bytes());
        client.send_frame(&data_meta, &p).unwrap();
    }
    let mut action1 = vec![0xD0u8; 200];
    action1[0..4].copy_from_slice(&100u32.to_le_bytes());
    client.send_frame(&action_meta, &action1).unwrap();

    // Single pump: BE accepts 4 data frames, hits RingFull on data #4, holds data #4..#11 in
    // strict FIFO, AND delivers action #100 immediately on THIS same pump!
    let (tx_first, _) = server.pump_data(64).unwrap();
    assert_eq!(tx_first, BE_CAPACITY + 1);
    assert!(server.has_pending_tx());
    assert_eq!(
        backend.completed_action_seqs(),
        vec![100],
        "action frame queued behind blocked data must be delivered immediately on the same pump"
    );

    // While BE is still full (backpressure signaled in SHM header), data returns RingFull,
    // while a newly generated AWDL Action frame (#101) is accepted and delivered immediately!
    assert!(matches!(
        client.send_frame(&data_meta, &vec![0x44u8; 1500]),
        Err(RadioError::RingFull)
    ));
    let mut action2 = vec![0xD0u8; 200];
    action2[0..4].copy_from_slice(&101u32.to_le_bytes());
    client
        .send_frame(&action_meta, &action2)
        .expect("action frame must bypass BE backpressure flag");

    let (tx_second, _) = server.pump_data(64).unwrap();
    assert_eq!(tx_second, 1);
    assert_eq!(backend.completed_action_seqs(), vec![100, 101]);

    // Now drain BE slots incrementally and confirm all 12 data frames finish in strict FIFO order.
    for _ in 0..10 {
        backend.drain_hw_tx(4);
        let _ = server.pump_data(64).unwrap();
        if !server.has_pending_tx() {
            break;
        }
    }
    backend.drain_hw_tx(BE_CAPACITY);

    assert!(!server.has_pending_tx());
    assert_eq!(
        backend.completed_tx_seqs(),
        (0..DATA_FRAMES).collect::<Vec<_>>(),
        "data frames must preserve strict FIFO ordering across action bypass"
    );
    // Once pending data drains, backpressure clears and new data frames succeed again.
    let mut after = vec![0x55u8; 1500];
    after[0..4].copy_from_slice(&DATA_FRAMES.to_le_bytes());
    client
        .send_frame(&data_meta, &after)
        .expect("data TX must resume cleanly after backpressure clears");
}
