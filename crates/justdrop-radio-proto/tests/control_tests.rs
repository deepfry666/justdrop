use justdrop_radio_proto::{
    control_pipe_path, create_default_duplex_rings, decode_control_packet, encode_control_packet,
    encoded_record_len, read_framed_packet, shm_event_name_for, shm_rx_event_name, shm_rx_name,
    shm_tx_event_name, shm_tx_name, validate_radio_id, write_framed_packet, BackendKind, Band,
    BlockAckConfig, BlockAckDirection, ChannelBandwidth, ControlClient, ControlEvent,
    ControlPacket, ControlRequest, ControlResponse, ControlServer, ErrorCode, FrameFlags,
    FrameMeta, FramedControlStream, InMemoryControlChannel, InMemoryControlClient,
    InMemoryControlServer, IpcRadioClient, IpcRadioServer, MockAirConfig, MockAirMedium,
    NoopDaemonLog, RadioBackend, RadioCapabilities, RadioDaemon, RadioError, RadioFrame,
    RadioState, RadioStats, Result as ProtoResult, RingDirection, CONTROL_FRAME_HEADER_SIZE,
    DEFAULT_MAX_TX_QUEUED_BYTES, DEFAULT_RING_CAPACITY, MAX_CONTROL_MESSAGE_BYTES,
    PROTOCOL_VERSION, TX_RX_INTERLEAVE_STRIDE,
};
use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const TEST_MAC: [u8; 6] = [0x02, 0x4A, 0x44, 0x00, 0x00, 0x99];

fn data_meta() -> FrameMeta {
    FrameMeta::new(149, ChannelBandwidth::Mhz80)
}

fn action_meta() -> FrameMeta {
    let mut m = data_meta();
    m.flags = FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK;
    m
}

fn seq_payload(seq: u32, len: usize, fill: u8) -> Vec<u8> {
    let mut buf = vec![fill; len.max(4)];
    buf[0..4].copy_from_slice(&seq.to_le_bytes());
    buf
}

fn read_seq(bytes: &[u8]) -> u32 {
    bytes
        .get(0..4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
}

fn sample_caps(chip: &str, kind: BackendKind, mac: [u8; 6]) -> RadioCapabilities {
    RadioCapabilities {
        chip_name: chip.into(),
        backend_kind: kind,
        driver_version: "0.1.0".into(),
        supported_bands: vec![Band::Band2_4Ghz, Band::Band5Ghz],
        supported_channels: vec![6, 44, 149],
        supported_bandwidths: vec![
            ChannelBandwidth::Mhz20,
            ChannelBandwidth::Mhz40,
            ChannelBandwidth::Mhz80,
        ],
        supports_ht: true,
        supports_vht: true,
        supports_he: kind == BackendKind::Usb,
        max_ampdu_len: 65_535,
        max_frame_size: 16_384,
        tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
        rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
        mac_address: mac,
    }
}

fn send_seq(
    client: &IpcRadioClient<InMemoryControlClient>,
    meta: &FrameMeta,
    seq: u32,
    len: usize,
    fill: u8,
) -> ProtoResult<()> {
    client.send_frame(meta, &seq_payload(seq, len, fill))
}

fn spawn_ipc_pair(
    tx_capacity: usize,
) -> (
    IpcRadioClient<InMemoryControlClient>,
    IpcRadioServer<InMemoryControlServer, BackpressureMockBackend>,
    BackpressureMockBackend,
) {
    let (cc, cs) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = BackpressureMockBackend::new(tx_capacity);
    let server = IpcRadioServer::new(cs, radio_rings, backend.clone());
    let client = IpcRadioClient::from_parts(cc, svc_rings.tx, svc_rings.rx, TEST_MAC);
    let h = thread::spawn(move || {
        client.start().unwrap();
        client
    });
    assert!(server.poll_control(Duration::from_secs(1)).unwrap());
    (h.join().unwrap(), server, backend)
}

#[test]
fn pipe_and_shm_path_helpers_and_validation() {
    assert_eq!(
        control_pipe_path("usb-0").unwrap(),
        r"\\.\pipe\JustDrop.Radio.usb-0.v1"
    );
    let (tx, rx) = (shm_tx_name("usb-0").unwrap(), shm_rx_name("usb-0").unwrap());
    let (tx_ev, rx_ev) = (
        shm_tx_event_name("usb-0").unwrap(),
        shm_rx_event_name("usb-0").unwrap(),
    );
    assert_eq!(tx, r"Local\JustDrop.Radio.usb-0.Tx.v1");
    assert_eq!(rx, r"Local\JustDrop.Radio.usb-0.Rx.v1");
    assert_eq!(tx_ev, r"Local\JustDrop.Radio.usb-0.Tx.v1.Event");
    assert_eq!(rx_ev, r"Local\JustDrop.Radio.usb-0.Rx.v1.Event");
    assert_eq!(tx_ev, shm_event_name_for(&tx));
    assert_eq!(rx_ev, shm_event_name_for(&rx));

    for bad in [
        "",
        "../evil",
        r"a\b",
        "a/b",
        "radio..1",
        "radio\0id",
        "radio 1",
    ] {
        assert!(validate_radio_id(bad).is_err(), "expected err for {bad:?}");
    }
    assert!(validate_radio_id(&"a".repeat(65)).is_err());
    assert!(validate_radio_id(&"a".repeat(64)).is_ok());
}

#[test]
fn control_framing_roundtrip_all_variants() {
    use ChannelBandwidth::Mhz80;
    use ControlEvent as Ev;
    use ControlPacket as Pkt;
    use ControlRequest as Req;
    use ControlResponse as Resp;

    let caps = sample_caps(
        "RTL8912AU",
        BackendKind::Usb,
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
    );
    let stats = RadioStats {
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
    let ba = BlockAckConfig {
        peer_mac: [2, 1, 2, 3, 4, 5],
        tid: 0,
        window_size: 64,
        start_seq: 12,
        direction: BlockAckDirection::Tx,
        enabled: true,
    };
    let packets = vec![
        Pkt::request(1, Req::ProbeCapabilities),
        Pkt::request(
            2,
            Req::SetChannel {
                channel: 149,
                bandwidth: Mhz80,
            },
        ),
        Pkt::request(3, Req::SetMacAddress([2, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE])),
        Pkt::request(4, Req::ConfigureBlockAck(ba)),
        Pkt::request(5, Req::StartRadio),
        Pkt::request(6, Req::StopRadio),
        Pkt::request(7, Req::GetStats),
        Pkt::request(
            8,
            Req::Heartbeat {
                seq: 99,
                timestamp_us: 123_456_789,
            },
        ),
        Pkt::response(1, Resp::Capabilities(caps)),
        Pkt::response(2, Resp::Ack),
        Pkt::response(7, Resp::Stats(stats)),
        Pkt::response(
            8,
            Resp::HeartbeatAck {
                seq: 99,
                server_timestamp_us: 123_456_999,
            },
        ),
        Pkt::response(
            9,
            Resp::Error {
                code: ErrorCode::InvalidChannel,
                message: "bad ch".into(),
            },
        ),
        Pkt::event(Ev::StateChanged {
            state: RadioState::Running,
            reason: Some("started".into()),
        }),
        Pkt::event(Ev::ChannelChanged {
            channel: 44,
            bandwidth: Mhz80,
        }),
        Pkt::event(Ev::DeviceDisconnected {
            reason: "USB unplugged".into(),
        }),
        Pkt::event(Ev::RingOverrun {
            direction: RingDirection::Rx,
            dropped: 5,
        }),
    ];

    for pkt in &packets {
        let dec = decode_control_packet(&encode_control_packet(pkt).unwrap()).unwrap();
        assert_eq!((&dec, dec.version), (pkt, PROTOCOL_VERSION));
    }

    let mut wire = Vec::new();
    let mut framed = FramedControlStream::new(&mut wire);
    for pkt in &packets {
        framed.send_packet(pkt).unwrap();
    }
    let mut reader = FramedControlStream::new(Cursor::new(wire));
    for expected in &packets {
        assert_eq!(&reader.recv_packet().unwrap(), expected);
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

    let (mut bad_magic, mut bad_crc, mut huge) = (valid.clone(), valid.clone(), valid.clone());
    bad_magic[0] ^= 0xFF;
    *bad_crc.last_mut().unwrap() ^= 0x01;
    huge[8..12].copy_from_slice(&((MAX_CONTROL_MESSAGE_BYTES as u32) + 1).to_le_bytes());

    assert!(matches!(
        decode_control_packet(&bad_magic),
        Err(RadioError::InvalidMagic { .. })
    ));
    assert!(matches!(
        decode_control_packet(&bad_crc),
        Err(RadioError::CrcMismatch { .. })
    ));
    assert!(matches!(
        read_framed_packet(&mut Cursor::new(huge)),
        Err(RadioError::FrameTooLarge { .. })
    ));
    let trunc = decode_control_packet(&valid[..CONTROL_FRAME_HEADER_SIZE - 1]);
    assert!(matches!(trunc, Err(RadioError::InvalidHeader(_))));

    let mut v2 = pkt.clone();
    v2.version = PROTOCOL_VERSION + 1;
    let v2_res = decode_control_packet(&encode_control_packet(&v2).unwrap());
    assert!(matches!(
        v2_res,
        Err(RadioError::ProtocolVersionMismatch {
            expected: 1,
            actual: 2
        })
    ));

    let mut buf = Vec::new();
    write_framed_packet(&mut buf, &pkt).unwrap();
    assert_eq!(read_framed_packet(&mut Cursor::new(buf)).unwrap(), pkt);
}

#[test]
fn in_memory_control_channel_handles_interleaved_events() {
    let (client, server) = InMemoryControlChannel::pair();
    let ev1 = ControlEvent::StateChanged {
        state: RadioState::Stopped,
        reason: None,
    };
    let ev2 = ControlEvent::StateChanged {
        state: RadioState::Running,
        reason: Some("active".into()),
    };
    let (s1, s2) = (ev1.clone(), ev2.clone());

    let t = thread::spawn(move || {
        server.send_event(s1).unwrap();
        let (id, req) = server.recv_request().unwrap();
        assert_eq!(req, ControlRequest::StartRadio);
        server.send_event(s2).unwrap();
        server.send_response(id, ControlResponse::Ack).unwrap();
        let (id2, req2) = server.recv_request().unwrap();
        assert!(matches!(req2, ControlRequest::Heartbeat { seq: 7, .. }));
        let ack = ControlResponse::HeartbeatAck {
            seq: 7,
            server_timestamp_us: 42_000,
        };
        server.send_response(id2, ack).unwrap();
    });

    client.start_radio().unwrap();
    assert_eq!(client.heartbeat(7, 10_000).unwrap(), (7, 42_000));
    assert_eq!(client.try_recv_event().unwrap(), Some(ev1));
    assert_eq!(client.try_recv_event().unwrap(), Some(ev2));
    assert_eq!(client.try_recv_event().unwrap(), None);
    t.join().unwrap();
}

#[test]
fn ipc_radio_client_and_server_end_to_end_with_4mib_rings() {
    let (mock_a, mock_b) = MockAirMedium::pair_with_config(MockAirConfig::compact()).unwrap();
    mock_b.start().unwrap();
    let (cc, cs) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let bg = thread::spawn(move || {
        let mut server = IpcRadioServer::new(cs, radio_rings, mock_a);
        while !stop_bg.load(Ordering::Acquire) {
            match server.poll_control(Duration::from_millis(2)) {
                Ok(_) => {}
                Err(RadioError::Disconnected) => break,
                Err(e) => panic!("control error: {e}"),
            }
            server.pump_data(64).unwrap();
        }
    });

    let client = IpcRadioClient::connect(cc, svc_rings).unwrap();
    assert_eq!(
        client.capabilities().unwrap().backend_kind,
        BackendKind::Mock
    );
    client.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    mock_b.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    client.start().unwrap();
    assert_eq!(client.heartbeat(1, 100).unwrap().0, 1);

    let mut meta = FrameMeta::new(44, ChannelBandwidth::Mhz80);
    meta.flags = FrameFlags::AWDL_ACTION | FrameFlags::VHT;
    client
        .send_frame(&meta, b"AWDL-IPC-LOOPBACK-PAYLOAD")
        .unwrap();
    let rx_b = mock_b
        .recv_frame_timeout(Duration::from_millis(500))
        .unwrap()
        .unwrap();
    assert_eq!(
        (rx_b.payload.as_slice(), rx_b.meta.channel),
        (&b"AWDL-IPC-LOOPBACK-PAYLOAD"[..], 44)
    );
    assert!(rx_b.meta.flags.contains(FrameFlags::AWDL_ACTION));

    mock_b.send_frame(&meta, b"AWDL-IPC-REPLY").unwrap();
    let rx_a = client
        .recv_frame_timeout(Duration::from_millis(500))
        .unwrap()
        .unwrap();
    assert_eq!(rx_a.payload, b"AWDL-IPC-REPLY");

    let stats = client.stats().unwrap();
    assert_eq!((stats.tx_frames, stats.rx_frames), (1, 1));
    client.stop().unwrap();
    stop.store(true, Ordering::Release);
    drop(client);
    bg.join().unwrap();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IoEvent {
    Tx(u32),
    Rx(u32),
}

struct MockState {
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
    batch_sizes: Vec<usize>,
    auto_ack_every: Option<usize>,
    tx_submitted_total: usize,
    fail_seqs: Vec<u32>,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            running: false,
            channel: 149,
            bandwidth: ChannelBandwidth::Mhz80,
            mac: TEST_MAC,
            tx_capacity: 0,
            in_flight_tx: VecDeque::new(),
            completed_tx: Vec::new(),
            completed_action_tx: Vec::new(),
            rx_queue: VecDeque::new(),
            events: Vec::new(),
            batch_sizes: Vec::new(),
            auto_ack_every: None,
            tx_submitted_total: 0,
            fail_seqs: Vec::new(),
        }
    }
}

impl MockState {
    fn push_tx(&mut self, meta: &FrameMeta, payload: &[u8]) -> ProtoResult<()> {
        if !self.running {
            return Err(RadioError::NotRunning);
        }
        let seq = read_seq(payload);
        if self.fail_seqs.contains(&seq) {
            return Err(RadioError::InvalidHeader(format!("poison seq {seq}")));
        }
        if meta.flags.contains(FrameFlags::AWDL_ACTION) {
            self.completed_action_tx
                .push(RadioFrame::new(*meta, payload.to_vec()));
            self.events.push(IoEvent::Tx(seq));
            return Ok(());
        }
        if self.in_flight_tx.len() >= self.tx_capacity {
            return Err(RadioError::RingFull);
        }
        self.in_flight_tx
            .push_back(RadioFrame::new(*meta, payload.to_vec()));
        self.events.push(IoEvent::Tx(seq));
        self.tx_submitted_total += 1;
        if let Some(stride) = self.auto_ack_every {
            if self.tx_submitted_total % stride == 0 {
                let ack = (self.tx_submitted_total / stride) as u32;
                let m = FrameMeta::new(self.channel, self.bandwidth);
                self.rx_queue
                    .push_back(RadioFrame::new(m, ack.to_le_bytes().to_vec()));
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct BackpressureMockBackend {
    state: Arc<Mutex<MockState>>,
}

impl BackpressureMockBackend {
    fn new(tx_capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState {
                tx_capacity,
                ..MockState::default()
            })),
        }
    }

    fn st(&self) -> MutexGuard<'_, MockState> {
        self.state.lock().unwrap()
    }

    fn drain_hw_tx(&self, count: usize) -> usize {
        let mut st = self.st();
        let n = count.min(st.in_flight_tx.len());
        for _ in 0..n {
            let f = st.in_flight_tx.pop_front().unwrap();
            st.completed_tx.push(f);
        }
        n
    }

    fn push_rx(&self, seq: u32) {
        let mut st = self.st();
        let meta = FrameMeta::new(st.channel, st.bandwidth);
        st.rx_queue
            .push_back(RadioFrame::new(meta, seq.to_le_bytes().to_vec()));
    }

    fn completed_tx_seqs(&self) -> Vec<u32> {
        let st = self.st();
        st.completed_tx
            .iter()
            .chain(&st.in_flight_tx)
            .map(|f| read_seq(&f.payload))
            .collect()
    }

    fn completed_action_seqs(&self) -> Vec<u32> {
        self.st()
            .completed_action_tx
            .iter()
            .map(|f| read_seq(&f.payload))
            .collect()
    }
}

impl RadioBackend for BackpressureMockBackend {
    fn capabilities(&self) -> ProtoResult<RadioCapabilities> {
        Ok(sample_caps(
            "BackpressureMock",
            BackendKind::Mock,
            self.mac_address(),
        ))
    }
    fn start(&self) -> ProtoResult<()> {
        self.st().running = true;
        Ok(())
    }
    fn stop(&self) -> ProtoResult<()> {
        self.st().running = false;
        Ok(())
    }
    fn is_running(&self) -> bool {
        self.st().running
    }
    fn set_channel(&self, ch: u16, bw: ChannelBandwidth) -> ProtoResult<()> {
        let mut st = self.st();
        (st.channel, st.bandwidth) = (ch, bw);
        Ok(())
    }
    fn current_channel(&self) -> (u16, ChannelBandwidth) {
        let st = self.st();
        (st.channel, st.bandwidth)
    }
    fn set_mac_address(&self, mac: [u8; 6]) -> ProtoResult<()> {
        self.st().mac = mac;
        Ok(())
    }
    fn mac_address(&self) -> [u8; 6] {
        self.st().mac
    }
    fn configure_block_ack(&self, _: BlockAckConfig) -> ProtoResult<()> {
        Ok(())
    }
    fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> ProtoResult<()> {
        self.st().push_tx(meta, payload)
    }
    fn send_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, RadioError)> {
        let mut st = self.st();
        st.batch_sizes.push(frames.len());
        for (idx, (meta, payload)) in frames.iter().enumerate() {
            if let Err(err) = st.push_tx(meta, payload) {
                return Err((idx, err));
            }
        }
        Ok(frames.len())
    }
    fn try_recv_frame(&self) -> ProtoResult<Option<RadioFrame>> {
        let mut st = self.st();
        let frame = st.rx_queue.pop_front();
        if let Some(ref f) = frame {
            st.events.push(IoEvent::Rx(read_seq(&f.payload)));
        }
        Ok(frame)
    }
    fn recv_frame_timeout(&self, _: Duration) -> ProtoResult<Option<RadioFrame>> {
        self.try_recv_frame()
    }
    fn stats(&self) -> ProtoResult<RadioStats> {
        let st = self.st();
        Ok(RadioStats {
            tx_frames: (st.completed_tx.len() + st.in_flight_tx.len()) as u64,
            ..RadioStats::default()
        })
    }
}

#[test]
fn ipc_radio_server_preserves_fifo_with_zero_drops_on_backend_ring_full() {
    const TOTAL: u32 = 200;
    let (client, mut server, backend) = spawn_ipc_pair(8);
    let meta = data_meta();
    let (mut next, mut saw_client_full, mut saw_pending) = (0u32, false, false);

    for _ in 0..500 {
        while next < TOTAL {
            let mut p = seq_payload(next, 1540, 0);
            p[4] = (next & 0xFF) as u8;
            match client.send_frame(&meta, &p) {
                Ok(()) => next += 1,
                Err(RadioError::RingFull) => {
                    saw_client_full = true;
                    break;
                }
                Err(e) => panic!("unexpected send_frame error: {e}"),
            }
        }
        let _ = server.pump_data(64).unwrap();
        saw_pending |= server.has_pending_tx();
        backend.drain_hw_tx(5);
        if next == TOTAL && !server.has_pending_tx() && client.tx_pending_frames() == 0 {
            break;
        }
    }
    backend.drain_hw_tx(8);
    assert!(saw_pending && saw_client_full);
    assert_eq!(backend.completed_tx_seqs(), (0..TOTAL).collect::<Vec<_>>());
}

#[test]
fn ipc_radio_client_high_water_mark_returns_ring_full_and_resumes_after_pump() {
    let (client, mut server, _backend) = spawn_ipc_pair(1024);
    assert_eq!(client.max_tx_queued_bytes(), DEFAULT_MAX_TX_QUEUED_BYTES);

    let meta = data_meta();
    let cap = DEFAULT_MAX_TX_QUEUED_BYTES / encoded_record_len(1540);
    assert!((120..=128).contains(&cap));
    for i in 0..cap {
        send_seq(&client, &meta, i as u32, 1540, 0xA5).unwrap();
    }
    assert_eq!(client.tx_pending_frames(), cap as u64);
    assert!(client.tx_queued_bytes() <= DEFAULT_MAX_TX_QUEUED_BYTES);

    let overflow = seq_payload(cap as u32, 1540, 0xA5);
    assert!(matches!(
        client.send_frame(&meta, &overflow),
        Err(RadioError::RingFull)
    ));

    let (pumped, _) = server.pump_data(4).unwrap();
    assert_eq!(pumped, 4);
    client.send_frame(&meta, &overflow).unwrap();
    let (rest, _) = server.pump_data(256).unwrap();
    assert_eq!(pumped + rest, cap + 1);
    assert_eq!(
        (client.tx_pending_frames(), client.tx_queued_bytes()),
        (0, 0)
    );

    client.set_max_tx_queued_bytes(4 * 1024);
    assert_eq!(client.max_tx_queued_bytes(), 4 * 1024);
    let mut accepted = 0usize;
    for i in 0..10u32 {
        match send_seq(&client, &meta, i, 1000, 0x55) {
            Ok(()) => accepted += 1,
            Err(RadioError::RingFull) => break,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert_eq!((accepted, server.pump_data(64).unwrap().0), (3, 3));
}

#[test]
fn ipc_radio_server_interleaves_rx_acks_during_continuous_tx_burst() {
    const BURST: u32 = 40;
    let (client, mut server, backend) = spawn_ipc_pair(256);
    backend.st().auto_ack_every = Some(4);
    backend.push_rx(0);
    client.set_max_tx_queued_bytes(256 * 1024);

    let meta = data_meta();
    for seq in 0..BURST {
        send_seq(&client, &meta, seq, 512, 0x11).unwrap();
    }
    assert_eq!(
        server.pump_data(64).unwrap(),
        (BURST as usize, 1 + BURST as usize / 4)
    );

    let events = backend.st().events.clone();
    let first_rx = events
        .iter()
        .position(|e| matches!(e, IoEvent::Rx(_)))
        .unwrap();
    assert_eq!(first_rx, TX_RX_INTERLEAVE_STRIDE);
    let last_tx = events
        .iter()
        .rposition(|e| matches!(e, IoEvent::Tx(_)))
        .unwrap();
    let mid_rx = events[..last_tx]
        .iter()
        .filter(|e| matches!(e, IoEvent::Rx(_)))
        .count();
    assert!(mid_rx >= 9);

    let mut acks = Vec::new();
    while let Some(f) = client.try_recv_frame().unwrap() {
        acks.push(read_seq(&f.payload));
    }
    assert_eq!(acks, (0..=(BURST / 4)).collect::<Vec<_>>());
}

#[test]
fn ipc_radio_client_allows_awdl_action_frames_when_data_hwm_is_full() {
    let (client, mut server, backend) = spawn_ipc_pair(1024);
    let meta = data_meta();
    let mut sent = 0u32;
    while send_seq(&client, &meta, sent, 1540, 0xAA).is_ok() {
        sent += 1;
    }
    assert!(sent >= 120);
    assert!(matches!(
        send_seq(&client, &meta, 0, 1540, 0xBB),
        Err(RadioError::RingFull)
    ));

    send_seq(&client, &action_meta(), 777, 220, 0xD0).unwrap();
    assert_eq!(server.pump_data(256).unwrap().0, sent as usize + 1);
    assert_eq!(backend.completed_action_seqs(), vec![777]);
    assert_eq!(backend.completed_tx_seqs(), (0..sent).collect::<Vec<_>>());
}

#[test]
fn ipc_radio_server_bypasses_blocked_data_to_deliver_awdl_action_preserving_fifo() {
    let (client, mut server, backend) = spawn_ipc_pair(4);
    let (dm, am) = (data_meta(), action_meta());
    for seq in 0..12u32 {
        send_seq(&client, &dm, seq, 1500, 0x33).unwrap();
    }
    send_seq(&client, &am, 100, 200, 0xD0).unwrap();

    assert_eq!(server.pump_data(64).unwrap().0, 5);
    assert!(server.has_pending_tx());
    assert_eq!(backend.completed_action_seqs(), vec![100]);

    assert!(matches!(
        send_seq(&client, &dm, 99, 1500, 0x44),
        Err(RadioError::RingFull)
    ));
    send_seq(&client, &am, 101, 200, 0xD0).unwrap();
    assert_eq!(server.pump_data(64).unwrap().0, 1);
    assert_eq!(backend.completed_action_seqs(), vec![100, 101]);

    for _ in 0..10 {
        backend.drain_hw_tx(4);
        let _ = server.pump_data(64).unwrap();
        if !server.has_pending_tx() {
            break;
        }
    }
    backend.drain_hw_tx(4);
    assert!(!server.has_pending_tx());
    assert_eq!(backend.completed_tx_seqs(), (0..12).collect::<Vec<_>>());
    send_seq(&client, &dm, 12, 1500, 0x55).unwrap();
}

#[test]
fn ipc_radio_server_batches_data_frames_and_preserves_fifo_on_partial_ring_full() {
    const TOTAL: u32 = 30;
    let (client, mut server, backend) = spawn_ipc_pair(7);
    let (dm, am) = (data_meta(), action_meta());

    for seq in 0..20 {
        send_seq(&client, &dm, seq, 512, 0x21).unwrap();
    }
    send_seq(&client, &am, 900, 180, 0xD0).unwrap();
    for seq in 20..TOTAL {
        send_seq(&client, &dm, seq, 512, 0x22).unwrap();
    }

    // Batch 1 tries 16 frames, accepts 0..7, parks 7..15, bypasses action #900, parks 16..29.
    assert_eq!(server.pump_data(64).unwrap().0, 8);
    assert!(server.has_pending_tx());
    assert_eq!(backend.completed_action_seqs(), vec![900]);
    assert!(backend.st().batch_sizes.contains(&TX_RX_INTERLEAVE_STRIDE));

    // Partial drain (5 slots) hits partial RingFull again while batch-draining `pending_data_tx`.
    backend.drain_hw_tx(5);
    assert_eq!(server.pump_data(64).unwrap().0, 5);
    assert!(server.has_pending_tx());

    while server.has_pending_tx() || client.tx_pending_frames() > 0 {
        backend.drain_hw_tx(7);
        let _ = server.pump_data(64).unwrap();
    }
    backend.drain_hw_tx(7);
    assert_eq!(backend.completed_tx_seqs(), (0..TOTAL).collect::<Vec<_>>());
    assert!(backend.st().batch_sizes.iter().filter(|&&n| n > 1).count() >= 3);

    // P2 #11: Mid-batch non-RingFull error discards only the failing frame (never poisoning
    // `pending_data_tx[0]` or silently dropping trailing batch frames).
    let (c2, mut s2, b2) = spawn_ipc_pair(16);
    b2.st().fail_seqs = vec![2, 5];
    for seq in 0..8u32 {
        send_seq(&c2, &dm, seq, 256, 0x23).unwrap();
    }
    assert!(matches!(
        s2.pump_data(64),
        Err(RadioError::InvalidHeader(_))
    ));
    assert!(matches!(
        s2.pump_data(64),
        Err(RadioError::InvalidHeader(_))
    ));
    assert_eq!(s2.pump_data(64).unwrap().0, 2);
    assert!(!s2.has_pending_tx());
    assert_eq!(b2.completed_tx_seqs(), vec![0, 1, 3, 4, 6, 7]);
}

#[test]
fn radio_daemon_wakes_promptly_on_tx_and_handles_throttled_control() {
    let (cc, cs) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = BackpressureMockBackend::new(64);
    let mut daemon = RadioDaemon::new(cs, radio_rings, backend.clone(), NoopDaemonLog);
    let shutdown = daemon.shutdown_handle();
    let bg = thread::spawn(move || daemon.run(Duration::from_millis(50), 32));

    let client = IpcRadioClient::connect(cc, svc_rings).unwrap();
    client.start().unwrap();
    thread::sleep(Duration::from_millis(5));
    let start = Instant::now();
    send_seq(&client, &data_meta(), 42, 256, 0x77).unwrap();
    while backend.completed_tx_seqs().is_empty() {
        assert!(start.elapsed() < Duration::from_millis(500));
        thread::yield_now();
    }
    assert_eq!(backend.completed_tx_seqs(), vec![42]);
    assert_eq!(client.heartbeat(5, 1000).unwrap().0, 5);
    client.stop().unwrap();
    shutdown.store(true, Ordering::Release);
    drop(client);
    let summary = bg.join().unwrap();
    assert_eq!(summary.tx_forwarded, 1);
    assert!(summary.control_requests >= 4);
    assert!(!summary.device_disconnected);
}

#[test]
fn radio_daemon_emits_device_disconnected_event_and_exits_without_spinning() {
    struct DisconnectingBackend {
        running: AtomicBool,
        disconnected: AtomicBool,
    }

    impl RadioBackend for DisconnectingBackend {
        fn capabilities(&self) -> ProtoResult<RadioCapabilities> {
            Ok(RadioCapabilities {
                chip_name: "DisconnectMock".to_string(),
                backend_kind: BackendKind::Usb,
                driver_version: "0.1.0".to_string(),
                supported_bands: vec![Band::Band5Ghz],
                supported_channels: vec![149],
                supported_bandwidths: vec![ChannelBandwidth::Mhz80],
                supports_ht: true,
                supports_vht: true,
                supports_he: false,
                max_ampdu_len: 65535,
                max_frame_size: 4096,
                tx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
                rx_ring_capacity: DEFAULT_RING_CAPACITY as u32,
                mac_address: TEST_MAC,
            })
        }
        fn start(&self) -> ProtoResult<()> {
            if self.disconnected.load(Ordering::Acquire) {
                return Err(RadioError::Disconnected);
            }
            self.running.store(true, Ordering::Release);
            Ok(())
        }
        fn stop(&self) -> ProtoResult<()> {
            self.running.store(false, Ordering::Release);
            Ok(())
        }
        fn is_running(&self) -> bool {
            self.running.load(Ordering::Acquire)
        }
        fn set_channel(&self, _ch: u16, _bw: ChannelBandwidth) -> ProtoResult<()> {
            if self.disconnected.load(Ordering::Acquire) {
                return Err(RadioError::Disconnected);
            }
            Ok(())
        }
        fn current_channel(&self) -> (u16, ChannelBandwidth) {
            (149, ChannelBandwidth::Mhz80)
        }
        fn set_mac_address(&self, _mac: [u8; 6]) -> ProtoResult<()> {
            Ok(())
        }
        fn mac_address(&self) -> [u8; 6] {
            TEST_MAC
        }
        fn configure_block_ack(&self, _cfg: BlockAckConfig) -> ProtoResult<()> {
            Ok(())
        }
        fn send_frame(&self, _meta: &FrameMeta, _payload: &[u8]) -> ProtoResult<()> {
            if self.disconnected.load(Ordering::Acquire) {
                return Err(RadioError::Disconnected);
            }
            Ok(())
        }
        fn try_recv_frame(&self) -> ProtoResult<Option<RadioFrame>> {
            if self.disconnected.load(Ordering::Acquire) {
                return Err(RadioError::Disconnected);
            }
            Ok(None)
        }
        fn recv_frame_timeout(&self, _timeout: Duration) -> ProtoResult<Option<RadioFrame>> {
            self.try_recv_frame()
        }
        fn stats(&self) -> ProtoResult<RadioStats> {
            Ok(RadioStats::default())
        }
    }

    let (cc, cs) = InMemoryControlChannel::pair();
    let (svc_rings, radio_rings) = create_default_duplex_rings().unwrap();
    let backend = Arc::new(DisconnectingBackend {
        running: AtomicBool::new(false),
        disconnected: AtomicBool::new(false),
    });

    struct ArcBackend(Arc<DisconnectingBackend>);
    impl RadioBackend for ArcBackend {
        fn capabilities(&self) -> ProtoResult<RadioCapabilities> {
            self.0.capabilities()
        }
        fn start(&self) -> ProtoResult<()> {
            self.0.start()
        }
        fn stop(&self) -> ProtoResult<()> {
            self.0.stop()
        }
        fn is_running(&self) -> bool {
            self.0.is_running()
        }
        fn set_channel(&self, ch: u16, bw: ChannelBandwidth) -> ProtoResult<()> {
            self.0.set_channel(ch, bw)
        }
        fn current_channel(&self) -> (u16, ChannelBandwidth) {
            self.0.current_channel()
        }
        fn set_mac_address(&self, mac: [u8; 6]) -> ProtoResult<()> {
            self.0.set_mac_address(mac)
        }
        fn mac_address(&self) -> [u8; 6] {
            self.0.mac_address()
        }
        fn configure_block_ack(&self, cfg: BlockAckConfig) -> ProtoResult<()> {
            self.0.configure_block_ack(cfg)
        }
        fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> ProtoResult<()> {
            self.0.send_frame(meta, payload)
        }
        fn try_recv_frame(&self) -> ProtoResult<Option<RadioFrame>> {
            self.0.try_recv_frame()
        }
        fn recv_frame_timeout(&self, timeout: Duration) -> ProtoResult<Option<RadioFrame>> {
            self.0.recv_frame_timeout(timeout)
        }
        fn stats(&self) -> ProtoResult<RadioStats> {
            self.0.stats()
        }
    }

    let mut daemon = RadioDaemon::new(
        cs,
        radio_rings,
        ArcBackend(Arc::clone(&backend)),
        NoopDaemonLog,
    );
    let bg = thread::spawn(move || daemon.run(Duration::from_millis(5), 32));

    let client = IpcRadioClient::connect(cc, svc_rings).unwrap();
    client.start().unwrap();
    assert_eq!(client.heartbeat(1, 100).unwrap().0, 1);

    // Simulate physical hardware unplug while running.
    backend.disconnected.store(true, Ordering::Release);

    // Daemon must emit ControlEvent::DeviceDisconnected and exit promptly without spinning.
    let summary = bg.join().expect("daemon thread must exit cleanly");
    assert!(summary.device_disconnected);
    assert!(!backend.is_running());

    let event = client.try_recv_event().unwrap();
    assert!(
        matches!(event, Some(ControlEvent::DeviceDisconnected { .. })),
        "expected DeviceDisconnected event, got {event:?}"
    );
    // Subsequent heartbeat must NOT succeed (daemon has exited, not spinning forever).
    assert!(client.heartbeat(2, 200).is_err());
}
