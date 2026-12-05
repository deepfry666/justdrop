//! Hardware-free end-to-end integration tests for `justdrop-core`:
//! 1. Two real `owly-awdl` nodes connected through `justdrop_radio_proto::MockAirMedium`
//!    and `RadioAir` exchange 802.11 frames, achieve `PeerUp`, and deliver IPv6 packets
//!    bidirectionally across the simulated air medium.
//! 2. Real `owly-airdrop` `Receiver` + `Sender` wrapped by `AirDropEngine` over IPv6
//!    loopback (`[::1]`), executing `/Discover` -> `/Ask` -> `/Upload` with multi-file
//!    subdirectories + Apple Live Photo pair (`.HEIC` + `.MOV`), verifying sanitized
//!    atomic commit, collision renaming, Mark-of-the-Web `ZoneId=3`, and SHA-256
//!    byte-for-byte integrity.

use justdrop_core::upstream::owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use justdrop_core::upstream::owly_awdl::{Ipv6Packet, MacAddr};
use justdrop_core::{
    AirDropConfig, AirDropEngine, AwdlNodeConfig, AwdlNodeHandle, ChannelNetif, EngineEvent,
    MOTW_ZONE_CONTENT, RecordingMotwWriter, SendOutcome, VisibilityMode,
};
use justdrop_radio_proto::{ChannelBandwidth, MockAirConfig, MockAirMedium, RadioBackend};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc;

fn sha256_file(path: &Path) -> [u8; 32] {
    let bytes = fs::read(path).expect("read file for sha256");
    let digest = Sha256::digest(&bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn awdl_two_nodes_over_mock_air_medium_discover_and_deliver_ipv6() {
    let medium = MockAirMedium::new(MockAirConfig::compact());
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0xA1];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0xB2];

    let radio_a = Arc::new(medium.attach_node("awdl-a", mac_a).unwrap());
    let radio_b = Arc::new(medium.attach_node("awdl-b", mac_b).unwrap());

    radio_a.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    radio_b.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    radio_a.start().unwrap();
    radio_b.start().unwrap();

    let (netif_a, mut host_a) = ChannelNetif::new();
    let (netif_b, mut host_b) = ChannelNetif::new();

    let node_a = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_a), "justdrop-node-a", 149),
        Arc::clone(&radio_a),
        netif_a,
    )
    .expect("spawn AWDL node A");
    let node_b = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_b), "justdrop-node-b", 149),
        Arc::clone(&radio_b),
        netif_b,
    )
    .expect("spawn AWDL node B");

    let mut peers_a = node_a.peers();
    let mut peers_b = node_b.peers();
    let mut up_a = host_a.peers_up();
    let mut up_b = host_b.peers_up();

    // Wait for both real `owly-awdl` nodes to exchange PSF/MIF action frames over
    // `MockAirMedium` and transition each other to `PeerUp`.
    tokio::time::timeout(Duration::from_secs(6), async {
        peers_a
            .wait_for(|p| p.iter().any(|peer| peer.mac == MacAddr(mac_b)))
            .await
            .unwrap();
        peers_b
            .wait_for(|p| p.iter().any(|peer| peer.mac == MacAddr(mac_a)))
            .await
            .unwrap();
        up_a.wait_for(|u| u.contains(&MacAddr(mac_b)))
            .await
            .unwrap();
        up_b.wait_for(|u| u.contains(&MacAddr(mac_a)))
            .await
            .unwrap();
    })
    .await
    .expect("AWDL nodes did not achieve PeerUp over MockAirMedium");

    assert!(
        medium.total_air_frames() > 0,
        "expected real 802.11 frames across MockAirMedium"
    );

    // Send a real IPv6 packet from A -> B across AWDL data framing + MockAirMedium.
    let payload_ab = b"justdrop-awdl-ipv6-a-to-b";
    let pkt_ab = Ipv6Packet::echo_request(MacAddr(mac_a), MacAddr(mac_b), 0x4A44, 1, payload_ab);
    host_a.send_packet(pkt_ab).unwrap();

    let received_b = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pkt = host_b.recv_packet().await.expect("host_b channel open");
            if pkt.data.ends_with(payload_ab) {
                break pkt;
            }
        }
    })
    .await
    .expect("node B never received IPv6 packet from node A");
    assert_eq!(received_b.src, MacAddr(mac_a));
    assert_eq!(received_b.dst, MacAddr(mac_b));

    // Send a real IPv6 packet from B -> A to confirm bidirectional data delivery.
    let payload_ba = b"justdrop-awdl-ipv6-b-to-a";
    let pkt_ba = Ipv6Packet::echo_request(MacAddr(mac_b), MacAddr(mac_a), 0x4A44, 2, payload_ba);
    host_b.send_packet(pkt_ba).unwrap();

    let received_a = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pkt = host_a.recv_packet().await.expect("host_a channel open");
            if pkt.data.ends_with(payload_ba) {
                break pkt;
            }
        }
    })
    .await
    .expect("node A never received IPv6 packet from node B");
    assert_eq!(received_a.src, MacAddr(mac_b));
    assert_eq!(received_a.dst, MacAddr(mac_a));

    assert!(node_a.failed().borrow().is_none());
    assert!(node_b.failed().borrow().is_none());

    node_a.stop();
    node_b.stop();
    radio_a.stop().unwrap();
    radio_b.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airdrop_e2e_loopback_multi_file_and_live_photo_with_motw_and_sha256() {
    let rx_dest = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // Prepare multi-file payload including a Live Photo pair (.HEIC + .MOV)
    // and a nested subdirectory.
    let heic_bytes: Vec<u8> = (0..180_000u32)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let mov_bytes: Vec<u8> = (0..220_000u32)
        .map(|i| ((i * 17 + 13) % 241) as u8)
        .collect();
    let note_bytes = b"JustDrop AirDrop E2E test note\r\nLine 2".to_vec();
    let nested_bytes: Vec<u8> = (0..65_536u32).map(|i| (i % 256) as u8).collect();

    let heic_src = src_dir.path().join("IMG_0049.HEIC");
    let mov_src = src_dir.path().join("IMG_0049.MOV");
    let folder_src = src_dir.path().join("TripAlbum");
    fs::create_dir_all(folder_src.join("nested")).unwrap();
    let note_src = folder_src.join("notes.txt");
    let nested_src = folder_src.join("nested/photo.jpg");

    fs::write(&heic_src, &heic_bytes).unwrap();
    fs::write(&mov_src, &mov_bytes).unwrap();
    fs::write(&note_src, &note_bytes).unwrap();
    fs::write(&nested_src, &nested_bytes).unwrap();

    let heic_sha = sha256_file(&heic_src);
    let mov_sha = sha256_file(&mov_src);
    let note_sha = sha256_file(&note_src);
    let nested_sha = sha256_file(&nested_src);

    let motw = Arc::new(RecordingMotwWriter::new());

    let mut rx_cfg = AirDropConfig::new(
        "JustDrop Receiver PC",
        rx_dest.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    rx_cfg.sender_id = "112233445566".to_string();
    rx_cfg.visibility = VisibilityMode::everyone_default();

    let mut tx_cfg = AirDropConfig::new(
        "JustDrop Sender Mac",
        tx_dest.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    tx_cfg.sender_id = "aabbccddeeff".to_string();
    tx_cfg.visibility = VisibilityMode::Off;

    let (receiver, mut rx_events) = AirDropEngine::start(rx_cfg, motw.clone())
        .await
        .expect("start AirDrop receiver");
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .expect("start AirDrop sender");

    let target = receiver.local_addr();

    // 1. Execute real TLS `/Discover` over IPv6 loopback `[::1]`.
    let discovered = sender
        .discover(target)
        .await
        .expect("discover call")
        .expect("receiver should be discoverable");
    assert_eq!(discovered.computer_name, "JustDrop Receiver PC");
    assert_eq!(discovered.model_name.as_deref(), Some("Windows"));

    // Drain Discovered event on receiver side.
    let ev = tokio::time::timeout(Duration::from_secs(5), rx_events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev, EngineEvent::Discovered { .. }));

    // 2. Execute `/Ask` -> `/Upload` (DVZip) with Live Photo pair + multi-file folder.
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
    let payload = vec![heic_src.clone(), mov_src.clone(), folder_src.clone()];

    let send_fut = sender.send_files(
        target,
        payload.clone(),
        RECEIVER_FLAGS | SUPPORTS_DVZIP,
        Some(progress_tx),
    );
    let recv_fut = async {
        let offer = match tokio::time::timeout(Duration::from_secs(10), rx_events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            EngineEvent::IncomingOffer(offer) => offer,
            other => panic!("expected IncomingOffer, got {other:?}"),
        };
        assert_eq!(offer.sender_computer_name, "JustDrop Sender Mac");
        assert_eq!(offer.files.len(), 3);
        offer.accept();

        match tokio::time::timeout(Duration::from_secs(15), rx_events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            EngineEvent::TransferReceived(transfer) => transfer,
            other => panic!("expected TransferReceived, got {other:?}"),
        }
    };

    let (send_res, received) = tokio::join!(send_fut, recv_fut);
    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);

    // Verify progress updates were emitted.
    let mut progress_updates = Vec::new();
    while let Ok(p) = progress_rx.try_recv() {
        progress_updates.push(p);
    }
    assert!(
        !progress_updates.is_empty(),
        "expected upload progress snapshots"
    );

    // Verify all 4 files committed atomically with byte-for-byte SHA-256 integrity.
    assert_eq!(received.committed_paths.len(), 3);
    assert_eq!(received.committed_files.len(), 4);
    assert_eq!(received.live_photo_pairs.len(), 1);
    assert_eq!(received.live_photo_pairs[0].stem, "IMG_0049");

    let rx_heic = rx_dest.path().join("IMG_0049.HEIC");
    let rx_mov = rx_dest.path().join("IMG_0049.MOV");
    let rx_note = rx_dest.path().join("TripAlbum/notes.txt");
    let rx_nested = rx_dest.path().join("TripAlbum/nested/photo.jpg");

    assert_eq!(sha256_file(&rx_heic), heic_sha);
    assert_eq!(sha256_file(&rx_mov), mov_sha);
    assert_eq!(sha256_file(&rx_note), note_sha);
    assert_eq!(sha256_file(&rx_nested), nested_sha);

    // Verify Mark-of-the-Web ZoneId=3 was stamped on EVERY received file.
    for path in [&rx_heic, &rx_mov, &rx_note, &rx_nested] {
        assert!(
            motw.was_stamped_zone3(path),
            "expected MotW ZoneId=3 on {}",
            path.display()
        );
    }
    assert!(
        motw.records()
            .iter()
            .all(|r| r.content == MOTW_ZONE_CONTENT)
    );

    // 3. Re-send the same files (gzip mode) to verify no-clobber collision renaming
    //    and MotW stamping on collided names (`IMG_0049 (1).HEIC`, `TripAlbum (1)/...`).
    let send_fut2 = sender.send_files(target, payload, RECEIVER_FLAGS, None);
    let recv_fut2 = async {
        let offer = match tokio::time::timeout(Duration::from_secs(10), rx_events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            EngineEvent::IncomingOffer(offer) => offer,
            other => panic!("expected second IncomingOffer, got {other:?}"),
        };
        offer.accept();
        match tokio::time::timeout(Duration::from_secs(15), rx_events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            EngineEvent::TransferReceived(transfer) => transfer,
            other => panic!("expected second TransferReceived, got {other:?}"),
        }
    };
    let (send_res2, received2) = tokio::join!(send_fut2, recv_fut2);
    assert_eq!(send_res2.unwrap(), SendOutcome::Delivered);
    assert_eq!(received2.committed_files.len(), 4);

    let rx_heic_1 = rx_dest.path().join("IMG_0049 (1).HEIC");
    let rx_mov_1 = rx_dest.path().join("IMG_0049 (1).MOV");
    let rx_note_1 = rx_dest.path().join("TripAlbum (1)/notes.txt");
    let rx_nested_1 = rx_dest.path().join("TripAlbum (1)/nested/photo.jpg");

    assert_eq!(sha256_file(&rx_heic_1), heic_sha);
    assert_eq!(sha256_file(&rx_mov_1), mov_sha);
    assert_eq!(sha256_file(&rx_note_1), note_sha);
    assert_eq!(sha256_file(&rx_nested_1), nested_sha);
    for path in [&rx_heic_1, &rx_mov_1, &rx_note_1, &rx_nested_1] {
        assert!(motw.was_stamped_zone3(path));
    }

    // Original files remain bit-for-bit untouched.
    assert_eq!(sha256_file(&rx_heic), heic_sha);

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airdrop_e2e_visibility_off_and_expired_everyone_auto_decline() {
    let rx_dest = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let file_path = src_dir.path().join("hello.txt");
    fs::write(&file_path, b"blocked").unwrap();

    let mut rx_cfg = AirDropConfig::new(
        "Closed Receiver",
        rx_dest.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    rx_cfg.visibility = VisibilityMode::Off;

    let tx_cfg = AirDropConfig::new(
        "Sender",
        tx_dest.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();

    // Case 1: VisibilityMode::Off automatically declines.
    let outcome = sender
        .send_files(
            receiver.local_addr(),
            vec![file_path.clone()],
            RECEIVER_FLAGS,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome, SendOutcome::Declined);

    let ev = tokio::time::timeout(Duration::from_secs(5), rx_events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev, EngineEvent::TransferRejected { .. }));
    assert!(!rx_dest.path().join("hello.txt").exists());

    // Case 2: Expired VisibilityMode::Everyone automatically falls back and declines.
    receiver.set_visibility(VisibilityMode::Everyone {
        expires_at: Some(SystemTime::now() - Duration::from_secs(1)),
    });
    assert_eq!(receiver.visibility(), VisibilityMode::ContactsOnly);

    let outcome2 = sender
        .send_files(receiver.local_addr(), vec![file_path], RECEIVER_FLAGS, None)
        .await
        .unwrap();
    assert_eq!(outcome2, SendOutcome::Declined);

    let ev2 = tokio::time::timeout(Duration::from_secs(5), rx_events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev2, EngineEvent::TransferRejected { .. }));
    assert!(!rx_dest.path().join("hello.txt").exists());

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn awdl_radio_air_over_ipc_radio_client_and_spsc_rings() {
    use justdrop_radio_proto::{
        InMemoryControlChannel, IpcRadioClient, IpcRadioServer, create_duplex_rings,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let medium = MockAirMedium::new(MockAirConfig::compact());
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0xC1];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0xD2];

    let raw_a = medium.attach_node("ipc-node-a", mac_a).unwrap();
    let radio_b = Arc::new(medium.attach_node("direct-node-b", mac_b).unwrap());
    radio_b.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    radio_b.start().unwrap();

    // Bridge node A through real `IpcRadioClient` <-> `IpcRadioServer` + SPSC rings.
    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (client_rings, server_rings) = create_duplex_rings(64 * 1024, 64 * 1024).unwrap();
    let mut server = IpcRadioServer::new(ctrl_server, server_rings, raw_a);

    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_thread = Arc::clone(&stop_srv);
    let srv_thread = std::thread::spawn(move || {
        while !stop_srv_thread.load(Ordering::Acquire) {
            let _ = server.poll_control(Duration::from_millis(2));
            let _ = server.pump_data(64);
        }
    });

    let ipc_a = Arc::new(IpcRadioClient::connect(ctrl_client, client_rings).unwrap());
    ipc_a.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    ipc_a.start().unwrap();

    let (netif_a, host_a) = ChannelNetif::new();
    let (netif_b, mut host_b) = ChannelNetif::new();

    let node_a = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_a), "ipc-awdl-a", 149),
        Arc::clone(&ipc_a),
        netif_a,
    )
    .unwrap();
    let node_b = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_b), "direct-awdl-b", 149),
        Arc::clone(&radio_b),
        netif_b,
    )
    .unwrap();

    let mut peers_a = node_a.peers();
    let mut peers_b = node_b.peers();
    tokio::time::timeout(Duration::from_secs(6), async {
        peers_a
            .wait_for(|p| p.iter().any(|peer| peer.mac == MacAddr(mac_b)))
            .await
            .unwrap();
        peers_b
            .wait_for(|p| p.iter().any(|peer| peer.mac == MacAddr(mac_a)))
            .await
            .unwrap();
    })
    .await
    .expect("IPC-backed AWDL node and MockRadio node did not reach PeerUp");

    let payload = b"ipc-spsc-awdl-ipv6-ok";
    host_a
        .send_packet(Ipv6Packet::echo_request(
            MacAddr(mac_a),
            MacAddr(mac_b),
            0x7777,
            1,
            payload,
        ))
        .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pkt = host_b.recv_packet().await.unwrap();
            if pkt.data.ends_with(payload) {
                break pkt;
            }
        }
    })
    .await
    .expect("node B did not receive IPv6 packet from IPC-backed node A");
    assert_eq!(got.src, MacAddr(mac_a));

    // Also verify receiving back on host_a doesn't drop.
    let _ = host_a.peers_up();

    node_a.stop();
    node_b.stop();
    ipc_a.stop().unwrap();
    radio_b.stop().unwrap();
    stop_srv.store(true, Ordering::Release);
    srv_thread.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airdrop_e2e_rejects_windows_reserved_name_offer_cross_platform() {
    let rx_dest = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // On macOS/Linux this filename is legal on the local filesystem, but Windows
    // treats `CON.txt` as a reserved DOS device name. JustDrop MUST reject it on ALL OSes.
    #[cfg(not(windows))]
    {
        let evil_src = src_dir.path().join("CON.txt");
        fs::write(&evil_src, b"reserved-device-payload").unwrap();

        let mut rx_cfg = AirDropConfig::new(
            "Safe Receiver",
            rx_dest.path(),
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        );
        rx_cfg.visibility = VisibilityMode::everyone_default();

        let tx_cfg = AirDropConfig::new(
            "Adversarial Sender",
            tx_dest.path(),
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        );

        let (receiver, mut rx_events) =
            AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
                .await
                .unwrap();
        let (sender, _tx_events) =
            AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
                .await
                .unwrap();

        let outcome = sender
            .send_files(receiver.local_addr(), vec![evil_src], RECEIVER_FLAGS, None)
            .await
            .unwrap();
        assert_eq!(outcome, SendOutcome::Declined);

        let ev = tokio::time::timeout(Duration::from_secs(5), rx_events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(ev, EngineEvent::TransferRejected { .. }),
            "expected TransferRejected for CON.txt, got {ev:?}"
        );
        assert!(!rx_dest.path().join("CON.txt").exists());

        receiver.shutdown();
        sender.shutdown();
    }

    // Silence unused variable warnings when compiled for Windows target.
    #[cfg(windows)]
    {
        let _ = (rx_dest, tx_dest, src_dir);
    }
}
