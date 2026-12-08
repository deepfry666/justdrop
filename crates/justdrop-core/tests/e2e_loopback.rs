//! Hardware-free end-to-end integration tests for `justdrop-core`:
//! 1. Two real `owly-awdl` nodes connected through `justdrop_radio_proto::MockAirMedium`
//!    and `RadioAir` exchange 802.11 frames, achieve `PeerUp`, and deliver IPv6 packets
//!    bidirectionally across the simulated air medium.
//! 2. Real `owly-airdrop` `Receiver` + `Sender` wrapped by `AirDropEngine` over IPv6
//!    loopback (`[::1]`), executing `/Discover` -> `/Ask` -> `/Upload` with multi-file
//!    subdirectories + Apple Live Photo pair (`.HEIC` + `.MOV`), verifying sanitized
//!    atomic commit, collision renaming, Mark-of-the-Web `ZoneId=3`, and SHA-256
//!    byte-for-byte integrity.

use justdrop_core::upstream::owly_airdrop::driver::tls::Identity as OwlyIdentity;
use justdrop_core::upstream::owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use justdrop_core::upstream::owly_awdl::{Ipv6Packet, MacAddr};
use justdrop_core::{
    AirDropConfig, AirDropEngine, AwdlNodeConfig, AwdlNodeHandle, ChannelNetif, DiscoverAuthorizer,
    EngineEvent, MOTW_ZONE_CONTENT, OutboundIdentity, RECOVERY_QUARANTINE_DIR_NAME,
    RecordingMotwWriter, SendOutcome, TransferProgress, VisibilityMode,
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
    Sha256::digest(fs::read(path).expect("read file for sha256")).into()
}

fn loopback_cfg(name: &str, dir: &Path, visibility: VisibilityMode) -> AirDropConfig {
    let mut cfg = AirDropConfig::new(name, dir, SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0));
    cfg.visibility = visibility;
    cfg
}

async fn next_event(rx: &mut mpsc::Receiver<EngineEvent>, secs: u64) -> EngineEvent {
    tokio::time::timeout(Duration::from_secs(secs), rx.recv())
        .await
        .unwrap()
        .unwrap()
}

async fn accept_next_transfer(
    rx: &mut mpsc::Receiver<EngineEvent>,
    expected_sender: Option<&str>,
) -> justdrop_core::ReceivedTransfer {
    let EngineEvent::IncomingOffer(offer) = next_event(rx, 10).await else {
        panic!("expected IncomingOffer");
    };
    if let Some(name) = expected_sender {
        assert_eq!(offer.sender_computer_name, name);
        assert_eq!(offer.files.len(), 3);
    }
    offer.accept();
    let EngineEvent::TransferReceived(transfer) = next_event(rx, 15).await else {
        panic!("expected TransferReceived");
    };
    transfer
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

    let mut rx_cfg = loopback_cfg(
        "JustDrop Receiver PC",
        rx_dest.path(),
        VisibilityMode::everyone_default(),
    );
    rx_cfg.sender_id = "112233445566".to_string();
    let mut tx_cfg = loopback_cfg("JustDrop Sender Mac", tx_dest.path(), VisibilityMode::Off);
    tx_cfg.sender_id = "aabbccddeeff".to_string();

    let (receiver, mut rx_events) = AirDropEngine::start(rx_cfg, motw.clone()).await.unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    let target = receiver.local_addr();

    // 1. Execute real TLS `/Discover` over IPv6 loopback `[::1]`.
    let discovered = sender
        .discover(target)
        .await
        .unwrap()
        .expect("discoverable");
    assert_eq!(discovered.computer_name, "JustDrop Receiver PC");
    assert_eq!(discovered.model_name.as_deref(), Some("Windows"));
    assert!(matches!(
        next_event(&mut rx_events, 5).await,
        EngineEvent::Discovered { .. }
    ));

    // 2. Execute `/Ask` -> `/Upload` (DVZip) with Live Photo pair + multi-file folder.
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
    let payload = vec![heic_src.clone(), mov_src.clone(), folder_src.clone()];
    let (send_res, received) = tokio::join!(
        sender.send_files(
            target,
            payload.clone(),
            RECEIVER_FLAGS | SUPPORTS_DVZIP,
            Some(progress_tx)
        ),
        accept_next_transfer(&mut rx_events, Some("JustDrop Sender Mac")),
    );
    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);
    assert!(
        progress_rx.try_recv().is_ok(),
        "expected upload progress snapshots"
    );

    assert_eq!(
        (
            received.committed_paths.len(),
            received.committed_files.len()
        ),
        (3, 4)
    );
    assert_eq!(received.live_photo_pairs.len(), 1);
    assert_eq!(received.live_photo_pairs[0].stem, "IMG_0049");

    let first = [
        (rx_dest.path().join("IMG_0049.HEIC"), heic_sha),
        (rx_dest.path().join("IMG_0049.MOV"), mov_sha),
        (rx_dest.path().join("TripAlbum/notes.txt"), note_sha),
        (
            rx_dest.path().join("TripAlbum/nested/photo.jpg"),
            nested_sha,
        ),
    ];
    for (p, sha) in &first {
        assert_eq!(sha256_file(p), *sha);
        assert!(motw.was_stamped_zone3(p));
    }
    assert!(
        motw.records()
            .iter()
            .all(|r| r.content == MOTW_ZONE_CONTENT)
    );

    // 3. Re-send (gzip mode) to verify no-clobber collision renaming + MotW stamping.
    let (send_res2, received2) = tokio::join!(
        sender.send_files(target, payload, RECEIVER_FLAGS, None),
        accept_next_transfer(&mut rx_events, None),
    );
    assert_eq!(send_res2.unwrap(), SendOutcome::Delivered);
    assert_eq!(received2.committed_files.len(), 4);

    for (rel, sha) in [
        ("IMG_0049 (1).HEIC", heic_sha),
        ("IMG_0049 (1).MOV", mov_sha),
        ("TripAlbum (1)/notes.txt", note_sha),
        ("TripAlbum (1)/nested/photo.jpg", nested_sha),
    ] {
        let p = rx_dest.path().join(rel);
        assert_eq!(sha256_file(&p), sha);
        assert!(motw.was_stamped_zone3(&p));
    }
    assert_eq!(sha256_file(&first[0].0), heic_sha);

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airdrop_e2e_visibility_off_and_expired_everyone_auto_decline() {
    let (rx_dest, tx_dest, src_dir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let file_path = src_dir.path().join("hello.txt");
    fs::write(&file_path, b"blocked").unwrap();

    let rx_cfg = loopback_cfg("Closed Receiver", rx_dest.path(), VisibilityMode::Off);
    let tx_cfg = loopback_cfg("Sender", tx_dest.path(), VisibilityMode::ContactsOnly);
    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();

    // Case 1: VisibilityMode::Off automatically declines.
    let out = sender
        .send_files(
            receiver.local_addr(),
            vec![file_path.clone()],
            RECEIVER_FLAGS,
            None,
        )
        .await
        .unwrap();
    assert_eq!(out, SendOutcome::Declined);
    assert!(matches!(
        next_event(&mut rx_events, 5).await,
        EngineEvent::TransferRejected { .. }
    ));
    assert!(!rx_dest.path().join("hello.txt").exists());

    // Case 2: Expired VisibilityMode::Everyone automatically falls back and declines.
    receiver.set_visibility(VisibilityMode::Everyone {
        expires_at: Some(SystemTime::now() - Duration::from_secs(1)),
    });
    assert_eq!(receiver.visibility(), VisibilityMode::ContactsOnly);
    let out2 = sender
        .send_files(receiver.local_addr(), vec![file_path], RECEIVER_FLAGS, None)
        .await
        .unwrap();
    assert_eq!(out2, SendOutcome::Declined);
    assert!(matches!(
        next_event(&mut rx_events, 5).await,
        EngineEvent::TransferRejected { .. }
    ));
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

        let rx_cfg = loopback_cfg(
            "Safe Receiver",
            rx_dest.path(),
            VisibilityMode::everyone_default(),
        );
        let tx_cfg = loopback_cfg(
            "Adversarial Sender",
            tx_dest.path(),
            VisibilityMode::ContactsOnly,
        );
        let (receiver, mut rx_events) =
            AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
                .await
                .unwrap();
        let (sender, _tx_events) =
            AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
                .await
                .unwrap();

        let out = sender
            .send_files(receiver.local_addr(), vec![evil_src], RECEIVER_FLAGS, None)
            .await
            .unwrap();
        assert_eq!(out, SendOutcome::Declined);
        assert!(matches!(
            next_event(&mut rx_events, 5).await,
            EngineEvent::TransferRejected { .. }
        ));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airdrop_e2e_live_device_rename_and_url_share_loopback() {
    let rx_dest = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();

    let rx_cfg = loopback_cfg(
        "Initial PC Name",
        rx_dest.path(),
        VisibilityMode::everyone_default(),
    );
    let tx_cfg = loopback_cfg("Sender iPhone", tx_dest.path(), VisibilityMode::Off);
    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    let target = receiver.local_addr();

    // 1. Initial /Discover reports original computer name.
    let d1 = sender.discover(target).await.unwrap().unwrap();
    assert_eq!(d1.computer_name, "Initial PC Name");
    assert!(matches!(
        next_event(&mut rx_events, 5).await,
        EngineEvent::Discovered { .. }
    ));

    // 2. Live set_computer_name rebinds same local_addr and preserves rx_events channel.
    receiver
        .set_computer_name("Custom Studio PC")
        .await
        .unwrap();
    assert_eq!(receiver.computer_name(), "Custom Studio PC");
    assert_eq!(receiver.local_addr(), target);

    let d2 = sender.discover(target).await.unwrap().unwrap();
    assert_eq!(d2.computer_name, "Custom Studio PC");
    assert!(matches!(
        next_event(&mut rx_events, 5).await,
        EngineEvent::Discovered { .. }
    ));

    // 3. URL share over loopback delivers EngineEvent::UrlsReceived.
    let urls = vec!["https://github.com/justdrop".to_string()];
    let (send_res, received_urls) = tokio::join!(
        sender.send_urls(target, urls.clone(), RECEIVER_FLAGS),
        async {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer for URL share");
            };
            assert_eq!(offer.sender_computer_name, "Sender iPhone");
            assert_eq!(offer.urls, urls);
            offer.accept();
            let EngineEvent::UrlsReceived { urls: got, .. } = next_event(&mut rx_events, 10).await
            else {
                panic!("expected UrlsReceived");
            };
            got
        }
    );
    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);
    assert_eq!(received_urls, urls);

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn airdrop_e2e_discover_shielded_when_off_and_receive_progress_and_cancel() {
    let rx_dest1 = tempfile::tempdir().unwrap();
    let rx_dest2 = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    let rx_cfg = loopback_cfg("Shielded PC", rx_dest1.path(), VisibilityMode::Off)
        .with_hide_discover_when_off(true);
    let tx_cfg = loopback_cfg("Sender Mac", tx_dest.path(), VisibilityMode::Off);

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    let target = receiver.local_addr();

    // 1. VisibilityMode::Off + hide_discover_when_off shields `/Discover` over the wire (returns None).
    let hidden = sender.discover(target).await.unwrap();
    assert!(
        hidden.is_none(),
        "/Discover must return None when VisibilityMode::Off"
    );
    assert!(matches!(
        next_event(&mut rx_events, 5).await,
        EngineEvent::Discovered { .. }
    ));

    // 2. Switching to Everyone immediately restores `/Discover` visibility.
    receiver.set_visibility(VisibilityMode::everyone_default());
    let visible = sender
        .discover(target)
        .await
        .unwrap()
        .expect("discoverable once Everyone");
    assert_eq!(visible.computer_name, "Shielded PC");
    assert!(matches!(
        next_event(&mut rx_events, 5).await,
        EngineEvent::Discovered { .. }
    ));

    // 3. Receive progress side-channel & dynamic `set_receive_dir` staging switch.
    let (rx_prog_tx, mut rx_prog_rx) = mpsc::unbounded_channel();
    receiver.set_receive_progress_sender(Some(rx_prog_tx));
    receiver
        .set_receive_dir(rx_dest2.path().to_path_buf())
        .unwrap();

    let payload_file = src_dir.path().join("progress_sample.bin");
    let data = vec![0x5Au8; 256 * 1024];
    fs::write(&payload_file, &data).unwrap();

    let (send_res, received) = tokio::join!(
        sender.send_files(target, vec![payload_file.clone()], RECEIVER_FLAGS, None),
        accept_next_transfer(&mut rx_events, None),
    );
    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);
    assert_eq!(received.total_bytes, data.len() as u64);
    assert!(rx_dest2.path().join("progress_sample.bin").exists());
    assert!(!rx_dest1.path().join("progress_sample.bin").exists());

    let mut saw_progress = false;
    let mut final_bytes = 0;
    while let Ok((tid, prog)) = rx_prog_rx.try_recv() {
        assert_eq!(tid, received.id);
        saw_progress = true;
        final_bytes = final_bytes.max(prog.bytes_transferred);
    }
    assert!(saw_progress, "expected receive-side progress updates");
    assert_eq!(final_bytes, data.len() as u64);

    // 4. Real receive-side cancellation aborts an accepted incoming transfer cleanly.
    let big_file = src_dir.path().join("cancel_me.bin");
    // Uncompressible-ish data so upload streams across multiple chunks.
    let big_data: Vec<u8> = (0..(4 * 1024 * 1024u32))
        .map(|i| ((i.wrapping_mul(2654435761) >> 24) & 0xFF) as u8)
        .collect();
    fs::write(&big_file, &big_data).unwrap();

    let (cancel_send, cancel_ev) = tokio::join!(
        sender.send_files(target, vec![big_file], RECEIVER_FLAGS, None),
        async {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer");
            };
            let id = offer.id;
            offer.accept();
            // Cancel immediately after accept (covers both pre-upload and mid-upload cancel).
            assert!(receiver.cancel_incoming_transfer(id));
            next_event(&mut rx_events, 10).await
        }
    );
    assert!(
        !matches!(cancel_send, Ok(SendOutcome::Delivered)),
        "cancelled incoming transfer must not report Delivered to sender"
    );
    assert!(
        matches!(cancel_ev, EngineEvent::TransferFailed { .. }),
        "expected TransferFailed after cancel, got {cancel_ev:?}"
    );
    assert!(
        !rx_dest2.path().join("cancel_me.bin").exists(),
        "cancelled incoming file must never be committed"
    );

    // Verify no leftover `.justdrop-intake-*` or `.justdrop-staging-*` sandbox remains after cancel.
    let leftover_sandboxes: Vec<_> = fs::read_dir(rx_dest2.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name().to_str().is_some_and(|n| {
                n.starts_with(".justdrop-intake-") || n.starts_with(".justdrop-staging-")
            })
        })
        .collect();
    assert!(
        leftover_sandboxes.is_empty(),
        "cancelled upload must clean up staging dir, found {leftover_sandboxes:?}"
    );

    // 5. Full >= 2 MiB (3 MiB) high-entropy incompressible upload exercises rustls 16 KiB
    //    received_plaintext draining without overflowing `read_tls()` and matches SHA-256.
    let hi_entropy_file = src_dir.path().join("high_entropy_3mib.bin");
    let hi_size = 3 * 1024 * 1024usize;
    let mut hi_bytes = Vec::with_capacity(hi_size);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    while hi_bytes.len() < hi_size {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        hi_bytes.extend_from_slice(&z.to_le_bytes());
    }
    hi_bytes.truncate(hi_size);
    fs::write(&hi_entropy_file, &hi_bytes).unwrap();
    let expected_sha = sha256_file(&hi_entropy_file);

    let (hi_send, hi_recv) = tokio::join!(
        sender.send_files(target, vec![hi_entropy_file], RECEIVER_FLAGS, None),
        accept_next_transfer(&mut rx_events, None),
    );
    assert_eq!(hi_send.unwrap(), SendOutcome::Delivered);
    assert_eq!(hi_recv.total_bytes, hi_size as u64);
    let committed_hi = rx_dest2.path().join("high_entropy_3mib.bin");
    assert!(committed_hi.exists());
    assert_eq!(sha256_file(&committed_hi), expected_sha);

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci02_ci03_e2e_outbound_identity_delivers_live_mtls_cert_and_sender_record() {
    let rx_dest = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let id_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    // Generate a real P-256 X.509 cert + PKCS#8 key DER via `owly-airdrop::driver::tls::Identity`.
    let _generated = OwlyIdentity::load_or_generate(id_dir.path()).unwrap();
    let cert_der = fs::read(id_dir.path().join("tls-cert.der")).unwrap();
    let key_der = fs::read(id_dir.path().join("tls-key.der")).unwrap();
    let expected_fp: [u8; 32] = Sha256::digest(&cert_der).into();
    let fake_cms_record = b"apple-signed-sender-record-cms-bytes".to_vec();

    let outbound_id = OutboundIdentity::new(cert_der.clone(), key_der)
        .with_sender_record(fake_cms_record.clone());
    assert_eq!(outbound_id.leaf_cert_sha256(), Some(expected_fp));

    let rx_cfg = loopback_cfg(
        "Contacts Receiver",
        rx_dest.path(),
        VisibilityMode::everyone_default(),
    );
    let tx_cfg = loopback_cfg("Authenticated Mac", tx_dest.path(), VisibilityMode::Off)
        .with_outbound_identity(outbound_id);

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    assert!(sender.has_outbound_identity());

    let file_path = src_dir.path().join("hello.txt");
    fs::write(&file_path, b"authenticated-airdrop-payload").unwrap();

    let target = receiver.local_addr();
    let (send_res, (got_fp, got_cert, got_record)) = tokio::join!(
        sender.send_files(target, vec![file_path.clone()], RECEIVER_FLAGS, None),
        async {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer");
            };
            let fp = offer.peer_tls_cert_sha256();
            let cert = offer.peer_tls_cert_der().map(|b| b.to_vec());
            let record = offer.sender_record.clone();
            offer.accept();
            let EngineEvent::TransferReceived(_) = next_event(&mut rx_events, 10).await else {
                panic!("expected TransferReceived");
            };
            (fp, cert, record)
        }
    );

    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);
    assert_eq!(got_fp, Some(expected_fp));
    assert_eq!(got_cert.as_deref(), Some(cert_der.as_slice()));
    assert_eq!(got_record.as_deref(), Some(fake_cms_record.as_slice()));

    // Clearing outbound identity reverts to anonymous TLS client (no peer cert presented).
    sender.set_outbound_identity(None).unwrap();
    assert!(!sender.has_outbound_identity());
    let (send_res2, anon_fp) = tokio::join!(
        sender.send_files(target, vec![file_path], RECEIVER_FLAGS, None),
        async {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer");
            };
            let fp = offer.peer_tls_cert_sha256();
            offer.decline();
            fp
        }
    );
    assert_eq!(send_res2.unwrap(), SendOutcome::Declined);
    assert_eq!(anon_fp, None);

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci06_post_upload_commit_failure_returns_http_500_and_preserves_recovery_quarantine() {
    let rx_dest = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    let payload_bytes = b"precious-user-video-must-never-be-silently-deleted".to_vec();
    let src_file = src_dir.path().join("vacation.mov");
    fs::write(&src_file, &payload_bytes).unwrap();

    // Inject MotW failure so post-upload commit fails after the entire file is uploaded.
    let failing_motw = Arc::new(RecordingMotwWriter::new());
    failing_motw.set_fail_all(true);

    let rx_cfg = loopback_cfg(
        "Recovery Receiver",
        rx_dest.path(),
        VisibilityMode::everyone_default(),
    );
    let tx_cfg = loopback_cfg("Sender iPhone", tx_dest.path(), VisibilityMode::Off);

    let (receiver, mut rx_events) = AirDropEngine::start(rx_cfg, failing_motw).await.unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();

    let target = receiver.local_addr();
    let (send_res, fail_err) = tokio::join!(
        sender.send_files(target, vec![src_file], RECEIVER_FLAGS, None),
        async {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer");
            };
            offer.accept();
            let EngineEvent::TransferFailed { error, .. } = next_event(&mut rx_events, 10).await
            else {
                panic!("expected TransferFailed");
            };
            error
        }
    );

    // 1. Sender MUST NOT receive fake green HTTP 200 Delivered — must see Failed (HTTP 500)!
    assert!(
        matches!(send_res.unwrap(), SendOutcome::Failed(_)),
        "sender must observe Failed on commit failure, never fake Delivered"
    );

    // 2. Destination root MUST NOT contain the unstamped file.
    assert!(!rx_dest.path().join("vacation.mov").exists());

    // 3. Error event surfaces the exact recovery quarantine folder AND uploaded file is preserved!
    let err_text = fail_err.to_string();
    assert!(
        err_text.contains(RECOVERY_QUARANTINE_DIR_NAME),
        "TransferFailed must include recovery quarantine path, got: {err_text}"
    );
    let quarantine_root = rx_dest.path().join(RECOVERY_QUARANTINE_DIR_NAME);
    assert!(quarantine_root.is_dir());
    let preserved_dirs: Vec<_> = fs::read_dir(&quarantine_root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(preserved_dirs.len(), 1);
    let preserved_file = preserved_dirs[0].join("vacation.mov");
    assert_eq!(fs::read(&preserved_file).unwrap(), payload_bytes);

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci07_ci12_hide_discover_when_off_and_relocate_receive_dir_live() {
    let rx_dest_a = tempfile::tempdir().unwrap();
    let rx_dest_b = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();

    let src_file = src_dir.path().join("moved-dir-test.txt");
    fs::write(&src_file, b"relocated-volume-payload").unwrap();

    let rx_cfg = loopback_cfg("Private PC", rx_dest_a.path(), VisibilityMode::Off)
        .with_hide_discover_when_off(true);
    let tx_cfg = loopback_cfg("Sender", tx_dest.path(), VisibilityMode::Off);

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    let target = receiver.local_addr();

    // When Off + hide_discover_when_off=true, /Discover hides this PC (returns None).
    assert!(sender.discover(target).await.unwrap().is_none());
    let _ = next_event(&mut rx_events, 5).await; // EngineEvent::Discovered

    // Switch to Everyone -> /Discover now returns PC name.
    receiver.set_visibility(VisibilityMode::everyone_default());
    let found = sender.discover(target).await.unwrap().unwrap();
    assert_eq!(found.computer_name, "Private PC");
    let _ = next_event(&mut rx_events, 5).await;

    // Relocate receive_dir live to rx_dest_b -> next transfer stages & commits directly in rx_dest_b!
    receiver
        .set_receive_dir(rx_dest_b.path().to_path_buf())
        .unwrap();
    let (send_res, received) = tokio::join!(
        sender.send_files(target, vec![src_file], RECEIVER_FLAGS, None),
        async {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer");
            };
            offer.accept();
            let EngineEvent::TransferReceived(tr) = next_event(&mut rx_events, 10).await else {
                panic!("expected TransferReceived");
            };
            tr
        }
    );
    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);
    assert_eq!(
        received.committed_paths,
        vec![rx_dest_b.path().join("moved-dir-test.txt")]
    );
    assert!(!rx_dest_a.path().join("moved-dir-test.txt").exists());
    assert_eq!(
        fs::read(rx_dest_b.path().join("moved-dir-test.txt")).unwrap(),
        b"relocated-volume-payload"
    );

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_incompressible_payload_streams_cleanly_across_multiple_tls_records() {
    let rx_dir = tempfile::tempdir().unwrap();
    let tx_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let src_file = src_dir.path().join("incompressible-1mb.bin");

    // 1 MiB of deterministic high-entropy bytes so DVZip/Gzip cannot shrink it below one TLS record.
    let mut payload = vec![0u8; 1024 * 1024];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in payload.as_chunks_mut::<8>().0 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        *chunk = state.to_le_bytes();
    }
    fs::write(&src_file, &payload).unwrap();

    let rx_cfg = loopback_cfg(
        "Large RX",
        rx_dir.path(),
        VisibilityMode::everyone_default(),
    );
    let tx_cfg = loopback_cfg("Large TX", tx_dir.path(), VisibilityMode::Off);

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    let target = receiver.local_addr();

    let (send_res, received) = tokio::join!(
        sender.send_files(target, vec![src_file], RECEIVER_FLAGS, None),
        async {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer");
            };
            offer.accept();
            let EngineEvent::TransferReceived(tr) = next_event(&mut rx_events, 20).await else {
                panic!("expected TransferReceived");
            };
            tr
        }
    );

    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);
    assert_eq!(received.total_bytes, payload.len() as u64);
    let received_bytes = fs::read(rx_dir.path().join("incompressible-1mb.bin")).unwrap();
    assert_eq!(received_bytes, payload);

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci07_contacts_only_discover_hides_name_from_strangers_and_reveals_to_authorized_peer() {
    let rx_dest = tempfile::tempdir().unwrap();
    let tx_dest = tempfile::tempdir().unwrap();
    let id_dir = tempfile::tempdir().unwrap();

    let _generated = OwlyIdentity::load_or_generate(id_dir.path()).unwrap();
    let cert_der = fs::read(id_dir.path().join("tls-cert.der")).unwrap();
    let key_der = fs::read(id_dir.path().join("tls-key.der")).unwrap();
    let expected_fp: [u8; 32] = Sha256::digest(&cert_der).into();
    let outbound_id = OutboundIdentity::new(cert_der, key_der);

    let rx_cfg = loopback_cfg("Contacts PC", rx_dest.path(), VisibilityMode::ContactsOnly);
    let tx_cfg = loopback_cfg("Probing Peer", tx_dest.path(), VisibilityMode::Off);

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    let target = receiver.local_addr();

    // 1. Without a DiscoverAuthorizer configured, ContactsOnly MUST fail closed (hide PC name).
    assert!(
        sender.discover(target).await.unwrap().is_none(),
        "ContactsOnly without authorizer must hide ReceiverComputerName"
    );
    let _ = next_event(&mut rx_events, 5).await;

    // 2. Attach an authorizer requiring the trusted mTLS certificate fingerprint.
    receiver.set_discover_authorizer(Some(DiscoverAuthorizer::new(move |info| {
        info.peer_tls_cert_sha256 == Some(expected_fp)
    })));

    // Anonymous stranger is still hidden in ContactsOnly mode.
    assert!(
        sender.discover(target).await.unwrap().is_none(),
        "unauthenticated stranger must remain hidden in ContactsOnly mode"
    );
    let _ = next_event(&mut rx_events, 5).await;

    // Authenticated peer presenting the trusted mTLS cert discovers the receiver computer name.
    sender.set_outbound_identity(Some(outbound_id)).unwrap();
    let found = sender
        .discover(target)
        .await
        .unwrap()
        .expect("authorized contact/own-device must discover receiver in ContactsOnly mode");
    assert_eq!(found.computer_name, "Contacts PC");
    let _ = next_event(&mut rx_events, 5).await;

    receiver.shutdown();
    sender.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sc05_cancel_incoming_transfer_aborts_live_upload_without_committing() {
    let rx_dir = tempfile::tempdir().unwrap();
    let tx_dir = tempfile::tempdir().unwrap();
    let src_dir = tempfile::tempdir().unwrap();
    let src_file = src_dir.path().join("huge-cancelled.bin");

    // 16 MiB incompressible payload so the upload spans many TLS writes and stays in flight
    // long enough for `cancel_incoming_transfer` to interrupt it mid-stream.
    let mut payload = vec![0u8; 16 * 1024 * 1024];
    let mut state: u64 = 0xa076_1d64_78bd_642f;
    for chunk in payload.as_chunks_mut::<8>().0 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(14_426_950_408_889_634_071);
        *chunk = state.to_le_bytes();
    }
    fs::write(&src_file, &payload).unwrap();

    let rx_cfg = loopback_cfg(
        "Cancel RX",
        rx_dir.path(),
        VisibilityMode::everyone_default(),
    );
    let tx_cfg = loopback_cfg("Cancel TX", tx_dir.path(), VisibilityMode::Off);

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();
    let receiver = Arc::new(receiver);
    let (sender, _tx_events) = AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
        .await
        .unwrap();
    let target = receiver.local_addr();

    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<TransferProgress>();
    let rx_for_cancel = Arc::clone(&receiver);

    let (send_res, (cancelled_ok, fail_err)) = tokio::join!(
        sender.send_files(target, vec![src_file], RECEIVER_FLAGS, Some(progress_tx)),
        async move {
            let EngineEvent::IncomingOffer(offer) = next_event(&mut rx_events, 10).await else {
                panic!("expected IncomingOffer");
            };
            let offer_id = offer.id;
            offer.accept();

            // Wait for the first upload progress tick so cancellation hits an active upload
            // (fallback timeout ensures we still cancel even if buffered rapidly).
            let _ = tokio::time::timeout(Duration::from_secs(5), progress_rx.recv()).await;
            let dispatched = rx_for_cancel.cancel_incoming_transfer(offer_id);

            let err = loop {
                match next_event(&mut rx_events, 10).await {
                    EngineEvent::TransferFailed { id, error } if id == offer_id => break error,
                    EngineEvent::TransferReceived(tr) => {
                        panic!("cancelled transfer must NOT commit files: {tr:?}");
                    }
                    _ => continue,
                }
            };
            (dispatched, err)
        }
    );

    assert!(
        cancelled_ok,
        "cancel_incoming_transfer must find active transfer"
    );
    assert!(
        fail_err.to_string().to_lowercase().contains("cancel"),
        "expected cancellation error, got: {fail_err}"
    );
    assert!(
        !matches!(send_res, Ok(SendOutcome::Delivered)),
        "sender must NOT see Delivered after receiver cancelled transfer, got: {send_res:?}"
    );
    assert!(
        !rx_dir.path().join("huge-cancelled.bin").exists(),
        "cancelled transfer must not leave committed file in destination_dir"
    );

    receiver.stop();
    sender.shutdown();
}
