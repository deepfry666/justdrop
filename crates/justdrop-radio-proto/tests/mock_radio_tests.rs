use justdrop_radio_proto::{
    build_dot11_frame, BackendKind, BlockAckConfig, BlockAckDirection, ChannelBandwidth,
    FrameFlags, FrameMeta, MockAirConfig, MockAirMedium, RadioBackend, RadioError, AWDL_BSSID,
    BROADCAST_MAC,
};
use std::time::{Duration, Instant};

fn meta149() -> FrameMeta {
    FrameMeta::new(149, ChannelBandwidth::Mhz80)
}

fn bcast(src: [u8; 6], body: &[u8]) -> Vec<u8> {
    build_dot11_frame(0x00D0, BROADCAST_MAC, src, AWDL_BSSID, body)
}

#[test]
fn mock_radio_pair_bidirectional_awdl_delivery_and_stats() {
    let (node_a, node_b) = MockAirMedium::pair_with_config(MockAirConfig::compact()).unwrap();
    assert_eq!(
        node_a.capabilities().unwrap().backend_kind,
        BackendKind::Mock
    );

    let meta = meta149();
    assert!(matches!(
        node_a.send_frame(&meta, b"not-running"),
        Err(RadioError::NotRunning)
    ));
    assert_eq!(node_a.stats().unwrap().tx_drops, 1);

    node_a.start().unwrap();
    node_b.start().unwrap();
    assert!(matches!(node_a.start(), Err(RadioError::AlreadyRunning)));

    let psf = bcast(node_a.mac_address(), b"AWDL-PSF-SYNC-SEQ-1");
    let mut tx_meta = meta149();
    tx_meta.flags = FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK;
    node_a.send_frame(&tx_meta, &psf).unwrap();
    assert_eq!(node_a.try_recv_frame().unwrap(), None);

    let rx_b = node_b
        .try_recv_frame()
        .unwrap()
        .expect("node B should receive PSF");
    assert_eq!(rx_b.payload, psf);
    assert_eq!(
        (rx_b.meta.channel, rx_b.meta.bandwidth, rx_b.meta.rssi_dbm),
        (149, ChannelBandwidth::Mhz80, -42)
    );
    assert!(rx_b.meta.flags.contains(FrameFlags::AWDL_ACTION));

    let unicast = build_dot11_frame(
        0x0008,
        node_a.mac_address(),
        node_b.mac_address(),
        AWDL_BSSID,
        b"IPV6-AIRDROP-PACKET",
    );
    node_b.send_frame(&meta, &unicast).unwrap();
    assert_eq!(node_a.try_recv_frame().unwrap().unwrap().payload, unicast);

    let sa = node_a.stats().unwrap();
    assert_eq!((sa.tx_frames, sa.rx_frames), (1, 1));
    assert_eq!(
        (sa.tx_bytes, sa.rx_bytes),
        (psf.len() as u64, unicast.len() as u64)
    );

    node_a.stop().unwrap();
    node_b.stop().unwrap();
    assert!(matches!(node_a.stop(), Err(RadioError::NotRunning)));
}

#[test]
fn mock_radio_multi_channel_isolation_and_unicast_filtering() {
    let medium = MockAirMedium::new(MockAirConfig::compact());
    let n1 = medium.attach_node("ch149-a", [2, 0, 0, 0, 1, 1]).unwrap();
    let n2 = medium.attach_node("ch149-b", [2, 0, 0, 0, 1, 2]).unwrap();
    let n3 = medium.attach_node("ch44-c", [2, 0, 0, 0, 1, 3]).unwrap();
    let n4 = medium.attach_node("ch6-d", [2, 0, 0, 0, 1, 4]).unwrap();
    assert_eq!(medium.node_count(), 4);

    n1.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    n2.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    n3.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    n4.set_channel(6, ChannelBandwidth::Mhz20).unwrap();

    assert!(matches!(
        n4.set_channel(6, ChannelBandwidth::Mhz80),
        Err(RadioError::InvalidChannel { .. })
    ));
    assert!(matches!(
        n4.set_channel(999, ChannelBandwidth::Mhz20),
        Err(RadioError::InvalidChannel { .. })
    ));

    for n in [&n1, &n2, &n3, &n4] {
        n.start().unwrap();
    }

    let bcast_149 = bcast(n1.mac_address(), b"CH149");
    n1.send_frame(&meta149(), &bcast_149).unwrap();
    assert!(n2.try_recv_frame().unwrap().is_some());
    assert!(n3.try_recv_frame().unwrap().is_none());
    assert!(n4.try_recv_frame().unwrap().is_none());

    let sw = n3.stats().unwrap().channel_switches;
    n3.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(n3.stats().unwrap().channel_switches, sw + 1);

    let u2 = build_dot11_frame(
        0x0008,
        n2.mac_address(),
        n1.mac_address(),
        AWDL_BSSID,
        b"FOR-N2-ONLY",
    );
    n1.send_frame(&meta149(), &u2).unwrap();
    assert_eq!(n2.try_recv_frame().unwrap().unwrap().payload, u2);
    assert!(n3.try_recv_frame().unwrap().is_none());

    n3.set_promiscuous(true);
    n1.send_frame(&meta149(), &u2).unwrap();
    assert_eq!(n2.try_recv_frame().unwrap().unwrap().payload, u2);
    assert_eq!(n3.try_recv_frame().unwrap().unwrap().payload, u2);

    drop(n4);
    assert_eq!(medium.node_count(), 3);
}

#[test]
fn mock_radio_configurable_latency_and_deterministic_packet_loss() {
    let cfg = MockAirConfig {
        latency: Duration::from_millis(25),
        ..MockAirConfig::compact()
    };
    let (a, b) = MockAirMedium::pair_with_config(cfg).unwrap();
    a.start().unwrap();
    b.start().unwrap();

    let frame = bcast(a.mac_address(), b"DELAYED");
    let t0 = Instant::now();
    a.send_frame(&meta149(), &frame).unwrap();
    assert!(b.try_recv_frame().unwrap().is_none());

    let rx = b
        .recv_frame_timeout(Duration::from_millis(300))
        .unwrap()
        .expect("delayed frame");
    assert_eq!(rx.payload, frame);
    assert!(t0.elapsed() >= Duration::from_millis(20));

    let loss_cfg = MockAirConfig {
        packet_loss_rate: 0.25,
        seed: 0x1234_5678_9ABC_DEF0,
        ..MockAirConfig::compact()
    };
    let (tx1, rx1) = MockAirMedium::pair_with_config(loss_cfg.clone()).unwrap();
    let (tx2, rx2) = MockAirMedium::pair_with_config(loss_cfg).unwrap();
    for r in [&tx1, &rx1, &tx2, &rx2] {
        r.start().unwrap();
    }

    let meta = meta149();
    let (mut got1, mut got2) = (0usize, 0usize);
    for i in 0..200u16 {
        tx1.send_frame(&meta, &bcast(tx1.mac_address(), &i.to_le_bytes()))
            .unwrap();
        got1 += usize::from(rx1.try_recv_frame().unwrap().is_some());
        tx2.send_frame(&meta, &bcast(tx2.mac_address(), &i.to_le_bytes()))
            .unwrap();
        got2 += usize::from(rx2.try_recv_frame().unwrap().is_some());
    }
    assert_eq!(got1, got2);
    assert!((120..=180).contains(&got1));
    assert_eq!(rx1.stats().unwrap().rx_drops, (200 - got1) as u64);
}

#[test]
fn mock_radio_mac_validation_and_block_ack_management() {
    let (a, _b) = MockAirMedium::pair_with_config(MockAirConfig::compact()).unwrap();

    // Reject zero and multicast MACs.
    assert!(matches!(
        a.set_mac_address([0; 6]),
        Err(RadioError::InvalidMacAddress)
    ));
    assert!(matches!(
        a.set_mac_address([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]),
        Err(RadioError::InvalidMacAddress)
    ));

    let valid_mac = [0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01];
    a.set_mac_address(valid_mac).unwrap();
    assert_eq!(a.mac_address(), valid_mac);

    let ba = BlockAckConfig {
        peer_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        tid: 0,
        window_size: 64,
        start_seq: 1,
        direction: BlockAckDirection::Tx,
        enabled: true,
    };
    a.configure_block_ack(ba).unwrap();
    assert_eq!(a.block_ack_sessions().len(), 1);

    // Tear down Block Ack session.
    let mut delba = ba;
    delba.enabled = false;
    a.configure_block_ack(delba).unwrap();
    assert!(a.block_ack_sessions().is_empty());

    // Reject invalid TID > 15.
    let mut bad_tid = ba;
    bad_tid.tid = 16;
    assert!(a.configure_block_ack(bad_tid).is_err());
}
