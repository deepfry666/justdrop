use justdrop_radio_proto::{
    build_dot11_frame, BackendKind, BlockAckConfig, BlockAckDirection, ChannelBandwidth,
    FrameFlags, FrameMeta, MockAirConfig, MockAirMedium, RadioBackend, RadioError, AWDL_BSSID,
    BROADCAST_MAC,
};
use std::time::{Duration, Instant};

#[test]
fn mock_radio_pair_bidirectional_awdl_delivery_and_stats() {
    let (node_a, node_b) = MockAirMedium::pair_with_config(MockAirConfig::compact()).unwrap();
    assert_eq!(
        node_a.capabilities().unwrap().backend_kind,
        BackendKind::Mock
    );

    // Sending while stopped must fail and increment tx_drops.
    let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    assert!(matches!(
        node_a.send_frame(&meta, b"not-running"),
        Err(RadioError::NotRunning)
    ));
    assert_eq!(node_a.stats().unwrap().tx_drops, 1);

    node_a.start().unwrap();
    node_b.start().unwrap();
    assert!(matches!(node_a.start(), Err(RadioError::AlreadyRunning)));

    // Node A broadcasts an AWDL PSF Action frame on channel 149.
    let psf = build_dot11_frame(
        0x00D0, // Management Action frame
        BROADCAST_MAC,
        node_a.mac_address(),
        AWDL_BSSID,
        b"AWDL-PSF-SYNC-SEQ-1",
    );
    let mut tx_meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    tx_meta.flags = FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK;
    node_a.send_frame(&tx_meta, &psf).unwrap();

    // Node A does not receive its own broadcast.
    assert_eq!(node_a.try_recv_frame().unwrap(), None);

    // Node B receives the broadcast with populated RSSI/rate/timestamp.
    let rx_b = node_b
        .try_recv_frame()
        .unwrap()
        .expect("node B should receive PSF");
    assert_eq!(rx_b.payload, psf);
    assert_eq!(rx_b.meta.channel, 149);
    assert_eq!(rx_b.meta.bandwidth, ChannelBandwidth::Mhz80);
    assert_eq!(rx_b.meta.rssi_dbm, -42);
    assert!(rx_b.meta.flags.contains(FrameFlags::AWDL_ACTION));

    // Node B sends a unicast data frame back to Node A.
    let unicast = build_dot11_frame(
        0x0008, // Data frame
        node_a.mac_address(),
        node_b.mac_address(),
        AWDL_BSSID,
        b"IPV6-AIRDROP-PACKET",
    );
    node_b.send_frame(&meta, &unicast).unwrap();

    let rx_a = node_a
        .try_recv_frame()
        .unwrap()
        .expect("node A should receive unicast reply");
    assert_eq!(rx_a.payload, unicast);

    let stats_a = node_a.stats().unwrap();
    assert_eq!(stats_a.tx_frames, 1);
    assert_eq!(stats_a.rx_frames, 1);
    assert_eq!(stats_a.tx_bytes, psf.len() as u64);
    assert_eq!(stats_a.rx_bytes, unicast.len() as u64);

    node_a.stop().unwrap();
    node_b.stop().unwrap();
    assert!(matches!(node_a.stop(), Err(RadioError::NotRunning)));
}

#[test]
fn mock_radio_multi_channel_isolation_and_unicast_filtering() {
    let medium = MockAirMedium::new(MockAirConfig::compact());
    let n1 = medium
        .attach_node("ch149-a", [0x02, 0x00, 0x00, 0x00, 0x01, 0x01])
        .unwrap();
    let n2 = medium
        .attach_node("ch149-b", [0x02, 0x00, 0x00, 0x00, 0x01, 0x02])
        .unwrap();
    let n3 = medium
        .attach_node("ch44-c", [0x02, 0x00, 0x00, 0x00, 0x01, 0x03])
        .unwrap();
    let n4 = medium
        .attach_node("ch6-d", [0x02, 0x00, 0x00, 0x00, 0x01, 0x04])
        .unwrap();
    assert_eq!(medium.node_count(), 4);

    n1.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    n2.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    n3.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    n4.set_channel(6, ChannelBandwidth::Mhz20).unwrap();

    // Invalid channel/bandwidth checks (e.g., 80 MHz on 2.4 GHz ch 6, or unsupported ch 999).
    assert!(matches!(
        n4.set_channel(6, ChannelBandwidth::Mhz80),
        Err(RadioError::InvalidChannel { .. })
    ));
    assert!(matches!(
        n4.set_channel(999, ChannelBandwidth::Mhz20),
        Err(RadioError::InvalidChannel { .. })
    ));

    n1.start().unwrap();
    n2.start().unwrap();
    n3.start().unwrap();
    n4.start().unwrap();

    // Broadcast on ch 149: only n2 should receive; ch 44 (n3) and ch 6 (n4) are isolated.
    let bcast_149 = build_dot11_frame(
        0x00D0,
        BROADCAST_MAC,
        n1.mac_address(),
        AWDL_BSSID,
        b"CH149",
    );
    n1.send_frame(&FrameMeta::new(149, ChannelBandwidth::Mhz80), &bcast_149)
        .unwrap();
    assert!(n2.try_recv_frame().unwrap().is_some());
    assert!(n3.try_recv_frame().unwrap().is_none());
    assert!(n4.try_recv_frame().unwrap().is_none());

    // Tune n3 from ch 44 -> ch 149; channel_switches counter increments.
    let switches_before = n3.stats().unwrap().channel_switches;
    n3.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(n3.stats().unwrap().channel_switches, switches_before + 1);

    // Unicast from n1 -> n2 on ch 149: n2 receives, n3 (non-promiscuous) does NOT.
    let unicast_to_n2 = build_dot11_frame(
        0x0008,
        n2.mac_address(),
        n1.mac_address(),
        AWDL_BSSID,
        b"FOR-N2-ONLY",
    );
    n1.send_frame(
        &FrameMeta::new(149, ChannelBandwidth::Mhz80),
        &unicast_to_n2,
    )
    .unwrap();
    assert_eq!(n2.try_recv_frame().unwrap().unwrap().payload, unicast_to_n2);
    assert!(n3.try_recv_frame().unwrap().is_none());

    // Enable promiscuous mode on n3: now n3 sniffs unicast frames addressed to n2!
    n3.set_promiscuous(true);
    n1.send_frame(
        &FrameMeta::new(149, ChannelBandwidth::Mhz80),
        &unicast_to_n2,
    )
    .unwrap();
    assert_eq!(n2.try_recv_frame().unwrap().unwrap().payload, unicast_to_n2);
    assert_eq!(n3.try_recv_frame().unwrap().unwrap().payload, unicast_to_n2);

    // Dropping a node detaches it cleanly from MockAirMedium.
    drop(n4);
    assert_eq!(medium.node_count(), 3);
}

#[test]
fn mock_radio_configurable_latency_and_deterministic_packet_loss() {
    // 1. Latency test
    let cfg = MockAirConfig {
        latency: Duration::from_millis(25),
        ..MockAirConfig::compact()
    };
    let (a, b) = MockAirMedium::pair_with_config(cfg).unwrap();
    a.start().unwrap();
    b.start().unwrap();

    let frame = build_dot11_frame(
        0x00D0,
        BROADCAST_MAC,
        a.mac_address(),
        AWDL_BSSID,
        b"DELAYED",
    );
    let t0 = Instant::now();
    a.send_frame(&FrameMeta::new(149, ChannelBandwidth::Mhz80), &frame)
        .unwrap();

    // Immediately after send, frame should still be in flight.
    assert!(b.try_recv_frame().unwrap().is_none());

    let rx = b
        .recv_frame_timeout(Duration::from_millis(300))
        .unwrap()
        .expect("delayed frame must arrive after configured latency");
    assert_eq!(rx.payload, frame);
    assert!(
        t0.elapsed() >= Duration::from_millis(20),
        "expected >= 20ms latency, elapsed {:?}",
        t0.elapsed()
    );

    // 2. Deterministic packet-loss injection test
    let loss_cfg = MockAirConfig {
        packet_loss_rate: 0.25,
        seed: 0x1234_5678_9ABC_DEF0,
        ..MockAirConfig::compact()
    };
    let (tx1, rx1) = MockAirMedium::pair_with_config(loss_cfg.clone()).unwrap();
    let (tx2, rx2) = MockAirMedium::pair_with_config(loss_cfg).unwrap();
    tx1.start().unwrap();
    rx1.start().unwrap();
    tx2.start().unwrap();
    rx2.start().unwrap();

    let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
    let mut got1 = 0usize;
    let mut got2 = 0usize;
    for i in 0..200u16 {
        let f = build_dot11_frame(
            0x00D0,
            BROADCAST_MAC,
            tx1.mac_address(),
            AWDL_BSSID,
            &i.to_le_bytes(),
        );
        tx1.send_frame(&meta, &f).unwrap();
        if rx1.try_recv_frame().unwrap().is_some() {
            got1 += 1;
        }

        let f2 = build_dot11_frame(
            0x00D0,
            BROADCAST_MAC,
            tx2.mac_address(),
            AWDL_BSSID,
            &i.to_le_bytes(),
        );
        tx2.send_frame(&meta, &f2).unwrap();
        if rx2.try_recv_frame().unwrap().is_some() {
            got2 += 1;
        }
    }

    // Identical seed produces identical drop counts, and drops are near 25%.
    assert_eq!(got1, got2);
    assert!(
        (120..=180).contains(&got1),
        "unexpected delivered count: {got1}"
    );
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
