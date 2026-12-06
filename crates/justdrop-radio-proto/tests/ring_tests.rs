use justdrop_radio_proto::{
    create_default_duplex_rings, ChannelBandwidth, FrameFlags, FrameMeta, RadioError, ShmRegion,
    DEFAULT_RING_CAPACITY, FRAME_HEADER_SIZE, MAX_FRAME_PAYLOAD_LEN, MIN_RING_CAPACITY,
};
use std::thread;
use std::time::Duration;

#[test]
fn default_duplex_rings_are_4_mib_each() {
    assert_eq!(DEFAULT_RING_CAPACITY, 4 * 1024 * 1024);
    let (svc, radio) = create_default_duplex_rings().unwrap();
    assert_eq!(svc.tx.capacity(), DEFAULT_RING_CAPACITY);
    assert_eq!(svc.rx.capacity(), DEFAULT_RING_CAPACITY);
    assert_eq!(radio.tx.capacity(), DEFAULT_RING_CAPACITY);
    assert_eq!(radio.rx.capacity(), DEFAULT_RING_CAPACITY);
}

#[test]
fn rejects_invalid_ring_capacities() {
    assert!(matches!(
        ShmRegion::create_in_memory(0),
        Err(RadioError::InvalidRingLayout(_))
    ));
    assert!(matches!(
        ShmRegion::create_in_memory(MIN_RING_CAPACITY - 1),
        Err(RadioError::InvalidRingLayout(_))
    ));
    assert!(matches!(
        ShmRegion::create_in_memory(3000),
        Err(RadioError::InvalidRingLayout(_))
    ));
}

#[test]
fn spsc_wrap_around_zero_copy_and_no_tearing() {
    // Use a 1024-byte ring to force frequent header and payload wrap-arounds.
    let (mut prod, mut cons) = ShmRegion::create_in_memory(1024).unwrap().split();
    let mut saw_wrapped_payload = false;
    let mut saw_contiguous_payload = false;

    for i in 0..200u64 {
        let len = ((i as usize * 37) % 211) + 1;
        let payload: Vec<u8> = (0..len)
            .map(|b| ((i as usize + b * 13) & 0xFF) as u8)
            .collect();

        let mut meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
        meta.timestamp_us = 1_000_000 + i;
        meta.rssi_dbm = -45;
        meta.rate_mbps = 866;
        meta.flags = FrameFlags::VHT | FrameFlags::SHORT_GI;

        // Test scattered push (split payload into 2 slices) on odd iterations.
        if i % 2 == 1 {
            let mid = len / 2;
            prod.try_push_slices(&meta, &[&payload[..mid], &payload[mid..]])
                .unwrap();
        } else {
            prod.try_push(&meta, &payload).unwrap();
        }

        let got = cons
            .consume_with(|rx_meta, p1, p2| {
                if !p2.is_empty() {
                    saw_wrapped_payload = true;
                } else {
                    saw_contiguous_payload = true;
                }
                let mut reassembled = Vec::with_capacity(p1.len() + p2.len());
                reassembled.extend_from_slice(p1);
                reassembled.extend_from_slice(p2);
                (rx_meta, reassembled)
            })
            .unwrap()
            .expect("frame must be immediately available");

        assert_eq!(got.0.timestamp_us, meta.timestamp_us);
        assert_eq!(got.0.channel, 149);
        assert_eq!(got.0.bandwidth, ChannelBandwidth::Mhz80);
        assert_eq!(got.0.rssi_dbm, -45);
        assert_eq!(got.0.rate_mbps, 866);
        assert_eq!(got.0.flags, FrameFlags::VHT | FrameFlags::SHORT_GI);
        assert_eq!(got.0.payload_len as usize, len);
        assert_eq!(got.1, payload);
    }

    assert!(saw_wrapped_payload, "expected at least one wrapped payload");
    assert!(
        saw_contiguous_payload,
        "expected at least one contiguous payload"
    );

    let stats = prod.stats();
    assert_eq!(stats.pushed_frames, 200);
    assert_eq!(stats.popped_frames, 200);
    assert_eq!(stats.used_bytes, 0);
    assert_eq!(stats.free_bytes, 1024);
    assert_eq!(stats.drop_count, 0);
    assert_eq!(stats.corrupt_count, 0);
}

#[test]
fn full_ring_backpressure_and_recovery() {
    let (mut prod, mut cons) = ShmRegion::create_in_memory(1024).unwrap().split();
    let meta = FrameMeta::new(6, ChannelBandwidth::Mhz20);
    // Each record = 32 header + 224 payload = 256 bytes -> exactly 4 records fit in 1024 bytes.
    let payload = vec![0xABu8; 224];

    for _ in 0..4 {
        prod.try_push(&meta, &payload).unwrap();
    }
    assert_eq!(prod.stats().used_bytes, 1024);
    assert_eq!(prod.stats().free_bytes, 0);

    // 5th push must fail with RingFull and bump drop/overrun counters.
    assert!(matches!(
        prod.try_push(&meta, &payload),
        Err(RadioError::RingFull)
    ));
    assert!(matches!(
        prod.try_push(&meta, &payload),
        Err(RadioError::RingFull)
    ));
    let st = prod.stats();
    assert_eq!(st.drop_count, 2);
    assert_eq!(st.overrun_count, 2);
    assert_eq!(st.pushed_frames, 4);

    // Pop 1 frame -> room opens for 1 new frame.
    let mut reuse = Vec::new();
    let popped = cons.try_pop_into(&mut reuse).unwrap().unwrap();
    assert_eq!(popped.payload_len, 224);
    assert_eq!(reuse, payload);

    prod.try_push(&meta, &payload).unwrap();
    assert_eq!(prod.stats().pushed_frames, 5);

    // Drain remaining 4 frames cleanly.
    for _ in 0..4 {
        let f = cons.try_pop().unwrap().unwrap();
        assert_eq!(f.payload, payload);
    }
    assert_eq!(cons.try_pop().unwrap(), None);
    assert_eq!(cons.stats().used_bytes, 0);
}

#[test]
fn rejects_oversized_frame_for_ring_and_protocol() {
    let (mut prod, _cons) = ShmRegion::create_in_memory(1024).unwrap().split();
    let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);

    // Too large for a 1024-byte ring (needs > 1024 - 32 bytes).
    let too_big_for_ring = vec![0u8; 1024 - FRAME_HEADER_SIZE + 1];
    assert!(matches!(
        prod.try_push(&meta, &too_big_for_ring),
        Err(RadioError::FrameTooLarge { .. })
    ));

    // Too large for protocol ceiling even on 4 MiB ring.
    let (mut big_prod, _big_cons) = ShmRegion::create_default().unwrap().split();
    let too_big_global = vec![0u8; MAX_FRAME_PAYLOAD_LEN + 1];
    assert!(matches!(
        big_prod.try_push(&meta, &too_big_global),
        Err(RadioError::FrameTooLarge { .. })
    ));
}

#[test]
fn named_shm_region_create_and_open_roundtrip() {
    let name = format!("justdrop-test-ring-{}", std::process::id());
    let creator = ShmRegion::create_named(&name, 4096).unwrap();

    // Creating a duplicate live mapping with the same name must fail instead of wiping the header.
    assert!(matches!(
        ShmRegion::create_named(&name, 4096),
        Err(RadioError::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists
    ));

    let opener = ShmRegion::open_named(&name).unwrap();

    let mut prod = creator.into_producer();
    let mut cons = opener.into_consumer();

    let meta = FrameMeta::new(44, ChannelBandwidth::Mhz40);
    prod.try_push(&meta, b"cross-endpoint-frame").unwrap();

    let rx = cons.try_pop().unwrap().unwrap();
    assert_eq!(rx.meta.channel, 44);
    assert_eq!(rx.meta.bandwidth, ChannelBandwidth::Mhz40);
    assert_eq!(rx.payload, b"cross-endpoint-frame");
}

#[test]
fn concurrent_spsc_stress_20k_variable_frames_with_wrap_and_backpressure() {
    const TOTAL_FRAMES: usize = 20_000;
    // Deliberately compact 16 KiB ring forces hundreds of wrap-arounds and backpressure contention.
    let (mut prod, mut cons) = ShmRegion::create_in_memory(16 * 1024).unwrap().split();

    let producer_handle = thread::spawn(move || {
        let mut backpressure_retries = 0u64;
        for seq in 0..TOTAL_FRAMES {
            // Mix of 0-byte, tiny unaligned, medium, and 2 KiB frames.
            let len = match seq % 11 {
                0 => 0,
                1 => 1,
                2 => 7,
                3 => 31,
                4 => 64,
                5 => 127,
                6 => 513,
                7 => 1024,
                8 => 1500,
                9 => 2047,
                _ => (seq * 29) % 1400,
            };

            let mut payload = vec![0u8; len];
            for (idx, byte) in payload.iter_mut().enumerate() {
                *byte = ((seq.wrapping_mul(31).wrapping_add(idx * 17)) & 0xFF) as u8;
            }

            let mut meta = FrameMeta::new(
                match seq % 3 {
                    0 => 6,
                    1 => 44,
                    _ => 149,
                },
                match seq % 3 {
                    0 => ChannelBandwidth::Mhz20,
                    1 => ChannelBandwidth::Mhz40,
                    _ => ChannelBandwidth::Mhz80,
                },
            );
            meta.timestamp_us = seq as u64;
            meta.rate_mbps = (seq % 1200) as u16;
            meta.rssi_dbm = -((seq % 70 + 20) as i8);
            meta.flags = FrameFlags::from_bits((seq as u32) & 0xFF);

            loop {
                match prod.try_push(&meta, &payload) {
                    Ok(()) => break,
                    Err(RadioError::RingFull) => {
                        backpressure_retries += 1;
                        thread::yield_now();
                    }
                    Err(e) => panic!("unexpected producer error at seq {seq}: {e}"),
                }
            }
        }
        (prod.stats(), backpressure_retries)
    });

    let consumer_handle = thread::spawn(move || {
        let mut received = 0usize;
        let mut buf = Vec::with_capacity(2048);
        while received < TOTAL_FRAMES {
            match cons.try_pop_into(&mut buf) {
                Ok(Some(meta)) => {
                    assert_eq!(meta.timestamp_us, received as u64);
                    let expected_len = match received % 11 {
                        0 => 0,
                        1 => 1,
                        2 => 7,
                        3 => 31,
                        4 => 64,
                        5 => 127,
                        6 => 513,
                        7 => 1024,
                        8 => 1500,
                        9 => 2047,
                        _ => (received * 29) % 1400,
                    };
                    assert_eq!(buf.len(), expected_len);
                    assert_eq!(meta.payload_len as usize, expected_len);
                    for (idx, &byte) in buf.iter().enumerate() {
                        let expected =
                            ((received.wrapping_mul(31).wrapping_add(idx * 17)) & 0xFF) as u8;
                        assert_eq!(
                            byte, expected,
                            "payload mismatch at frame {received} byte {idx}"
                        );
                    }
                    received += 1;
                }
                Ok(None) => thread::yield_now(),
                Err(e) => panic!("unexpected consumer error at frame {received}: {e}"),
            }
        }
        cons.stats()
    });

    let (prod_stats, retries) = producer_handle.join().unwrap();
    let cons_stats = consumer_handle.join().unwrap();

    assert_eq!(prod_stats.pushed_frames, TOTAL_FRAMES as u64);
    assert_eq!(cons_stats.popped_frames, TOTAL_FRAMES as u64);
    assert_eq!(prod_stats.pushed_bytes, cons_stats.popped_bytes);
    assert_eq!(cons_stats.corrupt_count, 0);
    assert_eq!(cons_stats.used_bytes, 0);
    assert_eq!(prod_stats.drop_count, retries);
}

#[test]
fn wait_pop_wakes_on_producer_push() {
    let (mut prod, mut cons) = ShmRegion::create_default().unwrap().split();

    let producer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);
        prod.try_push(&meta, b"wakeup-signal-test").unwrap();
    });

    let frame = cons
        .wait_pop(Duration::from_secs(2))
        .unwrap()
        .expect("consumer should wake up before timeout");
    assert_eq!(frame.payload, b"wakeup-signal-test");
    producer.join().unwrap();
}

#[test]
fn producer_and_consumer_track_available_read_bytes_and_pending_frames() {
    let (mut prod, mut cons) = ShmRegion::create_in_memory(4096).unwrap().split();
    let meta = FrameMeta::new(149, ChannelBandwidth::Mhz80);

    assert_eq!(prod.available_read_bytes(), 0);
    assert_eq!(prod.pending_frames(), 0);
    assert_eq!(cons.available_read_bytes(), 0);
    assert_eq!(cons.pending_frames(), 0);

    let payload = vec![0x5Au8; 200];
    let rec_len = justdrop_radio_proto::encoded_record_len(payload.len());
    assert_eq!(rec_len, FRAME_HEADER_SIZE + 200);

    for i in 1..=5usize {
        prod.try_push(&meta, &payload).unwrap();
        assert_eq!(prod.available_read_bytes(), i * rec_len);
        assert_eq!(prod.pending_frames(), i as u64);
        assert_eq!(cons.available_read_bytes(), i * rec_len);
        assert_eq!(cons.pending_frames(), i as u64);
    }

    for remaining in (0..5usize).rev() {
        let popped = cons.try_pop().unwrap().expect("expected queued frame");
        assert_eq!(popped.payload, payload);
        assert_eq!(prod.available_read_bytes(), remaining * rec_len);
        assert_eq!(prod.pending_frames(), remaining as u64);
        assert_eq!(cons.available_read_bytes(), remaining * rec_len);
        assert_eq!(cons.pending_frames(), remaining as u64);
    }
}
