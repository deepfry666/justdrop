//! End-to-end `justdrop-core` (`owly-awdl`) x `Rtl8821aePcieDriver` dual-peer loopback tests.
//!
//! Wires two live [`Rtl8821aePcieDriver`] instances (Peer A and Peer B, each running on its own
//! [`MockRegProxyTransport`] with 32-bit 4 KiB DMA slots, 64-byte PCIe TX descriptors, and 32-byte
//! PCIe RX descriptors) through [`PcieRadioAdapter`] directly into `justdrop-core`'s
//! [`AwdlNodeHandle`] / [`justdrop_core::RadioAir`] / [`ChannelNetif`] stack.
//!
//! A simulated air-medium relay inspects every transmitted 64-byte PCIe TX descriptor (`REG_MGQ_DESA`
//! / `REG_BEQ_DESA`), validates its hardware fields (`offset == 40`, `pktlen == txbufsize`, 32-bit
//! `txbufaddr`, closed `nextdescaddr` ring link, `FSG | LSG`, `QSEL`), reads the raw 802.11 payload
//! out of the sender's 4 KiB DMA buffer, and injects it into the peer's 32-byte PCIe RX ring via
//! [`inject_mock_rtl8821ae_rx_frame`] + hardware RX IRQ signaling when both radios share a channel.

use justdrop_core::upstream::owly_awdl::{Ipv6Packet, MacAddr};
use justdrop_core::{AwdlNodeConfig, AwdlNodeHandle, ChannelNetif};
use justdrop_radio_pcie::{
    MockRegProxyTransport, PcieChipset, PcieRadioAdapter, PcieRadioCounters, PcieRadioDriver,
    RTL8821AE_RX_RING_LEN, RTL8821AE_TX_BE_RING_LEN, RTL8821AE_TX_MGMT_RING_LEN,
    Rtl8821aePcieDriver, Rtl8821aeRxDesc, Rtl8821aeTxDesc, VerifiedPcieFirmware,
    build_rtl8821ae_tx_desc, build_synthetic_rtl8821ae_fw_image, inject_mock_rtl8821ae_rx_frame,
    rtl8821ae_regs,
};
use justdrop_radio_proto::{
    AWDL_BSSID, BlockAckConfig, ChannelBandwidth, FrameFlags, FrameMeta, RadioBackend,
    RadioCapabilities, RadioError, RadioFrame, RadioStats, Result as ProtoResult,
    build_dot11_frame,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct TxRingCursors {
    mgmt: usize,
    be: usize,
}

struct PeerHardware {
    adapter: PcieRadioAdapter<Rtl8821aePcieDriver<Arc<MockRegProxyTransport>>>,
    mock: Arc<MockRegProxyTransport>,
    tx_cursors: Mutex<TxRingCursors>,
    rx_cursor: Mutex<usize>,
}

impl PeerHardware {
    fn open_and_init(mac: [u8; 6], initial_channel: u16, initial_bw: ChannelBandwidth) -> Self {
        let mock = Arc::new(MockRegProxyTransport::new_for_chipset(
            PcieChipset::Rtl8821ae,
        ));
        let mut drv = Rtl8821aePcieDriver::open(Arc::clone(&mock)).expect("open RTL8821AE driver");
        let fw_bytes = build_synthetic_rtl8821ae_fw_image(29, 3, &[0x90u8; 4608]);
        let fw = VerifiedPcieFirmware::synthetic_for_mock(PcieChipset::Rtl8821ae, fw_bytes)
            .expect("synthetic RTL8821AE firmware");
        drv.init_and_load_firmware(&fw)
            .expect("RTL8821AE power-on, 8051 FWDL, and BB/RF init");

        let adapter = PcieRadioAdapter::new(drv);
        adapter
            .set_mac_address(mac)
            .expect("program peer MAC address");
        adapter
            .set_channel(initial_channel, initial_bw)
            .expect("tune initial AWDL channel");

        Self {
            adapter,
            mock,
            tx_cursors: Mutex::new(TxRingCursors::default()),
            rx_cursor: Mutex::new(0),
        }
    }

    fn counters(&self) -> PcieRadioCounters {
        self.adapter
            .with_driver(|drv| drv.counters())
            .expect("driver lock")
    }

    fn iqk_runs(&self) -> u64 {
        self.adapter
            .with_driver(|drv| drv.iqk_runs())
            .expect("driver lock")
    }

    fn reset_cursors(&self) {
        if let Ok(mut tx) = self.tx_cursors.lock() {
            tx.mgmt = 0;
            tx.be = 0;
        }
        if let Ok(mut rx) = self.rx_cursor.lock() {
            *rx = 0;
        }
    }
}

#[derive(Default)]
struct AirMediumStats {
    mgmt_tx_descs_verified: AtomicU64,
    be_tx_descs_verified: AtomicU64,
    frames_relayed: AtomicU64,
    dropped_channel_mismatch: AtomicU64,
    dropped_rx_ring_full: AtomicU64,
    irq_timestamp_us: AtomicU64,
}

/// [`RadioBackend`] wrapper around a live [`PeerHardware`] (Peer A or Peer B) that reads real
/// 64-byte RTL8821AE TX descriptors + 4 KiB DMA payload slots on transmit and injects matching
/// frames into the opposite peer's 32-byte RTL8821AE RX ring.
struct Rtl8821aeAirPeer {
    local: Arc<PeerHardware>,
    remote: Arc<PeerHardware>,
    air_stats: Arc<AirMediumStats>,
}

impl Rtl8821aeAirPeer {
    fn pair(
        mac_a: [u8; 6],
        mac_b: [u8; 6],
        initial_channel: u16,
        initial_bw: ChannelBandwidth,
    ) -> (Arc<Self>, Arc<Self>, Arc<AirMediumStats>) {
        let hw_a = Arc::new(PeerHardware::open_and_init(
            mac_a,
            initial_channel,
            initial_bw,
        ));
        let hw_b = Arc::new(PeerHardware::open_and_init(
            mac_b,
            initial_channel,
            initial_bw,
        ));
        let air_stats = Arc::new(AirMediumStats::default());

        let peer_a = Arc::new(Self {
            local: Arc::clone(&hw_a),
            remote: Arc::clone(&hw_b),
            air_stats: Arc::clone(&air_stats),
        });
        let peer_b = Arc::new(Self {
            local: hw_b,
            remote: hw_a,
            air_stats: Arc::clone(&air_stats),
        });
        (peer_a, peer_b, air_stats)
    }

    fn relay_dma_tx_to_remote(&self, desc: &Rtl8821aeTxDesc, dma_payload: &[u8]) {
        if !self.remote.adapter.is_running() {
            return;
        }
        let (local_ch, local_bw) = self.local.adapter.current_channel();
        let (remote_ch, remote_bw) = self.remote.adapter.current_channel();
        if local_ch != remote_ch {
            self.air_stats
                .dropped_channel_mismatch
                .fetch_add(1, Ordering::Relaxed);
            return;
        }

        let remote_mock = &self.remote.mock;
        let rx_desa = remote_mock.peek_reg32(rtl8821ae_regs::REG_RX_DESA) as u64;
        if rx_desa == 0 {
            return;
        }

        let mut rx_cur = self.remote.rx_cursor.lock().expect("rx_cursor lock");
        let slot_idx = *rx_cur;
        let next_idx = (slot_idx + 1) % RTL8821AE_RX_RING_LEN;
        let desc_phys = rx_desa + (slot_idx * rtl8821ae_regs::R21AE_RX_DESC_SIZE) as u64;
        let next_phys = rx_desa + (next_idx * rtl8821ae_regs::R21AE_RX_DESC_SIZE) as u64;
        let raw_rx = remote_mock
            .read_dma_phys(desc_phys, rtl8821ae_regs::R21AE_RX_DESC_SIZE)
            .expect("read remote RX descriptor");
        let raw_next = remote_mock
            .read_dma_phys(next_phys, rtl8821ae_regs::R21AE_RX_DESC_SIZE)
            .expect("read next remote RX descriptor");
        let rx_desc = Rtl8821aeRxDesc::from_le_bytes(&raw_rx).expect("parse remote RX descriptor");
        let next_desc =
            Rtl8821aeRxDesc::from_le_bytes(&raw_next).expect("parse next remote RX descriptor");

        // Respect hardware ownership and leave at least one armed guard slot separating the
        // injection cursor from the peer driver's consumer cursor.
        if (rx_desc.rxdw0 & rtl8821ae_regs::RXDW0_OWN) == 0
            || (next_desc.rxdw0 & rtl8821ae_regs::RXDW0_OWN) == 0
        {
            self.air_stats
                .dropped_rx_ring_full
                .fetch_add(1, Ordering::Relaxed);
            return;
        }

        let rate_ridx = (desc.txdw4 & 0x7F) as u8;
        let rx_bw = if local_bw == remote_bw {
            remote_bw
        } else {
            ChannelBandwidth::Mhz20
        };
        inject_mock_rtl8821ae_rx_frame(
            &self.remote.mock,
            slot_idx,
            dma_payload,
            -38,
            rate_ridx,
            rx_bw,
            false,
        )
        .expect("inject relayed frame into remote RTL8821AE 32B RX ring");

        let ts = self
            .air_stats
            .irq_timestamp_us
            .fetch_add(1_000, Ordering::Relaxed)
            + 1_000;
        remote_mock.signal_irq(rtl8821ae_regs::HIMR0_ROK, ts);

        *rx_cur = (slot_idx + 1) % RTL8821AE_RX_RING_LEN;
        self.air_stats
            .frames_relayed
            .fetch_add(1, Ordering::Relaxed);
    }
}

impl RadioBackend for Rtl8821aeAirPeer {
    fn capabilities(&self) -> ProtoResult<RadioCapabilities> {
        self.local.adapter.capabilities()
    }

    fn start(&self) -> ProtoResult<()> {
        self.local.reset_cursors();
        self.local.adapter.start()
    }

    fn stop(&self) -> ProtoResult<()> {
        let res = self.local.adapter.stop();
        self.local.reset_cursors();
        res
    }

    fn is_running(&self) -> bool {
        self.local.adapter.is_running()
    }

    fn set_channel(&self, channel: u16, bandwidth: ChannelBandwidth) -> ProtoResult<()> {
        self.local.adapter.set_channel(channel, bandwidth)
    }

    fn current_channel(&self) -> (u16, ChannelBandwidth) {
        self.local.adapter.current_channel()
    }

    fn set_mac_address(&self, mac: [u8; 6]) -> ProtoResult<()> {
        self.local.adapter.set_mac_address(mac)
    }

    fn mac_address(&self) -> [u8; 6] {
        self.local.adapter.mac_address()
    }

    fn configure_block_ack(&self, config: BlockAckConfig) -> ProtoResult<()> {
        self.local.adapter.configure_block_ack(config)
    }

    fn send_frame(&self, meta: &FrameMeta, payload: &[u8]) -> ProtoResult<()> {
        let (_preview, use_mgmt_q) =
            build_rtl8821ae_tx_desc(meta, payload, 0, 0, false).map_err(RadioError::from)?;

        // Keep TX cursor in strict lockstep with `Rtl8821aePcieDriver`'s hardware ring head,
        // then drop the local TX lock before touching the remote peer's RX ring.
        let (tx_desc, dma_payload) = {
            let mut cursors = self.local.tx_cursors.lock().expect("tx_cursors lock");
            self.local.adapter.send_frame(meta, payload)?;

            let (desa_reg, ring_len, cursor) = if use_mgmt_q {
                (
                    rtl8821ae_regs::REG_MGQ_DESA,
                    RTL8821AE_TX_MGMT_RING_LEN,
                    &mut cursors.mgmt,
                )
            } else {
                (
                    rtl8821ae_regs::REG_BEQ_DESA,
                    RTL8821AE_TX_BE_RING_LEN,
                    &mut cursors.be,
                )
            };

            let slot_idx = *cursor;
            let next_idx = (slot_idx + 1) % ring_len;
            *cursor = next_idx;

            let local_mock = &self.local.mock;
            let ring_base = local_mock.peek_reg32(desa_reg) as u64;
            assert_ne!(ring_base, 0, "TX DESA must be programmed before TX");
            assert_eq!(
                local_mock.peek_reg32(desa_reg + 4),
                0,
                "TX DESA high 32-bit half must stay zero"
            );

            let desc_phys = ring_base + (slot_idx * rtl8821ae_regs::R21AE_TX_DESC_SIZE) as u64;
            let raw_desc = local_mock
                .read_dma_phys(desc_phys, rtl8821ae_regs::R21AE_TX_DESC_SIZE)
                .expect("read 64-byte RTL8821AE TX descriptor");
            let desc =
                Rtl8821aeTxDesc::from_le_bytes(&raw_desc).expect("parse 64-byte TX descriptor");

            // Validate every critical RTL8821AE PCIe TX descriptor invariant.
            assert_eq!(desc.pktlen as usize, payload.len());
            assert_eq!(desc.txbufsize, desc.pktlen);
            assert_eq!(desc.offset as usize, rtl8821ae_regs::R21AE_TX_SW_DESC_SIZE);
            assert_eq!(
                desc.flags0 & (rtl8821ae_regs::TX_FLAGS0_FSG | rtl8821ae_regs::TX_FLAGS0_LSG),
                rtl8821ae_regs::TX_FLAGS0_FSG | rtl8821ae_regs::TX_FLAGS0_LSG
            );
            assert_ne!(desc.txbufaddr, 0);
            assert_eq!(desc.txbufaddr64, 0);
            assert_eq!(
                desc.nextdescaddr,
                (ring_base as u32) + (next_idx * rtl8821ae_regs::R21AE_TX_DESC_SIZE) as u32
            );
            assert_eq!(desc.nextdescaddr64, 0);
            let expected_qsel = if use_mgmt_q {
                rtl8821ae_regs::TXDW1_QSEL_MGNT
            } else {
                rtl8821ae_regs::TXDW1_QSEL_BE
            };
            assert_eq!((desc.txdw1 >> 8) & 0x1F, expected_qsel);

            let dma_bytes = local_mock
                .read_dma_phys(desc.txbufaddr as u64, desc.pktlen as usize)
                .expect("read transmitted 802.11 payload from 4 KiB DMA slot");
            assert_eq!(dma_bytes, payload);

            if use_mgmt_q {
                self.air_stats
                    .mgmt_tx_descs_verified
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.air_stats
                    .be_tx_descs_verified
                    .fetch_add(1, Ordering::Relaxed);
            }

            (desc, dma_bytes)
        };

        self.relay_dma_tx_to_remote(&tx_desc, &dma_payload);
        Ok(())
    }

    fn try_recv_frame(&self) -> ProtoResult<Option<RadioFrame>> {
        self.local.adapter.try_recv_frame()
    }

    fn recv_frame_timeout(&self, timeout: Duration) -> ProtoResult<Option<RadioFrame>> {
        self.local.adapter.recv_frame_timeout(timeout)
    }

    fn stats(&self) -> ProtoResult<RadioStats> {
        self.local.adapter.stats()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtl8821ae_dual_peer_awdl_discovery_and_ipv6_exchange_over_pcie_dma_rings() {
    let mac_a = [0x02, 0x88, 0x21, 0xAE, 0x00, 0xA1];
    let mac_b = [0x02, 0x88, 0x21, 0xAE, 0x00, 0xB2];

    let (radio_a, radio_b, air_stats) =
        Rtl8821aeAirPeer::pair(mac_a, mac_b, 149, ChannelBandwidth::Mhz80);
    radio_a.start().unwrap();
    radio_b.start().unwrap();

    let (netif_a, mut host_a) = ChannelNetif::new();
    let (netif_b, mut host_b) = ChannelNetif::new();

    let node_a = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_a), "justdrop-rtl8821ae-a", 149),
        Arc::clone(&radio_a),
        netif_a,
    )
    .expect("spawn AWDL node A over RTL8821AE");
    let node_b = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_b), "justdrop-rtl8821ae-b", 149),
        Arc::clone(&radio_b),
        netif_b,
    )
    .expect("spawn AWDL node B over RTL8821AE");

    let mut peers_a = node_a.peers();
    let mut peers_b = node_b.peers();
    let mut up_a = host_a.peers_up();
    let mut up_b = host_b.peers_up();

    // Both live `owly-awdl` nodes exchange PSF/MIF Action frames across real 64B TX / 32B RX
    // RTL8821AE PCIe descriptors + 4 KiB DMA slots until mutual `PeerUp`.
    tokio::time::timeout(Duration::from_secs(8), async {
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
    .expect("AWDL peers did not achieve PeerUp over dual RTL8821AE PCIe rings");

    // Exchange bidirectional IPv6 packets across `owly-awdl` QoS Data frames + RTL8821AE BEQ/RX.
    let payload_ab = b"justdrop-rtl8821ae-awdl-ipv6-a-to-b";
    let pkt_ab = Ipv6Packet::echo_request(MacAddr(mac_a), MacAddr(mac_b), 0x8821, 1, payload_ab);
    host_a.send_packet(pkt_ab).unwrap();

    let rx_b = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let pkt = host_b.recv_packet().await.expect("host_b open");
            if pkt.data.ends_with(payload_ab) {
                break pkt;
            }
        }
    })
    .await
    .expect("Peer B never received IPv6 packet via RTL8821AE PCIe loopback");
    assert_eq!(rx_b.src, MacAddr(mac_a));
    assert_eq!(rx_b.dst, MacAddr(mac_b));

    let payload_ba = b"justdrop-rtl8821ae-awdl-ipv6-b-to-a";
    let pkt_ba = Ipv6Packet::echo_request(MacAddr(mac_b), MacAddr(mac_a), 0x8821, 2, payload_ba);
    host_b.send_packet(pkt_ba).unwrap();

    let rx_a = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let pkt = host_a.recv_packet().await.expect("host_a open");
            if pkt.data.ends_with(payload_ba) {
                break pkt;
            }
        }
    })
    .await
    .expect("Peer A never received IPv6 packet via RTL8821AE PCIe loopback");
    assert_eq!(rx_a.src, MacAddr(mac_b));
    assert_eq!(rx_a.dst, MacAddr(mac_a));

    assert!(node_a.failed().borrow().is_none());
    assert!(node_b.failed().borrow().is_none());

    // Confirm both MGMT (PSF/MIF Action) and BE (unicast IPv6 Data) 64-byte TX rings fired.
    assert!(air_stats.mgmt_tx_descs_verified.load(Ordering::Relaxed) > 0);
    assert!(air_stats.be_tx_descs_verified.load(Ordering::Relaxed) > 0);
    assert!(air_stats.frames_relayed.load(Ordering::Relaxed) > 0);

    let ca = radio_a.local.counters();
    let cb = radio_b.local.counters();
    assert!(ca.awdl_action_frames > 0 && cb.awdl_action_frames > 0);
    assert!(ca.tx_mgmt_ok > 0 && cb.tx_mgmt_ok > 0);
    assert!(ca.tx_be_ok > 0 && cb.tx_be_ok > 0);
    assert!(ca.rx_packets > 0 && cb.rx_packets > 0);

    node_a.stop();
    node_b.stop();
    radio_a.stop().unwrap();
    radio_b.stop().unwrap();

    // Verify clean DMA kill-switch teardown on both adapters.
    let mock_a = &radio_a.local.mock;
    let mock_b = &radio_b.local.mock;
    assert_eq!(mock_a.active_dma_count(), 0);
    assert_eq!(mock_b.active_dma_count(), 0);
    assert!(mock_a.reset_dma_calls() >= 1);
    assert!(mock_b.reset_dma_calls() >= 1);
    assert_eq!(mock_a.peek_reg32(rtl8821ae_regs::REG_HIMR0), 0);
    assert_eq!(
        mock_b.peek_reg8(rtl8821ae_regs::REG_PCIE_CTRL_REG + 1),
        0xFF
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rtl8821ae_dual_peer_awdl_channel_switching_isolation_and_ring_wraparound() {
    let mac_a = [0x02, 0x88, 0x21, 0xAE, 0x01, 0xA1];
    let mac_b = [0x02, 0x88, 0x21, 0xAE, 0x01, 0xB2];

    let (radio_a, radio_b, air_stats) =
        Rtl8821aeAirPeer::pair(mac_a, mac_b, 149, ChannelBandwidth::Mhz80);
    radio_a.start().unwrap();
    radio_b.start().unwrap();

    let initial_iqk_a = radio_a.local.iqk_runs();
    let initial_iqk_b = radio_b.local.iqk_runs();
    assert_eq!(initial_iqk_a, 1);
    assert_eq!(initial_iqk_b, 1);

    // 1. Switch both peers to 2.4 GHz AWDL channel 6 @ 20 MHz (triggers 5G -> 2.4G band IQK).
    radio_a.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    radio_b.set_channel(6, ChannelBandwidth::Mhz20).unwrap();
    assert_eq!(radio_a.local.iqk_runs(), 2);
    assert_eq!(radio_b.local.iqk_runs(), 2);
    for peer in [&radio_a, &radio_b] {
        let mock = &peer.local.mock;
        let rf18 = mock.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
        assert_eq!(rf18 & 0xFF, 6);
        assert_eq!(rf18 & 0xC00, 0xC00);
        assert_eq!(rf18 & rtl8821ae_regs::RF_CHNLBW_LCSTART, 0);
        assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_CCK_CHECK), 0);
        assert_eq!(mock.peek_reg8(rtl8821ae_regs::REG_DATA_SEC), 0);
    }

    // Exchange AWDL Action (MGQ) + QoS Data (BEQ) frames on channel 6 @ 20 MHz.
    let awdl_action_6 = build_dot11_frame(
        0x00D0,
        [0xFF; 6],
        mac_a,
        AWDL_BSSID,
        &[0x7F, 0x00, 0x17, 0xF2, 0x08, 0x08, 0x10, 0x00, 0x06, 0x00],
    );
    let action_meta_6 = FrameMeta {
        timestamp_us: 0,
        channel: 6,
        bandwidth: ChannelBandwidth::Mhz20,
        rssi_dbm: 0,
        rate_mbps: 12,
        flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
        payload_len: awdl_action_6.len() as u32,
        crc32: 0,
    };
    radio_a.send_frame(&action_meta_6, &awdl_action_6).unwrap();
    let rx_action_6 = radio_b
        .recv_frame_timeout(Duration::from_millis(200))
        .unwrap()
        .expect("Peer B receives ch 6 AWDL Action frame");
    assert_eq!(rx_action_6.payload, awdl_action_6);
    assert!(rx_action_6.meta.flags.contains(FrameFlags::AWDL_ACTION));
    assert_eq!(rx_action_6.meta.channel, 6);

    // 2. Channel isolation: move Peer A to ch 44 @ 80 MHz while Peer B stays on ch 6 @ 20 MHz.
    let mock_a = &radio_a.local.mock;
    let mock_b = &radio_b.local.mock;
    radio_a.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(radio_a.local.iqk_runs(), 3);
    assert_eq!(mock_a.peek_reg8(rtl8821ae_regs::REG_DATA_SEC), 0x91);
    assert_eq!(
        mock_a.peek_reg8(rtl8821ae_regs::REG_CCK_CHECK),
        rtl8821ae_regs::CCK_CHECK_5GHZ
    );

    let ch44_meta = FrameMeta {
        channel: 44,
        bandwidth: ChannelBandwidth::Mhz80,
        ..action_meta_6
    };
    radio_a.send_frame(&ch44_meta, &awdl_action_6).unwrap();
    assert!(
        air_stats.dropped_channel_mismatch.load(Ordering::Relaxed) >= 1,
        "air relay must drop frames across mismatched channels"
    );
    assert!(radio_b.try_recv_frame().unwrap().is_none());

    // 3. Tune Peer B to ch 44 @ 80 MHz and verify live `owly-awdl` PeerUp + IPv6 exchange on ch 44.
    radio_b.set_channel(44, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(radio_b.local.iqk_runs(), 3);
    let rf18_44 = mock_b.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
    assert_eq!(rf18_44 & 0xFF, 42);

    let (netif_a, mut host_a) = ChannelNetif::new();
    let (netif_b, mut host_b) = ChannelNetif::new();
    let node_a = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_a), "rtl8821ae-ch44-a", 44),
        Arc::clone(&radio_a),
        netif_a,
    )
    .expect("spawn AWDL node A on ch 44");
    let node_b = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_b), "rtl8821ae-ch44-b", 44),
        Arc::clone(&radio_b),
        netif_b,
    )
    .expect("spawn AWDL node B on ch 44");

    let mut up_a = host_a.peers_up();
    let mut up_b = host_b.peers_up();
    tokio::time::timeout(Duration::from_secs(8), async {
        up_a.wait_for(|u| u.contains(&MacAddr(mac_b)))
            .await
            .unwrap();
        up_b.wait_for(|u| u.contains(&MacAddr(mac_a)))
            .await
            .unwrap();
    })
    .await
    .expect("AWDL peers did not achieve PeerUp on ch 44 @ 80 MHz");

    let payload_44 = b"awdl-ch44-80mhz-payload";
    let pkt_44 = Ipv6Packet::echo_request(MacAddr(mac_a), MacAddr(mac_b), 0x4444, 1, payload_44);
    host_a.send_packet(pkt_44).unwrap();
    let rx_44 = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let pkt = host_b.recv_packet().await.expect("host_b open");
            if pkt.data.ends_with(payload_44) {
                break pkt;
            }
        }
    })
    .await
    .expect("Peer B never received ch 44 IPv6 packet");
    assert_eq!(rx_44.src, MacAddr(mac_a));

    node_a.stop();
    node_b.stop();

    // Drain any residual frames left by the stopped AWDL nodes before exercising ring wrap-around.
    while radio_a.try_recv_frame().unwrap().is_some() {}
    while radio_b.try_recv_frame().unwrap().is_some() {}

    // 4. Same-band hop (ch 44 -> ch 149 @ 80 MHz) skips redundant IQK and verifies full 32-slot
    // RX ring (`RXDW0_EOR`) + 8-slot MGQ + 16-slot BEQ wrap-around over 40 sequential frames.
    radio_a.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    radio_b.set_channel(149, ChannelBandwidth::Mhz80).unwrap();
    assert_eq!(radio_a.local.iqk_runs(), 3);
    assert_eq!(radio_b.local.iqk_runs(), 3);
    let rf18_149 = mock_a.peek_rtl8821ae_rf_reg(rtl8821ae_regs::RF_REG_CHNLBW);
    assert_eq!(rf18_149 & 0xFF, 155);

    let wrap_count = RTL8821AE_RX_RING_LEN + 8;
    for seq in 0..wrap_count {
        let is_action = (seq % 2) == 0;
        let s = seq as u8;
        let frame = if is_action {
            build_dot11_frame(
                0x00D0,
                [0xFF; 6],
                mac_a,
                AWDL_BSSID,
                &[0x7F, 0x00, 0x17, 0xF2, 0x08, 0x08, 0x10, 0x00, s],
            )
        } else {
            build_dot11_frame(
                0x0088,
                mac_b,
                mac_a,
                AWDL_BSSID,
                &[0xAA, 0xAA, 0x03, 0x00, 0x17, 0xF2, 0x08, 0x00, s, 0x5A],
            )
        };
        let meta = if is_action {
            FrameMeta {
                timestamp_us: 0,
                channel: 149,
                bandwidth: ChannelBandwidth::Mhz80,
                rssi_dbm: 0,
                rate_mbps: 12,
                flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
                payload_len: frame.len() as u32,
                crc32: 0,
            }
        } else {
            FrameMeta {
                timestamp_us: 0,
                channel: 149,
                bandwidth: ChannelBandwidth::Mhz80,
                rssi_dbm: 0,
                rate_mbps: 292,
                flags: FrameFlags::VHT | FrameFlags::SHORT_GI,
                payload_len: frame.len() as u32,
                crc32: 0,
            }
        };

        radio_a.send_frame(&meta, &frame).unwrap();
        let received = radio_b
            .recv_frame_timeout(Duration::from_millis(200))
            .unwrap()
            .expect("wrapped RTL8821AE PCIe RX frame must arrive");
        assert_eq!(received.payload, frame);
        assert_eq!(received.meta.channel, 149);
        assert_eq!(received.meta.bandwidth, ChannelBandwidth::Mhz80);
        assert_eq!(
            received.meta.flags.contains(FrameFlags::AWDL_ACTION),
            is_action
        );
    }

    radio_a.stop().unwrap();
    radio_b.stop().unwrap();
    assert_eq!(radio_a.local.mock.active_dma_count(), 0);
    assert_eq!(radio_b.local.mock.active_dma_count(), 0);
}
