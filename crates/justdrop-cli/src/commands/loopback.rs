//! `justdrop loopback-test` — Hardware-free M1 self-verification command.
//!
//! Runs BOTH:
//! 1. Two real `owly-awdl` nodes over `justdrop_radio_proto::MockAirMedium` achieving `PeerUp`
//!    and bidirectional IPv6 packet delivery.
//! 2. Real `owly-airdrop` `Receiver` + `Sender` (`AirDropEngine`) over IPv6 loopback (`[::1]`),
//!    transferring a multi-file folder + Live Photo pair (`.HEIC` + `.MOV`) + configurable
//!    binary file, verifying sanitized atomic commit, Mark-of-the-Web (`ZoneId=3`) stamping
//!    on every file, and byte-for-byte SHA-256 integrity.

use crate::commands::receive::VerifyingMotwWriter;
use crate::error::{CliError, Result, format_bytes, sha256_file_hex};
use clap::Args;
use justdrop_core::upstream::owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use justdrop_core::upstream::owly_awdl::{Ipv6Packet, MacAddr};
use justdrop_core::{
    AirDropConfig, AirDropEngine, AwdlNodeConfig, AwdlNodeHandle, ChannelNetif, EngineEvent,
    MotwWriter, SendOutcome, VisibilityMode,
};
use justdrop_radio_proto::{ChannelBandwidth, MockAirConfig, MockAirMedium, RadioBackend};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Arguments for `justdrop loopback-test`.
#[derive(Debug, Clone, Args)]
pub struct LoopbackArgs {
    /// Optional destination directory for received loopback files (uses a temporary directory when omitted).
    #[arg(long, value_name = "DIR")]
    pub save_dir: Option<PathBuf>,

    /// Size in KiB of the generated binary payload file (default: 256 KiB).
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u64).range(1..=65536))]
    pub size_kb: u64,

    /// Emit structured JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Verification result for Part A: two `owly-awdl` nodes over `MockAirMedium`.
#[derive(Debug, Clone, Serialize)]
pub struct AwdlLoopbackResult {
    /// Whether AWDL peer discovery and bidirectional IPv6 delivery succeeded.
    pub passed: bool,
    /// AWDL rendezvous channel used.
    pub channel: u8,
    /// Total 802.11 frames exchanged across `MockAirMedium`.
    pub air_frames_exchanged: u64,
    /// Latency to reach mutual `PeerUp` in milliseconds.
    pub peer_up_ms: u64,
    /// Confirmed IPv6 packet delivery from Node A -> Node B.
    pub ipv6_a_to_b_ok: bool,
    /// Confirmed IPv6 packet delivery from Node B -> Node A.
    pub ipv6_b_to_a_ok: bool,
}

/// Per-file integrity & Mark-of-the-Web verification record.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedFileRecord {
    /// Relative path inside the receiver destination directory.
    pub relative_path: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Expected SHA-256 hex digest computed from source file.
    pub expected_sha256: String,
    /// Actual SHA-256 hex digest computed from committed destination file.
    pub actual_sha256: String,
    /// Whether source and destination SHA-256 digests match byte-for-byte.
    pub sha256_matched: bool,
    /// Whether Mark-of-the-Web (`ZoneId=3`) was stamped on this file.
    pub motw_zone3_stamped: bool,
}

/// Verification result for Part B: real `AirDropEngine` loopback over `[::1]`.
#[derive(Debug, Clone, Serialize)]
pub struct AirDropLoopbackResult {
    /// Whether `/Discover`, `/Ask`, `/Upload`, Live Photo detection, MotW, and SHA-256 all passed.
    pub passed: bool,
    /// Confirmed `/Discover` returned receiver identity.
    pub discover_ok: bool,
    /// Discovered receiver computer name.
    pub receiver_name: String,
    /// Number of Apple Live Photo pairs detected (`.HEIC` + `.MOV`).
    pub live_photo_pairs_detected: usize,
    /// Number of upload progress updates observed.
    pub progress_updates: usize,
    /// Total uncompressed bytes transferred and verified.
    pub total_bytes: u64,
    /// Transfer duration in milliseconds.
    pub elapsed_ms: u64,
    /// Effective loopback throughput in MiB/s.
    pub throughput_mib_per_sec: f64,
    /// Whether every transferred file passed byte-for-byte SHA-256 verification.
    pub all_sha256_matched: bool,
    /// Whether every transferred file was stamped with Mark-of-the-Web `ZoneId=3`.
    pub all_motw_stamped: bool,
    /// Destination directory where received files were committed.
    pub save_dir: PathBuf,
    /// Individual file verification records.
    pub files: Vec<VerifiedFileRecord>,
}

/// Combined hardware-free M1 loopback verification report.
#[derive(Debug, Clone, Serialize)]
pub struct LoopbackReport {
    /// `true` iff both AWDL and AirDrop self-tests passed every assertion.
    pub passed: bool,
    /// Part A: `owly-awdl` over `MockAirMedium`.
    pub awdl: AwdlLoopbackResult,
    /// Part B: `owly-airdrop` over IPv6 loopback `[::1]`.
    pub airdrop: AirDropLoopbackResult,
}

/// Executes `justdrop loopback-test`.
pub async fn run(args: &LoopbackArgs) -> Result<String> {
    let awdl = run_awdl_mock_air_check().await?;
    let airdrop = run_airdrop_ipv6_loopback_check(args.save_dir.as_deref(), args.size_kb).await?;
    let passed = awdl.passed && airdrop.passed;

    let report = LoopbackReport {
        passed,
        awdl,
        airdrop,
    };

    let rendered = if args.json {
        serde_json::to_string_pretty(&report)?
    } else {
        render_human_report(&report)
    };

    if !report.passed {
        return Err(CliError::LoopbackFailed(rendered));
    }

    Ok(rendered)
}

async fn run_awdl_mock_air_check() -> Result<AwdlLoopbackResult> {
    let medium = MockAirMedium::new(MockAirConfig::compact());
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x10, 0xA1];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x10, 0xB2];

    let radio_a = Arc::new(medium.attach_node("cli-awdl-a", mac_a)?);
    let radio_b = Arc::new(medium.attach_node("cli-awdl-b", mac_b)?);

    radio_a.set_channel(149, ChannelBandwidth::Mhz80)?;
    radio_b.set_channel(149, ChannelBandwidth::Mhz80)?;
    radio_a.start()?;
    radio_b.start()?;

    let (netif_a, mut host_a) = ChannelNetif::new();
    let (netif_b, mut host_b) = ChannelNetif::new();

    let node_a = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_a), "justdrop-cli-a", 149),
        Arc::clone(&radio_a),
        netif_a,
    )?;
    let node_b = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_b), "justdrop-cli-b", 149),
        Arc::clone(&radio_b),
        netif_b,
    )?;

    let mut peers_a = node_a.peers();
    let mut peers_b = node_b.peers();
    let mut up_a = host_a.peers_up();
    let mut up_b = host_b.peers_up();

    let peer_start = Instant::now();
    let peer_up_res = tokio::time::timeout(Duration::from_secs(8), async {
        peers_a
            .wait_for(|p| p.iter().any(|peer| peer.mac == MacAddr(mac_b)))
            .await
            .map_err(|e| CliError::LoopbackFailed(format!("AWDL node A peers watch error: {e}")))?;
        peers_b
            .wait_for(|p| p.iter().any(|peer| peer.mac == MacAddr(mac_a)))
            .await
            .map_err(|e| CliError::LoopbackFailed(format!("AWDL node B peers watch error: {e}")))?;
        up_a.wait_for(|u| u.contains(&MacAddr(mac_b)))
            .await
            .map_err(|e| CliError::LoopbackFailed(format!("AWDL host A peer_up error: {e}")))?;
        up_b.wait_for(|u| u.contains(&MacAddr(mac_a)))
            .await
            .map_err(|e| CliError::LoopbackFailed(format!("AWDL host B peer_up error: {e}")))?;
        Ok::<(), CliError>(())
    })
    .await;

    let peer_up_ms = peer_start.elapsed().as_millis() as u64;
    if let Err(_) | Ok(Err(_)) = peer_up_res {
        node_a.stop();
        node_b.stop();
        let _ = radio_a.stop();
        let _ = radio_b.stop();
        return Err(CliError::LoopbackFailed(
            "AWDL nodes did not achieve mutual PeerUp over MockAirMedium within 8s".to_string(),
        ));
    }

    // Bidirectional IPv6 delivery A -> B
    let payload_ab = b"justdrop-cli-loopback-a-to-b";
    host_a.send_packet(Ipv6Packet::echo_request(
        MacAddr(mac_a),
        MacAddr(mac_b),
        0x4A44,
        1,
        payload_ab,
    ))?;

    let ipv6_a_to_b_ok = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let Some(pkt) = host_b.recv_packet().await else {
                return false;
            };
            if pkt.data.ends_with(payload_ab)
                && pkt.src == MacAddr(mac_a)
                && pkt.dst == MacAddr(mac_b)
            {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false);

    // Bidirectional IPv6 delivery B -> A
    let payload_ba = b"justdrop-cli-loopback-b-to-a";
    host_b.send_packet(Ipv6Packet::echo_request(
        MacAddr(mac_b),
        MacAddr(mac_a),
        0x4A44,
        2,
        payload_ba,
    ))?;

    let ipv6_b_to_a_ok = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let Some(pkt) = host_a.recv_packet().await else {
                return false;
            };
            if pkt.data.ends_with(payload_ba)
                && pkt.src == MacAddr(mac_b)
                && pkt.dst == MacAddr(mac_a)
            {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false);

    let air_frames_exchanged = medium.total_air_frames();
    let no_driver_errors = node_a.failed().borrow().is_none() && node_b.failed().borrow().is_none();

    node_a.stop();
    node_b.stop();
    let _ = radio_a.stop();
    let _ = radio_b.stop();

    let passed = air_frames_exchanged > 0 && ipv6_a_to_b_ok && ipv6_b_to_a_ok && no_driver_errors;
    Ok(AwdlLoopbackResult {
        passed,
        channel: 149,
        air_frames_exchanged,
        peer_up_ms,
        ipv6_a_to_b_ok,
        ipv6_b_to_a_ok,
    })
}

async fn run_airdrop_ipv6_loopback_check(
    save_dir_override: Option<&Path>,
    size_kb: u64,
) -> Result<AirDropLoopbackResult> {
    let (_temp_rx_guard, rx_dest_path) = match save_dir_override {
        Some(dir) => {
            fs::create_dir_all(dir)
                .map_err(|e| CliError::io(format!("create save-dir {}", dir.display()), e))?;
            (None, dir.to_path_buf())
        }
        None => {
            let guard = tempfile::tempdir()
                .map_err(|e| CliError::io("create loopback temp save-dir", e))?;
            let path = guard.path().to_path_buf();
            (Some(guard), path)
        }
    };
    let tx_scratch =
        tempfile::tempdir().map_err(|e| CliError::io("create loopback sender scratch dir", e))?;
    let src_dir =
        tempfile::tempdir().map_err(|e| CliError::io("create loopback payload dir", e))?;

    // Build deterministic multi-file payload + Live Photo pair (.HEIC + .MOV) + configurable binary file.
    let bin_name = format!("payload_{size_kb}kb.bin");
    let bin_len = (size_kb as usize) * 1024;
    let heic_bytes = deterministic_bytes(64 * 1024, 31, 7);
    let mov_bytes = deterministic_bytes(96 * 1024, 17, 13);
    let readme_bytes = b"JustDrop M1 loopback self-test multi-file archive\r\nOK\r\n".to_vec();
    let nested_bytes = deterministic_bytes(32 * 1024, 53, 19);
    let bin_bytes = deterministic_bytes(bin_len, 73, 29);

    let heic_src = src_dir.path().join("IMG_0049.HEIC");
    let mov_src = src_dir.path().join("IMG_0049.MOV");
    let album_src = src_dir.path().join("JustDropAlbum");
    fs::create_dir_all(album_src.join("nested"))
        .map_err(|e| CliError::io("create loopback nested album dir", e))?;
    let readme_src = album_src.join("readme.txt");
    let nested_src = album_src.join("nested").join("sample.jpg");
    let bin_src = src_dir.path().join(&bin_name);

    fs::write(&heic_src, &heic_bytes).map_err(|e| CliError::io("write IMG_0049.HEIC", e))?;
    fs::write(&mov_src, &mov_bytes).map_err(|e| CliError::io("write IMG_0049.MOV", e))?;
    fs::write(&readme_src, &readme_bytes).map_err(|e| CliError::io("write readme.txt", e))?;
    fs::write(&nested_src, &nested_bytes).map_err(|e| CliError::io("write sample.jpg", e))?;
    fs::write(&bin_src, &bin_bytes).map_err(|e| CliError::io("write binary payload", e))?;

    let expected_specs = vec![
        (
            "IMG_0049.HEIC".to_string(),
            heic_bytes.len() as u64,
            sha256_file_hex(&heic_src)?,
        ),
        (
            "IMG_0049.MOV".to_string(),
            mov_bytes.len() as u64,
            sha256_file_hex(&mov_src)?,
        ),
        (
            "JustDropAlbum/readme.txt".to_string(),
            readme_bytes.len() as u64,
            sha256_file_hex(&readme_src)?,
        ),
        (
            "JustDropAlbum/nested/sample.jpg".to_string(),
            nested_bytes.len() as u64,
            sha256_file_hex(&nested_src)?,
        ),
        (
            bin_name.clone(),
            bin_bytes.len() as u64,
            sha256_file_hex(&bin_src)?,
        ),
    ];

    let motw = Arc::new(VerifyingMotwWriter::new());
    let mut rx_cfg = AirDropConfig::new(
        "JustDrop Loopback Receiver",
        &rx_dest_path,
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    rx_cfg.sender_id = "112233445566".to_string();
    rx_cfg.visibility = VisibilityMode::everyone_default();

    let mut tx_cfg = AirDropConfig::new(
        "JustDrop Loopback Sender",
        tx_scratch.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    tx_cfg.sender_id = "aabbccddeeff".to_string();
    tx_cfg.visibility = VisibilityMode::Off;

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::clone(&motw) as Arc<dyn MotwWriter>).await?;
    let (sender, _tx_events) =
        AirDropEngine::start(tx_cfg, Arc::new(VerifyingMotwWriter::new())).await?;
    let target = receiver.local_addr();

    // 1. /Discover
    let discovered = sender.discover(target).await?;
    let (discover_ok, receiver_name) = match discovered {
        Some(peer) => (
            peer.computer_name == "JustDrop Loopback Receiver",
            peer.computer_name,
        ),
        None => (false, String::new()),
    };

    // Drain receiver Discovered event.
    let _ = tokio::time::timeout(Duration::from_secs(5), rx_events.recv()).await;

    // 2. /Ask -> /Upload
    let payload_paths = vec![heic_src, mov_src, album_src, bin_src];
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
    let started_at = Instant::now();

    let send_fut = sender.send_files(
        target,
        payload_paths,
        RECEIVER_FLAGS | SUPPORTS_DVZIP,
        Some(progress_tx),
    );

    let recv_fut = async {
        let offer = loop {
            match tokio::time::timeout(Duration::from_secs(10), rx_events.recv()).await {
                Ok(Some(EngineEvent::IncomingOffer(offer))) => break offer,
                Ok(Some(EngineEvent::Discovered { .. })) => continue,
                Ok(Some(other)) => {
                    return Err(CliError::LoopbackFailed(format!(
                        "unexpected receiver event while awaiting IncomingOffer: {other:?}"
                    )));
                }
                Ok(None) => {
                    return Err(CliError::LoopbackFailed(
                        "receiver event channel closed before IncomingOffer".to_string(),
                    ));
                }
                Err(_) => {
                    return Err(CliError::LoopbackFailed(
                        "timed out waiting for IncomingOffer".to_string(),
                    ));
                }
            }
        };
        offer.accept();

        match tokio::time::timeout(Duration::from_secs(20), rx_events.recv()).await {
            Ok(Some(EngineEvent::TransferReceived(transfer))) => Ok(transfer),
            Ok(Some(other)) => Err(CliError::LoopbackFailed(format!(
                "expected TransferReceived, got {other:?}"
            ))),
            Ok(None) => Err(CliError::LoopbackFailed(
                "receiver event channel closed before TransferReceived".to_string(),
            )),
            Err(_) => Err(CliError::LoopbackFailed(
                "timed out waiting for TransferReceived".to_string(),
            )),
        }
    };

    let (send_res, recv_res) = tokio::join!(send_fut, recv_fut);
    let elapsed = started_at.elapsed();

    receiver.shutdown();
    sender.shutdown();

    let send_outcome = send_res?;
    if send_outcome != SendOutcome::Delivered {
        return Err(CliError::LoopbackFailed(format!(
            "AirDrop loopback send did not deliver: {send_outcome:?}"
        )));
    }
    let transfer = recv_res?;

    let mut progress_updates = 0usize;
    while progress_rx.try_recv().is_ok() {
        progress_updates += 1;
    }

    // Match each expected file against the committed destination paths (supporting collision-renamed
    // runs if the user re-runs loopback-test into the same `--save-dir`).
    let mut files = Vec::with_capacity(expected_specs.len());
    for (rel, expected_size, expected_sha) in expected_specs {
        let matched_path = find_committed_file(&rx_dest_path, &transfer.committed_files, &rel);
        let (actual_sha, sha_ok, motw_ok) = match matched_path {
            Some(path) => {
                let actual = sha256_file_hex(path)?;
                let sha_match = actual == expected_sha;
                let motw_stamped = motw.was_stamped_zone3(path);
                (actual, sha_match, motw_stamped)
            }
            None => (String::from("<missing>"), false, false),
        };
        files.push(VerifiedFileRecord {
            relative_path: rel,
            size_bytes: expected_size,
            expected_sha256: expected_sha,
            actual_sha256: actual_sha,
            sha256_matched: sha_ok,
            motw_zone3_stamped: motw_ok,
        });
    }

    let all_sha256_matched = files.iter().all(|f| f.sha256_matched);
    let all_motw_stamped = files.iter().all(|f| f.motw_zone3_stamped);
    let live_photo_pairs_detected = transfer.live_photo_pairs.len();
    let elapsed_ms = elapsed.as_millis() as u64;
    let secs = elapsed.as_secs_f64().max(0.0001);
    let throughput_mib_per_sec = (transfer.total_bytes as f64) / (1024.0 * 1024.0) / secs;

    let passed = discover_ok
        && all_sha256_matched
        && all_motw_stamped
        && live_photo_pairs_detected >= 1
        && transfer.committed_files.len() == files.len();

    Ok(AirDropLoopbackResult {
        passed,
        discover_ok,
        receiver_name,
        live_photo_pairs_detected,
        progress_updates,
        total_bytes: transfer.total_bytes,
        elapsed_ms,
        throughput_mib_per_sec,
        all_sha256_matched,
        all_motw_stamped,
        save_dir: rx_dest_path,
        files,
    })
}

fn find_committed_file<'a>(
    dest_root: &Path,
    committed: &'a [PathBuf],
    expected_rel: &str,
) -> Option<&'a PathBuf> {
    let direct = dest_root.join(expected_rel);
    if let Some(found) = committed.iter().find(|p| p.as_path() == direct.as_path()) {
        return Some(found);
    }
    // Fallback when re-running into a non-empty `--save-dir` where no-clobber adds ` (N)`.
    let expected_path = Path::new(expected_rel);
    let expected_stem = expected_path.file_stem().and_then(|s| s.to_str())?;
    let expected_ext = expected_path.extension().and_then(|s| s.to_str());
    committed.iter().find(|p| {
        let stem_matches = p
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s == expected_stem || s.starts_with(&format!("{expected_stem} (")));
        let ext_matches = p.extension().and_then(|s| s.to_str()) == expected_ext;
        stem_matches && ext_matches
    })
}

fn deterministic_bytes(len: usize, mul: u32, add: u32) -> Vec<u8> {
    (0..len)
        .map(|i| (((i as u32).wrapping_mul(mul).wrapping_add(add)) % 251) as u8)
        .collect()
}

fn render_human_report(report: &LoopbackReport) -> String {
    let mut out = String::new();
    let overall = if report.passed { "PASS" } else { "FAIL" };
    let _ = writeln!(
        out,
        "=== JustDrop M1 Hardware-Free Loopback Self-Test [{overall}] ==="
    );
    let _ = writeln!(out);

    // Part A: AWDL
    let awdl = &report.awdl;
    let _ = writeln!(
        out,
        "[{}] Part A: owly-awdl over MockAirMedium (ch {})",
        mark(awdl.passed),
        awdl.channel
    );
    let _ = writeln!(
        out,
        "      PeerUp:         {} ({} ms, {} 802.11 frames exchanged)",
        mark(awdl.air_frames_exchanged > 0),
        awdl.peer_up_ms,
        awdl.air_frames_exchanged
    );
    let _ = writeln!(
        out,
        "      IPv6 A -> B:    {} | IPv6 B -> A: {}",
        mark(awdl.ipv6_a_to_b_ok),
        mark(awdl.ipv6_b_to_a_ok)
    );
    let _ = writeln!(out);

    // Part B: AirDrop
    let ad = &report.airdrop;
    let _ = writeln!(
        out,
        "[{}] Part B: owly-airdrop Receiver + Sender over IPv6 loopback ([::1])",
        mark(ad.passed)
    );
    let _ = writeln!(
        out,
        "      /Discover:      {} ('{}')",
        mark(ad.discover_ok),
        ad.receiver_name
    );
    let _ = writeln!(
        out,
        "      Live Photo:     {} ({} pair detected: .HEIC + .MOV)",
        mark(ad.live_photo_pairs_detected >= 1),
        ad.live_photo_pairs_detected
    );
    let _ = writeln!(
        out,
        "      Throughput:     {} in {} ms ({:.2} MiB/s, {} progress updates)",
        format_bytes(ad.total_bytes),
        ad.elapsed_ms,
        ad.throughput_mib_per_sec,
        ad.progress_updates
    );
    let _ = writeln!(
        out,
        "      Integrity/MotW: SHA-256 {} | MotW ZoneId=3 {}",
        mark(ad.all_sha256_matched),
        mark(ad.all_motw_stamped)
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "      {:<34} {:>10}  {:<6} {:<6} Digest (prefix)",
        "File", "Size", "SHA256", "MotW"
    );
    let _ = writeln!(out, "      {}", "-".repeat(78));
    for f in &ad.files {
        let prefix: String = f.actual_sha256.chars().take(16).collect();
        let _ = writeln!(
            out,
            "      {:<34} {:>10}  {:<6} {:<6} {}...",
            f.relative_path,
            format_bytes(f.size_bytes),
            mark(f.sha256_matched),
            mark(f.motw_zone3_stamped),
            prefix
        );
    }

    out
}

const fn mark(ok: bool) -> &'static str {
    if ok { "PASS" } else { "FAIL" }
}
