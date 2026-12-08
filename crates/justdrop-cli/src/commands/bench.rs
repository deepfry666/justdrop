//! `justdrop bench` — Loopback & live AirDrop throughput benchmark with radio/service telemetry summarizer.
//!
//! Supports two modes:
//! - `--mode loopback`: hardware-free local benchmark running `owly-awdl` over `MockAirMedium`
//!   plus multi-size `AirDropEngine` transfers over IPv6 loopback (`[::1]`) with SHA-256 & MotW checks.
//! - `--mode live --peer <peer-or-ipv6>`: live transfer benchmark dispatching deterministic
//!   temporary payloads through `justdrop-service` over the Windows Named Pipe control plane
//!   (`SendFiles` + `WaitEvents`), computing min/avg/p95 throughput (MB/s) and summarizing
//!   `justdrop-service` / `justdrop-radio-pcie` telemetry logs (`rpq_tx_fail`,
//!   `tx_wp_stale_reclaimed`, VHT80/MCS rate ladder, and A-MPDU / ADDBA stats).

use crate::commands::receive::VerifyingMotwWriter;
use crate::commands::rpc_client::{RpcSession, connect_windows_pipe};
use crate::error::{
    CliError, Result, format_bytes, hex_encode, sanitize_terminal_text, sha256_file_hex,
};
use clap::{Args, ValueEnum};
use justdrop_core::upstream::owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use justdrop_core::upstream::owly_awdl::{Ipv6Packet, MacAddr};
use justdrop_core::{
    AirDropConfig, AirDropEngine, AwdlNodeConfig, AwdlNodeHandle, ChannelNetif, EngineEvent,
    MotwWriter, SendOutcome, VisibilityMode,
};
use justdrop_radio_proto::{ChannelBandwidth, MockAirConfig, MockAirMedium, RadioBackend};
use justdrop_service::{CONTROL_PIPE_PATH, SendFilesResult, WaitEventsParams};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

/// Default payload sizes for `--mode loopback`.
pub const DEFAULT_LOOPBACK_SIZES: &str = "64K,1M,4M";
/// Default payload sizes for `--mode live`.
pub const DEFAULT_LIVE_SIZES: &str = "1M,10M,100M";
/// Maximum single benchmark payload size (4 GiB safety cap).
pub const MAX_BENCH_PAYLOAD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum lines read from tail when summarizing an existing log file that did not grow.
const FALLBACK_TAIL_LINES: usize = 4_000;

/// Benchmark execution mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchMode {
    /// Hardware-free local multi-size benchmark (`MockAirMedium` + `[::1]` AirDrop loopback).
    #[default]
    #[value(name = "loopback")]
    Loopback,
    /// Live benchmark over `justdrop-service` Named Pipe RPCs against a real Apple peer.
    #[value(name = "live")]
    Live,
}

/// Arguments for `justdrop bench`.
#[derive(Debug, Clone, Args)]
pub struct BenchArgs {
    /// Benchmark mode (`loopback` or `live`).
    #[arg(long, value_enum, default_value_t = BenchMode::Loopback)]
    pub mode: BenchMode,

    /// Target peer ID or link-local IPv6 socket address (required for `--mode live`).
    #[arg(long, value_name = "PEER_OR_IPV6")]
    pub peer: Option<String>,

    /// Comma-separated payload sizes (default: `64K,1M,4M` for loopback, `1M,10M,100M` for live).
    #[arg(long, value_name = "SIZES")]
    pub sizes: Option<String>,

    /// Number of transfer iterations per payload size (default: 3, max: 500).
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=500))]
    pub repeat: u32,

    /// Optional `justdrop-service` / `justdrop-radio-pcie` log file or directory to summarize
    /// (may be repeated).
    #[arg(long = "log-path", value_name = "PATH")]
    pub log_paths: Vec<PathBuf>,

    /// Per-transfer timeout in seconds for `--mode live` (default: 300).
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(5..=3600))]
    pub timeout_secs: u64,

    /// Optional directory for temporary deterministic payload files (defaults to OS temp dir).
    #[arg(long, value_name = "DIR")]
    pub temp_dir: Option<PathBuf>,

    /// Control plane Named Pipe path for `--mode live` (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Emit machine-readable JSON output for automated regression comparisons.
    #[arg(long)]
    pub json: bool,
}

/// Parsed payload size specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeSpec {
    /// Human-readable size label (e.g. `"1M"`, `"100M"`).
    pub label: String,
    /// Exact payload size in bytes.
    pub bytes: u64,
}

/// Quick hardware-free `MockAirMedium` AWDL link check included in `--mode loopback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwdlMockCheck {
    /// Whether mutual `PeerUp` and bidirectional IPv6 echo succeeded.
    pub passed: bool,
    /// Latency to reach mutual `PeerUp` in milliseconds.
    pub peer_up_ms: u64,
    /// Total 802.11 frames exchanged over `MockAirMedium`.
    pub air_frames_exchanged: u64,
}

/// Measurement record for a single benchmark iteration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchRunRecord {
    /// 1-based repetition index within its size bucket.
    pub iteration: usize,
    /// Payload size in bytes.
    pub size_bytes: u64,
    /// Whether this iteration completed successfully (and verified integrity in loopback mode).
    pub ok: bool,
    /// Wall-clock duration from dispatch to completion in milliseconds.
    pub elapsed_ms: u64,
    /// Effective wall-clock throughput in MiB/s (`size_bytes / 1_048_576 / elapsed_secs`).
    pub throughput_mb_s: f64,
    /// Optional pure upload data-phase throughput in MiB/s (first progress -> completion) in live mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_phase_mb_s: Option<f64>,
    /// Number of transfer progress updates observed during this iteration.
    pub progress_updates: usize,
    /// Whether SHA-256 matched (populated in `--mode loopback`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_verified: Option<bool>,
    /// Optional service transfer identifier (populated in `--mode live`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<u64>,
    /// Error reason if `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregated statistics for one payload size across `--repeat` runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SizeBenchSummary {
    /// Size label (e.g. `"64K"`, `"1M"`, `"100M"`).
    pub size_label: String,
    /// Exact payload size in bytes.
    pub size_bytes: u64,
    /// Requested repeat count.
    pub repeat: usize,
    /// Successful iterations.
    pub succeeded: usize,
    /// Failed iterations.
    pub failed: usize,
    /// Minimum wall-clock throughput in MiB/s across successful iterations.
    pub min_mb_s: f64,
    /// 50th-percentile (median) wall-clock throughput in MiB/s across successful iterations.
    #[serde(default)]
    pub p50_mb_s: f64,
    /// Arithmetic mean wall-clock throughput in MiB/s across successful iterations.
    pub avg_mb_s: f64,
    /// 95th-percentile wall-clock throughput in MiB/s across successful iterations.
    pub p95_mb_s: f64,
    /// Maximum wall-clock throughput in MiB/s across successful iterations.
    pub max_mb_s: f64,
    /// Minimum elapsed time in milliseconds across successful iterations.
    pub min_elapsed_ms: u64,
    /// 50th-percentile (median) elapsed time in milliseconds across successful iterations.
    #[serde(default)]
    pub p50_elapsed_ms: u64,
    /// Average elapsed time in milliseconds across successful iterations.
    pub avg_elapsed_ms: f64,
    /// 95th-percentile elapsed time in milliseconds across successful iterations.
    pub p95_elapsed_ms: u64,
    /// Average data-phase throughput in MiB/s when live progress samples were observed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_data_phase_mb_s: Option<f64>,
    /// 50th-percentile (median) data-phase throughput in MiB/s when live progress samples were observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_data_phase_mb_s: Option<f64>,
    /// 95th-percentile data-phase throughput in MiB/s when live progress samples were observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_data_phase_mb_s: Option<f64>,
    /// Per-iteration detailed records.
    pub runs: Vec<BenchRunRecord>,
}

/// Summarized PCIe radio counter snapshot (cumulative latest and delta across the observed window).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RadioCounterSummary {
    /// Latest observed `tx_be_ok` counter.
    pub tx_be_ok: u64,
    /// Delta `tx_be_ok` across telemetry samples.
    pub delta_tx_be_ok: u64,
    /// Latest observed `tx_mgmt_ok` counter.
    pub tx_mgmt_ok: u64,
    /// Delta `tx_mgmt_ok` across telemetry samples.
    pub delta_tx_mgmt_ok: u64,
    /// Latest observed `tx_ring_full` backpressure counter.
    pub tx_ring_full: u64,
    /// Delta `tx_ring_full` across telemetry samples.
    pub delta_tx_ring_full: u64,
    /// Latest observed `tx_wp_stale_reclaimed` counter.
    pub tx_wp_stale_reclaimed: u64,
    /// Delta `tx_wp_stale_reclaimed` across telemetry samples.
    pub delta_tx_wp_stale_reclaimed: u64,
    /// Number of `force-reclaimed stale unreleased PCIe TX WP slot` warning log lines.
    pub stale_reclaim_warn_events: u64,
    /// Latest observed `rpq_tx_done` counter.
    pub rpq_tx_done: u64,
    /// Delta `rpq_tx_done` across telemetry samples.
    pub delta_rpq_tx_done: u64,
    /// Latest observed `rpq_tx_fail` counter.
    pub rpq_tx_fail: u64,
    /// Delta `rpq_tx_fail` across telemetry samples.
    pub delta_rpq_tx_fail: u64,
    /// RPQ TX failure percentage (`rpq_tx_fail / (rpq_tx_done + rpq_tx_fail) * 100.0`).
    pub rpq_tx_fail_rate_pct: f64,
    /// Latest observed `rx_ok` counter.
    pub rx_ok: u64,
    /// Delta `rx_ok` across telemetry samples.
    pub delta_rx_ok: u64,
}

/// Summarized VHT80 / MCS rate ladder, A-MPDU / ADDBA, and RSSI observations from logs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateAndAmpduSummary {
    /// Active chipset name observed in `opened Rtw89PcieDriver` (e.g. `"RTL8852CE"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chip: Option<String>,
    /// Configured PCIe rate mode (`Auto`, `Vht80`, `Ht20`, `Legacy`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_mode: Option<String>,
    /// Whether TX A-MPDU / ADDBA was enabled in `Rtw89PcieDriver`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ampdu_enabled: Option<bool>,
    /// Whether A-MSDU was enabled/overridden in AWDL config logs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amsdu_enabled: Option<bool>,
    /// Whether `IOCTL_REGPROXY_BATCH_IOCTL` batch MMIO was active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_ioctl: Option<bool>,
    /// Optional AWDL rate override string (from `JUSTDROP_AWDL_RATE`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub awdl_rate_override: Option<String>,
    /// Distinct adaptive ladder rungs (`0..=11`) observed in logs.
    pub observed_rungs: Vec<u8>,
    /// Highest adaptive ladder rung observed (`0..=11`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_rung: Option<u8>,
    /// Human-readable label for the highest observed rate / ladder rung.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_rate_label: Option<String>,
    /// Distinct rate / MCS tokens observed in logs.
    pub observed_rates: Vec<String>,
    /// Count of lines mentioning VHT80 / 80 MHz operation.
    pub vht80_mentions: u64,
    /// Count of ADDBA / DELBA / BA_CAM / A-MPDU negotiation events in logs.
    pub addba_ampdu_events: u64,
    /// Maximum observed A-MPDU aggregation / BA window size, if logged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ampdu_agg: Option<u16>,
    /// Minimum observed RSSI in dBm, if logged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rssi_dbm_min: Option<i8>,
    /// Maximum observed RSSI in dBm, if logged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rssi_dbm_max: Option<i8>,
    /// Most recent observed RSSI in dBm, if logged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rssi_dbm_last: Option<i8>,
}

/// Complete telemetry summary parsed from `justdrop-service` and/or `justdrop-radio-pcie` logs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetryLogSummary {
    /// Log file paths inspected.
    pub sources: Vec<PathBuf>,
    /// Whether parsed lines came strictly from bytes appended during the run (`"run_window"`)
    /// or from the tail of existing logs (`"recent_tail"`).
    pub scope: String,
    /// Total log lines parsed.
    pub lines_scanned: usize,
    /// Number of periodic `PCIe radio telemetry` counter lines parsed.
    pub telemetry_samples: usize,
    /// Aggregated PCIe TX/RX/RPQ/WP-reclaim counters.
    pub counters: RadioCounterSummary,
    /// Rate ladder, VHT80/MCS, and A-MPDU / ADDBA summary.
    pub rate_ampdu: RateAndAmpduSummary,
    /// Count of outbound AirDrop transfers started in service logs.
    pub outbound_started: u64,
    /// Count of outbound AirDrop transfers delivered in service logs.
    pub outbound_delivered: u64,
    /// Count of outbound AirDrop transfers failed or declined in service logs.
    pub outbound_failed: u64,
    /// Count of `WARN` log lines scanned.
    pub warning_lines: u64,
    /// Count of `ERROR` log lines scanned.
    pub error_lines: u64,
}

/// Complete structured report emitted by `justdrop bench`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchReport {
    /// Execution mode (`loopback` or `live`).
    pub mode: BenchMode,
    /// Host operating system identifier.
    pub host_os: String,
    /// Target peer (for `--mode live`) or `"[::1]"` (for `--mode loopback`).
    pub peer: String,
    /// `true` iff every iteration succeeded (and AWDL mock check passed in loopback mode).
    pub passed: bool,
    /// Optional `MockAirMedium` AWDL check summary (loopback mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub awdl_mock: Option<AwdlMockCheck>,
    /// Per-size aggregated benchmark summaries.
    pub sizes: Vec<SizeBenchSummary>,
    /// Total bytes transferred across all successful iterations.
    pub total_bytes_transferred: u64,
    /// Total elapsed wall-clock milliseconds across all successful iterations.
    pub total_elapsed_ms: u64,
    /// Aggregate average throughput across all successful iterations in MiB/s.
    pub overall_avg_mb_s: f64,
    /// Optional parsed `justdrop-service` / `justdrop-radio-pcie` telemetry log summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryLogSummary>,
}

/// Executes `justdrop bench`.
pub async fn run(args: &BenchArgs) -> Result<String> {
    let report = match args.mode {
        BenchMode::Loopback => run_loopback(args).await?,
        BenchMode::Live => {
            if args
                .peer
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(CliError::InvalidArgument(
                    "--peer <ipv6-or-peer> is required when running `justdrop bench --mode live`"
                        .to_string(),
                ));
            }
            let _ = resolve_sizes(args)?;
            let mut session = connect_windows_pipe(&args.pipe).await?;
            run_live_with_session(args, &mut session).await?
        }
    };

    let rendered = if args.json {
        serde_json::to_string_pretty(&report)?
    } else {
        render_human_report(&report)
    };

    if !report.passed {
        // Print the full JSON/human report to stdout even when the benchmark failed so automated
        // soak callers retain partial iteration records, percentiles, and telemetry while still
        // receiving a non-zero exit code.
        println!("{rendered}");
        return Err(CliError::BenchFailed(format_failure_summary(&report)));
    }

    Ok(rendered)
}

fn format_failure_summary(report: &BenchReport) -> String {
    let total_attempted: usize = report.sizes.iter().map(|s| s.runs.len()).sum();
    let total_failed: usize = report.sizes.iter().map(|s| s.failed).sum();
    let awdl_failed = report.awdl_mock.as_ref().is_some_and(|a| !a.passed);
    if awdl_failed && total_failed == 0 {
        return "AWDL MockAirMedium self-check failed".to_string();
    }
    if awdl_failed {
        return format!(
            "AWDL MockAirMedium self-check failed and {total_failed}/{total_attempted} transfer iteration(s) failed"
        );
    }
    if total_failed > 0 {
        return format!("{total_failed}/{total_attempted} transfer iteration(s) failed");
    }
    "benchmark did not produce any successful iterations".to_string()
}

/// Parses a single human-readable byte size (e.g. `"64K"`, `"1M"`, `"100M"`, `"1G"`, `"4096B"`).
pub fn parse_byte_size(token: &str) -> Result<SizeSpec> {
    let raw = token.trim();
    if raw.is_empty() {
        return Err(CliError::InvalidArgument("empty size token".to_string()));
    }
    let split_idx = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
    let num_part = &raw[..split_idx];
    let unit_part = raw[split_idx..].trim().to_ascii_uppercase();
    let base: u64 = num_part.parse().map_err(|_| {
        CliError::InvalidArgument(format!(
            "invalid byte size '{raw}' (expected e.g. 64K, 1M, 100M)"
        ))
    })?;
    if base == 0 {
        return Err(CliError::InvalidArgument(format!(
            "payload size '{raw}' must be greater than zero"
        )));
    }
    let mult: u64 = match unit_part.as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1024,
        "M" | "MB" | "MIB" => 1024 * 1024,
        "G" | "GB" | "GIB" => 1024 * 1024 * 1024,
        other => {
            return Err(CliError::InvalidArgument(format!(
                "unsupported size unit '{other}' in '{raw}' (use B, K, M, or G)"
            )));
        }
    };
    let bytes = base
        .checked_mul(mult)
        .ok_or_else(|| CliError::InvalidArgument(format!("payload size '{raw}' overflows u64")))?;
    if bytes > MAX_BENCH_PAYLOAD_BYTES {
        return Err(CliError::InvalidArgument(format!(
            "payload size '{raw}' exceeds maximum allowed 4 GiB"
        )));
    }
    let label = if unit_part.is_empty() {
        format!("{base}B")
    } else {
        format!("{base}{unit_part}")
    };
    Ok(SizeSpec { label, bytes })
}

/// Parses a comma-separated list of payload sizes (e.g. `"64K,1M,4M"`).
pub fn parse_size_list(raw: &str) -> Result<Vec<SizeSpec>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_byte_size(trimmed)?);
    }
    if out.is_empty() {
        return Err(CliError::InvalidArgument(
            "--sizes must specify at least one valid payload size (e.g. 64K,1M,4M)".to_string(),
        ));
    }
    Ok(out)
}

fn resolve_sizes(args: &BenchArgs) -> Result<Vec<SizeSpec>> {
    let raw = args.sizes.as_deref().unwrap_or(match args.mode {
        BenchMode::Loopback => DEFAULT_LOOPBACK_SIZES,
        BenchMode::Live => DEFAULT_LIVE_SIZES,
    });
    parse_size_list(raw)
}

/// Writes a deterministic incompressible binary payload of `size_bytes` to `path` using streaming
/// 64 KiB writes and returns its lowercase SHA-256 hex digest.
pub fn write_deterministic_payload(path: &Path, size_bytes: u64, seed: u64) -> Result<String> {
    let file = File::create(path)
        .map_err(|e| CliError::io(format!("create benchmark payload {}", path.display()), e))?;
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    if state == 0 {
        state = 0xD1B5_4A32_D192_ED03;
    }

    let mut chunk = [0u8; 64 * 1024];
    let mut remaining = size_bytes;
    while remaining > 0 {
        let to_write = (remaining as usize).min(chunk.len());
        let mut i = 0;
        while i + 8 <= to_write {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            chunk[i..i + 8].copy_from_slice(&val.to_le_bytes());
            i += 8;
        }
        while i < to_write {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            chunk[i] = val as u8;
            i += 1;
        }
        writer
            .write_all(&chunk[..to_write])
            .map_err(|e| CliError::io(format!("write benchmark payload {}", path.display()), e))?;
        hasher.update(&chunk[..to_write]);
        remaining -= to_write as u64;
    }
    writer
        .flush()
        .map_err(|e| CliError::io(format!("flush benchmark payload {}", path.display()), e))?;

    Ok(hex_encode(&hasher.finalize()))
}

// ============================================================================
// Mode A: Hardware-Free Loopback Benchmark
// ============================================================================

async fn run_loopback(args: &BenchArgs) -> Result<BenchReport> {
    let sizes = resolve_sizes(args)?;
    let awdl_mock = run_awdl_mock_probe().await?;

    let payload_dir = create_bench_tempdir(args.temp_dir.as_deref())?;
    let rx_dir = tempfile::tempdir().map_err(|e| CliError::io("create bench rx dir", e))?;
    let tx_scratch =
        tempfile::tempdir().map_err(|e| CliError::io("create bench tx scratch dir", e))?;

    let motw = Arc::new(VerifyingMotwWriter::new());
    let mut rx_cfg = AirDropConfig::new(
        "JustDrop Bench Receiver",
        rx_dir.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    rx_cfg.sender_id = "223344556677".to_string();
    rx_cfg.visibility = VisibilityMode::everyone_default();

    let mut tx_cfg = AirDropConfig::new(
        "JustDrop Bench Sender",
        tx_scratch.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    tx_cfg.sender_id = "8899aabbccdd".to_string();
    tx_cfg.visibility = VisibilityMode::Off;

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::clone(&motw) as Arc<dyn MotwWriter>).await?;
    let (sender, _tx_events) =
        AirDropEngine::start(tx_cfg, Arc::new(VerifyingMotwWriter::new())).await?;
    let target = receiver.local_addr();

    let mut summaries = Vec::with_capacity(sizes.len());
    for (idx, spec) in sizes.iter().enumerate() {
        let filename = format!("bench_{}_{}.bin", idx + 1, spec.label);
        let payload_path = payload_dir.path().join(&filename);
        let expected_sha = write_deterministic_payload(
            &payload_path,
            spec.bytes,
            0x4A44_0001u64.wrapping_add(idx as u64).wrapping_mul(37),
        )?;

        let repeat = args.repeat as usize;
        let mut runs = Vec::with_capacity(repeat);
        for iter in 1..=repeat {
            let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
            let started = Instant::now();

            let send_fut = sender.send_files(
                target,
                vec![payload_path.clone()],
                RECEIVER_FLAGS | SUPPORTS_DVZIP,
                Some(progress_tx),
            );
            let recv_fut = async {
                let offer = loop {
                    match tokio::time::timeout(Duration::from_secs(15), rx_events.recv()).await {
                        Ok(Some(EngineEvent::IncomingOffer(offer))) => break offer,
                        Ok(Some(EngineEvent::Discovered { .. })) => continue,
                        Ok(Some(other)) => {
                            return Err(format!("unexpected receiver event: {other:?}"));
                        }
                        Ok(None) => return Err("receiver event stream closed".to_string()),
                        Err(_) => return Err("timed out awaiting IncomingOffer".to_string()),
                    }
                };
                offer.accept();
                match tokio::time::timeout(Duration::from_secs(60), rx_events.recv()).await {
                    Ok(Some(EngineEvent::TransferReceived(tr))) => Ok(tr),
                    Ok(Some(other)) => Err(format!("expected TransferReceived, got {other:?}")),
                    Ok(None) => Err("receiver channel closed before TransferReceived".to_string()),
                    Err(_) => Err("timed out awaiting TransferReceived".to_string()),
                }
            };

            let (send_res, recv_res) = tokio::join!(send_fut, recv_fut);
            let elapsed = started.elapsed();

            let mut progress_updates = 0usize;
            while progress_rx.try_recv().is_ok() {
                progress_updates += 1;
            }

            let elapsed_ms = elapsed.as_millis() as u64;
            let secs = elapsed.as_secs_f64().max(0.000_001);
            let throughput_mb_s = (spec.bytes as f64) / (1024.0 * 1024.0) / secs;

            match (send_res, recv_res) {
                (Ok(SendOutcome::Delivered), Ok(transfer)) => {
                    let mut sha_ok = false;
                    let mut motw_ok = false;
                    let mut err_msg = None;
                    if let Some(committed) = transfer.committed_files.first() {
                        let actual_sha = sha256_file_hex(committed)?;
                        sha_ok = actual_sha == expected_sha;
                        motw_ok = motw.was_stamped_zone3(committed);
                        if !sha_ok {
                            err_msg = Some(format!(
                                "SHA-256 mismatch (expected {expected_sha}, got {actual_sha})"
                            ));
                        } else if !motw_ok {
                            err_msg = Some("Mark-of-the-Web ZoneId=3 not stamped".to_string());
                        }
                        let _ = fs::remove_file(committed);
                    } else {
                        err_msg = Some("no committed files reported by receiver".to_string());
                    }
                    let ok = sha_ok && motw_ok && err_msg.is_none();
                    runs.push(BenchRunRecord {
                        iteration: iter,
                        size_bytes: spec.bytes,
                        ok,
                        elapsed_ms,
                        throughput_mb_s,
                        data_phase_mb_s: None,
                        progress_updates,
                        sha256_verified: Some(sha_ok),
                        transfer_id: None,
                        error: err_msg,
                    });
                }
                (Ok(outcome), _) => runs.push(BenchRunRecord {
                    iteration: iter,
                    size_bytes: spec.bytes,
                    ok: false,
                    elapsed_ms,
                    throughput_mb_s: 0.0,
                    data_phase_mb_s: None,
                    progress_updates,
                    sha256_verified: Some(false),
                    transfer_id: None,
                    error: Some(format!("unexpected send outcome: {outcome:?}")),
                }),
                (Err(err), _) => runs.push(BenchRunRecord {
                    iteration: iter,
                    size_bytes: spec.bytes,
                    ok: false,
                    elapsed_ms,
                    throughput_mb_s: 0.0,
                    data_phase_mb_s: None,
                    progress_updates,
                    sha256_verified: Some(false),
                    transfer_id: None,
                    error: Some(err.to_string()),
                }),
            }
        }

        let _ = fs::remove_file(&payload_path);
        summaries.push(aggregate_size_summary(spec, repeat, runs));
    }

    receiver.shutdown();
    sender.shutdown();

    let telemetry = if args.log_paths.is_empty() {
        None
    } else {
        Some(summarize_log_paths(&args.log_paths, &[])?)
    };

    Ok(build_bench_report(
        BenchMode::Loopback,
        target.to_string(),
        Some(awdl_mock),
        summaries,
        telemetry,
    ))
}

async fn run_awdl_mock_probe() -> Result<AwdlMockCheck> {
    let medium = MockAirMedium::new(MockAirConfig::compact());
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x20, 0xA1];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x20, 0xB2];

    let radio_a = Arc::new(medium.attach_node("bench-awdl-a", mac_a)?);
    let radio_b = Arc::new(medium.attach_node("bench-awdl-b", mac_b)?);

    radio_a.set_channel(149, ChannelBandwidth::Mhz80)?;
    radio_b.set_channel(149, ChannelBandwidth::Mhz80)?;
    radio_a.start()?;
    radio_b.start()?;

    let (netif_a, host_a) = ChannelNetif::new();
    let (netif_b, mut host_b) = ChannelNetif::new();

    let node_a = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_a), "justdrop-bench-a", 149),
        Arc::clone(&radio_a),
        netif_a,
    )?;
    let node_b = AwdlNodeHandle::spawn(
        AwdlNodeConfig::fixed(MacAddr(mac_b), "justdrop-bench-b", 149),
        Arc::clone(&radio_b),
        netif_b,
    )?;

    let mut up_a = host_a.peers_up();
    let mut up_b = host_b.peers_up();
    let started = Instant::now();
    let up_ok = tokio::time::timeout(Duration::from_secs(8), async {
        let _ = up_a.wait_for(|u| u.contains(&MacAddr(mac_b))).await;
        let _ = up_b.wait_for(|u| u.contains(&MacAddr(mac_a))).await;
    })
    .await
    .is_ok();
    let peer_up_ms = started.elapsed().as_millis() as u64;

    let mut ipv6_ok = false;
    if up_ok {
        let tag = b"justdrop-bench-ping";
        let _ = host_a.send_packet(Ipv6Packet::echo_request(
            MacAddr(mac_a),
            MacAddr(mac_b),
            0x4A44,
            1,
            tag,
        ));
        ipv6_ok = tokio::time::timeout(Duration::from_secs(4), async {
            while let Some(pkt) = host_b.recv_packet().await {
                if pkt.data.ends_with(tag) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
    }

    let air_frames_exchanged = medium.total_air_frames();
    node_a.stop();
    node_b.stop();
    let _ = radio_a.stop();
    let _ = radio_b.stop();

    Ok(AwdlMockCheck {
        passed: up_ok && ipv6_ok && air_frames_exchanged > 0,
        peer_up_ms,
        air_frames_exchanged,
    })
}

// ============================================================================
// Mode B: Live Service Named Pipe RPC Benchmark
// ============================================================================

/// Executes `--mode live` against any connected [`RpcSession`] (Windows Named Pipe or in-memory duplex).
pub async fn run_live_with_session<S>(
    args: &BenchArgs,
    session: &mut RpcSession<S>,
) -> Result<BenchReport>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer = args
        .peer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::InvalidArgument(
                "--peer <ipv6-or-peer> is required when running `justdrop bench --mode live`"
                    .to_string(),
            )
        })?
        .to_string();

    let sizes = resolve_sizes(args)?;
    let payload_dir = create_bench_tempdir(args.temp_dir.as_deref())?;

    // Best-effort query of GetStatus to discover default log_file_path when `--log-path` is omitted.
    let mut candidate_log_paths = args.log_paths.clone();
    if candidate_log_paths.is_empty()
        && let Ok(status_val) = session
            .call_result("GetStatus", serde_json::Value::Null)
            .await
        && let Some(log_str) = status_val
            .get("log_file_path")
            .and_then(serde_json::Value::as_str)
    {
        let p = PathBuf::from(log_str);
        if p.exists() {
            candidate_log_paths.push(p);
        }
    }

    // Snapshot byte offsets of log files before the benchmark window starts.
    let log_offsets = snapshot_log_offsets(&candidate_log_paths);

    // Snapshot initial event sequence cursor so we only observe new events.
    let mut since_seq = {
        let val = session
            .call_result(
                "WaitEvents",
                serde_json::to_value(WaitEventsParams {
                    since_seq: 0,
                    timeout_ms: Some(0),
                })?,
            )
            .await?;
        val.get("latest_seq")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };

    let mut summaries = Vec::with_capacity(sizes.len());
    for (idx, spec) in sizes.iter().enumerate() {
        let filename = format!("justdrop_bench_{}.bin", spec.label);
        let payload_path = payload_dir.path().join(&filename);
        let _ = write_deterministic_payload(
            &payload_path,
            spec.bytes,
            0x4A44_BEEFu64.wrapping_add(idx as u64).wrapping_mul(53),
        )?;

        let repeat = args.repeat as usize;
        let mut runs = Vec::with_capacity(repeat);
        for iter in 1..=repeat {
            eprintln!(
                "[justdrop bench live] [{iter}/{repeat}] {} — waiting for transfer/Accept...",
                spec.label
            );
            let run_record = run_live_iteration(
                session,
                &peer,
                &payload_path,
                spec.bytes,
                iter,
                &mut since_seq,
                Duration::from_secs(args.timeout_secs),
            )
            .await?;
            if run_record.ok {
                eprintln!(
                    "[justdrop bench live] [{iter}/{repeat}] {} OK ({:.2} MB/s, {} ms)",
                    spec.label, run_record.throughput_mb_s, run_record.elapsed_ms
                );
            } else {
                let err_detail = run_record
                    .error
                    .as_deref()
                    .map(sanitize_terminal_text)
                    .unwrap_or_else(|| "unknown error".to_string());
                eprintln!(
                    "[justdrop bench live] [{iter}/{repeat}] {} FAIL ({} ms): {err_detail}",
                    spec.label, run_record.elapsed_ms
                );
            }
            runs.push(run_record);
        }

        let _ = fs::remove_file(&payload_path);
        summaries.push(aggregate_size_summary(spec, repeat, runs));
    }

    let telemetry = if candidate_log_paths.is_empty() {
        None
    } else {
        Some(summarize_log_paths(&candidate_log_paths, &log_offsets)?)
    };

    Ok(build_bench_report(
        BenchMode::Live,
        peer,
        None,
        summaries,
        telemetry,
    ))
}

async fn run_live_iteration<S>(
    session: &mut RpcSession<S>,
    peer: &str,
    payload_path: &Path,
    size_bytes: u64,
    iteration: usize,
    since_seq: &mut u64,
    timeout: Duration,
) -> Result<BenchRunRecord>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let res_val = session
        .call_result(
            "SendFiles",
            json!({
                "target": peer,
                "paths": [payload_path],
            }),
        )
        .await?;
    let send_res: SendFilesResult = serde_json::from_value(res_val)?;

    match send_res.outcome {
        SendOutcome::Delivered => {
            let elapsed = started.elapsed();
            let elapsed_ms = elapsed.as_millis() as u64;
            let secs = elapsed.as_secs_f64().max(0.000_001);
            return Ok(BenchRunRecord {
                iteration,
                size_bytes,
                ok: true,
                elapsed_ms,
                throughput_mb_s: (size_bytes as f64) / (1024.0 * 1024.0) / secs,
                data_phase_mb_s: None,
                progress_updates: 0,
                sha256_verified: None,
                transfer_id: send_res.transfer_id,
                error: None,
            });
        }
        SendOutcome::Declined => {
            return Ok(BenchRunRecord {
                iteration,
                size_bytes,
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                throughput_mb_s: 0.0,
                data_phase_mb_s: None,
                progress_updates: 0,
                sha256_verified: None,
                transfer_id: send_res.transfer_id,
                error: Some("receiver declined AirDrop offer".to_string()),
            });
        }
        SendOutcome::Failed(reason) => {
            return Ok(BenchRunRecord {
                iteration,
                size_bytes,
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                throughput_mb_s: 0.0,
                data_phase_mb_s: None,
                progress_updates: 0,
                sha256_verified: None,
                transfer_id: send_res.transfer_id,
                error: Some(reason),
            });
        }
        SendOutcome::Queued => {}
    }

    let Some(tid) = send_res.transfer_id else {
        return Ok(BenchRunRecord {
            iteration,
            size_bytes,
            ok: false,
            elapsed_ms: started.elapsed().as_millis() as u64,
            throughput_mb_s: 0.0,
            data_phase_mb_s: None,
            progress_updates: 0,
            sha256_verified: None,
            transfer_id: None,
            error: Some("service returned Queued without transfer_id".to_string()),
        });
    };

    let deadline = started + timeout;
    let mut progress_updates = 0usize;
    let mut poll_round: u64 = 0;
    // `(poll_round, timestamp, bytes_transferred)` captured on first intermediate progress sample.
    let mut first_progress: Option<(u64, Instant, u64)> = None;

    loop {
        let now = Instant::now();
        if now >= deadline {
            // Best-effort cancellation so a timed-out transfer does not continue occupying the radio.
            let _ = session
                .call("CancelTransfer", json!({ "transfer_id": tid }))
                .await;
            return Ok(BenchRunRecord {
                iteration,
                size_bytes,
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                throughput_mb_s: 0.0,
                data_phase_mb_s: None,
                progress_updates,
                sha256_verified: None,
                transfer_id: Some(tid),
                error: Some(format!(
                    "timed out after {}s waiting for transfer #{tid}",
                    timeout.as_secs()
                )),
            });
        }

        let poll_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(50, 2_000) as u64;
        let poll_val = session
            .call_result(
                "WaitEvents",
                serde_json::to_value(WaitEventsParams {
                    since_seq: *since_seq,
                    timeout_ms: Some(poll_ms),
                })?,
            )
            .await?;
        poll_round = poll_round.saturating_add(1);
        if let Some(latest) = poll_val
            .get("latest_seq")
            .and_then(serde_json::Value::as_u64)
        {
            *since_seq = (*since_seq).max(latest);
        }

        if let Some(events) = poll_val.get("events").and_then(serde_json::Value::as_array) {
            for item in events {
                if let Some(seq) = item.get("seq").and_then(serde_json::Value::as_u64) {
                    *since_seq = (*since_seq).max(seq);
                }
                let Some(ev) = item.get("event") else {
                    continue;
                };
                let ev_kind = ev.get("event").and_then(serde_json::Value::as_str);
                let ev_tid = ev.get("transfer_id").and_then(serde_json::Value::as_u64);
                if ev_tid != Some(tid) {
                    continue;
                }
                match ev_kind {
                    Some("transfer_progress") => {
                        progress_updates += 1;
                        let bytes = ev
                            .get("bytes_transferred")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        let declared_total = ev
                            .get("total_bytes")
                            .and_then(serde_json::Value::as_u64)
                            .filter(|&t| t > 0)
                            .unwrap_or(size_bytes);
                        if bytes > 0 && bytes < declared_total && first_progress.is_none() {
                            first_progress = Some((poll_round, Instant::now(), bytes));
                        }
                    }
                    Some("transfer_completed") => {
                        let completed_at = Instant::now();
                        let elapsed = completed_at.saturating_duration_since(started);
                        let elapsed_ms = elapsed.as_millis() as u64;
                        let total_bytes = ev
                            .get("total_bytes")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        let effective_bytes = if total_bytes > 0 {
                            total_bytes
                        } else {
                            size_bytes
                        };
                        let mib = (effective_bytes as f64) / (1024.0 * 1024.0);
                        let throughput_mb_s = mib / elapsed.as_secs_f64().max(0.000_001);
                        // Compute data-phase speed only across distinct poll rounds with a real
                        // elapsed delta (>= 10 ms) and remaining bytes (`effective - first_bytes`),
                        // avoiding astronomical inflation when progress & completion arrive together.
                        let data_phase_mb_s =
                            first_progress.and_then(|(fp_round, fp_at, fp_bytes)| {
                                if poll_round <= fp_round {
                                    return None;
                                }
                                let delta_bytes = effective_bytes.saturating_sub(fp_bytes);
                                let delta_dur = completed_at.saturating_duration_since(fp_at);
                                if delta_bytes == 0 || delta_dur < Duration::from_millis(10) {
                                    return None;
                                }
                                Some(
                                    (delta_bytes as f64)
                                        / (1024.0 * 1024.0)
                                        / delta_dur.as_secs_f64(),
                                )
                            });
                        return Ok(BenchRunRecord {
                            iteration,
                            size_bytes: effective_bytes,
                            ok: true,
                            elapsed_ms,
                            throughput_mb_s,
                            data_phase_mb_s,
                            progress_updates,
                            sha256_verified: None,
                            transfer_id: Some(tid),
                            error: None,
                        });
                    }
                    Some("transfer_failed") => {
                        let reason = ev
                            .get("reason")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("transfer failed")
                            .to_string();
                        return Ok(BenchRunRecord {
                            iteration,
                            size_bytes,
                            ok: false,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            throughput_mb_s: 0.0,
                            data_phase_mb_s: None,
                            progress_updates,
                            sha256_verified: None,
                            transfer_id: Some(tid),
                            error: Some(reason),
                        });
                    }
                    _ => {}
                }
            }
        }
    }
}

fn create_bench_tempdir(base: Option<&Path>) -> Result<tempfile::TempDir> {
    match base {
        Some(dir) => {
            fs::create_dir_all(dir)
                .map_err(|e| CliError::io(format!("create temp dir {}", dir.display()), e))?;
            tempfile::tempdir_in(dir)
                .map_err(|e| CliError::io(format!("create bench tempdir in {}", dir.display()), e))
        }
        None => tempfile::tempdir().map_err(|e| CliError::io("create bench tempdir", e)),
    }
}

// ============================================================================
// Statistics Aggregation
// ============================================================================

/// Computes nearest-rank percentile `p` (`0.0..=100.0`) on a non-empty sorted slice of `f64`.
pub fn percentile_f64(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((p / 100.0) * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Computes nearest-rank percentile `p` (`0.0..=100.0`) on a non-empty sorted slice of `u64`.
pub fn percentile_u64(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p / 100.0) * (sorted.len() as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

fn aggregate_size_summary(
    spec: &SizeSpec,
    repeat: usize,
    runs: Vec<BenchRunRecord>,
) -> SizeBenchSummary {
    let mut speeds: Vec<f64> = runs
        .iter()
        .filter(|r| r.ok)
        .map(|r| r.throughput_mb_s)
        .collect();
    let mut elapsed: Vec<u64> = runs.iter().filter(|r| r.ok).map(|r| r.elapsed_ms).collect();
    let mut data_speeds: Vec<f64> = runs
        .iter()
        .filter(|r| r.ok)
        .filter_map(|r| r.data_phase_mb_s)
        .collect();

    speeds.sort_by(|a, b| a.total_cmp(b));
    elapsed.sort_unstable();
    data_speeds.sort_by(|a, b| a.total_cmp(b));

    let succeeded = speeds.len();
    let failed = runs.len().saturating_sub(succeeded);
    let min_mb_s = speeds.first().copied().unwrap_or(0.0);
    let max_mb_s = speeds.last().copied().unwrap_or(0.0);
    let p50_mb_s = percentile_f64(&speeds, 50.0);
    let avg_mb_s = if succeeded > 0 {
        speeds.iter().sum::<f64>() / (succeeded as f64)
    } else {
        0.0
    };
    let p95_mb_s = percentile_f64(&speeds, 95.0);

    let min_elapsed_ms = elapsed.first().copied().unwrap_or(0);
    let p50_elapsed_ms = percentile_u64(&elapsed, 50.0);
    let avg_elapsed_ms = if succeeded > 0 {
        (elapsed.iter().sum::<u64>() as f64) / (succeeded as f64)
    } else {
        0.0
    };
    let p95_elapsed_ms = percentile_u64(&elapsed, 95.0);
    let avg_data_phase_mb_s = if data_speeds.is_empty() {
        None
    } else {
        Some(data_speeds.iter().sum::<f64>() / (data_speeds.len() as f64))
    };
    let p50_data_phase_mb_s = (!data_speeds.is_empty()).then(|| percentile_f64(&data_speeds, 50.0));
    let p95_data_phase_mb_s = (!data_speeds.is_empty()).then(|| percentile_f64(&data_speeds, 95.0));

    SizeBenchSummary {
        size_label: spec.label.clone(),
        size_bytes: spec.bytes,
        repeat,
        succeeded,
        failed,
        min_mb_s,
        p50_mb_s,
        avg_mb_s,
        p95_mb_s,
        max_mb_s,
        min_elapsed_ms,
        p50_elapsed_ms,
        avg_elapsed_ms,
        p95_elapsed_ms,
        avg_data_phase_mb_s,
        p50_data_phase_mb_s,
        p95_data_phase_mb_s,
        runs,
    }
}

fn build_bench_report(
    mode: BenchMode,
    peer: String,
    awdl_mock: Option<AwdlMockCheck>,
    sizes: Vec<SizeBenchSummary>,
    telemetry: Option<TelemetryLogSummary>,
) -> BenchReport {
    let mut total_bytes = 0u64;
    let mut total_elapsed_ms = 0u64;
    let mut all_ok = awdl_mock.as_ref().is_none_or(|a| a.passed);

    for s in &sizes {
        if s.failed > 0 || s.succeeded == 0 {
            all_ok = false;
        }
        for r in &s.runs {
            if r.ok {
                total_bytes = total_bytes.saturating_add(r.size_bytes);
                total_elapsed_ms = total_elapsed_ms.saturating_add(r.elapsed_ms);
            }
        }
    }

    let overall_avg_mb_s = if total_bytes > 0 {
        let secs = (total_elapsed_ms as f64 / 1000.0).max(0.000_001);
        (total_bytes as f64) / (1024.0 * 1024.0) / secs
    } else {
        0.0
    };

    BenchReport {
        mode,
        host_os: std::env::consts::OS.to_string(),
        peer,
        passed: all_ok,
        awdl_mock,
        sizes,
        total_bytes_transferred: total_bytes,
        total_elapsed_ms,
        overall_avg_mb_s,
        telemetry,
    }
}

// ============================================================================
// Live Telemetry Log Summarizer (`justdrop-service` + `justdrop-radio-pcie`)
// ============================================================================

/// Maps `rtw89_pci.rs` 12-rung adaptive ladder indices (`0..=11`) to human-readable labels.
pub const fn rate_ladder_rung_label(rung: u8) -> &'static str {
    match rung {
        0 => "OFDM 24M (0x008)",
        1 => "HT20 MCS4 SGI (0x084)",
        2 => "HT20 MCS7 SGI (0x087)",
        3 => "VHT80 1SS MCS4 (0x104)",
        4 => "VHT80 1SS MCS6 (0x106)",
        5 => "VHT80 1SS MCS7 (0x107)",
        6 => "VHT80 1SS MCS8 (0x108)",
        7 => "VHT80 1SS MCS9 (0x109, 433.3 Mbps)",
        8 => "VHT80 2SS MCS6 (0x116)",
        9 => "VHT80 2SS MCS7 (0x117)",
        10 => "VHT80 2SS MCS8 (0x118)",
        11 => "VHT80 2SS MCS9 (0x119, 866.7 Mbps)",
        _ => "Unknown Ladder Rung",
    }
}

fn expand_log_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            if let Ok(entries) = fs::read_dir(p) {
                let mut dir_files: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|entry| entry.path()))
                    .filter(|path| {
                        path.is_file()
                            && path
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|ext| {
                                    ext.eq_ignore_ascii_case("log")
                                        || ext.eq_ignore_ascii_case("txt")
                                })
                    })
                    .collect();
                dir_files.sort();
                files.extend(dir_files);
            }
        } else {
            files.push(p.clone());
        }
    }
    files
}

fn snapshot_log_offsets(paths: &[PathBuf]) -> Vec<(PathBuf, u64)> {
    expand_log_paths(paths)
        .into_iter()
        .filter_map(|p| fs::metadata(&p).ok().map(|m| (p, m.len())))
        .collect()
}

/// Reads and summarizes one or more `justdrop-service` / `justdrop-radio-pcie` log files or directories.
///
/// If `start_offsets` contains pre-run byte offsets and any file grew during the benchmark,
/// only the newly appended bytes are parsed (`scope = "run_window"`). Otherwise, falls back to
/// reading up to the last [`FALLBACK_TAIL_LINES`] lines of each file (`scope = "recent_tail"`).
pub fn summarize_log_paths(
    paths: &[PathBuf],
    start_offsets: &[(PathBuf, u64)],
) -> Result<TelemetryLogSummary> {
    let files = expand_log_paths(paths);
    if files.is_empty() {
        return Err(CliError::InvalidArgument(
            "no readable log files found at provided --log-path".to_string(),
        ));
    }

    let mut run_window_lines = Vec::new();
    let mut used_run_window = false;

    if !start_offsets.is_empty() {
        for file_path in &files {
            if let Some((_, start_off)) = start_offsets.iter().find(|(p, _)| p == file_path)
                && let Ok(meta) = fs::metadata(file_path)
                && meta.len() > *start_off
            {
                let mut f = File::open(file_path).map_err(|e| {
                    CliError::io(format!("open log file {}", file_path.display()), e)
                })?;
                f.seek(SeekFrom::Start(*start_off)).map_err(|e| {
                    CliError::io(format!("seek log file {}", file_path.display()), e)
                })?;
                let reader = BufReader::new(f);
                for line in reader.lines().map_while(std::result::Result::ok) {
                    run_window_lines.push(line);
                }
                used_run_window = true;
            }
        }
    }

    let (scope, lines) = if used_run_window && !run_window_lines.is_empty() {
        ("run_window".to_string(), run_window_lines)
    } else {
        let mut all_lines = Vec::new();
        for file_path in &files {
            if !file_path.exists() {
                return Err(CliError::InvalidArgument(format!(
                    "log file does not exist: {}",
                    file_path.display()
                )));
            }
            let f = File::open(file_path)
                .map_err(|e| CliError::io(format!("open log file {}", file_path.display()), e))?;
            let reader = BufReader::new(f);
            let file_lines: Vec<String> =
                reader.lines().map_while(std::result::Result::ok).collect();
            let start = file_lines.len().saturating_sub(FALLBACK_TAIL_LINES);
            all_lines.extend_from_slice(&file_lines[start..]);
        }
        ("recent_tail".to_string(), all_lines)
    };

    let mut summary = parse_telemetry_lines(&lines);
    summary.sources = files;
    summary.scope = scope;
    Ok(summary)
}

#[derive(Debug, Default, Clone, Copy)]
struct CounterSample {
    tx_be_ok: u64,
    tx_mgmt_ok: u64,
    tx_ring_full: u64,
    tx_wp_stale_reclaimed: u64,
    rpq_tx_done: u64,
    rpq_tx_fail: u64,
    rx_ok: u64,
}

/// Parses `justdrop-service` and `justdrop-radio-pcie` tracing log lines into a [`TelemetryLogSummary`].
pub fn parse_telemetry_lines<S: AsRef<str>>(lines: &[S]) -> TelemetryLogSummary {
    let mut summary = TelemetryLogSummary {
        scope: "recent_tail".to_string(),
        lines_scanned: lines.len(),
        ..TelemetryLogSummary::default()
    };

    let mut first_sample: Option<CounterSample> = None;
    let mut last_sample: Option<CounterSample> = None;
    let mut rungs = BTreeSet::<u8>::new();
    let mut rates = BTreeSet::<String>::new();

    for raw_line in lines {
        let line = strip_ansi(raw_line.as_ref());
        let lower = line.to_ascii_lowercase();

        if line.contains(" WARN ") || lower.starts_with("warn ") {
            summary.warning_lines += 1;
        }
        if line.contains(" ERROR ") || lower.starts_with("error ") {
            summary.error_lines += 1;
        }

        // 1. Periodic `PCIe radio telemetry` counters (`crates/justdrop-radio-pcie/src/daemon.rs`).
        if line.contains("rpq_tx_fail=")
            || line.contains("tx_wp_stale_reclaimed=")
            || line.contains("PCIe radio telemetry")
        {
            let sample = CounterSample {
                tx_be_ok: parse_kv_u64(&line, "tx_be_ok").unwrap_or(0),
                tx_mgmt_ok: parse_kv_u64(&line, "tx_mgmt_ok").unwrap_or(0),
                tx_ring_full: parse_kv_u64(&line, "tx_ring_full").unwrap_or(0),
                tx_wp_stale_reclaimed: parse_kv_u64(&line, "tx_wp_stale_reclaimed").unwrap_or(0),
                rpq_tx_done: parse_kv_u64(&line, "rpq_tx_done").unwrap_or(0),
                rpq_tx_fail: parse_kv_u64(&line, "rpq_tx_fail").unwrap_or(0),
                rx_ok: parse_kv_u64(&line, "rx_ok")
                    .or_else(|| parse_kv_u64(&line, "rx_packets"))
                    .unwrap_or(0),
            };
            if first_sample.is_none() {
                first_sample = Some(sample);
            }
            last_sample = Some(sample);
            summary.telemetry_samples += 1;
        }

        // 2. Stale TX WP reclaim warning (`crates/justdrop-radio-pcie/src/rtw89_pci.rs`).
        if lower.contains("force-reclaimed stale unreleased pcie tx wp slot") {
            summary.counters.stale_reclaim_warn_events += 1;
        }

        // 3. Driver startup capabilities (`opened Rtw89PcieDriver`).
        if line.contains("opened Rtw89PcieDriver") {
            if let Some(chip) = parse_kv_str(&line, "chip") {
                summary.rate_ampdu.chip = Some(chip);
            }
            if let Some(mode) = parse_kv_str(&line, "rate_mode") {
                summary.rate_ampdu.rate_mode = Some(mode);
            }
            if let Some(ampdu) = parse_kv_bool(&line, "ampdu_enabled") {
                summary.rate_ampdu.ampdu_enabled = Some(ampdu);
            }
            if let Some(batch) = parse_kv_bool(&line, "batch_ioctl") {
                summary.rate_ampdu.batch_ioctl = Some(batch);
            }
        }

        // 4. AWDL TX rate / A-MSDU overrides (`crates/justdrop-core/src/awdl.rs`).
        if line.contains("AWDL TX rate override")
            && let Some(rate) = parse_kv_str(&line, "rate")
        {
            summary.rate_ampdu.awdl_rate_override = Some(rate.clone());
            rates.insert(rate);
        }
        if line.contains("AWDL A-MSDU override")
            && let Some(amsdu) = parse_kv_bool(&line, "amsdu")
        {
            summary.rate_ampdu.amsdu_enabled = Some(amsdu);
        }

        // 5. Rate ladder rungs, VHT80 / MCS, A-MPDU / ADDBA, and RSSI observations.
        if let Some(rung) = parse_kv_u64(&line, "rate_rung")
            .or_else(|| parse_kv_u64(&line, "rung"))
            .and_then(|v| u8::try_from(v).ok())
        {
            rungs.insert(rung);
            if rung <= 11 {
                rates.insert(rate_ladder_rung_label(rung).to_string());
            }
        }
        if let Some(mcs) = parse_kv_u64(&line, "mcs") {
            let nss_prefix = if lower.contains("2ss") || parse_kv_u64(&line, "nss") == Some(2) {
                "2SS "
            } else if lower.contains("1ss") || parse_kv_u64(&line, "nss") == Some(1) {
                "1SS "
            } else {
                ""
            };
            let mode_prefix = if lower.contains("vht80") || parse_kv_u64(&line, "bw") == Some(80) {
                "VHT80 "
            } else if lower.contains("ht20") || parse_kv_u64(&line, "bw") == Some(20) {
                "HT20 "
            } else {
                ""
            };
            rates.insert(format!("{mode_prefix}{nss_prefix}MCS{mcs}"));
        } else if let Some(rate) = parse_kv_str(&line, "tx_rate")
            .or_else(|| parse_kv_str(&line, "data_rate"))
            .or_else(|| {
                if !line.contains("AWDL TX rate override") {
                    parse_kv_str(&line, "rate")
                } else {
                    None
                }
            })
        {
            rates.insert(rate);
        }

        if lower.contains("vht80") || lower.contains("80 mhz") || lower.contains("bw=80") {
            summary.rate_ampdu.vht80_mentions += 1;
        }
        if lower.contains("addba")
            || lower.contains("delba")
            || lower.contains("ba_cam")
            || lower.contains("block ack")
            || (lower.contains("ampdu") && !line.contains("opened Rtw89PcieDriver"))
        {
            summary.rate_ampdu.addba_ampdu_events += 1;
        }
        if let Some(agg) = parse_kv_u64(&line, "ampdu_num")
            .or_else(|| parse_kv_u64(&line, "agg_num"))
            .or_else(|| parse_kv_u64(&line, "win_size"))
            .and_then(|v| u16::try_from(v).ok())
        {
            summary.rate_ampdu.max_ampdu_agg = Some(
                summary
                    .rate_ampdu
                    .max_ampdu_agg
                    .map_or(agg, |prev| prev.max(agg)),
            );
        }

        if let Some(rssi) = parse_kv_i64(&line, "rssi_dbm")
            .or_else(|| parse_kv_i64(&line, "last_rssi_dbm"))
            .or_else(|| parse_kv_i64(&line, "rssi"))
            .and_then(|v| i8::try_from(v).ok())
        {
            summary.rate_ampdu.rssi_dbm_min = Some(
                summary
                    .rate_ampdu
                    .rssi_dbm_min
                    .map_or(rssi, |prev| prev.min(rssi)),
            );
            summary.rate_ampdu.rssi_dbm_max = Some(
                summary
                    .rate_ampdu
                    .rssi_dbm_max
                    .map_or(rssi, |prev| prev.max(rssi)),
            );
            summary.rate_ampdu.rssi_dbm_last = Some(rssi);
        }

        // 6. Service outbound transfer lifecycle lines (`crates/justdrop-service/src/runtime.rs`).
        if lower.contains("starting outbound airdrop file transfer") {
            summary.outbound_started += 1;
        } else if lower.contains("outbound airdrop transfer delivered") {
            summary.outbound_delivered += 1;
        } else if lower.contains("outbound airdrop transfer failed")
            || lower.contains("outbound airdrop transfer declined")
            || lower.contains("outbound airdrop send error")
        {
            summary.outbound_failed += 1;
        }
    }

    if let Some(last) = last_sample {
        let base = if summary.telemetry_samples >= 2 {
            first_sample.unwrap_or_default()
        } else {
            CounterSample::default()
        };
        let c = &mut summary.counters;
        c.tx_be_ok = last.tx_be_ok;
        c.delta_tx_be_ok = last.tx_be_ok.saturating_sub(base.tx_be_ok);
        c.tx_mgmt_ok = last.tx_mgmt_ok;
        c.delta_tx_mgmt_ok = last.tx_mgmt_ok.saturating_sub(base.tx_mgmt_ok);
        c.tx_ring_full = last.tx_ring_full;
        c.delta_tx_ring_full = last.tx_ring_full.saturating_sub(base.tx_ring_full);
        c.tx_wp_stale_reclaimed = last.tx_wp_stale_reclaimed;
        c.delta_tx_wp_stale_reclaimed = last
            .tx_wp_stale_reclaimed
            .saturating_sub(base.tx_wp_stale_reclaimed);
        c.rpq_tx_done = last.rpq_tx_done;
        c.delta_rpq_tx_done = last.rpq_tx_done.saturating_sub(base.rpq_tx_done);
        c.rpq_tx_fail = last.rpq_tx_fail;
        c.delta_rpq_tx_fail = last.rpq_tx_fail.saturating_sub(base.rpq_tx_fail);
        c.rx_ok = last.rx_ok;
        c.delta_rx_ok = last.rx_ok.saturating_sub(base.rx_ok);

        let (done_basis, fail_basis) = if c.delta_rpq_tx_done + c.delta_rpq_tx_fail > 0 {
            (c.delta_rpq_tx_done, c.delta_rpq_tx_fail)
        } else {
            (c.rpq_tx_done, c.rpq_tx_fail)
        };
        let total_rpq = done_basis.saturating_add(fail_basis);
        c.rpq_tx_fail_rate_pct = if total_rpq > 0 {
            (fail_basis as f64) * 100.0 / (total_rpq as f64)
        } else {
            0.0
        };
    }

    summary.rate_ampdu.observed_rungs = rungs.iter().copied().collect();
    summary.rate_ampdu.peak_rung = rungs.iter().next_back().copied();
    summary.rate_ampdu.observed_rates = rates.into_iter().collect();
    summary.rate_ampdu.peak_rate_label = summary
        .rate_ampdu
        .peak_rung
        .map(|r| rate_ladder_rung_label(r).to_string())
        .or_else(|| summary.rate_ampdu.observed_rates.last().cloned());

    summary
}

fn strip_ansi(input: &str) -> String {
    if !input.as_bytes().contains(&0x1B) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1B' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn find_kv_token<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let kbytes = key.as_bytes();
    let mut pos = 0usize;
    while pos + kbytes.len() < bytes.len() {
        let Some(rel) = line[pos..].find(key) else {
            break;
        };
        let start = pos + rel;
        let boundary_ok = start == 0 || {
            let prev = bytes[start - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        let eq_pos = start + kbytes.len();
        if boundary_ok && eq_pos < bytes.len() && bytes[eq_pos] == b'=' {
            let rest = &line[eq_pos + 1..];
            if let Some(after_quote) = rest.strip_prefix('"') {
                let end = after_quote.find('"').unwrap_or(after_quote.len());
                return Some(&after_quote[..end]);
            }
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
                .unwrap_or(rest.len());
            return Some(&rest[..end]);
        }
        pos = start + 1;
    }
    None
}

fn parse_kv_u64(line: &str, key: &str) -> Option<u64> {
    let tok = find_kv_token(line, key)?;
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        tok.parse::<u64>().ok()
    }
}

fn parse_kv_i64(line: &str, key: &str) -> Option<i64> {
    find_kv_token(line, key)?.parse::<i64>().ok()
}

fn parse_kv_bool(line: &str, key: &str) -> Option<bool> {
    match find_kv_token(line, key)?.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_kv_str(line: &str, key: &str) -> Option<String> {
    let tok = find_kv_token(line, key)?.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

// ============================================================================
// Human-Readable Renderer
// ============================================================================

fn render_human_report(report: &BenchReport) -> String {
    let mut out = String::new();
    let mode_lbl = match report.mode {
        BenchMode::Loopback => "LOOPBACK",
        BenchMode::Live => "LIVE",
    };
    let status = if report.passed { "PASS" } else { "FAIL" };
    let _ = writeln!(
        out,
        "=== JustDrop AirDrop Benchmark [{mode_lbl} · {status}] ==="
    );
    let _ = writeln!(
        out,
        "  Host OS:    {} | Peer: {}",
        report.host_os,
        sanitize_terminal_text(&report.peer)
    );
    if let Some(awdl) = &report.awdl_mock {
        let _ = writeln!(
            out,
            "  AWDL Mock:  {} (PeerUp {} ms, {} frames on ch149@80MHz)",
            if awdl.passed { "PASS" } else { "FAIL" },
            awdl.peer_up_ms,
            awdl.air_frames_exchanged
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  {:<8} {:>8}  {:>9} {:>9} {:>9} {:>9}  {:>9} {:>9}",
        "Size", "Pass", "Min MB/s", "P50 MB/s", "Avg MB/s", "P95 MB/s", "Avg ms", "P95 ms"
    );
    let _ = writeln!(out, "  {}", "-".repeat(82));
    for s in &report.sizes {
        let _ = writeln!(
            out,
            "  {:<8} {:>3}/{:<4}  {:>9.2} {:>9.2} {:>9.2} {:>9.2}  {:>9.1} {:>9}",
            s.size_label,
            s.succeeded,
            s.repeat,
            s.min_mb_s,
            s.p50_mb_s,
            s.avg_mb_s,
            s.p95_mb_s,
            s.avg_elapsed_ms,
            s.p95_elapsed_ms
        );
        if let Some(dp) = s.avg_data_phase_mb_s {
            match (s.p50_data_phase_mb_s, s.p95_data_phase_mb_s) {
                (Some(p50), Some(p95)) => {
                    let _ = writeln!(
                        out,
                        "           data-phase (excluding /Ask prompt): avg={dp:.2} MB/s p50={p50:.2} MB/s p95={p95:.2} MB/s"
                    );
                }
                _ => {
                    let _ = writeln!(
                        out,
                        "           data-phase avg (excluding /Ask prompt): {:.2} MB/s",
                        dp
                    );
                }
            }
        }
        for r in s.runs.iter().filter(|r| !r.ok) {
            if let Some(err) = &r.error {
                let _ = writeln!(
                    out,
                    "           [FAIL run #{}] {}",
                    r.iteration,
                    sanitize_terminal_text(err)
                );
            }
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Aggregate:  {} transferred in {} ms ({:.2} MB/s avg)",
        format_bytes(report.total_bytes_transferred),
        report.total_elapsed_ms,
        report.overall_avg_mb_s
    );

    if let Some(t) = &report.telemetry {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "--- Radio / Service Telemetry Summary ({}, {} lines, {} samples) ---",
            t.scope, t.lines_scanned, t.telemetry_samples
        );
        let c = &t.counters;
        let _ = writeln!(
            out,
            "  TX/RX:      tx_be_ok={} (+{}) | tx_mgmt_ok={} (+{}) | rx_ok={} (+{})",
            c.tx_be_ok, c.delta_tx_be_ok, c.tx_mgmt_ok, c.delta_tx_mgmt_ok, c.rx_ok, c.delta_rx_ok
        );
        let _ = writeln!(
            out,
            "  RPQ / WP:   rpq_tx_done={} (+{}) | rpq_tx_fail={} (+{}, {:.2}%) | tx_ring_full={} (+{})",
            c.rpq_tx_done,
            c.delta_rpq_tx_done,
            c.rpq_tx_fail,
            c.delta_rpq_tx_fail,
            c.rpq_tx_fail_rate_pct,
            c.tx_ring_full,
            c.delta_tx_ring_full
        );
        let _ = writeln!(
            out,
            "  WP Reclaim: tx_wp_stale_reclaimed={} (+{}, {} warn events)",
            c.tx_wp_stale_reclaimed, c.delta_tx_wp_stale_reclaimed, c.stale_reclaim_warn_events
        );
        let r = &t.rate_ampdu;
        let _ = writeln!(
            out,
            "  Rate/AMPDU: chip={} | rate_mode={} | ampdu={} | vht80_lines={} | addba_events={}",
            r.chip.as_deref().unwrap_or("unknown"),
            r.rate_mode.as_deref().unwrap_or("unknown"),
            r.ampdu_enabled
                .map(|b| if b { "on" } else { "off" })
                .unwrap_or("unknown"),
            r.vht80_mentions,
            r.addba_ampdu_events
        );
        if let Some(peak) = &r.peak_rate_label {
            let _ = writeln!(out, "  Peak Rate:  {peak}");
        }
        if let (Some(min), Some(max), Some(last)) =
            (r.rssi_dbm_min, r.rssi_dbm_max, r.rssi_dbm_last)
        {
            let _ = writeln!(out, "  RSSI (dBm): min={min} max={max} last={last}");
        }
        if t.outbound_started > 0 || t.outbound_delivered > 0 || t.outbound_failed > 0 {
            let _ = writeln!(
                out,
                "  Transfers:  started={} delivered={} failed={} (warns={}, errors={})",
                t.outbound_started,
                t.outbound_delivered,
                t.outbound_failed,
                t.warning_lines,
                t.error_lines
            );
        }
    }

    out
}
