//! `justdrop send` — Outbound AirDrop `/Discover` -> `/Ask` -> `/Upload` client.

use crate::commands::rpc_client::{RpcSession, connect_windows_pipe};
use crate::error::{CliError, Result, format_bytes, sanitize_terminal_text};
use clap::Args;
use justdrop_core::upstream::owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use justdrop_core::{
    AirDropConfig, AirDropEngine, SendOutcome, TransferProgress, VisibilityMode,
    default_motw_writer, detect_live_photo_pairs,
};
use justdrop_service::{CONTROL_PIPE_PATH, SendFilesResult, WaitEventsParams};
use serde_json::json;
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

/// Arguments for `justdrop send`.
#[derive(Debug, Clone, Args)]
pub struct SendArgs {
    /// One or more files or directories to send (including Live Photo `.HEIC` + `.MOV` pairs).
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,

    /// Target peer ID from `justdrop peers` or raw IPv6 socket address (e.g. `[::1]:8771` or `[fe80::1%5]:8770`).
    #[arg(long, value_name = "PEER_ID_OR_IPV6")]
    pub to: String,

    /// Sender device name displayed on the receiver's confirmation prompt (standalone direct mode).
    #[arg(long, default_value = "JustDrop Sender")]
    pub name: String,

    /// Route transfer through the live `justdrop-service` Control Pipe (`SendFiles` RPC + PCIe auto-reacquire).
    /// Enabled automatically whenever `--to` is a discovered peer ID instead of an IPv6 socket address.
    #[arg(long)]
    pub via_service: bool,

    /// Control plane Named Pipe path (Windows) used when routing through `justdrop-service`.
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Maximum seconds to wait for transfer completion when routing via `justdrop-service` (default: 300).
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(5..=3600))]
    pub timeout_secs: u64,
}

/// Executes `justdrop send`.
pub async fn run(args: &SendArgs) -> Result<String> {
    let mut total_bytes = 0u64;
    let mut item_rows: Vec<(String, String, u64)> = Vec::with_capacity(args.files.len());
    for path in &args.files {
        if !path.exists() {
            return Err(CliError::InvalidArgument(format!(
                "input path does not exist: {}",
                path.display()
            )));
        }
        let meta = fs::metadata(path)
            .map_err(|e| CliError::io(format!("stat input {}", path.display()), e))?;
        let (kind, size) = if meta.is_dir() {
            ("dir".to_string(), dir_total_bytes(path)?)
        } else {
            ("file".to_string(), meta.len())
        };
        total_bytes = total_bytes.saturating_add(size);
        let display_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(sanitize_terminal_text)
            .unwrap_or_else(|| path.display().to_string());
        item_rows.push((display_name, kind, size));
    }

    let live_photos = detect_live_photo_pairs(&args.files);

    let parsed_addr = args.to.trim().parse::<SocketAddrV6>().ok();
    let use_service = args.via_service || parsed_addr.is_none();

    println!("=== JustDrop AirDrop Send ===");
    println!("  Sender Name: {}", sanitize_terminal_text(&args.name));
    if use_service {
        println!(
            "  Target:      {} (via justdrop-service RPC)",
            sanitize_terminal_text(&args.to)
        );
    } else if let Some(addr) = parsed_addr {
        println!("  Target:      https://{addr} (direct standalone mode)");
    }
    println!(
        "  Payload:     {} item(s), {}",
        args.files.len(),
        format_bytes(total_bytes)
    );
    if !live_photos.is_empty() {
        let stems: Vec<String> = live_photos
            .iter()
            .map(|p| sanitize_terminal_text(&p.stem))
            .collect();
        println!(
            "  Live Photos: {} pair(s) [{}]",
            live_photos.len(),
            stems.join(", ")
        );
    }
    println!();
    println!("  {:<40} {:<8} {:>12}", "Item", "Kind", "Size");
    println!("  {}", "-".repeat(64));
    for (name, kind, size) in &item_rows {
        println!("  {:<40} {:<8} {:>12}", name, kind, format_bytes(*size));
    }
    println!();

    if use_service {
        let mut session = connect_windows_pipe(&args.pipe).await?;
        return run_via_service_session(args, total_bytes, &mut session).await;
    }

    let target_addr = parsed_addr.expect("parsed_addr present when not routing via service");
    let staging_dir =
        tempfile::tempdir().map_err(|e| CliError::io("create ephemeral sender directory", e))?;
    let mut cfg = AirDropConfig::new(
        &args.name,
        staging_dir.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    cfg.visibility = VisibilityMode::Off;

    let (engine, _events) = AirDropEngine::start(cfg, default_motw_writer()).await?;

    // 1. /Discover
    println!("[1/3] Probing /Discover on {target_addr}...");
    match engine.discover(target_addr).await? {
        Some(peer) => {
            let model = peer.model_name.as_deref().unwrap_or("Unknown");
            println!(
                "      Discovered peer: '{}' (model: {})",
                sanitize_terminal_text(&peer.computer_name),
                sanitize_terminal_text(model)
            );
        }
        None => {
            println!("      Peer did not advertise a receiver name (continuing to /Ask)...");
        }
    }

    // 2. /Ask -> /Upload with tabular progress reporting
    println!("[2/3] Sending /Ask and streaming /Upload...");
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<TransferProgress>();
    let started_at = Instant::now();

    let progress_task = tokio::spawn(async move {
        let mut last_pct: u64 = 101;
        let mut last_bytes: u64 = 0;
        let mut last_total: u64 = 0;
        while let Some(p) = progress_rx.recv().await {
            last_bytes = p.bytes_transferred;
            last_total = p.total_bytes;
            let pct = p
                .bytes_transferred
                .saturating_mul(100)
                .checked_div(p.total_bytes)
                .unwrap_or(100);
            if pct != last_pct
                && (pct == 100 || pct.saturating_sub(last_pct) >= 10 || last_pct == 101)
            {
                let secs = started_at.elapsed().as_secs_f64().max(0.001);
                let mbps = (p.bytes_transferred as f64) / (1024.0 * 1024.0) / secs;
                println!(
                    "      progress: {:>3}%  ({} / {})  {:.2} MiB/s",
                    pct.min(100),
                    format_bytes(p.bytes_transferred),
                    format_bytes(p.total_bytes),
                    mbps
                );
                last_pct = pct;
            }
        }
        (last_bytes, last_total)
    });

    let outcome = engine
        .send_files(
            target_addr,
            args.files.clone(),
            RECEIVER_FLAGS | SUPPORTS_DVZIP,
            Some(progress_tx),
        )
        .await?;

    let elapsed = started_at.elapsed();
    let (reported_sent, reported_total) = progress_task.await.unwrap_or((total_bytes, total_bytes));
    engine.shutdown();

    let effective_bytes = reported_sent.max(reported_total).max(total_bytes);
    let secs = elapsed.as_secs_f64().max(0.0001);
    let mbps = (effective_bytes as f64) / (1024.0 * 1024.0) / secs;

    println!("[3/3] Summary:");
    println!(
        "      Outcome:    {:?}\n      Bytes:      {}\n      Elapsed:    {:.2}s\n      Throughput: {:.2} MiB/s",
        outcome,
        format_bytes(effective_bytes),
        elapsed.as_secs_f64(),
        mbps
    );

    match outcome {
        SendOutcome::Delivered | SendOutcome::Queued => Ok(String::new()),
        SendOutcome::Declined => Err(CliError::TransferFailed(
            "receiver declined or timed out the /Ask offer".to_string(),
        )),
        SendOutcome::Failed(reason) => Err(CliError::TransferFailed(reason)),
    }
}

/// Strips a Windows `\\?\` verbatim prefix from a local drive path (`\\?\C:\...` -> `C:\...`)
/// returned by [`fs::canonicalize`] so local paths pass `justdrop-service`'s
/// `validate_user_owned_path` anti-UNC/device-path check.
///
/// Leaves `\\?\UNC\...` and device namespace paths intact so they remain strictly rejected.
pub fn strip_windows_verbatim_drive_prefix(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
        {
            return rest.to_string();
        }
    }
    raw.to_string()
}

/// Sends files through an established `justdrop-service` [`RpcSession`] (`SendFiles` + `WaitEvents`).
pub async fn run_via_service_session<S>(
    args: &SendArgs,
    total_bytes: u64,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut abs_paths = Vec::with_capacity(args.files.len());
    for p in &args.files {
        let abs = fs::canonicalize(p)
            .map_err(|e| CliError::io(format!("canonicalize {}", p.display()), e))?;
        let normalized = PathBuf::from(strip_windows_verbatim_drive_prefix(&abs.to_string_lossy()));
        abs_paths.push(normalized);
    }

    let snapshot = session
        .call_result(
            "WaitEvents",
            serde_json::to_value(WaitEventsParams {
                since_seq: 0,
                timeout_ms: Some(0),
            })?,
        )
        .await?;
    let mut since_seq = snapshot
        .get("latest_seq")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let started_at = Instant::now();
    println!("[1/2] Submitting SendFiles RPC to justdrop-service...");
    let res_val = session
        .call_result(
            "SendFiles",
            json!({ "target": args.to.trim(), "paths": abs_paths }),
        )
        .await?;
    let mut send_res: SendFilesResult = serde_json::from_value(res_val)?;

    if send_res.outcome == SendOutcome::Queued
        && let Some(tid) = send_res.transfer_id
    {
        println!("[2/2] Transfer #{tid} queued; waiting for peer acceptance and upload...");
        let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
        let mut last_pct: u64 = 101;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(CliError::TransferFailed(format!(
                    "timed out waiting {}s for transfer #{tid} to complete",
                    args.timeout_secs
                )));
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(50, 2_000) as u64;
            let poll_val = session
                .call_result(
                    "WaitEvents",
                    serde_json::to_value(WaitEventsParams {
                        since_seq,
                        timeout_ms: Some(remaining_ms),
                    })?,
                )
                .await?;
            if let Some(latest) = poll_val
                .get("latest_seq")
                .and_then(serde_json::Value::as_u64)
            {
                since_seq = since_seq.max(latest);
            }
            let mut finished = None;
            if let Some(events) = poll_val.get("events").and_then(serde_json::Value::as_array) {
                for item in events {
                    if let Some(seq) = item.get("seq").and_then(serde_json::Value::as_u64) {
                        since_seq = since_seq.max(seq);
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
                            let done = ev
                                .get("bytes_transferred")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0);
                            let tot = ev
                                .get("total_bytes")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(total_bytes);
                            let pct = done.saturating_mul(100).checked_div(tot).unwrap_or(100);
                            if pct != last_pct
                                && (pct == 100
                                    || pct.saturating_sub(last_pct) >= 10
                                    || last_pct == 101)
                            {
                                println!(
                                    "      progress: {:>3}%  ({} / {})",
                                    pct.min(100),
                                    format_bytes(done),
                                    format_bytes(tot)
                                );
                                last_pct = pct;
                            }
                        }
                        Some("transfer_completed") => {
                            finished = Some(SendOutcome::Delivered);
                            break;
                        }
                        Some("transfer_failed") => {
                            let reason = ev
                                .get("reason")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("transfer failed")
                                .to_string();
                            finished = Some(SendOutcome::Failed(reason));
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if let Some(outcome) = finished {
                send_res.outcome = outcome;
                break;
            }
        }
    }

    let elapsed = started_at.elapsed();
    println!(
        "      Outcome: {:?} (elapsed {:.2}s, target={})",
        send_res.outcome,
        elapsed.as_secs_f64(),
        sanitize_terminal_text(&send_res.target)
    );

    match send_res.outcome {
        SendOutcome::Delivered | SendOutcome::Queued => Ok(String::new()),
        SendOutcome::Declined => Err(CliError::TransferFailed(
            "receiver declined the AirDrop offer".to_string(),
        )),
        SendOutcome::Failed(reason) => Err(CliError::TransferFailed(reason)),
    }
}

fn dir_total_bytes(root: &Path) -> Result<u64> {
    let mut sum = 0u64;
    for entry in fs::read_dir(root)
        .map_err(|e| CliError::io(format!("read directory {}", root.display()), e))?
    {
        let entry = entry.map_err(|e| CliError::io("read directory entry", e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| CliError::io(format!("stat {}", path.display()), e))?;
        if meta.is_dir() {
            sum = sum.saturating_add(dir_total_bytes(&path)?);
        } else if meta.is_file() {
            sum = sum.saturating_add(meta.len());
        }
    }
    Ok(sum)
}
