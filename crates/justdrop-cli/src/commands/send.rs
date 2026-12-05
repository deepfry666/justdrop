//! `justdrop send` — Outbound AirDrop `/Discover` -> `/Ask` -> `/Upload` client.

use crate::error::{CliError, Result, format_bytes, sanitize_terminal_text};
use clap::Args;
use justdrop_core::upstream::owly_airdrop::proto::mdns::{RECEIVER_FLAGS, SUPPORTS_DVZIP};
use justdrop_core::{
    AirDropConfig, AirDropEngine, SendOutcome, TransferProgress, VisibilityMode,
    default_motw_writer, detect_live_photo_pairs,
};
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tokio::sync::mpsc;

/// Arguments for `justdrop send`.
#[derive(Debug, Clone, Args)]
pub struct SendArgs {
    /// One or more files or directories to send (including Live Photo `.HEIC` + `.MOV` pairs).
    #[arg(required = true, value_name = "FILES")]
    pub files: Vec<PathBuf>,

    /// Target AirDrop receiver IPv6 socket address (e.g. `[::1]:8771` or `[fe80::1%5]:8771`).
    #[arg(long, value_name = "[IPV6]:PORT")]
    pub to: SocketAddrV6,

    /// Sender device name displayed on the receiver's confirmation prompt.
    #[arg(long, default_value = "JustDrop Sender")]
    pub name: String,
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

    println!("=== JustDrop AirDrop Send ===");
    println!("  Sender Name: {}", sanitize_terminal_text(&args.name));
    println!("  Target:      https://{}", args.to);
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
    println!("[1/3] Probing /Discover on {}...", args.to);
    match engine.discover(args.to).await? {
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
            args.to,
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
