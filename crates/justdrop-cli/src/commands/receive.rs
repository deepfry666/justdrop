//! `justdrop receive` — Headless AirDrop HTTPS receiver with 10-min Everyone auto-fallback,
//! strict path sanitization, isolated atomic staging, and mandatory MotW `ZoneId=3`.

use crate::VisibilityArg;
use crate::error::{
    CliError, Result, format_bytes, hex_encode, sanitize_terminal_text, sha256_file_hex,
};
use clap::Args;
use justdrop_core::{
    AirDropConfig, AirDropEngine, EngineEvent, MOTW_ZONE_CONTENT, MotwWriter, VisibilityMode,
    default_motw_writer,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{self, Write};
use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Hard security ceiling for `Everyone` visibility mode (10 minutes, matching iOS 16.2+).
pub const MAX_EVERYONE_DURATION_SECS: u64 = 600;

/// Arguments for `justdrop receive`.
#[derive(Debug, Clone, Args)]
pub struct ReceiveArgs {
    /// Human-readable device name advertised in AirDrop `/Discover`.
    #[arg(long, default_value = "JustDrop PC")]
    pub name: String,

    /// Destination directory where sanitized, MotW-stamped received files are committed.
    #[arg(long, default_value = "./justdrop-received")]
    pub save_dir: PathBuf,

    /// Receive visibility policy (`off`, `contacts`, or `everyone`).
    #[arg(long, value_enum, default_value_t = VisibilityArg::Everyone)]
    pub visibility: VisibilityArg,

    /// Active window in seconds when `--visibility everyone` is chosen (capped at 600s / 10 min).
    #[arg(long, default_value_t = MAX_EVERYONE_DURATION_SECS)]
    pub duration_secs: u64,

    /// IPv6 socket address for the AirDrop HTTPS listener (e.g. `[::1]:8771` or `[fe80::1%5]:8771`).
    #[arg(long, default_value = "[::1]:8771")]
    pub bind: SocketAddrV6,

    /// Automatically accept incoming offers without interactive confirmation
    /// (path sanitization, isolated staging, and MotW `ZoneId=3` remain strictly enforced).
    #[arg(long)]
    pub auto_accept: bool,
}

/// Delegating [`MotwWriter`] that invokes the real platform writer (`WindowsMotwWriter` on
/// Windows, `PlatformMotwWriter` elsewhere) AND records every committed path stamped with
/// `ZoneId=3` so the CLI can verify and report MotW confirmation on all platforms.
pub struct VerifyingMotwWriter {
    inner: Arc<dyn MotwWriter>,
    stamped: Mutex<HashSet<PathBuf>>,
}

impl VerifyingMotwWriter {
    /// Creates a new [`VerifyingMotwWriter`] wrapping the platform's default [`MotwWriter`].
    pub fn new() -> Self {
        Self {
            inner: default_motw_writer(),
            stamped: Mutex::new(HashSet::new()),
        }
    }

    /// Returns `true` if `path` was successfully stamped with `MOTW_ZONE_CONTENT` (`ZoneId=3`).
    pub fn was_stamped_zone3(&self, path: &Path) -> bool {
        let recorded = self
            .stamped
            .lock()
            .map(|g| g.contains(path))
            .unwrap_or(false);
        if !recorded {
            return false;
        }
        #[cfg(windows)]
        {
            let ads = justdrop_core::zone_identifier_path(path);
            std::fs::read_to_string(&ads)
                .map(|c| c == MOTW_ZONE_CONTENT)
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            let _ = MOTW_ZONE_CONTENT;
            true
        }
    }
}

impl Default for VerifyingMotwWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl MotwWriter for VerifyingMotwWriter {
    fn pre_commit_stamp(&self, staged_path: &Path) -> justdrop_core::Result<()> {
        self.inner.pre_commit_stamp(staged_path)
    }

    fn stamp_file(&self, path: &Path) -> justdrop_core::Result<()> {
        self.inner.stamp_file(path)?;
        if let Ok(mut guard) = self.stamped.lock() {
            guard.insert(path.to_path_buf());
        }
        Ok(())
    }
}

/// Computes the formatted SHA-256 TLS certificate fingerprint (`aa:bb:...`) for an `AirDropEngine`.
pub fn tls_fingerprint_colon_hex(engine: &AirDropEngine) -> String {
    let digest = Sha256::digest(engine.identity().cert.as_ref());
    digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Executes `justdrop receive`.
pub async fn run(args: &ReceiveArgs) -> Result<String> {
    let clamped_duration_secs = args.duration_secs.clamp(1, MAX_EVERYONE_DURATION_SECS);
    if args.visibility == VisibilityArg::Everyone && args.duration_secs > MAX_EVERYONE_DURATION_SECS
    {
        eprintln!(
            "warning: --duration-secs {} exceeds 10-minute security limit; clamped to {}s",
            args.duration_secs, MAX_EVERYONE_DURATION_SECS
        );
    }

    let visibility_mode = match args.visibility {
        VisibilityArg::Off => VisibilityMode::Off,
        VisibilityArg::Contacts => VisibilityMode::ContactsOnly,
        VisibilityArg::Everyone => {
            VisibilityMode::everyone_for(Duration::from_secs(clamped_duration_secs))
        }
    };

    let mut cfg = AirDropConfig::new(&args.name, &args.save_dir, args.bind);
    cfg.visibility = visibility_mode;

    let motw = Arc::new(VerifyingMotwWriter::new());
    let (engine, mut events) =
        AirDropEngine::start(cfg, Arc::clone(&motw) as Arc<dyn MotwWriter>).await?;

    let fingerprint = tls_fingerprint_colon_hex(&engine);
    println!("=== JustDrop AirDrop Receiver ===");
    println!("  Device Name:     {}", sanitize_terminal_text(&args.name));
    println!("  Listening On:    https://{}", engine.local_addr());
    println!("  TLS SHA-256:     {fingerprint}");
    println!("  Save Directory:  {}", args.save_dir.display());
    match args.visibility {
        VisibilityArg::Off => println!("  Visibility:      Off (incoming offers declined)"),
        VisibilityArg::Contacts => {
            println!("  Visibility:      ContactsOnly (unauthenticated offers declined)")
        }
        VisibilityArg::Everyone => println!(
            "  Visibility:      Everyone (auto-fallback to ContactsOnly after {}s)",
            clamped_duration_secs
        ),
    }
    if args.auto_accept {
        println!(
            "  WARNING:         --auto-accept enabled (strict path sanitization, atomic staging, and MotW ZoneId=3 remain enforced)"
        );
    }
    println!("Press Ctrl+C to stop receiving.\n");

    let mut fallback_sleep = if args.visibility == VisibilityArg::Everyone {
        Some(Box::pin(tokio::time::sleep(Duration::from_secs(
            clamped_duration_secs,
        ))))
    } else {
        None
    };

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                println!("\nCtrl+C received; shutting down AirDrop receiver cleanly.");
                break;
            }
            _ = async {
                if let Some(sleep) = fallback_sleep.as_mut() {
                    sleep.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                fallback_sleep = None;
                engine.set_visibility(VisibilityMode::ContactsOnly);
                println!(
                    "[visibility] 10-minute Everyone window expired; automatically fell back to ContactsOnly."
                );
            }
            maybe_event = events.recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                handle_event(event, args.auto_accept, &motw).await?;
            }
        }
    }

    engine.shutdown();
    Ok(String::new())
}

async fn handle_event(
    event: EngineEvent,
    auto_accept: bool,
    motw: &VerifyingMotwWriter,
) -> Result<()> {
    match event {
        EngineEvent::Discovered {
            peer,
            sender_computer_name,
            sender_model_name,
        } => {
            let who = sender_computer_name
                .as_deref()
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| "Unknown".to_string());
            let model = sender_model_name
                .as_deref()
                .map(sanitize_terminal_text)
                .unwrap_or_else(|| "-".to_string());
            println!("[discover] Peer {peer} ({who} / {model}) probed /Discover");
        }
        EngineEvent::IncomingOffer(offer) => {
            let sender = sanitize_terminal_text(&offer.sender_computer_name);
            let model = sanitize_terminal_text(&offer.sender_model_name);
            println!(
                "\n[offer #{}] From '{}' ({}) at {}:",
                offer.id, sender, model, offer.peer
            );
            for file in &offer.files {
                let name = sanitize_terminal_text(&file.name);
                let size_str = file
                    .size
                    .map(format_bytes)
                    .unwrap_or_else(|| "unknown size".to_string());
                let kind = if file.is_directory { "dir" } else { "file" };
                println!(
                    "  - {name} ({kind}, {size_str}, uti={})",
                    sanitize_terminal_text(&file.file_type)
                );
            }
            for url in &offer.urls {
                println!("  - URL: {}", sanitize_terminal_text(url));
            }

            if auto_accept {
                println!("[offer #{}] Auto-accepting transfer...", offer.id);
                offer.accept();
            } else {
                let accept = prompt_yes_no("Accept transfer? [y/N]: ").await?;
                if accept {
                    println!("[offer #{}] Accepted.", offer.id);
                    offer.accept();
                } else {
                    println!("[offer #{}] Declined.", offer.id);
                    offer.decline();
                }
            }
        }
        EngineEvent::TransferReceived(transfer) => {
            println!(
                "\n[received #{}] Committed {} file(s) ({}):",
                transfer.id,
                transfer.committed_files.len(),
                format_bytes(transfer.total_bytes)
            );
            for path in &transfer.committed_files {
                let sha = sha256_file_hex(path).unwrap_or_else(|_| "error".to_string());
                let motw_ok = motw.was_stamped_zone3(path);
                let motw_label = if motw_ok {
                    "MotW ZoneId=3 OK"
                } else {
                    "MotW MISSING"
                };
                println!("  - {} | sha256={} | {}", path.display(), sha, motw_label);
            }
            if !transfer.live_photo_pairs.is_empty() {
                for pair in &transfer.live_photo_pairs {
                    println!(
                        "  [Live Photo] stem='{}' ({} + {})",
                        sanitize_terminal_text(&pair.stem),
                        pair.image_path.display(),
                        pair.video_path.display()
                    );
                }
            }
        }
        EngineEvent::UrlsReceived { id, urls } => {
            println!("[received #{id}] URLs (not auto-opened for security):");
            for url in urls {
                println!("  - {}", sanitize_terminal_text(&url));
            }
        }
        EngineEvent::TransferRejected { id, reason } => {
            println!(
                "[rejected #{id}] Blocked by policy/sanitizer: {}",
                sanitize_terminal_text(&reason)
            );
        }
        EngineEvent::TransferFailed { id, error } => {
            eprintln!("[failed #{id}] {error}");
        }
        EngineEvent::Withdrawn { id } => {
            println!("[withdrawn #{id}] Sender cancelled or offer timed out.");
        }
    }
    Ok(())
}

async fn prompt_yes_no(prompt: &str) -> Result<bool> {
    let prompt_owned = prompt.to_string();
    tokio::task::spawn_blocking(move || -> Result<bool> {
        print!("{prompt_owned}");
        io::stdout()
            .flush()
            .map_err(|e| CliError::io("flush stdout prompt", e))?;
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| CliError::io("read confirmation from stdin", e))?;
        let answer = line.trim().to_ascii_lowercase();
        Ok(matches!(answer.as_str(), "y" | "yes"))
    })
    .await
    .map_err(|e| CliError::TransferFailed(format!("prompt task failed: {e}")))?
}

/// Computes lowercase hex SHA-256 of arbitrary bytes (helper shared with sibling commands).
pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}
