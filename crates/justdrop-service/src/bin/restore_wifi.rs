//! Standalone emergency Wi-Fi recovery utility (`justdrop-restore-wifi`).
//!
//! Prefers notifying a running `justdrop-service` instance over the Control Pipe to execute
//! `RestoreWifi` cleanly; if the service is offline or recovery is incomplete, falls back to
//! [`justdrop_service::WifiRestorer::restore_wifi`] with [`RestoreTrigger::ManualRequest`]
//! (including residual radio process-name cleanup, `awdl0` firewall cleanup, OEM PnP driver
//! rollback, and crash marker cleanup) — guaranteeing zero-brick Wi-Fi recovery even when
//! `justdrop-service` or the UI is unavailable.

use clap::{Parser, ValueEnum};
use justdrop_diag::Locale;
use justdrop_service::{
    CrashMarkerStore, MockFirewallManager, MockOemWifiDriverRestorer, MockRadioProcessController,
    OsOemWifiDriverRestorer, OsRadioProcessController, RestoreReport, RestoreTrigger, WifiRestorer,
    default_firewall, default_service_data_dir, discover_installed_oem_wifi_script,
    render_restore_report, stop_justdrop_service_if_running,
};
use serde::Serialize;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

/// Output language selector for `justdrop-restore-wifi`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum LangArg {
    /// Simplified Chinese (`zh-CN`).
    #[default]
    #[value(name = "zh-CN", alias = "zh", alias = "zh-cn")]
    ZhCn,
    /// English (`en-US`).
    #[value(name = "en-US", alias = "en", alias = "en-us")]
    EnUs,
}

impl From<LangArg> for Locale {
    fn from(value: LangArg) -> Self {
        match value {
            LangArg::ZhCn => Locale::ZhCn,
            LangArg::EnUs => Locale::EnUs,
        }
    }
}

/// JustDrop standalone Wi-Fi one-click recovery tool (`justdrop-restore-wifi`).
#[derive(Debug, Parser)]
#[command(
    name = "justdrop-restore-wifi",
    version,
    about = "Standalone JustDrop Wi-Fi emergency recovery tool (notifies running service or stops residual radio daemons, cleans awdl0 firewall rules, rolls back OEM Wi-Fi PnP driver, clears crash markers)"
)]
struct Cli {
    /// Preview recovery using non-destructive mock controllers without mutating OS state.
    #[arg(long)]
    dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,

    /// Suppress human-readable stdout output and interactive pause (for silent installer/uninstaller hooks).
    #[arg(short, long)]
    quiet: bool,

    /// Skip waiting for Enter when attached to an interactive console window.
    #[arg(long)]
    no_pause: bool,

    /// Display language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    lang: LangArg,

    /// Optional explicit path to the crash recovery marker file.
    #[arg(long, value_name = "PATH")]
    crash_marker: Option<PathBuf>,

    /// Optional explicit path to `restore-oem-wifi.ps1` for PCIe OEM PnP driver rollback.
    #[arg(long, value_name = "PATH")]
    oem_script: Option<PathBuf>,

    /// Skip the optional OEM Wi-Fi PnP driver rollback step.
    #[arg(long)]
    skip_oem_rollback: bool,

    /// Purge staged JustDrop regproxy Driver Store package, local public cert, and rollback state (-FullCleanup).
    #[arg(long)]
    purge: bool,
}

#[derive(Debug, Serialize)]
struct RestoreJsonPayload {
    dry_run: bool,
    locale: Locale,
    real_crash_marker_present: bool,
    via_service_pipe: bool,
    report: RestoreReport,
}

/// Attempts to ask a running `justdrop-service` over `\\.\pipe\JustDrop.Control.v1` to
/// execute `RestoreWifi` so the service cleanly updates its internal state machine and stops
/// active sessions before local fallback is needed.
#[cfg(windows)]
fn try_restore_via_running_service() -> Option<RestoreReport> {
    use justdrop_service::{CONTROL_PIPE_PATH, RpcMethod, WindowsNamedPipeClient};
    use std::sync::mpsc;
    use std::time::Duration;

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let report = (|| -> Option<RestoreReport> {
            let mut client = WindowsNamedPipeClient::connect(CONTROL_PIPE_PATH).ok()?;
            let resp = client
                .call_sync(RpcMethod::RestoreWifi, serde_json::json!({}))
                .ok()?;
            if !resp.ok {
                return None;
            }
            serde_json::from_value::<RestoreReport>(resp.result?).ok()
        })();
        let _ = tx.send(report);
    });

    rx.recv_timeout(Duration::from_secs(20)).ok().flatten()
}

#[cfg(not(windows))]
fn try_restore_via_running_service() -> Option<RestoreReport> {
    None
}
fn run(cli: &Cli) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let locale: Locale = cli.lang.into();
    let real_marker_path = cli
        .crash_marker
        .clone()
        .unwrap_or_else(|| default_service_data_dir().join("radio_takeover.marker.json"));
    let real_crash_marker_present = real_marker_path.exists();

    let can_use_service_pipe = !cli.dry_run
        && !cli.purge
        && cli.crash_marker.is_none()
        && cli.oem_script.is_none()
        && !cli.skip_oem_rollback;

    let mut via_service_pipe = false;
    let report = if can_use_service_pipe
        && let Some(service_report) = try_restore_via_running_service()
        && service_report.succeeded
        && service_report.is_oem_recovery_verified()
    {
        via_service_pipe = true;
        service_report
    } else {
        let restorer = if cli.dry_run {
            let dry_marker_path = std::env::temp_dir().join(format!(
                "justdrop-restore-wifi-dry-run-{}.json",
                std::process::id()
            ));
            let r = WifiRestorer::new(
                CrashMarkerStore::new(&dry_marker_path),
                Arc::new(MockFirewallManager::new()),
                Arc::new(MockRadioProcessController::new()),
            );
            if cli.skip_oem_rollback {
                r
            } else {
                r.with_oem_restorer(Arc::new(MockOemWifiDriverRestorer::new()))
            }
        } else {
            // Stop JustDropService first if running so it releases its Job Object, Wintun awdl0,
            // and any active radio daemon before rolling back OEM Wi-Fi.
            let _ = stop_justdrop_service_if_running()?;
            let oem_script = cli
                .oem_script
                .clone()
                .or_else(discover_installed_oem_wifi_script);
            let proc_ctrl =
                OsRadioProcessController::new(None)?.with_residual_process_cleanup(true);
            let r = WifiRestorer::new(
                CrashMarkerStore::new(&real_marker_path),
                default_firewall(),
                Arc::new(proc_ctrl),
            );
            if cli.skip_oem_rollback {
                r
            } else {
                r.with_oem_restorer(Arc::new(OsOemWifiDriverRestorer::new(oem_script)))
            }
        };
        restorer.restore_wifi(RestoreTrigger::ManualRequest)?
    };

    let oem_verified = cli.dry_run || cli.skip_oem_rollback || report.is_oem_recovery_verified();
    let succeeded = (cli.dry_run || cli.skip_oem_rollback || report.succeeded) && oem_verified;

    if cli.json {
        let payload = RestoreJsonPayload {
            dry_run: cli.dry_run,
            locale,
            real_crash_marker_present,
            via_service_pipe,
            report,
        };
        return Ok((serde_json::to_string_pretty(&payload)?, succeeded));
    }

    let mut rendered =
        render_restore_report(&report, locale, cli.dry_run, real_crash_marker_present);
    if via_service_pipe {
        let note = match locale {
            Locale::ZhCn => "  执行方式:           已通过运行中的 JustDrop 服务完成恢复\n",
            Locale::EnUs => "  Execution Path:         Restored via running JustDrop service\n",
        };
        rendered.push_str(note);
    }
    Ok((rendered, succeeded))
}

fn pause_if_interactive(cli: &Cli) {
    if cli.quiet || cli.json || cli.no_pause {
        return;
    }
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        let prompt = match Locale::from(cli.lang) {
            Locale::ZhCn => "\n按回车键（Enter）关闭此窗口...",
            Locale::EnUs => "\nPress Enter to close this window...",
        };
        print!("{prompt}");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match run(&cli) {
        Ok((output, succeeded)) => {
            if !cli.quiet {
                print!("{output}");
            }
            if succeeded {
                ExitCode::SUCCESS
            } else {
                if !cli.quiet && !cli.json {
                    eprintln!(
                        "justdrop-restore-wifi failed: OEM Wi-Fi driver rollback did not complete; crash marker preserved."
                    );
                }
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            if !cli.quiet {
                eprintln!("justdrop-restore-wifi failed: {err}");
            }
            ExitCode::FAILURE
        }
    };
    pause_if_interactive(&cli);
    code
}
