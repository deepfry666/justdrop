//! Standalone emergency Wi-Fi recovery utility (`justdrop-restore-wifi`).
//!
//! Runs [`justdrop_service::WifiRestorer::restore_wifi`] with [`RestoreTrigger::ManualRequest`]
//! to terminate active radio daemons, remove `awdl0` firewall rules, tear down virtual adapters,
//! optionally roll back built-in PCIe Wi-Fi drivers to OEM PnP drivers, and clear stale crash
//! markers — guaranteeing zero-brick Wi-Fi recovery even when `justdrop-service` or the UI is
//! unavailable.

use clap::{Parser, ValueEnum};
use justdrop_diag::Locale;
use justdrop_service::{
    CrashMarkerStore, MockFirewallManager, MockOemWifiDriverRestorer, MockRadioProcessController,
    OsOemWifiDriverRestorer, OsRadioProcessController, RestoreReport, RestoreTrigger, WifiRestorer,
    default_firewall, default_service_data_dir, discover_installed_oem_wifi_script,
    render_restore_report, stop_justdrop_service_if_running,
};
use serde::Serialize;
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
    about = "Standalone JustDrop Wi-Fi emergency recovery tool (stops radio daemons, cleans awdl0 firewall rules, rolls back OEM Wi-Fi PnP driver, clears crash markers)"
)]
struct Cli {
    /// Preview recovery using non-destructive mock controllers without mutating OS state.
    #[arg(long)]
    dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,

    /// Suppress human-readable stdout output (ideal for silent installer/uninstaller hooks).
    #[arg(short, long)]
    quiet: bool,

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
}

#[derive(Debug, Serialize)]
struct RestoreJsonPayload {
    dry_run: bool,
    locale: Locale,
    real_crash_marker_present: bool,
    report: RestoreReport,
}

fn run(cli: &Cli) -> Result<(String, bool), Box<dyn std::error::Error>> {
    let locale: Locale = cli.lang.into();
    let real_marker_path = cli
        .crash_marker
        .clone()
        .unwrap_or_else(|| default_service_data_dir().join("radio_takeover.marker.json"));
    let real_crash_marker_present = real_marker_path.exists();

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
        let r = WifiRestorer::new(
            CrashMarkerStore::new(&real_marker_path),
            default_firewall(),
            Arc::new(OsRadioProcessController::new(None)?),
        );
        if cli.skip_oem_rollback {
            r
        } else {
            r.with_oem_restorer(Arc::new(OsOemWifiDriverRestorer::new(oem_script)))
        }
    };
    let report = restorer.restore_wifi(RestoreTrigger::ManualRequest)?;
    let oem_verified = cli.skip_oem_rollback || report.is_oem_recovery_verified();

    if cli.json {
        let payload = RestoreJsonPayload {
            dry_run: cli.dry_run,
            locale,
            real_crash_marker_present,
            report,
        };
        return Ok((serde_json::to_string_pretty(&payload)?, oem_verified));
    }

    Ok((
        render_restore_report(&report, locale, cli.dry_run, real_crash_marker_present),
        oem_verified,
    ))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok((output, oem_verified)) => {
            if !cli.quiet {
                print!("{output}");
            }
            if oem_verified {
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
    }
}
