//! `justdrop restore-wifi` — One-shot Wi-Fi & `awdl0` cleanup via `justdrop_service::WifiRestorer`.

use crate::error::Result;
use crate::{LangArg, default_service_data_dir};
use clap::Args;
use justdrop_diag::Locale;
use justdrop_service::{
    CrashMarkerStore, FirewallManager, MockFirewallManager, MockRadioProcessController,
    OsRadioProcessController, RadioProcessController, RestoreReport, RestoreTrigger, WifiRestorer,
    default_firewall, render_restore_report,
};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;

/// Arguments for `justdrop restore-wifi`.
#[derive(Debug, Clone, Args)]
pub struct RestoreWifiArgs {
    /// Preview recovery using non-destructive mock controllers without mutating OS firewall rules or crash markers.
    #[arg(long)]
    pub dry_run: bool,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit structured JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,

    /// Optional explicit path to the crash recovery marker file.
    #[arg(long, value_name = "PATH", hide = true)]
    pub crash_marker: Option<PathBuf>,
}

/// Structured JSON output for `justdrop restore-wifi --json`.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreWifiJsonOutput {
    /// Whether this invocation ran in non-destructive `--dry-run` mode.
    pub dry_run: bool,
    /// Selected output locale.
    pub locale: Locale,
    /// Whether a real crash marker currently exists on disk (inspected read-only in dry-run).
    pub real_crash_marker_present: bool,
    /// Bilingual `RestoreReport` produced by `justdrop_service::WifiRestorer`.
    pub report: RestoreReport,
}

/// Executes `justdrop restore-wifi`.
pub fn run(args: &RestoreWifiArgs) -> Result<String> {
    let locale: Locale = args.lang.into();
    let real_marker_path = args
        .crash_marker
        .clone()
        .unwrap_or_else(|| default_service_data_dir().join("radio_takeover.marker.json"));
    let real_crash_marker_present = real_marker_path.exists();

    let _dry_tmp;
    let (marker_store, firewall, proc_ctrl): (
        CrashMarkerStore,
        Arc<dyn FirewallManager>,
        Arc<dyn RadioProcessController>,
    ) = if args.dry_run {
        // Exercise `WifiRestorer` end-to-end against non-destructive mock backends and an
        // isolated temp marker path so no OS state is modified during `--dry-run`.
        let temp_dir = tempfile::tempdir().map_err(|e| {
            crate::error::CliError::io("create dry-run temp directory for restore-wifi", e)
        })?;
        let store = CrashMarkerStore::new(temp_dir.path().join("dry_run_marker.json"));
        _dry_tmp = Some(temp_dir);
        (
            store,
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
        )
    } else {
        _dry_tmp = None;
        (
            CrashMarkerStore::new(&real_marker_path),
            default_firewall(),
            Arc::new(OsRadioProcessController::new(None)?),
        )
    };
    let report = WifiRestorer::new(marker_store, firewall, proc_ctrl)
        .restore_wifi(RestoreTrigger::ManualRequest)?;

    if args.json {
        let payload = RestoreWifiJsonOutput {
            dry_run: args.dry_run,
            locale,
            real_crash_marker_present,
            report,
        };
        return Ok(serde_json::to_string_pretty(&payload)?);
    }

    Ok(render_restore_report(
        &report,
        locale,
        args.dry_run,
        real_crash_marker_present,
    ))
}
