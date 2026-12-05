//! `justdrop restore-wifi` — One-shot Wi-Fi & `awdl0` cleanup via `justdrop_service::WifiRestorer`.

use crate::error::Result;
use crate::{LangArg, default_service_data_dir};
use clap::Args;
use justdrop_diag::Locale;
use justdrop_service::{
    CrashMarkerStore, FirewallManager, MockFirewallManager, MockRadioProcessController,
    OsRadioProcessController, RadioProcessController, RestoreReport, RestoreTrigger, WifiRestorer,
};
use serde::Serialize;
use std::fmt::Write as _;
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

    let report = if args.dry_run {
        // Exercise `WifiRestorer` end-to-end against non-destructive mock backends and an
        // isolated temp marker path so no OS state is modified during `--dry-run`.
        let temp_dir = tempfile::tempdir().map_err(|e| {
            crate::error::CliError::io("create dry-run temp directory for restore-wifi", e)
        })?;
        let dry_marker_store = CrashMarkerStore::new(temp_dir.path().join("dry_run_marker.json"));
        let firewall: Arc<dyn FirewallManager> = Arc::new(MockFirewallManager::new());
        let proc_ctrl: Arc<dyn RadioProcessController> =
            Arc::new(MockRadioProcessController::new());
        let restorer = WifiRestorer::new(dry_marker_store, firewall, proc_ctrl);
        restorer.restore_wifi(RestoreTrigger::ManualRequest)?
    } else {
        let marker_store = CrashMarkerStore::new(&real_marker_path);
        let firewall: Arc<dyn FirewallManager> = default_firewall();
        let proc_ctrl: Arc<dyn RadioProcessController> =
            Arc::new(OsRadioProcessController::new(None)?);
        let restorer = WifiRestorer::new(marker_store, firewall, proc_ctrl);
        restorer.restore_wifi(RestoreTrigger::ManualRequest)?
    };

    if args.json {
        let payload = RestoreWifiJsonOutput {
            dry_run: args.dry_run,
            locale,
            real_crash_marker_present,
            report,
        };
        return Ok(serde_json::to_string_pretty(&payload)?);
    }

    Ok(render_human_report(
        &report,
        locale,
        args.dry_run,
        real_crash_marker_present,
    ))
}

fn default_firewall() -> Arc<dyn FirewallManager> {
    #[cfg(windows)]
    {
        Arc::new(justdrop_service::WindowsFirewallManager::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(MockFirewallManager::new())
    }
}

fn render_human_report(
    report: &RestoreReport,
    locale: Locale,
    dry_run: bool,
    real_marker_present: bool,
) -> String {
    let mut out = String::new();
    match locale {
        Locale::ZhCn => {
            let mode = if dry_run {
                "预演模式 (--dry-run)"
            } else {
                "实机执行"
            };
            let _ = writeln!(out, "=== JustDrop Wi-Fi 一键恢复 ({mode}) ===");
            let _ = writeln!(out, "{}", report.summary_zh);
            let _ = writeln!(out);
            let _ = writeln!(out, "  触发原因:           {:?}", report.triggered_by);
            let _ = writeln!(
                out,
                "  检测到异常标记:     {} (磁盘真实标记={})",
                yn(report.stale_marker_found, locale),
                yn(real_marker_present, locale)
            );
            let _ = writeln!(
                out,
                "  停止无线电子进程:   {}",
                yn(report.radio_process_terminated, locale)
            );
            let _ = writeln!(
                out,
                "  清理 awdl0 防火墙:  {} 条",
                report.removed_firewall_rules.len()
            );
            let _ = writeln!(
                out,
                "  回收虚拟网卡 awdl0: {}",
                yn(report.virtual_adapter_torn_down, locale)
            );
            let _ = writeln!(
                out,
                "  清除崩溃恢复标记:   {}",
                yn(report.crash_marker_cleared, locale)
            );
            if dry_run {
                let _ = writeln!(
                    out,
                    "\n提示：当前为 --dry-run 模式，未对系统防火墙或磁盘标记执行写入操作。"
                );
            }
        }
        Locale::EnUs => {
            let mode = if dry_run { "DRY-RUN" } else { "LIVE" };
            let _ = writeln!(out, "=== JustDrop Wi-Fi Recovery ({mode}) ===");
            let _ = writeln!(out, "{}", report.summary_en);
            let _ = writeln!(out);
            let _ = writeln!(out, "  Trigger:                {:?}", report.triggered_by);
            let _ = writeln!(
                out,
                "  Stale Marker Found:     {} (host marker present={})",
                yn(report.stale_marker_found, locale),
                yn(real_marker_present, locale)
            );
            let _ = writeln!(
                out,
                "  Radio Process Stopped:  {}",
                yn(report.radio_process_terminated, locale)
            );
            let _ = writeln!(
                out,
                "  Firewall Rules Removed: {}",
                report.removed_firewall_rules.len()
            );
            let _ = writeln!(
                out,
                "  awdl0 Torn Down:        {}",
                yn(report.virtual_adapter_torn_down, locale)
            );
            let _ = writeln!(
                out,
                "  Crash Marker Cleared:   {}",
                yn(report.crash_marker_cleared, locale)
            );
            if dry_run {
                let _ = writeln!(
                    out,
                    "\nNote: --dry-run mode active; no OS firewall rules or host crash markers were modified."
                );
            }
        }
    }
    out
}

const fn yn(v: bool, locale: Locale) -> &'static str {
    match (v, locale) {
        (true, Locale::ZhCn) => "是",
        (false, Locale::ZhCn) => "否",
        (true, Locale::EnUs) => "Yes",
        (false, Locale::EnUs) => "No",
    }
}
