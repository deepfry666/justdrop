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
    CrashMarkerStore, FirewallManager, MockFirewallManager, MockOemWifiDriverRestorer,
    MockRadioProcessController, OemWifiDriverRestorer, OsOemWifiDriverRestorer,
    OsRadioProcessController, RadioProcessController, RestoreReport, RestoreTrigger, WifiRestorer,
};
use serde::Serialize;
use std::fmt::Write as _;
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

fn default_crash_marker_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            return PathBuf::from(pd)
                .join("JustDrop")
                .join("radio_takeover.marker.json");
        }
        PathBuf::from(r"C:\ProgramData\JustDrop\radio_takeover.marker.json")
    }
    #[cfg(not(windows))]
    {
        std::env::temp_dir()
            .join("justdrop-service")
            .join("radio_takeover.marker.json")
    }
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

fn discover_oem_script(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if explicit.is_some() {
        return explicit;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for rel in [
            "restore-oem-wifi.ps1",
            "scripts\\restore-oem-wifi.ps1",
            "scripts/restore-oem-wifi.ps1",
        ] {
            let candidate = dir.join(rel);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn run(cli: &Cli) -> Result<String, Box<dyn std::error::Error>> {
    let locale: Locale = cli.lang.into();
    let real_marker_path = cli
        .crash_marker
        .clone()
        .unwrap_or_else(default_crash_marker_path);
    let real_crash_marker_present = real_marker_path.exists();

    let report = if cli.dry_run {
        let dry_marker_path = std::env::temp_dir().join(format!(
            "justdrop-restore-wifi-dry-run-{}.json",
            std::process::id()
        ));
        let marker_store = CrashMarkerStore::new(&dry_marker_path);
        let firewall: Arc<dyn FirewallManager> = Arc::new(MockFirewallManager::new());
        let proc_ctrl: Arc<dyn RadioProcessController> =
            Arc::new(MockRadioProcessController::new());
        let mut restorer = WifiRestorer::new(marker_store, firewall, proc_ctrl);
        if !cli.skip_oem_rollback {
            let oem: Arc<dyn OemWifiDriverRestorer> = Arc::new(MockOemWifiDriverRestorer::new());
            restorer = restorer.with_oem_restorer(oem);
        }
        restorer.restore_wifi(RestoreTrigger::ManualRequest)?
    } else {
        let marker_store = CrashMarkerStore::new(&real_marker_path);
        let firewall = default_firewall();
        let proc_ctrl: Arc<dyn RadioProcessController> =
            Arc::new(OsRadioProcessController::new(None)?);
        let mut restorer = WifiRestorer::new(marker_store, firewall, proc_ctrl);
        if !cli.skip_oem_rollback {
            let oem_script = discover_oem_script(cli.oem_script.clone());
            let oem: Arc<dyn OemWifiDriverRestorer> =
                Arc::new(OsOemWifiDriverRestorer::new(oem_script));
            restorer = restorer.with_oem_restorer(oem);
        }
        restorer.restore_wifi(RestoreTrigger::ManualRequest)?
    };

    if cli.json {
        let payload = RestoreJsonPayload {
            dry_run: cli.dry_run,
            locale,
            real_crash_marker_present,
            report,
        };
        return Ok(serde_json::to_string_pretty(&payload)?);
    }

    Ok(render_bilingual(
        &report,
        locale,
        cli.dry_run,
        real_crash_marker_present,
    ))
}

fn render_bilingual(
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
                "实机恢复"
            };
            let _ = writeln!(out, "=== JustDrop 独立 Wi-Fi 一键恢复工具 ({mode}) ===");
            let _ = writeln!(out, "中文摘要: {}", report.summary_zh);
            let _ = writeln!(out, "Summary:  {}", report.summary_en);
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "  异常标记检测:      {} (宿主机磁盘标记={})",
                yn(report.stale_marker_found, locale),
                yn(real_marker_present, locale)
            );
            let _ = writeln!(
                out,
                "  无线电子进程停止:  {}",
                yn(report.radio_process_terminated, locale)
            );
            let _ = writeln!(
                out,
                "  清理 awdl0 防火墙: {} 条",
                report.removed_firewall_rules.len()
            );
            let _ = writeln!(
                out,
                "  回收虚拟网卡:      {}",
                yn(report.virtual_adapter_torn_down, locale)
            );
            let _ = writeln!(
                out,
                "  清除崩溃标记:      {}",
                yn(report.crash_marker_cleared, locale)
            );
            if let Some(oem) = &report.oem_driver_rollback {
                let _ = writeln!(
                    out,
                    "  原厂 Wi-Fi 驱动回滚: {} [{}] ({})",
                    yn(oem.restored, locale),
                    oem.method,
                    oem.detail
                );
            }
        }
        Locale::EnUs => {
            let mode = if dry_run { "DRY-RUN" } else { "LIVE" };
            let _ = writeln!(out, "=== JustDrop Standalone Wi-Fi Recovery ({mode}) ===");
            let _ = writeln!(out, "Summary:  {}", report.summary_en);
            let _ = writeln!(out, "中文摘要: {}", report.summary_zh);
            let _ = writeln!(out);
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
            if let Some(oem) = &report.oem_driver_rollback {
                let _ = writeln!(
                    out,
                    "  OEM Wi-Fi Driver Rollback: {} [{}] ({})",
                    yn(oem.restored, locale),
                    oem.method,
                    oem.detail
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(output) => {
            if !cli.quiet {
                print!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if !cli.quiet {
                eprintln!("justdrop-restore-wifi failed: {err}");
            }
            ExitCode::FAILURE
        }
    }
}
