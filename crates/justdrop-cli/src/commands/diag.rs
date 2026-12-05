//! `justdrop diag` — Hardware, OS, and BLE compatibility diagnostics + privacy-redacted export.

use crate::LangArg;
use crate::error::{CliError, Result, format_three_part};
use clap::Args;
use justdrop_diag::{
    BundlePaths, BusType, DiagnosticReport, GuidanceItem, Locale, LocalizedAction, MockProbe,
    NativeProbe, RawAdapter, RedactionSummary, i18n, redact_report, run_diagnostics,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Arguments for `justdrop diag`.
#[derive(Debug, Clone, Args)]
pub struct DiagArgs {
    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit structured JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,

    /// Use a built-in `MockProbe` preset (tier 1, 2, 3, or 4) instead of probing the host OS.
    #[arg(long, value_name = "TIER", value_parser = clap::value_parser!(u8).range(1..=4))]
    pub mock_tier: Option<u8>,

    /// Export a privacy-redacted diagnostic bundle (`diagnostic-report.json`,
    /// `diagnostic-summary.md`, `error-log-redacted.txt`) into `<DIR>`.
    #[arg(long, value_name = "DIR")]
    pub export_redacted: Option<PathBuf>,
}

/// Summary of an exported privacy-redacted diagnostic bundle.
#[derive(Debug, Clone, Serialize)]
pub struct ExportedBundleSummary {
    /// Path to `diagnostic-report.json`.
    pub json_path: PathBuf,
    /// Path to `diagnostic-summary.md`.
    pub markdown_path: PathBuf,
    /// Path to `error-log-redacted.txt`.
    pub error_log_path: PathBuf,
    /// Counts of pseudonymized identifiers per category.
    pub redaction_summary: RedactionSummary,
    /// Post-write verification confirming zero raw PII tokens leaked into any exported file.
    pub zero_pii_leaked: bool,
}

/// Structured JSON output for `justdrop diag --json`.
#[derive(Debug, Clone, Serialize)]
pub struct DiagJsonOutput {
    /// Selected output locale.
    pub locale: Locale,
    /// Localized verdict badge text.
    pub verdict_badge: String,
    /// Underlying diagnostic evaluation report.
    #[serde(flatten)]
    pub report: DiagnosticReport,
    /// Localized 3-part guidance items.
    pub guidance: Vec<GuidanceItem>,
    /// Localized actionable next steps.
    pub localized_actions: Vec<LocalizedAction>,
    /// Optional exported privacy-redacted bundle summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exported_bundle: Option<ExportedBundleSummary>,
}

/// Executes `justdrop diag`.
pub fn run(args: &DiagArgs) -> Result<String> {
    let locale: Locale = args.lang.into();
    let report = match args.mock_tier {
        Some(tier) => {
            let probe = build_mock_probe(tier)?;
            run_diagnostics(&probe)?
        }
        None => run_diagnostics(&NativeProbe)?,
    };

    let exported_bundle = match &args.export_redacted {
        Some(dir) => Some(export_and_verify_bundle(&report, locale, dir)?),
        None => None,
    };

    if args.json {
        let payload = DiagJsonOutput {
            locale,
            verdict_badge: report.verdict_badge(locale).to_string(),
            guidance: report.guidance(locale),
            localized_actions: report.localized_actions(locale),
            report,
            exported_bundle,
        };
        return Ok(serde_json::to_string_pretty(&payload)?);
    }

    Ok(render_human_report(
        &report,
        locale,
        exported_bundle.as_ref(),
    ))
}

/// Builds a realistic `MockProbe` preset for tier 1, 2, 3, or 4 (including sample
/// host/log PII so `--export-redacted` exercises full pseudonymization).
pub fn build_mock_probe(tier: u8) -> Result<MockProbe> {
    let mut probe = match tier {
        1 => {
            let mut p = MockProbe::tier1_ready();
            let snap = p.snapshot_mut();
            if let Some(adapter) = snap.adapters.first_mut() {
                adapter.ipv4_addresses = vec!["192.168.1.50".to_string()];
                adapter.connected_ssid = Some("StudioWiFi-5G".to_string());
            }
            snap.host.known_peers = vec!["Alice's iPhone".to_string()];
            snap.host.recent_files = vec!["IMG_0049.HEIC".to_string()];
            snap.host.recent_ssids = vec!["StudioWiFi-5G".to_string()];
            snap.telemetry.awdl_channel = Some(149);
            snap.telemetry.throughput_mbps = Some(42.5);
            snap.telemetry.recent_error_lines = vec![
                "2026-01-01T12:00:00Z INFO awdl0 initialized mac=AA:BB:CC:DD:EE:01 ipv6=fe80::1122:3344:5566:7788 host=WORKSTATION-DEV".to_string(),
                r#"2026-01-01T12:00:05Z WARN retry upload path=C:\Users\alice\Downloads\IMG_0049.HEIC peer="Alice's iPhone" ssid="StudioWiFi-5G""#.to_string(),
            ];
            p
        }
        2 => {
            let mut p = MockProbe::tier2_builtin_ax210();
            let snap = p.snapshot_mut();
            snap.telemetry.recent_error_lines = vec![
                "2026-01-01T12:00:00Z INFO built-in Intel AX210 detected mac=10:20:30:40:50:60 ipv4=192.168.1.42 host=WORKSTATION-DEV".to_string(),
                r#"2026-01-01T12:00:01Z INFO profile=C:\Users\alice\AppData\Local\JustDrop ssid="HomeWiFi-5G""#.to_string(),
            ];
            p
        }
        3 => {
            let mut p = MockProbe::tier1_ready();
            let snap = p.snapshot_mut();
            snap.adapters = vec![RawAdapter {
                friendly_name: "Intel(R) Wi-Fi 7 BE200 320MHz".to_string(),
                description: Some("Intel(R) Wi-Fi 7 BE200 320MHz".to_string()),
                manufacturer: Some("Intel Corporation".to_string()),
                hardware_ids: vec![
                    "PCI\\VEN_8086&DEV_272B&SUBSYS_00F48086&REV_1A".to_string(),
                    "PCI\\VEN_8086&DEV_272B".to_string(),
                ],
                driver_version: Some("23.80.0.7".to_string()),
                driver_provider: Some("Intel".to_string()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some("22:33:44:55:66:77".to_string()),
                ipv4_addresses: vec!["10.0.0.25".to_string()],
                ipv6_addresses: vec!["fe80::2233:44ff:fe55:6677".to_string()],
                connected_ssid: Some("LabWiFi-7".to_string()),
            }];
            snap.telemetry.recent_error_lines = vec![
                "2026-01-01T12:00:00Z WARN experimental Wi-Fi 7 adapter mac=22:33:44:55:66:77 ipv4=10.0.0.25".to_string(),
            ];
            p
        }
        4 => {
            let mut p = MockProbe::tier4_qualcomm_only();
            let snap = p.snapshot_mut();
            snap.telemetry.recent_error_lines = vec![
                "2026-01-01T12:00:00Z WARN unsupported Qualcomm FastConnect 7800 mac=DE:AD:BE:EF:00:01 ipv4=192.168.1.99".to_string(),
                r#"2026-01-01T12:00:01Z INFO user=C:\Users\alice ssid="OfficeCorp""#.to_string(),
            ];
            p
        }
        other => {
            return Err(CliError::InvalidArgument(format!(
                "unsupported --mock-tier {other} (expected 1..=4)"
            )));
        }
    };

    // Ensure host metadata is populated for consistent redaction tests.
    let snap = probe.snapshot_mut();
    if snap.host.hostname.is_none() {
        snap.host.hostname = Some("WORKSTATION-DEV".to_string());
    }
    if snap.host.username.is_none() {
        snap.host.username = Some("alice".to_string());
    }
    Ok(probe)
}

fn export_and_verify_bundle(
    report: &DiagnosticReport,
    locale: Locale,
    dir: &Path,
) -> Result<ExportedBundleSummary> {
    let redacted = redact_report(report, locale);
    let paths: BundlePaths = redacted.write_bundle_dir(dir, locale)?;

    let error_log_path = match paths.error_log_path {
        Some(p) => p,
        None => {
            let p = dir.join("error-log-redacted.txt");
            fs::write(&p, "# No recent error log entries recorded.\n")
                .map_err(|e| CliError::io("write empty error-log-redacted.txt", e))?;
            p
        }
    };

    verify_zero_pii_leaked(
        report,
        &[
            paths.json_path.as_path(),
            paths.markdown_path.as_path(),
            error_log_path.as_path(),
        ],
    )?;

    Ok(ExportedBundleSummary {
        json_path: paths.json_path,
        markdown_path: paths.markdown_path,
        error_log_path,
        redaction_summary: redacted.redaction_summary,
        zero_pii_leaked: true,
    })
}

fn verify_zero_pii_leaked(report: &DiagnosticReport, files: &[&Path]) -> Result<()> {
    let mut raw_secrets: Vec<String> = Vec::new();
    if let Some(h) = &report.host.hostname
        && h.trim().len() >= 2
    {
        raw_secrets.push(h.trim().to_string());
    }
    if let Some(u) = &report.host.username
        && u.trim().len() >= 2
    {
        raw_secrets.push(u.trim().to_string());
    }
    for peer in &report.host.known_peers {
        if peer.trim().len() >= 2 {
            raw_secrets.push(peer.trim().to_string());
        }
    }
    for file in &report.host.recent_files {
        if file.trim().len() >= 2 {
            raw_secrets.push(file.trim().to_string());
        }
    }
    for ssid in &report.host.recent_ssids {
        if ssid.trim().len() >= 2 {
            raw_secrets.push(ssid.trim().to_string());
        }
    }
    for adapter in &report.adapters {
        if let Some(mac) = &adapter.mac_address
            && !mac.trim().is_empty()
        {
            raw_secrets.push(mac.trim().to_string());
        }
        for ip in &adapter.ipv4_addresses {
            if !ip.trim().is_empty() {
                raw_secrets.push(ip.trim().to_string());
            }
        }
        for ip in &adapter.ipv6_addresses {
            if !ip.trim().is_empty() {
                raw_secrets.push(ip.trim().to_string());
            }
        }
        if let Some(ssid) = &adapter.connected_ssid
            && ssid.trim().len() >= 2
        {
            raw_secrets.push(ssid.trim().to_string());
        }
    }

    for path in files {
        let content = fs::read_to_string(path)
            .map_err(|e| CliError::io(format!("verify redacted file {}", path.display()), e))?;
        let lower = content.to_ascii_lowercase();
        for secret in &raw_secrets {
            let needle = secret.to_ascii_lowercase();
            if lower.contains(&needle) {
                return Err(CliError::RedactionLeakDetected {
                    file: path.display().to_string(),
                });
            }
        }
    }

    Ok(())
}

fn render_human_report(
    report: &DiagnosticReport,
    locale: Locale,
    exported: Option<&ExportedBundleSummary>,
) -> String {
    let mut out = String::new();
    let badge = report.verdict_badge(locale);

    match locale {
        Locale::ZhCn => {
            let _ = writeln!(out, "=== JustDrop 硬件兼容性诊断 ===");
            let _ = writeln!(out, "总体结论: {badge} ({:?})", report.verdict);
            let _ = writeln!(
                out,
                "操作系统: {} {} ({})",
                report.os.product_name,
                report.os.version_summary(),
                report.os.arch
            );
            let _ = writeln!(
                out,
                "推荐模式: {}",
                i18n::radio_mode_label(report.recommended_mode, locale)
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "[无线网卡列表]");
            if report.adapters.is_empty() {
                let _ = writeln!(out, "  (未检测到无线网卡)");
            } else {
                let _ = writeln!(
                    out,
                    "  {:<32} {:<26} {:<24} 需切模",
                    "网卡 / 芯片", "硬件 ID", "支持等级"
                );
                let _ = writeln!(out, "  {}", "-".repeat(92));
                for a in &report.adapters {
                    let ms = if a.needs_modeswitch { "是" } else { "否" };
                    let _ = writeln!(
                        out,
                        "  {:<32} {:<26} {:<24} {}",
                        truncate(&a.chipset, 30),
                        truncate(&a.hardware_id_display, 24),
                        i18n::tier_label(a.tier, locale),
                        ms
                    );
                }
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "[蓝牙 LE 能力]");
            let _ = writeln!(
                out,
                "  适配器存在: {} | BLE: {} | 外设广播(Peripheral): {} | 硬件卸载: {} | 蓝牙已开启: {} | 可主动发起发送: {}",
                yn(report.ble.adapter_present, locale),
                yn(report.ble.is_low_energy_supported, locale),
                yn(report.ble.is_peripheral_role_supported, locale),
                yn(report.ble.is_advertisement_offload_supported, locale),
                yn(report.ble.is_radio_on, locale),
                yn(report.ble.can_initiate_send(), locale),
            );
            if let Some(err) = &report.ble.probe_error {
                let _ = writeln!(out, "  探测说明: {err}");
            }
        }
        Locale::EnUs => {
            let _ = writeln!(out, "=== JustDrop Hardware Compatibility Diagnostics ===");
            let _ = writeln!(out, "Overall Verdict:  {badge} ({:?})", report.verdict);
            let _ = writeln!(
                out,
                "Operating System: {} {} ({})",
                report.os.product_name,
                report.os.version_summary(),
                report.os.arch
            );
            let _ = writeln!(
                out,
                "Recommended Mode: {}",
                i18n::radio_mode_label(report.recommended_mode, locale)
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "[Wireless Adapters]");
            if report.adapters.is_empty() {
                let _ = writeln!(out, "  (No wireless adapters detected)");
            } else {
                let _ = writeln!(
                    out,
                    "  {:<32} {:<26} {:<28} ModeSwitch",
                    "Adapter / Chipset", "Hardware ID", "Tier"
                );
                let _ = writeln!(out, "  {}", "-".repeat(98));
                for a in &report.adapters {
                    let ms = if a.needs_modeswitch { "Yes" } else { "No" };
                    let _ = writeln!(
                        out,
                        "  {:<32} {:<26} {:<28} {}",
                        truncate(&a.chipset, 30),
                        truncate(&a.hardware_id_display, 24),
                        i18n::tier_label(a.tier, locale),
                        ms
                    );
                }
            }
            let _ = writeln!(out);
            let _ = writeln!(out, "[Bluetooth LE Capabilities]");
            let _ = writeln!(
                out,
                "  Adapter: {} | BLE: {} | Peripheral Role: {} | Offload: {} | Radio On: {} | Can Initiate Send: {}",
                yn(report.ble.adapter_present, locale),
                yn(report.ble.is_low_energy_supported, locale),
                yn(report.ble.is_peripheral_role_supported, locale),
                yn(report.ble.is_advertisement_offload_supported, locale),
                yn(report.ble.is_radio_on, locale),
                yn(report.ble.can_initiate_send(), locale),
            );
            if let Some(err) = &report.ble.probe_error {
                let _ = writeln!(out, "  Probe Note: {err}");
            }
        }
    }

    let guidance = report.guidance(locale);
    if !guidance.is_empty() {
        let _ = writeln!(out);
        match locale {
            Locale::ZhCn => {
                let _ = writeln!(out, "[诊断说明（发生了什么 / 为什么 / 怎么解决）]");
            }
            Locale::EnUs => {
                let _ = writeln!(out, "[Guidance (What Happened / Why / How to Fix)]");
            }
        }
        for item in &guidance {
            let _ = writeln!(out, "- [{:?}] {:?}", item.severity, item.code);
            let _ = writeln!(
                out,
                "{}",
                format_three_part(locale, &item.what_happened, &item.why, &item.how_to_fix)
            );
        }
    }

    let actions = report.localized_actions(locale);
    if !actions.is_empty() {
        let _ = writeln!(out);
        match locale {
            Locale::ZhCn => {
                let _ = writeln!(out, "[建议下一步]");
            }
            Locale::EnUs => {
                let _ = writeln!(out, "[Recommended Next Steps]");
            }
        }
        for (idx, act) in actions.iter().enumerate() {
            let _ = writeln!(out, "  {}. {}", idx + 1, act.label);
        }
    }

    if let Some(bundle) = exported {
        let _ = writeln!(out);
        match locale {
            Locale::ZhCn => {
                let _ = writeln!(out, "[脱敏诊断包已导出]");
                let _ = writeln!(out, "  JSON 报告:  {}", bundle.json_path.display());
                let _ = writeln!(out, "  Markdown:   {}", bundle.markdown_path.display());
                let _ = writeln!(out, "  脱敏日志:   {}", bundle.error_log_path.display());
                let _ = writeln!(
                    out,
                    "  隐私校验:   PASS（已确认零原始 MAC/IP/主机名/用户名泄露；脱敏统计 MAC={} IP={} HOST={} USER={} SSID={}）",
                    bundle.redaction_summary.mac_count,
                    bundle.redaction_summary.ip_count,
                    bundle.redaction_summary.host_count,
                    bundle.redaction_summary.user_count,
                    bundle.redaction_summary.ssid_count,
                );
            }
            Locale::EnUs => {
                let _ = writeln!(out, "[Privacy-Redacted Diagnostic Bundle Exported]");
                let _ = writeln!(out, "  JSON Report:  {}", bundle.json_path.display());
                let _ = writeln!(out, "  Markdown:     {}", bundle.markdown_path.display());
                let _ = writeln!(out, "  Redacted Log: {}", bundle.error_log_path.display());
                let _ = writeln!(
                    out,
                    "  Leak Check:   PASS (zero raw MAC/IP/host/user PII leaked; redacted MAC={} IP={} HOST={} USER={} SSID={})",
                    bundle.redaction_summary.mac_count,
                    bundle.redaction_summary.ip_count,
                    bundle.redaction_summary.host_count,
                    bundle.redaction_summary.user_count,
                    bundle.redaction_summary.ssid_count,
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

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars > 3 {
        let mut out: String = s.chars().take(max_chars - 3).collect();
        out.push_str("...");
        out
    } else {
        s.chars().take(max_chars).collect()
    }
}
