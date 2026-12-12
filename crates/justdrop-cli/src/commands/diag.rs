//! `justdrop diag` — Hardware, OS, and BLE compatibility diagnostics + privacy-redacted export.

use crate::LangArg;
use crate::error::{CliError, Result, format_three_part};
use clap::Args;
use justdrop_diag::{
    BundlePaths, BusType, DiagnosticReport, EvalOptions, GuidanceItem, Locale, LocalizedAction,
    MockProbe, NativeProbe, RawAdapter, RedactionSummary, i18n, redact_report,
    run_diagnostics_with_options,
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

    /// Count experimental Tier 3 built-in PCIe adapters (e.g. `RTL8821AE` `10EC:8821`)
    /// as compatible when computing the overall readiness verdict.
    #[arg(long)]
    pub allow_experimental_tier3: bool,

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
    let options = EvalOptions {
        allow_builtin_tier2: true,
        allow_experimental_tier3: args.allow_experimental_tier3,
    };
    let report = match args.mock_tier {
        Some(tier) => {
            let probe = build_mock_probe(tier)?;
            run_diagnostics_with_options(&probe, options)?
        }
        None => run_diagnostics_with_options(&NativeProbe, options)?,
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
                friendly_name: "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC".to_string(),
                description: Some("Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC".to_string()),
                manufacturer: Some("Realtek Semiconductor Corp.".to_string()),
                hardware_ids: vec![
                    "PCI\\VEN_10EC&DEV_8821&SUBSYS_882110EC&REV_00".to_string(),
                    "PCI\\VEN_10EC&DEV_8821".to_string(),
                ],
                driver_version: Some("2024.10.228.0".to_string()),
                driver_provider: Some("Realtek".to_string()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some("22:33:44:55:66:77".to_string()),
                ipv4_addresses: vec!["10.0.0.25".to_string()],
                ipv6_addresses: vec!["fe80::2233:44ff:fe55:6677".to_string()],
                connected_ssid: Some("LabWiFi-5G".to_string()),
            }];
            snap.telemetry.recent_error_lines = vec![
                "2026-01-01T12:00:00Z WARN experimental RTL8821AE adapter mac=22:33:44:55:66:77 ipv4=10.0.0.25".to_string(),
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
    fs::create_dir_all(dir)
        .map_err(|e| CliError::io(format!("create export directory {}", dir.display()), e))?;

    // Stage in a sibling temporary directory inside `dir` first and verify zero PII leaks
    // BEFORE moving files into place so a verification failure never leaves dirty files behind (`SC-15`).
    let staging = tempfile::Builder::new()
        .prefix(".justdrop-export-staging-")
        .tempdir_in(dir)
        .map_err(|e| CliError::io("create temporary diagnostic export staging dir", e))?;

    let redacted = redact_report(report, locale);
    let staged_paths: BundlePaths = redacted.write_bundle_dir(staging.path(), locale)?;

    let staged_error_log = match staged_paths.error_log_path {
        Some(p) => p,
        None => {
            let p = staging.path().join("error-log-redacted.txt");
            fs::write(&p, "# No recent error log entries recorded.\n")
                .map_err(|e| CliError::io("write empty error-log-redacted.txt", e))?;
            p
        }
    };

    verify_zero_pii_leaked(
        report,
        &[
            staged_paths.json_path.as_path(),
            staged_paths.markdown_path.as_path(),
            staged_error_log.as_path(),
        ],
    )?;

    let final_json = dir.join(
        staged_paths
            .json_path
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("diagnostic-report.json")),
    );
    let final_md = dir.join(
        staged_paths
            .markdown_path
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("diagnostic-summary.md")),
    );
    let final_log = dir.join(
        staged_error_log
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("error-log-redacted.txt")),
    );

    fs::rename(&staged_paths.json_path, &final_json)
        .map_err(|e| CliError::io("commit diagnostic-report.json", e))?;
    fs::rename(&staged_paths.markdown_path, &final_md)
        .map_err(|e| CliError::io("commit diagnostic-summary.md", e))?;
    fs::rename(&staged_error_log, &final_log)
        .map_err(|e| CliError::io("commit error-log-redacted.txt", e))?;

    Ok(ExportedBundleSummary {
        json_path: final_json,
        markdown_path: final_md,
        error_log_path: final_log,
        redaction_summary: redacted.redaction_summary,
        zero_pii_leaked: true,
    })
}

/// Checks whether `needle` (already lowercase) appears in `haystack` (already lowercase)
/// bounded by non-ASCII-alphanumeric characters on both sides so short usernames like `user`,
/// `pc`, `win`, `li`, or `id` never collide with compound words like `user_count`, `pcie`,
/// `windows`, or `hardware_id` (`SC-15`).
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_token_bounded(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let left_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_word_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
        while start < bytes.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// Common short words that legitimately appear standalone in fixed JustDrop diagnostic
/// headings/labels (e.g. "Hardware ID", "JustDrop PC", "Windows", "User"). When a user's
/// Windows username/hostname happens to equal one of these words, we verify PII-context
/// patterns (`\users\<w>`, `user=<w>`, JSON `host`/`telemetry` fields) rather than matching
/// fixed template boilerplate (`SC-15`).
fn is_common_template_word(lower: &str) -> bool {
    matches!(
        lower,
        "id" | "pc"
            | "os"
            | "ip"
            | "ok"
            | "no"
            | "on"
            | "yes"
            | "off"
            | "mac"
            | "usb"
            | "ble"
            | "win"
            | "dev"
            | "pro"
            | "user"
            | "host"
            | "file"
            | "peer"
            | "ssid"
            | "tier"
            | "wifi"
            | "wi-fi"
            | "home"
            | "ready"
            | "windows"
            | "justdrop"
    )
}

#[derive(Debug, Clone)]
struct SecretNeedle {
    lower: String,
    exact_substring: bool,
    common_template_word: bool,
}

/// Strips canonical `justdrop-diag` redaction placeholders (`[user-1]`, `[host-1]`, `[mac-1]`,
/// `[ip-1]`, `[ssid-1]`, `[peer-1]`, `[file-1]`) from a lowercased string so a Windows username
/// like `"user"` or hostname like `"host"` never false-positives on its own redaction token!
fn strip_redaction_placeholders(lower: &str) -> String {
    let mut out = String::with_capacity(lower.len());
    let mut rest = lower;
    while let Some(open) = rest.find('[') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let mut matched_len = None;
        for prefix in ["user-", "host-", "mac-", "ip-", "ssid-", "peer-", "file-"] {
            if let Some(after_prefix) = after_open.strip_prefix(prefix)
                && let Some(close) = after_prefix.find(']')
            {
                let digits = &after_prefix[..close];
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    matched_len = Some(1 + prefix.len() + close + 1);
                    break;
                }
            }
        }
        if let Some(skip) = matched_len {
            rest = &rest[open + skip..];
        } else {
            out.push('[');
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonFieldKind {
    StructuredPii,
    FreeTextLog,
    HardwareLabel,
}

fn secret_leaked_in_sanitized(sanitized: &str, needle: &SecretNeedle, kind: JsonFieldKind) -> bool {
    if needle.exact_substring {
        return sanitized.contains(&needle.lower);
    }
    match kind {
        JsonFieldKind::StructuredPii => contains_token_bounded(sanitized, &needle.lower),
        JsonFieldKind::FreeTextLog => leaked_in_sanitized_text(sanitized, needle),
        JsonFieldKind::HardwareLabel => {
            !needle.common_template_word && contains_token_bounded(sanitized, &needle.lower)
        }
    }
}

fn collect_pii_json_strings<'a>(
    val: &'a serde_json::Value,
    path: &str,
    out: &mut Vec<(&'a str, JsonFieldKind)>,
) {
    match val {
        serde_json::Value::String(s) => {
            // Inspect only JSON values in PII-capable fields (never JSON object keys or fixed
            // enum/hardware catalog constants like `os.platform`, `adapters.bus`, `verdict`).
            if path.starts_with("telemetry.") {
                out.push((s.as_str(), JsonFieldKind::FreeTextLog));
            } else if path.starts_with("host.")
                || path.ends_with(".mac_address")
                || path.ends_with(".ipv4_addresses")
                || path.ends_with(".ipv6_addresses")
                || path.ends_with(".connected_ssid")
                || path.starts_with("conflicting_virtual_adapters.")
            {
                out.push((s.as_str(), JsonFieldKind::StructuredPii));
            } else if path.ends_with(".friendly_name")
                || path.ends_with(".description")
                || path == "ble.adapter_name"
                || path == "ble.pnp_device.device_name"
                || path == "ble.probe_error"
            {
                out.push((s.as_str(), JsonFieldKind::HardwareLabel));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_pii_json_strings(item, path, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                collect_pii_json_strings(v, &child, out);
            }
        }
        _ => {}
    }
}

fn contains_prefixed_token_bounded(haystack: &str, prefix: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(prefix) {
        let idx = start + rel;
        let after_prefix = idx + prefix.len();
        if haystack[after_prefix..].starts_with(word) {
            let end = after_prefix + word.len();
            let left_ok = idx == 0 || !is_word_byte(bytes[idx - 1]);
            let right_ok = end == bytes.len() || !is_word_byte(bytes[end]);
            if left_ok && right_ok {
                return true;
            }
        }
        start = idx + 1;
        while start < bytes.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

fn leaked_in_sanitized_text(sanitized: &str, needle: &SecretNeedle) -> bool {
    if needle.exact_substring {
        return sanitized.contains(&needle.lower);
    }
    if !needle.common_template_word {
        return contains_token_bounded(sanitized, &needle.lower);
    }
    // For short template-colliding usernames/hostnames (`user`, `pc`, `win`, `id`), check
    // concrete PII path/key-value contexts so real leaks are caught without false positives on
    // static headings like "Hardware ID" or "Windows".
    const PII_PREFIXES: [&str; 10] = [
        "\\users\\",
        "/users/",
        "user=",
        "username=",
        "host=",
        "hostname=",
        "profile=",
        "user: ",
        "hostname: ",
        "username: ",
    ];
    PII_PREFIXES
        .iter()
        .any(|prefix| contains_prefixed_token_bounded(sanitized, prefix, &needle.lower))
}

fn verify_zero_pii_leaked(report: &DiagnosticReport, files: &[&Path]) -> Result<()> {
    let mut raw_secrets: Vec<SecretNeedle> = Vec::new();
    let mut push = |s: &str, min_len: usize, exact_substring: bool| {
        let trimmed = s.trim();
        if trimmed.len() >= min_len {
            let lower = trimmed.to_ascii_lowercase();
            raw_secrets.push(SecretNeedle {
                common_template_word: !exact_substring && is_common_template_word(&lower),
                lower,
                exact_substring,
            });
        }
    };
    for s in report.host.hostname.iter().chain(&report.host.username) {
        push(s, 2, false);
    }
    for s in report
        .host
        .known_peers
        .iter()
        .chain(&report.host.recent_files)
        .chain(&report.host.recent_ssids)
    {
        push(s, 2, false);
    }
    for adapter in &report.adapters {
        for s in adapter
            .mac_address
            .iter()
            .chain(&adapter.ipv4_addresses)
            .chain(&adapter.ipv6_addresses)
        {
            push(s, 1, true);
        }
        if let Some(ssid) = &adapter.connected_ssid {
            push(ssid, 2, false);
        }
    }

    for path in files {
        let content = fs::read_to_string(path)
            .map_err(|e| CliError::io(format!("verify redacted file {}", path.display()), e))?;
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
        let leaked = if is_json {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                let mut values = Vec::new();
                collect_pii_json_strings(&parsed, "", &mut values);
                values.into_iter().any(|(val, kind)| {
                    let sanitized = strip_redaction_placeholders(&val.to_ascii_lowercase());
                    raw_secrets
                        .iter()
                        .any(|needle| secret_leaked_in_sanitized(&sanitized, needle, kind))
                })
            } else {
                let sanitized = strip_redaction_placeholders(&content.to_ascii_lowercase());
                raw_secrets
                    .iter()
                    .any(|needle| leaked_in_sanitized_text(&sanitized, needle))
            }
        } else {
            let sanitized = strip_redaction_placeholders(&content.to_ascii_lowercase());
            raw_secrets
                .iter()
                .any(|needle| leaked_in_sanitized_text(&sanitized, needle))
        };

        if leaked {
            return Err(CliError::RedactionLeakDetected {
                file: path.display().to_string(),
            });
        }
    }
    Ok(())
}

/// Formats a human-readable diagnostic report with top-level capability summary and BLE root cause.
pub fn render_human_report(
    report: &DiagnosticReport,
    locale: Locale,
    exported: Option<&ExportedBundleSummary>,
) -> String {
    let zh = matches!(locale, Locale::ZhCn);
    let badge = report.verdict_badge(locale);
    let mode_lbl = i18n::radio_mode_label(report.recommended_mode, locale);
    let (recv_line, send_line) =
        i18n::format_capabilities_summary_lines(&report.capabilities, locale);
    let mut out = if zh {
        format!(
            "=== JustDrop 硬件兼容性诊断 ===\n总体结论: {badge} ({:?})\n  {recv_line}\n  {send_line}\n操作系统: {} {} ({})\n推荐模式: {mode_lbl}\n\n[无线网卡列表]\n",
            report.verdict,
            report.os.product_name,
            report.os.version_summary(),
            report.os.arch
        )
    } else {
        format!(
            "=== JustDrop Hardware Compatibility Diagnostics ===\nOverall Verdict:  {badge} ({:?})\n  {recv_line}\n  {send_line}\nOperating System: {} {} ({})\nRecommended Mode: {mode_lbl}\n\n[Wireless Adapters]\n",
            report.verdict,
            report.os.product_name,
            report.os.version_summary(),
            report.os.arch
        )
    };

    if report.adapters.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            if zh {
                "  (未检测到无线网卡)"
            } else {
                "  (No wireless adapters detected)"
            }
        );
    } else {
        let (h1, h2, h3, h4, tw, div) = if zh {
            ("网卡 / 芯片", "硬件 ID", "支持等级", "需切模", 24, 92)
        } else {
            (
                "Adapter / Chipset",
                "Hardware ID",
                "Tier",
                "ModeSwitch",
                28,
                98,
            )
        };
        let _ = writeln!(
            out,
            "  {h1:<32} {h2:<26} {h3:<tw$} {h4}\n  {}",
            "-".repeat(div)
        );
        for a in &report.adapters {
            let _ = writeln!(
                out,
                "  {:<32} {:<26} {:<tw$} {}",
                truncate(&a.chipset, 30),
                truncate(&a.hardware_id_display, 24),
                i18n::tier_label(a.tier, locale),
                yn(a.needs_modeswitch, locale)
            );
        }
    }

    let b = &report.ble;
    let [ap, le, pr, ao, ro, cs] = [
        b.adapter_present,
        b.is_low_energy_supported,
        b.is_peripheral_role_supported,
        b.is_advertisement_offload_supported,
        b.is_radio_on,
        b.can_initiate_send(),
    ]
    .map(|v| yn(v, locale));
    let root_cause_lbl = i18n::ble_root_cause_label(report.ble_root_cause, locale);
    let _ = writeln!(
        out,
        "{}",
        if zh {
            format!(
                "\n[蓝牙 LE 能力]\n  诊断结论: {root_cause_lbl}\n  适配器存在: {ap} | BLE: {le} | 外设广播(Peripheral): {pr} | 硬件卸载: {ao} | 蓝牙已开启: {ro} | 可主动发起发送: {cs}"
            )
        } else {
            format!(
                "\n[Bluetooth LE Capabilities]\n  Root Cause: {root_cause_lbl}\n  Adapter: {ap} | BLE: {le} | Peripheral Role: {pr} | Offload: {ao} | Radio On: {ro} | Can Initiate Send: {cs}"
            )
        }
    );
    if let Some(start_type) = b.bluetooth_service_start_type {
        let state = b.bluetooth_service_state.as_deref().unwrap_or("unknown");
        let (lbl, st_lbl) = if zh {
            ("蓝牙服务配置", "状态")
        } else {
            ("Bluetooth Service", "state")
        };
        let _ = writeln!(out, "  {lbl}: {start_type:?} ({st_lbl}: {state})");
    }
    if let Some(pnp) = &b.pnp_device {
        let pnp_present = yn(pnp.device_present, locale);
        let code = pnp
            .problem_code
            .map_or_else(|| "-".to_string(), |c| c.to_string());
        let lbl = if zh {
            "PnP 蓝牙硬件"
        } else {
            "Bluetooth PnP Device"
        };
        let _ = writeln!(out, "  {lbl}: {pnp_present} (problem_code: {code})");
    }
    if let Some(err) = &b.probe_error {
        let _ = writeln!(
            out,
            "  {}: {err}",
            if zh { "探测说明" } else { "Probe Note" }
        );
    }

    let guidance = report.guidance(locale);
    if !guidance.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            if zh {
                "[诊断说明（发生了什么 / 为什么 / 怎么解决）]"
            } else {
                "[Guidance (What Happened / Why / How to Fix)]"
            }
        );
        for item in &guidance {
            let _ = writeln!(
                out,
                "- [{:?}] {:?}\n{}",
                item.severity,
                item.code,
                format_three_part(locale, &item.what_happened, &item.why, &item.how_to_fix)
            );
        }
    }

    let actions = report.localized_actions(locale);
    if !actions.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            if zh {
                "[建议下一步]"
            } else {
                "[Recommended Next Steps]"
            }
        );
        for (idx, act) in actions.iter().enumerate() {
            let _ = writeln!(out, "  {}. {}", idx + 1, act.label);
        }
    }

    if let Some(bundle) = exported {
        let rs = &bundle.redaction_summary;
        let stats = format!(
            "MAC={} IP={} HOST={} USER={} SSID={}",
            rs.mac_count, rs.ip_count, rs.host_count, rs.user_count, rs.ssid_count
        );
        let (hdr, l1, l2, l3, l4) = if zh {
            (
                "[脱敏诊断包已导出]",
                "  JSON 报告:  ",
                "  Markdown:   ",
                "  脱敏日志:   ",
                format!(
                    "  隐私校验:   PASS（已确认零原始 MAC/IP/主机名/用户名泄露；脱敏统计 {stats}）"
                ),
            )
        } else {
            (
                "[Privacy-Redacted Diagnostic Bundle Exported]",
                "  JSON Report:  ",
                "  Markdown:     ",
                "  Redacted Log: ",
                format!(
                    "  Leak Check:   PASS (zero raw MAC/IP/host/user PII leaked; redacted {stats})"
                ),
            )
        };
        let _ = writeln!(
            out,
            "\n{hdr}\n{l1}{}\n{l2}{}\n{l3}{}\n{l4}",
            bundle.json_path.display(),
            bundle.markdown_path.display(),
            bundle.error_log_path.display()
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use justdrop_diag::SystemProbe;

    #[test]
    fn sc15_short_usernames_and_hostnames_do_not_false_positive_in_diag_export() {
        for (username, hostname) in [
            ("user", "PC"),
            ("win", "ID"),
            ("li", "USB"),
            ("pro", "HOME"),
        ] {
            let mut probe = MockProbe::tier1_ready();
            let snap = probe.snapshot_mut();
            snap.host.username = Some(username.to_string());
            snap.host.hostname = Some(hostname.to_string());
            snap.telemetry.recent_error_lines = vec![format!(
                r"2026-12-07T12:00:00Z INFO user C:\Users\{username}\Downloads\file.txt on {hostname} mac=AA:BB:CC:DD:EE:FF"
            )];
            let report = DiagnosticReport::evaluate(&probe.probe().unwrap());
            for locale in [Locale::EnUs, Locale::ZhCn] {
                let dir = tempfile::tempdir().unwrap();
                let exported = export_and_verify_bundle(&report, locale, dir.path())
                    .unwrap_or_else(|e| {
                        panic!(
                            "unexpected PII false positive for user={username} host={hostname} locale={locale:?}: {e}"
                        )
                    });
                assert!(exported.zero_pii_leaked);
                assert!(exported.json_path.is_file());
                assert!(exported.markdown_path.is_file());
                assert!(exported.error_log_path.is_file());
            }
        }
    }

    #[test]
    fn sc15_verify_zero_pii_leaked_catches_real_leaks_in_json_and_text() {
        let mut probe = MockProbe::tier1_ready();
        let snap = probe.snapshot_mut();
        snap.host.username = Some("user".to_string());
        snap.host.hostname = Some("secret-rig-42".to_string());
        let report = DiagnosticReport::evaluate(&probe.probe().unwrap());

        let dir = tempfile::tempdir().unwrap();
        let bad_json = dir.path().join("bad.json");
        fs::write(&bad_json, r#"{"host":{"username":"user"}}"#).unwrap();
        assert!(verify_zero_pii_leaked(&report, &[bad_json.as_path()]).is_err());

        let bad_log = dir.path().join("bad.txt");
        fs::write(&bad_log, r"WARN path C:\Users\user\secret.pdf").unwrap();
        assert!(verify_zero_pii_leaked(&report, &[bad_log.as_path()]).is_err());

        let clean_json = dir.path().join("clean.json");
        fs::write(
            &clean_json,
            r#"{"redaction_summary":{"user_count":1},"host":{"username":"<USER_1>"}}"#,
        )
        .unwrap();
        assert!(verify_zero_pii_leaked(&report, &[clean_json.as_path()]).is_ok());
    }
}
