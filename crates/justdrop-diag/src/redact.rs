use crate::database::{
    BusType, HardwareId, MatchKind, MilestoneStage, RadioMode, RecommendedUsbSpec, SupportTier,
    UnsupportedReason, ValidationStatus,
};
use crate::error::DiagError;
use crate::i18n::{self, Locale};
use crate::probe::{
    BleCapabilities, BleRootCause, HostMetadata, OsInfo, SecurityEnvironment, TelemetrySnapshot,
    VirtualAdapterConflict,
};
use crate::report::{
    DiagnosticReport, EvaluatedAdapter, GuidanceItem, LocalizedAction, OverallVerdict,
    TransferCapabilities,
};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Maximum number of recent error log lines retained in an exported diagnostic bundle
/// (`docs/COMPATIBILITY.md` §3.2).
pub const MAX_RECENT_ERROR_LINES: usize = 500;

/// Summary counts of pseudonymized entities per category (contains no raw secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionSummary {
    pub mac_count: usize,
    pub ip_count: usize,
    pub host_count: usize,
    pub user_count: usize,
    pub peer_count: usize,
    pub file_count: usize,
    pub ssid_count: usize,
    pub log_lines_truncated: usize,
}

/// Redacted representation of a single evaluated adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedAdapter {
    pub friendly_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_id: Option<HardwareId>,
    pub hardware_id_display: String,
    pub raw_hardware_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_provider: Option<String>,
    pub bus: BusType,
    pub vendor_name: String,
    pub chipset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi_generation: Option<String>,
    pub tier: SupportTier,
    pub tier_label: String,
    pub recommended_mode: RadioMode,
    pub milestone: MilestoneStage,
    #[serde(default)]
    pub validation: ValidationStatus,
    pub needs_modeswitch: bool,
    pub match_kind: MatchKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<UnsupportedReason>,
    pub is_enabled: bool,
    pub is_wireless: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_ssid: Option<String>,
}

/// Privacy-redacted diagnostic report ready for JSON / Markdown / directory bundle export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedDiagnosticReport {
    pub schema_version: u32,
    pub collected_at_utc: String,
    pub locale: Locale,
    pub verdict: OverallVerdict,
    pub verdict_badge: String,
    pub best_tier: Option<SupportTier>,
    pub recommended_mode: RadioMode,
    pub modeswitch_required: bool,
    pub os: OsInfo,
    pub adapters: Vec<RedactedAdapter>,
    pub ble: BleCapabilities,
    #[serde(default)]
    pub ble_root_cause: BleRootCause,
    #[serde(default)]
    pub capabilities: TransferCapabilities,
    pub conflicting_virtual_adapters: Vec<VirtualAdapterConflict>,
    pub security: SecurityEnvironment,
    pub host: HostMetadata,
    pub telemetry: TelemetrySnapshot,
    pub guidance: Vec<GuidanceItem>,
    pub next_actions: Vec<LocalizedAction>,
    pub recommended_usb_specs: Vec<RecommendedUsbSpec>,
    pub redaction_summary: RedactionSummary,
}

/// File paths written by [`RedactedDiagnosticReport::write_bundle_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePaths {
    pub json_path: PathBuf,
    pub markdown_path: PathBuf,
    pub error_log_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedactKind {
    Mac,
    Ip,
    Host,
    User,
    Peer,
    File,
    Ssid,
}

impl RedactKind {
    const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Mac => "MAC",
            Self::Ip => "IP",
            Self::Host => "HOST",
            Self::User => "USER",
            Self::Peer => "PEER",
            Self::File => "FILE",
            Self::Ssid => "SSID",
        }
    }
}

#[derive(Debug, Clone)]
struct LiteralSecret {
    raw: String,
    token: String,
    regex: Option<Regex>,
}

/// Stateful per-session pseudonymizer guaranteeing consistent `[TAG-N]` labels across
/// JSON fields, Markdown summaries, and scrubbed free-text log lines.
#[derive(Debug, Default)]
pub struct RedactionSession {
    macs: HashMap<String, String>,
    ips: HashMap<String, String>,
    hosts: HashMap<String, String>,
    users: HashMap<String, String>,
    peers: HashMap<String, String>,
    files: HashMap<String, String>,
    ssids: HashMap<String, String>,
    /// Literal secrets registered for free-text scrubbing with precompiled regexes.
    literal_secrets: Vec<LiteralSecret>,
}

impl RedactionSession {
    /// Create a new empty redaction session.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pseudonymize a MAC address (normalizing case and `-` vs `:` separators).
    pub fn redact_mac(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let norm = normalize_mac(trimmed);
        let token = self.get_or_insert(RedactKind::Mac, norm);
        self.register_literal(trimmed, &token);
        token
    }

    /// Pseudonymize an IPv4 or IPv6 address (normalizing IPv6 notation & stripping zone IDs).
    pub fn redact_ip(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let norm = normalize_ip(trimmed);
        let token = self.get_or_insert(RedactKind::Ip, norm);
        self.register_literal(trimmed, &token);
        if let Some((base, _zone)) = trimmed.split_once('%') {
            self.register_literal(base, &token);
        }
        token
    }

    /// Pseudonymize a hostname.
    pub fn redact_host(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let norm = trimmed.to_ascii_lowercase();
        let token = self.get_or_insert(RedactKind::Host, norm);
        self.register_literal(trimmed, &token);
        token
    }

    /// Pseudonymize an OS username.
    pub fn redact_user(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let norm = trimmed.to_ascii_lowercase();
        let token = self.get_or_insert(RedactKind::User, norm);
        self.register_literal(trimmed, &token);
        token
    }

    /// Pseudonymize an Apple / peer device name.
    pub fn redact_peer(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let norm = trimmed.to_lowercase();
        let token = self.get_or_insert(RedactKind::Peer, norm);
        self.register_literal(trimmed, &token);
        token
    }

    /// Pseudonymize a transferred filename.
    pub fn redact_file(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let norm = trimmed.to_lowercase();
        let token = self.get_or_insert(RedactKind::File, norm);
        self.register_literal(trimmed, &token);
        token
    }

    /// Pseudonymize a Wi-Fi SSID.
    pub fn redact_ssid(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let norm = trimmed.to_string();
        let token = self.get_or_insert(RedactKind::Ssid, norm);
        self.register_literal(trimmed, &token);
        token
    }

    /// Build summary counts without exposing any raw values.
    pub fn summary(&self, log_lines_truncated: usize) -> RedactionSummary {
        RedactionSummary {
            mac_count: self.macs.len(),
            ip_count: self.ips.len(),
            host_count: self.hosts.len(),
            user_count: self.users.len(),
            peer_count: self.peers.len(),
            file_count: self.files.len(),
            ssid_count: self.ssids.len(),
            log_lines_truncated,
        }
    }

    /// Scrub arbitrary free text (such as log lines or device IDs) using both registered
    /// session secrets and pattern matchers for MACs, IPv6/IPv4, user profile paths, UNC hosts,
    /// and key-value SSIDs/peers/files.
    pub fn scrub_text(&mut self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }

        let mut out = input.to_string();

        // 1. Replace Windows & Unix user profile paths (`C:\Users\<name>\...`, `/Users/<name>/...`, `/home/<name>/...`),
        //    supporting usernames with spaces AND redacting full subpaths/filenames cleanly before literal replacement.
        out = scrub_win_user_paths(&out, self);
        out = scrub_unix_user_paths(&out, self);

        // 2. Replace UNC hostnames (`\\HOSTNAME\share`)
        out = unc_host_re()
            .replace_all(&out, |caps: &Captures| {
                let host = &caps[1];
                // Preserve Windows device namespace prefixes `\\.\` and `\\?\`
                if host == "." || host == "?" || host.starts_with("[HOST-") {
                    caps[0].to_string()
                } else {
                    let token = self.redact_host(host);
                    format!("\\\\{token}\\")
                }
            })
            .into_owned();

        // 3. Replace explicit key=value SSID / peer / file tags in logs
        out = ssid_kv_re()
            .replace_all(&out, |caps: &Captures| {
                let prefix = &caps[1];
                let val = caps
                    .get(2)
                    .or_else(|| caps.get(3))
                    .or_else(|| caps.get(4))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if val.is_empty() || val.starts_with("[SSID-") {
                    caps[0].to_string()
                } else {
                    let token = self.redact_ssid(val);
                    if caps.get(2).is_some() {
                        format!("{prefix}\"{token}\"")
                    } else if caps.get(3).is_some() {
                        format!("{prefix}'{token}'")
                    } else {
                        format!("{prefix}{token}")
                    }
                }
            })
            .into_owned();

        out = peer_kv_re()
            .replace_all(&out, |caps: &Captures| {
                let prefix = &caps[1];
                let val = caps
                    .get(2)
                    .or_else(|| caps.get(3))
                    .or_else(|| caps.get(4))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if val.is_empty() || is_redacted_placeholder(val) {
                    caps[0].to_string()
                } else {
                    let token = self.redact_peer(val);
                    if caps.get(2).is_some() {
                        format!("{prefix}\"{token}\"")
                    } else if caps.get(3).is_some() {
                        format!("{prefix}'{token}'")
                    } else {
                        format!("{prefix}{token}")
                    }
                }
            })
            .into_owned();

        out = file_kv_re()
            .replace_all(&out, |caps: &Captures| {
                let prefix = &caps[1];
                let val = caps
                    .get(2)
                    .or_else(|| caps.get(3))
                    .or_else(|| caps.get(4))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if val.is_empty()
                    || is_redacted_placeholder(val)
                    || val.contains("[FILE-")
                    || val.contains("[USER-")
                {
                    caps[0].to_string()
                } else {
                    let token = self.redact_file(val);
                    if caps.get(2).is_some() {
                        format!("{prefix}\"{token}\"")
                    } else if caps.get(3).is_some() {
                        format!("{prefix}'{token}'")
                    } else {
                        format!("{prefix}{token}")
                    }
                }
            })
            .into_owned();

        // 4. Replace MAC addresses (colon/hyphen separated + WinRT Bluetooth#BluetoothXXXXXXXXXXXX)
        out = mac_re()
            .replace_all(&out, |caps: &Captures| self.redact_mac(&caps[0]))
            .into_owned();

        out = bt_device_id_mac_re()
            .replace_all(&out, |caps: &Captures| {
                let prefix = &caps[1];
                let mac_a = format_compact_mac(&caps[2]);
                let tok_a = self.redact_mac(&mac_a);
                if let Some(m_b) = caps.get(3) {
                    let mac_b = format_compact_mac(m_b.as_str());
                    let tok_b = self.redact_mac(&mac_b);
                    format!("{prefix}{tok_a}-{tok_b}")
                } else {
                    format!("{prefix}{tok_a}")
                }
            })
            .into_owned();

        // 5. Replace IPv6 addresses (boundary-checked & validated via `Ipv6Addr::parse`
        //    to avoid false positives on timestamps like `12:34:56` or Rust paths like `foo::bar`)
        out = scrub_ipv6_tokens(&out, self);

        // 6. Replace IPv4 addresses (validated via `Ipv4Addr::parse`)
        out = ipv4_re()
            .replace_all(&out, |caps: &Captures| {
                let matched = &caps[0];
                if matched.parse::<Ipv4Addr>().is_ok() {
                    self.redact_ip(matched)
                } else {
                    matched.to_string()
                }
            })
            .into_owned();

        // 7. Replace all registered literal secrets (longest first, case-insensitive)
        for secret in &self.literal_secrets {
            if let Some(re) = &secret.regex {
                out = re.replace_all(&out, secret.token.as_str()).into_owned();
            } else {
                out = out.replace(&secret.raw, &secret.token);
            }
        }

        out
    }

    fn redact_user_subpath(&mut self, subpath: &str) -> String {
        let trimmed = subpath.trim().trim_matches(|c| c == '\\' || c == '/');
        if trimmed.is_empty() || is_redacted_placeholder(trimmed) {
            return trimmed.to_string();
        }
        // If the trailing filename was already registered (e.g. from `HostMetadata.recent_files`),
        // reuse its consistent `[FILE-N]` token while still hiding all parent folder names.
        let basename = trimmed
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(trimmed)
            .to_lowercase();
        let token = if let Some(existing) = self.files.get(&basename).cloned() {
            self.register_literal(trimmed, &existing);
            existing
        } else {
            self.redact_file(trimmed)
        };
        token
    }

    fn match_registered_user_prefix(&self, rest: &str) -> Option<(usize, String)> {
        let mut best: Option<(usize, String)> = None;
        for (norm_user, token) in &self.users {
            let len = norm_user.len();
            if len == 0 || rest.len() < len || !rest.is_char_boundary(len) {
                continue;
            }
            if rest[..len].eq_ignore_ascii_case(norm_user) {
                let next_ok = match rest[len..].chars().next() {
                    None => true,
                    Some(c) => {
                        c == '\\'
                            || c == '/'
                            || c.is_whitespace()
                            || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '<' | '>' | '|')
                    }
                };
                if next_ok && best.as_ref().is_none_or(|(b_len, _)| len > *b_len) {
                    best = Some((len, token.clone()));
                }
            }
        }
        best
    }

    fn get_or_insert(&mut self, kind: RedactKind, normalized: String) -> String {
        let map = match kind {
            RedactKind::Mac => &mut self.macs,
            RedactKind::Ip => &mut self.ips,
            RedactKind::Host => &mut self.hosts,
            RedactKind::User => &mut self.users,
            RedactKind::Peer => &mut self.peers,
            RedactKind::File => &mut self.files,
            RedactKind::Ssid => &mut self.ssids,
        };
        if let Some(existing) = map.get(&normalized) {
            return existing.clone();
        }
        let next_idx = map.len() + 1;
        let token = format!("[{}-{next_idx}]", kind.tag_prefix());
        map.insert(normalized, token.clone());
        token
    }

    fn register_literal(&mut self, raw: &str, token: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == token {
            return;
        }
        if !self
            .literal_secrets
            .iter()
            .any(|existing| existing.raw.eq_ignore_ascii_case(trimmed))
        {
            let regex = build_secret_regex(trimmed);
            self.literal_secrets.push(LiteralSecret {
                raw: trimmed.to_string(),
                token: token.to_string(),
                regex,
            });
            // Keep longest secrets first so longer phrases match before shorter substrings.
            self.literal_secrets
                .sort_by_key(|s| std::cmp::Reverse(s.raw.len()));
        }
    }
}

/// Produce a privacy-redacted [`RedactedDiagnosticReport`] from a [`DiagnosticReport`].
///
/// All MAC addresses, IPv4/IPv6 addresses, hostnames, Windows usernames/paths, peer device names,
/// transferred filenames, and Wi-Fi SSIDs are consistently pseudonymized using numeric `[TAG-N]`
/// placeholders within a single session.
pub fn redact_report(report: &DiagnosticReport, locale: Locale) -> RedactedDiagnosticReport {
    let mut session = RedactionSession::new();

    // Pre-register all structured secrets first so session tag numbering is deterministic
    // and consistent across JSON fields, Markdown output, and scrubbed log lines.
    let redacted_hostname = report
        .host
        .hostname
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|h| session.redact_host(h));
    let redacted_username = report
        .host
        .username
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|u| session.redact_user(u));
    let redacted_peers: Vec<String> = report
        .host
        .known_peers
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|p| session.redact_peer(p))
        .collect();
    let redacted_files: Vec<String> = report
        .host
        .recent_files
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|f| session.redact_file(f))
        .collect();
    let redacted_recent_ssids: Vec<String> = report
        .host
        .recent_ssids
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| session.redact_ssid(s))
        .collect();

    let adapters: Vec<RedactedAdapter> = report
        .adapters
        .iter()
        .map(|adapter| redact_adapter(adapter, &mut session, locale))
        .collect();

    let mut ble = report.ble.clone();
    ble.adapter_name = ble.adapter_name.as_deref().map(|n| session.scrub_text(n));
    ble.probe_error = ble.probe_error.as_deref().map(|e| session.scrub_text(e));
    if let Some(pnp) = ble.pnp_device.as_mut() {
        pnp.device_name = pnp.device_name.as_deref().map(|n| session.scrub_text(n));
    }

    let conflicting_virtual_adapters: Vec<VirtualAdapterConflict> = report
        .conflicting_virtual_adapters
        .iter()
        .map(|c| VirtualAdapterConflict {
            name: session.scrub_text(&c.name),
            description: session.scrub_text(&c.description),
            kind: c.kind,
            is_active: c.is_active,
        })
        .collect();

    // Keep at most the latest 500 error log lines and scrub each one.
    let total_lines = report.telemetry.recent_error_lines.len();
    let start_idx = total_lines.saturating_sub(MAX_RECENT_ERROR_LINES);
    let truncated_count = start_idx;
    let scrubbed_logs: Vec<String> = report.telemetry.recent_error_lines[start_idx..]
        .iter()
        .map(|line| session.scrub_text(line))
        .collect();

    let telemetry = TelemetrySnapshot {
        awdl_channel: report.telemetry.awdl_channel,
        throughput_mbps: report.telemetry.throughput_mbps,
        recent_error_lines: scrubbed_logs,
    };

    let host = HostMetadata {
        hostname: redacted_hostname,
        username: redacted_username,
        known_peers: redacted_peers,
        recent_files: redacted_files,
        recent_ssids: redacted_recent_ssids,
    };

    let guidance: Vec<GuidanceItem> = report
        .guidance(locale)
        .into_iter()
        .map(|item| GuidanceItem {
            code: item.code,
            severity: item.severity,
            what_happened: session.scrub_text(&item.what_happened),
            why: session.scrub_text(&item.why),
            how_to_fix: session.scrub_text(&item.how_to_fix),
        })
        .collect();

    let next_actions = report.localized_actions(locale);
    let redaction_summary = session.summary(truncated_count);

    RedactedDiagnosticReport {
        schema_version: report.schema_version,
        collected_at_utc: report.collected_at_utc.clone(),
        locale,
        verdict: report.verdict,
        verdict_badge: report.verdict_badge(locale).to_string(),
        best_tier: report.best_tier,
        recommended_mode: report.recommended_mode,
        modeswitch_required: report.modeswitch_required,
        os: report.os.clone(),
        adapters,
        ble,
        ble_root_cause: report.ble_root_cause,
        capabilities: report.capabilities.clone(),
        conflicting_virtual_adapters,
        security: report.security.clone(),
        host,
        telemetry,
        guidance,
        next_actions,
        recommended_usb_specs: report.recommended_usb_specs.clone(),
        redaction_summary,
    }
}

fn redact_adapter(
    adapter: &EvaluatedAdapter,
    session: &mut RedactionSession,
    locale: Locale,
) -> RedactedAdapter {
    let mac_address = adapter
        .mac_address
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|m| session.redact_mac(m));
    let ipv4_addresses = adapter
        .ipv4_addresses
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|ip| session.redact_ip(ip))
        .collect();
    let ipv6_addresses = adapter
        .ipv6_addresses
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|ip| session.redact_ip(ip))
        .collect();
    let connected_ssid = adapter
        .connected_ssid
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|ssid| session.redact_ssid(ssid));

    RedactedAdapter {
        friendly_name: session.scrub_text(&adapter.friendly_name),
        hardware_id: adapter.hardware_id.clone(),
        hardware_id_display: adapter.hardware_id_display.clone(),
        raw_hardware_ids: adapter.raw_hardware_ids.clone(),
        // Preserve driver version verbatim (avoid mistaking version tuples like 23.60.1.2 for IPv4).
        driver_version: adapter.driver_version.clone(),
        driver_provider: adapter.driver_provider.clone(),
        bus: adapter.bus,
        vendor_name: adapter.vendor_name.clone(),
        chipset: adapter.chipset.clone(),
        wifi_generation: adapter.wifi_generation.clone(),
        tier: adapter.tier,
        tier_label: i18n::tier_label(adapter.tier, locale).to_string(),
        recommended_mode: adapter.recommended_mode,
        milestone: adapter.milestone,
        validation: adapter.validation,
        needs_modeswitch: adapter.needs_modeswitch,
        match_kind: adapter.match_kind,
        unsupported_reason: adapter.unsupported_reason,
        is_enabled: adapter.is_enabled,
        is_wireless: adapter.is_wireless,
        mac_address,
        ipv4_addresses,
        ipv6_addresses,
        connected_ssid,
    }
}

impl RedactedDiagnosticReport {
    /// Export the redacted report as formatted JSON.
    pub fn to_json_pretty(&self) -> Result<String, DiagError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Export a human-readable Markdown diagnostic summary in the given [`Locale`].
    ///
    /// Uses the exact same pseudonymized tags already assigned in this [`RedactedDiagnosticReport`].
    pub fn to_markdown(&self, locale: Locale) -> String {
        let mut md = String::new();
        let verdict_text = i18n::verdict_badge(self.verdict, locale);

        match locale {
            Locale::ZhCn => {
                let _ = writeln!(md, "# JustDrop 硬件兼容性与脱敏诊断报告");
                let _ = writeln!(md);
                let _ = writeln!(md, "- **采集时间 (UTC)**：`{}`", self.collected_at_utc);
                let _ = writeln!(
                    md,
                    "- **总体结论**：**{}** (`{:?}`)",
                    verdict_text, self.verdict
                );
                let (recv_line, send_line) =
                    i18n::format_capabilities_summary_lines(&self.capabilities, locale);
                let _ = writeln!(md, "- **能力概览**：");
                let _ = writeln!(md, "  - {recv_line}");
                let _ = writeln!(md, "  - {send_line}");
                let _ = writeln!(
                    md,
                    "- **操作系统**：{} {} ({})",
                    self.os.product_name,
                    self.os.version_summary(),
                    self.os.arch
                );
                if let Some(host) = &self.host.hostname {
                    let _ = writeln!(md, "- **主机标识（已脱敏）**：`{host}`");
                }
                if let Some(user) = &self.host.username {
                    let _ = writeln!(md, "- **用户标识（已脱敏）**：`{user}`");
                }
                let _ = writeln!(md);
                let _ = writeln!(md, "## 无线网卡清单");
                let _ = writeln!(md);
                if self.adapters.is_empty() {
                    let _ = writeln!(md, "_未检测到无线网卡。_");
                } else {
                    let _ = writeln!(
                        md,
                        "| 芯片 / 名称 | 硬件 ID | 驱动版本 | 支持等级 | 推荐模式 | 脱敏网络标识 |"
                    );
                    let _ = writeln!(md, "|---|---|---|---|---|---|");
                    for a in &self.adapters {
                        let tier_str = i18n::tier_label(a.tier, locale);
                        let mode_str = i18n::radio_mode_label(a.recommended_mode, locale);
                        let drv = a.driver_version.as_deref().unwrap_or("-");
                        let net = format_redacted_net(a);
                        let ms = if a.needs_modeswitch {
                            " [需切模]"
                        } else {
                            ""
                        };
                        let _ = writeln!(
                            md,
                            "| {}{} | `{}` | `{}` | {} | {} | {} |",
                            a.chipset, ms, a.hardware_id_display, drv, tier_str, mode_str, net
                        );
                    }
                }
                let _ = writeln!(md);
                let _ = writeln!(md, "## 蓝牙 LE 广播能力");
                let _ = writeln!(md);
                let _ = writeln!(
                    md,
                    "- **蓝牙诊断结论**：{}",
                    i18n::ble_root_cause_label(self.ble_root_cause, locale)
                );
                let _ = writeln!(
                    md,
                    "- **蓝牙适配器存在**：{}",
                    yes_no(self.ble.adapter_present, locale)
                );
                if let Some(start_type) = self.ble.bluetooth_service_start_type {
                    let _ = writeln!(
                        md,
                        "- **蓝牙服务启动类型 / 运行状态**：`{start_type:?}` / `{}`",
                        self.ble
                            .bluetooth_service_state
                            .as_deref()
                            .unwrap_or("unknown")
                    );
                }
                if let Some(pnp) = &self.ble.pnp_device {
                    let _ = writeln!(
                        md,
                        "- **蓝牙 PnP 硬件存在**：{}（problem_code: {}）",
                        yes_no(pnp.device_present, locale),
                        pnp.problem_code
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "-".to_string())
                    );
                }
                let _ = writeln!(
                    md,
                    "- **低功耗蓝牙 (BLE)**：{}",
                    yes_no(self.ble.is_low_energy_supported, locale)
                );
                let _ = writeln!(
                    md,
                    "- **外设广播角色 (Peripheral Role)**：{}",
                    yes_no(self.ble.is_peripheral_role_supported, locale)
                );
                let _ = writeln!(
                    md,
                    "- **广播硬件卸载 (Advertisement Offload)**：{}",
                    yes_no(self.ble.is_advertisement_offload_supported, locale)
                );
                let _ = writeln!(
                    md,
                    "- **蓝牙开关已开启**：{}",
                    yes_no(self.ble.is_radio_on, locale)
                );
                let _ = writeln!(md);
                let _ = writeln!(md, "## 环境与安全检查");
                let _ = writeln!(md);
                let _ = writeln!(
                    md,
                    "- **SeLockMemoryPrivilege（仅 M3 PCIe DMA 需要）**：{}",
                    yes_no(self.security.se_lock_memory_privilege, locale)
                );
                if self.conflicting_virtual_adapters.is_empty() {
                    let _ = writeln!(md, "- **冲突虚拟网卡**：无");
                } else {
                    let names: Vec<&str> = self
                        .conflicting_virtual_adapters
                        .iter()
                        .map(|c| c.name.as_str())
                        .collect();
                    let _ = writeln!(md, "- **冲突虚拟网卡**：`{}`", names.join(", "));
                }
                if self.telemetry.awdl_channel.is_some() || self.telemetry.throughput_mbps.is_some()
                {
                    let _ = writeln!(md);
                    let _ = writeln!(md, "## 信道与吞吐统计");
                    let _ = writeln!(md);
                    if let Some(ch) = self.telemetry.awdl_channel {
                        let _ = writeln!(md, "- **AWDL 信道**：`{ch}`");
                    }
                    if let Some(mbps) = self.telemetry.throughput_mbps {
                        let _ = writeln!(md, "- **吞吐统计**：`{mbps:.2} MB/s`");
                    }
                }
                if !self.guidance.is_empty() {
                    let _ = writeln!(md);
                    let _ = writeln!(md, "## 诊断说明与建议");
                    let _ = writeln!(md);
                    for g in &self.guidance {
                        let _ = writeln!(md, "### [{:?}] {:?}", g.severity, g.code);
                        let _ = writeln!(md, "- **发生了什么**：{}", g.what_happened);
                        let _ = writeln!(md, "- **为什么**：{}", g.why);
                        let _ = writeln!(md, "- **怎么解决**：{}", g.how_to_fix);
                        let _ = writeln!(md);
                    }
                }
                if !self.telemetry.recent_error_lines.is_empty() {
                    let _ = writeln!(
                        md,
                        "## 最近错误日志摘要（已脱敏，共 {} 行）",
                        self.telemetry.recent_error_lines.len()
                    );
                    let _ = writeln!(md);
                    let _ = writeln!(md, "```text");
                    for line in &self.telemetry.recent_error_lines {
                        let _ = writeln!(md, "{line}");
                    }
                    let _ = writeln!(md, "```");
                }
            }
            Locale::EnUs => {
                let _ = writeln!(
                    md,
                    "# JustDrop Hardware Compatibility & Redacted Diagnostic Report"
                );
                let _ = writeln!(md);
                let _ = writeln!(md, "- **Collected At (UTC)**: `{}`", self.collected_at_utc);
                let _ = writeln!(
                    md,
                    "- **Overall Verdict**: **{}** (`{:?}`)",
                    verdict_text, self.verdict
                );
                let (recv_line, send_line) =
                    i18n::format_capabilities_summary_lines(&self.capabilities, locale);
                let _ = writeln!(md, "- **Transfer Capabilities**:");
                let _ = writeln!(md, "  - {recv_line}");
                let _ = writeln!(md, "  - {send_line}");
                let _ = writeln!(
                    md,
                    "- **Operating System**: {} {} ({})",
                    self.os.product_name,
                    self.os.version_summary(),
                    self.os.arch
                );
                if let Some(host) = &self.host.hostname {
                    let _ = writeln!(md, "- **Host (Redacted)**: `{host}`");
                }
                if let Some(user) = &self.host.username {
                    let _ = writeln!(md, "- **User (Redacted)**: `{user}`");
                }
                let _ = writeln!(md);
                let _ = writeln!(md, "## Wireless Adapters");
                let _ = writeln!(md);
                if self.adapters.is_empty() {
                    let _ = writeln!(md, "_No wireless adapters detected._");
                } else {
                    let _ = writeln!(
                        md,
                        "| Chipset / Adapter | Hardware ID | Driver Version | Tier | Recommended Mode | Redacted Network IDs |"
                    );
                    let _ = writeln!(md, "|---|---|---|---|---|---|");
                    for a in &self.adapters {
                        let tier_str = i18n::tier_label(a.tier, locale);
                        let mode_str = i18n::radio_mode_label(a.recommended_mode, locale);
                        let drv = a.driver_version.as_deref().unwrap_or("-");
                        let net = format_redacted_net(a);
                        let ms = if a.needs_modeswitch {
                            " [ModeSwitch Needed]"
                        } else {
                            ""
                        };
                        let _ = writeln!(
                            md,
                            "| {}{} | `{}` | `{}` | {} | {} | {} |",
                            a.chipset, ms, a.hardware_id_display, drv, tier_str, mode_str, net
                        );
                    }
                }
                let _ = writeln!(md);
                let _ = writeln!(md, "## Bluetooth LE Capabilities");
                let _ = writeln!(md);
                let _ = writeln!(
                    md,
                    "- **Diagnosed Root Cause**: {}",
                    i18n::ble_root_cause_label(self.ble_root_cause, locale)
                );
                let _ = writeln!(
                    md,
                    "- **Adapter Present**: {}",
                    yes_no(self.ble.adapter_present, locale)
                );
                if let Some(start_type) = self.ble.bluetooth_service_start_type {
                    let _ = writeln!(
                        md,
                        "- **Bluetooth Service Startup / State**: `{start_type:?}` / `{}`",
                        self.ble
                            .bluetooth_service_state
                            .as_deref()
                            .unwrap_or("unknown")
                    );
                }
                if let Some(pnp) = &self.ble.pnp_device {
                    let _ = writeln!(
                        md,
                        "- **Bluetooth PnP Device Present**: {} (problem_code: {})",
                        yes_no(pnp.device_present, locale),
                        pnp.problem_code
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "-".to_string())
                    );
                }
                let _ = writeln!(
                    md,
                    "- **Low Energy Supported**: {}",
                    yes_no(self.ble.is_low_energy_supported, locale)
                );
                let _ = writeln!(
                    md,
                    "- **Peripheral Role Supported**: {}",
                    yes_no(self.ble.is_peripheral_role_supported, locale)
                );
                let _ = writeln!(
                    md,
                    "- **Advertisement Offload Supported**: {}",
                    yes_no(self.ble.is_advertisement_offload_supported, locale)
                );
                let _ = writeln!(
                    md,
                    "- **Bluetooth Radio On**: {}",
                    yes_no(self.ble.is_radio_on, locale)
                );
                let _ = writeln!(md);
                let _ = writeln!(md, "## Environment & Security");
                let _ = writeln!(md);
                let _ = writeln!(
                    md,
                    "- **SeLockMemoryPrivilege (M3 PCIe DMA only)**: {}",
                    yes_no(self.security.se_lock_memory_privilege, locale)
                );
                if self.conflicting_virtual_adapters.is_empty() {
                    let _ = writeln!(md, "- **Conflicting Virtual Adapters**: None");
                } else {
                    let names: Vec<&str> = self
                        .conflicting_virtual_adapters
                        .iter()
                        .map(|c| c.name.as_str())
                        .collect();
                    let _ = writeln!(
                        md,
                        "- **Conflicting Virtual Adapters**: `{}`",
                        names.join(", ")
                    );
                }
                if self.telemetry.awdl_channel.is_some() || self.telemetry.throughput_mbps.is_some()
                {
                    let _ = writeln!(md);
                    let _ = writeln!(md, "## Channel & Throughput Telemetry");
                    let _ = writeln!(md);
                    if let Some(ch) = self.telemetry.awdl_channel {
                        let _ = writeln!(md, "- **AWDL Channel**: `{ch}`");
                    }
                    if let Some(mbps) = self.telemetry.throughput_mbps {
                        let _ = writeln!(md, "- **Throughput**: `{mbps:.2} MB/s`");
                    }
                }
                if !self.guidance.is_empty() {
                    let _ = writeln!(md);
                    let _ = writeln!(md, "## Guidance & Next Steps");
                    let _ = writeln!(md);
                    for g in &self.guidance {
                        let _ = writeln!(md, "### [{:?}] {:?}", g.severity, g.code);
                        let _ = writeln!(md, "- **What happened**: {}", g.what_happened);
                        let _ = writeln!(md, "- **Why**: {}", g.why);
                        let _ = writeln!(md, "- **How to fix**: {}", g.how_to_fix);
                        let _ = writeln!(md);
                    }
                }
                if !self.telemetry.recent_error_lines.is_empty() {
                    let _ = writeln!(
                        md,
                        "## Recent Error Log Summary (Redacted, {} lines)",
                        self.telemetry.recent_error_lines.len()
                    );
                    let _ = writeln!(md);
                    let _ = writeln!(md, "```text");
                    for line in &self.telemetry.recent_error_lines {
                        let _ = writeln!(md, "{line}");
                    }
                    let _ = writeln!(md, "```");
                }
            }
        }

        md
    }

    /// Write the redacted diagnostic bundle (`diagnostic-report.json`, `diagnostic-summary.md`,
    /// and optionally `error-log-redacted.txt`) into `dir`, creating it if needed.
    pub fn write_bundle_dir(&self, dir: &Path, locale: Locale) -> Result<BundlePaths, DiagError> {
        std::fs::create_dir_all(dir)?;

        let json_path = dir.join("diagnostic-report.json");
        let markdown_path = dir.join("diagnostic-summary.md");

        std::fs::write(&json_path, self.to_json_pretty()?)?;
        std::fs::write(&markdown_path, self.to_markdown(locale))?;

        let error_log_path = if self.telemetry.recent_error_lines.is_empty() {
            None
        } else {
            let log_path = dir.join("error-log-redacted.txt");
            let mut content = self.telemetry.recent_error_lines.join("\n");
            content.push('\n');
            std::fs::write(&log_path, content)?;
            Some(log_path)
        };

        Ok(BundlePaths {
            json_path,
            markdown_path,
            error_log_path,
        })
    }
}

fn format_redacted_net(adapter: &RedactedAdapter) -> String {
    let mut parts = Vec::new();
    if let Some(mac) = &adapter.mac_address {
        parts.push(mac.clone());
    }
    for ip in &adapter.ipv4_addresses {
        parts.push(ip.clone());
    }
    for ip in &adapter.ipv6_addresses {
        parts.push(ip.clone());
    }
    if let Some(ssid) = &adapter.connected_ssid {
        parts.push(ssid.clone());
    }
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join(", ")
    }
}

const fn yes_no(val: bool, locale: Locale) -> &'static str {
    match (val, locale) {
        (true, Locale::ZhCn) => "是",
        (false, Locale::ZhCn) => "否",
        (true, Locale::EnUs) => "Yes",
        (false, Locale::EnUs) => "No",
    }
}

fn normalize_mac(raw: &str) -> String {
    raw.trim().replace('-', ":").to_ascii_lowercase()
}

fn format_compact_mac(hex12: &str) -> String {
    let b = hex12.as_bytes();
    if b.len() != 12 {
        return hex12.to_string();
    }
    format!(
        "{}{}:{}{}:{}{}:{}{}:{}{}:{}{}",
        b[0] as char,
        b[1] as char,
        b[2] as char,
        b[3] as char,
        b[4] as char,
        b[5] as char,
        b[6] as char,
        b[7] as char,
        b[8] as char,
        b[9] as char,
        b[10] as char,
        b[11] as char,
    )
}

fn normalize_ip(raw: &str) -> String {
    let base = raw.trim().split('%').next().unwrap_or(raw.trim());
    if let Ok(v6) = base.parse::<Ipv6Addr>() {
        return v6.to_string();
    }
    if let Ok(v4) = base.parse::<Ipv4Addr>() {
        return v4.to_string();
    }
    base.to_ascii_lowercase()
}

fn scrub_ipv6_tokens(input: &str, session: &mut RedactionSession) -> String {
    let bytes = input.as_bytes();
    let mut result = String::with_capacity(input.len());
    let mut last_end = 0;

    for m in ipv6_re().find_iter(input) {
        let start = m.start();
        let end = m.end();
        let prev_is_ident = start > 0 && is_ipv6_ident_byte(bytes[start - 1]);
        let next_is_ident = end < bytes.len() && is_ipv6_ident_byte(bytes[end]);
        if prev_is_ident || next_is_ident {
            continue;
        }
        let matched = m.as_str();
        let base = matched.split('%').next().unwrap_or(matched);
        if base.parse::<Ipv6Addr>().is_ok() {
            result.push_str(&input[last_end..start]);
            result.push_str(&session.redact_ip(matched));
            last_end = end;
        }
    }

    result.push_str(&input[last_end..]);
    result
}

const fn is_ipv6_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b':'
}

fn build_secret_regex(needle: &str) -> Option<Regex> {
    if needle.is_empty() {
        return None;
    }
    let escaped = regex::escape(needle);
    let starts_ascii_word = needle
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
    let ends_ascii_word = needle
        .bytes()
        .last()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');

    let pattern = format!(
        "(?i){}{}{}",
        if starts_ascii_word { r"\b" } else { "" },
        escaped,
        if ends_ascii_word { r"\b" } else { "" },
    );
    Regex::new(&pattern).ok()
}

fn mac_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b").expect("valid regex")
    })
}

fn bt_device_id_mac_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(Bluetooth#Bluetooth)([0-9a-f]{12})(?:-([0-9a-f]{12}))?")
            .expect("valid regex")
    })
}

fn ipv6_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,7}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?|::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?)(?:%[0-9a-zA-Z_.-]+)?",
        )
        .expect("valid regex")
    })
}

fn ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b",
        )
        .expect("valid regex")
    })
}

fn is_redacted_placeholder(val: &str) -> bool {
    [
        "[MAC-", "[IP-", "[HOST-", "[USER-", "[PEER-", "[FILE-", "[SSID-",
    ]
    .iter()
    .any(|p| val.starts_with(p))
}

fn scrub_win_user_paths(input: &str, session: &mut RedactionSession) -> String {
    scrub_user_paths_with_prefix_re(input, win_user_path_prefix_re(), true, session)
}

fn scrub_unix_user_paths(input: &str, session: &mut RedactionSession) -> String {
    scrub_user_paths_with_prefix_re(input, unix_user_path_prefix_re(), false, session)
}

fn scrub_user_paths_with_prefix_re(
    input: &str,
    prefix_re: &Regex,
    allow_backslash: bool,
    session: &mut RedactionSession,
) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    for m in prefix_re.find_iter(input) {
        let start = m.start();
        let after_prefix = m.end();
        if start < cursor {
            continue;
        }
        // For Unix paths, require a non-path boundary before `/Users/` or `/home/`.
        if !allow_backslash && start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' || prev == b'-' {
                continue;
            }
        }

        let quote_char = if start > 0 && (bytes[start - 1] == b'"' || bytes[start - 1] == b'\'') {
            Some(bytes[start - 1] as char)
        } else {
            None
        };

        let rest = &input[after_prefix..];
        if rest.is_empty() {
            continue;
        }

        let prefix_sep = input[..after_prefix].chars().last().unwrap_or('/');
        let is_sep = |c: char| c == '/' || (allow_backslash && c == '\\');
        let is_user_sep = |c: char| c == prefix_sep;
        let is_hard_stop = |c: char| {
            matches!(c, '\r' | '\n' | '<' | '>' | '|')
                || (quote_char.is_some() && Some(c) == quote_char)
                || (quote_char.is_none() && matches!(c, '"' | '\'' | ',' | ';' | ')' | ']'))
        };

        let (user_raw, sep_char, subpath_raw, consumed_len) = if let Some(q) = quote_char {
            // Quoted path: consume up to closing quote (or hard stop), allowing spaces anywhere.
            let end_idx = rest
                .char_indices()
                .find(|&(_, c)| c == q || matches!(c, '\r' | '\n' | '<' | '>' | '|'))
                .map_or(rest.len(), |(i, _)| i);
            let full = &rest[..end_idx];
            if let Some((sep_idx, sep)) = full.char_indices().find(|&(_, c)| is_sep(c)) {
                let user = &full[..sep_idx];
                let sub = &full[sep_idx + sep.len_utf8()..];
                (user, Some(sep), sub, end_idx)
            } else {
                (full, None, "", end_idx)
            }
        } else {
            // Unquoted path:
            // 1. Find whether a matching path separator follows a valid username segment
            //    (which may include spaces like `John Doe`, never trailing space, `=`, `:`, or quotes).
            let mut sep_pos: Option<(usize, char)> = None;
            let mut prev_was_space = false;
            for (i, c) in rest.char_indices() {
                if is_user_sep(c) {
                    if !prev_was_space && i > 0 {
                        sep_pos = Some((i, c));
                    }
                    break;
                }
                if is_hard_stop(c) || matches!(c, '=' | ':' | '\t') || (allow_backslash && c == '/')
                {
                    break;
                }
                prev_was_space = c == ' ';
            }

            if let Some((sep_idx, sep)) = sep_pos {
                let user = &rest[..sep_idx];
                let after_sep = &rest[sep_idx + sep.len_utf8()..];
                // Scan subpath: intermediate directory segments before `\`/`/` may contain spaces,
                // while the final segment stops at whitespace or a hard stop so trailing log fields
                // (`unc=...`, `peer=...`, `failed`) are never swallowed.
                let mut sub_end = 0usize;
                let mut in_space_run = false;
                for (i, c) in after_sep.char_indices() {
                    if is_hard_stop(c) || matches!(c, '=' | ':') || c == '\t' {
                        break;
                    }
                    if c == ' ' {
                        in_space_run = true;
                        continue;
                    }
                    if is_sep(c) {
                        // A separator confirms prior words/spaces belong to a directory name.
                        in_space_run = false;
                        sub_end = i + c.len_utf8();
                        continue;
                    }
                    if in_space_run {
                        // Look ahead to see if a separator appears before any stop/equals/colon;
                        // if so, this space is inside a directory name (e.g. `My Documents\file.pdf`).
                        let tail = &after_sep[i..];
                        let has_later_sep = tail
                            .chars()
                            .take_while(|&tc| !is_hard_stop(tc) && !matches!(tc, '=' | ':' | '\t'))
                            .any(is_sep);
                        if !has_later_sep {
                            break;
                        }
                        in_space_run = false;
                    }
                    sub_end = i + c.len_utf8();
                }
                let sub = &after_sep[..sub_end];
                let total = sep_idx + sep.len_utf8() + sub_end;
                (user, Some(sep), sub, total)
            } else if let Some((reg_len, _)) = session.match_registered_user_prefix(rest) {
                (&rest[..reg_len], None, "", reg_len)
            } else {
                let end_idx = rest
                    .char_indices()
                    .find(|&(_, c)| c.is_whitespace() || is_hard_stop(c) || matches!(c, '=' | ':'))
                    .map_or(rest.len(), |(i, _)| i);
                (&rest[..end_idx], None, "", end_idx)
            }
        };

        let user_trimmed = user_raw.trim();
        if user_trimmed.is_empty() {
            continue;
        }

        out.push_str(&input[cursor..after_prefix]);
        let user_token = if user_trimmed.starts_with("[USER-") {
            user_trimmed.to_string()
        } else {
            session.redact_user(user_trimmed)
        };
        out.push_str(&user_token);

        if let Some(sep) = sep_char {
            out.push(sep);
            if !subpath_raw.is_empty() {
                let file_token = session.redact_user_subpath(subpath_raw);
                out.push_str(&file_token);
            }
        }

        cursor = after_prefix + consumed_len;
    }

    out.push_str(&input[cursor..]);
    out
}

fn win_user_path_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[A-Z]:[/\\]Users[/\\]").expect("valid regex"))
}

fn unix_user_path_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)/(?:Users|home)/").expect("valid regex"))
}

fn unc_host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\\\\([A-Za-z0-9._?][A-Za-z0-9._-]{0,62})\\").expect("valid regex")
    })
}

fn ssid_kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(\b[a-z0-9_]*ssid\s*[:=]\s*)(?:"([^"]+)"|'([^']+)'|([^\s,;]+))"#)
            .expect("valid regex")
    })
}

fn peer_kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(\b(?:[a-z0-9_]*peer(?:_name)?)\s*[:=]\s*)(?:"([^"]+)"|'([^']+)'|([^\s,;]+))"#,
        )
        .expect("valid regex")
    })
}

fn file_kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(\b(?:[a-z0-9_]*file(?:_?name|_path)?)\s*[:=]\s*)(?:"([^"]+)"|'([^']+)'|([^\s,;]+))"#,
        )
        .expect("valid regex")
    })
}
