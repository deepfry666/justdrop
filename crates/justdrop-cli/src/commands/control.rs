//! Control Plane v1 CLI subcommands (`set-device-name`, `send-url`, `auto-release`, `contacts`).
//!
//! Invokes the Control Plane v1 JSON-RPC methods over `\\.\pipe\JustDrop.Control.v1`:
//! - `SetDeviceName`
//! - `SendUrls`
//! - `SetAutoReleasePolicy` (and `GetStatus` when querying current policy)
//! - `ListContacts`, `AddContact`, `RemoveContact`

use crate::LangArg;
use crate::commands::rpc_client::{RpcSession, connect_windows_pipe};
use crate::error::{CliError, Result, sanitize_terminal_text};
use clap::{Args, Subcommand, ValueEnum};
use justdrop_core::SendOutcome;
use justdrop_diag::Locale;
use justdrop_service::{
    CONTROL_PIPE_PATH, PeerInfo, SendFilesResult, ServiceStatus, WaitEventsParams,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt::Write as _;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

/// Minimum allowed On-Demand PCIe auto-release idle timeout (seconds).
pub const MIN_AUTO_RELEASE_IDLE_SECS: u64 = 60;
/// Maximum allowed On-Demand PCIe auto-release idle timeout (seconds).
pub const MAX_AUTO_RELEASE_IDLE_SECS: u64 = 3600;
/// Default On-Demand PCIe auto-release idle timeout (seconds).
pub const DEFAULT_AUTO_RELEASE_IDLE_SECS: u64 = 300;

// ============================================================================
// 1. `justdrop set-device-name`
// ============================================================================

/// Arguments for `justdrop set-device-name`.
#[derive(Debug, Clone, Args)]
pub struct SetDeviceNameArgs {
    /// New AirDrop device name displayed to nearby Apple devices (1..=63 non-control chars).
    #[arg(value_name = "NAME")]
    pub name: String,

    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit machine-readable JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Response payload returned by `SetDeviceName`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDeviceNameResult {
    /// Validated device name persisted and applied to live AirDrop discovery.
    pub device_name: String,
}

/// Returns `true` for Unicode BiDi override / isolate / directional mark format characters.
const fn is_bidi_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Validates a custom AirDrop device name (`1..=63` trimmed non-control, non-BiDi Unicode chars).
pub fn validate_device_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let char_count = trimmed.chars().count();
    if char_count == 0 || char_count > 63 {
        return Err(CliError::InvalidArgument(format!(
            "device name must be 1..=63 characters after trimming (got {char_count})"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_bidi_format_char(c))
    {
        return Err(CliError::InvalidArgument(
            "device name must not contain control or BiDi override characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Executes `justdrop set-device-name` over the configured Named Pipe.
pub async fn run_set_device_name(args: &SetDeviceNameArgs) -> Result<String> {
    let _ = validate_device_name(&args.name)?;
    let mut session = connect_windows_pipe(&args.pipe).await?;
    run_set_device_name_with_session(args, &mut session).await
}

/// Executes `justdrop set-device-name` over an established [`RpcSession`].
pub async fn run_set_device_name_with_session<S>(
    args: &SetDeviceNameArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let validated = validate_device_name(&args.name)?;
    let value = session
        .call_result("SetDeviceName", json!({ "device_name": validated }))
        .await?;
    let parsed: SetDeviceNameResult = serde_json::from_value(value)?;

    if args.json {
        return Ok(serde_json::to_string_pretty(&parsed)?);
    }

    let safe = sanitize_terminal_text(&parsed.device_name);
    Ok(match Locale::from(args.lang) {
        Locale::ZhCn => format!("已更新 JustDrop 设备名称为：{safe}\n"),
        Locale::EnUs => format!("Updated JustDrop device name to: {safe}\n"),
    })
}

// ============================================================================
// 2. `justdrop send-url`
// ============================================================================

/// Arguments for `justdrop send-url`.
#[derive(Debug, Clone, Args)]
pub struct SendUrlArgs {
    /// One or more `http://` or `https://` URLs to share via AirDrop.
    #[arg(required = true, value_name = "URLS")]
    pub urls: Vec<String>,

    /// Target peer ID or link-local IPv6 socket address (e.g. `[fe80::1%12]:8771`).
    #[arg(long = "to", alias = "peer", value_name = "PEER_OR_IPV6")]
    pub to: String,

    /// Wait via `WaitEvents` until the outbound URL transfer completes or fails.
    #[arg(long)]
    pub wait: bool,

    /// Maximum seconds to wait for transfer completion when `--wait` is set (default: 90).
    #[arg(long, default_value_t = 90, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub timeout_secs: u64,

    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit machine-readable JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Structured JSON output for `justdrop send-url --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendUrlOutput {
    /// Target peer identifier or socket address.
    pub target: String,
    /// Validated URLs sent.
    pub urls: Vec<String>,
    /// Initial or final transfer outcome.
    pub outcome: SendOutcome,
    /// Optional async transfer identifier returned by `justdrop-service`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<u64>,
    /// Whether `--wait` observed terminal completion.
    pub waited: bool,
}

/// Strictly validates an AirDrop URL (`http://` or `https://`, valid host, no whitespace/control/BiDi/shell chars).
pub fn validate_airdrop_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidArgument("URL must not be empty".into()));
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || is_bidi_format_char(c)
            || matches!(c, '\\' | '"' | '<' | '>' | '`' | '|')
    }) {
        return Err(CliError::InvalidArgument(format!(
            "URL contains forbidden whitespace, control, BiDi, or shell characters: '{}'",
            sanitize_terminal_text(trimmed)
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return Err(CliError::InvalidArgument(format!(
            "only http:// and https:// URLs are permitted (got '{}')",
            sanitize_terminal_text(trimmed)
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.starts_with(':')
        || authority.starts_with('.')
        || authority.contains('\\')
    {
        return Err(CliError::InvalidArgument(format!(
            "URL is missing a valid host: '{}'",
            sanitize_terminal_text(trimmed)
        )));
    }
    Ok(trimmed.to_string())
}

/// Executes `justdrop send-url` over the configured Named Pipe.
pub async fn run_send_url(args: &SendUrlArgs) -> Result<String> {
    let _ = validate_urls(&args.urls)?;
    if args.to.trim().is_empty() {
        return Err(CliError::InvalidArgument("--to must not be empty".into()));
    }
    let mut session = connect_windows_pipe(&args.pipe).await?;
    run_send_url_with_session(args, &mut session).await
}

/// Executes `justdrop send-url` over an established [`RpcSession`].
pub async fn run_send_url_with_session<S>(
    args: &SendUrlArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let target = args.to.trim();
    if target.is_empty() {
        return Err(CliError::InvalidArgument("--to must not be empty".into()));
    }
    let urls = validate_urls(&args.urls)?;

    // Snapshot event sequence before dispatching when `--wait` is requested.
    let mut since_seq = if args.wait {
        let snapshot = session
            .call_result(
                "WaitEvents",
                serde_json::to_value(WaitEventsParams {
                    since_seq: 0,
                    timeout_ms: Some(0),
                })?,
            )
            .await?;
        snapshot
            .get("latest_seq")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    } else {
        0
    };

    let res_val = session
        .call_result("SendUrls", json!({ "target": target, "urls": urls }))
        .await?;
    let mut send_res: SendFilesResult = serde_json::from_value(res_val)?;

    if args.wait
        && send_res.outcome == SendOutcome::Queued
        && let Some(tid) = send_res.transfer_id
    {
        let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(CliError::TransferFailed(format!(
                    "timed out waiting {}s for URL transfer #{tid} to complete",
                    args.timeout_secs
                )));
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(50, 2_000) as u64;
            let poll_val = session
                .call_result(
                    "WaitEvents",
                    serde_json::to_value(WaitEventsParams {
                        since_seq,
                        timeout_ms: Some(remaining_ms),
                    })?,
                )
                .await?;
            if let Some(latest) = poll_val
                .get("latest_seq")
                .and_then(serde_json::Value::as_u64)
            {
                since_seq = since_seq.max(latest);
            }
            let mut finished = None;
            if let Some(events) = poll_val.get("events").and_then(serde_json::Value::as_array) {
                for item in events {
                    if let Some(seq) = item.get("seq").and_then(serde_json::Value::as_u64) {
                        since_seq = since_seq.max(seq);
                    }
                    let Some(ev) = item.get("event") else {
                        continue;
                    };
                    let ev_kind = ev.get("event").and_then(serde_json::Value::as_str);
                    let ev_tid = ev.get("transfer_id").and_then(serde_json::Value::as_u64);
                    if ev_tid != Some(tid) {
                        continue;
                    }
                    match ev_kind {
                        Some("transfer_completed") => {
                            finished = Some(SendOutcome::Delivered);
                            break;
                        }
                        Some("transfer_failed") => {
                            let reason = ev
                                .get("reason")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("transfer failed")
                                .to_string();
                            finished = Some(SendOutcome::Failed(reason));
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if let Some(outcome) = finished {
                send_res.outcome = outcome;
                break;
            }
        }
    }

    let output = SendUrlOutput {
        target: send_res.target,
        urls,
        outcome: send_res.outcome.clone(),
        transfer_id: send_res.transfer_id,
        waited: args.wait,
    };

    if let SendOutcome::Failed(ref reason) = output.outcome {
        return Err(CliError::TransferFailed(reason.clone()));
    }
    if output.outcome == SendOutcome::Declined {
        return Err(CliError::TransferFailed(
            "receiver declined the AirDrop URL offer".to_string(),
        ));
    }

    if args.json {
        return Ok(serde_json::to_string_pretty(&output)?);
    }

    let mut out = String::new();
    match Locale::from(args.lang) {
        Locale::ZhCn => {
            let _ = writeln!(out, "=== JustDrop 发送链接 ===");
            let _ = writeln!(
                out,
                "  目标设备: {}",
                sanitize_terminal_text(&output.target)
            );
            let _ = writeln!(out, "  链接数量: {}", output.urls.len());
            if let Some(tid) = output.transfer_id {
                let _ = writeln!(out, "  传输编号: #{tid}");
            }
            let _ = writeln!(out, "  执行状态: {:?}", output.outcome);
        }
        Locale::EnUs => {
            let _ = writeln!(out, "=== JustDrop Send URL ===");
            let _ = writeln!(
                out,
                "  Target:      {}",
                sanitize_terminal_text(&output.target)
            );
            let _ = writeln!(out, "  URL Count:   {}", output.urls.len());
            if let Some(tid) = output.transfer_id {
                let _ = writeln!(out, "  Transfer ID: #{tid}");
            }
            let _ = writeln!(out, "  Outcome:     {:?}", output.outcome);
        }
    }
    Ok(out)
}

fn validate_urls(raw_urls: &[String]) -> Result<Vec<String>> {
    if raw_urls.is_empty() {
        return Err(CliError::InvalidArgument(
            "at least one http:// or https:// URL is required".into(),
        ));
    }
    raw_urls.iter().map(|u| validate_airdrop_url(u)).collect()
}

// ============================================================================
// 3. `justdrop auto-release`
// ============================================================================

/// Arguments for `justdrop auto-release`.
#[derive(Debug, Clone, Args)]
pub struct AutoReleaseArgs {
    /// Enable On-Demand PCIe automatic release back to OEM Wi-Fi when idle.
    #[arg(long, conflicts_with_all = ["disable", "enabled"])]
    pub enable: bool,

    /// Disable On-Demand PCIe automatic release.
    #[arg(long, conflicts_with_all = ["enable", "enabled"])]
    pub disable: bool,

    /// Explicitly set enabled state (`true` or `false`).
    #[arg(long, value_name = "BOOL", conflicts_with_all = ["enable", "disable"])]
    pub enabled: Option<bool>,

    /// Idle duration in seconds before releasing PCIe back to OEM Wi-Fi (`60..=3600`, default `300`).
    #[arg(long, value_name = "SECS", value_parser = clap::value_parser!(u64).range(MIN_AUTO_RELEASE_IDLE_SECS..=MAX_AUTO_RELEASE_IDLE_SECS))]
    pub idle_secs: Option<u64>,

    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit machine-readable JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Response payload for `SetAutoReleasePolicy` (or queried from `GetStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReleasePolicyResult {
    /// Whether On-Demand PCIe automatic release back to OEM Wi-Fi is active.
    pub enabled: bool,
    /// Idle timeout in seconds (`60..=3600`).
    pub idle_secs: u64,
}

/// Executes `justdrop auto-release` over the configured Named Pipe.
pub async fn run_auto_release(args: &AutoReleaseArgs) -> Result<String> {
    let mut session = connect_windows_pipe(&args.pipe).await?;
    run_auto_release_with_session(args, &mut session).await
}

/// Executes `justdrop auto-release` over an established [`RpcSession`].
pub async fn run_auto_release_with_session<S>(
    args: &AutoReleaseArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let has_enabled_flag = args.enable || args.disable || args.enabled.is_some();
    let has_idle_flag = args.idle_secs.is_some();
    let is_mutation = has_enabled_flag || has_idle_flag;

    let policy = if is_mutation {
        // When only one of enabled / idle_secs is provided, query GetStatus first so we
        // preserve the other existing setting instead of overwriting it with defaults (`SC-15`).
        let (cur_enabled, cur_idle) = if !has_enabled_flag || !has_idle_flag {
            let status_val = session
                .call_result("GetStatus", serde_json::Value::Null)
                .await?;
            let e = status_val
                .get("auto_release_enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let i = status_val
                .get("auto_release_idle_secs")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(DEFAULT_AUTO_RELEASE_IDLE_SECS);
            (e, i)
        } else {
            (false, DEFAULT_AUTO_RELEASE_IDLE_SECS)
        };
        let enabled = if args.disable {
            false
        } else if args.enable {
            true
        } else if let Some(explicit) = args.enabled {
            explicit
        } else {
            cur_enabled
        };
        let idle_secs = args
            .idle_secs
            .unwrap_or(cur_idle)
            .clamp(MIN_AUTO_RELEASE_IDLE_SECS, MAX_AUTO_RELEASE_IDLE_SECS);
        let value = session
            .call_result(
                "SetAutoReleasePolicy",
                json!({ "enabled": enabled, "idle_secs": idle_secs }),
            )
            .await?;
        serde_json::from_value::<AutoReleasePolicyResult>(value)?
    } else {
        let value = session
            .call_result("GetStatus", serde_json::Value::Null)
            .await?;
        let enabled = value
            .get("auto_release_enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let idle_secs = value
            .get("auto_release_idle_secs")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(DEFAULT_AUTO_RELEASE_IDLE_SECS);
        AutoReleasePolicyResult { enabled, idle_secs }
    };

    if args.json {
        return Ok(serde_json::to_string_pretty(&policy)?);
    }

    let mut out = String::new();
    match Locale::from(args.lang) {
        Locale::ZhCn => {
            let state = if policy.enabled {
                "已启用"
            } else {
                "已关闭"
            };
            let heading = if is_mutation {
                "已更新按需 PCIe 自动释放策略"
            } else {
                "当前按需 PCIe 自动释放策略"
            };
            let _ = writeln!(out, "=== {heading} ===");
            let _ = writeln!(out, "  自动释放原厂 Wi-Fi: {state}");
            let _ = writeln!(out, "  空闲释放阈值:       {}s", policy.idle_secs);
        }
        Locale::EnUs => {
            let state = if policy.enabled {
                "Enabled"
            } else {
                "Disabled"
            };
            let heading = if is_mutation {
                "Updated On-Demand PCIe Auto-Release Policy"
            } else {
                "Current On-Demand PCIe Auto-Release Policy"
            };
            let _ = writeln!(out, "=== {heading} ===");
            let _ = writeln!(out, "  Auto-Release to OEM Wi-Fi: {state}");
            let _ = writeln!(out, "  Idle Timeout:              {}s", policy.idle_secs);
        }
    }
    Ok(out)
}

// ============================================================================
// 4. `justdrop contacts`
// ============================================================================

/// Contact identifier type for `justdrop contacts add`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactKindArg {
    /// Email address (Apple ID / iCloud email).
    #[value(name = "email")]
    Email,
    /// Phone number (E.164 or normalized digits).
    #[value(name = "phone")]
    Phone,
}

impl ContactKindArg {
    /// Returns the wire string expected by `AddContact` (`"email"` or `"phone"`).
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
        }
    }
}

/// Arguments for `justdrop contacts`.
#[derive(Debug, Clone, Args)]
pub struct ContactsArgs {
    /// Contact management action (`list`, `add`, `remove`).
    #[command(subcommand)]
    pub action: ContactsAction,

    /// Control plane Named Pipe path (Windows).
    #[arg(long, global = true, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, global = true, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit machine-readable JSON instead of formatted text.
    #[arg(long, global = true)]
    pub json: bool,
}

/// Subcommands under `justdrop contacts`.
#[derive(Debug, Clone, Subcommand)]
pub enum ContactsAction {
    /// List trusted Contacts Only hashes and registered own Apple devices (`ListContacts`).
    List,

    /// Add a trusted email or phone contact hash (`AddContact`).
    Add {
        /// Display label for this contact (e.g. "Alice").
        #[arg(long)]
        label: String,

        /// Email address or phone number to hash into the Contacts Only allowlist.
        #[arg(long)]
        identifier: String,

        /// Contact kind (`email` or `phone`; auto-detected from `@` when omitted).
        #[arg(long, value_enum)]
        kind: Option<ContactKindArg>,

        /// Optional default country calling code (e.g. `+86`, `+1`, `+82`) when adding a local
        /// phone number without an explicit `+` international prefix.
        #[arg(long, value_name = "CODE")]
        country_code: Option<String>,
    },

    /// Remove a trusted contact by its SHA-256 hash hex (`RemoveContact`).
    Remove {
        /// Hexadecimal contact hash reported by `justdrop contacts list`.
        #[arg(value_name = "HASH_HEX")]
        hash_hex: String,
    },
}

/// Single trusted contact summary returned by `ListContacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactSummary {
    /// Human-readable contact label.
    pub label: String,
    /// Identifier kind (`"email"` or `"phone"`).
    pub kind: String,
    /// Full SHA-256 hash hex used for AirDrop `/Ask` verification.
    pub hash_hex: String,
    /// 2-byte BLE short hash hex advertised in Apple Continuity wake beacons.
    #[serde(default)]
    pub ble_short_hash_hex: String,
}

/// Single trusted own Apple device summary returned by `ListContacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDeviceSummary {
    /// Friendly device name.
    pub device_name: String,
    /// SHA-256 fingerprint of the device's pinned certificate.
    pub cert_fingerprint_sha256: String,
}

/// Response payload for `ListContacts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListContactsResult {
    /// Registered Contacts Only hashes.
    #[serde(default)]
    pub contacts: Vec<ContactSummary>,
    /// Registered own Apple devices.
    #[serde(default)]
    pub own_devices: Vec<OwnDeviceSummary>,
}

/// Executes `justdrop contacts` over the configured Named Pipe.
pub async fn run_contacts(args: &ContactsArgs) -> Result<String> {
    validate_contacts_action(&args.action)?;
    let mut session = connect_windows_pipe(&args.pipe).await?;
    run_contacts_with_session(args, &mut session).await
}

/// Executes `justdrop contacts` over an established [`RpcSession`].
pub async fn run_contacts_with_session<S>(
    args: &ContactsArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_contacts_action(&args.action)?;
    let locale = Locale::from(args.lang);

    match &args.action {
        ContactsAction::List => {
            let val = session
                .call_result("ListContacts", serde_json::Value::Null)
                .await?;
            let list: ListContactsResult = serde_json::from_value(val)?;
            if args.json {
                return Ok(serde_json::to_string_pretty(&list)?);
            }
            Ok(render_contacts_list(&list, locale))
        }
        ContactsAction::Add {
            label,
            identifier,
            kind,
            country_code,
        } => {
            let clean_label = label.trim();
            let clean_id = identifier.trim();
            let resolved_kind = kind.unwrap_or_else(|| {
                if clean_id.contains('@') {
                    ContactKindArg::Email
                } else {
                    ContactKindArg::Phone
                }
            });
            let mut payload = json!({
                "label": clean_label,
                "identifier": clean_id,
                "kind": resolved_kind.as_wire_str(),
            });
            if let Some(cc) = country_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert(
                    "default_country_code".to_string(),
                    serde_json::Value::String(cc.to_string()),
                );
            }
            let val = session.call_result("AddContact", payload).await?;
            if args.json {
                return Ok(serde_json::to_string_pretty(&val)?);
            }
            let hash_full = val
                .get("hash_hex")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("ok");
            Ok(match locale {
                Locale::ZhCn => format!(
                    "已添加信任联系人 '{}' ({}, hash={})\n",
                    sanitize_terminal_text(clean_label),
                    resolved_kind.as_wire_str(),
                    sanitize_terminal_text(hash_full)
                ),
                Locale::EnUs => format!(
                    "Added trusted contact '{}' ({}, hash={})\n",
                    sanitize_terminal_text(clean_label),
                    resolved_kind.as_wire_str(),
                    sanitize_terminal_text(hash_full)
                ),
            })
        }
        ContactsAction::Remove { hash_hex } => {
            let normalized = hash_hex.trim().to_ascii_lowercase();
            let val = session
                .call_result("RemoveContact", json!({ "hash_hex": normalized }))
                .await?;
            if args.json {
                return Ok(serde_json::to_string_pretty(&val)?);
            }
            let removed = val
                .get("removed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let prefix: String = normalized.chars().take(16).collect();
            Ok(match (locale, removed) {
                (Locale::ZhCn, true) => format!("已移除联系人哈希：{prefix}...\n"),
                (Locale::ZhCn, false) => format!("未找到匹配的联系人哈希：{prefix}...\n"),
                (Locale::EnUs, true) => format!("Removed trusted contact hash: {prefix}...\n"),
                (Locale::EnUs, false) => {
                    format!("Trusted contact hash not found: {prefix}...\n")
                }
            })
        }
    }
}

fn validate_contacts_action(action: &ContactsAction) -> Result<()> {
    match action {
        ContactsAction::List => Ok(()),
        ContactsAction::Add {
            label, identifier, ..
        } => {
            let l = label.trim();
            if l.is_empty() || l.chars().count() > 64 || l.chars().any(char::is_control) {
                return Err(CliError::InvalidArgument(
                    "contact --label must be 1..=64 non-control characters".into(),
                ));
            }
            let id = identifier.trim();
            if id.is_empty() || id.chars().any(char::is_control) {
                return Err(CliError::InvalidArgument(
                    "contact --identifier must be a non-empty email or phone number".into(),
                ));
            }
            Ok(())
        }
        ContactsAction::Remove { hash_hex } => {
            let h = hash_hex.trim();
            if h.is_empty() || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(CliError::InvalidArgument(
                    "contact hash_hex must be a non-empty hexadecimal string".into(),
                ));
            }
            Ok(())
        }
    }
}

fn render_contacts_list(list: &ListContactsResult, locale: Locale) -> String {
    let mut out = String::new();
    match locale {
        Locale::ZhCn => {
            let _ = writeln!(out, "=== JustDrop 仅限联系人信任列表 ===");
            let _ = writeln!(out, "  信任联系人 ({}):", list.contacts.len());
            if list.contacts.is_empty() {
                let _ = writeln!(out, "    （暂无）");
            } else {
                for c in &list.contacts {
                    let _ = writeln!(
                        out,
                        "    - {:<18} [{:<5}] hash={} ble={}",
                        sanitize_terminal_text(&c.label),
                        sanitize_terminal_text(&c.kind),
                        sanitize_terminal_text(&c.hash_hex),
                        sanitize_terminal_text(&c.ble_short_hash_hex)
                    );
                }
            }
            let _ = writeln!(out, "  已信任自有设备 ({}):", list.own_devices.len());
            if list.own_devices.is_empty() {
                let _ = writeln!(out, "    （暂无）");
            } else {
                for d in &list.own_devices {
                    let _ = writeln!(
                        out,
                        "    - {:<24} cert_sha256={}",
                        sanitize_terminal_text(&d.device_name),
                        sanitize_terminal_text(&d.cert_fingerprint_sha256)
                    );
                }
            }
        }
        Locale::EnUs => {
            let _ = writeln!(out, "=== JustDrop Contacts Only Trust List ===");
            let _ = writeln!(out, "  Trusted Contacts ({}):", list.contacts.len());
            if list.contacts.is_empty() {
                let _ = writeln!(out, "    (none)");
            } else {
                for c in &list.contacts {
                    let _ = writeln!(
                        out,
                        "    - {:<18} [{:<5}] hash={} ble={}",
                        sanitize_terminal_text(&c.label),
                        sanitize_terminal_text(&c.kind),
                        sanitize_terminal_text(&c.hash_hex),
                        sanitize_terminal_text(&c.ble_short_hash_hex)
                    );
                }
            }
            let _ = writeln!(out, "  Trusted Own Devices ({}):", list.own_devices.len());
            if list.own_devices.is_empty() {
                let _ = writeln!(out, "    (none)");
            } else {
                for d in &list.own_devices {
                    let _ = writeln!(
                        out,
                        "    - {:<24} cert_sha256={}",
                        sanitize_terminal_text(&d.device_name),
                        sanitize_terminal_text(&d.cert_fingerprint_sha256)
                    );
                }
            }
        }
    }
    out
}

// ============================================================================
// 5. `justdrop peers`, `justdrop enable`, `justdrop disable` (`SC-13`)
// ============================================================================

/// Arguments for `justdrop peers`.
#[derive(Debug, Clone, Args)]
pub struct PeersArgs {
    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit machine-readable JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Executes `justdrop peers` over the configured Named Pipe.
pub async fn run_peers(args: &PeersArgs) -> Result<String> {
    let mut session = connect_windows_pipe(&args.pipe).await?;
    run_peers_with_session(args, &mut session).await
}

/// Executes `justdrop peers` over an established [`RpcSession`].
pub async fn run_peers_with_session<S>(
    args: &PeersArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let val = session
        .call_result("ListPeers", serde_json::Value::Null)
        .await?;
    let peers: Vec<PeerInfo> = serde_json::from_value(val)?;
    if args.json {
        return Ok(serde_json::to_string_pretty(&peers)?);
    }

    let mut out = String::new();
    match Locale::from(args.lang) {
        Locale::ZhCn => {
            let _ = writeln!(out, "=== 附近 AirDrop 设备 ({}) ===", peers.len());
            if peers.is_empty() {
                let _ = writeln!(
                    out,
                    "  （未发现附近设备；请确认已运行 `justdrop enable` 且附近 Apple 设备屏幕亮起）"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {:<20} {:<24} {:<16} 地址",
                    "设备 ID", "名称", "型号"
                );
                let _ = writeln!(out, "  {}", "-".repeat(88));
                for p in &peers {
                    let model = p.model_name.as_deref().unwrap_or("-");
                    let _ = writeln!(
                        out,
                        "  {:<20} {:<24} {:<16} {}",
                        sanitize_terminal_text(&p.peer_id),
                        sanitize_terminal_text(&p.computer_name),
                        sanitize_terminal_text(model),
                        sanitize_terminal_text(&p.address)
                    );
                }
            }
        }
        Locale::EnUs => {
            let _ = writeln!(out, "=== Nearby AirDrop Peers ({}) ===", peers.len());
            if peers.is_empty() {
                let _ = writeln!(
                    out,
                    "  (no peers discovered; ensure `justdrop enable` is active and nearby Apple devices are awake)"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {:<20} {:<24} {:<16} Address",
                    "Peer ID", "Name", "Model"
                );
                let _ = writeln!(out, "  {}", "-".repeat(88));
                for p in &peers {
                    let model = p.model_name.as_deref().unwrap_or("-");
                    let _ = writeln!(
                        out,
                        "  {:<20} {:<24} {:<16} {}",
                        sanitize_terminal_text(&p.peer_id),
                        sanitize_terminal_text(&p.computer_name),
                        sanitize_terminal_text(model),
                        sanitize_terminal_text(&p.address)
                    );
                }
            }
        }
    }
    Ok(out)
}

/// Arguments for `justdrop enable`.
#[derive(Debug, Clone, Args)]
pub struct EnableArgs {
    /// Explicitly authorize built-in Tier 2 PCIe Wi-Fi adapter takeover.
    #[arg(long)]
    pub allow_pcie: bool,

    /// Explicitly authorize experimental Tier 3 built-in PCIe adapter takeover (e.g. RTL8821AE).
    #[arg(long)]
    pub allow_experimental_tier3: bool,

    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit machine-readable JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Executes `justdrop enable` over the configured Named Pipe.
pub async fn run_enable(args: &EnableArgs) -> Result<String> {
    let mut session = connect_windows_pipe(&args.pipe).await?;
    run_enable_with_session(args, &mut session).await
}

/// Executes `justdrop enable` over an established [`RpcSession`].
pub async fn run_enable_with_session<S>(
    args: &EnableArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let val = session
        .call_result(
            "EnableAirDrop",
            json!({
                "allow_pcie_takeover": args.allow_pcie || args.allow_experimental_tier3,
                "allow_experimental_tier3": args.allow_experimental_tier3,
            }),
        )
        .await?;
    let status: ServiceStatus = serde_json::from_value(val)?;
    if args.json {
        return Ok(serde_json::to_string_pretty(&status)?);
    }

    let mut out = String::new();
    match Locale::from(args.lang) {
        Locale::ZhCn => {
            let _ = writeln!(out, "=== 已开启 JustDrop AirDrop ===");
            let _ = writeln!(out, "  无线电状态: {}", status.state);
            if let Some(radio) = &status.active_radio {
                let _ = writeln!(
                    out,
                    "  使用网卡:   {} ({})",
                    sanitize_terminal_text(&radio.adapter_name),
                    sanitize_terminal_text(&radio.chipset)
                );
            }
            if let Some(addr) = &status.airdrop_local_addr {
                let _ = writeln!(out, "  监听地址:   {addr}");
            }
        }
        Locale::EnUs => {
            let _ = writeln!(out, "=== JustDrop AirDrop Enabled ===");
            let _ = writeln!(out, "  Radio State: {}", status.state);
            if let Some(radio) = &status.active_radio {
                let _ = writeln!(
                    out,
                    "  Adapter:     {} ({})",
                    sanitize_terminal_text(&radio.adapter_name),
                    sanitize_terminal_text(&radio.chipset)
                );
            }
            if let Some(addr) = &status.airdrop_local_addr {
                let _ = writeln!(out, "  Listener:    {addr}");
            }
        }
    }
    Ok(out)
}

/// Arguments for `justdrop disable`.
#[derive(Debug, Clone, Args)]
pub struct DisableArgs {
    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit machine-readable JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Executes `justdrop disable` over the configured Named Pipe.
pub async fn run_disable(args: &DisableArgs) -> Result<String> {
    let mut session = connect_windows_pipe(&args.pipe).await?;
    run_disable_with_session(args, &mut session).await
}

/// Executes `justdrop disable` over an established [`RpcSession`].
pub async fn run_disable_with_session<S>(
    args: &DisableArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let val = session
        .call_result("DisableAirDrop", serde_json::Value::Null)
        .await?;
    let status: ServiceStatus = serde_json::from_value(val)?;
    if args.json {
        return Ok(serde_json::to_string_pretty(&status)?);
    }

    Ok(match Locale::from(args.lang) {
        Locale::ZhCn => format!("已关闭 JustDrop AirDrop（当前状态：{}）。\n", status.state),
        Locale::EnUs => format!("Disabled JustDrop AirDrop (state: {}).\n", status.state),
    })
}
