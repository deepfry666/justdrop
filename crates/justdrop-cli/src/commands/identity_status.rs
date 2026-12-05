//! `justdrop identity-status` — Inspect local Apple ID / Contacts Only identity session status.

use crate::LangArg;
use crate::error::Result;
use clap::Args;
use justdrop_diag::Locale;
use justdrop_identity::{IdentityManager, IdentityStatus};
#[cfg(not(windows))]
use justdrop_identity::{InMemorySecretStore, unix_now};
use serde::Serialize;
use std::fmt::Write as _;

/// Arguments for `justdrop identity-status`.
#[derive(Debug, Clone, Args)]
pub struct IdentityStatusArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,
}

/// Structured JSON payload emitted by `justdrop identity-status --json`.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityStatusJsonOutput {
    /// Host operating system identifier (`windows`, `macos`, `linux`, ...).
    pub host_os: String,
    /// Backing secret storage engine (`"windows_dpapi"` on Windows, `"in_memory"` elsewhere).
    pub store_backend: String,
    /// Non-secret [`IdentityStatus`] summary (never contains tokens or private keys).
    pub status: IdentityStatus,
    /// Optional non-fatal note if the persisted store could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Executes `justdrop identity-status`.
pub fn run(args: &IdentityStatusArgs) -> Result<String> {
    let locale: Locale = args.lang.into();
    let (store_backend, status, warning) = load_local_identity_status();

    let payload = IdentityStatusJsonOutput {
        host_os: std::env::consts::OS.to_string(),
        store_backend,
        status,
        warning,
    };

    if args.json {
        return Ok(serde_json::to_string_pretty(&payload)?);
    }

    Ok(render_human(&payload, locale))
}

fn load_local_identity_status() -> (String, IdentityStatus, Option<String>) {
    #[cfg(windows)]
    {
        match justdrop_identity::DpapiSecretStore::new() {
            Ok(store) => {
                let mut mgr = IdentityManager::new(store);
                match mgr.load_session() {
                    Ok(status) => ("windows_dpapi".to_string(), status, None),
                    Err(err) => (
                        "windows_dpapi".to_string(),
                        IdentityStatus::SignedOut,
                        Some(format!("failed to load DPAPI identity session: {err}")),
                    ),
                }
            }
            Err(err) => (
                "windows_dpapi".to_string(),
                IdentityStatus::SignedOut,
                Some(format!("DPAPI identity store unavailable: {err}")),
            ),
        }
    }

    #[cfg(not(windows))]
    {
        let mgr = IdentityManager::new(InMemorySecretStore::new());
        let status = mgr.status(unix_now());
        (
            "in_memory".to_string(),
            status,
            Some("DPAPI identity persistence is Windows-only; reporting non-Windows state".into()),
        )
    }
}

fn render_human(out_data: &IdentityStatusJsonOutput, locale: Locale) -> String {
    let mut out = String::new();
    match locale {
        Locale::ZhCn => {
            let _ = writeln!(out, "=== JustDrop Apple ID / 仅限联系人 身份状态 ===");
            let _ = writeln!(out, "  凭据存储后端: {}", out_data.store_backend);
            match &out_data.status {
                IdentityStatus::SignedOut => {
                    let _ = writeln!(out, "  当前状态:     未登录 (SignedOut)");
                    let _ = writeln!(
                        out,
                        "  说明:         仅「所有人（10 分钟自动回退）」模式可用；登录 Apple ID 后可开启「仅限联系人」。"
                    );
                }
                IdentityStatus::Active {
                    account_hint_redacted,
                    expires_at_unix,
                    cert_fingerprint_sha256,
                    own_device_count,
                    contact_count,
                } => {
                    let _ = writeln!(out, "  当前状态:     已激活 (Active)");
                    let _ = writeln!(out, "  账号提示:     {account_hint_redacted}");
                    let _ = writeln!(out, "  证书指纹:     {cert_fingerprint_sha256}");
                    let _ = writeln!(out, "  过期时间戳:   {expires_at_unix}");
                    let _ = writeln!(
                        out,
                        "  信任列表:     本机设备 {own_device_count} 台，联系人 {contact_count} 位"
                    );
                }
                IdentityStatus::ExpiringSoon {
                    account_hint_redacted,
                    expires_at_unix,
                    cert_fingerprint_sha256,
                    own_device_count,
                    contact_count,
                    seconds_remaining,
                } => {
                    let _ = writeln!(
                        out,
                        "  当前状态:     即将过期 (ExpiringSoon，剩余 {seconds_remaining}s)"
                    );
                    let _ = writeln!(out, "  账号提示:     {account_hint_redacted}");
                    let _ = writeln!(out, "  证书指纹:     {cert_fingerprint_sha256}");
                    let _ = writeln!(out, "  过期时间戳:   {expires_at_unix}");
                    let _ = writeln!(
                        out,
                        "  信任列表:     本机设备 {own_device_count} 台，联系人 {contact_count} 位"
                    );
                }
                IdentityStatus::Expired {
                    account_hint_redacted,
                    expires_at_unix,
                    cert_fingerprint_sha256,
                } => {
                    let _ = writeln!(out, "  当前状态:     已过期 (Expired)");
                    let _ = writeln!(out, "  账号提示:     {account_hint_redacted}");
                    let _ = writeln!(out, "  证书指纹:     {cert_fingerprint_sha256}");
                    let _ = writeln!(out, "  过期时间戳:   {expires_at_unix}");
                }
            }
            if let Some(warn) = &out_data.warning {
                let _ = writeln!(out, "  提示:         {warn}");
            }
        }
        Locale::EnUs => {
            let _ = writeln!(
                out,
                "=== JustDrop Apple ID / Contacts Only Identity Status ==="
            );
            let _ = writeln!(out, "  Secret Store: {}", out_data.store_backend);
            match &out_data.status {
                IdentityStatus::SignedOut => {
                    let _ = writeln!(out, "  Status:       SignedOut");
                    let _ = writeln!(
                        out,
                        "  Note:         Sign in to enable cryptographic Contacts Only verification."
                    );
                }
                IdentityStatus::Active {
                    account_hint_redacted,
                    expires_at_unix,
                    cert_fingerprint_sha256,
                    own_device_count,
                    contact_count,
                } => {
                    let _ = writeln!(out, "  Status:       Active");
                    let _ = writeln!(out, "  Account Hint: {account_hint_redacted}");
                    let _ = writeln!(out, "  Cert SHA-256: {cert_fingerprint_sha256}");
                    let _ = writeln!(out, "  Expires At:   {expires_at_unix}");
                    let _ = writeln!(
                        out,
                        "  Trusted:      {own_device_count} own device(s), {contact_count} contact(s)"
                    );
                }
                IdentityStatus::ExpiringSoon {
                    account_hint_redacted,
                    expires_at_unix,
                    cert_fingerprint_sha256,
                    own_device_count,
                    contact_count,
                    seconds_remaining,
                } => {
                    let _ = writeln!(
                        out,
                        "  Status:       ExpiringSoon ({seconds_remaining}s remaining)"
                    );
                    let _ = writeln!(out, "  Account Hint: {account_hint_redacted}");
                    let _ = writeln!(out, "  Cert SHA-256: {cert_fingerprint_sha256}");
                    let _ = writeln!(out, "  Expires At:   {expires_at_unix}");
                    let _ = writeln!(
                        out,
                        "  Trusted:      {own_device_count} own device(s), {contact_count} contact(s)"
                    );
                }
                IdentityStatus::Expired {
                    account_hint_redacted,
                    expires_at_unix,
                    cert_fingerprint_sha256,
                } => {
                    let _ = writeln!(out, "  Status:       Expired");
                    let _ = writeln!(out, "  Account Hint: {account_hint_redacted}");
                    let _ = writeln!(out, "  Cert SHA-256: {cert_fingerprint_sha256}");
                    let _ = writeln!(out, "  Expired At:   {expires_at_unix}");
                }
            }
            if let Some(warn) = &out_data.warning {
                let _ = writeln!(out, "  Note:         {warn}");
            }
        }
    }
    out
}
