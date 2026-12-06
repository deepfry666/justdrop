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
    let zh = matches!(locale, Locale::ZhCn);
    let mut out = if zh {
        format!(
            "=== JustDrop Apple ID / 仅限联系人 身份状态 ===\n  凭据存储后端: {}\n",
            out_data.store_backend
        )
    } else {
        format!(
            "=== JustDrop Apple ID / Contacts Only Identity Status ===\n  Secret Store: {}\n",
            out_data.store_backend
        )
    };
    let details = match &out_data.status {
        IdentityStatus::SignedOut => {
            if zh {
                let _ = writeln!(
                    out,
                    "  当前状态:     未登录 (SignedOut)\n  说明:         仅「所有人（10 分钟自动回退）」模式可用；登录 Apple ID 后可开启「仅限联系人」。"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  Status:       SignedOut\n  Note:         Sign in to enable cryptographic Contacts Only verification."
                );
            }
            None
        }
        IdentityStatus::Active {
            account_hint_redacted,
            expires_at_unix,
            cert_fingerprint_sha256,
            own_device_count,
            contact_count,
        } => Some((
            if zh { "已激活 (Active)" } else { "Active" }.into(),
            account_hint_redacted,
            cert_fingerprint_sha256,
            *expires_at_unix,
            false,
            Some((*own_device_count, *contact_count)),
        )),
        IdentityStatus::ExpiringSoon {
            account_hint_redacted,
            expires_at_unix,
            cert_fingerprint_sha256,
            own_device_count,
            contact_count,
            seconds_remaining,
        } => Some((
            if zh {
                format!("即将过期 (ExpiringSoon，剩余 {seconds_remaining}s)")
            } else {
                format!("ExpiringSoon ({seconds_remaining}s remaining)")
            },
            account_hint_redacted,
            cert_fingerprint_sha256,
            *expires_at_unix,
            false,
            Some((*own_device_count, *contact_count)),
        )),
        IdentityStatus::Expired {
            account_hint_redacted,
            expires_at_unix,
            cert_fingerprint_sha256,
        } => Some((
            if zh { "已过期 (Expired)" } else { "Expired" }.into(),
            account_hint_redacted,
            cert_fingerprint_sha256,
            *expires_at_unix,
            true,
            None,
        )),
    };
    if let Some((st, hint, fp, exp, expired, trusted)) = details {
        if zh {
            let _ = writeln!(
                out,
                "  当前状态:     {st}\n  账号提示:     {hint}\n  证书指纹:     {fp}\n  过期时间戳:   {exp}"
            );
            if let Some((own, contacts)) = trusted {
                let _ = writeln!(
                    out,
                    "  信任列表:     本机设备 {own} 台，联系人 {contacts} 位"
                );
            }
        } else {
            let exp_lbl = if expired {
                "Expired At:"
            } else {
                "Expires At:"
            };
            let _ = writeln!(
                out,
                "  Status:       {st}\n  Account Hint: {hint}\n  Cert SHA-256: {fp}\n  {exp_lbl}   {exp}"
            );
            if let Some((own, contacts)) = trusted {
                let _ = writeln!(
                    out,
                    "  Trusted:      {own} own device(s), {contacts} contact(s)"
                );
            }
        }
    }
    if let Some(warn) = &out_data.warning {
        let lbl = if zh {
            "提示:        "
        } else {
            "Note:        "
        };
        let _ = writeln!(out, "  {lbl} {warn}");
    }
    out
}
