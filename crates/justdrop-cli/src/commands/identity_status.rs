//! `justdrop identity-status` — Inspect local Apple ID / Contacts Only identity session status.

use crate::LangArg;
use crate::commands::rpc_client::RpcSession;
use crate::error::Result;
use clap::Args;
use justdrop_diag::Locale;
use justdrop_identity::{IdentityManager, IdentityStatus};
#[cfg(not(windows))]
use justdrop_identity::{InMemorySecretStore, unix_now};
use justdrop_service::CONTROL_PIPE_PATH;
use serde::Serialize;
use std::fmt::Write as _;
use tokio::io::{AsyncRead, AsyncWrite};

/// Arguments for `justdrop identity-status`.
#[derive(Debug, Clone, Args)]
pub struct IdentityStatusArgs {
    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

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
    /// Backing secret storage / query source (`"service_rpc"`, `"windows_dpapi_fallback"`, or `"in_memory"`).
    pub store_backend: String,
    /// Non-secret [`IdentityStatus`] summary (never contains tokens or private keys).
    pub status: IdentityStatus,
    /// Optional non-fatal note if the live service could not be reached or the store could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Executes `justdrop identity-status`, querying the live `justdrop-service` control pipe first
/// (`GetIdentityStatus` RPC) to match the desktop UI, and falling back cleanly when offline (`SC-12`).
pub fn run(args: &IdentityStatusArgs) -> Result<String> {
    let locale: Locale = args.lang.into();
    let (store_backend, status, warning) = load_identity_status(&args.pipe, locale);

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

/// Executes `justdrop identity-status` over an established [`RpcSession`] (used in cross-platform tests).
pub async fn run_with_session<S>(
    args: &IdentityStatusArgs,
    session: &mut RpcSession<S>,
) -> Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let locale: Locale = args.lang.into();
    let val = session
        .call_result("GetIdentityStatus", serde_json::Value::Null)
        .await?;
    let status: IdentityStatus = serde_json::from_value(val)?;
    let payload = IdentityStatusJsonOutput {
        host_os: std::env::consts::OS.to_string(),
        store_backend: "service_rpc".to_string(),
        status,
        warning: None,
    };
    if args.json {
        return Ok(serde_json::to_string_pretty(&payload)?);
    }
    Ok(render_human(&payload, locale))
}

fn load_identity_status(
    pipe_path: &str,
    locale: Locale,
) -> (String, IdentityStatus, Option<String>) {
    #[cfg(windows)]
    {
        use justdrop_service::{RpcMethod, WindowsNamedPipeClient};

        match WindowsNamedPipeClient::connect(pipe_path) {
            Ok(mut client) => {
                match client.call_sync(RpcMethod::GetIdentityStatus, serde_json::Value::Null) {
                    Ok(resp) if resp.ok => {
                        if let Some(val) = resp.result
                            && let Ok(status) = serde_json::from_value::<IdentityStatus>(val)
                        {
                            return ("service_rpc".to_string(), status, None);
                        }
                        let msg = match locale {
                            Locale::ZhCn => {
                                "justdrop-service 返回了无法解析的 GetIdentityStatus 响应。"
                                    .to_string()
                            }
                            Locale::EnUs => {
                                "justdrop-service returned an unexpected GetIdentityStatus payload."
                                    .to_string()
                            }
                        };
                        return (
                            "service_rpc".to_string(),
                            IdentityStatus::SignedOut,
                            Some(msg),
                        );
                    }
                    Ok(resp) => {
                        let detail = resp
                            .error
                            .map(|e| e.message)
                            .unwrap_or_else(|| "unknown RPC error".to_string());
                        let msg = match locale {
                            Locale::ZhCn => {
                                format!("查询服务身份状态失败：{detail}")
                            }
                            Locale::EnUs => {
                                format!("GetIdentityStatus RPC failed: {detail}")
                            }
                        };
                        return (
                            "service_rpc".to_string(),
                            IdentityStatus::SignedOut,
                            Some(msg),
                        );
                    }
                    Err(err) => {
                        let offline_note = offline_fallback_note(locale, &err.to_string());
                        return load_windows_dpapi_fallback(offline_note);
                    }
                }
            }
            Err(err) => {
                let offline_note = offline_fallback_note(locale, &err.to_string());
                return load_windows_dpapi_fallback(offline_note);
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = pipe_path;
        let mgr = IdentityManager::new(InMemorySecretStore::new());
        let status = mgr.status(unix_now());
        let note = match locale {
            Locale::ZhCn => {
                "当前非 Windows 主机，无法连接 JustDropService 命名管道；仅返回本地内存状态。"
                    .to_string()
            }
            Locale::EnUs => {
                "JustDropService Named Pipe is Windows-only; reporting non-Windows in-memory state."
                    .to_string()
            }
        };
        ("in_memory".to_string(), status, Some(note))
    }
}

#[cfg(windows)]
fn offline_fallback_note(locale: Locale, reason: &str) -> String {
    match locale {
        Locale::ZhCn => format!(
            "JustDropService 当前未运行或无法连接（{reason}）；已回退检查当前用户本地 DPAPI 目录，服务托管的 Apple ID 会话需启动 JustDropService 后查询。"
        ),
        Locale::EnUs => format!(
            "JustDropService is stopped or unreachable ({reason}); fell back to current-user DPAPI store. Start JustDropService to query the live service-managed Apple ID session."
        ),
    }
}

#[cfg(windows)]
fn load_windows_dpapi_fallback(offline_note: String) -> (String, IdentityStatus, Option<String>) {
    match justdrop_identity::DpapiSecretStore::new() {
        Ok(store) => {
            let mut mgr = IdentityManager::new(store);
            match mgr.load_session() {
                Ok(status) => (
                    "windows_dpapi_fallback".to_string(),
                    status,
                    Some(offline_note),
                ),
                Err(err) => (
                    "windows_dpapi_fallback".to_string(),
                    IdentityStatus::SignedOut,
                    Some(format!("{offline_note} (local DPAPI read failed: {err})")),
                ),
            }
        }
        Err(err) => (
            "windows_dpapi_fallback".to_string(),
            IdentityStatus::SignedOut,
            Some(format!("{offline_note} (local DPAPI unavailable: {err})")),
        ),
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
