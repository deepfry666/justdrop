//! `justdrop service-status` — Queries `\\.\pipe\JustDrop.Control.v1` or prints bilingual 3-part guidance.

use crate::LangArg;
use crate::error::{Result, format_three_part, sanitize_terminal_text};
use clap::Args;
use justdrop_diag::Locale;
use justdrop_service::{CONTROL_PIPE_PATH, ServiceStatus};
use serde::Serialize;
use std::fmt::Write as _;

/// Arguments for `justdrop service-status`.
#[derive(Debug, Clone, Args)]
pub struct ServiceStatusArgs {
    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,

    /// Emit structured JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Bilingual 3-part offline guidance when `justdrop-service` cannot be reached.
#[derive(Debug, Clone, Serialize)]
pub struct OfflineGuidance {
    /// What happened (localized).
    pub what_happened: String,
    /// Why it happened (localized).
    pub why: String,
    /// How to fix it (localized).
    pub how_to_fix: String,
}

/// Structured JSON output for `justdrop service-status --json`.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatusOutput {
    /// Whether `justdrop-service` responded on the control Named Pipe.
    pub running: bool,
    /// Control plane Named Pipe path (`\\.\pipe\JustDrop.Control.v1`).
    pub pipe_path: String,
    /// Live `ServiceStatus` snapshot when `running == true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<ServiceStatus>,
    /// Optional custom AirDrop device name when reported by `GetStatus`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// Optional On-Demand PCIe auto-release policy flag when reported by `GetStatus`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_release_enabled: Option<bool>,
    /// Optional On-Demand PCIe auto-release idle timeout in seconds when reported by `GetStatus`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_release_idle_secs: Option<u64>,
    /// Technical diagnostic detail when offline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Bilingual 3-part guidance when `running == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guidance: Option<OfflineGuidance>,
}

/// Executes `justdrop service-status`.
pub fn run(args: &ServiceStatusArgs) -> Result<String> {
    let locale: Locale = args.lang.into();
    let output = query_service_status(locale);

    if args.json {
        return Ok(serde_json::to_string_pretty(&output)?);
    }

    Ok(render_human_output(&output, locale))
}

fn query_service_status(locale: Locale) -> ServiceStatusOutput {
    #[cfg(windows)]
    {
        use justdrop_service::{RpcMethod, WindowsNamedPipeClient};

        match WindowsNamedPipeClient::connect(CONTROL_PIPE_PATH) {
            Ok(mut client) => match client.call_sync(RpcMethod::GetStatus, serde_json::Value::Null)
            {
                Ok(resp) if resp.ok => {
                    if let Some(val) = resp.result {
                        let device_name = val
                            .get("device_name")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string);
                        let auto_release_enabled = val
                            .get("auto_release_enabled")
                            .and_then(serde_json::Value::as_bool);
                        let auto_release_idle_secs = val
                            .get("auto_release_idle_secs")
                            .and_then(serde_json::Value::as_u64);
                        if let Ok(status) = serde_json::from_value::<ServiceStatus>(val) {
                            return ServiceStatusOutput {
                                running: true,
                                pipe_path: CONTROL_PIPE_PATH.to_string(),
                                status: Some(status),
                                device_name,
                                auto_release_enabled,
                                auto_release_idle_secs,
                                detail: None,
                                guidance: None,
                            };
                        }
                    }
                    offline_output(
                        locale,
                        "Service returned an unexpected GetStatus payload".to_string(),
                    )
                }
                Ok(resp) => {
                    let msg = resp
                        .error
                        .map(|e| e.message)
                        .unwrap_or_else(|| "unknown RPC error".to_string());
                    offline_output(locale, msg)
                }
                Err(err) => offline_output(locale, err.to_string()),
            },
            Err(err) => offline_output(locale, err.to_string()),
        }
    }

    #[cfg(not(windows))]
    {
        offline_output(
            locale,
            format!(
                "Windows Named Pipe '{}' is unavailable on host OS '{}'",
                CONTROL_PIPE_PATH,
                std::env::consts::OS
            ),
        )
    }
}

fn offline_output(locale: Locale, detail: String) -> ServiceStatusOutput {
    let guidance = match locale {
        Locale::ZhCn => OfflineGuidance {
            what_happened: format!("未能连接到 JustDrop 后台服务（{CONTROL_PIPE_PATH}）。"),
            why: "justdrop-service 当前未运行，或当前平台不支持 Windows Named Pipe 控制通道。"
                .to_string(),
            how_to_fix: "在 Windows 上启动 `JustDropService` 系统服务；如需前台调试完整无线电，请以管理员身份运行 `justdrop-service --console --enable-radio`（仅控制面测试可加 `--data-dir <可写目录>`）；无硬件验证请运行 `justdrop loopback-test`。"
                .to_string(),
        },
        Locale::EnUs => OfflineGuidance {
            what_happened: format!(
                "Unable to connect to JustDrop background service ({CONTROL_PIPE_PATH})."
            ),
            why: "justdrop-service is not currently running, or this host OS does not expose Windows Named Pipes."
                .to_string(),
            how_to_fix: "Start the Windows `JustDropService` service; for foreground radio debugging run `justdrop-service --console --enable-radio` as Administrator (or `--console --data-dir <dir>` for unprivileged control-plane testing); for hardware-free verification run `justdrop loopback-test`."
                .to_string(),
        },
    };

    ServiceStatusOutput {
        running: false,
        pipe_path: CONTROL_PIPE_PATH.to_string(),
        status: None,
        device_name: None,
        auto_release_enabled: None,
        auto_release_idle_secs: None,
        detail: Some(detail),
        guidance: Some(guidance),
    }
}

fn render_human_output(output: &ServiceStatusOutput, locale: Locale) -> String {
    let mut out = String::new();
    match (&output.status, locale) {
        (Some(status), Locale::ZhCn) => {
            let _ = writeln!(out, "=== JustDrop 服务状态 (在线) ===");
            let _ = writeln!(out, "  控制管道:       {}", output.pipe_path);
            if let Some(name) = &output.device_name {
                let _ = writeln!(out, "  设备名称:       {}", sanitize_terminal_text(name));
            }
            let _ = writeln!(out, "  无线电状态:     {}", status.state);
            let _ = writeln!(out, "  接收可见性:     {:?}", status.visibility);
            if let Some(rem) = status.everyone_remaining_secs {
                let _ = writeln!(out, "  所有人剩余时间: {rem}s");
            }
            if let Some(enabled) = output.auto_release_enabled {
                let idle = output.auto_release_idle_secs.unwrap_or(300);
                let lbl = if enabled { "已启用" } else { "已关闭" };
                let _ = writeln!(out, "  按需自动释放:   {lbl} (空闲 {idle}s)");
            }
            if let Some(addr) = &status.airdrop_local_addr {
                let _ = writeln!(out, "  监听地址:       {addr}");
            }
            let _ = writeln!(out, "  附近设备数:     {}", status.peer_count);
            let _ = writeln!(out, "  待确认传输:     {}", status.pending_transfer_count);
            let _ = writeln!(
                out,
                "  崩溃恢复标记:   {}",
                if status.crash_marker_present {
                    "存在"
                } else {
                    "无"
                }
            );
        }
        (Some(status), Locale::EnUs) => {
            let _ = writeln!(out, "=== JustDrop Service Status (ONLINE) ===");
            let _ = writeln!(out, "  Control Pipe:       {}", output.pipe_path);
            if let Some(name) = &output.device_name {
                let _ = writeln!(
                    out,
                    "  Device Name:        {}",
                    sanitize_terminal_text(name)
                );
            }
            let _ = writeln!(out, "  Radio State:        {}", status.state);
            let _ = writeln!(out, "  Visibility:         {:?}", status.visibility);
            if let Some(rem) = status.everyone_remaining_secs {
                let _ = writeln!(out, "  Everyone Remaining: {rem}s");
            }
            if let Some(enabled) = output.auto_release_enabled {
                let idle = output.auto_release_idle_secs.unwrap_or(300);
                let lbl = if enabled { "Enabled" } else { "Disabled" };
                let _ = writeln!(out, "  Auto-Release PCIe:  {lbl} (idle {idle}s)");
            }
            if let Some(addr) = &status.airdrop_local_addr {
                let _ = writeln!(out, "  AirDrop Listener:   {addr}");
            }
            let _ = writeln!(out, "  Nearby Peers:       {}", status.peer_count);
            let _ = writeln!(
                out,
                "  Pending Transfers:  {}",
                status.pending_transfer_count
            );
            let _ = writeln!(
                out,
                "  Crash Marker:       {}",
                if status.crash_marker_present {
                    "Present"
                } else {
                    "Clear"
                }
            );
        }
        (None, Locale::ZhCn) => {
            let _ = writeln!(out, "=== JustDrop 服务状态 (未运行) ===");
            let _ = writeln!(out, "  控制管道: {}", output.pipe_path);
            if let Some(g) = &output.guidance {
                let _ = writeln!(
                    out,
                    "{}",
                    format_three_part(locale, &g.what_happened, &g.why, &g.how_to_fix)
                );
            }
            if let Some(detail) = &output.detail {
                let _ = writeln!(out, "  诊断详情: {detail}");
            }
        }
        (None, Locale::EnUs) => {
            let _ = writeln!(out, "=== JustDrop Service Status (OFFLINE) ===");
            let _ = writeln!(out, "  Control Pipe: {}", output.pipe_path);
            if let Some(g) = &output.guidance {
                let _ = writeln!(
                    out,
                    "{}",
                    format_three_part(locale, &g.what_happened, &g.why, &g.how_to_fix)
                );
            }
            if let Some(detail) = &output.detail {
                let _ = writeln!(out, "  Detail: {detail}");
            }
        }
    }
    out
}
