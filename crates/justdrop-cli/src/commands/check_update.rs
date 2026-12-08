//! `justdrop check-update` — M4 release channel check and strict SHA-256 verification.

use crate::LangArg;
use crate::error::{CliError, Result};
use clap::{Args, ValueEnum};
use justdrop_diag::Locale;
use justdrop_service::{
    AutoUpdater, CONTROL_PIPE_PATH, CURRENT_APP_VERSION, UpdateChannel, UpdateCheckResult,
    UpdateManifest, VerifiedUpdateArtifact, verify_artifact_sha256,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::PathBuf;

/// Release channel argument for `justdrop check-update`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum ChannelArg {
    /// Production stable releases only.
    #[default]
    #[value(name = "stable")]
    Stable,
    /// Preview / alpha / beta releases as well as stable releases.
    #[value(name = "preview")]
    Preview,
}

impl From<ChannelArg> for UpdateChannel {
    fn from(value: ChannelArg) -> Self {
        match value {
            ChannelArg::Stable => Self::Stable,
            ChannelArg::Preview => Self::Preview,
        }
    }
}

/// Arguments for `justdrop check-update`.
#[derive(Debug, Clone, Args)]
pub struct CheckUpdateArgs {
    /// Subscribed update channel (`stable` or `preview`).
    #[arg(long, value_enum, default_value_t = ChannelArg::Stable)]
    pub channel: ChannelArg,

    /// Path to a local `update-manifest.json` file to evaluate offline.
    #[arg(long, value_name = "PATH")]
    pub manifest_file: Option<PathBuf>,

    /// Optional local downloaded installer artifact path to verify against manifest SHA-256
    /// (or against `--expected-sha256` when verifying standalone without a manifest).
    #[arg(long, value_name = "PATH")]
    pub verify_artifact: Option<PathBuf>,

    /// Expected 64-character SHA-256 hex digest for standalone `--verify-artifact` verification.
    #[arg(long, value_name = "SHA256_HEX")]
    pub expected_sha256: Option<String>,

    /// Control plane Named Pipe path (Windows) queried for live active transfer count.
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pub pipe: String,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,

    /// Output language (`zh-CN` or `en-US`).
    #[arg(long, value_enum, default_value_t = LangArg::ZhCn)]
    pub lang: LangArg,
}

/// Structured JSON output emitted by `justdrop check-update --json`.
#[derive(Debug, Clone, Serialize)]
pub struct CheckUpdateJsonOutput {
    /// Update eligibility evaluation result.
    #[serde(flatten)]
    pub check: UpdateCheckResult,
    /// Optional verified artifact metadata when `--verify-artifact` was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_artifact: Option<VerifiedUpdateArtifact>,
}

/// Executes `justdrop check-update`.
pub fn run(args: &CheckUpdateArgs) -> Result<String> {
    let active_transfers = query_live_active_transfers(&args.pipe);
    run_with_active_transfers(args, active_transfers)
}

/// Executes `justdrop check-update` with an explicit `active_transfers` count (for deterministic tests).
pub fn run_with_active_transfers(
    args: &CheckUpdateArgs,
    active_transfers: usize,
) -> Result<String> {
    let channel: UpdateChannel = args.channel.into();
    let locale: Locale = args.lang.into();
    let updater = AutoUpdater::for_current_build(channel)?;

    let (check, verified_artifact) = match (&args.manifest_file, &args.verify_artifact) {
        (Some(manifest_path), artifact_opt) => {
            let manifest = UpdateManifest::load_from_path(manifest_path)?;
            let check = updater.check_manifest(&manifest)?;
            let verified = if let Some(artifact_path) = artifact_opt {
                Some(updater.verify_ready_to_install(&manifest, artifact_path, active_transfers)?)
            } else {
                None
            };
            (check, verified)
        }
        (None, Some(artifact_path)) => {
            let Some(expected_sha256) = args
                .expected_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                let msg = match locale {
                    Locale::ZhCn => {
                        "--verify-artifact 需要同时提供 --manifest-file <路径> 或 --expected-sha256 <64位SHA-256>，拒绝跳过哈希校验。"
                    }
                    Locale::EnUs => {
                        "--verify-artifact requires --manifest-file <path> or --expected-sha256 <64-hex-sha256>; refusing to skip SHA-256 verification."
                    }
                };
                return Err(CliError::InvalidArgument(msg.to_string()));
            };
            if active_transfers > 0 {
                return Err(
                    justdrop_service::UpdateError::TransferInProgress { active_transfers }.into(),
                );
            }
            let (verified_sha256, verified_size_bytes) =
                verify_artifact_sha256(artifact_path, expected_sha256, None)?;
            let check = UpdateCheckResult {
                current_version: CURRENT_APP_VERSION.to_string(),
                channel,
                update_available: false,
                latest_version: CURRENT_APP_VERSION.to_string(),
                manifest: None,
                reason: match locale {
                    Locale::ZhCn => "已完成独立安装包 SHA-256 完整性校验。".to_string(),
                    Locale::EnUs => {
                        "Standalone installer artifact SHA-256 verification passed.".to_string()
                    }
                },
            };
            let verified = VerifiedUpdateArtifact {
                version: CURRENT_APP_VERSION.to_string(),
                channel,
                artifact_path: artifact_path.clone(),
                verified_sha256,
                verified_size_bytes,
            };
            (check, Some(verified))
        }
        (None, None) => {
            let msg = match locale {
                Locale::ZhCn => {
                    "离线模式未配置在线更新拉取；无法检测是否有新版本。请传入 --manifest-file <update-manifest.json> 进行离线检查，或在桌面端应用内检查在线更新。"
                }
                Locale::EnUs => {
                    "Online update manifest fetch is not available in CLI offline mode; pass --manifest-file <update-manifest.json> to evaluate a local manifest or check updates from the JustDrop desktop app."
                }
            };
            return Err(CliError::InvalidArgument(msg.to_string()));
        }
    };

    let output = CheckUpdateJsonOutput {
        check,
        verified_artifact,
    };

    if args.json {
        return Ok(serde_json::to_string_pretty(&output)?);
    }

    Ok(render_human(&output, locale))
}

fn query_live_active_transfers(pipe_path: &str) -> usize {
    #[cfg(windows)]
    {
        use justdrop_service::{RpcMethod, ServiceStatus, WindowsNamedPipeClient};

        if let Ok(mut client) = WindowsNamedPipeClient::connect(pipe_path)
            && let Ok(resp) = client.call_sync(RpcMethod::GetStatus, serde_json::Value::Null)
            && resp.ok
            && let Some(val) = resp.result
            && let Ok(status) = serde_json::from_value::<ServiceStatus>(val)
        {
            return status
                .active_transfer_count
                .max(status.pending_transfer_count);
        }
        0
    }
    #[cfg(not(windows))]
    {
        let _ = pipe_path;
        0
    }
}

fn render_human(data: &CheckUpdateJsonOutput, locale: Locale) -> String {
    let mut out = String::new();
    match locale {
        Locale::ZhCn => {
            let _ = writeln!(out, "=== JustDrop 自动更新检查 ===");
            let _ = writeln!(out, "  当前版本:   {}", data.check.current_version);
            let _ = writeln!(out, "  更新通道:   {}", data.check.channel);
            let _ = writeln!(
                out,
                "  发现新版本: {}",
                if data.check.update_available {
                    "是"
                } else {
                    "否"
                }
            );
            let _ = writeln!(out, "  最新版本:   {}", data.check.latest_version);
            let _ = writeln!(out, "  详情:       {}", data.check.reason);
            if let Some(m) = &data.check.manifest {
                let _ = writeln!(out, "  下载地址:   {}", m.download_url);
                let _ = writeln!(out, "  SHA-256:    {}", m.sha256);
                let _ = writeln!(out, "  文件大小:   {} bytes", m.size_bytes);
                if !m.release_notes_zh.is_empty() {
                    let _ = writeln!(out, "  更新日志:   {}", m.release_notes_zh);
                }
            }
            if let Some(v) = &data.verified_artifact {
                let _ = writeln!(
                    out,
                    "  安装包校验: 通过 (SHA-256={}, size={})",
                    v.verified_sha256, v.verified_size_bytes
                );
            }
        }
        Locale::EnUs => {
            let _ = writeln!(out, "=== JustDrop Update Check ===");
            let _ = writeln!(out, "  Current Version:  {}", data.check.current_version);
            let _ = writeln!(out, "  Channel:          {}", data.check.channel);
            let _ = writeln!(
                out,
                "  Update Available: {}",
                if data.check.update_available {
                    "Yes"
                } else {
                    "No"
                }
            );
            let _ = writeln!(out, "  Latest Version:   {}", data.check.latest_version);
            let _ = writeln!(out, "  Detail:           {}", data.check.reason);
            if let Some(m) = &data.check.manifest {
                let _ = writeln!(out, "  Download URL:     {}", m.download_url);
                let _ = writeln!(out, "  SHA-256:          {}", m.sha256);
                let _ = writeln!(out, "  Size:             {} bytes", m.size_bytes);
                if !m.release_notes_en.is_empty() {
                    let _ = writeln!(out, "  Release Notes:    {}", m.release_notes_en);
                }
            }
            if let Some(v) = &data.verified_artifact {
                let _ = writeln!(
                    out,
                    "  Artifact Verify:  PASS (SHA-256={}, size={})",
                    v.verified_sha256, v.verified_size_bytes
                );
            }
        }
    }
    out
}
