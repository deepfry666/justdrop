//! `justdrop check-update` — M4 release channel check and strict SHA-256 verification.

use crate::LangArg;
use crate::error::Result;
use clap::{Args, ValueEnum};
use justdrop_diag::Locale;
use justdrop_service::{
    AutoUpdater, CURRENT_APP_VERSION, UpdateChannel, UpdateCheckResult, UpdateManifest,
    VerifiedUpdateArtifact,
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

    /// Optional local downloaded installer artifact path to verify against manifest SHA-256.
    #[arg(long, value_name = "PATH")]
    pub verify_artifact: Option<PathBuf>,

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
    let channel: UpdateChannel = args.channel.into();
    let locale: Locale = args.lang.into();
    let updater = AutoUpdater::for_current_build(channel)?;

    let (check, verified_artifact) = if let Some(ref manifest_path) = args.manifest_file {
        let manifest = UpdateManifest::load_from_path(manifest_path)?;
        let check = updater.check_manifest(&manifest)?;
        let verified = if let Some(ref artifact_path) = args.verify_artifact {
            Some(updater.verify_ready_to_install(&manifest, artifact_path, 0)?)
        } else {
            None
        };
        (check, verified)
    } else {
        (
            UpdateCheckResult {
                current_version: CURRENT_APP_VERSION.to_string(),
                channel,
                update_available: false,
                latest_version: CURRENT_APP_VERSION.to_string(),
                manifest: None,
                reason: "offline mode: pass --manifest-file <path> to evaluate a local update-manifest.json"
                    .to_string(),
            },
            None,
        )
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
