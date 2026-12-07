//! # `justdrop-cli` — JustDrop M1 Headless CLI
//!
//! MIT-licensed headless command-line tool covering the complete M1 acceptance workflow:
//! - [`commands::diag`]: `justdrop diag` — bilingual hardware/BLE compatibility diagnostics
//!   and privacy-redacted bundle export.
//! - [`commands::radio_probe`]: `justdrop radio-probe` — Tier 1 USB (`RTL8812BU` / `RTL8912AU` /
//!   pre-modeswitch `0BDA:1A2B`), Tier 2 PCIe (`RTL8852CE` / `RTL8852BE` / `RTL8922AE`), and
//!   experimental Tier 3 PCIe (`RTL8821AE`) Wi-Fi adapter enumeration and chip capabilities.
//! - [`commands::receive`]: `justdrop receive` — headless `AirDropEngine` receiver with
//!   max 10-minute `Everyone` auto-fallback, path sanitization, atomic staging, and MotW `ZoneId=3`.
//! - [`commands::send`]: `justdrop send` — outbound AirDrop `/Discover` -> `/Ask` -> `/Upload`
//!   supporting multi-file payloads and Live Photo `.HEIC` + `.MOV` pairs.
//! - [`commands::loopback`]: `justdrop loopback-test` — hardware-free M1 self-verification
//!   exercising both `owly-awdl` over `MockAirMedium` and `owly-airdrop` over `[::1]`.
//! - [`commands::bench`]: `justdrop bench` — loopback and live Named Pipe AirDrop throughput
//!   benchmark with `justdrop-service` / `justdrop-radio-pcie` telemetry log summarization.
//! - [`commands::control`]: Control Plane v1 RPC subcommands (`set-device-name`, `send-url`,
//!   `auto-release`, `contacts`).
//! - [`commands::restore_wifi`]: `justdrop restore-wifi` — one-shot Wi-Fi & `awdl0` cleanup via
//!   `justdrop_service::WifiRestorer`.
//! - [`commands::service_status`]: `justdrop service-status` — queries
//!   `\\.\pipe\JustDrop.Control.v1` or prints bilingual 3-part guidance when not running.

#![deny(missing_docs)]

pub mod commands;
pub mod error;

use clap::{Parser, Subcommand, ValueEnum};
use justdrop_diag::Locale;
use std::path::PathBuf;

pub use error::{CliError, Result};

/// Supported CLI display languages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum LangArg {
    /// Simplified Chinese (`zh-CN`).
    #[default]
    #[value(name = "zh-CN", alias = "zh", alias = "zh-cn")]
    ZhCn,
    /// English (`en-US`).
    #[value(name = "en-US", alias = "en", alias = "en-us")]
    EnUs,
}

impl From<LangArg> for Locale {
    fn from(value: LangArg) -> Self {
        match value {
            LangArg::ZhCn => Locale::ZhCn,
            LangArg::EnUs => Locale::EnUs,
        }
    }
}

/// AirDrop receive visibility mode for `justdrop receive`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum VisibilityArg {
    /// Receiving disabled; all incoming offers are declined.
    #[value(name = "off")]
    Off,
    /// Contacts Only (requires Apple ID verification in M3; declines unauthenticated offers).
    #[value(name = "contacts")]
    Contacts,
    /// Everyone nearby (strictly capped at 600s / 10 minutes with automatic fallback).
    #[default]
    #[value(name = "everyone")]
    Everyone,
}

/// Top-level `justdrop` M1 headless CLI.
#[derive(Debug, Parser)]
#[command(
    name = "justdrop",
    version,
    about = "JustDrop M1 headless CLI — Apple-native AirDrop diagnostics, radio probe, transfer, loopback self-test, and Wi-Fi recovery"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// All supported `justdrop` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run hardware, OS, and BLE compatibility diagnostics (unprivileged, read-only).
    Diag(commands::diag::DiagArgs),

    /// Enumerate Tier 1 USB (`RTL8812BU` / `RTL8912AU`), Tier 2 PCIe (`RTL8852CE` / `RTL8852BE` / `RTL8922AE`), and experimental Tier 3 PCIe (`RTL8821AE`) Wi-Fi adapters and chip capabilities.
    RadioProbe(commands::radio_probe::RadioProbeArgs),

    /// Start the headless AirDrop HTTPS receiver with path sanitization, atomic staging, and MotW ZoneId=3.
    Receive(commands::receive::ReceiveArgs),

    /// Send one or more files (including Live Photo `.HEIC` + `.MOV` pairs) to an AirDrop receiver.
    Send(commands::send::SendArgs),

    /// Run hardware-free M1 self-verification (AWDL over MockAirMedium + AirDrop over `[::1]`).
    LoopbackTest(commands::loopback::LoopbackArgs),

    /// Run multi-size AirDrop throughput benchmarks (`--mode loopback` or `--mode live`) and summarize radio/service telemetry logs.
    Bench(commands::bench::BenchArgs),

    /// Set the custom AirDrop device name via `justdrop-service` (`SetDeviceName` RPC).
    SetDeviceName(commands::control::SetDeviceNameArgs),

    /// Send one or more `http://` / `https://` URLs to a peer via `justdrop-service` (`SendUrls` RPC).
    SendUrl(commands::control::SendUrlArgs),

    /// Query or configure On-Demand PCIe automatic OEM Wi-Fi release (`SetAutoReleasePolicy` RPC).
    AutoRelease(commands::control::AutoReleaseArgs),

    /// Manage Apple ID Contacts Only trusted contacts via `justdrop-service` (`ListContacts` / `AddContact` / `RemoveContact`).
    Contacts(commands::control::ContactsArgs),

    /// List nearby AirDrop peers discovered by `justdrop-service` (`ListPeers` RPC).
    Peers(commands::control::PeersArgs),

    /// Enable AirDrop radio in `justdrop-service` (`EnableAirDrop` RPC).
    Enable(commands::control::EnableArgs),

    /// Disable AirDrop radio and restore OEM Wi-Fi in `justdrop-service` (`DisableAirDrop` RPC).
    Disable(commands::control::DisableArgs),

    /// Restore Wi-Fi by stopping child radio processes, removing `awdl0` firewall rules, and clearing crash markers.
    RestoreWifi(commands::restore_wifi::RestoreWifiArgs),

    /// Query `justdrop-service` over `\\.\pipe\JustDrop.Control.v1` (or report cleanly if offline).
    ServiceStatus(commands::service_status::ServiceStatusArgs),

    /// Inspect Apple ID / Contacts Only identity session status (non-secret summary only).
    IdentityStatus(commands::identity_status::IdentityStatusArgs),

    /// Check for JustDrop updates on `stable` or `preview` channel with strict SHA-256 validation.
    CheckUpdate(commands::check_update::CheckUpdateArgs),
}

/// Executes a parsed [`Cli`] command and returns rendered stdout text on success.
///
/// Interactive/streaming commands (`receive`, `send`) write progress directly to stdout as
/// events arrive and return an empty or final summary string.
pub async fn run_cli(cli: Cli) -> Result<String> {
    match cli.command {
        Command::Diag(args) => commands::diag::run(&args),
        Command::RadioProbe(args) => commands::radio_probe::run(&args),
        Command::Receive(args) => commands::receive::run(&args).await,
        Command::Send(args) => commands::send::run(&args).await,
        Command::LoopbackTest(args) => commands::loopback::run(&args).await,
        Command::Bench(args) => commands::bench::run(&args).await,
        Command::SetDeviceName(args) => commands::control::run_set_device_name(&args).await,
        Command::SendUrl(args) => commands::control::run_send_url(&args).await,
        Command::AutoRelease(args) => commands::control::run_auto_release(&args).await,
        Command::Contacts(args) => commands::control::run_contacts(&args).await,
        Command::Peers(args) => commands::control::run_peers(&args).await,
        Command::Enable(args) => commands::control::run_enable(&args).await,
        Command::Disable(args) => commands::control::run_disable(&args).await,
        Command::RestoreWifi(args) => commands::restore_wifi::run(&args),
        Command::ServiceStatus(args) => commands::service_status::run(&args),
        Command::IdentityStatus(args) => commands::identity_status::run(&args),
        Command::CheckUpdate(args) => commands::check_update::run(&args),
    }
}

/// Returns the default OS data directory shared with `justdrop-service` for crash markers.
pub fn default_service_data_dir() -> PathBuf {
    justdrop_service::default_service_data_dir()
}
