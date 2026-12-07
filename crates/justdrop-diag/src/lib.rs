//! Hardware compatibility checker and privacy-redacted diagnostics engine for JustDrop.
//!
//! This crate operates without requiring administrator privileges and never modifies drivers or
//! system configuration. It provides:
//! - Windows PCI/USB Hardware ID parsing and a Tier 1–4 wireless adapter compatibility catalog
//!   ([`database`]).
//! - Platform-agnostic [`probe::SystemProbe`] trait with a real read-only Windows implementation
//!   (`#[cfg(windows)]`) and portable [`probe::MockProbe`] for hardware-free CI testing.
//! - Evaluation engine and bilingual (`zh-CN` / `en-US`) 3-part user guidance ([`report`], [`i18n`]).
//! - Per-session consistent privacy redaction and JSON/Markdown diagnostic bundle export ([`redact`]).

pub mod database;
pub mod error;
pub mod i18n;
pub mod probe;
pub mod redact;
pub mod report;

#[cfg(windows)]
pub mod windows_probe;

pub use database::{
    classify_adapter, is_known_usb_wifi_or_modeswitch, lookup_exact, recommended_tier1_usb_specs,
    AdapterClassification, BusType, CatalogEntry, HardwareId, MatchKind, MilestoneStage, RadioMode,
    RecommendedUsbSpec, SupportTier, UnsupportedReason, ValidationStatus, ADAPTER_CATALOG,
};
pub use error::DiagError;
pub use i18n::Locale;
pub use probe::{
    classify_virtual_adapter_conflict, classify_virtual_adapter_conflict_with_context,
    dedup_raw_adapters, is_benign_vpn_virtual_adapter, is_justdrop_own_awdl_adapter,
    is_virtual_wireless_miniport, BleCapabilities, ConflictKind, HostMetadata, MockProbe,
    NativeProbe, OsInfo, RawAdapter, RawSystemSnapshot, SecurityEnvironment, SystemProbe,
    TelemetrySnapshot, VirtualAdapterConflict, MIN_SUPPORTED_WINDOWS_BUILD,
    RECOMMENDED_WINDOWS_11_BUILD,
};
pub use redact::{
    redact_report, BundlePaths, RedactedAdapter, RedactedDiagnosticReport, RedactionSession,
    RedactionSummary, MAX_RECENT_ERROR_LINES,
};
pub use report::{
    DiagnosticReport, EvalOptions, EvaluatedAdapter, GuidanceCode, GuidanceItem, LocalizedAction,
    NextAction, OverallVerdict, Severity,
};

/// Run a complete diagnostic check using the provided [`SystemProbe`] and default [`EvalOptions`].
pub fn run_diagnostics<P: SystemProbe>(probe: &P) -> Result<DiagnosticReport, DiagError> {
    let snapshot = probe.probe()?;
    Ok(DiagnosticReport::evaluate(&snapshot))
}

/// Run a complete diagnostic check using the provided [`SystemProbe`] and custom [`EvalOptions`].
pub fn run_diagnostics_with_options<P: SystemProbe>(
    probe: &P,
    options: EvalOptions,
) -> Result<DiagnosticReport, DiagError> {
    let snapshot = probe.probe()?;
    Ok(DiagnosticReport::evaluate_with_options(&snapshot, options))
}
