//! Explicit Radio Lifecycle State Machine (`docs/ARCHITECTURE.md` §4), mandatory hardware
//! preflight gate (`justdrop-diag`), and service-enforced 10-minute "Everyone" visibility
//! auto-fallback (`docs/ARCHITECTURE.md` §5).

use crate::error::{Result, ServiceError};
use justdrop_core::VisibilityMode;
use justdrop_diag::{DiagnosticReport, OverallVerdict, SupportTier, ValidationStatus};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default service-enforced "Everyone" visibility timeout (10 minutes = 600 seconds),
/// matching iOS 16.2+ anti-spam behavior (`docs/ARCHITECTURE.md` §5).
pub const DEFAULT_EVERYONE_TIMEOUT: Duration = Duration::from_secs(600);

/// Explicit radio lifecycle states from `docs/ARCHITECTURE.md` §4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RadioLifecycleState {
    /// Service is idle; no radio adapter is taken over.
    Idle,
    /// Running hardware/BLE preflight diagnostics before takeover.
    Probing,
    /// Dedicated Tier 1 USB Wi-Fi backend (`justdrop-radio-usb`) is active.
    #[serde(rename = "Running_USB")]
    RunningUsb,
    /// Built-in PCIe Wi-Fi backend is active (must always exit via `Restoring`).
    #[serde(rename = "Running_PCIe")]
    RunningPcie,
    /// Terminating radio backend, removing `awdl0` firewall rules, and restoring Windows Wi-Fi.
    Restoring,
    /// Preflight gate rejected takeover due to unsupported OS or incompatible wireless hardware.
    Unsupported,
}

impl RadioLifecycleState {
    /// Returns `true` when either USB or PCIe radio backend is actively running.
    pub const fn is_running(self) -> bool {
        matches!(self, Self::RunningUsb | Self::RunningPcie)
    }

    /// Returns whether a transition `self -> next` is permitted by `docs/ARCHITECTURE.md` §4.
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Idle, Self::Probing)
                | (Self::Idle, Self::Restoring)
                | (Self::Probing, Self::RunningUsb)
                | (Self::Probing, Self::RunningPcie)
                | (Self::Probing, Self::Unsupported)
                | (Self::Probing, Self::Idle)
                | (Self::RunningUsb, Self::Idle)
                | (Self::RunningUsb, Self::Restoring)
                | (Self::RunningPcie, Self::Restoring)
                | (Self::Restoring, Self::Idle)
                | (Self::Unsupported, Self::Idle)
        )
    }
}

impl fmt::Display for RadioLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Idle => "Idle",
            Self::Probing => "Probing",
            Self::RunningUsb => "Running_USB",
            Self::RunningPcie => "Running_PCIe",
            Self::Restoring => "Restoring",
            Self::Unsupported => "Unsupported",
        };
        f.write_str(label)
    }
}

/// Active radio adapter metadata recorded when the state machine enters a running state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRadioInfo {
    /// Friendly adapter name reported by `justdrop-diag`.
    pub adapter_name: String,
    /// Chipset classification (e.g. `RTL8812BU`).
    pub chipset: String,
    /// Parsed hardware ID string (e.g. `USB\VID_2357&PID_012D`).
    pub hardware_id: String,
    /// `true` when BLE peripheral advertising is unavailable (receive-only mode).
    pub receive_only: bool,
}

/// Recorded state transition emitted by [`RadioStateMachine::transition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransition {
    /// State prior to transition.
    pub from: RadioLifecycleState,
    /// State after transition.
    pub to: RadioLifecycleState,
    /// Reason recorded for auditing and event broadcast.
    pub reason: String,
}

/// Explicit, guarded radio lifecycle state machine.
#[derive(Debug, Clone)]
pub struct RadioStateMachine {
    state: RadioLifecycleState,
    active_radio: Option<ActiveRadioInfo>,
    unsupported_reason: Option<String>,
    last_transition_reason: String,
    transition_count: u64,
}

impl Default for RadioStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl RadioStateMachine {
    /// Creates a new state machine initialized in [`RadioLifecycleState::Idle`].
    pub fn new() -> Self {
        Self {
            state: RadioLifecycleState::Idle,
            active_radio: None,
            unsupported_reason: None,
            last_transition_reason: "service started".to_string(),
            transition_count: 0,
        }
    }

    /// Returns the current [`RadioLifecycleState`].
    pub const fn state(&self) -> RadioLifecycleState {
        self.state
    }

    /// Returns metadata for the active radio adapter, if running.
    pub fn active_radio(&self) -> Option<&ActiveRadioInfo> {
        self.active_radio.as_ref()
    }

    /// Returns mutable metadata for the active radio adapter, if running (used to update
    /// `receive_only` after background BLE capability refresh).
    pub fn active_radio_mut(&mut self) -> Option<&mut ActiveRadioInfo> {
        self.active_radio.as_mut()
    }

    /// Returns the diagnostic explanation if currently in [`RadioLifecycleState::Unsupported`].
    pub fn unsupported_reason(&self) -> Option<&str> {
        self.unsupported_reason.as_deref()
    }

    /// Returns the reason string of the most recent state transition.
    pub fn last_transition_reason(&self) -> &str {
        &self.last_transition_reason
    }

    /// Returns the total number of successful state transitions.
    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    /// Attempts to transition to `next`, enforcing all invariants from `docs/ARCHITECTURE.md` §4.
    pub fn transition(
        &mut self,
        next: RadioLifecycleState,
        reason: impl Into<String>,
    ) -> Result<StateTransition> {
        let reason = reason.into();
        if !self.state.can_transition_to(next) {
            let detail = match (self.state, next) {
                (RadioLifecycleState::RunningPcie, RadioLifecycleState::Idle) => {
                    "Running_PCIe must always transition through Restoring before Idle".to_string()
                }
                (RadioLifecycleState::Idle, RadioLifecycleState::RunningUsb)
                | (RadioLifecycleState::Idle, RadioLifecycleState::RunningPcie) => {
                    "cannot take over radio directly from Idle without passing Probing preflight"
                        .to_string()
                }
                (RadioLifecycleState::Unsupported, RadioLifecycleState::RunningUsb)
                | (RadioLifecycleState::Unsupported, RadioLifecycleState::RunningPcie) => {
                    "hardware is Unsupported; acknowledge back to Idle and re-probe first"
                        .to_string()
                }
                _ => format!(
                    "transition from {} to {} is not permitted by the radio state machine",
                    self.state, next
                ),
            };
            return Err(ServiceError::InvalidStateTransition {
                from: self.state.to_string(),
                to: next.to_string(),
                reason: detail,
            });
        }

        let from = self.state;
        self.state = next;
        self.last_transition_reason = reason.clone();
        self.transition_count = self.transition_count.saturating_add(1);

        match next {
            RadioLifecycleState::Idle | RadioLifecycleState::Restoring => {
                self.active_radio = None;
                self.unsupported_reason = None;
            }
            RadioLifecycleState::Unsupported => {
                self.active_radio = None;
                self.unsupported_reason = Some(reason.clone());
            }
            RadioLifecycleState::Probing => {
                self.unsupported_reason = None;
            }
            RadioLifecycleState::RunningUsb | RadioLifecycleState::RunningPcie => {
                self.unsupported_reason = None;
            }
        }

        Ok(StateTransition {
            from,
            to: next,
            reason,
        })
    }

    /// Sets active radio metadata after entering a running state.
    pub fn set_active_radio(&mut self, info: ActiveRadioInfo) {
        self.active_radio = Some(info);
    }

    /// Evaluates a [`DiagnosticReport`] while in [`RadioLifecycleState::Probing`] and applies
    /// the mandatory preflight gate:
    /// - On [`PreflightDecision::Reject`], transitions `Probing -> Unsupported` and returns
    ///   [`ServiceError::PreflightRejected`].
    /// - On [`PreflightDecision::AllowUsb`] / [`PreflightDecision::AllowPcie`], returns the
    ///   validated decision so the caller can complete takeover (write crash marker, apply
    ///   firewall rules, spawn radio) before transitioning to `RunningUsb` / `RunningPcie`.
    pub fn apply_preflight(
        &mut self,
        report: &DiagnosticReport,
        policy: PreflightPolicy,
    ) -> Result<PreflightDecision> {
        if self.state != RadioLifecycleState::Probing {
            return Err(ServiceError::InvalidStateTransition {
                from: self.state.to_string(),
                to: RadioLifecycleState::Probing.to_string(),
                reason: "preflight evaluation requires the state machine to be in Probing".into(),
            });
        }

        let decision = evaluate_preflight(report, policy);
        if let PreflightDecision::Reject { verdict, reason } = &decision {
            let _ = self.transition(RadioLifecycleState::Unsupported, reason.clone())?;
            return Err(ServiceError::PreflightRejected {
                verdict: verdict.clone(),
                reason: reason.clone(),
            });
        }
        Ok(decision)
    }
}

/// Policy knobs controlling the mandatory hardware preflight gate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightPolicy {
    /// Whether Tier 2 built-in PCIe adapters are authorized for takeover.
    /// Defaults to `false` in M1 (strict USB-only safety).
    pub allow_pcie_takeover: bool,
    /// Whether Tier 3 experimental PCIe adapters are authorized.
    pub allow_experimental_tier3: bool,
    /// When `true`, reject takeover if conflicting residual virtual adapters exist.
    pub reject_on_virtual_conflict: bool,
}

/// Output of the mandatory hardware preflight gate (`justdrop-diag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightDecision {
    /// Compatible Tier 1 USB wireless adapter ready for `RunningUsb`.
    AllowUsb(ActiveRadioInfo),
    /// Compatible built-in PCIe adapter authorized for `RunningPcie`.
    AllowPcie(ActiveRadioInfo),
    /// Hardware or OS failed preflight; takeover is strictly refused.
    Reject {
        /// Diagnostic verdict label.
        verdict: String,
        /// Clear actionable explanation.
        reason: String,
    },
}

const fn is_implemented_validation(status: ValidationStatus) -> bool {
    matches!(
        status,
        ValidationStatus::HardwareVerified | ValidationStatus::BringupReady
    )
}

/// Runs the mandatory hardware compatibility preflight gate on a [`DiagnosticReport`].
pub fn evaluate_preflight(report: &DiagnosticReport, policy: PreflightPolicy) -> PreflightDecision {
    if !report.os.is_supported() || report.verdict == OverallVerdict::UnsupportedOs {
        return PreflightDecision::Reject {
            verdict: format!("{:?}", report.verdict),
            reason: format!(
                "unsupported OS: {} {} ({})",
                report.os.product_name,
                report.os.version_summary(),
                report.os.arch
            ),
        };
    }

    if policy.reject_on_virtual_conflict && !report.conflicting_virtual_adapters.is_empty() {
        let names: Vec<&str> = report
            .conflicting_virtual_adapters
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        return PreflightDecision::Reject {
            verdict: format!("{:?}", report.verdict),
            reason: format!(
                "conflicting virtual network adapters detected ({}); run Restore Wi-Fi first",
                names.join(", ")
            ),
        };
    }

    let receive_only = report.verdict == OverallVerdict::ReceiveOnly;

    // 1. Prefer a ready, enabled, driver-implemented Tier 1 dedicated USB adapter
    //    (zero impact on built-in Wi-Fi, matching `justdrop-diag` ID-03/ID-08/ID-14).
    if let Some(usb) = report.adapters.iter().find(|a| {
        a.is_enabled
            && a.tier == SupportTier::Tier1
            && !a.needs_modeswitch
            && is_implemented_validation(a.validation)
    }) {
        return PreflightDecision::AllowUsb(ActiveRadioInfo {
            adapter_name: usb.friendly_name.clone(),
            chipset: usb.chipset.clone(),
            hardware_id: usb.hardware_id_display.clone(),
            receive_only,
        });
    }

    // 2. Check if an enabled Tier 1 USB dongle is stuck in CD-ROM modeswitch mode.
    if let Some(ms) = report
        .adapters
        .iter()
        .find(|a| a.is_enabled && a.tier == SupportTier::Tier1 && a.needs_modeswitch)
    {
        return PreflightDecision::Reject {
            verdict: "NeedsCompatibleAdapter".to_string(),
            reason: format!(
                "USB adapter {} ({}) is in virtual CD-ROM mode and requires USB mode-switch before takeover",
                ms.friendly_name, ms.hardware_id_display
            ),
        };
    }

    // 3. Enabled, driver-implemented built-in Tier 2 / Tier 3 PCIe adapters require explicit authorization.
    if let Some(pcie) = report.adapters.iter().find(|a| {
        a.is_enabled
            && is_implemented_validation(a.validation)
            && (a.tier == SupportTier::Tier2
                || (policy.allow_experimental_tier3 && a.tier == SupportTier::Tier3))
    }) {
        if policy.allow_pcie_takeover {
            return PreflightDecision::AllowPcie(ActiveRadioInfo {
                adapter_name: pcie.friendly_name.clone(),
                chipset: pcie.chipset.clone(),
                hardware_id: pcie.hardware_id_display.clone(),
                receive_only,
            });
        }
        return PreflightDecision::Reject {
            verdict: "NeedsCompatibleAdapter".to_string(),
            reason: format!(
                "only built-in {:?} adapter {} ({}) found, but PCIe takeover is not authorized (plug in a Tier 1 USB adapter or authorize PCIe mode)",
                pcie.tier, pcie.chipset, pcie.hardware_id_display
            ),
        };
    }

    // 4. Reject unimplemented (`Cataloged`), disabled, Tier 3 (without opt-in), Tier 4, or missing adapters.
    let detail = if let Some(tier3) = report.adapters.iter().find(|a| {
        a.is_enabled && a.tier == SupportTier::Tier3 && is_implemented_validation(a.validation)
    }) {
        format!(
            "adapter '{}' ({}, {}) is {:?} (unsupported for AWDL takeover)",
            tier3.friendly_name, tier3.chipset, tier3.hardware_id_display, tier3.tier
        )
    } else if let Some(cataloged) = report.adapters.iter().find(|a| {
        a.is_enabled && a.tier != SupportTier::Tier4 && !is_implemented_validation(a.validation)
    }) {
        format!(
            "adapter '{}' ({}, {}) is {:?} (cataloged; userspace radio driver bring-up is not yet complete)",
            cataloged.friendly_name,
            cataloged.chipset,
            cataloged.hardware_id_display,
            cataloged.tier
        )
    } else if let Some(disabled) = report.adapters.iter().find(|a| {
        !a.is_enabled && a.tier != SupportTier::Tier4 && is_implemented_validation(a.validation)
    }) {
        format!(
            "adapter '{}' ({}, {}) is currently disabled in Windows Device Manager",
            disabled.friendly_name, disabled.chipset, disabled.hardware_id_display
        )
    } else if let Some(first) = report.adapters.first() {
        format!(
            "adapter '{}' ({}, {}) is {:?} (unsupported for AWDL takeover)",
            first.friendly_name, first.chipset, first.hardware_id_display, first.tier
        )
    } else {
        "no compatible wireless adapter detected".to_string()
    };

    PreflightDecision::Reject {
        verdict: format!("{:?}", report.verdict),
        reason: detail,
    }
}

/// Service-level visibility mode exposed over the Control Plane RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceVisibilityMode {
    /// Receiving disabled; all incoming AirDrop offers are rejected.
    Off,
    /// Only authenticated contacts may send (M3 Apple ID verification).
    ContactsOnly,
    /// Discoverable by everyone nearby, strictly bounded by the 10-minute auto-fallback timer.
    Everyone,
}

/// Target mode applied automatically when the 10-minute `Everyone` timer expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackVisibility {
    /// Fall back to `Off` (safest default before M3 Contacts Only).
    Off,
    /// Fall back to `ContactsOnly` (iOS 16.2+ behavior once Apple ID is configured).
    ContactsOnly,
}

impl FallbackVisibility {
    /// Converts to the corresponding [`ServiceVisibilityMode`].
    pub const fn as_visibility(self) -> ServiceVisibilityMode {
        match self {
            Self::Off => ServiceVisibilityMode::Off,
            Self::ContactsOnly => ServiceVisibilityMode::ContactsOnly,
        }
    }
}

/// Configuration for the service-enforced visibility controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisibilityConfig {
    /// Maximum duration `Everyone` mode may remain active (defaults to 600s / 10 minutes).
    pub everyone_timeout: Duration,
    /// Target mode applied upon automatic expiry (defaults to [`FallbackVisibility::Off`]).
    pub fallback_mode: FallbackVisibility,
}

impl Default for VisibilityConfig {
    fn default() -> Self {
        Self {
            everyone_timeout: DEFAULT_EVERYONE_TIMEOUT,
            fallback_mode: FallbackVisibility::Off,
        }
    }
}

/// Transition produced whenever visibility changes manually or expires automatically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityTransition {
    /// New active visibility mode.
    pub mode: ServiceVisibilityMode,
    /// Optional wall-clock expiration timestamp (UNIX milliseconds) if `mode == Everyone`.
    pub expires_at_unix_ms: Option<u64>,
    /// Reason for transition (`"user_request"` or `"everyone_timeout_expired"`).
    pub reason: String,
}

/// Service-enforced AirDrop visibility controller implementing mandatory 10-minute
/// "Everyone" auto-fallback (`docs/ARCHITECTURE.md` §5).
#[derive(Debug, Clone)]
pub struct VisibilityController {
    config: VisibilityConfig,
    mode: ServiceVisibilityMode,
    expires_at_mono: Option<Instant>,
    expires_at_wall: Option<SystemTime>,
}

impl VisibilityController {
    /// Creates a new visibility controller starting safely in [`ServiceVisibilityMode::Off`].
    pub fn new(config: VisibilityConfig) -> Self {
        Self {
            config,
            mode: ServiceVisibilityMode::Off,
            expires_at_mono: None,
            expires_at_wall: None,
        }
    }

    /// Returns the configured maximum `Everyone` duration.
    pub const fn everyone_timeout(&self) -> Duration {
        self.config.everyone_timeout
    }

    /// Returns the configured automatic fallback mode.
    pub const fn fallback_mode(&self) -> FallbackVisibility {
        self.config.fallback_mode
    }

    /// Updates the automatic fallback mode applied when the 10-minute `Everyone` timer expires.
    pub fn set_fallback_mode(&mut self, fallback: FallbackVisibility) {
        self.config.fallback_mode = fallback;
    }

    /// Returns the current visibility mode (without mutating expired state; call
    /// [`Self::poll_expiry`] to materialize expiration transitions).
    pub const fn mode(&self) -> ServiceVisibilityMode {
        self.mode
    }

    /// Returns the monotonic expiration deadline if currently in `Everyone` mode.
    pub const fn next_deadline(&self) -> Option<Instant> {
        self.expires_at_mono
    }

    /// Returns the wall-clock expiration timestamp as UNIX milliseconds, if active.
    pub fn expires_at_unix_ms(&self) -> Option<u64> {
        self.expires_at_wall.and_then(system_time_to_unix_ms)
    }

    /// Returns remaining duration in `Everyone` mode as of `now`.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.expires_at_mono
            .map(|deadline| deadline.saturating_duration_since(now))
    }

    /// Updates visibility mode.
    ///
    /// When setting [`ServiceVisibilityMode::Everyone`], `requested_duration` is strictly
    /// clamped to `self.config.everyone_timeout` (default 600s) so no client can bypass
    /// the 10-minute anti-spam limit.
    pub fn set_mode(
        &mut self,
        mode: ServiceVisibilityMode,
        requested_duration: Option<Duration>,
        now: Instant,
        wall_now: SystemTime,
    ) -> VisibilityTransition {
        match mode {
            ServiceVisibilityMode::Everyone => {
                let effective = requested_duration
                    .map(|d| d.min(self.config.everyone_timeout))
                    .unwrap_or(self.config.everyone_timeout);
                self.mode = ServiceVisibilityMode::Everyone;
                self.expires_at_mono = Some(now + effective);
                self.expires_at_wall = Some(wall_now + effective);
                VisibilityTransition {
                    mode: self.mode,
                    expires_at_unix_ms: self.expires_at_unix_ms(),
                    reason: "user_request".to_string(),
                }
            }
            ServiceVisibilityMode::Off | ServiceVisibilityMode::ContactsOnly => {
                self.mode = mode;
                self.expires_at_mono = None;
                self.expires_at_wall = None;
                VisibilityTransition {
                    mode: self.mode,
                    expires_at_unix_ms: None,
                    reason: "user_request".to_string(),
                }
            }
        }
    }

    /// Checks whether the `Everyone` timer has expired at `now`.
    ///
    /// If expired, automatically transitions to `self.config.fallback_mode` (`Off` by default)
    /// and returns `Some(VisibilityTransition)`.
    pub fn poll_expiry(&mut self, now: Instant) -> Option<VisibilityTransition> {
        self.poll_expiry_with_fallback(now, self.config.fallback_mode)
    }

    /// Checks whether the `Everyone` timer has expired at `now`, falling back to `fallback`.
    pub fn poll_expiry_with_fallback(
        &mut self,
        now: Instant,
        fallback: FallbackVisibility,
    ) -> Option<VisibilityTransition> {
        if self.mode == ServiceVisibilityMode::Everyone
            && let Some(deadline) = self.expires_at_mono
            && now >= deadline
        {
            let target = fallback.as_visibility();
            self.mode = target;
            self.expires_at_mono = None;
            self.expires_at_wall = None;
            return Some(VisibilityTransition {
                mode: target,
                expires_at_unix_ms: None,
                reason: "everyone_timeout_expired".to_string(),
            });
        }
        None
    }

    /// Converts the current service visibility state to `justdrop_core::VisibilityMode`.
    pub fn to_core_visibility(&self) -> VisibilityMode {
        match self.mode {
            ServiceVisibilityMode::Off => VisibilityMode::Off,
            ServiceVisibilityMode::ContactsOnly => VisibilityMode::ContactsOnly,
            ServiceVisibilityMode::Everyone => VisibilityMode::Everyone {
                expires_at: self.expires_at_wall,
            },
        }
    }
}

fn system_time_to_unix_ms(t: SystemTime) -> Option<u64> {
    t.duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
}
