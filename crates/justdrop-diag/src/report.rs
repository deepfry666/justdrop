use crate::database::{
    classify_adapter, recommended_tier1_usb_specs, AdapterClassification, BusType, HardwareId,
    MatchKind, MilestoneStage, RadioMode, RecommendedUsbSpec, SupportTier, UnsupportedReason,
    ValidationStatus,
};
use crate::i18n::{self, Locale};
use crate::probe::{
    is_virtual_wireless_miniport, BleCapabilities, BleRootCause, HostMetadata, OsInfo, RawAdapter,
    RawSystemSnapshot, SecurityEnvironment, TelemetrySnapshot, VirtualAdapterConflict,
};
use serde::{Deserialize, Serialize};

/// Overall compatibility verdict for the host machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallVerdict {
    /// OS supported, compatible wireless adapter ready, and BLE peripheral advertising operational.
    Ready,
    /// OS and wireless adapter are ready, but Bluetooth is off or lacks BLE peripheral advertising.
    ReceiveOnly,
    /// A built-in wireless adapter has experimental opt-in support available in Settings.
    ExperimentalAvailable,
    /// OS is supported, but no immediately usable compatible wireless adapter is present.
    NeedsCompatibleAdapter,
    /// Operating system version, platform, or architecture is unsupported.
    UnsupportedOs,
}

/// Severity level for a 3-part guidance item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

/// Stable machine-readable code for every guidance message (`docs/UI_DESIGN.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuidanceCode {
    UnsupportedOs,
    Win10LegacyUiNotice,
    Tier1DedicatedUsbReady,
    Tier1NeedsModeSwitch,
    Tier2BuiltInOnDemand,
    Tier3ExperimentalAdapter,
    Tier4UnsupportedAdapter,
    NoWirelessAdapterFound,
    BleRadioOff,
    BlePeripheralUnsupported,
    BleAdapterMissing,
    BleServiceStopped,
    BleServiceDisabledByPolicy,
    BleDriverMissing,
    BleDeviceDisabled,
    BleStatusUnknown,
    ConflictingVirtualAdapter,
    MissingLockMemoryPrivilege,
}

/// Three-part user-friendly guidance ("what happened + why + how to fix").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidanceItem {
    pub code: GuidanceCode,
    pub severity: Severity,
    pub what_happened: String,
    pub why: String,
    pub how_to_fix: String,
}

/// Actionable next step rendered as a CTA button in UI/CLI (`docs/COMPATIBILITY.md` §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextAction {
    EnableDedicatedUsb,
    SwitchUsbAdapterMode,
    EnableBuiltInOnDemand,
    EnableExperimentalBuiltIn,
    TurnOnBluetooth,
    StartBluetoothService,
    CleanConflictingVirtualAdapters,
    AcquireTier1UsbAdapter,
    UpgradeWindows,
}

/// Reason why file receiving or outgoing AirDrop sending is currently unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityBlockedReason {
    /// Operating system version or architecture is below minimum requirements.
    UnsupportedOs,
    /// No compatible wireless adapter is currently usable.
    NoCompatibleWifiAdapter,
    /// Compatible built-in adapter exists, but experimental opt-in must be enabled first.
    ExperimentalOptInRequired,
    /// A USB wireless adapter is still in virtual CD-ROM mode and must be switched first.
    ModeswitchRequired,
    /// Windows Bluetooth Support Service is disabled by system policy or administrator.
    BleServiceDisabledByPolicy,
    /// Windows Bluetooth Support Service is stopped.
    BleServiceStopped,
    /// A Bluetooth radio was detected, but its driver is missing or failed to install.
    BleDriverMissing,
    /// The Bluetooth adapter is disabled in Windows Device Manager.
    BleDeviceDisabled,
    /// Bluetooth is turned off in Windows Settings or via hardware switch.
    BleRadioOff,
    /// Bluetooth adapter does not support peripheral advertising required for sending.
    BleNoPeripheralRole,
    /// No Bluetooth hardware was detected on this PC.
    BleNoHardware,
    /// Bluetooth status could not be determined.
    BleUnknown,
}

/// Separate send and receive readiness derived from Wi-Fi adapter + Bluetooth capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCapabilities {
    /// Whether this PC can receive AirDrop transfers (requires supported OS + usable Wi-Fi adapter).
    pub can_receive: bool,
    /// Whether this PC can initiate outgoing AirDrop transfers (requires receive readiness + BLE peripheral advertising).
    pub can_send: bool,
    /// Machine-readable reason why receiving is blocked (`None` when `can_receive == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive_blocked_reason: Option<CapabilityBlockedReason>,
    /// Machine-readable reason why sending is blocked (`None` when `can_send == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_blocked_reason: Option<CapabilityBlockedReason>,
}

/// Localized action button entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalizedAction {
    pub action: NextAction,
    pub label: String,
}

/// Options controlling how adapter tiers count toward [`OverallVerdict::Ready`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalOptions {
    /// Whether Tier 2 built-in PCIe adapters (M3) count as compatible for the overall verdict.
    /// Defaults to `true` for full hardware capability evaluation; set `false` via
    /// [`EvalOptions::m1_usb_only`] to enforce strict M1 USB-only readiness.
    pub allow_builtin_tier2: bool,
    /// Whether Tier 3 experimental adapters (M3+) count as compatible (manual opt-in).
    pub allow_experimental_tier3: bool,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            allow_builtin_tier2: true,
            allow_experimental_tier3: false,
        }
    }
}

impl EvalOptions {
    /// Strict M1 policy: only Tier 1 dedicated USB adapters satisfy readiness.
    pub const fn m1_usb_only() -> Self {
        Self {
            allow_builtin_tier2: false,
            allow_experimental_tier3: false,
        }
    }

    /// Experimental opt-in policy: accepts Tier 1, Tier 2, and Tier 3 adapters.
    pub const fn with_experimental() -> Self {
        Self {
            allow_builtin_tier2: true,
            allow_experimental_tier3: true,
        }
    }
}

/// Evaluated wireless adapter card ready for UI display or diagnostic export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedAdapter {
    pub friendly_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_id: Option<HardwareId>,
    pub hardware_id_display: String,
    pub raw_hardware_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_provider: Option<String>,
    pub bus: BusType,
    pub vendor_name: String,
    pub chipset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi_generation: Option<String>,
    pub tier: SupportTier,
    pub recommended_mode: RadioMode,
    pub milestone: MilestoneStage,
    #[serde(default)]
    pub validation: ValidationStatus,
    pub needs_modeswitch: bool,
    pub match_kind: MatchKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<UnsupportedReason>,
    pub is_enabled: bool,
    pub is_wireless: bool,
    /// Sensitive fields retained in unredacted report; pseudonymized on export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_ssid: Option<String>,
}

/// Complete unredacted diagnostic evaluation report.
///
/// Before sharing externally or exporting to disk for bug reports, pass this report through
/// [`crate::redact::redact_report`] to strip/pseudonymize all personal identifiers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub schema_version: u32,
    pub collected_at_utc: String,
    pub verdict: OverallVerdict,
    pub best_tier: Option<SupportTier>,
    pub recommended_mode: RadioMode,
    pub modeswitch_required: bool,
    pub m1_strict_mode: bool,
    pub os: OsInfo,
    pub adapters: Vec<EvaluatedAdapter>,
    pub ble: BleCapabilities,
    #[serde(default)]
    pub ble_root_cause: BleRootCause,
    #[serde(default)]
    pub capabilities: TransferCapabilities,
    pub conflicting_virtual_adapters: Vec<VirtualAdapterConflict>,
    pub security: SecurityEnvironment,
    pub host: HostMetadata,
    pub telemetry: TelemetrySnapshot,
    pub next_actions: Vec<NextAction>,
    pub recommended_usb_specs: Vec<RecommendedUsbSpec>,
}

impl DiagnosticReport {
    /// Evaluate a [`RawSystemSnapshot`] using default [`EvalOptions`].
    pub fn evaluate(snapshot: &RawSystemSnapshot) -> Self {
        Self::evaluate_with_options(snapshot, EvalOptions::default())
    }

    /// Evaluate a [`RawSystemSnapshot`] with explicit tier acceptance policy.
    pub fn evaluate_with_options(snapshot: &RawSystemSnapshot, options: EvalOptions) -> Self {
        let mut adapters: Vec<EvaluatedAdapter> = snapshot
            .adapters
            .iter()
            .filter(|a| {
                has_known_catalog_hwid(a)
                    || (a.is_wireless
                        && !is_virtual_wireless_miniport(
                            &a.friendly_name,
                            a.description.as_deref(),
                            &a.hardware_ids,
                        ))
            })
            .map(evaluate_adapter)
            .collect();

        // Sort adapters: actionable enabled adapters first (ready/modeswitch Tier 1,
        // implemented Tier 2/3), then best tier, enabled before disabled, ready before
        // modeswitch, implemented/verified before cataloged, then by friendly name.
        adapters.sort_by(|a, b| {
            is_actionable_adapter(b)
                .cmp(&is_actionable_adapter(a))
                .then_with(|| a.tier.cmp(&b.tier))
                .then_with(|| b.is_enabled.cmp(&a.is_enabled))
                .then_with(|| a.needs_modeswitch.cmp(&b.needs_modeswitch))
                .then_with(|| validation_rank(a.validation).cmp(&validation_rank(b.validation)))
                .then_with(|| a.friendly_name.cmp(&b.friendly_name))
        });

        let has_ready_tier1 = adapters.iter().any(|a| {
            a.is_enabled
                && a.tier == SupportTier::Tier1
                && !a.needs_modeswitch
                && is_implemented_validation(a.validation)
        });
        let has_modeswitch_tier1 = adapters
            .iter()
            .any(|a| a.is_enabled && a.tier == SupportTier::Tier1 && a.needs_modeswitch);
        let has_usable_tier2 = adapters.iter().any(|a| {
            a.is_enabled && a.tier == SupportTier::Tier2 && is_implemented_validation(a.validation)
        });
        let has_enabled_tier3 = adapters.iter().any(|a| {
            a.is_enabled && a.tier == SupportTier::Tier3 && is_implemented_validation(a.validation)
        });

        let modeswitch_required = !has_ready_tier1 && has_modeswitch_tier1;

        let best_tier = adapters
            .iter()
            .find(|a| a.is_enabled)
            .or_else(|| adapters.first())
            .map(|a| a.tier);

        let usable_adapter = has_ready_tier1
            || (options.allow_builtin_tier2 && has_usable_tier2)
            || (options.allow_experimental_tier3 && has_enabled_tier3);

        let recommended_mode = if has_ready_tier1 || has_modeswitch_tier1 {
            RadioMode::DedicatedUsb
        } else if has_usable_tier2 {
            RadioMode::BuiltInOnDemand
        } else if has_enabled_tier3 {
            RadioMode::ExperimentalBuiltIn
        } else {
            RadioMode::Unsupported
        };

        let ble_root_cause = snapshot.ble.classify_root_cause();
        let mut ble = snapshot.ble.clone();
        ble.root_cause = Some(ble_root_cause);

        let verdict = if !snapshot.os.is_supported() {
            OverallVerdict::UnsupportedOs
        } else if !usable_adapter {
            if !modeswitch_required && has_enabled_tier3 {
                OverallVerdict::ExperimentalAvailable
            } else {
                OverallVerdict::NeedsCompatibleAdapter
            }
        } else if ble_root_cause == BleRootCause::Ok {
            OverallVerdict::Ready
        } else {
            OverallVerdict::ReceiveOnly
        };

        let capabilities = compute_transfer_capabilities(
            snapshot.os.is_supported(),
            usable_adapter,
            modeswitch_required,
            has_enabled_tier3,
            ble_root_cause,
        );

        let mut next_actions = Vec::new();
        if !snapshot.os.is_supported() {
            next_actions.push(NextAction::UpgradeWindows);
        } else if has_ready_tier1 {
            next_actions.push(NextAction::EnableDedicatedUsb);
        } else if modeswitch_required {
            next_actions.push(NextAction::SwitchUsbAdapterMode);
        } else if has_usable_tier2 {
            if options.allow_builtin_tier2 {
                next_actions.push(NextAction::EnableBuiltInOnDemand);
            } else {
                next_actions.push(NextAction::AcquireTier1UsbAdapter);
            }
        } else if has_enabled_tier3 {
            next_actions.push(NextAction::EnableExperimentalBuiltIn);
            next_actions.push(NextAction::AcquireTier1UsbAdapter);
        } else {
            next_actions.push(NextAction::AcquireTier1UsbAdapter);
        }

        if snapshot.os.is_supported() && (usable_adapter || has_enabled_tier3) {
            match ble_root_cause {
                BleRootCause::RadioOff => next_actions.push(NextAction::TurnOnBluetooth),
                BleRootCause::ServiceStopped => {
                    next_actions.push(NextAction::StartBluetoothService);
                }
                _ => {}
            }
        }

        let conflicting_virtual_adapters: Vec<VirtualAdapterConflict> = snapshot
            .conflicting_virtual_adapters
            .iter()
            .filter(|c| {
                crate::probe::classify_virtual_adapter_conflict(
                    &c.name,
                    &c.description,
                    c.is_active,
                )
                .is_some()
            })
            .cloned()
            .collect();

        if !conflicting_virtual_adapters.is_empty() {
            next_actions.push(NextAction::CleanConflictingVirtualAdapters);
        }

        let include_usb_specs = !has_ready_tier1
            && !modeswitch_required
            && !(options.allow_builtin_tier2 && has_usable_tier2);

        let recommended_usb_specs = if include_usb_specs {
            recommended_tier1_usb_specs()
        } else {
            Vec::new()
        };

        Self {
            schema_version: 1,
            collected_at_utc: snapshot.collected_at_utc.clone(),
            verdict,
            best_tier,
            recommended_mode,
            modeswitch_required,
            m1_strict_mode: !options.allow_builtin_tier2,
            os: snapshot.os.clone(),
            adapters,
            ble,
            ble_root_cause,
            capabilities,
            conflicting_virtual_adapters,
            security: snapshot.security.clone(),
            host: snapshot.host.clone(),
            telemetry: snapshot.telemetry.clone(),
            next_actions,
            recommended_usb_specs,
        }
    }

    /// Return the localized overall verdict badge text.
    pub const fn verdict_badge(&self, locale: Locale) -> &'static str {
        i18n::verdict_badge(self.verdict, locale)
    }

    /// Return localized next-action labels.
    pub fn localized_actions(&self, locale: Locale) -> Vec<LocalizedAction> {
        self.next_actions
            .iter()
            .copied()
            .map(|action| LocalizedAction {
                action,
                label: i18n::next_action_label(action, locale).to_string(),
            })
            .collect()
    }

    /// Generate localized 3-part user-friendly guidance items ("what happened + why + how to fix").
    pub fn guidance(&self, locale: Locale) -> Vec<GuidanceItem> {
        let mut items = Vec::new();

        // 1. OS checks
        if !self.os.is_supported() {
            let os_desc = format!("{} {}", self.os.product_name, self.os.version_summary());
            items.push(i18n::guidance_unsupported_os(
                &os_desc,
                &self.os.arch,
                locale,
            ));
        } else if !self.os.is_recommended_win11() {
            items.push(i18n::guidance_win10_upgrade_hint(self.os.build, locale));
        }

        // 2. Wireless adapter checks
        let best_adapter = self
            .adapters
            .iter()
            .find(|a| a.is_enabled)
            .or_else(|| self.adapters.first());
        if let Some(best) = best_adapter {
            if !best.is_enabled {
                items.push(i18n::guidance_adapter_disabled(
                    &best.chipset,
                    &best.hardware_id_display,
                    locale,
                ));
            } else {
                match best.tier {
                    SupportTier::Tier1
                        if !best.needs_modeswitch && is_implemented_validation(best.validation) =>
                    {
                        items.push(i18n::guidance_tier1_ready(
                            &best.chipset,
                            &best.hardware_id_display,
                            locale,
                        ));
                    }
                    SupportTier::Tier1 if !best.needs_modeswitch => {
                        items.push(i18n::guidance_tier1_bringup_incomplete(
                            &best.chipset,
                            &best.hardware_id_display,
                            locale,
                        ));
                    }
                    SupportTier::Tier1 => {
                        items.push(i18n::guidance_tier1_needs_modeswitch(
                            &best.hardware_id_display,
                            locale,
                        ));
                    }
                    SupportTier::Tier2 if is_implemented_validation(best.validation) => {
                        items.push(i18n::guidance_tier2_builtin(
                            &best.chipset,
                            &best.hardware_id_display,
                            self.m1_strict_mode,
                            locale,
                        ));
                    }
                    SupportTier::Tier2 => {
                        items.push(i18n::guidance_tier2_cataloged_unimplemented(
                            &best.chipset,
                            &best.hardware_id_display,
                            locale,
                        ));
                    }
                    SupportTier::Tier3 if is_implemented_validation(best.validation) => {
                        items.push(i18n::guidance_tier3_experimental(
                            &best.chipset,
                            &best.hardware_id_display,
                            locale,
                        ));
                    }
                    SupportTier::Tier3 => {
                        items.push(i18n::guidance_tier2_cataloged_unimplemented(
                            &best.chipset,
                            &best.hardware_id_display,
                            locale,
                        ));
                    }
                    SupportTier::Tier4 => {
                        items.push(i18n::guidance_tier4_unsupported(
                            &best.chipset,
                            &best.hardware_id_display,
                            best.unsupported_reason
                                .unwrap_or(UnsupportedReason::UnknownAdapter),
                            locale,
                        ));
                    }
                }
            }
        } else {
            items.push(i18n::guidance_no_wireless_adapter(locale));
        }

        // 3. Bluetooth root-cause check (exactly ONE plain-language guidance item)
        if self.os.is_supported() {
            let root_cause = self.ble.classify_root_cause();
            if let Some(ble_guidance) = i18n::guidance_ble_for_root_cause(
                root_cause,
                self.capabilities.can_receive,
                self.ble
                    .pnp_device
                    .as_ref()
                    .and_then(|p| p.device_name.as_deref()),
                self.ble.pnp_device.as_ref().and_then(|p| p.problem_code),
                locale,
            ) {
                items.push(ble_guidance);
            }
        }

        // 4. Conflicting virtual adapters
        if !self.conflicting_virtual_adapters.is_empty() {
            let names: Vec<String> = self
                .conflicting_virtual_adapters
                .iter()
                .map(|c| c.name.clone())
                .collect();
            items.push(i18n::guidance_conflicting_virtual_adapters(&names, locale));
        }

        // 5. SeLockMemoryPrivilege notice only when an enabled, implemented PCIe candidate exists
        let has_pcie_candidate = self.adapters.iter().any(|a| {
            a.is_enabled
                && matches!(a.tier, SupportTier::Tier2 | SupportTier::Tier3)
                && is_implemented_validation(a.validation)
        });
        if self.os.is_supported() && has_pcie_candidate && !self.security.se_lock_memory_privilege {
            items.push(i18n::guidance_missing_lock_memory(locale));
        }

        items
    }
}

const fn is_implemented_validation(status: ValidationStatus) -> bool {
    matches!(
        status,
        ValidationStatus::HardwareVerified | ValidationStatus::BringupReady
    )
}

const fn ble_blocked_reason(root_cause: BleRootCause) -> Option<CapabilityBlockedReason> {
    match root_cause {
        BleRootCause::Ok => None,
        BleRootCause::ServiceDisabledByPolicy => {
            Some(CapabilityBlockedReason::BleServiceDisabledByPolicy)
        }
        BleRootCause::ServiceStopped => Some(CapabilityBlockedReason::BleServiceStopped),
        BleRootCause::DriverMissing => Some(CapabilityBlockedReason::BleDriverMissing),
        BleRootCause::DeviceDisabled => Some(CapabilityBlockedReason::BleDeviceDisabled),
        BleRootCause::RadioOff => Some(CapabilityBlockedReason::BleRadioOff),
        BleRootCause::NoPeripheralRole => Some(CapabilityBlockedReason::BleNoPeripheralRole),
        BleRootCause::NoHardware => Some(CapabilityBlockedReason::BleNoHardware),
        BleRootCause::Unknown => Some(CapabilityBlockedReason::BleUnknown),
    }
}

fn compute_transfer_capabilities(
    os_supported: bool,
    usable_adapter: bool,
    modeswitch_required: bool,
    has_enabled_tier3: bool,
    ble_root_cause: BleRootCause,
) -> TransferCapabilities {
    if !os_supported {
        return TransferCapabilities {
            can_receive: false,
            can_send: false,
            receive_blocked_reason: Some(CapabilityBlockedReason::UnsupportedOs),
            send_blocked_reason: Some(CapabilityBlockedReason::UnsupportedOs),
        };
    }

    if !usable_adapter {
        let wifi_reason = if !modeswitch_required && has_enabled_tier3 {
            CapabilityBlockedReason::ExperimentalOptInRequired
        } else if modeswitch_required {
            CapabilityBlockedReason::ModeswitchRequired
        } else {
            CapabilityBlockedReason::NoCompatibleWifiAdapter
        };
        let send_reason = ble_blocked_reason(ble_root_cause).unwrap_or(wifi_reason);
        return TransferCapabilities {
            can_receive: false,
            can_send: false,
            receive_blocked_reason: Some(wifi_reason),
            send_blocked_reason: Some(send_reason),
        };
    }

    let send_block = ble_blocked_reason(ble_root_cause);
    TransferCapabilities {
        can_receive: true,
        can_send: send_block.is_none(),
        receive_blocked_reason: None,
        send_blocked_reason: send_block,
    }
}

const fn is_actionable_adapter(adapter: &EvaluatedAdapter) -> bool {
    adapter.is_enabled
        && match adapter.tier {
            SupportTier::Tier1 => {
                adapter.needs_modeswitch || is_implemented_validation(adapter.validation)
            }
            SupportTier::Tier2 | SupportTier::Tier3 => {
                is_implemented_validation(adapter.validation)
            }
            SupportTier::Tier4 => false,
        }
}

const fn validation_rank(status: ValidationStatus) -> u8 {
    match status {
        ValidationStatus::HardwareVerified => 0,
        ValidationStatus::BringupReady => 1,
        ValidationStatus::Cataloged => 2,
    }
}

fn has_known_catalog_hwid(adapter: &RawAdapter) -> bool {
    HardwareId::parse_best(adapter.hardware_ids.iter().map(String::as_str))
        .and_then(|id| crate::database::lookup_exact(&id))
        .is_some()
}

fn evaluate_adapter(raw: &RawAdapter) -> EvaluatedAdapter {
    let parsed = HardwareId::parse_best(raw.hardware_ids.iter().map(String::as_str));
    let name_for_lookup = if !raw.friendly_name.is_empty() {
        Some(raw.friendly_name.as_str())
    } else {
        raw.description.as_deref()
    };
    let class: AdapterClassification = classify_adapter(parsed.as_ref(), name_for_lookup);

    let hardware_id_display = parsed
        .as_ref()
        .map(ToString::to_string)
        .or_else(|| raw.hardware_ids.first().cloned())
        .unwrap_or_else(|| "UNKNOWN".into());

    EvaluatedAdapter {
        friendly_name: raw.friendly_name.clone(),
        hardware_id: parsed,
        hardware_id_display,
        raw_hardware_ids: raw.hardware_ids.clone(),
        driver_version: raw.driver_version.clone(),
        driver_provider: raw.driver_provider.clone(),
        bus: if class.bus != BusType::Unknown {
            class.bus
        } else {
            raw.bus_hint
        },
        vendor_name: class.vendor_name,
        chipset: class.chipset,
        wifi_generation: class.wifi_generation,
        tier: class.tier,
        recommended_mode: class.recommended_mode,
        milestone: class.milestone,
        validation: class.validation,
        needs_modeswitch: class.needs_modeswitch,
        match_kind: class.match_kind,
        unsupported_reason: class.unsupported_reason,
        is_enabled: raw.is_enabled,
        is_wireless: raw.is_wireless,
        mac_address: raw.mac_address.clone(),
        ipv4_addresses: raw.ipv4_addresses.clone(),
        ipv6_addresses: raw.ipv6_addresses.clone(),
        connected_ssid: raw.connected_ssid.clone(),
    }
}
