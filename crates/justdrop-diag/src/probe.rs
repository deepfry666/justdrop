use crate::database::{BusType, HardwareId};
use crate::error::DiagError;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Minimum supported Windows 10 build (Windows 10 2004).
pub const MIN_SUPPORTED_WINDOWS_BUILD: u32 = 19041;

/// Recommended Windows 11 build for full Mica and modern Explorer context menu (Windows 11 22H2).
pub const RECOMMENDED_WINDOWS_11_BUILD: u32 = 22621;

/// Operating system version and architecture snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// Platform family (`"windows"`, `"macos"`, `"linux"`, ...).
    pub platform: String,
    /// Human-readable OS name (e.g. `"Windows 11 Pro"`).
    pub product_name: String,
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_version: Option<String>,
    /// CPU architecture (e.g. `"x86_64"`, `"aarch64"`).
    pub arch: String,
}

impl OsInfo {
    /// Returns `true` if this OS meets JustDrop's minimum requirement:
    /// Windows 10 2004 (build 19041+) or Windows 11 on x64 (`x86_64` / `amd64`).
    pub fn is_supported(&self) -> bool {
        let is_windows = self.platform.eq_ignore_ascii_case("windows");
        let is_x64 =
            self.arch.eq_ignore_ascii_case("x86_64") || self.arch.eq_ignore_ascii_case("amd64");
        let version_ok =
            self.major > 10 || (self.major == 10 && self.build >= MIN_SUPPORTED_WINDOWS_BUILD);
        is_windows && is_x64 && version_ok
    }

    /// Returns `true` if running on Windows 11 22H2+ (build 22621+) for full Mica/ShellExt UX.
    pub fn is_recommended_win11(&self) -> bool {
        self.is_supported()
            && (self.major > 10 || (self.major == 10 && self.build >= RECOMMENDED_WINDOWS_11_BUILD))
    }

    /// Formatted short version string (e.g. `"10.0.22631 (23H2)"`).
    pub fn version_summary(&self) -> String {
        match &self.display_version {
            Some(dv) if !dv.is_empty() => {
                format!("{}.{}.{} ({})", self.major, self.minor, self.build, dv)
            }
            _ => format!("{}.{}.{}", self.major, self.minor, self.build),
        }
    }
}

/// Raw network / USB wireless adapter captured by a [`SystemProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawAdapter {
    pub friendly_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    pub hardware_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_provider: Option<String>,
    pub bus_hint: BusType,
    pub is_present: bool,
    pub is_enabled: bool,
    /// `true` for wireless adapters or known pre-modeswitch USB Wi-Fi dongles.
    pub is_wireless: bool,
    /// Sensitive field: redacted during diagnostic bundle export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    /// Sensitive field: redacted during diagnostic bundle export.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<String>,
    /// Sensitive field: redacted during diagnostic bundle export.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<String>,
    /// Sensitive field: redacted during diagnostic bundle export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_ssid: Option<String>,
}

/// Windows Bluetooth Support Service (`bthserv`) startup configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BluetoothServiceStartType {
    /// Service starts automatically at boot/trigger (`Auto` / `Boot` / `System`).
    Auto,
    /// Service starts manually on demand (`Manual` / trigger-start).
    Manual,
    /// Service has been explicitly disabled by system policy or administrator.
    Disabled,
    /// Startup configuration could not be queried.
    #[default]
    Unknown,
}

/// Snapshot of the local Bluetooth radio PnP device node in Windows Device Manager.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BluetoothPnpStatus {
    /// Whether at least one physical/host Bluetooth radio device was found in SetupAPI.
    pub device_present: bool,
    /// Friendly name or description of the detected Bluetooth device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// Raw SetupAPI `DEVPKEY_Device_DevNodeStatus` bitmask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_flags: Option<u32>,
    /// Raw SetupAPI `DEVPKEY_Device_ProblemCode` value (`0` = no problem, `22` = disabled, `28` = no driver).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_code: Option<u32>,
    /// Whether `DN_STARTED` is set and the device is active.
    pub is_started: bool,
    /// Whether the device is disabled in Device Manager (`CM_PROB_DISABLED` / problem code `22`).
    pub is_disabled: bool,
    /// Whether the driver is missing or failed to load (e.g., problem code `28` or unknown device with BT USB compatible ID).
    pub is_driver_missing: bool,
}

/// Diagnosed root cause explaining why Bluetooth Low Energy sending is ready or unavailable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BleRootCause {
    /// Bluetooth adapter, driver, service, radio switch, and peripheral advertising are all ready.
    Ok,
    /// Windows Bluetooth Support Service (`bthserv`) is set to `Disabled` by system policy or administrator.
    ServiceDisabledByPolicy,
    /// Bluetooth hardware and driver are present, but Windows Bluetooth Support Service is currently stopped.
    ServiceStopped,
    /// A Bluetooth radio device was detected, but its driver is missing or failed to install.
    DriverMissing,
    /// The Bluetooth adapter is disabled in Windows Device Manager.
    DeviceDisabled,
    /// The Bluetooth adapter is present, but the Bluetooth toggle / radio switch is turned off.
    RadioOff,
    /// The Bluetooth hardware does not support Low Energy Peripheral advertising required for AirDrop wakeup.
    NoPeripheralRole,
    /// No Bluetooth hardware was detected on this PC.
    NoHardware,
    /// Bluetooth is unavailable for an unclassified reason.
    #[default]
    Unknown,
}

/// Bluetooth Low Energy capability snapshot (WinRT `BluetoothAdapter` + radio + PnP + service state).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleCapabilities {
    pub adapter_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_name: Option<String>,
    pub is_low_energy_supported: bool,
    pub is_peripheral_role_supported: bool,
    pub is_advertisement_offload_supported: bool,
    pub is_radio_on: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bluetooth_service_running: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bluetooth_service_start_type: Option<BluetoothServiceStartType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bluetooth_service_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pnp_device: Option<BluetoothPnpStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause: Option<BleRootCause>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_error: Option<String>,
}

impl BleCapabilities {
    /// Returns `true` when this PC can broadcast BLE wakeups to nearby iPhone/iPad/Mac devices.
    pub fn can_initiate_send(&self) -> bool {
        self.adapter_present
            && self.is_low_energy_supported
            && self.is_peripheral_role_supported
            && self.is_radio_on
            && self.bluetooth_service_running != Some(false)
    }

    /// Classifies the single plain-language root cause for Bluetooth availability from all probed signals.
    pub fn classify_root_cause(&self) -> BleRootCause {
        if self.can_initiate_send() {
            return BleRootCause::Ok;
        }

        if !self.adapter_present {
            if let Some(pnp) = self.pnp_device.as_ref() {
                if !pnp.device_present {
                    return BleRootCause::NoHardware;
                }
                if pnp.is_disabled {
                    return BleRootCause::DeviceDisabled;
                }
                if pnp.is_driver_missing {
                    return BleRootCause::DriverMissing;
                }
                if self.bluetooth_service_start_type == Some(BluetoothServiceStartType::Disabled) {
                    return BleRootCause::ServiceDisabledByPolicy;
                }
                if self.bluetooth_service_running == Some(false) {
                    return BleRootCause::ServiceStopped;
                }
                if matches!(self.radio_state.as_deref(), Some("off") | Some("disabled")) {
                    return BleRootCause::RadioOff;
                }
                return BleRootCause::Unknown;
            }

            if self.bluetooth_service_start_type == Some(BluetoothServiceStartType::Disabled) {
                return BleRootCause::ServiceDisabledByPolicy;
            }
            if self.bluetooth_service_running == Some(false) {
                return BleRootCause::ServiceStopped;
            }
            if matches!(self.radio_state.as_deref(), Some("off") | Some("disabled")) {
                return BleRootCause::RadioOff;
            }
            let is_no_default_adapter = self.probe_error.as_deref().is_none_or(|err| {
                err.to_ascii_lowercase()
                    .contains("no default bluetooth adapter")
            });
            return if is_no_default_adapter {
                BleRootCause::NoHardware
            } else {
                BleRootCause::Unknown
            };
        }

        if self.bluetooth_service_start_type == Some(BluetoothServiceStartType::Disabled) {
            return BleRootCause::ServiceDisabledByPolicy;
        }
        if self.bluetooth_service_running == Some(false) {
            return BleRootCause::ServiceStopped;
        }
        if self.pnp_device.as_ref().is_some_and(|p| p.is_disabled) {
            return BleRootCause::DeviceDisabled;
        }
        if self
            .pnp_device
            .as_ref()
            .is_some_and(|p| p.is_driver_missing)
        {
            return BleRootCause::DriverMissing;
        }
        if !self.is_low_energy_supported || !self.is_peripheral_role_supported {
            return BleRootCause::NoPeripheralRole;
        }
        if !self.is_radio_on
            || matches!(self.radio_state.as_deref(), Some("off") | Some("disabled"))
        {
            return BleRootCause::RadioOff;
        }

        BleRootCause::Unknown
    }
}

/// Category of conflicting virtual network adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    ResidualAwdl,
    WintunTunnel,
    OtherVirtualRadio,
}

/// Conflicting virtual adapter detected on the host (e.g. residual `awdl0` or stale AirDrop tunnel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualAdapterConflict {
    pub name: String,
    pub description: String,
    pub kind: ConflictKind,
    pub is_active: bool,
}

/// Returns `true` if a non-PCI/non-USB adapter entry is a Windows virtual miniport
/// (e.g. `Microsoft Wi-Fi Direct Virtual Adapter` / `vwifimp_wfd`, Hosted Network,
/// WAN Miniport, VPN tunnel, or hypervisor virtual NIC) that must not be reported as
/// physical wireless hardware in compatibility diagnostics.
pub fn is_virtual_wireless_miniport(
    friendly_name: &str,
    description: Option<&str>,
    hardware_ids: &[String],
) -> bool {
    // Physical PCIe or USB devices (with a parseable PCI\VEN_... or USB\VID_... HWID)
    // are never filtered out as software virtual miniports.
    if HardwareId::parse_best(hardware_ids.iter().map(String::as_str)).is_some() {
        return false;
    }

    let has_virtual_hwid = hardware_ids.iter().any(|id| {
        let lower = id.to_ascii_lowercase();
        lower.contains("vwifimp")
            || lower.contains("ms_vwifi")
            || lower.contains("ms_ndiswan")
            || lower.starts_with("root\\")
            || lower.starts_with("swd\\")
    });
    if has_virtual_hwid {
        return true;
    }

    let check_name = |name: &str| {
        let lower = name.to_ascii_lowercase();
        lower.contains("wi-fi direct")
            || lower.contains("wifi direct")
            || lower.contains("hosted network")
            || lower.contains("virtual")
            || lower.contains("虚拟")
            || lower.contains("wan miniport")
            || lower.contains("loopback")
            || lower.contains("wintun")
            || lower.contains("tailscale")
            || lower.contains("wireguard")
            || lower.contains("zerotier")
            || lower.contains("hyper-v")
            || lower.contains("vmware")
            || lower.contains("virtualbox")
            || lower.contains("bluetooth")
    };

    check_name(friendly_name) || description.is_some_and(check_name)
}

/// Known benign VPN / mesh tunnel tokens that commonly use Wintun on Windows and
/// must NEVER be flagged as conflicting AWDL virtual adapters.
const BENIGN_VPN_TUNNEL_TOKENS: &[&str] = &[
    "tailscale",
    "meta tunnel",
    "wireguard",
    "clash",
    "mihomo",
    "sing-box",
    "singbox",
    "zerotier",
];

/// Returns `true` if the virtual adapter belongs to a common VPN / proxy tunnel
/// (`Tailscale Tunnel`, `Meta Tunnel`, `WireGuard`, `Clash`, `Mihomo`, `Sing-Box`, `ZeroTier`).
pub fn is_benign_vpn_virtual_adapter(friendly_name: &str, description: &str) -> bool {
    let name_lower = friendly_name.to_ascii_lowercase();
    let desc_lower = description.to_ascii_lowercase();
    BENIGN_VPN_TUNNEL_TOKENS
        .iter()
        .any(|token| name_lower.contains(token) || desc_lower.contains(token))
}

/// Returns `true` if the virtual adapter matches JustDrop's own managed `awdl0` Wintun interface.
pub fn is_justdrop_own_awdl_adapter(friendly_name: &str, description: &str) -> bool {
    let name_lower = friendly_name.trim().to_ascii_lowercase();
    let desc_lower = description.trim().to_ascii_lowercase();
    name_lower == "awdl0"
        || desc_lower.contains("justdrop awdl")
        || (name_lower.contains("justdrop") && desc_lower.contains("awdl"))
}

/// Classifies whether a Windows virtual network adapter conflicts with JustDrop's AWDL
/// interface, accounting for whether JustDrop's own radio session is currently active.
///
/// When `justdrop_session_active` is `true` and the adapter is JustDrop's own actively running
/// `awdl0` Wintun interface (`is_active == true`), it is NOT flagged as a stale conflict.
/// Third-party AWDL tools (`WinAWDL`, `NekoDrop`, `WirDrop`) and residual/inactive `awdl0`
/// interfaces when JustDrop is not actively running are still flagged.
pub fn classify_virtual_adapter_conflict_with_context(
    friendly_name: &str,
    description: &str,
    is_active: bool,
    justdrop_session_active: bool,
) -> Option<VirtualAdapterConflict> {
    if justdrop_session_active
        && is_active
        && is_justdrop_own_awdl_adapter(friendly_name, description)
    {
        return None;
    }
    classify_virtual_adapter_conflict(friendly_name, description, is_active)
}

/// Classifies whether a Windows virtual network adapter actually conflicts with JustDrop's
/// AWDL virtual interface.
///
/// Only residual `awdl*` / `JustDrop` / `WinAWDL` / `NekoDrop` / `WirDrop` virtual adapters
/// are flagged. Common VPN Wintun adapters (`Tailscale Tunnel`, `Meta Tunnel`, `WireGuard`,
/// `Clash`, `Mihomo`, `Sing-Box`, `ZeroTier`, and generic Wintun adapters unrelated to AWDL)
/// always return `None`.
pub fn classify_virtual_adapter_conflict(
    friendly_name: &str,
    description: &str,
    is_active: bool,
) -> Option<VirtualAdapterConflict> {
    if is_benign_vpn_virtual_adapter(friendly_name, description) {
        return None;
    }

    let name_lower = friendly_name.to_ascii_lowercase();
    let desc_lower = description.to_ascii_lowercase();

    // Residual `awdl*` or `WinAWDL` virtual interfaces.
    if name_lower.contains("awdl") || desc_lower.contains("awdl") {
        return Some(VirtualAdapterConflict {
            name: friendly_name.to_string(),
            description: description.to_string(),
            kind: ConflictKind::ResidualAwdl,
            is_active,
        });
    }

    // Residual virtual adapters created by JustDrop or other Windows AirDrop implementations.
    let is_airdrop_virtual = ["justdrop", "nekodrop", "wirdrop"]
        .iter()
        .any(|token| name_lower.contains(token) || desc_lower.contains(token));
    if is_airdrop_virtual {
        let kind = if name_lower.contains("wintun") || desc_lower.contains("wintun") {
            ConflictKind::WintunTunnel
        } else {
            ConflictKind::OtherVirtualRadio
        };
        return Some(VirtualAdapterConflict {
            name: friendly_name.to_string(),
            description: description.to_string(),
            kind,
            is_active,
        });
    }

    None
}

/// Security / privilege environment relevant to radio operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEnvironment {
    /// Whether the current token has `SeLockMemoryPrivilege` (needed only for PCIe DMA mode in M3).
    pub se_lock_memory_privilege: bool,
    /// Informational flag; `justdrop-diag` itself never requires elevation.
    pub is_elevated: bool,
}

/// Host/session metadata that contains user-identifying fields and MUST be pseudonymized on export.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_peers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_ssids: Vec<String>,
}

/// Non-sensitive operational diagnostics preserved in redacted bundles (logs scrubbed on export).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub awdl_channel: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throughput_mbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_error_lines: Vec<String>,
}

/// Complete unredacted raw snapshot produced by a [`SystemProbe`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawSystemSnapshot {
    pub collected_at_utc: String,
    pub os: OsInfo,
    pub adapters: Vec<RawAdapter>,
    pub ble: BleCapabilities,
    #[serde(default)]
    pub conflicting_virtual_adapters: Vec<VirtualAdapterConflict>,
    #[serde(default)]
    pub security: SecurityEnvironment,
    #[serde(default)]
    pub host: HostMetadata,
    #[serde(default)]
    pub telemetry: TelemetrySnapshot,
}

/// Platform-agnostic hardware and environment probe abstraction.
pub trait SystemProbe {
    /// Collect a fresh snapshot of the local host environment without requiring admin privileges.
    fn probe(&self) -> Result<RawSystemSnapshot, DiagError>;

    /// Optional fast targeted presence check for a previously validated adapter hardware ID.
    ///
    /// Returns `Some(true)` if the cached adapter is confirmed present & enabled (with no
    /// higher-priority adapter change), `Some(false)` if absent/disabled/superseded, or
    /// `None` if this probe does not support fast presence checks (caller runs full `probe()`).
    fn fast_check_adapter_present(&self, _hardware_id: &str, _is_pcie: bool) -> Option<bool> {
        None
    }

    /// Optional fast BLE-only capability probe used to refresh `receive_only` asynchronously
    /// without re-scanning PCIe/USB network adapters or IP Helper tables.
    fn probe_ble_only(&self) -> Option<BleCapabilities> {
        None
    }
}

/// Portable in-memory mock probe for hardware-free CI tests and dry-run diagnostics.
#[derive(Debug, Clone)]
pub struct MockProbe {
    snapshot: RawSystemSnapshot,
}

impl MockProbe {
    /// Create a mock probe returning the given [`RawSystemSnapshot`].
    pub fn new(snapshot: RawSystemSnapshot) -> Self {
        Self { snapshot }
    }

    /// Borrow the underlying snapshot.
    pub fn snapshot(&self) -> &RawSystemSnapshot {
        &self.snapshot
    }

    /// Mutably borrow the underlying snapshot to customize test scenarios.
    pub fn snapshot_mut(&mut self) -> &mut RawSystemSnapshot {
        &mut self.snapshot
    }

    /// Preset: Windows 11 23H2 x64 with Tier 1 USB RTL8812BU (Archer T3U) and full BLE peripheral support.
    pub fn tier1_ready() -> Self {
        Self::new(RawSystemSnapshot {
            collected_at_utc: current_utc_timestamp(),
            os: OsInfo {
                platform: "windows".into(),
                product_name: "Windows 11 Pro".into(),
                major: 10,
                minor: 0,
                build: 22631,
                display_version: Some("23H2".into()),
                arch: "x86_64".into(),
            },
            adapters: vec![RawAdapter {
                friendly_name: "TP-Link Wireless MU-MIMO USB Adapter".into(),
                description: Some("Realtek 8812BU Wireless LAN 802.11ac USB NIC".into()),
                manufacturer: Some("Realtek Semiconductor Corp.".into()),
                hardware_ids: vec![
                    "USB\\VID_2357&PID_012D&REV_0210".into(),
                    "USB\\VID_2357&PID_012D".into(),
                ],
                driver_version: Some("1030.44.1014.2024".into()),
                driver_provider: Some("Microsoft".into()),
                bus_hint: BusType::Usb,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some("AA:BB:CC:DD:EE:01".into()),
                ipv4_addresses: vec![],
                ipv6_addresses: vec!["fe80::1122:3344:5566:7788".into()],
                connected_ssid: None,
            }],
            ble: BleCapabilities {
                adapter_present: true,
                adapter_name: Some("Intel(R) Wireless Bluetooth(R)".into()),
                is_low_energy_supported: true,
                is_peripheral_role_supported: true,
                is_advertisement_offload_supported: true,
                is_radio_on: true,
                bluetooth_service_running: Some(true),
                bluetooth_service_start_type: Some(BluetoothServiceStartType::Auto),
                bluetooth_service_state: Some("running".into()),
                pnp_device: Some(BluetoothPnpStatus {
                    device_present: true,
                    device_name: Some("Intel(R) Wireless Bluetooth(R)".into()),
                    status_flags: Some(0x0180_200A),
                    problem_code: Some(0),
                    is_started: true,
                    is_disabled: false,
                    is_driver_missing: false,
                }),
                radio_state: Some("on".into()),
                root_cause: Some(BleRootCause::Ok),
                probe_error: None,
            },
            conflicting_virtual_adapters: vec![],
            security: SecurityEnvironment {
                se_lock_memory_privilege: false,
                is_elevated: false,
            },
            host: HostMetadata {
                hostname: Some("WORKSTATION-DEV".into()),
                username: Some("alice".into()),
                known_peers: vec![],
                recent_files: vec![],
                recent_ssids: vec![],
            },
            telemetry: TelemetrySnapshot::default(),
        })
    }

    /// Preset: Tier 1 USB adapter present, but Bluetooth radio is switched off (`ReceiveOnly`).
    pub fn tier1_ble_off() -> Self {
        let mut probe = Self::tier1_ready();
        probe.snapshot.ble.is_radio_on = false;
        probe
    }

    /// Preset: Windows 11 laptop with Tier 2 built-in Intel AX210 and working BLE.
    pub fn tier2_builtin_ax210() -> Self {
        let mut probe = Self::tier1_ready();
        probe.snapshot.adapters = vec![RawAdapter {
            friendly_name: "Intel(R) Wi-Fi 6E AX210 160MHz".into(),
            description: Some("Intel(R) Wi-Fi 6E AX210 160MHz".into()),
            manufacturer: Some("Intel Corporation".into()),
            hardware_ids: vec![
                "PCI\\VEN_8086&DEV_2725&SUBSYS_00248086&REV_1A".into(),
                "PCI\\VEN_8086&DEV_2725".into(),
            ],
            driver_version: Some("23.60.1.2".into()),
            driver_provider: Some("Intel".into()),
            bus_hint: BusType::Pci,
            is_present: true,
            is_enabled: true,
            is_wireless: true,
            mac_address: Some("10:20:30:40:50:60".into()),
            ipv4_addresses: vec!["192.168.1.42".into()],
            ipv6_addresses: vec!["fe80::a1b2:c3d4:e5f6:0001".into()],
            connected_ssid: Some("HomeWiFi-5G".into()),
        }];
        probe
    }

    /// Preset: Windows 11 laptop with only Tier 4 Qualcomm FastConnect 7800 (`17CB:1107`).
    pub fn tier4_qualcomm_only() -> Self {
        let mut probe = Self::tier1_ready();
        probe.snapshot.adapters = vec![RawAdapter {
            friendly_name:
                "Qualcomm FastConnect 7800 Wi-Fi 7 Dual Band Simultaneous (DBS) Network Adapter"
                    .into(),
            description: Some("Qualcomm FastConnect 7800".into()),
            manufacturer: Some("Qualcomm Technologies, Inc.".into()),
            hardware_ids: vec![
                "PCI\\VEN_17CB&DEV_1107&SUBSYS_E0F7105B&REV_01".into(),
                "PCI\\VEN_17CB&DEV_1107".into(),
            ],
            driver_version: Some("3.1.0.1200".into()),
            driver_provider: Some("Qualcomm".into()),
            bus_hint: BusType::Pci,
            is_present: true,
            is_enabled: true,
            is_wireless: true,
            mac_address: Some("DE:AD:BE:EF:00:01".into()),
            ipv4_addresses: vec!["192.168.1.99".into()],
            ipv6_addresses: vec![],
            connected_ssid: Some("OfficeCorp".into()),
        }];
        probe
    }

    /// Preset: Unsupported older Windows 10 1809 build (`17763`).
    pub fn unsupported_os() -> Self {
        let mut probe = Self::tier1_ready();
        probe.snapshot.os.product_name = "Windows 10 Pro".into();
        probe.snapshot.os.build = 17763;
        probe.snapshot.os.display_version = Some("1809".into());
        probe
    }
}

impl SystemProbe for MockProbe {
    fn probe(&self) -> Result<RawSystemSnapshot, DiagError> {
        Ok(self.snapshot.clone())
    }
}

/// Native system probe for the current host OS.
///
/// - On Windows (`#[cfg(windows)]`), queries Registry, SetupAPI, IP Helper, WinRT Bluetooth,
///   and process token privileges without requiring administrator rights.
/// - On non-Windows platforms, collects basic OS/host metadata so callers can invoke it safely
///   in cross-platform CLIs and CI without crashing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeProbe;

impl SystemProbe for NativeProbe {
    fn probe(&self) -> Result<RawSystemSnapshot, DiagError> {
        #[cfg(windows)]
        {
            crate::windows_probe::probe_windows_system()
        }
        #[cfg(not(windows))]
        {
            Ok(probe_non_windows_fallback())
        }
    }

    fn fast_check_adapter_present(&self, hardware_id: &str, is_pcie: bool) -> Option<bool> {
        #[cfg(windows)]
        {
            crate::windows_probe::fast_check_adapter_present(hardware_id, is_pcie)
        }
        #[cfg(not(windows))]
        {
            let _ = (hardware_id, is_pcie);
            None
        }
    }

    fn probe_ble_only(&self) -> Option<BleCapabilities> {
        #[cfg(windows)]
        {
            Some(crate::windows_probe::probe_ble_capabilities_only())
        }
        #[cfg(not(windows))]
        {
            None
        }
    }
}

#[cfg(not(windows))]
fn probe_non_windows_fallback() -> RawSystemSnapshot {
    let platform = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .ok()
        .filter(|s| !s.is_empty());
    let username = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
        .filter(|s| !s.is_empty());

    RawSystemSnapshot {
        collected_at_utc: current_utc_timestamp(),
        os: OsInfo {
            platform: platform.clone(),
            product_name: format!("Non-Windows Host ({platform})"),
            major: 0,
            minor: 0,
            build: 0,
            display_version: None,
            arch,
        },
        adapters: vec![],
        ble: BleCapabilities {
            probe_error: Some("WinRT Bluetooth probing is only available on Windows".into()),
            ..BleCapabilities::default()
        },
        conflicting_virtual_adapters: vec![],
        security: SecurityEnvironment::default(),
        host: HostMetadata {
            hostname,
            username,
            ..HostMetadata::default()
        },
        telemetry: TelemetrySnapshot::default(),
    }
}

/// Deduplicates raw adapters collected across multiple Windows SetupAPI enumerations
/// (`GUID_DEVCLASS_NET`, `GUID_DEVCLASS_USB`, and `GUID_DEVINTERFACE_JUSTDROP_REGPROXY`).
///
/// Removes exact `(short_id, friendly_name)` duplicates as well as duplicate entries for the
/// same PCIe `short_id` when a device is transiently reported under both `NET` and `RegProxy`.
pub fn dedup_raw_adapters(adapters: &mut Vec<RawAdapter>) {
    use std::collections::HashSet;

    let mut seen_name_keys: HashSet<(Option<String>, String)> =
        HashSet::with_capacity(adapters.len());
    let mut seen_pci_short_ids: HashSet<String> = HashSet::new();

    adapters.retain(|adapter| {
        let parsed = HardwareId::parse_best(adapter.hardware_ids.iter().map(String::as_str));
        let short_id = parsed.as_ref().map(HardwareId::short_id);
        let is_pci = matches!(parsed, Some(HardwareId::Pci { .. }));
        let is_regproxy = adapter
            .driver_provider
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("JustDrop Project"))
            || adapter
                .friendly_name
                .to_ascii_lowercase()
                .contains("regproxy");

        if is_pci {
            if let Some(ref sid) = short_id {
                if seen_pci_short_ids.contains(sid) && is_regproxy {
                    return false;
                }
            }
        }

        let name_key = (short_id.clone(), adapter.friendly_name.to_ascii_lowercase());
        if !seen_name_keys.insert(name_key) {
            return false;
        }
        if is_pci {
            if let Some(sid) = short_id {
                seen_pci_short_ids.insert(sid);
            }
        }
        true
    });
}

/// Format current UTC wall-clock time as an ISO-8601 / RFC-3339 string without extra crate dependencies.
pub fn current_utc_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_rfc3339(secs)
}

/// Convert seconds since Unix epoch to `YYYY-MM-DDTHH:MM:SSZ` using Howard Hinnant's civil calendar algorithm.
pub(crate) fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Raw SetupAPI candidate collected during Bluetooth controller enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BluetoothPnpRawCandidate {
    /// Friendly name or description reported by SetupAPI.
    pub device_name: Option<String>,
    /// Normalized SetupAPI `SPDRP_CLASSGUID` string (if present).
    pub class_guid: Option<String>,
    /// Multi-string `SPDRP_HARDWAREID` entries.
    pub hardware_ids: Vec<String>,
    /// Multi-string `SPDRP_COMPATIBLEIDS` entries.
    pub compatible_ids: Vec<String>,
    /// `DEVPKEY_Device_DevNodeStatus` bitmask.
    pub status_flags: Option<u32>,
    /// `DEVPKEY_Device_ProblemCode` value.
    pub problem_code: Option<u32>,
}

/// Windows Bluetooth device setup class GUID (`{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}`).
pub const BLUETOOTH_CLASS_GUID_STR: &str = "e0cbf06c-cd8b-4647-bb8a-263b43f0f974";

const DN_STARTED_MASK: u32 = 0x0000_0008;
const CM_PROB_DISABLED_CODE: u32 = 22;

/// Formats a WinRT `BluetoothAdapter::GetDefaultAsync().join()` failure without appending a
/// spurious OS-localized `"0x00000000"` ("The operation completed successfully") suffix when
/// WinRT returns `S_OK` (`0`) with a null adapter handle.
pub fn format_ble_no_adapter_error(hresult: i32, detail: &str) -> String {
    let trimmed = detail.trim();
    if hresult == 0 || trimmed.is_empty() || trimmed.contains("0x00000000") {
        "no default Bluetooth adapter".to_string()
    } else {
        let hex = format!("0x{hresult:08X}");
        if trimmed.contains(&hex) {
            format!("no default Bluetooth adapter: {trimmed}")
        } else {
            format!("no default Bluetooth adapter: {trimmed} ({hex})")
        }
    }
}

/// Returns `true` when an ID represents a child enumerator or software endpoint rather than
/// the host Bluetooth radio hardware itself.
pub fn is_bluetooth_virtual_or_child_id(id: &str) -> bool {
    let upper = id.trim().to_ascii_uppercase();
    upper.starts_with("BTH\\")
        || upper.starts_with("BTHENUM\\")
        || upper.starts_with("BTHLE\\")
        || upper.starts_with("BTHLEDEVICE\\")
        || upper.starts_with("SWD\\")
        || upper.starts_with("ROOT\\")
}

/// Returns `true` when a hardware ID or compatible ID identifies a USB/PCIe Bluetooth radio.
pub fn is_bluetooth_compatible_id(id: &str) -> bool {
    let upper = id.trim().to_ascii_uppercase();
    upper.contains("USB\\CLASS_E0&SUBCLASS_01&PROT_01")
        || upper.contains("USB\\CLASS_E0&SUBCLASS_01&PROT_04")
        || upper.contains("PCI\\CC_0D11")
}

/// Returns `true` when a Windows Configuration Manager problem code indicates missing or failed driver load.
pub fn is_driver_missing_problem_code(code: u32) -> bool {
    matches!(code, 1 | 18 | 28 | 39 | 48 | 52)
}

fn normalized_guid_eq(raw: &str, canonical_hex: &str) -> bool {
    let cleaned = raw.trim().trim_matches(|c| c == '{' || c == '}');
    cleaned.eq_ignore_ascii_case(canonical_hex)
}

/// Evaluates a single SetupAPI candidate into `(priority_rank, BluetoothPnpStatus)` if it represents
/// a physical/host Bluetooth radio device.
pub fn evaluate_bluetooth_pnp_candidate(
    candidate: &BluetoothPnpRawCandidate,
) -> Option<(u8, BluetoothPnpStatus)> {
    let in_bt_class = candidate
        .class_guid
        .as_deref()
        .is_some_and(|g| normalized_guid_eq(g, BLUETOOTH_CLASS_GUID_STR));
    let has_bt_compat = candidate
        .hardware_ids
        .iter()
        .chain(candidate.compatible_ids.iter())
        .any(|id| is_bluetooth_compatible_id(id));

    if !in_bt_class && !has_bt_compat {
        return None;
    }

    if !candidate.hardware_ids.is_empty()
        && candidate
            .hardware_ids
            .iter()
            .all(|id| is_bluetooth_virtual_or_child_id(id))
    {
        return None;
    }

    let is_disabled = candidate.problem_code == Some(CM_PROB_DISABLED_CODE);
    let is_started = !is_disabled
        && candidate
            .status_flags
            .is_some_and(|flags| (flags & DN_STARTED_MASK) != 0);
    let is_driver_missing = !is_disabled
        && (candidate
            .problem_code
            .is_some_and(is_driver_missing_problem_code)
            || (!in_bt_class && has_bt_compat && !is_started));

    let priority = if is_started && !is_disabled && !is_driver_missing {
        5
    } else if in_bt_class && !is_disabled && !is_driver_missing {
        4
    } else if is_driver_missing {
        3
    } else if is_disabled {
        2
    } else {
        1
    };

    Some((
        priority,
        BluetoothPnpStatus {
            device_present: true,
            device_name: candidate
                .device_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            status_flags: candidate.status_flags,
            problem_code: candidate.problem_code,
            is_started,
            is_disabled,
            is_driver_missing,
        },
    ))
}

/// Selects the most relevant physical/host Bluetooth PnP status from SetupAPI candidates.
/// Returns `device_present = false` when no candidate matches a physical Bluetooth controller.
pub fn select_best_bluetooth_pnp_device(
    candidates: &[BluetoothPnpRawCandidate],
) -> BluetoothPnpStatus {
    candidates
        .iter()
        .filter_map(evaluate_bluetooth_pnp_candidate)
        .max_by_key(|(priority, status)| {
            (
                *priority,
                status.device_name.is_some(),
                status.problem_code.is_some(),
            )
        })
        .map(|(_, status)| status)
        .unwrap_or_default()
}
