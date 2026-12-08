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

/// Bluetooth Low Energy capability snapshot (WinRT `BluetoothAdapter` + radio state).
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
    let mut seen_name_keys = Vec::<(Option<String>, String)>::new();
    let mut seen_pci_short_ids = Vec::<String>::new();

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
        if seen_name_keys.contains(&name_key) {
            return false;
        }
        seen_name_keys.push(name_key);
        if is_pci {
            if let Some(sid) = short_id {
                if !seen_pci_short_ids.contains(&sid) {
                    seen_pci_short_ids.push(sid);
                }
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
