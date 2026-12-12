#![cfg(windows)]

use crate::database::{
    is_known_usb_wifi_or_modeswitch, lookup_exact, BusType, HardwareId, SupportTier,
    ValidationStatus,
};
use crate::error::DiagError;
use crate::probe::{
    classify_virtual_adapter_conflict_with_context, current_utc_timestamp, dedup_raw_adapters,
    format_ble_no_adapter_error, is_bluetooth_compatible_id, is_virtual_wireless_miniport,
    select_best_bluetooth_pnp_device, BleCapabilities, BluetoothPnpRawCandidate,
    BluetoothPnpStatus, BluetoothServiceStartType, HostMetadata, OsInfo, RawAdapter,
    RawSystemSnapshot, SecurityEnvironment, TelemetrySnapshot, VirtualAdapterConflict,
    BLUETOOTH_CLASS_GUID_STR,
};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt;
use std::sync::OnceLock;
use windows::core::{w, PCWSTR};
use windows::Devices::Bluetooth::BluetoothAdapter;
use windows::Devices::Radios::{Radio, RadioKind, RadioState};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
    SetupDiGetDevicePropertyW, SetupDiGetDeviceRegistryPropertyW, DIGCF_ALLCLASSES,
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, GUID_DEVCLASS_NET, GUID_DEVCLASS_USB, HDEVINFO,
    SETUP_DI_GET_CLASS_DEVS_FLAGS, SETUP_DI_REGISTRY_PROPERTY, SPDRP_CLASSGUID,
    SPDRP_COMPATIBLEIDS, SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME, SPDRP_HARDWAREID, SPDRP_MFG,
    SP_DEVINFO_DATA,
};
use windows::Win32::Devices::Properties::{
    DEVPKEY_Device_DevNodeStatus, DEVPKEY_Device_DriverProvider, DEVPKEY_Device_DriverVersion,
    DEVPKEY_Device_InstanceId, DEVPKEY_Device_ProblemCode, DEVPROPTYPE,
};
use windows::Win32::Foundation::{
    CloseHandle, DEVPROPKEY, ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE, LUID, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IF_TYPE_IEEE80211, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::Security::{
    GetTokenInformation, LookupPrivilegeValueW, TokenElevation, TokenPrivileges,
    LUID_AND_ATTRIBUTES, SE_LOCK_MEMORY_NAME, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Com::CoIncrementMTAUsage;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_AUTO_START, SERVICE_BOOT_START,
    SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_PAUSED, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_SYSTEM_START,
};
use windows::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct HKeyGuard(HKEY);
impl Drop for HKeyGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was successfully opened by `RegOpenKeyExW`.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

struct DevInfoGuard(HDEVINFO);
impl Drop for DevInfoGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid device info set returned by `SetupDiGetClassDevsW`.
        unsafe {
            let _ = SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 kernel handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct ScHandleGuard(SC_HANDLE);
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned service control manager / service handle.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// Keeps a process-wide COM multi-threaded apartment alive for WinRT `FactoryCache` calls.
///
/// Calling `CoInitializeEx` + `CoUninitialize` around `BluetoothAdapter::GetDefaultAsync()`
/// tears down the process MTA when no other MTA thread is active and unloads
/// `Windows.Devices.Bluetooth.dll`, leaving `windows-core`'s static `FactoryCache` holding a
/// dangling vtable pointer that crashes (`0xc0000005`) on the very next diagnostics probe.
fn ensure_com_mta() -> Result<(), String> {
    static MTA_INIT: OnceLock<Result<(), String>> = OnceLock::new();
    MTA_INIT
        .get_or_init(|| {
            // SAFETY: `CoIncrementMTAUsage` initializes/increments process-wide COM MTA usage
            // and returns an opaque cookie intentionally kept alive for the process lifetime.
            unsafe { CoIncrementMTAUsage() }
                .map(|_| ())
                .map_err(|e| format!("CoIncrementMTAUsage failed: {e}"))
        })
        .clone()
}

/// Collect a full Windows system diagnostic snapshot using read-only, unprivileged Win32 & WinRT APIs.
pub fn probe_windows_system() -> Result<RawSystemSnapshot, DiagError> {
    // Open a single read-only SCM handle shared across JustDropService & bthserv checks.
    let scm = open_scm_connect();
    let scm_handle = scm.as_ref().map(|g| g.0);

    let os = probe_os_info();
    let (ip_map, conflicting_virtual_adapters) = probe_ip_helper(scm_handle);
    let mut adapters = probe_setupapi_adapters(&ip_map);

    // Deduplicate any adapter enumerated across NET, USB, and UMDF 2 regproxy device interfaces.
    dedup_raw_adapters(&mut adapters);

    let ble = probe_ble_capabilities_with_scm(scm_handle);
    let security = probe_security_environment(scm_handle);
    let host = probe_host_metadata();

    Ok(RawSystemSnapshot {
        collected_at_utc: current_utc_timestamp(),
        os,
        adapters,
        ble,
        conflicting_virtual_adapters,
        security,
        host,
        telemetry: TelemetrySnapshot::default(),
    })
}

/// Fast read-only BLE-only capability probe (skips SetupAPI NICs, IP Helper, and OS registry).
pub fn probe_ble_capabilities_only() -> BleCapabilities {
    let scm = open_scm_connect();
    probe_ble_capabilities_with_scm(scm.as_ref().map(|g| g.0))
}

/// Standard Windows `GUID_DEVCLASS_BLUETOOTH` (`{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}`).
const GUID_DEVCLASS_BLUETOOTH: windows::core::GUID =
    windows::core::GUID::from_u128(0xe0cb_f06c_cd8b_4647_bb8a_263b_43f0_f974);

/// Fast targeted SetupAPI presence check for a cached adapter hardware ID.
///
/// Avoids `DIGCF_ALLCLASSES`, `GetAdaptersAddresses`, and WinRT `BluetoothAdapter` entirely.
/// For cached PCIe adapters, also quickly inspects `GUID_DEVCLASS_NET` and
/// `GUID_DEVCLASS_USBDEVICE` so plugging in a higher-priority Tier 1 USB dongle invalidates
/// the PCIe cache automatically.
pub fn fast_check_adapter_present(hardware_id: &str, is_pcie: bool) -> Option<bool> {
    let target = HardwareId::parse(hardware_id)?;
    let target_ven = target.vendor_id();
    let target_dev = target.device_id();
    let target_bus = target.bus();

    let mut found_target = false;
    let check_set = |guid: &windows::core::GUID,
                     flags: SETUP_DI_GET_CLASS_DEVS_FLAGS,
                     is_regproxy_iface: bool,
                     detect_new_tier1_usb: bool,
                     found: &mut bool|
     -> bool {
        let Ok(dev_info) = (unsafe { SetupDiGetClassDevsW(Some(guid), None, None, flags) }) else {
            return false;
        };
        let _guard = DevInfoGuard(dev_info);
        let mut index = 0u32;
        loop {
            let mut dev_data = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if unsafe { SetupDiEnumDeviceInfo(dev_info, index, &mut dev_data) }.is_err() {
                break;
            }
            index += 1;

            let hw_ids = get_reg_multi_sz(dev_info, &dev_data, SPDRP_HARDWAREID);
            let Some(parsed) = HardwareId::parse_best(hw_ids.iter().map(String::as_str)) else {
                continue;
            };

            let enabled = is_devnode_enabled(dev_info, &dev_data, is_regproxy_iface);
            if !enabled {
                continue;
            }

            if detect_new_tier1_usb
                && parsed.bus() == BusType::Usb
                && lookup_exact(&parsed).is_some_and(|e| {
                    e.tier == SupportTier::Tier1
                        && !e.needs_modeswitch
                        && matches!(
                            e.validation,
                            ValidationStatus::HardwareVerified | ValidationStatus::BringupReady
                        )
                })
            {
                // A ready Tier 1 USB dongle is present; invalidate cached PCIe choice!
                return true;
            }

            if parsed.bus() == target_bus
                && parsed.vendor_id() == target_ven
                && parsed.device_id() == target_dev
            {
                *found = true;
                if !detect_new_tier1_usb {
                    return false;
                }
            }
        }
        false
    };

    if is_pcie {
        // 1. Check regproxy interface first (already bound PCIe NIC lives in Class=System).
        let _ = check_set(
            &GUID_DEVINTERFACE_JUSTDROP_REGPROXY,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            true,
            false,
            &mut found_target,
        );
        // 2. Check GUID_DEVCLASS_NET (OEM PCIe NIC or newly plugged USB NIC).
        if check_set(
            &GUID_DEVCLASS_NET,
            DIGCF_PRESENT,
            false,
            true,
            &mut found_target,
        ) {
            return Some(false);
        }
        // 3. Check GUID_DEVCLASS_USBDEVICE (WinUSB-bound Tier 1 USB dongle).
        if check_set(
            &GUID_DEVCLASS_USBDEVICE,
            DIGCF_PRESENT,
            false,
            true,
            &mut found_target,
        ) {
            return Some(false);
        }
        Some(found_target)
    } else {
        for guid in [
            &GUID_DEVCLASS_USBDEVICE,
            &GUID_DEVCLASS_NET,
            &GUID_DEVCLASS_USB,
        ] {
            let _ = check_set(guid, DIGCF_PRESENT, false, false, &mut found_target);
            if found_target {
                return Some(true);
            }
        }
        Some(false)
    }
}

fn is_devnode_enabled(
    dev_info: HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
    default_if_unknown: bool,
) -> bool {
    let devnode_status = get_devprop_u32(dev_info, dev_data, &DEVPKEY_Device_DevNodeStatus);
    let problem_code = get_devprop_u32(dev_info, dev_data, &DEVPKEY_Device_ProblemCode);
    let has_blocking_problem = problem_code == Some(CM_PROB_DISABLED)
        || (devnode_status.is_some_and(|s| (s & DN_HAS_PROBLEM) != 0)
            && problem_code.is_some_and(|p| p != 0));
    if has_blocking_problem {
        false
    } else if let Some(status) = devnode_status {
        (status & DN_STARTED) != 0
    } else {
        default_if_unknown
    }
}

fn probe_os_info() -> OsInfo {
    let mut product_name = String::from("Windows");
    let mut major = 10u32;
    let mut minor = 0u32;
    let mut build = 0u32;
    let mut display_version = None;

    let mut key = HKEY::default();
    // SAFETY: Read-only query of `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            Some(0),
            KEY_READ,
            &mut key,
        )
    };

    if open_res == ERROR_SUCCESS {
        let _guard = HKeyGuard(key);

        if let Some(val) = query_reg_dword(key, w!("CurrentMajorVersionNumber")) {
            major = val;
        }
        if let Some(val) = query_reg_dword(key, w!("CurrentMinorVersionNumber")) {
            minor = val;
        }
        if let Some(val) = query_reg_string(key, w!("CurrentBuildNumber")) {
            if let Ok(parsed) = val.trim().parse::<u32>() {
                build = parsed;
            }
        }
        if let Some(val) = query_reg_string(key, w!("ProductName")) {
            product_name = normalize_windows_product_name(val, build);
        }
        display_version = query_reg_string(key, w!("DisplayVersion"))
            .or_else(|| query_reg_string(key, w!("ReleaseId")));
    }

    OsInfo {
        platform: "windows".into(),
        product_name,
        major,
        minor,
        build,
        display_version,
        arch: std::env::consts::ARCH.to_string(),
    }
}

fn normalize_windows_product_name(raw: String, build: u32) -> String {
    if build >= 22000 && raw.starts_with("Windows 10") {
        raw.replacen("Windows 10", "Windows 11", 1)
    } else {
        raw
    }
}

fn query_reg_dword(key: HKEY, name: PCWSTR) -> Option<u32> {
    let mut value_type = REG_VALUE_TYPE::default();
    let mut data = 0u32;
    let mut data_len = std::mem::size_of::<u32>() as u32;
    // SAFETY: Buffer points to valid 4-byte `u32` storage.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut value_type),
            Some((&mut data as *mut u32).cast::<u8>()),
            Some(&mut data_len),
        )
    };
    if status == ERROR_SUCCESS && value_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

fn query_reg_string(key: HKEY, name: PCWSTR) -> Option<String> {
    let mut value_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    // SAFETY: Query required buffer length first.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut value_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS || value_type != REG_SZ || byte_len == 0 {
        return None;
    }

    let word_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; word_len];
    let mut actual_len = (buf.len() * 2) as u32;
    // SAFETY: Buffer is sized to `actual_len` bytes for UTF-16 registry string.
    let status = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut value_type),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut actual_len),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    Some(utf16_z_to_string(&buf))
}

#[derive(Debug, Default, Clone)]
struct IpAdapterRuntimeInfo {
    is_wireless: bool,
    is_up: bool,
    mac_address: Option<String>,
    ipv4_addresses: Vec<String>,
    ipv6_addresses: Vec<String>,
}

fn probe_ip_helper(
    scm: Option<SC_HANDLE>,
) -> (
    HashMap<String, IpAdapterRuntimeInfo>,
    Vec<VirtualAdapterConflict>,
) {
    let mut map = HashMap::new();
    let mut conflicts = Vec::new();

    const MAX_IP_HELPER_ATTEMPTS: usize = 4;

    let mut buf_len = 16 * 1024u32;
    let mut buf = vec![0u64; (buf_len as usize).div_ceil(std::mem::size_of::<u64>())];

    let mut status = ERROR_BUFFER_OVERFLOW;
    for _ in 0..MAX_IP_HELPER_ATTEMPTS {
        let mut capacity_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
        // SAFETY: `buf` is 8-byte aligned writable memory of `capacity_bytes` bytes.
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut capacity_bytes,
            )
        };
        status = WIN32_ERROR(code);
        buf_len = capacity_bytes;
        if status == ERROR_BUFFER_OVERFLOW && buf_len > 0 {
            let words = (buf_len as usize).div_ceil(std::mem::size_of::<u64>());
            buf.resize(words, 0);
            continue;
        }
        break;
    }

    if status != ERROR_SUCCESS
        || (buf_len as usize) < std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>()
    {
        return (map, conflicts);
    }

    let justdrop_session_active = is_justdrop_radio_session_active(scm);
    let mut current = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !current.is_null() {
        // SAFETY: `current` points within `buf` populated by `GetAdaptersAddresses`.
        let adapter = unsafe { &*current };
        let friendly = pwstr_to_string(adapter.FriendlyName);
        let description = pwstr_to_string(adapter.Description);
        let adapter_guid = pstr_to_string(adapter.AdapterName);
        let is_up = adapter.OperStatus == IfOperStatusUp;
        let is_wireless = adapter.IfType == IF_TYPE_IEEE80211;

        // Detect only genuinely conflicting AWDL / AirDrop virtual adapters:
        // ignore common VPN Wintun adapters AND ignore JustDrop's own actively running `awdl0`.
        let is_own_guid =
            adapter_guid.eq_ignore_ascii_case("{9F2B7C41-8E13-4D6A-A52C-3B8E9D0F1A75}");
        let skip_own_active = justdrop_session_active && is_up && is_own_guid;
        if !skip_own_active {
            if let Some(conflict) = classify_virtual_adapter_conflict_with_context(
                &friendly,
                &description,
                is_up,
                justdrop_session_active,
            ) {
                conflicts.push(conflict);
            }
        }

        let mac_address = if adapter.PhysicalAddressLength == 6 {
            let m = &adapter.PhysicalAddress[..6];
            Some(format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            ))
        } else {
            None
        };

        let mut ipv4_addresses = Vec::new();
        let mut ipv6_addresses = Vec::new();
        let mut unicast = adapter.FirstUnicastAddress;
        while !unicast.is_null() {
            // SAFETY: Linked list entries reside inside `buf`.
            let entry = unsafe { &*unicast };
            let sa = entry.Address.lpSockaddr;
            let sa_len = entry.Address.iSockaddrLength.max(0) as usize;
            if !sa.is_null() && sa_len >= std::mem::size_of::<u16>() {
                // SAFETY: Reading `sa_family` from valid `SOCKADDR`.
                let family = unsafe { std::ptr::read_unaligned(sa).sa_family };
                if family == AF_INET && sa_len >= std::mem::size_of::<SOCKADDR_IN>() {
                    // SAFETY: Family and length verified for `SOCKADDR_IN`.
                    let sin = unsafe { std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN>()) };
                    let bytes = unsafe { sin.sin_addr.S_un.S_un_b };
                    let ip = Ipv4Addr::new(bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4);
                    ipv4_addresses.push(ip.to_string());
                } else if family == AF_INET6 && sa_len >= std::mem::size_of::<SOCKADDR_IN6>() {
                    // SAFETY: Family and length verified for `SOCKADDR_IN6`.
                    let sin6 = unsafe { std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN6>()) };
                    let octets = unsafe { sin6.sin6_addr.u.Byte };
                    let ip = Ipv6Addr::from(octets);
                    ipv6_addresses.push(ip.to_string());
                }
            }
            unicast = entry.Next;
        }

        let info = IpAdapterRuntimeInfo {
            is_wireless,
            is_up,
            mac_address,
            ipv4_addresses,
            ipv6_addresses,
        };
        if !description.is_empty() {
            map.insert(description.to_ascii_lowercase(), info.clone());
        }
        if !friendly.is_empty() {
            map.insert(friendly.to_ascii_lowercase(), info);
        }

        current = adapter.Next;
    }

    (map, conflicts)
}

/// Standard Windows `GUID_DEVCLASS_USBDEVICE` (`{88BAE032-5A81-49F0-BC3D-A4FF138216D6}`).
///
/// Tier 1 USB Wi-Fi adapters bound to Microsoft WinUSB (e.g., via Zadig or WCID) move out of
/// `GUID_DEVCLASS_NET` into `Universal Serial Bus devices` (`GUID_DEVCLASS_USBDEVICE`), so
/// enumerating this class ensures WinUSB-ready dongles remain visible in `justdrop diag`.
const GUID_DEVCLASS_USBDEVICE: windows::core::GUID =
    windows::core::GUID::from_u128(0x88ba_e032_5a81_49f0_bc3d_a4ff_1382_16d6);

/// Windows SetupAPI `DN_STARTED` flag in `DEVPKEY_Device_DevNodeStatus`.
const DN_STARTED: u32 = 0x0000_0008;

/// Windows SetupAPI `DN_HAS_PROBLEM` flag in `DEVPKEY_Device_DevNodeStatus`.
const DN_HAS_PROBLEM: u32 = 0x0000_0400;

/// Windows Configuration Manager `CM_PROB_DISABLED` (Device Manager disabled device).
const CM_PROB_DISABLED: u32 = 22;

/// Windows UMDF 2 `regproxy` device interface GUID (`{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}`).
///
/// When a Tier 2 PCIe Wi-Fi adapter (e.g. Realtek RTL8852CE) is bound to `JustDrop PCIe RegProxy`,
/// Windows moves it out of `GUID_DEVCLASS_NET` into `Class=System`. Enumerating this device
/// interface ensures diagnostics and preflight continue to detect it as Tier 2 Ready.
const GUID_DEVINTERFACE_JUSTDROP_REGPROXY: windows::core::GUID = windows::core::GUID {
    data1: 0x8B6E_4A10,
    data2: 0x3C7D,
    data3: 0x4E5F,
    data4: [0x9A, 0x2B, 0x1C, 0x0D, 0x8E, 0x7F, 0x6A, 0x52],
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnumerateMode {
    NetClass,
    UsbClass,
    RegProxyInterface,
}

fn probe_setupapi_adapters(ip_map: &HashMap<String, IpAdapterRuntimeInfo>) -> Vec<RawAdapter> {
    let mut adapters = Vec::new();
    let mut seen_instance_ids = HashSet::new();
    enumerate_device_set(
        &GUID_DEVCLASS_NET,
        DIGCF_PRESENT,
        EnumerateMode::NetClass,
        ip_map,
        &mut seen_instance_ids,
        &mut adapters,
    );
    enumerate_device_set(
        &GUID_DEVCLASS_USB,
        DIGCF_PRESENT,
        EnumerateMode::UsbClass,
        ip_map,
        &mut seen_instance_ids,
        &mut adapters,
    );
    enumerate_device_set(
        &GUID_DEVCLASS_USBDEVICE,
        DIGCF_PRESENT,
        EnumerateMode::UsbClass,
        ip_map,
        &mut seen_instance_ids,
        &mut adapters,
    );
    enumerate_device_set(
        &GUID_DEVINTERFACE_JUSTDROP_REGPROXY,
        DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        EnumerateMode::RegProxyInterface,
        ip_map,
        &mut seen_instance_ids,
        &mut adapters,
    );
    adapters
}

fn enumerate_device_set(
    guid: &windows::core::GUID,
    flags: SETUP_DI_GET_CLASS_DEVS_FLAGS,
    mode: EnumerateMode,
    ip_map: &HashMap<String, IpAdapterRuntimeInfo>,
    seen_instance_ids: &mut HashSet<String>,
    out: &mut Vec<RawAdapter>,
) {
    // SAFETY: Read-only SetupAPI enumeration of currently present devices/interfaces.
    let dev_info = unsafe { SetupDiGetClassDevsW(Some(guid), None, None, flags) };
    let Ok(dev_info) = dev_info else {
        return;
    };
    let _guard = DevInfoGuard(dev_info);

    let mut index = 0u32;
    loop {
        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `dev_data.cbSize` is initialized and `dev_info` is valid.
        if unsafe { SetupDiEnumDeviceInfo(dev_info, index, &mut dev_data) }.is_err() {
            break;
        }
        index += 1;

        let instance_id = get_devprop_string(dev_info, &dev_data, &DEVPKEY_Device_InstanceId)
            .map(|id| id.to_ascii_uppercase());
        if let Some(ref inst) = instance_id {
            if seen_instance_ids.contains(inst) {
                continue;
            }
        }

        let hardware_ids = get_reg_multi_sz(dev_info, &dev_data, SPDRP_HARDWAREID);
        if hardware_ids.is_empty() {
            continue;
        }
        let parsed = HardwareId::parse_best(hardware_ids.iter().map(String::as_str));

        let friendly_name = get_reg_sz(dev_info, &dev_data, SPDRP_FRIENDLYNAME)
            .or_else(|| get_reg_sz(dev_info, &dev_data, SPDRP_DEVICEDESC))
            .unwrap_or_default();
        let description = get_reg_sz(dev_info, &dev_data, SPDRP_DEVICEDESC);
        let manufacturer = get_reg_sz(dev_info, &dev_data, SPDRP_MFG);
        let driver_version = get_devprop_string(dev_info, &dev_data, &DEVPKEY_Device_DriverVersion);
        let driver_provider =
            get_devprop_string(dev_info, &dev_data, &DEVPKEY_Device_DriverProvider);

        // For GUID_DEVCLASS_USB, keep only known USB Wi-Fi / pre-modeswitch dongles or wireless-named USB devices
        // so mice, keyboards, hubs, and audio dongles are not reported as Wi-Fi hardware.
        if mode == EnumerateMode::UsbClass {
            let is_known_usb = parsed.as_ref().is_some_and(is_known_usb_wifi_or_modeswitch);
            let name_hint = looks_wireless_name(&friendly_name)
                || description.as_deref().is_some_and(looks_wireless_name);
            if !is_known_usb && !name_hint {
                continue;
            }
        }

        let ip_info = description
            .as_deref()
            .and_then(|d| ip_map.get(&d.to_ascii_lowercase()))
            .or_else(|| ip_map.get(&friendly_name.to_ascii_lowercase()));

        let is_known_catalog = parsed.as_ref().and_then(lookup_exact).is_some();
        let is_regproxy = mode == EnumerateMode::RegProxyInterface;

        // Skip Windows software/virtual miniports (such as Microsoft Wi-Fi Direct Virtual Adapter
        // `vwifimp_wfd`, Hosted Network, WAN Miniport, etc.) even when IP Helper reports
        // `IF_TYPE_IEEE80211`.
        if !is_regproxy
            && is_virtual_wireless_miniport(&friendly_name, description.as_deref(), &hardware_ids)
        {
            continue;
        }

        let is_wireless = is_regproxy
            || is_known_catalog
            || ip_info.is_some_and(|i| i.is_wireless)
            || looks_wireless_name(&friendly_name)
            || description.as_deref().is_some_and(looks_wireless_name);

        // Skip virtual miniports (WAN Miniport, Hyper-V, Bluetooth PAN, etc.) that are neither
        // PCI/USB wireless devices nor known catalog adapters.
        if parsed.is_none() && !is_wireless {
            continue;
        }

        let bus_hint = parsed.as_ref().map_or(
            if is_regproxy {
                BusType::Pci
            } else {
                BusType::Unknown
            },
            HardwareId::bus,
        );

        if let Some(inst) = instance_id {
            seen_instance_ids.insert(inst);
        }

        // Determine actual Device Manager enabled state from live PnP DevNodeStatus & ProblemCode
        // rather than `ip_info.is_none_or(...)` (which falsely treated disabled NICs as enabled).
        let is_enabled = is_devnode_enabled(
            dev_info,
            &dev_data,
            ip_info.is_some_and(|i| i.is_up) || is_regproxy || bus_hint == BusType::Usb,
        );

        out.push(RawAdapter {
            friendly_name,
            description,
            manufacturer,
            hardware_ids,
            driver_version,
            driver_provider,
            bus_hint,
            is_present: true,
            is_enabled,
            is_wireless,
            mac_address: ip_info.and_then(|i| i.mac_address.clone()),
            ipv4_addresses: ip_info.map_or_else(Vec::new, |i| i.ipv4_addresses.clone()),
            ipv6_addresses: ip_info.map_or_else(Vec::new, |i| i.ipv6_addresses.clone()),
            connected_ssid: None,
        });
    }
}

fn looks_wireless_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("virtual")
        || lower.contains("wan miniport")
        || lower.contains("bluetooth")
        || lower.contains("loopback")
        || lower.contains("wintun")
        || lower.contains("tailscale")
        || lower.contains("wireguard")
        || lower.contains("zerotier")
    {
        return false;
    }
    lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wireless")
        || lower.contains("wlan")
        || lower.contains("802.11")
        || lower.contains("fastconnect")
        || lower.contains("rtl8812")
        || lower.contains("rtl8912")
        || lower.contains("ax200")
        || lower.contains("ax201")
        || lower.contains("ax210")
        || lower.contains("ax211")
        || lower.contains("be200")
        || lower.contains("be201")
}

/// Reads raw bytes from a SetupAPI query using a 512-byte stack buffer first to cut
/// Win32 kernel calls in half for typical property values, falling back to a single heap
/// allocation only when the property exceeds 512 bytes.
fn read_setupapi_utf16<F>(mut query: F) -> Option<Vec<u16>>
where
    F: FnMut(Option<&mut [u8]>, &mut u32) -> bool,
{
    let mut stack = [0u8; 512];
    let mut required = 0u32;
    if query(Some(&mut stack), &mut required) {
        let len = (required as usize).min(stack.len());
        return Some(bytes_to_utf16_le(&stack[..len]));
    }
    if required == 0 || (required as usize) <= stack.len() {
        return None;
    }
    let mut heap = vec![0u8; required as usize];
    let mut actual = 0u32;
    if !query(Some(&mut heap), &mut actual) {
        return None;
    }
    let len = if actual > 0 {
        (actual as usize).min(heap.len())
    } else {
        heap.len()
    };
    Some(bytes_to_utf16_le(&heap[..len]))
}

fn bytes_to_utf16_le(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

fn get_reg_sz(
    dev_info: HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
    prop: SETUP_DI_REGISTRY_PROPERTY,
) -> Option<String> {
    let utf16 = read_setupapi_utf16(|buf, req| {
        unsafe { SetupDiGetDeviceRegistryPropertyW(dev_info, dev_data, prop, None, buf, Some(req)) }
            .is_ok()
    })?;
    let s = utf16_z_to_string(&utf16);
    (!s.is_empty()).then_some(s)
}

fn get_reg_multi_sz(
    dev_info: HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
    prop: SETUP_DI_REGISTRY_PROPERTY,
) -> Vec<String> {
    let Some(utf16) = read_setupapi_utf16(|buf, req| {
        unsafe { SetupDiGetDeviceRegistryPropertyW(dev_info, dev_data, prop, None, buf, Some(req)) }
            .is_ok()
    }) else {
        return Vec::new();
    };
    utf16
        .split(|&c| c == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| OsString::from_wide(slice).to_string_lossy().into_owned())
        .collect()
}

fn get_devprop_string(
    dev_info: HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
    key: &DEVPROPKEY,
) -> Option<String> {
    let utf16 = read_setupapi_utf16(|buf, req| {
        let mut prop_type = DEVPROPTYPE::default();
        unsafe {
            SetupDiGetDevicePropertyW(dev_info, dev_data, key, &mut prop_type, buf, Some(req), 0)
        }
        .is_ok()
    })?;
    let s = utf16_z_to_string(&utf16);
    (!s.is_empty()).then_some(s)
}

fn finalize_ble_capabilities(mut caps: BleCapabilities) -> BleCapabilities {
    caps.root_cause = Some(caps.classify_root_cause());
    caps
}

fn radio_state_to_str(state: RadioState) -> &'static str {
    match state {
        RadioState::On => "on",
        RadioState::Off => "off",
        RadioState::Disabled => "disabled",
        _ => "unknown",
    }
}

fn probe_bluetooth_radio_state_fallback() -> Option<String> {
    let radios = Radio::GetRadiosAsync().ok()?.join().ok()?;
    let mut best: Option<&'static str> = None;
    for radio in radios {
        if radio.Kind().ok() != Some(RadioKind::Bluetooth) {
            continue;
        }
        let state = radio
            .State()
            .ok()
            .map(radio_state_to_str)
            .unwrap_or("unknown");
        best = match (best, state) {
            (_, "on") => Some("on"),
            (Some("on"), _) => Some("on"),
            (None | Some("unknown"), "off" | "disabled") => Some(state),
            (Some("disabled"), "off") => Some("off"),
            (Some(prev), _) => Some(prev),
            (None, _) => Some(state),
        };
    }
    best.map(ToOwned::to_owned)
}

fn collect_bluetooth_pnp_candidates(
    class_guid_filter: Option<&windows::core::GUID>,
    flags: SETUP_DI_GET_CLASS_DEVS_FLAGS,
) -> Option<Vec<BluetoothPnpRawCandidate>> {
    // SAFETY: Read-only SetupAPI enumeration of present PnP devices.
    let dev_info = unsafe {
        SetupDiGetClassDevsW(class_guid_filter.map(std::ptr::from_ref), None, None, flags)
    }
    .ok()?;
    let _guard = DevInfoGuard(dev_info);

    let known_bt_class = class_guid_filter.is_some();
    let mut candidates = Vec::new();
    let mut index = 0u32;
    loop {
        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        if unsafe { SetupDiEnumDeviceInfo(dev_info, index, &mut dev_data) }.is_err() {
            break;
        }
        index += 1;

        let hardware_ids = get_reg_multi_sz(dev_info, &dev_data, SPDRP_HARDWAREID);
        let compatible_ids = if known_bt_class {
            Vec::new()
        } else {
            get_reg_multi_sz(dev_info, &dev_data, SPDRP_COMPATIBLEIDS)
        };
        let is_bt_compat = hardware_ids
            .iter()
            .chain(compatible_ids.iter())
            .any(|id| is_bluetooth_compatible_id(id));

        if !known_bt_class && !is_bt_compat {
            continue;
        }

        let class_guid = if known_bt_class {
            Some(format!("{{{BLUETOOTH_CLASS_GUID_STR}}}"))
        } else {
            get_reg_sz(dev_info, &dev_data, SPDRP_CLASSGUID)
        };
        let device_name = get_reg_sz(dev_info, &dev_data, SPDRP_FRIENDLYNAME)
            .or_else(|| get_reg_sz(dev_info, &dev_data, SPDRP_DEVICEDESC));
        let status_flags = get_devprop_u32(dev_info, &dev_data, &DEVPKEY_Device_DevNodeStatus);
        let problem_code = get_devprop_u32(dev_info, &dev_data, &DEVPKEY_Device_ProblemCode);

        candidates.push(BluetoothPnpRawCandidate {
            device_name,
            class_guid,
            hardware_ids,
            compatible_ids,
            status_flags,
            problem_code,
        });
    }
    Some(candidates)
}

fn probe_bluetooth_pnp_device() -> Option<BluetoothPnpStatus> {
    // Fast path: enumerate ONLY `GUID_DEVCLASS_BLUETOOTH` first so normal PCs skip a
    // full-machine `DIGCF_ALLCLASSES` PnP scan (~200+ unrelated devices).
    if let Some(bt_candidates) =
        collect_bluetooth_pnp_candidates(Some(&GUID_DEVCLASS_BLUETOOTH), DIGCF_PRESENT)
    {
        let best = select_best_bluetooth_pnp_device(&bt_candidates);
        if best.device_present {
            return Some(best);
        }
    }

    // Fallback: scan all present PnP classes ONLY when no physical Bluetooth class device was
    // found, so driverless/unknown USB BT radios (`USB\Class_E0&SubClass_01&Prot_01`) are detected.
    let all_candidates = collect_bluetooth_pnp_candidates(None, DIGCF_ALLCLASSES | DIGCF_PRESENT)?;
    Some(select_best_bluetooth_pnp_device(&all_candidates))
}

fn probe_ble_capabilities_with_scm(scm: Option<SC_HANDLE>) -> BleCapabilities {
    let (bluetooth_service_running, bluetooth_service_start_type, bluetooth_service_state) =
        query_bluetooth_service_info(scm);
    let pnp_device = probe_bluetooth_pnp_device();

    // Ensure a process-lifetime COM MTA exists before calling WinRT `FactoryCache` APIs.
    if let Err(err) = ensure_com_mta() {
        return finalize_ble_capabilities(BleCapabilities {
            bluetooth_service_running,
            bluetooth_service_start_type,
            bluetooth_service_state,
            pnp_device,
            probe_error: Some(format!("WinRT COM MTA unavailable: {err}")),
            ..BleCapabilities::default()
        });
    }

    let async_op = match BluetoothAdapter::GetDefaultAsync() {
        Ok(op) => op,
        Err(err) => {
            let radio_state = probe_bluetooth_radio_state_fallback();
            return finalize_ble_capabilities(BleCapabilities {
                bluetooth_service_running,
                bluetooth_service_start_type,
                bluetooth_service_state,
                pnp_device,
                radio_state,
                probe_error: Some(format!("WinRT BluetoothAdapter unavailable: {err}")),
                ..BleCapabilities::default()
            });
        }
    };

    let adapter = match async_op.join() {
        Ok(adapter) => adapter,
        Err(err) => {
            let radio_state = probe_bluetooth_radio_state_fallback();
            return finalize_ble_capabilities(BleCapabilities {
                bluetooth_service_running,
                bluetooth_service_start_type,
                bluetooth_service_state,
                pnp_device,
                radio_state,
                probe_error: Some(format_ble_no_adapter_error(err.code().0, &err.message())),
                ..BleCapabilities::default()
            });
        }
    };

    let is_low_energy_supported = adapter.IsLowEnergySupported().unwrap_or(false);
    let is_peripheral_role_supported = adapter.IsPeripheralRoleSupported().unwrap_or(false);
    let is_advertisement_offload_supported =
        adapter.IsAdvertisementOffloadSupported().unwrap_or(false);
    let adapter_name = adapter.DeviceId().ok().map(|s| s.to_string());

    let adapter_radio_state = adapter
        .GetRadioAsync()
        .ok()
        .and_then(|op| op.join().ok())
        .and_then(|radio| radio.State().ok())
        .map(|state| radio_state_to_str(state).to_string());

    let radio_state = match adapter_radio_state.as_deref() {
        Some("unknown") | None => probe_bluetooth_radio_state_fallback().or(adapter_radio_state),
        Some(_) => adapter_radio_state,
    };
    let is_radio_on = radio_state.as_deref() == Some("on");

    finalize_ble_capabilities(BleCapabilities {
        adapter_present: true,
        adapter_name,
        is_low_energy_supported,
        is_peripheral_role_supported,
        is_advertisement_offload_supported,
        is_radio_on,
        bluetooth_service_running,
        bluetooth_service_start_type,
        bluetooth_service_state,
        pnp_device,
        radio_state,
        root_cause: None,
        probe_error: None,
    })
}

fn get_devprop_u32(
    dev_info: HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
    key: &DEVPROPKEY,
) -> Option<u32> {
    let mut prop_type = DEVPROPTYPE::default();
    let mut buf = [0u8; 4];
    let mut required = 0u32;
    // SAFETY: `buf` is 4 bytes, matching `DEVPROP_TYPE_UINT32`.
    let ok = unsafe {
        SetupDiGetDevicePropertyW(
            dev_info,
            dev_data,
            key,
            &mut prop_type,
            Some(&mut buf),
            Some(&mut required),
            0,
        )
    };
    if ok.is_ok() && required == 4 {
        Some(u32::from_le_bytes(buf))
    } else {
        None
    }
}

fn open_scm_connect() -> Option<ScHandleGuard> {
    // SAFETY: Read-only SCM query (`SC_MANAGER_CONNECT`).
    unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
        .ok()
        .map(ScHandleGuard)
}

fn query_service_config_buf(svc: SC_HANDLE) -> Option<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: Measure required `QUERY_SERVICE_CONFIGW` buffer size.
    let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
    if (needed as usize) < std::mem::size_of::<QUERY_SERVICE_CONFIGW>() || needed > 64 * 1024 {
        return None;
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let cap = (buf.len() * std::mem::size_of::<u64>()) as u32;
    // SAFETY: `buf` is 8-byte aligned and sized >= `needed` bytes for `QUERY_SERVICE_CONFIGW`.
    unsafe {
        QueryServiceConfigW(
            svc,
            Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
            cap,
            &mut needed,
        )
    }
    .ok()?;
    Some(buf)
}

fn query_service_running(scm: Option<SC_HANDLE>, service_name: PCWSTR) -> Option<bool> {
    let scm = scm?;
    // SAFETY: Read-only query of the requested service on an open SCM handle.
    let svc = unsafe { OpenServiceW(scm, service_name, SERVICE_QUERY_STATUS) }.ok()?;
    let _svc_guard = ScHandleGuard(svc);
    let mut status = SERVICE_STATUS::default();
    // SAFETY: Valid `SERVICE_STATUS` out pointer.
    unsafe { QueryServiceStatus(svc, &mut status) }.ok()?;
    Some(status.dwCurrentState == SERVICE_RUNNING)
}

fn query_bluetooth_service_info(
    scm: Option<SC_HANDLE>,
) -> (
    Option<bool>,
    Option<BluetoothServiceStartType>,
    Option<String>,
) {
    let Some(scm) = scm else {
        return (None, None, None);
    };

    // Prefer `SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG`, falling back to `SERVICE_QUERY_STATUS`
    // if an unusually hardened ACL blocks config inspection.
    let (svc, can_query_config) = match unsafe {
        OpenServiceW(
            scm,
            w!("bthserv"),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    } {
        Ok(h) => (h, true),
        Err(_) => match unsafe { OpenServiceW(scm, w!("bthserv"), SERVICE_QUERY_STATUS) } {
            Ok(h) => (h, false),
            Err(_) => return (None, None, None),
        },
    };
    let _svc_guard = ScHandleGuard(svc);

    let mut status = SERVICE_STATUS::default();
    // SAFETY: Valid `SERVICE_STATUS` out pointer.
    let (running, state_str) = if unsafe { QueryServiceStatus(svc, &mut status) }.is_ok() {
        let state = match status.dwCurrentState {
            SERVICE_RUNNING => "running",
            SERVICE_STOPPED => "stopped",
            SERVICE_START_PENDING => "start_pending",
            SERVICE_STOP_PENDING => "stop_pending",
            SERVICE_PAUSED => "paused",
            _ => "unknown",
        };
        (
            Some(status.dwCurrentState == SERVICE_RUNNING),
            Some(state.to_string()),
        )
    } else {
        (None, None)
    };

    let start_type = if can_query_config {
        query_service_config_buf(svc).map(|buf| {
            // SAFETY: `query_service_config_buf` populated `QUERY_SERVICE_CONFIGW` at `buf`.
            let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
            match cfg.dwStartType {
                SERVICE_AUTO_START | SERVICE_BOOT_START | SERVICE_SYSTEM_START => {
                    BluetoothServiceStartType::Auto
                }
                SERVICE_DEMAND_START => BluetoothServiceStartType::Manual,
                SERVICE_DISABLED => BluetoothServiceStartType::Disabled,
                _ => BluetoothServiceStartType::Unknown,
            }
        })
    } else {
        None
    };

    (running, start_type, state_str)
}

fn is_justdrop_radio_session_active(scm: Option<SC_HANDLE>) -> bool {
    if query_service_running(scm, w!("JustDropService")) == Some(true) {
        return true;
    }
    let marker = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"))
        .join("JustDrop")
        .join("radio_takeover.marker.json");
    marker.is_file()
}

fn is_justdrop_service_local_system(scm: Option<SC_HANDLE>) -> bool {
    let Some(scm) = scm else {
        return false;
    };
    let Ok(svc) = (unsafe { OpenServiceW(scm, w!("JustDropService"), SERVICE_QUERY_CONFIG) })
    else {
        return false;
    };
    let _svc_guard = ScHandleGuard(svc);
    let Some(buf) = query_service_config_buf(svc) else {
        return false;
    };
    // SAFETY: `query_service_config_buf` populated `QUERY_SERVICE_CONFIGW` at `buf`.
    let cfg = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    let account = pwstr_to_string(cfg.lpServiceStartName);
    let trimmed = account.trim();
    trimmed.eq_ignore_ascii_case("LocalSystem")
        || trimmed.eq_ignore_ascii_case(r"NT AUTHORITY\LocalSystem")
        || trimmed.eq_ignore_ascii_case(r"NT AUTHORITY\SYSTEM")
}

fn probe_security_environment(scm: Option<SC_HANDLE>) -> SecurityEnvironment {
    let service_handles_lock_memory = is_justdrop_service_local_system(scm);

    let mut token = HANDLE::default();
    // SAFETY: Opening current process token with read-only `TOKEN_QUERY`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return SecurityEnvironment {
            se_lock_memory_privilege: service_handles_lock_memory,
            is_elevated: false,
        };
    }
    let _guard = HandleGuard(token);

    let token_has_lock_memory = has_token_privilege(token, SE_LOCK_MEMORY_NAME);
    let is_elevated = is_token_elevated(token);

    SecurityEnvironment {
        se_lock_memory_privilege: token_has_lock_memory || service_handles_lock_memory,
        is_elevated,
    }
}

fn has_token_privilege(token: HANDLE, privilege_name: PCWSTR) -> bool {
    let mut target_luid = LUID::default();
    // SAFETY: Read-only privilege LUID lookup.
    if unsafe { LookupPrivilegeValueW(None, privilege_name, &mut target_luid) }.is_err() {
        return false;
    }

    let mut required = 0u32;
    // SAFETY: First call queries required buffer size.
    let _ = unsafe { GetTokenInformation(token, TokenPrivileges, None, 0, &mut required) };
    if (required as usize) < std::mem::size_of::<u32>() {
        return false;
    }

    let words = (required as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
    let mut returned = 0u32;
    // SAFETY: `buf` is 8-byte aligned (>= align_of::<TOKEN_PRIVILEGES>()) with `buf_bytes` capacity.
    if unsafe {
        GetTokenInformation(
            token,
            TokenPrivileges,
            Some(buf.as_mut_ptr().cast()),
            buf_bytes,
            &mut returned,
        )
    }
    .is_err()
    {
        return false;
    }

    let returned_bytes = (returned as usize).min(buf.len() * std::mem::size_of::<u64>());
    let header_offset = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
    if returned_bytes < header_offset {
        return false;
    }

    // SAFETY: `buf` is 8-byte aligned and `returned_bytes >= offset_of!(TOKEN_PRIVILEGES, Privileges)`
    // (which includes the leading `PrivilegeCount: u32`).
    let privilege_count = unsafe { *(buf.as_ptr().cast::<u32>()) } as usize;
    let max_entries = (returned_bytes - header_offset) / std::mem::size_of::<LUID_AND_ATTRIBUTES>();
    let count = privilege_count.min(max_entries);
    if count == 0 {
        return false;
    }

    // SAFETY: `header_offset + count * size_of::<LUID_AND_ATTRIBUTES>() <= returned_bytes`
    // and `buf` is 8-byte aligned while `LUID_AND_ATTRIBUTES` is 4-byte aligned.
    let first = unsafe {
        buf.as_ptr()
            .cast::<u8>()
            .add(header_offset)
            .cast::<LUID_AND_ATTRIBUTES>()
    };
    let slice = unsafe { std::slice::from_raw_parts(first, count) };
    slice.iter().any(|entry| {
        entry.Luid.LowPart == target_luid.LowPart && entry.Luid.HighPart == target_luid.HighPart
    })
}

fn is_token_elevated(token: HANDLE) -> bool {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: `elevation` is valid `TOKEN_ELEVATION` storage.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

fn probe_host_metadata() -> HostMetadata {
    let hostname = query_computer_name().or_else(|| std::env::var("COMPUTERNAME").ok());
    let username = std::env::var("USERNAME").ok().filter(|s| !s.is_empty());

    HostMetadata {
        hostname,
        username,
        known_peers: Vec::new(),
        recent_files: Vec::new(),
        recent_ssids: Vec::new(),
    }
}

fn query_computer_name() -> Option<String> {
    let mut len = 0u32;
    // SAFETY: Query required UTF-16 buffer length.
    let _ = unsafe { GetComputerNameExW(ComputerNameDnsHostname, None, &mut len) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` is sized to `len` UTF-16 code units.
    let ok = unsafe {
        GetComputerNameExW(
            ComputerNameDnsHostname,
            Some(windows::core::PWSTR(buf.as_mut_ptr())),
            &mut len,
        )
    };
    if ok.is_err() {
        return None;
    }
    let s = utf16_z_to_string(&buf[..len as usize]);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .into_owned()
}

fn pwstr_to_string(ptr: windows::core::PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: `ptr` is a valid null-terminated UTF-16 string owned by the IP Helper / SCM buffer.
    unsafe { ptr.to_string().unwrap_or_default() }
}

fn pstr_to_string(ptr: windows::core::PSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: `ptr` is a valid null-terminated ASCII/ANSI string owned by the IP Helper buffer.
    unsafe { ptr.to_string().unwrap_or_default() }
}
