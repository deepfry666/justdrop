//! Tier 2 (`RTL8852CE` / `RTL8852BE` / `RTL8922AE`) and experimental (`RTL8821AE`) PCIe Wi-Fi
//! adapter catalog and device path parsing.

use crate::abi::RegProxyDeviceInfo;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Realtek Semiconductor Corp. PCI Vendor ID.
pub const REALTEK_PCI_VENDOR_ID: u16 = 0x10EC;

/// Realtek RTL8852CE Wi-Fi 6E PCI Device ID (`10EC:C852`, hardware-verified primary target).
pub const RTL8852CE_PCI_DEVICE_ID: u16 = 0xC852;

/// Realtek RTL8852BE Wi-Fi 6 PCI Device ID (`10EC:B852`, bringup-ready AX-MAC V0 target).
pub const RTL8852BE_PCI_DEVICE_ID: u16 = 0xB852;

/// Realtek RTL8922AE Wi-Fi 7 PCI Device ID (`10EC:8922`, bringup-ready BE-MAC V2 target).
pub const RTL8922AE_PCI_DEVICE_ID: u16 = 0x8922;

/// Realtek RTL8821AE Wi-Fi 5 (802.11ac) PCI Device ID (`10EC:8821`, experimental `rtlwifi` backend).
pub const RTL8821AE_PCI_DEVICE_ID: u16 = 0x8821;

/// Hardware validation maturity tier for a supported PCIe chipset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChipSupportTier {
    /// Proven end-to-end on physical Windows hardware with live AWDL/AirDrop transfers (`RTL8852CE`).
    HardwareVerified,
    /// Table-driven register, descriptor, eFuse, and firmware profile ready for physical bring-up
    /// (`RTL8852BE`, `RTL8922AE`, experimental `RTL8821AE`).
    BringupReady,
}

impl ChipSupportTier {
    /// Returns a concise snake-case label (`"hardware_verified"` or `"bringup_ready"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwareVerified => "hardware_verified",
            Self::BringupReady => "bringup_ready",
        }
    }
}

impl fmt::Display for ChipSupportTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported Realtek PCIe Wi-Fi chipsets driven over UMDF 2 `regproxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PcieChipset {
    /// Realtek RTL8852CE (Wi-Fi 6E, 802.11ax, `10EC:C852`, hardware-verified primary Tier 2 target).
    Rtl8852ce,
    /// Realtek RTL8852BE (Wi-Fi 6, 802.11ax, `10EC:B852`, bringup-ready AX-MAC PCIe V0 target).
    Rtl8852be,
    /// Realtek RTL8922AE (Wi-Fi 7, 802.11be / 802.11ax compatible, `10EC:8922`, bringup-ready BE-MAC).
    Rtl8922ae,
    /// Realtek RTL8821AE (Wi-Fi 5, 802.11ac 1T1R, `10EC:8821`, experimental `rtlwifi` target).
    Rtl8821ae,
}

impl PcieChipset {
    /// Returns the canonical human-readable chipset identifier.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rtl8852ce => "RTL8852CE",
            Self::Rtl8852be => "RTL8852BE",
            Self::Rtl8922ae => "RTL8922AE",
            Self::Rtl8821ae => "RTL8821AE",
        }
    }

    /// Returns the upstream permissive driver family name (`"rtw89"` or `"rtlwifi"`).
    pub const fn family(self) -> &'static str {
        match self {
            Self::Rtl8852ce | Self::Rtl8852be | Self::Rtl8922ae => "rtw89",
            Self::Rtl8821ae => "rtlwifi",
        }
    }

    /// Returns the relative firmware file path expected under a firmware root directory.
    pub const fn firmware_rel_path(self) -> &'static str {
        match self {
            Self::Rtl8852ce => "rtw89/rtw8852c_fw-1.bin",
            Self::Rtl8852be => "rtw89/rtw8852b_fw-1.bin",
            Self::Rtl8922ae => "rtw89/rtw8922a_fw-4.bin",
            Self::Rtl8821ae => "rtlwifi/rtl8821aefw_29.bin",
        }
    }

    /// Returns the canonical `(vendor_id, device_id)` pair for this chipset.
    pub const fn default_pci_id(self) -> (u16, u16) {
        match self {
            Self::Rtl8852ce => (REALTEK_PCI_VENDOR_ID, RTL8852CE_PCI_DEVICE_ID),
            Self::Rtl8852be => (REALTEK_PCI_VENDOR_ID, RTL8852BE_PCI_DEVICE_ID),
            Self::Rtl8922ae => (REALTEK_PCI_VENDOR_ID, RTL8922AE_PCI_DEVICE_ID),
            Self::Rtl8821ae => (REALTEK_PCI_VENDOR_ID, RTL8821AE_PCI_DEVICE_ID),
        }
    }

    /// Returns `true` if this chipset supports 6 GHz operation (Wi-Fi 6E / Wi-Fi 7).
    pub const fn supports_6ghz(self) -> bool {
        matches!(self, Self::Rtl8852ce | Self::Rtl8922ae)
    }

    /// Returns `true` if this chipset supports Wi-Fi 7 (802.11be EHT) hardware features.
    pub const fn supports_eht(self) -> bool {
        matches!(self, Self::Rtl8922ae)
    }

    /// Returns whether this chipset is hardware-verified (`RTL8852CE`) or bringup-ready
    /// (`RTL8852BE`, `RTL8922AE`, experimental `RTL8821AE`).
    pub const fn support_tier(self) -> ChipSupportTier {
        match self {
            Self::Rtl8852ce => ChipSupportTier::HardwareVerified,
            Self::Rtl8852be | Self::Rtl8922ae | Self::Rtl8821ae => ChipSupportTier::BringupReady,
        }
    }

    /// Returns `true` if this chipset has been verified end-to-end on physical hardware.
    pub const fn is_hardware_verified(self) -> bool {
        matches!(self.support_tier(), ChipSupportTier::HardwareVerified)
    }

    /// Returns `true` when hardware DMA descriptors only accept 32-bit (`< 4 GiB`) bus addresses.
    pub const fn requires_32bit_dma(self) -> bool {
        matches!(self, Self::Rtl8821ae)
    }

    /// Returns `true` when this chipset is an experimental bring-up target rather than Tier 2.
    pub const fn is_experimental(self) -> bool {
        matches!(self, Self::Rtl8821ae)
    }
}

impl fmt::Display for PcieChipset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Static catalog entry describing a supported Realtek PCIe Wi-Fi adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PcieCatalogEntry {
    /// PCI Vendor ID.
    pub vendor_id: u16,
    /// PCI Device ID.
    pub device_id: u16,
    /// Associated chipset variant.
    pub chipset: PcieChipset,
    /// Hardware vendor display name.
    pub vendor_name: &'static str,
    /// Product description.
    pub product_name: &'static str,
    /// Wi-Fi generation label (e.g., `"Wi-Fi 6"`, `"Wi-Fi 6E"`, `"Wi-Fi 7"`).
    pub wifi_generation: &'static str,
    /// Hardware validation tier (`HardwareVerified` vs `BringupReady`).
    pub support_tier: ChipSupportTier,
}

/// Supported Tier 2 Realtek PCIe Wi-Fi adapter catalog (`RTL8852CE`, `RTL8852BE`, `RTL8922AE`).
pub const TIER2_PCIE_CATALOG: &[PcieCatalogEntry] = &[
    PcieCatalogEntry {
        vendor_id: REALTEK_PCI_VENDOR_ID,
        device_id: RTL8852CE_PCI_DEVICE_ID,
        chipset: PcieChipset::Rtl8852ce,
        vendor_name: "Realtek",
        product_name: "RTL8852CE Wi-Fi 6E 802.11ax PCIe Adapter",
        wifi_generation: "Wi-Fi 6E",
        support_tier: ChipSupportTier::HardwareVerified,
    },
    PcieCatalogEntry {
        vendor_id: REALTEK_PCI_VENDOR_ID,
        device_id: RTL8852BE_PCI_DEVICE_ID,
        chipset: PcieChipset::Rtl8852be,
        vendor_name: "Realtek",
        product_name: "RTL8852BE Wi-Fi 6 802.11ax PCIe Adapter",
        wifi_generation: "Wi-Fi 6",
        support_tier: ChipSupportTier::BringupReady,
    },
    PcieCatalogEntry {
        vendor_id: REALTEK_PCI_VENDOR_ID,
        device_id: RTL8922AE_PCI_DEVICE_ID,
        chipset: PcieChipset::Rtl8922ae,
        vendor_name: "Realtek",
        product_name: "RTL8922AE Wi-Fi 7 802.11be PCIe Adapter",
        wifi_generation: "Wi-Fi 7",
        support_tier: ChipSupportTier::BringupReady,
    },
];

/// Experimental legacy Realtek PCIe Wi-Fi adapter catalog (`RTL8821AE`).
pub const EXPERIMENTAL_PCIE_CATALOG: &[PcieCatalogEntry] = &[PcieCatalogEntry {
    vendor_id: REALTEK_PCI_VENDOR_ID,
    device_id: RTL8821AE_PCI_DEVICE_ID,
    chipset: PcieChipset::Rtl8821ae,
    vendor_name: "Realtek",
    product_name: "RTL8821AE Wi-Fi 5 802.11ac PCIe Adapter (Experimental)",
    wifi_generation: "Wi-Fi 5",
    support_tier: ChipSupportTier::BringupReady,
}];

/// Looks up a PCI `(vendor_id, device_id)` pair in [`TIER2_PCIE_CATALOG`] and
/// [`EXPERIMENTAL_PCIE_CATALOG`].
pub fn lookup_pcie_device(vendor_id: u16, device_id: u16) -> Option<&'static PcieCatalogEntry> {
    TIER2_PCIE_CATALOG
        .iter()
        .chain(EXPERIMENTAL_PCIE_CATALOG.iter())
        .find(|entry| entry.vendor_id == vendor_id && entry.device_id == device_id)
}

/// Parses `(vendor_id, device_id)` from a Windows PCI device interface path or hardware ID
/// (case-insensitive, e.g. `\\?\pci#ven_10ec&dev_c852&subsys_...` or `PCI\VEN_10EC&DEV_8922`).
pub fn parse_pci_ven_dev_from_path(path: &str) -> Option<(u16, u16)> {
    let upper = path.to_ascii_uppercase();
    let vendor_id = extract_hex4(&upper, "VEN_")?;
    let device_id = extract_hex4(&upper, "DEV_")?;
    Some((vendor_id, device_id))
}

fn extract_hex4(haystack: &str, prefix: &str) -> Option<u16> {
    let idx = haystack.find(prefix)?;
    let rest = &haystack[idx + prefix.len()..];
    let hex: String = rest
        .chars()
        .take(4)
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hex.len() != 4 {
        return None;
    }
    u16::from_str_radix(&hex, 16).ok()
}

/// Discovered PCIe Wi-Fi adapter bound to `justdrop-regproxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieDeviceInfo {
    /// PCI Vendor ID.
    pub vendor_id: u16,
    /// PCI Device ID.
    pub device_id: u16,
    /// PCI Subsystem Vendor ID (`0` if unavailable before open).
    pub subsystem_vendor_id: u16,
    /// PCI Subsystem Device ID (`0` if unavailable before open).
    pub subsystem_device_id: u16,
    /// PCI Revision ID.
    pub revision_id: u8,
    /// Primary BAR index exposed by `regproxy`.
    pub bar_index: u8,
    /// Mapped BAR length in bytes.
    pub bar_length: u64,
    /// Matched Tier 2 chipset.
    pub chipset: PcieChipset,
    /// Vendor name from catalog.
    pub vendor_name: String,
    /// Product name from catalog.
    pub product_name: String,
    /// Windows UMDF `regproxy` device interface path (or mock identifier).
    pub device_path: String,
}

impl PcieDeviceInfo {
    /// Constructs a [`PcieDeviceInfo`] from a matched `(vendor_id, device_id)` and device path.
    pub fn from_pci_id(vendor_id: u16, device_id: u16, device_path: String) -> Option<Self> {
        let entry = lookup_pcie_device(vendor_id, device_id)?;
        Some(Self {
            vendor_id,
            device_id,
            subsystem_vendor_id: 0,
            subsystem_device_id: 0,
            revision_id: 0,
            bar_index: 2,
            bar_length: 0x10000,
            chipset: entry.chipset,
            vendor_name: entry.vendor_name.to_string(),
            product_name: entry.product_name.to_string(),
            device_path,
        })
    }

    /// Constructs a [`PcieDeviceInfo`] enriched with live [`RegProxyDeviceInfo`] fields.
    pub fn from_regproxy_info(info: &RegProxyDeviceInfo, device_path: String) -> Option<Self> {
        let entry = lookup_pcie_device(info.vendor_id, info.device_id)?;
        Some(Self {
            vendor_id: info.vendor_id,
            device_id: info.device_id,
            subsystem_vendor_id: info.subsystem_vendor_id,
            subsystem_device_id: info.subsystem_device_id,
            revision_id: info.revision_id,
            bar_index: info.bar_index,
            bar_length: info.bar_length,
            chipset: entry.chipset,
            vendor_name: entry.vendor_name.to_string(),
            product_name: entry.product_name.to_string(),
            device_path,
        })
    }

    /// Formats the canonical `VVVV:DDDD` hexadecimal PCI ID string (e.g., `"10EC:C852"`).
    pub fn pci_id_string(&self) -> String {
        format!("{:04X}:{:04X}", self.vendor_id, self.device_id)
    }
}
