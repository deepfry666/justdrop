use serde::{Deserialize, Serialize};
use std::fmt;

/// Hardware support tier defined in `docs/COMPATIBILITY.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportTier {
    /// Tier 1: Recommended dedicated USB radio (M1, zero Wi-Fi interruption, WinUSB).
    Tier1,
    /// Tier 2: Built-in PCIe/CNVi adapter with on-demand takeover (M3, UMDF regproxy + plugin).
    Tier2,
    /// Tier 3: Experimental hardware (M3+, Wi-Fi 7 variants or heuristic family match).
    Tier3,
    /// Tier 4: Unsupported hardware (Qualcomm, Broadcom, legacy 802.11n, unknown).
    Tier4,
}

/// Hardware bus type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusType {
    Usb,
    Pci,
    Unknown,
}

/// Recommended radio operating mode for an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioMode {
    DedicatedUsb,
    BuiltInOnDemand,
    ExperimentalBuiltIn,
    Unsupported,
}

/// Delivery milestone stage for adapter support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MilestoneStage {
    M1,
    M3,
    M3Plus,
    None,
}

/// How an adapter matched the compatibility database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Exact vendor + device/product ID match.
    ExactId,
    /// Vendor-level wildcard rule (e.g. Qualcomm `17CB:*`, Broadcom `14E4:*`).
    VendorWildcard,
    /// Modern Wi-Fi chipset family heuristic for unlisted device/subsystem variants.
    FamilyHeuristic,
    /// No rule matched; defaults to Tier 4.
    Unmatched,
}

/// Specific reason an adapter is classified as Tier 4 unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsupportedReason {
    QualcommNoUserspaceDriver,
    BroadcomNoUserspaceDriver,
    LegacyWifiStandard,
    UnknownAdapter,
}

/// Parsed Windows PCI or USB hardware identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "bus", rename_all = "snake_case")]
pub enum HardwareId {
    Pci {
        vendor: u16,
        device: u16,
        /// Full 32-bit Windows `SUBSYS_xxxxxxxx` value (high 16 bits = subsys device, low 16 bits = subsys vendor).
        #[serde(skip_serializing_if = "Option::is_none")]
        subsystem: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        rev: Option<u8>,
    },
    Usb {
        vendor: u16,
        product: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        rev: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mi: Option<u8>,
    },
}

impl HardwareId {
    /// Parse a single Windows Hardware ID string (case-insensitive).
    ///
    /// Supported forms include:
    /// - `PCI\VEN_8086&DEV_2725&SUBSYS_00748086&REV_1A`
    /// - `PCI\VEN_8086&DEV_2725`
    /// - `USB\VID_0BDA&PID_8912&REV_0200`
    /// - `USB\VID_2357&PID_012D&MI_00`
    /// - Device instance paths with trailing `\...` segments (e.g. `USB\VID_0BDA&PID_B812\00E04C0001`).
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let (prefix, rest) = trimmed.split_once('\\')?;
        let bus_upper = prefix.to_ascii_uppercase();
        // Strip optional instance ID suffix after a second backslash.
        let body = rest.split('\\').next().unwrap_or(rest);

        match bus_upper.as_str() {
            "PCI" => {
                let mut vendor = None;
                let mut device = None;
                let mut subsystem = None;
                let mut rev = None;

                for part in body.split('&') {
                    let upper = part.to_ascii_uppercase();
                    if let Some(hex) = upper.strip_prefix("VEN_") {
                        vendor = parse_hex_u16(hex);
                    } else if let Some(hex) = upper.strip_prefix("DEV_") {
                        device = parse_hex_u16(hex);
                    } else if let Some(hex) = upper.strip_prefix("SUBSYS_") {
                        subsystem = parse_hex_u32(hex);
                    } else if let Some(hex) = upper.strip_prefix("REV_") {
                        rev = parse_hex_u8(hex);
                    }
                }

                Some(Self::Pci {
                    vendor: vendor?,
                    device: device?,
                    subsystem,
                    rev,
                })
            }
            "USB" => {
                let mut vendor = None;
                let mut product = None;
                let mut rev = None;
                let mut mi = None;

                for part in body.split('&') {
                    let upper = part.to_ascii_uppercase();
                    if let Some(hex) = upper.strip_prefix("VID_") {
                        vendor = parse_hex_u16(hex);
                    } else if let Some(hex) = upper.strip_prefix("PID_") {
                        product = parse_hex_u16(hex);
                    } else if let Some(hex) = upper.strip_prefix("REV_") {
                        rev = parse_hex_u16(hex);
                    } else if let Some(hex) = upper.strip_prefix("MI_") {
                        mi = parse_hex_u8(hex);
                    }
                }

                Some(Self::Usb {
                    vendor: vendor?,
                    product: product?,
                    rev,
                    mi,
                })
            }
            _ => None,
        }
    }

    /// Parse a list of raw Hardware IDs and choose the most specific one
    /// (preferring PCI IDs with `SUBSYS` and USB IDs with `REV`/`MI`).
    pub fn parse_best<'a>(ids: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        ids.into_iter()
            .filter_map(Self::parse)
            .max_by_key(Self::specificity_score)
    }

    /// Bus type of this Hardware ID.
    pub const fn bus(&self) -> BusType {
        match self {
            Self::Pci { .. } => BusType::Pci,
            Self::Usb { .. } => BusType::Usb,
        }
    }

    /// Vendor ID (`VEN_` for PCI, `VID_` for USB).
    pub const fn vendor_id(&self) -> u16 {
        match self {
            Self::Pci { vendor, .. } | Self::Usb { vendor, .. } => *vendor,
        }
    }

    /// Device/Product ID (`DEV_` for PCI, `PID_` for USB).
    pub const fn device_id(&self) -> u16 {
        match self {
            Self::Pci { device, .. } => *device,
            Self::Usb { product, .. } => *product,
        }
    }

    /// PCI subsystem device ID (upper 16 bits of `SUBSYS_xxxxxxxx`).
    pub const fn subsystem_device(&self) -> Option<u16> {
        match self {
            Self::Pci {
                subsystem: Some(sub),
                ..
            } => Some((*sub >> 16) as u16),
            _ => None,
        }
    }

    /// PCI subsystem vendor ID (lower 16 bits of `SUBSYS_xxxxxxxx`).
    pub const fn subsystem_vendor(&self) -> Option<u16> {
        match self {
            Self::Pci {
                subsystem: Some(sub),
                ..
            } => Some((*sub & 0xFFFF) as u16),
            _ => None,
        }
    }

    /// Compact `XXXX:YYYY` vendor:device representation.
    pub fn short_id(&self) -> String {
        format!("{:04X}:{:04X}", self.vendor_id(), self.device_id())
    }

    const fn specificity_score(&self) -> u8 {
        match self {
            Self::Pci { subsystem, rev, .. } => {
                1 + if subsystem.is_some() { 4 } else { 0 } + if rev.is_some() { 2 } else { 0 }
            }
            Self::Usb { rev, mi, .. } => {
                1 + if rev.is_some() { 2 } else { 0 } + if mi.is_some() { 1 } else { 0 }
            }
        }
    }
}

impl fmt::Display for HardwareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pci {
                vendor,
                device,
                subsystem,
                rev,
            } => {
                write!(f, "PCI\\VEN_{vendor:04X}&DEV_{device:04X}")?;
                if let Some(sub) = subsystem {
                    write!(f, "&SUBSYS_{sub:08X}")?;
                }
                if let Some(r) = rev {
                    write!(f, "&REV_{r:02X}")?;
                }
                Ok(())
            }
            Self::Usb {
                vendor,
                product,
                rev,
                mi,
            } => {
                write!(f, "USB\\VID_{vendor:04X}&PID_{product:04X}")?;
                if let Some(r) = rev {
                    write!(f, "&REV_{r:04X}")?;
                }
                if let Some(m) = mi {
                    write!(f, "&MI_{m:02X}")?;
                }
                Ok(())
            }
        }
    }
}

fn parse_hex_u8(hex: &str) -> Option<u8> {
    if hex.is_empty() || hex.len() > 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(hex, 16).ok()
}

fn parse_hex_u16(hex: &str) -> Option<u16> {
    if hex.len() != 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(hex, 16).ok()
}

fn parse_hex_u32(hex: &str) -> Option<u32> {
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

/// Hardware verification maturity for a cataloged wireless adapter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    /// Verified end-to-end on physical Windows hardware with real Apple devices.
    HardwareVerified,
    /// Built-in driver and chip profile implemented; ready for physical hardware bringup.
    BringupReady,
    /// Cataloged hardware target awaiting a dedicated driver backend or external plugin.
    #[default]
    Cataloged,
}

/// Static catalog entry for a known wireless adapter or pre-modeswitch USB stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogEntry {
    pub bus: BusType,
    pub vendor: u16,
    pub device: u16,
    pub vendor_name: &'static str,
    pub chipset: &'static str,
    pub product_example: &'static str,
    pub wifi_generation: &'static str,
    pub tier: SupportTier,
    pub recommended_mode: RadioMode,
    pub milestone: MilestoneStage,
    pub validation: ValidationStatus,
    pub needs_modeswitch: bool,
}

/// Classification result returned by [`classify_adapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterClassification {
    pub tier: SupportTier,
    pub bus: BusType,
    pub vendor_name: String,
    pub chipset: String,
    pub product_example: Option<String>,
    pub wifi_generation: Option<String>,
    pub recommended_mode: RadioMode,
    pub milestone: MilestoneStage,
    #[serde(default)]
    pub validation: ValidationStatus,
    pub needs_modeswitch: bool,
    pub match_kind: MatchKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<UnsupportedReason>,
}

/// Neutral, non-commercial technical specification for recommended Tier 1 USB adapters.
///
/// Per `docs/COMPATIBILITY.md` §3.1, specifies chipset and VID/PID without commercial affiliate links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendedUsbSpec {
    pub chipset: String,
    pub wifi_generation: String,
    pub reference_vid_pid: String,
    pub known_vid_pids: Vec<String>,
    pub example_models: Vec<String>,
    pub notes_en: String,
    pub notes_zh: String,
}

/// Return the list of non-commercial Tier 1 USB hardware specifications.
pub fn recommended_tier1_usb_specs() -> Vec<RecommendedUsbSpec> {
    vec![
        RecommendedUsbSpec {
            chipset: "Realtek RTL8812BU".into(),
            wifi_generation: "Wi-Fi 5 (802.11ac, USB 3.0)".into(),
            reference_vid_pid: "VID_0BDA&PID_B812".into(),
            known_vid_pids: vec![
                "VID_0BDA&PID_B812".into(),
                "VID_2357&PID_012D".into(),
                "VID_2357&PID_012E".into(),
                "VID_2357&PID_0138".into(),
                "VID_0B05&PID_184C".into(),
                "VID_7392&PID_B822".into(),
                "VID_0846&PID_9055".into(),
            ],
            example_models: vec![
                "TP-Link Archer T3U".into(),
                "TP-Link Archer T3U Plus".into(),
                "TP-Link Archer T3U Nano".into(),
                "ASUS USB-AC53 Nano".into(),
                "Edimax EW-7822ULC".into(),
                "Netgear A6150".into(),
            ],
            notes_en: "Recommended ready-to-use dedicated USB 3.0 adapter with complete BB/RF/PLL support; uses Microsoft-signed WinUSB with zero impact on built-in Wi-Fi.".into(),
            notes_zh: "当前首选即插即用独立 USB 3.0 适配器（完整 BB/RF/PLL 支持）；基于微软签名 WinUSB，完全不影响本机 Wi-Fi 上网。".into(),
        },
        RecommendedUsbSpec {
            chipset: "Realtek RTL8912AU".into(),
            wifi_generation: "Wi-Fi 6 / 6E (802.11ax, USB 3.0 — Experimental Bringup)".into(),
            reference_vid_pid: "VID_0BDA&PID_8912".into(),
            known_vid_pids: vec![
                "VID_0BDA&PID_8912".into(),
                "VID_2357&PID_0146".into(),
                "VID_2357&PID_0141".into(),
                "VID_35BC&PID_0108".into(),
            ],
            example_models: vec![
                "TP-Link BE6500UA".into(),
                "TP-Link Archer TXE (RTL8912AU)".into(),
            ],
            notes_en: "Cataloged USB 3.0 Wi-Fi 6/6E hardware target; BB/RF/PLL bringup is still experimental (requires JUSTDROP_EXPERIMENTAL_RADIO=1). Prefer RTL8812BU for production use today.".into(),
            notes_zh: "已收录的 USB 3.0 Wi-Fi 6/6E 目标硬件；BB/RF/PLL 仍在实验性适配中（需 JUSTDROP_EXPERIMENTAL_RADIO=1），当前正式使用请优先选择 RTL8812BU。".into(),
        },
    ]
}

/// Complete built-in hardware compatibility catalog matching `docs/COMPATIBILITY.md`.
pub const ADAPTER_CATALOG: &[CatalogEntry] = &[
    // =========================================================================
    // Tier 1: Dedicated USB (M1) — Realtek RTL8912AU (Experimental BB/RF/PLL bringup)
    // =========================================================================
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0BDA,
        device: 0x8912,
        vendor_name: "Realtek",
        chipset: "Realtek RTL8912AU",
        product_example: "Realtek RTL8912AU Reference / OEM USB Wi-Fi 6",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x2357,
        device: 0x0146,
        vendor_name: "TP-Link (Realtek)",
        chipset: "Realtek RTL8912AU",
        product_example: "TP-Link BE6500UA",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x2357,
        device: 0x0141,
        vendor_name: "TP-Link (Realtek)",
        chipset: "Realtek RTL8912AU",
        product_example: "TP-Link Archer TXE (RTL8912AU OEM)",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x35BC,
        device: 0x0108,
        vendor_name: "Realtek OEM",
        chipset: "Realtek RTL8912AU",
        product_example: "OEM RTL8912AU USB Wi-Fi 6 Adapter",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    // =========================================================================
    // Tier 1: Recommended Dedicated USB (M1) — Realtek RTL8812BU / RTL8822BU
    // =========================================================================
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0BDA,
        device: 0xB812,
        vendor_name: "Realtek",
        chipset: "Realtek RTL8812BU",
        product_example: "Realtek RTL8812BU / RTL8822BU Reference USB",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0BDA,
        device: 0xB82C,
        vendor_name: "Realtek",
        chipset: "Realtek RTL8812BU",
        product_example: "Realtek RTL8812BU OEM USB",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x2357,
        device: 0x012D,
        vendor_name: "TP-Link (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "TP-Link Archer T3U",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x2357,
        device: 0x012E,
        vendor_name: "TP-Link (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "TP-Link Archer T3U Plus",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x2357,
        device: 0x0138,
        vendor_name: "TP-Link (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "TP-Link Archer T3U Nano",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x2357,
        device: 0x0115,
        vendor_name: "TP-Link (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "TP-Link Archer T4U v3",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0B05,
        device: 0x184C,
        vendor_name: "ASUS (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "ASUS USB-AC53 Nano",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0B05,
        device: 0x1841,
        vendor_name: "ASUS (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "ASUS USB-AC55 B1",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x7392,
        device: 0xB822,
        vendor_name: "Edimax (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "Edimax EW-7822ULC",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x7392,
        device: 0xC822,
        vendor_name: "Edimax (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "Edimax EW-7822UTC",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0846,
        device: 0x9055,
        vendor_name: "Netgear (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "Netgear A6150",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x13B1,
        device: 0x0043,
        vendor_name: "Linksys (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "Linksys WUSB6400M",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x2001,
        device: 0x331C,
        vendor_name: "D-Link (Realtek)",
        chipset: "Realtek RTL8812BU",
        product_example: "D-Link DWA-182 Rev D1",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
    // =========================================================================
    // Tier 1: Pre-ModeSwitch Virtual CD-ROM USB stubs
    // =========================================================================
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0BDA,
        device: 0x1A2B,
        vendor_name: "Realtek",
        chipset: "Realtek USB Wi-Fi (Virtual CD-ROM Mode)",
        product_example: "Realtek RTL8812BU / RTL8912AU (Pre-ModeSwitch)",
        wifi_generation: "USB Wi-Fi (ModeSwitch Required)",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: true,
    },
    CatalogEntry {
        bus: BusType::Usb,
        vendor: 0x0BDA,
        device: 0x1A2C,
        vendor_name: "Realtek",
        chipset: "Realtek USB Wi-Fi (Virtual CD-ROM Mode)",
        product_example: "Realtek USB Wi-Fi Adapter (Pre-ModeSwitch)",
        wifi_generation: "USB Wi-Fi (ModeSwitch Required)",
        tier: SupportTier::Tier1,
        recommended_mode: RadioMode::DedicatedUsb,
        milestone: MilestoneStage::M1,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: true,
    },
    // =========================================================================
    // Tier 2: Built-in On-Demand (M3) — Intel AX200 / AX201 / AX210 / AX211
    // =========================================================================
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x2723,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6 AX200",
        product_example: "Intel Wi-Fi 6 AX200",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x02F0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6 AX201",
        product_example: "Intel Wi-Fi 6 AX201 (CNVi)",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x06F0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6 AX201",
        product_example: "Intel Wi-Fi 6 AX201 (CNVi)",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0xA0F0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6 AX201",
        product_example: "Intel Wi-Fi 6 AX201 (CNVi)",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x43F0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6 AX201",
        product_example: "Intel Wi-Fi 6 AX201 (CNVi)",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x34F0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6 AX201",
        product_example: "Intel Wi-Fi 6 AX201 (CNVi)",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x2725,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6E AX210",
        product_example: "Intel Wi-Fi 6E AX210",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x51F0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6E AX211",
        product_example: "Intel Wi-Fi 6E AX211 (CNVi)",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x51F1,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6E AX211",
        product_example: "Intel Wi-Fi 6E AX211 (CNVi)",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x54F0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6E AX211",
        product_example: "Intel Wi-Fi 6E AX211 (CNVi)",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x7AF0,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6E AX211",
        product_example: "Intel Wi-Fi 6E AX211 (CNVi)",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x7E40,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 6E AX211",
        product_example: "Intel Wi-Fi 6E AX211 (CNVi)",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    // =========================================================================
    // Tier 2: Built-in On-Demand (M3) — MediaTek MT7902 / MT7922 / MT7925
    // =========================================================================
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x14C3,
        device: 0x7902,
        vendor_name: "MediaTek",
        chipset: "MediaTek MT7902",
        product_example: "MediaTek Wi-Fi 6E MT7902",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x14C3,
        device: 0x0616,
        vendor_name: "MediaTek",
        chipset: "MediaTek MT7922",
        product_example: "MediaTek Wi-Fi 6E MT7922 (RZ616)",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x14C3,
        device: 0x7922,
        vendor_name: "MediaTek",
        chipset: "MediaTek MT7922",
        product_example: "MediaTek Wi-Fi 6E MT7922",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x14C3,
        device: 0x7925,
        vendor_name: "MediaTek",
        chipset: "MediaTek MT7925",
        product_example: "MediaTek Wi-Fi 7 MT7925 (RZ717)",
        wifi_generation: "Wi-Fi 7",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    // =========================================================================
    // Tier 2: Built-in On-Demand (M3) — Realtek RTL8852CE / RTL8852BE / RTL8922AE
    // =========================================================================
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x10EC,
        device: 0xC852,
        vendor_name: "Realtek",
        chipset: "Realtek RTL8852CE",
        product_example: "Realtek Wi-Fi 6E RTL8852CE",
        wifi_generation: "Wi-Fi 6E",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::HardwareVerified,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x10EC,
        device: 0xB852,
        vendor_name: "Realtek",
        chipset: "Realtek RTL8852BE",
        product_example: "Realtek Wi-Fi 6 RTL8852BE",
        wifi_generation: "Wi-Fi 6",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x10EC,
        device: 0x8922,
        vendor_name: "Realtek",
        chipset: "Realtek RTL8922AE",
        product_example: "Realtek Wi-Fi 7 RTL8922AE",
        wifi_generation: "Wi-Fi 7",
        tier: SupportTier::Tier2,
        recommended_mode: RadioMode::BuiltInOnDemand,
        milestone: MilestoneStage::M3,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    // =========================================================================
    // Tier 3: Experimental (M3+) — Intel BE200 / BE201, MediaTek MT7927 & Realtek RTL8821AE
    // =========================================================================
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0x272B,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 7 BE200",
        product_example: "Intel Wi-Fi 7 BE200",
        wifi_generation: "Wi-Fi 7",
        tier: SupportTier::Tier3,
        recommended_mode: RadioMode::ExperimentalBuiltIn,
        milestone: MilestoneStage::M3Plus,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0xA840,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 7 BE201",
        product_example: "Intel Wi-Fi 7 BE201 (CNVi)",
        wifi_generation: "Wi-Fi 7",
        tier: SupportTier::Tier3,
        recommended_mode: RadioMode::ExperimentalBuiltIn,
        milestone: MilestoneStage::M3Plus,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x8086,
        device: 0xE440,
        vendor_name: "Intel",
        chipset: "Intel Wi-Fi 7 BE201",
        product_example: "Intel Wi-Fi 7 BE201 (Lunar Lake CNVi)",
        wifi_generation: "Wi-Fi 7",
        tier: SupportTier::Tier3,
        recommended_mode: RadioMode::ExperimentalBuiltIn,
        milestone: MilestoneStage::M3Plus,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x14C3,
        device: 0x7927,
        vendor_name: "MediaTek",
        chipset: "MediaTek MT7927",
        product_example: "MediaTek Wi-Fi 7 MT7927 (RZ738)",
        wifi_generation: "Wi-Fi 7",
        tier: SupportTier::Tier3,
        recommended_mode: RadioMode::ExperimentalBuiltIn,
        milestone: MilestoneStage::M3Plus,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
    },
    CatalogEntry {
        bus: BusType::Pci,
        vendor: 0x10EC,
        device: 0x8821,
        vendor_name: "Realtek",
        chipset: "Realtek RTL8821AE",
        product_example: "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC",
        wifi_generation: "Wi-Fi 5",
        tier: SupportTier::Tier3,
        recommended_mode: RadioMode::ExperimentalBuiltIn,
        milestone: MilestoneStage::M3Plus,
        validation: ValidationStatus::BringupReady,
        needs_modeswitch: false,
    },
];

/// Exact lookup in [`ADAPTER_CATALOG`] by parsed [`HardwareId`].
pub fn lookup_exact(hwid: &HardwareId) -> Option<&'static CatalogEntry> {
    let bus = hwid.bus();
    let vendor = hwid.vendor_id();
    let device = hwid.device_id();
    ADAPTER_CATALOG
        .iter()
        .find(|entry| entry.bus == bus && entry.vendor == vendor && entry.device == device)
}

/// Returns `true` if a USB VID/PID matches any Tier 1 USB Wi-Fi or pre-modeswitch catalog entry.
pub fn is_known_usb_wifi_or_modeswitch(hwid: &HardwareId) -> bool {
    matches!(hwid, HardwareId::Usb { .. }) && lookup_exact(hwid).is_some()
}

/// Classify a hardware adapter using its parsed [`HardwareId`] and optional display name / description.
///
/// Classification precedence:
/// 1. Exact catalog match (Tier 1 USB / pre-modeswitch, Tier 2 PCIe, Tier 3 PCIe).
///    - Note: if an exact Tier 2 Intel/MediaTek/Realtek PCIe card carries a known non-standard/OEM
///      experimental subsystem marker, it remains Tier 2 unless flagged otherwise; unlisted device IDs
///      within modern Intel/MediaTek/Realtek Wi-Fi 6/6E/7 families fall through to Tier 3 heuristics.
/// 2. Vendor wildcard unsupported rules:
///    - Qualcomm (`PCI\VEN_17CB:*`, legacy Qualcomm Atheros `PCI\VEN_168C:*`) -> Tier 4 (`QualcommNoUserspaceDriver`)
///    - Broadcom (`PCI\VEN_14E4:*`) -> Tier 4 (`BroadcomNoUserspaceDriver`)
/// 3. Legacy 802.11n detection -> Tier 4 (`LegacyWifiStandard`).
/// 4. Device-family heuristic for unlisted modern PCIe Wi-Fi 6/6E/7 adapters from Intel (`8086`),
///    MediaTek (`14C3`), or Realtek (`10EC`) -> Tier 3 (`FamilyHeuristic`).
/// 5. Everything else -> Tier 4 (`UnknownAdapter`).
pub fn classify_adapter(
    hwid: Option<&HardwareId>,
    friendly_name: Option<&str>,
) -> AdapterClassification {
    let name = friendly_name.unwrap_or("").trim();
    let name_lower = name.to_ascii_lowercase();

    // 1. Exact catalog match
    if let Some(id) = hwid {
        if let Some(entry) = lookup_exact(id) {
            return AdapterClassification {
                tier: entry.tier,
                bus: entry.bus,
                vendor_name: entry.vendor_name.to_string(),
                chipset: entry.chipset.to_string(),
                product_example: Some(entry.product_example.to_string()),
                wifi_generation: Some(entry.wifi_generation.to_string()),
                recommended_mode: entry.recommended_mode,
                milestone: entry.milestone,
                validation: entry.validation,
                needs_modeswitch: entry.needs_modeswitch,
                match_kind: MatchKind::ExactId,
                unsupported_reason: None,
            };
        }

        // 2. Vendor wildcard unsupported rules (Qualcomm / Broadcom)
        if let HardwareId::Pci { vendor, .. } = id {
            match *vendor {
                0x17CB | 0x168C => {
                    let chipset = if name_lower.contains("1750") || name_lower.contains("killer") {
                        "Qualcomm / Killer Wi-Fi (FastConnect)".to_string()
                    } else if *vendor == 0x17CB {
                        "Qualcomm FastConnect Wi-Fi".to_string()
                    } else {
                        "Qualcomm Atheros Wi-Fi".to_string()
                    };
                    return AdapterClassification {
                        tier: SupportTier::Tier4,
                        bus: BusType::Pci,
                        vendor_name: "Qualcomm".to_string(),
                        chipset,
                        product_example: non_empty_owned(name),
                        wifi_generation: infer_wifi_generation(&name_lower),
                        recommended_mode: RadioMode::Unsupported,
                        milestone: MilestoneStage::None,
                        validation: ValidationStatus::Cataloged,
                        needs_modeswitch: false,
                        match_kind: MatchKind::VendorWildcard,
                        unsupported_reason: Some(UnsupportedReason::QualcommNoUserspaceDriver),
                    };
                }
                0x14E4 => {
                    return AdapterClassification {
                        tier: SupportTier::Tier4,
                        bus: BusType::Pci,
                        vendor_name: "Broadcom".to_string(),
                        chipset: "Broadcom Wireless Adapter".to_string(),
                        product_example: non_empty_owned(name),
                        wifi_generation: infer_wifi_generation(&name_lower),
                        recommended_mode: RadioMode::Unsupported,
                        milestone: MilestoneStage::None,
                        validation: ValidationStatus::Cataloged,
                        needs_modeswitch: false,
                        match_kind: MatchKind::VendorWildcard,
                        unsupported_reason: Some(UnsupportedReason::BroadcomNoUserspaceDriver),
                    };
                }
                _ => {}
            }
        }
    }

    // 3. Explicit legacy 802.11n / b/g detection -> Tier 4
    if is_legacy_80211n(&name_lower) {
        let bus = hwid.map_or(BusType::Unknown, HardwareId::bus);
        let vendor_name = hwid
            .map(|id| known_vendor_name(id.vendor_id()).to_string())
            .unwrap_or_else(|| "Unknown".to_string());
        return AdapterClassification {
            tier: SupportTier::Tier4,
            bus,
            vendor_name,
            chipset: if name.is_empty() {
                "Legacy 802.11n Wireless Adapter".to_string()
            } else {
                name.to_string()
            },
            product_example: non_empty_owned(name),
            wifi_generation: Some("Wi-Fi 4 (802.11n)".to_string()),
            recommended_mode: RadioMode::Unsupported,
            milestone: MilestoneStage::None,
            validation: ValidationStatus::Cataloged,
            needs_modeswitch: false,
            match_kind: MatchKind::Unmatched,
            unsupported_reason: Some(UnsupportedReason::LegacyWifiStandard),
        };
    }

    // 4. Tier 3 family heuristic for unlisted PCIe Wi-Fi 6/6E/7 variants from Intel/MediaTek/Realtek
    if let Some(HardwareId::Pci { vendor, device, .. }) = hwid {
        if let Some(heuristic) = match_tier3_family_heuristic(*vendor, *device, name, &name_lower) {
            return heuristic;
        }
    }

    // 5. Fallback: Tier 4 unsupported
    let bus = hwid.map_or(BusType::Unknown, HardwareId::bus);
    let vendor_name = hwid
        .map(|id| known_vendor_name(id.vendor_id()).to_string())
        .unwrap_or_else(|| "Unknown".to_string());

    AdapterClassification {
        tier: SupportTier::Tier4,
        bus,
        vendor_name,
        chipset: if name.is_empty() {
            "Unknown Wireless Adapter".to_string()
        } else {
            name.to_string()
        },
        product_example: non_empty_owned(name),
        wifi_generation: infer_wifi_generation(&name_lower),
        recommended_mode: RadioMode::Unsupported,
        milestone: MilestoneStage::None,
        validation: ValidationStatus::Cataloged,
        needs_modeswitch: false,
        match_kind: MatchKind::Unmatched,
        unsupported_reason: Some(UnsupportedReason::UnknownAdapter),
    }
}

fn match_tier3_family_heuristic(
    vendor: u16,
    device: u16,
    raw_name: &str,
    name_lower: &str,
) -> Option<AdapterClassification> {
    // Reject obvious wired Ethernet controllers so Intel/Realtek GbE NICs never match Wi-Fi heuristics.
    if is_obvious_ethernet(name_lower) {
        return None;
    }

    let mentions_modern_wifi = name_lower.contains("wi-fi 6")
        || name_lower.contains("wifi 6")
        || name_lower.contains("wi-fi 7")
        || name_lower.contains("wifi 7")
        || name_lower.contains("ax16")
        || name_lower.contains("ax2")
        || name_lower.contains("ax4")
        || name_lower.contains("be20")
        || name_lower.contains("be17")
        || name_lower.contains("mt79")
        || name_lower.contains("rz6")
        || name_lower.contains("rz7")
        || name_lower.contains("8852")
        || name_lower.contains("8922");

    match vendor {
        0x8086 if mentions_modern_wifi => Some(AdapterClassification {
            tier: SupportTier::Tier3,
            bus: BusType::Pci,
            vendor_name: "Intel".to_string(),
            chipset: if raw_name.is_empty() {
                format!("Intel Wi-Fi Family Variant (8086:{device:04X})")
            } else {
                raw_name.to_string()
            },
            product_example: non_empty_owned(raw_name),
            wifi_generation: infer_wifi_generation(name_lower),
            recommended_mode: RadioMode::ExperimentalBuiltIn,
            milestone: MilestoneStage::M3Plus,
            validation: ValidationStatus::Cataloged,
            needs_modeswitch: false,
            match_kind: MatchKind::FamilyHeuristic,
            unsupported_reason: None,
        }),
        0x14C3 if mentions_modern_wifi || (device & 0xFF00) == 0x7900 => {
            Some(AdapterClassification {
                tier: SupportTier::Tier3,
                bus: BusType::Pci,
                vendor_name: "MediaTek".to_string(),
                chipset: if raw_name.is_empty() {
                    format!("MediaTek MT79xx Family Variant (14C3:{device:04X})")
                } else {
                    raw_name.to_string()
                },
                product_example: non_empty_owned(raw_name),
                wifi_generation: infer_wifi_generation(name_lower),
                recommended_mode: RadioMode::ExperimentalBuiltIn,
                milestone: MilestoneStage::M3Plus,
                validation: ValidationStatus::Cataloged,
                needs_modeswitch: false,
                match_kind: MatchKind::FamilyHeuristic,
                unsupported_reason: None,
            })
        }
        0x10EC
            if mentions_modern_wifi
                || (device & 0x0FFF) == 0x0852
                || (device & 0xFF00) == 0x8900 =>
        {
            Some(AdapterClassification {
                tier: SupportTier::Tier3,
                bus: BusType::Pci,
                vendor_name: "Realtek".to_string(),
                chipset: if raw_name.is_empty() {
                    format!("Realtek Wi-Fi 6/7 Family Variant (10EC:{device:04X})")
                } else {
                    raw_name.to_string()
                },
                product_example: non_empty_owned(raw_name),
                wifi_generation: infer_wifi_generation(name_lower),
                recommended_mode: RadioMode::ExperimentalBuiltIn,
                milestone: MilestoneStage::M3Plus,
                validation: ValidationStatus::Cataloged,
                needs_modeswitch: false,
                match_kind: MatchKind::FamilyHeuristic,
                unsupported_reason: None,
            })
        }
        _ => None,
    }
}

fn is_legacy_80211n(name_lower: &str) -> bool {
    name_lower.contains("802.11n")
        || name_lower.contains("802.11b/g/n")
        || name_lower.contains("wireless-n")
        || name_lower.contains("centrino")
}

fn is_obvious_ethernet(name_lower: &str) -> bool {
    name_lower.contains("ethernet")
        || name_lower.contains("gigabit")
        || name_lower.contains("gbe ")
        || name_lower.ends_with("gbe")
        || name_lower.contains("2.5gbe")
}

fn infer_wifi_generation(name_lower: &str) -> Option<String> {
    if name_lower.contains("wi-fi 7")
        || name_lower.contains("wifi 7")
        || name_lower.contains("802.11be")
    {
        Some("Wi-Fi 7".to_string())
    } else if name_lower.contains("wi-fi 6e") || name_lower.contains("wifi 6e") {
        Some("Wi-Fi 6E".to_string())
    } else if name_lower.contains("wi-fi 6")
        || name_lower.contains("wifi 6")
        || name_lower.contains("802.11ax")
    {
        Some("Wi-Fi 6".to_string())
    } else if name_lower.contains("802.11ac") || name_lower.contains("wi-fi 5") {
        Some("Wi-Fi 5".to_string())
    } else if is_legacy_80211n(name_lower) {
        Some("Wi-Fi 4 (802.11n)".to_string())
    } else {
        None
    }
}

fn known_vendor_name(vendor_id: u16) -> &'static str {
    match vendor_id {
        0x8086 => "Intel",
        0x14C3 => "MediaTek",
        0x10EC | 0x0BDA => "Realtek",
        0x17CB | 0x168C => "Qualcomm",
        0x14E4 => "Broadcom",
        0x2357 => "TP-Link",
        0x0B05 => "ASUS",
        0x7392 => "Edimax",
        0x0846 => "Netgear",
        0x13B1 => "Linksys",
        0x2001 => "D-Link",
        _ => "Unknown",
    }
}

fn non_empty_owned(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}
