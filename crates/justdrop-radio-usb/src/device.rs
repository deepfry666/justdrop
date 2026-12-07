//! Tier 1 USB Wi-Fi adapter catalog (RTL8812BU / RTL8912AU) and pre-modeswitch handling.

use crate::error::{Result, UsbRadioError};
use crate::usb::UsbTransport;
use serde::{Deserialize, Serialize};
use std::fmt;

/// USB Mass Storage Bulk-Only Transport Command Block Wrapper signature (`"USBC"`).
pub const CBW_SIGNATURE: u32 = 0x4342_5355;

/// USB Mass Storage Bulk-Only Transport Command Status Wrapper signature (`"USBS"`).
pub const CSW_SIGNATURE: u32 = 0x5342_5355;

/// Fixed byte size of a USB Mass Storage CBW packet.
pub const CBW_SIZE: usize = 31;

/// Fixed byte size of a USB Mass Storage CSW packet.
pub const CSW_SIZE: usize = 13;

/// Supported Tier 1 USB Wi-Fi chipsets and pre-modeswitch virtual CD-ROM devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbChipset {
    /// Realtek RTL8812BU / RTL8822BU (Wi-Fi 5, 802.11ac, `rtw88` BSD-3-Clause lineage).
    Rtl8812bu,
    /// Realtek RTL8912AU / RTL8922AU (Wi-Fi 6, 802.11ax, `rtw89` BSD-3-Clause lineage).
    Rtl8912au,
    /// Realtek pre-modeswitch virtual CD-ROM mass storage mode (`0BDA:1A2B` / `0BDA:1A2C`).
    PreModeswitchCdrom,
}

impl UsbChipset {
    /// Returns the canonical human-readable chipset identifier.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rtl8812bu => "RTL8812BU",
            Self::Rtl8912au => "RTL8912AU",
            Self::PreModeswitchCdrom => "Realtek-Modeswitch-CDROM",
        }
    }

    /// Returns the relative firmware path required for this chipset, if applicable.
    pub const fn firmware_rel_path(self) -> Option<&'static str> {
        match self {
            Self::Rtl8812bu => Some("rtw88/rtw8822b_fw.bin"),
            Self::Rtl8912au => Some("rtw89/rtw8922a_fw-4.bin"),
            Self::PreModeswitchCdrom => None,
        }
    }

    /// Returns `true` if this chipset is a ready-to-drive Tier 1 Wi-Fi radio.
    pub const fn is_ready_radio(self) -> bool {
        matches!(self, Self::Rtl8812bu | Self::Rtl8912au)
    }

    /// Returns `true` if this device requires USB Mass Storage modeswitch before radio init.
    pub const fn needs_modeswitch(self) -> bool {
        matches!(self, Self::PreModeswitchCdrom)
    }
}

impl fmt::Display for UsbChipset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Static catalog entry describing a known Tier 1 USB VID/PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UsbCatalogEntry {
    /// USB Vendor ID.
    pub vid: u16,
    /// USB Product ID.
    pub pid: u16,
    /// Associated chipset or modeswitch state.
    pub chipset: UsbChipset,
    /// Manufacturer / OEM brand name.
    pub vendor_name: &'static str,
    /// Representative adapter model description.
    pub product_name: &'static str,
}

/// Verified Tier 1 USB Wi-Fi adapter catalog (RTL8812BU, RTL8912AU, and pre-modeswitch CD-ROM).
///
/// Kept aligned with `justdrop-diag` Tier 1 USB entries and Linux `rtw88`/`rtw89` USB ID tables.
pub const TIER1_USB_CATALOG: &[UsbCatalogEntry] = &[
    // RTL8912AU / RTL8922AU (Wi-Fi 6 / rtw89)
    UsbCatalogEntry {
        vid: 0x0BDA,
        pid: 0x8912,
        chipset: UsbChipset::Rtl8912au,
        vendor_name: "Realtek",
        product_name: "RTL8912AU Wi-Fi 6 USB Adapter (e.g., ipTIME BE6500UA)",
    },
    UsbCatalogEntry {
        vid: 0x2357,
        pid: 0x0146,
        chipset: UsbChipset::Rtl8912au,
        vendor_name: "TP-Link (Realtek)",
        product_name: "TP-Link BE6500UA (RTL8912AU)",
    },
    UsbCatalogEntry {
        vid: 0x2357,
        pid: 0x0141,
        chipset: UsbChipset::Rtl8912au,
        vendor_name: "TP-Link (Realtek)",
        product_name: "TP-Link Archer TXE (RTL8912AU OEM)",
    },
    UsbCatalogEntry {
        vid: 0x35BC,
        pid: 0x0108,
        chipset: UsbChipset::Rtl8912au,
        vendor_name: "Realtek OEM",
        product_name: "OEM RTL8912AU USB Wi-Fi 6 Adapter",
    },
    // RTL8812BU / RTL8822BU (Wi-Fi 5 / rtw88)
    UsbCatalogEntry {
        vid: 0x0BDA,
        pid: 0xB812,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "Realtek",
        product_name: "RTL8812BU / RTL8822BU Reference Adapter",
    },
    UsbCatalogEntry {
        vid: 0x0BDA,
        pid: 0xB82C,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "Realtek",
        product_name: "RTL8822BU Wireless LAN Adapter",
    },
    UsbCatalogEntry {
        vid: 0x2357,
        pid: 0x012D,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "TP-Link",
        product_name: "Archer T3U (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x2357,
        pid: 0x012E,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "TP-Link",
        product_name: "Archer T3U Nano / Archer T3U Plus (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x2357,
        pid: 0x0138,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "TP-Link",
        product_name: "Archer T3U Plus v2 (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x2357,
        pid: 0x0115,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "TP-Link",
        product_name: "Archer T4U v3 (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x0B05,
        pid: 0x184C,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "ASUS",
        product_name: "USB-AC53 Nano (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x0B05,
        pid: 0x1841,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "ASUS",
        product_name: "USB-AC55 B1 (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x0846,
        pid: 0x9055,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "Netgear",
        product_name: "A6150 AC1200 (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x2001,
        pid: 0x331C,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "D-Link",
        product_name: "DWA-182 Rev D1 (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x2001,
        pid: 0x331E,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "D-Link",
        product_name: "DWA-181 (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x7392,
        pid: 0xB822,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "Edimax",
        product_name: "EW-7822ULC (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x7392,
        pid: 0xC822,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "Edimax",
        product_name: "EW-7822UTC (RTL8812BU)",
    },
    UsbCatalogEntry {
        vid: 0x13B1,
        pid: 0x0043,
        chipset: UsbChipset::Rtl8812bu,
        vendor_name: "Linksys",
        product_name: "WUSB6400M (RTL8812BU)",
    },
    // Pre-modeswitch virtual CD-ROM devices
    UsbCatalogEntry {
        vid: 0x0BDA,
        pid: 0x1A2B,
        chipset: UsbChipset::PreModeswitchCdrom,
        vendor_name: "Realtek",
        product_name: "USB Wi-Fi Virtual Driver CD-ROM (Pre-Modeswitch)",
    },
    UsbCatalogEntry {
        vid: 0x0BDA,
        pid: 0x1A2C,
        chipset: UsbChipset::PreModeswitchCdrom,
        vendor_name: "Realtek",
        product_name: "USB Wi-Fi Virtual Driver CD-ROM Variant (Pre-Modeswitch)",
    },
];

/// Looks up a USB `(vid, pid)` pair in the verified Tier 1 catalog.
pub fn lookup_usb_device(vid: u16, pid: u16) -> Option<&'static UsbCatalogEntry> {
    TIER1_USB_CATALOG
        .iter()
        .find(|entry| entry.vid == vid && entry.pid == pid)
}

/// Parses `(vid, pid)` from a Windows USB device interface path or hardware ID string
/// (case-insensitive, e.g. `\\?\usb#vid_2357&pid_012e#...` or `USB\VID_0BDA&PID_8912`).
pub fn parse_vid_pid_from_path(path: &str) -> Option<(u16, u16)> {
    let upper = path.to_ascii_uppercase();
    let vid = extract_hex_tag(&upper, "VID_")?;
    let pid = extract_hex_tag(&upper, "PID_")?;
    Some((vid, pid))
}

fn extract_hex_tag(haystack: &str, prefix: &str) -> Option<u16> {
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

/// Builds a 31-byte USB Mass Storage Command Block Wrapper (CBW) carrying a standard
/// SCSI `START STOP UNIT` (`0x1B`) eject command (`LoEj=1, Start=0`).
pub fn build_scsi_eject_cbw(tag: u32) -> [u8; CBW_SIZE] {
    let mut cbw = [0u8; CBW_SIZE];
    // dCBWSignature = "USBC" (0x43425355 LE)
    cbw[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
    // dCBWTag
    cbw[4..8].copy_from_slice(&tag.to_le_bytes());
    // dCBWDataTransferLength = 0
    cbw[8..12].copy_from_slice(&0u32.to_le_bytes());
    // bmCBWFlags = 0x00 (host-to-device / no data)
    cbw[12] = 0x00;
    // bCBWLUN = 0
    cbw[13] = 0x00;
    // bCBWCBLength = 6
    cbw[14] = 0x06;
    // CBWCB: SCSI START STOP UNIT (0x1B), LoEj=1 (0x02) -> Eject medium
    cbw[15] = 0x1B;
    cbw[16] = 0x00;
    cbw[17] = 0x00;
    cbw[18] = 0x00;
    cbw[19] = 0x02;
    cbw[20] = 0x00;
    cbw
}

/// Builds a 31-byte USB Mass Storage CBW carrying the Realtek vendor modeswitch command
/// (`0xE0` CDB, matching `usb_modeswitch` for `0BDA:1A2B` / `0BDA:1A2C`).
pub fn build_realtek_modeswitch_cbw(tag: u32) -> [u8; CBW_SIZE] {
    let mut cbw = [0u8; CBW_SIZE];
    // dCBWSignature = "USBC"
    cbw[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
    // dCBWTag
    cbw[4..8].copy_from_slice(&tag.to_le_bytes());
    // dCBWDataTransferLength = 0x0000_00C0 (standard Realtek switch payload length field)
    cbw[8..12].copy_from_slice(&0x0000_00C0u32.to_le_bytes());
    // bmCBWFlags = 0x80 (device-to-host)
    cbw[12] = 0x80;
    // bCBWLUN = 0
    cbw[13] = 0x00;
    // bCBWCBLength = 6
    cbw[14] = 0x06;
    // Realtek vendor switch CDB: 0xE0
    cbw[15] = 0xE0;
    cbw
}

/// Outcome of a USB modeswitch sequence against a pre-modeswitch virtual CD-ROM adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeswitchOutcome {
    /// Original pre-modeswitch VID.
    pub vid: u16,
    /// Original pre-modeswitch PID.
    pub pid: u16,
    /// Number of CBW commands transmitted over Bulk OUT.
    pub cbws_sent: u8,
    /// Whether a valid 13-byte CSW acknowledgement was read back (false is normal if the device
    /// immediately disconnected to re-enumerate in Wi-Fi mode).
    pub csw_received: bool,
}

/// Issues the Realtek vendor modeswitch (`0xE0`) and standard SCSI eject (`0x1B`) CBWs
/// over the adapter's Bulk OUT pipe to switch `0BDA:1A2B`/`0BDA:1A2C` into Wi-Fi mode.
pub fn modeswitch_device(transport: &dyn UsbTransport) -> Result<ModeswitchOutcome> {
    let info = transport.device_info();
    if !info.chipset.needs_modeswitch() {
        return Err(UsbRadioError::ModeswitchFailed {
            vid: info.vid,
            pid: info.pid,
            reason: format!("device is already in {:?} mode", info.chipset),
        });
    }

    let eps = transport.endpoints();
    let out_pipe = eps.bulk_out_be;
    let in_pipe = eps.bulk_in;

    let realtek_cbw = build_realtek_modeswitch_cbw(0xA9D9_6008);
    let written = transport.bulk_out(out_pipe, &realtek_cbw).map_err(|e| {
        UsbRadioError::ModeswitchFailed {
            vid: info.vid,
            pid: info.pid,
            reason: format!("failed to send Realtek switch CBW: {e}"),
        }
    })?;
    if written != CBW_SIZE {
        return Err(UsbRadioError::ModeswitchFailed {
            vid: info.vid,
            pid: info.pid,
            reason: format!("short Realtek switch CBW write: {written}/{CBW_SIZE} bytes"),
        });
    }

    let mut cbws_sent = 1u8;
    let mut csw_received = false;

    // Some adapters immediately disconnect and re-enumerate after the first CBW;
    // others expect a follow-up SCSI START STOP UNIT (0x1B) eject command.
    let mut csw_buf = [0u8; CSW_SIZE];
    if let Ok(n) = transport.bulk_in(in_pipe, &mut csw_buf)
        && n == CSW_SIZE
        && u32::from_le_bytes([csw_buf[0], csw_buf[1], csw_buf[2], csw_buf[3]]) == CSW_SIGNATURE
    {
        csw_received = true;
    }

    let eject_cbw = build_scsi_eject_cbw(0xA9D9_6009);
    match transport.bulk_out(out_pipe, &eject_cbw) {
        Ok(n) if n == CBW_SIZE => {
            cbws_sent += 1;
            if let Ok(n) = transport.bulk_in(in_pipe, &mut csw_buf)
                && n == CSW_SIZE
                && u32::from_le_bytes([csw_buf[0], csw_buf[1], csw_buf[2], csw_buf[3]])
                    == CSW_SIGNATURE
            {
                csw_received = true;
            }
        }
        Ok(_) | Err(UsbRadioError::Disconnected(_)) | Err(UsbRadioError::Transport(_)) => {
            // Immediate disconnect after the first Realtek CBW is expected when the adapter
            // drops off the USB bus to re-enumerate as a Wi-Fi device.
        }
        Err(other) => return Err(other),
    }

    Ok(ModeswitchOutcome {
        vid: info.vid,
        pid: info.pid,
        cbws_sent,
        csw_received,
    })
}
