//! `justdrop radio-probe` — Tier 1 USB Wi-Fi adapter detection and chipset capability inspection.

use crate::error::Result;
use clap::Args;
use justdrop_radio_proto::{ChannelBandwidth, RadioCapabilities};
use justdrop_radio_usb::{
    AWDL_CHANNELS, ChipInfo, FirmwareProbeStatus, FirmwareStore, MockUsbTransport, Rtl8812buDriver,
    Rtl8912auDriver, TIER1_USB_CATALOG, UsbChipset, UsbDeviceInfo, UsbEnumerator, UsbRadioDriver,
    UsbTransport, WinUsbEnumerator, lookup_usb_device,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::path::PathBuf;

/// Arguments for `justdrop radio-probe`.
#[derive(Debug, Clone, Args)]
pub struct RadioProbeArgs {
    /// Use simulated Tier 1 USB devices (`RTL8912AU`, `RTL8812BU`, and pre-modeswitch `0BDA:1A2B`)
    /// instead of probing physical WinUSB hardware.
    #[arg(long)]
    pub mock: bool,

    /// Emit structured JSON instead of formatted text.
    #[arg(long)]
    pub json: bool,
}

/// Capabilities summary for a probed Tier 1 USB adapter.
#[derive(Debug, Clone, Serialize)]
pub struct ProbedChipCapabilities {
    /// Driver lineage (`"rtw88"`, `"rtw89"`, or `"modeswitch"`).
    pub family: String,
    /// Fixed USB TX descriptor size in bytes (`0` for pre-modeswitch CD-ROM).
    pub tx_desc_size: usize,
    /// Fixed USB RX descriptor size in bytes (`0` for pre-modeswitch CD-ROM).
    pub rx_desc_size: usize,
    /// Whether IEEE 802.11n HT is supported.
    pub supports_ht: bool,
    /// Whether IEEE 802.11ac VHT is supported.
    pub supports_vht: bool,
    /// Whether IEEE 802.11ax HE (Wi-Fi 6) is supported.
    pub supports_he: bool,
    /// Maximum supported channel bandwidth.
    pub max_bandwidth: ChannelBandwidth,
    /// Total number of supported 2.4/5 GHz channels.
    pub supported_channel_count: usize,
    /// Supported primary AWDL rendezvous channels (6, 44, 149).
    pub awdl_channels: Vec<u16>,
    /// Required relative firmware path (e.g. `rtw88/rtw8822b_fw.bin`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_rel_path: Option<String>,
}

/// One detected Tier 1 USB Wi-Fi adapter entry.
#[derive(Debug, Clone, Serialize)]
pub struct ProbedUsbAdapter {
    /// Formatted `VID:PID` uppercase hex string.
    pub vid_pid: String,
    /// USB Vendor ID.
    pub vid: u16,
    /// USB Product ID.
    pub pid: u16,
    /// Classified chipset enum.
    pub chipset: UsbChipset,
    /// Human-readable chipset name (`RTL8812BU`, `RTL8912AU`, `Realtek-Modeswitch-CDROM`).
    pub chipset_name: String,
    /// Vendor name from the verified Tier 1 catalog.
    pub vendor_name: String,
    /// Representative product description from the verified Tier 1 catalog.
    pub product_name: String,
    /// OS or synthetic mock device interface path.
    pub device_path: String,
    /// Optional USB serial string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// `true` if device is in virtual CD-ROM mode (`0BDA:1A2B`/`1A2C`) and requires modeswitch.
    pub needs_modeswitch: bool,
    /// `true` if adapter is immediately ready for WinUSB radio operation.
    pub ready_radio: bool,
    /// Chipset and RAL capability summary.
    pub capabilities: ProbedChipCapabilities,
    /// Local firmware store probe status for this chipset, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_status: Option<FirmwareProbeStatus>,
}

/// Complete report returned by `justdrop radio-probe`.
#[derive(Debug, Clone, Serialize)]
pub struct RadioProbeReport {
    /// Whether synthetic mock hardware was used.
    pub mock_mode: bool,
    /// Host operating system identifier (`windows`, `macos`, `linux`, ...).
    pub host_os: String,
    /// Detected Tier 1 USB Wi-Fi adapters (including pre-modeswitch `0BDA:1A2B`).
    pub adapters: Vec<ProbedUsbAdapter>,
    /// Number of verified VID/PID entries in the built-in Tier 1 catalog.
    pub catalog_size: usize,
}

/// Executes `justdrop radio-probe`.
pub fn run(args: &RadioProbeArgs) -> Result<String> {
    let devices: Vec<UsbDeviceInfo> = if args.mock {
        vec![
            MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au)
                .device_info()
                .clone(),
            MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu)
                .device_info()
                .clone(),
            MockUsbTransport::new_for_chipset(UsbChipset::PreModeswitchCdrom)
                .device_info()
                .clone(),
        ]
    } else {
        WinUsbEnumerator::new().enumerate()?
    };

    let fw_store = FirmwareStore::new(vec![PathBuf::from("firmware")]);
    let adapters: Vec<ProbedUsbAdapter> = devices
        .into_iter()
        .map(|dev| enrich_device(dev, &fw_store))
        .collect();

    let report = RadioProbeReport {
        mock_mode: args.mock,
        host_os: std::env::consts::OS.to_string(),
        adapters,
        catalog_size: TIER1_USB_CATALOG.len(),
    };

    if args.json {
        return Ok(serde_json::to_string_pretty(&report)?);
    }

    Ok(render_human_report(&report))
}

fn enrich_device(dev: UsbDeviceInfo, fw_store: &FirmwareStore) -> ProbedUsbAdapter {
    let catalog = lookup_usb_device(dev.vid, dev.pid);
    let vendor_name = catalog
        .map(|c| c.vendor_name.to_string())
        .unwrap_or_else(|| "Realtek".to_string());
    let product_name = catalog
        .map(|c| c.product_name.to_string())
        .unwrap_or_else(|| dev.chipset.name().to_string());

    let (capabilities, firmware_status) = match dev.chipset {
        UsbChipset::Rtl8812bu => {
            let driver =
                Rtl8812buDriver::new(MockUsbTransport::new_for_chipset(UsbChipset::Rtl8812bu));
            let info = driver.chip_info();
            let caps = driver.capabilities();
            (
                build_caps(&info, &caps, dev.chipset),
                Some(fw_store.probe(UsbChipset::Rtl8812bu)),
            )
        }
        UsbChipset::Rtl8912au => {
            let driver =
                Rtl8912auDriver::new(MockUsbTransport::new_for_chipset(UsbChipset::Rtl8912au));
            let info = driver.chip_info();
            let caps = driver.capabilities();
            (
                build_caps(&info, &caps, dev.chipset),
                Some(fw_store.probe(UsbChipset::Rtl8912au)),
            )
        }
        UsbChipset::PreModeswitchCdrom => (
            ProbedChipCapabilities {
                family: "modeswitch".to_string(),
                tx_desc_size: 0,
                rx_desc_size: 0,
                supports_ht: false,
                supports_vht: false,
                supports_he: false,
                max_bandwidth: ChannelBandwidth::Mhz20,
                supported_channel_count: 0,
                awdl_channels: Vec::new(),
                firmware_rel_path: None,
            },
            None,
        ),
    };

    ProbedUsbAdapter {
        vid_pid: dev.vid_pid_string(),
        vid: dev.vid,
        pid: dev.pid,
        chipset: dev.chipset,
        chipset_name: dev.chipset.name().to_string(),
        vendor_name,
        product_name,
        device_path: dev.device_path,
        serial: dev.serial,
        needs_modeswitch: dev.chipset.needs_modeswitch(),
        ready_radio: dev.chipset.is_ready_radio(),
        capabilities,
        firmware_status,
    }
}

fn build_caps(
    info: &ChipInfo,
    caps: &RadioCapabilities,
    chipset: UsbChipset,
) -> ProbedChipCapabilities {
    let awdl_channels: Vec<u16> = AWDL_CHANNELS
        .iter()
        .copied()
        .filter(|ch| caps.supported_channels.contains(ch))
        .collect();
    let max_bandwidth = caps
        .supported_bandwidths
        .iter()
        .copied()
        .max_by_key(|bw| bw.as_mhz())
        .unwrap_or(ChannelBandwidth::Mhz20);
    ProbedChipCapabilities {
        family: info.family.to_string(),
        tx_desc_size: info.tx_desc_size,
        rx_desc_size: info.rx_desc_size,
        supports_ht: caps.supports_ht,
        supports_vht: caps.supports_vht,
        supports_he: caps.supports_he,
        max_bandwidth,
        supported_channel_count: caps.supported_channels.len(),
        awdl_channels,
        firmware_rel_path: chipset.firmware_rel_path().map(str::to_string),
    }
}

fn render_human_report(report: &RadioProbeReport) -> String {
    let mut out = String::new();
    let mode_tag = if report.mock_mode { "MOCK" } else { "LIVE" };
    let _ = writeln!(
        out,
        "=== JustDrop Tier 1 USB Radio Probe ({mode_tag}, host={}) ===",
        report.host_os
    );
    let _ = writeln!(
        out,
        "Catalog coverage: {} verified Tier 1 Realtek USB VID/PID entries (RTL8812BU / RTL8912AU / 0BDA:1A2B)",
        report.catalog_size
    );
    let _ = writeln!(out);

    if report.adapters.is_empty() {
        let _ = writeln!(out, "No Tier 1 USB Wi-Fi adapters detected on this host.");
        if !cfg!(windows) && !report.mock_mode {
            let _ = writeln!(
                out,
                "Note: Live WinUSB enumeration is Windows-only. Re-run with `--mock` to inspect simulated Tier 1 adapters."
            );
        }
        return out;
    }

    let _ = writeln!(
        out,
        "  {:<10} {:<24} {:<11} {:<16} {:<10} Product",
        "VID:PID", "Chipset", "ModeSwitch", "Standards", "Max BW"
    );
    let _ = writeln!(out, "  {}", "-".repeat(104));

    for a in &report.adapters {
        let standards = if a.needs_modeswitch {
            "CD-ROM (eject)".to_string()
        } else {
            let mut s = Vec::new();
            if a.capabilities.supports_ht {
                s.push("HT");
            }
            if a.capabilities.supports_vht {
                s.push("VHT");
            }
            if a.capabilities.supports_he {
                s.push("HE");
            }
            s.join("/")
        };
        let bw = if a.needs_modeswitch {
            "-".to_string()
        } else {
            format!("{:?}", a.capabilities.max_bandwidth)
        };
        let ms = if a.needs_modeswitch { "YES" } else { "no" };
        let _ = writeln!(
            out,
            "  {:<10} {:<24} {:<11} {:<16} {:<10} {}",
            a.vid_pid, a.chipset_name, ms, standards, bw, a.product_name
        );
        let _ = writeln!(
            out,
            "             family={} desc=({}B TX/{}B RX) channels={} awdl={:?} fw={}",
            a.capabilities.family,
            a.capabilities.tx_desc_size,
            a.capabilities.rx_desc_size,
            a.capabilities.supported_channel_count,
            a.capabilities.awdl_channels,
            a.capabilities
                .firmware_rel_path
                .as_deref()
                .unwrap_or("none")
        );
    }

    out
}
