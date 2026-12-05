//! `justdrop radio-probe` — Tier 1 USB & Tier 2 PCIe Wi-Fi adapter detection and chipset capability inspection.

use crate::error::Result;
use clap::Args;
use justdrop_radio_pcie::{
    FirmwareProbeStatus as PcieFirmwareProbeStatus, MockRegProxyTransport, PcieChipInfo,
    PcieChipset, PcieDeviceInfo, PcieFirmwareStore, PcieRadioDriver, RegProxyEnumerator,
    Rtw89PcieDriver, TIER2_PCIE_CATALOG, WinRegProxyEnumerator, lookup_pcie_device,
};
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
    /// Use simulated Tier 1 USB (`RTL8912AU`, `RTL8812BU`, pre-modeswitch `0BDA:1A2B`) and
    /// Tier 2 PCIe (`RTL8852CE`, `RTL8922AE`) devices instead of probing physical hardware.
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

/// One detected Tier 2 PCIe Wi-Fi adapter entry (`RTL8852CE` / `RTL8922AE` via UMDF `regproxy`).
#[derive(Debug, Clone, Serialize)]
pub struct ProbedPcieAdapter {
    /// Formatted `VEN:DEV` uppercase hex string (e.g. `10EC:C852`).
    pub pci_id: String,
    /// PCI Vendor ID.
    pub vendor_id: u16,
    /// PCI Device ID.
    pub device_id: u16,
    /// Classified PCIe chipset enum.
    pub chipset: PcieChipset,
    /// Human-readable chipset name (`RTL8852CE` / `RTL8922AE`).
    pub chipset_name: String,
    /// Vendor name from the verified Tier 2 PCIe catalog.
    pub vendor_name: String,
    /// Representative product description.
    pub product_name: String,
    /// Wi-Fi generation label (`"Wi-Fi 6E"` or `"Wi-Fi 7"`).
    pub wifi_generation: String,
    /// OS or synthetic mock UMDF `regproxy` device interface path.
    pub device_path: String,
    /// Chipset and RAL capability summary.
    pub capabilities: ProbedChipCapabilities,
    /// Local PCIe firmware store probe status for this chipset.
    pub firmware_status: PcieFirmwareProbeStatus,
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
    /// Number of verified VID/PID entries in the built-in Tier 1 USB catalog.
    pub catalog_size: usize,
    /// Detected Tier 2 PCIe Wi-Fi adapters (`RTL8852CE` / `RTL8922AE`).
    pub pcie_adapters: Vec<ProbedPcieAdapter>,
    /// Number of verified PCIe VEN/DEV entries in the built-in Tier 2 Realtek catalog.
    pub pcie_catalog_size: usize,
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

    let pcie_devices: Vec<PcieDeviceInfo> = if args.mock {
        [PcieChipset::Rtl8852ce, PcieChipset::Rtl8922ae]
            .into_iter()
            .filter_map(|chip| MockRegProxyTransport::new_for_chipset(chip).pcie_device_info())
            .collect()
    } else {
        WinRegProxyEnumerator::new().enumerate()?
    };

    let fw_store = FirmwareStore::new(vec![PathBuf::from("firmware")]);
    let adapters: Vec<ProbedUsbAdapter> = devices
        .into_iter()
        .map(|dev| enrich_device(dev, &fw_store))
        .collect();

    let pcie_fw_store = PcieFirmwareStore::new(vec![PathBuf::from("firmware")]);
    let pcie_adapters: Vec<ProbedPcieAdapter> = pcie_devices
        .into_iter()
        .filter_map(|dev| enrich_pcie_device(dev, &pcie_fw_store).ok())
        .collect();

    let report = RadioProbeReport {
        mock_mode: args.mock,
        host_os: std::env::consts::OS.to_string(),
        adapters,
        catalog_size: TIER1_USB_CATALOG.len(),
        pcie_adapters,
        pcie_catalog_size: TIER2_PCIE_CATALOG.len(),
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

fn enrich_pcie_device(
    dev: PcieDeviceInfo,
    fw_store: &PcieFirmwareStore,
) -> Result<ProbedPcieAdapter> {
    let catalog = lookup_pcie_device(dev.vendor_id, dev.device_id);
    let vendor_name = catalog
        .map(|c| c.vendor_name.to_string())
        .unwrap_or_else(|| "Realtek".to_string());
    let product_name = catalog
        .map(|c| c.product_name.to_string())
        .unwrap_or_else(|| dev.product_name.clone());
    let wifi_generation = catalog
        .map(|c| c.wifi_generation.to_string())
        .unwrap_or_else(|| "Wi-Fi 6E".to_string());

    let driver = Rtw89PcieDriver::open(MockRegProxyTransport::new_for_chipset(dev.chipset))?;
    let info: PcieChipInfo = driver.chip_info();
    let caps: RadioCapabilities = driver.capabilities();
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
        .unwrap_or(ChannelBandwidth::Mhz80);

    let capabilities = ProbedChipCapabilities {
        family: info.family.to_string(),
        tx_desc_size: info.tx_desc_size,
        rx_desc_size: info.rx_desc_size,
        supports_ht: caps.supports_ht,
        supports_vht: caps.supports_vht,
        supports_he: caps.supports_he,
        max_bandwidth,
        supported_channel_count: caps.supported_channels.len(),
        awdl_channels,
        firmware_rel_path: Some(dev.chipset.firmware_rel_path().to_string()),
    };

    Ok(ProbedPcieAdapter {
        pci_id: dev.pci_id_string(),
        vendor_id: dev.vendor_id,
        device_id: dev.device_id,
        chipset: dev.chipset,
        chipset_name: dev.chipset.name().to_string(),
        vendor_name,
        product_name,
        wifi_generation,
        device_path: dev.device_path,
        capabilities,
        firmware_status: fw_store.probe(dev.chipset),
    })
}

fn render_human_report(report: &RadioProbeReport) -> String {
    let mut out = String::new();
    let mode_tag = if report.mock_mode { "MOCK" } else { "LIVE" };
    let _ = writeln!(
        out,
        "=== JustDrop Radio Probe: Tier 1 USB & Tier 2 PCIe ({mode_tag}, host={}) ===",
        report.host_os
    );
    let _ = writeln!(
        out,
        "Catalog coverage: {} Tier 1 USB entries (RTL8812BU / RTL8912AU / 0BDA:1A2B), {} Tier 2 PCIe entries (RTL8852CE / RTL8922AE)",
        report.catalog_size, report.pcie_catalog_size
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "[Tier 1 — Dedicated USB Adapters]");
    if report.adapters.is_empty() {
        let _ = writeln!(out, "  No Tier 1 USB Wi-Fi adapters detected on this host.");
        if !cfg!(windows) && !report.mock_mode {
            let _ = writeln!(
                out,
                "  Note: Live WinUSB enumeration is Windows-only. Re-run with `--mock` to inspect simulated adapters."
            );
        }
    } else {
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
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "[Tier 2 — Built-in PCIe Adapters (UMDF regproxy)]");
    if report.pcie_adapters.is_empty() {
        let _ = writeln!(
            out,
            "  No Tier 2 PCIe Wi-Fi adapters (RTL8852CE / RTL8922AE) bound to regproxy detected."
        );
    } else {
        let _ = writeln!(
            out,
            "  {:<10} {:<16} {:<11} {:<16} {:<10} Product",
            "VEN:DEV", "Chipset", "Gen", "Standards", "Max BW"
        );
        let _ = writeln!(out, "  {}", "-".repeat(104));
        for p in &report.pcie_adapters {
            let mut s = Vec::new();
            if p.capabilities.supports_ht {
                s.push("HT");
            }
            if p.capabilities.supports_vht {
                s.push("VHT");
            }
            if p.capabilities.supports_he {
                s.push("HE");
            }
            let _ = writeln!(
                out,
                "  {:<10} {:<16} {:<11} {:<16} {:<10} {}",
                p.pci_id,
                p.chipset_name,
                p.wifi_generation,
                s.join("/"),
                format!("{:?}", p.capabilities.max_bandwidth),
                p.product_name
            );
            let _ = writeln!(
                out,
                "             family={} desc=({}B TX/{}B RX) channels={} awdl={:?} fw={}",
                p.capabilities.family,
                p.capabilities.tx_desc_size,
                p.capabilities.rx_desc_size,
                p.capabilities.supported_channel_count,
                p.capabilities.awdl_channels,
                p.capabilities
                    .firmware_rel_path
                    .as_deref()
                    .unwrap_or("none")
            );
        }
    }

    out
}
