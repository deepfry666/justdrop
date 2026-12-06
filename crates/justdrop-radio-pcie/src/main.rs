//! `justdrop-radio-pcie` — Out-of-process PCIe RAL daemon binary for Tier 2 Realtek adapters
//! (`RTL8852CE` / `RTL8922AE`) over UMDF 2 `driver/regproxy`.

use clap::{Parser, ValueEnum};
use justdrop_radio_pcie::{
    FirmwareManifest, FirmwareProbeStatus, MockRegProxyTransport, PcieChipset, PcieDeviceInfo,
    PcieFirmwareStore, PcieRadioDaemon, PcieRadioDriver, RegProxyEnumerator, Rtw89PcieDriver,
    VerifiedPcieFirmware, WinRegProxyEnumerator, build_synthetic_mfw_image,
};
use justdrop_radio_proto::{
    InMemoryControlChannel, IpcRadioClient, RadioBackend, control_pipe_path,
    create_default_duplex_rings, shm_rx_name, shm_tx_name, validate_radio_id,
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Simulated PCIe chipset choice when running with `--mock`.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum MockChipsetArg {
    Rtl8852ce,
    Rtl8922ae,
}

impl From<MockChipsetArg> for PcieChipset {
    fn from(value: MockChipsetArg) -> Self {
        match value {
            MockChipsetArg::Rtl8852ce => PcieChipset::Rtl8852ce,
            MockChipsetArg::Rtl8922ae => PcieChipset::Rtl8922ae,
        }
    }
}

/// JustDrop Tier 2 Realtek PCIe (`rtw89`) Radio Abstraction Layer (RAL) daemon.
#[derive(Debug, Parser)]
#[command(name = "justdrop-radio-pcie", version, about)]
struct Cli {
    /// Probe attached `regproxy`-bound PCIe adapters and firmware status, print report, and exit.
    #[arg(long)]
    probe: bool,

    /// RAL radio instance identifier used for Named Pipe and SHM ring names (e.g., `pcie0`).
    #[arg(long, default_value = "pcie0")]
    radio_id: String,

    /// Explicit Windows UMDF `regproxy` device interface path to open instead of auto-selecting.
    #[arg(long)]
    device_path: Option<String>,

    /// Firmware root directory to search for `rtw89/rtw8852c_fw-1.bin` and `rtw89/rtw8922a_fw-4.bin`.
    #[arg(long = "firmware-dir")]
    firmware_dirs: Vec<PathBuf>,

    /// Optional path to a JSON firmware manifest overriding the built-in SHA-256 allowlist.
    #[arg(long)]
    firmware_manifest: Option<PathBuf>,

    /// Run with an in-memory `MockRegProxyTransport` instead of physical UMDF `regproxy` hardware.
    #[arg(long)]
    mock: bool,

    /// Chipset to emulate in `--mock` mode (`rtl8852ce` or `rtl8922ae`).
    #[arg(long, value_enum, default_value_t = MockChipsetArg::Rtl8852ce)]
    mock_chipset: MockChipsetArg,

    /// Emit machine-readable JSON output for `--probe` and `--mock` self-check reports.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct ProbeReport {
    radio_id: String,
    control_pipe: String,
    shm_tx: String,
    shm_rx: String,
    mock_mode: bool,
    devices: Vec<PcieDeviceInfo>,
    firmware: Vec<FirmwareProbeStatus>,
}

#[derive(Debug, Serialize)]
struct MockSelfCheckReport {
    radio_id: String,
    chip_name: String,
    backend_kind: String,
    ok: bool,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();

    if let Err(err) = validate_radio_id(&cli.radio_id) {
        tracing::error!("invalid --radio-id '{}': {err}", cli.radio_id);
        return ExitCode::FAILURE;
    }

    let fw_store = match build_firmware_store(&cli) {
        Ok(store) => store,
        Err(err) => {
            tracing::error!("failed to initialize firmware store: {err}");
            return ExitCode::FAILURE;
        }
    };

    if cli.probe {
        return run_probe(&cli, &fw_store);
    }

    if cli.mock {
        return run_mock_daemon(&cli);
    }

    run_live_daemon(&cli, &fw_store)
}

fn default_firmware_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            dirs.push(PathBuf::from(pd).join("JustDrop").join("firmware"));
        } else {
            dirs.push(PathBuf::from(r"C:\ProgramData\JustDrop\firmware"));
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join("firmware");
        if !dirs.contains(&sibling) {
            dirs.push(sibling);
        }
    }
    let rel = PathBuf::from("firmware");
    if !dirs.contains(&rel) {
        dirs.push(rel);
    }
    dirs
}

fn build_firmware_store(cli: &Cli) -> justdrop_radio_pcie::Result<PcieFirmwareStore> {
    let dirs = if cli.firmware_dirs.is_empty() {
        default_firmware_search_dirs()
    } else {
        cli.firmware_dirs.clone()
    };

    if let Some(ref manifest_path) = cli.firmware_manifest {
        let manifest = FirmwareManifest::load_from_path(manifest_path)?;
        Ok(PcieFirmwareStore::with_manifest(dirs, manifest))
    } else {
        Ok(PcieFirmwareStore::new(dirs))
    }
}

fn run_probe(cli: &Cli, fw_store: &PcieFirmwareStore) -> ExitCode {
    let devices = if cli.mock {
        let transport = MockRegProxyTransport::new_for_chipset(cli.mock_chipset.into());
        transport.pcie_device_info().into_iter().collect()
    } else {
        match WinRegProxyEnumerator::new().enumerate() {
            Ok(list) => list,
            Err(err) => {
                tracing::error!("regproxy PCIe enumeration failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    };

    let firmware = vec![
        fw_store.probe(PcieChipset::Rtl8852ce),
        fw_store.probe(PcieChipset::Rtl8922ae),
    ];

    let report = ProbeReport {
        radio_id: cli.radio_id.clone(),
        control_pipe: control_pipe_path(&cli.radio_id).unwrap_or_default(),
        shm_tx: shm_tx_name(&cli.radio_id).unwrap_or_default(),
        shm_rx: shm_rx_name(&cli.radio_id).unwrap_or_default(),
        mock_mode: cli.mock,
        devices,
        firmware,
    };

    if cli.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                tracing::error!("failed to serialize probe report: {err}");
                ExitCode::FAILURE
            }
        }
    } else {
        println!(
            "JustDrop PCIe Radio Probe (radio_id={}, mock={})",
            report.radio_id, report.mock_mode
        );
        println!("  Control Pipe: {}", report.control_pipe);
        println!("  SHM TX/RX:    {} / {}", report.shm_tx, report.shm_rx);
        if report.devices.is_empty() {
            println!("  PCIe Devices: none detected");
        } else {
            for dev in &report.devices {
                println!(
                    "  PCIe Device:  {} ({}) [{}] -> {}",
                    dev.chipset,
                    dev.pci_id_string(),
                    dev.product_name,
                    dev.device_path
                );
            }
        }
        for fw in &report.firmware {
            println!(
                "  Firmware:     {} ({}) -> verified={} ({})",
                fw.chipset, fw.relative_path, fw.verified, fw.detail
            );
        }
        ExitCode::SUCCESS
    }
}

fn run_mock_daemon(cli: &Cli) -> ExitCode {
    let chipset: PcieChipset = cli.mock_chipset.into();
    let transport = MockRegProxyTransport::new_for_chipset(chipset);
    let synthetic_mfw = build_synthetic_mfw_image(
        (0, 27, 122, 0),
        &[
            (0x0010_0000, 2, &[0x5Au8; 2048]),
            (0x0021_B000, 1, &[0xA5u8; 1024]),
        ],
    );
    let synthetic_fw = match VerifiedPcieFirmware::synthetic_for_mock(chipset, synthetic_mfw) {
        Ok(fw) => fw,
        Err(err) => {
            tracing::error!("failed to build synthetic mock firmware: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut driver = match Rtw89PcieDriver::open(transport) {
        Ok(drv) => drv,
        Err(err) => {
            tracing::error!("mock PCIe driver open failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = driver.init_and_load_firmware(&synthetic_fw) {
        tracing::error!("mock PCIe firmware load failed: {err}");
        return ExitCode::FAILURE;
    }

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (host_rings, radio_rings) = match create_default_duplex_rings() {
        Ok(r) => r,
        Err(err) => {
            tracing::error!("failed to create duplex SPSC rings: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut daemon = PcieRadioDaemon::new(ctrl_server, radio_rings, driver);
    let shutdown = daemon.shutdown_handle();
    let server_thread = std::thread::spawn(move || daemon.run(Duration::from_millis(5), 32));

    let self_check = (|| -> justdrop_radio_proto::Result<String> {
        let client = IpcRadioClient::connect(ctrl_client, host_rings)?;
        let caps = client.capabilities()?;
        client.start()?;
        let (_seq, _ts) = client.heartbeat(1, 0)?;
        client.stop()?;
        drop(client);
        Ok(caps.chip_name)
    })();

    shutdown.store(true, std::sync::atomic::Ordering::Release);
    let _summary = server_thread.join();

    match self_check {
        Ok(chip_name) => {
            if cli.json {
                let report = MockSelfCheckReport {
                    radio_id: cli.radio_id.clone(),
                    chip_name,
                    backend_kind: "pcie".to_string(),
                    ok: true,
                };
                if let Ok(json) = serde_json::to_string_pretty(&report) {
                    println!("{json}");
                }
            } else {
                tracing::info!(
                    radio_id = %cli.radio_id,
                    chip = %chip_name,
                    "mock PCIe RAL daemon self-check completed cleanly"
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            tracing::error!("mock PCIe RAL daemon self-check failed: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn run_live_daemon(cli: &Cli, fw_store: &PcieFirmwareStore) -> ExitCode {
    use justdrop_radio_pcie::WinRegProxyTransport;
    use justdrop_radio_pcie::daemon::windows_pipe::NamedPipeControlServer;
    use justdrop_radio_proto::{DEFAULT_RING_CAPACITY, DuplexRingEndpoint, ShmRegion};

    let device_path = if let Some(ref explicit) = cli.device_path {
        explicit.clone()
    } else {
        let enumerator = WinRegProxyEnumerator::new();
        let devices = match enumerator.enumerate() {
            Ok(devs) => devs,
            Err(err) => {
                tracing::error!("regproxy PCIe enumeration failed: {err}");
                return ExitCode::FAILURE;
            }
        };
        let Some(target) = devices.into_iter().next() else {
            tracing::error!(
                "no supported Tier 2 PCIe Wi-Fi adapter (RTL8852CE / RTL8922AE) bound to regproxy found"
            );
            return ExitCode::FAILURE;
        };
        target.device_path
    };

    let transport = match WinRegProxyTransport::open(&device_path) {
        Ok(t) => t,
        Err(err) => {
            tracing::error!("failed to open regproxy device '{device_path}': {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut driver = match Rtw89PcieDriver::open(transport) {
        Ok(d) => d,
        Err(err) => {
            tracing::error!("failed to initialize rtw89 PCIe driver: {err}");
            return ExitCode::FAILURE;
        }
    };

    let chipset = driver.chipset();
    let fw = match fw_store.load_verified(chipset) {
        Ok(fw) => fw,
        Err(err) => {
            tracing::error!("firmware verification failed for {chipset}: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = driver.init_and_load_firmware(&fw) {
        tracing::error!("{chipset} PCIe firmware upload failed: {err}");
        return ExitCode::FAILURE;
    }

    let tx_name = shm_tx_name(&cli.radio_id).expect("radio_id already validated");
    let rx_name = shm_rx_name(&cli.radio_id).expect("radio_id already validated");
    let tx_shm = match ShmRegion::create_named(&tx_name, DEFAULT_RING_CAPACITY) {
        Ok(r) => r,
        Err(err) => {
            tracing::error!("failed to create TX SHM ring '{tx_name}': {err}");
            return ExitCode::FAILURE;
        }
    };
    let rx_shm = match ShmRegion::create_named(&rx_name, DEFAULT_RING_CAPACITY) {
        Ok(r) => r,
        Err(err) => {
            tracing::error!("failed to create RX SHM ring '{rx_name}': {err}");
            return ExitCode::FAILURE;
        }
    };

    let (_host_tx, radio_rx_from_host) = tx_shm.split();
    let (radio_tx_to_host, _host_rx) = rx_shm.split();
    let radio_rings = DuplexRingEndpoint {
        tx: radio_tx_to_host,
        rx: radio_rx_from_host,
    };

    let control_server = match NamedPipeControlServer::bind_and_accept(&cli.radio_id) {
        Ok(srv) => srv,
        Err(err) => {
            tracing::error!("failed to bind RAL control Named Pipe: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut daemon = PcieRadioDaemon::new(control_server, radio_rings, driver);
    let summary = daemon.run(Duration::from_millis(5), 64);
    tracing::info!(?summary, %chipset, "PCIe RAL daemon stopped cleanly");
    ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn run_live_daemon(_cli: &Cli, _fw_store: &PcieFirmwareStore) -> ExitCode {
    tracing::error!(
        "live UMDF regproxy PCIe mode is only available on Windows; pass --mock or --probe on this OS"
    );
    ExitCode::FAILURE
}
