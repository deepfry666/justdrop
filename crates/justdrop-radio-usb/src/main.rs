//! `justdrop-radio-usb` — Out-of-process WinUSB radio daemon binary for Tier 1 Realtek adapters.

use clap::{Parser, ValueEnum};
use justdrop_radio_proto::{
    InMemoryControlChannel, IpcRadioClient, RadioBackend, control_pipe_path,
    create_default_duplex_rings, shm_rx_name, shm_tx_name, validate_radio_id,
};
use justdrop_radio_usb::{
    FirmwareManifest, FirmwareProbeStatus, FirmwareStore, MockUsbTransport, Rtl8812buDriver,
    Rtl8912auDriver, UsbChipset, UsbDeviceInfo, UsbEnumerator, UsbRadioDaemon, UsbRadioDriver,
    UsbTransport, VerifiedFirmware, WinUsbEnumerator, modeswitch_device,
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Simulated chipset choice when running with `--mock`.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum MockChipsetArg {
    Rtl8812bu,
    Rtl8912au,
}

impl From<MockChipsetArg> for UsbChipset {
    fn from(value: MockChipsetArg) -> Self {
        match value {
            MockChipsetArg::Rtl8812bu => UsbChipset::Rtl8812bu,
            MockChipsetArg::Rtl8912au => UsbChipset::Rtl8912au,
        }
    }
}

/// JustDrop Tier 1 WinUSB Radio Abstraction Layer (RAL) daemon.
#[derive(Debug, Parser)]
#[command(name = "justdrop-radio-usb", version, about)]
struct Cli {
    /// Probe attached Tier 1 USB adapters and firmware status, print JSON report, and exit.
    #[arg(long)]
    probe: bool,

    /// RAL radio instance identifier used for Named Pipe and SHM ring names (e.g., `usb0`).
    #[arg(long, default_value = "usb0")]
    radio_id: String,

    /// Firmware root directory to search for `rtw88/rtw8822b_fw.bin` and `rtw89/rtw8922a_fw-4.bin`.
    #[arg(long = "firmware-dir")]
    firmware_dirs: Vec<PathBuf>,

    /// Optional path to a JSON firmware manifest overriding the built-in SHA-256 allowlist.
    #[arg(long)]
    firmware_manifest: Option<PathBuf>,

    /// Run with an in-memory `MockUsbTransport` instead of physical WinUSB hardware.
    #[arg(long)]
    mock: bool,

    /// Chipset to emulate in `--mock` mode (`rtl8812bu` or `rtl8912au`).
    #[arg(long, value_enum, default_value_t = MockChipsetArg::Rtl8912au)]
    mock_chipset: MockChipsetArg,
}

#[derive(Debug, Serialize)]
struct ProbeReport {
    radio_id: String,
    control_pipe: String,
    shm_tx: String,
    shm_rx: String,
    mock_mode: bool,
    devices: Vec<UsbDeviceInfo>,
    firmware: Vec<FirmwareProbeStatus>,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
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

fn build_firmware_store(cli: &Cli) -> justdrop_radio_usb::Result<FirmwareStore> {
    let dirs = if cli.firmware_dirs.is_empty() {
        default_firmware_search_dirs()
    } else {
        cli.firmware_dirs.clone()
    };

    if let Some(ref manifest_path) = cli.firmware_manifest {
        let manifest = FirmwareManifest::load_from_path(manifest_path)?;
        Ok(FirmwareStore::with_manifest(dirs, manifest))
    } else {
        Ok(FirmwareStore::new(dirs))
    }
}

fn run_probe(cli: &Cli, fw_store: &FirmwareStore) -> ExitCode {
    let devices = if cli.mock {
        let transport = MockUsbTransport::new_for_chipset(cli.mock_chipset.into());
        vec![transport.device_info().clone()]
    } else {
        match WinUsbEnumerator::new().enumerate() {
            Ok(list) => list,
            Err(err) => {
                tracing::error!("USB enumeration failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    };

    let firmware = vec![
        fw_store.probe(UsbChipset::Rtl8812bu),
        fw_store.probe(UsbChipset::Rtl8912au),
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
}

fn run_mock_daemon(cli: &Cli) -> ExitCode {
    let chipset: UsbChipset = cli.mock_chipset.into();
    let transport = MockUsbTransport::new_for_chipset(chipset);
    let synthetic_fw = match VerifiedFirmware::synthetic_for_mock(chipset, vec![0xA5; 4096]) {
        Ok(fw) => fw,
        Err(err) => {
            tracing::error!("failed to build synthetic mock firmware: {err}");
            return ExitCode::FAILURE;
        }
    };

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let (host_rings, radio_rings) = match create_default_duplex_rings() {
        Ok(r) => r,
        Err(err) => {
            tracing::error!("failed to create duplex SPSC rings: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = match chipset {
        UsbChipset::Rtl8812bu => {
            let mut driver = Rtl8812buDriver::new(transport);
            if let Err(err) = driver.init_and_load_firmware(&synthetic_fw) {
                tracing::error!("mock RTL8812BU init failed: {err}");
                return ExitCode::FAILURE;
            }
            run_mock_self_check(ctrl_client, ctrl_server, host_rings, radio_rings, driver)
        }
        UsbChipset::Rtl8912au => {
            let mut driver = Rtl8912auDriver::new(transport).with_experimental(true);
            if let Err(err) = driver.init_and_load_firmware(&synthetic_fw) {
                tracing::error!("mock RTL8912AU init failed: {err}");
                return ExitCode::FAILURE;
            }
            run_mock_self_check(ctrl_client, ctrl_server, host_rings, radio_rings, driver)
        }
        UsbChipset::PreModeswitchCdrom => unreachable!("mock_chipset only accepts ready chipsets"),
    };

    match result {
        Ok(chip_name) => {
            tracing::info!(
                radio_id = %cli.radio_id,
                chip = %chip_name,
                "mock RAL daemon self-check completed cleanly"
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            tracing::error!("mock RAL daemon self-check failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_mock_self_check<D: UsbRadioDriver + 'static>(
    ctrl_client: justdrop_radio_proto::InMemoryControlClient,
    ctrl_server: justdrop_radio_proto::InMemoryControlServer,
    host_rings: justdrop_radio_proto::DuplexRingEndpoint,
    radio_rings: justdrop_radio_proto::DuplexRingEndpoint,
    driver: D,
) -> justdrop_radio_proto::Result<String> {
    let mut daemon = UsbRadioDaemon::new(ctrl_server, radio_rings, driver);
    let shutdown = daemon.shutdown_handle();

    let server_thread = std::thread::spawn(move || daemon.run(Duration::from_millis(5), 32));

    let client = IpcRadioClient::connect(ctrl_client, host_rings)?;
    let caps = client.capabilities()?;
    client.start()?;
    let (_seq, _ts) = client.heartbeat(1, 0)?;
    client.stop()?;
    drop(client);

    shutdown.store(true, std::sync::atomic::Ordering::Release);
    let _summary = server_thread.join();
    Ok(caps.chip_name)
}

#[cfg(windows)]
fn run_live_daemon(cli: &Cli, fw_store: &FirmwareStore) -> ExitCode {
    use justdrop_radio_proto::{DEFAULT_RING_CAPACITY, DuplexRingEndpoint, ShmRegion};
    use justdrop_radio_usb::daemon::windows_pipe::NamedPipeControlServer;
    use justdrop_radio_usb::{
        WinUsbTransport, query_usb_driver_service, try_eject_modeswitch_cdrom,
    };

    let enumerator = WinUsbEnumerator::new();
    let devices = match enumerator.enumerate() {
        Ok(devs) => devs,
        Err(err) => {
            tracing::error!("WinUSB enumeration failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Attempt automatic modeswitch if only pre-modeswitch CD-ROM devices are attached.
    if let Some(cdrom) = devices.iter().find(|d| d.chipset.needs_modeswitch())
        && !devices.iter().any(|d| d.chipset.is_ready_radio())
    {
        let bound_service = query_usb_driver_service(&cdrom.device_path);
        let is_winusb = bound_service
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("winusb"));

        if is_winusb {
            tracing::info!(
                vid_pid = %cdrom.vid_pid_string(),
                "detected WinUSB-bound pre-modeswitch virtual CD-ROM; sending Realtek modeswitch CBW"
            );
            match WinUsbTransport::open(cdrom.clone()) {
                Ok(transport) => match modeswitch_device(&transport) {
                    Ok(outcome) => {
                        tracing::info!(
                            ?outcome,
                            "modeswitch CBW sent; waiting for USB Wi-Fi re-enumeration"
                        );
                    }
                    Err(err) => {
                        tracing::error!("modeswitch failed: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                Err(err) => {
                    tracing::error!("failed to open pre-modeswitch device: {err}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            tracing::info!(
                vid_pid = %cdrom.vid_pid_string(),
                driver = bound_service.as_deref().unwrap_or("usbstor"),
                "detected pre-modeswitch virtual CD-ROM under mass-storage driver; sending IOCTL_STORAGE_EJECT_MEDIA"
            );
            match try_eject_modeswitch_cdrom(cdrom) {
                Ok(true) => {
                    tracing::info!(
                        vid_pid = %cdrom.vid_pid_string(),
                        "ejected virtual CD-ROM via IOCTL_STORAGE_EJECT_MEDIA; waiting for USB Wi-Fi re-enumeration"
                    );
                }
                Ok(false) => {
                    tracing::error!(
                        vid_pid = %cdrom.vid_pid_string(),
                        driver = bound_service.as_deref().unwrap_or("unknown"),
                        "adapter is in virtual CD-ROM mode (not bound to winusb.sys) and no matching CD-ROM interface was found to eject. \
                         Eject the Realtek virtual CD-ROM drive in File Explorer so it switches to Wi-Fi mode, then bind WinUSB to the Wi-Fi interface."
                    );
                    return ExitCode::FAILURE;
                }
                Err(err) => {
                    tracing::error!("virtual CD-ROM modeswitch eject failed: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }

        // Poll up to 6 seconds for the switched Wi-Fi interface to re-enumerate.
        for _ in 0..12 {
            std::thread::sleep(Duration::from_millis(500));
            if let Ok(refreshed) = enumerator.enumerate()
                && refreshed.iter().any(|d| d.chipset.is_ready_radio())
            {
                break;
            }
        }
    }

    let devices = match enumerator.enumerate() {
        Ok(devs) => devs,
        Err(err) => {
            tracing::error!("WinUSB re-enumeration failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let Some(target) = devices.into_iter().find(|d| d.chipset.is_ready_radio()) else {
        tracing::error!("no supported Tier 1 USB Wi-Fi adapter (RTL8812BU / RTL8912AU) found");
        return ExitCode::FAILURE;
    };

    let fw = match fw_store.load_verified(target.chipset) {
        Ok(fw) => fw,
        Err(err) => {
            tracing::error!("firmware verification failed for {}: {err}", target.chipset);
            return ExitCode::FAILURE;
        }
    };

    let transport = match WinUsbTransport::open(target.clone()) {
        Ok(t) => t,
        Err(err) => {
            tracing::error!(
                "failed to open WinUSB device '{}': {err}",
                target.device_path
            );
            return ExitCode::FAILURE;
        }
    };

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

    // Host writes TX -> radio consumes TX; radio writes RX -> host consumes RX.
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

    match target.chipset {
        UsbChipset::Rtl8812bu => {
            let mut driver = Rtl8812buDriver::new(transport);
            if let Err(err) = driver.init_and_load_firmware(&fw) {
                tracing::error!("RTL8812BU firmware download failed: {err}");
                return ExitCode::FAILURE;
            }
            let mut daemon = UsbRadioDaemon::new(control_server, radio_rings, driver);
            let summary = daemon.run(Duration::from_millis(5), 64);
            if summary.device_disconnected {
                tracing::error!(
                    ?summary,
                    "RTL8812BU adapter disconnected; exiting with failure status"
                );
                return ExitCode::FAILURE;
            }
            tracing::info!(?summary, "RTL8812BU RAL daemon stopped cleanly");
            ExitCode::SUCCESS
        }
        UsbChipset::Rtl8912au => {
            let mut driver = Rtl8912auDriver::new(transport);
            if let Err(err) = driver.init_and_load_firmware(&fw) {
                tracing::error!("RTL8912AU firmware download failed: {err}");
                return ExitCode::FAILURE;
            }
            let mut daemon = UsbRadioDaemon::new(control_server, radio_rings, driver);
            let summary = daemon.run(Duration::from_millis(5), 64);
            if summary.device_disconnected {
                tracing::error!(
                    ?summary,
                    "RTL8912AU adapter disconnected; exiting with failure status"
                );
                return ExitCode::FAILURE;
            }
            tracing::info!(?summary, "RTL8912AU RAL daemon stopped cleanly");
            ExitCode::SUCCESS
        }
        UsbChipset::PreModeswitchCdrom => ExitCode::FAILURE,
    }
}

#[cfg(not(windows))]
fn run_live_daemon(_cli: &Cli, _fw_store: &FirmwareStore) -> ExitCode {
    let _ = modeswitch_device;
    tracing::error!(
        "live WinUSB radio mode is only available on Windows; pass --mock or --probe on this OS"
    );
    ExitCode::FAILURE
}
