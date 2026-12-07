//! `justdrop-radio-pcie` — Out-of-process PCIe RAL daemon binary for Tier 2 Realtek adapters
//! (`RTL8852CE` / `RTL8852BE` / `RTL8922AE`) over UMDF 2 `driver/regproxy`.

use clap::{Parser, ValueEnum};
use justdrop_radio_pcie::{
    FirmwareManifest, FirmwareProbeStatus, MockRegProxyTransport, PcieChipInfo, PcieChipset,
    PcieDeviceInfo, PcieFirmwareStore, PcieRadioCounters, PcieRadioDaemon, PcieRadioDriver,
    PcieRadioError, RegProxyEnumerator, RegProxyTransport, Rtl8821aeHardwareProbe,
    Rtl8821aePcieDriver, Rtw89PcieDriver, VerifiedPcieFirmware, WinRegProxyEnumerator,
    build_synthetic_mfw_image, build_synthetic_rtl8821ae_fw_image, probe_rtl8821ae_hardware,
};
use justdrop_radio_proto::{
    AWDL_BSSID, BlockAckConfig, ChannelBandwidth, FrameFlags, FrameMeta, InMemoryControlChannel,
    IpcRadioClient, RadioBackend, RadioCapabilities, RadioFrame, build_dot11_frame,
    control_pipe_path, create_default_duplex_rings, shm_rx_name, shm_tx_name, validate_radio_id,
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Simulated PCIe chipset choice when running with `--mock`.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum MockChipsetArg {
    Rtl8852ce,
    Rtl8852be,
    Rtl8922ae,
    Rtl8821ae,
}

impl From<MockChipsetArg> for PcieChipset {
    fn from(value: MockChipsetArg) -> Self {
        match value {
            MockChipsetArg::Rtl8852ce => PcieChipset::Rtl8852ce,
            MockChipsetArg::Rtl8852be => PcieChipset::Rtl8852be,
            MockChipsetArg::Rtl8922ae => PcieChipset::Rtl8922ae,
            MockChipsetArg::Rtl8821ae => PcieChipset::Rtl8821ae,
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

    /// Firmware root directory to search for `rtw89/rtw8852c_fw-1.bin`, `rtw89/rtw8852b_fw-1.bin`, and `rtw89/rtw8922a_fw-4.bin`.
    #[arg(long = "firmware-dir")]
    firmware_dirs: Vec<PathBuf>,

    /// Optional path to a JSON firmware manifest overriding the built-in SHA-256 allowlist.
    #[arg(long)]
    firmware_manifest: Option<PathBuf>,

    /// Run with an in-memory `MockRegProxyTransport` instead of physical UMDF `regproxy` hardware.
    #[arg(long)]
    mock: bool,

    /// Chipset to emulate in `--mock` mode (`rtl8852ce`, `rtl8852be`, `rtl8922ae`, or `rtl8821ae`).
    #[arg(long, value_enum, default_value_t = MockChipsetArg::Rtl8852ce)]
    mock_chipset: MockChipsetArg,

    /// Emit machine-readable JSON output for `--probe` and `--mock` self-check reports.
    #[arg(long)]
    json: bool,

    /// Run a deterministic RF sniff diagnostic for `SECONDS` seconds, print JSON summary, and exit.
    #[arg(long, value_name = "SECONDS")]
    sniff: Option<u64>,

    /// Primary Wi-Fi channel used by `--sniff` (default: 149 for 5 GHz AWDL).
    #[arg(long, default_value_t = 149)]
    channel: u16,

    /// Channel bandwidth in MHz used by `--sniff` (`20`, `40`, or `80`; default: `80`).
    #[arg(long, default_value_t = 80)]
    bw: u16,

    /// When running `--sniff`, inject a test AWDL Action PSF beacon frame on the active channel.
    #[arg(long)]
    tx_beacon: bool,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    rtl8821ae_probe: Option<Rtl8821aeHardwareProbe>,
}

#[derive(Debug, Serialize)]
struct MockSelfCheckReport {
    radio_id: String,
    chip_name: String,
    backend_kind: String,
    ok: bool,
}

#[derive(Debug, Serialize)]
struct SniffReport {
    chip_name: String,
    mock_mode: bool,
    duration_secs: u64,
    channel: u16,
    bandwidth_mhz: u16,
    bar_index: u8,
    bar_length: u64,
    batch_ioctl: bool,
    efuse_mac: Option<String>,
    station_mac: String,
    rfe_type: u8,
    tx_beacon_requested: bool,
    tx_beacon_sent: bool,
    #[serde(flatten)]
    counters: PcieRadioCounters,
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

    if let Some(secs) = cli.sniff {
        return run_sniff_mode(&cli, &fw_store, secs);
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
    let mut rtl8821ae_probe = None;
    let devices = if cli.mock {
        let chip: PcieChipset = cli.mock_chipset.into();
        let transport = MockRegProxyTransport::new_for_chipset(chip);
        let devs: Vec<PcieDeviceInfo> = transport.pcie_device_info().into_iter().collect();
        if chip == PcieChipset::Rtl8821ae {
            match probe_rtl8821ae_hardware(&transport) {
                Ok(p) => rtl8821ae_probe = Some(p),
                Err(err) => tracing::warn!("mock RTL8821AE read-only probe failed: {err}"),
            }
        }
        devs
    } else {
        match WinRegProxyEnumerator::new().enumerate() {
            Ok(list) => {
                if let Some(dev) = list.iter().find(|d| d.chipset == PcieChipset::Rtl8821ae) {
                    match WinRegProxyEnumerator::new().open_path(&dev.device_path) {
                        Ok(transport) => match probe_rtl8821ae_hardware(transport.as_ref()) {
                            Ok(p) => rtl8821ae_probe = Some(p),
                            Err(err) => {
                                tracing::warn!("live RTL8821AE read-only probe failed: {err}");
                            }
                        },
                        Err(err) => {
                            tracing::warn!(
                                path = %dev.device_path,
                                "failed to open RTL8821AE regproxy for read-only probe: {err}"
                            );
                        }
                    }
                }
                list
            }
            Err(err) => {
                tracing::error!("regproxy PCIe enumeration failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    };

    let mut firmware = vec![
        fw_store.probe(PcieChipset::Rtl8852ce),
        fw_store.probe(PcieChipset::Rtl8852be),
        fw_store.probe(PcieChipset::Rtl8922ae),
    ];
    if rtl8821ae_probe.is_some() || devices.iter().any(|d| d.chipset == PcieChipset::Rtl8821ae) {
        firmware.push(fw_store.probe(PcieChipset::Rtl8821ae));
    }

    let report = ProbeReport {
        radio_id: cli.radio_id.clone(),
        control_pipe: control_pipe_path(&cli.radio_id).unwrap_or_default(),
        shm_tx: shm_tx_name(&cli.radio_id).unwrap_or_default(),
        shm_rx: shm_rx_name(&cli.radio_id).unwrap_or_default(),
        mock_mode: cli.mock,
        devices,
        firmware,
        rtl8821ae_probe,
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
        if let Some(ref p) = report.rtl8821ae_probe {
            println!(
                "  RTL8821AE HW: SYS_CFG={:#010X} (cut={}, foundry={}, bt_combo={}) BAR{}={:#X} CR={:#06X} PCIE_CTRL={:#010X}",
                p.sys_cfg,
                p.chip_cut,
                if p.vendor_umc { "UMC" } else { "TSMC" },
                p.bt_combo,
                p.bar_index,
                p.bar_length,
                p.cr,
                p.pcie_ctrl,
            );
            println!(
                "  RTL8821AE eFuse: MAC={} (MACID0={}) VID:DID={:04X}:{:04X} crystal={:#04X} rfe={:#04X} ({} phys bytes)",
                p.efuse
                    .mac_address_display
                    .as_deref()
                    .unwrap_or("<unprogrammed>"),
                p.macid0_register.as_deref().unwrap_or("<unset>"),
                p.efuse.pci_vid,
                p.efuse.pci_did,
                p.efuse.crystal_cap,
                p.efuse.rfe_option,
                p.efuse.physical_bytes_read,
            );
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

/// Unified runtime wrapper dispatching between `rtw89` (`RTL8852CE`/`8852BE`/`8922AE`) and
/// experimental `rtwn` (`RTL8821AE`) PCIe drivers for daemon and `--sniff` modes.
enum AnyPcieDriver<T: RegProxyTransport> {
    Rtw89(Box<Rtw89PcieDriver<T>>),
    Rtl8821ae(Box<Rtl8821aePcieDriver<T>>),
}

impl<T: RegProxyTransport> AnyPcieDriver<T> {
    #[cfg(windows)]
    fn chipset(&self) -> PcieChipset {
        match self {
            Self::Rtw89(d) => d.chipset(),
            Self::Rtl8821ae(d) => d.chipset(),
        }
    }

    fn set_sniffer_mode(&mut self, enabled: bool) {
        match self {
            Self::Rtw89(d) => d.set_sniffer_mode(enabled),
            Self::Rtl8821ae(d) => d.set_sniffer_mode(enabled),
        }
    }

    fn station_mac(&self) -> [u8; 6] {
        match self {
            Self::Rtw89(d) => d.station_mac(),
            Self::Rtl8821ae(d) => d.station_mac(),
        }
    }

    fn efuse_mac(&self) -> Option<[u8; 6]> {
        match self {
            Self::Rtw89(d) => d.efuse_mac(),
            Self::Rtl8821ae(d) => d.efuse_mac(),
        }
    }

    fn rfe_type(&self) -> u8 {
        match self {
            Self::Rtw89(d) => d.rfe_type(),
            Self::Rtl8821ae(d) => d.rfe_type(),
        }
    }

    fn bar_index(&self) -> u8 {
        match self {
            Self::Rtw89(d) => d.bar_index(),
            Self::Rtl8821ae(d) => d.bar_index(),
        }
    }

    fn bar_length(&self) -> u64 {
        match self {
            Self::Rtw89(d) => d.bar_length(),
            Self::Rtl8821ae(d) => d.bar_length(),
        }
    }

    fn supports_batch_ioctl(&self) -> bool {
        match self {
            Self::Rtw89(d) => d.supports_batch_ioctl(),
            Self::Rtl8821ae(d) => d.supports_batch_ioctl(),
        }
    }

    fn drain_rpq(&self) -> justdrop_radio_pcie::Result<u64> {
        match self {
            Self::Rtw89(d) => d.drain_rpq(),
            Self::Rtl8821ae(_) => Ok(0),
        }
    }
}

impl<T: RegProxyTransport> PcieRadioDriver for AnyPcieDriver<T> {
    fn chip_info(&self) -> PcieChipInfo {
        match self {
            Self::Rtw89(d) => d.chip_info(),
            Self::Rtl8821ae(d) => d.chip_info(),
        }
    }

    fn capabilities(&self) -> RadioCapabilities {
        match self {
            Self::Rtw89(d) => d.capabilities(),
            Self::Rtl8821ae(d) => d.capabilities(),
        }
    }

    fn init_and_load_firmware(
        &mut self,
        fw: &VerifiedPcieFirmware,
    ) -> justdrop_radio_pcie::Result<()> {
        match self {
            Self::Rtw89(d) => d.init_and_load_firmware(fw),
            Self::Rtl8821ae(d) => d.init_and_load_firmware(fw),
        }
    }

    fn set_channel(
        &mut self,
        channel: u16,
        bw: ChannelBandwidth,
    ) -> justdrop_radio_pcie::Result<()> {
        match self {
            Self::Rtw89(d) => d.set_channel(channel, bw),
            Self::Rtl8821ae(d) => d.set_channel(channel, bw),
        }
    }

    fn set_mac_address(&mut self, mac: [u8; 6]) -> justdrop_radio_pcie::Result<()> {
        match self {
            Self::Rtw89(d) => d.set_mac_address(mac),
            Self::Rtl8821ae(d) => d.set_mac_address(mac),
        }
    }

    fn configure_block_ack(&mut self, config: BlockAckConfig) -> justdrop_radio_pcie::Result<()> {
        match self {
            Self::Rtw89(d) => d.configure_block_ack(config),
            Self::Rtl8821ae(d) => d.configure_block_ack(config),
        }
    }

    fn start(&mut self) -> justdrop_radio_pcie::Result<()> {
        match self {
            Self::Rtw89(d) => d.start(),
            Self::Rtl8821ae(d) => d.start(),
        }
    }

    fn stop(&mut self) -> justdrop_radio_pcie::Result<()> {
        match self {
            Self::Rtw89(d) => d.stop(),
            Self::Rtl8821ae(d) => d.stop(),
        }
    }

    fn encode_tx_frame(
        &self,
        meta: &FrameMeta,
        payload: &[u8],
    ) -> justdrop_radio_pcie::Result<Vec<u8>> {
        match self {
            Self::Rtw89(d) => d.encode_tx_frame(meta, payload),
            Self::Rtl8821ae(d) => d.encode_tx_frame(meta, payload),
        }
    }

    fn decode_rx_frame(
        &self,
        raw_dma_packet: &[u8],
    ) -> justdrop_radio_pcie::Result<Vec<RadioFrame>> {
        match self {
            Self::Rtw89(d) => d.decode_rx_frame(raw_dma_packet),
            Self::Rtl8821ae(d) => d.decode_rx_frame(raw_dma_packet),
        }
    }

    fn transmit_frame(&self, meta: &FrameMeta, payload: &[u8]) -> justdrop_radio_pcie::Result<()> {
        match self {
            Self::Rtw89(d) => d.transmit_frame(meta, payload),
            Self::Rtl8821ae(d) => d.transmit_frame(meta, payload),
        }
    }

    fn transmit_frames_batch(
        &self,
        frames: &[(FrameMeta, &[u8])],
    ) -> std::result::Result<usize, (usize, PcieRadioError)> {
        match self {
            Self::Rtw89(d) => d.transmit_frames_batch(frames),
            Self::Rtl8821ae(d) => d.transmit_frames_batch(frames),
        }
    }

    fn receive_frames(&self) -> justdrop_radio_pcie::Result<Vec<RadioFrame>> {
        match self {
            Self::Rtw89(d) => d.receive_frames(),
            Self::Rtl8821ae(d) => d.receive_frames(),
        }
    }

    fn supports_irq(&self) -> bool {
        match self {
            Self::Rtw89(d) => d.supports_irq(),
            Self::Rtl8821ae(d) => d.supports_irq(),
        }
    }

    fn wait_for_rx_irq(&self, timeout_ms: u32) -> justdrop_radio_pcie::Result<bool> {
        match self {
            Self::Rtw89(d) => d.wait_for_rx_irq(timeout_ms),
            Self::Rtl8821ae(d) => d.wait_for_rx_irq(timeout_ms),
        }
    }

    fn counters(&self) -> PcieRadioCounters {
        match self {
            Self::Rtw89(d) => d.counters(),
            Self::Rtl8821ae(d) => d.counters(),
        }
    }
}

fn open_mock_driver(
    chipset: PcieChipset,
    bar_len: Option<usize>,
) -> Result<(AnyPcieDriver<MockRegProxyTransport>, VerifiedPcieFirmware), String> {
    if chipset == PcieChipset::Rtl8821ae {
        let transport = MockRegProxyTransport::new_for_chipset(chipset);
        let synthetic_8051 = build_synthetic_rtl8821ae_fw_image(29, 0, &[0x90u8; 4608]);
        let fw = VerifiedPcieFirmware::synthetic_for_mock(chipset, synthetic_8051)
            .map_err(|e| format!("failed to build synthetic RTL8821AE firmware: {e}"))?;
        let driver = Rtl8821aePcieDriver::open(transport)
            .map_err(|e| format!("mock RTL8821AE PCIe driver open failed: {e}"))?;
        return Ok((AnyPcieDriver::Rtl8821ae(Box::new(driver)), fw));
    }

    let transport = match bar_len {
        Some(len) => MockRegProxyTransport::new_for_chipset_with_bar_len(chipset, len),
        None => MockRegProxyTransport::new_for_chipset(chipset),
    };
    let synthetic_mfw = build_synthetic_mfw_image(
        (0, 27, 122, 0),
        &[
            (0x0010_0000, 2, &[0x5Au8; 2048]),
            (0x0021_B000, 1, &[0xA5u8; 1024]),
        ],
    );
    let fw = VerifiedPcieFirmware::synthetic_for_mock(chipset, synthetic_mfw)
        .map_err(|e| format!("failed to build synthetic mock firmware: {e}"))?;
    let driver = Rtw89PcieDriver::open(transport)
        .map_err(|e| format!("mock PCIe driver open failed: {e}"))?;
    Ok((AnyPcieDriver::Rtw89(Box::new(driver)), fw))
}

fn run_mock_daemon(cli: &Cli) -> ExitCode {
    let (mut driver, synthetic_fw) = match open_mock_driver(cli.mock_chipset.into(), None) {
        Ok(pair) => pair,
        Err(msg) => {
            tracing::error!("{msg}");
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
struct HighResTimerGuard(bool);

#[cfg(windows)]
impl HighResTimerGuard {
    fn acquire() -> Self {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn timeBeginPeriod(uperiod: u32) -> u32;
        }
        // SAFETY: Requests 1 ms Windows scheduler tick so the RAL TX/RX pump wakes within
        // 1 ms instead of the 15.625 ms default timer quantum. Paired with `timeEndPeriod(1)` in Drop.
        let ok = unsafe { timeBeginPeriod(1) } == 0;
        Self(ok)
    }
}

#[cfg(windows)]
impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        if self.0 {
            #[link(name = "winmm")]
            unsafe extern "system" {
                fn timeEndPeriod(uperiod: u32) -> u32;
            }
            // SAFETY: Paired 1:1 with `timeBeginPeriod(1)` in `acquire()`.
            let _ = unsafe { timeEndPeriod(1) };
        }
    }
}

#[cfg(windows)]
fn open_live_driver(
    cli: &Cli,
    fw_store: &PcieFirmwareStore,
) -> Result<
    (
        AnyPcieDriver<justdrop_radio_pcie::WinRegProxyTransport>,
        VerifiedPcieFirmware,
    ),
    String,
> {
    let device_path = if let Some(ref explicit) = cli.device_path {
        explicit.clone()
    } else {
        let devices = WinRegProxyEnumerator::new()
            .enumerate()
            .map_err(|e| format!("regproxy PCIe enumeration failed: {e}"))?;
        devices
            .into_iter()
            .next()
            .ok_or_else(|| {
                "no supported PCIe Wi-Fi adapter (RTL8852CE / RTL8852BE / RTL8922AE / RTL8821AE) bound to regproxy found"
                    .to_string()
            })?
            .device_path
    };
    let transport = justdrop_radio_pcie::WinRegProxyTransport::open(&device_path)
        .map_err(|e| format!("failed to open regproxy device '{device_path}': {e}"))?;
    let dev_info = transport
        .device_info()
        .map_err(|e| format!("failed to query regproxy device info: {e}"))?;
    let driver = if dev_info.vendor_id == justdrop_radio_pcie::REALTEK_PCI_VENDOR_ID
        && dev_info.device_id == justdrop_radio_pcie::RTL8821AE_PCI_DEVICE_ID
    {
        let drv = Rtl8821aePcieDriver::open(transport)
            .map_err(|e| format!("failed to initialize RTL8821AE PCIe driver: {e}"))?;
        AnyPcieDriver::Rtl8821ae(Box::new(drv))
    } else {
        let drv = Rtw89PcieDriver::open(transport)
            .map_err(|e| format!("failed to initialize rtw89 PCIe driver: {e}"))?;
        AnyPcieDriver::Rtw89(Box::new(drv))
    };
    let chipset = driver.chipset();
    let fw = fw_store
        .load_verified(chipset)
        .map_err(|e| format!("firmware verification failed for {chipset}: {e}"))?;
    Ok((driver, fw))
}

#[cfg(windows)]
fn run_live_daemon(cli: &Cli, fw_store: &PcieFirmwareStore) -> ExitCode {
    use justdrop_radio_pcie::daemon::windows_pipe::NamedPipeControlServer;
    use justdrop_radio_proto::{DEFAULT_RING_CAPACITY, DuplexRingEndpoint, ShmRegion};

    let _high_res_timer = HighResTimerGuard::acquire();

    let (mut driver, fw) = match open_live_driver(cli, fw_store) {
        Ok(pair) => pair,
        Err(msg) => {
            tracing::error!("{msg}");
            return ExitCode::FAILURE;
        }
    };
    let chipset = driver.chipset();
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
    if summary.device_disconnected {
        tracing::error!(
            ?summary,
            %chipset,
            "PCIe radio hardware disconnected; exiting with failure status"
        );
        return ExitCode::FAILURE;
    }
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

fn parse_bandwidth_mhz(bw_mhz: u16) -> Result<ChannelBandwidth, String> {
    match bw_mhz {
        20 => Ok(ChannelBandwidth::Mhz20),
        40 => Ok(ChannelBandwidth::Mhz40),
        80 => Ok(ChannelBandwidth::Mhz80),
        other => Err(format!("unsupported --bw {other} (expected 20, 40, or 80)")),
    }
}

fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Builds a minimal well-formed 802.11 Apple AWDL Vendor-Specific Action (PSF) test beacon
/// (`FC=0x00D0`, `DA=FF:FF:FF:FF:FF:FF`, `SA=station_mac`, `BSSID=00:25:00:ff:94:73`).
fn build_test_awdl_action_beacon(station_mac: [u8; 6]) -> Vec<u8> {
    // 802.11 Action frame body:
    //   Category: 0x7F (Vendor Specific)
    //   Apple OUI: 0x00, 0x17, 0xF2
    //   Type: 0x08 (AWDL)
    //   AWDL Header (12 bytes):
    //     type=0x08, version=0x10 (v1.0), subtype=0x00 (PSF), reserved=0x00,
    //     phy_time=0, target_time=0
    let body: [u8; 17] = [
        0x7F, // Vendor Specific Action
        0x00, 0x17, 0xF2, // Apple OUI
        0x08, // AWDL type
        0x08, 0x10, 0x00, 0x00, // AWDL v1.0 PSF header
        0x00, 0x00, 0x00, 0x00, // phy_time
        0x00, 0x00, 0x00, 0x00, // target_time
    ];
    build_dot11_frame(0x00D0, [0xFF; 6], station_mac, AWDL_BSSID, &body)
}

fn execute_sniff<T: RegProxyTransport>(
    driver: &mut AnyPcieDriver<T>,
    fw: &VerifiedPcieFirmware,
    cli: &Cli,
    duration_secs: u64,
    bw: ChannelBandwidth,
    mock_mode: bool,
) -> ExitCode {
    if let Err(err) = driver.init_and_load_firmware(fw) {
        tracing::error!("sniff firmware/init failed: {err}");
        return ExitCode::FAILURE;
    }

    if let Err(err) = driver.set_channel(cli.channel, bw) {
        tracing::error!(
            channel = cli.channel,
            bw_mhz = cli.bw,
            "sniff set_channel failed: {err}"
        );
        return ExitCode::FAILURE;
    }

    driver.set_sniffer_mode(true);
    if let Err(err) = driver.start() {
        tracing::error!("sniff start failed: {err}");
        return ExitCode::FAILURE;
    }

    let station_mac = driver.station_mac();
    let efuse_mac = driver.efuse_mac().map(format_mac);
    let rfe_type = driver.rfe_type();
    let bar_index = driver.bar_index();
    let bar_length = driver.bar_length();
    let batch_ioctl = driver.supports_batch_ioctl();
    let chip_name = driver.chip_info().name.to_string();

    tracing::info!(
        chip = %chip_name,
        channel = cli.channel,
        bw_mhz = cli.bw,
        bar_index,
        bar_length = format_args!("0x{bar_length:x}"),
        batch_ioctl,
        efuse_mac = efuse_mac.as_deref().unwrap_or("none"),
        station_mac = %format_mac(station_mac),
        rfe_type,
        duration_secs,
        tx_beacon = cli.tx_beacon,
        "starting PCIe RF sniff"
    );

    let mut tx_beacon_sent = false;
    if cli.tx_beacon {
        let beacon = build_test_awdl_action_beacon(station_mac);
        let meta = FrameMeta {
            timestamp_us: 0,
            channel: cli.channel,
            bandwidth: bw,
            rssi_dbm: -30,
            rate_mbps: 12,
            flags: FrameFlags::AWDL_ACTION | FrameFlags::INJECT_NO_ACK,
            payload_len: beacon.len() as u32,
            crc32: 0,
        };
        match driver.transmit_frame(&meta, &beacon) {
            Ok(()) => {
                tx_beacon_sent = true;
                tracing::info!(
                    bytes = beacon.len(),
                    channel = cli.channel,
                    "injected test AWDL Action PSF beacon"
                );
            }
            Err(err) => {
                tracing::warn!("test AWDL Action beacon TX failed: {err}");
            }
        }
    }

    let mut logged_awdl = 0usize;
    let deadline = Instant::now() + Duration::from_secs(duration_secs);
    loop {
        match driver.receive_frames() {
            Ok(frames) => {
                for frame in frames {
                    if frame.meta.flags.contains(FrameFlags::AWDL_ACTION) && logged_awdl < 8 {
                        logged_awdl += 1;
                        let sa = if frame.payload.len() >= 16 {
                            format_mac([
                                frame.payload[10],
                                frame.payload[11],
                                frame.payload[12],
                                frame.payload[13],
                                frame.payload[14],
                                frame.payload[15],
                            ])
                        } else {
                            "short".to_string()
                        };
                        tracing::info!(
                            sa = %sa,
                            rssi_dbm = frame.meta.rssi_dbm,
                            rate_mbps = frame.meta.rate_mbps,
                            len = frame.payload.len(),
                            "rx AWDL Action frame"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::warn!("sniff receive_frames error: {err}");
            }
        }
        if let Err(err) = driver.drain_rpq() {
            tracing::warn!("sniff drain_rpq error: {err}");
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;
        if !mock_mode && driver.supports_irq() {
            let wait_ms = remaining.as_millis().clamp(1, 25) as u32;
            let wait_start = Instant::now();
            match driver.wait_for_rx_irq(wait_ms) {
                Ok(true) => {}
                Ok(false) => {
                    if wait_start.elapsed() < Duration::from_millis(1) {
                        std::thread::sleep(remaining.min(Duration::from_millis(5)));
                    }
                }
                Err(err) => {
                    tracing::debug!("sniff wait_for_rx_irq fallback: {err}");
                    std::thread::sleep(remaining.min(Duration::from_millis(5)));
                }
            }
        } else {
            std::thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }

    let counters: PcieRadioCounters = driver.counters();
    if let Err(err) = driver.stop() {
        tracing::warn!("sniff stop error: {err}");
    }

    let report = SniffReport {
        chip_name,
        mock_mode,
        duration_secs,
        channel: cli.channel,
        bandwidth_mhz: cli.bw,
        bar_index,
        bar_length,
        batch_ioctl,
        efuse_mac,
        station_mac: format_mac(station_mac),
        rfe_type,
        tx_beacon_requested: cli.tx_beacon,
        tx_beacon_sent,
        counters,
    };

    tracing::info!(
        rxq_hw_idx = report.counters.rxq_hw_idx,
        rpq_hw_idx = report.counters.rpq_hw_idx,
        rx_packets = report.counters.rx_packets,
        awdl_action_frames = report.counters.awdl_action_frames,
        tx_ok = report.counters.tx_ok,
        rpq_reclaimed = report.counters.rpq_reclaimed,
        last_rssi_dbm = report.counters.last_rssi_dbm,
        "RF sniff complete"
    );

    match serde_json::to_string_pretty(&report) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            tracing::error!("failed to serialize sniff report: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_sniff_mode(cli: &Cli, fw_store: &PcieFirmwareStore, duration_secs: u64) -> ExitCode {
    let bw = match parse_bandwidth_mhz(cli.bw) {
        Ok(bw) => bw,
        Err(msg) => {
            tracing::error!("{msg}");
            return ExitCode::FAILURE;
        }
    };

    if cli.mock {
        let (mut driver, synthetic_fw) =
            match open_mock_driver(cli.mock_chipset.into(), Some(0x10_0000)) {
                Ok(pair) => pair,
                Err(msg) => {
                    tracing::error!("{msg}");
                    return ExitCode::FAILURE;
                }
            };
        return execute_sniff(&mut driver, &synthetic_fw, cli, duration_secs, bw, true);
    }

    run_live_sniff(cli, fw_store, duration_secs, bw)
}

#[cfg(windows)]
fn run_live_sniff(
    cli: &Cli,
    fw_store: &PcieFirmwareStore,
    duration_secs: u64,
    bw: ChannelBandwidth,
) -> ExitCode {
    let (mut driver, fw) = match open_live_driver(cli, fw_store) {
        Ok(pair) => pair,
        Err(msg) => {
            tracing::error!("{msg}");
            return ExitCode::FAILURE;
        }
    };
    execute_sniff(&mut driver, &fw, cli, duration_secs, bw, false)
}

#[cfg(not(windows))]
fn run_live_sniff(
    _cli: &Cli,
    _fw_store: &PcieFirmwareStore,
    _duration_secs: u64,
    _bw: ChannelBandwidth,
) -> ExitCode {
    tracing::error!(
        "live --sniff mode requires Windows UMDF regproxy hardware; pass --mock on this OS"
    );
    ExitCode::FAILURE
}
