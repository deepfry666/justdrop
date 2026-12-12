//! `justdrop-service` CLI & Windows Service executable.

use clap::Parser;
use justdrop_diag::NativeProbe;
use justdrop_service::{
    CONTROL_PIPE_PATH, CrashMarkerStore, OsOemWifiDriverRestorer, OsPcieRegproxyBinder,
    OsRadioProcessController, PcieRegproxyBinder, RestoreTrigger, ServiceConfig, ServiceRuntime,
    WifiRestorer, WindowsServiceConfig, default_firewall, default_service_data_dir,
    discover_installed_oem_wifi_script, run_as_windows_service,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

struct RollingFileState {
    file: Option<fs::File>,
    current_len: u64,
}

/// Simple rolling-size file writer for SCM service mode (Issue #18 — max 5 MiB + 1 backup).
/// Keeps the log file handle open across writes instead of re-opening on every log line.
struct RollingLogWriter {
    path: PathBuf,
    max_bytes: u64,
    state: Arc<Mutex<RollingFileState>>,
}

impl RollingLogWriter {
    fn new(path: PathBuf) -> Self {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        Self {
            path,
            max_bytes: 5 * 1024 * 1024,
            state: Arc::new(Mutex::new(RollingFileState {
                file: None,
                current_len: 0,
            })),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RollingLogWriter {
    type Writer = RollingFileSink<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        RollingFileSink {
            path: &self.path,
            max_bytes: self.max_bytes,
            state: &self.state,
        }
    }
}

struct RollingFileSink<'a> {
    path: &'a Path,
    max_bytes: u64,
    state: &'a Mutex<RollingFileState>,
}

impl Write for RollingFileSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.file.is_none() {
            if let Some(parent) = self.path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.path)?;
            st.current_len = f.metadata().map(|m| m.len()).unwrap_or(0);
            st.file = Some(f);
        }
        if st.current_len.saturating_add(buf.len() as u64) > self.max_bytes {
            st.file = None;
            let backup = self.path.with_extension("log.1");
            let _ = fs::remove_file(&backup);
            let _ = fs::rename(self.path, &backup);
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.path)?;
            st.current_len = 0;
            st.file = Some(f);
        }
        if let Some(f) = st.file.as_mut() {
            f.write_all(buf)?;
            st.current_len = st.current_len.saturating_add(buf.len() as u64);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = st.file.as_mut() {
            f.flush()?;
        }
        Ok(())
    }
}

fn init_logging(console_mode: bool, log_file: &Path) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if console_mode {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    } else {
        let writer = RollingLogWriter::new(log_file.to_path_buf());
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(writer)
            .try_init();
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "justdrop-service",
    version,
    about = "JustDrop Windows Service host (ACL-protected Named Pipe IPC, radio state machine, and Wi-Fi recovery watchdog)"
)]
struct Cli {
    /// Run in foreground console mode instead of Windows Service Control Manager (SCM).
    #[arg(long)]
    console: bool,

    /// Enable the full Windows real-radio dataplane (Wintun awdl0, RAL radio daemons, mDNS,
    /// BLE wake adverts, and PCIe regproxy binder) in --console mode (requires Administrator).
    #[arg(long)]
    enable_radio: bool,

    /// Control plane Named Pipe path (Windows).
    #[arg(long, default_value = CONTROL_PIPE_PATH)]
    pipe: String,

    /// Data directory for received files and crash recovery marker.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Explicit override for the received files directory.
    #[arg(long)]
    receive_dir: Option<PathBuf>,

    /// Explicit override for the persistent crash marker file path.
    #[arg(long)]
    crash_marker: Option<PathBuf>,

    /// Human-readable device name advertised to nearby Apple devices.
    #[arg(long, default_value = "JustDrop PC")]
    device_name: String,

    /// Maximum "Everyone" visibility duration in seconds (default: 600 = 10 minutes).
    #[arg(long, default_value_t = 600)]
    everyone_timeout_secs: u64,

    /// Execute one-shot Wi-Fi recovery (kill radio, clean awdl0 firewall rules, clear crash marker) and exit.
    #[arg(long)]
    restore_wifi: bool,

    /// Print Windows SCM DelayedAutoStart configuration metadata as JSON and exit.
    #[arg(long)]
    print_service_config: bool,
}

fn build_service_config(cli: &Cli) -> ServiceConfig {
    let data_dir = cli
        .data_dir
        .clone()
        .unwrap_or_else(default_service_data_dir);
    let mut cfg = ServiceConfig::with_data_dir(&data_dir);
    cfg.pipe_path = cli.pipe.clone();
    cfg.device_name = cli.device_name.clone();
    cfg.everyone_timeout = Duration::from_secs(cli.everyone_timeout_secs.clamp(1, 600));
    if let Some(dir) = &cli.receive_dir {
        cfg.receive_dir = dir.clone();
    }
    if let Some(marker) = &cli.crash_marker {
        cfg.crash_marker_path = marker.clone();
    }
    if cli.enable_radio {
        cfg.enable_real_radio_dataplane = true;
    }
    cfg
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    if cli.print_service_config {
        let meta = WindowsServiceConfig::default();
        println!("{}", serde_json::to_string_pretty(&meta)?);
        return Ok(());
    }

    let config = build_service_config(&cli);
    // Issue #10 / SC-11: Harden `%ProgramData%\JustDrop` when running as a Windows Service or
    // using the default privileged data directory, while allowing `--console --data-dir <dir>`
    // to run cleanly under a non-admin user or CI smoke test without requiring SYSTEM/Admin ACLs.
    if let Some(parent) = config.crash_marker_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if cli.console && cli.data_dir.is_some() {
            fs::create_dir_all(parent)?;
            justdrop_core::verify_no_reparse_or_symlink(parent, parent)?;
        } else if let Err(err) = justdrop_service::ensure_hardened_service_dir(parent) {
            if cli.console {
                return Err(format!(
                    "failed to prepare default service data directory '{}' ({err}). \
                     Run as Administrator for full service access, or pass --data-dir <writable-dir> \
                     for unprivileged console testing.",
                    parent.display()
                )
                .into());
            }
            return Err(err.into());
        }
    }
    let log_file = config.log_file_path.clone().unwrap_or_else(|| {
        default_service_data_dir()
            .join("logs")
            .join("justdrop-service.log")
    });
    init_logging(cli.console || cli.restore_wifi, &log_file);

    if cli.restore_wifi {
        let marker_store = CrashMarkerStore::new(&config.crash_marker_path);
        let firewall = default_firewall();
        let proc_ctrl = Arc::new(OsRadioProcessController::discover_from_current_exe()?);
        let oem = Arc::new(OsOemWifiDriverRestorer::new(
            discover_installed_oem_wifi_script(),
        ));
        let restorer = WifiRestorer::new(marker_store, firewall, proc_ctrl).with_oem_restorer(oem);
        let report = restorer.restore_wifi(RestoreTrigger::ManualRequest)?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !report.is_oem_recovery_verified() {
            return Err(
                "OEM Wi-Fi driver rollback did not complete; crash marker preserved".into(),
            );
        }
        return Ok(());
    }

    if !cli.console {
        run_as_windows_service(config)?;
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let res = rt.block_on(async move {
        let probe = Arc::new(NativeProbe);
        let firewall = default_firewall();
        let proc_ctrl = Arc::new(OsRadioProcessController::discover_from_current_exe()?);
        let oem_restorer = Arc::new(OsOemWifiDriverRestorer::new(
            discover_installed_oem_wifi_script(),
        ));
        let pcie_binder: Option<Arc<dyn PcieRegproxyBinder>> = if config.enable_real_radio_dataplane
        {
            Some(Arc::new(OsPcieRegproxyBinder::discover_from_current_exe()))
        } else {
            None
        };
        let service = ServiceRuntime::with_pcie_backends(
            config.clone(),
            probe,
            firewall,
            proc_ctrl,
            Some(oem_restorer),
            pcie_binder,
        )?;
        let watchdog = service.spawn_visibility_watchdog();

        let status = service.status()?;
        if config.enable_real_radio_dataplane {
            tracing::info!(
                state = %status.state,
                pipe = %status.pipe_path,
                log_file = ?status.log_file_path,
                "justdrop-service started in foreground --console --enable-radio mode (full Wintun/AWDL/mDNS/BLE/regproxy dataplane enabled; press Ctrl+C to stop)"
            );
        } else {
            tracing::warn!(
                state = %status.state,
                pipe = %status.pipe_path,
                log_file = ?status.log_file_path,
                "justdrop-service started in foreground --console CONTROL-PLANE-ONLY mode (no Wintun awdl0 / AWDL / mDNS / BLE / PCIe regproxy); start JustDropService or pass --console --enable-radio as Administrator for live Apple AirDrop"
            );
        }

        #[cfg(windows)]
        {
            use justdrop_service::{WindowsNamedPipeServer, WindowsPipeConfig};
            let pipe_cfg = WindowsPipeConfig {
                pipe_path: config.pipe_path.clone(),
                sddl: config.sddl.clone(),
                ..WindowsPipeConfig::default()
            };
            let mut pipe_server = WindowsNamedPipeServer::new(pipe_cfg)?;
            let rpc_shutdown = service.shutdown_notifier();
            let (pipe_shutdown_tx, pipe_shutdown_rx) = tokio::sync::watch::channel(false);

            let stop_bridge = {
                let svc = Arc::clone(&service);
                let rpc_shutdown = Arc::clone(&rpc_shutdown);
                tokio::spawn(async move {
                    let notified = rpc_shutdown.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !svc.is_shutdown_requested() {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {
                                tracing::info!("Ctrl+C received; shutting down and restoring Wi-Fi");
                                let _ = svc.request_shutdown().await;
                            }
                            _ = notified => {}
                        }
                    }
                    let _ = pipe_shutdown_tx.send(true);
                })
            };

            let handler = {
                let svc = Arc::clone(&service);
                Arc::new(move |req, caller| {
                    let svc = Arc::clone(&svc);
                    async move { svc.handle_rpc_with_caller(req, caller).await }
                })
            };

            pipe_server
                .serve_until_shutdown(pipe_shutdown_rx, handler)
                .await?;
            stop_bridge.abort();
        }

        #[cfg(not(windows))]
        {
            let shutdown = service.shutdown_notifier();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("Ctrl+C received; shutting down and restoring Wi-Fi");
                    let _ = service.request_shutdown().await;
                }
                _ = shutdown.notified() => {}
            }
        }

        watchdog.abort();
        Ok::<(), Box<dyn std::error::Error>>(())
    });

    rt.shutdown_timeout(Duration::from_secs(3));
    res
}
