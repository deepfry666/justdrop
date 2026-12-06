//! `justdrop-service` CLI & Windows Service executable.

use clap::Parser;
use justdrop_diag::NativeProbe;
use justdrop_service::{
    CONTROL_PIPE_PATH, CrashMarkerStore, FirewallManager, OsOemWifiDriverRestorer,
    OsRadioProcessController, RestoreTrigger, ServiceConfig, ServiceRuntime, WifiRestorer,
    WindowsServiceConfig, discover_installed_oem_wifi_script, run_as_windows_service,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// Simple rolling-size file writer for SCM service mode (Issue #18 — max 5 MiB + 1 backup).
struct RollingLogWriter {
    path: PathBuf,
    max_bytes: u64,
    lock: Arc<Mutex<()>>,
}

impl RollingLogWriter {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_bytes: 5 * 1024 * 1024,
            lock: Arc::new(Mutex::new(())),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RollingLogWriter {
    type Writer = RollingFileSink;

    fn make_writer(&'a self) -> Self::Writer {
        RollingFileSink {
            path: self.path.clone(),
            max_bytes: self.max_bytes,
            lock: Arc::clone(&self.lock),
        }
    }
}

struct RollingFileSink {
    path: PathBuf,
    max_bytes: u64,
    lock: Arc<Mutex<()>>,
}

impl Write for RollingFileSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(&self.path)
            && meta.len().saturating_add(buf.len() as u64) > self.max_bytes
        {
            let backup = self.path.with_extension("log.1");
            let _ = fs::remove_file(&backup);
            let _ = fs::rename(&self.path, &backup);
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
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

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            return PathBuf::from(pd).join("JustDrop");
        }
        PathBuf::from(r"C:\ProgramData\JustDrop")
    }
    #[cfg(not(windows))]
    {
        std::env::temp_dir().join("justdrop-service")
    }
}

fn default_firewall() -> Arc<dyn FirewallManager> {
    #[cfg(windows)]
    {
        Arc::new(justdrop_service::WindowsFirewallManager::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(justdrop_service::MockFirewallManager::new())
    }
}

fn build_service_config(cli: &Cli) -> ServiceConfig {
    let data_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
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
    // Issue #10: Verify and harden the service data directory (%ProgramData%\JustDrop) BEFORE
    // opening the rolling log file or writing any runtime artifacts.
    if let Some(parent) = config.crash_marker_path.parent()
        && !parent.as_os_str().is_empty()
    {
        justdrop_service::ensure_hardened_service_dir(parent)?;
    }
    let log_file = config
        .log_file_path
        .clone()
        .unwrap_or_else(|| default_data_dir().join("logs").join("justdrop-service.log"));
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
        let service = ServiceRuntime::with_pcie_backends(
            config.clone(),
            probe,
            firewall,
            proc_ctrl,
            Some(oem_restorer),
            None,
        )?;
        let watchdog = service.spawn_visibility_watchdog();

        let status = service.status()?;
        tracing::info!(
            state = %status.state,
            pipe = %status.pipe_path,
            log_file = ?status.log_file_path,
            "justdrop-service started in foreground --console mode (press Ctrl+C to stop)"
        );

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
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            tracing::info!("Ctrl+C received; shutting down and restoring Wi-Fi");
                            let _ = svc.request_shutdown().await;
                        }
                        _ = rpc_shutdown.notified() => {}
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
