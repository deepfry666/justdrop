//! `justdrop-service` CLI & Windows Service executable.

use clap::Parser;
use justdrop_diag::NativeProbe;
use justdrop_service::{
    CONTROL_PIPE_PATH, CrashMarkerStore, FirewallManager, OsRadioProcessController,
    RestoreTrigger, ServiceConfig, ServiceRuntime, WifiRestorer, WindowsServiceConfig,
    run_as_windows_service,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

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
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    if cli.print_service_config {
        let meta = WindowsServiceConfig::default();
        println!("{}", serde_json::to_string_pretty(&meta)?);
        return Ok(());
    }

    let config = build_service_config(&cli);

    if cli.restore_wifi {
        let marker_store = CrashMarkerStore::new(&config.crash_marker_path);
        let firewall = default_firewall();
        let proc_ctrl = Arc::new(OsRadioProcessController::new(None)?);
        let restorer = WifiRestorer::new(marker_store, firewall, proc_ctrl);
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

    rt.block_on(async move {
        let probe = Arc::new(NativeProbe);
        let firewall = default_firewall();
        let proc_ctrl = Arc::new(OsRadioProcessController::new(None)?);
        let service = ServiceRuntime::new(config.clone(), probe, firewall, proc_ctrl)?;
        let watchdog = service.spawn_visibility_watchdog();

        let status = service.status()?;
        tracing::info!(
            state = %status.state,
            pipe = %status.pipe_path,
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
            let shutdown = service.shutdown_notifier();
            let handler = {
                let svc = Arc::clone(&service);
                Arc::new(move |req| {
                    let svc = Arc::clone(&svc);
                    async move { svc.handle_rpc(req).await }
                })
            };

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        tracing::info!("Ctrl+C received; shutting down and restoring Wi-Fi");
                        let _ = service.request_shutdown().await;
                        break;
                    }
                    _ = shutdown.notified() => break,
                    res = pipe_server.accept_and_serve_one(Arc::clone(&handler)) => {
                        if let Err(err) = res {
                            tracing::warn!("Control Pipe client session ended: {err}");
                        }
                    }
                }
            }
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
    })
}
