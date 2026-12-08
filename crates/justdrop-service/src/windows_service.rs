//! Windows Service Control Manager (SCM) host integration and `DelayedAutoStart`
//! configuration metadata (`docs/ARCHITECTURE.md` §3.1).

use crate::acl::CONTROL_PIPE_SDDL;
use crate::error::Result;
use crate::ipc::{CONTROL_PIPE_PATH, StartBluetoothServiceResult};
use crate::runtime::PowerEvent;
use serde::{Deserialize, Serialize};

/// Win32 `PBT_APMSUSPEND` (`0x0004`): system is suspending operation (sleep/hibernate).
pub const PBT_APMSUSPEND: u32 = 0x0004;
/// Win32 `PBT_APMRESUMESUSPEND` (`0x0007`): operation resuming from a low-power state.
pub const PBT_APMRESUMESUSPEND: u32 = 0x0007;
/// Win32 `PBT_APMRESUMEAUTOMATIC` (`0x0012`): operation resuming automatically from sleep/hibernate.
pub const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;

/// Maximum time the Windows SCM `control_handler` waits for `PowerEvent::Suspend` cleanup
/// (stopping radio daemons and rolling back OEM PCIe Wi-Fi) before yielding back to Windows.
///
/// Windows grants up to ~20s for `SERVICE_CONTROL_POWEREVENT(PBT_APMSUSPEND)`; 12 seconds
/// avoids truncating OEM driver rollback (`restore-oem-wifi.ps1` sleeps 2s + PnP rollback)
/// while still returning safely within SCM limits.
pub const SUSPEND_ACK_TIMEOUT_MS: u64 = 12_000;

/// Maps a Win32 `SERVICE_CONTROL_POWEREVENT` `dwEventType` value into a portable [`PowerEvent`].
pub const fn map_win32_power_event(event_type: u32) -> Option<PowerEvent> {
    match event_type {
        PBT_APMSUSPEND => Some(PowerEvent::Suspend),
        PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => Some(PowerEvent::Resume),
        _ => None,
    }
}

/// Canonical Windows SCM service name.
pub const WINDOWS_SERVICE_NAME: &str = "JustDropService";

/// Human-readable service display name shown in `services.msc`.
pub const WINDOWS_SERVICE_DISPLAY_NAME: &str = "JustDrop AirDrop Service";

/// Windows service start mode configured by the installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartType {
    /// Automatic (Delayed Start) — minimizes Windows boot overhead (`SERVICE_AUTO_START`
    /// + `SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart = TRUE }`).
    AutoStartDelayed,
    /// On-demand manual start (when user selects "Start only with JustDrop app").
    DemandStart,
}

/// Declarative Windows Service registration metadata consumed by the installer and SCM host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceConfig {
    /// SCM service key name (`JustDropService`).
    pub service_name: String,
    /// Display name in Windows Services console.
    pub display_name: String,
    /// Service description.
    pub description: String,
    /// Service start policy (`AutoStartDelayed` by default).
    pub start_type: ServiceStartType,
    /// Whether `SERVICE_DELAYED_AUTO_START_INFO` is enabled.
    pub delayed_auto_start: bool,
    /// Service account (`LocalSystem` for hardware/firewall/Wintun operations).
    pub account: String,
    /// Control plane Named Pipe path hosted by this service.
    pub control_pipe_path: String,
    /// Strict SDDL DACL applied to the Control Pipe.
    pub control_pipe_sddl: String,
}

impl Default for WindowsServiceConfig {
    fn default() -> Self {
        Self {
            service_name: WINDOWS_SERVICE_NAME.to_string(),
            display_name: WINDOWS_SERVICE_DISPLAY_NAME.to_string(),
            description:
                "Manages JustDrop AWDL radio, BLE discovery, Wi-Fi recovery watchdog, and safe AirDrop transfers without UAC prompts."
                    .to_string(),
            start_type: ServiceStartType::AutoStartDelayed,
            delayed_auto_start: true,
            account: "LocalSystem".to_string(),
            control_pipe_path: CONTROL_PIPE_PATH.to_string(),
            control_pipe_sddl: CONTROL_PIPE_SDDL.to_string(),
        }
    }
}

/// Non-Windows stub explaining that SCM mode requires Windows and suggesting `--console`.
#[cfg(not(windows))]
pub fn run_as_windows_service(_config: crate::runtime::ServiceConfig) -> Result<()> {
    Err(crate::error::ServiceError::WindowsService {
        reason: "Windows Service Control Manager (SCM) is only available on Windows; pass --console to run in foreground mode."
            .into(),
    })
}

/// Real Windows Service Control Manager (SCM) integration (`StartServiceCtrlDispatcherW`,
/// `RegisterServiceCtrlHandlerExW`, `SetServiceStatus`, `ChangeServiceConfig2W`).
#[cfg(windows)]
pub mod scm {
    use super::{WINDOWS_SERVICE_NAME, WindowsServiceConfig, map_win32_power_event};
    use crate::error::{Result, ServiceError};
    use crate::firewall::WindowsFirewallManager;
    use crate::ipc::windows_pipe::{WindowsNamedPipeServer, WindowsPipeConfig};
    use crate::runtime::{PowerEvent, ServiceConfig, ServiceRuntime};
    use crate::watchdog::{
        OsOemWifiDriverRestorer, OsPcieRegproxyBinder, OsRadioProcessController,
        discover_installed_oem_wifi_script,
    };
    use justdrop_diag::NativeProbe;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;
    use tokio::sync::{Notify, mpsc};
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, RegisterServiceCtrlHandlerExW, SC_HANDLE, SERVICE_ACCEPT_POWEREVENT,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };
    use windows::core::{PCWSTR, PWSTR};

    type PowerDispatchMsg = (PowerEvent, Option<std::sync::mpsc::SyncSender<()>>);

    static SERVICE_CONFIG_SLOT: OnceLock<ServiceConfig> = OnceLock::new();
    static SCM_STOP_NOTIFY: OnceLock<Arc<Notify>> = OnceLock::new();
    static SCM_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static STATUS_HANDLE_SLOT: OnceLock<usize> = OnceLock::new();
    static SCM_POWER_TX: Mutex<Option<mpsc::UnboundedSender<PowerDispatchMsg>>> = Mutex::new(None);

    /// Configures `SERVICE_DELAYED_AUTO_START_INFO` on an open SCM service handle so
    /// `JustDropService` uses Windows Delayed Auto-Start (`docs/ARCHITECTURE.md` §3.1).
    pub fn configure_delayed_auto_start(service: SC_HANDLE, enabled: bool) -> Result<()> {
        let info = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: enabled.into(),
        };
        // SAFETY: `service` is a valid SCM service handle opened with `SERVICE_CHANGE_CONFIG`,
        // and `info` is a valid `SERVICE_DELAYED_AUTO_START_INFO` struct.
        unsafe {
            ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                Some((&info as *const SERVICE_DELAYED_AUTO_START_INFO).cast::<c_void>()),
            )
            .map_err(|e| ServiceError::WindowsService {
                reason: format!("ChangeServiceConfig2W(DelayedAutoStart) failed: {e}"),
            })
        }
    }

    /// Connects the process main thread to Windows SCM via `StartServiceCtrlDispatcherW`.
    pub fn run_as_windows_service(config: ServiceConfig) -> Result<()> {
        let _ = SERVICE_CONFIG_SLOT.set(config);
        SCM_STOP_REQUESTED.store(false, Ordering::Release);
        let _ = SCM_STOP_NOTIFY.set(Arc::new(Notify::new()));

        let mut wide_name: Vec<u16> = WINDOWS_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(wide_name.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR::null(),
                lpServiceProc: None,
            },
        ];

        // SAFETY: `table` is properly NUL-terminated and `wide_name` remains alive until
        // `StartServiceCtrlDispatcherW` returns.
        unsafe {
            StartServiceCtrlDispatcherW(table.as_ptr()).map_err(|e| {
                ServiceError::WindowsService {
                    reason: format!(
                        "StartServiceCtrlDispatcherW failed (use --console when running interactively): {e}"
                    ),
                }
            })
        }
    }

    fn report_status(
        handle: SERVICE_STATUS_HANDLE,
        state: SERVICE_STATUS_CURRENT_STATE,
        win32_exit_code: u32,
        wait_hint_ms: u32,
    ) {
        let controls_accepted = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED {
                0
            } else {
                1
            },
            dwWaitHint: wait_hint_ms,
        };
        // SAFETY: `handle` is the valid `SERVICE_STATUS_HANDLE` returned by
        // `RegisterServiceCtrlHandlerExW`.
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn control_handler(
        control: u32,
        event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                SCM_STOP_REQUESTED.store(true, Ordering::Release);
                if let Some(&raw) = STATUS_HANDLE_SLOT.get() {
                    report_status(
                        SERVICE_STATUS_HANDLE(raw as *mut c_void),
                        SERVICE_STOP_PENDING,
                        0,
                        5000,
                    );
                }
                if let Some(notify) = SCM_STOP_NOTIFY.get() {
                    notify.notify_waiters();
                }
                NO_ERROR.0
            }
            SERVICE_CONTROL_POWEREVENT => {
                if let Some(power_event) = map_win32_power_event(event_type) {
                    let tx = SCM_POWER_TX.lock().ok().and_then(|g| g.clone());
                    if let Some(tx) = tx {
                        match power_event {
                            PowerEvent::Suspend => {
                                let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
                                if tx.send((PowerEvent::Suspend, Some(ack_tx))).is_ok() {
                                    // Give the runtime a sufficient window (12s, well within
                                    // Windows' 20s PBT_APMSUSPEND budget) to halt radio/DMA and
                                    // finish `restore-oem-wifi.ps1` (which sleeps 2s + PnP rollback)
                                    // before Windows suspends processes.
                                    let _ = ack_rx.recv_timeout(Duration::from_millis(
                                        super::SUSPEND_ACK_TIMEOUT_MS,
                                    ));
                                }
                            }
                            PowerEvent::Resume => {
                                let _ = tx.send((PowerEvent::Resume, None));
                            }
                        }
                    }
                }
                NO_ERROR.0
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            _ => NO_ERROR.0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let wide_name: Vec<u16> = WINDOWS_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: `wide_name` is a valid NUL-terminated UTF-16 string and `control_handler`
        // obeys the `LPHANDLER_FUNCTION_EX` ABI.
        let status_handle = match unsafe {
            RegisterServiceCtrlHandlerExW(PCWSTR(wide_name.as_ptr()), Some(control_handler), None)
        } {
            Ok(h) => h,
            Err(_) => return,
        };
        let _ = STATUS_HANDLE_SLOT.set(status_handle.0 as usize);
        report_status(status_handle, SERVICE_START_PENDING, 0, 5000);

        let svc_cfg = SERVICE_CONFIG_SLOT.get().cloned().unwrap_or_else(|| {
            let default_meta = WindowsServiceConfig::default();
            let mut c = ServiceConfig::with_data_dir(r"C:\ProgramData\JustDrop");
            c.pipe_path = default_meta.control_pipe_path;
            c.sddl = default_meta.control_pipe_sddl;
            c
        });

        let exit_code = match run_service_body(svc_cfg, status_handle) {
            Ok(()) => 0,
            Err(err) => {
                tracing::error!("JustDropService terminated with error: {err}");
                1
            }
        };

        report_status(status_handle, SERVICE_STOPPED, exit_code, 0);
    }

    fn run_service_body(
        mut config: ServiceConfig,
        status_handle: SERVICE_STATUS_HANDLE,
    ) -> Result<()> {
        // Issue #10: Ensure ProgramData directory is owned by SYSTEM/Administrators and has a
        // protected DACL with no non-admin write ACEs before running privileged service logic.
        if let Some(parent) = config.crash_marker_path.parent()
            && !parent.as_os_str().is_empty()
        {
            crate::acl::ensure_hardened_service_dir(parent)?;
        }

        // Issue #4: Enable live Wintun + AWDL + mDNS dataplane in production Windows SCM mode.
        config.enable_real_radio_dataplane = true;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| ServiceError::io("build Tokio runtime for SCM service", e))?;

        let result = rt.block_on(async move {
            let probe = Arc::new(NativeProbe);
            let firewall = Arc::new(WindowsFirewallManager::new());
            // Issue #3: Discover sibling justdrop-radio-usb.exe / justdrop-radio-pcie.exe
            // next to justdrop-service.exe instead of leaving binary paths None, and enable
            // fallback cleanup of orphaned radio processes by name on crash recovery.
            let proc_ctrl = Arc::new(
                OsRadioProcessController::discover_from_current_exe()?
                    .with_residual_process_cleanup(true),
            );
            // Explicitly wire OEM Wi-Fi rollback (restore-oem-wifi.ps1) and PCIe UMDF 2 regproxy
            // binder (install-regproxy.ps1 + justdrop_regproxy.dll) in production SCM mode.
            let oem_restorer = Arc::new(OsOemWifiDriverRestorer::new(
                discover_installed_oem_wifi_script(),
            ));
            let pcie_binder = Arc::new(OsPcieRegproxyBinder::discover_from_current_exe());
            let pipe_cfg = WindowsPipeConfig {
                pipe_path: config.pipe_path.clone(),
                sddl: config.sddl.clone(),
                ..WindowsPipeConfig::default()
            };

            let service = ServiceRuntime::with_pcie_backends(
                config,
                probe,
                firewall,
                proc_ctrl,
                Some(oem_restorer),
                Some(pcie_binder),
            )?;
            let watchdog_handle = service.spawn_visibility_watchdog();
            let mut pipe_server = WindowsNamedPipeServer::new(pipe_cfg)?;

            let (power_tx, mut power_rx) = mpsc::unbounded_channel::<PowerDispatchMsg>();
            if let Ok(mut slot) = SCM_POWER_TX.lock() {
                *slot = Some(power_tx);
            }
            let power_bridge = {
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    while let Some((event, ack)) = power_rx.recv().await {
                        if let Err(err) = svc.handle_power_event(event).await {
                            tracing::warn!(?event, error = %err, "Windows SCM power event handling failed");
                        }
                        if let Some(ack_tx) = ack {
                            let _ = ack_tx.send(());
                        }
                    }
                })
            };

            let scm_stop = SCM_STOP_NOTIFY
                .get_or_init(|| Arc::new(Notify::new()))
                .clone();
            let rpc_shutdown = service.shutdown_notifier();
            let (pipe_shutdown_tx, pipe_shutdown_rx) = tokio::sync::watch::channel(false);

            // Bridge SCM stop OR RPC Shutdown into sticky watch cancellation BEFORE reporting
            // SERVICE_RUNNING, pinning/enabling both notifies + checking AtomicBool guards so
            // an early SERVICE_CONTROL_STOP can never lose its wakeup (Issue #9).
            let stop_bridge = {
                let scm_stop = Arc::clone(&scm_stop);
                let rpc_shutdown = Arc::clone(&rpc_shutdown);
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    let scm_notified = scm_stop.notified();
                    tokio::pin!(scm_notified);
                    scm_notified.as_mut().enable();
                    let rpc_notified = rpc_shutdown.notified();
                    tokio::pin!(rpc_notified);
                    rpc_notified.as_mut().enable();

                    if SCM_STOP_REQUESTED.load(Ordering::Acquire) {
                        let _ = svc.request_shutdown().await;
                    } else if !svc.is_shutdown_requested() {
                        tokio::select! {
                            _ = scm_notified => {
                                let _ = svc.request_shutdown().await;
                            }
                            _ = rpc_notified => {}
                        }
                    }
                    let _ = pipe_shutdown_tx.send(true);
                })
            };

            report_status(status_handle, SERVICE_RUNNING, 0, 0);

            let handler = {
                let svc = Arc::clone(&service);
                Arc::new(move |req, caller| {
                    let svc = Arc::clone(&svc);
                    async move { svc.handle_rpc_with_caller(req, caller).await }
                })
            };

            // Issue #8 & #9: Overlapped multi-client async pipe server exits promptly on stop.
            if let Err(err) = pipe_server
                .serve_until_shutdown(pipe_shutdown_rx, handler)
                .await
            {
                tracing::error!("Control Pipe server exited with error: {err}");
            }

            if let Ok(mut slot) = SCM_POWER_TX.lock() {
                *slot = None;
            }
            report_status(status_handle, SERVICE_STOP_PENDING, 0, 5000);
            power_bridge.abort();
            stop_bridge.abort();
            watchdog_handle.abort();
            Ok(())
        });

        // Issue #9: Bounded runtime shutdown guarantees SCM reaches SERVICE_STOPPED within 3s.
        rt.shutdown_timeout(std::time::Duration::from_secs(3));
        result
    }
}

/// Abstraction over starting the Windows Bluetooth Support Service (`bthserv`).
///
/// Always targets strictly `bthserv` with no arbitrary service-name input, and never modifies
/// `SERVICE_DISABLED` administrator policy.
pub trait BluetoothServiceStarter: Send + Sync {
    /// Attempts to start the Windows Bluetooth Support Service (`bthserv`).
    fn start_bthserv(&self) -> Result<StartBluetoothServiceResult>;
}

/// Real Windows Service Control Manager implementation of [`BluetoothServiceStarter`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OsBluetoothServiceStarter;

impl BluetoothServiceStarter for OsBluetoothServiceStarter {
    fn start_bthserv(&self) -> Result<StartBluetoothServiceResult> {
        start_bluetooth_support_service_impl()
    }
}

/// Deterministic mock [`BluetoothServiceStarter`] for non-Windows hosts and integration tests.
#[derive(Debug, Clone)]
pub struct MockBluetoothServiceStarter {
    /// Simulated outcome returned by `start_bthserv`.
    pub outcome: std::result::Result<StartBluetoothServiceResult, String>,
}

impl MockBluetoothServiceStarter {
    /// Creates a mock starter simulating `bthserv` started cleanly.
    pub fn started() -> Self {
        Self {
            outcome: Ok(StartBluetoothServiceResult {
                started: true,
                already_running: false,
                disabled_by_policy: false,
                service_state: "running".to_string(),
                detail: "Bluetooth Support Service started cleanly.".to_string(),
            }),
        }
    }

    /// Creates a mock starter simulating `bthserv` blocked by `SERVICE_DISABLED` policy.
    pub fn disabled_by_policy() -> Self {
        Self {
            outcome: Ok(StartBluetoothServiceResult {
                started: false,
                already_running: false,
                disabled_by_policy: true,
                service_state: "stopped".to_string(),
                detail: "Bluetooth Support Service is disabled by policy and was not modified."
                    .to_string(),
            }),
        }
    }
}

impl BluetoothServiceStarter for MockBluetoothServiceStarter {
    fn start_bthserv(&self) -> Result<StartBluetoothServiceResult> {
        self.outcome
            .clone()
            .map_err(|reason| crate::error::ServiceError::WindowsService { reason })
    }
}

#[cfg(not(windows))]
fn start_bluetooth_support_service_impl() -> Result<StartBluetoothServiceResult> {
    Err(crate::error::ServiceError::WindowsService {
        reason: "Starting Windows Bluetooth Support Service is only available on Windows."
            .to_string(),
    })
}

#[cfg(windows)]
fn start_bluetooth_support_service_impl() -> Result<StartBluetoothServiceResult> {
    use crate::error::ServiceError;
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DISABLED, WIN32_ERROR,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
        QueryServiceConfigW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_DISABLED,
        SERVICE_PAUSED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        StartServiceW,
    };
    use windows::core::w;

    struct ScGuard(SC_HANDLE);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is a valid owned SCM or service handle.
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn state_to_str(state: u32) -> &'static str {
        if state == SERVICE_RUNNING.0 {
            "running"
        } else if state == SERVICE_STOPPED.0 {
            "stopped"
        } else if state == SERVICE_START_PENDING.0 {
            "start_pending"
        } else if state == SERVICE_STOP_PENDING.0 {
            "stop_pending"
        } else if state == SERVICE_PAUSED.0 {
            "paused"
        } else {
            "unknown"
        }
    }

    fn query_status(svc: SC_HANDLE) -> Option<SERVICE_STATUS> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: Valid `SERVICE_STATUS` output pointer for open service handle.
        unsafe { QueryServiceStatus(svc, &mut status) }
            .ok()
            .map(|()| status)
    }

    fn query_start_type(svc: SC_HANDLE) -> Option<u32> {
        let mut needed = 0u32;
        // SAFETY: Probe buffer size for `QueryServiceConfigW`.
        let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
        if (needed as usize) < std::mem::size_of::<QUERY_SERVICE_CONFIGW>() || needed > 64 * 1024 {
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let cap = (buf.len() * std::mem::size_of::<u64>()) as u32;
        // SAFETY: `buf` is 8-byte aligned and sized >= `needed` bytes.
        if unsafe {
            QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                cap,
                &mut needed,
            )
        }
        .is_err()
        {
            return None;
        }
        // SAFETY: `QueryServiceConfigW` initialized `QUERY_SERVICE_CONFIGW` at `buf`.
        let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
        Some(cfg.dwStartType.0)
    }

    // SAFETY: Open local SCM database with connect access only.
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }.map_err(|err| {
        ServiceError::WindowsService {
            reason: format!("OpenSCManagerW failed: {err}"),
        }
    })?;
    let _scm_guard = ScGuard(scm);

    // Strictly target only the fixed Windows Bluetooth Support Service (`bthserv`).
    let (svc, has_start_perm, open_err) = match unsafe {
        OpenServiceW(
            scm,
            w!("bthserv"),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START,
        )
    } {
        Ok(h) => (h, true, None),
        Err(err) => {
            match unsafe {
                OpenServiceW(
                    scm,
                    w!("bthserv"),
                    SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
                )
            } {
                Ok(h) => (h, false, Some(err)),
                Err(ro_err) => {
                    return Err(ServiceError::WindowsService {
                        reason: format!("OpenServiceW(bthserv) failed: {ro_err}"),
                    });
                }
            }
        }
    };
    let _svc_guard = ScGuard(svc);

    let status_before = query_status(svc);
    let state_before = status_before
        .map(|s| state_to_str(s.dwCurrentState.0))
        .unwrap_or("unknown");

    // Never override `SERVICE_DISABLED` administrator/policy configuration.
    if query_start_type(svc) == Some(SERVICE_DISABLED.0) {
        return Ok(StartBluetoothServiceResult {
            started: false,
            already_running: false,
            disabled_by_policy: true,
            service_state: state_before.to_string(),
            detail: "Windows Bluetooth Support Service (bthserv) is disabled by system policy and was not modified."
                .to_string(),
        });
    }

    if state_before == "running" {
        return Ok(StartBluetoothServiceResult {
            started: true,
            already_running: true,
            disabled_by_policy: false,
            service_state: "running".to_string(),
            detail: "Windows Bluetooth Support Service is already running.".to_string(),
        });
    }

    if !has_start_perm {
        return Err(ServiceError::WindowsService {
            reason: format!(
                "insufficient permissions to start bthserv: {}",
                open_err.map(|e| e.to_string()).unwrap_or_default()
            ),
        });
    }

    // SAFETY: Fixed handle to `bthserv` with `SERVICE_START`; no arbitrary arguments passed.
    if let Err(err) = unsafe { StartServiceW(svc, None) } {
        match WIN32_ERROR::from_error(&err) {
            Some(ERROR_SERVICE_ALREADY_RUNNING) => {
                return Ok(StartBluetoothServiceResult {
                    started: true,
                    already_running: true,
                    disabled_by_policy: false,
                    service_state: "running".to_string(),
                    detail: "Windows Bluetooth Support Service is already running.".to_string(),
                });
            }
            Some(ERROR_SERVICE_DISABLED) => {
                return Ok(StartBluetoothServiceResult {
                    started: false,
                    already_running: false,
                    disabled_by_policy: true,
                    service_state: state_before.to_string(),
                    detail: "Windows Bluetooth Support Service (bthserv) is disabled by system policy and was not modified."
                        .to_string(),
                });
            }
            _ => {
                return Err(ServiceError::WindowsService {
                    reason: format!("StartServiceW(bthserv) failed: {err}"),
                });
            }
        }
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut final_state = "start_pending";
    loop {
        if let Some(st) = query_status(svc) {
            final_state = state_to_str(st.dwCurrentState.0);
            if st.dwCurrentState == SERVICE_RUNNING {
                return Ok(StartBluetoothServiceResult {
                    started: true,
                    already_running: false,
                    disabled_by_policy: false,
                    service_state: "running".to_string(),
                    detail: "Windows Bluetooth Support Service started.".to_string(),
                });
            }
            if st.dwCurrentState != SERVICE_START_PENDING {
                break;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    Ok(StartBluetoothServiceResult {
        started: false,
        already_running: false,
        disabled_by_policy: false,
        service_state: final_state.to_string(),
        detail: format!(
            "Windows Bluetooth Support Service did not reach running state (state={final_state})."
        ),
    })
}

/// Starts the Windows SCM host on Windows.
#[cfg(windows)]
pub fn run_as_windows_service(config: crate::runtime::ServiceConfig) -> Result<()> {
    scm::run_as_windows_service(config)
}
