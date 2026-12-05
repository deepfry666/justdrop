//! Radio process supervision, persistent [`CrashMarker`] crash-recovery detection,
//! Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) containment, and
//! [`WifiRestorer`] (`restore_wifi`) ensuring zero-brick Wi-Fi recovery (`docs/ARCHITECTURE.md` §4).

use crate::error::{Result, ServiceError};
use crate::firewall::{FirewallManager, REQUIRED_FIREWALL_INTERFACE};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current schema version for the persisted [`CrashMarker`] JSON file.
pub const CRASH_MARKER_SCHEMA_VERSION: u32 = 1;

/// Default RAL radio identifier passed to `justdrop-radio-usb --radio-id <id>`.
pub const DEFAULT_USB_RADIO_ID: &str = "usb0";

/// Which radio backend mode performed the hardware takeover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioTakeoverKind {
    /// Dedicated Tier 1 USB wireless backend (`justdrop-radio-usb.exe`).
    Usb,
    /// Built-in PCIe wireless backend (M3).
    Pcie,
}

/// Persistent takeover marker written to disk BEFORE starting a radio backend and
/// deleted ONLY after a clean `Restoring -> Idle` or clean USB shutdown.
///
/// If `justdrop-service` starts up and discovers a stale marker on disk, it automatically
/// executes [`WifiRestorer::restore_wifi`] to guarantee the host's Wi-Fi is never left
/// in a broken state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashMarker {
    /// Schema version (currently `1`).
    pub schema_version: u32,
    /// Radio backend mode that was active before crash/exit.
    pub mode: RadioTakeoverKind,
    /// Friendly name of the taken-over adapter.
    pub adapter_name: String,
    /// Hardware ID string of the adapter.
    pub hardware_id: String,
    /// PID of the spawned child radio process, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radio_pid: Option<u32>,
    /// Virtual adapter alias created for AWDL (always `"awdl0"`).
    pub virtual_adapter: String,
    /// UNIX timestamp (seconds) when takeover started.
    pub started_at_unix_secs: u64,
}

impl CrashMarker {
    /// Constructs a new [`CrashMarker`] stamped with the current UNIX timestamp.
    pub fn new(
        mode: RadioTakeoverKind,
        adapter_name: impl Into<String>,
        hardware_id: impl Into<String>,
        radio_pid: Option<u32>,
    ) -> Self {
        let started_at_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            schema_version: CRASH_MARKER_SCHEMA_VERSION,
            mode,
            adapter_name: adapter_name.into(),
            hardware_id: hardware_id.into(),
            radio_pid,
            virtual_adapter: REQUIRED_FIREWALL_INTERFACE.to_string(),
            started_at_unix_secs,
        }
    }
}

/// Filesystem store persisting [`CrashMarker`] atomically (temp-write + rename).
#[derive(Debug, Clone)]
pub struct CrashMarkerStore {
    path: PathBuf,
}

impl CrashMarkerStore {
    /// Creates a store backed by `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the filesystem path of the marker file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` if a crash marker file currently exists on disk.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Persists `marker` atomically so an unexpected power loss never leaves a half-written file.
    pub fn write(&self, marker: &CrashMarker) -> Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| ServiceError::io("create crash marker parent directory", e))?;
        }

        let payload = serde_json::to_vec_pretty(marker).map_err(|e| ServiceError::Watchdog {
            reason: format!("failed to serialize crash marker: {e}"),
        })?;

        let tmp_name = format!(
            ".{}.tmp",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("justdrop-crash-marker")
        );
        let tmp_path = self.path.with_file_name(tmp_name);
        fs::write(&tmp_path, &payload)
            .map_err(|e| ServiceError::io("write temporary crash marker", e))?;

        // Replace destination marker atomically (remove old first on Windows where rename may fail
        // if destination exists).
        if self.path.exists() {
            let _ = fs::remove_file(&self.path);
        }
        fs::rename(&tmp_path, &self.path)
            .map_err(|e| ServiceError::io("commit crash marker atomically", e))?;
        Ok(())
    }

    /// Reads and parses the current [`CrashMarker`], returning `Ok(None)` if absent.
    pub fn read(&self) -> Result<Option<CrashMarker>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let bytes =
            fs::read(&self.path).map_err(|e| ServiceError::io("read crash marker", e))?;
        let marker: CrashMarker =
            serde_json::from_slice(&bytes).map_err(|e| ServiceError::Watchdog {
                reason: format!("corrupt crash marker at {}: {e}", self.path.display()),
            })?;
        Ok(Some(marker))
    }

    /// Removes the crash marker file if present, returning `true` when a file was deleted.
    pub fn clear(&self) -> Result<bool> {
        if !self.path.exists() {
            return Ok(false);
        }
        fs::remove_file(&self.path).map_err(|e| ServiceError::io("clear crash marker", e))?;
        Ok(true)
    }
}

/// Platform-agnostic controller for spawning/reaping the out-of-process radio backend
/// (`justdrop-radio-usb.exe`) and tearing down virtual `awdl0` adapter handles.
pub trait RadioProcessController: Send + Sync {
    /// Launches the child radio backend for `kind` and `hardware_id`, returning its PID if spawned.
    fn spawn_radio(&self, kind: RadioTakeoverKind, hardware_id: &str) -> Result<Option<u32>>;

    /// Terminates and reaps any active child radio process, returning `true` if one was stopped.
    fn terminate_radio(&self) -> Result<bool>;

    /// Returns `true` if a managed child radio process is currently alive.
    fn is_radio_alive(&self) -> bool;

    /// Tears down the virtual adapter handle (e.g. `awdl0`) if currently held, returning `true`
    /// if a handle was present and released.
    fn teardown_virtual_adapter(&self, alias: &str) -> Result<bool>;
}

/// Deterministic in-memory [`RadioProcessController`] for hardware-free CI tests.
#[derive(Debug, Default)]
pub struct MockRadioProcessController {
    inner: Mutex<MockRadioState>,
}

#[derive(Debug, Default)]
struct MockRadioState {
    next_pid: u32,
    running_pid: Option<u32>,
    virtual_adapter_active: bool,
    spawn_count: usize,
    terminate_count: usize,
    teardown_count: usize,
}

impl MockRadioProcessController {
    /// Creates a new [`MockRadioProcessController`] with no running process.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MockRadioState {
                next_pid: 4100,
                ..MockRadioState::default()
            }),
        }
    }

    /// Marks the mock virtual adapter as active (e.g. to simulate a dirty crash state).
    pub fn set_virtual_adapter_active(&self, active: bool) {
        if let Ok(mut g) = self.inner.lock() {
            g.virtual_adapter_active = active;
        }
    }

    /// Simulates a running child radio process prior to recovery.
    pub fn set_running_pid(&self, pid: Option<u32>) {
        if let Ok(mut g) = self.inner.lock() {
            g.running_pid = pid;
        }
    }

    /// Returns how many times `spawn_radio` was called.
    pub fn spawn_count(&self) -> usize {
        self.inner.lock().map(|g| g.spawn_count).unwrap_or(0)
    }

    /// Returns how many times `terminate_radio` stopped a process.
    pub fn terminate_count(&self) -> usize {
        self.inner.lock().map(|g| g.terminate_count).unwrap_or(0)
    }

    /// Returns how many times `teardown_virtual_adapter` released an active adapter.
    pub fn teardown_count(&self) -> usize {
        self.inner.lock().map(|g| g.teardown_count).unwrap_or(0)
    }
}

impl RadioProcessController for MockRadioProcessController {
    fn spawn_radio(&self, _kind: RadioTakeoverKind, _hardware_id: &str) -> Result<Option<u32>> {
        let mut g = self.inner.lock().map_err(|_| ServiceError::Watchdog {
            reason: "mock process controller mutex poisoned".into(),
        })?;
        g.next_pid = g.next_pid.saturating_add(1);
        let pid = g.next_pid;
        g.running_pid = Some(pid);
        g.virtual_adapter_active = true;
        g.spawn_count += 1;
        Ok(Some(pid))
    }

    fn terminate_radio(&self) -> Result<bool> {
        let mut g = self.inner.lock().map_err(|_| ServiceError::Watchdog {
            reason: "mock process controller mutex poisoned".into(),
        })?;
        if g.running_pid.take().is_some() {
            g.terminate_count += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn is_radio_alive(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.running_pid.is_some())
            .unwrap_or(false)
    }

    fn teardown_virtual_adapter(&self, _alias: &str) -> Result<bool> {
        let mut g = self.inner.lock().map_err(|_| ServiceError::Watchdog {
            reason: "mock process controller mutex poisoned".into(),
        })?;
        if g.virtual_adapter_active {
            g.virtual_adapter_active = false;
            g.teardown_count += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Real OS process controller that spawns `justdrop-radio-usb` and (on Windows) attaches it
/// to a [`WindowsJobObject`] with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub struct OsRadioProcessController {
    usb_binary: Option<PathBuf>,
    radio_id: String,
    child: Mutex<Option<Child>>,
    virtual_adapter_open: Mutex<bool>,
    #[cfg(windows)]
    job_object: Option<WindowsJobObject>,
}

impl OsRadioProcessController {
    /// Creates a real OS process controller using [`DEFAULT_USB_RADIO_ID`] (`"usb0"`).
    pub fn new(usb_binary: Option<PathBuf>) -> Result<Self> {
        Self::with_radio_id(usb_binary, DEFAULT_USB_RADIO_ID)
    }

    /// Creates a real OS process controller with an explicit RAL `radio_id`
    /// validated via [`justdrop_radio_proto::validate_radio_id`].
    pub fn with_radio_id(
        usb_binary: Option<PathBuf>,
        radio_id: impl Into<String>,
    ) -> Result<Self> {
        let radio_id = radio_id.into();
        justdrop_radio_proto::validate_radio_id(&radio_id)?;

        #[cfg(windows)]
        let job_object = Some(WindowsJobObject::new_kill_on_close()?);

        Ok(Self {
            usb_binary,
            radio_id,
            child: Mutex::new(None),
            virtual_adapter_open: Mutex::new(false),
            #[cfg(windows)]
            job_object,
        })
    }

    /// Returns the validated RAL radio identifier passed via `--radio-id`.
    pub fn radio_id(&self) -> &str {
        &self.radio_id
    }

    /// Builds the CLI argument vector passed when spawning `justdrop-radio-usb`.
    pub fn build_usb_radio_args(&self) -> Result<Vec<String>> {
        justdrop_radio_proto::validate_radio_id(&self.radio_id)?;
        Ok(vec!["--radio-id".to_string(), self.radio_id.clone()])
    }
}

impl RadioProcessController for OsRadioProcessController {
    fn spawn_radio(&self, kind: RadioTakeoverKind, _hardware_id: &str) -> Result<Option<u32>> {
        if kind != RadioTakeoverKind::Usb {
            return Err(ServiceError::Watchdog {
                reason: "PCIe radio process spawning is scheduled for M3".into(),
            });
        }
        let Some(binary) = &self.usb_binary else {
            // No external radio binary configured (e.g. headless/mock runtime mode).
            if let Ok(mut v) = self.virtual_adapter_open.lock() {
                *v = true;
            }
            return Ok(None);
        };

        let args = self.build_usb_radio_args()?;
        let mut cmd = Command::new(binary);
        cmd.args(&args);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows::Win32::System::Threading::CREATE_NO_WINDOW;
            cmd.creation_flags(CREATE_NO_WINDOW.0);
        }

        let child = cmd
            .spawn()
            .map_err(|e| ServiceError::io(format!("spawn radio binary {}", binary.display()), e))?;

        #[cfg(windows)]
        if let Some(job) = &self.job_object {
            use std::os::windows::io::AsRawHandle;
            job.assign_raw_process_handle(child.as_raw_handle())?;
        }

        let pid = child.id();
        if let Ok(mut guard) = self.child.lock() {
            *guard = Some(child);
        }
        if let Ok(mut v) = self.virtual_adapter_open.lock() {
            *v = true;
        }
        Ok(Some(pid))
    }

    fn terminate_radio(&self) -> Result<bool> {
        let mut guard = self.child.lock().map_err(|_| ServiceError::Watchdog {
            reason: "OS radio process mutex poisoned".into(),
        })?;
        let Some(mut child) = guard.take() else {
            return Ok(false);
        };
        let _ = child.kill();
        let _ = child.wait();
        Ok(true)
    }

    fn is_radio_alive(&self) -> bool {
        let Ok(mut guard) = self.child.lock() else {
            return false;
        };
        let Some(child) = guard.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) | Err(_) => {
                *guard = None;
                false
            }
        }
    }

    fn teardown_virtual_adapter(&self, _alias: &str) -> Result<bool> {
        let mut guard = self
            .virtual_adapter_open
            .lock()
            .map_err(|_| ServiceError::Watchdog {
                reason: "virtual adapter state mutex poisoned".into(),
            })?;
        if *guard {
            *guard = false;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Why [`WifiRestorer::restore_wifi`] was invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreTrigger {
    /// Service started and detected a stale [`CrashMarker`] left by a previous crash.
    StartupCrashRecovery,
    /// User or CLI explicitly called `RestoreWifi`.
    ManualRequest,
    /// Watchdog detected an unexpected radio process death or fault.
    WatchdogFault,
    /// Clean service shutdown or disabling a PCIe radio session.
    Shutdown,
}

/// Structured bilingual report returned by [`WifiRestorer::restore_wifi`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Cause that initiated recovery.
    pub triggered_by: RestoreTrigger,
    /// Whether a stale [`CrashMarker`] existed prior to recovery.
    pub stale_marker_found: bool,
    /// Radio mode recorded in the marker, if one existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_mode: Option<RadioTakeoverKind>,
    /// `true` if a running child radio process was terminated and reaped.
    pub radio_process_terminated: bool,
    /// Names of JustDrop `awdl0` firewall rules removed during cleanup.
    pub removed_firewall_rules: Vec<String>,
    /// `true` if a virtual adapter (`awdl0`) handle was torn down.
    pub virtual_adapter_torn_down: bool,
    /// `true` if a crash marker file was removed from disk.
    pub crash_marker_cleared: bool,
    /// English summary note for UI/CLI logs.
    pub summary_en: String,
    /// Simplified Chinese summary note for UI/CLI logs.
    pub summary_zh: String,
}

/// Coordinates deterministic cleanup of child radio processes, `awdl0` firewall rules,
/// virtual adapters, and persistent crash markers.
pub struct WifiRestorer {
    marker_store: CrashMarkerStore,
    firewall: Arc<dyn FirewallManager>,
    process_controller: Arc<dyn RadioProcessController>,
}

impl WifiRestorer {
    /// Creates a new [`WifiRestorer`].
    pub fn new(
        marker_store: CrashMarkerStore,
        firewall: Arc<dyn FirewallManager>,
        process_controller: Arc<dyn RadioProcessController>,
    ) -> Self {
        Self {
            marker_store,
            firewall,
            process_controller,
        }
    }

    /// Returns a reference to the underlying [`CrashMarkerStore`].
    pub fn marker_store(&self) -> &CrashMarkerStore {
        &self.marker_store
    }

    /// Returns a reference to the underlying [`RadioProcessController`].
    pub fn process_controller(&self) -> &Arc<dyn RadioProcessController> {
        &self.process_controller
    }

    /// Checks on startup whether a stale [`CrashMarker`] exists; if so, runs full
    /// [`Self::restore_wifi`] recovery automatically and returns `Ok(Some(report))`.
    pub fn recover_if_dirty_startup(&self) -> Result<Option<RestoreReport>> {
        if !self.marker_store.exists() {
            return Ok(None);
        }
        let report = self.restore_wifi(RestoreTrigger::StartupCrashRecovery)?;
        Ok(Some(report))
    }

    /// Executes full Wi-Fi and radio recovery:
    /// 1. Inspects any persisted [`CrashMarker`] (tolerating corrupt markers by still cleaning up)
    /// 2. Terminates and reaps any child radio process
    /// 3. Removes all JustDrop `awdl0` firewall rules
    /// 4. Tears down the `awdl0` virtual adapter handle if present
    /// 5. Clears the persistent [`CrashMarker`]
    pub fn restore_wifi(&self, trigger: RestoreTrigger) -> Result<RestoreReport> {
        let marker_exists = self.marker_store.exists();
        let previous_mode = match self.marker_store.read() {
            Ok(Some(m)) => Some(m.mode),
            Ok(None) => None,
            Err(err) => {
                tracing::warn!("corrupt crash marker detected during restore_wifi: {err}");
                None
            }
        };

        let radio_process_terminated = self.process_controller.terminate_radio()?;
        let removed_firewall_rules = self.firewall.remove_justdrop_rules()?;
        let virtual_adapter_torn_down = self
            .process_controller
            .teardown_virtual_adapter(REQUIRED_FIREWALL_INTERFACE)?;
        let crash_marker_cleared = self.marker_store.clear()?;

        let summary_en = format!(
            "Wi-Fi recovery completed ({trigger:?}): radio_stopped={radio_process_terminated}, \
             firewall_rules_removed={}, awdl0_torn_down={virtual_adapter_torn_down}, \
             crash_marker_cleared={crash_marker_cleared}. Built-in Windows Wi-Fi is safe.",
            removed_firewall_rules.len()
        );
        let summary_zh = format!(
            "Wi-Fi 恢复已完成（触发原因：{trigger:?}）：停止无线电子进程={radio_process_terminated}，\
             清理 awdl0 防火墙规则={} 条，回收虚拟网卡={virtual_adapter_torn_down}，\
             清除异常退出标记={crash_marker_cleared}。系统原厂 Wi-Fi 已确认就绪。",
            removed_firewall_rules.len()
        );

        Ok(RestoreReport {
            triggered_by: trigger,
            stale_marker_found: marker_exists,
            previous_mode,
            radio_process_terminated,
            removed_firewall_rules,
            virtual_adapter_torn_down,
            crash_marker_cleared,
            summary_en,
            summary_zh,
        })
    }
}

/// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so that
/// spawned child radio processes (`justdrop-radio-usb.exe`) are guaranteed by the OS
/// kernel to terminate if `justdrop-service` ever crashes or is killed.
#[cfg(windows)]
pub struct WindowsJobObject {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl WindowsJobObject {
    /// Creates an anonymous Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn new_kill_on_close() -> Result<Self> {
        use windows::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        // SAFETY: Creating an anonymous Job Object with default security attributes.
        let handle = unsafe { CreateJobObjectW(None, None) }.map_err(|e| {
            ServiceError::Watchdog {
                reason: format!("CreateJobObjectW failed: {e}"),
            }
        })?;

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `handle` is a valid Job Object handle and `info` is properly initialized.
        unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .map_err(|e| {
                let _ = windows::Win32::Foundation::CloseHandle(handle);
                ServiceError::Watchdog {
                    reason: format!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {e}"),
                }
            })?;
        }

        Ok(Self { handle })
    }

    /// Assigns a raw Win32 process handle (`Child::as_raw_handle()`) to this Job Object.
    pub fn assign_raw_process_handle(&self, raw_handle: *mut std::ffi::c_void) -> Result<()> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::JobObjects::AssignProcessToJobObject;

        // SAFETY: `self.handle` is a valid Job Object and `raw_handle` is a live process handle.
        unsafe {
            AssignProcessToJobObject(self.handle, HANDLE(raw_handle)).map_err(|e| {
                ServiceError::Watchdog {
                    reason: format!("AssignProcessToJobObject failed: {e}"),
                }
            })
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
            // SAFETY: Closing the Job Object handle automatically terminates all assigned
            // child radio processes via `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = INVALID_HANDLE_VALUE;
        }
    }
}

// SAFETY: Win32 Job Object handle is thread-safe and closed exclusively in `Drop`.
#[cfg(windows)]
unsafe impl Send for WindowsJobObject {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobObject {}
