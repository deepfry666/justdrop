//! Radio process supervision, persistent [`CrashMarker`] crash-recovery detection,
//! Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) containment, and
//! [`WifiRestorer`] (`restore_wifi`) ensuring zero-brick Wi-Fi recovery (`docs/ARCHITECTURE.md` §4).

use crate::error::{Result, ServiceError};
use crate::firewall::{FirewallManager, REQUIRED_FIREWALL_INTERFACE};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn watchdog_err(reason: impl Into<String>) -> ServiceError {
    ServiceError::Watchdog {
        reason: reason.into(),
    }
}

fn current_exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Current schema version for the persisted [`CrashMarker`] JSON file.
pub const CRASH_MARKER_SCHEMA_VERSION: u32 = 1;

/// Default RAL radio identifier passed to `justdrop-radio-usb --radio-id <id>`.
pub const DEFAULT_USB_RADIO_ID: &str = "usb0";

/// Default RAL radio identifier passed to `justdrop-radio-pcie --radio-id <id>`.
pub const DEFAULT_PCIE_RADIO_ID: &str = "pcie0";

/// Windows UMDF 2 `regproxy` device interface GUID string (`GUID_DEVINTERFACE_JUSTDROP_REGPROXY`).
pub const REGPROXY_DEVICE_INTERFACE_GUID_STR: &str = "{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}";

/// Default maximum wait for the UMDF 2 `regproxy` device interface to appear after binding.
pub const DEFAULT_PNP_SETTLE_TIMEOUT: Duration = Duration::from_secs(12);

/// Default polling interval while waiting for the UMDF 2 `regproxy` device interface to settle.
pub const DEFAULT_PNP_SETTLE_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Expected relative firmware path for Realtek RTL8852CE (`PCI\VEN_10EC&DEV_C852`).
pub const RTW89_8852C_FIRMWARE_REL_PATH: &str = "rtw89/rtw8852c_fw-1.bin";

/// Expected relative firmware path for Realtek RTL8852BE (`PCI\VEN_10EC&DEV_B852`).
pub const RTW89_8852B_FIRMWARE_REL_PATH: &str = "rtw89/rtw8852b_fw-1.bin";

/// Expected relative firmware path for Realtek RTL8922AE (`PCI\VEN_10EC&DEV_8922`).
pub const RTW89_8922A_FIRMWARE_REL_PATH: &str = "rtw89/rtw8922a_fw-4.bin";

/// Expected relative firmware path for Realtek RTL8821AE (`PCI\VEN_10EC&DEV_8821`, Tier 3).
pub const RTLWIFI_8821AE_FIRMWARE_REL_PATH: &str = "rtlwifi/rtl8821aefw_29.bin";

/// Minimum acceptable PCIe firmware file size in bytes (matches `justdrop-radio-pcie`).
pub const MIN_PCIE_FIRMWARE_BYTES: u64 = 1024;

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

#[cfg(windows)]
fn wide_null(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
struct SetupDiGuard(windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO);

#[cfg(windows)]
impl Drop for SetupDiGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid HDEVINFO returned by `SetupDiGetClassDevsW`.
        unsafe {
            let _ =
                windows::Win32::Devices::DeviceAndDriverInstallation::SetupDiDestroyDeviceInfoList(
                    self.0,
                );
        }
    }
}

/// Atomically writes `payload` to `path` without following symlinks or reparse points.
///
/// Creates parent directories if absent, writes to a unique `create_new` sibling temp file
/// (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows), flushes to disk, and commits via
/// `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` on Windows or `fs::rename` elsewhere.
pub(crate) fn atomic_write_bytes(path: &Path, payload: &[u8], context: &str) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| ServiceError::io(format!("create {context} parent directory"), e))?;
        justdrop_core::verify_no_reparse_or_symlink(parent, path)?;
    }

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("justdrop-atomic"),
        std::process::id(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| ServiceError::io(format!("create temporary {context}"), e))?;
    file.write_all(payload)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ServiceError::io(format!("write temporary {context}"), e)
        })?;
    drop(file);

    #[cfg(windows)]
    {
        use windows::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        use windows::core::PCWSTR;

        let src_w = wide_null(&tmp_path);
        let dst_w = wide_null(path);
        // SAFETY: Both paths are NUL-terminated UTF-16; replaces atomically with write-through.
        unsafe {
            MoveFileExW(
                PCWSTR(src_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        }
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            watchdog_err(format!("MoveFileExW commit {context} failed: {e}"))
        })?;
    }

    #[cfg(not(windows))]
    {
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ServiceError::io(format!("commit {context} atomically"), e)
        })?;
    }
    Ok(())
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

    /// Persists `marker` atomically without following symlinks or reparse points (Issue #10).
    ///
    /// Uses a unique `create_new` temporary file (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows),
    /// flushes to disk, and commits atomically via `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`.
    pub fn write(&self, marker: &CrashMarker) -> Result<()> {
        let payload = serde_json::to_vec_pretty(marker)
            .map_err(|e| watchdog_err(format!("failed to serialize crash marker: {e}")))?;
        atomic_write_bytes(&self.path, &payload, "crash marker")
    }

    /// Reads and parses the current [`CrashMarker`], returning `Ok(None)` if absent.
    pub fn read(&self) -> Result<Option<CrashMarker>> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ServiceError::io("read crash marker", e)),
        };
        let marker: CrashMarker = serde_json::from_slice(&bytes).map_err(|e| {
            watchdog_err(format!(
                "corrupt crash marker at {}: {e}",
                self.path.display()
            ))
        })?;
        Ok(Some(marker))
    }

    /// Removes the crash marker file if present, returning `true` when a file was deleted.
    pub fn clear(&self) -> Result<bool> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(ServiceError::io("clear crash marker", e)),
        }
    }
}

/// Platform-agnostic controller for spawning/reaping the out-of-process radio backend
/// (`justdrop-radio-usb.exe`) and tearing down virtual `awdl0` adapter handles.
pub trait RadioProcessController: Send + Sync {
    /// Launches the child radio backend for `kind` and `hardware_id`, returning its PID if spawned.
    fn spawn_radio(&self, kind: RadioTakeoverKind, hardware_id: &str) -> Result<Option<u32>>;

    /// Terminates and reaps any active child radio process, returning `true` if one was stopped.
    fn terminate_radio(&self) -> Result<bool>;

    /// Terminates an external radio daemon process by PID (e.g. recorded in a persisted
    /// [`CrashMarker`] before a crash or during standalone recovery), returning `true` if
    /// the target process was verified as a JustDrop radio daemon and terminated.
    fn terminate_external_pid(&self, _pid: u32) -> Result<bool> {
        Ok(false)
    }

    /// Returns `true` if a managed child radio process is currently alive.
    fn is_radio_alive(&self) -> bool;

    /// Returns any captured stderr diagnostic from the most recent child radio process.
    fn last_exit_diagnostic(&self) -> Option<String> {
        None
    }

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
    external_pids: Vec<u32>,
    terminated_external_pids: Vec<u32>,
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

    /// Registers an external (out-of-process) radio PID simulated as alive for recovery tests.
    pub fn register_external_pid(&self, pid: u32) {
        if let Ok(mut g) = self.inner.lock()
            && !g.external_pids.contains(&pid)
        {
            g.external_pids.push(pid);
        }
    }

    /// Returns all external PIDs terminated via [`RadioProcessController::terminate_external_pid`].
    pub fn terminated_external_pids(&self) -> Vec<u32> {
        self.inner
            .lock()
            .map(|g| g.terminated_external_pids.clone())
            .unwrap_or_default()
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
        let mut g = self
            .inner
            .lock()
            .map_err(|_| watchdog_err("mock process controller mutex poisoned"))?;
        g.next_pid = g.next_pid.saturating_add(1);
        let pid = g.next_pid;
        g.running_pid = Some(pid);
        g.virtual_adapter_active = true;
        g.spawn_count += 1;
        Ok(Some(pid))
    }

    fn terminate_radio(&self) -> Result<bool> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| watchdog_err("mock process controller mutex poisoned"))?;
        if g.running_pid.take().is_some() {
            g.terminate_count += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn terminate_external_pid(&self, pid: u32) -> Result<bool> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| watchdog_err("mock process controller mutex poisoned"))?;
        if let Some(pos) = g.external_pids.iter().position(|&p| p == pid) {
            g.external_pids.remove(pos);
            g.terminated_external_pids.push(pid);
            g.terminate_count += 1;
            return Ok(true);
        }
        if g.running_pid == Some(pid) {
            g.running_pid = None;
            g.terminated_external_pids.push(pid);
            g.terminate_count += 1;
            return Ok(true);
        }
        Ok(false)
    }

    fn is_radio_alive(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.running_pid.is_some())
            .unwrap_or(false)
    }

    fn teardown_virtual_adapter(&self, _alias: &str) -> Result<bool> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| watchdog_err("mock process controller mutex poisoned"))?;
        if g.virtual_adapter_active {
            g.virtual_adapter_active = false;
            g.teardown_count += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Real OS process controller that spawns `justdrop-radio-usb` or `justdrop-radio-pcie` and
/// (on Windows) attaches the child process to a `WindowsJobObject` with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub struct OsRadioProcessController {
    usb_binary: Option<PathBuf>,
    pcie_binary: Option<PathBuf>,
    radio_id: String,
    pcie_radio_id: String,
    kill_residual_by_name: bool,
    child: Mutex<Option<Child>>,
    last_stderr: Arc<Mutex<String>>,
    virtual_adapter_open: Mutex<bool>,
    #[cfg(windows)]
    job_object: Option<WindowsJobObject>,
}

impl OsRadioProcessController {
    /// Creates a real OS process controller using [`DEFAULT_USB_RADIO_ID`] (`"usb0"`) and
    /// [`DEFAULT_PCIE_RADIO_ID`] (`"pcie0"`).
    pub fn new(usb_binary: Option<PathBuf>) -> Result<Self> {
        Self::with_radio_id(usb_binary, DEFAULT_USB_RADIO_ID)
    }

    /// Creates a real OS process controller configured with both USB and PCIe radio binaries.
    pub fn with_binaries(
        usb_binary: Option<PathBuf>,
        pcie_binary: Option<PathBuf>,
    ) -> Result<Self> {
        let mut ctrl = Self::with_radio_id(usb_binary, DEFAULT_USB_RADIO_ID)?;
        ctrl.pcie_binary = pcie_binary;
        Ok(ctrl)
    }

    /// Creates a real OS process controller with an explicit USB RAL `radio_id`
    /// validated via [`justdrop_radio_proto::validate_radio_id`].
    pub fn with_radio_id(usb_binary: Option<PathBuf>, radio_id: impl Into<String>) -> Result<Self> {
        let radio_id = radio_id.into();
        justdrop_radio_proto::validate_radio_id(&radio_id)?;

        #[cfg(windows)]
        let job_object = Some(WindowsJobObject::new_kill_on_close()?);

        Ok(Self {
            usb_binary,
            pcie_binary: None,
            radio_id,
            pcie_radio_id: DEFAULT_PCIE_RADIO_ID.to_string(),
            kill_residual_by_name: false,
            child: Mutex::new(None),
            last_stderr: Arc::new(Mutex::new(String::new())),
            virtual_adapter_open: Mutex::new(false),
            #[cfg(windows)]
            job_object,
        })
    }

    /// Enables or disables fallback cleanup of orphaned `justdrop-radio-usb.exe` /
    /// `justdrop-radio-pcie.exe` processes by image name on Windows when no tracked child
    /// handle is held (used by standalone `justdrop-restore-wifi` and crash recovery).
    pub fn with_residual_process_cleanup(mut self, enabled: bool) -> Self {
        self.kill_residual_by_name = enabled;
        self
    }

    /// Configures the `justdrop-radio-pcie` executable path used when starting a Tier 2 PCIe radio.
    pub fn with_pcie_binary(mut self, pcie_binary: Option<PathBuf>) -> Self {
        self.pcie_binary = pcie_binary;
        self
    }

    /// Configures a custom validated PCIe RAL `radio_id` (defaults to `"pcie0"`).
    pub fn with_pcie_radio_id(mut self, pcie_radio_id: impl Into<String>) -> Result<Self> {
        let pcie_radio_id = pcie_radio_id.into();
        justdrop_radio_proto::validate_radio_id(&pcie_radio_id)?;
        self.pcie_radio_id = pcie_radio_id;
        Ok(self)
    }

    /// Returns the validated USB RAL radio identifier passed via `--radio-id`.
    pub fn radio_id(&self) -> &str {
        &self.radio_id
    }

    /// Returns the validated PCIe RAL radio identifier passed via `--radio-id`.
    pub fn pcie_radio_id(&self) -> &str {
        &self.pcie_radio_id
    }

    /// Returns the configured `justdrop-radio-pcie` binary path, if any.
    pub fn pcie_binary(&self) -> Option<&Path> {
        self.pcie_binary.as_deref()
    }

    /// Builds the CLI argument vector passed when spawning `justdrop-radio-usb`.
    pub fn build_usb_radio_args(&self) -> Result<Vec<String>> {
        justdrop_radio_proto::validate_radio_id(&self.radio_id)?;
        Ok(vec!["--radio-id".to_string(), self.radio_id.clone()])
    }

    /// Builds the CLI argument vector passed when spawning `justdrop-radio-pcie`.
    pub fn build_pcie_radio_args(&self) -> Result<Vec<String>> {
        justdrop_radio_proto::validate_radio_id(&self.pcie_radio_id)?;
        Ok(vec!["--radio-id".to_string(), self.pcie_radio_id.clone()])
    }

    /// Builds the CLI argument vector for the requested [`RadioTakeoverKind`].
    pub fn build_radio_args(&self, kind: RadioTakeoverKind) -> Result<Vec<String>> {
        match kind {
            RadioTakeoverKind::Usb => self.build_usb_radio_args(),
            RadioTakeoverKind::Pcie => self.build_pcie_radio_args(),
        }
    }

    /// Discovers sibling `justdrop-radio-usb` and `justdrop-radio-pcie` binaries relative to
    /// `std::env::current_exe().parent()` so production services actually launch radio daemons (Issue #3).
    pub fn discover_from_current_exe() -> Result<Self> {
        let exe_dir = current_exe_dir();
        let (usb_name, pcie_name) = if cfg!(windows) {
            ("justdrop-radio-usb.exe", "justdrop-radio-pcie.exe")
        } else {
            ("justdrop-radio-usb", "justdrop-radio-pcie")
        };
        let find = |name| {
            exe_dir
                .as_ref()
                .map(|d| d.join(name))
                .filter(|p| p.is_file())
        };
        Self::with_binaries(find(usb_name), find(pcie_name))
    }
}

/// Discovers the installed `restore-oem-wifi.ps1` script relative to `current_exe().parent()` (Issue #11).
pub fn discover_installed_oem_wifi_script() -> Option<PathBuf> {
    let exe_dir = current_exe_dir()?;
    [
        r"driver\regproxy\scripts\restore-oem-wifi.ps1",
        "driver/regproxy/scripts/restore-oem-wifi.ps1",
        r"scripts\restore-oem-wifi.ps1",
        "scripts/restore-oem-wifi.ps1",
        "restore-oem-wifi.ps1",
    ]
    .into_iter()
    .map(|rel| exe_dir.join(rel))
    .find(|p| p.is_file())
}

/// Discovers `install-regproxy.ps1` relative to `base_dir` (e.g. `current_exe().parent()`).
pub fn discover_regproxy_script_in_dir(base_dir: &Path) -> Option<PathBuf> {
    [
        Path::new("driver")
            .join("regproxy")
            .join("scripts")
            .join("install-regproxy.ps1"),
        Path::new("scripts").join("install-regproxy.ps1"),
        PathBuf::from("install-regproxy.ps1"),
    ]
    .into_iter()
    .map(|rel| base_dir.join(rel))
    .find(|p| p.is_file())
}

/// Discovers the installed `install-regproxy.ps1` script relative to `current_exe().parent()`.
pub fn discover_installed_regproxy_script() -> Option<PathBuf> {
    discover_regproxy_script_in_dir(&current_exe_dir()?)
}

/// Discovers the `regproxy` driver directory relative to `base_dir`, preferring a directory
/// containing `justdrop_regproxy.dll` and falling back to `driver/regproxy` if present.
pub fn discover_regproxy_driver_dir_in_dir(base_dir: &Path) -> Option<PathBuf> {
    let regproxy = base_dir.join("driver").join("regproxy");
    let candidates = [
        regproxy.clone(),
        regproxy.join("build").join("x64").join("Release"),
    ];
    candidates
        .iter()
        .find(|dir| dir.join("justdrop_regproxy.dll").is_file())
        .cloned()
        .or_else(|| candidates.into_iter().find(|dir| dir.is_dir()))
}

/// Discovers the installed `driver\regproxy` directory relative to `current_exe().parent()`.
pub fn discover_installed_regproxy_driver_dir() -> Option<PathBuf> {
    discover_regproxy_driver_dir_in_dir(&current_exe_dir()?)
}

/// Strictly validates a PCIe hardware ID string against injection attacks before it is ever
/// passed to PowerShell or Windows PnP APIs.
///
/// Permits ONLY ASCII `[A-Za-z0-9\\_&-]` up to 128 characters and requires a `PCI\VEN_XXXX&DEV_YYYY`
/// prefix (case-insensitive, with 4-hex-digit vendor and device IDs).
pub fn validate_pci_hardware_id(hardware_id: &str) -> Result<&str> {
    if hardware_id.is_empty() || hardware_id.len() > 128 {
        return Err(watchdog_err(format!(
            "invalid PCIe hardware_id length {} (must be 1..=128)",
            hardware_id.len()
        )));
    }
    if !hardware_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'\\' | b'_' | b'&' | b'-'))
    {
        return Err(watchdog_err(
            "invalid PCIe hardware_id: contains disallowed characters outside [A-Za-z0-9\\\\_&-]",
        ));
    }
    let upper = hardware_id.to_ascii_uppercase();
    let rest = upper.strip_prefix("PCI\\VEN_").ok_or_else(|| {
        watchdog_err(format!(
            "invalid PCIe hardware_id '{hardware_id}': must start with 'PCI\\VEN_'"
        ))
    })?;
    let (ven, after_ven) = rest.split_once("&DEV_").ok_or_else(|| {
        watchdog_err(format!(
            "invalid PCIe hardware_id '{hardware_id}': missing '&DEV_' segment"
        ))
    })?;
    let dev = after_ven.split('&').next().unwrap_or("");
    let is_hex4 = |s: &str| s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_hex4(ven) || !is_hex4(dev) {
        return Err(watchdog_err(format!(
            "invalid PCIe hardware_id '{hardware_id}': VEN and DEV must be 4-digit hex IDs"
        )));
    }
    Ok(hardware_id)
}

/// Strictly validates `hardware_id` via [`validate_pci_hardware_id`] and returns the canonical
/// uppercase 2-part PCI Hardware ID (`PCI\VEN_XXXX&DEV_YYYY`) matching `regproxy.inf` and
/// `install-regproxy.ps1 -HardwareId`.
pub fn normalize_pci_bind_hardware_id(hardware_id: &str) -> Result<String> {
    let valid = validate_pci_hardware_id(hardware_id)?;
    let upper = valid.to_ascii_uppercase();
    let rest = &upper["PCI\\VEN_".len()..];
    let (ven, after_ven) = rest
        .split_once("&DEV_")
        .expect("validated by validate_pci_hardware_id");
    let dev = after_ven.split('&').next().unwrap_or("");
    Ok(format!("PCI\\VEN_{ven}&DEV_{dev}"))
}

/// Outcome of binding a built-in PCIe Wi-Fi adapter to the UMDF 2 `regproxy` driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieRegproxyBindResult {
    /// Canonical PCI Hardware ID that was checked/bound (e.g. `PCI\VEN_10EC&DEV_C852`).
    pub hardware_id: String,
    /// `true` if the adapter was already bound to `regproxy` and re-binding was skipped.
    pub already_bound: bool,
    /// `true` if `install-regproxy.ps1` was invoked during this call.
    pub script_executed: bool,
    /// Mechanism used (`"install-regproxy.ps1"`, `"already_bound"`, `"mock"`, `"non_windows_noop"`).
    pub method: String,
    /// Human-readable diagnostic note.
    pub detail: String,
}

/// Platform-abstracted binder that binds a built-in Tier 2 PCIe Wi-Fi adapter to JustDrop's
/// UMDF 2 `regproxy` driver before launching `justdrop-radio-pcie`.
pub trait PcieRegproxyBinder: Send + Sync {
    /// Returns `true` if a UMDF 2 `regproxy` device interface matching `hardware_id` is already
    /// present on the host.
    fn is_regproxy_bound(&self, hardware_id: &str) -> Result<bool>;

    /// Ensures the PCIe adapter matching `hardware_id` is bound to UMDF 2 `regproxy` (skipping
    /// re-bind when already bound) and waits for the UMDF device interface
    /// `{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}` to appear.
    fn bind_regproxy(&self, hardware_id: &str) -> Result<PcieRegproxyBindResult>;
}

/// Deterministic in-memory [`PcieRegproxyBinder`] for hardware-free CI tests.
#[derive(Default)]
pub struct MockPcieRegproxyBinder {
    state: Mutex<MockPcieBinderState>,
}

type BindHook = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Default)]
struct MockPcieBinderState {
    already_bound: bool,
    fail_with: Option<String>,
    on_bind_hook: Option<BindHook>,
    is_bound_check_count: usize,
    bind_call_count: usize,
    script_exec_count: usize,
    recorded_hardware_ids: Vec<String>,
}

impl std::fmt::Debug for MockPcieRegproxyBinder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockPcieRegproxyBinder").finish()
    }
}

impl MockPcieRegproxyBinder {
    /// Creates a new [`MockPcieRegproxyBinder`] that succeeds and records bind calls.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures whether the mock reports the PCIe adapter as already bound to `regproxy`.
    pub fn set_already_bound(&self, already_bound: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.already_bound = already_bound;
        }
    }

    /// Configures an error message to return from [`PcieRegproxyBinder::bind_regproxy`].
    pub fn set_failure(&self, reason: Option<String>) {
        if let Ok(mut g) = self.state.lock() {
            g.fail_with = reason;
        }
    }

    /// Installs an observer callback invoked inside `bind_regproxy` (useful for asserting that
    /// `CrashMarker` is already persisted on disk before binding begins).
    pub fn set_on_bind_hook(&self, hook: impl Fn(&str) + Send + Sync + 'static) {
        if let Ok(mut g) = self.state.lock() {
            g.on_bind_hook = Some(Arc::new(hook));
        }
    }

    /// Returns how many times `is_regproxy_bound` was called.
    pub fn is_bound_check_count(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.is_bound_check_count)
            .unwrap_or(0)
    }

    /// Returns how many times `bind_regproxy` was invoked.
    pub fn bind_call_count(&self) -> usize {
        self.state.lock().map(|g| g.bind_call_count).unwrap_or(0)
    }

    /// Returns how many times a simulated `install-regproxy.ps1` execution occurred.
    pub fn script_exec_count(&self) -> usize {
        self.state.lock().map(|g| g.script_exec_count).unwrap_or(0)
    }

    /// Returns all canonical PCI hardware IDs passed to `bind_regproxy` in call order.
    pub fn recorded_hardware_ids(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|g| g.recorded_hardware_ids.clone())
            .unwrap_or_default()
    }
}

impl PcieRegproxyBinder for MockPcieRegproxyBinder {
    fn is_regproxy_bound(&self, hardware_id: &str) -> Result<bool> {
        let _ = normalize_pci_bind_hardware_id(hardware_id)?;
        let mut g = self
            .state
            .lock()
            .map_err(|_| watchdog_err("mock PCIe regproxy binder mutex poisoned"))?;
        g.is_bound_check_count += 1;
        Ok(g.already_bound)
    }

    fn bind_regproxy(&self, hardware_id: &str) -> Result<PcieRegproxyBindResult> {
        let bind_hwid = normalize_pci_bind_hardware_id(hardware_id)?;
        let hook = {
            let mut g = self
                .state
                .lock()
                .map_err(|_| watchdog_err("mock PCIe regproxy binder mutex poisoned"))?;
            g.bind_call_count += 1;
            g.recorded_hardware_ids.push(bind_hwid.clone());
            g.on_bind_hook.clone()
        };
        if let Some(cb) = hook {
            cb(&bind_hwid);
        }

        let mut g = self
            .state
            .lock()
            .map_err(|_| watchdog_err("mock PCIe regproxy binder mutex poisoned"))?;
        if let Some(err_reason) = &g.fail_with {
            return Err(watchdog_err(err_reason.clone()));
        }
        if g.already_bound {
            return Ok(PcieRegproxyBindResult {
                hardware_id: bind_hwid,
                already_bound: true,
                script_executed: false,
                method: "already_bound".to_string(),
                detail: "simulated regproxy interface already present; skipped re-bind".to_string(),
            });
        }
        g.script_exec_count += 1;
        g.already_bound = true;
        Ok(PcieRegproxyBindResult {
            hardware_id: bind_hwid.clone(),
            already_bound: false,
            script_executed: true,
            method: "mock".to_string(),
            detail: format!(
                "simulated UMDF 2 regproxy bind for {bind_hwid} ({REGPROXY_DEVICE_INTERFACE_GUID_STR})"
            ),
        })
    }
}

/// Real Windows UMDF 2 `regproxy` binder that verifies `justdrop_regproxy.dll` + `regproxy.inf` +
/// `install-regproxy.ps1`, skips re-binding if the UMDF device interface
/// `{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}` is already present, invokes `install-regproxy.ps1`
/// with strict argv sanitization and `CREATE_NO_WINDOW`, and polls SetupAPI until the UMDF device
/// interface settles.
#[derive(Debug, Clone)]
pub struct OsPcieRegproxyBinder {
    script_path: Option<PathBuf>,
    driver_dir: Option<PathBuf>,
    pnp_settle_timeout: Duration,
    pnp_poll_interval: Duration,
}

impl Default for OsPcieRegproxyBinder {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl OsPcieRegproxyBinder {
    /// Creates an [`OsPcieRegproxyBinder`] with explicit optional paths to `install-regproxy.ps1`
    /// and the `driver\regproxy` package directory.
    pub fn new(script_path: Option<PathBuf>, driver_dir: Option<PathBuf>) -> Self {
        Self {
            script_path,
            driver_dir,
            pnp_settle_timeout: DEFAULT_PNP_SETTLE_TIMEOUT,
            pnp_poll_interval: DEFAULT_PNP_SETTLE_POLL_INTERVAL,
        }
    }

    /// Discovers sibling `driver\regproxy\scripts\install-regproxy.ps1` and `driver\regproxy`
    /// relative to `base_dir`.
    pub fn discover_in_dir(base_dir: &Path) -> Self {
        Self::new(
            discover_regproxy_script_in_dir(base_dir),
            discover_regproxy_driver_dir_in_dir(base_dir),
        )
    }

    /// Discovers sibling `driver\regproxy\scripts\install-regproxy.ps1` and `driver\regproxy`
    /// relative to `std::env::current_exe().parent()`.
    pub fn discover_from_current_exe() -> Self {
        Self::new(
            discover_installed_regproxy_script(),
            discover_installed_regproxy_driver_dir(),
        )
    }

    /// Overrides the PnP settle wait timeout after executing `install-regproxy.ps1`.
    pub fn with_pnp_settle_timeout(mut self, timeout: Duration) -> Self {
        self.pnp_settle_timeout = timeout;
        self
    }

    /// Returns the discovered or configured `install-regproxy.ps1` path, if any.
    pub fn script_path(&self) -> Option<&Path> {
        self.script_path.as_deref()
    }

    /// Returns the discovered or configured `driver\regproxy` directory, if any.
    pub fn driver_dir(&self) -> Option<&Path> {
        self.driver_dir.as_deref()
    }

    /// Returns the configured PnP settle wait timeout.
    pub const fn pnp_settle_timeout(&self) -> Duration {
        self.pnp_settle_timeout
    }

    /// Returns the configured PnP settle polling interval.
    pub const fn pnp_poll_interval(&self) -> Duration {
        self.pnp_poll_interval
    }

    /// Verifies that `justdrop_regproxy.dll`, `regproxy.inf`, and `install-regproxy.ps1` all
    /// exist as regular files before invoking PowerShell.
    pub fn verify_driver_package(&self) -> Result<(PathBuf, PathBuf)> {
        const SUFFIX: &str = "; cannot bind built-in PCIe adapter to regproxy";
        let driver_dir = self.driver_dir.as_ref().ok_or_else(|| {
            watchdog_err(format!(
                "UMDF 2 regproxy driver binary (justdrop_regproxy.dll) not found in installation directory{SUFFIX}"
            ))
        })?;
        for (label, file) in [
            (
                "driver binary (justdrop_regproxy.dll)",
                "justdrop_regproxy.dll",
            ),
            ("driver INF (regproxy.inf)", "regproxy.inf"),
        ] {
            let p = driver_dir.join(file);
            if !p.is_file() {
                return Err(watchdog_err(format!(
                    "UMDF 2 regproxy {label} not found at {}{SUFFIX}",
                    p.display()
                )));
            }
        }
        let script_path = self.script_path.as_ref().ok_or_else(|| {
            watchdog_err(format!(
                "UMDF 2 regproxy install script (install-regproxy.ps1) not found{SUFFIX}"
            ))
        })?;
        if !script_path.is_file() {
            return Err(watchdog_err(format!(
                "UMDF 2 regproxy install script (install-regproxy.ps1) not found at {}{SUFFIX}",
                script_path.display()
            )));
        }
        Ok((script_path.clone(), driver_dir.clone()))
    }

    /// Builds the direct PowerShell argv invocation for `install-regproxy.ps1` after strictly
    /// validating and normalizing `hardware_id` (ZERO PowerShell injection).
    pub fn build_powershell_args(
        script_path: &Path,
        driver_dir: &Path,
        hardware_id: &str,
    ) -> Result<Vec<String>> {
        let bind_hwid = normalize_pci_bind_hardware_id(hardware_id)?;
        let mut args = OsOemWifiDriverRestorer::build_powershell_args(script_path);
        args.extend([
            "-DriverDir".into(),
            driver_dir.to_string_lossy().into_owned(),
            "-HardwareId".into(),
            bind_hwid,
            "-Force".into(),
        ]);
        Ok(args)
    }

    #[cfg(windows)]
    fn wait_for_regproxy_settle(&self, bind_hwid: &str) -> Result<bool> {
        let deadline = std::time::Instant::now() + self.pnp_settle_timeout;
        loop {
            if self.is_regproxy_bound(bind_hwid)? {
                return Ok(true);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(self.pnp_poll_interval);
        }
    }
}

/// Persisted OEM & staged `regproxy` metadata written to `%ProgramData%\JustDrop\regproxy-rollback.json`.
///
/// Used by both PowerShell scripts (`install-regproxy.ps1` / `restore-oem-wifi.ps1`) and native
/// Win32 Rust fast-switching (`UpdateDriverForPlugAndPlayDevicesW`) to avoid spawning PowerShell,
/// `csc.exe`, or re-signing on repeat enables/disables.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RegproxyRollbackState {
    /// Rollback record schema version (currently `1`).
    pub schema_version: u32,
    /// PnP device instance ID (e.g. `PCI\VEN_10EC&DEV_C852&...`).
    pub instance_id: String,
    /// Original friendly name of the PCIe Wi-Fi adapter.
    pub device_friendly_name: String,
    /// Base matched hardware ID (`PCI\VEN_XXXX&DEV_YYYY`).
    pub matched_hardware_id: String,
    /// Most specific PnP hardware ID reported by the adapter.
    pub full_hardware_id: String,
    /// OEM INF matching device ID (`DEVPKEY_Device_MatchingDeviceId`).
    pub original_matching_device_id: String,
    /// Original OEM INF file name (e.g. `oem42.inf`).
    pub original_inf_name: String,
    /// Original OEM INF full path (e.g. `C:\Windows\INF\oem42.inf`).
    pub original_inf_full_path: String,
    /// Original OEM driver provider name.
    pub original_driver_provider: String,
    /// Original OEM driver version string.
    pub original_driver_version: String,
    /// Driver Store published INF name for `regproxy.inf` (e.g. `oem88.inf`).
    pub regproxy_published_inf: String,
    /// Thumbprint of the public-only ephemeral signing certificate.
    pub regproxy_cert_thumbprint: String,
    /// Full path to the staged signed `regproxy.inf` (`%ProgramData%\JustDrop\regproxy-stage\regproxy.inf`).
    pub regproxy_stage_inf_path: String,
    /// Lowercase SHA-256 hex digest of `justdrop_regproxy.dll || regproxy.inf` at staging time.
    pub regproxy_package_digest: String,
    /// Whether `regproxy` is currently bound to the PCIe adapter.
    pub currently_bound: bool,
    /// ISO-8601 UTC timestamp recorded when `regproxy` was installed.
    pub installed_at_utc: String,
    /// Forward-compatible preservation of any additional JSON keys.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

#[cfg(any(windows, test))]
fn is_valid_published_oem_inf(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(middle) = lower
        .strip_prefix("oem")
        .and_then(|s| s.strip_suffix(".inf"))
    else {
        return false;
    };
    !middle.is_empty() && middle.bytes().all(|b| b.is_ascii_digit())
}

/// Computes the canonical lowercase SHA-256 hex digest over `justdrop_regproxy.dll || regproxy.inf`
/// inside `driver_dir` (matching `Get-PackageDigestHex` in `install-regproxy.ps1`).
///
/// Rejects symlinks so staged-package reuse cannot be spoofed across driver upgrades.
pub fn compute_regproxy_package_digest(driver_dir: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    for file in ["justdrop_regproxy.dll", "regproxy.inf"] {
        let p = driver_dir.join(file);
        if !is_regular_non_symlink(&p) {
            return Err(watchdog_err(format!(
                "regproxy package artifact '{}' is missing or a symlink",
                p.display()
            )));
        }
        let bytes =
            fs::read(&p).map_err(|e| ServiceError::io(format!("read {}", p.display()), e))?;
        hasher.update(&bytes);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Returns `true` when `rollback` describes a verified, intact, already-staged `regproxy` driver
/// package whose digest matches `driver_dir` and whose Driver Store + OEM rollback INF files exist.
#[cfg(any(windows, test))]
pub(crate) fn can_use_native_fast_bind(
    rollback: &RegproxyRollbackState,
    driver_dir: &Path,
    bind_hwid: &str,
    windows_inf_dir: &Path,
) -> bool {
    if normalize_pci_bind_hardware_id(&rollback.matched_hardware_id)
        .ok()
        .as_deref()
        != Some(bind_hwid)
    {
        return false;
    }
    if !is_valid_published_oem_inf(&rollback.regproxy_published_inf)
        || !is_regular_non_symlink(&windows_inf_dir.join(&rollback.regproxy_published_inf))
    {
        return false;
    }
    if rollback.original_inf_full_path.is_empty()
        || !is_regular_non_symlink(Path::new(&rollback.original_inf_full_path))
    {
        return false;
    }
    if rollback.regproxy_stage_inf_path.is_empty() || rollback.regproxy_package_digest.len() != 64 {
        return false;
    }
    let stage_inf = Path::new(&rollback.regproxy_stage_inf_path);
    let Some(stage_dir) = stage_inf.parent() else {
        return false;
    };
    if !fs::symlink_metadata(stage_dir).is_ok_and(|m| m.file_type().is_dir()) {
        return false;
    }
    if !is_regular_non_symlink(stage_inf)
        || !is_regular_non_symlink(&stage_dir.join("justdrop_regproxy.dll"))
        || !is_regular_non_symlink(&stage_dir.join("regproxy.cat"))
    {
        return false;
    }
    compute_regproxy_package_digest(driver_dir)
        .ok()
        .is_some_and(|digest| digest.eq_ignore_ascii_case(&rollback.regproxy_package_digest))
}

#[cfg(windows)]
fn default_regproxy_rollback_path() -> PathBuf {
    default_service_data_dir().join("regproxy-rollback.json")
}

#[cfg(windows)]
fn load_regproxy_rollback_state(path: &Path) -> Option<RegproxyRollbackState> {
    let bytes = fs::read(path).ok()?;
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    serde_json::from_slice(trimmed).ok()
}

#[cfg(windows)]
fn save_regproxy_rollback_state(path: &Path, state: &RegproxyRollbackState) -> Result<()> {
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| watchdog_err(format!("serialize regproxy-rollback.json failed: {e}")))?;
    atomic_write_bytes(path, &payload, "regproxy rollback state")
}

#[cfg(windows)]
fn windows_inf_dir() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("INF")
}

/// Calls Win32 `newdev.dll!UpdateDriverForPlugAndPlayDevicesW` directly (ZERO PowerShell/csc.exe).
/// Returns `Ok(reboot_required)` on success.
#[cfg(windows)]
fn call_update_driver_for_pnp_devices(hardware_id: &str, full_inf_path: &Path) -> Result<bool> {
    use std::sync::OnceLock;
    use windows::Win32::Foundation::{GetLastError, HWND};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::core::{BOOL, PCWSTR, s, w};

    type UpdateDriverFn = unsafe extern "system" fn(
        hwnd_parent: HWND,
        hardware_id: PCWSTR,
        full_inf_path: PCWSTR,
        install_flags: u32,
        reboot_required: *mut BOOL,
    ) -> BOOL;

    const INSTALLFLAG_FORCE: u32 = 0x0000_0001;
    static FN_PTR: OnceLock<std::result::Result<UpdateDriverFn, String>> = OnceLock::new();

    let func = FN_PTR
        .get_or_init(|| unsafe {
            let hmod = LoadLibraryW(w!("newdev.dll"))
                .map_err(|e| format!("LoadLibraryW(newdev.dll) failed: {e}"))?;
            let proc = GetProcAddress(hmod, s!("UpdateDriverForPlugAndPlayDevicesW")).ok_or_else(
                || "GetProcAddress(UpdateDriverForPlugAndPlayDevicesW) returned null".to_string(),
            )?;
            Ok(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                UpdateDriverFn,
            >(proc))
        })
        .as_ref()
        .map_err(|e| watchdog_err(e.clone()))?;

    let hwid_w = wide_null(hardware_id);
    let inf_w = wide_null(full_inf_path);
    let mut reboot_required = BOOL(0);

    // SAFETY: `func` was resolved from `newdev.dll`; both strings are NUL-terminated UTF-16.
    let ok = unsafe {
        (*func)(
            HWND::default(),
            PCWSTR(hwid_w.as_ptr()),
            PCWSTR(inf_w.as_ptr()),
            INSTALLFLAG_FORCE,
            &mut reboot_required,
        )
    };
    if ok.as_bool() {
        Ok(reboot_required.as_bool())
    } else {
        let code = unsafe { GetLastError() }.0;
        Err(watchdog_err(format!(
            "UpdateDriverForPlugAndPlayDevicesW('{hardware_id}', '{}') failed with Win32 0x{code:08X}",
            full_inf_path.display()
        )))
    }
}

/// Re-enables and synchronously reenumerates a PnP device node via `cfgmgr32.dll` (best-effort).
#[cfg(windows)]
fn ensure_devnode_enabled_and_reenumerated(instance_id: &str) {
    if instance_id.trim().is_empty() {
        return;
    }
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Enable_DevNode, CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW,
        CM_REENUMERATE_SYNCHRONOUS, CM_Reenumerate_DevNode, CR_SUCCESS,
    };
    use windows::core::PCWSTR;

    let id_w = wide_null(instance_id);
    let mut devinst = 0u32;
    // SAFETY: `id_w` is NUL-terminated UTF-16; `devinst` is a valid out pointer.
    unsafe {
        if CM_Locate_DevNodeW(
            &mut devinst,
            PCWSTR(id_w.as_ptr()),
            CM_LOCATE_DEVNODE_NORMAL,
        ) == CR_SUCCESS
        {
            let _ = CM_Enable_DevNode(devinst, 0);
            let _ = CM_Reenumerate_DevNode(devinst, CM_REENUMERATE_SYNCHRONOUS);
        }
    }
}

#[cfg(windows)]
fn is_windows_regproxy_interface_present(normalized_hwid: &str) -> Result<bool> {
    use std::mem::{offset_of, size_of};
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
        SetupDiGetDeviceInterfaceDetailW,
    };
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, WIN32_ERROR};
    use windows::core::{GUID, PCWSTR};

    const GUID_DEVINTERFACE_JUSTDROP_REGPROXY: GUID = GUID {
        data1: 0x8B6E_4A10,
        data2: 0x3C7D,
        data3: 0x4E5F,
        data4: [0x9A, 0x2B, 0x1C, 0x0D, 0x8E, 0x7F, 0x6A, 0x52],
    };
    const MAX_INTERFACE_DETAIL_BYTES: u32 = 64 * 1024;

    let needle = normalized_hwid
        .strip_prefix("PCI\\")
        .unwrap_or(normalized_hwid)
        .to_ascii_lowercase();

    // SAFETY: Querying present UMDF `regproxy` device interfaces by exact custom GUID.
    let dev_info_raw = unsafe {
        SetupDiGetClassDevsW(
            Some(&GUID_DEVINTERFACE_JUSTDROP_REGPROXY),
            PCWSTR::null(),
            None,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    }
    .map_err(|e| watchdog_err(format!("SetupDiGetClassDevsW(regproxy) failed: {e}")))?;
    let dev_info = SetupDiGuard(dev_info_raw);

    let mut index = 0u32;
    loop {
        let mut iface_data = SP_DEVICE_INTERFACE_DATA {
            cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `dev_info.0` is valid and `iface_data.cbSize` is initialized.
        let enum_res = unsafe {
            SetupDiEnumDeviceInterfaces(
                dev_info.0,
                None,
                &GUID_DEVINTERFACE_JUSTDROP_REGPROXY,
                index,
                &mut iface_data,
            )
        };
        if let Err(err) = enum_res {
            if err.code() == ERROR_NO_MORE_ITEMS.to_hresult() {
                break;
            }
            return Err(watchdog_err(format!(
                "SetupDiEnumDeviceInterfaces(regproxy) failed: {err}"
            )));
        }
        index = index.saturating_add(1);

        let mut required_size = 0u32;
        let size_res = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info.0,
                &iface_data,
                None,
                0,
                Some(&mut required_size),
                None,
            )
        };
        if let Err(err) = size_res
            && err.code() != WIN32_ERROR(ERROR_INSUFFICIENT_BUFFER.0).to_hresult()
        {
            continue;
        }

        let min_size = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath) as u32 + 2;
        if required_size < min_size || required_size > MAX_INTERFACE_DETAIL_BYTES {
            continue;
        }

        let alloc_bytes =
            (required_size as usize).max(size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>());
        let word_count = alloc_bytes.div_ceil(size_of::<u64>());
        let mut aligned_buf = vec![0u64; word_count];
        let detail_ptr = aligned_buf
            .as_mut_ptr()
            .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        let mut returned_size = 0u32;

        // SAFETY: `aligned_buf` is 8-byte aligned and sized >= `required_size`.
        unsafe {
            (*detail_ptr).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            if SetupDiGetDeviceInterfaceDetailW(
                dev_info.0,
                &iface_data,
                Some(detail_ptr),
                required_size,
                Some(&mut returned_size),
                None,
            )
            .is_err()
            {
                continue;
            }
            let path_offset = offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
            let effective_len = if returned_size > 0 {
                (returned_size as usize).min(required_size as usize)
            } else {
                required_size as usize
            };
            if effective_len <= path_offset {
                continue;
            }
            let u16_max_len = (effective_len - path_offset) / size_of::<u16>();
            let path_ptr = (aligned_buf.as_ptr().cast::<u8>().add(path_offset)).cast::<u16>();
            let slice = std::slice::from_raw_parts(path_ptr, u16_max_len);
            let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let device_path = String::from_utf16_lossy(&slice[..nul_pos]).to_ascii_lowercase();
            if device_path.contains(&needle) {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

impl PcieRegproxyBinder for OsPcieRegproxyBinder {
    fn is_regproxy_bound(&self, hardware_id: &str) -> Result<bool> {
        let bind_hwid = normalize_pci_bind_hardware_id(hardware_id)?;
        #[cfg(windows)]
        {
            is_windows_regproxy_interface_present(&bind_hwid)
        }
        #[cfg(not(windows))]
        {
            let _ = bind_hwid;
            Ok(false)
        }
    }

    fn bind_regproxy(&self, hardware_id: &str) -> Result<PcieRegproxyBindResult> {
        let bind_hwid = normalize_pci_bind_hardware_id(hardware_id)?;

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows::Win32::System::Threading::CREATE_NO_WINDOW;

            if self.is_regproxy_bound(&bind_hwid)? {
                return Ok(PcieRegproxyBindResult {
                    hardware_id: bind_hwid,
                    already_bound: true,
                    script_executed: false,
                    method: "already_bound".to_string(),
                    detail: format!(
                        "UMDF 2 regproxy device interface {REGPROXY_DEVICE_INTERFACE_GUID_STR} already present; skipped re-bind"
                    ),
                });
            }

            let (script_path, driver_dir) = self.verify_driver_package()?;

            // Fast-path: if regproxy was previously staged & signed (matching current package
            // digest and still present in Windows Driver Store), invoke native Win32
            // UpdateDriverForPlugAndPlayDevicesW directly (~0.4-1.2s, zero PowerShell/csc.exe).
            let rollback_path = default_regproxy_rollback_path();
            if let Some(mut rollback) = load_regproxy_rollback_state(&rollback_path)
                && can_use_native_fast_bind(&rollback, &driver_dir, &bind_hwid, &windows_inf_dir())
            {
                let stage_inf = PathBuf::from(&rollback.regproxy_stage_inf_path);
                let mut candidates = vec![bind_hwid.clone()];
                if let Ok(full) = validate_pci_hardware_id(&rollback.full_hardware_id)
                    && !full.eq_ignore_ascii_case(&bind_hwid)
                {
                    candidates.push(full.to_string());
                }

                rollback.currently_bound = true;
                if let Err(err) = save_regproxy_rollback_state(&rollback_path, &rollback) {
                    tracing::warn!(
                        error = %err,
                        "native fast-bind could not update regproxy-rollback.json; falling back to install-regproxy.ps1"
                    );
                } else {
                    let mut fast_bound = None;
                    for hwid_arg in &candidates {
                        match call_update_driver_for_pnp_devices(hwid_arg, &stage_inf) {
                            Ok(reboot_required) => {
                                fast_bound = Some(reboot_required);
                                break;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    hwid = %hwid_arg,
                                    error = %err,
                                    "native Win32 fast-bind attempt failed"
                                );
                            }
                        }
                    }

                    if let Some(reboot_required) = fast_bound {
                        if reboot_required && !self.is_regproxy_bound(&bind_hwid)? {
                            return Err(watchdog_err(format!(
                                "native Win32 regproxy bind for {bind_hwid} requires a Windows reboot (3010) before the adapter can activate; reboot or run restore-oem-wifi.ps1"
                            )));
                        }
                        if self.wait_for_regproxy_settle(&bind_hwid)? {
                            return Ok(PcieRegproxyBindResult {
                                hardware_id: bind_hwid,
                                already_bound: false,
                                script_executed: false,
                                method: "native_win32_fast_bind".to_string(),
                                detail: format!(
                                    "bound staged package {} directly via native UpdateDriverForPlugAndPlayDevicesW and verified UMDF device interface {REGPROXY_DEVICE_INTERFACE_GUID_STR}",
                                    stage_inf.display()
                                ),
                            });
                        }
                        tracing::warn!(
                            hwid = %bind_hwid,
                            "native Win32 fast-bind settled without UMDF interface; falling back to install-regproxy.ps1"
                        );
                    } else {
                        tracing::warn!(
                            hwid = %bind_hwid,
                            "native Win32 fast-bind failed for all candidate HWIDs; falling back to install-regproxy.ps1"
                        );
                    }
                }
            }

            let args = Self::build_powershell_args(&script_path, &driver_dir, &bind_hwid)?;
            let output = Command::new("powershell.exe")
                .args(&args)
                .creation_flags(CREATE_NO_WINDOW.0)
                .output()
                .map_err(|e| {
                    ServiceError::io(
                        format!("execute regproxy bind script {}", script_path.display()),
                        e,
                    )
                })?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let raw_diag = if !stderr.is_empty() { stderr } else { stdout };
                let snippet: String = raw_diag.chars().take(512).collect();
                return Err(watchdog_err(format!(
                    "install-regproxy.ps1 failed for {bind_hwid} (exit {}): {snippet}",
                    output.status
                )));
            }

            if self.wait_for_regproxy_settle(&bind_hwid)? {
                return Ok(PcieRegproxyBindResult {
                    hardware_id: bind_hwid,
                    already_bound: false,
                    script_executed: true,
                    method: "install-regproxy.ps1".to_string(),
                    detail: format!(
                        "bound via {} and verified UMDF device interface {REGPROXY_DEVICE_INTERFACE_GUID_STR}",
                        script_path.display()
                    ),
                });
            }
            Err(watchdog_err(format!(
                "install-regproxy.ps1 succeeded for {bind_hwid}, but UMDF 2 regproxy device interface {REGPROXY_DEVICE_INTERFACE_GUID_STR} did not appear within {}ms",
                self.pnp_settle_timeout.as_millis()
            )))
        }

        #[cfg(not(windows))]
        {
            let _ = self.verify_driver_package()?;
            Ok(PcieRegproxyBindResult {
                hardware_id: bind_hwid,
                already_bound: false,
                script_executed: false,
                method: "non_windows_noop".to_string(),
                detail: "UMDF 2 regproxy binding is Windows-only; skipped on non-Windows host"
                    .to_string(),
            })
        }
    }
}

/// Result of checking local Realtek PCIe firmware presence prior to binding `regproxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcieFirmwarePresence {
    /// Expected relative firmware path (e.g. `rtw89/rtw8852c_fw-1.bin`).
    pub relative_path: String,
    /// Resolved full path on disk if a regular non-empty firmware file was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found_path: Option<PathBuf>,
    /// Directories that were searched.
    pub searched_dirs: Vec<PathBuf>,
}

/// Returns the expected Realtek relative firmware path (`rtw89` or `rtlwifi`) for a supported
/// Realtek Tier 2 / experimental Tier 3 PCIe hardware ID, or `None` for non-Realtek adapters.
pub fn expected_pcie_firmware_rel_path(hardware_id: &str) -> Option<&'static str> {
    let upper = hardware_id.to_ascii_uppercase();
    if upper.contains("VEN_10EC") && upper.contains("DEV_C852") {
        Some(RTW89_8852C_FIRMWARE_REL_PATH)
    } else if upper.contains("VEN_10EC") && upper.contains("DEV_B852") {
        Some(RTW89_8852B_FIRMWARE_REL_PATH)
    } else if upper.contains("VEN_10EC") && upper.contains("DEV_8922") {
        Some(RTW89_8922A_FIRMWARE_REL_PATH)
    } else if upper.contains("VEN_10EC") && upper.contains("DEV_8821") {
        Some(RTLWIFI_8821AE_FIRMWARE_REL_PATH)
    } else {
        None
    }
}

/// Returns the default PCIe firmware search directories matching `justdrop-radio-pcie`
/// (`<data_dir>/firmware` and `<current_exe_dir>/firmware`).
pub fn default_pcie_firmware_search_dirs(data_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![data_dir.join("firmware")];
    if let Some(parent) = current_exe_dir() {
        let sibling = parent.join("firmware");
        if !dirs.contains(&sibling) {
            dirs.push(sibling);
        }
    }
    dirs
}

/// Verifies that the required Realtek PCIe firmware file for `hardware_id` is present as a
/// regular, non-symlink file of at least [`MIN_PCIE_FIRMWARE_BYTES`] in `search_dirs`.
///
/// Full SHA-256 allowlist & MFW container verification is performed by `justdrop-radio-pcie`;
/// this pre-check prevents disrupting the user's OEM Windows Wi-Fi when the firmware blob is
/// obviously missing or invalid.
pub fn verify_pcie_firmware_present(
    hardware_id: &str,
    search_dirs: &[PathBuf],
) -> Result<Option<PcieFirmwarePresence>> {
    let Some(rel_path) = expected_pcie_firmware_rel_path(hardware_id) else {
        return Ok(None);
    };

    for root in search_dirs {
        let mut walk = root.clone();
        let mut missing = false;
        for comp in Path::new(rel_path).components() {
            if let Component::Normal(seg) = comp {
                walk.push(seg);
                match fs::symlink_metadata(&walk) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(watchdog_err(format!(
                            "firmware '{rel_path}' at {} is invalid: symbolic links are rejected",
                            walk.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(_) => {
                        missing = true;
                        break;
                    }
                }
            }
        }
        if missing {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&walk) else {
            continue;
        };
        if !meta.file_type().is_file() {
            return Err(watchdog_err(format!(
                "firmware '{rel_path}' at {} is invalid: not a regular file",
                walk.display()
            )));
        }
        if meta.len() < MIN_PCIE_FIRMWARE_BYTES {
            return Err(watchdog_err(format!(
                "firmware '{rel_path}' at {} is invalid: size {} bytes is below minimum {MIN_PCIE_FIRMWARE_BYTES} bytes",
                walk.display(),
                meta.len()
            )));
        }
        return Ok(Some(PcieFirmwarePresence {
            relative_path: rel_path.to_string(),
            found_path: Some(walk),
            searched_dirs: search_dirs.to_vec(),
        }));
    }

    let searched_display = search_dirs
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Err(watchdog_err(format!(
        "required Realtek PCIe firmware '{rel_path}' not found in [{searched_display}]"
    )))
}

/// Maximum number of leading child `stderr` bytes retained in `last_stderr` for crash diagnostics.
const MAX_STDERR_BYTES: usize = 4096;

/// Maximum single-line byte length buffered when scanning `justdrop-radio-pcie` stderr for
/// periodic `"PCIe radio telemetry"` lines. Lines exceeding this limit discard overflow bytes in
/// `O(1)` memory until the next `\n` and are rejected.
const MAX_TELEMETRY_LINE_BYTES: usize = 2048;

/// Exact event message emitted by `justdrop-radio-pcie` every 10 seconds (`daemon.rs`).
const PCIE_TELEMETRY_MARKER: &str = "PCIe radio telemetry";

/// Validated pure-numeric `u64` counter snapshot extracted from a `justdrop-radio-pcie`
/// `"PCIe radio telemetry"` stderr line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PcieTelemetrySample {
    tx_be_ok: u64,
    tx_mgmt_ok: u64,
    tx_ring_full: u64,
    tx_wp_stale_reclaimed: u64,
    rpq_tx_done: u64,
    rpq_tx_fail: u64,
    rx_ok: u64,
}

/// Bounded `\n`-delimited line assembler for child `stderr` streams.
///
/// Guarantees memory stays strictly bounded (`<= MAX_TELEMETRY_LINE_BYTES`): if a noisy or
/// adversarial stream emits more than [`MAX_TELEMETRY_LINE_BYTES`] without `\n`, the buffer is
/// cleared and all subsequent bytes are discarded until the next `\n`, after which normal line
/// assembly resumes cleanly.
struct BoundedStderrLineBuffer {
    buf: Vec<u8>,
    discarding_overlong: bool,
}

impl BoundedStderrLineBuffer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(MAX_TELEMETRY_LINE_BYTES),
            discarding_overlong: false,
        }
    }

    fn push_bytes<F>(&mut self, mut data: &[u8], mut on_line: F)
    where
        F: FnMut(&[u8]),
    {
        while !data.is_empty() {
            let Some(nl_pos) = data.iter().position(|&b| b == b'\n') else {
                if !self.discarding_overlong {
                    if self.buf.len().saturating_add(data.len()) <= MAX_TELEMETRY_LINE_BYTES {
                        self.buf.extend_from_slice(data);
                    } else {
                        self.buf.clear();
                        self.discarding_overlong = true;
                    }
                }
                break;
            };

            let segment = &data[..nl_pos];
            data = &data[nl_pos + 1..];

            if self.discarding_overlong {
                self.discarding_overlong = false;
                self.buf.clear();
                continue;
            }

            if self.buf.len().saturating_add(segment.len()) > MAX_TELEMETRY_LINE_BYTES {
                self.buf.clear();
                continue;
            }

            let line_bytes = if self.buf.is_empty() {
                segment
            } else {
                self.buf.extend_from_slice(segment);
                self.buf.as_slice()
            };
            let trimmed = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
            if !trimmed.is_empty() {
                on_line(trimmed);
            }
            self.buf.clear();
        }
    }

    fn finish<F>(&mut self, mut on_line: F)
    where
        F: FnMut(&[u8]),
    {
        if !self.discarding_overlong && !self.buf.is_empty() {
            let trimmed = self.buf.strip_suffix(b"\r").unwrap_or(&self.buf);
            if !trimmed.is_empty() {
                on_line(trimmed);
            }
        }
        self.buf.clear();
        self.discarding_overlong = false;
    }
}

/// Strips well-formed ECMA-48 CSI escape sequences (`ESC [` + `0x20..=0x3F`* + `0x40..=0x7E`).
///
/// Malformed or non-CSI escape bytes (e.g. OSC sequences or truncated `ESC [` without a final byte)
/// are intentionally left intact so downstream printable-ASCII validation rejects the line.
fn strip_ansi_csi(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&0x1B) {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < bytes.len() && (0x20..=0x3F).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7E).contains(&bytes[j]) {
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8(out).unwrap_or_default())
}

fn parse_pure_u64(val: &str) -> Option<u64> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    val.parse::<u64>().ok()
}

fn is_mac_like(s: &str) -> bool {
    for sep in [':', '-'] {
        let mut count = 0usize;
        let mut all_hex_pairs = true;
        for part in s.split(sep) {
            count += 1;
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                all_hex_pairs = false;
                break;
            }
        }
        if all_hex_pairs && count == 6 {
            return true;
        }
    }
    false
}

fn is_ipv4_like(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split('.') {
        count += 1;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    count == 4
}

fn is_valid_telemetry_header_token(raw: &str) -> bool {
    let trimmed = raw.trim_matches(['[', ']']);
    if trimmed.is_empty() || is_mac_like(trimmed) || is_ipv4_like(trimmed) {
        return false;
    }

    let level_candidate = trimmed.trim_end_matches(':');
    if level_candidate.eq_ignore_ascii_case("info") {
        return true;
    }
    if matches!(
        level_candidate.to_ascii_lowercase().as_str(),
        "warn" | "warning" | "error" | "err" | "debug" | "trace" | "panic" | "fatal"
    ) {
        return false;
    }

    // ISO-8601 timestamp / date / time or relative uptime token (e.g. `2026-12-13T11:43:47.123Z`, `0.125s`).
    if trimmed.as_bytes()[0].is_ascii_digit()
        && trimmed.bytes().all(|b| {
            b.is_ascii_digit()
                || matches!(
                    b,
                    b'-' | b':' | b'.' | b'T' | b'Z' | b'+' | b's' | b'm' | b'u' | b'n'
                )
        })
        && !trimmed.contains("::")
    {
        return true;
    }

    // Optional `ThreadId(01)` token when thread IDs are enabled in a tracing formatter.
    if let Some(inner) = trimmed
        .strip_prefix("ThreadId(")
        .and_then(|s| s.strip_suffix(')'))
        && !inner.is_empty()
        && inner.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }

    // Optional Rust module target token (e.g. `justdrop_radio_pcie::daemon:`).
    if let Some(target) = trimmed.strip_suffix(':')
        && target.len() >= 2
        && target.split("::").all(|seg| {
            !seg.is_empty()
                && seg.as_bytes()[0].is_ascii_alphabetic()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
    {
        return true;
    }

    false
}

#[derive(Default)]
struct TelemetryAccumulator {
    tx_be_ok: Option<u64>,
    tx_mgmt_ok: Option<u64>,
    tx_ring_full: Option<u64>,
    tx_wp_stale_reclaimed: Option<u64>,
    rpq_tx_done: Option<u64>,
    rpq_tx_fail: Option<u64>,
    rx_ok: Option<u64>,
    rx_packets: Option<u64>,
}

impl TelemetryAccumulator {
    fn insert_kv(&mut self, token: &str) -> bool {
        let Some((key, val_str)) = token.split_once('=') else {
            return false;
        };
        let Some(val) = parse_pure_u64(val_str) else {
            return false;
        };
        let slot = match key {
            "tx_be_ok" => &mut self.tx_be_ok,
            "tx_mgmt_ok" => &mut self.tx_mgmt_ok,
            "tx_ring_full" => &mut self.tx_ring_full,
            "tx_wp_stale_reclaimed" => &mut self.tx_wp_stale_reclaimed,
            "rpq_tx_done" => &mut self.rpq_tx_done,
            "rpq_tx_fail" => &mut self.rpq_tx_fail,
            "rx_ok" => &mut self.rx_ok,
            "rx_packets" => &mut self.rx_packets,
            _ => return false,
        };
        if slot.is_some() {
            return false;
        }
        *slot = Some(val);
        true
    }

    fn finish(self) -> Option<PcieTelemetrySample> {
        if let (Some(ok), Some(pkts)) = (self.rx_ok, self.rx_packets)
            && ok != pkts
        {
            return None;
        }
        Some(PcieTelemetrySample {
            tx_be_ok: self.tx_be_ok?,
            tx_mgmt_ok: self.tx_mgmt_ok?,
            tx_ring_full: self.tx_ring_full?,
            tx_wp_stale_reclaimed: self.tx_wp_stale_reclaimed?,
            rpq_tx_done: self.rpq_tx_done?,
            rpq_tx_fail: self.rpq_tx_fail?,
            rx_ok: self.rx_ok.or(self.rx_packets)?,
        })
    }
}

/// Strictly validates a single `justdrop-radio-pcie` stderr line and extracts only whitelisted
/// pure-decimal `u64` telemetry counters.
///
/// Rejects any line missing `"PCIe radio telemetry"` or any required core counter, as well as any
/// line containing non-digit counter values, duplicate counter keys, unknown `key=value` fields,
/// quotes, paths, MAC/IP tokens, `WARN`/`ERROR` prefixes, or trailing injected text.
fn parse_pcie_telemetry_line(raw_line: &str) -> Option<PcieTelemetrySample> {
    let trimmed_crlf = raw_line.trim_end_matches(['\r', '\n']);
    if trimmed_crlf.is_empty() || trimmed_crlf.len() > MAX_TELEMETRY_LINE_BYTES {
        return None;
    }

    let stripped = strip_ansi_csi(trimmed_crlf);
    if stripped.is_empty()
        || !stripped.bytes().all(|b| (0x20..=0x7E).contains(&b))
        || stripped
            .bytes()
            .any(|b| matches!(b, b'"' | b'\'' | b'\\' | b';'))
    {
        return None;
    }

    let msg_pos = stripped.find(PCIE_TELEMETRY_MARKER)?;
    let msg_end = msg_pos + PCIE_TELEMETRY_MARKER.len();
    if stripped[msg_end..].contains(PCIE_TELEMETRY_MARKER) {
        return None;
    }
    if msg_pos > 0 && !matches!(stripped.as_bytes()[msg_pos - 1], b' ' | b':') {
        return None;
    }
    if msg_end < stripped.len() && !matches!(stripped.as_bytes()[msg_end], b' ' | b':' | b',') {
        return None;
    }

    let mut acc = TelemetryAccumulator::default();

    let prefix = &stripped[..msg_pos];
    for tok in prefix
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
    {
        if tok.contains('=') {
            if !acc.insert_kv(tok) {
                return None;
            }
        } else if !is_valid_telemetry_header_token(tok) {
            return None;
        }
    }

    let suffix = stripped[msg_end..].trim_start_matches([':', ',']);
    for tok in suffix
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
    {
        if !acc.insert_kv(tok) {
            return None;
        }
    }

    acc.finish()
}

fn emit_pcie_telemetry_sample(sample: PcieTelemetrySample) {
    tracing::info!(
        tx_be_ok = sample.tx_be_ok,
        tx_mgmt_ok = sample.tx_mgmt_ok,
        tx_ring_full = sample.tx_ring_full,
        tx_wp_stale_reclaimed = sample.tx_wp_stale_reclaimed,
        rpq_tx_done = sample.rpq_tx_done,
        rpq_tx_fail = sample.rpq_tx_fail,
        rx_ok = sample.rx_ok,
        "PCIe radio telemetry"
    );
}

fn drain_radio_stderr<R, F>(
    stderr: &mut R,
    kind: RadioTakeoverKind,
    last_stderr: &Mutex<String>,
    mut on_telemetry: F,
) where
    R: Read,
    F: FnMut(PcieTelemetrySample),
{
    let mut line_buf = (kind == RadioTakeoverKind::Pcie).then(BoundedStderrLineBuffer::new);
    let mut chunk = [0u8; 512];
    loop {
        let n = match stderr.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let bytes = &chunk[..n];

        if let Ok(mut buf) = last_stderr.lock()
            && buf.len() < MAX_STDERR_BYTES
        {
            let text = String::from_utf8_lossy(bytes);
            let remaining = MAX_STDERR_BYTES - buf.len();
            if text.len() <= remaining {
                buf.push_str(&text);
            } else {
                let mut end = remaining;
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                buf.push_str(&text[..end]);
            }
        }

        if let Some(assembler) = line_buf.as_mut() {
            assembler.push_bytes(bytes, |line_bytes| {
                if let Ok(line_str) = std::str::from_utf8(line_bytes)
                    && let Some(sample) = parse_pcie_telemetry_line(line_str)
                {
                    on_telemetry(sample);
                }
            });
        }
    }

    if let Some(assembler) = line_buf.as_mut() {
        assembler.finish(|line_bytes| {
            if let Ok(line_str) = std::str::from_utf8(line_bytes)
                && let Some(sample) = parse_pcie_telemetry_line(line_str)
            {
                on_telemetry(sample);
            }
        });
    }
}

impl RadioProcessController for OsRadioProcessController {
    fn spawn_radio(&self, kind: RadioTakeoverKind, _hardware_id: &str) -> Result<Option<u32>> {
        let binary_opt = match kind {
            RadioTakeoverKind::Usb => &self.usb_binary,
            RadioTakeoverKind::Pcie => &self.pcie_binary,
        };
        let Some(binary) = binary_opt else {
            let expected = match kind {
                RadioTakeoverKind::Usb => "justdrop-radio-usb",
                RadioTakeoverKind::Pcie => "justdrop-radio-pcie",
            };
            return Err(watchdog_err(format!(
                "radio backend binary '{expected}' was not found beside justdrop-service; refusing to report active radio without a live backend"
            )));
        };

        let args = self.build_radio_args(kind)?;
        let mut cmd = Command::new(binary);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows::Win32::System::Threading::CREATE_NO_WINDOW;
            cmd.creation_flags(CREATE_NO_WINDOW.0);
        }

        if let Ok(mut buf) = self.last_stderr.lock() {
            buf.clear();
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| ServiceError::io(format!("spawn radio binary {}", binary.display()), e))?;

        if let Some(mut stderr) = child.stderr.take() {
            let sink = Arc::clone(&self.last_stderr);
            let _ = std::thread::Builder::new()
                .name("justdrop-radio-stderr".to_string())
                .spawn(move || {
                    drain_radio_stderr(&mut stderr, kind, &sink, emit_pcie_telemetry_sample);
                });
        }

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
        let mut guard = self
            .child
            .lock()
            .map_err(|_| watchdog_err("OS radio process mutex poisoned"))?;
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(true);
        }
        drop(guard);

        if self.kill_residual_by_name {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                use windows::Win32::System::Threading::CREATE_NO_WINDOW;

                let mut killed_any = false;
                for image_name in ["justdrop-radio-pcie.exe", "justdrop-radio-usb.exe"] {
                    if let Ok(output) = Command::new("taskkill.exe")
                        .args(["/F", "/T", "/IM", image_name])
                        .creation_flags(CREATE_NO_WINDOW.0)
                        .output()
                        && output.status.success()
                    {
                        killed_any = true;
                    }
                }
                return Ok(killed_any);
            }
        }
        Ok(false)
    }

    fn terminate_external_pid(&self, pid: u32) -> Result<bool> {
        if pid == 0 || pid == std::process::id() {
            return Ok(false);
        }
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{
                CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE,
            };
            use windows::Win32::System::Threading::{
                OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW,
                TerminateProcess, WaitForSingleObject,
            };
            use windows::core::PWSTR;

            struct HandleGuard(HANDLE);
            impl Drop for HandleGuard {
                fn drop(&mut self) {
                    if !self.0.is_invalid() && !self.0.0.is_null() {
                        unsafe {
                            let _ = CloseHandle(self.0);
                        }
                    }
                }
            }

            let access =
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
            let handle = match unsafe { OpenProcess(access, false, pid) } {
                Ok(h) => HandleGuard(h),
                Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Ok(false),
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    return Err(watchdog_err(format!(
                        "access denied opening external radio PID {pid} for termination (run as Administrator): {e}"
                    )));
                }
                Err(e) => {
                    tracing::debug!(pid, error = %e, "OpenProcess failed for external radio PID (likely already exited)");
                    return Ok(false);
                }
            };

            // Verify image path belongs to a JustDrop radio daemon before terminating to guard
            // against PID reuse after crashes or reboots.
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let image_name = if unsafe {
                QueryFullProcessImageNameW(
                    handle.0,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            }
            .is_ok()
            {
                String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase()
            } else {
                String::new()
            };
            let is_justdrop_radio = image_name.ends_with("justdrop-radio-usb.exe")
                || image_name.ends_with("justdrop-radio-pcie.exe");
            if !is_justdrop_radio {
                tracing::info!(
                    pid,
                    image = %image_name,
                    "skipping external PID termination because process image is not a JustDrop radio daemon"
                );
                return Ok(false);
            }

            unsafe {
                TerminateProcess(handle.0, 1).map_err(|e| {
                    watchdog_err(format!("TerminateProcess failed for radio PID {pid}: {e}"))
                })?;
                let _ = WaitForSingleObject(handle.0, 3_000);
            }
            Ok(true)
        }

        #[cfg(not(windows))]
        {
            let _ = pid;
            Ok(false)
        }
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

    fn last_exit_diagnostic(&self) -> Option<String> {
        let raw = self.last_stderr.lock().ok()?.clone();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn teardown_virtual_adapter(&self, alias: &str) -> Result<bool> {
        let trimmed = alias.trim();
        if trimmed.is_empty()
            || trimmed.len() > 32
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(watchdog_err(format!(
                "invalid virtual adapter alias '{alias}'"
            )));
        }

        let was_local_open = {
            let mut guard = self
                .virtual_adapter_open
                .lock()
                .map_err(|_| watchdog_err("virtual adapter state mutex poisoned"))?;
            let prev = *guard;
            *guard = false;
            prev
        };

        #[cfg(windows)]
        {
            // Fast-path (<0.1ms): Wintun destroys `awdl0` automatically when its handle drops.
            // Check via `ConvertInterfaceAliasToLuid` before ever spawning PowerShell.
            if !crate::firewall::windows_interface_alias_exists(trimmed) {
                return Ok(was_local_open);
            }

            use std::os::windows::process::CommandExt;
            use windows::Win32::System::Threading::CREATE_NO_WINDOW;

            let script = format!(
                "$ErrorActionPreference = 'Stop'; \
                 $adapters = @(Get-NetAdapter -Name '{trimmed}' -IncludeHidden -ErrorAction SilentlyContinue); \
                 if ($adapters.Count -eq 0) {{ Write-Output 'ABSENT'; exit 0 }}; \
                 foreach ($a in $adapters) {{ \
                   if (-not [string]::IsNullOrWhiteSpace($a.PnPDeviceID)) {{ \
                     & {{ $ErrorActionPreference = 'Continue'; & pnputil.exe /remove-device $a.PnPDeviceID 2>&1 | Out-Null }}; \
                     if ($LASTEXITCODE -ne 0) {{ \
                       Disable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction Stop \
                     }} \
                   }} else {{ \
                     Disable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction Stop \
                   }} \
                 }}; \
                 Write-Output 'TORN_DOWN'"
            );
            let output = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &script,
                ])
                .creation_flags(CREATE_NO_WINDOW.0)
                .output()
                .map_err(|e| {
                    ServiceError::io(format!("tear down virtual adapter '{trimmed}'"), e)
                })?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !output.status.success() {
                return Err(watchdog_err(format!(
                    "failed to tear down virtual adapter '{trimmed}' (code {:?}): {} {}",
                    output.status.code(),
                    stdout.trim(),
                    stderr.trim()
                )));
            }
            let os_torn_down = stdout.lines().any(|line| line.trim() == "TORN_DOWN");
            Ok(os_torn_down || was_local_open)
        }

        #[cfg(not(windows))]
        {
            Ok(was_local_open)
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

/// Machine-parseable stdout prefix emitted by `restore-oem-wifi.ps1` to signal whether
/// Windows requested a reboot after `UpdateDriverForPlugAndPlayDevicesW`.
pub const REBOOT_REQUIRED_MARKER_PREFIX: &str = "JUSTDROP_REBOOT_REQUIRED=";

/// Parses the `JUSTDROP_REBOOT_REQUIRED=true|false` marker line emitted by
/// `restore-oem-wifi.ps1`.
pub fn parse_reboot_required_marker(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        line.trim()
            .strip_prefix(REBOOT_REQUIRED_MARKER_PREFIX)
            .is_some_and(|val| val.trim().eq_ignore_ascii_case("true"))
    })
}

fn default_true() -> bool {
    true
}

/// Outcome of the optional OEM Wi-Fi PnP driver rollback hook (`restore-oem-wifi.ps1` / `pnputil`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OemDriverRestoreResult {
    /// Whether OEM PnP driver rollback was attempted.
    pub attempted: bool,
    /// Whether the OEM Wi-Fi driver rollback step succeeded.
    pub restored: bool,
    /// Whether Windows reported that a system restart is required to finish binding the OEM driver.
    #[serde(default)]
    pub reboot_required: bool,
    /// Mechanism used (`"restore-oem-wifi.ps1"`, `"pnputil"`, `"mock"`, `"non_windows_noop"`).
    pub method: String,
    /// Human-readable diagnostic note.
    pub detail: String,
}

/// Platform-abstracted OEM Wi-Fi PnP driver rollback hook invoked by [`WifiRestorer`] when
/// recovering a built-in PCIe Wi-Fi adapter (or on explicit manual recovery).
pub trait OemWifiDriverRestorer: Send + Sync {
    /// Attempts to restore the original Windows OEM Wi-Fi PnP driver for `hardware_id` (if known).
    fn restore_oem_driver(&self, hardware_id: Option<&str>) -> Result<OemDriverRestoreResult>;

    /// Trigger-aware variant allowing routine shutdown/auto-release recovery to use fast native
    /// Win32 OEM switching (keeping the staged Driver Store package for instant re-enable), while
    /// manual requests perform full Driver Store & certificate cleanup (`-FullCleanup`).
    fn restore_oem_driver_for_trigger(
        &self,
        hardware_id: Option<&str>,
        _trigger: RestoreTrigger,
    ) -> Result<OemDriverRestoreResult> {
        self.restore_oem_driver(hardware_id)
    }
}

/// Deterministic in-memory [`OemWifiDriverRestorer`] for hardware-free CI tests and `--dry-run`.
#[derive(Debug, Default)]
pub struct MockOemWifiDriverRestorer {
    state: Mutex<MockOemRestoreState>,
}

#[derive(Debug, Default)]
struct MockOemRestoreState {
    call_count: usize,
    last_hardware_id: Option<String>,
}

impl MockOemWifiDriverRestorer {
    /// Creates a new [`MockOemWifiDriverRestorer`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of times [`OemWifiDriverRestorer::restore_oem_driver`] was invoked.
    pub fn call_count(&self) -> usize {
        self.state.lock().map(|g| g.call_count).unwrap_or(0)
    }

    /// Returns the most recent `hardware_id` passed to `restore_oem_driver`.
    pub fn last_hardware_id(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.last_hardware_id.clone())
    }
}

impl OemWifiDriverRestorer for MockOemWifiDriverRestorer {
    fn restore_oem_driver(&self, hardware_id: Option<&str>) -> Result<OemDriverRestoreResult> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| watchdog_err("mock OEM driver restorer mutex poisoned"))?;
        g.call_count += 1;
        g.last_hardware_id = hardware_id.map(ToOwned::to_owned);
        Ok(OemDriverRestoreResult {
            attempted: true,
            restored: true,
            reboot_required: false,
            method: "mock".to_string(),
            detail: match hardware_id {
                Some(hwid) => format!("simulated OEM Wi-Fi PnP rollback for {hwid}"),
                None => "simulated OEM Wi-Fi PnP rollback (all PCIe adapters)".to_string(),
            },
        })
    }
}

/// Stops the installed `JustDropService` Windows service if it is currently running so
/// standalone emergency recovery tools (`justdrop-restore-wifi`, `justdrop restore-wifi`) do not
/// fight an active service holding `awdl0`, radio daemons, or `regproxy`.
///
/// Returns `Ok(true)` if the service was running and stopped cleanly, `Ok(false)` if it was not
/// installed or already stopped, or `Err` if stopping failed (e.g. insufficient privileges).
///
/// Never call this from inside `justdrop-service` itself!
pub fn stop_justdrop_service_if_running() -> Result<bool> {
    #[cfg(windows)]
    {
        use crate::windows_service::WINDOWS_SERVICE_NAME;
        use windows::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
        };
        use windows::Win32::System::Services::{
            CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
            SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
        };
        use windows::core::PCWSTR;

        struct ScGuard(SC_HANDLE);
        impl Drop for ScGuard {
            fn drop(&mut self) {
                if !self.0.is_invalid() && !self.0.0.is_null() {
                    unsafe {
                        let _ = CloseServiceHandle(self.0);
                    }
                }
            }
        }

        let scm = match unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) } {
            Ok(h) => ScGuard(h),
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                return Err(watchdog_err(format!(
                    "access denied opening Windows SCM to stop {WINDOWS_SERVICE_NAME} (run as Administrator): {e}"
                )));
            }
            Err(e) => {
                return Err(watchdog_err(format!("OpenSCManagerW failed: {e}")));
            }
        };

        let wide_name: Vec<u16> = WINDOWS_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let svc = match unsafe {
            OpenServiceW(
                scm.0,
                PCWSTR(wide_name.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_STOP,
            )
        } {
            Ok(h) => ScGuard(h),
            Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => return Ok(false),
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                return Err(watchdog_err(format!(
                    "access denied stopping {WINDOWS_SERVICE_NAME} (run as Administrator): {e}"
                )));
            }
            Err(e) => {
                return Err(watchdog_err(format!(
                    "OpenServiceW({WINDOWS_SERVICE_NAME}) failed: {e}"
                )));
            }
        };

        let mut status = SERVICE_STATUS::default();
        unsafe {
            QueryServiceStatus(svc.0, &mut status).map_err(|e| {
                watchdog_err(format!(
                    "QueryServiceStatus({WINDOWS_SERVICE_NAME}) failed: {e}"
                ))
            })?;
        }
        if status.dwCurrentState == SERVICE_STOPPED {
            return Ok(false);
        }

        let ctrl_res = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) };
        if let Err(e) = ctrl_res
            && e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult()
        {
            return Err(watchdog_err(format!(
                "ControlService(STOP, {WINDOWS_SERVICE_NAME}) failed: {e}"
            )));
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            let mut current = SERVICE_STATUS::default();
            if unsafe { QueryServiceStatus(svc.0, &mut current) }.is_ok()
                && current.dwCurrentState == SERVICE_STOPPED
            {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        Err(watchdog_err(format!(
            "timed out waiting for {WINDOWS_SERVICE_NAME} to stop within 10s"
        )))
    }

    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

/// Real Windows OEM Wi-Fi PnP driver restorer that runs `restore-oem-wifi.ps1` and returns
/// an explicit error if the script is missing (never falsely reporting success via `pnputil`).
/// On non-Windows hosts it operates as a safe no-op.
#[derive(Debug, Clone, Default)]
pub struct OsOemWifiDriverRestorer {
    script_path: Option<PathBuf>,
}

impl OsOemWifiDriverRestorer {
    /// Creates a new [`OsOemWifiDriverRestorer`] with an optional explicit path to
    /// `restore-oem-wifi.ps1`.
    pub fn new(script_path: Option<PathBuf>) -> Self {
        Self { script_path }
    }

    /// Returns the configured `restore-oem-wifi.ps1` path, if any.
    pub fn script_path(&self) -> Option<&Path> {
        self.script_path.as_deref()
    }

    /// Builds the direct argv invocation for `restore-oem-wifi.ps1` (never passes untrusted shell
    /// strings through `cmd.exe`).
    pub fn build_powershell_args(script_path: &Path) -> Vec<String> {
        Self::build_powershell_args_with_hwid(script_path, None)
    }

    /// Builds the direct argv invocation for `restore-oem-wifi.ps1`, optionally passing a
    /// strictly validated `-HardwareId` filter when recovering a known PCIe adapter.
    pub fn build_powershell_args_with_hwid(
        script_path: &Path,
        hardware_id: Option<&str>,
    ) -> Vec<String> {
        Self::build_powershell_args_with_options(script_path, hardware_id, false)
    }

    /// Builds the direct argv invocation for `restore-oem-wifi.ps1`, optionally passing a
    /// strictly validated `-HardwareId` filter and `-FullCleanup` (which purges Driver Store
    /// `regproxy.inf`, ephemeral public certs, `regproxy-stage`, and `regproxy-rollback.json`).
    pub fn build_powershell_args_with_options(
        script_path: &Path,
        hardware_id: Option<&str>,
        full_cleanup: bool,
    ) -> Vec<String> {
        let mut args = vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-File".to_string(),
            script_path.to_string_lossy().into_owned(),
        ];
        if let Some(hwid) = hardware_id
            && let Ok(normalized) = normalize_pci_bind_hardware_id(hwid)
        {
            args.push("-HardwareId".to_string());
            args.push(normalized);
        }
        if full_cleanup {
            args.push("-FullCleanup".to_string());
        }
        args
    }

    #[cfg(windows)]
    fn try_native_fast_restore(&self, hardware_id: Option<&str>) -> Option<OemDriverRestoreResult> {
        use std::time::Instant;

        let rollback_path = default_regproxy_rollback_path();
        let mut rollback = load_regproxy_rollback_state(&rollback_path)?;

        let filter_base = hardware_id.and_then(|h| normalize_pci_bind_hardware_id(h).ok());
        if let Some(ref base) = filter_base {
            let matches_rollback = rollback
                .matched_hardware_id
                .to_ascii_uppercase()
                .starts_with(base)
                || rollback.instance_id.to_ascii_uppercase().starts_with(base);
            if !matches_rollback {
                return None;
            }
        }

        // If regproxy is not bound in live PnP and wasn't marked bound, OEM Wi-Fi is already active.
        if !rollback.currently_bound
            && probe_windows_live_regproxy_bound(filter_base.as_deref()) == Some(false)
        {
            return Some(OemDriverRestoreResult {
                attempted: true,
                restored: true,
                reboot_required: false,
                method: "native_win32_already_oem".to_string(),
                detail: "PCIe adapter already bound to OEM Wi-Fi driver; preserved staged regproxy package".to_string(),
            });
        }

        let oem_inf = PathBuf::from(&rollback.original_inf_full_path);
        if rollback.original_inf_full_path.is_empty() || !is_regular_non_symlink(&oem_inf) {
            return None;
        }

        let mut candidates = Vec::with_capacity(3);
        for raw in [
            rollback.original_matching_device_id.as_str(),
            rollback.full_hardware_id.as_str(),
            rollback.matched_hardware_id.as_str(),
        ] {
            if let Ok(valid) = validate_pci_hardware_id(raw)
                && !candidates
                    .iter()
                    .any(|c: &String| c.eq_ignore_ascii_case(valid))
            {
                candidates.push(valid.to_string());
            }
        }
        if candidates.is_empty() {
            return None;
        }

        let mut reboot_required = false;
        let mut bound_oem = false;
        for hwid_arg in &candidates {
            match call_update_driver_for_pnp_devices(hwid_arg, &oem_inf) {
                Ok(reboot) => {
                    reboot_required = reboot;
                    bound_oem = true;
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        hwid = %hwid_arg,
                        oem_inf = %oem_inf.display(),
                        error = %err,
                        "native Win32 OEM restore attempt failed"
                    );
                }
            }
        }
        if !bound_oem {
            return None;
        }

        ensure_devnode_enabled_and_reenumerated(&rollback.instance_id);

        // Verify via native SetupAPI that regproxy is no longer bound (zero PowerShell).
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut verified_unbound = false;
        loop {
            if probe_windows_live_regproxy_bound(filter_base.as_deref()) == Some(false) {
                verified_unbound = true;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        if !verified_unbound {
            tracing::warn!(
                oem_inf = %oem_inf.display(),
                "native Win32 OEM restore could not confirm regproxy unbind within 3s; falling back to restore-oem-wifi.ps1"
            );
            return None;
        }

        rollback.currently_bound = false;
        if let Err(err) = save_regproxy_rollback_state(&rollback_path, &rollback) {
            tracing::warn!(error = %err, "failed to clear currentlyBound in regproxy-rollback.json after native OEM restore");
        }

        Some(OemDriverRestoreResult {
            attempted: true,
            restored: true,
            reboot_required,
            method: "native_win32_fast_restore".to_string(),
            detail: if reboot_required {
                format!(
                    "restored OEM INF {} via native UpdateDriverForPlugAndPlayDevicesW (reboot required; staged regproxy preserved)",
                    oem_inf.display()
                )
            } else {
                format!(
                    "restored OEM INF {} via native UpdateDriverForPlugAndPlayDevicesW (staged regproxy preserved)",
                    oem_inf.display()
                )
            },
        })
    }

    #[cfg(windows)]
    fn run_restore_script(
        &self,
        hardware_id: Option<&str>,
        full_cleanup: bool,
    ) -> Result<OemDriverRestoreResult> {
        use std::os::windows::process::CommandExt;
        use windows::Win32::System::Threading::CREATE_NO_WINDOW;

        let missing_msg = match &self.script_path {
            None => Some(
                "OEM Wi-Fi rollback script 'restore-oem-wifi.ps1' was not found; cannot unbind regproxy or confirm OEM Wi-Fi restoration"
                    .to_string(),
            ),
            Some(script) if !script.is_file() => Some(format!(
                "OEM Wi-Fi rollback script '{}' does not exist; cannot unbind regproxy or confirm OEM Wi-Fi restoration",
                script.display()
            )),
            Some(_) => None,
        };
        if let Some(err_detail) = missing_msg {
            let rollback_json_exists = default_regproxy_rollback_path().is_file();
            let live_regproxy_bound = probe_windows_live_regproxy_bound(None);
            return evaluate_missing_oem_script_policy(
                hardware_id,
                rollback_json_exists,
                live_regproxy_bound,
                &err_detail,
            );
        }
        let script = self.script_path.as_ref().expect("checked present above");

        let args = Self::build_powershell_args_with_options(script, hardware_id, full_cleanup);
        let output = Command::new("powershell.exe")
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW.0)
            .output()
            .map_err(|e| {
                ServiceError::io(
                    format!("execute OEM restore script {}", script.display()),
                    e,
                )
            })?;
        let ok = output.status.success();
        let stdout_raw = String::from_utf8_lossy(&output.stdout);
        let reboot_required = parse_reboot_required_marker(&stdout_raw);
        let stdout = stdout_raw.trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Ok(OemDriverRestoreResult {
            attempted: true,
            restored: ok,
            reboot_required,
            method: if full_cleanup {
                "restore-oem-wifi.ps1 (-FullCleanup)".to_string()
            } else {
                "restore-oem-wifi.ps1".to_string()
            },
            detail: if ok {
                if reboot_required {
                    format!("executed {} (reboot required)", script.display())
                } else {
                    format!("executed {}", script.display())
                }
            } else {
                format!(
                    "script exited with {}: {} {}",
                    output.status, stdout, stderr
                )
                .trim()
                .to_string()
            },
        })
    }
}

impl OemWifiDriverRestorer for OsOemWifiDriverRestorer {
    fn restore_oem_driver(&self, hardware_id: Option<&str>) -> Result<OemDriverRestoreResult> {
        self.restore_oem_driver_for_trigger(hardware_id, RestoreTrigger::ManualRequest)
    }

    fn restore_oem_driver_for_trigger(
        &self,
        hardware_id: Option<&str>,
        trigger: RestoreTrigger,
    ) -> Result<OemDriverRestoreResult> {
        #[cfg(windows)]
        {
            let full_cleanup = trigger == RestoreTrigger::ManualRequest;
            if !full_cleanup && let Some(res) = self.try_native_fast_restore(hardware_id) {
                return Ok(res);
            }
            self.run_restore_script(hardware_id, full_cleanup)
        }

        #[cfg(not(windows))]
        {
            let _ = (&self.script_path, hardware_id, trigger);
            Ok(OemDriverRestoreResult {
                attempted: false,
                restored: false,
                reboot_required: false,
                method: "non_windows_noop".to_string(),
                detail:
                    "OEM Wi-Fi PnP driver rollback is Windows-only; skipped on non-Windows host"
                        .to_string(),
            })
        }
    }
}

/// Evaluates whether missing `restore-oem-wifi.ps1` should fail closed (`Err`) or report
/// `not_needed_no_regproxy` (`Ok`, e.g. USB-only / Compact / portable installations with zero
/// PCIe `regproxy` involvement).
///
/// Fails closed if ANY of the following hold:
/// - `hardware_id.is_some()` (a PCIe crash marker recorded an active takeover),
/// - `rollback_json_exists` (`%ProgramData%\JustDrop\regproxy-rollback.json` is present), or
/// - `live_regproxy_bound` is `Some(true)` (a live PCIe adapter is currently bound to `regproxy`)
///   or `None` (live PnP check could not confirm absence — fail closed).
pub fn evaluate_missing_oem_script_policy(
    hardware_id: Option<&str>,
    rollback_json_exists: bool,
    live_regproxy_bound: Option<bool>,
    missing_script_reason: &str,
) -> Result<OemDriverRestoreResult> {
    let needs_rollback =
        hardware_id.is_some() || rollback_json_exists || live_regproxy_bound != Some(false);
    if needs_rollback {
        return Err(watchdog_err(missing_script_reason));
    }
    Ok(OemDriverRestoreResult {
        attempted: false,
        restored: true,
        reboot_required: false,
        method: "not_needed_no_regproxy".to_string(),
        detail: "restore-oem-wifi.ps1 is not installed and no PCIe regproxy takeover, rollback file, or bound regproxy device was detected"
            .to_string(),
    })
}

/// Queries Windows SetupAPI (strictly PCI enumerator, <1ms, zero PowerShell) for any currently
/// present PCI device bound to `JustDrop Project` / `JustDrop PCIe RegProxy`.
/// Returns `Some(true)` if bound, `Some(false)` if confirmed absent, or `None` if SetupAPI fails
/// (fail-closed).
#[cfg(windows)]
fn probe_windows_live_regproxy_bound(filter_base: Option<&str>) -> Option<bool> {
    use std::mem::size_of;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_ALLCLASSES, DIGCF_PRESENT, HDEVINFO, SP_DEVINFO_DATA, SetupDiEnumDeviceInfo,
        SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW, SetupDiGetDevicePropertyW,
    };
    use windows::Win32::Devices::Properties::{
        DEVPKEY_Device_DriverDesc, DEVPKEY_Device_DriverProvider, DEVPKEY_Device_FriendlyName,
        DEVPKEY_Device_HardwareIds, DEVPROPTYPE,
    };
    use windows::Win32::Foundation::{DEVPROPKEY, ERROR_NO_MORE_ITEMS};
    use windows::core::w;

    fn read_devprop_utf16(
        dev_info: HDEVINFO,
        dev_data: &SP_DEVINFO_DATA,
        key: &DEVPROPKEY,
    ) -> Option<Vec<u16>> {
        let mut stack_buf = [0u8; 512];
        let mut prop_type = DEVPROPTYPE::default();
        let mut required = 0u32;
        let ok = unsafe {
            SetupDiGetDevicePropertyW(
                dev_info,
                dev_data,
                key,
                &mut prop_type,
                Some(&mut stack_buf),
                Some(&mut required),
                0,
            )
        };
        let bytes: &[u8] = if ok.is_ok() && required > 0 {
            &stack_buf[..(required as usize).min(stack_buf.len())]
        } else if required as usize > stack_buf.len() && required <= 16 * 1024 {
            let mut heap_buf = vec![0u8; required as usize];
            unsafe {
                SetupDiGetDevicePropertyW(
                    dev_info,
                    dev_data,
                    key,
                    &mut prop_type,
                    Some(&mut heap_buf),
                    Some(&mut required),
                    0,
                )
            }
            .ok()?;
            let len = (required as usize).min(heap_buf.len());
            return Some(
                heap_buf[..len]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .collect(),
            );
        } else {
            return None;
        };
        Some(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect(),
        )
    }

    fn utf16_to_string(w: &[u16]) -> String {
        let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..end])
    }

    // Enumerate ONLY present PCI devices (`Enumerator = "PCI"`), typically ~20-50 devices (<1ms).
    let dev_info_raw =
        unsafe { SetupDiGetClassDevsW(None, w!("PCI"), None, DIGCF_ALLCLASSES | DIGCF_PRESENT) }
            .ok()?;
    let dev_info = SetupDiGuard(dev_info_raw);

    let filter_upper = filter_base.map(str::to_ascii_uppercase);
    let mut index = 0u32;
    loop {
        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        match unsafe { SetupDiEnumDeviceInfo(dev_info.0, index, &mut dev_data) } {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_NO_MORE_ITEMS.to_hresult() => break,
            Err(_) => return None,
        }
        index = index.saturating_add(1);

        let provider = read_devprop_utf16(dev_info.0, &dev_data, &DEVPKEY_Device_DriverProvider)
            .map(|w| utf16_to_string(&w))
            .unwrap_or_default();
        let friendly = read_devprop_utf16(dev_info.0, &dev_data, &DEVPKEY_Device_FriendlyName)
            .map(|w| utf16_to_string(&w))
            .unwrap_or_default();
        let desc = read_devprop_utf16(dev_info.0, &dev_data, &DEVPKEY_Device_DriverDesc)
            .map(|w| utf16_to_string(&w))
            .unwrap_or_default();

        let is_regproxy = provider.eq_ignore_ascii_case("JustDrop Project")
            || friendly.starts_with("JustDrop PCIe RegProxy")
            || desc.starts_with("JustDrop PCIe RegProxy");
        if !is_regproxy {
            continue;
        }

        let Some(ref target_prefix) = filter_upper else {
            return Some(true);
        };

        // Check instance ID first, then multi-SZ hardware IDs.
        let mut inst_buf = [0u16; 256];
        let mut req_chars = 0u32;
        if unsafe {
            SetupDiGetDeviceInstanceIdW(
                dev_info.0,
                &dev_data,
                Some(&mut inst_buf),
                Some(&mut req_chars),
            )
        }
        .is_ok()
        {
            let inst_id = utf16_to_string(&inst_buf).to_ascii_uppercase();
            if inst_id.starts_with(target_prefix) {
                return Some(true);
            }
        }
        if let Some(hwids_w) =
            read_devprop_utf16(dev_info.0, &dev_data, &DEVPKEY_Device_HardwareIds)
        {
            for segment in hwids_w.split(|&c| c == 0) {
                if !segment.is_empty()
                    && String::from_utf16_lossy(segment)
                        .to_ascii_uppercase()
                        .starts_with(target_prefix)
                {
                    return Some(true);
                }
            }
        }
    }

    Some(false)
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
    /// Optional OEM Wi-Fi PnP driver rollback outcome (when configured for PCIe recovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oem_driver_rollback: Option<OemDriverRestoreResult>,
    /// `true` only when recovery succeeded (OEM driver rollback succeeded or was not needed);
    /// `false` if OEM rollback failed or was missing after a PCIe takeover.
    #[serde(default = "default_true")]
    pub succeeded: bool,
    /// `true` when Windows indicated a system restart is required to complete OEM Wi-Fi restore.
    #[serde(default)]
    pub reboot_required: bool,
    /// English summary note for UI/CLI logs.
    pub summary_en: String,
    /// Simplified Chinese summary note for UI/CLI logs.
    pub summary_zh: String,
}

impl RestoreReport {
    /// Returns `true` when OEM Wi-Fi recovery was verified (or was not required, such as USB mode
    /// or a non-Windows no-op host). Returns `false` when PCIe or manual OEM rollback failed.
    pub fn is_oem_recovery_verified(&self) -> bool {
        oem_rollback_is_ok(self.previous_mode, self.oem_driver_rollback.as_ref())
    }
}

fn oem_rollback_is_ok(
    previous_mode: Option<RadioTakeoverKind>,
    oem_driver_rollback: Option<&OemDriverRestoreResult>,
) -> bool {
    match (previous_mode, oem_driver_rollback) {
        (Some(RadioTakeoverKind::Pcie), Some(r)) => r.restored || r.method == "non_windows_noop",
        (Some(RadioTakeoverKind::Pcie), None) => false,
        (_, Some(r)) => r.restored || r.method == "non_windows_noop",
        (_, None) => true,
    }
}

/// Coordinates deterministic cleanup of child radio processes, `awdl0` firewall rules,
/// virtual adapters, optional OEM PnP Wi-Fi driver rollback, and persistent crash markers.
pub struct WifiRestorer {
    marker_store: CrashMarkerStore,
    firewall: Arc<dyn FirewallManager>,
    process_controller: Arc<dyn RadioProcessController>,
    oem_restorer: Option<Arc<dyn OemWifiDriverRestorer>>,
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
            oem_restorer: None,
        }
    }

    /// Attaches an optional [`OemWifiDriverRestorer`] hook for built-in PCIe Wi-Fi PnP rollback.
    pub fn with_oem_restorer(mut self, oem_restorer: Arc<dyn OemWifiDriverRestorer>) -> Self {
        self.oem_restorer = Some(oem_restorer);
        self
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
    /// 2. Terminates and reaps any child radio process (triggering UMDF DMA kill-switch first)
    /// 3. Removes all JustDrop `awdl0` firewall rules
    /// 4. Tears down the `awdl0` virtual adapter handle if present
    /// 5. Optionally runs OEM Wi-Fi PnP driver rollback when configured for PCIe or manual restore
    /// 6. Clears the persistent [`CrashMarker`]
    pub fn restore_wifi(&self, trigger: RestoreTrigger) -> Result<RestoreReport> {
        let marker_exists = self.marker_store.exists();
        let (previous_mode, previous_hwid, previous_radio_pid) = match self.marker_store.read() {
            Ok(Some(m)) => (Some(m.mode), Some(m.hardware_id), m.radio_pid),
            Ok(None) => (None, None, None),
            Err(err) => {
                tracing::warn!("corrupt crash marker detected during restore_wifi: {err}");
                (None, None, None)
            }
        };

        let mut radio_process_terminated = self.process_controller.terminate_radio()?;
        if !radio_process_terminated
            && let Some(pid) = previous_radio_pid
            && self.process_controller.terminate_external_pid(pid)?
        {
            radio_process_terminated = true;
        }
        let removed_firewall_rules = self.firewall.remove_justdrop_rules()?;
        let virtual_adapter_torn_down = self
            .process_controller
            .teardown_virtual_adapter(REQUIRED_FIREWALL_INTERFACE)?;

        let should_run_oem = previous_mode == Some(RadioTakeoverKind::Pcie)
            || trigger == RestoreTrigger::ManualRequest;
        let oem_driver_rollback = if should_run_oem && let Some(oem) = &self.oem_restorer {
            Some(oem.restore_oem_driver_for_trigger(previous_hwid.as_deref(), trigger)?)
        } else {
            None
        };

        let oem_ok = oem_rollback_is_ok(previous_mode, oem_driver_rollback.as_ref());
        let reboot_required = oem_driver_rollback
            .as_ref()
            .is_some_and(|r| r.reboot_required);

        // Never delete the crash marker when OEM Wi-Fi driver rollback failed so subsequent
        // startups and recovery runs still know the host may be stuck on regproxy.
        let crash_marker_cleared = if oem_ok {
            self.marker_store.clear()?
        } else {
            tracing::warn!(
                "preserving crash marker because OEM Wi-Fi driver rollback did not complete"
            );
            false
        };

        let oem_note_en = oem_driver_rollback
            .as_ref()
            .map(|r| format!(", oem_driver_rollback={} ({})", r.restored, r.method))
            .unwrap_or_default();
        let oem_note_zh = oem_driver_rollback
            .as_ref()
            .map(|r| format!("，原厂驱动回滚={}（{}）", r.restored, r.method))
            .unwrap_or_default();

        let status_tail_en = if !oem_ok {
            "WARNING: OEM Wi-Fi driver rollback did NOT complete; run justdrop-restore-wifi.exe as Administrator."
        } else if reboot_required {
            "OEM Wi-Fi driver restored, but Windows requires a restart to finish activating the adapter."
        } else {
            "Built-in Windows Wi-Fi recovery verified."
        };
        let status_tail_zh = if !oem_ok {
            "警告：原厂 Wi-Fi 驱动回滚未完成，请以管理员身份运行 justdrop-restore-wifi.exe。"
        } else if reboot_required {
            "原厂 Wi-Fi 驱动已恢复，但 Windows 提示需要重启电脑以完成网卡激活。"
        } else {
            "系统原厂 Wi-Fi 恢复已确认。"
        };

        let summary_en = format!(
            "Wi-Fi recovery completed ({trigger:?}): radio_stopped={radio_process_terminated}, \
             firewall_rules_removed={}, awdl0_torn_down={virtual_adapter_torn_down}, \
             crash_marker_cleared={crash_marker_cleared}{oem_note_en}. {status_tail_en}",
            removed_firewall_rules.len()
        );
        let summary_zh = format!(
            "Wi-Fi 恢复已完成（触发原因：{trigger:?}）：停止无线电子进程={radio_process_terminated}，\
             清理 awdl0 防火墙规则={} 条，回收虚拟网卡={virtual_adapter_torn_down}，\
             清除异常退出标记={crash_marker_cleared}{oem_note_zh}。{status_tail_zh}",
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
            oem_driver_rollback,
            succeeded: oem_ok,
            reboot_required,
            summary_en,
            summary_zh,
        })
    }
}

/// Returns the default OS data directory shared by `justdrop-service` and recovery tools
/// (`%ProgramData%\JustDrop` on Windows, `$TMPDIR/justdrop-service` elsewhere).
pub fn default_service_data_dir() -> PathBuf {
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

/// Renders a bilingual human-readable summary of a [`RestoreReport`] for CLI and standalone
/// `justdrop-restore-wifi` output.
pub fn render_restore_report(
    report: &RestoreReport,
    locale: justdrop_diag::Locale,
    dry_run: bool,
    real_marker_present: bool,
) -> String {
    use std::fmt::Write as _;

    let zh = matches!(locale, justdrop_diag::Locale::ZhCn);
    let yn = |v: bool| match (v, zh) {
        (true, true) => "是",
        (false, true) => "否",
        (true, false) => "Yes",
        (false, false) => "No",
    };
    let (hdr, summary, mut body) = if zh {
        let mode = if dry_run {
            "预演模式 (--dry-run)"
        } else {
            "实机恢复"
        };
        (
            format!("=== JustDrop Wi-Fi 一键恢复 ({mode}) ==="),
            report.summary_zh.as_str(),
            format!(
                "  触发原因:           {:?}\n  检测到异常标记:     {} (宿主机磁盘标记={})\n  停止无线电子进程:   {}\n  清理 awdl0 防火墙:  {} 条\n  回收虚拟网卡 awdl0: {}\n  清除崩溃恢复标记:   {}\n",
                report.triggered_by,
                yn(report.stale_marker_found),
                yn(real_marker_present),
                yn(report.radio_process_terminated),
                report.removed_firewall_rules.len(),
                yn(report.virtual_adapter_torn_down),
                yn(report.crash_marker_cleared),
            ),
        )
    } else {
        let mode = if dry_run { "DRY-RUN" } else { "LIVE" };
        (
            format!("=== JustDrop Wi-Fi Recovery ({mode}) ==="),
            report.summary_en.as_str(),
            format!(
                "  Trigger:                {:?}\n  Stale Marker Found:     {} (host marker present={})\n  Radio Process Stopped:  {}\n  Firewall Rules Removed: {}\n  awdl0 Torn Down:        {}\n  Crash Marker Cleared:   {}\n",
                report.triggered_by,
                yn(report.stale_marker_found),
                yn(real_marker_present),
                yn(report.radio_process_terminated),
                report.removed_firewall_rules.len(),
                yn(report.virtual_adapter_torn_down),
                yn(report.crash_marker_cleared),
            ),
        )
    };
    if let Some(oem) = &report.oem_driver_rollback {
        let lbl = if zh {
            "原厂 Wi-Fi 驱动回滚"
        } else {
            "OEM Wi-Fi Driver Rollback"
        };
        let _ = writeln!(
            body,
            "  {lbl}: {} [{}] ({})",
            yn(oem.restored),
            oem.method,
            oem.detail
        );
    }
    let result_line = match (report.succeeded, zh) {
        (true, true) => "  恢复结果:           成功",
        (false, true) => "  恢复结果:           未完全成功（请以管理员身份重试或重启电脑）",
        (true, false) => "  Overall Result:         Succeeded",
        (false, false) => "  Overall Result:         Incomplete (retry as Administrator or reboot)",
    };
    let _ = writeln!(body, "{result_line}");
    if report.reboot_required {
        let reboot_note = if zh {
            "  需要重启系统:       是（请重启 Windows 以完成原厂 Wi-Fi 驱动生效）"
        } else {
            "  Reboot Required:        Yes (please restart Windows to finish activating OEM Wi-Fi)"
        };
        let _ = writeln!(body, "{reboot_note}");
    }
    if dry_run {
        let note = if zh {
            "提示：当前为 --dry-run 模式，未对系统防火墙或磁盘标记执行写入操作。"
        } else {
            "Note: --dry-run mode active; no OS firewall rules or host crash markers were modified."
        };
        let _ = writeln!(body, "\n{note}");
    }
    format!("{hdr}\n{summary}\n\n{body}")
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
        let handle = unsafe { CreateJobObjectW(None, None) }
            .map_err(|e| watchdog_err(format!("CreateJobObjectW failed: {e}")))?;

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
                watchdog_err(format!(
                    "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {e}"
                ))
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
            AssignProcessToJobObject(self.handle, HANDLE(raw_handle))
                .map_err(|e| watchdog_err(format!("AssignProcessToJobObject failed: {e}")))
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

#[cfg(test)]
mod missing_oem_script_tests {
    use super::*;

    #[test]
    fn missing_oem_script_succeeds_only_when_zero_regproxy_indicators_exist() {
        let ok = evaluate_missing_oem_script_policy(None, false, Some(false), "missing").unwrap();
        assert!(!ok.attempted);
        assert!(ok.restored);
        assert_eq!(ok.method, "not_needed_no_regproxy");

        // Any active PCIe hardware_id, rollback file, live bound device, or uncertain PnP probe fails closed.
        assert!(
            evaluate_missing_oem_script_policy(
                Some(r"PCI\VEN_10EC&DEV_C852"),
                false,
                Some(false),
                "missing"
            )
            .is_err()
        );
        assert!(evaluate_missing_oem_script_policy(None, true, Some(false), "missing").is_err());
        assert!(evaluate_missing_oem_script_policy(None, false, Some(true), "missing").is_err());
        assert!(evaluate_missing_oem_script_policy(None, false, None, "missing").is_err());
    }

    #[test]
    fn native_fast_bind_validates_digest_staged_files_and_full_cleanup_args() {
        let tmp = tempfile::TempDir::new().unwrap();
        let driver_dir = tmp.path().join("driver");
        let stage_dir = tmp.path().join("stage");
        let inf_dir = tmp.path().join("inf");
        fs::create_dir_all(&driver_dir).unwrap();
        fs::create_dir_all(&stage_dir).unwrap();
        fs::create_dir_all(&inf_dir).unwrap();

        fs::write(driver_dir.join("justdrop_regproxy.dll"), b"dll-v1").unwrap();
        fs::write(driver_dir.join("regproxy.inf"), b"inf-v1").unwrap();
        let stage_inf = stage_dir.join("regproxy.inf");
        fs::write(&stage_inf, b"inf-v1").unwrap();
        fs::write(stage_dir.join("justdrop_regproxy.dll"), b"dll-v1").unwrap();
        fs::write(stage_dir.join("regproxy.cat"), b"cat-v1").unwrap();
        let oem_inf = inf_dir.join("oem12.inf");
        fs::write(&oem_inf, b"oem-wifi").unwrap();
        fs::write(inf_dir.join("oem88.inf"), b"regproxy-published").unwrap();

        let digest = compute_regproxy_package_digest(&driver_dir).unwrap();
        assert_eq!(digest.len(), 64);

        let mut rollback = RegproxyRollbackState {
            schema_version: 1,
            matched_hardware_id: r"PCI\VEN_10EC&DEV_C852".into(),
            original_inf_full_path: oem_inf.to_string_lossy().into_owned(),
            regproxy_published_inf: "oem88.inf".into(),
            regproxy_stage_inf_path: stage_inf.to_string_lossy().into_owned(),
            regproxy_package_digest: digest,
            ..RegproxyRollbackState::default()
        };
        assert!(can_use_native_fast_bind(
            &rollback,
            &driver_dir,
            r"PCI\VEN_10EC&DEV_C852",
            &inf_dir
        ));

        // HWID mismatch, path-traversal INF name, or upgraded driver DLL invalidates fast-bind.
        assert!(!can_use_native_fast_bind(
            &rollback,
            &driver_dir,
            r"PCI\VEN_10EC&DEV_B852",
            &inf_dir
        ));
        rollback.regproxy_published_inf = "../oem88.inf".into();
        assert!(!can_use_native_fast_bind(
            &rollback,
            &driver_dir,
            r"PCI\VEN_10EC&DEV_C852",
            &inf_dir
        ));
        rollback.regproxy_published_inf = "oem88.inf".into();
        fs::write(driver_dir.join("justdrop_regproxy.dll"), b"dll-v2-upgraded").unwrap();
        assert!(!can_use_native_fast_bind(
            &rollback,
            &driver_dir,
            r"PCI\VEN_10EC&DEV_C852",
            &inf_dir
        ));

        // `-FullCleanup` flag is appended only when requested.
        let script = Path::new(r"C:\Program Files\JustDrop\restore-oem-wifi.ps1");
        let fast_args = OsOemWifiDriverRestorer::build_powershell_args_with_options(
            script,
            Some(r"PCI\VEN_10EC&DEV_C852&SUBSYS_0000"),
            false,
        );
        assert!(!fast_args.iter().any(|a| a == "-FullCleanup"));
        let purge_args = OsOemWifiDriverRestorer::build_powershell_args_with_options(
            script,
            Some(r"PCI\VEN_10EC&DEV_C852"),
            true,
        );
        assert!(purge_args.iter().any(|a| a == "-FullCleanup"));
    }
}

#[cfg(test)]
mod pcie_telemetry_stderr_bridge_tests {
    use super::*;
    use std::io::Write;

    /// Mock `Read` adapter yielding caller-specified slice lengths (including split 512-byte reads,
    /// single-byte ANSI / `\r\n` splits, and a transient `ErrorKind::Interrupted`) to exercise
    /// streaming reassembly across arbitrary OS pipe chunk boundaries.
    struct ScriptedChunkReader {
        data: Vec<u8>,
        offset: usize,
        plan: Vec<usize>,
        step: usize,
        inject_eintr_at_step: Option<usize>,
    }

    impl ScriptedChunkReader {
        fn new(data: Vec<u8>, plan: Vec<usize>, inject_eintr_at_step: Option<usize>) -> Self {
            Self {
                data,
                offset: 0,
                plan,
                step: 0,
                inject_eintr_at_step,
            }
        }
    }

    impl Read for ScriptedChunkReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.inject_eintr_at_step == Some(self.step) {
                self.inject_eintr_at_step = None;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            if self.offset >= self.data.len() {
                return Ok(0);
            }
            let planned = self.plan.get(self.step).copied().unwrap_or(512);
            self.step += 1;
            let n = planned.min(out.len()).min(self.data.len() - self.offset);
            out[..n].copy_from_slice(&self.data[self.offset..self.offset + n]);
            self.offset += n;
            Ok(n)
        }
    }

    #[derive(Clone, Default)]
    struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

    struct SharedLogGuard(Arc<Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
        type Writer = SharedLogGuard;

        fn make_writer(&'a self) -> Self::Writer {
            SharedLogGuard(Arc::clone(&self.0))
        }
    }

    impl Write for SharedLogGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Mirrors `justdrop-cli`'s `parse_telemetry_lines` counter & delta extraction rules so unit
    /// tests verify 100% end-to-end compatibility with `justdrop bench --log-path`.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CliCompatibleSummary {
        samples: usize,
        tx_be_ok: u64,
        delta_tx_be_ok: u64,
        tx_mgmt_ok: u64,
        delta_tx_mgmt_ok: u64,
        tx_ring_full: u64,
        delta_tx_ring_full: u64,
        tx_wp_stale_reclaimed: u64,
        delta_tx_wp_stale_reclaimed: u64,
        rpq_tx_done: u64,
        delta_rpq_tx_done: u64,
        rpq_tx_fail: u64,
        delta_rpq_tx_fail: u64,
        rx_ok: u64,
        delta_rx_ok: u64,
    }

    fn cli_find_kv_u64(line: &str, key: &str) -> Option<u64> {
        let bytes = line.as_bytes();
        let kbytes = key.as_bytes();
        let mut pos = 0usize;
        while pos + kbytes.len() < bytes.len() {
            let rel = line[pos..].find(key)?;
            let start = pos + rel;
            let boundary_ok = start == 0 || {
                let prev = bytes[start - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_')
            };
            let eq_pos = start + kbytes.len();
            if boundary_ok && eq_pos < bytes.len() && bytes[eq_pos] == b'=' {
                let rest = &line[eq_pos + 1..];
                let end = rest
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
                    .unwrap_or(rest.len());
                return rest[..end].parse::<u64>().ok();
            }
            pos = start + 1;
        }
        None
    }

    fn summarize_like_justdrop_cli(log_text: &str) -> CliCompatibleSummary {
        let mut first: Option<PcieTelemetrySample> = None;
        let mut last: Option<PcieTelemetrySample> = None;
        let mut samples = 0usize;

        for raw_line in log_text.lines() {
            let line = strip_ansi_csi(raw_line);
            if line.contains("rpq_tx_fail=")
                || line.contains("tx_wp_stale_reclaimed=")
                || line.contains("PCIe radio telemetry")
            {
                let sample = PcieTelemetrySample {
                    tx_be_ok: cli_find_kv_u64(&line, "tx_be_ok").unwrap_or(0),
                    tx_mgmt_ok: cli_find_kv_u64(&line, "tx_mgmt_ok").unwrap_or(0),
                    tx_ring_full: cli_find_kv_u64(&line, "tx_ring_full").unwrap_or(0),
                    tx_wp_stale_reclaimed: cli_find_kv_u64(&line, "tx_wp_stale_reclaimed")
                        .unwrap_or(0),
                    rpq_tx_done: cli_find_kv_u64(&line, "rpq_tx_done").unwrap_or(0),
                    rpq_tx_fail: cli_find_kv_u64(&line, "rpq_tx_fail").unwrap_or(0),
                    rx_ok: cli_find_kv_u64(&line, "rx_ok")
                        .or_else(|| cli_find_kv_u64(&line, "rx_packets"))
                        .unwrap_or(0),
                };
                if first.is_none() {
                    first = Some(sample);
                }
                last = Some(sample);
                samples += 1;
            }
        }

        let Some(last) = last else {
            return CliCompatibleSummary::default();
        };
        let base = if samples >= 2 {
            first.unwrap()
        } else {
            PcieTelemetrySample {
                tx_be_ok: 0,
                tx_mgmt_ok: 0,
                tx_ring_full: 0,
                tx_wp_stale_reclaimed: 0,
                rpq_tx_done: 0,
                rpq_tx_fail: 0,
                rx_ok: 0,
            }
        };

        CliCompatibleSummary {
            samples,
            tx_be_ok: last.tx_be_ok,
            delta_tx_be_ok: last.tx_be_ok.saturating_sub(base.tx_be_ok),
            tx_mgmt_ok: last.tx_mgmt_ok,
            delta_tx_mgmt_ok: last.tx_mgmt_ok.saturating_sub(base.tx_mgmt_ok),
            tx_ring_full: last.tx_ring_full,
            delta_tx_ring_full: last.tx_ring_full.saturating_sub(base.tx_ring_full),
            tx_wp_stale_reclaimed: last.tx_wp_stale_reclaimed,
            delta_tx_wp_stale_reclaimed: last
                .tx_wp_stale_reclaimed
                .saturating_sub(base.tx_wp_stale_reclaimed),
            rpq_tx_done: last.rpq_tx_done,
            delta_rpq_tx_done: last.rpq_tx_done.saturating_sub(base.rpq_tx_done),
            rpq_tx_fail: last.rpq_tx_fail,
            delta_rpq_tx_fail: last.rpq_tx_fail.saturating_sub(base.rpq_tx_fail),
            rx_ok: last.rx_ok,
            delta_rx_ok: last.rx_ok.saturating_sub(base.rx_ok),
        }
    }

    #[test]
    fn reassembles_split_512b_chunks_ansi_sequences_crlf_and_eof_tail() {
        // Pad a startup banner so the first ANSI-colored CRLF telemetry line straddles the exact
        // 512-byte `read()` boundary right in the middle of an ANSI CSI escape sequence, and a
        // second telemetry line is split right between `\r` and `\n`, followed by an EOF tail line
        // with `rx_packets` fallback and no trailing newline.
        let banner_pad = "x".repeat(430);
        let startup = format!("2026-12-13T11:00:00Z INFO startup_banner={banner_pad}\r\n");
        let line1 = concat!(
            "\x1b[2m2026-12-13T11:00:10.123456Z\x1b[0m \x1b[32m INFO\x1b[0m ",
            "PCIe radio telemetry ",
            "\x1b[3mtx_be_ok\x1b[0m\x1b[2m=\x1b[0m120 ",
            "\x1b[3mtx_mgmt_ok\x1b[0m\x1b[2m=\x1b[0m15 ",
            "\x1b[3mtx_ring_full\x1b[0m\x1b[2m=\x1b[0m1 ",
            "\x1b[3mtx_wp_stale_reclaimed\x1b[0m\x1b[2m=\x1b[0m0 ",
            "\x1b[3mrpq_tx_done\x1b[0m\x1b[2m=\x1b[0m134 ",
            "\x1b[3mrpq_tx_fail\x1b[0m\x1b[2m=\x1b[0m1 ",
            "\x1b[3mrx_ok\x1b[0m\x1b[2m=\x1b[0m88\r\n",
        );
        let line2_body = concat!(
            "2026-12-13T11:00:20.123456Z INFO justdrop_radio_pcie::daemon: ",
            "PCIe radio telemetry ",
            "tx_be_ok=420 tx_mgmt_ok=25 tx_ring_full=2 tx_wp_stale_reclaimed=1 ",
            "rpq_tx_done=442 rpq_tx_fail=3 rx_ok=310\r",
        );
        let line2_lf = "\n";
        let line3_eof_no_nl = concat!(
            "\x1b[32mINFO\x1b[0m PCIe radio telemetry ",
            "tx_be_ok=900 tx_mgmt_ok=40 tx_ring_full=2 tx_wp_stale_reclaimed=1 ",
            "rpq_tx_done=935 rpq_tx_fail=5 rx_packets=640",
        );

        let mut payload = Vec::new();
        payload.extend_from_slice(startup.as_bytes());
        let split_inside_line1_ansi = startup.len() + 7; // Lands mid-`\x1b[2m2026...` and also < 512
        payload.extend_from_slice(line1.as_bytes());
        let cr_boundary = payload.len() + line2_body.len(); // Exact index right after `\r` before `\n`
        payload.extend_from_slice(line2_body.as_bytes());
        payload.extend_from_slice(line2_lf.as_bytes());
        payload.extend_from_slice(line3_eof_no_nl.as_bytes());

        // Plan forces: (1) exact 512-byte read cutting mid-line1, (2) tiny read cutting mid-ANSI,
        // (3) read ending exactly on `\r` with `\n` in the next read, plus a transient EINTR.
        assert!(startup.len() < 512 && startup.len() + line1.len() > 512);
        let plan = vec![
            split_inside_line1_ansi,
            512 - split_inside_line1_ansi,
            cr_boundary - 512,
            1, // Reads the `\n` of CRLF separately
            512,
            512,
        ];
        let mut reader = ScriptedChunkReader::new(payload.clone(), plan, Some(2));
        let last_stderr = Mutex::new(String::new());
        let mut samples = Vec::new();

        drain_radio_stderr(&mut reader, RadioTakeoverKind::Pcie, &last_stderr, |s| {
            samples.push(s);
        });

        assert_eq!(
            samples,
            vec![
                PcieTelemetrySample {
                    tx_be_ok: 120,
                    tx_mgmt_ok: 15,
                    tx_ring_full: 1,
                    tx_wp_stale_reclaimed: 0,
                    rpq_tx_done: 134,
                    rpq_tx_fail: 1,
                    rx_ok: 88,
                },
                PcieTelemetrySample {
                    tx_be_ok: 420,
                    tx_mgmt_ok: 25,
                    tx_ring_full: 2,
                    tx_wp_stale_reclaimed: 1,
                    rpq_tx_done: 442,
                    rpq_tx_fail: 3,
                    rx_ok: 310,
                },
                PcieTelemetrySample {
                    tx_be_ok: 900,
                    tx_mgmt_ok: 40,
                    tx_ring_full: 2,
                    tx_wp_stale_reclaimed: 1,
                    rpq_tx_done: 935,
                    rpq_tx_fail: 5,
                    rx_ok: 640,
                },
            ]
        );
        assert_eq!(
            last_stderr.lock().unwrap().as_bytes(),
            &payload[..payload.len().min(MAX_STDERR_BYTES)]
        );
    }

    #[test]
    fn rejects_noise_injection_overlong_garbage_missing_or_non_numeric_and_preserves_4096_stderr() {
        let fatal_head = "ERROR firmware upload failed at C:\\Users\\Alice\\secret\\fw.bin mac=AA:BB:CC:DD:EE:FF\n";
        let rejected_lines = [
            // Normal non-telemetry driver / reclaim log lines (even if mentioning counter names).
            "2026-12-13T11:00:01Z INFO opened Rtw89PcieDriver chip=RTL8852CE batch_ioctl=true\n",
            "2026-12-13T11:00:02Z WARN force-reclaimed stale unreleased PCIe TX WP slot tx_wp_stale_reclaimed=1 rpq_tx_fail=0\n",
            // Forged / PII / path / MAC / unknown-key / quoted / semicolon injection attempts.
            "2026-12-13T11:00:03Z INFO PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9 path=C:\\Users\\Alice\n",
            "2026-12-13T11:00:04Z INFO PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9 mac=aa:bb:cc:dd:ee:ff\n",
            "2026-12-13T11:00:05Z INFO PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9;evil=1\n",
            "2026-12-13T11:00:06Z INFO msg=\"PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\"\n",
            "2026-12-13T11:00:07Z ERROR PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "2026-12-13T11:00:08Z WARN PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "forged prefix text PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "aa:bb:cc:dd:ee:ff PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "192.168.1.20 PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            // OSC / malformed escape injection.
            "\x1b]0;pwned\x07INFO PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            // Missing required core fields (`rx_ok` missing, `tx_wp_stale_reclaimed` missing).
            "2026-12-13T11:00:09Z INFO PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0\n",
            "2026-12-13T11:00:10Z INFO PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=1 tx_ring_full=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            // Non-pure-digit values (hex, `+`, `-`, float, unit suffix, u64 overflow, duplicate key).
            "2026-12-13T11:00:11Z INFO PCIe radio telemetry tx_be_ok=0x10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "2026-12-13T11:00:12Z INFO PCIe radio telemetry tx_be_ok=+10 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "2026-12-13T11:00:13Z INFO PCIe radio telemetry tx_be_ok=-1 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "2026-12-13T11:00:14Z INFO PCIe radio telemetry tx_be_ok=10.5 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "2026-12-13T11:00:15Z INFO PCIe radio telemetry tx_be_ok=10pkts tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "2026-12-13T11:00:16Z INFO PCIe radio telemetry tx_be_ok=99999999999999999999999999 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
            "2026-12-13T11:00:17Z INFO PCIe radio telemetry tx_be_ok=10 tx_be_ok=20 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=11 rpq_tx_fail=0 rx_ok=9\n",
        ];

        let mut stream = Vec::new();
        stream.extend_from_slice(fatal_head.as_bytes());
        for line in rejected_lines {
            assert!(
                parse_pcie_telemetry_line(line).is_none(),
                "line should have been rejected: {line:?}"
            );
            stream.extend_from_slice(line.as_bytes());
        }

        // Append a 16 KiB newline-free garbage flood (even starting with a valid telemetry prefix!)
        // to prove overlong lines never allocate unboundedly and never emit truncated counters.
        stream.extend_from_slice(
            b"2026-12-13T11:00:18Z INFO PCIe radio telemetry tx_be_ok=1 tx_mgmt_ok=1 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=2 rpq_tx_fail=0 rx_ok=1 ",
        );
        stream.extend(std::iter::repeat_n(b'G', 16 * 1024));
        stream.push(b'\n');

        // One legitimate telemetry line arriving WELL past the 4096-byte `last_stderr` cap and
        // immediately after the 16 KiB overlong line must still be recovered and forwarded.
        let valid_after_flood = "2026-12-13T11:00:30Z INFO PCIe radio telemetry tx_be_ok=77 tx_mgmt_ok=8 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=85 rpq_tx_fail=0 rx_ok=64\n";
        stream.extend_from_slice(valid_after_flood.as_bytes());

        // Trailing overlong newline-free garbage at EOF must also be discarded cleanly.
        stream.extend(std::iter::repeat_n(b'Z', 8 * 1024));

        let last_stderr = Mutex::new(String::new());
        let mut pcie_samples = Vec::new();
        let mut cursor = io::Cursor::new(&stream);
        drain_radio_stderr(
            &mut cursor,
            RadioTakeoverKind::Pcie,
            &last_stderr,
            |sample| pcie_samples.push(sample),
        );

        assert_eq!(
            pcie_samples,
            vec![PcieTelemetrySample {
                tx_be_ok: 77,
                tx_mgmt_ok: 8,
                tx_ring_full: 0,
                tx_wp_stale_reclaimed: 0,
                rpq_tx_done: 85,
                rpq_tx_fail: 0,
                rx_ok: 64,
            }]
        );

        let captured_stderr = last_stderr.lock().unwrap().clone();
        assert_eq!(captured_stderr.len(), MAX_STDERR_BYTES);
        assert!(captured_stderr.starts_with(fatal_head));

        // Verify USB mode never parses or forwards PCIe telemetry lines while preserving `last_stderr`.
        let usb_stderr = Mutex::new(String::new());
        let mut usb_samples = Vec::new();
        let mut usb_cursor = io::Cursor::new(valid_after_flood.as_bytes());
        drain_radio_stderr(
            &mut usb_cursor,
            RadioTakeoverKind::Usb,
            &usb_stderr,
            |sample| usb_samples.push(sample),
        );
        assert!(usb_samples.is_empty());
        assert_eq!(usb_stderr.lock().unwrap().as_str(), valid_after_flood);
    }

    #[test]
    fn bridged_tracing_events_match_justdrop_cli_telemetry_parser_and_deltas() {
        // Simulate > 4 KiB of mixed radio stderr containing startup noise, PII/MAC strings, and
        // 3 periodic ANSI-colored `"PCIe radio telemetry"` lines spanning a benchmark window.
        let mut child_stderr = String::new();
        child_stderr.push_str(
            "2026-12-13T12:00:00Z INFO adapter opened path=C:\\Users\\SecretUser\\dev mac=12:34:56:78:9a:bc\n",
        );
        for i in 0..80 {
            child_stderr.push_str(&format!(
                "2026-12-13T12:00:01Z DEBUG startup_step={i} detail=padding_beyond_4096_bytes_cap\n"
            ));
        }
        assert!(child_stderr.len() > MAX_STDERR_BYTES);

        child_stderr.push_str(
            "\x1b[2m2026-12-13T12:00:10Z\x1b[0m \x1b[32m INFO\x1b[0m PCIe radio telemetry \x1b[3mtx_be_ok\x1b[0m\x1b[2m=\x1b[0m100 \x1b[3mtx_mgmt_ok\x1b[0m\x1b[2m=\x1b[0m10 \x1b[3mtx_ring_full\x1b[0m\x1b[2m=\x1b[0m1 \x1b[3mtx_wp_stale_reclaimed\x1b[0m\x1b[2m=\x1b[0m0 \x1b[3mrpq_tx_done\x1b[0m\x1b[2m=\x1b[0m108 \x1b[3mrpq_tx_fail\x1b[0m\x1b[2m=\x1b[0m2 \x1b[3mrx_ok\x1b[0m\x1b[2m=\x1b[0m90\r\n",
        );
        child_stderr.push_str(
            "\x1b[2m2026-12-13T12:00:20Z\x1b[0m \x1b[32m INFO\x1b[0m PCIe radio telemetry \x1b[3mtx_be_ok\x1b[0m\x1b[2m=\x1b[0m1350 \x1b[3mtx_mgmt_ok\x1b[0m\x1b[2m=\x1b[0m24 \x1b[3mtx_ring_full\x1b[0m\x1b[2m=\x1b[0m3 \x1b[3mtx_wp_stale_reclaimed\x1b[0m\x1b[2m=\x1b[0m1 \x1b[3mrpq_tx_done\x1b[0m\x1b[2m=\x1b[0m1370 \x1b[3mrpq_tx_fail\x1b[0m\x1b[2m=\x1b[0m4 \x1b[3mrx_ok\x1b[0m\x1b[2m=\x1b[0m1120\r\n",
        );
        child_stderr.push_str(
            "\x1b[2m2026-12-13T12:00:30Z\x1b[0m \x1b[32m INFO\x1b[0m PCIe radio telemetry \x1b[3mtx_be_ok\x1b[0m\x1b[2m=\x1b[0m2600 \x1b[3mtx_mgmt_ok\x1b[0m\x1b[2m=\x1b[0m40 \x1b[3mtx_ring_full\x1b[0m\x1b[2m=\x1b[0m5 \x1b[3mtx_wp_stale_reclaimed\x1b[0m\x1b[2m=\x1b[0m2 \x1b[3mrpq_tx_done\x1b[0m\x1b[2m=\x1b[0m2633 \x1b[3mrpq_tx_fail\x1b[0m\x1b[2m=\x1b[0m7 \x1b[3mrx_ok\x1b[0m\x1b[2m=\x1b[0m2190\r\n",
        );

        let service_log_sink = SharedLogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(service_log_sink.clone())
            .finish();

        let last_stderr = Mutex::new(String::new());
        tracing::subscriber::with_default(subscriber, || {
            let mut reader = io::Cursor::new(child_stderr.as_bytes());
            drain_radio_stderr(
                &mut reader,
                RadioTakeoverKind::Pcie,
                &last_stderr,
                emit_pcie_telemetry_sample,
            );
        });

        let service_log =
            String::from_utf8(service_log_sink.0.lock().unwrap().clone()).expect("utf8 log");
        assert_eq!(service_log.lines().count(), 3);
        assert!(!service_log.contains("SecretUser"));
        assert!(!service_log.contains("12:34:56:78:9a:bc"));
        assert!(!service_log.contains("startup_step"));

        let summary = summarize_like_justdrop_cli(&service_log);
        assert_eq!(
            summary,
            CliCompatibleSummary {
                samples: 3,
                tx_be_ok: 2600,
                delta_tx_be_ok: 2500,
                tx_mgmt_ok: 40,
                delta_tx_mgmt_ok: 30,
                tx_ring_full: 5,
                delta_tx_ring_full: 4,
                tx_wp_stale_reclaimed: 2,
                delta_tx_wp_stale_reclaimed: 2,
                rpq_tx_done: 2633,
                delta_rpq_tx_done: 2525,
                rpq_tx_fail: 7,
                delta_rpq_tx_fail: 5,
                rx_ok: 2190,
                delta_rx_ok: 2100,
            }
        );
    }

    #[test]
    fn real_radio_pcie_tracing_formatter_roundtrips_through_watchdog_bridge() {
        // Use the exact `tracing_subscriber::fmt().with_target(false)` configuration from
        // `crates/justdrop-radio-pcie/src/main.rs` (with ANSI enabled) and the exact event fields
        // from `crates/justdrop-radio-pcie/src/daemon.rs` to verify real formatter compatibility.
        let radio_stderr_sink = SharedLogBuffer::default();
        let radio_subscriber = tracing_subscriber::fmt()
            .with_ansi(true)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(radio_stderr_sink.clone())
            .finish();

        tracing::subscriber::with_default(radio_subscriber, || {
            tracing::info!(
                chip = "RTL8852CE",
                rate_mode = "Auto",
                ampdu_enabled = true,
                "opened Rtw89PcieDriver"
            );
            tracing::info!(
                tx_be_ok = 500_u64,
                tx_mgmt_ok = 12_u64,
                tx_ring_full = 0_u64,
                tx_wp_stale_reclaimed = 0_u64,
                rpq_tx_done = 511_u64,
                rpq_tx_fail = 1_u64,
                rx_ok = 410_u64,
                "PCIe radio telemetry"
            );
            tracing::info!(
                tx_be_ok = 1500_u64,
                tx_mgmt_ok = 30_u64,
                tx_ring_full = 2_u64,
                tx_wp_stale_reclaimed = 1_u64,
                rpq_tx_done = 1526_u64,
                rpq_tx_fail = 4_u64,
                rx_ok = 1290_u64,
                "PCIe radio telemetry"
            );
        });

        let raw_radio_stderr = radio_stderr_sink.0.lock().unwrap().clone();
        let service_log_sink = SharedLogBuffer::default();
        let service_subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(service_log_sink.clone())
            .finish();

        let last_stderr = Mutex::new(String::new());
        tracing::subscriber::with_default(service_subscriber, || {
            // Slice in awkward 37-byte reads to exercise chunk boundaries on real tracing output.
            let plan = vec![37; 64];
            let mut reader = ScriptedChunkReader::new(raw_radio_stderr, plan, None);
            drain_radio_stderr(
                &mut reader,
                RadioTakeoverKind::Pcie,
                &last_stderr,
                emit_pcie_telemetry_sample,
            );
        });

        let service_log =
            String::from_utf8(service_log_sink.0.lock().unwrap().clone()).expect("utf8 log");
        assert_eq!(service_log.lines().count(), 2);
        assert!(!service_log.contains("opened Rtw89PcieDriver"));

        let summary = summarize_like_justdrop_cli(&service_log);
        assert_eq!(summary.samples, 2);
        assert_eq!(summary.delta_tx_be_ok, 1000);
        assert_eq!(summary.delta_tx_mgmt_ok, 18);
        assert_eq!(summary.delta_tx_ring_full, 2);
        assert_eq!(summary.delta_tx_wp_stale_reclaimed, 1);
        assert_eq!(summary.delta_rpq_tx_done, 1015);
        assert_eq!(summary.delta_rpq_tx_fail, 3);
        assert_eq!(summary.delta_rx_ok, 880);
    }
}
