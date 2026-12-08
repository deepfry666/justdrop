//! Mark-of-the-Web (`Zone.Identifier`) Alternate Data Stream stamping for received files.
//!
//! Every file received via AirDrop MUST be stamped with `[ZoneTransfer]\r\nZoneId=3\r\n`
//! (Internet zone) so Windows SmartScreen and Defender evaluate untrusted downloads
//! normally. JustDrop never auto-executes received files.

use crate::error::{CoreError, Result};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Canonical Mark-of-the-Web `Zone.Identifier` payload (ZoneId=3 = Internet zone).
pub const MOTW_ZONE_CONTENT: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

/// Win32 error codes returned when the target volume does not support NTFS Alternate
/// Data Streams (e.g., exFAT, FAT32, or certain network shares):
/// - `1` (`ERROR_INVALID_FUNCTION`)
/// - `50` (`ERROR_NOT_SUPPORTED`)
/// - `123` (`ERROR_INVALID_NAME`)
/// - `282` (`ERROR_EAS_NOT_SUPPORTED`)
pub const fn is_ads_unsupported_win32_error(raw_os_error: i32) -> bool {
    matches!(raw_os_error, 1 | 50 | 123 | 282)
}

/// Win32 `GetVolumeInformationW` filesystem flag indicating Alternate Data Stream support
/// (`FILE_NAMED_STREAMS`, `0x00040000`).
pub const FILE_NAMED_STREAMS_FLAG: u32 = 0x0004_0000;

/// Pure helper checking whether a Win32 `GetVolumeInformationW` filesystem flags bitmask
/// reports NTFS Alternate Data Stream support (`FILE_NAMED_STREAMS`).
pub const fn fs_flags_support_named_streams(fs_flags: u32) -> bool {
    (fs_flags & FILE_NAMED_STREAMS_FLAG) != 0
}

/// Formats a Windows path string with the `\\?\` (or `\\?\UNC\`) extended-length prefix so
/// Win32 APIs (`MoveFileExW`, `CreateFileW` for `:Zone.Identifier`, `FindFirstFileW`) succeed
/// beyond the legacy 260-character `MAX_PATH` ceiling.
///
/// Cross-platform pure formatter so unit tests on macOS/Linux verify exact Windows path rules.
pub fn format_windows_extended_path(raw: &str) -> String {
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return raw.to_string();
    }
    let normalized = raw.replace('/', "\\");
    if let Some(unc_rest) = normalized.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc_rest}")
    } else {
        let bytes = normalized.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            format!(r"\\?\{normalized}")
        } else {
            normalized
        }
    }
}

/// Converts a filesystem `Path` on Windows into an extended-length (`\\?\...`) `OsString`,
/// resolving relative paths against the current working directory first.
#[cfg(windows)]
pub fn to_windows_extended_path(path: &Path) -> OsString {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };

    // Lexically collapse `.` and `..` without touching the filesystem (works for non-existent
    // move targets as well as existing files).
    let mut clean = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other.as_os_str()),
        }
    }

    if let Some(s) = clean.to_str() {
        OsString::from(format_windows_extended_path(s))
    } else {
        clean.into_os_string()
    }
}

/// Probes whether the volume hosting `path` supports NTFS Alternate Data Streams
/// (`FILE_NAMED_STREAMS` via `GetVolumeInformationW` on Windows).
///
/// Returns `Ok(false)` on exFAT, FAT32, and other filesystems that do not support named
/// streams so callers can warn cleanly instead of failing every transfer after acceptance.
/// On non-Windows targets, returns `Ok(true)`.
pub fn volume_supports_ads(path: &Path) -> std::io::Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
        use windows::core::PCWSTR;

        let probe_path = if Path::new(&to_windows_extended_path(path)).exists() {
            path.to_path_buf()
        } else {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| path.to_path_buf())
        };
        let extended = to_windows_extended_path(&probe_path);
        let wide: Vec<u16> = extended.encode_wide().chain(std::iter::once(0)).collect();

        // Determine volume mount root (handles drive roots, NTFS junctions, volume mounts).
        let mut vol_buf = vec![0u16; wide.len().max(260) + 64];
        // SAFETY: `wide` is NUL-terminated UTF-16 and `vol_buf` is a valid mutable output slice.
        let got_vol = unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut vol_buf) };
        let vol_root_ptr = if got_vol.is_ok() {
            PCWSTR(vol_buf.as_ptr())
        } else {
            PCWSTR(wide.as_ptr())
        };

        let mut fs_flags: u32 = 0;
        // SAFETY: `vol_root_ptr` is NUL-terminated UTF-16; optional buffers are `None`.
        unsafe { GetVolumeInformationW(vol_root_ptr, None, None, None, Some(&mut fs_flags), None) }
            .map_err(|e| {
                std::io::Error::other(format!(
                    "GetVolumeInformationW failed (0x{:08x}): {e}",
                    e.code().0 as u32
                ))
            })?;
        Ok(fs_flags_support_named_streams(fs_flags))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(true)
    }
}

/// Constructs the NTFS Alternate Data Stream path `<path>:Zone.Identifier`.
pub fn zone_identifier_path(path: &Path) -> OsString {
    let mut ads = OsString::from(path.as_os_str());
    ads.push(":Zone.Identifier");
    ads
}

/// Platform-abstracted Mark-of-the-Web writer applied to every committed file.
pub trait MotwWriter: Send + Sync {
    /// Optional pre-commit stamp invoked on the staged file immediately before
    /// atomic move into the destination directory (eliminates any NTFS TOCTOU
    /// window where a file in Downloads could briefly lack `:Zone.Identifier`).
    fn pre_commit_stamp(&self, _staged_path: &Path) -> Result<()> {
        Ok(())
    }

    /// Returns `true` when [`Self::pre_commit_stamp`] already durably stamps the file
    /// across a same-volume atomic move (such as NTFS `:Zone.Identifier` on Windows),
    /// allowing [`crate::staging::IsolatedStaging::commit`] to avoid redundant
    /// post-move ADS writes.
    fn pre_commit_is_sufficient(&self) -> bool {
        false
    }

    /// Stamps `path` with Mark-of-the-Web (`ZoneId=3`). Must fail closed on error
    /// on NTFS volumes.
    fn stamp_file(&self, path: &Path) -> Result<()>;
}

/// Real Windows Mark-of-the-Web writer targeting `<path>:Zone.Identifier` NTFS ADS.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsMotwWriter;

#[cfg(windows)]
impl WindowsMotwWriter {
    fn write_ads(path: &Path, skip_if_already_stamped: bool) -> Result<()> {
        use std::io::Write;

        let extended = to_windows_extended_path(path);
        let ext_path = Path::new(&extended);

        let meta = std::fs::symlink_metadata(ext_path).map_err(|e| CoreError::MotwFailed {
            reason: format!("unable to inspect target file before MotW stamp: {e}"),
        })?;
        if crate::staging::is_disallowed_reparse_or_symlink(path, &meta, false)? {
            return Err(CoreError::SymlinkEscape);
        }
        if !meta.is_file() {
            return Err(CoreError::MotwFailed {
                reason: "MotW target is not a regular file".to_string(),
            });
        }

        // Detect non-ADS volumes (e.g. exFAT / FAT32 USB drives) cleanly instead of failing
        // closed and destroying every received file after transfer completion.
        match volume_supports_ads(path) {
            Ok(false) => {
                tracing::warn!(
                    path = %path.display(),
                    "target volume does not support NTFS Alternate Data Streams (e.g. exFAT/FAT32); skipping Mark-of-the-Web Zone.Identifier stamp"
                );
                return Ok(());
            }
            Ok(true) => {}
            Err(err) => {
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "volume ADS capability probe inconclusive; proceeding with fail-closed MotW stamp"
                );
            }
        }

        let ads_path = zone_identifier_path(ext_path);
        if skip_if_already_stamped
            && let Ok(existing) = std::fs::read(&ads_path)
            && existing == MOTW_ZONE_CONTENT.as_bytes()
        {
            // Same-volume NTFS `MoveFileExW` preserves the `:Zone.Identifier` ADS written during
            // `pre_commit_stamp`; skip redundant re-open + flush.
            return Ok(());
        }

        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&ads_path)
        {
            Ok(f) => f,
            Err(e) if e.raw_os_error().is_some_and(is_ads_unsupported_win32_error) => {
                tracing::warn!(
                    path = %path.display(),
                    win32_error = ?e.raw_os_error(),
                    "target volume does not support NTFS Alternate Data Streams (e.g. exFAT/FAT32); skipping Zone.Identifier Mark-of-the-Web stamp"
                );
                return Ok(());
            }
            Err(e) => {
                return Err(CoreError::MotwFailed {
                    reason: format!("unable to open Zone.Identifier stream: {e}"),
                });
            }
        };
        if let Err(e) = file.write_all(MOTW_ZONE_CONTENT.as_bytes()) {
            if e.raw_os_error().is_some_and(is_ads_unsupported_win32_error) {
                tracing::warn!(
                    path = %path.display(),
                    win32_error = ?e.raw_os_error(),
                    "target volume rejected NTFS Alternate Data Stream write; skipping Zone.Identifier Mark-of-the-Web stamp"
                );
                return Ok(());
            }
            return Err(CoreError::MotwFailed {
                reason: format!("unable to write Zone.Identifier payload: {e}"),
            });
        }
        file.flush().map_err(|e| CoreError::MotwFailed {
            reason: format!("unable to flush Zone.Identifier stream: {e}"),
        })?;
        Ok(())
    }
}

#[cfg(windows)]
impl MotwWriter for WindowsMotwWriter {
    fn pre_commit_stamp(&self, staged_path: &Path) -> Result<()> {
        Self::write_ads(staged_path, false)
    }

    fn pre_commit_is_sufficient(&self) -> bool {
        true
    }

    fn stamp_file(&self, path: &Path) -> Result<()> {
        Self::write_ads(path, true)
    }
}

/// Non-Windows no-op writer used only as a fallback when no recording/custom writer is supplied.
#[cfg(not(windows))]
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformMotwWriter;

#[cfg(not(windows))]
impl MotwWriter for PlatformMotwWriter {
    fn stamp_file(&self, path: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| CoreError::MotwFailed {
            reason: format!("unable to inspect target file before MotW stamp: {e}"),
        })?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::SymlinkEscape);
        }
        if !meta.is_file() {
            return Err(CoreError::MotwFailed {
                reason: "MotW target is not a regular file".to_string(),
            });
        }
        Ok(())
    }
}

/// Returns the default platform [`MotwWriter`].
pub fn default_motw_writer() -> Arc<dyn MotwWriter> {
    #[cfg(windows)]
    {
        Arc::new(WindowsMotwWriter)
    }
    #[cfg(not(windows))]
    {
        Arc::new(PlatformMotwWriter)
    }
}

/// One recorded Mark-of-the-Web stamp event captured by [`RecordingMotwWriter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotwStampRecord {
    /// Final committed file path that was stamped.
    pub path: PathBuf,
    /// Corresponding NTFS ADS stream path (`<path>:Zone.Identifier`).
    pub ads_path: OsString,
    /// Exact payload written (`[ZoneTransfer]\r\nZoneId=3\r\n`).
    pub content: String,
}

/// Portable in-memory [`MotwWriter`] for cross-platform unit and E2E tests.
///
/// Records every stamped file along with its computed `:Zone.Identifier` ADS path
/// and exact `[ZoneTransfer]\r\nZoneId=3\r\n` payload. Supports fault injection to
/// verify fail-closed staging behavior.
#[derive(Debug, Default)]
pub struct RecordingMotwWriter {
    records: Mutex<Vec<MotwStampRecord>>,
    fail_all: Mutex<bool>,
    fail_after: Mutex<Option<usize>>,
}

impl RecordingMotwWriter {
    /// Creates a new empty recording writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures whether subsequent `stamp_file` calls fail (for fail-closed testing).
    pub fn set_fail_all(&self, fail: bool) {
        if let Ok(mut guard) = self.fail_all.lock() {
            *guard = fail;
        }
    }

    /// Configures `stamp_file` to fail once `successes_before_fail` files have been recorded
    /// (for testing mid-commit multi-file rollback).
    pub fn set_fail_after(&self, successes_before_fail: Option<usize>) {
        if let Ok(mut guard) = self.fail_after.lock() {
            *guard = successes_before_fail;
        }
    }

    /// Returns a snapshot of all recorded stamp operations.
    pub fn records(&self) -> Vec<MotwStampRecord> {
        self.records.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns all committed paths that have been stamped.
    pub fn stamped_paths(&self) -> Vec<PathBuf> {
        self.records().into_iter().map(|r| r.path).collect()
    }

    /// Returns `true` if `path` was stamped with `ZoneId=3`.
    pub fn was_stamped_zone3(&self, path: &Path) -> bool {
        self.records()
            .iter()
            .any(|r| r.path == path && r.content == MOTW_ZONE_CONTENT)
    }
}

impl MotwWriter for RecordingMotwWriter {
    fn stamp_file(&self, path: &Path) -> Result<()> {
        if self.fail_all.lock().map(|g| *g).unwrap_or(false) {
            return Err(CoreError::MotwFailed {
                reason: "injected MotW write failure".to_string(),
            });
        }
        if let Ok(Some(limit)) = self.fail_after.lock().map(|g| *g) {
            let current = self.records.lock().map(|g| g.len()).unwrap_or(0);
            if current >= limit {
                return Err(CoreError::MotwFailed {
                    reason: format!("injected MotW write failure after {limit} file(s)"),
                });
            }
        }
        let meta = std::fs::symlink_metadata(path).map_err(|e| CoreError::MotwFailed {
            reason: format!("unable to inspect target file: {e}"),
        })?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::SymlinkEscape);
        }
        if !meta.is_file() {
            return Err(CoreError::MotwFailed {
                reason: "MotW target is not a regular file".to_string(),
            });
        }
        let record = MotwStampRecord {
            path: path.to_path_buf(),
            ads_path: zone_identifier_path(path),
            content: MOTW_ZONE_CONTENT.to_string(),
        };
        if let Ok(mut guard) = self.records.lock() {
            guard.push(record);
        }
        Ok(())
    }
}
