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

    /// Stamps `path` with Mark-of-the-Web (`ZoneId=3`). Must fail closed on error.
    fn stamp_file(&self, path: &Path) -> Result<()>;
}

/// Real Windows Mark-of-the-Web writer targeting `<path>:Zone.Identifier` NTFS ADS.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsMotwWriter;

#[cfg(windows)]
impl WindowsMotwWriter {
    fn write_ads(path: &Path) -> Result<()> {
        use std::io::Write;
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

        let meta = std::fs::symlink_metadata(path).map_err(|e| CoreError::MotwFailed {
            reason: format!("unable to inspect target file before MotW stamp: {e}"),
        })?;
        if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CoreError::SymlinkEscape);
        }
        if !meta.is_file() {
            return Err(CoreError::MotwFailed {
                reason: "MotW target is not a regular file".to_string(),
            });
        }

        let ads_path = zone_identifier_path(path);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&ads_path)
            .map_err(|e| CoreError::MotwFailed {
                reason: format!("unable to open Zone.Identifier stream: {e}"),
            })?;
        file.write_all(MOTW_ZONE_CONTENT.as_bytes())
            .map_err(|e| CoreError::MotwFailed {
                reason: format!("unable to write Zone.Identifier payload: {e}"),
            })?;
        file.sync_all().map_err(|e| CoreError::MotwFailed {
            reason: format!("unable to flush Zone.Identifier stream: {e}"),
        })?;
        Ok(())
    }
}

#[cfg(windows)]
impl MotwWriter for WindowsMotwWriter {
    fn pre_commit_stamp(&self, staged_path: &Path) -> Result<()> {
        Self::write_ads(staged_path)
    }

    fn stamp_file(&self, path: &Path) -> Result<()> {
        Self::write_ads(path)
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

    /// Returns a snapshot of all recorded stamp operations.
    pub fn records(&self) -> Vec<MotwStampRecord> {
        self.records
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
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
