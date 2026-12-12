//! Isolated staging sandbox and no-clobber atomic commit pipeline.
//!
//! All incoming files are written into a dedicated temporary staging directory
//! inside `dest_root` (ensuring same-volume atomic moves and automatic cleanup on
//! drop/failure). Before commit finishes:
//! - Every path is validated with [`sanitize_relative_path`].
//! - Symlink and Windows NTFS reparse-point traversal is rejected along `dest_root`
//!   and every target component.
//! - Name collisions allocate a unique `name (1).ext` suffix without overwriting
//!   existing files (`MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows;
//!   atomic `hard_link`+`remove_file` / `create_dir` on Unix).
//! - Every committed regular file is stamped with Mark-of-the-Web (`ZoneId=3`).

use crate::error::{CoreError, Result};
use crate::motw::MotwWriter;
use crate::security::{
    LivePhotoPair, ReceiveLimits, SafeRelPath, collision_name_for_kind, detect_live_photo_pairs,
    sanitize_relative_path,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_COLLISION_ATTEMPTS: u32 = 10_000;
const STAGED_FILE_WRITE_BUF_SIZE: usize = 64 * 1024;

/// Win32 NTFS symbolic link reparse tag (`IO_REPARSE_TAG_SYMLINK`). Always rejected.
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
/// Win32 NTFS directory junction / volume mount point reparse tag (`IO_REPARSE_TAG_MOUNT_POINT`).
/// Allowed ONLY on user-selected `dest_root`, rejected on any child entry.
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
/// Win32 Windows Cloud Filter base tag (`IO_REPARSE_TAG_CLOUD`, OneDrive Files On-Demand).
pub const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
/// Win32 mask covering `IO_REPARSE_TAG_CLOUD` through `IO_REPARSE_TAG_CLOUD_F`.
pub const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0x0000_F000;
/// Legacy OneDrive placeholder reparse tag (`IO_REPARSE_TAG_ONEDRIVE`).
pub const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;
/// NTFS Data Deduplication reparse tag (`IO_REPARSE_TAG_DEDUP`).
pub const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
/// Windows Overlay Filter / CompactOS reparse tag (`IO_REPARSE_TAG_WOF`).
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

pub use crate::motw::format_windows_extended_path;

/// Returns `true` when `reparse_tag` identifies a Windows Cloud Files / OneDrive
/// placeholder or sync root (`IO_REPARSE_TAG_CLOUD`..`CLOUD_F` or `IO_REPARSE_TAG_ONEDRIVE`).
pub const fn is_windows_cloud_reparse_tag(reparse_tag: u32) -> bool {
    ((reparse_tag & !IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD)
        || reparse_tag == IO_REPARSE_TAG_ONEDRIVE
}

/// Returns `true` when `reparse_tag` MUST be rejected on non-root paths (fail closed).
pub const fn is_disallowed_windows_reparse_tag(reparse_tag: u32) -> bool {
    matches!(
        classify_windows_reparse_tag(reparse_tag, false),
        ReparseTagDisposition::Reject
    )
}

/// Prefix for JustDrop isolated staging temporary directories.
pub const STAGING_DIR_PREFIX: &str = ".justdrop-staging-";
/// Prefix for legacy/fallback JustDrop intake temporary directories.
pub const INTAKE_DIR_PREFIX: &str = ".justdrop-intake-";
/// Subdirectory name under `dest_root` where post-upload failed transfers are preserved for
/// user recovery instead of silently destroying received files.
pub const RECOVERY_QUARANTINE_DIR_NAME: &str = "JustDrop-Quarantine";

/// Process-local registry of live staging/intake directories so startup orphan pruning never
/// deletes an active staging directory belonging to a concurrent engine in the same process.
static ACTIVE_TEMP_DIRS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub(crate) fn register_active_temp_dir(path: &Path) {
    if let Ok(mut guard) = ACTIVE_TEMP_DIRS.lock() {
        guard.insert(path.to_path_buf());
    }
}

pub(crate) fn unregister_active_temp_dir(path: &Path) {
    if let Ok(mut guard) = ACTIVE_TEMP_DIRS.lock() {
        guard.remove(path);
    }
}

/// Converts a filesystem path into a Windows `\\?\` extended-length path so `std::fs`
/// operations succeed beyond the legacy 260-character `MAX_PATH` ceiling even when
/// `LongPathsEnabled` is disabled in the registry.
#[cfg(windows)]
fn fs_path(path: &Path) -> std::borrow::Cow<'_, Path> {
    std::borrow::Cow::Owned(PathBuf::from(crate::motw::to_windows_extended_path(path)))
}

#[cfg(not(windows))]
fn fs_path(path: &Path) -> std::borrow::Cow<'_, Path> {
    std::borrow::Cow::Borrowed(path)
}

/// Security classification for a Windows NTFS reparse point tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReparseTagDisposition {
    /// Safe transparent filter / cloud placeholder (OneDrive) or root mount point.
    Allow,
    /// Disallowed symlink, untrusted child junction, or unknown reparse point.
    Reject,
}

/// Classifies a Win32 `WIN32_FIND_DATAW.dwReserved0` NTFS reparse point tag.
///
/// - `IO_REPARSE_TAG_SYMLINK`: ALWAYS rejected (prevents arbitrary filesystem escape).
/// - `IO_REPARSE_TAG_CLOUD*` / `ONEDRIVE` / `DEDUP` / `WOF`: allowed (prevents false
///   `SymlinkEscape` failures and file deletions on OneDrive Known Folder Move / CompactOS).
/// - `IO_REPARSE_TAG_MOUNT_POINT`: allowed ONLY when `is_root_dir == true` (e.g. user
///   relocated `Downloads` to `D:\Downloads` via NTFS junction), rejected for child paths.
/// - Any unknown reparse tag: fail closed (`Reject`).
pub const fn classify_windows_reparse_tag(tag: u32, is_root_dir: bool) -> ReparseTagDisposition {
    if tag == IO_REPARSE_TAG_SYMLINK {
        return ReparseTagDisposition::Reject;
    }
    if (tag & !IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD
        || tag == IO_REPARSE_TAG_ONEDRIVE
        || tag == IO_REPARSE_TAG_DEDUP
        || tag == IO_REPARSE_TAG_WOF
    {
        return ReparseTagDisposition::Allow;
    }
    if tag == IO_REPARSE_TAG_MOUNT_POINT {
        return if is_root_dir {
            ReparseTagDisposition::Allow
        } else {
            ReparseTagDisposition::Reject
        };
    }
    ReparseTagDisposition::Reject
}

/// Inspects a Windows path's NTFS reparse tag via `FindFirstFileW` (`dwReserved0`).
#[cfg(windows)]
fn read_windows_reparse_tag(path: &Path) -> io::Result<Option<u32>> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FindClose, FindFirstFileW, WIN32_FIND_DATAW,
    };
    use windows::core::PCWSTR;

    let extended = crate::motw::to_windows_extended_path(path);
    let mut s = extended.to_string_lossy().into_owned();
    // Strip trailing backslashes except for bare drive roots like `\\?\C:\`.
    while s.ends_with('\\') && s.len() > 7 {
        s.pop();
    }
    // Bare drive roots (`\\?\C:\` or `C:\`) cannot be queried by `FindFirstFileW` and are not
    // symlink reparse escapes.
    if s.ends_with(":\\") || s.ends_with(':') {
        return Ok(None);
    }

    let wide: Vec<u16> = std::ffi::OsStr::new(&s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut find_data = WIN32_FIND_DATAW::default();
    // SAFETY: `wide` is NUL-terminated UTF-16; `find_data` is a valid out-parameter.
    let handle = unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut find_data) }.map_err(|e| {
        io::Error::other(format!(
            "FindFirstFileW reparse tag query failed (0x{:08x}): {e}",
            e.code().0 as u32
        ))
    })?;
    // SAFETY: `handle` was returned by `FindFirstFileW`.
    unsafe {
        let _ = FindClose(handle);
    }
    if (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        Ok(Some(find_data.dwReserved0))
    } else {
        Ok(None)
    }
}

/// Checks whether `path` / `meta` represents a disallowed symlink or untrusted Windows NTFS
/// reparse point (allowing OneDrive `IO_REPARSE_TAG_CLOUD*` placeholders and root NTFS
/// directory junctions/mount points when `is_root_dir == true`).
pub(crate) fn is_disallowed_reparse_or_symlink(
    path: &Path,
    meta: &fs::Metadata,
    is_root_dir: bool,
) -> Result<bool> {
    if meta.file_type().is_symlink() {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return Ok(false);
        }
        match read_windows_reparse_tag(path) {
            Ok(Some(tag)) => Ok(matches!(
                classify_windows_reparse_tag(tag, is_root_dir),
                ReparseTagDisposition::Reject
            )),
            Ok(None) => Ok(false),
            Err(err) => {
                // Fail closed if we cannot inspect a reparse point's tag.
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to query NTFS reparse tag; rejecting reparse point conservatively"
                );
                Ok(true)
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (path, is_root_dir);
        Ok(false)
    }
}

/// Marks a directory or file with `FILE_ATTRIBUTE_HIDDEN` on Windows (best-effort; no-op on Unix).
pub(crate) fn set_hidden_attribute(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_HIDDEN, FILE_FLAGS_AND_ATTRIBUTES, GetFileAttributesW,
            INVALID_FILE_ATTRIBUTES, SetFileAttributesW,
        };
        use windows::core::PCWSTR;

        let extended = crate::motw::to_windows_extended_path(path);
        let wide: Vec<u16> = extended.encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN.0) == 0 {
            let _ = unsafe {
                SetFileAttributesW(
                    PCWSTR(wide.as_ptr()),
                    FILE_FLAGS_AND_ATTRIBUTES(attrs | FILE_ATTRIBUTE_HIDDEN.0),
                )
            };
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

/// Removes stale orphaned `.justdrop-intake-*` and `.justdrop-staging-*` directories left behind
/// inside `dir` after an unclean shutdown or crash, skipping any active in-process directories
/// and never following symlinks.
pub fn prune_stale_staging_dirs(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(fs_path(dir)) else {
        return 0;
    };
    let active_snapshot: HashSet<PathBuf> = ACTIVE_TEMP_DIRS
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with(STAGING_DIR_PREFIX) && !name.starts_with(INTAKE_DIR_PREFIX) {
            continue;
        }
        let path = dir.join(&name_os);
        if active_snapshot.contains(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(fs_path(&path)) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if fs::remove_dir_all(fs_path(&path)).is_ok() {
            removed += 1;
            tracing::info!(
                path = %path.display(),
                "pruned stale orphan JustDrop staging/intake directory"
            );
        }
    }
    removed
}

/// Verifies that `root` itself and every existing path component from `root` down to
/// `target` is free of disallowed symlinks and untrusted Windows NTFS reparse points.
///
/// OneDrive cloud placeholders (`IO_REPARSE_TAG_CLOUD*`) and user-selected root NTFS
/// directory junctions/mount points on `root` are allowed, while symbolic links and child
/// reparse-point escapes are always rejected.
pub fn verify_no_reparse_or_symlink(root: &Path, target: &Path) -> Result<()> {
    let root_meta =
        fs::symlink_metadata(fs_path(root)).map_err(|e| CoreError::io("stat dest_root", e))?;
    if is_disallowed_reparse_or_symlink(root, &root_meta, true)? {
        return Err(CoreError::SymlinkEscape);
    }
    // Follow allowed root mount/junction when confirming `root` resolves to a directory.
    let resolved_root_meta =
        fs::metadata(fs_path(root)).map_err(|e| CoreError::io("stat resolved dest_root", e))?;
    if !resolved_root_meta.is_dir() {
        return Err(CoreError::SymlinkEscape);
    }

    let rel = target
        .strip_prefix(root)
        .map_err(|_| CoreError::PathTraversal {
            reason: "target escapes destination root".to_string(),
        })?;

    let mut cursor = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(part) => {
                cursor.push(part);
                match fs::symlink_metadata(fs_path(&cursor)) {
                    Ok(meta) => {
                        if is_disallowed_reparse_or_symlink(&cursor, &meta, false)? {
                            return Err(CoreError::SymlinkEscape);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(CoreError::io("stat target component", e)),
                }
            }
            std::path::Component::CurDir => {}
            _ => {
                return Err(CoreError::PathTraversal {
                    reason: "unexpected non-normal component inside destination".to_string(),
                });
            }
        }
    }

    Ok(())
}

/// Result returned when [`IsolatedStaging::commit`] finishes cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutcome {
    /// Final committed top-level paths inside `dest_root` (files and/or root directories).
    pub committed_paths: Vec<PathBuf>,
    /// All individual regular files committed (including inside subdirectories),
    /// each verified and stamped with Mark-of-the-Web.
    pub committed_files: Vec<PathBuf>,
    /// Detected Apple Live Photo pairs among `committed_files`.
    pub live_photo_pairs: Vec<LivePhotoPair>,
    /// Total uncompressed bytes committed across all files.
    pub total_bytes: u64,
}

/// Isolated staging sandbox located inside `dest_root`.
///
/// Dropping `IsolatedStaging` without calling [`Self::commit`] removes the
/// temporary staging directory and all partially written files.
pub struct IsolatedStaging {
    dest_root: PathBuf,
    staging_dir: tempfile::TempDir,
    limits: ReceiveLimits,
    motw: Arc<dyn MotwWriter>,
    entry_count: usize,
    total_bytes: u64,
    top_level_order: Vec<String>,
    top_level_set: HashSet<String>,
    staged_files: Vec<SafeRelPath>,
    seen_paths: HashSet<SafeRelPath>,
    active_file: Option<(BufWriter<File>, SafeRelPath, u64)>,
}

impl IsolatedStaging {
    /// Creates a new isolated staging directory inside `dest_root`.
    ///
    /// Rejects `dest_root` if it is a symlink or Windows reparse point.
    pub fn new(
        dest_root: impl AsRef<Path>,
        limits: ReceiveLimits,
        motw: Arc<dyn MotwWriter>,
    ) -> Result<Self> {
        let dest_root = dest_root.as_ref().to_path_buf();
        if !fs_path(&dest_root).exists() {
            fs::create_dir_all(fs_path(&dest_root))
                .map_err(|e| CoreError::io("create dest_root", e))?;
        }
        verify_no_reparse_or_symlink(&dest_root, &dest_root)?;

        let staging_dir = tempfile::Builder::new()
            .prefix(STAGING_DIR_PREFIX)
            .tempdir_in(&dest_root)
            .map_err(|e| CoreError::io("create staging dir", e))?;
        set_hidden_attribute(staging_dir.path());
        register_active_temp_dir(staging_dir.path());

        Ok(Self {
            dest_root,
            staging_dir,
            limits,
            motw,
            entry_count: 0,
            total_bytes: 0,
            top_level_order: Vec::new(),
            top_level_set: HashSet::new(),
            staged_files: Vec::new(),
            seen_paths: HashSet::new(),
            active_file: None,
        })
    }

    /// Returns `true` if at least one file or directory has been staged.
    pub fn has_entries(&self) -> bool {
        !self.top_level_order.is_empty()
    }

    /// Returns the filesystem path of the temporary staging directory.
    pub fn staging_path(&self) -> &Path {
        self.staging_dir.path()
    }

    /// Returns the final destination root directory.
    pub fn dest_root(&self) -> &Path {
        &self.dest_root
    }

    /// Returns the configured [`ReceiveLimits`].
    pub fn limits(&self) -> ReceiveLimits {
        self.limits
    }

    fn record_entry(&mut self, safe: &SafeRelPath) -> Result<()> {
        if !self.seen_paths.insert(safe.clone()) {
            return Err(CoreError::InvalidFilename {
                reason: format!("duplicate entry in transfer: {safe}"),
            });
        }
        self.entry_count += 1;
        if self.entry_count > self.limits.max_files {
            return Err(CoreError::LimitExceeded {
                limit: "max_files",
                actual: self.entry_count as u64,
                max: self.limits.max_files as u64,
            });
        }
        let top = safe.top_level().to_string();
        if self.top_level_set.insert(top.clone()) {
            self.top_level_order.push(top);
        }
        Ok(())
    }

    /// Creates a sanitized relative directory inside staging.
    pub fn create_dir(&mut self, raw_rel: &str) -> Result<SafeRelPath> {
        let safe = sanitize_relative_path(raw_rel, &self.limits)?;
        self.record_entry(&safe)?;
        let full = safe.join_onto(self.staging_dir.path());
        fs::create_dir_all(fs_path(&full)).map_err(|e| CoreError::io("create staged dir", e))?;
        Ok(safe)
    }

    fn check_file_quotas(&self, file_bytes: u64, delta: u64) -> Result<u64> {
        if file_bytes > self.limits.max_file_bytes {
            return Err(CoreError::LimitExceeded {
                limit: "max_file_bytes",
                actual: file_bytes,
                max: self.limits.max_file_bytes,
            });
        }
        let next_total = self.total_bytes.saturating_add(delta);
        if next_total > self.limits.max_total_bytes {
            return Err(CoreError::LimitExceeded {
                limit: "max_total_bytes",
                actual: next_total,
                max: self.limits.max_total_bytes,
            });
        }
        Ok(next_total)
    }

    fn create_staged_file(&self, safe: &SafeRelPath) -> Result<File> {
        let full = safe.join_onto(self.staging_dir.path());
        if let Some(parent) = full.parent() {
            fs::create_dir_all(fs_path(parent))
                .map_err(|e| CoreError::io("create staged parent", e))?;
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        opts.open(fs_path(&full))
            .map_err(|e| CoreError::io("create staged file", e))
    }

    fn open_buffered_staged_file(&mut self, safe: &SafeRelPath) -> Result<BufWriter<File>> {
        let file = self.create_staged_file(safe)?;
        self.staged_files.push(safe.clone());
        Ok(BufWriter::with_capacity(STAGED_FILE_WRITE_BUF_SIZE, file))
    }

    fn open_staged_file(&mut self, safe: SafeRelPath) -> Result<StagedFileWriter<'_>> {
        let file = self.open_buffered_staged_file(&safe)?;
        Ok(StagedFileWriter {
            staging: self,
            file,
            path: safe,
            file_bytes: 0,
        })
    }

    /// Begins streaming a new regular file into staging with per-chunk quota enforcement.
    pub fn begin_file(&mut self, raw_rel: &str) -> Result<StagedFileWriter<'_>> {
        let safe = sanitize_relative_path(raw_rel, &self.limits)?;
        self.record_entry(&safe)?;
        self.open_staged_file(safe)
    }

    /// Writes an entire regular file into staging, enforcing all path and size limits.
    pub fn write_file(&mut self, raw_rel: &str, data: &[u8]) -> Result<SafeRelPath> {
        let safe = sanitize_relative_path(raw_rel, &self.limits)?;
        let len = data.len() as u64;
        let next_total = self.check_file_quotas(len, len)?;
        self.record_entry(&safe)?;
        let mut file = self.create_staged_file(&safe)?;
        file.write_all(data)
            .map_err(|e| CoreError::io("write staged file", e))?;
        self.total_bytes = next_total;
        self.staged_files.push(safe.clone());
        Ok(safe)
    }

    /// Opens a new regular file in staging as the active streaming target (non-borrowing
    /// companion to [`Self::begin_file`] for async receiver pipelines).
    pub fn open_active_file(&mut self, raw_rel: &str) -> Result<SafeRelPath> {
        self.finish_active_file()?;
        let safe = sanitize_relative_path(raw_rel, &self.limits)?;
        self.record_entry(&safe)?;
        let file = self.open_buffered_staged_file(&safe)?;
        self.active_file = Some((file, safe.clone(), 0));
        Ok(safe)
    }

    /// Appends a chunk to the currently active staged file, enforcing single-file and
    /// aggregate transfer quotas in real time.
    pub fn write_active_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        let len = chunk.len() as u64;
        let current_file_bytes = self
            .active_file
            .as_ref()
            .ok_or_else(|| CoreError::AirDropProtocol {
                reason: "received upload data with no active staged file".to_string(),
            })?
            .2;
        let next_file = current_file_bytes.saturating_add(len);
        let next_total = self.check_file_quotas(next_file, len)?;
        if let Some((file, _, file_bytes)) = self.active_file.as_mut() {
            file.write_all(chunk)
                .map_err(|e| CoreError::io("write staged file", e))?;
            *file_bytes = next_file;
        }
        self.total_bytes = next_total;
        Ok(())
    }

    /// Flushes and closes the currently active staged file, if any.
    pub fn finish_active_file(&mut self) -> Result<()> {
        if let Some((mut file, _, _)) = self.active_file.take() {
            file.flush()
                .map_err(|e| CoreError::io("flush staged file", e))?;
        }
        Ok(())
    }

    /// Validates and ingests extracted items from an isolated quarantine directory
    /// (such as `owly-airdrop`'s internal receive intake directory) into staging.
    ///
    /// Rejects any symlink, reparse point, special file, hardlink, unsafe Windows
    /// path, or quota violation without touching `dest_root`.
    pub fn ingest_from_quarantine(
        &mut self,
        quarantine_root: &Path,
        items: &[PathBuf],
    ) -> Result<()> {
        verify_no_reparse_or_symlink(quarantine_root, quarantine_root)?;
        for item in items {
            verify_no_reparse_or_symlink(quarantine_root, item)?;
            self.ingest_path_recursive(quarantine_root, item)?;
        }
        Ok(())
    }

    fn ingest_path_recursive(&mut self, root: &Path, current: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(fs_path(current))
            .map_err(|e| CoreError::io("stat quarantined entry", e))?;
        if is_disallowed_reparse_or_symlink(current, &meta, false)? {
            return Err(CoreError::UnsupportedEntryType {
                kind: "symlink-or-reparse".to_string(),
            });
        }

        let rel = current
            .strip_prefix(root)
            .map_err(|_| CoreError::PathTraversal {
                reason: "quarantined item outside quarantine root".to_string(),
            })?;
        let rel_str = rel_path_to_unix_string(rel)?;

        if meta.is_dir() {
            self.create_dir(&rel_str)?;
            for child in
                read_dir_sorted(current, "read quarantined dir", "iterate quarantined dir")?
            {
                self.ingest_path_recursive(root, &child)?;
            }
            Ok(())
        } else if meta.is_file() {
            let pre_nlink = file_link_count(current, &meta)?;
            #[cfg(unix)]
            if pre_nlink > 1 {
                return Err(CoreError::UnsupportedEntryType {
                    kind: format!("hardlink (nlink={pre_nlink})"),
                });
            }
            let safe = sanitize_relative_path(&rel_str, &self.limits)?;
            self.check_file_quotas(meta.len(), meta.len())?;
            self.record_entry(&safe)?;

            // Zero-copy same-volume fast path (single-link files only): atomic no-clobber move
            // into staging + post-move symlink/reparse/nlink/quota TOCTOU check; falls back to
            // 64 KiB copy on cross-volume moves or multi-link NTFS files.
            let full = safe.join_onto(self.staging_dir.path());
            if let Some(parent) = full.parent() {
                fs::create_dir_all(fs_path(parent))
                    .map_err(|e| CoreError::io("create staged parent", e))?;
            }
            if pre_nlink == 1 {
                match move_no_clobber(current, &full) {
                    Ok(()) => {
                        let res = (|| -> Result<u64> {
                            let moved = fs::symlink_metadata(fs_path(&full))
                                .map_err(|e| CoreError::io("stat moved staged file", e))?;
                            let n = file_link_count(&full, &moved).unwrap_or(u64::MAX);
                            if is_disallowed_reparse_or_symlink(&full, &moved, false)?
                                || !moved.is_file()
                                || n > 1
                            {
                                let k = if n > 1 {
                                    format!("hardlink (nlink={n})")
                                } else {
                                    "non-regular-moved-file".into()
                                };
                                return Err(CoreError::UnsupportedEntryType { kind: k });
                            }
                            self.check_file_quotas(moved.len(), moved.len())
                        })();
                        self.total_bytes = res.inspect_err(|_| {
                            let _ = fs::remove_file(fs_path(&full));
                        })?;
                        self.staged_files.push(safe);
                        return Ok(());
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        return Err(CoreError::InvalidFilename {
                            reason: format!("staged path collision: {safe}"),
                        });
                    }
                    Err(_) => {}
                }
            }

            let mut src = File::open(fs_path(current))
                .map_err(|e| CoreError::io("open quarantined file", e))?;
            let mut writer = self.open_staged_file(safe)?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = src
                    .read(&mut buf)
                    .map_err(|e| CoreError::io("read quarantined file", e))?;
                if n == 0 {
                    break;
                }
                writer.write_chunk(&buf[..n])?;
            }
            writer.finish()?;
            Ok(())
        } else {
            Err(CoreError::UnsupportedEntryType {
                kind: "special-file".to_string(),
            })
        }
    }

    /// Atomically commits all staged entries into `dest_root` without clobbering
    /// existing files, stamping every committed regular file with Mark-of-the-Web
    /// (`ZoneId=3`) before returning.
    ///
    /// - Assigns a shared collision suffix to top-level Apple Live Photo pairs
    ///   (`.HEIC`/`.JPG` + `.MOV` with matching stem) so pairs are never split apart.
    /// - Uses directory-aware collision naming (`Release 2.0` -> `Release 2.0 (1)`).
    /// - Rolls back ALL partially moved top-level items on mid-commit failure so
    ///   `dest_root` is never left with half-committed folders or unstamped siblings.
    pub fn commit(self) -> Result<CommitOutcome> {
        self.commit_inner(None).map_err(|(err, _)| err)
    }

    /// Commits staged entries like [`Self::commit`], but if commit fails after upload data
    /// has already been staged, rolls back any partially moved files from `dest_root` AND
    /// preserves all staged files in a clearly named recovery directory under
    /// `<dest_root>/JustDrop-Quarantine/transfer-<transfer_id>-<timestamp>/` instead of
    /// silently deleting received user data.
    pub fn commit_or_preserve(
        self,
        transfer_id: u64,
    ) -> std::result::Result<CommitOutcome, (CoreError, Option<PathBuf>)> {
        self.commit_inner(Some(transfer_id))
    }

    fn commit_inner(
        self,
        preserve_transfer_id: Option<u64>,
    ) -> std::result::Result<CommitOutcome, (CoreError, Option<PathBuf>)> {
        let mut this = self;
        let mut moved_back_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();

        let outcome_res: Result<CommitOutcome> = (|| {
            this.finish_active_file()?;
            verify_no_reparse_or_symlink(&this.dest_root, &this.dest_root)?;

            // Pre-stamp staged files (on Windows this writes `:Zone.Identifier` prior to
            // `MoveFileExW` so no file ever appears in `dest_root` without MotW).
            for rel in &this.staged_files {
                let staged_file = rel.join_onto(this.staging_dir.path());
                this.motw.pre_commit_stamp(&staged_file)?;
            }

            let need_post_commit_stamp = !this.motw.pre_commit_is_sufficient();
            let units = group_top_level_units(this.staging_dir.path(), &this.top_level_order);
            let mut committed_paths = Vec::with_capacity(this.top_level_order.len());
            let mut committed_files = Vec::with_capacity(this.staged_files.len());

            let mut finalize_top = |final_top: PathBuf| -> Result<()> {
                let mut files_for_top = Vec::new();
                collect_regular_files(&this.dest_root, &final_top, &mut files_for_top)?;
                if need_post_commit_stamp {
                    for file_path in &files_for_top {
                        this.motw.stamp_file(file_path)?;
                    }
                }
                committed_paths.push(final_top);
                committed_files.extend(files_for_top);
                Ok(())
            };

            for unit in units {
                match unit {
                    TopCommitUnit::Single(top_name) => {
                        let staged_src = this.staging_dir.path().join(&top_name);
                        let final_top =
                            move_unique_no_clobber(&staged_src, &this.dest_root, &top_name)?;
                        moved_back_pairs.push((staged_src, final_top.clone()));
                        finalize_top(final_top)?;
                    }
                    TopCommitUnit::LivePhotoPair {
                        image_name,
                        video_name,
                    } => {
                        let staged_img = this.staging_dir.path().join(&image_name);
                        let staged_vid = this.staging_dir.path().join(&video_name);
                        let (final_img, final_vid) = move_live_photo_pair_no_clobber(
                            &staged_img,
                            &staged_vid,
                            &this.dest_root,
                            &image_name,
                            &video_name,
                        )?;
                        moved_back_pairs.push((staged_img, final_img.clone()));
                        moved_back_pairs.push((staged_vid, final_vid.clone()));
                        finalize_top(final_img)?;
                        finalize_top(final_vid)?;
                    }
                }
            }

            let live_photo_pairs = detect_live_photo_pairs(&committed_files);
            let total_bytes = this.total_bytes;

            Ok(CommitOutcome {
                committed_paths,
                committed_files,
                live_photo_pairs,
                total_bytes,
            })
        })();

        match outcome_res {
            Ok(outcome) => {
                // `this` drops here, unregistering and removing the empty `.justdrop-staging-*` dir.
                drop(this);
                Ok(outcome)
            }
            Err(err) => {
                // Roll back ALL partially moved top-level items from `dest_root` so no partial
                // folders or unstamped sibling files remain exposed in the destination directory.
                if let Some(transfer_id) = preserve_transfer_id {
                    for (staged_src, final_dest) in moved_back_pairs.into_iter().rev() {
                        if move_no_clobber(&final_dest, &staged_src).is_err() {
                            remove_path_best_effort(&final_dest);
                        }
                    }
                    let recovery = if this.has_entries() {
                        preserve_staging_dir_to_recovery(
                            this.staging_dir.path(),
                            &this.dest_root,
                            transfer_id,
                        )
                    } else {
                        None
                    };
                    drop(this);
                    Err((err, recovery))
                } else {
                    for (_, final_dest) in moved_back_pairs.into_iter().rev() {
                        remove_path_best_effort(&final_dest);
                    }
                    drop(this);
                    Err((err, None))
                }
            }
        }
    }
}

impl Drop for IsolatedStaging {
    fn drop(&mut self) {
        let _ = self.active_file.take();
        let path = self.staging_dir.path();
        unregister_active_temp_dir(path);
        // On Windows, `tempfile::TempDir::drop` uses unprefixed paths which fail to clean up
        // >260-char staged trees when `LongPathsEnabled` is 0; remove via `\\?\` first.
        #[cfg(windows)]
        {
            let ext = fs_path(path);
            if ext.exists() {
                let _ = fs::remove_dir_all(&*ext);
            }
        }
    }
}

/// Preserves received files from a failed post-upload staging/quarantine directory into a
/// clearly named recovery folder under `<dest_root>/JustDrop-Quarantine/transfer-<id>-<ts>/`
/// so user data is never silently destroyed after an upload finishes.
pub fn preserve_staging_dir_to_recovery(
    staging_dir: &Path,
    dest_root: &Path,
    transfer_id: u64,
) -> Option<PathBuf> {
    let entry_names: Vec<std::ffi::OsString> = fs::read_dir(fs_path(staging_dir))
        .ok()?
        .filter_map(|r| r.ok().map(|e| e.file_name()))
        .collect();
    if entry_names.is_empty() {
        return None;
    }

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let quarantine_parent = dest_root.join(RECOVERY_QUARANTINE_DIR_NAME);
    if fs::create_dir_all(fs_path(&quarantine_parent)).is_err() {
        return None;
    }
    let recovery_dir = quarantine_parent.join(format!("transfer-{transfer_id}-{ts_ms}"));
    if fs::create_dir_all(fs_path(&recovery_dir)).is_err() {
        return None;
    }

    let mut moved_any = false;
    for name in entry_names {
        let src = staging_dir.join(&name);
        let dst = recovery_dir.join(&name);
        if move_no_clobber(&src, &dst).is_ok() {
            moved_any = true;
        } else if copy_recursive_fallback(&src, &dst).is_ok() {
            moved_any = true;
            remove_path_best_effort(&src);
        }
    }

    if moved_any {
        Some(recovery_dir)
    } else {
        let _ = fs::remove_dir_all(fs_path(&recovery_dir));
        None
    }
}

fn copy_recursive_fallback(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(fs_path(src))?;
    if meta.is_file() {
        fs::copy(fs_path(src), fs_path(dst))?;
        Ok(())
    } else if meta.is_dir() {
        fs::create_dir_all(fs_path(dst))?;
        for entry in fs::read_dir(fs_path(src))? {
            let entry = entry?;
            let name = entry.file_name();
            copy_recursive_fallback(&src.join(&name), &dst.join(&name))?;
        }
        Ok(())
    } else {
        Ok(())
    }
}

fn remove_path_best_effort(path: &Path) {
    let ext = fs_path(path);
    if let Ok(meta) = fs::symlink_metadata(&*ext) {
        if meta.is_dir() {
            let _ = fs::remove_dir_all(&*ext);
        } else {
            let _ = fs::remove_file(&*ext);
        }
    }
}

enum TopCommitUnit {
    Single(String),
    LivePhotoPair {
        image_name: String,
        video_name: String,
    },
}

fn live_photo_role(staging_dir: &Path, top_name: &str) -> Option<(String, bool)> {
    let path = Path::new(top_name);
    let ext = path.extension()?.to_str()?;
    let is_image = ext.eq_ignore_ascii_case("heic")
        || ext.eq_ignore_ascii_case("heif")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg");
    if !is_image && !ext.eq_ignore_ascii_case("mov") {
        return None;
    }
    let meta = fs::symlink_metadata(fs_path(&staging_dir.join(top_name))).ok()?;
    if !meta.is_file() {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    Some((stem.to_ascii_lowercase(), is_image))
}

fn group_top_level_units(staging_dir: &Path, top_level_order: &[String]) -> Vec<TopCommitUnit> {
    let mut images_by_stem: HashMap<String, String> = HashMap::new();
    let mut videos_by_stem: HashMap<String, String> = HashMap::new();
    let mut stems_by_idx: Vec<Option<String>> = Vec::with_capacity(top_level_order.len());

    for name in top_level_order {
        if let Some((stem_lower, is_image)) = live_photo_role(staging_dir, name) {
            if is_image {
                images_by_stem
                    .entry(stem_lower.clone())
                    .or_insert_with(|| name.clone());
            } else {
                videos_by_stem
                    .entry(stem_lower.clone())
                    .or_insert_with(|| name.clone());
            }
            stems_by_idx.push(Some(stem_lower));
        } else {
            stems_by_idx.push(None);
        }
    }

    if images_by_stem.is_empty() || videos_by_stem.is_empty() {
        return top_level_order
            .iter()
            .cloned()
            .map(TopCommitUnit::Single)
            .collect();
    }

    let mut consumed: HashSet<&str> = HashSet::with_capacity(top_level_order.len());
    let mut units = Vec::with_capacity(top_level_order.len());
    for (name, stem_opt) in top_level_order.iter().zip(stems_by_idx.iter()) {
        if consumed.contains(name.as_str()) {
            continue;
        }
        if let Some(stem_lower) = stem_opt
            && let (Some(img), Some(vid)) = (
                images_by_stem.get(stem_lower),
                videos_by_stem.get(stem_lower),
            )
            && (name == img || name == vid)
        {
            consumed.insert(img.as_str());
            consumed.insert(vid.as_str());
            units.push(TopCommitUnit::LivePhotoPair {
                image_name: img.clone(),
                video_name: vid.clone(),
            });
            continue;
        }
        consumed.insert(name.as_str());
        units.push(TopCommitUnit::Single(name.clone()));
    }
    units
}

/// Streaming writer for a single staged regular file enforcing single-file and
/// aggregate transfer byte quotas.
pub struct StagedFileWriter<'a> {
    staging: &'a mut IsolatedStaging,
    file: BufWriter<File>,
    path: SafeRelPath,
    file_bytes: u64,
}

impl<'a> StagedFileWriter<'a> {
    /// Writes a chunk of bytes to the staged file, rejecting immediately if
    /// `max_file_bytes` or `max_total_bytes` would be exceeded.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        let len = chunk.len() as u64;
        let next_file = self.file_bytes.saturating_add(len);
        let next_total = self.staging.check_file_quotas(next_file, len)?;
        self.file
            .write_all(chunk)
            .map_err(|e| CoreError::io("write staged file", e))?;
        self.file_bytes = next_file;
        self.staging.total_bytes = next_total;
        Ok(())
    }

    /// Flushes and closes the staged file, returning its validated [`SafeRelPath`].
    pub fn finish(mut self) -> Result<SafeRelPath> {
        self.file
            .flush()
            .map_err(|e| CoreError::io("flush staged file", e))?;
        Ok(self.path)
    }
}

fn rel_path_to_unix_string(rel: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(s) => {
                let s = s.to_str().ok_or_else(|| CoreError::InvalidFilename {
                    reason: "non-UTF-8 path component".to_string(),
                })?;
                parts.push(s);
            }
            _ => {
                return Err(CoreError::PathTraversal {
                    reason: "non-normal relative path component".to_string(),
                });
            }
        }
    }
    Ok(parts.join("/"))
}

fn read_dir_sorted(
    dir: &Path,
    read_ctx: &'static str,
    iter_ctx: &'static str,
) -> Result<Vec<PathBuf>> {
    let mut children: Vec<PathBuf> = fs::read_dir(fs_path(dir))
        .map_err(|e| CoreError::io(read_ctx, e))?
        .map(|r| r.map(|e| dir.join(e.file_name())))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| CoreError::io(iter_ctx, e))?;
    children.sort();
    Ok(children)
}

fn collect_regular_files(dest_root: &Path, current: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    verify_no_reparse_or_symlink(dest_root, current)?;
    collect_regular_files_verified(current, out)
}

fn collect_regular_files_verified(current: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let meta = fs::symlink_metadata(fs_path(current))
        .map_err(|e| CoreError::io("stat committed entry", e))?;
    if is_disallowed_reparse_or_symlink(current, &meta, false)? {
        return Err(CoreError::SymlinkEscape);
    }
    if meta.is_file() {
        out.push(current.to_path_buf());
    } else if meta.is_dir() {
        for child in read_dir_sorted(current, "read committed dir", "iterate committed dir")? {
            collect_regular_files_verified(&child, out)?;
        }
    } else {
        return Err(CoreError::UnsupportedEntryType {
            kind: "non-regular-committed-entry".to_string(),
        });
    }
    Ok(())
}

fn collision_candidate(base_name: &str, attempt: u32, is_dir: bool) -> String {
    if attempt == 0 {
        base_name.to_string()
    } else {
        collision_name_for_kind(base_name, attempt, is_dir)
    }
}

/// Moves `staged_src` into `dest_root` under `base_name` (or `name (1).ext`, `name (2).ext`
/// for files; `name (1)`, `name (2)` for directories) using atomic no-clobber semantics so an
/// existing file or symlink is never overwritten.
fn move_unique_no_clobber(staged_src: &Path, dest_root: &Path, base_name: &str) -> Result<PathBuf> {
    let is_dir = fs::symlink_metadata(fs_path(staged_src))
        .map_err(|e| CoreError::io("stat staged entry before commit", e))?
        .is_dir();

    for attempt in 0..MAX_COLLISION_ATTEMPTS {
        let target = dest_root.join(collision_candidate(base_name, attempt, is_dir));
        match move_no_clobber(staged_src, &target) {
            Ok(()) => return Ok(target),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(CoreError::io("atomic commit move", e)),
        }
    }
    Err(CoreError::CollisionExhausted {
        attempts: MAX_COLLISION_ATTEMPTS,
    })
}

/// Atomically moves a Live Photo pair (`image_name` + `video_name`) into `dest_root` using
/// one shared collision suffix so neither half is orphaned when only one half collides.
fn move_live_photo_pair_no_clobber(
    staged_img: &Path,
    staged_vid: &Path,
    dest_root: &Path,
    image_name: &str,
    video_name: &str,
) -> Result<(PathBuf, PathBuf)> {
    for attempt in 0..MAX_COLLISION_ATTEMPTS {
        let dst_img = dest_root.join(collision_candidate(image_name, attempt, false));
        let dst_vid = dest_root.join(collision_candidate(video_name, attempt, false));

        match move_no_clobber(staged_img, &dst_img) {
            Ok(()) => match move_no_clobber(staged_vid, &dst_vid) {
                Ok(()) => return Ok((dst_img, dst_vid)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    // Roll back the image back into staging so we can retry both with `attempt + 1`.
                    if let Err(rb_err) = move_no_clobber(&dst_img, staged_img) {
                        remove_path_best_effort(&dst_img);
                        return Err(CoreError::io(
                            "rollback Live Photo image during collision retry",
                            rb_err,
                        ));
                    }
                    continue;
                }
                Err(e) => {
                    if move_no_clobber(&dst_img, staged_img).is_err() {
                        remove_path_best_effort(&dst_img);
                    }
                    return Err(CoreError::io("atomic commit move Live Photo video", e));
                }
            },
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(CoreError::io("atomic commit move Live Photo image", e)),
        }
    }
    Err(CoreError::CollisionExhausted {
        attempts: MAX_COLLISION_ATTEMPTS,
    })
}

#[cfg(unix)]
fn file_link_count(_: &Path, meta: &fs::Metadata) -> Result<u64> {
    Ok(std::os::unix::fs::MetadataExt::nlink(meta))
}

#[cfg(windows)]
fn file_link_count(path: &Path, _: &fs::Metadata) -> Result<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let extended = crate::motw::to_windows_extended_path(path);
    let file = File::open(&extended).map_err(|e| CoreError::io("open file for link count", e))?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is a valid open handle and `info` is a valid out-parameter.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.map_err(
        |e| {
            CoreError::io(
                "GetFileInformationByHandle",
                io::Error::other(format!(
                    "GetFileInformationByHandle failed (0x{:08x}): {e}",
                    e.code().0 as u32
                )),
            )
        },
    )?;
    Ok(u64::from(info.nNumberOfLinks))
}

#[cfg(not(any(unix, windows)))]
fn file_link_count(_: &Path, _: &fs::Metadata) -> Result<u64> {
    Ok(1)
}

/// Windows atomic no-clobber move via `MoveFileExW` WITHOUT `MOVEFILE_REPLACE_EXISTING`,
/// applying `\\?\` extended-length path prefixes so >260-character paths succeed.
#[cfg(windows)]
fn move_no_clobber(from: &Path, to: &Path) -> io::Result<()> {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
    use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
    use windows::core::PCWSTR;

    use std::os::windows::ffi::OsStrExt;
    let from_ext = crate::motw::to_windows_extended_path(from);
    let to_ext = crate::motw::to_windows_extended_path(to);
    let from_wide: Vec<u16> = from_ext.encode_wide().chain(std::iter::once(0)).collect();
    let to_wide: Vec<u16> = to_ext.encode_wide().chain(std::iter::once(0)).collect();

    // SAFETY: Both pointers reference NUL-terminated UTF-16 buffers that outlive the call.
    // Flags = 0 guarantees Windows never replaces an existing destination file or directory.
    let res = unsafe {
        MoveFileExW(
            PCWSTR(from_wide.as_ptr()),
            PCWSTR(to_wide.as_ptr()),
            MOVE_FILE_FLAGS(0),
        )
    };
    match res {
        Ok(()) => Ok(()),
        Err(err) => {
            let hr = err.code().0 as u32;
            let win_err = hr & 0xFFFF;
            if win_err == ERROR_ALREADY_EXISTS.0 || win_err == ERROR_FILE_EXISTS.0 {
                Err(io::Error::from(io::ErrorKind::AlreadyExists))
            } else if win_err != 0 {
                Err(io::Error::from_raw_os_error(win_err as i32))
            } else {
                Err(io::Error::other(format!(
                    "Windows atomic no-clobber MoveFileExW failed (Win32 error {win_err} / 0x{hr:08x}): {err}"
                )))
            }
        }
    }
}

/// Unix atomic no-clobber move using `hard_link`+`remove_file` for regular files
/// and `create_dir` + recursive atomic child placement for directories (zero `unsafe`).
#[cfg(not(windows))]
fn move_no_clobber(from: &Path, to: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if meta.is_file() {
        // `link(2)` atomically fails with EEXIST if `to` exists (even if dangling symlink).
        fs::hard_link(from, to)?;
        if let Err(err) = fs::remove_file(from) {
            let _ = fs::remove_file(to);
            return Err(err);
        }
        Ok(())
    } else if meta.is_dir() {
        // `mkdir(2)` atomically fails with EEXIST if anything exists at `to`.
        fs::create_dir(to)?;
        if let Err(err) = move_dir_contents_no_clobber(from, to) {
            let _ = fs::remove_dir_all(to);
            return Err(err);
        }
        let _ = fs::remove_dir(from);
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot commit non-regular file or non-directory",
        ))
    }
}

#[cfg(not(windows))]
fn move_dir_contents_no_clobber(from_dir: &Path, to_dir: &Path) -> io::Result<()> {
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(from_dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let src = entry.path();
        let dst = to_dir.join(entry.file_name());
        move_no_clobber(&src, &dst)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::motw::RecordingMotwWriter;

    #[test]
    fn buffered_active_file_flushes_on_commit_and_handles_nested_tree() {
        let dest = tempfile::tempdir().unwrap();
        let motw = Arc::new(RecordingMotwWriter::new());
        let mut staging =
            IsolatedStaging::new(dest.path(), ReceiveLimits::default(), motw.clone()).unwrap();
        staging.open_active_file("Folder/Sub/stream.bin").unwrap();
        for chunk in [b"hello ".as_slice(), b"buffered ", b"world!"] {
            staging.write_active_chunk(chunk).unwrap();
        }
        // Intentionally commit without explicit `finish_active_file()` to verify commit flushes!
        let outcome = staging.commit().unwrap();
        let final_file = dest.path().join("Folder/Sub/stream.bin");
        assert_eq!(fs::read(&final_file).unwrap(), b"hello buffered world!");
        assert_eq!(outcome.total_bytes, 21);
        assert!(motw.was_stamped_zone3(&final_file));
    }
}
