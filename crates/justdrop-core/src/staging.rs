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
    LivePhotoPair, ReceiveLimits, SafeRelPath, collision_name, detect_live_photo_pairs,
    sanitize_relative_path,
};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_COLLISION_ATTEMPTS: u32 = 10_000;

/// Checks whether `meta` represents a symbolic link or Windows NTFS reparse point.
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Verifies that `root` itself and every existing path component from `root` down to
/// `target` is free of symlinks and Windows NTFS reparse points.
pub fn verify_no_reparse_or_symlink(root: &Path, target: &Path) -> Result<()> {
    let root_meta = fs::symlink_metadata(root).map_err(|e| CoreError::io("stat dest_root", e))?;
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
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
                match fs::symlink_metadata(&cursor) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) {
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
        if !dest_root.exists() {
            fs::create_dir_all(&dest_root).map_err(|e| CoreError::io("create dest_root", e))?;
        }
        verify_no_reparse_or_symlink(&dest_root, &dest_root)?;

        let staging_dir = tempfile::Builder::new()
            .prefix(".justdrop-staging-")
            .tempdir_in(&dest_root)
            .map_err(|e| CoreError::io("create staging dir", e))?;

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
        })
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
        fs::create_dir_all(&full).map_err(|e| CoreError::io("create staged dir", e))?;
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

    fn open_staged_file(&mut self, safe: SafeRelPath) -> Result<StagedFileWriter<'_>> {
        let full = safe.join_onto(self.staging_dir.path());
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| CoreError::io("create staged parent", e))?;
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let file = opts
            .open(&full)
            .map_err(|e| CoreError::io("create staged file", e))?;

        self.staged_files.push(safe.clone());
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
        let mut writer = self.begin_file(raw_rel)?;
        writer.write_chunk(data)?;
        writer.finish()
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
            self.ingest_path_recursive(quarantine_root, item)?;
        }
        Ok(())
    }

    fn ingest_path_recursive(&mut self, root: &Path, current: &Path) -> Result<()> {
        verify_no_reparse_or_symlink(root, current)?;
        let meta = fs::symlink_metadata(current)
            .map_err(|e| CoreError::io("stat quarantined entry", e))?;
        if is_symlink_or_reparse(&meta) {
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
            let mut children: Vec<PathBuf> = fs::read_dir(current)
                .map_err(|e| CoreError::io("read quarantined dir", e))?
                .map(|r| r.map(|e| e.path()))
                .collect::<io::Result<Vec<_>>>()
                .map_err(|e| CoreError::io("iterate quarantined dir", e))?;
            children.sort();
            for child in children {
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
                fs::create_dir_all(parent).map_err(|e| CoreError::io("create staged parent", e))?;
            }
            if pre_nlink == 1 {
                match move_no_clobber(current, &full) {
                    Ok(()) => {
                        let res = (|| -> Result<u64> {
                            let moved = fs::symlink_metadata(&full)
                                .map_err(|e| CoreError::io("stat moved staged file", e))?;
                            let n = file_link_count(&full, &moved).unwrap_or(u64::MAX);
                            if is_symlink_or_reparse(&moved) || !moved.is_file() || n > 1 {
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
                            let _ = fs::remove_file(&full);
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

            let mut src =
                File::open(current).map_err(|e| CoreError::io("open quarantined file", e))?;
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
    pub fn commit(self) -> Result<CommitOutcome> {
        verify_no_reparse_or_symlink(&self.dest_root, &self.dest_root)?;

        // Pre-stamp staged files (on Windows this writes `:Zone.Identifier` prior to
        // `MoveFileExW` so no file ever appears in `dest_root` without MotW).
        for rel in &self.staged_files {
            let staged_file = rel.join_onto(self.staging_dir.path());
            self.motw.pre_commit_stamp(&staged_file)?;
        }

        let mut committed_paths = Vec::with_capacity(self.top_level_order.len());
        let mut committed_files = Vec::with_capacity(self.staged_files.len());

        for top_name in &self.top_level_order {
            let staged_src = self.staging_dir.path().join(top_name);
            let final_top = move_unique_no_clobber(&staged_src, &self.dest_root, top_name)?;
            verify_no_reparse_or_symlink(&self.dest_root, &final_top)?;

            let mut files_for_top = Vec::new();
            collect_regular_files(&self.dest_root, &final_top, &mut files_for_top)?;

            for file_path in &files_for_top {
                if let Err(err) = self.motw.stamp_file(file_path) {
                    // Fail closed: remove any unstamped committed file immediately.
                    let _ = fs::remove_file(file_path);
                    return Err(err);
                }
            }

            committed_paths.push(final_top);
            committed_files.extend(files_for_top);
        }

        let live_photo_pairs = detect_live_photo_pairs(&committed_files);
        let total_bytes = self.total_bytes;

        // Dropping `self.staging_dir` removes the empty `.justdrop-staging-*` directory.
        drop(self.staging_dir);

        Ok(CommitOutcome {
            committed_paths,
            committed_files,
            live_photo_pairs,
            total_bytes,
        })
    }
}

/// Streaming writer for a single staged regular file enforcing single-file and
/// aggregate transfer byte quotas.
pub struct StagedFileWriter<'a> {
    staging: &'a mut IsolatedStaging,
    file: File,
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

fn collect_regular_files(dest_root: &Path, current: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    verify_no_reparse_or_symlink(dest_root, current)?;
    let meta =
        fs::symlink_metadata(current).map_err(|e| CoreError::io("stat committed entry", e))?;
    if is_symlink_or_reparse(&meta) {
        return Err(CoreError::SymlinkEscape);
    }
    if meta.is_file() {
        out.push(current.to_path_buf());
    } else if meta.is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(current)
            .map_err(|e| CoreError::io("read committed dir", e))?
            .map(|r| r.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()
            .map_err(|e| CoreError::io("iterate committed dir", e))?;
        children.sort();
        for child in children {
            collect_regular_files(dest_root, &child, out)?;
        }
    } else {
        return Err(CoreError::UnsupportedEntryType {
            kind: "non-regular-committed-entry".to_string(),
        });
    }
    Ok(())
}

/// Moves `staged_src` into `dest_root` under `base_name` (or `name (1).ext`, `name (2).ext`, ...)
/// using atomic no-clobber semantics so an existing file or symlink is never overwritten.
fn move_unique_no_clobber(staged_src: &Path, dest_root: &Path, base_name: &str) -> Result<PathBuf> {
    for attempt in 0..MAX_COLLISION_ATTEMPTS {
        let candidate = if attempt == 0 {
            base_name.to_string()
        } else {
            collision_name(base_name, attempt)
        };
        let target = dest_root.join(&candidate);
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
    let file = File::open(path).map_err(|e| CoreError::io("open file for link count", e))?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is a valid open handle and `info` is a valid out-parameter.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.map_err(
        |e| {
            CoreError::io(
                "GetFileInformationByHandle",
                io::Error::other(e.to_string()),
            )
        },
    )?;
    Ok(u64::from(info.nNumberOfLinks))
}

#[cfg(not(any(unix, windows)))]
fn file_link_count(_: &Path, _: &fs::Metadata) -> Result<u64> {
    Ok(1)
}

/// Windows atomic no-clobber move via `MoveFileExW` WITHOUT `MOVEFILE_REPLACE_EXISTING`.
#[cfg(windows)]
fn move_no_clobber(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
    use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
    use windows::core::PCWSTR;

    let from_wide: Vec<u16> = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to_wide: Vec<u16> = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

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
            let win_err = (err.code().0 as u32) & 0xFFFF;
            if win_err == ERROR_ALREADY_EXISTS.0 || win_err == ERROR_FILE_EXISTS.0 {
                Err(io::Error::from(io::ErrorKind::AlreadyExists))
            } else {
                Err(io::Error::other(
                    "Windows atomic no-clobber MoveFileExW failed",
                ))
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
