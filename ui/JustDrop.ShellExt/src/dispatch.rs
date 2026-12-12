//! Selection validation, single-instance activation payload encoding, and safe dispatch to
//! `JustDrop.App.exe`.
//!
//! Activation protocol contract (shared with `ui/JustDrop.App`):
//! - Named Pipe: `\\.\pipe\JustDrop.App.Activation.v1`
//! - Wire framing: 4-byte little-endian `u32` byte length + UTF-8 JSON [`ShellSendRequest`]
//!   (identical to `crates/justdrop-service/src/ipc.rs`, capped at [`MAX_ACTIVATION_FRAME_BYTES`]).
//! - Pipe retry & backoff: retries transient pipe connection failures up to
//!   [`ACTIVATION_PIPE_MAX_ATTEMPTS`] attempts via [`activation_pipe_retry_delay_ms`] (paired
//!   with `WaitNamedPipeW` on `ERROR_PIPE_BUSY` and a brief 40 ms retry on listener rotation),
//!   while failing fast on `ERROR_ACCESS_DENIED` or cold start before falling back cleanly.
//! - Cold-start fallback: if `JustDrop.App.exe` is not currently listening on the activation pipe,
//!   writes the raw UTF-8 JSON [`ShellSendRequest`] to a uniquely named manifest file and spawns
//!   the sibling `JustDrop.App.exe --send-manifest "<manifest-path>"` directly via `CreateProcessW`
//!   (never via `cmd.exe` and never passing unbounded raw file paths on the command line).

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Canonical Windows Named Pipe path for single-instance `JustDrop.App` activation.
pub const ACTIVATION_PIPE_PATH: &str = r"\\.\pipe\JustDrop.App.Activation.v1";

/// Wire protocol version for single-instance activation payloads.
pub const ACTIVATION_PROTOCOL_VERSION: u32 = 1;

/// Source tag identifying invocations originating from Windows File Explorer.
pub const ACTIVATION_SOURCE_EXPLORER: &str = "explorer";

/// Maximum number of deduplicated filesystem paths accepted per Explorer invocation.
pub const MAX_SELECTED_PATHS: usize = 256;

/// Maximum serialized activation payload size in bytes (4 MiB).
pub const MAX_ACTIVATION_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum attempts when connecting to the running `JustDrop.App` activation pipe before
/// falling back to cold-start `CreateProcessW`.
pub const ACTIVATION_PIPE_MAX_ATTEMPTS: usize = 5;

/// Backoff schedule (milliseconds) between activation pipe connection retries.
pub const ACTIVATION_PIPE_RETRY_BACKOFF_MS: [u64; 4] = [40, 80, 140, 200];

/// Returns the retry wait in milliseconds for zero-based `attempt` and Win32 error code,
/// or `None` when the dispatcher should fall back to cold-start launch immediately.
///
/// - `ERROR_ACCESS_DENIED` (5): do not spin; fall back immediately.
/// - `ERROR_FILE_NOT_FOUND` (2): retry once briefly (40 ms) in case a pipe listener is rotating,
///   then fall back to cold-start without noticeable delay.
/// - `ERROR_PIPE_BUSY` (231): retry across the full backoff schedule (paired with `WaitNamedPipeW`).
/// - Other transient errors: retry up to 2 times.
pub const fn activation_pipe_retry_delay_ms(attempt: usize, win32_error: u32) -> Option<u64> {
    const ERROR_FILE_NOT_FOUND_CODE: u32 = 2;
    const ERROR_ACCESS_DENIED_CODE: u32 = 5;
    const ERROR_PIPE_BUSY_CODE: u32 = 231;

    if win32_error == ERROR_ACCESS_DENIED_CODE {
        return None;
    }
    if win32_error == ERROR_FILE_NOT_FOUND_CODE {
        return if attempt == 0 {
            Some(ACTIVATION_PIPE_RETRY_BACKOFF_MS[0])
        } else {
            None
        };
    }
    if win32_error == ERROR_PIPE_BUSY_CODE {
        return if attempt < ACTIVATION_PIPE_RETRY_BACKOFF_MS.len() {
            Some(ACTIVATION_PIPE_RETRY_BACKOFF_MS[attempt])
        } else {
            None
        };
    }
    if attempt < 2 {
        Some(ACTIVATION_PIPE_RETRY_BACKOFF_MS[attempt])
    } else {
        None
    }
}

/// Maximum number of non-filesystem items probed synchronously when `fOkToBeSlow == FALSE`
/// before returning `E_PENDING` so Explorer retries on a background thread.
pub const FAST_STATE_PROBE_LIMIT: usize = 16;

/// Maximum number of items probed synchronously in `GetTitle`/`GetToolTip` when `count > 256`
/// and no background `GetState` classification has been cached yet.
pub const FAST_TITLE_PROBE_LIMIT: usize = 4;

/// Upper bound on consecutive/total non-filesystem virtual Shell items skipped during inspection
/// so giant virtual folders cannot stall File Explorer.
pub const MAX_VIRTUAL_ITEMS_TO_SKIP: usize = 1024;

/// Maximum number of orphaned `justdrop-send-*.json` directory entries scanned per cold-start write.
const MAX_STALE_MANIFEST_SCAN: usize = 64;

/// Age threshold after which orphaned `justdrop-send-*.json` temp manifests are pruned.
const STALE_MANIFEST_MAX_AGE: Duration = Duration::from_secs(3600);

static MANIFEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of classifying a File Explorer selection for `IExplorerCommand::GetState`,
/// `GetTitle`, and `GetToolTip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionClassification {
    /// No valid local filesystem items were found (hide command).
    Empty,
    /// Between `1` and [`MAX_SELECTED_PATHS`] unique valid local filesystem items (enable command).
    Valid,
    /// More than [`MAX_SELECTED_PATHS`] unique valid local filesystem items (disable with guidance).
    TooMany {
        /// Configured upper bound ([`MAX_SELECTED_PATHS`]).
        max: usize,
    },
    /// Selection inspection was deferred because `fOkToBeSlow` is `false` (return `E_PENDING`).
    Pending,
}

/// Errors produced during selection validation, payload framing, or app activation dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    /// Selection list contained zero items.
    EmptySelection,
    /// Selection item at `index` was empty or whitespace-only.
    EmptyPath {
        /// Zero-based index of the invalid entry.
        index: usize,
    },
    /// Selection item at `index` contained an embedded NUL (`\0`) byte.
    PathContainsNul {
        /// Zero-based index of the invalid entry.
        index: usize,
    },
    /// Selection exceeded [`MAX_SELECTED_PATHS`] unique items.
    TooManyPaths {
        /// Number of unique paths encountered when the limit was exceeded.
        count: usize,
        /// Configured upper bound ([`MAX_SELECTED_PATHS`]).
        max: usize,
    },
    /// Protocol version in a decoded [`ShellSendRequest`] did not match [`ACTIVATION_PROTOCOL_VERSION`].
    InvalidProtocolVersion {
        /// Expected protocol version.
        expected: u32,
        /// Received protocol version.
        got: u32,
    },
    /// Encoded or decoded pipe frame exceeded [`MAX_ACTIVATION_FRAME_BYTES`] or was truncated.
    InvalidFrame {
        /// Human-readable frame error description.
        reason: String,
    },
    /// Unsafe character encountered while building a cold-start process command line.
    UnsafeCommandLineArg {
        /// Parameter name that failed validation.
        arg: &'static str,
    },
    /// JSON serialization error.
    Serialization(String),
    /// JSON deserialization error.
    Deserialization(String),
    /// Filesystem or transport I/O error.
    Io(String),
    /// Sibling `JustDrop.App.exe` could not be found on disk for cold-start activation.
    AppExecutableNotFound {
        /// Expected path to `JustDrop.App.exe`.
        path: String,
    },
    /// Both the single-instance Named Pipe and cold-start process spawn failed.
    ActivationFailed {
        /// Error returned while connecting/writing to the activation Named Pipe.
        pipe_error: String,
        /// Error returned while spawning `JustDrop.App.exe --send-manifest`.
        spawn_error: String,
    },
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySelection => write!(f, "no filesystem paths selected"),
            Self::EmptyPath { index } => write!(f, "selected path at index {index} is empty"),
            Self::PathContainsNul { index } => {
                write!(f, "selected path at index {index} contains a NUL byte")
            }
            Self::TooManyPaths { count, max } => {
                write!(f, "too many selected paths ({count} exceeds maximum {max})")
            }
            Self::InvalidProtocolVersion { expected, got } => {
                write!(
                    f,
                    "invalid activation protocol version {got} (expected {expected})"
                )
            }
            Self::InvalidFrame { reason } => write!(f, "invalid activation pipe frame: {reason}"),
            Self::UnsafeCommandLineArg { arg } => {
                write!(f, "unsafe character in cold-start command-line {arg}")
            }
            Self::Serialization(msg) => write!(f, "failed to serialize activation payload: {msg}"),
            Self::Deserialization(msg) => {
                write!(f, "failed to deserialize activation payload: {msg}")
            }
            Self::Io(msg) => write!(f, "activation I/O error: {msg}"),
            Self::AppExecutableNotFound { path } => {
                write!(f, "JustDrop application executable not found at {path}")
            }
            Self::ActivationFailed {
                pipe_error,
                spawn_error,
            } => write!(
                f,
                "failed to activate JustDrop.App (pipe: {pipe_error}; fallback spawn: {spawn_error})"
            ),
        }
    }
}

impl std::error::Error for DispatchError {}

const fn default_protocol_version() -> u32 {
    ACTIVATION_PROTOCOL_VERSION
}

/// Returns `true` when `raw` is a non-empty local filesystem path containing no embedded NUL bytes.
pub fn is_valid_explorer_path(raw: &str) -> bool {
    !raw.contains('\0') && !raw.trim().is_empty()
}

/// Classifies an indexed File Explorer selection with short-circuiting and `fOkToBeSlow` support.
///
/// Performance guarantees:
/// - `total_count == 0`: returns [`SelectionClassification::Empty`] in O(1) without querying items.
/// - `total_count <= MAX_SELECTED_PATHS`: cannot exceed the 256-item limit, so it short-circuits
///   as soon as the **first** valid local filesystem path is observed (1 item query in the normal
///   case). If `ok_to_be_slow` is `false` and the first [`FAST_STATE_PROBE_LIMIT`] items are all
///   virtual/non-filesystem, returns [`SelectionClassification::Pending`].
/// - `total_count > MAX_SELECTED_PATHS`:
///   - When `ok_to_be_slow` is `false`, immediately returns [`SelectionClassification::Pending`]
///     (0 item queries on the Explorer UI thread) so Windows re-invokes `GetState` asynchronously.
///   - When `ok_to_be_slow` is `true`, deduplicates valid paths and short-circuits immediately on
///     the `(MAX_SELECTED_PATHS + 1)`-th unique valid path, never enumerating the rest of a huge
///     selection.
pub fn classify_selection_with<F>(
    total_count: usize,
    ok_to_be_slow: bool,
    mut get_path: F,
) -> SelectionClassification
where
    F: FnMut(usize) -> Option<String>,
{
    if total_count == 0 {
        return SelectionClassification::Empty;
    }

    if total_count <= MAX_SELECTED_PATHS {
        for idx in 0..total_count {
            if !ok_to_be_slow && idx >= FAST_STATE_PROBE_LIMIT {
                return SelectionClassification::Pending;
            }
            if let Some(raw) = get_path(idx)
                && is_valid_explorer_path(&raw)
            {
                return SelectionClassification::Valid;
            }
        }
        return SelectionClassification::Empty;
    }

    if !ok_to_be_slow {
        return SelectionClassification::Pending;
    }

    let mut seen = HashSet::with_capacity(MAX_SELECTED_PATHS + 1);
    let mut skipped_virtual = 0usize;

    for idx in 0..total_count {
        match get_path(idx) {
            Some(raw) if is_valid_explorer_path(&raw) => {
                let key = raw.trim().to_lowercase();
                if seen.insert(key) && seen.len() > MAX_SELECTED_PATHS {
                    return SelectionClassification::TooMany {
                        max: MAX_SELECTED_PATHS,
                    };
                }
            }
            _ => {
                skipped_virtual += 1;
                if skipped_virtual >= MAX_VIRTUAL_ITEMS_TO_SKIP {
                    break;
                }
            }
        }
    }

    if seen.is_empty() {
        SelectionClassification::Empty
    } else {
        SelectionClassification::Valid
    }
}

/// Lightweight, UI-thread-safe probe used by `GetTitle`/`GetToolTip` when `count > 256` and no
/// background `GetState` result has been cached yet.
///
/// - `total_count <= MAX_SELECTED_PATHS`: returns `false` in O(1) with 0 item queries.
/// - `total_count > MAX_SELECTED_PATHS`: probes at most [`FAST_TITLE_PROBE_LIMIT`] items and
///   short-circuits on the first valid local filesystem path (1 probe in the common case),
///   ensuring `GetTitle`/`GetToolTip` never stall the Explorer UI thread enumerating 257..1024
///   items on OneDrive, UNC shares, or huge virtual folders.
pub fn quick_exceeds_limit_probe_with<F>(total_count: usize, mut get_path: F) -> bool
where
    F: FnMut(usize) -> Option<String>,
{
    if total_count <= MAX_SELECTED_PATHS {
        return false;
    }

    let limit = total_count.min(FAST_TITLE_PROBE_LIMIT);
    for idx in 0..limit {
        if let Some(raw) = get_path(idx)
            && is_valid_explorer_path(&raw)
        {
            return true;
        }
    }
    false
}

/// Single-entry TTL cache sharing a definitive `GetState` selection classification with
/// subsequent `GetTitle`/`GetToolTip` calls on the same `IShellItemArray` without retaining any
/// COM interface references.
#[derive(Debug, Default, Clone, Copy)]
pub struct SelectionCache {
    entry: Option<SelectionCacheEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SelectionCacheEntry {
    items_token: usize,
    total_count: usize,
    classification: SelectionClassification,
    recorded_at: Instant,
}

impl SelectionCache {
    /// Creates an empty [`SelectionCache`].
    pub const fn new() -> Self {
        Self { entry: None }
    }

    /// Stores a definitive [`SelectionClassification`] (`Empty`, `Valid`, or `TooMany`).
    /// [`SelectionClassification::Pending`] is ignored so it never overwrites a resolved result.
    pub fn store(
        &mut self,
        items_token: usize,
        total_count: usize,
        classification: SelectionClassification,
        now: Instant,
    ) {
        if matches!(classification, SelectionClassification::Pending) {
            return;
        }
        self.entry = Some(SelectionCacheEntry {
            items_token,
            total_count,
            classification,
            recorded_at: now,
        });
    }

    /// Returns the cached classification if `items_token` and `total_count` match and the entry
    /// has not expired past `ttl`.
    pub fn get(
        &self,
        items_token: usize,
        total_count: usize,
        now: Instant,
        ttl: Duration,
    ) -> Option<SelectionClassification> {
        let entry = self.entry?;
        if entry.items_token == items_token
            && entry.total_count == total_count
            && now.saturating_duration_since(entry.recorded_at) <= ttl
        {
            Some(entry.classification)
        } else {
            None
        }
    }
}

/// Collects up to `MAX_SELECTED_PATHS + 1` unique valid filesystem paths from an indexed shell
/// item source, skipping virtual items (bounded by [`MAX_VIRTUAL_ITEMS_TO_SKIP`]) and
/// short-circuiting immediately once [`MAX_SELECTED_PATHS`] is exceeded.
pub fn collect_unique_valid_paths_with<F>(total_count: usize, mut get_path: F) -> Vec<String>
where
    F: FnMut(usize) -> Option<String>,
{
    let cap = total_count.min(MAX_SELECTED_PATHS + 1);
    let mut seen = HashSet::with_capacity(cap);
    let mut collected = Vec::with_capacity(cap);
    let mut skipped_virtual = 0usize;

    for idx in 0..total_count {
        match get_path(idx) {
            Some(raw) if is_valid_explorer_path(&raw) => {
                let trimmed = raw.trim();
                let key = trimmed.to_lowercase();
                if seen.insert(key) {
                    collected.push(trimmed.to_string());
                    if collected.len() > MAX_SELECTED_PATHS {
                        break;
                    }
                }
            }
            _ => {
                skipped_virtual += 1;
                if skipped_virtual >= MAX_VIRTUAL_ITEMS_TO_SKIP {
                    break;
                }
            }
        }
    }

    collected
}

/// Validates and sanitizes raw filesystem paths selected in Windows File Explorer.
///
/// Rules enforced:
/// - Rejects empty or whitespace-only path strings.
/// - Rejects any path containing embedded NUL (`\0`) bytes.
/// - Deduplicates paths cleanly while preserving original first-seen order (case-insensitive to
///   match Windows NTFS/FAT path semantics).
/// - Rejects empty selections.
/// - Enforces a hard upper bound of [`MAX_SELECTED_PATHS`] (`256`) unique paths.
pub fn validate_selected_paths<I, S>(raw_paths: I) -> Result<Vec<String>, DispatchError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let iter = raw_paths.into_iter();
    let cap = iter.size_hint().0.min(MAX_SELECTED_PATHS);
    let mut seen = HashSet::with_capacity(cap);
    let mut validated = Vec::with_capacity(cap);

    for (index, raw) in iter.enumerate() {
        let s = raw.as_ref();
        if s.contains('\0') {
            return Err(DispatchError::PathContainsNul { index });
        }
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(DispatchError::EmptyPath { index });
        }

        let dedup_key = trimmed.to_lowercase();
        if seen.insert(dedup_key) {
            if validated.len() >= MAX_SELECTED_PATHS {
                return Err(DispatchError::TooManyPaths {
                    count: validated.len() + 1,
                    max: MAX_SELECTED_PATHS,
                });
            }
            validated.push(trimmed.to_string());
        }
    }

    if validated.is_empty() {
        return Err(DispatchError::EmptySelection);
    }

    Ok(validated)
}

/// Single-instance activation request sent from `JustDrop.ShellExt` to `JustDrop.App`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellSendRequest {
    /// Wire protocol version (`1`).
    #[serde(default = "default_protocol_version")]
    pub version: u32,
    /// Validated, deduplicated local file/folder paths to send.
    pub paths: Vec<String>,
    /// Invocation origin (always `"explorer"` for the Shell Extension).
    pub source: String,
}

impl ShellSendRequest {
    /// Constructs a validated [`ShellSendRequest`] originating from Windows File Explorer.
    pub fn from_explorer_paths<I, S>(raw_paths: I) -> Result<Self, DispatchError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let paths = validate_selected_paths(raw_paths)?;
        Ok(Self {
            version: ACTIVATION_PROTOCOL_VERSION,
            paths,
            source: ACTIVATION_SOURCE_EXPLORER.to_string(),
        })
    }

    /// Serializes this request as compact UTF-8 JSON bytes (used for temp manifest files).
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, DispatchError> {
        let bytes =
            serde_json::to_vec(self).map_err(|e| DispatchError::Serialization(e.to_string()))?;
        if bytes.len() > MAX_ACTIVATION_FRAME_BYTES {
            return Err(DispatchError::InvalidFrame {
                reason: format!(
                    "serialized payload {} bytes exceeds max {}",
                    bytes.len(),
                    MAX_ACTIVATION_FRAME_BYTES
                ),
            });
        }
        Ok(bytes)
    }

    /// Parses and validates a [`ShellSendRequest`] from UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, DispatchError> {
        if bytes.is_empty() || bytes.len() > MAX_ACTIVATION_FRAME_BYTES {
            return Err(DispatchError::InvalidFrame {
                reason: format!(
                    "payload size {} outside allowed range 1..={}",
                    bytes.len(),
                    MAX_ACTIVATION_FRAME_BYTES
                ),
            });
        }
        let parsed: Self = serde_json::from_slice(bytes)
            .map_err(|e| DispatchError::Deserialization(e.to_string()))?;
        if parsed.version != ACTIVATION_PROTOCOL_VERSION {
            return Err(DispatchError::InvalidProtocolVersion {
                expected: ACTIVATION_PROTOCOL_VERSION,
                got: parsed.version,
            });
        }
        let paths = validate_selected_paths(&parsed.paths)?;
        Ok(Self {
            version: parsed.version,
            paths,
            source: parsed.source,
        })
    }

    /// Encodes this request as a 4-byte little-endian length-prefixed Named Pipe frame in one buffer.
    pub fn encode_pipe_frame(&self) -> Result<Vec<u8>, DispatchError> {
        let mut frame = Vec::with_capacity(128);
        frame.extend_from_slice(&[0u8; 4]);
        serde_json::to_writer(&mut frame, self)
            .map_err(|e| DispatchError::Serialization(e.to_string()))?;
        let payload_len = frame.len() - 4;
        if payload_len > MAX_ACTIVATION_FRAME_BYTES {
            return Err(DispatchError::InvalidFrame {
                reason: format!(
                    "serialized payload {payload_len} bytes exceeds max {MAX_ACTIVATION_FRAME_BYTES}"
                ),
            });
        }
        let len_u32 = u32::try_from(payload_len).map_err(|_| DispatchError::InvalidFrame {
            reason: "payload length overflowed u32".into(),
        })?;
        frame[..4].copy_from_slice(&len_u32.to_le_bytes());
        Ok(frame)
    }

    /// Decodes and validates a 4-byte little-endian length-prefixed Named Pipe frame.
    pub fn decode_pipe_frame(frame: &[u8]) -> Result<Self, DispatchError> {
        if frame.len() < 4 {
            return Err(DispatchError::InvalidFrame {
                reason: "frame shorter than 4-byte length prefix".into(),
            });
        }
        let declared_len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        if declared_len == 0 || declared_len > MAX_ACTIVATION_FRAME_BYTES {
            return Err(DispatchError::InvalidFrame {
                reason: format!(
                    "declared frame length {declared_len} outside 1..={MAX_ACTIVATION_FRAME_BYTES}"
                ),
            });
        }
        let payload = &frame[4..];
        if payload.len() != declared_len {
            return Err(DispatchError::InvalidFrame {
                reason: format!(
                    "frame length mismatch: header declared {declared_len} bytes, got {}",
                    payload.len()
                ),
            });
        }
        Self::from_json_bytes(payload)
    }
}

/// Resolves the local activation manifest directory, rejecting empty, NUL-containing, or UNC
/// paths so a tampered environment variable can never redirect manifest writes to an SMB share.
pub fn resolve_activation_manifest_dir(
    local_app_data: Option<&str>,
    fallback_temp_dir: &Path,
) -> PathBuf {
    if let Some(base) = local_app_data.map(str::trim)
        && !base.is_empty()
        && !base.contains('\0')
        && !base.starts_with(r"\\")
        && !base.starts_with("//")
    {
        return PathBuf::from(base).join("JustDrop").join("Activation");
    }
    fallback_temp_dir.join("JustDrop-Activation")
}

/// Opportunistically removes orphaned `justdrop-send-*.json` files older than `max_age`
/// (bounded to [`MAX_STALE_MANIFEST_SCAN`] entries so File Explorer is never stalled).
pub fn prune_stale_manifests(base_dir: &Path, max_age: Duration) {
    let Ok(entries) = fs::read_dir(base_dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.take(MAX_STALE_MANIFEST_SCAN).flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with("justdrop-send-") || !name.ends_with(".json") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
            && let Ok(modified) = meta.modified()
            && now.duration_since(modified).is_ok_and(|age| age >= max_age)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Writes a [`ShellSendRequest`] to a newly created unique JSON manifest file inside `base_dir`.
///
/// Uses `create_new(true)` so pre-existing files or symlinks at the target path are never overwritten.
pub fn write_temp_manifest(
    request: &ShellSendRequest,
    base_dir: &Path,
) -> Result<PathBuf, DispatchError> {
    fs::create_dir_all(base_dir).map_err(|e| {
        DispatchError::Io(format!(
            "create manifest directory {}: {e}",
            base_dir.display()
        ))
    })?;
    prune_stale_manifests(base_dir, STALE_MANIFEST_MAX_AGE);

    let payload = request.to_json_bytes()?;
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for _ in 0..16 {
        let seq = MANIFEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let file_name = format!("justdrop-send-{pid}-{nanos}-{seq}.json");
        let path = base_dir.join(file_name);

        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(&payload).and_then(|()| file.flush()) {
                    let _ = fs::remove_file(&path);
                    return Err(DispatchError::Io(format!(
                        "write manifest {}: {err}",
                        path.display()
                    )));
                }
                return Ok(path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(DispatchError::Io(format!(
                    "create manifest {}: {err}",
                    path.display()
                )));
            }
        }
    }

    Err(DispatchError::Io(
        "failed to allocate unique activation manifest filename after retries".into(),
    ))
}

/// Formats the direct `CreateProcessW` command line for cold-starting `JustDrop.App.exe`.
///
/// Rejects NUL bytes, double quotes, and CR/LF characters to prevent command-line argument injection.
pub fn format_cold_start_command_line(
    app_exe: &str,
    manifest_path: &str,
) -> Result<String, DispatchError> {
    if app_exe.is_empty() || app_exe.contains(['\0', '"', '\r', '\n']) || app_exe.ends_with('\\') {
        return Err(DispatchError::UnsafeCommandLineArg { arg: "app_exe" });
    }
    if manifest_path.is_empty()
        || manifest_path.contains(['\0', '"', '\r', '\n'])
        || manifest_path.ends_with('\\')
    {
        return Err(DispatchError::UnsafeCommandLineArg {
            arg: "manifest_path",
        });
    }
    Ok(format!("\"{app_exe}\" --send-manifest \"{manifest_path}\""))
}

/// Windows Named Pipe client and direct `CreateProcessW` cold-start dispatcher.
#[cfg(windows)]
pub mod windows_dispatch {
    use super::{
        ACTIVATION_PIPE_MAX_ATTEMPTS, ACTIVATION_PIPE_PATH, DispatchError, ShellSendRequest,
        activation_pipe_retry_delay_ms, format_cold_start_command_line,
        resolve_activation_manifest_dir, write_temp_manifest,
    };
    use crate::com::{current_local_app_data, encode_wide_nul};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_PIPE_BUSY, GENERIC_WRITE,
        HANDLE, INVALID_HANDLE_VALUE, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;
    use windows::Win32::System::Threading::{
        CreateProcessW, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::core::{PCWSTR, PWSTR};

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is an exclusively owned valid Win32 handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = INVALID_HANDLE_VALUE;
            }
        }
    }

    fn write_all_handle(handle: HANDLE, mut bytes: &[u8]) -> Result<(), DispatchError> {
        while !bytes.is_empty() {
            let mut written: u32 = 0;
            // SAFETY: `handle` is open for write and `bytes` is a valid readable slice.
            unsafe { WriteFile(handle, Some(bytes), Some(&mut written), None) }
                .map_err(|e| DispatchError::Io(format!("WriteFile to activation pipe: {e}")))?;
            if written == 0 {
                return Err(DispatchError::Io(
                    "WriteFile to activation pipe wrote 0 bytes".into(),
                ));
            }
            bytes = &bytes[written as usize..];
        }
        Ok(())
    }

    /// Sends `request` to a running `JustDrop.App` instance over `\\.\pipe\JustDrop.App.Activation.v1`,
    /// retrying briefly with backoff on `ERROR_PIPE_BUSY` or transient listener rotation.
    pub fn send_via_activation_pipe(request: &ShellSendRequest) -> Result<(), DispatchError> {
        let frame = request.encode_pipe_frame()?;
        let pipe_wide = encode_wide_nul(ACTIVATION_PIPE_PATH);
        let sqos_flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

        let mut last_err = None;
        for attempt in 0..ACTIVATION_PIPE_MAX_ATTEMPTS {
            // SAFETY: `pipe_wide` is NUL-terminated UTF-16. `SECURITY_IDENTIFICATION` prevents a
            // malicious pipe squatter from impersonating the Explorer user token.
            let open_res = unsafe {
                CreateFileW(
                    PCWSTR(pipe_wide.as_ptr()),
                    GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    sqos_flags,
                    None,
                )
            };

            match open_res {
                Ok(raw_handle) => {
                    let handle = OwnedHandle(raw_handle);
                    write_all_handle(handle.0, &frame)?;

                    // SAFETY: `handle.0` is a valid open Named Pipe handle.
                    unsafe {
                        let _ = FlushFileBuffers(handle.0);
                    }

                    return Ok(());
                }
                Err(err) => {
                    let win32_code = WIN32_ERROR::from_error(&err).map_or(0, |e| e.0);
                    let formatted = format!("CreateFileW({ACTIVATION_PIPE_PATH}): {err}");
                    last_err = Some(formatted);

                    if let Some(delay_ms) = activation_pipe_retry_delay_ms(attempt, win32_code) {
                        if win32_code == ERROR_PIPE_BUSY.0 {
                            // SAFETY: `pipe_wide` is a valid NUL-terminated UTF-16 pipe path.
                            let waited = unsafe {
                                WaitNamedPipeW(PCWSTR(pipe_wide.as_ptr()), delay_ms as u32)
                            };
                            if !waited.as_bool() {
                                std::thread::sleep(Duration::from_millis(delay_ms.min(50)));
                            }
                        } else {
                            std::thread::sleep(Duration::from_millis(delay_ms));
                        }
                        continue;
                    }
                    break;
                }
            }
        }

        Err(DispatchError::Io(last_err.unwrap_or_else(|| {
            format!("CreateFileW({ACTIVATION_PIPE_PATH}): failed")
        })))
    }

    fn activation_manifest_dir() -> PathBuf {
        resolve_activation_manifest_dir(current_local_app_data().as_deref(), &std::env::temp_dir())
    }

    /// Spawns `JustDrop.App.exe --send-manifest "<temp-json>"` directly via `CreateProcessW`.
    ///
    /// Never invokes `cmd.exe`, never uses `ShellExecuteW`, and never passes raw selected file
    /// paths on the process command line.
    pub fn spawn_app_with_manifest(
        app_exe: &Path,
        request: &ShellSendRequest,
    ) -> Result<(), DispatchError> {
        if !app_exe.is_file() {
            return Err(DispatchError::AppExecutableNotFound {
                path: app_exe.display().to_string(),
            });
        }

        let manifest_dir = activation_manifest_dir();
        let manifest_path = write_temp_manifest(request, &manifest_dir)?;

        let app_exe_str = app_exe.to_string_lossy();
        let manifest_str = manifest_path.to_string_lossy();
        let cmd_line = match format_cold_start_command_line(&app_exe_str, &manifest_str) {
            Ok(line) => line,
            Err(err) => {
                let _ = std::fs::remove_file(&manifest_path);
                return Err(err);
            }
        };

        let app_wide = encode_wide_nul(&app_exe_str);
        let mut cmd_wide = encode_wide_nul(&cmd_line);
        let working_dir_wide = app_exe
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| encode_wide_nul(&p.to_string_lossy()));

        let startup_info = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut process_info = PROCESS_INFORMATION::default();

        // SAFETY: `app_wide`, `cmd_wide` (mutable as required by `CreateProcessW`), and
        // `working_dir_wide` are NUL-terminated UTF-16 buffers valid for the duration of the call.
        let spawn_result = unsafe {
            CreateProcessW(
                PCWSTR(app_wide.as_ptr()),
                Some(PWSTR(cmd_wide.as_mut_ptr())),
                None,
                None,
                false,
                PROCESS_CREATION_FLAGS(0),
                None,
                working_dir_wide
                    .as_ref()
                    .map_or(PCWSTR::null(), |buf| PCWSTR(buf.as_ptr())),
                &startup_info,
                &mut process_info,
            )
        };

        if let Err(err) = spawn_result {
            let _ = std::fs::remove_file(&manifest_path);
            if err.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                || err.code() == ERROR_PATH_NOT_FOUND.to_hresult()
            {
                return Err(DispatchError::AppExecutableNotFound {
                    path: app_exe.display().to_string(),
                });
            }
            return Err(DispatchError::Io(format!(
                "CreateProcessW({}): {err}",
                app_exe.display()
            )));
        }

        // Close immediately so Explorer does not hold handles to the spawned UI process.
        let _proc_handle = OwnedHandle(process_info.hProcess);
        let _thread_handle = OwnedHandle(process_info.hThread);
        Ok(())
    }

    /// Dispatches a validated [`ShellSendRequest`] to `JustDrop.App`.
    ///
    /// First attempts single-instance Named Pipe activation (retrying transiently with
    /// `WaitNamedPipeW` / progressive backoff on `ERROR_PIPE_BUSY` or listener rotation); if no
    /// running tray instance is listening, falls back to launching
    /// `JustDrop.App.exe --send-manifest "<temp-json>"`.
    pub fn dispatch_shell_send(
        app_exe: &Path,
        request: &ShellSendRequest,
    ) -> Result<(), DispatchError> {
        match send_via_activation_pipe(request) {
            Ok(()) => Ok(()),
            Err(pipe_err) => match spawn_app_with_manifest(app_exe, request) {
                Ok(()) => Ok(()),
                Err(DispatchError::AppExecutableNotFound { path }) => {
                    Err(DispatchError::AppExecutableNotFound { path })
                }
                Err(spawn_err) => Err(DispatchError::ActivationFailed {
                    pipe_error: pipe_err.to_string(),
                    spawn_error: spawn_err.to_string(),
                }),
            },
        }
    }
}
