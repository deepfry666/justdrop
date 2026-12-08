//! Cross-platform strict Windows-safe path sanitization, archive entry validation,
//! receive quotas, collision naming, and Live Photo pair detection.
//!
//! Every Windows security rule (reserved device names, NTFS Alternate Data Streams,
//! trailing dots/spaces, backslashes, UNC/drive prefixes, Unicode bidi overrides,
//! control characters) is enforced unconditionally on **all** operating systems so
//! hardware-free CI on macOS and Linux exercises the exact Windows threat model.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// POSIX file-type bitmask (`S_IFMT`) used in `cpio` archive headers.
pub const CPIO_MODE_TYPE_MASK: u32 = 0o170_000;
/// POSIX regular file mode (`S_IFREG`).
pub const CPIO_MODE_REGULAR: u32 = 0o100_000;
/// POSIX directory mode (`S_IFDIR`).
pub const CPIO_MODE_DIR: u32 = 0o040_000;
/// POSIX symbolic link mode (`S_IFLNK`).
pub const CPIO_MODE_SYMLINK: u32 = 0o120_000;
/// POSIX FIFO/named pipe mode (`S_IFIFO`).
pub const CPIO_MODE_FIFO: u32 = 0o010_000;
/// POSIX character device mode (`S_IFCHR`).
pub const CPIO_MODE_CHARDEV: u32 = 0o020_000;
/// POSIX block device mode (`S_IFBLK`).
pub const CPIO_MODE_BLOCKDEV: u32 = 0o060_000;
/// POSIX socket mode (`S_IFSOCK`).
pub const CPIO_MODE_SOCKET: u32 = 0o140_000;

/// Configurable resource and path safety quotas for an incoming AirDrop transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveLimits {
    /// Maximum number of files + directories permitted in a single transfer.
    pub max_files: usize,
    /// Maximum aggregate uncompressed byte count across all files in a transfer.
    pub max_total_bytes: u64,
    /// Maximum byte size permitted for any single received file.
    pub max_file_bytes: u64,
    /// Maximum directory nesting depth (number of path components).
    pub max_path_depth: usize,
    /// Maximum UTF-16 code-unit length of a normalized relative path.
    pub max_path_len: usize,
    /// Maximum UTF-16 code-unit length of any single path component.
    pub max_component_len: usize,
}

impl Default for ReceiveLimits {
    fn default() -> Self {
        Self {
            max_files: 4096,
            max_total_bytes: 16 * 1024 * 1024 * 1024, // 16 GiB
            max_file_bytes: 8 * 1024 * 1024 * 1024,   // 8 GiB
            max_path_depth: 32,
            max_path_len: 240,
            max_component_len: 200,
        }
    }
}

/// A strictly validated, cross-platform Windows-safe relative path.
///
/// Guaranteed invariants:
/// - Contains at least one component and at most `limits.max_path_depth`.
/// - No component is empty, `.`, or `..`.
/// - No root prefix, UNC prefix, drive letter, backslash, or NTFS ADS (`:`).
/// - No control characters or Unicode bidirectional override/embedding/isolate chars.
/// - No Windows illegal filename characters (`< > : " / \ | ? *`).
/// - No Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0-9`, `LPT0-9`,
///   superscript variants, `CONIN$`, `CONOUT$`) with or without extensions.
/// - No component ends with a trailing `.` or ASCII space.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SafeRelPath {
    components: Vec<String>,
}

impl SafeRelPath {
    /// Returns the validated path components.
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// Returns the top-level entry name (first component).
    pub fn top_level(&self) -> &str {
        &self.components[0]
    }

    /// Returns the final filename component.
    pub fn file_name(&self) -> &str {
        self.components
            .last()
            .expect("SafeRelPath always has at least one component")
    }

    /// Returns the number of path components.
    pub fn depth(&self) -> usize {
        self.components.len()
    }

    /// Converts this validated relative path into a [`PathBuf`] relative to a base directory.
    pub fn to_relative_path_buf(&self) -> PathBuf {
        let mut pb = PathBuf::new();
        for c in &self.components {
            pb.push(c);
        }
        pb
    }

    /// Joins this validated relative path onto `base`.
    pub fn join_onto(&self, base: &Path) -> PathBuf {
        let mut pb = base.to_path_buf();
        for c in &self.components {
            pb.push(c);
        }
        pb
    }

    /// Returns the normalized slash-separated representation (e.g. `"Album/IMG_0001.HEIC"`).
    pub fn as_unix_string(&self) -> String {
        self.components.join("/")
    }
}

impl fmt::Display for SafeRelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_unix_string())
    }
}

/// Classification of a validated `cpio` archive entry mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeEntryKind {
    /// Plain regular file with `nlink <= 1`.
    RegularFile,
    /// Directory.
    Directory,
}

/// Validates a `cpio` entry's POSIX `mode` and `nlink` fields.
///
/// Rejects symlinks, hardlinks (`nlink > 1` on regular files), FIFOs, sockets,
/// and character/block device nodes.
pub fn validate_cpio_entry_mode(mode: u32, nlink: u32) -> Result<SafeEntryKind> {
    let ftype = mode & CPIO_MODE_TYPE_MASK;
    match ftype {
        CPIO_MODE_REGULAR => {
            if nlink > 1 {
                return Err(CoreError::UnsupportedEntryType {
                    kind: format!("hardlink (nlink={nlink})"),
                });
            }
            Ok(SafeEntryKind::RegularFile)
        }
        CPIO_MODE_DIR => Ok(SafeEntryKind::Directory),
        CPIO_MODE_SYMLINK => Err(CoreError::UnsupportedEntryType {
            kind: "symlink".to_string(),
        }),
        CPIO_MODE_FIFO => Err(CoreError::UnsupportedEntryType {
            kind: "fifo".to_string(),
        }),
        CPIO_MODE_CHARDEV => Err(CoreError::UnsupportedEntryType {
            kind: "char-device".to_string(),
        }),
        CPIO_MODE_BLOCKDEV => Err(CoreError::UnsupportedEntryType {
            kind: "block-device".to_string(),
        }),
        CPIO_MODE_SOCKET => Err(CoreError::UnsupportedEntryType {
            kind: "socket".to_string(),
        }),
        other => Err(CoreError::UnsupportedEntryType {
            kind: format!("unknown-mode-0o{:o}", other),
        }),
    }
}

/// Validates and sanitizes an untrusted relative path (e.g. from an AirDrop `/Ask`
/// offer or `cpio` archive header) into a cross-platform Windows-safe [`SafeRelPath`].
///
/// Hard security rejections (never sanitized):
/// - Empty path, `.`, `..`, empty path segments (`a//b`), leading/trailing slashes.
/// - NUL (`\0`) bytes.
/// - Rooted paths (`/`), UNC/network prefixes (`\\`, `//`), backslash separators (`\`),
///   or Windows drive-letter prefixes (`C:foo`, `C:/foo`, `./C:/foo`).
/// - Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0-9`, `LPT0-9`, etc.).
/// - Depth or UTF-16 length limits exceeding [`ReceiveLimits`].
///
/// Deterministic safe sanitization (so valid macOS/iOS filenames are preserved rather than
/// rejected outright):
/// - Windows-illegal filename characters (`:`, `<`, `>`, `"`, `|`, `?`, `*`), non-NUL control
///   characters, and Unicode bidirectional override/isolate/ALM marks are replaced with `'_'`.
/// - Trailing dots (`.`) and ASCII spaces (` `) on any component are replaced with `'_'`.
pub fn sanitize_relative_path(raw: &str, limits: &ReceiveLimits) -> Result<SafeRelPath> {
    if raw.is_empty() {
        return Err(CoreError::PathTraversal {
            reason: "empty path".to_string(),
        });
    }

    // Hard-reject NUL bytes immediately.
    if raw.contains('\0') {
        return Err(CoreError::InvalidFilename {
            reason: "NUL byte in path".to_string(),
        });
    }

    // Reject UNC paths, Windows extended device prefixes, or any backslash separator.
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Err(CoreError::PathTraversal {
            reason: "UNC or network path prefix".to_string(),
        });
    }
    if raw.contains('\\') {
        return Err(CoreError::PathTraversal {
            reason: "backslash separator not permitted".to_string(),
        });
    }
    if raw.starts_with('/') {
        return Err(CoreError::PathTraversal {
            reason: "absolute rooted path".to_string(),
        });
    }

    // Strip a single standard AirDrop/cpio `./` prefix (e.g., `./IMG_0001.HEIC`) BEFORE
    // checking Windows drive-letter prefixes so `./C:/foo` is rejected identically to `C:/foo`.
    let stripped = raw.strip_prefix("./").unwrap_or(raw);
    if stripped.is_empty() || stripped == "." {
        return Err(CoreError::PathTraversal {
            reason: "root or current-directory reference".to_string(),
        });
    }
    if stripped.starts_with('/') || stripped.ends_with('/') {
        return Err(CoreError::PathTraversal {
            reason: "leading or trailing slash".to_string(),
        });
    }
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CoreError::PathTraversal {
            reason: "Windows drive-letter prefix".to_string(),
        });
    }

    let mut components = Vec::new();
    let mut total_utf16_len: usize = 0;
    for comp in stripped.split('/') {
        let sanitized = sanitize_component(comp, limits)?;
        if !components.is_empty() {
            total_utf16_len += 1; // '/' separator
        }
        total_utf16_len += sanitized.encode_utf16().count();
        components.push(sanitized);
    }

    if components.len() > limits.max_path_depth {
        return Err(CoreError::LimitExceeded {
            limit: "max_path_depth",
            actual: components.len() as u64,
            max: limits.max_path_depth as u64,
        });
    }

    if total_utf16_len > limits.max_path_len {
        return Err(CoreError::LimitExceeded {
            limit: "max_path_len",
            actual: total_utf16_len as u64,
            max: limits.max_path_len as u64,
        });
    }

    Ok(SafeRelPath { components })
}

/// Deterministically sanitizes a single path component for Windows compatibility.
///
/// Rejects traversal segments (`""`, `"."`, `".."`), path separators, NUL bytes, Windows
/// reserved DOS device names, and components exceeding `limits.max_component_len` UTF-16
/// code units. Replaces Windows-forbidden characters (`:`, `<`, `>`, `"`, `|`, `?`, `*`),
/// non-NUL control characters, Unicode bidi marks, and trailing dots/spaces with `'_'`.
pub fn sanitize_component(component: &str, limits: &ReceiveLimits) -> Result<String> {
    if component.is_empty() {
        return Err(CoreError::PathTraversal {
            reason: "empty path component".to_string(),
        });
    }
    if component == "." || component == ".." {
        return Err(CoreError::PathTraversal {
            reason: "dot-segment traversal component".to_string(),
        });
    }

    let mut sanitized = String::with_capacity(component.len());
    for ch in component.chars() {
        if ch == '\0' {
            return Err(CoreError::InvalidFilename {
                reason: "NUL byte in component".to_string(),
            });
        }
        if ch == '/' || ch == '\\' {
            return Err(CoreError::PathTraversal {
                reason: "path separator inside component".to_string(),
            });
        }
        if ch.is_control()
            || is_bidi_override(ch)
            || matches!(ch, ':' | '<' | '>' | '"' | '|' | '?' | '*')
        {
            sanitized.push('_');
        } else {
            sanitized.push(ch);
        }
    }

    // Replace trailing dots and ASCII spaces deterministically with '_' (Windows silently
    // strips trailing '.' and ' ', which can cause extension spoofing or broken paths).
    let trimmed_len = sanitized.trim_end_matches(['.', ' ']).len();
    if trimmed_len < sanitized.len() {
        let trailing_count = sanitized[trimmed_len..].chars().count();
        sanitized.truncate(trimmed_len);
        for _ in 0..trailing_count {
            sanitized.push('_');
        }
    }

    if is_windows_reserved_device_name(&sanitized) {
        return Err(CoreError::ReservedDeviceName {
            component: sanitized.escape_default().to_string(),
        });
    }

    let utf16_len = sanitized.encode_utf16().count();
    if utf16_len > limits.max_component_len {
        return Err(CoreError::LimitExceeded {
            limit: "max_component_len",
            actual: utf16_len as u64,
            max: limits.max_component_len as u64,
        });
    }

    Ok(sanitized)
}

/// Strictly sanitizes a single untrusted path component by rejecting control/bidi characters,
/// replacing Windows-forbidden punctuation (`: < > " | ? *`) with `_`, and trimming trailing
/// dots and ASCII spaces.
pub fn sanitize_component_for_windows(component: &str, limits: &ReceiveLimits) -> Result<String> {
    if component.is_empty() {
        return Err(CoreError::PathTraversal {
            reason: "empty path component".to_string(),
        });
    }
    if component == "." || component == ".." {
        return Err(CoreError::PathTraversal {
            reason: "dot-segment traversal component".to_string(),
        });
    }

    for ch in component.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(CoreError::InvalidFilename {
                reason: "control character in component".to_string(),
            });
        }
        if is_bidi_override(ch) {
            return Err(CoreError::InvalidFilename {
                reason: "Unicode bidirectional override/isolate character in component".to_string(),
            });
        }
        if ch == '/' || ch == '\\' {
            return Err(CoreError::PathTraversal {
                reason: "path separator in component".to_string(),
            });
        }
    }

    if is_windows_reserved_device_name(component) {
        return Err(CoreError::ReservedDeviceName {
            component: component.escape_default().to_string(),
        });
    }

    let replaced: String = component
        .chars()
        .map(|ch| match ch {
            ':' | '<' | '>' | '"' | '|' | '?' | '*' => '_',
            other => other,
        })
        .collect();
    let trimmed = replaced.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(CoreError::InvalidFilename {
            reason: "component becomes empty or dot-segment after stripping trailing dots/spaces"
                .to_string(),
        });
    }
    if is_windows_reserved_device_name(trimmed) {
        return Err(CoreError::ReservedDeviceName {
            component: trimmed.escape_default().to_string(),
        });
    }

    validate_component(trimmed, limits)?;
    Ok(trimmed.to_string())
}

/// Strictly validates a single path component against cross-platform Windows-safe filename rules
/// without modifying the input (used for service-confined paths and strict invariant checks).
pub fn validate_component(component: &str, limits: &ReceiveLimits) -> Result<()> {
    if component.is_empty() {
        return Err(CoreError::PathTraversal {
            reason: "empty path component".to_string(),
        });
    }
    if component == "." || component == ".." {
        return Err(CoreError::PathTraversal {
            reason: "dot-segment traversal component".to_string(),
        });
    }
    let utf16_len = component.encode_utf16().count();
    if utf16_len > limits.max_component_len {
        return Err(CoreError::LimitExceeded {
            limit: "max_component_len",
            actual: utf16_len as u64,
            max: limits.max_component_len as u64,
        });
    }

    for ch in component.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(CoreError::InvalidFilename {
                reason: "control character in component".to_string(),
            });
        }
        if is_bidi_override(ch) {
            return Err(CoreError::InvalidFilename {
                reason: "Unicode bidirectional override/isolate character in component".to_string(),
            });
        }
        if ch == ':' {
            return Err(CoreError::AlternateDataStream);
        }
        if matches!(ch, '<' | '>' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return Err(CoreError::InvalidFilename {
                reason: format!("Windows-forbidden character '{ch}'"),
            });
        }
    }

    if component.ends_with('.') || component.ends_with(' ') {
        return Err(CoreError::InvalidFilename {
            reason: "trailing dot or space in component".to_string(),
        });
    }

    if is_windows_reserved_device_name(component) {
        return Err(CoreError::ReservedDeviceName {
            component: component.escape_default().to_string(),
        });
    }

    Ok(())
}

/// Returns `true` for Unicode bidirectional embedding, override, and isolate control characters
/// commonly abused to spoof file extensions (e.g. `photo\u{202E}gpj.exe`).
pub const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' // Arabic Letter Mark
            | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
            | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
    )
}

/// Returns `true` if `component` is a Windows reserved DOS device name (with or without
/// extensions or trailing spaces before the extension).
pub fn is_windows_reserved_device_name(component: &str) -> bool {
    // Windows strips everything from the first '.' onward and trims trailing spaces
    // on the base stem when resolving DOS device names.
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();

    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }

    if let Some(suffix) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    {
        if suffix.len() == 1 && suffix.as_bytes()[0].is_ascii_digit() {
            return true;
        }
        // Windows also treats superscript digits ¹ (U+00B9), ² (U+00B2), ³ (U+00B3)
        // as COM1/2/3 and LPT1/2/3 in legacy DOS device resolution.
        if matches!(suffix, "\u{00B9}" | "\u{00B2}" | "\u{00B3}") {
            return true;
        }
    }

    false
}

/// Generates a Windows Explorer-style collision filename: `photo.heic` -> `photo (1).heic`,
/// `README` -> `README (1)`, `.hidden` -> `.hidden (1)`.
pub fn collision_name(name: &str, index: u32) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{} ({index}){}", &name[..dot], &name[dot..]),
        _ => format!("{name} ({index})"),
    }
}

/// Directory-aware collision naming:
/// - For directories (`is_dir == true`), always appends ` ({index})` at the end so versioned
///   folder names like `Release 2.0` become `Release 2.0 (1)` rather than `Release 2 (1).0`.
/// - For regular files (`is_dir == false`), delegates to [`collision_name`].
pub fn collision_name_for_kind(name: &str, index: u32, is_dir: bool) -> String {
    if is_dir {
        format!("{name} ({index})")
    } else {
        collision_name(name, index)
    }
}

/// A detected Apple Live Photo pair consisting of a still image (`.HEIC`/`.JPG`/`.JPEG`)
/// and its companion motion clip (`.MOV`) sharing the same parent directory and stem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivePhotoPair {
    /// Shared file stem (e.g. `"IMG_0049"`).
    pub stem: String,
    /// Path to the still image (`.HEIC`, `.JPG`, or `.JPEG`).
    pub image_path: PathBuf,
    /// Path to the companion video (`.MOV`).
    pub video_path: PathBuf,
}

/// Scans a list of committed file paths and identifies paired Apple Live Photos
/// (matching `(parent_dir, case-insensitive stem)` with still image + `.MOV`).
pub fn detect_live_photo_pairs(paths: &[PathBuf]) -> Vec<LivePhotoPair> {
    #[derive(Default)]
    struct Bucket {
        stem: String,
        image: Option<PathBuf>,
        video: Option<PathBuf>,
    }

    let mut buckets: BTreeMap<(PathBuf, String), Bucket> = BTreeMap::new();

    for path in paths {
        let Some(stem_os) = path.file_stem() else {
            continue;
        };
        let Some(ext_os) = path.extension() else {
            continue;
        };
        let Some(stem) = stem_os.to_str() else {
            continue;
        };
        let Some(ext) = ext_os.to_str() else {
            continue;
        };
        let parent = path.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
        let ext_lower = ext.to_ascii_lowercase();
        let key = (parent, stem.to_ascii_lowercase());

        if matches!(ext_lower.as_str(), "heic" | "heif" | "jpg" | "jpeg") {
            let entry = buckets.entry(key).or_insert_with(|| Bucket {
                stem: stem.to_string(),
                ..Default::default()
            });
            if entry.image.is_none() {
                entry.image = Some(path.clone());
            }
        } else if ext_lower == "mov" {
            let entry = buckets.entry(key).or_insert_with(|| Bucket {
                stem: stem.to_string(),
                ..Default::default()
            });
            if entry.video.is_none() {
                entry.video = Some(path.clone());
            }
        }
    }

    buckets
        .into_values()
        .filter_map(|b| match (b.image, b.video) {
            (Some(image_path), Some(video_path)) => Some(LivePhotoPair {
                stem: b.stem,
                image_path,
                video_path,
            }),
            _ => None,
        })
        .collect()
}
