//! M4 lightweight auto-updater for JustDrop: release channels (`Stable` / `Preview`),
//! SemVer 2.0 comparison, strict SHA-256 artifact verification, and idle-only install guard.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Current schema version for `update-manifest.json`.
pub const UPDATE_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Minimum supported Windows 10 build (Windows 10 2004).
pub const DEFAULT_MIN_WINDOWS_BUILD: u32 = 19041;

/// Current JustDrop package version compiled into this binary.
pub const CURRENT_APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Release track subscribed to by the JustDrop auto-updater.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    /// Production stable releases only (non-prerelease versions on the `stable` track).
    #[default]
    Stable,
    /// Preview / alpha / beta releases as well as stable releases.
    Preview,
}

impl UpdateChannel {
    /// Returns the lowercase wire representation (`"stable"` or `"preview"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Preview => "preview",
        }
    }

    /// Returns `true` if this subscriber channel accepts a manifest published on `manifest_channel`.
    pub const fn accepts(self, manifest_channel: Self) -> bool {
        match self {
            Self::Stable => matches!(manifest_channel, Self::Stable),
            Self::Preview => true,
        }
    }
}

impl fmt::Display for UpdateChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors produced during update manifest parsing, verification, or install gating.
#[derive(Debug, Error)]
pub enum UpdateError {
    /// Version string is not a valid SemVer 2.0 triple (`MAJOR.MINOR.PATCH[-prerelease][+build]`).
    #[error("invalid semantic version '{input}': {reason}")]
    InvalidSemVer {
        /// Original version string.
        input: String,
        /// Parsing failure detail.
        reason: String,
    },

    /// Update manifest failed schema, URL, or digest format validation.
    #[error("invalid update manifest: {reason}")]
    InvalidManifest {
        /// Validation failure detail.
        reason: String,
    },

    /// Downloaded artifact size did not match the manifest's `size_bytes`.
    #[error("update artifact size mismatch: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        /// Expected byte length declared in the manifest.
        expected: u64,
        /// Actual byte length observed on disk.
        actual: u64,
    },

    /// Downloaded artifact SHA-256 digest did not match the manifest's `sha256`.
    #[error("update artifact SHA-256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch {
        /// Expected lowercase hex SHA-256 digest from manifest.
        expected: String,
        /// Computed lowercase hex SHA-256 digest of the downloaded file.
        actual: String,
    },

    /// Install was refused because one or more AirDrop transfers are currently active.
    #[error(
        "refusing update install while {active_transfers} AirDrop transfer(s) are active; retry when idle"
    )]
    TransferInProgress {
        /// Count of active or pending AirDrop transfers blocking installation.
        active_transfers: usize,
    },

    /// Manifest does not represent an upgrade for the current version/channel.
    #[error("update not applicable: {reason}")]
    NotApplicable {
        /// Explanation (e.g. already up to date or channel mismatch).
        reason: String,
    },

    /// Filesystem I/O error reading a manifest or artifact file.
    #[error("update I/O error ({context}): {source}")]
    Io {
        /// Context describing the failing operation.
        context: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON parse error loading `update-manifest.json`.
    #[error("failed to parse update manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Convenience result alias for updater operations.
pub type UpdateResult<T> = std::result::Result<T, UpdateError>;

/// Parsed SemVer 2.0 version (`major.minor.patch[-pre][+build]`) with strict precedence ordering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    /// Major version component.
    pub major: u64,
    /// Minor version component.
    pub minor: u64,
    /// Patch version component.
    pub patch: u64,
    /// Dot-separated prerelease identifiers (empty for stable releases).
    pub prerelease: Vec<PreReleaseIdent>,
}

/// Single dot-separated SemVer 2.0 prerelease identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReleaseIdent {
    /// Pure ASCII numeric identifier (compared numerically).
    Numeric(u64),
    /// Alphanumeric identifier (compared lexically in ASCII order).
    AlphaNumeric(String),
}

impl Ord for PreReleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            // Per SemVer 2.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl SemVer {
    /// Parses a SemVer 2.0 version string (optionally prefixed with `'v'`).
    pub fn parse(input: &str) -> UpdateResult<Self> {
        let trimmed = input.trim();
        let without_v = trimmed.strip_prefix('v').unwrap_or(trimmed);
        if without_v.is_empty() {
            return Err(UpdateError::InvalidSemVer {
                input: input.to_string(),
                reason: "version string is empty".into(),
            });
        }

        // Strip optional build metadata (`+...`), which does not affect precedence.
        let (core_and_pre, _build) = match without_v.split_once('+') {
            Some((left, build)) => {
                if build.is_empty() {
                    return Err(UpdateError::InvalidSemVer {
                        input: input.to_string(),
                        reason: "empty build metadata after '+'".into(),
                    });
                }
                (left, Some(build))
            }
            None => (without_v, None),
        };

        let (core, pre_str) = match core_and_pre.split_once('-') {
            Some((left, pre)) => (left, Some(pre)),
            None => (core_and_pre, None),
        };

        let mut parts = core.split('.');
        let major = parse_semver_num(input, parts.next())?;
        let minor = parse_semver_num(input, parts.next())?;
        let patch = parse_semver_num(input, parts.next())?;
        if parts.next().is_some() {
            return Err(UpdateError::InvalidSemVer {
                input: input.to_string(),
                reason: "expected exactly three numeric core components".into(),
            });
        }

        let mut prerelease = Vec::new();
        if let Some(pre) = pre_str {
            if pre.is_empty() {
                return Err(UpdateError::InvalidSemVer {
                    input: input.to_string(),
                    reason: "empty prerelease section after '-'".into(),
                });
            }
            for ident in pre.split('.') {
                if ident.is_empty()
                    || !ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(UpdateError::InvalidSemVer {
                        input: input.to_string(),
                        reason: format!("invalid prerelease identifier '{ident}'"),
                    });
                }
                if ident.bytes().all(|b| b.is_ascii_digit()) {
                    let n = ident
                        .parse::<u64>()
                        .map_err(|_| UpdateError::InvalidSemVer {
                            input: input.to_string(),
                            reason: format!("numeric prerelease overflow in '{ident}'"),
                        })?;
                    prerelease.push(PreReleaseIdent::Numeric(n));
                } else {
                    prerelease.push(PreReleaseIdent::AlphaNumeric(ident.to_string()));
                }
            }
        }

        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    /// Returns `true` if this version carries a prerelease tag (e.g. `-alpha.1`, `-beta.2`).
    pub fn is_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }
}

fn parse_semver_num(full: &str, part: Option<&str>) -> UpdateResult<u64> {
    let raw = part.ok_or_else(|| UpdateError::InvalidSemVer {
        input: full.to_string(),
        reason: "missing MAJOR.MINOR.PATCH component".into(),
    })?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::InvalidSemVer {
            input: full.to_string(),
            reason: format!("non-numeric version component '{raw}'"),
        });
    }
    raw.parse::<u64>().map_err(|_| UpdateError::InvalidSemVer {
        input: full.to_string(),
        reason: format!("numeric overflow in '{raw}'"),
    })
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    // Per SemVer 2.0 §11.3: a normal release has HIGHER precedence than a prerelease.
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            f.write_str("-")?;
            for (idx, ident) in self.prerelease.iter().enumerate() {
                if idx > 0 {
                    f.write_str(".")?;
                }
                match ident {
                    PreReleaseIdent::Numeric(n) => write!(f, "{n}")?,
                    PreReleaseIdent::AlphaNumeric(s) => f.write_str(s)?,
                }
            }
        }
        Ok(())
    }
}

const fn default_manifest_schema_version() -> u32 {
    UPDATE_MANIFEST_SCHEMA_VERSION
}

const fn default_min_windows_build() -> u32 {
    DEFAULT_MIN_WINDOWS_BUILD
}

/// Signed/hashed release manifest (`update-manifest.json`) published by GitHub Releases CI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Manifest schema version (must be `1`).
    #[serde(default = "default_manifest_schema_version")]
    pub schema_version: u32,
    /// SemVer 2.0 version string (e.g. `"0.1.0-alpha.1"`, `"0.2.0"`).
    pub version: String,
    /// Release channel (`"stable"` or `"preview"`).
    pub channel: UpdateChannel,
    /// RFC-3339 UTC publication timestamp (e.g. `"2026-12-06T00:00:00Z"`).
    pub published_at_utc: String,
    /// Strict HTTPS URL to the installer package.
    pub download_url: String,
    /// Lowercase 64-character hex SHA-256 digest of the installer artifact.
    pub sha256: String,
    /// Exact artifact file size in bytes.
    pub size_bytes: u64,
    /// Minimum supported Windows build number (default `19041` / Windows 10 2004).
    #[serde(default = "default_min_windows_build")]
    pub min_windows_build: u32,
    /// English release notes summary.
    #[serde(default)]
    pub release_notes_en: String,
    /// Simplified Chinese release notes summary.
    #[serde(default)]
    pub release_notes_zh: String,
    /// Whether this release is flagged as a mandatory security/driver hotfix.
    #[serde(default)]
    pub mandatory: bool,
}

impl UpdateManifest {
    /// Loads and validates an [`UpdateManifest`] JSON file from disk.
    pub fn load_from_path(path: &Path) -> UpdateResult<Self> {
        let bytes = std::fs::read(path).map_err(|source| UpdateError::Io {
            context: format!("read update manifest {}", path.display()),
            source,
        })?;
        let manifest: Self = serde_json::from_slice(&bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Parses and validates an [`UpdateManifest`] from a JSON string.
    pub fn from_json_str(json: &str) -> UpdateResult<Self> {
        let manifest: Self = serde_json::from_str(json)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates manifest schema version, SemVer syntax, strict HTTPS URL, SHA-256 format, and size.
    pub fn validate(&self) -> UpdateResult<SemVer> {
        if self.schema_version != UPDATE_MANIFEST_SCHEMA_VERSION {
            return Err(UpdateError::InvalidManifest {
                reason: format!(
                    "unsupported update manifest schema_version {} (expected {UPDATE_MANIFEST_SCHEMA_VERSION})",
                    self.schema_version
                ),
            });
        }
        let parsed_ver = SemVer::parse(&self.version)?;
        if !self.download_url.starts_with("https://") || self.download_url.len() <= 8 {
            return Err(UpdateError::InvalidManifest {
                reason: "download_url must use https://".into(),
            });
        }
        if !is_valid_sha256_hex(&self.sha256) {
            return Err(UpdateError::InvalidManifest {
                reason: "sha256 must be a 64-character hexadecimal digest".into(),
            });
        }
        if self.size_bytes == 0 {
            return Err(UpdateError::InvalidManifest {
                reason: "size_bytes must be greater than zero".into(),
            });
        }
        if self.published_at_utc.trim().is_empty() {
            return Err(UpdateError::InvalidManifest {
                reason: "published_at_utc must not be empty".into(),
            });
        }
        Ok(parsed_ver)
    }
}

/// Structured result returned by [`AutoUpdater::check_manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    /// Currently installed version string.
    pub current_version: String,
    /// Subscribed update channel.
    pub channel: UpdateChannel,
    /// `true` when the manifest offers a valid newer version for `channel`.
    pub update_available: bool,
    /// Latest version string evaluated (manifest version if applicable, else `current_version`).
    pub latest_version: String,
    /// Matching [`UpdateManifest`] when `update_available == true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<UpdateManifest>,
    /// Human-readable decision explanation.
    pub reason: String,
}

/// Verified staged installer artifact cleared for execution only when idle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedUpdateArtifact {
    /// Target version verified for installation.
    pub version: String,
    /// Release channel of the artifact.
    pub channel: UpdateChannel,
    /// Local path to the verified installer file.
    pub artifact_path: PathBuf,
    /// Computed and verified lowercase hex SHA-256 digest.
    pub verified_sha256: String,
    /// Verified file size in bytes.
    pub verified_size_bytes: u64,
}

/// Lightweight M4 auto-updater enforcing channel policy, SemVer ordering, strict SHA-256
/// verification, and an idle-only install guard (never interrupts active AirDrop transfers).
#[derive(Debug, Clone)]
pub struct AutoUpdater {
    current_version: SemVer,
    channel: UpdateChannel,
    host_windows_build: Option<u32>,
}

impl AutoUpdater {
    /// Creates an [`AutoUpdater`] for the compiled package version (`CURRENT_APP_VERSION`).
    pub fn for_current_build(channel: UpdateChannel) -> UpdateResult<Self> {
        Self::new(CURRENT_APP_VERSION, channel)
    }

    /// Creates an [`AutoUpdater`] with an explicit `current_version` and target `channel`.
    pub fn new(current_version: &str, channel: UpdateChannel) -> UpdateResult<Self> {
        let parsed = SemVer::parse(current_version)?;
        Ok(Self {
            current_version: parsed,
            channel,
            host_windows_build: detect_host_windows_build(),
        })
    }

    /// Overrides the detected host Windows build number (useful for cross-platform tests).
    pub fn with_host_windows_build(mut self, host_windows_build: Option<u32>) -> Self {
        self.host_windows_build = host_windows_build;
        self
    }

    /// Returns the detected or overridden host Windows build number, if any.
    pub const fn host_windows_build(&self) -> Option<u32> {
        self.host_windows_build
    }

    /// Returns the parsed current version.
    pub const fn current_version(&self) -> &SemVer {
        &self.current_version
    }

    /// Returns the subscribed [`UpdateChannel`].
    pub const fn channel(&self) -> UpdateChannel {
        self.channel
    }

    /// Evaluates `manifest` against `self.current_version`, `self.channel`, and `min_windows_build`.
    pub fn check_manifest(&self, manifest: &UpdateManifest) -> UpdateResult<UpdateCheckResult> {
        self.check_manifest_for_build(manifest, self.host_windows_build)
    }

    /// Evaluates `manifest` against `self.current_version`, `self.channel`, and an explicit
    /// `host_windows_build` requirement (`SC-14`).
    pub fn check_manifest_for_build(
        &self,
        manifest: &UpdateManifest,
        host_windows_build: Option<u32>,
    ) -> UpdateResult<UpdateCheckResult> {
        let candidate_ver = manifest.validate()?;

        if !self.channel.accepts(manifest.channel) {
            return Ok(UpdateCheckResult {
                current_version: self.current_version.to_string(),
                channel: self.channel,
                update_available: false,
                latest_version: self.current_version.to_string(),
                manifest: None,
                reason: format!(
                    "manifest channel '{}' is skipped while subscribed to '{}'",
                    manifest.channel, self.channel
                ),
            });
        }

        if self.channel == UpdateChannel::Stable && candidate_ver.is_prerelease() {
            return Ok(UpdateCheckResult {
                current_version: self.current_version.to_string(),
                channel: self.channel,
                update_available: false,
                latest_version: self.current_version.to_string(),
                manifest: None,
                reason: format!(
                    "prerelease version '{}' is skipped on the stable channel",
                    manifest.version
                ),
            });
        }

        if let Some(host_build) = host_windows_build
            && host_build > 0
            && host_build < manifest.min_windows_build
        {
            return Ok(UpdateCheckResult {
                current_version: self.current_version.to_string(),
                channel: self.channel,
                update_available: false,
                latest_version: self.current_version.to_string(),
                manifest: None,
                reason: format!(
                    "update {} requires Windows build >= {} (current host build: {})",
                    manifest.version, manifest.min_windows_build, host_build
                ),
            });
        }

        if candidate_ver > self.current_version {
            Ok(UpdateCheckResult {
                current_version: self.current_version.to_string(),
                channel: self.channel,
                update_available: true,
                latest_version: manifest.version.clone(),
                manifest: Some(manifest.clone()),
                reason: format!(
                    "newer version {} available on {} channel (current: {})",
                    manifest.version, manifest.channel, self.current_version
                ),
            })
        } else {
            Ok(UpdateCheckResult {
                current_version: self.current_version.to_string(),
                channel: self.channel,
                update_available: false,
                latest_version: self.current_version.to_string(),
                manifest: None,
                reason: format!(
                    "already up to date (current: {}, manifest: {})",
                    self.current_version, manifest.version
                ),
            })
        }
    }

    /// Verifies that an update artifact is eligible, cryptographically matches `manifest.sha256`
    /// and `manifest.size_bytes`, AND that zero AirDrop transfers are currently active
    /// (**idle-only install guard**).
    ///
    /// Returns [`UpdateError::TransferInProgress`] if `active_transfers > 0`, ensuring updates
    /// never interrupt an active or pending transfer.
    pub fn verify_ready_to_install(
        &self,
        manifest: &UpdateManifest,
        artifact_path: &Path,
        active_transfers: usize,
    ) -> UpdateResult<VerifiedUpdateArtifact> {
        // 1. Enforce strict idle-only guard before touching installer execution.
        if active_transfers > 0 {
            return Err(UpdateError::TransferInProgress { active_transfers });
        }

        // 2. Validate manifest eligibility (channel + strictly newer SemVer).
        let check = self.check_manifest(manifest)?;
        if !check.update_available {
            return Err(UpdateError::NotApplicable {
                reason: check.reason,
            });
        }

        // 3. Strictly verify artifact size and SHA-256 digest before authorizing install.
        let (verified_sha256, verified_size_bytes) =
            verify_artifact_sha256(artifact_path, &manifest.sha256, Some(manifest.size_bytes))?;

        Ok(VerifiedUpdateArtifact {
            version: manifest.version.clone(),
            channel: manifest.channel,
            artifact_path: artifact_path.to_path_buf(),
            verified_sha256,
            verified_size_bytes,
        })
    }
}

/// Computes the streaming SHA-256 hex digest and byte length of `path` and verifies it strictly
/// against `expected_sha256` (case-insensitive 64-hex) and optional `expected_size_bytes`.
pub fn verify_artifact_sha256(
    path: &Path,
    expected_sha256: &str,
    expected_size_bytes: Option<u64>,
) -> UpdateResult<(String, u64)> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(UpdateError::InvalidManifest {
            reason: "expected_sha256 must be a 64-character hexadecimal digest".into(),
        });
    }

    let mut file = File::open(path).map_err(|source| UpdateError::Io {
        context: format!("open update artifact {}", path.display()),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|source| UpdateError::Io {
            context: format!("read update artifact {}", path.display()),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }

    if let Some(expected_size) = expected_size_bytes
        && total_bytes != expected_size
    {
        return Err(UpdateError::SizeMismatch {
            expected: expected_size,
            actual: total_bytes,
        });
    }

    let actual_hex = encode_lower_hex(&hasher.finalize());
    let expected_lower = expected_sha256.to_ascii_lowercase();
    if !constant_time_eq(actual_hex.as_bytes(), expected_lower.as_bytes()) {
        return Err(UpdateError::Sha256Mismatch {
            expected: expected_lower,
            actual: actual_hex,
        });
    }

    Ok((actual_hex, total_bytes))
}

/// Computes the lowercase hex SHA-256 digest of an in-memory byte slice.
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    encode_lower_hex(&digest)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn detect_host_windows_build() -> Option<u32> {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct OsVersionInfoExW {
            dw_os_version_info_size: u32,
            dw_major_version: u32,
            dw_minor_version: u32,
            dw_build_number: u32,
            dw_platform_id: u32,
            sz_csd_version: [u16; 128],
            w_service_pack_major: u16,
            w_service_pack_minor: u16,
            w_suite_mask: u16,
            w_product_type: u8,
            w_reserved: u8,
        }
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn RtlGetVersion(lp_version_information: *mut OsVersionInfoExW) -> i32;
        }
        let mut info = OsVersionInfoExW {
            dw_os_version_info_size: std::mem::size_of::<OsVersionInfoExW>() as u32,
            dw_major_version: 0,
            dw_minor_version: 0,
            dw_build_number: 0,
            dw_platform_id: 0,
            sz_csd_version: [0; 128],
            w_service_pack_major: 0,
            w_service_pack_minor: 0,
            w_suite_mask: 0,
            w_product_type: 0,
            w_reserved: 0,
        };
        // SAFETY: `info.dw_os_version_info_size` equals `size_of::<OsVersionInfoExW>()`.
        if unsafe { RtlGetVersion(&mut info) } == 0 && info.dw_build_number > 0 {
            return Some(info.dw_build_number);
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_manifest(version: &str, channel: UpdateChannel, payload: &[u8]) -> UpdateManifest {
        UpdateManifest {
            schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
            version: version.to_string(),
            channel,
            published_at_utc: "2026-12-06T00:00:00Z".to_string(),
            download_url: format!(
                "https://github.com/deepfry666/justdrop/releases/download/v{version}/JustDrop-Setup-{version}-x64.exe"
            ),
            sha256: sha256_hex_bytes(payload),
            size_bytes: payload.len() as u64,
            min_windows_build: DEFAULT_MIN_WINDOWS_BUILD,
            release_notes_en: "Bug fixes and PCIe stability improvements.".to_string(),
            release_notes_zh: "问题修复与内置 PCIe 稳定性改进。".to_string(),
            mandatory: false,
        }
    }

    #[test]
    fn semver_ordering_matches_semver_2_0_precedence() {
        let versions = [
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-beta.1",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
            "0.2.0-alpha.1",
            "0.2.0",
            "1.0.0",
        ];
        let parsed: Vec<SemVer> = versions
            .iter()
            .map(|v| SemVer::parse(v).expect("valid semver"))
            .collect();
        for pair in parsed.windows(2) {
            assert!(pair[0] < pair[1], "expected {} < {}", pair[0], pair[1]);
        }
        // Leading 'v' and build metadata are handled per SemVer 2.0.
        assert_eq!(
            SemVer::parse("v0.1.0-alpha.1+build.42").unwrap(),
            SemVer::parse("0.1.0-alpha.1").unwrap()
        );
        assert!(SemVer::parse("not-a-version").is_err());
        assert!(SemVer::parse("1.2").is_err());
    }

    #[test]
    fn channel_filtering_and_upgrade_detection() {
        let payload = b"justdrop-installer-payload-v0.2.0";

        // Stable subscriber rejects Preview manifests and prerelease versions.
        let stable_updater = AutoUpdater::new("0.1.0", UpdateChannel::Stable).unwrap();
        let preview_manifest = sample_manifest("0.2.0-beta.1", UpdateChannel::Preview, payload);
        let res = stable_updater.check_manifest(&preview_manifest).unwrap();
        assert!(!res.update_available);

        // Preview subscriber accepts both Preview and Stable newer releases.
        let preview_updater = AutoUpdater::new("0.1.0-alpha.1", UpdateChannel::Preview).unwrap();
        let res_prev = preview_updater.check_manifest(&preview_manifest).unwrap();
        assert!(res_prev.update_available);
        assert_eq!(res_prev.latest_version, "0.2.0-beta.1");

        let stable_manifest = sample_manifest("0.2.0", UpdateChannel::Stable, payload);
        assert!(
            stable_updater
                .check_manifest(&stable_manifest)
                .unwrap()
                .update_available
        );
        assert!(
            preview_updater
                .check_manifest(&stable_manifest)
                .unwrap()
                .update_available
        );

        // Same or older version reports up to date.
        let older_manifest = sample_manifest("0.1.0", UpdateChannel::Stable, payload);
        assert!(
            !stable_updater
                .check_manifest(&older_manifest)
                .unwrap()
                .update_available
        );
    }

    #[test]
    fn manifest_validation_rejects_insecure_url_and_bad_hash() {
        let payload = b"installer";
        let mut bad_url = sample_manifest("0.2.0", UpdateChannel::Stable, payload);
        bad_url.download_url = "http://insecure.example.com/setup.exe".into();
        assert!(matches!(
            bad_url.validate(),
            Err(UpdateError::InvalidManifest { .. })
        ));

        let mut bad_hash = sample_manifest("0.2.0", UpdateChannel::Stable, payload);
        bad_hash.sha256 = "short".into();
        assert!(matches!(
            bad_hash.validate(),
            Err(UpdateError::InvalidManifest { .. })
        ));
    }

    #[test]
    fn strict_sha256_verification_and_idle_only_guard() {
        let tmp = TempDir::new().unwrap();
        let payload = b"JustDrop Windows x64 signed installer bytes 0123456789";
        let artifact = tmp.path().join("JustDrop-Setup-0.2.0-x64.exe");
        std::fs::write(&artifact, payload).unwrap();

        let manifest = sample_manifest("0.2.0", UpdateChannel::Stable, payload);
        let updater = AutoUpdater::new("0.1.0-alpha.1", UpdateChannel::Preview).unwrap();

        // 1. Active transfer MUST block install (idle-only guard).
        let err = updater
            .verify_ready_to_install(&manifest, &artifact, 1)
            .expect_err("must refuse install while transfer is active");
        assert!(matches!(
            err,
            UpdateError::TransferInProgress {
                active_transfers: 1
            }
        ));

        // 2. Idle + intact SHA-256 succeeds.
        let verified = updater
            .verify_ready_to_install(&manifest, &artifact, 0)
            .expect("idle install with valid SHA-256 must pass");
        assert_eq!(verified.version, "0.2.0");
        assert_eq!(verified.verified_sha256, manifest.sha256);
        assert_eq!(verified.verified_size_bytes, payload.len() as u64);

        // 3. Tampered payload (same length, 1 bit flipped) MUST fail SHA-256 verification.
        let mut tampered = payload.to_vec();
        tampered[5] ^= 0x01;
        std::fs::write(&artifact, &tampered).unwrap();
        let err = updater
            .verify_ready_to_install(&manifest, &artifact, 0)
            .expect_err("tampered artifact must be rejected");
        assert!(matches!(err, UpdateError::Sha256Mismatch { .. }));

        // 4. Truncated payload MUST fail size check.
        std::fs::write(&artifact, &payload[..10]).unwrap();
        let err = updater
            .verify_ready_to_install(&manifest, &artifact, 0)
            .expect_err("truncated artifact must be rejected");
        assert!(matches!(err, UpdateError::SizeMismatch { .. }));
    }

    #[test]
    fn check_manifest_enforces_min_windows_build() {
        let tmp = TempDir::new().unwrap();
        let payload = b"JustDrop-Setup-0.3.0-x64.exe";
        let artifact = tmp.path().join("setup.exe");
        std::fs::write(&artifact, payload).unwrap();

        let mut manifest = sample_manifest("0.3.0", UpdateChannel::Stable, payload);
        manifest.min_windows_build = 22621;

        let older_win = AutoUpdater::new("0.1.0", UpdateChannel::Stable)
            .unwrap()
            .with_host_windows_build(Some(19045));
        let res = older_win.check_manifest(&manifest).unwrap();
        assert!(!res.update_available);
        assert!(res.reason.contains("22621"));
        assert!(matches!(
            older_win.verify_ready_to_install(&manifest, &artifact, 0),
            Err(UpdateError::NotApplicable { .. })
        ));

        let compatible_win = AutoUpdater::new("0.1.0", UpdateChannel::Stable)
            .unwrap()
            .with_host_windows_build(Some(22631));
        let ok = compatible_win.check_manifest(&manifest).unwrap();
        assert!(ok.update_available);
        assert!(
            compatible_win
                .verify_ready_to_install(&manifest, &artifact, 0)
                .is_ok()
        );
    }
}
