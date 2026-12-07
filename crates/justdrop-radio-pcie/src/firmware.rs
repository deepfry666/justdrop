//! Firmware discovery, path safety, size bounds, and SHA-256 verification for Realtek PCIe adapters.
//!
//! **No binary firmware blobs are committed to the git repository.**
//! At runtime, [`PcieFirmwareStore`] locates externally provisioned Realtek `rtw89` firmware files:
//! - `rtw89/rtw8852c_fw-1.bin` for **RTL8852CE** (`10EC:C852`, hardware-verified)
//! - `rtw89/rtw8852b_fw-1.bin` for **RTL8852BE** (`10EC:B852`, bringup-ready)
//! - `rtw89/rtw8922a_fw-4.bin` for **RTL8922AE** (`10EC:8922`, bringup-ready)
//!
//! Every candidate file is checked for path-traversal safety, symlink rejection, regular-file
//! status, byte-size bounds, SHA-256 allowlist/manifest match, and presence of
//! `LICENCE.rtlwifi_firmware.txt`.

use crate::device::PcieChipset;
use crate::error::{PcieRadioError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Relative firmware path for Realtek RTL8852CE (`rtw89`, Wi-Fi 6E).
pub const RTW89_8852C_FW_PATH: &str = "rtw89/rtw8852c_fw-1.bin";

/// Relative firmware path for Realtek RTL8852BE (`rtw89`, Wi-Fi 6).
pub const RTW89_8852B_FW_PATH: &str = "rtw89/rtw8852b_fw-1.bin";

/// Relative firmware path for Realtek RTL8922AE (`rtw89`, Wi-Fi 7).
pub const RTW89_8922A_FW_PATH: &str = "rtw89/rtw8922a_fw-4.bin";

/// Relative firmware path for Realtek RTL8821AE (`rtlwifi`, Wi-Fi 5, experimental).
pub const RTLWIFI_8821AE_FW_PATH: &str = "rtlwifi/rtl8821aefw_29.bin";

/// Verified upstream `linux-firmware` SHA-256 digest for `rtw89/rtw8852c_fw-1.bin`
/// (v0.27.122.0, 2,375,560 bytes).
pub const RTW89_8852C_FW_SHA256: &str =
    "95e4226f7a4c2a506a5ea2bb8b6247842dd12fc312639750881c5bfdec7bbec5";

/// Verified upstream `linux-firmware` SHA-256 digest for `rtw89/rtw8852b_fw-1.bin`
/// (upstream `linux-firmware`, 1,245,944 bytes).
pub const RTW89_8852B_FW_SHA256: &str =
    "5b68415e3bfe72715d63a70703d4471b04b5475b8ff69cfdc8cdf48233cd5d3a";

/// Verified upstream `linux-firmware` SHA-256 digest for `rtw89/rtw8922a_fw-4.bin`
/// (v0.35.80.3, 1,849,226 bytes).
pub const RTW89_8922A_FW_SHA256: &str =
    "d11927f593c82879bd0437435475d7915a60932374747984b3dc906a23009dea";

/// Verified upstream `linux-firmware` SHA-256 digest for `rtlwifi/rtl8821aefw_29.bin`
/// (28,348 bytes).
pub const RTLWIFI_8821AE_FW_SHA256: &str =
    "11e7ea00504fa2fa6f5216bb59403c4f2f20eec5b676c0add0695db3b0c4a335";

/// Verified upstream `linux-firmware` SHA-256 digest for legacy `rtlwifi/rtl8821aefw.bin`
/// (28,984 bytes).
pub const RTLWIFI_8821AE_LEGACY_FW_SHA256: &str =
    "025c13f2e7f7526e1f932049bed2146467318f547ffa8481804ecfd911cda695";

/// Official upstream `linux-firmware` URL for `rtw89/rtw8852c_fw-1.bin`.
pub const RTW89_8852C_FW_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw89/rtw8852c_fw-1.bin";

/// Official upstream `linux-firmware` URL for `rtw89/rtw8852b_fw-1.bin`.
pub const RTW89_8852B_FW_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw89/rtw8852b_fw-1.bin";

/// Official upstream `linux-firmware` URL for `rtw89/rtw8922a_fw-4.bin`.
pub const RTW89_8922A_FW_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw89/rtw8922a_fw-4.bin";

/// Official upstream `linux-firmware` URL for `rtlwifi/rtl8821aefw_29.bin`.
pub const RTLWIFI_8821AE_FW_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtlwifi/rtl8821aefw_29.bin";

/// Expected Realtek redistributable firmware license filename from `linux-firmware`.
pub const REALTEK_FIRMWARE_LICENSE_FILE: &str = "LICENCE.rtlwifi_firmware.txt";

/// Official upstream `linux-firmware` URL for `LICENCE.rtlwifi_firmware.txt`.
pub const REALTEK_FIRMWARE_LICENSE_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/LICENSES/LICENCE.rtlwifi_firmware.txt";

/// Minimum accepted firmware image size (1 KiB).
pub const MIN_FIRMWARE_BYTES: usize = 1024;

/// Maximum accepted firmware image size (4 MiB).
pub const MAX_FIRMWARE_BYTES: usize = 4 * 1024 * 1024;

/// Firmware image specification and SHA-256 allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareSpec {
    /// Relative path inside a firmware root directory (e.g., `rtw89/rtw8852c_fw-1.bin`).
    pub relative_path: String,
    /// Minimum permitted byte size.
    pub min_bytes: usize,
    /// Maximum permitted byte size.
    pub max_bytes: usize,
    /// Optional exact expected byte length.
    #[serde(default)]
    pub exact_bytes: Option<usize>,
    /// Allowed lowercase hex SHA-256 digests (at least one entry required for verification).
    pub allowed_sha256: Vec<String>,
}

impl FirmwareSpec {
    /// Returns the default firmware specification for a supported Tier 2 PCIe chipset.
    pub fn default_for_chipset(chipset: PcieChipset) -> Self {
        match chipset {
            PcieChipset::Rtl8852ce => Self {
                relative_path: RTW89_8852C_FW_PATH.to_string(),
                min_bytes: MIN_FIRMWARE_BYTES,
                max_bytes: MAX_FIRMWARE_BYTES,
                exact_bytes: None,
                allowed_sha256: vec![
                    // Official upstream linux-firmware rtw89/rtw8852c_fw-1.bin (v0.27.122.0, 2,375,560 B)
                    RTW89_8852C_FW_SHA256.to_string(),
                ],
            },
            PcieChipset::Rtl8852be => Self {
                relative_path: RTW89_8852B_FW_PATH.to_string(),
                min_bytes: MIN_FIRMWARE_BYTES,
                max_bytes: MAX_FIRMWARE_BYTES,
                exact_bytes: None,
                allowed_sha256: vec![
                    // Official upstream linux-firmware rtw89/rtw8852b_fw-1.bin (1,245,944 B)
                    RTW89_8852B_FW_SHA256.to_string(),
                ],
            },
            PcieChipset::Rtl8922ae => Self {
                relative_path: RTW89_8922A_FW_PATH.to_string(),
                min_bytes: MIN_FIRMWARE_BYTES,
                max_bytes: MAX_FIRMWARE_BYTES,
                exact_bytes: None,
                allowed_sha256: vec![
                    // Official upstream linux-firmware rtw89/rtw8922a_fw-4.bin (v0.35.80.3, 1,849,226 B)
                    RTW89_8922A_FW_SHA256.to_string(),
                ],
            },
            PcieChipset::Rtl8821ae => Self {
                relative_path: RTLWIFI_8821AE_FW_PATH.to_string(),
                min_bytes: MIN_FIRMWARE_BYTES,
                max_bytes: 256 * 1024,
                exact_bytes: None,
                allowed_sha256: vec![
                    // Official upstream linux-firmware rtlwifi/rtl8821aefw_29.bin (28,348 B)
                    RTLWIFI_8821AE_FW_SHA256.to_string(),
                    // Legacy upstream linux-firmware rtlwifi/rtl8821aefw.bin (28,984 B)
                    RTLWIFI_8821AE_LEGACY_FW_SHA256.to_string(),
                ],
            },
        }
    }

    /// Validates that a hex SHA-256 string is 64 ASCII hex digits and normalizes to lowercase.
    pub fn normalize_sha256(digest: &str) -> Result<String> {
        let trimmed = digest.trim().to_ascii_lowercase();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<manifest>"),
                reason: format!("invalid SHA-256 hex digest: '{digest}'"),
            });
        }
        Ok(trimmed)
    }
}

/// JSON-serializable firmware manifest pinning approved SHA-256 digests per chipset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareManifest {
    /// Manifest schema version (currently `1`).
    pub version: u32,
    /// Firmware specifications keyed by chipset name (`RTL8852CE`, `RTL8852BE`, `RTL8922AE`).
    pub entries: HashMap<String, FirmwareSpec>,
}

impl FirmwareManifest {
    /// Builds the default Tier 2 Realtek PCIe firmware manifest.
    pub fn default_tier2() -> Self {
        let mut entries = HashMap::new();
        for chip in [
            PcieChipset::Rtl8852ce,
            PcieChipset::Rtl8852be,
            PcieChipset::Rtl8922ae,
            PcieChipset::Rtl8821ae,
        ] {
            entries.insert(
                chip.name().to_string(),
                FirmwareSpec::default_for_chipset(chip),
            );
        }
        Self {
            version: 1,
            entries,
        }
    }

    /// Loads and validates a JSON firmware manifest from disk.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let mut manifest: Self =
            serde_json::from_str(&raw).map_err(|e| PcieRadioError::FirmwareInvalid {
                path: path.to_path_buf(),
                reason: format!("invalid firmware manifest JSON: {e}"),
            })?;
        if manifest.version != 1 {
            return Err(PcieRadioError::FirmwareInvalid {
                path: path.to_path_buf(),
                reason: format!("unsupported firmware manifest version {}", manifest.version),
            });
        }
        for spec in manifest.entries.values_mut() {
            validate_relative_firmware_path(&spec.relative_path)?;
            let mut normalized = Vec::with_capacity(spec.allowed_sha256.len());
            for digest in &spec.allowed_sha256 {
                normalized.push(FirmwareSpec::normalize_sha256(digest)?);
            }
            spec.allowed_sha256 = normalized;
        }
        Ok(manifest)
    }
}

/// Verified PCIe firmware image ready for DMA upload to a Realtek `rtw89` adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPcieFirmware {
    /// Target PCIe chipset.
    pub chipset: PcieChipset,
    /// Relative firmware path (e.g., `rtw89/rtw8852c_fw-1.bin`).
    pub relative_path: String,
    /// Resolved filesystem path (or synthetic marker in mock/tests).
    pub source_path: PathBuf,
    /// Verified lowercase hex SHA-256 digest.
    pub sha256_hex: String,
    /// Raw firmware bytes.
    pub data: Vec<u8>,
    /// Whether `LICENCE.rtlwifi_firmware.txt` was detected alongside the firmware directory.
    pub license_file_present: bool,
}

impl VerifiedPcieFirmware {
    /// Constructs a synthetic in-memory verified firmware image for hardware-free unit tests
    /// and `--mock` daemon mode without touching the filesystem.
    pub fn synthetic_for_mock(chipset: PcieChipset, payload: Vec<u8>) -> Result<Self> {
        let rel = chipset.firmware_rel_path();
        if payload.len() < MIN_FIRMWARE_BYTES || payload.len() > MAX_FIRMWARE_BYTES {
            return Err(PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<mock>"),
                reason: format!(
                    "synthetic firmware size {} outside [{MIN_FIRMWARE_BYTES}, {MAX_FIRMWARE_BYTES}]",
                    payload.len()
                ),
            });
        }
        let sha256_hex = compute_sha256_hex(&payload);
        Ok(Self {
            chipset,
            relative_path: rel.to_string(),
            source_path: PathBuf::from(format!("<mock>/{rel}")),
            sha256_hex,
            data: payload,
            license_file_present: true,
        })
    }
}

/// Probe report describing firmware availability and verification status for one chipset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareProbeStatus {
    /// Target chipset name (`RTL8852CE` or `RTL8922AE`).
    pub chipset: String,
    /// Expected relative path inside the firmware root.
    pub relative_path: String,
    /// Resolved full path if found on disk.
    pub found_path: Option<PathBuf>,
    /// Whether the file passed path safety, size bounds, and SHA-256 verification.
    pub verified: bool,
    /// Whether `LICENCE.rtlwifi_firmware.txt` was detected in the firmware root.
    pub license_file_present: bool,
    /// Human-readable status or error diagnostic.
    pub detail: String,
}

/// Manages PCIe firmware lookup directories, allowlists/manifests, and SHA-256 verification.
#[derive(Debug, Clone)]
pub struct PcieFirmwareStore {
    search_dirs: Vec<PathBuf>,
    manifest: FirmwareManifest,
}

impl PcieFirmwareStore {
    /// Creates a new [`PcieFirmwareStore`] searching `search_dirs` with the default Tier 2 allowlist.
    pub fn new(search_dirs: Vec<PathBuf>) -> Self {
        Self {
            search_dirs,
            manifest: FirmwareManifest::default_tier2(),
        }
    }

    /// Creates a [`PcieFirmwareStore`] with an explicit [`FirmwareManifest`].
    pub fn with_manifest(search_dirs: Vec<PathBuf>, manifest: FirmwareManifest) -> Self {
        Self {
            search_dirs,
            manifest,
        }
    }

    /// Appends an additional permitted SHA-256 digest for `chipset`.
    pub fn allow_sha256(&mut self, chipset: PcieChipset, sha256_hex: &str) -> Result<()> {
        let normalized = FirmwareSpec::normalize_sha256(sha256_hex)?;
        let spec = self
            .manifest
            .entries
            .entry(chipset.name().to_string())
            .or_insert_with(|| FirmwareSpec::default_for_chipset(chipset));
        if !spec.allowed_sha256.contains(&normalized) {
            spec.allowed_sha256.push(normalized);
        }
        Ok(())
    }

    /// Replaces the [`FirmwareSpec`] registered for `chipset` after validating path and digests.
    pub fn set_chipset_spec(&mut self, chipset: PcieChipset, spec: FirmwareSpec) -> Result<()> {
        validate_relative_firmware_path(&spec.relative_path)?;
        let mut normalized = Vec::with_capacity(spec.allowed_sha256.len());
        for d in &spec.allowed_sha256 {
            normalized.push(FirmwareSpec::normalize_sha256(d)?);
        }
        let mut validated = spec;
        validated.allowed_sha256 = normalized;
        self.manifest
            .entries
            .insert(chipset.name().to_string(), validated);
        Ok(())
    }

    /// Returns the configured search directories.
    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Returns the registered [`FirmwareSpec`] for `chipset`, if any.
    pub fn spec_for(&self, chipset: PcieChipset) -> Option<&FirmwareSpec> {
        self.manifest.entries.get(chipset.name())
    }

    /// Searches configured directories for `chipset`'s firmware, enforces path safety (rejecting
    /// path traversal, absolute paths, and symlinks on both the file and intermediate directories),
    /// checks byte-size bounds and SHA-256 digest, and returns the verified firmware bytes.
    pub fn load_verified(&self, chipset: PcieChipset) -> Result<VerifiedPcieFirmware> {
        let spec = self
            .spec_for(chipset)
            .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<none>"),
                reason: format!("chipset {chipset} has no firmware specification"),
            })?;

        validate_relative_firmware_path(&spec.relative_path)?;
        if spec.allowed_sha256.is_empty() {
            return Err(PcieRadioError::FirmwareInvalid {
                path: PathBuf::from(&spec.relative_path),
                reason: "firmware allowlist has no permitted SHA-256 digests".to_string(),
            });
        }

        let mut last_error: Option<PcieRadioError> = None;

        for root in &self.search_dirs {
            // Check every intermediate path component under `root` for symlinks.
            let mut walk = root.clone();
            let mut missing = false;
            let rel_path = Path::new(&spec.relative_path);
            for comp in rel_path.components() {
                if let Component::Normal(seg) = comp {
                    walk.push(seg);
                    match fs::symlink_metadata(&walk) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(PcieRadioError::FirmwareInvalid {
                                    path: walk,
                                    reason: "firmware path must not traverse or point to a symbolic link"
                                        .to_string(),
                                });
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            missing = true;
                            break;
                        }
                        Err(e) => {
                            last_error = Some(PcieRadioError::Io(e));
                            missing = true;
                            break;
                        }
                    }
                }
            }
            if missing {
                continue;
            }

            let candidate = walk;
            let meta = match fs::symlink_metadata(&candidate) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    last_error = Some(PcieRadioError::Io(e));
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                return Err(PcieRadioError::FirmwareInvalid {
                    path: candidate,
                    reason: "firmware path must not be a symbolic link".to_string(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(PcieRadioError::FirmwareInvalid {
                    path: candidate,
                    reason: "firmware path is not a regular file".to_string(),
                });
            }

            let file_len = meta.len() as usize;
            validate_firmware_size(&candidate, file_len, spec)?;

            let mut file = fs::File::open(&candidate)?;
            let mut data = Vec::with_capacity(file_len);
            let max_read = (spec.max_bytes as u64).saturating_add(1);
            file.by_ref().take(max_read).read_to_end(&mut data)?;
            validate_firmware_size(&candidate, data.len(), spec)?;

            let actual_sha256 = compute_sha256_hex(&data);
            if !spec.allowed_sha256.iter().any(|h| h == &actual_sha256) {
                return Err(PcieRadioError::FirmwareHashMismatch {
                    path: candidate,
                    actual: actual_sha256,
                });
            }

            let license_file_present = root.join(REALTEK_FIRMWARE_LICENSE_FILE).is_file()
                || root
                    .join("LICENSES")
                    .join(REALTEK_FIRMWARE_LICENSE_FILE)
                    .is_file()
                || candidate
                    .parent()
                    .map(|p| {
                        p.join(REALTEK_FIRMWARE_LICENSE_FILE).is_file()
                            || p.join("LICENSES")
                                .join(REALTEK_FIRMWARE_LICENSE_FILE)
                                .is_file()
                    })
                    .unwrap_or(false);

            return Ok(VerifiedPcieFirmware {
                chipset,
                relative_path: spec.relative_path.clone(),
                source_path: candidate,
                sha256_hex: actual_sha256,
                data,
                license_file_present,
            });
        }

        Err(
            last_error.unwrap_or_else(|| PcieRadioError::FirmwareNotFound {
                relative_path: spec.relative_path.clone(),
                searched_dirs: self.search_dirs.clone(),
            }),
        )
    }

    /// Probes firmware availability and integrity for `chipset` without failing hard.
    pub fn probe(&self, chipset: PcieChipset) -> FirmwareProbeStatus {
        let rel = self
            .spec_for(chipset)
            .map(|s| s.relative_path.clone())
            .unwrap_or_else(|| chipset.firmware_rel_path().to_string());

        match self.load_verified(chipset) {
            Ok(fw) => FirmwareProbeStatus {
                chipset: chipset.name().to_string(),
                relative_path: fw.relative_path,
                found_path: Some(fw.source_path),
                verified: true,
                license_file_present: fw.license_file_present,
                detail: format!(
                    "verified ({} bytes, sha256={})",
                    fw.data.len(),
                    fw.sha256_hex
                ),
            },
            Err(PcieRadioError::FirmwareHashMismatch { path, actual }) => FirmwareProbeStatus {
                chipset: chipset.name().to_string(),
                relative_path: rel,
                found_path: Some(path),
                verified: false,
                license_file_present: false,
                detail: format!("SHA-256 mismatch (got {actual})"),
            },
            Err(err) => FirmwareProbeStatus {
                chipset: chipset.name().to_string(),
                relative_path: rel,
                found_path: None,
                verified: false,
                license_file_present: false,
                detail: err.to_string(),
            },
        }
    }
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Validates that a firmware relative path contains only normal path segments (no `..`, root, or prefix).
pub fn validate_relative_firmware_path(rel: &str) -> Result<()> {
    let path = Path::new(rel);
    if rel.is_empty() || path.is_absolute() || rel.contains('\\') || rel.contains('\0') {
        return Err(PcieRadioError::FirmwareInvalid {
            path: path.to_path_buf(),
            reason: "firmware relative path must be non-empty, relative, and POSIX-formatted"
                .to_string(),
        });
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(PcieRadioError::FirmwareInvalid {
                    path: path.to_path_buf(),
                    reason: "firmware relative path must not contain traversal or root components"
                        .to_string(),
                });
            }
        }
    }
    Ok(())
}

fn validate_firmware_size(path: &Path, len: usize, spec: &FirmwareSpec) -> Result<()> {
    if len < spec.min_bytes || len > spec.max_bytes {
        return Err(PcieRadioError::FirmwareInvalid {
            path: path.to_path_buf(),
            reason: format!(
                "firmware size {len} bytes outside permitted range {}..={}",
                spec.min_bytes, spec.max_bytes
            ),
        });
    }
    if let Some(exact) = spec.exact_bytes
        && len != exact
    {
        return Err(PcieRadioError::FirmwareInvalid {
            path: path.to_path_buf(),
            reason: format!("firmware size {len} bytes does not match expected {exact} bytes"),
        });
    }
    Ok(())
}
