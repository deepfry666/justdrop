//! Firmware discovery, path safety, size bounds, and SHA-256 verification.
//!
//! No binary firmware blobs are committed into git. At runtime, [`FirmwareStore`] locates
//! externally provisioned Realtek firmware files (`rtw88/rtw8822b_fw.bin` for RTL8812BU and
//! `rtw89/rtw8922a_fw-4.bin` for RTL8912AU), validates file metadata and SHA-256 digests
//! against an allowlist or manifest, and checks for `LICENCE.rtlwifi_firmware.txt`.

use crate::device::UsbChipset;
use crate::error::{Result, UsbRadioError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Relative firmware path for RTL8812BU / RTL8822BU (`rtw88`).
pub const RTW88_8822B_FW_PATH: &str = "rtw88/rtw8822b_fw.bin";

/// Relative firmware path for RTL8912AU / RTL8922AU (`rtw89`).
pub const RTW89_8922A_FW_PATH: &str = "rtw89/rtw8922a_fw-4.bin";

/// Verified upstream `linux-firmware` SHA-256 digest for `rtw88/rtw8822b_fw.bin` (161,240 bytes).
pub const RTW88_8822B_FW_SHA256: &str =
    "a72da690597bfa99d8eb6fc2ab090d18d8ad92ac2befd35db1c9e3662d8d8418";

/// Verified upstream `linux-firmware` SHA-256 digest for `rtw89/rtw8922a_fw-4.bin`
/// (v0.35.80.3, 1,849,226 bytes — matches `justdrop-radio-pcie` and `installer/verify-firmware.ps1`).
pub const RTW89_8922A_FW_SHA256: &str =
    "d11927f593c82879bd0437435475d7915a60932374747984b3dc906a23009dea";

/// Official upstream `linux-firmware` URL for `rtw88/rtw8822b_fw.bin`.
pub const RTW88_8822B_FW_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw88/rtw8822b_fw.bin";

/// Official upstream `linux-firmware` URL for `rtw89/rtw8922a_fw-4.bin`.
pub const RTW89_8922A_FW_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw89/rtw8922a_fw-4.bin";

/// Expected Realtek redistributable firmware license filename from `linux-firmware`.
pub const REALTEK_FIRMWARE_LICENSE_FILE: &str = "LICENCE.rtlwifi_firmware.txt";

/// Official upstream `linux-firmware` URL for `LICENCE.rtlwifi_firmware.txt`.
pub const REALTEK_FIRMWARE_LICENSE_UPSTREAM_URL: &str = "https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/LICENSES/LICENCE.rtlwifi_firmware.txt";

/// Minimum accepted firmware image size (1 KiB) to guard against empty/corrupt placeholders.
pub const MIN_FIRMWARE_BYTES: usize = 1024;

/// Maximum accepted firmware image size (4 MiB) to prevent unbounded allocation on malicious files.
pub const MAX_FIRMWARE_BYTES: usize = 4 * 1024 * 1024;

/// Firmware image specification and allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareSpec {
    /// Relative path inside a firmware root directory (e.g., `rtw88/rtw8822b_fw.bin`).
    pub relative_path: String,
    /// Minimum permitted byte size.
    pub min_bytes: usize,
    /// Maximum permitted byte size.
    pub max_bytes: usize,
    /// Optional exact expected size in bytes.
    #[serde(default)]
    pub exact_bytes: Option<usize>,
    /// Allowed lowercase hex SHA-256 digests (at least one entry required for verification).
    pub allowed_sha256: Vec<String>,
}

impl FirmwareSpec {
    /// Returns the default firmware specification for a Tier 1 chipset, pre-populated with
    /// known upstream `linux-firmware` SHA-256 allowlist entries and size bounds.
    pub fn default_for_chipset(chipset: UsbChipset) -> Option<Self> {
        match chipset {
            UsbChipset::Rtl8812bu => Some(Self {
                relative_path: RTW88_8822B_FW_PATH.to_string(),
                min_bytes: MIN_FIRMWARE_BYTES,
                max_bytes: MAX_FIRMWARE_BYTES,
                exact_bytes: None,
                allowed_sha256: vec![
                    // Official upstream linux-firmware rtw88/rtw8822b_fw.bin (161,240 B)
                    RTW88_8822B_FW_SHA256.to_string(),
                ],
            }),
            UsbChipset::Rtl8912au => Some(Self {
                relative_path: RTW89_8922A_FW_PATH.to_string(),
                min_bytes: MIN_FIRMWARE_BYTES,
                max_bytes: MAX_FIRMWARE_BYTES,
                exact_bytes: None,
                allowed_sha256: vec![
                    // Official upstream linux-firmware rtw89/rtw8922a_fw-4.bin (v0.35.80.3, 1,849,226 B)
                    RTW89_8922A_FW_SHA256.to_string(),
                ],
            }),
            UsbChipset::PreModeswitchCdrom => None,
        }
    }

    /// Validates that a hex SHA-256 string is well-formed (64 ASCII hex chars) and normalizes it.
    pub fn normalize_sha256(digest: &str) -> Result<String> {
        let trimmed = digest.trim().to_ascii_lowercase();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UsbRadioError::FirmwareInvalid {
                path: PathBuf::from("<manifest>"),
                reason: format!("invalid SHA-256 hex digest: '{digest}'"),
            });
        }
        Ok(trimmed)
    }
}

/// JSON-serializable firmware manifest file allowing installations to pin exact firmware digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareManifest {
    /// Schema version (currently `1`).
    pub version: u32,
    /// Firmware specifications keyed by chipset name (`RTL8812BU`, `RTL8912AU`).
    pub entries: HashMap<String, FirmwareSpec>,
}

impl FirmwareManifest {
    /// Builds a manifest initialized with the default Tier 1 chipset specs.
    pub fn default_tier1() -> Self {
        let mut entries = HashMap::new();
        if let Some(spec) = FirmwareSpec::default_for_chipset(UsbChipset::Rtl8812bu) {
            entries.insert(UsbChipset::Rtl8812bu.name().to_string(), spec);
        }
        if let Some(spec) = FirmwareSpec::default_for_chipset(UsbChipset::Rtl8912au) {
            entries.insert(UsbChipset::Rtl8912au.name().to_string(), spec);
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
            serde_json::from_str(&raw).map_err(|e| UsbRadioError::FirmwareInvalid {
                path: path.to_path_buf(),
                reason: format!("invalid firmware manifest JSON: {e}"),
            })?;
        if manifest.version != 1 {
            return Err(UsbRadioError::FirmwareInvalid {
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

/// Verified firmware image ready to be downloaded to a Realtek USB adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFirmware {
    /// Target chipset.
    pub chipset: UsbChipset,
    /// Relative firmware path (e.g. `rtw88/rtw8822b_fw.bin`).
    pub relative_path: String,
    /// Resolved filesystem path (or synthetic path in tests).
    pub source_path: PathBuf,
    /// Verified lowercase hex SHA-256 digest.
    pub sha256_hex: String,
    /// Raw firmware bytes.
    pub data: Vec<u8>,
    /// Whether `LICENCE.rtlwifi_firmware.txt` was detected alongside the firmware directory.
    pub license_file_present: bool,
}

impl VerifiedFirmware {
    /// Constructs a synthetic in-memory verified firmware image for hardware-free unit tests
    /// and `--mock` daemon mode (without reading any files from disk).
    pub fn synthetic_for_mock(chipset: UsbChipset, payload: Vec<u8>) -> Result<Self> {
        let rel = chipset
            .firmware_rel_path()
            .ok_or_else(|| UsbRadioError::FirmwareInvalid {
                path: PathBuf::from("<mock>"),
                reason: format!("chipset {chipset} does not require firmware"),
            })?;
        if payload.len() < MIN_FIRMWARE_BYTES || payload.len() > MAX_FIRMWARE_BYTES {
            return Err(UsbRadioError::FirmwareInvalid {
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

/// Probe report describing firmware availability for a single chipset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareProbeStatus {
    /// Target chipset name.
    pub chipset: String,
    /// Expected relative path.
    pub relative_path: String,
    /// Resolved full path if found on disk.
    pub found_path: Option<PathBuf>,
    /// Whether the located file passed size and SHA-256 allowlist verification.
    pub verified: bool,
    /// Whether `LICENCE.rtlwifi_firmware.txt` was found in the firmware root directory.
    pub license_file_present: bool,
    /// Diagnostic detail on failure or verification status.
    pub detail: String,
}

/// Manages firmware lookup directories, allowlists/manifests, and SHA-256 verification.
#[derive(Debug, Clone)]
pub struct FirmwareStore {
    search_dirs: Vec<PathBuf>,
    manifest: FirmwareManifest,
}

impl FirmwareStore {
    /// Creates a new [`FirmwareStore`] searching `search_dirs` using the built-in Tier 1 allowlist.
    pub fn new(search_dirs: Vec<PathBuf>) -> Self {
        Self {
            search_dirs,
            manifest: FirmwareManifest::default_tier1(),
        }
    }

    /// Creates a [`FirmwareStore`] with an explicit [`FirmwareManifest`].
    pub fn with_manifest(search_dirs: Vec<PathBuf>, manifest: FirmwareManifest) -> Self {
        Self {
            search_dirs,
            manifest,
        }
    }

    /// Appends an additional allowed SHA-256 digest for `chipset` (e.g., from a local manifest
    /// or test fixture).
    pub fn allow_sha256(&mut self, chipset: UsbChipset, sha256_hex: &str) -> Result<()> {
        let normalized = FirmwareSpec::normalize_sha256(sha256_hex)?;
        let key = chipset.name().to_string();
        let spec = self.manifest.entries.entry(key).or_insert_with(|| {
            FirmwareSpec::default_for_chipset(chipset).unwrap_or(FirmwareSpec {
                relative_path: chipset.firmware_rel_path().unwrap_or_default().to_string(),
                min_bytes: MIN_FIRMWARE_BYTES,
                max_bytes: MAX_FIRMWARE_BYTES,
                exact_bytes: None,
                allowed_sha256: Vec::new(),
            })
        });
        if !spec.allowed_sha256.contains(&normalized) {
            spec.allowed_sha256.push(normalized);
        }
        Ok(())
    }

    /// Replaces the allowed SHA-256 list and optional exact byte length for `chipset`.
    pub fn set_chipset_spec(&mut self, chipset: UsbChipset, spec: FirmwareSpec) -> Result<()> {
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

    /// Returns the configured firmware search directories.
    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Returns the [`FirmwareSpec`] registered for `chipset`, if any.
    pub fn spec_for(&self, chipset: UsbChipset) -> Option<&FirmwareSpec> {
        self.manifest.entries.get(chipset.name())
    }

    /// Searches configured directories for `chipset`'s firmware, verifies path safety,
    /// file size bounds, and SHA-256 digest against the allowlist/manifest, and returns
    /// the verified bytes.
    pub fn load_verified(&self, chipset: UsbChipset) -> Result<VerifiedFirmware> {
        let spec = self
            .spec_for(chipset)
            .ok_or_else(|| UsbRadioError::FirmwareInvalid {
                path: PathBuf::from("<none>"),
                reason: format!("chipset {chipset} has no firmware specification"),
            })?;

        validate_relative_firmware_path(&spec.relative_path)?;
        if spec.allowed_sha256.is_empty() {
            return Err(UsbRadioError::FirmwareInvalid {
                path: PathBuf::from(&spec.relative_path),
                reason: "firmware allowlist has no permitted SHA-256 digests".to_string(),
            });
        }

        let mut last_error: Option<UsbRadioError> = None;

        for root in &self.search_dirs {
            // Reject symbolic links on any intermediate path component as well as the target file.
            let mut walk = root.clone();
            let mut missing = false;
            for comp in Path::new(&spec.relative_path).components() {
                if let Component::Normal(seg) = comp {
                    walk.push(seg);
                    match fs::symlink_metadata(&walk) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(UsbRadioError::FirmwareInvalid {
                                    path: walk,
                                    reason:
                                        "firmware path must not traverse or point to a symbolic link"
                                            .to_string(),
                                });
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            missing = true;
                            break;
                        }
                        Err(e) => {
                            last_error = Some(UsbRadioError::Io(e));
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
                    last_error = Some(UsbRadioError::Io(e));
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                return Err(UsbRadioError::FirmwareInvalid {
                    path: candidate,
                    reason: "firmware path must not be a symbolic link".to_string(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(UsbRadioError::FirmwareInvalid {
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
                return Err(UsbRadioError::FirmwareHashMismatch {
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

            return Ok(VerifiedFirmware {
                chipset,
                relative_path: spec.relative_path.clone(),
                source_path: candidate,
                sha256_hex: actual_sha256,
                data,
                license_file_present,
            });
        }

        Err(
            last_error.unwrap_or_else(|| UsbRadioError::FirmwareNotFound {
                relative_path: spec.relative_path.clone(),
                searched_dirs: self.search_dirs.clone(),
            }),
        )
    }

    /// Probes firmware availability and integrity for `chipset` without failing hard.
    pub fn probe(&self, chipset: UsbChipset) -> FirmwareProbeStatus {
        let rel = self
            .spec_for(chipset)
            .map(|s| s.relative_path.clone())
            .or_else(|| chipset.firmware_rel_path().map(str::to_string))
            .unwrap_or_default();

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
            Err(UsbRadioError::FirmwareHashMismatch { path, actual }) => FirmwareProbeStatus {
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

fn validate_firmware_size(path: &Path, len: usize, spec: &FirmwareSpec) -> Result<()> {
    if len < spec.min_bytes || len > spec.max_bytes {
        return Err(UsbRadioError::FirmwareInvalid {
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
        return Err(UsbRadioError::FirmwareInvalid {
            path: path.to_path_buf(),
            reason: format!("firmware size {len} bytes does not match expected {exact} bytes"),
        });
    }
    Ok(())
}

fn validate_relative_firmware_path(rel: &str) -> Result<()> {
    let path = Path::new(rel);
    if rel.is_empty() || path.is_absolute() {
        return Err(UsbRadioError::FirmwareInvalid {
            path: path.to_path_buf(),
            reason: "firmware relative path must be non-empty and relative".to_string(),
        });
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(UsbRadioError::FirmwareInvalid {
                    path: path.to_path_buf(),
                    reason: "firmware relative path must not contain traversal or root components"
                        .to_string(),
                });
            }
        }
    }
    Ok(())
}
