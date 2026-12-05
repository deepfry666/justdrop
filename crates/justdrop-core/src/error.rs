//! Structured error types and stable error codes for `justdrop-core`.
//!
//! Error codes are stable machine-readable identifiers intended for downstream
//! `justdrop-service`, `justdrop-cli`, and WinUI 3 bilingual 3-part error guidance.
//! Raw Win32 HRESULT / hex error codes are mapped into structured variants rather
//! than surfaced directly to end users.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable machine-readable error codes for JustDrop core operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Path traversal attempt (`..`), rooted/UNC/drive path, or invalid separator.
    PathTraversal,
    /// Filename contains forbidden, control, or Unicode bidi override characters,
    /// or ends with a trailing dot or space.
    InvalidFilename,
    /// Filename component matches a Windows reserved device name (`CON`, `NUL`, `LPT1`, etc.).
    ReservedDeviceName,
    /// Filename contains an NTFS Alternate Data Stream separator (`:`).
    AlternateDataStream,
    /// Archive entry is a symlink, hardlink, FIFO, socket, or device node.
    UnsupportedEntryType,
    /// Receive safety quota exceeded (file count, single-file size, total size, depth, or length).
    LimitExceeded,
    /// Destination path traversed a symlink or Windows NTFS reparse point.
    SymlinkEscape,
    /// Failed to allocate a collision-free filename after maximum retries.
    CollisionExhausted,
    /// Mark-of-the-Web (`Zone.Identifier`) could not be written.
    MotwFailed,
    /// `wintun.dll` SHA-256 verification failed or expected hash is malformed.
    WintunIntegrityMismatch,
    /// Wintun virtual adapter (`awdl0`) creation, configuration, or I/O error.
    WintunError,
    /// Bluetooth LE advertising initialization or control error.
    BleError,
    /// Underlying RAL radio backend communication or state error.
    RadioError,
    /// AWDL driver or link-layer failure.
    AwdlError,
    /// AirDrop protocol or transfer failure.
    AirDropProtocol,
    /// TLS certificate or crypto provider setup error.
    TlsError,
    /// mDNS service discovery or registration error.
    MdnsError,
    /// Transfer rejected by current visibility policy (`Off`, expired `Everyone`, `ContactsOnly`).
    VisibilityBlocked,
    /// Invalid caller configuration.
    InvalidConfig,
    /// Filesystem or OS I/O error.
    IoError,
}

impl ErrorCode {
    /// Returns a stable string identifier suitable for IPC and UI localization lookup.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathTraversal => "JD_CORE_PATH_TRAVERSAL",
            Self::InvalidFilename => "JD_CORE_INVALID_FILENAME",
            Self::ReservedDeviceName => "JD_CORE_RESERVED_DEVICE_NAME",
            Self::AlternateDataStream => "JD_CORE_ALTERNATE_DATA_STREAM",
            Self::UnsupportedEntryType => "JD_CORE_UNSUPPORTED_ENTRY_TYPE",
            Self::LimitExceeded => "JD_CORE_LIMIT_EXCEEDED",
            Self::SymlinkEscape => "JD_CORE_SYMLINK_ESCAPE",
            Self::CollisionExhausted => "JD_CORE_COLLISION_EXHAUSTED",
            Self::MotwFailed => "JD_CORE_MOTW_FAILED",
            Self::WintunIntegrityMismatch => "JD_CORE_WINTUN_INTEGRITY_MISMATCH",
            Self::WintunError => "JD_CORE_WINTUN_ERROR",
            Self::BleError => "JD_CORE_BLE_ERROR",
            Self::RadioError => "JD_CORE_RADIO_ERROR",
            Self::AwdlError => "JD_CORE_AWDL_ERROR",
            Self::AirDropProtocol => "JD_CORE_AIRDROP_PROTOCOL",
            Self::TlsError => "JD_CORE_TLS_ERROR",
            Self::MdnsError => "JD_CORE_MDNS_ERROR",
            Self::VisibilityBlocked => "JD_CORE_VISIBILITY_BLOCKED",
            Self::InvalidConfig => "JD_CORE_INVALID_CONFIG",
            Self::IoError => "JD_CORE_IO_ERROR",
        }
    }
}

/// Serializable error summary for IPC transport and bilingual UI rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorSummary {
    /// Machine-readable error code enum.
    pub code: ErrorCode,
    /// Stable string identifier (`JD_CORE_*`).
    pub code_id: String,
    /// Concise, user-safe diagnostic detail (never raw OS HRESULT hex).
    pub detail: String,
}

/// Primary error type for `justdrop-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Rejected path traversal, rooted/UNC path, or drive-prefixed path.
    #[error("unsafe path rejected ({reason})")]
    PathTraversal {
        /// Safe summary of why the path was rejected.
        reason: String,
    },

    /// Rejected filename with illegal, control, bidi override, or trailing dot/space characters.
    #[error("invalid filename rejected ({reason})")]
    InvalidFilename {
        /// Safe summary of the filename violation.
        reason: String,
    },

    /// Rejected Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`).
    #[error("Windows reserved device name rejected: {component}")]
    ReservedDeviceName {
        /// The offending component name (ASCII-escaped).
        component: String,
    },

    /// Rejected NTFS Alternate Data Stream (`:`) syntax in path.
    #[error("NTFS alternate data stream path rejected")]
    AlternateDataStream,

    /// Rejected non-regular archive entry (symlink, hardlink, FIFO, socket, or device node).
    #[error("unsupported archive entry type rejected ({kind})")]
    UnsupportedEntryType {
        /// Human-readable description of the rejected entry kind.
        kind: String,
    },

    /// Exceeded a configured receive safety limit.
    #[error("receive safety limit exceeded: {limit} (actual {actual}, max {max})")]
    LimitExceeded {
        /// Name of the limit violated.
        limit: &'static str,
        /// Observed value.
        actual: u64,
        /// Maximum allowed value.
        max: u64,
    },

    /// Detected symlink or NTFS reparse point along destination path.
    #[error("symlink or reparse-point traversal blocked at destination")]
    SymlinkEscape,

    /// Could not allocate a non-colliding destination filename.
    #[error("failed to find a non-colliding filename after {attempts} attempts")]
    CollisionExhausted {
        /// Number of collision suffixes tried.
        attempts: u32,
    },

    /// Failed to write Mark-of-the-Web (`Zone.Identifier`) metadata.
    #[error("failed to apply Mark-of-the-Web protection: {reason}")]
    MotwFailed {
        /// Clean diagnostic reason.
        reason: String,
    },

    /// `wintun.dll` SHA-256 verification failed.
    #[error("wintun.dll SHA-256 verification failed: {reason}")]
    WintunIntegrityMismatch {
        /// Reason for failure (mismatch or invalid expected hash).
        reason: String,
    },

    /// Wintun adapter creation or configuration failure.
    #[error("virtual network interface error: {reason}")]
    WintunError {
        /// Clean diagnostic reason.
        reason: String,
    },

    /// Bluetooth LE advertising error.
    #[error("BLE advertising error: {reason}")]
    BleError {
        /// Clean diagnostic reason.
        reason: String,
    },

    /// Radio Abstraction Layer error.
    #[error("radio backend error: {0}")]
    Radio(#[from] justdrop_radio_proto::RadioError),

    /// AWDL driver or mesh link error.
    #[error("AWDL link error: {reason}")]
    AwdlError {
        /// Clean diagnostic reason.
        reason: String,
    },

    /// AirDrop transfer or protocol error.
    #[error("AirDrop transfer error: {reason}")]
    AirDropProtocol {
        /// Clean diagnostic reason.
        reason: String,
    },

    /// TLS identity or configuration error.
    #[error("TLS setup error: {reason}")]
    TlsError {
        /// Clean diagnostic reason.
        reason: String,
    },

    /// mDNS discovery or registration error.
    #[error("mDNS discovery error: {reason}")]
    MdnsError {
        /// Clean diagnostic reason.
        reason: String,
    },

    /// Incoming request blocked by current visibility policy.
    #[error("incoming transfer blocked by visibility mode: {reason}")]
    VisibilityBlocked {
        /// Policy reason.
        reason: String,
    },

    /// Invalid configuration supplied by caller.
    #[error("invalid configuration: {reason}")]
    InvalidConfig {
        /// Validation failure description.
        reason: String,
    },

    /// Filesystem or OS I/O error.
    #[error("I/O error during {context}: {source}")]
    Io {
        /// Operation context.
        context: &'static str,
        /// Underlying `std::io::Error`.
        #[source]
        source: std::io::Error,
    },
}

impl CoreError {
    /// Returns the stable [`ErrorCode`] for this error.
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::PathTraversal { .. } => ErrorCode::PathTraversal,
            Self::InvalidFilename { .. } => ErrorCode::InvalidFilename,
            Self::ReservedDeviceName { .. } => ErrorCode::ReservedDeviceName,
            Self::AlternateDataStream => ErrorCode::AlternateDataStream,
            Self::UnsupportedEntryType { .. } => ErrorCode::UnsupportedEntryType,
            Self::LimitExceeded { .. } => ErrorCode::LimitExceeded,
            Self::SymlinkEscape => ErrorCode::SymlinkEscape,
            Self::CollisionExhausted { .. } => ErrorCode::CollisionExhausted,
            Self::MotwFailed { .. } => ErrorCode::MotwFailed,
            Self::WintunIntegrityMismatch { .. } => ErrorCode::WintunIntegrityMismatch,
            Self::WintunError { .. } => ErrorCode::WintunError,
            Self::BleError { .. } => ErrorCode::BleError,
            Self::Radio(_) => ErrorCode::RadioError,
            Self::AwdlError { .. } => ErrorCode::AwdlError,
            Self::AirDropProtocol { .. } => ErrorCode::AirDropProtocol,
            Self::TlsError { .. } => ErrorCode::TlsError,
            Self::MdnsError { .. } => ErrorCode::MdnsError,
            Self::VisibilityBlocked { .. } => ErrorCode::VisibilityBlocked,
            Self::InvalidConfig { .. } => ErrorCode::InvalidConfig,
            Self::Io { .. } => ErrorCode::IoError,
        }
    }

    /// Returns the stable machine-readable code string (`JD_CORE_*`).
    pub const fn code_str(&self) -> &'static str {
        self.code().as_str()
    }

    /// Converts this error into a serializable [`ErrorSummary`].
    pub fn summary(&self) -> ErrorSummary {
        ErrorSummary {
            code: self.code(),
            code_id: self.code_str().to_string(),
            detail: self.to_string(),
        }
    }

    /// Convenience constructor wrapping an [`std::io::Error`] with operation context.
    pub fn io(context: &'static str, source: std::io::Error) -> Self {
        Self::Io { context, source }
    }
}

/// Convenience `Result` alias for `justdrop-core`.
pub type Result<T> = std::result::Result<T, CoreError>;
