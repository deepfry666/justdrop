//! Error types and formatting helpers for `justdrop-cli`.

use justdrop_diag::Locale;
use thiserror::Error;

/// Convenience result alias for `justdrop-cli`.
pub type Result<T> = std::result::Result<T, CliError>;

/// Top-level error type returned by `justdrop-cli` commands.
#[derive(Debug, Error)]
pub enum CliError {
    /// Invalid CLI argument or configuration.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Hardware diagnostics subsystem error.
    #[error("diagnostics error: {0}")]
    Diag(#[from] justdrop_diag::DiagError),

    /// Protocol core (`justdrop-core`) error.
    #[error("AirDrop/AWDL core error: {0}")]
    Core(#[from] justdrop_core::CoreError),

    /// Radio Abstraction Layer (`justdrop-radio-proto`) error.
    #[error("radio protocol error: {0}")]
    RadioProto(#[from] justdrop_radio_proto::RadioError),

    /// USB radio backend (`justdrop-radio-usb`) error.
    #[error("USB radio error: {0}")]
    RadioUsb(#[from] justdrop_radio_usb::UsbRadioError),

    /// PCIe radio backend (`justdrop-radio-pcie`) error.
    #[error("PCIe radio error: {0}")]
    RadioPcie(#[from] justdrop_radio_pcie::PcieRadioError),

    /// Apple ID identity store (`justdrop-identity`) error.
    #[error("identity store error: {0}")]
    Identity(#[from] justdrop_identity::IdentityError),

    /// Auto-updater (`justdrop-service::updater`) error.
    #[error("update error: {0}")]
    Update(#[from] justdrop_service::UpdateError),

    /// Service control plane or watchdog (`justdrop-service`) error.
    #[error("service error: {0}")]
    Service(#[from] justdrop_service::ServiceError),

    /// JSON serialization/deserialization error.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Filesystem or OS I/O error.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Contextual description of the failed I/O operation.
        context: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Privacy leak detected during redacted diagnostic bundle export verification.
    #[error("redaction leak check failed: raw PII token detected in {file}")]
    RedactionLeakDetected {
        /// Exported file that failed post-write verification.
        file: String,
    },

    /// AirDrop transfer was declined or failed on the wire.
    #[error("transfer failed: {0}")]
    TransferFailed(String),

    /// Loopback self-verification check failed.
    #[error("loopback self-test failed: {0}")]
    LoopbackFailed(String),

    /// Benchmark execution failed.
    #[error("benchmark failed: {0}")]
    BenchFailed(String),

    /// Service Control Plane v1 RPC rejected the request or returned an error payload.
    #[error("service RPC '{method}' failed ({code}): {message}")]
    Rpc {
        /// RPC method name.
        method: String,
        /// Machine-readable error code reported by `justdrop-service`.
        code: String,
        /// Human-readable error message.
        message: String,
    },
}

impl CliError {
    /// Constructs a contextual I/O error.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

/// Formats a bilingual 3-part guidance block ("what happened + why + how to fix")
/// matching `docs/UI_DESIGN.md` §3.
pub fn format_three_part(
    locale: Locale,
    what_happened: &str,
    why: &str,
    how_to_fix: &str,
) -> String {
    match locale {
        Locale::ZhCn => format!(
            "  发生了什么: {what_happened}\n  为什么:     {why}\n  怎么解决:   {how_to_fix}"
        ),
        Locale::EnUs => format!(
            "  What happened: {what_happened}\n  Why:           {why}\n  How to fix:    {how_to_fix}"
        ),
    }
}

/// Formats a byte slice as lowercase hexadecimal (e.g. for SHA-256 digests).
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Escapes untrusted strings (e.g. remote peer computer names or filenames) so terminal
/// control sequences or ANSI escapes cannot hijack stdout.
pub fn sanitize_terminal_text(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() && c != '\t' { '?' } else { c })
        .collect()
}

/// Computes the SHA-256 hex digest of a file on disk using streaming reads.
pub fn sha256_file_hex(path: &std::path::Path) -> Result<String> {
    let digest = justdrop_core::compute_file_sha256(path)?;
    Ok(hex_encode(&digest))
}

/// Formats a byte count into a concise human-readable size string.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
