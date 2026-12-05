use thiserror::Error;

/// Errors produced by the `justdrop-diag` diagnostics engine.
#[derive(Debug, Error)]
pub enum DiagError {
    /// Failed to query system hardware or OS state.
    #[error("system probe failed: {0}")]
    ProbeFailed(String),

    /// Failed to serialize or deserialize a diagnostic payload.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Failed to write a diagnostic bundle to disk.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
