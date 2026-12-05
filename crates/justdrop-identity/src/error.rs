//! Error types for `justdrop-identity`.

use thiserror::Error;

/// Convenience result alias for `justdrop-identity`.
pub type Result<T> = std::result::Result<T, IdentityError>;

/// Errors produced by identity storage, contact normalization, certificate validation,
/// or session management.
///
/// All error variants are designed to avoid echoing secret material (session tokens,
/// private keys, or raw contact identifiers) into error strings or logs.
#[derive(Debug, Error)]
pub enum IdentityError {
    /// Secret store key failed safety validation (e.g. path traversal or reserved Windows name).
    #[error("invalid secret store key: {reason}")]
    InvalidSecretKey {
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// Secret store backend failed to read, write, or delete an entry.
    #[error("secret store error: {reason}")]
    SecretStore {
        /// Non-secret failure description.
        reason: String,
    },

    /// Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) failed.
    #[error("Windows DPAPI {operation} failed (code 0x{code:08x})")]
    Dpapi {
        /// DPAPI API call name.
        operation: &'static str,
        /// Win32 / HRESULT error code.
        code: u32,
    },

    /// Session serialization or deserialization failed (payload redacted).
    #[error("identity serialization error: {reason}")]
    Serialization {
        /// Non-secret structural error message.
        reason: String,
    },

    /// Email address, phone number, or hex hash failed canonicalization or parsing.
    #[error("invalid {kind} identifier: {reason}")]
    InvalidIdentifier {
        /// Identifier category (`"email"`, `"phone"`, `"contact_hash"`, `"cert_fingerprint"`, etc.).
        kind: &'static str,
        /// Validation failure reason.
        reason: String,
    },

    /// Certificate or private key failed PEM/DER structural validation.
    #[error("invalid certificate or key material: {reason}")]
    InvalidCertificate {
        /// Structural validation failure reason.
        reason: String,
    },

    /// Identity session input or state violated invariants (e.g. expired or empty token).
    #[error("invalid identity session: {reason}")]
    InvalidSession {
        /// Validation failure reason.
        reason: String,
    },

    /// Operation requires an active or loaded identity session, but user is signed out.
    #[error("no Apple ID identity session is currently signed in")]
    NotSignedIn,

    /// Underlying filesystem I/O failure.
    #[error("filesystem {operation} failed: {source}")]
    Io {
        /// High-level filesystem operation name.
        operation: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
}
