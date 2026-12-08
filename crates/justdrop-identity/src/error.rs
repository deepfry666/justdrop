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
    #[error("{}", format_dpapi_error(.operation, *.code))]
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

impl IdentityError {
    /// Returns `true` when this error indicates that a persisted credential blob is
    /// corrupted, tampered, or can no longer be decrypted (for example after a Windows
    /// password reset or DPAPI key-scope change), so callers may safely clear the broken
    /// blob and allow the user to sign in again.
    pub fn is_unrecoverable_credential_error(&self) -> bool {
        matches!(
            self,
            Self::Dpapi { .. }
                | Self::Serialization { .. }
                | Self::InvalidSession { .. }
                | Self::InvalidCertificate { .. }
                | Self::SecretStore { .. }
        )
    }
}

/// Formats Windows DPAPI failures into clean, user-actionable messages without surfacing
/// raw Win32 / HRESULT hexadecimal error codes.
pub fn format_dpapi_error(operation: &str, code: u32) -> String {
    let lower16 = code & 0xFFFF;
    let is_unprotect = operation.eq_ignore_ascii_case("CryptUnprotectData");
    match code {
        // NTE_BAD_KEY_STATE (0x8009000B) or ERROR_INVALID_DATA (0x8007000D / 13)
        0x8009_000B | 0x8007_000D | 0x0000_000D => {
            "saved Apple ID credentials could not be decrypted because the credential file is corrupted or the Windows encryption key changed; please sign in again".to_string()
        }
        // NTE_NO_KEY (0x8009000D) / NTE_BAD_KEYSET (0x80090016) / NTE_KEYSET_NOT_DEF (0x80090019)
        0x8009_000D | 0x8009_0016 | 0x8009_0019 => {
            "Windows credential encryption key is unavailable for this account; please sign in again".to_string()
        }
        // E_ACCESSDENIED (0x80070005 / 5)
        0x8007_0005 | 0x0000_0005 => {
            "access was denied while reading or writing protected Apple ID credentials".to_string()
        }
        // NTE_FAIL (0x80090020)
        0x8009_0020 => {
            "Windows data protection service could not process the Apple ID credentials; please sign in again".to_string()
        }
        _ if lower16 == 13 => {
            "saved Apple ID credentials appear corrupted and could not be decrypted; please sign in again".to_string()
        }
        _ if lower16 == 5 => {
            "access was denied while accessing protected Apple ID credentials".to_string()
        }
        _ if is_unprotect => {
            "saved Apple ID credentials could not be decrypted by Windows Data Protection; please sign in again".to_string()
        }
        _ => {
            "Windows Data Protection could not encrypt the Apple ID credentials; please try signing in again".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_error_formats_user_friendly_without_raw_hex() {
        for code in [
            0x8009_000B,
            0x8007_000D,
            0x8009_000D,
            0x8007_0005,
            0x8009_0020,
            0xDEAD_BEEF,
        ] {
            let err = IdentityError::Dpapi {
                operation: "CryptUnprotectData",
                code,
            };
            let msg = err.to_string();
            assert!(
                !msg.contains("0x"),
                "DPAPI error message must not expose raw hex code: {msg}"
            );
            assert!(err.is_unrecoverable_credential_error());
        }
    }
}
