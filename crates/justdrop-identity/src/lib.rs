//! MIT-licensed Apple ID & "Contacts Only" identity store for JustDrop.
//!
//! Modeled on [`JungyoKim/WirDrop`](https://github.com/JungyoKim/WirDrop)'s MIT-licensed
//! zero-password Apple ID architecture (see `NOTICE.md` for full attribution):
//!
//! - **DPAPI-Protected Secret Storage** (`secret_store`): persists ONLY short-lived opaque
//!   session tokens and identity certificate/key material using Windows DPAPI
//!   (`CryptProtectData` / `CryptUnprotectData`, Current User Scope, `CRYPTPROTECT_UI_FORBIDDEN`,
//!   application entropy `b"JustDrop.Identity.v1"`), never plaintext passwords.
//! - **Contact Canonicalization & Short-Hash Matching** (`contacts`): canonicalizes emails and
//!   E.164 phone numbers, computes full 32-byte SHA-256 contact hashes (`/Discover`
//!   `SenderRecordData`) and 2-byte big-endian Apple Continuity BLE wake short hashes
//!   (`owly-airdrop`), and performs constant-time comparisons (`ct_eq`).
//! - **Session & Access Policy** (`session`, `policy`): manages identity lifecycle, renewal
//!   detection, certificate rotation, sign-out wiping, and anti-spoofing `Off` / `Everyone` /
//!   `ContactsOnly` peer evaluation (cryptographic proof required; display names never trusted).

pub mod cert;
pub mod contacts;
pub mod error;
pub mod policy;
pub mod secret_store;
pub mod session;

pub use cert::{
    cert_sha256_fingerprint, decode_base64, encode_base64, encode_pem_block,
    parse_pem_or_der_certificate, parse_pem_or_der_private_key, validate_asn1_der_sequence,
};
pub use contacts::{
    BleShortHash, CertFingerprint, ContactBook, ContactHash, TrustedContact, VerifiedOwnDevice,
    ct_eq, ct_eq_2, ct_eq_32, normalize_email, normalize_phone, normalize_phone_e164,
};
pub use error::{IdentityError, Result, format_dpapi_error};
pub use policy::{AccessDecision, PeerIdentityClaim, RejectReason, VisibilityMode};
#[cfg(windows)]
pub use secret_store::DpapiSecretStore;
pub use secret_store::{
    DEFAULT_WINDOWS_PROGRAM_DATA, DPAPI_BLOB_DESCRIPTION, DPAPI_ENTROPY, DpapiScope,
    IDENTITY_SUBDIR_COMPONENTS, InMemorySecretStore, SecretStore, TestFileSecretStore,
    default_dpapi_identity_dir, default_service_dpapi_identity_dir, resolve_default_dpapi_location,
    validate_secret_key,
};
pub use session::{
    CONTACTS_SECRET_KEY, CertificateRotation, DEFAULT_BLE_ROTATION_PERIOD_SECS,
    DEFAULT_RENEWAL_WINDOW_SECS, IdentityManager, IdentityStatus, SESSION_SECRET_KEY,
    VerifiedSessionInput, contacts_key_for_user_sid, redact_account_hint, session_key_for_user_sid,
    unix_now,
};
