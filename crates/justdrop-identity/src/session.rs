//! Apple ID identity session management, certificate rotation, and BLE short-hash export.
//!
//! Modeled on `JungyoKim/WirDrop`'s MIT-licensed `appleid` architecture:
//! - **Zero plaintext passwords**: [`VerifiedSessionInput`] and the persisted session record
//!   accept ONLY already-exchanged short-lived opaque tokens and identity certificate/key
//!   material.
//! - **Encrypted persistence**: sessions are serialized into [`Zeroizing<Vec<u8>>`] buffers
//!   and stored exclusively via [`SecretStore`] (DPAPI Current User Scope on Windows).
//! - **Memory scrubbing**: private keys and session tokens are zeroized on drop and on
//!   explicit [`IdentityManager::sign_out`].

use crate::cert::{
    MAX_CERT_OR_KEY_BYTES, cert_sha256_fingerprint, parse_pem_or_der_certificate,
    parse_pem_or_der_private_key, validate_asn1_der_sequence,
};
use crate::contacts::{
    BleShortHash, CertFingerprint, ContactBook, ContactHash, TrustedContact, VerifiedOwnDevice,
};
use crate::error::{IdentityError, Result};
use crate::policy::{
    AccessDecision, ActivePolicyContext, PeerIdentityClaim, VisibilityMode,
    evaluate_incoming_peer as eval_policy,
};
use crate::secret_store::SecretStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Default secret store key for the persisted Apple ID identity session.
pub const SESSION_SECRET_KEY: &str = "apple_id_session_v1";

/// Default secret store key for standalone locally configured trusted contacts
/// (usable even without importing an Apple ID PEM identity session).
pub const CONTACTS_SECRET_KEY: &str = "trusted_contacts_v1";

fn sanitize_user_sid_suffix(user_sid: &str) -> Result<String> {
    let sanitized: String = user_sid
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        return Err(IdentityError::InvalidSecretKey {
            reason: "user SID cannot be empty".to_string(),
        });
    }
    Ok(sanitized)
}

fn scoped_key_for_user_sid(prefix: &str, user_sid: &str) -> Result<String> {
    let sanitized = sanitize_user_sid_suffix(user_sid)?;
    let key = format!("{prefix}_{sanitized}");
    crate::secret_store::validate_secret_key(&key)?;
    Ok(key)
}

/// Builds a validated per-user-SID secret store key (`apple_id_session_v1_<sid>`) so a
/// SYSTEM service never shares one Apple ID session across multiple Windows accounts (Issue #19).
pub fn session_key_for_user_sid(user_sid: &str) -> Result<String> {
    scoped_key_for_user_sid(SESSION_SECRET_KEY, user_sid)
}

/// Builds a validated per-user-SID secret store key (`trusted_contacts_v1_<sid>`) for
/// standalone local trusted contacts.
pub fn contacts_key_for_user_sid(user_sid: &str) -> Result<String> {
    scoped_key_for_user_sid(CONTACTS_SECRET_KEY, user_sid)
}

/// Default renewal lead time before certificate/session expiry (7 days).
pub const DEFAULT_RENEWAL_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;

/// Default BLE advertisement rotation period (seconds) for rotating contact short-hash
/// windows and rolling 3-byte BLE tags.
pub const DEFAULT_BLE_ROTATION_PERIOD_SECS: u64 = 15;

/// Schema version tag embedded in persisted session blobs for forward compatibility.
const SESSION_SCHEMA_VERSION: u32 = 1;

/// Non-secret status summary of the local Apple ID identity session.
///
/// Safe to expose over Named Pipe IPC and render in WinUI 3 settings/diagnostics without
/// leaking private keys, session tokens, or raw account identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityStatus {
    /// No Apple ID session is currently signed in.
    SignedOut,
    /// Session and identity certificate are valid and outside the renewal lead window.
    Active {
        /// Privacy-redacted account hint (e.g. `al***@icloud.com`).
        account_hint_redacted: String,
        /// Unix timestamp (seconds) when the short-lived certificate/session expires.
        expires_at_unix: u64,
        /// Lowercase SHA-256 hex fingerprint of the active identity certificate.
        cert_fingerprint_sha256: String,
        /// Number of cryptographically verified own devices registered.
        own_device_count: usize,
        /// Number of trusted contacts stored in the contact book.
        contact_count: usize,
    },
    /// Session is still valid, but within the renewal window and should be refreshed.
    ExpiringSoon {
        /// Privacy-redacted account hint (e.g. `al***@icloud.com`).
        account_hint_redacted: String,
        /// Unix timestamp (seconds) when the short-lived certificate/session expires.
        expires_at_unix: u64,
        /// Lowercase SHA-256 hex fingerprint of the active identity certificate.
        cert_fingerprint_sha256: String,
        /// Number of cryptographically verified own devices registered.
        own_device_count: usize,
        /// Number of trusted contacts stored in the contact book.
        contact_count: usize,
        /// Seconds remaining until expiry.
        seconds_remaining: u64,
    },
    /// Session or identity certificate has expired; `ContactsOnly` rejects peers until renewed.
    Expired {
        /// Privacy-redacted account hint (e.g. `al***@icloud.com`).
        account_hint_redacted: String,
        /// Unix timestamp (seconds) when the certificate/session expired.
        expires_at_unix: u64,
        /// Lowercase SHA-256 hex fingerprint of the expired identity certificate.
        cert_fingerprint_sha256: String,
    },
}

/// Already-exchanged, short-lived Apple ID session material supplied to
/// [`IdentityManager::sign_in_with_session`].
///
/// **Hard Security Redline**: This struct intentionally has NO password field. Any interactive
/// Apple ID authentication exchange (SRP / 2FA) occurs ephemerally outside this store and
/// passes only the resulting opaque short-lived token + identity cert/key here.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VerifiedSessionInput {
    /// Apple ID Directory Services ID (DSID).
    pub account_dsid: String,
    /// Account hint (email/phone/alias) which is immediately redacted via
    /// [`redact_account_hint`] before storage.
    pub account_hint: String,
    /// Opaque short-lived session token (never a plaintext password).
    pub session_token: Zeroizing<Vec<u8>>,
    /// X.509 identity certificate bytes (raw DER or PEM).
    pub identity_cert: Vec<u8>,
    /// Private key bytes corresponding to `identity_cert` (raw DER or PEM).
    pub identity_key: Zeroizing<Vec<u8>>,
    /// Canonicalized SHA-256 hashes of the signed-in user's own email(s)/phone(s) used for
    /// outgoing Apple Continuity BLE short-hash advertisements.
    #[zeroize(skip)]
    pub self_identifiers: Vec<ContactHash>,
    /// Unix timestamp (seconds) when this session/certificate was issued.
    pub issued_at_unix: u64,
    /// Unix timestamp (seconds) when this session/certificate expires.
    pub expires_at_unix: u64,
    /// Initial contact book (trusted contacts + verified own devices).
    #[zeroize(skip)]
    pub contact_book: ContactBook,
    /// Whether cryptographically verified own devices may auto-accept incoming transfers.
    pub auto_accept_own_devices: bool,
}

impl fmt::Debug for VerifiedSessionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedSessionInput")
            .field("account_dsid", &"<redacted>")
            .field("account_hint", &redact_account_hint(&self.account_hint))
            .field("session_token", &"<redacted>")
            .field("identity_cert_len", &self.identity_cert.len())
            .field("identity_key", &"<redacted>")
            .field("self_identifier_count", &self.self_identifiers.len())
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("auto_accept_own_devices", &self.auto_accept_own_devices)
            .finish()
    }
}

/// Input bundle for rotating the active Apple ID identity certificate and private key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CertificateRotation {
    /// New X.509 identity certificate bytes (raw DER or PEM).
    pub identity_cert: Vec<u8>,
    /// New private key bytes (raw DER or PEM).
    pub identity_key: Zeroizing<Vec<u8>>,
    /// Optional refreshed short-lived opaque session token.
    pub new_session_token: Option<Zeroizing<Vec<u8>>>,
    /// Unix timestamp (seconds) when the rotated certificate was issued.
    pub issued_at_unix: u64,
    /// Unix timestamp (seconds) when the rotated certificate expires.
    pub expires_at_unix: u64,
}

impl fmt::Debug for CertificateRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateRotation")
            .field("identity_cert_len", &self.identity_cert.len())
            .field("identity_key", &"<redacted>")
            .field("has_new_session_token", &self.new_session_token.is_some())
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Encrypted-at-rest session record stored via [`SecretStore`].
///
/// Contains ZERO plaintext passwords; sensitive byte buffers are wrapped in
/// [`Zeroizing<Vec<u8>>`] and zeroized on drop.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredIdentitySession {
    schema_version: u32,
    account_dsid: String,
    account_hint_redacted: String,
    #[serde(with = "zeroizing_bytes_b64")]
    session_token: Zeroizing<Vec<u8>>,
    #[serde(with = "bytes_b64")]
    identity_cert_der: Vec<u8>,
    #[serde(with = "zeroizing_bytes_b64")]
    identity_key_der: Zeroizing<Vec<u8>>,
    #[zeroize(skip)]
    cert_fingerprint_sha256: CertFingerprint,
    #[zeroize(skip)]
    self_identifiers: Vec<ContactHash>,
    issued_at_unix: u64,
    expires_at_unix: u64,
    #[zeroize(skip)]
    contact_book: ContactBook,
    auto_accept_own_devices: bool,
    /// Optional Apple-signed CMS `SenderRecordData` blob attached to outbound `/Discover` and
    /// `/Ask` requests so "Contacts Only" Apple devices recognize this signed-in account.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_bytes_b64"
    )]
    sender_record_cms: Option<Vec<u8>>,
}

mod opt_bytes_b64 {
    use crate::cert::{decode_base64, encode_base64};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(
        v: &Option<Vec<u8>>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&encode_base64(b)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|e| decode_base64(&e).map_err(serde::de::Error::custom))
            .transpose()
    }
}

mod zeroizing_bytes_b64 {
    use crate::cert::{decode_base64, encode_base64};
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;
    pub fn serialize<S: Serializer>(
        v: &Zeroizing<Vec<u8>>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&Zeroizing::new(encode_base64(v.as_slice())))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, D::Error> {
        let encoded = Zeroizing::new(String::deserialize(d)?);
        decode_base64(&encoded)
            .map(Zeroizing::new)
            .map_err(serde::de::Error::custom)
    }
}

mod bytes_b64 {
    use crate::cert::{decode_base64, encode_base64};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&encode_base64(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        decode_base64(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl fmt::Debug for StoredIdentitySession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredIdentitySession")
            .field("schema_version", &self.schema_version)
            .field("account_hint_redacted", &self.account_hint_redacted)
            .field("session_token", &"<redacted>")
            .field("identity_key_der", &"<redacted>")
            .field("cert_fingerprint_sha256", &self.cert_fingerprint_sha256)
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("own_device_count", &self.contact_book.own_device_count())
            .field("contact_count", &self.contact_book.contact_count())
            .field("auto_accept_own_devices", &self.auto_accept_own_devices)
            .finish()
    }
}

/// Manages Apple ID identity session persistence, certificate expiry/renewal, contact book
/// policy evaluation, and BLE short-hash generation.
pub struct IdentityManager<S: SecretStore> {
    store: S,
    secret_key: String,
    contacts_secret_key: String,
    renewal_window_secs: u64,
    session: Option<StoredIdentitySession>,
    local_contacts: ContactBook,
    loaded: bool,
}

impl<S: SecretStore> fmt::Debug for IdentityManager<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityManager")
            .field("secret_key", &self.secret_key)
            .field("contacts_secret_key", &self.contacts_secret_key)
            .field("renewal_window_secs", &self.renewal_window_secs)
            .field("signed_in", &self.session.is_some())
            .field("local_contact_count", &self.local_contacts.contact_count())
            .finish()
    }
}

impl<S: SecretStore> IdentityManager<S> {
    /// Creates a new [`IdentityManager`] backed by `store` using [`SESSION_SECRET_KEY`] and
    /// [`DEFAULT_RENEWAL_WINDOW_SECS`].
    pub fn new(store: S) -> Self {
        Self::with_renewal_window(store, DEFAULT_RENEWAL_WINDOW_SECS)
    }

    /// Creates a new [`IdentityManager`] with a custom pre-expiry renewal window (in seconds).
    pub fn with_renewal_window(store: S, renewal_window_secs: u64) -> Self {
        Self {
            store,
            secret_key: SESSION_SECRET_KEY.to_string(),
            contacts_secret_key: CONTACTS_SECRET_KEY.to_string(),
            renewal_window_secs,
            session: None,
            local_contacts: ContactBook::new(),
            loaded: false,
        }
    }

    /// Creates a new [`IdentityManager`] scoped to a specific Windows user SID (Issue #19).
    pub fn for_user_sid(store: S, user_sid: &str) -> Result<Self> {
        let mut mgr = Self::new(store);
        mgr.secret_key = session_key_for_user_sid(user_sid)?;
        mgr.contacts_secret_key = contacts_key_for_user_sid(user_sid)?;
        Ok(mgr)
    }

    /// Returns the active [`SecretStore`] key used for the Apple ID session by this manager.
    pub fn secret_key(&self) -> &str {
        &self.secret_key
    }

    /// Returns the active [`SecretStore`] key used for standalone local trusted contacts.
    pub fn contacts_secret_key(&self) -> &str {
        &self.contacts_secret_key
    }

    /// Updates active keys for `user_sid`, returning `true` if keys were already selected & loaded.
    fn select_user_sid_keys(&mut self, user_sid: &str) -> Result<bool> {
        let next_key = session_key_for_user_sid(user_sid)?;
        let next_contacts_key = contacts_key_for_user_sid(user_sid)?;
        if self.secret_key == next_key && self.contacts_secret_key == next_contacts_key {
            return Ok(self.loaded);
        }
        self.session = None;
        self.local_contacts = ContactBook::new();
        self.secret_key = next_key;
        self.contacts_secret_key = next_contacts_key;
        self.loaded = false;
        Ok(false)
    }

    /// Switches the active [`SecretStore`] keys to a specific Windows user SID, clearing any
    /// cached in-memory session/contacts from a previous user and loading the new user's persisted
    /// state.
    ///
    /// If this manager already loaded `user_sid`, returns the cached in-memory status without
    /// redundant disk reads or DPAPI decryption. If a persisted blob for `user_sid` is corrupted
    /// or undecryptable, the unreadable blob is wiped and the manager resets cleanly instead of
    /// deadlocking subsequent sign-in attempts.
    pub fn switch_user_sid(&mut self, user_sid: &str) -> Result<IdentityStatus> {
        if self.select_user_sid_keys(user_sid)? {
            return Ok(self.status(unix_now()));
        }
        self.load_session_recovering()
    }

    /// Selects the active [`SecretStore`] keys for `user_sid` without attempting to decrypt any
    /// previous blob, clearing any in-memory session/contacts so a fresh
    /// [`Self::sign_in_with_session`] can cleanly overwrite broken persisted state.
    pub fn select_user_sid_for_sign_in(&mut self, user_sid: &str) -> Result<()> {
        let _ = self.select_user_sid_keys(user_sid)?;
        Ok(())
    }

    /// Loads any persisted session and standalone local contacts for the active keys, gracefully
    /// wiping corrupted or undecryptable credential blobs so users can re-sign-in without manual
    /// file deletion.
    pub fn load_session_recovering(&mut self) -> Result<IdentityStatus> {
        self.load_session_recovering_at(unix_now())
    }

    /// Deterministic-clock variant of [`Self::load_session_recovering`].
    pub fn load_session_recovering_at(&mut self, now_unix: u64) -> Result<IdentityStatus> {
        if let Err(err) = self.load_local_contacts() {
            if err.is_unrecoverable_credential_error() {
                tracing::warn!(
                    key = %self.contacts_secret_key,
                    error = %err,
                    "persisted local trusted contacts blob is corrupted or undecryptable; clearing it"
                );
                self.local_contacts = ContactBook::new();
                let _ = self.store.delete(&self.contacts_secret_key);
            } else {
                return Err(err);
            }
        }
        match self.load_session_record_at(now_unix) {
            Ok(status) => {
                self.loaded = true;
                Ok(status)
            }
            Err(err) if err.is_unrecoverable_credential_error() => {
                tracing::warn!(
                    key = %self.secret_key,
                    error = %err,
                    "persisted identity credential blob is corrupted or undecryptable; clearing it and resetting to SignedOut"
                );
                self.session = None;
                self.loaded = true;
                let _ = self.store.delete(&self.secret_key);
                Ok(IdentityStatus::SignedOut)
            }
            Err(err) => Err(err),
        }
    }

    /// Returns a shared reference to the underlying [`SecretStore`].
    pub fn secret_store(&self) -> &S {
        &self.store
    }

    /// Signs in using already-exchanged short-lived session material, persists it encrypted
    /// via [`SecretStore`], and returns the resulting [`IdentityStatus`].
    ///
    /// Uses the current system wall clock; see [`Self::sign_in_with_session_at`] for
    /// deterministic clock injection in tests.
    pub fn sign_in_with_session(&mut self, input: VerifiedSessionInput) -> Result<IdentityStatus> {
        self.sign_in_with_session_at(input, unix_now())
    }

    /// Deterministic-clock variant of [`Self::sign_in_with_session`].
    pub fn sign_in_with_session_at(
        &mut self,
        input: VerifiedSessionInput,
        now_unix: u64,
    ) -> Result<IdentityStatus> {
        let account_dsid = input.account_dsid.trim().to_string();
        if account_dsid.is_empty() {
            return Err(IdentityError::InvalidSession {
                reason: "account DSID cannot be empty".to_string(),
            });
        }
        if input.session_token.is_empty() {
            return Err(IdentityError::InvalidSession {
                reason: "session token cannot be empty".to_string(),
            });
        }
        validate_expiry_window(
            input.issued_at_unix,
            input.expires_at_unix,
            now_unix,
            "session",
        )?;

        let cert_der = parse_pem_or_der_certificate(&input.identity_cert)?;
        let key_der = parse_pem_or_der_private_key(&input.identity_key)?;
        let fingerprint = cert_sha256_fingerprint(&cert_der);
        let account_hint_redacted = redact_account_hint(&input.account_hint);

        let record = StoredIdentitySession {
            schema_version: SESSION_SCHEMA_VERSION,
            account_dsid,
            account_hint_redacted,
            session_token: Zeroizing::new(input.session_token.to_vec()),
            identity_cert_der: cert_der,
            identity_key_der: key_der,
            cert_fingerprint_sha256: fingerprint,
            self_identifiers: dedup_hashes(input.self_identifiers.clone()),
            issued_at_unix: input.issued_at_unix,
            expires_at_unix: input.expires_at_unix,
            contact_book: input.contact_book.clone(),
            auto_accept_own_devices: input.auto_accept_own_devices,
            sender_record_cms: None,
        };

        self.persist_record(&record)?;
        self.session = Some(record);
        self.loaded = true;

        tracing::info!(
            cert_fp = %fingerprint,
            "Apple ID identity session persisted via SecretStore"
        );
        Ok(self.status(now_unix))
    }

    /// Loads and decrypts any previously persisted session from [`SecretStore`].
    pub fn load_session(&mut self) -> Result<IdentityStatus> {
        self.load_session_at(unix_now())
    }

    /// Deterministic-clock variant of [`Self::load_session`].
    pub fn load_session_at(&mut self, now_unix: u64) -> Result<IdentityStatus> {
        self.load_local_contacts()?;
        let status = self.load_session_record_at(now_unix)?;
        self.loaded = true;
        Ok(status)
    }

    fn load_local_contacts(&mut self) -> Result<()> {
        if let Some(raw_contacts) = self.store.load(&self.contacts_secret_key)? {
            let book: ContactBook = serde_json::from_slice(&raw_contacts).map_err(|_| {
                IdentityError::Serialization {
                    reason: "failed to deserialize persisted local trusted contacts".to_string(),
                }
            })?;
            self.local_contacts = book;
        } else {
            self.local_contacts = ContactBook::new();
        }
        Ok(())
    }

    fn load_session_record_at(&mut self, now_unix: u64) -> Result<IdentityStatus> {
        let Some(raw) = self.store.load(&self.secret_key)? else {
            self.session = None;
            return Ok(IdentityStatus::SignedOut);
        };

        let record: StoredIdentitySession =
            serde_json::from_slice(&raw).map_err(|_| IdentityError::Serialization {
                reason: "failed to deserialize persisted identity session".to_string(),
            })?;

        if record.schema_version != SESSION_SCHEMA_VERSION {
            return Err(IdentityError::InvalidSession {
                reason: format!(
                    "unsupported session schema version {}",
                    record.schema_version
                ),
            });
        }
        if record.account_dsid.trim().is_empty() || record.session_token.is_empty() {
            return Err(IdentityError::InvalidSession {
                reason: "persisted session is missing required DSID or token".to_string(),
            });
        }

        // Re-validate stored raw DER structures and certificate fingerprint in-place (zero copies).
        if record.identity_cert_der.len() > MAX_CERT_OR_KEY_BYTES
            || record.identity_key_der.len() > MAX_CERT_OR_KEY_BYTES
        {
            return Err(IdentityError::InvalidCertificate {
                reason: format!(
                    "persisted certificate or key exceeds maximum allowed size ({MAX_CERT_OR_KEY_BYTES} bytes)"
                ),
            });
        }
        validate_asn1_der_sequence(&record.identity_cert_der, "X.509 certificate")?;
        validate_asn1_der_sequence(&record.identity_key_der, "private key")?;
        let computed_fp = cert_sha256_fingerprint(&record.identity_cert_der);
        if computed_fp != record.cert_fingerprint_sha256 {
            return Err(IdentityError::InvalidSession {
                reason: "persisted certificate fingerprint does not match certificate DER"
                    .to_string(),
            });
        }

        self.session = Some(record);
        Ok(self.status(now_unix))
    }

    fn unique_contact_count(&self, session_book: &ContactBook) -> usize {
        if self.local_contacts.contact_count() == 0 {
            return session_book.contact_count();
        }
        if session_book.contact_count() == 0 {
            return self.local_contacts.contact_count();
        }
        let mut ids: HashSet<&str> = HashSet::with_capacity(
            session_book.contact_count() + self.local_contacts.contact_count(),
        );
        for c in session_book.contacts() {
            ids.insert(c.contact_id.as_str());
        }
        for c in self.local_contacts.contacts() {
            ids.insert(c.contact_id.as_str());
        }
        ids.len()
    }

    /// Computes the non-secret [`IdentityStatus`] at `now_unix`.
    pub fn status(&self, now_unix: u64) -> IdentityStatus {
        let Some(sess) = self.session.as_ref() else {
            return IdentityStatus::SignedOut;
        };
        let account_hint_redacted = sess.account_hint_redacted.clone();
        let expires_at_unix = sess.expires_at_unix;
        let cert_fingerprint_sha256 = sess.cert_fingerprint_sha256.to_hex();
        if now_unix >= expires_at_unix {
            return IdentityStatus::Expired {
                account_hint_redacted,
                expires_at_unix,
                cert_fingerprint_sha256,
            };
        }
        let contact_count = self.unique_contact_count(&sess.contact_book);
        let own_device_count = sess.contact_book.own_device_count();
        let remaining = expires_at_unix - now_unix;
        if remaining <= self.renewal_window_secs {
            IdentityStatus::ExpiringSoon {
                account_hint_redacted,
                expires_at_unix,
                cert_fingerprint_sha256,
                own_device_count,
                contact_count,
                seconds_remaining: remaining,
            }
        } else {
            IdentityStatus::Active {
                account_hint_redacted,
                expires_at_unix,
                cert_fingerprint_sha256,
                own_device_count,
                contact_count,
            }
        }
    }

    /// Returns `true` when a signed-in session is expiring soon or already expired and
    /// requires certificate/session renewal.
    pub fn needs_renewal(&self, now_unix: u64) -> bool {
        self.session.as_ref().is_some_and(|sess| {
            sess.expires_at_unix.saturating_sub(now_unix) <= self.renewal_window_secs
        })
    }

    /// Rotates the active identity certificate, private key, and optional session token,
    /// atomically re-persisting via [`SecretStore`] and zeroizing the replaced key material.
    pub fn rotate_certificate(&mut self, rotation: CertificateRotation) -> Result<IdentityStatus> {
        self.rotate_certificate_at(rotation, unix_now())
    }

    /// Deterministic-clock variant of [`Self::rotate_certificate`].
    pub fn rotate_certificate_at(
        &mut self,
        rotation: CertificateRotation,
        now_unix: u64,
    ) -> Result<IdentityStatus> {
        let Some(existing) = self.session.as_ref() else {
            return Err(IdentityError::NotSignedIn);
        };
        validate_expiry_window(
            rotation.issued_at_unix,
            rotation.expires_at_unix,
            now_unix,
            "rotated certificate",
        )?;
        if let Some(ref token) = rotation.new_session_token
            && token.is_empty()
        {
            return Err(IdentityError::InvalidSession {
                reason: "refreshed session token cannot be empty".to_string(),
            });
        }

        let new_cert_der = parse_pem_or_der_certificate(&rotation.identity_cert)?;
        let new_key_der = parse_pem_or_der_private_key(&rotation.identity_key)?;
        let new_fp = cert_sha256_fingerprint(&new_cert_der);

        let updated = StoredIdentitySession {
            schema_version: SESSION_SCHEMA_VERSION,
            account_dsid: existing.account_dsid.clone(),
            account_hint_redacted: existing.account_hint_redacted.clone(),
            session_token: match rotation.new_session_token.as_ref() {
                Some(tok) => Zeroizing::new(tok.to_vec()),
                None => Zeroizing::new(existing.session_token.to_vec()),
            },
            identity_cert_der: new_cert_der,
            identity_key_der: new_key_der,
            cert_fingerprint_sha256: new_fp,
            self_identifiers: existing.self_identifiers.clone(),
            issued_at_unix: rotation.issued_at_unix,
            expires_at_unix: rotation.expires_at_unix,
            contact_book: existing.contact_book.clone(),
            auto_accept_own_devices: existing.auto_accept_own_devices,
            sender_record_cms: existing.sender_record_cms.clone(),
        };

        // Persist first so a storage error does not corrupt in-memory state.
        self.persist_record(&updated)?;

        // Replace in-memory session; dropping old session zeroizes old key & token.
        let old = self.session.replace(updated);
        drop(old);

        tracing::info!(cert_fp = %new_fp, "Apple ID identity certificate rotated");
        Ok(self.status(now_unix))
    }

    /// Signs out of the active Apple ID session: wipes the encrypted blob from
    /// [`SecretStore`] and explicitly zeroizes & drops in-memory key/token material.
    pub fn sign_out(&mut self) -> Result<()> {
        if let Some(mut sess) = self.session.take() {
            sess.zeroize();
            drop(sess);
        }
        self.store.delete(&self.secret_key)?;
        tracing::info!("Apple ID identity session signed out and wiped");
        Ok(())
    }

    /// Evaluates whether an incoming AirDrop peer should be auto-accepted, prompted, or
    /// rejected under `mode` using the current wall clock.
    pub fn evaluate_incoming_peer(
        &self,
        mode: VisibilityMode,
        claim: &PeerIdentityClaim,
    ) -> AccessDecision {
        self.evaluate_incoming_peer_at(mode, claim, unix_now())
    }

    /// Deterministic-clock variant of [`Self::evaluate_incoming_peer`].
    pub fn evaluate_incoming_peer_at(
        &self,
        mode: VisibilityMode,
        claim: &PeerIdentityClaim,
        now_unix: u64,
    ) -> AccessDecision {
        let ctx = self.session.as_ref().map(|sess| ActivePolicyContext {
            account_dsid: &sess.account_dsid,
            self_identifiers: &sess.self_identifiers,
            contact_book: &sess.contact_book,
            auto_accept_own_devices: sess.auto_accept_own_devices,
            is_expired: now_unix >= sess.expires_at_unix,
        });
        let local = (self.local_contacts.contact_count() > 0).then_some(&self.local_contacts);
        eval_policy(mode, ctx, local, claim)
    }

    /// Generates deduplicated 2-byte Apple Continuity BLE short hashes for the signed-in
    /// user's own identifiers, ready to feed into `owly-airdrop` BLE advertisements.
    ///
    /// Returns an empty vector when signed out (anonymous BLE advertisement).
    pub fn generate_ble_short_hashes(&self) -> Vec<BleShortHash> {
        let Some(sess) = self.session.as_ref() else {
            return Vec::new();
        };
        collect_ble_short_hashes(&sess.self_identifiers)
    }

    /// Expiry-aware variant of [`Self::generate_ble_short_hashes`]: returns an empty vector
    /// if the session is signed out or expired at `now_unix`.
    pub fn generate_ble_short_hashes_at(&self, now_unix: u64) -> Vec<BleShortHash> {
        let Some(sess) = self.session.as_ref() else {
            return Vec::new();
        };
        if now_unix >= sess.expires_at_unix {
            return Vec::new();
        }
        collect_ble_short_hashes(&sess.self_identifiers)
    }

    /// Returns the 4-slot `[[u8; 2]; 4]` array directly compatible with
    /// `owly_airdrop::proto::ble::Advert.hashes` (zero-padded when fewer than 4 hashes).
    pub fn generate_ble_advert_slots(&self) -> [[u8; 2]; 4] {
        hashes_to_advert_slots(self.generate_ble_short_hashes())
    }

    /// Expiry-aware variant of [`Self::generate_ble_advert_slots`]: returns all-zero
    /// anonymous slots when signed out or expired at `now_unix`.
    pub fn generate_ble_advert_slots_at(&self, now_unix: u64) -> [[u8; 2]; 4] {
        hashes_to_advert_slots(self.generate_ble_short_hashes_at(now_unix))
    }

    /// Returns deduplicated 2-byte Apple Continuity BLE short hashes combining the active
    /// session's self identifiers followed by trusted contact hashes (empty when signed out
    /// or expired).
    pub fn generate_active_ble_short_hashes(&self) -> Vec<BleShortHash> {
        self.generate_active_ble_short_hashes_at(unix_now())
    }

    /// Deterministic-clock variant of [`Self::generate_active_ble_short_hashes`].
    pub fn generate_active_ble_short_hashes_at(&self, now_unix: u64) -> Vec<BleShortHash> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut push = |short: BleShortHash| {
            if seen.insert(short) {
                out.push(short);
            }
        };
        if let Some(sess) = self.session.as_ref() {
            if now_unix >= sess.expires_at_unix {
                return Vec::new();
            }
            for hash in &sess.self_identifiers {
                push(hash.ble_short_hash());
            }
            for short in sess.contact_book.contact_ble_short_hashes() {
                push(short);
            }
        }
        for short in self.local_contacts.contact_ble_short_hashes() {
            push(short);
        }
        out
    }

    /// Returns the 4-slot `[[u8; 2]; 4]` BLE advert payload combining active self and contact
    /// 2-byte short hashes (zero-padded; all-zero when signed out or expired).
    pub fn generate_active_ble_advert_slots(&self) -> [[u8; 2]; 4] {
        self.generate_active_ble_advert_slots_at(unix_now())
    }

    /// Deterministic-clock variant of [`Self::generate_active_ble_advert_slots`].
    pub fn generate_active_ble_advert_slots_at(&self, now_unix: u64) -> [[u8; 2]; 4] {
        hashes_to_advert_slots(self.generate_active_ble_short_hashes_at(now_unix))
    }

    /// Returns the number of 4-slot rotation windows needed to broadcast all active self +
    /// trusted contact BLE short hashes without static truncation.
    pub fn ble_advert_window_count_at(&self, now_unix: u64) -> usize {
        let total = self.generate_active_ble_short_hashes_at(now_unix).len();
        if total == 0 { 1 } else { total.div_ceil(4) }
    }

    /// Returns the 4-slot BLE advert window at `window_index` across all active self + trusted
    /// contact short hashes (rotating cleanly instead of permanently truncating after 4 entries).
    pub fn generate_rotating_ble_advert_slots_at(
        &self,
        now_unix: u64,
        window_index: usize,
    ) -> [[u8; 2]; 4] {
        let all = self.generate_active_ble_short_hashes_at(now_unix);
        hashes_to_rotating_advert_slots(&all, window_index)
    }

    /// Returns the time-rotated 4-slot BLE advert window at `now_unix`, advancing windows every
    /// `rotation_period_secs` seconds (minimum 1 second).
    pub fn generate_time_rotated_ble_advert_slots_at(
        &self,
        now_unix: u64,
        rotation_period_secs: u64,
    ) -> [[u8; 2]; 4] {
        let period = rotation_period_secs.max(1);
        let window_index = usize::try_from(now_unix / period).unwrap_or(0);
        self.generate_rotating_ble_advert_slots_at(now_unix, window_index)
    }

    /// Computes a rotating 3-byte Apple Continuity BLE advert tag for `now_unix` and
    /// `rotation_period_secs` so the 3-byte tag changes periodically rather than staying static.
    pub fn generate_rotating_ble_tag_at(
        &self,
        now_unix: u64,
        rotation_period_secs: u64,
    ) -> [u8; 3] {
        let period = rotation_period_secs.max(1);
        let epoch = now_unix / period;
        let mut hasher = Sha256::new();
        hasher.update(b"JustDrop.BleTag.v1");
        hasher.update(epoch.to_be_bytes());
        if let Some(sess) = self.session.as_ref() {
            hasher.update(sess.cert_fingerprint_sha256.as_bytes());
        } else {
            hasher.update(self.secret_key.as_bytes());
        }
        let digest = hasher.finalize();
        [digest[0], digest[1], digest[2]]
    }

    /// Returns the signed-in user's own canonicalized contact hashes, if signed in.
    pub fn self_identifiers(&self) -> &[ContactHash] {
        self.session
            .as_ref()
            .map(|s| s.self_identifiers.as_slice())
            .unwrap_or(&[])
    }

    /// Returns whether cryptographic own-device auto-accept is enabled for the active session.
    pub fn auto_accept_own_devices(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| s.auto_accept_own_devices)
    }

    /// Returns the active Apple-signed CMS `SenderRecordData` blob, if present.
    pub fn identity_sender_record(&self) -> Option<&[u8]> {
        self.session
            .as_ref()
            .and_then(|s| s.sender_record_cms.as_deref())
    }

    /// Stores or clears the Apple-signed CMS `SenderRecordData` blob for outbound authenticated
    /// AirDrop `/Discover` and `/Ask` requests, persisting it via [`SecretStore`].
    pub fn set_identity_sender_record(&mut self, record: Option<Vec<u8>>) -> Result<()> {
        let next = record.filter(|b| !b.is_empty());
        let prev = {
            let sess = self.session.as_mut().ok_or(IdentityError::NotSignedIn)?;
            if sess.sender_record_cms == next {
                return Ok(());
            }
            std::mem::replace(&mut sess.sender_record_cms, next)
        };
        if let Err(err) = self.persist_current() {
            if let Some(sess) = self.session.as_mut() {
                sess.sender_record_cms = prev;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Returns the active session's Apple ID DSID, if signed in.
    pub fn account_dsid(&self) -> Option<&str> {
        self.session.as_ref().map(|s| s.account_dsid.as_str())
    }

    /// Returns a reference to the active session's [`ContactBook`], if signed in.
    pub fn contact_book(&self) -> Option<&ContactBook> {
        self.session.as_ref().map(|s| &s.contact_book)
    }

    /// Returns a reference to standalone local trusted contacts stored independently of any
    /// Apple ID session.
    pub fn local_contact_book(&self) -> &ContactBook {
        &self.local_contacts
    }

    /// Returns all trusted contacts across the active session (when signed in) and the
    /// standalone local contact book, deduplicated by `contact_id`.
    pub fn all_trusted_contacts(&self) -> Vec<TrustedContact> {
        let mut out = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for contact in self
            .session
            .iter()
            .flat_map(|s| s.contact_book.contacts())
            .chain(self.local_contacts.contacts())
        {
            if seen.insert(contact.contact_id.as_str()) {
                out.push(contact.clone());
            }
        }
        out
    }

    /// Returns `true` when at least one trusted contact is configured locally (independent of
    /// Apple ID sign-in state).
    pub fn has_local_contacts(&self) -> bool {
        self.local_contacts.contact_count() > 0
    }

    /// Returns the active identity certificate DER bytes, if signed in.
    pub fn identity_certificate_der(&self) -> Option<&[u8]> {
        self.session
            .as_ref()
            .map(|s| s.identity_cert_der.as_slice())
    }

    /// Returns the active identity private key DER bytes wrapped in a borrow, if signed in.
    pub fn identity_private_key_der(&self) -> Option<&[u8]> {
        self.session.as_ref().map(|s| s.identity_key_der.as_slice())
    }

    fn mutate_session_book<R>(
        &mut self,
        f: impl FnOnce(&mut StoredIdentitySession) -> Result<(bool, R)>,
    ) -> Result<R> {
        let (changed, res, prev) = {
            let sess = self.session.as_mut().ok_or(IdentityError::NotSignedIn)?;
            let prev = sess.contact_book.clone();
            let (changed, res) = f(sess)?;
            (changed, res, prev)
        };
        if changed && let Err(err) = self.persist_current() {
            if let Some(sess) = self.session.as_mut() {
                sess.contact_book = prev;
            }
            return Err(err);
        }
        Ok(res)
    }

    /// Adds or replaces a trusted contact and re-persists via [`SecretStore`].
    ///
    /// When signed into an Apple ID session, updates the session contact book; when signed
    /// out, persists into the standalone per-user local trusted contact book so users can
    /// authorize trusted contacts without importing an Apple ID PEM session.
    pub fn upsert_trusted_contact(&mut self, contact: TrustedContact) -> Result<()> {
        if self.session.is_some() {
            self.mutate_session_book(|s| {
                s.contact_book.upsert_contact(contact);
                Ok((true, ()))
            })
        } else {
            let prev = self.local_contacts.clone();
            self.local_contacts.upsert_contact(contact);
            if let Err(err) = self.persist_local_contacts() {
                self.local_contacts = prev;
                return Err(err);
            }
            Ok(())
        }
    }

    fn mutate_contacts_and_persist(
        &mut self,
        mut op: impl FnMut(&mut ContactBook) -> bool,
    ) -> Result<bool> {
        let prev_sess = self.session.as_ref().map(|s| s.contact_book.clone());
        let prev_local = self.local_contacts.clone();
        let removed_session = self
            .session
            .as_mut()
            .is_some_and(|s| op(&mut s.contact_book));
        let removed_local = op(&mut self.local_contacts);
        if removed_session && let Err(err) = self.persist_current() {
            if let (Some(sess), Some(prev)) = (self.session.as_mut(), prev_sess) {
                sess.contact_book = prev;
            }
            self.local_contacts = prev_local;
            return Err(err);
        }
        if removed_local && let Err(err) = self.persist_local_contacts() {
            self.local_contacts = prev_local;
            return Err(err);
        }
        Ok(removed_session || removed_local)
    }

    /// Removes a trusted contact by ID across both the active session (if signed in) and the
    /// standalone local trusted contact book, re-persisting whichever changed.
    pub fn remove_trusted_contact(&mut self, contact_id: &str) -> Result<bool> {
        self.mutate_contacts_and_persist(|book| book.remove_contact(contact_id))
    }

    /// Removes a trusted contact identifier by its SHA-256 [`ContactHash`] across both the
    /// active session (if signed in) and standalone local trusted contacts, re-persisting.
    pub fn remove_trusted_contact_by_hash(&mut self, hash: &ContactHash) -> Result<bool> {
        self.mutate_contacts_and_persist(|book| book.remove_contact_by_hash(hash))
    }

    /// Registers or updates a cryptographically verified own device belonging to the active
    /// session's Apple ID DSID and re-persists.
    pub fn register_own_device(&mut self, device: VerifiedOwnDevice) -> Result<()> {
        self.mutate_session_book(|sess| {
            if device.apple_dsid != sess.account_dsid {
                return Err(IdentityError::InvalidIdentifier {
                    kind: "apple_dsid",
                    reason: "own device DSID does not match active Apple ID session".to_string(),
                });
            }
            sess.contact_book.upsert_own_device(device)?;
            Ok((true, ()))
        })
    }

    /// Removes a verified own device by certificate fingerprint and re-persists.
    pub fn remove_own_device(&mut self, cert_fingerprint: &CertFingerprint) -> Result<bool> {
        self.mutate_session_book(|sess| {
            let removed = sess.contact_book.remove_own_device(cert_fingerprint);
            Ok((removed, removed))
        })
    }

    /// Enables or disables cryptographic own-device auto-accept and re-persists.
    pub fn set_auto_accept_own_devices(&mut self, enabled: bool) -> Result<()> {
        let prev = {
            let sess = self.session.as_mut().ok_or(IdentityError::NotSignedIn)?;
            if sess.auto_accept_own_devices == enabled {
                return Ok(());
            }
            std::mem::replace(&mut sess.auto_accept_own_devices, enabled)
        };
        if let Err(err) = self.persist_current() {
            if let Some(sess) = self.session.as_mut() {
                sess.auto_accept_own_devices = prev;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Adds one of the signed-in user's own canonicalized identifier hashes for BLE wake
    /// advertisements and re-persists.
    pub fn add_self_identifier(&mut self, hash: ContactHash) -> Result<()> {
        let added = {
            let sess = self.session.as_mut().ok_or(IdentityError::NotSignedIn)?;
            if !sess.self_identifiers.iter().any(|h| h == &hash) {
                sess.self_identifiers.push(hash);
                true
            } else {
                false
            }
        };
        if added && let Err(err) = self.persist_current() {
            if let Some(sess) = self.session.as_mut() {
                sess.self_identifiers.pop();
            }
            return Err(err);
        }
        Ok(())
    }

    fn persist_json<T: Serialize>(&self, key: &str, value: &T, label: &str) -> Result<()> {
        let serialized = Zeroizing::new(serde_json::to_vec(value).map_err(|_| {
            IdentityError::Serialization {
                reason: format!("failed to serialize {label}"),
            }
        })?);
        self.store.store(key, &serialized)
    }

    fn persist_local_contacts(&self) -> Result<()> {
        if self.local_contacts.contact_count() == 0 && self.local_contacts.own_device_count() == 0 {
            return self.store.delete(&self.contacts_secret_key);
        }
        self.persist_json(
            &self.contacts_secret_key,
            &self.local_contacts,
            "local trusted contacts",
        )
    }

    fn persist_current(&self) -> Result<()> {
        let sess = self.session.as_ref().ok_or(IdentityError::NotSignedIn)?;
        self.persist_record(sess)
    }

    fn persist_record(&self, record: &StoredIdentitySession) -> Result<()> {
        self.persist_json(&self.secret_key, record, "identity session")
    }
}

/// Redacts an account identifier (email, phone, or handle) for safe display in UI and logs.
///
/// Examples:
/// - `"alice.smith@icloud.com"` -> `"al***@icloud.com"`
/// - `"+14155552671"` -> `"+1***2671"`
/// - `"a@b.co"` -> `"***@b.co"`
pub fn redact_account_hint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "***".to_string();
    }

    fn take_prefix(s: &str, n: usize) -> &str {
        s.char_indices().nth(n).map_or(s, |(idx, _)| &s[..idx])
    }

    if let Some((local, domain)) = trimmed.split_once('@') {
        let prefix = if local.chars().nth(2).is_some() {
            take_prefix(local, 2)
        } else {
            ""
        };
        let domain_lower = domain.to_ascii_lowercase();
        return format!("{prefix}***@{domain_lower}");
    }

    let char_count = trimmed.chars().count();
    if char_count <= 4 {
        return "***".to_string();
    }
    let head = take_prefix(trimmed, 2);
    if trimmed.starts_with('+') && char_count >= 7 {
        let tail_start = trimmed
            .char_indices()
            .nth(char_count - 4)
            .map_or(0, |(idx, _)| idx);
        return format!("{head}***{}", &trimmed[tail_start..]);
    }

    format!("{head}***")
}

fn collect_ble_short_hashes(identifiers: &[ContactHash]) -> Vec<BleShortHash> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(identifiers.len());
    for hash in identifiers {
        let short = hash.ble_short_hash();
        if seen.insert(short) {
            out.push(short);
        }
    }
    out
}

fn hashes_to_advert_slots(hashes: Vec<BleShortHash>) -> [[u8; 2]; 4] {
    hashes_to_rotating_advert_slots(&hashes, 0)
}

fn hashes_to_rotating_advert_slots(hashes: &[BleShortHash], window_index: usize) -> [[u8; 2]; 4] {
    let mut slots = [[0u8; 2]; 4];
    if hashes.len() <= 4 {
        for (slot, hash) in slots.iter_mut().zip(hashes.iter().copied()) {
            *slot = hash.into_bytes();
        }
        return slots;
    }
    let num_windows = hashes.len().div_ceil(4);
    let start = (window_index % num_windows) * 4;
    for (offset, slot) in slots.iter_mut().enumerate() {
        *slot = hashes[(start + offset) % hashes.len()].into_bytes();
    }
    slots
}

fn dedup_hashes(hashes: Vec<ContactHash>) -> Vec<ContactHash> {
    let mut seen = HashSet::with_capacity(hashes.len());
    let mut out = Vec::with_capacity(hashes.len());
    for h in hashes {
        if seen.insert(h) {
            out.push(h);
        }
    }
    out
}

fn validate_expiry_window(issued: u64, expires: u64, now: u64, label: &str) -> Result<()> {
    if expires <= issued {
        return Err(IdentityError::InvalidSession {
            reason: format!("{label} expiry must be strictly after issuance"),
        });
    }
    if expires <= now {
        return Err(IdentityError::InvalidSession {
            reason: format!("cannot use an already-expired {label}"),
        });
    }
    Ok(())
}

/// Returns the current Unix timestamp in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{encode_pem_block, synthetic_der_sequence};
    use crate::policy::RejectReason;
    use crate::secret_store::{InMemorySecretStore, TestFileSecretStore};

    const NOW: u64 = 1_770_000_000;
    const THIRTY_DAYS: u64 = 30 * 24 * 60 * 60;
    const THREE_DAYS: u64 = 3 * 24 * 60 * 60;

    fn sample_cert_and_key(seed: u8) -> (Vec<u8>, Zeroizing<Vec<u8>>, CertFingerprint) {
        let cert_der =
            synthetic_der_sequence(&[0x02, 0x04, seed, seed.wrapping_add(1), 0xaa, 0xbb]);
        let key_der = Zeroizing::new(synthetic_der_sequence(&[
            0x04,
            0x04,
            seed.wrapping_add(0x10),
            0xde,
            0xad,
            0xbe,
        ]));
        let fp = cert_sha256_fingerprint(&cert_der);
        (cert_der, key_der, fp)
    }

    fn sample_session_input(seed: u8) -> (VerifiedSessionInput, CertFingerprint) {
        let (cert_der, key_der, fp) = sample_cert_and_key(seed);
        let self_email = ContactHash::from_email("Alice@iCloud.com").unwrap();
        let self_phone = ContactHash::from_phone("+1 (415) 555-2671", None).unwrap();

        let input = VerifiedSessionInput {
            account_dsid: "1234567890".to_string(),
            account_hint: "Alice.Smith@iCloud.com".to_string(),
            session_token: Zeroizing::new(b"opaque-short-lived-token-v1".to_vec()),
            identity_cert: cert_der,
            identity_key: key_der,
            self_identifiers: vec![self_email, self_phone],
            issued_at_unix: NOW - 60,
            expires_at_unix: NOW + THIRTY_DAYS,
            contact_book: ContactBook::new(),
            auto_accept_own_devices: false,
        };
        (input, fp)
    }

    #[test]
    fn zero_plaintext_password_structural_and_serialization_check() {
        let store = InMemorySecretStore::new();
        let mut mgr = IdentityManager::new(store);
        let (input, _fp) = sample_session_input(1);

        // Verify Debug formatting redacts token, key, DSID, and raw email.
        let input_dbg = format!("{input:?}");
        assert!(!input_dbg.contains("opaque-short-lived-token"));
        assert!(!input_dbg.contains("Alice.Smith@iCloud.com"));
        assert!(!input_dbg.contains("1234567890"));
        assert!(input_dbg.contains("Al***@icloud.com"));

        let status = mgr.sign_in_with_session_at(input, NOW).unwrap();

        // Inspect persisted JSON blob: must contain NO password key and NO raw email.
        let raw_blob = mgr
            .secret_store()
            .load(SESSION_SECRET_KEY)
            .unwrap()
            .expect("session persisted");
        let parsed: serde_json::Value = serde_json::from_slice(&raw_blob).unwrap();
        let obj = parsed.as_object().expect("JSON object");
        for forbidden_key in [
            "password",
            "passwd",
            "apple_password",
            "plaintext_password",
            "credentials",
        ] {
            assert!(
                !obj.contains_key(forbidden_key),
                "persisted session must never contain '{forbidden_key}'"
            );
        }
        let raw_json_text = std::str::from_utf8(&raw_blob).unwrap();
        assert!(!raw_json_text.contains("Alice.Smith@iCloud.com"));
        assert!(raw_json_text.contains("Al***@icloud.com"));

        // Inspect serialized IdentityStatus: must never leak token, key, or raw email.
        let status_json = serde_json::to_string(&status).unwrap();
        assert!(!status_json.contains("opaque-short-lived-token"));
        assert!(!status_json.contains("Alice.Smith@iCloud.com"));
        assert!(!status_json.contains("identity_key"));

        // Ensure unknown fields like "password" are rejected on deserialization (`deny_unknown_fields`).
        let mut tampered = parsed.clone();
        tampered
            .as_object_mut()
            .unwrap()
            .insert("password".to_string(), serde_json::json!("hunter2"));
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        mgr.secret_store()
            .store(SESSION_SECRET_KEY, &tampered_bytes)
            .unwrap();
        assert!(mgr.load_session_at(NOW).is_err());
    }

    #[test]
    fn secret_store_roundtrip_reload_and_sign_out_wipe() {
        let tmp = tempfile::tempdir().unwrap();
        let (input, fp) = sample_session_input(2);

        {
            let store = TestFileSecretStore::new_test_only(tmp.path());
            let mut mgr = IdentityManager::new(store);
            let status = mgr.sign_in_with_session_at(input, NOW).unwrap();
            assert_eq!(
                status,
                IdentityStatus::Active {
                    account_hint_redacted: "Al***@icloud.com".to_string(),
                    expires_at_unix: NOW + THIRTY_DAYS,
                    cert_fingerprint_sha256: fp.to_hex(),
                    own_device_count: 0,
                    contact_count: 0,
                }
            );
        }

        // Simulate process restart and reload from disk store
        let store = TestFileSecretStore::new_test_only(tmp.path());
        let blob_path = store.blob_path(SESSION_SECRET_KEY).unwrap();
        assert!(blob_path.exists());

        let mut mgr = IdentityManager::new(store);
        let reloaded = mgr.load_session_at(NOW).unwrap();
        assert!(matches!(reloaded, IdentityStatus::Active { .. }));
        assert!(mgr.identity_certificate_der().is_some());
        assert!(mgr.identity_private_key_der().is_some());

        // Sign out wipes disk blob and in-memory secrets
        mgr.sign_out().unwrap();
        assert!(!blob_path.exists());
        assert_eq!(mgr.status(NOW), IdentityStatus::SignedOut);
        assert!(mgr.identity_certificate_der().is_none());
        assert!(mgr.identity_private_key_der().is_none());
        assert!(mgr.generate_ble_short_hashes().is_empty());
        assert_eq!(mgr.generate_ble_advert_slots(), [[0u8; 2]; 4]);
    }

    #[test]
    fn contacts_only_allow_deny_matrix_and_spoofed_name_rejection() {
        let store = InMemorySecretStore::new();
        let mut mgr = IdentityManager::new(store);

        let (input, _local_fp) = sample_session_input(3);
        mgr.sign_in_with_session_at(input, NOW).unwrap();

        // Register a trusted contact (Bob)
        let bob_email_hash = ContactHash::from_email("bob@icloud.com").unwrap();
        let mut bob = TrustedContact::new("contact-bob", vec![bob_email_hash]);
        bob.add_phone("+1 (408) 555-0199", None).unwrap();
        mgr.upsert_trusted_contact(bob).unwrap();

        // Register a cryptographically verified own device (iPhone)
        let (iphone_cert, _, iphone_fp) = sample_cert_and_key(0x55);
        let iphone_record_hash = ContactHash::from_canonical_identifier("iphone-record-proof");
        let own_iphone = VerifiedOwnDevice::new("1234567890", iphone_fp, NOW)
            .with_record_hash(iphone_record_hash)
            .with_display_name_hint("Alice's iPhone");
        mgr.register_own_device(own_iphone).unwrap();
        assert_eq!(CertFingerprint::from_der(&iphone_cert), iphone_fp);

        // 1. Visibility Off ALWAYS rejects — even verified own device!
        let verified_own_claim = PeerIdentityClaim::verified(iphone_fp, vec![])
            .with_device_name("Alice's iPhone")
            .with_verified_dsid("1234567890")
            .with_verified_record_hash(iphone_record_hash);
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::Off, &verified_own_claim, NOW),
            AccessDecision::Reject(RejectReason::VisibilityOff)
        );

        // 2. Spoofed device name WITHOUT cryptographic proof MUST BE REJECTED in ContactsOnly
        //    and MUST NOT auto-accept in Everyone (even when auto_accept_own_devices = true)!
        mgr.set_auto_accept_own_devices(true).unwrap();
        let spoofed_claim = PeerIdentityClaim::unauthenticated("Alice's iPhone");
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &spoofed_claim, NOW),
            AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
        );
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::Everyone, &spoofed_claim, NOW),
            AccessDecision::RequireUserPrompt {
                matched_contact_id: None,
                is_verified_own_device: false,
            }
        );

        // 3. Spoofed device name + forged/unverified cert chain carrying Bob's hash MUST BE REJECTED!
        let unverified_hash_spoof = PeerIdentityClaim {
            claimed_device_name: Some("Alice's iPhone".to_string()),
            tls_cert_fingerprint: Some(iphone_fp),
            apple_cert_chain_verified: false,
            verified_dsid: Some("1234567890".to_string()),
            verified_contact_hashes: vec![bob_email_hash],
            verified_record_hash: Some(iphone_record_hash),
        };
        assert_eq!(
            mgr.evaluate_incoming_peer_at(
                VisibilityMode::ContactsOnly,
                &unverified_hash_spoof,
                NOW
            ),
            AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
        );

        // 4. Cryptographically verified own device with matching cert + DSID + record_hash -> AutoAccept
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &verified_own_claim, NOW),
            AccessDecision::AutoAcceptOwnDevice {
                apple_dsid: "1234567890".to_string(),
                cert_fingerprint_sha256: iphone_fp.to_hex(),
            }
        );
        // Also auto-accepts in Everyone mode when enabled
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::Everyone, &verified_own_claim, NOW),
            AccessDecision::AutoAcceptOwnDevice {
                apple_dsid: "1234567890".to_string(),
                cert_fingerprint_sha256: iphone_fp.to_hex(),
            }
        );

        // 5. Verified own device with WRONG record_hash must NOT auto-accept
        let wrong_record_claim = PeerIdentityClaim::verified(iphone_fp, vec![])
            .with_verified_dsid("1234567890")
            .with_verified_record_hash(ContactHash::from_canonical_identifier("wrong-record"));
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &wrong_record_claim, NOW),
            AccessDecision::Reject(RejectReason::UnknownSender)
        );

        // 6. Disabling auto_accept_own_devices downgrades verified own device to RequireUserPrompt
        mgr.set_auto_accept_own_devices(false).unwrap();
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &verified_own_claim, NOW),
            AccessDecision::RequireUserPrompt {
                matched_contact_id: None,
                is_verified_own_device: true,
            }
        );

        // 7. Verified trusted contact (Bob) -> RequireUserPrompt with matched_contact_id
        let (_, _, bob_fp) = sample_cert_and_key(0x77);
        let bob_claim = PeerIdentityClaim::verified(bob_fp, vec![bob_email_hash])
            .with_device_name("Bob's MacBook");
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &bob_claim, NOW),
            AccessDecision::RequireUserPrompt {
                matched_contact_id: Some("contact-bob".to_string()),
                is_verified_own_device: false,
            }
        );

        // 8. Cryptographically verified stranger -> Reject(UnknownSender) in ContactsOnly,
        //    RequireUserPrompt in Everyone
        let (_, _, stranger_fp) = sample_cert_and_key(0x99);
        let stranger_hash = ContactHash::from_email("stranger@example.com").unwrap();
        let stranger_claim = PeerIdentityClaim::verified(stranger_fp, vec![stranger_hash]);
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &stranger_claim, NOW),
            AccessDecision::Reject(RejectReason::UnknownSender)
        );
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::Everyone, &stranger_claim, NOW),
            AccessDecision::RequireUserPrompt {
                matched_contact_id: None,
                is_verified_own_device: false,
            }
        );
    }

    #[test]
    fn certificate_expiry_renewal_detection_and_rotation() {
        let store = InMemorySecretStore::new();
        let mut mgr = IdentityManager::new(store);
        let (input, fp1) = sample_session_input(10);

        mgr.sign_in_with_session_at(input, NOW).unwrap();
        assert!(!mgr.needs_renewal(NOW));
        assert!(matches!(mgr.status(NOW), IdentityStatus::Active { .. }));

        // 3 days before expiry (inside 7-day renewal window) -> ExpiringSoon + needs_renewal
        let near_expiry = NOW + THIRTY_DAYS - THREE_DAYS;
        assert!(mgr.needs_renewal(near_expiry));
        assert_eq!(
            mgr.status(near_expiry),
            IdentityStatus::ExpiringSoon {
                account_hint_redacted: "Al***@icloud.com".to_string(),
                expires_at_unix: NOW + THIRTY_DAYS,
                cert_fingerprint_sha256: fp1.to_hex(),
                own_device_count: 0,
                contact_count: 0,
                seconds_remaining: THREE_DAYS,
            }
        );

        // After expiry -> Expired + needs_renewal + ContactsOnly rejects with IdentityExpired
        let after_expiry = NOW + THIRTY_DAYS + 1;
        assert!(mgr.needs_renewal(after_expiry));
        assert!(matches!(
            mgr.status(after_expiry),
            IdentityStatus::Expired { .. }
        ));
        let (_, _, peer_fp) = sample_cert_and_key(0x22);
        let claim = PeerIdentityClaim::verified(peer_fp, vec![]);
        assert_eq!(
            mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &claim, after_expiry),
            AccessDecision::Reject(RejectReason::IdentityExpired)
        );

        // Rotate certificate (supplied as PEM!) -> back to Active with new fingerprint
        let (cert2_der, key2_der, fp2) = sample_cert_and_key(20);
        assert_ne!(fp1, fp2);
        let cert2_pem = encode_pem_block("CERTIFICATE", &cert2_der);
        let key2_pem = encode_pem_block("PRIVATE KEY", &key2_der);

        let rotated = mgr
            .rotate_certificate_at(
                CertificateRotation {
                    identity_cert: cert2_pem.into_bytes(),
                    identity_key: Zeroizing::new(key2_pem.into_bytes()),
                    new_session_token: Some(Zeroizing::new(b"refreshed-token-v2".to_vec())),
                    issued_at_unix: after_expiry,
                    expires_at_unix: after_expiry + THIRTY_DAYS,
                },
                after_expiry,
            )
            .unwrap();

        assert!(!mgr.needs_renewal(after_expiry));
        assert_eq!(
            rotated,
            IdentityStatus::Active {
                account_hint_redacted: "Al***@icloud.com".to_string(),
                expires_at_unix: after_expiry + THIRTY_DAYS,
                cert_fingerprint_sha256: fp2.to_hex(),
                own_device_count: 0,
                contact_count: 0,
            }
        );

        // Reload confirms rotated cert persisted cleanly
        let reloaded = mgr.load_session_at(after_expiry).unwrap();
        assert_eq!(reloaded, rotated);
    }

    #[test]
    fn ble_short_hashes_feed_owly_advert_slots() {
        let store = InMemorySecretStore::new();
        let mut mgr = IdentityManager::new(store);
        assert!(mgr.generate_ble_short_hashes().is_empty());
        assert_eq!(mgr.generate_ble_advert_slots(), [[0u8; 2]; 4]);

        let (input, _) = sample_session_input(30);
        mgr.sign_in_with_session_at(input, NOW).unwrap();

        let expected_email = ContactHash::from_email("alice@icloud.com")
            .unwrap()
            .ble_short_hash();
        let expected_phone = ContactHash::from_phone("+14155552671", None)
            .unwrap()
            .ble_short_hash();

        let hashes = mgr.generate_ble_short_hashes();
        assert_eq!(hashes, vec![expected_email, expected_phone]);

        let slots = mgr.generate_ble_advert_slots();
        assert_eq!(slots[0], expected_email.into_bytes());
        assert_eq!(slots[1], expected_phone.into_bytes());
        assert_eq!(slots[2], [0, 0]);
        assert_eq!(slots[3], [0, 0]);
    }

    #[test]
    fn manager_skips_redundant_io_and_rolls_back_state_on_store_error() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct CountingStore {
            inner: InMemorySecretStore,
            loads: AtomicUsize,
            stores: AtomicUsize,
            fail_store: AtomicBool,
        }
        impl SecretStore for CountingStore {
            fn store(&self, key: &str, plaintext: &[u8]) -> Result<()> {
                self.stores.fetch_add(1, Ordering::Relaxed);
                if self.fail_store.load(Ordering::Relaxed) {
                    return Err(IdentityError::SecretStore {
                        reason: "injected".into(),
                    });
                }
                self.inner.store(key, plaintext)
            }
            fn load(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
                self.loads.fetch_add(1, Ordering::Relaxed);
                self.inner.load(key)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
        }

        let store = CountingStore {
            inner: InMemorySecretStore::new(),
            loads: AtomicUsize::new(0),
            stores: AtomicUsize::new(0),
            fail_store: AtomicBool::new(false),
        };
        let mut mgr = IdentityManager::new(store);
        let sid = "S-1-5-21-999";
        let _ = mgr.switch_user_sid(sid).unwrap();
        let loads_after_first = mgr.secret_store().loads.load(Ordering::Relaxed);
        // Repeat switch_user_sid for already-loaded SID must NOT re-read from SecretStore.
        let _ = mgr.switch_user_sid(sid).unwrap();
        assert_eq!(
            mgr.secret_store().loads.load(Ordering::Relaxed),
            loads_after_first
        );

        let (input, _) = sample_session_input(42);
        mgr.sign_in_with_session_at(input, NOW).unwrap();
        let stores_base = mgr.secret_store().stores.load(Ordering::Relaxed);

        // No-op mutations must NOT rewrite DPAPI blobs.
        mgr.set_auto_accept_own_devices(false).unwrap();
        mgr.set_identity_sender_record(None).unwrap();
        assert_eq!(
            mgr.secret_store().stores.load(Ordering::Relaxed),
            stores_base
        );

        // Failed store must roll back in-memory state cleanly (no state divergence).
        mgr.secret_store().fail_store.store(true, Ordering::Relaxed);
        assert!(mgr.set_auto_accept_own_devices(true).is_err());
        assert!(!mgr.auto_accept_own_devices());
        assert!(mgr.set_identity_sender_record(Some(vec![1, 2, 3])).is_err());
        assert!(mgr.identity_sender_record().is_none());
        let h = ContactHash::from_email("rollback@example.com").unwrap();
        assert!(
            mgr.upsert_trusted_contact(TrustedContact::new("rb", vec![h]))
                .is_err()
        );
        assert_eq!(mgr.contact_book().unwrap().contact_count(), 0);
        assert!(mgr.add_self_identifier(h).is_err());
        assert!(!mgr.self_identifiers().contains(&h));
    }
}
