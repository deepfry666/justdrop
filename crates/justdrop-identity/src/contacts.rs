//! Contact identifier canonicalization, Apple AirDrop SHA-256 / BLE 2-byte short-hash
//! matching, constant-time equality, and trusted contact / verified own-device book.

use crate::cert::{cert_sha256_fingerprint, parse_pem_or_der_certificate};
use crate::error::{IdentityError, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};

/// Constant-time byte-slice comparison without data-dependent early exit.
///
/// Returns `false` immediately if lengths differ (lengths of fixed-size hashes are public);
/// otherwise inspects every byte pair (8 bytes per step) before returning equality.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    let mut diff_w: u64 = 0;
    for (&x, &y) in a_chunks.iter().zip(b_chunks.iter()) {
        diff_w |= std::hint::black_box(u64::from_ne_bytes(x) ^ u64::from_ne_bytes(y));
    }
    let mut diff_b: u8 = 0;
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        diff_b |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff_w | u64::from(diff_b)) == 0
}

/// Constant-time comparison of two 32-byte digests (4 x 64-bit XOR without early exit).
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let a_chunks = a.as_chunks::<8>().0;
    let b_chunks = b.as_chunks::<8>().0;
    let mut diff: u64 = 0;
    for i in 0..4 {
        diff |=
            std::hint::black_box(u64::from_ne_bytes(a_chunks[i]) ^ u64::from_ne_bytes(b_chunks[i]));
    }
    std::hint::black_box(diff) == 0
}

/// Constant-time comparison of two 2-byte BLE short hashes.
#[inline]
pub fn ct_eq_2(a: &[u8; 2], b: &[u8; 2]) -> bool {
    let diff = std::hint::black_box((a[0] ^ b[0]) | (a[1] ^ b[1]));
    std::hint::black_box(diff) == 0
}

/// Returns `true` for invisible Unicode directional/isolate/zero-width formatting marks
/// commonly embedded when copying phone numbers or emails from iOS/macOS Contacts.
const fn is_invisible_contact_mark(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' // Arabic Letter Mark
            | '\u{200B}'..='\u{200F}' // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
            | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI (iOS Contacts)
            | '\u{FEFF}' // BOM / ZWNBSP
    )
}

/// Normalizes full-width ASCII variants (`！`..`～`, ideographic space) and Unicode dashes to
/// their canonical ASCII equivalents.
const fn normalize_fullwidth_char(ch: char) -> char {
    match ch {
        '\u{FF01}'..='\u{FF5E}' => {
            // Safe: 0xFF01..=0xFF5E maps 1-to-1 onto ASCII 0x21..=0x7E.
            match char::from_u32((ch as u32) - 0xFF00 + 0x20) {
                Some(ascii) => ascii,
                None => ch,
            }
        }
        '\u{3000}' | '\u{00A0}' | '\u{2007}' | '\u{202F}' => ' ',
        '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
        _ => ch,
    }
}

/// Returns `true` for ITU-T E.164 closed-numbering-plan country calling codes where a leading
/// `'0'` in the national significant number MUST be preserved (e.g. Italy `+39 06...`).
fn keeps_leading_zero_in_national_number(cc_digits: &str) -> bool {
    matches!(cc_digits, "39" | "378" | "379" | "225" | "241" | "242")
}

fn invalid_id(kind: &'static str, reason: impl Into<String>) -> IdentityError {
    IdentityError::InvalidIdentifier {
        kind,
        reason: reason.into(),
    }
}

/// Canonicalizes an email address for Apple AirDrop contact hashing:
/// strips invisible iOS/macOS bidi formatting marks, normalizes full-width ASCII characters,
/// trims outer whitespace, validates `local@domain.tld` structure, and converts to lowercase.
pub fn normalize_email(raw: &str) -> Result<String> {
    let mut cleaned = String::with_capacity(raw.len());
    for raw_ch in raw.chars() {
        if is_invisible_contact_mark(raw_ch) {
            continue;
        }
        let ch = normalize_fullwidth_char(raw_ch);
        if ch.is_ascii() {
            cleaned.push(ch.to_ascii_lowercase());
        } else {
            for lc in ch.to_lowercase() {
                cleaned.push(lc);
            }
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err(invalid_id("email", "email address is empty"));
    }
    if trimmed.chars().count() > 254 {
        return Err(invalid_id("email", "email address exceeds 254 characters"));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid_id(
            "email",
            "email contains whitespace or control characters",
        ));
    }

    let mut parts = trimmed.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return Err(invalid_id(
            "email",
            "email must contain exactly one '@' with non-empty local and domain parts",
        ));
    }
    if local.chars().count() > 64 {
        return Err(invalid_id(
            "email",
            "email local part exceeds 64 characters",
        ));
    }
    if !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(invalid_id(
            "email",
            "email domain must contain a valid dot-separated host",
        ));
    }

    if trimmed.len() == cleaned.len() {
        Ok(cleaned)
    } else {
        Ok(trimmed.to_string())
    }
}

/// Canonicalizes a phone number into ITU-T E.164 format (`+<digits>`) for Apple AirDrop
/// contact hashing.
///
/// - Strips formatting characters (` `, `-`, `(`, `)`, `.`, `/`, NBSP, narrow NBSP `\u{202F}`,
///   Unicode bidi/isolate marks `\u{2066}`..`\u{2069}`, `\u{061C}`, etc.) and normalizes
///   full-width digits/symbols (`＋`, `－`, `（`, `）`, `０`..`９`).
/// - Accepts explicit `+` international prefix and standard IDD prefixes (`00`, `0011`, and
///   `011`/`010` where unambiguous).
/// - If no international prefix is present, uses `default_country_code` (e.g. `"+1"`, `"86"`),
///   avoiding double country-code prefixing (`86138...` + `+86`) and preserving leading `'0'`
///   in closed numbering plans (e.g. Italy `+39 06...`).
/// - Enforces E.164 length of 7..=15 digits and a non-zero leading country digit.
pub fn normalize_phone(raw: &str, default_country_code: Option<&str>) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid_id("phone", "phone number is empty"));
    }

    let mut has_plus = false;
    let mut digits = String::with_capacity(trimmed.len());

    for raw_ch in trimmed.chars() {
        if is_invisible_contact_mark(raw_ch) {
            continue;
        }
        let ch = normalize_fullwidth_char(raw_ch);
        match ch {
            '+' => {
                if has_plus || !digits.is_empty() {
                    return Err(invalid_id(
                        "phone",
                        "'+' may only appear at the beginning of a phone number",
                    ));
                }
                has_plus = true;
            }
            '0'..='9' => digits.push(ch),
            // Common human phone formatting separators from address books.
            ' ' | '-' | '(' | ')' | '.' | '/' => {}
            _ => {
                return Err(invalid_id(
                    "phone",
                    "phone number contains unsupported non-digit characters",
                ));
            }
        }
    }

    if digits.is_empty() {
        return Err(invalid_id("phone", "phone number contains no digits"));
    }

    let cc_digits_opt = match default_country_code {
        Some(cc) => {
            let cc_digits: String = cc
                .chars()
                .filter(|&c| !is_invisible_contact_mark(c))
                .map(normalize_fullwidth_char)
                .filter(|c| c.is_ascii_digit())
                .collect();
            if cc_digits.is_empty() || cc_digits.starts_with('0') || cc_digits.len() > 3 {
                return Err(invalid_id("phone", "invalid default country code"));
            }
            Some(cc_digits)
        }
        None => None,
    };

    let normalized_digits = if has_plus {
        digits
    } else if let Some(stripped) = digits.strip_prefix("0011").filter(|rest| {
        rest.len() >= 7
            && !rest.starts_with('0')
            && matches!(cc_digits_opt.as_deref(), None | Some("61"))
    }) {
        // Australia IDD `0011` (checked before `00` because NANP `+1` area codes never start with 1).
        stripped.to_string()
    } else if let Some(stripped) = digits.strip_prefix("00") {
        stripped.to_string()
    } else if let Some(stripped) = digits.strip_prefix("011").filter(|rest| {
        rest.len() >= 7 && !rest.starts_with('0') && cc_digits_opt.as_deref() == Some("1")
    }) {
        // NANP (US/Canada) IDD `011` (only when default country code is +1, avoiding UK 011x corruption).
        stripped.to_string()
    } else if let Some(stripped) = digits.strip_prefix("010").filter(|rest| {
        rest.len() >= 7 && !rest.starts_with('0') && cc_digits_opt.as_deref() == Some("81")
    }) {
        // Japan IDD `010` (only when default country code is +81, avoiding Korean mobile / Beijing 010 corruption).
        stripped.to_string()
    } else if let Some(cc_digits) = cc_digits_opt {
        let already_has_cc = if let Some(rest) = digits.strip_prefix(cc_digits.as_str()) {
            if cc_digits == "1" {
                rest.len() == 10 && rest.as_bytes()[0] >= b'2'
            } else if keeps_leading_zero_in_national_number(&cc_digits) {
                (rest.len() >= 9 && (rest.starts_with('0') || rest.starts_with('3')))
                    || digits.len() + cc_digits.len() > 15
            } else {
                (rest.len() >= 9 && !rest.starts_with('0')) || digits.len() + cc_digits.len() > 15
            }
        } else {
            false
        };

        if already_has_cc {
            digits
        } else {
            let national = if keeps_leading_zero_in_national_number(&cc_digits) {
                digits.as_str()
            } else {
                digits.strip_prefix('0').unwrap_or(digits.as_str())
            };
            format!("{cc_digits}{national}")
        }
    } else {
        return Err(invalid_id(
            "phone",
            "phone number missing '+' or international prefix ('00'/'011'/'010'/'0011') and no default country code supplied",
        ));
    };

    if normalized_digits.len() < 7 || normalized_digits.len() > 15 {
        return Err(invalid_id(
            "phone",
            format!(
                "E.164 phone number must have 7..=15 digits, got {}",
                normalized_digits.len()
            ),
        ));
    }
    if normalized_digits.starts_with('0') {
        return Err(invalid_id(
            "phone",
            "E.164 country code cannot start with '0'",
        ));
    }

    Ok(format!("+{normalized_digits}"))
}

/// Convenience wrapper for [`normalize_phone`] when the input already includes a `+` or `00`
/// international prefix.
pub fn normalize_phone_e164(raw: &str) -> Result<String> {
    normalize_phone(raw, None)
}

/// Apple Continuity BLE 2-byte truncated SHA-256 contact short hash.
///
/// Contains the big-endian first 2 bytes of `SHA-256(canonical_identifier)`, matching
/// iOS/macOS BLE wake advertisements (`owly_airdrop::proto::ble::Advert.hashes`).
#[derive(Clone, Copy, Ord, PartialOrd)]
pub struct BleShortHash([u8; 2]);

impl BleShortHash {
    /// Creates a [`BleShortHash`] from raw big-endian bytes.
    pub const fn from_bytes(bytes: [u8; 2]) -> Self {
        Self(bytes)
    }

    /// Extracts the 2-byte big-endian BLE short hash from a full [`ContactHash`].
    pub const fn from_contact_hash(hash: &ContactHash) -> Self {
        Self([hash.0[0], hash.0[1]])
    }

    /// Creates a [`BleShortHash`] from a big-endian `u16`.
    pub const fn from_u16_be(value: u16) -> Self {
        Self(value.to_be_bytes())
    }

    /// Returns the big-endian `u16` value of this short hash.
    pub const fn to_u16_be(self) -> u16 {
        u16::from_be_bytes(self.0)
    }

    /// Returns a reference to the 2 raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 2] {
        &self.0
    }

    /// Consumes `self` and returns `[u8; 2]`, ready for `owly-airdrop::proto::ble::Advert`.
    pub const fn into_bytes(self) -> [u8; 2] {
        self.0
    }

    /// Encodes as 4-character lowercase hex.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parses a 4-character hex string into a [`BleShortHash`].
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = decode_hex_fixed::<2>(hex, "ble_short_hash")?;
        Ok(Self(bytes))
    }
}

macro_rules! impl_fixed_hash_traits {
    ($ty:ident, $eq_fn:ident) => {
        impl PartialEq for $ty {
            fn eq(&self, other: &Self) -> bool {
                $eq_fn(&self.0, &other.0)
            }
        }
        impl Eq for $ty {}
        impl Hash for $ty {
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.0.hash(state);
            }
        }
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_hex())
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                Self::from_hex(&String::deserialize(d)?).map_err(serde::de::Error::custom)
            }
        }
    };
}

impl_fixed_hash_traits!(BleShortHash, ct_eq_2);

impl fmt::Debug for BleShortHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BleShortHash({:02x}{:02x})", self.0[0], self.0[1])
    }
}

impl fmt::Display for BleShortHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}{:02x}", self.0[0], self.0[1])
    }
}

/// Full 32-byte SHA-256 contact identifier hash matching Apple AirDrop `/Discover`
/// `SenderRecordData` contact hashes.
///
/// Equality comparisons run in constant time via [`ct_eq_32`].
#[derive(Clone, Copy, Ord, PartialOrd)]
pub struct ContactHash([u8; 32]);

impl ContactHash {
    /// Creates a [`ContactHash`] from a raw 32-byte SHA-256 digest.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes `SHA-256(canonical_identifier.as_bytes())`.
    pub fn from_canonical_identifier(canonical: &str) -> Self {
        let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        Self(digest)
    }

    /// Canonicalizes `email` via [`normalize_email`] and computes its [`ContactHash`].
    pub fn from_email(email: &str) -> Result<Self> {
        let canonical = normalize_email(email)?;
        Ok(Self::from_canonical_identifier(&canonical))
    }

    /// Canonicalizes `phone` via [`normalize_phone`] and computes its [`ContactHash`].
    pub fn from_phone(phone: &str, default_country_code: Option<&str>) -> Result<Self> {
        let canonical = normalize_phone(phone, default_country_code)?;
        Ok(Self::from_canonical_identifier(&canonical))
    }

    /// Parses a 64-character hex string into a [`ContactHash`].
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = decode_hex_fixed::<32>(hex, "contact_hash")?;
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the digest as a 64-character lowercase hexadecimal string.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Returns the Apple Continuity BLE 2-byte truncated short hash (big-endian first 2 bytes).
    pub const fn ble_short_hash(&self) -> BleShortHash {
        BleShortHash::from_contact_hash(self)
    }
}

impl_fixed_hash_traits!(ContactHash, ct_eq_32);

impl fmt::Debug for ContactHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redact full hash in Debug logs (`docs/ARCHITECTURE.md` §5 privacy baseline).
        write!(f, "ContactHash({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// SHA-256 fingerprint of a DER-encoded X.509 identity certificate.
///
/// Equality comparisons run in constant time via [`ct_eq_32`].
#[derive(Clone, Copy, Ord, PartialOrd)]
pub struct CertFingerprint([u8; 32]);

impl CertFingerprint {
    /// Creates a [`CertFingerprint`] from a raw 32-byte SHA-256 digest.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes the SHA-256 fingerprint of raw DER certificate bytes.
    pub fn from_der(der: &[u8]) -> Self {
        cert_sha256_fingerprint(der)
    }

    /// Parses a PEM or DER X.509 certificate and computes its SHA-256 fingerprint.
    pub fn from_pem_or_der(input: &[u8]) -> Result<Self> {
        let der = parse_pem_or_der_certificate(input)?;
        Ok(Self::from_der(&der))
    }

    /// Parses a 64-character hex string into a [`CertFingerprint`].
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = decode_hex_fixed::<32>(hex, "cert_fingerprint")?;
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the fingerprint as a 64-character lowercase hexadecimal string.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl_fixed_hash_traits!(CertFingerprint, ct_eq_32);

impl fmt::Debug for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CertFingerprint({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Display for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A trusted contact stored purely as hashed identifiers (never requiring raw PII at rest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedContact {
    /// Opaque local identifier for this contact entry (e.g. address book record ID).
    pub contact_id: String,
    /// Optional non-sensitive display hint (redacted label for UI display only).
    pub label_redacted: Option<String>,
    /// Optional identifier kind hint (`"email"` or `"phone"`) for UI presentation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier_kind: Option<String>,
    /// Canonicalized SHA-256 contact hashes (emails and/or E.164 phone numbers).
    pub identifier_hashes: Vec<ContactHash>,
}

impl TrustedContact {
    /// Creates a new [`TrustedContact`] with the given opaque ID and hashed identifiers.
    pub fn new(contact_id: impl Into<String>, identifier_hashes: Vec<ContactHash>) -> Self {
        Self {
            contact_id: contact_id.into(),
            label_redacted: None,
            identifier_kind: None,
            identifier_hashes,
        }
    }

    /// Attaches a redacted UI label to this contact.
    pub fn with_redacted_label(mut self, label: impl Into<String>) -> Self {
        self.label_redacted = Some(label.into());
        self
    }

    /// Attaches an identifier kind hint (`"email"` or `"phone"`) for UI display.
    pub fn with_identifier_kind(mut self, kind: impl Into<String>) -> Self {
        self.identifier_kind = Some(kind.into());
        self
    }

    fn push_unique_hash(&mut self, hash: ContactHash) -> ContactHash {
        if !self.identifier_hashes.iter().any(|h| h == &hash) {
            self.identifier_hashes.push(hash);
        }
        hash
    }

    /// Adds a canonicalized email hash to this contact.
    pub fn add_email(&mut self, email: &str) -> Result<ContactHash> {
        Ok(self.push_unique_hash(ContactHash::from_email(email)?))
    }

    /// Adds a canonicalized phone hash to this contact.
    pub fn add_phone(
        &mut self,
        phone: &str,
        default_country_code: Option<&str>,
    ) -> Result<ContactHash> {
        Ok(self.push_unique_hash(ContactHash::from_phone(phone, default_country_code)?))
    }
}

/// A cryptographically verified device belonging to the same Apple ID account.
///
/// **Security Invariant**: Own devices are keyed exclusively by Apple ID DSID and
/// cryptographic certificate fingerprint (plus optional signed `SenderRecordData` hash).
/// `display_name_hint` is strictly UI metadata and is NEVER consulted for access control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedOwnDevice {
    /// Apple ID Directory Services ID (DSID) owning this device.
    pub apple_dsid: String,
    /// Cryptographic SHA-256 fingerprint of the device's verified TLS/Apple identity cert.
    pub cert_fingerprint: CertFingerprint,
    /// Optional verified `/Discover` `SenderRecordData` hash for additional binding.
    pub record_hash: Option<ContactHash>,
    /// Informational display name hint for UI ONLY — NEVER used for authentication!
    pub display_name_hint: Option<String>,
    /// Unix timestamp (seconds) when this device was registered.
    pub added_at_unix: u64,
}

impl VerifiedOwnDevice {
    /// Creates a new verified own-device record bound to `apple_dsid` and `cert_fingerprint`.
    pub fn new(
        apple_dsid: impl Into<String>,
        cert_fingerprint: CertFingerprint,
        added_at_unix: u64,
    ) -> Self {
        Self {
            apple_dsid: apple_dsid.into(),
            cert_fingerprint,
            record_hash: None,
            display_name_hint: None,
            added_at_unix,
        }
    }

    /// Attaches an optional verified `SenderRecordData` cryptographic proof hash.
    pub fn with_record_hash(mut self, record_hash: ContactHash) -> Self {
        self.record_hash = Some(record_hash);
        self
    }

    /// Attaches an informational UI display name hint (never used for authentication).
    pub fn with_display_name_hint(mut self, hint: impl Into<String>) -> Self {
        self.display_name_hint = Some(hint.into());
        self
    }
}

#[derive(Deserialize)]
struct ContactBookRaw {
    contacts: Vec<TrustedContact>,
    own_devices: Vec<VerifiedOwnDevice>,
}

/// Repository of trusted contact hashes and cryptographically verified own devices,
/// backed by O(1) hash indexes for fast `/Discover` and `/Ask` policy evaluation.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(from = "ContactBookRaw")]
pub struct ContactBook {
    contacts: Vec<TrustedContact>,
    own_devices: Vec<VerifiedOwnDevice>,
    #[serde(skip)]
    contact_id_index: HashMap<String, usize>,
    #[serde(skip)]
    hash_index: HashMap<ContactHash, usize>,
    #[serde(skip)]
    own_device_index: HashMap<CertFingerprint, usize>,
}

impl From<ContactBookRaw> for ContactBook {
    fn from(raw: ContactBookRaw) -> Self {
        let mut book = Self {
            contacts: raw.contacts,
            own_devices: raw.own_devices,
            contact_id_index: HashMap::new(),
            hash_index: HashMap::new(),
            own_device_index: HashMap::new(),
        };
        book.rebuild_contact_indexes();
        book.rebuild_own_device_index();
        book
    }
}

impl fmt::Debug for ContactBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactBook")
            .field("contacts", &self.contacts)
            .field("own_devices", &self.own_devices)
            .finish()
    }
}

impl PartialEq for ContactBook {
    fn eq(&self, other: &Self) -> bool {
        self.contacts == other.contacts && self.own_devices == other.own_devices
    }
}

impl Eq for ContactBook {}

impl ContactBook {
    /// Creates an empty [`ContactBook`].
    pub fn new() -> Self {
        Self::default()
    }

    fn rebuild_contact_indexes(&mut self) {
        self.contact_id_index.clear();
        self.hash_index.clear();
        for (idx, contact) in self.contacts.iter().enumerate() {
            self.contact_id_index
                .entry(contact.contact_id.clone())
                .or_insert(idx);
            for &hash in &contact.identifier_hashes {
                self.hash_index.entry(hash).or_insert(idx);
            }
        }
    }

    fn rebuild_own_device_index(&mut self) {
        self.own_device_index.clear();
        for (idx, device) in self.own_devices.iter().enumerate() {
            self.own_device_index
                .entry(device.cert_fingerprint)
                .or_insert(idx);
        }
    }

    /// Inserts or replaces a trusted contact keyed by `contact_id`.
    pub fn upsert_contact(&mut self, contact: TrustedContact) {
        if let Some(&idx) = self.contact_id_index.get(&contact.contact_id) {
            self.contacts[idx] = contact;
            self.rebuild_contact_indexes();
        } else {
            let idx = self.contacts.len();
            self.contact_id_index
                .insert(contact.contact_id.clone(), idx);
            for &hash in &contact.identifier_hashes {
                self.hash_index.entry(hash).or_insert(idx);
            }
            self.contacts.push(contact);
        }
    }

    /// Removes a trusted contact by `contact_id`, returning `true` if one existed.
    pub fn remove_contact(&mut self, contact_id: &str) -> bool {
        let before = self.contacts.len();
        self.contacts.retain(|c| c.contact_id != contact_id);
        let removed = self.contacts.len() != before;
        if removed {
            self.rebuild_contact_indexes();
        }
        removed
    }

    /// Removes any trusted contact identifier matching `hash`, dropping contact entries
    /// that no longer have any remaining hashes. Returns `true` if anything was removed.
    pub fn remove_contact_by_hash(&mut self, hash: &ContactHash) -> bool {
        if !self.hash_index.contains_key(hash) {
            return false;
        }
        let mut removed = false;
        for contact in &mut self.contacts {
            let before = contact.identifier_hashes.len();
            contact.identifier_hashes.retain(|h| h != hash);
            if contact.identifier_hashes.len() != before {
                removed = true;
            }
        }
        if removed {
            self.contacts.retain(|c| !c.identifier_hashes.is_empty());
            self.rebuild_contact_indexes();
        }
        removed
    }

    /// Inserts or updates a cryptographically verified own device keyed by `cert_fingerprint`.
    pub fn upsert_own_device(&mut self, device: VerifiedOwnDevice) -> Result<()> {
        if device.apple_dsid.trim().is_empty() {
            return Err(IdentityError::InvalidIdentifier {
                kind: "apple_dsid",
                reason: "own device Apple DSID cannot be empty".to_string(),
            });
        }
        if let Some(&idx) = self.own_device_index.get(&device.cert_fingerprint) {
            self.own_devices[idx] = device;
        } else {
            let idx = self.own_devices.len();
            self.own_device_index.insert(device.cert_fingerprint, idx);
            self.own_devices.push(device);
        }
        Ok(())
    }

    /// Removes a verified own device by its certificate fingerprint.
    pub fn remove_own_device(&mut self, cert_fingerprint: &CertFingerprint) -> bool {
        if !self.own_device_index.contains_key(cert_fingerprint) {
            return false;
        }
        let before = self.own_devices.len();
        self.own_devices
            .retain(|d| &d.cert_fingerprint != cert_fingerprint);
        let removed = self.own_devices.len() != before;
        if removed {
            self.rebuild_own_device_index();
        }
        removed
    }

    /// Returns the number of trusted contacts.
    pub fn contact_count(&self) -> usize {
        self.contacts.len()
    }

    /// Returns the number of cryptographically verified own devices.
    pub fn own_device_count(&self) -> usize {
        self.own_devices.len()
    }

    /// Returns a slice of all trusted contacts.
    pub fn contacts(&self) -> &[TrustedContact] {
        &self.contacts
    }

    /// Returns a slice of all verified own devices.
    pub fn own_devices(&self) -> &[VerifiedOwnDevice] {
        &self.own_devices
    }

    /// Checks whether `candidate` matches any trusted contact hash in O(1) using
    /// SipHash-indexed lookup backed by constant-time [`ct_eq_32`] key equality.
    pub fn matches_contact_hash(&self, candidate: &ContactHash) -> bool {
        self.hash_index.contains_key(candidate)
    }

    /// Checks whether any candidate hash matches a trusted contact in O(candidates.len()),
    /// returning the first matching contact's `contact_id` deterministically.
    pub fn find_matching_contact_id(&self, candidates: &[ContactHash]) -> Option<String> {
        let mut best_idx: Option<usize> = None;
        for candidate in candidates {
            if let Some(&idx) = self.hash_index.get(candidate) {
                best_idx = Some(best_idx.map_or(idx, |b| b.min(idx)));
            }
        }
        best_idx.map(|i| self.contacts[i].contact_id.clone())
    }

    fn verify_own_device_match(
        device: &VerifiedOwnDevice,
        expected_account_dsid: &str,
        cert_fingerprint: &CertFingerprint,
        claimed_dsid: Option<&str>,
        claimed_record_hash: Option<&ContactHash>,
    ) -> bool {
        let fp_ok = ct_eq_32(
            device.cert_fingerprint.as_bytes(),
            cert_fingerprint.as_bytes(),
        );
        let account_ok = ct_eq(
            device.apple_dsid.as_bytes(),
            expected_account_dsid.as_bytes(),
        );
        let claimed_dsid_ok = match claimed_dsid {
            Some(dsid) => ct_eq(device.apple_dsid.as_bytes(), dsid.as_bytes()),
            None => true,
        };
        let record_ok = match (&device.record_hash, claimed_record_hash) {
            (Some(expected), Some(claimed)) => ct_eq_32(expected.as_bytes(), claimed.as_bytes()),
            // If device record pins a record_hash, peer must supply a matching one.
            (Some(_), None) => false,
            (None, _) => true,
        };
        fp_ok && account_ok && claimed_dsid_ok && record_ok
    }

    /// Finds a cryptographically verified own device matching `expected_account_dsid` and
    /// `cert_fingerprint` (and optional `claimed_dsid` / `claimed_record_hash`) in O(1).
    ///
    /// **NEVER** considers unauthenticated display names.
    pub fn find_verified_own_device(
        &self,
        expected_account_dsid: &str,
        cert_fingerprint: &CertFingerprint,
        claimed_dsid: Option<&str>,
        claimed_record_hash: Option<&ContactHash>,
    ) -> Option<&VerifiedOwnDevice> {
        let matches = |device: &VerifiedOwnDevice| {
            Self::verify_own_device_match(
                device,
                expected_account_dsid,
                cert_fingerprint,
                claimed_dsid,
                claimed_record_hash,
            )
        };
        if self.own_device_index.len() == self.own_devices.len() {
            let &idx = self.own_device_index.get(cert_fingerprint)?;
            let device = &self.own_devices[idx];
            return matches(device).then_some(device);
        }
        self.own_devices.iter().find(|d| matches(d))
    }

    /// Returns deduplicated, deterministically ordered Apple Continuity BLE 2-byte short
    /// hashes across all trusted contacts.
    pub fn contact_ble_short_hashes(&self) -> Vec<BleShortHash> {
        let mut unique = BTreeSet::new();
        for contact in &self.contacts {
            for hash in &contact.identifier_hashes {
                unique.insert(hash.ble_short_hash());
            }
        }
        unique.into_iter().collect()
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn decode_hex_fixed<const N: usize>(hex: &str, kind: &'static str) -> Result<[u8; N]> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return Err(IdentityError::InvalidIdentifier {
            kind,
            reason: format!("expected {} hex characters, got {}", N * 2, trimmed.len()),
        });
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; N];
    for (idx, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0], kind)?;
        let lo = hex_nibble(pair[1], kind)?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8, kind: &'static str) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(IdentityError::InvalidIdentifier {
            kind,
            reason: "contains non-hexadecimal character".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_canonicalization_and_deterministic_sha256_vectors() {
        assert_eq!(
            normalize_email("  Alice.Smith@iCloud.COM \t\n").unwrap(),
            "alice.smith@icloud.com"
        );
        assert!(normalize_email("").is_err());
        assert!(normalize_email("no-at-sign.com").is_err());
        assert!(normalize_email("a@@b.com").is_err());
        assert!(normalize_email("a@localhost").is_err());
        assert!(normalize_email("bad user@icloud.com").is_err());

        // Deterministic SHA-256 vector for "alice@example.com":
        // SHA-256("alice@example.com") = ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976
        let hash = ContactHash::from_email("  ALICE@Example.COM ").unwrap();
        assert_eq!(
            hash.to_hex(),
            "ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976"
        );
        // Big-endian first 2 bytes of SHA-256
        assert_eq!(
            hash.ble_short_hash(),
            BleShortHash::from_bytes([0xff, 0x8d])
        );
        assert_eq!(hash.ble_short_hash().to_u16_be(), 0xff8d);
        assert_eq!(hash.ble_short_hash().to_hex(), "ff8d");
    }

    #[test]
    fn phone_canonicalization_e164_and_short_hash_vectors() {
        assert_eq!(
            normalize_phone_e164(" +1 (415) 555-2671 ").unwrap(),
            "+14155552671"
        );
        assert_eq!(
            normalize_phone_e164("0086 138-0013-8000").unwrap(),
            "+8613800138000"
        );
        assert_eq!(
            normalize_phone("0138 0013 8000", Some("+86")).unwrap(),
            "+8613800138000"
        );
        assert_eq!(
            normalize_phone("(415) 555.2671", Some("1")).unwrap(),
            "+14155552671"
        );

        // Missing prefix without default country code is rejected
        assert!(normalize_phone_e164("415-555-2671").is_err());
        // Too short / too long / letters / leading zero country code rejected
        assert!(normalize_phone_e164("+12345").is_err());
        assert!(normalize_phone_e164("+1234567890123456").is_err());
        assert!(normalize_phone_e164("+014155552671").is_err());
        assert!(normalize_phone_e164("+1-415-ABC-2671").is_err());

        // Deterministic SHA-256 vector for "+14155552671"
        let h1 = ContactHash::from_phone("+1 (415) 555-2671", None).unwrap();
        let h2 = ContactHash::from_phone("415.555.2671", Some("+1")).unwrap();
        assert_eq!(h1, h2);
        let expected: [u8; 32] = Sha256::digest(b"+14155552671").into();
        assert_eq!(h1.as_bytes(), &expected);
        assert_eq!(h1.ble_short_hash().into_bytes(), [expected[0], expected[1]]);
    }

    #[test]
    fn constant_time_equality_checks() {
        let a = [0x42u8; 32];
        let mut b = [0x42u8; 32];
        assert!(ct_eq(&a, &b));
        assert!(ct_eq_32(&a, &b));

        b[31] ^= 0x01;
        assert!(!ct_eq(&a, &b));
        assert!(!ct_eq_32(&a, &b));

        assert!(!ct_eq(&[1, 2, 3], &[1, 2]));
        assert!(ct_eq_2(&[0xab, 0xcd], &[0xab, 0xcd]));
        assert!(!ct_eq_2(&[0xab, 0xcd], &[0xab, 0xce]));
    }

    #[test]
    fn contact_hash_debug_redacts_full_digest() {
        let h = ContactHash::from_email("alice@example.com").unwrap();
        let dbg = format!("{h:?}");
        assert!(dbg.starts_with("ContactHash(ff8d..)"));
        assert!(!dbg.contains(&h.to_hex()));
    }

    #[test]
    fn indexed_contact_book_preserves_tie_breaking_updates_and_serde_roundtrip() {
        let mut book = ContactBook::new();
        let shared = ContactHash::from_email("shared@example.com").unwrap();
        for i in 0..200u32 {
            let h = ContactHash::from_email(&format!("user{i}@example.com")).unwrap();
            book.upsert_contact(TrustedContact::new(format!("c-{i}"), vec![h]));
        }
        book.upsert_contact(TrustedContact::new("c-first", vec![shared]));
        book.upsert_contact(TrustedContact::new("c-second", vec![shared]));
        assert!(book.matches_contact_hash(&shared));
        // Smallest contact index wins deterministically when multiple contacts share a hash.
        assert_eq!(
            book.find_matching_contact_id(&[shared]).as_deref(),
            Some("c-first")
        );

        let fp = CertFingerprint::from_bytes([0xAB; 32]);
        book.upsert_own_device(VerifiedOwnDevice::new("dsid-1", fp, 100))
            .unwrap();
        assert!(
            book.find_verified_own_device("dsid-1", &fp, None, None)
                .is_some()
        );

        // JSON roundtrip must rebuild all O(1) indexes cleanly.
        let reloaded: ContactBook =
            serde_json::from_slice(&serde_json::to_vec(&book).unwrap()).unwrap();
        assert_eq!(reloaded, book);
        assert_eq!(
            reloaded.find_matching_contact_id(&[shared]).as_deref(),
            Some("c-first")
        );
        assert!(
            reloaded
                .find_verified_own_device("dsid-1", &fp, None, None)
                .is_some()
        );

        assert!(book.remove_contact("c-first"));
        assert_eq!(
            book.find_matching_contact_id(&[shared]).as_deref(),
            Some("c-second")
        );
        assert!(book.remove_contact_by_hash(&shared));
        assert!(!book.matches_contact_hash(&shared));
        assert!(book.remove_own_device(&fp));
        assert!(
            book.find_verified_own_device("dsid-1", &fp, None, None)
                .is_none()
        );
    }
}
