//! RFC 5652 CMS `SignedData` and RFC 5280 X.509 certificate chain cryptographic
//! verification for Apple AirDrop `SenderRecordData` blobs.
//!
//! Security invariants:
//! - Uses `rustls::crypto::ring`'s verified RSA-PKCS1, RSA-PSS, ECDSA (P-256 / P-384),
//!   and Ed25519 signature verification algorithms (zero additional crate dependencies).
//! - Verifies `SignerInfo` digest (`SHA-256` / `SHA-384` / `SHA-512`) over encapsulated
//!   content (`messageDigest` + `contentType` when `signedAttrs` is present, or directly
//!   over encapsulated content when `signedAttrs` is absent).
//! - Verifies the `SignerInfo` cryptographic signature using the matched signer leaf
//!   certificate (by `IssuerAndSerialNumber` or `SubjectKeyIdentifier`).
//! - Verifies the X.509 certificate chain (`BasicConstraints cA=TRUE`, `pathLenConstraint`,
//!   `KeyUsage`, validity timestamps, outer/inner `signatureAlgorithm` equality, and
//!   cryptographic signature on every link) up to pinned trust anchor(s) (defaulting to
//!   [`APPLE_ROOT_CA_ANCHORS`]).
//! - Fails closed on any malformed DER, unsigned/dummy `SignerInfo`, digest mismatch,
//!   tampered payload, expired/not-yet-valid cert, non-CA issuer, or untrusted root.

use std::time::{SystemTime, UNIX_EPOCH};

use rustls::pki_types::SignatureVerificationAlgorithm;
use sha2::{Digest, Sha256, Sha384, Sha512};
use thiserror::Error;

/// Maximum accepted CMS `SignedData` size (256 KiB).
pub const MAX_CMS_RECORD_BYTES: usize = 256 * 1024;
/// Maximum X.509 certificate chain depth between leaf and trust anchor.
const MAX_CHAIN_DEPTH: usize = 6;
/// Maximum number of certificates parsed from a CMS `CertificateSet`.
const MAX_CMS_CERTS: usize = 16;

// ASN.1 OIDs (raw DER value bytes, without 0x06 tag/length).
const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_RSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

/// Apple ID Validation Record Signing leaf certificate marker extension OID
/// (`1.2.840.113635.100.6.25`, enforced by Apple's `SecPolicyCreateAppleIDValidationRecordSigningPolicy`).
pub const OID_APPLE_ID_VALIDATION_RECORD_SIGNING: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x19];
/// Apple Application Integration intermediate CA marker extension OID
/// (`1.2.840.113635.100.6.2.3`).
pub const OID_APPLE_APP_INTEGRATION_CA: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x02, 0x03];
/// Apple Application Integration G3 / ID intermediate CA marker extension OID
/// (`1.2.840.113635.100.6.2.10`).
pub const OID_APPLE_APP_INTEGRATION_CA_G3: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x02, 0x0A];

// Standard DER AlgorithmIdentifier body bytes (OID + NULL) for RSA PKCS#1 v1.5.
const ALG_RSA_PKCS1_SHA256: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
];
const ALG_RSA_PKCS1_SHA384: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C, 0x05, 0x00,
];
const ALG_RSA_PKCS1_SHA512: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D, 0x05, 0x00,
];

/// Pinned public key parameters for an X.509 Trust Anchor (RFC 5280 §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsTrustAnchor {
    /// Human-readable label of the root CA (for diagnostics/logging).
    pub name: String,
    /// Complete DER-encoded X.500 `Name` (`SEQUENCE`, including tag + length).
    pub subject_der: Vec<u8>,
    /// DER content bytes of `SubjectPublicKeyInfo.algorithm` (without outer `SEQUENCE`).
    pub spki_alg_der: Vec<u8>,
    /// Raw public key bytes extracted from `SubjectPublicKeyInfo.subjectPublicKey`
    /// `BIT STRING` (excluding the leading unused-bits `0x00` octet).
    pub spki_key_bytes: Vec<u8>,
    /// Inclusive validity start timestamp (Unix seconds).
    pub not_before_unix: i64,
    /// Inclusive validity end timestamp (Unix seconds).
    pub not_after_unix: i64,
}

impl CmsTrustAnchor {
    /// Parses a DER-encoded X.509 root CA certificate into a [`CmsTrustAnchor`].
    pub fn from_cert_der(
        name: impl Into<String>,
        cert_der: &[u8],
    ) -> std::result::Result<Self, CmsVerifyError> {
        let parsed = parse_x509_cert(cert_der)?;
        Ok(Self {
            name: name.into(),
            subject_der: parsed.subject_der.to_vec(),
            spki_alg_der: parsed.spki_alg_der.to_vec(),
            spki_key_bytes: parsed.spki_key_bytes.to_vec(),
            not_before_unix: parsed.not_before_unix,
            not_after_unix: parsed.not_after_unix,
        })
    }
}

/// Borrowed trust anchor view for zero-allocation static root tables.
#[derive(Debug, Clone, Copy)]
pub struct CmsTrustAnchorRef<'a> {
    /// Human-readable label of the root CA.
    pub name: &'a str,
    /// Complete DER-encoded X.500 `Name` (`SEQUENCE`, including tag + length).
    pub subject_der: &'a [u8],
    /// DER content bytes of `SubjectPublicKeyInfo.algorithm` (without outer `SEQUENCE`).
    pub spki_alg_der: &'a [u8],
    /// Raw public key bytes from `SubjectPublicKeyInfo.subjectPublicKey`.
    pub spki_key_bytes: &'a [u8],
    /// Inclusive validity start timestamp (Unix seconds).
    pub not_before_unix: i64,
    /// Inclusive validity end timestamp (Unix seconds).
    pub not_after_unix: i64,
}

impl CmsTrustAnchor {
    /// Borrows this owned trust anchor as a [`CmsTrustAnchorRef`].
    pub fn as_ref(&self) -> CmsTrustAnchorRef<'_> {
        CmsTrustAnchorRef {
            name: &self.name,
            subject_der: &self.subject_der,
            spki_alg_der: &self.spki_alg_der,
            spki_key_bytes: &self.spki_key_bytes,
            not_before_unix: self.not_before_unix,
            not_after_unix: self.not_after_unix,
        }
    }
}

// Public RFC 5280 trust anchor parameters for Apple Root CAs used by Apple ID / AirDrop
// `SenderRecordData` CMS signatures:
// - Apple Root CA (RSA-2048, cert SHA-256 b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024)
// - Apple Root CA - G2 (RSA-4096, cert SHA-256 c2b9b042dd57830e7d117dac55ac8ae19407d38e41d88f3215bc3a890444a050)
// - Apple Root CA - G3 (ECDSA P-384, cert SHA-256 63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179)

const APPLE_ROOT_CA_SUBJECT_DER: &[u8] = &[
    0x30, 0x62, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31,
    0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x0A, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20,
    0x49, 0x6E, 0x63, 0x2E, 0x31, 0x26, 0x30, 0x24, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x13, 0x1D, 0x41,
    0x70, 0x70, 0x6C, 0x65, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x69,
    0x6F, 0x6E, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6F, 0x72, 0x69, 0x74, 0x79, 0x31, 0x16, 0x30, 0x14,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0D, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x52, 0x6F, 0x6F,
    0x74, 0x20, 0x43, 0x41,
];
const APPLE_ROOT_CA_SPKI_ALG_DER: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
];
const APPLE_ROOT_CA_SPKI_KEY: &[u8] = &[
    0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00, 0xE4, 0x91, 0xA9, 0x09, 0x1F, 0x91, 0xDB,
    0x1E, 0x47, 0x50, 0xEB, 0x05, 0xED, 0x5E, 0x79, 0x84, 0x2D, 0xEB, 0x36, 0xA2, 0x57, 0x4C, 0x55,
    0xEC, 0x8B, 0x19, 0x89, 0xDE, 0xF9, 0x4B, 0x6C, 0xF5, 0x07, 0xAB, 0x22, 0x30, 0x02, 0xE8, 0x18,
    0x3E, 0xF8, 0x50, 0x09, 0xD3, 0x7F, 0x41, 0xA8, 0x98, 0xF9, 0xD1, 0xCA, 0x66, 0x9C, 0x24, 0x6B,
    0x11, 0xD0, 0xA3, 0xBB, 0xE4, 0x1B, 0x2A, 0xC3, 0x1F, 0x95, 0x9E, 0x7A, 0x0C, 0xA4, 0x47, 0x8B,
    0x5B, 0xD4, 0x16, 0x37, 0x33, 0xCB, 0xC4, 0x0F, 0x4D, 0xCE, 0x14, 0x69, 0xD1, 0xC9, 0x19, 0x72,
    0xF5, 0x5D, 0x0E, 0xD5, 0x7F, 0x5F, 0x9B, 0xF2, 0x25, 0x03, 0xBA, 0x55, 0x8F, 0x4D, 0x5D, 0x0D,
    0xF1, 0x64, 0x35, 0x23, 0x15, 0x4B, 0x15, 0x59, 0x1D, 0xB3, 0x94, 0xF7, 0xF6, 0x9C, 0x9E, 0xCF,
    0x50, 0xBA, 0xC1, 0x58, 0x50, 0x67, 0x8F, 0x08, 0xB4, 0x20, 0xF7, 0xCB, 0xAC, 0x2C, 0x20, 0x6F,
    0x70, 0xB6, 0x3F, 0x01, 0x30, 0x8C, 0xB7, 0x43, 0xCF, 0x0F, 0x9D, 0x3D, 0xF3, 0x2B, 0x49, 0x28,
    0x1A, 0xC8, 0xFE, 0xCE, 0xB5, 0xB9, 0x0E, 0xD9, 0x5E, 0x1C, 0xD6, 0xCB, 0x3D, 0xB5, 0x3A, 0xAD,
    0xF4, 0x0F, 0x0E, 0x00, 0x92, 0x0B, 0xB1, 0x21, 0x16, 0x2E, 0x74, 0xD5, 0x3C, 0x0D, 0xDB, 0x62,
    0x16, 0xAB, 0xA3, 0x71, 0x92, 0x47, 0x53, 0x55, 0xC1, 0xAF, 0x2F, 0x41, 0xB3, 0xF8, 0xFB, 0xE3,
    0x70, 0xCD, 0xE6, 0xA3, 0x4C, 0x45, 0x7E, 0x1F, 0x4C, 0x6B, 0x50, 0x96, 0x41, 0x89, 0xC4, 0x74,
    0x62, 0x0B, 0x10, 0x83, 0x41, 0x87, 0x33, 0x8A, 0x81, 0xB1, 0x30, 0x58, 0xEC, 0x5A, 0x04, 0x32,
    0x8C, 0x68, 0xB3, 0x8F, 0x1D, 0xDE, 0x65, 0x73, 0xFF, 0x67, 0x5E, 0x65, 0xBC, 0x49, 0xD8, 0x76,
    0x9F, 0x33, 0x14, 0x65, 0xA1, 0x77, 0x94, 0xC9, 0x2D, 0x02, 0x03, 0x01, 0x00, 0x01,
];

const APPLE_ROOT_CA_G2_SUBJECT_DER: &[u8] = &[
    0x30, 0x67, 0x31, 0x1B, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x12, 0x41, 0x70, 0x70,
    0x6C, 0x65, 0x20, 0x52, 0x6F, 0x6F, 0x74, 0x20, 0x43, 0x41, 0x20, 0x2D, 0x20, 0x47, 0x32, 0x31,
    0x26, 0x30, 0x24, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x1D, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20,
    0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x41, 0x75,
    0x74, 0x68, 0x6F, 0x72, 0x69, 0x74, 0x79, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0A,
    0x0C, 0x0A, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x49, 0x6E, 0x63, 0x2E, 0x31, 0x0B, 0x30, 0x09,
    0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
];
const APPLE_ROOT_CA_G2_SPKI_ALG_DER: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
];
const APPLE_ROOT_CA_G2_SPKI_KEY: &[u8] = &[
    0x30, 0x82, 0x02, 0x0A, 0x02, 0x82, 0x02, 0x01, 0x00, 0xD8, 0x11, 0x12, 0x48, 0x48, 0xDA, 0x29,
    0x8A, 0x49, 0xC5, 0x1C, 0xC7, 0xEC, 0x6E, 0x33, 0x6D, 0xFE, 0x4D, 0xFB, 0xE0, 0x1C, 0xDE, 0xAC,
    0x5E, 0xE2, 0x36, 0xA7, 0x24, 0xF9, 0x7F, 0x50, 0x6B, 0x4C, 0xCE, 0xB9, 0x30, 0x54, 0x27, 0xE5,
    0xB3, 0xD6, 0xED, 0x25, 0xE6, 0x30, 0xB6, 0x05, 0x37, 0x5E, 0x14, 0x22, 0x11, 0xC5, 0xE8, 0xAA,
    0x1B, 0xD2, 0xFB, 0xB2, 0xD2, 0x09, 0x95, 0x38, 0xA4, 0xEF, 0x2A, 0x49, 0x8C, 0x5D, 0x3E, 0x71,
    0x66, 0x03, 0x38, 0xFB, 0x16, 0xF5, 0x85, 0x88, 0xE4, 0x5A, 0x92, 0x0C, 0x04, 0x32, 0xF2, 0xC8,
    0x40, 0xFB, 0x52, 0x5F, 0x9F, 0xF6, 0xC0, 0xF1, 0xE3, 0xBA, 0x45, 0xA0, 0x50, 0xD5, 0x12, 0x8B,
    0xF2, 0xDD, 0xDE, 0x91, 0x86, 0x23, 0xF0, 0xF5, 0xB6, 0x72, 0x2E, 0x01, 0xDA, 0x0B, 0xF6, 0x2E,
    0x39, 0x08, 0x5F, 0x19, 0xA1, 0x63, 0x41, 0x0B, 0x1C, 0xA7, 0x94, 0xC1, 0x86, 0xC4, 0x53, 0x2F,
    0x76, 0xF6, 0x0A, 0xD7, 0x0C, 0xD1, 0x83, 0x3F, 0x1A, 0x53, 0x19, 0xF3, 0x57, 0xD5, 0x27, 0x7F,
    0xFC, 0x13, 0xB8, 0xF8, 0x92, 0x8D, 0xFC, 0xD3, 0x28, 0x43, 0x3C, 0xB5, 0x68, 0x00, 0x25, 0x5D,
    0x27, 0x62, 0xD3, 0xDD, 0x55, 0xDD, 0x44, 0x20, 0x90, 0x83, 0x35, 0x93, 0xC5, 0xBF, 0xB8, 0x19,
    0xFB, 0x6B, 0xE3, 0xDC, 0x08, 0x42, 0xE6, 0xAF, 0x6D, 0xFA, 0x9E, 0x40, 0xCA, 0x4E, 0x85, 0x85,
    0x78, 0x49, 0xB1, 0xD7, 0xC3, 0xC1, 0x30, 0x39, 0x32, 0xAB, 0x7E, 0x5F, 0xAA, 0xD3, 0x8B, 0x6F,
    0x9F, 0x2D, 0x1A, 0x21, 0x68, 0x70, 0x67, 0xB3, 0xA3, 0xF1, 0x98, 0x41, 0x6D, 0x91, 0x7C, 0xF8,
    0xD7, 0xDB, 0xA8, 0xE7, 0x5F, 0x21, 0x1A, 0x8C, 0x33, 0xBF, 0x31, 0x74, 0xB7, 0xB8, 0xD1, 0xF4,
    0xE0, 0x22, 0xF4, 0xBF, 0x72, 0x34, 0xDF, 0xF7, 0x81, 0x4D, 0x71, 0x7D, 0x51, 0xA1, 0xE2, 0xB3,
    0xF0, 0xD3, 0x28, 0x16, 0x73, 0x6F, 0xCD, 0xCC, 0xAD, 0x37, 0x7D, 0x4E, 0xEB, 0xAD, 0x40, 0xE1,
    0x3F, 0x81, 0xFD, 0xF7, 0x3D, 0x0A, 0x3E, 0xA2, 0xF1, 0xBD, 0x31, 0x96, 0x29, 0x59, 0xDC, 0xC2,
    0x19, 0x80, 0x8C, 0x5B, 0x74, 0xC6, 0x2C, 0xD3, 0x10, 0x53, 0x26, 0x1D, 0x14, 0x4F, 0xC4, 0xD4,
    0x81, 0x66, 0x3C, 0x87, 0x67, 0x33, 0x27, 0x14, 0x08, 0xE9, 0xB4, 0x77, 0x84, 0x34, 0x52, 0x8F,
    0x89, 0xF8, 0x68, 0x98, 0x17, 0xBF, 0xC3, 0xBB, 0xAA, 0x13, 0x93, 0x1F, 0x5D, 0x54, 0x2F, 0xA8,
    0xC7, 0x7C, 0xFB, 0x0D, 0x14, 0xBE, 0x15, 0x3D, 0x24, 0x34, 0xF2, 0x9A, 0xDC, 0x75, 0x41, 0x66,
    0x22, 0xB4, 0x01, 0xD6, 0x0B, 0xAF, 0x90, 0x9E, 0x0C, 0xEA, 0x62, 0xF8, 0x9B, 0x59, 0x3C, 0x08,
    0xE2, 0x96, 0x34, 0xE4, 0x63, 0xDE, 0xBC, 0x37, 0xD4, 0xEB, 0x0C, 0x88, 0x03, 0x43, 0x0B, 0x50,
    0xAF, 0xA0, 0x34, 0xDD, 0x50, 0x4D, 0x15, 0xFB, 0x5A, 0x24, 0xD8, 0x0C, 0xFA, 0x0C, 0x63, 0x9E,
    0x1F, 0x03, 0xB1, 0xE1, 0xEE, 0xE1, 0xAA, 0x43, 0xF4, 0x66, 0x65, 0x28, 0x37, 0x02, 0x31, 0xEF,
    0x01, 0xC7, 0x1E, 0xD1, 0xCC, 0x9F, 0x6D, 0xCA, 0x54, 0x3A, 0x40, 0xDB, 0xCE, 0xCF, 0x4F, 0x46,
    0x8B, 0x4A, 0x65, 0x9A, 0x6A, 0xC6, 0x68, 0x6C, 0xD7, 0xCC, 0x99, 0x1B, 0x47, 0xB0, 0x72, 0xC3,
    0x77, 0x8F, 0xC4, 0xF7, 0x61, 0x9C, 0x74, 0x1F, 0xCE, 0xFD, 0x6B, 0xA1, 0xC2, 0x9C, 0x94, 0x82,
    0xAB, 0x94, 0xA2, 0xE7, 0xBD, 0x1B, 0xBA, 0xB9, 0x70, 0x39, 0x95, 0x17, 0xC5, 0x29, 0xF3, 0x39,
    0x58, 0x34, 0xF5, 0xC4, 0xA4, 0xC6, 0x7B, 0x60, 0xB9, 0x66, 0x43, 0x50, 0x3F, 0x6E, 0x61, 0xFC,
    0x0E, 0xF9, 0x86, 0xAA, 0x60, 0x0C, 0x43, 0x4B, 0x95, 0x02, 0x03, 0x01, 0x00, 0x01,
];

const APPLE_ROOT_CA_G3_SUBJECT_DER: &[u8] = &[
    0x30, 0x67, 0x31, 0x1B, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x12, 0x41, 0x70, 0x70,
    0x6C, 0x65, 0x20, 0x52, 0x6F, 0x6F, 0x74, 0x20, 0x43, 0x41, 0x20, 0x2D, 0x20, 0x47, 0x33, 0x31,
    0x26, 0x30, 0x24, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x0C, 0x1D, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20,
    0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x41, 0x75,
    0x74, 0x68, 0x6F, 0x72, 0x69, 0x74, 0x79, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0A,
    0x0C, 0x0A, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x49, 0x6E, 0x63, 0x2E, 0x31, 0x0B, 0x30, 0x09,
    0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
];
const APPLE_ROOT_CA_G3_SPKI_ALG_DER: &[u8] = &[
    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22,
];
const APPLE_ROOT_CA_G3_SPKI_KEY: &[u8] = &[
    0x04, 0x98, 0xE9, 0x2F, 0x3D, 0x40, 0x72, 0xA4, 0xED, 0x93, 0x22, 0x72, 0x81, 0x13, 0x1C, 0xDD,
    0x10, 0x95, 0xF1, 0xC5, 0xA3, 0x4E, 0x71, 0xDC, 0x14, 0x16, 0xD9, 0x0E, 0xE5, 0xA6, 0x05, 0x2A,
    0x77, 0x64, 0x7B, 0x5F, 0x4E, 0x38, 0xD3, 0xBB, 0x1C, 0x44, 0xB5, 0x7F, 0xF5, 0x1F, 0xB6, 0x32,
    0x62, 0x5D, 0xC9, 0xE9, 0x84, 0x5B, 0x4F, 0x30, 0x4F, 0x11, 0x5A, 0x00, 0xFD, 0x58, 0x58, 0x0C,
    0xA5, 0xF5, 0x0F, 0x2C, 0x4D, 0x07, 0x47, 0x13, 0x75, 0xDA, 0x97, 0x97, 0x97, 0x6F, 0x31, 0x5C,
    0xED, 0x2B, 0x9D, 0x7B, 0x20, 0x3B, 0xD8, 0xB9, 0x54, 0xD9, 0x5E, 0x99, 0xA4, 0x3A, 0x51, 0x0A,
    0x31,
];

/// Pinned Apple Root CA trust anchors used to verify AirDrop `SenderRecordData` CMS chains.
pub static APPLE_ROOT_CA_ANCHORS: &[CmsTrustAnchorRef<'static>] = &[
    CmsTrustAnchorRef {
        name: "Apple Root CA",
        subject_der: APPLE_ROOT_CA_SUBJECT_DER,
        spki_alg_der: APPLE_ROOT_CA_SPKI_ALG_DER,
        spki_key_bytes: APPLE_ROOT_CA_SPKI_KEY,
        not_before_unix: 1_146_001_236,
        not_after_unix: 2_054_670_036,
    },
    CmsTrustAnchorRef {
        name: "Apple Root CA - G2",
        subject_der: APPLE_ROOT_CA_G2_SUBJECT_DER,
        spki_alg_der: APPLE_ROOT_CA_G2_SPKI_ALG_DER,
        spki_key_bytes: APPLE_ROOT_CA_G2_SPKI_KEY,
        not_before_unix: 1_398_881_409,
        not_after_unix: 2_187_799_809,
    },
    CmsTrustAnchorRef {
        name: "Apple Root CA - G3",
        subject_der: APPLE_ROOT_CA_G3_SUBJECT_DER,
        spki_alg_der: APPLE_ROOT_CA_G3_SPKI_ALG_DER,
        spki_key_bytes: APPLE_ROOT_CA_G3_SPKI_KEY,
        not_before_unix: 1_398_881_946,
        not_after_unix: 2_187_800_346,
    },
];

/// Cryptographically verified output extracted from an AirDrop CMS `SignedData` blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCmsSignedData {
    /// Verified encapsulated content payload (typically an Apple `bplist00`).
    pub encapsulated_content: Vec<u8>,
    /// Exact DER bytes of the verified signer leaf X.509 certificate.
    pub leaf_cert_der: Vec<u8>,
    /// SHA-256 fingerprint of [`Self::leaf_cert_der`].
    pub leaf_cert_sha256: [u8; 32],
    /// Name of the pinned trust anchor that terminated the verified certificate chain.
    pub matched_trust_anchor: String,
}

/// Cryptographically verified peer mTLS client certificate chain result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTlsPeerCert {
    /// SHA-256 fingerprint of the verified leaf client certificate DER.
    pub leaf_cert_sha256: [u8; 32],
    /// Name of the pinned trust anchor that terminated the verified certificate chain.
    pub matched_trust_anchor: String,
}

/// Errors produced during RFC 5652 CMS `SignedData` or RFC 5280 X.509 verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CmsVerifyError {
    /// Input DER encoding is truncated, non-canonical, oversized, or structurally invalid.
    #[error("malformed CMS/X.509 DER structure: {0}")]
    MalformedDer(&'static str),
    /// Outer `ContentInfo.contentType` is not `id-signedData` (`1.2.840.113549.1.7.2`).
    #[error("CMS contentType is not id-signedData")]
    UnsupportedContentType,
    /// `encapContentInfo` is missing encapsulated `eContent` bytes.
    #[error("CMS SignedData is missing encapsulated eContent")]
    MissingEncapsulatedContent,
    /// `SignedData` does not contain any X.509 certificates.
    #[error("CMS SignedData does not contain a certificate set")]
    MissingCertificates,
    /// `SignedData` does not contain any `SignerInfo`.
    #[error("CMS SignedData does not contain any SignerInfo")]
    MissingSignerInfo,
    /// No certificate in `CertificateSet` matches `SignerInfo.sid`.
    #[error("CMS signer certificate not found in CertificateSet")]
    SignerCertificateNotFound,
    /// `signedAttrs` is missing required `contentType`/`messageDigest` or digest does not match.
    #[error("CMS message digest verification failed: {0}")]
    DigestMismatch(&'static str),
    /// Digest or signature algorithm OID is unsupported or inconsistent.
    #[error("unsupported or mismatched cryptographic algorithm: {0}")]
    UnsupportedAlgorithm(&'static str),
    /// Cryptographic RSA/ECDSA/Ed25519 signature verification failed.
    #[error("cryptographic signature verification failed: {0}")]
    InvalidSignature(&'static str),
    /// Certificate is expired at verification time.
    #[error("certificate expired")]
    CertificateExpired,
    /// Certificate is not yet valid at verification time.
    #[error("certificate not yet valid")]
    CertificateNotYetValid,
    /// Certificate violates `BasicConstraints`, `pathLenConstraint`, or `KeyUsage`.
    #[error("certificate violates BasicConstraints or KeyUsage: {0}")]
    InvalidBasicConstraints(&'static str),
    /// Certificate chain is missing required Apple ID Validation Record Signing marker OIDs
    /// (`1.2.840.113635.100.6.25` on leaf and `1.2.840.113635.100.6.2.3`/`.6.2.10` on intermediate CA).
    #[error("certificate chain missing required Apple AirDrop signing policy extension: {0}")]
    MissingApplePolicyExtension(&'static str),
    /// Certificate chain does not cryptographically terminate at any pinned trust anchor.
    #[error("certificate chain does not terminate at a trusted root CA")]
    UntrustedChain,
}

/// Verifies a DER-encoded CMS `SignedData` blob against [`APPLE_ROOT_CA_ANCHORS`] at the
/// current system time.
pub fn verify_apple_cms_signed_data(
    raw_der: &[u8],
) -> std::result::Result<VerifiedCmsSignedData, CmsVerifyError> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    verify_cms_signed_data(raw_der, APPLE_ROOT_CA_ANCHORS, now_unix)
}

/// Verifies a peer's live mTLS client X.509 certificate chain (`certs_der[0]` = leaf,
/// `certs_der[1..]` = intermediates) against [`APPLE_ROOT_CA_ANCHORS`] at the current time.
pub fn verify_apple_tls_client_cert_chain(
    certs_der: &[&[u8]],
) -> std::result::Result<VerifiedTlsPeerCert, CmsVerifyError> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    verify_tls_client_cert_chain(certs_der, APPLE_ROOT_CA_ANCHORS, now_unix)
}

/// Verifies a peer's live mTLS client X.509 certificate chain (`certs_der[0]` = leaf,
/// `certs_der[1..]` = intermediates) against explicit `trust_anchors` at `now_unix`.
///
/// Enforces RFC 5280 validity timestamps, `!is_ca` on the leaf, `is_ca` / `pathLenConstraint` /
/// `KeyUsage::keyCertSign` on intermediates, and cryptographic signature verification up to a
/// pinned trust anchor.
pub fn verify_tls_client_cert_chain(
    certs_der: &[&[u8]],
    trust_anchors: &[CmsTrustAnchorRef<'_>],
    now_unix: i64,
) -> std::result::Result<VerifiedTlsPeerCert, CmsVerifyError> {
    if certs_der.is_empty() || certs_der.len() > MAX_CMS_CERTS {
        return Err(CmsVerifyError::MissingCertificates);
    }
    if trust_anchors.is_empty() {
        return Err(CmsVerifyError::UntrustedChain);
    }

    let mut parsed = Vec::with_capacity(certs_der.len());
    for raw in certs_der {
        parsed.push(parse_x509_cert(raw)?);
    }

    let leaf = parsed[0];
    check_validity(leaf.not_before_unix, leaf.not_after_unix, now_unix)?;
    if leaf.is_ca {
        return Err(CmsVerifyError::InvalidBasicConstraints(
            "TLS client leaf certificate must not have BasicConstraints cA=TRUE",
        ));
    }

    let mut current = leaf;
    let mut visited_raw: Vec<&[u8]> = vec![leaf.raw_der];

    for depth in 0..MAX_CHAIN_DEPTH {
        for anchor in trust_anchors {
            if anchor.subject_der == current.issuer_der {
                check_validity(anchor.not_before_unix, anchor.not_after_unix, now_unix)?;
                if verify_signature_with_ring(
                    anchor.spki_alg_der,
                    anchor.spki_key_bytes,
                    current.sig_alg_der,
                    current.tbs_der,
                    current.signature_bytes,
                )
                .is_ok()
                {
                    return Ok(VerifiedTlsPeerCert {
                        leaf_cert_sha256: Sha256::digest(leaf.raw_der).into(),
                        matched_trust_anchor: anchor.name.to_string(),
                    });
                }
            }
        }

        let mut next_parent: Option<ParsedX509<'_>> = None;
        let mut saw_invalid_ca = false;
        let mut saw_expired: Option<CmsVerifyError> = None;

        for &candidate in &parsed {
            if candidate.subject_der != current.issuer_der
                || visited_raw.contains(&candidate.raw_der)
            {
                continue;
            }
            if !candidate.is_ca {
                saw_invalid_ca = true;
                continue;
            }
            if let Some(max_inter) = candidate.path_len_constraint
                && depth > max_inter as usize
            {
                saw_invalid_ca = true;
                continue;
            }
            if let Some(ku) = candidate.key_usage
                && (ku & 0x04) == 0
            {
                saw_invalid_ca = true;
                continue;
            }
            if let Err(time_err) = check_validity(
                candidate.not_before_unix,
                candidate.not_after_unix,
                now_unix,
            ) {
                saw_expired = Some(time_err);
                continue;
            }
            if verify_signature_with_ring(
                candidate.spki_alg_der,
                candidate.spki_key_bytes,
                current.sig_alg_der,
                current.tbs_der,
                current.signature_bytes,
            )
            .is_ok()
            {
                next_parent = Some(candidate);
                break;
            }
        }

        if let Some(parent) = next_parent {
            visited_raw.push(parent.raw_der);
            current = parent;
        } else if let Some(err) = saw_expired {
            return Err(err);
        } else if saw_invalid_ca {
            return Err(CmsVerifyError::InvalidBasicConstraints(
                "TLS issuer certificate failed CA BasicConstraints/pathLen/KeyUsage checks",
            ));
        } else {
            return Err(CmsVerifyError::UntrustedChain);
        }
    }

    Err(CmsVerifyError::UntrustedChain)
}

/// Verifies a DER-encoded RFC 5652 CMS `SignedData` blob against explicit `trust_anchors`
/// at `now_unix` (Unix epoch seconds).
pub fn verify_cms_signed_data(
    raw_der: &[u8],
    trust_anchors: &[CmsTrustAnchorRef<'_>],
    now_unix: i64,
) -> std::result::Result<VerifiedCmsSignedData, CmsVerifyError> {
    if raw_der.len() < 16 || raw_der.len() > MAX_CMS_RECORD_BYTES {
        return Err(CmsVerifyError::MalformedDer("record size out of bounds"));
    }
    if trust_anchors.is_empty() {
        return Err(CmsVerifyError::UntrustedChain);
    }

    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY }
    let (outer_tag, ci_body, outer_rest, _) = read_der_tlv(raw_der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return Err(CmsVerifyError::MalformedDer("outer ContentInfo SEQUENCE"));
    }
    let (oid_tag, oid_val, after_oid, _) = read_der_tlv(ci_body)?;
    if oid_tag != 0x06 {
        return Err(CmsVerifyError::MalformedDer("ContentInfo contentType OID"));
    }
    if oid_val != OID_SIGNED_DATA {
        return Err(CmsVerifyError::UnsupportedContentType);
    }
    let (ctx_tag, ctx_val, after_ctx, _) = read_der_tlv(after_oid)?;
    if ctx_tag != 0xA0 || !after_ctx.is_empty() {
        return Err(CmsVerifyError::MalformedDer(
            "ContentInfo [0] EXPLICIT SignedData",
        ));
    }

    // SignedData ::= SEQUENCE
    let (sd_tag, mut cur, after_sd, _) = read_der_tlv(ctx_val)?;
    if sd_tag != 0x30 || !after_sd.is_empty() {
        return Err(CmsVerifyError::MalformedDer("SignedData SEQUENCE"));
    }

    // 1. version INTEGER
    let (ver_tag, ver_val, rest, _) = read_der_tlv(cur)?;
    if ver_tag != 0x02 || ver_val.len() != 1 || ver_val[0] > 5 {
        return Err(CmsVerifyError::MalformedDer("SignedData version"));
    }
    cur = rest;

    // 2. digestAlgorithms SET OF AlgorithmIdentifier
    let (alg_tag, _, rest, _) = read_der_tlv(cur)?;
    if alg_tag != 0x31 {
        return Err(CmsVerifyError::MalformedDer("digestAlgorithms SET"));
    }
    cur = rest;

    // 3. encapContentInfo SEQUENCE { eContentType OID, [0] EXPLICIT OCTET STRING }
    let (eci_tag, eci_body, rest, _) = read_der_tlv(cur)?;
    if eci_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("encapContentInfo SEQUENCE"));
    }
    cur = rest;
    let (ect_tag, e_content_type_oid, after_ect, _) = read_der_tlv(eci_body)?;
    if ect_tag != 0x06 || e_content_type_oid.is_empty() {
        return Err(CmsVerifyError::MalformedDer("eContentType OID"));
    }
    if after_ect.is_empty() {
        return Err(CmsVerifyError::MissingEncapsulatedContent);
    }
    let (ec_ctx_tag, ec_ctx_body, after_ec_ctx, _) = read_der_tlv(after_ect)?;
    if ec_ctx_tag != 0xA0 || !after_ec_ctx.is_empty() {
        return Err(CmsVerifyError::MalformedDer("eContent [0] EXPLICIT"));
    }
    let (oct_tag, encap_content, after_oct, _) = read_der_tlv(ec_ctx_body)?;
    if oct_tag != 0x04 || !after_oct.is_empty() || encap_content.is_empty() {
        return Err(CmsVerifyError::MissingEncapsulatedContent);
    }

    // 4. certificates [0] IMPLICIT CertificateSet (required to verify signer + chain)
    if cur.first() != Some(&0xA0) {
        return Err(CmsVerifyError::MissingCertificates);
    }
    let (_, mut certs_cur, rest, _) = read_der_tlv(cur)?;
    cur = rest;
    let mut certs: Vec<ParsedX509<'_>> = Vec::new();
    while !certs_cur.is_empty() {
        if certs.len() >= MAX_CMS_CERTS {
            return Err(CmsVerifyError::MalformedDer("too many certificates in CMS"));
        }
        let (cert_tag, _, next_certs, cert_total) = read_der_tlv(certs_cur)?;
        if cert_tag != 0x30 {
            return Err(CmsVerifyError::MalformedDer(
                "non-X.509 entry in CMS CertificateSet",
            ));
        }
        let cert_der = &certs_cur[..cert_total];
        certs.push(parse_x509_cert(cert_der)?);
        certs_cur = next_certs;
    }
    if certs.is_empty() {
        return Err(CmsVerifyError::MissingCertificates);
    }

    // 5. Optional crls [1] IMPLICIT
    if cur.first() == Some(&0xA1) {
        let (_, _, rest, _) = read_der_tlv(cur)?;
        cur = rest;
    }

    // 6. signerInfos SET OF SignerInfo
    let (si_tag, mut si_cur, after_si, _) = read_der_tlv(cur)?;
    if si_tag != 0x31 || !after_si.is_empty() || si_cur.is_empty() {
        return Err(CmsVerifyError::MissingSignerInfo);
    }

    let mut last_err = CmsVerifyError::MissingSignerInfo;
    while !si_cur.is_empty() {
        let (entry_tag, entry_body, next_si, _) = read_der_tlv(si_cur)?;
        if entry_tag != 0x30 {
            return Err(CmsVerifyError::MalformedDer("SignerInfo SEQUENCE"));
        }
        si_cur = next_si;

        match verify_single_signer_info(
            entry_body,
            e_content_type_oid,
            encap_content,
            &certs,
            trust_anchors,
            now_unix,
        ) {
            Ok((leaf_cert, matched_anchor)) => {
                return Ok(VerifiedCmsSignedData {
                    encapsulated_content: encap_content.to_vec(),
                    leaf_cert_der: leaf_cert.raw_der.to_vec(),
                    leaf_cert_sha256: Sha256::digest(leaf_cert.raw_der).into(),
                    matched_trust_anchor: matched_anchor.to_string(),
                });
            }
            Err(err) => {
                last_err = err;
            }
        }
    }

    Err(last_err)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlg {
    fn from_alg_id_body(body: &[u8]) -> std::result::Result<Self, CmsVerifyError> {
        let (oid_tag, oid, rest, _) = read_der_tlv(body)?;
        if oid_tag != 0x06 {
            return Err(CmsVerifyError::MalformedDer("digestAlgorithm OID"));
        }
        // RFC 5754: parameters may be omitted or NULL (0x05 0x00).
        if !rest.is_empty() && rest != [0x05, 0x00] {
            return Err(CmsVerifyError::UnsupportedAlgorithm(
                "unexpected digestAlgorithm parameters",
            ));
        }
        match oid {
            OID_SHA256 => Ok(Self::Sha256),
            OID_SHA384 => Ok(Self::Sha384),
            OID_SHA512 => Ok(Self::Sha512),
            _ => Err(CmsVerifyError::UnsupportedAlgorithm(
                "digestAlgorithm must be SHA-256, SHA-384, or SHA-512",
            )),
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

enum SignerId<'a> {
    IssuerAndSerial {
        issuer_der: &'a [u8],
        serial_val: &'a [u8],
    },
    SubjectKeyIdentifier(&'a [u8]),
}

fn verify_single_signer_info<'a>(
    si_body: &'a [u8],
    e_content_type_oid: &'a [u8],
    encap_content: &'a [u8],
    certs: &[ParsedX509<'a>],
    trust_anchors: &[CmsTrustAnchorRef<'a>],
    now_unix: i64,
) -> std::result::Result<(ParsedX509<'a>, &'a str), CmsVerifyError> {
    // SignerInfo ::= SEQUENCE {
    //   version CMSVersion,
    //   sid SignerIdentifier,
    //   digestAlgorithm DigestAlgorithmIdentifier,
    //   signedAttrs [0] IMPLICIT SignedAttributes OPTIONAL,
    //   signatureAlgorithm SignatureAlgorithmIdentifier,
    //   signature SignatureValue,
    //   unsignedAttrs [1] IMPLICIT UnsignedAttributes OPTIONAL
    // }
    let (ver_tag, ver_val, mut cur, _) = read_der_tlv(si_body)?;
    if ver_tag != 0x02 || ver_val.len() != 1 || !matches!(ver_val[0], 1 | 3) {
        return Err(CmsVerifyError::MalformedDer("SignerInfo version"));
    }

    let (sid_tag, sid_val, rest, _) = read_der_tlv(cur)?;
    cur = rest;
    let sid = match sid_tag {
        0x30 => {
            let (iss_tag, _, after_iss, iss_total) = read_der_tlv(sid_val)?;
            if iss_tag != 0x30 {
                return Err(CmsVerifyError::MalformedDer("IssuerAndSerialNumber.issuer"));
            }
            let issuer_der = &sid_val[..iss_total];
            let (ser_tag, serial_val, after_ser, _) = read_der_tlv(after_iss)?;
            if ser_tag != 0x02 || serial_val.is_empty() || !after_ser.is_empty() {
                return Err(CmsVerifyError::MalformedDer(
                    "IssuerAndSerialNumber.serialNumber",
                ));
            }
            SignerId::IssuerAndSerial {
                issuer_der,
                serial_val,
            }
        }
        0x80 => {
            if sid_val.is_empty() {
                return Err(CmsVerifyError::MalformedDer("empty SignerIdentifier SKI"));
            }
            SignerId::SubjectKeyIdentifier(sid_val)
        }
        _ => return Err(CmsVerifyError::MalformedDer("SignerIdentifier tag")),
    };

    let (da_tag, da_body, rest, _) = read_der_tlv(cur)?;
    if da_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("SignerInfo.digestAlgorithm"));
    }
    cur = rest;
    let digest_alg = DigestAlg::from_alg_id_body(da_body)?;

    // Optional signedAttrs [0] IMPLICIT SignedAttributes
    let signed_message: Vec<u8> = if cur.first() == Some(&0xA0) {
        let (_, attrs_body, rest, total_len) = read_der_tlv(cur)?;
        let raw_signed_attrs = &cur[..total_len];
        cur = rest;
        verify_signed_attrs(attrs_body, e_content_type_oid, encap_content, digest_alg)?;
        // RFC 5652 §5.4: replace IMPLICIT [0] tag (0xA0) with EXPLICIT SET OF tag (0x31).
        let mut der_set = raw_signed_attrs.to_vec();
        der_set[0] = 0x31;
        der_set
    } else {
        encap_content.to_vec()
    };

    // signatureAlgorithm AlgorithmIdentifier
    let (sa_tag, sa_body, rest, _) = read_der_tlv(cur)?;
    if sa_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer(
            "SignerInfo.signatureAlgorithm",
        ));
    }
    cur = rest;

    // signature OCTET STRING
    let (sig_tag, sig_bytes, rest, _) = read_der_tlv(cur)?;
    if sig_tag != 0x04 || sig_bytes.is_empty() {
        return Err(CmsVerifyError::MalformedDer("SignerInfo.signature"));
    }
    cur = rest;

    // Optional unsignedAttrs [1] IMPLICIT
    if cur.first() == Some(&0xA1) {
        let (_, _, rest, _) = read_der_tlv(cur)?;
        cur = rest;
    }
    if !cur.is_empty() {
        return Err(CmsVerifyError::MalformedDer("trailing bytes in SignerInfo"));
    }

    // Locate signer leaf certificate in CertificateSet.
    let signer_cert = certs
        .iter()
        .copied()
        .find(|cert| match sid {
            SignerId::IssuerAndSerial {
                issuer_der,
                serial_val,
            } => cert.issuer_der == issuer_der && cert.serial_val == serial_val,
            SignerId::SubjectKeyIdentifier(ski) => cert.ski == Some(ski),
        })
        .ok_or(CmsVerifyError::SignerCertificateNotFound)?;

    // Verify leaf certificate validity, usage, and Apple ID Validation Record Signing policy
    // marker OID (`1.2.840.113635.100.6.25`) so arbitrary Apple-Root-chained certs (such as
    // free Apple Development / WWDR certs) cannot forge AirDrop SenderRecordData blobs.
    check_validity(
        signer_cert.not_before_unix,
        signer_cert.not_after_unix,
        now_unix,
    )?;
    if signer_cert.is_ca {
        return Err(CmsVerifyError::InvalidBasicConstraints(
            "CMS signer leaf certificate must not have BasicConstraints cA=TRUE",
        ));
    }
    if !signer_cert.has_apple_validation_record_signing_ext {
        return Err(CmsVerifyError::MissingApplePolicyExtension(
            "leaf certificate lacks Apple ID Validation Record Signing OID 1.2.840.113635.100.6.25",
        ));
    }
    if let Some(ku) = signer_cert.key_usage {
        // digitalSignature (bit 0 = 0x80) or contentCommitment/nonRepudiation (bit 1 = 0x40).
        if (ku & 0xC0) == 0 {
            return Err(CmsVerifyError::InvalidBasicConstraints(
                "CMS signer leaf KeyUsage lacks digitalSignature/nonRepudiation",
            ));
        }
    }

    // Resolve effective signature AlgorithmIdentifier (handling CMS generic rsaEncryption OID).
    let effective_sig_alg = resolve_cms_signature_alg(sa_body, digest_alg)?;
    verify_signature_with_ring(
        signer_cert.spki_alg_der,
        signer_cert.spki_key_bytes,
        &effective_sig_alg,
        &signed_message,
        sig_bytes,
    )?;

    // Cryptographically verify X.509 chain from signer leaf up to pinned trust anchor.
    let matched_anchor = verify_x509_chain(signer_cert, certs, trust_anchors, now_unix)?;
    Ok((signer_cert, matched_anchor))
}

fn verify_signed_attrs(
    mut attrs_cur: &[u8],
    expected_content_type_oid: &[u8],
    encap_content: &[u8],
    digest_alg: DigestAlg,
) -> std::result::Result<(), CmsVerifyError> {
    let mut found_content_type = false;
    let mut found_message_digest = false;
    let computed_digest = digest_alg.digest(encap_content);

    while !attrs_cur.is_empty() {
        let (attr_tag, attr_body, next_attrs, _) = read_der_tlv(attrs_cur)?;
        if attr_tag != 0x30 {
            return Err(CmsVerifyError::MalformedDer("SignedAttribute SEQUENCE"));
        }
        attrs_cur = next_attrs;

        let (oid_tag, attr_oid, after_oid, _) = read_der_tlv(attr_body)?;
        if oid_tag != 0x06 {
            return Err(CmsVerifyError::MalformedDer("SignedAttribute attrType OID"));
        }
        let (set_tag, set_body, after_set, _) = read_der_tlv(after_oid)?;
        if set_tag != 0x31 || !after_set.is_empty() || set_body.is_empty() {
            return Err(CmsVerifyError::MalformedDer(
                "SignedAttribute attrValues SET",
            ));
        }

        if attr_oid == OID_CONTENT_TYPE {
            if found_content_type {
                return Err(CmsVerifyError::DigestMismatch(
                    "duplicate contentType signed attribute",
                ));
            }
            let (val_tag, ct_oid, rest, _) = read_der_tlv(set_body)?;
            if val_tag != 0x06 || !rest.is_empty() {
                return Err(CmsVerifyError::MalformedDer(
                    "contentType attribute value OID",
                ));
            }
            if ct_oid != expected_content_type_oid {
                return Err(CmsVerifyError::DigestMismatch(
                    "signedAttrs contentType does not match encapContentInfo.eContentType",
                ));
            }
            found_content_type = true;
        } else if attr_oid == OID_MESSAGE_DIGEST {
            if found_message_digest {
                return Err(CmsVerifyError::DigestMismatch(
                    "duplicate messageDigest signed attribute",
                ));
            }
            let (val_tag, md_bytes, rest, _) = read_der_tlv(set_body)?;
            if val_tag != 0x04 || !rest.is_empty() {
                return Err(CmsVerifyError::MalformedDer(
                    "messageDigest attribute value OCTET STRING",
                ));
            }
            if !ct_eq(md_bytes, &computed_digest) {
                return Err(CmsVerifyError::DigestMismatch(
                    "messageDigest does not match encapsulated content hash",
                ));
            }
            found_message_digest = true;
        }
    }

    if !found_content_type {
        return Err(CmsVerifyError::DigestMismatch(
            "signedAttrs missing required contentType attribute",
        ));
    }
    if !found_message_digest {
        return Err(CmsVerifyError::DigestMismatch(
            "signedAttrs missing required messageDigest attribute",
        ));
    }
    Ok(())
}

fn resolve_cms_signature_alg(
    sig_alg_body: &[u8],
    digest_alg: DigestAlg,
) -> std::result::Result<Vec<u8>, CmsVerifyError> {
    let (oid_tag, oid, rest, _) = read_der_tlv(sig_alg_body)?;
    if oid_tag != 0x06 {
        return Err(CmsVerifyError::MalformedDer("signatureAlgorithm OID"));
    }
    match oid {
        OID_RSA_ENCRYPTION => {
            if !rest.is_empty() && rest != [0x05, 0x00] {
                return Err(CmsVerifyError::UnsupportedAlgorithm(
                    "unexpected rsaEncryption parameters",
                ));
            }
            let mapped = match digest_alg {
                DigestAlg::Sha256 => ALG_RSA_PKCS1_SHA256,
                DigestAlg::Sha384 => ALG_RSA_PKCS1_SHA384,
                DigestAlg::Sha512 => ALG_RSA_PKCS1_SHA512,
            };
            Ok(mapped.to_vec())
        }
        OID_SHA256_WITH_RSA => {
            if digest_alg != DigestAlg::Sha256 {
                return Err(CmsVerifyError::UnsupportedAlgorithm(
                    "digestAlgorithm mismatches sha256WithRSAEncryption",
                ));
            }
            Ok(sig_alg_body.to_vec())
        }
        OID_SHA384_WITH_RSA => {
            if digest_alg != DigestAlg::Sha384 {
                return Err(CmsVerifyError::UnsupportedAlgorithm(
                    "digestAlgorithm mismatches sha384WithRSAEncryption",
                ));
            }
            Ok(sig_alg_body.to_vec())
        }
        OID_SHA512_WITH_RSA => {
            if digest_alg != DigestAlg::Sha512 {
                return Err(CmsVerifyError::UnsupportedAlgorithm(
                    "digestAlgorithm mismatches sha512WithRSAEncryption",
                ));
            }
            Ok(sig_alg_body.to_vec())
        }
        OID_ECDSA_WITH_SHA256 => {
            if digest_alg != DigestAlg::Sha256 {
                return Err(CmsVerifyError::UnsupportedAlgorithm(
                    "digestAlgorithm mismatches ecdsa-with-SHA256",
                ));
            }
            Ok(sig_alg_body.to_vec())
        }
        OID_ECDSA_WITH_SHA384 => {
            if digest_alg != DigestAlg::Sha384 {
                return Err(CmsVerifyError::UnsupportedAlgorithm(
                    "digestAlgorithm mismatches ecdsa-with-SHA384",
                ));
            }
            Ok(sig_alg_body.to_vec())
        }
        OID_RSA_PSS => {
            let expected_hash_oid = match digest_alg {
                DigestAlg::Sha256 => OID_SHA256,
                DigestAlg::Sha384 => OID_SHA384,
                DigestAlg::Sha512 => OID_SHA512,
            };
            if !rest
                .windows(expected_hash_oid.len())
                .any(|w| w == expected_hash_oid)
            {
                return Err(CmsVerifyError::UnsupportedAlgorithm(
                    "digestAlgorithm mismatches RSASSA-PSS hash parameter",
                ));
            }
            Ok(sig_alg_body.to_vec())
        }
        OID_ED25519 => Ok(sig_alg_body.to_vec()),
        _ => Err(CmsVerifyError::UnsupportedAlgorithm(
            "unsupported CMS signatureAlgorithm OID",
        )),
    }
}

fn verify_signature_with_ring(
    spki_alg_der: &[u8],
    spki_key_bytes: &[u8],
    sig_alg_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> std::result::Result<(), CmsVerifyError> {
    let algs = supported_ring_verification_algs();

    let mut matched_alg = false;
    for alg in algs {
        if alg.public_key_alg_id().as_ref() == spki_alg_der
            && alg.signature_alg_id().as_ref() == sig_alg_der
        {
            matched_alg = true;
            if alg
                .verify_signature(spki_key_bytes, message, signature)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    if matched_alg {
        Err(CmsVerifyError::InvalidSignature(
            "signature does not verify under issuer/signer public key",
        ))
    } else {
        Err(CmsVerifyError::UnsupportedAlgorithm(
            "no supported ring verifier matches public key + signature AlgorithmIdentifier",
        ))
    }
}

#[allow(deprecated)]
fn supported_ring_verification_algs() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    rustls::crypto::ring::default_provider()
        .signature_verification_algorithms
        .all
}

fn verify_x509_chain<'a>(
    leaf: ParsedX509<'a>,
    certs: &[ParsedX509<'a>],
    trust_anchors: &[CmsTrustAnchorRef<'a>],
    now_unix: i64,
) -> std::result::Result<&'a str, CmsVerifyError> {
    let mut current = leaf;
    let mut visited_raw: Vec<&'a [u8]> = vec![leaf.raw_der];

    for depth in 0..MAX_CHAIN_DEPTH {
        // 1. Trust anchor termination is ONLY permitted at `depth >= 1` because Apple's
        //    `SecPolicyCreateAppleIDValidationRecordSigningPolicy` requires the leaf to be
        //    issued by an authorized Apple Application Integration intermediate CA
        //    (`1.2.840.113635.100.6.2.3` or `.6.2.10`), never directly by a Root CA.
        if depth >= 1 {
            for anchor in trust_anchors {
                if anchor.subject_der == current.issuer_der {
                    check_validity(anchor.not_before_unix, anchor.not_after_unix, now_unix)?;
                    if verify_signature_with_ring(
                        anchor.spki_alg_der,
                        anchor.spki_key_bytes,
                        current.sig_alg_der,
                        current.tbs_der,
                        current.signature_bytes,
                    )
                    .is_ok()
                    {
                        return Ok(anchor.name);
                    }
                }
            }
        }

        // 2. Find an intermediate CA certificate in `certs` that signs `current`.
        let mut next_parent: Option<ParsedX509<'a>> = None;
        let mut saw_invalid_ca = false;
        let mut saw_missing_policy = false;
        let mut saw_expired: Option<CmsVerifyError> = None;

        for &candidate in certs {
            if candidate.subject_der != current.issuer_der {
                continue;
            }
            if visited_raw.contains(&candidate.raw_der) {
                continue;
            }
            if !candidate.is_ca {
                saw_invalid_ca = true;
                continue;
            }
            if depth == 0 && !candidate.has_apple_app_integration_ca_ext {
                saw_missing_policy = true;
                continue;
            }
            if let Some(max_inter) = candidate.path_len_constraint
                && depth > max_inter as usize
            {
                saw_invalid_ca = true;
                continue;
            }
            if let Some(ku) = candidate.key_usage {
                // keyCertSign is bit 5 (0x04 in big-endian bit order).
                if (ku & 0x04) == 0 {
                    saw_invalid_ca = true;
                    continue;
                }
            }
            if let Err(time_err) = check_validity(
                candidate.not_before_unix,
                candidate.not_after_unix,
                now_unix,
            ) {
                saw_expired = Some(time_err);
                continue;
            }
            if verify_signature_with_ring(
                candidate.spki_alg_der,
                candidate.spki_key_bytes,
                current.sig_alg_der,
                current.tbs_der,
                current.signature_bytes,
            )
            .is_ok()
            {
                next_parent = Some(candidate);
                break;
            }
        }

        if let Some(parent) = next_parent {
            visited_raw.push(parent.raw_der);
            current = parent;
        } else if let Some(err) = saw_expired {
            return Err(err);
        } else if saw_invalid_ca {
            return Err(CmsVerifyError::InvalidBasicConstraints(
                "issuer certificate failed CA BasicConstraints/pathLen/KeyUsage checks",
            ));
        } else if saw_missing_policy {
            return Err(CmsVerifyError::MissingApplePolicyExtension(
                "intermediate CA lacks Apple Application Integration marker OID 1.2.840.113635.100.6.2.3 or .6.2.10",
            ));
        } else {
            return Err(CmsVerifyError::UntrustedChain);
        }
    }

    Err(CmsVerifyError::UntrustedChain)
}

#[derive(Debug, Clone, Copy)]
struct ParsedX509<'a> {
    raw_der: &'a [u8],
    tbs_der: &'a [u8],
    sig_alg_der: &'a [u8],
    signature_bytes: &'a [u8],
    serial_val: &'a [u8],
    issuer_der: &'a [u8],
    subject_der: &'a [u8],
    not_before_unix: i64,
    not_after_unix: i64,
    spki_alg_der: &'a [u8],
    spki_key_bytes: &'a [u8],
    is_ca: bool,
    path_len_constraint: Option<u32>,
    key_usage: Option<u8>,
    ski: Option<&'a [u8]>,
    has_apple_validation_record_signing_ext: bool,
    has_apple_app_integration_ca_ext: bool,
}

fn parse_x509_cert(cert_der: &[u8]) -> std::result::Result<ParsedX509<'_>, CmsVerifyError> {
    let (cert_tag, cert_body, cert_rest, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !cert_rest.is_empty() {
        return Err(CmsVerifyError::MalformedDer("X.509 Certificate SEQUENCE"));
    }

    // 1. tbsCertificate SEQUENCE
    let (tbs_tag, mut tbs_cur, after_tbs, tbs_total) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("tbsCertificate SEQUENCE"));
    }
    let tbs_der = &cert_body[..tbs_total];

    // 2. outer signatureAlgorithm AlgorithmIdentifier
    let (outer_sa_tag, outer_sa_body, after_sa, _) = read_der_tlv(after_tbs)?;
    if outer_sa_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer(
            "outer Certificate.signatureAlgorithm",
        ));
    }

    // 3. signatureValue BIT STRING (unused bits MUST be 0)
    let (sig_tag, sig_bits, after_sig, _) = read_der_tlv(after_sa)?;
    if sig_tag != 0x03 || sig_bits.len() < 2 || sig_bits[0] != 0x00 || !after_sig.is_empty() {
        return Err(CmsVerifyError::MalformedDer(
            "Certificate.signatureValue BIT STRING",
        ));
    }
    let signature_bytes = &sig_bits[1..];

    // Parse inside tbsCertificate:
    // optional [0] EXPLICIT version INTEGER
    let mut version: u8 = 0; // v1 default
    if tbs_cur.first() == Some(&0xA0) {
        let (_, ver_wrap, rest, _) = read_der_tlv(tbs_cur)?;
        let (v_tag, v_val, v_rest, _) = read_der_tlv(ver_wrap)?;
        if v_tag != 0x02 || v_val.len() != 1 || v_val[0] > 2 || !v_rest.is_empty() {
            return Err(CmsVerifyError::MalformedDer("tbsCertificate.version"));
        }
        version = v_val[0];
        tbs_cur = rest;
    }

    // serialNumber INTEGER
    let (ser_tag, serial_val, rest, _) = read_der_tlv(tbs_cur)?;
    if ser_tag != 0x02 || serial_val.is_empty() {
        return Err(CmsVerifyError::MalformedDer("tbsCertificate.serialNumber"));
    }
    tbs_cur = rest;

    // inner signature AlgorithmIdentifier (RFC 5280 §4.1.1.2: MUST equal outer)
    let (inner_sa_tag, inner_sa_body, rest, _) = read_der_tlv(tbs_cur)?;
    if inner_sa_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("tbsCertificate.signature"));
    }
    if inner_sa_body != outer_sa_body {
        return Err(CmsVerifyError::MalformedDer(
            "tbsCertificate.signature does not match outer signatureAlgorithm",
        ));
    }
    tbs_cur = rest;

    // issuer Name SEQUENCE
    let (iss_tag, _, rest, iss_total) = read_der_tlv(tbs_cur)?;
    if iss_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("tbsCertificate.issuer"));
    }
    let issuer_der = &tbs_cur[..iss_total];
    tbs_cur = rest;

    // validity SEQUENCE { notBefore Time, notAfter Time }
    let (val_tag, val_body, rest, _) = read_der_tlv(tbs_cur)?;
    if val_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("tbsCertificate.validity"));
    }
    let (nb_tag, nb_bytes, after_nb, _) = read_der_tlv(val_body)?;
    let (na_tag, na_bytes, after_na, _) = read_der_tlv(after_nb)?;
    if !after_na.is_empty() {
        return Err(CmsVerifyError::MalformedDer("trailing bytes in validity"));
    }
    let not_before_unix = parse_x509_time(nb_tag, nb_bytes)?;
    let not_after_unix = parse_x509_time(na_tag, na_bytes)?;
    if not_before_unix > not_after_unix {
        return Err(CmsVerifyError::MalformedDer(
            "certificate notBefore > notAfter",
        ));
    }
    tbs_cur = rest;

    // subject Name SEQUENCE
    let (subj_tag, _, rest, subj_total) = read_der_tlv(tbs_cur)?;
    if subj_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("tbsCertificate.subject"));
    }
    let subject_der = &tbs_cur[..subj_total];
    tbs_cur = rest;

    // subjectPublicKeyInfo SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (spki_tag, spki_body, rest, _) = read_der_tlv(tbs_cur)?;
    if spki_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer("subjectPublicKeyInfo"));
    }
    let (spki_alg_tag, spki_alg_der, after_spki_alg, _) = read_der_tlv(spki_body)?;
    if spki_alg_tag != 0x30 {
        return Err(CmsVerifyError::MalformedDer(
            "subjectPublicKeyInfo.algorithm",
        ));
    }
    let (pk_tag, pk_bits, after_pk, _) = read_der_tlv(after_spki_alg)?;
    if pk_tag != 0x03 || pk_bits.len() < 2 || pk_bits[0] != 0x00 || !after_pk.is_empty() {
        return Err(CmsVerifyError::MalformedDer(
            "subjectPublicKeyInfo.subjectPublicKey BIT STRING",
        ));
    }
    let spki_key_bytes = &pk_bits[1..];
    tbs_cur = rest;

    // Optional issuerUniqueID [1], subjectUniqueID [2]
    if tbs_cur.first() == Some(&0x81) {
        let (_, _, rest, _) = read_der_tlv(tbs_cur)?;
        tbs_cur = rest;
    }
    if tbs_cur.first() == Some(&0x82) {
        let (_, _, rest, _) = read_der_tlv(tbs_cur)?;
        tbs_cur = rest;
    }

    // Optional extensions [3] EXPLICIT Extensions (v3 only)
    let mut saw_basic_constraints = false;
    let mut is_ca = false;
    let mut path_len_constraint: Option<u32> = None;
    let mut key_usage: Option<u8> = None;
    let mut ski: Option<&[u8]> = None;
    let mut has_apple_validation_record_signing_ext = false;
    let mut has_apple_app_integration_ca_ext = false;

    if tbs_cur.first() == Some(&0xA3) {
        if version != 2 {
            return Err(CmsVerifyError::MalformedDer(
                "extensions present in non-v3 certificate",
            ));
        }
        let (_, ext_wrap, rest, _) = read_der_tlv(tbs_cur)?;
        tbs_cur = rest;
        let (exts_tag, mut exts_cur, exts_rest, _) = read_der_tlv(ext_wrap)?;
        if exts_tag != 0x30 || !exts_rest.is_empty() {
            return Err(CmsVerifyError::MalformedDer("Extensions SEQUENCE"));
        }

        while !exts_cur.is_empty() {
            let (e_tag, e_body, next_exts, _) = read_der_tlv(exts_cur)?;
            if e_tag != 0x30 {
                return Err(CmsVerifyError::MalformedDer("Extension SEQUENCE"));
            }
            exts_cur = next_exts;

            let (oid_tag, ext_oid, mut e_cur, _) = read_der_tlv(e_body)?;
            if oid_tag != 0x06 {
                return Err(CmsVerifyError::MalformedDer("Extension.extnID OID"));
            }
            // Optional critical BOOLEAN
            if e_cur.first() == Some(&0x01) {
                let (_, bool_val, rest, _) = read_der_tlv(e_cur)?;
                if bool_val.len() != 1 || !matches!(bool_val[0], 0x00 | 0xFF) {
                    return Err(CmsVerifyError::MalformedDer("Extension.critical BOOLEAN"));
                }
                e_cur = rest;
            }
            let (val_tag, ext_val, after_val, _) = read_der_tlv(e_cur)?;
            if val_tag != 0x04 || !after_val.is_empty() {
                return Err(CmsVerifyError::MalformedDer(
                    "Extension.extnValue OCTET STRING",
                ));
            }

            if ext_oid == OID_EXT_BASIC_CONSTRAINTS {
                if saw_basic_constraints {
                    return Err(CmsVerifyError::MalformedDer(
                        "duplicate BasicConstraints extension",
                    ));
                }
                saw_basic_constraints = true;
                let (bc_tag, mut bc_cur, bc_rest, _) = read_der_tlv(ext_val)?;
                if bc_tag != 0x30 || !bc_rest.is_empty() {
                    return Err(CmsVerifyError::MalformedDer("BasicConstraints SEQUENCE"));
                }
                if bc_cur.first() == Some(&0x01) {
                    let (_, bval, rest, _) = read_der_tlv(bc_cur)?;
                    if bval.len() != 1 || !matches!(bval[0], 0x00 | 0xFF) {
                        return Err(CmsVerifyError::MalformedDer("BasicConstraints.cA BOOLEAN"));
                    }
                    is_ca = bval[0] == 0xFF;
                    bc_cur = rest;
                }
                if bc_cur.first() == Some(&0x02) {
                    let (_, pval, rest, _) = read_der_tlv(bc_cur)?;
                    if pval.is_empty()
                        || pval.len() > 4
                        || (pval[0] & 0x80) != 0
                        || !rest.is_empty()
                    {
                        return Err(CmsVerifyError::MalformedDer(
                            "BasicConstraints.pathLenConstraint",
                        ));
                    }
                    let mut n = 0u32;
                    for &b in pval {
                        n = (n << 8) | u32::from(b);
                    }
                    path_len_constraint = Some(n);
                } else if !bc_cur.is_empty() {
                    return Err(CmsVerifyError::MalformedDer(
                        "trailing bytes in BasicConstraints",
                    ));
                }
            } else if ext_oid == OID_EXT_KEY_USAGE {
                if key_usage.is_some() {
                    return Err(CmsVerifyError::MalformedDer("duplicate KeyUsage extension"));
                }
                let (ku_tag, ku_bits, ku_rest, _) = read_der_tlv(ext_val)?;
                if ku_tag != 0x03 || ku_bits.len() < 2 || ku_bits[0] > 7 || !ku_rest.is_empty() {
                    return Err(CmsVerifyError::MalformedDer("KeyUsage BIT STRING"));
                }
                let first_byte = if ku_bits.len() == 2 {
                    let mask = !((1u8 << ku_bits[0]).wrapping_sub(1));
                    ku_bits[1] & mask
                } else {
                    ku_bits[1]
                };
                key_usage = Some(first_byte);
            } else if ext_oid == OID_EXT_SKI {
                if ski.is_some() {
                    return Err(CmsVerifyError::MalformedDer(
                        "duplicate SubjectKeyIdentifier extension",
                    ));
                }
                let (ski_tag, ski_bytes, ski_rest, _) = read_der_tlv(ext_val)?;
                if ski_tag != 0x04 || ski_bytes.is_empty() || !ski_rest.is_empty() {
                    return Err(CmsVerifyError::MalformedDer(
                        "SubjectKeyIdentifier OCTET STRING",
                    ));
                }
                ski = Some(ski_bytes);
            } else if ext_oid == OID_APPLE_ID_VALIDATION_RECORD_SIGNING {
                has_apple_validation_record_signing_ext = true;
            } else if ext_oid == OID_APPLE_APP_INTEGRATION_CA
                || ext_oid == OID_APPLE_APP_INTEGRATION_CA_G3
            {
                has_apple_app_integration_ca_ext = true;
            }
        }
    }

    if !tbs_cur.is_empty() {
        return Err(CmsVerifyError::MalformedDer(
            "trailing bytes in tbsCertificate",
        ));
    }

    Ok(ParsedX509 {
        raw_der: cert_der,
        tbs_der,
        sig_alg_der: outer_sa_body,
        signature_bytes,
        serial_val,
        issuer_der,
        subject_der,
        not_before_unix,
        not_after_unix,
        spki_alg_der,
        spki_key_bytes,
        is_ca,
        path_len_constraint,
        key_usage,
        ski,
        has_apple_validation_record_signing_ext,
        has_apple_app_integration_ca_ext,
    })
}

fn check_validity(
    not_before: i64,
    not_after: i64,
    now_unix: i64,
) -> std::result::Result<(), CmsVerifyError> {
    if now_unix < not_before {
        return Err(CmsVerifyError::CertificateNotYetValid);
    }
    if now_unix > not_after {
        return Err(CmsVerifyError::CertificateExpired);
    }
    Ok(())
}

fn parse_x509_time(tag: u8, bytes: &[u8]) -> std::result::Result<i64, CmsVerifyError> {
    let parse_2 = |slice: &[u8]| -> std::result::Result<u32, CmsVerifyError> {
        if slice.len() != 2 || !slice[0].is_ascii_digit() || !slice[1].is_ascii_digit() {
            return Err(CmsVerifyError::MalformedDer("non-digit in X.509 time"));
        }
        Ok(u32::from(slice[0] - b'0') * 10 + u32::from(slice[1] - b'0'))
    };

    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (13 bytes)
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return Err(CmsVerifyError::MalformedDer("invalid UTCTime"));
            }
            let yy = parse_2(&bytes[0..2])? as i32;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return Err(CmsVerifyError::MalformedDer("invalid GeneralizedTime"));
            }
            let hi = parse_2(&bytes[0..2])? as i32;
            let lo = parse_2(&bytes[2..4])? as i32;
            (hi * 100 + lo, &bytes[4..14])
        }
        _ => return Err(CmsVerifyError::MalformedDer("unexpected X.509 Time tag")),
    };

    let month = parse_2(&rest[0..2])?;
    let day = parse_2(&rest[2..4])?;
    let hour = parse_2(&rest[4..6])?;
    let minute = parse_2(&rest[6..8])?;
    let second = parse_2(&rest[8..10])?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(CmsVerifyError::MalformedDer(
            "out-of-range X.509 calendar timestamp",
        ));
    }

    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], usize);

/// Canonical DER TLV reader rejecting indefinite lengths, non-minimal lengths, and truncation.
fn read_der_tlv(input: &[u8]) -> std::result::Result<DerTlv<'_>, CmsVerifyError> {
    if input.len() < 2 {
        return Err(CmsVerifyError::MalformedDer("truncated DER TLV header"));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (header_len, content_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else if len_byte == 0x80 {
        return Err(CmsVerifyError::MalformedDer("indefinite DER length"));
    } else {
        let num_bytes = usize::from(len_byte & 0x7F);
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err(CmsVerifyError::MalformedDer("invalid long-form DER length"));
        }
        if input[2] == 0x00 {
            return Err(CmsVerifyError::MalformedDer("non-minimal DER length"));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return Err(CmsVerifyError::MalformedDer("non-canonical DER length"));
        }
        (2 + num_bytes, len)
    };
    let total = header_len
        .checked_add(content_len)
        .ok_or(CmsVerifyError::MalformedDer("DER length overflow"))?;
    if input.len() < total {
        return Err(CmsVerifyError::MalformedDer("truncated DER TLV payload"));
    }
    Ok((tag, &input[header_len..total], &input[total..], total))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Signs `message` with an ECDSA P-256 PKCS#8 private key via `rustls::crypto::ring`
/// and returns `(spki_der, asn1_ecdsa_signature)`.
///
/// Exposed for cross-crate integration tests (constructing real signed X.509 certificate
/// chains and RFC 5652 CMS `SignedData` fixtures without adding extra crypto dev-deps).
#[doc(hidden)]
pub fn sign_ecdsa_p256_pkcs8_for_tests(
    pkcs8_der: &[u8],
    message: &[u8],
) -> std::result::Result<(Vec<u8>, Vec<u8>), CmsVerifyError> {
    use rustls::SignatureScheme;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.to_vec()));
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|_| CmsVerifyError::UnsupportedAlgorithm("invalid PKCS#8 test key"))?;
    let spki = signing_key
        .public_key()
        .ok_or(CmsVerifyError::UnsupportedAlgorithm(
            "test key did not expose SubjectPublicKeyInfo",
        ))?
        .as_ref()
        .to_vec();
    let signer = signing_key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or(CmsVerifyError::UnsupportedAlgorithm(
            "test key does not support ECDSA_NISTP256_SHA256",
        ))?;
    let sig = signer
        .sign(message)
        .map_err(|_| CmsVerifyError::InvalidSignature("test signing failed"))?;
    Ok((spki, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic test-only ECDSA P-256 PKCS#8 private keys (strictly for unit tests).
    const TEST_ROOT_PKCS8: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30,
        0x6B, 0x02, 0x01, 0x01, 0x04, 0x20, 0xB6, 0x09, 0xD4, 0xED, 0x9E, 0xE7, 0x2D, 0x98, 0x24,
        0x74, 0xAF, 0x83, 0x2E, 0x7B, 0xE6, 0x1E, 0xE4, 0xB4, 0x8D, 0x5F, 0x5C, 0xBE, 0x27, 0x8D,
        0x24, 0x54, 0x2A, 0x7C, 0x8D, 0xC6, 0x2D, 0x96, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x97,
        0x5E, 0xF2, 0x94, 0x10, 0x32, 0x25, 0x9E, 0x96, 0xF0, 0xD0, 0x4C, 0x6F, 0xFE, 0xCB, 0xBC,
        0xBC, 0x29, 0xB2, 0xB1, 0xBF, 0xA1, 0x19, 0x0F, 0x74, 0x5E, 0x8B, 0x82, 0x43, 0xF8, 0x8C,
        0xC8, 0xEF, 0xEC, 0x2D, 0x0C, 0xCA, 0x27, 0xF2, 0x11, 0x7E, 0x66, 0x8E, 0x73, 0x52, 0x4E,
        0x3C, 0x51, 0x90, 0x92, 0x2E, 0x4E, 0x55, 0xC6, 0x31, 0x2C, 0xE9, 0x73, 0x01, 0xD2, 0xB5,
        0xFE, 0xAF, 0x14,
    ];
    const TEST_INTER_PKCS8: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30,
        0x6B, 0x02, 0x01, 0x01, 0x04, 0x20, 0xA4, 0x6D, 0x42, 0x19, 0x8F, 0xCF, 0xFC, 0x60, 0x68,
        0xFE, 0x19, 0x96, 0xD8, 0xB7, 0xE1, 0xFB, 0x3E, 0xC4, 0xB8, 0xE3, 0x3D, 0xEC, 0xDC, 0xEE,
        0xA9, 0xD9, 0xE6, 0xFD, 0x3F, 0xBE, 0x68, 0xC0, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xA2,
        0xAE, 0x4D, 0xFE, 0xCB, 0xB0, 0x4D, 0xED, 0x8A, 0x37, 0x8D, 0x2A, 0x12, 0x0E, 0x4B, 0xA8,
        0xBC, 0x73, 0xC8, 0x97, 0xB5, 0x77, 0x44, 0xDC, 0x98, 0xD2, 0x0D, 0xD6, 0xBF, 0xC5, 0x30,
        0x4D, 0x1A, 0x5B, 0x5A, 0x88, 0x99, 0x25, 0x43, 0xA0, 0x88, 0x27, 0xC9, 0x51, 0x87, 0x4A,
        0xF8, 0x0E, 0xE3, 0x67, 0x65, 0x32, 0x34, 0x35, 0x18, 0xCD, 0x20, 0x6D, 0x20, 0x01, 0xBA,
        0xD4, 0x84, 0xC9,
    ];
    const TEST_LEAF_PKCS8: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30,
        0x6B, 0x02, 0x01, 0x01, 0x04, 0x20, 0xD7, 0x6C, 0x49, 0xF3, 0x25, 0x5B, 0xE8, 0xAE, 0xB2,
        0xB6, 0x16, 0x91, 0xD5, 0x4B, 0x94, 0x8B, 0x54, 0x01, 0x72, 0x53, 0xF7, 0xBB, 0xEA, 0x66,
        0xBF, 0x51, 0xB5, 0x92, 0x04, 0x29, 0xB0, 0x1D, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x9F,
        0x71, 0x4E, 0xF8, 0x10, 0x74, 0xEA, 0xBF, 0x89, 0x69, 0x88, 0xA3, 0x32, 0xBD, 0xC5, 0x26,
        0x30, 0x57, 0x4B, 0xEC, 0xBC, 0xCA, 0x76, 0x01, 0xAE, 0x77, 0xD0, 0xC6, 0x4D, 0x23, 0x92,
        0x93, 0x60, 0xCE, 0x32, 0xB7, 0xC2, 0x8A, 0xA5, 0x36, 0x95, 0xD0, 0x29, 0x18, 0xF2, 0x91,
        0x55, 0xA3, 0x65, 0x9F, 0xF4, 0xF1, 0xAF, 0x3E, 0x0E, 0x2D, 0xF9, 0xBB, 0xAF, 0x5D, 0x7B,
        0xDA, 0x2F, 0xFF,
    ];
    const TEST_ATTACKER_PKCS8: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30,
        0x6B, 0x02, 0x01, 0x01, 0x04, 0x20, 0xD2, 0x8B, 0x5A, 0x7F, 0xF6, 0x65, 0xE0, 0x47, 0x62,
        0x00, 0x7B, 0x6F, 0xF2, 0x89, 0x64, 0xC0, 0x01, 0xC0, 0xEB, 0x2B, 0xD6, 0x59, 0xAD, 0xFC,
        0xE3, 0x8C, 0x67, 0xAC, 0x2D, 0x12, 0x9A, 0x1F, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x6C,
        0x35, 0xC6, 0xB5, 0x3F, 0xB9, 0x42, 0x12, 0x33, 0xC9, 0x31, 0x4F, 0xBD, 0x3E, 0x46, 0xB5,
        0x63, 0xE9, 0xCA, 0x35, 0x03, 0x68, 0x7E, 0x06, 0x44, 0x63, 0xD9, 0x48, 0xAE, 0x5A, 0xB1,
        0x73, 0x1A, 0x0A, 0xB6, 0x30, 0x6B, 0x5C, 0x32, 0x49, 0x18, 0x65, 0x40, 0x78, 0x1C, 0x90,
        0xB3, 0x4D, 0xFD, 0x90, 0x47, 0xC3, 0xD4, 0x3D, 0x62, 0xDE, 0x11, 0x90, 0x47, 0xA2, 0x3D,
        0x92, 0xB0, 0x55,
    ];

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push((body.len() >> 8) as u8);
            out.push((body.len() & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn der_cn(cn: &str) -> Vec<u8> {
        let oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0C, cn.as_bytes());
        let atv = der_tlv(0x30, &[oid, val].concat());
        let rdn = der_tlv(0x31, &atv);
        der_tlv(0x30, &rdn)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_x509_cert(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        not_before: &[u8],
        not_after: &[u8],
        subject_pkcs8: &[u8],
        issuer_pkcs8: &[u8],
        is_ca: bool,
        path_len: Option<u8>,
        key_usage: Option<u8>,
        ski: Option<&[u8]>,
        marker_oids: &[&[u8]],
    ) -> Vec<u8> {
        let (subject_spki, _) = sign_ecdsa_p256_pkcs8_for_tests(subject_pkcs8, b"pub").unwrap();
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, OID_ECDSA_WITH_SHA256));
        let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
        let serial_der = der_tlv(0x02, &[serial]);
        let issuer = der_cn(issuer_cn);
        let validity = der_tlv(
            0x30,
            &[der_tlv(0x17, not_before), der_tlv(0x17, not_after)].concat(),
        );
        let subject = der_cn(subject_cn);

        let mut ext_items = Vec::new();
        // BasicConstraints
        let mut bc_body = Vec::new();
        if is_ca {
            bc_body.extend_from_slice(&der_tlv(0x01, &[0xFF]));
        }
        if let Some(pl) = path_len {
            bc_body.extend_from_slice(&der_tlv(0x02, &[pl]));
        }
        let bc_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_EXT_BASIC_CONSTRAINTS),
                der_tlv(0x01, &[0xFF]),
                der_tlv(0x04, &der_tlv(0x30, &bc_body)),
            ]
            .concat(),
        );
        ext_items.extend_from_slice(&bc_ext);

        if let Some(ku) = key_usage {
            let ku_ext = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, OID_EXT_KEY_USAGE),
                    der_tlv(0x01, &[0xFF]),
                    der_tlv(0x04, &der_tlv(0x03, &[0x00, ku])),
                ]
                .concat(),
            );
            ext_items.extend_from_slice(&ku_ext);
        }
        if let Some(ski_bytes) = ski {
            let ski_ext = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, OID_EXT_SKI),
                    der_tlv(0x04, &der_tlv(0x04, ski_bytes)),
                ]
                .concat(),
            );
            ext_items.extend_from_slice(&ski_ext);
        }
        for marker_oid in marker_oids {
            let marker_ext = der_tlv(
                0x30,
                &[der_tlv(0x06, marker_oid), der_tlv(0x04, &[0x05, 0x00])].concat(),
            );
            ext_items.extend_from_slice(&marker_ext);
        }
        let extensions = der_tlv(0xA3, &der_tlv(0x30, &ext_items));

        let tbs = der_tlv(
            0x30,
            &[
                version,
                serial_der,
                sig_alg.clone(),
                issuer,
                validity,
                subject,
                subject_spki,
                extensions,
            ]
            .concat(),
        );
        let (_, sig) = sign_ecdsa_p256_pkcs8_for_tests(issuer_pkcs8, &tbs).unwrap();
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&sig);
        der_tlv(0x30, &[tbs, sig_alg, der_tlv(0x03, &sig_bits)].concat())
    }

    fn build_cms_signed_data(
        payload: &[u8],
        certs: &[&[u8]],
        signer_pkcs8: &[u8],
        issuer_cn: &str,
        serial: u8,
        use_ski: Option<&[u8]>,
        use_signed_attrs: bool,
    ) -> Vec<u8> {
        let oid_data = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
        let digest_alg = der_tlv(0x30, &der_tlv(0x06, OID_SHA256));
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, OID_ECDSA_WITH_SHA256));

        let (si_ver, sid) = if let Some(ski) = use_ski {
            (der_tlv(0x02, &[3]), der_tlv(0x80, ski))
        } else {
            (
                der_tlv(0x02, &[1]),
                der_tlv(
                    0x30,
                    &[der_cn(issuer_cn), der_tlv(0x02, &[serial])].concat(),
                ),
            )
        };

        let (signed_attrs_opt, sig_bytes) = if use_signed_attrs {
            let ct_attr = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, OID_CONTENT_TYPE),
                    der_tlv(0x31, &der_tlv(0x06, oid_data)),
                ]
                .concat(),
            );
            let digest = Sha256::digest(payload);
            let md_attr = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, OID_MESSAGE_DIGEST),
                    der_tlv(0x31, &der_tlv(0x04, &digest)),
                ]
                .concat(),
            );
            let attrs_inner = [ct_attr, md_attr].concat();
            let der_set_for_signing = der_tlv(0x31, &attrs_inner);
            let (_, sig) =
                sign_ecdsa_p256_pkcs8_for_tests(signer_pkcs8, &der_set_for_signing).unwrap();
            (der_tlv(0xA0, &attrs_inner), sig)
        } else {
            let (_, sig) = sign_ecdsa_p256_pkcs8_for_tests(signer_pkcs8, payload).unwrap();
            (Vec::new(), sig)
        };

        let signer_info = der_tlv(
            0x30,
            &[
                si_ver,
                sid,
                digest_alg.clone(),
                signed_attrs_opt,
                sig_alg,
                der_tlv(0x04, &sig_bytes),
            ]
            .concat(),
        );
        let encap = der_tlv(
            0x30,
            &[
                der_tlv(0x06, oid_data),
                der_tlv(0xA0, &der_tlv(0x04, payload)),
            ]
            .concat(),
        );
        let mut all_certs = Vec::new();
        for c in certs {
            all_certs.extend_from_slice(c);
        }
        let sd = der_tlv(
            0x30,
            &[
                der_tlv(0x02, &[1]),
                der_tlv(0x31, &digest_alg),
                encap,
                der_tlv(0xA0, &all_certs),
                der_tlv(0x31, &signer_info),
            ]
            .concat(),
        );
        der_tlv(
            0x30,
            &[der_tlv(0x06, OID_SIGNED_DATA), der_tlv(0xA0, &sd)].concat(),
        )
    }

    #[test]
    fn apple_root_ca_anchors_have_valid_keys_and_windows() {
        assert_eq!(APPLE_ROOT_CA_ANCHORS.len(), 3);
        let now_2026 = 1_780_000_000i64;
        for anchor in APPLE_ROOT_CA_ANCHORS {
            assert!(
                check_validity(anchor.not_before_unix, anchor.not_after_unix, now_2026).is_ok()
            );
            assert!(!anchor.subject_der.is_empty());
            assert!(!anchor.spki_alg_der.is_empty());
            assert!(!anchor.spki_key_bytes.is_empty());
            assert!(
                supported_ring_verification_algs()
                    .iter()
                    .any(|a| a.public_key_alg_id().as_ref() == anchor.spki_alg_der),
                "anchor {} SPKI alg must be supported by ring",
                anchor.name
            );
        }
    }

    #[test]
    fn verifies_real_signed_cms_chain_and_rejects_forgeries() {
        let now_2026 = 1_780_000_000i64; // 2026-05-29
        let root_cert = build_x509_cert(
            1,
            "Test Root CA",
            "Test Root CA",
            b"240101000000Z",
            b"350101000000Z",
            TEST_ROOT_PKCS8,
            TEST_ROOT_PKCS8,
            true,
            Some(1),
            Some(0x04),
            None,
            &[],
        );
        let inter_cert = build_x509_cert(
            2,
            "Test Root CA",
            "Test Apple App Integration CA",
            b"240101000000Z",
            b"340101000000Z",
            TEST_INTER_PKCS8,
            TEST_ROOT_PKCS8,
            true,
            Some(0),
            Some(0x04),
            None,
            &[OID_APPLE_APP_INTEGRATION_CA],
        );
        let inter_g3_cert = build_x509_cert(
            22,
            "Test Root CA",
            "Test Apple App Integration G3 CA",
            b"240101000000Z",
            b"340101000000Z",
            TEST_INTER_PKCS8,
            TEST_ROOT_PKCS8,
            true,
            Some(0),
            Some(0x04),
            None,
            &[OID_APPLE_APP_INTEGRATION_CA_G3],
        );
        let leaf_ski = b"leaf-ski-0123456";
        let leaf_cert = build_x509_cert(
            3,
            "Test Apple App Integration CA",
            "Test AirDrop Leaf",
            b"240101000000Z",
            b"330101000000Z",
            TEST_LEAF_PKCS8,
            TEST_INTER_PKCS8,
            false,
            None,
            Some(0x80),
            Some(leaf_ski),
            &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
        );
        let leaf_g3_cert = build_x509_cert(
            33,
            "Test Apple App Integration G3 CA",
            "Test AirDrop G3 Leaf",
            b"240101000000Z",
            b"330101000000Z",
            TEST_LEAF_PKCS8,
            TEST_INTER_PKCS8,
            false,
            None,
            Some(0x80),
            None,
            &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
        );
        let anchor = CmsTrustAnchor::from_cert_der("Test Root CA", &root_cert).unwrap();
        let anchors = [anchor.as_ref()];
        let payload = b"bplist00-valid-airdrop-sender-record";

        // 1. Valid 3-tier chain (.6.25 leaf + .6.2.3 intermediate) with signedAttrs -> PASS!
        let valid_cms = build_cms_signed_data(
            payload,
            &[&leaf_cert, &inter_cert],
            TEST_LEAF_PKCS8,
            "Test Apple App Integration CA",
            3,
            None,
            true,
        );
        let verified = verify_cms_signed_data(&valid_cms, &anchors, now_2026).unwrap();
        assert_eq!(verified.encapsulated_content, payload);
        assert_eq!(verified.leaf_cert_der, leaf_cert);
        assert_eq!(verified.matched_trust_anchor, "Test Root CA");

        // 1b. Valid 3-tier chain with .6.2.10 G3 intermediate -> PASS!
        let valid_g3_cms = build_cms_signed_data(
            payload,
            &[&leaf_g3_cert, &inter_g3_cert],
            TEST_LEAF_PKCS8,
            "Test Apple App Integration G3 CA",
            33,
            None,
            true,
        );
        assert!(verify_cms_signed_data(&valid_g3_cms, &anchors, now_2026).is_ok());

        // 2. Valid 3-tier chain with SubjectKeyIdentifier + direct content signing -> PASS!
        let valid_ski_cms = build_cms_signed_data(
            payload,
            &[&leaf_cert, &inter_cert],
            TEST_LEAF_PKCS8,
            "Test Apple App Integration CA",
            3,
            Some(leaf_ski),
            false,
        );
        let verified_ski = verify_cms_signed_data(&valid_ski_cms, &anchors, now_2026).unwrap();
        assert_eq!(verified_ski.encapsulated_content, payload);

        // 2b. P0 ANTI-FORGERY: Valid Apple-Root-chained WWDR / Apple Development cert (lacking
        //     .6.25 on leaf and .6.2.3/.6.2.10 on intermediate) MUST be rejected!
        let wwdr_ca_cert = build_x509_cert(
            40,
            "Test Root CA",
            "Apple Worldwide Developer Relations CA",
            b"240101000000Z",
            b"340101000000Z",
            TEST_INTER_PKCS8,
            TEST_ROOT_PKCS8,
            true,
            Some(0),
            Some(0x04),
            None,
            &[],
        );
        let dev_leaf_no_marker = build_x509_cert(
            41,
            "Apple Worldwide Developer Relations CA",
            "Apple Development: Attacker",
            b"240101000000Z",
            b"330101000000Z",
            TEST_LEAF_PKCS8,
            TEST_INTER_PKCS8,
            false,
            None,
            Some(0x80),
            None,
            &[],
        );
        let wwdr_cms = build_cms_signed_data(
            payload,
            &[&dev_leaf_no_marker, &wwdr_ca_cert],
            TEST_LEAF_PKCS8,
            "Apple Worldwide Developer Relations CA",
            41,
            None,
            true,
        );
        assert!(matches!(
            verify_cms_signed_data(&wwdr_cms, &anchors, now_2026),
            Err(CmsVerifyError::MissingApplePolicyExtension(_))
        ));

        // 2c. Leaf with .6.25 signed by generic/WWDR CA (missing .6.2.3/.6.2.10) -> rejected!
        let leaf_under_wwdr = build_x509_cert(
            42,
            "Apple Worldwide Developer Relations CA",
            "Forged Marker Leaf",
            b"240101000000Z",
            b"330101000000Z",
            TEST_LEAF_PKCS8,
            TEST_INTER_PKCS8,
            false,
            None,
            Some(0x80),
            None,
            &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
        );
        let bad_inter_cms = build_cms_signed_data(
            payload,
            &[&leaf_under_wwdr, &wwdr_ca_cert],
            TEST_LEAF_PKCS8,
            "Apple Worldwide Developer Relations CA",
            42,
            None,
            true,
        );
        assert!(matches!(
            verify_cms_signed_data(&bad_inter_cms, &anchors, now_2026),
            Err(CmsVerifyError::MissingApplePolicyExtension(_))
        ));

        // 2d. Leaf with .6.25 signed DIRECTLY by Root CA (no authorized intermediate) -> rejected!
        let direct_root_leaf = build_x509_cert(
            43,
            "Test Root CA",
            "Direct Root Leaf",
            b"240101000000Z",
            b"330101000000Z",
            TEST_LEAF_PKCS8,
            TEST_ROOT_PKCS8,
            false,
            None,
            Some(0x80),
            None,
            &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
        );
        let direct_root_cms = build_cms_signed_data(
            payload,
            &[&direct_root_leaf],
            TEST_LEAF_PKCS8,
            "Test Root CA",
            43,
            None,
            true,
        );
        assert_eq!(
            verify_cms_signed_data(&direct_root_cms, &anchors, now_2026),
            Err(CmsVerifyError::UntrustedChain)
        );

        // 3. Reject against Apple Root CAs (untrusted test root MUST fail closed!).
        assert_eq!(
            verify_cms_signed_data(&valid_cms, APPLE_ROOT_CA_ANCHORS, now_2026),
            Err(CmsVerifyError::UntrustedChain)
        );

        // 4. Tampered payload (1 byte flipped in encapsulated content) -> DigestMismatch!
        let mut tampered_payload = valid_cms.clone();
        let pos = tampered_payload
            .windows(payload.len())
            .position(|w| w == payload)
            .unwrap();
        tampered_payload[pos] ^= 0x01;
        assert!(matches!(
            verify_cms_signed_data(&tampered_payload, &anchors, now_2026),
            Err(CmsVerifyError::DigestMismatch(_))
        ));

        // 5. Tampered signature (1 bit flipped in last byte of CMS) -> InvalidSignature!
        let mut tampered_sig = valid_cms.clone();
        let last = tampered_sig.len() - 1;
        tampered_sig[last] ^= 0x01;
        assert!(matches!(
            verify_cms_signed_data(&tampered_sig, &anchors, now_2026),
            Err(CmsVerifyError::InvalidSignature(_))
        ));

        // 6. Self-signed / attacker CA chain (even with forged .6.25 marker) -> UntrustedChain!
        let attacker_leaf = build_x509_cert(
            9,
            "Attacker CA",
            "Spoofed Leaf",
            b"240101000000Z",
            b"330101000000Z",
            TEST_ATTACKER_PKCS8,
            TEST_ATTACKER_PKCS8,
            false,
            None,
            Some(0x80),
            None,
            &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
        );
        let attacker_cms = build_cms_signed_data(
            payload,
            &[&attacker_leaf],
            TEST_ATTACKER_PKCS8,
            "Attacker CA",
            9,
            None,
            true,
        );
        assert_eq!(
            verify_cms_signed_data(&attacker_cms, &anchors, now_2026),
            Err(CmsVerifyError::UntrustedChain)
        );

        // 7. Non-CA leaf attempting to sign a forged sub-leaf -> InvalidBasicConstraints!
        let forged_sub = build_x509_cert(
            10,
            "Test AirDrop Leaf",
            "Forged SubLeaf",
            b"240101000000Z",
            b"330101000000Z",
            TEST_ATTACKER_PKCS8,
            TEST_LEAF_PKCS8,
            false,
            None,
            Some(0x80),
            None,
            &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
        );
        let non_ca_cms = build_cms_signed_data(
            payload,
            &[&forged_sub, &leaf_cert, &inter_cert],
            TEST_ATTACKER_PKCS8,
            "Test AirDrop Leaf",
            10,
            None,
            true,
        );
        assert!(matches!(
            verify_cms_signed_data(&non_ca_cms, &anchors, now_2026),
            Err(CmsVerifyError::InvalidBasicConstraints(_))
        ));

        // 8. Expired / not-yet-valid verification times -> rejected!
        assert_eq!(
            verify_cms_signed_data(&valid_cms, &anchors, 2_200_000_000),
            Err(CmsVerifyError::CertificateExpired)
        );
        assert_eq!(
            verify_cms_signed_data(&valid_cms, &anchors, 1_600_000_000),
            Err(CmsVerifyError::CertificateNotYetValid)
        );

        // 9. Dummy / unsigned SignerInfo (`30 03 02 01 01`) -> rejected!
        let oid_data = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
        let dummy_sd = der_tlv(
            0x30,
            &[
                der_tlv(0x02, &[1]),
                der_tlv(0x31, &[]),
                der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, oid_data),
                        der_tlv(0xA0, &der_tlv(0x04, payload)),
                    ]
                    .concat(),
                ),
                der_tlv(0xA0, &leaf_cert),
                der_tlv(0x31, &[0x30, 0x03, 0x02, 0x01, 0x01]),
            ]
            .concat(),
        );
        let dummy_cms = der_tlv(
            0x30,
            &[der_tlv(0x06, OID_SIGNED_DATA), der_tlv(0xA0, &dummy_sd)].concat(),
        );
        assert!(verify_cms_signed_data(&dummy_cms, &anchors, now_2026).is_err());

        // 10. Live mTLS client cert chain verification (`verify_tls_client_cert_chain`) accepts
        //     valid chain terminating at pinned anchor and rejects forged/expired/untrusted chains.
        let tls_ok = verify_tls_client_cert_chain(&[&leaf_cert, &inter_cert], &anchors, now_2026)
            .expect("valid TLS client cert chain must verify");
        let expected_tls_fp: [u8; 32] = Sha256::digest(&leaf_cert).into();
        assert_eq!(tls_ok.leaf_cert_sha256, expected_tls_fp);
        assert_eq!(tls_ok.matched_trust_anchor, "Test Root CA");
        assert_eq!(
            verify_tls_client_cert_chain(&[&leaf_cert, &inter_cert], &anchors, 2_200_000_000),
            Err(CmsVerifyError::CertificateExpired)
        );
        assert!(
            verify_tls_client_cert_chain(
                &[&forged_sub, &leaf_cert, &inter_cert],
                &anchors,
                now_2026
            )
            .is_err()
        );
    }
}
