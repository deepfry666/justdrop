//! Incoming peer access-control policy evaluator for AirDrop visibility modes
//! (`Off`, `ContactsOnly`, `Everyone`).
//!
//! Enforces JustDrop's core anti-spoofing security invariant (`docs/ARCHITECTURE.md` §5):
//! unauthenticated device display names are NEVER trusted for auto-accept or "Contacts Only"
//! authorization — cryptographic certificate and signed record proof is mandatory.

use crate::contacts::{CertFingerprint, ContactBook, ContactHash, ct_eq_32};
use serde::{Deserialize, Serialize};

/// Effective AirDrop receiving visibility mode passed to the identity policy evaluator.
///
/// Time-bounded `Everyone` fallback (e.g. iOS 16.2+ 10-minute auto-fallback) is resolved
/// upstream by `justdrop-core` / `justdrop-service` before calling policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VisibilityMode {
    /// Receiving disabled; all incoming transfer offers are rejected.
    Off,
    /// Only cryptographically verified own devices and trusted contacts may send.
    ContactsOnly,
    /// Open to nearby senders with mandatory user confirmation (except verified own devices
    /// when `auto_accept_own_devices` is explicitly enabled).
    Everyone,
}

/// Cryptographic and metadata claims extracted from an incoming AirDrop peer connection
/// (`/Discover` and TLS handshake).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerIdentityClaim {
    /// Unauthenticated device display name (from mDNS / `/Ask`).
    ///
    /// **NEVER** used for authentication or auto-accept decisions; present solely so tests
    /// and callers can verify spoofed names cannot bypass access control.
    pub claimed_device_name: Option<String>,
    /// SHA-256 fingerprint of the peer's TLS client/identity certificate observed during
    /// the TLS handshake.
    pub tls_cert_fingerprint: Option<CertFingerprint>,
    /// Whether the peer's TLS certificate and/or `/Discover` `SenderRecordData` CMS
    /// signature was cryptographically verified against the trusted Apple Identity CA chain.
    pub apple_cert_chain_verified: bool,
    /// Apple ID DSID extracted from the verified Apple identity certificate/record.
    pub verified_dsid: Option<String>,
    /// Contact hashes extracted from verified `/Discover` `SenderRecordData`.
    pub verified_contact_hashes: Vec<ContactHash>,
    /// Optional verified `/Discover` `SenderRecordData` record hash.
    pub verified_record_hash: Option<ContactHash>,
}

impl PeerIdentityClaim {
    /// Creates an empty unauthenticated claim (e.g. a peer with only a display name).
    pub fn unauthenticated(device_name: impl Into<String>) -> Self {
        Self {
            claimed_device_name: Some(device_name.into()),
            ..Self::default()
        }
    }

    /// Creates a cryptographically verified peer claim backed by an Apple-chained TLS client
    /// certificate (live TLS proof-of-possession; eligible for `AutoAcceptOwnDevice` and
    /// `ContactsOnly` matching).
    pub fn verified(
        tls_cert_fingerprint: CertFingerprint,
        verified_contact_hashes: Vec<ContactHash>,
    ) -> Self {
        Self {
            claimed_device_name: None,
            tls_cert_fingerprint: Some(tls_cert_fingerprint),
            apple_cert_chain_verified: true,
            verified_dsid: None,
            verified_contact_hashes,
            verified_record_hash: None,
        }
    }

    /// Creates a cryptographically verified peer claim backed solely by a signature- and
    /// chain-verified `/Discover` or `/Ask` `SenderRecordData` CMS `SignedData` blob (WITHOUT
    /// live mTLS client-certificate proof-of-possession).
    ///
    /// Security invariant:
    /// - `tls_cert_fingerprint` is intentionally `None`, so a replayable CMS `SenderRecordData`
    ///   blob can NEVER authorize silent `AutoAcceptOwnDevice` in `Everyone` or `ContactsOnly`
    ///   modes — it can only prove contact membership (`RequireUserPrompt`) in `ContactsOnly`.
    pub fn verified_cms(
        verified_contact_hashes: Vec<ContactHash>,
        record_hash: ContactHash,
    ) -> Self {
        Self {
            claimed_device_name: None,
            tls_cert_fingerprint: None,
            apple_cert_chain_verified: true,
            verified_dsid: None,
            verified_contact_hashes,
            verified_record_hash: Some(record_hash),
        }
    }

    /// Attaches a live mTLS client-certificate fingerprint to this claim.
    pub fn with_tls_cert_fingerprint(mut self, fingerprint: CertFingerprint) -> Self {
        self.tls_cert_fingerprint = Some(fingerprint);
        self
    }

    /// Creates a cryptographically verified peer claim backed by BOTH live mTLS client
    /// certificate proof-of-possession AND a verified `/Discover` or `/Ask` `SenderRecordData`
    /// CMS `SignedData` blob.
    pub fn verified_with_tls_and_cms(
        tls_cert_fingerprint: CertFingerprint,
        verified_contact_hashes: Vec<ContactHash>,
        record_hash: ContactHash,
    ) -> Self {
        Self {
            claimed_device_name: None,
            tls_cert_fingerprint: Some(tls_cert_fingerprint),
            apple_cert_chain_verified: true,
            verified_dsid: None,
            verified_contact_hashes,
            verified_record_hash: Some(record_hash),
        }
    }

    /// Attaches an unauthenticated display name (informational only).
    pub fn with_device_name(mut self, name: impl Into<String>) -> Self {
        self.claimed_device_name = Some(name.into());
        self
    }

    /// Attaches a verified Apple ID DSID.
    pub fn with_verified_dsid(mut self, dsid: impl Into<String>) -> Self {
        self.verified_dsid = Some(dsid.into());
        self
    }

    /// Attaches a verified `SenderRecordData` record hash.
    pub fn with_verified_record_hash(mut self, record_hash: ContactHash) -> Self {
        self.verified_record_hash = Some(record_hash);
        self
    }

    /// Returns `true` if the peer presented live mTLS client-certificate proof chained to Apple CA.
    ///
    /// Required for `AutoAcceptOwnDevice` (a replayable CMS `SenderRecordData` blob alone is
    /// never sufficient for silent auto-accept).
    pub fn has_tls_proof(&self) -> bool {
        self.apple_cert_chain_verified && self.tls_cert_fingerprint.is_some()
    }

    /// Returns `true` if the peer presented a cryptographically verified CMS `SenderRecordData`
    /// blob chained to a trusted Apple Root CA.
    pub fn has_cms_contact_proof(&self) -> bool {
        self.apple_cert_chain_verified && self.verified_record_hash.is_some()
    }

    /// Returns `true` if the peer presented cryptographically verified identity proof (either
    /// live mTLS client-certificate proof or a verified Apple-chained CMS `SenderRecordData`).
    pub fn has_cryptographic_proof(&self) -> bool {
        self.has_tls_proof() || self.has_cms_contact_proof()
    }
}

/// Reason an incoming AirDrop transfer offer was rejected by identity policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RejectReason {
    /// Receiving visibility mode is [`VisibilityMode::Off`].
    VisibilityOff,
    /// `ContactsOnly` mode requires a signed-in Apple ID session, but none is active.
    IdentitySignedOut,
    /// Local Apple ID identity session/certificate has expired and must be renewed.
    IdentityExpired,
    /// Peer presented no valid cryptographic identity proof (e.g. spoofed display name or
    /// unverified certificate chain) in `ContactsOnly` mode.
    UnverifiedPeerIdentity,
    /// Peer is cryptographically valid but matches neither own devices nor trusted contacts.
    UnknownSender,
}

/// Access control decision returned by `evaluate_incoming_peer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessDecision {
    /// Cryptographically verified own device with `auto_accept_own_devices` enabled.
    AutoAcceptOwnDevice {
        /// Verified Apple ID DSID of the matched own device.
        apple_dsid: String,
        /// Lowercase SHA-256 hex fingerprint of the matched device certificate.
        cert_fingerprint_sha256: String,
    },
    /// Allow transfer offer to reach the user confirmation card (`/Ask`).
    RequireUserPrompt {
        /// Matched trusted contact ID if the peer verified as a known contact.
        matched_contact_id: Option<String>,
        /// `true` if the peer verified as an own device (with auto-accept disabled).
        is_verified_own_device: bool,
    },
    /// Reject transfer offer immediately without prompting the user.
    Reject(RejectReason),
}

impl AccessDecision {
    /// Returns `true` if the decision rejects the incoming peer.
    pub const fn is_rejected(&self) -> bool {
        matches!(self, Self::Reject(_))
    }

    /// Returns `true` if the decision authorizes automatic acceptance.
    pub const fn is_auto_accept(&self) -> bool {
        matches!(self, Self::AutoAcceptOwnDevice { .. })
    }
}

/// Read-only snapshot of active local session policy state used during evaluation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ActivePolicyContext<'a> {
    pub account_dsid: &'a str,
    pub self_identifiers: &'a [ContactHash],
    pub contact_book: &'a ContactBook,
    pub auto_accept_own_devices: bool,
    pub is_expired: bool,
}

/// Checks in constant time (scanning all pairs) whether any verified peer contact hash
/// matches one of the signed-in user's own Apple ID identifiers (`self_identifiers`).
fn matches_self_identifiers(self_identifiers: &[ContactHash], candidates: &[ContactHash]) -> bool {
    let mut matched = false;
    for own in self_identifiers {
        for candidate in candidates {
            matched |= ct_eq_32(own.as_bytes(), candidate.as_bytes());
        }
    }
    matched
}

/// Evaluates an incoming peer claim against `mode`, the optional local Apple ID session,
/// and optional standalone locally configured trusted contacts.
///
/// Decision rules:
/// - [`VisibilityMode::Off`] -> always `Reject(VisibilityOff)`.
/// - [`VisibilityMode::Everyone`] -> `AutoAcceptOwnDevice` ONLY when local session is active
///   (non-expired), `auto_accept_own_devices` is enabled, and the peer provides valid
///   cryptographic own-device mTLS proof; otherwise `RequireUserPrompt` (annotating
///   `matched_contact_id` when a verified contact hash matches either the session or local
///   trusted contact book).
/// - [`VisibilityMode::ContactsOnly`] ->
///   - When signed out with NO standalone local trusted contacts -> `Reject(IdentitySignedOut)`;
///   - When signed out WITH standalone local trusted contacts -> requires valid cryptographic
///     proof (Apple-CA-verified CMS `SenderRecordData` or mTLS) matching a local contact and
///     returns `RequireUserPrompt { matched_contact_id: Some(..), is_verified_own_device: false }`
///     (or `Reject(UnverifiedPeerIdentity)` / `Reject(UnknownSender)`);
///   - When signed in with expired session -> `Reject(IdentityExpired)`;
///   - When peer lacks cryptographic proof -> `Reject(UnverifiedPeerIdentity)` (blocking spoofed
///     display names);
///   - `AutoAcceptOwnDevice` when cryptographic own-device mTLS proof matches and
///     `auto_accept_own_devices` is enabled (or `RequireUserPrompt` with
///     `is_verified_own_device = true` if auto-accept is disabled);
///   - `RequireUserPrompt` when a verified contact hash matches session or local [`ContactBook`];
///   - `Reject(UnknownSender)` otherwise.
pub(crate) fn evaluate_incoming_peer(
    mode: VisibilityMode,
    session: Option<ActivePolicyContext<'_>>,
    local_contacts: Option<&ContactBook>,
    claim: &PeerIdentityClaim,
) -> AccessDecision {
    let active_local = local_contacts.filter(|book| book.contact_count() > 0);
    match mode {
        VisibilityMode::Off => AccessDecision::Reject(RejectReason::VisibilityOff),
        VisibilityMode::Everyone => {
            let Some(ctx) = session else {
                let matched_contact_id = if claim.has_cryptographic_proof() {
                    active_local.and_then(|book| {
                        book.find_matching_contact_id(&claim.verified_contact_hashes)
                    })
                } else {
                    None
                };
                return AccessDecision::RequireUserPrompt {
                    matched_contact_id,
                    is_verified_own_device: false,
                };
            };

            if ctx.is_expired || !claim.has_cryptographic_proof() {
                return AccessDecision::RequireUserPrompt {
                    matched_contact_id: None,
                    is_verified_own_device: false,
                };
            }

            if claim.has_tls_proof()
                && let Some(fp) = claim.tls_cert_fingerprint.as_ref()
                && let Some(own) = ctx.contact_book.find_verified_own_device(
                    ctx.account_dsid,
                    fp,
                    claim.verified_dsid.as_deref(),
                    claim.verified_record_hash.as_ref(),
                )
            {
                if ctx.auto_accept_own_devices {
                    return AccessDecision::AutoAcceptOwnDevice {
                        apple_dsid: own.apple_dsid.clone(),
                        cert_fingerprint_sha256: own.cert_fingerprint.to_hex(),
                    };
                }
                return AccessDecision::RequireUserPrompt {
                    matched_contact_id: None,
                    is_verified_own_device: true,
                };
            }

            if matches_self_identifiers(ctx.self_identifiers, &claim.verified_contact_hashes) {
                return AccessDecision::RequireUserPrompt {
                    matched_contact_id: None,
                    is_verified_own_device: true,
                };
            }

            let matched_contact_id = ctx
                .contact_book
                .find_matching_contact_id(&claim.verified_contact_hashes)
                .or_else(|| {
                    active_local.and_then(|book| {
                        book.find_matching_contact_id(&claim.verified_contact_hashes)
                    })
                });
            AccessDecision::RequireUserPrompt {
                matched_contact_id,
                is_verified_own_device: false,
            }
        }
        VisibilityMode::ContactsOnly => {
            let Some(ctx) = session else {
                let Some(local) = active_local else {
                    return AccessDecision::Reject(RejectReason::IdentitySignedOut);
                };
                if !claim.has_cryptographic_proof() {
                    return AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity);
                }
                if let Some(contact_id) =
                    local.find_matching_contact_id(&claim.verified_contact_hashes)
                {
                    return AccessDecision::RequireUserPrompt {
                        matched_contact_id: Some(contact_id),
                        is_verified_own_device: false,
                    };
                }
                return AccessDecision::Reject(RejectReason::UnknownSender);
            };
            if ctx.is_expired {
                return AccessDecision::Reject(RejectReason::IdentityExpired);
            }
            if !claim.has_cryptographic_proof() {
                // Explicitly reject spoofed display names or unverified claims.
                return AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity);
            }

            if claim.has_tls_proof()
                && let Some(fp) = claim.tls_cert_fingerprint.as_ref()
                && let Some(own) = ctx.contact_book.find_verified_own_device(
                    ctx.account_dsid,
                    fp,
                    claim.verified_dsid.as_deref(),
                    claim.verified_record_hash.as_ref(),
                )
            {
                if ctx.auto_accept_own_devices {
                    return AccessDecision::AutoAcceptOwnDevice {
                        apple_dsid: own.apple_dsid.clone(),
                        cert_fingerprint_sha256: own.cert_fingerprint.to_hex(),
                    };
                }
                return AccessDecision::RequireUserPrompt {
                    matched_contact_id: None,
                    is_verified_own_device: true,
                };
            }

            // Own Apple ID devices presenting verified email/phone hashes matching our
            // `self_identifiers` are always recognized in `ContactsOnly` (never rejected
            // as `UnknownSender` even before being explicitly registered as a trusted contact).
            if matches_self_identifiers(ctx.self_identifiers, &claim.verified_contact_hashes) {
                return AccessDecision::RequireUserPrompt {
                    matched_contact_id: None,
                    is_verified_own_device: true,
                };
            }

            if let Some(contact_id) = ctx
                .contact_book
                .find_matching_contact_id(&claim.verified_contact_hashes)
                .or_else(|| {
                    active_local.and_then(|book| {
                        book.find_matching_contact_id(&claim.verified_contact_hashes)
                    })
                })
            {
                return AccessDecision::RequireUserPrompt {
                    matched_contact_id: Some(contact_id),
                    is_verified_own_device: false,
                };
            }

            AccessDecision::Reject(RejectReason::UnknownSender)
        }
    }
}
