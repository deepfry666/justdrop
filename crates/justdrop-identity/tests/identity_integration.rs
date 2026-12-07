//! End-to-end integration tests for `justdrop-identity` public APIs and security invariants.

use justdrop_identity::{
    AccessDecision, BleShortHash, CertFingerprint, CertificateRotation, ContactBook, ContactHash,
    IdentityManager, IdentityStatus, InMemorySecretStore, PeerIdentityClaim, RejectReason,
    SESSION_SECRET_KEY, SecretStore, TestFileSecretStore, TrustedContact, VerifiedOwnDevice,
    VerifiedSessionInput, VisibilityMode, cert_sha256_fingerprint, ct_eq, encode_pem_block,
    normalize_email, normalize_phone, normalize_phone_e164, redact_account_hint,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const T0: u64 = 1_770_000_000;
const DAY: u64 = 24 * 60 * 60;

fn make_der_seq(seed: &[u8]) -> Vec<u8> {
    assert!(seed.len() < 128);
    let mut out = Vec::with_capacity(seed.len() + 2);
    out.push(0x30);
    out.push(seed.len() as u8);
    out.extend_from_slice(seed);
    out
}

fn make_pem_cert_and_key(tag: u8) -> (Vec<u8>, Zeroizing<Vec<u8>>, CertFingerprint) {
    let cert_der = make_der_seq(&[0x02, 0x04, tag, 0x11, 0x22, 0x33]);
    let key_der = make_der_seq(&[0x04, 0x04, tag, 0xaa, 0xbb, 0xcc]);
    let fp = cert_sha256_fingerprint(&cert_der);
    let cert_pem = encode_pem_block("CERTIFICATE", &cert_der).into_bytes();
    let key_pem = Zeroizing::new(encode_pem_block("PRIVATE KEY", &key_der).into_bytes());
    (cert_pem, key_pem, fp)
}

#[test]
fn signed_out_policy_matrix_blocks_contacts_only_and_off() {
    let mgr = IdentityManager::new(InMemorySecretStore::new());
    let (_, _, peer_fp) = make_pem_cert_and_key(1);
    let verified_peer = PeerIdentityClaim::verified(
        peer_fp,
        vec![ContactHash::from_email("friend@icloud.com").unwrap()],
    );
    let spoofed_peer = PeerIdentityClaim::unauthenticated("My iPhone");

    assert_eq!(mgr.status(T0), IdentityStatus::SignedOut);
    assert!(!mgr.needs_renewal(T0));
    assert!(mgr.generate_ble_short_hashes().is_empty());

    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::Off, &verified_peer, T0),
        AccessDecision::Reject(RejectReason::VisibilityOff)
    );
    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &verified_peer, T0),
        AccessDecision::Reject(RejectReason::IdentitySignedOut)
    );
    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &spoofed_peer, T0),
        AccessDecision::Reject(RejectReason::IdentitySignedOut)
    );
    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::Everyone, &spoofed_peer, T0),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: None,
            is_verified_own_device: false,
        }
    );
}

#[test]
fn full_lifecycle_persisted_across_restarts_contacts_own_devices_and_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let (cert1_pem, key1_pem, fp1) = make_pem_cert_and_key(0x10);
    let (iphone_pem, _, iphone_fp) = make_pem_cert_and_key(0x20);
    let (friend_pem, _, friend_fp) = make_pem_cert_and_key(0x30);
    assert_eq!(
        CertFingerprint::from_pem_or_der(&iphone_pem).unwrap(),
        iphone_fp
    );
    assert_eq!(
        CertFingerprint::from_pem_or_der(&friend_pem).unwrap(),
        friend_fp
    );

    let self_email = ContactHash::from_email("User.One@iCloud.com").unwrap();
    let self_phone = ContactHash::from_phone("+86 138-0013-8000", None).unwrap();

    // Sign in and populate contacts + verified own device
    {
        let store = TestFileSecretStore::new_test_only(tmp.path());
        let mut mgr = IdentityManager::new(store);

        let status = mgr
            .sign_in_with_session_at(
                VerifiedSessionInput {
                    account_dsid: "987654321".to_string(),
                    account_hint: "User.One@iCloud.com".to_string(),
                    session_token: Zeroizing::new(b"short-lived-token-abc".to_vec()),
                    identity_cert: cert1_pem,
                    identity_key: key1_pem,
                    self_identifiers: vec![self_email, self_phone],
                    issued_at_unix: T0 - 120,
                    expires_at_unix: T0 + 20 * DAY,
                    contact_book: ContactBook::new(),
                    auto_accept_own_devices: true,
                },
                T0,
            )
            .unwrap();
        assert_eq!(
            status,
            IdentityStatus::Active {
                account_hint_redacted: "Us***@icloud.com".to_string(),
                expires_at_unix: T0 + 20 * DAY,
                cert_fingerprint_sha256: fp1.to_hex(),
                own_device_count: 0,
                contact_count: 0,
            }
        );

        let mut friend = TrustedContact::new("friend-1", vec![]).with_redacted_label("Ch***");
        friend.add_email("Charlie@Example.ORG").unwrap();
        friend.add_phone("(650) 555-0142", Some("+1")).unwrap();
        mgr.upsert_trusted_contact(friend).unwrap();

        // Registering own device with mismatched DSID MUST fail
        let wrong_dsid_device = VerifiedOwnDevice::new("000000000", iphone_fp, T0);
        assert!(mgr.register_own_device(wrong_dsid_device).is_err());

        // Registering own device with matching DSID succeeds
        let iphone = VerifiedOwnDevice::new("987654321", iphone_fp, T0)
            .with_display_name_hint("User One's iPhone");
        mgr.register_own_device(iphone).unwrap();
    }

    // Re-open in a fresh manager simulating service restart
    let store = TestFileSecretStore::new_test_only(tmp.path());
    let mut mgr = IdentityManager::new(store);
    let loaded = mgr.load_session_at(T0).unwrap();
    assert_eq!(
        loaded,
        IdentityStatus::Active {
            account_hint_redacted: "Us***@icloud.com".to_string(),
            expires_at_unix: T0 + 20 * DAY,
            cert_fingerprint_sha256: fp1.to_hex(),
            own_device_count: 1,
            contact_count: 1,
        }
    );

    // BLE short hashes match deterministic first 2 bytes of SHA-256
    let ble_hashes = mgr.generate_ble_short_hashes_at(T0);
    assert_eq!(
        ble_hashes,
        vec![self_email.ble_short_hash(), self_phone.ble_short_hash()]
    );
    let slots = mgr.generate_ble_advert_slots_at(T0);
    assert_eq!(slots[0], self_email.ble_short_hash().into_bytes());
    assert_eq!(slots[1], self_phone.ble_short_hash().into_bytes());
    assert_eq!(slots[2], [0, 0]);
    assert_eq!(slots[3], [0, 0]);

    // Friend matched via normalized phone hash in ContactsOnly
    let phone_hash = ContactHash::from_phone("+16505550142", None).unwrap();
    let friend_claim = PeerIdentityClaim::verified(friend_fp, vec![phone_hash]);
    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &friend_claim, T0),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: Some("friend-1".to_string()),
            is_verified_own_device: false,
        }
    );

    // Own device auto-accepts with crypto proof, NEVER with spoofed display name
    let own_claim = PeerIdentityClaim::verified(iphone_fp, vec![]).with_verified_dsid("987654321");
    let decision = mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &own_claim, T0);
    assert!(decision.is_auto_accept());
    assert_eq!(
        decision,
        AccessDecision::AutoAcceptOwnDevice {
            apple_dsid: "987654321".to_string(),
            cert_fingerprint_sha256: iphone_fp.to_hex(),
        }
    );

    // Expired session stops advertising BLE hashes and blocks auto-accept even in Everyone mode
    let expired_ts = T0 + 20 * DAY;
    assert!(mgr.generate_ble_short_hashes_at(expired_ts).is_empty());
    assert_eq!(mgr.generate_ble_advert_slots_at(expired_ts), [[0u8; 2]; 4]);
    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::Everyone, &own_claim, expired_ts),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: None,
            is_verified_own_device: false,
        }
    );
    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &own_claim, expired_ts),
        AccessDecision::Reject(RejectReason::IdentityExpired)
    );

    // Rotate cert restores Active state
    let (cert2_pem, key2_pem, fp2) = make_pem_cert_and_key(0x40);
    let after_rotate = mgr
        .rotate_certificate_at(
            CertificateRotation {
                identity_cert: cert2_pem,
                identity_key: key2_pem,
                new_session_token: None,
                issued_at_unix: expired_ts,
                expires_at_unix: expired_ts + 30 * DAY,
            },
            expired_ts,
        )
        .unwrap();
    assert_eq!(
        after_rotate,
        IdentityStatus::Active {
            account_hint_redacted: "Us***@icloud.com".to_string(),
            expires_at_unix: expired_ts + 30 * DAY,
            cert_fingerprint_sha256: fp2.to_hex(),
            own_device_count: 1,
            contact_count: 1,
        }
    );

    // Sign out wipes storage cleanly
    mgr.sign_out().unwrap();
    assert!(
        mgr.secret_store()
            .load(SESSION_SECRET_KEY)
            .unwrap()
            .is_none()
    );
}

#[test]
fn tampered_certificate_fingerprint_in_storage_is_rejected_on_load() {
    let store = InMemorySecretStore::new();
    let mut mgr = IdentityManager::new(store);
    let (cert_pem, key_pem, _) = make_pem_cert_and_key(0x50);

    mgr.sign_in_with_session_at(
        VerifiedSessionInput {
            account_dsid: "555".to_string(),
            account_hint: "bob@icloud.com".to_string(),
            session_token: Zeroizing::new(b"tok".to_vec()),
            identity_cert: cert_pem,
            identity_key: key_pem,
            self_identifiers: vec![],
            issued_at_unix: T0,
            expires_at_unix: T0 + 10 * DAY,
            contact_book: ContactBook::new(),
            auto_accept_own_devices: false,
        },
        T0,
    )
    .unwrap();

    // Tamper stored fingerprint hex while leaving cert DER untouched
    let raw = mgr
        .secret_store()
        .load(SESSION_SECRET_KEY)
        .unwrap()
        .unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    json["cert_fingerprint_sha256"] = serde_json::json!("0".repeat(64));
    mgr.secret_store()
        .store(SESSION_SECRET_KEY, &serde_json::to_vec(&json).unwrap())
        .unwrap();

    assert!(mgr.load_session_at(T0).is_err());
}

#[test]
fn canonicalization_redaction_and_hash_serialization_vectors() {
    assert_eq!(
        normalize_email("  Dev+Tag@JustDrop.IO ").unwrap(),
        "dev+tag@justdrop.io"
    );
    assert_eq!(
        normalize_phone_e164("+44 (0) 20-7946-0958").unwrap(),
        "+4402079460958"
    );
    assert_eq!(
        normalize_phone("020 7946 0958", Some("+44")).unwrap(),
        "+442079460958"
    );

    // Verify exact SHA-256 and big-endian 2-byte BLE prefix
    let email_hash = ContactHash::from_email("Test@Apple.COM").unwrap();
    let raw_sha: [u8; 32] = Sha256::digest(b"test@apple.com").into();
    assert!(ct_eq(email_hash.as_bytes(), &raw_sha));
    assert_eq!(
        email_hash.ble_short_hash(),
        BleShortHash::from_u16_be(u16::from_be_bytes([raw_sha[0], raw_sha[1]]))
    );

    // JSON roundtrip for ContactHash & BleShortHash
    let json_hash = serde_json::to_string(&email_hash).unwrap();
    let decoded_hash: ContactHash = serde_json::from_str(&json_hash).unwrap();
    assert_eq!(decoded_hash, email_hash);

    let short = email_hash.ble_short_hash();
    let json_short = serde_json::to_string(&short).unwrap();
    let decoded_short: BleShortHash = serde_json::from_str(&json_short).unwrap();
    assert_eq!(decoded_short, short);

    // Account hint redaction
    assert_eq!(
        redact_account_hint("alice.smith@iCloud.com"),
        "al***@icloud.com"
    );
    assert_eq!(redact_account_hint("ab@x.io"), "***@x.io");
    assert_eq!(redact_account_hint("+14155552671"), "+1***2671");
    assert_eq!(redact_account_hint("   "), "***");
}

#[test]
fn active_ble_slots_combine_self_and_contact_hashes_and_remove_by_hash() {
    let store = InMemorySecretStore::new();
    let mut mgr = IdentityManager::new(store);
    let (cert_pem, key_pem, _) = make_pem_cert_and_key(0x61);

    let self_hash = ContactHash::from_email("owner@icloud.com").unwrap();
    let friend_a = ContactHash::from_email("friend.a@icloud.com").unwrap();
    let friend_b = ContactHash::from_phone("+14155550199", None).unwrap();

    mgr.sign_in_with_session_at(
        VerifiedSessionInput {
            account_dsid: "777888999".to_string(),
            account_hint: "owner@icloud.com".to_string(),
            session_token: Zeroizing::new(b"short-lived-token".to_vec()),
            identity_cert: cert_pem,
            identity_key: key_pem,
            self_identifiers: vec![self_hash],
            issued_at_unix: T0,
            expires_at_unix: T0 + 14 * DAY,
            contact_book: ContactBook::new(),
            auto_accept_own_devices: false,
        },
        T0,
    )
    .unwrap();
    assert_eq!(mgr.account_dsid(), Some("777888999"));

    mgr.upsert_trusted_contact(
        TrustedContact::new(friend_a.to_hex(), vec![friend_a])
            .with_redacted_label("Friend A")
            .with_identifier_kind("email"),
    )
    .unwrap();
    mgr.upsert_trusted_contact(
        TrustedContact::new(friend_b.to_hex(), vec![friend_b])
            .with_redacted_label("Friend B")
            .with_identifier_kind("phone"),
    )
    .unwrap();

    // Active BLE slots contain self_hash first, followed by deduplicated contact short hashes.
    let slots = mgr.generate_active_ble_advert_slots_at(T0);
    assert_eq!(slots[0], self_hash.ble_short_hash().into_bytes());
    let contact_slot_set = [slots[1], slots[2]];
    assert!(contact_slot_set.contains(&friend_a.ble_short_hash().into_bytes()));
    assert!(contact_slot_set.contains(&friend_b.ble_short_hash().into_bytes()));
    assert_eq!(slots[3], [0, 0]);

    // Expired session zeroes out all BLE advert slots.
    assert_eq!(
        mgr.generate_active_ble_advert_slots_at(T0 + 14 * DAY),
        [[0u8; 2]; 4]
    );

    // Removing by SHA-256 hash removes the contact and updates active BLE slots.
    assert!(mgr.remove_trusted_contact_by_hash(&friend_a).unwrap());
    assert!(!mgr.remove_trusted_contact_by_hash(&friend_a).unwrap());
    assert_eq!(mgr.contact_book().unwrap().contact_count(), 1);
    let slots_after = mgr.generate_active_ble_advert_slots_at(T0);
    assert_eq!(slots_after[0], self_hash.ble_short_hash().into_bytes());
    assert_eq!(slots_after[1], friend_b.ble_short_hash().into_bytes());
    assert_eq!(slots_after[2], [0, 0]);
}

#[test]
fn standalone_trusted_contacts_work_without_apple_id_session_and_preserve_security_redlines() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestFileSecretStore::new_test_only(dir.path());
    let mut mgr = IdentityManager::for_user_sid(store, "S-1-5-21-1001").unwrap();
    assert_eq!(mgr.status(T0), IdentityStatus::SignedOut);

    // 1. Signed out with NO local contacts still rejects ContactsOnly with IdentitySignedOut.
    let cn_phone = ContactHash::from_phone("13800138000", Some("+86")).unwrap();
    let cms_claim =
        PeerIdentityClaim::verified_cms(vec![cn_phone], ContactHash::from_bytes([0x55; 32]));
    assert_eq!(
        mgr.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &cms_claim, T0),
        AccessDecision::Reject(RejectReason::IdentitySignedOut)
    );

    // 2. Adding a standalone local trusted contact works while signed out and persists encrypted.
    mgr.upsert_trusted_contact(
        TrustedContact::new(cn_phone.to_hex(), vec![cn_phone])
            .with_redacted_label("+86***8000")
            .with_identifier_kind("phone"),
    )
    .unwrap();
    assert_eq!(mgr.all_trusted_contacts().len(), 1);
    assert_eq!(
        mgr.generate_active_ble_advert_slots_at(T0)[0],
        cn_phone.ble_short_hash().into_bytes()
    );

    // 3. Reloading from SecretStore restores standalone local contacts (isolated per user SID).
    let mut reloaded = IdentityManager::for_user_sid(
        TestFileSecretStore::new_test_only(dir.path()),
        "S-1-5-21-1001",
    )
    .unwrap();
    assert_eq!(
        reloaded.load_session_at(T0).unwrap(),
        IdentityStatus::SignedOut
    );
    assert_eq!(reloaded.all_trusted_contacts().len(), 1);

    let mut other_user = IdentityManager::for_user_sid(
        TestFileSecretStore::new_test_only(dir.path()),
        "S-1-5-21-1002",
    )
    .unwrap();
    assert_eq!(
        other_user.load_session_at(T0).unwrap(),
        IdentityStatus::SignedOut
    );
    assert!(other_user.all_trusted_contacts().is_empty());

    // 4. ContactsOnly with verified CMS hash matches local contact -> RequireUserPrompt (never auto-accept!).
    assert_eq!(
        reloaded.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &cms_claim, T0),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: Some(cn_phone.to_hex()),
            is_verified_own_device: false,
        }
    );

    // 5. Unverified spoofed device name is STILL rejected even with local contacts configured.
    let spoof = PeerIdentityClaim::unauthenticated("My iPhone");
    assert_eq!(
        reloaded.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &spoof, T0),
        AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
    );

    // 6. Verified CMS peer whose hash does NOT match local contacts -> Reject(UnknownSender).
    let stranger_hash = ContactHash::from_email("stranger@example.com").unwrap();
    let stranger =
        PeerIdentityClaim::verified_cms(vec![stranger_hash], ContactHash::from_bytes([0x66; 32]));
    assert_eq!(
        reloaded.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &stranger, T0),
        AccessDecision::Reject(RejectReason::UnknownSender)
    );

    // 7. Removing the standalone local contact returns ContactsOnly to Reject(IdentitySignedOut).
    assert!(reloaded.remove_trusted_contact_by_hash(&cn_phone).unwrap());
    assert!(reloaded.all_trusted_contacts().is_empty());
    assert_eq!(
        reloaded.evaluate_incoming_peer_at(VisibilityMode::ContactsOnly, &cms_claim, T0),
        AccessDecision::Reject(RejectReason::IdentitySignedOut)
    );
}
