//! Adversarial security tests for `justdrop-core`:
//! cross-platform Windows-safe path sanitization, `cpio` entry mode validation,
//! receive quotas, isolated atomic staging, symlink rejection, collision naming,
//! Mark-of-the-Web stamping, Wintun SHA-256 / `fe80::/64` guards, BLE encoding,
//! and visibility auto-fallback.

use justdrop_core::{
    APPLE_COMPANY_ID, Advert, BleAction, BleAdvertiser, CPIO_MODE_BLOCKDEV, CPIO_MODE_CHARDEV,
    CPIO_MODE_DIR, CPIO_MODE_FIFO, CPIO_MODE_REGULAR, CPIO_MODE_SOCKET, CPIO_MODE_SYMLINK,
    DEFAULT_ASK_TIMEOUT, ErrorCode, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_ONEDRIVE, IO_REPARSE_TAG_SYMLINK, IsolatedStaging, MOTW_ZONE_CONTENT,
    MockBleAdvertiser, ReceiveLimits, RecordingMotwWriter, SafeEntryKind, VisibilityMode,
    build_anonymous_advert, build_contact_advert, encode_airdrop_manufacturer_data,
    format_windows_extended_path, is_ads_unsupported_win32_error,
    is_disallowed_windows_reparse_tag, is_windows_cloud_reparse_tag, sanitize_relative_path,
    validate_component, validate_cpio_entry_mode, validate_link_local_scope, verify_dll_sha256,
    zone_identifier_path,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[test]
fn rejects_traversal_rooted_unc_and_drive_paths() {
    let limits = ReceiveLimits::default();
    let bad_paths = [
        "",
        ".",
        "./",
        "..",
        "../evil.txt",
        "./../evil.txt",
        "a/../../evil.txt",
        "a/./b.txt",
        "a//b.txt",
        "a/",
        "/etc/passwd",
        "/Windows/System32/cmd.exe",
        "\\\\server\\share\\payload.exe",
        "//server/share/payload.exe",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\\\.\\PhysicalDrive0",
        "C:\\evil.exe",
        "C:/evil.exe",
        "c:relative.txt",
        "dir\\subdir\\file.txt",
    ];

    for raw in bad_paths {
        let err =
            sanitize_relative_path(raw, &limits).expect_err(&format!("must reject path: {raw:?}"));
        assert_eq!(
            err.code(),
            ErrorCode::PathTraversal,
            "expected PathTraversal for {raw:?}, got {err:?}"
        );
    }
}

#[test]
fn sanitizes_apple_windows_illegal_chars_while_strict_validator_rejects_ads() {
    let limits = ReceiveLimits::default();
    // Strict `validate_component` MUST continue rejecting `:` (ADS), `< > " | ? *`, and trailing dot/space.
    let strict_ads = [
        "a:ads:$DATA",
        "photo.jpg:Zone.Identifier",
        "foo:bar",
        ":stream",
    ];
    for raw in strict_ads {
        let err = validate_component(raw, &limits).expect_err(&format!(
            "validate_component must reject ADS component: {raw:?}"
        ));
        assert_eq!(err.code(), ErrorCode::AlternateDataStream);
    }

    // `sanitize_relative_path` safely replaces Apple/macOS Windows-illegal characters
    // (`: < > " | ? *`) with `_` and trims trailing `.` / spaces so whole batches are not rejected.
    let cases = [
        (
            "截屏 2026-04-01 12:30:00.png",
            "截屏 2026-04-01 12_30_00.png",
        ),
        ("photo.jpg:Zone.Identifier", "photo.jpg_Zone.Identifier"),
        ("folder/report<1>:final?.pdf", "folder/report_1__final_.pdf"),
        ("a|b\"c*d>e.txt", "a_b_c_d_e.txt"),
        ("file.txt.", "file.txt"),
        ("file.txt   ", "file.txt"),
        ("dir./file.txt ", "dir/file.txt"),
    ];
    for (raw, expected) in cases {
        let safe = sanitize_relative_path(raw, &limits)
            .unwrap_or_else(|e| panic!("sanitize_relative_path should clean {raw:?}: {e}"));
        assert_eq!(safe.to_string(), expected);
        // Resulting component must satisfy strict validation!
        for comp in safe.components() {
            assert!(validate_component(comp, &limits).is_ok());
        }
    }

    // Drive prefixes must stay rejected even behind a leading `./` prefix.
    for drive_path in ["C:/foo", "C:foo", "./C:/foo", "./D:bar.txt"] {
        let err = sanitize_relative_path(drive_path, &limits).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PathTraversal);
    }

    // Degenerate all-dot/space names and reserved names hidden behind trailing dots/spaces remain blocked.
    for bad in ["...", "   ", "dir/   /a.txt"] {
        let err = sanitize_relative_path(bad, &limits).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidFilename);
    }
    for reserved in ["CON.", "CON ", "NUL...", "AUX .txt"] {
        let err = sanitize_relative_path(reserved, &limits).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ReservedDeviceName);
    }
}

#[test]
fn rejects_windows_reserved_device_names_on_all_platforms() {
    let limits = ReceiveLimits::default();
    let reserved = [
        "CON",
        "con",
        "CON.txt",
        "con.tar.gz",
        "PRN",
        "PRN.pdf",
        "AUX",
        "aux .jpg",
        "NUL",
        "nul.heic",
        "COM0",
        "COM1",
        "COM9.exe",
        "COM\u{00B9}.txt",
        "COM\u{00B2}",
        "COM\u{00B3}.jpg",
        "LPT0",
        "LPT1",
        "LPT9.log",
        "LPT\u{00B9}",
        "LPT\u{00B2}.doc",
        "LPT\u{00B3}",
        "CONIN$",
        "CONOUT$.txt",
        "Album/CON.txt",
        "Album/NUL/photo.jpg",
    ];

    for raw in reserved {
        let err = sanitize_relative_path(raw, &limits)
            .expect_err(&format!("must reject reserved name: {raw:?}"));
        assert_eq!(
            err.code(),
            ErrorCode::ReservedDeviceName,
            "expected ReservedDeviceName for {raw:?}, got {err:?}"
        );
    }

    // Legitimate similar names must still be accepted.
    for ok in [
        "CONTRACT.pdf",
        "COM10.txt",
        "LPT10.png",
        "NULLED.jpg",
        "IMG_0049.HEIC",
        "IMG_0049.MOV",
        "./Album/IMG_0049.HEIC",
        "./Album/Sub Folder/notes (final).md",
    ] {
        assert!(
            sanitize_relative_path(ok, &limits).is_ok(),
            "should accept legitimate path: {ok:?}"
        );
    }
}

#[test]
fn rejects_control_and_bidi_chars_and_strict_validator_rejects_trailing_and_forbidden() {
    let limits = ReceiveLimits::default();
    let always_rejected = [
        "a\0b.txt",
        "a\nb.txt",
        "a\rb.txt",
        "a\x1fb.txt",
        "a\x7fb.txt",
        "photo\u{202E}gpj.exe",
        "doc\u{202A}test.pdf",
        "doc\u{2066}test.pdf",
        "doc\u{2067}test.pdf",
        "doc\u{2068}test.pdf",
        "doc\u{2069}test.pdf",
        "doc\u{061C}test.pdf",
    ];

    for raw in always_rejected {
        let err = sanitize_relative_path(raw, &limits)
            .expect_err(&format!("must reject filename: {raw:?}"));
        assert_eq!(
            err.code(),
            ErrorCode::InvalidFilename,
            "expected InvalidFilename for {raw:?}, got {err:?}"
        );
    }

    let strict_only = [
        "file.",
        "file ",
        "bad<name.txt",
        "bad>name.txt",
        "bad\"name.txt",
        "bad|name.txt",
        "bad?name.txt",
        "bad*name.txt",
    ];
    for raw in strict_only {
        let err = validate_component(raw, &limits)
            .expect_err(&format!("validate_component must reject {raw:?}"));
        assert_eq!(err.code(), ErrorCode::InvalidFilename);
    }
}

#[test]
fn rejects_cpio_symlinks_hardlinks_and_device_nodes() {
    assert_eq!(
        validate_cpio_entry_mode(CPIO_MODE_REGULAR | 0o644, 1).unwrap(),
        SafeEntryKind::RegularFile
    );
    assert_eq!(
        validate_cpio_entry_mode(CPIO_MODE_DIR | 0o755, 2).unwrap(),
        SafeEntryKind::Directory
    );

    for (mode, nlink) in [
        (CPIO_MODE_REGULAR | 0o644, 2),  // hardlink
        (CPIO_MODE_SYMLINK | 0o777, 1),  // symlink
        (CPIO_MODE_FIFO | 0o644, 1),     // FIFO
        (CPIO_MODE_CHARDEV | 0o600, 1),  // char device
        (CPIO_MODE_BLOCKDEV | 0o600, 1), // block device
        (CPIO_MODE_SOCKET | 0o755, 1),   // socket
    ] {
        let err = validate_cpio_entry_mode(mode, nlink).unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedEntryType);
    }
}

#[test]
fn enforces_path_depth_length_file_count_and_byte_limits() {
    let strict = ReceiveLimits {
        max_files: 2,
        max_total_bytes: 100,
        max_file_bytes: 60,
        max_path_depth: 2,
        max_path_len: 20,
        max_component_len: 12,
    };

    // Depth limit
    let err = sanitize_relative_path("a/b/c.txt", &strict).unwrap_err();
    assert_eq!(err.code(), ErrorCode::LimitExceeded);

    // Component length limit
    let err = sanitize_relative_path("abcdefghijklm.txt", &strict).unwrap_err();
    assert_eq!(err.code(), ErrorCode::LimitExceeded);

    // Total path length limit
    let err = sanitize_relative_path("aaaaaaaaaaaa/bbbbbbbbbbbb", &strict).unwrap_err();
    assert_eq!(err.code(), ErrorCode::LimitExceeded);

    // File count and byte quotas in staging
    let dest = tempfile::tempdir().unwrap();
    let motw = Arc::new(RecordingMotwWriter::new());
    {
        let mut staging = IsolatedStaging::new(dest.path(), strict, motw.clone()).unwrap();
        // Single file exceeding max_file_bytes (60)
        let err = staging.write_file("big.bin", &[0u8; 61]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::LimitExceeded);
    }
    assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 0);

    {
        // Fresh staging: two files within max_file_bytes (55 each) exceed max_total_bytes (100)
        let mut staging = IsolatedStaging::new(dest.path(), strict, motw.clone()).unwrap();
        staging.write_file("one.bin", &[1u8; 55]).unwrap();
        let err = staging.write_file("two.bin", &[2u8; 55]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::LimitExceeded);
    }
    assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 0);

    {
        // Fresh staging: exceeding max_files (2)
        let mut staging = IsolatedStaging::new(dest.path(), strict, motw).unwrap();
        staging.write_file("a.bin", b"1").unwrap();
        staging.write_file("b.bin", b"2").unwrap();
        let err = staging.write_file("c.bin", b"3").unwrap_err();
        assert_eq!(err.code(), ErrorCode::LimitExceeded);
    }

    // Dropping staging must leave destination completely empty
    assert_eq!(fs::read_dir(dest.path()).unwrap().count(), 0);
}

#[test]
fn isolated_staging_no_clobber_collision_live_photo_and_motw() {
    let dest = tempfile::tempdir().unwrap();
    let motw = Arc::new(RecordingMotwWriter::new());

    // Pre-existing file in destination that MUST NOT be clobbered.
    let existing = dest.path().join("IMG_0049.HEIC");
    fs::write(&existing, b"original-user-photo").unwrap();

    let mut staging =
        IsolatedStaging::new(dest.path(), ReceiveLimits::default(), motw.clone()).unwrap();
    let staging_dir = staging.staging_path().to_path_buf();
    assert!(staging_dir.starts_with(dest.path()));

    staging
        .write_file("./IMG_0049.HEIC", b"incoming-heic")
        .unwrap();
    staging
        .write_file("./IMG_0049.MOV", b"incoming-mov")
        .unwrap();
    staging
        .write_file("./Album/IMG_1000.HEIC", b"album-heic")
        .unwrap();
    staging
        .write_file("./Album/IMG_1000.MOV", b"album-mov")
        .unwrap();
    staging
        .write_file("./Album/sub/notes.txt", b"hello")
        .unwrap();

    let outcome = staging.commit().unwrap();
    assert!(
        !staging_dir.exists(),
        "staging directory must be cleaned up"
    );

    // Existing file must remain untouched; paired Live Photo (.HEIC + .MOV) both receive
    // the exact same ` (1)` collision suffix so iOS/Windows pairing is preserved!
    assert_eq!(fs::read(&existing).unwrap(), b"original-user-photo");
    let renamed = dest.path().join("IMG_0049 (1).HEIC");
    let renamed_mov = dest.path().join("IMG_0049 (1).MOV");
    assert_eq!(fs::read(&renamed).unwrap(), b"incoming-heic");
    assert_eq!(fs::read(&renamed_mov).unwrap(), b"incoming-mov");
    assert!(
        !dest.path().join("IMG_0049.MOV").exists(),
        "companion .MOV must receive matching (1) suffix instead of desyncing pair"
    );
    assert_eq!(
        fs::read(dest.path().join("Album/sub/notes.txt")).unwrap(),
        b"hello"
    );

    // BOTH Live Photo pairs (top-level `IMG_0049 (1)` and `Album/IMG_1000`) detected!
    assert_eq!(outcome.live_photo_pairs.len(), 2);
    let stems: Vec<&str> = outcome
        .live_photo_pairs
        .iter()
        .map(|p| p.stem.as_str())
        .collect();
    assert!(stems.contains(&"IMG_0049 (1)"));
    assert!(stems.contains(&"IMG_1000"));

    // Every single committed regular file (all 5) MUST be stamped with MotW ZoneId=3.
    assert_eq!(outcome.committed_files.len(), 5);
    assert_eq!(motw.records().len(), 5);
    for file in &outcome.committed_files {
        assert!(
            motw.was_stamped_zone3(file),
            "missing MotW ZoneId=3 stamp for {}",
            file.display()
        );
    }
    for rec in motw.records() {
        assert_eq!(rec.content, MOTW_ZONE_CONTENT);
        assert_eq!(rec.ads_path, zone_identifier_path(&rec.path));
    }
}

#[test]
fn motw_failure_is_fail_closed() {
    let dest = tempfile::tempdir().unwrap();
    let motw = Arc::new(RecordingMotwWriter::new());
    motw.set_fail_all(true);

    let mut staging =
        IsolatedStaging::new(dest.path(), ReceiveLimits::default(), motw.clone()).unwrap();
    staging.write_file("untrusted.exe", b"MZ-test").unwrap();

    let err = staging.commit().unwrap_err();
    assert_eq!(err.code(), ErrorCode::MotwFailed);

    // Unstamped file MUST be removed on MotW failure.
    assert!(!dest.path().join("untrusted.exe").exists());
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_dest_root_and_never_clobbers_existing_symlink() {
    use std::os::unix::fs::symlink;

    let parent = tempfile::tempdir().unwrap();
    let real_dir = parent.path().join("real");
    let link_dir = parent.path().join("link");
    fs::create_dir(&real_dir).unwrap();
    symlink(&real_dir, &link_dir).unwrap();

    let motw = Arc::new(RecordingMotwWriter::new());
    let err = IsolatedStaging::new(&link_dir, ReceiveLimits::default(), motw.clone())
        .err()
        .expect("symlinked destination root must be rejected");
    assert_eq!(err.code(), ErrorCode::SymlinkEscape);

    // Place a dangling symlink at `real_dir/target.txt`: no-clobber commit must NOT
    // follow or overwrite it, instead allocating `target (1).txt`.
    let outside = parent.path().join("outside-secret.txt");
    let trap_link = real_dir.join("target.txt");
    symlink(&outside, &trap_link).unwrap();

    let mut staging =
        IsolatedStaging::new(&real_dir, ReceiveLimits::default(), motw.clone()).unwrap();
    staging.write_file("target.txt", b"safe-content").unwrap();
    let outcome = staging.commit().unwrap();

    assert!(!outside.exists(), "must never follow trap symlink");
    assert_eq!(
        outcome.committed_paths,
        vec![real_dir.join("target (1).txt")]
    );
    assert!(motw.was_stamped_zone3(&real_dir.join("target (1).txt")));
}

#[test]
fn wintun_sha256_and_link_local_scope_guards() {
    let dir = tempfile::tempdir().unwrap();
    let dll = dir.path().join("wintun.dll");
    let bytes = b"simulated-wintun-binary-bytes";
    fs::write(&dll, bytes).unwrap();

    let digest = Sha256::digest(bytes);
    let expected_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    // Valid explicit path + matching SHA-256 succeeds.
    assert!(verify_dll_sha256(&dll, &expected_hex).is_ok());

    // Wrong SHA-256 fails.
    let wrong_hex = "0".repeat(64);
    let err = verify_dll_sha256(&dll, &wrong_hex).unwrap_err();
    assert_eq!(err.code(), ErrorCode::WintunIntegrityMismatch);

    // Bare filename without directory prefix fails (prevents DLL hijacking).
    let err = verify_dll_sha256(std::path::Path::new("wintun.dll"), &expected_hex).unwrap_err();
    assert_eq!(err.code(), ErrorCode::WintunIntegrityMismatch);

    // Strictly fe80::/64 link-local scope only; global/default-gateway rejected.
    let valid_ll: Ipv6Addr = "fe80::8408:4ff:fe8a:2bf4".parse().unwrap();
    assert!(validate_link_local_scope(valid_ll, 64).is_ok());
    assert_eq!(
        validate_link_local_scope(valid_ll, 0).unwrap_err().code(),
        ErrorCode::InvalidConfig
    );
    assert_eq!(
        validate_link_local_scope("2001:db8::1".parse().unwrap(), 64)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidConfig
    );
    assert_eq!(
        validate_link_local_scope(Ipv6Addr::LOCALHOST, 64)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidConfig
    );
}

#[test]
fn mock_ble_advertiser_encodes_apple_airdrop_continuity_tlv() {
    let ble = MockBleAdvertiser::new();
    assert!(!ble.is_advertising());

    let advert = build_anonymous_advert([0xA1, 0xB2, 0xC3]);
    let (company_id, payload) = encode_airdrop_manufacturer_data(&advert);
    assert_eq!(company_id, APPLE_COMPANY_ID);
    assert_eq!(company_id, 0x004C);

    let parsed = Advert::parse_manufacturer_data(&payload)
        .unwrap()
        .expect("valid AirDrop TLV");
    assert_eq!(parsed.advert, advert);
    assert!(parsed.advert.is_anonymous());

    ble.start(advert).unwrap();
    assert!(ble.is_advertising());
    assert_eq!(ble.current_advert(), Some(advert));

    let next = build_anonymous_advert([0x11, 0x22, 0x33]);
    ble.update(next).unwrap();
    assert_eq!(ble.current_advert(), Some(next));

    ble.stop().unwrap();
    assert!(!ble.is_advertising());

    let history = ble.history();
    assert_eq!(history.len(), 3);
    assert!(matches!(
        history[0],
        BleAction::Start {
            company_id: 0x004C,
            ..
        }
    ));
    assert!(matches!(
        history[1],
        BleAction::Update {
            company_id: 0x004C,
            ..
        }
    ));
    assert_eq!(history[2], BleAction::Stop);

    // Non-empty 2-byte contact short hashes populate Apple Continuity TLV slots in order.
    let contact_advert = build_contact_advert([0x4A, 0x44, 0x01], &[[0xFF, 0x8D], [0x12, 0x34]]);
    assert!(!contact_advert.is_anonymous());
    let (cid, mfg) = encode_airdrop_manufacturer_data(&contact_advert);
    assert_eq!(cid, APPLE_COMPANY_ID);
    let parsed_contact = Advert::parse_manufacturer_data(&mfg)
        .unwrap()
        .expect("valid contact AirDrop TLV");
    assert_eq!(
        parsed_contact.advert.hashes,
        [[0xFF, 0x8D], [0x12, 0x34], [0, 0], [0, 0]]
    );
    assert!(build_contact_advert([0x4A, 0x44, 0x01], &[]).is_anonymous());
}

#[test]
fn visibility_mode_enforces_ten_minute_auto_fallback() {
    let now = SystemTime::now();
    let active = VisibilityMode::Everyone {
        expires_at: Some(now + Duration::from_secs(600)),
    };
    assert!(active.allows_unauthenticated_at(now));
    assert!(!active.allows_unauthenticated_at(now + Duration::from_secs(601)));
    assert_eq!(
        active.effective_at(now + Duration::from_secs(601)),
        VisibilityMode::ContactsOnly
    );

    assert!(!VisibilityMode::Off.allows_unauthenticated_at(now));
    assert!(!VisibilityMode::ContactsOnly.allows_unauthenticated_at(now));
}

#[test]
fn quarantine_ingest_uses_zero_copy_same_volume_move_with_motw_and_quotas() {
    let parent = tempfile::tempdir().unwrap();
    let quarantine = parent.path().join("intake");
    let dest = parent.path().join("dest");
    fs::create_dir_all(quarantine.join("Album")).unwrap();
    fs::create_dir_all(&dest).unwrap();

    let src_file = quarantine.join("Album/photo.heic");
    fs::write(&src_file, b"zero-copy-payload-bytes").unwrap();
    #[cfg(unix)]
    let src_ino = std::os::unix::fs::MetadataExt::ino(&fs::symlink_metadata(&src_file).unwrap());

    let motw = Arc::new(RecordingMotwWriter::new());
    let mut staging = IsolatedStaging::new(&dest, ReceiveLimits::default(), motw.clone()).unwrap();
    staging
        .ingest_from_quarantine(&quarantine, &[quarantine.join("Album")])
        .unwrap();
    assert!(!src_file.exists(), "same-volume rename should move file");
    let out = staging.commit().unwrap();
    let final_path = dest.join("Album/photo.heic");
    assert_eq!(fs::read(&final_path).unwrap(), b"zero-copy-payload-bytes");
    assert_eq!(out.total_bytes, 23);
    assert!(motw.was_stamped_zone3(&final_path));
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&fs::symlink_metadata(&final_path).unwrap()),
        src_ino
    );

    // Oversized quarantined file is rejected without moving out of quarantine.
    let big = quarantine.join("big.bin");
    fs::write(&big, [9u8; 64]).unwrap();
    let limits = ReceiveLimits {
        max_file_bytes: 32,
        ..ReceiveLimits::default()
    };
    let mut strict = IsolatedStaging::new(&dest, limits, motw.clone()).unwrap();
    let err = strict
        .ingest_from_quarantine(&quarantine, std::slice::from_ref(&big))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::LimitExceeded);
    assert!(big.exists());

    // Unix hardlinks in quarantine must be rejected cleanly without moving.
    #[cfg(unix)]
    {
        let orig = quarantine.join("orig.txt");
        let link = quarantine.join("link.txt");
        fs::write(&orig, b"shared-inode").unwrap();
        fs::hard_link(&orig, &link).unwrap();
        let mut s = IsolatedStaging::new(&dest, ReceiveLimits::default(), motw.clone()).unwrap();
        let e = s
            .ingest_from_quarantine(&quarantine, std::slice::from_ref(&link))
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::UnsupportedEntryType);
        assert!(link.exists());
    }

    // No-clobber: pre-staged file must never be overwritten by a case-colliding quarantined entry.
    let mut noclob = IsolatedStaging::new(&dest, ReceiveLimits::default(), motw).unwrap();
    noclob.write_file("Dup.txt", b"original").unwrap();
    let col = quarantine.join("dup.txt");
    fs::write(&col, b"clobber-attempt").unwrap();
    let col_res = noclob.ingest_from_quarantine(&quarantine, std::slice::from_ref(&col));
    #[cfg(any(target_os = "macos", windows))]
    assert!(col_res.is_err());
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = col_res;
    assert_eq!(
        fs::read(noclob.staging_path().join("Dup.txt")).unwrap(),
        b"original"
    );
}

#[test]
fn utf16_chinese_filename_limits_and_windows_long_path_prefix() {
    let limits = ReceiveLimits::default();
    // 100 Chinese chars = 300 UTF-8 bytes (> 255 bytes!) but only 100 UTF-16 code units (<= 255).
    let chinese_name = format!("{}.jpg", "照片".repeat(50));
    assert!(chinese_name.len() > 255);
    assert!(chinese_name.encode_utf16().count() <= 255);
    assert!(
        sanitize_relative_path(&chinese_name, &limits).is_ok(),
        "104-char Chinese filename must be accepted using UTF-16 code unit counting"
    );

    // 256 Chinese chars exceeds 255 UTF-16 code units -> rejected.
    let too_long_chinese = "图".repeat(256);
    assert_eq!(
        sanitize_relative_path(&too_long_chinese, &limits)
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );

    // Short Windows paths are untouched; >= 240 UTF-16 paths gain `\\?\` or `\\?\UNC\`.
    assert_eq!(
        format_windows_extended_path(r"C:\Users\Alice\Downloads\photo.jpg"),
        r"C:\Users\Alice\Downloads\photo.jpg"
    );
    let long_drive = format!(r"C:\Users\Alice\{}\photo.jpg", "目录\\".repeat(85));
    let extended = format_windows_extended_path(&long_drive);
    assert!(extended.starts_with(r"\\?\C:\Users\Alice\"));
    assert_eq!(format_windows_extended_path(&extended), extended);

    let long_unc = format!(r"\\fileserver\share\{}\photo.jpg", "中文目录\\".repeat(55));
    let extended_unc = format_windows_extended_path(&long_unc);
    assert!(extended_unc.starts_with(r"\\?\UNC\fileserver\share\"));
}

#[test]
fn windows_reparse_tags_allow_onedrive_and_reject_symlinks_and_junctions() {
    // OneDrive / Windows Cloud Files tags must be allowed.
    for offset in 0u32..=0xF {
        let cloud_tag = IO_REPARSE_TAG_CLOUD | (offset << 12);
        assert!(is_windows_cloud_reparse_tag(cloud_tag));
        assert!(!is_disallowed_windows_reparse_tag(cloud_tag));
    }
    assert!(is_windows_cloud_reparse_tag(IO_REPARSE_TAG_ONEDRIVE));
    assert!(!is_disallowed_windows_reparse_tag(IO_REPARSE_TAG_ONEDRIVE));

    // Symlinks, mount points / junctions, and unknown tags MUST be rejected (fail closed).
    for bad in [
        IO_REPARSE_TAG_SYMLINK,
        IO_REPARSE_TAG_MOUNT_POINT,
        0x8000_001B, // AppExecLink
        0xA000_001D, // LX symlink
        0x1234_5678, // Unknown
    ] {
        assert!(!is_windows_cloud_reparse_tag(bad));
        assert!(is_disallowed_windows_reparse_tag(bad));
    }

    // Non-ADS filesystem Win32 error codes trigger graceful fallback; access denied / disk full do not.
    for non_ads in [1, 50, 123, 282] {
        assert!(is_ads_unsupported_win32_error(non_ads));
    }
    for fatal in [5, 32, 112] {
        assert!(!is_ads_unsupported_win32_error(fatal));
    }

    // Default /Ask timeout upgraded from 15s to 60s.
    assert_eq!(DEFAULT_ASK_TIMEOUT, Duration::from_secs(60));
}
