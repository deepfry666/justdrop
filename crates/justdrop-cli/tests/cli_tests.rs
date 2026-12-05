//! End-to-end CLI integration tests invoking the compiled `justdrop` binary
//! and verifying M1 acceptance workflows without physical Wi-Fi hardware.

use justdrop_cli::commands::receive::VerifyingMotwWriter;
use justdrop_core::{AirDropConfig, AirDropEngine, EngineEvent, MotwWriter, VisibilityMode};
use serde_json::Value;
use std::fs;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

fn justdrop_bin() -> &'static str {
    env!("CARGO_BIN_EXE_justdrop")
}

fn run_justdrop(args: &[&str]) -> Output {
    Command::new(justdrop_bin())
        .args(args)
        .output()
        .expect("failed to execute justdrop binary")
}

fn assert_success_stdout(output: &Output, context: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "{context} failed with status {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    stdout
}

#[test]
fn diag_mock_tier1_zh_cn_renders_bilingual_verdict_and_tables() {
    let out = run_justdrop(&["diag", "--mock-tier", "1", "--lang", "zh-CN"]);
    let stdout = assert_success_stdout(&out, "justdrop diag --mock-tier 1 --lang zh-CN");

    assert!(
        stdout.contains("完全就绪"),
        "expected zh-CN Ready badge:\n{stdout}"
    );
    assert!(
        stdout.contains("2357"),
        "expected RTL8812BU HWID in adapter table:\n{stdout}"
    );
    assert!(
        stdout.contains("蓝牙 LE 能力"),
        "expected BLE section:\n{stdout}"
    );
    assert!(
        stdout.contains("发生了什么"),
        "expected 3-part guidance:\n{stdout}"
    );
    assert!(
        stdout.contains("建议下一步"),
        "expected actionable next steps:\n{stdout}"
    );
}

#[test]
fn diag_mock_tier4_en_us_json_reports_needs_compatible_adapter() {
    let out = run_justdrop(&["diag", "--mock-tier", "4", "--lang", "en-US", "--json"]);
    let stdout = assert_success_stdout(&out, "justdrop diag --mock-tier 4 --lang en-US --json");

    let json: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON output: {e}\n{stdout}"));
    assert_eq!(json["locale"], "en-US");
    assert_eq!(json["verdict"], "needs_compatible_adapter");
    assert_eq!(json["best_tier"], "tier4");
    assert!(
        json["verdict_badge"]
            .as_str()
            .is_some_and(|s| s.contains("Compatible Wireless Adapter Required")),
        "unexpected verdict_badge: {}",
        json["verdict_badge"]
    );
    assert!(
        json["recommended_usb_specs"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected recommended Tier 1 USB specs for Tier 4 host"
    );
    assert!(
        json["guidance"].as_array().is_some_and(|a| !a.is_empty()),
        "expected 3-part guidance items"
    );
}

#[test]
fn diag_mock_tiers_2_and_3_json_classify_correctly() {
    let out2 = run_justdrop(&["diag", "--mock-tier", "2", "--lang", "en-US", "--json"]);
    let j2: Value = serde_json::from_str(&assert_success_stdout(&out2, "diag --mock-tier 2"))
        .expect("valid JSON");
    assert_eq!(j2["best_tier"], "tier2");

    let out3 = run_justdrop(&["diag", "--mock-tier", "3", "--lang", "en-US", "--json"]);
    let j3: Value = serde_json::from_str(&assert_success_stdout(&out3, "diag --mock-tier 3"))
        .expect("valid JSON");
    assert_eq!(j3["best_tier"], "tier3");
}

#[test]
fn diag_mock_tier1_export_redacted_writes_bundle_with_zero_pii_leaks() {
    let export_dir = tempfile::tempdir().expect("create temp export dir");
    let dir_str = export_dir.path().to_str().expect("utf-8 temp path");

    let out = run_justdrop(&[
        "diag",
        "--mock-tier",
        "1",
        "--lang",
        "en-US",
        "--export-redacted",
        dir_str,
    ]);
    let stdout = assert_success_stdout(&out, "diag --mock-tier 1 --export-redacted");
    assert!(
        stdout.contains("Leak Check:   PASS"),
        "expected leak check confirmation:\n{stdout}"
    );

    let json_path = export_dir.path().join("diagnostic-report.json");
    let md_path = export_dir.path().join("diagnostic-summary.md");
    let log_path = export_dir.path().join("error-log-redacted.txt");

    assert!(json_path.is_file(), "diagnostic-report.json missing");
    assert!(md_path.is_file(), "diagnostic-summary.md missing");
    assert!(log_path.is_file(), "error-log-redacted.txt missing");

    let json_text = fs::read_to_string(&json_path).expect("read diagnostic-report.json");
    let md_text = fs::read_to_string(&md_path).expect("read diagnostic-summary.md");
    let log_text = fs::read_to_string(&log_path).expect("read error-log-redacted.txt");

    // Validate JSON parses cleanly and carries numeric [TAG-N] redaction placeholders.
    let parsed: Value = serde_json::from_str(&json_text).expect("valid redacted JSON");
    assert_eq!(parsed["verdict"], "ready");
    assert_eq!(parsed["host"]["hostname"], "[HOST-1]");
    assert_eq!(parsed["host"]["username"], "[USER-1]");

    // Confirm ZERO raw PII leaked across ALL 3 exported files.
    let forbidden_raw_pii = [
        "aa:bb:cc:dd:ee:01",
        "192.168.1.50",
        "fe80::1122:3344:5566:7788",
        "workstation-dev",
        "alice",
        "studiowifi-5g",
        "img_0049.heic",
    ];
    for (name, content) in [
        ("diagnostic-report.json", &json_text),
        ("diagnostic-summary.md", &md_text),
        ("error-log-redacted.txt", &log_text),
    ] {
        let lower = content.to_ascii_lowercase();
        for secret in forbidden_raw_pii {
            assert!(
                !lower.contains(secret),
                "raw PII '{secret}' leaked into {name}:\n{content}"
            );
        }
    }

    assert!(
        log_text.contains("[MAC-1]") && log_text.contains("[USER-1]"),
        "expected pseudonymized tags in error-log-redacted.txt:\n{log_text}"
    );
}

#[test]
fn radio_probe_mock_json_lists_tier1_chipsets_and_modeswitch() {
    let out = run_justdrop(&["radio-probe", "--mock", "--json"]);
    let stdout = assert_success_stdout(&out, "justdrop radio-probe --mock --json");

    let json: Value = serde_json::from_str(&stdout).expect("valid radio-probe JSON");
    assert_eq!(json["mock_mode"], true);
    let adapters = json["adapters"].as_array().expect("adapters array");
    assert_eq!(adapters.len(), 3);

    let rtw89 = adapters
        .iter()
        .find(|a| a["chipset_name"] == "RTL8912AU")
        .expect("RTL8912AU missing");
    assert_eq!(rtw89["vid_pid"], "0BDA:8912");
    assert_eq!(rtw89["needs_modeswitch"], false);
    assert_eq!(rtw89["capabilities"]["supports_he"], true);

    let rtw88 = adapters
        .iter()
        .find(|a| a["chipset_name"] == "RTL8812BU")
        .expect("RTL8812BU missing");
    assert_eq!(rtw88["vid_pid"], "0BDA:B812");
    assert_eq!(rtw88["needs_modeswitch"], false);
    assert_eq!(rtw88["capabilities"]["supports_vht"], true);

    let cdrom = adapters
        .iter()
        .find(|a| a["vid_pid"] == "0BDA:1A2B")
        .expect("pre-modeswitch 0BDA:1A2B missing");
    assert_eq!(cdrom["needs_modeswitch"], true);
    assert_eq!(cdrom["ready_radio"], false);

    // Also verify Tier 2 PCIe Realtek adapters (RTL8852CE / RTL8922AE) are reported.
    let pcie = json["pcie_adapters"]
        .as_array()
        .expect("pcie_adapters array");
    assert_eq!(pcie.len(), 2);
    let rtl8852ce = pcie
        .iter()
        .find(|a| a["chipset_name"] == "RTL8852CE")
        .expect("RTL8852CE missing from radio-probe");
    assert_eq!(rtl8852ce["pci_id"], "10EC:C852");
    assert_eq!(rtl8852ce["capabilities"]["supports_he"], true);

    let rtl8922ae = pcie
        .iter()
        .find(|a| a["chipset_name"] == "RTL8922AE")
        .expect("RTL8922AE missing from radio-probe");
    assert_eq!(rtl8922ae["pci_id"], "10EC:8922");
    assert_eq!(rtl8922ae["wifi_generation"], "Wi-Fi 7");
}

#[test]
fn loopback_test_json_passes_awdl_and_airdrop_with_motw_and_sha256() {
    let save_dir = tempfile::tempdir().expect("create loopback save dir");
    let save_str = save_dir.path().to_str().expect("utf-8 save dir");

    let out = run_justdrop(&[
        "loopback-test",
        "--save-dir",
        save_str,
        "--size-kb",
        "64",
        "--json",
    ]);
    let stdout = assert_success_stdout(&out, "justdrop loopback-test --json");

    let json: Value = serde_json::from_str(&stdout).expect("valid loopback-test JSON");
    assert_eq!(json["passed"], true, "loopback-test failed:\n{stdout}");

    // Part A: AWDL over MockAirMedium
    assert_eq!(json["awdl"]["passed"], true);
    assert!(
        json["awdl"]["air_frames_exchanged"]
            .as_u64()
            .is_some_and(|n| n > 0),
        "expected non-zero 802.11 frames across MockAirMedium"
    );
    assert_eq!(json["awdl"]["ipv6_a_to_b_ok"], true);
    assert_eq!(json["awdl"]["ipv6_b_to_a_ok"], true);

    // Part B: AirDrop over IPv6 loopback [::1]
    assert_eq!(json["airdrop"]["passed"], true);
    assert_eq!(json["airdrop"]["discover_ok"], true);
    assert!(
        json["airdrop"]["live_photo_pairs_detected"]
            .as_u64()
            .is_some_and(|n| n >= 1),
        "expected Live Photo pair (.HEIC + .MOV) detected"
    );
    assert_eq!(json["airdrop"]["all_sha256_matched"], true);
    assert_eq!(json["airdrop"]["all_motw_stamped"], true);
    assert_eq!(
        json["airdrop"]["files"].as_array().map(Vec::len),
        Some(5),
        "expected 5 verified files (HEIC, MOV, readme.txt, sample.jpg, payload_64kb.bin)"
    );

    // Verify committed files actually exist on disk inside --save-dir.
    assert!(save_dir.path().join("IMG_0049.HEIC").is_file());
    assert!(save_dir.path().join("IMG_0049.MOV").is_file());
    assert!(save_dir.path().join("JustDropAlbum/readme.txt").is_file());
    assert!(
        save_dir
            .path()
            .join("JustDropAlbum/nested/sample.jpg")
            .is_file()
    );
    assert!(save_dir.path().join("payload_64kb.bin").is_file());
}

#[test]
fn restore_wifi_dry_run_json_and_bilingual_text() {
    let out = run_justdrop(&["restore-wifi", "--dry-run", "--json"]);
    let stdout = assert_success_stdout(&out, "justdrop restore-wifi --dry-run --json");

    let json: Value = serde_json::from_str(&stdout).expect("valid restore-wifi JSON");
    assert_eq!(json["dry_run"], true);
    assert_eq!(json["report"]["triggered_by"], "manual_request");
    assert!(
        json["report"]["summary_en"]
            .as_str()
            .is_some_and(|s| s.contains("Wi-Fi recovery completed")),
        "unexpected summary_en: {}",
        json["report"]["summary_en"]
    );
    assert!(
        json["report"]["summary_zh"]
            .as_str()
            .is_some_and(|s| s.contains("Wi-Fi 恢复已完成")),
        "unexpected summary_zh: {}",
        json["report"]["summary_zh"]
    );

    let out_zh = run_justdrop(&["restore-wifi", "--dry-run", "--lang", "zh-CN"]);
    let stdout_zh = assert_success_stdout(&out_zh, "justdrop restore-wifi --dry-run --lang zh-CN");
    assert!(stdout_zh.contains("预演模式"));
}

#[test]
fn service_status_handles_offline_service_cleanly_in_json_and_bilingual_text() {
    let out = run_justdrop(&["service-status", "--json"]);
    let stdout = assert_success_stdout(&out, "justdrop service-status --json");
    let json: Value = serde_json::from_str(&stdout).expect("valid service-status JSON");
    assert_eq!(json["pipe_path"], r"\\.\pipe\JustDrop.Control.v1");

    let out_en = run_justdrop(&["service-status", "--lang", "en-US"]);
    let stdout_en = assert_success_stdout(&out_en, "justdrop service-status --lang en-US");
    assert!(stdout_en.contains(r"\\.\pipe\JustDrop.Control.v1"));
    if json["running"] == false {
        assert!(stdout_en.contains("What happened:"));
        assert!(stdout_en.contains("Why:"));
        assert!(stdout_en.contains("How to fix:"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_subcommand_delivers_live_photo_pair_to_live_airdrop_receiver() {
    let rx_dir = tempfile::tempdir().expect("create receiver dir");
    let src_dir = tempfile::tempdir().expect("create source dir");

    let heic_src = src_dir.path().join("IMG_7777.HEIC");
    let mov_src = src_dir.path().join("IMG_7777.MOV");
    fs::write(&heic_src, vec![0xABu8; 32 * 1024]).expect("write HEIC");
    fs::write(&mov_src, vec![0xCDu8; 48 * 1024]).expect("write MOV");

    let motw = Arc::new(VerifyingMotwWriter::new());
    let mut rx_cfg = AirDropConfig::new(
        "CLI Send Test Receiver",
        rx_dir.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    rx_cfg.visibility = VisibilityMode::everyone_default();

    let (receiver, mut rx_events) =
        AirDropEngine::start(rx_cfg, Arc::clone(&motw) as Arc<dyn MotwWriter>)
            .await
            .expect("start AirDrop receiver");
    let target = receiver.local_addr().to_string();

    let recv_task = tokio::spawn(async move {
        let mut received = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_secs(10), rx_events.recv()).await
            else {
                break;
            };
            match ev {
                EngineEvent::IncomingOffer(offer) => offer.accept(),
                EngineEvent::TransferReceived(tr) => {
                    received = Some(tr);
                    break;
                }
                _ => {}
            }
        }
        received
    });

    let heic_arg = heic_src.to_string_lossy().to_string();
    let mov_arg = mov_src.to_string_lossy().to_string();
    let send_output = tokio::task::spawn_blocking(move || {
        run_justdrop(&[
            "send",
            &heic_arg,
            &mov_arg,
            "--to",
            &target,
            "--name",
            "CLI Test Sender",
        ])
    })
    .await
    .expect("spawn_blocking send");

    let stdout = assert_success_stdout(&send_output, "justdrop send Live Photo pair");
    assert!(stdout.contains("CLI Send Test Receiver"));
    assert!(stdout.contains("Delivered"));
    assert!(stdout.contains("IMG_7777"));

    let transfer = recv_task
        .await
        .expect("recv task join")
        .expect("expected TransferReceived");
    assert_eq!(transfer.committed_files.len(), 2);
    assert_eq!(transfer.live_photo_pairs.len(), 1);
    for committed in &transfer.committed_files {
        assert!(motw.was_stamped_zone3(committed));
    }

    receiver.shutdown();
}

#[test]
fn identity_status_json_and_bilingual_output() {
    let out = run_justdrop(&["identity-status", "--json"]);
    let stdout = assert_success_stdout(&out, "justdrop identity-status --json");
    let json: Value = serde_json::from_str(&stdout).expect("valid identity-status JSON");
    assert!(json["store_backend"].as_str().is_some());
    assert!(json["status"].is_string() || json["status"].is_object());

    let out_en = run_justdrop(&["identity-status", "--lang", "en-US"]);
    let stdout_en = assert_success_stdout(&out_en, "justdrop identity-status --lang en-US");
    assert!(stdout_en.contains("Apple ID / Contacts Only Identity Status"));
}

#[test]
fn check_update_evaluates_channels_manifest_and_sha256_verification() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let payload = b"JustDrop-Setup-0.9.0-x64.exe-synthetic-installer-payload";
    let sha256 = justdrop_service::sha256_hex_bytes(payload);
    let artifact_path = tmp.path().join("JustDrop-Setup-0.9.0-x64.exe");
    fs::write(&artifact_path, payload).expect("write artifact");

    let preview_manifest_path = tmp.path().join("preview-manifest.json");
    let preview_manifest = serde_json::json!({
        "schema_version": 1,
        "version": "0.9.0-beta.1",
        "channel": "preview",
        "published_at_utc": "2026-12-06T00:00:00Z",
        "download_url": "https://github.com/deepfry666/justdrop/releases/download/v0.9.0-beta.1/JustDrop-Setup-0.9.0-x64.exe",
        "sha256": sha256,
        "size_bytes": payload.len(),
        "min_windows_build": 19041,
        "release_notes_en": "Preview build",
        "release_notes_zh": "预览版本",
        "mandatory": false
    });
    fs::write(
        &preview_manifest_path,
        serde_json::to_string_pretty(&preview_manifest).unwrap(),
    )
    .expect("write preview manifest");
    let manifest_str = preview_manifest_path.to_str().unwrap();
    let artifact_str = artifact_path.to_str().unwrap();

    // 1. Stable channel skips preview manifest.
    let out_stable = run_justdrop(&[
        "check-update",
        "--channel",
        "stable",
        "--manifest-file",
        manifest_str,
        "--json",
    ]);
    let json_stable: Value =
        serde_json::from_str(&assert_success_stdout(&out_stable, "check-update stable")).unwrap();
    assert_eq!(json_stable["channel"], "stable");
    assert_eq!(json_stable["update_available"], false);

    // 2. Preview channel accepts preview manifest and passes SHA-256 artifact verification.
    let out_preview = run_justdrop(&[
        "check-update",
        "--channel",
        "preview",
        "--manifest-file",
        manifest_str,
        "--verify-artifact",
        artifact_str,
        "--json",
    ]);
    let json_preview: Value =
        serde_json::from_str(&assert_success_stdout(&out_preview, "check-update preview")).unwrap();
    assert_eq!(json_preview["channel"], "preview");
    assert_eq!(json_preview["update_available"], true);
    assert_eq!(json_preview["latest_version"], "0.9.0-beta.1");
    assert_eq!(json_preview["verified_artifact"]["verified_sha256"], sha256);

    // 3. Tampered artifact MUST fail check-update with non-zero exit code.
    let mut tampered = payload.to_vec();
    tampered[0] ^= 0xFF;
    fs::write(&artifact_path, &tampered).expect("write tampered artifact");
    let out_bad = run_justdrop(&[
        "check-update",
        "--channel",
        "preview",
        "--manifest-file",
        manifest_str,
        "--verify-artifact",
        artifact_str,
        "--json",
    ]);
    assert!(
        !out_bad.status.success(),
        "tampered artifact must fail SHA-256 verification"
    );
}
