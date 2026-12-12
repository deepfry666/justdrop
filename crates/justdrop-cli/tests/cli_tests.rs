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

    // Also verify Tier 2 PCIe Realtek adapters (RTL8852CE / RTL8852BE / RTL8922AE) are reported.
    let pcie = json["pcie_adapters"]
        .as_array()
        .expect("pcie_adapters array");
    assert_eq!(pcie.len(), 3);
    assert_eq!(json["pcie_catalog_size"], 3);
    assert_eq!(json["experimental_pcie_catalog_size"], 1);
    let rtl8852ce = pcie
        .iter()
        .find(|a| a["chipset_name"] == "RTL8852CE")
        .expect("RTL8852CE missing from radio-probe");
    assert_eq!(rtl8852ce["pci_id"], "10EC:C852");
    assert_eq!(rtl8852ce["support_tier"], "hardware_verified");
    assert_eq!(rtl8852ce["experimental"], false);
    assert_eq!(rtl8852ce["capabilities"]["supports_he"], true);

    let rtl8852be = pcie
        .iter()
        .find(|a| a["chipset_name"] == "RTL8852BE")
        .expect("RTL8852BE missing from radio-probe");
    assert_eq!(rtl8852be["pci_id"], "10EC:B852");
    assert_eq!(rtl8852be["wifi_generation"], "Wi-Fi 6");
    assert_eq!(rtl8852be["support_tier"], "bringup_ready");
    assert_eq!(rtl8852be["experimental"], false);
    assert_eq!(rtl8852be["capabilities"]["supports_he"], true);
    assert_eq!(
        rtl8852be["capabilities"]["firmware_rel_path"],
        "rtw89/rtw8852b_fw-1.bin"
    );

    let rtl8922ae = pcie
        .iter()
        .find(|a| a["chipset_name"] == "RTL8922AE")
        .expect("RTL8922AE missing from radio-probe");
    assert_eq!(rtl8922ae["pci_id"], "10EC:8922");
    assert_eq!(rtl8922ae["wifi_generation"], "Wi-Fi 7");
    assert_eq!(rtl8922ae["support_tier"], "bringup_ready");
    assert_eq!(rtl8922ae["experimental"], false);
}

#[test]
fn radio_probe_mock_include_experimental_probes_rtl8821ae_capabilities() {
    let exp_flag = "--include-experimental";
    let out = run_justdrop(&["radio-probe", "--mock", exp_flag, "--json"]);
    let stdout = assert_success_stdout(&out, "radio-probe --mock --include-experimental --json");

    let json: Value = serde_json::from_str(&stdout).expect("valid radio-probe JSON");
    assert_eq!(json["mock_mode"], true);
    assert_eq!(json["pcie_catalog_size"], 3);
    assert_eq!(json["experimental_pcie_catalog_size"], 1);

    let pcie = json["pcie_adapters"]
        .as_array()
        .expect("pcie_adapters array");
    assert_eq!(pcie.len(), 4);

    let rtl8821ae = pcie
        .iter()
        .find(|a| a["chipset_name"] == "RTL8821AE")
        .expect("RTL8821AE missing from experimental radio-probe");
    assert_eq!(rtl8821ae["pci_id"], "10EC:8821");
    assert_eq!(rtl8821ae["wifi_generation"], "Wi-Fi 5");
    assert_eq!(rtl8821ae["support_tier"], "bringup_ready");
    assert_eq!(rtl8821ae["experimental"], true);

    let caps = &rtl8821ae["capabilities"];
    assert_eq!(caps["family"], "rtwn");
    assert_eq!(caps["tx_desc_size"], 64);
    assert_eq!(caps["rx_desc_size"], 32);
    assert_eq!(caps["supports_ht"], true);
    assert_eq!(caps["supports_vht"], true);
    assert_eq!(caps["supports_he"], false);
    assert_eq!(caps["max_bandwidth"], "80mhz");
    assert_eq!(caps["awdl_channels"], serde_json::json!([6, 44, 149]));
    assert_eq!(caps["firmware_rel_path"], "rtlwifi/rtl8821aefw_29.bin");

    let fw = &rtl8821ae["firmware_status"];
    assert_eq!(fw["chipset"], "RTL8821AE");
    assert_eq!(fw["relative_path"], "rtlwifi/rtl8821aefw_29.bin");

    let out_human = run_justdrop(&["radio-probe", "--mock", exp_flag]);
    let human = assert_success_stdout(&out_human, "radio-probe --mock --include-experimental");
    assert!(human.contains("RTL8821AE"), "missing RTL8821AE:\n{human}");
    assert!(human.contains("10EC:8821"), "missing 10EC:8821:\n{human}");
    assert!(
        human.contains("Tier3-exp/bringup_ready"),
        "missing experimental tier badge:\n{human}"
    );
    assert!(
        human.contains("family=rtwn desc=(64B TX/32B RX)"),
        "missing rtwn descriptor metadata:\n{human}"
    );
    assert!(
        human.contains("rtlwifi/rtl8821aefw_29.bin"),
        "missing RTL8821AE firmware path:\n{human}"
    );
}

#[test]
fn diag_allow_experimental_tier3_flag_parses_and_enables_tier3_readiness() {
    use clap::Parser;
    use justdrop_cli::{Cli, Command};

    let cli_default = Cli::try_parse_from(["justdrop", "diag"]).expect("parse default diag");
    match cli_default.command {
        Command::Diag(args) => assert!(!args.allow_experimental_tier3),
        other => panic!("expected Command::Diag, got {other:?}"),
    }

    let cli_exp = Cli::try_parse_from(["justdrop", "diag", "--allow-experimental-tier3"])
        .expect("parse tier3 flag");
    match cli_exp.command {
        Command::Diag(args) => assert!(args.allow_experimental_tier3),
        other => panic!("expected Command::Diag, got {other:?}"),
    }

    // Without --allow-experimental-tier3, implemented Tier 3 reports experimental_available.
    let out3 = run_justdrop(&["diag", "--mock-tier", "3", "--lang", "en-US", "--json"]);
    let j3: Value = serde_json::from_str(&assert_success_stdout(&out3, "diag --mock-tier 3"))
        .expect("valid JSON");
    assert_eq!(j3["best_tier"], "tier3");
    assert_eq!(j3["verdict"], "experimental_available");

    // With --allow-experimental-tier3, Tier 3 opts into ready verdict.
    let out3_exp = run_justdrop(&[
        "diag",
        "--mock-tier",
        "3",
        "--allow-experimental-tier3",
        "--lang",
        "en-US",
        "--json",
    ]);
    let stdout3_exp = assert_success_stdout(&out3_exp, "diag --mock-tier 3 experimental");
    let j3_exp: Value = serde_json::from_str(&stdout3_exp).expect("valid JSON");
    assert_eq!(j3_exp["best_tier"], "tier3");
    assert_eq!(j3_exp["verdict"], "ready");

    // Tier 4 unsupported hardware remains needs_compatible_adapter even with the flag.
    let out4_exp = run_justdrop(&[
        "diag",
        "--mock-tier",
        "4",
        "--allow-experimental-tier3",
        "--lang",
        "en-US",
        "--json",
    ]);
    let stdout4_exp = assert_success_stdout(&out4_exp, "diag --mock-tier 4 experimental");
    let j4_exp: Value = serde_json::from_str(&stdout4_exp).expect("valid JSON");
    assert_eq!(j4_exp["best_tier"], "tier4");
    assert_eq!(j4_exp["verdict"], "needs_compatible_adapter");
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

#[test]
fn bench_loopback_multi_size_json_and_telemetry_log_summarizer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("radio-service.log");
    let sample_logs = concat!(
        "\x1b[32m2026-12-07T01:00:01Z INFO\x1b[0m opened Rtw89PcieDriver chip=RTL8852CE vendor_id=0x10ec device_id=0xc852 batch_ioctl=true rate_mode=Auto ampdu_enabled=true\n",
        "2026-12-07T01:00:02Z INFO AWDL A-MSDU override amsdu=true\n",
        "2026-12-07T01:00:05Z INFO PCIe radio telemetry tx_be_ok=100 tx_mgmt_ok=10 tx_ring_full=1 tx_wp_stale_reclaimed=0 rpq_tx_done=98 rpq_tx_fail=2 rx_ok=120\n",
        "2026-12-07T01:00:08Z INFO ADDBA negotiated BA_CAM ampdu_num=64 rate_rung=11 bw=80 VHT80 2SS MCS9 rssi_dbm=-46\n",
        "2026-12-07T01:00:10Z WARN force-reclaimed stale unreleased PCIe TX WP slot after RPQ timeout ch_dma=0 reclaimed_seq=7 stale_ms=500\n",
        "2026-12-07T01:00:15Z INFO PCIe radio telemetry tx_be_ok=600 tx_mgmt_ok=22 tx_ring_full=4 tx_wp_stale_reclaimed=1 rpq_tx_done=590 rpq_tx_fail=10 rx_ok=540\n",
        "2026-12-07T01:00:16Z INFO starting outbound AirDrop file transfer transfer_id=1 target=[fe80::1%12]:8771 bytes=1048576\n",
        "2026-12-07T01:00:17Z INFO outbound AirDrop transfer delivered transfer_id=1 target=[fe80::1%12]:8771 bytes=1048576\n",
    );
    fs::write(&log_path, sample_logs).expect("write synthetic telemetry log");
    let log_str = log_path.to_str().unwrap();

    let out = run_justdrop(&[
        "bench",
        "--mode",
        "loopback",
        "--sizes",
        "64K,256K",
        "--repeat",
        "2",
        "--log-path",
        log_str,
        "--json",
    ]);
    let stdout = assert_success_stdout(&out, "justdrop bench --mode loopback --json");
    let json: Value = serde_json::from_str(&stdout).expect("valid bench JSON");

    assert_eq!(json["mode"], "loopback");
    assert_eq!(json["passed"], true);
    assert_eq!(json["awdl_mock"]["passed"], true);

    let sizes = json["sizes"].as_array().expect("sizes array");
    assert_eq!(sizes.len(), 2);
    assert_eq!(sizes[0]["size_label"], "64K");
    assert_eq!(sizes[0]["size_bytes"], 64 * 1024);
    assert_eq!(sizes[0]["succeeded"], 2);
    assert_eq!(sizes[0]["failed"], 0);
    assert!(sizes[0]["avg_mb_s"].as_f64().unwrap_or(0.0) > 0.0);
    let min0 = sizes[0]["min_mb_s"].as_f64().unwrap();
    let p50_0 = sizes[0]["p50_mb_s"].as_f64().unwrap();
    let p95_0 = sizes[0]["p95_mb_s"].as_f64().unwrap();
    let max0 = sizes[0]["max_mb_s"].as_f64().unwrap();
    assert!(
        min0 <= p50_0 && p50_0 <= p95_0 && p95_0 <= max0,
        "expected min <= p50 <= p95 <= max, got {min0} / {p50_0} / {p95_0} / {max0}"
    );
    assert!(
        sizes[0]["min_elapsed_ms"].as_u64().unwrap()
            <= sizes[0]["p50_elapsed_ms"].as_u64().unwrap()
    );
    assert!(
        sizes[0]["p50_elapsed_ms"].as_u64().unwrap()
            <= sizes[0]["p95_elapsed_ms"].as_u64().unwrap()
    );

    assert_eq!(sizes[1]["size_label"], "256K");
    assert_eq!(sizes[1]["succeeded"], 2);
    for run in sizes[1]["runs"].as_array().unwrap() {
        assert_eq!(run["ok"], true);
        assert_eq!(run["sha256_verified"], true);
    }

    // Verify parsed radio/service telemetry summary.
    let tel = &json["telemetry"];
    assert_eq!(tel["scope"], "recent_tail");
    assert_eq!(tel["telemetry_samples"], 2);
    assert_eq!(tel["counters"]["tx_be_ok"], 600);
    assert_eq!(tel["counters"]["delta_tx_be_ok"], 500);
    assert_eq!(tel["counters"]["rpq_tx_fail"], 10);
    assert_eq!(tel["counters"]["delta_rpq_tx_fail"], 8);
    assert_eq!(tel["counters"]["tx_wp_stale_reclaimed"], 1);
    assert_eq!(tel["counters"]["delta_tx_wp_stale_reclaimed"], 1);
    assert_eq!(tel["counters"]["stale_reclaim_warn_events"], 1);
    assert_eq!(tel["rate_ampdu"]["chip"], "RTL8852CE");
    assert_eq!(tel["rate_ampdu"]["rate_mode"], "Auto");
    assert_eq!(tel["rate_ampdu"]["ampdu_enabled"], true);
    assert_eq!(tel["rate_ampdu"]["amsdu_enabled"], true);
    assert_eq!(tel["rate_ampdu"]["peak_rung"], 11);
    assert!(
        tel["rate_ampdu"]["peak_rate_label"]
            .as_str()
            .is_some_and(|s| s.contains("VHT80 2SS MCS9"))
    );
    assert_eq!(tel["rate_ampdu"]["max_ampdu_agg"], 64);
    assert_eq!(tel["rate_ampdu"]["rssi_dbm_last"], -46);
    assert_eq!(tel["outbound_started"], 1);
    assert_eq!(tel["outbound_delivered"], 1);

    // Human-readable output smoke check.
    let out_human = run_justdrop(&[
        "bench",
        "--mode",
        "loopback",
        "--sizes",
        "32K",
        "--repeat",
        "1",
        "--log-path",
        log_str,
    ]);
    let human = assert_success_stdout(&out_human, "justdrop bench human");
    assert!(human.contains("JustDrop AirDrop Benchmark [LOOPBACK"));
    assert!(human.contains("rpq_tx_fail=10"));
    assert!(human.contains("tx_wp_stale_reclaimed=1"));
    assert!(human.contains("VHT80 2SS MCS9"));
}

#[test]
fn bench_and_control_cli_validate_arguments_before_transport() {
    // Missing --peer in live mode.
    let out_no_peer = run_justdrop(&["bench", "--mode", "live"]);
    assert!(!out_no_peer.status.success());

    // Invalid payload size.
    let out_bad_size = run_justdrop(&["bench", "--mode", "loopback", "--sizes", "0M"]);
    assert!(!out_bad_size.status.success());

    // Invalid URL schemes rejected before opening pipe.
    let out_js_url = run_justdrop(&["send-url", "--to", "[::1]:8771", "javascript:alert(1)"]);
    assert!(!out_js_url.status.success());

    let out_file_url = run_justdrop(&[
        "send-url",
        "--to",
        "[::1]:8771",
        "file:///C:/Windows/win.ini",
    ]);
    assert!(!out_file_url.status.success());

    // Backslash & BiDi override characters rejected before opening pipe.
    let out_bs_url = run_justdrop(&["send-url", "--to", "[::1]:8771", r"https://\\evil.com"]);
    assert!(!out_bs_url.status.success());

    let out_bidi_name = run_justdrop(&["set-device-name", "PC\u{202E}txt"]);
    assert!(!out_bidi_name.status.success());

    // Blank device name rejected.
    let out_blank_name = run_justdrop(&["set-device-name", "   "]);
    assert!(!out_blank_name.status.success());

    // Out-of-range auto-release idle timeout rejected by clap range parser (60..=3600).
    let out_bad_idle = run_justdrop(&["auto-release", "--enable", "--idle-secs", "10"]);
    assert!(!out_bad_idle.status.success());

    // Non-hex contact hash rejected.
    let out_bad_hex = run_justdrop(&["contacts", "remove", "not-valid-hex!"]);
    assert!(!out_bad_hex.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bench_live_mode_over_duplex_rpc_measures_throughput_and_run_window_logs() {
    use justdrop_cli::commands::bench::{BenchArgs, BenchMode, run_live_with_session};
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_service::{
        CONTROL_PIPE_PATH, ControlRpcResponse, SendFilesResult, SequencedServiceEvent,
        ServiceEvent, WaitEventsResult, serve_rpc_stream,
    };
    use std::io::Write as _;
    use std::sync::Mutex;

    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("justdrop-service.log");
    fs::write(
        &log_path,
        "2026-12-07T00:00:01Z INFO PCIe radio telemetry tx_be_ok=10 tx_mgmt_ok=2 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=10 rpq_tx_fail=0 rx_ok=10\n",
    )
    .expect("write initial log");

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let log_path_srv = log_path.clone();

    #[derive(Default)]
    struct MockState {
        next_tid: u64,
        next_seq: u64,
        pending_events: Vec<SequencedServiceEvent>,
    }
    let state = Arc::new(Mutex::new(MockState::default()));
    let state_srv = Arc::clone(&state);

    let server_task = tokio::spawn(async move {
        serve_rpc_stream(server_stream, move |req| {
            let state = Arc::clone(&state_srv);
            let log_path = log_path_srv.clone();
            async move {
                match req.method.as_str() {
                    "GetStatus" => ControlRpcResponse::ok(
                        req.id,
                        &serde_json::json!({
                            "log_file_path": log_path,
                        }),
                    ),
                    "SendFiles" => {
                        let target = req.params["target"].as_str().unwrap_or("").to_string();
                        let path_str = req.params["paths"][0].as_str().unwrap();
                        let size = fs::metadata(path_str).expect("temp bench file exists").len();

                        // Append fresh radio telemetry lines during the transfer window.
                        let mut f = fs::OpenOptions::new()
                            .append(true)
                            .open(&log_path)
                            .expect("append log");
                        let _ = writeln!(
                            f,
                            "2026-12-07T01:05:00Z INFO PCIe radio telemetry tx_be_ok=200 tx_mgmt_ok=5 tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=199 rpq_tx_fail=1 rx_ok=180"
                        );
                        let _ = writeln!(
                            f,
                            "2026-12-07T01:05:01Z INFO ADDBA active VHT80 rate_rung=10 ampdu_num=64 rssi_dbm=-49"
                        );

                        let mut g = state.lock().unwrap();
                        g.next_tid += 1;
                        let tid = g.next_tid;
                        g.next_seq += 1;
                        let s1 = g.next_seq;
                        g.pending_events.push(SequencedServiceEvent {
                            seq: s1,
                            event: ServiceEvent::TransferProgress {
                                transfer_id: tid,
                                bytes_transferred: size / 2,
                                total_bytes: size,
                            },
                        });
                        g.next_seq += 1;
                        let s2 = g.next_seq;
                        g.pending_events.push(SequencedServiceEvent {
                            seq: s2,
                            event: ServiceEvent::TransferCompleted {
                                transfer_id: tid,
                                committed_paths: vec![path_str.to_string()],
                                total_bytes: size,
                            },
                        });

                        ControlRpcResponse::ok(
                            req.id,
                            &SendFilesResult {
                                target,
                                outcome: justdrop_core::SendOutcome::Queued,
                                transfer_id: Some(tid),
                            },
                        )
                    }
                    "WaitEvents" => {
                        let since_seq = req.params["since_seq"].as_u64().unwrap_or(0);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let g = state.lock().unwrap();
                        let events: Vec<SequencedServiceEvent> = g
                            .pending_events
                            .iter()
                            .filter(|e| e.seq > since_seq)
                            .cloned()
                            .collect();
                        ControlRpcResponse::ok(
                            req.id,
                            &WaitEventsResult {
                                instance_id: "bench-mock-1".to_string(),
                                latest_seq: g.next_seq,
                                events,
                            },
                        )
                    }
                    other => ControlRpcResponse::err(
                        req.id,
                        &justdrop_service::ServiceError::MethodNotAllowed {
                            method: other.to_string(),
                        },
                    ),
                }
            }
        })
        .await
    });

    let mut session = RpcSession::new(client_stream);
    let args = BenchArgs {
        mode: BenchMode::Live,
        peer: Some("[fe80::1234%12]:8771".to_string()),
        sizes: Some("64K,128K".to_string()),
        repeat: 2,
        log_paths: vec![log_path],
        timeout_secs: 30,
        temp_dir: Some(tmp.path().to_path_buf()),
        pipe: CONTROL_PIPE_PATH.to_string(),
        json: true,
    };

    let report = run_live_with_session(&args, &mut session)
        .await
        .expect("live bench succeeds over duplex mock");
    drop(session);
    let _ = server_task.await;

    assert!(report.passed);
    assert_eq!(report.mode, BenchMode::Live);
    assert_eq!(report.peer, "[fe80::1234%12]:8771");
    assert_eq!(report.sizes.len(), 2);
    assert_eq!(report.sizes[0].succeeded, 2);
    assert_eq!(report.sizes[1].succeeded, 2);
    assert_eq!(report.total_bytes_transferred, (64 + 128) * 1024 * 2);
    // When `TransferProgress` and `TransferCompleted` arrive in the SAME `WaitEvents` poll batch,
    // `data_phase_mb_s` MUST be `None` rather than dividing by nanoseconds (~1,000,000 MB/s).
    assert!(
        report.sizes[0].avg_data_phase_mb_s.is_none(),
        "batched progress+completed in the same poll must not emit inflated data_phase_mb_s: {:?}",
        report.sizes[0].avg_data_phase_mb_s
    );
    for run in &report.sizes[0].runs {
        assert!(run.data_phase_mb_s.is_none());
    }

    let tel = report.telemetry.expect("telemetry summary present");
    assert_eq!(tel.scope, "run_window");
    assert_eq!(tel.counters.rpq_tx_fail, 1);
    assert_eq!(tel.counters.tx_wp_stale_reclaimed, 0);
    assert_eq!(tel.rate_ampdu.peak_rung, Some(10));
    assert_eq!(tel.rate_ampdu.max_ampdu_agg, Some(64));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_plane_rpc_subcommands_roundtrip_over_duplex_transport() {
    use justdrop_cli::LangArg;
    use justdrop_cli::commands::control::{
        AutoReleaseArgs, ContactKindArg, ContactsAction, ContactsArgs, SendUrlArgs,
        SetDeviceNameArgs, run_auto_release_with_session, run_contacts_with_session,
        run_send_url_with_session, run_set_device_name_with_session,
    };
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_service::{
        CONTROL_PIPE_PATH, ControlRpcResponse, SendFilesResult, SequencedServiceEvent,
        ServiceEvent, WaitEventsResult, serve_rpc_stream,
    };
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockControl {
        device_name: String,
        auto_release_enabled: bool,
        auto_release_idle_secs: u64,
        contacts: Vec<Value>,
        events: Vec<SequencedServiceEvent>,
    }

    let state = Arc::new(Mutex::new(MockControl {
        device_name: "JustDrop PC".to_string(),
        auto_release_enabled: false,
        auto_release_idle_secs: 300,
        contacts: Vec::new(),
        events: Vec::new(),
    }));
    let state_srv = Arc::clone(&state);

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        serve_rpc_stream(server_stream, move |req| {
            let state = Arc::clone(&state_srv);
            async move {
                let mut g = state.lock().unwrap();
                match req.method.as_str() {
                    "SetDeviceName" => {
                        let name = req.params["device_name"].as_str().unwrap().to_string();
                        g.device_name = name.clone();
                        ControlRpcResponse::ok(req.id, &serde_json::json!({ "device_name": name }))
                    }
                    "SendUrls" => {
                        let target = req.params["target"].as_str().unwrap().to_string();
                        let urls = req.params["urls"].as_array().unwrap();
                        assert_eq!(urls.len(), 2);
                        g.events.push(SequencedServiceEvent {
                            seq: 1,
                            event: ServiceEvent::TransferCompleted {
                                transfer_id: 42,
                                committed_paths: vec![],
                                total_bytes: 0,
                            },
                        });
                        ControlRpcResponse::ok(
                            req.id,
                            &SendFilesResult {
                                target,
                                outcome: justdrop_core::SendOutcome::Queued,
                                transfer_id: Some(42),
                            },
                        )
                    }
                    "WaitEvents" => {
                        let since_seq = req.params["since_seq"].as_u64().unwrap_or(0);
                        let events: Vec<_> = g
                            .events
                            .iter()
                            .filter(|e| e.seq > since_seq)
                            .cloned()
                            .collect();
                        let latest_seq = g.events.last().map_or(0, |e| e.seq);
                        ControlRpcResponse::ok(
                            req.id,
                            &WaitEventsResult {
                                instance_id: "ctl-mock".to_string(),
                                latest_seq,
                                events,
                            },
                        )
                    }
                    "SetAutoReleasePolicy" => {
                        let enabled = req.params["enabled"].as_bool().unwrap();
                        let idle = req.params["idle_secs"].as_u64().unwrap();
                        g.auto_release_enabled = enabled;
                        g.auto_release_idle_secs = idle;
                        ControlRpcResponse::ok(
                            req.id,
                            &serde_json::json!({ "enabled": enabled, "idle_secs": idle }),
                        )
                    }
                    "GetStatus" => ControlRpcResponse::ok(
                        req.id,
                        &serde_json::json!({
                            "device_name": g.device_name,
                            "auto_release_enabled": g.auto_release_enabled,
                            "auto_release_idle_secs": g.auto_release_idle_secs,
                        }),
                    ),
                    "AddContact" => {
                        let label = req.params["label"].as_str().unwrap().to_string();
                        let kind = req.params["kind"].as_str().unwrap().to_string();
                        let hash_hex = format!("{:064x}", g.contacts.len() + 1);
                        let entry = serde_json::json!({
                            "label": label,
                            "kind": kind,
                            "hash_hex": hash_hex,
                            "ble_short_hash_hex": "a1b2",
                        });
                        g.contacts.push(entry.clone());
                        ControlRpcResponse::ok(req.id, &entry)
                    }
                    "ListContacts" => ControlRpcResponse::ok(
                        req.id,
                        &serde_json::json!({
                            "contacts": g.contacts,
                            "own_devices": [{
                                "device_name": "Alex's iPhone",
                                "cert_fingerprint_sha256": "deadbeef0123456789abcdef",
                            }],
                        }),
                    ),
                    "RemoveContact" => {
                        let hash = req.params["hash_hex"].as_str().unwrap();
                        let before = g.contacts.len();
                        g.contacts.retain(|c| c["hash_hex"] != hash);
                        ControlRpcResponse::ok(
                            req.id,
                            &serde_json::json!({ "removed": g.contacts.len() < before, "hash_hex": hash }),
                        )
                    }
                    other => ControlRpcResponse::err(
                        req.id,
                        &justdrop_service::ServiceError::MethodNotAllowed {
                            method: other.to_string(),
                        },
                    ),
                }
            }
        })
        .await
    });

    let mut session = RpcSession::new(client_stream);

    // 1. SetDeviceName
    let dn_out = run_set_device_name_with_session(
        &SetDeviceNameArgs {
            name: "  Studio PC  ".to_string(),
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("SetDeviceName");
    let dn_json: Value = serde_json::from_str(&dn_out).unwrap();
    assert_eq!(dn_json["device_name"], "Studio PC");

    // 2. SendUrls (with --wait)
    let url_out = run_send_url_with_session(
        &SendUrlArgs {
            urls: vec![
                "https://apple.com".to_string(),
                "http://example.org/demo".to_string(),
            ],
            to: "[fe80::1%12]:8771".to_string(),
            wait: true,
            timeout_secs: 10,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("SendUrls");
    let url_json: Value = serde_json::from_str(&url_out).unwrap();
    assert_eq!(url_json["outcome"], "Delivered");
    assert_eq!(url_json["transfer_id"], 42);
    assert_eq!(url_json["waited"], true);

    // 3. SetAutoReleasePolicy + GetStatus query
    let ar_set = run_auto_release_with_session(
        &AutoReleaseArgs {
            enable: true,
            disable: false,
            enabled: None,
            idle_secs: Some(180),
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("SetAutoReleasePolicy");
    let ar_json: Value = serde_json::from_str(&ar_set).unwrap();
    assert_eq!(ar_json["enabled"], true);
    assert_eq!(ar_json["idle_secs"], 180);

    let ar_query = run_auto_release_with_session(
        &AutoReleaseArgs {
            enable: false,
            disable: false,
            enabled: None,
            idle_secs: None,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::ZhCn,
            json: false,
        },
        &mut session,
    )
    .await
    .expect("query auto-release status");
    assert!(ar_query.contains("已启用"));
    assert!(ar_query.contains("180s"));

    // 4. Contacts: add (inferred email + explicit phone), list, remove
    let add_email = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Add {
                label: "Alice".to_string(),
                identifier: "alice@icloud.com".to_string(),
                kind: None,
                country_code: None,
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("AddContact email");
    let email_json: Value = serde_json::from_str(&add_email).unwrap();
    assert_eq!(email_json["kind"], "email");
    let alice_hash = email_json["hash_hex"].as_str().unwrap().to_string();

    let _ = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Add {
                label: "Bob".to_string(),
                identifier: "+14155550199".to_string(),
                kind: Some(ContactKindArg::Phone),
                country_code: None,
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("AddContact phone");

    let listed = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::List,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("ListContacts");
    let listed_json: Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed_json["contacts"].as_array().unwrap().len(), 2);
    assert_eq!(listed_json["own_devices"].as_array().unwrap().len(), 1);

    let removed = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Remove {
                hash_hex: alice_hash,
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("RemoveContact");
    let rem_json: Value = serde_json::from_str(&removed).unwrap();
    assert_eq!(rem_json["removed"], true);

    // Removing a non-existent contact hash should clearly report "not found" in human mode.
    let missing_out = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Remove {
                hash_hex: "ffffffffffffffff".to_string(),
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: false,
        },
        &mut session,
    )
    .await
    .expect("RemoveContact missing");
    assert!(
        missing_out.contains("not found"),
        "expected 'not found' message, got: {missing_out}"
    );

    drop(session);
    let _ = server_task.await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bench_live_mode_computes_accurate_delta_data_phase_speed_across_polls() {
    use justdrop_cli::commands::bench::{BenchArgs, BenchMode, run_live_with_session};
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_service::{
        CONTROL_PIPE_PATH, ControlRpcResponse, SendFilesResult, SequencedServiceEvent,
        ServiceEvent, WaitEventsResult, serve_rpc_stream,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::tempdir().expect("tempdir");
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let poll_calls = Arc::new(AtomicUsize::new(0));
    let poll_srv = Arc::clone(&poll_calls);

    let server_task = tokio::spawn(async move {
        serve_rpc_stream(server_stream, move |req| {
            let poll_srv = Arc::clone(&poll_srv);
            async move {
                match req.method.as_str() {
                    "GetStatus" => ControlRpcResponse::ok(req.id, &serde_json::json!({})),
                    "SendFiles" => ControlRpcResponse::ok(
                        req.id,
                        &SendFilesResult {
                            target: req.params["target"].as_str().unwrap_or("").to_string(),
                            outcome: justdrop_core::SendOutcome::Queued,
                            transfer_id: Some(7),
                        },
                    ),
                    "WaitEvents" => {
                        let call_no = poll_srv.fetch_add(1, Ordering::SeqCst);
                        let total = 256 * 1024u64;
                        match call_no {
                            // 0: initial seq snapshot before SendFiles
                            0 => ControlRpcResponse::ok(
                                req.id,
                                &WaitEventsResult {
                                    instance_id: "multi-poll".into(),
                                    latest_seq: 0,
                                    events: vec![],
                                },
                            ),
                            // 1: intermediate progress (25% = 64 KiB)
                            1 => ControlRpcResponse::ok(
                                req.id,
                                &WaitEventsResult {
                                    instance_id: "multi-poll".into(),
                                    latest_seq: 1,
                                    events: vec![SequencedServiceEvent {
                                        seq: 1,
                                        event: ServiceEvent::TransferProgress {
                                            transfer_id: 7,
                                            bytes_transferred: 64 * 1024,
                                            total_bytes: total,
                                        },
                                    }],
                                },
                            ),
                            // 2: completion 40ms later (remaining 192 KiB / ~0.04s ~= 4.7 MB/s)
                            _ => {
                                tokio::time::sleep(Duration::from_millis(40)).await;
                                ControlRpcResponse::ok(
                                    req.id,
                                    &WaitEventsResult {
                                        instance_id: "multi-poll".into(),
                                        latest_seq: 2,
                                        events: vec![SequencedServiceEvent {
                                            seq: 2,
                                            event: ServiceEvent::TransferCompleted {
                                                transfer_id: 7,
                                                committed_paths: vec![],
                                                total_bytes: total,
                                            },
                                        }],
                                    },
                                )
                            }
                        }
                    }
                    other => ControlRpcResponse::err(
                        req.id,
                        &justdrop_service::ServiceError::MethodNotAllowed {
                            method: other.to_string(),
                        },
                    ),
                }
            }
        })
        .await
    });

    let mut session = RpcSession::new(client_stream);
    let args = BenchArgs {
        mode: BenchMode::Live,
        peer: Some("[fe80::1%12]:8771".to_string()),
        sizes: Some("256K".to_string()),
        repeat: 1,
        log_paths: vec![],
        timeout_secs: 10,
        temp_dir: Some(tmp.path().to_path_buf()),
        pipe: CONTROL_PIPE_PATH.to_string(),
        json: true,
    };
    let report = run_live_with_session(&args, &mut session)
        .await
        .expect("multi-poll live bench succeeds");
    drop(session);
    let _ = server_task.await;

    assert!(report.passed);
    let dp = report.sizes[0]
        .avg_data_phase_mb_s
        .expect("expected data_phase_mb_s across distinct polls >= 10ms");
    // Remaining 192 KiB (0.1875 MiB) over >= 40 ms must be well below 10 MiB/s (never inflated!).
    assert!(
        dp > 0.1 && dp < 10.0,
        "expected physically bounded delta data_phase_mb_s in (0.1, 10.0), got {dp}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_plane_cli_roundtrips_against_live_service_runtime() {
    use justdrop_cli::LangArg;
    use justdrop_cli::commands::control::{
        AutoReleaseArgs, ContactKindArg, ContactsAction, ContactsArgs, SendUrlArgs,
        SetDeviceNameArgs, run_auto_release_with_session, run_contacts_with_session,
        run_send_url_with_session, run_set_device_name_with_session,
    };
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_core::RecordingMotwWriter;
    use justdrop_diag::{
        BleCapabilities, HostMetadata, MockProbe, OsInfo, RawSystemSnapshot, SecurityEnvironment,
        TelemetrySnapshot,
    };
    use justdrop_identity::{InMemorySecretStore, encode_pem_block, unix_now};
    use justdrop_service::{
        CONTROL_PIPE_PATH, MockFirewallManager, MockRadioProcessController, ServiceConfig,
        ServiceRuntime, serve_rpc_stream,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;

    let snapshot = RawSystemSnapshot {
        collected_at_utc: "2026-12-07T00:00:00Z".into(),
        os: OsInfo {
            platform: "windows".into(),
            product_name: "Windows 11 Pro".into(),
            major: 10,
            minor: 0,
            build: 22631,
            display_version: Some("23H2".into()),
            arch: "x86_64".into(),
        },
        adapters: Vec::new(),
        ble: BleCapabilities {
            adapter_present: true,
            adapter_name: Some("Bluetooth".into()),
            is_low_energy_supported: true,
            is_peripheral_role_supported: true,
            is_advertisement_offload_supported: true,
            is_radio_on: true,
            bluetooth_service_running: Some(true),
            ..BleCapabilities::default()
        },
        conflicting_virtual_adapters: Vec::new(),
        security: SecurityEnvironment {
            is_elevated: false,
            se_lock_memory_privilege: false,
        },
        host: HostMetadata::default(),
        telemetry: TelemetrySnapshot::default(),
    };

    let runtime = ServiceRuntime::with_motw_and_identity(
        cfg,
        Arc::new(MockProbe::new(snapshot)),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Arc::new(RecordingMotwWriter::new()),
        Arc::new(InMemorySecretStore::new()),
    )
    .expect("construct live ServiceRuntime");

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let rt_srv = Arc::clone(&runtime);
    let server_task = tokio::spawn(async move {
        serve_rpc_stream(server_stream, move |req| {
            let rt = Arc::clone(&rt_srv);
            async move { rt.handle_rpc(req).await }
        })
        .await
    });

    let mut session = RpcSession::new(client_stream);

    // 1. SetDeviceName -> verified via live GetStatus
    let dn_out = run_set_device_name_with_session(
        &SetDeviceNameArgs {
            name: "  ThinkPad AirDrop  ".to_string(),
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("live SetDeviceName");
    let dn_json: Value = serde_json::from_str(&dn_out).unwrap();
    assert_eq!(dn_json["device_name"], "ThinkPad AirDrop");

    let status_val = session
        .call_result("GetStatus", Value::Null)
        .await
        .expect("live GetStatus");
    assert_eq!(status_val["device_name"], "ThinkPad AirDrop");

    // 2. SetAutoReleasePolicy -> persisted and read back via GetStatus
    let ar_set = run_auto_release_with_session(
        &AutoReleaseArgs {
            enable: true,
            disable: false,
            enabled: None,
            idle_secs: Some(240),
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("live SetAutoReleasePolicy");
    let ar_json: Value = serde_json::from_str(&ar_set).unwrap();
    assert_eq!(ar_json["enabled"], true);
    assert_eq!(ar_json["idle_secs"], 240);

    let ar_query = run_auto_release_with_session(
        &AutoReleaseArgs {
            enable: false,
            disable: false,
            enabled: None,
            idle_secs: None,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("live auto-release GetStatus query");
    let ar_q_json: Value = serde_json::from_str(&ar_query).unwrap();
    assert_eq!(ar_q_json["enabled"], true);
    assert_eq!(ar_q_json["idle_secs"], 240);

    // 3. SignInIdentity + Contacts add/list/remove against live ServiceRuntime
    let dummy_der = vec![0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    let cert_pem = encode_pem_block("CERTIFICATE", &dummy_der);
    let key_pem = encode_pem_block("PRIVATE KEY", &dummy_der);
    let _ = session
        .call_result(
            "SignInIdentity",
            serde_json::json!({
                "account_hint": "owner@icloud.com",
                "session_token": "live-test-short-lived-token",
                "cert_pem": cert_pem,
                "private_key_pem": key_pem,
                "expires_at_unix": unix_now() + 86_400 * 30,
            }),
        )
        .await
        .expect("live SignInIdentity");

    let add_out = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Add {
                label: "Alice".to_string(),
                identifier: "Alice@iCloud.com".to_string(),
                kind: None,
                country_code: None,
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("live AddContact email");
    let add_json: Value = serde_json::from_str(&add_out).unwrap();
    assert_eq!(add_json["kind"], "email");
    let alice_hash = add_json["hash_hex"].as_str().unwrap().to_string();
    assert_eq!(alice_hash.len(), 64);

    let _ = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Add {
                label: "Bob".to_string(),
                identifier: "+14155550199".to_string(),
                kind: Some(ContactKindArg::Phone),
                country_code: None,
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("live AddContact phone");

    let list_out = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::List,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("live ListContacts");
    let list_json: Value = serde_json::from_str(&list_out).unwrap();
    assert_eq!(list_json["contacts"].as_array().unwrap().len(), 2);

    let rem_out = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Remove {
                hash_hex: alice_hash,
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("live RemoveContact existing");
    let rem_json: Value = serde_json::from_str(&rem_out).unwrap();
    assert_eq!(rem_json["removed"], true);

    let missing_out = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Remove {
                hash_hex: "0".repeat(64),
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: false,
        },
        &mut session,
    )
    .await
    .expect("live RemoveContact missing");
    assert!(missing_out.contains("not found"));

    // 4. SendUrls hits the live ServiceRuntime allowlisted RPC (returns structured NotRunning while Idle)
    let send_err = run_send_url_with_session(
        &SendUrlArgs {
            urls: vec!["https://apple.com".to_string()],
            to: "[fe80::1%12]:8771".to_string(),
            wait: false,
            timeout_secs: 5,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect_err("live SendUrls while Idle should return structured RPC error");
    assert!(
        send_err.to_string().contains("not_running")
            || send_err
                .to_string()
                .to_ascii_lowercase()
                .contains("not running"),
        "expected NotRunning RPC error, got: {send_err}"
    );

    drop(session);
    let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sc12_sc13_sc15_cli_rpc_subcommands_identity_peers_enable_disable_auto_release_and_contacts()
 {
    use justdrop_cli::LangArg;
    use justdrop_cli::commands::control::{
        AutoReleaseArgs, ContactsAction, ContactsArgs, DisableArgs, EnableArgs, PeersArgs,
        run_auto_release_with_session, run_contacts_with_session, run_disable_with_session,
        run_enable_with_session, run_peers_with_session,
    };
    use justdrop_cli::commands::identity_status::{IdentityStatusArgs, run_with_session};
    use justdrop_cli::commands::receive::parse_yes_no_answer;
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_core::RecordingMotwWriter;
    use justdrop_diag::{
        BleCapabilities, BusType, HostMetadata, MockProbe, OsInfo, RawAdapter, RawSystemSnapshot,
        SecurityEnvironment, TelemetrySnapshot,
    };
    use justdrop_identity::{InMemorySecretStore, encode_pem_block, unix_now};
    use justdrop_service::{
        CONTROL_PIPE_PATH, MockFirewallManager, MockRadioProcessController, PeerInfo,
        ServiceConfig, ServiceRuntime, serve_rpc_stream,
    };

    // SC-13: parse_yes_no_answer accepts affirmative answers and rejects empty/no/garbage.
    assert!(parse_yes_no_answer("y"));
    assert!(parse_yes_no_answer("YES\n"));
    assert!(!parse_yes_no_answer("n"));
    assert!(!parse_yes_no_answer(""));

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;

    let snapshot = RawSystemSnapshot {
        collected_at_utc: "2026-12-07T00:00:00Z".into(),
        os: OsInfo {
            platform: "windows".into(),
            product_name: "Windows 11 Pro".into(),
            major: 10,
            minor: 0,
            build: 22631,
            display_version: Some("23H2".into()),
            arch: "x86_64".into(),
        },
        adapters: vec![RawAdapter {
            friendly_name: "TP-Link Archer T3U".into(),
            description: Some("Realtek 8812BU Wireless LAN 802.11ac USB NIC".into()),
            manufacturer: Some("Realtek".into()),
            hardware_ids: vec![r"USB\VID_2357&PID_012D&REV_0210".into()],
            driver_version: Some("1030.44.1014.2024".into()),
            driver_provider: Some("Realtek".into()),
            bus_hint: BusType::Usb,
            is_present: true,
            is_enabled: true,
            is_wireless: true,
            mac_address: Some("AA:BB:CC:DD:EE:FF".into()),
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
            connected_ssid: None,
        }],
        ble: BleCapabilities {
            adapter_present: true,
            adapter_name: Some("Bluetooth".into()),
            is_low_energy_supported: true,
            is_peripheral_role_supported: true,
            is_advertisement_offload_supported: true,
            is_radio_on: true,
            bluetooth_service_running: Some(true),
            ..BleCapabilities::default()
        },
        conflicting_virtual_adapters: Vec::new(),
        security: SecurityEnvironment {
            is_elevated: false,
            se_lock_memory_privilege: false,
        },
        host: HostMetadata::default(),
        telemetry: TelemetrySnapshot::default(),
    };

    let runtime = ServiceRuntime::with_motw_and_identity(
        cfg,
        Arc::new(MockProbe::new(snapshot)),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Arc::new(RecordingMotwWriter::new()),
        Arc::new(InMemorySecretStore::new()),
    )
    .expect("construct live ServiceRuntime");

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let rt_srv = Arc::clone(&runtime);
    let server_task = tokio::spawn(async move {
        serve_rpc_stream(server_stream, move |req| {
            let rt = Arc::clone(&rt_srv);
            async move { rt.handle_rpc(req).await }
        })
        .await
    });

    let mut session = RpcSession::new(client_stream);

    // 1. SC-12: identity-status queries live service RPC (SignedOut -> Active after SignInIdentity).
    let id_before = run_with_session(
        &IdentityStatusArgs {
            pipe: CONTROL_PIPE_PATH.to_string(),
            json: true,
            lang: LangArg::EnUs,
        },
        &mut session,
    )
    .await
    .expect("live identity-status before sign-in");
    let id_before_json: Value = serde_json::from_str(&id_before).unwrap();
    assert_eq!(id_before_json["store_backend"], "service_rpc");
    let before_status: justdrop_identity::IdentityStatus =
        serde_json::from_value(id_before_json["status"].clone()).unwrap();
    assert_eq!(before_status, justdrop_identity::IdentityStatus::SignedOut);

    let dummy_der = vec![0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    let _ = session
        .call_result(
            "SignInIdentity",
            serde_json::json!({
                "account_hint": "alice@icloud.com",
                "session_token": "cli-test-token",
                "cert_pem": encode_pem_block("CERTIFICATE", &dummy_der),
                "private_key_pem": encode_pem_block("PRIVATE KEY", &dummy_der),
                "expires_at_unix": unix_now() + 86_400 * 30,
            }),
        )
        .await
        .expect("SignInIdentity");

    let id_after = run_with_session(
        &IdentityStatusArgs {
            pipe: CONTROL_PIPE_PATH.to_string(),
            json: true,
            lang: LangArg::EnUs,
        },
        &mut session,
    )
    .await
    .expect("live identity-status after sign-in");
    let id_after_json: Value = serde_json::from_str(&id_after).unwrap();
    assert_eq!(id_after_json["store_backend"], "service_rpc");
    let after_status: justdrop_identity::IdentityStatus =
        serde_json::from_value(id_after_json["status"].clone()).unwrap();
    assert!(
        matches!(
            after_status,
            justdrop_identity::IdentityStatus::Active { .. }
        ),
        "expected Active identity status, got: {after_status:?}"
    );

    // 2. SC-13: enable / peers / disable RPC subcommands round-trip cleanly.
    let en_out = run_enable_with_session(
        &EnableArgs {
            allow_pcie: false,
            allow_experimental_tier3: false,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("enable");
    let en_json: Value = serde_json::from_str(&en_out).unwrap();
    assert_eq!(en_json["state"], "Running_USB");

    runtime
        .upsert_peer(PeerInfo {
            peer_id: "peer-1".into(),
            computer_name: "Alice's iPhone".into(),
            model_name: Some("iPhone16,1".into()),
            address: "[fe80::1%5]:8771".into(),
        })
        .unwrap();
    let peers_out = run_peers_with_session(
        &PeersArgs {
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("peers");
    let peers_json: Value = serde_json::from_str(&peers_out).unwrap();
    assert_eq!(peers_json.as_array().unwrap().len(), 1);
    assert_eq!(peers_json[0]["peer_id"], "peer-1");

    let dis_out = run_disable_with_session(
        &DisableArgs {
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("disable");
    let dis_json: Value = serde_json::from_str(&dis_out).unwrap();
    assert_eq!(dis_json["state"], "Idle");

    // 3. SC-15: auto-release preserves existing `enabled` when only `--idle-secs` is passed,
    //    and preserves existing `idle_secs` when only `--disable` is passed!
    let _ = run_auto_release_with_session(
        &AutoReleaseArgs {
            enable: true,
            disable: false,
            enabled: None,
            idle_secs: Some(240),
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("initial enable auto-release");

    let idle_only = run_auto_release_with_session(
        &AutoReleaseArgs {
            enable: false,
            disable: false,
            enabled: None,
            idle_secs: Some(420),
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("update idle_secs only");
    let idle_only_json: Value = serde_json::from_str(&idle_only).unwrap();
    assert_eq!(
        idle_only_json["enabled"], true,
        "passing only --idle-secs must preserve enabled=true"
    );
    assert_eq!(idle_only_json["idle_secs"], 420);

    let disable_only = run_auto_release_with_session(
        &AutoReleaseArgs {
            enable: false,
            disable: true,
            enabled: None,
            idle_secs: None,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("update disable only");
    let disable_only_json: Value = serde_json::from_str(&disable_only).unwrap();
    assert_eq!(disable_only_json["enabled"], false);
    assert_eq!(
        disable_only_json["idle_secs"], 420,
        "passing only --disable must preserve idle_secs=420"
    );

    // 4. SC-15: contacts list prints full 64-char hash in human text mode, and prefix remove works.
    let added = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Add {
                label: "Charlie".to_string(),
                identifier: "charlie@icloud.com".to_string(),
                kind: None,
                country_code: None,
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("add contact");
    let full_hash = serde_json::from_str::<Value>(&added).unwrap()["hash_hex"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(full_hash.len(), 64);

    let list_text = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::List,
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: false,
        },
        &mut session,
    )
    .await
    .expect("list contacts text");
    assert!(
        list_text.contains(&full_hash),
        "human-readable contacts list must display full 64-char hash, got:\n{list_text}"
    );

    let rm_prefix = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Remove {
                hash_hex: full_hash[..12].to_string(),
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("remove contact by prefix");
    let rm_json: Value = serde_json::from_str(&rm_prefix).unwrap();
    assert_eq!(rm_json["removed"], true);
    assert_eq!(rm_json["hash_hex"], full_hash);

    drop(session);
    let _ = server_task.await;
}

#[test]
fn sc14_sc15_check_update_strict_verification_and_radio_probe_firmware_paths() {
    use justdrop_cli::LangArg;
    use justdrop_cli::commands::check_update::{
        ChannelArg, CheckUpdateArgs, run_with_active_transfers,
    };
    use justdrop_cli::commands::radio_probe::default_firmware_search_dirs;
    use justdrop_service::{CONTROL_PIPE_PATH, default_service_data_dir};

    let tmp = tempfile::tempdir().expect("tempdir");
    let artifact = tmp.path().join("justdrop-setup.msi");
    let payload = b"mock-signed-installer-payload-bytes";
    std::fs::write(&artifact, payload).unwrap();
    let good_sha = justdrop_service::sha256_hex_bytes(payload);

    // 1. Offline check-update without --manifest-file MUST fail (never falsely claim "up to date").
    let offline_out = run_justdrop(&["check-update", "--lang", "en-US"]);
    assert!(
        !offline_out.status.success(),
        "check-update without --manifest-file must exit non-zero, stdout={}",
        String::from_utf8_lossy(&offline_out.stdout)
    );

    // 2. Standalone --verify-artifact without --expected-sha256 or --manifest-file MUST fail!
    let no_hash = run_justdrop(&[
        "check-update",
        "--verify-artifact",
        artifact.to_str().unwrap(),
    ]);
    assert!(
        !no_hash.status.success(),
        "standalone --verify-artifact without expected hash must exit non-zero"
    );

    // 3. Standalone --verify-artifact with matching --expected-sha256 succeeds; bad hash fails!
    let good = run_justdrop(&[
        "check-update",
        "--verify-artifact",
        artifact.to_str().unwrap(),
        "--expected-sha256",
        &good_sha,
        "--json",
    ]);
    assert!(
        good.status.success(),
        "expected valid SHA-256 verification to succeed: stderr={}",
        String::from_utf8_lossy(&good.stderr)
    );
    let bad = run_justdrop(&[
        "check-update",
        "--verify-artifact",
        artifact.to_str().unwrap(),
        "--expected-sha256",
        &"0".repeat(64),
    ]);
    assert!(
        !bad.status.success(),
        "tampered/mismatched SHA-256 must fail verification"
    );

    // 4. Active transfer guard blocks install verification when active_transfers > 0.
    let manifest_path = tmp.path().join("manifest.json");
    let manifest = serde_json::json!({
        "schema_version": 1,
        "version": "9.9.9",
        "channel": "stable",
        "published_at_utc": "2026-12-07T00:00:00Z",
        "download_url": "https://downloads.justdrop.app/JustDrop-9.9.9.msi",
        "sha256": good_sha,
        "size_bytes": payload.len(),
        "min_windows_build": 19041,
        "release_notes_en": "Test release",
        "release_notes_zh": "测试版本"
    });
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let busy_err = run_with_active_transfers(
        &CheckUpdateArgs {
            channel: ChannelArg::Stable,
            manifest_file: Some(manifest_path),
            verify_artifact: Some(artifact),
            expected_sha256: None,
            pipe: CONTROL_PIPE_PATH.to_string(),
            json: true,
            lang: LangArg::EnUs,
        },
        1,
    )
    .expect_err("active transfer must block update verification");
    assert!(
        busy_err
            .to_string()
            .to_ascii_lowercase()
            .contains("transfer")
    );

    // 5. SC-15: radio-probe firmware search paths include `%ProgramData%\JustDrop\firmware` (default_service_data_dir/firmware).
    let dirs = default_firmware_search_dirs();
    let expected_fw = default_service_data_dir().join("firmware");
    assert!(
        dirs.contains(&expected_fw),
        "default_firmware_search_dirs must include {}, got {:?}",
        expected_fw.display(),
        dirs
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review43_send_verbatim_drive_prefix_and_contacts_country_code_roundtrip() {
    use justdrop_cli::LangArg;
    use justdrop_cli::commands::control::{
        ContactKindArg, ContactsAction, ContactsArgs, run_contacts_with_session,
    };
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_cli::commands::send::strip_windows_verbatim_drive_prefix;
    use justdrop_identity::{ContactHash, InMemorySecretStore};
    use justdrop_service::{
        CONTROL_PIPE_PATH, CallerIdentity, ControlRpcRequest, MockFirewallManager,
        MockRadioProcessController, RpcMethod, ServiceConfig, ServiceRuntime, serve_rpc_stream,
        validate_user_owned_path,
    };
    use std::path::{Path, PathBuf};

    // 1. #43 #2: Stripping `\\?\` before a Windows drive prefix produces a normal local path,
    //    while `\\?\UNC\...` and device namespace paths stay rejected by `validate_user_owned_path`.
    assert_eq!(
        strip_windows_verbatim_drive_prefix(r"\\?\C:\Users\alice\photo.jpg"),
        r"C:\Users\alice\photo.jpg"
    );
    assert_eq!(
        strip_windows_verbatim_drive_prefix(r"\\?\UNC\server\share\secret.txt"),
        r"\\?\UNC\server\share\secret.txt"
    );
    let test_caller = CallerIdentity {
        is_privileged: true,
        ..CallerIdentity::default()
    };
    assert!(
        validate_user_owned_path(
            Path::new(&strip_windows_verbatim_drive_prefix(
                r"\\?\UNC\server\share\secret.txt"
            )),
            &test_caller,
            false
        )
        .is_err(),
        "verbatim UNC path must remain rejected by validate_user_owned_path"
    );

    // Real canonicalized temp file passes `validate_user_owned_path` after stripping verbatim prefix
    // (on Windows `fs::canonicalize` always adds `\\?\C:\...`).
    let tmp = tempfile::tempdir().expect("tempdir");
    let sample = tmp.path().join("photo.jpg");
    std::fs::write(&sample, b"jpeg-bytes").unwrap();
    let canon = std::fs::canonicalize(&sample).unwrap();
    let normalized = PathBuf::from(strip_windows_verbatim_drive_prefix(
        &canon.to_string_lossy(),
    ));
    validate_user_owned_path(&normalized, &test_caller, false)
        .expect("canonicalized local file after strip_windows_verbatim_drive_prefix must pass validate_user_owned_path");

    // 2. #43 #9a: `justdrop contacts add --country-code +82` forwards `default_country_code`
    //    over Control Plane RPC and hashes Korean `010-1234-5678` to `+821012345678`.
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;
    let rt = Arc::new(
        ServiceRuntime::with_motw_and_identity(
            cfg,
            Arc::new(justdrop_cli::commands::diag::build_mock_probe(1).unwrap()),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Arc::new(justdrop_core::RecordingMotwWriter::new()),
            Arc::new(InMemorySecretStore::new()),
        )
        .unwrap(),
    );

    // Sign in so AddContact can store the contact hash.
    let cert_dir = tempfile::tempdir().unwrap();
    let _id = justdrop_core::upstream::owly_airdrop::driver::tls::Identity::load_or_generate(
        cert_dir.path(),
    )
    .unwrap();
    let cert_pem = justdrop_identity::encode_pem_block(
        "CERTIFICATE",
        &std::fs::read(cert_dir.path().join("tls-cert.der")).unwrap(),
    );
    let key_pem = justdrop_identity::encode_pem_block(
        "PRIVATE KEY",
        &std::fs::read(cert_dir.path().join("tls-key.der")).unwrap(),
    );
    let sign_in = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::SignInIdentity,
            serde_json::json!({
                "account_hint": "alice@icloud.com",
                "session_token": "tok-cli-contacts",
                "cert_pem": cert_pem,
                "private_key_pem": key_pem,
                "expires_at_unix": 4_102_444_800u64,
            }),
        ))
        .await;
    assert!(sign_in.ok, "sign-in failed: {:?}", sign_in.error);

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let rt_srv = Arc::clone(&rt);
    let server_task = tokio::spawn(async move {
        serve_rpc_stream(server_stream, move |req| {
            let rt_srv = Arc::clone(&rt_srv);
            async move { rt_srv.handle_rpc(req).await }
        })
        .await
    });

    let mut session = RpcSession::new(client_stream);
    let out = run_contacts_with_session(
        &ContactsArgs {
            action: ContactsAction::Add {
                label: "Minji".into(),
                identifier: "010-1234-5678".into(),
                kind: Some(ContactKindArg::Phone),
                country_code: Some("+82".into()),
            },
            pipe: CONTROL_PIPE_PATH.to_string(),
            lang: LangArg::EnUs,
            json: true,
        },
        &mut session,
    )
    .await
    .expect("contacts add with --country-code must succeed");

    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        parsed["hash_hex"].as_str().unwrap(),
        ContactHash::from_phone("+821012345678", None)
            .unwrap()
            .to_hex()
    );

    drop(session);
    let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bench_live_soak_percentiles_and_partial_failure_metrics() {
    use justdrop_cli::commands::bench::{BenchArgs, BenchMode, run_live_with_session};
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_service::{
        CONTROL_PIPE_PATH, ControlRpcResponse, SendFilesResult, SequencedServiceEvent,
        ServiceEvent, WaitEventsResult, serve_rpc_stream,
    };
    use std::sync::Mutex;

    let tmp = tempfile::tempdir().expect("tempdir");
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);

    #[derive(Default)]
    struct SoakMockState {
        attempt: usize,
        next_tid: u64,
        next_seq: u64,
        poll_by_tid: std::collections::HashMap<u64, usize>,
        completed_tids: std::collections::HashSet<u64>,
    }
    let state = Arc::new(Mutex::new(SoakMockState::default()));
    let state_srv = Arc::clone(&state);

    let server_task = tokio::spawn(async move {
        serve_rpc_stream(server_stream, move |req| {
            let state = Arc::clone(&state_srv);
            async move {
                match req.method.as_str() {
                    "GetStatus" => ControlRpcResponse::ok(req.id, &serde_json::json!({})),
                    "SendFiles" => {
                        let target = req.params["target"].as_str().unwrap_or("").to_string();
                        let mut g = state.lock().unwrap();
                        g.attempt += 1;
                        if g.attempt == 3 {
                            return ControlRpcResponse::ok(
                                req.id,
                                &SendFilesResult {
                                    target,
                                    outcome: justdrop_core::SendOutcome::Declined,
                                    transfer_id: None,
                                },
                            );
                        }
                        g.next_tid += 1;
                        let tid = g.next_tid;
                        ControlRpcResponse::ok(
                            req.id,
                            &SendFilesResult {
                                target,
                                outcome: justdrop_core::SendOutcome::Queued,
                                transfer_id: Some(tid),
                            },
                        )
                    }
                    "WaitEvents" => {
                        let since_seq = req.params["since_seq"].as_u64().unwrap_or(0);
                        let (active_tid, poll_idx) = {
                            let mut g = state.lock().unwrap();
                            if g.next_tid == 0 || g.completed_tids.contains(&g.next_tid) {
                                (None, 0)
                            } else {
                                let tid = g.next_tid;
                                let cnt = g.poll_by_tid.entry(tid).or_insert(0);
                                *cnt += 1;
                                (Some(tid), *cnt)
                            }
                        };
                        let mut events = Vec::new();
                        if let Some(tid) = active_tid {
                            let total = 128 * 1024u64;
                            if poll_idx == 1 {
                                let mut g = state.lock().unwrap();
                                g.next_seq += 1;
                                let seq = g.next_seq;
                                events.push(SequencedServiceEvent {
                                    seq,
                                    event: ServiceEvent::TransferProgress {
                                        transfer_id: tid,
                                        bytes_transferred: 32 * 1024,
                                        total_bytes: total,
                                    },
                                });
                            } else {
                                let delay_ms = match tid {
                                    1 => 20,
                                    2 => 30,
                                    3 => 45,
                                    _ => 60,
                                };
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                let mut g = state.lock().unwrap();
                                g.next_seq += 1;
                                let seq = g.next_seq;
                                g.completed_tids.insert(tid);
                                events.push(SequencedServiceEvent {
                                    seq,
                                    event: ServiceEvent::TransferCompleted {
                                        transfer_id: tid,
                                        committed_paths: vec![],
                                        total_bytes: total,
                                    },
                                });
                            }
                        }
                        let latest_seq = {
                            let g = state.lock().unwrap();
                            g.next_seq
                        };
                        let filtered: Vec<SequencedServiceEvent> =
                            events.into_iter().filter(|e| e.seq > since_seq).collect();
                        ControlRpcResponse::ok(
                            req.id,
                            &WaitEventsResult {
                                instance_id: "soak-mock".into(),
                                latest_seq,
                                events: filtered,
                            },
                        )
                    }
                    other => ControlRpcResponse::err(
                        req.id,
                        &justdrop_service::ServiceError::MethodNotAllowed {
                            method: other.to_string(),
                        },
                    ),
                }
            }
        })
        .await
    });

    let mut session = RpcSession::new(client_stream);
    let args = BenchArgs {
        mode: BenchMode::Live,
        peer: Some("[fe80::1%12]:8771".to_string()),
        sizes: Some("128K".to_string()),
        repeat: 5,
        log_paths: vec![],
        timeout_secs: 15,
        temp_dir: Some(tmp.path().to_path_buf()),
        pipe: CONTROL_PIPE_PATH.to_string(),
        json: true,
    };

    let report = run_live_with_session(&args, &mut session)
        .await
        .expect("live soak report must still be returned on partial failures");
    drop(session);
    let _ = server_task.await;

    assert!(!report.passed);
    assert_eq!(report.sizes.len(), 1);
    let s = &report.sizes[0];
    assert_eq!(s.repeat, 5);
    assert_eq!(s.succeeded, 4);
    assert_eq!(s.failed, 1);
    assert!(s.min_mb_s > 0.0);
    assert!(s.min_mb_s <= s.p50_mb_s && s.p50_mb_s <= s.p95_mb_s && s.p95_mb_s <= s.max_mb_s);
    assert!(s.min_elapsed_ms <= s.p50_elapsed_ms && s.p50_elapsed_ms <= s.p95_elapsed_ms);

    let dp_p50 = s
        .p50_data_phase_mb_s
        .expect("expected p50_data_phase_mb_s across multi-poll soak runs");
    let dp_p95 = s
        .p95_data_phase_mb_s
        .expect("expected p95_data_phase_mb_s across multi-poll soak runs");
    assert!(dp_p50 > 0.0 && dp_p50 <= dp_p95);

    let json_text = serde_json::to_string_pretty(&report).expect("serialize soak BenchReport");
    let parsed: Value = serde_json::from_str(&json_text).expect("parse serialized BenchReport");
    assert_eq!(parsed["passed"], false);
    assert_eq!(parsed["sizes"][0]["succeeded"], 4);
    assert_eq!(parsed["sizes"][0]["failed"], 1);
    assert!(parsed["sizes"][0]["p50_mb_s"].as_f64().is_some());
    assert!(parsed["sizes"][0]["p50_elapsed_ms"].as_u64().is_some());
    assert!(parsed["sizes"][0]["p50_data_phase_mb_s"].as_f64().is_some());
    assert!(parsed["sizes"][0]["p95_data_phase_mb_s"].as_f64().is_some());
}

#[test]
fn bench_percentile_math_and_repeat_cli_bounds() {
    use clap::Parser;
    use justdrop_cli::commands::bench::{percentile_f64, percentile_u64};
    use justdrop_cli::{Cli, Command};

    assert_eq!(percentile_f64(&[], 50.0), 0.0);
    assert_eq!(percentile_f64(&[12.5], 50.0), 12.5);
    assert_eq!(percentile_f64(&[10.0, 20.0], 50.0), 10.0);
    assert_eq!(percentile_f64(&[10.0, 20.0], 95.0), 20.0);
    assert_eq!(percentile_f64(&[1.0, 2.0, 3.0, 4.0, 5.0], 50.0), 3.0);
    assert_eq!(percentile_f64(&[1.0, 2.0, 3.0, 4.0, 5.0], 95.0), 5.0);

    let fifty_f64: Vec<f64> = (1..=50).map(|v| v as f64).collect();
    let fifty_u64: Vec<u64> = (1..=50).collect();
    assert_eq!(percentile_f64(&fifty_f64, 50.0), 25.0);
    assert_eq!(percentile_f64(&fifty_f64, 95.0), 48.0);
    assert_eq!(percentile_u64(&fifty_u64, 50.0), 25);
    assert_eq!(percentile_u64(&fifty_u64, 95.0), 48);

    let cli_50 = Cli::try_parse_from([
        "justdrop", "bench", "--mode", "live", "--peer", "p", "--repeat", "50",
    ])
    .expect("--repeat 50 must parse");
    match cli_50.command {
        Command::Bench(b) => assert_eq!(b.repeat, 50),
        other => panic!("unexpected command: {other:?}"),
    }

    let cli_500 = Cli::try_parse_from([
        "justdrop", "bench", "--mode", "live", "--peer", "p", "--repeat", "500",
    ])
    .expect("--repeat 500 must parse");
    match cli_500.command {
        Command::Bench(b) => assert_eq!(b.repeat, 500),
        other => panic!("unexpected command: {other:?}"),
    }

    assert!(Cli::try_parse_from(["justdrop", "bench", "--repeat", "0"]).is_err());
    assert!(Cli::try_parse_from(["justdrop", "bench", "--repeat", "501"]).is_err());
}

#[test]
fn diag_cli_human_and_bundle_show_top_capabilities_and_ble_root_cause() {
    use justdrop_cli::LangArg;
    use justdrop_cli::commands::diag::{DiagArgs, render_human_report, run as run_diag};
    use justdrop_diag::{
        BleCapabilities, BluetoothPnpStatus, BluetoothServiceStartType, Locale, MockProbe,
        redact_report, run_diagnostics,
    };

    let mut probe = MockProbe::tier1_ready();
    probe.snapshot_mut().ble = BleCapabilities {
        adapter_present: false,
        adapter_name: None,
        is_low_energy_supported: false,
        is_peripheral_role_supported: false,
        is_advertisement_offload_supported: false,
        is_radio_on: false,
        bluetooth_service_running: Some(false),
        bluetooth_service_start_type: Some(BluetoothServiceStartType::Manual),
        bluetooth_service_state: Some("stopped".into()),
        pnp_device: Some(BluetoothPnpStatus::default()),
        radio_state: None,
        root_cause: None,
        probe_error: Some("no default Bluetooth adapter".into()),
    };

    let report = run_diagnostics(&probe).unwrap();
    let human_zh = render_human_report(&report, Locale::ZhCn, None);
    assert!(human_zh.contains("✅ 接收文件：可用"));
    assert!(human_zh.contains("❌ 发送文件：不可用"));
    assert!(human_zh.contains("诊断结论: 未检测到蓝牙硬件"));
    let cap_pos = human_zh.find("✅ 接收文件：可用").unwrap();
    let adapter_pos = human_zh.find("[无线网卡列表]").unwrap();
    assert!(cap_pos < adapter_pos);

    let redacted = redact_report(&report, Locale::EnUs);
    let md = redacted.to_markdown(Locale::EnUs);
    assert!(md.contains("✅ Receive: Available"));
    assert!(md.contains("❌ Send: Unavailable"));

    // Tier 3 mock via CLI shows ExperimentalAvailable + capability summary
    let cli_out = run_diag(&DiagArgs {
        lang: LangArg::ZhCn,
        json: false,
        mock_tier: Some(3),
        allow_experimental_tier3: false,
        export_redacted: None,
    })
    .unwrap();
    assert!(cli_out.contains("可手动开启实验性支持"));
    assert!(cli_out.contains("❌ 接收文件：不可用"));
}

#[tokio::test]
async fn rpc_timeout_cancels_transfer_and_bench_canonicalizes_temp_dir_and_dedups_logs() {
    use justdrop_cli::LangArg;
    use justdrop_cli::commands::bench::{
        BenchArgs, BenchMode, run_live_with_session, summarize_log_paths,
    };
    use justdrop_cli::commands::control::{
        SendUrlArgs, run_send_url_with_session, validate_airdrop_url,
    };
    use justdrop_cli::commands::rpc_client::RpcSession;
    use justdrop_core::SendOutcome;
    use justdrop_service::{
        CONTROL_PIPE_PATH, ControlRpcResponse, SendFilesResult, WaitEventsResult, serve_rpc_stream,
    };
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    assert!(validate_airdrop_url("https://example.com:0/path").is_err());
    assert!(validate_airdrop_url("https://[::zzz]:8080/path").is_err());
    assert!(validate_airdrop_url(&format!("https://example.com/{}", "a".repeat(4096))).is_err());
    assert!(validate_airdrop_url("https://[fe80::1]:8771/ok").is_ok());

    let state = Arc::new(Mutex::new((Vec::<u64>::new(), Vec::<String>::new())));
    let srv_state = Arc::clone(&state);
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let _ = serve_rpc_stream(server_io, move |req| {
            let st = Arc::clone(&srv_state);
            async move {
                match req.method.as_str() {
                    "WaitEvents" => {
                        let t_ms = req.params["timeout_ms"].as_u64().unwrap_or(0);
                        if t_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(t_ms.min(50))).await;
                        }
                        ControlRpcResponse::ok(
                            req.id,
                            &WaitEventsResult {
                                instance_id: "audit".into(),
                                latest_seq: 1,
                                events: vec![],
                            },
                        )
                    }
                    "SendUrls" => ControlRpcResponse::ok(
                        req.id,
                        &SendFilesResult {
                            target: "peer-1".into(),
                            outcome: SendOutcome::Queued,
                            transfer_id: Some(77),
                        },
                    ),
                    "CancelTransfer" => {
                        if let Some(tid) = req.params["transfer_id"].as_u64() {
                            st.lock().unwrap().0.push(tid);
                        }
                        ControlRpcResponse::ok(req.id, &serde_json::json!({ "ok": true }))
                    }
                    "SendFiles" => {
                        if let Some(p) = req.params["paths"][0].as_str() {
                            st.lock().unwrap().1.push(p.to_string());
                        }
                        ControlRpcResponse::ok(
                            req.id,
                            &SendFilesResult {
                                target: "peer-1".into(),
                                outcome: SendOutcome::Delivered,
                                transfer_id: Some(78),
                            },
                        )
                    }
                    _ => ControlRpcResponse::ok(req.id, &serde_json::Value::Null),
                }
            }
        })
        .await;
    });

    let mut session = RpcSession::new(client_io);
    let err = run_send_url_with_session(
        &SendUrlArgs {
            urls: vec!["https://example.com".into()],
            to: "peer-1".into(),
            wait: true,
            timeout_secs: 1,
            pipe: CONTROL_PIPE_PATH.into(),
            lang: LangArg::EnUs,
            json: false,
        },
        &mut session,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("timed out"));
    assert_eq!(state.lock().unwrap().0, vec![77]);

    let rel_parent = tempfile::tempdir_in(".").expect("tempdir in cwd");
    let rel_dir = PathBuf::from(".").join(rel_parent.path().file_name().unwrap());
    let report = run_live_with_session(
        &BenchArgs {
            mode: BenchMode::Live,
            peer: Some("peer-1".into()),
            sizes: Some("1K".into()),
            repeat: 1,
            log_paths: vec![],
            timeout_secs: 5,
            temp_dir: Some(rel_dir),
            pipe: CONTROL_PIPE_PATH.into(),
            json: true,
        },
        &mut session,
    )
    .await
    .expect("bench live");
    assert!(report.passed);
    let sent = state.lock().unwrap().1.clone();
    assert_eq!(sent.len(), 1);
    assert!(
        Path::new(&sent[0]).is_absolute(),
        "expected absolute path, got {}",
        sent[0]
    );
    drop(session);
    let _ = server.await;

    let log_dir = tempfile::tempdir().unwrap();
    let log_file = log_dir.path().join("service.log");
    std::fs::write(&log_file, "2026-01-01 WARN line1\n2026-01-01 ERROR line2\n").unwrap();
    let summary = summarize_log_paths(&[log_dir.path().to_path_buf(), log_file], &[]).unwrap();
    assert_eq!(summary.sources.len(), 1);
    assert_eq!(summary.lines_scanned, 2);
}
