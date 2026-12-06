//! Comprehensive unit and async integration tests for `justdrop-service`.

use justdrop_core::RecordingMotwWriter;
use justdrop_diag::{
    BleCapabilities, BusType, HostMetadata, MockProbe, OsInfo, RawAdapter, RawSystemSnapshot,
    SecurityEnvironment, TelemetrySnapshot,
};
use justdrop_identity::{
    AccessDecision, ContactBook, ContactHash, IdentityStatus, InMemorySecretStore,
    PeerIdentityClaim, RejectReason, TrustedContact, VerifiedOwnDevice, VerifiedSessionInput,
    cert_sha256_fingerprint, unix_now,
};
use justdrop_service::{
    ALLOWED_RPC_METHODS, CONTROL_PIPE_PATH, CONTROL_PIPE_SDDL, ControlRpcRequest, CrashMarker,
    CrashMarkerStore, DEFAULT_PCIE_RADIO_ID, DiagnosticsRpcResult, DuplexRpcTransport,
    ExportedDiagnosticsResult, FallbackVisibility, FirewallDirection, FirewallManager,
    FirewallProtocol, FirewallRuleSpec, MockFirewallManager, MockOemWifiDriverRestorer,
    MockPcieRegproxyBinder, MockRadioProcessController, OsOemWifiDriverRestorer,
    OsPcieRegproxyBinder, OsRadioProcessController, PcieRegproxyBinder, PeerInfo, PreflightPolicy,
    RTW89_8852C_FIRMWARE_REL_PATH, RTW89_8922A_FIRMWARE_REL_PATH, RadioLifecycleState,
    RadioProcessController, RadioStateMachine, RadioTakeoverKind, RestoreReport, RestoreTrigger,
    RpcMethod, ServiceConfig, ServiceError, ServiceErrorCode, ServiceEvent, ServiceRuntime,
    ServiceStartType, ServiceStatus, ServiceVisibilityMode, SignOutIdentityResult,
    VisibilityConfig, VisibilityController, VisibilityStatusResult, WifiRestorer,
    WindowsServiceConfig, expected_pcie_firmware_rel_path, normalize_pci_bind_hardware_id,
    validate_control_pipe_sddl, validate_pci_hardware_id, verify_pcie_firmware_present,
};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

fn win11_os() -> OsInfo {
    OsInfo {
        platform: "windows".into(),
        product_name: "Windows 11 Pro".into(),
        major: 10,
        minor: 0,
        build: 22631,
        display_version: Some("23H2".into()),
        arch: "x86_64".into(),
    }
}

fn ready_ble() -> BleCapabilities {
    BleCapabilities {
        adapter_present: true,
        adapter_name: Some("Intel Wireless Bluetooth".into()),
        is_low_energy_supported: true,
        is_peripheral_role_supported: true,
        is_advertisement_offload_supported: true,
        is_radio_on: true,
        bluetooth_service_running: Some(true),
        probe_error: None,
    }
}

fn tier1_usb_snapshot() -> RawSystemSnapshot {
    RawSystemSnapshot {
        collected_at_utc: "2026-12-05T12:00:00Z".into(),
        os: win11_os(),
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
            ipv4_addresses: vec!["192.168.42.99".into()],
            ipv6_addresses: vec!["fe80::1234:5678:9abc:def0".into()],
            connected_ssid: Some("SecretOfficeWifi".into()),
        }],
        ble: ready_ble(),
        conflicting_virtual_adapters: Vec::new(),
        security: SecurityEnvironment {
            is_elevated: false,
            se_lock_memory_privilege: false,
        },
        host: HostMetadata {
            hostname: Some("ALICE-WORKSTATION".into()),
            username: Some("alice_secret".into()),
            known_peers: vec!["Alice's iPhone 16 Pro".into()],
            recent_files: vec!["TopSecretTaxReturn2026.pdf".into()],
            recent_ssids: vec!["SecretOfficeWifi".into()],
        },
        telemetry: TelemetrySnapshot {
            awdl_channel: Some(44),
            throughput_mbps: Some(38.5),
            recent_error_lines: vec![
                r"WARN user C:\Users\alice_secret\Downloads\TopSecretTaxReturn2026.pdf failed"
                    .into(),
            ],
        },
    }
}

fn tier2_pcie_snapshot() -> RawSystemSnapshot {
    let mut snap = tier1_usb_snapshot();
    snap.adapters = vec![RawAdapter {
        friendly_name: "Intel(R) Wi-Fi 6E AX210 160MHz".into(),
        description: Some("Intel Wi-Fi 6E AX210".into()),
        manufacturer: Some("Intel".into()),
        hardware_ids: vec![r"PCI\VEN_8086&DEV_2725&SUBSYS_00248086".into()],
        driver_version: Some("23.60.1.2".into()),
        driver_provider: Some("Intel".into()),
        bus_hint: BusType::Pci,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: Some("11:22:33:44:55:66".into()),
        ipv4_addresses: Vec::new(),
        ipv6_addresses: Vec::new(),
        connected_ssid: None,
    }];
    snap
}

fn tier4_unsupported_snapshot() -> RawSystemSnapshot {
    let mut snap = tier1_usb_snapshot();
    snap.adapters = vec![RawAdapter {
        friendly_name: "Qualcomm FastConnect 7800 Wi-Fi 7".into(),
        description: Some("Qualcomm Wi-Fi 7".into()),
        manufacturer: Some("Qualcomm".into()),
        hardware_ids: vec![r"PCI\VEN_17CB&DEV_1107".into()],
        driver_version: Some("3.0.0.1".into()),
        driver_provider: Some("Qualcomm".into()),
        bus_hint: BusType::Pci,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: None,
        ipv4_addresses: Vec::new(),
        ipv6_addresses: Vec::new(),
        connected_ssid: None,
    }];
    snap
}

fn make_runtime(
    tmp: &TempDir,
    snapshot: RawSystemSnapshot,
    configure: impl FnOnce(&mut ServiceConfig),
) -> (
    Arc<ServiceRuntime>,
    Arc<MockFirewallManager>,
    Arc<MockRadioProcessController>,
) {
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    configure(&mut cfg);
    let probe = Arc::new(MockProbe::new(snapshot));
    let fw = Arc::new(MockFirewallManager::new());
    let proc_ctrl = Arc::new(MockRadioProcessController::new());
    let motw = Arc::new(RecordingMotwWriter::new());
    let rt = ServiceRuntime::with_motw(
        cfg,
        probe,
        Arc::clone(&fw) as Arc<dyn FirewallManager>,
        Arc::clone(&proc_ctrl) as Arc<dyn justdrop_service::RadioProcessController>,
        motw,
    )
    .expect("ServiceRuntime::with_motw should succeed");
    (rt, fw, proc_ctrl)
}

#[test]
fn state_machine_enforces_valid_and_invalid_transitions() {
    let mut sm = RadioStateMachine::new();
    assert_eq!(sm.state(), RadioLifecycleState::Idle);

    // Illegal: cannot jump directly from Idle to RunningUsb or RunningPcie without Probing.
    let err = sm
        .transition(RadioLifecycleState::RunningUsb, "skip probe")
        .unwrap_err();
    assert_eq!(err.code(), ServiceErrorCode::InvalidStateTransition);

    let err = sm
        .transition(RadioLifecycleState::RunningPcie, "skip probe")
        .unwrap_err();
    assert_eq!(err.code(), ServiceErrorCode::InvalidStateTransition);

    // Valid USB cycle: Idle -> Probing -> RunningUsb -> Idle
    sm.transition(RadioLifecycleState::Probing, "probe")
        .unwrap();
    sm.transition(RadioLifecycleState::RunningUsb, "usb ok")
        .unwrap();
    // Illegal: RunningUsb -> RunningPcie
    assert!(
        sm.transition(RadioLifecycleState::RunningPcie, "switch")
            .is_err()
    );
    sm.transition(RadioLifecycleState::Idle, "stop usb")
        .unwrap();

    // Valid PCIe cycle: Idle -> Probing -> RunningPcie -> Restoring -> Idle
    sm.transition(RadioLifecycleState::Probing, "probe")
        .unwrap();
    sm.transition(RadioLifecycleState::RunningPcie, "pcie ok")
        .unwrap();
    // Illegal: RunningPcie MUST go through Restoring, NEVER straight to Idle.
    let err = sm
        .transition(RadioLifecycleState::Idle, "skip restore")
        .unwrap_err();
    assert_eq!(err.code(), ServiceErrorCode::InvalidStateTransition);
    sm.transition(RadioLifecycleState::Restoring, "restore")
        .unwrap();
    sm.transition(RadioLifecycleState::Idle, "restored")
        .unwrap();

    // Unsupported cycle: Idle -> Probing -> Unsupported -> Idle
    sm.transition(RadioLifecycleState::Probing, "probe")
        .unwrap();
    sm.transition(RadioLifecycleState::Unsupported, "tier4 only")
        .unwrap();
    assert!(
        sm.transition(RadioLifecycleState::RunningUsb, "force")
            .is_err()
    );
    sm.transition(RadioLifecycleState::Idle, "user ack")
        .unwrap();
}

#[test]
fn sddl_policy_accepts_strict_default_and_rejects_permissive_sids() {
    let validated = validate_control_pipe_sddl(CONTROL_PIPE_SDDL)
        .expect("default CONTROL_PIPE_SDDL must pass strict validation");
    assert_eq!(validated.aces.len(), 3);
    assert!(validated.dacl_flags.contains('P'));
    assert!(
        CONTROL_PIPE_SDDL.contains("0x0012019B"),
        "default SDDL must grant explicit safe IU pipe mask excluding FILE_CREATE_PIPE_INSTANCE"
    );

    let forbidden_cases = [
        // Issue #8: GRGW for IU includes FILE_CREATE_PIPE_INSTANCE (0x0004) enabling pipe spoofing!
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)",
        // Everyone (WD)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)(A;;0x0012019B;;;WD)",
        // Everyone numeric SID
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)(A;;GR;;;S-1-1-0)",
        // Anonymous Logon (AN)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)(A;;GR;;;AN)",
        // Network (NU)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)(A;;0x0012019B;;;NU)",
        // Guests (BG)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)(A;;GR;;;BG)",
        // Authenticated Users (AU - includes network logons)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)",
        // Built-in Users (BU - broader than Interactive User)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;BU)",
        // Missing Protected flag 'P'
        "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)",
        // Over-privileged Interactive User (GA allows DACL modification)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)",
        // Missing required trustee (BA omitted)
        "D:P(A;;GA;;;SY)(A;;0x0012019B;;;IU)",
        // Empty / malformed
        "",
        "D:P(A;;GA;;;SY",
    ];

    for bad in forbidden_cases {
        let err = validate_control_pipe_sddl(bad)
            .expect_err(&format!("unsafe SDDL '{bad}' MUST be rejected"));
        assert_eq!(err.code(), ServiceErrorCode::SddlPolicyViolation);
    }

    // ServiceRuntime::new itself fails fast on an unsafe SDDL.
    let tmp = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.sddl = "D:P(A;;GA;;;WD)".into();
    let res = ServiceRuntime::new(
        cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
    );
    assert!(matches!(res, Err(e) if e.code() == ServiceErrorCode::SddlPolicyViolation));
}

#[test]
fn firewall_scope_strictly_enforces_awdl0_and_fe80_link_local() {
    let fw = MockFirewallManager::new();
    let defaults = FirewallRuleSpec::justdrop_default_rules();
    assert_eq!(defaults.len(), 2);
    for r in &defaults {
        r.validate().expect("default rule must validate");
        let args = r.build_windows_add_rule_args().unwrap();
        let cmd = args.last().expect("PowerShell -Command payload");
        assert!(
            cmd.contains("-InterfaceAlias 'awdl0'"),
            "Windows Firewall rule MUST bind -InterfaceAlias 'awdl0', got: {cmd}"
        );
        assert!(cmd.contains("-Direction Inbound"));
        assert!(cmd.contains("-Action Allow"));
        assert!(cmd.contains("-RemoteAddress 'fe80::/64'"));
        assert!(cmd.contains(&format!("-Protocol {}", r.protocol.as_str())));
        assert!(cmd.contains(&format!("-LocalPort {}", r.local_port)));
    }
    let applied = fw.ensure_rules(&defaults).unwrap();
    assert_eq!(applied.len(), 2);
    assert_eq!(fw.list_active_rules().unwrap().len(), 2);

    // Reject non-awdl0 interface (Wi-Fi / Ethernet / wildcard)
    let mut bad_iface = defaults[0].clone();
    bad_iface.interface_alias = "Wi-Fi".into();
    assert_eq!(
        bad_iface.validate().unwrap_err().code(),
        ServiceErrorCode::FirewallScopeViolation
    );
    assert!(fw.ensure_rules(&[bad_iface]).is_err());

    // Reject non-link-local / overly broad remote subnets
    for bad_remote in [
        "::/0",
        "0.0.0.0/0",
        "fe80::/10",
        "fe80:1::/64",
        "192.168.1.0/24",
        "2001:db8::/32",
        "any",
        "*",
    ] {
        let mut bad = defaults[0].clone();
        bad.remote_address = bad_remote.into();
        assert_eq!(
            bad.validate().unwrap_err().code(),
            ServiceErrorCode::FirewallScopeViolation,
            "remote_address '{bad_remote}' must be rejected"
        );
    }

    // Reject disallowed local_address outside fe80::/64
    let mut bad_local = defaults[0].clone();
    bad_local.local_address = Some("2001:db8::1".parse::<Ipv6Addr>().unwrap());
    assert!(bad_local.validate().is_err());

    // Accept valid fe80::/64 local_address
    let mut good_local = defaults[0].clone();
    good_local.local_address = Some("fe80::abcd:1234".parse::<Ipv6Addr>().unwrap());
    assert!(good_local.validate().is_ok());

    // Reject wrong port/protocol combinations & outbound direction
    let mut wrong_port = defaults[0].clone();
    wrong_port.local_port = 445;
    assert!(wrong_port.validate().is_err());

    let mut wrong_proto = defaults[0].clone();
    wrong_proto.protocol = FirewallProtocol::Udp; // UDP 8771 disallowed
    assert!(wrong_proto.validate().is_err());

    let mut wrong_dir = defaults[0].clone();
    wrong_dir.direction = FirewallDirection::Outbound;
    assert!(wrong_dir.validate().is_err());

    // Reject command-injection characters in rule name
    let mut bad_name = defaults[0].clone();
    bad_name.name = "JustDrop; calc.exe".into();
    assert!(bad_name.validate().is_err());
}

#[test]
fn visibility_controller_caps_duration_and_auto_falls_back() {
    let mut vc = VisibilityController::new(VisibilityConfig {
        everyone_timeout: Duration::from_secs(600),
        fallback_mode: FallbackVisibility::Off,
    });
    assert_eq!(vc.mode(), ServiceVisibilityMode::Off);

    let t0 = Instant::now();
    let w0 = SystemTime::now();
    // Client attempts to request 24 hours; service caps strictly at 600s.
    let tr = vc.set_mode(
        ServiceVisibilityMode::Everyone,
        Some(Duration::from_secs(86_400)),
        t0,
        w0,
    );
    assert_eq!(tr.mode, ServiceVisibilityMode::Everyone);
    assert!(tr.expires_at_unix_ms.is_some());
    assert_eq!(vc.remaining(t0), Some(Duration::from_secs(600)));

    // Before expiry: remains Everyone.
    assert!(vc.poll_expiry(t0 + Duration::from_secs(599)).is_none());
    assert_eq!(vc.mode(), ServiceVisibilityMode::Everyone);

    // At expiry: falls back automatically to Off.
    let expired = vc
        .poll_expiry(t0 + Duration::from_secs(600))
        .expect("Everyone must auto-fallback at 600s");
    assert_eq!(expired.mode, ServiceVisibilityMode::Off);
    assert_eq!(expired.reason, "everyone_timeout_expired");
    assert_eq!(vc.mode(), ServiceVisibilityMode::Off);
    assert!(vc.next_deadline().is_none());
}

#[tokio::test]
async fn preflight_rejects_tier4_adapter_and_transitions_to_unsupported() {
    let tmp = TempDir::new().unwrap();
    let (rt, fw, proc_ctrl) = make_runtime(&tmp, tier4_unsupported_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });

    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(!resp.ok, "EnableAirDrop must fail on Tier 4 adapter");
    let err = resp.error.expect("structured error must be present");
    assert_eq!(err.code, ServiceErrorCode::PreflightRejected);
    assert!(!err.what_happened_zh.is_empty());
    assert!(!err.how_to_fix_en.is_empty());

    // State machine transitioned to Unsupported; zero side effects occurred.
    let status = rt.status().unwrap();
    assert_eq!(status.state, RadioLifecycleState::Unsupported);
    assert!(status.unsupported_reason.is_some());
    assert!(!status.crash_marker_present);
    assert!(fw.list_active_rules().unwrap().is_empty());
    assert_eq!(proc_ctrl.spawn_count(), 0);

    // DisableAirDrop acknowledges Unsupported -> Idle.
    let ack = rt
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::DisableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(ack.ok);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);
}

#[tokio::test]
async fn short_duration_everyone_auto_fallback_emits_service_event() {
    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.everyone_timeout = Duration::from_millis(80);
        cfg.fallback_visibility = FallbackVisibility::Off;
        cfg.bind_airdrop_engine = false;
    });

    let mut events = rt.subscribe_events();
    let watchdog = rt.spawn_visibility_watchdog();

    // Request Everyone with excessive client duration (9999s) -> capped to 80ms.
    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::SetVisibility,
            serde_json::json!({ "mode": "everyone", "duration_secs": 9999 }),
        ))
        .await;
    assert!(resp.ok);
    assert_eq!(
        rt.status().unwrap().visibility,
        ServiceVisibilityMode::Everyone
    );

    // Expect manual VisibilityChanged(Everyone), then automatic VisibilityChanged(Off).
    let ev1 = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("manual visibility event")
        .unwrap();
    assert!(matches!(
        ev1,
        ServiceEvent::VisibilityChanged {
            mode: ServiceVisibilityMode::Everyone,
            ..
        }
    ));

    let ev2 = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("auto-fallback visibility event should fire promptly")
        .unwrap();
    assert!(matches!(
        ev2,
        ServiceEvent::VisibilityChanged {
            mode: ServiceVisibilityMode::Off,
            expires_at_unix_ms: None,
            ref reason,
        } if reason == "everyone_timeout_expired"
    ));
    assert_eq!(rt.status().unwrap().visibility, ServiceVisibilityMode::Off);

    watchdog.abort();
}

#[test]
fn dirty_crash_marker_triggers_automatic_startup_recovery() {
    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::with_data_dir(tmp.path());

    // Simulate a previous crash: crash marker on disk, active firewall rules, orphaned radio PID, awdl0 open.
    let store = CrashMarkerStore::new(&cfg.crash_marker_path);
    store
        .write(&CrashMarker::new(
            RadioTakeoverKind::Pcie,
            "Intel AX210",
            r"PCI\VEN_8086&DEV_2725",
            Some(9999),
        ))
        .unwrap();
    assert!(store.exists());

    let fw = Arc::new(MockFirewallManager::new());
    fw.ensure_rules(&FirewallRuleSpec::justdrop_default_rules())
        .unwrap();
    assert_eq!(fw.list_active_rules().unwrap().len(), 2);

    let proc_ctrl = Arc::new(MockRadioProcessController::new());
    proc_ctrl.set_running_pid(Some(9999));
    proc_ctrl.set_virtual_adapter_active(true);

    // Starting ServiceRuntime must automatically detect the stale marker and recover Wi-Fi!
    let rt = ServiceRuntime::new(
        cfg,
        Arc::new(MockProbe::new(tier2_pcie_snapshot())),
        Arc::clone(&fw) as Arc<dyn FirewallManager>,
        Arc::clone(&proc_ctrl) as Arc<dyn justdrop_service::RadioProcessController>,
    )
    .expect("startup recovery should succeed cleanly");

    let status = rt.status().unwrap();
    assert_eq!(status.state, RadioLifecycleState::Idle);
    assert!(!status.crash_marker_present, "crash marker must be cleared");
    assert!(fw.list_active_rules().unwrap().is_empty());
    assert!(!proc_ctrl.is_radio_alive());
    assert_eq!(proc_ctrl.terminate_count(), 1);
    assert_eq!(proc_ctrl.teardown_count(), 1);

    let rec = status
        .startup_recovery
        .expect("startup_recovery report must be populated");
    assert_eq!(rec.triggered_by, RestoreTrigger::StartupCrashRecovery);
    assert!(rec.stale_marker_found);
    assert_eq!(rec.previous_mode, Some(RadioTakeoverKind::Pcie));
    assert!(rec.radio_process_terminated);
    assert_eq!(rec.removed_firewall_rules.len(), 2);
    assert!(rec.virtual_adapter_torn_down);
    assert!(rec.crash_marker_cleared);
    assert!(!rec.summary_en.is_empty());
    assert!(!rec.summary_zh.is_empty());
}

#[tokio::test]
async fn rpc_allowlist_and_full_service_runtime_roundtrip() {
    // Verify all 18 documented allowlisted methods (13 core + 2 identity + 3 event/transfer sync) parse cleanly.
    assert_eq!(ALLOWED_RPC_METHODS.len(), 18);
    for legacy_method in [
        "GetStatus",
        "RunDiagnostics",
        "ExportRedactedDiagnostics",
        "SetVisibility",
        "EnableAirDrop",
        "DisableAirDrop",
        "ListPeers",
        "ListPendingTransfers",
        "WaitEvents",
        "AcceptTransfer",
        "DeclineTransfer",
        "CancelTransfer",
        "SendFiles",
        "SetReceiveDirectory",
        "RestoreWifi",
        "Shutdown",
    ] {
        assert!(
            ALLOWED_RPC_METHODS.contains(&legacy_method),
            "existing RPC method '{legacy_method}' must remain preserved"
        );
    }
    for method in ALLOWED_RPC_METHODS {
        assert!(RpcMethod::parse_allowlisted(method).is_ok());
    }
    assert_eq!(
        RpcMethod::parse_allowlisted("ExecShell")
            .unwrap_err()
            .code(),
        ServiceErrorCode::MethodNotAllowed
    );

    let tmp = TempDir::new().unwrap();
    let (rt, fw, proc_ctrl) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = true;
    });
    let mut events = rt.subscribe_events();

    let (mut client, server_stream) = DuplexRpcTransport::pair(64 * 1024);
    let server_rt = Arc::clone(&rt);
    let server_task = tokio::spawn(async move {
        let _ = server_rt.serve_stream(server_stream).await;
    });

    // 1. Unknown/disallowed method is rejected with MethodNotAllowed.
    let bad_resp = client
        .send_raw(ControlRpcRequest::raw(
            99,
            "RunArbitraryCommand",
            serde_json::json!({"cmd": "whoami"}),
        ))
        .await
        .unwrap();
    assert!(!bad_resp.ok);
    assert_eq!(bad_resp.id, 99);
    assert_eq!(
        bad_resp.error.as_ref().unwrap().code,
        ServiceErrorCode::MethodNotAllowed
    );

    // 2. Wrong protocol version is rejected.
    let bad_ver = client
        .send_raw(ControlRpcRequest {
            version: 2,
            id: 100,
            method: "GetStatus".into(),
            params: serde_json::Value::Null,
        })
        .await
        .unwrap();
    assert!(!bad_ver.ok);
    assert_eq!(
        bad_ver.error.as_ref().unwrap().code,
        ServiceErrorCode::InvalidProtocolVersion
    );

    // 3. RunDiagnostics
    let diag_resp = client
        .call(
            RpcMethod::RunDiagnostics,
            serde_json::json!({"m1_usb_only": true, "locale": "zh-CN"}),
        )
        .await
        .unwrap();
    assert!(diag_resp.ok);
    let diag: DiagnosticsRpcResult = serde_json::from_value(diag_resp.result.unwrap()).unwrap();
    assert_eq!(diag.report.verdict, justdrop_diag::OverallVerdict::Ready);
    assert!(!diag.verdict_badge.is_empty());

    // 4. ExportRedactedDiagnostics (confined under service diagnostics_export_dir; verify zero raw secret leak!)
    let exp_resp = client
        .call(
            RpcMethod::ExportRedactedDiagnostics,
            serde_json::json!({"locale": "en-US", "output_dir": "diag-bundle"}),
        )
        .await
        .unwrap();
    assert!(
        exp_resp.ok,
        "ExportRedactedDiagnostics failed: {:?}",
        exp_resp.error
    );
    let exported: ExportedDiagnosticsResult =
        serde_json::from_value(exp_resp.result.unwrap()).unwrap();
    let written_json = exported.written_json_path.as_ref().unwrap();
    assert!(written_json.exists());
    assert!(
        written_json
            .starts_with(std::fs::canonicalize(&rt.config().diagnostics_export_dir).unwrap()),
        "exported file must reside strictly inside diagnostics_export_dir"
    );
    assert!(exported.written_markdown_path.as_ref().unwrap().exists());
    for raw_secret in [
        "AA:BB:CC:DD:EE:FF",
        "192.168.42.99",
        "ALICE-WORKSTATION",
        "alice_secret",
        "SecretOfficeWifi",
        "TopSecretTaxReturn2026.pdf",
        "Alice's iPhone 16 Pro",
    ] {
        assert!(
            !exported.json.contains(raw_secret),
            "redacted JSON leaked '{raw_secret}'"
        );
        assert!(
            !exported.markdown.contains(raw_secret),
            "redacted Markdown leaked '{raw_secret}'"
        );
    }

    // 5. EnableAirDrop -> RunningUsb, crash marker written, awdl0 firewall rules applied, AirDropEngine bound.
    let enable_resp = client
        .call(RpcMethod::EnableAirDrop, serde_json::Value::Null)
        .await
        .unwrap();
    assert!(
        enable_resp.ok,
        "EnableAirDrop failed: {:?}",
        enable_resp.error
    );
    let status: ServiceStatus = serde_json::from_value(enable_resp.result.unwrap()).unwrap();
    assert_eq!(status.state, RadioLifecycleState::RunningUsb);
    assert!(status.crash_marker_present);
    assert!(status.airdrop_local_addr.is_some());
    assert_eq!(fw.list_active_rules().unwrap().len(), 2);
    assert!(proc_ctrl.is_radio_alive());

    // 6. SetVisibility(Everyone)
    let vis_resp = client
        .call(
            RpcMethod::SetVisibility,
            serde_json::json!({"mode": "everyone"}),
        )
        .await
        .unwrap();
    assert!(vis_resp.ok);
    let vis: VisibilityStatusResult = serde_json::from_value(vis_resp.result.unwrap()).unwrap();
    assert_eq!(vis.mode, ServiceVisibilityMode::Everyone);
    assert!(vis.expires_at_unix_ms.is_some());
    assert_eq!(vis.max_everyone_timeout_secs, 600);

    // 7. Upsert a peer and query ListPeers
    rt.upsert_peer(PeerInfo {
        peer_id: "iphone-16".into(),
        computer_name: "Test iPhone".into(),
        model_name: Some("iPhone17,1".into()),
        address: "[fe80::1%12]:8771".into(),
    })
    .unwrap();
    let peers_resp = client
        .call(RpcMethod::ListPeers, serde_json::Value::Null)
        .await
        .unwrap();
    assert!(peers_resp.ok);
    let peers: Vec<PeerInfo> = serde_json::from_value(peers_resp.result.unwrap()).unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer_id, "iphone-16");

    // 8. RestoreWifi -> cleans up radio, firewall rules, virtual adapter, crash marker, and returns Idle.
    let restore_resp = client
        .call(RpcMethod::RestoreWifi, serde_json::Value::Null)
        .await
        .unwrap();
    assert!(restore_resp.ok);
    let report: RestoreReport = serde_json::from_value(restore_resp.result.unwrap()).unwrap();
    assert_eq!(report.triggered_by, RestoreTrigger::ManualRequest);
    assert!(report.radio_process_terminated);
    assert_eq!(report.removed_firewall_rules.len(), 2);
    assert!(report.virtual_adapter_torn_down);
    assert!(report.crash_marker_cleared);

    let post_status_resp = client
        .call(RpcMethod::GetStatus, serde_json::Value::Null)
        .await
        .unwrap();
    let post_status: ServiceStatus =
        serde_json::from_value(post_status_resp.result.unwrap()).unwrap();
    assert_eq!(post_status.state, RadioLifecycleState::Idle);
    assert!(!post_status.crash_marker_present);
    assert!(post_status.airdrop_local_addr.is_none());

    // 9. Shutdown
    let shutdown_resp = client
        .call(RpcMethod::Shutdown, serde_json::Value::Null)
        .await
        .unwrap();
    assert!(shutdown_resp.ok);

    // Verify we observed StateChanged and WifiRestored events on the broadcast channel.
    let mut saw_running_usb = false;
    let mut saw_wifi_restored = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            ServiceEvent::StateChanged {
                to: RadioLifecycleState::RunningUsb,
                ..
            } => saw_running_usb = true,
            ServiceEvent::WifiRestored { .. } => saw_wifi_restored = true,
            _ => {}
        }
    }
    assert!(saw_running_usb);
    assert!(saw_wifi_restored);

    drop(client);
    server_task.await.unwrap();
}

#[tokio::test]
async fn pcie_takeover_requires_authorization_and_always_exits_via_restoring() {
    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier2_pcie_snapshot(), |cfg| {
        cfg.preflight_policy = PreflightPolicy::default(); // allow_pcie_takeover = false
        cfg.bind_airdrop_engine = false;
    });

    // Without authorization, Tier 2 PCIe is rejected in M1 USB-only mode.
    let denied = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(!denied.ok);
    assert_eq!(
        denied.error.unwrap().code,
        ServiceErrorCode::PreflightRejected
    );
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Unsupported);

    // Acknowledge Unsupported -> Idle.
    assert!(
        rt.handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::DisableAirDrop,
            serde_json::Value::Null,
        ))
        .await
        .ok
    );

    let mut events = rt.subscribe_events();
    // With explicit authorization, enters RunningPcie.
    let ok_pcie = rt
        .handle_rpc(ControlRpcRequest::new(
            3,
            RpcMethod::EnableAirDrop,
            serde_json::json!({ "allow_pcie_takeover": true }),
        ))
        .await;
    assert!(ok_pcie.ok);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningPcie);

    // Disabling RunningPcie MUST transition RunningPcie -> Restoring -> Idle.
    let stopped = rt
        .handle_rpc(ControlRpcRequest::new(
            4,
            RpcMethod::DisableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(stopped.ok);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);

    let mut transitions = Vec::new();
    while let Ok(ev) = events.try_recv() {
        if let ServiceEvent::StateChanged { from, to, .. } = ev {
            transitions.push((from, to));
        }
    }
    assert!(
        transitions.contains(&(
            RadioLifecycleState::RunningPcie,
            RadioLifecycleState::Restoring
        )),
        "PCIe disable must transition through Restoring, got {transitions:?}"
    );
    assert!(
        transitions.contains(&(RadioLifecycleState::Restoring, RadioLifecycleState::Idle)),
        "Restoring must complete to Idle, got {transitions:?}"
    );
}

#[test]
fn windows_service_config_defaults_to_delayed_auto_start() {
    let cfg = WindowsServiceConfig::default();
    assert_eq!(cfg.service_name, "JustDropService");
    assert_eq!(cfg.start_type, ServiceStartType::AutoStartDelayed);
    assert!(cfg.delayed_auto_start);
    assert_eq!(cfg.control_pipe_path, CONTROL_PIPE_PATH);
    assert_eq!(cfg.control_pipe_sddl, CONTROL_PIPE_SDDL);
    assert!(validate_control_pipe_sddl(&cfg.control_pipe_sddl).is_ok());
}

#[tokio::test]
async fn export_redacted_diagnostics_rejects_escape_and_symlink_lpe() {
    let tmp = TempDir::new().unwrap();
    let outside_dir = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });

    // 1. Absolute path outside diagnostics_export_dir MUST be rejected.
    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::ExportRedactedDiagnostics,
            serde_json::json!({ "output_dir": outside_dir.path() }),
        ))
        .await;
    assert!(!resp.ok, "external absolute output_dir MUST be rejected");
    assert_eq!(resp.error.unwrap().code, ServiceErrorCode::InvalidParams);

    // 2. Relative traversal ('../escape') MUST be rejected.
    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::ExportRedactedDiagnostics,
            serde_json::json!({ "output_dir": "../escape" }),
        ))
        .await;
    assert!(!resp.ok, "parent traversal output_dir MUST be rejected");
    assert_eq!(resp.error.unwrap().code, ServiceErrorCode::InvalidParams);

    // 3. Windows reserved device name & ADS colon MUST be rejected.
    for bad in ["CON", "bundle:stream"] {
        let resp = rt
            .handle_rpc(ControlRpcRequest::new(
                3,
                RpcMethod::ExportRedactedDiagnostics,
                serde_json::json!({ "output_dir": bad }),
            ))
            .await;
        assert!(!resp.ok, "unsafe output_dir '{bad}' MUST be rejected");
        assert_eq!(resp.error.unwrap().code, ServiceErrorCode::InvalidParams);
    }

    // 4. Symlink inside diagnostics_export_dir pointing to outside_dir MUST be rejected.
    #[cfg(unix)]
    {
        std::fs::create_dir_all(&rt.config().diagnostics_export_dir).unwrap();
        let symlink_path = rt.config().diagnostics_export_dir.join("evil-link");
        std::os::unix::fs::symlink(outside_dir.path(), &symlink_path).unwrap();

        let resp = rt
            .handle_rpc(ControlRpcRequest::new(
                4,
                RpcMethod::ExportRedactedDiagnostics,
                serde_json::json!({ "output_dir": "evil-link" }),
            ))
            .await;
        assert!(
            !resp.ok,
            "symlink escape inside export root MUST be rejected"
        );
        assert_eq!(resp.error.unwrap().code, ServiceErrorCode::CoreError);
        // Verify nothing was written to outside_dir.
        assert_eq!(std::fs::read_dir(outside_dir.path()).unwrap().count(), 0);
    }

    // 5. Valid absolute path strictly inside diagnostics_export_dir succeeds.
    let valid_inside = rt.config().diagnostics_export_dir.join("session-1");
    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            5,
            RpcMethod::ExportRedactedDiagnostics,
            serde_json::json!({ "output_dir": valid_inside }),
        ))
        .await;
    assert!(
        resp.ok,
        "confined absolute path should succeed: {:?}",
        resp.error
    );
    let exported: ExportedDiagnosticsResult = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert!(exported.written_json_path.unwrap().exists());
}

#[test]
fn os_radio_process_controller_uses_radio_id_flag() {
    let default_ctrl = OsRadioProcessController::new(None).unwrap();
    assert_eq!(default_ctrl.radio_id(), "usb0");
    assert_eq!(
        default_ctrl.build_usb_radio_args().unwrap(),
        vec!["--radio-id", "usb0"]
    );

    let custom_ctrl = OsRadioProcessController::with_radio_id(None, "usb-1").unwrap();
    assert_eq!(
        custom_ctrl.build_usb_radio_args().unwrap(),
        vec!["--radio-id", "usb-1"]
    );

    for invalid_id in ["", "../usb0", "usb 0", "bad\\id"] {
        assert!(
            OsRadioProcessController::with_radio_id(None, invalid_id).is_err(),
            "invalid radio_id '{invalid_id}' must be rejected"
        );
    }

    // PCIe radio support (`justdrop-radio-pcie --radio-id pcie0`).
    assert_eq!(default_ctrl.pcie_radio_id(), DEFAULT_PCIE_RADIO_ID);
    assert_eq!(
        default_ctrl.build_pcie_radio_args().unwrap(),
        vec!["--radio-id", "pcie0"]
    );
    assert_eq!(
        default_ctrl
            .build_radio_args(RadioTakeoverKind::Pcie)
            .unwrap(),
        vec!["--radio-id", "pcie0"]
    );
    let custom_pcie = OsRadioProcessController::with_binaries(None, None)
        .unwrap()
        .with_pcie_radio_id("pcie-1")
        .unwrap();
    assert_eq!(
        custom_pcie.build_pcie_radio_args().unwrap(),
        vec!["--radio-id", "pcie-1"]
    );
    assert!(
        OsRadioProcessController::new(None)
            .unwrap()
            .with_pcie_radio_id("../pcie0")
            .is_err()
    );
}

#[tokio::test]
async fn identity_rpc_and_contacts_only_cryptographic_peer_evaluation() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;

    let store = Arc::new(InMemorySecretStore::new());
    let rt = ServiceRuntime::with_motw_and_identity(
        cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Arc::new(RecordingMotwWriter::new()),
        store,
    )
    .unwrap();

    // 1. Initially SignedOut via GetIdentityStatus RPC.
    let status_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::GetIdentityStatus,
            serde_json::Value::Null,
        ))
        .await;
    assert!(status_resp.ok);
    let st: IdentityStatus = serde_json::from_value(status_resp.result.unwrap()).unwrap();
    assert_eq!(st, IdentityStatus::SignedOut);

    // 2. Switch to ContactsOnly while signed out -> rejects peers with IdentitySignedOut.
    let vis_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::SetVisibility,
            serde_json::json!({ "mode": "contacts_only" }),
        ))
        .await;
    assert!(vis_resp.ok);
    let spoofed = PeerIdentityClaim::unauthenticated("Alice's iPhone 16 Pro");
    assert_eq!(
        rt.evaluate_incoming_peer(&spoofed).unwrap(),
        AccessDecision::Reject(RejectReason::IdentitySignedOut)
    );

    // 3. Sign in with valid short-lived session (ASN.1 DER SEQUENCE bytes).
    let cert_der = vec![0x30, 0x06, 0x02, 0x04, 0x11, 0x22, 0x33, 0x44];
    let key_der = vec![0x30, 0x06, 0x04, 0x04, 0xaa, 0xbb, 0xcc, 0xdd];
    let own_device_cert = vec![0x30, 0x06, 0x02, 0x04, 0x55, 0x66, 0x77, 0x88];
    let own_fp = cert_sha256_fingerprint(&own_device_cert);
    let friend_email_hash = ContactHash::from_email("bob@icloud.com").unwrap();

    let mut book = ContactBook::new();
    book.upsert_contact(TrustedContact::new("contact-bob", vec![friend_email_hash]));
    let now = unix_now();
    book.upsert_own_device(VerifiedOwnDevice::new("9876543210", own_fp, now))
        .unwrap();

    let signed_in = rt
        .sign_in_identity(VerifiedSessionInput {
            account_dsid: "9876543210".to_string(),
            account_hint: "alice.smith@icloud.com".to_string(),
            session_token: zeroize::Zeroizing::new(b"opaque-short-lived-token".to_vec()),
            identity_cert: cert_der,
            identity_key: zeroize::Zeroizing::new(key_der),
            self_identifiers: vec![ContactHash::from_email("alice.smith@icloud.com").unwrap()],
            issued_at_unix: now.saturating_sub(60),
            expires_at_unix: now.saturating_add(30 * 24 * 60 * 60),
            contact_book: book,
            auto_accept_own_devices: true,
        })
        .unwrap();
    assert!(matches!(signed_in, IdentityStatus::Active { .. }));

    // 4. GetIdentityStatus RPC returns Active with redacted hint (no raw email).
    let active_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            3,
            RpcMethod::GetIdentityStatus,
            serde_json::Value::Null,
        ))
        .await;
    assert!(active_resp.ok);
    let active_status: IdentityStatus =
        serde_json::from_value(active_resp.result.unwrap()).unwrap();
    match active_status {
        IdentityStatus::Active {
            account_hint_redacted,
            own_device_count,
            contact_count,
            ..
        } => {
            assert_eq!(account_hint_redacted, "al***@icloud.com");
            assert_eq!(own_device_count, 1);
            assert_eq!(contact_count, 1);
        }
        other => panic!("expected Active identity status, got {other:?}"),
    }

    // 5. ContactsOnly cryptographic evaluation:
    //    - Spoofed display name without cert -> Reject(UnverifiedPeerIdentity)
    assert_eq!(
        rt.evaluate_incoming_peer(&spoofed).unwrap(),
        AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
    );
    //    - Verified own device -> AutoAcceptOwnDevice
    let own_claim = PeerIdentityClaim::verified(own_fp, vec![])
        .with_verified_dsid("9876543210")
        .with_device_name("Alice's iPhone 16 Pro");
    assert!(
        rt.evaluate_incoming_peer(&own_claim)
            .unwrap()
            .is_auto_accept()
    );
    //    - Verified trusted contact -> RequireUserPrompt with matched_contact_id
    let friend_fp = cert_sha256_fingerprint(&[0x30, 0x04, 0x02, 0x02, 0x99, 0x88]);
    let friend_claim = PeerIdentityClaim::verified(friend_fp, vec![friend_email_hash]);
    assert_eq!(
        rt.evaluate_incoming_peer(&friend_claim).unwrap(),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: Some("contact-bob".to_string()),
            is_verified_own_device: false,
        }
    );

    // 6. SignOutIdentity RPC wipes session and restores SignedOut.
    let out_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            4,
            RpcMethod::SignOutIdentity,
            serde_json::Value::Null,
        ))
        .await;
    assert!(out_resp.ok);
    let out: SignOutIdentityResult = serde_json::from_value(out_resp.result.unwrap()).unwrap();
    assert!(out.signed_out);
    assert_eq!(out.status, IdentityStatus::SignedOut);
    assert_eq!(rt.identity_status().unwrap(), IdentityStatus::SignedOut);
}

#[test]
fn wifi_restorer_invokes_oem_pnp_driver_rollback_for_pcie_recovery_and_standalone_bin() {
    let tmp = TempDir::new().unwrap();
    let marker_path = tmp.path().join("radio_takeover.marker.json");
    let store = CrashMarkerStore::new(&marker_path);
    store
        .write(&CrashMarker::new(
            RadioTakeoverKind::Pcie,
            "Realtek 8852CE WiFi 6E PCI-E NIC",
            r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01",
            Some(8852),
        ))
        .unwrap();

    let fw = Arc::new(MockFirewallManager::new());
    let proc_ctrl = Arc::new(MockRadioProcessController::new());
    proc_ctrl.set_running_pid(Some(8852));
    proc_ctrl.set_virtual_adapter_active(true);

    let oem = Arc::new(MockOemWifiDriverRestorer::new());
    let restorer = WifiRestorer::new(store, fw, proc_ctrl)
        .with_oem_restorer(Arc::clone(&oem) as Arc<dyn justdrop_service::OemWifiDriverRestorer>);

    let report = restorer
        .restore_wifi(RestoreTrigger::StartupCrashRecovery)
        .unwrap();
    assert_eq!(oem.call_count(), 1);
    assert_eq!(
        oem.last_hardware_id().as_deref(),
        Some(r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01")
    );
    let rollback = report
        .oem_driver_rollback
        .expect("PCIe crash recovery must populate oem_driver_rollback");
    assert!(rollback.attempted);
    assert!(rollback.restored);
    assert_eq!(rollback.method, "mock");

    // Verify PowerShell direct argv builder.
    let ps_args = OsOemWifiDriverRestorer::build_powershell_args(std::path::Path::new(
        r"C:\Program Files\JustDrop\scripts\restore-oem-wifi.ps1",
    ));
    assert!(ps_args.contains(&"-File".to_string()));
    assert!(ps_args.contains(&"-NoProfile".to_string()));

    // Verify standalone `justdrop-restore-wifi` binary works cleanly with --dry-run --json.
    let bin = env!("CARGO_BIN_EXE_justdrop-restore-wifi");
    let out = std::process::Command::new(bin)
        .args(["--dry-run", "--json"])
        .output()
        .expect("run justdrop-restore-wifi --dry-run --json");
    assert!(
        out.status.success(),
        "justdrop-restore-wifi failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from justdrop-restore-wifi");
    assert_eq!(json["dry_run"], true);
    assert_eq!(json["report"]["triggered_by"], "manual_request");
    assert_eq!(json["report"]["oem_driver_rollback"]["restored"], true);

    // Also verify --dry-run --quiet produces empty stdout and exit 0.
    let quiet = std::process::Command::new(bin)
        .args(["--dry-run", "--quiet"])
        .output()
        .expect("run justdrop-restore-wifi --dry-run --quiet");
    assert!(quiet.status.success());
    assert!(quiet.stdout.is_empty());
}

#[tokio::test]
async fn security_hardening_blocks_global_ipv6_send_system_paths_and_streams_wait_events() {
    use justdrop_service::{
        CallerIdentity, PendingOfferSummary, SetReceiveDirectoryResult, WaitEventsResult,
    };

    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = true;
    });

    // Enable AirDrop so SendFiles validation executes.
    let enable = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(enable.ok);

    // Issue #5: WaitEvents immediately returns recorded StateChanged events since seq 0.
    let ev_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::WaitEvents,
            serde_json::json!({ "since_seq": 0, "timeout_ms": 0 }),
        ))
        .await;
    assert!(ev_resp.ok);
    let ev_batch: WaitEventsResult = serde_json::from_value(ev_resp.result.unwrap()).unwrap();
    assert!(
        !ev_batch.events.is_empty() && ev_batch.latest_seq >= 1,
        "WaitEvents must return sequenced ServiceEvents"
    );

    // Issue #5: ListPendingTransfers returns empty list cleanly when idle.
    let pend_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            3,
            RpcMethod::ListPendingTransfers,
            serde_json::Value::Null,
        ))
        .await;
    assert!(pend_resp.ok);
    let pending: Vec<PendingOfferSummary> =
        serde_json::from_value(pend_resp.result.unwrap()).unwrap();
    assert!(pending.is_empty());

    // Issue #1: SendFiles rejects global IPv6 exfiltration target [2001:db8::1]:8771.
    let sample = tmp.path().join("photo.jpg");
    std::fs::write(&sample, b"jpeg-bytes").unwrap();
    let bad_target = rt
        .handle_rpc(ControlRpcRequest::new(
            4,
            RpcMethod::SendFiles,
            serde_json::json!({
                "target": "[2001:db8::1]:8771",
                "paths": [sample]
            }),
        ))
        .await;
    assert!(
        !bad_target.ok,
        "global IPv6 SendFiles target MUST be rejected"
    );
    assert_eq!(
        bad_target.error.unwrap().code,
        ServiceErrorCode::InvalidParams
    );

    // Issue #1: SendFiles rejects restricted OS/system paths (C:\Windows\System32\config\SAM).
    let bad_sys_path = rt
        .handle_rpc(ControlRpcRequest::new(
            5,
            RpcMethod::SendFiles,
            serde_json::json!({
                "target": "[fe80::1%12]:8771",
                "paths": ["C:\\Windows\\System32\\config\\SAM"]
            }),
        ))
        .await;
    assert!(
        !bad_sys_path.ok,
        "restricted Windows system path MUST be rejected"
    );
    assert_eq!(
        bad_sys_path.error.unwrap().code,
        ServiceErrorCode::InvalidParams
    );

    // Issue #15: SetReceiveDirectory updates live receive_dir and rejects restricted system dirs.
    let bad_recv = rt
        .handle_rpc(ControlRpcRequest::new(
            6,
            RpcMethod::SetReceiveDirectory,
            serde_json::json!({ "path": "C:\\Windows\\Temp" }),
        ))
        .await;
    assert!(
        !bad_recv.ok,
        "restricted system receive_dir MUST be rejected"
    );

    let custom_recv = tmp.path().join("user-downloads");
    let ok_recv = rt
        .handle_rpc(ControlRpcRequest::new(
            7,
            RpcMethod::SetReceiveDirectory,
            serde_json::json!({ "path": custom_recv }),
        ))
        .await;
    assert!(
        ok_recv.ok,
        "SetReceiveDirectory failed: {:?}",
        ok_recv.error
    );
    let set_res: SetReceiveDirectoryResult =
        serde_json::from_value(ok_recv.result.unwrap()).unwrap();
    assert_eq!(set_res.receive_dir, custom_recv);
    assert_eq!(rt.status().unwrap().receive_dir, Some(custom_recv));

    // Issue #19: Per-SID identity scoping isolates two distinct Windows user SIDs.
    let alice = CallerIdentity {
        sid: Some("S-1-5-21-1001".into()),
        is_privileged: true,
        ..CallerIdentity::default()
    };
    let bob = CallerIdentity {
        sid: Some("S-1-5-21-1002".into()),
        is_privileged: true,
        ..CallerIdentity::default()
    };
    let alice_st = rt
        .handle_rpc_with_caller(
            ControlRpcRequest::new(8, RpcMethod::GetIdentityStatus, serde_json::Value::Null),
            alice,
        )
        .await;
    assert!(alice_st.ok);
    let bob_st = rt
        .handle_rpc_with_caller(
            ControlRpcRequest::new(9, RpcMethod::GetIdentityStatus, serde_json::Value::Null),
            bob,
        )
        .await;
    assert!(bob_st.ok);
}

fn realtek_8852ce_snapshot() -> RawSystemSnapshot {
    let mut snap = tier1_usb_snapshot();
    snap.adapters = vec![RawAdapter {
        friendly_name: "Realtek 8852CE WiFi 6E PCI-E NIC".into(),
        description: Some("Realtek 8852CE WiFi 6E PCI-E NIC".into()),
        manufacturer: Some("Realtek Semiconductor Corp.".into()),
        hardware_ids: vec![
            r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01".into(),
            r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC".into(),
        ],
        driver_version: Some("6001.16.172.0".into()),
        driver_provider: Some("Realtek Semiconductor Corp.".into()),
        bus_hint: BusType::Pci,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: Some("BC:C7:46:A3:19:30".into()),
        ipv4_addresses: Vec::new(),
        ipv6_addresses: Vec::new(),
        connected_ssid: None,
    }];
    snap
}

struct FailingSpawnRadioController;

impl RadioProcessController for FailingSpawnRadioController {
    fn spawn_radio(
        &self,
        _kind: RadioTakeoverKind,
        _hardware_id: &str,
    ) -> justdrop_service::Result<Option<u32>> {
        Err(ServiceError::Watchdog {
            reason: "simulated justdrop-radio-pcie.exe spawn failure".into(),
        })
    }

    fn terminate_radio(&self) -> justdrop_service::Result<bool> {
        Ok(false)
    }

    fn is_radio_alive(&self) -> bool {
        false
    }

    fn teardown_virtual_adapter(&self, _alias: &str) -> justdrop_service::Result<bool> {
        Ok(false)
    }
}

#[test]
fn pci_hardware_id_validation_rejects_injection_and_normalizes_ven_dev() {
    assert_eq!(
        validate_pci_hardware_id(r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01").unwrap(),
        r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01"
    );
    assert_eq!(
        normalize_pci_bind_hardware_id(r"pci\ven_10ec&dev_c852&subsys_c85210ec&rev_01").unwrap(),
        r"PCI\VEN_10EC&DEV_C852"
    );
    assert_eq!(
        normalize_pci_bind_hardware_id(r"PCI\VEN_10EC&DEV_8922").unwrap(),
        r"PCI\VEN_10EC&DEV_8922"
    );

    let injection_payloads = [
        "",
        r"PCI\VEN_10EC&DEV_C852; calc.exe",
        r"PCI\VEN_10EC&DEV_C852$(whoami)",
        "PCI\\VEN_10EC&DEV_C852`echo pwn`",
        r"PCI\VEN_10EC&DEV_C852 | whoami",
        "PCI\\VEN_10EC&DEV_C852' -DryRun",
        "PCI\\VEN_10EC&DEV_C852\" -DryRun",
        "PCI\\VEN_10EC&DEV_C852\nwhoami",
        r"USB\VID_2357&PID_012D",
        r"PCI\VEN_ZZZZ&DEV_C852",
        r"PCI\VEN_10EC&DEV_C85",
        r"PCI\VEN_10EC",
    ];
    for payload in injection_payloads {
        let err = validate_pci_hardware_id(payload)
            .expect_err(&format!("unsafe or malformed HWID '{payload}' MUST fail"));
        assert_eq!(err.code(), ServiceErrorCode::WatchdogError);
    }
}

#[test]
fn os_pcie_regproxy_binder_discovers_package_verifies_dll_and_builds_safe_args() {
    let tmp = TempDir::new().unwrap();
    let driver_dir = tmp.path().join("driver").join("regproxy");
    let scripts_dir = driver_dir.join("scripts");
    std::fs::create_dir_all(&scripts_dir).unwrap();
    let script_path = scripts_dir.join("install-regproxy.ps1");
    std::fs::write(&script_path, "# stub script\n").unwrap();
    std::fs::write(driver_dir.join("regproxy.inf"), "[Version]\n").unwrap();

    // Missing justdrop_regproxy.dll MUST fail cleanly before invoking PowerShell and localize.
    let missing_dll_binder = OsPcieRegproxyBinder::discover_in_dir(tmp.path());
    assert_eq!(
        missing_dll_binder.script_path(),
        Some(script_path.as_path())
    );
    assert_eq!(missing_dll_binder.driver_dir(), Some(driver_dir.as_path()));
    let err = missing_dll_binder
        .verify_driver_package()
        .expect_err("missing justdrop_regproxy.dll MUST fail package verification");
    assert_eq!(err.code(), ServiceErrorCode::WatchdogError);
    let rpc = err.to_rpc_error();
    assert!(rpc.why_en.contains("justdrop_regproxy.dll"));
    assert!(rpc.why_zh.contains("justdrop_regproxy.dll"));

    // Once justdrop_regproxy.dll exists, package verification and argv construction succeed.
    std::fs::write(driver_dir.join("justdrop_regproxy.dll"), b"MZ-stub").unwrap();
    let ready_binder = OsPcieRegproxyBinder::discover_in_dir(tmp.path());
    let (resolved_script, resolved_dir) = ready_binder.verify_driver_package().unwrap();
    assert_eq!(resolved_script, script_path);
    assert_eq!(resolved_dir, driver_dir);

    let args = OsPcieRegproxyBinder::build_powershell_args(
        &resolved_script,
        &resolved_dir,
        r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01",
    )
    .unwrap();
    assert_eq!(
        args,
        vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-File".to_string(),
            resolved_script.to_string_lossy().into_owned(),
            "-DriverDir".to_string(),
            resolved_dir.to_string_lossy().into_owned(),
            "-HardwareId".to_string(),
            r"PCI\VEN_10EC&DEV_C852".to_string(),
            "-Force".to_string(),
        ]
    );

    // Injection attempt through build_powershell_args is rejected.
    assert!(
        OsPcieRegproxyBinder::build_powershell_args(
            &resolved_script,
            &resolved_dir,
            r"PCI\VEN_10EC&DEV_C852; whoami",
        )
        .is_err()
    );
}

#[test]
fn pcie_firmware_presence_helper_validates_rtw89_blobs_and_rejects_invalid_files() {
    assert_eq!(
        expected_pcie_firmware_rel_path(r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01"),
        Some(RTW89_8852C_FIRMWARE_REL_PATH)
    );
    assert_eq!(
        expected_pcie_firmware_rel_path(r"PCI\VEN_10EC&DEV_8922"),
        Some(RTW89_8922A_FIRMWARE_REL_PATH)
    );
    assert_eq!(
        expected_pcie_firmware_rel_path(r"PCI\VEN_8086&DEV_2725"),
        None
    );

    let tmp = TempDir::new().unwrap();
    let fw_root = tmp.path().join("firmware");
    let dirs = vec![fw_root.clone()];

    // Non-Realtek PCIe adapter returns Ok(None).
    assert!(
        verify_pcie_firmware_present(r"PCI\VEN_8086&DEV_2725", &dirs)
            .unwrap()
            .is_none()
    );

    // Missing RTL8852CE firmware fails with localized bilingual error naming exact path.
    let err = verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC", &dirs)
        .expect_err("missing firmware MUST fail");
    let rpc = err.to_rpc_error();
    assert!(rpc.why_en.contains("rtw89/rtw8852c_fw-1.bin"));
    assert!(
        rpc.how_to_fix_zh
            .contains(r"C:\ProgramData\JustDrop\firmware\rtw89\rtw8852c_fw-1.bin")
    );

    // Truncated (<1024 B) file is rejected.
    let fw_file = fw_root.join("rtw89").join("rtw8852c_fw-1.bin");
    std::fs::create_dir_all(fw_file.parent().unwrap()).unwrap();
    std::fs::write(&fw_file, vec![0u8; 64]).unwrap();
    assert!(verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_C852", &dirs).is_err());

    // Valid regular file (>=1024 B) passes presence check.
    std::fs::write(&fw_file, vec![0xA5u8; 4096]).unwrap();
    let found = verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_C852", &dirs)
        .unwrap()
        .expect("RTL8852CE firmware should be found");
    assert_eq!(found.relative_path, RTW89_8852C_FIRMWARE_REL_PATH);
    assert_eq!(found.found_path.as_deref(), Some(fw_file.as_path()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_root = tmp.path().join("sym-fw");
        std::fs::create_dir_all(sym_root.join("rtw89")).unwrap();
        symlink(&fw_file, sym_root.join("rtw89").join("rtw8852c_fw-1.bin")).unwrap();
        assert!(
            verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_C852", &[sym_root]).is_err(),
            "symlinked firmware file MUST be rejected"
        );
    }
}

#[tokio::test]
async fn pcie_enable_persists_crash_marker_before_binding_regproxy_and_skips_for_usb() {
    // 1. PCIe path: CrashMarker MUST already exist on disk when bind_regproxy is invoked.
    let tmp = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;
    let marker_path = cfg.crash_marker_path.clone();

    let binder = Arc::new(MockPcieRegproxyBinder::new());
    let marker_seen_before_bind = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let marker_seen = Arc::clone(&marker_seen_before_bind);
        let marker_path_hook = marker_path.clone();
        binder.set_on_bind_hook(move |_hwid| {
            if marker_path_hook.exists() {
                marker_seen.store(true, std::sync::atomic::Ordering::Release);
            }
        });
    }
    let oem_restorer = Arc::new(MockOemWifiDriverRestorer::new());
    let rt = ServiceRuntime::with_pcie_backends(
        cfg,
        Arc::new(MockProbe::new(realtek_8852ce_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Some(Arc::clone(&oem_restorer) as Arc<dyn justdrop_service::OemWifiDriverRestorer>),
        Some(Arc::clone(&binder) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();

    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::json!({ "allow_pcie_takeover": true }),
        ))
        .await;
    assert!(resp.ok, "PCIe EnableAirDrop failed: {:?}", resp.error);
    let status: ServiceStatus = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(status.state, RadioLifecycleState::RunningPcie);
    assert!(
        marker_seen_before_bind.load(std::sync::atomic::Ordering::Acquire),
        "CrashMarker MUST be persisted on disk BEFORE PcieRegproxyBinder::bind_regproxy runs"
    );
    assert_eq!(binder.bind_call_count(), 1);
    assert_eq!(binder.script_exec_count(), 1);
    assert_eq!(
        binder.recorded_hardware_ids(),
        vec![r"PCI\VEN_10EC&DEV_C852".to_string()]
    );
    assert_eq!(oem_restorer.call_count(), 0);

    // Disabling PCIe MUST route through Restoring -> Idle and invoke OEM Wi-Fi rollback.
    let dis = rt
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::DisableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(dis.ok);
    let dis_status: ServiceStatus = serde_json::from_value(dis.result.unwrap()).unwrap();
    assert_eq!(dis_status.state, RadioLifecycleState::Idle);
    assert!(!dis_status.crash_marker_present);
    assert_eq!(oem_restorer.call_count(), 1);

    // 2. USB path: PcieRegproxyBinder MUST NOT be invoked for Tier 1 USB takeover.
    let usb_tmp = TempDir::new().unwrap();
    let mut usb_cfg = ServiceConfig::with_data_dir(usb_tmp.path());
    usb_cfg.bind_airdrop_engine = false;
    let usb_binder = Arc::new(MockPcieRegproxyBinder::new());
    let usb_rt = ServiceRuntime::with_pcie_backends(
        usb_cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Some(Arc::new(MockOemWifiDriverRestorer::new())),
        Some(Arc::clone(&usb_binder) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();
    let usb_resp = usb_rt
        .handle_rpc(ControlRpcRequest::new(
            3,
            RpcMethod::EnableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(usb_resp.ok);
    let usb_status: ServiceStatus = serde_json::from_value(usb_resp.result.unwrap()).unwrap();
    assert_eq!(usb_status.state, RadioLifecycleState::RunningUsb);
    assert_eq!(
        usb_binder.bind_call_count(),
        0,
        "Tier 1 USB takeover must NEVER invoke PCIe regproxy binder"
    );
}

#[tokio::test]
async fn pcie_enable_skips_rebind_when_regproxy_already_bound() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;

    let binder = Arc::new(MockPcieRegproxyBinder::new());
    binder.set_already_bound(true);

    let rt = ServiceRuntime::with_pcie_backends(
        cfg,
        Arc::new(MockProbe::new(realtek_8852ce_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Some(Arc::new(MockOemWifiDriverRestorer::new())),
        Some(Arc::clone(&binder) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();

    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::json!({ "allow_pcie_takeover": true }),
        ))
        .await;
    assert!(resp.ok, "EnableAirDrop failed: {:?}", resp.error);
    assert_eq!(binder.bind_call_count(), 1);
    assert_eq!(
        binder.script_exec_count(),
        0,
        "already-bound regproxy must skip re-running install-regproxy.ps1"
    );
}

#[tokio::test]
async fn pcie_enable_rolls_back_oem_wifi_when_regproxy_bind_or_spawn_fails() {
    // Case A: bind_regproxy fails (e.g. missing justdrop_regproxy.dll).
    let tmp_a = TempDir::new().unwrap();
    let mut cfg_a = ServiceConfig::with_data_dir(tmp_a.path());
    cfg_a.bind_airdrop_engine = false;

    let binder_a = Arc::new(MockPcieRegproxyBinder::new());
    binder_a.set_failure(Some(
        "UMDF 2 regproxy driver binary (justdrop_regproxy.dll) not found; cannot bind built-in PCIe adapter to regproxy"
            .into(),
    ));
    let oem_a = Arc::new(MockOemWifiDriverRestorer::new());
    let rt_a = ServiceRuntime::with_pcie_backends(
        cfg_a,
        Arc::new(MockProbe::new(realtek_8852ce_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Some(Arc::clone(&oem_a) as Arc<dyn justdrop_service::OemWifiDriverRestorer>),
        Some(Arc::clone(&binder_a) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();

    let resp_a = rt_a
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::json!({ "allow_pcie_takeover": true }),
        ))
        .await;
    assert!(!resp_a.ok);
    let rpc_err = resp_a.error.unwrap();
    assert_eq!(rpc_err.code, ServiceErrorCode::WatchdogError);
    assert!(rpc_err.why_zh.contains("justdrop_regproxy.dll"));
    assert_eq!(oem_a.call_count(), 1);
    let st_a = rt_a.status().unwrap();
    assert_eq!(st_a.state, RadioLifecycleState::Idle);
    assert!(!st_a.crash_marker_present);

    // Case B: bind_regproxy succeeds, then radio spawn fails -> MUST roll back OEM Wi-Fi + return Idle.
    let tmp_b = TempDir::new().unwrap();
    let mut cfg_b = ServiceConfig::with_data_dir(tmp_b.path());
    cfg_b.bind_airdrop_engine = false;

    let binder_b = Arc::new(MockPcieRegproxyBinder::new());
    let oem_b = Arc::new(MockOemWifiDriverRestorer::new());
    let fw_b = Arc::new(MockFirewallManager::new());
    let rt_b = ServiceRuntime::with_pcie_backends(
        cfg_b,
        Arc::new(MockProbe::new(realtek_8852ce_snapshot())),
        Arc::clone(&fw_b) as Arc<dyn FirewallManager>,
        Arc::new(FailingSpawnRadioController),
        Some(Arc::clone(&oem_b) as Arc<dyn justdrop_service::OemWifiDriverRestorer>),
        Some(Arc::clone(&binder_b) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();

    let resp_b = rt_b
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::EnableAirDrop,
            serde_json::json!({ "allow_pcie_takeover": true }),
        ))
        .await;
    assert!(!resp_b.ok);
    assert_eq!(binder_b.bind_call_count(), 1);
    assert_eq!(
        oem_b.call_count(),
        1,
        "post-bind radio failure MUST roll back regproxy -> OEM Wi-Fi"
    );
    assert!(
        oem_b
            .last_hardware_id()
            .as_deref()
            .is_some_and(|h| h.contains("VEN_10EC") && h.contains("DEV_C852")),
        "OEM rollback should receive the PCIe adapter HWID from CrashMarker"
    );
    assert!(fw_b.list_active_rules().unwrap().is_empty());
    let st_b = rt_b.status().unwrap();
    assert_eq!(st_b.state, RadioLifecycleState::Idle);
    assert!(!st_b.crash_marker_present);
}

#[tokio::test]
async fn pcie_real_radio_mode_rejects_missing_rtw89_firmware_before_binding_regproxy() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;
    cfg.enable_real_radio_dataplane = true;
    cfg.firmware_search_dirs = vec![tmp.path().join("empty-firmware")];

    let binder = Arc::new(MockPcieRegproxyBinder::new());
    let oem = Arc::new(MockOemWifiDriverRestorer::new());
    let rt = ServiceRuntime::with_pcie_backends(
        cfg,
        Arc::new(MockProbe::new(realtek_8852ce_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Some(Arc::clone(&oem) as Arc<dyn justdrop_service::OemWifiDriverRestorer>),
        Some(Arc::clone(&binder) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();

    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::json!({ "allow_pcie_takeover": true }),
        ))
        .await;
    assert!(!resp.ok);
    let err = resp.error.unwrap();
    assert_eq!(err.code, ServiceErrorCode::WatchdogError);
    assert!(err.why_en.contains("rtw89/rtw8852c_fw-1.bin"));
    assert!(err.why_zh.contains("rtw89/rtw8852c_fw-1.bin"));
    assert_eq!(
        binder.bind_call_count(),
        0,
        "missing firmware MUST abort BEFORE touching regproxy or OEM Wi-Fi"
    );
    assert_eq!(oem.call_count(), 0);
    let st = rt.status().unwrap();
    assert_eq!(st.state, RadioLifecycleState::Idle);
    assert!(!st.crash_marker_present);
}

#[tokio::test]
async fn discovered_peers_deduplicate_by_ipv6_and_never_pollute_with_inbound_discover() {
    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::with_data_dir(tmp.path());
    let rt = ServiceRuntime::new(
        cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
    )
    .unwrap();

    // Upserting the same iPhone IPv6 via AWDL probe and then via mDNS must deduplicate
    // cleanly into a single peer entry rather than duplicating the device in the radar UI.
    rt.upsert_discovered_peer(
        PeerInfo {
            peer_id: "9a:da:23:35:1f:93".into(),
            computer_name: "w1nter".into(),
            model_name: Some("iPhone".into()),
            address: "[fe80::98da:23ff:fe35:1f93%5]:8770".into(),
        },
        Some(0x08B),
    )
    .unwrap();
    rt.upsert_discovered_peer(
        PeerInfo {
            peer_id: "6f9481c269ca".into(),
            computer_name: "w1nter".into(),
            model_name: Some("iPhone".into()),
            address: "[fe80::98da:23ff:fe35:1f93%5]:8770".into(),
        },
        Some(0x1b3fb),
    )
    .unwrap();

    let resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::ListPeers,
            serde_json::Value::Null,
        ))
        .await;
    assert!(resp.ok);
    let peers: Vec<PeerInfo> = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer_id, "6f9481c269ca");
    assert_eq!(peers[0].computer_name, "w1nter");
    assert_eq!(peers[0].model_name.as_deref(), Some("iPhone"));
    assert_eq!(peers[0].address, "[fe80::98da:23ff:fe35:1f93%5]:8770");

    // Removing by peer_id cleans up the entry.
    rt.remove_peer("6f9481c269ca").unwrap();
    let resp2 = rt
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::ListPeers,
            serde_json::Value::Null,
        ))
        .await;
    let peers2: Vec<PeerInfo> = serde_json::from_value(resp2.result.unwrap()).unwrap();
    assert!(peers2.is_empty());
}

#[tokio::test]
async fn active_outbound_transfer_ip_tracking_refcounts_and_cleans_up_on_drop_and_send() {
    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = true;
        cfg.allow_loopback_send_target = true;
    });

    let ip_a: Ipv6Addr = "fe80::98da:23ff:fe35:1f93".parse().unwrap();
    let ip_b: Ipv6Addr = "fe80::1122:33ff:fe44:5566".parse().unwrap();

    // 1. Direct RAII refcount guard tracking across overlapping transfers and distinct peers.
    assert!(!rt.is_outbound_transfer_active(ip_a));
    assert_eq!(rt.active_outbound_transfer_count(ip_a), 0);
    assert!(!rt.is_outbound_transfer_active(ip_b));

    let guard_a1 = rt.track_active_outbound_ip(ip_a).unwrap();
    assert_eq!(guard_a1.ip(), ip_a);
    assert!(rt.is_outbound_transfer_active(ip_a));
    assert_eq!(rt.active_outbound_transfer_count(ip_a), 1);
    assert!(!rt.is_outbound_transfer_active(ip_b));

    let guard_a2 = rt.track_active_outbound_ip(ip_a).unwrap();
    let guard_b1 = rt.track_active_outbound_ip(ip_b).unwrap();
    assert_eq!(rt.active_outbound_transfer_count(ip_a), 2);
    assert_eq!(rt.active_outbound_transfer_count(ip_b), 1);

    // Dropping one guard for ip_a must keep ip_a active until the last transfer finishes.
    drop(guard_a1);
    assert!(rt.is_outbound_transfer_active(ip_a));
    assert_eq!(rt.active_outbound_transfer_count(ip_a), 1);
    assert!(rt.is_outbound_transfer_active(ip_b));

    drop(guard_a2);
    assert!(!rt.is_outbound_transfer_active(ip_a));
    assert_eq!(rt.active_outbound_transfer_count(ip_a), 0);
    assert!(rt.is_outbound_transfer_active(ip_b));

    drop(guard_b1);
    assert!(!rt.is_outbound_transfer_active(ip_b));
    assert_eq!(rt.active_outbound_transfer_count(ip_b), 0);

    // 2. End-to-end SendFiles RPC holds active_outbound_ips while in flight and releases it on finish.
    let enable_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            1,
            RpcMethod::EnableAirDrop,
            serde_json::Value::Null,
        ))
        .await;
    assert!(
        enable_resp.ok,
        "EnableAirDrop failed: {:?}",
        enable_resp.error
    );
    let status: ServiceStatus = serde_json::from_value(enable_resp.result.unwrap()).unwrap();
    let target_addr = status
        .airdrop_local_addr
        .expect("airdrop_local_addr must be bound");

    // Set visibility to Everyone so our own local receiver accepts the /Ask and holds an IncomingOffer
    // pending while we assert `is_outbound_transfer_active(Ipv6Addr::LOCALHOST) == true`.
    let vis_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            2,
            RpcMethod::SetVisibility,
            serde_json::json!({ "mode": "everyone" }),
        ))
        .await;
    assert!(vis_resp.ok);

    let sample = tmp.path().join("outbound-guard-test.bin");
    std::fs::write(&sample, vec![0x42u8; 4096]).unwrap();

    let mut events = rt.subscribe_events();
    let send_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            3,
            RpcMethod::SendFiles,
            serde_json::json!({
                "target": target_addr,
                "paths": [sample]
            }),
        ))
        .await;
    assert!(send_resp.ok, "SendFiles failed: {:?}", send_resp.error);
    let send_res: justdrop_service::SendFilesResult =
        serde_json::from_value(send_resp.result.unwrap()).unwrap();
    let outbound_tid = send_res.transfer_id.expect("expected transfer_id");

    // Immediately after SendFiles queues the upload, Ipv6Addr::LOCALHOST must be tracked active!
    assert!(
        rt.is_outbound_transfer_active(Ipv6Addr::LOCALHOST),
        "active_outbound_ips must track target IP while outbound transfer is in flight"
    );
    assert_eq!(rt.active_outbound_transfer_count(Ipv6Addr::LOCALHOST), 1);

    // Cancel the outbound transfer and wait for the terminal TransferFailed event.
    let cancel_resp = rt
        .handle_rpc(ControlRpcRequest::new(
            4,
            RpcMethod::CancelTransfer,
            serde_json::json!({ "transfer_id": outbound_tid }),
        ))
        .await;
    assert!(cancel_resp.ok);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ServiceEvent::TransferFailed { transfer_id, .. }) = events.recv().await
                && transfer_id == outbound_tid
            {
                break;
            }
        }
    })
    .await
    .expect("expected TransferFailed event after CancelTransfer");

    // Wait briefly for the spawned task's RAII guard drop right after `finish(...)`.
    tokio::time::timeout(Duration::from_secs(2), async {
        while rt.is_outbound_transfer_active(Ipv6Addr::LOCALHOST) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("active_outbound_ips entry must be cleaned up once SendFiles finishes");
    assert_eq!(rt.active_outbound_transfer_count(Ipv6Addr::LOCALHOST), 0);
}
