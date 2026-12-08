//! Comprehensive unit and async integration tests for `justdrop-service`.

use justdrop_core::{
    Advert, BleAdvertiser, CmsTrustAnchor, MockBleAdvertiser, OID_APPLE_APP_INTEGRATION_CA,
    OID_APPLE_APP_INTEGRATION_CA_G3, OID_APPLE_ID_VALIDATION_RECORD_SIGNING, RecordingMotwWriter,
    SendOutcome, cms::sign_ecdsa_p256_pkcs8_for_tests,
    upstream::owly_airdrop::proto::plist as ad_plist,
};
use justdrop_diag::{
    BleCapabilities, BusType, HostMetadata, MockProbe, OsInfo, RawAdapter, RawSystemSnapshot,
    SecurityEnvironment, SystemProbe, TelemetrySnapshot,
};
use justdrop_identity::{
    AccessDecision, ContactBook, ContactHash, IdentityStatus, InMemorySecretStore,
    PeerIdentityClaim, RejectReason, SESSION_SECRET_KEY, SecretStore, TrustedContact,
    VerifiedOwnDevice, VerifiedSessionInput, cert_sha256_fingerprint, encode_base64,
    encode_pem_block, session_key_for_user_sid, unix_now,
};
use justdrop_service::{
    ALLOWED_RPC_METHODS, AutoReleasePolicyResult, CONTROL_PIPE_PATH, CONTROL_PIPE_SDDL,
    CallerIdentity, ContactIdentifierKind, ContactSummary, ControlRpcClient, ControlRpcRequest,
    ControlRpcResponse, CrashMarker, CrashMarkerStore, DEFAULT_PCIE_RADIO_ID, DiagnosticsRpcResult,
    DuplexRpcTransport, ExportedDiagnosticsResult, FallbackVisibility, FirewallDirection,
    FirewallManager, FirewallProtocol, FirewallRuleSpec, ListContactsResult, MockFirewallManager,
    MockOemWifiDriverRestorer, MockPcieRegproxyBinder, MockRadioProcessController,
    OemWifiDriverRestorer, OsOemWifiDriverRestorer, OsPcieRegproxyBinder, OsRadioProcessController,
    OwnDeviceSummary, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
    PcieRegproxyBinder, PeerInfo, PendingOfferSummary, PowerEvent, PreflightPolicy,
    RTLWIFI_8821AE_FIRMWARE_REL_PATH, RTW89_8852B_FIRMWARE_REL_PATH, RTW89_8852C_FIRMWARE_REL_PATH,
    RTW89_8922A_FIRMWARE_REL_PATH, RadioLifecycleState, RadioProcessController, RadioStateMachine,
    RadioTakeoverKind, RemoveContactResult, RemoveOwnDeviceResult, RestoreReport, RestoreTrigger,
    RpcError, RpcMethod, SendFilesResult, ServiceConfig, ServiceError, ServiceErrorCode,
    ServiceEvent, ServiceRuntime, ServiceStartType, ServiceStatus, ServiceVisibilityMode,
    SetAutoAcceptOwnDevicesResult, SetDeviceNameResult, SetReceiveDirectoryResult,
    SignOutIdentityResult, StartBluetoothServiceResult, TransferActionResult, VisibilityConfig,
    VisibilityController, VisibilityStatusResult, WifiRestorer, WindowsServiceConfig,
    build_peer_identity_claim, build_peer_identity_claim_with_anchors,
    build_peer_identity_claim_with_tls_and_anchors, expected_pcie_firmware_rel_path,
    map_win32_power_event, normalize_pci_bind_hardware_id, resolve_service_identity_dir,
    rewrite_link_local_scope_id, serve_rpc_stream_until_shutdown, validate_airdrop_url,
    validate_control_pipe_sddl, validate_device_name, validate_pci_hardware_id,
    validate_user_owned_path, verify_pcie_firmware_present,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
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
        ..BleCapabilities::default()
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

fn pci_snapshot(
    name: &str,
    desc: &str,
    mfr: &str,
    hwids: &[&str],
    drv_ver: &str,
    mac: Option<&str>,
) -> RawSystemSnapshot {
    let mut snap = tier1_usb_snapshot();
    snap.adapters = vec![RawAdapter {
        friendly_name: name.into(),
        description: Some(desc.into()),
        manufacturer: Some(mfr.into()),
        hardware_ids: hwids.iter().map(|s| (*s).into()).collect(),
        driver_version: Some(drv_ver.into()),
        driver_provider: Some(mfr.into()),
        bus_hint: BusType::Pci,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: mac.map(Into::into),
        ipv4_addresses: Vec::new(),
        ipv6_addresses: Vec::new(),
        connected_ssid: None,
    }];
    snap
}

fn tier2_pcie_snapshot() -> RawSystemSnapshot {
    pci_snapshot(
        "Intel(R) Wi-Fi 6E AX210 160MHz",
        "Intel Wi-Fi 6E AX210",
        "Intel",
        &[r"PCI\VEN_8086&DEV_2725&SUBSYS_00248086"],
        "23.60.1.2",
        Some("11:22:33:44:55:66"),
    )
}

fn tier4_unsupported_snapshot() -> RawSystemSnapshot {
    pci_snapshot(
        "Qualcomm FastConnect 7800 Wi-Fi 7",
        "Qualcomm Wi-Fi 7",
        "Qualcomm",
        &[r"PCI\VEN_17CB&DEV_1107"],
        "3.0.0.1",
        None,
    )
}

fn realtek_8852ce_snapshot() -> RawSystemSnapshot {
    pci_snapshot(
        "Realtek 8852CE WiFi 6E PCI-E NIC",
        "Realtek 8852CE WiFi 6E PCI-E NIC",
        "Realtek Semiconductor Corp.",
        &[
            r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01",
            r"PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC",
        ],
        "6001.16.172.0",
        Some("BC:C7:46:A3:19:30"),
    )
}

fn realtek_8821ae_snapshot() -> RawSystemSnapshot {
    pci_snapshot(
        "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC",
        "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC",
        "Realtek Semiconductor Corp.",
        &[
            r"PCI\VEN_10EC&DEV_8821&SUBSYS_882110EC&REV_00",
            r"PCI\VEN_10EC&DEV_8821&SUBSYS_882110EC",
        ],
        "2024.0.10.221",
        Some("AC:D1:B8:12:34:56"),
    )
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
        Arc::clone(&proc_ctrl) as Arc<dyn RadioProcessController>,
        motw,
    )
    .expect("ServiceRuntime::with_motw should succeed");
    (rt, fw, proc_ctrl)
}

struct PcieTestHarness {
    _tmp: TempDir,
    rt: Arc<ServiceRuntime>,
    fw: Arc<MockFirewallManager>,
    oem: Arc<MockOemWifiDriverRestorer>,
    binder: Arc<MockPcieRegproxyBinder>,
}

fn make_pcie_runtime(
    snapshot: RawSystemSnapshot,
    proc_ctrl: Arc<dyn RadioProcessController>,
    configure: impl FnOnce(&TempDir, &mut ServiceConfig, &Arc<MockPcieRegproxyBinder>),
) -> PcieTestHarness {
    let tmp = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;
    let binder = Arc::new(MockPcieRegproxyBinder::new());
    configure(&tmp, &mut cfg, &binder);
    let fw = Arc::new(MockFirewallManager::new());
    let oem = Arc::new(MockOemWifiDriverRestorer::new());
    let rt = ServiceRuntime::with_pcie_backends(
        cfg,
        Arc::new(MockProbe::new(snapshot)),
        Arc::clone(&fw) as Arc<dyn FirewallManager>,
        proc_ctrl,
        Some(Arc::clone(&oem) as Arc<dyn OemWifiDriverRestorer>),
        Some(Arc::clone(&binder) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();
    PcieTestHarness {
        _tmp: tmp,
        rt,
        fw,
        oem,
        binder,
    }
}

async fn rpc_call(
    rt: &Arc<ServiceRuntime>,
    method: RpcMethod,
    params: Value,
) -> ControlRpcResponse {
    rt.handle_rpc(ControlRpcRequest::new(1, method, params))
        .await
}

async fn rpc_ok<T: DeserializeOwned>(
    rt: &Arc<ServiceRuntime>,
    method: RpcMethod,
    params: Value,
) -> T {
    let resp = rpc_call(rt, method, params).await;
    assert!(resp.ok, "{method:?} failed: {:?}", resp.error);
    serde_json::from_value(resp.result.expect("missing RPC result")).unwrap()
}

async fn rpc_err(
    rt: &Arc<ServiceRuntime>,
    method: RpcMethod,
    params: Value,
    expected: ServiceErrorCode,
) -> RpcError {
    let resp = rpc_call(rt, method, params).await;
    assert!(!resp.ok, "{method:?} unexpectedly succeeded");
    let err = resp.error.expect("structured error must be present");
    assert_eq!(err.code, expected);
    err
}

async fn client_ok<T: DeserializeOwned>(
    client: &mut ControlRpcClient<tokio::io::DuplexStream>,
    method: RpcMethod,
    params: Value,
) -> T {
    let resp = client.call(method, params).await.unwrap();
    assert!(resp.ok, "{method:?} failed: {:?}", resp.error);
    serde_json::from_value(resp.result.expect("missing RPC result")).unwrap()
}

#[test]
fn state_machine_enforces_valid_and_invalid_transitions() {
    use RadioLifecycleState::*;
    let mut sm = RadioStateMachine::new();
    assert_eq!(sm.state(), Idle);

    // Illegal: cannot jump directly from Idle to RunningUsb or RunningPcie without Probing.
    for target in [RunningUsb, RunningPcie] {
        let err = sm.transition(target, "skip probe").unwrap_err();
        assert_eq!(err.code(), ServiceErrorCode::InvalidStateTransition);
    }

    // Valid USB cycle: Idle -> Probing -> RunningUsb -> Idle
    sm.transition(Probing, "probe").unwrap();
    sm.transition(RunningUsb, "usb ok").unwrap();
    assert!(sm.transition(RunningPcie, "switch").is_err());
    sm.transition(Idle, "stop usb").unwrap();

    // Valid PCIe cycle: Idle -> Probing -> RunningPcie -> Restoring -> Idle
    sm.transition(Probing, "probe").unwrap();
    sm.transition(RunningPcie, "pcie ok").unwrap();
    // Illegal: RunningPcie MUST go through Restoring, NEVER straight to Idle.
    assert_eq!(
        sm.transition(Idle, "skip restore").unwrap_err().code(),
        ServiceErrorCode::InvalidStateTransition
    );
    sm.transition(Restoring, "restore").unwrap();
    sm.transition(Idle, "restored").unwrap();

    // Unsupported cycle: Idle -> Probing -> Unsupported -> Idle
    sm.transition(Probing, "probe").unwrap();
    sm.transition(Unsupported, "tier4 only").unwrap();
    assert!(sm.transition(RunningUsb, "force").is_err());
    sm.transition(Idle, "user ack").unwrap();
}

#[test]
fn sddl_policy_accepts_strict_default_and_rejects_permissive_sids() {
    let validated = validate_control_pipe_sddl(CONTROL_PIPE_SDDL)
        .expect("default CONTROL_PIPE_SDDL must pass strict validation");
    assert_eq!(validated.aces.len(), 3);
    assert!(validated.dacl_flags.contains('P'));
    assert!(
        CONTROL_PIPE_SDDL.contains("0x0012019F"),
        "default SDDL must grant FILE_GENERIC_READ | FILE_GENERIC_WRITE (0x0012019F) to IU"
    );

    let forbidden_cases = [
        // Escalated IU rights (WRITE_DAC / WRITE_OWNER / DELETE / FA) must be rejected!
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0013019F;;;IU)",
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;FA;;;IU)",
        // Everyone (WD)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;IU)(A;;0x0012019F;;;WD)",
        // Everyone numeric SID
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;IU)(A;;GR;;;S-1-1-0)",
        // Anonymous Logon (AN)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;IU)(A;;GR;;;AN)",
        // Network (NU)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;IU)(A;;0x0012019F;;;NU)",
        // Guests (BG)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;IU)(A;;GR;;;BG)",
        // Authenticated Users (AU - includes network logons)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;AU)",
        // Built-in Users (BU - broader than Interactive User)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;BU)",
        // Missing Protected flag 'P'
        "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019F;;;IU)",
        // Over-privileged Interactive User (GA allows DACL modification)
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)",
        // Missing required trustee (BA omitted)
        "D:P(A;;GA;;;SY)(A;;0x0012019F;;;IU)",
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

    // Reject disallowed local_address, wrong port/protocol/direction, and command-injection names
    let assert_rejected = |mutate: fn(&mut FirewallRuleSpec)| {
        let mut bad = defaults[0].clone();
        mutate(&mut bad);
        assert!(bad.validate().is_err());
    };
    assert_rejected(|r| r.local_address = Some("2001:db8::1".parse::<Ipv6Addr>().unwrap()));
    assert_rejected(|r| r.local_port = 445);
    assert_rejected(|r| r.protocol = FirewallProtocol::Udp); // UDP 8771 disallowed
    assert_rejected(|r| r.direction = FirewallDirection::Outbound);
    assert_rejected(|r| r.name = "JustDrop; calc.exe".into());

    // Accept valid fe80::/64 local_address
    let mut good_local = defaults[0].clone();
    good_local.local_address = Some("fe80::abcd:1234".parse::<Ipv6Addr>().unwrap());
    assert!(good_local.validate().is_ok());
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

    let err = rpc_err(
        &rt,
        RpcMethod::EnableAirDrop,
        Value::Null,
        ServiceErrorCode::PreflightRejected,
    )
    .await;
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
    assert!(
        rpc_call(&rt, RpcMethod::DisableAirDrop, Value::Null)
            .await
            .ok
    );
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
    assert!(
        rpc_call(
            &rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "everyone", "duration_secs": 9999 }),
        )
        .await
        .ok
    );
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

    // Starting ServiceRuntime with an OEM Wi-Fi restorer must automatically detect the stale
    // PCIe marker, roll back OEM Wi-Fi, and clear the crash marker cleanly.
    let oem = Arc::new(MockOemWifiDriverRestorer::new());
    let binder = Arc::new(MockPcieRegproxyBinder::new());
    let rt = ServiceRuntime::with_pcie_backends(
        cfg,
        Arc::new(MockProbe::new(tier2_pcie_snapshot())),
        Arc::clone(&fw) as Arc<dyn FirewallManager>,
        Arc::clone(&proc_ctrl) as Arc<dyn justdrop_service::RadioProcessController>,
        Some(Arc::clone(&oem) as Arc<dyn OemWifiDriverRestorer>),
        Some(Arc::clone(&binder) as Arc<dyn PcieRegproxyBinder>),
    )
    .expect("startup recovery should succeed cleanly");
    assert_eq!(oem.call_count(), 1);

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
    // Verify all 29 documented allowlisted methods parse cleanly.
    assert_eq!(ALLOWED_RPC_METHODS.len(), 29);
    for expected_method in [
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
        "GetIdentityStatus",
        "SignOutIdentity",
        "SetDeviceName",
        "SendUrls",
        "SetAutoReleasePolicy",
        "SignInIdentity",
        "ListContacts",
        "AddContact",
        "RemoveContact",
        "RegisterOwnDevice",
        "RemoveOwnDevice",
        "SetAutoAcceptOwnDevices",
        "StartBluetoothService",
    ] {
        assert!(
            ALLOWED_RPC_METHODS.contains(&expected_method),
            "expected RPC method '{expected_method}' must remain allowlisted"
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
    let diag: DiagnosticsRpcResult = client_ok(
        &mut client,
        RpcMethod::RunDiagnostics,
        json!({"m1_usb_only": true, "locale": "zh-CN"}),
    )
    .await;
    assert_eq!(diag.report.verdict, justdrop_diag::OverallVerdict::Ready);
    assert!(!diag.verdict_badge.is_empty());

    // 4. ExportRedactedDiagnostics (confined under service diagnostics_export_dir; verify zero raw secret leak!)
    let exported: ExportedDiagnosticsResult = client_ok(
        &mut client,
        RpcMethod::ExportRedactedDiagnostics,
        json!({"locale": "en-US", "output_dir": "diag-bundle"}),
    )
    .await;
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
    let status: ServiceStatus = client_ok(&mut client, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(status.state, RadioLifecycleState::RunningUsb);
    assert!(status.crash_marker_present);
    assert!(status.airdrop_local_addr.is_some());
    assert_eq!(fw.list_active_rules().unwrap().len(), 2);
    assert!(proc_ctrl.is_radio_alive());

    // 6. SetVisibility(Everyone)
    let vis: VisibilityStatusResult = client_ok(
        &mut client,
        RpcMethod::SetVisibility,
        json!({"mode": "everyone"}),
    )
    .await;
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
    let peers: Vec<PeerInfo> = client_ok(&mut client, RpcMethod::ListPeers, Value::Null).await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer_id, "iphone-16");

    // 8. RestoreWifi -> cleans up radio, firewall rules, virtual adapter, crash marker, and returns Idle.
    let report: RestoreReport = client_ok(&mut client, RpcMethod::RestoreWifi, Value::Null).await;
    assert_eq!(report.triggered_by, RestoreTrigger::ManualRequest);
    assert!(report.radio_process_terminated);
    assert_eq!(report.removed_firewall_rules.len(), 2);
    assert!(report.virtual_adapter_torn_down);
    assert!(report.crash_marker_cleared);

    let post_status: ServiceStatus =
        client_ok(&mut client, RpcMethod::GetStatus, Value::Null).await;
    assert_eq!(post_status.state, RadioLifecycleState::Idle);
    assert!(!post_status.crash_marker_present);
    assert!(post_status.airdrop_local_addr.is_none());

    // 9. Shutdown
    assert!(
        client
            .call(RpcMethod::Shutdown, Value::Null)
            .await
            .unwrap()
            .ok
    );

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
    let (rt, _, _) = make_runtime(&tmp, realtek_8852ce_snapshot(), |cfg| {
        cfg.preflight_policy = PreflightPolicy::default(); // allow_pcie_takeover = false
        cfg.bind_airdrop_engine = false;
    });

    // Without authorization, Tier 2 PCIe is rejected in M1 USB-only mode.
    rpc_err(
        &rt,
        RpcMethod::EnableAirDrop,
        Value::Null,
        ServiceErrorCode::PreflightRejected,
    )
    .await;
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Unsupported);

    // Acknowledge Unsupported -> Idle.
    assert!(
        rpc_call(&rt, RpcMethod::DisableAirDrop, Value::Null)
            .await
            .ok
    );

    let mut events = rt.subscribe_events();
    // With explicit authorization, enters RunningPcie.
    assert!(
        rpc_call(
            &rt,
            RpcMethod::EnableAirDrop,
            json!({ "allow_pcie_takeover": true }),
        )
        .await
        .ok
    );
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningPcie);

    // Disabling RunningPcie MUST transition RunningPcie -> Restoring -> Idle.
    assert!(
        rpc_call(&rt, RpcMethod::DisableAirDrop, Value::Null)
            .await
            .ok
    );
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

    // 1. Absolute outside path, relative traversal, Windows reserved name & ADS colon MUST fail.
    for bad in [
        json!(outside_dir.path()),
        json!("../escape"),
        json!("CON"),
        json!("bundle:stream"),
    ] {
        rpc_err(
            &rt,
            RpcMethod::ExportRedactedDiagnostics,
            json!({ "output_dir": bad }),
            ServiceErrorCode::InvalidParams,
        )
        .await;
    }

    // 4. Symlink inside diagnostics_export_dir pointing to outside_dir MUST be rejected.
    #[cfg(unix)]
    {
        std::fs::create_dir_all(&rt.config().diagnostics_export_dir).unwrap();
        let symlink_path = rt.config().diagnostics_export_dir.join("evil-link");
        std::os::unix::fs::symlink(outside_dir.path(), &symlink_path).unwrap();

        rpc_err(
            &rt,
            RpcMethod::ExportRedactedDiagnostics,
            json!({ "output_dir": "evil-link" }),
            ServiceErrorCode::CoreError,
        )
        .await;
        // Verify nothing was written to outside_dir.
        assert_eq!(std::fs::read_dir(outside_dir.path()).unwrap().count(), 0);
    }

    // 5. Valid absolute path strictly inside diagnostics_export_dir succeeds.
    let valid_inside = rt.config().diagnostics_export_dir.join("session-1");
    let exported: ExportedDiagnosticsResult = rpc_ok(
        &rt,
        RpcMethod::ExportRedactedDiagnostics,
        json!({ "output_dir": valid_inside }),
    )
    .await;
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
    let st: IdentityStatus = rpc_ok(&rt, RpcMethod::GetIdentityStatus, Value::Null).await;
    assert_eq!(st, IdentityStatus::SignedOut);

    // 2. Switching to ContactsOnly while signed out MUST be rejected with a clear IdentityError (`SC-10`).
    let err = rpc_err(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "contacts_only" }),
        ServiceErrorCode::IdentityError,
    )
    .await;
    assert!(err.how_to_fix_en.contains("Sign in"));
    assert!(err.how_to_fix_zh.contains("Apple ID"));
    let spoofed = PeerIdentityClaim::unauthenticated("Alice's iPhone 16 Pro");
    assert_eq!(
        rt.evaluate_incoming_peer(&spoofed).unwrap(),
        AccessDecision::Reject(RejectReason::VisibilityOff)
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

    // Now that Apple ID is signed in, SetVisibility(ContactsOnly) succeeds cleanly!
    assert!(
        rpc_call(
            &rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "contacts_only" })
        )
        .await
        .ok
    );

    // 4. GetIdentityStatus RPC returns Active with redacted hint (no raw email).
    let active_status: IdentityStatus =
        rpc_ok(&rt, RpcMethod::GetIdentityStatus, Value::Null).await;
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
    let out: SignOutIdentityResult = rpc_ok(&rt, RpcMethod::SignOutIdentity, Value::Null).await;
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
    assert!(
        rpc_call(&rt, RpcMethod::EnableAirDrop, Value::Null)
            .await
            .ok
    );

    // Issue #5: WaitEvents immediately returns recorded StateChanged events since seq 0.
    let ev_batch: WaitEventsResult = rpc_ok(
        &rt,
        RpcMethod::WaitEvents,
        json!({ "since_seq": 0, "timeout_ms": 0 }),
    )
    .await;
    assert!(
        !ev_batch.events.is_empty() && ev_batch.latest_seq >= 1,
        "WaitEvents must return sequenced ServiceEvents"
    );

    // Issue #5: ListPendingTransfers returns empty list cleanly when idle.
    let pending: Vec<PendingOfferSummary> =
        rpc_ok(&rt, RpcMethod::ListPendingTransfers, Value::Null).await;
    assert!(pending.is_empty());

    // Issue #1: SendFiles rejects global IPv6 exfiltration target and restricted OS/system paths.
    let sample = tmp.path().join("photo.jpg");
    std::fs::write(&sample, b"jpeg-bytes").unwrap();
    for bad_send in [
        json!({ "target": "[2001:db8::1]:8771", "paths": [sample] }),
        json!({ "target": "[fe80::1%12]:8771", "paths": ["C:\\Windows\\System32\\config\\SAM"] }),
    ] {
        rpc_err(
            &rt,
            RpcMethod::SendFiles,
            bad_send,
            ServiceErrorCode::InvalidParams,
        )
        .await;
    }

    // Issue #15: SetReceiveDirectory updates live receive_dir and rejects restricted system dirs.
    assert!(
        !rpc_call(
            &rt,
            RpcMethod::SetReceiveDirectory,
            json!({ "path": "C:\\Windows\\Temp" }),
        )
        .await
        .ok
    );

    let custom_recv = tmp.path().join("user-downloads");
    let set_res: SetReceiveDirectoryResult = rpc_ok(
        &rt,
        RpcMethod::SetReceiveDirectory,
        json!({ "path": custom_recv }),
    )
    .await;
    assert_eq!(set_res.receive_dir, custom_recv);
    assert_eq!(rt.status().unwrap().receive_dir, Some(custom_recv));

    // Issue #19: Per-SID identity scoping isolates two distinct Windows user SIDs.
    for sid in ["S-1-5-21-1001", "S-1-5-21-1002"] {
        let caller = CallerIdentity {
            sid: Some(sid.into()),
            is_privileged: true,
            ..CallerIdentity::default()
        };
        let st = rt
            .handle_rpc_with_caller(
                ControlRpcRequest::new(8, RpcMethod::GetIdentityStatus, Value::Null),
                caller,
            )
            .await;
        assert!(st.ok);
    }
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
        normalize_pci_bind_hardware_id(r"pci\ven_10ec&dev_b852&subsys_b85210ec&rev_00").unwrap(),
        r"PCI\VEN_10EC&DEV_B852"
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
        [
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &resolved_script.to_string_lossy(),
            "-DriverDir",
            &resolved_dir.to_string_lossy(),
            "-HardwareId",
            r"PCI\VEN_10EC&DEV_C852",
            "-Force",
        ]
        .map(str::to_string)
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
        expected_pcie_firmware_rel_path(r"PCI\VEN_10EC&DEV_B852&SUBSYS_B85210EC&REV_00"),
        Some(RTW89_8852B_FIRMWARE_REL_PATH)
    );
    assert_eq!(
        expected_pcie_firmware_rel_path(r"PCI\VEN_10EC&DEV_8922"),
        Some(RTW89_8922A_FIRMWARE_REL_PATH)
    );
    assert_eq!(
        expected_pcie_firmware_rel_path(r"PCI\VEN_10EC&DEV_8821&SUBSYS_882110EC&REV_00"),
        Some(RTLWIFI_8821AE_FIRMWARE_REL_PATH)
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

    // Missing RTL8852BE firmware fails with localized bilingual error naming rtw8852b_fw-1.bin,
    // and passes once a valid regular file is provisioned.
    let err_b = verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_B852&SUBSYS_B85210EC", &dirs)
        .expect_err("missing RTL8852BE firmware MUST fail");
    let rpc_b = err_b.to_rpc_error();
    assert!(rpc_b.why_en.contains("rtw89/rtw8852b_fw-1.bin"));
    assert!(
        rpc_b
            .how_to_fix_zh
            .contains(r"C:\ProgramData\JustDrop\firmware\rtw89\rtw8852b_fw-1.bin")
    );
    let fw_file_b = fw_root.join("rtw89").join("rtw8852b_fw-1.bin");
    std::fs::write(&fw_file_b, vec![0x5Au8; 4096]).unwrap();
    let found_b = verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_B852", &dirs)
        .unwrap()
        .expect("RTL8852BE firmware should be found");
    assert_eq!(found_b.relative_path, RTW89_8852B_FIRMWARE_REL_PATH);
    assert_eq!(found_b.found_path.as_deref(), Some(fw_file_b.as_path()));

    // Missing RTL8821AE firmware fails with localized bilingual error naming rtl8821aefw_29.bin,
    // and passes once a valid regular file is provisioned.
    let err_8821 = verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_8821&SUBSYS_882110EC", &dirs)
        .expect_err("missing RTL8821AE firmware MUST fail");
    let rpc_8821 = err_8821.to_rpc_error();
    assert!(rpc_8821.why_en.contains("rtlwifi/rtl8821aefw_29.bin"));
    let expected_8821 = r"C:\ProgramData\JustDrop\firmware\rtlwifi\rtl8821aefw_29.bin";
    assert!(rpc_8821.how_to_fix_zh.contains(expected_8821));
    let fw_file_8821 = fw_root.join("rtlwifi").join("rtl8821aefw_29.bin");
    std::fs::create_dir_all(fw_file_8821.parent().unwrap()).unwrap();
    std::fs::write(&fw_file_8821, vec![0x3Cu8; 4096]).unwrap();
    let found_8821 = verify_pcie_firmware_present(r"PCI\VEN_10EC&DEV_8821", &dirs)
        .unwrap()
        .expect("RTL8821AE firmware should be found");
    assert_eq!(found_8821.relative_path, RTLWIFI_8821AE_FIRMWARE_REL_PATH);
    assert_eq!(
        found_8821.found_path.as_deref(),
        Some(fw_file_8821.as_path())
    );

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
    let marker_seen_before_bind = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, cfg, binder| {
            let marker_seen = Arc::clone(&marker_seen_before_bind);
            let marker_path_hook = cfg.crash_marker_path.clone();
            binder.set_on_bind_hook(move |_hwid| {
                if marker_path_hook.exists() {
                    marker_seen.store(true, std::sync::atomic::Ordering::Release);
                }
            });
        },
    );

    let status: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert_eq!(status.state, RadioLifecycleState::RunningPcie);
    assert!(
        marker_seen_before_bind.load(std::sync::atomic::Ordering::Acquire),
        "CrashMarker MUST be persisted on disk BEFORE PcieRegproxyBinder::bind_regproxy runs"
    );
    assert_eq!(pcie.binder.bind_call_count(), 1);
    assert_eq!(pcie.binder.script_exec_count(), 1);
    assert_eq!(
        pcie.binder.recorded_hardware_ids(),
        vec![r"PCI\VEN_10EC&DEV_C852".to_string()]
    );
    assert_eq!(pcie.oem.call_count(), 0);

    // Disabling PCIe MUST route through Restoring -> Idle and invoke OEM Wi-Fi rollback.
    let dis_status: ServiceStatus = rpc_ok(&pcie.rt, RpcMethod::DisableAirDrop, Value::Null).await;
    assert_eq!(dis_status.state, RadioLifecycleState::Idle);
    assert!(!dis_status.crash_marker_present);
    assert_eq!(pcie.oem.call_count(), 1);

    // 2. USB path: PcieRegproxyBinder MUST NOT be invoked for Tier 1 USB takeover.
    let usb = make_pcie_runtime(
        tier1_usb_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, _, _| {},
    );
    let usb_status: ServiceStatus = rpc_ok(&usb.rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(usb_status.state, RadioLifecycleState::RunningUsb);
    assert_eq!(
        usb.binder.bind_call_count(),
        0,
        "Tier 1 USB takeover must NEVER invoke PCIe regproxy binder"
    );
}

#[tokio::test]
async fn pcie_enable_skips_rebind_when_regproxy_already_bound() {
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, _, binder| binder.set_already_bound(true),
    );

    let _: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert_eq!(pcie.binder.bind_call_count(), 1);
    assert_eq!(
        pcie.binder.script_exec_count(),
        0,
        "already-bound regproxy must skip re-running install-regproxy.ps1"
    );
}

#[tokio::test]
async fn pcie_enable_rolls_back_oem_wifi_when_regproxy_bind_or_spawn_fails() {
    // Case A: bind_regproxy fails (e.g. missing justdrop_regproxy.dll).
    let a = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, _, binder| {
            binder.set_failure(Some(
                "UMDF 2 regproxy driver binary (justdrop_regproxy.dll) not found; cannot bind built-in PCIe adapter to regproxy"
                    .into(),
            ));
        },
    );
    let rpc_err_a = rpc_err(
        &a.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
        ServiceErrorCode::WatchdogError,
    )
    .await;
    assert!(rpc_err_a.why_zh.contains("justdrop_regproxy.dll"));
    assert_eq!(a.oem.call_count(), 1);
    let st_a = a.rt.status().unwrap();
    assert_eq!(st_a.state, RadioLifecycleState::Idle);
    assert!(!st_a.crash_marker_present);

    // Case B: bind_regproxy succeeds, then radio spawn fails -> MUST roll back OEM Wi-Fi + return Idle.
    let b = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(FailingSpawnRadioController),
        |_, _, _| {},
    );
    let resp_b = rpc_call(
        &b.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert!(!resp_b.ok);
    assert_eq!(b.binder.bind_call_count(), 1);
    assert_eq!(
        b.oem.call_count(),
        1,
        "post-bind radio failure MUST roll back regproxy -> OEM Wi-Fi"
    );
    assert!(
        b.oem
            .last_hardware_id()
            .as_deref()
            .is_some_and(|h| h.contains("VEN_10EC") && h.contains("DEV_C852")),
        "OEM rollback should receive the PCIe adapter HWID from CrashMarker"
    );
    assert!(b.fw.list_active_rules().unwrap().is_empty());
    let st_b = b.rt.status().unwrap();
    assert_eq!(st_b.state, RadioLifecycleState::Idle);
    assert!(!st_b.crash_marker_present);
}

#[tokio::test]
async fn pcie_real_radio_mode_rejects_missing_rtw89_firmware_before_binding_regproxy() {
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |tmp, cfg, _| {
            cfg.enable_real_radio_dataplane = true;
            cfg.firmware_search_dirs = vec![tmp.path().join("empty-firmware")];
        },
    );

    let err = rpc_err(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
        ServiceErrorCode::WatchdogError,
    )
    .await;
    assert!(err.why_en.contains("rtw89/rtw8852c_fw-1.bin"));
    assert!(err.why_zh.contains("rtw89/rtw8852c_fw-1.bin"));
    assert_eq!(
        pcie.binder.bind_call_count(),
        0,
        "missing firmware MUST abort BEFORE touching regproxy or OEM Wi-Fi"
    );
    assert_eq!(pcie.oem.call_count(), 0);
    let st = pcie.rt.status().unwrap();
    assert_eq!(st.state, RadioLifecycleState::Idle);
    assert!(!st.crash_marker_present);
}

#[tokio::test]
async fn discovered_peers_deduplicate_by_ipv6_and_never_pollute_with_inbound_discover() {
    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |_| {});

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

    let peers: Vec<PeerInfo> = rpc_ok(&rt, RpcMethod::ListPeers, Value::Null).await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer_id, "6f9481c269ca");
    assert_eq!(peers[0].computer_name, "w1nter");
    assert_eq!(peers[0].model_name.as_deref(), Some("iPhone"));
    assert_eq!(peers[0].address, "[fe80::98da:23ff:fe35:1f93%5]:8770");

    // Removing by peer_id cleans up the entry.
    rt.remove_peer("6f9481c269ca").unwrap();
    let peers2: Vec<PeerInfo> = rpc_ok(&rt, RpcMethod::ListPeers, Value::Null).await;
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
    let status: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    let target_addr = status
        .airdrop_local_addr
        .expect("airdrop_local_addr must be bound");

    // Set visibility to Everyone so our own local receiver accepts the /Ask and holds an IncomingOffer
    // pending while we assert `is_outbound_transfer_active(Ipv6Addr::LOCALHOST) == true`.
    assert!(
        rpc_call(&rt, RpcMethod::SetVisibility, json!({ "mode": "everyone" }))
            .await
            .ok
    );

    let sample = tmp.path().join("outbound-guard-test.bin");
    std::fs::write(&sample, vec![0x42u8; 4096]).unwrap();

    let mut events = rt.subscribe_events();
    let send_res: justdrop_service::SendFilesResult = rpc_ok(
        &rt,
        RpcMethod::SendFiles,
        json!({ "target": target_addr, "paths": [sample] }),
    )
    .await;
    let outbound_tid = send_res.transfer_id.expect("expected transfer_id");

    // Immediately after SendFiles queues the upload, Ipv6Addr::LOCALHOST must be tracked active!
    assert!(
        rt.is_outbound_transfer_active(Ipv6Addr::LOCALHOST),
        "active_outbound_ips must track target IP while outbound transfer is in flight"
    );
    assert_eq!(rt.active_outbound_transfer_count(Ipv6Addr::LOCALHOST), 1);

    // Cancel the outbound transfer and wait for the terminal TransferFailed event.
    assert!(
        rpc_call(
            &rt,
            RpcMethod::CancelTransfer,
            json!({ "transfer_id": outbound_tid }),
        )
        .await
        .ok
    );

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

// ============================================================================
// Deliverable 1: Graceful Shutdown RPC Delivery Regression Tests
// ============================================================================

#[tokio::test]
async fn shutdown_rpc_delivers_response_before_server_exits_under_stop_bridge_race() {
    // Reproduces the exact `main.rs` / `windows_service.rs` race across 20 iterations:
    // `Shutdown` calls `request_shutdown()` which immediately triggers `shutdown_notifier()`
    // -> `stop_bridge` sets watch `true` BEFORE `write_rpc_frame` writes the response.
    for _ in 0..20 {
        let tmp = TempDir::new().unwrap();
        let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
            cfg.bind_airdrop_engine = false;
        });

        let (mut client, server_stream) = DuplexRpcTransport::pair(64 * 1024);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let rpc_shutdown = rt.shutdown_notifier();
        let bridge_svc = Arc::clone(&rt);
        let stop_bridge = tokio::spawn(async move {
            let notified = rpc_shutdown.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !bridge_svc.is_shutdown_requested() {
                notified.await;
            }
            let _ = shutdown_tx.send(true);
        });

        let server_rt = Arc::clone(&rt);
        let server_task = tokio::spawn(async move {
            serve_rpc_stream_until_shutdown(server_stream, shutdown_rx, move |req| {
                let svc = Arc::clone(&server_rt);
                async move { svc.handle_rpc(req).await }
            })
            .await
            .unwrap();
        });

        // First call GetStatus, then immediately send Shutdown.
        let status: ServiceStatus = client_ok(&mut client, RpcMethod::GetStatus, Value::Null).await;
        assert_eq!(status.state, RadioLifecycleState::Idle);

        let shutdown_resp = tokio::time::timeout(
            Duration::from_secs(2),
            client.call(RpcMethod::Shutdown, Value::Null),
        )
        .await
        .expect("Shutdown RPC timed out")
        .expect("Shutdown RPC must deliver full framed response before server teardown");
        assert!(shutdown_resp.ok);
        let result = shutdown_resp
            .result
            .expect("Shutdown response must contain JSON result");
        assert_eq!(result["shutting_down"], Value::Bool(true));

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server must exit promptly after Shutdown")
            .unwrap();
        stop_bridge.abort();
    }
}

#[cfg(windows)]
#[tokio::test]
async fn windows_named_pipe_shutdown_rpc_delivers_response_before_exit() {
    use justdrop_service::{WindowsNamedPipeClient, WindowsNamedPipeServer, WindowsPipeConfig};

    let tmp = TempDir::new().unwrap();
    let pipe_path = format!(
        r"\\.\pipe\JustDrop.Control.Test.Shutdown.{}",
        std::process::id()
    );
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
        cfg.pipe_path = pipe_path.clone();
    });

    let pipe_cfg = WindowsPipeConfig {
        pipe_path: pipe_path.clone(),
        ..WindowsPipeConfig::default()
    };
    let mut server = WindowsNamedPipeServer::new(pipe_cfg).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let rpc_shutdown = rt.shutdown_notifier();
    let bridge_svc = Arc::clone(&rt);
    let stop_bridge = tokio::spawn(async move {
        let notified = rpc_shutdown.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !bridge_svc.is_shutdown_requested() {
            notified.await;
        }
        let _ = shutdown_tx.send(true);
    });

    let handler_svc = Arc::clone(&rt);
    let handler = Arc::new(move |req, caller| {
        let svc = Arc::clone(&handler_svc);
        async move { svc.handle_rpc_with_caller(req, caller).await }
    });
    let server_task = tokio::spawn(async move {
        server
            .serve_until_shutdown(shutdown_rx, handler)
            .await
            .unwrap();
    });

    // Give the listener a brief moment to bind.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let pipe_for_client = pipe_path.clone();
    let resp = tokio::task::spawn_blocking(move || {
        let mut client = WindowsNamedPipeClient::connect(&pipe_for_client).unwrap();
        let st = client.call_sync(RpcMethod::GetStatus, Value::Null).unwrap();
        assert!(st.ok);
        client.call_sync(RpcMethod::Shutdown, Value::Null).unwrap()
    })
    .await
    .unwrap();

    assert!(
        resp.ok,
        "Windows Named Pipe Shutdown failed: {:?}",
        resp.error
    );
    assert_eq!(resp.result.unwrap()["shutting_down"], Value::Bool(true));

    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("WindowsNamedPipeServer must exit <= 5s after Shutdown")
        .unwrap();
    stop_bridge.abort();
}

// ============================================================================
// Deliverable 2: Custom DeviceName, URL AirDrop, and Folder Sending
// ============================================================================

#[tokio::test]
async fn set_device_name_validates_persists_and_updates_live_airdrop_discover() {
    let tmp = TempDir::new().unwrap();

    // Validation rejects empty, whitespace, >63 chars, control chars, and bidi overrides.
    assert!(validate_device_name("").is_err());
    assert!(validate_device_name("   \t ").is_err());
    assert!(validate_device_name(&"A".repeat(64)).is_err());
    assert!(validate_device_name("Bad\nName").is_err());
    assert!(validate_device_name("Spoof\u{202E}PC").is_err());
    assert_eq!(validate_device_name("  Studio PC  ").unwrap(), "Studio PC");

    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = true;
    });
    let status: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(status.device_name, "JustDrop PC");
    assert!(!status.auto_release_enabled);
    assert_eq!(status.auto_release_idle_secs, 300);

    // Backwards-compatible ServiceStatus JSON deserialization without the new fields.
    let legacy_json = json!({
        "state": "Idle",
        "visibility": "off",
        "pipe_path": CONTROL_PIPE_PATH,
        "peer_count": 0,
        "pending_transfer_count": 0,
        "crash_marker_present": false
    });
    let legacy_status: ServiceStatus = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(legacy_status.device_name, "");
    assert!(!legacy_status.auto_release_enabled);
    assert_eq!(legacy_status.auto_release_idle_secs, 300);

    // CI-07: While visibility is Off, /Discover hides this PC's computer name (returns None).
    let target: std::net::SocketAddrV6 = status.airdrop_local_addr.unwrap().parse().unwrap();
    let probe_dir = TempDir::new().unwrap();
    let (probe_engine, _) = justdrop_core::AirDropEngine::start(
        justdrop_core::AirDropConfig::new(
            "Probe Mac",
            probe_dir.path(),
            std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        ),
        Arc::new(RecordingMotwWriter::new()),
    )
    .await
    .unwrap();
    assert!(
        probe_engine.discover(target).await.unwrap().is_none(),
        "CI-07: /Discover MUST hide ReceiverComputerName while visibility is Off"
    );

    // Switching visibility to Everyone exposes the initial name, then updated name after SetDeviceName.
    let _: VisibilityStatusResult = rpc_ok(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 300 }),
    )
    .await;
    assert_eq!(
        probe_engine
            .discover(target)
            .await
            .unwrap()
            .unwrap()
            .computer_name,
        "JustDrop PC"
    );

    // Invalid SetDeviceName returns InvalidParams.
    rpc_err(
        &rt,
        RpcMethod::SetDeviceName,
        json!({ "device_name": "   " }),
        ServiceErrorCode::InvalidParams,
    )
    .await;

    let set_res: SetDeviceNameResult = rpc_ok(
        &rt,
        RpcMethod::SetDeviceName,
        json!({ "device_name": "  Alice's Workstation  " }),
    )
    .await;
    assert_eq!(set_res.device_name, "Alice's Workstation");
    assert_eq!(rt.status().unwrap().device_name, "Alice's Workstation");

    // Live /Discover on the SAME socket address immediately reflects the new name!
    assert_eq!(
        probe_engine
            .discover(target)
            .await
            .unwrap()
            .unwrap()
            .computer_name,
        "Alice's Workstation"
    );

    // CI-07: Switching visibility back to Off hides /Discover again immediately.
    let _: VisibilityStatusResult =
        rpc_ok(&rt, RpcMethod::SetVisibility, json!({ "mode": "off" })).await;
    assert!(
        probe_engine.discover(target).await.unwrap().is_none(),
        "CI-07: /Discover MUST hide ReceiverComputerName again once visibility returns to Off"
    );
    probe_engine.shutdown();
    let _ = rpc_call(&rt, RpcMethod::DisableAirDrop, Value::Null).await;

    // Restart ServiceRuntime against the SAME data_dir and verify persistence!
    let (rt_restarted, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    assert_eq!(
        rt_restarted.status().unwrap().device_name,
        "Alice's Workstation"
    );
}

#[tokio::test]
async fn send_urls_validates_scheme_and_emits_dedicated_urls_received_event() {
    // URL scheme validation rejects unsafe schemes, missing hosts, whitespace, and control chars.
    for bad in [
        "",
        "javascript:alert(1)",
        "file:///C:/Windows/win.ini",
        "ftp://example.com/file",
        "smb://evil/share",
        "ms-msdt:/id",
        "http://",
        "https://",
        "https://example.com/a b",
        "https://example.com/\r\nInjected",
    ] {
        assert!(
            validate_airdrop_url(bad).is_err(),
            "unsafe URL '{bad}' MUST be rejected"
        );
    }
    assert_eq!(
        validate_airdrop_url("https://example.com/docs?q=1").unwrap(),
        "https://example.com/docs?q=1"
    );
    assert_eq!(
        validate_airdrop_url("HTTP://example.com/").unwrap(),
        "http://example.com/"
    );

    let rx_tmp = TempDir::new().unwrap();
    let tx_tmp = TempDir::new().unwrap();
    let (rx_rt, _, _) = make_runtime(&rx_tmp, tier1_usb_snapshot(), |cfg| {
        cfg.device_name = "Receiver PC".into();
        cfg.bind_airdrop_engine = true;
    });
    let (tx_rt, _, _) = make_runtime(&tx_tmp, tier1_usb_snapshot(), |cfg| {
        cfg.device_name = "Sender PC".into();
        cfg.bind_airdrop_engine = true;
        cfg.allow_loopback_send_target = true;
    });

    let rx_status: ServiceStatus = rpc_ok(&rx_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    let _: ServiceStatus = rpc_ok(&tx_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert!(
        rpc_call(
            &rx_rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "everyone" })
        )
        .await
        .ok
    );

    let rx_addr = rx_status.airdrop_local_addr.unwrap();

    // SendUrls rejects unsafe schemes cleanly.
    rpc_err(
        &tx_rt,
        RpcMethod::SendUrls,
        json!({ "target": rx_addr, "urls": ["javascript:alert(1)"] }),
        ServiceErrorCode::InvalidParams,
    )
    .await;

    let mut rx_events = rx_rt.subscribe_events();
    let mut tx_events = tx_rt.subscribe_events();
    let sent_urls = vec!["https://example.com/justdrop".to_string()];

    let send_res: SendFilesResult = rpc_ok(
        &tx_rt,
        RpcMethod::SendUrls,
        json!({ "target": rx_addr, "urls": sent_urls }),
    )
    .await;
    let outbound_tid = send_res.transfer_id.expect("SendUrls returns transfer_id");

    // Receiver observes TransferIncoming, accepts, and receives dedicated ServiceEvent::UrlsReceived!
    let incoming_tid = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(ServiceEvent::TransferIncoming {
                transfer_id,
                sender_name,
                ..
            }) = rx_events.recv().await
            {
                assert_eq!(sender_name, "Sender PC");
                break transfer_id;
            }
        }
    })
    .await
    .expect("receiver should emit TransferIncoming for URL share");

    assert!(
        rpc_call(
            &rx_rt,
            RpcMethod::AcceptTransfer,
            json!({ "transfer_id": incoming_tid })
        )
        .await
        .ok
    );

    let urls_ev = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx_events.recv().await {
                Ok(ev @ ServiceEvent::UrlsReceived { .. }) => break ev,
                Ok(ServiceEvent::TransferCompleted { .. }) => {
                    panic!("URL share must emit ServiceEvent::UrlsReceived, not TransferCompleted");
                }
                _ => {}
            }
        }
    })
    .await
    .expect("receiver should emit dedicated ServiceEvent::UrlsReceived");

    // Verify exact serialized JSON schema for UI alignment.
    let serialized = serde_json::to_value(&urls_ev).unwrap();
    assert_eq!(serialized["event"], "urls_received");
    assert_eq!(serialized["transfer_id"], incoming_tid);
    assert_eq!(serialized["sender_name"], "Sender PC");
    assert_eq!(serialized["urls"], json!(["https://example.com/justdrop"]));

    // Sender observes TransferCompleted.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(ServiceEvent::TransferCompleted { transfer_id, .. }) = tx_events.recv().await
                && transfer_id == outbound_tid
            {
                break;
            }
        }
    })
    .await
    .expect("sender should observe TransferCompleted for SendUrls");
}

#[tokio::test]
async fn send_files_supports_recursive_folders_skips_symlinks_and_rejects_empty_dirs() {
    let rx_tmp = TempDir::new().unwrap();
    let tx_tmp = TempDir::new().unwrap();
    let payload_tmp = TempDir::new().unwrap();

    let folder = payload_tmp.path().join("TripPhotos");
    std::fs::create_dir_all(folder.join("nested")).unwrap();
    std::fs::write(folder.join("readme.txt"), b"folder-root-note").unwrap();
    std::fs::write(folder.join("nested").join("img.bin"), b"nested-photo-bytes").unwrap();

    // Place a symlink pointing outside the folder — must be skipped, NEVER sent!
    #[cfg(unix)]
    {
        let secret = payload_tmp.path().join("outside-secret.txt");
        std::fs::write(&secret, b"TOP-SECRET-DO-NOT-EXFILTRATE").unwrap();
        std::os::unix::fs::symlink(&secret, folder.join("trap-link.txt")).unwrap();
    }

    let (rx_rt, _, _) = make_runtime(&rx_tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = true;
    });
    let (tx_rt, _, _) = make_runtime(&tx_tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = true;
        cfg.allow_loopback_send_target = true;
    });

    let rx_status: ServiceStatus = rpc_ok(&rx_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    let _: ServiceStatus = rpc_ok(&tx_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert!(
        rpc_call(
            &rx_rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "everyone" })
        )
        .await
        .ok
    );
    let rx_addr = rx_status.airdrop_local_addr.unwrap();

    // Empty directory is rejected cleanly.
    let empty_dir = payload_tmp.path().join("EmptyDir");
    std::fs::create_dir_all(&empty_dir).unwrap();
    rpc_err(
        &tx_rt,
        RpcMethod::SendFiles,
        json!({ "target": rx_addr, "paths": [empty_dir] }),
        ServiceErrorCode::InvalidParams,
    )
    .await;

    // Top-level symlink is rejected cleanly.
    #[cfg(unix)]
    {
        let top_link = payload_tmp.path().join("top-symlink");
        std::os::unix::fs::symlink(&folder, &top_link).unwrap();
        rpc_err(
            &tx_rt,
            RpcMethod::SendFiles,
            json!({ "target": rx_addr, "paths": [top_link] }),
            ServiceErrorCode::InvalidParams,
        )
        .await;
    }

    // Send the folder recursively via SendFiles!
    let mut rx_events = rx_rt.subscribe_events();
    let mut tx_events = tx_rt.subscribe_events();
    let send_res: SendFilesResult = rpc_ok(
        &tx_rt,
        RpcMethod::SendFiles,
        json!({ "target": rx_addr, "paths": [folder] }),
    )
    .await;
    let outbound_tid = send_res.transfer_id.unwrap();

    let incoming_tid = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(ServiceEvent::TransferIncoming { transfer_id, .. }) = rx_events.recv().await {
                break transfer_id;
            }
        }
    })
    .await
    .expect("receiver should observe folder TransferIncoming");

    assert!(
        rpc_call(
            &rx_rt,
            RpcMethod::AcceptTransfer,
            json!({ "transfer_id": incoming_tid })
        )
        .await
        .ok
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(ServiceEvent::TransferCompleted { transfer_id, .. }) = rx_events.recv().await
                && transfer_id == incoming_tid
            {
                break;
            }
        }
    })
    .await
    .expect("receiver should complete folder transfer");

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(ServiceEvent::TransferCompleted { transfer_id, .. }) = tx_events.recv().await
                && transfer_id == outbound_tid
            {
                break;
            }
        }
    })
    .await
    .expect("sender should complete folder transfer");

    let recv_root = rx_rt.status().unwrap().receive_dir.unwrap();
    assert_eq!(
        std::fs::read(recv_root.join("TripPhotos").join("readme.txt")).unwrap(),
        b"folder-root-note"
    );
    assert_eq!(
        std::fs::read(recv_root.join("TripPhotos").join("nested").join("img.bin")).unwrap(),
        b"nested-photo-bytes"
    );
    assert!(
        !recv_root.join("TripPhotos").join("trap-link.txt").exists(),
        "symlink inside sent folder MUST NOT be staged or transmitted"
    );
}

// ============================================================================
// Deliverable 3: Windows Power Events & PCIe On-Demand Auto-Release
// ============================================================================

#[tokio::test]
async fn windows_power_events_suspend_releases_pcie_and_resume_restores_idempotently() {
    assert_eq!(
        map_win32_power_event(PBT_APMSUSPEND),
        Some(PowerEvent::Suspend)
    );
    assert_eq!(
        map_win32_power_event(PBT_APMRESUMEAUTOMATIC),
        Some(PowerEvent::Resume)
    );
    assert_eq!(
        map_win32_power_event(PBT_APMRESUMESUSPEND),
        Some(PowerEvent::Resume)
    );
    assert_eq!(map_win32_power_event(0xFFFF), None);

    let proc_ctrl = Arc::new(MockRadioProcessController::new());
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::clone(&proc_ctrl) as Arc<dyn RadioProcessController>,
        |_, _, _| {},
    );

    // Suspend while Idle is a clean no-op.
    let idle_susp = pcie
        .rt
        .handle_power_event(PowerEvent::Suspend)
        .await
        .unwrap();
    assert!(!idle_susp.pcie_released);
    assert!(!idle_susp.resume_after_wake);
    assert_eq!(pcie.oem.call_count(), 0);

    // Enable PCIe AirDrop -> RunningPcie.
    let st: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert_eq!(st.state, RadioLifecycleState::RunningPcie);
    assert!(proc_ctrl.is_radio_alive());

    // Suspend while RunningPcie -> halts radio, cleans firewall, restores OEM Wi-Fi, records resume_after_wake.
    let susp = pcie
        .rt
        .handle_power_event(PowerEvent::Suspend)
        .await
        .unwrap();
    assert!(susp.pcie_released);
    assert!(susp.resume_after_wake);
    assert!(!susp.pcie_restored);
    assert!(susp.restore_report.is_some());
    assert_eq!(pcie.rt.status().unwrap().state, RadioLifecycleState::Idle);
    assert!(!pcie.rt.status().unwrap().crash_marker_present);
    assert!(!proc_ctrl.is_radio_alive());
    assert_eq!(pcie.oem.call_count(), 1);
    assert!(pcie.fw.list_active_rules().unwrap().is_empty());

    // Duplicate Suspend keeps resume_after_wake intact without redundant restore.
    let susp2 = pcie
        .rt
        .handle_power_event(PowerEvent::Suspend)
        .await
        .unwrap();
    assert!(!susp2.pcie_released);
    assert!(susp2.resume_after_wake);
    assert_eq!(pcie.oem.call_count(), 1);

    // Resume restores RunningPcie cleanly.
    let res1 = pcie
        .rt
        .handle_power_event(PowerEvent::Resume)
        .await
        .unwrap();
    assert!(res1.pcie_restored);
    assert!(!res1.resume_after_wake);
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie
    );
    assert!(proc_ctrl.is_radio_alive());

    // Duplicate Resume (e.g. PBT_APMRESUMEAUTOMATIC followed by PBT_APMRESUMESUSPEND) is idempotent.
    let res2 = pcie
        .rt
        .handle_power_event(PowerEvent::Resume)
        .await
        .unwrap();
    assert!(!res2.pcie_restored);
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie
    );
}

#[tokio::test]
async fn pcie_auto_release_policy_clamps_persists_releases_idle_and_reacquires_on_send() {
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, cfg, _| {
            cfg.bind_airdrop_engine = true;
            cfg.allow_loopback_send_target = true;
            cfg.everyone_timeout = Duration::from_secs(10);
        },
    );

    // Clamps below 60 -> 60 and above 3600 -> 3600.
    let low: AutoReleasePolicyResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 5 }),
    )
    .await;
    assert!(low.enabled);
    assert_eq!(low.idle_secs, 60);

    let high: AutoReleasePolicyResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 99_999 }),
    )
    .await;
    assert_eq!(high.idle_secs, 3600);

    // Set effective policy to 60s and check GetStatus + persistence.
    let pol: AutoReleasePolicyResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 60 }),
    )
    .await;
    assert_eq!(pol.idle_secs, 60);
    let st = pcie.rt.status().unwrap();
    assert!(st.auto_release_enabled);
    assert_eq!(st.auto_release_idle_secs, 60);

    // Enable PCIe AirDrop -> RunningPcie.
    let _: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie
    );

    // Before 60s idle, auto-release does NOT fire.
    assert!(
        !pcie
            .rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(30))
            .unwrap()
    );
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie
    );

    // While an outbound transfer IP is active, auto-release MUST NOT fire even past idle_secs!
    let active_guard = pcie
        .rt
        .track_active_outbound_ip(Ipv6Addr::LOCALHOST)
        .unwrap();
    assert!(
        !pcie
            .rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(120))
            .unwrap()
    );
    drop(active_guard);

    // Once idle and >= 60s elapsed, auto-release releases PCIe back to OEM Wi-Fi!
    assert!(
        pcie.rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(61))
            .unwrap()
    );
    assert_eq!(pcie.rt.status().unwrap().state, RadioLifecycleState::Idle);
    assert_eq!(pcie.oem.call_count(), 1);

    // Seamless re-acquire via SendUrls (without needing manual EnableAirDrop first)!
    let dummy_rx = TempDir::new().unwrap();
    let (rx_engine, mut rx_evs) = justdrop_core::AirDropEngine::start(
        {
            let mut c = justdrop_core::AirDropConfig::new(
                "Target iPhone",
                dummy_rx.path(),
                std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
            );
            c.visibility = justdrop_core::VisibilityMode::everyone_default();
            c
        },
        Arc::new(RecordingMotwWriter::new()),
    )
    .await
    .unwrap();
    let target_addr = rx_engine.local_addr().to_string();

    let send_res: SendFilesResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SendUrls,
        json!({ "target": target_addr, "urls": ["https://example.com"] }),
    )
    .await;
    assert!(send_res.transfer_id.is_some());
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie,
        "SendUrls must seamlessly re-acquire auto-released PCIe radio"
    );

    // Accept the offer on dummy receiver so the transfer finishes cleanly.
    if let Ok(Some(justdrop_core::EngineEvent::IncomingOffer(offer))) =
        tokio::time::timeout(Duration::from_secs(5), rx_evs.recv()).await
    {
        offer.accept();
    }
    rx_engine.shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Visibility expiry while idle also triggers immediate auto-release!
    assert!(
        rpc_call(
            &pcie.rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "everyone", "duration_secs": 10 })
        )
        .await
        .ok
    );
    assert!(
        pcie.rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(11))
            .unwrap()
    );
    assert_eq!(pcie.rt.status().unwrap().state, RadioLifecycleState::Idle);
    assert_eq!(pcie.oem.call_count(), 2);

    // Seamless re-acquire via EnableAirDrop (even with default params!).
    let re_enabled: ServiceStatus = rpc_ok(&pcie.rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(re_enabled.state, RadioLifecycleState::RunningPcie);
}

// ============================================================================
// Deliverable 4: Identity/Contacts RPCs, CMS Claim Verification, BLE Hashes
// ============================================================================

// Test-only ECDSA P-256 PKCS#8 keys for verifying real RFC 5652 CMS + X.509 chain signatures.
const TEST_CMS_ROOT_PKCS8: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02,
    0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30, 0x6B, 0x02,
    0x01, 0x01, 0x04, 0x20, 0xB6, 0x09, 0xD4, 0xED, 0x9E, 0xE7, 0x2D, 0x98, 0x24, 0x74, 0xAF, 0x83,
    0x2E, 0x7B, 0xE6, 0x1E, 0xE4, 0xB4, 0x8D, 0x5F, 0x5C, 0xBE, 0x27, 0x8D, 0x24, 0x54, 0x2A, 0x7C,
    0x8D, 0xC6, 0x2D, 0x96, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x97, 0x5E, 0xF2, 0x94, 0x10, 0x32,
    0x25, 0x9E, 0x96, 0xF0, 0xD0, 0x4C, 0x6F, 0xFE, 0xCB, 0xBC, 0xBC, 0x29, 0xB2, 0xB1, 0xBF, 0xA1,
    0x19, 0x0F, 0x74, 0x5E, 0x8B, 0x82, 0x43, 0xF8, 0x8C, 0xC8, 0xEF, 0xEC, 0x2D, 0x0C, 0xCA, 0x27,
    0xF2, 0x11, 0x7E, 0x66, 0x8E, 0x73, 0x52, 0x4E, 0x3C, 0x51, 0x90, 0x92, 0x2E, 0x4E, 0x55, 0xC6,
    0x31, 0x2C, 0xE9, 0x73, 0x01, 0xD2, 0xB5, 0xFE, 0xAF, 0x14,
];
const TEST_CMS_INTER_PKCS8: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02,
    0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30, 0x6B, 0x02,
    0x01, 0x01, 0x04, 0x20, 0xA4, 0x6D, 0x42, 0x19, 0x8F, 0xCF, 0xFC, 0x60, 0x68, 0xFE, 0x19, 0x96,
    0xD8, 0xB7, 0xE1, 0xFB, 0x3E, 0xC4, 0xB8, 0xE3, 0x3D, 0xEC, 0xDC, 0xEE, 0xA9, 0xD9, 0xE6, 0xFD,
    0x3F, 0xBE, 0x68, 0xC0, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xA2, 0xAE, 0x4D, 0xFE, 0xCB, 0xB0,
    0x4D, 0xED, 0x8A, 0x37, 0x8D, 0x2A, 0x12, 0x0E, 0x4B, 0xA8, 0xBC, 0x73, 0xC8, 0x97, 0xB5, 0x77,
    0x44, 0xDC, 0x98, 0xD2, 0x0D, 0xD6, 0xBF, 0xC5, 0x30, 0x4D, 0x1A, 0x5B, 0x5A, 0x88, 0x99, 0x25,
    0x43, 0xA0, 0x88, 0x27, 0xC9, 0x51, 0x87, 0x4A, 0xF8, 0x0E, 0xE3, 0x67, 0x65, 0x32, 0x34, 0x35,
    0x18, 0xCD, 0x20, 0x6D, 0x20, 0x01, 0xBA, 0xD4, 0x84, 0xC9,
];
const TEST_CMS_LEAF_PKCS8: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02,
    0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30, 0x6B, 0x02,
    0x01, 0x01, 0x04, 0x20, 0xD7, 0x6C, 0x49, 0xF3, 0x25, 0x5B, 0xE8, 0xAE, 0xB2, 0xB6, 0x16, 0x91,
    0xD5, 0x4B, 0x94, 0x8B, 0x54, 0x01, 0x72, 0x53, 0xF7, 0xBB, 0xEA, 0x66, 0xBF, 0x51, 0xB5, 0x92,
    0x04, 0x29, 0xB0, 0x1D, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x9F, 0x71, 0x4E, 0xF8, 0x10, 0x74,
    0xEA, 0xBF, 0x89, 0x69, 0x88, 0xA3, 0x32, 0xBD, 0xC5, 0x26, 0x30, 0x57, 0x4B, 0xEC, 0xBC, 0xCA,
    0x76, 0x01, 0xAE, 0x77, 0xD0, 0xC6, 0x4D, 0x23, 0x92, 0x93, 0x60, 0xCE, 0x32, 0xB7, 0xC2, 0x8A,
    0xA5, 0x36, 0x95, 0xD0, 0x29, 0x18, 0xF2, 0x91, 0x55, 0xA3, 0x65, 0x9F, 0xF4, 0xF1, 0xAF, 0x3E,
    0x0E, 0x2D, 0xF9, 0xBB, 0xAF, 0x5D, 0x7B, 0xDA, 0x2F, 0xFF,
];
const TEST_CMS_ATTACKER_PKCS8: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02,
    0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x6D, 0x30, 0x6B, 0x02,
    0x01, 0x01, 0x04, 0x20, 0xD2, 0x8B, 0x5A, 0x7F, 0xF6, 0x65, 0xE0, 0x47, 0x62, 0x00, 0x7B, 0x6F,
    0xF2, 0x89, 0x64, 0xC0, 0x01, 0xC0, 0xEB, 0x2B, 0xD6, 0x59, 0xAD, 0xFC, 0xE3, 0x8C, 0x67, 0xAC,
    0x2D, 0x12, 0x9A, 0x1F, 0xA1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x6C, 0x35, 0xC6, 0xB5, 0x3F, 0xB9,
    0x42, 0x12, 0x33, 0xC9, 0x31, 0x4F, 0xBD, 0x3E, 0x46, 0xB5, 0x63, 0xE9, 0xCA, 0x35, 0x03, 0x68,
    0x7E, 0x06, 0x44, 0x63, 0xD9, 0x48, 0xAE, 0x5A, 0xB1, 0x73, 0x1A, 0x0A, 0xB6, 0x30, 0x6B, 0x5C,
    0x32, 0x49, 0x18, 0x65, 0x40, 0x78, 0x1C, 0x90, 0xB3, 0x4D, 0xFD, 0x90, 0x47, 0xC3, 0xD4, 0x3D,
    0x62, 0xDE, 0x11, 0x90, 0x47, 0xA2, 0x3D, 0x92, 0xB0, 0x55,
];

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else if content.len() <= 0xFF {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push((content.len() & 0xFF) as u8);
    }
    out.extend_from_slice(content);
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
fn build_signed_x509_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pkcs8: &[u8],
    issuer_pkcs8: &[u8],
    is_ca: bool,
    key_usage: u8,
    marker_oids: &[&[u8]],
) -> Vec<u8> {
    let oid_ecdsa_sha256 = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    let (subject_spki, _) = sign_ecdsa_p256_pkcs8_for_tests(subject_pkcs8, b"pub").unwrap();
    let sig_alg = der_tlv(0x30, &der_tlv(0x06, oid_ecdsa_sha256));
    let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
    let serial_der = der_tlv(0x02, &[serial]);
    let issuer = der_cn(issuer_cn);
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"240101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let subject = der_cn(subject_cn);

    let bc_inner = if is_ca {
        der_tlv(0x01, &[0xFF])
    } else {
        Vec::new()
    };
    let bc_ext = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x55, 0x1D, 0x13]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &der_tlv(0x30, &bc_inner)),
        ]
        .concat(),
    );
    let ku_ext = der_tlv(
        0x30,
        &[
            der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
            der_tlv(0x01, &[0xFF]),
            der_tlv(0x04, &der_tlv(0x03, &[0x00, key_usage])),
        ]
        .concat(),
    );
    let mut ext_seq = [bc_ext, ku_ext].concat();
    for marker_oid in marker_oids {
        let ext = der_tlv(
            0x30,
            &[der_tlv(0x06, marker_oid), der_tlv(0x04, &[0x05, 0x00])].concat(),
        );
        ext_seq.extend_from_slice(&ext);
    }
    let extensions = der_tlv(0xA3, &der_tlv(0x30, &ext_seq));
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

fn build_sender_record_plist(
    email_hashes: &[ContactHash],
    phone_hashes: &[ContactHash],
    dsid: Option<&str>,
) -> Vec<u8> {
    let mut dict = ad_plist::Dict::new();
    dict.insert(
        "ValidatedEmailHashes".into(),
        ad_plist::Value::Array(
            email_hashes
                .iter()
                .map(|h| ad_plist::Value::String(h.to_hex()))
                .collect(),
        ),
    );
    dict.insert(
        "ValidatedPhoneHashes".into(),
        ad_plist::Value::Array(
            phone_hashes
                .iter()
                .map(|h| ad_plist::Value::String(h.to_hex()))
                .collect(),
        ),
    );
    if let Some(id) = dsid {
        dict.insert("DSID".into(), ad_plist::Value::String(id.to_string()));
    }
    ad_plist::to_bytes(&ad_plist::Value::Dict(dict))
}

#[allow(clippy::too_many_arguments)]
fn build_signed_cms_sender_record(
    certs: &[&[u8]],
    signer_pkcs8: &[u8],
    issuer_cn: &str,
    serial: u8,
    email_hashes: &[ContactHash],
    phone_hashes: &[ContactHash],
    dsid: Option<&str>,
) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let plist_bytes = build_sender_record_plist(email_hashes, phone_hashes, dsid);
    let oid_data = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    let oid_signed_data = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    let oid_content_type = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
    let oid_message_digest = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
    let oid_sha256 = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let oid_ecdsa_sha256 = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

    let digest_alg = der_tlv(0x30, &der_tlv(0x06, oid_sha256));
    let sig_alg = der_tlv(0x30, &der_tlv(0x06, oid_ecdsa_sha256));
    let sid = der_tlv(
        0x30,
        &[der_cn(issuer_cn), der_tlv(0x02, &[serial])].concat(),
    );

    let ct_attr = der_tlv(
        0x30,
        &[
            der_tlv(0x06, oid_content_type),
            der_tlv(0x31, &der_tlv(0x06, oid_data)),
        ]
        .concat(),
    );
    let digest = Sha256::digest(&plist_bytes);
    let md_attr = der_tlv(
        0x30,
        &[
            der_tlv(0x06, oid_message_digest),
            der_tlv(0x31, &der_tlv(0x04, &digest)),
        ]
        .concat(),
    );
    let attrs_inner = [ct_attr, md_attr].concat();
    let der_set_to_sign = der_tlv(0x31, &attrs_inner);
    let (_, sig_bytes) = sign_ecdsa_p256_pkcs8_for_tests(signer_pkcs8, &der_set_to_sign).unwrap();

    let signer_info = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[1]),
            sid,
            digest_alg.clone(),
            der_tlv(0xA0, &attrs_inner),
            sig_alg,
            der_tlv(0x04, &sig_bytes),
        ]
        .concat(),
    );
    let eci = der_tlv(
        0x30,
        &[
            der_tlv(0x06, oid_data),
            der_tlv(0xA0, &der_tlv(0x04, &plist_bytes)),
        ]
        .concat(),
    );
    let mut cert_bytes = Vec::new();
    for c in certs {
        cert_bytes.extend_from_slice(c);
    }
    let sd = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[1]),
            der_tlv(0x31, &digest_alg),
            eci,
            der_tlv(0xA0, &cert_bytes),
            der_tlv(0x31, &signer_info),
        ]
        .concat(),
    );
    der_tlv(
        0x30,
        &[der_tlv(0x06, oid_signed_data), der_tlv(0xA0, &sd)].concat(),
    )
}

fn build_unsigned_dummy_cms_sender_record(
    leaf_cert_der: &[u8],
    email_hashes: &[ContactHash],
) -> Vec<u8> {
    let plist_bytes = build_sender_record_plist(email_hashes, &[], None);
    let oid_data = der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
    );
    let eci = der_tlv(
        0x30,
        &[oid_data, der_tlv(0xA0, &der_tlv(0x04, &plist_bytes))].concat(),
    );
    let dummy_si = der_tlv(0x30, &der_tlv(0x02, &[0x01]));
    let sd = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[0x01]),
            der_tlv(0x31, &[]),
            eci,
            der_tlv(0xA0, leaf_cert_der),
            der_tlv(0x31, &dummy_si),
        ]
        .concat(),
    );
    der_tlv(
        0x30,
        &[
            der_tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02],
            ),
            der_tlv(0xA0, &sd),
        ]
        .concat(),
    )
}

#[tokio::test]
async fn identity_rpcs_contacts_own_devices_cms_verification_and_ble_short_hashes() {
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

    // Attach portable MockBleAdvertiser to verify Apple Continuity BLE short-hash plumbing!
    let mock_ble = Arc::new(MockBleAdvertiser::new());
    rt.set_ble_advertiser(Some(Arc::clone(&mock_ble) as Arc<dyn BleAdvertiser>))
        .unwrap();
    let _: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    // Visibility starts Off -> BLE advertising MUST stay stopped (`SC-10`).
    assert!(!mock_ble.is_advertising());
    // Switching to Everyone starts anonymous BLE advertising when signed out.
    let _: VisibilityStatusResult = rpc_ok(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 300 }),
    )
    .await;
    assert!(mock_ble.is_advertising());
    assert!(
        mock_ble.current_advert().unwrap().is_anonymous(),
        "signed-out BLE advert must remain anonymous"
    );

    // Initially ListContacts returns empty lists cleanly.
    let empty_contacts: ListContactsResult =
        rpc_ok(&rt, RpcMethod::ListContacts, Value::Null).await;
    assert!(empty_contacts.contacts.is_empty());
    assert!(empty_contacts.own_devices.is_empty());

    // Build real cryptographically signed ECDSA P-256 certificate chain (Root -> App Integration CA -> Validation Record Leaf).
    let root_cert_der = build_signed_x509_cert(
        1,
        "Test Apple Root CA",
        "Test Apple Root CA",
        TEST_CMS_ROOT_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        true,
        0x04,
        &[],
    );
    let inter_cert_der = build_signed_x509_cert(
        2,
        "Test Apple Root CA",
        "Test Apple ID CA",
        TEST_CMS_INTER_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        true,
        0x04,
        &[OID_APPLE_APP_INTEGRATION_CA],
    );
    let inter_g3_cert_der = build_signed_x509_cert(
        22,
        "Test Apple Root CA",
        "Test Apple ID G3 CA",
        TEST_CMS_INTER_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        true,
        0x04,
        &[OID_APPLE_APP_INTEGRATION_CA_G3],
    );
    let wwdr_ca_der = build_signed_x509_cert(
        25,
        "Test Apple Root CA",
        "Apple Worldwide Developer Relations CA",
        TEST_CMS_INTER_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        true,
        0x04,
        &[],
    );
    let friend_cert_der = build_signed_x509_cert(
        3,
        "Test Apple ID CA",
        "Bob AirDrop Identity",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_INTER_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let friend_g3_cert_der = build_signed_x509_cert(
        33,
        "Test Apple ID G3 CA",
        "Bob G3 AirDrop Identity",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_INTER_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let dev_leaf_der = build_signed_x509_cert(
        35,
        "Apple Worldwide Developer Relations CA",
        "Apple Development: Forger",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_INTER_PKCS8,
        false,
        0x80,
        &[],
    );
    let own_iphone_der = build_signed_x509_cert(
        4,
        "Test Apple ID CA",
        "Alice iPhone 16",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_INTER_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let attacker_self_signed_der = build_signed_x509_cert(
        9,
        "Evil Forged CA",
        "Spoofed Bob",
        TEST_CMS_ATTACKER_PKCS8,
        TEST_CMS_ATTACKER_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );

    let test_anchor = CmsTrustAnchor::from_cert_der("Test Apple Root CA", &root_cert_der).unwrap();
    let test_anchors = [test_anchor.as_ref()];
    let verify_time = 1_780_000_000i64; // 2026-05-29 (within 2024..2035 cert validity)

    let self_cert_pem = encode_pem_block("CERTIFICATE", &friend_cert_der);
    let self_key_pem = encode_pem_block("PRIVATE KEY", TEST_CMS_LEAF_PKCS8);
    let own_iphone_pem = encode_pem_block("CERTIFICATE", &own_iphone_der);
    let own_iphone_fp = cert_sha256_fingerprint(&own_iphone_der);

    let now = unix_now();
    let expires = now + 30 * 24 * 60 * 60;

    // Plaintext password key MUST be rejected!
    rpc_err(
        &rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_hint": "alice@icloud.com",
            "password": "never-allowed-password",
            "session_token": "tok",
            "cert_pem": self_cert_pem,
            "private_key_pem": self_key_pem,
            "expires_at_unix": expires,
        }),
        ServiceErrorCode::InvalidParams,
    )
    .await;

    // SignInIdentity succeeds with zero plaintext password and activates BLE short hash for account_hint.
    let signed_in: IdentityStatus = rpc_ok(
        &rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_hint": "alice@icloud.com",
            "session_token": "opaque-short-lived-session-token",
            "cert_pem": self_cert_pem,
            "private_key_pem": self_key_pem,
            "expires_at_unix": expires,
            "auto_accept_own_devices": true,
        }),
    )
    .await;
    assert!(matches!(signed_in, IdentityStatus::Active { .. }));
    let self_short = ContactHash::from_email("alice@icloud.com")
        .unwrap()
        .ble_short_hash()
        .into_bytes();
    assert_eq!(mock_ble.current_advert().unwrap().hashes[0], self_short);

    // AddContact (email + phone) populates ListContacts AND updates live BLE advert TLV!
    let bob: ContactSummary = rpc_ok(
        &rt,
        RpcMethod::AddContact,
        json!({ "label": "Bob", "identifier": "Bob@Example.COM", "kind": "email" }),
    )
    .await;
    let bob_hash = ContactHash::from_email("bob@example.com").unwrap();
    assert_eq!(bob.label, "Bob");
    assert_eq!(bob.kind, ContactIdentifierKind::Email);
    assert_eq!(bob.hash_hex, bob_hash.to_hex());
    assert_eq!(bob.ble_short_hash_hex, bob_hash.ble_short_hash().to_hex());

    let carol: ContactSummary = rpc_ok(
        &rt,
        RpcMethod::AddContact,
        json!({ "label": "Carol", "identifier": "+1 (415) 555-0199", "kind": "phone" }),
    )
    .await;
    let carol_hash = ContactHash::from_phone("+14155550199", None).unwrap();
    assert_eq!(carol.kind, ContactIdentifierKind::Phone);
    assert_eq!(carol.hash_hex, carol_hash.to_hex());

    // Verify Apple Continuity BLE manufacturer data contains the real 2-byte short hashes!
    let active_adv = mock_ble.current_advert().unwrap();
    let parsed_ble = Advert::parse_manufacturer_data(&active_adv.manufacturer_data())
        .unwrap()
        .unwrap();
    assert!(parsed_ble.advert.hashes.contains(&self_short));
    assert!(
        parsed_ble
            .advert
            .hashes
            .contains(&bob_hash.ble_short_hash().into_bytes())
    );
    assert!(
        parsed_ble
            .advert
            .hashes
            .contains(&carol_hash.ble_short_hash().into_bytes())
    );

    // RegisterOwnDevice registers iPhone by X.509 PEM cert fingerprint.
    let own_dev: OwnDeviceSummary = rpc_ok(
        &rt,
        RpcMethod::RegisterOwnDevice,
        json!({ "device_name": "Alice's iPhone 16", "cert_pem": own_iphone_pem }),
    )
    .await;
    assert_eq!(own_dev.device_name, "Alice's iPhone 16");
    assert_eq!(own_dev.cert_fingerprint_sha256, own_iphone_fp.to_hex());

    let listed: ListContactsResult = rpc_ok(&rt, RpcMethod::ListContacts, Value::Null).await;
    assert_eq!(listed.contacts.len(), 2);
    assert_eq!(listed.own_devices.len(), 1);

    // Switch to ContactsOnly and verify real cryptographic CMS SenderRecordData evaluation!
    assert!(
        rpc_call(
            &rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "contacts_only" })
        )
        .await
        .ok
    );

    // 1. Missing / garbage / dummy unsigned SignerInfo -> MUST fail closed (UnverifiedPeerIdentity)!
    let dummy_unsigned = build_unsigned_dummy_cms_sender_record(&friend_cert_der, &[bob_hash]);
    for raw in [
        None,
        Some(&b"not-valid-der"[..]),
        Some(&b"bplist00"[..]),
        Some(dummy_unsigned.as_slice()),
    ] {
        let claim = build_peer_identity_claim_with_anchors(
            "Alice's iPhone 16",
            raw,
            &test_anchors,
            verify_time,
        );
        assert!(!claim.has_cryptographic_proof());
        assert_eq!(
            rt.evaluate_incoming_peer(&claim).unwrap(),
            AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
        );
    }

    // 2. Self-signed / untrusted attacker CA forging Bob's email hash -> UnverifiedPeerIdentity!
    let attacker_cms = build_signed_cms_sender_record(
        &[&attacker_self_signed_der],
        TEST_CMS_ATTACKER_PKCS8,
        "Evil Forged CA",
        9,
        &[bob_hash],
        &[],
        None,
    );
    let attacker_claim = build_peer_identity_claim_with_anchors(
        "Bob's MacBook",
        Some(&attacker_cms),
        &test_anchors,
        verify_time,
    );
    assert!(!attacker_claim.has_cryptographic_proof());
    assert_eq!(
        rt.evaluate_incoming_peer(&attacker_claim).unwrap(),
        AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
    );

    // 3. Real signed CMS with Bob's email hash ->
    //    a) MUST be rejected by production Apple Root CA anchors (fail-closed!)
    //    b) MUST pass when verified against the matching test trust anchor -> RequireUserPrompt!
    let bob_cms = build_signed_cms_sender_record(
        &[&friend_cert_der, &inter_cert_der],
        TEST_CMS_LEAF_PKCS8,
        "Test Apple ID CA",
        3,
        &[bob_hash],
        &[],
        None,
    );
    let bob_against_apple_roots = build_peer_identity_claim("Bob's MacBook", Some(&bob_cms));
    assert!(
        !bob_against_apple_roots.has_cryptographic_proof(),
        "test-CA-signed CMS must fail closed against pinned Apple Root CA anchors"
    );

    let bob_claim = build_peer_identity_claim_with_anchors(
        "Bob's MacBook",
        Some(&bob_cms),
        &test_anchors,
        verify_time,
    );
    assert!(bob_claim.has_cms_contact_proof());
    assert!(!bob_claim.has_tls_proof());
    assert_eq!(
        rt.evaluate_incoming_peer(&bob_claim).unwrap(),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: Some(bob_hash.to_hex()),
            is_verified_own_device: false,
        }
    );

    // 3b. Valid G3 (.6.2.10 intermediate + .6.25 leaf) chain also verifies -> RequireUserPrompt!
    let bob_g3_cms = build_signed_cms_sender_record(
        &[&friend_g3_cert_der, &inter_g3_cert_der],
        TEST_CMS_LEAF_PKCS8,
        "Test Apple ID G3 CA",
        33,
        &[bob_hash],
        &[],
        None,
    );
    let bob_g3_claim = build_peer_identity_claim_with_anchors(
        "Bob's iPhone",
        Some(&bob_g3_cms),
        &test_anchors,
        verify_time,
    );
    assert_eq!(
        rt.evaluate_incoming_peer(&bob_g3_claim).unwrap(),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: Some(bob_hash.to_hex()),
            is_verified_own_device: false,
        }
    );

    // 3c. P0 ANTI-FORGERY: Free Apple Development / WWDR cert chaining to the SAME trusted root
    //     CA (missing .6.25 leaf + .6.2.3/.6.2.10 intermediate markers) MUST fail closed!
    let wwdr_forged_cms = build_signed_cms_sender_record(
        &[&dev_leaf_der, &wwdr_ca_der],
        TEST_CMS_LEAF_PKCS8,
        "Apple Worldwide Developer Relations CA",
        35,
        &[bob_hash],
        &[],
        None,
    );
    let wwdr_claim = build_peer_identity_claim_with_anchors(
        "Bob's MacBook",
        Some(&wwdr_forged_cms),
        &test_anchors,
        verify_time,
    );
    assert!(!wwdr_claim.has_cryptographic_proof());
    assert_eq!(
        rt.evaluate_incoming_peer(&wwdr_claim).unwrap(),
        AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
    );

    // 4. Tampering a single byte in the signed CMS payload/signature -> UnverifiedPeerIdentity!
    let mut tampered_bob_cms = bob_cms.clone();
    let tail = tampered_bob_cms.len() - 1;
    tampered_bob_cms[tail] ^= 0x01;
    let tampered_claim = build_peer_identity_claim_with_anchors(
        "Bob's MacBook",
        Some(&tampered_bob_cms),
        &test_anchors,
        verify_time,
    );
    assert_eq!(
        rt.evaluate_incoming_peer(&tampered_claim).unwrap(),
        AccessDecision::Reject(RejectReason::UnverifiedPeerIdentity)
    );

    // 5. CRITICAL ANTI-REPLAY INVARIANT: A CMS SenderRecordData blob carrying the registered
    //    own-device public cert WITHOUT live mTLS proof-of-possession MUST NEVER trigger
    //    AutoAcceptOwnDevice in ContactsOnly OR Everyone mode!
    let own_cms = build_signed_cms_sender_record(
        &[&own_iphone_der, &inter_cert_der],
        TEST_CMS_LEAF_PKCS8,
        "Test Apple ID CA",
        4,
        &[],
        &[],
        None,
    );
    let own_cms_claim = build_peer_identity_claim_with_anchors(
        "Alice's iPhone 16",
        Some(&own_cms),
        &test_anchors,
        verify_time,
    );
    assert!(own_cms_claim.has_cms_contact_proof());
    assert!(!own_cms_claim.has_tls_proof());
    assert!(own_cms_claim.tls_cert_fingerprint.is_none());
    assert!(
        !rt.evaluate_incoming_peer(&own_cms_claim)
            .unwrap()
            .is_auto_accept(),
        "replayable CMS SenderRecordData alone must NEVER trigger AutoAcceptOwnDevice in ContactsOnly"
    );

    // Even in Everyone mode, CMS-only claim MUST require user confirmation (never AutoAccept)!
    assert!(
        rpc_call(&rt, RpcMethod::SetVisibility, json!({ "mode": "everyone" }))
            .await
            .ok
    );
    assert_eq!(
        rt.evaluate_incoming_peer(&own_cms_claim).unwrap(),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: None,
            is_verified_own_device: false,
        }
    );
    // Genuine live mTLS proof DOES authorize AutoAcceptOwnDevice!
    let own_mtls_claim = PeerIdentityClaim::verified(own_iphone_fp, vec![]);
    assert!(
        rt.evaluate_incoming_peer(&own_mtls_claim)
            .unwrap()
            .is_auto_accept()
    );

    // Switch back to ContactsOnly for unknown-sender check.
    assert!(
        rpc_call(
            &rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "contacts_only" })
        )
        .await
        .ok
    );

    // 6. Real signed CMS from an unknown sender -> Reject(UnknownSender).
    let stranger_hash = ContactHash::from_email("stranger@example.com").unwrap();
    let stranger_cms = build_signed_cms_sender_record(
        &[&friend_cert_der, &inter_cert_der],
        TEST_CMS_LEAF_PKCS8,
        "Test Apple ID CA",
        3,
        &[stranger_hash],
        &[],
        None,
    );
    let stranger_claim = build_peer_identity_claim_with_anchors(
        "Stranger",
        Some(&stranger_cms),
        &test_anchors,
        verify_time,
    );
    assert_eq!(
        rt.evaluate_incoming_peer(&stranger_claim).unwrap(),
        AccessDecision::Reject(RejectReason::UnknownSender)
    );

    // RemoveContact & RemoveOwnDevice clean up cleanly and update BLE advert!
    let rm_bob: RemoveContactResult = rpc_ok(
        &rt,
        RpcMethod::RemoveContact,
        json!({ "hash_hex": bob.hash_hex }),
    )
    .await;
    assert!(rm_bob.removed);
    assert!(
        !mock_ble
            .current_advert()
            .unwrap()
            .hashes
            .contains(&bob_hash.ble_short_hash().into_bytes())
    );

    let rm_dev: RemoveOwnDeviceResult = rpc_ok(
        &rt,
        RpcMethod::RemoveOwnDevice,
        json!({ "cert_fingerprint_sha256": own_dev.cert_fingerprint_sha256 }),
    )
    .await;
    assert!(rm_dev.removed);

    let listed_after: ListContactsResult = rpc_ok(&rt, RpcMethod::ListContacts, Value::Null).await;
    assert_eq!(listed_after.contacts.len(), 1);
    assert!(listed_after.own_devices.is_empty());

    // SignOutIdentity while in ContactsOnly transitions visibility to Off and stops BLE advert;
    // re-entering Everyone advertises anonymous zeros (SC-10).
    let _: SignOutIdentityResult = rpc_ok(&rt, RpcMethod::SignOutIdentity, Value::Null).await;
    assert_eq!(rt.status().unwrap().visibility, ServiceVisibilityMode::Off);
    assert!(!mock_ble.is_advertising());
    let _: Value = rpc_ok(&rt, RpcMethod::SetVisibility, json!({ "mode": "everyone" })).await;
    assert!(mock_ble.is_advertising());
    assert!(mock_ble.current_advert().unwrap().is_anonymous());
}

#[tokio::test]
async fn security_send_files_rejects_relative_paths_does_not_reacquire_and_validates_urls() {
    use justdrop_service::CallerIdentity;
    use std::path::Path;

    let caller = CallerIdentity {
        is_privileged: true,
        ..CallerIdentity::default()
    };
    // Relative and Windows drive-relative paths MUST be rejected on every platform!
    for bad_path in [
        "photo.jpg",
        "subdir/photo.jpg",
        "C:photo.jpg",
        "c:Windows\\System32\\cmd.exe",
        "\\\\server\\share\\file.txt",
        "\\\\?\\C:\\Users\\alice\\file.txt",
    ] {
        assert!(
            validate_user_owned_path(Path::new(bad_path), &caller, false).is_err(),
            "path '{bad_path}' must be rejected by validate_user_owned_path"
        );
    }

    // Hardened URL validation rejects backslash authority, shell metachars, and bad hosts/ports.
    for bad_url in [
        "https://\\",
        "https://example.com\\evil",
        "https://foo<bar>.com",
        "https://foo..bar.com",
        "https://example.com:0/path",
        "https://example.com:99999/path",
        "https://[::1/bad",
        "https://evil|cmd.com",
    ] {
        assert!(
            validate_airdrop_url(bad_url).is_err(),
            "URL '{bad_url}' must be rejected"
        );
    }
    assert_eq!(
        validate_airdrop_url("HTTPS://Example.COM:8443/path?x=1").unwrap(),
        "https://Example.COM:8443/path?x=1"
    );
    assert_eq!(
        validate_airdrop_url("https://[::1]:8443/ok").unwrap(),
        "https://[::1]:8443/ok"
    );

    // Invalid SendFiles paths must fail BEFORE re-acquiring an auto-released PCIe adapter!
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, cfg, _| {
            cfg.bind_airdrop_engine = true;
            cfg.allow_loopback_send_target = true;
            cfg.preflight_policy.allow_pcie_takeover = true;
        },
    );
    let _: AutoReleasePolicyResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 60 }),
    )
    .await;
    let _: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert!(
        pcie.rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(61))
            .unwrap()
    );
    assert_eq!(pcie.rt.status().unwrap().state, RadioLifecycleState::Idle);
    let bind_calls_before = pcie.binder.bind_call_count();

    // SendFiles with a relative path and a non-existent path must NOT trigger PCIe re-acquire!
    for bad_paths in [json!(["relative.txt"]), json!(["C:drive_relative.txt"])] {
        rpc_err(
            &pcie.rt,
            RpcMethod::SendFiles,
            json!({ "target": "[::1]:8771", "paths": bad_paths }),
            ServiceErrorCode::InvalidParams,
        )
        .await;
        assert_eq!(
            pcie.rt.status().unwrap().state,
            RadioLifecycleState::Idle,
            "invalid SendFiles must not re-acquire auto-released PCIe radio"
        );
        assert_eq!(pcie.binder.bind_call_count(), bind_calls_before);
    }
}

#[tokio::test]
async fn pcie_auto_release_respects_contacts_only_fallback_active_receive_scope_rewrite_and_resume_retry()
 {
    // 1. Verify stale Wintun link-local scope_id rewrite helper.
    let stale: std::net::SocketAddrV6 = "[fe80::1234%12]:8770".parse().unwrap();
    let rewritten = rewrite_link_local_scope_id(stale, Some(27));
    assert_eq!(rewritten.scope_id(), 27);
    assert_eq!(rewritten.ip(), stale.ip());
    assert_eq!(rewritten.port(), 8770);
    // Loopback addresses are never rewritten.
    let loopback: std::net::SocketAddrV6 = "[::1]:8770".parse().unwrap();
    assert_eq!(rewrite_link_local_scope_id(loopback, Some(27)), loopback);

    // 2. When Everyone expires and falls back to ContactsOnly (NOT Off), auto-release must NOT
    //    prematurely tear down PCIe before auto_release_idle_secs elapses!
    let tmp = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = true;
    cfg.allow_loopback_send_target = true;
    cfg.fallback_visibility = FallbackVisibility::ContactsOnly;
    cfg.preflight_policy = PreflightPolicy {
        allow_pcie_takeover: true,
        allow_experimental_tier3: false,
        ..PreflightPolicy::default()
    };
    struct SwappableProbe {
        snapshot: std::sync::Mutex<RawSystemSnapshot>,
    }
    impl SystemProbe for SwappableProbe {
        fn probe(&self) -> Result<RawSystemSnapshot, justdrop_diag::DiagError> {
            Ok(self.snapshot.lock().unwrap().clone())
        }
    }

    let probe = Arc::new(SwappableProbe {
        snapshot: std::sync::Mutex::new(realtek_8852ce_snapshot()),
    });
    let oem = Arc::new(MockOemWifiDriverRestorer::new());
    let binder = Arc::new(MockPcieRegproxyBinder::new());
    let rt = ServiceRuntime::with_pcie_backends(
        cfg,
        Arc::clone(&probe) as Arc<dyn SystemProbe + Send + Sync>,
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Some(Arc::clone(&oem) as Arc<dyn OemWifiDriverRestorer>),
        Some(Arc::clone(&binder) as Arc<dyn PcieRegproxyBinder>),
    )
    .unwrap();

    let _: AutoReleasePolicyResult = rpc_ok(
        &rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 300 }),
    )
    .await;
    let _: ServiceStatus = rpc_ok(
        &rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert!(
        rpc_call(
            &rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "everyone", "duration_secs": 10 })
        )
        .await
        .ok
    );
    // At t+15s, Everyone expires -> ContactsOnly, but idle_secs (300s) has NOT elapsed -> stay RunningPcie!
    assert!(
        !rt.poll_auto_release_at(Instant::now() + Duration::from_secs(15))
            .unwrap(),
        "visibility fallback to ContactsOnly must not trigger premature PCIe auto-release"
    );
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningPcie);
    assert_eq!(
        rt.status().unwrap().visibility,
        ServiceVisibilityMode::ContactsOnly
    );

    // 3. Active incoming transfer + SetDeviceName guard: while an incoming offer is pending,
    //    SetDeviceName refuses cleanly without altering device_name, and poll_auto_release_at
    //    does not tear down PCIe!
    assert!(
        rpc_call(&rt, RpcMethod::SetVisibility, json!({ "mode": "everyone" }))
            .await
            .ok
    );
    let rx_addr: std::net::SocketAddrV6 = rt
        .status()
        .unwrap()
        .airdrop_local_addr
        .unwrap()
        .parse()
        .unwrap();
    let sender_tmp = TempDir::new().unwrap();
    let payload = sender_tmp.path().join("hold.txt");
    std::fs::write(&payload, b"hold-offer").unwrap();
    let mut ev_rx = rt.subscribe_events();
    let (sender_engine, _) = justdrop_core::AirDropEngine::start(
        justdrop_core::AirDropConfig::new(
            "Sender Mac",
            sender_tmp.path(),
            std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        ),
        Arc::new(RecordingMotwWriter::new()),
    )
    .await
    .unwrap();
    let send_task = tokio::spawn(async move {
        let _ = sender_engine
            .send_files(rx_addr, vec![payload], 0, None)
            .await;
        sender_engine.shutdown();
    });

    // Wait for TransferIncoming so pending_offers is populated.
    let offer_id = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ServiceEvent::TransferIncoming { transfer_id, .. }) = ev_rx.recv().await {
                return transfer_id;
            }
        }
    })
    .await
    .expect("TransferIncoming event");

    assert!(rt.active_transfer_count().unwrap() >= 1);
    // Auto-release MUST NOT trigger while an incoming transfer offer is active!
    assert!(
        !rt.poll_auto_release_at(Instant::now() + Duration::from_secs(500))
            .unwrap()
    );
    // SetDeviceName MUST refuse while incoming transfer is active and keep existing name!
    let prev_name = rt.device_name();
    rpc_err(
        &rt,
        RpcMethod::SetDeviceName,
        json!({ "device_name": "Blocked During Receive" }),
        ServiceErrorCode::InvalidParams,
    )
    .await;
    assert_eq!(rt.device_name(), prev_name);

    // Accept the offer and wait for completion.
    assert!(
        rpc_call(
            &rt,
            RpcMethod::AcceptTransfer,
            json!({ "transfer_id": offer_id })
        )
        .await
        .ok
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(ServiceEvent::TransferCompleted { transfer_id, .. }) = ev_rx.recv().await
                && transfer_id == offer_id
            {
                break;
            }
        }
    })
    .await
    .expect("TransferCompleted");
    let _ = send_task.await;
    assert_eq!(rt.active_transfer_count().unwrap(), 0);

    // 4. PowerEvent::Resume transient PnP race (PBT_APMRESUMEAUTOMATIC firing before the PCIe
    //    NIC finishes re-enumerating -> PreflightRejected / Unsupported) MUST NOT stick in
    //    Unsupported and MUST preserve resume_after_wake so follow-up PBT_APMRESUMESUSPEND succeeds!
    let suspend_out = rt.handle_power_event(PowerEvent::Suspend).await.unwrap();
    assert!(suspend_out.pcie_released);
    assert!(suspend_out.resume_after_wake);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);

    // 4a. Simulate missing PCIe NIC during early PBT_APMRESUMEAUTOMATIC (apply_preflight -> Unsupported).
    {
        let mut missing_pcie = realtek_8852ce_snapshot();
        missing_pcie.adapters.clear();
        *probe.snapshot.lock().unwrap() = missing_pcie;
    }
    assert!(rt.handle_power_event(PowerEvent::Resume).await.is_err());
    assert_eq!(
        rt.status().unwrap().state,
        RadioLifecycleState::Idle,
        "early-wake PnP miss must recover Unsupported -> Idle and keep resume_after_wake armed"
    );

    // 4b. Also verify transient regproxy bind failure preserves resume_after_wake.
    *probe.snapshot.lock().unwrap() = realtek_8852ce_snapshot();
    binder.set_failure(Some("transient PnP settle failure".into()));
    assert!(rt.handle_power_event(PowerEvent::Resume).await.is_err());
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);

    // 4c. Follow-up Resume (PBT_APMRESUMESUSPEND once PnP settles) MUST restore RunningPcie!
    binder.set_failure(None);
    let resume_ok = rt.handle_power_event(PowerEvent::Resume).await.unwrap();
    assert!(resume_ok.pcie_restored);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningPcie);
}

#[tokio::test]
async fn rtl8821ae_tier3_enable_airdrop_requires_experimental_opt_in_and_survives_resume() {
    let pcie = make_pcie_runtime(
        realtek_8821ae_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, _, _| {},
    );

    // 1. Default EnableAirDrop (allow_experimental_tier3 = false) MUST reject RTL8821AE.
    let err_default = rpc_err(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": false, "allow_experimental_tier3": false }),
        ServiceErrorCode::PreflightRejected,
    )
    .await;
    assert!(err_default.message.contains(" is Tier3 "));
    assert!(err_default.what_happened_zh.contains("兼容模式"));
    assert!(!err_default.what_happened_zh.contains("Tier 3"));
    assert_eq!(pcie.binder.bind_call_count(), 0);

    // 2. Enabling Tier 2 PCIe takeover alone (without allow_experimental_tier3) MUST still reject.
    let err_t2_only = rpc_err(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true, "allow_experimental_tier3": false }),
        ServiceErrorCode::PreflightRejected,
    )
    .await;
    assert!(err_t2_only.why_en.contains("Realtek 8821AE"));
    assert_eq!(pcie.binder.bind_call_count(), 0);

    // 3. Explicit allow_experimental_tier3 = true authorizes PCIe takeover for RTL8821AE.
    let status: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_experimental_tier3": true }),
    )
    .await;
    assert_eq!(status.state, RadioLifecycleState::RunningPcie);
    let active = status.active_radio.expect("active radio metadata");
    assert_eq!(active.chipset, "Realtek RTL8821AE");
    assert_eq!(pcie.binder.bind_call_count(), 1);
    assert_eq!(
        pcie.binder.recorded_hardware_ids(),
        vec![r"PCI\VEN_10EC&DEV_8821".to_string()]
    );

    // 4. Power Suspend + Resume cleanly preserves Tier 3 opt-in across sleep/wake.
    let rt = &pcie.rt;
    let susp = rt.handle_power_event(PowerEvent::Suspend).await.unwrap();
    assert!(susp.pcie_released);
    assert!(susp.resume_after_wake);
    let res = rt.handle_power_event(PowerEvent::Resume).await.unwrap();
    assert!(res.pcie_restored);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningPcie);

    // 5. DisableAirDrop restores OEM Wi-Fi and returns to Idle.
    let stopped: ServiceStatus = rpc_ok(rt, RpcMethod::DisableAirDrop, Value::Null).await;
    assert_eq!(stopped.state, RadioLifecycleState::Idle);
}

#[tokio::test]
async fn incoming_transfer_total_bytes_progress_cancel_and_orphan_reaper() {
    use justdrop_core::upstream::owly_airdrop::proto::mdns::RECEIVER_FLAGS;

    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = true;
    });
    let status: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    let _: VisibilityStatusResult = rpc_ok(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 300 }),
    )
    .await;
    let target: std::net::SocketAddrV6 = status.airdrop_local_addr.unwrap().parse().unwrap();

    let sender_dir = TempDir::new().unwrap();
    let src_dir = TempDir::new().unwrap();
    let sample = src_dir.path().join("big_photo.bin");
    let data = vec![0xABu8; 300 * 1024];
    std::fs::write(&sample, &data).unwrap();

    let (sender, _) = justdrop_core::AirDropEngine::start(
        justdrop_core::AirDropConfig::new(
            "Sender iPhone",
            sender_dir.path(),
            std::net::SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
        ),
        Arc::new(RecordingMotwWriter::new()),
    )
    .await
    .unwrap();

    let mut ev_rx = rt.subscribe_events();
    let send_fut = sender.send_files(target, vec![sample.clone()], RECEIVER_FLAGS, None);
    let recv_fut = async {
        let mut transfer_id = None;
        let mut saw_progress = false;
        let mut completed = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv()).await
            else {
                break;
            };
            match ev {
                ServiceEvent::TransferIncoming {
                    transfer_id: id,
                    total_bytes,
                    ..
                } => {
                    assert_eq!(total_bytes, data.len() as u64);
                    transfer_id = Some(id);
                    let _: TransferActionResult =
                        rpc_ok(&rt, RpcMethod::AcceptTransfer, json!({ "transfer_id": id })).await;
                }
                ServiceEvent::TransferProgress {
                    transfer_id: id,
                    bytes_transferred,
                    ..
                } if Some(id) == transfer_id => {
                    if bytes_transferred > 0 {
                        saw_progress = true;
                    }
                }
                ServiceEvent::TransferCompleted {
                    transfer_id: id,
                    total_bytes,
                    ..
                } if Some(id) == transfer_id => {
                    assert_eq!(total_bytes, data.len() as u64);
                    completed = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_progress, "expected receive-side TransferProgress event");
        assert!(completed, "expected TransferCompleted event");
    };
    let (send_res, ()) = tokio::join!(send_fut, recv_fut);
    assert_eq!(send_res.unwrap(), SendOutcome::Delivered);

    // Cancel an active incoming transfer right after AcceptTransfer via CancelTransfer RPC.
    let cancel_file = src_dir.path().join("cancel_payload.bin");
    let cancel_data: Vec<u8> = (0..(2 * 1024 * 1024u32))
        .map(|i| ((i.wrapping_mul(1103515245) >> 16) & 0xFF) as u8)
        .collect();
    std::fs::write(&cancel_file, &cancel_data).unwrap();

    let send_fut2 = sender.send_files(target, vec![cancel_file], RECEIVER_FLAGS, None);
    let cancel_fut = async {
        let mut transfer_id = None;
        let mut saw_failed = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_secs(5), ev_rx.recv()).await
            else {
                break;
            };
            match ev {
                ServiceEvent::TransferIncoming {
                    transfer_id: id, ..
                } => {
                    transfer_id = Some(id);
                    let _: TransferActionResult =
                        rpc_ok(&rt, RpcMethod::AcceptTransfer, json!({ "transfer_id": id })).await;
                    let cancelled: TransferActionResult =
                        rpc_ok(&rt, RpcMethod::CancelTransfer, json!({ "transfer_id": id })).await;
                    assert_eq!(cancelled.action, "cancelled");
                }
                ServiceEvent::TransferFailed {
                    transfer_id: id, ..
                } if Some(id) == transfer_id => {
                    saw_failed = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(
            saw_failed,
            "expected TransferFailed after incoming CancelTransfer"
        );
    };
    let (send_res2, ()) = tokio::join!(send_fut2, cancel_fut);
    assert!(!matches!(send_res2, Ok(SendOutcome::Delivered)));
    assert_eq!(rt.active_transfer_count().unwrap(), 0);

    sender.shutdown();
    let _: ServiceStatus = rpc_ok(&rt, RpcMethod::DisableAirDrop, Value::Null).await;
}

#[tokio::test]
async fn receive_dir_persists_validates_writability_and_cleans_orphan_staging_dirs() {
    use justdrop_service::{check_required_disk_space, cleanup_orphan_staging_dirs};

    let tmp = TempDir::new().unwrap();
    let custom_rx = tmp.path().join("MyDownloads");

    // Pre-populate orphan staging directories to verify startup cleanup removes them safely.
    let orphan_outbound = tmp.path().join(".outbound_staging/tx-stale");
    let orphan_intake = tmp.path().join("downloads/.justdrop-intake-stale");
    let orphan_staging = tmp.path().join("downloads/.justdrop-staging-stale");
    let orphan_owly = tmp.path().join("downloads/.owly-staging-stale");
    let user_file = tmp.path().join("downloads/keep_me.txt");
    for d in [
        &orphan_outbound,
        &orphan_intake,
        &orphan_staging,
        &orphan_owly,
    ] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("junk.bin"), b"stale").unwrap();
    }
    std::fs::write(&user_file, b"important-user-file").unwrap();

    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    assert!(!tmp.path().join(".outbound_staging").exists());
    assert!(!orphan_intake.exists());
    assert!(!orphan_staging.exists());
    assert!(!orphan_owly.exists());
    assert!(
        user_file.exists(),
        "startup cleanup must never touch user files"
    );

    // SetReceiveDirectory persists to service_settings.json across restart.
    let res: SetReceiveDirectoryResult = rpc_ok(
        &rt,
        RpcMethod::SetReceiveDirectory,
        json!({ "path": custom_rx }),
    )
    .await;
    assert_eq!(res.receive_dir, custom_rx);
    assert_eq!(
        rt.status().unwrap().receive_dir.as_deref(),
        Some(custom_rx.as_path())
    );

    // Place an orphan intake inside custom_rx too and restart against same data_dir.
    let custom_orphan = custom_rx.join(".justdrop-intake-old");
    std::fs::create_dir_all(&custom_orphan).unwrap();
    let (rt2, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    assert_eq!(
        rt2.status().unwrap().receive_dir.as_deref(),
        Some(custom_rx.as_path())
    );
    assert!(!custom_orphan.exists());

    // Direct helper check for disk space guard (bilingual 3-part RPC error mapping).
    let low_err = check_required_disk_space(500 * 1024 * 1024, 100 * 1024 * 1024).unwrap_err();
    let rpc_err_obj = low_err.to_rpc_error();
    assert!(rpc_err_obj.what_happened_zh.contains("磁盘可用空间不足"));
    assert!(
        rpc_err_obj
            .what_happened_en
            .contains("Not enough free disk space")
    );
    assert!(check_required_disk_space(10 * 1024 * 1024, 200 * 1024 * 1024).is_ok());

    // Cleanup helper is idempotent when directories are missing.
    cleanup_orphan_staging_dirs(None, &[&tmp.path().join("nonexistent")]);
}

#[tokio::test]
async fn everyone_countdown_defers_pcie_auto_release_and_set_visibility_reacquires() {
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, cfg, _| {
            cfg.bind_airdrop_engine = false;
            cfg.everyone_timeout = Duration::from_secs(600);
            cfg.fallback_visibility = FallbackVisibility::Off;
            cfg.preflight_policy.allow_pcie_takeover = true;
        },
    );
    let mock_ble = Arc::new(MockBleAdvertiser::new());
    pcie.rt
        .set_ble_advertiser(Some(Arc::clone(&mock_ble) as Arc<dyn BleAdvertiser>))
        .unwrap();

    // Enable 5-minute (300s) idle auto-release + PCIe AirDrop + 10-minute (600s) Everyone window.
    let _: AutoReleasePolicyResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 300 }),
    )
    .await;
    let _: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    let _: VisibilityStatusResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 600 }),
    )
    .await;
    assert!(mock_ble.is_advertising());

    // At T+360s (> 300s idle, but still inside 600s Everyone window): MUST NOT auto-release!
    let t_mid = Instant::now() + Duration::from_secs(360);
    assert!(
        !pcie.rt.poll_auto_release_at(t_mid).unwrap(),
        "5-min idle auto-release MUST NOT interrupt an active 10-min Everyone countdown"
    );
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie
    );
    assert!(mock_ble.is_advertising());

    // At T+605s (Everyone expired -> Off): auto-release fires, visibility is Off, BLE stopped!
    let t_after = Instant::now() + Duration::from_secs(605);
    assert!(pcie.rt.poll_auto_release_at(t_after).unwrap());
    let st = pcie.rt.status().unwrap();
    assert_eq!(st.state, RadioLifecycleState::Idle);
    assert_eq!(st.visibility, ServiceVisibilityMode::Off);
    assert!(!mock_ble.is_advertising());

    // Switching visibility back to Everyone while auto_released_pcie auto-reacquires PCIe!
    let vis_back: VisibilityStatusResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 120 }),
    )
    .await;
    assert_eq!(vis_back.mode, ServiceVisibilityMode::Everyone);
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie
    );
    assert!(mock_ble.is_advertising());

    // Switching back to Off then letting 300s idle elapse auto-releases cleanly!
    let _: VisibilityStatusResult =
        rpc_ok(&pcie.rt, RpcMethod::SetVisibility, json!({ "mode": "off" })).await;
    assert!(
        pcie.rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(305))
            .unwrap()
    );
    let st_off = pcie.rt.status().unwrap();
    assert_eq!(st_off.state, RadioLifecycleState::Idle);
    assert_eq!(st_off.visibility, ServiceVisibilityMode::Off);
    assert!(!mock_ble.is_advertising());
}

#[tokio::test]
async fn usb_suspend_resume_radio_health_watchdog_and_restore_report_fields() {
    use justdrop_service::{SUSPEND_ACK_TIMEOUT_MS, parse_reboot_required_marker};

    const {
        assert!(SUSPEND_ACK_TIMEOUT_MS >= 5_000);
    }
    assert!(parse_reboot_required_marker(
        "line 1\nJUSTDROP_REBOOT_REQUIRED=true\nline 3"
    ));
    assert!(!parse_reboot_required_marker(
        "JUSTDROP_REBOOT_REQUIRED=false\n"
    ));

    let tmp = TempDir::new().unwrap();
    let (rt, _, proc_ctrl) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let _: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningUsb);

    // 1. OS Suspend stops RunningUsb cleanly and schedules wake resume.
    let susp = rt.handle_power_event(PowerEvent::Suspend).await.unwrap();
    assert!(susp.usb_released);
    assert!(!susp.pcie_released);
    assert!(susp.resume_after_wake);
    assert!(susp.restore_report.as_ref().unwrap().succeeded);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);

    // 2. OS Resume restores RunningUsb cleanly.
    let res = rt.handle_power_event(PowerEvent::Resume).await.unwrap();
    assert!(res.usb_restored);
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::RunningUsb);

    // 3. Runtime radio health patrol detects dead child radio process and recovers to Idle.
    assert!(!rt.poll_radio_health().unwrap());
    proc_ctrl.set_running_pid(None);
    assert!(rt.poll_radio_health().unwrap());
    assert_eq!(rt.status().unwrap().state, RadioLifecycleState::Idle);

    // 4. Failed OEM Wi-Fi rollback MUST preserve the PCIe crash marker so reboot retries recovery.
    struct FailingOemRestorer;
    impl OemWifiDriverRestorer for FailingOemRestorer {
        fn restore_oem_driver(
            &self,
            _hardware_id: Option<&str>,
        ) -> justdrop_service::Result<justdrop_service::OemDriverRestoreResult> {
            Ok(justdrop_service::OemDriverRestoreResult {
                attempted: true,
                restored: false,
                reboot_required: true,
                method: "mock_fail".to_string(),
                detail: "simulated regproxy still bound".to_string(),
            })
        }
    }
    let fail_marker_path = tmp.path().join("failed_restore.marker.json");
    let fail_store = CrashMarkerStore::new(&fail_marker_path);
    fail_store
        .write(&CrashMarker::new(
            RadioTakeoverKind::Pcie,
            "Realtek 8852CE",
            r"PCI\VEN_10EC&DEV_C852",
            Some(4242),
        ))
        .unwrap();
    let fail_restorer = WifiRestorer::new(
        CrashMarkerStore::new(&fail_marker_path),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
    )
    .with_oem_restorer(Arc::new(FailingOemRestorer));
    let fail_report = fail_restorer
        .restore_wifi(RestoreTrigger::StartupCrashRecovery)
        .unwrap();
    assert!(!fail_report.succeeded);
    assert!(fail_report.reboot_required);
    assert!(
        !fail_report.crash_marker_cleared,
        "crash marker must NOT be cleared when OEM rollback failed"
    );
    assert!(
        fail_store.exists(),
        "crash marker file must remain on disk for retry after reboot"
    );
}

#[tokio::test]
async fn sc02_radio_liveness_watchdog_recovers_dead_pcie_and_usb_radio() {
    // 1. PCIe: sudden radio exit while RunningPcie triggers OEM recovery + transition to Idle.
    let pcie_proc = Arc::new(MockRadioProcessController::new());
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::clone(&pcie_proc) as Arc<dyn RadioProcessController>,
        |_, cfg, _| {
            cfg.preflight_policy.allow_pcie_takeover = true;
        },
    );
    let enabled: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert_eq!(enabled.state, RadioLifecycleState::RunningPcie);
    assert!(pcie_proc.is_radio_alive());

    let seq_before = rpc_ok::<justdrop_service::WaitEventsResult>(
        &pcie.rt,
        RpcMethod::WaitEvents,
        json!({ "since_seq": 0, "timeout_ms": 0 }),
    )
    .await
    .latest_seq;
    // Simulate unexpected radio subprocess crash.
    pcie_proc.set_running_pid(None);
    assert!(!pcie_proc.is_radio_alive());

    let recovered = pcie.rt.poll_radio_liveness().unwrap();
    assert!(recovered, "watchdog must detect dead PCIe radio subprocess");
    assert_eq!(pcie.rt.status().unwrap().state, RadioLifecycleState::Idle);
    assert!(
        pcie.oem.call_count() >= 1,
        "PCIe radio crash must invoke OEM Wi-Fi recovery"
    );
    let events = rpc_ok::<justdrop_service::WaitEventsResult>(
        &pcie.rt,
        RpcMethod::WaitEvents,
        json!({ "since_seq": seq_before, "timeout_ms": 0 }),
    )
    .await
    .events;
    assert!(events.iter().any(|e| matches!(
        &e.event,
        ServiceEvent::WifiRestored { report } if report.triggered_by == RestoreTrigger::WatchdogFault
    )));
    assert!(events.iter().any(|e| matches!(
        &e.event,
        ServiceEvent::StateChanged {
            to: RadioLifecycleState::Idle,
            ..
        }
    )));

    // 2. USB: sudden radio exit while RunningUsb transitions cleanly out of RunningUsb to Idle.
    let tmp = TempDir::new().unwrap();
    let (usb_rt, _fw, usb_proc) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let usb_on: ServiceStatus = rpc_ok(&usb_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(usb_on.state, RadioLifecycleState::RunningUsb);
    usb_proc.set_running_pid(None);
    assert!(usb_rt.poll_radio_liveness().unwrap());
    assert_eq!(usb_rt.status().unwrap().state, RadioLifecycleState::Idle);
}

#[tokio::test]
async fn sc03_sc04_restore_wifi_terminates_external_pid_keeps_marker_on_oem_failure_and_never_deadlocks_restoring()
 {
    struct FailingOemRestorer;
    impl OemWifiDriverRestorer for FailingOemRestorer {
        fn restore_oem_driver(
            &self,
            _hardware_id: Option<&str>,
        ) -> justdrop_service::Result<justdrop_service::OemDriverRestoreResult> {
            Err(ServiceError::Watchdog {
                reason: "simulated missing restore-oem-wifi.ps1".into(),
            })
        }
    }

    struct UnverifiedOemRestorer;
    impl OemWifiDriverRestorer for UnverifiedOemRestorer {
        fn restore_oem_driver(
            &self,
            _hardware_id: Option<&str>,
        ) -> justdrop_service::Result<justdrop_service::OemDriverRestoreResult> {
            Ok(justdrop_service::OemDriverRestoreResult {
                attempted: true,
                restored: false,
                reboot_required: false,
                method: "mock_unverified".into(),
                detail: "simulated partial rollback".into(),
            })
        }
    }

    // 1. Firewall remove command no longer swallows errors with `-ErrorAction SilentlyContinue`.
    let rm_args =
        FirewallRuleSpec::build_windows_remove_rule_args("JustDrop-AWDL-Inbound").unwrap();
    let joined = rm_args.join(" ");
    assert!(joined.contains("-ErrorAction Stop"));
    assert!(!joined.contains("-ErrorAction SilentlyContinue"));

    // 2. OsOemWifiDriverRestorer passes validated `-HardwareId` when provided.
    let ps_args = OsOemWifiDriverRestorer::build_powershell_args_with_hwid(
        std::path::Path::new(r"C:\Program Files\JustDrop\scripts\restore-oem-wifi.ps1"),
        Some(r"PCI\VEN_10EC&DEV_C852"),
    );
    assert!(ps_args.iter().any(|a| a == "-HardwareId"));
    assert!(ps_args.iter().any(|a| a == r"PCI\VEN_10EC&DEV_C852"));

    // 3a. WifiRestorer terminates external CrashMarker.radio_pid AND keeps marker when OEM restore returns restored=false (`SC-03`).
    let tmp = TempDir::new().unwrap();
    let marker_store = CrashMarkerStore::new(tmp.path().join("radio_takeover.marker.json"));
    let marker = CrashMarker::new(
        RadioTakeoverKind::Pcie,
        "Realtek 8852CE",
        r"PCI\VEN_10EC&DEV_C852",
        Some(7777),
    );
    marker_store.write(&marker).unwrap();

    let proc_ctrl = Arc::new(MockRadioProcessController::new());
    proc_ctrl.register_external_pid(7777);
    let fw = Arc::new(MockFirewallManager::new());
    let restorer = WifiRestorer::new(
        marker_store.clone(),
        Arc::clone(&fw) as Arc<dyn FirewallManager>,
        Arc::clone(&proc_ctrl) as Arc<dyn RadioProcessController>,
    )
    .with_oem_restorer(Arc::new(UnverifiedOemRestorer));

    let report = restorer
        .restore_wifi(RestoreTrigger::ManualRequest)
        .unwrap();
    assert!(report.radio_process_terminated);
    assert_eq!(proc_ctrl.terminated_external_pids(), vec![7777]);
    assert!(!report.is_oem_recovery_verified());
    assert!(
        !report.crash_marker_cleared,
        "crash marker MUST NOT be cleared when OEM Wi-Fi rollback did not succeed"
    );
    assert!(
        marker_store.exists(),
        "crash marker file MUST remain on disk for retry when OEM restore fails"
    );

    // 3b. When OEM restorer returns Err (e.g. missing script), restore_wifi returns Err AND keeps marker on disk!
    let failing_restorer = WifiRestorer::new(
        marker_store.clone(),
        Arc::clone(&fw) as Arc<dyn FirewallManager>,
        Arc::clone(&proc_ctrl) as Arc<dyn RadioProcessController>,
    )
    .with_oem_restorer(Arc::new(FailingOemRestorer));
    assert!(
        failing_restorer
            .restore_wifi(RestoreTrigger::ManualRequest)
            .is_err()
    );
    assert!(marker_store.exists());

    // 4. ServiceRuntime MUST NEVER deadlock in `Restoring` even when OEM restore returns Err (`SC-04`).
    let tmp2 = TempDir::new().unwrap();
    let mut cfg = ServiceConfig::with_data_dir(tmp2.path());
    cfg.bind_airdrop_engine = false;
    cfg.preflight_policy.allow_pcie_takeover = true;
    let rt = ServiceRuntime::with_pcie_backends(
        cfg,
        Arc::new(MockProbe::new(realtek_8852ce_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Some(Arc::new(FailingOemRestorer)),
        Some(Arc::new(MockPcieRegproxyBinder::new())),
    )
    .unwrap();
    let en: ServiceStatus = rpc_ok(
        &rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    assert_eq!(en.state, RadioLifecycleState::RunningPcie);

    // Call RestoreWifi — OEM rollback errors, yet state machine exits `Restoring` -> `Idle` cleanly!
    let restore_resp = rpc_call(&rt, RpcMethod::RestoreWifi, Value::Null).await;
    assert!(
        !restore_resp.ok,
        "OEM rollback failure must surface an error to caller"
    );
    assert_eq!(
        rt.status().unwrap().state,
        RadioLifecycleState::Idle,
        "service must never deadlock in Restoring after OEM restore failure"
    );
}

#[tokio::test]
async fn sc06_power_events_cover_usb_and_respect_expired_visibility_on_pcie_resume() {
    // 1. USB suspend releases USB radio and resume cleanly re-acquires `RunningUsb`.
    let tmp = TempDir::new().unwrap();
    let (usb_rt, _fw, usb_proc) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let on: ServiceStatus = rpc_ok(&usb_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(on.state, RadioLifecycleState::RunningUsb);

    let susp = usb_rt
        .handle_power_event(PowerEvent::Suspend)
        .await
        .unwrap();
    assert!(susp.usb_released);
    assert!(!susp.pcie_released);
    assert_eq!(usb_rt.status().unwrap().state, RadioLifecycleState::Idle);
    assert!(!usb_proc.is_radio_alive());

    let res = usb_rt.handle_power_event(PowerEvent::Resume).await.unwrap();
    assert!(res.usb_restored);
    assert_eq!(
        usb_rt.status().unwrap().state,
        RadioLifecycleState::RunningUsb
    );
    assert!(usb_proc.is_radio_alive());

    // 2. PCIe: if Everyone visibility expires to Off during sleep, Resume MUST NOT re-acquire PCIe!
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, cfg, _| {
            cfg.preflight_policy.allow_pcie_takeover = true;
        },
    );
    let _: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    let _: VisibilityStatusResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 1 }),
    )
    .await;
    let susp_p = pcie
        .rt
        .handle_power_event(PowerEvent::Suspend)
        .await
        .unwrap();
    assert!(susp_p.pcie_released);

    // Wait for the 1-second Everyone window to expire to Off during sleep.
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let res_p = pcie
        .rt
        .handle_power_event(PowerEvent::Resume)
        .await
        .unwrap();
    assert!(
        !res_p.pcie_restored,
        "PCIe must NOT be re-acquired on wake when Everyone visibility expired to Off during sleep"
    );
    assert_eq!(pcie.rt.status().unwrap().state, RadioLifecycleState::Idle);

    // 3. PCIe with auto-release enabled and visibility == Off skips re-acquire on wake.
    let _: AutoReleasePolicyResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 60 }),
    )
    .await;
    let _: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    let susp_ar = pcie
        .rt
        .handle_power_event(PowerEvent::Suspend)
        .await
        .unwrap();
    assert!(susp_ar.pcie_released);
    let res_ar = pcie
        .rt
        .handle_power_event(PowerEvent::Resume)
        .await
        .unwrap();
    assert!(
        !res_ar.pcie_restored,
        "PCIe with auto-release enabled and visibility=Off should stay released on wake"
    );
}

#[tokio::test]
async fn sc07_pcie_auto_release_respects_active_visibility_broadcasts_peers_and_reacquires_on_visibility()
 {
    let pcie = make_pcie_runtime(
        realtek_8852ce_snapshot(),
        Arc::new(MockRadioProcessController::new()),
        |_, cfg, _| {
            cfg.preflight_policy.allow_pcie_takeover = true;
        },
    );
    let _: AutoReleasePolicyResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetAutoReleasePolicy,
        json!({ "enabled": true, "idle_secs": 60 }),
    )
    .await;
    let _: ServiceStatus = rpc_ok(
        &pcie.rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
    )
    .await;
    let _: VisibilityStatusResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 600 }),
    )
    .await;

    // Active Everyone receiving mode (still inside its 600s window, even past 60s idle_secs)
    // must NOT be treated as PCIe-idle.
    assert!(
        !pcie
            .rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(120))
            .unwrap(),
        "active Everyone receiving mode must block PCIe auto-release"
    );
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie
    );

    // Register a peer, turn visibility Off, and trigger auto-release: PeersUpdated([]) must be broadcast.
    pcie.rt
        .upsert_peer(PeerInfo {
            peer_id: "peer-iphone".into(),
            computer_name: "Alice's iPhone".into(),
            model_name: Some("iPhone16,1".into()),
            address: "[fe80::1234%9]:8771".into(),
        })
        .unwrap();
    let _: VisibilityStatusResult =
        rpc_ok(&pcie.rt, RpcMethod::SetVisibility, json!({ "mode": "off" })).await;
    let seq_before = rpc_ok::<justdrop_service::WaitEventsResult>(
        &pcie.rt,
        RpcMethod::WaitEvents,
        json!({ "since_seq": 0, "timeout_ms": 0 }),
    )
    .await
    .latest_seq;
    assert!(
        pcie.rt
            .poll_auto_release_at(Instant::now() + Duration::from_secs(600))
            .unwrap()
    );
    assert_eq!(pcie.rt.status().unwrap().state, RadioLifecycleState::Idle);
    assert_eq!(pcie.rt.status().unwrap().peer_count, 0);
    let events = rpc_ok::<justdrop_service::WaitEventsResult>(
        &pcie.rt,
        RpcMethod::WaitEvents,
        json!({ "since_seq": seq_before, "timeout_ms": 0 }),
    )
    .await
    .events;
    assert!(
        events
            .iter()
            .any(|e| matches!(&e.event, ServiceEvent::PeersUpdated { peers } if peers.is_empty())),
        "auto-release must broadcast PeersUpdated with empty peers"
    );

    // Calling SetVisibility(Everyone) after auto-release re-acquires PCIe automatically!
    let _: VisibilityStatusResult = rpc_ok(
        &pcie.rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 300 }),
    )
    .await;
    assert_eq!(
        pcie.rt.status().unwrap().state,
        RadioLifecycleState::RunningPcie,
        "SetVisibility(Everyone) after auto-release must re-acquire PCIe"
    );
}

#[tokio::test]
async fn sc08_receive_dir_persists_across_service_restarts() {
    let tmp = TempDir::new().unwrap();
    let custom_dir = tmp.path().join("custom_received");
    std::fs::create_dir_all(&custom_dir).unwrap();

    {
        let (rt1, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
            cfg.bind_airdrop_engine = false;
        });
        let resp = rpc_call(
            &rt1,
            RpcMethod::SetReceiveDirectory,
            json!({ "path": custom_dir.to_string_lossy() }),
        )
        .await;
        assert!(resp.ok, "SetReceiveDirectory failed: {:?}", resp.error);
        assert_eq!(
            rt1.status().unwrap().receive_dir.as_deref(),
            Some(custom_dir.as_path())
        );
    }

    // Restart ServiceRuntime on the same data_dir — persisted receive_dir must be restored!
    let (rt2, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    assert_eq!(
        rt2.status().unwrap().receive_dir.as_deref(),
        Some(custom_dir.as_path()),
        "receive_dir must persist across service restarts"
    );
}

#[tokio::test]
async fn standalone_contacts_china_country_code_set_auto_accept_and_peer_identity_unification() {
    use justdrop_service::{
        SetAutoAcceptOwnDevicesResult, derive_unique_awdl_mac, derive_unique_sender_id,
        infer_default_country_code,
    };

    // Machine-unique AWDL MAC & sender_id differ across distinct node salts even for identical NICs.
    let mac1 = derive_unique_awdl_mac("salt-pc-1", r"PCI\VEN_10EC&DEV_C852");
    let mac2 = derive_unique_awdl_mac("salt-pc-2", r"PCI\VEN_10EC&DEV_C852");
    assert_ne!(mac1, mac2);
    assert_eq!(
        mac1[0] & 0x03,
        0x02,
        "must be locally-administered unicast MAC"
    );
    assert_ne!(
        derive_unique_sender_id("salt-pc-1", "JustDrop PC"),
        derive_unique_sender_id("salt-pc-2", "JustDrop PC")
    );
    assert_eq!(infer_default_country_code("13800138000"), Some("+86"));
    assert_eq!(infer_default_country_code("+14155550199"), None);

    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });

    // 1. AddContact / ListContacts / RemoveContact work while signed out (with auto +86 & explicit default_country_code).
    let cn: ContactSummary = rpc_ok(
        &rt,
        RpcMethod::AddContact,
        json!({
            "label": "Zhang San",
            "identifier": "138 0013 8000",
            "kind": "phone"
        }),
    )
    .await;
    assert_eq!(
        cn.hash_hex,
        ContactHash::from_phone("+8613800138000", None)
            .unwrap()
            .to_hex()
    );
    let jp: ContactSummary = rpc_ok(
        &rt,
        RpcMethod::AddContact,
        json!({
            "label": "Tokyo Office",
            "identifier": "090-1234-5678",
            "kind": "phone",
            "default_country_code": "+81"
        }),
    )
    .await;
    assert_eq!(
        jp.hash_hex,
        ContactHash::from_phone("+819012345678", None)
            .unwrap()
            .to_hex()
    );
    let listed: ListContactsResult = rpc_ok(&rt, RpcMethod::ListContacts, Value::Null).await;
    assert_eq!(listed.contacts.len(), 2);

    // ContactsOnly evaluates standalone local contacts cryptographically without Apple ID sign-in.
    let _: VisibilityStatusResult = rpc_ok(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "contacts_only" }),
    )
    .await;
    let verified_cn = PeerIdentityClaim::verified_cms(
        vec![ContactHash::from_hex(&cn.hash_hex).unwrap()],
        ContactHash::from_bytes([0x77; 32]),
    );
    assert_eq!(
        rt.evaluate_incoming_peer(&verified_cn).unwrap(),
        AccessDecision::RequireUserPrompt {
            matched_contact_id: Some(cn.hash_hex.clone()),
            is_verified_own_device: false,
        }
    );

    // SetAutoAcceptOwnDevices persists when signed out and toggles cleanly after SignInIdentity.
    let signed_out_pref: SetAutoAcceptOwnDevicesResult = rpc_ok(
        &rt,
        RpcMethod::SetAutoAcceptOwnDevices,
        json!({ "enabled": false }),
    )
    .await;
    assert!(!signed_out_pref.auto_accept_own_devices);

    let leaf_cert_der = build_signed_x509_cert(
        55,
        "Test Apple ID CA",
        "Alice Self Identity",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_INTER_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let cert_pem = encode_pem_block("CERTIFICATE", &leaf_cert_der);
    let key_pem = encode_pem_block("PRIVATE KEY", TEST_CMS_LEAF_PKCS8);
    let _: IdentityStatus = rpc_ok(
        &rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_hint": "alice@icloud.com",
            "session_token": "short-lived-token",
            "cert_pem": cert_pem,
            "private_key_pem": key_pem,
            "expires_at_unix": unix_now() + 86400,
            "auto_accept_own_devices": false
        }),
    )
    .await;
    let toggled: SetAutoAcceptOwnDevicesResult = rpc_ok(
        &rt,
        RpcMethod::SetAutoAcceptOwnDevices,
        json!({ "enabled": true }),
    )
    .await;
    assert!(toggled.auto_accept_own_devices);

    // 2. Peer identity unification: AWDL MAC probe never clobbers mDNS peer_id or non-8770 port.
    let _: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    rt.upsert_discovered_peer(
        PeerInfo {
            peer_id: "abcdef123456".to_string(),
            computer_name: "Alice MacBook".to_string(),
            model_name: Some("Mac15,3".to_string()),
            address: "[fe80::200:ff:fe00:1%12]:51234".to_string(),
        },
        Some(0x3fb),
    )
    .unwrap();
    rt.upsert_discovered_peer(
        PeerInfo {
            peer_id: "00:00:00:00:00:01".to_string(),
            computer_name: "Alice MacBook".to_string(),
            model_name: Some("Mac15,3".to_string()),
            address: "[fe80::200:ff:fe00:1%12]:8770".to_string(),
        },
        None,
    )
    .unwrap();
    let peers: Vec<PeerInfo> = rpc_ok(&rt, RpcMethod::ListPeers, Value::Null).await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer_id, "abcdef123456");
    assert_eq!(peers[0].address, "[fe80::200:ff:fe00:1%12]:51234");
    // Removing via either alias removes the unified peer cleanly.
    rt.remove_peer("00:00:00:00:00:01").unwrap();
    let peers_after: Vec<PeerInfo> = rpc_ok(&rt, RpcMethod::ListPeers, Value::Null).await;
    assert!(peers_after.is_empty());
}

#[tokio::test]
async fn sc09_identity_sid_persists_corrupt_dpapi_recovers_and_cross_user_read_does_not_clobber() {
    use justdrop_service::CallerIdentity;

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(InMemorySecretStore::new());
    let ble = Arc::new(MockBleAdvertiser::new());

    let user_a = CallerIdentity {
        sid: Some("S-1-5-21-1000-1000-1000-1001".to_string()),
        is_privileged: true,
        ..CallerIdentity::default()
    };
    let user_b = CallerIdentity {
        sid: Some("S-1-5-21-1000-1000-1000-1002".to_string()),
        is_privileged: true,
        ..CallerIdentity::default()
    };

    let dummy_der = vec![0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    let cert_pem = encode_pem_block("CERTIFICATE", &dummy_der);
    let key_pem = encode_pem_block("PRIVATE KEY", &dummy_der);

    {
        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = false;
        let rt = ServiceRuntime::with_motw_and_identity(
            cfg,
            Arc::new(MockProbe::new(tier1_usb_snapshot())),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Arc::new(RecordingMotwWriter::new()),
            Arc::clone(&store) as Arc<dyn justdrop_identity::SecretStore>,
        )
        .unwrap();
        rt.set_ble_advertiser(Some(Arc::clone(&ble) as Arc<dyn BleAdvertiser>))
            .unwrap();

        // Enable AirDrop and sign in as User A.
        let _: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
        let sign_a = rt
            .handle_rpc_with_caller(
                ControlRpcRequest::new(
                    1,
                    RpcMethod::SignInIdentity,
                    json!({
                        "account_hint": "alice@icloud.com",
                        "session_token": "tok-a",
                        "cert_pem": cert_pem,
                        "private_key_pem": key_pem,
                        "expires_at_unix": unix_now() + 86_400 * 30,
                    }),
                ),
                user_a.clone(),
            )
            .await;
        assert!(sign_a.ok, "User A sign-in failed: {:?}", sign_a.error);
        let add_c = rt
            .handle_rpc_with_caller(
                ControlRpcRequest::new(
                    2,
                    RpcMethod::AddContact,
                    json!({ "label": "Bob", "kind": "email", "identifier": "bob@icloud.com" }),
                ),
                user_a.clone(),
            )
            .await;
        assert!(add_c.ok);

        // User B runs read-only GetIdentityStatus + ListContacts: MUST NOT clobber User A!
        let b_status = rt
            .handle_rpc_with_caller(
                ControlRpcRequest::new(3, RpcMethod::GetIdentityStatus, Value::Null),
                user_b.clone(),
            )
            .await;
        assert!(b_status.ok);
        let b_id: IdentityStatus = serde_json::from_value(b_status.result.unwrap()).unwrap();
        assert_eq!(b_id, IdentityStatus::SignedOut);

        let b_contacts = rt
            .handle_rpc_with_caller(
                ControlRpcRequest::new(4, RpcMethod::ListContacts, Value::Null),
                user_b.clone(),
            )
            .await;
        assert!(b_contacts.ok);
        let b_list: ListContactsResult =
            serde_json::from_value(b_contacts.result.unwrap()).unwrap();
        assert!(b_list.contacts.is_empty());

        // User A's session and contacts MUST still be active!
        let a_status = rt
            .handle_rpc_with_caller(
                ControlRpcRequest::new(5, RpcMethod::GetIdentityStatus, Value::Null),
                user_a.clone(),
            )
            .await;
        assert!(a_status.ok);
        let a_id: IdentityStatus = serde_json::from_value(a_status.result.unwrap()).unwrap();
        assert!(matches!(a_id, IdentityStatus::Active { .. }));
        let a_contacts = rt
            .handle_rpc_with_caller(
                ControlRpcRequest::new(6, RpcMethod::ListContacts, Value::Null),
                user_a.clone(),
            )
            .await;
        let a_list: ListContactsResult =
            serde_json::from_value(a_contacts.result.unwrap()).unwrap();
        assert_eq!(a_list.contacts.len(), 1);
    }

    // Restart ServiceRuntime on same data_dir & SecretStore -> User A's SID session auto-loads!
    {
        let mut cfg = ServiceConfig::with_data_dir(tmp.path());
        cfg.bind_airdrop_engine = false;
        let rt2 = ServiceRuntime::with_motw_and_identity(
            cfg,
            Arc::new(MockProbe::new(tier1_usb_snapshot())),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Arc::new(RecordingMotwWriter::new()),
            Arc::clone(&store) as Arc<dyn justdrop_identity::SecretStore>,
        )
        .unwrap();
        assert!(
            matches!(
                rt2.identity_status().unwrap(),
                IdentityStatus::Active { .. }
            ),
            "restarted service must automatically reload last_identity_sid session"
        );

        // Corrupt User B's stored secret blob and verify SignInIdentity recovers cleanly!
        let user_b_key =
            justdrop_identity::session_key_for_user_sid(user_b.sid.as_deref().unwrap()).unwrap();
        use justdrop_identity::SecretStore;
        store.store(&user_b_key, b"corrupt-dpapi-blob").unwrap();

        let sign_b = rt2
            .handle_rpc_with_caller(
                ControlRpcRequest::new(
                    7,
                    RpcMethod::SignInIdentity,
                    json!({
                        "account_hint": "bob_user@icloud.com",
                        "session_token": "tok-b",
                        "cert_pem": cert_pem,
                        "private_key_pem": key_pem,
                        "expires_at_unix": unix_now() + 86_400 * 30,
                    }),
                ),
                user_b.clone(),
            )
            .await;
        assert!(
            sign_b.ok,
            "SignInIdentity must recover cleanly over a corrupted prior session blob: {:?}",
            sign_b.error
        );
    }
}

#[tokio::test]
async fn sc10_ble_stops_on_off_and_expiry_and_signed_in_everyone_falls_back_to_contacts_only() {
    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let ble = Arc::new(MockBleAdvertiser::new());
    rt.set_ble_advertiser(Some(Arc::clone(&ble) as Arc<dyn BleAdvertiser>))
        .unwrap();

    let _: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    // Visibility defaults to Off -> BLE MUST NOT be advertising.
    assert!(!ble.is_advertising());

    // Signed out: SetVisibility(ContactsOnly) MUST be rejected with an actionable error.
    let err = rpc_err(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "contacts_only" }),
        ServiceErrorCode::IdentityError,
    )
    .await;
    assert!(!err.how_to_fix_en.is_empty());

    // Signed out: Everyone starts anonymous BLE, Off stops BLE.
    let _: VisibilityStatusResult = rpc_ok(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 60 }),
    )
    .await;
    assert!(ble.is_advertising());
    assert!(ble.current_advert().unwrap().is_anonymous());

    let _: VisibilityStatusResult =
        rpc_ok(&rt, RpcMethod::SetVisibility, json!({ "mode": "off" })).await;
    assert!(!ble.is_advertising());

    // Signed in: Everyone 10-min expiry falls back to ContactsOnly (NOT Off!) and keeps BLE on.
    let dummy_der = vec![0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    let cert_pem = encode_pem_block("CERTIFICATE", &dummy_der);
    let key_pem = encode_pem_block("PRIVATE KEY", &dummy_der);
    let _: Value = rpc_ok(
        &rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_hint": "owner@icloud.com",
            "session_token": "tok-sc10",
            "cert_pem": cert_pem,
            "private_key_pem": key_pem,
            "expires_at_unix": unix_now() + 86_400,
        }),
    )
    .await;
    let _: VisibilityStatusResult = rpc_ok(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "everyone", "duration_secs": 1 }),
    )
    .await;
    assert!(ble.is_advertising());

    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(
        rt.status().unwrap().visibility,
        ServiceVisibilityMode::ContactsOnly,
        "signed-in Everyone timer expiry must fall back to ContactsOnly"
    );
    assert!(ble.is_advertising());
}

#[tokio::test]
async fn up05_ci08_sc15_auto_accept_toggle_unique_sender_identity_and_contact_prefix_remove() {
    let tmp1 = TempDir::new().unwrap();
    let tmp2 = TempDir::new().unwrap();
    let store = Arc::new(InMemorySecretStore::new());

    let (sender_id_1, mac_1, alice_prefix, alice_full, own_fp) = {
        let mut cfg = ServiceConfig::with_data_dir(tmp1.path());
        cfg.bind_airdrop_engine = false;
        let rt = ServiceRuntime::with_motw_and_identity(
            cfg,
            Arc::new(MockProbe::new(tier1_usb_snapshot())),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Arc::new(RecordingMotwWriter::new()),
            Arc::clone(&store) as Arc<dyn justdrop_identity::SecretStore>,
        )
        .unwrap();

        // CI-08: unique per-machine random 12-hex sender_id + locally-administered unicast AWDL MAC.
        let sid = rt.sender_id();
        assert_eq!(sid.len(), 12);
        assert!(sid.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(sid, "000000000001");
        let mac = rt.awdl_mac();
        assert_eq!(mac[0] & 0x02, 0x02, "AWDL MAC must be locally administered");
        assert_eq!(mac[0] & 0x01, 0x00, "AWDL MAC must be unicast");

        // Sign in and register an own device + contact.
        let dummy_der = vec![0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let cert_pem = encode_pem_block("CERTIFICATE", &dummy_der);
        let key_pem = encode_pem_block("PRIVATE KEY", &dummy_der);
        let _: Value = rpc_ok(
            &rt,
            RpcMethod::SignInIdentity,
            json!({
                "account_hint": "owner@icloud.com",
                "session_token": "tok-up05",
                "cert_pem": cert_pem,
                "private_key_pem": key_pem,
                "expires_at_unix": unix_now() + 86_400,
            }),
        )
        .await;
        let _: VisibilityStatusResult = rpc_ok(
            &rt,
            RpcMethod::SetVisibility,
            json!({ "mode": "contacts_only" }),
        )
        .await;

        let own_cert_der: &[u8] = &[0x30, 0x06, 0x02, 0x01, 0x09, 0x02, 0x01, 0x0a];
        let own_fp = cert_sha256_fingerprint(own_cert_der);
        let own_cert_pem = encode_pem_block("CERTIFICATE", own_cert_der);
        let _: Value = rpc_ok(
            &rt,
            RpcMethod::RegisterOwnDevice,
            json!({
                "device_name": "My iPhone",
                "cert_pem": own_cert_pem,
            }),
        )
        .await;

        // Fail-closed default auto_accept_own_devices == false -> RequireUserPrompt.
        assert!(!rt.status().unwrap().auto_accept_own_devices);
        let own_claim = PeerIdentityClaim::verified(own_fp, vec![]);
        assert_eq!(
            rt.evaluate_incoming_peer(&own_claim).unwrap(),
            AccessDecision::RequireUserPrompt {
                matched_contact_id: None,
                is_verified_own_device: true,
            }
        );

        // UP-05: enable auto-accept via SetAutoAcceptOwnDevices RPC -> AutoAcceptOwnDevice!
        let enabled_res: justdrop_service::SetAutoAcceptOwnDevicesResult = rpc_ok(
            &rt,
            RpcMethod::SetAutoAcceptOwnDevices,
            json!({ "enabled": true }),
        )
        .await;
        assert!(enabled_res.auto_accept_own_devices);
        assert!(rt.status().unwrap().auto_accept_own_devices);
        assert!(
            rt.evaluate_incoming_peer(&own_claim)
                .unwrap()
                .is_auto_accept()
        );

        // SC-15: Add contact and verify unambiguous prefix removal works.
        let added: ContactSummary = rpc_ok(
            &rt,
            RpcMethod::AddContact,
            json!({ "label": "Alice", "kind": "email", "identifier": "alice@example.com" }),
        )
        .await;
        let prefix = added.hash_hex[..12].to_string();
        (sid, mac, prefix, added.hash_hex, own_fp)
    };

    // Restart on tmp1: sender_id, awdl_mac, and auto_accept_own_devices=true MUST persist!
    {
        let mut cfg = ServiceConfig::with_data_dir(tmp1.path());
        cfg.bind_airdrop_engine = false;
        let rt_restarted = ServiceRuntime::with_motw_and_identity(
            cfg,
            Arc::new(MockProbe::new(tier1_usb_snapshot())),
            Arc::new(MockFirewallManager::new()),
            Arc::new(MockRadioProcessController::new()),
            Arc::new(RecordingMotwWriter::new()),
            Arc::clone(&store) as Arc<dyn justdrop_identity::SecretStore>,
        )
        .unwrap();
        assert_eq!(rt_restarted.sender_id(), sender_id_1);
        assert_eq!(rt_restarted.awdl_mac(), mac_1);
        assert!(rt_restarted.status().unwrap().auto_accept_own_devices);

        // Toggling back to false downgrades verified own device back to RequireUserPrompt.
        let _: VisibilityStatusResult = rpc_ok(
            &rt_restarted,
            RpcMethod::SetVisibility,
            json!({ "mode": "contacts_only" }),
        )
        .await;
        let disabled_res: justdrop_service::SetAutoAcceptOwnDevicesResult = rpc_ok(
            &rt_restarted,
            RpcMethod::SetAutoAcceptOwnDevices,
            json!({ "enabled": false }),
        )
        .await;
        assert!(!disabled_res.auto_accept_own_devices);
        assert_eq!(
            rt_restarted
                .evaluate_incoming_peer(&PeerIdentityClaim::verified(own_fp, vec![]))
                .unwrap(),
            AccessDecision::RequireUserPrompt {
                matched_contact_id: None,
                is_verified_own_device: true,
            }
        );

        let rm: RemoveContactResult = rpc_ok(
            &rt_restarted,
            RpcMethod::RemoveContact,
            json!({ "hash_hex": alice_prefix }),
        )
        .await;
        assert!(rm.removed);
        assert_eq!(rm.hash_hex, alice_full);
    }

    // Second independent installation gets a distinct per-machine sender_id.
    let (rt_other, _, _) = make_runtime(&tmp2, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    assert_ne!(rt_other.sender_id(), sender_id_1);
}

#[tokio::test]
async fn ci01_ci13_service_identity_dir_and_corrupt_session_recovery() {
    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::with_data_dir(tmp.path());
    assert_eq!(
        resolve_service_identity_dir(&cfg),
        tmp.path().join("identity"),
        "CI-01: service identity DPAPI directory must resolve to <data_dir>/identity"
    );

    // Plant a corrupted default session blob; startup must recover cleanly to SignedOut and wipe it.
    let store = Arc::new(InMemorySecretStore::new());
    store
        .store(SESSION_SECRET_KEY, b"{not-valid-session-json")
        .unwrap();

    let mut cfg = ServiceConfig::with_data_dir(tmp.path());
    cfg.bind_airdrop_engine = false;
    let rt = ServiceRuntime::with_motw_and_identity(
        cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Arc::new(RecordingMotwWriter::new()),
        Arc::clone(&store) as Arc<dyn SecretStore>,
    )
    .unwrap();
    assert_eq!(rt.identity_status().unwrap(), IdentityStatus::SignedOut);
    assert!(
        store.load(SESSION_SECRET_KEY).unwrap().is_none(),
        "CI-13: corrupt default session blob must be cleared on startup recovery"
    );

    // Sign in user SID 1001, then plant a corrupt blob for user SID 1002 and verify read-only
    // GetIdentityStatus / ListContacts recover SID 1002 cleanly without disturbing SID 1001,
    // and SID 1002 can subsequently sign in cleanly via select_user_sid_for_sign_in fallback.
    let sid1 = "S-1-5-21-1000-2000-3000-1001";
    let sid2 = "S-1-5-21-1000-2000-3000-1002";
    let caller1 = CallerIdentity {
        sid: Some(sid1.to_string()),
        is_privileged: true,
        ..CallerIdentity::default()
    };
    let caller2 = CallerIdentity {
        sid: Some(sid2.to_string()),
        is_privileged: true,
        ..CallerIdentity::default()
    };

    let cert_der = build_signed_x509_cert(
        70,
        "Test Apple Root CA",
        "User1 Cert",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let cert_pem = encode_pem_block("CERTIFICATE", &cert_der);
    let key_pem = encode_pem_block("PRIVATE KEY", TEST_CMS_LEAF_PKCS8);

    let r1 = rt
        .handle_rpc_with_caller(
            ControlRpcRequest::new(
                1,
                RpcMethod::SignInIdentity,
                json!({
                    "account_hint": "user1@icloud.com",
                    "session_token": "tok-user1",
                    "cert_pem": cert_pem,
                    "private_key_pem": key_pem,
                    "expires_at_unix": unix_now() + 30 * 86_400,
                }),
            ),
            caller1.clone(),
        )
        .await;
    assert!(r1.ok, "user1 sign-in failed: {:?}", r1.error);

    let sid2_key = session_key_for_user_sid(sid2).unwrap();
    store.store(&sid2_key, b"corrupt-dpapi-payload").unwrap();

    let st2 = rt
        .handle_rpc_with_caller(
            ControlRpcRequest::new(2, RpcMethod::GetIdentityStatus, Value::Null),
            caller2.clone(),
        )
        .await;
    assert!(
        st2.ok,
        "corrupt SID2 GetIdentityStatus must recover cleanly"
    );
    let st2_val: IdentityStatus = serde_json::from_value(st2.result.unwrap()).unwrap();
    assert_eq!(st2_val, IdentityStatus::SignedOut);

    // Plant corrupt blob again to verify ListContacts also recovers cleanly.
    store.store(&sid2_key, b"corrupt-again").unwrap();
    let lc2 = rt
        .handle_rpc_with_caller(
            ControlRpcRequest::new(3, RpcMethod::ListContacts, Value::Null),
            caller2.clone(),
        )
        .await;
    assert!(lc2.ok, "corrupt SID2 ListContacts must recover cleanly");
    let lc2_val: ListContactsResult = serde_json::from_value(lc2.result.unwrap()).unwrap();
    assert!(lc2_val.contacts.is_empty());

    // SID 1001 session MUST remain intact!
    let st1 = rt
        .handle_rpc_with_caller(
            ControlRpcRequest::new(4, RpcMethod::GetIdentityStatus, Value::Null),
            caller1,
        )
        .await;
    assert!(st1.ok);
    let st1_val: IdentityStatus = serde_json::from_value(st1.result.unwrap()).unwrap();
    assert!(matches!(st1_val, IdentityStatus::Active { .. }));

    // Plant corrupt blob once more and verify SID 1002 SignInIdentity succeeds cleanly.
    store.store(&sid2_key, b"corrupt-before-signin").unwrap();
    let r2 = rt
        .handle_rpc_with_caller(
            ControlRpcRequest::new(
                5,
                RpcMethod::SignInIdentity,
                json!({
                    "account_hint": "user2@icloud.com",
                    "session_token": "tok-user2",
                    "cert_pem": cert_pem,
                    "private_key_pem": key_pem,
                    "expires_at_unix": unix_now() + 86_400,
                }),
            ),
            caller2,
        )
        .await;
    assert!(
        r2.ok,
        "corrupt SID2 SignInIdentity must recover cleanly: {:?}",
        r2.error
    );
}

#[tokio::test]
async fn ci02_ci03_end_to_end_mtls_outbound_identity_auto_accept_and_fail_closed() {
    let root_cert_der = build_signed_x509_cert(
        101,
        "Test Apple Root CA",
        "Test Apple Root CA",
        TEST_CMS_ROOT_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        true,
        0x04,
        &[],
    );
    let inter_cert_der = build_signed_x509_cert(
        102,
        "Test Apple Root CA",
        "Test Apple ID CA",
        TEST_CMS_INTER_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        true,
        0x04,
        &[OID_APPLE_APP_INTEGRATION_CA],
    );
    let sender_leaf_der = build_signed_x509_cert(
        103,
        "Test Apple ID CA",
        "Owner Sender Laptop",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_INTER_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let receiver_leaf_der = build_signed_x509_cert(
        104,
        "Test Apple ID CA",
        "Owner Receiver Desktop",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_INTER_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let untrusted_leaf_der = build_signed_x509_cert(
        105,
        "Evil Self CA",
        "Evil Self CA",
        TEST_CMS_ATTACKER_PKCS8,
        TEST_CMS_ATTACKER_PKCS8,
        false,
        0x80,
        &[],
    );

    let test_anchor = CmsTrustAnchor::from_cert_der("Test Apple Root CA", &root_cert_der).unwrap();
    let owner_email = ContactHash::from_email("owner@icloud.com").unwrap();
    let owner_dsid = "1122334455";
    let sender_cms = build_signed_cms_sender_record(
        &[&sender_leaf_der, &inter_cert_der],
        TEST_CMS_LEAF_PKCS8,
        "Test Apple ID CA",
        103,
        &[owner_email],
        &[],
        Some(owner_dsid),
    );

    // Unit-check build_peer_identity_claim_with_tls_and_anchors directly with valid chain vs untrusted self-signed.
    let verified_claim = build_peer_identity_claim_with_tls_and_anchors(
        "Owner Laptop",
        Some(&sender_cms),
        &[sender_leaf_der.clone(), inter_cert_der.clone()],
        &[test_anchor.as_ref()],
        unix_now() as i64,
    );
    assert!(verified_claim.has_tls_proof());
    assert!(verified_claim.has_cms_contact_proof());
    assert_eq!(
        verified_claim.tls_cert_fingerprint,
        Some(cert_sha256_fingerprint(&sender_leaf_der))
    );
    let untrusted_claim = build_peer_identity_claim_with_tls_and_anchors(
        "Spoofed Laptop",
        None,
        &[untrusted_leaf_der],
        &[test_anchor.as_ref()],
        unix_now() as i64,
    );
    assert!(!untrusted_claim.has_cryptographic_proof());

    let sender_tmp = TempDir::new().unwrap();
    let receiver_tmp = TempDir::new().unwrap();
    let sender_motw = Arc::new(RecordingMotwWriter::new());
    let receiver_motw = Arc::new(RecordingMotwWriter::new());

    let mut sender_cfg = ServiceConfig::with_data_dir(sender_tmp.path());
    sender_cfg.device_name = "Owner Laptop".into();
    sender_cfg.bind_airdrop_engine = true;
    sender_cfg.allow_loopback_send_target = true;
    let sender_rt = ServiceRuntime::with_motw(
        sender_cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        sender_motw,
    )
    .unwrap();

    let mut receiver_cfg = ServiceConfig::with_data_dir(receiver_tmp.path());
    receiver_cfg.device_name = "Owner Desktop".into();
    receiver_cfg.bind_airdrop_engine = true;
    let receiver_rt = ServiceRuntime::with_motw(
        receiver_cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Arc::clone(&receiver_motw) as Arc<dyn justdrop_core::MotwWriter>,
    )
    .unwrap();
    receiver_rt
        .set_cms_trust_anchors_for_test(Some(vec![test_anchor]))
        .unwrap();

    // Start both runtimes.
    let _: ServiceStatus = rpc_ok(&sender_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    let rx_status: ServiceStatus =
        rpc_ok(&receiver_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    let rx_addr = rx_status.airdrop_local_addr.unwrap();

    // Initially signed out -> sender has no outbound identity.
    assert!(!sender_rt.has_outbound_identity());

    // Sign in sender with real ECDSA cert, PKCS#8 key, and signed CMS SenderRecordData (`CI-03`).
    let expires = unix_now() + 86_400;
    let _: IdentityStatus = rpc_ok(
        &sender_rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_dsid": owner_dsid,
            "account_hint": "owner@icloud.com",
            "session_token": "tok-sender",
            "cert_pem": encode_pem_block("CERTIFICATE", &sender_leaf_der),
            "private_key_pem": encode_pem_block("PRIVATE KEY", TEST_CMS_LEAF_PKCS8),
            "sender_record_b64": encode_base64(&sender_cms),
            "expires_at_unix": expires,
        }),
    )
    .await;
    assert!(
        sender_rt.has_outbound_identity(),
        "CI-03: SignInIdentity must immediately wire OutboundIdentity into live AirDropEngine"
    );

    // Sign in receiver with same Apple ID DSID, register sender's leaf cert as own device,
    // switch to ContactsOnly, and enable SetAutoAcceptOwnDevices(true).
    let _: IdentityStatus = rpc_ok(
        &receiver_rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_dsid": owner_dsid,
            "account_hint": "owner@icloud.com",
            "session_token": "tok-receiver",
            "cert_pem": encode_pem_block("CERTIFICATE", &receiver_leaf_der),
            "private_key_pem": encode_pem_block("PRIVATE KEY", TEST_CMS_LEAF_PKCS8),
            "expires_at_unix": expires,
        }),
    )
    .await;
    let _: OwnDeviceSummary = rpc_ok(
        &receiver_rt,
        RpcMethod::RegisterOwnDevice,
        json!({
            "device_name": "Owner Laptop",
            "cert_pem": encode_pem_block("CERTIFICATE", &sender_leaf_der),
        }),
    )
    .await;
    let _: VisibilityStatusResult = rpc_ok(
        &receiver_rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "contacts_only" }),
    )
    .await;
    let auto_on: SetAutoAcceptOwnDevicesResult = rpc_ok(
        &receiver_rt,
        RpcMethod::SetAutoAcceptOwnDevices,
        json!({ "enabled": true }),
    )
    .await;
    assert!(auto_on.auto_accept_own_devices);

    // 1. Auto-accept end-to-end: SendFiles from sender_rt -> receiver_rt completes WITHOUT AcceptTransfer!
    let mut rx_events = receiver_rt.subscribe_events();
    let payload1 = b"auto-accepted-via-live-mtls-and-cms!";
    let src1 = sender_tmp.path().join("own_auto.txt");
    std::fs::write(&src1, payload1).unwrap();
    let send1: SendFilesResult = rpc_ok(
        &sender_rt,
        RpcMethod::SendFiles,
        json!({ "target": rx_addr, "paths": [src1] }),
    )
    .await;
    assert!(send1.transfer_id.is_some());

    let committed1 = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx_events.recv().await {
                Ok(ServiceEvent::TransferCompleted {
                    committed_paths, ..
                }) => break committed_paths,
                Ok(ServiceEvent::TransferFailed { reason, .. }) => {
                    panic!("expected AutoAcceptOwnDevice completion, got failure: {reason}");
                }
                Ok(_) => {}
                Err(e) => panic!("receiver event stream failed: {e}"),
            }
        }
    })
    .await
    .expect("auto-accepted own-device transfer timed out");
    assert_eq!(committed1.len(), 1);
    assert_eq!(std::fs::read(&committed1[0]).unwrap(), payload1);
    let pending_after_auto: Vec<PendingOfferSummary> =
        rpc_ok(&receiver_rt, RpcMethod::ListPendingTransfers, Value::Null).await;
    assert!(pending_after_auto.is_empty());
    assert!(!receiver_motw.records().is_empty());

    // 2. Toggle SetAutoAcceptOwnDevices(false) -> same authenticated own device now prompts!
    let auto_off: SetAutoAcceptOwnDevicesResult = rpc_ok(
        &receiver_rt,
        RpcMethod::SetAutoAcceptOwnDevices,
        json!({ "enabled": false }),
    )
    .await;
    assert!(!auto_off.auto_accept_own_devices);

    let payload2 = b"prompted-when-auto-accept-disabled";
    let src2 = sender_tmp.path().join("own_prompt.txt");
    std::fs::write(&src2, payload2).unwrap();
    let _: SendFilesResult = rpc_ok(
        &sender_rt,
        RpcMethod::SendFiles,
        json!({ "target": rx_addr, "paths": [src2] }),
    )
    .await;

    let incoming_id = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(ServiceEvent::TransferIncoming { transfer_id, .. }) = rx_events.recv().await {
                break transfer_id;
            }
        }
    })
    .await
    .expect("expected TransferIncoming prompt");
    let pending_list: Vec<PendingOfferSummary> =
        rpc_ok(&receiver_rt, RpcMethod::ListPendingTransfers, Value::Null).await;
    assert_eq!(
        pending_list.len(),
        1,
        "when auto_accept_own_devices is false, transfer must wait in pending_offers"
    );
    assert_eq!(pending_list[0].transfer_id, incoming_id);

    let _: Value = rpc_ok(
        &receiver_rt,
        RpcMethod::AcceptTransfer,
        json!({ "transfer_id": incoming_id }),
    )
    .await;
    let committed2 = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(ServiceEvent::TransferCompleted {
                committed_paths, ..
            }) = rx_events.recv().await
            {
                break committed_paths;
            }
        }
    })
    .await
    .expect("accepted transfer timed out");
    assert_eq!(std::fs::read(&committed2[0]).unwrap(), payload2);

    // 3. Sign out sender -> clears OutboundIdentity; subsequent send fails closed in ContactsOnly!
    let _: SignOutIdentityResult =
        rpc_ok(&sender_rt, RpcMethod::SignOutIdentity, Value::Null).await;
    assert!(
        !sender_rt.has_outbound_identity(),
        "CI-03: SignOutIdentity must clear OutboundIdentity from live AirDropEngine"
    );

    let src3 = sender_tmp.path().join("unauth_blocked.txt");
    std::fs::write(&src3, b"must-not-be-delivered").unwrap();
    let _: SendFilesResult = rpc_ok(
        &sender_rt,
        RpcMethod::SendFiles,
        json!({ "target": rx_addr, "paths": [src3] }),
    )
    .await;
    let rejected_reason = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx_events.recv().await {
                Ok(ServiceEvent::TransferFailed { reason, .. }) => break reason,
                Ok(ServiceEvent::TransferCompleted { .. }) => {
                    panic!("unauthenticated signed-out sender must NEVER complete in ContactsOnly")
                }
                Ok(_) => {}
                Err(e) => panic!("receiver event stream failed: {e}"),
            }
        }
    })
    .await
    .expect("expected UnverifiedPeerIdentity rejection event");
    assert!(
        rejected_reason.contains("UnverifiedPeerIdentity"),
        "expected UnverifiedPeerIdentity rejection, got: {rejected_reason}"
    );

    let _ = rpc_call(&sender_rt, RpcMethod::DisableAirDrop, Value::Null).await;
    let _ = rpc_call(&receiver_rt, RpcMethod::DisableAirDrop, Value::Null).await;
}

#[tokio::test]
async fn ci09_ble_rotates_over_four_contact_hashes_and_tag_across_epochs() {
    let tmp = TempDir::new().unwrap();
    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });

    let ble = Arc::new(MockBleAdvertiser::new());
    rt.set_ble_advertiser(Some(Arc::clone(&ble) as Arc<dyn BleAdvertiser>))
        .unwrap();
    let _: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;

    let cert_der = build_signed_x509_cert(
        201,
        "Test Apple Root CA",
        "BLE Rotator Cert",
        TEST_CMS_LEAF_PKCS8,
        TEST_CMS_ROOT_PKCS8,
        false,
        0x80,
        &[OID_APPLE_ID_VALIDATION_RECORD_SIGNING],
    );
    let _: IdentityStatus = rpc_ok(
        &rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_hint": "owner@icloud.com",
            "session_token": "tok-ble-rot",
            "cert_pem": encode_pem_block("CERTIFICATE", &cert_der),
            "private_key_pem": encode_pem_block("PRIVATE KEY", TEST_CMS_LEAF_PKCS8),
            "expires_at_unix": unix_now() + 86_400,
        }),
    )
    .await;

    let mut expected_hashes = std::collections::BTreeSet::new();
    expected_hashes.insert(
        ContactHash::from_email("owner@icloud.com")
            .unwrap()
            .ble_short_hash()
            .into_bytes(),
    );
    for idx in 1..=6 {
        let email = format!("contact{idx}@example.com");
        let _: ContactSummary = rpc_ok(
            &rt,
            RpcMethod::AddContact,
            json!({
                "label": format!("Contact {idx}"),
                "kind": "email",
                "identifier": email,
            }),
        )
        .await;
        expected_hashes.insert(
            ContactHash::from_email(&email)
                .unwrap()
                .ble_short_hash()
                .into_bytes(),
        );
    }
    assert_eq!(
        expected_hashes.len(),
        7,
        "expected 7 unique BLE short hashes"
    );

    let _: VisibilityStatusResult =
        rpc_ok(&rt, RpcMethod::SetVisibility, json!({ "mode": "everyone" })).await;

    // Epoch 0 (t0 = 15 * 100_000_000) -> window 0.
    let t0 = 1_500_000_000u64;
    let _ = rt.poll_ble_rotation_at(t0).unwrap();
    let adv0 = ble.current_advert().unwrap();

    // Polling again within the SAME 15s epoch must be a no-op (no WinRT start/stop churn).
    assert!(
        !rt.poll_ble_rotation_at(t0 + 5).unwrap(),
        "CI-09: polling within the same 15s epoch must not trigger redundant BLE updates"
    );

    // Next 15s epoch -> window 1 + rotated 3-byte BLE tag!
    assert!(
        rt.poll_ble_rotation_at(t0 + 15).unwrap(),
        "CI-09: advancing to next rotation epoch must update BLE advert"
    );
    let adv1 = ble.current_advert().unwrap();
    assert_ne!(
        adv0.tag, adv1.tag,
        "CI-09: 3-byte BLE continuity tag must rotate across epochs"
    );
    assert_ne!(
        adv0.hashes, adv1.hashes,
        "CI-09: >4 contact hashes must rotate across 4-slot BLE advert windows"
    );

    let mut observed = std::collections::BTreeSet::new();
    for h in adv0.hashes.into_iter().chain(adv1.hashes) {
        observed.insert(h);
    }
    assert_eq!(
        observed, expected_hashes,
        "CI-09: rotating 4-slot windows must cover ALL 7 self+contact hashes without truncation"
    );
}

#[tokio::test]
async fn id03_id08_id13_id14_sc02_preflight_cataloged_disabled_and_ral_device_disconnect_recovery()
{
    // 1. Intel AX210 (Cataloged Tier 2) MUST be rejected even with allow_pcie_takeover = true.
    let ax210_tmp = TempDir::new().unwrap();
    let (ax210_rt, _, _) = make_runtime(&ax210_tmp, tier2_pcie_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let ax210_err = rpc_err(
        &ax210_rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true, "allow_experimental_tier3": true }),
        ServiceErrorCode::PreflightRejected,
    )
    .await;
    assert!(
        ax210_err.message.contains("cataloged"),
        "expected cataloged reason for Intel AX210, got: {}",
        ax210_err.message
    );
    assert!(ax210_err.what_happened_zh.contains("尚在适配中"));

    // 2. RTL8912AU USB (Cataloged Tier 1) MUST also be rejected as cataloged.
    let mut rtl8912_snap = tier1_usb_snapshot();
    rtl8912_snap.adapters[0].friendly_name = "Realtek 8912AU Wi-Fi 7 USB".into();
    rtl8912_snap.adapters[0].hardware_ids = vec![r"USB\VID_0BDA&PID_8912&REV_0001".into()];
    let rtl8912_tmp = TempDir::new().unwrap();
    let (rtl8912_rt, _, _) = make_runtime(&rtl8912_tmp, rtl8912_snap, |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let rtl8912_err = rpc_err(
        &rtl8912_rt,
        RpcMethod::EnableAirDrop,
        Value::Null,
        ServiceErrorCode::PreflightRejected,
    )
    .await;
    assert!(
        rtl8912_err.message.contains("cataloged"),
        "expected cataloged reason for RTL8912AU, got: {}",
        rtl8912_err.message
    );

    // 3. Disabled RTL8852CE (`is_enabled = false`) MUST be rejected with disabled-adapter guidance.
    let mut disabled_snap = realtek_8852ce_snapshot();
    disabled_snap.adapters[0].is_enabled = false;
    let disabled_tmp = TempDir::new().unwrap();
    let (disabled_rt, _, _) = make_runtime(&disabled_tmp, disabled_snap, |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let disabled_err = rpc_err(
        &disabled_rt,
        RpcMethod::EnableAirDrop,
        json!({ "allow_pcie_takeover": true }),
        ServiceErrorCode::PreflightRejected,
    )
    .await;
    assert!(
        disabled_err.message.contains("currently disabled"),
        "expected disabled adapter reason, got: {}",
        disabled_err.message
    );
    assert!(disabled_err.what_happened_zh.contains("禁用"));

    // 4. ID-13 / SC-02: Unsolicited RAL ControlEvent::DeviceDisconnected triggers immediate
    //    recovery even before child process termination completes!
    use justdrop_radio_proto::{
        BackendKind, Band, ChannelBandwidth, ControlEvent, ControlResponse, ControlServer,
        DuplexRingEndpoint, InMemoryControlChannel, IpcRadioClient, RadioCapabilities, ShmRegion,
    };

    let usb_tmp = TempDir::new().unwrap();
    let (usb_rt, _, _) = make_runtime(&usb_tmp, tier1_usb_snapshot(), |cfg| {
        cfg.bind_airdrop_engine = false;
    });
    let _: ServiceStatus = rpc_ok(&usb_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(
        usb_rt.status().unwrap().state,
        RadioLifecycleState::RunningUsb
    );

    let (ctrl_client, ctrl_server) = InMemoryControlChannel::pair();
    let tx_shm = ShmRegion::create_in_memory(64 * 1024).unwrap();
    let rx_shm = ShmRegion::create_in_memory(64 * 1024).unwrap();
    let (host_tx, _daemon_rx) = tx_shm.split();
    let (_daemon_tx, host_rx) = rx_shm.split();

    let server_thread = std::thread::spawn(move || {
        let (req_id, _req) = ctrl_server.recv_request().unwrap();
        let caps = RadioCapabilities {
            chip_name: "RTL8812BU-Test".into(),
            backend_kind: BackendKind::Usb,
            driver_version: "0.1.0".into(),
            supported_bands: vec![Band::Band5Ghz],
            supported_channels: vec![6, 44, 149],
            supported_bandwidths: vec![
                ChannelBandwidth::Mhz20,
                ChannelBandwidth::Mhz40,
                ChannelBandwidth::Mhz80,
            ],
            supports_ht: true,
            supports_vht: true,
            supports_he: false,
            max_ampdu_len: 65535,
            max_frame_size: 4096,
            tx_ring_capacity: 64 * 1024,
            rx_ring_capacity: 64 * 1024,
            mac_address: [0x02, 0x4A, 0x44, 0x00, 0x00, 0x11],
        };
        ctrl_server
            .send_response(req_id, ControlResponse::Capabilities(caps))
            .unwrap();
        ctrl_server
    });
    let ipc_client = Arc::new(
        IpcRadioClient::connect(
            ctrl_client,
            DuplexRingEndpoint {
                tx: host_tx,
                rx: host_rx,
            },
        )
        .unwrap(),
    );
    let ctrl_server = server_thread.join().unwrap();

    usb_rt
        .set_ral_event_client_for_test(Some(ipc_client))
        .unwrap();
    // Healthy poll returns Ok(false).
    assert!(!usb_rt.poll_radio_liveness().unwrap());
    assert_eq!(
        usb_rt.status().unwrap().state,
        RadioLifecycleState::RunningUsb
    );

    let mut events = usb_rt.subscribe_events();
    // Radio daemon pushes unsolicited USB hot-unplug disconnect event!
    ctrl_server
        .send_event(ControlEvent::DeviceDisconnected {
            reason: "USB dongle physically unplugged (STATUS_DEVICE_NOT_CONNECTED)".into(),
        })
        .unwrap();

    assert!(
        usb_rt.poll_radio_liveness().unwrap(),
        "poll_radio_liveness must immediately detect ControlEvent::DeviceDisconnected"
    );
    assert_eq!(usb_rt.status().unwrap().state, RadioLifecycleState::Idle);

    let mut saw_disconnect_reason = false;
    let mut saw_wifi_restored = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            ServiceEvent::StateChanged {
                from: RadioLifecycleState::RunningUsb,
                to: RadioLifecycleState::Restoring,
                reason,
            } => {
                if reason.contains("USB dongle physically unplugged") {
                    saw_disconnect_reason = true;
                }
            }
            ServiceEvent::WifiRestored { .. } => saw_wifi_restored = true,
            _ => {}
        }
    }
    assert!(
        saw_disconnect_reason,
        "StateChanged RunningUsb -> Restoring must carry exact DeviceDisconnected reason"
    );
    assert!(
        saw_wifi_restored,
        "disconnect recovery must emit WifiRestored"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review43_contacts_only_discover_dpapi_scope_locale_phone_and_usb_disable_recovery() {
    use justdrop_core::upstream::owly_airdrop::driver::tls::Identity as OwlyIdentity;
    use justdrop_core::{AirDropConfig, AirDropEngine, OutboundIdentity};
    use justdrop_diag::Locale;
    use justdrop_identity::{ContactHash, DpapiScope};
    use justdrop_service::{
        FirewallManager, FirewallRuleSpec, ServiceError, should_use_machine_dpapi_scope,
    };
    use std::net::SocketAddrV6;

    // 1. #43 #4b: `--console` against `%ProgramData%\JustDrop` uses LocalMachine DPAPI scope
    //    even when `enable_real_radio_dataplane == false` and default scope is `CurrentUser`.
    let mut pd_cfg = ServiceConfig::with_data_dir(r"C:\ProgramData\JustDrop");
    pd_cfg.enable_real_radio_dataplane = false;
    assert!(
        should_use_machine_dpapi_scope(&pd_cfg, DpapiScope::CurrentUser),
        "ProgramData service dir must select LocalMachine DPAPI scope even in --console mode"
    );
    let tmp = TempDir::new().unwrap();
    let mut local_cfg = ServiceConfig::with_data_dir(tmp.path());
    local_cfg.enable_real_radio_dataplane = false;
    assert!(
        !should_use_machine_dpapi_scope(&local_cfg, DpapiScope::CurrentUser),
        "unprivileged temp dir in --console mode stays CurrentUser DPAPI scope"
    );
    assert!(should_use_machine_dpapi_scope(
        &local_cfg,
        DpapiScope::LocalMachine
    ));

    // 2. #43 #5 + #9a: Live ServiceRuntime in ContactsOnly hides ReceiverComputerName from
    //    strangers on /Discover, reveals it to registered own device over mTLS, and resolves
    //    local phone numbers using explicit `default_country_code` or locale fallback!
    let cert_dir = TempDir::new().unwrap();
    let _own_id = OwlyIdentity::load_or_generate(cert_dir.path()).unwrap();
    let own_cert_der = std::fs::read(cert_dir.path().join("tls-cert.der")).unwrap();
    let own_key_der = std::fs::read(cert_dir.path().join("tls-key.der")).unwrap();
    let own_cert_pem = encode_pem_block("CERTIFICATE", &own_cert_der);
    let own_key_pem = encode_pem_block("PRIVATE KEY", &own_key_der);

    let (rt, _, _) = make_runtime(&tmp, tier1_usb_snapshot(), |cfg| {
        cfg.device_name = "Alice Private PC".into();
        cfg.locale = Locale::ZhCn;
        cfg.bind_airdrop_engine = true;
    });

    // Sign in with Apple ID and register own device certificate.
    let _: Value = rpc_ok(
        &rt,
        RpcMethod::SignInIdentity,
        json!({
            "account_hint": "alice@icloud.com",
            "session_token": "tok-review43-contacts-discover",
            "cert_pem": own_cert_pem,
            "private_key_pem": own_key_pem,
            "expires_at_unix": 4_102_444_800u64,
            "self_identifiers": ["alice@icloud.com", "138 0013 8000"]
        }),
    )
    .await;

    let _: OwnDeviceSummary = rpc_ok(
        &rt,
        RpcMethod::RegisterOwnDevice,
        json!({
            "device_name": "Alice MacBook",
            "cert_pem": own_cert_pem,
        }),
    )
    .await;

    // #43 #9a: Explicit `default_country_code = "+82"` normalizes Korean 010 without Japan IDD corruption.
    let minji: ContactSummary = rpc_ok(
        &rt,
        RpcMethod::AddContact,
        json!({
            "label": "Minji",
            "identifier": "010-1234-5678",
            "kind": "phone",
            "default_country_code": "+82"
        }),
    )
    .await;
    assert_eq!(
        minji.hash_hex,
        ContactHash::from_phone("+821012345678", None)
            .unwrap()
            .to_hex()
    );

    // #43 #9a: Omitted `default_country_code` falls back to Locale::ZhCn (+86).
    let zhang: ContactSummary = rpc_ok(
        &rt,
        RpcMethod::AddContact,
        json!({
            "label": "Zhang",
            "identifier": "139 0000 1234",
            "kind": "phone"
        }),
    )
    .await;
    assert_eq!(
        zhang.hash_hex,
        ContactHash::from_phone("+8613900001234", None)
            .unwrap()
            .to_hex()
    );

    // Enable AirDrop and switch to ContactsOnly.
    let status: ServiceStatus = rpc_ok(&rt, RpcMethod::EnableAirDrop, Value::Null).await;
    let _: VisibilityStatusResult = rpc_ok(
        &rt,
        RpcMethod::SetVisibility,
        json!({ "mode": "contacts_only" }),
    )
    .await;
    let target: SocketAddrV6 = status
        .airdrop_local_addr
        .expect("live AirDropEngine bound on loopback")
        .parse()
        .unwrap();

    let tx_dir = TempDir::new().unwrap();
    let tx_cfg = AirDropConfig::new(
        "Probe Client",
        tx_dir.path(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
    );
    let (probe_client, _probe_events) =
        AirDropEngine::start(tx_cfg, Arc::new(RecordingMotwWriter::new()))
            .await
            .unwrap();

    // Anonymous stranger probing /Discover in ContactsOnly MUST NOT learn ReceiverComputerName!
    assert!(
        probe_client.discover(target).await.unwrap().is_none(),
        "ContactsOnly must hide ReceiverComputerName from unauthenticated strangers"
    );

    // Authenticated own device presenting its registered mTLS cert discovers the PC name!
    probe_client
        .set_outbound_identity(Some(OutboundIdentity::new(own_cert_der, own_key_der)))
        .unwrap();
    let found = probe_client
        .discover(target)
        .await
        .unwrap()
        .expect("verified own device must discover PC in ContactsOnly mode");
    assert_eq!(found.computer_name, "Alice Private PC");

    probe_client.shutdown();
    let _: ServiceStatus = rpc_ok(&rt, RpcMethod::DisableAirDrop, Value::Null).await;

    // 3. #43 #12a: `DisableAirDrop` in `RunningUsb` transitions to `Idle` even if firewall
    //    cleanup fails inside `restore_wifi(RestoreTrigger::Shutdown)`.
    struct FailingRemoveFirewall;
    impl FirewallManager for FailingRemoveFirewall {
        fn ensure_rules(
            &self,
            rules: &[FirewallRuleSpec],
        ) -> justdrop_service::Result<Vec<String>> {
            Ok(rules.iter().map(|r| r.name.clone()).collect())
        }
        fn remove_justdrop_rules(&self) -> justdrop_service::Result<Vec<String>> {
            Err(ServiceError::Watchdog {
                reason: "simulated transient firewall removal error".into(),
            })
        }
        fn list_active_rules(&self) -> justdrop_service::Result<Vec<FirewallRuleSpec>> {
            Ok(Vec::new())
        }
    }

    let tmp_usb = TempDir::new().unwrap();
    let mut usb_cfg = ServiceConfig::with_data_dir(tmp_usb.path());
    usb_cfg.bind_airdrop_engine = false;
    let usb_rt = ServiceRuntime::with_motw(
        usb_cfg,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(FailingRemoveFirewall),
        Arc::new(MockRadioProcessController::new()),
        Arc::new(RecordingMotwWriter::new()),
    )
    .unwrap();
    let _: ServiceStatus = rpc_ok(&usb_rt, RpcMethod::EnableAirDrop, Value::Null).await;
    assert_eq!(
        usb_rt.status().unwrap().state,
        RadioLifecycleState::RunningUsb
    );

    let disable_resp = rpc_call(&usb_rt, RpcMethod::DisableAirDrop, Value::Null).await;
    assert!(
        !disable_resp.ok,
        "cleanup failure must still be surfaced by DisableAirDrop"
    );
    assert_eq!(
        usb_rt.status().unwrap().state,
        RadioLifecycleState::Idle,
        "RunningUsb must transition to Idle even if restore_wifi cleanup returns an error"
    );
}

#[tokio::test]
async fn start_bluetooth_service_rpc_respects_policy_and_rejects_arbitrary_params() {
    use justdrop_diag::OverallVerdict;
    use justdrop_service::{MockBluetoothServiceStarter, RunDiagnosticsParams};

    // 1. Successful start via mock starter (both Null and `{}` empty params accepted)
    let tmp = TempDir::new().unwrap();
    let cfg = ServiceConfig::with_data_dir(tmp.path());
    let mut tier3_snap = tier2_pcie_snapshot();
    tier3_snap.adapters[0].friendly_name = "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC".into();
    tier3_snap.adapters[0].hardware_ids = vec![r"PCI\VEN_10EC&DEV_8821".into()];
    let rt = ServiceRuntime::with_all_backends(
        cfg,
        Arc::new(MockProbe::new(tier3_snap)),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Arc::new(RecordingMotwWriter::new()),
        Arc::new(InMemorySecretStore::new()),
        None,
        None,
        Arc::new(MockBluetoothServiceStarter::started()),
    )
    .unwrap();

    let started: StartBluetoothServiceResult =
        rpc_ok(&rt, RpcMethod::StartBluetoothService, Value::Null).await;
    assert!(started.started);
    assert!(!started.disabled_by_policy);

    let started_empty: StartBluetoothServiceResult =
        rpc_ok(&rt, RpcMethod::StartBluetoothService, serde_json::json!({})).await;
    assert!(started_empty.started);

    // 2. Arbitrary parameters (such as a custom service name) MUST be rejected!
    let bad_resp = rpc_call(
        &rt,
        RpcMethod::StartBluetoothService,
        serde_json::json!({ "service": "spooler" }),
    )
    .await;
    assert!(!bad_resp.ok);
    assert_eq!(
        bad_resp.error.unwrap().code,
        ServiceErrorCode::InvalidParams
    );

    // 3. `RunDiagnostics` honors `allow_experimental_tier3` flag
    let default_diag: DiagnosticsRpcResult = rpc_ok(
        &rt,
        RpcMethod::RunDiagnostics,
        serde_json::to_value(RunDiagnosticsParams::default()).unwrap(),
    )
    .await;
    assert_eq!(
        default_diag.report.verdict,
        OverallVerdict::ExperimentalAvailable
    );
    let optin_diag: DiagnosticsRpcResult = rpc_ok(
        &rt,
        RpcMethod::RunDiagnostics,
        serde_json::to_value(RunDiagnosticsParams {
            m1_usb_only: false,
            allow_experimental_tier3: true,
            locale: Some("zh-CN".into()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(optin_diag.report.verdict, OverallVerdict::Ready);

    // 4. `SERVICE_DISABLED` policy returns `disabled_by_policy = true` cleanly without modifying policy
    let tmp2 = TempDir::new().unwrap();
    let cfg2 = ServiceConfig::with_data_dir(tmp2.path());
    let rt_disabled = ServiceRuntime::with_all_backends(
        cfg2,
        Arc::new(MockProbe::new(tier1_usb_snapshot())),
        Arc::new(MockFirewallManager::new()),
        Arc::new(MockRadioProcessController::new()),
        Arc::new(RecordingMotwWriter::new()),
        Arc::new(InMemorySecretStore::new()),
        None,
        None,
        Arc::new(MockBluetoothServiceStarter::disabled_by_policy()),
    )
    .unwrap();
    let blocked: StartBluetoothServiceResult =
        rpc_ok(&rt_disabled, RpcMethod::StartBluetoothService, Value::Null).await;
    assert!(!blocked.started);
    assert!(blocked.disabled_by_policy);
}
