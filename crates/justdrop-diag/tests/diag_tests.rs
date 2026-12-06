use justdrop_diag::{
    classify_adapter, classify_virtual_adapter_conflict, is_benign_vpn_virtual_adapter,
    is_known_usb_wifi_or_modeswitch, redact_report, run_diagnostics, run_diagnostics_with_options,
    BleCapabilities, BusType, ConflictKind, DiagnosticReport, EvalOptions, GuidanceCode,
    HardwareId, HostMetadata, Locale, MatchKind, MilestoneStage, MockProbe, NativeProbe,
    NextAction, OsInfo, OverallVerdict, RadioMode, RawAdapter, RawSystemSnapshot,
    RedactedDiagnosticReport, RedactionSession, SecurityEnvironment, SupportTier,
    TelemetrySnapshot, UnsupportedReason, VirtualAdapterConflict, MAX_RECENT_ERROR_LINES,
};
use tempfile::tempdir;

// =============================================================================
// 1. Hardware ID Parsing Tests
// =============================================================================

#[test]
fn parse_pci_hwid_full_and_case_insensitive() {
    let parsed = HardwareId::parse("pci\\ven_8086&dev_2725&subsys_00748086&rev_1a")
        .expect("should parse lowercase PCI HWID");
    assert_eq!(
        parsed,
        HardwareId::Pci {
            vendor: 0x8086,
            device: 0x2725,
            subsystem: Some(0x0074_8086),
            rev: Some(0x1A),
        }
    );
    assert_eq!(parsed.bus(), BusType::Pci);
    assert_eq!(parsed.vendor_id(), 0x8086);
    assert_eq!(parsed.device_id(), 0x2725);
    assert_eq!(parsed.subsystem_device(), Some(0x0074));
    assert_eq!(parsed.subsystem_vendor(), Some(0x8086));
    assert_eq!(parsed.short_id(), "8086:2725");
    assert_eq!(
        parsed.to_string(),
        "PCI\\VEN_8086&DEV_2725&SUBSYS_00748086&REV_1A"
    );
}

#[test]
fn parse_usb_hwid_with_rev_mi_and_instance_suffix() {
    let parsed = HardwareId::parse("USB\\VID_2357&PID_012E&REV_0210&MI_00\\00E04C0001")
        .expect("should parse USB HWID with instance suffix");
    assert_eq!(
        parsed,
        HardwareId::Usb {
            vendor: 0x2357,
            product: 0x012E,
            rev: Some(0x0210),
            mi: Some(0x00),
        }
    );
    assert_eq!(parsed.bus(), BusType::Usb);
    assert_eq!(parsed.short_id(), "2357:012E");
    assert_eq!(parsed.to_string(), "USB\\VID_2357&PID_012E&REV_0210&MI_00");
}

#[test]
fn parse_best_prefers_most_specific_hwid() {
    let ids = [
        "PCI\\VEN_8086&DEV_2725",
        "PCI\\VEN_8086&DEV_2725&CC_028000",
        "PCI\\VEN_8086&DEV_2725&SUBSYS_00748086&REV_1A",
    ];
    let best = HardwareId::parse_best(ids).expect("should select most specific HWID");
    assert_eq!(best.subsystem_vendor(), Some(0x8086));
    assert_eq!(best.subsystem_device(), Some(0x0074));
}

#[test]
fn parse_invalid_hwids_return_none() {
    for invalid in [
        "",
        "ROOT\\NET\\0000",
        "PCI\\VEN_8086",
        "PCI\\VEN_ZZZZ&DEV_2725",
        "USB\\VID_0BDA",
        "USB\\VID_0BD&PID_8912",
        "ACPI\\VEN_PNP&DEV_0C0A",
    ] {
        assert_eq!(
            HardwareId::parse(invalid),
            None,
            "expected None for {invalid}"
        );
    }
}

// =============================================================================
// 2. Tier 1–4 Hardware Compatibility Catalog & Modeswitch Tests
// =============================================================================

#[test]
fn classify_tier1_usb_adapters_and_modeswitch() {
    let tier1_ready_cases = [
        ("USB\\VID_0BDA&PID_8912", "Realtek RTL8912AU"),
        ("USB\\VID_2357&PID_0146", "Realtek RTL8912AU"),
        ("USB\\VID_2357&PID_0141", "Realtek RTL8912AU"),
        ("USB\\VID_0BDA&PID_B812", "Realtek RTL8812BU"),
        ("USB\\VID_2357&PID_012D", "Realtek RTL8812BU"),
        ("USB\\VID_2357&PID_012E", "Realtek RTL8812BU"),
        ("USB\\VID_2357&PID_0138", "Realtek RTL8812BU"),
        ("USB\\VID_0B05&PID_184C", "Realtek RTL8812BU"),
        ("USB\\VID_7392&PID_B822", "Realtek RTL8812BU"),
        ("USB\\VID_0846&PID_9055", "Realtek RTL8812BU"),
    ];

    for (raw, expected_chipset) in tier1_ready_cases {
        let hwid = HardwareId::parse(raw).unwrap();
        assert!(is_known_usb_wifi_or_modeswitch(&hwid));
        let class = classify_adapter(Some(&hwid), None);
        assert_eq!(class.tier, SupportTier::Tier1, "tier mismatch for {raw}");
        assert_eq!(class.chipset, expected_chipset);
        assert_eq!(class.recommended_mode, RadioMode::DedicatedUsb);
        assert_eq!(class.milestone, MilestoneStage::M1);
        assert!(!class.needs_modeswitch, "{raw} should not need modeswitch");
        assert_eq!(class.match_kind, MatchKind::ExactId);
    }

    // Pre-modeswitch virtual CD-ROM VID/PID
    let cdrom = HardwareId::parse("USB\\VID_0BDA&PID_1A2B").unwrap();
    assert!(is_known_usb_wifi_or_modeswitch(&cdrom));
    let class = classify_adapter(Some(&cdrom), Some("Realtek USB Mass Storage"));
    assert_eq!(class.tier, SupportTier::Tier1);
    assert!(class.needs_modeswitch);
    assert_eq!(class.recommended_mode, RadioMode::DedicatedUsb);
    assert_eq!(class.milestone, MilestoneStage::M1);
}

#[test]
fn classify_tier2_builtin_adapters() {
    let tier2_cases = [
        ("PCI\\VEN_8086&DEV_2723", "Intel Wi-Fi 6 AX200"),
        ("PCI\\VEN_8086&DEV_02F0", "Intel Wi-Fi 6 AX201"),
        ("PCI\\VEN_8086&DEV_06F0", "Intel Wi-Fi 6 AX201"),
        ("PCI\\VEN_8086&DEV_A0F0", "Intel Wi-Fi 6 AX201"),
        ("PCI\\VEN_8086&DEV_43F0", "Intel Wi-Fi 6 AX201"),
        ("PCI\\VEN_8086&DEV_2725", "Intel Wi-Fi 6E AX210"),
        ("PCI\\VEN_8086&DEV_51F0", "Intel Wi-Fi 6E AX211"),
        ("PCI\\VEN_8086&DEV_51F1", "Intel Wi-Fi 6E AX211"),
        ("PCI\\VEN_8086&DEV_54F0", "Intel Wi-Fi 6E AX211"),
        ("PCI\\VEN_8086&DEV_7AF0", "Intel Wi-Fi 6E AX211"),
        ("PCI\\VEN_8086&DEV_7E40", "Intel Wi-Fi 6E AX211"),
        ("PCI\\VEN_14C3&DEV_7902", "MediaTek MT7902"),
        ("PCI\\VEN_14C3&DEV_0616", "MediaTek MT7922"),
        ("PCI\\VEN_14C3&DEV_7922", "MediaTek MT7922"),
        ("PCI\\VEN_14C3&DEV_7925", "MediaTek MT7925"),
        ("PCI\\VEN_10EC&DEV_C852", "Realtek RTL8852CE"),
        ("PCI\\VEN_10EC&DEV_8922", "Realtek RTL8922AE"),
    ];

    for (raw, expected_chipset) in tier2_cases {
        let hwid = HardwareId::parse(raw).unwrap();
        let class = classify_adapter(Some(&hwid), None);
        assert_eq!(class.tier, SupportTier::Tier2, "tier mismatch for {raw}");
        assert_eq!(class.chipset, expected_chipset);
        assert_eq!(class.recommended_mode, RadioMode::BuiltInOnDemand);
        assert_eq!(class.milestone, MilestoneStage::M3);
        assert_eq!(class.match_kind, MatchKind::ExactId);
    }
}

#[test]
fn classify_tier3_experimental_exact_and_heuristics() {
    for raw in ["PCI\\VEN_8086&DEV_272B", "PCI\\VEN_8086&DEV_A840"] {
        let hwid = HardwareId::parse(raw).unwrap();
        let class = classify_adapter(Some(&hwid), None);
        assert_eq!(class.tier, SupportTier::Tier3);
        assert_eq!(class.recommended_mode, RadioMode::ExperimentalBuiltIn);
        assert_eq!(class.milestone, MilestoneStage::M3Plus);
        assert_eq!(class.match_kind, MatchKind::ExactId);
    }

    // Unlisted Intel Wi-Fi 7 variant triggers family heuristic -> Tier 3
    let unlisted_intel = HardwareId::parse("PCI\\VEN_8086&DEV_9999").unwrap();
    let heuristic = classify_adapter(Some(&unlisted_intel), Some("Intel(R) Wi-Fi 7 BE202 160MHz"));
    assert_eq!(heuristic.tier, SupportTier::Tier3);
    assert_eq!(heuristic.match_kind, MatchKind::FamilyHeuristic);

    // Unlisted MediaTek MT79xx variant triggers family heuristic -> Tier 3
    let unlisted_mtk = HardwareId::parse("PCI\\VEN_14C3&DEV_7988").unwrap();
    let heuristic_mtk = classify_adapter(Some(&unlisted_mtk), Some("MediaTek Wi-Fi 7 MT7988"));
    assert_eq!(heuristic_mtk.tier, SupportTier::Tier3);
    assert_eq!(heuristic_mtk.match_kind, MatchKind::FamilyHeuristic);

    // Wired Intel Ethernet NIC must NEVER falsely match Tier 3 heuristic
    let intel_eth = HardwareId::parse("PCI\\VEN_8086&DEV_15F3").unwrap();
    let eth_class = classify_adapter(
        Some(&intel_eth),
        Some("Intel(R) Ethernet Controller (3) I225-V"),
    );
    assert_eq!(eth_class.tier, SupportTier::Tier4);
    assert_eq!(eth_class.match_kind, MatchKind::Unmatched);
}

#[test]
fn classify_tier4_unsupported_vendors_and_legacy() {
    // Qualcomm / Killer 1750
    let qcom = HardwareId::parse("PCI\\VEN_17CB&DEV_1107").unwrap();
    let class = classify_adapter(Some(&qcom), Some("Killer(R) Wi-Fi 7 BE1750x 320MHz"));
    assert_eq!(class.tier, SupportTier::Tier4);
    assert_eq!(class.match_kind, MatchKind::VendorWildcard);
    assert_eq!(
        class.unsupported_reason,
        Some(UnsupportedReason::QualcommNoUserspaceDriver)
    );

    // Broadcom
    let bcm = HardwareId::parse("PCI\\VEN_14E4&DEV_43A0").unwrap();
    let class_bcm = classify_adapter(Some(&bcm), Some("Broadcom 802.11ac Network Adapter"));
    assert_eq!(class_bcm.tier, SupportTier::Tier4);
    assert_eq!(class_bcm.match_kind, MatchKind::VendorWildcard);
    assert_eq!(
        class_bcm.unsupported_reason,
        Some(UnsupportedReason::BroadcomNoUserspaceDriver)
    );

    // Legacy 802.11n
    let legacy = HardwareId::parse("PCI\\VEN_8086&DEV_0888").unwrap();
    let class_legacy =
        classify_adapter(Some(&legacy), Some("Intel(R) Centrino(R) Wireless-N 2230"));
    assert_eq!(class_legacy.tier, SupportTier::Tier4);
    assert_eq!(
        class_legacy.unsupported_reason,
        Some(UnsupportedReason::LegacyWifiStandard)
    );

    // Unknown vendor/device
    let unknown = HardwareId::parse("USB\\VID_1234&PID_5678").unwrap();
    let class_unknown = classify_adapter(Some(&unknown), Some("Mystery Wireless Dongle"));
    assert_eq!(class_unknown.tier, SupportTier::Tier4);
    assert_eq!(
        class_unknown.unsupported_reason,
        Some(UnsupportedReason::UnknownAdapter)
    );
}

// =============================================================================
// 3. Verdict Combinations & Bilingual Guidance Tests
// =============================================================================

#[test]
fn verdict_ready_with_tier1_and_full_ble() {
    let report = run_diagnostics(&MockProbe::tier1_ready()).unwrap();
    assert_eq!(report.verdict, OverallVerdict::Ready);
    assert_eq!(report.best_tier, Some(SupportTier::Tier1));
    assert_eq!(report.recommended_mode, RadioMode::DedicatedUsb);
    assert!(!report.modeswitch_required);
    assert!(report
        .next_actions
        .contains(&NextAction::EnableDedicatedUsb));
    assert!(report.recommended_usb_specs.is_empty());

    assert_eq!(report.verdict_badge(Locale::ZhCn), "完全就绪");
    assert_eq!(report.verdict_badge(Locale::EnUs), "Ready");

    // SeLockMemoryPrivilege notice should NOT appear for USB-only Tier 1 setup
    let guidance = report.guidance(Locale::ZhCn);
    assert!(guidance
        .iter()
        .any(|g| g.code == GuidanceCode::Tier1DedicatedUsbReady));
    assert!(!guidance
        .iter()
        .any(|g| g.code == GuidanceCode::MissingLockMemoryPrivilege));
}

#[test]
fn verdict_receive_only_when_ble_off_or_peripheral_unsupported() {
    // BLE radio off
    let report_off = run_diagnostics(&MockProbe::tier1_ble_off()).unwrap();
    assert_eq!(report_off.verdict, OverallVerdict::ReceiveOnly);
    assert!(report_off
        .next_actions
        .contains(&NextAction::TurnOnBluetooth));
    assert!(report_off
        .guidance(Locale::EnUs)
        .iter()
        .any(|g| g.code == GuidanceCode::BleRadioOff));

    // BLE peripheral role unsupported
    let mut probe = MockProbe::tier1_ready();
    probe.snapshot_mut().ble.is_peripheral_role_supported = false;
    let report_no_periph = run_diagnostics(&probe).unwrap();
    assert_eq!(report_no_periph.verdict, OverallVerdict::ReceiveOnly);
    assert!(report_no_periph
        .guidance(Locale::ZhCn)
        .iter()
        .any(|g| g.code == GuidanceCode::BlePeripheralUnsupported));

    // BLE service stopped
    let mut probe_svc = MockProbe::tier1_ready();
    probe_svc.snapshot_mut().ble.bluetooth_service_running = Some(false);
    let report_svc = run_diagnostics(&probe_svc).unwrap();
    assert_eq!(report_svc.verdict, OverallVerdict::ReceiveOnly);
    assert!(report_svc
        .guidance(Locale::EnUs)
        .iter()
        .any(|g| g.code == GuidanceCode::BleServiceStopped));
}

#[test]
fn verdict_modeswitch_required_when_only_cdrom_usb_detected() {
    let mut probe = MockProbe::tier1_ready();
    probe.snapshot_mut().adapters = vec![RawAdapter {
        friendly_name: "Realtek USB Storage".into(),
        description: Some("USB Mass Storage Device".into()),
        manufacturer: Some("Realtek".into()),
        hardware_ids: vec!["USB\\VID_0BDA&PID_1A2B".into()],
        driver_version: None,
        driver_provider: None,
        bus_hint: BusType::Usb,
        is_present: true,
        is_enabled: true,
        is_wireless: false,
        mac_address: None,
        ipv4_addresses: vec![],
        ipv6_addresses: vec![],
        connected_ssid: None,
    }];

    let report = run_diagnostics(&probe).unwrap();
    assert_eq!(report.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert!(report.modeswitch_required);
    assert_eq!(report.best_tier, Some(SupportTier::Tier1));
    assert!(report
        .next_actions
        .contains(&NextAction::SwitchUsbAdapterMode));
    assert!(report
        .guidance(Locale::ZhCn)
        .iter()
        .any(|g| g.code == GuidanceCode::Tier1NeedsModeSwitch));
}

#[test]
fn verdict_tier2_default_vs_m1_strict_and_tier3_opt_in() {
    let probe_t2 = MockProbe::tier2_builtin_ax210();

    // Default evaluation recognizes Tier 2 as Ready (with on-demand M3 action + SeLockMemory info)
    let report_default = run_diagnostics(&probe_t2).unwrap();
    assert_eq!(report_default.verdict, OverallVerdict::Ready);
    assert!(report_default
        .next_actions
        .contains(&NextAction::EnableBuiltInOnDemand));
    assert!(report_default
        .guidance(Locale::EnUs)
        .iter()
        .any(|g| g.code == GuidanceCode::MissingLockMemoryPrivilege));

    // Strict M1 USB-only mode flags Tier 2 as NeedsCompatibleAdapter + recommends Tier 1 USB specs
    let report_m1 = run_diagnostics_with_options(&probe_t2, EvalOptions::m1_usb_only()).unwrap();
    assert_eq!(report_m1.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert!(!report_m1.recommended_usb_specs.is_empty());

    // Tier 3 BE200: NeedsCompatibleAdapter by default, Ready when experimental opt-in enabled
    let mut probe_t3 = MockProbe::tier1_ready();
    probe_t3.snapshot_mut().adapters = vec![RawAdapter {
        friendly_name: "Intel(R) Wi-Fi 7 BE200 320MHz".into(),
        description: None,
        manufacturer: Some("Intel".into()),
        hardware_ids: vec!["PCI\\VEN_8086&DEV_272B".into()],
        driver_version: Some("23.80.0.1".into()),
        driver_provider: Some("Intel".into()),
        bus_hint: BusType::Pci,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: None,
        ipv4_addresses: vec![],
        ipv6_addresses: vec![],
        connected_ssid: None,
    }];
    let report_t3_default = run_diagnostics(&probe_t3).unwrap();
    assert_eq!(
        report_t3_default.verdict,
        OverallVerdict::NeedsCompatibleAdapter
    );
    let report_t3_optin =
        run_diagnostics_with_options(&probe_t3, EvalOptions::with_experimental()).unwrap();
    assert_eq!(report_t3_optin.verdict, OverallVerdict::Ready);
}

#[test]
fn verdict_tier4_includes_bilingual_3part_guidance_and_non_commercial_usb_specs() {
    let report = run_diagnostics(&MockProbe::tier4_qualcomm_only()).unwrap();
    assert_eq!(report.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert_eq!(report.best_tier, Some(SupportTier::Tier4));
    assert_eq!(report.recommended_usb_specs.len(), 2);

    for locale in [Locale::ZhCn, Locale::EnUs] {
        let items = report.guidance(locale);
        let t4 = items
            .iter()
            .find(|g| g.code == GuidanceCode::Tier4UnsupportedAdapter)
            .expect("must include Tier 4 guidance");

        // 3-part format: what_happened + why + how_to_fix all populated
        assert!(!t4.what_happened.is_empty());
        assert!(!t4.why.is_empty());
        assert!(!t4.how_to_fix.is_empty());

        // Must include technical USB specs (chipsets + VID/PID)
        assert!(t4.how_to_fix.contains("RTL8912AU"));
        assert!(t4.how_to_fix.contains("RTL8812BU"));
        assert!(t4.how_to_fix.contains("VID_0BDA&PID_8912"));
        assert!(t4.how_to_fix.contains("VID_2357&PID_012E"));

        // Must NOT contain any raw Win32 hex error codes or commercial affiliate URLs
        let combined = format!("{} {} {}", t4.what_happened, t4.why, t4.how_to_fix).to_lowercase();
        for forbidden in [
            "0x800", "http://", "https://", "amazon", "amzn.to", "taobao", "jd.com",
        ] {
            assert!(
                !combined.contains(forbidden),
                "guidance in {:?} must not contain '{forbidden}'",
                locale
            );
        }
    }
}

#[test]
fn verdict_unsupported_os_and_win10_notice_and_conflicts() {
    // Windows 10 1809 -> UnsupportedOs
    let report_old = run_diagnostics(&MockProbe::unsupported_os()).unwrap();
    assert_eq!(report_old.verdict, OverallVerdict::UnsupportedOs);
    assert!(report_old
        .next_actions
        .contains(&NextAction::UpgradeWindows));
    assert!(report_old
        .guidance(Locale::ZhCn)
        .iter()
        .any(|g| g.code == GuidanceCode::UnsupportedOs));

    // Windows 10 2004 (19041) -> Ready with Win10LegacyUiNotice + conflict warning
    let mut probe_w10 = MockProbe::tier1_ready();
    probe_w10.snapshot_mut().os.product_name = "Windows 10 Pro".into();
    probe_w10.snapshot_mut().os.build = 19041;
    probe_w10.snapshot_mut().os.display_version = Some("2004".into());
    probe_w10
        .snapshot_mut()
        .conflicting_virtual_adapters
        .push(VirtualAdapterConflict {
            name: "awdl0".into(),
            description: "Wintun Userspace Tunnel".into(),
            kind: ConflictKind::ResidualAwdl,
            is_active: true,
        });
    let report_w10 = run_diagnostics(&probe_w10).unwrap();
    assert_eq!(report_w10.verdict, OverallVerdict::Ready);
    assert!(report_w10
        .next_actions
        .contains(&NextAction::CleanConflictingVirtualAdapters));
    let guidance_en = report_w10.guidance(Locale::EnUs);
    assert!(guidance_en
        .iter()
        .any(|g| g.code == GuidanceCode::Win10LegacyUiNotice));
    assert!(guidance_en
        .iter()
        .any(|g| g.code == GuidanceCode::ConflictingVirtualAdapter));

    // Non-Windows NativeProbe fallback never panics and yields UnsupportedOs on macOS/Linux
    #[cfg(not(windows))]
    {
        let native_report = run_diagnostics(&NativeProbe).unwrap();
        assert_eq!(native_report.verdict, OverallVerdict::UnsupportedOs);
    }
    let _ = NativeProbe;
}

// =============================================================================
// 4. Privacy Redaction & Bundle Export Tests (Zero-Leak Verification)
// =============================================================================

#[test]
fn redaction_eliminates_all_sensitive_fields_consistently_across_json_markdown_and_logs() {
    let raw_mac_1_colon = "AA:BB:CC:DD:EE:01";
    let raw_mac_1_dash = "aa-bb-cc-dd-ee-01";
    let raw_mac_2 = "10:20:30:40:50:60";
    let raw_bt_mac_hex = "aabbccddeeff";
    let raw_ipv6_1 = "fe80::1a2b:3c4d:5e6f:7890";
    let raw_ipv6_1_zone = "FE80:0:0:0:1A2B:3C4D:5E6F:7890%12";
    let raw_ipv4_1 = "192.168.42.77";
    let raw_hostname = "DEEPFRY-LAPTOP-99";
    let raw_username = "zhangsan_secret";
    let raw_peer_1 = "Alex's iPhone 16 Pro";
    let raw_peer_2 = "深炸的 MacBook";
    let raw_file_1 = "Confidential_Q4_Budget.xlsx";
    let raw_file_2 = "机密合同_2026.pdf";
    let raw_ssid_1 = "MyHome_5G_Private";
    let raw_ssid_2 = "CoffeeShopSecretNet";

    let mut error_lines = Vec::new();
    // Create 520 log lines so we also test tail-500 truncation
    for i in 0..515 {
        error_lines.push(format!("12:34:56 INFO justdrop::awdl::beef frame #{i} ok"));
    }
    error_lines.push(format!(
        "12:35:01 WARN host={raw_hostname} connected via {raw_mac_1_dash} ip={raw_ipv6_1_zone} ipv4={raw_ipv4_1}"
    ));
    error_lines.push(format!(
        "12:35:02 ERROR path=C:\\Users\\{raw_username}\\Downloads\\{raw_file_1} unc=\\\\{raw_hostname}\\Share"
    ));
    error_lines.push(format!(
        "12:35:03 INFO peer=\"{raw_peer_1}\" sent file=\"{raw_file_2}\" over ssid=\"{raw_ssid_1}\""
    ));
    error_lines.push(format!(
        "12:35:04 INFO peer_name=\"{raw_peer_2}\" extra_ssid={raw_ssid_2} unix=/Users/{raw_username}/tmp"
    ));
    error_lines.push(format!(
        "12:35:05 DEBUG peer mac={raw_mac_2} unchanged_path=justdrop::awdl::dead::beef"
    ));

    let snapshot = RawSystemSnapshot {
        collected_at_utc: "2026-12-05T23:59:59Z".into(),
        os: OsInfo {
            platform: "windows".into(),
            product_name: "Windows 11 Pro".into(),
            major: 10,
            minor: 0,
            build: 22631,
            display_version: Some("23H2".into()),
            arch: "x86_64".into(),
        },
        adapters: vec![
            RawAdapter {
                friendly_name: format!("TP-Link Archer T3U Plus on {raw_hostname}"),
                description: Some("Realtek 8812BU USB NIC".into()),
                manufacturer: Some("Realtek".into()),
                hardware_ids: vec!["USB\\VID_2357&PID_012E&REV_0210".into()],
                driver_version: Some("1030.44.1014.2024".into()),
                driver_provider: Some("Microsoft".into()),
                bus_hint: BusType::Usb,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some(raw_mac_1_colon.into()),
                ipv4_addresses: vec![raw_ipv4_1.into()],
                ipv6_addresses: vec![raw_ipv6_1.into()],
                connected_ssid: Some(raw_ssid_1.into()),
            },
            RawAdapter {
                friendly_name: "Intel(R) Wi-Fi 6E AX210 160MHz".into(),
                description: None,
                manufacturer: Some("Intel".into()),
                hardware_ids: vec!["PCI\\VEN_8086&DEV_2725&SUBSYS_00248086".into()],
                driver_version: Some("23.60.1.2".into()),
                driver_provider: Some("Intel".into()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some(raw_mac_2.into()),
                ipv4_addresses: vec![],
                ipv6_addresses: vec![],
                connected_ssid: None,
            },
        ],
        ble: BleCapabilities {
            adapter_present: true,
            adapter_name: Some(format!(
                "\\\\?\\BTH#Bluetooth#Bluetooth{raw_bt_mac_hex}-112233445566"
            )),
            is_low_energy_supported: true,
            is_peripheral_role_supported: true,
            is_advertisement_offload_supported: true,
            is_radio_on: true,
            bluetooth_service_running: Some(true),
            probe_error: None,
        },
        conflicting_virtual_adapters: vec![],
        security: SecurityEnvironment {
            se_lock_memory_privilege: false,
            is_elevated: false,
        },
        host: HostMetadata {
            hostname: Some(raw_hostname.into()),
            username: Some(raw_username.into()),
            known_peers: vec![raw_peer_1.into(), raw_peer_2.into()],
            recent_files: vec![raw_file_1.into(), raw_file_2.into()],
            recent_ssids: vec![raw_ssid_1.into()],
        },
        telemetry: TelemetrySnapshot {
            awdl_channel: Some(149),
            throughput_mbps: Some(54.25),
            recent_error_lines: error_lines,
        },
    };

    let report = DiagnosticReport::evaluate(&snapshot);
    let redacted = redact_report(&report, Locale::ZhCn);

    // Log line cap enforced (520 -> 500 kept, 20 truncated)
    assert_eq!(
        redacted.telemetry.recent_error_lines.len(),
        MAX_RECENT_ERROR_LINES
    );
    assert_eq!(redacted.redaction_summary.log_lines_truncated, 20);

    let json = redacted.to_json_pretty().unwrap();
    let md_zh = redacted.to_markdown(Locale::ZhCn);
    let md_en = redacted.to_markdown(Locale::EnUs);

    // Write bundle to temporary directory and read back all files
    let dir = tempdir().unwrap();
    let paths = redacted.write_bundle_dir(dir.path(), Locale::ZhCn).unwrap();
    let disk_json = std::fs::read_to_string(&paths.json_path).unwrap();
    let disk_md = std::fs::read_to_string(&paths.markdown_path).unwrap();
    let disk_log = std::fs::read_to_string(paths.error_log_path.unwrap()).unwrap();

    // JSON round-trips cleanly
    let parsed_back: RedactedDiagnosticReport = serde_json::from_str(&disk_json).unwrap();
    assert_eq!(parsed_back.verdict, OverallVerdict::Ready);

    // STRICT ZERO-LEAK ASSERTIONS across every exported artifact
    let forbidden_secrets = [
        raw_mac_1_colon,
        raw_mac_1_dash,
        raw_mac_2,
        raw_bt_mac_hex,
        "112233445566",
        raw_ipv6_1,
        "1a2b:3c4d:5e6f:7890",
        raw_ipv4_1,
        raw_hostname,
        raw_username,
        raw_peer_1,
        raw_peer_2,
        raw_file_1,
        raw_file_2,
        raw_ssid_1,
        raw_ssid_2,
    ];

    for (label, content) in [
        ("json", &json),
        ("md_zh", &md_zh),
        ("md_en", &md_en),
        ("disk_json", &disk_json),
        ("disk_md", &disk_md),
        ("disk_log", &disk_log),
    ] {
        let lower = content.to_lowercase();
        for secret in forbidden_secrets {
            assert!(
                !lower.contains(&secret.to_lowercase()),
                "LEAK DETECTED in {label}: found raw secret '{secret}'"
            );
        }
    }

    // CONSISTENT NUMERIC [TAG-N] PSEUDONYMIZATION VERIFICATION
    // Adapter 0 MAC and log line hyphenated MAC must share [MAC-1]
    assert_eq!(redacted.adapters[0].mac_address.as_deref(), Some("[MAC-1]"));
    assert_eq!(redacted.adapters[1].mac_address.as_deref(), Some("[MAC-2]"));
    assert_eq!(redacted.host.hostname.as_deref(), Some("[HOST-1]"));
    assert_eq!(redacted.host.username.as_deref(), Some("[USER-1]"));
    assert_eq!(redacted.host.known_peers, vec!["[PEER-1]", "[PEER-2]"]);
    assert_eq!(redacted.host.recent_files, vec!["[FILE-1]", "[FILE-2]"]);
    assert_eq!(
        redacted.adapters[0].connected_ssid.as_deref(),
        Some("[SSID-1]")
    );

    let tail_logs = &redacted.telemetry.recent_error_lines[495..];
    assert!(
        tail_logs[0].contains("host=[HOST-1]")
            && tail_logs[0].contains("[MAC-1]")
            && tail_logs[0].contains("[IP-2]")
            && tail_logs[0].contains("[IP-1]"),
        "unexpected scrubbed log[0]: {}",
        tail_logs[0]
    );
    assert!(
        tail_logs[1].contains("C:\\Users\\[USER-1]\\Downloads\\[FILE-1]")
            && tail_logs[1].contains("\\\\[HOST-1]\\Share"),
        "unexpected scrubbed log[1]: {}",
        tail_logs[1]
    );
    assert!(
        tail_logs[2].contains("peer=\"[PEER-1]\"")
            && tail_logs[2].contains("file=\"[FILE-2]\"")
            && tail_logs[2].contains("ssid=\"[SSID-1]\""),
        "unexpected scrubbed log[2]: {}",
        tail_logs[2]
    );
    assert!(
        tail_logs[3].contains("peer_name=\"[PEER-2]\"")
            && tail_logs[3].contains("extra_ssid=[SSID-2]")
            && tail_logs[3].contains("/Users/[USER-1]/tmp"),
        "unexpected scrubbed log[3]: {}",
        tail_logs[3]
    );
    // Timestamps and Rust paths must NOT be corrupted as IPv6
    assert!(
        tail_logs[4].contains("12:35:05")
            && tail_logs[4].contains("justdrop::awdl::dead::beef")
            && tail_logs[4].contains("[MAC-2]"),
        "unexpected scrubbed log[4]: {}",
        tail_logs[4]
    );

    // PRESERVED NON-SENSITIVE HARDWARE DIAGNOSTICS
    assert!(json.contains("22631"));
    assert!(json.contains("USB\\\\VID_2357&PID_012E&REV_0210"));
    assert!(json.contains("PCI\\\\VEN_8086&DEV_2725&SUBSYS_00248086"));
    assert!(json.contains("23.60.1.2"));
    assert!(json.contains("1030.44.1014.2024"));
    assert!(md_zh.contains("23.60.1.2"));
    assert!(md_en.contains("149"));
    assert!(md_en.contains("54.25 MB/s"));
}

#[test]
fn redaction_session_normalizes_ipv6_and_mac_variants_consistently() {
    let mut session = RedactionSession::new();
    let m1 = session.redact_mac("AA:BB:CC:DD:EE:FF");
    let m2 = session.redact_mac("aa-bb-cc-dd-ee-ff");
    assert_eq!(m1, "[MAC-1]");
    assert_eq!(m1, m2);

    let ip1 = session.redact_ip("fe80::1");
    let ip2 = session.redact_ip("FE80:0:0:0:0:0:0:1%14");
    assert_eq!(ip1, "[IP-1]");
    assert_eq!(ip1, ip2);

    // Short username like "dev" must not corrupt PCI\VEN_8086&DEV_2725
    let u = session.redact_user("dev");
    assert_eq!(u, "[USER-1]");
    let scrubbed = session.scrub_text("PCI\\VEN_8086&DEV_2725 user=dev path=C:\\Users\\dev\\a.txt");
    assert!(scrubbed.contains("PCI\\VEN_8086&DEV_2725"));
    assert!(scrubbed.contains("user=[USER-1]"));
    assert!(scrubbed.contains("C:\\Users\\[USER-1]\\a.txt"));
}

// =============================================================================
// 5. Real-World Desktop Regression: RTL8852CE + VPN Wintun Non-Conflict Tests
// =============================================================================

#[test]
fn real_world_desktop_rtl8852ce_with_vpn_wintun_adapters_has_zero_false_conflicts() {
    // Verify common VPN Wintun adapters are NEVER flagged as conflicting AWDL adapters.
    let benign_vpn_cases = [
        ("Tailscale", "Tailscale Tunnel"),
        ("Tailscale Tunnel", "Wintun Userspace Tunnel"),
        ("Meta", "Meta Tunnel"),
        ("Meta Tunnel", "Wintun Userspace Tunnel"),
        ("wg0", "WireGuard Tunnel"),
        ("Clash", "Wintun Userspace Tunnel"),
        ("Mihomo", "Wintun Userspace Tunnel"),
        ("sing-box", "Sing-Box Wintun Adapter"),
        ("ZeroTier One [8056c2e21c000001]", "ZeroTier Virtual Port"),
        ("Corporate VPN", "Wintun Userspace Tunnel"),
    ];

    for (name, desc) in benign_vpn_cases {
        assert_eq!(
            classify_virtual_adapter_conflict(name, desc, true),
            None,
            "benign VPN adapter ('{name}' / '{desc}') must NEVER be flagged as AWDL conflict"
        );
    }

    for (name, desc) in [
        ("Tailscale Tunnel", "Wintun Userspace Tunnel"),
        ("Meta Tunnel", "Wintun Userspace Tunnel"),
        ("wg0", "WireGuard Tunnel"),
        ("Clash", "Wintun Userspace Tunnel"),
        ("Mihomo", "Wintun Userspace Tunnel"),
        ("Sing-Box", "Wintun Userspace Tunnel"),
        ("ZeroTier One", "ZeroTier Virtual Port"),
    ] {
        assert!(
            is_benign_vpn_virtual_adapter(name, desc),
            "expected benign VPN classification for '{name}' / '{desc}'"
        );
    }

    // Verify genuine residual AWDL / AirDrop virtual adapters ARE still flagged.
    let awdl = classify_virtual_adapter_conflict("awdl0", "Wintun Userspace Tunnel", true)
        .expect("awdl0 must be flagged");
    assert_eq!(awdl.kind, ConflictKind::ResidualAwdl);

    let winawdl = classify_virtual_adapter_conflict("WinAWDL Virtual", "WinAWDL Tunnel", true)
        .expect("WinAWDL must be flagged");
    assert_eq!(winawdl.kind, ConflictKind::ResidualAwdl);

    let justdrop_wt = classify_virtual_adapter_conflict("JustDrop", "JustDrop Wintun Tunnel", true)
        .expect("JustDrop Wintun must be flagged");
    assert_eq!(justdrop_wt.kind, ConflictKind::WintunTunnel);

    let nekodrop = classify_virtual_adapter_conflict("NekoDrop", "NekoDrop Virtual Adapter", false)
        .expect("NekoDrop must be flagged");
    assert_eq!(nekodrop.kind, ConflictKind::OtherVirtualRadio);

    let wirdrop = classify_virtual_adapter_conflict("WirDrop", "WirDrop Wintun Tunnel", true)
        .expect("WirDrop must be flagged");
    assert_eq!(wirdrop.kind, ConflictKind::WintunTunnel);

    // Model a real Windows 11 desktop with:
    // - Realtek 8852CE WiFi 6E PCI-E NIC (PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01)
    // - Realtek Gaming 2.5GbE (PCI\VEN_10EC&DEV_8125)
    // - Realtek Bluetooth Adapter (USB\VID_0BDA&PID_0852)
    // - Tailscale Tunnel (Wintun) & Meta Tunnel (Wintun)
    let raw_vpn_candidates = [
        ("Tailscale Tunnel", "Wintun Userspace Tunnel", true),
        ("Meta Tunnel", "Wintun Userspace Tunnel", true),
    ];
    let detected_conflicts: Vec<VirtualAdapterConflict> = raw_vpn_candidates
        .iter()
        .filter_map(|(n, d, up)| classify_virtual_adapter_conflict(n, d, *up))
        .collect();
    assert!(detected_conflicts.is_empty());

    let snapshot = RawSystemSnapshot {
        collected_at_utc: "2026-12-06T00:00:00Z".into(),
        os: OsInfo {
            platform: "windows".into(),
            product_name: "Windows 11 Pro".into(),
            major: 10,
            minor: 0,
            build: 26100,
            display_version: Some("24H2".into()),
            arch: "x86_64".into(),
        },
        adapters: vec![
            RawAdapter {
                friendly_name: "Realtek 8852CE WiFi 6E PCI-E NIC".into(),
                description: Some("Realtek 8852CE WiFi 6E PCI-E NIC".into()),
                manufacturer: Some("Realtek Semiconductor Corp.".into()),
                hardware_ids: vec![
                    "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01".into(),
                    "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC".into(),
                    "PCI\\VEN_10EC&DEV_C852".into(),
                ],
                driver_version: Some("6001.16.156.1000".into()),
                driver_provider: Some("Realtek Semiconductor Corp.".into()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: true,
                mac_address: Some("A4:B1:C2:D3:E4:F5".into()),
                ipv4_addresses: vec!["192.168.10.22".into()],
                ipv6_addresses: vec!["fe80::a4b1:c2ff:fed3:e4f5".into()],
                connected_ssid: Some("Studio5G".into()),
            },
            RawAdapter {
                friendly_name: "Realtek Gaming 2.5GbE Family Controller".into(),
                description: Some("Realtek Gaming 2.5GbE Family Controller".into()),
                manufacturer: Some("Realtek".into()),
                hardware_ids: vec!["PCI\\VEN_10EC&DEV_8125&SUBSYS_812510EC&REV_05".into()],
                driver_version: Some("1125.18.420.2024".into()),
                driver_provider: Some("Realtek".into()),
                bus_hint: BusType::Pci,
                is_present: true,
                is_enabled: true,
                is_wireless: false,
                mac_address: Some("10:20:30:40:50:61".into()),
                ipv4_addresses: vec!["192.168.10.10".into()],
                ipv6_addresses: vec![],
                connected_ssid: None,
            },
            RawAdapter {
                friendly_name: "Realtek Bluetooth Adapter".into(),
                description: Some("Realtek Bluetooth Adapter".into()),
                manufacturer: Some("Realtek Semiconductor Corp.".into()),
                hardware_ids: vec!["USB\\VID_0BDA&PID_0852&REV_0000".into()],
                driver_version: Some("1.10.1069.3001".into()),
                driver_provider: Some("Realtek Semiconductor Corp.".into()),
                bus_hint: BusType::Usb,
                is_present: true,
                is_enabled: true,
                is_wireless: false,
                mac_address: None,
                ipv4_addresses: vec![],
                ipv6_addresses: vec![],
                connected_ssid: None,
            },
        ],
        ble: BleCapabilities {
            adapter_present: true,
            adapter_name: Some("Realtek Bluetooth Adapter".into()),
            is_low_energy_supported: true,
            is_peripheral_role_supported: true,
            is_advertisement_offload_supported: true,
            is_radio_on: true,
            bluetooth_service_running: Some(true),
            probe_error: None,
        },
        // Even if a caller injects raw VPN Wintun entries, evaluate() must filter them out.
        conflicting_virtual_adapters: vec![
            VirtualAdapterConflict {
                name: "Tailscale Tunnel".into(),
                description: "Wintun Userspace Tunnel".into(),
                kind: ConflictKind::WintunTunnel,
                is_active: true,
            },
            VirtualAdapterConflict {
                name: "Meta Tunnel".into(),
                description: "Wintun Userspace Tunnel".into(),
                kind: ConflictKind::WintunTunnel,
                is_active: true,
            },
        ],
        security: SecurityEnvironment {
            se_lock_memory_privilege: true,
            is_elevated: false,
        },
        host: HostMetadata::default(),
        telemetry: TelemetrySnapshot::default(),
    };

    let report = DiagnosticReport::evaluate(&snapshot);
    assert_eq!(report.verdict, OverallVerdict::Ready);
    assert_eq!(report.best_tier, Some(SupportTier::Tier2));
    assert_eq!(report.recommended_mode, RadioMode::BuiltInOnDemand);
    assert!(
        report.conflicting_virtual_adapters.is_empty(),
        "Tailscale/Meta Wintun adapters must produce zero virtual-adapter conflicts, got: {:?}",
        report.conflicting_virtual_adapters
    );
    assert!(!report
        .next_actions
        .contains(&NextAction::CleanConflictingVirtualAdapters));
    assert!(!report
        .guidance(Locale::EnUs)
        .iter()
        .any(|g| g.code == GuidanceCode::ConflictingVirtualAdapter));

    // Only the wireless RTL8852CE adapter should appear in evaluated wireless adapters
    // (Realtek 2.5GbE and Realtek Bluetooth must not appear or misclassify).
    assert_eq!(report.adapters.len(), 1);
    let nic = &report.adapters[0];
    assert_eq!(nic.tier, SupportTier::Tier2);
    assert_eq!(nic.chipset, "Realtek RTL8852CE");
    assert_eq!(
        nic.hardware_id_display,
        "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01"
    );
    assert_eq!(nic.match_kind, MatchKind::ExactId);
}

#[test]
fn regproxy_bound_rtl8852ce_is_classified_tier2_ready_and_deduplicated() {
    let regproxy_nic = RawAdapter {
        friendly_name: "JustDrop PCIe RegProxy (Realtek RTL8852CE)".into(),
        description: Some("JustDrop PCIe RegProxy (Realtek RTL8852CE)".into()),
        manufacturer: Some("JustDrop Project".into()),
        hardware_ids: vec![
            "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01".into(),
            "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC".into(),
        ],
        driver_version: Some("1.0.0.0".into()),
        driver_provider: Some("JustDrop Project".into()),
        bus_hint: BusType::Pci,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: None,
        ipv4_addresses: vec![],
        ipv6_addresses: vec![],
        connected_ssid: None,
    };

    // 1. Standalone regproxy-bound RTL8852CE (not in GUID_DEVCLASS_NET) evaluates as Tier2 Ready.
    let mut snap = RawSystemSnapshot {
        collected_at_utc: "2026-12-06T17:35:00Z".into(),
        os: OsInfo {
            platform: "windows".into(),
            product_name: "Windows 11 Pro".into(),
            major: 10,
            minor: 0,
            build: 26220,
            display_version: Some("25H2".into()),
            arch: "x86_64".into(),
        },
        adapters: vec![regproxy_nic.clone()],
        ble: BleCapabilities {
            adapter_present: true,
            adapter_name: Some("Realtek Bluetooth Adapter".into()),
            is_low_energy_supported: true,
            is_peripheral_role_supported: true,
            is_advertisement_offload_supported: true,
            is_radio_on: true,
            bluetooth_service_running: Some(true),
            probe_error: None,
        },
        conflicting_virtual_adapters: vec![],
        security: SecurityEnvironment {
            is_elevated: true,
            se_lock_memory_privilege: true,
        },
        host: HostMetadata::default(),
        telemetry: TelemetrySnapshot::default(),
    };
    let report = DiagnosticReport::evaluate_with_options(
        &snap,
        EvalOptions {
            allow_builtin_tier2: true,
            allow_experimental_tier3: false,
        },
    );
    assert_eq!(report.verdict, OverallVerdict::Ready);
    assert_eq!(report.adapters.len(), 1);
    assert_eq!(report.adapters[0].tier, SupportTier::Tier2);
    assert_eq!(report.adapters[0].chipset, "Realtek RTL8852CE");
    assert_eq!(
        report.adapters[0].driver_provider.as_deref(),
        Some("JustDrop Project")
    );

    // 2. Deduplication collapses duplicate entries if the same PCI card appears under both NET and RegProxy.
    let oem_nic = RawAdapter {
        friendly_name: "Realtek 8852CE WiFi 6E PCI-E NIC".into(),
        description: Some("Realtek 8852CE WiFi 6E PCI-E NIC".into()),
        manufacturer: Some("Realtek Semiconductor Corp.".into()),
        hardware_ids: vec!["PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01".into()],
        driver_version: Some("6001.16.172.0".into()),
        driver_provider: Some("Realtek Semiconductor Corp.".into()),
        bus_hint: BusType::Pci,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: None,
        ipv4_addresses: vec![],
        ipv6_addresses: vec![],
        connected_ssid: None,
    };
    snap.adapters = vec![oem_nic, regproxy_nic.clone(), regproxy_nic];
    justdrop_diag::dedup_raw_adapters(&mut snap.adapters);
    assert_eq!(snap.adapters.len(), 1);
    assert_eq!(
        snap.adapters[0].friendly_name,
        "Realtek 8852CE WiFi 6E PCI-E NIC"
    );
}
