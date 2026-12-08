use justdrop_diag::{
    classify_adapter, classify_virtual_adapter_conflict,
    classify_virtual_adapter_conflict_with_context, format_ble_no_adapter_error,
    is_benign_vpn_virtual_adapter, is_justdrop_own_awdl_adapter, is_known_usb_wifi_or_modeswitch,
    recommended_tier1_usb_specs, redact_report, run_diagnostics, run_diagnostics_with_options,
    select_best_bluetooth_pnp_device, BleCapabilities, BleRootCause, BluetoothPnpRawCandidate,
    BluetoothPnpStatus, BluetoothServiceStartType, BusType, CapabilityBlockedReason, ConflictKind,
    DiagnosticReport, EvalOptions, GuidanceCode, HardwareId, HostMetadata, Locale, MatchKind,
    MilestoneStage, MockProbe, NativeProbe, NextAction, OsInfo, OverallVerdict, RadioMode,
    RawAdapter, RawSystemSnapshot, RedactedDiagnosticReport, RedactionSession, SecurityEnvironment,
    SupportTier, TelemetrySnapshot, UnsupportedReason, ValidationStatus, VirtualAdapterConflict,
    ADAPTER_CATALOG, BLUETOOTH_CLASS_GUID_STR, MAX_RECENT_ERROR_LINES,
};
use tempfile::tempdir;

fn sample_adapter(
    name: &str,
    hwids: &[&str],
    bus: BusType,
    mfr: Option<&str>,
    drv: Option<&str>,
) -> RawAdapter {
    RawAdapter {
        friendly_name: name.into(),
        description: Some(name.into()),
        manufacturer: mfr.map(Into::into),
        hardware_ids: hwids.iter().map(|s| (*s).into()).collect(),
        driver_version: drv.map(Into::into),
        driver_provider: mfr.map(Into::into),
        bus_hint: bus,
        is_present: true,
        is_enabled: true,
        is_wireless: true,
        mac_address: None,
        ipv4_addresses: vec![],
        ipv6_addresses: vec![],
        connected_ssid: None,
    }
}

fn sample_snapshot(
    ts: &str,
    build: u32,
    ver: &str,
    adapters: Vec<RawAdapter>,
    ble_name: &str,
) -> RawSystemSnapshot {
    RawSystemSnapshot {
        collected_at_utc: ts.into(),
        os: OsInfo {
            platform: "windows".into(),
            product_name: "Windows 11 Pro".into(),
            major: 10,
            minor: 0,
            build,
            display_version: Some(ver.into()),
            arch: "x86_64".into(),
        },
        adapters,
        ble: BleCapabilities {
            adapter_present: true,
            adapter_name: Some(ble_name.into()),
            is_low_energy_supported: true,
            is_peripheral_role_supported: true,
            is_advertisement_offload_supported: true,
            is_radio_on: true,
            bluetooth_service_running: Some(true),
            ..BleCapabilities::default()
        },
        conflicting_virtual_adapters: vec![],
        security: SecurityEnvironment::default(),
        host: HostMetadata::default(),
        telemetry: TelemetrySnapshot::default(),
    }
}

fn has_guidance(report: &DiagnosticReport, locale: Locale, code: GuidanceCode) -> bool {
    report.guidance(locale).iter().any(|g| g.code == code)
}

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
        ("PCI\\VEN_10EC&DEV_B852", "Realtek RTL8852BE"),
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

    // Verify Realtek PCIe hardware validation maturity:
    // RTL8852CE is hardware-verified; RTL8852BE and RTL8922AE have incomplete BB/RF/PLL bringup
    // and remain Cataloged so diagnostics never report them as production Ready.
    let c852 = classify_adapter(
        HardwareId::parse("PCI\\VEN_10EC&DEV_C852").as_ref(),
        Some("Realtek 8852CE WiFi 6E PCI-E NIC"),
    );
    assert_eq!(c852.validation, ValidationStatus::HardwareVerified);

    let b852 = classify_adapter(
        HardwareId::parse("PCI\\VEN_10EC&DEV_B852").as_ref(),
        Some("Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC"),
    );
    assert_eq!(b852.tier, SupportTier::Tier2);
    assert_eq!(b852.wifi_generation.as_deref(), Some("Wi-Fi 6"));
    assert_eq!(b852.validation, ValidationStatus::Cataloged);

    let a8922 = classify_adapter(
        HardwareId::parse("PCI\\VEN_10EC&DEV_8922").as_ref(),
        Some("Realtek 8922AE WiFi 7 PCI-E NIC"),
    );
    assert_eq!(a8922.validation, ValidationStatus::Cataloged);

    // Guard against accidental duplicate (bus, vendor, device) entries in ADAPTER_CATALOG.
    let mut seen = std::collections::HashSet::new();
    for entry in ADAPTER_CATALOG {
        assert!(
            seen.insert((entry.bus, entry.vendor, entry.device)),
            "duplicate ADAPTER_CATALOG entry: {:?} {:04X}:{:04X}",
            entry.bus,
            entry.vendor,
            entry.device
        );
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

    // Unlisted Intel/MediaTek Wi-Fi 7 variants trigger Tier 3 heuristic; wired Ethernet must NOT.
    use {MatchKind::*, SupportTier::*};
    for (raw, name, tier, mk) in [
        (
            "PCI\\VEN_8086&DEV_9999",
            "Intel(R) Wi-Fi 7 BE202 160MHz",
            Tier3,
            FamilyHeuristic,
        ),
        (
            "PCI\\VEN_14C3&DEV_7988",
            "MediaTek Wi-Fi 7 MT7988",
            Tier3,
            FamilyHeuristic,
        ),
        (
            "PCI\\VEN_8086&DEV_15F3",
            "Intel(R) Ethernet Controller (3) I225-V",
            Tier4,
            Unmatched,
        ),
    ] {
        let hwid = HardwareId::parse(raw).unwrap();
        let c = classify_adapter(Some(&hwid), Some(name));
        assert_eq!((c.tier, c.match_kind), (tier, mk));
    }
}

#[test]
fn classify_tier4_unsupported_vendors_and_legacy() {
    use {MatchKind::VendorWildcard, UnsupportedReason::*};
    for (raw, name, mk, reason) in [
        (
            "PCI\\VEN_17CB&DEV_1107",
            "Killer(R) Wi-Fi 7 BE1750x 320MHz",
            Some(VendorWildcard),
            QualcommNoUserspaceDriver,
        ),
        (
            "PCI\\VEN_14E4&DEV_43A0",
            "Broadcom 802.11ac Network Adapter",
            Some(VendorWildcard),
            BroadcomNoUserspaceDriver,
        ),
        (
            "PCI\\VEN_8086&DEV_0888",
            "Intel(R) Centrino(R) Wireless-N 2230",
            None,
            LegacyWifiStandard,
        ),
        (
            "USB\\VID_1234&PID_5678",
            "Mystery Wireless Dongle",
            None,
            UnknownAdapter,
        ),
    ] {
        let hwid = HardwareId::parse(raw).unwrap();
        let class = classify_adapter(Some(&hwid), Some(name));
        assert_eq!(class.tier, SupportTier::Tier4);
        if let Some(m) = mk {
            assert_eq!(class.match_kind, m);
        }
        assert_eq!(class.unsupported_reason, Some(reason));
    }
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
    assert!(has_guidance(
        &report,
        Locale::ZhCn,
        GuidanceCode::Tier1DedicatedUsbReady
    ));
    assert!(!has_guidance(
        &report,
        Locale::ZhCn,
        GuidanceCode::MissingLockMemoryPrivilege
    ));
}

#[test]
fn verdict_receive_only_when_ble_off_or_peripheral_unsupported() {
    // BLE radio off
    let report_off = run_diagnostics(&MockProbe::tier1_ble_off()).unwrap();
    assert_eq!(report_off.verdict, OverallVerdict::ReceiveOnly);
    assert!(report_off
        .next_actions
        .contains(&NextAction::TurnOnBluetooth));
    assert!(has_guidance(
        &report_off,
        Locale::EnUs,
        GuidanceCode::BleRadioOff
    ));

    // BLE peripheral role unsupported
    let mut probe = MockProbe::tier1_ready();
    probe.snapshot_mut().ble.is_peripheral_role_supported = false;
    let report_no_periph = run_diagnostics(&probe).unwrap();
    assert_eq!(report_no_periph.verdict, OverallVerdict::ReceiveOnly);
    assert!(has_guidance(
        &report_no_periph,
        Locale::ZhCn,
        GuidanceCode::BlePeripheralUnsupported
    ));

    // BLE service stopped
    let mut probe_svc = MockProbe::tier1_ready();
    probe_svc.snapshot_mut().ble.bluetooth_service_running = Some(false);
    let report_svc = run_diagnostics(&probe_svc).unwrap();
    assert_eq!(report_svc.verdict, OverallVerdict::ReceiveOnly);
    assert!(has_guidance(
        &report_svc,
        Locale::EnUs,
        GuidanceCode::BleServiceStopped
    ));
}

#[test]
fn verdict_modeswitch_required_when_only_cdrom_usb_detected() {
    let mut probe = MockProbe::tier1_ready();
    probe.snapshot_mut().adapters = vec![RawAdapter {
        description: Some("USB Mass Storage Device".into()),
        driver_provider: None,
        is_wireless: false,
        ..sample_adapter(
            "Realtek USB Storage",
            &["USB\\VID_0BDA&PID_1A2B"],
            BusType::Usb,
            Some("Realtek"),
            None,
        )
    }];

    let report = run_diagnostics(&probe).unwrap();
    assert_eq!(report.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert!(report.modeswitch_required);
    assert_eq!(report.best_tier, Some(SupportTier::Tier1));
    assert!(report
        .next_actions
        .contains(&NextAction::SwitchUsbAdapterMode));
    assert!(has_guidance(
        &report,
        Locale::ZhCn,
        GuidanceCode::Tier1NeedsModeSwitch
    ));
}

#[test]
fn verdict_tier2_default_vs_m1_strict_and_tier3_opt_in() {
    // 1. Unimplemented Cataloged Tier 2 (Intel AX210) MUST NOT be reported as Ready
    //    or emit EnableBuiltInOnDemand; it must recommend Tier 1 USB adapters instead (ID-03).
    let probe_ax210 = MockProbe::tier2_builtin_ax210();
    let report_ax210 = run_diagnostics(&probe_ax210).unwrap();
    assert_eq!(report_ax210.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert_eq!(report_ax210.best_tier, Some(SupportTier::Tier2));
    assert!(!report_ax210
        .next_actions
        .contains(&NextAction::EnableBuiltInOnDemand));
    assert!(report_ax210
        .next_actions
        .contains(&NextAction::AcquireTier1UsbAdapter));
    assert!(!report_ax210.recommended_usb_specs.is_empty());

    // 2. Implemented/HardwareVerified Tier 2 (Realtek RTL8852CE) IS Ready by default,
    //    emits EnableBuiltInOnDemand + SeLockMemory notice when service/token lacks privilege,
    //    and yields NeedsCompatibleAdapter under strict M1 USB-only mode.
    let mut probe_8852ce = MockProbe::tier1_ready();
    probe_8852ce.snapshot_mut().adapters = vec![sample_adapter(
        "Realtek 8852CE WiFi 6E PCI-E NIC",
        &["PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01"],
        BusType::Pci,
        Some("Realtek Semiconductor Corp."),
        Some("6001.16.172.0"),
    )];
    let report_default = run_diagnostics(&probe_8852ce).unwrap();
    assert_eq!(report_default.verdict, OverallVerdict::Ready);
    assert!(report_default
        .next_actions
        .contains(&NextAction::EnableBuiltInOnDemand));
    assert!(has_guidance(
        &report_default,
        Locale::EnUs,
        GuidanceCode::MissingLockMemoryPrivilege
    ));

    // Strict M1 USB-only mode flags even verified Tier 2 as NeedsCompatibleAdapter + recommends Tier 1 USB specs
    let report_m1 =
        run_diagnostics_with_options(&probe_8852ce, EvalOptions::m1_usb_only()).unwrap();
    assert_eq!(report_m1.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert!(!report_m1.recommended_usb_specs.is_empty());

    // Cataloged Tier 3 BE200 (no userspace radio driver yet): stays NeedsCompatibleAdapter
    // and RadioMode::Unsupported even when experimental Tier 3 opt-in is enabled (ID-03).
    let mut probe_t3_cataloged = MockProbe::tier1_ready();
    probe_t3_cataloged.snapshot_mut().adapters = vec![RawAdapter {
        description: None,
        ..sample_adapter(
            "Intel(R) Wi-Fi 7 BE200 320MHz",
            &["PCI\\VEN_8086&DEV_272B"],
            BusType::Pci,
            Some("Intel"),
            Some("23.80.0.1"),
        )
    }];
    let report_t3_cat_default = run_diagnostics(&probe_t3_cataloged).unwrap();
    assert_eq!(
        report_t3_cat_default.verdict,
        OverallVerdict::NeedsCompatibleAdapter
    );
    assert_eq!(
        report_t3_cat_default.recommended_mode,
        RadioMode::Unsupported
    );
    assert!(has_guidance(
        &report_t3_cat_default,
        Locale::EnUs,
        GuidanceCode::Tier2BuiltInOnDemand
    ));
    let report_t3_cat_optin =
        run_diagnostics_with_options(&probe_t3_cataloged, EvalOptions::with_experimental())
            .unwrap();
    assert_eq!(
        report_t3_cat_optin.verdict,
        OverallVerdict::NeedsCompatibleAdapter
    );
    assert_eq!(report_t3_cat_optin.recommended_mode, RadioMode::Unsupported);

    // Implemented BringupReady Tier 3 RTL8821AE: NeedsCompatibleAdapter by default,
    // Ready + ExperimentalBuiltIn when experimental opt-in is enabled.
    let mut probe_t3_rtl8821ae = MockProbe::tier1_ready();
    probe_t3_rtl8821ae.snapshot_mut().adapters = vec![RawAdapter {
        description: None,
        ..sample_adapter(
            "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC",
            &["PCI\\VEN_10EC&DEV_8821"],
            BusType::Pci,
            Some("Realtek"),
            Some("2024.10.228.0"),
        )
    }];
    let report_t3_default = run_diagnostics(&probe_t3_rtl8821ae).unwrap();
    assert_eq!(
        report_t3_default.verdict,
        OverallVerdict::ExperimentalAvailable
    );
    assert_eq!(
        report_t3_default.recommended_mode,
        RadioMode::ExperimentalBuiltIn
    );
    let report_t3_optin =
        run_diagnostics_with_options(&probe_t3_rtl8821ae, EvalOptions::with_experimental())
            .unwrap();
    assert_eq!(report_t3_optin.verdict, OverallVerdict::Ready);

    // Multi-adapter host with Cataloged Tier 1 RTL8912AU + HardwareVerified Tier 2 RTL8852CE:
    // best_tier and guidance MUST select the actionable RTL8852CE so guidance agrees with Ready!
    let mut probe_multi = MockProbe::tier1_ready();
    probe_multi.snapshot_mut().adapters = vec![
        sample_adapter(
            "Realtek 8912AU Wi-Fi 7 USB",
            &["USB\\VID_0BDA&PID_8912"],
            BusType::Usb,
            Some("Realtek"),
            Some("1.0.0.0"),
        ),
        sample_adapter(
            "Realtek 8852CE WiFi 6E PCI-E NIC",
            &["PCI\\VEN_10EC&DEV_C852"],
            BusType::Pci,
            Some("Realtek"),
            Some("6001.16.126.0"),
        ),
    ];
    let report_multi = run_diagnostics(&probe_multi).unwrap();
    assert_eq!(report_multi.verdict, OverallVerdict::Ready);
    assert_eq!(report_multi.recommended_mode, RadioMode::BuiltInOnDemand);
    assert_eq!(report_multi.best_tier, Some(SupportTier::Tier2));
    assert!(has_guidance(
        &report_multi,
        Locale::EnUs,
        GuidanceCode::Tier2BuiltInOnDemand
    ));
    assert!(
        !has_guidance(
            &report_multi,
            Locale::EnUs,
            GuidanceCode::Tier1DedicatedUsbReady
        ),
        "Cataloged RTL8912AU must not overshadow HardwareVerified RTL8852CE"
    );
}

#[test]
fn verdict_tier4_includes_bilingual_3part_guidance_and_non_commercial_usb_specs() {
    let report = run_diagnostics(&MockProbe::tier4_qualcomm_only()).unwrap();
    assert_eq!(report.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert_eq!(report.best_tier, Some(SupportTier::Tier4));
    assert_eq!(report.recommended_usb_specs.len(), 1);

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

        // Structured catalog still includes VID/PID metadata for tooling, while recommending
        // only the production-ready RTL8812BU dongle in user-facing guidance without raw VID/PIDs.
        let usb_specs = recommended_tier1_usb_specs();
        assert_eq!(usb_specs.len(), 1);
        assert_eq!(usb_specs[0].chipset, "Realtek RTL8812BU");
        assert!(!usb_specs[0].known_vid_pids.is_empty());

        assert!(t4.how_to_fix.contains("RTL8812BU"));
        assert!(t4.how_to_fix.contains("TP-Link Archer T3U"));
        assert!(!t4.how_to_fix.contains("RTL8912AU"));
        assert!(!t4.how_to_fix.contains("VID_"));
        assert!(!t4.how_to_fix.contains("PID_"));

        // Must NOT contain any raw Win32 hex error codes or commercial affiliate URLs
        let combined = format!("{} {} {}", t4.what_happened, t4.why, t4.how_to_fix).to_lowercase();
        for forbidden in [
            "0x800",
            "http://",
            "https://",
            "amazon",
            "amzn.to",
            "taobao",
            "jd.com",
            "bb/rf/pll",
            "justdrop_experimental_radio",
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
    assert!(has_guidance(
        &report_old,
        Locale::ZhCn,
        GuidanceCode::UnsupportedOs
    ));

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
    assert!(has_guidance(
        &report_w10,
        Locale::EnUs,
        GuidanceCode::Win10LegacyUiNotice
    ));
    assert!(has_guidance(
        &report_w10,
        Locale::EnUs,
        GuidanceCode::ConflictingVirtualAdapter
    ));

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

    // Create 520 log lines so we also test tail-500 truncation
    let mut error_lines: Vec<String> = (0..515)
        .map(|i| format!("12:34:56 INFO justdrop::awdl::beef frame #{i} ok"))
        .collect();
    error_lines.extend([
        format!("12:35:01 WARN host={raw_hostname} connected via {raw_mac_1_dash} ip={raw_ipv6_1_zone} ipv4={raw_ipv4_1}"),
        format!("12:35:02 ERROR path=C:\\Users\\{raw_username}\\Downloads\\{raw_file_1} unc=\\\\{raw_hostname}\\Share"),
        format!("12:35:03 INFO peer=\"{raw_peer_1}\" sent file=\"{raw_file_2}\" over ssid=\"{raw_ssid_1}\""),
        format!("12:35:04 INFO peer_name=\"{raw_peer_2}\" extra_ssid={raw_ssid_2} unix=/Users/{raw_username}/tmp"),
        format!("12:35:05 DEBUG peer mac={raw_mac_2} unchanged_path=justdrop::awdl::dead::beef"),
    ]);

    let mut snapshot = sample_snapshot(
        "2026-12-05T23:59:59Z",
        22631,
        "23H2",
        vec![
            RawAdapter {
                description: Some("Realtek 8812BU USB NIC".into()),
                driver_provider: Some("Microsoft".into()),
                mac_address: Some(raw_mac_1_colon.into()),
                ipv4_addresses: vec![raw_ipv4_1.into()],
                ipv6_addresses: vec![raw_ipv6_1.into()],
                connected_ssid: Some(raw_ssid_1.into()),
                ..sample_adapter(
                    &format!("TP-Link Archer T3U Plus on {raw_hostname}"),
                    &["USB\\VID_2357&PID_012E&REV_0210"],
                    BusType::Usb,
                    Some("Realtek"),
                    Some("1030.44.1014.2024"),
                )
            },
            RawAdapter {
                description: None,
                mac_address: Some(raw_mac_2.into()),
                ..sample_adapter(
                    "Intel(R) Wi-Fi 6E AX210 160MHz",
                    &["PCI\\VEN_8086&DEV_2725&SUBSYS_00248086"],
                    BusType::Pci,
                    Some("Intel"),
                    Some("23.60.1.2"),
                )
            },
        ],
        &format!("\\\\?\\BTH#Bluetooth#Bluetooth{raw_bt_mac_hex}-112233445566"),
    );
    snapshot.host = HostMetadata {
        hostname: Some(raw_hostname.into()),
        username: Some(raw_username.into()),
        known_peers: vec![raw_peer_1.into(), raw_peer_2.into()],
        recent_files: vec![raw_file_1.into(), raw_file_2.into()],
        recent_ssids: vec![raw_ssid_1.into()],
    };
    snapshot.telemetry = TelemetrySnapshot {
        awdl_channel: Some(149),
        throughput_mbps: Some(54.25),
        recent_error_lines: error_lines,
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
    for (idx, expected_tokens) in [
        (0, &["host=[HOST-1]", "[MAC-1]", "[IP-2]", "[IP-1]"][..]),
        (1, &["C:\\Users\\[USER-1]\\[FILE-1]", "\\\\[HOST-1]\\Share"]),
        (
            2,
            &[
                "peer=\"[PEER-1]\"",
                "file=\"[FILE-2]\"",
                "ssid=\"[SSID-1]\"",
            ],
        ),
        (
            3,
            &[
                "peer_name=\"[PEER-2]\"",
                "extra_ssid=[SSID-2]",
                "/Users/[USER-1]/[FILE-",
            ],
        ),
        // Timestamps and Rust paths must NOT be corrupted as IPv6
        (4, &["12:35:05", "justdrop::awdl::dead::beef", "[MAC-2]"]),
    ] {
        for tok in expected_tokens {
            assert!(
                tail_logs[idx].contains(tok),
                "unexpected scrubbed log[{idx}] missing '{tok}': {}",
                tail_logs[idx]
            );
        }
    }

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

    // Short username like "dev" must not corrupt PCI\VEN_8086&DEV_2725, and subpath is redacted too
    let u = session.redact_user("dev");
    assert_eq!(u, "[USER-1]");
    let scrubbed = session.scrub_text("PCI\\VEN_8086&DEV_2725 user=dev path=C:\\Users\\dev\\a.txt");
    assert!(scrubbed.contains("PCI\\VEN_8086&DEV_2725"));
    assert!(scrubbed.contains("user=[USER-1]"));
    assert!(scrubbed.contains("C:\\Users\\[USER-1]\\[FILE-"));
    assert!(!scrubbed.contains("a.txt"));
}

// =============================================================================
// 5. Real-World Desktop Regression: RTL8852CE + VPN Wintun Non-Conflict Tests
// =============================================================================

#[test]
fn real_world_desktop_rtl8852ce_with_vpn_wintun_adapters_has_zero_false_conflicts() {
    // Verify common VPN Wintun adapters are NEVER flagged as conflicting AWDL adapters.
    let benign_vpn_cases = [
        ("Tailscale", "Tailscale Tunnel", false),
        ("Tailscale Tunnel", "Wintun Userspace Tunnel", true),
        ("Meta", "Meta Tunnel", false),
        ("Meta Tunnel", "Wintun Userspace Tunnel", true),
        ("wg0", "WireGuard Tunnel", true),
        ("Clash", "Wintun Userspace Tunnel", true),
        ("Mihomo", "Wintun Userspace Tunnel", true),
        ("sing-box", "Sing-Box Wintun Adapter", false),
        ("Sing-Box", "Wintun Userspace Tunnel", true),
        (
            "ZeroTier One [8056c2e21c000001]",
            "ZeroTier Virtual Port",
            false,
        ),
        ("ZeroTier One", "ZeroTier Virtual Port", true),
        ("Corporate VPN", "Wintun Userspace Tunnel", false),
    ];
    for (name, desc, check_helper) in benign_vpn_cases {
        assert_eq!(
            classify_virtual_adapter_conflict(name, desc, true),
            None,
            "benign VPN adapter ('{name}' / '{desc}') must NEVER be flagged as AWDL conflict"
        );
        if check_helper {
            assert!(
                is_benign_vpn_virtual_adapter(name, desc),
                "expected benign VPN classification for '{name}' / '{desc}'"
            );
        }
    }

    // Verify genuine residual AWDL / AirDrop virtual adapters ARE still flagged.
    use ConflictKind::*;
    for (name, desc, active, kind) in [
        ("awdl0", "Wintun Userspace Tunnel", true, ResidualAwdl),
        ("WinAWDL Virtual", "WinAWDL Tunnel", true, ResidualAwdl),
        ("JustDrop", "JustDrop Wintun Tunnel", true, WintunTunnel),
        (
            "NekoDrop",
            "NekoDrop Virtual Adapter",
            false,
            OtherVirtualRadio,
        ),
        ("WirDrop", "WirDrop Wintun Tunnel", true, WintunTunnel),
    ] {
        let found = classify_virtual_adapter_conflict(name, desc, active)
            .unwrap_or_else(|| panic!("{name} must be flagged"));
        assert_eq!(found.kind, kind);
    }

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

    let mut snapshot = sample_snapshot(
        "2026-12-06T00:00:00Z",
        26100,
        "24H2",
        vec![
            RawAdapter {
                mac_address: Some("A4:B1:C2:D3:E4:F5".into()),
                ipv4_addresses: vec!["192.168.10.22".into()],
                ipv6_addresses: vec!["fe80::a4b1:c2ff:fed3:e4f5".into()],
                connected_ssid: Some("Studio5G".into()),
                ..sample_adapter(
                    "Realtek 8852CE WiFi 6E PCI-E NIC",
                    &[
                        "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01",
                        "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC",
                        "PCI\\VEN_10EC&DEV_C852",
                    ],
                    BusType::Pci,
                    Some("Realtek Semiconductor Corp."),
                    Some("6001.16.156.1000"),
                )
            },
            RawAdapter {
                is_wireless: false,
                mac_address: Some("10:20:30:40:50:61".into()),
                ipv4_addresses: vec!["192.168.10.10".into()],
                ..sample_adapter(
                    "Realtek Gaming 2.5GbE Family Controller",
                    &["PCI\\VEN_10EC&DEV_8125&SUBSYS_812510EC&REV_05"],
                    BusType::Pci,
                    Some("Realtek"),
                    Some("1125.18.420.2024"),
                )
            },
            RawAdapter {
                is_wireless: false,
                ..sample_adapter(
                    "Realtek Bluetooth Adapter",
                    &["USB\\VID_0BDA&PID_0852&REV_0000"],
                    BusType::Usb,
                    Some("Realtek Semiconductor Corp."),
                    Some("1.10.1069.3001"),
                )
            },
        ],
        "Realtek Bluetooth Adapter",
    );
    // Even if a caller injects raw VPN Wintun entries, evaluate() must filter them out.
    snapshot.conflicting_virtual_adapters = ["Tailscale Tunnel", "Meta Tunnel"]
        .map(|name| VirtualAdapterConflict {
            name: name.into(),
            description: "Wintun Userspace Tunnel".into(),
            kind: ConflictKind::WintunTunnel,
            is_active: true,
        })
        .into();
    snapshot.security.se_lock_memory_privilege = true;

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
    assert!(!has_guidance(
        &report,
        Locale::EnUs,
        GuidanceCode::ConflictingVirtualAdapter
    ));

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
    let regproxy_nic = sample_adapter(
        "JustDrop PCIe RegProxy (Realtek RTL8852CE)",
        &[
            "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01",
            "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC",
        ],
        BusType::Pci,
        Some("JustDrop Project"),
        Some("1.0.0.0"),
    );

    // 1. Standalone regproxy-bound RTL8852CE (not in GUID_DEVCLASS_NET) evaluates as Tier2 Ready.
    let mut snap = sample_snapshot(
        "2026-12-06T17:35:00Z",
        26220,
        "25H2",
        vec![regproxy_nic.clone()],
        "Realtek Bluetooth Adapter",
    );
    snap.security = SecurityEnvironment {
        is_elevated: true,
        se_lock_memory_privilege: true,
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
    let oem_nic = sample_adapter(
        "Realtek 8852CE WiFi 6E PCI-E NIC",
        &["PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01"],
        BusType::Pci,
        Some("Realtek Semiconductor Corp."),
        Some("6001.16.172.0"),
    );
    snap.adapters = vec![oem_nic, regproxy_nic.clone(), regproxy_nic];
    justdrop_diag::dedup_raw_adapters(&mut snap.adapters);
    assert_eq!(snap.adapters.len(), 1);
    assert_eq!(
        snap.adapters[0].friendly_name,
        "Realtek 8852CE WiFi 6E PCI-E NIC"
    );
}

#[test]
fn wifi_direct_virtual_adapters_are_filtered_from_diagnostic_report() {
    let wfd1 = sample_adapter(
        "Microsoft Wi-Fi Direct Virtual Adapter",
        &["{5d624f94-8850-40c3-a3fa-a4fd2080baf3}\\vwifimp_wfd"],
        BusType::Unknown,
        Some("Microsoft"),
        Some("10.0.19041.1"),
    );
    let wfd2 = sample_adapter(
        "Microsoft Wi-Fi Direct Virtual Adapter #2",
        &["{5d624f94-8850-40c3-a3fa-a4fd2080baf3}\\vwifimp_wfd"],
        BusType::Unknown,
        Some("Microsoft"),
        Some("10.0.19041.1"),
    );
    let rtl8821ae = sample_adapter(
        "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC",
        &["PCI\\VEN_10EC&DEV_8821&SUBSYS_882110EC&REV_00"],
        BusType::Pci,
        Some("Realtek Semiconductor Corp."),
        Some("2024.0.10.221"),
    );

    assert!(justdrop_diag::is_virtual_wireless_miniport(
        &wfd1.friendly_name,
        wfd1.description.as_deref(),
        &wfd1.hardware_ids,
    ));
    assert!(!justdrop_diag::is_virtual_wireless_miniport(
        &rtl8821ae.friendly_name,
        rtl8821ae.description.as_deref(),
        &rtl8821ae.hardware_ids,
    ));

    let snap = sample_snapshot(
        "2026-12-07T01:21:00Z",
        19045,
        "22H2",
        vec![wfd1, wfd2, rtl8821ae],
        "Generic Bluetooth Adapter",
    );
    let report = DiagnosticReport::evaluate(&snap);
    assert_eq!(report.verdict, OverallVerdict::ExperimentalAvailable);
    assert_eq!(report.adapters.len(), 1);
    assert_eq!(
        report.adapters[0].friendly_name,
        "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC"
    );
    assert_eq!(report.adapters[0].tier, SupportTier::Tier3);

    let zh_guidance = report.guidance(Locale::ZhCn);
    assert!(
        zh_guidance
            .iter()
            .all(|g| !g.what_happened.contains("Wi-Fi Direct")),
        "virtual adapters must not appear in guidance"
    );
}

#[test]
fn classify_rtl8821ae_as_tier3_experimental_bringup_ready() {
    let hwid = HardwareId::parse("PCI\\VEN_10EC&DEV_8821&SUBSYS_882110EC&REV_00").unwrap();
    let class = classify_adapter(
        Some(&hwid),
        Some("Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC"),
    );
    assert_eq!(class.tier, SupportTier::Tier3);
    assert_eq!(class.bus, BusType::Pci);
    assert_eq!(class.vendor_name, "Realtek");
    assert_eq!(class.chipset, "Realtek RTL8821AE");
    assert_eq!(class.wifi_generation.as_deref(), Some("Wi-Fi 5"));
    assert_eq!(class.recommended_mode, RadioMode::ExperimentalBuiltIn);
    assert_eq!(class.milestone, MilestoneStage::M3Plus);
    assert_eq!(class.validation, ValidationStatus::BringupReady);
    assert_eq!(class.match_kind, MatchKind::ExactId);
    assert!(!class.needs_modeswitch);
    assert_eq!(class.unsupported_reason, None);

    let rtl8821ae = sample_adapter(
        "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC",
        &["PCI\\VEN_10EC&DEV_8821&SUBSYS_882110EC&REV_00"],
        BusType::Pci,
        Some("Realtek Semiconductor Corp."),
        Some("2024.0.10.221"),
    );
    let snap = sample_snapshot(
        "2026-12-07T06:00:00Z",
        22631,
        "23H2",
        vec![rtl8821ae],
        "Realtek Bluetooth Adapter",
    );

    // Rejected by default when allow_experimental_tier3 = false.
    let opts_default = EvalOptions {
        allow_builtin_tier2: true,
        allow_experimental_tier3: false,
    };
    let report = DiagnosticReport::evaluate_with_options(&snap, opts_default);
    assert_eq!(report.verdict, OverallVerdict::ExperimentalAvailable);
    assert_eq!(report.best_tier, Some(SupportTier::Tier3));
    assert_eq!(report.recommended_mode, RadioMode::ExperimentalBuiltIn);
    let actions = &report.next_actions;
    assert!(actions.contains(&NextAction::EnableExperimentalBuiltIn));
    assert!(has_guidance(
        &report,
        Locale::ZhCn,
        GuidanceCode::Tier3ExperimentalAdapter
    ));

    // Allowed once allow_experimental_tier3 = true is explicitly opted in.
    let opts_exp = EvalOptions::with_experimental();
    let opt_in = DiagnosticReport::evaluate_with_options(&snap, opts_exp);
    assert_eq!(opt_in.verdict, OverallVerdict::Ready);
    assert_eq!(opt_in.best_tier, Some(SupportTier::Tier3));
    let nic = &opt_in.adapters[0];
    assert_eq!(nic.validation, ValidationStatus::BringupReady);
}

#[test]
fn i18n_user_facing_strings_contain_no_internal_engineering_jargon() {
    use justdrop_diag::i18n;

    let forbidden = [
        "M1",
        "M3",
        "M3+",
        "Tier 1",
        "Tier 2",
        "Tier 3",
        "Tier 4",
        "UMDF",
        "regproxy",
        "DMA",
        "SeLockMemoryPrivilege",
        "awdl0",
        "fe80::/64",
        "原始 802.11 帧",
        "raw 802.11",
        "WinUSB",
        "Wintun",
        "WinRT",
        "bthserv",
        "Peripheral Role",
        "BLE",
        "AWDL",
        "VID_",
        "PID_",
        "VID/PID",
        "JUSTDROP_EXPERIMENTAL_RADIO",
        "BB/RF/PLL",
    ];

    let mut texts = Vec::new();
    for spec in recommended_tier1_usb_specs() {
        texts.push(spec.notes_en);
        texts.push(spec.notes_zh);
    }
    for locale in [Locale::ZhCn, Locale::EnUs] {
        for tier in [
            SupportTier::Tier1,
            SupportTier::Tier2,
            SupportTier::Tier3,
            SupportTier::Tier4,
        ] {
            texts.push(i18n::tier_label(tier, locale).to_string());
        }
        for mode in [
            RadioMode::DedicatedUsb,
            RadioMode::BuiltInOnDemand,
            RadioMode::ExperimentalBuiltIn,
            RadioMode::Unsupported,
        ] {
            texts.push(i18n::radio_mode_label(mode, locale).to_string());
        }
        for stage in [
            MilestoneStage::M1,
            MilestoneStage::M3,
            MilestoneStage::M3Plus,
            MilestoneStage::None,
        ] {
            texts.push(i18n::milestone_label(stage, locale).to_string());
        }
        for verdict in [
            OverallVerdict::Ready,
            OverallVerdict::ReceiveOnly,
            OverallVerdict::ExperimentalAvailable,
            OverallVerdict::NeedsCompatibleAdapter,
            OverallVerdict::UnsupportedOs,
        ] {
            texts.push(i18n::verdict_badge(verdict, locale).to_string());
        }
        for action in [
            NextAction::EnableDedicatedUsb,
            NextAction::SwitchUsbAdapterMode,
            NextAction::EnableBuiltInOnDemand,
            NextAction::EnableExperimentalBuiltIn,
            NextAction::TurnOnBluetooth,
            NextAction::StartBluetoothService,
            NextAction::CleanConflictingVirtualAdapters,
            NextAction::AcquireTier1UsbAdapter,
            NextAction::UpgradeWindows,
        ] {
            texts.push(i18n::next_action_label(action, locale).to_string());
        }
        for cause in [
            BleRootCause::Ok,
            BleRootCause::ServiceDisabledByPolicy,
            BleRootCause::ServiceStopped,
            BleRootCause::DriverMissing,
            BleRootCause::DeviceDisabled,
            BleRootCause::RadioOff,
            BleRootCause::NoPeripheralRole,
            BleRootCause::NoHardware,
            BleRootCause::Unknown,
        ] {
            texts.push(i18n::ble_root_cause_label(cause, locale).to_string());
            for can_receive in [true, false] {
                if let Some(g) =
                    i18n::guidance_ble_for_root_cause(cause, can_receive, None, Some(28), locale)
                {
                    texts.push(g.what_happened);
                    texts.push(g.why);
                    texts.push(g.how_to_fix);
                }
            }
        }
        for reason in [
            CapabilityBlockedReason::UnsupportedOs,
            CapabilityBlockedReason::NoCompatibleWifiAdapter,
            CapabilityBlockedReason::ExperimentalOptInRequired,
            CapabilityBlockedReason::ModeswitchRequired,
            CapabilityBlockedReason::BleServiceDisabledByPolicy,
            CapabilityBlockedReason::BleServiceStopped,
            CapabilityBlockedReason::BleDriverMissing,
            CapabilityBlockedReason::BleDeviceDisabled,
            CapabilityBlockedReason::BleRadioOff,
            CapabilityBlockedReason::BleNoPeripheralRole,
            CapabilityBlockedReason::BleNoHardware,
            CapabilityBlockedReason::BleUnknown,
        ] {
            texts.push(i18n::capability_blocked_reason_text(reason, locale).to_string());
        }

        let items = vec![
            i18n::guidance_unsupported_os("Windows 10", "x86_64", locale),
            i18n::guidance_win10_upgrade_hint(19045, locale),
            i18n::guidance_tier1_ready("RTL8812BU", "USB\\VID_2357&PID_012E", locale),
            i18n::guidance_tier1_needs_modeswitch("USB\\VID_0BDA&PID_1A2B", locale),
            i18n::guidance_tier1_bringup_incomplete("RTL8912AU", "USB\\VID_0BDA&PID_8912", locale),
            i18n::guidance_tier2_builtin("AX210", "PCI\\VEN_8086&DEV_2725", false, locale),
            i18n::guidance_tier2_builtin("AX210", "PCI\\VEN_8086&DEV_2725", true, locale),
            i18n::guidance_tier2_cataloged_unimplemented(
                "MT7922",
                "PCI\\VEN_14C3&DEV_7922",
                locale,
            ),
            i18n::guidance_tier3_experimental("BE200", "PCI\\VEN_8086&DEV_272B", locale),
            i18n::guidance_adapter_disabled("RTL8812BU", "USB\\VID_2357&PID_012E", locale),
            i18n::guidance_tier4_unsupported(
                "Qualcomm",
                "PCI\\VEN_17CB&DEV_1107",
                UnsupportedReason::QualcommNoUserspaceDriver,
                locale,
            ),
            i18n::guidance_tier4_unsupported(
                "Broadcom",
                "PCI\\VEN_14E4&DEV_43A0",
                UnsupportedReason::BroadcomNoUserspaceDriver,
                locale,
            ),
            i18n::guidance_tier4_unsupported(
                "Legacy",
                "PCI\\VEN_8086&DEV_0888",
                UnsupportedReason::LegacyWifiStandard,
                locale,
            ),
            i18n::guidance_tier4_unsupported(
                "Unknown",
                "USB\\VID_1234&PID_5678",
                UnsupportedReason::UnknownAdapter,
                locale,
            ),
            i18n::guidance_no_wireless_adapter(locale),
            i18n::guidance_ble_radio_off(locale),
            i18n::guidance_ble_peripheral_unsupported(locale),
            i18n::guidance_ble_missing(locale),
            i18n::guidance_ble_service_stopped(locale),
            i18n::guidance_conflicting_virtual_adapters(&["VirtualAdapter".to_string()], locale),
            i18n::guidance_missing_lock_memory(locale),
        ];
        for g in items {
            texts.push(g.what_happened);
            texts.push(g.why);
            texts.push(g.how_to_fix);
        }
    }

    for text in &texts {
        for jargon in &forbidden {
            assert!(
                !text.contains(jargon),
                "user-facing diagnostic copy must not contain internal jargon '{jargon}': {text}"
            );
        }
    }
}
// =============================================================================
// 6. Usability Audit Regression Tests (ID-03, ID-08, ID-12, ID-14, ID-15)
// =============================================================================

#[test]
fn unimplemented_and_bringup_incomplete_adapters_never_report_production_ready() {
    let non_ready_cases = [
        (
            "MediaTek Wi-Fi 6E MT7922",
            "PCI\\VEN_14C3&DEV_7922",
            BusType::Pci,
        ),
        (
            "Realtek 8852BE Wi-Fi 6 PCI-E NIC",
            "PCI\\VEN_10EC&DEV_B852",
            BusType::Pci,
        ),
        (
            "Realtek 8922AE Wi-Fi 7 PCI-E NIC",
            "PCI\\VEN_10EC&DEV_8922",
            BusType::Pci,
        ),
        (
            "TP-Link BE6500UA (RTL8912AU)",
            "USB\\VID_2357&PID_0146",
            BusType::Usb,
        ),
    ];

    for (name, hwid, bus) in non_ready_cases {
        let snap = sample_snapshot(
            "2026-12-07T16:00:00Z",
            22631,
            "23H2",
            vec![sample_adapter(
                name,
                &[hwid],
                bus,
                Some("Vendor"),
                Some("1.0"),
            )],
            "Bluetooth Adapter",
        );
        let report = DiagnosticReport::evaluate(&snap);
        assert_eq!(
            report.verdict,
            OverallVerdict::NeedsCompatibleAdapter,
            "{name} ({hwid}) must not report Ready before full RF bringup"
        );
        assert!(
            !report
                .next_actions
                .contains(&NextAction::EnableBuiltInOnDemand),
            "{name} must not emit EnableBuiltInOnDemand"
        );
        assert!(
            !report
                .next_actions
                .contains(&NextAction::EnableDedicatedUsb),
            "{name} must not emit EnableDedicatedUsb"
        );
        assert!(
            report
                .next_actions
                .contains(&NextAction::AcquireTier1UsbAdapter),
            "{name} should recommend Tier 1 USB"
        );
        assert!(!report.recommended_usb_specs.is_empty());
    }
}

#[test]
fn disabled_adapters_are_excluded_from_ready_verdict_and_own_active_awdl0_is_not_flagged() {
    // ID-14: Device-Manager-disabled RTL8812BU must NOT evaluate as Ready.
    let mut disabled_usb = sample_adapter(
        "TP-Link Archer T3U",
        &["USB\\VID_2357&PID_012D"],
        BusType::Usb,
        Some("Realtek"),
        Some("1030.44.1014.2024"),
    );
    disabled_usb.is_enabled = false;
    let snap = sample_snapshot(
        "2026-12-07T16:00:00Z",
        22631,
        "23H2",
        vec![disabled_usb],
        "Intel Bluetooth",
    );
    let report = DiagnosticReport::evaluate(&snap);
    assert_eq!(report.verdict, OverallVerdict::NeedsCompatibleAdapter);
    assert!(!report
        .next_actions
        .contains(&NextAction::EnableDedicatedUsb));
    let zh = report.guidance(Locale::ZhCn);
    assert!(zh.iter().any(|g| g.what_happened.contains("禁用")));
    let en = report.guidance(Locale::EnUs);
    assert!(en.iter().any(|g| g.what_happened.contains("disabled")));

    // ID-14: JustDrop's own active `awdl0` is NOT flagged while session is active,
    // while stale/inactive `awdl0` or third-party `WinAWDL`/`NekoDrop` ARE flagged.
    assert!(is_justdrop_own_awdl_adapter(
        "awdl0",
        "JustDrop AWDL Tunnel"
    ));
    assert_eq!(
        classify_virtual_adapter_conflict_with_context("awdl0", "JustDrop AWDL Tunnel", true, true),
        None
    );
    assert_eq!(
        classify_virtual_adapter_conflict_with_context(
            "awdl0",
            "Wintun Userspace Tunnel",
            true,
            true
        ),
        None
    );
    assert!(classify_virtual_adapter_conflict_with_context(
        "awdl0",
        "JustDrop AWDL Tunnel",
        true,
        false
    )
    .is_some());
    assert!(classify_virtual_adapter_conflict_with_context(
        "awdl0",
        "JustDrop AWDL Tunnel",
        false,
        true
    )
    .is_some());
    assert!(classify_virtual_adapter_conflict_with_context(
        "WinAWDL",
        "WinAWDL Tunnel",
        true,
        true
    )
    .is_some());

    // ID-14: Conflicting virtual adapter guidance must reference `justdrop restore-wifi`, NEVER `justdrop-cli`.
    for locale in [Locale::ZhCn, Locale::EnUs] {
        let g =
            justdrop_diag::i18n::guidance_conflicting_virtual_adapters(&["awdl0".into()], locale);
        assert!(g.how_to_fix.contains("justdrop restore-wifi"));
        assert!(!g.how_to_fix.contains("justdrop-cli"));
    }

    // ID-12: Lock memory guidance must explain LocalSystem JustDropService and secpol.msc accurately.
    for locale in [Locale::ZhCn, Locale::EnUs] {
        let g = justdrop_diag::i18n::guidance_missing_lock_memory(locale);
        assert!(g.why.contains("LocalSystem"));
        assert!(g.how_to_fix.contains("secpol.msc"));
    }
}

#[test]
fn redaction_handles_spaces_in_windows_usernames_subpaths_and_unquoted_tracing_fields() {
    // Case 1: Username with spaces pre-registered via HostMetadata AND in logs
    let mut session = RedactionSession::new();
    let user_tok = session.redact_user("John Doe");
    assert_eq!(user_tok, "[USER-1]");

    let line1 = r#"2026-12-07T16:00:00Z WARN upload failed path=C:\Users\John Doe\Desktop\salary.xlsx peer=Alex_iPhone file=secret_bonus.pdf"#;
    let scrubbed1 = session.scrub_text(line1);
    for leaked in [
        "John",
        "Doe",
        "Desktop",
        "salary.xlsx",
        "Alex_iPhone",
        "secret_bonus.pdf",
    ] {
        assert!(
            !scrubbed1.contains(leaked),
            "ID-15 leak '{leaked}' in: {scrubbed1}"
        );
    }
    assert!(scrubbed1.contains(r"C:\Users\[USER-1]\[FILE-"));
    assert!(scrubbed1.contains("peer=[PEER-1]"));
    assert!(scrubbed1.contains("file=[FILE-"));

    // Case 2: Unregistered username with spaces + spaces in folder & quoted filename
    let mut session2 = RedactionSession::new();
    let line2 = r#"ERROR open "C:\Users\Jane Mary Smith\My Private Folder\Q4 Salary Report.xlsx" filename=tax_2026.csv peer_name=BobMacBook"#;
    let scrubbed2 = session2.scrub_text(line2);
    for leaked in [
        "Jane",
        "Mary",
        "Smith",
        "My Private Folder",
        "Q4 Salary Report.xlsx",
        "tax_2026.csv",
        "BobMacBook",
    ] {
        assert!(
            !scrubbed2.contains(leaked),
            "ID-15 leak '{leaked}' in: {scrubbed2}"
        );
    }
    assert!(scrubbed2.contains(r#""C:\Users\[USER-1]\[FILE-1]""#));
    assert!(scrubbed2.contains("filename=[FILE-2]"));
    assert!(scrubbed2.contains("peer_name=[PEER-1]"));

    // Case 3: Bare `C:\Users\John Doe` without trailing slash + preserved non-PII Rust path
    let line3 = r#"INFO home=C:\Users\John Doe unchanged_path=justdrop::awdl::dead::beef"#;
    let scrubbed3 = session.scrub_text(line3);
    assert!(!scrubbed3.contains("John"));
    assert!(!scrubbed3.contains("Doe"));
    assert!(scrubbed3.contains(r"home=C:\Users\[USER-1]"));
    assert!(scrubbed3.contains("unchanged_path=justdrop::awdl::dead::beef"));
}

// =============================================================================
// 7. Bluetooth Root-Cause Classification, Capabilities & Verdict Wording
// =============================================================================

#[test]
fn format_ble_no_adapter_error_strips_misleading_success_hresult() {
    assert_eq!(
        format_ble_no_adapter_error(0, "操作成功完成。 (0x00000000)"),
        "no default Bluetooth adapter"
    );
    assert_eq!(
        format_ble_no_adapter_error(0, ""),
        "no default Bluetooth adapter"
    );
    assert_eq!(
        format_ble_no_adapter_error(-2147023838, "The service cannot be started"),
        "no default Bluetooth adapter: The service cannot be started (0x80070422)"
    );
}

#[test]
fn pnp_bluetooth_candidate_matching_filters_virtual_and_prefers_started() {
    // Child / virtual BT endpoints must not count as physical BT controller hardware.
    let virtual_only = vec![BluetoothPnpRawCandidate {
        device_name: Some("Microsoft Bluetooth Enumerator".into()),
        class_guid: Some(format!("{{{BLUETOOTH_CLASS_GUID_STR}}}")),
        hardware_ids: vec![r"BTH\MS_BTHBRB".into()],
        compatible_ids: vec![],
        status_flags: Some(0x0180_200A),
        problem_code: Some(0),
    }];
    assert!(!select_best_bluetooth_pnp_device(&virtual_only).device_present);

    // Driverless USB Bluetooth radio under "Other devices" matches compatible ID `Prot_01`.
    let missing_driver = vec![BluetoothPnpRawCandidate {
        device_name: Some("Generic Bluetooth Radio".into()),
        class_guid: Some("{4d36e97e-e325-11ce-bfc1-08002be10318}".into()),
        hardware_ids: vec![r"USB\VID_0BDA&PID_C821".into()],
        compatible_ids: vec![r"USB\Class_E0&SubClass_01&Prot_01".into()],
        status_flags: Some(0x0180_2400),
        problem_code: Some(28),
    }];
    let missing_res = select_best_bluetooth_pnp_device(&missing_driver);
    assert!(missing_res.device_present);
    assert!(missing_res.is_driver_missing);
    assert!(!missing_res.is_disabled);
    assert_eq!(missing_res.problem_code, Some(28));

    // When both a disabled adapter (code 22) and a working USB BT radio exist, prefer started one.
    let mixed = vec![
        BluetoothPnpRawCandidate {
            device_name: Some("Intel(R) Wireless Bluetooth(R)".into()),
            class_guid: Some(format!("{{{BLUETOOTH_CLASS_GUID_STR}}}")),
            hardware_ids: vec![r"USB\VID_8087&PID_0029".into()],
            compatible_ids: vec![],
            status_flags: Some(0x0180_2400),
            problem_code: Some(22),
        },
        BluetoothPnpRawCandidate {
            device_name: Some("TP-Link UB500".into()),
            class_guid: Some(format!("{{{BLUETOOTH_CLASS_GUID_STR}}}")),
            hardware_ids: vec![r"USB\VID_2357&PID_0604".into()],
            compatible_ids: vec![],
            status_flags: Some(0x0180_200A),
            problem_code: Some(0),
        },
    ];
    let mixed_res = select_best_bluetooth_pnp_device(&mixed);
    assert!(mixed_res.device_present);
    assert!(mixed_res.is_started);
    assert!(!mixed_res.is_disabled);
    assert_eq!(mixed_res.device_name.as_deref(), Some("TP-Link UB500"));
}

#[test]
fn ble_root_cause_classification_covers_all_nine_variants_and_single_guidance() {
    let base_ble = BleCapabilities {
        adapter_present: false,
        adapter_name: None,
        is_low_energy_supported: false,
        is_peripheral_role_supported: false,
        is_advertisement_offload_supported: false,
        is_radio_on: false,
        bluetooth_service_running: Some(false),
        bluetooth_service_start_type: Some(BluetoothServiceStartType::Manual),
        bluetooth_service_state: Some("stopped".into()),
        pnp_device: Some(BluetoothPnpStatus {
            device_present: true,
            device_name: Some("Intel(R) Wireless Bluetooth(R)".into()),
            status_flags: Some(0x0180_200A),
            problem_code: Some(0),
            is_started: true,
            is_disabled: false,
            is_driver_missing: false,
        }),
        radio_state: None,
        root_cause: None,
        probe_error: Some("no default Bluetooth adapter".into()),
    };

    let cases: Vec<(BleCapabilities, BleRootCause, GuidanceCode)> = vec![
        // 1. Service disabled by admin policy
        (
            BleCapabilities {
                bluetooth_service_start_type: Some(BluetoothServiceStartType::Disabled),
                ..base_ble.clone()
            },
            BleRootCause::ServiceDisabledByPolicy,
            GuidanceCode::BleServiceDisabledByPolicy,
        ),
        // 2. Hardware present + driver OK, bthserv stopped
        (
            base_ble.clone(),
            BleRootCause::ServiceStopped,
            GuidanceCode::BleServiceStopped,
        ),
        // 3. Hardware present with missing driver (Code 28) takes precedence over stopped bthserv
        (
            BleCapabilities {
                pnp_device: Some(BluetoothPnpStatus {
                    device_present: true,
                    device_name: Some("USB Bluetooth Radio".into()),
                    status_flags: Some(0x0180_2400),
                    problem_code: Some(28),
                    is_started: false,
                    is_disabled: false,
                    is_driver_missing: true,
                }),
                ..base_ble.clone()
            },
            BleRootCause::DriverMissing,
            GuidanceCode::BleDriverMissing,
        ),
        // 4. Hardware disabled in Device Manager (Code 22) takes precedence over stopped bthserv
        (
            BleCapabilities {
                pnp_device: Some(BluetoothPnpStatus {
                    device_present: true,
                    device_name: Some("Intel(R) Wireless Bluetooth(R)".into()),
                    status_flags: Some(0x0180_2400),
                    problem_code: Some(22),
                    is_started: false,
                    is_disabled: true,
                    is_driver_missing: false,
                }),
                ..base_ble.clone()
            },
            BleRootCause::DeviceDisabled,
            GuidanceCode::BleDeviceDisabled,
        ),
        // 5. Radio off (both when GetDefaultAsync returns off radio or GetRadiosAsync fallback catches off)
        (
            BleCapabilities {
                bluetooth_service_running: Some(true),
                bluetooth_service_state: Some("running".into()),
                radio_state: Some("off".into()),
                ..base_ble.clone()
            },
            BleRootCause::RadioOff,
            GuidanceCode::BleRadioOff,
        ),
        // 6. Legacy BT dongle lacking Peripheral role
        (
            BleCapabilities {
                adapter_present: true,
                is_low_energy_supported: true,
                is_peripheral_role_supported: false,
                is_radio_on: true,
                bluetooth_service_running: Some(true),
                bluetooth_service_start_type: Some(BluetoothServiceStartType::Auto),
                bluetooth_service_state: Some("running".into()),
                radio_state: Some("on".into()),
                probe_error: None,
                ..base_ble.clone()
            },
            BleRootCause::NoPeripheralRole,
            GuidanceCode::BlePeripheralUnsupported,
        ),
        // 7. No Bluetooth hardware on PC even if bthserv is Stopped/Manual
        (
            BleCapabilities {
                pnp_device: Some(BluetoothPnpStatus::default()),
                ..base_ble.clone()
            },
            BleRootCause::NoHardware,
            GuidanceCode::BleAdapterMissing,
        ),
        // 8. PnP present + bthserv running, but WinRT returned no adapter and radio_state is unknown
        (
            BleCapabilities {
                bluetooth_service_running: Some(true),
                bluetooth_service_state: Some("running".into()),
                probe_error: Some("WinRT BluetoothAdapter unavailable: RPC error".into()),
                ..base_ble
            },
            BleRootCause::Unknown,
            GuidanceCode::BleStatusUnknown,
        ),
    ];

    // 9. Ready baseline
    let mut ready_probe = MockProbe::tier1_ready();
    let ready_report = run_diagnostics(&ready_probe).unwrap();
    assert_eq!(ready_report.ble_root_cause, BleRootCause::Ok);
    assert!(ready_report.capabilities.can_receive);
    assert!(ready_report.capabilities.can_send);
    assert!(ready_report
        .guidance(Locale::ZhCn)
        .iter()
        .all(|g| !matches!(
            g.code,
            GuidanceCode::BleRadioOff
                | GuidanceCode::BlePeripheralUnsupported
                | GuidanceCode::BleAdapterMissing
                | GuidanceCode::BleServiceStopped
                | GuidanceCode::BleServiceDisabledByPolicy
                | GuidanceCode::BleDriverMissing
                | GuidanceCode::BleDeviceDisabled
                | GuidanceCode::BleStatusUnknown
        )));

    let ble_guidance_codes = |report: &DiagnosticReport, locale: Locale| -> Vec<GuidanceCode> {
        report
            .guidance(locale)
            .into_iter()
            .filter(|g| {
                matches!(
                    g.code,
                    GuidanceCode::BleRadioOff
                        | GuidanceCode::BlePeripheralUnsupported
                        | GuidanceCode::BleAdapterMissing
                        | GuidanceCode::BleServiceStopped
                        | GuidanceCode::BleServiceDisabledByPolicy
                        | GuidanceCode::BleDriverMissing
                        | GuidanceCode::BleDeviceDisabled
                        | GuidanceCode::BleStatusUnknown
                )
            })
            .map(|g| g.code)
            .collect()
    };

    for (ble_case, expected_cause, expected_code) in cases {
        assert_eq!(ble_case.classify_root_cause(), expected_cause);
        ready_probe.snapshot_mut().ble = ble_case;
        let report = run_diagnostics(&ready_probe).unwrap();
        assert_eq!(report.verdict, OverallVerdict::ReceiveOnly);
        assert_eq!(report.ble_root_cause, expected_cause);
        assert!(report.capabilities.can_receive);
        assert!(!report.capabilities.can_send);
        assert_eq!(
            ble_guidance_codes(&report, Locale::ZhCn),
            vec![expected_code],
            "must emit exactly ONE BLE guidance item for {expected_cause:?}"
        );
        assert_eq!(
            ble_guidance_codes(&report, Locale::EnUs),
            vec![expected_code],
            "must emit exactly ONE English BLE guidance item for {expected_cause:?}"
        );
        if expected_cause == BleRootCause::ServiceStopped {
            assert!(report
                .next_actions
                .contains(&NextAction::StartBluetoothService));
        }
        if expected_cause == BleRootCause::RadioOff {
            assert!(report.next_actions.contains(&NextAction::TurnOnBluetooth));
        }
    }
}

#[test]
fn real_world_office_pc_rtl8821ae_no_bluetooth_hardware_regression() {
    // Reproduces the exact real-world Windows 10 22H2 + Realtek RTL8821AE + no BT desktop:
    // Windows sets bthserv=Manual/Stopped and SetupAPI finds 0 BT hardware devices.
    let mut snap = sample_snapshot(
        "2026-12-08T00:00:00Z",
        19045,
        "22H2",
        vec![sample_adapter(
            "Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC",
            &["PCI\\VEN_10EC&DEV_8821"],
            BusType::Pci,
            Some("Realtek Semiconductor Corp."),
            Some("2024.0.10.221"),
        )],
        "unused",
    );
    snap.ble = BleCapabilities {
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
        probe_error: Some(format_ble_no_adapter_error(
            0,
            "操作成功完成。 (0x00000000)",
        )),
    };

    // Default (experimental Tier 3 off):
    let default_report = DiagnosticReport::evaluate(&snap);
    assert_eq!(
        default_report.verdict,
        OverallVerdict::ExperimentalAvailable
    );
    assert_eq!(default_report.ble_root_cause, BleRootCause::NoHardware);
    assert!(!default_report.capabilities.can_receive);
    assert!(!default_report.capabilities.can_send);
    assert_eq!(
        default_report.capabilities.receive_blocked_reason,
        Some(CapabilityBlockedReason::ExperimentalOptInRequired)
    );
    assert_eq!(
        default_report.capabilities.send_blocked_reason,
        Some(CapabilityBlockedReason::BleNoHardware)
    );
    assert_eq!(
        default_report.ble.probe_error.as_deref(),
        Some("no default Bluetooth adapter")
    );
    let zh_items = default_report.guidance(Locale::ZhCn);
    let ble_items: Vec<_> = zh_items
        .iter()
        .filter(|g| {
            matches!(
                g.code,
                GuidanceCode::BleAdapterMissing | GuidanceCode::BleServiceStopped
            )
        })
        .collect();
    assert_eq!(ble_items.len(), 1);
    assert_eq!(ble_items[0].code, GuidanceCode::BleAdapterMissing);
    // Must NOT falsely promise "当前仍可正常接收" before experimental opt-in is enabled.
    assert!(!ble_items[0].what_happened.contains("当前仍可正常接收"));

    // Opt-in enabled (allow_experimental_tier3 = true):
    let optin_report =
        DiagnosticReport::evaluate_with_options(&snap, EvalOptions::with_experimental());
    assert_eq!(optin_report.verdict, OverallVerdict::ReceiveOnly);
    assert_eq!(optin_report.ble_root_cause, BleRootCause::NoHardware);
    assert!(optin_report.capabilities.can_receive);
    assert!(!optin_report.capabilities.can_send);
    assert_eq!(optin_report.capabilities.receive_blocked_reason, None);
    assert_eq!(
        optin_report.capabilities.send_blocked_reason,
        Some(CapabilityBlockedReason::BleNoHardware)
    );
    let redacted = redact_report(&optin_report, Locale::ZhCn);
    let md = redacted.to_markdown(Locale::ZhCn);
    let cap_pos = md
        .find("✅ 接收文件：可用")
        .expect("capability summary must appear in Markdown");
    let adapter_pos = md.find("## 无线网卡清单").unwrap();
    assert!(
        cap_pos < adapter_pos,
        "capability summary must appear at the very top before adapter table:\n{md}"
    );
}

#[test]
fn legacy_diagnostic_json_without_new_fields_deserializes_cleanly() {
    let legacy_ble = r#"{
        "adapter_present": false,
        "is_low_energy_supported": false,
        "is_peripheral_role_supported": false,
        "is_advertisement_offload_supported": false,
        "is_radio_on": false,
        "bluetooth_service_running": false,
        "probe_error": "no default Bluetooth adapter"
    }"#;
    let parsed_ble: BleCapabilities = serde_json::from_str(legacy_ble).unwrap();
    assert!(parsed_ble.pnp_device.is_none());
    assert!(parsed_ble.bluetooth_service_start_type.is_none());
    assert!(parsed_ble.root_cause.is_none());
    assert_eq!(
        parsed_ble.classify_root_cause(),
        BleRootCause::ServiceStopped
    );
}
