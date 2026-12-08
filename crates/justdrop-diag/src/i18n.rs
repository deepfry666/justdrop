use crate::database::{
    recommended_tier1_usb_specs, MilestoneStage, RadioMode, SupportTier, UnsupportedReason,
};
use crate::probe::BleRootCause;
use crate::report::{
    CapabilityBlockedReason, GuidanceCode, GuidanceItem, NextAction, OverallVerdict, Severity,
    TransferCapabilities,
};
use serde::{Deserialize, Serialize};

/// Supported UI and diagnostic report languages (`docs/UI_DESIGN.md` §3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Locale {
    #[serde(rename = "zh-CN")]
    #[default]
    ZhCn,
    #[serde(rename = "en-US")]
    EnUs,
}

impl Locale {
    /// Parse a BCP-47 / language prefix string into a supported [`Locale`].
    pub fn parse(input: &str) -> Self {
        let lower = input.trim().to_ascii_lowercase();
        if lower.starts_with("en") {
            Self::EnUs
        } else {
            Self::ZhCn
        }
    }

    /// Canonical BCP-47 language tag.
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::EnUs => "en-US",
        }
    }
}

/// Localized hardware compatibility level label.
pub const fn tier_label(tier: SupportTier, locale: Locale) -> &'static str {
    match (tier, locale) {
        (SupportTier::Tier1, Locale::ZhCn) => "推荐 · 独立 USB 无线网卡",
        (SupportTier::Tier1, Locale::EnUs) => "Recommended (Dedicated USB Adapter)",
        (SupportTier::Tier2, Locale::ZhCn) => "内置网卡 · 按需切换",
        (SupportTier::Tier2, Locale::EnUs) => "Built-in Adapter (On-Demand)",
        (SupportTier::Tier3, Locale::ZhCn) => "实验性支持",
        (SupportTier::Tier3, Locale::EnUs) => "Experimental Support",
        (SupportTier::Tier4, Locale::ZhCn) => "暂不支持",
        (SupportTier::Tier4, Locale::EnUs) => "Unsupported",
    }
}

/// Localized recommended radio operating mode label.
pub const fn radio_mode_label(mode: RadioMode, locale: Locale) -> &'static str {
    match (mode, locale) {
        (RadioMode::DedicatedUsb, Locale::ZhCn) => "独立 USB 网卡（不影响现有 Wi-Fi）",
        (RadioMode::DedicatedUsb, Locale::EnUs) => {
            "Dedicated USB Adapter (Zero Wi-Fi Interruption)"
        }
        (RadioMode::BuiltInOnDemand, Locale::ZhCn) => "内置网卡按需使用（停用后自动恢复 Wi-Fi）",
        (RadioMode::BuiltInOnDemand, Locale::EnUs) => {
            "Built-in On-Demand Mode (Auto-Restores Wi-Fi)"
        }
        (RadioMode::ExperimentalBuiltIn, Locale::ZhCn) => "实验性内置网卡模式（需手动开启）",
        (RadioMode::ExperimentalBuiltIn, Locale::EnUs) => {
            "Experimental Built-in Mode (Manual Opt-in)"
        }
        (RadioMode::Unsupported, Locale::ZhCn) => "不可用",
        (RadioMode::Unsupported, Locale::EnUs) => "Unavailable",
    }
}

/// Localized support status label.
pub const fn milestone_label(stage: MilestoneStage, locale: Locale) -> &'static str {
    match (stage, locale) {
        (MilestoneStage::M1, Locale::ZhCn) => "即插即用",
        (MilestoneStage::M1, Locale::EnUs) => "Plug and Play",
        (MilestoneStage::M3, Locale::ZhCn) => "支持按需使用",
        (MilestoneStage::M3, Locale::EnUs) => "On-Demand Supported",
        (MilestoneStage::M3Plus, Locale::ZhCn) => "实验性支持",
        (MilestoneStage::M3Plus, Locale::EnUs) => "Experimental",
        (MilestoneStage::None, Locale::ZhCn) => "暂不支持",
        (MilestoneStage::None, Locale::EnUs) => "Not Supported",
    }
}

/// Localized overall verdict badge.
pub const fn verdict_badge(verdict: OverallVerdict, locale: Locale) -> &'static str {
    match (verdict, locale) {
        (OverallVerdict::Ready, Locale::ZhCn) => "完全就绪",
        (OverallVerdict::Ready, Locale::EnUs) => "Ready",
        (OverallVerdict::ReceiveOnly, Locale::ZhCn) => "仅可接收（蓝牙不可用）",
        (OverallVerdict::ReceiveOnly, Locale::EnUs) => "Receive Only (Bluetooth Unavailable)",
        (OverallVerdict::ExperimentalAvailable, Locale::ZhCn) => "可手动开启实验性支持",
        (OverallVerdict::ExperimentalAvailable, Locale::EnUs) => {
            "Experimental Support Available (Opt-In)"
        }
        (OverallVerdict::NeedsCompatibleAdapter, Locale::ZhCn) => "需要兼容无线网卡",
        (OverallVerdict::NeedsCompatibleAdapter, Locale::EnUs) => {
            "Compatible Wireless Adapter Required"
        }
        (OverallVerdict::UnsupportedOs, Locale::ZhCn) => "操作系统版本过低",
        (OverallVerdict::UnsupportedOs, Locale::EnUs) => "Unsupported Operating System",
    }
}

/// Localized label for a recommended next action button.
pub const fn next_action_label(action: NextAction, locale: Locale) -> &'static str {
    match (action, locale) {
        (NextAction::EnableDedicatedUsb, Locale::ZhCn) => "使用独立 USB 网卡（不断网）",
        (NextAction::EnableDedicatedUsb, Locale::EnUs) => {
            "Use Dedicated USB Adapter (Zero Wi-Fi Interruption)"
        }
        (NextAction::SwitchUsbAdapterMode, Locale::ZhCn) => "切换 USB 网卡工作模式（退出虚拟光盘）",
        (NextAction::SwitchUsbAdapterMode, Locale::EnUs) => {
            "Switch USB Adapter Out of Virtual CD-ROM Mode"
        }
        (NextAction::EnableBuiltInOnDemand, Locale::ZhCn) => {
            "使用内置无线网卡（停用后自动恢复 Wi-Fi）"
        }
        (NextAction::EnableBuiltInOnDemand, Locale::EnUs) => {
            "Use Built-in Wi-Fi Adapter (Auto-Restores Wi-Fi)"
        }
        (NextAction::EnableExperimentalBuiltIn, Locale::ZhCn) => "在设置中开启实验性网卡支持",
        (NextAction::EnableExperimentalBuiltIn, Locale::EnUs) => {
            "Enable Experimental Adapter Support in Settings"
        }
        (NextAction::TurnOnBluetooth, Locale::ZhCn) => "打开蓝牙以启用发送功能",
        (NextAction::TurnOnBluetooth, Locale::EnUs) => "Turn On Bluetooth to Enable Sending",
        (NextAction::StartBluetoothService, Locale::ZhCn) => "启动蓝牙服务",
        (NextAction::StartBluetoothService, Locale::EnUs) => "Start Bluetooth Service",
        (NextAction::CleanConflictingVirtualAdapters, Locale::ZhCn) => "清理冲突的残留虚拟网卡",
        (NextAction::CleanConflictingVirtualAdapters, Locale::EnUs) => {
            "Clean Up Conflicting Virtual Network Adapters"
        }
        (NextAction::AcquireTier1UsbAdapter, Locale::ZhCn) => "查看推荐的独立 USB 无线网卡参考规格",
        (NextAction::AcquireTier1UsbAdapter, Locale::EnUs) => {
            "View Recommended Dedicated USB Adapter Specs"
        }
        (NextAction::UpgradeWindows, Locale::ZhCn) => {
            "升级至 Windows 10 (2004+) 或 Windows 11 64 位"
        }
        (NextAction::UpgradeWindows, Locale::EnUs) => {
            "Upgrade to 64-bit Windows 10 (2004+) or Windows 11"
        }
    }
}

/// Plain-language localized label describing a diagnosed Bluetooth root cause.
pub const fn ble_root_cause_label(cause: BleRootCause, locale: Locale) -> &'static str {
    match (cause, locale) {
        (BleRootCause::Ok, Locale::ZhCn) => "蓝牙已就绪（可正常发送与唤醒附近设备）",
        (BleRootCause::Ok, Locale::EnUs) => "Ready (Sending & Nearby Discovery Supported)",
        (BleRootCause::ServiceDisabledByPolicy, Locale::ZhCn) => "蓝牙支持服务已被系统策略禁用",
        (BleRootCause::ServiceDisabledByPolicy, Locale::EnUs) => {
            "Bluetooth Service Disabled by System Policy"
        }
        (BleRootCause::ServiceStopped, Locale::ZhCn) => "蓝牙支持服务未运行",
        (BleRootCause::ServiceStopped, Locale::EnUs) => "Bluetooth Service Stopped",
        (BleRootCause::DriverMissing, Locale::ZhCn) => "蓝牙驱动未安装或异常",
        (BleRootCause::DriverMissing, Locale::EnUs) => "Bluetooth Driver Missing or Failed",
        (BleRootCause::DeviceDisabled, Locale::ZhCn) => "蓝牙设备在设备管理器中已禁用",
        (BleRootCause::DeviceDisabled, Locale::EnUs) => "Bluetooth Disabled in Device Manager",
        (BleRootCause::RadioOff, Locale::ZhCn) => "蓝牙开关已关闭",
        (BleRootCause::RadioOff, Locale::EnUs) => "Bluetooth Is Turned Off",
        (BleRootCause::NoPeripheralRole, Locale::ZhCn) => "当前蓝牙硬件不支持发起唤醒广播",
        (BleRootCause::NoPeripheralRole, Locale::EnUs) => {
            "Bluetooth Hardware Does Not Support Broadcast Discovery"
        }
        (BleRootCause::NoHardware, Locale::ZhCn) => "未检测到蓝牙硬件",
        (BleRootCause::NoHardware, Locale::EnUs) => "No Bluetooth Hardware Detected",
        (BleRootCause::Unknown, Locale::ZhCn) => "未能确认蓝牙可用状态",
        (BleRootCause::Unknown, Locale::EnUs) => "Bluetooth Status Unknown",
    }
}

/// Plain-language localized explanation when receive or send capability is blocked.
pub const fn capability_blocked_reason_text(
    reason: CapabilityBlockedReason,
    locale: Locale,
) -> &'static str {
    match (reason, locale) {
        (CapabilityBlockedReason::UnsupportedOs, Locale::ZhCn) => {
            "系统版本低于 Windows 10 (2004) 64 位要求"
        }
        (CapabilityBlockedReason::UnsupportedOs, Locale::EnUs) => {
            "Requires 64-bit Windows 10 (2004) or later"
        }
        (CapabilityBlockedReason::NoCompatibleWifiAdapter, Locale::ZhCn) => {
            "当前缺少可用的兼容无线网卡，可接入推荐 USB 无线网卡"
        }
        (CapabilityBlockedReason::NoCompatibleWifiAdapter, Locale::EnUs) => {
            "No compatible wireless adapter ready; plug in a recommended USB adapter"
        }
        (CapabilityBlockedReason::ExperimentalOptInRequired, Locale::ZhCn) => {
            "需在「设置 → 高级」开启实验性支持，或接入独立 USB 网卡"
        }
        (CapabilityBlockedReason::ExperimentalOptInRequired, Locale::EnUs) => {
            "Enable experimental adapter support in Settings → Advanced, or plug in a USB adapter"
        }
        (CapabilityBlockedReason::ModeswitchRequired, Locale::ZhCn) => {
            "USB 无线网卡正处于虚拟驱动光盘模式，需切换后使用"
        }
        (CapabilityBlockedReason::ModeswitchRequired, Locale::EnUs) => {
            "USB wireless adapter is in virtual driver CD-ROM mode; switch modes first"
        }
        (CapabilityBlockedReason::BleServiceDisabledByPolicy, Locale::ZhCn) => {
            "Windows 蓝牙支持服务被系统策略设为禁用"
        }
        (CapabilityBlockedReason::BleServiceDisabledByPolicy, Locale::EnUs) => {
            "Windows Bluetooth Support Service is disabled by system policy"
        }
        (CapabilityBlockedReason::BleServiceStopped, Locale::ZhCn) => {
            "Windows 蓝牙支持服务未启动，可点击下方按钮尝试启动"
        }
        (CapabilityBlockedReason::BleServiceStopped, Locale::EnUs) => {
            "Windows Bluetooth Support Service is stopped; start it below to send"
        }
        (CapabilityBlockedReason::BleDriverMissing, Locale::ZhCn) => {
            "检测到蓝牙硬件，但驱动程序未安装或未能正常启动"
        }
        (CapabilityBlockedReason::BleDriverMissing, Locale::EnUs) => {
            "Bluetooth hardware was detected, but its driver is missing or failed to start"
        }
        (CapabilityBlockedReason::BleDeviceDisabled, Locale::ZhCn) => {
            "蓝牙硬件已在设备管理器中被禁用"
        }
        (CapabilityBlockedReason::BleDeviceDisabled, Locale::EnUs) => {
            "Bluetooth hardware is disabled in Device Manager"
        }
        (CapabilityBlockedReason::BleRadioOff, Locale::ZhCn) => "本机蓝牙开关当前已关闭",
        (CapabilityBlockedReason::BleRadioOff, Locale::EnUs) => "Bluetooth switch is turned off",
        (CapabilityBlockedReason::BleNoPeripheralRole, Locale::ZhCn) => {
            "当前蓝牙硬件不支持发起设备发现与唤醒（可换用蓝牙 5.0+ USB 适配器）"
        }
        (CapabilityBlockedReason::BleNoPeripheralRole, Locale::EnUs) => {
            "Current Bluetooth hardware cannot broadcast discovery signals (use a Bluetooth 5.0+ USB adapter)"
        }
        (CapabilityBlockedReason::BleNoHardware, Locale::ZhCn) => {
            "这台电脑未检测到蓝牙硬件（如需发送，可插上蓝牙 5.0+ USB 适配器）"
        }
        (CapabilityBlockedReason::BleNoHardware, Locale::EnUs) => {
            "No Bluetooth hardware detected (plug in a Bluetooth 5.0+ USB adapter to send)"
        }
        (CapabilityBlockedReason::BleUnknown, Locale::ZhCn) => {
            "无法确认蓝牙状态，请检查 Windows 蓝牙设置"
        }
        (CapabilityBlockedReason::BleUnknown, Locale::EnUs) => {
            "Could not verify Bluetooth status; check Windows Bluetooth settings"
        }
    }
}

/// Format plain-language `(receive_line, send_line)` summary strings for top-level CLI/Markdown views.
pub fn format_capabilities_summary_lines(
    caps: &TransferCapabilities,
    locale: Locale,
) -> (String, String) {
    let receive_line = match (caps.can_receive, caps.receive_blocked_reason, locale) {
        (true, _, Locale::ZhCn) => "✅ 接收文件：可用".to_string(),
        (true, _, Locale::EnUs) => "✅ Receive: Available".to_string(),
        (false, Some(reason), Locale::ZhCn) => format!(
            "❌ 接收文件：不可用（{}）",
            capability_blocked_reason_text(reason, locale)
        ),
        (false, Some(reason), Locale::EnUs) => format!(
            "❌ Receive: Unavailable ({})",
            capability_blocked_reason_text(reason, locale)
        ),
        (false, None, Locale::ZhCn) => "❌ 接收文件：不可用".to_string(),
        (false, None, Locale::EnUs) => "❌ Receive: Unavailable".to_string(),
    };

    let send_line = match (caps.can_send, caps.send_blocked_reason, locale) {
        (true, _, Locale::ZhCn) => "✅ 发送文件：可用".to_string(),
        (true, _, Locale::EnUs) => "✅ Send: Available".to_string(),
        (false, Some(reason), Locale::ZhCn) => format!(
            "❌ 发送文件：不可用（{}）",
            capability_blocked_reason_text(reason, locale)
        ),
        (false, Some(reason), Locale::EnUs) => format!(
            "❌ Send: Unavailable ({})",
            capability_blocked_reason_text(reason, locale)
        ),
        (false, None, Locale::ZhCn) => "❌ 发送文件：不可用".to_string(),
        (false, None, Locale::EnUs) => "❌ Send: Unavailable".to_string(),
    };

    (receive_line, send_line)
}

/// Format plain-language recommended USB adapter summary without dumping raw VID/PID lists.
pub fn format_tier1_usb_specs_text(locale: Locale) -> String {
    let mut parts = Vec::new();
    for spec in recommended_tier1_usb_specs() {
        let models = spec.example_models.join(" / ");
        match locale {
            Locale::ZhCn => parts.push(format!(
                "{}（{}；常见型号如 {}）",
                spec.chipset, spec.wifi_generation, models
            )),
            Locale::EnUs => parts.push(format!(
                "{} ({}; example models: {})",
                spec.chipset, spec.wifi_generation, models
            )),
        }
    }
    match locale {
        Locale::ZhCn => parts.join("；或 "),
        Locale::EnUs => parts.join("; or "),
    }
}

/// Build a localized 3-part guidance item ("what happened + why + how to fix").
pub fn guidance_unsupported_os(os_desc: &str, arch: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::UnsupportedOs,
            severity: Severity::Error,
            what_happened: format!("当前系统（{os_desc} / {arch}）低于 JustDrop 的最低运行要求。"),
            why: "JustDrop 需要 64 位 Windows 10 2004 (Build 19041) 或更高版本才能驱动无线直连与蓝牙唤醒功能。".into(),
            how_to_fix: "请将系统更新至 64 位 Windows 10 2004 或更高版本，推荐使用 Windows 11 22H2 及以上版本以获得完整外观与右键菜单体验。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::UnsupportedOs,
            severity: Severity::Error,
            what_happened: format!("Your current OS ({os_desc} / {arch}) does not meet JustDrop's minimum requirements."),
            why: "JustDrop requires 64-bit Windows 10 2004 (Build 19041) or later for direct wireless transfers and Bluetooth wake-up.".into(),
            how_to_fix: "Update to 64-bit Windows 10 2004+ or Windows 11 (22H2+ recommended for the full native visual and Explorer context menu experience).".into(),
        },
    }
}

pub fn guidance_win10_upgrade_hint(build: u32, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Win10LegacyUiNotice,
            severity: Severity::Info,
            what_happened: format!("当前运行在受支持的 Windows 10（Build {build}）上。"),
            why: "隔空投送文件收发功能完全可用，但半透明窗口背景与新版一级右键菜单仅在 Windows 11 22H2 及以上版本提供。".into(),
            how_to_fix: "无需任何更改即可正常收发文件；如需更完整的原生界面体验，可按需升级至 Windows 11 22H2 及以上版本。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Win10LegacyUiNotice,
            severity: Severity::Info,
            what_happened: format!("Running on supported Windows 10 (Build {build})."),
            why: "AirDrop file transfers work fully here, while Mica translucency and the top-level modern Explorer menu require Windows 11 22H2+.".into(),
            how_to_fix: "No action needed to send or receive files; optionally upgrade to Windows 11 22H2+ for the full native UI experience.".into(),
        },
    }
}

pub fn guidance_tier1_ready(chipset: &str, _hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier1DedicatedUsbReady,
            severity: Severity::Info,
            what_happened: format!("已检测到推荐的独立 USB 无线网卡：{chipset}。"),
            why: "该 USB 无线网卡专用于隔空投送直连，不会占用电脑原有的 Wi-Fi 连接，可边上网边高速收发文件。".into(),
            how_to_fix: "直接点击「开启隔空投送」即可开始使用。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier1DedicatedUsbReady,
            severity: Severity::Info,
            what_happened: format!("Detected a recommended dedicated USB wireless adapter: {chipset}."),
            why: "This USB adapter handles AirDrop direct transfers independently without interrupting your existing Wi-Fi connection.".into(),
            how_to_fix: "Click \"Enable AirDrop\" to start sending and receiving files right away.".into(),
        },
    }
}

pub fn guidance_tier1_needs_modeswitch(_hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier1NeedsModeSwitch,
            severity: Severity::Warning,
            what_happened: "检测到兼容 USB 无线网卡当前处于「虚拟驱动光盘」模式。".into(),
            why: "部分 USB 无线网卡首次插入电脑时会先显示为自带驱动的虚拟光盘，弹出光盘后才会切换为正常无线网卡。".into(),
            how_to_fix: "请在「此电脑」中右键弹出该虚拟光盘，或点击切模按钮完成切换，然后重新检测。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier1NeedsModeSwitch,
            severity: Severity::Warning,
            what_happened: "Detected a compatible USB wireless adapter currently in virtual driver CD-ROM mode.".into(),
            why: "Some USB wireless adapters initially appear as a built-in driver disc until switched into normal Wi-Fi adapter mode.".into(),
            how_to_fix: "Eject the virtual driver disc in File Explorer or run JustDrop's USB mode switch, then re-run hardware detection.".into(),
        },
    }
}

pub fn guidance_tier1_bringup_incomplete(
    chipset: &str,
    _hwid: &str,
    locale: Locale,
) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("检测到 USB 无线网卡 {chipset}，但该型号的稳定性调优尚未完成。"),
            why: "为确保日常传文件稳定不断线，默认不会将尚未完成全部测试验证的型号直接启用。".into(),
            how_to_fix: format!("如需立即获得稳定、不断网的体验，推荐更换即插即用的独立 USB 无线网卡：{specs}。"),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("Detected USB wireless adapter {chipset}, whose compatibility tuning is not yet complete."),
            why: "To keep daily transfers reliable, adapters still undergoing full validation are not enabled by default.".into(),
            how_to_fix: format!("For a reliable, uninterrupted experience today, use a recommended plug-and-play USB wireless adapter: {specs}."),
        },
    }
}

pub fn guidance_tier2_cataloged_unimplemented(
    chipset: &str,
    _hwid: &str,
    locale: Locale,
) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier2BuiltInOnDemand,
            severity: Severity::Warning,
            what_happened: format!("检测到内置无线网卡 {chipset}，但该型号的直连适配尚未完成。"),
            why: "当前版本的内置无线直连仅支持部分已验证完成的无线芯片；若强行启用未完成适配的型号会导致断网且无法传输，因此已自动跳过。".into(),
            how_to_fix: format!("无需拆机更换内置网卡，建议直接接入即插即用的独立 USB 无线网卡（完全不影响原有 Wi-Fi）：{specs}。"),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier2BuiltInOnDemand,
            severity: Severity::Warning,
            what_happened: format!("Detected built-in wireless adapter {chipset}, which is not yet supported for direct wireless transfers."),
            why: "Direct wireless takeover currently supports only validated built-in adapters; enabling unverified adapters would drop Wi-Fi without working transfers.".into(),
            how_to_fix: format!("No hardware replacement needed—simply plug in a recommended dedicated USB wireless adapter (keeps your existing Wi-Fi uninterrupted): {specs}."),
        },
    }
}

pub fn guidance_adapter_disabled(chipset: &str, _hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Warning,
            what_happened: format!("检测到兼容无线网卡 {chipset}，但该设备在 Windows 设备管理器中已被禁用。"),
            why: "处于禁用状态或存在设备错误的无线网卡无法建立无线直连。".into(),
            how_to_fix: "请打开 Windows「设备管理器 → 网络适配器 / 通用串行总线设备」，右键启用该无线网卡后重新运行检测。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Warning,
            what_happened: format!("Detected compatible wireless adapter {chipset}, but it is currently disabled in Windows Device Manager."),
            why: "Disabled or errored wireless adapters cannot establish direct wireless transfers.".into(),
            how_to_fix: "Open Windows Device Manager, re-enable the adapter, and re-run hardware detection.".into(),
        },
    }
}

pub fn guidance_tier2_builtin(
    chipset: &str,
    _hwid: &str,
    m1_strict: bool,
    locale: Locale,
) -> GuidanceItem {
    match locale {
        Locale::ZhCn => {
            let how = if m1_strict {
                format!(
                    "当前配置为仅使用独立 USB 网卡：如需边上网边传文件，可插入推荐的独立 USB 无线网卡（{}）；或开启内置网卡按需使用。",
                    format_tier1_usb_specs_text(locale)
                )
            } else {
                "点击授权即可使用内置无线网卡；若希望传输期间本机 Wi-Fi 完全不断网，也可以随时插上一块独立 USB 无线网卡。".into()
            };
            GuidanceItem {
                code: GuidanceCode::Tier2BuiltInOnDemand,
                severity: if m1_strict { Severity::Warning } else { Severity::Info },
                what_happened: format!("已检测到支持的内置无线网卡：{chipset}。"),
                why: "开启隔空投送时将临时借用内置无线网卡进行直连传输（此时原 Wi-Fi 会短暂暂停），关闭或闲置后会自动恢复原 Wi-Fi 连接。".into(),
                how_to_fix: how,
            }
        }
        Locale::EnUs => {
            let how = if m1_strict {
                format!(
                    "Currently configured for dedicated USB adapters only: plug in a recommended USB adapter ({}) for zero Wi-Fi interruption, or allow built-in adapter on-demand mode.",
                    format_tier1_usb_specs_text(locale)
                )
            } else {
                "Authorize built-in adapter mode to start using AirDrop, or plug in a dedicated USB wireless adapter anytime if you want zero Wi-Fi interruption.".into()
            };
            GuidanceItem {
                code: GuidanceCode::Tier2BuiltInOnDemand,
                severity: if m1_strict { Severity::Warning } else { Severity::Info },
                what_happened: format!("Detected a supported built-in wireless adapter: {chipset}."),
                why: "While AirDrop is active, JustDrop temporarily borrows your built-in Wi-Fi card for direct transfers and automatically restores your normal Wi-Fi when stopped or idle.".into(),
                how_to_fix: how,
            }
        }
    }
}

pub fn guidance_tier3_experimental(chipset: &str, _hwid: &str, locale: Locale) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("检测到处于实验性支持范围的内置无线网卡：{chipset}。"),
            why: "该型号网卡尚未完成全部机型兼容性验证，为避免影响日常上网，默认不自动启用。".into(),
            how_to_fix: format!("如需稳定且不断网的体验，推荐使用独立 USB 无线网卡：{specs}；也可以在「设置 → 高级」中手动开启实验性网卡支持。"),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("Detected a built-in wireless adapter with experimental support: {chipset}."),
            why: "This adapter model has not yet completed full compatibility verification across all PCs, so it is not enabled automatically by default.".into(),
            how_to_fix: format!("For stable, uninterrupted transfers, use a recommended dedicated USB wireless adapter: {specs}. Alternatively, turn on experimental adapter support in Settings → Advanced."),
        },
    }
}

pub fn guidance_tier4_unsupported(
    chipset: &str,
    _hwid: &str,
    reason: UnsupportedReason,
    locale: Locale,
) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => {
            let why = match reason {
                UnsupportedReason::QualcommNoUserspaceDriver => {
                    "高通（Qualcomm / Killer 1750）系列网卡受限于硬件与驱动架构，目前不支持 Windows 隔空投送直连通信。"
                }
                UnsupportedReason::BroadcomNoUserspaceDriver => {
                    "博通（Broadcom）系列网卡缺少公开的直连无线控制接口，目前暂不支持在 Windows 上运行隔空投送。"
                }
                UnsupportedReason::LegacyWifiStandard => {
                    "较早期的 802.11n 无线网卡不支持 Apple 隔空投送所需的 5 GHz 高速直连功能。"
                }
                UnsupportedReason::UnknownAdapter => {
                    "当前无线网卡尚未纳入 JustDrop 兼容列表，无法直接建立隔空投送无线直连。"
                }
            };
            GuidanceItem {
                code: GuidanceCode::Tier4UnsupportedAdapter,
                severity: Severity::Error,
                what_happened: format!("当前电脑的无线网卡暂不支持直连：{chipset}。"),
                why: why.into(),
                how_to_fix: format!(
                    "无需拆机更换内置网卡，只需插入一块即插即用的独立 USB 无线网卡（不影响原 Wi-Fi 上网）。推荐参考：{specs}。"
                ),
            }
        }
        Locale::EnUs => {
            let why = match reason {
                UnsupportedReason::QualcommNoUserspaceDriver => {
                    "Qualcomm / Killer 1750 wireless adapters do not support the direct wireless signaling needed for Apple AirDrop on Windows."
                }
                UnsupportedReason::BroadcomNoUserspaceDriver => {
                    "Broadcom wireless adapters do not provide the direct wireless interface required for Apple AirDrop on Windows."
                }
                UnsupportedReason::LegacyWifiStandard => {
                    "Older 802.11n wireless adapters do not support the 5 GHz direct-link features required by Apple AirDrop."
                }
                UnsupportedReason::UnknownAdapter => {
                    "This wireless adapter is not yet in JustDrop's supported hardware catalog."
                }
            };
            GuidanceItem {
                code: GuidanceCode::Tier4UnsupportedAdapter,
                severity: Severity::Error,
                what_happened: format!("Your current wireless adapter is not supported: {chipset}."),
                why: why.into(),
                how_to_fix: format!(
                    "No hardware replacement is needed—just plug in a dedicated USB Wi-Fi adapter (your existing Wi-Fi stays unaffected). Recommended: {specs}."
                ),
            }
        }
    }
}

pub fn guidance_no_wireless_adapter(locale: Locale) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Error,
            what_happened: "未检测到可用的无线网卡。".into(),
            why: "与 iPhone / Mac 建立隔空投送连接需要支持 5 GHz 无线直连的无线网卡，无法仅通过有线网口完成。".into(),
            how_to_fix: format!(
                "请插入一块兼容的独立 USB 无线网卡后重新检测。推荐参考：{specs}。"
            ),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Error,
            what_happened: "No wireless network adapter was found on this PC.".into(),
            why: "Apple AirDrop requires a compatible 5 GHz wireless adapter for direct peer-to-peer transfers and cannot run over Ethernet alone.".into(),
            how_to_fix: format!(
                "Plug in a compatible dedicated USB wireless adapter and re-run detection. Recommended: {specs}."
            ),
        },
    }
}

/// Builds the single plain-language Bluetooth guidance item corresponding to `root_cause`.
/// Returns `None` when Bluetooth is ready (`BleRootCause::Ok`).
pub fn guidance_ble_for_root_cause(
    root_cause: BleRootCause,
    can_receive: bool,
    pnp_name: Option<&str>,
    problem_code: Option<u32>,
    locale: Locale,
) -> Option<GuidanceItem> {
    let capability_tail_zh = if can_receive {
        "当前仍可正常接收文件，但暂不能主动发送文件。"
    } else {
        "无线连接就绪后仍将无法主动发现附近设备来发送文件。"
    };
    let capability_tail_en = if can_receive {
        "You can still receive files normally, but outgoing transfers are unavailable."
    } else {
        "Outgoing transfers to nearby Apple devices will also remain unavailable once Wi-Fi is ready."
    };
    let send_why_zh =
        "向附近的 iPhone、iPad 或 Mac 主动发送文件时，需要先通过电脑蓝牙唤醒对方设备。";
    let send_why_en =
        "Sending files to a nearby iPhone, iPad, or Mac requires Bluetooth on this PC to wake and discover the other device.";

    let item = match root_cause {
        BleRootCause::Ok => return None,
        BleRootCause::ServiceDisabledByPolicy => match locale {
            Locale::ZhCn => GuidanceItem {
                code: GuidanceCode::BleServiceDisabledByPolicy,
                severity: Severity::Warning,
                what_happened: format!(
                    "Windows「蓝牙支持服务」已被管理员或系统策略禁用，{capability_tail_zh}"
                ),
                why: format!(
                    "{send_why_zh} 由于系统策略禁止启动该服务，本程序无法自动开启它。"
                ),
                how_to_fix: "请以管理员身份打开 Windows「服务 (services.msc)」，找到「蓝牙支持服务」，将启动类型从“禁用”改为“手动”或“自动”并点击启动（或联系 IT 管理员调整策略）。".into(),
            },
            Locale::EnUs => GuidanceItem {
                code: GuidanceCode::BleServiceDisabledByPolicy,
                severity: Severity::Warning,
                what_happened: format!(
                    "The Windows Bluetooth Support Service is disabled by system policy or an administrator; {capability_tail_en}"
                ),
                why: format!(
                    "{send_why_en} Because system policy forbids starting this service, JustDrop cannot start it automatically."
                ),
                how_to_fix: "Open Windows Services (`services.msc`) as Administrator, change \"Bluetooth Support Service\" Startup type from Disabled to Manual or Automatic, and click Start (or contact your IT administrator).".into(),
            },
        },
        BleRootCause::ServiceStopped => match locale {
            Locale::ZhCn => GuidanceItem {
                code: GuidanceCode::BleServiceStopped,
                severity: Severity::Warning,
                what_happened: format!(
                    "已检测到蓝牙硬件，但 Windows「蓝牙支持服务」当前未运行，{capability_tail_zh}"
                ),
                why: send_why_zh.into(),
                how_to_fix: "点击本页的「启动蓝牙服务」按钮即可尝试恢复；若未启动，也可以在 Windows「服务」中手动启动「蓝牙支持服务」后重新检测。".into(),
            },
            Locale::EnUs => GuidanceItem {
                code: GuidanceCode::BleServiceStopped,
                severity: Severity::Warning,
                what_happened: format!(
                    "Bluetooth hardware is present, but the Windows Bluetooth Support Service is currently stopped; {capability_tail_en}"
                ),
                why: send_why_en.into(),
                how_to_fix: "Click \"Start Bluetooth Service\" on this page, or start \"Bluetooth Support Service\" in Windows Services and re-run detection.".into(),
            },
        },
        BleRootCause::DriverMissing => {
            let dev_desc = pnp_name
                .map(|n| format!("（{n}）"))
                .unwrap_or_default();
            let dev_desc_en = pnp_name
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            let code_note_zh = problem_code
                .map(|c| format!("（设备错误代码 {c}）"))
                .unwrap_or_default();
            let code_note_en = problem_code
                .map(|c| format!(" (error code {c})"))
                .unwrap_or_default();
            match locale {
                Locale::ZhCn => GuidanceItem {
                    code: GuidanceCode::BleDriverMissing,
                    severity: Severity::Warning,
                    what_happened: format!(
                        "检测到蓝牙设备{dev_desc}，但蓝牙驱动程序未安装或未能正常启动{code_note_zh}，{capability_tail_zh}"
                    ),
                    why: format!("{send_why_zh} 当前蓝牙设备没有正常运行的驱动。"),
                    how_to_fix: "请打开「Windows 更新 → 高级选项 → 可选更新」安装蓝牙驱动，或到电脑/主板官网下载蓝牙驱动程序安装后重新检测。".into(),
                },
                Locale::EnUs => GuidanceItem {
                    code: GuidanceCode::BleDriverMissing,
                    severity: Severity::Warning,
                    what_happened: format!(
                        "Bluetooth hardware{dev_desc_en} was found, but its driver is missing or failed to start{code_note_en}; {capability_tail_en}"
                    ),
                    why: format!("{send_why_en} No working driver is loaded for this Bluetooth device."),
                    how_to_fix: "Install Bluetooth drivers from Windows Update → Optional updates or your PC/motherboard vendor's support page, then re-run detection.".into(),
                },
            }
        }
        BleRootCause::DeviceDisabled => {
            let dev_desc_zh = pnp_name.map(|n| format!("（{n}）")).unwrap_or_default();
            let dev_desc_en = pnp_name.map(|n| format!(" ({n})")).unwrap_or_default();
            match locale {
                Locale::ZhCn => GuidanceItem {
                    code: GuidanceCode::BleDeviceDisabled,
                    severity: Severity::Warning,
                    what_happened: format!(
                        "本机蓝牙设备{dev_desc_zh}在 Windows 设备管理器中已被禁用，{capability_tail_zh}"
                    ),
                    why: send_why_zh.into(),
                    how_to_fix: "请打开 Windows「设备管理器 → 蓝牙」，右键蓝牙适配器选择「启用设备」，然后重新检测。".into(),
                },
                Locale::EnUs => GuidanceItem {
                    code: GuidanceCode::BleDeviceDisabled,
                    severity: Severity::Warning,
                    what_happened: format!(
                        "The Bluetooth device{dev_desc_en} is disabled in Windows Device Manager; {capability_tail_en}"
                    ),
                    why: send_why_en.into(),
                    how_to_fix: "Open Windows Device Manager → Bluetooth, right-click the adapter and choose Enable device, then re-run detection.".into(),
                },
            }
        }
        BleRootCause::RadioOff => match locale {
            Locale::ZhCn => GuidanceItem {
                code: GuidanceCode::BleRadioOff,
                severity: Severity::Warning,
                what_happened: format!("本机蓝牙开关当前已关闭，{capability_tail_zh}"),
                why: send_why_zh.into(),
                how_to_fix: "请打开 Windows「设置 → 蓝牙和其他设备」开启蓝牙开关，然后点击重新检测。".into(),
            },
            Locale::EnUs => GuidanceItem {
                code: GuidanceCode::BleRadioOff,
                severity: Severity::Warning,
                what_happened: format!("Bluetooth is currently turned off; {capability_tail_en}"),
                why: send_why_en.into(),
                how_to_fix: "Open Windows Settings → Bluetooth & devices, turn Bluetooth on, and re-run detection.".into(),
            },
        },
        BleRootCause::NoPeripheralRole => match locale {
            Locale::ZhCn => GuidanceItem {
                code: GuidanceCode::BlePeripheralUnsupported,
                severity: Severity::Warning,
                what_happened: format!("当前蓝牙硬件不支持发起设备发现与唤醒，{capability_tail_zh}"),
                why: "向 Apple 设备主动发起传输需要较新的蓝牙硬件广播功能；旧款蓝牙适配器可能仅支持连接耳机/键鼠。".into(),
                how_to_fix: "可尝试更新蓝牙官方驱动，或插上一枚常见的蓝牙 5.0+ USB 适配器；如果只需从 iPhone / Mac 接收文件则无需额外操作。".into(),
            },
            Locale::EnUs => GuidanceItem {
                code: GuidanceCode::BlePeripheralUnsupported,
                severity: Severity::Warning,
                what_happened: format!("Your Bluetooth adapter does not support discovery broadcasting; {capability_tail_en}"),
                why: "Waking nearby Apple devices for outgoing transfers requires modern Bluetooth advertising support that some older adapters lack.".into(),
                how_to_fix: "Update your Bluetooth driver or attach a Bluetooth 5.0+ USB adapter; receiving files from iPhone or Mac requires no extra action.".into(),
            },
        },
        BleRootCause::NoHardware => match locale {
            Locale::ZhCn => GuidanceItem {
                code: GuidanceCode::BleAdapterMissing,
                severity: Severity::Warning,
                what_happened: format!("这台电脑未检测到蓝牙硬件，{capability_tail_zh}"),
                why: "缺少蓝牙模块时，电脑无法主动向附近的 iPhone、iPad 或 Mac 发出隔空投送唤醒信号。".into(),
                how_to_fix: if can_receive {
                    "如果只需从 iPhone / Mac 接收文件，现在就可以直接使用；如需主动向苹果设备发送文件，请插上一枚常见的蓝牙 5.0+ USB 适配器（或检查台式机主板蓝牙天线/接口是否接好）。".into()
                } else {
                    "如需向 iPhone / Mac 主动发送文件，建议插上一枚常见的蓝牙 5.0+ USB 适配器；如果只需接收文件，仅配齐无线网卡即可。".into()
                },
            },
            Locale::EnUs => GuidanceItem {
                code: GuidanceCode::BleAdapterMissing,
                severity: Severity::Warning,
                what_happened: format!("No Bluetooth hardware was detected on this PC; {capability_tail_en}"),
                why: "Without Bluetooth hardware, this PC cannot send wake signals to discover nearby Apple devices.".into(),
                how_to_fix: if can_receive {
                    "If you only receive files from iPhone or Mac, no extra hardware is needed; plug in a Bluetooth 5.0+ USB adapter if you also want to send files.".into()
                } else {
                    "Plug in a Bluetooth 5.0+ USB adapter if you want to send files to Apple devices; receiving only requires a compatible Wi-Fi adapter.".into()
                },
            },
        },
        BleRootCause::Unknown => match locale {
            Locale::ZhCn => GuidanceItem {
                code: GuidanceCode::BleStatusUnknown,
                severity: Severity::Warning,
                what_happened: format!("未能确认这台电脑的蓝牙是否可用，{capability_tail_zh}"),
                why: send_why_zh.into(),
                how_to_fix: "请打开 Windows「设置 → 蓝牙和其他设备」确认蓝牙是否正常开启；若电脑没有内置蓝牙，也可插上一枚蓝牙 5.0+ USB 适配器后重新检测。".into(),
            },
            Locale::EnUs => GuidanceItem {
                code: GuidanceCode::BleStatusUnknown,
                severity: Severity::Warning,
                what_happened: format!("Could not confirm Bluetooth availability on this PC; {capability_tail_en}"),
                why: send_why_en.into(),
                how_to_fix: "Open Windows Settings → Bluetooth & devices to check that Bluetooth works, or plug in a Bluetooth 5.0+ USB adapter and re-run detection.".into(),
            },
        },
    };
    Some(item)
}

pub fn guidance_ble_radio_off(locale: Locale) -> GuidanceItem {
    guidance_ble_for_root_cause(BleRootCause::RadioOff, true, None, None, locale)
        .expect("RadioOff always produces guidance")
}

pub fn guidance_ble_peripheral_unsupported(locale: Locale) -> GuidanceItem {
    guidance_ble_for_root_cause(BleRootCause::NoPeripheralRole, true, None, None, locale)
        .expect("NoPeripheralRole always produces guidance")
}

pub fn guidance_ble_missing(locale: Locale) -> GuidanceItem {
    guidance_ble_for_root_cause(BleRootCause::NoHardware, true, None, None, locale)
        .expect("NoHardware always produces guidance")
}

pub fn guidance_ble_service_stopped(locale: Locale) -> GuidanceItem {
    guidance_ble_for_root_cause(BleRootCause::ServiceStopped, true, None, None, locale)
        .expect("ServiceStopped always produces guidance")
}

pub fn guidance_conflicting_virtual_adapters(names: &[String], locale: Locale) -> GuidanceItem {
    let joined = names.join(", ");
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::ConflictingVirtualAdapter,
            severity: Severity::Warning,
            what_happened: format!("检测到可能引起冲突的残留虚拟网卡：{joined}。"),
            why: "其他隔空投送工具留下的虚拟网络接口可能与 JustDrop 的直连通道冲突，导致找不到设备或传输超时。".into(),
            how_to_fix: "请先退出其他隔空投送工具，再在开始菜单运行「JustDrop — 恢复 Windows Wi-Fi」（或执行 `justdrop restore-wifi`）清理残留虚拟网卡后重试。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::ConflictingVirtualAdapter,
            severity: Severity::Warning,
            what_happened: format!("Detected potentially conflicting virtual network adapter(s): {joined}."),
            why: "Leftover virtual network interfaces from other AirDrop tools can conflict with JustDrop's direct transfer channel and cause discovery timeouts.".into(),
            how_to_fix: "Close other AirDrop tools and run \"JustDrop — Restore Windows Wi-Fi\" from the Start Menu (or `justdrop restore-wifi`) to clean up residual virtual adapters, then try again.".into(),
        },
    }
}

pub fn guidance_missing_lock_memory(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::MissingLockMemoryPrivilege,
            severity: Severity::Info,
            what_happened: "当前会话未检测到可用的「锁定内存页」权限，且尚未检测到以 LocalSystem 运行的 JustDropService 系统服务。".into(),
            why: "使用独立 USB 无线网卡时完全不需要此权限；仅在使用内置无线网卡直连时才需要该权限。由安装包注册的 JustDropService 以 LocalSystem 运行并自动具备此权限，而以管理员身份手动运行交互命令行工具时默认不带该权限。".into(),
            how_to_fix: "使用 USB 网卡无需任何操作；使用内置无线网卡时，请安装并启动 JustDropService（LocalSystem），或在 `secpol.msc`（本地安全策略 → 本地策略 → 用户权限分配 → 锁定内存页）中为当前账户授权并注销重新登录。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::MissingLockMemoryPrivilege,
            severity: Severity::Info,
            what_happened: "Lock Pages in Memory permission is not held by the current session and no LocalSystem JustDropService installation was detected.".into(),
            why: "Dedicated USB adapters do not need this permission; it is only used by built-in Wi-Fi direct transfers. Installed JustDropService runs as LocalSystem and holds it automatically, whereas interactive Administrator shells do not hold it by default.".into(),
            how_to_fix: "No action needed for USB adapters. For built-in Wi-Fi mode, install and run JustDropService (LocalSystem), or grant \"Lock pages in memory\" in `secpol.msc` (Local Policies → User Rights Assignment) and sign out/in before running interactive CLI tools.".into(),
        },
    }
}
