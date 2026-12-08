use crate::database::{
    recommended_tier1_usb_specs, MilestoneStage, RadioMode, SupportTier, UnsupportedReason,
};
use crate::report::{GuidanceCode, GuidanceItem, NextAction, OverallVerdict, Severity};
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
        (OverallVerdict::ReceiveOnly, Locale::ZhCn) => "仅可接收（蓝牙未开启或不支持唤醒广播）",
        (OverallVerdict::ReceiveOnly, Locale::EnUs) => {
            "Receive Only (Bluetooth Off or Wake Broadcast Unsupported)"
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

/// Format neutral recommended USB adapter specifications (chipset + VID/PID, zero commercial links).
pub fn format_tier1_usb_specs_text(locale: Locale) -> String {
    let mut parts = Vec::new();
    for spec in recommended_tier1_usb_specs() {
        let vid_pids = spec.known_vid_pids.join(", ");
        let models = spec.example_models.join(" / ");
        match locale {
            Locale::ZhCn => parts.push(format!(
                "{}（{}；设备标识：{}；常见型号如 {}）",
                spec.chipset, spec.wifi_generation, vid_pids, models
            )),
            Locale::EnUs => parts.push(format!(
                "{} ({}; USB IDs: {}; example models: {})",
                spec.chipset, spec.wifi_generation, vid_pids, models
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

pub fn guidance_tier1_ready(chipset: &str, hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier1DedicatedUsbReady,
            severity: Severity::Info,
            what_happened: format!("已检测到推荐的独立 USB 无线网卡：{chipset}（{hwid}）。"),
            why: "该 USB 无线网卡专用于隔空投送直连，不会占用电脑原有的 Wi-Fi 连接，可边上网边高速收发文件。".into(),
            how_to_fix: "直接点击「开启隔空投送」即可开始使用。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier1DedicatedUsbReady,
            severity: Severity::Info,
            what_happened: format!("Detected a recommended dedicated USB wireless adapter: {chipset} ({hwid})."),
            why: "This USB adapter handles AirDrop direct transfers independently without interrupting your existing Wi-Fi connection.".into(),
            how_to_fix: "Click \"Enable AirDrop\" to start sending and receiving files right away.".into(),
        },
    }
}

pub fn guidance_tier1_needs_modeswitch(hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier1NeedsModeSwitch,
            severity: Severity::Warning,
            what_happened: format!("检测到兼容 USB 无线网卡当前处于「虚拟驱动光盘」模式（{hwid}）。"),
            why: "部分 USB 无线网卡首次插入电脑时会先显示为自带驱动的虚拟光盘，弹出光盘后才会切换为正常无线网卡。".into(),
            how_to_fix: "请在「此电脑」中右键弹出该虚拟光盘，或点击切模按钮完成切换，然后重新检测。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier1NeedsModeSwitch,
            severity: Severity::Warning,
            what_happened: format!("Detected a compatible USB wireless adapter currently in virtual driver CD-ROM mode ({hwid})."),
            why: "Some USB wireless adapters initially appear as a built-in driver disc until switched into normal Wi-Fi adapter mode.".into(),
            how_to_fix: "Eject the virtual driver disc in File Explorer or run JustDrop's USB mode switch, then re-run hardware detection.".into(),
        },
    }
}

pub fn guidance_tier1_bringup_incomplete(
    chipset: &str,
    hwid: &str,
    locale: Locale,
) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("检测到 USB 无线网卡 {chipset}（{hwid}），但其 BB/RF/PLL 射频适配尚未完成。"),
            why: "该芯片当前仅包含实验性寄存器框架，真机空口调谐与射频校准尚未完成，默认不可用于正式隔空投送（如需实验室调试可设置环境变量 JUSTDROP_EXPERIMENTAL_RADIO=1）。".into(),
            how_to_fix: format!("如需立即获得稳定、零断网的隔空投送体验，推荐使用已完成完整适配的 Tier 1 USB 网卡（优先 Realtek RTL8812BU）：{specs}。"),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("Detected USB wireless adapter {chipset} ({hwid}), but its BB/RF/PLL radio bringup is incomplete."),
            why: "This chipset currently lacks complete over-the-air RF PLL tuning and calibration, so JustDrop refuses to report it as production-ready (set JUSTDROP_EXPERIMENTAL_RADIO=1 only for lab testing).".into(),
            how_to_fix: format!("For reliable, zero-interruption AirDrop today, use a fully implemented Tier 1 USB adapter (prefer Realtek RTL8812BU): {specs}."),
        },
    }
}

pub fn guidance_tier2_cataloged_unimplemented(
    chipset: &str,
    hwid: &str,
    locale: Locale,
) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier2BuiltInOnDemand,
            severity: Severity::Warning,
            what_happened: format!("检测到已收录的内置无线网卡：{chipset}（{hwid}），但该型号尚无可用的内置 PCIe 无线电驱动实现。"),
            why: "当前版本的 built-in PCIe 无线电后端仅对 Realtek RTL8852CE（10EC:C852，已实机验证）及实验性 RTL8821AE 完成射频实现；对未实现驱动的 Intel/MediaTek 或仍在 bringup 的 Realtek 型号执行 regproxy 接管会导致断网且无法收发 AWDL 帧，因此诊断器已阻止启用内置接管。".into(),
            how_to_fix: format!("请接入一块即插即用的 Tier 1 独立 USB 无线网卡（完全不中断现有 Wi-Fi）：{specs}。"),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier2BuiltInOnDemand,
            severity: Severity::Warning,
            what_happened: format!("Detected cataloged built-in wireless adapter {chipset} ({hwid}), which does not yet have a production PCIe radio backend."),
            why: "The current built-in PCIe backend only has complete RF bringup for Realtek RTL8852CE (10EC:C852, hardware-verified) and experimental RTL8821AE; taking over unimplemented Intel/MediaTek or incomplete Realtek adapters would disconnect Wi-Fi without working AWDL air TX/RX.".into(),
            how_to_fix: format!("Plug in a plug-and-play Tier 1 dedicated USB Wi-Fi adapter (zero impact on your built-in Wi-Fi): {specs}."),
        },
    }
}

pub fn guidance_adapter_disabled(chipset: &str, hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Warning,
            what_happened: format!("检测到兼容无线网卡 {chipset}（{hwid}），但该设备在 Windows 设备管理器中已被禁用。"),
            why: "处于禁用状态或存在设备错误的无线网卡无法启动 AWDL 无线电，不能计为就绪。".into(),
            how_to_fix: "请打开 Windows「设备管理器 → 网络适配器 / 通用串行总线设备」，右键启用该无线网卡后重新运行检测。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Warning,
            what_happened: format!("Detected compatible wireless adapter {chipset} ({hwid}), but it is currently disabled in Windows Device Manager."),
            why: "Disabled or errored devices cannot run the AWDL radio backend and do not count as ready.".into(),
            how_to_fix: "Open Windows Device Manager, re-enable the adapter, and re-run hardware detection.".into(),
        },
    }
}

pub fn guidance_tier2_builtin(
    chipset: &str,
    hwid: &str,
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
                what_happened: format!("已检测到支持的内置无线网卡：{chipset}（{hwid}）。"),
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
                what_happened: format!("Detected a supported built-in wireless adapter: {chipset} ({hwid})."),
                why: "While AirDrop is active, JustDrop temporarily borrows your built-in Wi-Fi card for direct transfers and automatically restores your normal Wi-Fi when stopped or idle.".into(),
                how_to_fix: how,
            }
        }
    }
}

pub fn guidance_tier3_experimental(chipset: &str, hwid: &str, locale: Locale) -> GuidanceItem {
    let specs = format_tier1_usb_specs_text(locale);
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("检测到处于实验性支持范围的内置无线网卡：{chipset}（{hwid}）。"),
            why: "该型号网卡尚未完成全部机型兼容性验证，为避免影响日常上网，默认不自动启用。".into(),
            how_to_fix: format!("如需稳定且不断网的体验，推荐使用独立 USB 无线网卡：{specs}；也可以在「设置 → 高级」中手动开启实验性网卡支持。"),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("Detected a built-in wireless adapter with experimental support: {chipset} ({hwid})."),
            why: "This adapter model has not yet completed full compatibility verification across all PCs, so it is not enabled automatically by default.".into(),
            how_to_fix: format!("For stable, uninterrupted transfers, use a recommended dedicated USB wireless adapter: {specs}. Alternatively, turn on experimental adapter support in Settings → Advanced."),
        },
    }
}

pub fn guidance_tier4_unsupported(
    chipset: &str,
    hwid: &str,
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
                what_happened: format!("当前电脑的无线网卡暂不支持直连：{chipset}（{hwid}）。"),
                why: why.into(),
                how_to_fix: format!(
                    "无需拆机更换内置网卡，只需插入一块即插即用的独立 USB 无线网卡（不影响原 Wi-Fi 上网）。参考技术规格：{specs}。"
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
                what_happened: format!("Your current wireless adapter is not supported: {chipset} ({hwid})."),
                why: why.into(),
                how_to_fix: format!(
                    "No hardware replacement is needed—just plug in a dedicated USB Wi-Fi adapter (your existing Wi-Fi stays unaffected). Reference technical specs: {specs}."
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
                "请插入一块兼容的独立 USB 无线网卡后重新检测。参考技术规格：{specs}。"
            ),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Error,
            what_happened: "No wireless network adapter was found on this PC.".into(),
            why: "Apple AirDrop requires a compatible 5 GHz wireless adapter for direct peer-to-peer transfers and cannot run over Ethernet alone.".into(),
            how_to_fix: format!(
                "Plug in a compatible dedicated USB wireless adapter and re-run detection. Reference technical specs: {specs}."
            ),
        },
    }
}

pub fn guidance_ble_radio_off(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BleRadioOff,
            severity: Severity::Warning,
            what_happened: "本机蓝牙当前已关闭，目前仅能接收文件。".into(),
            why: "向附近的 iPhone、iPad 或 Mac 主动发送文件时，需要先通过低功耗蓝牙唤醒对方设备。".into(),
            how_to_fix: "请打开 Windows「设置 → 蓝牙和其他设备」开启蓝牙，然后点击重新检测即可启用发送功能。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BleRadioOff,
            severity: Severity::Warning,
            what_happened: "Bluetooth is currently turned off; JustDrop can only receive files.".into(),
            why: "Sending files to a nearby iPhone, iPad, or Mac requires Bluetooth to wake the other device.".into(),
            how_to_fix: "Open Windows Settings → Bluetooth & devices, turn Bluetooth on, and re-run detection to enable sending.".into(),
        },
    }
}

pub fn guidance_ble_peripheral_unsupported(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BlePeripheralUnsupported,
            severity: Severity::Warning,
            what_happened: "当前蓝牙硬件不支持低功耗蓝牙广播功能，目前仅可接收文件。".into(),
            why: "向 Apple 设备主动发起传输时，需要本机蓝牙发出唤醒信号；旧款蓝牙适配器可能不支持此特性。".into(),
            how_to_fix: "可尝试更新蓝牙官方驱动，或使用支持低功耗蓝牙广播的蓝牙 5.0+ USB 适配器；如果只需从 iPhone/Mac 接收文件则可直接使用。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BlePeripheralUnsupported,
            severity: Severity::Warning,
            what_happened: "Your Bluetooth adapter does not support Bluetooth Low Energy broadcasting; only receiving is available.".into(),
            why: "Waking nearby Apple devices for outgoing transfers requires Bluetooth wake-signal broadcasting, which some older adapters lack.".into(),
            how_to_fix: "Update your Bluetooth driver or attach a modern Bluetooth 5.0+ USB adapter; receiving files from iPhone or Mac still works as-is.".into(),
        },
    }
}

pub fn guidance_ble_missing(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BleAdapterMissing,
            severity: Severity::Warning,
            what_happened: "未检测到支持低功耗蓝牙的蓝牙模块，当前仅可接收文件。".into(),
            why: "缺少蓝牙模块时无法主动发送唤醒信号来发现附近的 Apple 设备。".into(),
            how_to_fix: "请检查电脑蓝牙开关或驱动状态，或插上一枚常见的蓝牙 5.0+ USB 适配器。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BleAdapterMissing,
            severity: Severity::Warning,
            what_happened: "No Bluetooth Low Energy adapter was detected; only receiving is available.".into(),
            why: "Without Bluetooth, JustDrop cannot broadcast wake signals to discover nearby Apple devices for sending.".into(),
            how_to_fix: "Check that Bluetooth is enabled in Device Manager/BIOS, or plug in a Bluetooth 5.0+ USB adapter.".into(),
        },
    }
}

pub fn guidance_ble_service_stopped(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BleServiceStopped,
            severity: Severity::Warning,
            what_happened: "Windows 蓝牙支持服务未运行，当前仅可接收文件。".into(),
            why: "蓝牙支持服务停止后，JustDrop 无法调用系统蓝牙发出唤醒信号，从而无法主动发现附近的 Apple 设备。".into(),
            how_to_fix: "请在 Windows「服务」中启动「蓝牙支持服务（Bluetooth Support Service）」并设为手动或自动启动，然后重新检测。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BleServiceStopped,
            severity: Severity::Warning,
            what_happened: "The Windows Bluetooth Support Service is not running; only receiving is available.".into(),
            why: "While the Bluetooth service is stopped, JustDrop cannot wake nearby Apple devices for outgoing transfers.".into(),
            how_to_fix: "Start \"Bluetooth Support Service\" in Windows Services and re-run detection.".into(),
        },
    }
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
