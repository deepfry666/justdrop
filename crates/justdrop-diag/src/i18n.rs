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

/// Localized hardware tier label matching `docs/COMPATIBILITY.md` §2.
pub const fn tier_label(tier: SupportTier, locale: Locale) -> &'static str {
    match (tier, locale) {
        (SupportTier::Tier1, Locale::ZhCn) => "推荐 · 独立无线电",
        (SupportTier::Tier1, Locale::EnUs) => "Recommended (Dedicated USB)",
        (SupportTier::Tier2, Locale::ZhCn) => "内置支持 · 按需接管",
        (SupportTier::Tier2, Locale::EnUs) => "Built-in (On-Demand)",
        (SupportTier::Tier3, Locale::ZhCn) => "实验性支持",
        (SupportTier::Tier3, Locale::EnUs) => "Experimental",
        (SupportTier::Tier4, Locale::ZhCn) => "暂不支持",
        (SupportTier::Tier4, Locale::EnUs) => "Unsupported",
    }
}

/// Localized recommended radio operating mode label.
pub const fn radio_mode_label(mode: RadioMode, locale: Locale) -> &'static str {
    match (mode, locale) {
        (RadioMode::DedicatedUsb, Locale::ZhCn) => "独立 USB 无线电（零断网）",
        (RadioMode::DedicatedUsb, Locale::EnUs) => "Dedicated USB Radio (Zero Wi-Fi Interruption)",
        (RadioMode::BuiltInOnDemand, Locale::ZhCn) => "内置网卡按需接管（传完秒还 Wi-Fi）",
        (RadioMode::BuiltInOnDemand, Locale::EnUs) => {
            "Built-in On-Demand Takeover (Instant Wi-Fi Restore)"
        }
        (RadioMode::ExperimentalBuiltIn, Locale::ZhCn) => "实验性内置接管（需手动启用）",
        (RadioMode::ExperimentalBuiltIn, Locale::EnUs) => {
            "Experimental Built-in Mode (Manual Opt-in)"
        }
        (RadioMode::Unsupported, Locale::ZhCn) => "不可用",
        (RadioMode::Unsupported, Locale::EnUs) => "Unavailable",
    }
}

/// Localized milestone stage label.
pub const fn milestone_label(stage: MilestoneStage, locale: Locale) -> &'static str {
    match (stage, locale) {
        (MilestoneStage::M1, Locale::ZhCn) => "M1（当前支持）",
        (MilestoneStage::M1, Locale::EnUs) => "M1 (Available Now)",
        (MilestoneStage::M3, Locale::ZhCn) => "M3（内置插件阶段）",
        (MilestoneStage::M3, Locale::EnUs) => "M3 (Built-in Plugin Phase)",
        (MilestoneStage::M3Plus, Locale::ZhCn) => "M3+（实验性阶段）",
        (MilestoneStage::M3Plus, Locale::EnUs) => "M3+ (Experimental Phase)",
        (MilestoneStage::None, Locale::ZhCn) => "未计划",
        (MilestoneStage::None, Locale::EnUs) => "Not Planned",
    }
}

/// Localized overall verdict badge matching `docs/COMPATIBILITY.md` §3.1.
pub const fn verdict_badge(verdict: OverallVerdict, locale: Locale) -> &'static str {
    match (verdict, locale) {
        (OverallVerdict::Ready, Locale::ZhCn) => "完全就绪",
        (OverallVerdict::Ready, Locale::EnUs) => "Ready",
        (OverallVerdict::ReceiveOnly, Locale::ZhCn) => "仅可接收（蓝牙未开或不支持 BLE 外设广播）",
        (OverallVerdict::ReceiveOnly, Locale::EnUs) => {
            "Receive Only (Bluetooth Off or BLE Peripheral Unsupported)"
        }
        (OverallVerdict::NeedsCompatibleAdapter, Locale::ZhCn) => "需要兼容无线网卡",
        (OverallVerdict::NeedsCompatibleAdapter, Locale::EnUs) => {
            "Compatible Wireless Adapter Required"
        }
        (OverallVerdict::UnsupportedOs, Locale::ZhCn) => "操作系统不受支持",
        (OverallVerdict::UnsupportedOs, Locale::EnUs) => "Unsupported Operating System",
    }
}

/// Localized label for a recommended next action button (`docs/COMPATIBILITY.md` §3.1).
pub const fn next_action_label(action: NextAction, locale: Locale) -> &'static str {
    match (action, locale) {
        (NextAction::EnableDedicatedUsb, Locale::ZhCn) => "启用独立无线电（零断网）",
        (NextAction::EnableDedicatedUsb, Locale::EnUs) => {
            "Enable Dedicated USB Radio (Zero Wi-Fi Interruption)"
        }
        (NextAction::SwitchUsbAdapterMode, Locale::ZhCn) => "切换 USB 网卡工作模式（退出虚拟光驱）",
        (NextAction::SwitchUsbAdapterMode, Locale::EnUs) => {
            "Switch USB Adapter Out of Virtual CD-ROM Mode"
        }
        (NextAction::EnableBuiltInOnDemand, Locale::ZhCn) => {
            "启用内置网卡按需接管（M3 · 传完秒还 Wi-Fi）"
        }
        (NextAction::EnableBuiltInOnDemand, Locale::EnUs) => {
            "Enable Built-in On-Demand Mode (M3 · Instant Wi-Fi Restore)"
        }
        (NextAction::EnableExperimentalBuiltIn, Locale::ZhCn) => "在高级设置中启用实验性支持",
        (NextAction::EnableExperimentalBuiltIn, Locale::EnUs) => {
            "Enable Experimental Support in Advanced Settings"
        }
        (NextAction::TurnOnBluetooth, Locale::ZhCn) => "打开蓝牙以启用主动发送",
        (NextAction::TurnOnBluetooth, Locale::EnUs) => "Turn On Bluetooth to Enable Sending",
        (NextAction::CleanConflictingVirtualAdapters, Locale::ZhCn) => {
            "清理冲突虚拟网卡（awdl0 / Wintun）"
        }
        (NextAction::CleanConflictingVirtualAdapters, Locale::EnUs) => {
            "Clean Up Conflicting Virtual Adapters (awdl0 / Wintun)"
        }
        (NextAction::AcquireTier1UsbAdapter, Locale::ZhCn) => {
            "查看推荐的独立 USB 无线网卡规格（芯片与 VID/PID）"
        }
        (NextAction::AcquireTier1UsbAdapter, Locale::EnUs) => {
            "View Recommended Tier 1 USB Adapter Specs (Chipset & VID/PID)"
        }
        (NextAction::UpgradeWindows, Locale::ZhCn) => "升级至 Windows 10 2004+ 或 Windows 11 x64",
        (NextAction::UpgradeWindows, Locale::EnUs) => {
            "Upgrade to Windows 10 2004+ or Windows 11 x64"
        }
    }
}

/// Format neutral Tier 1 USB adapter specifications (chipset + VID/PID, zero commercial links).
pub fn format_tier1_usb_specs_text(locale: Locale) -> String {
    let mut parts = Vec::new();
    for spec in recommended_tier1_usb_specs() {
        let vid_pids = spec.known_vid_pids.join(", ");
        let models = spec.example_models.join(" / ");
        match locale {
            Locale::ZhCn => parts.push(format!(
                "{}（{}；参考 VID/PID：{}；常见型号如 {}）",
                spec.chipset, spec.wifi_generation, vid_pids, models
            )),
            Locale::EnUs => parts.push(format!(
                "{} ({}; VID/PID: {}; example models: {})",
                spec.chipset, spec.wifi_generation, vid_pids, models
            )),
        }
    }
    match locale {
        Locale::ZhCn => parts.join("；或 "),
        Locale::EnUs => parts.join("; or "),
    }
}

/// Build a localized 3-part guidance item ("what happened + why + how to fix")
/// matching `docs/UI_DESIGN.md` §3 and `docs/COMPATIBILITY.md` §3.1.
pub fn guidance_unsupported_os(os_desc: &str, arch: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::UnsupportedOs,
            severity: Severity::Error,
            what_happened: format!("当前系统（{os_desc} / {arch}）低于 JustDrop 的最低运行要求。"),
            why: "JustDrop 依赖 Windows 10 2004 (Build 19041) 及以上版本的 x64 WinUSB、Wintun 与 WinRT 蓝牙 LE 外设广播接口。".into(),
            how_to_fix: "请将系统更新至 Windows 10 2004 (19041) 或更高版本的 64 位系统；推荐使用 Windows 11 22H2+ 以获得完整的 Mica 材质与现代右键菜单体验。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::UnsupportedOs,
            severity: Severity::Error,
            what_happened: format!("Your current OS ({os_desc} / {arch}) does not meet JustDrop's minimum requirements."),
            why: "JustDrop requires 64-bit Windows 10 2004 (Build 19041) or later for WinUSB, Wintun, and WinRT BLE peripheral advertising APIs.".into(),
            how_to_fix: "Upgrade to 64-bit Windows 10 2004 (Build 19041+) or Windows 11 (22H2+ recommended for full Mica visuals and modern Explorer context menu).".into(),
        },
    }
}

pub fn guidance_win10_upgrade_hint(build: u32, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Win10LegacyUiNotice,
            severity: Severity::Info,
            what_happened: format!("当前运行在受支持的 Windows 10（Build {build}）上。"),
            why: "核心隔空投送传输能力完全可用，但 Windows 11 22H2+ 才支持原生 Mica 材质与一级现代右键菜单。".into(),
            how_to_fix: "无需更改即可继续使用；如需更完整的原生界面体验，可按需升级至 Windows 11 22H2 及以上版本。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Win10LegacyUiNotice,
            severity: Severity::Info,
            what_happened: format!("Running on supported Windows 10 (Build {build})."),
            why: "Core AirDrop transfers are fully supported, while Mica materials and the top-level modern Explorer context menu require Windows 11 22H2+.".into(),
            how_to_fix: "No action required to transfer files; optionally upgrade to Windows 11 22H2+ for the full native Fluent 2 experience.".into(),
        },
    }
}

pub fn guidance_tier1_ready(chipset: &str, hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier1DedicatedUsbReady,
            severity: Severity::Info,
            what_happened: format!("已检测到推荐的 Tier 1 独立 USB 无线网卡：{chipset}（{hwid}）。"),
            why: "该网卡由专卡运行 AWDL 协议并基于微软签名 WinUSB 驱动，完全不占用本机内置 Wi-Fi，可边上网边收发文件且零自定义驱动风险。".into(),
            how_to_fix: "点击「启用独立无线电（零断网）」即可直接开始使用 JustDrop。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier1DedicatedUsbReady,
            severity: Severity::Info,
            what_happened: format!("Detected recommended Tier 1 dedicated USB wireless adapter: {chipset} ({hwid})."),
            why: "This adapter runs AWDL over Microsoft-signed WinUSB without touching your built-in Wi-Fi, giving you zero network interruption and zero custom kernel driver risk.".into(),
            how_to_fix: "Click \"Enable Dedicated USB Radio (Zero Wi-Fi Interruption)\" to start using JustDrop right away.".into(),
        },
    }
}

pub fn guidance_tier1_needs_modeswitch(hwid: &str, locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::Tier1NeedsModeSwitch,
            severity: Severity::Warning,
            what_happened: format!("检测到处于虚拟光驱切模前状态的兼容 USB 无线网卡（{hwid}）。"),
            why: "部分 Realtek USB 无线网卡首次插入时会先模拟为内置驱动光盘，只有在完成 USB 切模后才会暴露出真正的无线网卡设备 ID。".into(),
            how_to_fix: "请在「此电脑」中右键弹出该虚拟光盘，或运行 JustDrop 的 USB 切模工具使其切换至无线网卡模式，然后点击重新检测。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier1NeedsModeSwitch,
            severity: Severity::Warning,
            what_happened: format!("Detected a compatible USB wireless adapter currently in virtual CD-ROM mode ({hwid})."),
            why: "Many Realtek USB adapters initially present a built-in driver CD-ROM until mode-switched into their actual Wi-Fi USB interface.".into(),
            how_to_fix: "Eject the virtual driver CD-ROM drive in File Explorer or run JustDrop's USB mode-switch action, then re-run hardware detection.".into(),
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
                    "当前版本处于 M1 独立 USB 优先阶段：如需立即体验且不中断本机 Wi-Fi，建议接入 Tier 1 独立 USB 无线网卡（{}）；或等待 M3 内置按需插件上线。",
                    format_tier1_usb_specs_text(locale)
                )
            } else {
                "如需使用内置网卡，请点击上方「授权并启用内置 PCIe 网卡」或在「设置 → 接收与无线电策略」中开启按需接管；如需全程不断网，建议接入 Tier 1 独立 USB 无线网卡。".into()
            };
            GuidanceItem {
                code: GuidanceCode::Tier2BuiltInOnDemand,
                severity: if m1_strict { Severity::Warning } else { Severity::Info },
                what_happened: format!("检测到 Tier 2 内置无线网卡：{chipset}（{hwid}）。"),
                why: "内置 PCIe 网卡采用按需临时接管模式：开启隔空投送期间会短暂借用内置 Wi-Fi，关闭或异常退出时自动归还 Windows 原厂驱动（需已安装内置无线电组件与 UMDF regproxy）。".into(),
                how_to_fix: how,
            }
        }
        Locale::EnUs => {
            let how = if m1_strict {
                format!(
                    "M1 prioritizes zero-interruption dedicated USB radios: plug in a Tier 1 USB adapter ({}) to use JustDrop immediately without interrupting Wi-Fi, or wait for the M3 built-in plugin release.",
                    format_tier1_usb_specs_text(locale)
                )
            } else {
                "Click \"Authorize & Enable Built-in PCIe\" above or enable on-demand takeover in Settings → Receiving & Radio Policy; or add a Tier 1 dedicated USB adapter for zero Wi-Fi interruption.".into()
            };
            GuidanceItem {
                code: GuidanceCode::Tier2BuiltInOnDemand,
                severity: if m1_strict { Severity::Warning } else { Severity::Info },
                what_happened: format!("Detected Tier 2 built-in wireless adapter: {chipset} ({hwid})."),
                why: "Built-in PCIe adapters use on-demand takeover via the UMDF regproxy and isolated radio plugin, temporarily borrowing built-in Wi-Fi while AirDrop is active and restoring your OEM driver automatically on stop or fault.".into(),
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
            what_happened: format!("检测到 Tier 3 实验性无线网卡：{chipset}（{hwid}）。"),
            why: "该网卡属于受关注的新一代芯片家族或少见 OEM 子系统变体，尚未完成完整双机回归验证，默认不会自动启用接管。".into(),
            how_to_fix: format!("如需立即获得稳定、零断网的 M1 体验，推荐使用 Tier 1 独立 USB 无线网卡：{specs}；也可在 M3+ 阶段于「高级设置」中手动开启实验性支持并反馈诊断包。"),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::Tier3ExperimentalAdapter,
            severity: Severity::Warning,
            what_happened: format!("Detected Tier 3 experimental wireless adapter: {chipset} ({hwid})."),
            why: "This adapter belongs to a newer Wi-Fi 7 generation or an untested OEM subsystem variant that has not yet completed full two-device regression testing.".into(),
            how_to_fix: format!("For stable, zero-interruption M1 operation today, use a Tier 1 dedicated USB adapter: {specs}. Alternatively, opt into experimental support under Advanced Settings once M3+ plugins are available."),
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
                    "高通（Qualcomm / Killer 1750）无线网卡未开放适用于 Windows 原始 802.11 AWDL 帧收发的公开固件与用户态驱动路径，无法直接接管。"
                }
                UnsupportedReason::BroadcomNoUserspaceDriver => {
                    "博通（Broadcom）无线网卡缺乏公开固件与开源用户态驱动接口，无法在 Windows 上收发原生 AWDL 帧。"
                }
                UnsupportedReason::LegacyWifiStandard => {
                    "老旧 802.11n 无线网卡不支持 Apple AWDL 所需的现代 5 GHz 信道同步与帧调度特性。"
                }
                UnsupportedReason::UnknownAdapter => {
                    "当前无线网卡不在 JustDrop 已验证的硬件支持数据库中，缺乏可用的用户态 AWDL 无线电驱动。"
                }
            };
            GuidanceItem {
                code: GuidanceCode::Tier4UnsupportedAdapter,
                severity: Severity::Error,
                what_happened: format!("当前检测到的无线网卡暂不支持：{chipset}（{hwid}）。"),
                why: why.into(),
                how_to_fix: format!(
                    "无需拆机更换内置网卡，只需插入一块低成本、即插即用的 Tier 1 独立 USB 无线网卡（完全不影响原 Wi-Fi 上网）。推荐规格（仅技术参数，无商业导流）：{specs}。"
                ),
            }
        }
        Locale::EnUs => {
            let why = match reason {
                UnsupportedReason::QualcommNoUserspaceDriver => {
                    "Qualcomm / Killer 1750 wireless adapters do not expose open firmware or a userspace driver path on Windows for raw 802.11 AWDL frame transmission."
                }
                UnsupportedReason::BroadcomNoUserspaceDriver => {
                    "Broadcom wireless adapters lack open firmware and an open-source userspace driver path required for native AWDL frames on Windows."
                }
                UnsupportedReason::LegacyWifiStandard => {
                    "Legacy 802.11n adapters lack the 5 GHz channel-synchronization and frame scheduling capabilities required by Apple AWDL."
                }
                UnsupportedReason::UnknownAdapter => {
                    "This wireless adapter is not in JustDrop's supported hardware catalog and has no available userspace AWDL radio backend."
                }
            };
            GuidanceItem {
                code: GuidanceCode::Tier4UnsupportedAdapter,
                severity: Severity::Error,
                what_happened: format!("Your detected wireless adapter is currently unsupported: {chipset} ({hwid})."),
                why: why.into(),
                how_to_fix: format!(
                    "No hardware disassembly is required—plug in a low-cost, plug-and-play Tier 1 dedicated USB Wi-Fi adapter (zero impact on your existing Wi-Fi). Recommended technical specs (no commercial links): {specs}."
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
            what_happened: "未检测到任何可用的无线网卡。".into(),
            why: "原生 Apple 隔空投送（AWDL）需要支持原始 802.11 帧收发的无线电硬件，无法仅通过有线网口运行。".into(),
            how_to_fix: format!(
                "请插入一块兼容的 Tier 1 独立 USB 无线网卡后重新检测。推荐技术规格（仅芯片与 VID/PID，无商业导流）：{specs}。"
            ),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::NoWirelessAdapterFound,
            severity: Severity::Error,
            what_happened: "No wireless network adapter was detected on this PC.".into(),
            why: "Native Apple AirDrop (AWDL) requires wireless radio hardware capable of raw 802.11 frames and cannot run over Ethernet alone.".into(),
            how_to_fix: format!(
                "Plug in a compatible Tier 1 dedicated USB wireless adapter and re-run detection. Recommended technical specs (chipset & VID/PID only, no commercial links): {specs}."
            ),
        },
    }
}

pub fn guidance_ble_radio_off(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BleRadioOff,
            severity: Severity::Warning,
            what_happened: "本机蓝牙开关当前处于关闭状态，仅能接收文件。".into(),
            why: "向附近 iPhone / iPad / Mac 主动发起隔空投送时，必须通过低功耗蓝牙（BLE）广播唤醒对方设备的 AWDL 无线电。".into(),
            how_to_fix: "请打开 Windows「设置 → 蓝牙和其他设备」并开启蓝牙开关，然后点击重新检测即可解锁双向收发。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BleRadioOff,
            severity: Severity::Warning,
            what_happened: "Bluetooth is currently turned off; JustDrop can only receive files.".into(),
            why: "Sending files to a nearby iPhone, iPad, or Mac requires a BLE advertisement to wake up the peer's AWDL radio.".into(),
            how_to_fix: "Open Windows Settings → Bluetooth & devices, turn Bluetooth on, and re-run detection to enable sending.".into(),
        },
    }
}

pub fn guidance_ble_peripheral_unsupported(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BlePeripheralUnsupported,
            severity: Severity::Warning,
            what_happened: "当前蓝牙适配器不支持 BLE 外设广播（Peripheral Role），仅可接收文件。".into(),
            why: "主动唤醒 Apple 设备发起发送需要 Windows 蓝牙硬件支持低功耗蓝牙外设广播角色。".into(),
            how_to_fix: "请更新蓝牙官方驱动，或使用支持蓝牙 5.0+ BLE 外设广播的 USB 蓝牙适配器；若仅需从 iPhone/Mac 接收文件则可直接使用。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BlePeripheralUnsupported,
            severity: Severity::Warning,
            what_happened: "Your Bluetooth adapter does not support BLE Peripheral Role; receive-only mode is available.".into(),
            why: "Waking nearby Apple devices to initiate outgoing AirDrop transfers requires BLE peripheral advertising support in the Bluetooth radio.".into(),
            how_to_fix: "Update your Bluetooth driver or attach a Bluetooth 5.0+ USB dongle that supports BLE Peripheral Role; receiving files from iPhone/Mac still works as-is.".into(),
        },
    }
}

pub fn guidance_ble_missing(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BleAdapterMissing,
            severity: Severity::Warning,
            what_happened: "未检测到支持低功耗蓝牙（BLE）的蓝牙适配器，当前仅可接收文件。".into(),
            why: "缺少蓝牙适配器时无法发送 BLE 唤醒信号来主动发现附近的 Apple 设备。".into(),
            how_to_fix: "请检查主板/BIOS 蓝牙开关与设备管理器驱动状态，或接入一枚支持 BLE 外设广播的 USB 蓝牙适配器。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BleAdapterMissing,
            severity: Severity::Warning,
            what_happened: "No Bluetooth Low Energy (BLE) adapter was found; only receiving is available.".into(),
            why: "Without a BLE radio, JustDrop cannot broadcast wake-up packets to discover nearby Apple devices for outgoing transfers.".into(),
            how_to_fix: "Verify Bluetooth is enabled in BIOS/Device Manager or plug in a BLE-capable USB Bluetooth adapter.".into(),
        },
    }
}

pub fn guidance_ble_service_stopped(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::BleServiceStopped,
            severity: Severity::Warning,
            what_happened: "Windows 蓝牙支持服务（bthserv）未运行。".into(),
            why: "蓝牙服务停止会导致 JustDrop 无法访问 WinRT 蓝牙广播接口，从而无法主动唤醒附近 Apple 设备。".into(),
            how_to_fix: "请在 Windows「服务」中启动「蓝牙支持服务（Bluetooth Support Service）」并将其设为手动或自动启动，然后重新检测。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::BleServiceStopped,
            severity: Severity::Warning,
            what_happened: "The Windows Bluetooth Support Service (bthserv) is not running.".into(),
            why: "When the Bluetooth service is stopped, JustDrop cannot access WinRT BLE advertising APIs to wake nearby Apple devices.".into(),
            how_to_fix: "Start \"Bluetooth Support Service\" (bthserv) in Windows Services and re-run detection.".into(),
        },
    }
}

pub fn guidance_conflicting_virtual_adapters(names: &[String], locale: Locale) -> GuidanceItem {
    let joined = names.join(", ");
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::ConflictingVirtualAdapter,
            severity: Severity::Warning,
            what_happened: format!("检测到可能冲突的残留虚拟网卡：{joined}。"),
            why: "残留的 awdl0 或其他 Wintun 虚拟网卡可能与 JustDrop 的 fe80::/64 链路本地路由冲突，导致发现超时或传输失败。".into(),
            how_to_fix: "请退出其他 AWDL 工具，并在开始菜单运行「JustDrop — 恢复 Windows Wi-Fi」（或执行 justdrop restore-wifi）清理残留虚拟网卡后重试。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::ConflictingVirtualAdapter,
            severity: Severity::Warning,
            what_happened: format!("Detected potentially conflicting virtual network adapter(s): {joined}."),
            why: "Residual awdl0 or Wintun interfaces from other tools can conflict with JustDrop's fe80::/64 link-local routing and cause discovery timeouts.".into(),
            how_to_fix: "Close other AWDL tools and run \"JustDrop — Restore Windows Wi-Fi\" (or `justdrop restore-wifi`) to clean up residual virtual adapters, then re-check.".into(),
        },
    }
}

pub fn guidance_missing_lock_memory(locale: Locale) -> GuidanceItem {
    match locale {
        Locale::ZhCn => GuidanceItem {
            code: GuidanceCode::MissingLockMemoryPrivilege,
            severity: Severity::Info,
            what_happened: "当前会话未检测到可用的「锁定内存页（SeLockMemoryPrivilege）」权限，且尚未检测到以 LocalSystem 运行的 JustDropService 系统服务。".into(),
            why: "Tier 1 独立 USB 无线电模式完全不需要此权限；仅在使用内置 PCIe 网卡的 UMDF 2 regproxy 用户态 AWE DMA 模式时才需要该权限。Windows 官方安装包注册的 JustDropService 以 LocalSystem 运行，天然拥有该权限；但以管理员身份手动运行便携版 `--sniff` / `--console` 时，交互用户令牌默认不带此权限。".into(),
            how_to_fix: "使用 USB 网卡无需任何操作；使用内置 PCIe 网卡时，请通过官方安装包安装并启动 JustDropService（LocalSystem），或在 `secpol.msc`（本地安全策略 → 本地策略 → 用户权限分配 → 锁定内存页）为当前账户授权并注销重新登录。".into(),
        },
        Locale::EnUs => GuidanceItem {
            code: GuidanceCode::MissingLockMemoryPrivilege,
            severity: Severity::Info,
            what_happened: "Lock Pages in Memory (SeLockMemoryPrivilege) is not held by the current token and no LocalSystem JustDropService installation was detected.".into(),
            why: "Tier 1 dedicated USB mode does NOT need this privilege; it is only required for built-in PCIe UMDF 2 regproxy user-mode AWE DMA. JustDropService installed as LocalSystem holds SeLockMemoryPrivilege automatically, whereas interactive Administrator shells (e.g. portable `--sniff` / `--console`) do not hold it by default.".into(),
            how_to_fix: "No action needed for USB adapters. For built-in PCIe mode, install and run JustDropService (LocalSystem), or grant \"Lock pages in memory\" in `secpol.msc` (Local Policies → User Rights Assignment) and sign out/in before running interactive CLI tools.".into(),
        },
    }
}
