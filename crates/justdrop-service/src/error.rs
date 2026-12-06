//! Structured error types and bilingual 3-part error payloads for `justdrop-service`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Convenience result alias for `justdrop-service`.
pub type Result<T> = std::result::Result<T, ServiceError>;

/// Stable machine-readable error codes returned by the Control Plane RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceErrorCode {
    /// Wire protocol version does not match `CONTROL_RPC_VERSION`.
    InvalidProtocolVersion,
    /// RPC method is not on the strict allowlist.
    MethodNotAllowed,
    /// Request parameters failed schema or policy validation.
    InvalidParams,
    /// Requested radio lifecycle transition is illegal from the current state.
    InvalidStateTransition,
    /// Hardware preflight rejected radio takeover (e.g. Tier 4 or unsupported OS).
    PreflightRejected,
    /// Named Pipe SDDL security descriptor violated JustDrop ACL policy.
    SddlPolicyViolation,
    /// Firewall rule attempted to widen beyond `awdl0` / `fe80::/64` / AirDrop ports.
    FirewallScopeViolation,
    /// AirDrop service is not running when an active-only operation was requested.
    NotRunning,
    /// Target transfer ID was not found among pending/active transfers.
    TransferNotFound,
    /// Diagnostics subsystem returned an error.
    DiagnosticsError,
    /// Protocol core (`justdrop-core`) returned an error.
    CoreError,
    /// Radio abstraction layer (`justdrop-radio-proto`) returned an error.
    RadioError,
    /// Control plane IPC transport or framing error.
    IpcError,
    /// Watchdog, process supervision, or Wi-Fi recovery failure.
    WatchdogError,
    /// Windows Service Control Manager (SCM) error.
    WindowsServiceError,
    /// Underlying filesystem or OS I/O error.
    IoError,
    /// Apple ID / Contacts Only identity store error.
    IdentityError,
    /// Auto-updater verification or install-guard error.
    UpdateError,
}

/// Structured bilingual 3-part RPC error ("what happened + why + how to fix")
/// aligned with `docs/UI_DESIGN.md` §3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    /// Stable machine-readable error code.
    pub code: ServiceErrorCode,
    /// Concise technical message for logs and developers.
    pub message: String,
    /// English: what happened.
    pub what_happened_en: String,
    /// English: why it happened.
    pub why_en: String,
    /// English: how the user can resolve it.
    pub how_to_fix_en: String,
    /// Simplified Chinese: what happened.
    pub what_happened_zh: String,
    /// Simplified Chinese: why it happened.
    pub why_zh: String,
    /// Simplified Chinese: how the user can resolve it.
    pub how_to_fix_zh: String,
}

/// Top-level error type for `justdrop-service`.
#[derive(Debug, Error)]
pub enum ServiceError {
    /// RPC protocol version mismatch.
    #[error("unsupported control RPC version {got} (expected {expected})")]
    InvalidProtocolVersion {
        /// Expected protocol version.
        expected: u32,
        /// Received protocol version.
        got: u32,
    },

    /// Unknown or disallowed RPC method rejected by the strict allowlist.
    #[error("RPC method '{method}' is not allowed")]
    MethodNotAllowed {
        /// Rejected method string.
        method: String,
    },

    /// Malformed or invalid RPC parameters.
    #[error("invalid RPC parameters: {reason}")]
    InvalidParams {
        /// Validation failure explanation.
        reason: String,
    },

    /// Illegal state transition in the radio lifecycle state machine.
    #[error("invalid radio state transition {from} -> {to}: {reason}")]
    InvalidStateTransition {
        /// Starting state name.
        from: String,
        /// Attempted target state name.
        to: String,
        /// Explanation of why the transition is forbidden.
        reason: String,
    },

    /// Preflight gate refused radio takeover due to incompatible hardware/OS.
    #[error("hardware preflight rejected takeover ({verdict}): {reason}")]
    PreflightRejected {
        /// Diagnostic verdict summary.
        verdict: String,
        /// Actionable rejection reason.
        reason: String,
    },

    /// SDDL security descriptor failed strict local-only ACL validation.
    #[error("SDDL ACL policy violation: {reason}")]
    SddlPolicyViolation {
        /// Specific policy rule violated.
        reason: String,
    },

    /// Firewall rule attempted to violate `awdl0` + `fe80::/64` isolation.
    #[error("firewall scope policy violation: {reason}")]
    FirewallScopeViolation {
        /// Specific scope constraint violated.
        reason: String,
    },

    /// Operation requires an active AirDrop radio session.
    #[error("AirDrop service is not running (current state: {state})")]
    NotRunning {
        /// Current lifecycle state.
        state: String,
    },

    /// Transfer identifier was not found.
    #[error("transfer {id} not found")]
    TransferNotFound {
        /// Requested transfer ID.
        id: u64,
    },

    /// Error propagated from `justdrop-diag`.
    #[error("diagnostics error: {0}")]
    Diag(#[from] justdrop_diag::DiagError),

    /// Error propagated from `justdrop-core`.
    #[error("core protocol error: {0}")]
    Core(#[from] justdrop_core::CoreError),

    /// Error propagated from `justdrop-radio-proto`.
    #[error("radio protocol error: {0}")]
    Radio(#[from] justdrop_radio_proto::RadioError),

    /// Error propagated from `justdrop-identity`.
    #[error("identity store error: {0}")]
    Identity(#[from] justdrop_identity::IdentityError),

    /// Error propagated from the M4 auto-updater.
    #[error("auto-update error: {0}")]
    Update(#[from] crate::updater::UpdateError),

    /// Control plane IPC error.
    #[error("IPC error: {reason}")]
    Ipc {
        /// Description of the IPC failure.
        reason: String,
    },

    /// Watchdog, Job Object, or Wi-Fi restore error.
    #[error("watchdog/recovery error: {reason}")]
    Watchdog {
        /// Description of the watchdog failure.
        reason: String,
    },

    /// Windows SCM host error.
    #[error("Windows service error: {reason}")]
    WindowsService {
        /// Description of the SCM failure.
        reason: String,
    },

    /// Filesystem or OS I/O error with context.
    #[error("I/O error during {context}: {source}")]
    Io {
        /// Operation that failed.
        context: String,
        /// Underlying `std::io::Error`.
        #[source]
        source: std::io::Error,
    },
}

impl ServiceError {
    /// Wraps an `std::io::Error` with operation context.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Returns the stable machine-readable [`ServiceErrorCode`] for this error.
    pub const fn code(&self) -> ServiceErrorCode {
        match self {
            Self::InvalidProtocolVersion { .. } => ServiceErrorCode::InvalidProtocolVersion,
            Self::MethodNotAllowed { .. } => ServiceErrorCode::MethodNotAllowed,
            Self::InvalidParams { .. } => ServiceErrorCode::InvalidParams,
            Self::InvalidStateTransition { .. } => ServiceErrorCode::InvalidStateTransition,
            Self::PreflightRejected { .. } => ServiceErrorCode::PreflightRejected,
            Self::SddlPolicyViolation { .. } => ServiceErrorCode::SddlPolicyViolation,
            Self::FirewallScopeViolation { .. } => ServiceErrorCode::FirewallScopeViolation,
            Self::NotRunning { .. } => ServiceErrorCode::NotRunning,
            Self::TransferNotFound { .. } => ServiceErrorCode::TransferNotFound,
            Self::Diag(_) => ServiceErrorCode::DiagnosticsError,
            Self::Core(_) => ServiceErrorCode::CoreError,
            Self::Radio(_) => ServiceErrorCode::RadioError,
            Self::Identity(_) => ServiceErrorCode::IdentityError,
            Self::Update(_) => ServiceErrorCode::UpdateError,
            Self::Ipc { .. } => ServiceErrorCode::IpcError,
            Self::Watchdog { .. } => ServiceErrorCode::WatchdogError,
            Self::WindowsService { .. } => ServiceErrorCode::WindowsServiceError,
            Self::Io { .. } => ServiceErrorCode::IoError,
        }
    }

    /// Converts this error into a bilingual 3-part [`RpcError`] payload.
    pub fn to_rpc_error(&self) -> RpcError {
        let code = self.code();
        let message = self.to_string();
        match self {
            Self::InvalidProtocolVersion { expected, got } => RpcError {
                code,
                message,
                what_happened_en: format!("Control protocol version {got} is not supported."),
                why_en: format!("justdrop-service requires control RPC protocol v{expected}."),
                how_to_fix_en: "Update JustDrop client and service so both run the same version."
                    .into(),
                what_happened_zh: format!("不支持控制通道协议版本 {got}。"),
                why_zh: format!("justdrop-service 需要控制 RPC 协议 v{expected}。"),
                how_to_fix_zh: "请将 JustDrop 客户端与系统服务更新到相同版本。".into(),
            },
            Self::MethodNotAllowed { method } => RpcError {
                code,
                message,
                what_happened_en: format!("RPC method '{method}' was blocked by the service."),
                why_en: "Only explicitly allowlisted control methods are permitted on the service pipe.".into(),
                how_to_fix_en: "Check that the client uses a documented JustDrop Control v1 method.".into(),
                what_happened_zh: format!("服务已拦截未允许的 RPC 方法“{method}”。"),
                why_zh: "系统服务控制管道仅接受显式白名单内的控制方法。".into(),
                how_to_fix_zh: "请确认客户端调用的是 JustDrop Control v1 规范内的方法。".into(),
            },
            Self::InvalidParams { reason } => RpcError {
                code,
                message,
                what_happened_en: "The request parameters are invalid.".into(),
                why_en: reason.clone(),
                how_to_fix_en: "Verify the parameter names, types, and value ranges and retry."
                    .into(),
                what_happened_zh: "请求参数无效。".into(),
                why_zh: reason.clone(),
                how_to_fix_zh: "请检查参数名称、类型和取值范围后重试。".into(),
            },
            Self::InvalidStateTransition { from, to, reason } => RpcError {
                code,
                message,
                what_happened_en: format!("Cannot switch radio state from {from} to {to}."),
                why_en: reason.clone(),
                how_to_fix_en:
                    "Wait for the current transition to finish, or run Restore Wi-Fi to reset to Idle."
                        .into(),
                what_happened_zh: format!("无法将无线电状态从 {from} 切换至 {to}。"),
                why_zh: reason.clone(),
                how_to_fix_zh: "请等待当前状态切换完成，或执行「恢复 Wi-Fi」重置为空闲状态。"
                    .into(),
            },
            Self::PreflightRejected { verdict, reason } => {
                build_preflight_rejected_rpc_error(code, message, verdict, reason)
            }
            Self::SddlPolicyViolation { reason } => RpcError {
                code,
                message,
                what_happened_en: "Refused to apply an unsafe Named Pipe access control policy."
                    .into(),
                why_en: reason.clone(),
                how_to_fix_en:
                    "Use the default JustDrop SDDL restricting access to SYSTEM, Administrators, and Interactive User."
                        .into(),
                what_happened_zh: "已拒绝应用不安全的命名管道访问控制策略（SDDL）。".into(),
                why_zh: reason.clone(),
                how_to_fix_zh:
                    "请使用默认 SDDL，仅允许 SYSTEM、Administrators 与当前交互式登录用户访问。"
                        .into(),
            },
            Self::FirewallScopeViolation { reason } => RpcError {
                code,
                message,
                what_happened_en: "Blocked an overly broad Windows Firewall rule.".into(),
                why_en: reason.clone(),
                how_to_fix_en:
                    "Restrict JustDrop inbound rules strictly to interface awdl0 and IPv6 link-local fe80::/64."
                        .into(),
                what_happened_zh: "已阻止超出安全范围的 Windows 防火墙规则。".into(),
                why_zh: reason.clone(),
                how_to_fix_zh:
                    "JustDrop 入站防火墙规则必须严格限定在 awdl0 接口且源地址为 fe80::/64。"
                        .into(),
            },
            Self::NotRunning { state } => RpcError {
                code,
                message,
                what_happened_en: "AirDrop is currently not active.".into(),
                why_en: format!("The service is in state {state}."),
                how_to_fix_en: "Enable AirDrop first before listing peers or sending files.".into(),
                what_happened_zh: "AirDrop 当前未处于运行状态。".into(),
                why_zh: format!("服务当前状态为 {state}。"),
                how_to_fix_zh: "请先开启 AirDrop，再搜索附近设备或发送文件。".into(),
            },
            Self::TransferNotFound { id } => RpcError {
                code,
                message,
                what_happened_en: format!("Transfer #{id} was not found."),
                why_en: "The transfer may have already completed, timed out, or been withdrawn."
                    .into(),
                how_to_fix_en: "Ask the sender to re-initiate the AirDrop transfer if still needed."
                    .into(),
                what_happened_zh: format!("未找到编号为 #{id} 的传输任务。"),
                why_zh: "该传输可能已完成、超时或已被发送方取消。".into(),
                how_to_fix_zh: "如仍需接收，请让发送方重新发起 AirDrop 传输。".into(),
            },
            _ => RpcError {
                code,
                message: message.clone(),
                what_happened_en: "A JustDrop service operation failed.".into(),
                why_en: message.clone(),
                how_to_fix_en:
                    "Check service logs, try Restore Wi-Fi if networking is affected, or export a redacted diagnostic bundle."
                        .into(),
                what_happened_zh: "JustDrop 服务操作执行失败。".into(),
                why_zh: message,
                how_to_fix_zh:
                    "请查看服务日志；如网络异常可执行「恢复 Wi-Fi」，或导出脱敏诊断包反馈。"
                        .into(),
            },
        }
    }
}

fn extract_between<'a>(haystack: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let rest = haystack.split_once(start)?.1;
    let extracted = rest.split_once(end)?.0.trim();
    if extracted.is_empty() {
        None
    } else {
        Some(extracted)
    }
}

fn localize_verdict_zh(verdict: &str) -> &'static str {
    match verdict {
        "Ready" => "硬件就绪",
        "ReceiveOnly" => "仅可接收",
        "NeedsCompatibleAdapter" => "需要兼容无线网卡",
        "UnsupportedOs" => "操作系统不受支持",
        _ => "未通过硬件兼容性预检",
    }
}

fn build_preflight_rejected_rpc_error(
    code: ServiceErrorCode,
    message: String,
    verdict: &str,
    reason: &str,
) -> RpcError {
    if reason.contains("PCIe takeover is not authorized") {
        let adapter_desc = extract_between(reason, "adapter ", " found");
        let (why_en, why_zh) = match adapter_desc {
            Some(desc) => (
                format!(
                    "Detected supported built-in adapter {desc}, but JustDrop does not borrow built-in Wi-Fi until you explicitly authorize PCIe mode."
                ),
                format!(
                    "已检测到受支持的内置无线网卡 {desc}，但为避免意外中断当前 Wi-Fi，默认不会自动接管内置网卡。"
                ),
            ),
            None => (
                "A supported built-in PCIe Wi-Fi adapter was detected, but PCIe takeover has not been authorized yet."
                    .into(),
                "已检测到受支持的内置 PCIe 无线网卡，但您尚未开启内置网卡按需接管授权。".into(),
            ),
        };
        return RpcError {
            code,
            message,
            what_happened_en: "Built-in PCIe Wi-Fi takeover is not authorized yet.".into(),
            why_en,
            how_to_fix_en: "Click \"Authorize & Enable Built-in PCIe\" below, enable it in Settings → Receiving & Radio Policy, or plug in a Tier 1 dedicated USB adapter for zero Wi-Fi interruption.".into(),
            what_happened_zh: "尚未授权接管内置 PCIe 无线网卡，暂未开启 AirDrop。".into(),
            why_zh,
            how_to_fix_zh: "请点击下方「授权并开启内置 PCIe 模式」，或在「设置 → 接收与无线电策略」中开启内置网卡按需接管；如需全程不断网，也可接入 Tier 1 独立 USB 无线网卡。".into(),
        };
    }

    if reason.contains("virtual CD-ROM mode") {
        let adapter_desc = extract_between(reason, "USB adapter ", " is in virtual CD-ROM mode");
        let (why_en, why_zh) = match adapter_desc {
            Some(desc) => (
                format!(
                    "USB adapter {desc} is currently in virtual driver CD-ROM mode and must be mode-switched before AWDL takeover."
                ),
                format!(
                    "检测到兼容 USB 无线网卡 {desc} 当前处于虚拟驱动光驱模式，需先切换为无线网卡模式。"
                ),
            ),
            None => (
                "A compatible USB wireless adapter is stuck in virtual driver CD-ROM mode.".into(),
                "检测到兼容 USB 无线网卡当前处于虚拟驱动光驱模式，需先切换为无线网卡模式。".into(),
            ),
        };
        return RpcError {
            code,
            message,
            what_happened_en: "USB wireless adapter requires mode-switch before enabling AirDrop."
                .into(),
            why_en,
            how_to_fix_en: "Eject the virtual driver CD-ROM in File Explorer (or run USB mode-switch), then refresh Hardware Compatibility.".into(),
            what_happened_zh: "USB 无线网卡需先退出虚拟光驱模式才能开启 AirDrop。".into(),
            why_zh,
            how_to_fix_zh: "请在「此电脑」中右键弹出该虚拟光盘（或执行 USB 切模），然后打开「兼容性检测」刷新识别。".into(),
        };
    }

    if reason.contains("conflicting virtual network adapters") {
        let conflicts = extract_between(reason, "detected (", ")");
        let (why_en, why_zh) = match conflicts {
            Some(names) => (
                format!(
                    "Residual virtual network adapter(s) ({names}) conflict with JustDrop's awdl0 link-local routing."
                ),
                format!(
                    "检测到残留冲突虚拟网卡（{names}），可能干扰 JustDrop 的 awdl0 本地链路路由。"
                ),
            ),
            None => (
                "Residual virtual network adapters conflict with JustDrop's awdl0 interface."
                    .into(),
                "检测到残留的虚拟网卡冲突，可能干扰 JustDrop 的 awdl0 本地链路路由。".into(),
            ),
        };
        return RpcError {
            code,
            message,
            what_happened_en: "Conflicting virtual network adapters blocked AirDrop startup."
                .into(),
            why_en,
            how_to_fix_en: "Open About → Restore Windows Wi-Fi to clean up residual virtual adapters, then try again.".into(),
            what_happened_zh: "检测到冲突虚拟网卡，已暂停开启 AirDrop。".into(),
            why_zh,
            how_to_fix_zh: "请前往「关于 → 恢复 Windows Wi-Fi」清理残留虚拟网卡后再重试。".into(),
        };
    }

    if verdict == "UnsupportedOs" || reason.starts_with("unsupported OS:") {
        let os_detail = reason
            .strip_prefix("unsupported OS:")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (why_en, why_zh) = match os_detail {
            Some(os) => (
                format!(
                    "Current operating system ({os}) does not meet JustDrop's minimum requirement (64-bit Windows 10 2004 / Build 19041 or later)."
                ),
                format!(
                    "当前操作系统（{os}）低于 JustDrop 最低运行要求（需 64 位 Windows 10 2004 / Build 19041 及以上）。"
                ),
            ),
            None => (
                "JustDrop requires 64-bit Windows 10 2004 (Build 19041) or Windows 11.".into(),
                "JustDrop 需要 64 位 Windows 10 2004 (Build 19041) 或 Windows 11。".into(),
            ),
        };
        return RpcError {
            code,
            message,
            what_happened_en: "This Windows version is not supported by JustDrop.".into(),
            why_en,
            how_to_fix_en: "Upgrade to 64-bit Windows 10 2004 (Build 19041+) or Windows 11.".into(),
            what_happened_zh: "当前系统版本不受 JustDrop 支持。".into(),
            why_zh,
            how_to_fix_zh: "请将系统升级至 64 位 Windows 10 2004 (Build 19041+) 或 Windows 11。"
                .into(),
        };
    }

    let why_zh = if reason == "no compatible wireless adapter detected" {
        "未检测到支持原生隔空投送（AWDL）的兼容无线网卡。".into()
    } else if let Some(adapter_name) = extract_between(reason, "adapter '", "'") {
        format!("当前无线网卡（{adapter_name}）暂不支持原生隔空投送（AWDL）无线电接管。")
    } else {
        format!(
            "前置硬件兼容性预检结论为「{}」，当前无线网卡暂无法用于隔空投送。",
            localize_verdict_zh(verdict)
        )
    };

    RpcError {
        code,
        message,
        what_happened_en: "AirDrop could not be enabled on this computer.".into(),
        why_en: format!("Preflight check returned {verdict}: {reason}"),
        how_to_fix_en:
            "Open Hardware Compatibility to inspect adapter tiers or plug in a recommended Tier 1 USB Wi-Fi adapter."
                .into(),
        what_happened_zh: "当前无法在此电脑上开启 AirDrop。".into(),
        why_zh,
        how_to_fix_zh:
            "请打开「兼容性检测」查看网卡分层状态，或接入推荐的 Tier 1 独立 USB 无线网卡。"
                .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_pcie_unauthorized_error_is_fully_localized_in_zh() {
        let err = ServiceError::PreflightRejected {
            verdict: "NeedsCompatibleAdapter".into(),
            reason: "only built-in Tier2 adapter Realtek RTL8852CE (PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01) found, but PCIe takeover is not authorized (plug in a Tier 1 USB adapter or authorize PCIe mode)".into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::PreflightRejected);
        assert!(rpc.what_happened_zh.contains("尚未授权"));
        assert!(rpc.why_zh.contains("Realtek RTL8852CE"));
        assert!(!rpc.why_zh.contains("NeedsCompatibleAdapter"));
        assert!(!rpc.why_zh.contains("only built-in"));
        assert!(rpc.how_to_fix_zh.contains("授权并开启内置 PCIe 模式"));
    }

    #[test]
    fn preflight_tier4_error_does_not_leak_raw_english_in_zh() {
        let err = ServiceError::PreflightRejected {
            verdict: "NeedsCompatibleAdapter".into(),
            reason: "adapter 'Qualcomm FastConnect 7800' (Qualcomm, PCI\\VEN_17CB&DEV_1107) is Tier4 (unsupported for AWDL takeover)".into(),
        };
        let rpc = err.to_rpc_error();
        assert!(rpc.why_zh.contains("Qualcomm FastConnect 7800"));
        assert!(!rpc.why_zh.contains("NeedsCompatibleAdapter"));
        assert!(!rpc.why_zh.contains("unsupported for AWDL takeover"));
    }
}
