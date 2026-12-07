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
            Self::Ipc { reason } | Self::Watchdog { reason } => {
                build_radio_or_ipc_rpc_error(code, message, reason)
            }
            Self::Identity(id_err) => build_identity_rpc_error(code, message, id_err),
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

fn build_identity_rpc_error(
    code: ServiceErrorCode,
    message: String,
    err: &justdrop_identity::IdentityError,
) -> RpcError {
    use justdrop_identity::IdentityError;
    match err {
        IdentityError::NotSignedIn => RpcError {
            code,
            message,
            what_happened_en: "Apple ID sign-in is required for this operation.".into(),
            why_en: "Contacts Only mode and contact management require an active Apple ID identity session.".into(),
            how_to_fix_en: "Sign in with your Apple ID in JustDrop Settings first, or switch visibility to Everyone (10 minutes).".into(),
            what_happened_zh: "此操作需要先登录 Apple ID。".into(),
            why_zh: "「仅限联系人」模式与信任联系人管理依赖有效的 Apple ID 身份会话。".into(),
            how_to_fix_zh: "请先在 JustDrop 设置中登录 Apple ID，或先切换为「所有人（10 分钟）」。".into(),
        },
        IdentityError::InvalidSession { reason }
            if reason.to_ascii_lowercase().contains("expired") =>
        {
            RpcError {
                code,
                message,
                what_happened_en: "Your Apple ID identity session has expired.".into(),
                why_en: "Contacts Only verification cannot accept peers after the short-lived identity certificate expires.".into(),
                how_to_fix_en: "Sign in again in JustDrop Settings to renew your Apple ID session, or temporarily use Everyone (10 minutes).".into(),
                what_happened_zh: "您的 Apple ID 身份会话已过期。".into(),
                why_zh: "短期身份证书过期后，无法进行「仅限联系人」加密核验。".into(),
                how_to_fix_zh: "请在 JustDrop 设置中重新登录 Apple ID 以刷新会话，或临时切换为「所有人（10 分钟）」。".into(),
            }
        }
        IdentityError::Dpapi { .. } | IdentityError::SecretStore { .. } => RpcError {
            code,
            message,
            what_happened_en: "Could not read or write the encrypted Apple ID credential store.".into(),
            why_en: "The saved Windows DPAPI session file may be unreadable (for example, after a Windows password reset or file corruption).".into(),
            how_to_fix_en: "Sign in to your Apple ID again in JustDrop Settings to replace the saved credential file cleanly.".into(),
            what_happened_zh: "无法读取或写入已加密的 Apple ID 凭据存储。".into(),
            why_zh: "已保存的 Windows DPAPI 会话文件可能已损坏，或在重置 Windows 密码后无法解密。".into(),
            how_to_fix_zh: "请在 JustDrop 设置中重新登录 Apple ID，系统将自动覆盖重建凭据文件。".into(),
        },
        _ => RpcError {
            code,
            message: message.clone(),
            what_happened_en: "Apple ID identity operation failed.".into(),
            why_en: err.to_string(),
            how_to_fix_en: "Check the provided Apple ID session, contact email/phone, or certificate format and retry.".into(),
            what_happened_zh: "Apple ID 身份操作失败。".into(),
            why_zh: err.to_string(),
            how_to_fix_zh: "请检查提供的 Apple ID 会话、联系人邮箱/手机号或证书格式后重试。".into(),
        },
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

    if reason.contains("cataloged; userspace radio driver bring-up") {
        let adapter_name = extract_between(reason, "adapter '", "'");
        let (why_en, why_zh) = match adapter_name {
            Some(name) => (
                format!(
                    "Adapter '{name}' is recognized in the compatibility catalog, but its userspace AWDL radio driver bring-up is not yet complete."
                ),
                format!(
                    "已识别无线网卡「{name}」，但该型号的用户态 AWDL 无线电驱动尚在适配中，暂未开放正式接管。"
                ),
            ),
            None => (
                "The detected wireless adapter is cataloged, but its userspace AWDL driver bring-up is not yet complete.".into(),
                "当前检测到的无线网卡尚在驱动适配中，暂未开放正式接管。".into(),
            ),
        };
        return RpcError {
            code,
            message,
            what_happened_en: "This wireless adapter's userspace driver is not yet ready for AWDL."
                .into(),
            why_en,
            how_to_fix_en: "Plug in a supported Tier 1 USB Wi-Fi adapter (RTL8812BU) for zero Wi-Fi interruption, or open Hardware Compatibility for details.".into(),
            what_happened_zh: "当前无线网卡驱动尚在适配中，暂无法开启 AirDrop。".into(),
            why_zh,
            how_to_fix_zh: "建议接入已就绪的 Tier 1 独立 USB 无线网卡（RTL8812BU）获得全程不断网体验，或打开「兼容性检测」查看详情。".into(),
        };
    }

    if reason.contains("currently disabled in Windows Device Manager") {
        let adapter_name = extract_between(reason, "adapter '", "'");
        let (why_en, why_zh) = match adapter_name {
            Some(name) => (
                format!("Compatible wireless adapter '{name}' is currently disabled in Windows."),
                format!("兼容无线网卡「{name}」当前在 Windows 设备管理器中处于已禁用状态。"),
            ),
            None => (
                "A compatible wireless adapter is present, but it is currently disabled in Windows."
                    .into(),
                "已检测到兼容无线网卡，但当前在 Windows 中处于已禁用状态。".into(),
            ),
        };
        return RpcError {
            code,
            message,
            what_happened_en: "Compatible wireless adapter is disabled.".into(),
            why_en,
            how_to_fix_en: "Enable the wireless adapter in Windows Device Manager or Network Connections, then retry.".into(),
            what_happened_zh: "兼容无线网卡当前已被禁用。".into(),
            why_zh,
            how_to_fix_zh: "请在 Windows「设备管理器」或「网络连接」中启用该无线网卡后重试。".into(),
        };
    }

    if reason.contains(" is Tier3 ") {
        const WHAT_EN: &str = "Experimental Tier 3 PCIe Wi-Fi mode is not enabled yet.";
        const WHAT_ZH: &str = "尚未开启 Tier 3 实验性 PCIe 网卡支持，暂未开启 AirDrop。";
        const WHY_NONE_EN: &str = concat!(
            "Detected an experimental Tier 3 built-in wireless adapter, ",
            "which requires explicit opt-in before takeover.",
        );
        const WHY_NONE_ZH: &str =
            "已检测到 Tier 3 实验性内置无线网卡，需手动开启实验模式授权后方可接管。";
        const HOW_EN: &str = concat!(
            "Open Hardware Compatibility or Settings → Receiving & Radio Policy to opt into ",
            "experimental Tier 3 PCIe support, or plug in a Tier 1 dedicated USB adapter for ",
            "zero Wi-Fi interruption.",
        );
        const HOW_ZH: &str = concat!(
            "请前往「兼容性检测」或「设置 → 接收与无线电策略」手动开启实验性 Tier 3 支持；",
            "如需全程不断网，推荐接入 Tier 1 独立 USB 无线网卡。",
        );
        let adapter_name = extract_between(reason, "adapter '", "'");
        let (why_en, why_zh) = match adapter_name {
            Some(name) => (
                format!(
                    "Detected experimental Tier 3 built-in adapter '{name}', \
                     which is disabled by default until you explicitly opt in."
                ),
                format!(
                    "已检测到 Tier 3 实验性内置无线网卡（{name}），\
                     为保障现有 Wi-Fi 稳定性，该模式默认关闭。"
                ),
            ),
            None => (WHY_NONE_EN.into(), WHY_NONE_ZH.into()),
        };
        return RpcError {
            code,
            message,
            what_happened_en: WHAT_EN.into(),
            why_en,
            how_to_fix_en: HOW_EN.into(),
            what_happened_zh: WHAT_ZH.into(),
            why_zh,
            how_to_fix_zh: HOW_ZH.into(),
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

fn build_radio_or_ipc_rpc_error(code: ServiceErrorCode, message: String, reason: &str) -> RpcError {
    let lower = reason.to_ascii_lowercase();

    if lower.contains("invalid pcie hardware_id") {
        return RpcError {
            code,
            message,
            what_happened_en:
                "Refused to bind built-in PCIe adapter due to an invalid Hardware ID.".into(),
            why_en: "The reported PCIe Hardware ID failed strict safety validation before invoking driver binding.".into(),
            how_to_fix_en:
                "Re-run Hardware Compatibility to refresh adapter detection, or use a Tier 1 USB Wi-Fi adapter."
                    .into(),
            what_happened_zh: "内置 PCIe 无线网卡硬件 ID 校验未通过，已拒绝执行驱动绑定。".into(),
            why_zh: "系统服务在调用驱动绑定前对 PCIe 硬件 ID 执行了严格安全校验，当前值不符合规范。".into(),
            how_to_fix_zh:
                "请重新运行「兼容性检测」刷新网卡信息，或改用推荐的 Tier 1 独立 USB 无线网卡。"
                    .into(),
        };
    }

    if lower.contains("install-regproxy.ps1 failed")
        || lower.contains("install-regproxy.ps1 succeeded")
        || (lower.contains("regproxy")
            && (lower.contains("did not appear") || lower.contains("failed for")))
    {
        let settle_timeout = lower.contains("did not appear");
        let (why_en, why_zh) = if settle_timeout {
            (
                "JustDrop ran install-regproxy.ps1, but the UMDF 2 regproxy device interface ({8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}) did not come online before timeout. Your original Windows OEM Wi-Fi driver has been automatically rolled back.".into(),
                "已执行 install-regproxy.ps1 绑定脚本，但 UMDF 2 regproxy 设备接口（{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}）未在超时时间内就绪；系统已自动回滚原厂 Windows Wi-Fi 驱动以保障不断网。".into(),
            )
        } else {
            (
                "Automatic UMDF 2 regproxy driver binding (install-regproxy.ps1) failed. JustDrop has automatically rolled back to your original Windows OEM Wi-Fi driver.".into(),
                "自动绑定 UMDF 2 regproxy 驱动（install-regproxy.ps1）执行失败，JustDrop 已自动回滚恢复原厂 Windows Wi-Fi 驱动。".into(),
            )
        };
        return RpcError {
            code,
            message,
            what_happened_en:
                "Failed to bind built-in PCIe Wi-Fi adapter to the JustDrop regproxy driver."
                    .into(),
            why_en,
            how_to_fix_en:
                "Check C:\\ProgramData\\JustDrop\\logs\\justdrop-service.log for details. If Wi-Fi has not reconnected, run Restore Windows Wi-Fi, or plug in a Tier 1 USB adapter for zero-interruption AirDrop."
                    .into(),
            what_happened_zh: "内置 PCIe 无线网卡自动绑定 JustDrop 驱动（regproxy）失败。".into(),
            why_zh,
            how_to_fix_zh:
                "请查看 C:\\ProgramData\\JustDrop\\logs\\justdrop-service.log 获取详细日志；若系统 Wi-Fi 尚未重连，可执行「恢复 Windows Wi-Fi」，或接入 Tier 1 独立 USB 网卡获得全程不断网体验。"
                    .into(),
        };
    }

    if lower.contains("firmware")
        && (lower.contains("not found")
            || lower.contains("missing")
            || lower.contains("mismatch")
            || lower.contains("invalid")
            || lower.contains("sha-256"))
    {
        let fw_rel = extract_between(reason, "firmware '", "'");
        let (why_en, how_to_fix_en, why_zh, how_to_fix_zh) = match fw_rel {
            Some(rel) => {
                let win_rel = rel.replace('/', "\\");
                (
                    format!(
                        "Required chipset firmware '{rel}' was not found or failed integrity validation before starting the radio backend (your Windows Wi-Fi was not interrupted)."
                    ),
                    format!(
                        "Reinstall JustDrop (Full installation) or place the verified upstream linux-firmware file at C:\\ProgramData\\JustDrop\\firmware\\{win_rel} (with LICENCE.rtlwifi_firmware.txt) and retry."
                    ),
                    format!(
                        "在启动无线电后端前未找到所需的 Realtek 固件文件（{rel}），或该文件未通过完整性/安全校验；为保护网络，本次未中断当前 Windows Wi-Fi。"
                    ),
                    format!(
                        "请使用官方完整安装包修复安装，或将官方 linux-firmware 仓库中对应版本的固件文件放入 C:\\ProgramData\\JustDrop\\firmware\\{win_rel}（建议同时放置 LICENCE.rtlwifi_firmware.txt）后重试。"
                    ),
                )
            }
            None => (
                format!("Radio backend firmware check failed: {reason}"),
                "Reinstall JustDrop (Full installation) or place the verified Realtek firmware file under C:\\ProgramData\\JustDrop\\firmware\\ (e.g. rtw89\\rtw8852c_fw-1.bin, rtlwifi\\rtl8821aefw_29.bin, or rtw88\\rtw8822b_fw.bin) and retry.".into(),
                "JustDrop 出于开源许可与安全校验要求，启动无线电后端前需在本地找到并通过 SHA-256 校验对应的 Realtek 固件文件。".into(),
                "请使用官方完整安装包修复安装，或将对应的 Realtek 固件文件放入 C:\\ProgramData\\JustDrop\\firmware\\ 目录（如 rtw89\\rtw8852c_fw-1.bin、rtlwifi\\rtl8821aefw_29.bin 或 rtw88\\rtw8822b_fw.bin）后重试。".into(),
            ),
        };
        return RpcError {
            code,
            message,
            what_happened_en:
                "Required wireless chipset firmware is missing or failed verification.".into(),
            why_en,
            how_to_fix_en,
            what_happened_zh: "缺少无线网卡固件或固件校验未通过，无线电后端未能启动。".into(),
            why_zh,
            how_to_fix_zh,
        };
    }

    if lower.contains("bound to regproxy")
        || (lower.contains("regproxy")
            && (lower.contains("not found")
                || lower.contains("missing")
                || lower.contains("not installed")
                || lower.contains("cannot bind")))
    {
        return RpcError {
            code,
            message,
            what_happened_en:
                "Built-in PCIe Wi-Fi adapter is not bound to the JustDrop regproxy driver.".into(),
            why_en: "Your built-in PCIe Wi-Fi card is authorized, but the UMDF 2 regproxy driver package (justdrop_regproxy.dll) is missing from the installation directory or has not been bound yet.".into(),
            how_to_fix_en: "Reinstall JustDrop using the official Full installer (including the built-in PCIe regproxy component) and retry, or plug in a recommended Tier 1 USB Wi-Fi adapter (RTL8812BU / RTL8912AU) for zero Wi-Fi interruption.".into(),
            what_happened_zh:
                "内置 PCIe 无线网卡尚未绑定 JustDrop 驱动（regproxy），无法启动隔空投送无线电。".into(),
            why_zh: "已检测到内置 PCIe 网卡并完成接管授权，但当前安装目录缺少 UMDF 2 regproxy 驱动组件（justdrop_regproxy.dll）或网卡尚未完成绑定。".into(),
            how_to_fix_zh: "请使用官方完整安装包重新安装（勾选内置 PCIe 网卡驱动代理组件）后重试；如需全程不中断现有 Wi-Fi，也可接入推荐的 Tier 1 独立 USB 无线网卡（RTL8812BU / RTL8912AU）。".into(),
        };
    }

    if lower.contains("winusb") || lower.contains("tier 1 usb") {
        return RpcError {
            code,
            message,
            what_happened_en: "No Tier 1 USB wireless adapter bound to WinUSB was detected.".into(),
            why_en: "The USB radio backend could not open a compatible RTL8812BU / RTL8912AU USB adapter via WinUSB.".into(),
            how_to_fix_en: "Verify the Tier 1 USB adapter is plugged in and bound to WinUSB, then retry enabling AirDrop.".into(),
            what_happened_zh: "未检测到已绑定 WinUSB 驱动的 Tier 1 USB 无线网卡。".into(),
            why_zh: "USB 无线电后端未能通过 WinUSB 打开兼容的 RTL8812BU / RTL8912AU 网卡设备。".into(),
            how_to_fix_zh: "请确认独立 USB 无线网卡已插稳并完成 WinUSB 驱动绑定后，再重新开启 AirDrop。".into(),
        };
    }

    if lower.contains("radio backend binary") && lower.contains("not found") {
        return RpcError {
            code,
            message,
            what_happened_en: "JustDrop radio backend executable is missing from the installation directory.".into(),
            why_en: reason.to_string(),
            how_to_fix_en: "Reinstall JustDrop using the official installer so justdrop-radio-usb.exe and justdrop-radio-pcie.exe are restored.".into(),
            what_happened_zh: "安装目录中缺少无线电后端可执行文件。".into(),
            why_zh: "未在服务同级目录找到 justdrop-radio-usb.exe 或 justdrop-radio-pcie.exe，可能是文件被杀毒软件误删或安装不完整。".into(),
            how_to_fix_zh: "请重新运行 JustDrop 官方安装包修复安装，并确认安全软件未拦截相关组件。".into(),
        };
    }

    if lower.contains("radio hardware disconnected") {
        return RpcError {
            code,
            message,
            what_happened_en: "The AirDrop wireless adapter was disconnected.".into(),
            why_en: reason.to_string(),
            how_to_fix_en:
                "Reconnect the wireless adapter (or check Device Manager) and re-enable AirDrop."
                    .into(),
            what_happened_zh: "AirDrop 无线网卡连接已断开。".into(),
            why_zh: "底层无线电设备已拔出或断开，系统已自动停止 AirDrop 并恢复网络状态。".into(),
            how_to_fix_zh: "请重新插稳无线网卡（或检查设备管理器），然后重新开启 AirDrop。".into(),
        };
    }

    if lower.contains("failed to connect to ral pipe")
        || lower.contains("radio backend exited during startup")
    {
        return RpcError {
            code,
            message,
            what_happened_en: "The JustDrop radio backend failed to initialize.".into(),
            why_en: reason.to_string(),
            how_to_fix_en: "Check Hardware Compatibility and C:\\ProgramData\\JustDrop\\logs\\justdrop-service.log, or switch to a Tier 1 USB adapter.".into(),
            what_happened_zh: "无线电后端启动失败，未能建立内部通信通道。".into(),
            why_zh: "后台无线电进程在初始化硬件驱动或固件阶段提前退出，未就绪接收控制指令。".into(),
            how_to_fix_zh: "请打开「兼容性检测」确认网卡与驱动绑定状态，或查看 C:\\ProgramData\\JustDrop\\logs\\justdrop-service.log 获取详情。".into(),
        };
    }

    RpcError {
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

    #[test]
    fn pcie_regproxy_unbound_error_is_fully_localized_in_zh() {
        let err = ServiceError::Watchdog {
            reason: "radio backend exited during startup (pcie0): ERROR no supported Tier 2 PCIe Wi-Fi adapter (RTL8852CE / RTL8922AE) bound to regproxy found".into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::WatchdogError);
        assert!(rpc.what_happened_zh.contains("regproxy"));
        assert!(rpc.why_zh.contains("justdrop_regproxy.dll"));
        assert!(!rpc.why_zh.contains("exited during startup"));
        assert!(rpc.how_to_fix_zh.contains("Tier 1"));
    }

    #[test]
    fn ral_pipe_error_does_not_leak_raw_english_in_zh() {
        let err = ServiceError::Ipc {
            reason: r"failed to connect to RAL pipe '\\.\pipe\justdrop-radio-pcie0': os error 2"
                .into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::IpcError);
        assert!(rpc.what_happened_zh.contains("无线电后端启动失败"));
        assert!(!rpc.why_zh.contains("failed to connect to RAL pipe"));
    }

    #[test]
    fn pcie_regproxy_missing_dll_maps_to_localized_bilingual_error() {
        let err = ServiceError::Watchdog {
            reason: "UMDF 2 regproxy driver binary (justdrop_regproxy.dll) not found at C:\\Program Files\\JustDrop\\driver\\regproxy\\justdrop_regproxy.dll; cannot bind built-in PCIe adapter to regproxy".into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::WatchdogError);
        assert!(rpc.what_happened_en.contains("regproxy"));
        assert!(rpc.why_en.contains("justdrop_regproxy.dll"));
        assert!(rpc.what_happened_zh.contains("regproxy"));
        assert!(rpc.why_zh.contains("justdrop_regproxy.dll"));
        assert!(!rpc.why_zh.contains("cannot bind built-in"));
    }

    #[test]
    fn pcie_regproxy_bind_failure_and_settle_timeout_localize_cleanly() {
        let bind_err = ServiceError::Watchdog {
            reason:
                r"install-regproxy.ps1 failed for PCI\VEN_10EC&DEV_C852 (exit 1): access denied"
                    .into(),
        };
        let rpc = bind_err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::WatchdogError);
        assert!(rpc.what_happened_zh.contains("自动绑定"));
        assert!(rpc.why_zh.contains("自动回滚"));
        assert!(!rpc.why_zh.contains("access denied"));

        let settle_err = ServiceError::Watchdog {
            reason: r"install-regproxy.ps1 succeeded for PCI\VEN_10EC&DEV_C852, but UMDF 2 regproxy device interface {8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52} did not appear within 5000ms".into(),
        };
        let settle_rpc = settle_err.to_rpc_error();
        assert!(settle_rpc.why_en.contains("rolled back"));
        assert!(
            settle_rpc
                .why_zh
                .contains("{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}")
        );
        assert!(!settle_rpc.why_zh.contains("did not appear"));
    }

    #[test]
    fn pcie_firmware_missing_error_names_exact_rtw89_path_in_en_and_zh() {
        let err = ServiceError::Watchdog {
            reason: r"required Realtek PCIe firmware 'rtw89/rtw8852c_fw-1.bin' not found in [C:\ProgramData\JustDrop\firmware]".into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::WatchdogError);
        assert!(rpc.why_en.contains("rtw89/rtw8852c_fw-1.bin"));
        assert!(
            rpc.how_to_fix_en
                .contains(r"C:\ProgramData\JustDrop\firmware\rtw89\rtw8852c_fw-1.bin")
        );
        assert!(rpc.why_zh.contains("rtw89/rtw8852c_fw-1.bin"));
        assert!(
            rpc.how_to_fix_zh
                .contains(r"C:\ProgramData\JustDrop\firmware\rtw89\rtw8852c_fw-1.bin")
        );
        assert!(!rpc.why_zh.contains("not found in"));
    }

    #[test]
    fn pcie_firmware_missing_error_names_exact_rtlwifi_8821ae_path_in_en_and_zh() {
        let reason = concat!(
            r"required Realtek PCIe firmware 'rtlwifi/rtl8821aefw_29.bin' not found in ",
            r"[C:\ProgramData\JustDrop\firmware]",
        );
        let err = ServiceError::Watchdog {
            reason: reason.into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::WatchdogError);
        assert!(rpc.why_en.contains("rtlwifi/rtl8821aefw_29.bin"));
        let expected_path = r"C:\ProgramData\JustDrop\firmware\rtlwifi\rtl8821aefw_29.bin";
        assert!(rpc.how_to_fix_en.contains(expected_path));
        assert!(rpc.why_zh.contains("rtlwifi/rtl8821aefw_29.bin"));
        assert!(rpc.how_to_fix_zh.contains(expected_path));
        assert!(!rpc.why_zh.contains("not found in"));
    }

    #[test]
    fn preflight_tier3_experimental_error_is_fully_localized_in_en_and_zh() {
        let reason = concat!(
            "adapter 'Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC' ",
            r"(Realtek RTL8821AE, PCI\VEN_10EC&DEV_8821) is Tier3 (unsupported for AWDL takeover)",
        );
        let err = ServiceError::PreflightRejected {
            verdict: "NeedsCompatibleAdapter".into(),
            reason: reason.into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::PreflightRejected);
        assert!(rpc.what_happened_en.contains("Tier 3"));
        assert!(rpc.why_en.contains("Realtek 8821AE"));
        assert!(rpc.how_to_fix_en.contains("Tier 3"));
        assert!(rpc.what_happened_zh.contains("Tier 3"));
        assert!(rpc.why_zh.contains("Realtek 8821AE"));
        assert!(!rpc.why_zh.contains("unsupported for AWDL takeover"));
        assert!(rpc.how_to_fix_zh.contains("Tier 3"));
    }

    #[test]
    fn invalid_pcie_hwid_error_is_localized() {
        let err = ServiceError::Watchdog {
            reason: "invalid PCIe hardware_id: contains disallowed characters outside [A-Za-z0-9\\\\_&-]"
                .into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::WatchdogError);
        assert!(rpc.what_happened_zh.contains("硬件 ID"));
        assert!(!rpc.why_zh.contains("disallowed characters"));
    }

    #[test]
    fn pcie_radio_startup_regproxy_transport_error_is_not_misclassified_as_unbound() {
        let err = ServiceError::Watchdog {
            reason: "radio backend exited during startup (pcie0): ERROR RTL8852CE PCIe firmware upload failed: regproxy transport error: firmware rejected".into(),
        };
        let rpc = err.to_rpc_error();
        assert_eq!(rpc.code, ServiceErrorCode::WatchdogError);
        assert!(
            rpc.what_happened_en.contains("failed to initialize"),
            "transport error during startup must map to radio startup failure, got: {}",
            rpc.what_happened_en
        );
        assert!(rpc.what_happened_zh.contains("无线电后端启动失败"));
        assert!(
            !rpc.what_happened_zh.contains("尚未绑定"),
            "must not falsely report regproxy as unbound when transport was already open"
        );
        assert!(!rpc.why_zh.contains("regproxy transport error"));
    }
}
