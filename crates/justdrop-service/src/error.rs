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
            Self::PreflightRejected { verdict, reason } => RpcError {
                code,
                message,
                what_happened_en: "AirDrop could not be enabled on this computer.".into(),
                why_en: format!("Preflight check returned {verdict}: {reason}"),
                how_to_fix_en:
                    "Open Hardware Diagnostics to review adapter compatibility or plug in a Tier 1 USB Wi-Fi adapter."
                        .into(),
                what_happened_zh: "当前无法在此电脑上开启 AirDrop。".into(),
                why_zh: format!("前置兼容性预检结论为 {verdict}：{reason}"),
                how_to_fix_zh:
                    "请打开硬件兼容性诊断查看网卡状态，或接入受支持的 Tier 1 USB 无线网卡。"
                        .into(),
            },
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
