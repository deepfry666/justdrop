// Copyright (c) JustDrop Contributors. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace JustDrop.App.Models;

/// <summary>
/// Wire-protocol constants mirrored 1:1 from <c>crates/justdrop-service/src/ipc.rs</c>
/// and <c>ui/JustDrop.ShellExt</c>.
/// </summary>
public static class JustDropProtocol
{
    public const string ControlPipePath = @"\\.\pipe\JustDrop.Control.v1";
    public const string ControlPipeName = "JustDrop.Control.v1";
    public const string ActivationPipePath = @"\\.\pipe\JustDrop.App.Activation.v1";
    public const string ActivationPipeName = "JustDrop.App.Activation.v1";
    public const string ShellExtClsid = "{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}";
    public const uint ControlRpcVersion = 1;
    public const uint ActivationProtocolVersion = 1;
    public const int MaxRpcFrameBytes = 4 * 1024 * 1024; // 4 MiB
    public const int MaxShellSendPaths = 256;
    public const ulong DefaultEveryoneTimeoutSecs = 600;

    public static readonly JsonSerializerOptions WireJsonOptions = new()
    {
        PropertyNamingPolicy = null,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = false,
        WriteIndented = false,
    };
}

/// <summary>
/// Complete allowlist of Control Plane v1 RPC method names matching <c>ALLOWED_RPC_METHODS</c>
/// in <c>crates/justdrop-service/src/ipc.rs</c>.
/// </summary>
public static class RpcMethods
{
    public const string GetStatus = "GetStatus";
    public const string RunDiagnostics = "RunDiagnostics";
    public const string ExportRedactedDiagnostics = "ExportRedactedDiagnostics";
    public const string SetVisibility = "SetVisibility";
    public const string EnableAirDrop = "EnableAirDrop";
    public const string DisableAirDrop = "DisableAirDrop";
    public const string ListPeers = "ListPeers";
    public const string ListPendingTransfers = "ListPendingTransfers";
    public const string WaitEvents = "WaitEvents";
    public const string AcceptTransfer = "AcceptTransfer";
    public const string DeclineTransfer = "DeclineTransfer";
    public const string CancelTransfer = "CancelTransfer";
    public const string SendFiles = "SendFiles";
    public const string SendUrls = "SendUrls";
    public const string SetDeviceName = "SetDeviceName";
    public const string SetAutoReleasePolicy = "SetAutoReleasePolicy";
    public const string SetReceiveDirectory = "SetReceiveDirectory";
    public const string RestoreWifi = "RestoreWifi";
    public const string Shutdown = "Shutdown";
    public const string GetIdentityStatus = "GetIdentityStatus";
    public const string SignInIdentity = "SignInIdentity";
    public const string SignOutIdentity = "SignOutIdentity";
    public const string ListContacts = "ListContacts";
    public const string AddContact = "AddContact";
    public const string RemoveContact = "RemoveContact";
    public const string RegisterOwnDevice = "RegisterOwnDevice";
    public const string RemoveOwnDevice = "RemoveOwnDevice";
    public const string SetAutoAcceptOwnDevices = "SetAutoAcceptOwnDevices";
    public const string StartBluetoothService = "StartBluetoothService";

    public static readonly IReadOnlyList<string> Allowlist = new[]
    {
        GetStatus,
        RunDiagnostics,
        ExportRedactedDiagnostics,
        SetVisibility,
        EnableAirDrop,
        DisableAirDrop,
        ListPeers,
        ListPendingTransfers,
        WaitEvents,
        AcceptTransfer,
        DeclineTransfer,
        CancelTransfer,
        SendFiles,
        SendUrls,
        SetDeviceName,
        SetAutoReleasePolicy,
        SetReceiveDirectory,
        RestoreWifi,
        Shutdown,
        GetIdentityStatus,
        SignInIdentity,
        SignOutIdentity,
        ListContacts,
        AddContact,
        RemoveContact,
        RegisterOwnDevice,
        RemoveOwnDevice,
        SetAutoAcceptOwnDevices,
        StartBluetoothService,
    };
}

/// <summary>
/// Versioned JSON-RPC v1 request envelope (<c>ControlRpcRequest</c>).
/// </summary>
public sealed class ControlRpcRequest
{
    [JsonPropertyName("version")]
    public uint Version { get; set; } = JustDropProtocol.ControlRpcVersion;

    [JsonPropertyName("id")]
    public ulong Id { get; set; }

    [JsonPropertyName("method")]
    public string Method { get; set; } = string.Empty;

    [JsonPropertyName("params")]
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public JsonElement? Params { get; set; }
}

/// <summary>
/// Versioned JSON-RPC v1 response envelope (<c>ControlRpcResponse</c>).
/// </summary>
public sealed class ControlRpcResponse
{
    [JsonPropertyName("version")]
    public uint Version { get; set; }

    [JsonPropertyName("id")]
    public ulong Id { get; set; }

    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("result")]
    public JsonElement? Result { get; set; }

    [JsonPropertyName("error")]
    public RpcError? Error { get; set; }
}

/// <summary>
/// Stable machine-readable service error codes (<c>ServiceErrorCode</c>, snake_case).
/// </summary>
[JsonConverter(typeof(ServiceErrorCodeJsonConverter))]
public enum ServiceErrorCode
{
    InvalidProtocolVersion,
    MethodNotAllowed,
    InvalidParams,
    InvalidStateTransition,
    PreflightRejected,
    SddlPolicyViolation,
    FirewallScopeViolation,
    NotRunning,
    TransferNotFound,
    DiagnosticsError,
    CoreError,
    RadioError,
    IpcError,
    WatchdogError,
    WindowsServiceError,
    IoError,
    IdentityError,
    UpdateError,
    ServiceOffline,
}

/// <summary>
/// Structured bilingual 3-part RPC error (<c>RpcError</c>, <c>docs/UI_DESIGN.md</c> §3).
/// </summary>
public sealed class RpcError
{
    [JsonPropertyName("code")]
    public ServiceErrorCode Code { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    [JsonPropertyName("what_happened_en")]
    public string WhatHappenedEn { get; set; } = string.Empty;

    [JsonPropertyName("why_en")]
    public string WhyEn { get; set; } = string.Empty;

    [JsonPropertyName("how_to_fix_en")]
    public string HowToFixEn { get; set; } = string.Empty;

    [JsonPropertyName("what_happened_zh")]
    public string WhatHappenedZh { get; set; } = string.Empty;

    [JsonPropertyName("why_zh")]
    public string WhyZh { get; set; } = string.Empty;

    [JsonPropertyName("how_to_fix_zh")]
    public string HowToFixZh { get; set; } = string.Empty;

    public (string WhatHappened, string Why, string HowToFix) ResolveLocalized(bool isChinese) =>
        isChinese
            ? (WhatHappenedZh, WhyZh, HowToFixZh)
            : (WhatHappenedEn, WhyEn, HowToFixEn);
}

/// <summary>
/// Explicit radio lifecycle state (<c>RadioLifecycleState</c>, <c>docs/ARCHITECTURE.md</c> §4).
/// Serializes as exact wire tokens: <c>Idle</c>, <c>Probing</c>, <c>Running_USB</c>,
/// <c>Running_PCIe</c>, <c>Restoring</c>, <c>Unsupported</c>.
/// </summary>
[JsonConverter(typeof(RadioLifecycleStateJsonConverter))]
public enum RadioLifecycleState
{
    Idle,
    Probing,
    RunningUsb,
    RunningPcie,
    Restoring,
    Unsupported,
}

/// <summary>
/// AirDrop visibility mode (<c>ServiceVisibilityMode</c>, snake_case: <c>off</c>, <c>contacts_only</c>, <c>everyone</c>).
/// </summary>
[JsonConverter(typeof(ServiceVisibilityModeJsonConverter))]
public enum ServiceVisibilityMode
{
    Off,
    ContactsOnly,
    Everyone,
}

/// <summary>
/// Active radio adapter metadata (<c>ActiveRadioInfo</c>).
/// </summary>
public sealed class ActiveRadioInfo
{
    [JsonPropertyName("adapter_name")]
    public string AdapterName { get; set; } = string.Empty;

    [JsonPropertyName("chipset")]
    public string Chipset { get; set; } = string.Empty;

    [JsonPropertyName("hardware_id")]
    public string HardwareId { get; set; } = string.Empty;

    [JsonPropertyName("receive_only")]
    public bool ReceiveOnly { get; set; }
}

/// <summary>
/// Discovered nearby AirDrop peer metadata (<c>PeerInfo</c>).
/// </summary>
public sealed class PeerInfo
{
    [JsonPropertyName("peer_id")]
    public string PeerId { get; set; } = string.Empty;

    [JsonPropertyName("computer_name")]
    public string ComputerName { get; set; } = string.Empty;

    [JsonPropertyName("model_name")]
    public string? ModelName { get; set; }

    [JsonPropertyName("address")]
    public string Address { get; set; } = string.Empty;

    [JsonIgnore]
    public string DeviceFontGlyph => ActiveTransferState.ClassifyDeviceModel(ModelName, ComputerName) switch
    {
        AppleDeviceKind.IPad => "\uE70A",
        AppleDeviceKind.Mac => "\uE7F8",
        _ => "\uE8EA",
    };

    [JsonIgnore]
    public string DisplayModelName => string.IsNullOrWhiteSpace(ModelName)
        ? Services.LocalizationService.GetCurrentOrFallback("DeviceDefaultLabel", "Apple Device")
        : ModelName;
}

/// <summary>
/// Snapshot returned by <c>GetStatus</c> (<c>ServiceStatus</c>).
/// </summary>
public sealed class ServiceStatus
{
    [JsonPropertyName("state")]
    public RadioLifecycleState State { get; set; } = RadioLifecycleState.Idle;

    [JsonPropertyName("visibility")]
    public ServiceVisibilityMode Visibility { get; set; } = ServiceVisibilityMode.Off;

    [JsonPropertyName("everyone_remaining_secs")]
    public ulong? EveryoneRemainingSecs { get; set; }

    [JsonPropertyName("everyone_expires_at_unix_ms")]
    public ulong? EveryoneExpiresAtUnixMs { get; set; }

    [JsonPropertyName("active_radio")]
    public ActiveRadioInfo? ActiveRadio { get; set; }

    [JsonPropertyName("unsupported_reason")]
    public string? UnsupportedReason { get; set; }

    [JsonPropertyName("airdrop_local_addr")]
    public string? AirdropLocalAddr { get; set; }

    [JsonPropertyName("pipe_path")]
    public string PipePath { get; set; } = JustDropProtocol.ControlPipePath;

    [JsonPropertyName("peer_count")]
    public int PeerCount { get; set; }

    [JsonPropertyName("pending_transfer_count")]
    public int PendingTransferCount { get; set; }

    [JsonPropertyName("crash_marker_present")]
    public bool CrashMarkerPresent { get; set; }

    [JsonPropertyName("startup_recovery")]
    public RestoreReport? StartupRecovery { get; set; }

    [JsonPropertyName("receive_dir")]
    public string? ReceiveDir { get; set; }

    [JsonPropertyName("log_file_path")]
    public string? LogFilePath { get; set; }

    [JsonPropertyName("device_name")]
    public string? DeviceName { get; set; }

    [JsonPropertyName("auto_release_enabled")]
    public bool? AutoReleaseEnabled { get; set; }

    [JsonPropertyName("auto_release_idle_secs")]
    public ulong? AutoReleaseIdleSecs { get; set; }
}

// ============================================================================
// Request Parameter Payloads
// ============================================================================

public sealed class RunDiagnosticsParams
{
    [JsonPropertyName("m1_usb_only")]
    public bool M1UsbOnly { get; set; }

    [JsonPropertyName("allow_experimental_tier3")]
    public bool AllowExperimentalTier3 { get; set; }

    [JsonPropertyName("locale")]
    public string? Locale { get; set; }
}

public sealed class ExportRedactedDiagnosticsParams
{
    [JsonPropertyName("locale")]
    public string? Locale { get; set; }

    [JsonPropertyName("output_dir")]
    public string? OutputDir { get; set; }
}

public sealed class SetVisibilityParams
{
    [JsonPropertyName("mode")]
    public ServiceVisibilityMode Mode { get; set; }

    [JsonPropertyName("duration_secs")]
    public ulong? DurationSecs { get; set; }
}

public sealed class EnableAirDropParams
{
    [JsonPropertyName("allow_pcie_takeover")]
    public bool AllowPcieTakeover { get; set; }

    [JsonPropertyName("allow_experimental_tier3")]
    public bool AllowExperimentalTier3 { get; set; }
}

public sealed class TransferIdParams
{
    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }
}

public sealed class SendFilesParams
{
    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;

    [JsonPropertyName("paths")]
    public List<string> Paths { get; set; } = new();
}

public sealed class SendUrlsParams
{
    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;

    [JsonPropertyName("urls")]
    public List<string> Urls { get; set; } = new();
}

public sealed class SetDeviceNameParams
{
    [JsonPropertyName("device_name")]
    public string DeviceName { get; set; } = string.Empty;
}

public sealed class SetDeviceNameResult
{
    [JsonPropertyName("device_name")]
    public string DeviceName { get; set; } = string.Empty;
}

public sealed class SetAutoReleasePolicyParams
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("idle_secs")]
    public ulong IdleSecs { get; set; } = 300;
}

public sealed class AutoReleasePolicyResult
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("idle_secs")]
    public ulong IdleSecs { get; set; } = 300;
}

public sealed class SignInIdentityParams
{
    [JsonPropertyName("account_hint")]
    public string AccountHint { get; set; } = string.Empty;

    [JsonPropertyName("session_token")]
    public string SessionToken { get; set; } = string.Empty;

    [JsonPropertyName("cert_pem")]
    public string CertPem { get; set; } = string.Empty;

    [JsonPropertyName("private_key_pem")]
    public string PrivateKeyPem { get; set; } = string.Empty;

    [JsonPropertyName("expires_at_unix")]
    public ulong ExpiresAtUnix { get; set; }

    [JsonPropertyName("account_dsid")]
    public string? AccountDsid { get; set; }

    [JsonPropertyName("self_identifiers")]
    public List<string>? SelfIdentifiers { get; set; }

    [JsonPropertyName("auto_accept_own_devices")]
    public bool? AutoAcceptOwnDevices { get; set; }

    [JsonPropertyName("sender_record_b64")]
    public string? SenderRecordB64 { get; set; }

    [JsonPropertyName("default_country_code")]
    public string? DefaultCountryCode { get; set; }
}

public sealed class TrustedContactDto
{
    [JsonPropertyName("label")]
    public string Label { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "email";

    [JsonPropertyName("hash_hex")]
    public string HashHex { get; set; } = string.Empty;

    [JsonPropertyName("ble_short_hash_hex")]
    public string BleShortHashHex { get; set; } = string.Empty;

    [JsonIgnore]
    public string KindGlyph => string.Equals(Kind, "phone", StringComparison.OrdinalIgnoreCase)
        ? "\uE717"
        : "\uE715";

    [JsonIgnore]
    public string FriendlyKindDisplay => string.Equals(Kind, "phone", StringComparison.OrdinalIgnoreCase)
        ? Services.LocalizationService.GetCurrentOrFallback("SettingsContactBadgePhone", "Phone contact")
        : Services.LocalizationService.GetCurrentOrFallback("SettingsContactBadgeEmail", "Email contact");

    [JsonIgnore]
    public string ShortHashDisplay => FriendlyKindDisplay;
}

public sealed class OwnDeviceDto
{
    [JsonPropertyName("device_name")]
    public string DeviceName { get; set; } = string.Empty;

    [JsonPropertyName("cert_fingerprint_sha256")]
    public string CertFingerprintSha256 { get; set; } = string.Empty;

    [JsonIgnore]
    public string ShortFingerprintDisplay =>
        Services.LocalizationService.GetCurrentOrFallback("SettingsOwnDeviceVerifiedLabel", "Verified device");

    [JsonIgnore]
    public string DeviceFontGlyph => ActiveTransferState.ClassifyDeviceModel(DeviceName, DeviceName) switch
    {
        AppleDeviceKind.IPad => "\uE70A",
        AppleDeviceKind.Mac => "\uE7F8",
        _ => "\uE8EA",
    };
}

public sealed class IdentityContactsResult
{
    [JsonPropertyName("contacts")]
    public List<TrustedContactDto> Contacts { get; set; } = new();

    [JsonPropertyName("own_devices")]
    public List<OwnDeviceDto> OwnDevices { get; set; } = new();
}

public sealed class AddContactParams
{
    [JsonPropertyName("label")]
    public string Label { get; set; } = string.Empty;

    [JsonPropertyName("identifier")]
    public string Identifier { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "email";

    [JsonPropertyName("default_country_code")]
    public string? DefaultCountryCode { get; set; }
}

public sealed class RemoveContactParams
{
    [JsonPropertyName("hash_hex")]
    public string HashHex { get; set; } = string.Empty;
}

public sealed class RemoveContactResult
{
    [JsonPropertyName("removed")]
    public bool Removed { get; set; }

    [JsonPropertyName("hash_hex")]
    public string HashHex { get; set; } = string.Empty;
}

public sealed class RegisterOwnDeviceParams
{
    [JsonPropertyName("device_name")]
    public string DeviceName { get; set; } = string.Empty;

    [JsonPropertyName("cert_pem")]
    public string CertPem { get; set; } = string.Empty;
}

public sealed class RemoveOwnDeviceParams
{
    [JsonPropertyName("cert_fingerprint_sha256")]
    public string CertFingerprintSha256 { get; set; } = string.Empty;
}

public sealed class RemoveOwnDeviceResult
{
    [JsonPropertyName("removed")]
    public bool Removed { get; set; }

    [JsonPropertyName("cert_fingerprint_sha256")]
    public string CertFingerprintSha256 { get; set; } = string.Empty;
}

public sealed class SetAutoAcceptOwnDevicesParams
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }
}

public sealed class SetAutoAcceptOwnDevicesResult
{
    [JsonPropertyName("auto_accept_own_devices")]
    public bool AutoAcceptOwnDevices { get; set; }
}

public sealed class StartBluetoothServiceResult
{
    [JsonPropertyName("started")]
    public bool Started { get; set; }

    [JsonPropertyName("already_running")]
    public bool AlreadyRunning { get; set; }

    [JsonPropertyName("disabled_by_policy")]
    public bool DisabledByPolicy { get; set; }

    [JsonPropertyName("service_state")]
    public string ServiceState { get; set; } = string.Empty;

    [JsonPropertyName("detail")]
    public string Detail { get; set; } = string.Empty;
}

public sealed class WaitEventsParams
{
    [JsonPropertyName("since_seq")]
    public ulong SinceSeq { get; set; }

    [JsonPropertyName("timeout_ms")]
    public ulong? TimeoutMs { get; set; }
}

public sealed class SequencedServiceEvent
{
    [JsonPropertyName("seq")]
    public ulong Seq { get; set; }

    [JsonPropertyName("event")]
    public ServiceEvent? Event { get; set; }
}

public sealed class WaitEventsResult
{
    [JsonPropertyName("instance_id")]
    public string? InstanceId { get; set; }

    [JsonPropertyName("latest_seq")]
    public ulong LatestSeq { get; set; }

    [JsonPropertyName("events")]
    public List<SequencedServiceEvent> Events { get; set; } = new();
}

public sealed class PendingOfferSummary
{
    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("sender_name")]
    public string SenderName { get; set; } = string.Empty;

    [JsonPropertyName("sender_model")]
    public string? SenderModel { get; set; }

    [JsonPropertyName("file_names")]
    public List<string> FileNames { get; set; } = new();

    [JsonPropertyName("urls")]
    public List<string> Urls { get; set; } = new();

    [JsonPropertyName("total_bytes")]
    public ulong TotalBytes { get; set; }

    [JsonPropertyName("thumbnail_base64")]
    public string? ThumbnailBase64 { get; set; }
}

public sealed class SetReceiveDirectoryParams
{
    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;
}

public sealed class SetReceiveDirectoryResult
{
    [JsonPropertyName("receive_dir")]
    public string ReceiveDir { get; set; } = string.Empty;
}

// ============================================================================
// RPC Response Payloads
// ============================================================================

public sealed class VisibilityStatusResult
{
    [JsonPropertyName("mode")]
    public ServiceVisibilityMode Mode { get; set; }

    [JsonPropertyName("expires_at_unix_ms")]
    public ulong? ExpiresAtUnixMs { get; set; }

    [JsonPropertyName("max_everyone_timeout_secs")]
    public ulong MaxEveryoneTimeoutSecs { get; set; } = JustDropProtocol.DefaultEveryoneTimeoutSecs;
}

public sealed class TransferActionResult
{
    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("action")]
    public string Action { get; set; } = string.Empty;
}

/// <summary>
/// Outbound transfer outcome mirroring <c>justdrop_core::SendOutcome</c>:
/// <c>"Delivered"</c>, <c>"Declined"</c>, or <c>{"Failed": "..."}</c>.
/// </summary>
[JsonConverter(typeof(SendOutcomeJsonConverter))]
public sealed class SendOutcome
{
    public SendOutcomeKind Kind { get; init; }
    public string? FailureReason { get; init; }

    public static SendOutcome Queued => new() { Kind = SendOutcomeKind.Queued };
    public static SendOutcome Delivered => new() { Kind = SendOutcomeKind.Delivered };
    public static SendOutcome Declined => new() { Kind = SendOutcomeKind.Declined };
    public static SendOutcome Failed(string reason) => new() { Kind = SendOutcomeKind.Failed, FailureReason = reason };
}

public enum SendOutcomeKind
{
    Queued,
    Delivered,
    Declined,
    Failed,
}

public sealed class SendFilesResult
{
    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;

    [JsonPropertyName("outcome")]
    public SendOutcome Outcome { get; set; } = SendOutcome.Delivered;

    [JsonPropertyName("transfer_id")]
    public ulong? TransferId { get; set; }
}

public sealed class RestoreReport
{
    [JsonPropertyName("triggered_by")]
    public string TriggeredBy { get; set; } = string.Empty;

    [JsonPropertyName("stale_marker_found")]
    public bool StaleMarkerFound { get; set; }

    [JsonPropertyName("previous_mode")]
    public string? PreviousMode { get; set; }

    [JsonPropertyName("radio_process_terminated")]
    public bool RadioProcessTerminated { get; set; }

    [JsonPropertyName("removed_firewall_rules")]
    public List<string> RemovedFirewallRules { get; set; } = new();

    [JsonPropertyName("virtual_adapter_torn_down")]
    public bool VirtualAdapterTornDown { get; set; }

    [JsonPropertyName("crash_marker_cleared")]
    public bool CrashMarkerCleared { get; set; }

    [JsonPropertyName("summary_en")]
    public string SummaryEn { get; set; } = string.Empty;

    [JsonPropertyName("summary_zh")]
    public string SummaryZh { get; set; } = string.Empty;

    [JsonPropertyName("succeeded")]
    public bool Succeeded { get; set; } = true;

    [JsonPropertyName("reboot_required")]
    public bool RebootRequired { get; set; }
}

public sealed class ShutdownResult
{
    [JsonPropertyName("shutting_down")]
    public bool ShuttingDown { get; set; }

    [JsonPropertyName("restore_report")]
    public RestoreReport? RestoreReport { get; set; }
}

// ============================================================================
// Diagnostics Models (crates/justdrop-diag/src/report.rs & probe.rs & database.rs)
// ============================================================================

public sealed class DiagnosticsRpcResult
{
    [JsonPropertyName("report")]
    public DiagnosticReport Report { get; set; } = new();

    [JsonPropertyName("verdict_badge")]
    public string VerdictBadge { get; set; } = string.Empty;

    [JsonPropertyName("guidance")]
    public List<GuidanceItem> Guidance { get; set; } = new();
}

public sealed class ExportedDiagnosticsResult
{
    [JsonPropertyName("report")]
    public JsonElement Report { get; set; }

    [JsonPropertyName("json")]
    public string Json { get; set; } = string.Empty;

    [JsonPropertyName("markdown")]
    public string Markdown { get; set; } = string.Empty;

    [JsonPropertyName("written_json_path")]
    public string? WrittenJsonPath { get; set; }

    [JsonPropertyName("written_markdown_path")]
    public string? WrittenMarkdownPath { get; set; }
}

public sealed class DiagnosticReport
{
    [JsonPropertyName("schema_version")]
    public uint SchemaVersion { get; set; } = 1;

    [JsonPropertyName("collected_at_utc")]
    public string CollectedAtUtc { get; set; } = string.Empty;

    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = "needs_compatible_adapter";

    [JsonPropertyName("best_tier")]
    public string? BestTier { get; set; }

    [JsonPropertyName("recommended_mode")]
    public string RecommendedMode { get; set; } = "unsupported";

    [JsonPropertyName("modeswitch_required")]
    public bool ModeswitchRequired { get; set; }

    [JsonPropertyName("m1_strict_mode")]
    public bool M1StrictMode { get; set; }

    [JsonPropertyName("os")]
    public OsInfo Os { get; set; } = new();

    [JsonPropertyName("adapters")]
    public List<EvaluatedAdapter> Adapters { get; set; } = new();

    [JsonPropertyName("ble")]
    public BleCapabilities Ble { get; set; } = new();

    [JsonPropertyName("ble_root_cause")]
    public string BleRootCause { get; set; } = "unknown";

    [JsonPropertyName("capabilities")]
    public TransferCapabilities Capabilities { get; set; } = new();

    [JsonPropertyName("conflicting_virtual_adapters")]
    public List<VirtualAdapterConflict> ConflictingVirtualAdapters { get; set; } = new();

    [JsonPropertyName("security")]
    public SecurityEnvironment Security { get; set; } = new();

    [JsonPropertyName("host")]
    public HostMetadata Host { get; set; } = new();

    [JsonPropertyName("telemetry")]
    public TelemetrySnapshot Telemetry { get; set; } = new();

    [JsonPropertyName("next_actions")]
    public List<string> NextActions { get; set; } = new();

    [JsonPropertyName("recommended_usb_specs")]
    public List<RecommendedUsbSpec> RecommendedUsbSpecs { get; set; } = new();
}

public sealed class OsInfo
{
    [JsonPropertyName("platform")]
    public string Platform { get; set; } = "windows";

    [JsonPropertyName("product_name")]
    public string ProductName { get; set; } = string.Empty;

    [JsonPropertyName("major")]
    public uint Major { get; set; }

    [JsonPropertyName("minor")]
    public uint Minor { get; set; }

    [JsonPropertyName("build")]
    public uint Build { get; set; }

    [JsonPropertyName("display_version")]
    public string? DisplayVersion { get; set; }

    [JsonPropertyName("arch")]
    public string Arch { get; set; } = "x86_64";
}

public sealed class EvaluatedAdapter
{
    [JsonPropertyName("friendly_name")]
    public string FriendlyName { get; set; } = string.Empty;

    [JsonPropertyName("hardware_id_display")]
    public string HardwareIdDisplay { get; set; } = string.Empty;

    [JsonPropertyName("raw_hardware_ids")]
    public List<string> RawHardwareIds { get; set; } = new();

    [JsonPropertyName("driver_version")]
    public string? DriverVersion { get; set; }

    [JsonPropertyName("driver_provider")]
    public string? DriverProvider { get; set; }

    [JsonPropertyName("bus")]
    public string Bus { get; set; } = "unknown";

    [JsonPropertyName("vendor_name")]
    public string VendorName { get; set; } = string.Empty;

    [JsonPropertyName("chipset")]
    public string Chipset { get; set; } = string.Empty;

    [JsonPropertyName("wifi_generation")]
    public string? WifiGeneration { get; set; }

    [JsonPropertyName("tier")]
    public string Tier { get; set; } = "tier4";

    [JsonPropertyName("recommended_mode")]
    public string RecommendedMode { get; set; } = "unsupported";

    [JsonPropertyName("milestone")]
    public string Milestone { get; set; } = "none";

    [JsonPropertyName("validation")]
    public string Validation { get; set; } = "cataloged";

    [JsonPropertyName("needs_modeswitch")]
    public bool NeedsModeswitch { get; set; }

    [JsonPropertyName("match_kind")]
    public string MatchKind { get; set; } = "unmatched";

    [JsonPropertyName("unsupported_reason")]
    public string? UnsupportedReason { get; set; }

    [JsonPropertyName("is_enabled")]
    public bool IsEnabled { get; set; }

    [JsonPropertyName("is_wireless")]
    public bool IsWireless { get; set; }

    [JsonIgnore]
    public string BusGlyph => string.Equals(Bus, "usb", StringComparison.OrdinalIgnoreCase)
        ? "\uE88E"
        : "\uE701";

    [JsonIgnore]
    public string TierDisplay => Tier switch
    {
        "tier1" => Services.LocalizationService.GetCurrentOrFallback("CompatTier1Badge", "Dedicated USB"),
        "tier2" => Services.LocalizationService.GetCurrentOrFallback("CompatTier2Badge", "Built-in Wi-Fi"),
        "tier3" => Services.LocalizationService.GetCurrentOrFallback("CompatTier3Badge", "Compatibility Mode"),
        _ => Services.LocalizationService.GetCurrentOrFallback("CompatTier4Badge", "Not Supported"),
    };
}

public sealed class TransferCapabilities
{
    [JsonPropertyName("can_receive")]
    public bool CanReceive { get; set; }

    [JsonPropertyName("can_send")]
    public bool CanSend { get; set; }

    [JsonPropertyName("receive_blocked_reason")]
    public string? ReceiveBlockedReason { get; set; }

    [JsonPropertyName("send_blocked_reason")]
    public string? SendBlockedReason { get; set; }
}

public sealed class BluetoothPnpStatus
{
    [JsonPropertyName("device_present")]
    public bool DevicePresent { get; set; }

    [JsonPropertyName("device_name")]
    public string? DeviceName { get; set; }

    [JsonPropertyName("status_flags")]
    public uint? StatusFlags { get; set; }

    [JsonPropertyName("problem_code")]
    public uint? ProblemCode { get; set; }

    [JsonPropertyName("is_started")]
    public bool IsStarted { get; set; }

    [JsonPropertyName("is_disabled")]
    public bool IsDisabled { get; set; }

    [JsonPropertyName("is_driver_missing")]
    public bool IsDriverMissing { get; set; }
}

public sealed class BleCapabilities
{
    [JsonPropertyName("adapter_present")]
    public bool AdapterPresent { get; set; }

    [JsonPropertyName("adapter_name")]
    public string? AdapterName { get; set; }

    [JsonPropertyName("is_low_energy_supported")]
    public bool IsLowEnergySupported { get; set; }

    [JsonPropertyName("is_peripheral_role_supported")]
    public bool IsPeripheralRoleSupported { get; set; }

    [JsonPropertyName("is_advertisement_offload_supported")]
    public bool IsAdvertisementOffloadSupported { get; set; }

    [JsonPropertyName("is_radio_on")]
    public bool IsRadioOn { get; set; }

    [JsonPropertyName("bluetooth_service_running")]
    public bool? BluetoothServiceRunning { get; set; }

    [JsonPropertyName("bluetooth_service_start_type")]
    public string? BluetoothServiceStartType { get; set; }

    [JsonPropertyName("bluetooth_service_state")]
    public string? BluetoothServiceState { get; set; }

    [JsonPropertyName("pnp_device")]
    public BluetoothPnpStatus? PnpDevice { get; set; }

    [JsonPropertyName("radio_state")]
    public string? RadioState { get; set; }

    [JsonPropertyName("root_cause")]
    public string? RootCause { get; set; }

    [JsonPropertyName("probe_error")]
    public string? ProbeError { get; set; }

    [JsonIgnore]
    public bool CanInitiateSend =>
        AdapterPresent &&
        IsLowEnergySupported &&
        IsPeripheralRoleSupported &&
        IsRadioOn &&
        BluetoothServiceRunning != false;
}

public sealed class VirtualAdapterConflict
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = string.Empty;

    [JsonPropertyName("is_active")]
    public bool IsActive { get; set; }
}

public sealed class SecurityEnvironment
{
    [JsonPropertyName("se_lock_memory_privilege")]
    public bool SeLockMemoryPrivilege { get; set; }

    [JsonPropertyName("is_elevated")]
    public bool IsElevated { get; set; }
}

public sealed class HostMetadata
{
    [JsonPropertyName("hostname")]
    public string? Hostname { get; set; }

    [JsonPropertyName("username")]
    public string? Username { get; set; }

    [JsonPropertyName("known_peers")]
    public List<string> KnownPeers { get; set; } = new();

    [JsonPropertyName("recent_files")]
    public List<string> RecentFiles { get; set; } = new();

    [JsonPropertyName("recent_ssids")]
    public List<string> RecentSsids { get; set; } = new();
}

public sealed class TelemetrySnapshot
{
    [JsonPropertyName("awdl_channel")]
    public ushort? AwdlChannel { get; set; }

    [JsonPropertyName("throughput_mbps")]
    public double? ThroughputMbps { get; set; }

    [JsonPropertyName("recent_error_lines")]
    public List<string> RecentErrorLines { get; set; } = new();
}

public sealed class GuidanceItem
{
    [JsonPropertyName("code")]
    public string Code { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = "info";

    [JsonPropertyName("what_happened")]
    public string WhatHappened { get; set; } = string.Empty;

    [JsonPropertyName("why")]
    public string Why { get; set; } = string.Empty;

    [JsonPropertyName("how_to_fix")]
    public string HowToFix { get; set; } = string.Empty;

    [JsonIgnore]
    public string SeverityGlyph => Severity.ToLowerInvariant() switch
    {
        "error" => "\uEA39",
        "warning" => "\uE7BA",
        _ => "\uE946",
    };
}

public sealed class RecommendedUsbSpec
{
    [JsonPropertyName("chipset")]
    public string Chipset { get; set; } = string.Empty;

    [JsonPropertyName("wifi_generation")]
    public string WifiGeneration { get; set; } = string.Empty;

    [JsonPropertyName("reference_vid_pid")]
    public string ReferenceVidPid { get; set; } = string.Empty;

    [JsonPropertyName("known_vid_pids")]
    public List<string> KnownVidPids { get; set; } = new();

    [JsonPropertyName("example_models")]
    public List<string> ExampleModels { get; set; } = new();

    [JsonPropertyName("notes_en")]
    public string NotesEn { get; set; } = string.Empty;

    [JsonPropertyName("notes_zh")]
    public string NotesZh { get; set; } = string.Empty;
}

// ============================================================================
// Service Event Stream (crates/justdrop-service/src/ipc.rs ServiceEvent)
// ============================================================================

/// <summary>
/// Internally tagged real-time event pushed by <c>justdrop-service</c>
/// (<c>#[serde(tag = "event", rename_all = "snake_case")]</c>).
/// </summary>
[JsonConverter(typeof(ServiceEventJsonConverter))]
public abstract class ServiceEvent
{
    public abstract string EventType { get; }
}

public sealed class StateChangedEvent : ServiceEvent
{
    public override string EventType => "state_changed";

    [JsonPropertyName("from")]
    public RadioLifecycleState From { get; set; }

    [JsonPropertyName("to")]
    public RadioLifecycleState To { get; set; }

    [JsonPropertyName("reason")]
    public string Reason { get; set; } = string.Empty;
}

public sealed class VisibilityChangedEvent : ServiceEvent
{
    public override string EventType => "visibility_changed";

    [JsonPropertyName("mode")]
    public ServiceVisibilityMode Mode { get; set; }

    [JsonPropertyName("expires_at_unix_ms")]
    public ulong? ExpiresAtUnixMs { get; set; }

    [JsonPropertyName("reason")]
    public string Reason { get; set; } = string.Empty;
}

public sealed class PeersUpdatedEvent : ServiceEvent
{
    public override string EventType => "peers_updated";

    [JsonPropertyName("peers")]
    public List<PeerInfo> Peers { get; set; } = new();
}

public sealed class TransferIncomingEvent : ServiceEvent
{
    public override string EventType => "transfer_incoming";

    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("sender_name")]
    public string SenderName { get; set; } = string.Empty;

    [JsonPropertyName("sender_model")]
    public string SenderModel { get; set; } = string.Empty;

    [JsonPropertyName("files")]
    public List<string> Files { get; set; } = new();

    [JsonPropertyName("total_bytes")]
    public ulong TotalBytes { get; set; }

    [JsonPropertyName("urls")]
    public List<string> Urls { get; set; } = new();

    [JsonPropertyName("thumbnail_base64")]
    public string? ThumbnailBase64 { get; set; }
}

public sealed class TransferProgressEvent : ServiceEvent
{
    public override string EventType => "transfer_progress";

    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("bytes_transferred")]
    public ulong BytesTransferred { get; set; }

    [JsonPropertyName("total_bytes")]
    public ulong TotalBytes { get; set; }

    [JsonPropertyName("thumbnail_base64")]
    public string? ThumbnailBase64 { get; set; }
}

public sealed class TransferCompletedEvent : ServiceEvent
{
    public override string EventType => "transfer_completed";

    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("committed_paths")]
    public List<string> CommittedPaths { get; set; } = new();

    [JsonPropertyName("total_bytes")]
    public ulong TotalBytes { get; set; }

    [JsonPropertyName("thumbnail_base64")]
    public string? ThumbnailBase64 { get; set; }
}

public sealed class UrlsReceivedEvent : ServiceEvent
{
    public override string EventType => "urls_received";

    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("sender_name")]
    public string SenderName { get; set; } = string.Empty;

    [JsonPropertyName("urls")]
    public List<string> Urls { get; set; } = new();
}

public sealed class UnknownServiceEvent : ServiceEvent
{
    public string RawEventType { get; init; } = "unknown";
    public override string EventType => RawEventType;
}

public sealed class TransferFailedEvent : ServiceEvent
{
    public override string EventType => "transfer_failed";

    [JsonPropertyName("transfer_id")]
    public ulong TransferId { get; set; }

    [JsonPropertyName("reason")]
    public string Reason { get; set; } = string.Empty;
}

public sealed class WifiRestoredEvent : ServiceEvent
{
    public override string EventType => "wifi_restored";

    [JsonPropertyName("report")]
    public RestoreReport Report { get; set; } = new();
}

public sealed class ShutdownRequestedEvent : ServiceEvent
{
    public override string EventType => "shutdown_requested";
}

// ============================================================================
// Explorer Activation Contract (ui/JustDrop.ShellExt -> JustDrop.App)
// ============================================================================

/// <summary>
/// Single-instance activation request sent by <c>JustDrop.ShellExt</c> over
/// <c>\\.\pipe\JustDrop.App.Activation.v1</c> (4-byte LE length prefix + UTF-8 JSON)
/// or via cold-start <c>--send-manifest "&lt;temp.json&gt;"</c>.
/// </summary>
public sealed class ShellSendRequest
{
    [JsonPropertyName("version")]
    public uint Version { get; set; } = JustDropProtocol.ActivationProtocolVersion;

    [JsonPropertyName("source")]
    public string Source { get; set; } = "explorer";

    [JsonPropertyName("paths")]
    public List<string> Paths { get; set; } = new();
}

// ============================================================================
// Custom Wire Converters Ensuring Exact Byte-for-Byte Serde Compatibility
// ============================================================================

public sealed class RadioLifecycleStateJsonConverter : JsonConverter<RadioLifecycleState>
{
    public override RadioLifecycleState Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var raw = reader.GetString();
        return raw switch
        {
            "Idle" => RadioLifecycleState.Idle,
            "Probing" => RadioLifecycleState.Probing,
            "Running_USB" => RadioLifecycleState.RunningUsb,
            "Running_PCIe" => RadioLifecycleState.RunningPcie,
            "Restoring" => RadioLifecycleState.Restoring,
            "Unsupported" => RadioLifecycleState.Unsupported,
            _ => throw new JsonException($"Unknown RadioLifecycleState '{raw}'."),
        };
    }

    public override void Write(Utf8JsonWriter writer, RadioLifecycleState value, JsonSerializerOptions options)
    {
        var token = value switch
        {
            RadioLifecycleState.Idle => "Idle",
            RadioLifecycleState.Probing => "Probing",
            RadioLifecycleState.RunningUsb => "Running_USB",
            RadioLifecycleState.RunningPcie => "Running_PCIe",
            RadioLifecycleState.Restoring => "Restoring",
            RadioLifecycleState.Unsupported => "Unsupported",
            _ => "Idle",
        };
        writer.WriteStringValue(token);
    }
}

public sealed class ServiceVisibilityModeJsonConverter : JsonConverter<ServiceVisibilityMode>
{
    public override ServiceVisibilityMode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var raw = reader.GetString();
        return raw switch
        {
            "off" => ServiceVisibilityMode.Off,
            "contacts_only" => ServiceVisibilityMode.ContactsOnly,
            "everyone" => ServiceVisibilityMode.Everyone,
            _ => throw new JsonException($"Unknown ServiceVisibilityMode '{raw}'."),
        };
    }

    public override void Write(Utf8JsonWriter writer, ServiceVisibilityMode value, JsonSerializerOptions options)
    {
        var token = value switch
        {
            ServiceVisibilityMode.Off => "off",
            ServiceVisibilityMode.ContactsOnly => "contacts_only",
            ServiceVisibilityMode.Everyone => "everyone",
            _ => "off",
        };
        writer.WriteStringValue(token);
    }
}

public sealed class ServiceErrorCodeJsonConverter : JsonConverter<ServiceErrorCode>
{
    public override ServiceErrorCode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var raw = reader.GetString();
        return raw switch
        {
            "invalid_protocol_version" => ServiceErrorCode.InvalidProtocolVersion,
            "method_not_allowed" => ServiceErrorCode.MethodNotAllowed,
            "invalid_params" => ServiceErrorCode.InvalidParams,
            "invalid_state_transition" => ServiceErrorCode.InvalidStateTransition,
            "preflight_rejected" => ServiceErrorCode.PreflightRejected,
            "sddl_policy_violation" => ServiceErrorCode.SddlPolicyViolation,
            "firewall_scope_violation" => ServiceErrorCode.FirewallScopeViolation,
            "not_running" => ServiceErrorCode.NotRunning,
            "transfer_not_found" => ServiceErrorCode.TransferNotFound,
            "diagnostics_error" => ServiceErrorCode.DiagnosticsError,
            "core_error" => ServiceErrorCode.CoreError,
            "radio_error" => ServiceErrorCode.RadioError,
            "ipc_error" => ServiceErrorCode.IpcError,
            "watchdog_error" => ServiceErrorCode.WatchdogError,
            "windows_service_error" => ServiceErrorCode.WindowsServiceError,
            "io_error" => ServiceErrorCode.IoError,
            "identity_error" => ServiceErrorCode.IdentityError,
            "update_error" => ServiceErrorCode.UpdateError,
            _ => ServiceErrorCode.IpcError,
        };
    }

    public override void Write(Utf8JsonWriter writer, ServiceErrorCode value, JsonSerializerOptions options)
    {
        var token = value switch
        {
            ServiceErrorCode.InvalidProtocolVersion => "invalid_protocol_version",
            ServiceErrorCode.MethodNotAllowed => "method_not_allowed",
            ServiceErrorCode.InvalidParams => "invalid_params",
            ServiceErrorCode.InvalidStateTransition => "invalid_state_transition",
            ServiceErrorCode.PreflightRejected => "preflight_rejected",
            ServiceErrorCode.SddlPolicyViolation => "sddl_policy_violation",
            ServiceErrorCode.FirewallScopeViolation => "firewall_scope_violation",
            ServiceErrorCode.NotRunning => "not_running",
            ServiceErrorCode.TransferNotFound => "transfer_not_found",
            ServiceErrorCode.DiagnosticsError => "diagnostics_error",
            ServiceErrorCode.CoreError => "core_error",
            ServiceErrorCode.RadioError => "radio_error",
            ServiceErrorCode.IpcError => "ipc_error",
            ServiceErrorCode.WatchdogError => "watchdog_error",
            ServiceErrorCode.WindowsServiceError => "windows_service_error",
            ServiceErrorCode.IoError => "io_error",
            ServiceErrorCode.IdentityError => "identity_error",
            ServiceErrorCode.UpdateError => "update_error",
            _ => "ipc_error",
        };
        writer.WriteStringValue(token);
    }
}

public sealed class SendOutcomeJsonConverter : JsonConverter<SendOutcome>
{
    public override SendOutcome Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            var token = reader.GetString();
            return token switch
            {
                "Queued" => SendOutcome.Queued,
                "Delivered" => SendOutcome.Delivered,
                "Declined" => SendOutcome.Declined,
                _ => SendOutcome.Failed(token ?? "unknown outcome"),
            };
        }

        if (reader.TokenType == JsonTokenType.StartObject)
        {
            using var doc = JsonDocument.ParseValue(ref reader);
            if (doc.RootElement.TryGetProperty("Failed", out var failedProp))
            {
                return SendOutcome.Failed(failedProp.GetString() ?? "transfer failed");
            }
        }

        throw new JsonException("Unexpected JSON format for SendOutcome.");
    }

    public override void Write(Utf8JsonWriter writer, SendOutcome value, JsonSerializerOptions options)
    {
        switch (value.Kind)
        {
            case SendOutcomeKind.Queued:
                writer.WriteStringValue("Queued");
                break;
            case SendOutcomeKind.Delivered:
                writer.WriteStringValue("Delivered");
                break;
            case SendOutcomeKind.Declined:
                writer.WriteStringValue("Declined");
                break;
            case SendOutcomeKind.Failed:
                writer.WriteStartObject();
                writer.WriteString("Failed", value.FailureReason ?? string.Empty);
                writer.WriteEndObject();
                break;
        }
    }
}

public sealed class ServiceEventJsonConverter : JsonConverter<ServiceEvent>
{
    public override ServiceEvent? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var doc = JsonDocument.ParseValue(ref reader);
        if (!doc.RootElement.TryGetProperty("event", out var eventProp))
        {
            throw new JsonException("ServiceEvent missing discriminator 'event'.");
        }

        var raw = doc.RootElement.GetRawText();
        return eventProp.GetString() switch
        {
            "state_changed" => JsonSerializer.Deserialize<StateChangedEvent>(raw, options),
            "visibility_changed" => JsonSerializer.Deserialize<VisibilityChangedEvent>(raw, options),
            "peers_updated" => JsonSerializer.Deserialize<PeersUpdatedEvent>(raw, options),
            "transfer_incoming" => JsonSerializer.Deserialize<TransferIncomingEvent>(raw, options),
            "transfer_progress" => JsonSerializer.Deserialize<TransferProgressEvent>(raw, options),
            "transfer_completed" => JsonSerializer.Deserialize<TransferCompletedEvent>(raw, options),
            "urls_received" => JsonSerializer.Deserialize<UrlsReceivedEvent>(raw, options),
            "transfer_failed" => JsonSerializer.Deserialize<TransferFailedEvent>(raw, options),
            "wifi_restored" => JsonSerializer.Deserialize<WifiRestoredEvent>(raw, options),
            "shutdown_requested" => new ShutdownRequestedEvent(),
            var unknown => new UnknownServiceEvent { RawEventType = unknown ?? "unknown" },
        };
    }

    public override void Write(Utf8JsonWriter writer, ServiceEvent value, JsonSerializerOptions options)
    {
        using var doc = JsonSerializer.SerializeToDocument(value, value.GetType(), options);
        writer.WriteStartObject();
        writer.WriteString("event", value.EventType);
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            if (prop.Name == "EventType") continue;
            prop.WriteTo(writer);
        }
        writer.WriteEndObject();
    }
}

public enum IdentityStatusKind
{
    SignedOut,
    Active,
    ExpiringSoon,
    Expired,
}

/// <summary>
/// Non-secret Apple ID / Contacts Only status matching externally-tagged
/// <c>justdrop_identity::IdentityStatus</c>.
/// </summary>
[JsonConverter(typeof(IdentityStatusJsonConverter))]
public sealed class IdentityStatusDto
{
    public IdentityStatusKind Kind { get; set; } = IdentityStatusKind.SignedOut;
    public string? AccountHintRedacted { get; set; }
    public ulong? ExpiresAtUnix { get; set; }
    public string? CertFingerprintSha256 { get; set; }
    public int OwnDeviceCount { get; set; }
    public int ContactCount { get; set; }
    public ulong? SecondsRemaining { get; set; }
}

public sealed class SignOutIdentityResult
{
    [JsonPropertyName("signed_out")]
    public bool SignedOut { get; set; }

    [JsonPropertyName("status")]
    public IdentityStatusDto Status { get; set; } = new();
}

public sealed class IdentityStatusJsonConverter : JsonConverter<IdentityStatusDto>
{
    public override IdentityStatusDto Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            var tag = reader.GetString();
            if (string.Equals(tag, "SignedOut", StringComparison.Ordinal))
            {
                return new IdentityStatusDto { Kind = IdentityStatusKind.SignedOut };
            }
            throw new JsonException($"Unknown IdentityStatus string variant '{tag}'.");
        }

        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException("Expected string or object for IdentityStatus.");
        }

        using var doc = JsonDocument.ParseValue(ref reader);
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            var body = prop.Value;
            return prop.Name switch
            {
                "Active" => new IdentityStatusDto
                {
                    Kind = IdentityStatusKind.Active,
                    AccountHintRedacted = body.TryGetProperty("account_hint_redacted", out var h) ? h.GetString() : null,
                    ExpiresAtUnix = body.TryGetProperty("expires_at_unix", out var e) ? e.GetUInt64() : null,
                    CertFingerprintSha256 = body.TryGetProperty("cert_fingerprint_sha256", out var f) ? f.GetString() : null,
                    OwnDeviceCount = body.TryGetProperty("own_device_count", out var o) ? o.GetInt32() : 0,
                    ContactCount = body.TryGetProperty("contact_count", out var c) ? c.GetInt32() : 0,
                },
                "ExpiringSoon" => new IdentityStatusDto
                {
                    Kind = IdentityStatusKind.ExpiringSoon,
                    AccountHintRedacted = body.TryGetProperty("account_hint_redacted", out var h) ? h.GetString() : null,
                    ExpiresAtUnix = body.TryGetProperty("expires_at_unix", out var e) ? e.GetUInt64() : null,
                    CertFingerprintSha256 = body.TryGetProperty("cert_fingerprint_sha256", out var f) ? f.GetString() : null,
                    OwnDeviceCount = body.TryGetProperty("own_device_count", out var o) ? o.GetInt32() : 0,
                    ContactCount = body.TryGetProperty("contact_count", out var c) ? c.GetInt32() : 0,
                    SecondsRemaining = body.TryGetProperty("seconds_remaining", out var s) ? s.GetUInt64() : null,
                },
                "Expired" => new IdentityStatusDto
                {
                    Kind = IdentityStatusKind.Expired,
                    AccountHintRedacted = body.TryGetProperty("account_hint_redacted", out var h) ? h.GetString() : null,
                    ExpiresAtUnix = body.TryGetProperty("expires_at_unix", out var e) ? e.GetUInt64() : null,
                    CertFingerprintSha256 = body.TryGetProperty("cert_fingerprint_sha256", out var f) ? f.GetString() : null,
                },
                var unknown => throw new JsonException($"Unknown IdentityStatus variant '{unknown}'."),
            };
        }

        throw new JsonException("Empty object for IdentityStatus.");
    }

    public override void Write(Utf8JsonWriter writer, IdentityStatusDto value, JsonSerializerOptions options)
    {
        if (value.Kind == IdentityStatusKind.SignedOut)
        {
            writer.WriteStringValue("SignedOut");
            return;
        }

        writer.WriteStartObject();
        writer.WritePropertyName(value.Kind.ToString());
        writer.WriteStartObject();
        if (value.AccountHintRedacted is not null) writer.WriteString("account_hint_redacted", value.AccountHintRedacted);
        if (value.ExpiresAtUnix.HasValue) writer.WriteNumber("expires_at_unix", value.ExpiresAtUnix.Value);
        if (value.CertFingerprintSha256 is not null) writer.WriteString("cert_fingerprint_sha256", value.CertFingerprintSha256);
        if (value.Kind is IdentityStatusKind.Active or IdentityStatusKind.ExpiringSoon)
        {
            writer.WriteNumber("own_device_count", value.OwnDeviceCount);
            writer.WriteNumber("contact_count", value.ContactCount);
        }
        if (value.Kind == IdentityStatusKind.ExpiringSoon && value.SecondsRemaining.HasValue)
        {
            writer.WriteNumber("seconds_remaining", value.SecondsRemaining.Value);
        }
        writer.WriteEndObject();
        writer.WriteEndObject();
    }
}
