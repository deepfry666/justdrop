//! # `justdrop-service` — JustDrop Windows Service Control Plane & Watchdog
//!
//! MIT-licensed service host implementing:
//! - **Control Plane RPC v1 & SDDL ACL** ([`ipc`], [`acl`]):
//!   `\\.\pipe\JustDrop.Control.v1` protected by strict SDDL (`SYSTEM`, `Administrators`,
//!   and `Interactive User` only, `PIPE_REJECT_REMOTE_CLIENTS`) and an explicit 13-method
//!   RPC allowlist, paired with a portable async duplex transport for hardware-free CI.
//! - **Explicit Radio State Machine & 10-Min Auto-Fallback** ([`state_machine`]):
//!   Exact states from `docs/ARCHITECTURE.md` §4 (`Idle`, `Probing`, `RunningUsb`,
//!   `RunningPcie`, `Restoring`, `Unsupported`), mandatory `justdrop-diag` preflight gate,
//!   and service-enforced 10-minute "Everyone" visibility auto-fallback.
//! - **Firewall Scope & Wi-Fi Recovery Watchdog** ([`firewall`], [`watchdog`]):
//!   Inbound TCP 8771 / UDP 5353 rules strictly scoped to `awdl0` + `fe80::/64`, persistent
//!   [`CrashMarker`] startup auto-recovery, Windows Job Object (`KILL_ON_JOB_CLOSE`), and
//!   [`WifiRestorer`] (`restore_wifi`).
//! - **Service Runtime & Windows SCM Host** ([`runtime`], [`windows_service`]):
//!   Unified [`ServiceRuntime`] integrating `justdrop-diag` and `justdrop-core`, plus
//!   `DelayedAutoStart` Windows Service integration and cross-platform `--console` mode.

#![deny(missing_docs)]

pub mod acl;
pub mod error;
pub mod firewall;
pub mod ipc;
pub mod runtime;
pub mod state_machine;
pub mod updater;
pub mod watchdog;
pub mod windows_service;

#[cfg(windows)]
pub use acl::WindowsSecurityAttributes;
pub use acl::{
    AllowedTrustee, CONTROL_PIPE_SDDL, FORBIDDEN_ALLOW_TRUSTEES, IU_SAFE_PIPE_RIGHTS_MASK,
    PRIVATE_STAGING_DIR_SDDL, PROGRAMDATA_DIR_SDDL, ParsedAce, USER_WRITABLE_RECEIVE_DIR_SDDL,
    ValidatedSddl, ensure_hardened_service_dir, ensure_private_staging_dir,
    ensure_user_writable_receive_dir, validate_control_pipe_sddl, verify_hardened_service_dir,
};
pub use error::{Result, RpcError, ServiceError, ServiceErrorCode};
#[cfg(windows)]
pub use firewall::WindowsFirewallManager;
pub use firewall::{
    AIRDROP_HTTPS_PORT, FIREWALL_RULE_GROUP, FirewallDirection, FirewallManager, FirewallProtocol,
    FirewallRuleSpec, MDNS_PORT, MockFirewallManager, REQUIRED_FIREWALL_INTERFACE,
    REQUIRED_REMOTE_SUBNET, RULE_NAME_AIRDROP_HTTPS, RULE_NAME_AIRDROP_MDNS, default_firewall,
    is_in_fe80_slash_64, validate_fe80_slash_64,
};
#[cfg(windows)]
pub use ipc::windows_pipe::{
    OwnedPipeHandle, WindowsNamedPipeClient, WindowsNamedPipeServer, WindowsPipeConfig,
};
pub use ipc::{
    ALLOWED_RPC_METHODS, AddContactParams, AutoReleasePolicyResult, CONTROL_PIPE_PATH,
    CONTROL_RPC_VERSION, CallerIdentity, ContactIdentifierKind, ContactSummary, ControlRpcClient,
    ControlRpcRequest, ControlRpcResponse, DEFAULT_AUTO_RELEASE_IDLE_SECS, DuplexRpcTransport,
    EnableAirDropParams, ExportRedactedDiagnosticsParams, ListContactsResult,
    MAX_AUTO_RELEASE_IDLE_SECS, MAX_RPC_FRAME_BYTES, MIN_AUTO_RELEASE_IDLE_SECS, OwnDeviceSummary,
    PeerInfo, PendingOfferSummary, RegisterOwnDeviceParams, RemoveContactParams,
    RemoveContactResult, RemoveOwnDeviceParams, RemoveOwnDeviceResult, RpcMethod,
    RunDiagnosticsParams, SendFilesParams, SendUrlsParams, SequencedServiceEvent, ServiceEvent,
    SetAutoAcceptOwnDevicesParams, SetAutoAcceptOwnDevicesResult, SetAutoReleasePolicyParams,
    SetDeviceNameParams, SetDeviceNameResult, SetReceiveDirectoryParams, SetVisibilityParams,
    SignInIdentityParams, StartBluetoothServiceResult, TransferIdParams, WaitEventsParams,
    WaitEventsResult, read_rpc_frame, serve_rpc_stream, serve_rpc_stream_until_shutdown,
    write_rpc_frame,
};
pub use runtime::{
    ActiveOutboundTransferGuard, DEFAULT_STALE_INCOMING_TIMEOUT, DiagnosticsRpcResult,
    ExportedDiagnosticsResult, PowerEvent, PowerEventOutcome, SendFilesResult, ServiceConfig,
    ServiceRuntime, ServiceStatus, SetReceiveDirectoryResult, SharedSecretStore,
    SignOutIdentityResult, TransferActionResult, VisibilityStatusResult,
    available_disk_space_bytes, build_peer_identity_claim, build_peer_identity_claim_with_anchors,
    build_peer_identity_claim_with_tls_and_anchors, check_required_disk_space,
    cleanup_orphan_staging_dirs, derive_unique_awdl_mac, derive_unique_sender_id,
    infer_default_country_code, resolve_confined_export_dir, resolve_service_identity_dir,
    rewrite_link_local_scope_id, should_use_machine_dpapi_scope, validate_airdrop_url,
    validate_device_name, validate_user_owned_path,
};
pub use state_machine::{
    ActiveRadioInfo, DEFAULT_EVERYONE_TIMEOUT, FallbackVisibility, PreflightDecision,
    PreflightPolicy, RadioLifecycleState, RadioStateMachine, ServiceVisibilityMode,
    StateTransition, VisibilityConfig, VisibilityController, VisibilityTransition,
    evaluate_preflight,
};
pub use updater::{
    AutoUpdater, CURRENT_APP_VERSION, DEFAULT_MIN_WINDOWS_BUILD, PreReleaseIdent, SemVer,
    UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel, UpdateCheckResult, UpdateError, UpdateManifest,
    UpdateResult, VerifiedUpdateArtifact, sha256_hex_bytes, verify_artifact_sha256,
};
#[cfg(windows)]
pub use watchdog::WindowsJobObject;
pub use watchdog::{
    CRASH_MARKER_SCHEMA_VERSION, CrashMarker, CrashMarkerStore, DEFAULT_PCIE_RADIO_ID,
    DEFAULT_PNP_SETTLE_POLL_INTERVAL, DEFAULT_PNP_SETTLE_TIMEOUT, DEFAULT_USB_RADIO_ID,
    MIN_PCIE_FIRMWARE_BYTES, MockOemWifiDriverRestorer, MockPcieRegproxyBinder,
    MockRadioProcessController, OemDriverRestoreResult, OemWifiDriverRestorer,
    OsOemWifiDriverRestorer, OsPcieRegproxyBinder, OsRadioProcessController, PcieFirmwarePresence,
    PcieRegproxyBindResult, PcieRegproxyBinder, REBOOT_REQUIRED_MARKER_PREFIX,
    REGPROXY_DEVICE_INTERFACE_GUID_STR, RTLWIFI_8821AE_FIRMWARE_REL_PATH,
    RTW89_8852B_FIRMWARE_REL_PATH, RTW89_8852C_FIRMWARE_REL_PATH, RTW89_8922A_FIRMWARE_REL_PATH,
    RadioProcessController, RadioTakeoverKind, RestoreReport, RestoreTrigger, WifiRestorer,
    default_pcie_firmware_search_dirs, default_service_data_dir,
    discover_installed_oem_wifi_script, discover_installed_regproxy_driver_dir,
    discover_installed_regproxy_script, discover_regproxy_driver_dir_in_dir,
    discover_regproxy_script_in_dir, evaluate_missing_oem_script_policy,
    expected_pcie_firmware_rel_path, normalize_pci_bind_hardware_id, parse_reboot_required_marker,
    render_restore_report, stop_justdrop_service_if_running, validate_pci_hardware_id,
    verify_pcie_firmware_present,
};
pub use windows_service::{
    BluetoothServiceStarter, MockBluetoothServiceStarter, OsBluetoothServiceStarter,
    PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, SUSPEND_ACK_TIMEOUT_MS,
    ServiceStartType, WINDOWS_SERVICE_DISPLAY_NAME, WINDOWS_SERVICE_NAME, WindowsServiceConfig,
    map_win32_power_event, run_as_windows_service,
};
