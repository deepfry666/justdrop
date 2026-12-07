//! # `justdrop-core` — JustDrop MIT Protocol & Security Core
//!
//! Pure-Rust MIT-licensed protocol core bridging:
//! - **Safe Receive & File Sandbox** ([`security`], [`motw`], [`staging`]):
//!   cross-platform strict Windows-safe path sanitization, `cpio` mode validation,
//!   resource quotas, Live Photo pair detection, isolated same-volume staging with
//!   no-clobber atomic moves, symlink/reparse-point traversal blocking, and mandatory
//!   Mark-of-the-Web (`Zone.Identifier`, `ZoneId=3`) stamping.
//! - **AWDL Radio & Virtual Interface Bridge** ([`awdl`], [`netif`]):
//!   [`RadioAir`] adapting [`justdrop_radio_proto::RadioBackend`] to `owly-awdl`,
//!   portable [`ChannelNetif`] for hardware-free CI, and Windows `WintunNetif`
//!   with SHA-256-verified dynamic `wintun.dll` loading and `fe80::/64`-only scoping.
//! - **Native WinRT BLE Advertiser** ([`ble`]):
//!   Apple AirDrop BLE Continuity advertisements built on `owly-airdrop::proto::ble`
//!   with native WinRT `BluetoothLEAdvertisementPublisher` (zero PowerShell) and
//!   [`MockBleAdvertiser`] for cross-platform CI.
//! - **AirDrop Engine** ([`airdrop`]):
//!   High-level [`AirDropEngine`] orchestrating `owly-airdrop` TLS/HTTPS/mDNS with
//!   visibility policy enforcement (`Off`, `ContactsOnly`, `Everyone` with 10-minute
//!   auto-fallback) and safe receive commits.

#![deny(missing_docs)]

pub mod airdrop;
pub mod awdl;
pub mod ble;
pub mod cms;
pub mod error;
pub mod motw;
pub mod netif;
pub mod security;
pub mod staging;

pub use airdrop::{
    AirDropConfig, AirDropEngine, DEFAULT_AIRDROP_PORT, DEFAULT_ASK_TIMEOUT,
    DEFAULT_EVERYONE_DURATION, DiscoveredPeer, EngineEvent, IncomingOffer, OfferedFile,
    ReceivedTransfer, SendOutcome, TransferProgress, VisibilityMode, ensure_crypto_provider,
    validate_ask_offer,
};
pub use awdl::{
    AwdlNodeConfig, AwdlNodeHandle, DEFAULT_AWDL_MAX_FRAME, DEFAULT_AWDL_TX_RATE, ENV_AWDL_AMSDU,
    ENV_AWDL_MAX_FRAME, ENV_AWDL_RATE, LEGACY_AWDL_MAX_FRAME, MIN_AWDL_MAX_FRAME, RadioAir,
    frame_to_ral_meta,
};
#[cfg(windows)]
pub use ble::WinRtBleAdvertiser;
pub use ble::{
    APPLE_COMPANY_ID, Advert, BleAction, BleAdvertiser, MockBleAdvertiser, build_anonymous_advert,
    build_contact_advert, encode_airdrop_manufacturer_data,
};
pub use cms::{
    APPLE_ROOT_CA_ANCHORS, CmsTrustAnchor, CmsTrustAnchorRef, CmsVerifyError,
    OID_APPLE_APP_INTEGRATION_CA, OID_APPLE_APP_INTEGRATION_CA_G3,
    OID_APPLE_ID_VALIDATION_RECORD_SIGNING, VerifiedCmsSignedData, verify_apple_cms_signed_data,
    verify_cms_signed_data,
};
pub use error::{CoreError, ErrorCode, ErrorSummary, Result};
#[cfg(windows)]
pub use motw::WindowsMotwWriter;
pub use motw::{
    MOTW_ZONE_CONTENT, MotwStampRecord, MotwWriter, RecordingMotwWriter, default_motw_writer,
    is_ads_unsupported_win32_error, zone_identifier_path,
};
#[cfg(windows)]
pub use netif::WintunNetif;
pub use netif::{
    AWDL_ADAPTER_GUID, AWDL_LINK_LOCAL_PREFIX_LEN, ChannelNetif, ChannelNetifHandle,
    DEFAULT_WINTUN_ADAPTER_NAME, DEFAULT_WINTUN_RING_CAPACITY, DEFAULT_WINTUN_TUNNEL_TYPE,
    WINTUN_0_14_1_AMD64_SHA256, WintunConfig, compute_file_sha256, parse_sha256_hex,
    validate_link_local_scope, verify_dll_sha256,
};
pub use security::{
    CPIO_MODE_BLOCKDEV, CPIO_MODE_CHARDEV, CPIO_MODE_DIR, CPIO_MODE_FIFO, CPIO_MODE_REGULAR,
    CPIO_MODE_SOCKET, CPIO_MODE_SYMLINK, CPIO_MODE_TYPE_MASK, LivePhotoPair, ReceiveLimits,
    SafeEntryKind, SafeRelPath, collision_name, detect_live_photo_pairs, is_bidi_override,
    is_windows_reserved_device_name, sanitize_component_for_windows, sanitize_relative_path,
    validate_component, validate_cpio_entry_mode,
};
pub use staging::{
    CommitOutcome, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_ONEDRIVE,
    IO_REPARSE_TAG_SYMLINK, IsolatedStaging, StagedFileWriter, format_windows_extended_path,
    is_disallowed_windows_reparse_tag, is_windows_cloud_reparse_tag, verify_no_reparse_or_symlink,
};

/// Re-exports of upstream `owly-awdl` and `owly-airdrop` crates for downstream callers.
pub mod upstream {
    pub use owly_airdrop;
    pub use owly_awdl;
}
