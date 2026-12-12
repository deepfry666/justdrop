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
    DEFAULT_EVERYONE_DURATION, DiscoverAuthorizer, DiscoverPeerInfo, DiscoveredPeer, EngineEvent,
    IncomingOffer, OfferedFile, OutboundIdentity, ReceivedTransfer, SendOutcome, TransferProgress,
    VisibilityMode, ensure_crypto_provider, generate_random_sender_id, validate_ask_offer,
};
pub use awdl::{
    AwdlNodeConfig, AwdlNodeHandle, DEFAULT_AWDL_MAX_FRAME, DEFAULT_AWDL_TX_RATE, ENV_AWDL_AMSDU,
    ENV_AWDL_MAX_FRAME, ENV_AWDL_RATE, LEGACY_AWDL_MAX_FRAME, MIN_AWDL_MAX_FRAME, RadioAir,
    frame_to_ral_meta,
};
#[cfg(windows)]
pub use ble::WinRtBleAdvertiser;
pub use ble::{
    APPLE_COMPANY_ID, Advert, BleAction, BleAdvertRotator, BleAdvertiser,
    DEFAULT_BLE_ROTATION_INTERVAL, MockBleAdvertiser, build_anonymous_advert, build_contact_advert,
    compute_rotating_ble_tag, encode_airdrop_manufacturer_data, generate_ble_tag_seed,
    select_contact_hash_window,
};
pub use cms::{
    APPLE_ROOT_CA_ANCHORS, CmsTrustAnchor, CmsTrustAnchorRef, CmsVerifyError,
    OID_APPLE_APP_INTEGRATION_CA, OID_APPLE_APP_INTEGRATION_CA_G3,
    OID_APPLE_ID_VALIDATION_RECORD_SIGNING, VerifiedCmsSignedData, VerifiedTlsPeerCert,
    verify_apple_cms_signed_data, verify_apple_tls_client_cert_chain, verify_cms_signed_data,
    verify_tls_client_cert_chain,
};
pub use error::{CoreError, ErrorCode, ErrorSummary, Result};
pub use motw::{
    FILE_NAMED_STREAMS_FLAG, MOTW_ZONE_CONTENT, MotwStampRecord, MotwWriter, RecordingMotwWriter,
    default_motw_writer, format_windows_extended_path, fs_flags_support_named_streams,
    is_ads_unsupported_win32_error, volume_supports_ads, zone_identifier_path,
};
#[cfg(windows)]
pub use motw::{WindowsMotwWriter, to_windows_extended_path};
#[cfg(windows)]
pub use netif::WintunNetif;
pub use netif::{
    AWDL_ADAPTER_GUID, AWDL_LINK_LOCAL_PREFIX_LEN, ChannelNetif, ChannelNetifHandle,
    DEFAULT_WINTUN_ADAPTER_NAME, DEFAULT_WINTUN_RING_CAPACITY, DEFAULT_WINTUN_TUNNEL_TYPE,
    WINTUN_0_14_1_AMD64_SHA256, WINTUN_0_14_1_ARM64_SHA256, WINTUN_0_14_1_SHA256, WintunConfig,
    compute_file_sha256, expected_wintun_sha256_for_arch, parse_sha256_hex,
    resolve_expected_wintun_sha256_for_arch, validate_link_local_scope, verify_dll_sha256,
};
pub use security::{
    CPIO_MODE_BLOCKDEV, CPIO_MODE_CHARDEV, CPIO_MODE_DIR, CPIO_MODE_FIFO, CPIO_MODE_REGULAR,
    CPIO_MODE_SOCKET, CPIO_MODE_SYMLINK, CPIO_MODE_TYPE_MASK, LivePhotoPair, ReceiveLimits,
    SafeEntryKind, SafeRelPath, collision_name, collision_name_for_kind, detect_live_photo_pairs,
    is_bidi_override, is_windows_reserved_device_name, sanitize_component,
    sanitize_component_for_windows, sanitize_relative_path, validate_component,
    validate_cpio_entry_mode,
};
pub use staging::{
    CommitOutcome, INTAKE_DIR_PREFIX, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_MASK,
    IO_REPARSE_TAG_DEDUP, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_ONEDRIVE,
    IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_WOF, IsolatedStaging, RECOVERY_QUARANTINE_DIR_NAME,
    ReparseTagDisposition, STAGING_DIR_PREFIX, StagedFileWriter, classify_windows_reparse_tag,
    is_disallowed_windows_reparse_tag, is_windows_cloud_reparse_tag,
    preserve_staging_dir_to_recovery, prune_stale_staging_dirs, verify_no_reparse_or_symlink,
};

/// Re-exports of upstream `owly-awdl` and `owly-airdrop` crates for downstream callers.
pub mod upstream {
    pub use owly_airdrop;
    pub use owly_awdl;
}

/// Generates a domain-separated 32-byte non-repeating random digest using per-process
/// `RandomState` OS entropy, wall-clock nanoseconds, PID, and a monotonic counter.
pub(crate) fn random_digest(domain: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static ENTROPY_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(RandomState::new().build_hasher().finish().to_le_bytes());
    hasher.update(RandomState::new().build_hasher().finish().to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(ENTROPY_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hasher.finalize().into()
}
