//! # `justdrop-radio-usb` — WinUSB Tier 1 Realtek Radio Backend (`RTL8812BU` & `RTL8912AU`)
//!
//! Out-of-process, strictly permissively licensed (`MIT OR BSD-3-Clause`) USB Wi-Fi radio daemon
//! bridging Tier 1 Realtek adapters to `justdrop-service` over the `justdrop-radio-proto` RAL
//! control pipe and 4+4 MiB lock-free SPSC shared-memory rings.
//!
//! ## Architecture
//! - [`device`]: Verified Tier 1 VID/PID catalog (`RTL8812BU`, `RTL8912AU`, and pre-modeswitch
//!   virtual CD-ROM `0BDA:1A2B` / `0BDA:1A2C`) plus USB Mass Storage SCSI eject & Realtek switch CBWs.
//! - [`firmware`]: External firmware lookup (`rtw88/rtw8822b_fw.bin`, `rtw89/rtw8922a_fw-4.bin`),
//!   path/size hardening, and SHA-256 allowlist/manifest verification (no binary blobs in git).
//! - [`usb`] & [`winusb`]: Portable [`UsbTransport`] trait, real `#[cfg(windows)]` `WinUsbTransport`
//!   using Microsoft's `Win32::Devices::Usb` API (zero GPL/LGPL `rusb`/`libusb1-sys`), and
//!   [`MockUsbTransport`] for hardware-free CI testing.
//! - [`rtw88`] & [`rtw89`]: Clean BSD-3-Clause register and descriptor abstractions for
//!   [`Rtl8812buDriver`] (48B TX / 24B RX desc) and [`Rtl8912auDriver`] (48B TX / 32B RX desc).
//! - [`daemon`]: [`UsbRadioAdapter`] and [`UsbRadioDaemon`] bridging [`UsbRadioDriver`] to
//!   [`justdrop_radio_proto::IpcRadioServer`].

#![deny(missing_docs)]

pub mod daemon;
pub mod device;
pub mod driver;
pub mod error;
pub mod firmware;
pub mod rtw88;
pub mod rtw89;
pub mod usb;
pub mod winusb;

pub use daemon::{DaemonSummary, DaemonTick, UsbRadioAdapter, UsbRadioDaemon};
pub use device::{
    CBW_SIGNATURE, CBW_SIZE, CSW_SIGNATURE, CSW_SIZE, ModeswitchOutcome, TIER1_USB_CATALOG,
    UsbCatalogEntry, UsbChipset, build_realtek_modeswitch_cbw, build_scsi_eject_cbw,
    lookup_usb_device, modeswitch_device, parse_vid_pid_from_path,
};
pub use driver::{
    AWDL_CHANNELS, CHANNELS_2_4GHZ, CHANNELS_5GHZ, ChannelConfig, ChipInfo, UsbRadioDriver,
    all_dual_band_channels, compute_channel_config, decode_realtek_logical_efuse,
    decode_rtw89_logical_efuse, encode_realtek_physical_efuse, encode_rtw89_physical_efuse,
    is_awdl_action_frame, rtw_tx_desc_checksum, strip_fcs_if_present, validate_channel_bandwidth,
};
pub use error::{Result, UsbRadioError};
pub use firmware::{
    FirmwareManifest, FirmwareProbeStatus, FirmwareSpec, FirmwareStore, MAX_FIRMWARE_BYTES,
    MIN_FIRMWARE_BYTES, REALTEK_FIRMWARE_LICENSE_FILE, REALTEK_FIRMWARE_LICENSE_UPSTREAM_URL,
    RTW88_8822B_FW_PATH, RTW88_8822B_FW_SHA256, RTW88_8822B_FW_UPSTREAM_URL, RTW89_8922A_FW_PATH,
    RTW89_8922A_FW_SHA256, RTW89_8922A_FW_UPSTREAM_URL, VerifiedFirmware, compute_sha256_hex,
};
pub use rtw88::{
    RTW88_MAX_TX_AGG_NUM, RTW88_PHY_STATUS_UNITS, RTW88_RX_DESC_SIZE, RTW88_TX_DESC_SIZE,
    Rtl8812buDriver, Rtw88Qsel, Rtw88RxDesc, Rtw88TxDesc, Rtw8822bEfuse,
    parse_rtw8822b_logical_efuse, rtw88_decode_rate, rtw88_encode_rate,
};
pub use rtw89::{
    EXPERIMENTAL_RADIO_ENV, RTW89_RX_DESC_SHORT_SIZE, RTW89_RX_DESC_SIZE, RTW89_TX_DESC_SIZE,
    Rtl8912auDriver, Rtw89ChDma, Rtw89Efuse, Rtw89RxDesc, Rtw89TxDesc,
    is_experimental_radio_enabled, parse_rtw89_logical_efuse, rtw89_decode_rate, rtw89_encode_rate,
};
pub use usb::{
    BulkTransferRecord, MockUsbTransport, UsbDeviceInfo, UsbEndpointInfo, UsbEnumerator,
    UsbTransport, VendorDirection, VendorRequestRecord,
};
pub use winusb::{
    ASYNC_RX_QUEUE_CAPACITY, AsyncRxPump, WinUsbEnumerator, format_non_winusb_driver_error,
    is_disconnect_win32_code,
};
#[cfg(windows)]
pub use winusb::{WinUsbTransport, query_usb_driver_service, try_eject_modeswitch_cdrom};
