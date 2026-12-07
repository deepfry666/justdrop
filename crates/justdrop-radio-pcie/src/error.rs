//! Error types for `justdrop-radio-pcie`.

use justdrop_radio_proto::{ChannelBandwidth, RadioError};
use std::path::PathBuf;
use thiserror::Error;

fn format_search_dirs(dirs: &[PathBuf]) -> String {
    if dirs.is_empty() {
        return "<none>".to_string();
    }
    dirs.iter()
        .map(|d| d.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Unified error type for UMDF `regproxy` transport, PCIe enumeration, firmware verification,
/// Realtek `rtw89` PCIe drivers, and the RAL daemon.
#[derive(Debug, Error)]
pub enum PcieRadioError {
    /// No supported Tier 2 PCIe Wi-Fi adapter bound to `justdrop-regproxy` was found.
    #[error("no supported Tier 2 PCIe Wi-Fi adapter bound to regproxy found")]
    DeviceNotFound,

    /// Unsupported or unrecognized PCI Vendor/Device ID.
    #[error("unsupported PCIe device {vendor_id:04X}:{device_id:04X}")]
    UnsupportedDevice {
        /// PCI Vendor ID.
        vendor_id: u16,
        /// PCI Device ID.
        device_id: u16,
    },

    /// `regproxy` driver reported an incompatible ABI version.
    #[error("regproxy ABI version mismatch: expected {expected}, driver reported {actual}")]
    AbiMismatch {
        /// Expected ABI version (`REGPROXY_ABI_VERSION`).
        expected: u32,
        /// ABI version reported by the driver.
        actual: u32,
    },

    /// PCIe BAR register access failed bounds or alignment validation.
    #[error(
        "invalid BAR{bar_index} register access at offset 0x{offset:X} (width {width}): {reason}"
    )]
    InvalidRegisterAccess {
        /// PCIe BAR index.
        bar_index: u32,
        /// Byte offset into BAR space.
        offset: u32,
        /// Access width in bytes (1, 2, or 4).
        width: u32,
        /// Validation failure reason.
        reason: String,
    },

    /// DMA common-buffer allocation, transfer, or teardown failed.
    #[error("PCIe DMA error: {0}")]
    Dma(String),

    /// `regproxy` IOCTL or device transport failed.
    #[error("regproxy transport error: {0}")]
    Transport(String),

    /// PCIe device was removed, surprise-disconnected, or reset.
    #[error("PCIe device disconnected: {0}")]
    Disconnected(String),

    /// Required firmware file could not be located in any configured search directory.
    #[error(
        "firmware '{relative_path}' not found in searched directories [{}]. Run 'installer\\verify-firmware.ps1 -OutputDir \"%ProgramData%\\JustDrop\\firmware\"' or place the upstream linux-firmware file under '%ProgramData%\\JustDrop\\firmware\\{relative_path}' (or '.\\firmware\\{relative_path}')",
        format_search_dirs(.searched_dirs)
    )]
    FirmwareNotFound {
        /// Expected relative firmware path (e.g., `rtw89/rtw8852c_fw-1.bin`).
        relative_path: String,
        /// Configured firmware root directories that were searched.
        searched_dirs: Vec<PathBuf>,
    },

    /// Firmware file failed path safety, size, or format validation.
    #[error("invalid firmware file '{path}': {reason}")]
    FirmwareInvalid {
        /// Path that failed validation.
        path: PathBuf,
        /// Validation failure detail.
        reason: String,
    },

    /// Firmware SHA-256 digest did not match the allowlist or manifest.
    #[error("firmware SHA-256 verification failed for '{path}': got {actual}")]
    FirmwareHashMismatch {
        /// Path of the rejected firmware blob.
        path: PathBuf,
        /// Actual computed SHA-256 hex digest.
        actual: String,
    },

    /// Requested channel or bandwidth is not supported by the chipset.
    #[error("unsupported channel {channel} with bandwidth {bandwidth}")]
    InvalidChannel {
        /// IEEE 802.11 channel number.
        channel: u16,
        /// Channel bandwidth.
        bandwidth: ChannelBandwidth,
    },

    /// Invalid unicast station MAC address.
    #[error("invalid unicast MAC address")]
    InvalidMacAddress,

    /// Driver or hardware operation rejected due to invalid lifecycle state.
    #[error("PCIe radio driver state error: {0}")]
    InvalidState(String),

    /// TXBD/RXBD or TXWD/RXD descriptor encoding or decoding failed.
    #[error("PCIe frame descriptor error: {0}")]
    Descriptor(String),

    /// Hardware TXBD ring or TX WP sequence pool has no free slots (backpressure).
    #[error("PCIe TX ring full (backpressure)")]
    RingFull,

    /// Underlying `justdrop-radio-proto` RAL protocol error.
    #[error("RAL protocol error: {0}")]
    Proto(#[from] RadioError),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `justdrop-radio-pcie`.
pub type Result<T> = std::result::Result<T, PcieRadioError>;

impl From<PcieRadioError> for RadioError {
    fn from(err: PcieRadioError) -> Self {
        match err {
            PcieRadioError::InvalidChannel { channel, bandwidth } => {
                RadioError::InvalidChannel { channel, bandwidth }
            }
            PcieRadioError::InvalidMacAddress => RadioError::InvalidMacAddress,
            PcieRadioError::Disconnected(_) => RadioError::Disconnected,
            PcieRadioError::RingFull => RadioError::RingFull,
            PcieRadioError::Proto(e) => e,
            PcieRadioError::Io(e) => RadioError::Io(e),
            other => RadioError::Backend(other.to_string()),
        }
    }
}
