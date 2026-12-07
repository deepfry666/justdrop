//! Error types for `justdrop-radio-usb`.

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

/// Unified error type for USB enumeration, WinUSB transport, firmware verification,
/// Realtek chipset drivers, and the RAL daemon.
#[derive(Debug, Error)]
pub enum UsbRadioError {
    /// No supported Tier 1 USB Wi-Fi adapter was found.
    #[error("no supported Tier 1 USB Wi-Fi adapter found")]
    DeviceNotFound,

    /// Device is currently presenting a virtual CD-ROM and requires USB modeswitch.
    #[error("device {vid:04X}:{pid:04X} is in virtual CD-ROM mode and requires modeswitch")]
    ModeswitchRequired {
        /// USB Vendor ID.
        vid: u16,
        /// USB Product ID.
        pid: u16,
    },

    /// USB modeswitch transfer failed.
    #[error("USB modeswitch failed for {vid:04X}:{pid:04X}: {reason}")]
    ModeswitchFailed {
        /// USB Vendor ID.
        vid: u16,
        /// USB Product ID.
        pid: u16,
        /// Failure detail.
        reason: String,
    },

    /// Unsupported or unrecognized USB VID/PID.
    #[error("unsupported USB device {vid:04X}:{pid:04X}")]
    UnsupportedDevice {
        /// USB Vendor ID.
        vid: u16,
        /// USB Product ID.
        pid: u16,
    },

    /// USB control or bulk transfer failed.
    #[error("USB transport error: {0}")]
    Transport(String),

    /// USB device was physically disconnected or removed.
    #[error("USB device disconnected: {0}")]
    Disconnected(String),

    /// Required firmware file could not be located in any configured search directory.
    #[error(
        "firmware '{relative_path}' not found in searched directories [{}]. Run 'installer\\verify-firmware.ps1 -OutputDir \"%ProgramData%\\JustDrop\\firmware\"' or place the upstream linux-firmware file under '%ProgramData%\\JustDrop\\firmware\\{relative_path}' (or '.\\firmware\\{relative_path}')",
        format_search_dirs(.searched_dirs)
    )]
    FirmwareNotFound {
        /// Expected relative firmware path (e.g., `rtw88/rtw8822b_fw.bin`).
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

    /// Invalid station MAC address.
    #[error("invalid unicast MAC address")]
    InvalidMacAddress,

    /// Driver or firmware operation rejected because the radio is not initialized or running.
    #[error("radio driver state error: {0}")]
    InvalidState(String),

    /// Descriptor or frame encoding/decoding failed.
    #[error("frame descriptor error: {0}")]
    Descriptor(String),

    /// Underlying `justdrop-radio-proto` RAL protocol error.
    #[error("RAL protocol error: {0}")]
    Proto(#[from] RadioError),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `justdrop-radio-usb`.
pub type Result<T> = std::result::Result<T, UsbRadioError>;

impl From<UsbRadioError> for RadioError {
    fn from(err: UsbRadioError) -> Self {
        match err {
            UsbRadioError::InvalidChannel { channel, bandwidth } => {
                RadioError::InvalidChannel { channel, bandwidth }
            }
            UsbRadioError::InvalidMacAddress => RadioError::InvalidMacAddress,
            UsbRadioError::Disconnected(_) => RadioError::Disconnected,
            UsbRadioError::Proto(e) => e,
            UsbRadioError::Io(e) => RadioError::Io(e),
            other => RadioError::Backend(other.to_string()),
        }
    }
}
