//! Error types for the JustDrop Radio Abstraction Layer (RAL).

use crate::control::ChannelBandwidth;
use thiserror::Error;

/// Unified error type for RAL control plane, data plane, and backend operations.
#[derive(Debug, Error)]
pub enum RadioError {
    /// Control protocol major version mismatch between client and radio backend.
    #[error("protocol version mismatch: expected v{expected}, got v{actual}")]
    ProtocolVersionMismatch {
        /// Version supported by this side.
        expected: u16,
        /// Version received on the wire.
        actual: u16,
    },

    /// Magic guard bytes did not match the expected framing signature.
    #[error("invalid frame magic: expected 0x{expected:08x}, got 0x{actual:08x}")]
    InvalidMagic {
        /// Expected magic value.
        expected: u32,
        /// Observed magic value.
        actual: u32,
    },

    /// Frame or control message CRC-32 validation failed.
    #[error("CRC-32 mismatch: expected 0x{expected:08x}, computed 0x{actual:08x}")]
    CrcMismatch {
        /// Expected checksum carried in header.
        expected: u32,
        /// Checksum computed over the received bytes.
        actual: u32,
    },

    /// Payload or control message exceeded the configured safety ceiling.
    #[error("frame payload too large: {len} bytes (max {max} bytes)")]
    FrameTooLarge {
        /// Actual payload size in bytes.
        len: usize,
        /// Maximum permitted size in bytes.
        max: usize,
    },

    /// Invalid or unsupported header field encoding on the wire.
    #[error("invalid wire header field: {0}")]
    InvalidHeader(String),

    /// SPSC ring buffer has insufficient free space for the frame.
    #[error("ring buffer full (backpressure)")]
    RingFull,

    /// SPSC ring buffer metadata or capacity is invalid.
    #[error("invalid ring buffer layout: {0}")]
    InvalidRingLayout(String),

    /// Named pipe or shared memory identifier failed validation.
    #[error("invalid radio identifier: {0}")]
    InvalidRadioId(String),

    /// Invalid or unsupported Wi-Fi channel/bandwidth combination.
    #[error("unsupported channel {channel} with bandwidth {bandwidth}")]
    InvalidChannel {
        /// Requested IEEE 802.11 channel number.
        channel: u16,
        /// Requested channel bandwidth.
        bandwidth: ChannelBandwidth,
    },

    /// MAC address is invalid for station/AWDL transmission (e.g., all-zero or multicast).
    #[error("invalid unicast MAC address")]
    InvalidMacAddress,

    /// Operation requires the radio to be in the running state.
    #[error("radio is not running")]
    NotRunning,

    /// Radio is already running.
    #[error("radio is already running")]
    AlreadyRunning,

    /// Control or data transport was closed by the peer.
    #[error("radio transport disconnected")]
    Disconnected,

    /// Control payload serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Underlying OS or stream I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Backend-specific error returned over RPC or from a hardware driver.
    #[error("radio backend error: {0}")]
    Backend(String),
}

/// Convenience result alias for RAL operations.
pub type Result<T> = std::result::Result<T, RadioError>;
