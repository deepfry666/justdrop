//! # `justdrop-radio-proto` — JustDrop Radio Abstraction Layer (RAL)
//!
//! MIT-licensed IPC contract, lock-free SPSC shared-memory ring buffer, and pure in-memory
//! `MockRadio` decoupling `justdrop-core` (AWDL / AirDrop) from pluggable radio backends
//! (`justdrop-radio-usb` and future out-of-process PCIe plugins).
//!
//! ## Architecture
//! - **Control plane** ([`control`]): versioned (`PROTOCOL_VERSION = 1`) length-prefixed,
//!   CRC-32-guarded JSON RPC over Windows Named Pipes (`\\.\pipe\JustDrop.Radio.<id>.v1`) or
//!   portable in-memory duplex channels.
//! - **Data plane** ([`ring`], [`frame`]): lock-free SPSC circular shared memory sized for
//!   **4 MiB TX + 4 MiB RX** ([`DEFAULT_RING_CAPACITY`]), with cache-line-padded atomic indices,
//!   fixed 32-byte `FrameMeta` headers, CRC-32 integrity guards, wrap-around without tearing,
//!   and both zero-copy and single-copy APIs.
//! - **Backend abstraction & Mock Radio** ([`backend`], [`mock`]): unified [`RadioBackend`] trait
//!   implemented by [`IpcRadioClient`] and [`MockRadio`] / [`MockAirMedium`] for hardware-free CI.

#![deny(missing_docs)]

pub mod backend;
pub mod control;
pub mod crc;
pub mod daemon;
pub mod error;
pub mod frame;
pub mod mock;
pub mod ring;
#[doc(hidden)]
pub mod rtw89_desc;

pub use backend::{
    dispatch_control_request, IpcRadioClient, IpcRadioServer, RadioBackend,
    DEFAULT_MAX_TX_QUEUED_BYTES, MAX_PENDING_DATA_BYTES, TX_RX_INTERLEAVE_STRIDE,
};
pub use control::{
    control_pipe_path, decode_control_packet, encode_control_packet, read_framed_packet,
    shm_event_name_for, shm_rx_event_name, shm_rx_name, shm_tx_event_name, shm_tx_name,
    validate_radio_id, validate_unicast_mac, write_framed_packet, BackendKind, Band,
    BlockAckConfig, BlockAckDirection, ChannelBandwidth, ControlClient, ControlEvent,
    ControlPacket, ControlRequest, ControlResponse, ControlServer, ControlWireMessage, ErrorCode,
    FramedControlStream, InMemoryControlChannel, InMemoryControlClient, InMemoryControlServer,
    RadioCapabilities, RadioState, RadioStats, RingDirection, CONTROL_FRAME_HEADER_SIZE,
    CONTROL_FRAME_MAGIC, MAX_CONTROL_MESSAGE_BYTES, PROTOCOL_VERSION,
};
pub use crc::{crc32, Crc32Hasher};
#[cfg(windows)]
pub use daemon::windows_pipe;
pub use daemon::{DaemonLog, DaemonSummary, DaemonTick, NoopDaemonLog, RadioDaemon};
pub use error::{RadioError, Result};
pub use frame::{
    FrameFlags, FrameMeta, RadioFrame, FRAME_HEADER_SIZE, FRAME_MAGIC, MAX_FRAME_PAYLOAD_LEN,
};
pub use mock::{
    build_dot11_frame, MockAirConfig, MockAirMedium, MockRadio, AWDL_BSSID, BROADCAST_MAC,
    MOCK_SUPPORTED_CHANNELS,
};
pub use ring::{
    create_default_duplex_rings, create_duplex_rings, encoded_record_len, DuplexRingEndpoint,
    RingConsumer, RingProducer, RingStats, ShmRegion, DEFAULT_RING_CAPACITY, MAX_RING_CAPACITY,
    MIN_RING_CAPACITY, RING_HEADER_SIZE, RING_SHM_MAGIC, RING_SHM_VERSION,
};
