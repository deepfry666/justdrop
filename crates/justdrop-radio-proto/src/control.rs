//! Versioned control plane RPC protocol, length-prefixed framing codec, and transport abstractions.

use crate::crc::Crc32Hasher;
use crate::error::{RadioError, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::Duration;

/// Current major version of the RAL control protocol.
pub const PROTOCOL_VERSION: u16 = 1;

/// Magic bytes at the start of every framed control packet (`"JDRC"` in ASCII).
pub const CONTROL_FRAME_MAGIC: u32 = 0x4A44_5243;

/// Fixed length-prefixed control frame header size (16 bytes).
///
/// Layout (little-endian):
/// - `0..4`:   magic (`CONTROL_FRAME_MAGIC`)
/// - `4..6`:   protocol version (`u16`)
/// - `6..8`:   flags (`u16`, `0` = UTF-8 JSON encoding)
/// - `8..12`:  payload length (`u32`, must be `<= MAX_CONTROL_MESSAGE_BYTES`)
/// - `12..16`: IEEE CRC-32 over header bytes `0..12` + payload bytes
pub const CONTROL_FRAME_HEADER_SIZE: usize = 16;

/// Upper bound for a single framed control plane message (256 KiB).
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 256 * 1024;

/// Maximum length of a radio instance identifier used in Named Pipe / SHM names.
pub const MAX_RADIO_ID_LEN: usize = 64;

/// Validates a radio identifier before embedding it into a Named Pipe or shared-memory object path.
///
/// Rejects empty IDs, path separators (`/` or `\`), `..` segments, NUL bytes, and non-ASCII characters.
pub fn validate_radio_id(radio_id: &str) -> Result<()> {
    if radio_id.is_empty() || radio_id.len() > MAX_RADIO_ID_LEN {
        return Err(RadioError::InvalidRadioId(format!(
            "length must be 1..={MAX_RADIO_ID_LEN}, got {}",
            radio_id.len()
        )));
    }
    if radio_id.contains("..") {
        return Err(RadioError::InvalidRadioId(
            "must not contain '..'".to_string(),
        ));
    }
    if !radio_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RadioError::InvalidRadioId(
            "only ASCII alphanumeric, '-', '_', and '.' characters are allowed".to_string(),
        ));
    }
    Ok(())
}

/// Formats the canonical Windows Named Pipe path for a radio backend control channel:
/// `\\.\pipe\JustDrop.Radio.<id>.v1`.
pub fn control_pipe_path(radio_id: &str) -> Result<String> {
    validate_radio_id(radio_id)?;
    Ok(format!(
        r"\\.\pipe\JustDrop.Radio.{radio_id}.v{PROTOCOL_VERSION}"
    ))
}

/// Formats the canonical shared-memory object name for the TX ring buffer.
pub fn shm_tx_name(radio_id: &str) -> Result<String> {
    validate_radio_id(radio_id)?;
    Ok(format!(
        r"Local\JustDrop.Radio.{radio_id}.Tx.v{PROTOCOL_VERSION}"
    ))
}

/// Formats the canonical shared-memory object name for the RX ring buffer.
pub fn shm_rx_name(radio_id: &str) -> Result<String> {
    validate_radio_id(radio_id)?;
    Ok(format!(
        r"Local\JustDrop.Radio.{radio_id}.Rx.v{PROTOCOL_VERSION}"
    ))
}

/// Derives the default paired Win32 Event object name for a shared-memory ring name (`"<shm>.Event"`).
pub fn shm_event_name_for(shm_name: &str) -> String {
    format!("{shm_name}.Event")
}

/// Formats the canonical Windows Event name signaling new TX ring frames
/// (guaranteed to match [`shm_event_name_for`] applied to [`shm_tx_name`]).
pub fn shm_tx_event_name(radio_id: &str) -> Result<String> {
    Ok(shm_event_name_for(&shm_tx_name(radio_id)?))
}

/// Formats the canonical Windows Event name signaling new RX ring frames
/// (guaranteed to match [`shm_event_name_for`] applied to [`shm_rx_name`]).
pub fn shm_rx_event_name(radio_id: &str) -> Result<String> {
    Ok(shm_event_name_for(&shm_rx_name(radio_id)?))
}

/// Underlying transport/hardware class of a radio backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// External USB Wi-Fi adapter driven via WinUSB (`justdrop-radio-usb`).
    Usb,
    /// Built-in PCIe/CNVi adapter driven via UMDF `regproxy` + isolated plugin process.
    Pcie,
    /// Pure in-memory loopback backend for hardware-free CI and integration testing.
    Mock,
}

/// Wi-Fi frequency band supported by a radio backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Band {
    /// 2.4 GHz ISM band (channels 1–14).
    Band2_4Ghz,
    /// 5 GHz UNII band (channels 36–165, primary AWDL band: ch 44 & 149).
    Band5Ghz,
    /// 6 GHz UNII-5..8 band (Wi-Fi 6E / Wi-Fi 7).
    Band6Ghz,
}

/// Channel bandwidth supported by AWDL and RAL backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChannelBandwidth {
    /// 20 MHz channel width.
    #[serde(rename = "20mhz")]
    Mhz20,
    /// 40 MHz channel width.
    #[serde(rename = "40mhz")]
    Mhz40,
    /// 80 MHz channel width (standard AWDL high-throughput width on ch 44 / 149).
    #[serde(rename = "80mhz")]
    Mhz80,
}

impl ChannelBandwidth {
    /// Returns bandwidth in MHz.
    #[inline]
    pub const fn as_mhz(self) -> u16 {
        match self {
            Self::Mhz20 => 20,
            Self::Mhz40 => 40,
            Self::Mhz80 => 80,
        }
    }

    /// Encodes bandwidth to its compact 1-byte data-plane wire value.
    #[inline]
    pub const fn to_wire_byte(self) -> u8 {
        match self {
            Self::Mhz20 => 0,
            Self::Mhz40 => 1,
            Self::Mhz80 => 2,
        }
    }

    /// Decodes a compact 1-byte data-plane wire value.
    pub fn from_wire_byte(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Mhz20),
            1 => Ok(Self::Mhz40),
            2 => Ok(Self::Mhz80),
            other => Err(RadioError::InvalidHeader(format!(
                "unknown channel bandwidth wire code: {other}"
            ))),
        }
    }
}

impl fmt::Display for ChannelBandwidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} MHz", self.as_mhz())
    }
}

/// Direction of an 802.11 Block Ack (ADDBA/DELBA) session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockAckDirection {
    /// Originating / transmit Block Ack session.
    Tx,
    /// Recipient / receive Block Ack session.
    Rx,
}

/// Parameters for configuring hardware/firmware 802.11 Block Ack aggregation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockAckConfig {
    /// Peer station MAC address.
    pub peer_mac: [u8; 6],
    /// Traffic identifier (TID 0..=15).
    pub tid: u8,
    /// Aggregation window size (number of MPDUs, typically 64 or 256).
    pub window_size: u16,
    /// Starting sequence number (12-bit 802.11 SSN).
    pub start_seq: u16,
    /// Session direction.
    pub direction: BlockAckDirection,
    /// `true` to establish/update the session, `false` to tear down (DELBA).
    pub enabled: bool,
}

/// Capabilities advertised by a radio backend in response to `ProbeCapabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioCapabilities {
    /// Human-readable chipset identifier (e.g., `"RTL8912AU"`, `"RTL8812BU"`, `"MockRadio"`).
    pub chip_name: String,
    /// Backend category (`Usb`, `Pcie`, or `Mock`).
    pub backend_kind: BackendKind,
    /// Backend/driver semantic version string.
    pub driver_version: String,
    /// Supported Wi-Fi frequency bands.
    pub supported_bands: Vec<Band>,
    /// Supported IEEE 802.11 channel numbers.
    pub supported_channels: Vec<u16>,
    /// Supported channel bandwidths.
    pub supported_bandwidths: Vec<ChannelBandwidth>,
    /// Supports 802.11n (HT).
    pub supports_ht: bool,
    /// Supports 802.11ac (VHT).
    pub supports_vht: bool,
    /// Supports 802.11ax (HE).
    pub supports_he: bool,
    /// Maximum A-MPDU length in bytes.
    pub max_ampdu_len: u32,
    /// Maximum single frame payload size supported by this backend.
    pub max_frame_size: u32,
    /// Configured TX SPSC ring buffer capacity in bytes (default 4 MiB).
    pub tx_ring_capacity: u32,
    /// Configured RX SPSC ring buffer capacity in bytes (default 4 MiB).
    pub rx_ring_capacity: u32,
    /// Initial/current station MAC address.
    pub mac_address: [u8; 6],
}

/// Telemetry counters reported by a radio backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RadioStats {
    /// Total frames transmitted.
    pub tx_frames: u64,
    /// Total frames received.
    pub rx_frames: u64,
    /// Total payload bytes transmitted.
    pub tx_bytes: u64,
    /// Total payload bytes received.
    pub rx_bytes: u64,
    /// Outgoing frames dropped (backpressure, queue full, or simulated loss).
    pub tx_drops: u64,
    /// Incoming frames dropped (RX ring full, invalid frame, or simulated loss).
    pub rx_drops: u64,
    /// Number of TX SPSC ring overrun events.
    pub tx_ring_overruns: u64,
    /// Number of RX SPSC ring overrun events.
    pub rx_ring_overruns: u64,
    /// Total completed channel switches.
    pub channel_switches: u64,
    /// Elapsed milliseconds since the radio was started (0 when stopped).
    pub uptime_ms: u64,
}

/// Operational lifecycle state of a radio backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioState {
    /// Radio is initialized but idle (no TX/RX).
    Stopped,
    /// Radio is actively tuned and exchanging frames.
    Running,
    /// Radio encountered an unrecoverable hardware or transport fault.
    Faulted,
}

/// Direction tag for data-plane ring events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingDirection {
    /// Host-to-radio TX ring.
    Tx,
    /// Radio-to-host RX ring.
    Rx,
}

/// Structured RPC error code returned inside [`ControlResponse::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Protocol version is incompatible.
    ProtocolVersionMismatch,
    /// Channel or bandwidth is not supported by this radio.
    InvalidChannel,
    /// Supplied MAC address is invalid.
    InvalidMacAddress,
    /// Radio must be running for the requested operation.
    NotRunning,
    /// Radio is already running.
    AlreadyRunning,
    /// Request parameters were invalid.
    InvalidArgument,
    /// Hardware or USB/PCIe driver error.
    HardwareFault,
    /// Unclassified backend error.
    Internal,
}

/// Client-to-radio RPC request commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "args", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Query static and dynamic hardware capabilities.
    ProbeCapabilities,
    /// Tune the radio to a specific channel and bandwidth (e.g., ch 6/44/149).
    SetChannel {
        /// Target IEEE 802.11 channel number.
        channel: u16,
        /// Target channel width.
        bandwidth: ChannelBandwidth,
    },
    /// Program the local MAC address used for AWDL frames.
    SetMacAddress([u8; 6]),
    /// Configure or tear down an 802.11 Block Ack session.
    ConfigureBlockAck(BlockAckConfig),
    /// Start active frame transmission and reception.
    StartRadio,
    /// Stop active frame transmission and reception.
    StopRadio,
    /// Fetch current radio and ring telemetry counters.
    GetStats,
    /// Liveness watchdog probe from `justdrop-service`.
    Heartbeat {
        /// Monotonic client heartbeat sequence number.
        seq: u64,
        /// Client monotonic timestamp in microseconds.
        timestamp_us: u64,
    },
}

/// Radio-to-client RPC response payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ControlResponse {
    /// Response to [`ControlRequest::ProbeCapabilities`].
    Capabilities(RadioCapabilities),
    /// Generic success acknowledgement (for `SetChannel`, `SetMacAddress`, `ConfigureBlockAck`, `StartRadio`, `StopRadio`).
    Ack,
    /// Response to [`ControlRequest::GetStats`].
    Stats(RadioStats),
    /// Response to [`ControlRequest::Heartbeat`].
    HeartbeatAck {
        /// Echoed heartbeat sequence number.
        seq: u64,
        /// Server monotonic timestamp in microseconds.
        server_timestamp_us: u64,
    },
    /// Command failed with a structured error code and message.
    Error {
        /// Machine-readable error category.
        code: ErrorCode,
        /// Human-readable error detail.
        message: String,
    },
}

/// Unsolicited asynchronous notifications emitted by a radio backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum ControlEvent {
    /// Radio lifecycle state transitioned.
    StateChanged {
        /// New state.
        state: RadioState,
        /// Optional context for the transition.
        reason: Option<String>,
    },
    /// Active channel/bandwidth changed.
    ChannelChanged {
        /// New IEEE 802.11 channel.
        channel: u16,
        /// New bandwidth.
        bandwidth: ChannelBandwidth,
    },
    /// Physical USB/PCIe device was unplugged or faulted.
    DeviceDisconnected {
        /// Reason reported by driver/OS.
        reason: String,
    },
    /// SPSC data-plane ring experienced backpressure drops.
    RingOverrun {
        /// Affected ring direction.
        direction: RingDirection,
        /// Cumulative dropped frames reported.
        dropped: u64,
    },
}

/// Top-level message discriminator carried inside a framed [`ControlPacket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlWireMessage {
    /// Client RPC request tagged with a correlation ID.
    Request {
        /// Correlation ID echoed back in [`ControlWireMessage::Response`].
        id: u64,
        /// Command payload.
        request: ControlRequest,
    },
    /// Server RPC response matching a prior request ID.
    Response {
        /// Matching request correlation ID.
        id: u64,
        /// Response payload.
        response: ControlResponse,
    },
    /// Unsolicited server event.
    Event(ControlEvent),
}

/// Versioned wire envelope for the RAL control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPacket {
    /// Protocol major version (must equal [`PROTOCOL_VERSION`]).
    pub version: u16,
    /// Encapsulated request, response, or event.
    pub message: ControlWireMessage,
}

impl ControlPacket {
    /// Creates a new version-1 request packet.
    pub fn request(id: u64, request: ControlRequest) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            message: ControlWireMessage::Request { id, request },
        }
    }

    /// Creates a new version-1 response packet.
    pub fn response(id: u64, response: ControlResponse) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            message: ControlWireMessage::Response { id, response },
        }
    }

    /// Creates a new version-1 unsolicited event packet.
    pub fn event(event: ControlEvent) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            message: ControlWireMessage::Event(event),
        }
    }
}

fn encode_control_packet_into(packet: &ControlPacket, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    out.resize(CONTROL_FRAME_HEADER_SIZE, 0);
    serde_json::to_writer(&mut *out, &packet.message)
        .map_err(|e| RadioError::Serialization(e.to_string()))?;
    let payload_len = out.len() - CONTROL_FRAME_HEADER_SIZE;
    if payload_len > MAX_CONTROL_MESSAGE_BYTES {
        return Err(RadioError::FrameTooLarge {
            len: payload_len,
            max: MAX_CONTROL_MESSAGE_BYTES,
        });
    }

    out[0..4].copy_from_slice(&CONTROL_FRAME_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&packet.version.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes()); // flags: 0 = JSON UTF-8
    out[8..12].copy_from_slice(&(payload_len as u32).to_le_bytes());

    let mut hasher = Crc32Hasher::new();
    hasher.update(&out[0..12]);
    hasher.update(&out[CONTROL_FRAME_HEADER_SIZE..]);
    let checksum = hasher.finalize();
    out[12..16].copy_from_slice(&checksum.to_le_bytes());
    Ok(())
}

/// Encodes a [`ControlPacket`] into a length-prefixed, CRC-32-protected binary frame.
pub fn encode_control_packet(packet: &ControlPacket) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    encode_control_packet_into(packet, &mut out)?;
    Ok(out)
}

/// Decodes and validates a single length-prefixed binary control frame from a byte slice.
pub fn decode_control_packet(frame: &[u8]) -> Result<ControlPacket> {
    if frame.len() < CONTROL_FRAME_HEADER_SIZE {
        return Err(RadioError::InvalidHeader(format!(
            "truncated control frame: {} bytes (minimum {CONTROL_FRAME_HEADER_SIZE})",
            frame.len()
        )));
    }

    let (version, payload_len, expected_crc) =
        parse_control_header(&frame[0..CONTROL_FRAME_HEADER_SIZE])?;
    let expected_total = CONTROL_FRAME_HEADER_SIZE + payload_len;
    if frame.len() != expected_total {
        return Err(RadioError::InvalidHeader(format!(
            "control frame size mismatch: header declares {expected_total} bytes, slice has {}",
            frame.len()
        )));
    }

    decode_control_payload(
        &frame[0..12],
        version,
        &frame[CONTROL_FRAME_HEADER_SIZE..],
        expected_crc,
    )
}

/// Writes a length-prefixed control packet to any synchronous [`Write`] stream and flushes it.
pub fn write_framed_packet<W: Write>(writer: &mut W, packet: &ControlPacket) -> Result<()> {
    let encoded = encode_control_packet(packet)?;
    writer.write_all(&encoded)?;
    writer.flush()?;
    Ok(())
}

fn read_exact_or_disconnect<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<()> {
    reader.read_exact(buf).map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            RadioError::Disconnected
        } else {
            RadioError::Io(err)
        }
    })
}

/// Reads and validates a single length-prefixed control packet from any synchronous [`Read`] stream.
pub fn read_framed_packet<R: Read>(reader: &mut R) -> Result<ControlPacket> {
    let mut header = [0u8; CONTROL_FRAME_HEADER_SIZE];
    read_exact_or_disconnect(reader, &mut header)?;
    let (version, payload_len, expected_crc) = parse_control_header(&header)?;
    let mut payload = vec![0u8; payload_len];
    read_exact_or_disconnect(reader, &mut payload)?;
    decode_control_payload(&header[0..12], version, &payload, expected_crc)
}

fn decode_control_payload(
    header_prefix: &[u8],
    version: u16,
    payload: &[u8],
    expected_crc: u32,
) -> Result<ControlPacket> {
    let mut hasher = Crc32Hasher::new();
    hasher.update(header_prefix);
    hasher.update(payload);
    let computed = hasher.finalize();
    if computed != expected_crc {
        return Err(RadioError::CrcMismatch {
            expected: expected_crc,
            actual: computed,
        });
    }
    if version != PROTOCOL_VERSION {
        return Err(RadioError::ProtocolVersionMismatch {
            expected: PROTOCOL_VERSION,
            actual: version,
        });
    }
    let message =
        serde_json::from_slice(payload).map_err(|e| RadioError::Serialization(e.to_string()))?;
    Ok(ControlPacket { version, message })
}

fn parse_control_header(header: &[u8]) -> Result<(u16, usize, u32)> {
    let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if magic != CONTROL_FRAME_MAGIC {
        return Err(RadioError::InvalidMagic {
            expected: CONTROL_FRAME_MAGIC,
            actual: magic,
        });
    }

    let version = u16::from_le_bytes([header[4], header[5]]);
    let flags = u16::from_le_bytes([header[6], header[7]]);
    if flags != 0 {
        return Err(RadioError::InvalidHeader(format!(
            "unsupported control header flags: 0x{flags:04x}"
        )));
    }

    let payload_len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if payload_len > MAX_CONTROL_MESSAGE_BYTES {
        return Err(RadioError::FrameTooLarge {
            len: payload_len,
            max: MAX_CONTROL_MESSAGE_BYTES,
        });
    }

    let expected_crc = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    Ok((version, payload_len, expected_crc))
}

/// Framed control transport adapter wrapping any `Read + Write` byte stream
/// (e.g., Windows Named Pipe file handle, TCP/Unix socket, or cursor).
pub struct FramedControlStream<S> {
    stream: S,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
}

impl<S> FramedControlStream<S> {
    /// Wraps an underlying I/O stream.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            tx_buf: Vec::new(),
            rx_buf: Vec::new(),
        }
    }

    /// Borrows the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Mutably borrows the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Unwraps the inner stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: Write> FramedControlStream<S> {
    /// Writes a framed [`ControlPacket`] onto the stream.
    pub fn send_packet(&mut self, packet: &ControlPacket) -> Result<()> {
        encode_control_packet_into(packet, &mut self.tx_buf)?;
        self.stream.write_all(&self.tx_buf)?;
        self.stream.flush()?;
        if self.tx_buf.capacity() > 64 * 1024 {
            self.tx_buf.clear();
            self.tx_buf.shrink_to(4096);
        }
        Ok(())
    }
}

impl<S: Read> FramedControlStream<S> {
    /// Reads the next framed [`ControlPacket`] from the stream.
    pub fn recv_packet(&mut self) -> Result<ControlPacket> {
        let mut header = [0u8; CONTROL_FRAME_HEADER_SIZE];
        read_exact_or_disconnect(&mut self.stream, &mut header)?;
        let (version, payload_len, expected_crc) = parse_control_header(&header)?;
        self.rx_buf.resize(payload_len, 0);
        read_exact_or_disconnect(&mut self.stream, &mut self.rx_buf)?;
        let pkt = decode_control_payload(&header[0..12], version, &self.rx_buf, expected_crc);
        if self.rx_buf.capacity() > 64 * 1024 {
            self.rx_buf.clear();
            self.rx_buf.shrink_to(4096);
        }
        pkt
    }
}

/// Client-side control plane interface used by `justdrop-service` / `justdrop-core`.
pub trait ControlClient: Send + Sync {
    /// Executes a synchronous RPC request and waits for the matching [`ControlResponse`].
    fn call(&self, request: ControlRequest) -> Result<ControlResponse>;

    /// Pops the next buffered unsolicited [`ControlEvent`], if available.
    fn try_recv_event(&self) -> Result<Option<ControlEvent>>;

    /// Queries capabilities from the radio backend.
    fn probe_capabilities(&self) -> Result<RadioCapabilities> {
        match check_rpc_response(self.call(ControlRequest::ProbeCapabilities)?)? {
            ControlResponse::Capabilities(caps) => Ok(caps),
            other => Err(RadioError::Backend(format!(
                "unexpected ProbeCapabilities: {other:?}"
            ))),
        }
    }

    /// Configures channel and bandwidth on the radio backend.
    fn set_channel(&self, channel: u16, bandwidth: ChannelBandwidth) -> Result<()> {
        expect_ack(self.call(ControlRequest::SetChannel { channel, bandwidth })?)
    }

    /// Programs the station MAC address on the radio backend.
    fn set_mac_address(&self, mac: [u8; 6]) -> Result<()> {
        expect_ack(self.call(ControlRequest::SetMacAddress(mac))?)
    }

    /// Configures or removes a Block Ack session.
    fn configure_block_ack(&self, config: BlockAckConfig) -> Result<()> {
        expect_ack(self.call(ControlRequest::ConfigureBlockAck(config))?)
    }

    /// Starts the radio backend.
    fn start_radio(&self) -> Result<()> {
        expect_ack(self.call(ControlRequest::StartRadio)?)
    }

    /// Stops the radio backend.
    fn stop_radio(&self) -> Result<()> {
        expect_ack(self.call(ControlRequest::StopRadio)?)
    }

    /// Retrieves telemetry statistics from the radio backend.
    fn get_stats(&self) -> Result<RadioStats> {
        match check_rpc_response(self.call(ControlRequest::GetStats)?)? {
            ControlResponse::Stats(stats) => Ok(stats),
            other => Err(RadioError::Backend(format!(
                "unexpected GetStats: {other:?}"
            ))),
        }
    }

    /// Sends a liveness heartbeat and returns `(echoed_seq, server_timestamp_us)`.
    fn heartbeat(&self, seq: u64, timestamp_us: u64) -> Result<(u64, u64)> {
        match check_rpc_response(self.call(ControlRequest::Heartbeat { seq, timestamp_us })?)? {
            ControlResponse::HeartbeatAck {
                seq,
                server_timestamp_us,
            } => Ok((seq, server_timestamp_us)),
            other => Err(RadioError::Backend(format!(
                "unexpected Heartbeat: {other:?}"
            ))),
        }
    }
}

/// Server-side control plane interface implemented by radio backend processes (`justdrop-radio-usb`, etc.).
pub trait ControlServer: Send + Sync {
    /// Blocks until the next client RPC request arrives (or returns [`RadioError::Disconnected`]).
    fn recv_request(&self) -> Result<(u64, ControlRequest)>;

    /// Polls for a pending request with an optional timeout.
    fn recv_request_timeout(&self, timeout: Duration) -> Result<Option<(u64, ControlRequest)>>;

    /// Sends a correlated RPC response back to the client.
    fn send_response(&self, id: u64, response: ControlResponse) -> Result<()>;

    /// Pushes an unsolicited event to the client.
    fn send_event(&self, event: ControlEvent) -> Result<()>;
}

fn check_rpc_response(resp: ControlResponse) -> Result<ControlResponse> {
    match resp {
        ControlResponse::Error { code, message } => Err(map_rpc_error(code, message)),
        other => Ok(other),
    }
}

fn expect_ack(resp: ControlResponse) -> Result<()> {
    match check_rpc_response(resp)? {
        ControlResponse::Ack => Ok(()),
        other => Err(RadioError::Backend(format!(
            "unexpected RPC response (expected Ack): {other:?}"
        ))),
    }
}

/// Converts a structured RPC error response back into a typed [`RadioError`].
pub fn map_rpc_error(code: ErrorCode, message: String) -> RadioError {
    match code {
        ErrorCode::InvalidMacAddress => RadioError::InvalidMacAddress,
        ErrorCode::NotRunning => RadioError::NotRunning,
        ErrorCode::AlreadyRunning => RadioError::AlreadyRunning,
        ErrorCode::ProtocolVersionMismatch
        | ErrorCode::InvalidChannel
        | ErrorCode::InvalidArgument
        | ErrorCode::HardwareFault
        | ErrorCode::Internal => RadioError::Backend(format!("{code:?}: {message}")),
    }
}

/// Converts a [`RadioError`] into a wire-safe [`ControlResponse::Error`].
pub fn error_to_response(err: &RadioError) -> ControlResponse {
    let code = match err {
        RadioError::ProtocolVersionMismatch { .. } => ErrorCode::ProtocolVersionMismatch,
        RadioError::InvalidChannel { .. } => ErrorCode::InvalidChannel,
        RadioError::InvalidMacAddress => ErrorCode::InvalidMacAddress,
        RadioError::NotRunning => ErrorCode::NotRunning,
        RadioError::AlreadyRunning => ErrorCode::AlreadyRunning,
        RadioError::InvalidRadioId(_)
        | RadioError::InvalidHeader(_)
        | RadioError::FrameTooLarge { .. } => ErrorCode::InvalidArgument,
        RadioError::Io(_) | RadioError::Disconnected => ErrorCode::HardwareFault,
        _ => ErrorCode::Internal,
    };
    ControlResponse::Error {
        code,
        message: err.to_string(),
    }
}

/// Portable in-memory duplex control channel that runs every packet through the real
/// length-prefixed framing + CRC-32 codec for cross-platform CI testing.
pub struct InMemoryControlChannel;

impl InMemoryControlChannel {
    /// Creates a connected `(client, server)` duplex pair backed by framed byte buffers.
    pub fn pair() -> (InMemoryControlClient, InMemoryControlServer) {
        let (c2s_tx, c2s_rx) = mpsc::channel::<Vec<u8>>();
        let (s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>();

        let client = InMemoryControlClient {
            tx: Mutex::new(c2s_tx),
            rx: Mutex::new(s2c_rx),
            events: Mutex::new(VecDeque::new()),
            next_id: AtomicU64::new(1),
        };
        let server = InMemoryControlServer {
            rx: Mutex::new(c2s_rx),
            tx: Mutex::new(s2c_tx),
        };
        (client, server)
    }
}

/// Client half of [`InMemoryControlChannel`].
pub struct InMemoryControlClient {
    tx: Mutex<mpsc::Sender<Vec<u8>>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    events: Mutex<VecDeque<ControlEvent>>,
    next_id: AtomicU64,
}

impl InMemoryControlClient {
    /// Drains any non-blocking packets currently queued from the server (useful for polling events).
    fn drain_available_events(&self) -> Result<()> {
        let rx = self.rx.lock().map_err(|_| RadioError::Disconnected)?;
        let mut events = self.events.lock().map_err(|_| RadioError::Disconnected)?;
        loop {
            match rx.try_recv() {
                Ok(raw) => {
                    let packet = decode_control_packet(&raw)?;
                    if let ControlWireMessage::Event(ev) = packet.message {
                        events.push_back(ev);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break,
            }
        }
        Ok(())
    }
}

impl ControlClient for InMemoryControlClient {
    fn call(&self, request: ControlRequest) -> Result<ControlResponse> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let packet = ControlPacket::request(id, request);
        let wire = encode_control_packet(&packet)?;

        {
            let tx = self.tx.lock().map_err(|_| RadioError::Disconnected)?;
            tx.send(wire).map_err(|_| RadioError::Disconnected)?;
        }

        let rx = self.rx.lock().map_err(|_| RadioError::Disconnected)?;
        loop {
            let raw = rx.recv().map_err(|_| RadioError::Disconnected)?;
            let incoming = decode_control_packet(&raw)?;
            match incoming.message {
                ControlWireMessage::Response {
                    id: resp_id,
                    response,
                } if resp_id == id => return Ok(response),
                ControlWireMessage::Event(ev) => {
                    if let Ok(mut queue) = self.events.lock() {
                        queue.push_back(ev);
                    }
                }
                ControlWireMessage::Response { id: other_id, .. } => {
                    return Err(RadioError::Backend(format!(
                        "mismatched RPC response id: expected {id}, got {other_id}"
                    )));
                }
                ControlWireMessage::Request { .. } => {
                    return Err(RadioError::Backend(
                        "received unexpected Request packet on client control channel".to_string(),
                    ));
                }
            }
        }
    }

    fn try_recv_event(&self) -> Result<Option<ControlEvent>> {
        self.drain_available_events()?;
        let mut events = self.events.lock().map_err(|_| RadioError::Disconnected)?;
        Ok(events.pop_front())
    }
}

/// Server half of [`InMemoryControlChannel`].
pub struct InMemoryControlServer {
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: Mutex<mpsc::Sender<Vec<u8>>>,
}

impl InMemoryControlServer {
    fn decode_req(raw: &[u8]) -> Result<(u64, ControlRequest)> {
        match decode_control_packet(raw)?.message {
            ControlWireMessage::Request { id, request } => Ok((id, request)),
            other => Err(RadioError::Backend(format!(
                "expected Request on server control channel, got {other:?}"
            ))),
        }
    }

    fn send_packet(&self, packet: &ControlPacket) -> Result<()> {
        let wire = encode_control_packet(packet)?;
        let tx = self.tx.lock().map_err(|_| RadioError::Disconnected)?;
        tx.send(wire).map_err(|_| RadioError::Disconnected)
    }
}

impl ControlServer for InMemoryControlServer {
    fn recv_request(&self) -> Result<(u64, ControlRequest)> {
        let rx = self.rx.lock().map_err(|_| RadioError::Disconnected)?;
        let raw = rx.recv().map_err(|_| RadioError::Disconnected)?;
        Self::decode_req(&raw)
    }

    fn recv_request_timeout(&self, timeout: Duration) -> Result<Option<(u64, ControlRequest)>> {
        let rx = self.rx.lock().map_err(|_| RadioError::Disconnected)?;
        match rx.recv_timeout(timeout) {
            Ok(raw) => Self::decode_req(&raw).map(Some),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(RadioError::Disconnected),
        }
    }

    fn send_response(&self, id: u64, response: ControlResponse) -> Result<()> {
        self.send_packet(&ControlPacket::response(id, response))
    }

    fn send_event(&self, event: ControlEvent) -> Result<()> {
        self.send_packet(&ControlPacket::event(event))
    }
}

/// Validates that a MAC address is a usable unicast station address (not all-zero and not multicast).
pub fn validate_unicast_mac(mac: [u8; 6]) -> Result<()> {
    let is_zero = mac == [0u8; 6];
    let is_multicast = (mac[0] & 0x01) != 0;
    if is_zero || is_multicast {
        return Err(RadioError::InvalidMacAddress);
    }
    Ok(())
}
