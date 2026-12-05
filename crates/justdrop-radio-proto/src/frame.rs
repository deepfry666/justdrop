//! Raw 802.11 frame metadata and binary wire header for the SPSC shared-memory data plane.

use crate::control::ChannelBandwidth;
use crate::crc::Crc32Hasher;
use crate::error::{RadioError, Result};
use serde::{Deserialize, Serialize};
use std::ops::{BitAnd, BitOr, BitOrAssign};

/// Magic guard placed at the start of every ring frame header (`"JDRF"` in ASCII).
pub const FRAME_MAGIC: u32 = 0x4A44_5246;

/// Fixed binary header size in bytes (32 bytes, naturally 8-byte aligned).
pub const FRAME_HEADER_SIZE: usize = 32;

/// Maximum permitted raw 802.11 frame payload size (16 KiB, covers 802.11 MSDU / A-MSDU).
pub const MAX_FRAME_PAYLOAD_LEN: usize = 16 * 1024;

/// Bitmask flags describing PHY modulation and frame processing attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct FrameFlags(u32);

impl FrameFlags {
    /// No flags set.
    pub const NONE: Self = Self(0);
    /// Payload includes trailing 4-byte 802.11 FCS.
    pub const HAS_FCS: Self = Self(1 << 0);
    /// Short Guard Interval (SGI) enabled.
    pub const SHORT_GI: Self = Self(1 << 1);
    /// 802.11n (HT) modulation.
    pub const HT: Self = Self(1 << 2);
    /// 802.11ac (VHT) modulation.
    pub const VHT: Self = Self(1 << 3);
    /// 802.11ax (HE) modulation.
    pub const HE: Self = Self(1 << 4);
    /// Transmit without expecting 802.11 MAC ACK (e.g., multicast / AWDL action frames).
    pub const INJECT_NO_ACK: Self = Self(1 << 5);
    /// Frame is an AWDL vendor-specific Action frame (PSF / MIF).
    pub const AWDL_ACTION: Self = Self(1 << 6);
    /// Frame payload is hardware-encrypted or protected.
    pub const PROTECTED: Self = Self(1 << 7);

    /// Constructs flags from a raw bitmask.
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw `u32` bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for FrameFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for FrameFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for FrameFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Per-frame metadata header stored immediately before each raw 802.11 payload in the SPSC ring.
///
/// Wire layout (32 bytes, little-endian):
/// - `0..4`:   `magic` (`FRAME_MAGIC` = `0x4A44_5246`)
/// - `4..12`:  `timestamp_us` (`u64`)
/// - `12..14`: `channel` (`u16`)
/// - `14`:     `bandwidth` (`u8`: 0 = 20 MHz, 1 = 40 MHz, 2 = 80 MHz)
/// - `15`:     `rssi_dbm` (`i8`)
/// - `16..18`: `rate_mbps` (`u16`)
/// - `18..20`: `reserved` (`u16`, must be 0)
/// - `20..24`: `flags` (`u32`)
/// - `24..28`: `payload_len` (`u32`)
/// - `28..32`: `crc32` (`u32`, IEEE CRC-32 over bytes `0..28` followed by payload bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameMeta {
    /// Microsecond timestamp (monotonic hardware TSF or host steady clock).
    pub timestamp_us: u64,
    /// IEEE 802.11 channel number (e.g., 6, 44, 149).
    pub channel: u16,
    /// Channel width used for TX/RX.
    pub bandwidth: ChannelBandwidth,
    /// Received signal strength indicator in dBm (e.g., -45); 0 if not applicable on TX.
    pub rssi_dbm: i8,
    /// PHY data rate in Mbps (e.g., 6, 54, 433, 866).
    pub rate_mbps: u16,
    /// Frame attribute flags.
    pub flags: FrameFlags,
    /// Payload length in bytes (updated automatically on ring encode).
    pub payload_len: u32,
    /// IEEE CRC-32 guard covering header bytes `0..28` and the payload.
    pub crc32: u32,
}

impl Default for FrameMeta {
    fn default() -> Self {
        Self {
            timestamp_us: 0,
            channel: 149,
            bandwidth: ChannelBandwidth::Mhz80,
            rssi_dbm: 0,
            rate_mbps: 0,
            flags: FrameFlags::NONE,
            payload_len: 0,
            crc32: 0,
        }
    }
}

impl FrameMeta {
    /// Creates metadata for an outgoing or incoming frame.
    pub fn new(channel: u16, bandwidth: ChannelBandwidth) -> Self {
        Self {
            channel,
            bandwidth,
            ..Self::default()
        }
    }

    /// Encodes the first 28 header bytes (everything except `crc32`) in little-endian wire order.
    pub fn encode_prefix(&self, payload_len: u32) -> [u8; 28] {
        let mut buf = [0u8; 28];
        buf[0..4].copy_from_slice(&FRAME_MAGIC.to_le_bytes());
        buf[4..12].copy_from_slice(&self.timestamp_us.to_le_bytes());
        buf[12..14].copy_from_slice(&self.channel.to_le_bytes());
        buf[14] = self.bandwidth.to_wire_byte();
        buf[15] = self.rssi_dbm as u8;
        buf[16..18].copy_from_slice(&self.rate_mbps.to_le_bytes());
        buf[18..20].copy_from_slice(&0u16.to_le_bytes());
        buf[20..24].copy_from_slice(&self.flags.bits().to_le_bytes());
        buf[24..28].copy_from_slice(&payload_len.to_le_bytes());
        buf
    }

    /// Encodes a full 32-byte header, computing `payload_len` and `crc32` over the provided slices.
    pub fn encode_wire_header_slices(
        &self,
        payload_slices: &[&[u8]],
    ) -> Result<([u8; FRAME_HEADER_SIZE], usize, u32)> {
        let total_len: usize = payload_slices.iter().map(|s| s.len()).sum();
        if total_len > MAX_FRAME_PAYLOAD_LEN {
            return Err(RadioError::FrameTooLarge {
                len: total_len,
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }

        let payload_len = total_len as u32;
        let prefix = self.encode_prefix(payload_len);

        let mut hasher = Crc32Hasher::new();
        hasher.update(&prefix);
        for slice in payload_slices {
            hasher.update(slice);
        }
        let checksum = hasher.finalize();

        let mut header = [0u8; FRAME_HEADER_SIZE];
        header[0..28].copy_from_slice(&prefix);
        header[28..32].copy_from_slice(&checksum.to_le_bytes());
        Ok((header, total_len, checksum))
    }

    /// Decodes a 32-byte little-endian wire header and validates magic, bandwidth, and length cap.
    ///
    /// Note: The caller must still validate `crc32` over `raw[0..28]` + payload slices via
    /// [`Self::verify_crc_slices`].
    pub fn decode_wire_header(raw: &[u8; FRAME_HEADER_SIZE]) -> Result<Self> {
        let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if magic != FRAME_MAGIC {
            return Err(RadioError::InvalidMagic {
                expected: FRAME_MAGIC,
                actual: magic,
            });
        }

        let timestamp_us = u64::from_le_bytes([
            raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
        ]);
        let channel = u16::from_le_bytes([raw[12], raw[13]]);
        let bandwidth = ChannelBandwidth::from_wire_byte(raw[14])?;
        let rssi_dbm = raw[15] as i8;
        let rate_mbps = u16::from_le_bytes([raw[16], raw[17]]);
        let flags = FrameFlags::from_bits(u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]));
        let payload_len = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let crc32 = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);

        if (payload_len as usize) > MAX_FRAME_PAYLOAD_LEN {
            return Err(RadioError::FrameTooLarge {
                len: payload_len as usize,
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }

        Ok(Self {
            timestamp_us,
            channel,
            bandwidth,
            rssi_dbm,
            rate_mbps,
            flags,
            payload_len,
            crc32,
        })
    }

    /// Verifies the CRC-32 checksum over the raw header prefix and zero-copy payload slices.
    pub fn verify_crc_slices(
        &self,
        raw_header: &[u8; FRAME_HEADER_SIZE],
        part1: &[u8],
        part2: &[u8],
    ) -> Result<()> {
        let mut hasher = Crc32Hasher::new();
        hasher.update(&raw_header[0..28]);
        hasher.update(part1);
        hasher.update(part2);
        let computed = hasher.finalize();
        if computed != self.crc32 {
            return Err(RadioError::CrcMismatch {
                expected: self.crc32,
                actual: computed,
            });
        }
        Ok(())
    }
}

/// Owned raw 802.11 frame paired with its [`FrameMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioFrame {
    /// PHY and transport metadata.
    pub meta: FrameMeta,
    /// Raw IEEE 802.11 frame bytes (starting at the MAC Frame Control field).
    pub payload: Vec<u8>,
}

impl RadioFrame {
    /// Creates a new owned [`RadioFrame`] with `payload_len` populated.
    pub fn new(mut meta: FrameMeta, payload: Vec<u8>) -> Self {
        meta.payload_len = payload.len() as u32;
        Self { meta, payload }
    }
}
