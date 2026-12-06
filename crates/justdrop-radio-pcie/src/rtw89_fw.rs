//! Realtek `rtw89` firmware container parser (BSD-3-Clause lineage).
//!
//! Parses both:
//! - Multi-firmware (`MFW`) container blobs shipped by `linux-firmware`
//!   (`rtw89/rtw8852c_fw-1.bin`, `rtw89/rtw8922a_fw-4.bin`), starting with
//!   `RTW89_MFW_SIG` (`0xFF`) and indexing per-chip-version (`cv`) normal,
//!   WoWLAN, and BB-MCU sub-images.
//! - Standalone `rtw89` firmware images (`rtw89_fw_hdr` v0 = 32-byte base header,
//!   `rtw89_fw_hdr_v1` = 48-byte base header) with 16-byte section descriptors
//!   (`rtw89_fw_hdr_section`) and optional dynamic headers.
//!
//! Conventions follow the Realtek `rtw89` wireless driver under its **BSD-3-Clause**
//! license option (see `NOTICE.md`).

use crate::error::{PcieRadioError, Result};
use std::path::PathBuf;

/// Multi-firmware (`rtw89_mfw_hdr`) container magic signature (`0xFF`).
pub const RTW89_MFW_SIG: u8 = 0xFF;

/// Fixed size of `struct rtw89_mfw_hdr` (excluding flexible `info[]` array).
pub const RTW89_MFW_HDR_SIZE: usize = 16;

/// Fixed size of each `struct rtw89_mfw_info` sub-image table entry.
pub const RTW89_MFW_INFO_SIZE: usize = 16;

/// Fixed size of `struct rtw89_fw_hdr` (v0, 8 little-endian `u32` words).
pub const RTW89_FW_HDR_V0_SIZE: usize = 32;

/// Fixed size of `struct rtw89_fw_hdr_v1` (v1, 12 little-endian `u32` words).
pub const RTW89_FW_HDR_V1_SIZE: usize = 48;

/// Fixed size of each `struct rtw89_fw_hdr_section` entry (4 little-endian `u32` words).
pub const RTW89_FW_SECTION_HDR_SIZE: usize = 16;

/// Maximum permitted section count in an `rtw89` firmware header (`FWDL_SECTION_MAX_NUM`).
pub const RTW89_FWDL_SECTION_MAX_NUM: usize = 10;

/// Per-packet firmware section upload chunk size for AX chips (`FWDL_SECTION_PER_PKT_LEN`).
pub const RTW89_FWDL_SECTION_PER_PKT_LEN: u16 = 2020;

/// Appended checksum trailer size when `FWSECTION_HDR_W1_CHECKSUM` is set.
pub const RTW89_FWDL_SECTION_CHKSUM_LEN: usize = 8;

/// Signature size per MSSC entry in security sections (`FWDL_SECURITY_SIGLEN`).
pub const RTW89_FWDL_SECURITY_SIGLEN: usize = 512;

/// DSP checksum size per MSSC entry when `FW_HDR_V1_W6_DSP_CHKSUM` is set.
pub const RTW89_FWDL_SECURITY_CHKSUM_LEN: usize = 8;

/// Sentinel MSSC byte indicating a formatted `MSSKPOOL` key pool (`FORMATTED_MSSC`).
pub const RTW89_FORMATTED_MSSC: u32 = 0xFF;

/// Magic 8-byte signature at the start of a formatted `rtw89_fw_mss_pool_hdr`.
pub const RTW89_MSS_POOL_SIGNATURE: &[u8; 8] = b"MSSKPOOL";

/// Fixed size of `struct rtw89_fw_mss_pool_hdr` (before `rmp_tbl[]`).
pub const RTW89_MSS_POOL_HDR_SIZE: usize = 32;

/// `rtw89_fw_type`: normal operational WLAN CPU firmware.
pub const RTW89_FW_TYPE_NORMAL: u8 = 1;

/// `rtw89_fw_type`: Wake-on-WLAN firmware.
pub const RTW89_FW_TYPE_WOWLAN: u8 = 3;

/// `rtw89_fw_type`: normal CE regulatory variant.
pub const RTW89_FW_TYPE_NORMAL_CE: u8 = 5;

/// `rtw89_fw_type`: Baseband MCU 0 firmware.
pub const RTW89_FW_TYPE_BBMCU0: u8 = 6;

/// `rtw89_fw_type`: Baseband MCU 1 firmware.
pub const RTW89_FW_TYPE_BBMCU1: u8 = 7;

/// Section type indicating a security/MSSC metadata section (`FWDL_SECURITY_SECTION_TYPE`).
pub const RTW89_FWDL_SECURITY_SECTION_TYPE: u8 = 9;

/// Parsed multi-firmware (`rtw89_mfw_info`) sub-image directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89MfwEntry {
    /// Target chip cut / revision (`0` = CAV, `1` = CBV, `2` = CCV, ...).
    pub cv: u8,
    /// Firmware image role (`RTW89_FW_TYPE_NORMAL = 1`, `WOWLAN = 3`, `BBMCU0 = 6`, ...).
    pub fw_type: u8,
    /// MP/production flag byte.
    pub mp: u8,
    /// Byte offset of this sub-image from the start of the `.bin` container.
    pub offset: u32,
    /// Byte length of this sub-image.
    pub size: u32,
}

/// Parsed multi-firmware (`rtw89_mfw_hdr`) container header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtw89MfwHeader {
    /// Container firmware version `(major, minor, sub, idx)`.
    pub version: (u8, u8, u8, u8),
    /// Sub-image directory entries.
    pub entries: Vec<Rtw89MfwEntry>,
}

/// Parsed 16-byte `rtw89` firmware section descriptor (`rtw89_fw_hdr_section`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtw89FwSection {
    /// Target WCPU memory download address (29-bit masked `w0 & 0x1FFF_FFFF`).
    pub dl_addr: u32,
    /// Section type nibble (`w1[27:24]`, e.g., `1` = DMEM, `2` = IMEM, `9` = security).
    pub section_type: u8,
    /// Byte length of the section payload (including 8-byte checksum if `has_checksum`).
    pub size: usize,
    /// Whether `FWSECTION_HDR_W1_CHECKSUM` (bit 28) is set.
    pub has_checksum: bool,
    /// Whether `FWSECTION_HDR_W1_REDL` (bit 29, re-download on resume) is set.
    pub redl: bool,
    /// Security section MSSC count (`w2`), `0` for non-security sections.
    pub mssc: u32,
    /// Trailing MSSC / key-pool metadata bytes skipped after `size` in the sub-image.
    pub mssc_len: usize,
    /// Whether this section should be skipped during FWDL (e.g. duplicate security section on v1).
    pub ignore: bool,
    /// Byte offset of the section payload relative to the start of the sub-image.
    pub data_offset: usize,
}

/// Parsed `rtw89` firmware header (`rtw89_fw_hdr` v0 or `rtw89_fw_hdr_v1`) and section table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtw89FwHeader {
    /// Header format version (`0` for AX / RTL8852CE, `1` for BE / RTL8922AE).
    pub hdr_ver: u8,
    /// Firmware version `(major, minor, sub, idx)`.
    pub version: (u8, u8, u8, u8),
    /// Upstream firmware git commit ID (`w2`).
    pub commit_id: u32,
    /// Total header length in bytes (base header + section table + optional dynamic header).
    pub hdr_len: usize,
    /// Length of the optional dynamic header appended after the section table (`0` if absent).
    pub dynamic_hdr_len: usize,
    /// Per-packet section download chunk length (bytes).
    pub part_size: u16,
    /// IDMEM share mode field (`w7[21:18]`).
    pub idmem_share_mode: u8,
    /// Section descriptors in upload order.
    pub sections: Vec<Rtw89FwSection>,
}

/// A parsed `rtw89` firmware image ready for CH12 FWDL upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRtw89Firmware<'a> {
    /// Optional outer MFW container metadata if loaded from an MFW `.bin` archive.
    pub mfw: Option<Rtw89MfwHeader>,
    /// Selected sub-image chip cut (`cv`), if from an MFW container.
    pub selected_cv: Option<u8>,
    /// Parsed `rtw89_fw_hdr` + section table.
    pub header: Rtw89FwHeader,
    /// Raw slice of the selected firmware sub-image (starting at `rtw89_fw_hdr`).
    pub image_bytes: &'a [u8],
}

impl<'a> ParsedRtw89Firmware<'a> {
    /// Builds the tweaked firmware header bytes sent in the `H2C_FUNC_MAC_FWHDR_DL` packet,
    /// stripping any trailing dynamic header and patching `part_size` in `w7[15:0]` to match
    /// upstream `rtw89_fw_download_hdr`.
    pub fn build_download_header(&self, ax_chip: bool) -> Vec<u8> {
        let dl_hdr_len = self
            .header
            .hdr_len
            .saturating_sub(self.header.dynamic_hdr_len);
        let mut out = self.image_bytes[..dl_hdr_len].to_vec();
        let effective_part_size = if ax_chip {
            RTW89_FWDL_SECTION_PER_PKT_LEN
        } else {
            self.header.part_size.max(RTW89_FWDL_SECTION_PER_PKT_LEN)
        };
        if out.len() >= 32 {
            let mut w7 = u32::from_le_bytes([out[28], out[29], out[30], out[31]]);
            w7 = (w7 & !0xFFFF) | (effective_part_size as u32);
            out[28..32].copy_from_slice(&w7.to_le_bytes());
        }
        // On v1 headers, compact out ignored duplicate security sections just like
        // upstream `__rtw89_fw_download_tweak_hdr_v1`.
        if self.header.hdr_ver == 1 && self.header.sections.iter().any(|s| s.ignore) {
            let mut dst_idx = 0usize;
            for (src_idx, sec) in self.header.sections.iter().enumerate() {
                if sec.ignore {
                    continue;
                }
                if dst_idx != src_idx {
                    let src_off = RTW89_FW_HDR_V1_SIZE + src_idx * RTW89_FW_SECTION_HDR_SIZE;
                    let dst_off = RTW89_FW_HDR_V1_SIZE + dst_idx * RTW89_FW_SECTION_HDR_SIZE;
                    out.copy_within(src_off..src_off + RTW89_FW_SECTION_HDR_SIZE, dst_off);
                }
                dst_idx += 1;
            }
            let mut w6 = u32::from_le_bytes([out[24], out[25], out[26], out[27]]);
            w6 = (w6 & !0xFF00) | (((dst_idx as u32) & 0xFF) << 8);
            out[24..28].copy_from_slice(&w6.to_le_bytes());
            out.truncate(RTW89_FW_HDR_V1_SIZE + dst_idx * RTW89_FW_SECTION_HDR_SIZE);
        }
        out
    }

    /// Returns the payload slice for section `section`.
    pub fn section_payload(&self, section: &Rtw89FwSection) -> Result<&'a [u8]> {
        let end = section
            .data_offset
            .checked_add(section.size)
            .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: "rtw89 firmware section offset overflow".to_string(),
            })?;
        self.image_bytes
            .get(section.data_offset..end)
            .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: format!(
                    "rtw89 firmware section [{:#x}..{:#x}) out of bounds (image len {:#x})",
                    section.data_offset,
                    end,
                    self.image_bytes.len()
                ),
            })
    }

    /// Effective chunk size used when streaming firmware sections over CH12.
    pub fn chunk_size(&self, ax_chip: bool) -> usize {
        let part = if ax_chip {
            RTW89_FWDL_SECTION_PER_PKT_LEN as usize
        } else {
            self.header.part_size as usize
        };
        if part == 0 {
            RTW89_FWDL_SECTION_PER_PKT_LEN as usize
        } else {
            part
        }
    }
}

/// Parses an `rtw89` multi-firmware (`MFW`) container header (`sig == 0xFF`).
pub fn parse_mfw_header(data: &[u8]) -> Result<Rtw89MfwHeader> {
    if data.len() < RTW89_MFW_HDR_SIZE {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "truncated rtw89 MFW header: {} < {RTW89_MFW_HDR_SIZE}",
                data.len()
            ),
        });
    }
    if data[0] != RTW89_MFW_SIG {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "invalid rtw89 MFW signature: 0x{:02X} (expected 0x{:02X})",
                data[0], RTW89_MFW_SIG
            ),
        });
    }

    let fw_nr = data[1] as usize;
    if fw_nr == 0 {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: "rtw89 MFW container has zero sub-images".to_string(),
        });
    }
    let table_end = RTW89_MFW_HDR_SIZE
        .checked_add(fw_nr * RTW89_MFW_INFO_SIZE)
        .ok_or_else(|| PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: "rtw89 MFW directory size overflow".to_string(),
        })?;
    if table_end > data.len() {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "truncated rtw89 MFW directory: need {table_end} bytes, got {}",
                data.len()
            ),
        });
    }

    let version = (data[4], data[5], data[6], data[7]);
    let mut entries = Vec::with_capacity(fw_nr);
    for i in 0..fw_nr {
        let base = RTW89_MFW_HDR_SIZE + i * RTW89_MFW_INFO_SIZE;
        let cv = data[base];
        let fw_type = data[base + 1];
        let mp = data[base + 2];
        let offset = u32::from_le_bytes([
            data[base + 4],
            data[base + 5],
            data[base + 6],
            data[base + 7],
        ]);
        let size = u32::from_le_bytes([
            data[base + 8],
            data[base + 9],
            data[base + 10],
            data[base + 11],
        ]);
        let end = (offset as usize)
            .checked_add(size as usize)
            .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: format!("rtw89 MFW sub-image {i} offset/size overflow"),
            })?;
        if end > data.len() {
            return Err(PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: format!(
                    "rtw89 MFW sub-image {i} [{offset:#x}..{end:#x}) exceeds blob length {:#x}",
                    data.len()
                ),
            });
        }
        entries.push(Rtw89MfwEntry {
            cv,
            fw_type,
            mp,
            offset,
            size,
        });
    }

    Ok(Rtw89MfwHeader { version, entries })
}

/// Parses a single `rtw89` firmware sub-image header (`rtw89_fw_hdr` v0 or `rtw89_fw_hdr_v1`)
/// and validates its section table against `sub_image.len()`.
pub fn parse_fw_header(sub_image: &[u8]) -> Result<Rtw89FwHeader> {
    if sub_image.len() < RTW89_FW_HDR_V0_SIZE {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "truncated rtw89_fw_hdr: {} < {RTW89_FW_HDR_V0_SIZE}",
                sub_image.len()
            ),
        });
    }

    let read_u32 = |word_idx: usize| -> u32 {
        let off = word_idx * 4;
        u32::from_le_bytes([
            sub_image[off],
            sub_image[off + 1],
            sub_image[off + 2],
            sub_image[off + 3],
        ])
    };

    let w1 = read_u32(1);
    let w2 = read_u32(2);
    let w3 = read_u32(3);
    let w5 = read_u32(5);
    let w6 = read_u32(6);
    let w7 = read_u32(7);

    let hdr_ver = ((w3 >> 24) & 0xFF) as u8;
    if hdr_ver > 1 {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!("unsupported rtw89_fw_hdr version {hdr_ver}"),
        });
    }

    let fixed_hdr_size = if hdr_ver == 0 {
        RTW89_FW_HDR_V0_SIZE
    } else {
        RTW89_FW_HDR_V1_SIZE
    };
    if sub_image.len() < fixed_hdr_size {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "truncated rtw89_fw_hdr v{hdr_ver}: {} < {fixed_hdr_size}",
                sub_image.len()
            ),
        });
    }

    let version = (
        (w1 & 0xFF) as u8,
        ((w1 >> 8) & 0xFF) as u8,
        ((w1 >> 16) & 0xFF) as u8,
        ((w1 >> 24) & 0xFF) as u8,
    );
    let section_num = ((w6 >> 8) & 0xFF) as usize;
    if section_num == 0 || section_num > RTW89_FWDL_SECTION_MAX_NUM {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "invalid rtw89 firmware section count {section_num} (expected 1..={RTW89_FWDL_SECTION_MAX_NUM})"
            ),
        });
    }

    let base_hdr_len = fixed_hdr_size + section_num * RTW89_FW_SECTION_HDR_SIZE;
    if base_hdr_len > sub_image.len() {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "truncated rtw89 firmware section table: need {base_hdr_len}, got {}",
                sub_image.len()
            ),
        });
    }

    let dynamic_hdr_en = ((w7 >> 16) & 1) != 0;
    let idmem_share_mode = ((w7 >> 18) & 0x0F) as u8;
    let part_size = (w7 & 0xFFFF) as u16;

    let (hdr_len, dynamic_hdr_len) = if dynamic_hdr_en {
        let total_hdr = if hdr_ver == 0 {
            ((w3 >> 16) & 0xFF) as usize
        } else {
            ((w5 >> 16) & 0xFFFF) as usize
        };
        if total_hdr < base_hdr_len || total_hdr > sub_image.len() {
            return Err(PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: format!(
                    "invalid rtw89 dynamic header length {total_hdr} (base {base_hdr_len}, img {})",
                    sub_image.len()
                ),
            });
        }
        let dyn_len = total_hdr - base_hdr_len;
        if dyn_len >= 4 {
            let declared_dyn_len = u32::from_le_bytes([
                sub_image[base_hdr_len],
                sub_image[base_hdr_len + 1],
                sub_image[base_hdr_len + 2],
                sub_image[base_hdr_len + 3],
            ]) as usize;
            if declared_dyn_len != dyn_len {
                return Err(PcieRadioError::FirmwareInvalid {
                    path: PathBuf::from("<firmware>"),
                    reason: format!(
                        "rtw89 dynamic header mismatch: declared {declared_dyn_len}, expected {dyn_len}"
                    ),
                });
            }
        }
        (total_hdr, dyn_len)
    } else {
        (base_hdr_len, 0)
    };

    let dsp_checksum = hdr_ver == 1 && ((w6 >> 24) & 1) != 0;
    let mut secure_section_seen = false;
    let mut sections = Vec::with_capacity(section_num);
    let mut cursor = hdr_len;
    for i in 0..section_num {
        let sec_off = fixed_hdr_size + i * RTW89_FW_SECTION_HDR_SIZE;
        let sw0 = u32::from_le_bytes([
            sub_image[sec_off],
            sub_image[sec_off + 1],
            sub_image[sec_off + 2],
            sub_image[sec_off + 3],
        ]);
        let sw1 = u32::from_le_bytes([
            sub_image[sec_off + 4],
            sub_image[sec_off + 5],
            sub_image[sec_off + 6],
            sub_image[sec_off + 7],
        ]);
        let sw2 = u32::from_le_bytes([
            sub_image[sec_off + 8],
            sub_image[sec_off + 9],
            sub_image[sec_off + 10],
            sub_image[sec_off + 11],
        ]);

        let dl_addr = sw0 & 0x1FFF_FFFF;
        let section_type = ((sw1 >> 24) & 0x0F) as u8;
        let has_checksum = ((sw1 >> 28) & 1) != 0;
        let redl = ((sw1 >> 29) & 1) != 0;
        let mut size = (sw1 & 0x00FF_FFFF) as usize;
        if has_checksum {
            size = size.saturating_add(RTW89_FWDL_SECTION_CHKSUM_LEN);
        }
        let mssc = if section_type == RTW89_FWDL_SECURITY_SECTION_TYPE {
            if hdr_ver == 0 { sw2 } else { sw2 & 0xFF }
        } else {
            0
        };

        let payload_end =
            cursor
                .checked_add(size)
                .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                    path: PathBuf::from("<firmware>"),
                    reason: format!("rtw89 section {i} size overflow"),
                })?;
        if payload_end > sub_image.len() {
            return Err(PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: format!(
                    "rtw89 section {i} extends past sub-image ({payload_end} > {})",
                    sub_image.len()
                ),
            });
        }

        let mut ignore = false;
        let mssc_len = if section_type == RTW89_FWDL_SECURITY_SECTION_TYPE {
            let computed = if (mssc & 0xFF) == RTW89_FORMATTED_MSSC {
                let pool = sub_image
                    .get(payload_end..payload_end + RTW89_MSS_POOL_HDR_SIZE)
                    .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                        path: PathBuf::from("<firmware>"),
                        reason: format!("rtw89 section {i} truncated formatted MSSKPOOL header"),
                    })?;
                if &pool[0..8] != RTW89_MSS_POOL_SIGNATURE {
                    return Err(PcieRadioError::FirmwareInvalid {
                        path: PathBuf::from("<firmware>"),
                        reason: format!("rtw89 section {i} invalid MSSKPOOL signature"),
                    });
                }
                let key_raw_offset =
                    u32::from_le_bytes([pool[12], pool[13], pool[14], pool[15]]) as usize;
                let keypair_num = u16::from_le_bytes([pool[22], pool[23]]) as usize;
                let mut key_sign_len = sub_image
                    .get(cursor + 60..cursor + 62)
                    .map(|b| (u16::from_le_bytes([b[0], b[1]]) >> 2) as usize)
                    .unwrap_or(0);
                if key_sign_len == 0 {
                    key_sign_len = RTW89_FWDL_SECURITY_SIGLEN;
                }
                if dsp_checksum {
                    key_sign_len += RTW89_FWDL_SECURITY_CHKSUM_LEN;
                }
                key_raw_offset
                    .checked_add(keypair_num.saturating_mul(key_sign_len))
                    .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                        path: PathBuf::from("<firmware>"),
                        reason: format!("rtw89 section {i} MSSKPOOL size overflow"),
                    })?
            } else {
                let per_sig = RTW89_FWDL_SECURITY_SIGLEN
                    + if dsp_checksum {
                        RTW89_FWDL_SECURITY_CHKSUM_LEN
                    } else {
                        0
                    };
                (mssc as usize).saturating_mul(per_sig)
            };
            if secure_section_seen {
                ignore = true;
            } else {
                secure_section_seen = true;
            }
            computed
        } else {
            0
        };

        let next_cursor =
            payload_end
                .checked_add(mssc_len)
                .ok_or_else(|| PcieRadioError::FirmwareInvalid {
                    path: PathBuf::from("<firmware>"),
                    reason: format!("rtw89 section {i} MSSC offset overflow"),
                })?;
        if next_cursor > sub_image.len() {
            return Err(PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: format!(
                    "rtw89 section {i} MSSC tail extends past sub-image ({next_cursor} > {})",
                    sub_image.len()
                ),
            });
        }

        sections.push(Rtw89FwSection {
            dl_addr,
            section_type,
            size,
            has_checksum,
            redl,
            mssc,
            mssc_len,
            ignore,
            data_offset: cursor,
        });
        cursor = next_cursor;
    }

    if cursor != sub_image.len() {
        return Err(PcieRadioError::FirmwareInvalid {
            path: PathBuf::from("<firmware>"),
            reason: format!(
                "rtw89 firmware sub-image size mismatch: parsed {cursor} bytes, image is {} bytes",
                sub_image.len()
            ),
        });
    }

    Ok(Rtw89FwHeader {
        hdr_ver,
        version,
        commit_id: w2,
        hdr_len,
        dynamic_hdr_len,
        part_size,
        idmem_share_mode,
        sections,
    })
}

/// Parses a complete `rtw89` firmware file (either an `MFW` container such as
/// `rtw89/rtw8852c_fw-1.bin` or a standalone `rtw89_fw_hdr` binary), selecting the
/// `RTW89_FW_TYPE_NORMAL` sub-image matching `chip_cv`.
pub fn parse_firmware_image<'a>(data: &'a [u8], chip_cv: u8) -> Result<ParsedRtw89Firmware<'a>> {
    if data.first().copied() == Some(RTW89_MFW_SIG) {
        let mfw = parse_mfw_header(data)?;
        let selected = select_mfw_normal_entry(&mfw, chip_cv).ok_or_else(|| {
            PcieRadioError::FirmwareInvalid {
                path: PathBuf::from("<firmware>"),
                reason: format!(
                    "rtw89 MFW container has no NORMAL (type=1) sub-image for cv={chip_cv}"
                ),
            }
        })?;
        let start = selected.offset as usize;
        let end = start + selected.size as usize;
        let sub_image = &data[start..end];
        let header = parse_fw_header(sub_image)?;
        Ok(ParsedRtw89Firmware {
            mfw: Some(mfw),
            selected_cv: Some(selected.cv),
            header,
            image_bytes: sub_image,
        })
    } else {
        let header = parse_fw_header(data)?;
        Ok(ParsedRtw89Firmware {
            mfw: None,
            selected_cv: None,
            header,
            image_bytes: data,
        })
    }
}

/// Selects the best `RTW89_FW_TYPE_NORMAL` entry for `chip_cv`:
/// exact `cv` match first, else highest `cv <= chip_cv`, else first `NORMAL` entry.
fn select_mfw_normal_entry(mfw: &Rtw89MfwHeader, chip_cv: u8) -> Option<Rtw89MfwEntry> {
    if let Some(exact) = mfw
        .entries
        .iter()
        .find(|e| e.fw_type == RTW89_FW_TYPE_NORMAL && e.cv == chip_cv)
    {
        return Some(*exact);
    }
    if let Some(lower) = mfw
        .entries
        .iter()
        .filter(|e| e.fw_type == RTW89_FW_TYPE_NORMAL && e.cv <= chip_cv)
        .max_by_key(|e| e.cv)
    {
        return Some(*lower);
    }
    mfw.entries
        .iter()
        .find(|e| e.fw_type == RTW89_FW_TYPE_NORMAL)
        .copied()
}

/// Builds a valid synthetic `rtw89` MFW container + V0 `rtw89_fw_hdr` firmware image in memory
/// for hardware-free testing of the full MFW/section parser and CH12 FWDL uploader.
pub fn build_synthetic_mfw_image(
    version: (u8, u8, u8, u8),
    sections: &[(u32, u8, &[u8])],
) -> Vec<u8> {
    let sub_image = build_synthetic_fw_subimage_v0(version, sections);
    let sub_offset = (RTW89_MFW_HDR_SIZE + RTW89_MFW_INFO_SIZE) as u32;
    let sub_size = sub_image.len() as u32;

    let mut out = Vec::with_capacity(sub_offset as usize + sub_image.len());
    // 16-byte rtw89_mfw_hdr
    out.push(RTW89_MFW_SIG);
    out.push(1); // fw_nr = 1
    out.extend_from_slice(&[0u8; 2]);
    out.extend_from_slice(&[version.0, version.1, version.2, version.3]);
    out.extend_from_slice(&[0u8; 8]);

    // 16-byte rtw89_mfw_info (cv=0, type=NORMAL)
    out.push(0); // cv
    out.push(RTW89_FW_TYPE_NORMAL);
    out.push(0); // mp
    out.push(0); // rsvd
    out.extend_from_slice(&sub_offset.to_le_bytes());
    out.extend_from_slice(&sub_size.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);

    out.extend_from_slice(&sub_image);
    out
}

/// Builds a standalone V0 `rtw89_fw_hdr` + section table + section payloads image.
pub fn build_synthetic_fw_subimage_v0(
    version: (u8, u8, u8, u8),
    sections: &[(u32, u8, &[u8])],
) -> Vec<u8> {
    let hdr_len = RTW89_FW_HDR_V0_SIZE + sections.len() * RTW89_FW_SECTION_HDR_SIZE;
    let total_payload: usize = sections.iter().map(|(_, _, b)| b.len()).sum();
    let mut out = Vec::with_capacity(hdr_len + total_payload);

    let w0: u32 = 0;
    let w1: u32 = (version.0 as u32)
        | ((version.1 as u32) << 8)
        | ((version.2 as u32) << 16)
        | ((version.3 as u32) << 24);
    let w2: u32 = 0x0088_52CE;
    let w3: u32 = ((hdr_len as u32) & 0xFF) << 16; // hdr_ver = 0
    let w4: u32 = 0;
    let w5: u32 = 2026;
    let w6: u32 = ((sections.len() as u32) & 0xFF) << 8;
    let w7: u32 = RTW89_FWDL_SECTION_PER_PKT_LEN as u32;

    for w in [w0, w1, w2, w3, w4, w5, w6, w7] {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for &(dl_addr, sec_type, bytes) in sections {
        let sw0 = dl_addr & 0x1FFF_FFFF;
        let sw1 = ((bytes.len() as u32) & 0x00FF_FFFF) | (((sec_type as u32) & 0x0F) << 24);
        let sw2: u32 = 0;
        let sw3: u32 = 0;
        for w in [sw0, sw1, sw2, sw3] {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }
    for &(_, _, bytes) in sections {
        out.extend_from_slice(bytes);
    }
    out
}
