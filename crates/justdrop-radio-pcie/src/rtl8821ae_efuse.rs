//! Strictly read-only Realtek RTL8821AE (`10EC:8821`) hardware probe and eFuse reader.
//!
//! Designed for Phase 1 hardware bring-up over UMDF 2 `driver/regproxy` with **zero DMA
//! allocations** and a compile-time/runtime guarantee that eFuse programming is never invoked:
//! every write to [`REG_EFUSE_CTRL`] explicitly masks off [`EFUSE_CTRL_VALID`] (bit 31 = `0`),
//! and [`REG_EFUSE_ACCESS`] is always restored to [`EFUSE_ACCESS_OFF`] on exit.

use crate::error::{PcieRadioError, Result};
use crate::regproxy::RegProxyTransport;
use crate::rtl8821ae_regs::{
    EFUSE_ACCESS_OFF, EFUSE_ACCESS_ON, EFUSE_CTRL_ADDR_MASK, EFUSE_CTRL_ADDR_SHIFT,
    EFUSE_CTRL_DATA_MASK, EFUSE_CTRL_VALID, EFUSE_LOGICAL_MAP_LEN, EFUSE_MAX_PHYSICAL_LEN,
    EFUSE_OFF_CHANNEL_PLAN, EFUSE_OFF_CRYSTAL_CAP, EFUSE_OFF_LNA_TYPE_2G, EFUSE_OFF_LNA_TYPE_5G,
    EFUSE_OFF_PA_TYPE, EFUSE_OFF_PCI_DID, EFUSE_OFF_PCI_MAC_ADDR, EFUSE_OFF_PCI_SMID,
    EFUSE_OFF_PCI_SVID, EFUSE_OFF_PCI_VID, EFUSE_OFF_RFE_OPTION, EFUSE_OFF_THERMAL_METER, REG_CR,
    REG_EFUSE_ACCESS, REG_EFUSE_CTRL, REG_HIMR0, REG_HIMR1, REG_HISR0, REG_HISR1, REG_MACID0,
    REG_PCIE_CTRL_REG, REG_SYS_CFG, REG_SYS_CLKR, REG_SYS_FUNC_EN, SYS_CFG_BT_FUNC,
    SYS_CFG_CHIP_VER_MASK, SYS_CFG_CHIP_VER_SHIFT, SYS_CFG_VENDOR_UMC, SYS_CLKR_ANA8M,
    SYS_CLKR_LOADER_EN, SYS_FUNC_EN_ELDR,
};
use serde::Serialize;
use std::thread;
use std::time::Duration;

/// Maximum polling iterations when reading a single physical eFuse byte.
const EFUSE_READ_POLL_LIMIT: usize = 200;

/// Parsed read-only RTL8821AE logical eFuse summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rtl8821aeEfuse {
    /// Permanent 6-byte hardware MAC address decoded from logical offset `0x00D0`, if valid.
    pub mac_address: Option<[u8; 6]>,
    /// Formatted `XX:XX:XX:XX:XX:XX` representation of [`Self::mac_address`].
    pub mac_address_display: Option<String>,
    /// PCI Vendor ID stored at logical offset `0x00D6`.
    pub pci_vid: u16,
    /// PCI Device ID stored at logical offset `0x00D8`.
    pub pci_did: u16,
    /// PCI Subsystem Vendor ID stored at logical offset `0x00DA`.
    pub pci_svid: u16,
    /// PCI Subsystem Device ID stored at logical offset `0x00DC`.
    pub pci_smid: u16,
    /// Regulatory channel plan byte (`0x00B8`).
    pub channel_plan: u8,
    /// Crystal calibration value (`0x00B9`, default `0x20` when unprogrammed `0xFF`).
    pub crystal_cap: u8,
    /// Thermal meter reference (`0x00BA`).
    pub thermal_meter: u8,
    /// External PA type byte (`0x00BC`).
    pub pa_type: u8,
    /// External 2.4 GHz LNA type byte (`0x00BD`).
    pub lna_type_2g: u8,
    /// External 5 GHz LNA type byte (`0x00BF`).
    pub lna_type_5g: u8,
    /// RF front-end option byte (`0x00CA`).
    pub rfe_option: u8,
    /// Number of physical eFuse bytes consumed before hitting the `0xFF` end marker.
    pub physical_bytes_read: usize,
}

/// Complete zero-DMA, read-only RTL8821AE hardware probe snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rtl8821aeHardwareProbe {
    /// Windows device interface path (or mock identifier).
    pub device_path: String,
    /// PCI Vendor ID reported by `regproxy`.
    pub vendor_id: u16,
    /// PCI Device ID reported by `regproxy`.
    pub device_id: u16,
    /// PCI Subsystem Vendor ID reported by `regproxy`.
    pub subsystem_vendor_id: u16,
    /// PCI Subsystem Device ID reported by `regproxy`.
    pub subsystem_device_id: u16,
    /// PCI Revision ID reported by `regproxy`.
    pub revision_id: u8,
    /// Primary mapped BAR index.
    pub bar_index: u8,
    /// Primary mapped BAR aperture length in bytes.
    pub bar_length: u64,
    /// Raw `REG_SYS_CFG` (`0x00F0`) value.
    pub sys_cfg: u32,
    /// Decoded chip cut revision nibble (`(sys_cfg >> 12) & 0xF`).
    pub chip_cut: u8,
    /// `true` if `SYS_CFG_VENDOR_UMC` is set (UMC foundry); `false` for TSMC.
    pub vendor_umc: bool,
    /// `true` if `SYS_CFG_BT_FUNC` strap indicates a BT-combo die.
    pub bt_combo: bool,
    /// Raw `REG_SYS_FUNC_EN` (`0x0002`) snapshot.
    pub sys_func_en: u16,
    /// Raw `REG_CR` (`0x0100`) snapshot.
    pub cr: u16,
    /// Raw `REG_PCIE_CTRL_REG` (`0x0300`) snapshot.
    pub pcie_ctrl: u32,
    /// Raw `REG_HIMR0` / `REG_HISR0` / `REG_HIMR1` / `REG_HISR1` snapshot.
    pub irq_regs: [u32; 4],
    /// Currently latched `REG_MACID0` (`0x0610..0x0615`) bytes, if valid unicast.
    pub macid0_register: Option<String>,
    /// Decoded logical eFuse fields.
    pub efuse: Rtl8821aeEfuse,
}

/// Returns `true` if `mac` is a plausible non-zero, non-broadcast, unicast IEEE MAC address.
pub fn is_valid_unicast_mac(mac: [u8; 6]) -> bool {
    let all_zero = mac == [0u8; 6];
    let all_ff = mac == [0xFFu8; 6];
    let multicast = (mac[0] & 0x01) != 0;
    !all_zero && !all_ff && !multicast
}

/// Formats a 6-byte MAC address as uppercase colon-delimited hex (`AA:BB:CC:DD:EE:FF`).
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Builds the read-only `REG_EFUSE_CTRL` value for reading physical byte `phys_addr`.
///
/// Always forces bit 31 (`EFUSE_CTRL_VALID`) to `0` so the controller performs a read and can
/// never trigger an eFuse write/program cycle.
#[inline]
pub fn encode_efuse_read_cmd(current_ctrl: u32, phys_addr: u16) -> u32 {
    let addr_bits = ((phys_addr as u32) << EFUSE_CTRL_ADDR_SHIFT) & EFUSE_CTRL_ADDR_MASK;
    (current_ctrl & !(EFUSE_CTRL_ADDR_MASK | EFUSE_CTRL_VALID)) | addr_bits
}

/// Reads a single physical eFuse byte at `phys_addr` (`0..EFUSE_MAX_PHYSICAL_LEN`).
pub fn read_efuse_physical_byte<T: RegProxyTransport + ?Sized>(
    transport: &T,
    phys_addr: u16,
) -> Result<u8> {
    if (phys_addr as usize) >= EFUSE_MAX_PHYSICAL_LEN {
        return Err(PcieRadioError::InvalidState(format!(
            "RTL8821AE eFuse physical address {phys_addr:#x} out of range (max {EFUSE_MAX_PHYSICAL_LEN})"
        )));
    }

    let current = transport.read32(REG_EFUSE_CTRL)?;
    let cmd = encode_efuse_read_cmd(current, phys_addr);
    debug_assert_eq!(
        cmd & EFUSE_CTRL_VALID,
        0,
        "EFUSE_CTRL_VALID bit must never be set on write"
    );
    transport.write32(REG_EFUSE_CTRL, cmd)?;

    for _ in 0..EFUSE_READ_POLL_LIMIT {
        let reg = transport.read32(REG_EFUSE_CTRL)?;
        if (reg & EFUSE_CTRL_VALID) != 0 {
            return Ok((reg & EFUSE_CTRL_DATA_MASK) as u8);
        }
        if !transport.is_mock() {
            thread::sleep(Duration::from_micros(20));
        }
    }

    Err(PcieRadioError::Transport(format!(
        "timed out reading RTL8821AE physical eFuse byte at {phys_addr:#05x}"
    )))
}

/// Decodes a 512-byte RTL8821AE logical eFuse map from a physical byte reader closure.
///
/// Implements the standard Realtek extended-header packet encoding (`(hdr & 0x1F) == 0x0F`
/// 2-byte extended header, otherwise 1-byte `(offset_nibble << 4) | word_enable_mask`).
pub fn decode_logical_efuse_map<F>(
    mut read_phys_byte: F,
) -> Result<([u8; EFUSE_LOGICAL_MAP_LEN], usize)>
where
    F: FnMut(u16) -> Result<u8>,
{
    let mut map = [0xFFu8; EFUSE_LOGICAL_MAP_LEN];
    let mut phys_addr: usize = 0;

    while phys_addr < EFUSE_MAX_PHYSICAL_LEN {
        let hdr = read_phys_byte(phys_addr as u16)?;
        phys_addr += 1;
        if hdr == 0xFF {
            break;
        }

        let (block_offset, word_mask) = if (hdr & 0x1F) == 0x0F {
            if phys_addr >= EFUSE_MAX_PHYSICAL_LEN {
                break;
            }
            let ext = read_phys_byte(phys_addr as u16)?;
            phys_addr += 1;
            if (ext & 0x0F) == 0x0F {
                continue;
            }
            let offset = (((ext & 0xF0) >> 1) | (hdr >> 5)) as usize;
            (offset, ext & 0x0F)
        } else {
            ((hdr >> 4) as usize, hdr & 0x0F)
        };

        for word_idx in 0..4usize {
            if (word_mask & (1u8 << word_idx)) != 0 {
                continue;
            }
            let logical_addr = block_offset * 8 + word_idx * 2;
            if logical_addr + 1 >= EFUSE_LOGICAL_MAP_LEN || phys_addr + 1 >= EFUSE_MAX_PHYSICAL_LEN
            {
                return Err(PcieRadioError::InvalidState(format!(
                    "RTL8821AE eFuse entry out of bounds: logical={logical_addr:#x} phys={phys_addr:#x}"
                )));
            }
            let lo = read_phys_byte(phys_addr as u16)?;
            phys_addr += 1;
            let hi = read_phys_byte(phys_addr as u16)?;
            phys_addr += 1;
            map[logical_addr] = lo;
            map[logical_addr + 1] = hi;
        }
    }

    Ok((map, phys_addr))
}

/// Parses an [`Rtl8821aeEfuse`] summary from a decoded 512-byte logical eFuse map.
pub fn parse_logical_efuse_map(
    map: &[u8; EFUSE_LOGICAL_MAP_LEN],
    physical_bytes_read: usize,
) -> Rtl8821aeEfuse {
    let mut raw_mac = [0u8; 6];
    raw_mac.copy_from_slice(&map[EFUSE_OFF_PCI_MAC_ADDR..EFUSE_OFF_PCI_MAC_ADDR + 6]);
    let mac_address = is_valid_unicast_mac(raw_mac).then_some(raw_mac);
    let mac_address_display = mac_address.map(format_mac);

    let read_le16 = |off: usize| u16::from_le_bytes([map[off], map[off + 1]]);
    let raw_crystal = map[EFUSE_OFF_CRYSTAL_CAP];
    let crystal_cap = if raw_crystal == 0xFF {
        0x20
    } else {
        raw_crystal & 0x3F
    };

    Rtl8821aeEfuse {
        mac_address,
        mac_address_display,
        pci_vid: read_le16(EFUSE_OFF_PCI_VID),
        pci_did: read_le16(EFUSE_OFF_PCI_DID),
        pci_svid: read_le16(EFUSE_OFF_PCI_SVID),
        pci_smid: read_le16(EFUSE_OFF_PCI_SMID),
        channel_plan: map[EFUSE_OFF_CHANNEL_PLAN],
        crystal_cap,
        thermal_meter: map[EFUSE_OFF_THERMAL_METER],
        pa_type: map[EFUSE_OFF_PA_TYPE],
        lna_type_2g: map[EFUSE_OFF_LNA_TYPE_2G],
        lna_type_5g: map[EFUSE_OFF_LNA_TYPE_5G],
        rfe_option: map[EFUSE_OFF_RFE_OPTION],
        physical_bytes_read,
    }
}

/// Reads the RTL8821AE logical eFuse map over `transport` in strictly read-only mode.
///
/// Enables the eFuse read gate (`REG_EFUSE_ACCESS = 0x69`) and loader/8 MHz clocks if needed,
/// reads until the `0xFF` sentinel, and unconditionally restores `REG_EFUSE_ACCESS = 0x00`.
pub fn read_rtl8821ae_efuse<T: RegProxyTransport + ?Sized>(
    transport: &T,
) -> Result<Rtl8821aeEfuse> {
    transport.write8(REG_EFUSE_ACCESS, EFUSE_ACCESS_ON)?;

    let res = (|| -> Result<Rtl8821aeEfuse> {
        let sys_func = transport.read16(REG_SYS_FUNC_EN)?;
        if (sys_func & SYS_FUNC_EN_ELDR) == 0 {
            transport.write16(REG_SYS_FUNC_EN, sys_func | SYS_FUNC_EN_ELDR)?;
        }

        let sys_clkr = transport.read16(REG_SYS_CLKR)?;
        let needed_clks = SYS_CLKR_LOADER_EN | SYS_CLKR_ANA8M;
        if (sys_clkr & needed_clks) != needed_clks {
            transport.write16(REG_SYS_CLKR, sys_clkr | needed_clks)?;
        }

        let (map, phys_bytes) =
            decode_logical_efuse_map(|addr| read_efuse_physical_byte(transport, addr))?;
        Ok(parse_logical_efuse_map(&map, phys_bytes))
    })();

    // Always close the eFuse access gate even if a read error occurred.
    let _ = transport.write8(REG_EFUSE_ACCESS, EFUSE_ACCESS_OFF);
    res
}

/// Runs the Phase 1 zero-DMA, read-only RTL8821AE hardware probe over `transport`.
///
/// Verifies BAR reachability, captures chip version (`REG_SYS_CFG`), MAC/PCIe status registers,
/// and decodes the hardware MAC address and calibration metadata from eFuse without touching DMA.
pub fn probe_rtl8821ae_hardware<T: RegProxyTransport + ?Sized>(
    transport: &T,
) -> Result<Rtl8821aeHardwareProbe> {
    let info = transport.device_info()?;
    let sys_cfg = transport.read32(REG_SYS_CFG)?;
    if sys_cfg == 0xFFFF_FFFF {
        return Err(PcieRadioError::Transport(
            "RTL8821AE BAR read returned 0xFFFFFFFF (PCIe link down or BAR unmapped)".to_string(),
        ));
    }

    let sys_func_en = transport.read16(REG_SYS_FUNC_EN)?;
    let cr = transport.read16(REG_CR)?;
    let pcie_ctrl = transport.read32(REG_PCIE_CTRL_REG)?;
    let irq_regs = [
        transport.read32(REG_HIMR0)?,
        transport.read32(REG_HISR0)?,
        transport.read32(REG_HIMR1)?,
        transport.read32(REG_HISR1)?,
    ];

    let mac_lo = transport.read32(REG_MACID0)?.to_le_bytes();
    let mac_hi = transport.read16(REG_MACID0 + 4)?.to_le_bytes();
    let reg_mac = [
        mac_lo[0], mac_lo[1], mac_lo[2], mac_lo[3], mac_hi[0], mac_hi[1],
    ];
    let macid0_register = is_valid_unicast_mac(reg_mac).then(|| format_mac(reg_mac));

    let efuse = read_rtl8821ae_efuse(transport)?;

    Ok(Rtl8821aeHardwareProbe {
        device_path: transport.device_path().to_string(),
        vendor_id: info.vendor_id,
        device_id: info.device_id,
        subsystem_vendor_id: info.subsystem_vendor_id,
        subsystem_device_id: info.subsystem_device_id,
        revision_id: info.revision_id,
        bar_index: info.bar_index,
        bar_length: info.bar_length,
        sys_cfg,
        chip_cut: ((sys_cfg & SYS_CFG_CHIP_VER_MASK) >> SYS_CFG_CHIP_VER_SHIFT) as u8,
        vendor_umc: (sys_cfg & SYS_CFG_VENDOR_UMC) != 0,
        bt_combo: (sys_cfg & SYS_CFG_BT_FUNC) != 0,
        sys_func_en,
        cr,
        pcie_ctrl,
        irq_regs,
        macid0_register,
        efuse,
    })
}

/// Builds a synthetic RTL8821AE physical eFuse stream encoding `mac`, PCI VID/DID, crystal cap,
/// and RFE option for hardware-free unit tests and `--mock --mock-chipset rtl8821ae`.
pub fn build_synthetic_efuse_stream(mac: [u8; 6]) -> Vec<u8> {
    let mut stream = Vec::new();
    // Helper to append an extended-header 8-byte block entry at `logical_block_idx` (`offset / 8`).
    let mut push_ext_block = |block_idx: u8, word_mask: u8, words: &[[u8; 2]]| {
        debug_assert!(block_idx < 64);
        let hdr = ((block_idx & 0x07) << 5) | 0x0F;
        let ext = ((block_idx & 0x38) << 1) | (word_mask & 0x0F);
        stream.push(hdr);
        stream.push(ext);
        for w in words {
            stream.push(w[0]);
            stream.push(w[1]);
        }
    };

    // Block 0x17 (logical 0x00B8..0x00BF): channel_plan=0x21, crystal_cap=0x24, thermal=0x1C, pa=0x00
    // Enable words 0 (0xB8..0xB9), 1 (0xBA..0xBB), 2 (0xBC..0xBD) -> mask = 0b1000 = 0x08
    push_ext_block(0x17, 0x08, &[[0x21, 0x24], [0x1C, 0x00], [0x00, 0x00]]);

    // Block 0x19 (logical 0x00C8..0x00CF): word 1 = 0xCA..0xCB (rfe_option = 0x02) -> mask = 0b1101 = 0x0D
    push_ext_block(0x19, 0x0D, &[[0x02, 0xFF]]);

    // Block 0x1A (logical 0x00D0..0x00D7): MAC[0..6] + PCI VID (0x10EC) -> all 4 words enabled (mask = 0x00)
    push_ext_block(
        0x1A,
        0x00,
        &[
            [mac[0], mac[1]],
            [mac[2], mac[3]],
            [mac[4], mac[5]],
            [0xEC, 0x10],
        ],
    );

    // Block 0x1B (logical 0x00D8..0x00DF): PCI DID (0x8821), SVID (0x10EC), SMID (0x8821) -> words 0,1,2 (mask = 0x08)
    push_ext_block(0x1B, 0x08, &[[0x21, 0x88], [0xEC, 0x10], [0x21, 0x88]]);

    // End-of-eFuse sentinel
    stream.push(0xFF);
    stream
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::PcieChipset;
    use crate::regproxy::MockRegProxyTransport;

    #[test]
    fn encode_efuse_read_cmd_always_clears_write_trigger_bit() {
        let cmd = encode_efuse_read_cmd(0xFFFF_FFFF, 0x01AB);
        assert_eq!(cmd & EFUSE_CTRL_VALID, 0);
        assert_eq!(
            (cmd & EFUSE_CTRL_ADDR_MASK) >> EFUSE_CTRL_ADDR_SHIFT,
            0x01AB
        );
    }

    #[test]
    fn decode_synthetic_efuse_stream_extracts_pcie_mac_and_ids() {
        let expected_mac = [0x00, 0xE0, 0x4C, 0x87, 0x2B, 0x01];
        let stream = build_synthetic_efuse_stream(expected_mac);
        let (map, consumed) =
            decode_logical_efuse_map(|addr| Ok(*stream.get(addr as usize).unwrap_or(&0xFF)))
                .unwrap();
        assert_eq!(consumed, stream.len());

        let parsed = parse_logical_efuse_map(&map, consumed);
        assert_eq!(parsed.mac_address, Some(expected_mac));
        assert_eq!(
            parsed.mac_address_display.as_deref(),
            Some("00:E0:4C:87:2B:01")
        );
        assert_eq!(parsed.pci_vid, 0x10EC);
        assert_eq!(parsed.pci_did, 0x8821);
        assert_eq!(parsed.pci_svid, 0x10EC);
        assert_eq!(parsed.pci_smid, 0x8821);
        assert_eq!(parsed.channel_plan, 0x21);
        assert_eq!(parsed.crystal_cap, 0x24);
        assert_eq!(parsed.rfe_option, 0x02);
    }

    #[test]
    fn mock_rtl8821ae_hardware_probe_reads_sys_cfg_and_efuse_without_dma() {
        let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
        let probe = probe_rtl8821ae_hardware(&mock).unwrap();
        assert_eq!(probe.vendor_id, 0x10EC);
        assert_eq!(probe.device_id, 0x8821);
        assert_eq!(probe.bar_length, 0x4000);
        assert_eq!(
            probe.efuse.mac_address_display.as_deref(),
            Some("02:00:88:21:AE:01")
        );
        assert_eq!(probe.efuse.pci_vid, 0x10EC);
        assert_eq!(probe.efuse.pci_did, 0x8821);
        // Zero DMA buffers should ever be allocated during read-only Phase 1 probe.
        assert_eq!(mock.active_dma_count(), 0);
        // eFuse access gate must be closed again after probe completes.
        assert_eq!(mock.peek_reg8(REG_EFUSE_ACCESS), EFUSE_ACCESS_OFF);
    }
}
