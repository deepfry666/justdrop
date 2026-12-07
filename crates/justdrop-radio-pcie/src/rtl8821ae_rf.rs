// SPDX-License-Identifier: BSD-2-Clause
//! Realtek **RTL8821AE (`10EC:8821`)** Phase 2 hardware bring-up: power sequencing,
//! 8051 MCU firmware MMIO upload, MAC/LLT/FIFO/EDCA init, BB/AGC/RF Path A (6052) programming,
//! 2.4 GHz / 5 GHz (20/40/80 MHz) channel tuning, and LC calibration.
//!
//! All register sequences are derived exclusively from the permissive BSD-2-Clause/ISC
//! FreeBSD `sys/dev/rtwn/` driver (`r21a_init.c`, `r21a_fw.c`, `r21a_chan.c`, `r12a_init.c`,
//! `r12a_rf.c`, `r12a_chan.c`, `r12a_calib.c`, `if_rtwn_fw.c`, `r92c_llt.c`, `r92ce_init.c`,
//! `r21a_pci_attach.c`).

use crate::abi::{REGPROXY_MAX_BATCH_OPS, RegProxyBatchOp};
use crate::error::{PcieRadioError, Result};
use crate::regproxy::RegProxyTransport;
use crate::rtl8821ae_efuse::Rtl8821aeEfuse;
use crate::rtl8821ae_regs::{
    APS_FSMCO_AFSM_HSUS, APS_FSMCO_AFSM_PCIE, APS_FSMCO_APDM_HPDN, APS_FSMCO_APFM_OFF,
    APS_FSMCO_APFM_ONMAC, APS_FSMCO_APFM_RSM, APS_FSMCO_RDY_MACON, APS_FSMCO_SUS_HOST,
    BB_CCA_ON_SEC_EXT_MASK, BB_CCA_ON_SEC_EXT_SHIFT, BB_HSSI_PARAM1_PI, BB_OFDMCCK_EN_CCK,
    BB_OFDMCCK_EN_OFDM, BB_RFMOD_EXT_CHAN_MASK, BB_RFMOD_EXT_CHAN_SHIFT, CCK_CHECK_5GHZ,
    CR_CALTMR_EN, CR_ENSEC, CR_HCI_RXDMA_EN, CR_HCI_TXDMA_EN, CR_MACRXEN, CR_MACTXEN,
    CR_PROTOCOL_EN, CR_RXDMA_EN, CR_SCHEDULE_EN, CR_TXDMA_EN, DUAL_TSF_RST_TXOK, GPIO_MUXCFG_ENBT,
    LDOA15_CTRL_EN, LLT_INIT_OP_MASK, LLT_INIT_OP_WRITE, MCUFWDL_CHKSUM_RPT, MCUFWDL_EN,
    MCUFWDL_PAGE_MASK, MCUFWDL_PAGE_SHIFT, MCUFWDL_RAM_DL_SEL, MCUFWDL_RDY, MCUFWDL_ROM_DLEN,
    MCUFWDL_WINTINI_RDY, MULTI_BT_FUNC_EN, R12A_PUBQ_NPAGES, R12A_RX_DMA_BUFFER_SIZE,
    R12A_TXPKTBUF_COUNT, R21A_BCNQ0_BOUNDARY, R21A_MAC_PHY_CRYSTALCAP_MASK,
    R21A_MAC_PHY_CRYSTALCAP_SHIFT, R21A_TX_PAGE_COUNT, R21AE_PCIE_QMAP, R21AE_PCIE_TCR,
    R21AE_PHY_STATUS_BYTES, REG_ACKTO, REG_AFE_MISC, REG_AGGLEN_LMT, REG_AGGR_BREAK_TIME,
    REG_APS_FSMCO, REG_BAR_MODE_CTRL, REG_BB_ADC_BUF_CLK, REG_BB_AGC_TABLE_WRITE,
    REG_BB_CCA_ON_SEC, REG_BB_CCK_RX_PATH, REG_BB_CCK0_SYSTEM, REG_BB_FC_AREA,
    REG_BB_FPGA0_RFPARAM0, REG_BB_HSPI_READBACK_A, REG_BB_HSSI_PARAM1_A, REG_BB_HSSI_PARAM2,
    REG_BB_INITIAL_GAIN_A, REG_BB_L1_PEAK_TH, REG_BB_LSSI_PARAM_A, REG_BB_LSSI_READBACK_A,
    REG_BB_OFDMCCK_EN, REG_BB_RFE_INV_A, REG_BB_RFE_PINMUX_A, REG_BB_RFMOD, REG_BB_TX_PATH,
    REG_BB_TX_SCALE_A, REG_BB_TX_SCALE_B, REG_BB_TXAGC_CCK11_1_A, REG_BB_TXAGC_MCS3_0_A,
    REG_BB_TXAGC_MCS7_4_A, REG_BB_TXAGC_NSS1_3_0_A, REG_BB_TXAGC_NSS1_7_4_A,
    REG_BB_TXAGC_NSS2_1_1_8_A, REG_BB_TXAGC_OFDM18_6_A, REG_BB_TXAGC_OFDM54_24_A, REG_BCN_CTRL0,
    REG_BCN_CTRL1, REG_BCN_MAX_ERR, REG_BCNDMATIM, REG_BCNTCFG, REG_CCK_CHECK, REG_CR,
    REG_DARFRC, REG_DATA_SEC, REG_DUAL_TSF_RST, REG_DWBCN1_CTRL, REG_EDCA_BE_PARAM,
    REG_EDCA_BK_PARAM, REG_EDCA_VI_PARAM, REG_EDCA_VO_PARAM, REG_FAST_EDCA_CTRL,
    REG_FW_START_ADDR, REG_FWHW_TXQ_CTRL, REG_GPIO_INTM, REG_GPIO_MUXCFG, REG_HIMR0, REG_HIMR1,
    REG_HISR0, REG_HISR1, REG_HSIMR, REG_HWSEQ_CTRL, REG_INT_MIG, REG_LDO_SWR_CTRL,
    REG_LDOA15_CTRL, REG_LEDCFG2, REG_LEDCFG3, REG_LLT_INIT, REG_MAC_PHY_CTRL, REG_MAC_SPEC_SIFS,
    REG_MCUFWDL, REG_MCUTST_1, REG_MSR, REG_MULTI_FUNC_CTRL, REG_NAV_UPPER, REG_PBP,
    REG_PCIE_CTRL_REG, REG_RARFRC, REG_RF_B_CTRL, REG_RF_CTRL, REG_RL, REG_RQPN, REG_RQPN_NPQ,
    REG_RRSR, REG_RSV_CTRL, REG_RX_DRVINFO_SZ, REG_SCH_TXCMD, REG_SECCFG, REG_SIFS_CCK,
    REG_SIFS_OFDM, REG_SPEC_SIFS, REG_SYS_CFG, REG_SYS_FUNC_EN, REG_SYS_ISO_CTRL,
    REG_TBTT_PROHIBIT, REG_TCR, REG_TDECTRL, REG_TRXDMA_CTRL, REG_TRXFF_BNDY, REG_TXPAUSE,
    REG_TXPKT_EMPTY, REG_TXPKTBUF_BCNQ_BDNY, REG_TXPKTBUF_BCNQ1_BDNY, REG_TXPKTBUF_MGQ_BDNY,
    REG_TXPKTBUF_WMAC_LBK_BF_HD, REG_USTIME_EDCA, REG_USTIME_TSF, REG_WMAC_TRXPTCL_CTL,
    RF_CHNLBW_LCSTART, RF_CTRL_EN, RF_CTRL_RSTB, RF_CTRL_SDMRSTB, RF_LCK_MODE, RF_REG_AC,
    RF_REG_CHNLBW, RF_REG_LCK, RRSR_RATE_BITMAP_MASK, RRSR_RATE_MASK_2GHZ, RRSR_RATE_MASK_5GHZ,
    RTL8821AE_FW_HEADER_SIZE, RTL8821AE_FW_PAGE_SIZE, RTL8821AE_FW_SIGNATURE_PREFIX,
    RTL8821AE_MAX_FW_SIZE, SYS_CFG_TRP_BT_EN, SYS_FUNC_EN_BB_GLB_RST, SYS_FUNC_EN_BBRSTB,
    SYS_FUNC_EN_CPUEN, SYS_FUNC_EN_USBA, SYS_ISO_CTRL_IP2MAC,
};
use crate::rtl8821ae_tables::{
    RTL8821A_BB_INIT, RTL8821A_MAC_INIT, Rtl8821aeBoardConfig, select_agc_tables, select_rf_tables,
};
use crate::rtw89_pci::compute_8852c_channel_config;
use justdrop_radio_proto::ChannelBandwidth;
use std::thread;
use std::time::Duration;

/// Conservative default TX power index (`0x28` = 40 / 63) for safe initial 2.4/5 GHz TX bring-up.
const DEFAULT_TXAGC_INDEX: u8 = 0x28;

/// Parsed 32-byte RTL8821A 8051 firmware image header (`struct r92c_fw_hdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rtl8821aeFwHeader {
    /// Raw 16-bit header signature (expected `(signature >> 4) == 0x210`).
    pub signature: u16,
    /// Firmware major version.
    pub version: u16,
    /// Firmware subversion.
    pub subversion: u16,
    /// Build month (`1..=12`).
    pub month: u8,
    /// Build day (`1..=31`).
    pub date: u8,
    /// Build hour (`0..=23`).
    pub hour: u8,
    /// Build minute (`0..=59`).
    pub minute: u8,
    /// Byte offset where raw 8051 microcode begins (`32` when header present).
    pub payload_offset: usize,
    /// Raw 8051 microcode byte length (excluding header).
    pub payload_len: usize,
}

/// Parses and validates an RTL8821A 8051 firmware image header (`r92c_fw_hdr`).
pub fn parse_rtl8821ae_fw_header(image: &[u8]) -> Result<Rtl8821aeFwHeader> {
    if image.len() < RTL8821AE_FW_HEADER_SIZE || image.len() > RTL8821AE_MAX_FW_SIZE {
        return Err(PcieRadioError::FirmwareInvalid {
            path: std::path::PathBuf::from("rtlwifi/rtl8821aefw_29.bin"),
            reason: format!(
                "RTL8821AE firmware length {} outside [{}..={}]",
                image.len(),
                RTL8821AE_FW_HEADER_SIZE,
                RTL8821AE_MAX_FW_SIZE
            ),
        });
    }
    let signature = u16::from_le_bytes([image[0], image[1]]);
    if (signature >> 4) != RTL8821AE_FW_SIGNATURE_PREFIX {
        return Err(PcieRadioError::FirmwareInvalid {
            path: std::path::PathBuf::from("rtlwifi/rtl8821aefw_29.bin"),
            reason: format!(
                "unexpected RTL8821A firmware signature {signature:#06x} (expected prefix {:#05x})",
                RTL8821AE_FW_SIGNATURE_PREFIX
            ),
        });
    }
    Ok(Rtl8821aeFwHeader {
        signature,
        version: u16::from_le_bytes([image[4], image[5]]),
        subversion: u16::from_le_bytes([image[6], image[7]]),
        month: image[8],
        date: image[9],
        hour: image[10],
        minute: image[11],
        payload_offset: RTL8821AE_FW_HEADER_SIZE,
        payload_len: image.len() - RTL8821AE_FW_HEADER_SIZE,
    })
}

/// Builds a valid synthetic RTL8821AE 8051 firmware image (32-byte `r92c_fw_hdr` + payload)
/// for hardware-free unit tests and `--mock --mock-chipset rtl8821ae`.
pub fn build_synthetic_rtl8821ae_fw_image(
    version: u16,
    subversion: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; RTL8821AE_FW_HEADER_SIZE + payload.len()];
    let sig: u16 = (RTL8821AE_FW_SIGNATURE_PREFIX << 4) | 0x0001;
    out[0..2].copy_from_slice(&sig.to_le_bytes());
    out[4..6].copy_from_slice(&version.to_le_bytes());
    out[6..8].copy_from_slice(&subversion.to_le_bytes());
    out[8] = 12;
    out[9] = 1;
    out[10] = 12;
    out[11] = 0;
    let ram_len = (payload.len().min(u16::MAX as usize)) as u16;
    out[12..14].copy_from_slice(&ram_len.to_le_bytes());
    out[RTL8821AE_FW_HEADER_SIZE..].copy_from_slice(payload);
    out
}

/// Derives an [`Rtl8821aeBoardConfig`] from decoded eFuse bytes and `REG_MULTI_FUNC_CTRL`.
pub fn board_config_from_efuse<T: RegProxyTransport + ?Sized>(
    transport: &T,
    efuse: &Rtl8821aeEfuse,
) -> Result<Rtl8821aeBoardConfig> {
    let pa = if efuse.pa_type == 0xFF {
        0
    } else {
        efuse.pa_type
    };
    let lna_2g = if efuse.lna_type_2g == 0xFF {
        0
    } else {
        efuse.lna_type_2g
    };
    let lna_5g = if efuse.lna_type_5g == 0xFF {
        0
    } else {
        efuse.lna_type_5g
    };
    let bt_coex = (transport.read32(REG_MULTI_FUNC_CTRL)? & MULTI_BT_FUNC_EN) != 0;
    Ok(Rtl8821aeBoardConfig {
        ext_pa_2g: (pa & 0x01) != 0,
        ext_pa_5g: (pa & 0x10) != 0,
        ext_lna_2g: (lna_2g & 0x08) != 0,
        ext_lna_5g: (lna_5g & 0x08) != 0,
        bt_coex,
        crystal_cap: efuse.crystal_cap & 0x3F,
        rfe_option: efuse.rfe_option,
    })
}

#[inline]
fn hw_delay_us<T: RegProxyTransport + ?Sized>(transport: &T, us: u64) {
    if !transport.is_mock() && us > 0 {
        thread::sleep(Duration::from_micros(us));
    }
}

fn setbits_u8<T: RegProxyTransport + ?Sized>(
    transport: &T,
    reg: u32,
    clear: u8,
    set: u8,
) -> Result<()> {
    let cur = transport.read8(reg)?;
    transport.write8(reg, (cur & !clear) | set)
}

fn setbits_u16<T: RegProxyTransport + ?Sized>(
    transport: &T,
    reg: u32,
    clear: u16,
    set: u16,
) -> Result<()> {
    let cur = transport.read16(reg)?;
    transport.write16(reg, (cur & !clear) | set)
}

fn setbits_u32<T: RegProxyTransport + ?Sized>(
    transport: &T,
    reg: u32,
    clear: u32,
    set: u32,
) -> Result<()> {
    let cur = transport.read32(reg)?;
    transport.write32(reg, (cur & !clear) | set)
}

fn flush_batch<T: RegProxyTransport + ?Sized>(
    transport: &T,
    ops: &mut Vec<RegProxyBatchOp>,
) -> Result<()> {
    if !ops.is_empty() {
        transport.batch_reg(ops)?;
        ops.clear();
    }
    Ok(())
}

/// Powers on the RTL8821AE MAC/power state machine (`r21a_power_on`).
pub fn power_on_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<()> {
    // Clear suspend and power-down bits (byte 1 of REG_APS_FSMCO).
    setbits_u8(
        transport,
        REG_APS_FSMCO + 1,
        ((APS_FSMCO_AFSM_HSUS | APS_FSMCO_APDM_HPDN) >> 8) as u8,
        0,
    )?;
    // Disable GPIO9 as EXT WAKEUP.
    setbits_u8(transport, REG_GPIO_INTM + 2, 0x01, 0)?;
    // Clear WL/PCIe suspend bits.
    setbits_u8(
        transport,
        REG_APS_FSMCO + 1,
        ((APS_FSMCO_AFSM_HSUS | APS_FSMCO_AFSM_PCIE) >> 8) as u8,
        0,
    )?;
    // Enable LDOA12 macro block for all interfaces.
    setbits_u8(transport, REG_LDOA15_CTRL, 0, LDOA15_CTRL_EN)?;
    // Disable BT_GPS_SEL pins.
    setbits_u8(transport, 0x0067, 0x10, 0)?;
    hw_delay_us(transport, 1_000);

    // Release analog IPS to digital MAC isolation.
    setbits_u8(transport, REG_SYS_ISO_CTRL, SYS_ISO_CTRL_IP2MAC, 0)?;
    // Disable SW LPS and WL suspend.
    setbits_u8(
        transport,
        REG_APS_FSMCO + 1,
        ((APS_FSMCO_APFM_RSM | APS_FSMCO_AFSM_HSUS | APS_FSMCO_AFSM_PCIE) >> 8) as u8,
        0,
    )?;

    // Wait for power-ready bit (APS_FSMCO_SUS_HOST).
    let mut ready = false;
    for _ in 0..5_000 {
        if (transport.read32(REG_APS_FSMCO)? & APS_FSMCO_SUS_HOST) != 0 {
            ready = true;
            break;
        }
        hw_delay_us(transport, 10);
    }
    if !ready {
        return Err(PcieRadioError::Transport(
            "RTL8821AE timeout waiting for chip power-ready (APS_FSMCO_SUS_HOST)".to_string(),
        ));
    }

    // Release WLON reset.
    setbits_u8(
        transport,
        REG_APS_FSMCO + 2,
        0,
        (APS_FSMCO_RDY_MACON >> 16) as u8,
    )?;
    // Disable HWPDN and WL suspend.
    setbits_u8(
        transport,
        REG_APS_FSMCO + 1,
        ((APS_FSMCO_APDM_HPDN | APS_FSMCO_AFSM_HSUS | APS_FSMCO_AFSM_PCIE) >> 8) as u8,
        0,
    )?;
    // Trigger MAC auto power-on and poll for self-clear.
    setbits_u8(
        transport,
        REG_APS_FSMCO + 1,
        0,
        (APS_FSMCO_APFM_ONMAC >> 8) as u8,
    )?;
    let mut mac_on = false;
    for _ in 0..5_000 {
        if (transport.read16(REG_APS_FSMCO)? & (APS_FSMCO_APFM_ONMAC as u16)) == 0 {
            mac_on = true;
            break;
        }
        hw_delay_us(transport, 10);
    }
    if !mac_on {
        return Err(PcieRadioError::Transport(
            "RTL8821AE timeout waiting for MAC auto power-on (APS_FSMCO_APFM_ONMAC)".to_string(),
        ));
    }

    // Switch DPDT_SEL_P, PAPE_G/PAPE_A, and LNAON muxes to WL BB.
    setbits_u8(transport, REG_LEDCFG3, 0, 0x01)?;
    setbits_u8(transport, 0x0067, 0, 0x30)?;
    setbits_u8(transport, 0x0025, 0x40, 0)?;

    // GPIO9 / HSISR setup matching FreeBSD r21a_power_on.
    setbits_u8(transport, REG_GPIO_INTM + 1, 0, 0x02)?;
    setbits_u8(transport, 0x0063, 0, 0x02)?;
    setbits_u8(transport, 0x0062, 0x02, 0)?;
    setbits_u8(transport, REG_HSIMR, 0, 0x01)?;
    setbits_u8(transport, REG_HSIMR + 2, 0, 0x02)?;

    // XTAL trim + AFE misc.
    transport.write8(REG_MAC_PHY_CTRL + 2, 0x82)?;
    setbits_u8(transport, REG_AFE_MISC, 0, 0x40)?;

    // Enable MAC DMA, protocol, scheduler, and calibration timer (software crypto / raw monitor).
    transport.write16(REG_CR, 0x0000)?;
    setbits_u16(
        transport,
        REG_CR,
        0,
        CR_HCI_TXDMA_EN
            | CR_TXDMA_EN
            | CR_HCI_RXDMA_EN
            | CR_RXDMA_EN
            | CR_PROTOCOL_EN
            | CR_SCHEDULE_EN
            | CR_CALTMR_EN,
    )?;

    if (transport.read32(REG_SYS_CFG)? & SYS_CFG_TRP_BT_EN) != 0 {
        setbits_u8(transport, REG_LDO_SWR_CTRL, 0, 0x40)?;
    }

    // Clear PCIe interrupt mitigation and MCU test register.
    transport.write32(REG_INT_MIG, 0)?;
    transport.write32(REG_MCUTST_1, 0)?;
    Ok(())
}

/// Resets the RTL8821A 8051 MCU IO wrapper (`r21a_fw_reset`).
pub fn fw_reset_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<()> {
    setbits_u8(transport, REG_RSV_CTRL, 0x02, 0)?;
    setbits_u8(transport, REG_RSV_CTRL + 1, 0x01, 0)?;
    setbits_u8(
        transport,
        REG_SYS_FUNC_EN + 1,
        (SYS_FUNC_EN_CPUEN >> 8) as u8,
        0,
    )?;

    setbits_u8(transport, REG_RSV_CTRL, 0x02, 0)?;
    setbits_u8(transport, REG_RSV_CTRL + 1, 0, 0x01)?;
    setbits_u8(
        transport,
        REG_SYS_FUNC_EN + 1,
        0,
        (SYS_FUNC_EN_CPUEN >> 8) as u8,
    )?;
    Ok(())
}

/// Uploads verified RTL8821AE 8051 microcode over BAR MMIO `0x1000..0x1FFF` (`rtwn_load_firmware`).
///
/// Requires zero DMA allocations; pages are written via [`RegProxyTransport::batch_reg`] in
/// 4 KiB pages selected by `REG_MCUFWDL[18:16]`.
pub fn load_firmware_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    image: &[u8],
) -> Result<Rtl8821aeFwHeader> {
    let hdr = parse_rtl8821ae_fw_header(image)?;
    let code = &image[hdr.payload_offset..];

    if (transport.read8(REG_MCUFWDL)? & (MCUFWDL_RAM_DL_SEL as u8)) != 0 {
        transport.write8(REG_MCUFWDL, 0)?;
        fw_reset_rtl8821ae(transport)?;
    }

    // Enable firmware download (`r12a_fw_download_enable(1)`).
    setbits_u8(transport, REG_MCUFWDL, 0, MCUFWDL_EN as u8)?;
    setbits_u8(
        transport,
        REG_MCUFWDL + 2,
        (MCUFWDL_ROM_DLEN >> 16) as u8,
        0,
    )?;

    let mut checksum_ok = false;
    for _attempt in 0..3 {
        // Clear previous checksum report latch (write-1-to-clear / reset).
        setbits_u8(transport, REG_MCUFWDL, 0, MCUFWDL_CHKSUM_RPT as u8)?;

        for (page_idx, page_bytes) in code.chunks(RTL8821AE_FW_PAGE_SIZE).enumerate() {
            let cur = transport.read32(REG_MCUFWDL)?;
            let page_bits = ((page_idx as u32) << MCUFWDL_PAGE_SHIFT) & MCUFWDL_PAGE_MASK;
            transport.write32(REG_MCUFWDL, (cur & !MCUFWDL_PAGE_MASK) | page_bits)?;

            let mut batch = Vec::with_capacity(REGPROXY_MAX_BATCH_OPS);
            for (byte_off, &b) in page_bytes.iter().enumerate() {
                batch.push(RegProxyBatchOp::write8(
                    REG_FW_START_ADDR + byte_off as u32,
                    b,
                ));
                if batch.len() >= REGPROXY_MAX_BATCH_OPS {
                    flush_batch(transport, &mut batch)?;
                }
            }
            flush_batch(transport, &mut batch)?;
        }

        for _ in 0..25 {
            if (transport.read32(REG_MCUFWDL)? & MCUFWDL_CHKSUM_RPT) != 0 {
                checksum_ok = true;
                break;
            }
            hw_delay_us(transport, 10_000);
        }
        if checksum_ok {
            break;
        }
    }

    if !checksum_ok {
        return Err(PcieRadioError::Transport(
            "RTL8821AE 8051 firmware checksum report timed out".to_string(),
        ));
    }

    // Disable download mode, signal FW ready, reset 8051, and wait for WINTINI_RDY.
    setbits_u8(transport, REG_MCUFWDL, MCUFWDL_EN as u8, 0)?;
    setbits_u32(transport, REG_MCUFWDL, MCUFWDL_WINTINI_RDY, MCUFWDL_RDY)?;
    fw_reset_rtl8821ae(transport)?;

    let mut fw_ready = false;
    for _ in 0..20 {
        if (transport.read32(REG_MCUFWDL)? & MCUFWDL_WINTINI_RDY) != 0 {
            fw_ready = true;
            break;
        }
        hw_delay_us(transport, 10_000);
    }
    if !fw_ready {
        return Err(PcieRadioError::Transport(
            "RTL8821AE 8051 firmware failed to assert MCUFWDL_WINTINI_RDY".to_string(),
        ));
    }

    Ok(hdr)
}

fn llt_write_entry<T: RegProxyTransport + ?Sized>(
    transport: &T,
    addr: u8,
    data: u8,
) -> Result<()> {
    let cmd = LLT_INIT_OP_WRITE | ((addr as u32) << 8) | (data as u32);
    transport.write32(REG_LLT_INIT, cmd)?;
    for _ in 0..20 {
        if (transport.read32(REG_LLT_INIT)? & LLT_INIT_OP_MASK) == 0 {
            return Ok(());
        }
        hw_delay_us(transport, 10);
    }
    Err(PcieRadioError::Transport(format!(
        "RTL8821AE LLT write timed out at entry {addr}"
    )))
}

/// Initializes the RTL8821AE MAC block, 255-entry packet-buffer LLT, queue page reservations,
/// EDCA/SIFS timings, and PCIe DMA control parameters (`rtwn_mac_init` + `rtwn_dma_init`).
pub fn init_mac_and_llt_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<()> {
    // 1. Apply the 98-entry RTL8821A MAC init table via batched MMIO writes.
    let mut batch = Vec::with_capacity(RTL8821A_MAC_INIT.len());
    for &(reg, val) in RTL8821A_MAC_INIT {
        batch.push(RegProxyBatchOp::write8(reg as u32, val));
        if batch.len() >= REGPROXY_MAX_BATCH_OPS {
            flush_batch(transport, &mut batch)?;
        }
    }
    flush_batch(transport, &mut batch)?;

    // 2. Initialize 255-page Linked List Table (`r92c_llt_init`).
    for idx in 0..R21A_TX_PAGE_COUNT {
        llt_write_entry(transport, idx, idx + 1)?;
    }
    llt_write_entry(transport, R21A_TX_PAGE_COUNT, 0xFF)?;
    for idx in (R21A_TX_PAGE_COUNT + 1)..(R12A_TXPKTBUF_COUNT - 1) {
        llt_write_entry(transport, idx, idx + 1)?;
    }
    llt_write_entry(transport, R12A_TXPKTBUF_COUNT - 1, R21A_TX_PAGE_COUNT + 1)?;

    // 3. Configure queue page reservation (`RQPN`) and TX/RX FIFO boundaries.
    transport.write8(REG_RQPN_NPQ, 0)?;
    transport.write32(REG_RQPN, ((R12A_PUBQ_NPAGES as u32) << 16) | RQPN_LD)?;

    let tx_boundary = R21A_TX_PAGE_COUNT + 1;
    transport.write8(REG_TXPKTBUF_BCNQ_BDNY, tx_boundary)?;
    transport.write8(REG_TXPKTBUF_MGQ_BDNY, tx_boundary)?;
    transport.write8(REG_TXPKTBUF_WMAC_LBK_BF_HD, tx_boundary)?;
    transport.write8(REG_TRXFF_BNDY, tx_boundary)?;
    transport.write8(REG_TDECTRL + 1, tx_boundary)?;

    // Secondary beacon queue boundary (`r21a_init_bcnq1_boundary`).
    transport.write8(REG_TXPKTBUF_BCNQ1_BDNY, R21A_BCNQ0_BOUNDARY)?;
    transport.write8(REG_DWBCN1_CTRL + 1, R21A_BCNQ0_BOUNDARY)?;
    setbits_u8(transport, REG_DWBCN1_CTRL + 2, 0, 0x02)?;

    // PCIe queue mapping, TCR, RX FIFO boundary, PBP, and 32-byte RX PHY status info size.
    transport.write16(REG_TRXDMA_CTRL, R21AE_PCIE_QMAP)?;
    transport.write32(REG_TCR, R21AE_PCIE_TCR)?;
    transport.write16(REG_TRXFF_BNDY + 2, R12A_RX_DMA_BUFFER_SIZE - 1)?;
    transport.write8(REG_PBP, 0x11)?;
    transport.write8(REG_RX_DRVINFO_SZ, (R21AE_PHY_STATUS_BYTES / 8) as u8)?;

    // Mask and acknowledge interrupts on 0x0B0..0x0BC before enabling MAC TX/RX.
    transport.write32(REG_HIMR0, 0)?;
    transport.write32(REG_HIMR1, 0)?;
    transport.write32(REG_HISR0, 0xFFFF_FFFF)?;
    transport.write32(REG_HISR1, 0xFFFF_FFFF)?;

    // Network type = NOLINK (raw monitor/AWDL), retry limits, EDCA, and 80 MHz clock timers.
    setbits_u8(transport, REG_MSR, 0x03, 0x00)?;
    transport.write16(REG_RL, 0x3030)?;
    transport.write16(REG_SPEC_SIFS, 0x1010)?;
    transport.write16(REG_MAC_SPEC_SIFS, 0x1010)?;
    transport.write16(REG_SIFS_CCK, 0x1010)?;
    transport.write16(REG_SIFS_OFDM, 0x0E0E)?;
    transport.write32(REG_EDCA_BE_PARAM, 0x005E_A42B)?;
    transport.write32(REG_EDCA_BK_PARAM, 0x0000_A44F)?;
    transport.write32(REG_EDCA_VI_PARAM, 0x005E_4322)?;
    transport.write32(REG_EDCA_VO_PARAM, 0x002F_3222)?;
    transport.write8(REG_USTIME_TSF, 0x50)?;
    transport.write8(REG_USTIME_EDCA, 0x50)?;

    transport.write16(REG_FWHW_TXQ_CTRL, 0x1F80)?;
    transport.write32(REG_FAST_EDCA_CTRL, 0x0308_7777)?;
    transport.write8(REG_ACKTO, 0x80)?;
    transport.write8(REG_BCN_CTRL0, 0x10)?;
    transport.write8(REG_BCN_CTRL1, 0x10)?;
    transport.write16(REG_TBTT_PROHIBIT, 0x6404)?;
    transport.write8(REG_BCNDMATIM, 0x02)?;
    transport.write16(REG_BCNTCFG, 0x660F)?;
    transport.write8(REG_BCN_MAX_ERR, 0xFF)?;
    transport.write32(REG_AGGLEN_LMT, 0x9999_7631)?;
    transport.write8(REG_AGGR_BREAK_TIME, 0x16)?;
    transport.write16(REG_SECCFG, 0x0000)?;
    transport.write8(REG_HWSEQ_CTRL, 0xFF)?;
    transport.write32(REG_BAR_MODE_CTRL, 0x0201_FFFF)?;
    transport.write8(REG_NAV_UPPER, 0)?;
    setbits_u8(transport, REG_GPIO_MUXCFG, GPIO_MUXCFG_ENBT, 0)?;

    for i in 0..8u32 {
        transport.write8(REG_DARFRC + i, (i + 1) as u8)?;
        transport.write8(REG_RARFRC + i, (i + 1) as u8)?;
    }

    // Enable MAC TX and RX engines after FIFO boundaries are programmed.
    setbits_u16(transport, REG_CR, 0, CR_MACTXEN | CR_MACRXEN)?;
    Ok(())
}

/// Reads a 20-bit RTL8821A Path A RF (6052) register (`r12a_c_cut_rf_read`).
pub fn rf_read_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T, rf_addr: u8) -> Result<u32> {
    let pi_mode = (transport.read32(REG_BB_HSSI_PARAM1_A)? & BB_HSSI_PARAM1_PI) != 0;
    setbits_u32(transport, REG_BB_HSSI_PARAM2, 0x0000_00FF, rf_addr as u32)?;
    hw_delay_us(transport, 20);
    let rb_reg = if pi_mode {
        REG_BB_HSPI_READBACK_A
    } else {
        REG_BB_LSSI_READBACK_A
    };
    Ok(transport.read32(rb_reg)? & 0x000F_FFFF)
}

/// Writes a 20-bit RTL8821A Path A RF (6052) register (`r12a_rf_write`).
pub fn rf_write_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    rf_addr: u8,
    value: u32,
) -> Result<()> {
    let encoded = (((rf_addr as u32) << 20) & 0x0FF0_0000) | (value & 0x000F_FFFF);
    transport.write32(REG_BB_LSSI_PARAM_A, encoded)
}

fn rf_setbits<T: RegProxyTransport + ?Sized>(
    transport: &T,
    rf_addr: u8,
    clear: u32,
    set: u32,
) -> Result<()> {
    let cur = rf_read_rtl8821ae(transport, rf_addr)?;
    rf_write_rtl8821ae(transport, rf_addr, (cur & !clear) | set)
}

/// Initializes RTL8821AE Baseband, AGC, crystal calibration, RF Path A (6052), and antenna mux
/// (`r12a_init_bb` + `r12a_init_rf` + `r12a_init_antsel`).
pub fn init_bb_and_rf_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    board: &Rtl8821aeBoardConfig,
) -> Result<()> {
    // Release BB and RF blocks from reset.
    setbits_u16(
        transport,
        REG_SYS_FUNC_EN,
        0,
        SYS_FUNC_EN_USBA | SYS_FUNC_EN_BBRSTB | SYS_FUNC_EN_BB_GLB_RST,
    )?;
    let rf_on = RF_CTRL_EN | RF_CTRL_RSTB | RF_CTRL_SDMRSTB;
    transport.write8(REG_RF_CTRL, rf_on)?;
    transport.write8(REG_RF_B_CTRL, rf_on)?;

    // Write 172-entry BB table via batched MMIO writes.
    let mut batch = Vec::with_capacity(REGPROXY_MAX_BATCH_OPS);
    for &(reg, val) in RTL8821A_BB_INIT {
        batch.push(RegProxyBatchOp::write32(reg as u32, val));
        if batch.len() >= REGPROXY_MAX_BATCH_OPS {
            flush_batch(transport, &mut batch)?;
        }
    }
    flush_batch(transport, &mut batch)?;

    // Write board-matched 128-entry AGC table to `0x081C`.
    for seg in select_agc_tables(board) {
        for &val in seg {
            batch.push(RegProxyBatchOp::write32(REG_BB_AGC_TABLE_WRITE, val));
            if batch.len() >= REGPROXY_MAX_BATCH_OPS {
                flush_batch(transport, &mut batch)?;
            }
        }
    }
    flush_batch(transport, &mut batch)?;

    // Initialize Path A initial gain and program crystal calibration (`r21a_crystalcap_write`).
    transport.write32(REG_BB_INITIAL_GAIN_A, 0x22)?;
    hw_delay_us(transport, 1);
    transport.write32(REG_BB_INITIAL_GAIN_A, 0x20)?;
    hw_delay_us(transport, 1);

    let xtal = (board.crystal_cap & 0x3F) as u32;
    let packed_xtal = xtal | (xtal << 6);
    setbits_u32(
        transport,
        REG_MAC_PHY_CTRL,
        R21A_MAC_PHY_CRYSTALCAP_MASK,
        (packed_xtal << R21A_MAC_PHY_CRYSTALCAP_SHIFT) & R21A_MAC_PHY_CRYSTALCAP_MASK,
    )?;

    // Program RF Path A (6052) register segments, flushing before delay pseudo-registers (> 0xF8).
    for seg in select_rf_tables(board) {
        for &(rf_addr, val) in seg {
            if rf_addr > 0xF8 {
                flush_batch(transport, &mut batch)?;
                hw_delay_us(transport, val as u64);
                continue;
            }
            let encoded = (((rf_addr as u32) << 20) & 0x0FF0_0000) | (val & 0x000F_FFFF);
            batch.push(RegProxyBatchOp::write32(REG_BB_LSSI_PARAM_A, encoded));
            if batch.len() >= REGPROXY_MAX_BATCH_OPS {
                flush_batch(transport, &mut batch)?;
            }
        }
    }
    flush_batch(transport, &mut batch)?;

    // Configure default antenna select (`r12a_init_antsel`).
    transport.write8(REG_LEDCFG2, 0x82)?;
    setbits_u32(transport, REG_BB_FPGA0_RFPARAM0, 0, 0x2000)?;
    Ok(())
}

fn bypass_ext_lna_2ghz<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<()> {
    setbits_u32(transport, REG_BB_RFE_INV_A, 0x0050_0000, 0)?;
    setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0, 0x0707)?;
    Ok(())
}

fn set_band_2ghz<T: RegProxyTransport + ?Sized>(
    transport: &T,
    board: &Rtl8821aeBoardConfig,
) -> Result<()> {
    setbits_u32(
        transport,
        REG_BB_OFDMCCK_EN,
        0,
        BB_OFDMCCK_EN_CCK | BB_OFDMCCK_EN_OFDM,
    )?;
    setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0x0000_F0F0, 0x0000_7070)?;

    if board.ext_lna_2g {
        setbits_u32(transport, REG_BB_RFE_INV_A, 0x0040_0000, 0x0010_0000)?;
        setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0x0000_0505, 0x0000_0202)?;
    } else {
        bypass_ext_lna_2ghz(transport)?;
    }

    // Select 2.4 GHz AGC table and 0 dB default BB swing.
    setbits_u32(transport, REG_BB_TX_SCALE_A, 0x0000_0F00, 0)?;
    setbits_u32(transport, REG_BB_TX_SCALE_A, 0xFFE0_0000, 0x200 << 21)?;
    setbits_u32(transport, REG_BB_TX_SCALE_B, 0xFFE0_0000, 0x200 << 21)?;
    setbits_u32(transport, REG_BB_TX_PATH, 0x0000_00F0, 0x0000_0010)?;
    setbits_u32(transport, REG_BB_CCK_RX_PATH, 0x0F00_0000, 0x0100_0000)?;
    setbits_u32(
        transport,
        REG_RRSR,
        RRSR_RATE_BITMAP_MASK,
        RRSR_RATE_MASK_2GHZ,
    )?;
    transport.write8(REG_CCK_CHECK, 0)?;
    Ok(())
}

fn set_band_5ghz<T: RegProxyTransport + ?Sized>(
    transport: &T,
    board: &Rtl8821aeBoardConfig,
) -> Result<()> {
    setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0x0000_F0F0, 0x0000_5040)?;
    if board.ext_lna_2g {
        bypass_ext_lna_2ghz(transport)?;
    }

    transport.write8(REG_CCK_CHECK, CCK_CHECK_5GHZ)?;
    for _ in 0..100 {
        if (transport.read16(REG_TXPKT_EMPTY)? & 0x0030) == 0x0030 {
            break;
        }
        hw_delay_us(transport, 25);
    }

    // Enable OFDM only on 5 GHz, select 5 GHz AGC table, and 0 dB BB swing.
    setbits_u32(
        transport,
        REG_BB_OFDMCCK_EN,
        BB_OFDMCCK_EN_CCK,
        BB_OFDMCCK_EN_OFDM,
    )?;
    setbits_u32(transport, REG_BB_TX_SCALE_A, 0x0000_0F00, 0x0000_0100)?;
    setbits_u32(transport, REG_BB_TX_SCALE_A, 0xFFE0_0000, 0x200 << 21)?;
    setbits_u32(transport, REG_BB_TX_SCALE_B, 0xFFE0_0000, 0x200 << 21)?;
    setbits_u32(transport, REG_BB_TX_PATH, 0x0000_00F0, 0)?;
    setbits_u32(transport, REG_BB_CCK_RX_PATH, 0, 0x0F00_0000)?;
    setbits_u32(
        transport,
        REG_RRSR,
        RRSR_RATE_BITMAP_MASK,
        RRSR_RATE_MASK_5GHZ,
    )?;
    Ok(())
}

fn write_default_txpower<T: RegProxyTransport + ?Sized>(
    transport: &T,
    is_5ghz: bool,
) -> Result<()> {
    let p = DEFAULT_TXAGC_INDEX as u32;
    let quad = p | (p << 8) | (p << 16) | (p << 24);
    let mut ops = Vec::with_capacity(8);
    if !is_5ghz {
        ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_CCK11_1_A, quad));
    }
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_OFDM18_6_A, quad));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_OFDM54_24_A, quad));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_MCS3_0_A, quad));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_MCS7_4_A, quad));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_NSS1_3_0_A, quad));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_NSS1_7_4_A, quad));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_NSS2_1_1_8_A, quad));
    transport.batch_reg(&mut ops)
}

/// Tunes RTL8821AE MAC, Baseband, and RF Path A (6052) to `channel` and `bw`
/// (supporting 2.4 GHz 20/40 MHz and 5 GHz 20/40/80 MHz, including AWDL ch 6, 44, and 149).
pub fn tune_channel_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    board: &Rtl8821aeBoardConfig,
    channel: u16,
    bw: ChannelBandwidth,
) -> Result<()> {
    let cfg = compute_8852c_channel_config(channel, bw)?;
    let is_5ghz = cfg.center_ch > 14;
    if is_5ghz {
        set_band_5ghz(transport, board)?;
    } else {
        set_band_2ghz(transport, board)?;
    }

    let center = cfg.center_ch;
    let fc_area = match center {
        36..=48 => 0x0928_0000,
        50..=64 => 0x08A6_0000,
        100..=116 => 0x08A4_0000,
        118..=u16::MAX => 0x0824_0000,
        _ => 0x12D4_0000,
    };
    setbits_u32(transport, REG_BB_FC_AREA, 0x1FFE_0000, fc_area)?;

    // Program RF 0x18 band bits [18:16]/[9:8] and center channel [7:0].
    let rf_band = match center {
        36..=64 => 0x10100,
        100..=140 => 0x30100,
        141..=u16::MAX => 0x50100,
        _ => 0x00000,
    };
    rf_setbits(transport, RF_REG_CHNLBW, 0x70300, rf_band)?;
    rf_setbits(transport, RF_REG_CHNLBW, 0x000FF, (center & 0xFF) as u32)?;

    let rf_bw_bits: u32 = match bw {
        ChannelBandwidth::Mhz80 => {
            let ext20 = cfg.txsc20 & 0x0F;
            let ext40 = cfg.txsc40 & 0x0F;
            let txsc = ext20 | (ext40 << 4);
            setbits_u16(transport, REG_WMAC_TRXPTCL_CTL, 0x0180, 0x0100)?;
            transport.write8(REG_DATA_SEC, txsc)?;
            setbits_u32(transport, REG_BB_RFMOD, 0x0030_03C3, 0x0030_0202)?;
            setbits_u32(transport, REG_BB_ADC_BUF_CLK, 0, 0x4000_0000)?;
            setbits_u32(
                transport,
                REG_BB_RFMOD,
                BB_RFMOD_EXT_CHAN_MASK,
                ((ext20 as u32) << BB_RFMOD_EXT_CHAN_SHIFT) & BB_RFMOD_EXT_CHAN_MASK,
            )?;
            setbits_u32(
                transport,
                REG_BB_CCA_ON_SEC,
                BB_CCA_ON_SEC_EXT_MASK,
                ((ext20 as u32) << BB_CCA_ON_SEC_EXT_SHIFT) & BB_CCA_ON_SEC_EXT_MASK,
            )?;
            let peak_th = if (transport.read8(0x0837)? & 0x04) != 0 {
                0x0140_0000
            } else {
                0x01C0_0000
            };
            setbits_u32(transport, REG_BB_L1_PEAK_TH, 0x03C0_0000, peak_th)?;
            0x000
        }
        ChannelBandwidth::Mhz40 => {
            let ext20 = cfg.txsc20 & 0x0F;
            setbits_u16(transport, REG_WMAC_TRXPTCL_CTL, 0x0100, 0x0080)?;
            transport.write8(REG_DATA_SEC, ext20)?;
            setbits_u32(transport, REG_BB_RFMOD, 0x0030_03C3, 0x0030_0201)?;
            setbits_u32(transport, REG_BB_ADC_BUF_CLK, 0x4000_0000, 0)?;
            setbits_u32(
                transport,
                REG_BB_RFMOD,
                BB_RFMOD_EXT_CHAN_MASK,
                ((ext20 as u32) << BB_RFMOD_EXT_CHAN_SHIFT) & BB_RFMOD_EXT_CHAN_MASK,
            )?;
            setbits_u32(
                transport,
                REG_BB_CCA_ON_SEC,
                BB_CCA_ON_SEC_EXT_MASK,
                ((ext20 as u32) << BB_CCA_ON_SEC_EXT_SHIFT) & BB_CCA_ON_SEC_EXT_MASK,
            )?;
            let peak_th = if (transport.read8(0x0837)? & 0x04) != 0 {
                0x0180_0000
            } else {
                0x0200_0000
            };
            setbits_u32(transport, REG_BB_L1_PEAK_TH, 0x03C0_0000, peak_th)?;
            if !is_5ghz {
                if ext20 == 2 {
                    setbits_u32(transport, REG_BB_CCK0_SYSTEM, 0x10, 0)?;
                } else {
                    setbits_u32(transport, REG_BB_CCK0_SYSTEM, 0, 0x10)?;
                }
            }
            0x400
        }
        ChannelBandwidth::Mhz20 => {
            setbits_u16(transport, REG_WMAC_TRXPTCL_CTL, 0x0180, 0)?;
            transport.write8(REG_DATA_SEC, 0x00)?;
            setbits_u32(transport, REG_BB_RFMOD, 0x0030_03C3, 0x0030_0200)?;
            setbits_u32(transport, REG_BB_ADC_BUF_CLK, 0x4000_0000, 0)?;
            setbits_u32(transport, REG_BB_L1_PEAK_TH, 0x03C0_0000, 0x0200_0000)?;
            0xC00
        }
    };

    rf_setbits(transport, RF_REG_CHNLBW, 0x00C00, rf_bw_bits)?;
    write_default_txpower(transport, is_5ghz)?;
    Ok(())
}

/// Runs a bounded Path A RF LC tank calibration (`r12a_lc_calib`).
pub fn run_lc_calib_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<()> {
    let saved_txpause = transport.read8(REG_TXPAUSE)?;
    transport.write8(REG_TXPAUSE, 0xFF)?;

    let saved_rf_ac = rf_read_rtl8821ae(transport, RF_REG_AC)?;
    // Place RF Path A into standby mode (`mode = 1 << 16`).
    rf_write_rtl8821ae(transport, RF_REG_AC, (saved_rf_ac & !0x70000) | 0x10000)?;

    let saved_lck = rf_read_rtl8821ae(transport, RF_REG_LCK)?;
    rf_write_rtl8821ae(transport, RF_REG_LCK, saved_lck | RF_LCK_MODE)?;

    let chnlbw = rf_read_rtl8821ae(transport, RF_REG_CHNLBW)?;
    rf_write_rtl8821ae(transport, RF_REG_CHNLBW, chnlbw | RF_CHNLBW_LCSTART)?;
    hw_delay_us(transport, 100_000);

    rf_write_rtl8821ae(transport, RF_REG_LCK, saved_lck)?;
    rf_write_rtl8821ae(transport, RF_REG_AC, saved_rf_ac)?;
    transport.write8(REG_TXPAUSE, saved_txpause)?;
    Ok(())
}

/// Powers down RTL8821AE cleanly (`r21a_power_off`) after halting PCIe DMA queues.
pub fn power_off_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<()> {
    // Mask interrupts and halt PCIe DMA queues first.
    let _ = transport.write32(REG_HIMR0, 0);
    let _ = transport.write32(REG_HIMR1, 0);
    let _ = transport.write8(REG_PCIE_CTRL_REG + 1, 0xFF);
    let _ = transport.write8(REG_CR, 0);

    // Block all MAC TX queues and wait briefly for scheduler drain.
    let _ = transport.write8(REG_TXPAUSE, 0xFF);
    for _ in 0..10 {
        if transport.read32(REG_SCH_TXCMD).unwrap_or(0) == 0 {
            break;
        }
        hw_delay_us(transport, 5_000);
    }

    // Gate BB clocks and reset BB.
    let _ = setbits_u8(transport, REG_SYS_FUNC_EN, SYS_FUNC_EN_BBRSTB as u8, 0);
    hw_delay_us(transport, 1);
    let _ = setbits_u8(transport, REG_SYS_FUNC_EN, SYS_FUNC_EN_BB_GLB_RST as u8, 0);

    // Reset MAC TRX and respond TXOK to scheduler.
    let _ = transport.write8(REG_CR, (CR_HCI_TXDMA_EN | CR_HCI_RXDMA_EN) as u8);
    let _ = setbits_u8(transport, REG_CR + 1, (CR_ENSEC >> 8) as u8, 0);
    let _ = setbits_u8(transport, REG_DUAL_TSF_RST, 0, DUAL_TSF_RST_TXOK);

    // Reset 8051 MCU if firmware was running in RAM.
    if (transport.read8(REG_MCUFWDL).unwrap_or(0) & (MCUFWDL_RAM_DL_SEL as u8)) != 0 {
        let _ = fw_reset_rtl8821ae(transport);
    }
    let _ = setbits_u8(
        transport,
        REG_SYS_FUNC_EN + 1,
        (SYS_FUNC_EN_CPUEN >> 8) as u8,
        0,
    );
    let _ = transport.write8(REG_MCUFWDL, 0);

    // Turn off RF, restore GPIO/LED, and request HW state-machine MAC power-off.
    let _ = transport.write8(REG_RF_CTRL, 0);
    let _ = setbits_u8(transport, REG_LEDCFG3, 0x01, 0);
    let _ = setbits_u8(transport, REG_GPIO_INTM + 1, 0x02, 0);
    let _ = setbits_u8(
        transport,
        REG_APS_FSMCO + 2,
        0,
        (APS_FSMCO_RDY_MACON >> 16) as u8,
    );
    let _ = setbits_u8(
        transport,
        REG_APS_FSMCO + 1,
        0,
        (APS_FSMCO_APFM_OFF >> 8) as u8,
    );
    for _ in 0..10 {
        if (transport.read16(REG_APS_FSMCO).unwrap_or(0) & (APS_FSMCO_APFM_OFF as u16)) == 0 {
            break;
        }
        hw_delay_us(transport, 5_000);
    }

    let _ = setbits_u8(transport, REG_SYS_ISO_CTRL, 0, SYS_ISO_CTRL_IP2MAC);
    let _ = setbits_u8(transport, REG_LDOA15_CTRL, LDOA15_CTRL_EN, 0);
    let _ = setbits_u8(
        transport,
        REG_APS_FSMCO + 1,
        (APS_FSMCO_AFSM_PCIE >> 8) as u8,
        (APS_FSMCO_AFSM_HSUS >> 8) as u8,
    );
    let _ = setbits_u8(transport, REG_GPIO_INTM + 2, 0, 0x01);
    Ok(())
}
