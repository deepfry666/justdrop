// SPDX-License-Identifier: BSD-2-Clause
//! Realtek **RTL8821AE (`10EC:8821`)** Phase 2 hardware bring-up: power sequencing,
//! 8051 MCU firmware MMIO upload, MAC/LLT/FIFO/EDCA init, BB/AGC/RF Path A (6052) programming,
//! RFE antenna switch configuration, eFuse-driven TXAGC power programming, 2.4 GHz / 5 GHz
//! (20/40/80 MHz) channel tuning, Path A IQK / LC calibration, and 64-bit hardware TSF access.
//!
//! All register sequences are derived exclusively from the permissive BSD-2-Clause/ISC
//! FreeBSD `sys/dev/rtwn/` driver (`r21a_init.c`, `r21a_fw.c`, `r21a_chan.c`, `r21a_calib.c`,
//! `r21a_rom.c`, `r12a_init.c`, `r12a_rf.c`, `r12a_chan.c`, `r12a_calib.c`, `r12a_fw.c`,
//! `r88e_fw.c`, `if_rtwn_fw.c`, `if_rtwn_rx.c`, `r92c_llt.c`, `r92ce_init.c`, `r21a_pci_attach.c`).

use crate::abi::{REGPROXY_MAX_BATCH_OPS, RegProxyBatchOp};
use crate::error::{PcieRadioError, Result};
use crate::regproxy::RegProxyTransport;
use crate::rtl8821ae_efuse::{Rtl8821aeChannelTxPower, Rtl8821aeEfuse, Rtl8821aeTxPowerCal};
use crate::rtl8821ae_regs::{
    APS_FSMCO_AFSM_HSUS, APS_FSMCO_AFSM_PCIE, APS_FSMCO_APDM_HPDN, APS_FSMCO_APFM_OFF,
    APS_FSMCO_APFM_ONMAC, APS_FSMCO_APFM_RSM, APS_FSMCO_RDY_MACON, APS_FSMCO_SUS_HOST,
    BB_CCA_ON_SEC_EXT_MASK, BB_CCA_ON_SEC_EXT_SHIFT, BB_HSSI_PARAM1_PI, BB_OFDMCCK_EN_CCK,
    BB_OFDMCCK_EN_OFDM, BB_PAGE_C1_SELECT, BB_RFMOD_EXT_CHAN_MASK, BB_RFMOD_EXT_CHAN_SHIFT,
    BCN_CTRL_EN_BCN, CCK_CHECK_5GHZ, CR_CALTMR_EN, CR_ENSEC, CR_HCI_RXDMA_EN, CR_HCI_TXDMA_EN,
    CR_MACRXEN, CR_MACTXEN, CR_PROTOCOL_EN, CR_RXDMA_EN, CR_SCHEDULE_EN, CR_TXDMA_EN,
    DUAL_TSF_RST_TXOK, GPIO_MUXCFG_ENBT, LDOA15_CTRL_EN, LLT_INIT_OP_MASK, LLT_INIT_OP_WRITE,
    MCUFWDL_CHKSUM_RPT, MCUFWDL_EN, MCUFWDL_PAGE_MASK, MCUFWDL_PAGE_SHIFT, MCUFWDL_RAM_DL_SEL,
    MCUFWDL_RDY, MCUFWDL_ROM_DLEN, MCUFWDL_WINTINI_RDY, MULTI_BT_FUNC_EN, R12A_CMD_IQ_CALIBRATE,
    R12A_PUBQ_NPAGES, R12A_RX_DMA_BUFFER_SIZE, R12A_TXPKTBUF_COUNT, R21A_BCNQ0_BOUNDARY,
    R21A_MAC_PHY_CRYSTALCAP_MASK, R21A_MAC_PHY_CRYSTALCAP_SHIFT, R21A_TX_PAGE_COUNT,
    R21AE_PCIE_QMAP, R21AE_PCIE_TCR, R21AE_PHY_STATUS_BYTES, REG_ACKTO, REG_AFE_MISC,
    REG_AGGLEN_LMT, REG_AGGR_BREAK_TIME, REG_APS_FSMCO, REG_BAR_MODE_CTRL, REG_BB_ADC_BUF_CLK,
    REG_BB_AFE_POWER_0_A, REG_BB_AFE_POWER_1_A, REG_BB_AFE_POWER_2_A, REG_BB_AFE_POWER_3_A,
    REG_BB_AGC_TABLE_WRITE, REG_BB_ANTSEL_SW, REG_BB_CCA_ON_SEC, REG_BB_CCK_RX_PATH,
    REG_BB_CCK0_SYSTEM, REG_BB_FC_AREA, REG_BB_FPGA0_RFPARAM0, REG_BB_FPGA1_TXINFO,
    REG_BB_HSPI_READBACK_A, REG_BB_HSSI_PARAM1_A, REG_BB_HSSI_PARAM2, REG_BB_INITIAL_GAIN_A,
    REG_BB_IQK_CFG_0_A, REG_BB_IQK_CFG_1_A, REG_BB_IQK_MATRIX_0_A, REG_BB_IQK_MATRIX_1_A,
    REG_BB_IQK_MATRIX_2_A, REG_BB_IQK_MATRIX_3_A, REG_BB_IQK_RX_GAIN_A, REG_BB_IQK_TX_GAIN_A,
    REG_BB_L1_PEAK_TH, REG_BB_LSSI_PARAM_A, REG_BB_LSSI_READBACK_A, REG_BB_OFDMCCK_EN,
    REG_BB_PAD_CTRL, REG_BB_PMPD_A, REG_BB_RFE_CTRL_A, REG_BB_RFE_INV_A, REG_BB_RFE_PINMUX_A,
    REG_BB_RFMOD, REG_BB_SINGLETONE_CONT_TX, REG_BB_SLEEP_NAV_A, REG_BB_TX_PATH,
    REG_BB_TX_PWR_TRAINING_A, REG_BB_TX_SCALE_A, REG_BB_TX_SCALE_B, REG_BB_TXAGC_CCK11_1_A,
    REG_BB_TXAGC_MCS3_0_A, REG_BB_TXAGC_MCS7_4_A, REG_BB_TXAGC_NSS1_3_0_A, REG_BB_TXAGC_NSS1_7_4_A,
    REG_BB_TXAGC_NSS2_1_1_8_A, REG_BB_TXAGC_OFDM18_6_A, REG_BB_TXAGC_OFDM54_24_A,
    REG_BB_TXAGC_TABLE_SELECT, REG_BCN_CTRL0, REG_BCN_CTRL1, REG_BCN_MAX_ERR, REG_BCNDMATIM,
    REG_BCNTCFG, REG_CCK_CHECK, REG_CR, REG_DARFRC, REG_DATA_SEC, REG_DUAL_TSF_RST,
    REG_DWBCN1_CTRL, REG_EDCA_BE_PARAM, REG_EDCA_BK_PARAM, REG_EDCA_VI_PARAM, REG_EDCA_VO_PARAM,
    REG_FAST_EDCA_CTRL, REG_FW_START_ADDR, REG_FWHW_TXQ_CTRL, REG_GPIO_INTM, REG_GPIO_MUXCFG,
    REG_HIMR0, REG_HIMR1, REG_HISR0, REG_HISR1, REG_HMEBOX0, REG_HMETFR, REG_HSIMR, REG_HWSEQ_CTRL,
    REG_INT_MIG, REG_LDO_SWR_CTRL, REG_LDOA15_CTRL, REG_LEDCFG2, REG_LEDCFG3, REG_LLT_INIT,
    REG_MAC_PHY_CTRL, REG_MAC_SPEC_SIFS, REG_MCUFWDL, REG_MCUTST_1, REG_MSR, REG_MULTI_FUNC_CTRL,
    REG_NAV_UPPER, REG_PBP, REG_PCIE_CTRL_REG, REG_RARFRC, REG_RF_B_CTRL, REG_RF_CTRL, REG_RL,
    REG_RQPN, REG_RQPN_NPQ, REG_RRSR, REG_RSV_CTRL, REG_RX_DRVINFO_SZ, REG_SCH_TXCMD, REG_SECCFG,
    REG_SIFS_CCK, REG_SIFS_OFDM, REG_SPEC_SIFS, REG_SYS_CFG, REG_SYS_FUNC_EN, REG_SYS_ISO_CTRL,
    REG_TBTT_PROHIBIT, REG_TCR, REG_TDECTRL, REG_TRXDMA_CTRL, REG_TRXFF_BNDY, REG_TSFTR,
    REG_TSFTR_HI, REG_TX_PTCL_CTRL, REG_TXPAUSE, REG_TXPKT_EMPTY, REG_TXPKTBUF_BCNQ_BDNY,
    REG_TXPKTBUF_BCNQ1_BDNY, REG_TXPKTBUF_MGQ_BDNY, REG_TXPKTBUF_WMAC_LBK_BF_HD, REG_USTIME_EDCA,
    REG_USTIME_TSF, REG_WMAC_TRXPTCL_CTL, RF_CHNLBW_LCSTART, RF_CTRL_EN, RF_CTRL_RSTB,
    RF_CTRL_SDMRSTB, RF_LCK_MODE, RF_REG_CHNLBW, RF_REG_LCK, RFE_PINMUX_LNA_MASK,
    RFE_PINMUX_PA_A_MASK, RQPN_LD, RRSR_RATE_BITMAP_MASK, RRSR_RATE_MASK_2GHZ, RRSR_RATE_MASK_5GHZ,
    RTL8821AE_FW_HEADER_SIZE, RTL8821AE_FW_PAGE_SIZE, RTL8821AE_FW_SIGNATURE_PREFIX,
    RTL8821AE_MAX_FW_SIZE, SYS_CFG_TRP_BT_EN, SYS_FUNC_EN_BB_GLB_RST, SYS_FUNC_EN_BBRSTB,
    SYS_FUNC_EN_CPUEN, SYS_FUNC_EN_USBA, SYS_ISO_CTRL_IP2MAC, TX_QUEUE_AC, TX_QUEUE_ALL,
    TX_QUEUE_HIGH, TX_QUEUE_MGT,
};
use crate::rtl8821ae_tables::{
    RTL8821A_BB_INIT, RTL8821A_MAC_INIT, Rtl8821aeBoardConfig, select_agc_tables, select_rf_tables,
};
use crate::rtw89_pci::compute_8852c_channel_config;
use justdrop_radio_proto::ChannelBandwidth;
use std::thread;
use std::time::Duration;

/// MAC/BB registers saved and restored around Path A IQK (`r21a_priv.h:r21a_iq_bb_regs`).
const IQK_BB_REGS: [u32; 8] = [
    REG_TX_PTCL_CTRL,
    REG_BCN_CTRL0,
    REG_BB_OFDMCCK_EN,
    REG_BB_CCK_RX_PATH,
    REG_BB_FPGA1_TXINFO,
    REG_BB_HSSI_PARAM1_A,
    REG_BB_CCA_ON_SEC,
    REG_BB_TXAGC_TABLE_SELECT,
];

/// Path A AFE registers saved and restored around IQK (`r21a_priv.h:r21a_iq_afe_regs`).
const IQK_AFE_REGS: [u32; 4] = [
    REG_BB_AFE_POWER_0_A,
    REG_BB_AFE_POWER_1_A,
    REG_BB_AFE_POWER_2_A,
    REG_BB_AFE_POWER_3_A,
];

/// Path A RF (6052) registers saved and restored around IQK (`r21a_priv.h:r21a_iq_rf_regs`).
const IQK_RF_REGS: [u8; 3] = [0x65, 0x8F, 0x00];

/// Maximum bounded iterations polling `REG_SCH_TXCMD` before IQK safely aborts.
const IQK_TX_DRAIN_POLL_LIMIT: usize = 10;

/// Maximum bounded iterations polling `REG_HMETFR` when issuing an 8051 H2C mailbox command.
const H2C_MAILBOX_POLL_LIMIT: usize = 100;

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
    // Matches FreeBSD `r12a_rom_image.h`: `R21A_ROM_IS_PA_EXT_2GHZ = 0x10`,
    // `R21A_ROM_IS_PA_EXT_5GHZ = 0x01`.
    Ok(Rtl8821aeBoardConfig {
        ext_pa_2g: (pa & 0x10) != 0,
        ext_pa_5g: (pa & 0x01) != 0,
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

    // Keep all PCIe DMA queues paused across MAC power-on before enabling HCI DMA in `REG_CR`,
    // preventing live hardware from DMA'ing against unprogrammed `REG_RX_DESA = 0` before `start()`.
    transport.write8(REG_PCIE_CTRL_REG + 1, 0xFF)?;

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

fn llt_write_entry<T: RegProxyTransport + ?Sized>(transport: &T, addr: u8, data: u8) -> Result<()> {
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

    // Keep PCIe DMA queues paused until `start()` programs valid 32-bit ring base addresses.
    transport.write8(REG_PCIE_CTRL_REG + 1, 0xFF)?;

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

/// Resolves the effective RFE type index (`0..=63`) from `board.rfe_option` and external PA/LNA
/// flags, matching FreeBSD `sys/dev/rtwn/rtl8812a/r12a_rom.c:r12a_parse_rom`.
pub const fn resolve_rfe_type_rtl8821ae(board: &Rtl8821aeBoardConfig) -> u8 {
    if (board.rfe_option & 0x80) != 0 {
        if board.ext_lna_5g {
            if board.ext_pa_5g {
                if board.ext_pa_2g && board.ext_lna_2g {
                    3
                } else {
                    0
                }
            } else {
                2
            }
        } else {
            4
        }
    } else {
        let rfe = board.rfe_option & 0x3F;
        if rfe == 4 && board.ext_pa_2g && board.ext_lna_2g && board.ext_pa_5g && board.ext_lna_5g {
            0
        } else {
            rfe
        }
    }
}

/// Programs RTL8821AE RF Front-End (RFE) antenna switch pinmux, DPDT/LED control, and BT-combo
/// GPIO routing according to `board`, derived strictly from FreeBSD `r21a_init.c`, `r12a_init.c`,
/// `r21a_priv.h`, and `r12a_chan.c`.
///
/// Returns the resolved RFE type index (`0..=63`).
pub fn set_rfe_type_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    board: &Rtl8821aeBoardConfig,
) -> Result<u8> {
    let rfe_type = resolve_rfe_type_rtl8821ae(board);

    // Ensure DPDT_SEL_P, PAPE_G/PAPE_A, and LNAON are routed from WL BB (`r21a_power_on`).
    setbits_u8(transport, REG_LEDCFG3, 0, 0x01)?;
    setbits_u8(transport, REG_BB_PAD_CTRL + 3, 0, 0x30)?;
    // Configure antenna-select DPDT mux (`r12a_init_antsel`).
    transport.write8(REG_LEDCFG2, 0x82)?;
    setbits_u32(transport, REG_BB_FPGA0_RFPARAM0, 0, 0x2000)?;
    // Enable BT GPIO mux on BT-combo modules; keep exclusive WL ownership on non-BT boards.
    if board.bt_coex {
        setbits_u8(transport, REG_GPIO_MUXCFG, 0, GPIO_MUXCFG_ENBT)?;
    } else {
        setbits_u8(transport, REG_GPIO_MUXCFG, GPIO_MUXCFG_ENBT, 0)?;
    }

    // Select BB Page C before writing Path A RFE control/pinmux/inversion registers.
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, BB_PAGE_C1_SELECT, 0)?;
    transport.write32(REG_BB_RFE_CTRL_A, 0x0050_8240)?;

    match rfe_type {
        0 => {
            transport.write32(REG_BB_RFE_PINMUX_A, 0x7777_5747)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x0150_0000, 0)?;
        }
        1 => {
            transport.write32(REG_BB_RFE_PINMUX_A, 0x7777_5747)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x3FF0_0000, 0)?;
        }
        3 => {
            transport.write32(REG_BB_RFE_PINMUX_A, 0x5433_7770)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x3FF0_0000, 0x0100_0000)?;
            setbits_u32(transport, REG_BB_ANTSEL_SW, 0x0303, 0x0001)?;
        }
        4 => {
            transport.write32(REG_BB_RFE_PINMUX_A, 0x7777_5747)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x3FF0_0000, 0x1000_0000)?;
        }
        5 => {
            transport.write32(REG_BB_RFE_PINMUX_A, 0x7777_5747)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x0100_0000, 0)?;
        }
        _ => {
            // Default RTL8821A (`r21a_priv.h` baseline, e.g., rfe_option = 2).
            transport.write32(REG_BB_RFE_PINMUX_A, 0x7777_5747)?;
            transport.write32(REG_BB_RFE_INV_A, 0x1000_0077)?;
        }
    }

    Ok(rfe_type)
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
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, BB_PAGE_C1_SELECT, 0)?;
    setbits_u32(
        transport,
        REG_BB_OFDMCCK_EN,
        0,
        BB_OFDMCCK_EN_CCK | BB_OFDMCCK_EN_OFDM,
    )?;

    // Apply RFE-type-specific upper switch routing (`r12a_chan.c`) while preserving RTL8821A
    // Path A 2.4 GHz PA/LNA pinmux semantics (`r21a_chan.c:r21a_set_band_2ghz`).
    match resolve_rfe_type_rtl8821ae(board) {
        3 => {
            setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0xFFFF_0000, 0x5433_0000)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x0100_0000, 0x0100_0000)?;
            setbits_u32(transport, REG_BB_ANTSEL_SW, 0x0303, 0x0001)?;
        }
        5 => {
            transport.write8(REG_BB_RFE_PINMUX_A + 2, 0x77)?;
            setbits_u8(transport, REG_BB_RFE_INV_A + 3, 0x01, 0)?;
        }
        0 | 1 | 2 | 4 => {
            setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0xFFFF_0000, 0x7777_0000)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x0100_0000, 0)?;
        }
        _ => {}
    }

    // Turn off 5 GHz PA and LNA pins (`r21a_set_band_2ghz`).
    setbits_u32(
        transport,
        REG_BB_RFE_PINMUX_A,
        RFE_PINMUX_LNA_MASK | RFE_PINMUX_PA_A_MASK,
        0x0000_7070,
    )?;

    if board.ext_lna_2g {
        setbits_u32(transport, REG_BB_RFE_INV_A, 0x0040_0000, 0x0010_0000)?;
        setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0x0000_0505, 0x0000_0202)?;
    } else {
        bypass_ext_lna_2ghz(transport)?;
    }

    // Select 2.4 GHz AGC table (`0x0C1C[11:8] = 0`).
    setbits_u32(transport, REG_BB_TX_SCALE_A, 0x0000_0F00, 0)?;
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
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, BB_PAGE_C1_SELECT, 0)?;

    // Apply RFE-type-specific upper switch routing (`r12a_chan.c`) before enabling 5 GHz PA/LNA.
    match resolve_rfe_type_rtl8821ae(board) {
        0 | 2 | 4 => {
            setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0xFFFF_0000, 0x7777_0000)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x0100_0000, 0x0100_0000)?;
        }
        1 => {
            setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0xFFFF_0000, 0x7777_0000)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x0100_0000, 0)?;
        }
        3 => {
            setbits_u32(transport, REG_BB_RFE_PINMUX_A, 0xFFFF_0000, 0x5433_0000)?;
            setbits_u32(transport, REG_BB_RFE_INV_A, 0x0100_0000, 0x0100_0000)?;
            setbits_u32(transport, REG_BB_ANTSEL_SW, 0x0303, 0x0001)?;
        }
        5 => {
            transport.write8(REG_BB_RFE_PINMUX_A + 2, 0x33)?;
            setbits_u8(transport, REG_BB_RFE_INV_A + 3, 0, 0x01)?;
        }
        _ => {}
    }

    // Enable 5 GHz PA and LNA pins (`r21a_set_band_5ghz`).
    setbits_u32(
        transport,
        REG_BB_RFE_PINMUX_A,
        RFE_PINMUX_LNA_MASK | RFE_PINMUX_PA_A_MASK,
        0x0000_5040,
    )?;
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

    // Enable OFDM only on 5 GHz and select 5 GHz AGC table (`0x0C1C[11:8] = 1`).
    setbits_u32(
        transport,
        REG_BB_OFDMCCK_EN,
        BB_OFDMCCK_EN_CCK,
        BB_OFDMCCK_EN_OFDM,
    )?;
    setbits_u32(transport, REG_BB_TX_SCALE_A, 0x0000_0F00, 0x0000_0100)?;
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

#[inline]
const fn pack_quad_u8(v: u8) -> u32 {
    let b = v as u32;
    b | (b << 8) | (b << 16) | (b << 24)
}

/// Programs RTL8821AE Path A TXAGC registers (CCK, OFDM, HT MCS0..7, VHT 1SS MCS0..9),
/// TX power training thresholds (`0x0C54`), and baseband TX swing (`0x0C1C`/`0x0E1C`) from the
/// parsed eFuse calibration table `cal` (`r12a_chan.c:r12a_set_txpower`).
pub fn set_txpower_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    cal: &Rtl8821aeTxPowerCal,
    channel: u16,
    bw: ChannelBandwidth,
) -> Result<Rtl8821aeChannelTxPower> {
    let pwr = cal.txpower_for_channel(channel, bw);
    let mut ops = Vec::with_capacity(8);
    if !pwr.is_5ghz {
        let cck_q = pack_quad_u8(pwr.cck);
        ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_CCK11_1_A, cck_q));
    }
    let ofdm_q = pack_quad_u8(pwr.ofdm);
    let ht_q = pack_quad_u8(pwr.ht_mcs);
    let vht_q = pack_quad_u8(pwr.vht_1ss);
    let vht_8_9 = (pwr.vht_1ss as u32) | ((pwr.vht_1ss as u32) << 8);

    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_OFDM18_6_A, ofdm_q));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_OFDM54_24_A, ofdm_q));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_MCS3_0_A, ht_q));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_MCS7_4_A, ht_q));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_NSS1_3_0_A, vht_q));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_NSS1_7_4_A, vht_q));
    ops.push(RegProxyBatchOp::write32(REG_BB_TXAGC_NSS2_1_1_8_A, vht_8_9));
    transport.batch_reg(&mut ops)?;

    // Program Path A TX power training backoff thresholds (`r12a_tx_power_training`).
    let mut level = i32::from(pwr.ht_mcs);
    let mut train = 0u32;
    for (idx, step) in [10i32, 8, 6].into_iter().enumerate() {
        level = (level - step).max(2);
        train |= ((level as u32) & 0xFF) << (idx * 8);
    }
    setbits_u32(transport, REG_BB_TX_PWR_TRAINING_A, 0x00FF_FFFF, train)?;

    // Apply eFuse baseband TX swing (`r12a_set_band` lines 470-490).
    setbits_u32(
        transport,
        REG_BB_TX_SCALE_A,
        0xFFE0_0000,
        u32::from(pwr.bb_swing_a) << 21,
    )?;
    setbits_u32(
        transport,
        REG_BB_TX_SCALE_B,
        0xFFE0_0000,
        u32::from(pwr.bb_swing_b) << 21,
    )?;

    Ok(pwr)
}

/// Tunes RTL8821AE MAC, Baseband, RFE switch, RF Path A (6052), and eFuse TXAGC power tables
/// to `channel` and `bw` (supporting 2.4 GHz 20/40 MHz and 5 GHz 20/40/80 MHz, including AWDL
/// channels 6, 44, and 149).
pub fn tune_channel_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    board: &Rtl8821aeBoardConfig,
    tx_power: &Rtl8821aeTxPowerCal,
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
    set_txpower_rtl8821ae(transport, tx_power, channel, bw)?;
    Ok(())
}

fn run_iq_calib_body<T: RegProxyTransport + ?Sized>(
    transport: &T,
    is_5ghz: bool,
    saved_rf: &[u32; IQK_RF_REGS.len()],
    saved_afe: &[u32; IQK_AFE_REGS.len()],
) -> Result<bool> {
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, BB_PAGE_C1_SELECT, 0)?;
    transport.write8(REG_TXPAUSE, TX_QUEUE_AC | TX_QUEUE_MGT | TX_QUEUE_HIGH)?;

    let mut drained = false;
    for _ in 0..IQK_TX_DRAIN_POLL_LIMIT {
        if transport.read32(REG_SCH_TXCMD)? == 0 {
            drained = true;
            break;
        }
        hw_delay_us(transport, 1_000);
    }
    if !drained {
        tracing::warn!(
            band = if is_5ghz { "5GHz" } else { "2.4GHz" },
            "RTL8821AE IQK skipped: TX scheduler drain timed out; restoring baseline state"
        );
        return Ok(false);
    }

    setbits_u8(transport, REG_BCN_CTRL0, BCN_CTRL_EN_BCN, 0)?;
    setbits_u8(transport, REG_BCN_CTRL1, BCN_CTRL_EN_BCN, 0)?;
    transport.write8(REG_BB_OFDMCCK_EN, 0x00)?;
    setbits_u32(transport, REG_BB_CCA_ON_SEC, 0x0000_0003, 0x0000_000C)?;
    transport.write8(REG_BB_CCK_RX_PATH + 3, 0x0F)?;

    // Restore RF and AFE baselines on Page C before entering Page C1 (`r21a_iq_calib_sw`).
    for (idx, &rf_reg) in IQK_RF_REGS.iter().enumerate() {
        rf_write_rtl8821ae(transport, rf_reg, saved_rf[idx])?;
    }
    for (idx, &reg) in IQK_AFE_REGS.iter().enumerate() {
        transport.write32(reg, saved_afe[idx])?;
    }

    // Select Page C1 and program Path A IQK matrix registers (`r21a_calib.c` lines 107-118).
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, 0, BB_PAGE_C1_SELECT)?;
    let mut c1_ops = [
        RegProxyBatchOp::write32(REG_BB_SLEEP_NAV_A, 0x0000_0000),
        RegProxyBatchOp::write32(REG_BB_PMPD_A, 0x0000_0000),
        RegProxyBatchOp::write32(REG_BB_IQK_MATRIX_0_A, 0x0000_0000),
        RegProxyBatchOp::write32(REG_BB_IQK_MATRIX_1_A, 0x3C00_0000),
        RegProxyBatchOp::write32(REG_BB_IQK_MATRIX_2_A, 0x0000_0080),
        RegProxyBatchOp::write32(REG_BB_IQK_MATRIX_3_A, 0x0000_0000),
        RegProxyBatchOp::write32(REG_BB_IQK_CFG_0_A, 0x2004_0000),
        RegProxyBatchOp::write32(REG_BB_IQK_CFG_1_A, 0x2000_0000),
        RegProxyBatchOp::write32(REG_BB_RFE_CTRL_A, 0x0000_0000),
    ];
    transport.batch_reg(&mut c1_ops)?;

    // Switch back to Page C and ensure clean unity TX/RX IQK gain (`r21a_priv.h`).
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, BB_PAGE_C1_SELECT, 0)?;
    transport.write32(REG_BB_IQK_TX_GAIN_A, 0x0000_0100)?;
    transport.write32(REG_BB_IQK_RX_GAIN_A, 0x0100_0000)?;
    Ok(true)
}

fn restore_iq_calib_regs<T: RegProxyTransport + ?Sized>(
    transport: &T,
    saved_rf: &[u32; IQK_RF_REGS.len()],
    saved_afe: &[u32; IQK_AFE_REGS.len()],
    saved_rfe: u32,
    saved_bb: &[u32; IQK_BB_REGS.len()],
) -> Result<()> {
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, BB_PAGE_C1_SELECT, 0)?;
    for (idx, &rf_reg) in IQK_RF_REGS.iter().enumerate() {
        rf_write_rtl8821ae(transport, rf_reg, saved_rf[idx])?;
    }
    for (idx, &reg) in IQK_AFE_REGS.iter().enumerate() {
        transport.write32(reg, saved_afe[idx])?;
    }
    transport.write32(REG_BB_RFE_CTRL_A, saved_rfe)?;
    for (idx, &reg) in IQK_BB_REGS.iter().enumerate() {
        transport.write32(reg, saved_bb[idx])?;
    }
    Ok(())
}

/// Runs a bounded Path A IQ calibration sequence derived strictly from FreeBSD BSD-2-Clause
/// `sys/dev/rtwn/rtl8821a/r21a_calib.c:r21a_iq_calib_sw` and `r12a_calib.c`.
///
/// Saves all MAC/BB, AFE, RFE, and Path A RF registers on Page C, pauses TX/CCA/RX cleanly with
/// a bounded scheduler drain poll (`REG_SCH_TXCMD`), resets the Page C1 Path A IQK DSP matrix,
/// ensures clean unity Page C TX/RX IQK gain (`0x0C10`/`0x0C14`), and unconditionally restores
/// Page C and all saved registers before returning.
///
/// Returns `Ok(true)` if calibration completed normally, or `Ok(false)` if the bounded TX queue
/// drain poll timed out and calibration safely fell back after restoring registers.
pub fn run_iq_calib_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    is_5ghz: bool,
) -> Result<bool> {
    // 1. Select Page C and snapshot MAC/BB, RFE, AFE, and Path A RF registers.
    setbits_u32(transport, REG_BB_TXAGC_TABLE_SELECT, BB_PAGE_C1_SELECT, 0)?;

    let mut saved_bb = [0u32; IQK_BB_REGS.len()];
    for (idx, &reg) in IQK_BB_REGS.iter().enumerate() {
        saved_bb[idx] = transport.read32(reg)?;
    }
    let saved_rfe = transport.read32(REG_BB_RFE_CTRL_A)?;

    let mut saved_afe = [0u32; IQK_AFE_REGS.len()];
    for (idx, &reg) in IQK_AFE_REGS.iter().enumerate() {
        saved_afe[idx] = transport.read32(reg)?;
    }

    let mut saved_rf = [0u32; IQK_RF_REGS.len()];
    for (idx, &rf_reg) in IQK_RF_REGS.iter().enumerate() {
        saved_rf[idx] = rf_read_rtl8821ae(transport, rf_reg)?;
    }

    // 2. Quiesce MAC/BB and program Page C1 IQK matrix (`r12a_calib.c` + `r21a_calib.c`).
    let step_res = run_iq_calib_body(transport, is_5ghz, &saved_rf, &saved_afe);

    // 3. Always restore Page C, RF, AFE, RFE, and saved MAC/BB registers even on error or timeout.
    let restore = restore_iq_calib_regs(transport, &saved_rf, &saved_afe, saved_rfe, &saved_bb);
    match step_res {
        Ok(ran) => {
            restore?;
            tracing::debug!(
                band = if is_5ghz { "5GHz" } else { "2.4GHz" },
                completed = ran,
                "RTL8821AE Path A IQK finished"
            );
            Ok(ran)
        }
        Err(err) => {
            let _ = restore;
            Err(err)
        }
    }
}

/// Sends an 8051 H2C firmware-assisted IQ calibration command (`R12A_CMD_IQ_CALIBRATE = 0x45`)
/// via `REG_HMETFR` / `REG_HMEBOX(box_idx)` (`r12a_fw.c` + `r88e_fw.c:r88e_fw_cmd`).
///
/// Only supported on RTL8821A firmware revisions advertising FW IQK (`version == 0x16` per
/// `r21a_calib.c:r21a_iq_calib_fw_supported`).
pub fn send_h2c_iq_calib_rtl8821ae<T: RegProxyTransport + ?Sized>(
    transport: &T,
    box_idx: u8,
    channel: u16,
    bw: ChannelBandwidth,
    board: &Rtl8821aeBoardConfig,
) -> Result<bool> {
    let slot = (box_idx & 0x03) as u32;
    let mask = 1u8 << slot;
    let mut ready = false;
    for _ in 0..H2C_MAILBOX_POLL_LIMIT {
        if (transport.read8(REG_HMETFR)? & mask) == 0 {
            ready = true;
            break;
        }
        hw_delay_us(transport, 2_000);
    }
    if !ready {
        return Ok(false);
    }

    let center = compute_8852c_channel_config(channel, bw)
        .map(|c| c.center_ch)
        .unwrap_or(channel);
    let band_bits: u8 = if center > 14 { 0x20 } else { 0x10 };
    let bw_bits: u8 = match bw {
        ChannelBandwidth::Mhz20 => 0x01,
        ChannelBandwidth::Mhz40 => 0x02,
        ChannelBandwidth::Mhz80 => 0x04,
    };
    let ext_pa_lna: u8 = u8::from(board.ext_pa_5g) | (u8::from(board.ext_lna_5g) << 1);
    let word0 = u32::from_le_bytes([
        R12A_CMD_IQ_CALIBRATE,
        (center & 0xFF) as u8,
        band_bits | bw_bits,
        ext_pa_lna,
    ]);
    transport.write32(REG_HMEBOX0 + slot * 4, word0)?;
    Ok(true)
}

/// Reads the full 64-bit RTL8821AE hardware TSF microsecond counter (`REG_TSFTR` / `REG_TSFTR_HI`,
/// `0x0560` / `0x0564`) using a glitch-free `hi -> lo -> hi` double-read loop.
pub fn read_tsf_us_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<u64> {
    let mut hi = transport.read32(REG_TSFTR_HI)?;
    for _ in 0..4 {
        let lo = transport.read32(REG_TSFTR)?;
        let hi2 = transport.read32(REG_TSFTR_HI)?;
        if hi == hi2 {
            return Ok((u64::from(hi) << 32) | u64::from(lo));
        }
        hi = hi2;
    }
    let lo = transport.read32(REG_TSFTR)?;
    Ok((u64::from(hi) << 32) | u64::from(lo))
}

/// Extends a 32-bit RX descriptor `tsf_low` timestamp into a full 64-bit microsecond TSF using
/// the current hardware TSF snapshot (`if_rtwn_rx.c:rtwn_extend_rx_tsf`), handling 32-bit
/// rollover cleanly without underflow.
#[inline]
pub const fn extend_rx_tsf_us(hw_tsf_us: u64, rx_tsf_low: u32) -> u64 {
    let mut hi = hw_tsf_us >> 32;
    let cur_lo = (hw_tsf_us & 0xFFFF_FFFF) as u32;
    if rx_tsf_low > cur_lo && (rx_tsf_low - cur_lo) > 0x8000_0000 {
        hi = hi.saturating_sub(1);
    } else if cur_lo > rx_tsf_low && (cur_lo - rx_tsf_low) > 0x8000_0000 {
        hi = hi.saturating_add(1);
    }
    (hi << 32) | (rx_tsf_low as u64)
}

/// Runs a bounded Path A RF LC tank calibration (`r12a_calib.c:r12a_lc_calib`).
///
/// Note: FreeBSD `r21a_pci_attach.c` sets `sc_lc_calib = rtwn_nop_softc` on RTL8821AE because
/// `init_bb_and_rf_rtl8821ae` already executes RTL8821A's RF-table LCK sequence in
/// `RTL8821A_RF_SEG5` (`0xB4 = 0x1214C`, `0x18 = 0x1F12A`, 100 ms delay, `0x18 = 0x1712A`).
/// [`crate::Rtl8821aePcieDriver::init_and_load_firmware`] therefore skips invoking this helper
/// automatically; callers invoking it explicitly get the full `r12a_lc_calib` sequence with
/// guaranteed restoration of `RF_REG_CHNLBW` (clearing `RF_CHNLBW_LCSTART`).
pub fn run_lc_calib_rtl8821ae<T: RegProxyTransport + ?Sized>(transport: &T) -> Result<()> {
    let txmode = transport.read8(REG_BB_SINGLETONE_CONT_TX + 2)?;
    let cont_tx = (txmode & 0x07) != 0;
    let saved_txpause = if cont_tx {
        0
    } else {
        let prev = transport.read8(REG_TXPAUSE)?;
        transport.write8(REG_TXPAUSE, TX_QUEUE_ALL)?;
        prev
    };

    // Enter LCK mode (`r12a_calib.c`: set `R12A_RF_LCK_MODE` on RF `0xB4`, no RF `0x00` standby).
    let saved_lck = rf_read_rtl8821ae(transport, RF_REG_LCK)?;
    rf_write_rtl8821ae(transport, RF_REG_LCK, saved_lck | RF_LCK_MODE)?;

    // Start LC calibration and wait 150 ms (`r12a_calib.c`).
    let chnlbw = rf_read_rtl8821ae(transport, RF_REG_CHNLBW)?;
    rf_write_rtl8821ae(transport, RF_REG_CHNLBW, chnlbw | RF_CHNLBW_LCSTART)?;
    hw_delay_us(transport, 150_000);

    // Leave LCK mode, restore TX pause state, and unconditionally restore RF `0x18` without
    // leaving `RF_CHNLBW_LCSTART` stuck set (`r12a_calib.c` line 109).
    rf_write_rtl8821ae(transport, RF_REG_LCK, saved_lck & !RF_LCK_MODE)?;
    if !cont_tx {
        transport.write8(REG_TXPAUSE, saved_txpause)?;
    }
    rf_write_rtl8821ae(transport, RF_REG_CHNLBW, chnlbw & !RF_CHNLBW_LCSTART)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::PcieChipset;
    use crate::regproxy::MockRegProxyTransport;
    use crate::rtl8821ae_efuse::read_rtl8821ae_efuse;

    #[test]
    fn board_config_decodes_r21a_pa_bits_accurately() {
        let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
        mock.poke_reg32(REG_MULTI_FUNC_CTRL, MULTI_BT_FUNC_EN);
        let mut efuse = read_rtl8821ae_efuse(&mock).unwrap();
        efuse.pa_type = 0x10; // 2.4 GHz external PA only (`R21A_ROM_IS_PA_EXT_2GHZ`)
        let cfg_2g = board_config_from_efuse(&mock, &efuse).unwrap();
        assert!(cfg_2g.ext_pa_2g);
        assert!(!cfg_2g.ext_pa_5g);
        assert!(cfg_2g.bt_coex);

        efuse.pa_type = 0x01; // 5 GHz external PA only (`R21A_ROM_IS_PA_EXT_5GHZ`)
        let cfg_5g = board_config_from_efuse(&mock, &efuse).unwrap();
        assert!(!cfg_5g.ext_pa_2g);
        assert!(cfg_5g.ext_pa_5g);
    }

    #[test]
    fn set_txpower_programs_channel_specific_txagc_registers() {
        let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
        let efuse = read_rtl8821ae_efuse(&mock).unwrap();

        let cal = &efuse.tx_power;

        // Channel 6 (20 MHz): cck=0x2D, ht40_base=0x2B, ofdm=0x2D (+2), ht/vht=0x29 (-2).
        let p6 = set_txpower_rtl8821ae(&mock, cal, 6, ChannelBandwidth::Mhz20).unwrap();
        assert_eq!(
            (p6.cck, p6.ofdm, p6.ht_mcs, p6.vht_1ss),
            (0x2D, 0x2D, 0x29, 0x29)
        );
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_CCK11_1_A), 0x2D2D_2D2D);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_OFDM18_6_A), 0x2D2D_2D2D);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_MCS3_0_A), 0x2929_2929);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_NSS1_3_0_A), 0x2929_2929);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_NSS2_1_1_8_A), 0x0000_2929);

        // Channel 44 (80 MHz, center 42, group 0): base=0x26, ofdm=0x27 (+1), ht/vht=0x24 (-2).
        let p44 = set_txpower_rtl8821ae(&mock, cal, 44, ChannelBandwidth::Mhz80).unwrap();
        assert_eq!((p44.ofdm, p44.ht_mcs, p44.vht_1ss), (0x27, 0x24, 0x24));
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_OFDM54_24_A), 0x2727_2727);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_MCS7_4_A), 0x2424_2424);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_NSS1_7_4_A), 0x2424_2424);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_NSS2_1_1_8_A), 0x0000_2424);

        // Channel 149 (80 MHz, center 155, group 10): base=0x2E, ofdm=0x2F (+1), ht/vht=0x2C (-2).
        let p149 = set_txpower_rtl8821ae(&mock, cal, 149, ChannelBandwidth::Mhz80).unwrap();
        assert_eq!((p149.ofdm, p149.ht_mcs, p149.vht_1ss), (0x2F, 0x2C, 0x2C));
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_OFDM18_6_A), 0x2F2F_2F2F);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_MCS3_0_A), 0x2C2C_2C2C);
        assert_eq!(mock.peek_reg32(REG_BB_TXAGC_NSS1_3_0_A), 0x2C2C_2C2C);
        // Training levels: 0x2C(44) -> 34(0x22), 26(0x1A), 20(0x14).
        assert_eq!(
            mock.peek_reg32(REG_BB_TX_PWR_TRAINING_A) & 0x00FF_FFFF,
            0x0014_1A22
        );
    }

    #[test]
    fn rfe_switch_and_band_tuning_cover_rfe_options_and_ext_lna() {
        let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
        let cal = Rtl8821aeTxPowerCal::default();

        // Option 0x02 (standard BT combo module with 2.4 GHz ext LNA).
        let board_bt = Rtl8821aeBoardConfig {
            ext_lna_2g: true,
            bt_coex: true,
            rfe_option: 0x02,
            ..Default::default()
        };
        assert_eq!(set_rfe_type_rtl8821ae(&mock, &board_bt).unwrap(), 2);
        assert_ne!(mock.peek_reg8(REG_GPIO_MUXCFG) & GPIO_MUXCFG_ENBT, 0);
        assert_eq!(mock.peek_reg8(REG_LEDCFG2), 0x82);

        tune_channel_rtl8821ae(&mock, &board_bt, &cal, 6, ChannelBandwidth::Mhz20).unwrap();
        let pinmux_2g = mock.peek_reg32(REG_BB_RFE_PINMUX_A);
        assert_eq!(pinmux_2g & 0x0000_FFFF, 0x7272);
        assert_ne!(mock.peek_reg32(REG_BB_RFE_INV_A) & 0x0010_0000, 0);

        tune_channel_rtl8821ae(&mock, &board_bt, &cal, 149, ChannelBandwidth::Mhz80).unwrap();
        let pinmux_5g = mock.peek_reg32(REG_BB_RFE_PINMUX_A);
        assert_eq!(pinmux_5g & 0x0000_FFFF, 0x5747);
        assert_eq!(mock.peek_reg32(REG_BB_RFE_INV_A) & 0x0050_0000, 0);
        assert_ne!(mock.peek_reg32(REG_BB_RFE_INV_A) & 0x0100_0000, 0);

        // Option 0x03 (external 2G+5G PA/LNA) sets upper pinmux 0x5433 and ANTSEL_SW.
        let board_rfe3 = Rtl8821aeBoardConfig {
            ext_pa_2g: true,
            ext_pa_5g: true,
            ext_lna_2g: true,
            ext_lna_5g: true,
            rfe_option: 0xFF, // Auto-resolves to RFE type 3 via r12a_rom.c rule.
            ..Default::default()
        };
        assert_eq!(set_rfe_type_rtl8821ae(&mock, &board_rfe3).unwrap(), 3);
        assert_eq!(mock.peek_reg8(REG_GPIO_MUXCFG) & GPIO_MUXCFG_ENBT, 0);
        assert_eq!(mock.peek_reg32(REG_BB_RFE_PINMUX_A) >> 16, 0x5433);
        assert_eq!(mock.peek_reg32(REG_BB_ANTSEL_SW) & 0x0303, 0x0001);

        // Option 0x05 toggles byte 2 between 0x77 (2.4G) and 0x33 (5G).
        let board_rfe5 = Rtl8821aeBoardConfig {
            rfe_option: 0x05,
            ..Default::default()
        };
        assert_eq!(set_rfe_type_rtl8821ae(&mock, &board_rfe5).unwrap(), 5);
        tune_channel_rtl8821ae(&mock, &board_rfe5, &cal, 6, ChannelBandwidth::Mhz20).unwrap();
        assert_eq!(mock.peek_reg8(REG_BB_RFE_PINMUX_A + 2), 0x77);
        tune_channel_rtl8821ae(&mock, &board_rfe5, &cal, 44, ChannelBandwidth::Mhz80).unwrap();
        assert_eq!(mock.peek_reg8(REG_BB_RFE_PINMUX_A + 2), 0x33);
    }

    #[test]
    fn iqk_programs_page_c1_restores_page_c_and_handles_tx_drain_timeout() {
        let mock = MockRegProxyTransport::new_for_chipset(PcieChipset::Rtl8821ae);
        let board = Rtl8821aeBoardConfig {
            rfe_option: 0x02,
            ..Default::default()
        };
        init_bb_and_rf_rtl8821ae(&mock, &board).unwrap();
        set_rfe_type_rtl8821ae(&mock, &board).unwrap();
        rf_write_rtl8821ae(&mock, 0x65, 0x93016).unwrap();
        let saved_rfe = mock.peek_reg32(REG_BB_RFE_CTRL_A);
        let saved_ofdm = mock.peek_reg32(REG_BB_OFDMCCK_EN);

        assert!(run_iq_calib_rtl8821ae(&mock, true).unwrap());
        // Page C1 matrix registers were programmed per FreeBSD r21a_calib.c.
        assert_eq!(
            mock.peek_rtl8821ae_page_c1_reg(REG_BB_IQK_MATRIX_1_A),
            0x3C00_0000
        );
        assert_eq!(
            mock.peek_rtl8821ae_page_c1_reg(REG_BB_IQK_MATRIX_2_A),
            0x0000_0080
        );
        assert_eq!(
            mock.peek_rtl8821ae_page_c1_reg(REG_BB_IQK_CFG_0_A),
            0x2004_0000
        );
        assert_eq!(
            mock.peek_rtl8821ae_page_c1_reg(REG_BB_IQK_CFG_1_A),
            0x2000_0000
        );
        // Page C was cleanly restored without clobbering RFE, OFDMCCK_EN, or RF reg 0x65.
        assert_eq!(
            mock.peek_reg32(REG_BB_TXAGC_TABLE_SELECT) & BB_PAGE_C1_SELECT,
            0
        );
        assert_eq!(mock.peek_reg32(REG_BB_RFE_CTRL_A), saved_rfe);
        assert_eq!(mock.peek_reg32(REG_BB_OFDMCCK_EN), saved_ofdm);
        assert_eq!(mock.peek_rtl8821ae_rf_reg(0x65), 0x93016);
        assert_eq!(mock.peek_reg32(REG_BB_IQK_TX_GAIN_A), 0x0000_0100);
        assert_eq!(mock.peek_reg32(REG_BB_IQK_RX_GAIN_A), 0x0100_0000);

        // H2C FW IQK command helper encodes R12A_CMD_IQ_CALIBRATE (0x45) cleanly.
        let h2c_ok =
            send_h2c_iq_calib_rtl8821ae(&mock, 0, 149, ChannelBandwidth::Mhz80, &board).unwrap();
        assert!(h2c_ok);
        assert_eq!(
            mock.peek_reg32(REG_HMEBOX0) & 0xFF,
            u32::from(R12A_CMD_IQ_CALIBRATE)
        );

        // Stuck TX scheduler returns safe Ok(false) fallback and still restores TXPAUSE & Page C.
        mock.poke_reg32(REG_SCH_TXCMD, 0x0000_0001);
        assert!(!run_iq_calib_rtl8821ae(&mock, false).unwrap());
        assert_eq!(mock.peek_reg8(REG_TXPAUSE), 0x00);
        assert_eq!(
            mock.peek_reg32(REG_BB_TXAGC_TABLE_SELECT) & BB_PAGE_C1_SELECT,
            0
        );
        mock.poke_reg32(REG_SCH_TXCMD, 0);

        // Verify 64-bit TSF read & 32-bit wraparound extension.
        mock.set_rtl8821ae_tsf_us(0x0000_0007_0000_0020);
        assert_eq!(read_tsf_us_rtl8821ae(&mock).unwrap(), 0x0000_0007_0000_0020);
        assert_eq!(
            extend_rx_tsf_us(0x0000_0007_0000_0020, 0xFFFF_FF80),
            0x0000_0006_FFFF_FF80
        );
        assert_eq!(
            extend_rx_tsf_us(0x0000_0006_FFFF_FF80, 0x0000_0020),
            0x0000_0007_0000_0020
        );
        assert_eq!(
            extend_rx_tsf_us(0x0000_0007_0002_0000, 123_456),
            0x0000_0007_0001_E240
        );
    }
}
