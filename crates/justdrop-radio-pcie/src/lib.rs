//! # `justdrop-radio-pcie` — Tier 2 Realtek PCIe Radio Abstraction Layer (RAL) Daemon
//!
//! Out-of-process, strictly permissively licensed (`MIT OR BSD-3-Clause`, zero GPL/LGPL
//! dependencies) user-mode PCIe Wi-Fi radio daemon supporting Realtek **`RTL8852CE` (`10EC:C852`,
//! Wi-Fi 6E, hardware-verified)**, **`RTL8852BE` (`10EC:B852`, Wi-Fi 6, bringup-ready)**, and
//! **`RTL8922AE` (`10EC:8922`, Wi-Fi 7, bringup-ready)** over the MIT-licensed UMDF 2
//! `driver/regproxy` interface.
//!
//! ## Modules
//! - [`abi`]: Strict byte-for-byte `driver/regproxy` IOCTL codes, device interface GUID, and
//!   `#[repr(C)]` request/response structures with compile-time size & offset assertions.
//! - [`regproxy`]: Portable [`RegProxyTransport`] trait and in-memory [`MockRegProxyTransport`]
//!   simulating PCIe BAR registers, DMA common buffers, hardware handshakes, and interrupts.
//! - [`win_regproxy`]: Real Windows UMDF 2 `regproxy` SetupAPI enumerator and `DeviceIoControl`
//!   transport with guaranteed `IOCTL_REGPROXY_RESET_DMA` kill-switch on `Drop`.
//! - [`device`]: Supported Tier 2 Realtek PCIe adapter catalog (`10EC:C852`, `10EC:B852`,
//!   `10EC:8922`) and Windows PCI device path parser.
//! - [`firmware`]: External firmware loader (`PcieFirmwareStore`) enforcing path safety,
//!   symlink rejection, size bounds, and verified `linux-firmware` SHA-256 allowlists for
//!   `rtw89/rtw8852c_fw-1.bin`, `rtw89/rtw8852b_fw-1.bin`, and `rtw89/rtw8922a_fw-4.bin`.
//! - [`rtw89_chip`]: Table-driven multi-chip hardware profiles (`ChipProfile`) and V0/V1/V2
//!   descriptor codecs for `RTL8852CE` (AX-MAC V1, hardware-verified), `RTL8852BE` (AX-MAC V0,
//!   bringup-ready), and `RTL8922AE` (BE-MAC V2, bringup-ready).
//! - [`rtw8852c_efuse`]: Real BSD-3-Clause `rtw89` DDV physical/logical eFuse reader & parser
//!   (extracting hardware MAC address, `rfe_type`, `xtal_k`, thermal/TSSI & RX gain offsets).
//! - [`rtw8852c_tables`]: Authoritative BSD-3-Clause RTL8852CE BB, BB-gain, RF Path A/B, NCTL,
//!   TX power-by-rate, thermal tracking, and RFK register initialization tables.
//! - [`rtw8852c_rfk`]: Real BSD-3-Clause `rtw89` BB/RF/NCTL init, BTC/PTA scoreboard & coexistence
//!   helpers, bounded RFK (RCK / DACK / RX DCK / IQK / TSSI), and MAC/BB/RF channel tuning.
//! - [`rtw8852c_regs`]: Hardware-accurate BSD-3-Clause RTL8852CE (`10EC:C852`, PCIe V1 / AX-MAC)
//!   BAR register map, bitmasks, and BB/RF tables.
//! - [`rtw89_fw`]: Real BSD-3-Clause `rtw89` multi-firmware (`MFW`) and V0/V1 firmware header &
//!   section table parser.
//! - [`rtw89_h2c`]: Real BSD-3-Clause `rtw89` CH12 FWCMD V0/V1/V2 and H2C command framing
//!   (FWDL header, Role Maintain, Address/BSSID CAM, BA CAM, BTC driver info H2C).
//! - [`rtw89_pci`]: Clean BSD-3-Clause `rtw89` PCIe driver (`Rtw89PcieDriver`) with truncated
//!   8-byte TXBD/RXBD DMA descriptor rings, V0/V1/V2 TXWD/RXD framing, MAC/BB/RF AWDL
//!   channel tuning, BTC coexistence, and suspend-safe hardware DMA kill-switch teardown.
//! - [`rtl8821ae_regs`]: BSD-2-Clause/ISC Realtek RTL8821AE (`10EC:8821`, 802.11ac PCIe)
//!   BAR2 register map, descriptor bitmasks, and eFuse offsets.
//! - [`rtl8821ae_efuse`]: Strictly read-only, zero-DMA RTL8821AE eFuse reader and hardware probe.
//! - [`rtl8821ae_tables`]: BSD-2-Clause RTL8821A MAC, Baseband, AGC, and RF Path A init tables.
//! - [`rtl8821ae_rf`]: RTL8821AE power sequencing, 8051 MMIO firmware upload, MAC/LLT/BB/RF init,
//!   5 GHz / 2.4 GHz (20/40/80 MHz) channel tuning, and LC calibration.
//! - [`rtl8821ae_pci`]: Experimental BSD-2-Clause 32-bit PCIe DMA driver (`Rtl8821aePcieDriver`)
//!   implementing [`PcieRadioDriver`] with 64-byte TX / 32-byte RX descriptors and DMA kill-switch.
//! - [`daemon`]: [`PcieRadioAdapter`] (`RadioBackend`) and [`PcieRadioDaemon`] bridging
//!   [`justdrop_radio_proto::IpcRadioServer`] + `#[cfg(windows)]` Named Pipe server.

#![deny(missing_docs)]

pub mod abi;
pub mod daemon;
pub mod device;
pub mod error;
pub mod firmware;
pub mod regproxy;
pub mod rtl8821ae_efuse;
pub mod rtl8821ae_pci;
pub mod rtl8821ae_regs;
pub mod rtl8821ae_rf;
pub mod rtl8821ae_tables;
pub mod rtw8852c_efuse;
pub mod rtw8852c_regs;
pub mod rtw8852c_rfk;
pub mod rtw8852c_tables;
pub mod rtw89_chip;
pub mod rtw89_fw;
pub mod rtw89_h2c;
pub mod rtw89_pci;
pub mod win_regproxy;

pub use abi::{
    FILE_DEVICE_JUSTDROP_REGPROXY, FILE_RW_ACCESS, GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR,
    IOCTL_REGPROXY_ALLOC_DMA, IOCTL_REGPROXY_BATCH_REG, IOCTL_REGPROXY_FREE_DMA,
    IOCTL_REGPROXY_GET_DEVICE_INFO, IOCTL_REGPROXY_READ_DMA, IOCTL_REGPROXY_READ_REG,
    IOCTL_REGPROXY_RESET_DMA, IOCTL_REGPROXY_WAIT_IRQ, IOCTL_REGPROXY_WRITE_DMA,
    IOCTL_REGPROXY_WRITE_REG, METHOD_BUFFERED, REGPROXY_ABI_VERSION, REGPROXY_BATCH_OP_DELAY_US,
    REGPROXY_BATCH_OP_MASK_WRITE, REGPROXY_BATCH_OP_READ, REGPROXY_BATCH_OP_WRITE,
    REGPROXY_DEFAULT_DMA_ALIGNMENT, REGPROXY_DMA_FLAG_COHERENT, REGPROXY_DMA_FLAG_NONE,
    REGPROXY_DMA_FLAG_ZERO_INIT, REGPROXY_FLAG_BAR_MAPPED, REGPROXY_FLAG_BATCH_IOCTL,
    REGPROXY_FLAG_DMA_64BIT, REGPROXY_FLAG_DMA_CAPABLE, REGPROXY_FLAG_DMA_KILLSWITCH,
    REGPROXY_FLAG_IRQ_SUPPORTED, REGPROXY_IRQ_CANCELLED, REGPROXY_IRQ_SIGNALED,
    REGPROXY_IRQ_TIMEOUT, REGPROXY_IRQ_UNSUPPORTED, REGPROXY_MAX_BAR_COUNT,
    REGPROXY_MAX_BATCH_DELAY_US, REGPROXY_MAX_BATCH_OPS, REGPROXY_MAX_BATCH_TOTAL_DELAY_US,
    REGPROXY_MAX_DMA_ALIGNMENT, REGPROXY_MAX_DMA_BUFFERS, REGPROXY_MAX_DMA_SIZE,
    REGPROXY_MAX_WAIT_IRQ_MS, RegProxyBatchOp, RegProxyDeviceInfo, RegProxyDmaAllocReq,
    RegProxyDmaAllocResp, RegProxyDmaFreeReq, RegProxyDmaIoHeader, RegProxyRegAccess,
    RegProxyWaitIrqReq, RegProxyWaitIrqResp, ctl_code,
};
pub use daemon::{DaemonSummary, DaemonTick, PcieRadioAdapter, PcieRadioDaemon};
pub use device::{
    ChipSupportTier, EXPERIMENTAL_PCIE_CATALOG, PcieCatalogEntry, PcieChipset, PcieDeviceInfo,
    REALTEK_PCI_VENDOR_ID, RTL8821AE_PCI_DEVICE_ID, RTL8852BE_PCI_DEVICE_ID,
    RTL8852CE_PCI_DEVICE_ID, RTL8922AE_PCI_DEVICE_ID, TIER2_PCIE_CATALOG, lookup_pcie_device,
    parse_pci_ven_dev_from_path,
};
pub use error::{PcieRadioError, Result};
pub use firmware::{
    FirmwareManifest, FirmwareProbeStatus, FirmwareSpec, MAX_FIRMWARE_BYTES, MIN_FIRMWARE_BYTES,
    PcieFirmwareStore, REALTEK_FIRMWARE_LICENSE_FILE, REALTEK_FIRMWARE_LICENSE_UPSTREAM_URL,
    RTLWIFI_8821AE_FW_PATH, RTLWIFI_8821AE_FW_SHA256, RTLWIFI_8821AE_FW_UPSTREAM_URL,
    RTLWIFI_8821AE_LEGACY_FW_SHA256, RTW89_8852B_FW_PATH, RTW89_8852B_FW_SHA256,
    RTW89_8852B_FW_UPSTREAM_URL, RTW89_8852C_FW_PATH, RTW89_8852C_FW_SHA256,
    RTW89_8852C_FW_UPSTREAM_URL, RTW89_8922A_FW_PATH, RTW89_8922A_FW_SHA256,
    RTW89_8922A_FW_UPSTREAM_URL, VerifiedPcieFirmware, compute_sha256_hex,
    validate_relative_firmware_path,
};
pub use regproxy::{
    DEFAULT_MOCK_BAR_LENGTH, DmaAllocation, IrqStatus, MockRegProxyTransport, RegProxyEnumerator,
    RegProxyTransport, RegisterWriteEvent, execute_batch_fallback, validate_bar_access,
    validate_batch_ops,
};
pub use rtl8821ae_efuse::{
    Rtl8821aeChannelTxPower, Rtl8821aeEfuse, Rtl8821aeHardwareProbe, Rtl8821aeTxPowerCal,
    build_synthetic_efuse_stream, cck_power_group_2g, decode_bb_swing_scale,
    decode_logical_efuse_map, encode_efuse_read_cmd, format_mac, is_valid_unicast_mac,
    parse_logical_efuse_map, parse_tx_power_cal, power_group_2g, power_group_5g,
    probe_rtl8821ae_hardware, read_efuse_physical_byte, read_rtl8821ae_efuse, sign4_to_i8,
};
pub use rtl8821ae_pci::{
    RTL8821AE_DMA_SLOT_BYTES, RTL8821AE_RX_RING_LEN, RTL8821AE_TX_BE_RING_LEN,
    RTL8821AE_TX_MGMT_RING_LEN, Rtl8821aePcieDriver, Rtl8821aeRxDesc, Rtl8821aeTxDesc,
    build_rtl8821ae_tx_desc, decode_rtl8821ae_rssi_dbm, inject_mock_rtl8821ae_rx_frame,
    rtl8821ae_decode_rate_mbps, rtl8821ae_encode_rate,
};
pub use rtl8821ae_rf::{
    Rtl8821aeFwHeader, board_config_from_efuse, build_synthetic_rtl8821ae_fw_image,
    extend_rx_tsf_us, fw_reset_rtl8821ae, init_bb_and_rf_rtl8821ae, init_mac_and_llt_rtl8821ae,
    load_firmware_rtl8821ae, parse_rtl8821ae_fw_header, power_off_rtl8821ae, power_on_rtl8821ae,
    read_tsf_us_rtl8821ae, resolve_rfe_type_rtl8821ae, rf_read_rtl8821ae, rf_write_rtl8821ae,
    run_iq_calib_rtl8821ae, run_lc_calib_rtl8821ae, send_h2c_iq_calib_rtl8821ae,
    set_rfe_type_rtl8821ae, set_txpower_rtl8821ae, tune_channel_rtl8821ae,
};
pub use rtl8821ae_tables::Rtl8821aeBoardConfig;
pub use rtw89_chip::{
    ChipProfile, EfuseProfile, MacGen, PROFILE_RTL8852BE, PROFILE_RTL8852CE, PROFILE_RTL8922AE,
    RTW89_FWCMD_TXDESC_V0_SIZE, RTW89_PCI_TXADDR_INFO_V0_SIZE, RTW89_RX_DESC_V2_LONG_SIZE,
    RTW89_RX_DESC_V2_SHORT_SIZE, RTW89_TXWD_V0_FULL_SIZE, RTW89_TXWD_V2_FULL_SIZE, RingRegs,
    RxDescFormat, TxWdFormat, ax_to_be_hw_rate, be_to_ax_hw_rate, chip_profile, decode_rxd_v2,
    encode_fwcmd_txdesc_v0, encode_fwcmd_txdesc_v2, encode_rxd_v2_long, encode_tx_wd_page_for_fmt,
    encode_txaddr_info_v0, encode_txwd_v0, encode_txwd_v2,
};
pub use rtw89_fw::{
    ParsedRtw89Firmware, RTW89_FW_HDR_V0_SIZE, RTW89_FW_HDR_V1_SIZE, RTW89_FW_SECTION_HDR_SIZE,
    RTW89_FW_TYPE_BBMCU0, RTW89_FW_TYPE_NORMAL, RTW89_FW_TYPE_WOWLAN,
    RTW89_FWDL_SECTION_PER_PKT_LEN, RTW89_MFW_SIG, Rtw89FwHeader, Rtw89FwSection, Rtw89MfwEntry,
    Rtw89MfwHeader, build_synthetic_fw_subimage_v0, build_synthetic_mfw_image,
    parse_firmware_image, parse_fw_header, parse_mfw_header,
};
pub use rtw89_h2c::{
    BTC_ANT_DEDICATED, BTC_ANT_SHARED, BTC_WLINK_V0_2G_STA, BTC_WLINK_V0_5G, BTC_WLINK_V0_NOLINK,
    BTC_WRFK_START, BTC_WRFK_STOP, CXDRVINFO_CTRL, CXDRVINFO_INIT, CXDRVINFO_RFK, CXDRVINFO_ROLE,
    FWCMD_TYPE_H2C, H2C_CAT_MAC, H2C_CAT_OUTSRC, H2C_CL_BA_CAM, H2C_CL_BTC_SET,
    H2C_CL_MAC_ADDR_CAM_UPDATE, H2C_CL_MAC_FR_EXCHG, H2C_CL_MAC_FW_OFLD, H2C_CL_MAC_FWDL,
    H2C_CL_MAC_MEDIA_RPT, H2C_FUNC_BTC_SET_DRV_INFO, H2C_FUNC_MAC_ADDR_CAM_UPD,
    H2C_FUNC_MAC_BA_CAM, H2C_FUNC_MAC_CCTLINFO_UD, H2C_FUNC_MAC_CCTLINFO_UD_V1,
    H2C_FUNC_MAC_FWHDR_DL, H2C_FUNC_MAC_FWROLE_MAINTAIN, H2C_FUNC_MAC_JOININFO,
    H2C_FUNC_MAC_MACID_PAUSE, H2C_FUNC_USR_EDCA, RTW89_FWCMD_TXDESC_V1_SIZE,
    RTW89_H2C_ADDR_CAM_V0_LEN, RTW89_H2C_BA_CAM_LEN, RTW89_H2C_BTC_CTRL_LEN,
    RTW89_H2C_BTC_INIT_LEN, RTW89_H2C_BTC_RFK_LEN, RTW89_H2C_BTC_ROLE_V101_LEN,
    RTW89_H2C_CMC_TBL_LEN, RTW89_H2C_EDCA_LEN, RTW89_H2C_HEADER_LEN, RTW89_H2C_JOIN_INFO_LEN,
    RTW89_H2C_MACID_PAUSE_LEN, RTW89_H2C_ROLE_MAINTAIN_LEN, RTW89_RX_TYPE_C2H, RTW89_RX_TYPE_FWDL,
    RTW89_RX_TYPE_H2C, RTW89_RX_TYPE_PPDU_STAT, RTW89_RX_TYPE_TX_REPORT, RTW89_RX_TYPE_WIFI,
    Rtw89H2cHeader, addr_cam_mac_hash, build_fwdl_chunk_packet, build_fwdl_chunk_packet_for_fmt,
    build_h2c_addr_cam_v0_entry_payload, build_h2c_addr_cam_v0_payload, build_h2c_ba_cam_payload,
    build_h2c_btc_ctrl_payload, build_h2c_btc_init_payload, build_h2c_btc_rfk_payload,
    build_h2c_btc_role_v101_payload, build_h2c_cctlinfo_ud_payload, build_h2c_edca_payload,
    build_h2c_fwdl_header_packet, build_h2c_fwdl_header_packet_for_fmt,
    build_h2c_join_info_payload, build_h2c_macid_pause_payload, build_h2c_packet,
    build_h2c_packet_for_fmt, build_h2c_role_maintain_payload, encode_fwcmd_txdesc_v1,
};
pub use rtw89_pci::{
    AWDL_CHANNELS, CHANNELS_2_4GHZ, CHANNELS_5GHZ, DEFAULT_TX_WP_STALE_TIMEOUT, DMA_SLOT_BYTES,
    EXPERIMENTAL_RADIO_ENV, MockTxWdFrame, PcieChipInfo, PcieRadioCounters, PcieRadioDriver,
    PcieRateMode, RPQ_RING_LEN, RTW89_PCI_RXBD_SIZE, RTW89_PCI_TXBD_SIZE, RTW89_RX_DESC_SIZE,
    RTW89_TX_DESC_SIZE, RX_RING_LEN, Rtw89ChDma, Rtw89PciRxBd, Rtw89PciTxBd, Rtw89PcieDriver,
    Rtw89RxDesc, Rtw89TxDesc, Rtw8852cChannelConfig, TX_BE_INFLIGHT_CAP, TX_BE_RING_LEN,
    TX_FW_RING_LEN, TX_MGMT_RING_LEN, TransportMmioAdapter, all_dual_band_channels,
    compute_8852c_channel_config, inject_mock_raw_rx_packet, inject_mock_rpq_release,
    inject_mock_rx_frame, is_awdl_action_frame, is_experimental_radio_enabled, read_mock_ch12_slot,
    read_mock_tx_slot, read_mock_tx_wd_frame, rtw_tx_desc_checksum, rtw89_decode_rate,
    rtw89_encode_rate, strip_fcs_if_present, validate_channel_bandwidth,
};
pub use rtw8852c_efuse::{
    Rtl8852cEfuse, dump_physical_efuse_ddv_be, parse_efuse_for_profile, read_efuse_8852c,
    read_efuse_for_chip, read_efuse_mac_mmio_be,
};
pub use rtw8852c_rfk::{
    BTC_WSCB_5GHICH, BTC_WSCB_ACTIVE, BTC_WSCB_ON, BTC_WSCB_WL_OFF, BTC_WSCB_WLBUSY,
    BTC_WSCB_WLRFK, Rtl8852cRfkSummary, Rtw89Mmio, init_5g_min_btc_8852c, init_bb_and_rf_8852c,
    notify_btc_channel_state, notify_btc_wl_off, run_essential_rfk_8852c, set_btc_scoreboard,
    tune_channel_8852b, tune_channel_8852c, tune_channel_8922a,
};
pub use win_regproxy::WinRegProxyEnumerator;
#[cfg(windows)]
pub use win_regproxy::WinRegProxyTransport;
