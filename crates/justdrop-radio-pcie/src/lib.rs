//! # `justdrop-radio-pcie` — Tier 2 Realtek PCIe Radio Abstraction Layer (RAL) Daemon
//!
//! Out-of-process, strictly permissively licensed (`MIT OR BSD-3-Clause`, zero GPL/LGPL
//! dependencies) user-mode PCIe Wi-Fi radio daemon supporting Realtek **`RTL8852CE` (`10EC:C852`,
//! Wi-Fi 6E)** and **`RTL8922AE` (`10EC:8922`, Wi-Fi 7)** over the MIT-licensed UMDF 2
//! `driver/regproxy` interface.
//!
//! ## Modules
//! - [`abi`]: Strict byte-for-byte `driver/regproxy` IOCTL codes, device interface GUID, and
//!   `#[repr(C)]` request/response structures with compile-time size & offset assertions.
//! - [`regproxy`]: Portable [`RegProxyTransport`] trait and in-memory [`MockRegProxyTransport`]
//!   simulating PCIe BAR registers, DMA common buffers, and interrupts.
//! - [`win_regproxy`]: Real Windows UMDF 2 `regproxy` SetupAPI enumerator and `DeviceIoControl`
//!   transport with guaranteed `IOCTL_REGPROXY_RESET_DMA` kill-switch on `Drop`.
//! - [`device`]: Supported Tier 2 Realtek PCIe adapter catalog (`10EC:C852`, `10EC:8922`) and
//!   Windows PCI device path parser.
//! - [`firmware`]: External firmware loader (`PcieFirmwareStore`) enforcing path safety,
//!   symlink rejection, size bounds, and SHA-256 verification for `rtw89/rtw8852c_fw-1.bin`
//!   and `rtw89/rtw8922a_fw-4.bin`.
//! - [`rtw89_pci`]: Clean BSD-3-Clause `rtw89` PCIe driver (`Rtw89PcieDriver`) with TXBD/RXBD
//!   DMA descriptor rings, 48-byte TXWD / 32-byte RXD framing, AWDL channel tuning, and
//!   hardware DMA kill-switch teardown.
//! - [`daemon`]: [`PcieRadioAdapter`] (`RadioBackend`) and [`PcieRadioDaemon`] bridging
//!   [`justdrop_radio_proto::IpcRadioServer`] + `#[cfg(windows)]` Named Pipe server.

#![deny(missing_docs)]

pub mod abi;
pub mod daemon;
pub mod device;
pub mod error;
pub mod firmware;
pub mod regproxy;
pub mod rtw89_pci;
pub mod win_regproxy;

pub use abi::{
    FILE_DEVICE_JUSTDROP_REGPROXY, FILE_RW_ACCESS, GUID_DEVINTERFACE_JUSTDROP_REGPROXY_STR,
    IOCTL_REGPROXY_ALLOC_DMA, IOCTL_REGPROXY_FREE_DMA, IOCTL_REGPROXY_GET_DEVICE_INFO,
    IOCTL_REGPROXY_READ_DMA, IOCTL_REGPROXY_READ_REG, IOCTL_REGPROXY_RESET_DMA,
    IOCTL_REGPROXY_WAIT_IRQ, IOCTL_REGPROXY_WRITE_DMA, IOCTL_REGPROXY_WRITE_REG, METHOD_BUFFERED,
    REGPROXY_ABI_VERSION, REGPROXY_IRQ_SIGNALED, REGPROXY_IRQ_TIMEOUT, REGPROXY_MAX_DMA_BUFFERS,
    REGPROXY_MAX_DMA_SIZE, RegProxyDeviceInfo, RegProxyDmaAllocReq, RegProxyDmaAllocResp,
    RegProxyDmaFreeReq, RegProxyDmaIoHeader, RegProxyRegAccess, RegProxyWaitIrqReq,
    RegProxyWaitIrqResp, ctl_code,
};
pub use daemon::{DaemonSummary, DaemonTick, PcieRadioAdapter, PcieRadioDaemon};
pub use device::{
    PcieCatalogEntry, PcieChipset, PcieDeviceInfo, REALTEK_PCI_VENDOR_ID, RTL8852CE_PCI_DEVICE_ID,
    RTL8922AE_PCI_DEVICE_ID, TIER2_PCIE_CATALOG, lookup_pcie_device, parse_pci_ven_dev_from_path,
};
pub use error::{PcieRadioError, Result};
pub use firmware::{
    FirmwareManifest, FirmwareProbeStatus, FirmwareSpec, MAX_FIRMWARE_BYTES, MIN_FIRMWARE_BYTES,
    PcieFirmwareStore, REALTEK_FIRMWARE_LICENSE_FILE, RTW89_8852C_FW_PATH, RTW89_8922A_FW_PATH,
    VerifiedPcieFirmware, compute_sha256_hex, validate_relative_firmware_path,
};
pub use regproxy::{
    DEFAULT_MOCK_BAR_LENGTH, DmaAllocation, IrqStatus, MockRegProxyTransport, RegProxyEnumerator,
    RegProxyTransport, RegisterWriteEvent, validate_bar_access,
};
pub use rtw89_pci::{
    AWDL_CHANNELS, CHANNELS_2_4GHZ, CHANNELS_5GHZ, DMA_SLOT_BYTES, PcieChipInfo, PcieRadioDriver,
    RTW89_PCI_RXBD_SIZE, RTW89_PCI_TXBD_SIZE, RTW89_RX_DESC_SIZE, RTW89_TX_DESC_SIZE, RX_RING_LEN,
    Rtw89ChDma, Rtw89PciRxBd, Rtw89PciTxBd, Rtw89PcieDriver, Rtw89RxDesc, Rtw89TxDesc,
    TX_BE_RING_LEN, TX_MGMT_RING_LEN, all_dual_band_channels, inject_mock_rx_frame,
    read_mock_tx_slot, rtw_tx_desc_checksum, rtw89_decode_rate, rtw89_encode_rate,
    strip_fcs_if_present, validate_channel_bandwidth,
};
pub use win_regproxy::WinRegProxyEnumerator;
#[cfg(windows)]
pub use win_regproxy::WinRegProxyTransport;
