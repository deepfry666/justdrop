//! Hardware-accurate Realtek **RTL8852CE (`10EC:C852`, PCIe V1 / AX-MAC)** register map,
//! bitmasks, and BB/RF tables (BSD-3-Clause lineage).
//!
//! All register offsets, V1 HAXI/PCIe DMA ring addresses, XTAL-SI power-on registers,
//! DMAC/CMAC/RX-filter controls, and BB/RF channel-tuning constants follow the Realtek
//! `rtw89` wireless driver under its **BSD-3-Clause** license option (see `NOTICE.md`).
//!
//! ## Critical RTL8852CE (`rtw8852ce`) PCIe V1 Register Layout Notes
//! Unlike RTL8852AE (V0), RTL8852CE uses the **V1 HAXI** PCIe register layout:
//! - `R_AX_HAXI_INIT_CFG1` (`0x1000`): `B_AX_TXHCI_EN_V1 = BIT(7)` (`0x80`),
//!   `B_AX_RXHCI_EN_V1 = BIT(15)` (`0x8000`), `B_AX_STOP_AXI_MST = BIT(17)`.
//! - TX queues `ACH0..CH9, CH12` keep V0 `NUM`/`IDX` (`ACH0_NUM=0x1024`, `ACH0_IDX=0x1058`,
//!   `CH8_NUM=0x1034`, `CH8_IDX=0x1078`, `CH12_NUM=0x1038`, `CH12_IDX=0x1080`) with **V1**
//!   `DESA` (`ACH0=0x1230`, `CH8=0x1270`, `CH12=0x1280`) and **V1** `BDRAM` (`0x1300..0x1328`).
//! - RX queues `RXQ`/`RPQ` are **all V1** (`RXQ_NUM=0x1210`, `RXQ_IDX=0x1218`,
//!   `RXQ_DESA_L=0x1220`; `RPQ_NUM=0x1212`, `RPQ_IDX=0x121C`, `RPQ_DESA_L=0x1228`).
//! - Master PCIe IMR/ISR is `R_AX_PCIE_HIMR00_V1 = 0x30B0` / `R_AX_PCIE_HISR00_V1 = 0x30B4`
//!   cascading `R_AX_HAXI_HIMR00 = 0x10B0` / `R_AX_HAXI_HISR00 = 0x10B4`.
//! - Baseband (BB) registers sit at `BB_CR_BASE (0x10000) + offset`.

// ---------------------------------------------------------------------------
// 1. Power-On, System Control, AON & XTAL-SI Registers (0x0000..0x02FF)
// ---------------------------------------------------------------------------

/// System isolation control (`R_AX_SYS_ISO_CTRL`).
pub const R_AX_SYS_ISO_CTRL: u32 = 0x0000;
/// `R_AX_SYS_ISO_CTRL`: power-cut EV2EF bit 15.
pub const B_AX_PWC_EV2EF_B15: u32 = 1 << 15;
/// `R_AX_SYS_ISO_CTRL`: power-cut EV2EF bit 14.
pub const B_AX_PWC_EV2EF_B14: u32 = 1 << 14;
/// `R_AX_SYS_ISO_CTRL`: isolate EB to core.
pub const B_AX_ISO_EB2CORE: u32 = 1 << 8;

/// System function enable (`R_AX_SYS_FUNC_EN`, 16-bit).
pub const R_AX_SYS_FUNC_EN: u32 = 0x0002;
/// `R_AX_SYS_FUNC_EN`: BB global reset release (`BIT(1)`).
pub const B_AX_FEN_BB_GLB_RSTN: u16 = 1 << 1;
/// `R_AX_SYS_FUNC_EN`: BB reset release (`BIT(0)`).
pub const B_AX_FEN_BBRSTB: u16 = 1 << 0;

/// System power control (`R_AX_SYS_PW_CTRL`).
pub const R_AX_SYS_PW_CTRL: u32 = 0x0004;
/// `R_AX_SYS_PW_CTRL`: disable WL/BT PDN suspend enable on SOPC.
pub const B_AX_DIS_WLBT_PDNSUSEN_SOPC: u32 = 1 << 18;
/// `R_AX_SYS_PW_CTRL`: system power ready status flag (`BIT(17)`).
pub const B_AX_RDY_SYSPWR: u32 = 1 << 17;
/// `R_AX_SYS_PW_CTRL`: enable WLAN power-on domain (`BIT(16)`).
pub const B_AX_EN_WLON: u32 = 1 << 16;
/// `R_AX_SYS_PW_CTRL`: auto power-down host PDN (`BIT(15)`).
pub const B_AX_APDM_HPDN: u32 = 1 << 15;
/// `R_AX_SYS_PW_CTRL`: AFSM PCIe suspend enable (`BIT(12)`).
pub const B_AX_AFSM_PCIE_SUS_EN: u32 = 1 << 12;
/// `R_AX_SYS_PW_CTRL`: AFSM WLAN suspend enable (`BIT(11)`).
pub const B_AX_AFSM_WLSUS_EN: u32 = 1 << 11;
/// `R_AX_SYS_PW_CTRL`: software LPS mode bit (`BIT(10)`).
pub const B_AX_APFM_SWLPS: u32 = 1 << 10;
/// `R_AX_SYS_PW_CTRL`: trigger MAC power-off state machine (`BIT(9)`).
pub const B_AX_APFM_OFFMAC: u32 = 1 << 9;
/// `R_AX_SYS_PW_CTRL`: trigger MAC power-on state machine (`BIT(8)`, self-clearing).
pub const B_AX_APFN_ONMAC: u32 = 1 << 8;

/// System clock control (`R_AX_SYS_CLK_CTRL`).
pub const R_AX_SYS_CLK_CTRL: u32 = 0x0008;
/// `R_AX_SYS_CLK_CTRL`: WCPU clock enable (`BIT(14)`).
pub const B_AX_CPU_CLK_EN: u32 = 1 << 14;

/// System A-die pad power control (`R_AX_SYS_ADIE_PAD_PWR_CTRL`).
pub const R_AX_SYS_ADIE_PAD_PWR_CTRL: u32 = 0x0018;
/// `R_AX_SYS_ADIE_PAD_PWR_CTRL`: WL PTA 1.3V pad power release.
pub const B_AX_SYM_PADPDN_WL_PTA_1P3: u32 = 1 << 6;
/// `R_AX_SYS_ADIE_PAD_PWR_CTRL`: WL RFC 1.3V pad power release.
pub const B_AX_SYM_PADPDN_WL_RFC_1P3: u32 = 1 << 5;

/// AFE control 1 (`R_AX_AFE_CTRL1`).
pub const R_AX_AFE_CTRL1: u32 = 0x0024;
/// `R_AX_AFE_CTRL1`: CMAC1 power-cut bits `[4:0]`.
pub const B_AX_WLCMAC1_PC_MASK: u32 = 0x1F;

/// System SDIO/PCIe calibration control (`R_AX_SYS_SDIO_CTRL`).
pub const R_AX_SYS_SDIO_CTRL: u32 = 0x0070;
/// `R_AX_SYS_SDIO_CTRL`: PCIe calibration enable V1 (`BIT(12)`).
pub const B_AX_PCIE_CALIB_EN_V1: u32 = 1 << 12;

/// Extended system isolation & BB1 enable (`R_AX_SYS_ISO_CTRL_EXTEND`).
pub const R_AX_SYS_ISO_CTRL_EXTEND: u32 = 0x0080;
/// `R_AX_SYS_ISO_CTRL_EXTEND`: CMAC1 function enable (`BIT(30)`).
pub const B_AX_CMAC1_FEN: u32 = 1 << 30;
/// `R_AX_SYS_ISO_CTRL_EXTEND`: BB1 global enable (`BIT(17)`).
pub const B_AX_R_SYM_FEN_WLBBGLB_1: u32 = 1 << 17;
/// `R_AX_SYS_ISO_CTRL_EXTEND`: BB1 function enable (`BIT(16)`).
pub const B_AX_R_SYM_FEN_WLBBFUN_1: u32 = 1 << 16;
/// `R_AX_SYS_ISO_CTRL_EXTEND`: isolate CMAC1 to power plane (`BIT(5)`).
pub const B_AX_R_SYM_ISO_CMAC12PP: u32 = 1 << 5;

/// Platform / WCPU enable register (`R_AX_PLATFORM_ENABLE`, 8-bit).
pub const R_AX_PLATFORM_ENABLE: u32 = 0x0088;
/// `R_AX_PLATFORM_ENABLE`: AXI DMA enable (`BIT(3)`).
pub const B_AX_AXIDMA_EN: u8 = 1 << 3;
/// `R_AX_PLATFORM_ENABLE`: APB wrapper enable (`BIT(2)`).
pub const B_AX_APB_WRAP_EN: u8 = 1 << 2;
/// `R_AX_PLATFORM_ENABLE`: WCPU enable (`BIT(1)`).
pub const B_AX_WCPU_EN: u8 = 1 << 1;
/// `R_AX_PLATFORM_ENABLE`: platform enable (`BIT(0)`).
pub const B_AX_PLATFORM_EN: u8 = 1 << 0;

/// WLAN LPS control (`R_AX_WLLPS_CTRL`).
pub const R_AX_WLLPS_CTRL: u32 = 0x0090;
/// `R_AX_WLLPS_CTRL`: disable WL/BT LPS enable on LOPC (`BIT(1)`).
pub const B_AX_DIS_WLBT_LPSEN_LOPC: u32 = 1 << 1;

/// Power management controller debug control 2 (`R_AX_PMC_DBG_CTRL2`).
pub const R_AX_PMC_DBG_CTRL2: u32 = 0x00CC;
/// `R_AX_PMC_DBG_CTRL2`: disable PMCR AX write mask (`BIT(2)`).
pub const B_AX_SYSON_DIS_PMCR_AX_WRMSK: u32 = 1 << 2;

/// Chip configuration & cut revision (`R_AX_SYS_CFG1`).
pub const R_AX_SYS_CFG1: u32 = 0x00F0;
/// `R_AX_SYS_CFG1`: chip version (`cv`) mask bits `[15:12]`.
pub const B_AX_CHIP_VER_MASK: u32 = 0x0000_F000;
/// `R_AX_SYS_CFG1`: chip version right-shift.
pub const B_AX_CHIP_VER_SHIFT: u32 = 12;

/// System status 1 (`R_AX_SYS_STATUS1`).
pub const R_AX_SYS_STATUS1: u32 = 0x00F4;
/// `R_AX_SYS_STATUS1`: PAD HCI selection mask (`bits [5:3]`).
pub const B_AX_PAD_HCI_SEL_V2_MASK: u32 = 0x0000_0038;
/// `R_AX_SYS_STATUS1`: PCIe+USB combo pad value (`3`).
pub const MAC_AX_HCI_SEL_PCIE_USB: u32 = 3;

/// Halt H2C control register (`R_AX_HALT_H2C_CTRL`).
pub const R_AX_HALT_H2C_CTRL: u32 = 0x0160;
/// Halt C2H control register (`R_AX_HALT_C2H_CTRL`).
pub const R_AX_HALT_C2H_CTRL: u32 = 0x0164;
/// Halt H2C payload register (`R_AX_HALT_H2C`).
pub const R_AX_HALT_H2C: u32 = 0x0168;
/// Halt C2H payload register (`R_AX_HALT_C2H`).
pub const R_AX_HALT_C2H: u32 = 0x016C;

/// Host interrupt mask register 0 (`R_AX_HIMR0`).
pub const R_AX_HIMR0: u32 = 0x01A0;
/// Host interrupt status register 0 (`R_AX_HISR0`).
pub const R_AX_HISR0: u32 = 0x01A4;
/// Host interrupt mask register 1 (`R_AX_HIMR1`).
pub const R_AX_HIMR1: u32 = 0x01A8;
/// Host interrupt status register 1 (`R_AX_HISR1`).
pub const R_AX_HISR1: u32 = 0x01AC;

/// WCPU firmware download control & status register (`R_AX_WCPU_FW_CTRL`).
pub const R_AX_WCPU_FW_CTRL: u32 = 0x01E0;
/// WCPU boot reason register (`R_AX_BOOT_REASON`, 16-bit).
pub const R_AX_BOOT_REASON: u32 = 0x01E6;
/// `R_AX_BOOT_REASON`: boot reason mask (`bits [2:0]`, `0` = normal/FWDL boot).
pub const B_AX_BOOT_REASON_MASK: u16 = 0x0007;
/// User-defined firmware diagnostic register 1 (`R_AX_UDM1`).
pub const R_AX_UDM1: u32 = 0x01F4;
/// User-defined firmware diagnostic register 2 (`R_AX_UDM2`).
pub const R_AX_UDM2: u32 = 0x01F8;
/// `R_AX_WCPU_FW_CTRL`: WCPU FWDL state bits `[7:5]`.
pub const B_AX_WCPU_FWDL_STS_MASK: u32 = 0x0000_00E0;
/// `R_AX_WCPU_FW_CTRL`: WCPU FWDL state shift (`5`).
pub const B_AX_WCPU_FWDL_STS_SHIFT: u32 = 5;
/// `R_AX_WCPU_FW_CTRL`: FWDL data path ready (`BIT(2)`).
pub const B_AX_FWDL_PATH_RDY: u32 = 1 << 2;
/// `R_AX_WCPU_FW_CTRL`: H2C command path ready (`BIT(1)`).
pub const B_AX_H2C_PATH_RDY: u32 = 1 << 1;
/// `R_AX_WCPU_FW_CTRL`: enable WCPU firmware download (`BIT(0)`).
pub const B_AX_WCPU_FWDL_EN: u32 = 1 << 0;
/// `R_AX_WCPU_FW_CTRL`: `B_AX_WCPU_FWDL_STS_MASK` value indicating firmware checksum failure (`2`).
pub const RTW89_FWDL_CHECKSUM_FAIL: u8 = 2;
/// `R_AX_WCPU_FW_CTRL`: `B_AX_WCPU_FWDL_STS_MASK` value indicating security signature failure (`3`).
pub const RTW89_FWDL_SECURITY_FAIL: u8 = 3;
/// `R_AX_WCPU_FW_CTRL`: `B_AX_WCPU_FWDL_STS_MASK` value indicating chip version mismatch (`4`).
pub const RTW89_FWDL_CV_NOT_MATCH: u8 = 4;
/// `R_AX_WCPU_FW_CTRL`: `B_AX_WCPU_FWDL_STS_MASK` value indicating FWDL verified, FreeRTOS booting (`6`).
pub const RTW89_FWDL_WCPU_FWDL_RDY: u8 = 6;
/// `R_AX_WCPU_FW_CTRL`: `B_AX_WCPU_FWDL_STS_MASK` value indicating WCPU firmware init ready (`7`).
pub const RTW89_FWDL_WCPU_FW_INIT_RDY: u8 = 7;
/// `R_AX_WCPU_FW_CTRL`: combined expected ready value (`FWDL_EN | H2C_RDY | FWDL_RDY | INIT_RDY`).
pub const WCPU_FW_READY: u32 = ((RTW89_FWDL_WCPU_FW_INIT_RDY as u32) << B_AX_WCPU_FWDL_STS_SHIFT)
    | B_AX_FWDL_PATH_RDY
    | B_AX_H2C_PATH_RDY
    | B_AX_WCPU_FWDL_EN;

/// SPS digital power-on control 0 (`R_AX_SPS_DIG_ON_CTRL0`).
pub const R_AX_SPS_DIG_ON_CTRL0: u32 = 0x0200;
/// `R_AX_SPS_DIG_ON_CTRL0`: OCP L1 mask (`bits [15:13]`).
pub const B_AX_OCP_L1_MASK: u32 = 0x0000_E000;

/// LDO AON control 0 (`R_AX_LDO_AON_CTRL0`).
pub const R_AX_LDO_AON_CTRL0: u32 = 0x0218;
/// `R_AX_LDO_AON_CTRL0`: PD regulator L (`BIT(16)`).
pub const B_AX_PD_REGU_L: u32 = 1 << 16;

/// WLAN XTAL serial interface control (`R_AX_WLAN_XTAL_SI_CTRL`).
pub const R_AX_WLAN_XTAL_SI_CTRL: u32 = 0x0270;
/// `R_AX_WLAN_XTAL_SI_CTRL`: command busy/poll flag (`BIT(31)`, self-clearing).
pub const B_AX_WL_XTAL_SI_CMD_POLL: u32 = 1 << 31;
/// `R_AX_WLAN_XTAL_SI_CTRL`: write mode (`0`).
pub const XTAL_SI_NORMAL_WRITE: u32 = 0;
/// `R_AX_WLAN_XTAL_SI_CTRL`: read mode (`1`).
pub const XTAL_SI_NORMAL_READ: u32 = 1;

/// XTAL-SI register: `XTAL0` (`0x00`).
pub const XTAL_SI_XTAL0: u8 = 0x00;
/// XTAL-SI register: `XTAL3` (`0x03`).
pub const XTAL_SI_XTAL3: u8 = 0x03;
/// XTAL-SI register: WL RF path 0 (`XTAL_SI_WL_RFC_S0`).
pub const XTAL_SI_WL_RFC_S0: u8 = 0x80;
/// XTAL-SI register: WL RF path 1 (`XTAL_SI_WL_RFC_S1`).
pub const XTAL_SI_WL_RFC_S1: u8 = 0x81;
/// XTAL-SI register: analog WLAN power parameters (`XTAL_SI_ANAPAR_WL`).
pub const XTAL_SI_ANAPAR_WL: u8 = 0x90;
/// `XTAL_SI_ANAPAR_WL`: SRAM to RFC isolation (`BIT(7)`).
pub const XTAL_SI_SRAM2RFC: u8 = 1 << 7;
/// `XTAL_SI_ANAPAR_WL`: ground shutdown WLAN (`BIT(6)`).
pub const XTAL_SI_GND_SHDN_WL: u8 = 1 << 6;
/// `XTAL_SI_ANAPAR_WL`: shutdown WLAN (`BIT(5)`).
pub const XTAL_SI_SHDN_WL: u8 = 1 << 5;
/// `XTAL_SI_ANAPAR_WL`: RFC to RF isolation (`BIT(4)`).
pub const XTAL_SI_RFC2RF: u8 = 1 << 4;
/// `XTAL_SI_ANAPAR_WL`: off EI (`BIT(3)`).
pub const XTAL_SI_OFF_EI: u8 = 1 << 3;
/// `XTAL_SI_ANAPAR_WL`: off WEI (`BIT(2)`).
pub const XTAL_SI_OFF_WEI: u8 = 1 << 2;
/// `XTAL_SI_ANAPAR_WL`: power-on EI (`BIT(1)`).
pub const XTAL_SI_PON_EI: u8 = 1 << 1;
/// `XTAL_SI_ANAPAR_WL`: power-on WEI (`BIT(0)`).
pub const XTAL_SI_PON_WEI: u8 = 1 << 0;
/// XTAL-SI register: XMD 2 (`XTAL_SI_XTAL_XMD_2`).
pub const XTAL_SI_XTAL_XMD_2: u8 = 0x24;
/// `XTAL_SI_XTAL_XMD_2`: LDO LPS bits `[6:4]`.
pub const XTAL_SI_LDO_LPS: u8 = 0x70;
/// XTAL-SI register: XMD 4 (`XTAL_SI_XTAL_XMD_4`).
pub const XTAL_SI_XTAL_XMD_4: u8 = 0x26;
/// `XTAL_SI_XTAL_XMD_4`: LPS cap bits `[3:0]`.
pub const XTAL_SI_LPS_CAP: u8 = 0x0F;

/// LED1 pinmux function select (`R_AX_LED1_FUNC_SEL`).
pub const R_AX_LED1_FUNC_SEL: u32 = 0x02DC;
/// `R_AX_LED1_FUNC_SEL`: EESK pinmux mask V1 (`bits [27:24]`).
pub const B_AX_PINMUX_EESK_FUNC_SEL_V1_MASK: u32 = 0x0F00_0000;
/// `R_AX_LED1_FUNC_SEL`: BT log function select (`1`).
pub const PINMUX_EESK_FUNC_SEL_BT_LOG: u32 = 0x1;

/// GPIO0..15 / EECS / EESK / LED1 pull-low enable (`R_AX_GPIO0_15_EECS_EESK_LED1_PULL_LOW_EN`).
pub const R_AX_GPIO0_15_EECS_EESK_LED1_PULL_LOW_EN: u32 = 0x02E4;
/// Pull-low enable bits for EECS (`BIT(16)`), EESK (`BIT(17)`), LED1 (`BIT(18)`).
pub const B_AX_EECS_EESK_LED1_PULL_LOW: u32 = (1 << 16) | (1 << 17) | (1 << 18);

/// WLAN RF control (`R_AX_WLRF_CTRL`).
pub const R_AX_WLRF_CTRL: u32 = 0x02F0;
/// `R_AX_WLRF_CTRL`: AFC AFE digital reset/enable (`BIT(17)`).
pub const B_AX_AFC_AFEDIG: u32 = 1 << 17;

/// AFE off control 1 (`R_AX_AFE_OFF_CTRL1`).
pub const R_AX_AFE_OFF_CTRL1: u32 = 0x0444;
/// `R_AX_AFE_OFF_CTRL1`: path S1 LDO VSEL mask (`bits [25:24]`).
pub const B_AX_S1_LDO_VSEL_F_MASK: u32 = 0x0300_0000;
/// `R_AX_AFE_OFF_CTRL1`: path S0 LDO VSEL mask (`bits [22:21]`).
pub const B_AX_S0_LDO_VSEL_F_MASK: u32 = 0x0060_0000;

/// Indirect MAC memory address window selector (`R_AX_FILTER_MODEL_ADDR`).
pub const R_AX_FILTER_MODEL_ADDR: u32 = 0x0C04;
/// Indirect MAC memory data access aperture (`R_AX_INDIR_ACCESS_ENTRY`, 256 KiB BAR offset).
pub const R_AX_INDIR_ACCESS_ENTRY: u32 = 0x4_0000;
/// `RTW89_MAC_MEM_CPU_LOCAL` base address (`CPU_LOCAL_BASE_ADDR`).
pub const CPU_LOCAL_BASE_ADDR: u32 = 0x1800_3000;
/// `DMAC_TBL_BASE_ADDR` (`0x1880_0000`, 16 bytes per MACID).
pub const DMAC_TBL_BASE_ADDR: u32 = 0x1880_0000;
/// `CMAC_TBL_BASE_ADDR` (`0x1884_0000`, 32 bytes per MACID).
pub const CMAC_TBL_BASE_ADDR: u32 = 0x1884_0000;
/// `CCTL_INFO_SIZE` (`32` bytes per MACID in CMAC table).
pub const CCTL_INFO_SIZE: u32 = 32;
/// WCPU watchdog control offset inside `CPU_LOCAL` (`R_AX_WDT_CTRL`).
pub const R_AX_WDT_CTRL: u32 = 0x0040;
/// WCPU watchdog status offset inside `CPU_LOCAL` (`R_AX_WDT_STATUS`).
pub const R_AX_WDT_STATUS: u32 = 0x0044;
/// `R_AX_WDT_STATUS`: clear/ack watchdog interrupt (`BIT(8)`).
pub const B_AX_FS_WDT_INT: u32 = 1 << 8;
/// `R_AX_WDT_STATUS`: watchdog interrupt mask (`BIT(0)`).
pub const B_AX_FS_WDT_INT_MSK: u32 = 1 << 0;

// ---------------------------------------------------------------------------
// 2. RTL8852CE PCIe V1 (HAXI) DMA & Interrupt Registers (0x1000..0x30FF)
// ---------------------------------------------------------------------------

/// PCIe V1 HAXI init configuration 1 (`R_AX_HAXI_INIT_CFG1`, aliased `R_AX_PCIE_INIT_CFG1`).
pub const R_AX_HAXI_INIT_CFG1: u32 = 0x1000;
/// `R_AX_HAXI_INIT_CFG1`: WD DMA idle interval mask (`bits [31:28]`).
pub const B_AX_WD_ITVL_IDLE_V1_MASK: u32 = 0xF000_0000;
/// `R_AX_HAXI_INIT_CFG1`: WD DMA active interval mask (`bits [27:24]`).
pub const B_AX_WD_ITVL_ACT_V1_MASK: u32 = 0x0F00_0000;
/// `R_AX_HAXI_INIT_CFG1`: DMA mode mask (`bits [19:18]`, `0` = `DMA_MOD_PCIE_1B`).
pub const B_AX_DMA_MODE_MASK: u32 = 0x000C_0000;
/// `R_AX_HAXI_INIT_CFG1`: PCIe 1-byte DMA mode (`DMA_MOD_PCIE_1B = 0`).
pub const DMA_MOD_PCIE_1B: u32 = 0;
/// `R_AX_HAXI_INIT_CFG1`: stop AXI master (`BIT(17)`).
pub const B_AX_STOP_AXI_MST: u32 = 1 << 17;
/// `R_AX_HAXI_INIT_CFG1`: RX HCI DMA enable V1 (`BIT(15)`).
pub const B_AX_RXHCI_EN_V1: u32 = 1 << 15;
/// `R_AX_HAXI_INIT_CFG1`: RXBD mode V1 (`0` = packet mode, `1` = separated mode, `BIT(14)`).
pub const B_AX_RXBD_MODE_V1: u32 = 1 << 14;
/// `R_AX_HAXI_INIT_CFG1`: max RX DMA burst mask (`bits [9:8]`, `1` = 128B).
pub const B_AX_HAXI_MAX_RXDMA_MASK: u32 = 0x0000_0300;
/// `R_AX_HAXI_INIT_CFG1`: TX HCI DMA enable V1 (`BIT(7)`).
pub const B_AX_TXHCI_EN_V1: u32 = 1 << 7;
/// `R_AX_HAXI_INIT_CFG1`: reset BD RAM trigger (`BIT(3)`, self-clearing).
pub const B_AX_RST_BDRAM: u32 = 1 << 3;
/// `R_AX_HAXI_INIT_CFG1`: max TX DMA burst mask (`bits [1:0]`, `2` = 256B).
pub const B_AX_HAXI_MAX_TXDMA_MASK: u32 = 0x0000_0003;
/// 8852C V1 TX burst size = 256B (`MAC_AX_TX_BURST_V1_256B = 2`).
pub const MAC_AX_TX_BURST_V1_256B: u32 = 2;
/// 8852C V1 RX burst size = 128B (`MAC_AX_RX_BURST_V1_128B = 1`).
pub const MAC_AX_RX_BURST_V1_128B: u32 = 1;
/// 8852C WD DMA interval = 256 ns (`MAC_AX_WD_DMA_INTVL_256NS = 1`).
pub const MAC_AX_WD_DMA_INTVL_256NS: u32 = 1;

/// PCIe V1 HAXI DMA stop register 1 (`R_AX_HAXI_DMA_STOP1`).
pub const R_AX_HAXI_DMA_STOP1: u32 = 0x1010;
/// `R_AX_HAXI_DMA_STOP1`: stop PCIe I/O (`BIT(20)`).
pub const B_AX_STOP_PCIEIO: u32 = 1 << 20;
/// `R_AX_HAXI_DMA_STOP1`: stop WPDMA (`BIT(19)`).
pub const B_AX_STOP_WPDMA: u32 = 1 << 19;
/// `R_AX_HAXI_DMA_STOP1`: stop CH12 (FWDL/H2C, `BIT(18)`).
pub const B_AX_STOP_CH12: u32 = 1 << 18;
/// `R_AX_HAXI_DMA_STOP1`: stop CH9 (`BIT(17)`).
pub const B_AX_STOP_CH9: u32 = 1 << 17;
/// `R_AX_HAXI_DMA_STOP1`: stop CH8 (Mgmt, `BIT(16)`).
pub const B_AX_STOP_CH8: u32 = 1 << 16;
/// `R_AX_HAXI_DMA_STOP1`: stop all TX channels (`ACH0..ACH7, CH8, CH9, CH12`, bits `[18:8]`).
pub const B_AX_TX_STOP1_ALL: u32 = 0x0007_FF00;
/// `R_AX_HAXI_DMA_STOP1`: stop all TX + WPDMA + RXQ/RPQ channels (`0x000F_FF03`).
pub const B_AX_DMA_STOP1_ALL: u32 = B_AX_STOP_WPDMA | B_AX_TX_STOP1_ALL | 0x03;

/// TXBD RW pointer clear register 1 (`R_AX_TXBD_RWPTR_CLR1`).
pub const R_AX_TXBD_RWPTR_CLR1: u32 = 0x1014;
/// `R_AX_TXBD_RWPTR_CLR1`: clear ACH0..ACH7, CH8, CH9, CH12 pointers (`bits [10:0]`).
pub const B_AX_TXBD_CLR1_ALL: u32 = 0x0000_07FF;

/// PCIe V1 HAXI DMA busy status 1 (`R_AX_HAXI_DMA_BUSY1`).
pub const R_AX_HAXI_DMA_BUSY1: u32 = 0x101C;
/// `R_AX_HAXI_DMA_BUSY1`: TX channels busy check mask (`ACH0..ACH7, CH8, CH9, CH12`).
pub const B_AX_DMA_BUSY1_TX_MASK: u32 = 0x0007_FF00;

/// ACH0 (BE) TXBD descriptor count (16-bit, `R_AX_ACH0_TXBD_NUM`).
pub const R_AX_ACH0_TXBD_NUM: u32 = 0x1024;
/// CH8 (Mgmt/AWDL) TXBD descriptor count (16-bit, `R_AX_CH8_TXBD_NUM`).
pub const R_AX_CH8_TXBD_NUM: u32 = 0x1034;
/// CH12 (FWDL/H2C) TXBD descriptor count (16-bit, `R_AX_CH12_TXBD_NUM`).
pub const R_AX_CH12_TXBD_NUM: u32 = 0x1038;

/// ACH0 (BE) TXBD host/hw index doorbell (`R_AX_ACH0_TXBD_IDX`).
pub const R_AX_ACH0_TXBD_IDX: u32 = 0x1058;
/// CH8 (Mgmt/AWDL) TXBD host/hw index doorbell (`R_AX_CH8_TXBD_IDX`).
pub const R_AX_CH8_TXBD_IDX: u32 = 0x1078;
/// CH12 (FWDL/H2C) TXBD host/hw index doorbell (`R_AX_CH12_TXBD_IDX`).
pub const R_AX_CH12_TXBD_IDX: u32 = 0x1080;

/// HAXI Host Interrupt Mask Register 0 (`R_AX_HAXI_HIMR00`).
pub const R_AX_HAXI_HIMR00: u32 = 0x10B0;
/// HAXI Host Interrupt Status Register 0 (`R_AX_HAXI_HISR00`).
pub const R_AX_HAXI_HISR00: u32 = 0x10B4;
/// `R_AX_HAXI_HIMR00`/`HISR00`: RXQ DMA completion interrupt (`BIT(0)`).
pub const B_AX_RXDMA_INT_EN: u32 = 1 << 0;
/// `R_AX_HAXI_HIMR00`/`HISR00`: RPQ DMA completion interrupt (`BIT(2)`).
pub const B_AX_RPQDMA_INT_EN: u32 = 1 << 2;
/// `R_AX_HAXI_HIMR00`/`HISR00`: RX descriptor unavailable (`BIT(19)`).
pub const B_AX_RDU_INT_EN: u32 = 1 << 19;
/// `R_AX_HAXI_HIMR00`/`HISR00`: RPQBD full (`BIT(20)`).
pub const B_AX_RPQBD_FULL_INT_EN: u32 = 1 << 20;

/// PCIe V1 HAXI DMA stop register 2 (`R_AX_HAXI_DMA_STOP2`, CH10/CH11).
pub const R_AX_HAXI_DMA_STOP2: u32 = 0x11C0;
/// `R_AX_HAXI_DMA_STOP2`: stop CH10 + CH11 (`bits [1:0]`).
pub const B_AX_TX_STOP2_ALL: u32 = 0x0000_0003;

/// TXBD RW pointer clear register 2 V1 (`R_AX_TXBD_RWPTR_CLR2_V1`, CH10/CH11).
pub const R_AX_TXBD_RWPTR_CLR2_V1: u32 = 0x11C4;
/// `R_AX_TXBD_RWPTR_CLR2_V1`: clear CH10 + CH11 (`bits [1:0]`).
pub const B_AX_TXBD_CLR2_ALL: u32 = 0x0000_0003;

/// PCIe V1 HAXI DMA busy status 2 (`R_AX_HAXI_DMA_BUSY2`, CH10/CH11).
pub const R_AX_HAXI_DMA_BUSY2: u32 = 0x11C8;
/// HAXI Host Interrupt Mask Register 1 (`R_AX_HAXI_HIMR10`).
pub const R_AX_HAXI_HIMR10: u32 = 0x11E0;

/// RXBD RW pointer clear register V1 (`R_AX_RXBD_RWPTR_CLR_V1`).
pub const R_AX_RXBD_RWPTR_CLR_V1: u32 = 0x1200;
/// `R_AX_RXBD_RWPTR_CLR_V1`: clear RXQ + RPQ (`bits [1:0]`).
pub const B_AX_RXBD_CLR_ALL: u32 = 0x0000_0003;

/// HAXI expansion control (`R_AX_HAXI_EXP_CTRL`).
pub const R_AX_HAXI_EXP_CTRL: u32 = 0x1204;
/// `R_AX_HAXI_EXP_CTRL`: max tag number mask (`bits [2:0]`, `7` = 8 tags).
pub const B_AX_MAX_TAG_NUM_V1_MASK: u32 = 0x0000_0007;
/// `R_AX_HAXI_EXP_CTRL`: 8 multi-tags (`MAC_AX_TAG_NUM_8 = 7`).
pub const MAC_AX_TAG_NUM_8: u32 = 7;

/// PCIe V1 HAXI DMA busy status 3 (`R_AX_HAXI_DMA_BUSY3`, RXQ/RPQ).
pub const R_AX_HAXI_DMA_BUSY3: u32 = 0x1208;
/// `R_AX_HAXI_DMA_BUSY3`: RXQ + RPQ busy mask (`bits [1:0]`).
pub const B_AX_RXDMA_BUSY_MASK: u32 = 0x0000_0003;

/// RXQ RXBD descriptor count V1 (16-bit, `R_AX_RXQ_RXBD_NUM_V1`).
pub const R_AX_RXQ_RXBD_NUM_V1: u32 = 0x1210;
/// RPQ RXBD descriptor count V1 (16-bit, `R_AX_RPQ_RXBD_NUM_V1`).
pub const R_AX_RPQ_RXBD_NUM_V1: u32 = 0x1212;
/// RXQ RXBD host/hw index V1 (`R_AX_RXQ_RXBD_IDX_V1`: `[11:0]` host, `[27:16]` hw).
pub const R_AX_RXQ_RXBD_IDX_V1: u32 = 0x1218;
/// RPQ RXBD host/hw index V1 (`R_AX_RPQ_RXBD_IDX_V1`).
pub const R_AX_RPQ_RXBD_IDX_V1: u32 = 0x121C;

/// RXQ RXBD ring base DMA address low 32 bits V1 (`R_AX_RXQ_RXBD_DESA_L_V1`).
pub const R_AX_RXQ_RXBD_DESA_L_V1: u32 = 0x1220;
/// RXQ RXBD ring base DMA address high 32 bits V1 (`R_AX_RXQ_RXBD_DESA_H_V1`).
pub const R_AX_RXQ_RXBD_DESA_H_V1: u32 = 0x1224;
/// RPQ RXBD ring base DMA address low 32 bits V1 (`R_AX_RPQ_RXBD_DESA_L_V1`).
pub const R_AX_RPQ_RXBD_DESA_L_V1: u32 = 0x1228;
/// RPQ RXBD ring base DMA address high 32 bits V1 (`R_AX_RPQ_RXBD_DESA_H_V1`).
pub const R_AX_RPQ_RXBD_DESA_H_V1: u32 = 0x122C;

/// ACH0 (BE) TXBD ring base DMA address low 32 bits V1 (`R_AX_ACH0_TXBD_DESA_L_V1`).
pub const R_AX_ACH0_TXBD_DESA_L_V1: u32 = 0x1230;
/// ACH0 (BE) TXBD ring base DMA address high 32 bits V1 (`R_AX_ACH0_TXBD_DESA_H_V1`).
pub const R_AX_ACH0_TXBD_DESA_H_V1: u32 = 0x1234;
/// CH8 (Mgmt/AWDL) TXBD ring base DMA address low 32 bits V1 (`R_AX_CH8_TXBD_DESA_L_V1`).
pub const R_AX_CH8_TXBD_DESA_L_V1: u32 = 0x1270;
/// CH8 (Mgmt/AWDL) TXBD ring base DMA address high 32 bits V1 (`R_AX_CH8_TXBD_DESA_H_V1`).
pub const R_AX_CH8_TXBD_DESA_H_V1: u32 = 0x1274;
/// CH12 (FWDL/H2C) TXBD ring base DMA address low 32 bits V1 (`R_AX_CH12_TXBD_DESA_L_V1`).
pub const R_AX_CH12_TXBD_DESA_L_V1: u32 = 0x1280;
/// CH12 (FWDL/H2C) TXBD ring base DMA address high 32 bits V1 (`R_AX_CH12_TXBD_DESA_H_V1`).
pub const R_AX_CH12_TXBD_DESA_H_V1: u32 = 0x1284;

/// ACH0 BD RAM allocation control V1 (`R_AX_ACH0_BDRAM_CTRL_V1`).
pub const R_AX_ACH0_BDRAM_CTRL_V1: u32 = 0x1300;
/// CH8 BD RAM allocation control V1 (`R_AX_CH8_BDRAM_CTRL_V1`).
pub const R_AX_CH8_BDRAM_CTRL_V1: u32 = 0x1320;
/// CH12 BD RAM allocation control V1 (`R_AX_CH12_BDRAM_CTRL_V1`).
pub const R_AX_CH12_BDRAM_CTRL_V1: u32 = 0x1328;

/// Encodes a BD RAM allocation descriptor (`start_idx`, `max_num`, `min_num`).
pub const fn encode_bdram(start_idx: u8, max_num: u8, min_num: u8) -> u32 {
    (start_idx as u32) | ((max_num as u32) << 8) | ((min_num as u32) << 16)
}

/// WP high-address selector base (`R_AX_WP_ADDR_H_SEL0_3`..`SEL12_15`, 4×32-bit).
pub const R_AX_WP_ADDR_H_SEL0_3: u32 = 0x1334;

/// Master PCIe Host Interrupt Mask Register V1 (`R_AX_PCIE_HIMR00_V1`).
pub const R_AX_PCIE_HIMR00_V1: u32 = 0x30B0;
/// Master PCIe Host Interrupt Status Register V1 (`R_AX_PCIE_HISR00_V1`).
pub const R_AX_PCIE_HISR00_V1: u32 = 0x30B4;
/// `R_AX_PCIE_HIMR00_V1`: AXI DMA indicator interrupt enable (`BIT(29)`).
pub const B_AX_HCI_AXIDMA_INT_EN: u32 = 1 << 29;
/// `R_AX_PCIE_HIMR00_V1`: HS1ISR indicator interrupt enable (`BIT(25)`).
pub const B_AX_HS1ISR_IND_INT_EN: u32 = 1 << 25;
/// `R_AX_PCIE_HIMR00_V1`: HS0ISR indicator interrupt enable (`BIT(24)`).
pub const B_AX_HS0ISR_IND_INT_EN: u32 = 1 << 24;

// ---------------------------------------------------------------------------
// 2b. RTL8852CE HCI Function Enable V1, HCI Flow Control (HFC) V1 & DLE (WDE/PLE)
// ---------------------------------------------------------------------------

/// RTL8852CE HCI function enable V1 (`R_AX_HCI_FUNC_EN_V1`, `0x7880`, NOT V0 `0x8380`).
pub const R_AX_HCI_FUNC_EN_V1: u32 = 0x7880;
/// `R_AX_HCI_FUNC_EN_V1`: HCI RX DMA enable (`BIT(1)`).
pub const B_AX_HCI_RXDMA_EN: u32 = 1 << 1;
/// `R_AX_HCI_FUNC_EN_V1`: HCI TX DMA enable (`BIT(0)`).
pub const B_AX_HCI_TXDMA_EN: u32 = 1 << 0;

/// HCI Flow Control (HFC) V1 control register (`R_AX_HCI_FC_CTRL_V1`).
pub const R_AX_HCI_FC_CTRL_V1: u32 = 0x1700;
/// `R_AX_HCI_FC_CTRL_V1`: CH12 full condition mask (`bits [11:10]`).
pub const B_AX_HCI_FC_CH12_FULL_COND_MASK: u32 = 0x0000_0C00;
/// `R_AX_HCI_FC_CTRL_V1`: WP CH8..11 full condition mask (`bits [9:8]`).
pub const B_AX_HCI_FC_WP_CH811_FULL_COND_MASK: u32 = 0x0000_0300;
/// `R_AX_HCI_FC_CTRL_V1`: WP CH0..7 full condition mask (`bits [7:6]`).
pub const B_AX_HCI_FC_WP_CH07_FULL_COND_MASK: u32 = 0x0000_00C0;
/// `R_AX_HCI_FC_CTRL_V1`: WD CH0..11 full condition mask (`bits [5:4]`).
pub const B_AX_HCI_FC_WD_FULL_COND_MASK: u32 = 0x0000_0030;
/// `R_AX_HCI_FC_CTRL_V1`: CH12 (H2C/FWDL) flow-control enable (`BIT(3)`).
pub const B_AX_HCI_FC_CH12_EN: u32 = 1 << 3;
/// `R_AX_HCI_FC_CTRL_V1`: HFC mode mask (`bits [2:1]`, `0` = `RTW89_HCIFC_POH`).
pub const B_AX_HCI_FC_MODE_MASK: u32 = 0x0000_0006;
/// `R_AX_HCI_FC_CTRL_V1`: HFC data-channel enable (`BIT(0)`).
pub const B_AX_HCI_FC_EN: u32 = 1 << 0;

/// HFC V1 per-channel precaution page control (`R_AX_CH_PAGE_CTRL_V1`).
pub const R_AX_CH_PAGE_CTRL_V1: u32 = 0x1704;
/// HFC V1 ACH0..B1HI page control base (`R_AX_ACH0_PAGE_CTRL_V1`, 12 × 4-byte regs).
pub const R_AX_ACH0_PAGE_CTRL_V1: u32 = 0x1710;
/// HFC V1 public page group 0/1 control (`R_AX_PUB_PAGE_CTRL1_V1`).
pub const R_AX_PUB_PAGE_CTRL1_V1: u32 = 0x1790;
/// HFC V1 public page max control (`R_AX_PUB_PAGE_CTRL2_V1`).
pub const R_AX_PUB_PAGE_CTRL2_V1: u32 = 0x1794;
/// HFC V1 WP page precaution control (`R_AX_WP_PAGE_CTRL1_V1`).
pub const R_AX_WP_PAGE_CTRL1_V1: u32 = 0x17A0;
/// HFC V1 WP page threshold control (`R_AX_WP_PAGE_CTRL2_V1`).
pub const R_AX_WP_PAGE_CTRL2_V1: u32 = 0x17A4;

/// `R_AX_ACH*_PAGE_CTRL_V1`: group 1 select bit (`BIT(31)`).
pub const B_AX_HFC_GRP1: u32 = 1 << 31;

/// PHY register access cycle enable (`R_AX_PHYREG_SET`, 8-bit).
pub const R_AX_PHYREG_SET: u32 = 0x8040;
/// `R_AX_PHYREG_SET`: enable all PHY register cycles (`0x08`).
pub const PHYREG_SET_ALL_CYCLE: u8 = 0x08;

/// WDE packet buffer configuration (`R_AX_WDE_PKTBUF_CFG`).
pub const R_AX_WDE_PKTBUF_CFG: u32 = 0x8C08;
/// WDE quota 0 configuration register (`R_AX_WDE_QTA0_CFG`, HIF).
pub const R_AX_WDE_QTA0_CFG: u32 = 0x8C40;
/// WDE quota 1 configuration register (`R_AX_WDE_QTA1_CFG`, WCPU).
pub const R_AX_WDE_QTA1_CFG: u32 = 0x8C44;
/// WDE quota 3 configuration register (`R_AX_WDE_QTA3_CFG`, PKT_IN).
pub const R_AX_WDE_QTA3_CFG: u32 = 0x8C4C;
/// WDE quota 4 configuration register (`R_AX_WDE_QTA4_CFG`, CPU_IO).
pub const R_AX_WDE_QTA4_CFG: u32 = 0x8C50;
/// WDE init ready status (`R_AX_WDE_INI_STATUS`).
pub const R_AX_WDE_INI_STATUS: u32 = 0x8D00;
/// `R_AX_WDE_INI_STATUS`: WDE queue + buffer manager ready (`0x3`).
pub const WDE_MGN_INI_RDY: u32 = 0x0000_0003;

/// PLE packet buffer configuration (`R_AX_PLE_PKTBUF_CFG`).
pub const R_AX_PLE_PKTBUF_CFG: u32 = 0x9008;
/// PLE quota 0..11 configuration base (`R_AX_PLE_QTA0_CFG`, stride 4 bytes).
pub const R_AX_PLE_QTA0_CFG: u32 = 0x9040;
/// PLE init ready status (`R_AX_PLE_INI_STATUS`).
pub const R_AX_PLE_INI_STATUS: u32 = 0x9100;
/// `R_AX_PLE_INI_STATUS`: PLE queue + buffer manager ready (`0x3`).
pub const PLE_MGN_INI_RDY: u32 = 0x0000_0003;

/// DLE boundary unit (8 KiB = `DLE_BOUND_UNIT`).
pub const DLE_BOUND_UNIT: u32 = 8192;
/// `R_AX_WDE_PKTBUF_CFG`: 64-byte WDE page selector (`S_AX_WDE_PAGE_SEL_64 = 0`).
pub const S_AX_WDE_PAGE_SEL_64: u32 = 0;
/// `R_AX_PLE_PKTBUF_CFG`: 128-byte PLE page selector (`S_AX_PLE_PAGE_SEL_128 = 1`).
pub const S_AX_PLE_PAGE_SEL_128: u32 = 1;

/// Encodes a WDE/PLE quota register (`min` in bits `[11:0]`, `max` in bits `[27:16]`).
pub const fn encode_dle_quota(min_pages: u16, max_pages: u16) -> u32 {
    ((min_pages as u32) & 0x0FFF) | (((max_pages as u32) & 0x0FFF) << 16)
}

/// Encodes a WDE/PLE `PKTBUF_CFG` register (`page_sel` `[1:0]`, `start_bound` `[13:8]`, `free_pages` `[28:16]`).
pub const fn encode_dle_pktbuf_cfg(page_sel: u32, start_bound: u32, free_pages: u32) -> u32 {
    (page_sel & 0x03) | ((start_bound & 0x3F) << 8) | ((free_pages & 0x1FFF) << 16)
}

/// RTL8852CE `RTW89_QTA_DLFW` WDE min quotas `(hif, wcpu, pkt_in, cpu_io)` (`wde_qt17` + `ext wcpu=60`).
pub const WDE_QT_DLFW_8852C_MIN: [u16; 4] = [0, 60, 0, 0];
/// RTL8852CE `RTW89_QTA_DLFW` WDE max quotas `(hif, wcpu, pkt_in, cpu_io)` (`wde_qt17`).
pub const WDE_QT_DLFW_8852C_MAX: [u16; 4] = [0, 0, 0, 0];

/// RTL8852CE `RTW89_QTA_DLFW` PLE min quotas (12 entries: `ple_qt44`).
pub const PLE_QT_DLFW_8852C_MIN: [u16; 12] = [0, 0, 16, 256, 0, 0, 0, 0, 0, 0, 0, 0];
/// RTL8852CE `RTW89_QTA_DLFW` PLE max quotas (12 entries: `ple_qt45`).
pub const PLE_QT_DLFW_8852C_MAX: [u16; 12] = [0, 0, 32, 256, 0, 0, 0, 0, 0, 0, 0, 0];

/// RTL8852CE `RTW89_QTA_SCC` WDE min/max quotas `(hif, wcpu, pkt_in, cpu_io)` (`wde_qt18`).
pub const WDE_QT_SCC_8852C: [u16; 4] = [3228, 60, 0, 40];

/// RTL8852CE `RTW89_QTA_SCC` PLE min quotas (12 entries: `ple_qt46`).
pub const PLE_QT_SCC_8852C_MIN: [u16; 12] = [525, 0, 16, 20, 13, 13, 178, 0, 32, 62, 8, 16];
/// RTL8852CE `RTW89_QTA_SCC` PLE max quotas (12 entries: `ple_qt47`).
pub const PLE_QT_SCC_8852C_MAX: [u16; 12] =
    [525, 0, 32, 20, 1034, 13, 1199, 0, 1053, 62, 160, 1037];

/// RTL8852CE PCIe HFC channel table `(min, max, grp1)` for `ACH0..ACH7, B0MGQ, B0HIQ, B1MGQ, B1HIQ`.
pub const HFC_CHCFG_PCIE_8852C: [(u16, u16, bool); 12] = [
    (13, 1614, false), // ACH0
    (13, 1614, false), // ACH1
    (13, 1614, false), // ACH2
    (13, 1614, false), // ACH3
    (13, 1614, true),  // ACH4
    (13, 1614, true),  // ACH5
    (13, 1614, true),  // ACH6
    (13, 1614, true),  // ACH7
    (13, 1614, false), // B0MGQ (CH8)
    (13, 1614, false), // B0HIQ (CH9)
    (13, 1614, true),  // B1MGQ (CH10)
    (13, 1614, true),  // B1HIQ (CH11)
];

/// RTL8852CE DMAC pre-init function enable mask (`rtw89_mac_hci_func_en_ax` for 8852C).
pub const DMAC_FUNC_PRE_EN_8852C: u32 = (1 << 30) | (1 << 29) | (1 << 22) | (1 << 18) | (1 << 14);
/// `R_AX_DMAC_FUNC_EN`: WDE + PLE enable bits (`B_AX_DLE_WDE_EN | B_AX_DLE_PLE_EN`).
pub const B_AX_DLE_WDE_PLE_EN: u32 = (1 << 26) | (1 << 23);
/// `R_AX_DMAC_CLK_EN`: dispatcher clock enable (`B_AX_DISPATCHER_CLK_EN`).
pub const B_AX_DISPATCHER_CLK_EN: u32 = 1 << 18;
/// `R_AX_DMAC_CLK_EN`: WDE + PLE clock enable (`B_AX_DLE_WDE_CLK_EN | B_AX_DLE_PLE_CLK_EN`).
pub const B_AX_DLE_WDE_PLE_CLK_EN: u32 = (1 << 26) | (1 << 23);

// ---------------------------------------------------------------------------
// 3. DMAC & CMAC Registers (0x8400..0xCEFF)
// ---------------------------------------------------------------------------

/// DMAC function enable (`R_AX_DMAC_FUNC_EN`).
pub const R_AX_DMAC_FUNC_EN: u32 = 0x8400;
/// Full RTL8852CE DMAC function enable mask from `rtw8852c_pwr_on_func`.
pub const DMAC_FUNC_EN_8852C: u32 = (1 << 30) // MAC_FUNC_EN
    | (1 << 29) // DMAC_FUNC_EN
    | (1 << 28) // MPDU_PROC_EN
    | (1 << 27) // WD_RLS_EN
    | (1 << 26) // DLE_WDE_EN
    | (1 << 25) // TXPKT_CTRL_EN
    | (1 << 24) // STA_SCH_EN
    | (1 << 23) // DLE_PLE_EN
    | (1 << 22) // PKT_BUF_EN
    | (1 << 21) // DMAC_TBL_EN
    | (1 << 20) // PKT_IN_EN
    | (1 << 19) // DLE_CPUIO_EN
    | (1 << 18) // DISPATCHER_EN
    | (1 << 17) // BBRPT_EN
    | (1 << 16) // MAC_SEC_EN
    | (1 << 15) // MAC_UN_EN
    | (1 << 14); // H_AXIDMA_EN

/// DMAC clock enable (`R_AX_DMAC_CLK_EN`).
pub const R_AX_DMAC_CLK_EN: u32 = 0x8404;
/// Standard RTL8852CE DMAC clock enable mask.
pub const DMAC_CLK_EN_8852C: u32 = (1 << 27)
    | (1 << 26)
    | (1 << 25)
    | (1 << 24)
    | (1 << 23)
    | (1 << 20)
    | (1 << 19)
    | (1 << 18)
    | (1 << 17)
    | (1 << 16)
    | (1 << 9);

/// TX address-info mode setting (`R_AX_TX_ADDRESS_INFO_MODE_SETTING`).
pub const R_AX_TX_ADDRESS_INFO_MODE_SETTING: u32 = 0x8810;
/// `R_AX_TX_ADDRESS_INFO_MODE_SETTING`: select 8-byte / truncated host addr info (`BIT(0)`).
pub const B_AX_HOST_ADDR_INFO_8B_SEL: u32 = 1 << 0;

/// Packet-in setting (`R_AX_PKTIN_SETTING`).
pub const R_AX_PKTIN_SETTING: u32 = 0x9A00;
/// `R_AX_PKTIN_SETTING`: WD address info length mode (`BIT(1)`, 0 for truncated mode).
pub const B_AX_WD_ADDR_INFO_LENGTH: u32 = 1 << 1;

/// WD release configuration (`R_AX_WDRLS_CFG`, `0x9408`).
pub const R_AX_WDRLS_CFG: u32 = 0x9408;
/// `R_AX_WDRLS_CFG`: WD release mode mask (`bits [1:0]`, `0` = `RTW89_RPR_MODE_POH`).
pub const B_AX_WDRLS_MODE_MASK: u32 = 0x0000_0003;
/// PCIe POH release report mode (`RTW89_RPR_MODE_POH = 0`).
pub const RTW89_RPR_MODE_POH: u32 = 0;

/// Release report 0 config 0 (`R_AX_RLSRPT0_CFG0`, `0x9410`).
pub const R_AX_RLSRPT0_CFG0: u32 = 0x9410;
/// `R_AX_RLSRPT0_CFG0`: filter map mask (`bits [27:24]`).
pub const B_AX_RLSRPT0_FLTR_MAP_MASK: u32 = 0x0F00_0000;
/// Release report 0 config 1 (`R_AX_RLSRPT0_CFG1`, `0x9414`).
pub const R_AX_RLSRPT0_CFG1: u32 = 0x9414;
/// `R_AX_RLSRPT0_CFG1`: aggregation count mask (`bits [7:0]`).
pub const B_AX_RLSRPT0_AGGNUM_MASK: u32 = 0x0000_00FF;
/// `R_AX_RLSRPT0_CFG1`: timeout mask (`bits [23:16]`).
pub const B_AX_RLSRPT0_TO_MASK: u32 = 0x00FF_0000;

/// MPDU processor control (`R_AX_MPDU_PROC`, `0x9C00`).
pub const R_AX_MPDU_PROC: u32 = 0x9C00;
/// `R_AX_MPDU_PROC`: append FCS (`BIT(0)`).
pub const B_AX_APPEND_FCS: u32 = 1 << 0;
/// `R_AX_MPDU_PROC`: accept ICV error (`BIT(1)`).
pub const B_AX_A_ICV_ERR: u32 = 1 << 1;
/// Action frame forwarding table 0 (`R_AX_ACTION_FWD0`, `0x9C04`).
pub const R_AX_ACTION_FWD0: u32 = 0x9C04;
/// Default MPDU processor action forwarding map (`TRXCFG_MPDU_PROC_ACT_FRWD`).
pub const TRXCFG_MPDU_PROC_ACT_FRWD: u32 = 0x02A9_5A95;
/// Trigger frame forwarding table (`R_AX_TF_FWD`, `0x9C14`).
pub const R_AX_TF_FWD: u32 = 0x9C14;
/// Default trigger frame forwarding map (`TRXCFG_MPDU_PROC_TF_FRWD`).
pub const TRXCFG_MPDU_PROC_TF_FRWD: u32 = 0x0000_AA55;
/// Cut A-MSDU control (`R_AX_CUT_AMSDU_CTRL`, `0x9C40`).
pub const R_AX_CUT_AMSDU_CTRL: u32 = 0x9C40;
/// Default cut A-MSDU config (`TRXCFG_MPDU_PROC_CUT_CTRL`).
pub const TRXCFG_MPDU_PROC_CUT_CTRL: u32 = 0x010E_05F0;

/// Security engine control (`R_AX_SEC_ENG_CTRL`, `0x9D00`).
pub const R_AX_SEC_ENG_CTRL: u32 = 0x9D00;
/// `R_AX_SEC_ENG_CTRL`: TX encryption enable (`BIT(0)`).
pub const B_AX_SEC_TX_ENC: u32 = 1 << 0;
/// `R_AX_SEC_ENG_CTRL`: RX decryption enable (`BIT(1)`).
pub const B_AX_SEC_RX_DEC: u32 = 1 << 1;
/// `R_AX_SEC_ENG_CTRL`: broadcast decrypt (`BIT(2)`).
pub const B_AX_BC_DEC: u32 = 1 << 2;
/// `R_AX_SEC_ENG_CTRL`: multicast decrypt (`BIT(3)`).
pub const B_AX_MC_DEC: u32 = 1 << 3;
/// `R_AX_SEC_ENG_CTRL`: unicast mgmt decrypt (`BIT(4)`, 8852C).
pub const B_AX_UC_MGNT_DEC: u32 = 1 << 4;
/// `R_AX_SEC_ENG_CTRL`: WEP/TKIP clock enable (`BIT(8)`).
pub const B_AX_CLK_EN_WEP_TKIP: u32 = 1 << 8;
/// `R_AX_SEC_ENG_CTRL`: WAPI clock enable (`BIT(9)`).
pub const B_AX_CLK_EN_WAPI: u32 = 1 << 9;
/// `R_AX_SEC_ENG_CTRL`: CCMP/GCMP clock enable (`BIT(10)`).
pub const B_AX_CLK_EN_CGCMP: u32 = 1 << 10;
/// `R_AX_SEC_ENG_CTRL`: TX partial mode (`BIT(11)`).
pub const B_AX_TX_PARTIAL_MODE: u32 = 1 << 11;
/// Security MPDU processor (`R_AX_SEC_MPDU_PROC`, `0x9D04`).
pub const R_AX_SEC_MPDU_PROC: u32 = 0x9D04;
/// `R_AX_SEC_MPDU_PROC`: append MIC (`BIT(0)`).
pub const B_AX_APPEND_MIC: u32 = 1 << 0;
/// `R_AX_SEC_MPDU_PROC`: append ICV (`BIT(1)`).
pub const B_AX_APPEND_ICV: u32 = 1 << 1;
/// Security debug 1 (`R_AX_SEC_DEBUG1`, `0x9D1C`).
pub const R_AX_SEC_DEBUG1: u32 = 0x9D1C;
/// `R_AX_SEC_DEBUG1`: TX timeout select mask (`bits [31:30]`).
pub const B_AX_TX_TIMEOUT_SEL_MASK: u32 = 0xC000_0000;
/// `R_AX_SEC_DEBUG1`: 8852C TX timeout value (`0x2`).
pub const AX_TX_TO_VAL: u32 = 0x2;

/// Station scheduler control (`R_AX_SS_CTRL`, `0x9E10`).
pub const R_AX_SS_CTRL: u32 = 0x9E10;
/// `R_AX_SS_CTRL`: enable station scheduler (`BIT(0)`).
pub const B_AX_SS_EN: u32 = 1 << 0;
/// `R_AX_SS_CTRL`: non-empty SS2F info enable (`BIT(28)`).
pub const B_AX_SS_NONEMPTY_SS2FINFO_EN: u32 = 1 << 28;
/// `R_AX_SS_CTRL`: warm init flag (`BIT(29)`).
pub const B_AX_SS_WARM_INIT_FLG: u32 = 1 << 29;
/// `R_AX_SS_CTRL`: STA scheduler init done (`BIT(31)`).
pub const B_AX_SS_INIT_DONE_1: u32 = 1 << 31;
/// SS2F info path (`R_AX_SS2FINFO_PATH`, `0x9E50`).
pub const R_AX_SS2FINFO_PATH: u32 = 0x9E50;
/// `R_AX_SS2FINFO_PATH`: destination queue mask (`bits [13:8]`).
pub const B_AX_SS_DEST_QUEUE_MASK: u32 = 0x0000_3F00;
/// `R_AX_SS2FINFO_PATH`: WLCPU path (`0x0A`).
pub const SS2F_PATH_WLCPU: u32 = 0x0A;

/// TX packet controller Band 0 preload config 0 (`R_AX_TXPKTCTL_B0_PRELD_CFG0`, `0x9F48`).
pub const R_AX_TXPKTCTL_B0_PRELD_CFG0: u32 = 0x9F48;
/// `R_AX_TXPKTCTL_B0_PRELD_CFG0`: max preload size mask (`bits [25:16]`).
pub const B_AX_B0_PRELD_USEMAXSZ_MASK: u32 = 0x03FF_0000;
/// `R_AX_TXPKTCTL_B0_PRELD_CFG0`: preload function enable (`BIT(31)`).
pub const B_AX_B0_PRELD_FEN: u32 = 1 << 31;
/// TX packet controller Band 0 preload config 1 (`R_AX_TXPKTCTL_B0_PRELD_CFG1`, `0x9F4C`).
pub const R_AX_TXPKTCTL_B0_PRELD_CFG1: u32 = 0x9F4C;
/// `R_AX_TXPKTCTL_B0_PRELD_CFG1`: next TX end window mask (`bits [11:8]`).
pub const B_AX_B0_PRELD_NXT_TXENDWIN_MASK: u32 = 0x0000_0F00;
/// `R_AX_TXPKTCTL_B0_PRELD_CFG1`: next reserve min size mask (`bits [7:0]`).
pub const B_AX_B0_PRELD_NXT_RSVMINSZ_MASK: u32 = 0x0000_00FF;
/// RTL8852C Band 0 preload max size (`PRELD_B0_ENT_NUM (10) * PRELD_AMSDU_SIZE (52)` = `520`).
pub const PRELD_B0_MAX_SIZE_8852C: u32 = 10 * 52;
/// RTL8852C Band 0 preload min reserved size (`PRELD_AMSDU_SIZE = 52`).
pub const PRELD_AMSDU_SIZE: u32 = 52;
/// RTL8852C Band 0 preload next window (`PRELD_NEXT_WND = 1`).
pub const PRELD_NEXT_WND: u32 = 1;

/// CMAC band 0 function enable (`R_AX_CMAC_FUNC_EN`).
pub const R_AX_CMAC_FUNC_EN: u32 = 0xC000;
/// Full RTL8852CE CMAC0 function enable mask from `rtw8852c_pwr_on_func`.
pub const CMAC_FUNC_EN_8852C: u32 = (1 << 30) // CMAC_EN
    | (1 << 29) // CMAC_TXEN
    | (1 << 28) // CMAC_RXEN
    | (1 << 15) // FORCE_CMACREG_GCKEN
    | (1 << 5)  // PHYINTF_EN
    | (1 << 4)  // CMAC_DMA_EN
    | (1 << 3)  // PTCLTOP_EN
    | (1 << 2)  // SCHEDULER_EN
    | (1 << 1)  // TMAC_EN
    | (1 << 0); // RMAC_EN

/// CMAC band 0 clock enable (`R_AX_CK_EN`).
pub const R_AX_CK_EN: u32 = 0xC004;
/// Standard CMAC0 clock enable mask.
pub const CMAC_CLK_EN_ALL: u32 =
    (1 << 30) | (1 << 5) | (1 << 4) | (1 << 3) | (1 << 2) | (1 << 1) | (1 << 0);

/// WMAC RF bandwidth mode (`R_AX_WMAC_RFMOD`, 8-bit).
pub const R_AX_WMAC_RFMOD: u32 = 0xC010;
/// `R_AX_WMAC_RFMOD` bandwidth mask (`bits [1:0]`).
pub const B_AX_WMAC_RFMOD_MASK: u8 = 0x03;

/// TX sub-carrier primary-channel encoding (`R_AX_TX_SUB_CARRIER_VALUE`).
pub const R_AX_TX_SUB_CARRIER_VALUE: u32 = 0xC088;

/// PTCL RRSR1 (`R_AX_PTCL_RRSR1`, `0xC090`).
pub const R_AX_PTCL_RRSR1: u32 = 0xC090;
/// `R_AX_PTCL_RRSR1`: RSC mask (`bits [7:6]`, 8852C sets `2`).
pub const B_AX_RSC_MASK: u32 = 0x0000_00C0;

/// Scheduler pre-backoff config 0 (`R_AX_PREBKF_CFG_0`, `0xC338`).
pub const R_AX_PREBKF_CFG_0: u32 = 0xC338;
/// `R_AX_PREBKF_CFG_0`: pre-backoff time mask (`bits [4:0]`).
pub const B_AX_PREBKF_TIME_MASK: u32 = 0x0000_001F;
/// 24 us pre-backoff (`SCH_PREBKF_24US = 0x18`).
pub const SCH_PREBKF_24US: u32 = 0x18;
/// Scheduler pre-backoff config 1 (`R_AX_PREBKF_CFG_1`, `0xC33C`).
pub const R_AX_PREBKF_CFG_1: u32 = 0xC33C;
/// `R_AX_PREBKF_CFG_1`: SIFS MACTXEN T1 mask (`bits [6:0]`).
pub const B_AX_SIFS_MACTXEN_T1_MASK: u32 = 0x0000_007F;
/// RTL8852C SIFS MACTXEN T1 (`SIFS_MACTXEN_T1_V1 = 0x41`).
pub const SIFS_MACTXEN_T1_V1: u32 = 0x41;
/// Scheduler CCA config 0 (`R_AX_CCA_CFG_0`, `0xC340`).
pub const R_AX_CCA_CFG_0: u32 = 0xC340;
/// `R_AX_CCA_CFG_0`: BTCCA enable (`BIT(5)`).
pub const B_AX_BTCCA_EN: u32 = 1 << 5;
/// Scheduler contention TX enable (`R_AX_CTN_TXEN`, `0xC348`).
pub const R_AX_CTN_TXEN: u32 = 0xC348;
/// `R_AX_CTN_TXEN`: enable all contention TX queues (`0xFFFF`).
pub const B_AX_CTN_TXEN_ALL_MASK: u32 = 0x0000_FFFF;

/// Band 0 CCA control (`R_AX_CCA_CONTROL`, `0xC390`).
pub const R_AX_CCA_CONTROL: u32 = 0xC390;
/// `R_AX_CCA_CONTROL`: bits set by `cca_ctrl_init_ax`.
pub const CCA_CONTROL_SET_AX: u32 = (1 << 30) // TB_CHK_BASIC_NAV
    | (1 << 29) // TB_CHK_BTCCA
    | (1 << 28) // TB_CHK_EDCCA
    | (1 << 24) // TB_CHK_CCA_P20
    | (1 << 21) // SIFS_CHK_BTCCA
    | (1 << 16) // SIFS_CHK_CCA_P20
    | (1 << 7)  // CTN_CHK_INTRA_NAV
    | (1 << 6)  // CTN_CHK_BASIC_NAV
    | (1 << 5)  // CTN_CHK_BTCCA
    | (1 << 4)  // CTN_CHK_EDCCA
    | (1 << 3)  // CTN_CHK_CCA_S80
    | (1 << 2)  // CTN_CHK_CCA_S40
    | (1 << 1)  // CTN_CHK_CCA_S20
    | (1 << 0); // CTN_CHK_CCA_P20
/// `R_AX_CCA_CONTROL`: bits cleared by `cca_ctrl_init_ax`.
pub const CCA_CONTROL_CLR_AX: u32 = (1 << 31) // TB_CHK_TX_NAV
    | (1 << 27) // TB_CHK_CCA_S80
    | (1 << 26) // TB_CHK_CCA_S40
    | (1 << 25) // TB_CHK_CCA_S20
    | (1 << 20) // SIFS_CHK_EDCCA
    | (1 << 19) // SIFS_CHK_CCA_S80
    | (1 << 18) // SIFS_CHK_CCA_S40
    | (1 << 17) // SIFS_CHK_CCA_S20
    | (1 << 8); // CTN_CHK_TXNAV

/// Port 0 configuration (`R_AX_PORT_CFG_P0`, `0xC400`).
pub const R_AX_PORT_CFG_P0: u32 = 0xC400;
/// `R_AX_PORT_CFG_P0`: port function enable (`BIT(2)`).
pub const B_AX_PORT_FUNC_EN: u32 = 1 << 2;
/// `R_AX_PORT_CFG_P0`: TSF update enable (`BIT(3)`).
pub const B_AX_TSF_UDT_EN: u32 = 1 << 3;
/// `R_AX_PORT_CFG_P0`: RX BSSID fit enable (`BIT(4)`).
pub const B_AX_RX_BSSID_FIT_EN: u32 = 1 << 4;
/// `R_AX_PORT_CFG_P0`: TSF timer reset (`BIT(5)`).
pub const B_AX_TSFTR_RST: u32 = 1 << 5;
/// `R_AX_PORT_CFG_P0`: network type mask (`bits [11:10]`: `0`=NO_LINK, `1`=AD_HOC, `2`=INFRA, `3`=AP).
pub const B_AX_NET_TYPE_MASK: u32 = 0x0000_0C00;
/// `R_AX_PORT_CFG_P0`: beacon TX enable (`BIT(12)`).
pub const B_AX_BCNTX_EN: u32 = 1 << 12;
/// `R_AX_PORT_CFG_P0`: break setup (`BIT(16)`).
pub const B_AX_BRK_SETUP: u32 = 1 << 16;

/// PTCL common setting 0 (`R_AX_PTCL_COMMON_SETTING_0`, `0xC600`).
pub const R_AX_PTCL_COMMON_SETTING_0: u32 = 0xC600;
/// `R_AX_PTCL_COMMON_SETTING_0`: CMAC TX mode 0 (`BIT(0)`).
pub const B_AX_CMAC_TX_MODE_0: u8 = 1 << 0;
/// `R_AX_PTCL_COMMON_SETTING_0`: CMAC TX mode 1 (`BIT(1)`).
pub const B_AX_CMAC_TX_MODE_1: u8 = 1 << 1;
/// `R_AX_PTCL_COMMON_SETTING_0`: trigger SS enable bits `[4:2]`.
pub const B_AX_PTCL_TRIGGER_SS_ALL: u8 = (1 << 2) | (1 << 3) | (1 << 4);
/// PTCL SIFS / CTS2Self setting (`R_AX_SIFS_SETTING`, `0xC624`).
pub const R_AX_SIFS_SETTING: u32 = 0xC624;
/// `R_AX_SIFS_SETTING`: HW CTS2Self enable (`BIT(16)`).
pub const B_AX_HW_CTS2SELF_EN: u32 = 1 << 16;
/// `R_AX_SIFS_SETTING`: HW CTS2Self TWW threshold mask (`bits [23:18]`).
pub const B_AX_HW_CTS2SELF_PKT_LEN_TH_TWW_MASK: u32 = 0x00FC_0000;
/// `R_AX_SIFS_SETTING`: HW CTS2Self length threshold mask (`bits [31:24]`).
pub const B_AX_HW_CTS2SELF_PKT_LEN_TH_MASK: u32 = 0xFF00_0000;
/// PTCL report full handling (`R_AX_PTCLRPT_FULL_HDL`, `0xC660`).
pub const R_AX_PTCLRPT_FULL_HDL: u32 = 0xC660;
/// `R_AX_PTCLRPT_FULL_HDL`: SPE report path mask (`bits [5:4]`, `1` = `FWD_TO_WLCPU`).
pub const B_AX_SPE_RPT_PATH_MASK: u8 = 0x30;
/// PTCL FSM monitor (`R_AX_PTCL_FSM_MON`, `0xC6E8`).
pub const R_AX_PTCL_FSM_MON: u32 = 0xC6E8;
/// `R_AX_PTCL_FSM_MON`: TX arbitration timeout threshold mask (`bits [5:0]`, `0x3F` = 2 ms).
pub const B_AX_PTCL_TX_ARB_TO_THR_MASK: u32 = 0x0000_003F;
/// `R_AX_PTCL_FSM_MON`: TX arbitration timeout mode (`BIT(6)`).
pub const B_AX_PTCL_TX_ARB_TO_MODE: u32 = 1 << 6;

/// TMAC TCR0 (`R_AX_TCR0`, `0xCA00`).
pub const R_AX_TCR0: u32 = 0xCA00;
/// `R_AX_TCR0`: underflow threshold mask (`bits [22:16]`, `6` = `TCR_UDF_THSD`).
pub const B_AX_TCR_UDF_THSD_MASK: u32 = 0x007F_0000;
/// TMAC TXD FIFO control (`R_AX_TXD_FIFO_CTRL`, `0xCA1C`).
pub const R_AX_TXD_FIFO_CTRL: u32 = 0xCA1C;
/// `R_AX_TXD_FIFO_CTRL`: high-MCS threshold mask (`bits [15:12]`, `7`).
pub const B_AX_TXDFIFO_HIGH_MCS_THRE_MASK: u32 = 0x0000_F000;
/// `R_AX_TXD_FIFO_CTRL`: low-MCS threshold mask (`bits [11:8]`, `7`).
pub const B_AX_TXDFIFO_LOW_MCS_THRE_MASK: u32 = 0x0000_0F00;

/// Response check signal (`R_AX_RSP_CHK_SIG`, `0xCC00`).
pub const R_AX_RSP_CHK_SIG: u32 = 0xCC00;
/// `R_AX_RSP_CHK_SIG`: TXNAV | INTRA_NAV | BASIC_NAV (`bits [21:19]`).
pub const B_AX_RSP_CHK_NAV_ALL: u32 = (1 << 19) | (1 << 20) | (1 << 21);
/// TRXPTCL response 0 (`R_AX_TRXPTCL_RESP_0`, `0xCC04`).
pub const R_AX_TRXPTCL_RESP_0: u32 = 0xCC04;
/// `R_AX_TRXPTCL_RESP_0`: CCK spec SIFS mask (`bits [7:0]`, `0x0A`).
pub const B_AX_WMAC_SPEC_SIFS_CCK_MASK: u32 = 0x0000_00FF;
/// `R_AX_TRXPTCL_RESP_0`: OFDM spec SIFS mask (`bits [15:8]`, `0x11` for RTL8852C).
pub const B_AX_WMAC_SPEC_SIFS_OFDM_MASK: u32 = 0x0000_FF00;
/// `R_AX_TRXPTCL_RESP_0`: response CCA check bits (`bits [28:23]`).
pub const B_AX_RSP_CHK_CCA_ALL: u32 =
    (1 << 23) | (1 << 24) | (1 << 25) | (1 << 26) | (1 << 27) | (1 << 28);
/// TRXPTCL RRSR control 0 (`R_AX_TRXPTCL_RRSR_CTL_0`, `0xCC08`).
pub const R_AX_TRXPTCL_RRSR_CTL_0: u32 = 0xCC08;
/// `R_AX_TRXPTCL_RRSR_CTL_0`: response reference rate select (`BIT(9)`).
pub const B_AX_WMAC_RESP_REF_RATE_SEL: u32 = 1 << 9;
/// MAC loopback (`R_AX_MAC_LOOPBACK`, `0xCC20`).
pub const R_AX_MAC_LOOPBACK: u32 = 0xCC20;
/// `R_AX_MAC_LOOPBACK`: loopback enable (`BIT(0)`).
pub const B_AX_MACLBK_EN: u32 = 1 << 0;
/// WMAC NAV control (`R_AX_WMAC_NAV_CTL`, `0xCC80`).
pub const R_AX_WMAC_NAV_CTL: u32 = 0xCC80;
/// `R_AX_WMAC_NAV_CTL`: NAV upper limit mask (`bits [15:8]`, `0xC4` = 25 ms).
pub const B_AX_WMAC_NAV_UPPER_MASK: u32 = 0x0000_FF00;
/// `R_AX_WMAC_NAV_CTL`: TF/PLCP/upper NAV enable bits (`BIT(16) | BIT(17) | BIT(26)`).
pub const B_AX_WMAC_NAV_EN_ALL: u32 = (1 << 16) | (1 << 17) | (1 << 26);
/// RX trigger test user 2 (`R_AX_RXTRIG_TEST_USER_2`, `0xCCB0`).
pub const R_AX_RXTRIG_TEST_USER_2: u32 = 0xCCB0;
/// `R_AX_RXTRIG_TEST_USER_2`: RX trigger FCS check enable (`BIT(20)`).
pub const B_AX_RXTRIG_FCSCHK_EN: u32 = 1 << 20;

/// Band 0 RX control register (`R_AX_RCR`, `0xCE00`).
pub const R_AX_RCR: u32 = 0xCE00;
/// `R_AX_RCR`: channel enable mask (`bits [3:0]`, `1` = enable CH0 RX).
pub const B_AX_CH_EN_MASK: u8 = 0x0F;
/// Band 0 RX deadlock protection control (`R_AX_DLK_PROTECT_CTL`, `0xCE02`, 16-bit).
pub const R_AX_DLK_PROTECT_CTL: u32 = 0xCE02;
/// Band 0 PLCP header filter (`R_AX_PLCP_HDR_FLTR`, `0xCE04`, 16-bit).
pub const R_AX_PLCP_HDR_FLTR: u32 = 0xCE04;
/// Standard RTL8852C PLCP header filter value (all CRC/parity checks except VHT SU SIG-B).
pub const PLCP_HDR_FLTR_8852C: u16 =
    (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6);

/// TX rate check & band mode (`R_AX_TXRATE_CHK`, 8-bit).
pub const R_AX_TXRATE_CHK: u32 = 0xC628;
/// `R_AX_TXRATE_CHK`: 2.4 GHz band mode (`BIT(4)`).
pub const B_AX_BAND_MODE: u8 = 1 << 4;
/// `R_AX_TXRATE_CHK`: limit RTS to OFDM 6 Mbps on 5/6 GHz (`BIT(1)`).
pub const B_AX_RTS_LIMIT_IN_OFDM6: u8 = 1 << 1;
/// `R_AX_TXRATE_CHK`: disable CCK check on 5/6 GHz (`BIT(0)`).
pub const B_AX_CHECK_CCK_EN: u8 = 1 << 0;

/// Band 0 RX filter options (`R_AX_RX_FLTR_OPT`).
pub const R_AX_RX_FLTR_OPT: u32 = 0xCE20;
/// `R_AX_RX_FLTR_OPT`: sniffer / promiscuous monitor mode (`BIT(0)`).
pub const B_AX_SNIFFER_MODE: u32 = 1 << 0;
/// `R_AX_RX_FLTR_OPT`: accept A1 unicast match (`BIT(1)`).
pub const B_AX_A_A1_MATCH: u32 = 1 << 1;
/// `R_AX_RX_FLTR_OPT`: accept broadcast (`BIT(2)`).
pub const B_AX_A_BC: u32 = 1 << 2;
/// `R_AX_RX_FLTR_OPT`: accept multicast (`BIT(3)`).
pub const B_AX_A_MC: u32 = 1 << 3;
/// `R_AX_RX_FLTR_OPT`: accept UC CAM match (`BIT(4)`).
pub const B_AX_A_UC_CAM_MATCH: u32 = 1 << 4;
/// `R_AX_RX_FLTR_OPT`: accept BC CAM match (`BIT(5)`).
pub const B_AX_A_BC_CAM_MATCH: u32 = 1 << 5;
/// `R_AX_RX_FLTR_OPT`: accept MC list CAM match (`BIT(6)`).
pub const B_AX_A_MC_LIST_CAM_MATCH: u32 = 1 << 6;
/// `R_AX_RX_FLTR_OPT`: accept power-management frames (`BIT(10)`).
pub const B_AX_A_PWR_MGNT: u32 = 1 << 10;
/// `R_AX_RX_FLTR_OPT`: accept FTM requests (`BIT(14)`).
pub const B_AX_A_FTM_REQ: u32 = 1 << 14;
/// `R_AX_RX_FLTR_OPT`: max MPDU length field (`0x3F << 16`).
pub const B_AX_RX_MPDU_MAX_LEN_DEFAULT: u32 = 0x3F << 16;
/// `R_AX_RX_FLTR_OPT`: UID filter field (`3 << 24`).
pub const B_AX_UID_FILTER_DEFAULT: u32 = 3 << 24;
/// Tight AWDL active RX filter value for `R_AX_RX_FLTR_OPT`: drops `B_AX_SNIFFER_MODE` and
/// filters foreign unicast via `B_AX_A_A1_MATCH | B_AX_A_UC_CAM_MATCH`, while leaving BC/MC
/// CAM filter bits cleared so IPv6 mDNS (`33:33:...`) and broadcast PSF (`ff:ff:ff:ff:ff:ff`)
/// pass to host RXQ unhindered (matching Linux `rtw89` `FIF_ALLMULTI`).
pub const RX_FLTR_AWDL_MONITOR: u32 = B_AX_A_A1_MATCH
    | B_AX_A_UC_CAM_MATCH
    | B_AX_A_PWR_MGNT
    | B_AX_A_FTM_REQ
    | B_AX_RX_MPDU_MAX_LEN_DEFAULT
    | B_AX_UID_FILTER_DEFAULT;
/// Promiscuous sniffer RX filter value for `--sniff` diagnostics (`RX_FLTR_AWDL_MONITOR | B_AX_SNIFFER_MODE`).
pub const RX_FLTR_AWDL_SNIFFER: u32 = RX_FLTR_AWDL_MONITOR | B_AX_SNIFFER_MODE;

/// Band 0 control frame RX routing (`R_AX_CTRL_FLTR`).
pub const R_AX_CTRL_FLTR: u32 = 0xCE24;
/// Band 0 management frame RX routing (`R_AX_MGNT_FLTR`).
pub const R_AX_MGNT_FLTR: u32 = 0xCE28;
/// Band 0 data frame RX routing (`R_AX_DATA_FLTR`).
pub const R_AX_DATA_FLTR: u32 = 0xCE2C;
/// Route all matching subtypes to host RXQ (`0x5555_5555`, `--sniff` mode only).
pub const RX_FLTR_FRAME_TO_HOST: u32 = 0x5555_5555;
/// Drop all Control frames to host RXQ (`0x0000_0000`; hardware still handles ACK/BA).
pub const RX_FLTR_CTRL_NONE: u32 = 0x0000_0000;
/// Route only Action frames (subtype 13: PSF/MIF/ADDBA/DELBA) to host RXQ (`0x0400_0000`).
pub const RX_FLTR_MGNT_ACTION_ONLY: u32 = 0x0400_0000;
/// Route only Data (subtype 0) + QoS Data (subtype 8) frames to host RXQ (`0x0001_0001`).
pub const RX_FLTR_DATA_ONLY: u32 = 0x0001_0001;

/// Band 0 Address CAM control (`R_AX_ADDR_CAM_CTRL`).
pub const R_AX_ADDR_CAM_CTRL: u32 = 0xCE34;
/// `R_AX_ADDR_CAM_CTRL`: Address CAM range mask (`bits [23:16]`, `0x7F` = 128 entries).
pub const B_AX_ADDR_CAM_RANGE_MASK: u32 = 0x00FF_0000;
/// `R_AX_ADDR_CAM_CTRL`: clear Address CAM trigger (`BIT(8)`, self-clearing).
pub const B_AX_ADDR_CAM_CLR: u32 = 1 << 8;
/// `R_AX_ADDR_CAM_CTRL`: enable Address CAM (`BIT(0)`).
pub const B_AX_ADDR_CAM_EN: u32 = 1 << 0;

/// Band 0 Responder BA CAM control (`R_AX_RESPBA_CAM_CTRL`).
pub const R_AX_RESPBA_CAM_CTRL: u32 = 0xCE3C;
/// `R_AX_RESPBA_CAM_CTRL`: BA CAM reset mask (`bits [1:0]`, `2` = reset all, self-clearing).
pub const B_AX_BACAM_RST_MASK: u32 = 0x0000_0003;
/// `R_AX_RESPBA_CAM_CTRL`: reset all BA CAM entries (`S_AX_BACAM_RST_ALL = 2`).
pub const S_AX_BACAM_RST_ALL: u32 = 2;
/// `R_AX_RESPBA_CAM_CTRL`: SSN select (`BIT(2)`).
pub const B_AX_SSN_SEL: u8 = 1 << 2;

/// Band 0 PPDU status report control (`R_AX_PPDU_STAT`).
pub const R_AX_PPDU_STAT: u32 = 0xCE40;
/// `R_AX_PPDU_STAT`: enable PPDU status reports with MAC info & RX count (`BIT(0) | BIT(1) | BIT(2)`).
pub const B_AX_PPDU_STAT_RPT_EN_ALL: u32 = (1 << 0) | (1 << 1) | (1 << 2);

/// Band 0 RX spatial reuse control (`R_AX_RX_SR_CTRL`, `0xCE4A`, 8-bit).
pub const R_AX_RX_SR_CTRL: u32 = 0xCE4A;
/// `R_AX_RX_SR_CTRL`: spatial reuse enable (`BIT(0)`).
pub const B_AX_SR_EN: u8 = 1 << 0;
/// Band 0 BSSID source control (`R_AX_BSSID_SRC_CTRL`, `0xCE4B`, 8-bit).
pub const R_AX_BSSID_SRC_CTRL: u32 = 0xCE4B;
/// `R_AX_BSSID_SRC_CTRL`: PLCP source enable (`BIT(0)`).
pub const B_AX_PLCP_SRC_EN: u8 = 1 << 0;

// ---------------------------------------------------------------------------
// 4. RTL8852C Baseband (BB) & RF SWSI V1 Registers (offset from BB_CR_BASE)
// ---------------------------------------------------------------------------

/// Baseband register MMIO base offset for AX chips (`rtw89_phy_gen_ax.cr_base = 0x10000`).
pub const BB_CR_BASE: u32 = 0x10000;

/// RF SWSI V1 write data register (`R_SWSI_DATA_V1`, BB offset `0x0370`).
pub const R_SWSI_DATA_V1: u32 = 0x0370;
/// `R_SWSI_DATA_V1`: enable bitmask mode (`BIT(31)`).
pub const B_SWSI_DATA_BIT_MASK_EN_V1: u32 = 1 << 31;
/// RF SWSI V1 bitmask register (`R_SWSI_BIT_MASK_V1`, BB offset `0x0374`).
pub const R_SWSI_BIT_MASK_V1: u32 = 0x0374;
/// RF SWSI V1 status register (`R_SWSI_V1`, BB offset `0x174C`).
pub const R_SWSI_V1: u32 = 0x174C;
/// `R_SWSI_V1`: write busy flag (`BIT(24)`).
pub const B_SWSI_W_BUSY_V1: u32 = 1 << 24;

/// ADC clock & CCK enable register (`R_UPD_CLK_ADC`, BB offset `0x0700`).
pub const R_UPD_CLK_ADC: u32 = 0x0700;
/// `R_UPD_CLK_ADC`: enable CCK demodulator (`BIT(5)`).
pub const B_ENABLE_CCK: u32 = 1 << 5;

/// Async BB reset register (`R_RSTB_ASYNC`, BB offset `0x0704`).
pub const R_RSTB_ASYNC: u32 = 0x0704;
/// `R_RSTB_ASYNC`: reset all BB blocks (`BIT(1)`).
pub const B_RSTB_ASYNC_ALL: u32 = 1 << 1;

/// MAC pin select / segment 0 channel index (`R_MAC_PIN_SEL`, BB offset `0x0734`).
pub const R_MAC_PIN_SEL: u32 = 0x0734;
/// `R_MAC_PIN_SEL`: segment 0 channel index mask (`bits [23:16]`).
pub const B_CH_IDX_SEG0: u32 = 0x00FF_0000;

/// Packet detect arbiter disable (`R_PD_ARBITER_OFF`, BB offset `0x0C80`).
pub const R_PD_ARBITER_OFF: u32 = 0x0C80;
/// `R_PD_ARBITER_OFF`: bit 31.
pub const B_PD_ARBITER_OFF: u32 = 1 << 31;

/// CCK RXCCA disable V1 (`R_RXCCA_V1`, BB offset `0x2320`).
pub const R_RXCCA_V1: u32 = 0x2320;
/// `R_RXCCA_V1`: disable CCK RXCCA (`BIT(0)`).
pub const B_RXCCA_DIS_V1: u32 = 1 << 0;

/// Path 0 band select V1 (`R_PATH0_BAND_SEL_V1`, BB offset `0x4738`).
pub const R_PATH0_BAND_SEL_V1: u32 = 0x4738;
/// `R_PATH0_BAND_SEL_V1`: 2.4 GHz band select bit (`BIT(17)`).
pub const B_PATH0_BAND_SEL_MSK_V1: u32 = 1 << 17;

/// Path 1 band select V1 (`R_PATH1_BAND_SEL_V1`, BB offset `0x4AA4`).
pub const R_PATH1_BAND_SEL_V1: u32 = 0x4AA4;
/// `R_PATH1_BAND_SEL_V1`: 2.4 GHz band select bit (`BIT(17)`).
pub const B_PATH1_BAND_SEL_MSK_V1: u32 = 1 << 17;

/// 2.4 GHz band selector (`R_2P4G_BAND`, BB offset `0x4970`).
pub const R_2P4G_BAND: u32 = 0x4970;
/// `R_2P4G_BAND`: band select bit (`BIT(1)`).
pub const B_2P4G_BAND_SEL: u32 = 1 << 1;

/// SCO / BW control register (`R_FC0_BW`, BB offset `0x4974`).
pub const R_FC0_BW: u32 = 0x4974;
/// `R_FC0_BW`: bandwidth code (`bits [31:30]`).
pub const B_FC0_BW_SET: u32 = 0xC000_0000;
/// `R_FC0_BW`: inverse center frequency (`bits [6:0]`).
pub const B_FC0_BW_INV: u32 = 0x0000_007F;

/// Channel bandwidth / primary channel modulation (`R_CHBW_MOD`, BB offset `0x4978`).
pub const R_CHBW_MOD: u32 = 0x4978;
/// `R_CHBW_MOD`: small-BW mode (`bits [13:12]`).
pub const B_CHBW_MOD_SBW: u32 = 0x0000_3000;
/// `R_CHBW_MOD`: primary 20 MHz subchannel index (`bits [11:8]`).
pub const B_CHBW_MOD_PRICH: u32 = 0x0000_0F00;

/// CCK Barker SCO inverse frequency (`R_BK_FC0_INV_V1`, BB offset `0x4A1C`).
pub const R_BK_FC0_INV_V1: u32 = 0x4A1C;
/// CCK SCO inverse frequency (`R_CCK_FC0_INV_V1`, BB offset `0x4A20`).
pub const R_CCK_FC0_INV_V1: u32 = 0x4A20;
/// SCO Barker/CCK mask (`bits [18:0]`).
pub const B_SCO_FC0_INV_MSK_V1: u32 = 0x0007_FFFF;

/// Center frequency MHz register V1 (`R_FC0_V1`, BB offset `0x4E30`).
pub const R_FC0_V1: u32 = 0x4E30;
/// `R_FC0_V1`: center frequency mask (`bits [12:0]`).
pub const B_FC0_MSK_V1: u32 = 0x0000_1FFF;

/// Path 0 TX power reset (`R_P0_TXPW_RSTB`, BB offset `0x58DC`).
pub const R_P0_TXPW_RSTB: u32 = 0x58DC;
/// Path 1 TX power reset (`R_P1_TXPW_RSTB`, BB offset `0x78DC`).
pub const R_P1_TXPW_RSTB: u32 = 0x78DC;
/// `R_P0/P1_TXPW_RSTB`: TSSI + MANON reset mask (`bits [31:30]`).
pub const B_TXPW_RSTB_TSSI_MANON: u32 = (1 << 31) | (1 << 30);

/// Path 0 sample delay & CFCH BW0 (`R_PATH0_SAMPL_DLY_T_V1`, BB offset `0xC0D4`).
pub const R_PATH0_SAMPL_DLY_T_V1: u32 = 0xC0D4;
/// Path 0 BW select & CFCH BW1 (`R_PATH0_BW_SEL_V1`, BB offset `0xC0D8`).
pub const R_PATH0_BW_SEL_V1: u32 = 0xC0D8;
/// Path 1 sample delay (`R_PATH1_SAMPL_DLY_T_V1`, BB offset `0xC1D4`).
pub const R_PATH1_SAMPL_DLY_T_V1: u32 = 0xC1D4;
/// Path 1 BW select (`R_PATH1_BW_SEL_V1`, BB offset `0xC1D8`).
pub const R_PATH1_BW_SEL_V1: u32 = 0xC1D8;
/// `R_PATH0/1_SAMPL_DLY_T_V1` mask (`bits [27:26]`).
pub const B_PATH_SAMPL_DLY_T_MSK_V1: u32 = 0x0C00_0000;
/// `R_PATH0/1_BW_SEL_V1` mask (`bits [8:5]`).
pub const B_PATH_BW_SEL_MSK_V1: u32 = 0x0000_01E0;

/// 20-bit RF register mask (`RFREG_MASK`).
pub const RFREG_MASK: u32 = 0x000F_FFFF;
/// RF register `RR_CFGCH` (`0x18`, DAV channel/band/BW).
pub const RR_CFGCH: u32 = 0x18;
/// RF register `RR_LUTWA` (`0x33`, RXBB LUT address).
pub const RR_LUTWA: u32 = 0x33;
/// RF register `RR_LUTWD0` (`0x3F`, RXBB LUT data 0).
pub const RR_LUTWD0: u32 = 0x3F;
/// RF register `RR_RXBB2` (`0x8F`, TIA bandwidth).
pub const RR_RXBB2: u32 = 0x8F;
/// RF register `RR_LUTWE2` (`0xEE`, LUT write enable 2).
pub const RR_LUTWE2: u32 = 0xEE;
/// `RR_CFGCH` channel mask (`bits [7:0]`).
pub const RR_CFGCH_CH: u32 = 0x0000_00FF;
/// `RR_CFGCH` band0 mask (`bits [9:8]`).
pub const RR_CFGCH_BAND0: u32 = 0x0000_0300;
/// `RR_CFGCH` BW mask (`bits [11:10]`, `3`=20M, `2`=40M, `1`=80M, `0`=160M).
pub const RR_CFGCH_BW: u32 = 0x0000_0C00;
/// `RR_CFGCH` band1 mask (`bits [17:16]`).
pub const RR_CFGCH_BAND1: u32 = 0x0003_0000;

/// 2.4 GHz Barker SCO thresholds (channels 1..=14) from `rtw8852c.c`.
pub const SCO_BARKER_THRESHOLD_2G: [u32; 14] = [
    0x1fe4f, 0x1ff5e, 0x2006c, 0x2017b, 0x2028a, 0x20399, 0x204a8, 0x205b6, 0x206c5, 0x207d4,
    0x208e3, 0x209f2, 0x20b00, 0x20d8a,
];

/// 2.4 GHz CCK SCO thresholds (channels 1..=14) from `rtw8852c.c`.
pub const SCO_CCK_THRESHOLD_2G: [u32; 14] = [
    0x2bdac, 0x2bf21, 0x2c095, 0x2c209, 0x2c37e, 0x2c4f2, 0x2c666, 0x2c7db, 0x2c94f, 0x2cac3,
    0x2cc38, 0x2cdac, 0x2cf21, 0x2d29e,
];
