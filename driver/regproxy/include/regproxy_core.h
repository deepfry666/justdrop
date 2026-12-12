/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Portable C++17 core validation, PCIe hardware ID parsing, DMA pool handle
 * accounting, and hardware DMA kill-switch register sequencing shared by the
 * UMDF 2 driver sources and the host-side unit test (`tests/abi_test.cpp`).
 */

#ifndef JUSTDROP_REGPROXY_CORE_H
#define JUSTDROP_REGPROXY_CORE_H

#include "regproxy_ioctl.h"

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace regproxy {

/* -------------------------------------------------------------------------
 * PCIe Vendor / Chipset Classification
 * ------------------------------------------------------------------------- */
constexpr uint16_t PCI_VENDOR_REALTEK  = 0x10ECu;
constexpr uint16_t PCI_VENDOR_INTEL    = 0x8086u;
constexpr uint16_t PCI_VENDOR_MEDIATEK = 0x14C3u;

constexpr uint16_t PCI_DEVICE_RTL8852CE = 0xC852u;
constexpr uint16_t PCI_DEVICE_RTL8852BE = 0xB852u;
constexpr uint16_t PCI_DEVICE_RTL8922AE = 0x8922u;
constexpr uint16_t PCI_DEVICE_RTL8821AE = 0x8821u;

enum class PciChipFamily : uint8_t {
    Unknown          = 0,
    RealtekRtw8852ce = 1, /* First-class hardware-verified target: PCI\VEN_10EC&DEV_C852 */
    RealtekRtw8922ae = 2, /* Bringup-ready BE-MAC Wi-Fi 7 target:  PCI\VEN_10EC&DEV_8922 */
    IntelIwl         = 3, /* AX200 / AX201 / AX210 / AX211 */
    MediaTekMt79     = 4, /* MT7902 / MT7922 / MT7925 */
    RealtekRtw8852be = 5, /* Bringup-ready AX-MAC V0 Wi-Fi 6:      PCI\VEN_10EC&DEV_B852 */
    RealtekRtl8821ae = 6, /* Experimental legacy PCIe:             PCI\VEN_10EC&DEV_8821 */
};

struct PciIdentity {
    uint16_t vendor_id           = 0;
    uint16_t device_id           = 0;
    uint16_t subsystem_vendor_id = 0;
    uint16_t subsystem_device_id = 0;
    uint8_t  revision_id         = 0;
    bool     valid               = false;
};

inline PciChipFamily classify_pci_chip(uint16_t vendor_id, uint16_t device_id) noexcept {
    if (vendor_id == PCI_VENDOR_REALTEK) {
        if (device_id == PCI_DEVICE_RTL8852CE) {
            return PciChipFamily::RealtekRtw8852ce;
        }
        if (device_id == PCI_DEVICE_RTL8852BE) {
            return PciChipFamily::RealtekRtw8852be;
        }
        if (device_id == PCI_DEVICE_RTL8922AE) {
            return PciChipFamily::RealtekRtw8922ae;
        }
        if (device_id == PCI_DEVICE_RTL8821AE) {
            return PciChipFamily::RealtekRtl8821ae;
        }
        return PciChipFamily::Unknown;
    }
    if (vendor_id == PCI_VENDOR_INTEL) {
        switch (device_id) {
        case 0x2723u: /* AX200 */
        case 0x02F0u: /* AX201 */
        case 0x06F0u: /* AX201 */
        case 0xA0F0u: /* AX201 */
        case 0x43F0u: /* AX201 */
        case 0x2725u: /* AX210 */
        case 0x51F0u: /* AX211 */
        case 0x51F1u: /* AX211 */
        case 0x54F0u: /* AX211 */
        case 0x7AF0u: /* AX211 */
        case 0x7E40u: /* AX211 */
            return PciChipFamily::IntelIwl;
        default:
            return PciChipFamily::Unknown;
        }
    }
    if (vendor_id == PCI_VENDOR_MEDIATEK) {
        switch (device_id) {
        case 0x7902u: /* MT7902 */
        case 0x0616u: /* MT7922 */
        case 0x7922u: /* MT7922 */
        case 0x7925u: /* MT7925 */
            return PciChipFamily::MediaTekMt79;
        default:
            return PciChipFamily::Unknown;
        }
    }
    return PciChipFamily::Unknown;
}

namespace detail {

inline bool parse_hex_exact(const char* p, size_t digits, uint32_t& out) noexcept {
    uint32_t val = 0;
    for (size_t i = 0; i < digits; ++i) {
        unsigned char c = static_cast<unsigned char>(p[i]);
        if (c == '\0') {
            return false;
        }
        uint32_t nibble = 0;
        if (c >= '0' && c <= '9') {
            nibble = static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            nibble = static_cast<uint32_t>(10 + (c - 'a'));
        } else if (c >= 'A' && c <= 'F') {
            nibble = static_cast<uint32_t>(10 + (c - 'A'));
        } else {
            return false;
        }
        val = (val << 4) | nibble;
    }
    out = val;
    return true;
}

inline bool starts_with_icase(const char* s, const char* prefix) noexcept {
    while (*prefix != '\0') {
        if (*s == '\0') {
            return false;
        }
        unsigned char a = static_cast<unsigned char>(*s);
        unsigned char b = static_cast<unsigned char>(*prefix);
        if (std::toupper(a) != std::toupper(b)) {
            return false;
        }
        ++s;
        ++prefix;
    }
    return true;
}

inline const char* find_token_icase(const char* haystack, const char* needle) noexcept {
    size_t needle_len = std::strlen(needle);
    if (needle_len == 0) {
        return haystack;
    }
    for (const char* p = haystack; *p != '\0'; ++p) {
        if (starts_with_icase(p, needle)) {
            return p + needle_len;
        }
    }
    return nullptr;
}

} /* namespace detail */

/**
 * Parses a Windows PCI Hardware ID string such as:
 *   "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_00"
 * into PciIdentity. Case-insensitive; SUBSYS and REV are optional.
 */
inline bool parse_pci_hardware_id(const char* hwid, PciIdentity& out) noexcept {
    out = PciIdentity{};
    if (hwid == nullptr || !detail::starts_with_icase(hwid, "PCI\\")) {
        return false;
    }

    const char* ven_ptr = detail::find_token_icase(hwid, "VEN_");
    const char* dev_ptr = detail::find_token_icase(hwid, "DEV_");
    if (ven_ptr == nullptr || dev_ptr == nullptr) {
        return false;
    }

    uint32_t ven = 0;
    uint32_t dev = 0;
    if (!detail::parse_hex_exact(ven_ptr, 4, ven) ||
        !detail::parse_hex_exact(dev_ptr, 4, dev)) {
        return false;
    }

    out.vendor_id = static_cast<uint16_t>(ven);
    out.device_id = static_cast<uint16_t>(dev);

    const char* subsys_ptr = detail::find_token_icase(hwid, "SUBSYS_");
    if (subsys_ptr != nullptr) {
        uint32_t subsys = 0;
        if (detail::parse_hex_exact(subsys_ptr, 8, subsys)) {
            /* Windows format: SUBSYS_<SubSysDeviceId:4><SubSysVendorId:4> */
            out.subsystem_device_id = static_cast<uint16_t>((subsys >> 16) & 0xFFFFu);
            out.subsystem_vendor_id = static_cast<uint16_t>(subsys & 0xFFFFu);
        }
    }

    const char* rev_ptr = detail::find_token_icase(hwid, "REV_");
    if (rev_ptr != nullptr) {
        uint32_t rev = 0;
        if (detail::parse_hex_exact(rev_ptr, 2, rev)) {
            out.revision_id = static_cast<uint8_t>(rev & 0xFFu);
        }
    }

    out.valid = true;
    return true;
}

/* -------------------------------------------------------------------------
 * Strict BAR Register & DMA Bounds Validation
 * ------------------------------------------------------------------------- */
enum class ValidationStatus : uint8_t {
    Ok = 0,
    InvalidBarIndex,
    InvalidWidth,
    UnalignedOffset,
    OutOfBounds,
    InvalidSize,
    InvalidAlignment,
    InvalidHandle,
    PoolExhausted,
    ClientAlreadyOpen,
    NoActiveClient,
    InvalidBatchOp,
    InvalidReserved,
    InvalidMask,
    DelayOutOfRange,
    AccessDenied,
};

inline bool is_power_of_two(uint32_t v) noexcept {
    return v != 0u && (v & (v - 1u)) == 0u;
}

/**
 * Validates a BAR register read/write against mapped BAR length, width (1/2/4),
 * natural alignment, and overflow-safe bounds.
 */
inline ValidationStatus validate_reg_access(
    uint32_t requested_bar_index,
    uint32_t active_bar_index,
    uint64_t bar_length,
    uint32_t offset,
    uint32_t width
) noexcept {
    if (requested_bar_index >= REGPROXY_MAX_BAR_COUNT ||
        requested_bar_index != active_bar_index ||
        bar_length == 0u) {
        return ValidationStatus::InvalidBarIndex;
    }

    if (width != 1u && width != 2u && width != 4u) {
        return ValidationStatus::InvalidWidth;
    }

    if ((offset & (width - 1u)) != 0u) {
        return ValidationStatus::UnalignedOffset;
    }

    const uint64_t offset64 = static_cast<uint64_t>(offset);
    const uint64_t width64  = static_cast<uint64_t>(width);
    if (offset64 > bar_length || width64 > (bar_length - offset64)) {
        return ValidationStatus::OutOfBounds;
    }

    return ValidationStatus::Ok;
}

/**
 * Validates DMA buffer allocation size and alignment.
 */
inline ValidationStatus validate_dma_alloc(
    uint32_t size,
    uint32_t requested_alignment,
    uint32_t& effective_alignment
) noexcept {
    if (size == 0u || size > REGPROXY_MAX_DMA_SIZE) {
        return ValidationStatus::InvalidSize;
    }

    if (requested_alignment == 0u) {
        effective_alignment = REGPROXY_DEFAULT_DMA_ALIGNMENT;
    } else {
        if (!is_power_of_two(requested_alignment) ||
            requested_alignment > REGPROXY_MAX_DMA_ALIGNMENT) {
            return ValidationStatus::InvalidAlignment;
        }
        effective_alignment = requested_alignment;
    }

    return ValidationStatus::Ok;
}

/**
 * Validates a DMA read/write span [offset, offset + length) against slot size
 * without 32-bit wrap-around.
 */
inline ValidationStatus validate_dma_io(
    uint32_t slot_size,
    uint32_t offset,
    uint32_t length
) noexcept {
    if (length == 0u || length > REGPROXY_MAX_DMA_SIZE) {
        return ValidationStatus::InvalidSize;
    }
    if (offset > slot_size || length > (slot_size - offset)) {
        return ValidationStatus::OutOfBounds;
    }
    return ValidationStatus::Ok;
}

/* -------------------------------------------------------------------------
 * Hardware DMA Kill-Switch Register Sequences (EvtFileClose / RESET_DMA)
 *
 * Executed BEFORE freeing any WDF common buffers so the NIC can never DMA
 * into released host RAM after a user-mode radio crash or abnormal exit.
 * ------------------------------------------------------------------------- */
enum class KillSwitchOpKind : uint8_t {
    Write32 = 0,          /* Direct 32-bit MMIO write: reg = value */
    ReadModifyClear32 = 1,/* 32-bit RMW: reg = read(reg) & ~value */
    FlushRead32 = 2,      /* Posting read to flush PCIe posted writes */
    ReadModifySet32 = 3,  /* 32-bit RMW: reg = read(reg) | value */
};

struct DmaKillSwitchOp {
    uint32_t         offset = 0;
    uint32_t         value  = 0;
    KillSwitchOpKind kind   = KillSwitchOpKind::Write32;
};

/* Realtek RTL8852CE (AX-MAC / rtw89 PCIe V1) DMA & interrupt registers.
 * Verified against upstream BSD-3-Clause Linux rtw89 (`rtw8852ce.c`, `pci.h`, `reg.h`):
 *   - 0x1000: R_AX_HAXI_INIT_CFG1 (TXHCI_EN_V1=BIT(7), RXHCI_EN_V1=BIT(15), STOP_AXI_MST=BIT(17))
 *   - 0x1010: R_AX_HAXI_DMA_STOP1
 *   - 0x11C0: R_AX_HAXI_DMA_STOP2 (V1; 0x1310 is R_AX_ACH4_BDRAM_CTRL_V1 on 8852C)
 *   - 0x10B0 / 0x10B4: R_AX_HAXI_HIMR00 / R_AX_HAXI_HISR00
 *   - 0x11E0 / 0x11E4: R_AX_HAXI_HIMR10 / R_AX_HAXI_HISR10
 *   - 0x30B0 / 0x30B4: R_AX_PCIE_HIMR00_V1 / R_AX_PCIE_HISR00_V1 (master PCIe IMR/ISR)
 */
namespace rtw8852ce_regs {
constexpr uint32_t R_AX_HAXI_INIT_CFG1 = 0x1000u;
constexpr uint32_t R_AX_PCIE_INIT_CFG1 = R_AX_HAXI_INIT_CFG1;
constexpr uint32_t B_AX_TXHCI_EN_V1    = 0x00000080u; /* BIT(7)  */
constexpr uint32_t B_AX_RXHCI_EN_V1    = 0x00008000u; /* BIT(15) */
constexpr uint32_t B_AX_STOP_AXI_MST   = 0x00020000u; /* BIT(17) */
constexpr uint32_t B_AX_TXHCI_EN       = B_AX_TXHCI_EN_V1;
constexpr uint32_t B_AX_RXHCI_EN       = B_AX_RXHCI_EN_V1;
constexpr uint32_t R_AX_HAXI_DMA_STOP1 = 0x1010u;
constexpr uint32_t R_AX_PCIE_DMA_STOP1 = R_AX_HAXI_DMA_STOP1;
constexpr uint32_t B_AX_DMA_STOP1_ALL  = 0x000F1FFFu;
constexpr uint32_t R_AX_HAXI_DMA_STOP2 = 0x11C0u;
constexpr uint32_t R_AX_PCIE_DMA_STOP2 = R_AX_HAXI_DMA_STOP2;
constexpr uint32_t B_AX_DMA_STOP2_ALL  = 0x000000FFu;
constexpr uint32_t R_AX_HAXI_HIMR00    = 0x10B0u;
constexpr uint32_t R_AX_HAXI_HISR00    = 0x10B4u;
constexpr uint32_t R_AX_PCIE_HIMR00    = R_AX_HAXI_HIMR00;
constexpr uint32_t R_AX_PCIE_HISR00    = R_AX_HAXI_HISR00;
constexpr uint32_t R_AX_HAXI_HIMR10    = 0x11E0u;
constexpr uint32_t R_AX_HAXI_HISR10    = 0x11E4u;
constexpr uint32_t R_AX_PCIE_HIMR10    = R_AX_HAXI_HIMR10;
constexpr uint32_t R_AX_PCIE_HISR10    = R_AX_HAXI_HISR10;
constexpr uint32_t R_AX_PCIE_HIMR00_V1 = 0x30B0u;
constexpr uint32_t R_AX_PCIE_HISR00_V1 = 0x30B4u;
} /* namespace rtw8852ce_regs */

/* Realtek RTL8852BE (AX-MAC / rtw89 PCIe V0) DMA & interrupt registers.
 * Verified against upstream BSD-3-Clause Linux rtw89 (`rtw8852be.c`, `pci.h`):
 *   - 0x1000: R_AX_PCIE_INIT_CFG1 (TXHCI_EN=BIT(11), RXHCI_EN=BIT(13))
 *   - 0x1010: R_AX_PCIE_DMA_STOP1 (STOP_PCIEIO=BIT(20) | WPDMA | TX/RX channels)
 *   - 0x10B0 / 0x10B4: R_AX_PCIE_HIMR00 / R_AX_PCIE_HISR00
 *   - 0x13B0 / 0x13B4: R_AX_PCIE_HIMR10 / R_AX_PCIE_HISR10
 */
namespace rtw8852be_regs {
constexpr uint32_t R_AX_PCIE_INIT_CFG1 = 0x1000u;
constexpr uint32_t B_AX_TXHCI_EN       = 0x00000800u; /* BIT(11) */
constexpr uint32_t B_AX_RXHCI_EN       = 0x00002000u; /* BIT(13) */
constexpr uint32_t R_AX_PCIE_DMA_STOP1 = 0x1010u;
constexpr uint32_t B_AX_STOP_PCIEIO    = 0x00100000u; /* BIT(20) */
constexpr uint32_t B_AX_DMA_STOP1_ALL  = 0x001F0F03u;
constexpr uint32_t R_AX_PCIE_HIMR00    = 0x10B0u;
constexpr uint32_t R_AX_PCIE_HISR00    = 0x10B4u;
constexpr uint32_t R_AX_PCIE_HIMR10    = 0x13B0u;
constexpr uint32_t R_AX_PCIE_HISR10    = 0x13B4u;
} /* namespace rtw8852be_regs */

/* Realtek RTL8922AE (BE-MAC / rtw89 PCIe BE) DMA & interrupt registers.
 * Verified against upstream BSD-3-Clause Linux rtw89 (`rtw8922ae.c`, `pci.h`, `reg.h`):
 *   - 0xB000: R_BE_HAXI_INIT_CFG1 (TXDMA_EN=BIT(4), RXDMA_EN=BIT(5), STOP_AXI_MST=BIT(7))
 *   - 0xB010: R_BE_HAXI_DMA_STOP1 (STOP_WPDMA=BIT(31) | CH0..CH14)
 *   - 0xB0B0 / 0xB0B4: R_BE_HAXI_HIMR00 / R_BE_HAXI_HISR00
 *   - 0x30B0 / 0x30B4: R_BE_PCIE_HIMR0 / R_BE_PCIE_HISR0
 *   - 0x30B8 / 0x30BC: R_BE_PCIE_DMA_IMR_0_V1 / R_BE_PCIE_DMA_ISR_0_V1
 */
namespace rtw8922ae_regs {
constexpr uint32_t R_BE_HAXI_INIT_CFG1    = 0xB000u;
constexpr uint32_t R_BE_PCIE_INIT_CFG1    = R_BE_HAXI_INIT_CFG1;
constexpr uint32_t B_BE_TXDMA_EN          = 0x00000010u; /* BIT(4) */
constexpr uint32_t B_BE_RXDMA_EN          = 0x00000020u; /* BIT(5) */
constexpr uint32_t B_BE_STOP_AXI_MST      = 0x00000080u; /* BIT(7) */
constexpr uint32_t B_BE_TXHCI_EN          = B_BE_TXDMA_EN;
constexpr uint32_t B_BE_RXHCI_EN          = B_BE_RXDMA_EN;
constexpr uint32_t R_BE_HAXI_DMA_STOP1    = 0xB010u;
constexpr uint32_t R_BE_PCIE_DMA_STOP1    = R_BE_HAXI_DMA_STOP1;
constexpr uint32_t B_BE_DMA_STOP1_ALL     = 0x80007FFFu;
constexpr uint32_t R_BE_HAXI_HIMR00       = 0xB0B0u;
constexpr uint32_t R_BE_HAXI_HISR00       = 0xB0B4u;
constexpr uint32_t R_BE_PCIE_HIMR0        = 0x30B0u;
constexpr uint32_t R_BE_PCIE_HISR0        = 0x30B4u;
constexpr uint32_t R_BE_PCIE_HIMR00       = R_BE_PCIE_HIMR0;
constexpr uint32_t R_BE_PCIE_HISR00       = R_BE_PCIE_HISR0;
constexpr uint32_t R_BE_PCIE_DMA_IMR_0_V1 = 0x30B8u;
constexpr uint32_t R_BE_PCIE_DMA_ISR_0_V1 = 0x30BCu;
constexpr uint32_t R_BE_PCIE_HIMR10       = R_BE_PCIE_DMA_IMR_0_V1;
constexpr uint32_t R_BE_PCIE_HISR10       = R_BE_PCIE_DMA_ISR_0_V1;
} /* namespace rtw8922ae_regs */

/* Realtek RTL8821AE (rtlwifi / FreeBSD rtwn BSD-2-Clause) PCIe DMA & interrupt registers:
 *   - 0x00B0 / 0x00B4: HIMR0 / HISR0 (primary 32-bit host interrupt mask & W1C status)
 *   - 0x00B8 / 0x00BC: HIMR1 / HISR1 (extended 32-bit host interrupt mask & W1C status)
 *   - 0x0100:          CR (16-bit MAC/HCI TX & RX DMA enable bits [9:0])
 *   - 0x0300:          PCIE_CTRL_REG (bits [15:8] = stop all PCIe TX & RX DMA queues)
 */
namespace rtl8821ae_regs {
constexpr uint32_t R_8821AE_HIMR0          = 0x00B0u;
constexpr uint32_t R_8821AE_HISR0          = 0x00B4u;
constexpr uint32_t R_8821AE_HIMR1          = 0x00B8u;
constexpr uint32_t R_8821AE_HISR1          = 0x00BCu;
constexpr uint32_t R_8821AE_CR             = 0x0100u;
constexpr uint32_t B_8821AE_CR_DMA_MAC_ALL = 0x000003FFu;
constexpr uint32_t R_8821AE_PCIE_CTRL_REG  = 0x0300u;
constexpr uint32_t B_8821AE_PCIE_STOP_ALL  = 0x0000FF00u;
} /* namespace rtl8821ae_regs */

/* Intel AX200-AX211 CSR interrupt & software reset registers */
namespace intel_iwl_regs {
constexpr uint32_t CSR_INT                 = 0x0008u;
constexpr uint32_t CSR_INT_MASK            = 0x000Cu;
constexpr uint32_t CSR_RESET               = 0x0020u;
constexpr uint32_t CSR_RESET_SW_RESET      = 0x00000080u;
constexpr uint32_t CSR_GP_CNTRL            = 0x0024u;
constexpr uint32_t CSR_MSIX_FH_INT_MASK_AD = 0x2008u;
constexpr uint32_t CSR_MSIX_HW_INT_MASK_AD = 0x2018u;
} /* namespace intel_iwl_regs */

/* MediaTek MT7902/MT7922/MT7925 WFDMA0 stop registers */
namespace mtk_mt79_regs {
constexpr uint32_t MT_WFDMA0_HOST_INT_ENA = 0xD4204u;
constexpr uint32_t MT_WFDMA0_GLO_CFG      = 0xD4208u;
constexpr uint32_t MT_WFDMA0_DMA_EN_MASK  = 0x00000005u; /* TX_DMA_EN | RX_DMA_EN */
constexpr uint32_t MT_WFDMA0_HOST_INT_STA = 0xD4200u;
} /* namespace mtk_mt79_regs */

constexpr size_t MAX_KILL_SWITCH_OPS = 16u;

/**
 * Per-chip DMA register write deny-list (Issue #7 DMA safety).
 *
 * Prevents user-mode processes from directly programming raw DMA descriptor ring
 * base addresses or enabling PCIe HCI DMA engines via IOCTL_REGPROXY_WRITE_REG,
 * ensuring descriptor rings and DMA arming remain driver-owned under IOMMU.
 */
inline bool ranges_overlap(uint64_t a_start, uint64_t a_len, uint64_t b_start, uint64_t b_len) noexcept {
    if (a_len == 0u || b_len == 0u) {
        return false;
    }
    const uint64_t a_end = a_start + a_len;
    const uint64_t b_end = b_start + b_len;
    return a_start < b_end && b_start < a_end;
}

inline bool is_usermode_write_denied(
    PciChipFamily family,
    uint32_t offset,
    uint32_t width
) noexcept {
    const uint64_t off = static_cast<uint64_t>(offset);
    const uint64_t len = static_cast<uint64_t>(width);

    switch (family) {
    case PciChipFamily::RealtekRtw8852ce:
    case PciChipFamily::RealtekRtw8852be:
    case PciChipFamily::RealtekRtw8922ae:
    case PciChipFamily::RealtekRtl8821ae:
        /* Approved architecture for supported Realtek rtw89 chipsets (RTL8852CE V1,
         * RTL8852BE V0, RTL8922AE BE) and experimental RTL8821AE (10EC:8821): the
         * exclusive SYSTEM/Administrator radio client (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`
         * + Exclusive=1) requires MMIO write access to the adapter's DMA ring/config
         * windows for FWDL and 802.11 TX/RX over user-mode AWE DMA. BAR
         * bounds/alignment validation and the mandatory EvtFileCleanup /
         * EvtFileClose / EvtDeviceD0Exit hardware DMA kill-switch remain strictly enforced. */
        (void)off;
        (void)len;
        return false;
    case PciChipFamily::IntelIwl:
        /* Block Intel FH/TFD/RFH DMA base address & control windows. */
        return ranges_overlap(off, len, 0x1800u, 0x0800u);

    case PciChipFamily::MediaTekMt79:
        /* Block WFDMA0/1 global DMA enable and TX/RX ring base registers. */
        return ranges_overlap(off, len, mtk_mt79_regs::MT_WFDMA0_GLO_CFG, 4u) ||
               ranges_overlap(off, len, 0xD4300u, 0x0300u);

    case PciChipFamily::Unknown:
    default:
        /* Fail closed: unknown chip families cannot accept user-mode MMIO writes. */
        return true;
    }
}

/* -------------------------------------------------------------------------
 * Batch MMIO Validation & Execution (IOCTL_REGPROXY_BATCH_REG)
 *
 * Atomically validates every operation in a batch before executing any MMIO
 * read/write or microsecond delay so partial execution can never occur on
 * malformed or policy-denied requests.
 * ------------------------------------------------------------------------- */
inline ValidationStatus validate_batch_op(
    PciChipFamily family,
    uint64_t bar_length,
    const RegProxyBatchOp& op,
    uint64_t& total_delay_us
) noexcept {
    if (op.reserved != 0u) {
        return ValidationStatus::InvalidReserved;
    }

    switch (op.op) {
    case REGPROXY_BATCH_OP_READ:
        if (op.mask != 0u) {
            return ValidationStatus::InvalidMask;
        }
        return validate_reg_access(0u, 0u, bar_length, op.offset, op.width);

    case REGPROXY_BATCH_OP_WRITE: {
        if (op.mask != 0u) {
            return ValidationStatus::InvalidMask;
        }
        const ValidationStatus vs =
            validate_reg_access(0u, 0u, bar_length, op.offset, op.width);
        if (vs != ValidationStatus::Ok) {
            return vs;
        }
        if (is_usermode_write_denied(family, op.offset, op.width)) {
            return ValidationStatus::AccessDenied;
        }
        return ValidationStatus::Ok;
    }

    case REGPROXY_BATCH_OP_MASK_WRITE: {
        const ValidationStatus vs =
            validate_reg_access(0u, 0u, bar_length, op.offset, op.width);
        if (vs != ValidationStatus::Ok) {
            return vs;
        }
        if (is_usermode_write_denied(family, op.offset, op.width)) {
            return ValidationStatus::AccessDenied;
        }
        return ValidationStatus::Ok;
    }

    case REGPROXY_BATCH_OP_DELAY_US: {
        if (op.mask != 0u) {
            return ValidationStatus::InvalidMask;
        }
        if (op.value > REGPROXY_MAX_BATCH_DELAY_US) {
            return ValidationStatus::DelayOutOfRange;
        }
        const uint64_t next_total = total_delay_us + static_cast<uint64_t>(op.value);
        if (next_total > REGPROXY_MAX_BATCH_TOTAL_DELAY_US) {
            return ValidationStatus::DelayOutOfRange;
        }
        total_delay_us = next_total;
        return ValidationStatus::Ok;
    }

    default:
        return ValidationStatus::InvalidBatchOp;
    }
}

inline ValidationStatus validate_batch_ops(
    PciChipFamily family,
    uint64_t bar_length,
    const RegProxyBatchOp* ops,
    size_t count
) noexcept {
    if (bar_length == 0u) {
        return ValidationStatus::InvalidBarIndex;
    }
    if (ops == nullptr || count == 0u || count > REGPROXY_MAX_BATCH_OPS) {
        return ValidationStatus::InvalidSize;
    }

    uint64_t total_delay_us = 0u;
    for (size_t i = 0; i < count; ++i) {
        const ValidationStatus vs =
            validate_batch_op(family, bar_length, ops[i], total_delay_us);
        if (vs != ValidationStatus::Ok) {
            return vs;
        }
    }
    return ValidationStatus::Ok;
}

/**
 * Filters a raw 32-bit hardware ISR register read: returns 0 on PCIe surprise-
 * removal / bus-timeout sentinel (`0xFFFFFFFF`) so the ISR never enters an
 * infinite storm acknowledging disconnected MMIO space.
 */
inline constexpr uint32_t sanitize_hw_isr32(uint32_t raw_isr) noexcept {
    return (raw_isr == 0xFFFFFFFFu) ? 0u : raw_isr;
}

/**
 * Splits `isr_value` against a waiter's requested `wait_mask` (`0` = all bits):
 * returns bits matching the waiter in `matched_out` and unrequested bits to
 * re-latch into `PendingIrqMask` in `unmatched_out`.
 */
inline constexpr void split_irq_mask(
    uint32_t isr_value,
    uint32_t wait_mask,
    uint32_t& matched_out,
    uint32_t& unmatched_out
) noexcept {
    const uint32_t effective = (wait_mask == 0u) ? 0xFFFFFFFFu : wait_mask;
    matched_out   = isr_value & effective;
    unmatched_out = isr_value & ~effective;
}

template <typename MmioReadFn, typename MmioWriteFn, typename DelayUsFn>
inline void execute_batch_ops(
    RegProxyBatchOp* ops,
    size_t count,
    MmioReadFn&& mmio_read,
    MmioWriteFn&& mmio_write,
    DelayUsFn&& delay_us
) {
    for (size_t i = 0; i < count; ++i) {
        const RegProxyBatchOp op = ops[i];
        switch (op.op) {
        case REGPROXY_BATCH_OP_READ:
            ops[i].value = mmio_read(op.offset, op.width);
            break;

        case REGPROXY_BATCH_OP_WRITE:
            mmio_write(op.offset, op.width, op.value);
            break;

        case REGPROXY_BATCH_OP_MASK_WRITE: {
            const uint32_t cur  = mmio_read(op.offset, op.width);
            const uint32_t next = (cur & ~op.mask) | (op.value & op.mask);
            mmio_write(op.offset, op.width, next);
            break;
        }

        case REGPROXY_BATCH_OP_DELAY_US:
            delay_us(op.value);
            break;

        default:
            break;
        }
    }
}

/**
 * Emits the bounds-checked hardware DMA kill-switch sequence for `family`
 * given `bar_length`. Any register outside [0, bar_length - 4] is skipped
 * safely so MMIO faults can never occur.
 */
inline size_t build_dma_kill_switch_ops(
    PciChipFamily family,
    uint64_t bar_length,
    DmaKillSwitchOp* out_ops,
    size_t max_ops
) noexcept {
    if (out_ops == nullptr || max_ops == 0u || bar_length < 4u) {
        return 0u;
    }

    size_t count = 0u;
    auto push = [&](uint32_t offset, uint32_t value, KillSwitchOpKind kind) {
        if (count < max_ops &&
            (offset & 3u) == 0u &&
            static_cast<uint64_t>(offset) <= bar_length &&
            4u <= (bar_length - static_cast<uint64_t>(offset))) {
            out_ops[count++] = DmaKillSwitchOp{offset, value, kind};
        }
    };

    switch (family) {
    case PciChipFamily::RealtekRtw8852ce:
        /* 1. Mask V1 master PCIe host interrupts and HAXI interrupts */
        push(rtw8852ce_regs::R_AX_PCIE_HIMR00_V1, 0x00000000u, KillSwitchOpKind::Write32);
        push(rtw8852ce_regs::R_AX_HAXI_HIMR00, 0x00000000u, KillSwitchOpKind::Write32);
        push(rtw8852ce_regs::R_AX_HAXI_HIMR10, 0x00000000u, KillSwitchOpKind::Write32);
        /* 2. Assert DMA channel stops across all V1 TX/RX rings (0x1010 & 0x11C0) */
        push(rtw8852ce_regs::R_AX_HAXI_DMA_STOP1, rtw8852ce_regs::B_AX_DMA_STOP1_ALL, KillSwitchOpKind::Write32);
        push(rtw8852ce_regs::R_AX_HAXI_DMA_STOP2, rtw8852ce_regs::B_AX_DMA_STOP2_ALL, KillSwitchOpKind::Write32);
        /* 3. Clear V1 TX/RX HCI DMA enable bits (BIT(7) | BIT(15)) while keeping PCIe link intact */
        push(rtw8852ce_regs::R_AX_HAXI_INIT_CFG1,
             rtw8852ce_regs::B_AX_TXHCI_EN_V1 | rtw8852ce_regs::B_AX_RXHCI_EN_V1,
             KillSwitchOpKind::ReadModifyClear32);
        /* 4. Acknowledge & clear latched V1 PCIe and HAXI interrupts */
        push(rtw8852ce_regs::R_AX_PCIE_HISR00_V1, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(rtw8852ce_regs::R_AX_HAXI_HISR00, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(rtw8852ce_regs::R_AX_HAXI_HISR10, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        /* 5. Posting read to flush PCIe write buffer before freeing DMA RAM */
        push(rtw8852ce_regs::R_AX_HAXI_INIT_CFG1, 0u, KillSwitchOpKind::FlushRead32);
        break;

    case PciChipFamily::RealtekRtw8852be:
        /* 1. Mask V0 PCIe host interrupts (0x10B0 & 0x13B0) */
        push(rtw8852be_regs::R_AX_PCIE_HIMR00, 0x00000000u, KillSwitchOpKind::Write32);
        push(rtw8852be_regs::R_AX_PCIE_HIMR10, 0x00000000u, KillSwitchOpKind::Write32);
        /* 2. Assert V0 DMA channel + PCIe IO stops (0x1010) */
        push(rtw8852be_regs::R_AX_PCIE_DMA_STOP1, rtw8852be_regs::B_AX_DMA_STOP1_ALL, KillSwitchOpKind::Write32);
        /* 3. Clear V0 TX/RX HCI DMA enable bits (BIT(11) | BIT(13)) */
        push(rtw8852be_regs::R_AX_PCIE_INIT_CFG1,
             rtw8852be_regs::B_AX_TXHCI_EN | rtw8852be_regs::B_AX_RXHCI_EN,
             KillSwitchOpKind::ReadModifyClear32);
        /* 4. Acknowledge & clear latched V0 PCIe interrupts */
        push(rtw8852be_regs::R_AX_PCIE_HISR00, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(rtw8852be_regs::R_AX_PCIE_HISR10, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        /* 5. Posting read to flush PCIe write buffer before freeing DMA RAM */
        push(rtw8852be_regs::R_AX_PCIE_INIT_CFG1, 0u, KillSwitchOpKind::FlushRead32);
        break;

    case PciChipFamily::RealtekRtw8922ae:
        /* 1. Mask BE master PCIe, DMA, and HAXI host interrupts (0x30B0, 0x30B8, 0xB0B0) */
        push(rtw8922ae_regs::R_BE_PCIE_HIMR0, 0x00000000u, KillSwitchOpKind::Write32);
        push(rtw8922ae_regs::R_BE_PCIE_DMA_IMR_0_V1, 0x00000000u, KillSwitchOpKind::Write32);
        push(rtw8922ae_regs::R_BE_HAXI_HIMR00, 0x00000000u, KillSwitchOpKind::Write32);
        /* 2. Assert BE HAXI DMA channel & WPDMA stop (0xB010) */
        push(rtw8922ae_regs::R_BE_HAXI_DMA_STOP1, rtw8922ae_regs::B_BE_DMA_STOP1_ALL, KillSwitchOpKind::Write32);
        /* 3. Clear BE TXDMA/RXDMA enable bits (BIT(4) | BIT(5)) in 0xB000 */
        push(rtw8922ae_regs::R_BE_HAXI_INIT_CFG1,
             rtw8922ae_regs::B_BE_TXDMA_EN | rtw8922ae_regs::B_BE_RXDMA_EN,
             KillSwitchOpKind::ReadModifyClear32);
        /* 4. Acknowledge & clear latched BE PCIe and HAXI interrupts */
        push(rtw8922ae_regs::R_BE_PCIE_HISR0, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(rtw8922ae_regs::R_BE_PCIE_DMA_ISR_0_V1, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(rtw8922ae_regs::R_BE_HAXI_HISR00, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        /* 5. Posting read to flush PCIe write buffer before freeing DMA RAM */
        push(rtw8922ae_regs::R_BE_HAXI_INIT_CFG1, 0u, KillSwitchOpKind::FlushRead32);
        break;

    case PciChipFamily::IntelIwl:
        push(intel_iwl_regs::CSR_INT_MASK, 0x00000000u, KillSwitchOpKind::Write32);
        push(intel_iwl_regs::CSR_MSIX_FH_INT_MASK_AD, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(intel_iwl_regs::CSR_MSIX_HW_INT_MASK_AD, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(intel_iwl_regs::CSR_RESET, intel_iwl_regs::CSR_RESET_SW_RESET, KillSwitchOpKind::Write32);
        push(intel_iwl_regs::CSR_GP_CNTRL, 0x00000000u, KillSwitchOpKind::Write32);
        push(intel_iwl_regs::CSR_RESET, 0u, KillSwitchOpKind::FlushRead32);
        break;

    case PciChipFamily::MediaTekMt79:
        push(mtk_mt79_regs::MT_WFDMA0_HOST_INT_ENA, 0x00000000u, KillSwitchOpKind::Write32);
        push(mtk_mt79_regs::MT_WFDMA0_GLO_CFG, mtk_mt79_regs::MT_WFDMA0_DMA_EN_MASK, KillSwitchOpKind::ReadModifyClear32);
        push(mtk_mt79_regs::MT_WFDMA0_HOST_INT_STA, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(mtk_mt79_regs::MT_WFDMA0_GLO_CFG, 0u, KillSwitchOpKind::FlushRead32);
        break;

    case PciChipFamily::RealtekRtl8821ae:
        /* 1. Mask primary & extended host interrupts */
        push(rtl8821ae_regs::R_8821AE_HIMR0, 0x00000000u, KillSwitchOpKind::Write32);
        push(rtl8821ae_regs::R_8821AE_HIMR1, 0x00000000u, KillSwitchOpKind::Write32);
        /* 2. Assert PCIe TX/RX DMA queue stop bits [15:8] without disturbing upper PCIe config */
        push(rtl8821ae_regs::R_8821AE_PCIE_CTRL_REG, rtl8821ae_regs::B_8821AE_PCIE_STOP_ALL, KillSwitchOpKind::ReadModifySet32);
        /* 3. Clear MAC HCI TX/RX DMA & MAC TX/RX enable bits [9:0] in CR (0x0100) */
        push(rtl8821ae_regs::R_8821AE_CR, rtl8821ae_regs::B_8821AE_CR_DMA_MAC_ALL, KillSwitchOpKind::ReadModifyClear32);
        /* 4. Acknowledge & clear latched W1C interrupt status registers */
        push(rtl8821ae_regs::R_8821AE_HISR0, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        push(rtl8821ae_regs::R_8821AE_HISR1, 0xFFFFFFFFu, KillSwitchOpKind::Write32);
        /* 5. Posting read to flush PCIe posted writes before freeing host DMA RAM */
        push(rtl8821ae_regs::R_8821AE_CR, 0u, KillSwitchOpKind::FlushRead32);
        break;

    case PciChipFamily::Unknown:
    default:
        break;
    }

    return count;
}

/* -------------------------------------------------------------------------
 * Portable Handle & Kill-Switch Lifecycle State Machine
 *
 * Used directly by unit tests (and mirrored by WDF slot accounting) to verify
 * single-client exclusivity, generation-tagged handle allocation, stale-handle
 * rejection, and crash/FileClose kill-switch ordering (stop HW DMA BEFORE free).
 * ------------------------------------------------------------------------- */
/* -------------------------------------------------------------------------
 * DMA handle generation & slot arithmetic shared by WDF driver & tests
 * ------------------------------------------------------------------------- */
constexpr uint32_t next_dma_generation(uint32_t current) noexcept {
    const uint32_t next = current + 1u;
    return (next == 0u || next > 0xFFFFu) ? 1u : next;
}

constexpr uint32_t encode_dma_handle(uint32_t generation, size_t slot_index) noexcept {
    return (generation << 16) | static_cast<uint32_t>(slot_index + 1u);
}

inline bool decode_dma_slot(uint32_t handle, size_t& out_index) noexcept {
    if (handle == 0u) {
        return false;
    }
    const uint32_t slot_one_based = handle & 0xFFFFu;
    if (slot_one_based == 0u || slot_one_based > REGPROXY_MAX_DMA_BUFFERS) {
        return false;
    }
    out_index = static_cast<size_t>(slot_one_based - 1u);
    return true;
}

struct DmaSlotMeta {
    uint32_t handle      = 0u;
    uint32_t size        = 0u;
    uint32_t alignment   = 0u;
    uint64_t device_addr = 0u;
    bool     in_use      = false;
};

class DmaLifecycleModel {
public:
    explicit DmaLifecycleModel(PciChipFamily family, uint64_t bar_length) noexcept
        : family_(family), bar_length_(bar_length) {}

    ValidationStatus on_client_open() noexcept {
        if (client_open_) {
            return ValidationStatus::ClientAlreadyOpen;
        }
        client_open_ = true;
        return ValidationStatus::Ok;
    }

    ValidationStatus alloc_slot(
        uint32_t size,
        uint32_t alignment,
        uint64_t device_addr,
        uint32_t& out_handle,
        size_t& out_index
    ) noexcept {
        if (!client_open_) {
            return ValidationStatus::NoActiveClient;
        }
        uint32_t eff_align = 0u;
        ValidationStatus vs = validate_dma_alloc(size, alignment, eff_align);
        if (vs != ValidationStatus::Ok) {
            return vs;
        }
        for (size_t i = 0; i < REGPROXY_MAX_DMA_BUFFERS; ++i) {
            if (!slots_[i].in_use) {
                generation_ = next_dma_generation(generation_);
                const uint32_t handle = encode_dma_handle(generation_, i);
                slots_[i].handle      = handle;
                slots_[i].size        = size;
                slots_[i].alignment   = eff_align;
                slots_[i].device_addr = device_addr;
                slots_[i].in_use      = true;
                ++active_count_;
                dma_armed_ = true;
                out_handle = handle;
                out_index  = i;
                return ValidationStatus::Ok;
            }
        }
        return ValidationStatus::PoolExhausted;
    }

    const DmaSlotMeta* find_slot(uint32_t handle, size_t* out_index = nullptr) const noexcept {
        size_t idx = 0u;
        if (!decode_dma_slot(handle, idx)) {
            return nullptr;
        }
        if (!slots_[idx].in_use || slots_[idx].handle != handle) {
            return nullptr;
        }
        if (out_index != nullptr) {
            *out_index = idx;
        }
        return &slots_[idx];
    }

    ValidationStatus free_slot(uint32_t handle, size_t* out_index = nullptr) noexcept {
        size_t idx = 0u;
        if (find_slot(handle, &idx) == nullptr) {
            return ValidationStatus::InvalidHandle;
        }
        slots_[idx] = DmaSlotMeta{};
        --active_count_;
        if (out_index != nullptr) {
            *out_index = idx;
        }
        return ValidationStatus::Ok;
    }

    /**
     * Executes the mandatory hardware DMA kill-switch:
     *   1. Emits & executes hardware DMA stop MMIO operations FIRST.
     *   2. Releases all active DMA buffer slots AFTER hardware DMA is stopped.
     *   3. Optionally closes the exclusive client session (true on EvtFileClose).
     */
    template <typename MmioReadFn, typename MmioWriteFn, typename OnFreeSlotFn>
    size_t execute_kill_switch(
        bool close_client,
        MmioReadFn&& mmio_read32,
        MmioWriteFn&& mmio_write32,
        OnFreeSlotFn&& on_free_slot
    ) {
        DmaKillSwitchOp ops[MAX_KILL_SWITCH_OPS];
        const size_t op_count = build_dma_kill_switch_ops(family_, bar_length_, ops, MAX_KILL_SWITCH_OPS);

        for (size_t i = 0; i < op_count; ++i) {
            const auto& op = ops[i];
            switch (op.kind) {
            case KillSwitchOpKind::Write32:
                mmio_write32(op.offset, op.value);
                break;
            case KillSwitchOpKind::ReadModifyClear32: {
                const uint32_t cur = mmio_read32(op.offset);
                mmio_write32(op.offset, cur & ~op.value);
                break;
            }
            case KillSwitchOpKind::FlushRead32:
                (void)mmio_read32(op.offset);
                break;
            case KillSwitchOpKind::ReadModifySet32: {
                const uint32_t cur = mmio_read32(op.offset);
                mmio_write32(op.offset, cur | op.value);
                break;
            }
            }
        }

        size_t freed = 0u;
        for (size_t i = 0; i < REGPROXY_MAX_DMA_BUFFERS; ++i) {
            if (slots_[i].in_use) {
                const uint32_t h = slots_[i].handle;
                on_free_slot(i, h);
                slots_[i] = DmaSlotMeta{};
                ++freed;
            }
        }
        active_count_ = 0u;
        dma_armed_    = false;
        ++kill_switch_invocations_;

        if (close_client) {
            client_open_ = false;
        }
        return freed;
    }

    bool     client_open() const noexcept             { return client_open_; }
    bool     dma_armed() const noexcept               { return dma_armed_; }
    uint32_t active_dma_count() const noexcept        { return active_count_; }
    uint64_t kill_switch_invocations() const noexcept { return kill_switch_invocations_; }
    PciChipFamily family() const noexcept             { return family_; }
    uint64_t bar_length() const noexcept              { return bar_length_; }

private:
    PciChipFamily family_                  = PciChipFamily::Unknown;
    uint64_t      bar_length_              = 0u;
    bool          client_open_             = false;
    bool          dma_armed_               = false;
    uint32_t      generation_              = 0u;
    uint32_t      active_count_            = 0u;
    uint64_t      kill_switch_invocations_ = 0u;
    DmaSlotMeta   slots_[REGPROXY_MAX_DMA_BUFFERS]{};
};

} /* namespace regproxy */

#endif /* JUSTDROP_REGPROXY_CORE_H */
