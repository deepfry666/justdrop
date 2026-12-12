/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Portable C++17 unit test verifying:
 *   1. Exact ABI contract parity (GUID, 10 IOCTLs, 9 struct sizes & field offsets)
 *   2. PCIe Hardware ID parsing & chipset classification (RTL8852CE primary)
 *   3. Strict BAR MMIO alignment & overflow-safe bounds checks (up to full 1 MiB BAR2)
 *   4. Batch MMIO atomic validation & READ/WRITE/MASK_WRITE/DELAY_US execution
 *   5. DMA pool allocation, handle generation anti-aliasing, & I/O bounds checks
 *   6. Mandatory EvtFileClose hardware DMA kill-switch ordering & MMIO sequence
 */

#include "regproxy_ioctl.h"
#include "regproxy_core.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <vector>

namespace {

int g_checks_passed = 0;

#define EXPECT_TRUE(cond)                                                               \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);      \
            std::exit(1);                                                               \
        }                                                                               \
        ++g_checks_passed;                                                              \
    } while (0)

#define EXPECT_EQ(a, b)                                                                 \
    do {                                                                                \
        const auto lhs_ = (a);                                                          \
        const auto rhs_ = (b);                                                          \
        if (!(lhs_ == rhs_)) {                                                          \
            std::fprintf(stderr, "FAIL [%s:%d]: %s != %s\n", __FILE__, __LINE__, #a, #b); \
            std::exit(1);                                                               \
        }                                                                               \
        ++g_checks_passed;                                                              \
    } while (0)

void test_guid_and_ioctls() {
    EXPECT_EQ(std::strcmp(REGPROXY_INTERFACE_GUID_STR, "{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}"), 0);
    EXPECT_EQ(REGPROXY_GUID_DATA1, 0x8B6E4A10u);
    EXPECT_EQ(REGPROXY_GUID_DATA2, 0x3C7Du);
    EXPECT_EQ(REGPROXY_GUID_DATA3, 0x4E5Fu);
    EXPECT_EQ(REGPROXY_GUID_DATA4_0, 0x9Au);
    EXPECT_EQ(REGPROXY_GUID_DATA4_1, 0x2Bu);
    EXPECT_EQ(REGPROXY_GUID_DATA4_2, 0x1Cu);
    EXPECT_EQ(REGPROXY_GUID_DATA4_3, 0x0Du);
    EXPECT_EQ(REGPROXY_GUID_DATA4_4, 0x8Eu);
    EXPECT_EQ(REGPROXY_GUID_DATA4_5, 0x7Fu);
    EXPECT_EQ(REGPROXY_GUID_DATA4_6, 0x6Au);
    EXPECT_EQ(REGPROXY_GUID_DATA4_7, 0x52u);

    EXPECT_EQ(FILE_DEVICE_JUSTDROP_REGPROXY, 0x8000u);
    EXPECT_EQ(REGPROXY_METHOD_BUFFERED, 0u);
    EXPECT_EQ(REGPROXY_FILE_RW_ACCESS, 0x0003u);

    EXPECT_EQ(IOCTL_REGPROXY_GET_DEVICE_INFO, 0x8000E000u);
    EXPECT_EQ(IOCTL_REGPROXY_READ_REG,        0x8000E004u);
    EXPECT_EQ(IOCTL_REGPROXY_WRITE_REG,       0x8000E008u);
    EXPECT_EQ(IOCTL_REGPROXY_ALLOC_DMA,       0x8000E00Cu);
    EXPECT_EQ(IOCTL_REGPROXY_FREE_DMA,        0x8000E010u);
    EXPECT_EQ(IOCTL_REGPROXY_READ_DMA,        0x8000E014u);
    EXPECT_EQ(IOCTL_REGPROXY_WRITE_DMA,       0x8000E018u);
    EXPECT_EQ(IOCTL_REGPROXY_RESET_DMA,       0x8000E01Cu);
    EXPECT_EQ(IOCTL_REGPROXY_WAIT_IRQ,        0x8000E020u);
    EXPECT_EQ(IOCTL_REGPROXY_BATCH_REG,       0x8000E024u);

    EXPECT_EQ(REGPROXY_ABI_VERSION, 1u);
    EXPECT_EQ(REGPROXY_MAX_DMA_BUFFERS, 64u);
    EXPECT_EQ(REGPROXY_MAX_DMA_SIZE, 4u * 1024u * 1024u);
    EXPECT_EQ(REGPROXY_MAX_BATCH_OPS, 1024u);
    EXPECT_EQ(REGPROXY_MAX_BATCH_DELAY_US, 5000u);
    EXPECT_EQ(REGPROXY_MAX_BATCH_TOTAL_DELAY_US, 50000u);

    EXPECT_EQ(REGPROXY_FLAG_BAR_MAPPED,     (1u << 0));
    EXPECT_EQ(REGPROXY_FLAG_DMA_CAPABLE,    (1u << 1));
    EXPECT_EQ(REGPROXY_FLAG_IRQ_SUPPORTED,  (1u << 2));
    EXPECT_EQ(REGPROXY_FLAG_DMA_KILLSWITCH, (1u << 3));
    EXPECT_EQ(REGPROXY_FLAG_DMA_64BIT,      (1u << 4));
    EXPECT_EQ(REGPROXY_FLAG_BATCH_IOCTL,    (1u << 5));

    EXPECT_EQ(REGPROXY_BATCH_OP_READ,       0u);
    EXPECT_EQ(REGPROXY_BATCH_OP_WRITE,      1u);
    EXPECT_EQ(REGPROXY_BATCH_OP_MASK_WRITE, 2u);
    EXPECT_EQ(REGPROXY_BATCH_OP_DELAY_US,   3u);
}

void test_struct_layouts() {
    EXPECT_EQ(sizeof(RegProxyDeviceInfo),   32u);
    EXPECT_EQ(sizeof(RegProxyRegAccess),    16u);
    EXPECT_EQ(sizeof(RegProxyDmaAllocReq),  16u);
    EXPECT_EQ(sizeof(RegProxyDmaAllocResp), 24u);
    EXPECT_EQ(sizeof(RegProxyDmaFreeReq),   8u);
    EXPECT_EQ(sizeof(RegProxyDmaIoHeader),  16u);
    EXPECT_EQ(sizeof(RegProxyWaitIrqReq),   8u);
    EXPECT_EQ(sizeof(RegProxyWaitIrqResp),  16u);
    EXPECT_EQ(sizeof(RegProxyBatchOp),      16u);
    EXPECT_EQ(alignof(RegProxyBatchOp),     4u);

    EXPECT_EQ(offsetof(RegProxyDeviceInfo, abi_version),         0u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, vendor_id),           4u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, device_id),           6u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, subsystem_vendor_id), 8u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, subsystem_device_id), 10u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, revision_id),         12u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, bar_index),           13u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, reserved),            14u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, bar_length),          16u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, flags),               24u);
    EXPECT_EQ(offsetof(RegProxyDeviceInfo, max_dma_buffers),     28u);

    EXPECT_EQ(offsetof(RegProxyRegAccess, bar_index), 0u);
    EXPECT_EQ(offsetof(RegProxyRegAccess, offset),    4u);
    EXPECT_EQ(offsetof(RegProxyRegAccess, width),     8u);
    EXPECT_EQ(offsetof(RegProxyRegAccess, value),     12u);

    EXPECT_EQ(offsetof(RegProxyDmaAllocReq, size),      0u);
    EXPECT_EQ(offsetof(RegProxyDmaAllocReq, alignment), 4u);
    EXPECT_EQ(offsetof(RegProxyDmaAllocReq, flags),     8u);
    EXPECT_EQ(offsetof(RegProxyDmaAllocReq, reserved),  12u);

    EXPECT_EQ(offsetof(RegProxyDmaAllocResp, handle),      0u);
    EXPECT_EQ(offsetof(RegProxyDmaAllocResp, size),        4u);
    EXPECT_EQ(offsetof(RegProxyDmaAllocResp, device_addr), 8u);
    EXPECT_EQ(offsetof(RegProxyDmaAllocResp, reserved),    16u);

    EXPECT_EQ(offsetof(RegProxyDmaFreeReq, handle),   0u);
    EXPECT_EQ(offsetof(RegProxyDmaFreeReq, reserved), 4u);

    EXPECT_EQ(offsetof(RegProxyDmaIoHeader, handle),   0u);
    EXPECT_EQ(offsetof(RegProxyDmaIoHeader, offset),   4u);
    EXPECT_EQ(offsetof(RegProxyDmaIoHeader, length),   8u);
    EXPECT_EQ(offsetof(RegProxyDmaIoHeader, reserved), 12u);

    EXPECT_EQ(offsetof(RegProxyWaitIrqReq, timeout_ms), 0u);
    EXPECT_EQ(offsetof(RegProxyWaitIrqReq, mask),       4u);

    EXPECT_EQ(offsetof(RegProxyWaitIrqResp, status),       0u);
    EXPECT_EQ(offsetof(RegProxyWaitIrqResp, isr_value),    4u);
    EXPECT_EQ(offsetof(RegProxyWaitIrqResp, timestamp_us), 8u);

    EXPECT_EQ(offsetof(RegProxyBatchOp, op),       0u);
    EXPECT_EQ(offsetof(RegProxyBatchOp, width),    1u);
    EXPECT_EQ(offsetof(RegProxyBatchOp, reserved), 2u);
    EXPECT_EQ(offsetof(RegProxyBatchOp, offset),   4u);
    EXPECT_EQ(offsetof(RegProxyBatchOp, value),    8u);
    EXPECT_EQ(offsetof(RegProxyBatchOp, mask),     12u);
}

void test_pci_id_parsing_and_classification() {
    regproxy::PciIdentity id{};

    /* First-class target: Realtek RTL8852CE */
    EXPECT_TRUE(regproxy::parse_pci_hardware_id(
        "PCI\\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_01", id));
    EXPECT_TRUE(id.valid);
    EXPECT_EQ(id.vendor_id, 0x10ECu);
    EXPECT_EQ(id.device_id, 0xC852u);
    EXPECT_EQ(id.subsystem_device_id, 0xC852u);
    EXPECT_EQ(id.subsystem_vendor_id, 0x10ECu);
    EXPECT_EQ(id.revision_id, 0x01u);
    EXPECT_EQ(regproxy::classify_pci_chip(id.vendor_id, id.device_id),
              regproxy::PciChipFamily::RealtekRtw8852ce);

    /* Case-insensitive Lenovo OEM subsystem variant */
    EXPECT_TRUE(regproxy::parse_pci_hardware_id(
        "pci\\ven_10ec&dev_c852&subsys_485317aa&rev_00", id));
    EXPECT_EQ(id.subsystem_device_id, 0x4853u);
    EXPECT_EQ(id.subsystem_vendor_id, 0x17AAu);

    /* Realtek RTL8852BE (AX-MAC V0, Wi-Fi 6, bringup-ready) */
    EXPECT_TRUE(regproxy::parse_pci_hardware_id(
        "PCI\\VEN_10EC&DEV_B852&SUBSYS_B85210EC&REV_00", id));
    EXPECT_TRUE(id.valid);
    EXPECT_EQ(id.vendor_id, 0x10ECu);
    EXPECT_EQ(id.device_id, 0xB852u);
    EXPECT_EQ(regproxy::classify_pci_chip(id.vendor_id, id.device_id),
              regproxy::PciChipFamily::RealtekRtw8852be);

    /* Short form without SUBSYS/REV: Realtek RTL8922AE (BE-MAC V2, Wi-Fi 7, bringup-ready) */
    EXPECT_TRUE(regproxy::parse_pci_hardware_id("PCI\\VEN_10EC&DEV_8922", id));
    EXPECT_EQ(regproxy::classify_pci_chip(id.vendor_id, id.device_id),
              regproxy::PciChipFamily::RealtekRtw8922ae);

    /* Experimental legacy Realtek RTL8821AE (10EC:8821) */
    EXPECT_TRUE(regproxy::parse_pci_hardware_id(
        "PCI\\VEN_10EC&DEV_8821&SUBSYS_882110EC&REV_00", id));
    EXPECT_EQ(id.vendor_id, 0x10ECu);
    EXPECT_EQ(id.device_id, 0x8821u);
    EXPECT_EQ(id.subsystem_device_id, 0x8821u);
    EXPECT_EQ(id.subsystem_vendor_id, 0x10ECu);
    EXPECT_EQ(id.revision_id, 0x00u);
    EXPECT_EQ(regproxy::classify_pci_chip(id.vendor_id, id.device_id),
              regproxy::PciChipFamily::RealtekRtl8821ae);

    /* Intel AX200 / AX210 / AX211 */
    EXPECT_EQ(regproxy::classify_pci_chip(0x8086u, 0x2723u), regproxy::PciChipFamily::IntelIwl);
    EXPECT_EQ(regproxy::classify_pci_chip(0x8086u, 0x2725u), regproxy::PciChipFamily::IntelIwl);
    EXPECT_EQ(regproxy::classify_pci_chip(0x8086u, 0x51F0u), regproxy::PciChipFamily::IntelIwl);
    EXPECT_EQ(regproxy::classify_pci_chip(0x8086u, 0x7E40u), regproxy::PciChipFamily::IntelIwl);

    /* MediaTek MT7902 / MT7922 / MT7925 */
    EXPECT_EQ(regproxy::classify_pci_chip(0x14C3u, 0x7902u), regproxy::PciChipFamily::MediaTekMt79);
    EXPECT_EQ(regproxy::classify_pci_chip(0x14C3u, 0x0616u), regproxy::PciChipFamily::MediaTekMt79);
    EXPECT_EQ(regproxy::classify_pci_chip(0x14C3u, 0x7922u), regproxy::PciChipFamily::MediaTekMt79);
    EXPECT_EQ(regproxy::classify_pci_chip(0x14C3u, 0x7925u), regproxy::PciChipFamily::MediaTekMt79);

    /* Reject non-PCI / malformed strings */
    EXPECT_TRUE(!regproxy::parse_pci_hardware_id(nullptr, id));
    EXPECT_TRUE(!regproxy::parse_pci_hardware_id("USB\\VID_0BDA&PID_8912", id));
    EXPECT_TRUE(!regproxy::parse_pci_hardware_id("PCI\\VEN_10EC", id));
    EXPECT_TRUE(!regproxy::parse_pci_hardware_id("PCI\\VEN_ZZZZ&DEV_C852", id));
}

void test_bar_bounds_and_alignment() {
    using regproxy::ValidationStatus;
    const uint64_t barLen = 0x10000u; /* 64 KiB BAR */

    /* Valid 1, 2, 4 byte aligned reads/writes */
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x0000u, 1u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x0001u, 1u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x0002u, 2u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x1000u, 4u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0xFFFFu, 1u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0xFFFEu, 2u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0xFFFCu, 4u), ValidationStatus::Ok);

    /* Invalid BAR index / unmapped BAR */
    EXPECT_EQ(regproxy::validate_reg_access(1u, 0u, barLen, 0u, 4u), ValidationStatus::InvalidBarIndex);
    EXPECT_EQ(regproxy::validate_reg_access(6u, 6u, barLen, 0u, 4u), ValidationStatus::InvalidBarIndex);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, 0u, 0u, 4u), ValidationStatus::InvalidBarIndex);

    /* Invalid widths */
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0u, 0u), ValidationStatus::InvalidWidth);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0u, 3u), ValidationStatus::InvalidWidth);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0u, 8u), ValidationStatus::InvalidWidth);

    /* Unaligned offsets */
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x0001u, 2u), ValidationStatus::UnalignedOffset);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x0001u, 4u), ValidationStatus::UnalignedOffset);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x0002u, 4u), ValidationStatus::UnalignedOffset);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x0003u, 4u), ValidationStatus::UnalignedOffset);

    /* Out of bounds & 32-bit overflow wrap-around */
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x10000u, 1u), ValidationStatus::OutOfBounds);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0xFFFEu, 4u), ValidationStatus::UnalignedOffset);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0x10000u, 4u), ValidationStatus::OutOfBounds);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, barLen, 0xFFFFFFFCu, 4u), ValidationStatus::OutOfBounds);

    /* Full RTL8852CE 1 MiB BAR2 (0x100000 bytes) covers BB/RF/MAC/efuse windows >= 0x10000 */
    const uint64_t fullBar2Len = 0x100000u;
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0x10000u, 4u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0x1FFFCu, 4u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0x20000u, 4u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0xFFFFCu, 4u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0xFFFFEu, 2u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0xFFFFFu, 1u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0x100000u, 1u), ValidationStatus::OutOfBounds);
    EXPECT_EQ(regproxy::validate_reg_access(0u, 0u, fullBar2Len, 0x100000u, 4u), ValidationStatus::OutOfBounds);
}

void test_batch_validation_and_execution() {
    using regproxy::PciChipFamily;
    using regproxy::ValidationStatus;

    const uint64_t barLen1M = 0x100000u; /* Real RTL8852CE 1 MiB BAR2 */

    auto make_op = [](uint8_t op, uint8_t width, uint32_t offset, uint32_t value, uint32_t mask = 0u, uint16_t reserved = 0u) {
        RegProxyBatchOp b{};
        b.op       = op;
        b.width    = width;
        b.reserved = reserved;
        b.offset   = offset;
        b.value    = value;
        b.mask     = mask;
        return b;
    };

    /* Batch-level count and BAR length checks */
    const RegProxyBatchOp singleRead = make_op(REGPROXY_BATCH_OP_READ, 4u, 0x0000u, 0u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, 0u, &singleRead, 1u),
              ValidationStatus::InvalidBarIndex);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, nullptr, 1u),
              ValidationStatus::InvalidSize);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &singleRead, 0u),
              ValidationStatus::InvalidSize);

    std::vector<RegProxyBatchOp> maxBatch(REGPROXY_MAX_BATCH_OPS, singleRead);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, maxBatch.data(), maxBatch.size()),
              ValidationStatus::Ok);

    std::vector<RegProxyBatchOp> overBatch(REGPROXY_MAX_BATCH_OPS + 1u, singleRead);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, overBatch.data(), overBatch.size()),
              ValidationStatus::InvalidSize);

    /* Invalid op code & non-zero reserved */
    const RegProxyBatchOp badOp = make_op(4u, 4u, 0x0000u, 0u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &badOp, 1u),
              ValidationStatus::InvalidBatchOp);

    const RegProxyBatchOp badReserved = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x0000u, 1u, 0u, 1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &badReserved, 1u),
              ValidationStatus::InvalidReserved);

    /* Non-zero mask rejected on READ / WRITE / DELAY_US, allowed on MASK_WRITE */
    const RegProxyBatchOp badMaskRead = make_op(REGPROXY_BATCH_OP_READ, 4u, 0x0000u, 0u, 0xFFu);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &badMaskRead, 1u),
              ValidationStatus::InvalidMask);
    const RegProxyBatchOp badMaskWrite = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x0000u, 1u, 0xFFu);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &badMaskWrite, 1u),
              ValidationStatus::InvalidMask);
    const RegProxyBatchOp badMaskDelay = make_op(REGPROXY_BATCH_OP_DELAY_US, 0u, 0u, 10u, 1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &badMaskDelay, 1u),
              ValidationStatus::InvalidMask);
    const RegProxyBatchOp okMaskWrite = make_op(REGPROXY_BATCH_OP_MASK_WRITE, 4u, 0x10000u, 0xA5u, 0xFFu);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &okMaskWrite, 1u),
              ValidationStatus::Ok);

    /* Width, alignment, and bounds checks */
    const RegProxyBatchOp badWidth = make_op(REGPROXY_BATCH_OP_WRITE, 3u, 0x0000u, 0u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &badWidth, 1u),
              ValidationStatus::InvalidWidth);
    const RegProxyBatchOp unaligned2 = make_op(REGPROXY_BATCH_OP_READ, 2u, 0x10001u, 0u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &unaligned2, 1u),
              ValidationStatus::UnalignedOffset);
    const RegProxyBatchOp unaligned4 = make_op(REGPROXY_BATCH_OP_MASK_WRITE, 4u, 0x10002u, 0u, 0x1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &unaligned4, 1u),
              ValidationStatus::UnalignedOffset);
    const RegProxyBatchOp oob = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x100000u, 0u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &oob, 1u),
              ValidationStatus::OutOfBounds);
    const RegProxyBatchOp wrapOob = make_op(REGPROXY_BATCH_OP_READ, 4u, 0xFFFFFFFCu, 0u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &wrapOob, 1u),
              ValidationStatus::OutOfBounds);

    /* DELAY_US ignores width & offset, enforces per-op (5000 us) & total (50000 us) caps */
    const RegProxyBatchOp delayIgnoredFields = make_op(REGPROXY_BATCH_OP_DELAY_US, 99u, 0xFFFFFFFFu, 0u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &delayIgnoredFields, 1u),
              ValidationStatus::Ok);
    const RegProxyBatchOp delayMaxSingle = make_op(REGPROXY_BATCH_OP_DELAY_US, 0u, 0u, REGPROXY_MAX_BATCH_DELAY_US);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &delayMaxSingle, 1u),
              ValidationStatus::Ok);
    const RegProxyBatchOp delayOverSingle = make_op(REGPROXY_BATCH_OP_DELAY_US, 0u, 0u, REGPROXY_MAX_BATCH_DELAY_US + 1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, &delayOverSingle, 1u),
              ValidationStatus::DelayOutOfRange);

    std::vector<RegProxyBatchOp> delayTotalOk(10u, delayMaxSingle); /* 10 * 5000 = 50000 us */
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, delayTotalOk.data(), delayTotalOk.size()),
              ValidationStatus::Ok);

    std::vector<RegProxyBatchOp> delayTotalOver = delayTotalOk;
    delayTotalOver.push_back(make_op(REGPROXY_BATCH_OP_DELAY_US, 0u, 0u, 1u)); /* 50001 us */
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, delayTotalOver.data(), delayTotalOver.size()),
              ValidationStatus::DelayOutOfRange);

    /* Access policy checks across chip families:
     * - Supported Realtek rtw89 chipsets (RTL8852CE, RTL8852BE, RTL8922AE) permit
     *   exclusive SYSTEM/Admin MMIO writes for user-mode FWDL & DMA ring setup.
     * - Intel & MediaTek deny-list raw DMA ring/enable writes; Unknown fails closed. */
    const RegProxyBatchOp rtw8852bWrite = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x1000u, 0u);
    const RegProxyBatchOp rtw8922Write  = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0xB000u, 0u);
    const RegProxyBatchOp rtw8922Mask   = make_op(REGPROXY_BATCH_OP_MASK_WRITE, 4u, 0x30B0u, 1u, 1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852be, barLen1M, &rtw8852bWrite, 1u),
              ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8922ae, barLen1M, &rtw8922Write, 1u),
              ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8922ae, barLen1M, &rtw8922Mask, 1u),
              ValidationStatus::Ok);

    const RegProxyBatchOp intelReadDma  = make_op(REGPROXY_BATCH_OP_READ, 4u, 0x1800u, 0u);
    const RegProxyBatchOp intelWriteDma = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x1800u, 0u);
    const RegProxyBatchOp intelMaskDma  = make_op(REGPROXY_BATCH_OP_MASK_WRITE, 4u, 0x1A00u, 1u, 1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::IntelIwl, barLen1M, &intelReadDma, 1u),
              ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::IntelIwl, barLen1M, &intelWriteDma, 1u),
              ValidationStatus::AccessDenied);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::IntelIwl, barLen1M, &intelMaskDma, 1u),
              ValidationStatus::AccessDenied);

    const RegProxyBatchOp mtkReadDma  = make_op(REGPROXY_BATCH_OP_READ, 4u, 0xD4208u, 0u);
    const RegProxyBatchOp mtkWriteDma = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0xD4208u, 0u);
    const RegProxyBatchOp mtkMaskRing = make_op(REGPROXY_BATCH_OP_MASK_WRITE, 4u, 0xD4300u, 1u, 1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::MediaTekMt79, barLen1M, &mtkReadDma, 1u),
              ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::MediaTekMt79, barLen1M, &mtkWriteDma, 1u),
              ValidationStatus::AccessDenied);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::MediaTekMt79, barLen1M, &mtkMaskRing, 1u),
              ValidationStatus::AccessDenied);

    const RegProxyBatchOp unknownRead = make_op(REGPROXY_BATCH_OP_READ, 4u, 0x0080u, 0u);
    const RegProxyBatchOp unknownWrite = make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x0080u, 1u);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::Unknown, barLen1M, &unknownRead, 1u),
              ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::Unknown, barLen1M, &unknownWrite, 1u),
              ValidationStatus::AccessDenied);

    /* Atomic validation: valid ops followed by one bad op must fail before executing any op */
    std::vector<uint8_t> mockBar(static_cast<size_t>(barLen1M), 0u);
    std::vector<uint32_t> recordedDelays;
    size_t writeCount = 0u;

    auto mockRead = [&](uint32_t offset, uint8_t width) -> uint32_t {
        uint32_t v = 0u;
        for (uint8_t b = 0; b < width; ++b) {
            v |= static_cast<uint32_t>(mockBar[offset + b]) << (b * 8u);
        }
        return v;
    };
    auto mockWrite = [&](uint32_t offset, uint8_t width, uint32_t value) {
        ++writeCount;
        for (uint8_t b = 0; b < width; ++b) {
            mockBar[offset + b] = static_cast<uint8_t>((value >> (b * 8u)) & 0xFFu);
        }
    };
    auto mockDelay = [&](uint32_t us) {
        recordedDelays.push_back(us);
    };

    std::vector<RegProxyBatchOp> badBatch = {
        make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x10000u, 0xDEADBEEFu),
        make_op(REGPROXY_BATCH_OP_DELAY_US, 0u, 0u, 50u),
        make_op(REGPROXY_BATCH_OP_WRITE, 4u, 0x100000u, 0x12345678u), /* OOB */
    };
    const ValidationStatus atomicStatus = regproxy::validate_batch_ops(
        PciChipFamily::RealtekRtw8852ce, barLen1M, badBatch.data(), badBatch.size()
    );
    EXPECT_EQ(atomicStatus, ValidationStatus::OutOfBounds);
    if (atomicStatus == ValidationStatus::Ok) {
        regproxy::execute_batch_ops(badBatch.data(), badBatch.size(), mockRead, mockWrite, mockDelay);
    }
    EXPECT_EQ(writeCount, 0u);
    EXPECT_EQ(recordedDelays.size(), 0u);
    EXPECT_EQ(mockRead(0x10000u, 4u), 0u);

    /* Full end-to-end execution across 8/16/32-bit READ, WRITE, MASK_WRITE, and DELAY_US */
    std::vector<RegProxyBatchOp> batch = {
        /* 32-bit WRITE + MASK_WRITE + READ at BB/RF offset 0x10000 */
        make_op(REGPROXY_BATCH_OP_WRITE,      4u, 0x10000u, 0x12345678u),
        make_op(REGPROXY_BATCH_OP_MASK_WRITE, 4u, 0x10000u, 0x00AB00CDu, 0x00FF000Fu),
        make_op(REGPROXY_BATCH_OP_READ,       4u, 0x10000u, 0u),
        make_op(REGPROXY_BATCH_OP_DELAY_US,   0u, 0u,       25u),

        /* 16-bit WRITE + MASK_WRITE + READ at high offset 0x20002 (must not disturb 0x20000) */
        make_op(REGPROXY_BATCH_OP_WRITE,      4u, 0x20000u, 0xCAFEBEEFu),
        make_op(REGPROXY_BATCH_OP_MASK_WRITE, 2u, 0x20002u, 0x005Au,     0x00FFu),
        make_op(REGPROXY_BATCH_OP_READ,       2u, 0x20002u, 0u),
        make_op(REGPROXY_BATCH_OP_READ,       4u, 0x20000u, 0u),
        make_op(REGPROXY_BATCH_OP_DELAY_US,   0u, 0u,       100u),

        /* 8-bit WRITE + MASK_WRITE + READ at top of 1 MiB BAR2 (0xFFFFF) */
        make_op(REGPROXY_BATCH_OP_WRITE,      1u, 0xFFFFFu, 0xA5u),
        make_op(REGPROXY_BATCH_OP_MASK_WRITE, 1u, 0xFFFFFu, 0xFFu,       0x0Fu),
        make_op(REGPROXY_BATCH_OP_READ,       1u, 0xFFFFFu, 0u),
    };

    EXPECT_EQ(regproxy::validate_batch_ops(PciChipFamily::RealtekRtw8852ce, barLen1M, batch.data(), batch.size()),
              ValidationStatus::Ok);
    regproxy::execute_batch_ops(batch.data(), batch.size(), mockRead, mockWrite, mockDelay);

    /* Verify READ results populated in-place in output batch */
    EXPECT_EQ(batch[2].value,  0x12AB567Du); /* (0x12345678 & ~0x00FF000F) | (0x00AB00CD & 0x00FF000F) */
    EXPECT_EQ(batch[6].value,  0xCA5Au);     /* (0xCAFE & ~0x00FF) | (0x005A & 0x00FF) */
    EXPECT_EQ(batch[7].value,  0xCA5ABEEFu); /* lower 16 bits 0xBEEF untouched */
    EXPECT_EQ(batch[11].value, 0xAFu);       /* (0xA5 & ~0x0F) | (0xFF & 0x0F) */

    /* Verify non-READ ops retain original values */
    EXPECT_EQ(batch[0].value, 0x12345678u);
    EXPECT_EQ(batch[3].value, 25u);
    EXPECT_EQ(batch[8].value, 100u);

    /* Verify recorded delays in exact order */
    EXPECT_EQ(recordedDelays.size(), 2u);
    EXPECT_EQ(recordedDelays[0], 25u);
    EXPECT_EQ(recordedDelays[1], 100u);
}

void test_dma_bounds_and_validation() {
    using regproxy::ValidationStatus;

    uint32_t effAlign = 0u;
    EXPECT_EQ(regproxy::validate_dma_alloc(4096u, 0u, effAlign), ValidationStatus::Ok);
    EXPECT_EQ(effAlign, REGPROXY_DEFAULT_DMA_ALIGNMENT);

    EXPECT_EQ(regproxy::validate_dma_alloc(REGPROXY_MAX_DMA_SIZE, 64u, effAlign), ValidationStatus::Ok);
    EXPECT_EQ(effAlign, 64u);

    EXPECT_EQ(regproxy::validate_dma_alloc(128u, 65536u, effAlign), ValidationStatus::Ok);
    EXPECT_EQ(effAlign, 65536u);

    /* Invalid sizes */
    EXPECT_EQ(regproxy::validate_dma_alloc(0u, 4096u, effAlign), ValidationStatus::InvalidSize);
    EXPECT_EQ(regproxy::validate_dma_alloc(REGPROXY_MAX_DMA_SIZE + 1u, 4096u, effAlign), ValidationStatus::InvalidSize);

    /* Invalid alignments */
    EXPECT_EQ(regproxy::validate_dma_alloc(4096u, 3u, effAlign), ValidationStatus::InvalidAlignment);
    EXPECT_EQ(regproxy::validate_dma_alloc(4096u, 4095u, effAlign), ValidationStatus::InvalidAlignment);
    EXPECT_EQ(regproxy::validate_dma_alloc(4096u, 131072u, effAlign), ValidationStatus::InvalidAlignment);

    /* DMA I/O bounds + overflow wrap-around protection */
    EXPECT_EQ(regproxy::validate_dma_io(4096u, 0u, 4096u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_dma_io(4096u, 4095u, 1u), ValidationStatus::Ok);
    EXPECT_EQ(regproxy::validate_dma_io(4096u, 0u, 0u), ValidationStatus::InvalidSize);
    EXPECT_EQ(regproxy::validate_dma_io(4096u, 4096u, 1u), ValidationStatus::OutOfBounds);
    EXPECT_EQ(regproxy::validate_dma_io(4096u, 4000u, 100u), ValidationStatus::OutOfBounds);
    EXPECT_EQ(regproxy::validate_dma_io(4096u, 0xFFFFFFF0u, 0x20u), ValidationStatus::OutOfBounds);
}

void test_dma_kill_switch_and_lifecycle() {
    using regproxy::ValidationStatus;

    /* Model a Realtek RTL8852CE adapter with a 64 KiB BAR */
    regproxy::DmaLifecycleModel model(regproxy::PciChipFamily::RealtekRtw8852ce, 0x10000u);

    /* Cannot allocate DMA before exclusive client opens handle */
    uint32_t handle = 0u;
    size_t idx      = 0u;
    EXPECT_EQ(model.alloc_slot(4096u, 4096u, 0x10000000ull, handle, idx), ValidationStatus::NoActiveClient);

    /* Single-client exclusivity */
    EXPECT_EQ(model.on_client_open(), ValidationStatus::Ok);
    EXPECT_EQ(model.on_client_open(), ValidationStatus::ClientAlreadyOpen);
    EXPECT_TRUE(model.client_open());

    /* Generation-tagged handle prevents stale-handle aliasing */
    uint32_t h1 = 0u;
    size_t idx1 = 0u;
    EXPECT_EQ(model.alloc_slot(4096u, 4096u, 0x20000000ull, h1, idx1), ValidationStatus::Ok);
    EXPECT_TRUE(h1 != 0u);
    EXPECT_EQ(model.free_slot(h1), ValidationStatus::Ok);
    EXPECT_EQ(model.free_slot(h1), ValidationStatus::InvalidHandle);

    uint32_t h2 = 0u;
    size_t idx2 = 0u;
    EXPECT_EQ(model.alloc_slot(4096u, 4096u, 0x20001000ull, h2, idx2), ValidationStatus::Ok);
    EXPECT_EQ(idx1, idx2);
    EXPECT_TRUE(h1 != h2);
    EXPECT_TRUE(model.find_slot(h1) == nullptr);
    EXPECT_TRUE(model.find_slot(h2) != nullptr);

    /* Exhaust all 64 slots; 65th must return PoolExhausted */
    for (uint32_t i = 1; i < REGPROXY_MAX_DMA_BUFFERS; ++i) {
        uint32_t hi = 0u;
        size_t idxi = 0u;
        EXPECT_EQ(model.alloc_slot(4096u, 0u, 0x30000000ull + (i * 0x1000ull), hi, idxi),
                  ValidationStatus::Ok);
    }
    EXPECT_EQ(model.active_dma_count(), REGPROXY_MAX_DMA_BUFFERS);
    EXPECT_EQ(model.alloc_slot(4096u, 0u, 0x40000000ull, handle, idx), ValidationStatus::PoolExhausted);

    /* Simulate RTL8852CE (PCIe V1) with live TX/RX HCI DMA enabled, then client crash (EvtFileClose) */
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_HAXI_INIT_CFG1, 0x1000u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::B_AX_TXHCI_EN_V1,    0x00000080u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::B_AX_RXHCI_EN_V1,    0x00008000u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::B_AX_STOP_AXI_MST,   0x00020000u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_HAXI_DMA_STOP1, 0x1010u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_HAXI_DMA_STOP2, 0x11C0u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_HAXI_HIMR00,    0x10B0u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_HAXI_HISR00,    0x10B4u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_HAXI_HIMR10,    0x11E0u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_HAXI_HISR10,    0x11E4u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_PCIE_HIMR00_V1, 0x30B0u);
    EXPECT_EQ(regproxy::rtw8852ce_regs::R_AX_PCIE_HISR00_V1, 0x30B4u);

    std::unordered_map<uint32_t, uint32_t> regs;
    regs[regproxy::rtw8852ce_regs::R_AX_PCIE_HIMR00_V1] = 0xFFFFFFFFu;
    regs[regproxy::rtw8852ce_regs::R_AX_HAXI_HIMR00]    = 0xFFFFFFFFu;
    regs[regproxy::rtw8852ce_regs::R_AX_HAXI_HIMR10]    = 0xFFFFFFFFu;
    /* BIT(7) TXHCI_EN_V1 | BIT(15) RXHCI_EN_V1 | unrelated lower bits 0x0055 */
    regs[regproxy::rtw8852ce_regs::R_AX_HAXI_INIT_CFG1] = 0x000080D5u;

    bool any_buffer_freed    = false;
    bool mmio_after_free_bug = false;
    bool saw_flush_read      = false;
    size_t mmio_writes       = 0u;
    std::vector<uint32_t> freed_handles;

    const size_t freed = model.execute_kill_switch(
        /* close_client = */ true,
        [&](uint32_t offset) -> uint32_t {
            if (any_buffer_freed) {
                mmio_after_free_bug = true;
            }
            if (offset == regproxy::rtw8852ce_regs::R_AX_HAXI_INIT_CFG1 && mmio_writes >= 8u) {
                saw_flush_read = true;
            }
            return regs[offset];
        },
        [&](uint32_t offset, uint32_t val) {
            if (any_buffer_freed) {
                mmio_after_free_bug = true;
            }
            regs[offset] = val;
            ++mmio_writes;
        },
        [&](size_t /*slot_idx*/, uint32_t freed_handle) {
            any_buffer_freed = true;
            freed_handles.push_back(freed_handle);
        }
    );

    /* Verify strict kill-switch ordering & hardware state */
    EXPECT_TRUE(!mmio_after_free_bug);
    EXPECT_TRUE(saw_flush_read);
    EXPECT_EQ(freed, REGPROXY_MAX_DMA_BUFFERS);
    EXPECT_EQ(freed_handles.size(), REGPROXY_MAX_DMA_BUFFERS);
    EXPECT_EQ(model.active_dma_count(), 0u);
    EXPECT_TRUE(!model.dma_armed());
    EXPECT_TRUE(!model.client_open());
    EXPECT_EQ(model.kill_switch_invocations(), 1u);

    /* Verify RTL8852CE V1 DMA registers are stopped & interrupts masked/cleared */
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_PCIE_HIMR00_V1], 0x00000000u);
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_HAXI_HIMR00],    0x00000000u);
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_HAXI_HIMR10],    0x00000000u);
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_HAXI_DMA_STOP1], regproxy::rtw8852ce_regs::B_AX_DMA_STOP1_ALL);
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_HAXI_DMA_STOP2], regproxy::rtw8852ce_regs::B_AX_DMA_STOP2_ALL);
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_HAXI_INIT_CFG1], 0x00000055u); /* BIT(7)|BIT(15) cleared, 0x55 preserved */
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_PCIE_HISR00_V1], 0xFFFFFFFFu);
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_HAXI_HISR00],    0xFFFFFFFFu);
    EXPECT_EQ(regs[regproxy::rtw8852ce_regs::R_AX_HAXI_HISR10],    0xFFFFFFFFu);

    /* After crash recovery, a new radio daemon process can cleanly re-open */
    EXPECT_EQ(model.on_client_open(), ValidationStatus::Ok);
    EXPECT_TRUE(model.client_open());

    /* Verify RTL8852BE (AX-MAC V0) full kill-switch MMIO sequence & ordering */
    {
        EXPECT_EQ(regproxy::rtw8852be_regs::R_AX_PCIE_INIT_CFG1, 0x1000u);
        EXPECT_EQ(regproxy::rtw8852be_regs::B_AX_TXHCI_EN,       0x00000800u);
        EXPECT_EQ(regproxy::rtw8852be_regs::B_AX_RXHCI_EN,       0x00002000u);
        EXPECT_EQ(regproxy::rtw8852be_regs::R_AX_PCIE_DMA_STOP1, 0x1010u);
        EXPECT_EQ(regproxy::rtw8852be_regs::R_AX_PCIE_HIMR00,    0x10B0u);
        EXPECT_EQ(regproxy::rtw8852be_regs::R_AX_PCIE_HISR00,    0x10B4u);
        EXPECT_EQ(regproxy::rtw8852be_regs::R_AX_PCIE_HIMR10,    0x13B0u);
        EXPECT_EQ(regproxy::rtw8852be_regs::R_AX_PCIE_HISR10,    0x13B4u);

        regproxy::DmaLifecycleModel bModel(regproxy::PciChipFamily::RealtekRtw8852be, 0x10000u);
        EXPECT_EQ(bModel.on_client_open(), ValidationStatus::Ok);
        uint32_t bh = 0u;
        size_t bidx = 0u;
        EXPECT_EQ(bModel.alloc_slot(4096u, 4096u, 0x50000000ull, bh, bidx), ValidationStatus::Ok);

        std::unordered_map<uint32_t, uint32_t> bRegs;
        bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_HIMR00]    = 0xFFFFFFFFu;
        bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_HIMR10]    = 0xFFFFFFFFu;
        /* BIT(11) TXHCI_EN | BIT(13) RXHCI_EN | unrelated bits 0x0055 */
        bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_INIT_CFG1] = 0x00002855u;

        bool bFreed = false;
        bool bMmioAfterFree = false;
        bool bFlushRead = false;
        size_t bWrites = 0u;

        const size_t freedCount = bModel.execute_kill_switch(
            /* close_client = */ true,
            [&](uint32_t offset) -> uint32_t {
                if (bFreed) bMmioAfterFree = true;
                if (offset == regproxy::rtw8852be_regs::R_AX_PCIE_INIT_CFG1 && bWrites >= 6u) {
                    bFlushRead = true;
                }
                return bRegs[offset];
            },
            [&](uint32_t offset, uint32_t val) {
                if (bFreed) bMmioAfterFree = true;
                bRegs[offset] = val;
                ++bWrites;
            },
            [&](size_t, uint32_t) { bFreed = true; }
        );
        EXPECT_EQ(freedCount, 1u);
        EXPECT_TRUE(!bMmioAfterFree);
        EXPECT_TRUE(bFlushRead);
        EXPECT_EQ(bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_HIMR00],    0x00000000u);
        EXPECT_EQ(bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_HIMR10],    0x00000000u);
        EXPECT_EQ(bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_DMA_STOP1], regproxy::rtw8852be_regs::B_AX_DMA_STOP1_ALL);
        EXPECT_EQ(bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_INIT_CFG1], 0x00000055u);
        EXPECT_EQ(bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_HISR00],    0xFFFFFFFFu);
        EXPECT_EQ(bRegs[regproxy::rtw8852be_regs::R_AX_PCIE_HISR10],    0xFFFFFFFFu);
        EXPECT_TRUE(!bModel.client_open());
    }

    /* Verify RTL8922AE (BE-MAC HAXI) kill-switch AND idempotent D0Exit -> EvtFileCleanup double invocation */
    {
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_HAXI_INIT_CFG1,    0xB000u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::B_BE_TXDMA_EN,          0x00000010u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::B_BE_RXDMA_EN,          0x00000020u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::B_BE_STOP_AXI_MST,      0x00000080u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_HAXI_DMA_STOP1,    0xB010u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_HAXI_HIMR00,       0xB0B0u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_HAXI_HISR00,       0xB0B4u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_PCIE_HIMR0,        0x30B0u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_PCIE_HISR0,        0x30B4u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_PCIE_DMA_IMR_0_V1, 0x30B8u);
        EXPECT_EQ(regproxy::rtw8922ae_regs::R_BE_PCIE_DMA_ISR_0_V1, 0x30BCu);

        regproxy::DmaLifecycleModel beModel(regproxy::PciChipFamily::RealtekRtw8922ae, 0x10000u);
        EXPECT_EQ(beModel.on_client_open(), ValidationStatus::Ok);
        uint32_t beh1 = 0u, beh2 = 0u;
        size_t beIdx = 0u;
        EXPECT_EQ(beModel.alloc_slot(4096u, 4096u, 0x60000000ull, beh1, beIdx), ValidationStatus::Ok);
        EXPECT_EQ(beModel.alloc_slot(8192u, 4096u, 0x60010000ull, beh2, beIdx), ValidationStatus::Ok);

        std::unordered_map<uint32_t, uint32_t> beRegs;
        beRegs[regproxy::rtw8922ae_regs::R_BE_PCIE_HIMR0]        = 0xFFFFFFFFu;
        beRegs[regproxy::rtw8922ae_regs::R_BE_PCIE_DMA_IMR_0_V1] = 0xFFFFFFFFu;
        beRegs[regproxy::rtw8922ae_regs::R_BE_HAXI_HIMR00]       = 0xFFFFFFFFu;
        /* BIT(4) TXDMA_EN | BIT(5) RXDMA_EN | unrelated bits 0x000A */
        beRegs[regproxy::rtw8922ae_regs::R_BE_HAXI_INIT_CFG1]    = 0x0000003Au;

        bool beFreed = false;
        bool beMmioAfterFree = false;
        bool beFlushRead = false;
        size_t beWrites = 0u;

        /* Step 1: Simulate Windows S3/S0ix EvtDeviceD0Exit (close_client = false) */
        const size_t freedD0Exit = beModel.execute_kill_switch(
            /* close_client = */ false,
            [&](uint32_t offset) -> uint32_t {
                if (beFreed) beMmioAfterFree = true;
                if (offset == regproxy::rtw8922ae_regs::R_BE_HAXI_INIT_CFG1 && beWrites >= 8u) {
                    beFlushRead = true;
                }
                return beRegs[offset];
            },
            [&](uint32_t offset, uint32_t val) {
                if (beFreed) beMmioAfterFree = true;
                beRegs[offset] = val;
                ++beWrites;
            },
            [&](size_t, uint32_t) { beFreed = true; }
        );
        EXPECT_EQ(freedD0Exit, 2u);
        EXPECT_TRUE(!beMmioAfterFree);
        EXPECT_TRUE(beFlushRead);
        EXPECT_TRUE(beModel.client_open()); /* client handle stays open across D0Exit until Cleanup/Close */
        EXPECT_EQ(beModel.active_dma_count(), 0u);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_PCIE_HIMR0],        0x00000000u);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_PCIE_DMA_IMR_0_V1], 0x00000000u);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_HAXI_HIMR00],       0x00000000u);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_HAXI_DMA_STOP1],    regproxy::rtw8922ae_regs::B_BE_DMA_STOP1_ALL);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_HAXI_INIT_CFG1],    0x0000000Au);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_PCIE_HISR0],        0xFFFFFFFFu);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_PCIE_DMA_ISR_0_V1], 0xFFFFFFFFu);
        EXPECT_EQ(beRegs[regproxy::rtw8922ae_regs::R_BE_HAXI_HISR00],       0xFFFFFFFFu);

        /* Step 2: Follow-up EvtFileCleanup / EvtFileClose (close_client = true) is strictly idempotent */
        const size_t freedClose = beModel.execute_kill_switch(
            /* close_client = */ true,
            [&](uint32_t offset) -> uint32_t { return beRegs[offset]; },
            [&](uint32_t offset, uint32_t val) { beRegs[offset] = val; },
            [&](size_t, uint32_t) { EXPECT_TRUE(false); } /* zero slots left to free */
        );
        EXPECT_EQ(freedClose, 0u);
        EXPECT_TRUE(!beModel.client_open());
        EXPECT_EQ(beModel.kill_switch_invocations(), 2u);
    }

    /* Verify other chip families emit valid in-bounds sequences */
    regproxy::DmaKillSwitchOp ops[regproxy::MAX_KILL_SWITCH_OPS];
    EXPECT_TRUE(regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::RealtekRtw8852be, 0x10000u, ops, regproxy::MAX_KILL_SWITCH_OPS) == 7u);
    EXPECT_TRUE(regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::RealtekRtw8922ae, 0x10000u, ops, regproxy::MAX_KILL_SWITCH_OPS) == 9u);
    EXPECT_TRUE(regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::IntelIwl, 0x10000u, ops, regproxy::MAX_KILL_SWITCH_OPS) >= 5u);
    EXPECT_TRUE(regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::MediaTekMt79, 0x100000u, ops, regproxy::MAX_KILL_SWITCH_OPS) >= 3u);

    /* Tiny BAR never emits out-of-bounds MMIO operations */
    const size_t tinyCount = regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::RealtekRtw8852ce, 0x100u, ops, regproxy::MAX_KILL_SWITCH_OPS);
    EXPECT_EQ(tinyCount, 0u);

    /* Exclusive SYSTEM/Admin client is permitted to program DMA ring/config
     * registers for supported Realtek rtw89 chipsets (8852CE V1, 8852BE V0,
     * 8922AE BE). Intel/MediaTek retain their DMA deny-lists and Unknown fails closed. */
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8852ce, regproxy::rtw8852ce_regs::R_AX_HAXI_INIT_CFG1, 4u));
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8852ce, 0x11C0u, 4u));
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8852ce, 0x1230u, 4u));
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8852ce, 0x13FCu, 4u));
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8852ce, 0x0080u, 4u));
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8852be, regproxy::rtw8852be_regs::R_AX_PCIE_INIT_CFG1, 4u));
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8922ae, regproxy::rtw8922ae_regs::R_BE_HAXI_INIT_CFG1, 4u));
    EXPECT_TRUE(!regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtl8821ae, regproxy::rtl8821ae_regs::R_8821AE_PCIE_CTRL_REG, 4u));
    EXPECT_TRUE(regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::IntelIwl, 0x1800u, 4u));
    EXPECT_TRUE(regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::MediaTekMt79, regproxy::mtk_mt79_regs::MT_WFDMA0_GLO_CFG, 4u));
    EXPECT_TRUE(regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::Unknown, 0x0080u, 4u));

    /* Full RTL8821AE kill-switch sequence on a 16 KiB MMIO BAR (0x4000 bytes) */
    regproxy::DmaLifecycleModel rtl8821Model(regproxy::PciChipFamily::RealtekRtl8821ae, 0x4000u);
    EXPECT_EQ(rtl8821Model.on_client_open(), ValidationStatus::Ok);
    uint32_t h8821 = 0u;
    size_t idx8821 = 0u;
    EXPECT_EQ(rtl8821Model.alloc_slot(4096u, 4096u, 0x20000000ull, h8821, idx8821), ValidationStatus::Ok);

    std::unordered_map<uint32_t, uint32_t> regs8821;
    regs8821[regproxy::rtl8821ae_regs::R_8821AE_HIMR0]         = 0xFFFFFFFFu;
    regs8821[regproxy::rtl8821ae_regs::R_8821AE_HIMR1]         = 0xFFFFFFFFu;
    regs8821[regproxy::rtl8821ae_regs::R_8821AE_PCIE_CTRL_REG] = 0x22040000u; /* upper PCIe cfg preserved */
    regs8821[regproxy::rtl8821ae_regs::R_8821AE_CR]            = 0xABCD03FFu; /* upper 16-bit preserved */

    bool freed8821 = false;
    bool mmioAfterFree8821 = false;
    bool sawFlush8821 = false;
    size_t writes8821 = 0u;

    const size_t freedCount8821 = rtl8821Model.execute_kill_switch(
        /* close_client = */ true,
        [&](uint32_t offset) -> uint32_t {
            if (freed8821) {
                mmioAfterFree8821 = true;
            }
            if (offset == regproxy::rtl8821ae_regs::R_8821AE_CR && writes8821 >= 6u) {
                sawFlush8821 = true;
            }
            return regs8821[offset];
        },
        [&](uint32_t offset, uint32_t val) {
            if (freed8821) {
                mmioAfterFree8821 = true;
            }
            regs8821[offset] = val;
            ++writes8821;
        },
        [&](size_t /*slot_idx*/, uint32_t /*freed_handle*/) {
            freed8821 = true;
        }
    );
    EXPECT_TRUE(!mmioAfterFree8821);
    EXPECT_TRUE(sawFlush8821);
    EXPECT_EQ(freedCount8821, 1u);
    EXPECT_EQ(regs8821[regproxy::rtl8821ae_regs::R_8821AE_HIMR0],         0x00000000u);
    EXPECT_EQ(regs8821[regproxy::rtl8821ae_regs::R_8821AE_HIMR1],         0x00000000u);
    EXPECT_EQ(regs8821[regproxy::rtl8821ae_regs::R_8821AE_PCIE_CTRL_REG], 0x2204FF00u);
    EXPECT_EQ(regs8821[regproxy::rtl8821ae_regs::R_8821AE_CR],            0xABCD0000u);
    EXPECT_EQ(regs8821[regproxy::rtl8821ae_regs::R_8821AE_HISR0],         0xFFFFFFFFu);
    EXPECT_EQ(regs8821[regproxy::rtl8821ae_regs::R_8821AE_HISR1],         0xFFFFFFFFu);

    /* Surprise-removal 0xFFFFFFFF ISR sanitizer & partial-mask IRQ splitting */
    EXPECT_EQ(regproxy::sanitize_hw_isr32(0xFFFFFFFFu), 0u);
    EXPECT_EQ(regproxy::sanitize_hw_isr32(0x00000000u), 0u);
    EXPECT_EQ(regproxy::sanitize_hw_isr32(0x00000003u), 0x00000003u);

    uint32_t matched = 0u, unmatched = 0u;
    regproxy::split_irq_mask(0x0000000Du, 0x00000005u, matched, unmatched);
    EXPECT_EQ(matched,   0x00000005u);
    EXPECT_EQ(unmatched, 0x00000008u);
    regproxy::split_irq_mask(0x0000000Du, 0u, matched, unmatched);
    EXPECT_EQ(matched,   0x0000000Du);
    EXPECT_EQ(unmatched, 0u);
}

} /* namespace */

int main() {
    test_guid_and_ioctls();
    test_struct_layouts();
    test_pci_id_parsing_and_classification();
    test_bar_bounds_and_alignment();
    test_batch_validation_and_execution();
    test_dma_bounds_and_validation();
    test_dma_kill_switch_and_lifecycle();

    std::printf("regproxy_abi_test: ALL %d assertions PASSED.\n", g_checks_passed);
    return 0;
}
