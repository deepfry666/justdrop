/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Portable C++17 unit test verifying:
 *   1. Exact ABI contract parity (GUID, 9 IOCTLs, 8 struct sizes & field offsets)
 *   2. PCIe Hardware ID parsing & chipset classification (RTL8852CE primary)
 *   3. Strict BAR MMIO alignment & overflow-safe bounds checks
 *   4. DMA pool allocation, handle generation anti-aliasing, & I/O bounds checks
 *   5. Mandatory EvtFileClose hardware DMA kill-switch ordering & MMIO sequence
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

    EXPECT_EQ(REGPROXY_ABI_VERSION, 1u);
    EXPECT_EQ(REGPROXY_MAX_DMA_BUFFERS, 64u);
    EXPECT_EQ(REGPROXY_MAX_DMA_SIZE, 4u * 1024u * 1024u);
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

    /* Short form without SUBSYS/REV */
    EXPECT_TRUE(regproxy::parse_pci_hardware_id("PCI\\VEN_10EC&DEV_8922", id));
    EXPECT_EQ(regproxy::classify_pci_chip(id.vendor_id, id.device_id),
              regproxy::PciChipFamily::RealtekRtw8922ae);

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

    /* Verify other chip families emit valid in-bounds sequences */
    regproxy::DmaKillSwitchOp ops[regproxy::MAX_KILL_SWITCH_OPS];
    EXPECT_TRUE(regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::RealtekRtw8922ae, 0x10000u, ops, regproxy::MAX_KILL_SWITCH_OPS) >= 7u);
    EXPECT_TRUE(regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::IntelIwl, 0x10000u, ops, regproxy::MAX_KILL_SWITCH_OPS) >= 5u);
    EXPECT_TRUE(regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::MediaTekMt79, 0x100000u, ops, regproxy::MAX_KILL_SWITCH_OPS) >= 3u);

    /* Tiny BAR never emits out-of-bounds MMIO operations */
    const size_t tinyCount = regproxy::build_dma_kill_switch_ops(
        regproxy::PciChipFamily::RealtekRtw8852ce, 0x100u, ops, regproxy::MAX_KILL_SWITCH_OPS);
    EXPECT_EQ(tinyCount, 0u);

    /* RTL8852CE V1 exclusive SYSTEM/Admin client is permitted to program V1 DMA
     * ring/config registers (`0x1000`, `0x1100..0x13FF`); unknown chip families
     * remain fail-closed and non-8852CE families retain their deny-lists. */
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
    EXPECT_TRUE(regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::RealtekRtw8922ae, regproxy::rtw8922ae_regs::R_BE_PCIE_INIT_CFG1, 4u));
    EXPECT_TRUE(regproxy::is_usermode_write_denied(
        regproxy::PciChipFamily::Unknown, 0x0080u, 4u));
}

} /* namespace */

int main() {
    test_guid_and_ioctls();
    test_struct_layouts();
    test_pci_id_parsing_and_classification();
    test_bar_bounds_and_alignment();
    test_dma_bounds_and_validation();
    test_dma_kill_switch_and_lifecycle();

    std::printf("regproxy_abi_test: ALL %d assertions PASSED.\n", g_checks_passed);
    return 0;
}
