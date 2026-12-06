/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Modeled on the MIT-licensed UMDF 2 PCIe register/DMA proxy architecture of
 * raph559/winawdl (https://github.com/raph559/winawdl).
 *
 * Shared ABI contract between the JustDrop UMDF 2 PCIe Register & DMA Proxy
 * Driver (`driver/regproxy`) and user-mode PCIe radio backends
 * (`crates/justdrop-radio-pcie`). Any layout or constant change here MUST be
 * mirrored byte-for-byte in `crates/justdrop-radio-pcie/src/abi.rs`.
 */

#ifndef JUSTDROP_REGPROXY_IOCTL_H
#define JUSTDROP_REGPROXY_IOCTL_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#include <guiddef.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Compile-time assertion helper (portable C11 / C++11+)
 * ------------------------------------------------------------------------- */
#if defined(__cplusplus)
#define REGPROXY_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#define REGPROXY_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#else
#define REGPROXY_STATIC_ASSERT(cond, msg) \
    typedef char regproxy_static_assert_##__LINE__[(cond) ? 1 : -1]
#endif

/* -------------------------------------------------------------------------
 * Device Interface GUID
 * {8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}
 * ------------------------------------------------------------------------- */
#define REGPROXY_INTERFACE_GUID_STR   "{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}"
#define REGPROXY_INTERFACE_GUID_WSTR  L"{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}"

#define REGPROXY_GUID_DATA1 0x8B6E4A10u
#define REGPROXY_GUID_DATA2 0x3C7Du
#define REGPROXY_GUID_DATA3 0x4E5Fu
#define REGPROXY_GUID_DATA4_0 0x9Au
#define REGPROXY_GUID_DATA4_1 0x2Bu
#define REGPROXY_GUID_DATA4_2 0x1Cu
#define REGPROXY_GUID_DATA4_3 0x0Du
#define REGPROXY_GUID_DATA4_4 0x8Eu
#define REGPROXY_GUID_DATA4_5 0x7Fu
#define REGPROXY_GUID_DATA4_6 0x6Au
#define REGPROXY_GUID_DATA4_7 0x52u

#ifdef DEFINE_GUID
/* {8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52} */
DEFINE_GUID(
    GUID_DEVINTERFACE_JUSTDROP_REGPROXY,
    0x8b6e4a10, 0x3c7d, 0x4e5f,
    0x9a, 0x2b, 0x1c, 0x0d, 0x8e, 0x7f, 0x6a, 0x52
);
#else
typedef struct RegProxyGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
} RegProxyGuid;

static const RegProxyGuid GUID_DEVINTERFACE_JUSTDROP_REGPROXY = {
    REGPROXY_GUID_DATA1,
    REGPROXY_GUID_DATA2,
    REGPROXY_GUID_DATA3,
    {
        REGPROXY_GUID_DATA4_0, REGPROXY_GUID_DATA4_1,
        REGPROXY_GUID_DATA4_2, REGPROXY_GUID_DATA4_3,
        REGPROXY_GUID_DATA4_4, REGPROXY_GUID_DATA4_5,
        REGPROXY_GUID_DATA4_6, REGPROXY_GUID_DATA4_7
    }
};
#endif

/* -------------------------------------------------------------------------
 * IOCTL Control Code Definitions
 * ------------------------------------------------------------------------- */
#define FILE_DEVICE_JUSTDROP_REGPROXY 0x8000u
#define REGPROXY_METHOD_BUFFERED      0x0000u
#define REGPROXY_FILE_RW_ACCESS       0x0003u /* FILE_READ_DATA | FILE_WRITE_DATA */

#define REGPROXY_CTL_CODE(device_type, function, method, access) \
    ((((uint32_t)(device_type)) << 16) |                         \
     (((uint32_t)(access)) << 14) |                              \
     (((uint32_t)(function)) << 2) |                             \
     ((uint32_t)(method)))

#define IOCTL_REGPROXY_GET_DEVICE_INFO \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x800u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_READ_REG \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x801u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_WRITE_REG \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x802u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_ALLOC_DMA \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x803u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_FREE_DMA \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x804u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_READ_DMA \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x805u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_WRITE_DMA \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x806u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_RESET_DMA \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x807u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_WAIT_IRQ \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x808u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)
#define IOCTL_REGPROXY_BATCH_REG \
    REGPROXY_CTL_CODE(FILE_DEVICE_JUSTDROP_REGPROXY, 0x809u, REGPROXY_METHOD_BUFFERED, REGPROXY_FILE_RW_ACCESS)

REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_GET_DEVICE_INFO == 0x8000E000u, "IOCTL_REGPROXY_GET_DEVICE_INFO mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_READ_REG        == 0x8000E004u, "IOCTL_REGPROXY_READ_REG mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_WRITE_REG       == 0x8000E008u, "IOCTL_REGPROXY_WRITE_REG mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_ALLOC_DMA       == 0x8000E00Cu, "IOCTL_REGPROXY_ALLOC_DMA mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_FREE_DMA        == 0x8000E010u, "IOCTL_REGPROXY_FREE_DMA mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_READ_DMA        == 0x8000E014u, "IOCTL_REGPROXY_READ_DMA mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_WRITE_DMA       == 0x8000E018u, "IOCTL_REGPROXY_WRITE_DMA mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_RESET_DMA       == 0x8000E01Cu, "IOCTL_REGPROXY_RESET_DMA mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_WAIT_IRQ        == 0x8000E020u, "IOCTL_REGPROXY_WAIT_IRQ mismatch");
REGPROXY_STATIC_ASSERT(IOCTL_REGPROXY_BATCH_REG       == 0x8000E024u, "IOCTL_REGPROXY_BATCH_REG mismatch");

/* -------------------------------------------------------------------------
 * ABI Version, Bounds & Capability Flags
 * ------------------------------------------------------------------------- */
#define REGPROXY_ABI_VERSION           1u
#define REGPROXY_MAX_DMA_BUFFERS       64u
#define REGPROXY_MAX_DMA_SIZE          (4u * 1024u * 1024u) /* 4 MiB */
#define REGPROXY_DEFAULT_DMA_ALIGNMENT 4096u
#define REGPROXY_MAX_DMA_ALIGNMENT     65536u
#define REGPROXY_MAX_BAR_COUNT            6u
#define REGPROXY_MAX_WAIT_IRQ_MS          60000u
#define REGPROXY_MAX_BATCH_OPS            1024u
#define REGPROXY_MAX_BATCH_DELAY_US       5000u
#define REGPROXY_MAX_BATCH_TOTAL_DELAY_US 50000u

/* RegProxyDeviceInfo.flags bitmask */
#define REGPROXY_FLAG_BAR_MAPPED       (1u << 0)
#define REGPROXY_FLAG_DMA_CAPABLE      (1u << 1)
#define REGPROXY_FLAG_IRQ_SUPPORTED    (1u << 2)
#define REGPROXY_FLAG_DMA_KILLSWITCH   (1u << 3)
#define REGPROXY_FLAG_DMA_64BIT        (1u << 4)
#define REGPROXY_FLAG_BATCH_IOCTL      (1u << 5)

/* RegProxyBatchOp.op values */
#define REGPROXY_BATCH_OP_READ         0u
#define REGPROXY_BATCH_OP_WRITE        1u
#define REGPROXY_BATCH_OP_MASK_WRITE   2u
#define REGPROXY_BATCH_OP_DELAY_US     3u

/* RegProxyDmaAllocReq.flags bitmask */
#define REGPROXY_DMA_FLAG_NONE         0u
#define REGPROXY_DMA_FLAG_COHERENT     (1u << 0)
#define REGPROXY_DMA_FLAG_ZERO_INIT    (1u << 1)

/* RegProxyWaitIrqResp.status values */
#define REGPROXY_IRQ_STATUS_FIRED       0u
#define REGPROXY_IRQ_STATUS_TIMEOUT     1u
#define REGPROXY_IRQ_STATUS_CANCELLED   2u
#define REGPROXY_IRQ_STATUS_UNSUPPORTED 3u

/* -------------------------------------------------------------------------
 * Shared Wire Structs (explicit padding, natural alignment, exact sizes)
 * ------------------------------------------------------------------------- */

/**
 * IOCTL_REGPROXY_GET_DEVICE_INFO output buffer (32 bytes).
 */
typedef struct RegProxyDeviceInfo {
    uint32_t abi_version;         /* Must equal REGPROXY_ABI_VERSION (1) */
    uint16_t vendor_id;           /* PCI Vendor ID (e.g. 0x10EC) */
    uint16_t device_id;           /* PCI Device ID (e.g. 0xC852) */
    uint16_t subsystem_vendor_id; /* PCI Subsystem Vendor ID */
    uint16_t subsystem_device_id; /* PCI Subsystem Device ID */
    uint8_t  revision_id;         /* PCI Revision ID */
    uint8_t  bar_index;           /* Active primary MMIO BAR index (0..5) */
    uint16_t reserved;            /* Must be 0 */
    uint64_t bar_length;          /* Mapped MMIO BAR length in bytes */
    uint32_t flags;               /* REGPROXY_FLAG_* bitmask */
    uint32_t max_dma_buffers;     /* Maximum concurrent DMA slots (64) */
} RegProxyDeviceInfo;

/**
 * IOCTL_REGPROXY_READ_REG (in/out) & IOCTL_REGPROXY_WRITE_REG (in) buffer (16 bytes).
 */
typedef struct RegProxyRegAccess {
    uint32_t bar_index; /* Target BAR index (0..5) */
    uint32_t offset;    /* Byte offset within BAR (naturally aligned to width) */
    uint32_t width;     /* Access width in bytes: 1, 2, or 4 */
    uint32_t value;     /* Value to write (WRITE_REG) or read result (READ_REG) */
} RegProxyRegAccess;

/**
 * IOCTL_REGPROXY_ALLOC_DMA input buffer (16 bytes).
 */
typedef struct RegProxyDmaAllocReq {
    uint32_t size;      /* Allocation size in bytes (1 .. REGPROXY_MAX_DMA_SIZE) */
    uint32_t alignment; /* Power-of-two alignment in bytes (0 -> 4096) */
    uint32_t flags;     /* REGPROXY_DMA_FLAG_* bitmask */
    uint32_t reserved;  /* Must be 0 */
} RegProxyDmaAllocReq;

/**
 * IOCTL_REGPROXY_ALLOC_DMA output buffer (24 bytes).
 */
typedef struct RegProxyDmaAllocResp {
    uint32_t handle;      /* Opaque non-zero DMA buffer handle */
    uint32_t size;        /* Actual allocated size in bytes */
    uint64_t device_addr; /* Device-visible DMA logical/bus address */
    uint64_t reserved;    /* Must be 0 */
} RegProxyDmaAllocResp;

/**
 * IOCTL_REGPROXY_FREE_DMA input buffer (8 bytes).
 */
typedef struct RegProxyDmaFreeReq {
    uint32_t handle;   /* Handle returned by IOCTL_REGPROXY_ALLOC_DMA */
    uint32_t reserved; /* Must be 0 */
} RegProxyDmaFreeReq;

/**
 * Header for IOCTL_REGPROXY_READ_DMA / IOCTL_REGPROXY_WRITE_DMA (16 bytes).
 *
 * - WRITE_DMA input buffer: RegProxyDmaIoHeader immediately followed by
 *   `length` payload bytes (`in_len == sizeof(RegProxyDmaIoHeader) + length`).
 * - READ_DMA input buffer: RegProxyDmaIoHeader (`in_len == sizeof(RegProxyDmaIoHeader)`).
 *   Output buffer: `length` payload bytes (or header + payload if requested;
 *   see queue implementation).
 */
typedef struct RegProxyDmaIoHeader {
    uint32_t handle;   /* DMA buffer handle */
    uint32_t offset;   /* Byte offset within the DMA buffer */
    uint32_t length;   /* Byte length to transfer */
    uint32_t reserved; /* Must be 0 */
} RegProxyDmaIoHeader;

/**
 * IOCTL_REGPROXY_WAIT_IRQ input buffer (8 bytes).
 */
typedef struct RegProxyWaitIrqReq {
    uint32_t timeout_ms; /* Maximum wait time in ms (clamped to REGPROXY_MAX_WAIT_IRQ_MS) */
    uint32_t mask;       /* Optional hardware ISR bitmask filter (0 = any interrupt) */
} RegProxyWaitIrqReq;

/**
 * IOCTL_REGPROXY_WAIT_IRQ output buffer (16 bytes).
 */
typedef struct RegProxyWaitIrqResp {
    uint32_t status;       /* REGPROXY_IRQ_STATUS_* */
    uint32_t isr_value;    /* Hardware ISR snapshot if captured, else 0 */
    uint64_t timestamp_us; /* Monotonic QPC timestamp in microseconds */
} RegProxyWaitIrqResp;

/**
 * Element of IOCTL_REGPROXY_BATCH_REG input/output buffer (16 bytes).
 *
 * Input buffer:  N * sizeof(RegProxyBatchOp) where 1 <= N <= REGPROXY_MAX_BATCH_OPS (1024).
 * Output buffer: N * sizeof(RegProxyBatchOp); copies all ops back with READ results
 *                populated in each READ op's `value` field.
 *
 * Operates on the device's primary mapped MMIO BAR (`RegProxyDeviceInfo.bar_index`).
 * Every op is validated atomically before any MMIO access or delay executes.
 */
typedef struct RegProxyBatchOp {
    uint8_t  op;       /* REGPROXY_BATCH_OP_* (0=READ, 1=WRITE, 2=MASK_WRITE, 3=DELAY_US) */
    uint8_t  width;    /* 1, 2, or 4 for READ/WRITE/MASK_WRITE; ignored for DELAY_US */
    uint16_t reserved; /* Must be 0 */
    uint32_t offset;   /* Primary BAR byte offset for MMIO ops; ignored for DELAY_US */
    uint32_t value;    /* Write value / masked bits / delay us; READ writes result here */
    uint32_t mask;     /* Bitmask for MASK_WRITE; must be 0 otherwise */
} RegProxyBatchOp;

/* -------------------------------------------------------------------------
 * Strict Compile-Time ABI Layout Assertions
 * ------------------------------------------------------------------------- */
REGPROXY_STATIC_ASSERT(sizeof(RegProxyDeviceInfo)   == 32u, "RegProxyDeviceInfo must be 32 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyRegAccess)    == 16u, "RegProxyRegAccess must be 16 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyDmaAllocReq)  == 16u, "RegProxyDmaAllocReq must be 16 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyDmaAllocResp) == 24u, "RegProxyDmaAllocResp must be 24 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyDmaFreeReq)   == 8u,  "RegProxyDmaFreeReq must be 8 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyDmaIoHeader)  == 16u, "RegProxyDmaIoHeader must be 16 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyWaitIrqReq)   == 8u,  "RegProxyWaitIrqReq must be 8 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyWaitIrqResp)  == 16u, "RegProxyWaitIrqResp must be 16 bytes");
REGPROXY_STATIC_ASSERT(sizeof(RegProxyBatchOp)      == 16u, "RegProxyBatchOp must be 16 bytes");

/* Field offset assertions for RegProxyDeviceInfo */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, abi_version)         == 0u,  "abi_version offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, vendor_id)           == 4u,  "vendor_id offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, device_id)           == 6u,  "device_id offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, subsystem_vendor_id) == 8u,  "subsystem_vendor_id offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, subsystem_device_id) == 10u, "subsystem_device_id offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, revision_id)         == 12u, "revision_id offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, bar_index)           == 13u, "bar_index offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, reserved)            == 14u, "reserved offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, bar_length)          == 16u, "bar_length offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, flags)               == 24u, "flags offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDeviceInfo, max_dma_buffers)     == 28u, "max_dma_buffers offset");

/* Field offset assertions for RegProxyRegAccess */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyRegAccess, bar_index) == 0u,  "bar_index offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyRegAccess, offset)    == 4u,  "offset offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyRegAccess, width)     == 8u,  "width offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyRegAccess, value)     == 12u, "value offset");

/* Field offset assertions for RegProxyDmaAllocReq */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocReq, size)      == 0u,  "size offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocReq, alignment) == 4u,  "alignment offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocReq, flags)     == 8u,  "flags offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocReq, reserved)  == 12u, "reserved offset");

/* Field offset assertions for RegProxyDmaAllocResp */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocResp, handle)      == 0u,  "handle offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocResp, size)        == 4u,  "size offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocResp, device_addr) == 8u,  "device_addr offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaAllocResp, reserved)    == 16u, "reserved offset");

/* Field offset assertions for RegProxyDmaFreeReq */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaFreeReq, handle)   == 0u, "handle offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaFreeReq, reserved) == 4u, "reserved offset");

/* Field offset assertions for RegProxyDmaIoHeader */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaIoHeader, handle)   == 0u,  "handle offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaIoHeader, offset)   == 4u,  "offset offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaIoHeader, length)   == 8u,  "length offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyDmaIoHeader, reserved) == 12u, "reserved offset");

/* Field offset assertions for RegProxyWaitIrqReq */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyWaitIrqReq, timeout_ms) == 0u, "timeout_ms offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyWaitIrqReq, mask)       == 4u, "mask offset");

/* Field offset assertions for RegProxyWaitIrqResp */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyWaitIrqResp, status)       == 0u, "status offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyWaitIrqResp, isr_value)    == 4u, "isr_value offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyWaitIrqResp, timestamp_us) == 8u, "timestamp_us offset");

/* Field offset assertions for RegProxyBatchOp */
REGPROXY_STATIC_ASSERT(offsetof(RegProxyBatchOp, op)       == 0u,  "op offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyBatchOp, width)    == 1u,  "width offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyBatchOp, reserved) == 2u,  "reserved offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyBatchOp, offset)   == 4u,  "offset offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyBatchOp, value)    == 8u,  "value offset");
REGPROXY_STATIC_ASSERT(offsetof(RegProxyBatchOp, mask)     == 12u, "mask offset");

#ifdef __cplusplus
}
#endif

#endif /* JUSTDROP_REGPROXY_IOCTL_H */
