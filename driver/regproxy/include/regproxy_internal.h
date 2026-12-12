/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Modeled on the MIT-licensed UMDF 2 PCIe register/DMA proxy architecture of
 * raph559/winawdl (https://github.com/raph559/winawdl).
 *
 * Internal UMDF 2 device context, SDDL security policy, and module declarations.
 */

#ifndef JUSTDROP_REGPROXY_INTERNAL_H
#define JUSTDROP_REGPROXY_INTERNAL_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef WIN32_NO_STATUS
#define WIN32_NO_STATUS
#endif

#ifdef _MSC_VER
#pragma warning(push, 3)
#endif
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <wdf.h>
#ifdef _MSC_VER
#pragma warning(pop)
#endif

#include "regproxy_ioctl.h"
#include "regproxy_core.h"

/* -------------------------------------------------------------------------
 * Strict SDDL Device Security Policy
 *
 * D:P                - Protected DACL (blocks inherited permissive ACEs)
 * (A;;GA;;;SY)       - Allow Generic All to NT AUTHORITY\SYSTEM
 * (A;;GA;;;BA)       - Allow Generic All to BUILTIN\Administrators
 *
 * Unprivileged local users have ZERO access to raw PCIe BAR MMIO or DMA.
 * ------------------------------------------------------------------------- */
#define REGPROXY_DEVICE_SDDL_WSTR L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

/* -------------------------------------------------------------------------
 * Mapped PCIe BAR Descriptor
 * ------------------------------------------------------------------------- */
typedef struct _REGPROXY_BAR_MAPPING {
    PVOID            MappedAddress;
    PHYSICAL_ADDRESS PhysicalAddress;
    UINT64           Length;
    BOOLEAN          IsMapped;
} REGPROXY_BAR_MAPPING;

/* -------------------------------------------------------------------------
 * Active Common-Buffer DMA Pool Slot
 *
 * NOTE (Issue #6): UMDF 2.x does NOT expose WdfDmaEnabler / WdfCommonBuffer
 * APIs (those exist only in KMDF). Guard KMDF-only DMA handles behind
 * `REGPROXY_KMDF_DMA` so this driver compiles cleanly under WDK UMDF 2.
 * ------------------------------------------------------------------------- */
typedef struct _REGPROXY_DMA_SLOT {
#if defined(REGPROXY_KMDF_DMA) && !defined(UMDF_VERSION_MAJOR)
    WDFCOMMONBUFFER  CommonBuffer;
#endif
    PVOID            VirtualAddress;
    PHYSICAL_ADDRESS LogicalAddress;
    UINT32           Size;
    UINT32           Alignment;
    UINT32           Handle;
    BOOLEAN          InUse;
} REGPROXY_DMA_SLOT;

/* -------------------------------------------------------------------------
 * UMDF 2 Device Extension / Context
 * ------------------------------------------------------------------------- */
typedef struct _REGPROXY_DEVICE_CONTEXT {
    WDFDEVICE            Device;
    WDFQUEUE             DefaultQueue;
    WDFQUEUE             IrqWaitQueue;
    WDFTIMER             IrqWaitTimer;
    WDFWAITLOCK          StateLock;
#if defined(REGPROXY_KMDF_DMA) && !defined(UMDF_VERSION_MAJOR)
    WDFDMAENABLER        DmaEnabler;
#endif
    WDFINTERRUPT         Interrupt;

    /* PCIe Identity & Hardware Family */
    regproxy::PciIdentity   PciId;
    regproxy::PciChipFamily ChipFamily;

    /* Mapped MMIO BARs */
    REGPROXY_BAR_MAPPING Bars[REGPROXY_MAX_BAR_COUNT];
    UINT8                PrimaryBarIndex;
    BOOLEAN              HardwarePrepared;
    BOOLEAN              DmaCapable;
    BOOLEAN              Dma64Bit;
    BOOLEAN              IrqSupported;

    /* Single-Client Exclusive Ownership */
    BOOLEAN              ClientOpen;
    WDFFILEOBJECT        ActiveFile;

    /* Common-Buffer DMA Pool */
    REGPROXY_DMA_SLOT    DmaSlots[REGPROXY_MAX_DMA_BUFFERS];
    UINT32               NextGeneration;
    UINT32               ActiveDmaCount;

    /* Interrupt Latch, Wait Mask & Monotonic Clock */
    volatile LONG        PendingIrqMask;
    UINT32               ActiveIrqWaitMask;
    UINT64               IrqWaitDeadlineUs;
    UINT64               LastIrqTimestampUs;
    LARGE_INTEGER        QpcFrequency;

    /* Hardware DMA Kill-Switch Telemetry */
    UINT64               KillSwitchCount;
} REGPROXY_DEVICE_CONTEXT, *PREGPROXY_DEVICE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(REGPROXY_DEVICE_CONTEXT, RegProxyGetDeviceContext)

/* -------------------------------------------------------------------------
 * Driver / Device / Queue / DMA Callbacks & Internal Helpers
 * ------------------------------------------------------------------------- */

/* src/device.cpp */
EVT_WDF_DRIVER_DEVICE_ADD          RegProxyEvtDeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE    RegProxyEvtDevicePrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE    RegProxyEvtDeviceReleaseHardware;
EVT_WDF_DEVICE_D0_ENTRY            RegProxyEvtDeviceD0Entry;
EVT_WDF_DEVICE_D0_EXIT             RegProxyEvtDeviceD0Exit;
EVT_WDF_DEVICE_FILE_CREATE         RegProxyEvtFileCreate;
EVT_WDF_FILE_CLEANUP               RegProxyEvtFileCleanup;
EVT_WDF_FILE_CLOSE                 RegProxyEvtFileClose;
EVT_WDF_INTERRUPT_ISR              RegProxyEvtInterruptIsr;
EVT_WDF_INTERRUPT_WORKITEM         RegProxyEvtInterruptWorkItem;

UINT64 RegProxyQueryTimestampUs(_In_ const REGPROXY_DEVICE_CONTEXT* ctx);

/* src/queue.cpp */
#define REGPROXY_MAX_CANCELLED_IRQ_REQS 8u
typedef struct _REGPROXY_CANCELLED_IRQ_LIST {
    WDFREQUEST Requests[REGPROXY_MAX_CANCELLED_IRQ_REQS];
    UINT32     Count;
} REGPROXY_CANCELLED_IRQ_LIST;

NTSTATUS RegProxyQueueInitialize(_In_ PREGPROXY_DEVICE_CONTEXT ctx);
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL RegProxyEvtIoDeviceControl;
VOID RegProxyDequeuePendingIrqRequestsLocked(
    _In_  PREGPROXY_DEVICE_CONTEXT     ctx,
    _Out_ REGPROXY_CANCELLED_IRQ_LIST* outList
);
VOID RegProxyCompleteCancelledIrqRequests(
    _In_ PREGPROXY_DEVICE_CONTEXT           ctx,
    _In_ const REGPROXY_CANCELLED_IRQ_LIST* list,
    _In_ UINT32                             statusCode
);
VOID RegProxySignalIrqWaiters(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ UINT32 isrValue,
    _In_ UINT64 timestampUs
);

/* src/dma.cpp */
NTSTATUS RegProxyDmaInitialize(_In_ PREGPROXY_DEVICE_CONTEXT ctx);
VOID     RegProxyDmaShutdown(_In_ PREGPROXY_DEVICE_CONTEXT ctx);

NTSTATUS RegProxyDmaAlloc(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  const RegProxyDmaAllocReq* req,
    _Out_ RegProxyDmaAllocResp* resp
);
NTSTATUS RegProxyDmaFree(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ UINT32 handle
);
NTSTATUS RegProxyDmaRead(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ const RegProxyDmaIoHeader* hdr,
    _Out_writes_bytes_(outLen) PVOID outBuf,
    _In_ SIZE_T outLen,
    _Out_ SIZE_T* bytesWritten
);
NTSTATUS RegProxyDmaWrite(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ const RegProxyDmaIoHeader* hdr,
    _In_reads_bytes_(payloadLen) const VOID* payload,
    _In_ SIZE_T payloadLen
);

/**
 * Mandatory hardware DMA kill-switch:
 *   1. Stops PCIe hardware DMA engines and masks interrupts on the mapped BAR.
 *   2. Posts a flush read and drains in-flight bus-master transactions.
 *   3. Zeroes and frees all WDF common buffers in the DMA pool.
 *
 * Caller MUST hold ctx->StateLock.
 */
VOID RegProxyExecuteDmaKillSwitchLocked(_In_ PREGPROXY_DEVICE_CONTEXT ctx);

/* Helper mapping ValidationStatus -> NTSTATUS */
inline NTSTATUS RegProxyValidationToNtStatus(regproxy::ValidationStatus status) noexcept {
    switch (status) {
    case regproxy::ValidationStatus::Ok:
        return STATUS_SUCCESS;
    case regproxy::ValidationStatus::PoolExhausted:
        return STATUS_INSUFFICIENT_RESOURCES;
    case regproxy::ValidationStatus::ClientAlreadyOpen:
        return STATUS_SHARING_VIOLATION;
    case regproxy::ValidationStatus::NoActiveClient:
    case regproxy::ValidationStatus::AccessDenied:
        return STATUS_ACCESS_DENIED;
    case regproxy::ValidationStatus::InvalidHandle:
        return STATUS_INVALID_HANDLE;
    case regproxy::ValidationStatus::InvalidBarIndex:
    case regproxy::ValidationStatus::InvalidWidth:
    case regproxy::ValidationStatus::UnalignedOffset:
    case regproxy::ValidationStatus::OutOfBounds:
    case regproxy::ValidationStatus::InvalidSize:
    case regproxy::ValidationStatus::InvalidAlignment:
    case regproxy::ValidationStatus::InvalidBatchOp:
    case regproxy::ValidationStatus::InvalidReserved:
    case regproxy::ValidationStatus::InvalidMask:
    case regproxy::ValidationStatus::DelayOutOfRange:
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

#endif /* JUSTDROP_REGPROXY_INTERNAL_H */
