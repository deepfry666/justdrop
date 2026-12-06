/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Modeled on the MIT-licensed UMDF 2 PCIe register/DMA proxy architecture of
 * raph559/winawdl (https://github.com/raph559/winawdl).
 *
 * IOCTL dispatch queue (`IOCTL_REGPROXY_GET_DEVICE_INFO` .. `BATCH_REG`),
 * strict BAR bounds/alignment validation, batch MMIO execution, DMA pool
 * dispatch, and race-free manual IRQ wait queue with WDF timeout timer.
 */

#include "regproxy_internal.h"

static EVT_WDF_TIMER RegProxyEvtIrqTimerFunc;

/* -------------------------------------------------------------------------
 * Helpers: Complete a WAIT_IRQ Request
 * ------------------------------------------------------------------------- */
static VOID
RegProxyCompleteIrqRequest(
    _In_ WDFREQUEST Request,
    _In_ UINT32     statusCode,
    _In_ UINT32     isrValue,
    _In_ UINT64     timestampUs
)
{
    RegProxyWaitIrqResp* outResp = nullptr;
    SIZE_T outLen = 0;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(RegProxyWaitIrqResp),
        reinterpret_cast<PVOID*>(&outResp),
        &outLen
    );
    if (!NT_SUCCESS(status) || outResp == nullptr || outLen < sizeof(RegProxyWaitIrqResp)) {
        WdfRequestComplete(Request, STATUS_BUFFER_TOO_SMALL);
        return;
    }

    outResp->status       = statusCode;
    outResp->isr_value    = isrValue;
    outResp->timestamp_us = timestampUs;
    WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, sizeof(RegProxyWaitIrqResp));
}

/* -------------------------------------------------------------------------
 * Queue & IRQ Timer Initialization
 * ------------------------------------------------------------------------- */
NTSTATUS
RegProxyQueueInitialize(_In_ PREGPROXY_DEVICE_CONTEXT ctx)
{
    /* Parallel default queue so a parked WAIT_IRQ never blocks register/DMA IOCTLs. */
    WDF_IO_QUEUE_CONFIG defaultCfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&defaultCfg, WdfIoQueueDispatchParallel);
    defaultCfg.EvtIoDeviceControl = RegProxyEvtIoDeviceControl;

    NTSTATUS status = WdfIoQueueCreate(
        ctx->Device,
        &defaultCfg,
        WDF_NO_OBJECT_ATTRIBUTES,
        &ctx->DefaultQueue
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Manual queue holding at most one parked WAIT_IRQ request. */
    WDF_IO_QUEUE_CONFIG irqQueueCfg;
    WDF_IO_QUEUE_CONFIG_INIT(&irqQueueCfg, WdfIoQueueDispatchManual);

    status = WdfIoQueueCreate(
        ctx->Device,
        &irqQueueCfg,
        WDF_NO_OBJECT_ATTRIBUTES,
        &ctx->IrqWaitQueue
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Device-owned passive-level one-shot timer for WAIT_IRQ timeout. */
    WDF_TIMER_CONFIG timerCfg;
    WDF_TIMER_CONFIG_INIT(&timerCfg, RegProxyEvtIrqTimerFunc);
    timerCfg.AutomaticSerialization = FALSE;

    WDF_OBJECT_ATTRIBUTES timerAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&timerAttrs);
    timerAttrs.ParentObject   = ctx->Device;
    timerAttrs.ExecutionLevel = WdfExecutionLevelPassive;

    status = WdfTimerCreate(&timerCfg, &timerAttrs, &ctx->IrqWaitTimer);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    return STATUS_SUCCESS;
}

static VOID
RegProxyEvtIrqTimerFunc(_In_ WDFTIMER Timer)
{
    WDFDEVICE device = static_cast<WDFDEVICE>(WdfTimerGetParentObject(Timer));
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(device);

    WDFREQUEST req = WDF_NO_HANDLE;

    WdfWaitLockAcquire(ctx->StateLock, nullptr);
    NTSTATUS status = WdfIoQueueRetrieveNextRequest(ctx->IrqWaitQueue, &req);
    if (NT_SUCCESS(status)) {
        ctx->ActiveIrqWaitMask = 0u;
    }
    WdfWaitLockRelease(ctx->StateLock);

    if (NT_SUCCESS(status) && req != WDF_NO_HANDLE) {
        RegProxyCompleteIrqRequest(
            req,
            REGPROXY_IRQ_STATUS_TIMEOUT,
            0u,
            RegProxyQueryTimestampUs(ctx)
        );
    }
}

VOID
RegProxyCancelPendingIrqRequests(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ UINT32                   statusCode
)
{
    /* Caller MUST hold ctx->StateLock. */
    if (ctx->IrqWaitTimer != WDF_NO_HANDLE) {
        WdfTimerStop(ctx->IrqWaitTimer, FALSE);
    }
    ctx->ActiveIrqWaitMask = 0u;

    if (ctx->IrqWaitQueue == WDF_NO_HANDLE) {
        return;
    }

    WDFREQUEST req = WDF_NO_HANDLE;
    while (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(ctx->IrqWaitQueue, &req)) &&
           req != WDF_NO_HANDLE) {
        RegProxyCompleteIrqRequest(
            req,
            statusCode,
            0u,
            RegProxyQueryTimestampUs(ctx)
        );
        req = WDF_NO_HANDLE;
    }
}

VOID
RegProxySignalIrqWaiters(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ UINT32                   isrValue,
    _In_ UINT64                   timestampUs
)
{
    WDFREQUEST req = WDF_NO_HANDLE;

    WdfWaitLockAcquire(ctx->StateLock, nullptr);
    const UINT32 effectiveMask =
        (ctx->ActiveIrqWaitMask == 0u) ? 0xFFFFFFFFu : ctx->ActiveIrqWaitMask;
    if ((isrValue & effectiveMask) != 0u) {
        if (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(ctx->IrqWaitQueue, &req))) {
            if (ctx->IrqWaitTimer != WDF_NO_HANDLE) {
                WdfTimerStop(ctx->IrqWaitTimer, FALSE);
            }
            ctx->ActiveIrqWaitMask = 0u;
        } else {
            /* No active waiter; re-latch bits for the next WAIT_IRQ call. */
            InterlockedOr(&ctx->PendingIrqMask, static_cast<LONG>(isrValue));
        }
    } else {
        /* Interrupt does not match active waiter mask; preserve bits. */
        InterlockedOr(&ctx->PendingIrqMask, static_cast<LONG>(isrValue));
    }
    WdfWaitLockRelease(ctx->StateLock);

    if (req != WDF_NO_HANDLE) {
        RegProxyCompleteIrqRequest(req, REGPROXY_IRQ_STATUS_FIRED, isrValue, timestampUs);
    }
}

/* -------------------------------------------------------------------------
 * Individual IOCTL Handlers
 * ------------------------------------------------------------------------- */
static NTSTATUS
HandleGetDeviceInfo(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  WDFREQUEST               Request,
    _Out_ SIZE_T*                  bytesReturned
)
{
    *bytesReturned = 0u;

    RegProxyDeviceInfo* outInfo = nullptr;
    SIZE_T outLen = 0;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(RegProxyDeviceInfo),
        reinterpret_cast<PVOID*>(&outInfo),
        &outLen
    );
    if (!NT_SUCCESS(status) || outInfo == nullptr || outLen < sizeof(RegProxyDeviceInfo)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    const REGPROXY_BAR_MAPPING& primaryBar = ctx->Bars[ctx->PrimaryBarIndex];
    UINT32 flags = REGPROXY_FLAG_DMA_KILLSWITCH | REGPROXY_FLAG_BATCH_IOCTL;
    if (primaryBar.IsMapped) {
        flags |= REGPROXY_FLAG_BAR_MAPPED;
    }
    if (ctx->DmaCapable) {
        flags |= REGPROXY_FLAG_DMA_CAPABLE;
    }
    if (ctx->IrqSupported) {
        flags |= REGPROXY_FLAG_IRQ_SUPPORTED;
    }
    if (ctx->Dma64Bit) {
        flags |= REGPROXY_FLAG_DMA_64BIT;
    }

    RtlZeroMemory(outInfo, sizeof(*outInfo));
    outInfo->abi_version         = REGPROXY_ABI_VERSION;
    outInfo->vendor_id           = ctx->PciId.vendor_id;
    outInfo->device_id           = ctx->PciId.device_id;
    outInfo->subsystem_vendor_id = ctx->PciId.subsystem_vendor_id;
    outInfo->subsystem_device_id = ctx->PciId.subsystem_device_id;
    outInfo->revision_id         = ctx->PciId.revision_id;
    outInfo->bar_index           = ctx->PrimaryBarIndex;
    outInfo->reserved            = 0u;
    outInfo->bar_length          = primaryBar.IsMapped ? primaryBar.Length : 0u;
    outInfo->flags               = flags;
    outInfo->max_dma_buffers     = REGPROXY_MAX_DMA_BUFFERS;

    *bytesReturned = sizeof(RegProxyDeviceInfo);
    return STATUS_SUCCESS;
}

static NTSTATUS
HandleReadReg(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  WDFREQUEST               Request,
    _Out_ SIZE_T*                  bytesReturned
)
{
    *bytesReturned = 0u;

    RegProxyRegAccess* inPtr = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyRegAccess),
        reinterpret_cast<PVOID*>(&inPtr),
        &inLen
    );
    if (!NT_SUCCESS(status) || inPtr == nullptr || inLen < sizeof(RegProxyRegAccess)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    /* Copy request locally BEFORE retrieving/writing METHOD_BUFFERED output buffer. */
    RegProxyRegAccess req = *inPtr;

    RegProxyRegAccess* outPtr = nullptr;
    SIZE_T outLen = 0;
    status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(RegProxyRegAccess),
        reinterpret_cast<PVOID*>(&outPtr),
        &outLen
    );
    if (!NT_SUCCESS(status) || outPtr == nullptr || outLen < sizeof(RegProxyRegAccess)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if (req.bar_index >= REGPROXY_MAX_BAR_COUNT || !ctx->Bars[req.bar_index].IsMapped) {
        return STATUS_INVALID_PARAMETER;
    }
    const REGPROXY_BAR_MAPPING& bar = ctx->Bars[req.bar_index];

    const auto vs = regproxy::validate_reg_access(
        req.bar_index,
        req.bar_index,
        bar.Length,
        req.offset,
        req.width
    );
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    UINT8* addr = static_cast<UINT8*>(bar.MappedAddress) + req.offset;
    switch (req.width) {
    case 1u:
        req.value = static_cast<UINT32>(
            WDF_READ_REGISTER_UCHAR(ctx->Device, reinterpret_cast<PUCHAR>(addr))
        );
        break;
    case 2u:
        req.value = static_cast<UINT32>(
            WDF_READ_REGISTER_USHORT(ctx->Device, reinterpret_cast<PUSHORT>(addr))
        );
        break;
    case 4u:
        req.value = static_cast<UINT32>(
            WDF_READ_REGISTER_ULONG(ctx->Device, reinterpret_cast<PULONG>(addr))
        );
        break;
    default:
        return STATUS_INVALID_PARAMETER;
    }

    *outPtr        = req;
    *bytesReturned = sizeof(RegProxyRegAccess);
    return STATUS_SUCCESS;
}

static NTSTATUS
HandleWriteReg(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ WDFREQUEST               Request
)
{
    RegProxyRegAccess* inPtr = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyRegAccess),
        reinterpret_cast<PVOID*>(&inPtr),
        &inLen
    );
    if (!NT_SUCCESS(status) || inPtr == nullptr || inLen < sizeof(RegProxyRegAccess)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    const RegProxyRegAccess req = *inPtr;

    if (req.bar_index >= REGPROXY_MAX_BAR_COUNT || !ctx->Bars[req.bar_index].IsMapped) {
        return STATUS_INVALID_PARAMETER;
    }
    const REGPROXY_BAR_MAPPING& bar = ctx->Bars[req.bar_index];

    const auto vs = regproxy::validate_reg_access(
        req.bar_index,
        req.bar_index,
        bar.Length,
        req.offset,
        req.width
    );
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    /* Issue #7: Enforce per-chip DMA register write deny-list so user mode
     * cannot aim hardware DMA at arbitrary physical memory. */
    if (regproxy::is_usermode_write_denied(ctx->ChipFamily, req.offset, req.width)) {
        return STATUS_ACCESS_DENIED;
    }

    UINT8* addr = static_cast<UINT8*>(bar.MappedAddress) + req.offset;
    switch (req.width) {
    case 1u:
        WDF_WRITE_REGISTER_UCHAR(
            ctx->Device,
            reinterpret_cast<PUCHAR>(addr),
            static_cast<UCHAR>(req.value & 0xFFu)
        );
        break;
    case 2u:
        WDF_WRITE_REGISTER_USHORT(
            ctx->Device,
            reinterpret_cast<PUSHORT>(addr),
            static_cast<USHORT>(req.value & 0xFFFFu)
        );
        break;
    case 4u:
        WDF_WRITE_REGISTER_ULONG(
            ctx->Device,
            reinterpret_cast<PULONG>(addr),
            static_cast<ULONG>(req.value)
        );
        break;
    default:
        return STATUS_INVALID_PARAMETER;
    }

    return STATUS_SUCCESS;
}

static VOID
RegProxyDelayUs(
    _In_ const REGPROXY_DEVICE_CONTEXT* ctx,
    _In_ UINT32                         delayUs
)
{
    if (delayUs == 0u) {
        return;
    }
    if (ctx == nullptr || ctx->QpcFrequency.QuadPart <= 0) {
        Sleep((delayUs + 999u) / 1000u);
        return;
    }

    LARGE_INTEGER start{};
    QueryPerformanceCounter(&start);
    const LONGLONG freq = ctx->QpcFrequency.QuadPart;
    /* delayUs <= REGPROXY_MAX_BATCH_DELAY_US (5000), so delayUs * freq never overflows INT64. */
    const LONGLONG waitTicks =
        (static_cast<LONGLONG>(delayUs) * freq + 999999LL) / 1000000LL;
    const LONGLONG target = start.QuadPart + waitTicks;

    LARGE_INTEGER now{};
    for (;;) {
        QueryPerformanceCounter(&now);
        if (now.QuadPart >= target) {
            break;
        }
        YieldProcessor();
    }
}

static NTSTATUS
HandleBatchReg(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  WDFREQUEST               Request,
    _Out_ SIZE_T*                  bytesReturned
)
{
    *bytesReturned = 0u;

    if (ctx->PrimaryBarIndex >= REGPROXY_MAX_BAR_COUNT ||
        !ctx->Bars[ctx->PrimaryBarIndex].IsMapped ||
        ctx->Bars[ctx->PrimaryBarIndex].MappedAddress == nullptr) {
        return STATUS_DEVICE_NOT_READY;
    }
    const REGPROXY_BAR_MAPPING& bar = ctx->Bars[ctx->PrimaryBarIndex];

    PVOID inBuf = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyBatchOp),
        &inBuf,
        &inLen
    );
    if (!NT_SUCCESS(status) || inBuf == nullptr || inLen < sizeof(RegProxyBatchOp)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if ((inLen % sizeof(RegProxyBatchOp)) != 0u) {
        return STATUS_INVALID_PARAMETER;
    }

    const SIZE_T opCount = inLen / sizeof(RegProxyBatchOp);
    if (opCount == 0u || opCount > REGPROXY_MAX_BATCH_OPS) {
        return STATUS_INVALID_PARAMETER;
    }

    const SIZE_T requiredBytes = opCount * sizeof(RegProxyBatchOp);

    PVOID outBuf = nullptr;
    SIZE_T outLen = 0;
    status = WdfRequestRetrieveOutputBuffer(
        Request,
        requiredBytes,
        &outBuf,
        &outLen
    );
    if (!NT_SUCCESS(status) || outBuf == nullptr || outLen < requiredBytes) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    const RegProxyBatchOp* inOps = static_cast<const RegProxyBatchOp*>(inBuf);

    /* Atomic fail-closed validation of EVERY op BEFORE executing any op. */
    const auto vs = regproxy::validate_batch_ops(
        ctx->ChipFamily,
        bar.Length,
        inOps,
        opCount
    );
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    RegProxyBatchOp* outOps = static_cast<RegProxyBatchOp*>(outBuf);
    if (outOps != inOps) {
        RtlMoveMemory(outOps, inOps, requiredBytes);
    }

    UINT8* const barBase = static_cast<UINT8*>(bar.MappedAddress);

    auto mmioRead = [&](uint32_t offset, uint8_t width) -> uint32_t {
        UINT8* addr = barBase + offset;
        switch (width) {
        case 1u:
            return static_cast<uint32_t>(
                WDF_READ_REGISTER_UCHAR(ctx->Device, reinterpret_cast<PUCHAR>(addr))
            );
        case 2u:
            return static_cast<uint32_t>(
                WDF_READ_REGISTER_USHORT(ctx->Device, reinterpret_cast<PUSHORT>(addr))
            );
        case 4u:
            return static_cast<uint32_t>(
                WDF_READ_REGISTER_ULONG(ctx->Device, reinterpret_cast<PULONG>(addr))
            );
        default:
            return 0u;
        }
    };

    auto mmioWrite = [&](uint32_t offset, uint8_t width, uint32_t value) {
        UINT8* addr = barBase + offset;
        switch (width) {
        case 1u:
            WDF_WRITE_REGISTER_UCHAR(
                ctx->Device,
                reinterpret_cast<PUCHAR>(addr),
                static_cast<UCHAR>(value & 0xFFu)
            );
            break;
        case 2u:
            WDF_WRITE_REGISTER_USHORT(
                ctx->Device,
                reinterpret_cast<PUSHORT>(addr),
                static_cast<USHORT>(value & 0xFFFFu)
            );
            break;
        case 4u:
            WDF_WRITE_REGISTER_ULONG(
                ctx->Device,
                reinterpret_cast<PULONG>(addr),
                static_cast<ULONG>(value)
            );
            break;
        default:
            break;
        }
    };

    auto delayUs = [&](uint32_t us) {
        RegProxyDelayUs(ctx, us);
    };

    regproxy::execute_batch_ops(outOps, opCount, mmioRead, mmioWrite, delayUs);

    *bytesReturned = requiredBytes;
    return STATUS_SUCCESS;
}

static NTSTATUS
HandleAllocDma(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  WDFREQUEST               Request,
    _Out_ SIZE_T*                  bytesReturned
)
{
    *bytesReturned = 0u;

    RegProxyDmaAllocReq* inPtr = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyDmaAllocReq),
        reinterpret_cast<PVOID*>(&inPtr),
        &inLen
    );
    if (!NT_SUCCESS(status) || inPtr == nullptr || inLen < sizeof(RegProxyDmaAllocReq)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    const RegProxyDmaAllocReq req = *inPtr;

    RegProxyDmaAllocResp* outPtr = nullptr;
    SIZE_T outLen = 0;
    status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(RegProxyDmaAllocResp),
        reinterpret_cast<PVOID*>(&outPtr),
        &outLen
    );
    if (!NT_SUCCESS(status) || outPtr == nullptr || outLen < sizeof(RegProxyDmaAllocResp)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    RegProxyDmaAllocResp resp{};
    status = RegProxyDmaAlloc(ctx, &req, &resp);
    if (NT_SUCCESS(status)) {
        *outPtr        = resp;
        *bytesReturned = sizeof(RegProxyDmaAllocResp);
    }
    return status;
}

static NTSTATUS
HandleFreeDma(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ WDFREQUEST               Request
)
{
    RegProxyDmaFreeReq* inPtr = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyDmaFreeReq),
        reinterpret_cast<PVOID*>(&inPtr),
        &inLen
    );
    if (!NT_SUCCESS(status) || inPtr == nullptr || inLen < sizeof(RegProxyDmaFreeReq)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    return RegProxyDmaFree(ctx, inPtr->handle);
}

static NTSTATUS
HandleReadDma(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  WDFREQUEST               Request,
    _Out_ SIZE_T*                  bytesReturned
)
{
    *bytesReturned = 0u;

    RegProxyDmaIoHeader* inPtr = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyDmaIoHeader),
        reinterpret_cast<PVOID*>(&inPtr),
        &inLen
    );
    if (!NT_SUCCESS(status) || inPtr == nullptr || inLen < sizeof(RegProxyDmaIoHeader)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    /* Copy header locally before writing to the aliased METHOD_BUFFERED output buffer. */
    const RegProxyDmaIoHeader hdr = *inPtr;
    if (hdr.length == 0u || hdr.length > REGPROXY_MAX_DMA_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }

    PVOID outBuf = nullptr;
    SIZE_T outLen = 0;
    status = WdfRequestRetrieveOutputBuffer(Request, hdr.length, &outBuf, &outLen);
    if (!NT_SUCCESS(status) || outBuf == nullptr || outLen < hdr.length) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    return RegProxyDmaRead(ctx, &hdr, outBuf, outLen, bytesReturned);
}

static NTSTATUS
HandleWriteDma(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ WDFREQUEST               Request
)
{
    PVOID inBuf = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyDmaIoHeader),
        &inBuf,
        &inLen
    );
    if (!NT_SUCCESS(status) || inBuf == nullptr || inLen < sizeof(RegProxyDmaIoHeader)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    RegProxyDmaIoHeader hdr{};
    RtlCopyMemory(&hdr, inBuf, sizeof(hdr));
    if (hdr.length == 0u || hdr.length > REGPROXY_MAX_DMA_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }

    const SIZE_T payloadAvailable = inLen - sizeof(RegProxyDmaIoHeader);
    if (payloadAvailable < hdr.length) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    const UINT8* payload = static_cast<const UINT8*>(inBuf) + sizeof(RegProxyDmaIoHeader);
    return RegProxyDmaWrite(ctx, &hdr, payload, payloadAvailable);
}

static NTSTATUS
HandleWaitIrqLocked(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  WDFREQUEST               Request,
    _Out_ BOOLEAN*                 requestParked,
    _Out_ SIZE_T*                  bytesReturned
)
{
    *requestParked = FALSE;
    *bytesReturned = 0u;

    RegProxyWaitIrqReq* inPtr = nullptr;
    SIZE_T inLen = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(
        Request,
        sizeof(RegProxyWaitIrqReq),
        reinterpret_cast<PVOID*>(&inPtr),
        &inLen
    );
    if (!NT_SUCCESS(status) || inPtr == nullptr || inLen < sizeof(RegProxyWaitIrqReq)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    const RegProxyWaitIrqReq req = *inPtr;

    RegProxyWaitIrqResp* outPtr = nullptr;
    SIZE_T outLen = 0;
    status = WdfRequestRetrieveOutputBuffer(
        Request,
        sizeof(RegProxyWaitIrqResp),
        reinterpret_cast<PVOID*>(&outPtr),
        &outLen
    );
    if (!NT_SUCCESS(status) || outPtr == nullptr || outLen < sizeof(RegProxyWaitIrqResp)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if (!ctx->IrqSupported) {
        outPtr->status       = REGPROXY_IRQ_STATUS_UNSUPPORTED;
        outPtr->isr_value    = 0u;
        outPtr->timestamp_us = RegProxyQueryTimestampUs(ctx);
        *bytesReturned       = sizeof(RegProxyWaitIrqResp);
        return STATUS_SUCCESS;
    }

    const UINT32 effectiveMask = (req.mask == 0u) ? 0xFFFFFFFFu : req.mask;
    const UINT32 pending = static_cast<UINT32>(InterlockedAnd(
        &ctx->PendingIrqMask,
        static_cast<LONG>(~effectiveMask)
    ));
    if ((pending & effectiveMask) != 0u) {
        outPtr->status       = REGPROXY_IRQ_STATUS_FIRED;
        outPtr->isr_value    = (pending & effectiveMask);
        outPtr->timestamp_us = ctx->LastIrqTimestampUs != 0u
            ? ctx->LastIrqTimestampUs
            : RegProxyQueryTimestampUs(ctx);
        *bytesReturned       = sizeof(RegProxyWaitIrqResp);
        return STATUS_SUCCESS;
    }

    if (req.timeout_ms == 0u) {
        outPtr->status       = REGPROXY_IRQ_STATUS_TIMEOUT;
        outPtr->isr_value    = 0u;
        outPtr->timestamp_us = RegProxyQueryTimestampUs(ctx);
        *bytesReturned       = sizeof(RegProxyWaitIrqResp);
        return STATUS_SUCCESS;
    }

    ULONG queuedCount = 0;
    (void)WdfIoQueueGetState(ctx->IrqWaitQueue, &queuedCount, nullptr);
    if (queuedCount > 0u) {
        return STATUS_DEVICE_BUSY;
    }

    status = WdfRequestForwardToIoQueue(Request, ctx->IrqWaitQueue);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    const UINT32 clampedMs = (req.timeout_ms > REGPROXY_MAX_WAIT_IRQ_MS)
        ? REGPROXY_MAX_WAIT_IRQ_MS
        : req.timeout_ms;
    ctx->ActiveIrqWaitMask = req.mask;
    WdfTimerStart(ctx->IrqWaitTimer, WDF_REL_TIMEOUT_IN_MS(clampedMs));

    *requestParked = TRUE;
    return STATUS_PENDING;
}

/* -------------------------------------------------------------------------
 * Primary IOCTL Dispatcher
 * ------------------------------------------------------------------------- */
VOID
RegProxyEvtIoDeviceControl(
    _In_ WDFQUEUE   Queue,
    _In_ WDFREQUEST Request,
    _In_ SIZE_T     OutputBufferLength,
    _In_ SIZE_T     InputBufferLength,
    _In_ ULONG      IoControlCode
)
{
    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(InputBufferLength);

    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(device);

    NTSTATUS status      = STATUS_INVALID_DEVICE_REQUEST;
    SIZE_T bytesReturned = 0u;
    BOOLEAN parked       = FALSE;

    WdfWaitLockAcquire(ctx->StateLock, nullptr);

    if (!ctx->HardwarePrepared) {
        status = STATUS_DEVICE_NOT_READY;
    } else if (!ctx->ClientOpen || WdfRequestGetFileObject(Request) != ctx->ActiveFile) {
        status = STATUS_ACCESS_DENIED;
    } else {
        switch (IoControlCode) {
        case IOCTL_REGPROXY_GET_DEVICE_INFO:
            status = HandleGetDeviceInfo(ctx, Request, &bytesReturned);
            break;

        case IOCTL_REGPROXY_READ_REG:
            status = HandleReadReg(ctx, Request, &bytesReturned);
            break;

        case IOCTL_REGPROXY_WRITE_REG:
            status = HandleWriteReg(ctx, Request);
            break;

        case IOCTL_REGPROXY_ALLOC_DMA:
            status = HandleAllocDma(ctx, Request, &bytesReturned);
            break;

        case IOCTL_REGPROXY_FREE_DMA:
            status = HandleFreeDma(ctx, Request);
            break;

        case IOCTL_REGPROXY_READ_DMA:
            status = HandleReadDma(ctx, Request, &bytesReturned);
            break;

        case IOCTL_REGPROXY_WRITE_DMA:
            status = HandleWriteDma(ctx, Request);
            break;

        case IOCTL_REGPROXY_RESET_DMA:
            RegProxyCancelPendingIrqRequests(ctx, REGPROXY_IRQ_STATUS_CANCELLED);
            RegProxyExecuteDmaKillSwitchLocked(ctx);
            InterlockedExchange(&ctx->PendingIrqMask, 0);
            status = STATUS_SUCCESS;
            break;

        case IOCTL_REGPROXY_WAIT_IRQ:
            status = HandleWaitIrqLocked(ctx, Request, &parked, &bytesReturned);
            break;

        case IOCTL_REGPROXY_BATCH_REG:
            status = HandleBatchReg(ctx, Request, &bytesReturned);
            break;

        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
    }

    WdfWaitLockRelease(ctx->StateLock);

    if (!parked) {
        WdfRequestCompleteWithInformation(Request, status, bytesReturned);
    }
}
