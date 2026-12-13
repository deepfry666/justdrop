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
 * Helpers: Typed IOCTL Buffers, MMIO Width Dispatch, & WAIT_IRQ Completion
 * ------------------------------------------------------------------------- */
template <typename T>
static NTSTATUS
RetrieveInput(_In_ WDFREQUEST Request, _Out_ T** outPtr)
{
    PVOID raw = nullptr;
    SIZE_T len = 0;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, sizeof(T), &raw, &len);
    if (!NT_SUCCESS(status) || raw == nullptr || len < sizeof(T)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    *outPtr = static_cast<T*>(raw);
    return STATUS_SUCCESS;
}

template <typename T>
static NTSTATUS
RetrieveOutput(_In_ WDFREQUEST Request, _Out_ T** outPtr)
{
    PVOID raw = nullptr;
    SIZE_T len = 0;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(Request, sizeof(T), &raw, &len);
    if (!NT_SUCCESS(status) || raw == nullptr || len < sizeof(T)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    *outPtr = static_cast<T*>(raw);
    return STATUS_SUCCESS;
}

static uint32_t
RegProxyMmioRead(_In_ WDFDEVICE Device, _In_ UINT8* addr, _In_ uint8_t width)
{
    switch (width) {
    case 1u:
        return static_cast<uint32_t>(
            WDF_READ_REGISTER_UCHAR(Device, reinterpret_cast<PUCHAR>(addr)));
    case 2u:
        return static_cast<uint32_t>(
            WDF_READ_REGISTER_USHORT(Device, reinterpret_cast<PUSHORT>(addr)));
    case 4u:
        return static_cast<uint32_t>(
            WDF_READ_REGISTER_ULONG(Device, reinterpret_cast<PULONG>(addr)));
    default:
        return 0u;
    }
}

static void
RegProxyMmioWrite(_In_ WDFDEVICE Device, _In_ UINT8* addr, _In_ uint8_t width, _In_ uint32_t value)
{
    switch (width) {
    case 1u:
        WDF_WRITE_REGISTER_UCHAR(
            Device, reinterpret_cast<PUCHAR>(addr), static_cast<UCHAR>(value & 0xFFu));
        break;
    case 2u:
        WDF_WRITE_REGISTER_USHORT(
            Device, reinterpret_cast<PUSHORT>(addr), static_cast<USHORT>(value & 0xFFFFu));
        break;
    case 4u:
        WDF_WRITE_REGISTER_ULONG(
            Device, reinterpret_cast<PULONG>(addr), static_cast<ULONG>(value));
        break;
    default:
        break;
    }
}

static VOID
RegProxyCompleteIrqRequest(
    _In_ WDFREQUEST Request,
    _In_ UINT32     statusCode,
    _In_ UINT32     isrValue,
    _In_ UINT64     timestampUs
)
{
    RegProxyWaitIrqResp* outResp = nullptr;
    if (!NT_SUCCESS(RetrieveOutput(Request, &outResp))) {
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
    UINT64 nowUs   = 0u;

    WdfWaitLockAcquire(ctx->StateLock, nullptr);
    if (ctx->IrqWaitDeadlineUs != 0u) {
        nowUs = RegProxyQueryTimestampUs(ctx);
        if (nowUs < ctx->IrqWaitDeadlineUs) {
            /* Stale timer callback from an earlier WAIT_IRQ (or early OS coalescing): re-arm. */
            const UINT64 remainMs = (ctx->IrqWaitDeadlineUs - nowUs + 999ull) / 1000ull;
            WdfTimerStart(ctx->IrqWaitTimer, WDF_REL_TIMEOUT_IN_MS(remainMs));
        } else if (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(ctx->IrqWaitQueue, &req))) {
            ctx->ActiveIrqWaitMask = 0u;
            ctx->IrqWaitDeadlineUs = 0u;
        } else {
            ctx->ActiveIrqWaitMask = 0u;
            ctx->IrqWaitDeadlineUs = 0u;
        }
    }
    WdfWaitLockRelease(ctx->StateLock);

    if (req != WDF_NO_HANDLE) {
        RegProxyCompleteIrqRequest(req, REGPROXY_IRQ_STATUS_TIMEOUT, 0u, nowUs);
    }
}

VOID
RegProxyDequeuePendingIrqRequestsLocked(
    _In_  PREGPROXY_DEVICE_CONTEXT     ctx,
    _Out_ REGPROXY_CANCELLED_IRQ_LIST* outList
)
{
    /* Caller MUST hold ctx->StateLock and complete `outList` AFTER releasing it. */
    outList->Count = 0u;
    if (ctx->IrqWaitTimer != WDF_NO_HANDLE) {
        WdfTimerStop(ctx->IrqWaitTimer, FALSE);
    }
    ctx->ActiveIrqWaitMask = 0u;
    ctx->IrqWaitDeadlineUs = 0u;

    if (ctx->IrqWaitQueue == WDF_NO_HANDLE) {
        return;
    }

    WDFREQUEST req = WDF_NO_HANDLE;
    while (outList->Count < REGPROXY_MAX_CANCELLED_IRQ_REQS &&
           NT_SUCCESS(WdfIoQueueRetrieveNextRequest(ctx->IrqWaitQueue, &req)) &&
           req != WDF_NO_HANDLE) {
        outList->Requests[outList->Count++] = req;
        req = WDF_NO_HANDLE;
    }
}

VOID
RegProxyCompleteCancelledIrqRequests(
    _In_ PREGPROXY_DEVICE_CONTEXT           ctx,
    _In_ const REGPROXY_CANCELLED_IRQ_LIST* list,
    _In_ UINT32                             statusCode
)
{
    if (list->Count == 0u) {
        return;
    }
    const UINT64 nowUs = RegProxyQueryTimestampUs(ctx);
    for (UINT32 i = 0u; i < list->Count; ++i) {
        RegProxyCompleteIrqRequest(list->Requests[i], statusCode, 0u, nowUs);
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
    UINT32 matched = 0u;

    WdfWaitLockAcquire(ctx->StateLock, nullptr);
    UINT32 unmatched = 0u;
    regproxy::split_irq_mask(isrValue, ctx->ActiveIrqWaitMask, matched, unmatched);
    if (matched != 0u && NT_SUCCESS(WdfIoQueueRetrieveNextRequest(ctx->IrqWaitQueue, &req))) {
        if (ctx->IrqWaitTimer != WDF_NO_HANDLE) {
            WdfTimerStop(ctx->IrqWaitTimer, FALSE);
        }
        ctx->ActiveIrqWaitMask = 0u;
        ctx->IrqWaitDeadlineUs = 0u;
        if (unmatched != 0u) {
            InterlockedOr(&ctx->PendingIrqMask, static_cast<LONG>(unmatched));
        }
    } else {
        /* No matching active waiter; preserve all bits for the next WAIT_IRQ call. */
        InterlockedOr(&ctx->PendingIrqMask, static_cast<LONG>(isrValue));
    }
    WdfWaitLockRelease(ctx->StateLock);

    if (req != WDF_NO_HANDLE) {
        RegProxyCompleteIrqRequest(req, REGPROXY_IRQ_STATUS_FIRED, matched, timestampUs);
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
    NTSTATUS status = RetrieveOutput(Request, &outInfo);
    if (!NT_SUCCESS(status)) {
        return status;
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
    NTSTATUS status = RetrieveInput(Request, &inPtr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Copy request locally BEFORE retrieving/writing METHOD_BUFFERED output buffer. */
    RegProxyRegAccess req = *inPtr;

    RegProxyRegAccess* outPtr = nullptr;
    status = RetrieveOutput(Request, &outPtr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (req.bar_index >= REGPROXY_MAX_BAR_COUNT || !ctx->Bars[req.bar_index].IsMapped) {
        return STATUS_INVALID_PARAMETER;
    }
    const REGPROXY_BAR_MAPPING& bar = ctx->Bars[req.bar_index];

    const auto vs = regproxy::validate_reg_access(
        req.bar_index, req.bar_index, bar.Length, req.offset, req.width);
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    UINT8* addr = static_cast<UINT8*>(bar.MappedAddress) + req.offset;
    req.value   = RegProxyMmioRead(ctx->Device, addr, static_cast<uint8_t>(req.width));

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
    NTSTATUS status = RetrieveInput(Request, &inPtr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    const RegProxyRegAccess req = *inPtr;
    if (req.bar_index >= REGPROXY_MAX_BAR_COUNT || !ctx->Bars[req.bar_index].IsMapped) {
        return STATUS_INVALID_PARAMETER;
    }
    const REGPROXY_BAR_MAPPING& bar = ctx->Bars[req.bar_index];

    const auto vs = regproxy::validate_reg_access(
        req.bar_index, req.bar_index, bar.Length, req.offset, req.width);
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    /* Issue #7: Enforce per-chip DMA register write deny-list so user mode
     * cannot aim hardware DMA at arbitrary physical memory. */
    if (regproxy::is_usermode_write_denied(ctx->ChipFamily, req.offset, req.width)) {
        return STATUS_ACCESS_DENIED;
    }

    UINT8* addr = static_cast<UINT8*>(bar.MappedAddress) + req.offset;
    RegProxyMmioWrite(ctx->Device, addr, static_cast<uint8_t>(req.width), req.value);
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
    regproxy::execute_batch_ops(
        outOps,
        opCount,
        [&](uint32_t offset, uint8_t width) -> uint32_t {
            return RegProxyMmioRead(ctx->Device, barBase + offset, width);
        },
        [&](uint32_t offset, uint8_t width, uint32_t value) {
            RegProxyMmioWrite(ctx->Device, barBase + offset, width, value);
        },
        [&](uint32_t us) { RegProxyDelayUs(ctx, us); }
    );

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
    NTSTATUS status = RetrieveInput(Request, &inPtr);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    const RegProxyDmaAllocReq req = *inPtr;
    if (req.reserved != 0u) {
        return STATUS_INVALID_PARAMETER;
    }

    RegProxyDmaAllocResp* outPtr = nullptr;
    status = RetrieveOutput(Request, &outPtr);
    if (!NT_SUCCESS(status)) {
        return status;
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
    NTSTATUS status = RetrieveInput(Request, &inPtr);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (inPtr->reserved != 0u) {
        return STATUS_INVALID_PARAMETER;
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
    NTSTATUS status = RetrieveInput(Request, &inPtr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Copy header locally before writing to the aliased METHOD_BUFFERED output buffer. */
    const RegProxyDmaIoHeader hdr = *inPtr;
    if (hdr.reserved != 0u || hdr.length == 0u || hdr.length > REGPROXY_MAX_DMA_SIZE) {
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
    if (hdr.reserved != 0u || hdr.length == 0u || hdr.length > REGPROXY_MAX_DMA_SIZE) {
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
    NTSTATUS status = RetrieveInput(Request, &inPtr);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    const RegProxyWaitIrqReq req = *inPtr;

    RegProxyWaitIrqResp* outPtr = nullptr;
    status = RetrieveOutput(Request, &outPtr);
    if (!NT_SUCCESS(status)) {
        return status;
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
    ctx->IrqWaitDeadlineUs =
        RegProxyQueryTimestampUs(ctx) + static_cast<UINT64>(clampedMs) * 1000ull;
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
    REGPROXY_CANCELLED_IRQ_LIST cancelled{};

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
            RegProxyDequeuePendingIrqRequestsLocked(ctx, &cancelled);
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
    RegProxyCompleteCancelledIrqRequests(ctx, &cancelled, REGPROXY_IRQ_STATUS_CANCELLED);

    if (!parked) {
        WdfRequestCompleteWithInformation(Request, status, bytesReturned);
    }
}
