/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Modeled on the MIT-licensed UMDF 2 PCIe register/DMA proxy architecture of
 * raph559/winawdl (https://github.com/raph559/winawdl).
 *
 * Common-buffer DMA pool (`WdfDmaEnablerCreate` / `WdfCommonBufferCreateWithConfig`)
 * and mandatory hardware DMA kill-switch register execution.
 */

#include "regproxy_internal.h"

/* -------------------------------------------------------------------------
 * DMA Enabler Lifecycle
 * ------------------------------------------------------------------------- */
NTSTATUS
RegProxyDmaInitialize(_In_ PREGPROXY_DEVICE_CONTEXT ctx)
{
#if defined(REGPROXY_KMDF_DMA) && !defined(UMDF_VERSION_MAJOR)
    if (ctx->DmaEnabler != WDF_NO_HANDLE) {
        return STATUS_SUCCESS;
    }

    WdfDeviceSetAlignmentRequirement(ctx->Device, FILE_64_BYTE_ALIGNMENT);

    WDF_DMA_ENABLER_CONFIG dmaConfig;
    WDF_DMA_ENABLER_CONFIG_INIT(
        &dmaConfig,
        WdfDmaProfileScatterGather64Duplex,
        REGPROXY_MAX_DMA_SIZE
    );

    NTSTATUS status = WdfDmaEnablerCreate(
        ctx->Device,
        &dmaConfig,
        WDF_NO_OBJECT_ATTRIBUTES,
        &ctx->DmaEnabler
    );

    if (NT_SUCCESS(status)) {
        ctx->DmaCapable = TRUE;
        ctx->Dma64Bit   = TRUE;
        return STATUS_SUCCESS;
    }

    /* Fall back to 32-bit packet DMA profile if 64-bit SG is rejected by bus. */
    WDF_DMA_ENABLER_CONFIG_INIT(
        &dmaConfig,
        WdfDmaProfilePacket,
        REGPROXY_MAX_DMA_SIZE
    );

    status = WdfDmaEnablerCreate(
        ctx->Device,
        &dmaConfig,
        WDF_NO_OBJECT_ATTRIBUTES,
        &ctx->DmaEnabler
    );

    if (NT_SUCCESS(status)) {
        ctx->DmaCapable = TRUE;
        ctx->Dma64Bit   = FALSE;
        return STATUS_SUCCESS;
    }

    ctx->DmaEnabler = WDF_NO_HANDLE;
    ctx->DmaCapable = FALSE;
    ctx->Dma64Bit   = FALSE;
    return status;
#else
    /* UMDF 2.x has no WdfDmaEnabler / WdfCommonBuffer API (KMDF-only).
     * Expose DmaCapable = FALSE cleanly so UMDF 2 builds & loads without
     * unresolved KMDF symbols; IOCTL_REGPROXY_ALLOC_DMA returns STATUS_NOT_SUPPORTED. */
    ctx->DmaCapable = FALSE;
    ctx->Dma64Bit   = FALSE;
    return STATUS_SUCCESS;
#endif
}

static VOID
RegProxyFreeSingleSlotLocked(_In_ PREGPROXY_DEVICE_CONTEXT ctx, _In_ UINT32 slotIdx)
{
    if (slotIdx >= REGPROXY_MAX_DMA_BUFFERS) {
        return;
    }

    REGPROXY_DMA_SLOT& slot = ctx->DmaSlots[slotIdx];
    if (!slot.InUse) {
        return;
    }

    /* Scrub DMA buffer memory before returning pages to OS (defense-in-depth). */
    if (slot.VirtualAddress != nullptr && slot.Size > 0u) {
        SecureZeroMemory(slot.VirtualAddress, slot.Size);
    }

#if defined(REGPROXY_KMDF_DMA) && !defined(UMDF_VERSION_MAJOR)
    if (slot.CommonBuffer != WDF_NO_HANDLE) {
        WdfObjectDelete(slot.CommonBuffer);
    }
#endif

    RtlZeroMemory(&slot, sizeof(slot));
    if (ctx->ActiveDmaCount > 0u) {
        --ctx->ActiveDmaCount;
    }
}

static VOID
RegProxyFreeAllDmaSlotsLocked(_In_ PREGPROXY_DEVICE_CONTEXT ctx)
{
    for (UINT32 i = 0; i < REGPROXY_MAX_DMA_BUFFERS; ++i) {
        if (ctx->DmaSlots[i].InUse) {
            RegProxyFreeSingleSlotLocked(ctx, i);
        }
    }
    ctx->ActiveDmaCount = 0u;
}

VOID
RegProxyDmaShutdown(_In_ PREGPROXY_DEVICE_CONTEXT ctx)
{
    RegProxyFreeAllDmaSlotsLocked(ctx);

#if defined(REGPROXY_KMDF_DMA) && !defined(UMDF_VERSION_MAJOR)
    if (ctx->DmaEnabler != WDF_NO_HANDLE) {
        WdfObjectDelete(ctx->DmaEnabler);
        ctx->DmaEnabler = WDF_NO_HANDLE;
    }
#endif
    ctx->DmaCapable = FALSE;
    ctx->Dma64Bit   = FALSE;
}

/* -------------------------------------------------------------------------
 * Hardware DMA Kill-Switch (MUST run BEFORE freeing DMA common buffers!)
 * ------------------------------------------------------------------------- */
VOID
RegProxyExecuteDmaKillSwitchLocked(_In_ PREGPROXY_DEVICE_CONTEXT ctx)
{
    const REGPROXY_BAR_MAPPING& bar = ctx->Bars[ctx->PrimaryBarIndex];
    if (ctx->HardwarePrepared && bar.IsMapped && bar.MappedAddress != nullptr) {
        regproxy::DmaKillSwitchOp ops[regproxy::MAX_KILL_SWITCH_OPS];
        const size_t opCount = regproxy::build_dma_kill_switch_ops(
            ctx->ChipFamily,
            bar.Length,
            ops,
            regproxy::MAX_KILL_SWITCH_OPS
        );

        auto read32 = [&](UINT32 offset) -> UINT32 {
            volatile ULONG* ptr = reinterpret_cast<volatile ULONG*>(
                static_cast<UINT8*>(bar.MappedAddress) + offset
            );
            return WDF_READ_REGISTER_ULONG(ctx->Device, const_cast<PULONG>(ptr));
        };

        auto write32 = [&](UINT32 offset, UINT32 value) {
            volatile ULONG* ptr = reinterpret_cast<volatile ULONG*>(
                static_cast<UINT8*>(bar.MappedAddress) + offset
            );
            WDF_WRITE_REGISTER_ULONG(ctx->Device, const_cast<PULONG>(ptr), value);
        };

        for (size_t i = 0; i < opCount; ++i) {
            const auto& op = ops[i];
            switch (op.kind) {
            case regproxy::KillSwitchOpKind::Write32:
                write32(op.offset, op.value);
                break;
            case regproxy::KillSwitchOpKind::ReadModifyClear32: {
                const UINT32 current = read32(op.offset);
                write32(op.offset, current & ~op.value);
                break;
            }
            case regproxy::KillSwitchOpKind::FlushRead32:
                (void)read32(op.offset);
                break;
            case regproxy::KillSwitchOpKind::ReadModifySet32: {
                const UINT32 current = read32(op.offset);
                write32(op.offset, current | op.value);
                break;
            }
            }
        }

        /* Allow any in-flight PCIe DMA write bursts to drain before returning
         * from EvtFileCleanup / RESET_DMA — even when user-mode AWE DMA is
         * active in UMDF 2 (`ActiveDmaCount == 0`). */
        if (opCount > 0u) {
            Sleep(2);
        }
    }

    /* Release every allocated common buffer AFTER hardware DMA has been halted. */
    RegProxyFreeAllDmaSlotsLocked(ctx);
    ++ctx->KillSwitchCount;
}

/* -------------------------------------------------------------------------
 * Slot Lookup Helper (validates generation-tagged non-zero handle)
 * ------------------------------------------------------------------------- */
static REGPROXY_DMA_SLOT*
RegProxyFindDmaSlotLocked(
    _In_  PREGPROXY_DEVICE_CONTEXT ctx,
    _In_  UINT32                   handle,
    _Out_opt_ UINT32*              outIndex
)
{
    size_t idx = 0u;
    if (!regproxy::decode_dma_slot(handle, idx)) {
        return nullptr;
    }
    REGPROXY_DMA_SLOT& slot = ctx->DmaSlots[idx];
    if (!slot.InUse || slot.Handle != handle) {
        return nullptr;
    }
    if (outIndex != nullptr) {
        *outIndex = static_cast<UINT32>(idx);
    }
    return &slot;
}

/* -------------------------------------------------------------------------
 * Public DMA Pool Operations (called with ctx->StateLock held)
 * ------------------------------------------------------------------------- */
NTSTATUS
RegProxyDmaAlloc(
    _In_  PREGPROXY_DEVICE_CONTEXT  ctx,
    _In_  const RegProxyDmaAllocReq* req,
    _Out_ RegProxyDmaAllocResp*      resp
)
{
#if defined(REGPROXY_KMDF_DMA) && !defined(UMDF_VERSION_MAJOR)
    if (!ctx->DmaCapable || ctx->DmaEnabler == WDF_NO_HANDLE) {
        return STATUS_NOT_SUPPORTED;
    }

    UINT32 effectiveAlignment = 0u;
    const auto vs = regproxy::validate_dma_alloc(req->size, req->alignment, effectiveAlignment);
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    UINT32 freeIdx = REGPROXY_MAX_DMA_BUFFERS;
    for (UINT32 i = 0; i < REGPROXY_MAX_DMA_BUFFERS; ++i) {
        if (!ctx->DmaSlots[i].InUse) {
            freeIdx = i;
            break;
        }
    }
    if (freeIdx >= REGPROXY_MAX_DMA_BUFFERS) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WDF_COMMON_BUFFER_CONFIG cbConfig;
    WDF_COMMON_BUFFER_CONFIG_INIT(&cbConfig, effectiveAlignment - 1u);

    WDF_OBJECT_ATTRIBUTES cbAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&cbAttrs);
    cbAttrs.ParentObject = ctx->DmaEnabler;

    WDFCOMMONBUFFER commonBuffer = WDF_NO_HANDLE;
    NTSTATUS status = WdfCommonBufferCreateWithConfig(
        ctx->DmaEnabler,
        req->size,
        &cbConfig,
        &cbAttrs,
        &commonBuffer
    );
    if (!NT_SUCCESS(status) || commonBuffer == WDF_NO_HANDLE) {
        return NT_SUCCESS(status) ? STATUS_INSUFFICIENT_RESOURCES : status;
    }

    PVOID va = WdfCommonBufferGetAlignedVirtualAddress(commonBuffer);
    PHYSICAL_ADDRESS la = WdfCommonBufferGetAlignedLogicalAddress(commonBuffer);
    if (va == nullptr) {
        WdfObjectDelete(commonBuffer);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Always zero-initialize newly allocated DMA buffers to avoid info leaks. */
    RtlZeroMemory(va, req->size);

    ctx->NextGeneration = regproxy::next_dma_generation(ctx->NextGeneration);
    const UINT32 handle = regproxy::encode_dma_handle(ctx->NextGeneration, freeIdx);

    REGPROXY_DMA_SLOT& slot = ctx->DmaSlots[freeIdx];
    slot.CommonBuffer   = commonBuffer;
    slot.VirtualAddress = va;
    slot.LogicalAddress = la;
    slot.Size           = req->size;
    slot.Alignment      = effectiveAlignment;
    slot.Handle         = handle;
    slot.InUse          = TRUE;
    ++ctx->ActiveDmaCount;

    /* Issue #7: Never expose raw physical/bus addresses to user mode. */
    RtlZeroMemory(resp, sizeof(*resp));
    resp->handle      = handle;
    resp->size        = req->size;
    resp->device_addr = 0u;
    resp->reserved    = 0u;
    return STATUS_SUCCESS;
#else
    UNREFERENCED_PARAMETER(ctx);
    UNREFERENCED_PARAMETER(req);
    RtlZeroMemory(resp, sizeof(*resp));
    return STATUS_NOT_SUPPORTED;
#endif
}

NTSTATUS
RegProxyDmaFree(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ UINT32                   handle
)
{
    UINT32 idx = 0u;
    if (RegProxyFindDmaSlotLocked(ctx, handle, &idx) == nullptr) {
        return STATUS_INVALID_HANDLE;
    }
    RegProxyFreeSingleSlotLocked(ctx, idx);
    return STATUS_SUCCESS;
}

NTSTATUS
RegProxyDmaRead(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ const RegProxyDmaIoHeader* hdr,
    _Out_writes_bytes_(outLen) PVOID outBuf,
    _In_ SIZE_T outLen,
    _Out_ SIZE_T* bytesWritten
)
{
    *bytesWritten = 0u;

    REGPROXY_DMA_SLOT* slot = RegProxyFindDmaSlotLocked(ctx, hdr->handle, nullptr);
    if (slot == nullptr) {
        return STATUS_INVALID_HANDLE;
    }

    const auto vs = regproxy::validate_dma_io(slot->Size, hdr->offset, hdr->length);
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    if (outLen < hdr->length) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    MemoryBarrier();
    const UINT8* src = static_cast<const UINT8*>(slot->VirtualAddress) + hdr->offset;
    RtlCopyMemory(outBuf, src, hdr->length);
    *bytesWritten = hdr->length;
    return STATUS_SUCCESS;
}

NTSTATUS
RegProxyDmaWrite(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ const RegProxyDmaIoHeader* hdr,
    _In_reads_bytes_(payloadLen) const VOID* payload,
    _In_ SIZE_T payloadLen
)
{
    REGPROXY_DMA_SLOT* slot = RegProxyFindDmaSlotLocked(ctx, hdr->handle, nullptr);
    if (slot == nullptr) {
        return STATUS_INVALID_HANDLE;
    }

    const auto vs = regproxy::validate_dma_io(slot->Size, hdr->offset, hdr->length);
    if (vs != regproxy::ValidationStatus::Ok) {
        return RegProxyValidationToNtStatus(vs);
    }

    if (payloadLen < hdr->length) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    UINT8* dst = static_cast<UINT8*>(slot->VirtualAddress) + hdr->offset;
    RtlCopyMemory(dst, payload, hdr->length);
    MemoryBarrier();
    return STATUS_SUCCESS;
}
