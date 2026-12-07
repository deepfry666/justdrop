/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Modeled on the MIT-licensed UMDF 2 PCIe register/DMA proxy architecture of
 * raph559/winawdl (https://github.com/raph559/winawdl).
 *
 * UMDF 2 device creation, SDDL hardening, single-client exclusive file open,
 * PCIe BAR mapping (`WdfDeviceMapIoSpace`), hardware ID discovery, interrupt
 * handling, and mandatory `EvtFileClose` / `EvtFileCleanup` DMA kill-switch.
 */

#include <initguid.h>
#if !defined(UMDF_VERSION_MAJOR)
#include <devguid.h>
#endif
#include "regproxy_internal.h"

/* -------------------------------------------------------------------------
 * Helpers: Monotonic Microsecond Clock, BAR Length Decode & PCIe HWID Parse
 * ------------------------------------------------------------------------- */
static PHYSICAL_ADDRESS
RegProxyDecodeMemoryBarStart(_In_ const CM_PARTIAL_RESOURCE_DESCRIPTOR* desc)
{
    if (desc->Type == CmResourceTypeMemoryLarge) {
        if ((desc->Flags & CM_RESOURCE_MEMORY_LARGE_40) != 0) {
            return desc->u.Memory40.Start;
        }
        if ((desc->Flags & CM_RESOURCE_MEMORY_LARGE_48) != 0) {
            return desc->u.Memory48.Start;
        }
        if ((desc->Flags & CM_RESOURCE_MEMORY_LARGE_64) != 0) {
            return desc->u.Memory64.Start;
        }
    }
    return desc->u.Memory.Start;
}

static UINT64
RegProxyDecodeMemoryBarLength(_In_ const CM_PARTIAL_RESOURCE_DESCRIPTOR* desc)
{
    if (desc->Type == CmResourceTypeMemory) {
        return static_cast<UINT64>(desc->u.Memory.Length);
    }
    if (desc->Type == CmResourceTypeMemoryLarge) {
        if ((desc->Flags & CM_RESOURCE_MEMORY_LARGE_40) != 0) {
            return static_cast<UINT64>(desc->u.Memory40.Length40) << 8;
        }
        if ((desc->Flags & CM_RESOURCE_MEMORY_LARGE_48) != 0) {
            return static_cast<UINT64>(desc->u.Memory48.Length48) << 16;
        }
        if ((desc->Flags & CM_RESOURCE_MEMORY_LARGE_64) != 0) {
            return static_cast<UINT64>(desc->u.Memory64.Length64) << 32;
        }
    }
    return 0u;
}
UINT64
RegProxyQueryTimestampUs(_In_ const REGPROXY_DEVICE_CONTEXT* ctx)
{
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    if (ctx == nullptr || ctx->QpcFrequency.QuadPart <= 0) {
        return 0u;
    }
    const LONGLONG freq = ctx->QpcFrequency.QuadPart;
    const LONGLONG secs = now.QuadPart / freq;
    const LONGLONG rem  = now.QuadPart % freq;
    return static_cast<UINT64>(secs * 1000000LL + (rem * 1000000LL) / freq);
}

static VOID
RegProxyDiscoverPciIdentity(_In_ PREGPROXY_DEVICE_CONTEXT ctx)
{
    WDFMEMORY hwidMem = WDF_NO_HANDLE;
    WDF_OBJECT_ATTRIBUTES memAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&memAttrs);
    memAttrs.ParentObject = ctx->Device;

    NTSTATUS status = WdfDeviceAllocAndQueryProperty(
        ctx->Device,
        DevicePropertyHardwareID,
        PagedPool,
        &memAttrs,
        &hwidMem
    );
    if (!NT_SUCCESS(status) || hwidMem == WDF_NO_HANDLE) {
        return;
    }

    SIZE_T byteLen = 0;
    const WCHAR* multiSz = static_cast<const WCHAR*>(WdfMemoryGetBuffer(hwidMem, &byteLen));
    if (multiSz != nullptr && byteLen >= sizeof(WCHAR)) {
        const SIZE_T wcharCount = byteLen / sizeof(WCHAR);
        SIZE_T pos = 0;
        regproxy::PciIdentity best{};

        /* Walk REG_MULTI_SZ hardware IDs; prefer the most specific ID (with SUBSYS/REV). */
        while (pos < wcharCount && multiSz[pos] != L'\0') {
            char narrow[256]{};
            SIZE_T outIdx = 0;
            while (pos < wcharCount && multiSz[pos] != L'\0') {
                WCHAR wc = multiSz[pos++];
                if (outIdx + 1u < sizeof(narrow)) {
                    narrow[outIdx++] = (wc < 128) ? static_cast<char>(wc) : '?';
                }
            }
            narrow[outIdx] = '\0';
            if (pos < wcharCount) {
                ++pos; /* Skip NUL terminator */
            }

            regproxy::PciIdentity parsed{};
            if (regproxy::parse_pci_hardware_id(narrow, parsed)) {
                const bool parsedHasSubsys =
                    (parsed.subsystem_vendor_id != 0u || parsed.subsystem_device_id != 0u);
                const bool bestHasSubsys =
                    (best.subsystem_vendor_id != 0u || best.subsystem_device_id != 0u);
                if (!best.valid || (parsedHasSubsys && !bestHasSubsys)) {
                    best = parsed;
                }
            }
        }

        if (best.valid) {
            ctx->PciId      = best;
            ctx->ChipFamily = regproxy::classify_pci_chip(best.vendor_id, best.device_id);
        }
    }

    WdfObjectDelete(hwidMem);
}

/* -------------------------------------------------------------------------
 * EvtDriverDeviceAdd: SDDL, Exclusive Open, PnP/Power, File & Queue Setup
 * ------------------------------------------------------------------------- */
NTSTATUS
RegProxyEvtDeviceAdd(
    _In_    WDFDRIVER       Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
)
{
    UNREFERENCED_PARAMETER(Driver);

#if !defined(UMDF_VERSION_MAJOR)
    /* 1. Associate device class (required before unnamed FDO SDDL) and enforce
     *    strict SDDL: NT AUTHORITY\SYSTEM and BUILTIN\Administrators ONLY. */
    WdfDeviceInitSetDeviceClass(DeviceInit, &GUID_DEVCLASS_SYSTEM);

    DECLARE_CONST_UNICODE_STRING(sddlString, REGPROXY_DEVICE_SDDL_WSTR);
    NTSTATUS status = WdfDeviceInitAssignSDDLString(DeviceInit, &sddlString);
    if (!NT_SUCCESS(status)) {
        OutputDebugStringW(L"[justdrop-regproxy] WdfDeviceInitAssignSDDLString failed\n");
        return status;
    }

    /* 2. OS-enforced exclusive handle ownership (single user-mode radio client). */
    WdfDeviceInitSetExclusive(DeviceInit, TRUE);
#else
    /* In UMDF 2, device class, protected SDDL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`),
     * and OS-level exclusive open (`Exclusive = 1`) are enforced by `regproxy.inf`
     * (`[JustDropRegProxy_HW_AddReg]`), backed by driver-level `ClientOpen` checks. */
    NTSTATUS status = STATUS_SUCCESS;
#endif

    /* 3. Buffered I/O for deterministic METHOD_BUFFERED IOCTL framing. */
    WdfDeviceInitSetIoType(DeviceInit, WdfDeviceIoBuffered);

    /* 4. PnP & Power callbacks. */
    WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);
    pnpCallbacks.EvtDevicePrepareHardware = RegProxyEvtDevicePrepareHardware;
    pnpCallbacks.EvtDeviceReleaseHardware = RegProxyEvtDeviceReleaseHardware;
    pnpCallbacks.EvtDeviceD0Entry         = RegProxyEvtDeviceD0Entry;
    pnpCallbacks.EvtDeviceD0Exit          = RegProxyEvtDeviceD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpCallbacks);

    /* 5. File create / cleanup / close callbacks (hosts the mandatory DMA kill-switch). */
    WDF_FILEOBJECT_CONFIG fileConfig;
    WDF_FILEOBJECT_CONFIG_INIT(
        &fileConfig,
        RegProxyEvtFileCreate,
        RegProxyEvtFileClose,
        RegProxyEvtFileCleanup
    );
    WdfDeviceInitSetFileObjectConfig(DeviceInit, &fileConfig, WDF_NO_OBJECT_ATTRIBUTES);

    /* 6. Create WDF device with REGPROXY_DEVICE_CONTEXT. */
    WDF_OBJECT_ATTRIBUTES deviceAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&deviceAttrs, REGPROXY_DEVICE_CONTEXT);

    WDFDEVICE device = WDF_NO_HANDLE;
    status = WdfDeviceCreate(&DeviceInit, &deviceAttrs, &device);
    if (!NT_SUCCESS(status)) {
        OutputDebugStringW(L"[justdrop-regproxy] WdfDeviceCreate failed\n");
        return status;
    }

    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device = device;
    QueryPerformanceFrequency(&ctx->QpcFrequency);

    /* 7. Create serialization wait lock. */
    WDF_OBJECT_ATTRIBUTES lockAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&lockAttrs);
    lockAttrs.ParentObject = device;
    status = WdfWaitLockCreate(&lockAttrs, &ctx->StateLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* 8. Initialize IOCTL & manual IRQ wait queues. */
    status = RegProxyQueueInitialize(ctx);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* 9. Publish device interface GUID {8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}. */
    status = WdfDeviceCreateDeviceInterface(
        device,
        &GUID_DEVINTERFACE_JUSTDROP_REGPROXY,
        nullptr
    );
    if (!NT_SUCCESS(status)) {
        OutputDebugStringW(L"[justdrop-regproxy] WdfDeviceCreateDeviceInterface failed\n");
        return status;
    }

    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------------------
 * EvtDevicePrepareHardware: PCIe Identity, BAR Mapping, IRQ & DMA Enabler
 * ------------------------------------------------------------------------- */
NTSTATUS
RegProxyEvtDevicePrepareHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(Device);

    WdfWaitLockAcquire(ctx->StateLock, nullptr);

    RegProxyDiscoverPciIdentity(ctx);

    const ULONG resourceCount = WdfCmResourceListGetCount(ResourcesTranslated);
    UINT8 barSlot             = 0u;
    UINT64 largestBarLen      = 0u;
    UINT8 primaryBar          = 0u;
    BOOLEAN foundMemoryBar    = FALSE;

    for (ULONG i = 0; i < resourceCount; ++i) {
        PCM_PARTIAL_RESOURCE_DESCRIPTOR desc =
            WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
        if (desc == nullptr) {
            continue;
        }

        if ((desc->Type == CmResourceTypeMemory || desc->Type == CmResourceTypeMemoryLarge) &&
            barSlot < REGPROXY_MAX_BAR_COUNT) {
            const PHYSICAL_ADDRESS barStart = RegProxyDecodeMemoryBarStart(desc);
            const UINT64 barLen             = RegProxyDecodeMemoryBarLength(desc);

            if (barLen == 0u) {
                ++barSlot;
                continue;
            }

            /* Map the FULL PCIe BAR memory length without truncation (e.g. full 1 MiB
             * BAR2 on Realtek RTL8852CE so MAC/BB/RF/efuse windows are all reachable). */
            PVOID mapped = nullptr;
            NTSTATUS mapStatus = WdfDeviceMapIoSpace(
                Device,
                barStart,
                static_cast<SIZE_T>(barLen),
                MmNonCached,
                &mapped
            );
            if (!NT_SUCCESS(mapStatus) || mapped == nullptr) {
                OutputDebugStringW(L"[justdrop-regproxy] WdfDeviceMapIoSpace failed\n");
                /* Unmap any previously mapped BARs before failing PrepareHardware. */
                for (UINT8 j = 0; j < REGPROXY_MAX_BAR_COUNT; ++j) {
                    if (ctx->Bars[j].IsMapped && ctx->Bars[j].MappedAddress != nullptr) {
                        WdfDeviceUnmapIoSpace(
                            Device,
                            ctx->Bars[j].MappedAddress,
                            static_cast<SIZE_T>(ctx->Bars[j].Length)
                        );
                        RtlZeroMemory(&ctx->Bars[j], sizeof(ctx->Bars[j]));
                    }
                }
                WdfWaitLockRelease(ctx->StateLock);
                return mapStatus;
            }

            ctx->Bars[barSlot].MappedAddress   = mapped;
            ctx->Bars[barSlot].PhysicalAddress = barStart;
            ctx->Bars[barSlot].Length          = barLen;
            ctx->Bars[barSlot].IsMapped        = TRUE;

            if (!foundMemoryBar || barLen > largestBarLen) {
                foundMemoryBar = TRUE;
                largestBarLen  = barLen;
                primaryBar     = barSlot;
            }
            ++barSlot;
        } else if (desc->Type == CmResourceTypeInterrupt && ctx->Interrupt == WDF_NO_HANDLE) {
            PCM_PARTIAL_RESOURCE_DESCRIPTOR rawDesc =
                WdfCmResourceListGetDescriptor(ResourcesRaw, i);
            if (rawDesc != nullptr) {
                WDF_INTERRUPT_CONFIG irqConfig;
                WDF_INTERRUPT_CONFIG_INIT(
                    &irqConfig,
                    RegProxyEvtInterruptIsr,
                    nullptr
                );
                irqConfig.EvtInterruptWorkItem = RegProxyEvtInterruptWorkItem;
                irqConfig.InterruptRaw         = rawDesc;
                irqConfig.InterruptTranslated  = desc;
                irqConfig.PassiveHandling      = TRUE;

                NTSTATUS irqStatus = WdfInterruptCreate(
                    Device,
                    &irqConfig,
                    WDF_NO_OBJECT_ATTRIBUTES,
                    &ctx->Interrupt
                );
                if (NT_SUCCESS(irqStatus)) {
                    ctx->IrqSupported = TRUE;
                } else {
                    /* Interrupt is optional; user-mode driver can fall back to polling. */
                    ctx->Interrupt    = WDF_NO_HANDLE;
                    ctx->IrqSupported = FALSE;
                }
            }
        }
    }

    if (!foundMemoryBar) {
        OutputDebugStringW(L"[justdrop-regproxy] No MMIO BAR resource found\n");
        WdfWaitLockRelease(ctx->StateLock);
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }

    ctx->PrimaryBarIndex  = primaryBar;
    ctx->HardwarePrepared = TRUE;

    /* Initialize WDF DMA enabler for common-buffer pool allocations. */
    NTSTATUS dmaStatus = RegProxyDmaInitialize(ctx);
    if (!NT_SUCCESS(dmaStatus)) {
        OutputDebugStringW(L"[justdrop-regproxy] RegProxyDmaInitialize failed; running BAR-only fallback\n");
    }

    /* Quiesce hardware DMA immediately upon hardware bind for a clean baseline. */
    RegProxyExecuteDmaKillSwitchLocked(ctx);

    WdfWaitLockRelease(ctx->StateLock);
    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------------------
 * EvtDeviceReleaseHardware: Quiesce DMA, Free Pool, Unmap All BARs
 * ------------------------------------------------------------------------- */
NTSTATUS
RegProxyEvtDeviceReleaseHardware(
    _In_ WDFDEVICE    Device,
    _In_ WDFCMRESLIST ResourcesTranslated
)
{
    UNREFERENCED_PARAMETER(ResourcesTranslated);
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(Device);

    WdfWaitLockAcquire(ctx->StateLock, nullptr);

    RegProxyCancelPendingIrqRequests(ctx, REGPROXY_IRQ_STATUS_CANCELLED);
    RegProxyExecuteDmaKillSwitchLocked(ctx);
    RegProxyDmaShutdown(ctx);

    for (UINT8 i = 0; i < REGPROXY_MAX_BAR_COUNT; ++i) {
        if (ctx->Bars[i].IsMapped && ctx->Bars[i].MappedAddress != nullptr) {
            WdfDeviceUnmapIoSpace(
                Device,
                ctx->Bars[i].MappedAddress,
                static_cast<SIZE_T>(ctx->Bars[i].Length)
            );
            RtlZeroMemory(&ctx->Bars[i], sizeof(ctx->Bars[i]));
        }
    }

    ctx->HardwarePrepared = FALSE;
    ctx->ClientOpen       = FALSE;
    ctx->ActiveFile       = WDF_NO_HANDLE;

    WdfWaitLockRelease(ctx->StateLock);
    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Power State Callbacks (D0 Entry / D0 Exit)
 * ------------------------------------------------------------------------- */
NTSTATUS
RegProxyEvtDeviceD0Entry(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
)
{
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(PreviousState);
    return STATUS_SUCCESS;
}

NTSTATUS
RegProxyEvtDeviceD0Exit(
    _In_ WDFDEVICE              Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
)
{
    UNREFERENCED_PARAMETER(TargetState);
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(Device);

    WdfWaitLockAcquire(ctx->StateLock, nullptr);
    /* Never allow a D3 transition with live bus-mastering DMA. */
    RegProxyCancelPendingIrqRequests(ctx, REGPROXY_IRQ_STATUS_CANCELLED);
    RegProxyExecuteDmaKillSwitchLocked(ctx);
    WdfWaitLockRelease(ctx->StateLock);

    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Single-Client Exclusive File Open & Mandatory EvtFileClose DMA Kill-Switch
 * ------------------------------------------------------------------------- */
VOID
RegProxyEvtFileCreate(
    _In_ WDFDEVICE     Device,
    _In_ WDFREQUEST    Request,
    _In_ WDFFILEOBJECT FileObject
)
{
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(Device);
    NTSTATUS status = STATUS_SUCCESS;

    WdfWaitLockAcquire(ctx->StateLock, nullptr);

    if (!ctx->HardwarePrepared) {
        status = STATUS_DEVICE_NOT_READY;
    } else if (ctx->ClientOpen) {
        /* Defense-in-depth alongside WdfDeviceInitSetExclusive(TRUE). */
        status = STATUS_SHARING_VIOLATION;
    } else {
        ctx->ClientOpen = TRUE;
        ctx->ActiveFile = FileObject;
        InterlockedExchange(&ctx->PendingIrqMask, 0);
        status = STATUS_SUCCESS;
    }

    WdfWaitLockRelease(ctx->StateLock);
    WdfRequestComplete(Request, status);
}

static VOID
RegProxyTeardownClientSession(
    _In_ PREGPROXY_DEVICE_CONTEXT ctx,
    _In_ WDFFILEOBJECT            FileObject
)
{
    WdfWaitLockAcquire(ctx->StateLock, nullptr);

    if (ctx->ClientOpen && ctx->ActiveFile == FileObject) {
        /*
         * MANDATORY HARDWARE DMA KILL-SWITCH:
         * Triggered deterministically on normal handle close AND on abnormal
         * user-mode process crash / termination.
         *
         * Order of operations is strict:
         *   1. Cancel any blocked WAIT_IRQ requests.
         *   2. Stop hardware DMA engines & mask interrupts on mapped BAR.
         *   3. Flush PCIe posted writes & drain in-flight DMA.
         *   4. Zero & free all WDF common buffers.
         *   5. Release exclusive client ownership.
         */
        RegProxyCancelPendingIrqRequests(ctx, REGPROXY_IRQ_STATUS_CANCELLED);
        RegProxyExecuteDmaKillSwitchLocked(ctx);
        InterlockedExchange(&ctx->PendingIrqMask, 0);
        ctx->ClientOpen = FALSE;
        ctx->ActiveFile = WDF_NO_HANDLE;
    }

    WdfWaitLockRelease(ctx->StateLock);
}

VOID
RegProxyEvtFileCleanup(
    _In_ WDFFILEOBJECT FileObject
)
{
    WDFDEVICE device = WdfFileObjectGetDevice(FileObject);
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(device);
    RegProxyTeardownClientSession(ctx, FileObject);
}

VOID
RegProxyEvtFileClose(
    _In_ WDFFILEOBJECT FileObject
)
{
    /* Idempotent safety net: guarantees DMA kill-switch even if Cleanup was bypassed. */
    WDFDEVICE device = WdfFileObjectGetDevice(FileObject);
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(device);
    RegProxyTeardownClientSession(ctx, FileObject);
}

/* -------------------------------------------------------------------------
 * Hardware Interrupt ISR & Passive WorkItem
 * ------------------------------------------------------------------------- */
static UINT32
RegProxyReadAndAckHardwareIsr(_In_ PREGPROXY_DEVICE_CONTEXT ctx)
{
    const REGPROXY_BAR_MAPPING& bar = ctx->Bars[ctx->PrimaryBarIndex];
    if (!bar.IsMapped || bar.MappedAddress == nullptr) {
        return 0u;
    }

    auto read32 = [&](UINT32 offset) -> UINT32 {
        if (offset <= bar.Length && 4u <= (bar.Length - offset)) {
            volatile ULONG* ptr = reinterpret_cast<volatile ULONG*>(
                static_cast<UINT8*>(bar.MappedAddress) + offset
            );
            return WDF_READ_REGISTER_ULONG(ctx->Device, const_cast<PULONG>(ptr));
        }
        return 0u;
    };

    auto write32 = [&](UINT32 offset, UINT32 val) {
        if (offset <= bar.Length && 4u <= (bar.Length - offset)) {
            volatile ULONG* ptr = reinterpret_cast<volatile ULONG*>(
                static_cast<UINT8*>(bar.MappedAddress) + offset
            );
            WDF_WRITE_REGISTER_ULONG(ctx->Device, const_cast<PULONG>(ptr), val);
        }
    };

    switch (ctx->ChipFamily) {
    case regproxy::PciChipFamily::RealtekRtw8852ce: {
        const UINT32 pcieIsr = read32(regproxy::rtw8852ce_regs::R_AX_PCIE_HISR00_V1);
        if (pcieIsr != 0u) {
            write32(regproxy::rtw8852ce_regs::R_AX_PCIE_HISR00_V1, pcieIsr);
        }
        const UINT32 haxiIsr = read32(regproxy::rtw8852ce_regs::R_AX_HAXI_HISR00);
        if (haxiIsr != 0u) {
            write32(regproxy::rtw8852ce_regs::R_AX_HAXI_HISR00, haxiIsr);
        }
        return pcieIsr | haxiIsr;
    }
    case regproxy::PciChipFamily::RealtekRtw8852be: {
        const UINT32 isr0 = read32(regproxy::rtw8852be_regs::R_AX_PCIE_HISR00);
        if (isr0 != 0u) {
            write32(regproxy::rtw8852be_regs::R_AX_PCIE_HISR00, isr0);
        }
        const UINT32 isr1 = read32(regproxy::rtw8852be_regs::R_AX_PCIE_HISR10);
        if (isr1 != 0u) {
            write32(regproxy::rtw8852be_regs::R_AX_PCIE_HISR10, isr1);
        }
        return isr0 | isr1;
    }
    case regproxy::PciChipFamily::RealtekRtw8922ae: {
        const UINT32 pcieIsr = read32(regproxy::rtw8922ae_regs::R_BE_PCIE_HISR0);
        if (pcieIsr != 0u) {
            write32(regproxy::rtw8922ae_regs::R_BE_PCIE_HISR0, pcieIsr);
        }
        const UINT32 dmaIsr = read32(regproxy::rtw8922ae_regs::R_BE_PCIE_DMA_ISR_0_V1);
        if (dmaIsr != 0u) {
            write32(regproxy::rtw8922ae_regs::R_BE_PCIE_DMA_ISR_0_V1, dmaIsr);
        }
        const UINT32 haxiIsr = read32(regproxy::rtw8922ae_regs::R_BE_HAXI_HISR00);
        if (haxiIsr != 0u) {
            write32(regproxy::rtw8922ae_regs::R_BE_HAXI_HISR00, haxiIsr);
        }
        return pcieIsr | dmaIsr | haxiIsr;
    }
    case regproxy::PciChipFamily::IntelIwl: {
        const UINT32 isr = read32(regproxy::intel_iwl_regs::CSR_INT);
        if (isr != 0u) {
            write32(regproxy::intel_iwl_regs::CSR_INT, isr);
        }
        return isr;
    }
    case regproxy::PciChipFamily::MediaTekMt79: {
        const UINT32 isr = read32(regproxy::mtk_mt79_regs::MT_WFDMA0_HOST_INT_STA);
        if (isr != 0u) {
            write32(regproxy::mtk_mt79_regs::MT_WFDMA0_HOST_INT_STA, isr);
        }
        return isr;
    }
    case regproxy::PciChipFamily::RealtekRtl8821ae: {
        const UINT32 isr0 = read32(regproxy::rtl8821ae_regs::R_8821AE_HISR0);
        const UINT32 valid0 = (isr0 == 0xFFFFFFFFu) ? 0u : isr0;
        if (valid0 != 0u) {
            write32(regproxy::rtl8821ae_regs::R_8821AE_HISR0, valid0);
        }
        const UINT32 isr1 = read32(regproxy::rtl8821ae_regs::R_8821AE_HISR1);
        const UINT32 valid1 = (isr1 == 0xFFFFFFFFu) ? 0u : isr1;
        if (valid1 != 0u) {
            write32(regproxy::rtl8821ae_regs::R_8821AE_HISR1, valid1);
        }
        return valid0 | valid1;
    }
    default:
        return 1u;
    }
}

BOOLEAN
RegProxyEvtInterruptIsr(
    _In_ WDFINTERRUPT Interrupt,
    _In_ ULONG        MessageID
)
{
    UNREFERENCED_PARAMETER(MessageID);
    WDFDEVICE device = WdfInterruptGetDevice(Interrupt);
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(device);

    const UINT32 isr = RegProxyReadAndAckHardwareIsr(ctx);
    if (isr == 0u) {
        return FALSE;
    }

    InterlockedOr(&ctx->PendingIrqMask, static_cast<LONG>(isr));
    ctx->LastIrqTimestampUs = RegProxyQueryTimestampUs(ctx);
    WdfInterruptQueueWorkItemForIsr(Interrupt);
    return TRUE;
}

VOID
RegProxyEvtInterruptWorkItem(
    _In_ WDFINTERRUPT Interrupt,
    _In_ WDFOBJECT    AssociatedObject
)
{
    UNREFERENCED_PARAMETER(AssociatedObject);
    WDFDEVICE device = WdfInterruptGetDevice(Interrupt);
    PREGPROXY_DEVICE_CONTEXT ctx = RegProxyGetDeviceContext(device);

    const UINT32 isr = static_cast<UINT32>(InterlockedExchange(&ctx->PendingIrqMask, 0));
    if (isr != 0u) {
        RegProxySignalIrqWaiters(ctx, isr, ctx->LastIrqTimestampUs);
    }
}
