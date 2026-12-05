/*
 * SPDX-License-Identifier: MIT
 *
 * Copyright (c) 2026 deepfry666 (JustDrop Contributors)
 *
 * Modeled on the MIT-licensed UMDF 2 PCIe register/DMA proxy architecture of
 * raph559/winawdl (https://github.com/raph559/winawdl).
 *
 * UMDF 2 DriverEntry and driver-level lifecycle callbacks.
 */

#include "regproxy_internal.h"

static EVT_WDF_OBJECT_CONTEXT_CLEANUP RegProxyEvtDriverContextCleanup;

extern "C" NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    WDF_DRIVER_CONFIG config;
    WDF_OBJECT_ATTRIBUTES attributes;

    WDF_DRIVER_CONFIG_INIT(&config, RegProxyEvtDeviceAdd);
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.EvtCleanupCallback = RegProxyEvtDriverContextCleanup;

    NTSTATUS status = WdfDriverCreate(
        DriverObject,
        RegistryPath,
        &attributes,
        &config,
        WDF_NO_HANDLE
    );

    if (!NT_SUCCESS(status)) {
        OutputDebugStringW(L"[justdrop-regproxy] WdfDriverCreate failed\n");
        return status;
    }

    OutputDebugStringW(L"[justdrop-regproxy] UMDF 2 driver loaded (ABI v1)\n");
    return STATUS_SUCCESS;
}

static VOID
RegProxyEvtDriverContextCleanup(
    _In_ WDFOBJECT DriverObject
)
{
    UNREFERENCED_PARAMETER(DriverObject);
    OutputDebugStringW(L"[justdrop-regproxy] UMDF 2 driver unloading\n");
}
