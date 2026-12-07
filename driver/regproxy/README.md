# JustDrop UMDF 2 PCIe Register & DMA Proxy Driver (`driver/regproxy`)

> **License**: MIT License — Copyright (c) 2026 deepfry666 (JustDrop Contributors).
>
> **Upstream Attribution**: Architecture modeled on the MIT-licensed UMDF 2
> PCIe register/DMA proxy design of [`raph559/winawdl`](https://github.com/raph559/winawdl).

## Overview

`justdrop_regproxy.dll` is a minimal, isolated **User-Mode Driver Framework 2 (UMDF 2)**
PCIe register and common-buffer DMA proxy driver. It allows user-mode AWDL/AirDrop
radio daemons (such as `crates/justdrop-radio-pcie` for **Realtek RTL8852CE**,
**RTL8852BE**, and **RTL8922AE**) to operate compatible built-in PCIe Wi-Fi adapters
on Windows 10/11 **without writing a custom kernel-mode driver and without disabling
Secure Boot**.

## Supported PCIe Hardware IDs

| Priority | Vendor / Chipset | PCI Hardware ID(s) |
|---|---|---|
| **Primary (Hardware-Verified)** | Realtek RTL8852CE (Wi-Fi 6E) | `PCI\VEN_10EC&DEV_C852` |
| Bringup-Ready | Realtek RTL8852BE (Wi-Fi 6) | `PCI\VEN_10EC&DEV_B852` |
| Bringup-Ready | Realtek RTL8922AE (Wi-Fi 7) | `PCI\VEN_10EC&DEV_8922` |
| Extensible | Intel Wi-Fi 6 AX200 / AX201 | `PCI\VEN_8086&DEV_2723`, `02F0`, `06F0`, `A0F0`, `43F0` |
| Extensible | Intel Wi-Fi 6E AX210 / AX211 | `PCI\VEN_8086&DEV_2725`, `51F0`, `51F1`, `54F0`, `7AF0`, `7E40` |
| Extensible | MediaTek MT7902 / MT7922 / MT7925 | `PCI\VEN_14C3&DEV_7902`, `0616`, `7922`, `7925` |

## Security & Crash-Safety Design

1. **Administrator & SYSTEM Only (SDDL)**:
   Both `EvtDeviceAdd` (`WdfDeviceInitAssignSDDLString`) and `regproxy.inf` enforce
   `D:P(A;;GA;;;SY)(A;;GA;;;BA)` (protected DACL). Unprivileged local processes
   have zero access to raw PCIe BAR MMIO or DMA.
2. **Single-Client Exclusive Handle**:
   `WdfDeviceInitSetExclusive(TRUE)` plus driver-level `ActiveFile` tracking ensures
   only one radio daemon owns the adapter at any time.
3. **Mandatory `EvtFileClose` / `EvtFileCleanup` Hardware DMA Kill-Switch**:
   If the user-mode radio process exits normally or crashes unexpectedly, UMDF
   immediately invokes `EvtFileCleanup` / `EvtFileClose`. The driver strictly:
   - Masks hardware interrupts and writes chip-specific DMA stop registers on the
     mapped PCIe BAR (`RTL8852CE` / `RTL8852BE` / `RTL8922AE` / Intel / MediaTek),
   - Issues a PCIe posting read and drains in-flight bus-master transactions,
   - Zeroes (`SecureZeroMemory`) and releases all `WDFCOMMONBUFFER` allocations
     **only after hardware DMA has stopped**, preventing host memory corruption.
4. **Ephemeral Local Self-Signing (Zero Secure Boot Disablement)**:
   `scripts/install-regproxy.ps1` generates a machine-local self-signed certificate,
   signs the catalog/DLL, installs **only the public certificate** into
   `LocalMachine\Root` and `LocalMachine\TrustedPublisher`, and **immediately
   deletes the private key** from the certificate store and CNG/CSP key container so
   the certificate can never be abused to sign arbitrary code later.
5. **Guaranteed One-Click OEM Wi-Fi Rollback**:
   Before binding `regproxy.inf`, `install-regproxy.ps1` records the adapter's
   original OEM INF path and hardware ID in
   `%ProgramData%\JustDrop\regproxy-rollback.json`. Running
   `scripts/restore-oem-wifi.ps1` restores the original Windows Wi-Fi driver,
   removes `awdl0` firewall rules, and re-enables normal Wi-Fi connectivity.

## Shared ABI Contract (`include/regproxy_ioctl.h`)

Mirrored byte-for-byte in `crates/justdrop-radio-pcie/src/abi.rs`:

- **Device Interface GUID**: `{8B6E4A10-3C7D-4E5F-9A2B-1C0D8E7F6A52}`
- **IOCTL Codes** (`DeviceType = 0x8000`, `Access = FILE_READ_DATA | FILE_WRITE_DATA (3)`, `Method = METHOD_BUFFERED (0)`):

| IOCTL | Code | Input | Output |
|---|---|---|---|
| `IOCTL_REGPROXY_GET_DEVICE_INFO` | `0x8000E000` | — | `RegProxyDeviceInfo` (32 B) |
| `IOCTL_REGPROXY_READ_REG` | `0x8000E004` | `RegProxyRegAccess` (16 B) | `RegProxyRegAccess` (16 B) |
| `IOCTL_REGPROXY_WRITE_REG` | `0x8000E008` | `RegProxyRegAccess` (16 B) | — |
| `IOCTL_REGPROXY_ALLOC_DMA` | `0x8000E00C` | `RegProxyDmaAllocReq` (16 B) | `RegProxyDmaAllocResp` (24 B) |
| `IOCTL_REGPROXY_FREE_DMA` | `0x8000E010` | `RegProxyDmaFreeReq` (8 B) | — |
| `IOCTL_REGPROXY_READ_DMA` | `0x8000E014` | `RegProxyDmaIoHeader` (16 B) | `length` payload bytes |
| `IOCTL_REGPROXY_WRITE_DMA` | `0x8000E018` | `RegProxyDmaIoHeader` (16 B) + `length` bytes | — |
| `IOCTL_REGPROXY_RESET_DMA` | `0x8000E01C` | — | — |
| `IOCTL_REGPROXY_WAIT_IRQ` | `0x8000E020` | `RegProxyWaitIrqReq` (8 B) | `RegProxyWaitIrqResp` (16 B) |
| `IOCTL_REGPROXY_BATCH_REG` | `0x8000E024` | `N * RegProxyBatchOp` (`1..1024` × 16 B) | `N * RegProxyBatchOp` (`READ` results in `value`) |

- **Bounds**: `REGPROXY_MAX_DMA_BUFFERS = 64`, `REGPROXY_MAX_DMA_SIZE = 4 MiB`, `REGPROXY_MAX_BATCH_OPS = 1024`, `REGPROXY_MAX_BATCH_DELAY_US = 5000`, `REGPROXY_MAX_BATCH_TOTAL_DELAY_US = 50000`.

## Building & Testing

### Portable ABI & Kill-Switch Unit Test (macOS / Linux / Windows)

```bash
clang++ -std=c++17 -Wall -Wextra -Werror \
    driver/regproxy/tests/abi_test.cpp \
    -Idriver/regproxy/include \
    -o /tmp/regproxy_abi_test && /tmp/regproxy_abi_test
```

### UMDF 2 Driver Package (Windows 10/11 + WDK NuGet or WDK Installer)

CI and local Windows builds use the official Microsoft `Microsoft.Windows.WDK.x64`
NuGet package (`10.0.26100.6584`) with CMake + MSVC (`v143`) and WDK `Inf2Cat.exe`
(no monolithic WDK MSI required):

```powershell
cmake -S driver/regproxy -B dist/regproxy-build -A x64 `
  "-DREGPROXY_BUILD_UMDF_DRIVER=ON" `
  "-DWDK_ROOT=C:/path/to/Microsoft.Windows.WDK.x64/c" `
  "-DWDK_VERSION=10.0.26100.0" `
  "-DUMDF_VERSION=2.15"
cmake --build dist/regproxy-build --config Release
```

Alternatively, open `driver/regproxy/regproxy.vcxproj` in Visual Studio 2022 with
the Windows Driver Kit installed and build `Release | x64`.

### Install & Emergency Rollback (Elevated PowerShell on Windows)

```powershell
# Install & bind to Realtek RTL8852CE (PCI\VEN_10EC&DEV_C852)
.\driver\regproxy\scripts\install-regproxy.ps1 -DriverDir .\driver\regproxy -HardwareId 'PCI\VEN_10EC&DEV_C852'

# One-click emergency restore back to Windows OEM Wi-Fi driver
.\driver\regproxy\scripts\restore-oem-wifi.ps1 -HardwareId 'PCI\VEN_10EC&DEV_C852'
```
