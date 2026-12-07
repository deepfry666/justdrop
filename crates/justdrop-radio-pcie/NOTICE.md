# Third-Party Notices & Firmware License Hygiene (`justdrop-radio-pcie`)

This crate (`justdrop-radio-pcie`) is dual-licensed under `MIT OR BSD-3-Clause` and contains
**strictly permissive dependencies** (zero GPL, AGPL, or LGPL crates).

---

## 1. Realtek `rtw89` PCIe Register & Descriptor Conventions (BSD-3-Clause Lineage)

The PCIe BAR register offsets, V0/V1/BE HAXI TXBD/RXBD DMA ring conventions, MAC/BB/RF
initialization steps, MFW/V0/V1 firmware container layout, H2C/BTC command framing, and V0/V1/V2
TXWD & RXD descriptor layouts implemented in `src/rtw89_chip.rs`, `src/rtw8852c_regs.rs`,
`src/rtw89_fw.rs`, `src/rtw89_h2c.rs`, and `src/rtw89_pci.rs` for **RTL8852CE (`10EC:C852`,
hardware-verified)**, **RTL8852BE (`10EC:B852`, bringup-ready)**, and **RTL8922AE (`10EC:8922`,
bringup-ready)** follow the conventions of the Realtek `rtw89` wireless driver in the Linux kernel,
which is dual-licensed under `GPL-2.0 OR BSD-3-Clause`.

JustDrop strictly elects the **BSD-3-Clause** license option for all Realtek `rtw89` register,
DMA ring, and descriptor definitions referenced by this crate.

```text
Copyright (c) Realtek Semiconductor Corporation. All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software without
   specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

---

## 2. UMDF 2 `regproxy` Architectural Attribution (`raph559/winawdl`)

The user-mode PCIe register and DMA proxy architecture (`src/abi.rs`, `src/regproxy.rs`,
`src/win_regproxy.rs`, paired with `driver/regproxy`) is inspired by **`raph559/winawdl`**
(<https://github.com/raph559/winawdl>, MIT License), which demonstrated safe user-mode PCIe
BAR/DMA access via Windows UMDF 2 with automatic hardware DMA teardown on client close.

```text
MIT License — Attribution to raph559/winawdl contributors for the UMDF 2 regproxy pattern.
```

---

## 3. Realtek Binary Firmware Redistribution Requirements (`LICENCE.rtlwifi_firmware.txt`)

**No binary firmware blobs are committed to the JustDrop git repository.**

At runtime, `PcieFirmwareStore` (`src/firmware.rs`) loads externally provisioned firmware files
from installer- or user-supplied directories and enforces strict path safety (rejecting symlinks
and path traversal), size bounds, and SHA-256 allowlist/manifest verification before uploading
firmware to the PCIe adapter:

| Chipset | PCI ID | Firmware Relative Path | Upstream Source |
|---|---|---|---|
| RTL8852CE (`rtw89`, Wi-Fi 6E, hardware-verified) | `10EC:C852` | `rtw89/rtw8852c_fw-1.bin` | `linux-firmware` (`rtw89/rtw8852c_fw-1.bin`) |
| RTL8852BE (`rtw89`, Wi-Fi 6, bringup-ready) | `10EC:B852` | `rtw89/rtw8852b_fw-1.bin` | `linux-firmware` (`rtw89/rtw8852b_fw-1.bin`) |
| RTL8922AE (`rtw89`, Wi-Fi 7, bringup-ready) | `10EC:8922` | `rtw89/rtw8922a_fw-4.bin` | `linux-firmware` (`rtw89/rtw8922a_fw-4.bin`) |

Any installer, release package, or distribution that bundles or fetches Realtek binary firmware
files MUST accompany them with the verbatim **`LICENCE.rtlwifi_firmware.txt`** license file from
the upstream `linux-firmware` repository (`LICENSES/LICENCE.rtlwifi_firmware.txt`), preserving
Realtek's binary firmware redistribution copyright notice, disclaimer, and prohibition on
reverse-engineering or unauthorized modification.

---

## 4. Trademark Disclaimer

JustDrop is an independent open-source project and is not affiliated with, endorsed by, or
authorized by Realtek Semiconductor Corp., Intel Corporation, MediaTek Inc., Microsoft
Corporation, or Apple Inc. All trademarks belong to their respective owners.
