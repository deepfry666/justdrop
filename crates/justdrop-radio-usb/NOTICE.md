# Third-Party Notices & Firmware License Hygiene (`justdrop-radio-usb`)

This crate (`justdrop-radio-usb`) is dual-licensed under `MIT OR BSD-3-Clause` and contains
**strictly permissive dependencies** (no GPL, AGPL, or LGPL crates such as `rusb` or `libusb1-sys`).

---

## 1. Realtek `rtw88` / `rtw89` Register & Descriptor Conventions (BSD-3-Clause Lineage)

The register addresses, hardware initialization sequences, and TX/RX descriptor bit-field layouts
implemented in `src/rtw88.rs` (RTL8812BU / RTL8822BU) and `src/rtw89.rs` (RTL8912AU / RTL8922AU)
follow the conventions of the Realtek `rtw88` and `rtw89` wireless drivers in the Linux kernel,
which are dual-licensed under `GPL-2.0 OR BSD-3-Clause`.

JustDrop strictly elects the **BSD-3-Clause** license option for all Realtek register and
descriptor definitions referenced by this crate.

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

## 2. Architectural Attribution

- **WirDrop** (<https://github.com/JungyoKim/WirDrop>, MIT License): architectural inspiration
  for running Realtek `rtw88` / `rtw89` USB adapters in user space over Windows WinUSB alongside
  AWDL / AirDrop.

---

## 3. Realtek Binary Firmware Redistribution Requirements (`LICENCE.rtlwifi_firmware.txt`)

**No binary firmware blobs are committed to the JustDrop git repository.**

At runtime, `FirmwareStore` (`src/firmware.rs`) loads external firmware files from user- or
installer-provisioned directories and verifies their size and SHA-256 digest against an allowlist
or signed manifest before downloading them to the USB adapter:

| Chipset | Firmware Relative Path | Upstream Source |
|---|---|---|
| RTL8812BU / RTL8822BU (`rtw88`) | `rtw88/rtw8822b_fw.bin` | `linux-firmware` (`rtw88/rtw8822b_fw.bin`) |
| RTL8912AU / RTL8922AU (`rtw89`) | `rtw89/rtw8922a_fw-4.bin` | `linux-firmware` (`rtw89/rtw8922a_fw-4.bin`) |

Any installer, release package, or distribution that bundles or fetches Realtek binary firmware
files MUST accompany them with the verbatim **`LICENCE.rtlwifi_firmware.txt`** license file from
the upstream `linux-firmware` repository, preserving Realtek's binary firmware redistribution
copyright notice, disclaimer, and prohibition on reverse-engineering or unauthorized modification.

---

## 4. Trademark Disclaimer

JustDrop is an independent open-source project and is not affiliated with, endorsed by, or
authorized by Realtek Semiconductor Corp., TP-Link, ASUS, Netgear, D-Link, Edimax, Linksys,
Microsoft Corporation, or Apple Inc. All trademarks belong to their respective owners.
