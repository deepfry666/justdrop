# Third-Party Notices (`justdrop-radio-proto`)

This crate (`justdrop-radio-proto`) is licensed under the MIT License (`MIT`), with the
internal Realtek `rtw89` descriptor wire codec (`src/rtw89_desc.rs`) carrying the
**BSD-3-Clause** attribution below. This crate contains **strictly permissive dependencies**
(zero GPL, AGPL, or LGPL crates).

---

## Realtek `rtw89` Descriptor Wire Layout Attribution (BSD-3-Clause)

The 48-byte TXWD and 32-byte long RXD little-endian bitfield layouts and 16-bit XOR checksum
convention implemented in `src/rtw89_desc.rs` follow the Realtek `rtw89` driver conventions
dual-licensed under `GPL-2.0 OR BSD-3-Clause`. JustDrop strictly elects the **BSD-3-Clause**
license option for these descriptor definitions:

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
