<!-- AUTO-GENERATED FILE — DO NOT EDIT MANUALLY. -->
<!-- Source of truth: crates/justdrop-diag/src/database.rs -->
<!-- Regenerate with: python3 scripts/generate-compat-matrix.py -->

# JustDrop 硬件兼容性矩阵（自动生成）

> 本矩阵由 [`scripts/generate-compat-matrix.py`](../scripts/generate-compat-matrix.py) 直接从 [`crates/justdrop-diag/src/database.rs`](../crates/justdrop-diag/src/database.rs) 解析生成，共收录 **43** 条精确硬件 ID 规则。安装前可在 Windows 上免管理员权限运行 `justdrop diag` 自动识别本机网卡与蓝牙 LE 能力。

## Tier 1 — 推荐 · 独立 USB 无线电（零断网 / 微软签名 WinUSB）

专卡运行 AWDL，完全不干扰主板内置 Wi-Fi；无需自定义驱动签名。

| 硬件 ID | 芯片型号 | 厂商 / 代表设备 | 规格 | 里程碑 | 验证状态 / 备注 |
|---|---|---|---|---|---|
| `USB\VID_0BDA&PID_8912` | Realtek RTL8912AU | Realtek — Realtek RTL8912AU Reference / OEM USB Wi-Fi 6 | Wi-Fi 6 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_2357&PID_0146` | Realtek RTL8912AU | TP-Link (Realtek) — TP-Link BE6500UA | Wi-Fi 6 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_2357&PID_0141` | Realtek RTL8912AU | TP-Link (Realtek) — TP-Link Archer TXE (RTL8912AU OEM) | Wi-Fi 6 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_35BC&PID_0108` | Realtek RTL8912AU | Realtek OEM — OEM RTL8912AU USB Wi-Fi 6 Adapter | Wi-Fi 6 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_0BDA&PID_B812` | Realtek RTL8812BU | Realtek — Realtek RTL8812BU / RTL8822BU Reference USB | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_0BDA&PID_B82C` | Realtek RTL8812BU | Realtek — Realtek RTL8812BU OEM USB | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_2357&PID_012D` | Realtek RTL8812BU | TP-Link (Realtek) — TP-Link Archer T3U | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_2357&PID_012E` | Realtek RTL8812BU | TP-Link (Realtek) — TP-Link Archer T3U Plus | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_2357&PID_0138` | Realtek RTL8812BU | TP-Link (Realtek) — TP-Link Archer T3U Nano | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_2357&PID_0115` | Realtek RTL8812BU | TP-Link (Realtek) — TP-Link Archer T4U v3 | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_0B05&PID_184C` | Realtek RTL8812BU | ASUS (Realtek) — ASUS USB-AC53 Nano | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_0B05&PID_1841` | Realtek RTL8812BU | ASUS (Realtek) — ASUS USB-AC55 B1 | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_7392&PID_B822` | Realtek RTL8812BU | Edimax (Realtek) — Edimax EW-7822ULC | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_7392&PID_C822` | Realtek RTL8812BU | Edimax (Realtek) — Edimax EW-7822UTC | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_0846&PID_9055` | Realtek RTL8812BU | Netgear (Realtek) — Netgear A6150 | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_13B1&PID_0043` | Realtek RTL8812BU | Linksys (Realtek) — Linksys WUSB6400M | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_2001&PID_331C` | Realtek RTL8812BU | D-Link (Realtek) — D-Link DWA-182 Rev D1 | Wi-Fi 5 | M1 | Bringup 就绪（内置 BSD-3-Clause WinUSB 后端） |
| `USB\VID_0BDA&PID_1A2B` | Realtek USB Wi-Fi (Virtual CD-ROM Mode) | Realtek — Realtek RTL8812BU / RTL8912AU (Pre-ModeSwitch) | USB Wi-Fi (ModeSwitch Required) | M1 | Bringup 就绪 · 需先切换 USB 模式（虚拟光驱） |
| `USB\VID_0BDA&PID_1A2C` | Realtek USB Wi-Fi (Virtual CD-ROM Mode) | Realtek — Realtek USB Wi-Fi Adapter (Pre-ModeSwitch) | USB Wi-Fi (ModeSwitch Required) | M1 | Bringup 就绪 · 需先切换 USB 模式（虚拟光驱） |

## Tier 2 — 内置 PCIe / CNVi 支持（按需接管 · UMDF 2 `regproxy`）

使用主板或笔记本内置无线网卡（有线网用户零断网；纯 Wi-Fi 用户支持空闲自动释放与传完自动还原原厂 Wi-Fi）。其中 **Realtek RTL8852CE (`10EC:C852`)** 已完成实机双向 AirDrop 验证（VHT80 2SS + A-MPDU），**Realtek RTL8852BE (`10EC:B852`)** 与 **RTL8922AE (`10EC:8922`)** 已内建 BSD-3-Clause `justdrop-radio-pcie` 后端（Bringup 就绪）。

| 硬件 ID | 芯片型号 | 厂商 / 代表设备 | 规格 | 里程碑 | 验证状态 / 备注 |
|---|---|---|---|---|---|
| `PCI\VEN_8086&DEV_2723` | Intel Wi-Fi 6 AX200 | Intel — Intel Wi-Fi 6 AX200 | Wi-Fi 6 | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_02F0` | Intel Wi-Fi 6 AX201 | Intel — Intel Wi-Fi 6 AX201 (CNVi) | Wi-Fi 6 | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_06F0` | Intel Wi-Fi 6 AX201 | Intel — Intel Wi-Fi 6 AX201 (CNVi) | Wi-Fi 6 | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_A0F0` | Intel Wi-Fi 6 AX201 | Intel — Intel Wi-Fi 6 AX201 (CNVi) | Wi-Fi 6 | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_43F0` | Intel Wi-Fi 6 AX201 | Intel — Intel Wi-Fi 6 AX201 (CNVi) | Wi-Fi 6 | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_34F0` | Intel Wi-Fi 6 AX201 | Intel — Intel Wi-Fi 6 AX201 (CNVi) | Wi-Fi 6 | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_2725` | Intel Wi-Fi 6E AX210 | Intel — Intel Wi-Fi 6E AX210 | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_51F0` | Intel Wi-Fi 6E AX211 | Intel — Intel Wi-Fi 6E AX211 (CNVi) | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_51F1` | Intel Wi-Fi 6E AX211 | Intel — Intel Wi-Fi 6E AX211 (CNVi) | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_54F0` | Intel Wi-Fi 6E AX211 | Intel — Intel Wi-Fi 6E AX211 (CNVi) | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_7AF0` | Intel Wi-Fi 6E AX211 | Intel — Intel Wi-Fi 6E AX211 (CNVi) | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_8086&DEV_7E40` | Intel Wi-Fi 6E AX211 | Intel — Intel Wi-Fi 6E AX211 (CNVi) | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_14C3&DEV_7902` | MediaTek MT7902 | MediaTek — MediaTek Wi-Fi 6E MT7902 | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_14C3&DEV_0616` | MediaTek MT7922 | MediaTek — MediaTek Wi-Fi 6E MT7922 (RZ616) | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_14C3&DEV_7922` | MediaTek MT7922 | MediaTek — MediaTek Wi-Fi 6E MT7922 | Wi-Fi 6E | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_14C3&DEV_7925` | MediaTek MT7925 | MediaTek — MediaTek Wi-Fi 7 MT7925 (RZ717) | Wi-Fi 7 | M3 | 已收录（待独立驱动插件） |
| `PCI\VEN_10EC&DEV_C852` | Realtek RTL8852CE | Realtek — Realtek Wi-Fi 6E RTL8852CE | Wi-Fi 6E | M3 | **已实机验证**（双向 AirDrop + VHT80 2SS / A-MPDU） |
| `PCI\VEN_10EC&DEV_B852` | Realtek RTL8852BE | Realtek — Realtek Wi-Fi 6 RTL8852BE | Wi-Fi 6 | M3 | Bringup 就绪（内置 BSD-3-Clause `rtw89` PCIe 后端） |
| `PCI\VEN_10EC&DEV_8922` | Realtek RTL8922AE | Realtek — Realtek Wi-Fi 7 RTL8922AE | Wi-Fi 7 | M3 | Bringup 就绪（内置 BSD-3-Clause `rtw89` PCIe 后端） |

## Tier 3 — 实验性支持（Wi-Fi 7 变体 / 需手动开启实验开关）

芯片家族可识别但尚未完成完整实机回归测试。

| 硬件 ID | 芯片型号 | 厂商 / 代表设备 | 规格 | 里程碑 | 验证状态 / 备注 |
|---|---|---|---|---|---|
| `PCI\VEN_8086&DEV_272B` | Intel Wi-Fi 7 BE200 | Intel — Intel Wi-Fi 7 BE200 | Wi-Fi 7 | M3+ | 实验性收录 |
| `PCI\VEN_8086&DEV_A840` | Intel Wi-Fi 7 BE201 | Intel — Intel Wi-Fi 7 BE201 (CNVi) | Wi-Fi 7 | M3+ | 实验性收录 |
| `PCI\VEN_8086&DEV_E440` | Intel Wi-Fi 7 BE201 | Intel — Intel Wi-Fi 7 BE201 (Lunar Lake CNVi) | Wi-Fi 7 | M3+ | 实验性收录 |
| `PCI\VEN_14C3&DEV_7927` | MediaTek MT7927 | MediaTek — MediaTek Wi-Fi 7 MT7927 (RZ738) | Wi-Fi 7 | M3+ | 实验性收录 |
| `PCI\VEN_10EC&DEV_8821` | Realtek RTL8821AE | Realtek — Realtek 8821AE Wireless LAN 802.11ac PCI-E NIC | Wi-Fi 5 | M3+ | Bringup 就绪（实验性 BSD-2-Clause `rtwn` PCIe 后端 · 需手动开启 Tier 3 实验模式） |

## Tier 4 — 暂不支持（需加装 Tier 1 USB 无线网卡）

高通（`17CB:*` / `168C:*`）、博通（`14E4:*`）及老旧 802.11n 网卡缺少开源用户态驱动路径。

_（按厂商通配符规则判定：Qualcomm `17CB:*` / `168C:*`、Broadcom `14E4:*` 及未知网卡均自动归入 Tier 4。）_

---

## VPN / 虚拟网卡共存说明

JustDrop 的虚拟网卡 `awdl0` 严格仅绑定链路本地 IPv6（`fe80::/64`）且永不修改系统默认网关，可与以下常见 VPN Wintun 虚拟网卡直接共存，不会被 `justdrop diag` 误报为冲突：

- **Tailscale Tunnel** / **WireGuard**
- **Meta Tunnel** / **Clash** / **Mihomo** / **Sing-Box**
- **ZeroTier**

仅当检测到其他 AWDL 工具残留的 `awdl*` / `WinAWDL` / `NekoDrop` / `WirDrop` 虚拟网卡时，诊断器才会提示清理。
