# 开源生态深度调研与对比分析

> 调研基准时间：2026 年 12 月。本报告基于对相关开源仓库源码结构、架构文档与许可证文本的直接核验，旨在为 **JustDrop** 的独立技术路线提供一手决策依据。

---

## 1. Windows 原生 AirDrop 的技术本质

Apple 原生 AirDrop 并非普通局域网 HTTP 传输，而是由四层协议紧密配合构成：

1. **蓝牙低功耗唤醒（BLE）**：发送方广播 Apple Continuity AirDrop 报文（包含联系人短哈希或开放广播标志），唤醒处于待机/亮屏状态的 Apple 设备开启 AWDL。
2. **AWDL 链路层（Apple Wireless Direct Link）**：运行在 5 GHz 信道（主要是 ch 44 / ch 149，以及 2.4 GHz ch 6）上的专有 802.11 私有帧时分复用协议。**Windows 原厂 Wi-Fi 驱动（WDI / WiFiCx / NDIS）不开放原始 802.11 帧注入、自定义信道跳频与 AWDL Action 帧收发能力**，这是 Windows 长期无法原生支持 AirDrop 的根因。
3. **IPv6 链路本地网络与 mDNS 发现**：在 AWDL 之上建立 `fe80::/64` 链路本地 IPv6 虚拟网卡（`awdl0`），通过 `_airdrop._tcp.local` mDNS 记录交换设备名、机型、支持能力与身份哈希。
4. **HTTPS/TLS 控制与流式文件传输（Port 8771）**：使用 Apple 签发证书（或无账号时的自签证书，仅限「所有人」）建立双向/单向 TLS 连接，依次执行 `/Discover` → `/Ask` → `/Upload`（`cpio` 流式归档，支持 Live Photo / HEIC / 多文件）。

---

## 2. 代表性开源项目横向对比

| 维度 | **NekoDrop** (`zheznanohana/nekodrop`) | **winawdl** (`raph559/winawdl`) | **WirDrop** (`JungyoKim/WirDrop`) | **owly** (`t4t5/owly`) |
|---|---|---|---|---|
| **定位** | 多生态全能互传（AirDrop + 安卓互传 + 小米 + Quick Share + 华为 + LocalSend + 中继） | Windows 内置网卡 AWDL/AirDrop 研究性实现 | Windows 11 极简原生 AirDrop 工具 | 跨平台（主 Linux）Rust 原生 AWDL + AirDrop 协议栈 |
| **编程语言** | C++ + C# (WPF) + Python + Rust（4 种语言混编） | C# + C + C++ + Python（4 种语言混编） | **纯 Rust**（单语言） | **纯 Rust**（单语言） |
| **开源许可** | **GPL-2.0**（整体强传染） | MIT 核心 + GPL-2.0 (`radio`) + GPL-3.0 (`awdl`) | **MIT** + BSD-3-Clause (`rtw88`/`rtw89`) | **MIT** |
| **无线电路径** | **笔记本内置 PCIe/CNVi 网卡**：UMDF `regproxy` + 4 套用户态驱动（Intel `iwxradio` / MTK `mtradio` & `mtkradio` / Realtek `devourer` & `rtw89radio`） | **笔记本内置 Realtek RTL8852CE**：首创 UMDF 2 `regproxy` + `devourer` | **外置 USB 网卡**（RTL8912AU / RTL8812BU）：基于系统自带 **WinUSB**，无自定义驱动 | Linux `nl80211` / 兼容驱动 |
| **是否需要关闭 Secure Boot** | 否（UMDF 用户态 + 本机自签） | 否（UMDF 用户态 + 本机自签） | 否（直接复用微软签名 WinUSB） | N/A (Linux) |
| **并发上网能力** | Intel & 部分 MTK 支持单卡并发（需维护用户态 WPA2 站点 + TAP 桥接）；Realtek 按需接管（期间断网） | 仅按需接管（开启期间 Wi-Fi 断开） | **天然并发**（USB 网卡专跑 AirDrop，内置 Wi-Fi 完全不受影响） | 视网卡驱动而定 |
| **AWDL 协议栈** | `awdld`（基于 C 语言 `seemoo-lab/owl`，GPL-3.0） | `awdld`（基于 `seemoo-lab/owl`，GPL-3.0） | **`owly-awdl`**（Rust，MIT） | **`owly-awdl`**（Rust，MIT） |
| **AirDrop 协议栈** | Python 引擎（源自 `winawdl/airdrop`）+ Rust `appleid` | Python 引擎（源自 `omdrop`，MIT） | **`owly-airdrop`** + Rust `appleid`（MIT） | **`owly-airdrop`**（Rust，MIT） |
| **实测最高速率** | Intel AX201 ~53 MB/s；RTL8922AE 22–33 MB/s；MT7902 ~15 MB/s | RTL8852CE 9–16 MB/s | BE6500UA（Wi-Fi 6）收 51–57 MB/s、发 61–80 MB/s；T3U Nano 22–26 MB/s | Wi-Fi 6 HE80 高吞吐 |
| **UI 形态** | C# WPF 雷达主窗口 + 托盘 + 悬浮窗 + 右键菜单 | C# 桌面单窗 + 角落提示卡片 | 托盘 + WinUI 3 菜单 + Direct2D/Composition 灵动岛卡片 + 右键菜单 | CLI / 第三方栏插件 |
| **Contacts Only** | 支持（复用 WirDrop MIT `appleid`） | 不支持 | 支持（MIT `appleid` + DPAPI，不存密码） | 持续演进中 |
| **安全实践** | 隐私脱敏诊断报告、一键恢复 Wi-Fi、权限边界校验 | Mark-of-the-Web 标记、Firewall 仅限链路本地、自动删本机签名私钥 | DPAPI 保护会话、无内核驱动、WinUI 3 无障碍支持 | 内存安全（Rust） |

> 注：历史经典项目 `seemoo-lab/owl`（C，GPL-3.0）与 `seemoo-lab/opendrop`（Python，GPL-3.0）奠定了社区对 AWDL/AirDrop 协议的逆向基础，但在 Windows 工程落地中，**Rust 实现的 MIT 协议栈 `owly` 已全面超越「C `owl` + Python `opendrop`」组合**（零 Python 运行时包袱、更高吞吐、内存安全、许可清晰）。

---

## 3. 核心洞察：为什么不能简单 Fork 换皮？

对个人开发者而言，直接 Fork 任一项目都会立即继承其历史包袱：

1. **直接 Fork NekoDrop 的风险**：
   - **维护面积过大**：6 种互传协议 + 规则中继 + 4 套自研/移植芯片驱动 + 4 种语言构建链路（MSBuild + CMake + Python + Cargo），个人开发者极易陷入无休止的兼容修补与依赖更新。
   - **许可证锁定**：由于 GPL-2.0 的 `iwxradio` 与整个仓库紧密耦合，衍生仓库必须整体保持 GPL-2.0，难以形成独立的组件生态与清晰的边界。
   - **运行时沉重**：同时分发 .NET 运行时与嵌入式 Python，压缩体积、后台内存和杀毒软件误报治理成本高。
2. **直接 Fork winawdl 的风险**：
   - 定位是科研验证代码（Research code），仅支持单一 Realtek 网卡、缺少 Contacts Only、混合 4 种语言。
3. **直接 Fork WirDrop 的局限**：
   - 仅支持外置 USB 网卡（两款特定型号），缺少笔记本内置网卡扩展架构与通用兼容性检测向导；
   - UI 层直接手写底层 Direct2D / Composition 渲染（`crates/island`），虽极致轻量，但扩展设置页、诊断向导、多语言复杂表单的维护成本偏高。

---

## 4. JustDrop 的差异化吸纳策略

| 技术层 | 借鉴来源 | JustDrop 的独立设计决策 |
|---|---|---|
| **AWDL & AirDrop 引擎** | `t4t5/owly` (MIT) | 直接复用 Rust 生态的 `owly-awdl` + `owly-airdrop` + `Wintun`，彻底告别 Python 运行时与 GPL-3.0 `owl` 守护进程 |
| **无线电驱动架构** | `WirDrop` (WinUSB) + `winawdl` (UMDF `regproxy` & 进程隔离思想) | 设计统一的 **无线电抽象层（RAL）**：**Phase 1 先落零风险、不断网、MIT/BSD 友好的 WinUSB 外置网卡后端**，**Phase 2 再以严格进程隔离的可选插件形式接入 UMDF `regproxy` 内置 PCIe 网卡后端**（优先覆盖高市占率 Intel AX200/AX201/AX210/AX211） |
| **Apple ID 联系人模式** | `WirDrop` `appleid` (MIT) | Phase 3 接入，凭证严格通过 Windows DPAPI 绑定当前用户，永不存储明文密码 |
| **桌面体验与交互** | `WirDrop` 极简卡片 + `NekoDrop` 一键恢复/脱敏诊断 | 统一采用 **WinUI 3 (Fluent 2 / Mica)** 构建原生 Windows 11 界面，主窗口按需加载、托盘常驻低内存；并把 **网卡兼容性检测向导** 与 **一键恢复 Wi-Fi** 做到产品第一入口 |
| **安全基线** | `winawdl` 安全设计 | 默认启用 Mark-of-the-Web (`Zone.Identifier`)、严格 `awdl0` Link-Local 防火墙策略、`cpio` 路径穿越消毒、ACL 受限命名管道 |
