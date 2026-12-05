# 开源组件选型与许可证合规指南

> JustDrop 的核心原则：**尊重每一位上游开源作者的贡献，绝不做「去署名 Fork 换皮」，也不触碰任何许可证灰区。**

---

## 1. JustDrop 自身许可策略

- **主仓库 (`deepfry666/justdrop`)**：采用 **MIT License**。
- **核心前提**：主仓库内所有直接编译链接进主二进制（`justdrop-service`、`JustDrop.App`、`JustDrop.ShellExt`、`justdrop-radio-usb`）的依赖，**严格限制在宽松许可证（MIT / Apache-2.0 / BSD-2-Clause / BSD-3-Clause / ISC / MPL-2.0 文件级）** 范围内。
- **GPL 强传染组件处理原则**：任何衍生自 Linux 内核 Wi-Fi 驱动（如 `iwlwifi`、`mt76`、`ForbiddenItlwm`、`devourer`）或 GPL-3.0 协议栈的代码，**绝对禁止静态或动态链接入 MIT 核心进程**；必须遵守下方第 3 节的严格隔离方案。

---

## 2. 候选与选用开源组件清单

| 组件 / 上游项目 | 语言 | 许可证 | 复用方式 | 所属阶段 | 合规义务 |
|---|---|---|---|---|---|
| **[t4t5/owly](https://github.com/t4t5/owly)** (`owly-awdl`, `owly-airdrop`) | Rust | **MIT** | Cargo 依赖或明确标注来源的适配封装 | M1 | 保留版权声明与 MIT 原文，向上游回馈 Windows 适配改进 |
| **[Wintun](https://www.wintun.net/)** (`wintun.dll`) | C (预编译签名 DLL) | **Wintun Prebuilt License** (允许随任意项目再分发预编译签名二进制) | 运行时动态加载，不入库源码 | M1 | 打包时附带 Wintun 官方许可文本，构建脚本校验官方 SHA-256 与签名 |
| **[windows-rs](https://github.com/microsoft/windows-rs)** | Rust | **MIT / Apache-2.0** | Cargo 依赖（WinRT BLE、SetupAPI、DPAPI、Named Pipe、Service） | M1 | 保留标准依赖声明 |
| **[WinUI 3 / Windows App SDK](https://github.com/microsoft/WindowsAppSDK)** | C# / C++ | **MIT** | NuGet 依赖 | M1 | 保留标准依赖声明 |
| **Linux `rtw88` / `rtw89` (经由 [WirDrop](https://github.com/JungyoKim/WirDrop) 思路参考)** | Rust 移植 | **BSD-3-Clause**（注：Linux 内核中 Realtek `rtw88`/`rtw89` 驱动采用 `GPL-2.0 OR BSD-3-Clause` 双许可） | 仅基于 BSD-3-Clause 许可条款编写/移植 `justdrop-radio-usb` | M1 | 在 `crates/justdrop-radio-usb/NOTICE.md` 保留 Realtek 与上游 BSD-3-Clause 版权声明 |
| **Realtek USB 网卡固件 (`linux-firmware`)** | 二进制固件 | **Realtek Redistributable Firmware License** | 随 USB 后端安装包分发或按需哈希校验下载 | M1 | 附带 `LICENCE.rtlwifi_firmware.txt` 原文 |
| **[raph559/winawdl](https://github.com/raph559/winawdl) (`driver/regproxy`)** | C++ (UMDF 2) | **MIT** | 参考或复用 UMDF 2 寄存器代理架构 | M3 | 保留 MIT 版权声明与作者致谢 |
| **[JungyoKim/WirDrop](https://github.com/JungyoKim/WirDrop) (`appleid` / `appleid-anisette`)** | Rust | **MIT** | 参考或作为独立 crate 复用 | M3 | 保留 MIT 版权声明与 AltServer/SideStore 协议致谢 |
| **Intel / MTK / Realtek PCIe 用户态无线电驱动**（参考 `iwxradio` / `mt76` / `devourer`） | C / C++ | **GPL-2.0-only** | **独立仓库 + 独立可执行插件进程**（见第 3 节） | M3 | 完整公开 GPL-2.0 对应源码、附带 GPL-2.0 全文与固件再分发许可 |

> **明确不采用的组件**：
> - ❌ `seemoo-lab/owl`（C，GPL-3.0）：已被 MIT 许可、纯 Rust 的 `owly-awdl` 替代，减少 C/Windows 移植维护与 GPL-3.0 传染风险。
> - ❌ `seemoo-lab/opendrop`（Python，GPL-3.0）：需要捆绑 Python 运行时，体积大且维护成本高，已被 `owly-airdrop` 替代。
> - ❌ `TAP-Windows6`（M1/M2 不引入）：M1/M2 采用 USB 独立无线电或按需接管模式，暂不自研用户态 WPA2/WPA3 站点协议栈与以太网桥接，大幅降低个人维护复杂度。

---

## 3. GPL 与 MIT 的严格边界隔离策略（核心合规红线）

参考 `raph559/winawdl` 的成熟工程实践，JustDrop 对 Phase 2（M3）可能引入的内置 PCIe 无线电驱动设立**硬隔离红线**：

1. **协议与代码仓库隔离**：
   - `justdrop-radio-proto`（定义命名管道控制报文与共享内存帧环结构）以 **MIT** 发布，作为纯数据交换契约（不包含任何芯片寄存器或 GPL 代码）。
   - 若未来开发基于 `ForbiddenItlwm` / `mt76` / `devourer` 的内置网卡驱动，必须放在**独立的 GPL-2.0 仓库**（例如 `justdrop-radio-plugins`），单独编译为独立可执行文件（如 `justdrop-radio-intel.exe`）。
2. **运行时进程隔离（Arm's-Length IPC）**：
   - `justdrop-service` 与 GPL 无线电插件以**独立操作系统进程**运行，仅通过公开文档化的标准二进制帧通道交换原始 802.11 帧与通用信道控制命令，不共享内部数据结构，不进行符号链接。
3. **透明的打包与源码交付**：
   - 任何随安装包一并分发（或由插件管理器下载）的 GPL-2.0 无线电插件，均在安装目录 `licenses/` 中附带完整许可证文本、第三方版权声明及精确对应的 Git Commit / 源码下载链接，确保 100% 满足 GPL-2.0 第 3 条源码提供义务。
4. **备选全开源合规兜底**：
   - 如果未来 JustDrop 决定全面开源且内置网卡后端成为默认唯一主路径，亦可在保持主仓库历史清晰的前提下评估整包采用 GPL-2.0/GPL-3.0 兼容发行，绝不在许可证不清的情况下对外发布闭源混合二进制。

---

## 4. 商标与法律免责规范

- 应用内、文档与安装包均需明确标注：
  - JustDrop 与 Apple Inc.、Microsoft Corporation、Intel、MediaTek、Realtek 无任何隶属或授权关系。
  - `AirDrop`、`iPhone`、`iPad`、`Mac` 为 Apple Inc. 商标；界面与对外宣传统一使用 **JustDrop** 品牌，仅在描述互操作能力时客观提及「兼容 Apple 原生 AirDrop」。
- 每次发版前，CI 自动执行第三方许可证清单生成（`cargo-about` / NuGet license audit），自动输出 `THIRD_PARTY_NOTICES.md` 并随安装包发布。
