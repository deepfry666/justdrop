# JustDrop

<p align="center">
  <strong>Just drop it.</strong><br/>
  一款轻量、精致的 Windows 原生隔空投送工具 — 让 iPhone、iPad、Mac 无需安装任何 App，即可通过系统原生 AirDrop 与 Windows 双向互传文件。
</p>

<p align="center">
  简体中文 · <a href="README.en.md">English</a> · <a href="docs/ARCHITECTURE.md">系统架构</a> · <a href="docs/RESEARCH.md">技术调研</a> · <a href="docs/LICENSING.md">开源合规</a> · <a href="docs/ROADMAP.md">开发路线</a>
</p>

---

## 为什么做 JustDrop？

在 Windows 上实现**真正的原生 Apple AirDrop**（基于 AWDL + BLE + mDNS + HTTPS/TLS，而非局域网替代方案）长期面临三大痛点：

1. **体验割裂或过度臃肿**：部分工具为覆盖过多互传协议叠加了多套语言运行时（C++ / C# / Python / Rust 混编），后台常驻内存高、架构复杂、维护成本陡增。
2. **驱动与安全门槛**：传统方案依赖 Linux 虚拟机、外置复杂配置或关闭 Secure Boot / 开启测试签名，普通用户望而却步。
3. **兼容性黑盒**：用户往往在安装并接管网卡后才发现硬件不支持或断网，缺少安装前的清晰诊断与一键兜底回退机制。

**JustDrop** 的设计哲学是 **「专注、轻量、原生、可长期维护」**：

- **专注原生 AirDrop**：只把 Windows ↔ iPhone / iPad / Mac 的原生隔空投送做到极致，不堆砌无关协议。
- **原生 Windows 11 质感**：Fluent 2 / Mica 视觉语言，自动跟随系统深浅色主题，原生支持中英文切换。
- **极低后台占用**：常驻 Rust 服务与轻量托盘架构，非活跃状态下仅占用极少内存与 CPU，不引入 Electron 或常驻 WebView2。
- **透明硬件诊断**：内置无线网卡与蓝牙兼容性检测器，提前识别 PCIe / USB 网卡型号、蓝牙广播能力与系统权限，支持与不支持一目了然。
- **独立且合规的工程体系**：基于统一协议抽象层合理复用成熟开源组件，严格隔离并遵守各上游开源许可证，形成可由个人开发者长期稳定演进的产品体系。

---

## 核心功能规划

| 模块 | 目标能力 |
|---|---|
| **双向原生 AirDrop** | iPhone / iPad / Mac 系统原生分享面板直接发现与发送，无需在 Apple 设备安装任何软件 |
| **系统托盘常驻 & 开机自启** | 后台低占用静默守护，无 UAC 弹窗打扰；支持一键切换可见性（关闭 / 所有人 10 分钟 / 仅限联系人） |
| **资源管理器右键发送** | Windows 11 现代一级右键菜单 **「使用 JustDrop 发送」**，支持多文件、图片与链接 |
| **精致传输进度与通知** | 屏幕边缘轻量进度卡片（实时速率、剩余时间、一键取消）与接收确认卡片，收到图片可预览并一键复制剪贴板 |
| **无线网卡兼容性检测** | 一键扫描本机 PCIe / CNVi / USB 无线网卡与蓝牙 LE 广播支持度，给出分级支持结论与硬件建议 |
| **双语与深浅色主题** | 简体中文 / English 实时切换，跟随 Windows 浅色 / 深色主题与系统强调色 |
| **安全与一键恢复** | 文件路径消毒 + Mark-of-the-Web (`Zone.Identifier`) 标记；防火墙严格限定 `awdl0` 链路本地地址；异常断网一键归还 Windows 原厂 Wi-Fi |

---

## 技术架构概览

JustDrop 采用 **「Rust 统一核心服务 + 可插拔无线电抽象层（RAL）+ 原生 Windows 11 UI」** 的清晰分层设计：

```mermaid
flowchart TB
    subgraph UI["用户会话层（非特权）"]
        App["JustDrop UI（WinUI 3 / Fluent 2）<br/>托盘常驻 · 进度卡片 · 诊断向导 · 设置"]
        Shell["资源管理器扩展（IExplorerCommand）<br/>Windows 11 一级右键发送"]
    end

    subgraph Core["系统服务层 · justdrop-service（Rust）"]
        Ctrl["控制面 IPC（ACL 保护命名管道）<br/>配置 · 状态 · 诊断 · 恢复看门狗"]
        AirDrop["AirDrop 协议栈（基于 MIT owly-airdrop）<br/>mDNS · TLS/HTTPS · Ask/Upload · 路径消毒 · MotW"]
        BLE["BLE 广播与发现（WinRT windows-rs）"]
        AWDL["AWDL 协议引擎（基于 MIT owly-awdl）<br/>信道同步 · 帧调度 · Wintun awdl0 IPv6"]
        RAL["无线电抽象层 Radio Abstraction Layer<br/>统一 IPC / 无锁共享内存帧协议（MIT）"]
    end

    subgraph Radio["可插拔无线电后端（进程隔离）"]
        USB["后端 A · justdrop-radio-usb（WinUSB，MIT/BSD-3）<br/>外置兼容 USB 网卡 · 零驱动签名 · 不断原有 Wi-Fi"]
        PCIe["后端 B · PCIe 用户态插件（独立进程，GPL-2.0 隔离）<br/>经 UMDF regproxy 驱动笔记本内置 Intel / MTK / Realtek 网卡"]
    end

    App <-->|"Named Pipe"| Ctrl
    Shell -->|"激活 / 传参"| App
    Ctrl --- AirDrop
    Ctrl --- BLE
    AirDrop <--> AWDL
    AWDL <--> RAL
    RAL <-->|"控制管道 + SHM"| USB
    RAL <-->|"控制管道 + SHM"| PCIe
```

详细设计请参阅：
- 📘 [开源生态调研与对比分析](docs/RESEARCH.md) — 深度拆解 NekoDrop、winawdl、WirDrop 与 owly 的架构、性能与维护经验
- 🏗️ [系统架构与安全设计](docs/ARCHITECTURE.md) — 进程边界、数据/控制面、文件安全、隐私脱敏与网络恢复机制
- ⚖️ [开源组件选型与许可证合规指南](docs/LICENSING.md) — MIT / BSD-3-Clause / GPL 边界隔离策略与第三方声明规范
- 📡 [无线网卡兼容性检测与分级规范](docs/COMPATIBILITY.md) — 网卡分级标准、检测逻辑与不支持场景的优雅引导
- 🎨 [UI / UX 视觉与交互规范](docs/UI_DESIGN.md) — Fluent 2 设计体系、托盘/浮层交互、深浅色与双语规范
- 🗺️ [个人开发者长期维护开发路线图](docs/ROADMAP.md) — M0 至 M4 分阶段里程碑与成本控制策略
- 📋 架构决策记录：[ADR-0001 技术栈选型](docs/adr/0001-tech-stack.md) · [ADR-0002 可插拔无线电抽象层](docs/adr/0002-radio-abstraction.md)

---

## 当前状态

> **Stage: M1 (`v0.1.0-alpha` — Core Engine, Diagnostics & CLI Ready; Hardware Soak Pending)**
>
> 已完成 6 个核心 Rust Crate（`justdrop-radio-proto`、`justdrop-diag`、`justdrop-core`、`justdrop-service`、`justdrop-radio-usb`、`justdrop-cli`）与 GitHub Actions 无硬件 CI 流水线：支持跨平台硬件兼容诊断与隐私脱敏报告、无锁共享内存 RAL 环回、AWDL + AirDrop 端到端环回自检、路径消毒与 MotW 标记、SDDL ACL 服务控制面及 `awdl0` 防火墙隔离。当前待在 Windows 实体机上完成 Tier 1 USB 网卡与 iPhone / Mac 的 1 GB 真机传输压测，随后进入 M2 WinUI 3 桌面端开发。

---

## 开发与验证（Quick Start）

需要安装 Rust 工具链（Edition 2024，支持 Windows / macOS / Linux 进行无硬件构建与回归验证）：

```bash
# 1. 运行全仓库单元测试、安全测试、SPSC 压测与无硬件 AWDL + AirDrop 环回端到端测试
cargo test --workspace

# 2. 运行硬件兼容性诊断（支持 --lang zh-CN|en-US、--json、--mock-tier 1..4、--export-redacted <dir>）
cargo run --package justdrop-cli --bin justdrop -- diag

# 3. 执行无硬件 M1 端到端自检（双节点 MockRadio AWDL + IPv6 环回 AirDrop 多文件/Live Photo + MotW 与 SHA-256 校验）
cargo run --package justdrop-cli --bin justdrop -- loopback-test

# 4. 探测本机 Tier 1 USB 无线电网卡（RTL8812BU / RTL8912AU，无物理网卡时可加 --mock）
cargo run --package justdrop-cli --bin justdrop -- radio-probe

# 5. 一键清理无线电进程、awdl0 防火墙规则与崩溃恢复标记（可加 --dry-run 预览）
cargo run --package justdrop-cli --bin justdrop -- restore-wifi --dry-run
```

---

## 许可与免责声明

- JustDrop 仓库核心代码与文档默认采用 **[MIT License](LICENSE)** 授权；可插拔无线电后端与第三方依赖严格保留各自上游许可证，详情见 [docs/LICENSING.md](docs/LICENSING.md)。
- JustDrop 为独立开源项目，与 Apple Inc.、Microsoft Corporation 及各无线网卡厂商无任何关联或背书。AirDrop、iPhone、iPad、Mac 为 Apple Inc. 注册商标。
