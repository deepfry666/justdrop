<p align="center">
  <img src="assets/brand/justdrop-banner.png" alt="JustDrop — Native Apple AirDrop for Windows 11" width="840"/>
</p>

<p align="center">
  <strong>Just drop it.</strong><br/>
  一款轻量、精致的 Windows 原生隔空投送工具 — 让 iPhone、iPad、Mac 无需安装任何 App，即可通过系统原生 AirDrop 与 Windows 双向互传文件。
</p>

<p align="center">
  简体中文 · <a href="README.en.md">English</a> · <a href="docs/ARCHITECTURE.md">系统架构</a> · <a href="docs/COMPATIBILITY_MATRIX.md">硬件矩阵</a> · <a href="docs/TROUBLESHOOTING.md">故障排查</a> · <a href="docs/LICENSING.md">开源合规</a> · <a href="docs/ROADMAP.md">开发路线</a>
</p>

---

## 为什么做 JustDrop？

在 Windows 上实现**真正的原生 Apple AirDrop**（基于 AWDL + BLE + mDNS + HTTPS/TLS，而非局域网替代方案）长期面临三大痛点：

1. **体验割裂或过度臃肿**：部分工具为覆盖过多互传协议叠加了多套语言运行时（C++ / C# / Python / Rust 混编），后台常驻内存高、架构复杂、维护成本陡增。
2. **驱动与安全门槛**：传统方案依赖 Linux 虚拟机、外置复杂配置或关闭 Secure Boot / 开启测试签名，普通用户望而却步。
3. **兼容性黑盒**：用户往往在安装并接管网卡后才发现硬件不支持或断网，缺少安装前的清晰诊断与一键兜底回退机制。

**JustDrop** 的设计哲学是 **「专注、轻量、原生、可长期维护」**：

- **专注原生 AirDrop**：只把 Windows ↔ iPhone / iPad / Mac 的原生隔空投送做到极致，不堆砌无关协议。
- **原生 Windows 11 质感**：.NET 8 WinUI 3 / Fluent 2 / Mica 视觉语言，自动跟随系统深浅色主题，原生支持中英文切换，零 Electron、零 WebView2。
- **双轨无线电支持**：既支持零断网的 **Tier 1 外置 USB 无线网卡**（RTL8812BU / RTL8912AU，微软签名 WinUSB），也提供面向笔记本/台式机内置 **Realtek RTL8852CE** 等 PCIe 网卡的 **MIT UMDF 2 `regproxy` + `justdrop-radio-pcie`** 方案（无需关闭 Secure Boot，崩溃自动急停 DMA）。
- **Apple ID「仅限联系人」**：零明文密码存储，基于 Windows DPAPI（Current User Scope）保护短期身份会话与证书，支持加密校验「自己的设备」。
- **透明硬件诊断与一键恢复**：安装前识别 PCIe / USB 无线网卡与蓝牙 LE 外设广播能力（不误报 Tailscale / Clash / WireGuard 等常规 VPN Wintun）；内置独立应急工具 `justdrop-restore-wifi.exe` 与开始菜单快捷方式 **「JustDrop — 恢复 Windows Wi-Fi」**，卸载首步自动还原原厂 Wi-Fi。
- **严格开源许可证卫生**：核心仓库全部直接依赖经 CI 自动审计，**零 GPL/AGPL/LGPL-only 依赖**，**零 `.dll`/`.bin`/`.exe`/`.sys` 二进制入库**。

---

## 当前状态

> **Stage: M1–M4 软件全栈、驱动代理、WinUI 3 桌面端、安装包与 CI/发版流水线就绪（`v0.1.0-alpha.1`）· 待 Windows 实体硬件验证与签名**
>
> 仓库现已完整落地 9 个 Rust Crate、.NET 8 WinUI 3 客户端、`driver/regproxy` UMDF 2 代理驱动、Inno Setup 6 双语安装包、确定性第三方合规声明生成器与 GitHub Actions CI/Release 工作流。所有无硬件单元测试、安全消毒测试、SPSC 环压测、AWDL + AirDrop 环回自检、C++17 `regproxy` ABI 测试及许可证审计均已跑通；下一步待在 Windows 实体机上完成 Tier 1 USB 1 GB 实测、真实 `Realtek RTL8852CE` UMDF 2 硬件 Bringup、50 次连续收发稳定性压测及 SignPath 代码签名接入（详见 [docs/ROADMAP.md](docs/ROADMAP.md)）。

---

## 仓库模块总览

| 模块路径 | 语言 / 许可 | 核心职责 |
|---|---|---|
| [`crates/justdrop-radio-proto`](crates/justdrop-radio-proto) | Rust · `MIT` | 无线电抽象层（RAL）：Named Pipe 控制协议、4+4 MiB 无锁 SPSC 共享内存环、Mock Radio 环回 |
| [`crates/justdrop-diag`](crates/justdrop-diag) | Rust · `MIT` | PCIe / USB / BLE 硬件兼容性分级诊断（过滤 Tailscale/Clash/WireGuard VPN Wintun 误报）与一致性脱敏报告 |
| [`crates/justdrop-core`](crates/justdrop-core) | Rust · `MIT` | `owly-awdl` + `owly-airdrop` 协议栈、Wintun (`awdl0` `fe80::/64`)、WinRT BLE、`cpio` 路径消毒与 MotW (`ZoneId=3`) |
| [`crates/justdrop-radio-usb`](crates/justdrop-radio-usb) | Rust · `MIT OR BSD-3-Clause` | 外置 Tier 1 USB 网卡后端（WinUSB、`rtw88`/`rtw89` BSD-3-Clause 驱动框架、固件 SHA-256 校验） |
| [`crates/justdrop-radio-pcie`](crates/justdrop-radio-pcie) | Rust · `MIT OR BSD-3-Clause` | 内置 PCIe 网卡后端（`rtw89` BSD-3-Clause，原生支持 **Realtek RTL8852CE `10EC:C852`** 与 `RTL8922AE`） |
| [`crates/justdrop-identity`](crates/justdrop-identity) | Rust · `MIT` | Apple ID「仅限联系人」与 DPAPI 加密会话/短期证书存储（零明文密码、常量时间哈希与证书防伪造） |
| [`crates/justdrop-service`](crates/justdrop-service) | Rust · `MIT` | `JustDropService`（`DelayedAutoStart`）、SDDL ACL 控制管道、10 分钟可见性回落、`awdl0` 防火墙、SHA-256 自动更新器与独立 `justdrop-restore-wifi.exe` |
| [`crates/justdrop-cli`](crates/justdrop-cli) | Rust · `MIT` | 开发者与排障 CLI：`diag` / `radio-probe` / `receive` / `send` / `loopback-test` / `restore-wifi` / `identity-status` / `check-update` |
| [`ui/JustDrop.App`](ui/JustDrop.App) | C# / WinUI 3 · `MIT` | Windows 11 Fluent 2 / Mica 桌面端：系统托盘、按需释放主窗、320px 浮层、边缘进度/确认卡片、181 组中英双语资源 |
| [`ui/JustDrop.ShellExt`](ui/JustDrop.ShellExt) | Rust COM · `MIT` | Windows 11 一级右键菜单（`IExplorerCommand` + Sparse MSIX `AppxManifest.xml` + Win10 兜底） |
| [`driver/regproxy`](driver/regproxy) | C++ / UMDF 2 · `MIT` | 用户态 PCIe 寄存器与 DMA 代理驱动（不关 Secure Boot、退出即刻急停 DMA、一次性自签删私钥、一键还原 OEM Wi-Fi） |
| [`installer/`](installer/README.md) | Inno Setup 6 / PS · `MIT` | Windows x64 中英双语安装包（`justdrop-setup.iss`）、Wintun 0.14.1 SHA-256 验证脚本（`verify-wintun.ps1`） |
| [`scripts/generate-third-party-notices.py`](scripts/generate-third-party-notices.py) | Python 3 · `MIT` | 递归下降 SPDX 许可证合规审计与确定性 `THIRD_PARTY_NOTICES.md` 生成器 |

---

## 技术架构概览

JustDrop 采用 **「Rust 统一核心服务 + 可插拔无线电抽象层（RAL）+ 原生 Windows 11 UI」** 的清晰分层设计：

```mermaid
flowchart TB
    subgraph UI["用户会话层（非特权 · 无 UAC）"]
        App["JustDrop.App（.NET 8 WinUI 3 / Fluent 2）<br/>系统托盘 · 边缘进度/确认卡片 · 诊断向导 · 设置"]
        Shell["JustDrop.ShellExt（Rust COM IExplorerCommand）<br/>Windows 11 一级右键菜单（Sparse MSIX）"]
    end

    subgraph Core["系统服务层 · justdrop-service（Rust · DelayedAutoStart）"]
        Ctrl["控制面 IPC（SDDL ACL 保护命名管道）<br/>配置 · 状态 · 诊断 · Wi-Fi 看门狗 · SHA-256 更新器"]
        Identity["Identity Store（justdrop-identity · DPAPI）<br/>Apple ID 仅限联系人 · 零明文密码 · 证书校验"]
        AirDrop["AirDrop 协议栈（基于 MIT owly-airdrop）<br/>mDNS · TLS/HTTPS 8771 · 路径消毒 · MotW"]
        BLE["BLE 广播与发现（WinRT windows-rs）"]
        AWDL["AWDL 协议引擎（基于 MIT owly-awdl）<br/>信道同步 · 帧调度 · Wintun awdl0 (fe80::/64)"]
        RAL["无线电抽象层 Radio Abstraction Layer<br/>Named Pipe + 4+4 MiB 无锁共享内存环（MIT）"]
    end

    subgraph Radio["可插拔无线电后端（进程隔离）"]
        USB["justdrop-radio-usb（WinUSB · MIT/BSD-3）<br/>外置 RTL8812BU / RTL8912AU · 零断网"]
        PCIe["justdrop-radio-pcie（MIT/BSD-3）<br/>内置 Realtek RTL8852CE / RTL8922AE"]
        RegProxy["driver/regproxy（UMDF 2 · MIT）<br/>PCIe 寄存器/DMA 代理 · 崩溃自动急停 DMA"]
    end

    App <-->|"Named Pipe"| Ctrl
    Shell -->|"Activation Pipe / Manifest"| App
    Ctrl --- AirDrop
    Ctrl --- BLE
    AirDrop <--> Identity
    AirDrop <--> AWDL
    AWDL <--> RAL
    RAL <-->|"控制管道 + SHM"| USB
    RAL <-->|"控制管道 + SHM"| PCIe
    PCIe -->|"IOCTL"| RegProxy
```

详细设计请参阅：
- 📘 [开源生态调研与对比分析](docs/RESEARCH.md) — 深度拆解 NekoDrop、winawdl、WirDrop 与 owly 的架构、性能与维护经验
- 🏗️ [系统架构与安全设计](docs/ARCHITECTURE.md) — 进程边界、数据/控制面、文件安全、隐私脱敏与网络恢复机制
- ⚖️ [开源组件选型与许可证合规指南](docs/LICENSING.md) — MIT / BSD-3-Clause / GPL 边界隔离策略与第三方声明规范
- 📡 [无线网卡兼容性检测与分级规范](docs/COMPATIBILITY.md) — 网卡分级标准、检测逻辑与不支持场景的优雅引导
- 🎨 [UI / UX 视觉与交互规范](docs/UI_DESIGN.md) — Fluent 2 设计体系、托盘/浮层交互、深浅色与双语规范
- 🗺️ [个人开发者长期维护开发路线图](docs/ROADMAP.md) — M0 至 M4 分阶段里程碑与真机待验证项
- 📦 [Windows 安装包构建指南](installer/README.md) — Inno Setup 6 打包、Wintun SHA-256 校验与零残留卸载说明
- 📋 架构决策记录：[ADR-0001 技术栈选型](docs/adr/0001-tech-stack.md) · [ADR-0002 可插拔无线电抽象层](docs/adr/0002-radio-abstraction.md)

---

## 开发与验证（Quick Start）

### 1. 跨平台无硬件开发与回归（Windows / macOS / Linux）

需要 Rust 工具链（Edition 2024）、Python 3 与 `clang++`：

```bash
# 运行全部 9 个 Rust Crate 的单元测试、安全测试、SPSC 压测与 AWDL + AirDrop 环回测试
cargo test --workspace

# 运行硬件兼容性诊断（支持 --lang zh-CN|en-US、--json、--mock-tier 1..4、--export-redacted <dir>）
cargo run --package justdrop-cli --bin justdrop -- diag

# 探测本机 Tier 1 USB（RTL8812BU/RTL8912AU）与 Tier 2 PCIe（RTL8852CE/RTL8922AE）无线网卡
cargo run --package justdrop-cli --bin justdrop -- radio-probe

# 执行无硬件端到端自检（双节点 MockRadio AWDL + IPv6 环回 AirDrop + MotW & SHA-256 校验）
cargo run --package justdrop-cli --bin justdrop -- loopback-test

# 查看 Apple ID 身份会话状态与检查更新清单
cargo run --package justdrop-cli --bin justdrop -- identity-status --json
cargo run --package justdrop-cli --bin justdrop -- check-update --channel preview --json

# 运行 UMDF 2 regproxy 可移植 C++17 ABI 与 DMA 急停单元测试
clang++ -std=c++17 -Wall -Wextra -Werror driver/regproxy/tests/abi_test.cpp -Idriver/regproxy/include -o /tmp/regproxy_abi_test && /tmp/regproxy_abi_test

# 运行零 Copyleft 许可证审计并确定性生成第三方声明
python3 scripts/generate-third-party-notices.py --check-compliance --output dist/THIRD_PARTY_NOTICES.md
```

### 2. Windows 10/11 (x64) 完整构建与打包

```powershell
# 1. 构建全部 6 个 Windows Release 原生二进制与 ShellExt COM DLL
cargo build --workspace --release

# 2. 构建 WinUI 3 桌面客户端（Release | x64）
dotnet build ui\JustDrop.App\JustDrop.App.csproj -c Release -p:Platform=x64

# 3. 预览或执行一键恢复 Windows 原厂 Wi-Fi 与防火墙清理
.\target\release\justdrop-restore-wifi.exe --dry-run

# 4. 下载校验 Wintun 0.14.1 并打包 Inno Setup 6 安装程序（完整步骤见 installer/README.md）
.\installer\verify-wintun.ps1 -OutputDir dist\stage\bin -LicenseDir dist\stage\licenses
```

---

## 许可与免责声明

- JustDrop 仓库核心代码与文档默认采用 **[MIT License](LICENSE)** 授权；`justdrop-radio-usb` 与 `justdrop-radio-pcie` 采用 `MIT OR BSD-3-Clause` 双许可；所有第三方依赖与归属声明详见 [docs/LICENSING.md](docs/LICENSING.md) 与 `scripts/generate-third-party-notices.py`。
- JustDrop 为独立开源项目，与 Apple Inc.、Microsoft Corporation、WireGuard LLC 及各无线网卡厂商无任何关联或背书。AirDrop、Apple ID、iPhone、iPad、Mac 为 Apple Inc. 注册商标。
