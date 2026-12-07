<p align="center">
  <img src="assets/brand/justdrop-banner.png" alt="JustDrop — Native Apple AirDrop for Windows 11" width="840"/>
</p>

<p align="center">
  <strong>Just drop it.</strong><br/>
  一款轻量、精致的 Windows 原生隔空投送工具 — 让 iPhone、iPad、Mac 无需安装任何 App，即可通过系统原生 AirDrop 与 Windows 双向互传文件。
</p>

<p align="center">
  简体中文 · <a href="README.en.md">English</a> · <a href="docs/ARCHITECTURE.md">系统架构</a> · <a href="docs/COMPATIBILITY_MATRIX.md">硬件矩阵</a> · <a href="docs/TROUBLESHOOTING.md">故障排查</a> · <a href="docs/CODE_SIGNING.md">代码签名</a> · <a href="docs/LICENSING.md">开源合规</a> · <a href="docs/ROADMAP.md">开发路线</a>
</p>

---

## 为什么做 JustDrop？

在 Windows 上实现**真正的原生 Apple AirDrop**（基于 AWDL + BLE + mDNS + HTTPS/TLS，而非局域网替代方案）长期面临三大痛点：

1. **体验割裂或过度臃肿**：部分工具为覆盖过多互传协议叠加了多套语言运行时（C++ / C# / Python / Rust 混编），后台常驻内存高、架构复杂、维护成本陡增。
2. **驱动与安全门槛**：传统方案依赖 Linux 虚拟机、外置复杂配置或关闭 Secure Boot / 开启测试签名，普通用户望而却步。
3. **兼容性黑盒**：用户往往在安装并接管网卡后才发现硬件不支持或断网，缺少安装前的清晰诊断与一键兜底回退机制。

**JustDrop** 的设计哲学是 **「专注、轻量、原生、可长期维护」**：

- **专注原生 AirDrop**：只把 Windows ↔ iPhone / iPad / Mac 的原生隔空投送做到极致，支持多文件、**文件夹递归发送**、Live Photo（`.HEIC` + `.MOV`）与 **Safari / AirDrop 链接（`http://`/`https://`）** 双向分享，不堆砌无关协议。
- **原生 Windows 11 质感**：.NET 8 WinUI 3 / Fluent 2 / Mica 桌面端，内置原生 DWM 窗口边框与 GPU Composition 流畅动效（严格尊重系统「减弱动效」设置）、自定义设备名、持久化传输历史，自动跟随深浅色主题与中英双语切换，零 Electron、零 WebView2。
- **双轨高速无线电引擎**：
  - **内置 Tier 2 PCIe 网卡**（MIT UMDF 2 `driver/regproxy` + BSD-3-Clause `justdrop-radio-pcie`）：**Realtek RTL8852CE (`10EC:C852`) 已实机跑通双向原生 AirDrop**，内置 **VHT80 2SS 自适应速率阶梯（最高 866.7 Mbps）**、**双向 ADDBA / A-MPDU 聚合**、A-MSDU 批处理、端到端 TX 背压与 WP 槽位自动回收及 5 GHz 蓝牙共存（BTC/PTA）；同步扩展 **Realtek RTL8852BE (`10EC:B852`, Wi-Fi 6)** 与 **RTL8922AE (`10EC:8922`, Wi-Fi 7)** Bringup 就绪支持，无需关闭 Secure Boot，崩溃即刻急停 DMA。
  - **单网卡智能按需释放与睡眠安全**：原生响应 Windows 睡眠/休眠/唤醒电源事件（`SERVICE_CONTROL_POWEREVENT`），休眠前自动停止 DMA 并归还原厂 Wi-Fi；支持可配置的 **按需自动释放策略**（默认空闲 300s 自动归还原厂 Wi-Fi，发件或启用时无感重新接管）。
  - **外置 Tier 1 USB 无线网卡**（微软签名 WinUSB + BSD-3-Clause `rtw88`/`rtw89`）：**RTL8812BU / RTL8822BU** 与 **RTL8912AU / RTL8922AU** Bringup 就绪，独立专卡跑 AWDL，完全零断网。
- **端到端 Apple ID「仅限联系人」**：零明文密码存储，基于 Windows DPAPI（Current User Scope）保护短期身份会话与证书，完成 `PeerIdentityClaim` 加密校验、信任联系人/自有设备管理以及 Apple Continuity BLE 2 字节联系人短哈希广播。
- **透明硬件诊断、性能基准与一键恢复**：安装前识别 PCIe / USB 无线网卡与蓝牙 LE 外设广播能力（不误报 Tailscale / Clash / WireGuard 等常规 VPN Wintun）；内置 `justdrop bench` 环回与真机吞吐基准测试及无线电日志分析器；内置独立应急工具 `justdrop-restore-wifi.exe` 与开始菜单快捷方式 **「JustDrop — 恢复 Windows Wi-Fi」**，卸载首步自动还原原厂 Wi-Fi。
- **严格开源许可证卫生与签名就绪**：核心仓库全部直接依赖经 CI 自动审计，**零 GPL/AGPL/LGPL-only 依赖**，**零 `.dll`/`.bin`/`.exe`/`.sys` 二进制入库**；发版流水线已内建可选 SignPath OSS Authenticode 代码签名流程（见 [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)）。

---

## 当前状态

> **Stage: `v0.1.0-alpha.15+` · `Realtek RTL8852CE` 真机双向 AirDrop 已验证 · VHT80 2SS + A-MPDU 高速引擎 · Win11 Fluent 2 动效与全栈控制面就绪**
>
> - ✅ **真机双向 AirDrop 跑通**：已在 Windows 11 实体机搭载 **Realtek RTL8852CE (`PCI\VEN_10EC&DEV_C852`)** + UMDF 2 `driver/regproxy` 上完整验证与真实 iPhone / Mac 的双向原生 AirDrop 发现与收发，具备 WCPU 固件下载、eFuse/RFK 校准、5 GHz 蓝牙共存、**VHT80 2SS（866.7 Mbps）自适应速率阶梯**、**双向 ADDBA / A-MPDU 聚合**、端到端 TX 背压流控与 WP 槽位超时回收。
> - ✅ **全栈体验与桌面能力**：Win11 Fluent 2 原生窗口与 GPU Composition 动效、自定义设备名、Safari/URL 与文件夹分享、Windows 睡眠/休眠/唤醒安全回退、单网卡按需空闲自动释放、端到端 Contacts Only 校验与 BLE 短哈希、持久化传输历史、`justdrop bench` 吞吐基准与遥测分析器、Inno Setup 6 安装包、中国镜像自动同步与可选 SignPath OSS 代码签名流水线均已落地。
> - 🚧 **后续验证项**：`RTL8852CE` 连续大文件实机吞吐与 50 次稳定性压测、`RTL8852BE` / `RTL8922AE` 与 Tier 1 USB（`RTL8812BU` / `RTL8912AU`）实机 Bringup 回归，以及 SignPath OSS 正式代码签名证书签发（详见 [docs/ROADMAP.md](docs/ROADMAP.md)）。

---

## 仓库模块总览

| 模块路径 | 语言 / 许可 | 核心职责 |
|---|---|---|
| [`crates/justdrop-radio-proto`](crates/justdrop-radio-proto) | Rust · `MIT` | 无线电抽象层（RAL）：Named Pipe 控制协议、4+4 MiB 无锁 SPSC 共享内存环、Mock Radio 环回 |
| [`crates/justdrop-diag`](crates/justdrop-diag) | Rust · `MIT` | PCIe / USB / BLE 硬件兼容性分级诊断（过滤 Tailscale/Clash/WireGuard VPN Wintun 误报）与一致性脱敏报告 |
| [`crates/justdrop-core`](crates/justdrop-core) | Rust · `MIT` | `owly-awdl` + `owly-airdrop` 协议栈、Wintun (`awdl0` `fe80::/64`)、WinRT BLE、`cpio` 路径消毒与 MotW (`ZoneId=3`) |
| [`crates/justdrop-radio-usb`](crates/justdrop-radio-usb) | Rust · `MIT OR BSD-3-Clause` | 外置 Tier 1 USB 网卡后端（WinUSB、BSD-3-Clause `rtw88`/`rtw89` 完整收发与信道调谐、批量发送与固件 SHA-256 校验，Bringup 就绪） |
| [`crates/justdrop-radio-pcie`](crates/justdrop-radio-pcie) | Rust · `MIT OR BSD-3-Clause` | 内置 PCIe 网卡后端（BSD-3-Clause `rtw89`：**RTL8852CE `10EC:C852` 实机验证**，VHT80 2SS + A-MPDU + 5G BTC；**RTL8852BE `10EC:B852`** & **RTL8922AE `10EC:8922`** Bringup 就绪） |
| [`crates/justdrop-identity`](crates/justdrop-identity) | Rust · `MIT` | Apple ID「仅限联系人」与 DPAPI 加密会话/短期证书存储（零明文密码、常量时间哈希、BLE 2 字节短哈希与证书防伪造） |
| [`crates/justdrop-service`](crates/justdrop-service) | Rust · `MIT` | `JustDropService`（`DelayedAutoStart`）、SDDL ACL 控制管道、睡眠/唤醒电源处理、按需 PCIe 自动释放、URL/文件夹发送、10 分钟可见性回落、`awdl0` 防火墙、SHA-256 更新器与 `justdrop-restore-wifi.exe` |
| [`crates/justdrop-cli`](crates/justdrop-cli) | Rust · `MIT` | 开发者与排障 CLI：`diag` / `radio-probe` / `receive` / `send` / `loopback-test` / `bench` / `set-device-name` / `send-url` / `auto-release` / `contacts` / `restore-wifi` / `service-status` / `identity-status` / `check-update` |
| [`ui/JustDrop.App`](ui/JustDrop.App) | C# / WinUI 3 · `MIT` | Windows 11 Fluent 2 / Mica 桌面端：系统托盘、GPU Composition 原生动效、URL/文件夹分享、按需自动释放、联系人/自有设备管理、持久化历史与中英双语资源 |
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
        PCIe["justdrop-radio-pcie（MIT/BSD-3）<br/>内置 Realtek RTL8852CE (已验证) / RTL8852BE / RTL8922AE"]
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
- 🗺️ [个人开发者长期维护开发路线图](docs/ROADMAP.md) — M0 至 M4 分阶段里程碑与当前进展
- 🔐 [代码签名与 SignPath OSS 接入指南](docs/CODE_SIGNING.md) — Authenticode 签名边界、SignPath OSS 配置与签名验证步骤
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

# 运行无硬件多档体积环回基准测试（默认 64K,1M,4M；支持 --json 输出用于回归对比）
cargo run --package justdrop-cli --bin justdrop -- bench --mode loopback --sizes 64K,1M,4M --repeat 3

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

# 5. 真机 AirDrop 吞吐基准与无线电遥测分析（RTL8852CE / USB 实测）
.\target\release\justdrop.exe bench --mode live --peer "[fe80::1234%12]:8771" --sizes 1M,10M,100M --repeat 3 --log-path "$env:ProgramData\JustDrop\logs\justdrop-service.log"

# 6. 通过 Control Plane v1 管理设备名、发送链接、按需自动释放与信任联系人
.\target\release\justdrop.exe set-device-name "Studio Desktop"
.\target\release\justdrop.exe send-url --to "[fe80::1234%12]:8771" https://example.com --wait
.\target\release\justdrop.exe auto-release --enable --idle-secs 300
.\target\release\justdrop.exe contacts list
```

---

## 许可与免责声明

- JustDrop 仓库核心代码与文档默认采用 **[MIT License](LICENSE)** 授权；`justdrop-radio-usb` 与 `justdrop-radio-pcie` 采用 `MIT OR BSD-3-Clause` 双许可；所有第三方依赖与归属声明详见 [docs/LICENSING.md](docs/LICENSING.md) 与 `scripts/generate-third-party-notices.py`。
- JustDrop 为独立开源项目，与 Apple Inc.、Microsoft Corporation、WireGuard LLC 及各无线网卡厂商无任何关联或背书。AirDrop、Apple ID、iPhone、iPad、Mac 为 Apple Inc. 注册商标。
