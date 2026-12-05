# JustDrop 开发路线图（个人开发者可持续维护版）

> **核心策略**：先用**最低风险、最干净许可、最短链路**的方案跑通端到端真实双向 AirDrop 与精致桌面体验，再逐步叠加复杂硬件与高阶能力。避免在早期陷入多网卡驱动泥潭导致项目烂尾。

---

## 里程碑总览

```mermaid
flowchart LR
    M0["M0 架构与基建<br/>（已完成）"] --> M1["M1 诊断与 USB 核心<br/>（软件完成 · 待真机压测）"]
    M1 --> M2["M2 WinUI 3 与安装体系<br/>（软件完成 · 待真机验收）"]
    M2 --> M3["M3 RTL8852CE PCIe 与<br/>Contacts Only<br/>（软件完成 · 待真机 Bringup）"]
    M3 --> M4["M4 自动更新与 1.0<br/>（更新/发版就绪 · 待压测与签名）"]
```

---

## M0：架构规划与仓库基建（已完成）
- [x] 建立仓库 `deepfry666/justdrop` 与工程规范
- [x] 完成 NekoDrop / winawdl / WirDrop / owly 深度调研与对比
- [x] 确定技术栈、安全基线、开源许可证边界与 UI 规范
- [x] 输出 ADR 决策记录与硬件兼容性分级体系

---

## M1：兼容性检测工具 + USB 独立无线电核心引擎（软件完成 · 待真机压测）
**目标**：先交付可独立运行的诊断与收发闭环，把最硬核的底层链路（BLE + WinUSB + AWDL + Wintun + AirDrop）彻底验证稳定。

- [x] 搭建 Cargo Workspace（统一集成全部 9 个 Rust Crate：`justdrop-radio-proto` / `justdrop-diag` / `justdrop-core` / `justdrop-radio-usb` / `justdrop-radio-pcie` / `justdrop-identity` / `justdrop-service` / `justdrop-cli` / `justdrop-shell-ext`）
- [x] 实现 `justdrop-diag`：PCIe / USB 无线网卡识别、WinRT BLE 外设能力检测、常见 VPN Wintun（Tailscale / Clash / WireGuard 等）零误报过滤与 JSON/Markdown 脱敏报告导出
- [x] 实现 `justdrop-radio-proto`：Named Pipe 控制通道 + 4+4 MiB 共享内存无锁数据环 + Mock Radio 环回测试（**无硬件也能在 CI 跑完整集成测试**）
- [x] 接入 `owly-awdl` + `owly-airdrop` + `Wintun` (`awdl0`) + WinRT 原生 BLE 广播
- [x] 实现安全接收层与服务基座：`cpio` 路径穿越消毒、隔离暂存原子落盘、`Zone.Identifier` (MotW) 写入，以及 `justdrop-service` SDDL ACL 管道、10 分钟可见性自动回落、`awdl0` 防火墙隔离与 `restore-wifi` 看门狗
- [x] 实现 `justdrop-radio-usb`（WinUSB 用户态后端、BSD-3-Clause `rtw88`/`rtw89` 芯片驱动框架、预切模与固件 SHA-256 校验）与 `justdrop-cli` 无头工具（`diag` / `radio-probe` / `receive` / `send` / `loopback-test` / `restore-wifi` / `identity-status` / `check-update`）
- [x] 建立 GitHub Actions 无硬件 CI（`.github/workflows/ci.yml`：跨平台 `fmt` / `clippy` / 单元测试 / Mock Radio + AirDrop 环回端到端测试 / `regproxy` C++17 ABI 测试 / 开源许可证与二进制合规审计）
- [ ] **真机硬件压测（待 Windows 物理机验证）**：跑通首批 Tier 1 USB 无线网卡（RTL8812BU / RTL8912AU）与真机 iPhone / Mac 双向 1 GB 大文件与多图 / Live Photo 传输（目标：无丢包、稳定 ≥ 20 MB/s、本机 Wi-Fi 零中断）

**M1 验收标准**：当前已完成全部核心软件链路与无硬件环回端到端验证，剩余 Windows 实体机 + Tier 1 USB 网卡与真实 iPhone / Mac 1 GB 真机传输压测待闭环。

---

## M2：原生 Windows 11 桌面体验与安装体系（软件完成 · 待真机验收）
**目标**：围绕「精致、轻量、好用」打磨完整桌面产品，达到个人日常主力使用标准。

- [x] 实现 `JustDrop.App`（.NET 8 / WinUI 3 / Fluent 2 / Mica，仅引入 3 个 MIT NuGet 包，零 Electron / 零 WebView2）：
  - [x] 原生 Win32 系统托盘常驻、按需创建与销毁 `MainWindow` 视图树 + GC 回收（面向空载总内存 ≤ 35 MB 目标）
  - [x] 快捷托盘浮层（320px Acrylic、状态开关、可见性切换、10 分钟等宽倒计时、USB/PCIe 无线电状态、拖放发送）
  - [x] 屏幕边缘接收确认卡片、实时速率/进度胶囊与完成轻提示（支持取消、打开目录、一键复制图片）及目标雷达窗
  - [x] 无线网卡兼容性检测向导页与脱敏诊断包导出
  - [x] 简体中文 / English 实时切换（181 组双语资源完全对齐）+ 浅色 / 深色 / 跟随系统主题与减弱动效适配
  - [x] 开机自启设置（延迟启动服务 + 静默托盘）
- [x] 实现 `JustDrop.ShellExt`（原生 Rust COM `IExplorerCommand` + `AppxManifest.xml` Sparse MSIX 打包脚本与 Windows 10 注册表兜底）：Windows 11 一级右键菜单「使用 JustDrop 发送」/「Send with JustDrop」
- [x] 实现安装与卸载体系（`installer/justdrop-setup.iss`、`installer/verify-wintun.ps1`、`installer/README.md`）：Inno Setup 6 x64 中英双语单安装包，自动注册 `JustDropService` (`DelayedAutoStart`)、配置仅限 `awdl0` (`fe80::/64`) 的防火墙规则、注册 Sparse MSIX、创建开始菜单 **「JustDrop — 恢复 Windows Wi-Fi」** 应急快捷方式，卸载首步自动还原 Wi-Fi 并实现零残留清理
- [x] 扩展 GitHub Actions CI & 发版流水线（`.github/workflows/ci.yml`、`.github/workflows/release.yml`、`scripts/generate-third-party-notices.py`）：覆盖 Windows Rust 6 产物验证、WinUI 3 Release 构建、确定性 `THIRD_PARTY_NOTICES.md` 生成、零 Copyleft 依赖与零二进制入库门禁

---

## M3：笔记本内置网卡扩展 & Apple ID「仅限联系人」（软件完成 · 待真机 Bringup）
**目标**：打破外置 USB 网卡限制，并解锁与 Mac 一致的「仅限联系人」免切换体验。

- [x] 实现 MIT 许可的 UMDF 2 `driver/regproxy`（优先支持 **Realtek RTL8852CE `PCI\VEN_10EC&DEV_C852`**，并预留 RTL8922AE / Intel AX200–AX211 / MediaTek MT7902–MT7925 硬件 ID；内置 `EvtFileCleanup` / `EvtFileClose` 硬件 DMA 急停、SDDL 独占保护、不关 Secure Boot 的一次性本机自签+即刻删私钥脚本 `install-regproxy.ps1` 及一键还原 `restore-oem-wifi.ps1`）
- [x] 实现 `crates/justdrop-radio-pcie`（`MIT OR BSD-3-Clause`，遵循 `rtw89` BSD-3-Clause 寄存器与 TXBD/RXBD DMA 环约定，完整对齐 `driver/regproxy` IOCTL ABI，原生支持 **Realtek RTL8852CE** 与 **RTL8922AE**，并已接入 `justdrop-service` 与 `justdrop radio-probe`）
- [x] 实现独立应急恢复程序 `justdrop-restore-wifi.exe`（支持 `--quiet` / `--dry-run` / `--json` / `--oem-script` 双语输出，与开始菜单快捷方式、服务看门狗及卸载首步全链路联动）
- [x] 实现 `crates/justdrop-identity`（MIT，参考 WirDrop 零明文密码架构、Windows DPAPI User Scope 加密存储短期会话与证书、常量时间联系人哈希与加密证书级「自己的设备」防伪造校验），并接入 `justdrop-service` 与 `justdrop identity-status`
- [ ] **真机 `RTL8852CE` UMDF 2 硬件 Bringup（待 Windows 物理机 + WDK 验证）**：在真实搭载 `Realtek RTL8852CE` 的 Windows 11 主机上编译并安装 `driver/regproxy`，实测 AWDL 帧收发、崩溃 DMA 急停与原厂 Wi-Fi 一键回退
- [ ] **独立 GPL-2.0 内置网卡插件仓库（按社区需求扩展）**：严格按 [docs/LICENSING.md](LICENSING.md) 进程隔离策略，评估为 Intel AX200–AX211 / MediaTek MT7902–MT7925 提供独立 GPL-2.0 无线电进程插件

---

## M4：v1.0 正式版与长期低成本维护体系（软件基建完成 · 待真机压测与签名）
- [x] 实现轻量自动更新器（`crates/justdrop-service/src/updater.rs` + `justdrop check-update`）：支持 `stable` / `preview` 通道、SemVer 版本比较、安装前强制 SHA-256 校验与**仅空闲时允许安装**保护，配合 `.github/workflows/release.yml` 自动生成 `update-manifest.json` 与 `SHA256SUMS.txt`
- [x] 完善标准化 GitHub Issue / PR 模板、第三方合规声明自动化脚本、品牌视觉与图标体系（`assets/brand/` + 托盘三态 `.ico` + MSIX/安装包素材）、故障知识库（[`docs/TROUBLESHOOTING.md`](TROUBLESHOOTING.md)）与硬件兼容矩阵自动生成脚本（[`scripts/generate-compat-matrix.py`](../scripts/generate-compat-matrix.py) → [`docs/COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)）
- [ ] **全链路真机稳定性压测（待 Windows 物理机验证）**：连续 50 次大文件收发、睡眠/休眠唤醒恢复、多显示器不同 DPI 切换、多用户会话隔离与空载内存实测（目标 ≤ 35 MB）
- [ ] **商业/开源代码签名落地（如 SignPath 开源免费代码签名计划）**：为安装包、核心二进制与 Sparse MSIX 接入受信任代码签名以消除 Windows SmartScreen 警告

---

## 个人开发者长期维护成本控制守则

为了确保 JustDrop 能持续演进数年而不拖垮维护者，项目严格执行以下边界：

1. **拒绝范围蔓延（Anti-Bloat）**：坚持 **只做 Apple 原生 AirDrop**，不引入安卓互传、小米、华为、Quick Share、LocalSend 或跨协议中继。
2. **暂不做用户态并发 Wi-Fi STA 路由器协议栈**：并发上网的 WPA2/WPA3 加密握手 + 校园网 PEAP + TAP 桥接是维护黑洞；需要同时上网的用户优先推荐 **Tier 1 USB 独立网卡**（零断网、高稳定），内置网卡采用最稳健的「按需接管 + 秒还 Wi-Fi」。
3. **无硬件可测架构（Hardware-Free CI）**：所有上层协议、文件安全、IPC、状态机、驱动 ABI 与合规门禁必须能在 Mock Radio 环回环境下由 GitHub Actions 自动回归，减少手工真机回归负担。
4. **控制依赖栈规模**：不引入 Electron、不捆绑 Python、不自造协议轮子（积极向 `owly` 上游同步与回馈）。
