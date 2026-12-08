# JustDrop 开发路线图（个人开发者可持续维护版）

> **核心策略**：先用**最低风险、最干净许可、最短链路**的方案跑通端到端真实双向 AirDrop 与精致桌面体验，再逐步叠加复杂硬件与高阶能力。避免在早期陷入多网卡驱动泥潭导致项目烂尾。

---

## 里程碑总览

```mermaid
flowchart LR
    M0["M0 架构与基建<br/>（已完成）"] --> M1["M1 诊断与 USB 核心<br/>（Bringup 就绪 · 待实体 USB 压测）"]
    M1 --> M2["M2 WinUI 3 Fluent 2<br/>与安装体系（已完成）"]
    M2 --> M3["M3 RTL8852CE 真机验证<br/>与 Contacts Only（主力达成）"]
    M3 --> M4["M4 压测、签名与 1.0<br/>（流水线就绪 · 待压测与签发）"]
```

---

## M0：架构规划与仓库基建（已完成）
- [x] 建立仓库 `deepfry666/justdrop` 与工程规范
- [x] 完成 NekoDrop / winawdl / WirDrop / owly 深度调研与对比
- [x] 确定技术栈、安全基线、开源许可证边界与 UI 规范
- [x] 输出 ADR 决策记录与硬件兼容性分级体系

---

## M1：兼容性检测工具 + USB 独立无线电核心引擎（Bringup 就绪 · 待实体 USB 压测）
**目标**：先交付可独立运行的诊断与收发闭环，把最硬核的底层链路（BLE + WinUSB + AWDL + Wintun + AirDrop）彻底验证稳定。

- [x] 搭建 Cargo Workspace（统一集成全部 9 个 Rust Crate：`justdrop-radio-proto` / `justdrop-diag` / `justdrop-core` / `justdrop-radio-usb` / `justdrop-radio-pcie` / `justdrop-identity` / `justdrop-service` / `justdrop-cli` / `justdrop-shell-ext`）
- [x] 实现 `justdrop-diag`：PCIe / USB 无线网卡识别、WinRT BLE 外设能力检测、常见 VPN Wintun（Tailscale / Clash / WireGuard 等）零误报过滤与 JSON/Markdown 脱敏报告导出
- [x] 实现 `justdrop-radio-proto`：Named Pipe 控制通道 + 4+4 MiB 共享内存无锁数据环 + 批量发送接口 `send_frames_batch` + Mock Radio 环回测试（**无硬件也能在 CI 跑完整集成测试**）
- [x] 接入 `owly-awdl` + `owly-airdrop` + `Wintun` (`awdl0`) + WinRT 原生 BLE 广播（支持 2 字节联系人短哈希）
- [x] 实现安全接收层与服务基座：`cpio` 路径穿越消毒、隔离暂存原子落盘、`Zone.Identifier` (MotW) 写入，以及 `justdrop-service` SDDL ACL 管道、10 分钟可见性自动回落、`awdl0` 防火墙隔离与 `restore-wifi` 看门狗
- [x] 升级 `justdrop-radio-usb` 至 BSD-3-Clause 硬件 Bringup 就绪状态（`RTL8812BU` / `RTL8822BU` 与 `RTL8912AU` / `RTL8922AU` 完整上下电、eFuse、5 GHz 信道调谐、AWDL 过滤、TX/RX 聚合解包与批量发送）并扩展 `justdrop-cli`（新增 `bench` 基准与遥测分析器、`set-device-name`、`send-url`、`auto-release`、`contacts`）
- [x] 建立 GitHub Actions 无硬件 CI（`.github/workflows/ci.yml`：跨平台 `fmt` / `clippy` / 单元测试 / Mock Radio + AirDrop 环回端到端测试 / Windows Named Pipe 冒烟 / `regproxy` C++17 ABI 测试 / 开源许可证与二进制合规审计）
- [ ] **Tier 1 USB 实体卡压测（待实机回归）**：跑通首批 Tier 1 USB 无线网卡（`RTL8812BU` / `RTL8912AU`）与真机 iPhone / Mac 双向 1 GB 大文件与多图 / Live Photo 传输（目标：无丢包、稳定 ≥ 20 MB/s、本机 Wi-Fi 零中断；验收流程见 [`docs/HW_ACCEPTANCE.md`](HW_ACCEPTANCE.md)）

**M1 验收标准**：核心软件链路、BSD-3-Clause USB 驱动 Bringup 代码及无硬件环回/基准测试均已闭环；剩余实体 USB 网卡 1 GB 真机压测回归。

---

## M2：原生 Windows 11 桌面体验与安装体系（已完成）
**目标**：围绕「精致、轻量、好用」打磨完整桌面产品，达到个人日常主力使用标准。

- [x] 实现并升级 `JustDrop.App`（.NET 8 / WinUI 3 / Fluent 2 / Mica，仅引入 3 个 MIT NuGet 包，零 Electron / 零 WebView2）：
  - [x] 原生 Win32 系统托盘常驻、按需创建与销毁 `MainWindow` 视图树 + GC 回收（面向空载总内存 ≤ 35 MB 目标）
  - [x] Windows 11 原生 DWM 窗口边框与阴影（`NativeWindowChrome`）、GPU Composition 流畅动效（`FluentMotion`，严格遵循 `UISettings.AnimationsEnabled`）、分段式可见性控件与设置行卡片
  - [x] 快捷托盘浮层（320px Acrylic、状态开关、可见性切换、10 分钟等宽倒计时、无线电状态、拖放发送、**发送链接**、**发送文件夹**）
  - [x] 屏幕边缘接收确认卡片（支持文件与 **Safari/URL 链接打开/复制**）、实时速率/进度胶囊、持久化传输历史（`history.json`）及目标雷达窗
  - [x] 无线网卡兼容性检测向导页与脱敏诊断包导出、自定义设备名、单网卡按需自动释放设置、Apple ID 联系人与自有设备管理界面
  - [x] 简体中文 / English 实时切换（双语 `.resw` 键 100% 自动校验对齐）+ 浅色 / 深色 / 跟随系统主题与开机自启设置
- [x] 实现 `JustDrop.ShellExt`（原生 Rust COM `IExplorerCommand` + `AppxManifest.xml` Sparse MSIX 打包与 Windows 10 注册表兜底）：Windows 11 一级右键菜单「使用 JustDrop 发送」/「Send with JustDrop」
- [x] 实现安装与卸载体系（`installer/justdrop-setup.iss`、`installer/verify-wintun.ps1`、`installer/verify-firmware.ps1`、`installer/README.md`）：Inno Setup 6 x64 中英双语单安装包，内置 WDK 构建的 `justdrop_regproxy.dll` + `regproxy.cat`，自动注册 `JustDropService` (`DelayedAutoStart`)、配置仅限 `awdl0` (`fe80::/64`) 的防火墙规则、创建开始菜单 **「JustDrop — 恢复 Windows Wi-Fi」** 应急快捷方式，卸载首步自动还原 Wi-Fi 并零残留清理
- [x] 建立 GitHub Actions CI & 发版流水线（`.github/workflows/ci.yml`、`.github/workflows/release.yml`、`scripts/generate-third-party-notices.py`）：覆盖 Windows Rust 产物、WDK UMDF 2 驱动构建、WinUI 3 Release 发布、中国镜像自动同步、确定性 `THIRD_PARTY_NOTICES.md` 生成与零 Copyleft / 零二进制门禁

---

## M3：笔记本内置网卡扩展 & Apple ID「仅限联系人」（`RTL8852CE` 实机已验证 · 多芯片 Bringup 就绪）
**目标**：打破外置 USB 网卡限制，实现高速稳定的内置 PCIe 双向 AirDrop 与与 Mac 一致的「仅限联系人」免切换体验。

- [x] **真机 `Realtek RTL8852CE` (`10EC:C852`) 双向 AirDrop 硬件验证达成（`v0.1.0-alpha.11` → `v0.1.0-alpha.15`）**：
  - [x] 在真实搭载 `Realtek RTL8852CE` 的 Windows 11 主机上编译并绑定 UMDF 2 `driver/regproxy`，打通 WCPU 固件下载、eFuse/BB/RF/NCTL 初始化、RFK 校准、原子批量 MMIO（`IOCTL_REGPROXY_BATCH_IOCTL`）、`awdl0` IPv6 与真机 iPhone / Mac 双向发现及收发
  - [x] 落地高性能数据面：**VHT80 2SS 自适应速率阶梯（最高 866.7 Mbps）**、**双向 ADDBA / A-MPDU 聚合**、A-MSDU 与 TX 批量下发、端到端 TX 背压流控、`tx_wp_stale_reclaimed` 500ms 槽位自动回收、紧凑 AWDL RX 过滤与 5 GHz 蓝牙共存（BTC/PTA H2C + Scoreboard）
  - [x] 落地 Windows 电源事件与单网卡友好体验：响应 `SERVICE_CONTROL_POWEREVENT`（睡眠/休眠前自动停 DMA 并归还原厂 Wi-Fi，唤醒恢复）与可配置的 **On-Demand PCIe 空闲自动释放**（`SetAutoReleasePolicy`）
- [x] 扩展内置 Realtek `rtw89` PCIe 芯片矩阵：新增 **Realtek `RTL8852BE` (`10EC:B852`, Wi-Fi 6)** 与升级 **`RTL8922AE` (`10EC:8922`, Wi-Fi 7)** 表驱动 BSD-3-Clause `ChipProfile` 后端（均已同步至 `justdrop-diag` Tier 2 与 `COMPATIBILITY_MATRIX.md`，处于 Bringup 就绪状态）
- [x] 实现独立应急恢复程序 `justdrop-restore-wifi.exe`（支持 `--quiet` / `--dry-run` / `--json` / `--oem-script` 双语输出，与开始菜单快捷方式、服务看门狗及卸载首步全链路联动）
- [x] 完成端到端 Apple ID「仅限联系人」闭环：`justdrop-identity`（Windows DPAPI 零明文密码、常量时间联系人哈希与证书校验）全面接入 `justdrop-service` 真实 `PeerIdentityClaim` 校验、BLE 2 字节联系人短哈希广播以及 `SignInIdentity` / `ListContacts` / `AddContact` / `RemoveContact` / `RegisterOwnDevice` / `RemoveOwnDevice` 控制面与桌面 UI
- [ ] **`RTL8852BE` / `RTL8922AE` 实机 Bringup 回归**：在真实 `RTL8852BE` 与 `RTL8922AE` Windows 设备上完成实机收发与回退验证（验收流程见 [`docs/HW_ACCEPTANCE.md`](HW_ACCEPTANCE.md)）
- [ ] **独立 GPL-2.0 内置网卡插件仓库（按社区需求扩展）**：严格按 [docs/LICENSING.md](LICENSING.md) 进程隔离策略，评估为 Intel AX200–AX211 / MediaTek MT7902–MT7925 提供独立 GPL-2.0 无线电进程插件

---

## M4：v1.0 正式版与长期低成本维护体系（压测工具与签名流水线就绪 · 待压测与证书签发）
- [x] 实现轻量自动更新器（`crates/justdrop-service/src/updater.rs` + `justdrop check-update`）：支持 `stable` / `preview` 通道、SemVer 版本比较、安装前强制 SHA-256 校验与**仅空闲时允许安装**保护，配合 `.github/workflows/release.yml` 自动生成 `update-manifest.json`、`SHA256SUMS.txt` 并同步至中国镜像
- [x] 实现 `justdrop bench` 环回与真机吞吐基准测试及无线电/服务日志遥测分析器（`rpq_tx_fail`、`tx_wp_stale_reclaimed`、VHT80/MCS 阶梯、A-MPDU 统计与 `--json` 回归对比），并配套一键实机验收套件与跨版本回归对比器（[`scripts/hw-acceptance.ps1`](../scripts/hw-acceptance.ps1)、[`scripts/compare-hw-reports.py`](../scripts/compare-hw-reports.py)、[`docs/HW_ACCEPTANCE.md`](HW_ACCEPTANCE.md)）
- [x] 接入可选 SignPath OSS Authenticode 代码签名流水线（`.github/workflows/release.yml` Secret 门控，无密钥时安全跳过不破坏预览版）并完善 [`docs/CODE_SIGNING.md`](CODE_SIGNING.md)
- [x] 完善标准化 GitHub Issue / PR 模板、第三方合规声明自动化脚本、品牌视觉与图标体系、故障知识库（[`docs/TROUBLESHOOTING.md`](TROUBLESHOOTING.md)）与硬件兼容矩阵自动生成脚本（[`scripts/generate-compat-matrix.py`](../scripts/generate-compat-matrix.py) → [`docs/COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)）
- [ ] **全链路真机稳定性压测**：通过 [`docs/HW_ACCEPTANCE.md`](HW_ACCEPTANCE.md)（`scripts/hw-acceptance.ps1` + `justdrop bench --mode live`）完成连续 50 次大文件收发、睡眠/休眠唤醒恢复、多显示器 DPI 切换、多用户会话隔离与空载内存实测（目标 ≤ 35 MB，详见 **v0.2 Beta 准出门禁对照表**）
- [ ] **SignPath OSS 正式证书签发**：提交 SignPath Foundation 审批并配置 `SIGNPATH_API_TOKEN` / `SIGNPATH_ORGANIZATION_ID`，为正式版消除 Windows SmartScreen 警告

---

## 个人开发者长期维护成本控制守则

为了确保 JustDrop 能持续演进数年而不拖垮维护者，项目严格执行以下边界：

1. **拒绝范围蔓延（Anti-Bloat）**：坚持 **只做 Apple 原生 AirDrop**，不引入安卓互传、小米、华为、Quick Share、LocalSend 或跨协议中继。
2. **暂不做用户态并发 Wi-Fi STA 路由器协议栈**：并发上网的 WPA2/WPA3 加密握手 + 校园网 PEAP + TAP 桥接是维护黑洞；需要同时上网的用户优先推荐 **Tier 1 USB 独立网卡**（零断网、高稳定），内置网卡采用最稳健的「按需接管 + 秒还 Wi-Fi」。
3. **无硬件可测架构（Hardware-Free CI）**：所有上层协议、文件安全、IPC、状态机、驱动 ABI 与合规门禁必须能在 Mock Radio 环回环境下由 GitHub Actions 自动回归，减少手工真机回归负担。
4. **控制依赖栈规模**：不引入 Electron、不捆绑 Python、不自造协议轮子（积极向 `owly` 上游同步与回馈）。
