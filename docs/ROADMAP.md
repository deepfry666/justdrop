# JustDrop 开发路线图（个人开发者可持续维护版）

> **核心策略**：先用**最低风险、最干净许可、最短链路**的方案跑通端到端真实双向 AirDrop 与精致桌面体验，再逐步叠加复杂硬件与高阶能力。避免在早期陷入多网卡驱动泥潭导致项目烂尾。

---

## 里程碑总览

```mermaid
flowchart LR
    M0["M0 架构与基建<br/>（已完成）"] --> M1["M1 硬件诊断与<br/>核心收发引擎<br/>（核心就绪 · 待真机压测）"]
    M1 --> M2["M2 精致桌面体验<br/>Beta 版发布"]
    M2 --> M3["M3 内置网卡插件与<br/>Contacts Only"]
    M3 --> M4["M4 稳定 1.0 与<br/>长期运维体系"]
```

---

## M0：架构规划与仓库基建（已完成）
- [x] 建立私有仓库 `deepfry666/justdrop` 与工程规范
- [x] 完成 NekoDrop / winawdl / WirDrop / owly 深度调研与对比
- [x] 确定技术栈、安全基线、开源许可证边界与 UI 规范
- [x] 输出 ADR 决策记录与硬件兼容性分级体系

---

## M1：兼容性检测工具 + USB 独立无线电核心引擎（v0.1.0-alpha — 核心软件就绪，待真机压测）
**目标**：先交付一个可独立运行的命令行诊断与收发闭环，把最硬核的底层链路（BLE + WinUSB + AWDL + Wintun + AirDrop）彻底验证稳定。

- [x] 搭建 Cargo Workspace（`justdrop-radio-proto` / `justdrop-diag` / `justdrop-core` / `justdrop-service` / `justdrop-radio-usb` / `justdrop-cli`）
- [x] 实现 `justdrop-diag`：PCIe / USB 无线网卡识别、WinRT BLE 外设能力检测、JSON/Markdown 脱敏报告导出
- [x] 实现 `justdrop-radio-proto`：Named Pipe 控制通道 + 4+4 MiB 共享内存无锁数据环 + Mock Radio 环回测试（**无硬件也能在 CI 跑完整集成测试**）
- [x] 接入 `owly-awdl` + `owly-airdrop` + `Wintun` (`awdl0`) + WinRT 原生 BLE 广播
- [x] 实现安全接收层与服务基座：`cpio` 路径穿越消毒、隔离暂存原子落盘、`Zone.Identifier` (MotW) 写入，以及 `justdrop-service` SDDL ACL 管道、10 分钟可见性自动回落、`awdl0` 防火墙隔离与 `restore-wifi` 看门狗
- [x] 实现 `justdrop-radio-usb`（WinUSB 用户态后端、BSD-3-Clause `rtw88`/`rtw89` 芯片驱动框架、预切模与固件 SHA-256 校验）与 `justdrop-cli` 无头工具（`diag` / `radio-probe` / `receive` / `send` / `loopback-test` / `restore-wifi`）
- [x] 建立 GitHub Actions 无硬件 CI（`.github/workflows/ci.yml`：跨平台 `fmt` / `clippy` / 单元测试 / Mock Radio + AirDrop 环回端到端测试 + 开源许可证与二进制合规审计）
- [ ] **真机硬件压测（待 Windows 物理机验证）**：跑通首批 Tier 1 USB 无线网卡（RTL8812BU / RTL8912AU）与真机 iPhone / Mac 双向 1 GB 大文件与多图 / Live Photo 传输（目标：无丢包、稳定 ≥ 20 MB/s、本机 Wi-Fi 零中断）

**M1 验收标准**：在无 UI 情况下，通过 `justdrop-cli` 完成「硬件自检 → iPhone 发 PC 1 GB 视频 → PC 发 iPhone 多张照片与 Live Photo」，全程不影响电脑原有 Wi-Fi。当前已完成全部核心软件链路与无硬件环回端到端验证，剩余 Windows 实体机 + Tier 1 USB 网卡真机压测项待闭环。

---

## M2：原生 Windows 11 桌面体验与安装体系（预计 4–6 周）
**目标**：围绕「精致、轻量、好用」打磨完整桌面产品，达到个人日常主力使用标准（v0.5 Beta）。

- [ ] 搭建 `JustDrop.App`（WinUI 3 / Fluent 2 / Mica）：
  - [ ] 系统托盘常驻、按需主窗口回收（空载总内存目标 ≤ 35 MB）
  - [ ] 快捷托盘浮层（状态开关、可见性切换、10 分钟倒计时、拖放发送）
  - [ ] 屏幕边缘接收确认卡片与实时速率/进度胶囊（支持取消、完成后打开目录/一键复制图片）
  - [ ] 无线网卡兼容性检测向导页与脱敏诊断包导出
  - [ ] 简体中文 / English 实时切换 + 浅色 / 深色 / 跟随系统主题
  - [ ] 开机自启设置（延迟启动服务 + 静默托盘）
- [ ] 实现 `JustDrop.ShellExt`：Windows 11 一级右键菜单「使用 JustDrop 发送」（Sparse MSIX 打包）
- [ ] 安装与卸载体系：Inno Setup 单安装包，自动配置 `justdrop-service`、仅限 `awdl0` Link-Local 的防火墙规则，卸载零残留
- [ ] 扩展 GitHub Actions CI：在 M1 无硬件 Rust CI 与许可证审计基础上，接入 WinUI 3 构建与第三方许可证清单自动打包

**M2 验收标准**：普通用户双击安装包即可完成部署，零命令行、无日常 UAC 弹窗、UI 质感与流畅度接近系统原生工具。

---

## M3：笔记本内置网卡扩展 & Apple ID「仅限联系人」（预计 6–8 周）
**目标**：打破外置 USB 网卡限制，并解锁与 Mac 一致的「仅限联系人」免切换体验（v0.8 RC）。

- [ ] 实现/适配 MIT 许可的 UMDF 2 `driver/regproxy`（含崩溃自动停 DMA 保护与本机自签+即刻删私钥流程）
- [ ] 建立独立 GPL-2.0 插件仓库（严格按 [docs/LICENSING.md](LICENSING.md) 进程隔离），优先支持市占率最高的 **Intel AX200 / AX201 / AX210 / AX211**（按需模式优先，确保 100% 可靠归还 Windows Wi-Fi）
- [ ] 扩展 `justdrop-restore-wifi` 为完整内置 PCIe 网卡一键恢复工具与开机异常自动还原看门狗（M1 已具备 USB 无线电进程 / `awdl0` 防火墙 / 崩溃标记清理）
- [ ] 接入 Apple ID 登录（参考 WirDrop MIT 实现，DPAPI 加密会话、不存密码）以支持 **「仅限联系人」** 与「自己的设备免确认接收」
- [ ] 按社区反馈和实机条件，评估扩展 MediaTek（MT7925 / MT7902）与 Realtek（RTL8852CE / RTL8922AE）插件

---

## M4：v1.0 正式版与长期低成本维护体系
- [ ] 全链路稳定性压测（连续 50 次大文件收发、睡眠/休眠唤醒恢复、多显示器不同 DPI 切换、多用户会话隔离）
- [ ] 内置轻量自动更新器（SHA-256 校验、仅空闲时提示安装、可选稳定/预览通道）
- [ ] 商业/开源代码签名评估（如 SignPath 开源免费代码签名计划，消除 SmartScreen 警告）
- [ ] 完善故障知识库、硬件兼容矩阵自动生成脚本与标准化 Issue 模板

---

## 个人开发者长期维护成本控制守则

为了确保 JustDrop 能持续演进数年而不拖垮维护者，项目严格执行以下边界：

1. **拒绝范围蔓延（Anti-Bloat）**：坚持 **只做 Apple 原生 AirDrop**，不引入安卓互传、小米、华为、Quick Share、LocalSend 或跨协议中继。
2. **暂不做用户态并发 Wi-Fi STA 路由器协议栈**：并发上网的 WPA2/WPA3 加密握手 + 校园网 PEAP + TAP 桥接是维护黑洞；需要同时上网的用户优先推荐 **Tier 1 USB 独立网卡**（零断网、高稳定），内置网卡先做最稳健的「按需接管 + 秒还 Wi-Fi」。
3. **无硬件可测架构（Hardware-Free CI）**：所有上层协议、文件安全、IPC、状态机和 UI 逻辑必须能在 Mock Radio 环回环境下由 GitHub Actions 自动回归，减少手工真机回归负担。
4. **控制依赖栈规模**：不引入 Electron、不捆绑 Python、不自造协议轮子（积极向 `owly` 上游同步与回馈）。
