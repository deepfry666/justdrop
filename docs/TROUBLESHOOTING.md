# JustDrop 故障排查与恢复知识库（Troubleshooting Guide）

本指南覆盖 Windows 10/11 上部署、诊断与使用 JustDrop 时的常见问题。所有排查均遵循 **「先诊断、再定位、随时可一键恢复」** 原则。

---

## 1. 紧急恢复：接管内置网卡后断网或异常退出怎么办？

如果你在内置 PCIe 模式（例如 `Realtek 8852CE`）下遇到断网、蓝屏后重启或无线网卡异常：

1. **方式 A（推荐）**：打开开始菜单，点击 **「JustDrop — 恢复 Windows Wi-Fi」**（即 `justdrop-restore-wifi.exe`）。
2. **方式 B（命令行）**：以管理员打开 PowerShell 运行：
   ```powershell
   justdrop-restore-wifi.exe --oem-script "C:\Program Files\JustDrop\driver\regproxy\scripts\restore-oem-wifi.ps1"
   ```
3. **方式 C（独立脚本）**：直接以管理员运行 `driver\regproxy\scripts\restore-oem-wifi.ps1`。

上述操作会按顺序执行：终止所有无线电后台进程 → 清理 `awdl0` 防火墙规则 → 卸载 `regproxy` 并自动回绑先前保存的原厂 Wi-Fi 驱动 INF → 清除崩溃恢复标记。

---

## 2. iPhone / iPad / Mac 搜不到这台 Windows 电脑

请按以下顺序排查：

1. **检查可见性与 10 分钟回落**：
   - 为防陌生人骚扰，JustDrop 的「所有人」模式会在服务端强制 **10 分钟后自动回落为关闭**（与 iOS 16.2+ 一致）。请点击系统托盘图标确认当前仍处于 **「所有人（10 分钟）」** 或已登录 Apple ID 的 **「仅限联系人」**。
2. **确认无线电与蓝牙状态**：
   - 运行 `justdrop diag`，确认总体结论为 `完全就绪 (Ready)`。
   - 若结论为 `仅可接收 (ReceiveOnly)`：说明本机蓝牙关闭或蓝牙驱动不支持 BLE 外设广播（`IsPeripheralRoleSupported = false`）。此时 iPhone 仍可发给 PC，但 PC 主动唤醒熄屏/待机 iPhone 发起发送会受限。
3. **确认 Windows 防火墙规则已绑定 `awdl0`**：
   - 在 PowerShell 检查：
     ```powershell
     Get-NetFirewallRule -Group "JustDrop AWDL" | Format-Table DisplayName,Enabled,Direction,Action
     ```
   - 规则应仅允许接口 `awdl0`、远端 `fe80::/64` 的入站 TCP `8771` 与 UDP `5353`。
4. **确认 Apple 设备端状态**：
   - 请确保 iPhone / iPad / Mac 已亮屏解锁，Wi-Fi 与蓝牙均开启，且隔空投送未设为「接收关闭」。

---

## 3. USB 网卡插入后不识别（停留在虚拟光驱模式 `0BDA:1A2B`）

部分 Realtek RTL8812BU 适配器首次插入 Windows 时会先枚举为虚拟驱动光驱（`USB\VID_0BDA&PID_1A2B` 或 `0BDA:1A2C`）：

1. 运行 `justdrop diag` 或 `justdrop radio-probe`，若提示 `needs_modeswitch: true`：
2. `justdrop-radio-usb` 内置了 USB Mass Storage 切模指令（Realtek `0xE0` + SCSI `0x1B` 弹出命令），会自动将设备切换为正常 Wi-Fi VID/PID（如 `0BDA:B812` / `2357:012E`）。
3. 若 Windows 仍将其绑定为大容量存储而非 WinUSB，请先在设备管理器中确认已切换出真实的无线网卡 VID/PID，再为该设备绑定微软自带 **WinUSB** 驱动。

---

## 4. 内置 Realtek PCIe 网卡（`RTL8852CE` / `RTL8852BE` / `RTL8922AE`）使用指南

1. **当前验证状态**：
   - **`Realtek RTL8852CE` (`PCI\VEN_10EC&DEV_C852`, Wi-Fi 6E)**：**已实机验证**双向原生 AirDrop，默认启用 VHT80 2SS 自适应速率阶梯（最高 866.7 Mbps）、双向 ADDBA / A-MPDU、5 GHz BTC 蓝牙共存与端到端 TX 背压流控。
   - **`Realtek RTL8852BE` (`PCI\VEN_10EC&DEV_B852`, Wi-Fi 6)** 与 **`RTL8922AE` (`PCI\VEN_10EC&DEV_8922`, Wi-Fi 7)**：已完成 BSD-3-Clause `rtw89` PCIe 芯片配置与 UMDF 2 `regproxy` 适配（Bringup 就绪）。
2. **是否需要关闭 Secure Boot？**
   - **不需要**。`driver/regproxy` 是用户态 **UMDF 2** 驱动，`install-regproxy.ps1` 会在本机生成临时自签证书、仅将公钥写入受信任根证书并**立即销毁私钥**。
3. **台式机插网线 / 单网卡笔记本会断网吗？**
   - **台式机插网线**：完全不断网，有线网卡继续正常上网，内置 PCIe 网卡专职跑 AWDL。
   - **纯 Wi-Fi 笔记本**：推荐开启 **On-Demand PCIe 自动释放**（可在桌面端设置页或通过 `justdrop auto-release --enable --idle-secs 300` 开启），空闲达到阈值后自动归还原厂 Wi-Fi，发件或启用时自动重新接管；同时 Windows 进入睡眠/休眠前服务会自动停止 DMA 并归还原厂 Wi-Fi，避免唤醒断网。
4. **固件文件放哪里？**
   - JustDrop 仓库遵循开源合规红线，不直接提交厂商二进制固件（官方安装包会在发布流水线按 SHA-256 校验打包上游固件，且 `完整安装` 与 `精简安装` 均会自动部署 Tier 1 USB 所需固件）。手动部署时可运行 `installer\verify-firmware.ps1` 自动下载校验，或将来自 Linux `linux-firmware` 的对应固件放置于 `%ProgramData%\JustDrop\firmware\`：
     - `RTL8812BU` / `RTL8822BU` (Tier 1 USB): `rtw88/rtw8822b_fw.bin`
     - `RTL8852CE` (Tier 2 PCIe，已实机验证): `rtw89/rtw8852c_fw-1.bin`
     - `RTL8852BE` (实验性 PCIe Bringup): `rtw89/rtw8852b_fw-1.bin`
     - `RTL8922AE` / `RTL8912AU` (实验性 Bringup): `rtw89/rtw8922a_fw-4.bin`
     - `RTL8821AE` (Tier 3 实验性 PCIe): `rtlwifi/rtl8821aefw_29.bin`

---

## 5. 与 Tailscale / Clash / Meta Tunnel / WireGuard 的共存

- **完全兼容**：JustDrop 的虚拟网卡 `awdl0` 仅使用链路本地 IPv6（`fe80::/64`），**永不添加默认路由**，也不会修改代理或 VPN 的分流表。
- `justdrop diag` 已显式将 `Tailscale Tunnel`、`Meta Tunnel`、`WireGuard`、`Clash`、`Mihomo`、`Sing-Box`、`ZeroTier` 识别为正常 VPN 虚拟网卡，不会误报冲突。
- 若你开启了代理软件的全局 TUN 劫持且发现 IPv6 链路本地流量被异常拦截，请在代理配置中确保 `fe80::/10` 与 `ff02::/16`（mDNS）处于直连/跳过列表。

---

## 6. 接收文件时被安全拦截或提示 SmartScreen 警告

- **路径穿越/非法文件名被拒绝**：JustDrop 在跨平台核心层强制拦截 `..`、绝对/UNC 路径、符号链接、NTFS 备用数据流（`:`）以及 Windows 保留设备名（`CON`、`NUL`、`LPT1` 等），保护系统不被恶意 `cpio` 包覆盖。
- **收到可执行文件弹出 SmartScreen 提示**：这是**预期安全行为**。JustDrop 会为每个接收文件写入 Mark-of-the-Web（`:Zone.Identifier`, `ZoneId=3`），确保 Windows Defender 与 SmartScreen 正常生效，且永不自动执行接收文件。

---

## 7. `JustDropService` 显示离线或托盘提示权限不足

1. 确认服务是否运行：
   ```powershell
   Get-Service JustDropService
   ```
   若已停止，以管理员执行 `Start-Service JustDropService`。
2. 查看滚动服务日志（默认按 5 MiB 自动轮转至 `.1` 备份，路径也会随 `justdrop service-status --json` 的 `log_file_path` 返回）：
   ```powershell
   Get-Content "$env:ProgramData\JustDrop\logs\justdrop-service.log" -Tail 100
   ```
3. `\\.\pipe\JustDrop.Control.v1` 配置了严格 SDDL ACL（仅允许交互式登录用户、`Administrators` 与 `SYSTEM`，且显式排除 `FILE_CREATE_PIPE_INSTANCE`），远程网络/匿名客户端会被系统自动拒绝。

---

## 8. 传输吞吐偏低或掉速怎么排查？（`justdrop bench` 与无线电遥测）

使用内置 `justdrop bench` 命令可同时完成可复现的多档体积吞吐测速与无线电日志指标汇总：

```powershell
# 1. 无硬件本地环回基准（验证协议栈与磁盘/TLS 性能基线，默认 64K,1M,4M）
justdrop bench --mode loopback --sizes 64K,1M,4M --repeat 3

# 2. 真机端到端吞吐测试 + 自动汇总无线电遥测（输出 min/avg/p95 MB/s、rpq_tx_fail、WP 回收与 VHT80/A-MPDU）
justdrop bench --mode live `
  --peer "[fe80::1234%12]:8771" `
  --sizes 1M,10M,100M `
  --repeat 3 `
  --log-path "$env:ProgramData\JustDrop\logs\justdrop-service.log"

# 如需脚本化对比不同版本，追加 --json
```

**关键遥测指标解读**：
- **`rpq_tx_fail` 与失败率**：硬件 RPQ 上报的发送重试耗尽/超时计数。正常近距离 5 GHz 环境下应接近 `0%`（< 1%）；若显著升高，说明 5 GHz 信道干扰强或距离过远，自适应速率阶梯会自动降档，也可临时测试设置环境变量 `JUSTDROP_PCIE_RATE_MODE=ht20` 对比稳定性。
- **`tx_wp_stale_reclaimed`**：500 ms 超时强制回收未释放的 TX WP 槽位计数。偶发 1~2 次属正常容错保护；持续飙升请检查固件版本与射频环境。
- **VHT80 2SS / A-MPDU**：正常高速大文件传输应观察到 `ampdu=on`（默认开启，可用 `JUSTDROP_PCIE_AMPDU=0` 对比排障）且速率阶梯攀升至 `VHT80 2SS MCS7–9`（400–866.7 Mbps PHY 速率）。

---

## 9. Windows 11 一级右键菜单（Sparse MSIX）与 Windows 10 经典菜单回退

JustDrop 安装程序会自动根据操作系统版本与签名状态选择最合适的资源管理器右键菜单注册方式，**无需手动导入 `.reg` 文件**：

1. **Windows 11（已签名正式版）**：
   - 安装包内置已签名的 `JustDrop.ShellExt.msix`，安装程序会自动调用 `Add-AppxPackage -ExternalLocation` 注册 Sparse MSIX 身份，使 **「使用 JustDrop 发送 / Send with JustDrop」** 直接出现在 Windows 11 一级现代右键菜单中。
2. **Windows 11（未签名预览版 / CI 构建）**：
   - 若系统已开启 **Windows 开发者模式**（`设置 → 系统 → 开发者选项 → 开发人员模式`），安装程序会通过松散清单 `AppxManifest.xml` 注册一级菜单。
   - 若未开启开发者模式，安装程序会**跳过 Sparse MSIX 注册（不弹报错）**，并自动使用实际安装目录 `{app}\JustDrop.ShellExt.dll` 注册经典右键菜单（右键文件 →「显示更多选项」即可见）。如需后续开启一级菜单，开启开发者模式后以普通用户运行：
     ```powershell
     & "C:\Program Files\JustDrop\scripts\register-sparse-package.ps1" `
       -ExternalLocation "C:\Program Files\JustDrop" `
       -ManifestPath "C:\Program Files\JustDrop\AppxManifest.xml"
     ```
3. **Windows 10（Build 19041–19045）**：
   - Windows 10 不支持 Win11 现代一级 Sparse MSIX 菜单；安装程序会自动跳过 Sparse MSIX，并使用动态安装路径 `{app}\JustDrop.ShellExt.dll` 在 `HKLM\Software\Classes` 注册经典 `IExplorerCommand` 右键菜单，安装完成后即可在资源管理器中直接右键文件或文件夹发送到附近 Apple 设备。
4. **卸载清理**：
   - 卸载时会自动注销 Sparse MSIX 包并清理经典右键菜单注册表项；若右键菜单缓存未立即刷新，重启 `explorer.exe` 或重新打开资源管理器窗口即可。

---

## 10. 提交 Issue 前如何导出隐私脱敏诊断包？

**切勿直接粘贴包含原始 MAC、IPv6、Windows 用户名或私密文件名的日志。** 请使用内置脱敏导出：

- **桌面端**：打开主窗口 → **兼容性检测** → 点击 **「导出脱敏诊断包」**。
- **命令行**：
  ```powershell
  justdrop diag --export-redacted .\justdrop-diag-bundle
  ```
导出包会自动将所有 MAC、IP、主机名、用户名、设备名、文件名与 SSID 替换为一致性匿名标签（如 `[MAC-1]`、`[USER-1]`、`[PEER-1]`），并在写入后自动执行零泄露校验。
