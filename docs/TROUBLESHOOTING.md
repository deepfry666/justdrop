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

## 4. 主板内置 `Realtek 8852CE`（`10EC:C852`）使用指南

1. **是否需要关闭 Secure Boot？**
   - **不需要**。`driver/regproxy` 是用户态 **UMDF 2** 驱动，`install-regproxy.ps1` 会在本机生成临时自签证书、仅将公钥写入受信任根证书并**立即销毁私钥**。
2. **台式机插网线上网时会断网吗？**
   - **不会**。有线网卡（如 Realtek 2.5GbE）继续正常上网，内置 `RTL8852CE` 专职跑 AWDL，实现零断网并发体验。
3. **固件文件放哪里？**
   - JustDrop 仓库遵循开源合规红线，不直接提交厂商二进制固件。请将来自 Linux `linux-firmware` 的 `rtw89/rtw8852c_fw-1.bin` 放置于 `%ProgramData%\JustDrop\firmware\rtw89\rtw8852c_fw-1.bin`（`justdrop-radio-pcie` 启动前会强制校验 SHA-256 与路径安全）。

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

## 8. 提交 Issue 前如何导出隐私脱敏诊断包？

**切勿直接粘贴包含原始 MAC、IPv6、Windows 用户名或私密文件名的日志。** 请使用内置脱敏导出：

- **桌面端**：打开主窗口 → **兼容性检测** → 点击 **「导出脱敏诊断包」**。
- **命令行**：
  ```powershell
  justdrop diag --export-redacted .\justdrop-diag-bundle
  ```
导出包会自动将所有 MAC、IP、主机名、用户名、设备名、文件名与 SSID 替换为一致性匿名标签（如 `[MAC-1]`、`[USER-1]`、`[PEER-1]`），并在写入后自动执行零泄露校验。
