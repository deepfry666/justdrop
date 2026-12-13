# JustDrop 实机硬件一站式验收指南（Hardware Acceptance Guide）

> **目标**：把零散的真机调试窗口变成**一次可复现、可横向对比、证据边界清晰且已自动脱敏的标准化验收流程**。手边有一台 Windows 11 笔记本（如主力内置网卡 `Realtek RTL8852CE` 或 Tier 1 USB 独立网卡）和一台 iPhone / Mac，即可一键运行自动阶段、独立补录人工核验项，产出区分 **自动阶段 / 人工核验 / 未测项** 的完整报告，并直接对照 **v0.2 Beta 准出门禁**。

---

## 1. 一键验收涵盖什么？（含单向/双向证据边界）

> [!WARNING]
> **传输方向边界（严禁将单向自动测试冒充为双向通过）**
> `live` 与 `soak` 阶段调用的 `justdrop bench --mode live` **仅执行 `Windows → Apple` 单向自动发送**（`direction = "windows_to_apple"`, `execution_kind = "automated"`）。
> - 7 个自动阶段全部通过仅代表 **`automated_verdict = PASS`**（证明 Windows → Apple 发送、宿主机空载内存、睡眠电源恢复与原厂 Wi-Fi 归还达标）。
> - 若未实际执行并记录 **`Apple → Windows` 接收完整性**（`manual_checks.apple_to_windows_receive`）及其他 Beta 阻塞型人工核验项，报告将严格输出 **`bidirectional_verified = false`**、**`overall_verdict = PARTIAL`**、**`beta_gate_verdict = PARTIAL`**，绝不声称双向互传已验证或 v0.2 Beta 准出通过。

[`scripts/hw-acceptance.ps1`](../scripts/hw-acceptance.ps1)（同时兼容 **Windows PowerShell 5.1** 与 **PowerShell 7+**；Windows 真机需以管理员身份运行）在同一个 `try { ... } finally { ... }` 事务中串联 7 个自动阶段：

| 阶段 | 含义与方向属性 | 调用的真实 `justdrop` 命令与系统检测 | 修正后硬性判定门禁与默认阈值 |
| --- | --- | --- | --- |
| `env` | 环境、版本一致性与驱动预检 | `justdrop diag --lang zh-CN --export-redacted <dir> --json`、`justdrop radio-probe --json`、`justdrop service-status --lang zh-CN --json`、`Get-Service` / `Win32_Service` / `Get-Process`、`Get-PnpDevice` | ① `diag.verdict == ready`（或 `-AllowReceiveOnlyEnv` 下 `receive_only`）且 `zero_pii_leaked == true`；② `JustDropService` 在线，且**实际运行中服务二进制的 `--version` 与安装根目录必须同当前 `justdrop.exe` 一致**（严防跨目录混用）；③ 启动前无异常残留 `RegProxy` 绑定或 `crash_marker` / `currentlyBound=true` 的 `regproxy-rollback.json`。**`env` 未通过时，后续阶段绝不调用 `justdrop enable` 接管网卡！** |
| `loopback` | 无硬件环回基线 | `justdrop bench --mode loopback --sizes 64K,1M,4M --repeat 3 --json` | `passed == true`、`awdl_mock.passed == true`、`overall_avg_mb_s >= 20.0 MB/s` |
| `live` | 真机多档吞吐矩阵（**仅 `Windows → Apple` 单向发送**） | `justdrop enable [--allow-pcie] --lang zh-CN --json`、`justdrop peers --lang zh-CN --json`、逐档运行 `justdrop bench --mode live --peer <peer> --sizes <sz> --repeat 1 --timeout-secs 600 --log-path <log> --json` | 默认 `10M, 100M, 1G` 各请求档位及次数全部执行完成、`failed == 0`、峰值有效吞吐 `>= 20.0 MB/s`；PCIe 模式下若吞吐达标但缺少有效 `run_window` 遥测证据判 `PARTIAL`，失败或超遥测阈值判 `FAIL` |
| `soak` | 连续大文件稳定性压测（**仅 `Windows → Apple` 单向发送**） | `justdrop bench --mode live --peer <peer> --sizes 10M --repeat 50 --timeout-secs 180 --log-path <log> --json` | ① **真实执行次数核验**：`sizes[0].repeat` 与 `runs` 明细数必须严格等于 `50`（如 `1/1 < 50` 直接判 `FAIL`）；② 成功率 `100.0%`、`effective_p50_mb_s >= 15.0 MB/s`；③ **PCIe 窗口遥测硬门禁**：要求 `scope == "run_window"`、`samples >= 2`、核心计数字段齐全且 `(delta_rpq_tx_done + delta_rpq_tx_fail) > 0`（缺证据判 **`PARTIAL`**；`rpq_tx_fail_rate_pct > 2.0%` 或 `delta_tx_wp_stale_reclaimed > 10` 判 **`FAIL`**） |
| `memory` | 空载驻留内存采样 | 先 `justdrop disable --lang zh-CN --json` 回到 `Idle`，再用 `Win32_PerfFormattedData_PerfProc_Process` (`WorkingSetPrivate`) 对 `JustDrop.App` + `justdrop-service` 采样 180 秒（间隔 10 秒） | 服务在线（未加 `-AllowMissingApp` 时 `JustDrop.App` 亦须托盘在场且主窗口关闭），`App + Service` Private Working Set 峰值 `<= 35.0 MB` |
| `sleep` | 引导式睡眠唤醒与 Wi-Fi 归还 | **睡前先激活无线电进入 `Running_PCIe` / `Running_USB`**，引导系统睡眠 15~30s 唤醒后检查 `service-status`、PnP `RegProxy`、`Get-NetAdapter`、`Get-WinEvent` 电源事件与服务日志增量 | ① **睡前启用失败直接判 `FAIL`**；② **真实电源事件门禁**：必须观测到系统电源事件 ID `1 / 42 / 107 / 506 / 507` 或服务日志电源事件（仅空等 >10s 无电源事件判 **`PARTIAL`**）；③ **唤醒状态机核验**：若 `auto_release_enabled && visibility == Off` 或睡眠中 `Everyone` 到期回落 `Off`，必须保持 `Idle` 且 Wi-Fi `Up`（若仍接管 `Running_PCIe` 判 `FAIL`）；若可见性未过期或关闭自动释放，合法重接管 `Running_PCIe` 后脚本主动 `disable` 验证归还原厂 Wi-Fi `Up`、`RegProxy == 0`、`crash_marker == false` |
| `cleanup` | **始终执行**的兜底清理与恢复 | `justdrop disable --lang zh-CN --json` → 核查 PnP / 崩溃标记 / 防火墙规则 / 原厂 Wi-Fi → 必要时依次兜底调用 `justdrop restore-wifi --json`、`justdrop-restore-wifi.exe`、`restore-oem-wifi.ps1` | 必须同时满足：`regproxy_bound_remaining == 0`、无 `radio_takeover.marker.json` 与 `currentlyBound=true` 的 `regproxy-rollback.json`（`crash_marker_remaining == false`）、`JustDrop AWDL` 防火墙规则残留 `firewall_rules_remaining == 0`、且原厂 Wi-Fi 驱动绑定恢复且网卡连接 `Status == Up`（`oem_wifi_verified == true`） |

> [!IMPORTANT]
> - **服务看门狗周期遥测桥接**：在 PCIe 接管期间，`justdrop-service`（`crates/justdrop-service/src/watchdog.rs`）会自动从 `justdrop-radio-pcie` stderr 严格按白名单提取纯无符号整数周期遥测行（`"PCIe radio telemetry"`：`tx_be_ok`、`tx_mgmt_ok`、`tx_ring_full`、`tx_wp_stale_reclaimed`、`rpq_tx_done`、`rpq_tx_fail`、`rx_ok`）桥接写入 `justdrop-service.log`，因此无需手工重定向即可由 `justdrop bench --log-path` 精确截取 `run_window` 样本。
> - **异常中断安全兜底**：即使中途按 `Ctrl+C` 或某阶段抛错，`finally` 块仍会自动停用接管、核验恢复原厂 Windows Wi-Fi 并落盘已脱敏的 `summary.json` / `summary.md`。

---

## 2. 三种包入口、固件/Wintun 准备与 `LocalSystem` 服务启动

根据你手头拿到的产物来源，按对应入口准备环境（**切勿跨目录混用不同版本的 CLI 与运行中服务**）：

### 2.1 三种运行包入口对照

| 入口类型 | 目录布局特征 | `wintun.dll` 与 `firmware\` 是否已内置 | 接管网卡前的准备步骤 |
| --- | --- | --- | --- |
| **A. CI 构建测试包**<br/>(`dist\test-bundle` / GitHub Actions Artifact) | 根目录含 `justdrop.exe`、`justdrop-service.exe`、`justdrop-radio-*.exe`、`justdrop-restore-wifi.exe`，同级含 `app\`、`driver\regproxy\`、`installer\verify-*.ps1`、`scripts\`、`docs\HW_ACCEPTANCE.md` | **否**（CI 测试包不捆绑第三方二进制固件与 Wintun） | **趁本机仍有互联网连接时**，先在解压根目录执行：<br/>`.\installer\verify-firmware.ps1 -OutputDir .\firmware`<br/>`.\installer\verify-wintun.ps1 -OutputDir .` |
| **B. 发布便携包**<br/>(`JustDrop-<ver>-win-x64-portable.zip`) | 根目录直接放置 6 个核心二进制、**已通过 SHA-256 校验的 `wintun.dll`**、同级 **`firmware\`**、`driver\regproxy\`、`app\JustDrop.App.exe`、`scripts\hw-acceptance.ps1`、`scripts\compare-hw-reports.py`、`docs\HW_ACCEPTANCE.md` | **是（开箱即用）**，`justdrop-service.exe` 在同级目录直接发现 `wintun.dll`、`driver\regproxy\` 与 `firmware\` | 无需联网下载固件或 `wintun.dll`；解压后直接按 2.2 节以 `LocalSystem` 注册启动当前目录下的 `justdrop-service.exe` 即可 |
| **C. 已安装目录**<br/>(`C:\Program Files\JustDrop`) | 由用户安装程序 `JustDrop-Setup-<ver>-x64.exe` 安装（**注：验收脚本与对比器绝不打进用户安装器**，需从源码仓库运行 `.\scripts\hw-acceptance.ps1`） | **是**，且已自动注册启动 `LocalSystem` 服务 `JustDropService` | 确认仓库版本与已安装版本完全一致，直接运行：`.\scripts\hw-acceptance.ps1 -JustDropExe "C:\Program Files\JustDrop\justdrop.exe" -AppExe "C:\Program Files\JustDrop\app\JustDrop.App.exe"` |

### 2.2 以 `LocalSystem` 注册并启动服务（满足 PCIe DMA `SeLockMemoryPrivilege`）

UMDF 2 `regproxy` 使用 Windows AWE (`AllocateUserPhysicalPages`) 在用户态分配物理连续的 PCIe DMA 缓冲区，强依赖 Windows **「锁定内存页」特权（`SeLockMemoryPrivilege`）**。
**注意**：即使「以管理员身份运行」的 PowerShell 令牌默认也**不持有** `SeLockMemoryPrivilege`（直接在控制台运行 `--console` 会在断网接管后报 Win32 错误 `1300 ERROR_NOT_ALL_ASSIGNED`），而 **`LocalSystem` Windows 服务天然持有该特权**。

对于 **入口 A（`test-bundle`）** 或 **入口 B（`portable.zip`）**，请以**管理员身份**打开 PowerShell 进入解压根目录执行：

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 【仅入口 A (CI test-bundle) 需要】趁 Wi-Fi 仍有网，下载并 SHA-256 校验固件与 Wintun：
if (-not (Test-Path -LiteralPath .\firmware\rtw89\rtw8852c_fw-1.bin)) {
    .\installer\verify-firmware.ps1 -OutputDir .\firmware
}
if (-not (Test-Path -LiteralPath .\wintun.dll)) {
    .\installer\verify-wintun.ps1 -OutputDir .
}

# 若机器上曾注册过其他目录（如旧版 Program Files）的 JustDropService，先停用删除以防跨目录混用被 env 阶段拦截：
if ($null -ne (Get-Service -Name JustDropService -ErrorAction SilentlyContinue)) {
    sc.exe stop JustDropService | Out-Null
    Start-Sleep -Seconds 2
    sc.exe delete JustDropService | Out-Null
    Start-Sleep -Seconds 1
}

# 以 LocalSystem 注册并启动当前包根目录下的 justdrop-service.exe
$svcExe = (Resolve-Path -LiteralPath .\justdrop-service.exe).Path
New-Service -Name JustDropService -BinaryPathName "`"$svcExe`"" -StartupType Manual | Out-Null  # 默认即 LocalSystem
Start-Service JustDropService
```

随后在**普通桌面用户会话**下启动 `.\app\JustDrop.App.exe`，并**关闭主窗口仅保留右下角系统托盘图标常驻**（满足 `memory` 阶段 `<= 35.0 MB` 空载测量条件）。

> [!TIP]
> 全部实机验收结束后，若使用的是临时 `test-bundle` / `portable.zip`，可在确认 `cleanup` 已恢复原厂 Wi-Fi 后清理临时服务：
> `sc.exe stop JustDropService ; sc.exe delete JustDropService`

---

## 3. 运行命令、参数速查与独立手工项记录指南

### 3.1 常用运行命令

以 **管理员身份** 打开 PowerShell（Windows PowerShell 5.1 或 PowerShell 7+ 均可），在包根目录或仓库根目录执行：

```powershell
# 1) 完整 7 阶段自动验收（PCIe 内置网卡模式）
.\scripts\hw-acceptance.ps1 -RadioMode pcie

# 2) 已知对端 peer_id 或链路本地地址，并在同一命令中一并记录已完成的手工核验结果
.\scripts\hw-acceptance.ps1 -RadioMode pcie -Peer "123456abcdef" `
  -AppleToWindowsReceiveStatus PASS -AppleToWindowsReceiveNote "iPhone->Win11 1GB 文件 SHA256 一致、多图+Live Photo 完整、MotW 正常" `
  -DpiCheckStatus PASS -DpiCheckNote "100% 与 150% 双屏拖动主窗口与托盘浮层无模糊裁切" `
  -MultiUserCheckStatus PASS -MultiUserCheckNote "第二标准本地账户无法访问主会话管道及私有接收目录" `
  -RecoveryDrillStatus PASS -RecoveryDrillNote "接管态运行 justdrop-restore-wifi.exe 后 4s 内原厂 Wi-Fi 恢复 Up"

# 3) 验收 Tier 1 USB 独立网卡（此时 tier1_usb_matrix 自动成为 Beta 阻塞项）
.\scripts\hw-acceptance.ps1 -RadioMode usb -ManualChecksJson .\manual-checks.json

# 4) 跑完自动阶段后，离线将手工项补录进已有报告目录（零硬件/服务触碰，自动脱敏并重算总 Verdict）
.\scripts\hw-acceptance.ps1 `
  -UpdateReportDir .\hw-acceptance-reports\hw-acceptance-20261213-201500 `
  -ManualChecksJson .\manual-checks.json
```

### 3.2 全部可调参数速查（保留全部默认阈值）

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-Skip` | `@()` | 可跳过自动阶段：`env`、`loopback`、`live`、`soak`、`memory`、`sleep`（逗号分隔；**严禁跳过 `cleanup`**） |
| `-Peer` | `''` | 指定 `peer_id` 或 `[fe80::...%scope]:8771`；为空时运行 `justdrop peers --json` 交互选择 |
| `-RadioMode` | `'auto'` | `auto` / `pcie` / `usb`（`pcie` 自动传 `--allow-pcie` 并启用 PCIe 窗口遥测门禁） |
| `-AllowExperimentalTier3` | `$false` | 为 `diag` 与 `enable` 追加 `--allow-experimental-tier3`（如验证 `RTL8821AE`） |
| `-AllowReceiveOnlyEnv` | `$false` | 蓝牙不支持外设广播时允许 `diag.verdict == receive_only` 通过 `env` 阶段 |
| `-OutputRoot` | `.\hw-acceptance-reports` | 输出根目录，每次运行创建 `hw-acceptance-YYYYMMDD-HHMMSS` |
| `-UpdateReportDir` | `''` | **离线补录模式**：仅更新指定既有报告目录的 `manual_checks` 并重算 `summary.json` / `summary.md`，不操作硬件或服务 |
| `-ManualChecksJson` | `''` | 从 JSON 文件批量读取 6 个手工核验项的 `status` 与 `evidence`（自动经脱敏器清洗） |
| `-AppleToWindowsReceiveStatus` / `-AppleToWindowsReceiveNote` | `''` / `''` | 独立记录 `apple_to_windows_receive` 状态（`PASS`/`PARTIAL`/`FAIL`/`UNTESTED`/`NOT_APPLICABLE`）与证据备注 |
| `-DpiCheckStatus` / `-DpiCheckNote` | `''` / `''` | 独立记录 `dpi_multi_monitor` 状态与证据备注 |
| `-MultiUserCheckStatus` / `-MultiUserCheckNote` | `''` / `''` | 独立记录 `multi_user_isolation` 状态与证据备注 |
| `-RecoveryDrillStatus` / `-RecoveryDrillNote` | `''` / `''` | 独立记录 `manual_recovery_drill` 状态与证据备注 |
| `-LogPath` | 自动探测 | 传给 `justdrop bench --log-path`，默认从 `service-status` 的 `log_file_path` 获取 |
| `-LoopbackSizes` / `-LoopbackRepeat` / `-MinLoopbackAvgMbS` | `'64K,1M,4M'` / `3` / `20.0` | 环回基线档位、次数与最低平均吞吐（MB/s） |
| `-LiveSizes` / `-LiveRepeat` / `-LiveTimeoutSecs` / `-MinLiveThroughputMbS` | `@('10M','100M','1G')` / `1` / `600` / `20.0` | 真机单向发送矩阵档位、次数、单次超时与峰值有效吞吐下限 |
| `-SoakCount` / `-SoakSize` / `-SoakTimeoutSecs` | `50` / `'10M'` / `180` | 连续压测次数（上限 500）、单次体积与单次超时 |
| `-MinSoakSuccessRatePct` / `-MinSoakP50MbS` | `100.0` / `15.0` | 连续压测最低成功率与 P50 有效吞吐下限 |
| `-MaxRpqTxFailRatePct` / `-MaxStaleWpReclaimedDelta` | `2.0` / `10` | PCIe 遥测 `rpq_tx_fail_rate_pct` 上限与窗口 `delta_tx_wp_stale_reclaimed` 增量上限 |
| `-MemoryDurationSecs` / `-MemoryIntervalSecs` / `-MaxIdleMemoryMb` | `180` / `10` / `35.0` | 空载采样时长、采样间隔与 `App + Service` 合计峰值上限 |
| `-AllowMissingApp` | `$false` | 仅测试无头服务时允许未检测到 `JustDrop.App.exe` |
| `-SleepRecoveryTimeoutSecs` | `60` | 唤醒或主动归还后等待服务、PnP 解绑与原厂 Wi-Fi `Up` 的最长秒数 |
| `-ForceRestoreWifi` | `$false` | 在 `cleanup` 阶段无论状态如何均强制执行一次硬恢复 |
| `-NonInteractive` | `$false` | 无人工输入模式（未传 `-Peer` 时尝试自动选首个 peer；自动跳过 `sleep`） |

### 3.3 6 个独立手工/接收核验项（`manual_checks`）规范

每项均独立记录于 `summary.json` 的 `manual_checks.<key>` 中（固定字段：`title`、`execution_kind = "manual"`、`blocking_beta`、`status`、`evidence`、`updated_at_utc`），状态枚举统一为：
- `PASS`：人工按标准完整执行并全部通过；
- `PARTIAL`：仅完成部分子项（如仅测了单张小图接收，未测大文件/Live Photo/MotW）；
- `FAIL`：实测发现功能错误、损坏、越权或未能恢复；
- `UNTESTED`：本次尚未执行人工核验（默认值）；
- `NOT_APPLICABLE`：当前硬件范围不适用（如仅测内置 PCIe 网卡时的 `tier1_usb_matrix`）。

| 键名 (`manual_checks.<key>`) | 是否阻塞 v0.2 Beta (`blocking_beta`) | 实机验收通过标准（`status = PASS` 要求） |
| --- | --- | --- |
| `apple_to_windows_receive` | **是 (`true`)**（决定 `apple_to_windows` 与 `bidirectional_verified`） | 从 iPhone / Mac 向 Windows 投送：① 大文件（≥ 100 MB~1 GB，`Get-FileHash -Algorithm SHA256` 源端与落盘文件完全一致）；② 多张照片批量并发接收零丢失；③ iPhone Live Photo 成对落盘（`.HEIC` + `.MOV` 均完整可播放）；④ `Get-Item <file> -Stream Zone.Identifier` 确认附带 MotW 标记且路径消毒正常 |
| `dpi_multi_monitor` | **是 (`true`)** | 在 100% 与 150%（或更高）DPI 显示器间拖动 `JustDrop.App` 主窗口、打开 320px 系统托盘 Acrylic 浮层并触发屏幕边缘接收卡片，字体排版、图标、圆角阴影与 Fluent 2 动效无模糊、错位或裁切 |
| `multi_user_isolation` | **是 (`true`)** | 在同一台 Windows 主机切换（或 `runas`）第二个标准本地账户：验证非活动/非授权会话受 Named Pipe SDDL ACL 与用户专属接收目录隔离保护，无法越权劫持主用户传输或读取主用户私有接收文件 |
| `manual_recovery_drill` | **是 (`true`)** | 在 PCIe 接管态（`Running_PCIe`）下模拟异常中断或手动运行开始菜单「JustDrop — 恢复 Windows Wi-Fi」/ `.\justdrop-restore-wifi.exe`，确认数秒内 `RegProxy` 解绑归零、无 `crash_marker` / `currentlyBound=true` 的 `regproxy-rollback.json` / `JustDrop AWDL` 防火墙规则残留，且原厂 Wi-Fi 自动恢复 `Up` 并可正常联网 |
| `contacts_only_identity` | 否 (`false`，推荐附加核验) | 登录/配置 Apple ID 身份证书与自有设备后，将可见性设为「仅限联系人（Contacts Only）」，验证 Apple 设备可正常通过 BLE 2 字节短哈希发现 Windows，且同 Apple ID 自有设备投送可自动免点接受 |
| `tier1_usb_matrix` | `-RadioMode usb` 时为 **`true`**；`pcie` 模式为 `false`（默认 `NOT_APPLICABLE`） | 插入 Tier 1 USB 独立网卡（`RTL8812BU` / `RTL8912AU`），验证 1 GB 大文件双向稳定 `>= 20 MB/s`、多图与 Live Photo 完整接收，且全程宿主机原厂内置 Wi-Fi 不断网 |

`-ManualChecksJson` 文件示例（`manual-checks.json`）：

```json
{
  "apple_to_windows_receive": {
    "status": "PASS",
    "evidence": "iPhone 15 Pro -> Win11: 1GB 测试包 SHA-256 一致，20 张照片 + 3 组 Live Photo (.HEIC+.MOV) 完整，Zone.Identifier=3"
  },
  "dpi_multi_monitor": {
    "status": "PASS",
    "evidence": "内置屏 150% + 外接屏 100% 跨屏拖动主窗口、托盘浮层与边缘接收卡片无裁切模糊"
  },
  "multi_user_isolation": {
    "status": "PASS",
    "evidence": "本地标准账户 StandardUser2 访问主会话私有接收目录被拒绝，管道会话隔离符合预期"
  },
  "manual_recovery_drill": {
    "status": "PASS",
    "evidence": "PCIe 接管态执行 justdrop-restore-wifi.exe，RegProxy=0、防火墙残留=0、原厂 Wi-Fi 3s 内恢复 Up"
  },
  "contacts_only_identity": {
    "status": "PASS",
    "evidence": "Contacts Only 模式下自有 Mac 与 iPhone 正常发现并自动接收"
  },
  "tier1_usb_matrix": {
    "status": "NOT_APPLICABLE",
    "evidence": "本轮为内置 RTL8852CE PCIe 专项验收"
  }
}
```

---

## 4. 产出目录与多层 Verdict 解读

每次运行在 `hw-acceptance-reports\hw-acceptance-<YYYYMMDD-HHMMSS>\` 下生成：

```text
hw-acceptance-20261213-201500\
├── summary.json                  # 机器可读全量结构化报告（schema_version=1，含自动阶段+方向覆盖+手工项）
├── summary.md                    # 简体中文 Markdown 汇总报告（分列自动阶段、传输方向、人工核验与未测项）
├── diag-redacted\
│   ├── diagnostic-report.json    # justdrop diag --export-redacted 官方脱敏报告
│   ├── diagnostic-summary.md
│   └── error-log-redacted.txt
└── raw\
    ├── radio-probe.json
    ├── service-status.json
    ├── pnp-binding.json
    ├── loopback-bench.json
    ├── live-bench-10M.json       # 每档体积各自保存一份原始 BenchReport JSON
    ├── live-bench-100M.json
    ├── live-bench-1G.json
    ├── soak-bench.json           # 包含全部 50 次明细、P50/P95 及 run_window 遥测聚合
    ├── memory-samples.json       # 空载内存时间序列
    ├── sleep-resume.json         # 睡眠前后可见性、电源事件、唤醒分支与 Wi-Fi 归还核验明细
    └── cleanup-restore.json      # RegProxy、崩溃标记、防火墙规则与原厂 Wi-Fi 恢复核验明细
```

### 4.1 四层结论（Verdict）精确语义

新版 `summary.json` 保持 `schema_version = 1`（向后兼容旧报告），严格区分自动阶段与整体准出结论：

1. **单阶段结论 (`stages.<stage>.verdict`)**：
   - `PASS`：该自动阶段完成执行、满足全部性能/安全阈值且关键证据齐全。
   - `PARTIAL`：吞吐或表面状态达标，但**缺少关键运行时证据**（例如 PCIe `soak`/`live` 缺少有效 `run_window` 遥测或 `samples < 2`、或 `sleep` 未观测到系统/服务电源事件仅空等回车）。
   - `FAIL`：阈值不达标、实际执行次数不足（如 `soak` `< 50`）、睡前启用失败、清理残留防火墙/驱动/断网或抛错。
   - `SKIP`：通过 `-Skip`、交互按 `S` 或非交互模式跳过。
2. **自动阶段汇总结论 (`automated_verdict`)**：
   - 仅汇总 7 个自动阶段：`7` 阶段全 `PASS` → `PASS`；任一 `FAIL`/未捕获异常 → `FAIL`；无 `FAIL` 但含 `PARTIAL` 或 `SKIP` → `PARTIAL`；除 `cleanup` 外全 `SKIP` → `SKIP`。
3. **传输方向与双向互传标志 (`direction_coverage` & `bidirectional_verified`)**：
   - `direction_coverage.windows_to_apple`（`execution_kind = "automated"`）：由 `live` / `soak` 自动发送推导。
   - `direction_coverage.apple_to_windows`（`execution_kind = "manual"`）：对应 `manual_checks.apple_to_windows_receive.status`。
   - `bidirectional_verified`：**仅当 `windows_to_apple == "PASS"` 且 `apple_to_windows == "PASS"` 时才为 `true`**。
4. **Beta 准出门禁与整体验收结论 (`beta_gate_verdict` & `overall_verdict`)**：
   - `FAIL`（脚本退出码 `1`）：任一自动阶段 `FAIL`、未捕获异常或任一 `manual_checks` 为 `FAIL`。
   - `PASS`（脚本退出码 `0`）：**`automated_verdict == "PASS"` 且 `bidirectional_verified == true` 且所有 `blocking_beta == true` 的人工核验项均为 `"PASS"`**。
   - `PARTIAL`（脚本退出码 `0`）：已执行项无 `FAIL`，但存在自动阶段 `PARTIAL`/`SKIP`，**或** 仅跑完单向自动阶段而阻塞型人工核验项仍处于 `UNTESTED`/`PARTIAL`。

---

## 5. v0.2 Beta 准出门禁对照表（ROADMAP 未勾选项逐一映射）

下表将 [`docs/ROADMAP.md`](ROADMAP.md) 中待验收条目精确映射到自动阶段、人工核验键名与通过门禁，清晰区分 **自动覆盖** 与 **人工必测**：

| ROADMAP 里程碑与未勾选项 | 是否阻塞 v0.2 Beta | 验证方式与对应阶段 / 键名 | 准出通过门禁（全部满足方为 `PASS`） |
| --- | --- | --- | --- |
| **M4 · 连续 50 次大文件双向收发** | **是（核心门禁）** | **自动**：`live` + `soak`（`Windows → Apple`）<br/>**人工**：`manual_checks.apple_to_windows_receive`（`Apple → Windows`） | ① `live`（`10M,100M,1G`）全成功且峰值有效吞吐 `>= 20.0 MB/s`；② `soak` 真实完成 `50 × 10M`、成功率 `100.0%`、`effective_p50_mb_s >= 15.0 MB/s`；PCIe 模式具备 `scope == "run_window"`、`samples >= 2`、有效 RPQ 增量 `> 0`，且 `rpq_tx_fail_rate_pct <= 2.0%`、`delta_tx_wp_stale_reclaimed <= 10`；③ `apple_to_windows_receive == PASS`（大文件 SHA-256、多图、Live Photo `.HEIC + .MOV`、MotW 完整），达成 **`bidirectional_verified == true`** |
| **M4 · 睡眠/休眠唤醒恢复与异常恢复** | **是（核心门禁）** | **自动**：`sleep` + `cleanup`<br/>**人工**：`manual_checks.manual_recovery_drill` | ① 睡前成功激活无线电；② 观测到真实系统电源事件 ID `1/42/107/506/507` 或服务电源日志；③ 按可见性与自动释放策略正确保持 `Idle` 或合法重接管 `Running_PCIe` 后主动 `disable` 归还原厂 Wi-Fi `Up`；④ `cleanup` 验证 `RegProxy == 0`、无 `crash_marker`/`currentlyBound=true` 的 `regproxy-rollback.json`、`JustDrop AWDL` 防火墙残留 `== 0`、原厂 Wi-Fi `Up`；⑤ `manual_recovery_drill == PASS` |
| **M4 · 空载内存实测（≤ 35 MB）** | **是（核心门禁）** | **自动**：`memory` | 无线电 `Idle` 且 `JustDrop.App` 关闭主窗口仅系统托盘常驻采样 180s，`App + Service` Private Working Set 峰值 `<= 35.0 MB` |
| **M4 · 多显示器 DPI 切换** | **是（核心门禁）** | **人工**：`manual_checks.dpi_multi_monitor` | 在 100% / 150%+ DPI 双显示器（或缩放切换）间拖动主窗口、托盘浮层与边缘接收卡片无模糊、错位或裁切，记录为 `PASS` |
| **M4 · 多用户会话隔离** | **是（核心门禁）** | **人工**：`manual_checks.multi_user_isolation` | 第二标准 Windows 账户会话无法越权访问主会话专属管道操作或主用户私有接收目录，记录为 `PASS` |
| **M3 · Apple ID 仅限联系人与自动接收** | 否（推荐附加核验） | **人工**：`manual_checks.contacts_only_identity` | `Contacts Only` 模式下 BLE 2 字节短哈希发现与自有设备免点接受正常（亦可用于加速 50 次 `soak`） |
| **M1 · Tier 1 USB 实体卡压测（`RTL8812BU` / `RTL8912AU`）** | **USB 支持宣称门禁**（`-RadioMode usb` 时 `blocking_beta = true`；仅内置 PCIe 验收时为 `NOT_APPLICABLE`） | **自动**：`-RadioMode usb` 运行 `env` + `live` + `soak` + `cleanup`<br/>**人工**：`manual_checks.tier1_usb_matrix` | 1 GB 大文件双向稳定 `>= 20.0 MB/s`、多图与 `Live Photo (.HEIC + .MOV)` 完整还原、宿主机原厂 Wi-Fi 全程零断网 |
| **M3 · `RTL8852BE` / `RTL8922AE` 实机 Bringup 回归** | 否（`RTL8852CE` 为当前主力已验证芯片；这两款保持 Bringup 标注直至实机跑通） | 在对应物理机上以 `-RadioMode pcie` 执行完整流程 | 完成至少 1 轮双向收发 + `sleep` + `cleanup` 零残留恢复后，方可在兼容矩阵升级为 `硬件实机已验证` |
| **M3 · 独立 GPL-2.0 内置网卡插件仓库（Intel/MediaTek）** | 否（按社区需求扩展） | — | 不阻塞 v0.2 Beta / v1.0 |
| **M4 · SignPath OSS 正式证书签发** | 否（v1.0 正式版门禁） | GitHub Actions `release.yml` | 配置 `SIGNPATH_API_TOKEN` 与 `SIGNPATH_ORGANIZATION_ID` 消除 SmartScreen 警告；v0.2 Beta 允许以测试签名与发布说明先行 |

---

## 6. 家中 Win11 `RTL8852CE` 实机验收操作清单

针对家中单内置网卡 **`Realtek RTL8852CE` Windows 11 笔记本 + iPhone / Mac** 场景，提供两套标准化操作清单。单网卡机器无需插网线，脚本仅在 `live` / `soak` / `sleep` 阶段按需接管，并在 `memory` 与 `cleanup` 阶段自动归还原厂 Wi-Fi。

### 6.1 短流程（快速冒烟，约 5~8 分钟）

> **适用场景**：日常改完驱动/无线电/协议代码后的真机快速健康检查。
> **结论预期**：因显式跳过 50 次 `soak`、`memory`、`sleep` 及部分人工项，最终 `automated_verdict = PARTIAL`、`overall_verdict = PARTIAL`、`beta_gate_verdict = PARTIAL`——**仅用于快速冒烟，不可作为 v0.2 Beta 准出签字依据**。

1. **前置准备（约 2 分钟）**：
   - 按第 2 节准备好包目录（若为 CI `test-bundle`，趁 Wi-Fi 有网先跑 `.\installer\verify-firmware.ps1 -OutputDir .\firmware` 与 `.\installer\verify-wintun.ps1 -OutputDir .`；若为 `portable.zip` 或已安装版则已内置）。
   - 确认当前目录下的 `JustDropService` 已以 `LocalSystem` 启动，普通用户已启动 `JustDrop.App.exe` 托盘；iPhone / Mac 亮屏并开启隔空投送 **「所有人（10 分钟）」**。
2. **执行自动短流程（环境预检 + 环回 + 10M `Windows → Apple` 发送 + `cleanup` 恢复）**：
   ```powershell
   .\scripts\hw-acceptance.ps1 -RadioMode pcie -LiveSizes 10M -Skip soak,memory,sleep
   ```
   按终端提示选择对端设备并在 iPhone / Mac 上点一次「接受」。
3. **穿插 1 次 `Apple → Windows` 接收冒烟**：
   - 在系统托盘浮层打开可见性「所有人（10 分钟）」，从 iPhone / Mac 向 Windows 投送 1~3 张照片或测试文件，确认边缘接收卡片弹出、点击接受后文件完整落盘，再在托盘关闭无线电。
   - 可选记录本次接收结果：
     ```powershell
     .\scripts\hw-acceptance.ps1 `
       -UpdateReportDir .\hw-acceptance-reports\<刚才生成的报告目录> `
       -AppleToWindowsReceiveStatus PARTIAL `
       -AppleToWindowsReceiveNote "短流程冒烟：iPhone->Win11 单次照片接收落盘正常"
     ```
4. **确认原厂 Wi-Fi 恢复**：检查 `summary.md` 中 `env`、`loopback`、`cleanup` 为 `PASS`，`live` 为 `PARTIAL` 或 `PASS`（遥测每 10 秒才输出一次，单个 10M 文件通常采不到 2 个样本，此时 `PARTIAL` 属正常），且 Windows 右下角原厂 Wi-Fi 已恢复连接可正常访问网页。

### 6.2 完整流程（v0.2 Beta 准出验收，约 20~30 分钟）

> **适用场景**：发版前准出签字验收，目标是达成 `automated_verdict = PASS`、`bidirectional_verified = true`、`beta_gate_verdict = PASS`、`overall_verdict = PASS`。

1. **前置准备（约 3 分钟）**：
   - 按第 2 节确认固件/`wintun.dll` 就绪、`JustDropService` 以 `LocalSystem` 运行且与当前 `justdrop.exe` 同目录同版本。
   - 确认原厂 Wi-Fi 当前已联网；若测试前就未联网，`sleep` / `cleanup` 最高只会得到 `PARTIAL`。
   - 启动 `JustDrop.App.exe` 后**关闭主窗口，仅保留系统托盘图标常驻**。
   - 将对端设备（**强烈推荐登录同一 Apple ID 并开启自动接收的 Mac，或设为同一联系人的 iPhone**，避免 `50 × 10M` 手动点 50 次接受）置于 1~2 米无遮挡 5 GHz 环境。
2. **一气呵成跑完 7 个自动阶段（约 15~20 分钟）**：
   ```powershell
   .\scripts\hw-acceptance.ps1 -RadioMode pcie
   ```
   - `Stage 1 [env]`：自动核验 `diag=ready`、版本/路径零混用、`zero_pii_leaked=true`。
   - `Stage 2 [loopback]`：自动跑完 `64K,1M,4M` 环回基线（`>= 20 MB/s`）。
   - `Stage 3 [live]`：编号选定 Apple 设备，依次完成 `10M`、`100M`、`1G` 三档 `Windows → Apple` 发送（峰值 `>= 20 MB/s`）。
   - `Stage 4 [soak]`：自动连续发送 `50 × 10M`（`100%` 成功、`P50 >= 15 MB/s`、服务日志自动采集 `run_window` PCIe 遥测 `samples >= 2`、`rpq_tx_fail <= 2%`、`wp_reclaim_delta <= 10`）。
   - `Stage 5 [memory]`：脚本自动 `disable` 归还 Wi-Fi，确认主窗口已关闭后按回车静置采样 180 秒（峰值 `<= 35.0 MB`）。
   - `Stage 6 [sleep]`：脚本自动重新激活 PCIe 无线电；按提示**立即让笔记本真实进入睡眠**（开始菜单 → 电源 → 睡眠，或合盖），等待 15~30 秒后唤醒解锁并按回车，验证真实电源事件与原厂 Wi-Fi 归还 `Up`。
   - `Stage 7 [cleanup]`：自动核验 `RegProxy == 0`、零 `crash_marker`/`currentlyBound=true` 的 `regproxy-rollback.json`、零 `JustDrop AWDL` 防火墙规则残留、原厂 Wi-Fi 连接恢复 `Up`。
3. **执行 4 项 Beta 阻塞人工核验（约 5~8 分钟）**：
   - **`apple_to_windows_receive`**：在托盘开启可见性，从 iPhone / Mac 向 Windows 发送 ① 1 个 `>= 100 MB~1 GB` 大文件（用 `Get-FileHash -Algorithm SHA256` 校验哈希一致）、② 多张图片批量投送、③ iPhone 实况照片 Live Photo（确认接收目录同时落盘 `.HEIC` 与 `.MOV` 且未损坏）、④ 运行 `Get-Item <接收文件> -Stream Zone.Identifier` 确认存在 MotW 标记。
   - **`dpi_multi_monitor`**：在 100% 与 150% DPI 双屏间拖动主窗口、唤醒托盘浮层与边缘接收卡片（若无外接屏可在 Windows 显示设置切换 100% ↔ 150% 缩放核验），确认无模糊与裁切。
   - **`multi_user_isolation`**：切换或使用第二个本地标准 Windows 账户测试，确认无法读取主用户私有接收目录或越权操控主用户会话。
   - **`manual_recovery_drill`**：在 `justdrop enable --allow-pcie` 接管态下，手动运行 `.\justdrop-restore-wifi.exe`（或开始菜单「JustDrop — 恢复 Windows Wi-Fi」），确认原厂 Wi-Fi 在数秒内恢复 `Up` 并恢复上网。
4. **离线写入人工核验结果并确认准出 `PASS`**：
   将第 3 步结果填入 `manual-checks.json`（参考 3.3 节模板），执行离线更新（无需再次触碰网卡）：
   ```powershell
   .\scripts\hw-acceptance.ps1 `
     -UpdateReportDir .\hw-acceptance-reports\hw-acceptance-<YYYYMMDD-HHMMSS> `
     -ManualChecksJson .\manual-checks.json
   ```
   打开更新后的 `summary.md` / `summary.json`，确认 `automated_verdict == "PASS"`、`bidirectional_verified == true`、`beta_gate_verdict == "PASS"`、`overall_verdict == "PASS"` 且 `redaction.summary_post_check_passed == true`。
5. **出具跨版本回归对比报告**：
   ```powershell
   python scripts\compare-hw-reports.py `
     .\hw-acceptance-reports\<上一版基线目录> `
     .\hw-acceptance-reports\hw-acceptance-<YYYYMMDD-HHMMSS> `
     --format markdown --output .\hw-acceptance-reports\hw-regression-diff.md
   ```
   确认命令退出码为 `0`（`未发现回归 (PASS)`）。

---

## 7. 跨版本回归对比 (`scripts/compare-hw-reports.py`)

[`scripts/compare-hw-reports.py`](../scripts/compare-hw-reports.py) 仅依赖 **Python 3.9+ 标准库**（零第三方依赖），可在 Windows / macOS / Linux 上对比任意两份 `summary.json`（完全兼容旧版 `v0.1.0-alpha.18` / `alpha.20` v1 报告与新版含方向/手工项报告）：

```bash
# 终端文本对比（传入报告目录或 summary.json 路径均可）
python3 scripts/compare-hw-reports.py \
  hw-acceptance-reports/hw-acceptance-v0.1.0-alpha.20 \
  hw-acceptance-reports/hw-acceptance-v0.2.0-beta.1

# 生成可直接贴到 GitHub PR / Release 的中文 Markdown 对比报告（分列自动 / 人工 / 未测）
python3 scripts/compare-hw-reports.py \
  baseline/summary.json candidate/summary.json \
  --format markdown --output hw-regression-diff.md

# 输出结构化 JSON（含 coverage_summary.automated / manual / untested / bidirectional_verified / evidence_gaps）
python3 scripts/compare-hw-reports.py baseline/summary.json candidate/summary.json --format json
```

**默认回归与证据完整性判定门禁**：
- **阶段结论与覆盖退化**：不仅 `PASS / PARTIAL / SKIP -> FAIL` 判为回归，当基线已通过阶段在候选中退化为 `PARTIAL`、`SKIP`、`UNTESTED` 或 `MISSING`（如 `PASS -> PARTIAL`、`PASS -> SKIP`、`PARTIAL -> SKIP`）时，同样作为**结果退化 / 证据丢失（`regression`）**检出。
- **PCIe 窗口遥测丢失与伪 `PASS` 自检**：若基线具备有效 `run_window` 遥测而候选退化为 `present = false`、`scope != "run_window"`（如落入 `"recent_tail"`）、`window_valid = false`、`samples < 2`、缺少核心计数字段或有效 RPQ 增量 `<= 0`，必报 `regression`；即使基线是旧报告或跳过了压测，若**候选报告自身**在 PCIe `soak`/`live` 伪称 `PASS` 却无有效 `run_window` 遥测、或在 `sleep` 伪称 `PASS` 却无任何 OS/服务电源事件、或 `cleanup` 残留防火墙规则 / `RegProxy` / `oem_wifi_verified == false`、或脱敏自检未通过，对比器也会主动检出并报 `regression`。
- **方向与手工项回归（兼容旧基线）**：旧版基线缺失 `manual_checks` / `direction_coverage` 时自动从 `stages` 推导 `automated_verdict` 与 `windows_to_apple`，将旧报告未记录的手工项标为 `LEGACY_UNRECORDED`（不因旧基线缺新字段误报回归）；若候选手工项出现 `FAIL`，或基线已验证 `PASS` 的接收/手工项在候选中退化为 `FAIL` / `PARTIAL` / `UNTESTED`（或 `bidirectional_verified` 从 `true` 退化为 `false`），必报 `regression`。
- **性能与资源阈值回退（保留全部默认参数）**：
  - `--throughput-regression-pct 10.0`：`loopback`、`live`（峰值/分档）或 `soak`（`effective_p50_mb_s` / `effective_p95_mb_s`）下降超过 `10.0%`（且降幅 `>= 0.5 MB/s`）。
  - `--memory-regression-mb 3.0` / `--memory-regression-pct 10.0`：空载内存跨过 `35.0 MB` 预算线，或上涨超过 `+3.0 MB` / `+10.0%`（`>= 1.0 MB` 起算）。
  - `--rpq-fail-regression-pp 0.5` / `--stale-wp-regression 3`：`rpq_tx_fail_rate_pct` 上升超过 `+0.5` 个百分点，或 `delta_tx_wp_stale_reclaimed` 增加超过 `+3`。
- **退出码**：`0` = 无回归（或指定 `--exit-zero`）；`1` = 参数错误、文件缺失或 JSON/Schema 非法；`2` = 检测到回归、结果退化或关键证据缺失。

---

## 8. 隐私脱敏承诺

本套件生成的所有落盘文件可直接附带至公开 GitHub Issue / PR：
1. `diag-redacted/` 直接复用 `justdrop diag --export-redacted` 写入与零泄露自检（原始未脱敏 `justdrop diag --json` 仅在内存中读取结论并提取脱敏种子，绝不原样落盘）。
2. 所有 `raw/*.json`、`raw/*.stderr.log`、手工项 `evidence` 备注、`summary.json` 与 `summary.md` 在写入前均经过与 `justdrop-diag` 对齐的占位标签替换（`[HOST-1]`、`[USER-1]`、`[IP-1]`、`[MAC-1]`、`[PEER-1]`、`[SSID-1]`），并在落盘后二次扫描校验 `summary.json` / `summary.md` 不含原始用户名、主机名、MAC、私有 IPv4 与链路本地 `fe80:` 地址（若 `summary_post_check_passed` 或 `diag_zero_pii_leaked` 为 `false`，验收脚本与回归对比器均会显式告警拦截）。
