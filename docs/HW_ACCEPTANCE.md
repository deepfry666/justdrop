# JustDrop 实机硬件一站式验收指南（Hardware Acceptance Guide）

> **目标**：把零散的真机调试窗口变成**一次可复现、可横向对比、已自动脱敏的 15~25 分钟标准化验收流程**。只要手边有一台安装了 JustDrop 的 Windows 11 笔记本（如 `Realtek RTL8852CE` 或 Tier 1 USB 网卡）和一台 iPhone / Mac，就能一键产出完整 `PASS / FAIL / SKIP` 报告，并用它直接对照 **v0.2 Beta 准出门禁**。

---

## 1. 一键验收涵盖什么？

[`scripts/hw-acceptance.ps1`](../scripts/hw-acceptance.ps1)（同时兼容 **Windows PowerShell 5.1** 与 **PowerShell 7+**，需以管理员身份运行）在同一个 `try { ... } finally { ... }` 事务中串联 7 个阶段：

| 阶段 | 含义 | 调用的真实 `justdrop` 命令与系统检测 | 核心阈值（均可通过参数覆写） |
| --- | --- | --- | --- |
| `env` | 环境与驱动快照 | `justdrop diag --lang zh-CN --export-redacted <dir> --json`、`justdrop radio-probe --json`、`justdrop service-status --lang zh-CN --json`、`Get-Service JustDropService`、实时 PnP `Get-PnpDevice` / `Get-PnpDeviceProperty` | `diag.verdict == ready`、`zero_pii_leaked == true`、`service.running == true` |
| `loopback` | 无硬件环回基线 | `justdrop bench --mode loopback --sizes 64K,1M,4M --repeat 3 --json` | `passed == true`、`awdl_mock.passed == true`、`overall_avg_mb_s >= 20.0` |
| `live` | 真机多档吞吐矩阵 | `justdrop enable [--allow-pcie] --lang zh-CN --json`、`justdrop peers --lang zh-CN --json`、逐档运行 `justdrop bench --mode live --peer <peer> --sizes <sz> --repeat 1 --timeout-secs 600 --log-path <log> --json` | 默认 `10M, 100M, 1G` 全成功（`failed == 0`），峰值有效吞吐 `>= 20.0 MB/s` |
| `soak` | 连续大文件压测 | `justdrop bench --mode live --peer <peer> --sizes 10M --repeat 50 --timeout-secs 180 --log-path <log> --json` | 成功率 `100%`、`effective_p50_mb_s >= 15.0 MB/s`、`rpq_tx_fail_rate_pct <= 2.0%`、`delta_tx_wp_stale_reclaimed <= 10` |
| `memory` | 空载驻留内存采样 | 先调用 `justdrop disable --lang zh-CN --json` 回到空载，再用 `Win32_PerfFormattedData_PerfProc_Process` (`WorkingSetPrivate`) 对 `JustDrop.App` + `justdrop-service` 采样 180 秒 | 两者合计 Private Working Set 峰值 `<= 35.0 MB` |
| `sleep` | 引导式睡眠唤醒检查 | （PCIe 模式下短暂 `justdrop enable --allow-pcie`），引导进入 Windows 睡眠 15~30s 并唤醒，检查 `justdrop service-status --json`、PnP `RegProxy` 绑定、`Get-NetAdapter` Wi-Fi 状态、`Get-WinEvent` 电源事件 | 服务在线、`crash_marker == false`、`RegProxy == 0`、Wi-Fi 网卡恢复 `Up` |
| `cleanup` | **始终执行**的兜底清理 | `justdrop disable --lang zh-CN --json` → 检查 PnP / `crash_marker` / `JustDrop AWDL` 防火墙规则 → 必要时依次兜底调用 `justdrop restore-wifi --json`、`justdrop-restore-wifi.exe`、`restore-oem-wifi.ps1` | `regproxy_bound_remaining == 0` 且 `crash_marker_remaining == false` |

> [!IMPORTANT]
> 即使你在中途按 `Ctrl+C` 或某阶段抛出异常，`finally` 块仍会**自动停止接管、确认恢复原厂 Windows Wi-Fi 并把已完成阶段写入 `summary.json` / `summary.md`**。

---

## 2. 实机前准备（约 2 分钟）

1. **Windows 11 笔记本**：
   - 安装或解压 `dist\test-bundle`（包含 `justdrop.exe`、`justdrop-service.exe`、`justdrop-restore-wifi.exe`、`app\JustDrop.App.exe`、`driver\regproxy\` 与固件）。
   - 确认 `JustDropService` 处于运行状态（`Get-Service JustDropService`），或确保服务可执行文件与 `justdrop.exe` 位于同目录。
   - 如需执行 `memory` 阶段：启动 `JustDrop.App.exe`，**关闭主窗口仅保留系统托盘常驻**（这才是 ≤ 35 MB 空载预算的测量姿势）。
   - 若正在跑 `RTL8852CE` 单网卡无网线场景，保持手机热点/Wi-Fi 无需提前断开——脚本只会在 `live` / `soak` / `sleep` 阶段按需接管，并在 `memory` 与 `cleanup` 阶段立即归还 Wi-Fi。
2. **Apple 对端设备（iPhone / Mac）**：
   - 解锁亮屏，开启 Wi-Fi 与蓝牙，隔空投送设置为 **「所有人（10 分钟）」**。
   - **50 次连续 `soak` 实用技巧**：由于向陌生设备连续发送 50 次在 iOS 上需要点击 50 次「接受」，建议在正式 `soak` 时优先连接**登录了同一 Apple ID 且设为自动接收的自有 Mac**，或在测试期间把 iPhone 设为同一联系人（若需全量校验提示弹窗可穿插在 `live` 的 `10M / 100M / 1G` 三档完成）。

---

## 3. 一键运行命令

以 **管理员身份** 打开 PowerShell（Windows PowerShell 5.1 或 PowerShell 7 均可），进入仓库根目录或测试包根目录：

### 3.1 完整验收（推荐单次硬件窗口直接运行）

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\hw-acceptance.ps1
```

脚本会在 `env` 后自动探测可用网卡（`auto` 优先选就绪的 Tier 1 USB，否则使用 Tier 2 PCIe），在 `live` 阶段通过 `justdrop peers --json` 列出附近设备让你编号选择，并在每次需要去 iPhone/Mac 点 **「接受 / Accept」** 前输出中英双语提示并等待回车。

### 3.2 常用定制参数

```powershell
# 1) 已知对端 peer_id 或链路本地地址，直接指定以减少交互
.\scripts\hw-acceptance.ps1 -Peer "123456abcdef"

# 2) 强制测试 Tier 1 USB 独立网卡
.\scripts\hw-acceptance.ps1 -RadioMode usb

# 3) 只做快速冒烟（跳过 50 次 soak 与睡眠测试）
.\scripts\hw-acceptance.ps1 -Skip soak,sleep

# 4) 仅复测稳定性压测与无线电遥测（跳过环境/环回/内存/睡眠）
.\scripts\hw-acceptance.ps1 -Skip env,loopback,memory,sleep -SoakCount 50 -SoakSize 10M

# 5) 针对已安装目录显式指定二进制路径
.\scripts\hw-acceptance.ps1 `
  -JustDropExe "C:\Program Files\JustDrop\justdrop.exe" `
  -AppExe "C:\Program Files\JustDrop\app\JustDrop.App.exe"
```

### 3.3 全部可调参数速查

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-Skip` | `@()` | 可跳过阶段：`env`、`loopback`、`live`、`soak`、`memory`、`sleep`（支持逗号分隔；**禁止跳过 `cleanup`**） |
| `-Peer` | `''` | 直接指定 `peer_id` 或 `[fe80::...%scope]:8771`；为空时自动运行 `justdrop peers --json` 交互选择 |
| `-RadioMode` | `'auto'` | `auto` / `pcie` / `usb`（`pcie` 会自动传 `--allow-pcie`） |
| `-AllowExperimentalTier3` | `$false` | 为 `diag` 与 `enable` 追加 `--allow-experimental-tier3`（如验证 `RTL8821AE`） |
| `-AllowReceiveOnlyEnv` | `$false` | 蓝牙无法外设广播时允许 `diag.verdict == receive_only` 通过 `env` 阶段 |
| `-OutputRoot` | `.\hw-acceptance-reports` | 输出根目录，脚本会在其下创建 `hw-acceptance-YYYYMMDD-HHMMSS` |
| `-LogPath` | 自动探测 | 传给 `justdrop bench --log-path`，默认从 `service-status` 的 `log_file_path` 获取 |
| `-LoopbackSizes` / `-LoopbackRepeat` / `-MinLoopbackAvgMbS` | `'64K,1M,4M'` / `3` / `20.0` | 环回基线档位、次数与最低平均吞吐（MB/s） |
| `-LiveSizes` / `-LiveRepeat` / `-LiveTimeoutSecs` / `-MinLiveThroughputMbS` | `@('10M','100M','1G')` / `1` / `600` / `20.0` | 真机矩阵档位、次数、单次超时与峰值有效吞吐下限 |
| `-SoakCount` / `-SoakSize` / `-SoakTimeoutSecs` | `50` / `'10M'` / `180` | 连续压测次数（上限 500）、单次体积与单次超时 |
| `-MinSoakSuccessRatePct` / `-MinSoakP50MbS` | `100.0` / `15.0` | 连续压测最低成功率与 P50 有效吞吐下限 |
| `-MaxRpqTxFailRatePct` / `-MaxStaleWpReclaimedDelta` | `2.0` / `10` | 无线电遥测 `rpq_tx_fail` 失败率上限与单次窗口 `tx_wp_stale_reclaimed` 增量上限 |
| `-MemoryDurationSecs` / `-MemoryIntervalSecs` / `-MaxIdleMemoryMb` | `180` / `10` / `35.0` | 空载采样时长、采样间隔与 `App + Service` 合计峰值上限 |
| `-AllowMissingApp` | `$false` | 仅验收无头服务时允许未检测到 `JustDrop.App.exe` |
| `-SleepRecoveryTimeoutSecs` | `60` | 唤醒后等待服务、PnP 解绑与 Wi-Fi `Up` 的最长秒数 |
| `-ForceRestoreWifi` | `$false` | 在 `cleanup` 阶段无论状态如何都强制执行一次 `restore-wifi` |
| `-NonInteractive` | `$false` | 无人工输入模式（未传 `-Peer` 时尝试自动选首个 peer；自动跳过 `sleep`） |

---

## 4. 产出目录与 Verdict 解读

每次运行都会在 `hw-acceptance-reports\hw-acceptance-<YYYYMMDD-HHMMSS>\` 下生成：

```text
hw-acceptance-20261208-143022\
├── summary.json                  # 机器可读全量结构化报告（已脱敏，供 compare-hw-reports.py 对比）
├── summary.md                    # 简体中文 Markdown 汇总表（可直接粘贴到 Issue / PR / Release）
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
    ├── soak-bench.json           # 包含全部 50 次明细、P50/P95 及遥测聚合
    ├── memory-samples.json       # 空载内存时间序列
    ├── sleep-resume.json
    └── cleanup-restore.json
```

### 4.1 结论级别说明

- **单阶段 Verdict**：
  - `PASS`：该阶段执行完成且满足全部阈值与安全状态约束。
  - `FAIL`：触发阈值不达标（如吞吐低于下限、50 次出现失败、内存 > 35 MB、`cleanup` 后仍有 RegProxy 残留）或执行异常。
  - `SKIP`：通过 `-Skip`、交互提示按 `S`、或非交互模式无对端设备而跳过。
- **整体验收 Verdict (`overall_verdict`)**：
  - `PASS`：所有 7 个阶段全部 `PASS`（退出码 `0`）。
  - `PARTIAL`：无任何 `FAIL`，但存在至少 1 个 `SKIP`（例如跳过了 `sleep`；退出码 `0`）。
  - `FAIL`：任意阶段（含 `cleanup`）出现 `FAIL` 或未捕获异常（退出码 `1`）。
  - `SKIP`：除 `cleanup` 之外的所有阶段均被跳过（退出码 `0`）。

### 4.2 吞吐与无线电遥测指标怎么看？

- **`effective_mb_s` / `effective_p50_mb_s`**：`justdrop bench --mode live` 会同时统计**端到端 wall-clock 吞吐**（含等待手机弹框点击「接受」的人工耗时）与 **`data_phase_mb_s`**（从收到首个传输进度事件到传输完成的纯数据阶段速率，自动剔除 `/Ask` 弹窗等待）。脚本优先使用 `data_phase_mb_s`（当多轮轮询采样到有效时间差时），否则回退到 wall-clock 吞吐。
- **`rpq_tx_fail_rate_pct`**：来自 `justdrop-radio-pcie` 日志周期采样中的硬件 RPQ 发送重试耗尽比例。近距离 5 GHz 正常应 `< 0.5%`；超过 `2%` 通常说明信道干扰严重或距离过远。
- **`delta_tx_wp_stale_reclaimed`**：500ms 超时强制回收未释放 TX WP 槽位的增量。50 次压测中偶发 0~2 次属健康容错；持续飙升（`> 10`）需重点排查固件与速率阶梯。

---

## 5. v0.2 Beta 准出门禁对照表（ROADMAP 未勾选项逐一映射）

下表将 [`docs/ROADMAP.md`](ROADMAP.md) 中所有尚未勾选的条目逐一映射到本套件的验收阶段、阈值或人工伴随核验项，明确区分 **v0.2 Beta 必过门禁** 与 **非 Beta 阻塞项**：

| ROADMAP 里程碑与未勾选项 | 是否阻塞 v0.2 Beta | 对应验收阶段 / 工具 | 准出通过门禁 |
| --- | --- | --- | --- |
| **M4 · 连续 50 次大文件收发** | **是（核心门禁）** | `soak` + `live` | `live` 矩阵（`10M,100M,1G`）全成功且峰值有效吞吐 `>= 20 MB/s`；`soak`（`50 × 10M`）成功率 `100%`、`effective_p50_mb_s >= 15 MB/s`、`rpq_tx_fail_rate_pct <= 2.0%`、`delta_tx_wp_stale_reclaimed <= 10` |
| **M4 · 睡眠/休眠唤醒恢复** | **是（核心门禁）** | `sleep` + `cleanup` | 系统睡眠 15~30s 唤醒后：`service_running_after == true`、`crash_marker_present_after == false`、`regproxy_bound_after == false`、`wifi_adapter_up_after == true`；`cleanup` 验证 `RegProxy == 0` |
| **M4 · 空载内存实测（≤ 35 MB）** | **是（核心门禁）** | `memory` | 无线电 `Idle` 且 `JustDrop.App` 仅托盘常驻（关主窗口）采样 180s，`App + Service` Private Working Set 峰值 `<= 35.0 MB` |
| **M4 · 多显示器 DPI 切换 & 多用户会话隔离** | **是（人工 2 分钟伴随核验）** | 无头脚本无法覆盖，需伴随手动核验 | ① 把主窗口与托盘浮层在 100% / 150% DPI 显示器间拖动，文字/Fluent 动效无模糊与裁切；② 切换第二个 Windows 账户无法读取或越权操作主会话 Named Pipe / 接收目录 |
| **M1 · Tier 1 USB 实体卡压测（`RTL8812BU` / `RTL8912AU`）** | **USB 支持宣称门禁**（若 v0.2 Beta 含 Tier 1 USB 实机结论则必跑；无 USB 卡时记录为硬件范围说明） | `-RadioMode usb` 运行 `env` + `live` + `soak` + `cleanup`，伴随 1 次多图 & Live Photo 互传 | 1 GB 单文件双向稳定 `>= 20 MB/s`、无丢包、`Live Photo (.HEIC + .MOV)` 完整还原相册实况、宿主机原 Wi-Fi 零中断 |
| **M3 · `RTL8852BE` / `RTL8922AE` 实机 Bringup 回归** | 否（`RTL8852CE` 已为主力验证芯片；这两款保持 Bringup/实验标注直到实机跑通） | 在对应物理机上用 `-RadioMode pcie` 运行 `env` + `live` + `sleep` + `cleanup` | 两款芯片分别完成至少 1 轮真机双向收发 + `cleanup` 零残留恢复后，方可将兼容矩阵升级为 `硬件实机已验证` |
| **M3 · 独立 GPL-2.0 内置网卡插件仓库（Intel/MediaTek）** | 否（按社区需求扩展） | — | 不阻塞 v0.2 Beta / v1.0 |
| **M4 · SignPath OSS 正式证书签发** | 否（v1.0 正式版门禁） | GitHub Actions `release.yml` | 配置 `SIGNPATH_API_TOKEN` 与 `SIGNPATH_ORGANIZATION_ID` 消除 SmartScreen 警告；v0.2 Beta 允许以测试签名/发布说明方式先行 |

---

## 6. 跨版本回归对比 (`scripts/compare-hw-reports.py`)

每次拿到新的 `summary.json` 后，可在 Windows / macOS / Linux 上用标准库脚本 [`scripts/compare-hw-reports.py`](../scripts/compare-hw-reports.py) 与上一版基线直接对比：

```bash
# 终端文本对比（直接传入目录或 summary.json 均可）
python3 scripts/compare-hw-reports.py \
  hw-acceptance-reports/hw-acceptance-v0.1.0-alpha.18 \
  hw-acceptance-reports/hw-acceptance-v0.2.0-beta.1

# 生成可直接贴到 GitHub PR / Release 的中文 Markdown 报告
python3 scripts/compare-hw-reports.py \
  baseline/summary.json candidate/summary.json \
  --format markdown --output hw-regression-diff.md

# 输出 JSON 供自动化流水线消费
python3 scripts/compare-hw-reports.py baseline/summary.json candidate/summary.json --format json
```

**默认回归判定门禁与退出码**：
- **吞吐回退**：`loopback`、`live`（峰值/分档）或 `soak`（`effective_p50_mb_s` / `effective_p95_mb_s`）较基线下降超过 `10.0%`（且绝对降幅 `>= 0.5 MB/s`）。
- **成功率 / 结论回退**：任何阶段从 `PASS` 变为 `FAIL`，或 `soak.success_rate_pct` 下降，或 `live.total_failed` 增加。
- **遥测恶化**：`rpq_tx_fail_rate_pct` 上升超过 `+0.5` 个百分点，或 `delta_tx_wp_stale_reclaimed` 增加超过 `+3`。
- **内存膨胀**：`memory.combined_private_ws_max_mb` 跨过 `35.0 MB` 预算线，或增幅超过 `+3.0 MB` / `+10.0%`。
- **退出码**：`0` = 无回归；`2` = 检测到至少 1 项回归（可加 `--exit-zero` 强制返回 `0`）；`1` = 文件缺失或 JSON/Schema 非法。

---

## 7. 隐私脱敏承诺

本脚本生成的所有落盘文件可直接附带至公开 GitHub Issue / PR：
1. `diag-redacted/` 直接复用 `justdrop diag --export-redacted` 写入与零泄露自检（原始 unredacted `justdrop diag --json` 输出仅在内存中读取，绝不写入磁盘）。
2. 所有 `raw/*.json`、`raw/*.stderr.log`、`summary.json` 与 `summary.md` 在写入前均会经过与 `justdrop-diag` 一致的匿名标签替换（`[HOST-1]`、`[USER-1]`、`[IP-1]`、`[MAC-1]`、`[PEER-1]`、`[SSID-1]`），并在落盘后再次校验 `summary.json` / `summary.md` 不含原始用户名、主机名与链路本地 `fe80:` 地址。
