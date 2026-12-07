# 无线网卡兼容性检测与分级规范

无线网卡硬件兼容性是 Windows 原生 AirDrop 工具体验分水岭。JustDrop 将 **「装前可知、装后可查、失败可退」** 作为一等公民能力，在应用内提供一键式硬件检测引擎（`justdrop-diag`）。

---

## 1. 检测项清单

`justdrop-diag` 在**无需管理员权限、无需修改任何驱动**的情况下，通过 Windows 标准 API 完成全量环境检测：

| 检测维度 | Windows API / 来源 | 检查内容与判定标准 |
|---|---|---|
| **操作系统版本** | `RtlGetVersion` / 注册表 `CurrentBuildNumber` | Windows 10 2004 (19041+) 或 Windows 11 x64（推荐 Windows 11 22H2+ 以获完整 Mica 与现代右键菜单体验） |
| **PCIe / CNVi 内置无线网卡** | `SetupDiGetClassDevs` (`GUID_DEVCLASS_NET`) + `DEVPKEY_Device_HardwareIds` | 解析 `PCI\VEN_xxxx&DEV_xxxx&SUBSYS_xxxxxxxx`，匹配内置网卡数据库（Intel / MediaTek / Realtek / Qualcomm / Broadcom） |
| **USB 无线网卡** | `SetupDiGetClassDevs` (`GUID_DEVCLASS_USB` / `NET`) | 解析 `USB\VID_xxxx&PID_xxxx`，检测兼容 USB 适配器（含处于虚拟光驱切模前的初始 VID/PID） |
| **蓝牙 LE 广播能力** | WinRT `BluetoothAdapter.GetDefaultAsync()` | 检查：`IsLowEnergySupported`、`IsPeripheralRoleSupported`、`IsAdvertisementOffloadSupported` 及当前蓝牙开关状态（决定能否主动唤醒附近 iPhone/Mac 发起发送） |
| **系统网络与安全环境** | `GetAdaptersAddresses` / `SeLockMemoryPrivilege` 检测 | 检测是否存在冲突虚拟网卡（其他 AWDL/Wintun 残留）、蓝牙服务状态、以及启用 PCIe DMA 模式时是否具备锁页内存权限 |

---

## 2. 硬件兼容性分级标准（Adapter Support Tiers）

为避免过度承诺，JustDrop 定义四级透明标识：

| 等级 | 标签（中 / 英） | 含义 | 代表硬件 | 验证状态 |
|---|---|---|---|---|
| **Tier 1** | **推荐 · 独立无线电** / *Recommended (Dedicated USB)* | 专卡跑 AWDL，**完全不影响本机 Wi-Fi 上网**；基于微软签名 WinUSB，零自定义驱动风险 | Realtek RTL8912AU / RTL8922AU (Wi-Fi 6，如 BE6500UA，`USB\VID_0BDA&PID_8912`)、RTL8812BU / RTL8822BU (如 Archer T3U Plus / Nano，`USB\VID_2357&PID_012E` / `012D` / `0138`、`USB\VID_0BDA&PID_B812`，含切模前 `USB\VID_0BDA&PID_1A2B`) | **Bringup 就绪**（内置 BSD-3-Clause `rtw88`/`rtw89` WinUSB 后端） |
| **Tier 2** | **内置支持 · 按需接管** / *Built-in (On-Demand)* | 使用主板或笔记本自带网卡，有线网用户零断网，单网卡支持 **空闲自动释放（On-Demand Auto-Release）** 与 **睡眠/休眠自动归还原厂 Wi-Fi**；基于 MIT UMDF 2 `regproxy`（无需关闭 Secure Boot） | **Realtek RTL8852CE (`10EC:C852`, Wi-Fi 6E)**、**Realtek RTL8852BE (`10EC:B852`, Wi-Fi 6)**、**Realtek RTL8922AE (`10EC:8922`, Wi-Fi 7)**；另收录 Intel AX200–AX211、MediaTek MT7902–MT7925 | **`RTL8852CE` 已实机验证**（VHT80 2SS + A-MPDU）；`RTL8852BE` / `RTL8922AE` **Bringup 就绪**；Intel/MTK 待独立插件 |
| **Tier 3** | **实验性支持** / *Experimental* | 芯片家族匹配但尚未经过完整双机回归测试，需手动在高级设置启用 | Intel Wi-Fi 7 BE200 / BE201、MediaTek MT7927、少见 OEM 子系统变体 | **实验性收录** |
| **Tier 4** | **暂不支持** / *Unsupported* | 无公开固件或无开源用户态驱动路径（如 Qualcomm、Broadcom） | Qualcomm FastConnect / Killer 1750 / Broadcom / 老旧 802.11n 网卡 | 不支持 |

> 完整、与 Rust 代码单一真相源保持同步的精确硬件 ID 清单（含 `validation` 字段：`hardware_verified` / `bringup_ready` / `cataloged`）请参见自动生成的 [`docs/COMPATIBILITY_MATRIX.md`](COMPATIBILITY_MATRIX.md)。

---

## 3. 检测报告输出与交互引导

### 3.1 面向用户的卡片式结果
检测界面不堆砌原始硬件字符串，而是给出清晰的**三段式结论**：
1. **总体结论徽章**：`完全就绪` / `仅可接收（蓝牙未开或不支持 BLE 外设广播）` / `需要兼容无线网卡`。
2. **设备清单卡片**：列出检测到的每一块无线网卡与蓝牙适配器，展示芯片名称、硬件 ID、支持等级与推荐工作模式。
3. **下一步操作按钮**：
   - 若命中 Tier 1 USB 网卡：一键显示「启用独立无线电（零断网）」。
   - 若命中 Tier 2 内置网卡（M3 后）：明确告知是否会短暂借用 Wi-Fi 及一键恢复保障，用户确认后再启用。
   - 若为 Tier 4 不支持网卡：明确说明原因（如「高通网卡未开放用户态驱动接口」），并给出低成本、免拆机、即插即用的 Tier 1 USB 无线网卡选购规格说明（写明芯片型号与 VID/PID，不绑定商业导流）。

### 3.2 面向排障的隐私脱敏诊断包
用户点击「导出诊断报告」时，生成一份 JSON + Markdown 摘要压缩包：
- **保留**：Windows 版本号、PCI/USB 硬件 ID、驱动版本号、BLE 能力标志、最近 500 行错误摘要、信道与吞吐统计。
- **强制脱敏**：MAC 地址、IPv4/IPv6 地址、电脑名称、Windows 用户名、Apple 设备名称、传输文件名、Wi-Fi SSID（采用同会话一致性数字匿名标签 `[TAG-N]`，如 `[MAC-1]`、`[IP-1]`、`[PEER-1]`）。
