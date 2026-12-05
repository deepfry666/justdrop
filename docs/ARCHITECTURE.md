# JustDrop 系统架构与安全设计

## 1. 架构设计目标

JustDrop 围绕五个核心工程指标进行权衡：

1. **极低后台资源占用**：空载托盘常驻总内存目标 **≤ 35 MB**（`justdrop-service` ≤ 12 MB，托盘与轻量交互层 ≤ 20 MB），空载 CPU 占用 **< 0.3%**。
2. **网络高稳定与零断网事故**：所有网络接管均有明确状态机与硬件看门狗；任何异常退出、崩溃或重启均能自动归还 Windows 原厂 Wi-Fi 驱动。
3. **权限最小化与纵深安全**：将特权网络/硬件操作收敛至独立 Windows Service；UI 与文件落盘全程受最小权限与安全消毒约束。
4. **个人开发者低维护成本**：全仓库核心收敛至 **Rust（核心服务/协议/硬件）+ C# WinUI 3（桌面 UI）** 两套主流工具链（Phase 2 仅在独立 `regproxy` 模块引入极小 C++ UMDF 驱动），杜绝嵌入式 Python。
5. **清晰的开源许可边界**：通过标准化 IPC 协议将核心 MIT 引擎与潜在 GPL 硬件后端按进程彻底解耦。

---

## 2. 总体分层架构

```mermaid
flowchart TB
    subgraph UserSession["用户会话（标准用户权限 · 无 UAC）"]
        Tray["JustDrop.App（WinUI 3 / Fluent 2）<br/>系统托盘 · 边缘进度/确认卡片 · 按需主窗与诊断页"]
        ShellExt["JustDrop.ShellExt（C++ / Rust COM DLL）<br/>Windows 11 Sparse MSIX IExplorerCommand 右键菜单"]
    end

    subgraph SystemService["Windows 系统服务 · justdrop-service（Rust · SYSTEM/LocalService）"]
        IPC["Control Plane Server<br/>ACL 受限 Named Pipe（\\.\pipe\JustDrop.Control.v1）"]
        Diag["Hardware Diagnostics<br/>SetupAPI PCI/USB 枚举 · WinRT BLE 能力检测 · 权限检查"]
        Watchdog["Radio & Wi-Fi Watchdog<br/>驱动健康监控 · 崩溃自动还原原厂 Wi-Fi"]
        subgraph Engine["AirDrop & AWDL Core（纯 Rust · MIT）"]
            BLE["BLE Advertiser / Scanner<br/>WinRT BluetoothLEAdvertisementPublisher"]
            AirDrop["AirDrop Engine（基于 owly-airdrop）<br/>mDNS · HTTPS/TLS 8771 · 接收消毒 · MotW 标记"]
            Identity["Identity Store（Phase 3）<br/>DPAPI 加密会话 · Apple ID 证书续期"]
            AWDL["AWDL Node（基于 owly-awdl）<br/>信道同步 · Peer 表 · 帧聚合调度"]
            Wintun["Wintun Adapter（awdl0）<br/>IPv6 Link-Local fe80::/64"]
        end
        RAL["Radio Abstraction Layer（RAL）<br/>justdrop-radio-proto（控制 Pipe + 4+4 MiB 无锁 SHM）"]
    end

    subgraph RadioPlugins["可插拔无线电进程层（严格进程隔离）"]
        USB["justdrop-radio-usb.exe（Rust · MIT/BSD-3）<br/>WinUSB 用户态驱动（RTL8812BU / RTL8912AU）"]
        PCIe["justdrop-radio-pcie-*.exe（可选插件 · 独立进程）<br/>Intel / MediaTek / Realtek 用户态驱动"]
        RegProxy["justdrop-regproxy.dll（UMDF 2 · MIT）<br/>PCIe 寄存器/DMA 代理 · 进程退出自动停 DMA"]
    end

    ShellExt -->|"传递选中文件路径"| Tray
    Tray <-->|"JSON-RPC / Protobuf over Named Pipe"| IPC
    IPC --- Diag
    IPC --- Watchdog
    IPC --- Engine
    AirDrop <--> Identity
    AirDrop <--> BLE
    AirDrop <--> Wintun
    Wintun <--> AWDL
    AWDL <--> RAL
    Watchdog -.->|"拉起 / 监控 / 回收"| RadioPlugins
    RAL <-->|"控制 Pipe + SHM"| USB
    RAL <-->|"控制 Pipe + SHM"| PCIe
    PCIe --> RegProxy
```

---

## 3. 核心模块职责拆分

### 3.1 `justdrop-service`（Rust Windows Service）
- **生命周期管理**：随 Windows 自动启动（延迟启动 `DelayedAutoStart` 减少开机拖慢），也可通过设置切换为「仅随应用启动」。
- **单实例控制面**：监听命名管道 `\\.\pipe\JustDrop.Control.v1`，向 UI 推送实时事件流（附近设备变化、收到传输请求、逐秒速率与进度、网卡/无线电状态变更）。
- **无 UAC 日常体验**：安装阶段完成服务注册、防火墙规则与 Wintun 预置；日常点击托盘开关、收发文件、切换模式**零 UAC 弹窗**。

### 3.2 `justdrop-core`（Rust 协议核心）
- **AWDL 节点**：基于 MIT 许可的 `owly-awdl`，负责 802.11 Action 帧（PSF/MIF）、同步时序、选举、Peer 发现与 IPv6 数据封装。
- **虚拟网络层**：通过 WireGuard 官方签名的 `wintun.dll` 动态加载创建 `awdl0` 虚拟网卡，配置链路本地 IPv6 地址，路由仅作用于 `fe80::/64`（永不抢占默认网关，不影响正常上网与 VPN/代理软件）。
- **AirDrop 协议栈**：基于 MIT 许可的 `owly-airdrop`，实现 mDNS `_airdrop._tcp.local` 广播/发现、TLS 证书管理、`/Discover`、`/Ask`、`/Upload` 流式收发。
- **原生 BLE 模块**：直接调用 `windows-rs` 绑定 WinRT `Windows.Devices.Bluetooth.Advertisement`，摒弃外部 PowerShell 脚本，实现毫秒级可控广播与低功耗休眠。

### 3.3 Radio Abstraction Layer（无线电抽象层，RAL）
- 定义在独立 crate `justdrop-radio-proto`（MIT）中，将上层 AWDL 与具体硬件彻底解耦：
  - **控制通道**：Named Pipe 承载能力探测（支持信道/带宽/HE/VHT）、信道切换、MAC 地址配置、Block Ack 会话管理、统计遥测与心跳保活。
  - **数据面**：**4 MiB TX + 4 MiB RX 无锁环形共享内存（SPSC Ring Buffer）** + Windows Event 通知，支撑 50–80 MB/s 级别吞吐而无需跨进程频繁拷贝。
- **双轨无线电后端**：
  - **USB 后端（M1 首发）**：通过系统自带 WinUSB 驱动外置兼容 USB Wi-Fi 网卡。完全不碰笔记本内置 Wi-Fi，天然并发上网，零驱动签名成本。
  - **PCIe 内置网卡后端（M3 演进）**：通过 MIT 许可的 UMDF 2 `regproxy`（参考 `winawdl`）与独立进程无线电插件支持笔记本内置网卡，用户可按硬件检测结果按需启用。

### 3.4 `JustDrop.App`（WinUI 3 桌面端）与 `JustDrop.ShellExt`
- **按需窗口内存策略**：
  - 后台静默时仅保留轻量系统托盘图标、消息循环与管道客户端，关闭主窗口后主动释放主设置页/雷达页视图树，将常驻内存压至最低。
  - 收到传输或发送文件时，在屏幕右下角（任务栏上方）平滑滑出原生 Fluent 2 卡片（显示设备图标、文件缩略图/数量、实时速率、进度条与取消/接受/拒绝按钮）。
- **Windows 11 现代右键菜单**：
  - 实现 COM `IExplorerCommand` 接口，通过 **Sparse Package（轻量外部位置 MSIX 身份）** 注册至 Windows 11 一级右键菜单（不再藏在「显示更多选项」里），同时向后兼容 Windows 10。
  - 右键多选文件/文件夹时，通过单实例命名管道直接唤起目标设备选择器，不重复拉起新进程。

---

## 4. 网络稳定性与故障恢复设计

Windows 无线电接管最大的用户信任红线是**「软件崩溃导致电脑断网」**。JustDrop 建立四道防线：

1. **前置预检拦截**：接管任何网卡前，先运行兼容性与状态检查（是否受支持硬件 ID、蓝牙状态、是否存在冲突虚拟网卡），不支持则直接拒绝接管并给出明确说明。
2. **显式无线电状态机**：
   ```mermaid
   stateDiagram-v2
       [*] --> Idle: 服务启动
       Idle --> Probing: 开启 AirDrop
       Probing --> Running_USB: 检测到兼容 USB 网卡
       Probing --> Running_PCIe: 检测到兼容内置网卡并获授权
       Probing --> Unsupported: 无兼容网卡
       Running_USB --> Idle: 关闭 / 拔出 USB
       Running_PCIe --> Restoring: 关闭 / 崩溃 / 异常看门狗触发
       Restoring --> Idle: 归还原厂驱动并验证 Wi-Fi 就绪
       Unsupported --> Idle: 用户确认
   ```
3. **UMDF 硬件级 DMA 兜底**：PCIe 模式下，一旦无线电用户态进程异常崩溃，`regproxy` 在 `FileClose` 回调中立即停止硬件 DMA 引擎并触发设备复位，避免内核蓝屏或内存踩踏。
4. **独立一键恢复工具（`justdrop-restore-wifi.exe`）**：
   - 安装时在开始菜单写入独立快捷方式 **「JustDrop — 恢复 Windows Wi-Fi」**；
   - 服务异常退出记录持久化标记，下次 Windows 重启时由恢复任务自动检查并归还原厂驱动；
   - 卸载程序第一步即强制归还所有被接管设备并清理防火墙规则与临时证书。

---

## 5. 安全性与隐私保护架构

| 风险面 | 威胁场景 | JustDrop 防护措施 |
|---|---|---|
| **本地提权（LPE）** | 非特权程序向 `justdrop-service` 命名管道注入恶意指令或劫持文件路径 | 命名管道配置严格 Windows SDDL ACL（仅允许交互式登录用户与 Administrators）；服务侧仅接受显式白名单 RPC；文件路径写盘由服务校验归属用户目录或由用户态客户端落盘 |
| **恶意文件覆盖 / 路径穿越** | AirDrop 发送方构造含 `../`、绝对路径、符号链接、NTFS ADS（`:$DATA`）或 Windows 保留设备名（`CON`、`NUL`）的 `cpio` 归档 | 接收端逐条目强制路径规范化，拒绝任何越界路径、符号链接、硬链接与非法字符；所有文件先落入隔离临时目录，校验完成后再原子移入目标文件夹 |
| **未信任可执行文件** | 陌生设备发送伪装成文档的 `.exe` / `.lnk` / `.bat` | 所有接收文件强制写入 **Mark-of-the-Web (`Zone.Identifier`, `ZoneId=3`)** 备用数据流，触发 Windows Defender / SmartScreen 正常防护；JustDrop **永不自动执行**任何接收文件 |
| **局域网暴露面** | AirDrop HTTPS (8771) / mDNS (5353) 端口暴露给公共咖啡厅 Wi-Fi | Windows 防火墙入站规则严格限定接口为 `awdl0` 且源地址仅限 IPv6 Link-Local (`fe80::/64`)，对常规以太网与 Wi-Fi 接口零开放 |
| **陌生人骚扰与设备伪造** | 「所有人」模式长期开启导致垃圾文件轰炸；或伪造相同设备名绕过自动接收 | 默认接收模式为「关闭」或「仅限联系人」；开启「所有人」默认 **10 分钟自动回落**（与 iOS 16.2+ 一致）；禁止在无加密身份认证时提供无警告的「始终自动接收」 |
| **凭证泄露** | Apple ID 密码或认证令牌明文落盘 | 遵循 WirDrop 模式：**永不保存密码**；仅使用 Windows **DPAPI (`CryptProtectData`, User Scope)** 加密存储会话与短期证书 |
| **日志隐私泄露** | 用户提交故障反馈时暴露本机用户名、MAC、IPv6、通讯录哈希或私密文件名 | 内置「导出脱敏诊断包」功能，默认对所有 MAC/IP/主机名/用户名/设备名/文件名做一致性哈希脱敏（参考 `winawdl --redact` 与 `NekoDrop` 实践） |

---

## 6. 规划中的仓库目录结构（进入 M1 后落地）

```text
justdrop/
├── crates/
│   ├── justdrop-radio-proto/    # MIT: 无线电控制与共享内存帧协议定义
│   ├── justdrop-diag/           # MIT: PCI/USB/BLE 硬件兼容性检测与脱敏诊断包生成
│   ├── justdrop-core/           # MIT: owly-awdl + owly-airdrop + Wintun + WinRT BLE + 安全落盘
│   ├── justdrop-service/        # MIT: Windows Service + Named Pipe IPC + Wi-Fi 看门狗
│   ├── justdrop-radio-usb/      # MIT/BSD-3: WinUSB 外置无线网卡后端（M1 首发）
│   └── justdrop-cli/            # MIT: 开发者与排查用命令行工具（含 restore-wifi）
├── ui/
│   ├── JustDrop.App/            # MIT: C# WinUI 3 桌面应用（托盘、浮层卡片、设置、诊断）
│   └── JustDrop.ShellExt/       # MIT: Windows 11 右键菜单扩展（IExplorerCommand）
├── driver/
│   └── regproxy/                # MIT: (M3) UMDF 2 用户态 PCIe 寄存器代理驱动
├── installer/                   # MIT: Inno Setup + Sparse MSIX 打包脚本
└── docs/                        # 架构、调研、合规、UI 规范、路线图与 ADR
```
