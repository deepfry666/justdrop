# ADR-0002: 可插拔无线电抽象层（RAL）与「先 USB 后 PCIe」演进策略

- **状态**：已采纳（Accepted）
- **日期**：2026-12-05

## 背景

在 Windows 上驱动无线网卡收发原始 AWDL 802.11 帧存在两条完全不同的硬件路径：
1. **外置 USB 无线网卡（WinUSB 用户态驱动）**：零自定义内核/UMDF 驱动、微软原厂签名、绝不中断本机内置 Wi-Fi、可基于 Linux `rtw88`/`rtw89` 的 BSD-3-Clause 许可实现（全程无 GPL 传染）。缺点是需要额外插一个低成本 USB 适配器。
2. **笔记本内置 PCIe/CNVi 无线网卡（UMDF 2 `regproxy` + 芯片用户态驱动）**：无需外接设备，用户门槛直觉上更低。缺点是芯片变体繁多（Intel Qu/SoF/Ma/BE、MediaTek MT7902/7922/7925、Realtek RTL8852CE/8922AE）、依赖本机自签 UMDF 驱动、存在接管期间断网或恢复风险，且大部分参考驱动为 GPL-2.0。

## 决策

JustDrop 设计统一的 **Radio Abstraction Layer（无线电抽象层，RAL）**，并采取 **「M1 先落 USB WinUSB 后端，M3 再以独立进程插件接入 PCIe 内置网卡」** 的渐进式路线：

1. **统一抽象契约（`justdrop-radio-proto`，MIT）**：
   - 控制面：Named Pipe（查询能力、设信道/带宽、同步参数、速率控制、心跳与遥测）；
   - 数据面：4+4 MiB 无锁环形共享内存（SPSC Ring Buffer）传递原始 802.11 帧 + Radiotap/元信息。
2. **内置 Mock Radio 实现**：
   - 遵循同一 `justdrop-radio-proto` 契约提供纯内存虚拟无线电，让 GitHub Actions 能在无物理网卡环境下完成 AWDL + AirDrop 端到端自动回归测试。
3. **分阶段硬件覆盖**：
   - **M1 / M2**：交付高稳定、50+ MB/s、零断网、100% 宽松许可的 `justdrop-radio-usb`（RTL8812BU / RTL8912AU），快速验证全链路体验并打磨桌面产品；
   - **M3**：引入 MIT 许可的 `driver/regproxy`（UMDF 2）+ 独立进程 GPL-2.0 PCIe 插件仓库，按市占率优先支持 Intel AX200–AX211 按需模式，配齐一键恢复看门狗。

## 后果与收益

- **正面**：避免个人开发者在项目首月就陷入多款 PCIe 网卡固件/DMA 兼容性的无底洞；核心仓库永久保持干净的 MIT 许可；无论未来新增任何新网卡（USB Wi-Fi 7 或 PCIe 芯片），上层 AWDL/AirDrop/UI **一行代码无需修改**。
- **权衡**：M1/M2 早期用户若无兼容 USB 网卡则暂不能使用传输功能，但可通过内建「无线网卡兼容性检测」提前知晓硬件等级与适配进度。
