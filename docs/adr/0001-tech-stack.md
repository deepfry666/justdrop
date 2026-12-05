# ADR-0001: 技术栈选型（Rust 核心服务 + C# WinUI 3 桌面端）

- **状态**：已采纳（Proposed → Accepted for M1）
- **日期**：2026-12-05

## 背景

JustDrop 需要同时满足以下相互制约的目标：
1. 实现原生 Apple AirDrop（BLE + AWDL + IPv6 Wintun + mDNS + HTTPS/TLS + USB/PCIe 无线电驱动）；
2. Windows 11 原生级 UI 美观度（Fluent 2 / Mica、深浅色、中英文、系统托盘、边缘进度卡片、资源管理器一级右键）；
3. 后台常驻极低资源占用（内存、CPU、电耗）；
4. 个人开发者长期可维护、工具链少、许可证干净。

## 方案对比

### 后端 / 协议层方案
| 方案 | 优点 | 缺点 | 结论 |
|---|---|---|---|
| **A. 纯 Rust（`owly-awdl` + `owly-airdrop` + `windows-rs` + `Wintun`）** | 单一现代编译语言；零 Python 运行时；内存安全；MIT 许可彻底避免 GPL 传染；极低内存（< 12 MB）；可直接编写 USB WinUSB 驱动与原生 WinRT BLE | Rust 学习与编译时间略高于脚本语言 | **✅ 采纳** |
| **B. C++ + Python + C# 混合（类似 NekoDrop / winawdl）** | 可直接照搬现有 C `owl` / Python `airdrop` 片段 | 4 种语言构建链路沉重；捆绑 Python 增加 40–60 MB 体积与杀软误报；GPL-3.0 `owl` 带来许可限制 | ❌ 放弃 |

### 桌面 UI 层方案
| 方案 | 常驻内存 | UI 美观与原生感 | 个人开发维护成本 | 结论 |
|---|---|---|---|---|
| **A. C# WinUI 3（Windows App SDK，主窗口按需销毁）** | 托盘静默 ~15–25 MB | **极佳**：真 Mica/Acrylic、原生 Fluent 2 控件、自动同步系统深浅色与强调色、零 WebView 冷启动白屏、完整无障碍 | **低**：XAML + MVVM 生态成熟，非常适合做设置页/诊断页/卡片 | **✅ 主推采纳** |
| **B. Tauri v2（Rust + Web 前端，关闭时销毁 WebView2）** | 销毁后 ~12 MB；打开窗口时飙至 ~80–120 MB | 良好（依赖 CSS 模拟 Fluent），但每次弹出接收卡片存在 WebView2 冷启动延迟 | 中（需维护前端打包链路 + CSS 拟态对齐系统主题） | 🔁 备选（仅在维护者高度偏好 React/TS 时切换） |
| **C. 纯 Rust Direct2D / Windows.UI.Composition（类似 WirDrop）** | **极致**（~8 MB） | 极佳的极简动效卡片 | **高**：手写排版、表单、无障碍树、诊断向导对个人维护负担过重 | ❌ 暂不作为全量 UI 方案 |
| **D. Electron** | 150–250+ MB | 较差（非原生质感） | 中 | ❌ 明确排除 |

## 决策结果

1. **核心服务与协议层**：100% **Rust**（`justdrop-service` + `justdrop-core` + `justdrop-diag` + `justdrop-radio-usb`）。
2. **桌面前端与交互层**：**C# WinUI 3（.NET 8/9）**，与 `justdrop-service` 通过 ACL 受限命名管道通信；关闭主窗口即释放主视觉树以保证极低托盘常驻内存。
3. **资源管理器右键菜单**：原生 COM `IExplorerCommand`（C++/Rust 薄层 DLL）+ Sparse MSIX 打包，无缝进入 Windows 11 一级右键菜单。
4. **总工具链数量**：核心阶段（M1/M2）严格控制在 **2 套（Rust + .NET WinUI 3）**，比同类多语言项目降低一半维护复杂度。
