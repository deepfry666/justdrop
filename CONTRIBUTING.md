# Contributing to JustDrop

感谢关注 **JustDrop**！JustDrop 是一个由个人开发者主导、强调长期可维护性与原生体验的 Windows AirDrop 工具。

## 核心工程约定

1. **聚焦范围**：本仓库专注于 **Apple 原生 AirDrop ↔ Windows** 体验，不合并无关第三方互传协议。
2. **许可证洁癖**：提交到主仓库的代码与依赖必须与 **MIT License** 兼容（MIT / Apache-2.0 / BSD / ISC）。任何 GPL 衍生硬件后端须保持在独立插件仓库并通过标准 IPC 协议交互，详见 [docs/LICENSING.md](docs/LICENSING.md)。
3. **隐私脱敏**：提交 Issue 或日志时，请使用内置脱敏诊断导出功能，勿上传未脱敏的 MAC 地址、用户目录名或通讯录哈希。
4. **文档先行**：涉及架构、IPC 协议、安全边界或技术栈的重大变更，请先在 `docs/adr/` 提交架构决策记录（ADR）。

## 提交流程

- 分支命名：`feat/<name>`、`fix/<name>`、`docs/<name>`、`refactor/<name>`
- 提交信息遵循 Conventional Commits（如 `feat(diag): add BLE peripheral role probe`）
- 确保本地及 CI 检查通过后再发起 Pull Request
