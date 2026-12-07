# JustDrop 代码签名与 SignPath OSS 接入指南（Code Signing）

本文档说明 JustDrop Windows x64 发行版如何通过 **SignPath Foundation 开源免费代码签名计划（SignPath OSS）** 对可执行文件、Shell 扩展、Sparse MSIX 与 Inno Setup 安装包执行 Authenticode 签名，以及如何在无签名密钥时保持预览版与 Fork 仓库发版流水线安全无报错运行。

---

## 1. 签名范围与边界（Signing Scope）

| 产物类别 | 具体文件 | 签名方式 | 说明 |
|---|---|---|---|
| **JustDrop 自研 PE 可执行文件 / DLL** | `justdrop.exe`, `justdrop-service.exe`, `justdrop-restore-wifi.exe`, `justdrop-radio-usb.exe`, `justdrop-radio-pcie.exe`, `justdrop_shell_ext.dll`, `JustDrop.App.exe` | **SignPath Authenticode**（RFC 3161 时间戳） | 在打包 Inno Setup 安装包与便携 ZIP 之前完成签名 |
| **Windows 11 Sparse MSIX** | `JustDrop.ShellExt.msix` | **SignPath Authenticode**（或可选 `SIGNING_CERT_PFX_BASE64`） | 使右键菜单扩展包具备可信签名 |
| **Inno Setup 安装程序** | `JustDrop-Setup-<ver>-x64.exe` | **SignPath Authenticode**（RFC 3161 时间戳） | 在生成 `SHA256SUMS.txt` 与 `update-manifest.json` 之前完成签名，确保哈希与自动更新校验 100% 一致 |
| **WireGuard `wintun.dll`** | `dist/stage/bin/wintun.dll` | **保留 WireGuard LLC 原厂签名** | 由 `installer/verify-wintun.ps1` 强制校验 SHA-256，**永不二次重签** |
| **Realtek `rtw89` 固件** | `rtw89/rtw8852c_fw-1.bin` 等 | **保持上游 `linux-firmware` 原样** | 由 `installer/verify-firmware.ps1` 强制校验 SHA-256 |
| **UMDF 2 `driver/regproxy`** | `justdrop_regproxy.dll`, `regproxy.cat` | **不走 SignPath OSS**（本机一次性自签并即刻删私钥，或未来微软 Partner Center WHQL 认证） | SignPath OSS 免费计划面向用户态 Authenticode，不包含 Windows 驱动 WHQL 交叉签名；UMDF 2 无需关闭 Secure Boot |

---

## 2. SignPath Foundation OSS 申请与配置清单

申请 [SignPath Foundation Open Source Free Signing](https://signpath.org/) 时需满足以下要求并完成配置：

- [ ] **开源许可证合规**：核心仓库采用 OSI 批准的 `MIT` 许可，零 Copyleft 依赖（已由 `scripts/generate-third-party-notices.py --check-compliance` 持续校验）。
- [ ] **公开可复现构建**：所有待签名产物均在公开仓库 `deepfry666/justdrop` 的 GitHub Actions `windows-latest` 工作流 [`.github/workflows/release.yml`](../.github/workflows/release.yml) 中从源码构建，零二进制入库。
- [ ] **公开签名策略声明（Code Signing Policy）**：
  - 免费代码签名由 **SignPath.io** 提供，证书由 **SignPath Foundation** 签发。
  - **提交者与审批者**：项目维护者（`deepfry666` 及经授权的核心维护者）作为代码提交者与签名审批者。
  - **隐私政策**：JustDrop 为纯本地运行软件，不向任何第三方服务器回传用户文件、MAC/IP 地址或个人身份数据；诊断导出均经过本地强制脱敏。
- [ ] **SignPath 后台创建项目与产物配置**：
  1. Project slug：`justdrop`
  2. Signing Policy：`release-signing`（正式发布建议启用审核确认，或绑定仅允许受保护 Tag `v*` 触发）
  3. Artifact Configuration 1：`justdrop-binaries`（ZIP 解包签名内部 `.exe` / `.dll` / `.msix`）
  4. Artifact Configuration 2：`justdrop-installer`（单文件签名 Inno Setup `JustDrop-Setup-*-x64.exe`）
- [ ] **配置 GitHub Repository / Environment Secrets 与 Variables**：

| 名称 | 类型 | 必填（启用签名时） | 默认值 / 说明 |
|---|---|---|---|
| `SIGNPATH_API_TOKEN` | Secret | **是** | SignPath CI API Token；**未配置时流水线自动安全跳过签名** |
| `SIGNPATH_ORGANIZATION_ID` | Secret | **是** | SignPath Organization GUID |
| `SIGNPATH_PROJECT_SLUG` | Variable | 否 | 默认 `justdrop` |
| `SIGNPATH_SIGNING_POLICY_SLUG` | Variable | 否 | 默认 `release-signing` |
| `SIGNPATH_BINARIES_ARTIFACT_CONFIG` | Variable | 否 | 默认 `justdrop-binaries` |
| `SIGNPATH_INSTALLER_ARTIFACT_CONFIG` | Variable | 否 | 默认 `justdrop-installer` |
| `SIGNPATH_MSIX_PUBLISHER` | Variable | 否 | 仅当需由 SignPath 签发 `JustDrop.ShellExt.msix` 时填写（必须与 SignPath 证书 Subject 完全一致，如 `CN=SignPath Foundation, ...`）；未设置时自动跳过 MSIX 以防 `AppxManifest.xml` Publisher 不匹配导致签名失败 |

> **安全回退保证（No-Op Preview Releases）**：当 `SIGNPATH_API_TOKEN` 未设置（例如早期 Alpha/Preview 发布或社区 Fork 仓库）时，`.github/workflows/release.yml` 中的两个 SignPath 步骤会打印 `::notice::` 提示并以退出码 `0` 跳过，绝不阻断正常发版；一旦配置了 `SIGNPATH_API_TOKEN`，若缺失 `SIGNPATH_ORGANIZATION_ID` 或签名校验失败，流水线会立即中止以防误发未签名正式版。

---

## 3. 签名产物验证步骤（Verification）

### 在 Windows 上验证 Authenticode 签名与时间戳

```powershell
# 1. 验证安装包 Authenticode 签名状态、签发者与 RFC 3161 时间戳
Get-AuthenticodeSignature .\JustDrop-Setup-0.1.0-x64.exe |
    Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate

# 2. 使用 Windows SDK signtool 执行严格证书链校验
signtool verify /pa /v .\JustDrop-Setup-0.1.0-x64.exe

# 3. 批量校验安装目录下所有 JustDrop 二进制签名
Get-ChildItem "C:\Program Files\JustDrop" -Include "justdrop*.exe","JustDrop.App.exe","justdrop_shell_ext.dll" -Recurse |
    ForEach-Object {
        $s = Get-AuthenticodeSignature $_.FullName
        [PSCustomObject]@{ File = $_.Name; Status = $s.Status; Subject = $s.SignerCertificate.Subject }
    } | Format-Table -AutoSize
```

### 验证 SHA-256 与自动更新清单一致性

```powershell
# 核对 Release 附带的 SHA256SUMS.txt
Get-FileHash .\JustDrop-Setup-0.1.0-x64.exe -Algorithm SHA256

# 使用 JustDrop CLI 校验更新清单与安装包 SHA-256 绑定
justdrop check-update --channel stable --manifest-file .\update-manifest.json --verify-artifact .\JustDrop-Setup-0.1.0-x64.exe --json
```
