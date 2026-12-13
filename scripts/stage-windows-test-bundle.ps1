<#
.SYNOPSIS
    Stages a self-contained downloadable Windows x64 test bundle (default: dist\test-bundle)
    for direct hardware testing and standardized acceptance runs on Windows 10/11 without
    installing Rust or the WDK.

.DESCRIPTION
    Assembles:
      - All 6 staged Rust release binaries from -BinStageDir at bundle root
        (so justdrop-service.exe and justdrop-radio-pcie.exe automatically discover
        sibling radio daemons, driver\regproxy\, firmware\, and wintun.dll)
      - Complete self-contained WinUI 3 JustDrop.App Release win-x64 publish directory into app\
      - Built UMDF 2 regproxy driver package (DLL, CAT, INF, README, install/restore scripts)
        into driver\regproxy\
      - Required SHA-256 verification helpers installer\verify-firmware.ps1 and
        installer\verify-wintun.ps1 into installer\
      - Hardware acceptance suite scripts\hw-acceptance.ps1, scripts\compare-hw-reports.py,
        and docs\HW_ACCEPTANCE.md from -RepoRoot
      - Hardware acceptance quick-start guide README-HW-ACCEPTANCE.txt and RTL8821AE guide
        README-RTL8821AE-TEST.txt

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinStageDir = "dist\stage\bin",

    [Parameter(Mandatory = $false)]
    [Alias("WinUiBuildDir")]
    [string]$WinUiPublishDir = "dist\ci-app-publish",

    [Parameter(Mandatory = $false)]
    [string]$DriverStageDir = "dist\stage\driver\regproxy",

    [Parameter(Mandatory = $false)]
    [string]$InstallerDir = "installer",

    [Parameter(Mandatory = $false)]
    [Alias("RepoDir")]
    [string]$RepoRoot = "",

    [Parameter(Mandatory = $false)]
    [string]$DestinationDir = "dist\test-bundle"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function ConvertTo-HostPath {
    param(
        [AllowEmptyString()]
        [string]$PathValue
    )

    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        return ""
    }
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    return ($PathValue -replace '[\\/]', $sep)
}

function Join-RelPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BasePath,

        [Parameter(Mandatory = $true)]
        [string]$RelativePath
    )

    $result = ConvertTo-HostPath $BasePath
    $segments = $RelativePath -split '[\\/]'
    foreach ($seg in $segments) {
        if (-not [string]::IsNullOrEmpty($seg) -and $seg -ne ".") {
            $result = Join-Path $result $seg
        }
    }
    return $result
}

function Get-NormalizedFullPath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$PathValue
    )

    $norm = ConvertTo-HostPath $PathValue
    if ([System.IO.Path]::IsPathRooted($norm)) {
        return [System.IO.Path]::GetFullPath($norm).TrimEnd('\', '/')
    }
    $combined = Join-Path (Get-Location).Path $norm
    return [System.IO.Path]::GetFullPath($combined).TrimEnd('\', '/')
}

function Assert-RequiredFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$Label
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Missing required ${Label}: $FilePath"
    }
    if ((Get-Item -LiteralPath $FilePath).Length -le 0) {
        throw "Empty required ${Label} (0 bytes): $FilePath"
    }
}

$scriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($scriptDir)) {
    $scriptDir = (Get-Location).Path
}
if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Split-Path -Parent $scriptDir
} else {
    $RepoRoot = ConvertTo-HostPath $RepoRoot
}

if ($PSBoundParameters.ContainsKey("RepoRoot") -and -not $PSBoundParameters.ContainsKey("InstallerDir")) {
    $InstallerDir = Join-RelPath $RepoRoot "installer"
} else {
    $InstallerDir = ConvertTo-HostPath $InstallerDir
}

$BinStageDir     = ConvertTo-HostPath $BinStageDir
$WinUiPublishDir = ConvertTo-HostPath $WinUiPublishDir
$DriverStageDir  = ConvertTo-HostPath $DriverStageDir
$DestinationDir  = ConvertTo-HostPath $DestinationDir

if (-not (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    throw "Missing repository root directory: $RepoRoot"
}

$repoFull = Get-NormalizedFullPath $RepoRoot
$destFull = Get-NormalizedFullPath $DestinationDir
$sep = [string][System.IO.Path]::DirectorySeparatorChar
if ($destFull -eq $repoFull -or $repoFull.StartsWith("$destFull$sep", [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "DestinationDir '$DestinationDir' must not equal or contain RepoRoot '$RepoRoot'."
}

$RequiredRustBinaries = @(
    "justdrop.exe",
    "justdrop-service.exe",
    "justdrop-restore-wifi.exe",
    "justdrop-radio-usb.exe",
    "justdrop-radio-pcie.exe",
    "JustDrop.ShellExt.dll"
)

$RequiredWinUiRelPaths = @(
    "JustDrop.App.exe",
    "JustDrop.App.dll",
    "coreclr.dll",
    "Microsoft.WindowsAppRuntime.dll",
    "resources.pri",
    "Strings\zh-CN\Resources.resw",
    "Strings\en-US\Resources.resw"
)

$RequiredDriverRelPaths = @(
    "justdrop_regproxy.dll",
    "regproxy.cat",
    "regproxy.inf",
    "README.md",
    "scripts\install-regproxy.ps1",
    "scripts\restore-oem-wifi.ps1"
)

$RequiredRepoAcceptanceRelPaths = @(
    "scripts\hw-acceptance.ps1",
    "scripts\compare-hw-reports.py",
    "docs\HW_ACCEPTANCE.md"
)

# ---------------------------------------------------------------------------
# 1. Pre-flight verification of all required build & repo outputs before staging
# ---------------------------------------------------------------------------
foreach ($bin in $RequiredRustBinaries) {
    $src = Join-RelPath $BinStageDir $bin
    Assert-RequiredFile -FilePath $src -Label "staged Rust binary"
}

if (-not (Test-Path -LiteralPath $WinUiPublishDir -PathType Container)) {
    throw "Missing self-contained WinUI 3 Release win-x64 publish directory: $WinUiPublishDir"
}
foreach ($rel in $RequiredWinUiRelPaths) {
    $src = Join-RelPath $WinUiPublishDir $rel
    Assert-RequiredFile -FilePath $src -Label "WinUI 3 published file"
}

foreach ($rel in $RequiredDriverRelPaths) {
    $src = Join-RelPath $DriverStageDir $rel
    Assert-RequiredFile -FilePath $src -Label "UMDF 2 regproxy package file"
}

$verifyFirmwareSrc = Join-RelPath $InstallerDir "verify-firmware.ps1"
Assert-RequiredFile -FilePath $verifyFirmwareSrc -Label "firmware verification script"

$verifyWintunSrc = Join-RelPath $InstallerDir "verify-wintun.ps1"
Assert-RequiredFile -FilePath $verifyWintunSrc -Label "Wintun verification script"

foreach ($rel in $RequiredRepoAcceptanceRelPaths) {
    $src = Join-RelPath $RepoRoot $rel
    Assert-RequiredFile -FilePath $src -Label "hardware acceptance file"
}

# ---------------------------------------------------------------------------
# 2. Clean and recreate destination test bundle directory
# ---------------------------------------------------------------------------
if (Test-Path -LiteralPath $DestinationDir) {
    Remove-Item -LiteralPath $DestinationDir -Recurse -Force
}

$appDest       = Join-RelPath $DestinationDir "app"
$driverDest    = Join-RelPath $DestinationDir "driver\regproxy"
$driverScrDest = Join-RelPath $driverDest "scripts"
$installerDest = Join-RelPath $DestinationDir "installer"
$scriptsDest   = Join-RelPath $DestinationDir "scripts"
$docsDest      = Join-RelPath $DestinationDir "docs"

New-Item -ItemType Directory -Force -Path $DestinationDir, $appDest, $driverDest, $driverScrDest, $installerDest, $scriptsDest, $docsDest | Out-Null

# ---------------------------------------------------------------------------
# 3. Copy staged Rust binaries, WinUI 3 build output, driver package & scripts
# ---------------------------------------------------------------------------
foreach ($bin in $RequiredRustBinaries) {
    $src = Join-RelPath $BinStageDir $bin
    $dst = Join-RelPath $DestinationDir $bin
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Get-ChildItem -LiteralPath $WinUiPublishDir -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $appDest -Recurse -Force
}

foreach ($rel in $RequiredDriverRelPaths) {
    $src = Join-RelPath $DriverStageDir $rel
    $dst = Join-RelPath $driverDest $rel
    $dstParent = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dstParent)) {
        New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Copy-Item -LiteralPath $verifyFirmwareSrc -Destination (Join-RelPath $installerDest "verify-firmware.ps1") -Force
Copy-Item -LiteralPath $verifyWintunSrc -Destination (Join-RelPath $installerDest "verify-wintun.ps1") -Force

foreach ($rel in $RequiredRepoAcceptanceRelPaths) {
    $src = Join-RelPath $RepoRoot $rel
    $dst = Join-RelPath $DestinationDir $rel
    $dstParent = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dstParent)) {
        New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

# ---------------------------------------------------------------------------
# 4. Generate README-HW-ACCEPTANCE.txt & README-RTL8821AE-TEST.txt
#    (UTF-8 without BOM, Windows CRLF)
# ---------------------------------------------------------------------------
function Write-Utf8CrlfFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputPath,

        [Parameter(Mandatory = $true)]
        [string]$Content
    )

    $crlf = ($Content -replace "`r?`n", "`r`n")
    if (-not $crlf.EndsWith("`r`n")) {
        $crlf += "`r`n"
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($OutputPath, $crlf, $utf8NoBom)
}

$hwAcceptanceReadmeText = @'
JustDrop Windows x64 Test Bundle — 实机硬件验收快速指南 (Hardware Acceptance Quick Guide)
========================================================================================

本测试包（dist\test-bundle）包含全部 Windows x64 预编译核心程序、WinUI 3 桌面端、UMDF 2
regproxy 驱动以及标准化实机硬件验收脚本，无需在测试机安装 Rust、Visual Studio 或 WDK。
（完整门禁说明、手工核验项与参数列表请查阅 .\docs\HW_ACCEPTANCE.md）

目录结构 (Bundle Layout)
------------------------
  .\justdrop.exe                   命令行工具 (diag, radio-probe, service-status, bench, ...)
  .\justdrop-service.exe           后台服务与无线电看门狗（位于根目录，同级直连 driver\ 与 firmware\）
  .\justdrop-restore-wifi.exe      独立 UAC 提权一键恢复 Windows 原厂 Wi-Fi 工具
  .\justdrop-radio-usb.exe         Tier 1 USB 无线电守护进程 (RTL8812BU / RTL8912AU)
  .\justdrop-radio-pcie.exe        Tier 2/3 PCIe 无线电守护进程 (RTL8852CE / RTL8821AE)
  .\JustDrop.ShellExt.dll          Windows 资源管理器右键菜单扩展
  .\app\JustDrop.App.exe           WinUI 3 桌面客户端 (win-x64 self-contained)
  .\driver\regproxy\               UMDF 2 regproxy 驱动包及 install-regproxy.ps1 / restore-oem-wifi.ps1
  .\installer\verify-firmware.ps1  Realtek 官方固件下载与固定 SHA-256 校验脚本
  .\installer\verify-wintun.ps1    WireGuard 签名 wintun.dll (0.14.1) 下载与 SHA-256 校验脚本
  .\scripts\hw-acceptance.ps1      一站式实机硬件验收脚本（兼容 PowerShell 5.1 与 7+）
  .\scripts\compare-hw-reports.py  跨版本验收报告回归对比器（Python 3.9+ 标准库）
  .\docs\HW_ACCEPTANCE.md          完整实机验收与 v0.2 Beta 准出门禁指南

步骤 1：趁有网络连接时下载并校验固件与 Wintun (Fetch Firmware & Wintun While Online)
-----------------------------------------------------------------------------------
CI 构建产物不将第三方二进制固件或 wintun.dll 存入仓库。解压本测试包后，请趁 Wi-Fi / 网络仍处于
连接状态，在测试包根目录打开 PowerShell 执行：

  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  .\installer\verify-firmware.ps1 -OutputDir .\firmware
  .\installer\verify-wintun.ps1 -OutputDir .

执行后，.\firmware\* 与根目录 .\wintun.dll 均与 .\justdrop-service.exe 直接同级，服务可自动发现并
校验 SHA-256。

步骤 2：以 LocalSystem 注册并启动 JustDropService（满足 PCIe DMA SeLockMemoryPrivilege）
---------------------------------------------------------------------------------------
UMDF 2 regproxy 使用 Windows AWE (AllocateUserPhysicalPages) 分配连续物理 DMA 页，必须具备
SeLockMemoryPrivilege 权限（普通管理员终端默认不含该特权，仅 LocalSystem 默认持有）。
请以【管理员身份】打开 PowerShell，进入解压后的本测试包根目录，注册并启动本目录下的服务：

  $bundleDir = (Get-Location).Path
  New-Service -Name JustDropService -BinaryPathName "`"$bundleDir\justdrop-service.exe`"" -StartupType Manual
  Start-Service JustDropService

（注意：若系统此前安装过其他目录的 JustDropService，请先运行 `sc.exe stop JustDropService` 和
`sc.exe delete JustDropService` 再指向当前测试包注册，避免跨目录/跨版本服务混用被 env 门禁阻断。）

步骤 3：以当前普通桌面用户启动系统托盘客户端 (Launch Tray App for Idle Memory & Receive)
----------------------------------------------------------------------------------------
在普通用户会话启动桌面客户端，并关闭主窗口使其驻留系统托盘（用于 <= 35 MB 空载内存采样及接收弹窗验证）：

  .\app\JustDrop.App.exe

步骤 4：运行实机硬件验收脚本 (Run Hardware Acceptance Suite)
-----------------------------------------------------------
保持对端 iPhone / Mac 解锁亮屏并开启隔空投送「所有人（10 分钟）」，在【管理员 PowerShell】中运行：

  # A) 短流程快速冒烟（约 5~8 分钟：跳过 50 次 soak 与睡眠，仅跑单档 10M 发送；
  #    因跳过阶段且未补录人工项，overall_verdict 预期为 PARTIAL）：
  .\scripts\hw-acceptance.ps1 -Skip soak,sleep -LiveSizes 10M

  # B) 完整 7 阶段自动验收流程（约 20~30 分钟：env + loopback + live + 50x soak + memory + sleep + cleanup）：
  .\scripts\hw-acceptance.ps1

  # C) 记录 Apple -> Windows 接收完整性与阻塞型人工核验项（live/soak 仅验证 Windows -> Apple 单向发送；
  #    完成反向接收、多显示器 DPI、多账户隔离、手动恢复演练后，离线补录结果以刷新最终 Beta 门禁结论）：
  .\scripts\hw-acceptance.ps1 -UpdateReportDir .\hw-acceptance-reports\hw-acceptance-<YYYYMMDD-HHMMSS> `
    -AppleToWindowsReceiveStatus PASS -AppleToWindowsReceiveNote "iPhone -> Win11 大文件/多图 SHA-256 一致" `
    -DpiCheckStatus PASS -DpiCheckNote "100%/150% 双屏托盘与主窗口正常" `
    -MultiUserCheckStatus PASS -MultiUserCheckNote "标准副账户会话隔离验证通过" `
    -RecoveryDrillStatus PASS -RecoveryDrillNote "手动恢复 Windows 原厂 Wi-Fi 演练通过"

步骤 5：跨版本验收报告回归对比 (Compare Reports Across Versions)
---------------------------------------------------------------
使用 Python 3.9+ 运行无第三方依赖的回归对比工具（检测吞吐/内存/RPQ 退化、阶段退化及遥测/证据缺失）：

  python scripts\compare-hw-reports.py <baseline_summary.json> <candidate_summary.json> --format markdown

步骤 6：测试结束清理或应急恢复原厂 Wi-Fi (Cleanup & Emergency OEM Wi-Fi Recovery)
--------------------------------------------------------------------------------
hw-acceptance.ps1 的 finally 阶段会自动归还原厂 Wi-Fi。测试全部结束后如需移除临时注册的系统服务：

  sc.exe stop JustDropService
  sc.exe delete JustDropService

如需在任何时刻手动强制还原 Windows 原厂 Wi-Fi 驱动与清理防火墙规则，可在管理员 PowerShell 运行：
  .\justdrop-restore-wifi.exe
'@

$readmeText = @'
JustDrop Windows x64 Test Bundle — Realtek RTL8821AE (Tier 3 Experimental) Guide
================================================================================

This self-contained test bundle can be run directly on Windows 10/11 (x64)
without installing Rust, Visual Studio, or the Windows Driver Kit (WDK).
For full automated + manual hardware acceptance instructions, see
.\README-HW-ACCEPTANCE.txt and .\docs\HW_ACCEPTANCE.md.

Bundle Layout
-------------
  .\justdrop.exe                   Headless CLI (diag, radio-probe, loopback-test, ...)
  .\justdrop-service.exe           Background AirDrop service (Named Pipe + watchdog)
  .\justdrop-restore-wifi.exe      Standalone UAC-elevated emergency Wi-Fi restorer
  .\justdrop-radio-usb.exe         Tier 1 USB radio daemon (RTL8812BU / RTL8912AU)
  .\justdrop-radio-pcie.exe        Tier 2/3 PCIe radio daemon (RTL8852CE / RTL8821AE)
  .\JustDrop.ShellExt.dll          Windows 11 File Explorer context menu extension
  .\app\JustDrop.App.exe           WinUI 3 desktop client (self-contained win-x64 publish)
  .\driver\regproxy\               WDK-built UMDF 2 regproxy driver (DLL, CAT, INF)
                                   and install-regproxy.ps1 / restore-oem-wifi.ps1
  .\installer\verify-firmware.ps1  SHA-256 verified Realtek firmware downloader
  .\installer\verify-wintun.ps1    SHA-256 verified WireGuard wintun.dll downloader
  .\scripts\hw-acceptance.ps1      End-to-end hardware acceptance runner (PS 5.1 & 7+)
  .\scripts\compare-hw-reports.py  Cross-version acceptance report comparator (Python 3.9+)
  .\docs\HW_ACCEPTANCE.md          Full hardware acceptance & v0.2 Beta gate specification
  .\README-HW-ACCEPTANCE.txt       Quick-start guide for standardized hardware acceptance

1. Fetch & Verify Realtek Firmware (WHILE INTERNET / WI-FI IS STILL CONNECTED)
------------------------------------------------------------------------------
Open PowerShell in this extracted folder (if Windows reports that running
scripts is disabled, first run `Set-ExecutionPolicy -Scope Process Bypass`)
and run:

  .\installer\verify-firmware.ps1 -OutputDir .\firmware

This downloads and SHA-256 verifies:
  - .\firmware\rtlwifi\rtl8821aefw_29.bin  (Realtek RTL8821AE)
  - .\firmware\rtw89\rtw8852c_fw-1.bin     (Realtek RTL8852CE)
  - .\firmware\rtw89\rtw8852b_fw-1.bin     (Realtek RTL8852BE)
  - .\firmware\rtw89\rtw8922a_fw-4.bin     (Realtek RTL8922AE / RTL8912AU)
  - .\firmware\rtw88\rtw8822b_fw.bin       (Realtek RTL8812BU / RTL8822BU)
  - .\firmware\LICENCE.rtlwifi_firmware.txt

Both justdrop-radio-pcie.exe and justdrop-service.exe automatically search
.\firmware (sibling to the executables) and %ProgramData%\JustDrop\firmware.

Fetch SHA-256 verified wintun.dll (required for live AirDrop networking & hw-acceptance.ps1):
  .\installer\verify-wintun.ps1 -OutputDir .

1B. Prerequisite: SeLockMemoryPrivilege (REQUIRED BEFORE STEP 3 IF RUNNING --sniff OR --console)
------------------------------------------------------------------------------------------------
UMDF 2 `regproxy` allocates physically contiguous PCIe DMA buffers in user mode
using Windows AWE (`AllocateUserPhysicalPages`), which requires the Windows
"Lock pages in memory" right (`SeLockMemoryPrivilege`).

IMPORTANT: Even an elevated Administrator PowerShell token does NOT hold
`SeLockMemoryPrivilege` by default (only `LocalSystem` holds it automatically).
If you skip this step, `--sniff` or `--console` will fail with Win32 error 1300
(`ERROR_NOT_ALL_ASSIGNED`) AFTER your Wi-Fi has already been disconnected!

Choose ONE of the two paths BEFORE binding regproxy in Step 3:

  Path 1 (Recommended for end-to-end app testing — ZERO policy edits):
    Run `justdrop-service.exe` as a Windows Service under `obj= LocalSystem`
    (Step 5 Option B below). `LocalSystem` already holds `SeLockMemoryPrivilege`.

  Path 2 (Required to run interactive `justdrop-radio-pcie.exe --sniff` or
          `justdrop-service.exe --console` from an Administrator PowerShell):
    Grant "Lock pages in memory" (`SeLockMemoryPrivilege`) to your account:
      a) Press Win+R -> run `secpol.msc`
      b) Navigate to: Local Policies -> User Rights Assignment -> Lock pages in memory
      c) Add your Windows user account (or `Administrators`) and click OK
      d) SIGN OUT of Windows and SIGN BACK IN (or reboot) so the new token takes effect!
      e) Verify in an elevated PowerShell: `whoami /priv | findstr SeLockMemoryPrivilege`
         (must show `SeLockMemoryPrivilege` in the table before continuing).
    (On Windows Home editions without `secpol.msc`, you can grant it via `secedit`
     or run the test via Step 5 Option B `LocalSystem` service instead.)

2. Unprivileged Pre-Check (Read-Only, Before Touching Any Driver)
-----------------------------------------------------------------
  .\justdrop.exe diag --allow-experimental-tier3
  .\justdrop.exe radio-probe

3. Bind UMDF 2 RegProxy & Run Hardware --probe (Administrator PowerShell)
-------------------------------------------------------------------------
NOTE: Binding regproxy temporarily switches your RTL8821AE PCIe Wi-Fi card
from the Windows OEM Wi-Fi driver to JustDrop UMDF 2 RegProxy (Ethernet NICs
and Secure Boot are NEVER touched). You can revert anytime in Step 6.

  .\driver\regproxy\scripts\install-regproxy.ps1 -HardwareId 'PCI\VEN_10EC&DEV_8821'
  .\justdrop-radio-pcie.exe --probe
  .\justdrop-radio-pcie.exe --probe --json

Expected --probe output includes RTL8821AE hardware registers (SYS_CFG, chip
cut/foundry, BAR, CR, PCIE_CTRL), eFuse MAC/VID:DID/crystal/RFE, and
verified=true for rtlwifi/rtl8821aefw_29.bin.

4. Run Live RF --sniff Diagnostic (Administrator PowerShell with SeLockMemoryPrivilege)
---------------------------------------------------------------------------------------
  # Prerequisite: confirm `whoami /priv | findstr SeLockMemoryPrivilege` succeeded (Step 1B Path 2)!
  # Listen on 5 GHz AWDL channel 149 (80 MHz) for 15 seconds:
  .\justdrop-radio-pcie.exe --sniff 15 --channel 149 --bw 80

  # Or 2.4 GHz channel 6 (20 MHz) with a test AWDL PSF beacon injection:
  .\justdrop-radio-pcie.exe --sniff 15 --channel 6 --bw 20 --tx-beacon

5. Test Tier 3 in JustDrop.App (WinUI 3 Desktop Client)
-------------------------------------------------------
Ensure .\firmware and .\wintun.dll are fetched (Step 1), then start the
service and launch the desktop app:

  # Option B (RECOMMENDED — full live Wintun + automatic regproxy takeover + LocalSystem SeLockMemoryPrivilege):
  #   In an Administrator PowerShell window (replace <BUNDLE_DIR> with full path):
  sc.exe create JustDropService binPath= "\"<BUNDLE_DIR>\justdrop-service.exe\"" start= demand obj= LocalSystem
  sc.exe start JustDropService
  #   (When done testing: sc.exe stop JustDropService ; sc.exe delete JustDropService)

  # Option A (foreground debugging — requires Step 1B Path 2 SeLockMemoryPrivilege for PCIe DMA):
  #   In an Administrator PowerShell window:
  .\justdrop-service.exe --console

Then launch the WinUI 3 client (standard user):
  .\app\JustDrop.App.exe

Inside JustDrop.App:
  - Open "Compatibility" (or "Settings")
  - Toggle ON "Allow experimental Tier 3 built-in PCIe takeover (e.g., Realtek RTL8821AE)"
  - Click "Authorize & Enable Experimental Tier 3"

6. Emergency / Post-Test OEM Wi-Fi Recovery (Administrator PowerShell)
----------------------------------------------------------------------
To immediately unbind regproxy, remove awdl0 firewall rules, clean up the
ephemeral local certificate, and restore your original Windows OEM Wi-Fi driver:

  .\driver\regproxy\scripts\restore-oem-wifi.ps1 -HardwareId 'PCI\VEN_10EC&DEV_8821' -FullCleanup

Alternatively, double-click or run .\justdrop-restore-wifi.exe.
'@

$destAbs = (Resolve-Path -LiteralPath $DestinationDir).Path
Write-Utf8CrlfFile -OutputPath (Join-RelPath $destAbs "README-HW-ACCEPTANCE.txt") -Content $hwAcceptanceReadmeText
Write-Utf8CrlfFile -OutputPath (Join-RelPath $destAbs "README-RTL8821AE-TEST.txt") -Content $readmeText

# ---------------------------------------------------------------------------
# 5. Post-staging integrity verification
# ---------------------------------------------------------------------------
$ExpectedOutputs = @(
    "justdrop.exe",
    "justdrop-service.exe",
    "justdrop-restore-wifi.exe",
    "justdrop-radio-usb.exe",
    "justdrop-radio-pcie.exe",
    "JustDrop.ShellExt.dll",
    "app\JustDrop.App.exe",
    "app\JustDrop.App.dll",
    "app\coreclr.dll",
    "app\Microsoft.WindowsAppRuntime.dll",
    "app\resources.pri",
    "app\Strings\zh-CN\Resources.resw",
    "app\Strings\en-US\Resources.resw",
    "driver\regproxy\justdrop_regproxy.dll",
    "driver\regproxy\regproxy.cat",
    "driver\regproxy\regproxy.inf",
    "driver\regproxy\README.md",
    "driver\regproxy\scripts\install-regproxy.ps1",
    "driver\regproxy\scripts\restore-oem-wifi.ps1",
    "installer\verify-firmware.ps1",
    "installer\verify-wintun.ps1",
    "scripts\hw-acceptance.ps1",
    "scripts\compare-hw-reports.py",
    "docs\HW_ACCEPTANCE.md",
    "README-HW-ACCEPTANCE.txt",
    "README-RTL8821AE-TEST.txt"
)

foreach ($rel in $ExpectedOutputs) {
    $outPath = Join-RelPath $destAbs $rel
    if (-not (Test-Path -LiteralPath $outPath -PathType Leaf)) {
        throw "Post-staging check failed: missing $outPath"
    }
    if ((Get-Item -LiteralPath $outPath).Length -le 0) {
        throw "Post-staging check failed: empty file $outPath"
    }
}

$allFiles = @(Get-ChildItem -LiteralPath $destAbs -Recurse -File)
$measure = $allFiles | Measure-Object -Property Length -Sum
$totalBytes = if ($null -ne $measure -and $null -ne $measure.Sum) { [double]$measure.Sum } else { 0.0 }
$totalMb = [math]::Round($totalBytes / 1MB, 2)
Write-Host "Staged Windows x64 test bundle into '$destAbs' ($($allFiles.Count) files, $totalMb MB)."
