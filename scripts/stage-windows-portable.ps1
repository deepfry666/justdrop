<#
.SYNOPSIS
    Assembles and validates an isolated Windows x64 portable release directory
    (default: dist\portable-stage) from dist\stage and repository acceptance tools
    without ever polluting the end-user installer staging directory (dist\stage).

.DESCRIPTION
    Fixes portable service sibling discovery and includes hardware acceptance tooling:
      - Asserts dist\stage contains ZERO hardware acceptance tools before and after staging
        (because installer/setup PackStagePayload packs dist\stage\scripts\* into the
        end-user JustDrop-Setup-<version>-x64.exe installer)
      - Flattens dist\stage\bin\* (all 6 Rust release binaries + SHA-256 verified wintun.dll)
        to the portable bundle root so justdrop-service.exe immediately discovers sibling
        wintun.dll, justdrop-radio-usb.exe, justdrop-radio-pcie.exe, driver\regproxy\, and
        firmware\ via current_exe().parent()
      - Copies self-contained WinUI 3 app\*, UMDF 2 driver\regproxy\* (supplementing repo
        INF/README/scripts from -RepoRoot when needed), pre-verified firmware\*, and licenses\*
      - Copies scripts\hw-acceptance.ps1, scripts\compare-hw-reports.py, docs\HW_ACCEPTANCE.md
        (and installer\verify-firmware.ps1 + installer\verify-wintun.ps1 when present)
      - Generates README-PORTABLE.txt and optionally compresses the validated portable ZIP

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [Alias("SourceDir", "InputStageDir")]
    [string]$StageDir = "dist\stage",

    [Parameter(Mandatory = $false)]
    [Alias("RepoDir")]
    [string]$RepoRoot = "",

    [Parameter(Mandatory = $false)]
    [string]$InstallerDir = "",

    [Parameter(Mandatory = $false)]
    [Alias("PortableStageDir", "OutputDir", "OutDir")]
    [string]$DestinationDir = "dist\portable-stage",

    [Parameter(Mandatory = $false)]
    [Alias("ZipOutputPath", "ArchivePath")]
    [string]$ZipPath = ""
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

$ForbiddenInstallerStageFiles = @(
    "hw-acceptance.ps1",
    "compare-hw-reports.py",
    "HW_ACCEPTANCE.md",
    "README-HW-ACCEPTANCE.txt",
    "README-PORTABLE.txt"
)

function Assert-InstallerStageUnpolluted {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StagePath
    )

    $hits = @(
        Get-ChildItem -LiteralPath $StagePath -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $ForbiddenInstallerStageFiles -contains $_.Name }
    )
    if ($hits.Count -gt 0) {
        $foundPaths = ($hits | ForEach-Object { $_.FullName }) -join ", "
        throw "Installer stage isolation violation: hardware acceptance files must NEVER exist inside '$StagePath' (found: $foundPaths)."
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

$StageDir       = ConvertTo-HostPath $StageDir
$DestinationDir = ConvertTo-HostPath $DestinationDir
if (-not [string]::IsNullOrWhiteSpace($ZipPath)) {
    $ZipPath = ConvertTo-HostPath $ZipPath
}

if (-not (Test-Path -LiteralPath $StageDir -PathType Container)) {
    throw "Missing installer stage directory: $StageDir"
}
if (-not (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    throw "Missing repository root directory: $RepoRoot"
}

$stageFull = Get-NormalizedFullPath $StageDir
$repoFull  = Get-NormalizedFullPath $RepoRoot
$destFull  = Get-NormalizedFullPath $DestinationDir
$sep = [string][System.IO.Path]::DirectorySeparatorChar

if ($destFull -eq $stageFull -or
    $destFull.StartsWith("$stageFull$sep", [System.StringComparison]::OrdinalIgnoreCase) -or
    $stageFull.StartsWith("$destFull$sep", [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "DestinationDir '$DestinationDir' must be strictly isolated from StageDir '$StageDir'."
}
if ($destFull -eq $repoFull -or
    $repoFull.StartsWith("$destFull$sep", [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "DestinationDir '$DestinationDir' must not equal or contain RepoRoot '$RepoRoot'."
}

# ---------------------------------------------------------------------------
# 1. Pre-flight verification & strict installer stage isolation check
# ---------------------------------------------------------------------------
Assert-InstallerStageUnpolluted -StagePath $StageDir

$binSrcDir      = Join-RelPath $StageDir "bin"
$appSrcDir      = Join-RelPath $StageDir "app"
$driverSrcDir   = Join-RelPath $StageDir "driver\regproxy"
$firmwareSrcDir = Join-RelPath $StageDir "firmware"
$licensesSrcDir = Join-RelPath $StageDir "licenses"
$msixSrcFile    = Join-RelPath $StageDir "msix\JustDrop.ShellExt.msix"

if (-not (Test-Path -LiteralPath $binSrcDir -PathType Container)) {
    throw "Missing staged binary directory: $binSrcDir"
}
if (-not (Test-Path -LiteralPath $appSrcDir -PathType Container)) {
    throw "Missing staged WinUI 3 publish directory: $appSrcDir"
}
if (-not (Test-Path -LiteralPath $driverSrcDir -PathType Container)) {
    throw "Missing staged UMDF 2 regproxy directory: $driverSrcDir"
}
if (-not (Test-Path -LiteralPath $firmwareSrcDir -PathType Container)) {
    throw "Missing staged Realtek firmware directory: $firmwareSrcDir"
}
if (-not (Test-Path -LiteralPath $licensesSrcDir -PathType Container)) {
    throw "Missing staged licenses directory: $licensesSrcDir"
}

$RequiredRootExeFiles = @(
    "justdrop.exe",
    "justdrop-service.exe",
    "justdrop-restore-wifi.exe",
    "justdrop-radio-usb.exe",
    "justdrop-radio-pcie.exe",
    "wintun.dll"
)
foreach ($bin in $RequiredRootExeFiles) {
    Assert-RequiredFile -FilePath (Join-RelPath $binSrcDir $bin) -Label "staged binary"
}

$shellExtSrc = Join-RelPath $binSrcDir "JustDrop.ShellExt.dll"
if (-not (Test-Path -LiteralPath $shellExtSrc -PathType Leaf)) {
    $altShellExtSrc = Join-RelPath $binSrcDir "justdrop_shell_ext.dll"
    if (Test-Path -LiteralPath $altShellExtSrc -PathType Leaf) {
        $shellExtSrc = $altShellExtSrc
    }
}
Assert-RequiredFile -FilePath $shellExtSrc -Label "staged ShellExt DLL"

$RequiredWinUiRelPaths = @(
    "JustDrop.App.exe",
    "Strings\zh-CN\Resources.resw",
    "Strings\en-US\Resources.resw"
)
foreach ($rel in $RequiredWinUiRelPaths) {
    Assert-RequiredFile -FilePath (Join-RelPath $appSrcDir $rel) -Label "WinUI 3 published file"
}

$RequiredBuiltDriverFiles = @(
    "justdrop_regproxy.dll",
    "regproxy.cat"
)
foreach ($rel in $RequiredBuiltDriverFiles) {
    Assert-RequiredFile -FilePath (Join-RelPath $driverSrcDir $rel) -Label "WDK-built UMDF 2 regproxy binary"
}

$SupplementedDriverRelPaths = @(
    "regproxy.inf",
    "README.md",
    "scripts\install-regproxy.ps1",
    "scripts\restore-oem-wifi.ps1"
)
$resolvedDriverFiles = @{}
foreach ($rel in $SupplementedDriverRelPaths) {
    $stageCand = Join-RelPath $driverSrcDir $rel
    $repoCand  = Join-RelPath (Join-RelPath $RepoRoot "driver\regproxy") $rel
    if (Test-Path -LiteralPath $stageCand -PathType Leaf) {
        Assert-RequiredFile -FilePath $stageCand -Label "staged regproxy package file"
        $resolvedDriverFiles[$rel] = $stageCand
    } else {
        Assert-RequiredFile -FilePath $repoCand -Label "repo regproxy package file"
        $resolvedDriverFiles[$rel] = $repoCand
    }
}

$RequiredFirmwareRelPaths = @(
    "rtw88\rtw8822b_fw.bin",
    "rtw89\rtw8852c_fw-1.bin",
    "rtw89\rtw8852b_fw-1.bin",
    "rtw89\rtw8922a_fw-4.bin",
    "rtlwifi\rtl8821aefw_29.bin",
    "LICENCE.rtlwifi_firmware.txt"
)
foreach ($rel in $RequiredFirmwareRelPaths) {
    Assert-RequiredFile -FilePath (Join-RelPath $firmwareSrcDir $rel) -Label "verified Realtek firmware artifact"
}

Assert-RequiredFile -FilePath (Join-RelPath $licensesSrcDir "THIRD_PARTY_NOTICES.md") -Label "third-party license notices"

$RequiredRepoAcceptanceRelPaths = @(
    "scripts\hw-acceptance.ps1",
    "scripts\compare-hw-reports.py",
    "docs\HW_ACCEPTANCE.md"
)
foreach ($rel in $RequiredRepoAcceptanceRelPaths) {
    Assert-RequiredFile -FilePath (Join-RelPath $RepoRoot $rel) -Label "hardware acceptance file"
}

$includeVerifyScripts = $false
$resolvedInstallerDir = ""
if ($PSBoundParameters.ContainsKey("InstallerDir") -and -not [string]::IsNullOrWhiteSpace($InstallerDir)) {
    $resolvedInstallerDir = ConvertTo-HostPath $InstallerDir
    $includeVerifyScripts = $true
} else {
    $candidateInstallerDir = Join-RelPath $RepoRoot "installer"
    if (Test-Path -LiteralPath $candidateInstallerDir -PathType Container) {
        $resolvedInstallerDir = $candidateInstallerDir
        $includeVerifyScripts = $true
    }
}

if ($includeVerifyScripts) {
    Assert-RequiredFile -FilePath (Join-RelPath $resolvedInstallerDir "verify-firmware.ps1") -Label "firmware verification script"
    Assert-RequiredFile -FilePath (Join-RelPath $resolvedInstallerDir "verify-wintun.ps1") -Label "Wintun verification script"
}

# ---------------------------------------------------------------------------
# 2. Clean and create isolated portable staging directory (dist\portable-stage)
# ---------------------------------------------------------------------------
if (Test-Path -LiteralPath $DestinationDir) {
    Remove-Item -LiteralPath $DestinationDir -Recurse -Force
}

$appDest      = Join-RelPath $DestinationDir "app"
$driverDest   = Join-RelPath $DestinationDir "driver\regproxy"
$driverScrDst = Join-RelPath $driverDest "scripts"
$firmwareDest = Join-RelPath $DestinationDir "firmware"
$licensesDest = Join-RelPath $DestinationDir "licenses"
$scriptsDest  = Join-RelPath $DestinationDir "scripts"
$docsDest     = Join-RelPath $DestinationDir "docs"

New-Item -ItemType Directory -Force -Path $DestinationDir, $appDest, $driverDest, $driverScrDst, $firmwareDest, $licensesDest, $scriptsDest, $docsDest | Out-Null

# ---------------------------------------------------------------------------
# 3. Assemble portable layout with root binaries & sibling driver/ + firmware/
# ---------------------------------------------------------------------------
# Flatten StageDir\bin\* to portable root so justdrop-service.exe discovers sibling
# wintun.dll, justdrop-radio-*.exe, driver\regproxy\, and firmware\ via current_exe().parent().
Get-ChildItem -LiteralPath $binSrcDir -File -Force | ForEach-Object {
    $leafName = $_.Name
    $lowerName = $leafName.ToLowerInvariant()
    if (($lowerName -like "*-setup-*.exe") -or ($lowerName -eq "uninstall.exe")) {
        return
    }
    if ($lowerName -eq "justdrop_shell_ext.dll") {
        $leafName = "JustDrop.ShellExt.dll"
    }
    Copy-Item -LiteralPath $_.FullName -Destination (Join-RelPath $DestinationDir $leafName) -Force
}

Get-ChildItem -LiteralPath $appSrcDir -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $appDest -Recurse -Force
}

Get-ChildItem -LiteralPath $driverSrcDir -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $driverDest -Recurse -Force
}
foreach ($rel in $SupplementedDriverRelPaths) {
    $dst = Join-RelPath $driverDest $rel
    if (-not (Test-Path -LiteralPath $dst -PathType Leaf)) {
        $dstParent = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $dstParent)) {
            New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
        }
        Copy-Item -LiteralPath $resolvedDriverFiles[$rel] -Destination $dst -Force
    }
}

Get-ChildItem -LiteralPath $firmwareSrcDir -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $firmwareDest -Recurse -Force
}

Get-ChildItem -LiteralPath $licensesSrcDir -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $licensesDest -Recurse -Force
}

$RepoLicenseFallbacks = @(
    @{ RepoRel = "LICENSE"; DestName = "LICENSE" },
    @{ RepoRel = "crates\justdrop-radio-proto\NOTICE.md"; DestName = "justdrop-radio-proto-NOTICE.md" },
    @{ RepoRel = "crates\justdrop-radio-usb\NOTICE.md"; DestName = "justdrop-radio-usb-NOTICE.md" },
    @{ RepoRel = "crates\justdrop-radio-pcie\NOTICE.md"; DestName = "justdrop-radio-pcie-NOTICE.md" },
    @{ RepoRel = "crates\justdrop-identity\NOTICE.md"; DestName = "justdrop-identity-NOTICE.md" }
)
$expectRepoLicense = $false
foreach ($item in $RepoLicenseFallbacks) {
    $dstLic = Join-RelPath $licensesDest $item.DestName
    $srcLic = Join-RelPath $RepoRoot $item.RepoRel
    if (-not (Test-Path -LiteralPath $dstLic -PathType Leaf) -and (Test-Path -LiteralPath $srcLic -PathType Leaf)) {
        Copy-Item -LiteralPath $srcLic -Destination $dstLic -Force
    }
    if ($item.DestName -eq "LICENSE" -and (Test-Path -LiteralPath $dstLic -PathType Leaf)) {
        $expectRepoLicense = $true
    }
}

$fwLicDst = Join-RelPath $licensesDest "LICENCE.rtlwifi_firmware.txt"
$fwLicSrc = Join-RelPath $firmwareDest "LICENCE.rtlwifi_firmware.txt"
if (-not (Test-Path -LiteralPath $fwLicDst -PathType Leaf) -and (Test-Path -LiteralPath $fwLicSrc -PathType Leaf)) {
    Copy-Item -LiteralPath $fwLicSrc -Destination $fwLicDst -Force
}

if (Test-Path -LiteralPath $msixSrcFile -PathType Leaf) {
    $msixDestDir = Join-RelPath $DestinationDir "msix"
    New-Item -ItemType Directory -Force -Path $msixDestDir | Out-Null
    Copy-Item -LiteralPath $msixSrcFile -Destination (Join-RelPath $msixDestDir "JustDrop.ShellExt.msix") -Force
}

foreach ($rel in $RequiredRepoAcceptanceRelPaths) {
    $src = Join-RelPath $RepoRoot $rel
    $dst = Join-RelPath $DestinationDir $rel
    $dstParent = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dstParent)) {
        New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

if ($includeVerifyScripts) {
    $installerDest = Join-RelPath $DestinationDir "installer"
    New-Item -ItemType Directory -Force -Path $installerDest | Out-Null
    Copy-Item -LiteralPath (Join-RelPath $resolvedInstallerDir "verify-firmware.ps1") -Destination (Join-RelPath $installerDest "verify-firmware.ps1") -Force
    Copy-Item -LiteralPath (Join-RelPath $resolvedInstallerDir "verify-wintun.ps1") -Destination (Join-RelPath $installerDest "verify-wintun.ps1") -Force
}

# ---------------------------------------------------------------------------
# 4. Generate README-PORTABLE.txt (UTF-8 without BOM, Windows CRLF)
# ---------------------------------------------------------------------------
$portableReadmeText = @'
JustDrop Windows x64 便携版与实机验收包说明 (Portable Release & Hardware Acceptance Guide)
==========================================================================================

本便携包（JustDrop-<version>-win-x64-portable.zip）开箱即用：核心服务与全部无线电守护进程统一位于
解压根目录，与 .\wintun.dll、.\driver\regproxy\、.\firmware\ 直接同级；并且已内置经固定 SHA-256
校验的 Realtek USB/PCIe 固件与 WireGuard 签名 wintun.dll，无需联网二次下载即可在离线测试机运行。
（注：本便携包附带的实机验收工具 .\scripts\hw-acceptance.ps1、.\scripts\compare-hw-reports.py 与
.\docs\HW_ACCEPTANCE.md 仅存在于便携包与 CI test-bundle，绝不会打入普通用户安装程序 Setup.exe。）

便携包目录结构 (Portable Layout)
--------------------------------
  .\justdrop.exe                   命令行工具 (diag, radio-probe, service-status, enable, bench, ...)
  .\justdrop-service.exe           后台服务与看门狗（按同级目录自动发现 wintun.dll、radio-*、driver\、firmware\）
  .\justdrop-restore-wifi.exe      独立 UAC 提权应急恢复 Windows 原厂 Wi-Fi 工具
  .\justdrop-radio-usb.exe         Tier 1 USB 无线电守护进程 (RTL8812BU / RTL8912AU)
  .\justdrop-radio-pcie.exe        Tier 2/3 PCIe 无线电守护进程 (RTL8852CE / RTL8821AE)
  .\JustDrop.ShellExt.dll          Windows 资源管理器右键菜单扩展组件
  .\wintun.dll                     已内置 SHA-256 校验的 WireGuard Wintun 0.14.1 (amd64) 虚拟网卡库
  .\app\JustDrop.App.exe           WinUI 3 桌面客户端 (win-x64 self-contained)
  .\driver\regproxy\               UMDF 2 regproxy 驱动包 (DLL, CAT, INF) 及安装/恢复脚本
  .\firmware\                      已内置 SHA-256 校验的 Realtek USB & PCIe 固件 (rtw88 / rtw89 / rtlwifi)
  .\licenses\                      开源许可证、第三方声明及固件/Wintun 许可文本
  .\scripts\hw-acceptance.ps1      一站式实机硬件验收脚本（兼容 Windows PowerShell 5.1 与 PowerShell 7+）
  .\scripts\compare-hw-reports.py  跨版本验收报告回归对比工具（Python 3.9+ 标准库）
  .\docs\HW_ACCEPTANCE.md          完整实机验收流程与 v0.2 Beta 准出门禁文档

1. 可选离线完整性复核 (Optional Offline SHA-256 Integrity Check)
----------------------------------------------------------------
本包已内置 .\firmware\* 与 .\wintun.dll。如需在离线环境复核 SHA-256 摘要，可在解压根目录运行：

  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  .\installer\verify-firmware.ps1 -OutputDir .\firmware -VerifyOnly
  .\installer\verify-wintun.ps1 -OutputDir . -VerifyOnly

2. 以 LocalSystem 注册并启动 JustDropService（满足 PCIe DMA SeLockMemoryPrivilege）
-----------------------------------------------------------------------------------
内置 PCIe 模式（UMDF 2 regproxy）通过 Windows AWE (AllocateUserPhysicalPages) 锁定连续物理内存页，
要求服务进程拥有 SeLockMemoryPrivilege（LocalSystem 系统服务账户默认持有该特权，无需修改本地安全策略）。
请以【管理员身份】打开 PowerShell，进入本便携包解压根目录执行：

  $portableDir = (Get-Location).Path
  New-Service -Name JustDropService -BinaryPathName "`"$portableDir\justdrop-service.exe`"" -StartupType Manual
  Start-Service JustDropService

（提示：若机器此前已安装其他路径的 JustDropService，请先执行 `sc.exe stop JustDropService` 与
`sc.exe delete JustDropService`，确保运行中的服务二进制就是当前便携包根目录下的 .\justdrop-service.exe。）

3. 启动系统托盘客户端 (Launch WinUI 3 Desktop Client)
-----------------------------------------------------
在普通桌面用户会话启动客户端，如用于实机验收的空载内存采样（<= 35 MB 预算），启动后关闭主窗口保留托盘常驻：

  .\app\JustDrop.App.exe

4. 运行实机硬件验收与回归对比 (Run Hardware Acceptance & Regression Comparison)
-------------------------------------------------------------------------------
解锁对端 iPhone / Mac 并开启隔空投送「所有人（10 分钟）」，在【管理员 PowerShell】中运行：

  # 短流程快速冒烟（约 5~8 分钟，跳过 50 次 soak 与 sleep，预期结论为 PARTIAL）：
  .\scripts\hw-acceptance.ps1 -Skip soak,sleep -LiveSizes 10M

  # 完整 7 阶段自动验收（约 20~30 分钟）：
  .\scripts\hw-acceptance.ps1

  # 离线补录 Apple -> Windows 接收及阻塞型人工核验项（参阅 .\docs\HW_ACCEPTANCE.md）：
  .\scripts\hw-acceptance.ps1 -UpdateReportDir .\hw-acceptance-reports\hw-acceptance-<YYYYMMDD-HHMMSS> `
    -AppleToWindowsReceiveStatus PASS -AppleToWindowsReceiveNote "Apple -> Windows 接收完整性验证通过" `
    -DpiCheckStatus PASS -DpiCheckNote "100%/150% 多显示器 DPI 验证通过" `
    -MultiUserCheckStatus PASS -MultiUserCheckNote "多 Windows 账户会话隔离验证通过" `
    -RecoveryDrillStatus PASS -RecoveryDrillNote "手动恢复原厂 Wi-Fi 演练通过"

  # 跨版本报告回归对比（退出码 0=无回归，2=检测到性能退化或证据缺失）：
  python scripts\compare-hw-reports.py <baseline_summary.json> <candidate_summary.json> --format markdown

5. 停止卸载便携服务与应急恢复 Windows 原厂 Wi-Fi (Service Removal & Emergency Recovery)
---------------------------------------------------------------------------------------
停止并移除便携版注册的系统服务：

  sc.exe stop JustDropService
  sc.exe delete JustDropService

如需在任意时刻强制解绑 regproxy 并恢复 Windows 原厂 Wi-Fi 驱动：
  .\justdrop-restore-wifi.exe
  # 或在管理员 PowerShell 运行：
  .\driver\regproxy\scripts\restore-oem-wifi.ps1 -FullCleanup
'@

$destAbs = (Resolve-Path -LiteralPath $DestinationDir).Path
$readmePath = Join-RelPath $destAbs "README-PORTABLE.txt"
$readmeCrlf = ($portableReadmeText -replace "`r?`n", "`r`n")
if (-not $readmeCrlf.EndsWith("`r`n")) {
    $readmeCrlf += "`r`n"
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($readmePath, $readmeCrlf, $utf8NoBom)

# ---------------------------------------------------------------------------
# 5. Post-staging integrity, sibling path lookup & stage isolation assertions
# ---------------------------------------------------------------------------
$ExpectedOutputs = @(
    "justdrop.exe",
    "justdrop-service.exe",
    "justdrop-restore-wifi.exe",
    "justdrop-radio-usb.exe",
    "justdrop-radio-pcie.exe",
    "JustDrop.ShellExt.dll",
    "wintun.dll",
    "app\JustDrop.App.exe",
    "app\Strings\zh-CN\Resources.resw",
    "app\Strings\en-US\Resources.resw",
    "driver\regproxy\justdrop_regproxy.dll",
    "driver\regproxy\regproxy.cat",
    "driver\regproxy\regproxy.inf",
    "driver\regproxy\README.md",
    "driver\regproxy\scripts\install-regproxy.ps1",
    "driver\regproxy\scripts\restore-oem-wifi.ps1",
    "firmware\rtw88\rtw8822b_fw.bin",
    "firmware\rtw89\rtw8852c_fw-1.bin",
    "firmware\rtw89\rtw8852b_fw-1.bin",
    "firmware\rtw89\rtw8922a_fw-4.bin",
    "firmware\rtlwifi\rtl8821aefw_29.bin",
    "firmware\LICENCE.rtlwifi_firmware.txt",
    "licenses\THIRD_PARTY_NOTICES.md",
    "scripts\hw-acceptance.ps1",
    "scripts\compare-hw-reports.py",
    "docs\HW_ACCEPTANCE.md",
    "README-PORTABLE.txt"
)

if ($expectRepoLicense) {
    $ExpectedOutputs += "licenses\LICENSE"
}
if ($includeVerifyScripts) {
    $ExpectedOutputs += "installer\verify-firmware.ps1"
    $ExpectedOutputs += "installer\verify-wintun.ps1"
}

foreach ($rel in $ExpectedOutputs) {
    $outPath = Join-RelPath $destAbs $rel
    if (-not (Test-Path -LiteralPath $outPath -PathType Leaf)) {
        throw "Portable post-staging check failed: missing $outPath"
    }
    if ((Get-Item -LiteralPath $outPath).Length -le 0) {
        throw "Portable post-staging check failed: empty file $outPath"
    }
}

# Verify there is NO orphaned bin\justdrop-service.exe lacking sibling driver\ and firmware\,
# and verify every staged justdrop-service.exe resolves all current_exe().parent() siblings.
$orphanedBinSvc = Join-RelPath $destAbs "bin\justdrop-service.exe"
if (Test-Path -LiteralPath $orphanedBinSvc) {
    throw "Portable layout invariant violated: orphaned '$orphanedBinSvc' must not exist without sibling driver\ and firmware\."
}

$stagedServices = @(Get-ChildItem -LiteralPath $destAbs -Recurse -File -Filter "justdrop-service.exe")
if ($stagedServices.Count -ne 1) {
    throw "Portable layout invariant violated: expected exactly 1 justdrop-service.exe in '$destAbs', found $($stagedServices.Count)."
}

$RequiredServiceSiblings = @(
    "wintun.dll",
    "justdrop-radio-usb.exe",
    "justdrop-radio-pcie.exe",
    "justdrop-restore-wifi.exe",
    "driver\regproxy\justdrop_regproxy.dll",
    "driver\regproxy\regproxy.cat",
    "driver\regproxy\regproxy.inf",
    "driver\regproxy\scripts\install-regproxy.ps1",
    "driver\regproxy\scripts\restore-oem-wifi.ps1",
    "firmware\rtw88\rtw8822b_fw.bin",
    "firmware\rtw89\rtw8852c_fw-1.bin",
    "firmware\rtlwifi\rtl8821aefw_29.bin"
)
foreach ($svcItem in $stagedServices) {
    $svcDir = Split-Path -Parent $svcItem.FullName
    foreach ($sibRel in $RequiredServiceSiblings) {
        $sibPath = Join-RelPath $svcDir $sibRel
        if (-not (Test-Path -LiteralPath $sibPath -PathType Leaf)) {
            throw "Service current_exe().parent() lookup check failed for '$($svcItem.FullName)': missing sibling '$sibPath'."
        }
    }
}

# Final assertion: dist\stage remains 100% clean for the Go user installer packer.
Assert-InstallerStageUnpolluted -StagePath $StageDir

if (-not [string]::IsNullOrWhiteSpace($ZipPath)) {
    $zipFull = Get-NormalizedFullPath $ZipPath
    $zipParent = Split-Path -Parent $zipFull
    if (-not [string]::IsNullOrWhiteSpace($zipParent) -and -not (Test-Path -LiteralPath $zipParent)) {
        New-Item -ItemType Directory -Force -Path $zipParent | Out-Null
    }
    if (Test-Path -LiteralPath $zipFull) {
        Remove-Item -LiteralPath $zipFull -Force
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($destAbs, $zipFull)
    if (-not (Test-Path -LiteralPath $zipFull -PathType Leaf) -or (Get-Item -LiteralPath $zipFull).Length -le 0) {
        throw "Portable ZIP archive creation failed or produced an empty file: $zipFull"
    }
    Write-Host "Packed portable archive: $zipFull"
}

$allFiles = @(Get-ChildItem -LiteralPath $destAbs -Recurse -File)
$measure = $allFiles | Measure-Object -Property Length -Sum
$totalBytes = if ($null -ne $measure -and $null -ne $measure.Sum) { [double]$measure.Sum } else { 0.0 }
$totalMb = [math]::Round($totalBytes / 1MB, 2)
Write-Host "Staged isolated Windows x64 portable bundle into '$destAbs' ($($allFiles.Count) files, $totalMb MB)."
