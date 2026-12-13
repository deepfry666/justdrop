<#
.SYNOPSIS
    JustDrop Windows 实体硬件一键验收脚本（严格兼容 Windows PowerShell 5.1 与 PowerShell 7+）。

.DESCRIPTION
    在一次实机硬件测试窗口中自动完成 7 个验收阶段，并在同一输出目录生成结构化、可回归对比且
    已完成隐私脱敏的验收报告（summary.json + summary.md + diag-redacted/ + raw/），同时结构化区分
    自动阶段结论（automated_verdict）、传输方向覆盖（direction_coverage / bidirectional_verified）、
    独立人工核验项（manual_checks）与 Beta 准出门禁（beta_gate_verdict / overall_verdict）：
      a. env      — OS Build、justdrop diag --json --export-redacted、radio-probe、service-status、服务路径/版本防混用、初始脏接管门禁
      b. loopback — 无硬件协议栈/TLS/磁盘基线基准（justdrop bench --mode loopback）
      c. live     — 真实 Apple 设备多档体积 Windows->Apple 发送吞吐矩阵（justdrop bench --mode live）及 PCIe 窗口遥测核验
      d. soak     — N 次连续大文件 Windows->Apple 稳定性压测（默认 50 次），核验真实执行次数、P50/P95 吞吐及窗口遥测增量
      e. memory   — JustDrop.App + justdrop-service 空载内存采样（对比 35 MB 预算）
      f. sleep    — 引导式睡眠/唤醒恢复验证（对齐 handle_power_event 区分保持 Idle 与合法唤醒重接管后归还原厂 Wi-Fi，校验真实电源事件）
      g. cleanup  — 始终执行的清理与兜底恢复（核验 RegProxy、全部 crash_marker/regproxy-rollback.json、防火墙规则及原厂 Wi-Fi 恢复 Up）

    支持通过 -UpdateReportDir <dir> 离线补录/更新已有报告目录的手工核验项并重新计算结论，无需触碰硬件或服务。

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$JustDropExe = '',

    [Parameter(Mandatory = $false)]
    [string]$ServiceExe = '',

    [Parameter(Mandatory = $false)]
    [string]$RestoreWifiExe = '',

    [Parameter(Mandatory = $false)]
    [string]$AppExe = '',

    [Parameter(Mandatory = $false)]
    [string]$OutputRoot = '',

    [Parameter(Mandatory = $false)]
    [string]$LogPath = '',

    [Parameter(Mandatory = $false)]
    [string]$Peer = '',

    [Parameter(Mandatory = $false)]
    [ValidateSet('auto', 'pcie', 'usb')]
    [string]$RadioMode = 'auto',

    [Parameter(Mandatory = $false)]
    [switch]$AllowExperimentalTier3,

    [Parameter(Mandatory = $false)]
    [switch]$AllowReceiveOnlyEnv,

    [Parameter(Mandatory = $false)]
    [switch]$ForceRestoreWifi,

    [Parameter(Mandatory = $false)]
    [switch]$NonInteractive,

    [Parameter(Mandatory = $false)]
    [string[]]$Skip = @(),

    [Parameter(Mandatory = $false)]
    [string]$LoopbackSizes = '64K,1M,4M',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 500)]
    [int]$LoopbackRepeat = 3,

    [Parameter(Mandatory = $false)]
    [double]$MinLoopbackAvgMbS = 20.0,

    [Parameter(Mandatory = $false)]
    [string[]]$LiveSizes = @('10M', '100M', '1G'),

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 500)]
    [int]$LiveRepeat = 1,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3600)]
    [int]$LiveTimeoutSecs = 600,

    [Parameter(Mandatory = $false)]
    [double]$MinLiveThroughputMbS = 20.0,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 500)]
    [int]$SoakCount = 50,

    [Parameter(Mandatory = $false)]
    [string]$SoakSize = '10M',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3600)]
    [int]$SoakTimeoutSecs = 180,

    [Parameter(Mandatory = $false)]
    [ValidateRange(0.0, 100.0)]
    [double]$MinSoakSuccessRatePct = 100.0,

    [Parameter(Mandatory = $false)]
    [double]$MinSoakP50MbS = 15.0,

    [Parameter(Mandatory = $false)]
    [double]$MaxRpqTxFailRatePct = 2.0,

    [Parameter(Mandatory = $false)]
    [int]$MaxStaleWpReclaimedDelta = 10,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3600)]
    [int]$MemoryDurationSecs = 180,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 300)]
    [int]$MemoryIntervalSecs = 10,

    [Parameter(Mandatory = $false)]
    [double]$MaxIdleMemoryMb = 35.0,

    [Parameter(Mandatory = $false)]
    [switch]$AllowMissingApp,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 600)]
    [int]$SleepRecoveryTimeoutSecs = 60,

    [Parameter(Mandatory = $false)]
    [string]$ManualChecksJson = '',

    [Parameter(Mandatory = $false)]
    [string]$AppleToWindowsReceiveStatus = '',

    [Parameter(Mandatory = $false)]
    [string]$AppleToWindowsReceiveNote = '',

    [Parameter(Mandatory = $false)]
    [string]$DpiCheckStatus = '',

    [Parameter(Mandatory = $false)]
    [string]$DpiCheckNote = '',

    [Parameter(Mandatory = $false)]
    [string]$MultiUserCheckStatus = '',

    [Parameter(Mandatory = $false)]
    [string]$MultiUserCheckNote = '',

    [Parameter(Mandatory = $false)]
    [string]$RecoveryDrillStatus = '',

    [Parameter(Mandatory = $false)]
    [string]$RecoveryDrillNote = '',

    [Parameter(Mandatory = $false)]
    [string]$ContactsOnlyCheckStatus = '',

    [Parameter(Mandatory = $false)]
    [string]$ContactsOnlyCheckNote = '',

    [Parameter(Mandatory = $false)]
    [string]$Tier1UsbMatrixStatus = '',

    [Parameter(Mandatory = $false)]
    [string]$Tier1UsbMatrixNote = '',

    [Parameter(Mandatory = $false)]
    [string]$UpdateReportDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'

$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try {
    [Console]::OutputEncoding = $script:Utf8NoBom
    [Console]::InputEncoding  = $script:Utf8NoBom
    $OutputEncoding = $script:Utf8NoBom
} catch {
    # Non-fatal when host has no attached console handle.
}

$script:ScriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($script:ScriptDir)) {
    $script:ScriptDir = (Get-Location).Path
}
$script:RepoRoot = Split-Path -Path $script:ScriptDir -Parent

# ============================================================================
# 基础辅助函数（严格兼容 PowerShell 5.1 与 PowerShell 7.7.1，零 PS7 专属语法）
# ============================================================================

function Test-IsWindowsPlatform {
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

function Test-CommandExists {
    param([Parameter(Mandatory = $true)][string]$Name)
    $cmd = Get-Command -Name $Name -ErrorAction SilentlyContinue
    return ($null -ne $cmd)
}

function Assert-RuntimeAdministratorIfRequired {
    if (-not [string]::IsNullOrWhiteSpace($UpdateReportDir)) {
        return
    }
    if (-not (Test-IsWindowsPlatform)) {
        return
    }
    $isElevated = $false
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($null -ne $identity) {
            $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
            $isElevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
    } catch {
        $isElevated = $false
    }
    if (-not $isElevated) {
        throw '实机硬件验收涉及无线电接管、PnP 驱动状态与原厂 Wi-Fi 恢复，必须在管理员权限的 PowerShell 中运行（Run as Administrator）。如仅离线补录手工核验结果，请使用 -UpdateReportDir <报告目录>。'
    }
}

function Write-Banner {
    param([string]$Text)
    Write-Host ''
    Write-Host ('=' * 72) -ForegroundColor Cyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ('=' * 72) -ForegroundColor Cyan
}

function Write-StageInfo {
    param([string]$Text)
    Write-Host "[hw-acceptance] $Text"
}

function Write-StageWarn {
    param([string]$Text)
    Write-Host "[hw-acceptance][WARN] $Text" -ForegroundColor Yellow
}

function Write-StageVerdict {
    param(
        [string]$StageName,
        [string]$Verdict,
        [string]$Reason
    )
    $color = 'Gray'
    if ($Verdict -eq 'PASS') {
        $color = 'Green'
    } elseif ($Verdict -eq 'PARTIAL') {
        $color = 'Yellow'
    } elseif ($Verdict -eq 'FAIL') {
        $color = 'Red'
    } elseif ($Verdict -eq 'SKIP') {
        $color = 'DarkYellow'
    }
    Write-Host ("[{0}] {1,-10} -> {2}" -f $Verdict, $StageName, $Reason) -ForegroundColor $color
}

function ConvertTo-SafeArray {
    param($Value)
    if ($null -eq $Value) {
        $empty = New-Object object[] 0
        return , $empty
    }
    if (($Value -is [string]) -or ($Value -is [System.Collections.IDictionary]) -or ($Value -is [System.ValueType])) {
        $single = New-Object object[] 1
        $single[0] = $Value
        return , $single
    }
    if ($Value -is [System.Array]) {
        $arr = New-Object object[] $Value.Length
        for ($i = 0; $i -lt $Value.Length; $i++) {
            $arr[$i] = $Value.GetValue($i)
        }
        return , $arr
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $acc = New-Object System.Collections.ArrayList
        foreach ($item in $Value) {
            [void]$acc.Add($item)
        }
        return , $acc.ToArray()
    }
    $scalarArr = New-Object object[] 1
    $scalarArr[0] = $Value
    return , $scalarArr
}

function Test-HasJsonProp {
    param(
        $Obj,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if ($null -eq $Obj) {
        return $false
    }
    if ($Obj -is [System.Collections.IDictionary]) {
        return $Obj.Contains($Name)
    }
    $prop = $Obj.PSObject.Properties[$Name]
    return ($null -ne $prop)
}

function Test-HasNonNullProp {
    param(
        $Obj,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if ($null -eq $Obj) {
        return $false
    }
    if ($Obj -is [System.Collections.IDictionary]) {
        return ($Obj.Contains($Name) -and ($null -ne $Obj[$Name]))
    }
    $prop = $Obj.PSObject.Properties[$Name]
    return (($null -ne $prop) -and ($null -ne $prop.Value))
}

function Get-JsonProp {
    param(
        $Obj,
        [Parameter(Mandatory = $true)][string]$Name,
        $Default = $null
    )
    if ($null -eq $Obj) {
        return $Default
    }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name) -and $null -ne $Obj[$Name]) {
            return $Obj[$Name]
        }
        if ($Obj.Contains($Name)) {
            return $Default
        }
        return $Default
    }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -ne $prop -and $null -ne $prop.Value) {
        return $prop.Value
    }
    return $Default
}

function ConvertTo-OrderedCopy {
    param($Obj)
    $out = [ordered]@{}
    if ($null -eq $Obj) {
        return $out
    }
    if ($Obj -is [System.Collections.IDictionary]) {
        foreach ($k in $Obj.Keys) {
            $val = $Obj[$k]
            if ($null -ne $val -and (($val -is [System.Collections.IDictionary]) -or ($val -is [System.Management.Automation.PSCustomObject]))) {
                $out[[string]$k] = ConvertTo-OrderedCopy -Obj $val
            } elseif ($val -is [System.Array] -or (($val -is [System.Collections.IEnumerable]) -and -not ($val -is [string]))) {
                $sub = New-Object System.Collections.Generic.List[object]
                foreach ($el in (ConvertTo-SafeArray $val)) {
                    if ($null -ne $el -and (($el -is [System.Collections.IDictionary]) -or ($el -is [System.Management.Automation.PSCustomObject]))) {
                        $sub.Add((ConvertTo-OrderedCopy -Obj $el))
                    } else {
                        $sub.Add($el)
                    }
                }
                $out[[string]$k] = $sub.ToArray()
            } else {
                $out[[string]$k] = $val
            }
        }
        return $out
    }
    foreach ($p in $Obj.PSObject.Properties) {
        $val = $p.Value
        if ($null -ne $val -and (($val -is [System.Collections.IDictionary]) -or ($val -is [System.Management.Automation.PSCustomObject]))) {
            $out[[string]$p.Name] = ConvertTo-OrderedCopy -Obj $val
        } elseif ($val -is [System.Array] -or (($val -is [System.Collections.IEnumerable]) -and -not ($val -is [string]))) {
            $sub = New-Object System.Collections.Generic.List[object]
            foreach ($el in (ConvertTo-SafeArray $val)) {
                if ($null -ne $el -and (($el -is [System.Collections.IDictionary]) -or ($el -is [System.Management.Automation.PSCustomObject]))) {
                    $sub.Add((ConvertTo-OrderedCopy -Obj $el))
                } else {
                    $sub.Add($el)
                }
            }
            $out[[string]$p.Name] = $sub.ToArray()
        } else {
            $out[[string]$p.Name] = $val
        }
    }
    return $out
}

function ConvertFrom-JsonSafe {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) {
        return $null
    }
    $trimmed = $Text.Trim()
    try {
        return ($trimmed | ConvertFrom-Json)
    } catch {
        $firstObj = $trimmed.IndexOf('{')
        $firstArr = $trimmed.IndexOf('[')
        $start = -1
        $endChar = ''
        if ($firstObj -ge 0 -and ($firstArr -lt 0 -or $firstObj -lt $firstArr)) {
            $start = $firstObj
            $endChar = '}'
        } elseif ($firstArr -ge 0) {
            $start = $firstArr
            $endChar = ']'
        }
        if ($start -ge 0) {
            $last = $trimmed.LastIndexOf($endChar)
            if ($last -gt $start) {
                $slice = $trimmed.Substring($start, $last - $start + 1)
                try {
                    return ($slice | ConvertFrom-Json)
                } catch {
                    return $null
                }
            }
        }
        return $null
    }
}

function Get-PercentileValue {
    param(
        $Values,
        [double]$Percentile
    )
    $arr = ConvertTo-SafeArray $Values
    if ($arr.Count -eq 0) {
        return 0.0
    }
    $nums = New-Object System.Collections.Generic.List[double]
    foreach ($v in $arr) {
        $nums.Add([double]$v)
    }
    $nums.Sort()
    $sorted = $nums.ToArray()
    $rank = [int][Math]::Ceiling(($Percentile / 100.0) * $sorted.Length)
    $idx = $rank - 1
    if ($idx -lt 0) { $idx = 0 }
    if ($idx -ge $sorted.Length) { $idx = $sorted.Length - 1 }
    return [double]$sorted[$idx]
}

function Format-WinArg {
    param([string]$Arg)
    if ($null -eq $Arg) {
        return '""'
    }
    if ($Arg.Length -eq 0) {
        return '""'
    }
    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    for ($i = 0; $i -lt $Arg.Length; $i++) {
        $ch = $Arg[$i]
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            if ($backslashes -gt 0) {
                [void]$sb.Append(('\' * ($backslashes * 2)))
                $backslashes = 0
            }
            [void]$sb.Append('\"')
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append(('\' * $backslashes))
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append(('\' * ($backslashes * 2)))
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-CliProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [switch]$StreamStderr
    )
    $actualFile = $FilePath
    $actualArgs = New-Object System.Collections.Generic.List[string]
    if ($FilePath -match '(?i)\.ps1$') {
        $hostExe = ''
        try {
            $hostExe = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        } catch {
            $hostExe = ''
        }
        if ([string]::IsNullOrWhiteSpace($hostExe)) {
            $pwshCmd = Get-Command -Name 'pwsh' -ErrorAction SilentlyContinue
            if ($null -ne $pwshCmd) {
                $hostExe = $pwshCmd.Source
            } else {
                $psCmd = Get-Command -Name 'powershell' -ErrorAction SilentlyContinue
                if ($null -ne $psCmd) { $hostExe = $psCmd.Source }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($hostExe)) {
            $actualFile = $hostExe
            $actualArgs.Add('-NoProfile')
            $actualArgs.Add('-ExecutionPolicy')
            $actualArgs.Add('Bypass')
            $actualArgs.Add('-File')
            $actualArgs.Add($FilePath)
        }
    }
    foreach ($a in (ConvertTo-SafeArray $Arguments)) {
        $actualArgs.Add([string]$a)
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $actualFile
    $quotedArgs = New-Object System.Collections.Generic.List[string]
    foreach ($a in $actualArgs.ToArray()) {
        $quotedArgs.Add((Format-WinArg -Arg ([string]$a)))
    }
    $psi.Arguments = ($quotedArgs.ToArray() -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $script:Utf8NoBom
    $psi.StandardErrorEncoding = $script:Utf8NoBom

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()

    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrLines = New-Object System.Collections.Generic.List[string]
    while ($true) {
        $line = $proc.StandardError.ReadLine()
        if ($null -eq $line) {
            break
        }
        $stderrLines.Add($line)
        if ($StreamStderr) {
            Write-Host "  [cli] $line" -ForegroundColor DarkGray
        }
    }
    $stdoutText = $stdoutTask.GetAwaiter().GetResult()
    $proc.WaitForExit()
    $exitCode = [int]$proc.ExitCode
    $proc.Dispose()

    return [PSCustomObject]@{
        ExitCode = $exitCode
        StdOut   = [string]$stdoutText
        StdErr   = ($stderrLines.ToArray() -join "`n")
    }
}

function Join-SubPath {
    param(
        [string]$BasePath,
        [string[]]$Segments
    )
    if ([string]::IsNullOrWhiteSpace($BasePath)) {
        return ''
    }
    $cur = $BasePath
    foreach ($seg in (ConvertTo-SafeArray $Segments)) {
        if ([string]::IsNullOrWhiteSpace([string]$seg)) { continue }
        $cur = Join-Path -Path $cur -ChildPath ([string]$seg)
    }
    return $cur
}

function Normalize-ComparablePath {
    param([string]$PathText)
    if ([string]::IsNullOrWhiteSpace($PathText)) {
        return ''
    }
    $p = $PathText.Trim().Trim('"').Trim("'")
    if (Test-Path -LiteralPath $p) {
        try {
            $p = [System.IO.Path]::GetFullPath((Resolve-Path -LiteralPath $p).Path)
        } catch {
            # keep raw path string
        }
    }
    $p = $p.Replace('\', '/')
    $p = [regex]::Replace($p, '/+', '/')
    $p = [regex]::Replace($p, '^/private(?=/(?:var|tmp)(?:/|$))', '')
    if ($p.Length -gt 1 -and $p.EndsWith('/')) {
        $p = $p.TrimEnd('/')
    }
    return $p.ToLowerInvariant()
}

function Resolve-JustDropCliPath {
    param([string]$ExplicitPath = '')
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) {
            return (Resolve-Path -LiteralPath $ExplicitPath).Path
        }
        throw "指定的程序路径不存在: $ExplicitPath"
    }

    $cwd = (Get-Location).Path
    $candidates = New-Object System.Collections.Generic.List[string]
    # 1) 当前工作目录（支持在解压后的测试包或便携包根目录下直接运行）
    $candidates.Add((Join-SubPath -BasePath $cwd -Segments @('justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $cwd -Segments @('bin', 'justdrop.exe')))
    # 2) 脚本所在包根目录（测试包根目录 .\justdrop.exe、便携包 .\bin\justdrop.exe、仓库 dist/target）
    $candidates.Add((Join-SubPath -BasePath $script:ScriptDir -Segments @('justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $script:RepoRoot -Segments @('justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $script:RepoRoot -Segments @('bin', 'justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $script:RepoRoot -Segments @('dist', 'test-bundle', 'justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $script:RepoRoot -Segments @('dist', 'portable-stage', 'justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $script:RepoRoot -Segments @('dist', 'portable-stage', 'bin', 'justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $script:RepoRoot -Segments @('target', 'release', 'justdrop.exe')))
    $candidates.Add((Join-SubPath -BasePath $script:RepoRoot -Segments @('target', 'debug', 'justdrop.exe')))
    # 3) 已安装目录（$env:ProgramFiles\JustDrop）
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles})) {
        $candidates.Add((Join-SubPath -BasePath ${env:ProgramFiles} -Segments @('JustDrop', 'justdrop.exe')))
        $candidates.Add((Join-SubPath -BasePath ${env:ProgramFiles} -Segments @('JustDrop', 'bin', 'justdrop.exe')))
    }
    $pf86 = [System.Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    if (-not [string]::IsNullOrWhiteSpace($pf86)) {
        $candidates.Add((Join-SubPath -BasePath $pf86 -Segments @('JustDrop', 'justdrop.exe')))
        $candidates.Add((Join-SubPath -BasePath $pf86 -Segments @('JustDrop', 'bin', 'justdrop.exe')))
    }

    foreach ($cand in $candidates.ToArray()) {
        if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $cand).Path
        }
    }

    $cmd = Get-Command -Name 'justdrop.exe' -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }

    throw "未找到必需可执行文件 'justdrop.exe'。请先构建或安装 JustDrop，或通过 -JustDropExe 显式指定路径。"
}

function Get-InstallationBundleContext {
    param([Parameter(Mandatory = $true)][string]$ResolvedCliPath)

    $cliBinDir = Split-Path -Path $ResolvedCliPath -Parent
    $cliDirLeaf = Split-Path -Path $cliBinDir -Leaf
    $parentDir = Split-Path -Path $cliBinDir -Parent
    $parentLeaf = if (-not [string]::IsNullOrWhiteSpace($parentDir)) { Split-Path -Path $parentDir -Leaf } else { '' }

    if (($cliDirLeaf -ieq 'release' -or $cliDirLeaf -ieq 'debug') -and ($parentLeaf -ieq 'target')) {
        $repoBase = Split-Path -Path $parentDir -Parent
        return [PSCustomObject]@{
            Layout     = 'repo_build'
            BundleRoot = $repoBase
            BinDir     = $cliBinDir
        }
    }
    if ($cliDirLeaf -ieq 'bin' -and -not [string]::IsNullOrWhiteSpace($parentDir)) {
        return [PSCustomObject]@{
            Layout     = 'portable_bin'
            BundleRoot = $parentDir
            BinDir     = $cliBinDir
        }
    }
    return [PSCustomObject]@{
        Layout     = 'bundle_root'
        BundleRoot = $cliBinDir
        BinDir     = $cliBinDir
    }
}

function Resolve-BundleComponentPath {
    param(
        [Parameter(Mandatory = $true)]$BundleCtx,
        [string]$ExplicitPath = '',
        [string[]]$CandidatePaths = @(),
        [switch]$Optional
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) {
            return (Resolve-Path -LiteralPath $ExplicitPath).Path
        }
        throw "指定的程序路径不存在: $ExplicitPath"
    }
    foreach ($cand in (ConvertTo-SafeArray $CandidatePaths)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$cand) -and (Test-Path -LiteralPath ([string]$cand) -PathType Leaf)) {
            return (Resolve-Path -LiteralPath ([string]$cand)).Path
        }
    }
    if ($Optional) {
        return ''
    }
    throw "在同一安装根 '$($BundleCtx.BundleRoot)' 下未找到必需组件（防跨目录混用已拒绝从异目录回退）。"
}

function Resolve-AllBundlePaths {
    param(
        [string]$ExplicitCli,
        [string]$ExplicitSvc,
        [string]$ExplicitRestore,
        [string]$ExplicitApp
    )
    $cli = Resolve-JustDropCliPath -ExplicitPath $ExplicitCli
    $ctx = Get-InstallationBundleContext -ResolvedCliPath $cli
    $root = $ctx.BundleRoot
    $bin = $ctx.BinDir

    $svcCandidates = New-Object System.Collections.Generic.List[string]
    $restoreCandidates = New-Object System.Collections.Generic.List[string]
    $appCandidates = New-Object System.Collections.Generic.List[string]
    $oemScriptCandidates = New-Object System.Collections.Generic.List[string]

    if ($ctx.Layout -eq 'repo_build') {
        $svcCandidates.Add((Join-SubPath -BasePath $bin -Segments @('justdrop-service.exe')))
        $restoreCandidates.Add((Join-SubPath -BasePath $bin -Segments @('justdrop-restore-wifi.exe')))

        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('app', 'JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('dist', 'ci-app-publish', 'JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('dist', 'test-bundle', 'app', 'JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('ui', 'JustDrop.App', 'bin', 'x64', 'Release', 'net8.0-windows10.0.22621.0', 'win-x64', 'JustDrop.App.exe')))

        $oemScriptCandidates.Add((Join-SubPath -BasePath $root -Segments @('driver', 'regproxy', 'scripts', 'restore-oem-wifi.ps1')))
    } elseif ($ctx.Layout -eq 'portable_bin') {
        $svcCandidates.Add((Join-SubPath -BasePath $bin -Segments @('justdrop-service.exe')))
        $svcCandidates.Add((Join-SubPath -BasePath $root -Segments @('justdrop-service.exe')))

        $restoreCandidates.Add((Join-SubPath -BasePath $bin -Segments @('justdrop-restore-wifi.exe')))
        $restoreCandidates.Add((Join-SubPath -BasePath $root -Segments @('justdrop-restore-wifi.exe')))

        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('app', 'JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $bin -Segments @('app', 'JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $bin -Segments @('JustDrop.App.exe')))

        $oemScriptCandidates.Add((Join-SubPath -BasePath $root -Segments @('driver', 'regproxy', 'scripts', 'restore-oem-wifi.ps1')))
        $oemScriptCandidates.Add((Join-SubPath -BasePath $bin -Segments @('driver', 'regproxy', 'scripts', 'restore-oem-wifi.ps1')))
    } else {
        $svcCandidates.Add((Join-SubPath -BasePath $root -Segments @('justdrop-service.exe')))
        $svcCandidates.Add((Join-SubPath -BasePath $root -Segments @('bin', 'justdrop-service.exe')))

        $restoreCandidates.Add((Join-SubPath -BasePath $root -Segments @('justdrop-restore-wifi.exe')))
        $restoreCandidates.Add((Join-SubPath -BasePath $root -Segments @('bin', 'justdrop-restore-wifi.exe')))

        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('app', 'JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('JustDrop.App.exe')))
        $appCandidates.Add((Join-SubPath -BasePath $root -Segments @('bin', 'app', 'JustDrop.App.exe')))

        $oemScriptCandidates.Add((Join-SubPath -BasePath $root -Segments @('driver', 'regproxy', 'scripts', 'restore-oem-wifi.ps1')))
        $oemScriptCandidates.Add((Join-SubPath -BasePath $root -Segments @('bin', 'driver', 'regproxy', 'scripts', 'restore-oem-wifi.ps1')))
    }

    $svcPath = Resolve-BundleComponentPath -BundleCtx $ctx -ExplicitPath $ExplicitSvc -CandidatePaths $svcCandidates.ToArray() -Optional
    $restorePath = Resolve-BundleComponentPath -BundleCtx $ctx -ExplicitPath $ExplicitRestore -CandidatePaths $restoreCandidates.ToArray() -Optional
    $appPath = Resolve-BundleComponentPath -BundleCtx $ctx -ExplicitPath $ExplicitApp -CandidatePaths $appCandidates.ToArray() -Optional
    $oemPath = Resolve-BundleComponentPath -BundleCtx $ctx -CandidatePaths $oemScriptCandidates.ToArray() -Optional

    return [PSCustomObject]@{
        Layout          = $ctx.Layout
        BundleRoot      = $ctx.BundleRoot
        BinDir          = $ctx.BinDir
        JustDropExe     = $cli
        ServiceExe      = $svcPath
        RestoreWifiExe  = $restorePath
        AppExe          = $appPath
        OemRestorePs1   = $oemPath
    }
}

function ConvertFrom-CommandLineToExePath {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) {
        return ''
    }
    $trimmed = $CommandLine.Trim()
    if (Test-Path -LiteralPath $trimmed -PathType Leaf) {
        return (Resolve-Path -LiteralPath $trimmed).Path
    }
    if ($trimmed.StartsWith('"')) {
        $endQuote = $trimmed.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            $unquoted = $trimmed.Substring(1, $endQuote - 1).Trim()
            if (Test-Path -LiteralPath $unquoted -PathType Leaf) {
                return (Resolve-Path -LiteralPath $unquoted).Path
            }
            return $unquoted
        }
    }
    if ($trimmed -match '(?i)^(.+?\.exe)(?:\s+.*|$)') {
        $exePart = $Matches[1].Trim()
        if (Test-Path -LiteralPath $exePart -PathType Leaf) {
            return (Resolve-Path -LiteralPath $exePart).Path
        }
        return $exePart
    }
    $firstToken = ($trimmed -split '\s+')[0].Trim()
    if (Test-Path -LiteralPath $firstToken -PathType Leaf) {
        return (Resolve-Path -LiteralPath $firstToken).Path
    }
    return $firstToken
}

function Extract-PureVersion {
    param([string]$RawVersion)
    if ([string]::IsNullOrWhiteSpace($RawVersion)) {
        return ''
    }
    $v = ($RawVersion.Trim() -split "`r?`n")[0].Trim()
    $v = [regex]::Replace($v, '^(?i)justdrop(?:-[a-z0-9_]+)?(?:\.exe)?\s+', '').Trim()
    if ($v -match '\bv?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\b') {
        return $Matches[1]
    }
    if ($v.StartsWith('v') -and $v.Length -gt 1 -and [char]::IsDigit($v[1])) {
        return $v.Substring(1)
    }
    return $v
}

function Test-IsPeStubOnNonWindows {
    param([string]$BinPath)
    if (Test-IsWindowsPlatform) {
        return $false
    }
    if ([string]::IsNullOrWhiteSpace($BinPath) -or -not (Test-Path -LiteralPath $BinPath -PathType Leaf)) {
        return $false
    }
    try {
        $fs = [System.IO.File]::OpenRead($BinPath)
        try {
            if ($fs.Length -lt 2) { return $false }
            $b0 = $fs.ReadByte()
            $b1 = $fs.ReadByte()
            # 'M' (0x4D), 'Z' (0x5A)
            return ($b0 -eq 0x4D -and $b1 -eq 0x5A)
        } finally {
            $fs.Dispose()
        }
    } catch {
        return $false
    }
}

function Get-BinaryVersionInfo {
    param(
        [string]$BinPath,
        [switch]$RunVersionFlag
    )
    if ([string]::IsNullOrWhiteSpace($BinPath) -or -not (Test-Path -LiteralPath $BinPath -PathType Leaf)) {
        return [PSCustomObject]@{
            Raw         = ''
            Pure        = ''
            ExecFailed  = $false
            IsPeStub    = $false
        }
    }
    $execFailed = $false
    $isPeStub = $false
    if ($RunVersionFlag) {
        try {
            $res = Invoke-CliProcess -FilePath $BinPath -Arguments @('--version')
            if ($res.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($res.StdOut)) {
                $rawLine = ($res.StdOut.Trim() -split "`r?`n")[0].Trim()
                return [PSCustomObject]@{
                    Raw        = $rawLine
                    Pure       = (Extract-PureVersion -RawVersion $rawLine)
                    ExecFailed = $false
                    IsPeStub   = $false
                }
            }
            $execFailed = $true
        } catch {
            if (Test-IsPeStubOnNonWindows -BinPath $BinPath) {
                $isPeStub = $true
            } else {
                $execFailed = $true
            }
        }
    }
    try {
        $vi = (Get-Item -LiteralPath $BinPath).VersionInfo
        if (-not [string]::IsNullOrWhiteSpace($vi.ProductVersion)) {
            $pv = $vi.ProductVersion.Trim()
            return [PSCustomObject]@{
                Raw        = $pv
                Pure       = (Extract-PureVersion -RawVersion $pv)
                ExecFailed = $false
                IsPeStub   = $isPeStub
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($vi.FileVersion)) {
            $fv = $vi.FileVersion.Trim()
            return [PSCustomObject]@{
                Raw        = $fv
                Pure       = (Extract-PureVersion -RawVersion $fv)
                ExecFailed = $false
                IsPeStub   = $isPeStub
            }
        }
    } catch {
        # Ignore VersionInfo read errors on non-PE files
    }
    return [PSCustomObject]@{
        Raw        = ''
        Pure       = ''
        ExecFailed = $execFailed
        IsPeStub   = $isPeStub
    }
}

function Get-BinaryVersionString {
    param(
        [string]$BinPath,
        [switch]$RunVersionFlag
    )
    $info = Get-BinaryVersionInfo -BinPath $BinPath -RunVersionFlag:$RunVersionFlag
    return $info.Raw
}

function Get-ActiveRunningServiceInspection {
    param(
        [string]$CliBinPath,
        [string]$CliRawVersion,
        [string]$BundleServiceBinPath,
        $ServiceStatusObj
    )
    $cliPure = Extract-PureVersion -RawVersion $CliRawVersion
    $scmStatus = 'NotInstalled'
    $activeBinPath = ''
    $activeSource = ''
    $fallbackMockVersion = ''

    # 1) Get-Service JustDropService
    if (Test-CommandExists -Name 'Get-Service') {
        try {
            $winSvc = Get-Service -Name 'JustDropService' -ErrorAction SilentlyContinue
            if ($null -ne $winSvc) {
                $scmStatus = [string](Get-JsonProp $winSvc 'Status' 'Unknown')
                $binProp = [string](Get-JsonProp $winSvc 'BinaryPathName' (Get-JsonProp $winSvc 'PathName' ''))
                if (-not [string]::IsNullOrWhiteSpace($binProp)) {
                    $parsed = ConvertFrom-CommandLineToExePath -CommandLine $binProp
                    if (-not [string]::IsNullOrWhiteSpace($parsed)) {
                        $activeBinPath = $parsed
                        $activeSource = 'Get-Service'
                    }
                }
                $mockVer = [string](Get-JsonProp $winSvc 'Version' (Get-JsonProp $winSvc 'FileVersion' ''))
                if (-not [string]::IsNullOrWhiteSpace($mockVer)) {
                    $fallbackMockVersion = $mockVer
                }
            }
        } catch {
            # Ignore when SCM unavailable
        }
    }

    # 2) Win32_Service CIM
    if (Test-CommandExists -Name 'Get-CimInstance') {
        try {
            $cimSvcs = ConvertTo-SafeArray (Get-CimInstance -ClassName Win32_Service -Filter "Name='JustDropService'" -ErrorAction SilentlyContinue)
            if ($cimSvcs.Count -gt 0) {
                $cimSvc = $cimSvcs[0]
                if ($scmStatus -eq 'NotInstalled') {
                    $cimState = [string](Get-JsonProp $cimSvc 'State' '')
                    if (-not [string]::IsNullOrWhiteSpace($cimState)) {
                        $scmStatus = $cimState
                    }
                }
                $cimPathName = [string](Get-JsonProp $cimSvc 'PathName' '')
                if (-not [string]::IsNullOrWhiteSpace($cimPathName)) {
                    $parsedCim = ConvertFrom-CommandLineToExePath -CommandLine $cimPathName
                    if (-not [string]::IsNullOrWhiteSpace($parsedCim)) {
                        $activeBinPath = $parsedCim
                        $activeSource = 'Win32_Service'
                    }
                }
                $cimVer = [string](Get-JsonProp $cimSvc 'Version' '')
                if (-not [string]::IsNullOrWhiteSpace($cimVer) -and [string]::IsNullOrWhiteSpace($fallbackMockVersion)) {
                    $fallbackMockVersion = $cimVer
                }
            }
        } catch {
            # Ignore CIM errors
        }
    }

    # 3) Running justdrop-service process (overrides static SCM registration if foreground/running process path is visible)
    if (Test-CommandExists -Name 'Get-Process') {
        try {
            $svcProcs = ConvertTo-SafeArray (Get-Process -Name 'justdrop-service' -ErrorAction SilentlyContinue)
            foreach ($sp in $svcProcs) {
                $procPath = [string](Get-JsonProp $sp 'Path' '')
                if ([string]::IsNullOrWhiteSpace($procPath)) {
                    try {
                        if ($null -ne $sp.MainModule -and -not [string]::IsNullOrWhiteSpace($sp.MainModule.FileName)) {
                            $procPath = [string]$sp.MainModule.FileName
                        }
                    } catch {
                        $procPath = ''
                    }
                }
                if (-not [string]::IsNullOrWhiteSpace($procPath)) {
                    $activeBinPath = (ConvertFrom-CommandLineToExePath -CommandLine $procPath)
                    $activeSource = 'Get-Process'
                }
                $procVer = [string](Get-JsonProp $sp 'FileVersion' (Get-JsonProp $sp 'ProductVersion' (Get-JsonProp $sp 'Version' '')))
                if (-not [string]::IsNullOrWhiteSpace($procVer)) {
                    $fallbackMockVersion = $procVer
                }
                break
            }
        } catch {
            # Ignore process access errors
        }
    }

    # 4) Win32_Process fallback when process Path was inaccessible via Get-Process
    if ([string]::IsNullOrWhiteSpace($activeBinPath) -and (Test-CommandExists -Name 'Get-CimInstance')) {
        try {
            $wmiProcs = ConvertTo-SafeArray (Get-CimInstance -ClassName Win32_Process -Filter "Name='justdrop-service.exe'" -ErrorAction SilentlyContinue)
            if ($wmiProcs.Count -gt 0) {
                $wp = $wmiProcs[0]
                $exeP = [string](Get-JsonProp $wp 'ExecutablePath' '')
                if ([string]::IsNullOrWhiteSpace($exeP)) {
                    $exeP = ConvertFrom-CommandLineToExePath -CommandLine ([string](Get-JsonProp $wp 'CommandLine' ''))
                }
                if (-not [string]::IsNullOrWhiteSpace($exeP)) {
                    $activeBinPath = $exeP
                    $activeSource = 'Win32_Process'
                }
            }
        } catch {
            # Ignore CIM errors
        }
    }

    $pathMatched = $true
    $versionMatched = $true
    $mismatchReasons = New-Object System.Collections.Generic.List[string]

    # Check cross-directory installation mixing when bundle includes justdrop-service.exe and active service path is known
    if (-not [string]::IsNullOrWhiteSpace($BundleServiceBinPath) -and -not [string]::IsNullOrWhiteSpace($activeBinPath)) {
        $normBundleSvc = Normalize-ComparablePath -PathText $BundleServiceBinPath
        $normActiveSvc = Normalize-ComparablePath -PathText $activeBinPath
        if ($normBundleSvc -ne $normActiveSvc) {
            $pathMatched = $false
            $mismatchReasons.Add("跨安装目录混用: 当前包服务位于 '$BundleServiceBinPath'，但运行中服务指向 '$activeBinPath' ($activeSource)")
        }
    }

    # Determine active service version
    $activeRawVersion = ''
    $activePureVersion = ''
    $svcStatusInner = Get-JsonProp $ServiceStatusObj 'status'
    $jsonReportedVer = [string](Get-JsonProp $ServiceStatusObj 'service_version' (Get-JsonProp $svcStatusInner 'service_version' (Get-JsonProp $ServiceStatusObj 'version' '')))

    if (-not [string]::IsNullOrWhiteSpace($activeBinPath) -and (Test-Path -LiteralPath $activeBinPath -PathType Leaf)) {
        $actVerInfo = Get-BinaryVersionInfo -BinPath $activeBinPath -RunVersionFlag
        $activeRawVersion = $actVerInfo.Raw
        $activePureVersion = $actVerInfo.Pure
        if ($actVerInfo.ExecFailed -and [string]::IsNullOrWhiteSpace($activePureVersion) -and -not [string]::IsNullOrWhiteSpace($cliPure)) {
            $versionMatched = $false
            $mismatchReasons.Add("无法读取活动服务二进制版本 ('$activeBinPath' --version 执行失败)")
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($fallbackMockVersion)) {
        $activeRawVersion = $fallbackMockVersion
        $activePureVersion = Extract-PureVersion -RawVersion $fallbackMockVersion
    }

    if ([string]::IsNullOrWhiteSpace($activePureVersion) -and -not [string]::IsNullOrWhiteSpace($jsonReportedVer)) {
        $activeRawVersion = $jsonReportedVer
        $activePureVersion = Extract-PureVersion -RawVersion $jsonReportedVer
    }

    # Also check bundle's own justdrop-service.exe version against CLI version
    $bundleSvcRawVersion = ''
    $bundleSvcPureVersion = ''
    if (-not [string]::IsNullOrWhiteSpace($BundleServiceBinPath) -and (Test-Path -LiteralPath $BundleServiceBinPath -PathType Leaf)) {
        $bVerInfo = Get-BinaryVersionInfo -BinPath $BundleServiceBinPath -RunVersionFlag
        $bundleSvcRawVersion = $bVerInfo.Raw
        $bundleSvcPureVersion = $bVerInfo.Pure
        if ([string]::IsNullOrWhiteSpace($activePureVersion) -and -not [string]::IsNullOrWhiteSpace($bundleSvcPureVersion)) {
            $activeRawVersion = $bundleSvcRawVersion
            $activePureVersion = $bundleSvcPureVersion
        }
        if ($bVerInfo.ExecFailed -and [string]::IsNullOrWhiteSpace($bundleSvcPureVersion) -and -not [string]::IsNullOrWhiteSpace($cliPure)) {
            $versionMatched = $false
            $mismatchReasons.Add("当前包内 justdrop-service.exe --version 执行失败")
        } elseif (-not [string]::IsNullOrWhiteSpace($cliPure) -and -not [string]::IsNullOrWhiteSpace($bundleSvcPureVersion)) {
            if (-not [string]::Equals($cliPure, $bundleSvcPureVersion, [System.StringComparison]::OrdinalIgnoreCase)) {
                $versionMatched = $false
                $mismatchReasons.Add("CLI 版本 ($cliPure) 与包内服务版本 ($bundleSvcPureVersion) 不一致")
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($cliPure) -and -not [string]::IsNullOrWhiteSpace($activePureVersion)) {
        if (-not [string]::Equals($cliPure, $activePureVersion, [System.StringComparison]::OrdinalIgnoreCase)) {
            $versionMatched = $false
            $msg = "CLI 版本 ($cliPure) 与运行中服务版本 ($activePureVersion) 不一致"
            if ($mismatchReasons -notcontains $msg) {
                $mismatchReasons.Add($msg)
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($cliPure) -and -not [string]::IsNullOrWhiteSpace($jsonReportedVer)) {
        $jsonPure = Extract-PureVersion -RawVersion $jsonReportedVer
        if (-not [string]::IsNullOrWhiteSpace($jsonPure) -and -not [string]::Equals($cliPure, $jsonPure, [System.StringComparison]::OrdinalIgnoreCase)) {
            $versionMatched = $false
            $msg2 = "CLI 版本 ($cliPure) 与服务 RPC 报告版本 ($jsonPure) 不一致"
            if ($mismatchReasons -notcontains $msg2) {
                $mismatchReasons.Add($msg2)
            }
        }
    }

    return [PSCustomObject]@{
        ScmStatus            = $scmStatus
        ActiveServicePath    = $activeBinPath
        ActiveServiceSource  = $activeSource
        CliPureVersion       = $cliPure
        ActiveRawVersion     = $activeRawVersion
        ActivePureVersion    = $activePureVersion
        BundleSvcRawVersion  = $bundleSvcRawVersion
        BundleSvcPureVersion = $bundleSvcPureVersion
        PathMatched          = $pathMatched
        VersionMatched       = $versionMatched
        MismatchReasons      = $mismatchReasons.ToArray()
    }
}

# ============================================================================
# 隐私脱敏器（与 crates/justdrop-diag/src/redact.rs 占位标签语义对齐）
# ============================================================================

$script:RedactMaps = @{
    HOST = @{}
    USER = @{}
    PEER = @{}
    SSID = @{}
    IP   = @{}
    MAC  = @{}
    FILE = @{}
}
$script:LiteralRedactPairs = New-Object System.Collections.Generic.List[psobject]
$script:SeededUsernames = New-Object System.Collections.Generic.List[string]
$script:SeededHostnames = New-Object System.Collections.Generic.List[string]
$script:SeededPeers = New-Object System.Collections.Generic.List[string]

$script:CommonSkipWords = @(
    'id', 'pc', 'os', 'ip', 'ok', 'no', 'on', 'yes', 'off', 'mac', 'usb', 'ble',
    'win', 'dev', 'pro', 'user', 'host', 'file', 'peer', 'ssid', 'tier', 'wifi',
    'wi-fi', 'home', 'ready', 'windows', 'justdrop', 'admin', 'system', 'default',
    'pass', 'fail', 'skip', 'partial', 'manual', 'automated', 'untested'
)

function Register-RedactSecret {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('HOST', 'USER', 'PEER', 'SSID', 'IP', 'MAC', 'FILE')][string]$Kind,
        [string]$RawValue
    )
    if ([string]::IsNullOrWhiteSpace($RawValue)) {
        return ''
    }
    $trimmed = $RawValue.Trim()
    if ($trimmed.Length -lt 2) {
        return $trimmed
    }
    if ($trimmed -match '^\[(?:HOST|USER|PEER|SSID|IP|MAC|FILE)-\d+\]$') {
        return $trimmed
    }

    $baseIp = ''
    $norm = $trimmed.ToLowerInvariant()
    if ($Kind -eq 'MAC') {
        $norm = $norm.Replace('-', ':')
    } elseif ($Kind -eq 'IP') {
        $pct = $norm.IndexOf('%')
        if ($pct -gt 0) {
            $baseIp = $trimmed.Substring(0, $pct)
            $norm = $norm.Substring(0, $pct)
        }
    }

    $map = $script:RedactMaps[$Kind]
    if (-not $map.ContainsKey($norm)) {
        $idx = $map.Count + 1
        $map[$norm] = "[$Kind-$idx]"
    }
    $token = $map[$norm]

    $already = $false
    foreach ($entry in $script:LiteralRedactPairs.ToArray()) {
        if ($entry.Raw -eq $trimmed) {
            $already = $true
            break
        }
    }
    if (-not $already) {
        $script:LiteralRedactPairs.Add([PSCustomObject]@{
            Raw   = $trimmed
            Token = $token
            Kind  = $Kind
        })
    }
    if ($Kind -eq 'USER' -and $norm.Length -ge 3 -and ($script:CommonSkipWords -notcontains $norm)) {
        if ($script:SeededUsernames -notcontains $norm) {
            $script:SeededUsernames.Add($norm)
        }
    }
    if ($Kind -eq 'HOST' -and $norm.Length -ge 3 -and ($script:CommonSkipWords -notcontains $norm)) {
        if ($script:SeededHostnames -notcontains $norm) {
            $script:SeededHostnames.Add($norm)
        }
    }
    if ($Kind -eq 'PEER' -and $norm.Length -ge 3 -and ($script:CommonSkipWords -notcontains $norm)) {
        if ($script:SeededPeers -notcontains $norm) {
            $script:SeededPeers.Add($norm)
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($baseIp) -and $baseIp.Length -ge 4) {
        $hasBase = $false
        foreach ($entry in $script:LiteralRedactPairs.ToArray()) {
            if ($entry.Raw -eq $baseIp) {
                $hasBase = $true
                break
            }
        }
        if (-not $hasBase) {
            $script:LiteralRedactPairs.Add([PSCustomObject]@{
                Raw   = $baseIp
                Token = $token
                Kind  = $Kind
            })
        }
    }
    return $token
}

function Initialize-RedactSeed {
    if (-not [string]::IsNullOrWhiteSpace($env:COMPUTERNAME)) {
        [void](Register-RedactSecret -Kind 'HOST' -RawValue $env:COMPUTERNAME)
    }
    try {
        $mach = [System.Environment]::MachineName
        if (-not [string]::IsNullOrWhiteSpace($mach)) {
            [void](Register-RedactSecret -Kind 'HOST' -RawValue $mach)
        }
    } catch {
        # Ignore
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
        [void](Register-RedactSecret -Kind 'USER' -RawValue $env:USERNAME)
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USER)) {
        [void](Register-RedactSecret -Kind 'USER' -RawValue $env:USER)
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $leaf = Split-Path -Path $env:USERPROFILE -Leaf
        if (-not [string]::IsNullOrWhiteSpace($leaf)) {
            [void](Register-RedactSecret -Kind 'USER' -RawValue $leaf)
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:HOME)) {
        $homeLeaf = Split-Path -Path $env:HOME -Leaf
        if (-not [string]::IsNullOrWhiteSpace($homeLeaf)) {
            [void](Register-RedactSecret -Kind 'USER' -RawValue $homeLeaf)
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($Peer)) {
        if ($Peer -match '(?i)fe80:') {
            [void](Register-RedactSecret -Kind 'IP' -RawValue $Peer)
        } else {
            [void](Register-RedactSecret -Kind 'PEER' -RawValue $Peer)
        }
    }
}

function Seed-RedactFromDiagObject {
    param($DiagObj)
    if ($null -eq $DiagObj) { return }
    $hostObj = Get-JsonProp $DiagObj 'host'
    if ($null -ne $hostObj) {
        [void](Register-RedactSecret -Kind 'HOST' -RawValue ([string](Get-JsonProp $hostObj 'hostname' '')))
        [void](Register-RedactSecret -Kind 'USER' -RawValue ([string](Get-JsonProp $hostObj 'username' '')))
        foreach ($p in (ConvertTo-SafeArray (Get-JsonProp $hostObj 'known_peers'))) {
            [void](Register-RedactSecret -Kind 'PEER' -RawValue ([string]$p))
        }
        foreach ($s in (ConvertTo-SafeArray (Get-JsonProp $hostObj 'recent_ssids'))) {
            [void](Register-RedactSecret -Kind 'SSID' -RawValue ([string]$s))
        }
        foreach ($f in (ConvertTo-SafeArray (Get-JsonProp $hostObj 'recent_files'))) {
            [void](Register-RedactSecret -Kind 'FILE' -RawValue ([string]$f))
        }
    }
    foreach ($ad in (ConvertTo-SafeArray (Get-JsonProp $DiagObj 'adapters'))) {
        [void](Register-RedactSecret -Kind 'MAC' -RawValue ([string](Get-JsonProp $ad 'mac_address' '')))
        [void](Register-RedactSecret -Kind 'SSID' -RawValue ([string](Get-JsonProp $ad 'connected_ssid' '')))
        foreach ($ip4 in (ConvertTo-SafeArray (Get-JsonProp $ad 'ipv4_addresses'))) {
            [void](Register-RedactSecret -Kind 'IP' -RawValue ([string]$ip4))
        }
        foreach ($ip6 in (ConvertTo-SafeArray (Get-JsonProp $ad 'ipv6_addresses'))) {
            [void](Register-RedactSecret -Kind 'IP' -RawValue ([string]$ip6))
        }
    }
}

function Seed-RedactFromPeers {
    param($PeersObj)
    foreach ($p in (ConvertTo-SafeArray $PeersObj)) {
        [void](Register-RedactSecret -Kind 'PEER' -RawValue ([string](Get-JsonProp $p 'computer_name' '')))
        [void](Register-RedactSecret -Kind 'PEER' -RawValue ([string](Get-JsonProp $p 'peer_id' '')))
        [void](Register-RedactSecret -Kind 'IP' -RawValue ([string](Get-JsonProp $p 'address' '')))
    }
}

function Invoke-RedactText {
    param([string]$InputText)
    if ([string]::IsNullOrEmpty($InputText)) {
        return $InputText
    }
    $text = $InputText

    # 1. Replace Windows & Unix user profile directory segments first (both raw and JSON-escaped slashes)
    $text = [regex]::Replace(
        $text,
        '(?i)([A-Za-z]:(?:\\+|/+)Users(?:\\+|/+))(?!\[(?:USER|HOST|PEER|SSID|IP|MAC|FILE)-\d+\])([^\\/"''\r\n\s,;\)\]\}>:\|\*\?<>\[`]+)',
        {
            param($m)
            $seg = $m.Groups[2].Value
            if ($seg -match '^\[USER-\d+\]$') { return $m.Value }
            $tok = Register-RedactSecret -Kind 'USER' -RawValue $seg
            return ($m.Groups[1].Value + $tok)
        }
    )
    $text = [regex]::Replace(
        $text,
        '(?<![A-Za-z0-9_])(/(?:Users|home)/+)(?!\[(?:USER|HOST|PEER|SSID|IP|MAC|FILE)-\d+\])([^\\/"''\r\n\s,;\)\]\}>:\|\*\?<>\[`]+)',
        {
            param($m)
            $seg = $m.Groups[2].Value
            if ($seg -match '^\[USER-\d+\]$') { return $m.Value }
            $tok = Register-RedactSecret -Kind 'USER' -RawValue $seg
            return ($m.Groups[1].Value + $tok)
        }
    )

    # 2. Replace registered literal secrets sorted by descending length
    $pairsSnapshot = $script:LiteralRedactPairs.ToArray()
    $orderedPairs = ConvertTo-SafeArray ($pairsSnapshot | Sort-Object { $_.Raw.Length } -Descending)
    foreach ($item in $orderedPairs) {
        $raw = [string]$item.Raw
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $esc = [regex]::Escape($raw)
        if ($item.Kind -eq 'USER' -or $item.Kind -eq 'HOST') {
            if ($raw.Length -lt 3 -or ($script:CommonSkipWords -contains $raw.ToLowerInvariant())) {
                continue
            }
            $text = [regex]::Replace($text, "(?<![A-Za-z0-9_])$esc(?![A-Za-z0-9_])", $item.Token, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        } else {
            $text = [regex]::Replace($text, $esc, $item.Token, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        }
    }

    # 3. Replace USB serial fields
    $text = [regex]::Replace(
        $text,
        '(?i)("serial"\s*:\s*")([^"]+)(")',
        {
            param($m)
            $tok = Register-RedactSecret -Kind 'HOST' -RawValue $m.Groups[2].Value
            return ($m.Groups[1].Value + $tok + $m.Groups[3].Value)
        }
    )

    # 4. Replace MAC addresses
    $text = [regex]::Replace(
        $text,
        '(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])',
        {
            param($m)
            return (Register-RedactSecret -Kind 'MAC' -RawValue $m.Value)
        }
    )

    # 5. Replace link-local IPv6 addresses ([fe80::...%zone]:port or fe80::...)
    $text = [regex]::Replace(
        $text,
        '(?i)\[?(fe80:(?:[0-9a-f:]*[0-9a-f])(?:%[0-9a-z._-]+)?)\]?(?::(\d{1,5}))?',
        {
            param($m)
            if ($m.Value -ieq 'fe80::/64') {
                return $m.Value
            }
            $tok = Register-RedactSecret -Kind 'IP' -RawValue $m.Groups[1].Value
            if ($m.Groups[2].Success) {
                return "$tok`:$($m.Groups[2].Value)"
            }
            return $tok
        }
    )

    # 6. Replace private IPv4 addresses (excluding Windows OS build numbers 10.0.<4-5 digits>)
    $text = [regex]::Replace(
        $text,
        '(?<![\d.])(?:192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|10\.(?!0\.\d{4,5}(?:[^\d]|$))\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])',
        {
            param($m)
            return (Register-RedactSecret -Kind 'IP' -RawValue $m.Value)
        }
    )

    return $text
}

function Write-RedactedTextFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content,
        [switch]$SkipRedaction
    )
    $parent = Split-Path -Path $Path -Parent
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $finalText = if ($SkipRedaction) { $Content } else { Invoke-RedactText -InputText $Content }
    [System.IO.File]::WriteAllText($Path, $finalText, $script:Utf8NoBom)
}

function Write-RedactedJsonFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)]$Data
    )
    $json = $Data | ConvertTo-Json -Depth 14
    Write-RedactedTextFile -Path $Path -Content $json
}

function Test-SummaryRedaction {
    param([string[]]$FilePaths)
    foreach ($fp in (ConvertTo-SafeArray $FilePaths)) {
        if (-not (Test-Path -LiteralPath ([string]$fp) -PathType Leaf)) { continue }
        $raw = [System.IO.File]::ReadAllText([string]$fp, $script:Utf8NoBom)
        $sanitized = [regex]::Replace($raw.ToLowerInvariant(), '\[(?:host|user|peer|ssid|ip|mac|file)-\d+\]', '<>')
        if ($sanitized -match 'fe80:(?!:/64)(?:[0-9a-f:]*[0-9a-f])') {
            return $false
        }
        if ($sanitized -match '(?<![0-9a-f:-])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:-])') {
            return $false
        }
        if ($sanitized -match '[a-z]:(?:\\+|/+)users(?:\\+|/+)[a-z0-9._-]+') {
            return $false
        }
        foreach ($u in $script:SeededUsernames.ToArray()) {
            $esc = [regex]::Escape($u)
            if ($sanitized -match "(?<![a-z0-9_])$esc(?![a-z0-9_])") {
                return $false
            }
        }
        foreach ($h in $script:SeededHostnames.ToArray()) {
            $esc = [regex]::Escape($h)
            if ($sanitized -match "(?<![a-z0-9_])$esc(?![a-z0-9_])") {
                return $false
            }
        }
        foreach ($p in $script:SeededPeers.ToArray()) {
            $esc = [regex]::Escape($p)
            if ($sanitized -match $esc) {
                return $false
            }
        }
    }
    return $true
}

# ============================================================================
# 独立手工核验项（manual_checks）模板、解析与离线更新
# ============================================================================

$script:ValidManualCheckStatuses = @('UNTESTED', 'PASS', 'PARTIAL', 'FAIL', 'NOT_APPLICABLE')
$script:ManualCheckKeysOrder = @(
    'apple_to_windows_receive',
    'dpi_multi_monitor',
    'multi_user_isolation',
    'manual_recovery_drill',
    'contacts_only_identity',
    'tier1_usb_matrix'
)

function Normalize-ManualCheckStatus {
    param(
        [string]$RawStatus,
        [string]$FieldName
    )
    if ([string]::IsNullOrWhiteSpace($RawStatus)) {
        return ''
    }
    $norm = $RawStatus.Trim().ToUpperInvariant().Replace('-', '_').Replace(' ', '_')
    if ($script:ValidManualCheckStatuses -notcontains $norm) {
        throw "非法的手工核验状态 '$RawStatus' ($FieldName)。允许值: $($script:ValidManualCheckStatuses -join ', ')"
    }
    return $norm
}

function New-DefaultManualChecks {
    param([string]$EffectiveMode = 'pcie')
    $isUsbMode = ($EffectiveMode -eq 'usb')
    $defaultUsbStatus = if ($isUsbMode) { 'UNTESTED' } else { 'NOT_APPLICABLE' }
    return [ordered]@{
        apple_to_windows_receive = [ordered]@{
            title          = 'Apple -> Windows 接收完整性 (SHA-256 / 多图 / Live Photo / MotW)'
            execution_kind = 'manual'
            blocking_beta  = $true
            status         = 'UNTESTED'
            evidence       = ''
            updated_at_utc = $null
        }
        dpi_multi_monitor        = [ordered]@{
            title          = '100% / 150%+ 多显示器 DPI 拖动与托盘浮层'
            execution_kind = 'manual'
            blocking_beta  = $true
            status         = 'UNTESTED'
            evidence       = ''
            updated_at_utc = $null
        }
        multi_user_isolation     = [ordered]@{
            title          = '第二 Windows 账户 Named Pipe / 接收目录会话隔离'
            execution_kind = 'manual'
            blocking_beta  = $true
            status         = 'UNTESTED'
            evidence       = ''
            updated_at_utc = $null
        }
        manual_recovery_drill    = [ordered]@{
            title          = '手动 / 中断恢复 Windows 原厂 Wi-Fi 演练'
            execution_kind = 'manual'
            blocking_beta  = $true
            status         = 'UNTESTED'
            evidence       = ''
            updated_at_utc = $null
        }
        contacts_only_identity   = [ordered]@{
            title          = 'Apple ID 仅限联系人 / 自有设备自动接收'
            execution_kind = 'manual'
            blocking_beta  = $false
            status         = 'UNTESTED'
            evidence       = ''
            updated_at_utc = $null
        }
        tier1_usb_matrix         = [ordered]@{
            title          = 'Tier 1 USB 独立网卡实机收发矩阵'
            execution_kind = 'manual'
            blocking_beta  = [bool]$isUsbMode
            status         = $defaultUsbStatus
            evidence       = ''
            updated_at_utc = $null
        }
    }
}

function Read-ManualChecksJsonOverrides {
    param([string]$JsonFilePath)
    if ([string]::IsNullOrWhiteSpace($JsonFilePath)) {
        return $null
    }
    if (-not (Test-Path -LiteralPath $JsonFilePath -PathType Leaf)) {
        throw "指定的 -ManualChecksJson 文件不存在: $JsonFilePath"
    }
    $rawText = [System.IO.File]::ReadAllText($JsonFilePath, $script:Utf8NoBom)
    $parsed = ConvertFrom-JsonSafe -Text $rawText
    if ($null -eq $parsed) {
        throw "-ManualChecksJson 文件不是有效的 JSON: $JsonFilePath"
    }
    $rootObj = $parsed
    if (Test-HasNonNullProp -Obj $parsed -Name 'manual_checks') {
        $rootObj = Get-JsonProp -Obj $parsed -Name 'manual_checks'
    }
    $overrides = [ordered]@{}
    $props = New-Object System.Collections.Generic.List[string]
    if ($rootObj -is [System.Collections.IDictionary]) {
        foreach ($k in $rootObj.Keys) { $props.Add([string]$k) }
    } else {
        foreach ($p in $rootObj.PSObject.Properties) { $props.Add([string]$p.Name) }
    }
    foreach ($key in $props.ToArray()) {
        if ($script:ManualCheckKeysOrder -notcontains $key) {
            throw "-ManualChecksJson 包含未知的手工核验项键 '$key'。支持键: $($script:ManualCheckKeysOrder -join ', ')"
        }
        $entryVal = Get-JsonProp -Obj $rootObj -Name $key
        if ($null -eq $entryVal) { continue }
        if ($entryVal -is [string]) {
            $normSt = Normalize-ManualCheckStatus -RawStatus $entryVal -FieldName "ManualChecksJson.$key"
            $overrides[$key] = [ordered]@{
                has_status     = (-not [string]::IsNullOrWhiteSpace($normSt))
                status         = $normSt
                has_evidence   = $false
                evidence       = ''
                updated_at_utc = $null
            }
        } else {
            $hasSt = Test-HasNonNullProp -Obj $entryVal -Name 'status'
            $stVal = if ($hasSt) {
                Normalize-ManualCheckStatus -RawStatus ([string](Get-JsonProp $entryVal 'status' '')) -FieldName "ManualChecksJson.$key.status"
            } else { '' }
            $hasEv = (Test-HasNonNullProp -Obj $entryVal -Name 'evidence') -or (Test-HasNonNullProp -Obj $entryVal -Name 'note')
            $evVal = if (Test-HasNonNullProp -Obj $entryVal -Name 'evidence') {
                [string](Get-JsonProp $entryVal 'evidence' '')
            } elseif (Test-HasNonNullProp -Obj $entryVal -Name 'note') {
                [string](Get-JsonProp $entryVal 'note' '')
            } else { '' }
            $updVal = Get-JsonProp $entryVal 'updated_at_utc' $null
            $overrides[$key] = [ordered]@{
                has_status     = (-not [string]::IsNullOrWhiteSpace($stVal))
                status         = $stVal
                has_evidence   = $hasEv
                evidence       = $evVal
                updated_at_utc = $updVal
            }
        }
    }
    return $overrides
}

function Apply-ManualCheckOverrides {
    param(
        [Parameter(Mandatory = $true)]$ManualChecks,
        $ExistingManualChecks = $null,
        $JsonOverrides = $null,
        [Parameter(Mandatory = $true)]$CliOverrides
    )
    $nowUtc = (Get-Date).ToUniversalTime().ToString('o')

    # 1) Preserve existing manual_checks when updating an existing report
    if ($null -ne $ExistingManualChecks) {
        foreach ($key in $script:ManualCheckKeysOrder) {
            if (Test-HasNonNullProp -Obj $ExistingManualChecks -Name $key) {
                $prev = Get-JsonProp -Obj $ExistingManualChecks -Name $key
                $prevSt = [string](Get-JsonProp $prev 'status' '')
                if (-not [string]::IsNullOrWhiteSpace($prevSt)) {
                    $normPrev = Normalize-ManualCheckStatus -RawStatus $prevSt -FieldName "existing.manual_checks.$key"
                    if ($key -ne 'tier1_usb_matrix' -or -not ($ManualChecks[$key]['blocking_beta'] -and $normPrev -eq 'NOT_APPLICABLE')) {
                        $ManualChecks[$key]['status'] = $normPrev
                    }
                }
                if (Test-HasNonNullProp -Obj $prev -Name 'evidence') {
                    $ManualChecks[$key]['evidence'] = [string](Get-JsonProp $prev 'evidence' '')
                }
                if (Test-HasNonNullProp -Obj $prev -Name 'updated_at_utc') {
                    $ManualChecks[$key]['updated_at_utc'] = [string](Get-JsonProp $prev 'updated_at_utc' '')
                }
            }
        }
    }

    # 2) Overlay -ManualChecksJson
    if ($null -ne $JsonOverrides) {
        foreach ($key in $JsonOverrides.Keys) {
            $ov = $JsonOverrides[$key]
            $touched = $false
            if ([bool]$ov['has_status']) {
                $ManualChecks[$key]['status'] = $ov['status']
                $touched = $true
            }
            if ([bool]$ov['has_evidence']) {
                $ManualChecks[$key]['evidence'] = [string]$ov['evidence']
                $touched = $true
            }
            if ($null -ne $ov['updated_at_utc'] -and -not [string]::IsNullOrWhiteSpace([string]$ov['updated_at_utc'])) {
                $ManualChecks[$key]['updated_at_utc'] = [string]$ov['updated_at_utc']
            } elseif ($touched) {
                $ManualChecks[$key]['updated_at_utc'] = $nowUtc
            }
        }
    }

    # 3) Overlay explicit CLI parameters
    foreach ($key in $CliOverrides.Keys) {
        $co = $CliOverrides[$key]
        $st = [string]$co['status']
        $nt = [string]$co['note']
        $hasNt = [bool]$co['has_note']
        $touched = $false
        if (-not [string]::IsNullOrWhiteSpace($st)) {
            $ManualChecks[$key]['status'] = $st
            $touched = $true
        }
        if ($hasNt) {
            $ManualChecks[$key]['evidence'] = $nt
            $touched = $true
        }
        if ($touched) {
            $ManualChecks[$key]['updated_at_utc'] = $nowUtc
        }
    }

    # 4) Redact all evidence strings
    foreach ($key in $script:ManualCheckKeysOrder) {
        $ev = [string]$ManualChecks[$key]['evidence']
        if (-not [string]::IsNullOrEmpty($ev)) {
            $ManualChecks[$key]['evidence'] = Invoke-RedactText -InputText $ev
        }
    }
}

# ============================================================================
# 实时 PnP 驱动绑定、原厂网卡、防火墙与全部崩溃标记核验
# ============================================================================

function Get-CustomServiceDataDirs {
    param([string]$LogPathHint = '')
    $dirs = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) {
        $pdJd = Join-SubPath -BasePath $env:ProgramData -Segments @('JustDrop')
        if (-not [string]::IsNullOrWhiteSpace($pdJd)) {
            $dirs.Add($pdJd)
        }
    }
    foreach ($hint in @($LogPathHint, $script:ResolvedLogPath, $LogPath)) {
        if ([string]::IsNullOrWhiteSpace([string]$hint)) { continue }
        $h = [string]$hint
        $candDir = ''
        if (Test-Path -LiteralPath $h -PathType Container) {
            $candDir = $h
        } else {
            $candDir = Split-Path -Path $h -Parent
        }
        if (-not [string]::IsNullOrWhiteSpace($candDir)) {
            $leaf = Split-Path -Path $candDir -Leaf
            if ($leaf -ieq 'logs') {
                $parentOfLogs = Split-Path -Path $candDir -Parent
                if (-not [string]::IsNullOrWhiteSpace($parentOfLogs) -and ($dirs -notcontains $parentOfLogs)) {
                    $dirs.Add($parentOfLogs)
                }
            }
            if ($dirs -notcontains $candDir) {
                $dirs.Add($candDir)
            }
        }
    }
    return , $dirs.ToArray()
}

function Get-PnpPropertyDataSafe {
    param(
        [Parameter(Mandatory = $true)][string]$InstanceId,
        [Parameter(Mandatory = $true)][string]$KeyName
    )
    if (-not (Test-CommandExists -Name 'Get-PnpDeviceProperty')) {
        return $null
    }
    try {
        $prop = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $KeyName -ErrorAction SilentlyContinue
        if ($null -ne $prop -and (Test-HasNonNullProp -Obj $prop -Name 'Data')) {
            return (Get-JsonProp -Obj $prop -Name 'Data')
        }
    } catch {
        return $null
    }
    return $null
}

function Get-LiveWifiAndRegProxyState {
    param([string]$LogPathHint = '')

    $pciEntries = New-Object System.Collections.Generic.List[psobject]
    $regProxyBound = New-Object System.Collections.Generic.List[psobject]
    $pnpAvailable = Test-CommandExists -Name 'Get-PnpDevice'
    $netAdapterAvailable = Test-CommandExists -Name 'Get-NetAdapter'
    $firewallCmdAvailable = Test-CommandExists -Name 'Get-NetFirewallRule'

    if ($pnpAvailable) {
        try {
            $rawPnp = ConvertTo-SafeArray (Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue)
            foreach ($dev in $rawPnp) {
                $instId = [string](Get-JsonProp $dev 'InstanceId' '')
                if ($instId -notlike 'PCI\*') { continue }
                $pnpClass = [string](Get-JsonProp $dev 'Class' '')
                $provider = [string](Get-JsonProp $dev 'DriverProvider' '')
                if ([string]::IsNullOrWhiteSpace($provider)) {
                    $provider = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverProvider')
                }
                $driverDesc = [string](Get-JsonProp $dev 'DriverDesc' '')
                if ([string]::IsNullOrWhiteSpace($driverDesc)) {
                    $driverDesc = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverDesc')
                }
                $infPath = [string](Get-JsonProp $dev 'DriverInfPath' '')
                if ([string]::IsNullOrWhiteSpace($infPath)) {
                    $infPath = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverInfPath')
                }
                $drvVersion = [string](Get-JsonProp $dev 'DriverVersion' '')
                if ([string]::IsNullOrWhiteSpace($drvVersion)) {
                    $drvVersion = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverVersion')
                }
                $friendly = [string](Get-JsonProp $dev 'FriendlyName' '')
                $hwIdsRaw = Get-JsonProp $dev 'HardwareIds' $null
                if ($null -eq $hwIdsRaw) {
                    $hwIdsRaw = Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_HardwareIds'
                }
                $hwIdsList = New-Object System.Collections.Generic.List[string]
                foreach ($hid in (ConvertTo-SafeArray $hwIdsRaw)) {
                    $hwIdsList.Add([string]$hid)
                }

                $isRegProxy = ($provider -eq 'JustDrop Project') -or
                    ($friendly -like 'JustDrop PCIe RegProxy*') -or
                    ($driverDesc -like 'JustDrop PCIe RegProxy*')

                $isWireless = ($pnpClass -eq 'Net' -and ($friendly -match 'Wi-?Fi|Wireless|WLAN|无线|802\.11|RTL88|RTL89|AX2|BE2|MT79|RZ6' -or $driverDesc -match 'Wi-?Fi|Wireless|WLAN|802\.11'))
                $isKnownRealtekPci = ($instId -match '(?i)VEN_10EC&DEV_(C852|B852|8922|8821)')

                if (-not ($isRegProxy -or $isWireless -or $isKnownRealtekPci)) {
                    continue
                }

                $entry = [PSCustomObject]@{
                    InstanceId      = $instId
                    Class           = $pnpClass
                    Status          = [string](Get-JsonProp $dev 'Status' '')
                    FriendlyName    = $friendly
                    DriverDesc      = $driverDesc
                    DriverProvider  = $provider
                    DriverVersion   = $drvVersion
                    DriverInfPath   = $infPath
                    HardwareIds     = $hwIdsList.ToArray()
                    IsRegProxyBound = $isRegProxy
                }
                $pciEntries.Add($entry)
                if ($isRegProxy) {
                    $regProxyBound.Add($entry)
                }
            }
        } catch {
            # Ignore PnP enumeration failure
        }
    }

    $netAdapterList = New-Object System.Collections.Generic.List[psobject]
    if ($netAdapterAvailable) {
        try {
            $rawAdapters = ConvertTo-SafeArray (Get-NetAdapter -ErrorAction SilentlyContinue)
            foreach ($na in $rawAdapters) {
                $naName = [string](Get-JsonProp $na 'Name' '')
                $naDesc = [string](Get-JsonProp $na 'InterfaceDescription' '')
                $naPhys = [string](Get-JsonProp $na 'PhysicalMediaType' '')
                $naMedia = [string](Get-JsonProp $na 'MediaType' '')
                if ($naName -eq 'awdl0') { continue }
                if ($naDesc -match 'Virtual|Loopback|Wintun|Hyper-V|Bluetooth|TAP|Tailscale|WireGuard|Ethernet|GbE|Gigabit') { continue }
                $looksWifi = ($naPhys -eq 'Native 802.11') -or
                    ($naMedia -eq 'Native 802.11') -or
                    ($naDesc -match 'Wi-?Fi|Wireless|WLAN|无线|802\.11|8852|8922|8821') -or
                    ($naName -match 'Wi-?Fi|WLAN|无线')
                if (-not $looksWifi) { continue }
                $netAdapterList.Add([PSCustomObject]@{
                    Name                 = $naName
                    InterfaceDescription = $naDesc
                    Status               = [string](Get-JsonProp $na 'Status' '')
                    MediaType            = $naMedia
                    LinkSpeed            = [string](Get-JsonProp $na 'LinkSpeed' '')
                })
            }
        } catch {
            # Ignore NetAdapter errors
        }
    }

    $fwRuleList = New-Object System.Collections.Generic.List[string]
    if ($firewallCmdAvailable) {
        $queriedGroup = $false
        try {
            $groupRules = ConvertTo-SafeArray (Get-NetFirewallRule -Group 'JustDrop AWDL' -ErrorAction SilentlyContinue)
            $queriedGroup = $true
            foreach ($r in $groupRules) {
                $grp = [string](Get-JsonProp $r 'Group' 'JustDrop AWDL')
                $disp = [string](Get-JsonProp $r 'DisplayName' (Get-JsonProp $r 'Name' 'JustDrop AWDL Rule'))
                if ($grp -eq 'JustDrop AWDL' -or $disp -match '(?i)JustDrop|awdl0') {
                    $fwRuleList.Add($disp)
                }
            }
        } catch {
            $queriedGroup = $false
        }
        if (-not $queriedGroup) {
            try {
                $allRules = ConvertTo-SafeArray (Get-NetFirewallRule -ErrorAction SilentlyContinue)
                foreach ($r in $allRules) {
                    $grp = [string](Get-JsonProp $r 'Group' '')
                    $disp = [string](Get-JsonProp $r 'DisplayName' (Get-JsonProp $r 'Name' ''))
                    if ($grp -eq 'JustDrop AWDL' -or $disp -match '(?i)^JustDrop.*awdl0') {
                        $fwRuleList.Add($disp)
                    }
                }
            } catch {
                # Ignore firewall query errors
            }
        }
    }

    $dataDirs = Get-CustomServiceDataDirs -LogPathHint $LogPathHint
    $foundMarkers = New-Object System.Collections.Generic.List[string]
    $foundRollbacks = New-Object System.Collections.Generic.List[string]
    $dirtyRollbacks = New-Object System.Collections.Generic.List[string]
    $primaryMarkerPath = ''
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) {
        $primaryMarkerPath = Join-SubPath -BasePath $env:ProgramData -Segments @('JustDrop', 'radio_takeover.marker.json')
    }

    foreach ($d in $dataDirs) {
        if ([string]::IsNullOrWhiteSpace($d)) { continue }
        $mp = Join-SubPath -BasePath $d -Segments @('radio_takeover.marker.json')
        if ([string]::IsNullOrWhiteSpace($primaryMarkerPath)) {
            $primaryMarkerPath = $mp
        }
        if (-not [string]::IsNullOrWhiteSpace($mp) -and (Test-Path -LiteralPath $mp -PathType Leaf)) {
            if ($foundMarkers -notcontains $mp) {
                $foundMarkers.Add($mp)
            }
        }
        $rp = Join-SubPath -BasePath $d -Segments @('regproxy-rollback.json')
        if (-not [string]::IsNullOrWhiteSpace($rp) -and (Test-Path -LiteralPath $rp -PathType Leaf)) {
            if ($foundRollbacks -notcontains $rp) {
                $foundRollbacks.Add($rp)
            }
            $isCurrentlyBound = $true
            try {
                $rbObj = ConvertFrom-JsonSafe -Text ([System.IO.File]::ReadAllText($rp, $script:Utf8NoBom))
                if ($null -ne $rbObj -and (Test-HasNonNullProp -Obj $rbObj -Name 'currentlyBound')) {
                    $isCurrentlyBound = [bool](Get-JsonProp $rbObj 'currentlyBound' $true)
                }
            } catch {
                $isCurrentlyBound = $true
            }
            if ($isCurrentlyBound -and ($dirtyRollbacks -notcontains $rp)) {
                $dirtyRollbacks.Add($rp)
            }
        }
    }

    $pciArr = $pciEntries.ToArray()
    $regArr = $regProxyBound.ToArray()
    $netArr = $netAdapterList.ToArray()
    $fwArr = $fwRuleList.ToArray()
    $markerArr = $foundMarkers.ToArray()
    $rollbackArr = $foundRollbacks.ToArray()
    $dirtyRollbackArr = $dirtyRollbacks.ToArray()

    return [PSCustomObject]@{
        PnpCmdAvailable        = $pnpAvailable
        NetAdapterCmdAvailable = $netAdapterAvailable
        FirewallCmdAvailable   = $firewallCmdAvailable
        PciWirelessDevices     = $pciArr
        RegProxyBoundDevices   = $regArr
        RegProxyBoundCount     = $regArr.Length
        WifiNetAdapters        = $netArr
        FirewallRuleNames      = $fwArr
        FirewallRuleCount      = $fwArr.Length
        CrashMarkerPath        = $primaryMarkerPath
        CrashMarkerPathsFound  = $markerArr
        CrashMarkerPresent     = ($markerArr.Length -gt 0)
        RollbackPathsFound     = $rollbackArr
        RollbackPresent        = ($rollbackArr.Length -gt 0)
        DirtyRollbackPresent   = ($dirtyRollbackArr.Length -gt 0)
    }
}

# ============================================================================
# 交互提示、无线电启用、日志定位与遥测窗口核验辅助
# ============================================================================

function Wait-OperatorEnter {
    param(
        [Parameter(Mandatory = $true)][string]$ZhPrompt,
        [Parameter(Mandatory = $true)][string]$EnPrompt,
        [switch]$AllowSkip
    )
    Write-Host ''
    Write-Host '------------------------------------------------------------------------' -ForegroundColor Yellow
    Write-Host '  [操作提示 / Action Required]' -ForegroundColor Yellow
    Write-Host "  中文: $ZhPrompt"
    Write-Host "  EN:   $EnPrompt"
    if ($NonInteractive) {
        Write-StageInfo '当前为 -NonInteractive 模式，自动继续。/ Non-interactive mode: continuing automatically.'
        return 'continue'
    }
    if ($AllowSkip) {
        $ans = Read-Host '按 Enter 继续，输入 S 并回车跳过本阶段 / Press Enter to continue, or type S + Enter to skip'
        if (-not [string]::IsNullOrWhiteSpace($ans) -and $ans.Trim().ToUpperInvariant() -eq 'S') {
            return 'skip'
        }
    } else {
        [void](Read-Host '准备好后按 Enter 继续 / Press Enter when ready')
    }
    Write-Host '------------------------------------------------------------------------' -ForegroundColor Yellow
    return 'continue'
}

function Select-LivePeer {
    param(
        [Parameter(Mandatory = $true)][string]$JustDropPath,
        [string]$ExplicitPeer = ''
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPeer)) {
        return [PSCustomObject]@{
            Skipped  = $false
            Peer     = $ExplicitPeer.Trim()
            PeersRaw = (ConvertTo-SafeArray $null)
        }
    }

    while ($true) {
        $res = Invoke-CliProcess -FilePath $JustDropPath -Arguments @('peers', '--lang', 'zh-CN', '--json')
        $peersList = ConvertTo-SafeArray $null
        if ($res.ExitCode -eq 0) {
            $parsed = ConvertFrom-JsonSafe -Text $res.StdOut
            $peersList = ConvertTo-SafeArray $parsed
            Seed-RedactFromPeers -PeersObj $peersList
        }

        if ($NonInteractive) {
            if ($peersList.Count -ge 1) {
                $firstId = [string](Get-JsonProp $peersList[0] 'peer_id' '')
                if ([string]::IsNullOrWhiteSpace($firstId)) {
                    $firstId = [string](Get-JsonProp $peersList[0] 'address' '')
                }
                if (-not [string]::IsNullOrWhiteSpace($firstId)) {
                    Write-StageInfo "非交互模式下自动选中首个发现设备: $firstId"
                    return [PSCustomObject]@{ Skipped = $false; Peer = $firstId; PeersRaw = $peersList }
                }
            }
            return [PSCustomObject]@{ Skipped = $true; Peer = ''; PeersRaw = $peersList }
        }

        Write-Host ''
        Write-Host '=== 发现附近 AirDrop 设备 / Nearby AirDrop Peers ===' -ForegroundColor Cyan
        if ($peersList.Count -eq 0) {
            Write-Host '  当前未发现设备。请解锁并亮屏 iPhone / Mac，确认隔空投送已设为「所有人（10 分钟）」。' -ForegroundColor Yellow
            Write-Host '  No peers found yet. Unlock your iPhone / Mac and set AirDrop to Everyone (10 Minutes).' -ForegroundColor Yellow
        } else {
            for ($i = 0; $i -lt $peersList.Count; $i++) {
                $p = $peersList[$i]
                $pName = [string](Get-JsonProp $p 'computer_name' 'Unknown')
                $pModel = [string](Get-JsonProp $p 'model_name' '-')
                $pPeerId = [string](Get-JsonProp $p 'peer_id' '')
                $pAddr = [string](Get-JsonProp $p 'address' '')
                Write-Host ("  [{0}] {1} ({2})  id={3}  addr={4}" -f ($i + 1), $pName, $pModel, $pPeerId, $pAddr)
            }
        }
        $choice = Read-Host '输入编号 (如 1) 或直接粘贴 peer_id / IPv6；输入 R 重新扫描；输入 S 跳过 (Enter defaults to 1 if present)'
        if ($null -eq $choice -and $peersList.Count -eq 0) {
            return [PSCustomObject]@{ Skipped = $true; Peer = ''; PeersRaw = $peersList }
        }
        $trimmed = if ($null -eq $choice) { '' } else { $choice.Trim() }
        if ($trimmed.ToUpperInvariant() -eq 'S') {
            return [PSCustomObject]@{ Skipped = $true; Peer = ''; PeersRaw = $peersList }
        }
        if ($trimmed.ToUpperInvariant() -eq 'R' -or ($trimmed -eq '' -and $peersList.Count -eq 0)) {
            Start-Sleep -Seconds 2
            continue
        }
        if ($trimmed -eq '' -and $peersList.Count -ge 1) {
            $trimmed = '1'
        }
        $idxNum = 0
        if ([int]::TryParse($trimmed, [ref]$idxNum) -and $idxNum -ge 1 -and $idxNum -le $peersList.Count) {
            $chosen = $peersList[$idxNum - 1]
            $target = [string](Get-JsonProp $chosen 'peer_id' '')
            if ([string]::IsNullOrWhiteSpace($target)) {
                $target = [string](Get-JsonProp $chosen 'address' '')
            }
            return [PSCustomObject]@{ Skipped = $false; Peer = $target; PeersRaw = $peersList }
        }
        return [PSCustomObject]@{ Skipped = $false; Peer = $trimmed; PeersRaw = $peersList }
    }
}

function Resolve-EffectiveRadioMode {
    param(
        [string]$RequestedMode,
        $RadioProbeObj
    )
    if ($RequestedMode -eq 'usb' -or $RequestedMode -eq 'pcie') {
        return $RequestedMode
    }
    if ($null -ne $RadioProbeObj) {
        foreach ($usb in (ConvertTo-SafeArray (Get-JsonProp $RadioProbeObj 'adapters'))) {
            if ([bool](Get-JsonProp $usb 'ready_radio' $false)) {
                return 'usb'
            }
        }
        foreach ($pcie in (ConvertTo-SafeArray (Get-JsonProp $RadioProbeObj 'pcie_adapters'))) {
            $exp = [bool](Get-JsonProp $pcie 'experimental' $false)
            if (-not $exp -or $AllowExperimentalTier3) {
                return 'pcie'
            }
        }
    }
    return 'pcie'
}

function Normalize-VisibilityMode {
    param([string]$RawMode)
    if ([string]::IsNullOrWhiteSpace($RawMode)) {
        return 'off'
    }
    $m = $RawMode.Trim().ToLowerInvariant().Replace('-', '_')
    if ($m -eq 'contactsonly' -or $m -eq 'contacts') {
        return 'contacts_only'
    }
    return $m
}

function Ensure-AirDropEnabled {
    param(
        [Parameter(Mandatory = $true)][string]$JustDropPath,
        [Parameter(Mandatory = $true)][string]$EffectiveMode
    )
    if (-not $script:PreflightTakeoverAllowed) {
        throw "前置门禁未通过，拒绝执行无线电接管: $($script:PreflightBlockReason)"
    }
    if ($EffectiveMode -eq 'pcie') {
        $script:PcieTakeoverAttempted = $true
    }

    $stRes = Invoke-CliProcess -FilePath $JustDropPath -Arguments @('service-status', '--lang', 'zh-CN', '--json')
    if ($stRes.ExitCode -eq 0) {
        $stObj = ConvertFrom-JsonSafe -Text $stRes.StdOut
        $running = [bool](Get-JsonProp $stObj 'running' $false)
        if (-not $running) {
            throw 'JustDropService 未运行（Named Pipe 不可达），无法启用无线电。'
        }
        $inner = Get-JsonProp $stObj 'status'
        $curState = [string](Get-JsonProp $inner 'state' 'Idle')
        if ($curState -eq 'Running_PCIe') {
            $script:PcieTakeoverAttempted = $true
            return $stObj
        }
        if ($curState -eq 'Running_USB') {
            return $stObj
        }
    }

    $enableArgs = New-Object System.Collections.Generic.List[string]
    $enableArgs.Add('enable')
    if ($EffectiveMode -eq 'pcie') {
        $enableArgs.Add('--allow-pcie')
    }
    if ($AllowExperimentalTier3) {
        $enableArgs.Add('--allow-experimental-tier3')
    }
    $enableArgs.Add('--lang')
    $enableArgs.Add('zh-CN')
    $enableArgs.Add('--json')

    $enableArgArr = $enableArgs.ToArray()
    Write-StageInfo ("正在启用无线电 (mode={0}): justdrop {1}" -f $EffectiveMode, ($enableArgArr -join ' '))
    $enRes = Invoke-CliProcess -FilePath $JustDropPath -Arguments $enableArgArr
    if ($enRes.ExitCode -ne 0) {
        throw ("justdrop enable 失败 (exit {0}): {1} {2}" -f $enRes.ExitCode, $enRes.StdOut, $enRes.StdErr)
    }

    $enObj = ConvertFrom-JsonSafe -Text $enRes.StdOut
    $enState = [string](Get-JsonProp $enObj 'state' (Get-JsonProp (Get-JsonProp $enObj 'status') 'state' ''))
    if ($enState -notin @('Running_PCIe', 'Running_USB')) {
        for ($w = 0; $w -lt 3; $w++) {
            $chkRes = Invoke-CliProcess -FilePath $JustDropPath -Arguments @('service-status', '--lang', 'zh-CN', '--json')
            if ($chkRes.ExitCode -eq 0) {
                $chkObj = ConvertFrom-JsonSafe -Text $chkRes.StdOut
                $chkState = [string](Get-JsonProp (Get-JsonProp $chkObj 'status') 'state' '')
                if ($chkState -in @('Running_PCIe', 'Running_USB')) {
                    return $chkObj
                }
            }
            Start-Sleep -Seconds 1
        }
    }
    return $enObj
}

function Resolve-ServiceLogInfo {
    param(
        [string]$ExplicitLogPath,
        $ServiceStatusObj
    )
    $benchPaths = New-Object System.Collections.Generic.List[string]
    $primaryFile = ''

    $addCandidatePath = {
        param([string]$Candidate)
        if ([string]::IsNullOrWhiteSpace($Candidate)) { return }
        if (Test-Path -LiteralPath $Candidate -PathType Leaf) {
            $full = (Resolve-Path -LiteralPath $Candidate).Path
            if ([string]::IsNullOrWhiteSpace($script:__tmpPrimaryLog)) {
                $script:__tmpPrimaryLog = $full
            }
            if ($benchPaths -notcontains $full) {
                $benchPaths.Add($full)
            }
            $parentDir = Split-Path -Path $full -Parent
            if (-not [string]::IsNullOrWhiteSpace($parentDir) -and (Test-Path -LiteralPath $parentDir -PathType Container)) {
                try {
                    $radioLogs = ConvertTo-SafeArray (Get-ChildItem -LiteralPath $parentDir -File -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -match '(?i)radio.*\.(?:log|txt)$' })
                    foreach ($rl in $radioLogs) {
                        if ($benchPaths -notcontains $rl.FullName) {
                            $benchPaths.Add($rl.FullName)
                        }
                    }
                } catch {
                    # Ignore directory listing errors
                }
            }
        } elseif (Test-Path -LiteralPath $Candidate -PathType Container) {
            $fullDir = (Resolve-Path -LiteralPath $Candidate).Path
            try {
                $logFiles = ConvertTo-SafeArray (Get-ChildItem -LiteralPath $fullDir -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -match '(?i)^\.(?:log|txt)$' })
                if ($logFiles.Count -gt 0) {
                    if ($benchPaths -notcontains $fullDir) {
                        $benchPaths.Add($fullDir)
                    }
                    foreach ($lf in $logFiles) {
                        if ($lf.Name -ieq 'justdrop-service.log' -and [string]::IsNullOrWhiteSpace($script:__tmpPrimaryLog)) {
                            $script:__tmpPrimaryLog = $lf.FullName
                        }
                    }
                    if ([string]::IsNullOrWhiteSpace($script:__tmpPrimaryLog)) {
                        $script:__tmpPrimaryLog = $logFiles[0].FullName
                    }
                }
            } catch {
                # Ignore directory listing errors
            }
        } else {
            # File does not exist yet: check if parent directory already exists and contains readable logs
            $parentOfMissing = Split-Path -Path $Candidate -Parent
            if (-not [string]::IsNullOrWhiteSpace($parentOfMissing) -and (Test-Path -LiteralPath $parentOfMissing -PathType Container)) {
                try {
                    $existingLogs = ConvertTo-SafeArray (Get-ChildItem -LiteralPath $parentOfMissing -File -ErrorAction SilentlyContinue |
                        Where-Object { $_.Extension -match '(?i)^\.(?:log|txt)$' })
                    foreach ($elf in $existingLogs) {
                        if ([string]::IsNullOrWhiteSpace($script:__tmpPrimaryLog)) {
                            $script:__tmpPrimaryLog = $elf.FullName
                        }
                        if ($benchPaths -notcontains $elf.FullName) {
                            $benchPaths.Add($elf.FullName)
                        }
                    }
                } catch {
                    # Ignore
                }
            }
        }
    }

    $script:__tmpPrimaryLog = ''
    if (-not [string]::IsNullOrWhiteSpace($ExplicitLogPath)) {
        & $addCandidatePath $ExplicitLogPath
    } else {
        if ($null -ne $ServiceStatusObj) {
            $st = Get-JsonProp $ServiceStatusObj 'status'
            $p = [string](Get-JsonProp $st 'log_file_path' '')
            if (-not [string]::IsNullOrWhiteSpace($p)) {
                & $addCandidatePath $p
            }
        }
        if ($benchPaths.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($env:ProgramData)) {
            $defaultLog = Join-SubPath -BasePath $env:ProgramData -Segments @('JustDrop', 'logs', 'justdrop-service.log')
            & $addCandidatePath $defaultLog
        }
    }
    $primaryFile = $script:__tmpPrimaryLog
    $bpArr = $benchPaths.ToArray()
    if ([string]::IsNullOrWhiteSpace($primaryFile) -and $bpArr.Length -gt 0) {
        $primaryFile = $bpArr[0]
    }

    return [PSCustomObject]@{
        PrimaryLogPath = $primaryFile
        BenchLogPaths  = $bpArr
    }
}

function Resolve-ServiceLogPath {
    param(
        [string]$ExplicitLogPath,
        $ServiceStatusObj
    )
    $info = Resolve-ServiceLogInfo -ExplicitLogPath $ExplicitLogPath -ServiceStatusObj $ServiceStatusObj
    return $info.PrimaryLogPath
}

function Convert-TelemetryToSummary {
    param(
        $TelemetryObj,
        [bool]$RequirePcieWindow = $false
    )
    if ($null -eq $TelemetryObj) {
        return [ordered]@{
            present       = $false
            is_run_delta  = $false
            window_valid  = if ($RequirePcieWindow) { $false } else { $null }
            invalid_reason = if ($RequirePcieWindow) { '缺少 telemetry 遥测对象 (present=false)' } else { '' }
        }
    }

    $c = Get-JsonProp $TelemetryObj 'counters' $null
    $r = Get-JsonProp $TelemetryObj 'rate_ampdu' $null

    $scope = [string](Get-JsonProp $TelemetryObj 'scope' '')
    $hasSamples = Test-HasNonNullProp -Obj $TelemetryObj -Name 'telemetry_samples'
    $samples = if ($hasSamples) { [int](Get-JsonProp $TelemetryObj 'telemetry_samples' 0) } else { 0 }
    $linesScanned = if (Test-HasNonNullProp -Obj $TelemetryObj -Name 'lines_scanned') { [int](Get-JsonProp $TelemetryObj 'lines_scanned' 0) } else { 0 }

    $requiredCounterNames = @(
        'rpq_tx_fail_rate_pct',
        'delta_tx_wp_stale_reclaimed',
        'delta_rpq_tx_done',
        'delta_rpq_tx_fail'
    )
    $missingCounters = New-Object System.Collections.Generic.List[string]
    foreach ($reqKey in $requiredCounterNames) {
        if (-not (Test-HasNonNullProp -Obj $c -Name $reqKey)) {
            $missingCounters.Add($reqKey)
        }
    }

    $getOptInt64 = {
        param($Src, [string]$Key)
        if (Test-HasNonNullProp -Obj $Src -Name $Key) {
            return [int64](Get-JsonProp -Obj $Src -Name $Key)
        }
        return $null
    }
    $getOptDoubleRound = {
        param($Src, [string]$Key, [int]$Digits)
        if (Test-HasNonNullProp -Obj $Src -Name $Key) {
            return [Math]::Round([double](Get-JsonProp -Obj $Src -Name $Key), $Digits)
        }
        return $null
    }

    $deltaRpqDone = & $getOptInt64 $c 'delta_rpq_tx_done'
    $deltaRpqFail = & $getOptInt64 $c 'delta_rpq_tx_fail'
    $deltaWpReclaim = & $getOptInt64 $c 'delta_tx_wp_stale_reclaimed'
    $rpqFailRatePct = & $getOptDoubleRound $c 'rpq_tx_fail_rate_pct' 8

    $invalidReasons = New-Object System.Collections.Generic.List[string]
    if ($scope -ne 'run_window') {
        $invalidReasons.Add("遥测窗口 scope='$scope' 非实时运行窗口 (需为 'run_window')")
    }
    if ($samples -lt 2) {
        $invalidReasons.Add("周期遥测样本数不足 (samples=$samples < 2，无法构成真实窗口差分)")
    }
    $missingArr = $missingCounters.ToArray()
    if ($missingArr.Length -gt 0) {
        $invalidReasons.Add("counters 缺少必需计数字段: $($missingArr -join ', ')")
    } elseif (([int64]$deltaRpqDone + [int64]$deltaRpqFail) -le 0) {
        $invalidReasons.Add('窗口内有效 RPQ 发送计数增量为 0 ((delta_rpq_tx_done + delta_rpq_tx_fail) <= 0)')
    }

    $invArr = $invalidReasons.ToArray()
    $windowValid = if ($RequirePcieWindow) {
        ($invArr.Length -eq 0)
    } else {
        if ($invArr.Length -eq 0) { $true } else { $null }
    }
    $invalidReasonText = if ($RequirePcieWindow -and $invArr.Length -gt 0) {
        ($invArr -join '; ')
    } else {
        ''
    }

    return [ordered]@{
        present                     = $true
        is_run_delta                = (($scope -eq 'run_window') -and ($samples -ge 2))
        window_valid                = $windowValid
        invalid_reason              = $invalidReasonText
        scope                       = $scope
        samples                     = $samples
        lines_scanned               = $linesScanned
        tx_be_ok                    = (& $getOptInt64 $c 'tx_be_ok')
        delta_tx_be_ok              = (& $getOptInt64 $c 'delta_tx_be_ok')
        tx_mgmt_ok                  = (& $getOptInt64 $c 'tx_mgmt_ok')
        delta_tx_mgmt_ok            = (& $getOptInt64 $c 'delta_tx_mgmt_ok')
        rx_ok                       = (& $getOptInt64 $c 'rx_ok')
        delta_rx_ok                 = (& $getOptInt64 $c 'delta_rx_ok')
        tx_ring_full                = (& $getOptInt64 $c 'tx_ring_full')
        delta_tx_ring_full          = (& $getOptInt64 $c 'delta_tx_ring_full')
        tx_wp_stale_reclaimed       = (& $getOptInt64 $c 'tx_wp_stale_reclaimed')
        delta_tx_wp_stale_reclaimed = $deltaWpReclaim
        stale_reclaim_warn_events   = (& $getOptInt64 $c 'stale_reclaim_warn_events')
        rpq_tx_done                 = (& $getOptInt64 $c 'rpq_tx_done')
        delta_rpq_tx_done           = $deltaRpqDone
        rpq_tx_fail                 = (& $getOptInt64 $c 'rpq_tx_fail')
        delta_rpq_tx_fail           = $deltaRpqFail
        rpq_tx_fail_rate_pct        = $rpqFailRatePct
        chip                        = Get-JsonProp $r 'chip' $null
        rate_mode                   = Get-JsonProp $r 'rate_mode' $null
        ampdu_enabled               = Get-JsonProp $r 'ampdu_enabled' $null
        amsdu_enabled               = Get-JsonProp $r 'amsdu_enabled' $null
        batch_ioctl                 = Get-JsonProp $r 'batch_ioctl' $null
        peak_rung                   = Get-JsonProp $r 'peak_rung' $null
        peak_rate_label             = Get-JsonProp $r 'peak_rate_label' $null
        max_ampdu_agg               = Get-JsonProp $r 'max_ampdu_agg' $null
        rssi_dbm_min                = Get-JsonProp $r 'rssi_dbm_min' $null
        rssi_dbm_max                = Get-JsonProp $r 'rssi_dbm_max' $null
        rssi_dbm_last               = Get-JsonProp $r 'rssi_dbm_last' $null
        outbound_started            = [int64](Get-JsonProp $TelemetryObj 'outbound_started' 0)
        outbound_delivered          = [int64](Get-JsonProp $TelemetryObj 'outbound_delivered' 0)
        outbound_failed             = [int64](Get-JsonProp $TelemetryObj 'outbound_failed' 0)
        warning_lines               = [int64](Get-JsonProp $TelemetryObj 'warning_lines' 0)
        error_lines                 = [int64](Get-JsonProp $TelemetryObj 'error_lines' 0)
    }
}

# ============================================================================
# 汇总判定与报告（summary.json + summary.md）统一生成器
# ============================================================================

function Write-AcceptanceSummaryFiles {
    param(
        [Parameter(Mandatory = $true)][string]$TargetReportDir,
        [Parameter(Mandatory = $true)]$StageResultsMap,
        [Parameter(Mandatory = $true)]$ManualChecksMap,
        [Parameter(Mandatory = $true)]$EnvironmentMap,
        [Parameter(Mandatory = $true)]$ThresholdsMap,
        [Parameter(Mandatory = $true)][string]$EffectiveMode,
        [string[]]$RequestedSkipList = @(),
        [string]$FatalErrorText = '',
        $DiagZeroPiiLeakedVal = $null
    )
    $stageNames = @('env', 'loopback', 'live', 'soak', 'memory', 'sleep', 'cleanup')
    $passCount = 0
    $partialCount = 0
    $failCount = 0
    $skipCount = 0
    $nonCleanupNonSkip = 0

    foreach ($k in $stageNames) {
        $v = 'SKIP'
        if ($StageResultsMap.Contains($k)) {
            $v = ([string]$StageResultsMap[$k]['verdict']).Trim().ToUpperInvariant()
        }
        if ($v -eq 'PASS') {
            $passCount++
        } elseif ($v -eq 'PARTIAL') {
            $partialCount++
        } elseif ($v -eq 'FAIL') {
            $failCount++
        } else {
            $skipCount++
        }
        if ($k -ne 'cleanup' -and $v -ne 'SKIP') {
            $nonCleanupNonSkip++
        }
    }

    # 1) automated_verdict (仅针对 7 个自动阶段)
    $automatedVerdict = 'PASS'
    if (-not [string]::IsNullOrWhiteSpace($FatalErrorText) -or $failCount -gt 0) {
        $automatedVerdict = 'FAIL'
    } elseif ($nonCleanupNonSkip -eq 0) {
        $automatedVerdict = 'SKIP'
    } elseif ($partialCount -gt 0 -or $skipCount -gt 0) {
        $automatedVerdict = 'PARTIAL'
    }

    # 2) direction_coverage & bidirectional_verified
    $liveV = if ($StageResultsMap.Contains('live')) { ([string]$StageResultsMap['live']['verdict']).Trim().ToUpperInvariant() } else { 'SKIP' }
    $soakV = if ($StageResultsMap.Contains('soak')) { ([string]$StageResultsMap['soak']['verdict']).Trim().ToUpperInvariant() } else { 'SKIP' }
    $winToAppleStatus = 'UNTESTED'
    if ($liveV -eq 'FAIL' -or $soakV -eq 'FAIL') {
        $winToAppleStatus = 'FAIL'
    } elseif ($liveV -eq 'PARTIAL' -or $soakV -eq 'PARTIAL') {
        $winToAppleStatus = 'PARTIAL'
    } elseif ($liveV -eq 'PASS' -or $soakV -eq 'PASS') {
        $winToAppleStatus = 'PASS'
    }

    $appleToWinStatus = [string]$ManualChecksMap['apple_to_windows_receive']['status']
    $bidirectionalVerified = [bool](($winToAppleStatus -eq 'PASS') -and ($appleToWinStatus -eq 'PASS'))

    $directionCoverage = [ordered]@{
        windows_to_apple = [ordered]@{
            execution_kind = 'automated'
            status         = $winToAppleStatus
        }
        apple_to_windows = [ordered]@{
            execution_kind = 'manual'
            status         = $appleToWinStatus
        }
    }

    # 3) manual_checks 聚合
    $anyManualFail = $false
    $anyManualRecorded = $false
    $allBlockingManualPass = $true
    foreach ($mKey in $script:ManualCheckKeysOrder) {
        $mc = $ManualChecksMap[$mKey]
        $mSt = [string]$mc['status']
        $mBlk = [bool]$mc['blocking_beta']
        if ($mSt -eq 'FAIL') {
            $anyManualFail = $true
        }
        if ($mSt -notin @('UNTESTED', 'NOT_APPLICABLE') -or (-not [string]::IsNullOrWhiteSpace([string]$mc['evidence'])) -or ($null -ne $mc['updated_at_utc'])) {
            $anyManualRecorded = $true
        }
        if ($mBlk -and ($mSt -ne 'PASS')) {
            $allBlockingManualPass = $false
        }
    }

    # 4) beta_gate_verdict & overall_verdict
    $betaGateVerdict = 'PARTIAL'
    if ($automatedVerdict -eq 'FAIL' -or $anyManualFail) {
        $betaGateVerdict = 'FAIL'
    } elseif ($automatedVerdict -eq 'PASS' -and $bidirectionalVerified -and $allBlockingManualPass) {
        $betaGateVerdict = 'PASS'
    }

    $overallVerdict = 'PARTIAL'
    if (-not [string]::IsNullOrWhiteSpace($FatalErrorText) -or $failCount -gt 0 -or $anyManualFail) {
        $overallVerdict = 'FAIL'
    } elseif ($nonCleanupNonSkip -eq 0 -and (-not $anyManualRecorded)) {
        $overallVerdict = 'SKIP'
    } elseif ($automatedVerdict -eq 'PASS' -and $bidirectionalVerified -and $allBlockingManualPass) {
        $overallVerdict = 'PASS'
    }

    $generatedUtc = (Get-Date).ToUniversalTime().ToString('o')
    $summaryJsonPath = Join-Path $TargetReportDir 'summary.json'
    $summaryMdPath = Join-Path $TargetReportDir 'summary.md'

    $redactionWarning = $null
    if ($null -ne $DiagZeroPiiLeakedVal -and (-not [bool]$DiagZeroPiiLeakedVal)) {
        $redactionWarning = 'justdrop diag --export-redacted 报告 zero_pii_leaked=false，外发前请人工复核诊断包。'
    }

    $summaryObj = [ordered]@{
        schema_version         = 1
        generated_at_utc       = $generatedUtc
        overall_verdict        = $overallVerdict
        automated_verdict      = $automatedVerdict
        beta_gate_verdict      = $betaGateVerdict
        bidirectional_verified = $bidirectionalVerified
        direction_coverage     = $directionCoverage
        fatal_error            = if ([string]::IsNullOrWhiteSpace($FatalErrorText)) { $null } else { $FatalErrorText }
        counts                 = [ordered]@{
            pass    = $passCount
            partial = $partialCount
            fail    = $failCount
            skip    = $skipCount
        }
        requested_skip         = (ConvertTo-SafeArray $RequestedSkipList)
        radio_mode             = $EffectiveMode
        environment            = $EnvironmentMap
        thresholds             = $ThresholdsMap
        stages                 = $StageResultsMap
        manual_checks          = $ManualChecksMap
        redaction              = [ordered]@{
            diag_zero_pii_leaked      = $DiagZeroPiiLeakedVal
            summary_post_check_passed = $true
            warning                   = $redactionWarning
        }
    }

    $buildMarkdown = {
        param($SumObj, [bool]$PostCheckPassed)
        $md = New-Object System.Text.StringBuilder
        $ov = [string]$SumObj['overall_verdict']
        $av = [string]$SumObj['automated_verdict']
        $bv = [string]$SumObj['beta_gate_verdict']
        $bi = [bool]$SumObj['bidirectional_verified']
        $cnt = $SumObj['counts']
        $envM = $SumObj['environment']
        $thM = $SumObj['thresholds']

        [void]$md.AppendLine("# JustDrop 硬件实机验收报告 ($ov)")
        [void]$md.AppendLine('')
        if (-not $PostCheckPassed -or -not [string]::IsNullOrWhiteSpace([string]$SumObj['redaction']['warning'])) {
            [void]$md.AppendLine('> [!WARNING]')
            [void]$md.AppendLine("> 隐私脱敏告警: $([string]$SumObj['redaction']['warning'])")
            [void]$md.AppendLine('')
        }
        [void]$md.AppendLine("- 生成时间 (UTC): ``$($SumObj['generated_at_utc'])``")
        [void]$md.AppendLine("- 整体验收结论 (``overall_verdict``): **$ov** (PASS: $($cnt['pass']) / PARTIAL: $($cnt['partial']) / FAIL: $($cnt['fail']) / SKIP: $($cnt['skip']))")
        [void]$md.AppendLine("- 自动阶段结论 (``automated_verdict``): **$av** | v0.2 Beta 准出门禁 (``beta_gate_verdict``): **$bv**")
        [void]$md.AppendLine("- 双向传输核验 (``bidirectional_verified``): **$($bi.ToString().ToLowerInvariant())** (Windows->Apple [自动]: ``$winToAppleStatus`` | Apple->Windows [人工]: ``$appleToWinStatus``)")
        [void]$md.AppendLine("- 无线电模式: ``$EffectiveMode``")
        [void]$md.AppendLine("- 主机系统: ``$(Get-JsonProp $envM 'os_caption' '')`` Build ``$(Get-JsonProp $envM 'os_build' '')`` ($(Get-JsonProp $envM 'os_display_version' ''))")
        [void]$md.AppendLine("- 目标网卡: ``$(Get-JsonProp $envM 'adapter_chipset' '')`` (Tier ``$(Get-JsonProp $envM 'adapter_tier' '')``, 驱动 ``$(Get-JsonProp $envM 'oem_driver_version' '')``)")
        [void]$md.AppendLine("- 构建版本: CLI ``$(Get-JsonProp $envM 'cli_version' '')`` | Service ``$(Get-JsonProp $envM 'service_version' '')`` | App ``$(Get-JsonProp $envM 'app_version' '')`` | Git ``$(Get-JsonProp $envM 'git_commit' '')``")
        if (-not [string]::IsNullOrWhiteSpace($FatalErrorText)) {
            [void]$md.AppendLine("- 未捕获异常: ``$FatalErrorText``")
        }

        [void]$md.AppendLine('')
        [void]$md.AppendLine('## 1. 自动阶段验收汇总')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 阶段 | 结论 | 耗时 (s) | 摘要与判定依据 |')
        [void]$md.AppendLine('| --- | --- | ---: | --- |')
        foreach ($stKey in $stageNames) {
            $st = $StageResultsMap[$stKey]
            $safeReason = ([string]$st['reason']).Replace('|', '\|').Replace("`r", '').Replace("`n", ' ')
            [void]$md.AppendLine("| ``$stKey`` | **$($st['verdict'])** | $($st['duration_secs']) | $safeReason |")
        }

        [void]$md.AppendLine('')
        [void]$md.AppendLine('## 2. 传输方向与 Beta 人工核验项 (`manual_checks`)')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 核验项 ID | 说明 | 阻塞 Beta | 状态 | 证据 / 备注 |')
        [void]$md.AppendLine('| --- | --- | :---: | --- | --- |')
        foreach ($mKey in $script:ManualCheckKeysOrder) {
            $mc = $ManualChecksMap[$mKey]
            $blkStr = if ([bool]$mc['blocking_beta']) { '是' } else { '否' }
            $evStr = ([string]$mc['evidence']).Replace('|', '\|').Replace("`r", '').Replace("`n", ' ')
            if ([string]::IsNullOrWhiteSpace($evStr)) { $evStr = '-' }
            [void]$md.AppendLine("| ``$mKey`` | $($mc['title']) | $blkStr | **$($mc['status'])** | $evStr |")
        }

        $liveMetricsObj = Get-JsonProp $StageResultsMap['live'] 'metrics' $null
        $liveSizesProp = Get-JsonProp $liveMetricsObj 'sizes' $null
        if ($StageResultsMap['live']['verdict'] -ne 'SKIP' -and $null -ne $liveSizesProp) {
            [void]$md.AppendLine('')
            [void]$md.AppendLine('## 3. 真机多档吞吐矩阵 (`live` — Windows -> Apple 单向自动发送)')
            [void]$md.AppendLine('')
            [void]$md.AppendLine('| 体积 | 成功/总计 | 端到端均值 (MB/s) | 数据阶段均值 (MB/s) | 有效吞吐 (MB/s) | P95 耗时 (ms) |')
            [void]$md.AppendLine('| --- | ---: | ---: | ---: | ---: | ---: |')
            foreach ($row in (ConvertTo-SafeArray $liveSizesProp)) {
                $avgDpRow = Get-JsonProp $row 'avg_data_phase_mb_s' $null
                $dpStr = if ($null -ne $avgDpRow) { [string]$avgDpRow } else { '-' }
                [void]$md.AppendLine("| $(Get-JsonProp $row 'size_label' '-') | $(Get-JsonProp $row 'succeeded' 0)/$(Get-JsonProp $row 'repeat' 0) | $(Get-JsonProp $row 'avg_mb_s' 0) | $dpStr | $(Get-JsonProp $row 'effective_mb_s' 0) | $(Get-JsonProp $row 'p95_elapsed_ms' 0) |")
            }
        }

        $soakMetricsObj = Get-JsonProp $StageResultsMap['soak'] 'metrics' $null
        if ($StageResultsMap['soak']['verdict'] -ne 'SKIP' -and $null -ne $soakMetricsObj -and (Test-HasNonNullProp -Obj $soakMetricsObj -Name 'succeeded')) {
            $sm = $soakMetricsObj
            $stTel = Get-JsonProp $sm 'telemetry' $null
            $minSoakSr = Get-JsonProp $thM 'min_soak_success_rate_pct' 100.0
            $minSoakP50 = Get-JsonProp $thM 'min_soak_p50_mb_s' 15.0
            $maxRpqFail = Get-JsonProp $thM 'max_rpq_tx_fail_rate_pct' 2.0
            $maxWpDelta = Get-JsonProp $thM 'max_stale_wp_reclaimed_delta' 10
            [void]$md.AppendLine('')
            [void]$md.AppendLine('## 4. 连续压测与无线电遥测 (`soak` — Windows -> Apple 单向自动发送)')
            [void]$md.AppendLine('')
            [void]$md.AppendLine("- 成功率: **$(Get-JsonProp $sm 'succeeded' 0)/$(Get-JsonProp $sm 'repeat' 0) ($(Get-JsonProp $sm 'success_rate_pct' 0)%)**（请求次数 $(Get-JsonProp $sm 'requested_repeat' (Get-JsonProp $thM 'soak_count' 50))，阈值 >= ${minSoakSr}%）")
            [void]$md.AppendLine("- 端到端吞吐 (Min / P50 / Avg / P95 / Max): ``$(Get-JsonProp $sm 'min_mb_s' 0) / $(Get-JsonProp $sm 'p50_mb_s' 0) / $(Get-JsonProp $sm 'avg_mb_s' 0) / $(Get-JsonProp $sm 'p95_mb_s' 0) / $(Get-JsonProp $sm 'max_mb_s' 0)`` MB/s")
            [void]$md.AppendLine("- 有效 P50 / P95 吞吐（优先纯数据阶段）: **$(Get-JsonProp $sm 'effective_p50_mb_s' 0) / $(Get-JsonProp $sm 'effective_p95_mb_s' 0) MB/s**（阈值 P50 >= ${minSoakP50} MB/s）")
            if ($null -ne $stTel) {
                $winVal = Get-JsonProp $stTel 'window_valid' $null
                $invWhy = [string](Get-JsonProp $stTel 'invalid_reason' '')
                [void]$md.AppendLine("- 遥测窗口有效性: ``window_valid=$winVal`` (present=$(Get-JsonProp $stTel 'present' $false), scope=``$(Get-JsonProp $stTel 'scope' '-')``, samples=$(Get-JsonProp $stTel 'samples' 0))$(if (-not [string]::IsNullOrWhiteSpace($invWhy)) { " — $invWhy" } else { '' })")
                if ([bool](Get-JsonProp $stTel 'present' $false)) {
                    [void]$md.AppendLine("- RPQ TX: done=+$(Get-JsonProp $stTel 'delta_rpq_tx_done' '-'), fail=+$(Get-JsonProp $stTel 'delta_rpq_tx_fail' '-') (**$(Get-JsonProp $stTel 'rpq_tx_fail_rate_pct' '-')%**, 阈值 <= ${maxRpqFail}%)")
                    [void]$md.AppendLine("- WP 超时回收: ``tx_wp_stale_reclaimed=+$(Get-JsonProp $stTel 'delta_tx_wp_stale_reclaimed' '-')`` (warn=$(Get-JsonProp $stTel 'stale_reclaim_warn_events' '-'), 阈值 <= $maxWpDelta)")
                    [void]$md.AppendLine("- 速率/聚合: 峰值速率 ``$(Get-JsonProp $stTel 'peak_rate_label' '-')``, A-MPDU ``$(Get-JsonProp $stTel 'ampdu_enabled' '-')`` (max agg=$(Get-JsonProp $stTel 'max_ampdu_agg' '-'))")
                }
            }
        }

        $memMetricsObj = Get-JsonProp $StageResultsMap['memory'] 'metrics' $null
        if ($StageResultsMap['memory']['verdict'] -ne 'SKIP' -and $null -ne $memMetricsObj -and (Test-HasNonNullProp -Obj $memMetricsObj -Name 'combined_private_ws_max_mb')) {
            $mm = $memMetricsObj
            [void]$md.AppendLine('')
            [void]$md.AppendLine('## 5. 空载内存采样 (`memory`)')
            [void]$md.AppendLine('')
            [void]$md.AppendLine("- 采样口径: ``$(Get-JsonProp $mm 'metric_basis' '-')``，样本数 ``$(Get-JsonProp $mm 'sample_count' 0)``，预算 ``<= $(Get-JsonProp $mm 'budget_mb' 0) MB``")
            [void]$md.AppendLine("- JustDrop.App (Avg / P95 / Max): ``$(Get-JsonProp $mm 'app_private_ws_avg_mb' 0) / $(Get-JsonProp $mm 'app_private_ws_p95_mb' 0) / $(Get-JsonProp $mm 'app_private_ws_max_mb' 0) MB``")
            [void]$md.AppendLine("- justdrop-service (Avg / P95 / Max): ``$(Get-JsonProp $mm 'service_private_ws_avg_mb' 0) / $(Get-JsonProp $mm 'service_private_ws_p95_mb' 0) / $(Get-JsonProp $mm 'service_private_ws_max_mb' 0) MB``")
            [void]$md.AppendLine("- **合计 (Avg / P95 / Max): ``$(Get-JsonProp $mm 'combined_private_ws_avg_mb' 0) / $(Get-JsonProp $mm 'combined_private_ws_p95_mb' 0) / $(Get-JsonProp $mm 'combined_private_ws_max_mb' 0) MB``**")
        }
        return $md.ToString()
    }

    $mdText = & $buildMarkdown $summaryObj $true
    Write-RedactedJsonFile -Path $summaryJsonPath -Data $summaryObj
    Write-RedactedTextFile -Path $summaryMdPath -Content $mdText

    $postLeakOk = Test-SummaryRedaction -FilePaths @($summaryJsonPath, $summaryMdPath)
    if (-not $postLeakOk) {
        $summaryObj['redaction']['summary_post_check_passed'] = $false
        $leakMsg = '脱敏二次校验检测到疑似未替换标识（summary_post_check_passed=false），请人工检查 summary.json / summary.md 后再外发。'
        if ([string]::IsNullOrWhiteSpace([string]$summaryObj['redaction']['warning'])) {
            $summaryObj['redaction']['warning'] = $leakMsg
        } else {
            $summaryObj['redaction']['warning'] = "$($summaryObj['redaction']['warning']); $leakMsg"
        }
        $mdTextRetry = & $buildMarkdown $summaryObj $false
        Write-RedactedJsonFile -Path $summaryJsonPath -Data $summaryObj
        Write-RedactedTextFile -Path $summaryMdPath -Content $mdTextRetry
        Write-StageWarn $leakMsg
    }

    Write-Banner "验收完成 / Finished -> overall=$overallVerdict | automated=$automatedVerdict | beta_gate=$betaGateVerdict (PASS=$passCount PARTIAL=$partialCount FAIL=$failCount SKIP=$skipCount)"
    Write-StageInfo "summary.json: $summaryJsonPath"
    Write-StageInfo "summary.md:   $summaryMdPath"

    return $summaryObj
}

# ============================================================================
# 参数验证与初始化（含运行期提权检查及手工项预校验）
# ============================================================================

Assert-RuntimeAdministratorIfRequired

$ParsedManualJsonOverrides = Read-ManualChecksJsonOverrides -JsonFilePath $ManualChecksJson
$ParsedCliManualOverrides = [ordered]@{
    apple_to_windows_receive = [ordered]@{
        status   = (Normalize-ManualCheckStatus -RawStatus $AppleToWindowsReceiveStatus -FieldName '-AppleToWindowsReceiveStatus')
        has_note = $PSBoundParameters.ContainsKey('AppleToWindowsReceiveNote')
        note     = $AppleToWindowsReceiveNote
    }
    dpi_multi_monitor        = [ordered]@{
        status   = (Normalize-ManualCheckStatus -RawStatus $DpiCheckStatus -FieldName '-DpiCheckStatus')
        has_note = $PSBoundParameters.ContainsKey('DpiCheckNote')
        note     = $DpiCheckNote
    }
    multi_user_isolation     = [ordered]@{
        status   = (Normalize-ManualCheckStatus -RawStatus $MultiUserCheckStatus -FieldName '-MultiUserCheckStatus')
        has_note = $PSBoundParameters.ContainsKey('MultiUserCheckNote')
        note     = $MultiUserCheckNote
    }
    manual_recovery_drill    = [ordered]@{
        status   = (Normalize-ManualCheckStatus -RawStatus $RecoveryDrillStatus -FieldName '-RecoveryDrillStatus')
        has_note = $PSBoundParameters.ContainsKey('RecoveryDrillNote')
        note     = $RecoveryDrillNote
    }
    contacts_only_identity   = [ordered]@{
        status   = (Normalize-ManualCheckStatus -RawStatus $ContactsOnlyCheckStatus -FieldName '-ContactsOnlyCheckStatus')
        has_note = $PSBoundParameters.ContainsKey('ContactsOnlyCheckNote')
        note     = $ContactsOnlyCheckNote
    }
    tier1_usb_matrix         = [ordered]@{
        status   = (Normalize-ManualCheckStatus -RawStatus $Tier1UsbMatrixStatus -FieldName '-Tier1UsbMatrixStatus')
        has_note = $PSBoundParameters.ContainsKey('Tier1UsbMatrixNote')
        note     = $Tier1UsbMatrixNote
    }
}

Initialize-RedactSeed

# ============================================================================
# 独立离线报告更新模式（-UpdateReportDir：仅更新手工项并重算结论，零硬件/服务操作）
# ============================================================================

if (-not [string]::IsNullOrWhiteSpace($UpdateReportDir)) {
    $targetDir = $UpdateReportDir
    if (Test-Path -LiteralPath $targetDir -PathType Leaf) {
        if ((Split-Path -Path $targetDir -Leaf) -ieq 'summary.json') {
            $targetDir = Split-Path -Path $targetDir -Parent
        } else {
            throw "-UpdateReportDir 必须指向包含 summary.json 的报告目录: $UpdateReportDir"
        }
    }
    if (-not (Test-Path -LiteralPath $targetDir -PathType Container)) {
        throw "指定的 -UpdateReportDir 目录不存在: $UpdateReportDir"
    }
    $resolvedReportDir = (Resolve-Path -LiteralPath $targetDir).Path
    $existingJsonFile = Join-Path $resolvedReportDir 'summary.json'
    if (-not (Test-Path -LiteralPath $existingJsonFile -PathType Leaf)) {
        throw "报告目录下未找到 summary.json: $existingJsonFile"
    }

    $existingData = ConvertFrom-JsonSafe -Text ([System.IO.File]::ReadAllText($existingJsonFile, $script:Utf8NoBom))
    if ($null -eq $existingData -or -not (Test-HasNonNullProp -Obj $existingData -Name 'stages')) {
        throw "已有 summary.json 格式非法或缺少 stages 对象: $existingJsonFile"
    }

    $existingMode = [string](Get-JsonProp $existingData 'radio_mode' 'pcie')
    if ([string]::IsNullOrWhiteSpace($existingMode)) { $existingMode = 'pcie' }
    $existingFatal = [string](Get-JsonProp $existingData 'fatal_error' '')
    $existingSkip = ConvertTo-SafeArray (Get-JsonProp $existingData 'requested_skip')
    $existingEnv = ConvertTo-OrderedCopy -Obj (Get-JsonProp $existingData 'environment')
    $existingThresholds = ConvertTo-OrderedCopy -Obj (Get-JsonProp $existingData 'thresholds')
    $existingRedaction = Get-JsonProp $existingData 'redaction'
    $existingDiagZero = Get-JsonProp $existingRedaction 'diag_zero_pii_leaked' $null

    $existingStagesRaw = Get-JsonProp $existingData 'stages'
    $rehydratedStages = [ordered]@{}
    foreach ($stName in @('env', 'loopback', 'live', 'soak', 'memory', 'sleep', 'cleanup')) {
        if (Test-HasNonNullProp -Obj $existingStagesRaw -Name $stName) {
            $stCopy = ConvertTo-OrderedCopy -Obj (Get-JsonProp $existingStagesRaw $stName)
            if (-not $stCopy.Contains('verdict')) { $stCopy['verdict'] = 'SKIP' }
            if (-not $stCopy.Contains('duration_secs')) { $stCopy['duration_secs'] = 0.0 }
            if (-not $stCopy.Contains('reason')) { $stCopy['reason'] = '' }
            if (-not $stCopy.Contains('metrics')) { $stCopy['metrics'] = [ordered]@{} }
            if (-not $stCopy.Contains('raw_files')) { $stCopy['raw_files'] = @() }
            $rehydratedStages[$stName] = $stCopy
        } else {
            $rehydratedStages[$stName] = [ordered]@{
                verdict       = 'SKIP'
                duration_secs = 0.0
                reason        = '旧报告未包含此阶段'
                metrics       = [ordered]@{}
                raw_files     = @()
            }
        }
    }

    $updatedManual = New-DefaultManualChecks -EffectiveMode $existingMode
    Apply-ManualCheckOverrides `
        -ManualChecks $updatedManual `
        -ExistingManualChecks (Get-JsonProp $existingData 'manual_checks' $null) `
        -JsonOverrides $ParsedManualJsonOverrides `
        -CliOverrides $ParsedCliManualOverrides

    $updatedSummary = Write-AcceptanceSummaryFiles `
        -TargetReportDir $resolvedReportDir `
        -StageResultsMap $rehydratedStages `
        -ManualChecksMap $updatedManual `
        -EnvironmentMap $existingEnv `
        -ThresholdsMap $existingThresholds `
        -EffectiveMode $existingMode `
        -RequestedSkipList $existingSkip `
        -FatalErrorText $existingFatal `
        -DiagZeroPiiLeakedVal $existingDiagZero

    if ([string]$updatedSummary['overall_verdict'] -eq 'FAIL') {
        exit 1
    }
    exit 0
}

# ============================================================================
# 正常实机/模拟运行模式初始化
# ============================================================================

$ValidSkipStages = @('env', 'loopback', 'live', 'soak', 'memory', 'sleep')
$SkipSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($rawSkipItem in (ConvertTo-SafeArray $Skip)) {
    foreach ($part in (([string]$rawSkipItem) -split ',')) {
        $tok = $part.Trim().ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($tok)) { continue }
        if ($tok -eq 'cleanup') {
            throw "不允许跳过 'cleanup' 阶段（OEM Wi-Fi 恢复兜底必须始终运行）。"
        }
        if ($ValidSkipStages -notcontains $tok) {
            throw "未知的 -Skip 阶段名 '$tok'。可选值: $($ValidSkipStages -join ', ')"
        }
        [void]$SkipSet.Add($tok)
    }
}

$NormalizedLiveSizes = New-Object System.Collections.Generic.List[string]
foreach ($rawSizeItem in (ConvertTo-SafeArray $LiveSizes)) {
    foreach ($part in (([string]$rawSizeItem) -split ',')) {
        $tok = $part.Trim()
        if (-not [string]::IsNullOrWhiteSpace($tok)) {
            $NormalizedLiveSizes.Add($tok)
        }
    }
}
if ($NormalizedLiveSizes.Count -eq 0) {
    throw '-LiveSizes 不能为空（示例: 10M,100M,1G）。'
}

$NormalizedLoopbackSizes = New-Object System.Collections.Generic.List[string]
foreach ($lbPart in ($LoopbackSizes -split ',')) {
    $lbTok = $lbPart.Trim()
    if (-not [string]::IsNullOrWhiteSpace($lbTok)) {
        $NormalizedLoopbackSizes.Add($lbTok)
    }
}
if ($NormalizedLoopbackSizes.Count -eq 0) {
    throw '-LoopbackSizes 不能为空（示例: 64K,1M,4M）。'
}

$BundlePaths = Resolve-AllBundlePaths `
    -ExplicitCli $JustDropExe `
    -ExplicitSvc $ServiceExe `
    -ExplicitRestore $RestoreWifiExe `
    -ExplicitApp $AppExe

$resolvedJustDrop = $BundlePaths.JustDropExe
$resolvedService = $BundlePaths.ServiceExe
$resolvedRestoreWifi = $BundlePaths.RestoreWifiExe
$resolvedApp = $BundlePaths.AppExe
$resolvedOemScript = $BundlePaths.OemRestorePs1

$timestampSlug = (Get-Date).ToString('yyyyMMdd-HHmmss')
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path (Get-Location).Path 'hw-acceptance-reports'
}
$ReportDir = Join-Path $OutputRoot ("hw-acceptance-$timestampSlug")
$RawDir = Join-Path $ReportDir 'raw'
$DiagRedactedDir = Join-Path $ReportDir 'diag-redacted'
New-Item -ItemType Directory -Force -Path $ReportDir, $RawDir, $DiagRedactedDir | Out-Null

$SkipArrForBanner = ConvertTo-SafeArray $SkipSet
Write-Banner 'JustDrop 硬件实机一站式验收套件 / Hardware Acceptance Kit'
Write-StageInfo "安装布局:     $($BundlePaths.Layout) (root=$($BundlePaths.BundleRoot))"
Write-StageInfo "justdrop CLI: $resolvedJustDrop"
Write-StageInfo "输出目录:     $ReportDir"
Write-StageInfo "无线电模式:   $RadioMode"
if ($SkipArrForBanner.Count -gt 0) {
    Write-StageInfo ("跳过阶段:     {0}" -f ($SkipArrForBanner -join ', '))
}

$cliRawVer = Get-BinaryVersionString -BinPath $resolvedJustDrop -RunVersionFlag
$svcRawVer = Get-BinaryVersionString -BinPath $resolvedService -RunVersionFlag
$restoreRawVer = Get-BinaryVersionString -BinPath $resolvedRestoreWifi -RunVersionFlag
$appRawVer = Get-BinaryVersionString -BinPath $resolvedApp

$EnvMeta = [ordered]@{
    os_caption              = ''
    os_version              = ''
    os_build                = ''
    os_display_version      = ''
    os_ubr                  = $null
    powershell_edition      = [string]$PSVersionTable.PSEdition
    powershell_version      = [string]$PSVersionTable.PSVersion
    bundle_layout           = [string]$BundlePaths.Layout
    adapter_chipset         = ''
    adapter_bus             = ''
    adapter_tier            = ''
    oem_driver_version      = ''
    oem_driver_provider     = ''
    cli_version             = $cliRawVer
    service_version         = $svcRawVer
    running_service_version = ''
    version_match           = $null
    restore_wifi_version    = $restoreRawVer
    app_version             = $appRawVer
    git_commit              = ''
}

try {
    $gitCmd = Get-Command -Name 'git' -ErrorAction SilentlyContinue
    if ($null -ne $gitCmd) {
        $gitOut = & $gitCmd.Source -C $script:RepoRoot rev-parse --short HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace([string]$gitOut)) {
            $EnvMeta.git_commit = ([string]$gitOut).Trim()
        }
    }
} catch {
    # 压缩包测试环境无 .git 属正常
}

$StageResults = [ordered]@{}
foreach ($stName in @('env', 'loopback', 'live', 'soak', 'memory', 'sleep', 'cleanup')) {
    $defaultMetrics = [ordered]@{}
    if ($stName -eq 'live' -or $stName -eq 'soak') {
        $defaultMetrics = [ordered]@{
            direction      = 'windows_to_apple'
            execution_kind = 'automated'
        }
    }
    $StageResults[$stName] = [ordered]@{
        verdict       = 'SKIP'
        duration_secs = 0.0
        reason        = '未执行'
        metrics       = $defaultMetrics
        raw_files     = @()
    }
}

$script:LastRadioProbeObj = $null
$script:LastServiceStatusObj = $null
$script:SelectedPeer = $Peer.Trim()
$script:EffectiveRadioMode = if ($RadioMode -eq 'auto') { 'pcie' } else { $RadioMode }
$script:ResolvedLogPath = ''
$script:ResolvedBenchLogPaths = ConvertTo-SafeArray $null
$script:DiagZeroPiiLeaked = $null
$script:PreflightTakeoverAllowed = $false
$script:PreflightBlockReason = '尚未完成前置门禁检查'
$script:PcieTakeoverAttempted = $false
$script:InitialLiveState = Get-LiveWifiAndRegProxyState -LogPathHint $LogPath
$FatalStageException = ''
# 测试前原厂 Wi-Fi 已存在但未联网（例如只用网线）时无法证明“恢复联网”，相关阶段最高只判 PARTIAL
$initWifiSnapshot = ConvertTo-SafeArray $script:InitialLiveState.WifiNetAdapters
$script:InitialWifiNotConnected = ($initWifiSnapshot.Count -gt 0) -and
    (($initWifiSnapshot | Where-Object { $_.Status -ieq 'Up' } | Measure-Object).Count -eq 0)
if ($script:InitialWifiNotConnected) {
    Write-StageWarn '原厂 Wi-Fi 当前未联网，sleep/cleanup 将无法验证恢复联网（最高 PARTIAL）。建议先连上 Wi-Fi 再重新运行。'
}

# ============================================================================
# 7 个阶段主体执行（由 try/finally 包裹确保 cleanup 与报告落盘必定执行）
# ============================================================================

try {
    # ------------------------------------------------------------------------
    # Stage a: env (环境、服务版本/路径一致性与初始脏接管前置门禁)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('env')) {
        $StageResults['env'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = '用户通过 -Skip env 跳过'
            metrics       = [ordered]@{}
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'env' -Verdict 'SKIP' -Reason '用户通过 -Skip env 跳过'
    } else {
        Write-Banner 'Stage 1/7 [env]: 环境、硬件兼容、服务一致性与前置门禁检查'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            if (Test-CommandExists -Name 'Get-CimInstance') {
                try {
                    $osInfos = ConvertTo-SafeArray (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue)
                    if ($osInfos.Count -gt 0) {
                        $osInfo = $osInfos[0]
                        $EnvMeta.os_caption = [string](Get-JsonProp $osInfo 'Caption' '')
                        $EnvMeta.os_version = [string](Get-JsonProp $osInfo 'Version' '')
                        $EnvMeta.os_build = [string](Get-JsonProp $osInfo 'BuildNumber' '')
                    }
                } catch {
                    # Ignore CIM errors
                }
            }
            try {
                if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion') {
                    $ntKey = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
                    if ($null -ne $ntKey) {
                        $EnvMeta.os_display_version = [string](Get-JsonProp $ntKey 'DisplayVersion' '')
                        $ubrVal = Get-JsonProp $ntKey 'UBR' $null
                        if ($null -ne $ubrVal) { $EnvMeta.os_ubr = [int]$ubrVal }
                    }
                }
            } catch {
                # Non-Windows hosts do not expose HKLM:
            }

            # 1) justdrop diag --lang zh-CN --export-redacted <dir> --json
            $diagArgs = New-Object System.Collections.Generic.List[string]
            $diagArgs.Add('diag')
            $diagArgs.Add('--lang')
            $diagArgs.Add('zh-CN')
            $diagArgs.Add('--export-redacted')
            $diagArgs.Add($DiagRedactedDir)
            if ($AllowExperimentalTier3) {
                $diagArgs.Add('--allow-experimental-tier3')
            }
            $diagArgs.Add('--json')

            $diagRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $diagArgs.ToArray()
            $diagObj = ConvertFrom-JsonSafe -Text $diagRes.StdOut
            if ($null -ne $diagObj) {
                Seed-RedactFromDiagObject -DiagObj $diagObj
            }
            if (-not [string]::IsNullOrWhiteSpace($diagRes.StdErr)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'diag.stderr.log') -Content $diagRes.StdErr
            }

            $exportedBundle = Get-JsonProp $diagObj 'exported_bundle'
            $zeroPiiLeaked = [bool](Get-JsonProp $exportedBundle 'zero_pii_leaked' $false)
            $script:DiagZeroPiiLeaked = $zeroPiiLeaked
            $redactedReportPath = Join-Path $DiagRedactedDir 'diagnostic-report.json'
            $redactedDiagObj = $null
            if (Test-Path -LiteralPath $redactedReportPath -PathType Leaf) {
                $redactedDiagObj = ConvertFrom-JsonSafe -Text ([System.IO.File]::ReadAllText($redactedReportPath, $script:Utf8NoBom))
            }

            $diagVerdict = [string](Get-JsonProp $diagObj 'verdict' (Get-JsonProp $redactedDiagObj 'verdict' 'unknown'))
            $bestTier = [string](Get-JsonProp $diagObj 'best_tier' (Get-JsonProp $redactedDiagObj 'best_tier' ''))
            $recMode = [string](Get-JsonProp $diagObj 'recommended_mode' (Get-JsonProp $redactedDiagObj 'recommended_mode' ''))
            $bleObj = Get-JsonProp $diagObj 'ble'
            $blePerip = [bool](Get-JsonProp $bleObj 'is_peripheral_role_supported' $false)
            $bleOn = [bool](Get-JsonProp $bleObj 'is_radio_on' $false)

            # 2) justdrop radio-probe --json
            $rpRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('radio-probe', '--json')
            $rpObj = ConvertFrom-JsonSafe -Text $rpRes.StdOut
            $script:LastRadioProbeObj = $rpObj
            if (-not [string]::IsNullOrWhiteSpace($rpRes.StdOut)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'radio-probe.json') -Content $rpRes.StdOut
            }
            if (-not [string]::IsNullOrWhiteSpace($rpRes.StdErr)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'radio-probe.stderr.log') -Content $rpRes.StdErr
            }

            $usbAdapters = ConvertTo-SafeArray (Get-JsonProp $rpObj 'adapters')
            $pcieAdapters = ConvertTo-SafeArray (Get-JsonProp $rpObj 'pcie_adapters')

            # 3) justdrop service-status --lang zh-CN --json + 实际运行中服务路径/版本检查
            $ssRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
            $ssObj = ConvertFrom-JsonSafe -Text $ssRes.StdOut
            $script:LastServiceStatusObj = $ssObj
            $svcStatusInner = Get-JsonProp $ssObj 'status'
            $devName = [string](Get-JsonProp $ssObj 'device_name' (Get-JsonProp $svcStatusInner 'device_name' ''))
            if (-not [string]::IsNullOrWhiteSpace($devName)) {
                [void](Register-RedactSecret -Kind 'HOST' -RawValue $devName)
            }
            if (-not [string]::IsNullOrWhiteSpace($ssRes.StdOut)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'service-status.json') -Content $ssRes.StdOut
            }

            $svcInspect = Get-ActiveRunningServiceInspection `
                -CliBinPath $resolvedJustDrop `
                -CliRawVersion $EnvMeta.cli_version `
                -BundleServiceBinPath $resolvedService `
                -ServiceStatusObj $ssObj

            $scmStatus = $svcInspect.ScmStatus
            if (-not [string]::IsNullOrWhiteSpace($svcInspect.ActiveRawVersion)) {
                $EnvMeta.running_service_version = $svcInspect.ActiveRawVersion
                if ([string]::IsNullOrWhiteSpace($EnvMeta.service_version)) {
                    $EnvMeta.service_version = $svcInspect.ActiveRawVersion
                }
            }
            $EnvMeta.version_match = [bool]($svcInspect.VersionMatched -and $svcInspect.PathMatched)

            $svcRunning = ($ssRes.ExitCode -eq 0) -and [bool](Get-JsonProp $ssObj 'running' $false)
            $svcState = [string](Get-JsonProp $svcStatusInner 'state' 'Offline')
            $svcCrashMarkerRpc = [bool](Get-JsonProp $svcStatusInner 'crash_marker_present' $false)

            $logInfo = Resolve-ServiceLogInfo -ExplicitLogPath $LogPath -ServiceStatusObj $ssObj
            $script:ResolvedLogPath = $logInfo.PrimaryLogPath
            $script:ResolvedBenchLogPaths = ConvertTo-SafeArray $logInfo.BenchLogPaths
            $script:EffectiveRadioMode = Resolve-EffectiveRadioMode -RequestedMode $RadioMode -RadioProbeObj $rpObj

            # 4) 实时 PnP 驱动绑定与初始脏接管核验
            $liveState = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
            if ($null -eq $script:InitialLiveState) {
                $script:InitialLiveState = $liveState
            }
            Write-RedactedJsonFile -Path (Join-Path $RawDir 'pnp-binding.json') -Data $liveState

            $initialCrashMarkerAny = $liveState.CrashMarkerPresent -or $svcCrashMarkerRpc -or $liveState.DirtyRollbackPresent
            $serviceNotActivelyRunningRadio = (-not $svcRunning) -or ($svcState -notin @('Running_PCIe', 'Running_USB'))
            $dirtyInitialTakeover = $serviceNotActivelyRunningRadio -and (($liveState.RegProxyBoundCount -gt 0) -or $initialCrashMarkerAny)

            # 填充主力适配器元信息
            $diagAdapters = ConvertTo-SafeArray (Get-JsonProp $diagObj 'adapters')
            foreach ($ad in $diagAdapters) {
                $tierStr = [string](Get-JsonProp $ad 'tier' '')
                if ($tierStr -in @('tier1', 'tier2', 'tier3')) {
                    $EnvMeta.adapter_chipset = [string](Get-JsonProp $ad 'chipset' '')
                    $EnvMeta.adapter_bus = [string](Get-JsonProp $ad 'bus' '')
                    $EnvMeta.adapter_tier = $tierStr
                    $EnvMeta.oem_driver_version = [string](Get-JsonProp $ad 'driver_version' '')
                    $EnvMeta.oem_driver_provider = [string](Get-JsonProp $ad 'driver_provider' '')
                    break
                }
            }
            if ([string]::IsNullOrWhiteSpace($EnvMeta.adapter_chipset) -and $pcieAdapters.Count -gt 0) {
                $EnvMeta.adapter_chipset = [string](Get-JsonProp $pcieAdapters[0] 'chipset_name' '')
                $EnvMeta.adapter_bus = 'pci'
                $EnvMeta.adapter_tier = if ([bool](Get-JsonProp $pcieAdapters[0] 'experimental' $false)) { 'tier3' } else { 'tier2' }
            } elseif ([string]::IsNullOrWhiteSpace($EnvMeta.adapter_chipset) -and $usbAdapters.Count -gt 0) {
                $EnvMeta.adapter_chipset = [string](Get-JsonProp $usbAdapters[0] 'chipset_name' '')
                $EnvMeta.adapter_bus = 'usb'
                $EnvMeta.adapter_tier = 'tier1'
            }

            $diagOk = ($diagRes.ExitCode -eq 0) -and (($diagVerdict -eq 'ready') -or ($AllowReceiveOnlyEnv -and $diagVerdict -eq 'receive_only'))
            $passed = $diagOk -and
                $zeroPiiLeaked -and
                ($rpRes.ExitCode -eq 0) -and
                $svcRunning -and
                $svcInspect.PathMatched -and
                $svcInspect.VersionMatched -and
                (-not $dirtyInitialTakeover)

            $reasons = New-Object System.Collections.Generic.List[string]
            if (-not $diagOk) { $reasons.Add("diag.verdict=$diagVerdict (exit=$($diagRes.ExitCode))") }
            if (-not $zeroPiiLeaked) { $reasons.Add('diag 脱敏自检未通过 (zero_pii_leaked=false)') }
            if ($rpRes.ExitCode -ne 0) { $reasons.Add("radio-probe exit=$($rpRes.ExitCode)") }
            if (-not $svcRunning) { $reasons.Add("JustDropService 未就绪 (SCM=$scmStatus)") }
            foreach ($mr in (ConvertTo-SafeArray $svcInspect.MismatchReasons)) {
                $reasons.Add([string]$mr)
            }
            if ($dirtyInitialTakeover) {
                $reasons.Add("启动前检测到异常残留脏接管状态 (service_state=$svcState, regproxy_bound=$($liveState.RegProxyBoundCount), crash_marker=$initialCrashMarkerAny)")
            }

            $verdict = if ($passed) { 'PASS' } else { 'FAIL' }
            $reasonText = if ($passed) {
                "OS Build $($EnvMeta.os_build), diag=$diagVerdict, adapter=$($EnvMeta.adapter_chipset), service=$svcState (v$($svcInspect.CliPureVersion)), zero_pii_leaked=true"
            } else {
                ($reasons.ToArray() -join '; ')
            }

            $script:PreflightTakeoverAllowed = $passed
            $script:PreflightBlockReason = if ($passed) { '' } else { $reasonText }

            $sw.Stop()
            $StageResults['env'] = [ordered]@{
                verdict       = $verdict
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = $reasonText
                metrics       = [ordered]@{
                    diag_verdict                = $diagVerdict
                    zero_pii_leaked             = $zeroPiiLeaked
                    best_tier                   = $bestTier
                    recommended_mode            = $recMode
                    ble_peripheral_supported    = $blePerip
                    ble_radio_on                = $bleOn
                    service_running             = $svcRunning
                    service_state               = $svcState
                    scm_service_status          = $scmStatus
                    cli_pure_version            = $svcInspect.CliPureVersion
                    running_service_pure_version = $svcInspect.ActivePureVersion
                    service_version_matched     = $svcInspect.VersionMatched
                    service_path_matched        = $svcInspect.PathMatched
                    regproxy_bound_initial      = ($liveState.RegProxyBoundCount -gt 0)
                    regproxy_bound_count        = $liveState.RegProxyBoundCount
                    crash_marker_initial        = $initialCrashMarkerAny
                    dirty_takeover_initial      = $dirtyInitialTakeover
                    preflight_takeover_allowed  = $script:PreflightTakeoverAllowed
                    usb_adapter_count           = $usbAdapters.Count
                    pcie_adapter_count          = $pcieAdapters.Count
                    effective_radio_mode        = $script:EffectiveRadioMode
                    resolved_log_path_found     = (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath))
                }
                raw_files     = @(
                    'diag-redacted/diagnostic-report.json',
                    'diag-redacted/diagnostic-summary.md',
                    'raw/radio-probe.json',
                    'raw/service-status.json',
                    'raw/pnp-binding.json'
                )
            }
            Write-StageVerdict -StageName 'env' -Verdict $verdict -Reason $reasonText
        } catch {
            $sw.Stop()
            $msg = $_.Exception.Message
            $script:PreflightTakeoverAllowed = $false
            $script:PreflightBlockReason = "env 阶段异常: $msg"
            $StageResults['env'] = [ordered]@{
                verdict       = 'FAIL'
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = "env 阶段异常: $msg"
                metrics       = [ordered]@{
                    preflight_takeover_allowed = $false
                }
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'env' -Verdict 'FAIL' -Reason $msg
        }
    }

    # 若用户指定了 -Skip env 且后续需要执行任一无线电接管阶段（live / soak / sleep），执行轻量前置核验门禁
    $willRunAnyTakeoverStage = (-not $SkipSet.Contains('live')) -or
        (-not $SkipSet.Contains('soak')) -or
        ((-not $SkipSet.Contains('sleep')) -and (-not $NonInteractive))

    if ($SkipSet.Contains('env') -and $willRunAnyTakeoverStage) {
        try {
            $pfReasons = New-Object System.Collections.Generic.List[string]

            $ssQuickRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
            $ssQuickObj = ConvertFrom-JsonSafe -Text $ssQuickRes.StdOut
            $script:LastServiceStatusObj = $ssQuickObj
            $quickRunning = ($ssQuickRes.ExitCode -eq 0) -and [bool](Get-JsonProp $ssQuickObj 'running' $false)
            $quickInner = Get-JsonProp $ssQuickObj 'status'
            $quickState = [string](Get-JsonProp $quickInner 'state' 'Offline')
            $quickMarkerRpc = [bool](Get-JsonProp $quickInner 'crash_marker_present' $false)

            $logInfoQuick = Resolve-ServiceLogInfo -ExplicitLogPath $LogPath -ServiceStatusObj $ssQuickObj
            $script:ResolvedLogPath = $logInfoQuick.PrimaryLogPath
            $script:ResolvedBenchLogPaths = ConvertTo-SafeArray $logInfoQuick.BenchLogPaths

            if ($RadioMode -eq 'auto' -and $null -eq $script:LastRadioProbeObj) {
                $rpQuickRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('radio-probe', '--json')
                if ($rpQuickRes.ExitCode -eq 0) {
                    $script:LastRadioProbeObj = ConvertFrom-JsonSafe -Text $rpQuickRes.StdOut
                } else {
                    $pfReasons.Add("radio-probe exit=$($rpQuickRes.ExitCode)")
                }
            }
            $script:EffectiveRadioMode = Resolve-EffectiveRadioMode -RequestedMode $RadioMode -RadioProbeObj $script:LastRadioProbeObj

            $quickInspect = Get-ActiveRunningServiceInspection `
                -CliBinPath $resolvedJustDrop `
                -CliRawVersion $EnvMeta.cli_version `
                -BundleServiceBinPath $resolvedService `
                -ServiceStatusObj $ssQuickObj
            $EnvMeta.version_match = [bool]($quickInspect.VersionMatched -and $quickInspect.PathMatched)
            if (-not [string]::IsNullOrWhiteSpace($quickInspect.ActiveRawVersion)) {
                $EnvMeta.running_service_version = $quickInspect.ActiveRawVersion
            }

            if (-not $quickRunning) {
                $pfReasons.Add("JustDropService 未运行 (SCM=$($quickInspect.ScmStatus))")
            }
            foreach ($qmr in (ConvertTo-SafeArray $quickInspect.MismatchReasons)) {
                $pfReasons.Add([string]$qmr)
            }

            $quickLive = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
            $quickNotRunningRadio = (-not $quickRunning) -or ($quickState -notin @('Running_PCIe', 'Running_USB'))
            if ($quickNotRunningRadio -and ($quickLive.RegProxyBoundCount -gt 0 -or $quickLive.CrashMarkerPresent -or $quickMarkerRpc -or $quickLive.DirtyRollbackPresent)) {
                $pfReasons.Add("启动前存在残留脏接管状态 (regproxy=$($quickLive.RegProxyBoundCount), crash_marker=$($quickLive.CrashMarkerPresent -or $quickMarkerRpc))")
            }

            $diagQuickArgs = New-Object System.Collections.Generic.List[string]
            $diagQuickArgs.Add('diag')
            $diagQuickArgs.Add('--lang')
            $diagQuickArgs.Add('zh-CN')
            if ($AllowExperimentalTier3) {
                $diagQuickArgs.Add('--allow-experimental-tier3')
            }
            $diagQuickArgs.Add('--json')
            $diagQuickRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $diagQuickArgs.ToArray()
            $diagQuickObj = ConvertFrom-JsonSafe -Text $diagQuickRes.StdOut
            if ($null -ne $diagQuickObj) {
                Seed-RedactFromDiagObject -DiagObj $diagQuickObj
            }
            $diagQuickVerdict = [string](Get-JsonProp $diagQuickObj 'verdict' 'unknown')
            $diagQuickOk = ($diagQuickRes.ExitCode -eq 0) -and (($diagQuickVerdict -eq 'ready') -or ($AllowReceiveOnlyEnv -and $diagQuickVerdict -eq 'receive_only'))
            if (-not $diagQuickOk) {
                $pfReasons.Add("diag.verdict=$diagQuickVerdict (exit=$($diagQuickRes.ExitCode))")
            }

            $pfArr = $pfReasons.ToArray()
            if ($pfArr.Length -eq 0) {
                $script:PreflightTakeoverAllowed = $true
                $script:PreflightBlockReason = ''
            } else {
                $script:PreflightTakeoverAllowed = $false
                $script:PreflightBlockReason = ($pfArr -join '; ')
                Write-StageWarn "轻量前置门禁未通过，后续阶段将拒绝调用 justdrop enable 接管网卡: $($script:PreflightBlockReason)"
            }
        } catch {
            $script:PreflightTakeoverAllowed = $false
            $script:PreflightBlockReason = "轻量前置核验异常: $($_.Exception.Message)"
            Write-StageWarn $script:PreflightBlockReason
        }
    }

    # ------------------------------------------------------------------------
    # Stage b: loopback (无硬件环回基线)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('loopback')) {
        $StageResults['loopback'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = '用户通过 -Skip loopback 跳过'
            metrics       = [ordered]@{}
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'loopback' -Verdict 'SKIP' -Reason '用户通过 -Skip loopback 跳过'
    } else {
        Write-Banner 'Stage 2/7 [loopback]: 无硬件环回基线基准测试'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $lbArgs = @('bench', '--mode', 'loopback', '--sizes', $LoopbackSizes, '--repeat', ([string]$LoopbackRepeat), '--json')
            $lbRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $lbArgs -StreamStderr
            if (-not [string]::IsNullOrWhiteSpace($lbRes.StdOut)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'loopback-bench.json') -Content $lbRes.StdOut
            }
            if (-not [string]::IsNullOrWhiteSpace($lbRes.StdErr)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'loopback-bench.stderr.log') -Content $lbRes.StdErr
            }
            $lbObj = ConvertFrom-JsonSafe -Text $lbRes.StdOut
            if ($null -eq $lbObj) {
                throw "loopback bench 未返回有效 JSON (exit=$($lbRes.ExitCode))"
            }

            $lbPassedFlag = [bool](Get-JsonProp $lbObj 'passed' $false)
            $awdlMock = Get-JsonProp $lbObj 'awdl_mock'
            $awdlPassed = [bool](Get-JsonProp $awdlMock 'passed' $false)
            $awdlPeerUpMs = [int64](Get-JsonProp $awdlMock 'peer_up_ms' 0)
            $overallAvgRaw = [double](Get-JsonProp $lbObj 'overall_avg_mb_s' 0.0)
            $overallAvg = [Math]::Round($overallAvgRaw, 2)

            $sizeSummaryList = New-Object System.Collections.Generic.List[object]
            $lbCountOk = $true
            $returnedLbSizes = ConvertTo-SafeArray (Get-JsonProp $lbObj 'sizes')
            if ($returnedLbSizes.Count -ne $NormalizedLoopbackSizes.Count) {
                $lbCountOk = $false
            }
            foreach ($s in $returnedLbSizes) {
                $repLb = [int](Get-JsonProp $s 'repeat' 0)
                $sucLb = [int](Get-JsonProp $s 'succeeded' 0)
                $faiLb = [int](Get-JsonProp $s 'failed' 0)
                if ($repLb -ne $LoopbackRepeat -or ($sucLb + $faiLb) -ne $LoopbackRepeat -or $faiLb -gt 0) {
                    $lbCountOk = $false
                }
                $sizeSummaryList.Add([ordered]@{
                    size_label     = [string](Get-JsonProp $s 'size_label' '')
                    size_bytes     = [int64](Get-JsonProp $s 'size_bytes' 0)
                    repeat         = $repLb
                    succeeded      = $sucLb
                    failed         = $faiLb
                    min_mb_s       = [Math]::Round([double](Get-JsonProp $s 'min_mb_s' 0.0), 2)
                    p50_mb_s       = [Math]::Round([double](Get-JsonProp $s 'p50_mb_s' 0.0), 2)
                    avg_mb_s       = [Math]::Round([double](Get-JsonProp $s 'avg_mb_s' 0.0), 2)
                    p95_mb_s       = [Math]::Round([double](Get-JsonProp $s 'p95_mb_s' 0.0), 2)
                    max_mb_s       = [Math]::Round([double](Get-JsonProp $s 'max_mb_s' 0.0), 2)
                    p50_elapsed_ms = [int64](Get-JsonProp $s 'p50_elapsed_ms' 0)
                    p95_elapsed_ms = [int64](Get-JsonProp $s 'p95_elapsed_ms' 0)
                })
            }

            $ok = ($lbRes.ExitCode -eq 0) -and $lbPassedFlag -and $awdlPassed -and $lbCountOk -and ($overallAvgRaw -ge $MinLoopbackAvgMbS)
            $verdict = if ($ok) { 'PASS' } else { 'FAIL' }
            $reasonText = if ($ok) {
                "overall_avg=$overallAvg MB/s (>= $MinLoopbackAvgMbS), awdl_mock=PASS (${awdlPeerUpMs}ms)"
            } else {
                "exit=$($lbRes.ExitCode), passed=$lbPassedFlag, awdl_mock=$awdlPassed, repeat_ok=$lbCountOk, overall_avg=$overallAvgRaw MB/s (阈值 >= $MinLoopbackAvgMbS)"
            }

            $sw.Stop()
            $StageResults['loopback'] = [ordered]@{
                verdict       = $verdict
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = $reasonText
                metrics       = [ordered]@{
                    passed           = $lbPassedFlag
                    awdl_mock_passed = $awdlPassed
                    awdl_peer_up_ms  = $awdlPeerUpMs
                    overall_avg_mb_s = $overallAvg
                    sizes            = $sizeSummaryList.ToArray()
                }
                raw_files     = @('raw/loopback-bench.json')
            }
            Write-StageVerdict -StageName 'loopback' -Verdict $verdict -Reason $reasonText
        } catch {
            $sw.Stop()
            $msg = $_.Exception.Message
            $StageResults['loopback'] = [ordered]@{
                verdict       = 'FAIL'
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = "loopback 阶段异常: $msg"
                metrics       = [ordered]@{}
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'loopback' -Verdict 'FAIL' -Reason $msg
        }
    }

    # ------------------------------------------------------------------------
    # Stage c: live (真机多档体积 Windows->Apple 单向发送吞吐矩阵)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('live')) {
        $StageResults['live'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = '用户通过 -Skip live 跳过'
            metrics       = [ordered]@{
                direction      = 'windows_to_apple'
                execution_kind = 'automated'
            }
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'live' -Verdict 'SKIP' -Reason '用户通过 -Skip live 跳过'
    } elseif (-not $script:PreflightTakeoverAllowed) {
        $blockedVerdict = if ($StageResults['env']['verdict'] -eq 'FAIL') { 'SKIP' } else { 'FAIL' }
        $blockedWhy = "前置门禁未通过，拒绝调用 justdrop enable 接管网卡: $($script:PreflightBlockReason)"
        $StageResults['live'] = [ordered]@{
            verdict       = $blockedVerdict
            duration_secs = 0.0
            reason        = $blockedWhy
            metrics       = [ordered]@{
                direction          = 'windows_to_apple'
                execution_kind     = 'automated'
                blocked_by_preflight = $true
            }
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'live' -Verdict $blockedVerdict -Reason $blockedWhy
    } else {
        Write-Banner 'Stage 3/7 [live]: 真机多档体积吞吐矩阵 (Windows -> Apple, bench --mode live)'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            [void](Ensure-AirDropEnabled -JustDropPath $resolvedJustDrop -EffectiveMode $script:EffectiveRadioMode)
            # 激活无线电后服务可能刚创建日志文件，刷新一次日志路径
            if ($script:ResolvedBenchLogPaths.Count -eq 0) {
                $ssRefresh = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
                $logRefresh = Resolve-ServiceLogInfo -ExplicitLogPath $LogPath -ServiceStatusObj (ConvertFrom-JsonSafe -Text $ssRefresh.StdOut)
                $script:ResolvedLogPath = $logRefresh.PrimaryLogPath
                $script:ResolvedBenchLogPaths = ConvertTo-SafeArray $logRefresh.BenchLogPaths
            }

            $peerPick = Select-LivePeer -JustDropPath $resolvedJustDrop -ExplicitPeer $script:SelectedPeer
            if ($peerPick.Skipped -or [string]::IsNullOrWhiteSpace($peerPick.Peer)) {
                $sw.Stop()
                $skipWhy = if ($NonInteractive) { '非交互模式下未提供 -Peer 且未发现对端设备' } else { '操作员选择跳过真机吞吐矩阵' }
                $StageResults['live'] = [ordered]@{
                    verdict       = 'SKIP'
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = $skipWhy
                    metrics       = [ordered]@{
                        direction      = 'windows_to_apple'
                        execution_kind = 'automated'
                    }
                    raw_files     = @()
                }
                Write-StageVerdict -StageName 'live' -Verdict 'SKIP' -Reason $skipWhy
            } else {
                $script:SelectedPeer = $peerPick.Peer
                $peerKind = if ($script:SelectedPeer -match '(?i)fe80:') { 'IP' } else { 'PEER' }
                $peerRedacted = Register-RedactSecret -Kind $peerKind -RawValue $script:SelectedPeer
                $requirePcieTel = ($script:EffectiveRadioMode -eq 'pcie')

                $liveRawFiles = New-Object System.Collections.Generic.List[string]
                $liveSizeRows = New-Object System.Collections.Generic.List[object]
                $liveFailReasons = New-Object System.Collections.Generic.List[string]
                $validWindowTelSummaries = New-Object System.Collections.Generic.List[object]
                $allTelSummaries = New-Object System.Collections.Generic.List[object]

                $totalAttempted = 0
                $totalSucceeded = 0
                $totalFailed = 0
                $totalBytes = [int64]0
                $totalElapsedMs = [int64]0
                $peakEffectiveMbS = 0.0
                $userAbortedLive = $false
                $reqSizesArr = $NormalizedLiveSizes.ToArray()

                foreach ($sz in $reqSizesArr) {
                    $act = Wait-OperatorEnter `
                        -ZhPrompt "即将发送 $sz 测试文件（共 $LiveRepeat 次，方向 Windows -> Apple）到对端设备。请在 iPhone/Mac 上保持亮屏，弹窗出现后点击【接受】。" `
                        -EnPrompt "About to send $sz payload ($LiveRepeat iteration(s), Windows -> Apple) to target peer. Keep your iPhone/Mac awake and tap Accept when AirDrop prompts." `
                        -AllowSkip
                    if ($act -eq 'skip') {
                        $userAbortedLive = $true
                        break
                    }

                    $bArgs = New-Object System.Collections.Generic.List[string]
                    $bArgs.Add('bench')
                    $bArgs.Add('--mode')
                    $bArgs.Add('live')
                    $bArgs.Add('--peer')
                    $bArgs.Add($script:SelectedPeer)
                    $bArgs.Add('--sizes')
                    $bArgs.Add($sz)
                    $bArgs.Add('--repeat')
                    $bArgs.Add([string]$LiveRepeat)
                    $bArgs.Add('--timeout-secs')
                    $bArgs.Add([string]$LiveTimeoutSecs)
                    foreach ($lp in $script:ResolvedBenchLogPaths) {
                        if (-not [string]::IsNullOrWhiteSpace([string]$lp)) {
                            $bArgs.Add('--log-path')
                            $bArgs.Add([string]$lp)
                        }
                    }
                    $bArgs.Add('--json')

                    Write-StageInfo "正在执行 live bench ($sz x $LiveRepeat)..."
                    $bRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $bArgs.ToArray() -StreamStderr
                    $rawFileName = "live-bench-$sz.json"
                    $rawRel = "raw/$rawFileName"
                    if (-not [string]::IsNullOrWhiteSpace($bRes.StdOut)) {
                        Write-RedactedTextFile -Path (Join-Path $RawDir $rawFileName) -Content $bRes.StdOut
                        $liveRawFiles.Add($rawRel)
                    }
                    if (-not [string]::IsNullOrWhiteSpace($bRes.StdErr)) {
                        Write-RedactedTextFile -Path (Join-Path $RawDir "live-bench-$sz.stderr.log") -Content $bRes.StdErr
                    }

                    $bObj = ConvertFrom-JsonSafe -Text $bRes.StdOut
                    if ($null -eq $bObj) {
                        throw "live bench ($sz) 未返回可解析 JSON (exit=$($bRes.ExitCode))"
                    }

                    if ($bRes.ExitCode -ne 0) {
                        $liveFailReasons.Add("live ($sz) 退出码非零 (exit=$($bRes.ExitCode))")
                    }
                    if (-not [bool](Get-JsonProp $bObj 'passed' $false)) {
                        $liveFailReasons.Add("live ($sz) passed=false")
                    }

                    $totalBytes += [int64](Get-JsonProp $bObj 'total_bytes_transferred' 0)
                    $totalElapsedMs += [int64](Get-JsonProp $bObj 'total_elapsed_ms' 0)

                    $telOne = Convert-TelemetryToSummary -TelemetryObj (Get-JsonProp $bObj 'telemetry' $null) -RequirePcieWindow $requirePcieTel
                    $allTelSummaries.Add($telOne)
                    if ([bool]$telOne['is_run_delta']) {
                        if ($null -ne $telOne['rpq_tx_fail_rate_pct'] -and [double]$telOne['rpq_tx_fail_rate_pct'] -gt $MaxRpqTxFailRatePct) {
                            $liveFailReasons.Add("live ($sz) rpq_tx_fail_rate=$($telOne['rpq_tx_fail_rate_pct'])% > 阈值 $MaxRpqTxFailRatePct%")
                        }
                        if ($null -ne $telOne['delta_tx_wp_stale_reclaimed'] -and [int64]$telOne['delta_tx_wp_stale_reclaimed'] -gt $MaxStaleWpReclaimedDelta) {
                            $liveFailReasons.Add("live ($sz) delta_tx_wp_stale_reclaimed=$($telOne['delta_tx_wp_stale_reclaimed']) > 阈值 $MaxStaleWpReclaimedDelta")
                        }
                        if ([bool]$telOne['window_valid']) {
                            $validWindowTelSummaries.Add($telOne)
                        }
                    }

                    $retSizes = ConvertTo-SafeArray (Get-JsonProp $bObj 'sizes')
                    if ($retSizes.Count -eq 0) {
                        $liveFailReasons.Add("live ($sz) 返回的 sizes 为空")
                    }
                    $matchedRequestedSize = $false
                    foreach ($s in $retSizes) {
                        $sLbl = [string](Get-JsonProp $s 'size_label' '')
                        if ($sLbl -ieq $sz -or $retSizes.Count -eq 1) {
                            $matchedRequestedSize = $true
                        }
                        $rep = [int](Get-JsonProp $s 'repeat' 0)
                        $suc = [int](Get-JsonProp $s 'succeeded' 0)
                        $fai = [int](Get-JsonProp $s 'failed' 0)
                        if ($rep -ne $LiveRepeat -or ($suc + $fai) -ne $LiveRepeat) {
                            $liveFailReasons.Add("live ($sz) 实际执行次数不符 (repeat=$rep, succeeded=$suc, failed=$fai, 期望 repeat=$LiveRepeat)")
                        }
                        if (Test-HasNonNullProp -Obj $s -Name 'runs') {
                            $runsList = ConvertTo-SafeArray (Get-JsonProp $s 'runs')
                            if ($runsList.Count -ne $LiveRepeat) {
                                $liveFailReasons.Add("live ($sz) runs 明细条数 ($($runsList.Count)) 与期望 repeat=$LiveRepeat 不符")
                            }
                        }
                        $totalAttempted += $rep
                        $totalSucceeded += $suc
                        $totalFailed += $fai

                        $avgWall = [double](Get-JsonProp $s 'avg_mb_s' 0.0)
                        $avgDp = Get-JsonProp $s 'avg_data_phase_mb_s' $null
                        $p50DpVal = Get-JsonProp $s 'p50_data_phase_mb_s' $null
                        $p95DpVal = Get-JsonProp $s 'p95_data_phase_mb_s' $null
                        $eff = if ($null -ne $avgDp -and [double]$avgDp -gt 0.0) { [double]$avgDp } else { $avgWall }
                        if ($suc -gt 0 -and $eff -gt $peakEffectiveMbS) {
                            $peakEffectiveMbS = $eff
                        }

                        $liveSizeRows.Add([ordered]@{
                            size_label          = if ([string]::IsNullOrWhiteSpace($sLbl)) { $sz } else { $sLbl }
                            size_bytes          = [int64](Get-JsonProp $s 'size_bytes' 0)
                            repeat              = $rep
                            succeeded           = $suc
                            failed              = $fai
                            min_mb_s            = [Math]::Round([double](Get-JsonProp $s 'min_mb_s' 0.0), 2)
                            p50_mb_s            = [Math]::Round([double](Get-JsonProp $s 'p50_mb_s' 0.0), 2)
                            avg_mb_s            = [Math]::Round($avgWall, 2)
                            p95_mb_s            = [Math]::Round([double](Get-JsonProp $s 'p95_mb_s' 0.0), 2)
                            max_mb_s            = [Math]::Round([double](Get-JsonProp $s 'max_mb_s' 0.0), 2)
                            avg_data_phase_mb_s = if ($null -ne $avgDp) { [Math]::Round([double]$avgDp, 2) } else { $null }
                            p50_data_phase_mb_s = if ($null -ne $p50DpVal) { [Math]::Round([double]$p50DpVal, 2) } else { $null }
                            p95_data_phase_mb_s = if ($null -ne $p95DpVal) { [Math]::Round([double]$p95DpVal, 2) } else { $null }
                            effective_mb_s      = [Math]::Round($eff, 2)
                            p50_elapsed_ms      = [int64](Get-JsonProp $s 'p50_elapsed_ms' 0)
                            p95_elapsed_ms      = [int64](Get-JsonProp $s 'p95_elapsed_ms' 0)
                        })
                    }
                    if (-not $matchedRequestedSize) {
                        $liveFailReasons.Add("live 返回结果缺少请求档位 '$sz'")
                    }
                }

                $sw.Stop()
                $liveRowsArr = $liveSizeRows.ToArray()
                $liveRawArr = $liveRawFiles.ToArray()

                if ($userAbortedLive -and $liveRowsArr.Length -eq 0) {
                    $StageResults['live'] = [ordered]@{
                        verdict       = 'SKIP'
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = '操作员在确认步骤跳过 live 吞吐矩阵'
                        metrics       = [ordered]@{
                            direction      = 'windows_to_apple'
                            execution_kind = 'automated'
                        }
                        raw_files     = $liveRawArr
                    }
                    Write-StageVerdict -StageName 'live' -Verdict 'SKIP' -Reason '操作员在确认步骤跳过 live 吞吐矩阵'
                } else {
                    $overallWallAvg = if ($totalBytes -gt 0 -and $totalElapsedMs -gt 0) {
                        [Math]::Round(($totalBytes / 1048576.0) / ($totalElapsedMs / 1000.0), 2)
                    } else { 0.0 }
                    $peakRound = [Math]::Round($peakEffectiveMbS, 2)

                    $expectedTotalRuns = $reqSizesArr.Length * $LiveRepeat
                    if (-not $userAbortedLive -and $liveRowsArr.Length -lt $reqSizesArr.Length) {
                        $liveFailReasons.Add("live 实际完成档位数 ($($liveRowsArr.Length)) 少于请求档位数 ($($reqSizesArr.Length))")
                    }
                    if ($totalFailed -gt 0) {
                        $liveFailReasons.Add("live 存在失败传输 (failed=$totalFailed)")
                    }
                    if (-not $userAbortedLive -and $totalSucceeded -ne $expectedTotalRuns) {
                        $liveFailReasons.Add("live 成功总次数 ($totalSucceeded) 与期望总次数 ($expectedTotalRuns) 不符")
                    }
                    if ($peakEffectiveMbS -lt $MinLiveThroughputMbS) {
                        $liveFailReasons.Add("峰值有效吞吐 $peakEffectiveMbS MB/s < 阈值 $MinLiveThroughputMbS MB/s")
                    }

                    # 构造聚合 telemetry 摘要（仅当至少一个档位具备真实有效窗口样本 >=2 时才标记有效窗口）
                    $validTelArr = $validWindowTelSummaries.ToArray()
                    $allTelArr = $allTelSummaries.ToArray()
                    $telSummary = if ($validTelArr.Length -gt 0) {
                        $baseTel = ConvertTo-OrderedCopy -Obj $validTelArr[$validTelArr.Length - 1]
                        $sumDone = [int64]0
                        $sumFail = [int64]0
                        $sumWp = [int64]0
                        $sumRing = [int64]0
                        $sumWarn = [int64]0
                        $maxSamples = 0
                        foreach ($vt in $validTelArr) {
                            $sumDone += [int64]$vt['delta_rpq_tx_done']
                            $sumFail += [int64]$vt['delta_rpq_tx_fail']
                            $sumWp += [int64]$vt['delta_tx_wp_stale_reclaimed']
                            if ($null -ne $vt['delta_tx_ring_full']) { $sumRing += [int64]$vt['delta_tx_ring_full'] }
                            if ($null -ne $vt['stale_reclaim_warn_events']) { $sumWarn += [int64]$vt['stale_reclaim_warn_events'] }
                            if ([int]$vt['samples'] -gt $maxSamples) { $maxSamples = [int]$vt['samples'] }
                        }
                        $totRpq = $sumDone + $sumFail
                        $aggFailPct = if ($totRpq -gt 0) { [Math]::Round(($sumFail * 100.0) / $totRpq, 8) } else { 0.0 }
                        $baseTel['samples'] = $maxSamples
                        $baseTel['delta_rpq_tx_done'] = $sumDone
                        $baseTel['delta_rpq_tx_fail'] = $sumFail
                        $baseTel['delta_tx_wp_stale_reclaimed'] = $sumWp
                        $baseTel['delta_tx_ring_full'] = $sumRing
                        $baseTel['stale_reclaim_warn_events'] = $sumWarn
                        $baseTel['rpq_tx_fail_rate_pct'] = $aggFailPct
                        if ($aggFailPct -gt $MaxRpqTxFailRatePct) {
                            $liveFailReasons.Add("聚合 rpq_tx_fail_rate=${aggFailPct}% > 阈值 ${MaxRpqTxFailRatePct}%")
                        }
                        if ($sumWp -gt $MaxStaleWpReclaimedDelta) {
                            $liveFailReasons.Add("聚合 delta_tx_wp_stale_reclaimed=$sumWp > 阈值 $MaxStaleWpReclaimedDelta")
                        }
                        $baseTel
                    } elseif ($allTelArr.Length -gt 0) {
                        $allTelArr[$allTelArr.Length - 1]
                    } else {
                        Convert-TelemetryToSummary -TelemetryObj $null -RequirePcieWindow $requirePcieTel
                    }

                    $failArr = $liveFailReasons.ToArray()
                    $verdict = 'PASS'
                    $reasonText = ''
                    if ($failArr.Length -gt 0) {
                        $verdict = 'FAIL'
                        $reasonText = ($failArr -join '; ')
                    } elseif ($userAbortedLive) {
                        $verdict = 'PARTIAL'
                        $reasonText = "操作员中途停止后续档位 ($($liveRowsArr.Length)/$($reqSizesArr.Length) 档完成), 已测峰值有效吞吐=$peakRound MB/s"
                    } elseif ($requirePcieTel -and (-not [bool]$telSummary['window_valid'])) {
                        $verdict = 'PARTIAL'
                        $reasonText = "$totalSucceeded/$totalAttempted 成功, 峰值有效吞吐=$peakRound MB/s，但缺少有效 PCIe 窗口遥测证据: $($telSummary['invalid_reason'])"
                    } else {
                        $verdict = 'PASS'
                        $reasonText = "$totalSucceeded/$totalAttempted 成功, 峰值有效吞吐=$peakRound MB/s (>= $MinLiveThroughputMbS MB/s)"
                    }

                    $StageResults['live'] = [ordered]@{
                        verdict       = $verdict
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = $reasonText
                        metrics       = [ordered]@{
                            direction             = 'windows_to_apple'
                            execution_kind        = 'automated'
                            peer_redacted         = $peerRedacted
                            radio_mode            = $script:EffectiveRadioMode
                            requested_sizes_count = $reqSizesArr.Length
                            completed_sizes_count = $liveRowsArr.Length
                            requested_repeat      = $LiveRepeat
                            total_attempted       = $totalAttempted
                            total_succeeded       = $totalSucceeded
                            total_failed          = $totalFailed
                            peak_effective_mb_s   = $peakRound
                            overall_avg_mb_s      = $overallWallAvg
                            sizes                 = $liveRowsArr
                            telemetry             = $telSummary
                        }
                        raw_files     = $liveRawArr
                    }
                    Write-StageVerdict -StageName 'live' -Verdict $verdict -Reason $reasonText
                }
            }
        } catch {
            $sw.Stop()
            $msg = $_.Exception.Message
            $StageResults['live'] = [ordered]@{
                verdict       = 'FAIL'
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = "live 阶段异常: $msg"
                metrics       = [ordered]@{
                    direction      = 'windows_to_apple'
                    execution_kind = 'automated'
                }
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'live' -Verdict 'FAIL' -Reason $msg
        }
    }

    # ------------------------------------------------------------------------
    # Stage d: soak (连续 N 次稳定性压测 + 真实次数校验 + PCIe 窗口遥测门禁)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('soak')) {
        $StageResults['soak'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = '用户通过 -Skip soak 跳过'
            metrics       = [ordered]@{
                direction      = 'windows_to_apple'
                execution_kind = 'automated'
            }
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'soak' -Verdict 'SKIP' -Reason '用户通过 -Skip soak 跳过'
    } elseif (-not $script:PreflightTakeoverAllowed) {
        $blockedVerdict = if ($StageResults['env']['verdict'] -eq 'FAIL') { 'SKIP' } else { 'FAIL' }
        $blockedWhy = "前置门禁未通过，拒绝调用 justdrop enable 接管网卡: $($script:PreflightBlockReason)"
        $StageResults['soak'] = [ordered]@{
            verdict       = $blockedVerdict
            duration_secs = 0.0
            reason        = $blockedWhy
            metrics       = [ordered]@{
                direction            = 'windows_to_apple'
                execution_kind       = 'automated'
                blocked_by_preflight = $true
            }
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'soak' -Verdict $blockedVerdict -Reason $blockedWhy
    } else {
        Write-Banner "Stage 4/7 [soak]: 连续 $SoakCount 次 ($SoakSize) 真机稳定性压测 (Windows -> Apple)"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            [void](Ensure-AirDropEnabled -JustDropPath $resolvedJustDrop -EffectiveMode $script:EffectiveRadioMode)
            if ($script:ResolvedBenchLogPaths.Count -eq 0) {
                $ssRefresh2 = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
                $logRefresh2 = Resolve-ServiceLogInfo -ExplicitLogPath $LogPath -ServiceStatusObj (ConvertFrom-JsonSafe -Text $ssRefresh2.StdOut)
                $script:ResolvedLogPath = $logRefresh2.PrimaryLogPath
                $script:ResolvedBenchLogPaths = ConvertTo-SafeArray $logRefresh2.BenchLogPaths
            }

            if ([string]::IsNullOrWhiteSpace($script:SelectedPeer)) {
                $peerPick2 = Select-LivePeer -JustDropPath $resolvedJustDrop -ExplicitPeer ''
                if (-not $peerPick2.Skipped) {
                    $script:SelectedPeer = $peerPick2.Peer
                }
            }
            if ([string]::IsNullOrWhiteSpace($script:SelectedPeer)) {
                $sw.Stop()
                $skipWhy = if ($NonInteractive) { '非交互模式下未指定 -Peer，跳过 soak 压测' } else { '操作员未选择对端设备，跳过 soak 压测' }
                $StageResults['soak'] = [ordered]@{
                    verdict       = 'SKIP'
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = $skipWhy
                    metrics       = [ordered]@{
                        direction      = 'windows_to_apple'
                        execution_kind = 'automated'
                    }
                    raw_files     = @()
                }
                Write-StageVerdict -StageName 'soak' -Verdict 'SKIP' -Reason $skipWhy
            } else {
                $act = Wait-OperatorEnter `
                    -ZhPrompt "即将连续发送 $SoakCount 次 $SoakSize 文件（方向 Windows -> Apple）以检验稳定性与遥测计数。提示：若使用已登录同一 Apple ID 的 Mac 或已信任自有设备开启自动接收，可大幅减少手动点【接受】次数。" `
                    -EnPrompt "About to run $SoakCount consecutive $SoakSize live transfers (Windows -> Apple). Tip: pairing with a Mac signed into the same Apple ID (auto-accept) minimizes manual Accept taps." `
                    -AllowSkip
                if ($act -eq 'skip') {
                    $sw.Stop()
                    $StageResults['soak'] = [ordered]@{
                        verdict       = 'SKIP'
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = '操作员跳过 soak 压测'
                        metrics       = [ordered]@{
                            direction      = 'windows_to_apple'
                            execution_kind = 'automated'
                        }
                        raw_files     = @()
                    }
                    Write-StageVerdict -StageName 'soak' -Verdict 'SKIP' -Reason '操作员跳过 soak 压测'
                } else {
                    $soakArgs = New-Object System.Collections.Generic.List[string]
                    $soakArgs.Add('bench')
                    $soakArgs.Add('--mode')
                    $soakArgs.Add('live')
                    $soakArgs.Add('--peer')
                    $soakArgs.Add($script:SelectedPeer)
                    $soakArgs.Add('--sizes')
                    $soakArgs.Add($SoakSize)
                    $soakArgs.Add('--repeat')
                    $soakArgs.Add([string]$SoakCount)
                    $soakArgs.Add('--timeout-secs')
                    $soakArgs.Add([string]$SoakTimeoutSecs)
                    foreach ($lp in $script:ResolvedBenchLogPaths) {
                        if (-not [string]::IsNullOrWhiteSpace([string]$lp)) {
                            $soakArgs.Add('--log-path')
                            $soakArgs.Add([string]$lp)
                        }
                    }
                    $soakArgs.Add('--json')

                    $soakRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $soakArgs.ToArray() -StreamStderr
                    if (-not [string]::IsNullOrWhiteSpace($soakRes.StdOut)) {
                        Write-RedactedTextFile -Path (Join-Path $RawDir 'soak-bench.json') -Content $soakRes.StdOut
                    }
                    if (-not [string]::IsNullOrWhiteSpace($soakRes.StdErr)) {
                        Write-RedactedTextFile -Path (Join-Path $RawDir 'soak-bench.stderr.log') -Content $soakRes.StdErr
                    }

                    $soakObj = ConvertFrom-JsonSafe -Text $soakRes.StdOut
                    if ($null -eq $soakObj) {
                        throw "soak bench 未返回有效 JSON (exit=$($soakRes.ExitCode))"
                    }

                    $szArr = ConvertTo-SafeArray (Get-JsonProp $soakObj 'sizes')
                    if ($szArr.Count -eq 0) {
                        throw 'soak bench JSON 缺少 sizes[0] 统计对象'
                    }
                    $s0 = $szArr[0]
                    $hasRepProp = Test-HasNonNullProp -Obj $s0 -Name 'repeat'
                    $rep = if ($hasRepProp) { [int](Get-JsonProp $s0 'repeat' 0) } else { 0 }
                    $suc = [int](Get-JsonProp $s0 'succeeded' 0)
                    $fai = [int](Get-JsonProp $s0 'failed' 0)
                    $hasRunsProp = Test-HasNonNullProp -Obj $s0 -Name 'runs'
                    $runsCount = if ($hasRunsProp) { (ConvertTo-SafeArray (Get-JsonProp $s0 'runs')).Count } else { $null }

                    $ratePct = if ($SoakCount -gt 0) { [Math]::Round(($suc * 100.0) / $SoakCount, 2) } else { 0.0 }

                    $minMb = [Math]::Round([double](Get-JsonProp $s0 'min_mb_s' 0.0), 2)
                    $p50Mb = [Math]::Round([double](Get-JsonProp $s0 'p50_mb_s' 0.0), 2)
                    $avgMb = [Math]::Round([double](Get-JsonProp $s0 'avg_mb_s' 0.0), 2)
                    $p95Mb = [Math]::Round([double](Get-JsonProp $s0 'p95_mb_s' 0.0), 2)
                    $maxMb = [Math]::Round([double](Get-JsonProp $s0 'max_mb_s' 0.0), 2)

                    $avgDp = Get-JsonProp $s0 'avg_data_phase_mb_s' $null
                    $p50Dp = Get-JsonProp $s0 'p50_data_phase_mb_s' $null
                    $p95Dp = Get-JsonProp $s0 'p95_data_phase_mb_s' $null

                    $effP50 = if ($null -ne $p50Dp -and [double]$p50Dp -gt 0.0) { [Math]::Round([double]$p50Dp, 2) } else { $p50Mb }
                    $effP50Raw = if ($null -ne $p50Dp -and [double]$p50Dp -gt 0.0) { [double]$p50Dp } else { [double](Get-JsonProp $s0 'p50_mb_s' 0.0) }
                    $effP95 = if ($null -ne $p95Dp -and [double]$p95Dp -gt 0.0) { [Math]::Round([double]$p95Dp, 2) } else { $p95Mb }

                    $requirePcieWindow = ($script:EffectiveRadioMode -eq 'pcie')
                    $telSummary = Convert-TelemetryToSummary -TelemetryObj (Get-JsonProp $soakObj 'telemetry' $null) -RequirePcieWindow $requirePcieWindow

                    # 先判 FAIL（次数不符、退出码/passed 失败、成功率或吞吐未达标、遥测阈值超标）
                    $failReasons = New-Object System.Collections.Generic.List[string]
                    if ($soakRes.ExitCode -ne 0) {
                        $failReasons.Add("soak bench exit=$($soakRes.ExitCode)")
                    }
                    if (-not [bool](Get-JsonProp $soakObj 'passed' $false)) {
                        $failReasons.Add('soak bench passed=false')
                    }
                    if ($rep -ne $SoakCount) {
                        $failReasons.Add("实际执行次数 repeat=$rep 与请求 SoakCount=$SoakCount 不符")
                    }
                    if (($suc + $fai) -ne $SoakCount) {
                        $failReasons.Add("已完成传输总数 ($suc+$fai=$($suc+$fai)) 与请求 SoakCount=$SoakCount 不符")
                    }
                    if ($hasRunsProp -and $runsCount -ne $SoakCount) {
                        $failReasons.Add("runs 明细记录数 ($runsCount) 与请求 SoakCount=$SoakCount 不符")
                    }
                    if ($fai -gt 0 -or $ratePct -lt $MinSoakSuccessRatePct) {
                        $failReasons.Add("成功率 $ratePct% ($suc/$SoakCount, failed=$fai) < 阈值 $MinSoakSuccessRatePct%")
                    }
                    if ($effP50Raw -lt $MinSoakP50MbS) {
                        $failReasons.Add("P50 有效吞吐 $effP50Raw MB/s < 阈值 $MinSoakP50MbS MB/s")
                    }
                    # 旧日志尾部或单样本是历史累计值，不能算作本次失败；PCIe 下会按缺证据判 PARTIAL
                    if ([bool]$telSummary['is_run_delta']) {
                        if ($null -ne $telSummary['rpq_tx_fail_rate_pct'] -and [double]$telSummary['rpq_tx_fail_rate_pct'] -gt $MaxRpqTxFailRatePct) {
                            $failReasons.Add("rpq_tx_fail_rate=$($telSummary['rpq_tx_fail_rate_pct'])% > 阈值 $MaxRpqTxFailRatePct%")
                        }
                        if ($null -ne $telSummary['delta_tx_wp_stale_reclaimed'] -and [int64]$telSummary['delta_tx_wp_stale_reclaimed'] -gt $MaxStaleWpReclaimedDelta) {
                            $failReasons.Add("delta_tx_wp_stale_reclaimed=$($telSummary['delta_tx_wp_stale_reclaimed']) > 阈值 $MaxStaleWpReclaimedDelta")
                        }
                    }

                    # 再判缺证据 PARTIAL
                    $failArr = $failReasons.ToArray()
                    $verdict = 'PASS'
                    $reasonText = ''
                    if ($failArr.Length -gt 0) {
                        $verdict = 'FAIL'
                        $reasonText = ($failArr -join '; ')
                    } elseif ($requirePcieWindow -and (-not [bool]$telSummary['window_valid'])) {
                        $verdict = 'PARTIAL'
                        $reasonText = "$suc/$rep 成功 ($ratePct%), P50=$effP50 MB/s, P95=$effP95 MB/s，但缺少有效 PCIe 窗口遥测证据: $($telSummary['invalid_reason'])"
                    } else {
                        $verdict = 'PASS'
                        if ([bool]$telSummary['present']) {
                            $reasonText = "$suc/$rep 成功 ($ratePct%), P50=$effP50 MB/s, P95=$effP95 MB/s, rpq_fail=$($telSummary['rpq_tx_fail_rate_pct'])%, wp_reclaim_delta=$($telSummary['delta_tx_wp_stale_reclaimed'])"
                        } else {
                            $reasonText = "$suc/$rep 成功 ($ratePct%), P50=$effP50 MB/s, P95=$effP95 MB/s, mode=$($script:EffectiveRadioMode)"
                        }
                    }

                    $sw.Stop()
                    $StageResults['soak'] = [ordered]@{
                        verdict       = $verdict
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = $reasonText
                        metrics       = [ordered]@{
                            direction            = 'windows_to_apple'
                            execution_kind       = 'automated'
                            size_label           = [string](Get-JsonProp $s0 'size_label' $SoakSize)
                            requested_repeat     = $SoakCount
                            repeat               = $rep
                            runs_count           = $runsCount
                            succeeded            = $suc
                            failed               = $fai
                            success_rate_pct     = $ratePct
                            min_mb_s             = $minMb
                            p50_mb_s             = $p50Mb
                            avg_mb_s             = $avgMb
                            p95_mb_s             = $p95Mb
                            max_mb_s             = $maxMb
                            avg_data_phase_mb_s  = if ($null -ne $avgDp) { [Math]::Round([double]$avgDp, 2) } else { $null }
                            p50_data_phase_mb_s  = if ($null -ne $p50Dp) { [Math]::Round([double]$p50Dp, 2) } else { $null }
                            p95_data_phase_mb_s  = if ($null -ne $p95Dp) { [Math]::Round([double]$p95Dp, 2) } else { $null }
                            effective_p50_mb_s   = $effP50
                            effective_p95_mb_s   = $effP95
                            p50_elapsed_ms       = [int64](Get-JsonProp $s0 'p50_elapsed_ms' 0)
                            p95_elapsed_ms       = [int64](Get-JsonProp $s0 'p95_elapsed_ms' 0)
                            telemetry            = $telSummary
                        }
                        raw_files     = @('raw/soak-bench.json')
                    }
                    Write-StageVerdict -StageName 'soak' -Verdict $verdict -Reason $reasonText
                }
            }
        } catch {
            $sw.Stop()
            $msg = $_.Exception.Message
            $StageResults['soak'] = [ordered]@{
                verdict       = 'FAIL'
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = "soak 阶段异常: $msg"
                metrics       = [ordered]@{
                    direction      = 'windows_to_apple'
                    execution_kind = 'automated'
                }
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'soak' -Verdict 'FAIL' -Reason $msg
        }
    }

    # ------------------------------------------------------------------------
    # Stage e: memory (JustDrop.App + justdrop-service 空载内存采样)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('memory')) {
        $StageResults['memory'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = '用户通过 -Skip memory 跳过'
            metrics       = [ordered]@{}
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'memory' -Verdict 'SKIP' -Reason '用户通过 -Skip memory 跳过'
    } else {
        Write-Banner "Stage 5/7 [memory]: 空载内存采样 (${MemoryDurationSecs}s, 预算 <= ${MaxIdleMemoryMb} MB)"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            # 若前置允许或当前处于非 Idle 状态，先关闭无线电确保真正空载
            if ($script:PreflightTakeoverAllowed) {
                try {
                    [void](Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('disable', '--lang', 'zh-CN', '--json'))
                } catch {
                    # 服务离线时后续进程采样会自动标 FAIL
                }
            }

            $act = Wait-OperatorEnter `
                -ZhPrompt "请确认 JustDrop.App 正在系统托盘运行且【主窗口已关闭】（仅托盘常驻空载），然后按 Enter 开始 ${MemoryDurationSecs}s 内存采样。" `
                -EnPrompt "Ensure JustDrop.App is running in the system tray with its main window CLOSED (idle state), then press Enter to sample memory for ${MemoryDurationSecs}s." `
                -AllowSkip
            if ($act -eq 'skip') {
                $sw.Stop()
                $StageResults['memory'] = [ordered]@{
                    verdict       = 'SKIP'
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = '操作员跳过空载内存采样'
                    metrics       = [ordered]@{}
                    raw_files     = @()
                }
                Write-StageVerdict -StageName 'memory' -Verdict 'SKIP' -Reason '操作员跳过空载内存采样'
            } else {
                $totalTicks = [Math]::Max(2, [int][Math]::Floor($MemoryDurationSecs / $MemoryIntervalSecs) + 1)
                $samples = New-Object System.Collections.Generic.List[object]
                $appVals = New-Object System.Collections.Generic.List[double]
                $svcVals = New-Object System.Collections.Generic.List[double]
                $combVals = New-Object System.Collections.Generic.List[double]
                $radioVals = New-Object System.Collections.Generic.List[double]
                $appSeen = $false
                $svcSeen = $false
                $usedFallbackWs = $false
                $hasCimCmd = Test-CommandExists -Name 'Get-CimInstance'

                for ($tick = 0; $tick -lt $totalTicks; $tick++) {
                    if ($tick -gt 0) {
                        Start-Sleep -Seconds $MemoryIntervalSecs
                    }
                    $perfByPid = @{}
                    if ($hasCimCmd) {
                        try {
                            $perfRows = ConvertTo-SafeArray (Get-CimInstance -ClassName Win32_PerfFormattedData_PerfProc_Process -Filter "Name LIKE 'JustDrop%' OR Name LIKE 'justdrop%'" -ErrorAction SilentlyContinue)
                            foreach ($row in $perfRows) {
                                $pidNum = [int](Get-JsonProp $row 'IDProcess' 0)
                                $wsPriv = [double](Get-JsonProp $row 'WorkingSetPrivate' 0.0)
                                if ($pidNum -gt 0) {
                                    $perfByPid[$pidNum] = $wsPriv
                                }
                            }
                        } catch {
                            $perfByPid = @{}
                        }
                    }

                    $appProcs = ConvertTo-SafeArray (Get-Process -Name 'JustDrop.App' -ErrorAction SilentlyContinue)
                    $svcProcs = ConvertTo-SafeArray (Get-Process -Name 'justdrop-service' -ErrorAction SilentlyContinue)
                    $radioProcs = ConvertTo-SafeArray (Get-Process -Name 'justdrop-radio-pcie', 'justdrop-radio-usb' -ErrorAction SilentlyContinue)

                    $appBytes = 0.0
                    foreach ($p in $appProcs) {
                        $appSeen = $true
                        $procIdNum = [int](Get-JsonProp $p 'Id' 0)
                        if ($perfByPid.ContainsKey($procIdNum) -and $perfByPid[$procIdNum] -gt 0) {
                            $appBytes += $perfByPid[$procIdNum]
                        } else {
                            $usedFallbackWs = $true
                            $appBytes += [double](Get-JsonProp $p 'WorkingSet64' (Get-JsonProp $p 'WorkingSet' 0.0))
                        }
                    }

                    $svcBytes = 0.0
                    foreach ($p in $svcProcs) {
                        $svcSeen = $true
                        $procIdNum = [int](Get-JsonProp $p 'Id' 0)
                        if ($perfByPid.ContainsKey($procIdNum) -and $perfByPid[$procIdNum] -gt 0) {
                            $svcBytes += $perfByPid[$procIdNum]
                        } else {
                            $usedFallbackWs = $true
                            $svcBytes += [double](Get-JsonProp $p 'WorkingSet64' (Get-JsonProp $p 'WorkingSet' 0.0))
                        }
                    }

                    $radioBytes = 0.0
                    foreach ($p in $radioProcs) {
                        $procIdNum = [int](Get-JsonProp $p 'Id' 0)
                        if ($perfByPid.ContainsKey($procIdNum) -and $perfByPid[$procIdNum] -gt 0) {
                            $radioBytes += $perfByPid[$procIdNum]
                        } else {
                            $radioBytes += [double](Get-JsonProp $p 'WorkingSet64' (Get-JsonProp $p 'WorkingSet' 0.0))
                        }
                    }

                    $appMb = [Math]::Round($appBytes / 1048576.0, 2)
                    $svcMb = [Math]::Round($svcBytes / 1048576.0, 2)
                    $combMb = [Math]::Round(($appBytes + $svcBytes) / 1048576.0, 2)
                    $radioMb = [Math]::Round($radioBytes / 1048576.0, 2)

                    if ($appProcs.Count -gt 0) { $appVals.Add($appMb) }
                    if ($svcProcs.Count -gt 0) { $svcVals.Add($svcMb) }
                    $combVals.Add($combMb)
                    if ($radioProcs.Count -gt 0) { $radioVals.Add($radioMb) }

                    $samples.Add([ordered]@{
                        tick        = ($tick + 1)
                        utc         = (Get-Date).ToUniversalTime().ToString('o')
                        app_mb      = $appMb
                        service_mb  = $svcMb
                        combined_mb = $combMb
                        radio_mb    = $radioMb
                    })
                    Write-StageInfo ("  样本 {0}/{1}: App={2} MB + Service={3} MB = 合计 {4} MB (预算 <= {5} MB)" -f ($tick + 1), $totalTicks, $appMb, $svcMb, $combMb, $MaxIdleMemoryMb)
                }

                $samplesArr = $samples.ToArray()
                Write-RedactedJsonFile -Path (Join-Path $RawDir 'memory-samples.json') -Data ([ordered]@{
                    metric_basis = if ($usedFallbackWs) { 'working_set_fallback' } else { 'private_working_set' }
                    budget_mb    = $MaxIdleMemoryMb
                    samples      = $samplesArr
                })

                $appArr = $appVals.ToArray()
                $svcArr = $svcVals.ToArray()
                $combArr = $combVals.ToArray()
                $radioArr = $radioVals.ToArray()

                $appAvg = if ($appArr.Length -gt 0) { [Math]::Round((($appArr | Measure-Object -Average).Average), 2) } else { 0.0 }
                $appP95 = [Math]::Round((Get-PercentileValue -Values $appArr -Percentile 95.0), 2)
                $appMax = if ($appArr.Length -gt 0) { [Math]::Round((($appArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }

                $svcAvg = if ($svcArr.Length -gt 0) { [Math]::Round((($svcArr | Measure-Object -Average).Average), 2) } else { 0.0 }
                $svcP95 = [Math]::Round((Get-PercentileValue -Values $svcArr -Percentile 95.0), 2)
                $svcMax = if ($svcArr.Length -gt 0) { [Math]::Round((($svcArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }

                $combAvg = if ($combArr.Length -gt 0) { [Math]::Round((($combArr | Measure-Object -Average).Average), 2) } else { 0.0 }
                $combP95 = [Math]::Round((Get-PercentileValue -Values $combArr -Percentile 95.0), 2)
                $combMax = if ($combArr.Length -gt 0) { [Math]::Round((($combArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }
                $radioMax = if ($radioArr.Length -gt 0) { [Math]::Round((($radioArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }

                $reasons = New-Object System.Collections.Generic.List[string]
                $ok = $true
                if (-not $svcSeen) {
                    $ok = $false
                    $reasons.Add('未检测到 justdrop-service 进程')
                }
                if (-not $appSeen -and -not $AllowMissingApp) {
                    $ok = $false
                    $reasons.Add('未检测到 JustDrop.App 进程（若仅测试无头服务可加 -AllowMissingApp）')
                }
                if ($combMax -gt $MaxIdleMemoryMb) {
                    $ok = $false
                    $reasons.Add("合计峰值内存 $combMax MB > 预算 $MaxIdleMemoryMb MB")
                }

                $verdict = if ($ok) { 'PASS' } else { 'FAIL' }
                $reasonText = if ($ok) {
                    "App(avg/max)=$appAvg/$appMax MB, Service(avg/max)=$svcAvg/$svcMax MB, 合计峰值=$combMax MB (<= $MaxIdleMemoryMb MB)"
                } else {
                    ($reasons.ToArray() -join '; ')
                }

                $sw.Stop()
                $StageResults['memory'] = [ordered]@{
                    verdict       = $verdict
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = $reasonText
                    metrics       = [ordered]@{
                        metric_basis               = if ($usedFallbackWs) { 'working_set_fallback' } else { 'private_working_set' }
                        sample_count               = $samplesArr.Length
                        duration_secs              = $MemoryDurationSecs
                        interval_secs              = $MemoryIntervalSecs
                        budget_mb                  = $MaxIdleMemoryMb
                        service_present            = $svcSeen
                        app_present                = $appSeen
                        service_private_ws_avg_mb  = $svcAvg
                        service_private_ws_p95_mb  = $svcP95
                        service_private_ws_max_mb  = $svcMax
                        app_private_ws_avg_mb      = $appAvg
                        app_private_ws_p95_mb      = $appP95
                        app_private_ws_max_mb      = $appMax
                        combined_private_ws_avg_mb = $combAvg
                        combined_private_ws_p95_mb = $combP95
                        combined_private_ws_max_mb = $combMax
                        radio_daemon_max_mb        = $radioMax
                    }
                    raw_files     = @('raw/memory-samples.json')
                }
                Write-StageVerdict -StageName 'memory' -Verdict $verdict -Reason $reasonText
            }
        } catch {
            $sw.Stop()
            $msg = $_.Exception.Message
            $StageResults['memory'] = [ordered]@{
                verdict       = 'FAIL'
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = "memory 阶段异常: $msg"
                metrics       = [ordered]@{}
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'memory' -Verdict 'FAIL' -Reason $msg
        }
    }

    # ------------------------------------------------------------------------
    # Stage f: sleep (引导式睡眠/唤醒恢复与原厂 Wi-Fi 归还验证)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('sleep') -or $NonInteractive) {
        $skipWhy = if ($SkipSet.Contains('sleep')) { '用户通过 -Skip sleep 跳过' } else { '非交互模式下跳过人工睡眠唤醒阶段' }
        $StageResults['sleep'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = $skipWhy
            metrics       = [ordered]@{}
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'sleep' -Verdict 'SKIP' -Reason $skipWhy
    } elseif (-not $script:PreflightTakeoverAllowed) {
        $blockedVerdict = if ($StageResults['env']['verdict'] -eq 'FAIL') { 'SKIP' } else { 'FAIL' }
        $blockedWhy = "前置门禁未通过，拒绝调用 justdrop enable 接管网卡: $($script:PreflightBlockReason)"
        $StageResults['sleep'] = [ordered]@{
            verdict       = $blockedVerdict
            duration_secs = 0.0
            reason        = $blockedWhy
            metrics       = [ordered]@{
                blocked_by_preflight = $true
            }
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'sleep' -Verdict $blockedVerdict -Reason $blockedWhy
    } else {
        Write-Banner 'Stage 6/7 [sleep]: 睡眠/唤醒后服务恢复与原厂 Wi-Fi 归还验证'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $act = Wait-OperatorEnter `
                -ZhPrompt '此阶段将激活无线电，验证系统睡眠前自动停止接管并归还原厂 Wi-Fi、唤醒后按可见性/自动释放策略恢复并验证原厂 Wi-Fi 归还。按 Enter 开始准备，或输入 S 跳过。' `
                -EnPrompt 'This stage enables radio, tests SERVICE_CONTROL_POWEREVENT Wi-Fi handback before Sleep, and verifies wake state & OEM Wi-Fi recovery. Press Enter to prepare, or type S to skip.' `
                -AllowSkip
            if ($act -eq 'skip') {
                $sw.Stop()
                $StageResults['sleep'] = [ordered]@{
                    verdict       = 'SKIP'
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = '操作员跳过睡眠/唤醒验证'
                    metrics       = [ordered]@{}
                    raw_files     = @()
                }
                Write-StageVerdict -StageName 'sleep' -Verdict 'SKIP' -Reason '操作员跳过睡眠/唤醒验证'
            } else {
                # 1) 睡眠前必须成功启用无线电并进入 Running_PCIe 或 Running_USB；失败直接抛错判 FAIL
                [void](Ensure-AirDropEnabled -JustDropPath $resolvedJustDrop -EffectiveMode $script:EffectiveRadioMode)

                $ssPreRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
                if ($ssPreRes.ExitCode -ne 0) {
                    throw "睡眠前读取 service-status 失败 (exit=$($ssPreRes.ExitCode))"
                }
                $ssPreObj = ConvertFrom-JsonSafe -Text $ssPreRes.StdOut
                $preRunning = [bool](Get-JsonProp $ssPreObj 'running' $false)
                $preInner = Get-JsonProp $ssPreObj 'status'
                $stateBefore = [string](Get-JsonProp $preInner 'state' 'Offline')
                $expectedActiveState = if ($script:EffectiveRadioMode -eq 'usb') { 'Running_USB' } else { 'Running_PCIe' }
                if (-not $preRunning -or ($stateBefore -notin @('Running_PCIe', 'Running_USB')) -or ($stateBefore -ne $expectedActiveState)) {
                    throw "睡眠前无线电未进入活动接管状态 (期望 $expectedActiveState, 实际 running=$preRunning, state=$stateBefore)"
                }

                $visBefore = Normalize-VisibilityMode -RawMode ([string](Get-JsonProp $preInner 'visibility' 'off'))
                $everyoneRemBefore = Get-JsonProp $preInner 'everyone_remaining_secs' $null
                $autoReleaseBefore = if (Test-HasNonNullProp -Obj $ssPreObj -Name 'auto_release_enabled') {
                    [bool](Get-JsonProp $ssPreObj 'auto_release_enabled' $false)
                } else {
                    [bool](Get-JsonProp $preInner 'auto_release_enabled' $false)
                }

                # 刷新日志路径并记录睡眠前字节偏移
                $logInfoSleep = Resolve-ServiceLogInfo -ExplicitLogPath $LogPath -ServiceStatusObj $ssPreObj
                if (-not [string]::IsNullOrWhiteSpace($logInfoSleep.PrimaryLogPath)) {
                    $script:ResolvedLogPath = $logInfoSleep.PrimaryLogPath
                    $script:ResolvedBenchLogPaths = ConvertTo-SafeArray $logInfoSleep.BenchLogPaths
                }
                $preSleepUtc = (Get-Date).ToUniversalTime()
                $preLogLen = 0
                if (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath) -and (Test-Path -LiteralPath $script:ResolvedLogPath -PathType Leaf)) {
                    $preLogLen = (Get-Item -LiteralPath $script:ResolvedLogPath).Length
                }

                $sleepPromptSw = [System.Diagnostics.Stopwatch]::StartNew()
                [void](Wait-OperatorEnter `
                    -ZhPrompt '请立即将电脑进入【睡眠】(Start -> 电源 -> 睡眠 或合盖)，等待约 15~30 秒后唤醒并解锁桌面，再回到本窗口按 Enter 继续。' `
                    -EnPrompt 'Put this PC into Sleep now, wait 15-30 seconds, wake and unlock Windows, then press Enter here.')
                $sleepPromptSw.Stop()
                $sleepWallSecs = [Math]::Round($sleepPromptSw.Elapsed.TotalSeconds, 2)

                # 2) 唤醒后状态轮询（区分应保持 Idle 与合法唤醒重接管 Running_PCIe / Running_USB）
                $deadline = (Get-Date).AddSeconds($SleepRecoveryTimeoutSecs)
                $svcRunningAfter = $false
                $wakeServiceState = 'Offline'
                $svcStateAfter = 'Offline'
                $visAfter = 'off'
                $crashAfter = $true
                $regProxyAfter = $true
                $wifiUpAfter = $false
                $lastLiveAfter = $null
                $mustStayIdleOnWake = $false
                $wakeReacquiredRadio = $false
                $oemWifiHandbackVerified = $false
                $wakeStateHealthy = $false
                $sleepFailReasons = New-Object System.Collections.Generic.List[string]

                while ($true) {
                    $ssWakeRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
                    $ssWakeObj = ConvertFrom-JsonSafe -Text $ssWakeRes.StdOut
                    $svcRunningAfter = ($ssWakeRes.ExitCode -eq 0) -and [bool](Get-JsonProp $ssWakeObj 'running' $false)
                    $stWake = Get-JsonProp $ssWakeObj 'status'
                    $wakeServiceState = [string](Get-JsonProp $stWake 'state' 'Offline')
                    $svcStateAfter = $wakeServiceState
                    $visAfter = Normalize-VisibilityMode -RawMode ([string](Get-JsonProp $stWake 'visibility' 'off'))
                    $crashRpcWake = [bool](Get-JsonProp $stWake 'crash_marker_present' $false)
                    $activeRadioWake = Get-JsonProp $stWake 'active_radio' $null

                    $lastLiveAfter = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
                    $regProxyAfter = ($lastLiveAfter.RegProxyBoundCount -gt 0)
                    $crashAfter = $crashRpcWake -or $lastLiveAfter.CrashMarkerPresent
                    $wifiAdaptersWake = ConvertTo-SafeArray $lastLiveAfter.WifiNetAdapters
                    $wifiUpAfter = if ($lastLiveAfter.NetAdapterCmdAvailable) {
                        (($wifiAdaptersWake | Where-Object { $_.Status -ieq 'Up' } | Measure-Object).Count -gt 0) -or
                            ($script:InitialWifiNotConnected -and $wifiAdaptersWake.Count -gt 0)
                    } else {
                        $true
                    }

                    $mustStayIdleOnWake = ($script:EffectiveRadioMode -eq 'pcie') -and (
                        (($visBefore -ne 'off') -and ($visAfter -eq 'off')) -or
                        ($autoReleaseBefore -and ($visAfter -eq 'off'))
                    )

                    if ($mustStayIdleOnWake) {
                        if ($svcRunningAfter -and ($wakeServiceState -eq 'Idle') -and (-not $crashAfter) -and (-not $regProxyAfter) -and $wifiUpAfter) {
                            $wakeStateHealthy = $true
                            $oemWifiHandbackVerified = $true
                            break
                        }
                        if ($svcRunningAfter -and ($wakeServiceState -in @('Running_PCIe', 'Running_USB'))) {
                            # 明确违反 runtime.rs 跳过重接管约束，无需空等超时
                            break
                        }
                    } else {
                        # 允许合法恢复重接管（Running_PCIe / Running_USB）或已处于干净 Idle
                        if ($svcRunningAfter -and ($wakeServiceState -eq $expectedActiveState)) {
                            $radioConsistent = if ($expectedActiveState -eq 'Running_PCIe') {
                                ($null -ne $activeRadioWake -or $crashAfter -or $regProxyAfter -or (-not $lastLiveAfter.PnpCmdAvailable))
                            } else {
                                $true
                            }
                            if ($radioConsistent) {
                                $wakeReacquiredRadio = $true
                                break
                            }
                        } elseif ($svcRunningAfter -and ($wakeServiceState -eq 'Idle') -and (-not $crashAfter) -and (-not $regProxyAfter) -and $wifiUpAfter) {
                            $wakeStateHealthy = $true
                            $oemWifiHandbackVerified = $true
                            break
                        }
                    }

                    if ((Get-Date) -ge $deadline) {
                        break
                    }
                    Start-Sleep -Seconds 1
                }

                # 3) 若唤醒后合法重接管了无线电（Running_PCIe / Running_USB），立即调用 disable 专门验证归还原厂 Wi-Fi 恢复 Up
                if ($wakeReacquiredRadio) {
                    Write-StageInfo "检测到唤醒后合法恢复无线电会话 ($wakeServiceState, visibility=$visAfter, auto_release=$autoReleaseBefore)，正在执行 disable 验证原厂 Wi-Fi 归还..."
                    $disSleepRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('disable', '--lang', 'zh-CN', '--json')
                    if ($disSleepRes.ExitCode -ne 0) {
                        $sleepFailReasons.Add("唤醒重接管后执行 justdrop disable 失败 (exit=$($disSleepRes.ExitCode))")
                    } else {
                        $handbackDeadline = (Get-Date).AddSeconds($SleepRecoveryTimeoutSecs)
                        while ($true) {
                            $ssHbRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
                            $ssHbObj = ConvertFrom-JsonSafe -Text $ssHbRes.StdOut
                            $svcRunningAfter = ($ssHbRes.ExitCode -eq 0) -and [bool](Get-JsonProp $ssHbObj 'running' $false)
                            $stHb = Get-JsonProp $ssHbObj 'status'
                            $svcStateAfter = [string](Get-JsonProp $stHb 'state' 'Offline')
                            $crashRpcHb = [bool](Get-JsonProp $stHb 'crash_marker_present' $false)

                            $lastLiveAfter = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
                            $regProxyAfter = ($lastLiveAfter.RegProxyBoundCount -gt 0)
                            $crashAfter = $crashRpcHb -or $lastLiveAfter.CrashMarkerPresent
                            $wifiAdaptersHb = ConvertTo-SafeArray $lastLiveAfter.WifiNetAdapters
                            $wifiUpAfter = if ($lastLiveAfter.NetAdapterCmdAvailable) {
                                (($wifiAdaptersHb | Where-Object { $_.Status -ieq 'Up' } | Measure-Object).Count -gt 0) -or
                                    ($script:InitialWifiNotConnected -and $wifiAdaptersHb.Count -gt 0)
                            } else {
                                $true
                            }

                            if ($svcRunningAfter -and ($svcStateAfter -eq 'Idle') -and (-not $crashAfter) -and (-not $regProxyAfter) -and $wifiUpAfter) {
                                $oemWifiHandbackVerified = $true
                                $wakeStateHealthy = $true
                                break
                            }
                            if ((Get-Date) -ge $handbackDeadline) {
                                break
                            }
                            Start-Sleep -Seconds 1
                        }
                    }
                }

                # 4) 核验 Windows 系统电源事件（Kernel-Power 42/107/506/507 或 Power-Troubleshooter 1）及服务电源日志增量（禁止用等待时长 >=10s 冒充睡眠证据！）
                $osSleepObserved = $false
                $powerEventIdsList = New-Object System.Collections.Generic.List[int]
                if (Test-CommandExists -Name 'Get-WinEvent') {
                    try {
                        $rawEvs = ConvertTo-SafeArray (Get-WinEvent -FilterHashtable @{
                            LogName   = 'System'
                            Id        = @(1, 42, 107, 506, 507)
                            StartTime = $preSleepUtc.ToLocalTime().AddSeconds(-5)
                        } -ErrorAction SilentlyContinue)
                        foreach ($ev in $rawEvs) {
                            $evId = [int](Get-JsonProp $ev 'Id' 0)
                            $evProv = [string](Get-JsonProp $ev 'ProviderName' '')
                            $validEv = $false
                            if ([string]::IsNullOrWhiteSpace($evProv)) {
                                $validEv = ($evId -in @(42, 107, 506, 507))
                            } elseif ($evProv -eq 'Microsoft-Windows-Kernel-Power' -and ($evId -in @(42, 107, 506, 507))) {
                                $validEv = $true
                            } elseif ($evProv -eq 'Microsoft-Windows-Power-Troubleshooter' -and ($evId -eq 1)) {
                                $validEv = $true
                            }
                            if ($validEv) {
                                $osSleepObserved = $true
                                $powerEventIdsList.Add($evId)
                            }
                        }
                    } catch {
                        $osSleepObserved = $false
                    }
                }

                $powerEventLogged = $false
                if (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath) -and (Test-Path -LiteralPath $script:ResolvedLogPath -PathType Leaf)) {
                    try {
                        $fs = [System.IO.File]::Open($script:ResolvedLogPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                        try {
                            if ($fs.Length -gt $preLogLen) {
                                [void]$fs.Seek($preLogLen, [System.IO.SeekOrigin]::Begin)
                                $sr = New-Object System.IO.StreamReader($fs, $script:Utf8NoBom)
                                $deltaLog = $sr.ReadToEnd()
                                if ($deltaLog -match '(?i)OS suspend received|OS resume received|PowerEvent|restoring OEM') {
                                    $powerEventLogged = $true
                                }
                            }
                        } finally {
                            $fs.Dispose()
                        }
                    } catch {
                        # 日志占用不阻断
                    }
                }

                $sleepEvidenceVerified = ($osSleepObserved -or $powerEventLogged)
                $powerEventIdsArr = $powerEventIdsList.ToArray()

                if (-not $wakeStateHealthy) {
                    if (-not $svcRunningAfter) {
                        $sleepFailReasons.Add('唤醒后 JustDropService 未运行')
                    }
                    if ($mustStayIdleOnWake -and ($wakeServiceState -ne 'Idle' -or $regProxyAfter)) {
                        $sleepFailReasons.Add("可见性为 Off (before=$visBefore, after=$visAfter, auto_release=$autoReleaseBefore) 唤醒后应保持 Idle，但实际 state=$wakeServiceState, regproxy_bound=$regProxyAfter")
                    } elseif ($svcStateAfter -ne 'Idle') {
                        $sleepFailReasons.Add("归还后服务未回到 Idle (state=$svcStateAfter)")
                    }
                    if ($crashAfter) {
                        $sleepFailReasons.Add('唤醒/归还后仍残留 crash_marker')
                    }
                    if ($regProxyAfter) {
                        $sleepFailReasons.Add('唤醒/归还后 RegProxy 仍绑定网卡')
                    }
                    if (-not $wifiUpAfter) {
                        $sleepFailReasons.Add('唤醒/归还后原厂 Wi-Fi 网卡未恢复至 Up 状态')
                    }
                }

                $sleepPayload = [ordered]@{
                    os_sleep_event_observed     = $osSleepObserved
                    os_power_event_ids          = $powerEventIdsArr
                    power_event_logged          = $powerEventLogged
                    sleep_evidence_verified     = $sleepEvidenceVerified
                    sleep_wall_secs             = $sleepWallSecs
                    visibility_before           = $visBefore
                    everyone_remaining_before   = $everyoneRemBefore
                    auto_release_enabled_before = $autoReleaseBefore
                    visibility_after            = $visAfter
                    expected_idle_on_wake       = $mustStayIdleOnWake
                    wake_service_state          = $wakeServiceState
                    wake_reacquired_radio       = $wakeReacquiredRadio
                    oem_wifi_handback_verified  = $oemWifiHandbackVerified
                    service_running_after       = $svcRunningAfter
                    service_state_after         = $svcStateAfter
                    crash_marker_present_after  = $crashAfter
                    regproxy_bound_after        = $regProxyAfter
                    wifi_adapter_up_after       = $wifiUpAfter
                    live_state_after            = $lastLiveAfter
                }
                Write-RedactedJsonFile -Path (Join-Path $RawDir 'sleep-resume.json') -Data $sleepPayload

                # 先判 FAIL，再判缺睡眠电源事件证据 PARTIAL
                $sleepFailArr = $sleepFailReasons.ToArray()
                $verdict = 'PASS'
                $reasonText = ''
                if (-not $wakeStateHealthy -or $sleepFailArr.Length -gt 0) {
                    $verdict = 'FAIL'
                    $reasonText = ($sleepFailArr -join '; ')
                } elseif ($script:InitialWifiNotConnected) {
                    $verdict = 'PARTIAL'
                    $reasonText = '唤醒后驱动与服务已恢复，但测试前原厂 Wi-Fi 未联网，无法验证恢复联网'
                } elseif (-not $sleepEvidenceVerified) {
                    $verdict = 'PARTIAL'
                    $reasonText = "唤醒后服务与原厂 Wi-Fi 归还状态正常 (wake_state=$wakeServiceState -> final=$svcStateAfter)，但未观测到 OS 睡眠电源事件或服务电源日志证据 (wall=${sleepWallSecs}s)"
                } else {
                    $verdict = 'PASS'
                    $reasonText = "唤醒后 wake_state=$wakeServiceState (reacquired=$wakeReacquiredRadio) -> final=$svcStateAfter, 原厂 Wi-Fi 已恢复 Up, OS电源事件=$osSleepObserved, 服务电源日志=$powerEventLogged"
                }

                $sw.Stop()
                $StageResults['sleep'] = [ordered]@{
                    verdict       = $verdict
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = $reasonText
                    metrics       = [ordered]@{
                        os_sleep_event_observed     = $osSleepObserved
                        os_power_event_ids          = $powerEventIdsArr
                        power_event_logged          = $powerEventLogged
                        sleep_evidence_verified     = $sleepEvidenceVerified
                        sleep_wall_secs             = $sleepWallSecs
                        visibility_before           = $visBefore
                        visibility_after            = $visAfter
                        auto_release_enabled_before = $autoReleaseBefore
                        expected_idle_on_wake       = $mustStayIdleOnWake
                        wake_service_state          = $wakeServiceState
                        wake_reacquired_radio       = $wakeReacquiredRadio
                        oem_wifi_handback_verified  = $oemWifiHandbackVerified
                        service_running_after       = $svcRunningAfter
                        service_state_after         = $svcStateAfter
                        crash_marker_present_after  = $crashAfter
                        regproxy_bound_after        = $regProxyAfter
                        wifi_adapter_up_after       = $wifiUpAfter
                    }
                    raw_files     = @('raw/sleep-resume.json')
                }
                Write-StageVerdict -StageName 'sleep' -Verdict $verdict -Reason $reasonText
            }
        } catch {
            $sw.Stop()
            $msg = $_.Exception.Message
            $StageResults['sleep'] = [ordered]@{
                verdict       = 'FAIL'
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = "sleep 阶段异常: $msg"
                metrics       = [ordered]@{}
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'sleep' -Verdict 'FAIL' -Reason $msg
        }
    }
} catch {
    $FatalStageException = $_.Exception.Message
    Write-StageWarn "主流程出现未捕获异常（仍将执行 cleanup 并生成报告）: $FatalStageException"
} finally {
    # ------------------------------------------------------------------------
    # Stage g: cleanup (始终执行的 OEM Wi-Fi 还原兜底、全量残留核验与报告生成)
    # ------------------------------------------------------------------------
    Write-Banner 'Stage 7/7 [cleanup]: 恢复原厂 Wi-Fi、核验零残留与生成脱敏验收报告'
    $cSw = [System.Diagnostics.Stopwatch]::StartNew()
    $disableAttempted = $false
    $disableSucceeded = $false
    $restoreWifiInvoked = $false
    $fallbackExeInvoked = $false
    $fallbackScriptInvoked = $false
    $cleanupNotes = New-Object System.Collections.Generic.List[string]
    $svcCrashMarkerOnline = $false

    try {
        if (-not [string]::IsNullOrWhiteSpace($resolvedJustDrop)) {
            $ssCleanRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
            $ssCleanObj = ConvertFrom-JsonSafe -Text $ssCleanRes.StdOut
            $svcOnline = ($ssCleanRes.ExitCode -eq 0) -and [bool](Get-JsonProp $ssCleanObj 'running' $false)
            $svcInner = Get-JsonProp $ssCleanObj 'status'
            $svcState = [string](Get-JsonProp $svcInner 'state' 'Idle')
            $svcCrashMarkerOnline = $svcOnline -and [bool](Get-JsonProp $svcInner 'crash_marker_present' $false)

            if ($svcOnline -and $svcState -ne 'Idle') {
                $disableAttempted = $true
                $disRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('disable', '--lang', 'zh-CN', '--json')
                if ($disRes.ExitCode -eq 0) {
                    $disableSucceeded = $true
                } else {
                    $cleanupNotes.Add("justdrop disable exit=$($disRes.ExitCode)")
                }
            }
        }
    } catch {
        $cleanupNotes.Add("检查/关闭服务异常: $($_.Exception.Message)")
    }

    $preCleanLive = $null
    try {
        $preCleanLive = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
    } catch {
        $cleanupNotes.Add("PnP 预检异常: $($_.Exception.Message)")
    }

    try {
        if (-not [string]::IsNullOrWhiteSpace($resolvedJustDrop)) {
            $ssMidChk = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
            $ssMidObj = ConvertFrom-JsonSafe -Text $ssMidChk.StdOut
            $svcCrashMarkerOnline = ($ssMidChk.ExitCode -eq 0) -and
                [bool](Get-JsonProp $ssMidObj 'running' $false) -and
                [bool](Get-JsonProp (Get-JsonProp $ssMidObj 'status') 'crash_marker_present' $false)
        }
    } catch {
        $svcCrashMarkerOnline = $false
    }

    # 正常 disable/restore 会有意保留 currentlyBound=false 的 regproxy-rollback.json 与已暂存驱动包，供下次快速启用；
    # 只有 currentlyBound=true（或无法解析）才是残留。误判会触发 -FullCleanup，清掉健康机器上的驱动包与证书。
    $needHardRestore = $ForceRestoreWifi -or ($disableAttempted -and -not $disableSucceeded) -or $svcCrashMarkerOnline
    if ($null -ne $preCleanLive) {
        if ($preCleanLive.RegProxyBoundCount -gt 0 -or
            $preCleanLive.CrashMarkerPresent -or
            $preCleanLive.DirtyRollbackPresent -or
            $preCleanLive.FirewallRuleCount -gt 0) {
            $needHardRestore = $true
        }
    }

    if ($needHardRestore) {
        if (-not [string]::IsNullOrWhiteSpace($resolvedJustDrop)) {
            try {
                $restoreWifiInvoked = $true
                $rwRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('restore-wifi', '--lang', 'zh-CN', '--json')
                if (-not [string]::IsNullOrWhiteSpace($rwRes.StdOut)) {
                    Write-RedactedTextFile -Path (Join-Path $RawDir 'restore-wifi.json') -Content $rwRes.StdOut
                }
                if ($rwRes.ExitCode -ne 0) {
                    $cleanupNotes.Add("justdrop restore-wifi exit=$($rwRes.ExitCode)")
                }
            } catch {
                $cleanupNotes.Add("justdrop restore-wifi 异常: $($_.Exception.Message)")
            }
        }

        $midCleanLive = $null
        try {
            $midCleanLive = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
        } catch {
            $midCleanLive = $null
        }

        $stillDirty1 = ($null -ne $midCleanLive) -and (
            $midCleanLive.RegProxyBoundCount -gt 0 -or
            $midCleanLive.CrashMarkerPresent -or
            $midCleanLive.DirtyRollbackPresent -or
            $midCleanLive.FirewallRuleCount -gt 0
        )
        if ($stillDirty1 -and -not [string]::IsNullOrWhiteSpace($resolvedRestoreWifi)) {
            try {
                $fallbackExeInvoked = $true
                $rw2Args = New-Object System.Collections.Generic.List[string]
                $rw2Args.Add('--lang')
                $rw2Args.Add('zh-CN')
                $rw2Args.Add('--json')
                if (-not [string]::IsNullOrWhiteSpace($resolvedOemScript)) {
                    $rw2Args.Add('--oem-script')
                    $rw2Args.Add($resolvedOemScript)
                }
                $rw2Res = Invoke-CliProcess -FilePath $resolvedRestoreWifi -Arguments $rw2Args.ToArray()
                if ($rw2Res.ExitCode -ne 0) {
                    $cleanupNotes.Add("justdrop-restore-wifi.exe exit=$($rw2Res.ExitCode)")
                }
            } catch {
                $cleanupNotes.Add("justdrop-restore-wifi.exe 异常: $($_.Exception.Message)")
            }
        }

        $midCleanLive2 = $null
        try {
            $midCleanLive2 = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
        } catch {
            $midCleanLive2 = $null
        }

        $stillDirty2 = ($null -ne $midCleanLive2) -and (
            $midCleanLive2.RegProxyBoundCount -gt 0 -or
            $midCleanLive2.CrashMarkerPresent -or
            $midCleanLive2.DirtyRollbackPresent -or
            $midCleanLive2.FirewallRuleCount -gt 0
        )
        if ($stillDirty2 -and -not [string]::IsNullOrWhiteSpace($resolvedOemScript) -and (Test-IsWindowsPlatform)) {
            try {
                $fallbackScriptInvoked = $true
                & $resolvedOemScript -FullCleanup
            } catch {
                $cleanupNotes.Add("restore-oem-wifi.ps1 异常: $($_.Exception.Message)")
            }
        }
    }

    # 最终状态轮询与核验（等待原厂 Wi-Fi 驱动重新关联恢复 Up）
    $initPciDevs = if ($null -ne $script:InitialLiveState) { ConvertTo-SafeArray $script:InitialLiveState.PciWirelessDevices } else { ConvertTo-SafeArray $null }
    $initWifiAdapters = if ($null -ne $script:InitialLiveState) { ConvertTo-SafeArray $script:InitialLiveState.WifiNetAdapters } else { ConvertTo-SafeArray $null }
    $initHadWifiUp = (($initWifiAdapters | Where-Object { $_.Status -ieq 'Up' } | Measure-Object).Count -gt 0)

    $cleanDeadline = (Get-Date).AddSeconds($SleepRecoveryTimeoutSecs)

    $postCleanLive = $null
    $regProxyRem = 0
    $rollbackRem = $false
    $svcMarkerFinal = $false
    $markerRem = $false
    $fwRem = 0
    $pcieOemDriverOk = $true
    $wifiAdapterPresent = $true
    $wifiAdapterUp = $true
    $oemVerified = $false

    while ($true) {
        $stateCollected = $false
        try {
            $postCleanLive = Get-LiveWifiAndRegProxyState -LogPathHint $script:ResolvedLogPath
            $stateCollected = $true
        } catch {
            $cleanupNotes.Add("最终 PnP/网卡状态采集异常: $($_.Exception.Message)")
            $postCleanLive = [PSCustomObject]@{
                PnpCmdAvailable        = $false
                NetAdapterCmdAvailable = $false
                FirewallCmdAvailable   = $false
                PciWirelessDevices     = (ConvertTo-SafeArray $null)
                RegProxyBoundDevices   = (ConvertTo-SafeArray $null)
                RegProxyBoundCount     = 0
                WifiNetAdapters        = (ConvertTo-SafeArray $null)
                FirewallRuleNames      = (ConvertTo-SafeArray $null)
                FirewallRuleCount      = 0
                CrashMarkerPresent     = $false
                RollbackPresent        = $false
                DirtyRollbackPresent   = $false
            }
        }

        $svcMarkerFinal = $false
        try {
            if (-not [string]::IsNullOrWhiteSpace($resolvedJustDrop)) {
                $ssFinalRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
                if ($ssFinalRes.ExitCode -eq 0) {
                    $ssFinalObj = ConvertFrom-JsonSafe -Text $ssFinalRes.StdOut
                    if ([bool](Get-JsonProp $ssFinalObj 'running' $false)) {
                        $svcMarkerFinal = [bool](Get-JsonProp (Get-JsonProp $ssFinalObj 'status') 'crash_marker_present' $false)
                    }
                }
            }
        } catch {
            $svcMarkerFinal = $false
        }

        $regProxyRem = [int]$postCleanLive.RegProxyBoundCount
        $rollbackRem = [bool]$postCleanLive.DirtyRollbackPresent
        $markerRem = ([bool]$postCleanLive.CrashMarkerPresent) -or $rollbackRem -or $svcMarkerFinal
        $fwRem = [int]$postCleanLive.FirewallRuleCount

        $postPciDevs = ConvertTo-SafeArray $postCleanLive.PciWirelessDevices
        $postWifiAdapters = ConvertTo-SafeArray $postCleanLive.WifiNetAdapters

        $hasPcieMachine = ($initPciDevs.Count -gt 0) -or ($postPciDevs.Count -gt 0) -or ($script:PcieTakeoverAttempted -and $postCleanLive.PnpCmdAvailable)
        $pcieOemDriverOk = $true
        if ($postCleanLive.PnpCmdAvailable -and $hasPcieMachine) {
            if ($postPciDevs.Count -eq 0) {
                $pcieOemDriverOk = $false
            } else {
                foreach ($pdev in $postPciDevs) {
                    $prov = [string](Get-JsonProp $pdev 'DriverProvider' '')
                    $st = [string](Get-JsonProp $pdev 'Status' '')
                    $isRp = [bool](Get-JsonProp $pdev 'IsRegProxyBound' $false)
                    if ($isRp -or ($prov -eq 'JustDrop Project') -or ($st -notmatch '^(?i)OK$')) {
                        $pcieOemDriverOk = $false
                        break
                    }
                }
            }
        }

        $wifiAdapterPresent = $true
        $wifiAdapterUp = $true
        if ($postCleanLive.NetAdapterCmdAvailable) {
            $needWifiPresent = $hasPcieMachine -or ($initWifiAdapters.Count -gt 0) -or ($script:PcieTakeoverAttempted -and ($script:EffectiveRadioMode -eq 'pcie'))
            if ($needWifiPresent -and ($postWifiAdapters.Count -eq 0)) {
                $wifiAdapterPresent = $false
                $wifiAdapterUp = $false
            }
            $needWifiUp = (-not $script:InitialWifiNotConnected) -and
                ($initHadWifiUp -or ($postWifiAdapters.Count -gt 0) -or $needWifiPresent)
            if ($needWifiUp) {
                $upCnt = ($postWifiAdapters | Where-Object { $_.Status -ieq 'Up' } | Measure-Object).Count
                if ($upCnt -eq 0) {
                    $wifiAdapterUp = $false
                }
            }
        }

        $oemVerified = $stateCollected -and
            ($regProxyRem -eq 0) -and
            (-not $markerRem) -and
            ($fwRem -eq 0) -and
            $pcieOemDriverOk -and
            $wifiAdapterPresent -and
            $wifiAdapterUp

        if ($oemVerified -or ((Get-Date) -ge $cleanDeadline)) {
            break
        }
        Start-Sleep -Seconds 1
    }

    $failDetails = New-Object System.Collections.Generic.List[string]
    if (-not $stateCollected) { $failDetails.Add('无法采集最终网卡/驱动状态') }
    if ($regProxyRem -gt 0) { $failDetails.Add("RegProxy 绑定残留=$regProxyRem") }
    if ($markerRem) { $failDetails.Add("崩溃/回滚标记残留 (crash_marker=$($postCleanLive.CrashMarkerPresent -or $svcMarkerFinal), rollback_json=$rollbackRem)") }
    if ($fwRem -gt 0) { $failDetails.Add("JustDrop AWDL 防火墙规则残留=$fwRem") }
    if (-not $pcieOemDriverOk) { $failDetails.Add('PCIe 无线网卡未绑定回健康的原厂驱动 (Status!=OK 或设备缺失)') }
    if (-not $wifiAdapterPresent) { $failDetails.Add('原厂 Wi-Fi NetAdapter 缺失') }
    elseif (-not $wifiAdapterUp) { $failDetails.Add('原厂 Wi-Fi 网卡未恢复连接 (非 Up 状态，处于 Disconnected/Disabled)') }
    foreach ($cn in $cleanupNotes.ToArray()) {
        $failDetails.Add([string]$cn)
    }

    $cleanupPayload = [ordered]@{
        disable_attempted        = $disableAttempted
        disable_succeeded        = $disableSucceeded
        restore_wifi_invoked     = $restoreWifiInvoked
        fallback_exe_invoked     = $fallbackExeInvoked
        fallback_script_invoked  = $fallbackScriptInvoked
        regproxy_bound_remaining = $regProxyRem
        crash_marker_remaining   = $markerRem
        rollback_file_remaining  = $rollbackRem
        service_marker_remaining = $svcMarkerFinal
        firewall_rules_remaining = $fwRem
        pcie_oem_driver_ok       = $pcieOemDriverOk
        wifi_adapter_present     = $wifiAdapterPresent
        wifi_adapter_up          = $wifiAdapterUp
        oem_wifi_verified        = $oemVerified
        notes                    = $cleanupNotes.ToArray()
        post_state               = $postCleanLive
    }
    try {
        Write-RedactedJsonFile -Path (Join-Path $RawDir 'cleanup-restore.json') -Data $cleanupPayload
    } catch {
        Write-StageWarn "写入 cleanup-restore.json 失败: $($_.Exception.Message)"
    }

    $cSw.Stop()
    $cVerdict = if (-not $oemVerified) { 'FAIL' } elseif ($script:InitialWifiNotConnected) { 'PARTIAL' } else { 'PASS' }
    $cReason = if ($cVerdict -eq 'PARTIAL') {
        '驱动、标记与防火墙均已恢复，但测试前原厂 Wi-Fi 未联网，无法验证恢复联网'
    } elseif ($oemVerified) {
        "RegProxy 绑定=0, crash_marker=false, awdl0 防火墙残留=0, 原厂 Wi-Fi 驱动与连接验证正常"
    } else {
        "清理或原厂 Wi-Fi 恢复核验未通过: $($failDetails.ToArray() -join '; ')"
    }
    $StageResults['cleanup'] = [ordered]@{
        verdict       = $cVerdict
        duration_secs = [Math]::Round($cSw.Elapsed.TotalSeconds, 2)
        reason        = $cReason
        metrics       = [ordered]@{
            disable_attempted        = $disableAttempted
            disable_succeeded        = $disableSucceeded
            restore_wifi_invoked     = $restoreWifiInvoked
            fallback_exe_invoked     = $fallbackExeInvoked
            fallback_script_invoked  = $fallbackScriptInvoked
            regproxy_bound_remaining = $regProxyRem
            crash_marker_remaining   = $markerRem
            rollback_file_remaining  = $rollbackRem
            firewall_rules_remaining = $fwRem
            pcie_oem_driver_ok       = $pcieOemDriverOk
            wifi_adapter_present     = $wifiAdapterPresent
            wifi_adapter_up          = $wifiAdapterUp
            oem_wifi_verified        = $oemVerified
        }
        raw_files     = @('raw/cleanup-restore.json')
    }
    Write-StageVerdict -StageName 'cleanup' -Verdict $cVerdict -Reason $cReason

    # 构建手工核验项与阈值并输出最终 summary.json / summary.md
    $FinalManualChecks = New-DefaultManualChecks -EffectiveMode $script:EffectiveRadioMode
    try {
        Apply-ManualCheckOverrides `
            -ManualChecks $FinalManualChecks `
            -ExistingManualChecks $null `
            -JsonOverrides $ParsedManualJsonOverrides `
            -CliOverrides $ParsedCliManualOverrides
    } catch {
        Write-StageWarn "应用手工核验备注异常: $($_.Exception.Message)"
    }

    $ThresholdsObj = [ordered]@{
        min_loopback_avg_mb_s        = $MinLoopbackAvgMbS
        min_live_throughput_mb_s     = $MinLiveThroughputMbS
        soak_count                   = $SoakCount
        soak_size                    = $SoakSize
        min_soak_success_rate_pct    = $MinSoakSuccessRatePct
        min_soak_p50_mb_s            = $MinSoakP50MbS
        max_rpq_tx_fail_rate_pct     = $MaxRpqTxFailRatePct
        max_stale_wp_reclaimed_delta = $MaxStaleWpReclaimedDelta
        max_idle_memory_mb           = $MaxIdleMemoryMb
        sleep_recovery_timeout_secs  = $SleepRecoveryTimeoutSecs
    }

    $finalSummaryObj = Write-AcceptanceSummaryFiles `
        -TargetReportDir $ReportDir `
        -StageResultsMap $StageResults `
        -ManualChecksMap $FinalManualChecks `
        -EnvironmentMap $EnvMeta `
        -ThresholdsMap $ThresholdsObj `
        -EffectiveMode $script:EffectiveRadioMode `
        -RequestedSkipList (ConvertTo-SafeArray $SkipSet) `
        -FatalErrorText $FatalStageException `
        -DiagZeroPiiLeakedVal $script:DiagZeroPiiLeaked

    $script:FinalOverallVerdict = [string]$finalSummaryObj['overall_verdict']
}

if ($script:FinalOverallVerdict -eq 'FAIL') {
    exit 1
}
exit 0
