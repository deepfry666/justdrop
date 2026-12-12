<#
.SYNOPSIS
    JustDrop Windows 实体硬件一键验收脚本（兼容 Windows PowerShell 5.1 与 PowerShell 7+）。

.DESCRIPTION
    在一次实机硬件测试窗口中自动完成 7 个验收阶段，并在同一输出目录生成结构化、可回归对比且
    已完成隐私脱敏的验收报告（summary.json + summary.md + diag-redacted/ + raw/）：
      a. env      — OS Build、justdrop diag --json --export-redacted、radio-probe、service-status、PnP 驱动绑定、版本信息
      b. loopback — 无硬件协议栈/TLS/磁盘基线基准（justdrop bench --mode loopback）
      c. live     — 真实 Apple 设备多档体积吞吐矩阵（justdrop bench --mode live），带中英双语确认提示
      d. soak     — N 次连续大文件稳定性压测（默认 50 次），统计成功率、P50/P95 吞吐及 rpq_tx_fail / tx_wp_stale_reclaimed 等遥测
      e. memory   — JustDrop.App + justdrop-service 空载内存采样（对比 35 MB 预算）
      f. sleep    — 可选引导式睡眠/唤醒恢复验证（验证服务恢复且原厂 Wi-Fi 已归还）
      g. cleanup  — 始终执行的清理与兜底恢复（即使前序阶段报错也确保恢复原厂 Wi-Fi 并写入报告）

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#>
#Requires -RunAsAdministrator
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
    [ValidateRange(5, 3600)]
    [int]$LiveTimeoutSecs = 600,

    [Parameter(Mandatory = $false)]
    [double]$MinLiveThroughputMbS = 20.0,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 500)]
    [int]$SoakCount = 50,

    [Parameter(Mandatory = $false)]
    [string]$SoakSize = '10M',

    [Parameter(Mandatory = $false)]
    [ValidateRange(5, 3600)]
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
    [ValidateRange(10, 3600)]
    [int]$MemoryDurationSecs = 180,

    [Parameter(Mandatory = $false)]
    [ValidateRange(2, 300)]
    [int]$MemoryIntervalSecs = 10,

    [Parameter(Mandatory = $false)]
    [double]$MaxIdleMemoryMb = 35.0,

    [Parameter(Mandatory = $false)]
    [switch]$AllowMissingApp,

    [Parameter(Mandatory = $false)]
    [ValidateRange(10, 600)]
    [int]$SleepRecoveryTimeoutSecs = 60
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
# 基础辅助函数（严格兼容 PowerShell 5.1）
# ============================================================================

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
    } elseif ($Verdict -eq 'FAIL') {
        $color = 'Red'
    } elseif ($Verdict -eq 'SKIP') {
        $color = 'Yellow'
    }
    Write-Host ("[{0}] {1,-10} -> {2}" -f $Verdict, $StageName, $Reason) -ForegroundColor $color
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
        if ($Obj.Contains($Name)) {
            return $Obj[$Name]
        }
        return $Default
    }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -ne $prop) {
        return $prop.Value
    }
    return $Default
}

function ConvertTo-SafeArray {
    param($Value)
    if ($null -eq $Value) {
        return @()
    }
    return @($Value)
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
        # 如果首尾混入非 JSON 行，尝试截取首个 { 或 [ 到末尾 } 或 ]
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
        [double[]]$Values,
        [double]$Percentile
    )
    $arr = ConvertTo-SafeArray $Values
    if ($arr.Count -eq 0) {
        return 0.0
    }
    $sorted = @($arr | Sort-Object)
    $rank = [int][Math]::Ceiling(($Percentile / 100.0) * $sorted.Count)
    $idx = $rank - 1
    if ($idx -lt 0) { $idx = 0 }
    if ($idx -ge $sorted.Count) { $idx = $sorted.Count - 1 }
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
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $quotedArgs = @()
    foreach ($a in (ConvertTo-SafeArray $Arguments)) {
        $quotedArgs += (Format-WinArg -Arg ([string]$a))
    }
    $psi.Arguments = ($quotedArgs -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $script:Utf8NoBom
    $psi.StandardErrorEncoding = $script:Utf8NoBom

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()

    # 并发排空 stdout，避免与 stderr 互相阻塞缓冲区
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
        StdErr   = ($stderrLines -join "`n")
    }
}

function Resolve-BinaryPath {
    param(
        [Parameter(Mandatory = $true)][string]$ExeName,
        [string]$ExplicitPath = '',
        [string[]]$ExtraRelativePaths = @(),
        [switch]$Optional
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) {
            return (Resolve-Path -LiteralPath $ExplicitPath).Path
        }
        throw "指定的程序路径不存在: $ExplicitPath"
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    $candidates.Add((Join-Path $script:ScriptDir $ExeName))
    $candidates.Add((Join-Path $script:RepoRoot $ExeName))
    $candidates.Add((Join-Path (Join-Path $script:RepoRoot 'dist') (Join-Path 'test-bundle' $ExeName)))
    $candidates.Add((Join-Path (Join-Path $script:RepoRoot 'target') (Join-Path 'release' $ExeName)))
    $candidates.Add((Join-Path (Join-Path $script:RepoRoot 'target') (Join-Path 'debug' $ExeName)))
    foreach ($rel in (ConvertTo-SafeArray $ExtraRelativePaths)) {
        $candidates.Add((Join-Path $script:ScriptDir $rel))
        $candidates.Add((Join-Path $script:RepoRoot $rel))
    }
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles})) {
        $candidates.Add((Join-Path (Join-Path ${env:ProgramFiles} 'JustDrop') $ExeName))
        foreach ($rel in (ConvertTo-SafeArray $ExtraRelativePaths)) {
            $candidates.Add((Join-Path (Join-Path ${env:ProgramFiles} 'JustDrop') $rel))
        }
    }
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $candidates.Add((Join-Path (Join-Path ${env:ProgramFiles(x86)} 'JustDrop') $ExeName))
    }

    foreach ($cand in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $cand).Path
        }
    }

    $cmd = Get-Command -Name $ExeName -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }

    if ($Optional) {
        return ''
    }
    throw "未找到必需可执行文件 '$ExeName'。请先构建或安装 JustDrop，或通过参数显式指定路径。"
}

function Resolve-OemRestoreScript {
    param([string]$ServiceBinPath = '')

    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($ServiceBinPath)) {
        $svcDir = Split-Path -Path $ServiceBinPath -Parent
        $drv1 = Join-Path $svcDir 'driver'
        $reg1 = Join-Path $drv1 'regproxy'
        $scr1 = Join-Path $reg1 'scripts'
        $candidates.Add((Join-Path $scr1 'restore-oem-wifi.ps1'))
    }
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles})) {
        $pfJd = Join-Path ${env:ProgramFiles} 'JustDrop'
        $pfDrv = Join-Path $pfJd 'driver'
        $pfReg = Join-Path $pfDrv 'regproxy'
        $pfScr = Join-Path $pfReg 'scripts'
        $candidates.Add((Join-Path $pfScr 'restore-oem-wifi.ps1'))
    }
    $repoDrv = Join-Path $script:RepoRoot 'driver'
    $repoReg = Join-Path $repoDrv 'regproxy'
    $repoScr = Join-Path $repoReg 'scripts'
    $candidates.Add((Join-Path $repoScr 'restore-oem-wifi.ps1'))

    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Leaf) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    return ''
}

function Get-BinaryVersionString {
    param(
        [string]$BinPath,
        [switch]$RunVersionFlag
    )
    if ([string]::IsNullOrWhiteSpace($BinPath) -or -not (Test-Path -LiteralPath $BinPath -PathType Leaf)) {
        return ''
    }
    if ($RunVersionFlag) {
        try {
            $res = Invoke-CliProcess -FilePath $BinPath -Arguments @('--version')
            if ($res.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($res.StdOut)) {
                return ($res.StdOut.Trim() -split "`r?`n")[0].Trim()
            }
        } catch {
            # 回退到 PE FileVersionInfo
        }
    }
    try {
        $vi = (Get-Item -LiteralPath $BinPath).VersionInfo
        if (-not [string]::IsNullOrWhiteSpace($vi.ProductVersion)) {
            return $vi.ProductVersion.Trim()
        }
        if (-not [string]::IsNullOrWhiteSpace($vi.FileVersion)) {
            return $vi.FileVersion.Trim()
        }
    } catch {
        # 忽略版本读取异常
    }
    return ''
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

$script:CommonSkipWords = @(
    'id', 'pc', 'os', 'ip', 'ok', 'no', 'on', 'yes', 'off', 'mac', 'usb', 'ble',
    'win', 'dev', 'pro', 'user', 'host', 'file', 'peer', 'ssid', 'tier', 'wifi',
    'wi-fi', 'home', 'ready', 'windows', 'justdrop', 'admin', 'system', 'default'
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
    foreach ($entry in $script:LiteralRedactPairs) {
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
    if (-not [string]::IsNullOrWhiteSpace($baseIp) -and $baseIp.Length -ge 4) {
        $hasBase = $false
        foreach ($entry in $script:LiteralRedactPairs) {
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
    if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
        [void](Register-RedactSecret -Kind 'USER' -RawValue $env:USERNAME)
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $leaf = Split-Path -Path $env:USERPROFILE -Leaf
        if (-not [string]::IsNullOrWhiteSpace($leaf)) {
            [void](Register-RedactSecret -Kind 'USER' -RawValue $leaf)
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($Peer)) {
        if ($Peer -match 'fe80:') {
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

    # 1. 按长度降序替换已注册字面量敏感词
    $ordered = @($script:LiteralRedactPairs | Sort-Object { $_.Raw.Length } -Descending)
    foreach ($item in $ordered) {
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

    # 2. 替换 Windows 用户目录路径中的用户名（兼容普通与 JSON 双反斜杠）
    $text = [regex]::Replace(
        $text,
        '(?i)([A-Za-z]:\\+Users\\+)([^\\"\r\n\s/]+)',
        {
            param($m)
            $tok = Register-RedactSecret -Kind 'USER' -RawValue $m.Groups[2].Value
            return ($m.Groups[1].Value + $tok)
        }
    )

    # 3. 替换 USB 序列号字段
    $text = [regex]::Replace(
        $text,
        '(?i)("serial"\s*:\s*")([^"]+)(")',
        {
            param($m)
            $tok = Register-RedactSecret -Kind 'HOST' -RawValue $m.Groups[2].Value
            return ($m.Groups[1].Value + $tok + $m.Groups[3].Value)
        }
    )

    # 4. 替换 MAC 地址（避免匹配 PCI\VEN_... 或时间戳）
    $text = [regex]::Replace(
        $text,
        '(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])',
        {
            param($m)
            return (Register-RedactSecret -Kind 'MAC' -RawValue $m.Value)
        }
    )

    # 5. 替换链路本地 IPv6（含可选 [fe80::...%zone]:port 或 fe80::...，要求至少包含一个十六进制段避免误伤 fe80::/64 文档前缀）
    $text = [regex]::Replace(
        $text,
        '(?i)\[?(fe80:(?:[0-9a-f:]*[0-9a-f])(?:%[0-9a-z._-]+)?)\]?(?::(\d{1,5}))?',
        {
            param($m)
            $tok = Register-RedactSecret -Kind 'IP' -RawValue $m.Groups[1].Value
            if ($m.Groups[2].Success) {
                return "$tok`:$($m.Groups[2].Value)"
            }
            return $tok
        }
    )

    # 6. 替换常见私有 IPv4（显式避开 10.0.<4-5位Windows内部版本号> 与二进制版本号）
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
    $json = $Data | ConvertTo-Json -Depth 12
    Write-RedactedTextFile -Path $Path -Content $json
}

function Test-SummaryRedaction {
    param([string[]]$FilePaths)
    foreach ($fp in (ConvertTo-SafeArray $FilePaths)) {
        if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) { continue }
        $raw = [System.IO.File]::ReadAllText($fp, $script:Utf8NoBom)
        $lower = $raw.ToLowerInvariant()
        if ($lower -match 'fe80:(?:[0-9a-f:]*[0-9a-f])') {
            return $false
        }
        foreach ($u in $script:SeededUsernames) {
            $esc = [regex]::Escape($u)
            if ($lower -match "(?<![a-z0-9_])$esc(?![a-z0-9_])") {
                return $false
            }
        }
        foreach ($h in $script:SeededHostnames) {
            $esc = [regex]::Escape($h)
            if ($lower -match "(?<![a-z0-9_])$esc(?![a-z0-9_])") {
                return $false
            }
        }
    }
    return $true
}

# ============================================================================
# 实时 PnP 驱动绑定与网卡状态检测（对齐 driver/regproxy/scripts/restore-oem-wifi.ps1）
# ============================================================================

function Get-PnpPropertyDataSafe {
    param(
        [Parameter(Mandatory = $true)][string]$InstanceId,
        [Parameter(Mandatory = $true)][string]$KeyName
    )
    $prop = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $KeyName -ErrorAction SilentlyContinue
    if ($null -ne $prop -and $null -ne $prop.PSObject.Properties['Data']) {
        return $prop.Data
    }
    return $null
}

function Get-LiveWifiAndRegProxyState {
    $pciEntries = New-Object System.Collections.Generic.List[psobject]
    $regProxyBound = New-Object System.Collections.Generic.List[psobject]

    $presentPci = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -like 'PCI\*' })

    foreach ($dev in $presentPci) {
        $instId = [string]$dev.InstanceId
        $pnpClass = [string]$dev.Class
        $provider = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverProvider')
        $driverDesc = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverDesc')
        $infPath = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverInfPath')
        $drvVersion = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverVersion')
        $friendly = [string]$dev.FriendlyName
        $hwIdsRaw = Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_HardwareIds'
        $hwIds = if ($null -ne $hwIdsRaw) { @($hwIdsRaw | ForEach-Object { [string]$_ }) } else { @() }

        $isRegProxy = ($provider -eq 'JustDrop Project') -or
            ($friendly -like 'JustDrop PCIe RegProxy*') -or
            ($driverDesc -like 'JustDrop PCIe RegProxy*')

        $isWireless = ($pnpClass -eq 'Net' -and ($friendly -match 'Wi-?Fi|Wireless|802\.11|RTL88|RTL89|AX2|MT79' -or $driverDesc -match 'Wi-?Fi|Wireless|802\.11'))
        $isKnownRealtekPci = ($instId -match 'VEN_10EC&DEV_(C852|B852|8922|8821)')

        if (-not ($isRegProxy -or $isWireless -or $isKnownRealtekPci)) {
            continue
        }

        $entry = [PSCustomObject]@{
            InstanceId      = $instId
            Class           = $pnpClass
            Status          = [string]$dev.Status
            FriendlyName    = $friendly
            DriverDesc      = $driverDesc
            DriverProvider  = $provider
            DriverVersion   = $drvVersion
            DriverInfPath   = $infPath
            HardwareIds     = $hwIds
            IsRegProxyBound = $isRegProxy
        }
        $pciEntries.Add($entry)
        if ($isRegProxy) {
            $regProxyBound.Add($entry)
        }
    }

    $netAdapters = @()
    try {
        $netAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Name -ne 'awdl0' -and
                $_.InterfaceDescription -notmatch 'Virtual|Loopback|Wintun|Hyper-V|Bluetooth|TAP|Tailscale|WireGuard' -and
                ($_.PhysicalMediaType -eq 'Native 802.11' -or $_.MediaType -eq 'Native 802.11' -or $_.InterfaceDescription -match 'Wi-?Fi|Wireless|802\.11')
            } | ForEach-Object {
                [PSCustomObject]@{
                    Name                 = [string]$_.Name
                    InterfaceDescription = [string]$_.InterfaceDescription
                    Status               = [string]$_.Status
                    MediaType            = [string]$_.MediaType
                    LinkSpeed            = [string]$_.LinkSpeed
                }
            })
    } catch {
        $netAdapters = @()
    }

    $firewallRules = @()
    try {
        $firewallRules = @(Get-NetFirewallRule -Group 'JustDrop AWDL' -ErrorAction SilentlyContinue |
            ForEach-Object { [string]$_.DisplayName })
    } catch {
        $firewallRules = @()
    }

    $markerPath = Join-Path (Join-Path $env:ProgramData 'JustDrop') 'radio_takeover.marker.json'
    $markerPresent = Test-Path -LiteralPath $markerPath -PathType Leaf

    return [PSCustomObject]@{
        PciWirelessDevices     = @($pciEntries)
        RegProxyBoundDevices   = @($regProxyBound)
        RegProxyBoundCount     = @($regProxyBound).Count
        WifiNetAdapters        = @($netAdapters)
        FirewallRuleNames      = @($firewallRules)
        FirewallRuleCount      = @($firewallRules).Count
        CrashMarkerPath        = $markerPath
        CrashMarkerPresent     = $markerPresent
    }
}

# ============================================================================
# 交互提示辅助（中文优先双语提示）
# ============================================================================

function Wait-OperatorEnter {
    param(
        [Parameter(Mandatory = $true)][string]$ZhPrompt,
        [Parameter(Mandatory = $true)][string]$EnPrompt,
        [switch]$AllowSkip
    )
    Write-Host ''
    Write-Host '------------------------------------------------------------------------' -ForegroundColor Yellow
    Write-Host "  [操作提示 / Action Required]" -ForegroundColor Yellow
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
            Skipped = $false
            Peer    = $ExplicitPeer.Trim()
            PeersRaw = @()
        }
    }

    while ($true) {
        $res = Invoke-CliProcess -FilePath $JustDropPath -Arguments @('peers', '--lang', 'zh-CN', '--json')
        $peersList = @()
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

function Ensure-AirDropEnabled {
    param(
        [Parameter(Mandatory = $true)][string]$JustDropPath,
        [Parameter(Mandatory = $true)][string]$EffectiveMode
    )
    $stRes = Invoke-CliProcess -FilePath $JustDropPath -Arguments @('service-status', '--lang', 'zh-CN', '--json')
    if ($stRes.ExitCode -eq 0) {
        $stObj = ConvertFrom-JsonSafe -Text $stRes.StdOut
        $running = [bool](Get-JsonProp $stObj 'running' $false)
        if (-not $running) {
            throw 'JustDropService 未运行（Named Pipe 不可达），无法启用无线电。'
        }
        $inner = Get-JsonProp $stObj 'status'
        $curState = [string](Get-JsonProp $inner 'state' 'Idle')
        if ($curState -eq 'Running_USB' -or $curState -eq 'Running_PCIe') {
            return $stObj
        }
    }

    $enableArgs = @('enable')
    if ($EffectiveMode -eq 'pcie') {
        $enableArgs += '--allow-pcie'
    }
    if ($AllowExperimentalTier3) {
        $enableArgs += '--allow-experimental-tier3'
    }
    $enableArgs += @('--lang', 'zh-CN', '--json')

    Write-StageInfo ("正在启用无线电 (mode={0}): justdrop {1}" -f $EffectiveMode, ($enableArgs -join ' '))
    $enRes = Invoke-CliProcess -FilePath $JustDropPath -Arguments $enableArgs
    if ($enRes.ExitCode -ne 0) {
        throw ("justdrop enable 失败 (exit {0}): {1} {2}" -f $enRes.ExitCode, $enRes.StdOut, $enRes.StdErr)
    }
    Start-Sleep -Seconds 3
    return (ConvertFrom-JsonSafe -Text $enRes.StdOut)
}

function Resolve-ServiceLogPath {
    param(
        [string]$ExplicitLogPath,
        $ServiceStatusObj
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitLogPath)) {
        if (Test-Path -LiteralPath $ExplicitLogPath) {
            return (Resolve-Path -LiteralPath $ExplicitLogPath).Path
        }
        return ''
    }
    if ($null -ne $ServiceStatusObj) {
        $st = Get-JsonProp $ServiceStatusObj 'status'
        $p = [string](Get-JsonProp $st 'log_file_path' '')
        if (-not [string]::IsNullOrWhiteSpace($p) -and (Test-Path -LiteralPath $p)) {
            return $p
        }
    }
    $defaultLog = Join-Path (Join-Path (Join-Path $env:ProgramData 'JustDrop') 'logs') 'justdrop-service.log'
    if (Test-Path -LiteralPath $defaultLog) {
        return $defaultLog
    }
    return ''
}

function Convert-TelemetryToSummary {
    param($TelemetryObj)
    if ($null -eq $TelemetryObj) {
        return [ordered]@{ present = $false }
    }
    $c = Get-JsonProp $TelemetryObj 'counters'
    $r = Get-JsonProp $TelemetryObj 'rate_ampdu'
    return [ordered]@{
        present                     = $true
        scope                       = [string](Get-JsonProp $TelemetryObj 'scope' '')
        samples                     = [int](Get-JsonProp $TelemetryObj 'telemetry_samples' 0)
        lines_scanned               = [int](Get-JsonProp $TelemetryObj 'lines_scanned' 0)
        tx_be_ok                    = [int64](Get-JsonProp $c 'tx_be_ok' 0)
        delta_tx_be_ok              = [int64](Get-JsonProp $c 'delta_tx_be_ok' 0)
        tx_mgmt_ok                  = [int64](Get-JsonProp $c 'tx_mgmt_ok' 0)
        delta_tx_mgmt_ok            = [int64](Get-JsonProp $c 'delta_tx_mgmt_ok' 0)
        rx_ok                       = [int64](Get-JsonProp $c 'rx_ok' 0)
        delta_rx_ok                 = [int64](Get-JsonProp $c 'delta_rx_ok' 0)
        tx_ring_full                = [int64](Get-JsonProp $c 'tx_ring_full' 0)
        delta_tx_ring_full          = [int64](Get-JsonProp $c 'delta_tx_ring_full' 0)
        tx_wp_stale_reclaimed       = [int64](Get-JsonProp $c 'tx_wp_stale_reclaimed' 0)
        delta_tx_wp_stale_reclaimed = [int64](Get-JsonProp $c 'delta_tx_wp_stale_reclaimed' 0)
        stale_reclaim_warn_events   = [int64](Get-JsonProp $c 'stale_reclaim_warn_events' 0)
        rpq_tx_done                 = [int64](Get-JsonProp $c 'rpq_tx_done' 0)
        delta_rpq_tx_done           = [int64](Get-JsonProp $c 'delta_rpq_tx_done' 0)
        rpq_tx_fail                 = [int64](Get-JsonProp $c 'rpq_tx_fail' 0)
        delta_rpq_tx_fail           = [int64](Get-JsonProp $c 'delta_rpq_tx_fail' 0)
        rpq_tx_fail_rate_pct        = [Math]::Round([double](Get-JsonProp $c 'rpq_tx_fail_rate_pct' 0.0), 4)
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
# 参数验证与初始化
# ============================================================================

$ValidSkipStages = @('env', 'loopback', 'live', 'soak', 'memory', 'sleep')
$SkipSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($rawSkipItem in (ConvertTo-SafeArray $Skip)) {
    foreach ($part in ($rawSkipItem -split ',')) {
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
    foreach ($part in ($rawSizeItem -split ',')) {
        $tok = $part.Trim()
        if (-not [string]::IsNullOrWhiteSpace($tok)) {
            $NormalizedLiveSizes.Add($tok)
        }
    }
}
if ($NormalizedLiveSizes.Count -eq 0) {
    throw '-LiveSizes 不能为空（示例: 10M,100M,1G）。'
}

$resolvedJustDrop = Resolve-BinaryPath -ExeName 'justdrop.exe' -ExplicitPath $JustDropExe
$resolvedService = Resolve-BinaryPath -ExeName 'justdrop-service.exe' -ExplicitPath $ServiceExe -Optional
$resolvedRestoreWifi = Resolve-BinaryPath -ExeName 'justdrop-restore-wifi.exe' -ExplicitPath $RestoreWifiExe -Optional
$resolvedApp = Resolve-BinaryPath -ExeName 'JustDrop.App.exe' -ExplicitPath $AppExe -ExtraRelativePaths @(
    'app\JustDrop.App.exe',
    'dist\ci-app-publish\JustDrop.App.exe',
    'ui\JustDrop.App\bin\x64\Release\net8.0-windows10.0.22621.0\win-x64\JustDrop.App.exe'
) -Optional
$resolvedOemScript = Resolve-OemRestoreScript -ServiceBinPath $resolvedService

$timestampSlug = (Get-Date).ToString('yyyyMMdd-HHmmss')
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path (Get-Location).Path 'hw-acceptance-reports'
}
$ReportDir = Join-Path $OutputRoot ("hw-acceptance-$timestampSlug")
$RawDir = Join-Path $ReportDir 'raw'
$DiagRedactedDir = Join-Path $ReportDir 'diag-redacted'
New-Item -ItemType Directory -Force -Path $ReportDir, $RawDir, $DiagRedactedDir | Out-Null

Initialize-RedactSeed

Write-Banner 'JustDrop 硬件实机一站式验收套件 / Hardware Acceptance Kit'
Write-StageInfo "justdrop CLI: $resolvedJustDrop"
Write-StageInfo "输出目录:     $ReportDir"
Write-StageInfo "无线电模式:   $RadioMode"
if ($SkipSet.Count -gt 0) {
    Write-StageInfo ("跳过阶段:     {0}" -f (@($SkipSet) -join ', '))
}

$EnvMeta = [ordered]@{
    os_caption          = ''
    os_version          = ''
    os_build            = ''
    os_display_version  = ''
    os_ubr              = $null
    powershell_edition  = [string]$PSVersionTable.PSEdition
    powershell_version  = [string]$PSVersionTable.PSVersion
    adapter_chipset     = ''
    adapter_bus         = ''
    adapter_tier        = ''
    oem_driver_version  = ''
    oem_driver_provider = ''
    cli_version         = Get-BinaryVersionString -BinPath $resolvedJustDrop -RunVersionFlag
    service_version     = Get-BinaryVersionString -BinPath $resolvedService -RunVersionFlag
    restore_wifi_version = Get-BinaryVersionString -BinPath $resolvedRestoreWifi -RunVersionFlag
    app_version         = Get-BinaryVersionString -BinPath $resolvedApp
    git_commit          = ''
}

try {
    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    if ($null -ne $gitCmd) {
        $gitOut = & $gitCmd.Source -C $script:RepoRoot rev-parse --short HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($gitOut)) {
            $EnvMeta.git_commit = ([string]$gitOut).Trim()
        }
    }
} catch {
    # 压缩包测试环境无 .git 属正常
}

$StageResults = [ordered]@{}
foreach ($stName in @('env', 'loopback', 'live', 'soak', 'memory', 'sleep', 'cleanup')) {
    $StageResults[$stName] = [ordered]@{
        verdict       = 'SKIP'
        duration_secs = 0.0
        reason        = '未执行'
        metrics       = [ordered]@{}
        raw_files     = @()
    }
}

$script:LastRadioProbeObj = $null
$script:LastServiceStatusObj = $null
$script:SelectedPeer = $Peer.Trim()
$script:EffectiveRadioMode = $RadioMode
$script:ResolvedLogPath = ''
$script:DiagZeroPiiLeaked = $null
$FatalStageException = ''

# ============================================================================
# 7 个阶段主体执行（由 try/finally 包裹确保 cleanup 与报告落盘必定执行）
# ============================================================================

try {
    # ------------------------------------------------------------------------
    # Stage a: env (环境与驱动绑定快照)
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
        Write-Banner 'Stage 1/7 [env]: 环境、硬件兼容与服务状态快照'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
            if ($null -ne $osInfo) {
                $EnvMeta.os_caption = [string]$osInfo.Caption
                $EnvMeta.os_version = [string]$osInfo.Version
                $EnvMeta.os_build = [string]$osInfo.BuildNumber
            }
            $ntKey = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
            if ($null -ne $ntKey) {
                $EnvMeta.os_display_version = [string](Get-JsonProp $ntKey 'DisplayVersion' '')
                $ubrVal = Get-JsonProp $ntKey 'UBR' $null
                if ($null -ne $ubrVal) { $EnvMeta.os_ubr = [int]$ubrVal }
            }

            # 1) justdrop diag --lang zh-CN --export-redacted <dir> --json
            #    注意: diag --json stdout 本身含未脱敏内存视图，仅在内存中读取 verdict 并用它补充脱敏种子，绝不原样落盘。
            $diagArgs = @('diag', '--lang', 'zh-CN', '--export-redacted', $DiagRedactedDir, '--json')
            if ($AllowExperimentalTier3) {
                $diagArgs += '--allow-experimental-tier3'
            }
            $diagRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $diagArgs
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
            $rpArgs = @('radio-probe', '--json')
            $rpRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $rpArgs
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

            # 3) justdrop service-status --lang zh-CN --json + Get-Service
            $ssRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
            $ssObj = ConvertFrom-JsonSafe -Text $ssRes.StdOut
            $script:LastServiceStatusObj = $ssObj
            $svcStatusInner = Get-JsonProp $ssObj 'status'
            $devName = [string](Get-JsonProp $ssObj 'device_name' '')
            if (-not [string]::IsNullOrWhiteSpace($devName)) {
                [void](Register-RedactSecret -Kind 'HOST' -RawValue $devName)
            }
            if (-not [string]::IsNullOrWhiteSpace($ssRes.StdOut)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'service-status.json') -Content $ssRes.StdOut
            }

            $winSvc = Get-Service -Name 'JustDropService' -ErrorAction SilentlyContinue
            $scmStatus = if ($null -ne $winSvc) { [string]$winSvc.Status } else { 'NotInstalled' }

            $svcRunning = [bool](Get-JsonProp $ssObj 'running' $false)
            $svcState = [string](Get-JsonProp $svcStatusInner 'state' 'Offline')
            $script:ResolvedLogPath = Resolve-ServiceLogPath -ExplicitLogPath $LogPath -ServiceStatusObj $ssObj
            $script:EffectiveRadioMode = Resolve-EffectiveRadioMode -RequestedMode $RadioMode -RadioProbeObj $rpObj

            # 4) 实时 PnP 驱动绑定与防火墙/标记状态
            $liveState = Get-LiveWifiAndRegProxyState
            Write-RedactedJsonFile -Path (Join-Path $RawDir 'pnp-binding.json') -Data $liveState

            # 填充环境中的主力适配器元信息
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
            }

            $diagOk = ($diagRes.ExitCode -eq 0) -and (($diagVerdict -eq 'ready') -or ($AllowReceiveOnlyEnv -and $diagVerdict -eq 'receive_only'))
            $passed = $diagOk -and $zeroPiiLeaked -and ($rpRes.ExitCode -eq 0) -and $svcRunning

            $reasons = New-Object System.Collections.Generic.List[string]
            if (-not $diagOk) { $reasons.Add("diag.verdict=$diagVerdict (exit=$($diagRes.ExitCode))") }
            if (-not $zeroPiiLeaked) { $reasons.Add('diag 脱敏自检未通过') }
            if ($rpRes.ExitCode -ne 0) { $reasons.Add("radio-probe exit=$($rpRes.ExitCode)") }
            if (-not $svcRunning) { $reasons.Add("JustDropService 未就绪 (SCM=$scmStatus)") }

            $verdict = if ($passed) { 'PASS' } else { 'FAIL' }
            $reasonText = if ($passed) {
                "OS Build $($EnvMeta.os_build), diag=$diagVerdict, adapter=$($EnvMeta.adapter_chipset), service=$svcState, zero_pii_leaked=true"
            } else {
                $reasons -join '; '
            }

            $sw.Stop()
            $StageResults['env'] = [ordered]@{
                verdict       = $verdict
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = $reasonText
                metrics       = [ordered]@{
                    diag_verdict             = $diagVerdict
                    zero_pii_leaked          = $zeroPiiLeaked
                    best_tier                = $bestTier
                    recommended_mode         = $recMode
                    ble_peripheral_supported = $blePerip
                    ble_radio_on             = $bleOn
                    service_running          = $svcRunning
                    service_state            = $svcState
                    scm_service_status       = $scmStatus
                    regproxy_bound_initial   = ($liveState.RegProxyBoundCount -gt 0)
                    regproxy_bound_count     = $liveState.RegProxyBoundCount
                    usb_adapter_count        = $usbAdapters.Count
                    pcie_adapter_count       = $pcieAdapters.Count
                    effective_radio_mode     = $script:EffectiveRadioMode
                    resolved_log_path_found  = (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath))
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
            $StageResults['env'] = [ordered]@{
                verdict       = 'FAIL'
                duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                reason        = "env 阶段异常: $msg"
                metrics       = [ordered]@{}
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'env' -Verdict 'FAIL' -Reason $msg
        }
    }

    # 如果跳过 env 但尚未确定日志路径与无线电模式，尽最大努力初始化
    if ([string]::IsNullOrWhiteSpace($script:ResolvedLogPath)) {
        $ssFallbackRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
        $ssFallbackObj = ConvertFrom-JsonSafe -Text $ssFallbackRes.StdOut
        $script:ResolvedLogPath = Resolve-ServiceLogPath -ExplicitLogPath $LogPath -ServiceStatusObj $ssFallbackObj
    }
    if ($RadioMode -eq 'auto' -and $null -eq $script:LastRadioProbeObj) {
        $rpFallbackRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('radio-probe', '--json')
        $script:LastRadioProbeObj = ConvertFrom-JsonSafe -Text $rpFallbackRes.StdOut
        $script:EffectiveRadioMode = Resolve-EffectiveRadioMode -RequestedMode $RadioMode -RadioProbeObj $script:LastRadioProbeObj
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
            $overallAvg = [Math]::Round([double](Get-JsonProp $lbObj 'overall_avg_mb_s' 0.0), 2)

            $sizeSummaries = @()
            foreach ($s in (ConvertTo-SafeArray (Get-JsonProp $lbObj 'sizes'))) {
                $sizeSummaries += [ordered]@{
                    size_label     = [string](Get-JsonProp $s 'size_label' '')
                    size_bytes     = [int64](Get-JsonProp $s 'size_bytes' 0)
                    repeat         = [int](Get-JsonProp $s 'repeat' 0)
                    succeeded      = [int](Get-JsonProp $s 'succeeded' 0)
                    failed         = [int](Get-JsonProp $s 'failed' 0)
                    min_mb_s       = [Math]::Round([double](Get-JsonProp $s 'min_mb_s' 0.0), 2)
                    p50_mb_s       = [Math]::Round([double](Get-JsonProp $s 'p50_mb_s' 0.0), 2)
                    avg_mb_s       = [Math]::Round([double](Get-JsonProp $s 'avg_mb_s' 0.0), 2)
                    p95_mb_s       = [Math]::Round([double](Get-JsonProp $s 'p95_mb_s' 0.0), 2)
                    max_mb_s       = [Math]::Round([double](Get-JsonProp $s 'max_mb_s' 0.0), 2)
                    p50_elapsed_ms = [int64](Get-JsonProp $s 'p50_elapsed_ms' 0)
                    p95_elapsed_ms = [int64](Get-JsonProp $s 'p95_elapsed_ms' 0)
                }
            }

            $ok = ($lbRes.ExitCode -eq 0) -and $lbPassedFlag -and $awdlPassed -and ($overallAvg -ge $MinLoopbackAvgMbS)
            $verdict = if ($ok) { 'PASS' } else { 'FAIL' }
            $reasonText = if ($ok) {
                "overall_avg=$overallAvg MB/s (>= $MinLoopbackAvgMbS), awdl_mock=PASS (${awdlPeerUpMs}ms)"
            } else {
                "exit=$($lbRes.ExitCode), passed=$lbPassedFlag, awdl_mock=$awdlPassed, overall_avg=$overallAvg MB/s (阈值 >= $MinLoopbackAvgMbS)"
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
                    sizes            = $sizeSummaries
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
    # Stage c: live (真机多档体积吞吐矩阵)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('live')) {
        $StageResults['live'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = '用户通过 -Skip live 跳过'
            metrics       = [ordered]@{}
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'live' -Verdict 'SKIP' -Reason '用户通过 -Skip live 跳过'
    } else {
        Write-Banner 'Stage 3/7 [live]: 真机多档体积吞吐矩阵 (bench --mode live)'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            [void](Ensure-AirDropEnabled -JustDropPath $resolvedJustDrop -EffectiveMode $script:EffectiveRadioMode)
            $peerPick = Select-LivePeer -JustDropPath $resolvedJustDrop -ExplicitPeer $script:SelectedPeer
            if ($peerPick.Skipped -or [string]::IsNullOrWhiteSpace($peerPick.Peer)) {
                $sw.Stop()
                $skipWhy = if ($NonInteractive) { '非交互模式下未提供 -Peer 且未发现对端设备' } else { '操作员选择跳过真机吞吐矩阵' }
                $StageResults['live'] = [ordered]@{
                    verdict       = 'SKIP'
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = $skipWhy
                    metrics       = [ordered]@{}
                    raw_files     = @()
                }
                Write-StageVerdict -StageName 'live' -Verdict 'SKIP' -Reason $skipWhy
            } else {
                $script:SelectedPeer = $peerPick.Peer
                $peerKind = if ($script:SelectedPeer -match 'fe80:') { 'IP' } else { 'PEER' }
                $peerRedacted = Register-RedactSecret -Kind $peerKind -RawValue $script:SelectedPeer

                $liveRawFiles = New-Object System.Collections.Generic.List[string]
                $liveSizeRows = New-Object System.Collections.Generic.List[object]
                $totalAttempted = 0
                $totalSucceeded = 0
                $totalFailed = 0
                $totalBytes = [int64]0
                $totalElapsedMs = [int64]0
                $peakEffectiveMbS = 0.0
                $lastTelemetryObj = $null
                $sumDeltaRpqDone = [int64]0
                $sumDeltaRpqFail = [int64]0
                $sumDeltaWpReclaim = [int64]0
                $sumDeltaTxRingFull = [int64]0
                $sumWarnEvents = [int64]0
                $userAbortedLive = $false

                foreach ($sz in $NormalizedLiveSizes) {
                    $act = Wait-OperatorEnter `
                        -ZhPrompt "即将发送 $sz 测试文件（共 $LiveRepeat 次）到对端设备。请在 iPhone/Mac 上保持亮屏，弹窗出现后点击【接受】。" `
                        -EnPrompt "About to send $sz payload ($LiveRepeat iteration(s)) to target peer. Keep your iPhone/Mac awake and tap Accept when AirDrop prompts." `
                        -AllowSkip
                    if ($act -eq 'skip') {
                        $userAbortedLive = $true
                        break
                    }

                    $bArgs = @(
                        'bench', '--mode', 'live',
                        '--peer', $script:SelectedPeer,
                        '--sizes', $sz,
                        '--repeat', ([string]$LiveRepeat),
                        '--timeout-secs', ([string]$LiveTimeoutSecs),
                        '--json'
                    )
                    if (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath)) {
                        $bArgs += @('--log-path', $script:ResolvedLogPath)
                    }

                    Write-StageInfo "正在执行 live bench ($sz x $LiveRepeat)..."
                    $bRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $bArgs -StreamStderr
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

                    $totalBytes += [int64](Get-JsonProp $bObj 'total_bytes_transferred' 0)
                    $totalElapsedMs += [int64](Get-JsonProp $bObj 'total_elapsed_ms' 0)

                    $tel = Get-JsonProp $bObj 'telemetry'
                    if ($null -ne $tel) {
                        $lastTelemetryObj = $tel
                        $cnt = Get-JsonProp $tel 'counters'
                        $sumDeltaRpqDone += [int64](Get-JsonProp $cnt 'delta_rpq_tx_done' 0)
                        $sumDeltaRpqFail += [int64](Get-JsonProp $cnt 'delta_rpq_tx_fail' 0)
                        $sumDeltaWpReclaim += [int64](Get-JsonProp $cnt 'delta_tx_wp_stale_reclaimed' 0)
                        $sumDeltaTxRingFull += [int64](Get-JsonProp $cnt 'delta_tx_ring_full' 0)
                        $sumWarnEvents += [int64](Get-JsonProp $cnt 'stale_reclaim_warn_events' 0)
                    }

                    foreach ($s in (ConvertTo-SafeArray (Get-JsonProp $bObj 'sizes'))) {
                        $rep = [int](Get-JsonProp $s 'repeat' 0)
                        $suc = [int](Get-JsonProp $s 'succeeded' 0)
                        $fai = [int](Get-JsonProp $s 'failed' 0)
                        $totalAttempted += $rep
                        $totalSucceeded += $suc
                        $totalFailed += $fai

                        $avgWall = [double](Get-JsonProp $s 'avg_mb_s' 0.0)
                        $avgDp = Get-JsonProp $s 'avg_data_phase_mb_s' $null
                        $eff = if ($null -ne $avgDp -and [double]$avgDp -gt 0.0) { [double]$avgDp } else { $avgWall }
                        if ($suc -gt 0 -and $eff -gt $peakEffectiveMbS) {
                            $peakEffectiveMbS = $eff
                        }

                        $liveSizeRows.Add([ordered]@{
                            size_label          = [string](Get-JsonProp $s 'size_label' $sz)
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
                            p50_data_phase_mb_s = if ($null -ne (Get-JsonProp $s 'p50_data_phase_mb_s' $null)) { [Math]::Round([double](Get-JsonProp $s 'p50_data_phase_mb_s'), 2) } else { $null }
                            p95_data_phase_mb_s = if ($null -ne (Get-JsonProp $s 'p95_data_phase_mb_s' $null)) { [Math]::Round([double](Get-JsonProp $s 'p95_data_phase_mb_s'), 2) } else { $null }
                            effective_mb_s      = [Math]::Round($eff, 2)
                            p50_elapsed_ms      = [int64](Get-JsonProp $s 'p50_elapsed_ms' 0)
                            p95_elapsed_ms      = [int64](Get-JsonProp $s 'p95_elapsed_ms' 0)
                        })
                    }
                }

                $sw.Stop()
                if ($userAbortedLive -and $liveSizeRows.Count -eq 0) {
                    $StageResults['live'] = [ordered]@{
                        verdict       = 'SKIP'
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = '操作员在确认步骤跳过 live 吞吐矩阵'
                        metrics       = [ordered]@{}
                        raw_files     = @($liveRawFiles)
                    }
                    Write-StageVerdict -StageName 'live' -Verdict 'SKIP' -Reason '操作员在确认步骤跳过 live 吞吐矩阵'
                } else {
                    $overallWallAvg = if ($totalBytes -gt 0 -and $totalElapsedMs -gt 0) {
                        [Math]::Round(($totalBytes / 1048576.0) / ($totalElapsedMs / 1000.0), 2)
                    } else { 0.0 }
                    $peakRound = [Math]::Round($peakEffectiveMbS, 2)
                    $telSummary = Convert-TelemetryToSummary -TelemetryObj $lastTelemetryObj
                    if ($telSummary['present']) {
                        $totRpq = $sumDeltaRpqDone + $sumDeltaRpqFail
                        $telSummary['delta_rpq_tx_done'] = $sumDeltaRpqDone
                        $telSummary['delta_rpq_tx_fail'] = $sumDeltaRpqFail
                        $telSummary['delta_tx_wp_stale_reclaimed'] = $sumDeltaWpReclaim
                        $telSummary['delta_tx_ring_full'] = $sumDeltaTxRingFull
                        $telSummary['stale_reclaim_warn_events'] = $sumWarnEvents
                        if ($totRpq -gt 0) {
                            $telSummary['rpq_tx_fail_rate_pct'] = [Math]::Round(($sumDeltaRpqFail * 100.0) / $totRpq, 4)
                        }
                    }

                    $ok = ($totalFailed -eq 0) -and ($totalSucceeded -gt 0) -and ($peakRound -ge $MinLiveThroughputMbS) -and (-not $userAbortedLive)
                    $verdict = if ($ok) { 'PASS' } else { 'FAIL' }
                    $reasonText = if ($ok) {
                        "$totalSucceeded/$totalAttempted 成功, 峰值有效吞吐=$peakRound MB/s (>= $MinLiveThroughputMbS MB/s)"
                    } else {
                        "$totalSucceeded/$totalAttempted 成功 (failed=$totalFailed, aborted=$userAbortedLive), 峰值有效吞吐=$peakRound MB/s (阈值 >= $MinLiveThroughputMbS)"
                    }

                    $StageResults['live'] = [ordered]@{
                        verdict       = $verdict
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = $reasonText
                        metrics       = [ordered]@{
                            peer_redacted        = $peerRedacted
                            radio_mode           = $script:EffectiveRadioMode
                            total_attempted      = $totalAttempted
                            total_succeeded      = $totalSucceeded
                            total_failed         = $totalFailed
                            peak_effective_mb_s  = $peakRound
                            overall_avg_mb_s     = $overallWallAvg
                            sizes                = @($liveSizeRows)
                            telemetry            = $telSummary
                        }
                        raw_files     = @($liveRawFiles)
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
                metrics       = [ordered]@{}
                raw_files     = @()
            }
            Write-StageVerdict -StageName 'live' -Verdict 'FAIL' -Reason $msg
        }
    }

    # ------------------------------------------------------------------------
    # Stage d: soak (连续 N 次稳定性压测 + P50/P95 + 遥测门禁)
    # ------------------------------------------------------------------------
    if ($SkipSet.Contains('soak')) {
        $StageResults['soak'] = [ordered]@{
            verdict       = 'SKIP'
            duration_secs = 0.0
            reason        = '用户通过 -Skip soak 跳过'
            metrics       = [ordered]@{}
            raw_files     = @()
        }
        Write-StageVerdict -StageName 'soak' -Verdict 'SKIP' -Reason '用户通过 -Skip soak 跳过'
    } else {
        Write-Banner "Stage 4/7 [soak]: 连续 $SoakCount 次 ($SoakSize) 真机稳定性压测"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            [void](Ensure-AirDropEnabled -JustDropPath $resolvedJustDrop -EffectiveMode $script:EffectiveRadioMode)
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
                    metrics       = [ordered]@{}
                    raw_files     = @()
                }
                Write-StageVerdict -StageName 'soak' -Verdict 'SKIP' -Reason $skipWhy
            } else {
                $act = Wait-OperatorEnter `
                    -ZhPrompt "即将连续发送 $SoakCount 次 $SoakSize 文件以检验稳定性与遥测计数。提示：若使用已登录同一 Apple ID 的 Mac 或已信任自有设备开启自动接收，可大幅减少手动点【接受】次数。" `
                    -EnPrompt "About to run $SoakCount consecutive $SoakSize live transfers. Tip: pairing with a Mac signed into the same Apple ID (auto-accept) minimizes manual Accept taps." `
                    -AllowSkip
                if ($act -eq 'skip') {
                    $sw.Stop()
                    $StageResults['soak'] = [ordered]@{
                        verdict       = 'SKIP'
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = '操作员跳过 soak 压测'
                        metrics       = [ordered]@{}
                        raw_files     = @()
                    }
                    Write-StageVerdict -StageName 'soak' -Verdict 'SKIP' -Reason '操作员跳过 soak 压测'
                } else {
                    $soakArgs = @(
                        'bench', '--mode', 'live',
                        '--peer', $script:SelectedPeer,
                        '--sizes', $SoakSize,
                        '--repeat', ([string]$SoakCount),
                        '--timeout-secs', ([string]$SoakTimeoutSecs),
                        '--json'
                    )
                    if (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath)) {
                        $soakArgs += @('--log-path', $script:ResolvedLogPath)
                    }

                    $soakRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments $soakArgs -StreamStderr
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
                    $rep = [int](Get-JsonProp $s0 'repeat' $SoakCount)
                    $suc = [int](Get-JsonProp $s0 'succeeded' 0)
                    $fai = [int](Get-JsonProp $s0 'failed' 0)
                    $ratePct = if ($rep -gt 0) { [Math]::Round(($suc * 100.0) / $rep, 2) } else { 0.0 }

                    $minMb = [Math]::Round([double](Get-JsonProp $s0 'min_mb_s' 0.0), 2)
                    $p50Mb = [Math]::Round([double](Get-JsonProp $s0 'p50_mb_s' 0.0), 2)
                    $avgMb = [Math]::Round([double](Get-JsonProp $s0 'avg_mb_s' 0.0), 2)
                    $p95Mb = [Math]::Round([double](Get-JsonProp $s0 'p95_mb_s' 0.0), 2)
                    $maxMb = [Math]::Round([double](Get-JsonProp $s0 'max_mb_s' 0.0), 2)

                    $avgDp = Get-JsonProp $s0 'avg_data_phase_mb_s' $null
                    $p50Dp = Get-JsonProp $s0 'p50_data_phase_mb_s' $null
                    $p95Dp = Get-JsonProp $s0 'p95_data_phase_mb_s' $null

                    $effP50 = if ($null -ne $p50Dp -and [double]$p50Dp -gt 0.0) { [Math]::Round([double]$p50Dp, 2) } else { $p50Mb }
                    $effP95 = if ($null -ne $p95Dp -and [double]$p95Dp -gt 0.0) { [Math]::Round([double]$p95Dp, 2) } else { $p95Mb }

                    $telSummary = Convert-TelemetryToSummary -TelemetryObj (Get-JsonProp $soakObj 'telemetry')

                    $reasons = New-Object System.Collections.Generic.List[string]
                    $ok = $true
                    if ($ratePct -lt $MinSoakSuccessRatePct) {
                        $ok = $false
                        $reasons.Add("成功率 $ratePct% < 阈值 $MinSoakSuccessRatePct% ($suc/$rep)")
                    }
                    if ($effP50 -lt $MinSoakP50MbS) {
                        $ok = $false
                        $reasons.Add("P50 有效吞吐 $effP50 MB/s < 阈值 $MinSoakP50MbS MB/s")
                    }
                    if ($telSummary['present']) {
                        if ([double]$telSummary['rpq_tx_fail_rate_pct'] -gt $MaxRpqTxFailRatePct) {
                            $ok = $false
                            $reasons.Add("rpq_tx_fail_rate=$($telSummary['rpq_tx_fail_rate_pct'])% > 阈值 $MaxRpqTxFailRatePct%")
                        }
                        if ([int64]$telSummary['delta_tx_wp_stale_reclaimed'] -gt $MaxStaleWpReclaimedDelta) {
                            $ok = $false
                            $reasons.Add("delta_tx_wp_stale_reclaimed=$($telSummary['delta_tx_wp_stale_reclaimed']) > 阈值 $MaxStaleWpReclaimedDelta")
                        }
                    }

                    $verdict = if ($ok) { 'PASS' } else { 'FAIL' }
                    $reasonText = if ($ok) {
                        if ($telSummary['present']) {
                            "$suc/$rep 成功 ($ratePct%), P50=$effP50 MB/s, P95=$effP95 MB/s, rpq_fail=$($telSummary['rpq_tx_fail_rate_pct'])%, wp_reclaim_delta=$($telSummary['delta_tx_wp_stale_reclaimed'])"
                        } else {
                            "$suc/$rep 成功 ($ratePct%), P50=$effP50 MB/s, P95=$effP95 MB/s, telemetry=unavailable"
                        }
                    } else {
                        $reasons -join '; '
                    }

                    $sw.Stop()
                    $StageResults['soak'] = [ordered]@{
                        verdict       = $verdict
                        duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                        reason        = $reasonText
                        metrics       = [ordered]@{
                            size_label           = [string](Get-JsonProp $s0 'size_label' $SoakSize)
                            repeat               = $rep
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
                metrics       = [ordered]@{}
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
            # 先关闭无线电，确保处于真正空载（Idle）状态
            try {
                [void](Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('disable', '--lang', 'zh-CN', '--json'))
            } catch {
                # 服务离线时后续采样会自动标 FAIL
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

                for ($tick = 0; $tick -lt $totalTicks; $tick++) {
                    if ($tick -gt 0) {
                        Start-Sleep -Seconds $MemoryIntervalSecs
                    }
                    # 使用 Win32_PerfFormattedData_PerfProc_Process 读取语言无关的 WorkingSetPrivate
                    $perfByPid = @{}
                    try {
                        $perfRows = @(Get-CimInstance -ClassName Win32_PerfFormattedData_PerfProc_Process -Filter "Name LIKE 'JustDrop%' OR Name LIKE 'justdrop%'" -ErrorAction SilentlyContinue)
                        foreach ($row in $perfRows) {
                            $pidNum = [int]$row.IDProcess
                            $perfByPid[$pidNum] = [double]$row.WorkingSetPrivate
                        }
                    } catch {
                        $perfByPid = @{}
                    }

                    $appProcs = @(Get-Process -Name 'JustDrop.App' -ErrorAction SilentlyContinue)
                    $svcProcs = @(Get-Process -Name 'justdrop-service' -ErrorAction SilentlyContinue)
                    $radioProcs = @(Get-Process -Name 'justdrop-radio-pcie', 'justdrop-radio-usb' -ErrorAction SilentlyContinue)

                    $appBytes = 0.0
                    foreach ($p in $appProcs) {
                        $appSeen = $true
                        if ($perfByPid.ContainsKey($p.Id) -and $perfByPid[$p.Id] -gt 0) {
                            $appBytes += $perfByPid[$p.Id]
                        } else {
                            $usedFallbackWs = $true
                            $appBytes += [double]$p.WorkingSet64
                        }
                    }

                    $svcBytes = 0.0
                    foreach ($p in $svcProcs) {
                        $svcSeen = $true
                        if ($perfByPid.ContainsKey($p.Id) -and $perfByPid[$p.Id] -gt 0) {
                            $svcBytes += $perfByPid[$p.Id]
                        } else {
                            $usedFallbackWs = $true
                            $svcBytes += [double]$p.WorkingSet64
                        }
                    }

                    $radioBytes = 0.0
                    foreach ($p in $radioProcs) {
                        if ($perfByPid.ContainsKey($p.Id) -and $perfByPid[$p.Id] -gt 0) {
                            $radioBytes += $perfByPid[$p.Id]
                        } else {
                            $radioBytes += [double]$p.WorkingSet64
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

                Write-RedactedJsonFile -Path (Join-Path $RawDir 'memory-samples.json') -Data ([ordered]@{
                    metric_basis = if ($usedFallbackWs) { 'working_set_fallback' } else { 'private_working_set' }
                    budget_mb    = $MaxIdleMemoryMb
                    samples      = @($samples)
                })

                $appArr = [double[]]$appVals.ToArray()
                $svcArr = [double[]]$svcVals.ToArray()
                $combArr = [double[]]$combVals.ToArray()
                $radioArr = [double[]]$radioVals.ToArray()

                $appAvg = if ($appArr.Count -gt 0) { [Math]::Round((($appArr | Measure-Object -Average).Average), 2) } else { 0.0 }
                $appP95 = [Math]::Round((Get-PercentileValue -Values $appArr -Percentile 95.0), 2)
                $appMax = if ($appArr.Count -gt 0) { [Math]::Round((($appArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }

                $svcAvg = if ($svcArr.Count -gt 0) { [Math]::Round((($svcArr | Measure-Object -Average).Average), 2) } else { 0.0 }
                $svcP95 = [Math]::Round((Get-PercentileValue -Values $svcArr -Percentile 95.0), 2)
                $svcMax = if ($svcArr.Count -gt 0) { [Math]::Round((($svcArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }

                $combAvg = if ($combArr.Count -gt 0) { [Math]::Round((($combArr | Measure-Object -Average).Average), 2) } else { 0.0 }
                $combP95 = [Math]::Round((Get-PercentileValue -Values $combArr -Percentile 95.0), 2)
                $combMax = if ($combArr.Count -gt 0) { [Math]::Round((($combArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }
                $radioMax = if ($radioArr.Count -gt 0) { [Math]::Round((($radioArr | Measure-Object -Maximum).Maximum), 2) } else { 0.0 }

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
                    $reasons -join '; '
                }

                $sw.Stop()
                $StageResults['memory'] = [ordered]@{
                    verdict       = $verdict
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = $reasonText
                    metrics       = [ordered]@{
                        metric_basis               = if ($usedFallbackWs) { 'working_set_fallback' } else { 'private_working_set' }
                        sample_count               = $samples.Count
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
    # Stage f: sleep (引导式睡眠/休眠唤醒恢复检查)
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
    } else {
        Write-Banner 'Stage 6/7 [sleep]: 睡眠/唤醒后服务恢复与原厂 Wi-Fi 归还验证'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $act = Wait-OperatorEnter `
                -ZhPrompt '此阶段将验证系统睡眠前自动停止接管并归还原厂 Wi-Fi、唤醒后服务恢复正常。按 Enter 开始准备，或输入 S 跳过。' `
                -EnPrompt 'This stage tests SERVICE_CONTROL_POWEREVENT Wi-Fi handback before Sleep and clean service recovery after wake. Press Enter to prepare, or type S to skip.' `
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
                # 若当前为 PCIe 模式且服务 Idle，先激活无线电以真实覆盖 SERVICE_CONTROL_POWEREVENT 归还路径
                if ($script:EffectiveRadioMode -eq 'pcie') {
                    try {
                        [void](Ensure-AirDropEnabled -JustDropPath $resolvedJustDrop -EffectiveMode 'pcie')
                    } catch {
                        Write-StageWarn "睡眠前尝试启用 PCIe 无线电未成功，将继续检查静态服务状态: $($_.Exception.Message)"
                    }
                }

                $preSleepUtc = (Get-Date).ToUniversalTime()
                $preLogLen = if (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath) -and (Test-Path -LiteralPath $script:ResolvedLogPath)) {
                    (Get-Item -LiteralPath $script:ResolvedLogPath).Length
                } else { 0 }

                $sleepPromptSw = [System.Diagnostics.Stopwatch]::StartNew()
                [void](Wait-OperatorEnter `
                    -ZhPrompt '请立即将电脑进入【睡眠】(Start -> 电源 -> 睡眠 或合盖)，等待约 15~30 秒后唤醒并解锁桌面，再回到本窗口按 Enter 继续。' `
                    -EnPrompt 'Put this PC into Sleep now, wait 15-30 seconds, wake and unlock Windows, then press Enter here.')
                $sleepPromptSw.Stop()
                $sleepWallSecs = [Math]::Round($sleepPromptSw.Elapsed.TotalSeconds, 2)

                # 轮询等待 PnP 网卡与服务恢复稳定
                $deadline = (Get-Date).AddSeconds($SleepRecoveryTimeoutSecs)
                $svcRunningAfter = $false
                $svcStateAfter = 'Offline'
                $crashAfter = $true
                $regProxyAfter = $true
                $wifiUpAfter = $false
                $lastLiveAfter = $null

                while ((Get-Date) -lt $deadline) {
                    $ssAfterRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
                    $ssAfterObj = ConvertFrom-JsonSafe -Text $ssAfterRes.StdOut
                    $svcRunningAfter = [bool](Get-JsonProp $ssAfterObj 'running' $false)
                    $stInner = Get-JsonProp $ssAfterObj 'status'
                    $svcStateAfter = [string](Get-JsonProp $stInner 'state' 'Offline')
                    $crashAfter = [bool](Get-JsonProp $stInner 'crash_marker_present' $true)

                    $lastLiveAfter = Get-LiveWifiAndRegProxyState
                    $regProxyAfter = ($lastLiveAfter.RegProxyBoundCount -gt 0)
                    $wifiUpAfter = (@($lastLiveAfter.WifiNetAdapters | Where-Object { $_.Status -eq 'Up' }).Count -gt 0)

                    if ($svcRunningAfter -and (-not $crashAfter) -and (-not $regProxyAfter) -and $wifiUpAfter) {
                        break
                    }
                    Start-Sleep -Seconds 2
                }

                # 检查 Windows 系统事件日志中的电源事件（Event ID 1: Power-Troubleshooter; 42/107: Kernel-Power）
                $osSleepObserved = $false
                $powerEventIds = @()
                try {
                    $evList = @(Get-WinEvent -FilterHashtable @{
                        LogName   = 'System'
                        Id        = @(1, 42, 107)
                        StartTime = $preSleepUtc.ToLocalTime().AddSeconds(-5)
                    } -ErrorAction SilentlyContinue | Where-Object {
                        $_.ProviderName -in @('Microsoft-Windows-Power-Troubleshooter', 'Microsoft-Windows-Kernel-Power')
                    })
                    if ($evList.Count -gt 0) {
                        $osSleepObserved = $true
                        $powerEventIds = @($evList | ForEach-Object { [int]$_.Id })
                    }
                } catch {
                    $osSleepObserved = $false
                }

                # 检查睡眠窗口内服务日志是否记录了 power / suspend / resume
                $powerEventLogged = $false
                if (-not [string]::IsNullOrWhiteSpace($script:ResolvedLogPath) -and (Test-Path -LiteralPath $script:ResolvedLogPath)) {
                    try {
                        $fs = [System.IO.File]::Open($script:ResolvedLogPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                        try {
                            if ($fs.Length -gt $preLogLen) {
                                [void]$fs.Seek($preLogLen, [System.IO.SeekOrigin]::Begin)
                                $sr = New-Object System.IO.StreamReader($fs, $script:Utf8NoBom)
                                $deltaLog = $sr.ReadToEnd()
                                if ($deltaLog -match '(?i)power|suspend|resume|PowerEvent|restoring OEM') {
                                    $powerEventLogged = $true
                                }
                            }
                        } finally {
                            $fs.Dispose()
                        }
                    } catch {
                        # 日志锁定等情况不阻断判定
                    }
                }

                $sleepPayload = [ordered]@{
                    os_sleep_event_observed    = $osSleepObserved
                    os_power_event_ids         = $powerEventIds
                    sleep_wall_secs            = $sleepWallSecs
                    service_running_after      = $svcRunningAfter
                    service_state_after        = $svcStateAfter
                    crash_marker_present_after = $crashAfter
                    regproxy_bound_after       = $regProxyAfter
                    wifi_adapter_up_after      = $wifiUpAfter
                    power_event_logged         = $powerEventLogged
                    live_state_after           = $lastLiveAfter
                }
                Write-RedactedJsonFile -Path (Join-Path $RawDir 'sleep-resume.json') -Data $sleepPayload

                $sleepEvidence = $osSleepObserved -or ($sleepWallSecs -ge 10.0)
                $ok = $svcRunningAfter -and (-not $crashAfter) -and (-not $regProxyAfter) -and $wifiUpAfter -and $sleepEvidence
                $reasons = New-Object System.Collections.Generic.List[string]
                if (-not $svcRunningAfter) { $reasons.Add('唤醒后 JustDropService 未运行') }
                if ($crashAfter) { $reasons.Add('唤醒后仍残留 crash_marker') }
                if ($regProxyAfter) { $reasons.Add('唤醒后 RegProxy 仍绑定网卡') }
                if (-not $wifiUpAfter) { $reasons.Add('唤醒后原厂 Wi-Fi 网卡未处于 Up 状态') }
                if (-not $sleepEvidence) { $reasons.Add('未观测到系统电源睡眠事件且等待时间不足 10s') }

                $verdict = if ($ok) { 'PASS' } else { 'FAIL' }
                $reasonText = if ($ok) {
                    "唤醒后 service=$svcStateAfter, RegProxy 已释放, Wi-Fi 已恢复 Up, OS电源事件=$osSleepObserved"
                } else {
                    $reasons -join '; '
                }

                $sw.Stop()
                $StageResults['sleep'] = [ordered]@{
                    verdict       = $verdict
                    duration_secs = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
                    reason        = $reasonText
                    metrics       = [ordered]@{
                        os_sleep_event_observed    = $osSleepObserved
                        sleep_wall_secs            = $sleepWallSecs
                        service_running_after      = $svcRunningAfter
                        service_state_after        = $svcStateAfter
                        crash_marker_present_after = $crashAfter
                        regproxy_bound_after       = $regProxyAfter
                        wifi_adapter_up_after      = $wifiUpAfter
                        power_event_logged         = $powerEventLogged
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
    # Stage g: cleanup (始终执行的 OEM Wi-Fi 还原兜底与报告生成)
    # ------------------------------------------------------------------------
    Write-Banner 'Stage 7/7 [cleanup]: 恢复原厂 Wi-Fi 与生成脱敏验收报告'
    $cSw = [System.Diagnostics.Stopwatch]::StartNew()
    $disableAttempted = $false
    $disableSucceeded = $false
    $restoreWifiInvoked = $false
    $fallbackExeInvoked = $false
    $fallbackScriptInvoked = $false
    $cleanupNotes = New-Object System.Collections.Generic.List[string]

    try {
        $ssCleanRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('service-status', '--lang', 'zh-CN', '--json')
        $ssCleanObj = ConvertFrom-JsonSafe -Text $ssCleanRes.StdOut
        $svcOnline = [bool](Get-JsonProp $ssCleanObj 'running' $false)
        $svcInner = Get-JsonProp $ssCleanObj 'status'
        $svcState = [string](Get-JsonProp $svcInner 'state' 'Idle')

        if ($svcOnline -and $svcState -ne 'Idle') {
            $disableAttempted = $true
            $disRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('disable', '--lang', 'zh-CN', '--json')
            if ($disRes.ExitCode -eq 0) {
                $disableSucceeded = $true
            } else {
                $cleanupNotes.Add("justdrop disable exit=$($disRes.ExitCode)")
            }
            Start-Sleep -Seconds 2
        }
    } catch {
        $cleanupNotes.Add("检查/关闭服务异常: $($_.Exception.Message)")
    }

    $preCleanLive = $null
    try {
        $preCleanLive = Get-LiveWifiAndRegProxyState
    } catch {
        $cleanupNotes.Add("PnP 预检异常: $($_.Exception.Message)")
    }

    $needHardRestore = $ForceRestoreWifi -or ($disableAttempted -and -not $disableSucceeded)
    if ($null -ne $preCleanLive) {
        if ($preCleanLive.RegProxyBoundCount -gt 0 -or $preCleanLive.CrashMarkerPresent -or $preCleanLive.FirewallRuleCount -gt 0) {
            $needHardRestore = $true
        }
    }

    if ($needHardRestore) {
        try {
            $restoreWifiInvoked = $true
            $rwRes = Invoke-CliProcess -FilePath $resolvedJustDrop -Arguments @('restore-wifi', '--lang', 'zh-CN', '--json')
            if (-not [string]::IsNullOrWhiteSpace($rwRes.StdOut)) {
                Write-RedactedTextFile -Path (Join-Path $RawDir 'restore-wifi.json') -Content $rwRes.StdOut
            }
            if ($rwRes.ExitCode -ne 0) {
                $cleanupNotes.Add("justdrop restore-wifi exit=$($rwRes.ExitCode)")
            }
            Start-Sleep -Seconds 2
        } catch {
            $cleanupNotes.Add("justdrop restore-wifi 异常: $($_.Exception.Message)")
        }

        $midCleanLive = Get-LiveWifiAndRegProxyState
        if ($midCleanLive.RegProxyBoundCount -gt 0 -and -not [string]::IsNullOrWhiteSpace($resolvedRestoreWifi)) {
            try {
                $fallbackExeInvoked = $true
                $rw2Args = @('--lang', 'zh-CN', '--json')
                if (-not [string]::IsNullOrWhiteSpace($resolvedOemScript)) {
                    $rw2Args += @('--oem-script', $resolvedOemScript)
                }
                $rw2Res = Invoke-CliProcess -FilePath $resolvedRestoreWifi -Arguments $rw2Args
                if ($rw2Res.ExitCode -ne 0) {
                    $cleanupNotes.Add("justdrop-restore-wifi.exe exit=$($rw2Res.ExitCode)")
                }
                Start-Sleep -Seconds 2
            } catch {
                $cleanupNotes.Add("justdrop-restore-wifi.exe 异常: $($_.Exception.Message)")
            }
        }

        $midCleanLive2 = Get-LiveWifiAndRegProxyState
        if ($midCleanLive2.RegProxyBoundCount -gt 0 -and -not [string]::IsNullOrWhiteSpace($resolvedOemScript)) {
            try {
                $fallbackScriptInvoked = $true
                & $resolvedOemScript -FullCleanup
                Start-Sleep -Seconds 2
            } catch {
                $cleanupNotes.Add("restore-oem-wifi.ps1 异常: $($_.Exception.Message)")
            }
        }
    }

    $postCleanLive = Get-LiveWifiAndRegProxyState
    $regProxyRem = [int]$postCleanLive.RegProxyBoundCount
    $markerRem = [bool]$postCleanLive.CrashMarkerPresent
    $fwRem = [int]$postCleanLive.FirewallRuleCount
    $oemVerified = ($regProxyRem -eq 0) -and (-not $markerRem)

    $cleanupPayload = [ordered]@{
        disable_attempted        = $disableAttempted
        disable_succeeded        = $disableSucceeded
        restore_wifi_invoked     = $restoreWifiInvoked
        fallback_exe_invoked     = $fallbackExeInvoked
        fallback_script_invoked  = $fallbackScriptInvoked
        regproxy_bound_remaining = $regProxyRem
        crash_marker_remaining   = $markerRem
        firewall_rules_remaining = $fwRem
        oem_wifi_verified        = $oemVerified
        notes                    = @($cleanupNotes)
        post_state               = $postCleanLive
    }
    Write-RedactedJsonFile -Path (Join-Path $RawDir 'cleanup-restore.json') -Data $cleanupPayload

    $cSw.Stop()
    $cVerdict = if ($oemVerified) { 'PASS' } else { 'FAIL' }
    $cReason = if ($oemVerified) {
        "RegProxy 绑定=0, crash_marker=false, awdl0 防火墙残留=$fwRem"
    } else {
        "清理未完全通过: RegProxy 残留=$regProxyRem, crash_marker=$markerRem ($($cleanupNotes -join '; '))"
    }
    $StageResults['cleanup'] = [ordered]@{
        verdict       = $cVerdict
        duration_secs = [Math]::Round($cSw.Elapsed.TotalSeconds, 2)
        reason        = $cReason
        metrics       = [ordered]@{
            disable_attempted        = $disableAttempted
            disable_succeeded        = $disableSucceeded
            restore_wifi_invoked     = $restoreWifiInvoked
            regproxy_bound_remaining = $regProxyRem
            crash_marker_remaining   = $markerRem
            firewall_rules_remaining = $fwRem
            oem_wifi_verified        = $oemVerified
        }
        raw_files     = @('raw/cleanup-restore.json')
    }
    Write-StageVerdict -StageName 'cleanup' -Verdict $cVerdict -Reason $cReason

    # 计算总计数与整体验收结论
    $passCount = 0
    $failCount = 0
    $skipCount = 0
    $nonCleanupNonSkip = 0
    foreach ($k in $StageResults.Keys) {
        $v = [string]$StageResults[$k]['verdict']
        if ($v -eq 'PASS') { $passCount++ }
        elseif ($v -eq 'FAIL') { $failCount++ }
        else { $skipCount++ }
        if ($k -ne 'cleanup' -and $v -ne 'SKIP') {
            $nonCleanupNonSkip++
        }
    }

    $overallVerdict = 'PASS'
    if (-not [string]::IsNullOrWhiteSpace($FatalStageException) -or $failCount -gt 0) {
        $overallVerdict = 'FAIL'
    } elseif ($nonCleanupNonSkip -eq 0) {
        $overallVerdict = 'SKIP'
    } elseif ($skipCount -gt 0) {
        $overallVerdict = 'PARTIAL'
    }

    $summaryJsonPath = Join-Path $ReportDir 'summary.json'
    $summaryMdPath = Join-Path $ReportDir 'summary.md'

    $summaryObj = [ordered]@{
        schema_version   = 1
        generated_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        overall_verdict  = $overallVerdict
        fatal_error      = if ([string]::IsNullOrWhiteSpace($FatalStageException)) { $null } else { $FatalStageException }
        counts           = [ordered]@{
            pass = $passCount
            fail = $failCount
            skip = $skipCount
        }
        requested_skip   = @($SkipSet)
        radio_mode       = $script:EffectiveRadioMode
        environment      = $EnvMeta
        thresholds       = [ordered]@{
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
        stages           = $StageResults
        redaction        = [ordered]@{
            diag_zero_pii_leaked     = $script:DiagZeroPiiLeaked
            summary_post_check_passed = $true
        }
    }

    # 构建中文 summary.md
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# JustDrop 硬件实机验收报告 ($overallVerdict)")
    [void]$md.AppendLine('')
    [void]$md.AppendLine("- 生成时间 (UTC): ``$($summaryObj['generated_at_utc'])``")
    [void]$md.AppendLine("- 整体验收结论: **$overallVerdict** (PASS: $passCount / FAIL: $failCount / SKIP: $skipCount)")
    [void]$md.AppendLine("- 无线电模式: ``$($script:EffectiveRadioMode)``")
    [void]$md.AppendLine("- 主机系统: ``$($EnvMeta.os_caption)`` Build ``$($EnvMeta.os_build)`` ($($EnvMeta.os_display_version))")
    [void]$md.AppendLine("- 目标网卡: ``$($EnvMeta.adapter_chipset)`` (Tier ``$($EnvMeta.adapter_tier)``, 驱动 ``$($EnvMeta.oem_driver_version)``)")
    [void]$md.AppendLine("- 构建版本: CLI ``$($EnvMeta.cli_version)`` | Service ``$($EnvMeta.service_version)`` | App ``$($EnvMeta.app_version)`` | Git ``$($EnvMeta.git_commit)``")
    if (-not [string]::IsNullOrWhiteSpace($FatalStageException)) {
        [void]$md.AppendLine("- 未捕获异常: ``$FatalStageException``")
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## 1. 各阶段验收汇总')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 阶段 | 结论 | 耗时 (s) | 摘要与判定依据 |')
    [void]$md.AppendLine('| --- | --- | ---: | --- |')
    foreach ($k in @('env', 'loopback', 'live', 'soak', 'memory', 'sleep', 'cleanup')) {
        $st = $StageResults[$k]
        $safeReason = ([string]$st['reason']).Replace('|', '\|').Replace("`n", ' ')
        [void]$md.AppendLine("| ``$k`` | **$($st['verdict'])** | $($st['duration_secs']) | $safeReason |")
    }

    $liveMetricsObj = Get-JsonProp $StageResults['live'] 'metrics' $null
    $liveSizesProp = Get-JsonProp $liveMetricsObj 'sizes' $null
    if ($StageResults['live']['verdict'] -ne 'SKIP' -and $null -ne $liveSizesProp) {
        [void]$md.AppendLine('')
        [void]$md.AppendLine('## 2. 真机多档吞吐矩阵 (`live`)')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| 体积 | 成功/总计 | 端到端均值 (MB/s) | 数据阶段均值 (MB/s) | 有效吞吐 (MB/s) | P95 耗时 (ms) |')
        [void]$md.AppendLine('| --- | ---: | ---: | ---: | ---: | ---: |')
        foreach ($row in (ConvertTo-SafeArray $liveSizesProp)) {
            $avgDpRow = Get-JsonProp $row 'avg_data_phase_mb_s' $null
            $dpStr = if ($null -ne $avgDpRow) { [string]$avgDpRow } else { '-' }
            [void]$md.AppendLine("| $(Get-JsonProp $row 'size_label' '-') | $(Get-JsonProp $row 'succeeded' 0)/$(Get-JsonProp $row 'repeat' 0) | $(Get-JsonProp $row 'avg_mb_s' 0) | $dpStr | $(Get-JsonProp $row 'effective_mb_s' 0) | $(Get-JsonProp $row 'p95_elapsed_ms' 0) |")
        }
    }

    $soakMetricsObj = Get-JsonProp $StageResults['soak'] 'metrics' $null
    if ($StageResults['soak']['verdict'] -ne 'SKIP' -and $null -ne $soakMetricsObj -and $soakMetricsObj.Count -gt 0 -and ($soakMetricsObj.Contains('succeeded'))) {
        $sm = $soakMetricsObj
        $stTel = Get-JsonProp $sm 'telemetry' $null
        [void]$md.AppendLine('')
        [void]$md.AppendLine('## 3. 连续压测与无线电遥测 (`soak`)')
        [void]$md.AppendLine('')
        [void]$md.AppendLine("- 成功率: **$(Get-JsonProp $sm 'succeeded' 0)/$(Get-JsonProp $sm 'repeat' 0) ($(Get-JsonProp $sm 'success_rate_pct' 0)%)**（阈值 >= ${MinSoakSuccessRatePct}%）")
        [void]$md.AppendLine("- 端到端吞吐 (Min / P50 / Avg / P95 / Max): ``$(Get-JsonProp $sm 'min_mb_s' 0) / $(Get-JsonProp $sm 'p50_mb_s' 0) / $(Get-JsonProp $sm 'avg_mb_s' 0) / $(Get-JsonProp $sm 'p95_mb_s' 0) / $(Get-JsonProp $sm 'max_mb_s' 0)`` MB/s")
        [void]$md.AppendLine("- 有效 P50 / P95 吞吐（优先纯数据阶段）: **$(Get-JsonProp $sm 'effective_p50_mb_s' 0) / $(Get-JsonProp $sm 'effective_p95_mb_s' 0) MB/s**（阈值 P50 >= ${MinSoakP50MbS} MB/s）")
        if ($null -ne $stTel -and [bool](Get-JsonProp $stTel 'present' $false)) {
            [void]$md.AppendLine("- RPQ TX: done=+$(Get-JsonProp $stTel 'delta_rpq_tx_done' 0), fail=+$(Get-JsonProp $stTel 'delta_rpq_tx_fail' 0) (**$(Get-JsonProp $stTel 'rpq_tx_fail_rate_pct' 0)%**, 阈值 <= ${MaxRpqTxFailRatePct}%)")
            [void]$md.AppendLine("- WP 超时回收: ``tx_wp_stale_reclaimed=+$(Get-JsonProp $stTel 'delta_tx_wp_stale_reclaimed' 0)`` (warn=$(Get-JsonProp $stTel 'stale_reclaim_warn_events' 0), 阈值 <= $MaxStaleWpReclaimedDelta)")
            [void]$md.AppendLine("- 速率/聚合: 峰值速率 ``$(Get-JsonProp $stTel 'peak_rate_label' '-')``, A-MPDU ``$(Get-JsonProp $stTel 'ampdu_enabled' '-')`` (max agg=$(Get-JsonProp $stTel 'max_ampdu_agg' '-'))")
        }
    }

    $memMetricsObj = Get-JsonProp $StageResults['memory'] 'metrics' $null
    if ($StageResults['memory']['verdict'] -ne 'SKIP' -and $null -ne $memMetricsObj -and $memMetricsObj.Count -gt 0 -and ($memMetricsObj.Contains('combined_private_ws_max_mb'))) {
        $mm = $memMetricsObj
        [void]$md.AppendLine('')
        [void]$md.AppendLine('## 4. 空载内存采样 (`memory`)')
        [void]$md.AppendLine('')
        [void]$md.AppendLine("- 采样口径: ``$(Get-JsonProp $mm 'metric_basis' '-')``，样本数 ``$(Get-JsonProp $mm 'sample_count' 0)``，预算 ``<= $(Get-JsonProp $mm 'budget_mb' 0) MB``")
        [void]$md.AppendLine("- JustDrop.App (Avg / P95 / Max): ``$(Get-JsonProp $mm 'app_private_ws_avg_mb' 0) / $(Get-JsonProp $mm 'app_private_ws_p95_mb' 0) / $(Get-JsonProp $mm 'app_private_ws_max_mb' 0) MB``")
        [void]$md.AppendLine("- justdrop-service (Avg / P95 / Max): ``$(Get-JsonProp $mm 'service_private_ws_avg_mb' 0) / $(Get-JsonProp $mm 'service_private_ws_p95_mb' 0) / $(Get-JsonProp $mm 'service_private_ws_max_mb' 0) MB``")
        [void]$md.AppendLine("- **合计 (Avg / P95 / Max): ``$(Get-JsonProp $mm 'combined_private_ws_avg_mb' 0) / $(Get-JsonProp $mm 'combined_private_ws_p95_mb' 0) / $(Get-JsonProp $mm 'combined_private_ws_max_mb' 0) MB``**")
    }

    Write-RedactedJsonFile -Path $summaryJsonPath -Data $summaryObj
    Write-RedactedTextFile -Path $summaryMdPath -Content $md.ToString()

    $postLeakOk = Test-SummaryRedaction -FilePaths @($summaryJsonPath, $summaryMdPath)
    if (-not $postLeakOk) {
        $summaryObj['redaction']['summary_post_check_passed'] = $false
        Write-RedactedJsonFile -Path $summaryJsonPath -Data $summaryObj
        Write-StageWarn '脱敏二次校验检测到疑似未替换标识，请检查 summary.json/summary.md 后再外发。'
    }

    Write-Banner "验收完成 / Finished -> 结论: $overallVerdict (PASS=$passCount FAIL=$failCount SKIP=$skipCount)"
    Write-StageInfo "summary.json: $summaryJsonPath"
    Write-StageInfo "summary.md:   $summaryMdPath"
}

if ($overallVerdict -eq 'FAIL') {
    exit 1
}
exit 0
