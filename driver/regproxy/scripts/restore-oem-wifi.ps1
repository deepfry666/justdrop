#Requires -RunAsAdministrator
<#
.SYNOPSIS
    One-click emergency restore back to the original Windows OEM Wi-Fi driver,
    cleaning up JustDrop awdl0 firewall rules and ephemeral trust certificates.
    Safe for non-interactive invocation under LocalSystem (JustDropService).

.DESCRIPTION
    Guarantees zero-brick recovery if a PCIe AWDL session crashes or the user
    wants to restore native Windows Wi-Fi immediately:
    1. Terminates any running JustDrop radio daemon processes (triggering the
       UMDF 2 EvtFileClose hardware DMA kill-switch cleanly).
    2. Removes all JustDrop awdl0 Windows Firewall inbound rules.
    3. Removes the staged JustDrop regproxy driver package from Driver Store
       and re-binds the original OEM Wi-Fi driver INF recorded in
       %ProgramData%\JustDrop\regproxy-rollback.json (or scans & restores any
       PCIe adapter currently bound to JustDrop RegProxy even if the JSON file
       is missing). Never touches Ethernet adapters.
    4. Removes the ephemeral JustDrop local public certificate from
       LocalMachine\Root and LocalMachine\TrustedPublisher.
    5. Triggers PnP rescan, re-enables the Wi-Fi adapter, verifies RegProxy is
       no longer bound, and clears any stale JustDrop crash marker.

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$HardwareId = '',

    [Parameter(Mandatory = $false)]
    [string]$DriverDir = '',

    [Parameter(Mandatory = $false)]
    [string]$RollbackStatePath = (Join-Path $env:ProgramData 'JustDrop\regproxy-rollback.json'),

    [Parameter(Mandatory = $false)]
    [string]$CrashMarkerPath = (Join-Path $env:ProgramData 'JustDrop\radio_takeover.marker.json'),

    [Parameter(Mandatory = $false)]
    [switch]$KeepCertificate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$ConfirmPreference     = 'None'
try {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [Console]::OutputEncoding = $utf8NoBom
    $OutputEncoding = $utf8NoBom
} catch {
    # Non-fatal if host has no attached console handle.
}

# Optional parameter accepted for CLI symmetry with install-regproxy.ps1.
$null = $DriverDir

$normalizedFilterHwid = ''
if (-not [string]::IsNullOrWhiteSpace($HardwareId)) {
    $trimmed = $HardwareId.Trim().ToUpperInvariant()
    if ($trimmed -notmatch '^PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})(?:&[A-Z0-9_]+)*$') {
        [Console]::Error.WriteLine("[restore] ERROR: Invalid PCI HardwareId '$HardwareId'.")
        exit 1
    }
    $normalizedFilterHwid = "PCI\VEN_$($Matches[1])&DEV_$($Matches[2])"
}

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class JustDropRestoreNewDev {
    public const uint INSTALLFLAG_FORCE = 0x00000001;

    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool UpdateDriverForPlugAndPlayDevicesW(
        IntPtr hwndParent,
        string HardwareId,
        string FullInfPath,
        uint InstallFlags,
        [MarshalAs(UnmanagedType.Bool)] out bool bRebootRequired
    );
}
"@

function Test-MatchesTargetFilter {
    param(
        [string]$DeviceId,
        [string[]]$HardwareIds,
        [string]$FilterBase
    )
    if ([string]::IsNullOrWhiteSpace($FilterBase)) {
        return $true
    }
    if (-not [string]::IsNullOrWhiteSpace($DeviceId) -and
        $DeviceId.ToUpperInvariant().StartsWith($FilterBase)) {
        return $true
    }
    if ($null -ne $HardwareIds) {
        foreach ($hwid in $HardwareIds) {
            if (-not [string]::IsNullOrWhiteSpace($hwid) -and
                $hwid.ToUpperInvariant().StartsWith($FilterBase)) {
                return $true
            }
        }
    }
    return $false
}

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

function Get-LiveRegProxyBoundDevices {
    param([string]$FilterBase)

    # Query real-time PnP device properties (DEVPKEY_Device_DriverProvider / DriverInfPath /
    # HardwareIds) rather than WMI Win32_PnPSignedDriver, which can lag ~30 seconds after
    # PnP driver transitions and falsely report stale driver state.
    $matchesList = New-Object System.Collections.Generic.List[psobject]
    $pciDevices = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -like 'PCI\*' })

    foreach ($dev in $pciDevices) {
        $instId = [string]$dev.InstanceId
        $provider = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverProvider')
        $driverDesc = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverDesc')
        $friendly = [string]$dev.FriendlyName

        $isRegProxy = ($provider -eq 'JustDrop Project') -or
            ($friendly -like 'JustDrop PCIe RegProxy*') -or
            ($driverDesc -like 'JustDrop PCIe RegProxy*')
        if (-not $isRegProxy) {
            continue
        }

        $hwIdsProp = Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_HardwareIds'
        $hwIds = if ($null -ne $hwIdsProp) { @($hwIdsProp | ForEach-Object { [string]$_ }) } else { @() }

        if (-not (Test-MatchesTargetFilter -DeviceId $instId -HardwareIds $hwIds -FilterBase $FilterBase)) {
            continue
        }

        $infName = [string](Get-PnpPropertyDataSafe -InstanceId $instId -KeyName 'DEVPKEY_Device_DriverInfPath')
        $matchesList.Add([PSCustomObject]@{
            InstanceId   = $instId
            InfName      = $infName
            Provider     = $provider
            FriendlyName = $friendly
            HardwareIds  = $hwIds
        })
    }

    return @($matchesList)
}

Write-Host "================================================================="
Write-Host " JustDrop Emergency Wi-Fi Recovery (Restore OEM PCIe Driver)"
Write-Host "================================================================="

# ---------------------------------------------------------------------------
# 1. Stop any active JustDrop radio daemons (triggers UMDF EvtFileClose DMA kill-switch)
# ---------------------------------------------------------------------------
$radioProcessNames = @(
    'justdrop-radio-pcie',
    'justdrop-radio-usb'
)
foreach ($procName in $radioProcessNames) {
    $procs = Get-Process -Name $procName -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        Write-Host "[restore] Stopping radio process $($p.ProcessName) (PID $($p.Id))..."
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
}
Start-Sleep -Milliseconds 300

# ---------------------------------------------------------------------------
# 2. Clean up all JustDrop awdl0 Windows Firewall rules
# ---------------------------------------------------------------------------
Write-Host "[restore] Cleaning JustDrop awdl0 firewall rules..."
$knownRuleNames = @(
    'JustDrop AirDrop HTTPS (awdl0)',
    'JustDrop AirDrop mDNS (awdl0)'
)
foreach ($ruleName in $knownRuleNames) {
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        Write-Host "[restore]   Removed firewall rule: $ruleName"
    }
}
Get-NetFirewallRule -DisplayName 'JustDrop*awdl0*' -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue
    Write-Host "[restore]   Removed residual firewall rule: $($_.DisplayName)"
}

# ---------------------------------------------------------------------------
# 3. Load persisted OEM rollback metadata (or discover bound adapters dynamically)
# ---------------------------------------------------------------------------
$rollback = $null
if (Test-Path -LiteralPath $RollbackStatePath) {
    try {
        $rollback = Get-Content -LiteralPath $RollbackStatePath -Raw | ConvertFrom-Json
        Write-Host "[restore] Loaded rollback metadata from $RollbackStatePath"
        Write-Host "[restore]   Original driver: $($rollback.originalDriverProvider) ($($rollback.originalInfFullPath))"
    } catch {
        Write-Warning "[restore] Rollback JSON unreadable ($($_.Exception.Message)); falling back to live PnP discovery."
    }
}

# Collect all JustDrop regproxy published INFs to uninstall from Driver Store.
$regproxyInfs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
if ($null -ne $rollback -and
    ($rollback.PSObject.Properties.Name -contains 'regproxyPublishedInf') -and
    -not [string]::IsNullOrWhiteSpace($rollback.regproxyPublishedInf)) {
    [void]$regproxyInfs.Add($rollback.regproxyPublishedInf)
}

$boundDrivers = @(Get-LiveRegProxyBoundDevices -FilterBase $normalizedFilterHwid)
foreach ($drv in $boundDrivers) {
    if (-not [string]::IsNullOrWhiteSpace($drv.InfName) -and $drv.InfName -like 'oem*.inf') {
        [void]$regproxyInfs.Add($drv.InfName)
    }
}

# Fallback: if rollback JSON was missing and no device currently points to an INF,
# check Driver Store for any published `regproxy.inf` authored by `JustDrop Project`.
if ($regproxyInfs.Count -eq 0) {
    $enumOut = (& pnputil.exe /enum-drivers 2>&1) -join "`n"
    $blocks = $enumOut -split '(?:\r?\n){2,}'
    foreach ($blk in $blocks) {
        if (($blk -match 'regproxy\.inf') -and ($blk -match 'JustDrop Project')) {
            if ($blk -match '\b(oem\d+\.inf)\b') {
                [void]$regproxyInfs.Add($Matches[1])
            }
        }
    }
}

foreach ($oemInf in $regproxyInfs) {
    Write-Host "[restore] Removing JustDrop RegProxy package $oemInf from Driver Store..."
    & pnputil.exe /delete-driver $oemInf /uninstall /force 2>&1 | Out-Host
}

# ---------------------------------------------------------------------------
# 4. Re-bind original OEM Wi-Fi driver INF (if recorded and still present)
# ---------------------------------------------------------------------------
$restoredByInf = $false
$anyRebootRequired = $false
$rollbackInstanceId = if ($null -ne $rollback -and ($rollback.PSObject.Properties.Name -contains 'instanceId')) {
    [string]$rollback.instanceId
} else {
    ''
}
$rollbackMatchedHwid = if ($null -ne $rollback -and ($rollback.PSObject.Properties.Name -contains 'matchedHardwareId')) {
    [string]$rollback.matchedHardwareId
} else {
    ''
}
if ($null -ne $rollback -and
    ($rollback.PSObject.Properties.Name -contains 'originalInfFullPath') -and
    -not [string]::IsNullOrWhiteSpace($rollback.originalInfFullPath) -and
    (Test-Path -LiteralPath $rollback.originalInfFullPath) -and
    (Test-MatchesTargetFilter -DeviceId $rollbackInstanceId -HardwareIds @($rollbackMatchedHwid) -FilterBase $normalizedFilterHwid)) {

    # Try most specific OEM-matched hardware ID first (e.g. SUBSYS ID for OEM INFs),
    # then fall back to fullHardwareId and base matchedHardwareId.
    $candidateHwids = New-Object System.Collections.Generic.List[string]
    foreach ($propName in @('originalMatchingDeviceId', 'fullHardwareId', 'matchedHardwareId')) {
        if ($rollback.PSObject.Properties.Name -contains $propName) {
            $val = [string]$rollback.$propName
            if (-not [string]::IsNullOrWhiteSpace($val) -and -not $candidateHwids.Contains($val)) {
                $candidateHwids.Add($val)
            }
        }
    }

    foreach ($hwidArg in $candidateHwids) {
        Write-Host "[restore] Re-binding original OEM driver $($rollback.originalInfFullPath) to $hwidArg..."
        $rebootRequired = $false
        $ok = [JustDropRestoreNewDev]::UpdateDriverForPlugAndPlayDevicesW(
            [IntPtr]::Zero,
            $hwidArg,
            $rollback.originalInfFullPath,
            [JustDropRestoreNewDev]::INSTALLFLAG_FORCE,
            [ref]$rebootRequired
        )
        if ($ok) {
            $restoredByInf = $true
            if ($rebootRequired) {
                $anyRebootRequired = $true
                Write-Warning "[restore] Windows reported a system restart is required to finish activating the OEM Wi-Fi driver."
            }
            Write-Host "[restore] Original OEM INF bound successfully using $hwidArg (rebootRequired=$rebootRequired)."
            break
        } else {
            $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            Write-Warning "[restore] Direct OEM INF bind ($hwidArg) returned Win32 0x$($err.ToString('X8'))."
        }
    }
}

Write-Host "[restore] Triggering Windows PnP device rescan..."
& pnputil.exe /scan-devices 2>&1 | Out-Host
Start-Sleep -Milliseconds 400

$wifiIncludeRegex = 'Wi-Fi|WiFi|WLAN|Wireless|无线|802\.11|8852|8922|8821|8822|AX10|AX20|AX21|BE200|BE202|MT79|RZ616|RZ608|RZ717|Killer'
$wifiExcludeRegex = 'Ethernet|以太网|GbE|2\.5GbE|10GbE|Gigabit|TAP|Wintun|awdl0'

# Ensure target PCIe Wi-Fi device and disabled Wi-Fi net adapters are enabled (NEVER touch Ethernet).
if (-not [string]::IsNullOrWhiteSpace($rollbackInstanceId) -and
    (Test-MatchesTargetFilter -DeviceId $rollbackInstanceId -HardwareIds @($rollbackMatchedHwid) -FilterBase $normalizedFilterHwid)) {
    Enable-PnpDevice -InstanceId $rollbackInstanceId -Confirm:$false -ErrorAction SilentlyContinue
}
Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    ($_.InterfaceDescription -match $wifiIncludeRegex -or $_.Name -match 'Wi-Fi|WiFi|WLAN|无线') -and
    $_.InterfaceDescription -notmatch $wifiExcludeRegex -and
    $_.Status -eq 'Disabled'
} | ForEach-Object {
    Write-Host "[restore] Re-enabling Wi-Fi adapter: $($_.Name) ($($_.InterfaceDescription))"
    Enable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue
}

# Wait briefly (up to 4s) for Windows WLAN NetAdapter to come back online after PnP re-bind.
$wifiAdapters = @()
for ($attempt = 0; $attempt -lt 8; $attempt++) {
    $wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object {
            ($_.InterfaceDescription -match $wifiIncludeRegex -or $_.Name -match 'Wi-Fi|WiFi|WLAN|无线') -and
            $_.InterfaceDescription -notmatch $wifiExcludeRegex
        })
    if ($wifiAdapters.Count -gt 0 -and ($wifiAdapters | Where-Object { $_.Status -in @('Up', 'Disconnected') })) {
        break
    }
    Start-Sleep -Milliseconds 500
}

# ---------------------------------------------------------------------------
# 5. Remove ephemeral JustDrop public certificate from LocalMachine trust stores
# ---------------------------------------------------------------------------
if (-not $KeepCertificate) {
    $thumbprint = if ($null -ne $rollback -and ($rollback.PSObject.Properties.Name -contains 'regproxyCertThumbprint')) {
        [string]$rollback.regproxyCertThumbprint
    } else {
        ''
    }
    foreach ($store in @('Root', 'TrustedPublisher', 'My')) {
        $certs = Get-ChildItem -Path "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue |
            Where-Object {
                ($thumbprint -and $_.Thumbprint -eq $thumbprint) -or
                ($_.Subject -eq 'CN=JustDrop Local UMDF2 RegProxy (Ephemeral)')
            }
        foreach ($c in $certs) {
            Remove-Item -LiteralPath $c.PSPath -Force -ErrorAction SilentlyContinue
            Write-Host "[restore] Removed ephemeral certificate $($c.Thumbprint) from LocalMachine\$store"
        }
    }
}

# ---------------------------------------------------------------------------
# 6. Verify RegProxy is no longer bound using real-time Get-PnpDeviceProperty
#    (bounded retry loop up to ~10s so PnP re-enumeration completes cleanly
#    without tripping on Win32_PnPSignedDriver's ~30s WMI cache lag).
# ---------------------------------------------------------------------------
$verifyDeadline = (Get-Date).AddSeconds(10)
$stillBound = @()
do {
    $stillBound = @(Get-LiveRegProxyBoundDevices -FilterBase $normalizedFilterHwid)
    if ($stillBound.Count -eq 0) {
        break
    }
    if ((Get-Date) -ge $verifyDeadline) {
        break
    }
    Start-Sleep -Milliseconds 500
} while ($true)

if ($stillBound.Count -gt 0) {
    $ids = ($stillBound | ForEach-Object { $_.InstanceId }) -join ', '
    [Console]::Error.WriteLine("[restore] ERROR: Adapter(s) still bound to JustDrop RegProxy after rollback attempt: $ids. Preserving $RollbackStatePath for retry or reboot.")
    exit 1
}

# ---------------------------------------------------------------------------
# 7. Clear staging directory, rollback state & any stale JustDrop crash marker
# ---------------------------------------------------------------------------
$rollbackDir = Split-Path -Parent $RollbackStatePath
$stageDir = Join-Path $rollbackDir 'regproxy-stage'
if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $RollbackStatePath) {
    Remove-Item -LiteralPath $RollbackStatePath -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $CrashMarkerPath) {
    Remove-Item -LiteralPath $CrashMarkerPath -Force -ErrorAction SilentlyContinue
}

# Report resulting Wi-Fi adapter status
$wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue |
    Where-Object {
        ($_.InterfaceDescription -match $wifiIncludeRegex -or $_.Name -match 'Wi-Fi|WiFi|WLAN|无线') -and
        $_.InterfaceDescription -notmatch $wifiExcludeRegex
    })

Write-Host ""
if ($wifiAdapters.Count -gt 0) {
    Write-Host "[restore] Active Windows Wi-Fi adapter status:"
    $wifiAdapters | Format-Table -Property Name, InterfaceDescription, Status, LinkSpeed -AutoSize | Out-Host
} else {
    Write-Warning "[restore] No Wi-Fi NetAdapter visible yet; Windows may still be initializing the OEM driver (or reboot if prompted)."
}
if ($anyRebootRequired) {
    Write-Output "JUSTDROP_REBOOT_REQUIRED=true"
} else {
    Write-Output "JUSTDROP_REBOOT_REQUIRED=false"
}
Write-Host "[restore] Emergency OEM Wi-Fi restoration complete (restoredByInf=$restoredByInf, rebootRequired=$anyRebootRequired)."
exit 0
