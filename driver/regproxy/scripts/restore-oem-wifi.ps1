#Requires -RunAsAdministrator
<#
.SYNOPSIS
    One-click emergency restore back to the original Windows OEM Wi-Fi driver,
    cleaning up JustDrop awdl0 firewall rules and ephemeral trust certificates.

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
       is missing).
    4. Removes the ephemeral JustDrop local public certificate from
       LocalMachine\Root and LocalMachine\TrustedPublisher.
    5. Triggers PnP rescan, enables the Wi-Fi adapter, and clears any stale
       JustDrop crash marker.

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RollbackStatePath = (Join-Path $env:ProgramData 'JustDrop\regproxy-rollback.json'),

    [Parameter(Mandatory = $false)]
    [string]$CrashMarkerPath = (Join-Path $env:ProgramData 'JustDrop\radio_takeover.marker.json'),

    [Parameter(Mandatory = $false)]
    [switch]$KeepCertificate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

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
# Also catch any residual awdl0-scoped JustDrop rules.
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
if ($null -ne $rollback -and -not [string]::IsNullOrWhiteSpace($rollback.regproxyPublishedInf)) {
    [void]$regproxyInfs.Add($rollback.regproxyPublishedInf)
}

$boundDrivers = Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
    Where-Object {
        $_.DriverProviderName -eq 'JustDrop Project' -or
        ($_.DeviceName -like 'JustDrop PCIe RegProxy*')
    }
foreach ($drv in $boundDrivers) {
    if (-not [string]::IsNullOrWhiteSpace($drv.InfName) -and $drv.InfName -like 'oem*.inf') {
        [void]$regproxyInfs.Add($drv.InfName)
    }
}

foreach ($oemInf in $regproxyInfs) {
    Write-Host "[restore] Removing JustDrop RegProxy package $oemInf from Driver Store..."
    & pnputil.exe /delete-driver $oemInf /uninstall /force | Out-Host
}

# ---------------------------------------------------------------------------
# 4. Re-bind original OEM Wi-Fi driver INF (if recorded and still present)
# ---------------------------------------------------------------------------
$restoredByInf = $false
if ($null -ne $rollback -and
    -not [string]::IsNullOrWhiteSpace($rollback.originalInfFullPath) -and
    -not [string]::IsNullOrWhiteSpace($rollback.matchedHardwareId) -and
    (Test-Path -LiteralPath $rollback.originalInfFullPath)) {

    Write-Host "[restore] Re-binding original OEM driver $($rollback.originalInfFullPath) to $($rollback.matchedHardwareId)..."
    $rebootRequired = $false
    $ok = [JustDropRestoreNewDev]::UpdateDriverForPlugAndPlayDevicesW(
        [IntPtr]::Zero,
        $rollback.matchedHardwareId,
        $rollback.originalInfFullPath,
        [JustDropRestoreNewDev]::INSTALLFLAG_FORCE,
        [ref]$rebootRequired
    )
    if ($ok) {
        $restoredByInf = $true
        Write-Host "[restore] Original OEM INF bound successfully."
    } else {
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        Write-Warning "[restore] Direct OEM INF bind returned Win32 0x$($err.ToString('X8')); falling back to PnP rescan."
    }
}

Write-Host "[restore] Triggering Windows PnP device rescan..."
& pnputil.exe /scan-devices | Out-Host
Start-Sleep -Seconds 2

# Ensure target PCIe device and Wi-Fi net adapters are enabled.
if ($null -ne $rollback -and -not [string]::IsNullOrWhiteSpace($rollback.instanceId)) {
    Enable-PnpDevice -InstanceId $rollback.instanceId -Confirm:$false -ErrorAction SilentlyContinue
}
Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    $_.InterfaceDescription -match 'Wi-Fi|Wireless|8852|8922|AX20|AX21|MT79' -and $_.Status -eq 'Disabled'
} | ForEach-Object {
    Write-Host "[restore] Re-enabling network adapter: $($_.Name) ($($_.InterfaceDescription))"
    Enable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# 5. Remove ephemeral JustDrop public certificate from LocalMachine trust stores
# ---------------------------------------------------------------------------
if (-not $KeepCertificate) {
    $thumbprint = if ($null -ne $rollback) { $rollback.regproxyCertThumbprint } else { '' }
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
# 6. Clear rollback state & any stale JustDrop crash marker
# ---------------------------------------------------------------------------
if (Test-Path -LiteralPath $RollbackStatePath) {
    Remove-Item -LiteralPath $RollbackStatePath -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $CrashMarkerPath) {
    Remove-Item -LiteralPath $CrashMarkerPath -Force -ErrorAction SilentlyContinue
}

# Report resulting Wi-Fi adapter status
$wifiAdapters = Get-NetAdapter -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -match 'Wi-Fi|Wireless|8852|8922|AX20|AX21|MT79' }

Write-Host ""
if ($null -ne $wifiAdapters) {
    Write-Host "[restore] Active Windows Wi-Fi adapter status:"
    $wifiAdapters | Format-Table -Property Name, InterfaceDescription, Status, LinkSpeed -AutoSize | Out-Host
} else {
    Write-Warning "[restore] No Wi-Fi NetAdapter visible yet; Windows may still be initializing the OEM driver (or reboot if prompted)."
}
Write-Host "[restore] Emergency OEM Wi-Fi restoration complete."
