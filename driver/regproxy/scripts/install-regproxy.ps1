#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and binds the JustDrop MIT UMDF 2 PCIe Register & DMA Proxy driver
    without disabling Windows Secure Boot.

.DESCRIPTION
    1. Auto-detects a supported PCIe Wi-Fi adapter (prioritizing Realtek RTL8852CE
       PCI\VEN_10EC&DEV_C852, followed by RTL8922AE, Intel AX200-AX211, and
       MediaTek MT7902/MT7922/MT7925).
    2. Persists the adapter's original OEM INF path and metadata to
       %ProgramData%\JustDrop\regproxy-rollback.json for guaranteed rollback.
    3. Generates an ephemeral machine-local self-signed code-signing certificate,
       signs justdrop_regproxy.dll and regproxy.cat, installs ONLY the public
       certificate to LocalMachine\Root and LocalMachine\TrustedPublisher, and
       IMMEDIATELY DELETES the private key from the Windows certificate store
       and CNG/CSP key storage (even if an error occurs).
    4. Installs and binds regproxy.inf without touching Secure Boot or bcdedit.

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
    Modeled on raph559/winawdl (MIT License).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$DriverDir = (Join-Path $PSScriptRoot '..\build\x64\Release'),

    [Parameter(Mandatory = $false)]
    [string]$HardwareId = '',

    [Parameter(Mandatory = $false)]
    [string]$RollbackStatePath = (Join-Path $env:ProgramData 'JustDrop\regproxy-rollback.json'),

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Ordered priority list: Realtek RTL8852CE is the primary first-class target.
$SupportedHardwareIds = @(
    'PCI\VEN_10EC&DEV_C852', # Realtek RTL8852CE (Primary)
    'PCI\VEN_10EC&DEV_8922', # Realtek RTL8922AE
    'PCI\VEN_8086&DEV_2723', # Intel AX200
    'PCI\VEN_8086&DEV_02F0', # Intel AX201
    'PCI\VEN_8086&DEV_06F0', # Intel AX201
    'PCI\VEN_8086&DEV_A0F0', # Intel AX201
    'PCI\VEN_8086&DEV_43F0', # Intel AX201
    'PCI\VEN_8086&DEV_2725', # Intel AX210
    'PCI\VEN_8086&DEV_51F0', # Intel AX211
    'PCI\VEN_8086&DEV_51F1', # Intel AX211
    'PCI\VEN_8086&DEV_54F0', # Intel AX211
    'PCI\VEN_8086&DEV_7AF0', # Intel AX211
    'PCI\VEN_8086&DEV_7E40', # Intel AX211
    'PCI\VEN_14C3&DEV_7902', # MediaTek MT7902
    'PCI\VEN_14C3&DEV_0616', # MediaTek MT7922
    'PCI\VEN_14C3&DEV_7922', # MediaTek MT7922
    'PCI\VEN_14C3&DEV_7925'  # MediaTek MT7925
)

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class JustDropNewDev {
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

function Resolve-TargetAdapter {
    param([string]$RequestedHwid)

    $allDevices = Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'PCI\*' }
    $candidates = if ([string]::IsNullOrWhiteSpace($RequestedHwid)) {
        $SupportedHardwareIds
    } else {
        @($RequestedHwid.ToUpperInvariant())
    }

    foreach ($hwid in $candidates) {
        foreach ($dev in $allDevices) {
            $hwIdsProp = (Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_HardwareIds' -ErrorAction SilentlyContinue).Data
            if ($null -eq $hwIdsProp) { continue }
            foreach ($entry in $hwIdsProp) {
                if ($entry.ToUpperInvariant().StartsWith($hwid)) {
                    return [PSCustomObject]@{
                        Device            = $dev
                        InstanceId        = $dev.InstanceId
                        MatchedHardwareId = $hwid
                        FullHardwareId    = $entry
                    }
                }
            }
        }
    }

    throw "No supported PCIe Wi-Fi adapter found. Expected one of: $($candidates -join ', ')."
}

function Remove-EphemeralPrivateKey {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $thumbprint = $Certificate.Thumbprint
    Write-Host "[regproxy] Immediately destroying ephemeral private key for thumbprint $thumbprint..."

    # 1. Destroy underlying CNG RSA private key material if present.
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($null -ne $rsa) {
            if ($rsa -is [System.Security.Cryptography.RSACng] -and $null -ne $rsa.Key) {
                $rsa.Key.Delete()
            }
            $rsa.Dispose()
        }
    } catch {
        Write-Warning "[regproxy] CNG key direct delete fallback triggered: $($_.Exception.Message)"
    }

    # 2. Remove certificate + private key entry from LocalMachine\My.
    $myCertPath = "Cert:\LocalMachine\My\$thumbprint"
    if (Test-Path -LiteralPath $myCertPath) {
        Remove-Item -LiteralPath $myCertPath -DeleteKey -Force -ErrorAction Stop
    }

    # 3. Hard verification: private key MUST NOT remain in LocalMachine\My.
    if (Test-Path -LiteralPath $myCertPath) {
        throw "SECURITY ABORT: Ephemeral signing certificate $thumbprint still exists in LocalMachine\My!"
    }

    foreach ($storeName in @('Root', 'TrustedPublisher')) {
        $pubPath = "Cert:\LocalMachine\$storeName\$thumbprint"
        if (Test-Path -LiteralPath $pubPath) {
            $pubCert = Get-Item -LiteralPath $pubPath
            if ($pubCert.HasPrivateKey) {
                throw "SECURITY ABORT: Certificate in LocalMachine\$storeName unexpectedly holds a private key!"
            }
        }
    }

    Write-Host "[regproxy] Verified: ephemeral private key permanently deleted (public-only trust retained)."
}

function Find-WdkTool {
    param([string]$ToolName)

    $cmd = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { return $cmd.Source }

    $kitRoots = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "${env:ProgramFiles}\Windows Kits\10\bin"
    )
    foreach ($root in $kitRoots) {
        if (Test-Path -LiteralPath $root) {
            $found = Get-ChildItem -Path $root -Recurse -Filter $ToolName -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\' -or $_.FullName -match '\\x86\\' } |
                Sort-Object FullName -Descending |
                Select-Object -First 1
            if ($null -ne $found) { return $found.FullName }
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# 1. Validate driver package inputs
# ---------------------------------------------------------------------------
$resolvedDriverDir = (Resolve-Path -LiteralPath $DriverDir).Path
$infPath           = Join-Path $resolvedDriverDir 'regproxy.inf'
$dllPath           = Join-Path $resolvedDriverDir 'justdrop_regproxy.dll'
$catPath           = Join-Path $resolvedDriverDir 'regproxy.cat'

if (-not (Test-Path -LiteralPath $infPath)) {
    throw "Missing regproxy.inf at $infPath. Build driver\regproxy\regproxy.vcxproj (Release|x64) first."
}
if (-not (Test-Path -LiteralPath $dllPath)) {
    throw "Missing justdrop_regproxy.dll at $dllPath. Build driver\regproxy\regproxy.vcxproj (Release|x64) first."
}

# ---------------------------------------------------------------------------
# 2. Discover target PCIe Wi-Fi adapter & capture original OEM INF for rollback
# ---------------------------------------------------------------------------
$target = Resolve-TargetAdapter -RequestedHwid $HardwareId
Write-Host "[regproxy] Selected adapter: $($target.Device.FriendlyName) ($($target.InstanceId))"
Write-Host "[regproxy] Matched HWID:     $($target.MatchedHardwareId)"

$signedDriver = Get-CimInstance -ClassName Win32_PnPSignedDriver |
    Where-Object { $_.DeviceID -eq $target.InstanceId } |
    Select-Object -First 1

$currentInfName = if ($null -ne $signedDriver -and -not [string]::IsNullOrWhiteSpace($signedDriver.InfName)) {
    $signedDriver.InfName
} else {
    (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
}
$currentProvider = if ($null -ne $signedDriver) { $signedDriver.DriverProviderName } else { '' }
$currentVersion  = if ($null -ne $signedDriver) { $signedDriver.DriverVersion } else { '' }
$currentInfFull  = if (-not [string]::IsNullOrWhiteSpace($currentInfName)) {
    Join-Path "$env:SystemRoot\INF" $currentInfName
} else {
    ''
}

Write-Host "[regproxy] Current driver:   $currentProvider ($currentVersion) via $currentInfFull"

if ($DryRun) {
    Write-Host "[regproxy] -DryRun enabled; no certificate, rollback state, or driver changes applied."
    exit 0
}

# Preserve original OEM INF path; never clobber an existing OEM record if regproxy is already bound.
$rollbackDir = Split-Path -Parent $RollbackStatePath
if (-not (Test-Path -LiteralPath $rollbackDir)) {
    New-Item -ItemType Directory -Path $rollbackDir -Force | Out-Null
}

$rollbackRecord = $null
if ((Test-Path -LiteralPath $RollbackStatePath) -and ($currentProvider -eq 'JustDrop Project')) {
    Write-Host "[regproxy] RegProxy already bound; preserving existing original OEM rollback record."
    $rollbackRecord = Get-Content -LiteralPath $RollbackStatePath -Raw | ConvertFrom-Json
} else {
    $rollbackRecord = [PSCustomObject]@{
        schemaVersion          = 1
        instanceId             = $target.InstanceId
        deviceFriendlyName     = $target.Device.FriendlyName
        matchedHardwareId      = $target.MatchedHardwareId
        fullHardwareId         = $target.FullHardwareId
        originalInfName        = $currentInfName
        originalInfFullPath    = $currentInfFull
        originalDriverProvider = $currentProvider
        originalDriverVersion  = $currentVersion
        regproxyPublishedInf   = ''
        regproxyCertThumbprint = ''
        installedAtUtc         = (Get-Date).ToUniversalTime().ToString('o')
    }
}

# Write rollback record atomically BEFORE modifying any driver state.
$tmpRollback = "$RollbackStatePath.tmp"
$rollbackRecord | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmpRollback -Encoding UTF8
Move-Item -LiteralPath $tmpRollback -Destination $RollbackStatePath -Force
Write-Host "[regproxy] Saved original OEM rollback metadata to $RollbackStatePath"

# ---------------------------------------------------------------------------
# 3. Generate catalog (if needed), ephemeral self-sign, trust public cert,
#    and IMMEDIATELY delete private key in a guaranteed finally block.
# ---------------------------------------------------------------------------
$ephemeralCert = $null
$tempCerPath   = Join-Path $env:TEMP ("justdrop-regproxy-pub-" + [Guid]::NewGuid().ToString('N') + '.cer')

try {
    if (-not (Test-Path -LiteralPath $catPath)) {
        $inf2cat = Find-WdkTool -ToolName 'inf2cat.exe'
        if ($null -eq $inf2cat) {
            throw "Missing regproxy.cat and inf2cat.exe was not found in WDK PATH."
        }
        Write-Host "[regproxy] Generating regproxy.cat via inf2cat.exe..."
        & $inf2cat "/driver:$resolvedDriverDir" "/os:10_X64" | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $catPath)) {
            throw "inf2cat.exe failed with exit code $LASTEXITCODE."
        }
    }

    Write-Host "[regproxy] Generating ephemeral RSA-3072 code-signing certificate (no Secure Boot changes)..."
    $ephemeralCert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject 'CN=JustDrop Local UMDF2 RegProxy (Ephemeral)' `
        -KeyAlgorithm RSA `
        -KeyLength 3072 `
        -HashAlgorithm SHA256 `
        -KeyExportPolicy NonExportable `
        -CertStoreLocation 'Cert:\LocalMachine\My' `
        -NotAfter (Get-Date).AddYears(5)

    # Sign DLL and Catalog with SHA-256 Authenticode signature.
    foreach ($artifact in @($dllPath, $catPath)) {
        $sig = Set-AuthenticodeSignature -FilePath $artifact -Certificate $ephemeralCert -HashAlgorithm SHA256
        if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'UnknownError') {
            # Note: Status may report UntrustedRoot until public cert is imported below.
            Write-Host "[regproxy] Signed $artifact (pre-trust status: $($sig.Status))"
        }
    }

    # Export PUBLIC-ONLY DER certificate (.cer) and trust it in Root & TrustedPublisher.
    Export-Certificate -Cert $ephemeralCert -FilePath $tempCerPath -Type CERT -Force | Out-Null
    Import-Certificate -FilePath $tempCerPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    Import-Certificate -FilePath $tempCerPath -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null

    $rollbackRecord.regproxyCertThumbprint = $ephemeralCert.Thumbprint
}
finally {
    if (Test-Path -LiteralPath $tempCerPath) {
        Remove-Item -LiteralPath $tempCerPath -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $ephemeralCert) {
        # MANDATORY: Private key is destroyed immediately after signing.
        Remove-EphemeralPrivateKey -Certificate $ephemeralCert
    }
}

# Verify post-trust Authenticode signatures cleanly pass with public cert only.
foreach ($artifact in @($dllPath, $catPath)) {
    $verified = Get-AuthenticodeSignature -FilePath $artifact
    if ($verified.Status -ne 'Valid') {
        throw "Signature verification failed for ${artifact}: $($verified.Status) ($($verified.StatusMessage))"
    }
}

# ---------------------------------------------------------------------------
# 4. Stage driver package in Windows Driver Store and bind to target adapter
# ---------------------------------------------------------------------------
Write-Host "[regproxy] Staging regproxy.inf into Windows Driver Store..."
$pnpOut = & pnputil.exe /add-driver $infPath 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "pnputil /add-driver failed (exit $LASTEXITCODE): $($pnpOut -join "`n")"
}
$pnpText = $pnpOut -join "`n"
if ($pnpText -match '(oem\d+\.inf)') {
    $rollbackRecord.regproxyPublishedInf = $Matches[1]
}

# Persist updated rollback record with published INF + cert thumbprint.
$rollbackRecord | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmpRollback -Encoding UTF8
Move-Item -LiteralPath $tmpRollback -Destination $RollbackStatePath -Force

Write-Host "[regproxy] Binding $infPath to $($target.MatchedHardwareId)..."
$rebootRequired = $false
$ok = [JustDropNewDev]::UpdateDriverForPlugAndPlayDevicesW(
    [IntPtr]::Zero,
    $target.MatchedHardwareId,
    $infPath,
    [JustDropNewDev]::INSTALLFLAG_FORCE,
    [ref]$rebootRequired
)
if (-not $ok) {
    $win32Err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    throw "UpdateDriverForPlugAndPlayDevicesW failed with Win32 error 0x$($win32Err.ToString('X8')). Run restore-oem-wifi.ps1 to recover."
}

Write-Host "[regproxy] SUCCESS: JustDrop UMDF 2 RegProxy bound to $($target.MatchedHardwareId)."
Write-Host "[regproxy] Rollback record: $RollbackStatePath"
if ($rebootRequired) {
    Write-Warning "[regproxy] Windows reported a reboot is recommended to finish device initialization."
}
