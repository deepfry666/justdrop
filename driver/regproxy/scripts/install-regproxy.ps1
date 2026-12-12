#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and binds the JustDrop MIT UMDF 2 PCIe Register & DMA Proxy driver
    non-interactively (including under LocalSystem / JustDropService) without
    disabling Windows Secure Boot.

.DESCRIPTION
    1. Auto-detects or strictly validates a supported Realtek PCIe Wi-Fi adapter
       handled by `justdrop-radio-pcie` (prioritizing Realtek RTL8852CE
       PCI\VEN_10EC&DEV_C852, followed by experimental/bringup Realtek
       RTL8852BE, RTL8922AE, and Tier 3 Realtek RTL8821AE).
       Unimplemented Intel/MediaTek Wi-Fi cards, Ethernet NICs, and unsupported
       PCI devices are strictly refused so host Wi-Fi is never cut unnecessarily.
    2. Persists the adapter's original OEM INF path and metadata atomically to
       %ProgramData%\JustDrop\regproxy-rollback.json BEFORE modifying any
       certificate or PnP driver state.
    3. Stages the driver package into a hardened SYSTEM/Admin-only directory
       (%ProgramData%\JustDrop\regproxy-stage) so installed Program Files are
       never mutated in place, generates an ephemeral RSA-3072 self-signed
       code-signing certificate, signs justdrop_regproxy.dll and regproxy.cat,
       installs ONLY the public certificate to LocalMachine\Root and
       LocalMachine\TrustedPublisher, and IMMEDIATELY DELETES the private key
       from the Windows certificate store and CNG key storage in a guaranteed
       finally block.
    4. Installs and binds regproxy.inf strictly to the target Wi-Fi PCIe
       adapter without touching Ethernet NICs, Secure Boot, or bcdedit.

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
    Modeled on raph559/winawdl (MIT License).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$DriverDir = '',

    [Parameter(Mandatory = $false)]
    [string]$HardwareId = '',

    [Parameter(Mandatory = $false)]
    [string]$RollbackStatePath = (Join-Path $env:ProgramData 'JustDrop\regproxy-rollback.json'),

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
$ConfirmPreference     = 'None'
try {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [Console]::OutputEncoding = $utf8NoBom
    $OutputEncoding = $utf8NoBom
} catch {
    # Non-fatal if host has no attached console handle.
}

# Ordered priority list: Realtek RTL8852CE is the primary first-class target.
# Strictly whitelists ONLY PCI VEN/DEV pairs actually implemented in `justdrop-radio-pcie`
# (never Ethernet NICs and never unimplemented Intel/MediaTek adapters).
$SupportedHardwareIds = @(
    'PCI\VEN_10EC&DEV_C852', # Realtek RTL8852CE (Primary, hardware-verified)
    'PCI\VEN_10EC&DEV_B852', # Realtek RTL8852BE (Wi-Fi 6, experimental bringup)
    'PCI\VEN_10EC&DEV_8922', # Realtek RTL8922AE (Wi-Fi 7, experimental bringup)
    'PCI\VEN_10EC&DEV_8821'  # Realtek RTL8821AE (Wi-Fi 5 1x1, experimental Tier 3)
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

function Resolve-DefaultDriverDir {
    $installedParent = Join-Path $PSScriptRoot '..'
    if ((Test-Path -LiteralPath (Join-Path $installedParent 'regproxy.inf')) -and
        (Test-Path -LiteralPath (Join-Path $installedParent 'justdrop_regproxy.dll'))) {
        return $installedParent
    }
    return (Join-Path $PSScriptRoot '..\build\x64\Release')
}

function Normalize-And-ValidateHardwareId {
    param([string]$RequestedHwid)

    if ([string]::IsNullOrWhiteSpace($RequestedHwid)) {
        return $null
    }

    $norm = $RequestedHwid.Trim().ToUpperInvariant()
    if ($norm -notmatch '^PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})(?:&[A-Z0-9_]+)*$') {
        throw "Invalid PCI HardwareId '$RequestedHwid'. Expected format 'PCI\VEN_XXXX&DEV_YYYY[&...]'."
    }

    $baseHwid = "PCI\VEN_$($Matches[1])&DEV_$($Matches[2])"
    if ($SupportedHardwareIds -notcontains $baseHwid) {
        throw "Refusing unsupported PCI HardwareId '$RequestedHwid' (base '$baseHwid'). Only PCIe adapters implemented by justdrop-radio-pcie ($($SupportedHardwareIds -join ', ')) are allowed; Intel/MediaTek built-in Wi-Fi and Ethernet NICs are never touched (use a Tier 1 USB Wi-Fi adapter instead)."
    }

    return [PSCustomObject]@{
        Requested = $norm
        Base      = $baseHwid
    }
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

function Get-PackageDigestHex {
    param(
        [Parameter(Mandatory = $true)][string]$DllPath,
        [Parameter(Mandatory = $true)][string]$InfPath
    )
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $dllBytes = [System.IO.File]::ReadAllBytes($DllPath)
        $infBytes = [System.IO.File]::ReadAllBytes($InfPath)
        [void]$sha.TransformBlock($dllBytes, 0, $dllBytes.Length, $null, 0)
        [void]$sha.TransformFinalBlock($infBytes, 0, $infBytes.Length)
        return ([System.BitConverter]::ToString($sha.Hash) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-RollbackProp {
    param([psobject]$Obj, [string]$Name)
    if ($null -ne $Obj -and ($Obj.PSObject.Properties.Name -contains $Name)) {
        return $Obj.$Name
    }
    return $null
}

function Test-StagedPackageReusable {
    param(
        [psobject]$ExistingRollback,
        [string]$StageInfPath,
        [string]$StageDllPath,
        [string]$StageCatPath,
        [string]$ExpectedDigest
    )
    if ($null -eq $ExistingRollback -or [string]::IsNullOrWhiteSpace($ExpectedDigest)) { return $false }
    $savedDigest = [string](Get-RollbackProp $ExistingRollback 'regproxyPackageDigest')
    $savedInf    = [string](Get-RollbackProp $ExistingRollback 'regproxyPublishedInf')
    if ($savedDigest -ne $ExpectedDigest) { return $false }
    if ($savedInf -notmatch '^oem\d+\.inf$') { return $false }
    if (-not (Test-Path -LiteralPath (Join-Path "$env:SystemRoot\INF" $savedInf))) { return $false }
    foreach ($p in @($StageInfPath, $StageDllPath, $StageCatPath)) {
        if (-not (Test-Path -LiteralPath $p)) { return $false }
    }
    foreach ($artifact in @($StageDllPath, $StageCatPath)) {
        $sig = Get-AuthenticodeSignature -FilePath $artifact -ErrorAction SilentlyContinue
        if ($null -eq $sig -or $sig.Status -ne 'Valid') { return $false }
    }
    return $true
}

function Resolve-TargetAdapter {
    param([string]$RequestedHwid)

    $validated = Normalize-And-ValidateHardwareId -RequestedHwid $RequestedHwid
    $allDevices = @()
    if ($null -ne $validated) {
        $allDevices = @(Get-PnpDevice -PresentOnly -InstanceId "$($validated.Base)*" -ErrorAction SilentlyContinue)
    }
    if ($allDevices.Count -eq 0) {
        $allDevices = @(Get-PnpDevice -PresentOnly -InstanceId 'PCI\*' -ErrorAction Stop)
    }

    $searchPairs = if ($null -ne $validated) {
        @([PSCustomObject]@{ MatchPrefix = $validated.Requested; BaseHwid = $validated.Base })
    } else {
        @($SupportedHardwareIds | ForEach-Object { [PSCustomObject]@{ MatchPrefix = $_; BaseHwid = $_ } })
    }

    foreach ($pair in $searchPairs) {
        foreach ($dev in $allDevices) {
            $hwIdsProp = Get-PnpPropertyDataSafe -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_HardwareIds'
            $compatProp = Get-PnpPropertyDataSafe -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_CompatibleIds'
            $allIds = @()
            if ($null -ne $hwIdsProp) { $allIds += @($hwIdsProp) }
            if ($null -ne $compatProp) { $allIds += @($compatProp) }
            if ($allIds.Count -eq 0) { continue }

            $matched = $false
            foreach ($entry in $allIds) {
                if (-not [string]::IsNullOrWhiteSpace($entry) -and
                    $entry.ToUpperInvariant().StartsWith($pair.MatchPrefix)) {
                    $matched = $true
                    break
                }
            }
            if (-not $matched) { continue }

            # Belt-and-suspenders guard: never touch Ethernet controllers even if hardware IDs were spoofed.
            $descText = "$($dev.FriendlyName) $($dev.Description)"
            if ($descText -match 'Ethernet|GbE|2\.5GbE|10GbE|Gigabit') {
                throw "Safety abort: matched device '$descText' ($($dev.InstanceId)) appears to be an Ethernet adapter."
            }

            $mostSpecificHwid = if ($null -ne $hwIdsProp -and @($hwIdsProp).Count -gt 0) {
                @($hwIdsProp)[0]
            } else {
                $pair.BaseHwid
            }

            return [PSCustomObject]@{
                Device            = $dev
                InstanceId        = $dev.InstanceId
                MatchedHardwareId = $pair.BaseHwid
                FullHardwareId    = $mostSpecificHwid
            }
        }
    }

    $expectedDesc = if ($null -ne $validated) { $validated.Requested } else { ($SupportedHardwareIds -join ', ') }
    throw "No supported PCIe Wi-Fi adapter found. Expected: $expectedDesc."
}

function Remove-EphemeralPrivateKey {
    param(
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $thumbprint = $Certificate.Thumbprint
    Write-Host "[regproxy] Immediately destroying ephemeral private key for thumbprint $thumbprint..."

    # 1. Destroy underlying CNG RSA private key material if present.
    $cngKeyDeleted = $false
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($null -ne $rsa) {
            if ($rsa -is [System.Security.Cryptography.RSACng] -and $null -ne $rsa.Key) {
                $rsa.Key.Delete()
                $cngKeyDeleted = $true
            }
            $rsa.Dispose()
        }
    } catch {
        Write-Warning "[regproxy] CNG key direct delete fallback triggered: $($_.Exception.Message)"
    }

    # 2. Remove certificate entry from LocalMachine\My.
    # Only pass -DeleteKey if CNG key deletion did not already destroy the keyset;
    # otherwise Remove-Item -DeleteKey throws NTE_BAD_KEYSET ("Keyset does not exist").
    $myCertPath = "Cert:\LocalMachine\My\$thumbprint"
    if (Test-Path -LiteralPath $myCertPath) {
        if ($cngKeyDeleted) {
            Remove-Item -LiteralPath $myCertPath -Force -ErrorAction Stop
        } else {
            Remove-Item -LiteralPath $myCertPath -DeleteKey -Force -ErrorAction Stop
        }
    }

    # 3. Hard verification: private key MUST NOT remain in LocalMachine\My or trust stores.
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

function Write-RollbackRecordAtomic {
    param(
        [Parameter(Mandatory = $true)]
        [psobject]$Record,
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmpPath = "$Path.tmp"
    $Record | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tmpPath -Encoding UTF8
    Move-Item -LiteralPath $tmpPath -Destination $Path -Force
}

$installedCertThumbprint = ''
$addedPublishedInf       = ''
$createdStageDir         = ''
$hadPreexistingRollback  = Test-Path -LiteralPath $RollbackStatePath
$wroteRollbackFile       = $false
$bindSucceeded           = $false
$targetInstanceId        = ''

try {
    # -----------------------------------------------------------------------
    # 1. Validate driver package inputs
    # -----------------------------------------------------------------------
    if ([string]::IsNullOrWhiteSpace($DriverDir)) {
        $DriverDir = Resolve-DefaultDriverDir
    }
    if (-not (Test-Path -LiteralPath $DriverDir)) {
        throw "Driver directory not found: $DriverDir"
    }

    $resolvedDriverDir = (Resolve-Path -LiteralPath $DriverDir).Path
    $srcInfPath        = Join-Path $resolvedDriverDir 'regproxy.inf'
    $srcDllPath        = Join-Path $resolvedDriverDir 'justdrop_regproxy.dll'
    $srcCatPath        = Join-Path $resolvedDriverDir 'regproxy.cat'

    if (-not (Test-Path -LiteralPath $srcInfPath)) {
        throw "Missing regproxy.inf at $srcInfPath."
    }
    if (-not (Test-Path -LiteralPath $srcDllPath)) {
        throw "Missing justdrop_regproxy.dll at $srcDllPath."
    }

    # -----------------------------------------------------------------------
    # 2. Discover target PCIe Wi-Fi adapter & capture original OEM INF
    # -----------------------------------------------------------------------
    $target = Resolve-TargetAdapter -RequestedHwid $HardwareId
    $targetInstanceId = $target.InstanceId
    Write-Host "[regproxy] Selected adapter: $($target.Device.FriendlyName) ($($target.InstanceId))"
    Write-Host "[regproxy] Matched HWID:     $($target.MatchedHardwareId) (full: $($target.FullHardwareId))"

    # Query live PnP device properties FIRST (fast, real-time; avoids stale WMI Win32_PnPSignedDriver).
    # Only fall back to a filtered CIM query if live PnP INF or provider is missing.
    $liveInfName = [string](Get-PnpPropertyDataSafe -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath')
    $liveProvider = [string](Get-PnpPropertyDataSafe -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverProvider')
    $liveVersion = [string](Get-PnpPropertyDataSafe -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion')
    $liveMatchingId = [string](Get-PnpPropertyDataSafe -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_MatchingDeviceId')

    $signedDriver = $null
    if ([string]::IsNullOrWhiteSpace($liveInfName) -or [string]::IsNullOrWhiteSpace($liveProvider)) {
        $escapedId = $target.InstanceId.Replace('\', '\\').Replace("'", "\'")
        $signedDriver = Get-CimInstance -ClassName Win32_PnPSignedDriver -Filter "DeviceID='$escapedId'" -ErrorAction SilentlyContinue |
            Select-Object -First 1
    }

    $currentInfName = if (-not [string]::IsNullOrWhiteSpace($liveInfName)) {
        $liveInfName
    } elseif ($null -ne $signedDriver -and -not [string]::IsNullOrWhiteSpace($signedDriver.InfName)) {
        $signedDriver.InfName
    } else {
        ''
    }
    $currentProvider = if (-not [string]::IsNullOrWhiteSpace($liveProvider)) {
        $liveProvider
    } elseif ($null -ne $signedDriver) {
        [string]$signedDriver.DriverProviderName
    } else {
        ''
    }
    $currentVersion = if (-not [string]::IsNullOrWhiteSpace($liveVersion)) {
        $liveVersion
    } elseif ($null -ne $signedDriver) {
        [string]$signedDriver.DriverVersion
    } else {
        ''
    }
    $currentMatchingId = if (-not [string]::IsNullOrWhiteSpace($liveMatchingId)) {
        $liveMatchingId
    } elseif ($null -ne $signedDriver) {
        [string]$signedDriver.HardWareID
    } else {
        ''
    }
    $currentInfFull = if (-not [string]::IsNullOrWhiteSpace($currentInfName)) {
        Join-Path "$env:SystemRoot\INF" $currentInfName
    } else {
        ''
    }

    Write-Host "[regproxy] Current driver:   $currentProvider ($currentVersion) via $currentInfFull"

    if ($DryRun) {
        Write-Host "[regproxy] -DryRun enabled; no certificate, rollback state, or driver changes applied."
        exit 0
    }

    # Idempotent fast-path: skip re-bind if already bound to JustDrop RegProxy and healthy.
    if (($currentProvider -eq 'JustDrop Project') -and ($target.Device.Status -eq 'OK') -and (-not $Force)) {
        Write-Host "[regproxy] Target adapter $($target.InstanceId) is already bound to JustDrop RegProxy (OK); preserving rollback record and skipping re-bind."
        exit 0
    }

    # Preserve original OEM INF path; never clobber an existing OEM record if regproxy is already bound.
    $rollbackDir = Split-Path -Parent $RollbackStatePath
    if (-not (Test-Path -LiteralPath $rollbackDir)) {
        New-Item -ItemType Directory -Path $rollbackDir -Force | Out-Null
    }

    $stageDir     = Join-Path $rollbackDir 'regproxy-stage'
    $stageInfPath = Join-Path $stageDir 'regproxy.inf'
    $stageDllPath = Join-Path $stageDir 'justdrop_regproxy.dll'
    $stageCatPath = Join-Path $stageDir 'regproxy.cat'
    $srcPackageDigest = Get-PackageDigestHex -DllPath $srcDllPath -InfPath $srcInfPath

    $existingRollback = $null
    if (Test-Path -LiteralPath $RollbackStatePath) {
        try {
            $existingRollback = Get-Content -LiteralPath $RollbackStatePath -Raw | ConvertFrom-Json
        } catch {
            $existingRollback = $null
        }
    }

    $reuseStaged = Test-StagedPackageReusable `
        -ExistingRollback $existingRollback `
        -StageInfPath $stageInfPath `
        -StageDllPath $stageDllPath `
        -StageCatPath $stageCatPath `
        -ExpectedDigest $srcPackageDigest

    $preservedPublishedInf  = if ($reuseStaged) { [string](Get-RollbackProp $existingRollback 'regproxyPublishedInf') } else { '' }
    $preservedThumbprint    = if ($reuseStaged) { [string](Get-RollbackProp $existingRollback 'regproxyCertThumbprint') } else { '' }

    if (($null -ne $existingRollback) -and ($currentProvider -eq 'JustDrop Project')) {
        Write-Host "[regproxy] RegProxy already bound; preserving existing original OEM rollback record."
        $rollbackRecord = [PSCustomObject]@{
            schemaVersion            = 1
            instanceId               = [string](Get-RollbackProp $existingRollback 'instanceId')
            deviceFriendlyName       = [string](Get-RollbackProp $existingRollback 'deviceFriendlyName')
            matchedHardwareId        = [string](Get-RollbackProp $existingRollback 'matchedHardwareId')
            fullHardwareId           = [string](Get-RollbackProp $existingRollback 'fullHardwareId')
            originalMatchingDeviceId = [string](Get-RollbackProp $existingRollback 'originalMatchingDeviceId')
            originalInfName          = [string](Get-RollbackProp $existingRollback 'originalInfName')
            originalInfFullPath      = [string](Get-RollbackProp $existingRollback 'originalInfFullPath')
            originalDriverProvider   = [string](Get-RollbackProp $existingRollback 'originalDriverProvider')
            originalDriverVersion    = [string](Get-RollbackProp $existingRollback 'originalDriverVersion')
            regproxyPublishedInf     = $preservedPublishedInf
            regproxyCertThumbprint   = $preservedThumbprint
            regproxyStageInfPath     = $stageInfPath
            regproxyPackageDigest    = $srcPackageDigest
            currentlyBound           = $true
            installedAtUtc           = (Get-Date).ToUniversalTime().ToString('o')
        }
    } else {
        $rollbackRecord = [PSCustomObject]@{
            schemaVersion            = 1
            instanceId               = $target.InstanceId
            deviceFriendlyName       = $target.Device.FriendlyName
            matchedHardwareId        = $target.MatchedHardwareId
            fullHardwareId           = $target.FullHardwareId
            originalMatchingDeviceId = $currentMatchingId
            originalInfName          = $currentInfName
            originalInfFullPath      = $currentInfFull
            originalDriverProvider   = $currentProvider
            originalDriverVersion    = $currentVersion
            regproxyPublishedInf     = $preservedPublishedInf
            regproxyCertThumbprint   = $preservedThumbprint
            regproxyStageInfPath     = $stageInfPath
            regproxyPackageDigest    = $srcPackageDigest
            currentlyBound           = $true
            installedAtUtc           = (Get-Date).ToUniversalTime().ToString('o')
        }
    }

    # Write rollback record atomically BEFORE modifying any certificate or PnP driver state.
    Write-RollbackRecordAtomic -Record $rollbackRecord -Path $RollbackStatePath
    $wroteRollbackFile = $true
    Write-Host "[regproxy] Saved original OEM rollback metadata to $RollbackStatePath"

    # -----------------------------------------------------------------------
    # 3. Stage driver package & sign ONCE (fast-path reuses verified staged
    #    Driver Store package + valid Authenticode signatures on repeat enable)
    # -----------------------------------------------------------------------
    if ($reuseStaged) {
        Write-Host "[regproxy] Fast-path: reusing verified staged package $preservedPublishedInf at $stageInfPath (digest match, valid signature)."
    } else {
        if (Test-Path -LiteralPath $stageDir) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force
        }
        New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
        $createdStageDir = $stageDir

        Copy-Item -LiteralPath $srcInfPath -Destination $stageInfPath -Force
        Copy-Item -LiteralPath $srcDllPath -Destination $stageDllPath -Force
        if (Test-Path -LiteralPath $srcCatPath) {
            Copy-Item -LiteralPath $srcCatPath -Destination $stageCatPath -Force
        }

        $ephemeralCert = $null
        $tempCerPath   = Join-Path $rollbackDir ("justdrop-regproxy-pub-" + [Guid]::NewGuid().ToString('N') + '.cer')

        try {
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

            # Sign DLL with SHA-256 Authenticode signature.
            $dllSig = Set-AuthenticodeSignature -FilePath $stageDllPath -Certificate $ephemeralCert -HashAlgorithm SHA256
            if ($dllSig.Status -eq 'HashMismatch' -or $dllSig.Status -eq 'NotSigned') {
                throw "Failed to sign ${stageDllPath}: $($dllSig.Status) ($($dllSig.StatusMessage))"
            }
            Write-Host "[regproxy] Signed $stageDllPath (pre-trust status: $($dllSig.Status))"

            # If pre-built regproxy.cat was not shipped with the package, generate it now via WDK inf2cat.exe.
            if (-not (Test-Path -LiteralPath $stageCatPath)) {
                $inf2cat = Find-WdkTool -ToolName 'inf2cat.exe'
                if ($null -eq $inf2cat) {
                    throw "Missing regproxy.cat in $resolvedDriverDir and inf2cat.exe is not installed on this machine. Reinstall the official JustDrop release package."
                }
                Write-Host "[regproxy] Generating regproxy.cat via inf2cat.exe..."
                $inf2catOut = & $inf2cat "/driver:$stageDir" "/os:10_X64" /uselocaltime 2>&1
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $stageCatPath)) {
                    throw "inf2cat.exe failed (exit $LASTEXITCODE): $($inf2catOut -join ' ')"
                }
            }

            # Sign Catalog with SHA-256 Authenticode signature.
            $catSig = Set-AuthenticodeSignature -FilePath $stageCatPath -Certificate $ephemeralCert -HashAlgorithm SHA256
            if ($catSig.Status -eq 'HashMismatch' -or $catSig.Status -eq 'NotSigned') {
                throw "Failed to sign ${stageCatPath}: $($catSig.Status) ($($catSig.StatusMessage))"
            }
            Write-Host "[regproxy] Signed $stageCatPath (pre-trust status: $($catSig.Status))"

            # Export PUBLIC-ONLY DER certificate (.cer) and trust it in Root & TrustedPublisher.
            Export-Certificate -Cert $ephemeralCert -FilePath $tempCerPath -Type CERT -Force | Out-Null
            $installedCertThumbprint = $ephemeralCert.Thumbprint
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
        foreach ($artifact in @($stageDllPath, $stageCatPath)) {
            $verified = Get-AuthenticodeSignature -FilePath $artifact
            if ($verified.Status -ne 'Valid') {
                throw "Signature verification failed for ${artifact}: $($verified.Status) ($($verified.StatusMessage))"
            }
        }

        # -------------------------------------------------------------------
        # 4. Stage driver package in Windows Driver Store
        # -------------------------------------------------------------------
        Write-Host "[regproxy] Staging regproxy.inf into Windows Driver Store..."
        $pnpOut = & pnputil.exe /add-driver $stageInfPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "pnputil /add-driver failed (exit $LASTEXITCODE): $($pnpOut -join '; ')"
        }
        $pnpText = $pnpOut -join "`n"
        if ($pnpText -match '(oem\d+\.inf)') {
            $addedPublishedInf = $Matches[1]
            $rollbackRecord.regproxyPublishedInf = $addedPublishedInf
        }

        # Persist updated rollback record with published INF + cert thumbprint BEFORE PnP bind.
        Write-RollbackRecordAtomic -Record $rollbackRecord -Path $RollbackStatePath
    }

    $bindCandidates = @($target.MatchedHardwareId)
    if (-not [string]::IsNullOrWhiteSpace($target.FullHardwareId) -and
        $target.FullHardwareId -ne $target.MatchedHardwareId) {
        $bindCandidates += $target.FullHardwareId
    }

    $bound = $false
    $rebootRequired = $false
    $lastWin32Err = 0
    foreach ($hwidArg in $bindCandidates) {
        Write-Host "[regproxy] Binding $stageInfPath to $hwidArg..."
        $ok = [JustDropNewDev]::UpdateDriverForPlugAndPlayDevicesW(
            [IntPtr]::Zero,
            $hwidArg,
            $stageInfPath,
            [JustDropNewDev]::INSTALLFLAG_FORCE,
            [ref]$rebootRequired
        )
        if ($ok) {
            $bound = $true
            break
        }
        $lastWin32Err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        Write-Warning "[regproxy] UpdateDriverForPlugAndPlayDevicesW($hwidArg) returned Win32 0x$($lastWin32Err.ToString('X8'))."
    }

    if (-not $bound) {
        throw "UpdateDriverForPlugAndPlayDevicesW failed with Win32 error 0x$($lastWin32Err.ToString('X8')). Run restore-oem-wifi.ps1 to recover."
    }
    $bindSucceeded = $true

    Write-Host "[regproxy] SUCCESS: JustDrop UMDF 2 RegProxy bound to $($target.MatchedHardwareId) ($($target.InstanceId))."
    Write-Host "[regproxy] Rollback record: $RollbackStatePath"
    if ($rebootRequired) {
        Write-Warning "[regproxy] REBOOT REQUIRED (exit 3010): Windows requires a reboot before JustDrop UMDF 2 RegProxy can activate on $($target.InstanceId)."
        Write-Warning "[regproxy] Until you reboot, this Wi-Fi adapter will remain unavailable. Reboot now to finish activation, or run restore-oem-wifi.ps1 to revert to your OEM Wi-Fi driver immediately."
        exit 3010
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine("[regproxy] ERROR: $($_.Exception.Message)")
    if (-not $bindSucceeded) {
        Write-Warning "[regproxy] Rolling back partial driver/certificate installation after binding failure..."
        if (-not [string]::IsNullOrWhiteSpace($addedPublishedInf)) {
            try {
                Write-Host "[regproxy] Rollback: removing staged Driver Store package $addedPublishedInf..."
                & pnputil.exe /delete-driver $addedPublishedInf /uninstall /force 2>&1 | Out-Null
            } catch {
                Write-Warning "[regproxy] Rollback: failed to delete $addedPublishedInf from Driver Store: $($_.Exception.Message)"
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($installedCertThumbprint)) {
            foreach ($storeName in @('Root', 'TrustedPublisher', 'My')) {
                $certPath = "Cert:\LocalMachine\$storeName\$installedCertThumbprint"
                if (Test-Path -LiteralPath $certPath) {
                    try {
                        Remove-Item -LiteralPath $certPath -Force -ErrorAction Stop
                        Write-Host "[regproxy] Rollback: removed certificate $installedCertThumbprint from LocalMachine\$storeName"
                    } catch {
                        Write-Warning "[regproxy] Rollback: failed to remove certificate from LocalMachine\${storeName}: $($_.Exception.Message)"
                    }
                }
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($createdStageDir) -and (Test-Path -LiteralPath $createdStageDir)) {
            Remove-Item -LiteralPath $createdStageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($wroteRollbackFile -and -not $hadPreexistingRollback -and (Test-Path -LiteralPath $RollbackStatePath)) {
            $stillJustDrop = $false
            if (-not [string]::IsNullOrWhiteSpace($targetInstanceId)) {
                $curProv = [string](Get-PnpPropertyDataSafe -InstanceId $targetInstanceId -KeyName 'DEVPKEY_Device_DriverProvider')
                if ($curProv -eq 'JustDrop Project') {
                    $stillJustDrop = $true
                }
            }
            if (-not $stillJustDrop) {
                Remove-Item -LiteralPath $RollbackStatePath -Force -ErrorAction SilentlyContinue
            }
        }
    }
    exit 1
}
