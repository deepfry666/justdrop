<#
.SYNOPSIS
    Registers the JustDrop File Explorer context menu (Windows 11 Sparse MSIX with automatic
    per-user HKCU classic ExplorerCommandHandler fallback).

.DESCRIPTION
    Binds the JustDrop.ShellExt sparse package identity to an unpackaged installation directory
    containing JustDrop.App.exe and JustDrop.ShellExt.dll via Add-AppxPackage -ExternalLocation.

    Registration strategy (zero UAC required):
    1. Signed MSIX mode (recommended for Windows 11 end-user installers): pass -MsixPath to a
       signed JustDrop.ShellExt.msix built from AppxManifest.xml.
    2. Developer loose-manifest mode on Windows 11: omit -MsixPath to register AppxManifest.xml
       directly when Windows Developer Mode is enabled.
    3. Automatic classic HKCU fallback (Windows 10, Windows 11 without Developer Mode for unsigned
       builds, or if Sparse MSIX registration fails): writes per-user HKCU\Software\Classes keys
       pointing directly to the resolved JustDrop.ShellExt.dll under -ExternalLocation (never
       hardcoding C:\Program Files\JustDrop).

.PARAMETER ExternalLocation
    Absolute directory containing JustDrop.App.exe and JustDrop.ShellExt.dll.
    Defaults to the parent directory of this script if not specified.

.PARAMETER MsixPath
    Optional path to a signed JustDrop.ShellExt.msix sparse package.

.PARAMETER ManifestPath
    Path to AppxManifest.xml used in loose-manifest developer registration mode.

.PARAMETER DisableClassicFallback
    When set, fail with an error instead of automatically falling back to the classic per-user
    HKCU ExplorerCommandHandler registry registration.

.EXAMPLE
    .\register-sparse-package.ps1 -ExternalLocation "D:\Apps\JustDrop" -MsixPath "D:\Apps\JustDrop\JustDrop.ShellExt.msix"

.EXAMPLE
    .\register-sparse-package.ps1 -ExternalLocation "C:\dev\justdrop\dist"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ExternalLocation = "",

    [Parameter(Mandatory = $false)]
    [string]$MsixPath = "",

    [Parameter(Mandatory = $false)]
    [string]$ManifestPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "AppxManifest.xml"),

    [Parameter(Mandatory = $false)]
    [switch]$DisableClassicFallback
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$PackageName = "JustDrop.ShellExt"
$ShellExtClsid = "{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}"
$ClassicClsidSubKey = "Software\Classes\CLSID\$ShellExtClsid"
$ClassicInprocSubKey = "$ClassicClsidSubKey\InprocServer32"
$ClassicVerbSubKeys = @(
    "Software\Classes\*\shell\JustDropSend",
    "Software\Classes\Directory\shell\JustDropSend"
)
$ClassicCleanupVerbSubKeys = @(
    "Software\Classes\*\shell\JustDropSend",
    "Software\Classes\Directory\shell\JustDropSend",
    "Software\Classes\AllFilesystemObjects\shell\JustDropSend"
)

function Get-WindowsBuildNumber {
    try {
        $regBuild = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name "CurrentBuildNumber" -ErrorAction Stop).CurrentBuildNumber
        $parsed = 0
        if ([int]::TryParse([string]$regBuild, [ref]$parsed)) {
            return $parsed
        }
    } catch {
        # Fall back to CLR OSVersion below.
    }
    return [System.Environment]::OSVersion.Version.Build
}

function Set-HkcuRegistryValues {
    param(
        [Parameter(Mandatory = $true)]
        [string]$SubKey,

        [Parameter(Mandatory = $true)]
        [hashtable]$Values
    )

    # Use .NET RegistryKey directly so literal '*' in 'Software\Classes\*\shell\JustDropSend'
    # is never interpreted as a PowerShell wildcard.
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($SubKey)
    if ($null -eq $key) {
        throw "Failed to create HKCU\$SubKey"
    }
    try {
        foreach ($entry in $Values.GetEnumerator()) {
            $key.SetValue([string]$entry.Key, [string]$entry.Value, [Microsoft.Win32.RegistryValueKind]::String)
        }
    } finally {
        $key.Dispose()
    }
}

function Remove-ClassicContextMenuFallback {
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $targets = @($ClassicCleanupVerbSubKeys) + @($ClassicClsidSubKey)
    foreach ($subKey in $targets) {
        $existing = $hkcu.OpenSubKey($subKey, $false)
        if ($null -ne $existing) {
            $existing.Dispose()
            $hkcu.DeleteSubKeyTree($subKey, $false)
        }
    }
}

function Remove-ExistingSparsePackage {
    try {
        $Existing = Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue
        if ($Existing) {
            Write-Host "[JustDrop.ShellExt] Removing existing sparse package registration..."
            $Existing | Remove-AppxPackage
        }
    } catch {
        Write-Warning "[JustDrop.ShellExt] Could not query/remove existing sparse package: $($_.Exception.Message)"
    }
}

function Register-ClassicContextMenuFallback {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DllPath,

        [Parameter(Mandatory = $true)]
        [string]$Reason
    )

    Write-Host "[JustDrop.ShellExt] Sparse MSIX unavailable ($Reason)."
    Write-Host "[JustDrop.ShellExt] Falling back to per-user classic HKCU ExplorerCommandHandler registration (zero UAC)..."

    Set-HkcuRegistryValues -SubKey $ClassicClsidSubKey -Values @{
        "" = "JustDrop File Explorer Context Menu"
    }
    Set-HkcuRegistryValues -SubKey $ClassicInprocSubKey -Values @{
        ""               = $DllPath
        "ThreadingModel" = "Apartment"
    }
    foreach ($verbSubKey in $ClassicVerbSubKeys) {
        Set-HkcuRegistryValues -SubKey $verbSubKey -Values @{
            "ExplorerCommandHandler" = $ShellExtClsid
            "MultiSelectModel"       = "Player"
            "NeverDefault"           = ""
        }
    }

    Write-Host "[JustDrop.ShellExt] Registered classic HKCU context menu pointing to '$DllPath'."
    Write-Host "[JustDrop.ShellExt] Note: On Windows 11, classic entries appear under 'Show more options' (Shift+Right-Click) unless Developer Mode or a signed MSIX is used."
}

if ([string]::IsNullOrWhiteSpace($ExternalLocation)) {
    $ExternalLocation = Split-Path -Parent $PSScriptRoot
}

$ResolvedExternal = (Resolve-Path -LiteralPath $ExternalLocation).Path

# If cargo produced justdrop_shell_ext.dll in ExternalLocation and JustDrop.ShellExt.dll is absent,
# copy it to the canonical DLL filename declared in AppxManifest.xml.
$TargetDll = Join-Path $ResolvedExternal "JustDrop.ShellExt.dll"
$CargoDll = Join-Path $ResolvedExternal "justdrop_shell_ext.dll"
if (-not (Test-Path -LiteralPath $TargetDll) -and (Test-Path -LiteralPath $CargoDll)) {
    Copy-Item -LiteralPath $CargoDll -Destination $TargetDll -Force
    Write-Host "[JustDrop.ShellExt] Copied justdrop_shell_ext.dll -> JustDrop.ShellExt.dll"
}

if (-not (Test-Path -LiteralPath $TargetDll)) {
    throw "Missing '$TargetDll'. Build with 'cargo build --release --manifest-path ui/JustDrop.ShellExt/Cargo.toml' and stage JustDrop.ShellExt.dll into '$ResolvedExternal'."
}

$osBuild = Get-WindowsBuildNumber
if ($osBuild -lt 22000) {
    $reason = "Windows build $osBuild (< 22000; Windows 10 uses classic Explorer context menus)"
    if ($DisableClassicFallback) {
        throw "Windows 11 Sparse MSIX context menu is not supported on build $osBuild."
    }
    Register-ClassicContextMenuFallback -DllPath $TargetDll -Reason $reason
    exit 0
}

# Validate package / loose-manifest prerequisites BEFORE removing any existing registration
# so a prerequisite failure never leaves the user with a broken context menu.
$UseSignedMsix = -not [string]::IsNullOrWhiteSpace($MsixPath)
$ResolvedMsix = ""
$ResolvedManifest = ""
$canAttemptSparse = $false
$fallbackReason = ""

if ($UseSignedMsix) {
    if (Test-Path -LiteralPath $MsixPath) {
        $ResolvedMsix = (Resolve-Path -LiteralPath $MsixPath).Path
        $canAttemptSparse = $true
    } else {
        $fallbackReason = "Signed Sparse MSIX '$MsixPath' not found"
    }
} else {
    $devMode = $null
    $unlockProps = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock" -ErrorAction SilentlyContinue
    if ($null -ne $unlockProps -and $null -ne $unlockProps.PSObject.Properties["AllowDevelopmentWithoutDevLicense"]) {
        $devMode = $unlockProps.AllowDevelopmentWithoutDevLicense
    }

    if ($devMode -ne 1) {
        $fallbackReason = "Windows Developer Mode is not enabled for unsigned Sparse MSIX registration"
    } elseif (-not (Test-Path -LiteralPath $ManifestPath)) {
        $fallbackReason = "Sparse manifest '$ManifestPath' not found"
    } else {
        $ResolvedManifest = (Resolve-Path -LiteralPath $ManifestPath).Path
        $canAttemptSparse = $true
    }
}

$sparseRegistered = $false
if ($canAttemptSparse) {
    Remove-ExistingSparsePackage
    if ($UseSignedMsix) {
        try {
            Write-Host "[JustDrop.ShellExt] Registering sparse MSIX '$ResolvedMsix' with ExternalLocation '$ResolvedExternal'..."
            Add-AppxPackage -Path $ResolvedMsix -ExternalLocation $ResolvedExternal -ErrorAction Stop
            $sparseRegistered = $true
        } catch {
            $fallbackReason = "Signed Sparse MSIX registration failed: $($_.Exception.Message)"
        }
    } else {
        try {
            Write-Host "[JustDrop.ShellExt] Registering developer sparse manifest '$ResolvedManifest' with ExternalLocation '$ResolvedExternal'..."
            Add-AppxPackage -Register $ResolvedManifest -ExternalLocation $ResolvedExternal -ErrorAction Stop
            $sparseRegistered = $true
        } catch {
            $fallbackReason = "Developer Sparse MSIX registration failed: $($_.Exception.Message)"
        }
    }
}

if ($sparseRegistered) {
    # Clean up any prior classic HKCU fallback keys to avoid duplicate menu items.
    Remove-ClassicContextMenuFallback
    $Installed = Get-AppxPackage -Name $PackageName -ErrorAction Stop
    Write-Host "[JustDrop.ShellExt] Registered $($Installed.PackageFullName) successfully."
    Write-Host "[JustDrop.ShellExt] Note: If Explorer does not immediately display the JustDrop context menu, restart explorer.exe or open a new File Explorer window."
    exit 0
}

if ($DisableClassicFallback) {
    throw "$fallbackReason. Enable Windows Developer Mode (Settings -> System -> For developers), provide a signed JustDrop.ShellExt.msix (-MsixPath), or omit -DisableClassicFallback."
}

# Remove any stale prior Sparse MSIX registration only when falling back to classic HKCU.
Remove-ExistingSparsePackage
Register-ClassicContextMenuFallback -DllPath $TargetDll -Reason $fallbackReason
exit 0
