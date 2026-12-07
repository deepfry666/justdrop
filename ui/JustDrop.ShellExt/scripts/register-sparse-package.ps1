<#
.SYNOPSIS
    Registers the JustDrop Windows 11 Sparse MSIX package for top-level File Explorer context menus.

.DESCRIPTION
    Binds the JustDrop.ShellExt sparse package identity to an unpackaged installation directory
    containing JustDrop.App.exe and JustDrop.ShellExt.dll via Add-AppxPackage -ExternalLocation.

    Supports two modes:
    1. Signed MSIX mode (recommended for end-user installers): pass -MsixPath to a signed
       JustDrop.ShellExt.msix built from AppxManifest.xml.
    2. Developer loose-manifest mode: omit -MsixPath to register AppxManifest.xml directly
       (requires Windows Developer Mode enabled).

.PARAMETER ExternalLocation
    Absolute directory containing JustDrop.App.exe and JustDrop.ShellExt.dll.
    Defaults to the parent directory of this script if not specified.

.PARAMETER MsixPath
    Optional path to a signed JustDrop.ShellExt.msix sparse package.

.PARAMETER ManifestPath
    Path to AppxManifest.xml used in loose-manifest developer registration mode.

.EXAMPLE
    .\register-sparse-package.ps1 -ExternalLocation "C:\Program Files\JustDrop" -MsixPath "C:\Program Files\JustDrop\JustDrop.ShellExt.msix"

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
    [string]$ManifestPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "AppxManifest.xml")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$PackageName = "JustDrop.ShellExt"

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

# Validate package / loose-manifest prerequisites BEFORE removing any existing registration
# so a prerequisite failure never leaves the user with a broken context menu.
$UseSignedMsix = -not [string]::IsNullOrWhiteSpace($MsixPath)
$ResolvedMsix = ""
$ResolvedManifest = ""

if ($UseSignedMsix) {
    $ResolvedMsix = (Resolve-Path -LiteralPath $MsixPath).Path
} else {
    $ResolvedManifest = (Resolve-Path -LiteralPath $ManifestPath).Path
    $devMode = $null
    $unlockProps = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock" -ErrorAction SilentlyContinue
    if ($null -ne $unlockProps -and $null -ne $unlockProps.PSObject.Properties["AllowDevelopmentWithoutDevLicense"]) {
        $devMode = $unlockProps.AllowDevelopmentWithoutDevLicense
    }
    if ($devMode -ne 1) {
        throw "Unsigned loose-manifest registration requires Windows Developer Mode (Settings -> System -> For developers), or a signed JustDrop.ShellExt.msix package (-MsixPath). See docs/TROUBLESHOOTING.md."
    }
}

# Remove any prior registration cleanly before registering the new version.
$Existing = Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue
if ($Existing) {
    Write-Host "[JustDrop.ShellExt] Removing existing sparse package registration..."
    $Existing | Remove-AppxPackage
}

if ($UseSignedMsix) {
    Write-Host "[JustDrop.ShellExt] Registering sparse MSIX '$ResolvedMsix' with ExternalLocation '$ResolvedExternal'..."
    Add-AppxPackage -Path $ResolvedMsix -ExternalLocation $ResolvedExternal -ErrorAction Stop
} else {
    Write-Host "[JustDrop.ShellExt] Registering developer sparse manifest '$ResolvedManifest' with ExternalLocation '$ResolvedExternal'..."
    Add-AppxPackage -Register $ResolvedManifest -ExternalLocation $ResolvedExternal -ErrorAction Stop
}

$Installed = Get-AppxPackage -Name $PackageName -ErrorAction Stop
Write-Host "[JustDrop.ShellExt] Registered $($Installed.PackageFullName) successfully."
Write-Host "[JustDrop.ShellExt] Note: If Explorer does not immediately display '使用 JustDrop 发送' / 'Send with JustDrop', restart explorer.exe or open a new File Explorer window."
