<#
.SYNOPSIS
    Unregisters the JustDrop File Explorer context menu cleanly (both Windows 11 Sparse MSIX
    and per-user HKCU classic ExplorerCommandHandler fallback keys).

.DESCRIPTION
    Removes all installed JustDrop.ShellExt sparse package registrations via Remove-AppxPackage
    and deletes any per-user HKCU\Software\Classes classic fallback keys written by
    register-sparse-package.ps1 or win10-fallback.reg, leaving zero residue after uninstallation.

.EXAMPLE
    .\unregister-sparse-package.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$PackageName = "JustDrop.ShellExt"
$ShellExtClsid = "{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}"
$ClassicFallbackSubKeys = @(
    "Software\Classes\*\shell\JustDropSend",
    "Software\Classes\Directory\shell\JustDropSend",
    "Software\Classes\AllFilesystemObjects\shell\JustDropSend",
    "Software\Classes\CLSID\$ShellExtClsid"
)

$removedSparse = $false
$removedClassic = $false

$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

$Installed = @()
try {
    $Installed = if ($IsAdmin) {
        @(Get-AppxPackage -AllUsers -Name $PackageName -ErrorAction SilentlyContinue)
    } else {
        @(Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue)
    }
    if ($Installed.Count -eq 0 -and $IsAdmin) {
        $Installed = @(Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue)
    }
} catch {
    Write-Warning "[JustDrop.ShellExt] Could not query AppX packages: $($_.Exception.Message)"
}

foreach ($Pkg in $Installed) {
    Write-Host "[JustDrop.ShellExt] Removing sparse package $($Pkg.PackageFullName)..."
    if ($IsAdmin) {
        try {
            Remove-AppxPackage -AllUsers -Package $Pkg.PackageFullName -ErrorAction Stop
            $removedSparse = $true
        } catch {
            try {
                Remove-AppxPackage -Package $Pkg.PackageFullName -ErrorAction Stop
                $removedSparse = $true
            } catch {
                Write-Warning "[JustDrop.ShellExt] Failed to remove sparse package $($Pkg.PackageFullName): $($_.Exception.Message)"
            }
        }
    } else {
        Remove-AppxPackage -Package $Pkg.PackageFullName
        $removedSparse = $true
    }
}

# Always clean up per-user HKCU classic ExplorerCommandHandler fallback keys as well.
# Use .NET RegistryKey directly so literal '*' in 'Software\Classes\*\shell\JustDropSend'
# is never interpreted as a PowerShell wildcard.
$hkcu = [Microsoft.Win32.Registry]::CurrentUser
foreach ($subKey in $ClassicFallbackSubKeys) {
    $existing = $hkcu.OpenSubKey($subKey, $false)
    if ($null -ne $existing) {
        $existing.Dispose()
        Write-Host "[JustDrop.ShellExt] Removing HKCU\$subKey..."
        $hkcu.DeleteSubKeyTree($subKey, $false)
        $removedClassic = $true
    }
}

if (-not $removedSparse -and -not $removedClassic) {
    Write-Host "[JustDrop.ShellExt] No sparse package or classic HKCU fallback registration found; nothing to remove."
} elseif ($removedSparse -and $removedClassic) {
    Write-Host "[JustDrop.ShellExt] Sparse package and classic HKCU fallback keys unregistered cleanly."
} elseif ($removedSparse) {
    Write-Host "[JustDrop.ShellExt] Sparse package unregistered cleanly."
} else {
    Write-Host "[JustDrop.ShellExt] Classic HKCU fallback context menu keys unregistered cleanly."
}
