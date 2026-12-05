<#
.SYNOPSIS
    Unregisters the JustDrop Windows 11 Sparse MSIX package cleanly for the current user.

.DESCRIPTION
    Removes all installed JustDrop.ShellExt sparse package registrations via Remove-AppxPackage
    so Windows File Explorer context menus leave zero residue after uninstallation.

.EXAMPLE
    .\unregister-sparse-package.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$PackageName = "JustDrop.ShellExt"
$Installed = @(Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue)

if ($Installed.Count -eq 0) {
    Write-Host "[JustDrop.ShellExt] No sparse package registration found; nothing to remove."
    exit 0
}

foreach ($Pkg in $Installed) {
    Write-Host "[JustDrop.ShellExt] Removing $($Pkg.PackageFullName)..."
    Remove-AppxPackage -Package $Pkg.PackageFullName
}

Write-Host "[JustDrop.ShellExt] Sparse package unregistered cleanly."
