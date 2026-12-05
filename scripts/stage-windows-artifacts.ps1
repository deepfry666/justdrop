<#
.SYNOPSIS
    Verifies and stages the 6 Windows x64 Rust release artifacts from target\release into a destination directory.
.DESCRIPTION
    Single source of truth shared by .github/workflows/ci.yml and .github/workflows/release.yml.
    Preserves the justdrop_shell_ext.dll -> JustDrop.ShellExt.dll rename and copies
    justdrop-restore-wifi.exe verbatim with its embedded requireAdministrator UAC manifest.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$SourceDir = "target\release",

    [Parameter(Mandatory = $false)]
    [string]$DestinationDir = "dist\stage\bin"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ArtifactMap = [ordered]@{
    "justdrop.exe"              = "justdrop.exe"
    "justdrop-service.exe"      = "justdrop-service.exe"
    "justdrop-restore-wifi.exe" = "justdrop-restore-wifi.exe"
    "justdrop-radio-usb.exe"    = "justdrop-radio-usb.exe"
    "justdrop-radio-pcie.exe"   = "justdrop-radio-pcie.exe"
    "justdrop_shell_ext.dll"    = "JustDrop.ShellExt.dll"
}

New-Item -ItemType Directory -Force -Path $DestinationDir | Out-Null

foreach ($srcName in $ArtifactMap.Keys) {
    $srcPath = Join-Path $SourceDir $srcName
    if (-not (Test-Path -LiteralPath $srcPath)) {
        throw "Missing expected Windows release artifact: $srcPath"
    }
    $size = (Get-Item -LiteralPath $srcPath).Length
    $dstPath = Join-Path $DestinationDir $ArtifactMap[$srcName]
    Copy-Item -LiteralPath $srcPath -Destination $dstPath -Force
    Write-Host "Staged $srcPath ($size bytes) -> $dstPath"
}
