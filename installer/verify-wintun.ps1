<#
.SYNOPSIS
    Downloads and cryptographically verifies the official WireGuard signed wintun.dll (0.14.1, amd64)
    at build/packaging time without ever committing wintun.dll to git.

.DESCRIPTION
    1. Downloads https://www.wintun.net/builds/wintun-0.14.1.zip (or validates a local -ZipPath).
    2. Verifies the ZIP archive SHA-256 against the pinned official Wintun 0.14.1 digest:
         07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
    3. Extracts wintun/bin/amd64/wintun.dll into -OutputDir and verifies its exact SHA-256 digest:
         e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
    4. On Windows, verifies the Authenticode digital signature via Get-AuthenticodeSignature
       (unless -SkipAuthenticodeCheck is specified).
    5. Optionally copies the Wintun prebuilt license text into -LicenseDir when present.

.PARAMETER OutputDir
    Destination directory for the verified wintun.dll (default: dist/stage/bin).
    Must be a build/staging output path ignored by git.

.PARAMETER LicenseDir
    Optional directory where WINTUN-LICENSE.txt will be copied if extracted from the archive.

.PARAMETER ZipPath
    Optional path to an already-downloaded wintun-0.14.1.zip archive (offline packaging).

.PARAMETER VerifyOnly
    Verify an existing wintun.dll in -OutputDir without downloading.

.PARAMETER SkipAuthenticodeCheck
    Skip Windows Get-AuthenticodeSignature verification (useful in offline or non-Windows runs).

.LICENSE
    MIT License — Copyright (c) 2026 deepfry666 (JustDrop Contributors)
    Wintun binary is redistributed under the official Wintun Prebuilt License (WireGuard LLC).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\stage\bin'),

    [Parameter(Mandatory = $false)]
    [string]$LicenseDir = '',

    [Parameter(Mandatory = $false)]
    [string]$ZipPath = '',

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly,

    [Parameter(Mandatory = $false)]
    [switch]$SkipAuthenticodeCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pinned official WireGuard Wintun 0.14.1 constants (never weaken or remove these hashes).
$WintunVersion          = '0.14.1'
$WintunDownloadUrl      = "https://www.wintun.net/builds/wintun-$WintunVersion.zip"
$ExpectedZipSha256      = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$ExpectedAmd64DllSha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$ArchiveDllEntry        = 'wintun/bin/amd64/wintun.dll'

function Assert-FileSha256 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedSha256,

        [Parameter(Mandatory = $true)]
        [string]$Label
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "[verify-wintun] Missing $Label at '$Path'."
    }

    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = $ExpectedSha256.ToLowerInvariant()

    if ($actual -ne $expected) {
        throw "[verify-wintun] SHA-256 MISMATCH for $Label!`n  Expected: $expected`n  Actual:   $actual`n  Path:     $Path"
    }

    Write-Host "[verify-wintun] SHA-256 verified ($Label): $actual"
    return $actual
}

function Assert-WindowsAuthenticode {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DllPath
    )

    if ($SkipAuthenticodeCheck) {
        Write-Host "[verify-wintun] Skipping Authenticode signature check (-SkipAuthenticodeCheck)."
        return
    }

    if ($env:OS -ne 'Windows_NT') {
        Write-Host "[verify-wintun] Non-Windows host detected; skipping Windows Authenticode check."
        return
    }

    $sig = Get-AuthenticodeSignature -FilePath $DllPath
    if ($sig.Status -ne 'Valid') {
        throw "[verify-wintun] Authenticode verification FAILED for '$DllPath': $($sig.Status) ($($sig.StatusMessage))"
    }

    $subject = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
    Write-Host "[verify-wintun] Authenticode signature Valid: $subject"
}

$targetDllPath = Join-Path $OutputDir 'wintun.dll'

if ($VerifyOnly) {
    Assert-FileSha256 -Path $targetDllPath -ExpectedSha256 $ExpectedAmd64DllSha256 -Label 'wintun.dll (amd64 0.14.1)' | Out-Null
    Assert-WindowsAuthenticode -DllPath $targetDllPath
    Write-Host "[verify-wintun] Existing wintun.dll verified successfully."
    exit 0
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$tempWorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("justdrop-wintun-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempWorkDir -Force | Out-Null

try {
    $archivePath = $ZipPath
    if ([string]::IsNullOrWhiteSpace($archivePath)) {
        $archivePath = Join-Path $tempWorkDir "wintun-$WintunVersion.zip"
        Write-Host "[verify-wintun] Downloading official Wintun $WintunVersion from $WintunDownloadUrl ..."
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $WintunDownloadUrl -OutFile $archivePath -UseBasicParsing
    } else {
        $archivePath = (Resolve-Path -LiteralPath $archivePath).Path
        Write-Host "[verify-wintun] Using local archive: $archivePath"
    }

    # 1. Verify official ZIP checksum BEFORE extraction
    Assert-FileSha256 -Path $archivePath -ExpectedSha256 $ExpectedZipSha256 -Label "wintun-$WintunVersion.zip" | Out-Null

    # 2. Extract archive into isolated temp directory
    $extractDir = Join-Path $tempWorkDir 'extracted'
    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

    $extractedDll = Join-Path $extractDir ($ArchiveDllEntry -replace '/', [IO.Path]::DirectorySeparatorChar)
    if (-not (Test-Path -LiteralPath $extractedDll)) {
        throw "[verify-wintun] Expected entry '$ArchiveDllEntry' not found inside wintun-$WintunVersion.zip."
    }

    # 3. Verify extracted amd64 wintun.dll SHA-256 & Authenticode BEFORE copying to staging
    $dllHash = Assert-FileSha256 -Path $extractedDll -ExpectedSha256 $ExpectedAmd64DllSha256 -Label 'wintun.dll (amd64 0.14.1)'
    Assert-WindowsAuthenticode -DllPath $extractedDll

    Copy-Item -LiteralPath $extractedDll -Destination $targetDllPath -Force
    Set-Content -LiteralPath (Join-Path $OutputDir 'wintun.dll.sha256') -Value "$dllHash  wintun.dll" -Encoding Ascii

    # 4. Copy Wintun license / README if requested
    if (-not [string]::IsNullOrWhiteSpace($LicenseDir)) {
        if (-not (Test-Path -LiteralPath $LicenseDir)) {
            New-Item -ItemType Directory -Path $LicenseDir -Force | Out-Null
        }
        $licenseCandidates = @(
            (Join-Path $extractDir 'wintun\LICENSE.txt'),
            (Join-Path $extractDir 'wintun\README.md')
        )
        foreach ($cand in $licenseCandidates) {
            if (Test-Path -LiteralPath $cand) {
                Copy-Item -LiteralPath $cand -Destination (Join-Path $LicenseDir 'WINTUN-LICENSE.txt') -Force
                Write-Host "[verify-wintun] Copied Wintun notice to $(Join-Path $LicenseDir 'WINTUN-LICENSE.txt')"
                break
            }
        }
    }

    Write-Host "[verify-wintun] Staged verified Wintun $WintunVersion (amd64) at '$targetDllPath'."
}
finally {
    if (Test-Path -LiteralPath $tempWorkDir) {
        Remove-Item -LiteralPath $tempWorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
