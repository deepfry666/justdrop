<#
.SYNOPSIS
    Downloads and cryptographically verifies upstream Realtek USB & PCIe firmware
    (`rtw89/rtw8852c_fw-1.bin`, `rtw89/rtw8852b_fw-1.bin`, `rtw89/rtw8922a_fw-4.bin`,
    `rtw88/rtw8822b_fw.bin`, `rtlwifi/rtl8821aefw_29.bin`) and its
    redistributable license notice (`LICENCE.rtlwifi_firmware.txt`) from
    official linux-firmware sources at build/packaging time without ever
    committing binary firmware blobs to git.

.DESCRIPTION
    1. Downloads all supported Realtek USB & PCIe firmware blobs and
       `LICENSES/LICENCE.rtlwifi-firmware.txt` from `git.kernel.org` with
       automatic fallback to the official
       `gitlab.com/kernel-firmware/linux-firmware` mirror.
    2. Verifies exact pinned SHA-256 digests BEFORE staging:
       - `rtw89/rtw8852c_fw-1.bin` (RTL8852CE PCIe):
         95e4226f7a4c2a506a5ea2bb8b6247842dd12fc312639750881c5bfdec7bbec5
       - `rtw89/rtw8852b_fw-1.bin` (RTL8852BE PCIe):
         5b68415e3bfe72715d63a70703d4471b04b5475b8ff69cfdc8cdf48233cd5d3a
       - `rtw89/rtw8922a_fw-4.bin` (RTL8922AE PCIe / RTL8912AU USB):
         d11927f593c82879bd0437435475d7915a60932374747984b3dc906a23009dea
       - `rtw88/rtw8822b_fw.bin` (RTL8812BU / RTL8822BU USB):
         a72da690597bfa99d8eb6fc2ab090d18d8ad92ac2befd35db1c9e3662d8d8418
       - `rtlwifi/rtl8821aefw_29.bin` (RTL8821AE PCIe):
         11e7ea00504fa2fa6f5216bb59403c4f2f20eec5b676c0add0695db3b0c4a335
       - `LICENCE.rtlwifi_firmware.txt`:
         a61351665b4f264f6c631364f85b907d8f8f41f8b369533ef4021765f9f3b62e
    3. Stages verified artifacts to:
       - `<OutputDir>\rtw89\rtw8852c_fw-1.bin`
       - `<OutputDir>\rtw89\rtw8852b_fw-1.bin`
       - `<OutputDir>\rtw89\rtw8922a_fw-4.bin`
       - `<OutputDir>\rtw88\rtw8822b_fw.bin`
       - `<OutputDir>\rtlwifi\rtl8821aefw_29.bin`
       - `<OutputDir>\LICENCE.rtlwifi_firmware.txt`
       and optionally copies `LICENCE.rtlwifi_firmware.txt` into `-LicenseDir`.

.PARAMETER OutputDir
    Destination directory for verified firmware files (default: dist\stage\firmware).
    Must be a build/staging output path ignored by git.

.PARAMETER LicenseDir
    Optional directory where `LICENCE.rtlwifi_firmware.txt` will also be copied.

.PARAMETER VerifyOnly
    Verify existing firmware files in `-OutputDir` without downloading.

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
    Realtek firmware blob is redistributed verbatim alongside upstream
    LICENCE.rtlwifi_firmware.txt from linux-firmware.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\stage\firmware'),

    [Parameter(Mandatory = $false)]
    [string]$LicenseDir = '',

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

# Pinned official upstream linux-firmware SHA-256 digests (never weaken or remove).
$Artifacts = @(
    [PSCustomObject]@{
        Label          = 'rtw89/rtw8852c_fw-1.bin'
        RelDest        = 'rtw89\rtw8852c_fw-1.bin'
        ExpectedSha256 = '95e4226f7a4c2a506a5ea2bb8b6247842dd12fc312639750881c5bfdec7bbec5'
        Urls           = @(
            'https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw89/rtw8852c_fw-1.bin',
            'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/rtw89/rtw8852c_fw-1.bin'
        )
        WriteShaFile   = $true
        IsLicense      = $false
    },
    [PSCustomObject]@{
        Label          = 'rtw89/rtw8852b_fw-1.bin'
        RelDest        = 'rtw89\rtw8852b_fw-1.bin'
        ExpectedSha256 = '5b68415e3bfe72715d63a70703d4471b04b5475b8ff69cfdc8cdf48233cd5d3a'
        Urls           = @(
            'https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw89/rtw8852b_fw-1.bin',
            'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/rtw89/rtw8852b_fw-1.bin'
        )
        WriteShaFile   = $true
        IsLicense      = $false
    },
    [PSCustomObject]@{
        Label          = 'rtw89/rtw8922a_fw-4.bin'
        RelDest        = 'rtw89\rtw8922a_fw-4.bin'
        ExpectedSha256 = 'd11927f593c82879bd0437435475d7915a60932374747984b3dc906a23009dea'
        Urls           = @(
            'https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw89/rtw8922a_fw-4.bin',
            'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/rtw89/rtw8922a_fw-4.bin'
        )
        WriteShaFile   = $true
        IsLicense      = $false
    },
    [PSCustomObject]@{
        Label          = 'rtw88/rtw8822b_fw.bin'
        RelDest        = 'rtw88\rtw8822b_fw.bin'
        ExpectedSha256 = 'a72da690597bfa99d8eb6fc2ab090d18d8ad92ac2befd35db1c9e3662d8d8418'
        Urls           = @(
            'https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtw88/rtw8822b_fw.bin',
            'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/rtw88/rtw8822b_fw.bin'
        )
        WriteShaFile   = $true
        IsLicense      = $false
    },
    [PSCustomObject]@{
        Label          = 'rtlwifi/rtl8821aefw_29.bin'
        RelDest        = 'rtlwifi\rtl8821aefw_29.bin'
        ExpectedSha256 = '11e7ea00504fa2fa6f5216bb59403c4f2f20eec5b676c0add0695db3b0c4a335'
        Urls           = @(
            'https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/rtlwifi/rtl8821aefw_29.bin',
            'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/rtlwifi/rtl8821aefw_29.bin'
        )
        WriteShaFile   = $true
        IsLicense      = $false
    },
    [PSCustomObject]@{
        Label          = 'LICENCE.rtlwifi_firmware.txt'
        RelDest        = 'LICENCE.rtlwifi_firmware.txt'
        ExpectedSha256 = 'a61351665b4f264f6c631364f85b907d8f8f41f8b369533ef4021765f9f3b62e'
        Urls           = @(
            'https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/LICENSES/LICENCE.rtlwifi-firmware.txt',
            'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/LICENSES/LICENCE.rtlwifi-firmware.txt',
            'https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/LICENSES/LICENCE.rtlwifi_firmware.txt',
            'https://gitlab.com/kernel-firmware/linux-firmware/-/raw/main/LICENSES/LICENCE.rtlwifi_firmware.txt'
        )
        WriteShaFile   = $false
        IsLicense      = $true
    }
)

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
        throw "[verify-firmware] Missing $Label at '$Path'."
    }

    $actual   = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = $ExpectedSha256.ToLowerInvariant()

    if ($actual -ne $expected) {
        throw "[verify-firmware] SHA-256 MISMATCH for $Label!`n  Expected: $expected`n  Actual:   $actual`n  Path:     $Path"
    }

    Write-Host "[verify-firmware] SHA-256 verified ($Label): $actual"
    return $actual
}

function Download-WithFallback {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Urls,

        [Parameter(Mandatory = $true)]
        [string]$Destination,

        [Parameter(Mandatory = $true)]
        [string]$ExpectedSha256,

        [Parameter(Mandatory = $true)]
        [string]$Label
    )

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $errors = New-Object System.Collections.Generic.List[string]

    foreach ($url in $Urls) {
        Write-Host "[verify-firmware] Fetching $Label from $url ..."
        try {
            if (Test-Path -LiteralPath $Destination) {
                Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
            }
            $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
            if ($null -ne $curl) {
                & $curl.Source -fsSL --retry 3 --retry-delay 3 --max-time 60 -o $Destination $url
                if ($LASTEXITCODE -ne 0) {
                    throw "curl.exe exited with code $LASTEXITCODE"
                }
            } else {
                Invoke-WebRequest -Uri $url -OutFile $Destination -UseBasicParsing -TimeoutSec 60
            }
            $hash = Assert-FileSha256 -Path $Destination -ExpectedSha256 $ExpectedSha256 -Label $Label
            return $hash
        } catch {
            $msg = "$url -> $($_.Exception.Message)"
            $errors.Add($msg)
            Write-Warning "[verify-firmware] Mirror attempt failed: $msg"
        }
    }

    throw "[verify-firmware] Failed to download & verify $Label from all mirrors:`n  - $($errors -join "`n  - ")"
}

if ($VerifyOnly) {
    foreach ($art in $Artifacts) {
        $destPath = Join-Path $OutputDir $art.RelDest
        Assert-FileSha256 -Path $destPath -ExpectedSha256 $art.ExpectedSha256 -Label $art.Label | Out-Null
    }
    Write-Host "[verify-firmware] Existing firmware bundle in '$OutputDir' verified successfully."
    exit 0
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$tempWorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("justdrop-fw-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempWorkDir -Force | Out-Null

try {
    foreach ($art in $Artifacts) {
        $destPath = Join-Path $OutputDir $art.RelDest
        $destParent = Split-Path -Parent $destPath
        if (-not (Test-Path -LiteralPath $destParent)) {
            New-Item -ItemType Directory -Path $destParent -Force | Out-Null
        }

        $tmpFile = Join-Path $tempWorkDir ([System.IO.Path]::GetFileName($art.RelDest))
        $verifiedHash = Download-WithFallback `
            -Urls $art.Urls `
            -Destination $tmpFile `
            -ExpectedSha256 $art.ExpectedSha256 `
            -Label $art.Label

        Copy-Item -LiteralPath $tmpFile -Destination $destPath -Force
        if ($art.WriteShaFile) {
            Set-Content -LiteralPath "$destPath.sha256" -Value "$verifiedHash  $([System.IO.Path]::GetFileName($art.RelDest))" -Encoding Ascii
        }
        if ($art.IsLicense -and -not [string]::IsNullOrWhiteSpace($LicenseDir)) {
            if (-not (Test-Path -LiteralPath $LicenseDir)) {
                New-Item -ItemType Directory -Path $LicenseDir -Force | Out-Null
            }
            $licCopy = Join-Path $LicenseDir 'LICENCE.rtlwifi_firmware.txt'
            Copy-Item -LiteralPath $tmpFile -Destination $licCopy -Force
            Write-Host "[verify-firmware] Copied Realtek firmware license to '$licCopy'."
        }
    }

    Write-Host "[verify-firmware] Staged verified Realtek USB & PCIe firmware bundle (rtw88 + rtw89 + rtlwifi) into '$OutputDir'."
}
finally {
    if (Test-Path -LiteralPath $tempWorkDir) {
        Remove-Item -LiteralPath $tempWorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
