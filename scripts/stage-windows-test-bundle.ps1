<#
.SYNOPSIS
    Stages a self-contained downloadable Windows x64 test bundle (default: dist\test-bundle)
    for direct hardware testing on Windows 10/11 without installing Rust or the WDK.

.DESCRIPTION
    Assembles:
      - All 6 staged Rust release binaries from -BinStageDir at bundle root
        (so justdrop-service.exe and justdrop-radio-pcie.exe automatically discover
        sibling radio daemons, driver\regproxy\, firmware\, and wintun.dll)
      - Complete self-contained WinUI 3 JustDrop.App Release win-x64 publish directory into app\
      - Built UMDF 2 regproxy driver package (DLL, CAT, INF, README, install/restore scripts)
        into driver\regproxy\
      - Firmware verification helper installer\verify-firmware.ps1 (and optional verify-wintun.ps1)
        into installer\
      - Concise RTL8821AE hardware test & recovery guide README-RTL8821AE-TEST.txt

.LICENSE
    MIT License - Copyright (c) 2026 deepfry666 (JustDrop Contributors)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinStageDir = "dist\stage\bin",

    [Parameter(Mandatory = $false)]
    [Alias("WinUiBuildDir")]
    [string]$WinUiPublishDir = "dist\ci-app-publish",

    [Parameter(Mandatory = $false)]
    [string]$DriverStageDir = "dist\stage\driver\regproxy",

    [Parameter(Mandatory = $false)]
    [string]$InstallerDir = "installer",

    [Parameter(Mandatory = $false)]
    [string]$DestinationDir = "dist\test-bundle"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RequiredRustBinaries = @(
    "justdrop.exe",
    "justdrop-service.exe",
    "justdrop-restore-wifi.exe",
    "justdrop-radio-usb.exe",
    "justdrop-radio-pcie.exe",
    "JustDrop.ShellExt.dll"
)

$RequiredWinUiRelPaths = @(
    "JustDrop.App.exe",
    "JustDrop.App.dll",
    "coreclr.dll",
    "Microsoft.WindowsAppRuntime.dll",
    "resources.pri",
    "Strings\zh-CN\Resources.resw",
    "Strings\en-US\Resources.resw"
)

$RequiredDriverRelPaths = @(
    "justdrop_regproxy.dll",
    "regproxy.cat",
    "regproxy.inf",
    "README.md",
    "scripts\install-regproxy.ps1",
    "scripts\restore-oem-wifi.ps1"
)

# ---------------------------------------------------------------------------
# 1. Pre-flight verification of all required build outputs before staging
# ---------------------------------------------------------------------------
foreach ($bin in $RequiredRustBinaries) {
    $src = Join-Path $BinStageDir $bin
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "Missing required staged Rust binary: $src"
    }
}

if (-not (Test-Path -LiteralPath $WinUiPublishDir -PathType Container)) {
    throw "Missing self-contained WinUI 3 Release win-x64 publish directory: $WinUiPublishDir"
}
foreach ($rel in $RequiredWinUiRelPaths) {
    $src = Join-Path $WinUiPublishDir $rel
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "Missing required WinUI 3 published file: $src"
    }
}

foreach ($rel in $RequiredDriverRelPaths) {
    $src = Join-Path $DriverStageDir $rel
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "Missing required UMDF 2 regproxy package file: $src"
    }
}

$verifyFirmwareSrc = Join-Path $InstallerDir "verify-firmware.ps1"
if (-not (Test-Path -LiteralPath $verifyFirmwareSrc -PathType Leaf)) {
    throw "Missing required firmware verification script: $verifyFirmwareSrc"
}
$verifyWintunSrc = Join-Path $InstallerDir "verify-wintun.ps1"

# ---------------------------------------------------------------------------
# 2. Clean and recreate destination test bundle directory
# ---------------------------------------------------------------------------
if (Test-Path -LiteralPath $DestinationDir) {
    Remove-Item -LiteralPath $DestinationDir -Recurse -Force
}

$appDest       = Join-Path $DestinationDir "app"
$driverDest    = Join-Path $DestinationDir "driver\regproxy"
$driverScrDest = Join-Path $driverDest "scripts"
$installerDest = Join-Path $DestinationDir "installer"

New-Item -ItemType Directory -Force -Path $DestinationDir, $appDest, $driverDest, $driverScrDest, $installerDest | Out-Null

# ---------------------------------------------------------------------------
# 3. Copy staged Rust binaries, WinUI 3 build output, driver package & scripts
# ---------------------------------------------------------------------------
foreach ($bin in $RequiredRustBinaries) {
    $src = Join-Path $BinStageDir $bin
    $dst = Join-Path $DestinationDir $bin
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Get-ChildItem -LiteralPath $WinUiPublishDir -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $appDest -Recurse -Force
}

foreach ($rel in $RequiredDriverRelPaths) {
    $src = Join-Path $DriverStageDir $rel
    $dst = Join-Path $driverDest $rel
    $dstParent = Split-Path -Parent $dst
    if (-not (Test-Path -LiteralPath $dstParent)) {
        New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Copy-Item -LiteralPath $verifyFirmwareSrc -Destination (Join-Path $installerDest "verify-firmware.ps1") -Force
if (Test-Path -LiteralPath $verifyWintunSrc -PathType Leaf) {
    Copy-Item -LiteralPath $verifyWintunSrc -Destination (Join-Path $installerDest "verify-wintun.ps1") -Force
}

# ---------------------------------------------------------------------------
# 4. Generate README-RTL8821AE-TEST.txt (UTF-8 without BOM, Windows CRLF)
# ---------------------------------------------------------------------------
$readmeText = @'
JustDrop Windows x64 Test Bundle — Realtek RTL8821AE (Tier 3 Experimental) Guide
================================================================================

This self-contained test bundle can be run directly on Windows 10/11 (x64)
without installing Rust, Visual Studio, or the Windows Driver Kit (WDK).

Bundle Layout
-------------
  .\justdrop.exe                 Headless CLI (diag, radio-probe, loopback-test, ...)
  .\justdrop-service.exe         Background AirDrop service (Named Pipe + watchdog)
  .\justdrop-restore-wifi.exe    Standalone UAC-elevated emergency Wi-Fi restorer
  .\justdrop-radio-usb.exe       Tier 1 USB radio daemon (RTL8812BU / RTL8912AU)
  .\justdrop-radio-pcie.exe      Tier 2/3 PCIe radio daemon (RTL8852CE / RTL8821AE)
  .\JustDrop.ShellExt.dll        Windows 11 File Explorer context menu extension
  .\app\JustDrop.App.exe         WinUI 3 desktop client (self-contained win-x64 publish)
  .\driver\regproxy\             WDK-built UMDF 2 regproxy driver (DLL, CAT, INF)
                                 and install-regproxy.ps1 / restore-oem-wifi.ps1
  .\installer\verify-firmware.ps1  SHA-256 verified Realtek firmware downloader
  .\installer\verify-wintun.ps1    SHA-256 verified WireGuard wintun.dll downloader

1. Fetch & Verify Realtek Firmware (WHILE INTERNET / WI-FI IS STILL CONNECTED)
------------------------------------------------------------------------------
Open PowerShell in this extracted folder (if Windows reports that running
scripts is disabled, first run `Set-ExecutionPolicy -Scope Process Bypass`)
and run:

  .\installer\verify-firmware.ps1 -OutputDir .\firmware

This downloads and SHA-256 verifies:
  - .\firmware\rtlwifi\rtl8821aefw_29.bin  (Realtek RTL8821AE)
  - .\firmware\rtw89\rtw8852c_fw-1.bin     (Realtek RTL8852CE)
  - .\firmware\rtw89\rtw8852b_fw-1.bin     (Realtek RTL8852BE)
  - .\firmware\rtw89\rtw8922a_fw-4.bin     (Realtek RTL8922AE / RTL8912AU)
  - .\firmware\rtw88\rtw8822b_fw.bin       (Realtek RTL8812BU / RTL8822BU)
  - .\firmware\LICENCE.rtlwifi_firmware.txt

Both justdrop-radio-pcie.exe and justdrop-service.exe automatically search
.\firmware (sibling to the executables) and %ProgramData%\JustDrop\firmware.

Optional (only needed if testing full AirDrop networking in Step 5):
  .\installer\verify-wintun.ps1 -OutputDir .

1B. Prerequisite: SeLockMemoryPrivilege (REQUIRED BEFORE STEP 3 IF RUNNING --sniff OR --console)
------------------------------------------------------------------------------------------------
UMDF 2 `regproxy` allocates physically contiguous PCIe DMA buffers in user mode
using Windows AWE (`AllocateUserPhysicalPages`), which requires the Windows
"Lock pages in memory" right (`SeLockMemoryPrivilege`).

IMPORTANT: Even an elevated Administrator PowerShell token does NOT hold
`SeLockMemoryPrivilege` by default (only `LocalSystem` holds it automatically).
If you skip this step, `--sniff` or `--console` will fail with Win32 error 1300
(`ERROR_NOT_ALL_ASSIGNED`) AFTER your Wi-Fi has already been disconnected!

Choose ONE of the two paths BEFORE binding regproxy in Step 3:

  Path 1 (Recommended for end-to-end app testing — ZERO policy edits):
    Run `justdrop-service.exe` as a Windows Service under `obj= LocalSystem`
    (Step 5 Option B below). `LocalSystem` already holds `SeLockMemoryPrivilege`.

  Path 2 (Required to run interactive `justdrop-radio-pcie.exe --sniff` or
          `justdrop-service.exe --console` from an Administrator PowerShell):
    Grant "Lock pages in memory" (`SeLockMemoryPrivilege`) to your account:
      a) Press Win+R -> run `secpol.msc`
      b) Navigate to: Local Policies -> User Rights Assignment -> Lock pages in memory
      c) Add your Windows user account (or `Administrators`) and click OK
      d) SIGN OUT of Windows and SIGN BACK IN (or reboot) so the new token takes effect!
      e) Verify in an elevated PowerShell: `whoami /priv | findstr SeLockMemoryPrivilege`
         (must show `SeLockMemoryPrivilege` in the table before continuing).
    (On Windows Home editions without `secpol.msc`, you can grant it via `secedit`
     or run the test via Step 5 Option B `LocalSystem` service instead.)

2. Unprivileged Pre-Check (Read-Only, Before Touching Any Driver)
-----------------------------------------------------------------
  .\justdrop.exe diag --allow-experimental-tier3
  .\justdrop.exe radio-probe

3. Bind UMDF 2 RegProxy & Run Hardware --probe (Administrator PowerShell)
-------------------------------------------------------------------------
NOTE: Binding regproxy temporarily switches your RTL8821AE PCIe Wi-Fi card
from the Windows OEM Wi-Fi driver to JustDrop UMDF 2 RegProxy (Ethernet NICs
and Secure Boot are NEVER touched). You can revert anytime in Step 6.

  .\driver\regproxy\scripts\install-regproxy.ps1 -HardwareId 'PCI\VEN_10EC&DEV_8821'
  .\justdrop-radio-pcie.exe --probe
  .\justdrop-radio-pcie.exe --probe --json

Expected --probe output includes RTL8821AE hardware registers (SYS_CFG, chip
cut/foundry, BAR, CR, PCIE_CTRL), eFuse MAC/VID:DID/crystal/RFE, and
verified=true for rtlwifi/rtl8821aefw_29.bin.

4. Run Live RF --sniff Diagnostic (Administrator PowerShell with SeLockMemoryPrivilege)
---------------------------------------------------------------------------------------
  # Prerequisite: confirm `whoami /priv | findstr SeLockMemoryPrivilege` succeeded (Step 1B Path 2)!
  # Listen on 5 GHz AWDL channel 149 (80 MHz) for 15 seconds:
  .\justdrop-radio-pcie.exe --sniff 15 --channel 149 --bw 80

  # Or 2.4 GHz channel 6 (20 MHz) with a test AWDL PSF beacon injection:
  .\justdrop-radio-pcie.exe --sniff 15 --channel 6 --bw 20 --tx-beacon

5. Test Tier 3 in JustDrop.App (WinUI 3 Desktop Client)
-------------------------------------------------------
Ensure .\firmware and .\wintun.dll are fetched (Step 1), then start the
service and launch the desktop app:

  # Option B (RECOMMENDED — full live Wintun + automatic regproxy takeover + LocalSystem SeLockMemoryPrivilege):
  #   In an Administrator PowerShell window (replace <BUNDLE_DIR> with full path):
  sc.exe create JustDropService binPath= "\"<BUNDLE_DIR>\justdrop-service.exe\"" start= demand obj= LocalSystem
  sc.exe start JustDropService
  #   (When done testing: sc.exe stop JustDropService ; sc.exe delete JustDropService)

  # Option A (foreground debugging — requires Step 1B Path 2 SeLockMemoryPrivilege for PCIe DMA):
  #   In an Administrator PowerShell window:
  .\justdrop-service.exe --console

Then launch the WinUI 3 client (standard user):
  .\app\JustDrop.App.exe

Inside JustDrop.App:
  - Open "Compatibility" (or "Settings")
  - Toggle ON "Allow experimental Tier 3 built-in PCIe takeover (e.g., Realtek RTL8821AE)"
  - Click "Authorize & Enable Experimental Tier 3"

6. Emergency / Post-Test OEM Wi-Fi Recovery (Administrator PowerShell)
----------------------------------------------------------------------
To immediately unbind regproxy, remove awdl0 firewall rules, clean up the
ephemeral local certificate, and restore your original Windows OEM Wi-Fi driver:

  .\driver\regproxy\scripts\restore-oem-wifi.ps1 -HardwareId 'PCI\VEN_10EC&DEV_8821' -FullCleanup

Alternatively, double-click or run .\justdrop-restore-wifi.exe.
'@

$destAbs = (Resolve-Path -LiteralPath $DestinationDir).Path
$readmePath = Join-Path $destAbs "README-RTL8821AE-TEST.txt"
$readmeCrlf = ($readmeText -replace "`r?`n", "`r`n")
if (-not $readmeCrlf.EndsWith("`r`n")) {
    $readmeCrlf += "`r`n"
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($readmePath, $readmeCrlf, $utf8NoBom)

# ---------------------------------------------------------------------------
# 5. Post-staging integrity verification
# ---------------------------------------------------------------------------
$ExpectedOutputs = @(
    "justdrop.exe",
    "justdrop-service.exe",
    "justdrop-restore-wifi.exe",
    "justdrop-radio-usb.exe",
    "justdrop-radio-pcie.exe",
    "JustDrop.ShellExt.dll",
    "app\JustDrop.App.exe",
    "app\JustDrop.App.dll",
    "app\coreclr.dll",
    "app\Microsoft.WindowsAppRuntime.dll",
    "app\resources.pri",
    "app\Strings\zh-CN\Resources.resw",
    "app\Strings\en-US\Resources.resw",
    "driver\regproxy\justdrop_regproxy.dll",
    "driver\regproxy\regproxy.cat",
    "driver\regproxy\regproxy.inf",
    "driver\regproxy\README.md",
    "driver\regproxy\scripts\install-regproxy.ps1",
    "driver\regproxy\scripts\restore-oem-wifi.ps1",
    "installer\verify-firmware.ps1",
    "README-RTL8821AE-TEST.txt"
)

foreach ($rel in $ExpectedOutputs) {
    $outPath = Join-Path $destAbs $rel
    if (-not (Test-Path -LiteralPath $outPath -PathType Leaf)) {
        throw "Post-staging check failed: missing $outPath"
    }
    if ((Get-Item -LiteralPath $outPath).Length -le 0) {
        throw "Post-staging check failed: empty file $outPath"
    }
}

$allFiles = @(Get-ChildItem -LiteralPath $destAbs -Recurse -File)
$totalBytes = ($allFiles | Measure-Object -Property Length -Sum).Sum
$totalMb = [math]::Round($totalBytes / 1MB, 2)
Write-Host "Staged Windows x64 test bundle into '$destAbs' ($($allFiles.Count) files, $totalMb MB)."
