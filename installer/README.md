# JustDrop Windows Installer Packaging (`installer/`)

MIT-licensed Inno Setup 6 packaging scripts for **JustDrop (Windows 10/11 x64)** with bilingual **简体中文 / English** setup UI, strict `awdl0` (`fe80::/64`) firewall provisioning, Windows 11 Sparse MSIX File Explorer context menu registration, optional `driver/regproxy` staging for built-in PCIe Wi-Fi adapters (such as **Realtek RTL8852CE**), and guaranteed zero-residue clean uninstall.

---

## Prerequisites (Windows x64 Build Host)

1. **Rust toolchain** (`stable-x86_64-pc-windows-msvc`, Edition 2024)
2. **.NET 8 SDK** with Windows App SDK / WinUI 3 workload
3. **Python 3.10+** (for `scripts/generate-third-party-notices.py`)
4. **Inno Setup 6** (`iscc.exe` on `PATH`, e.g. `choco install innosetup` or `winget install JRSoftware.InnoSetup`)
5. *(Optional)* **Windows Driver Kit (WDK 10.0.22621+)** if bundling prebuilt `justdrop_regproxy.dll` & `regproxy.cat`

---

## Step-by-Step Build & Staging

All build outputs go under `dist/` (which is gitignored). **Never commit `.dll`, `.exe`, `.bin`, or `.sys` binaries to git.**

```powershell
$Version  = "0.1.0-alpha.1"
$StageDir = "dist\stage"

# 1. Build all Rust workspace release binaries & ShellExt COM DLL
cargo build --workspace --release

# 2. Publish self-contained WinUI 3 desktop client (x64)
dotnet publish ui\JustDrop.App\JustDrop.App.csproj `
    -c Release -r win-x64 -p:Platform=x64 `
    -o "$StageDir\app"

# 3. Stage Rust binaries (renaming justdrop_shell_ext.dll -> JustDrop.ShellExt.dll)
New-Item -ItemType Directory -Force -Path "$StageDir\bin", "$StageDir\licenses" | Out-Null
Copy-Item target\release\justdrop-service.exe      "$StageDir\bin\"
Copy-Item target\release\justdrop-restore-wifi.exe "$StageDir\bin\"
Copy-Item target\release\justdrop-radio-usb.exe    "$StageDir\bin\"
Copy-Item target\release\justdrop-radio-pcie.exe   "$StageDir\bin\"
Copy-Item target\release\justdrop.exe              "$StageDir\bin\"
Copy-Item target\release\justdrop_shell_ext.dll    "$StageDir\bin\JustDrop.ShellExt.dll"

# 4. Download & SHA-256 verify official WireGuard signed wintun.dll (0.14.1 amd64)
.\installer\verify-wintun.ps1 `
    -OutputDir "$StageDir\bin" `
    -LicenseDir "$StageDir\licenses"

# 5. Generate deterministic THIRD_PARTY_NOTICES.md & enforce zero copyleft compliance
python scripts\generate-third-party-notices.py `
    --check-compliance `
    --output "$StageDir\licenses\THIRD_PARTY_NOTICES.md"

# 6. (Optional) Package signed Sparse MSIX into $StageDir\msix\JustDrop.ShellExt.msix
#    MakeAppx.exe pack /d ui\JustDrop.ShellExt /p "$StageDir\msix\JustDrop.ShellExt.msix" /nv

# 7. Compile Inno Setup 6 x64 installer
iscc /DMyAppVersion="$Version" /DStageDir="..\$StageDir" installer\justdrop-setup.iss
```

The resulting installer is written to `dist\installer\JustDrop-Setup-<Version>-x64.exe`.

---

## What the Installer Configures

| Phase | Actions |
|---|---|
| **Install (`[Files]`, `[Icons]`)** | Installs binaries, WinUI 3 client, `JustDrop.ShellExt.dll`, `AppxManifest.xml`, optional `driver\regproxy\` (staged only — OEM Wi-Fi is untouched until user opts in), `licenses\` (`LICENSE`, `THIRD_PARTY_NOTICES.md`, crate `NOTICE.md`s), Start Menu `JustDrop` shortcut, and standalone emergency shortcut **`JustDrop — 恢复 Windows Wi-Fi`** / **`JustDrop — Restore Windows Wi-Fi`**. |
| **Post-Install (`[Run]`)** | Registers `JustDropService` (`DelayedAutoStart`, `LocalSystem`, auto-restart on failure), configures `awdl0`-only `fe80::/64` inbound Windows Firewall rules (TCP `8771` & UDP `5353`, zero LAN/Wi-Fi exposure), registers the Windows 11 Sparse MSIX context menu under the interactive user account, and optionally launches `JustDrop.App.exe`. |
| **Uninstall (`[UninstallRun]`, `[UninstallDelete]`)** | **First** runs `justdrop-restore-wifi.exe --quiet` (restoring OEM Wi-Fi & removing `awdl0` firewall rules), **then** stops & deletes `JustDropService`, unregisters the Sparse MSIX context menu (`unregister-sparse-package.ps1`), and removes `%ProgramData%\JustDrop` runtime files for zero residue. |
