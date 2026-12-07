# JustDrop Windows Installer Packaging (`installer/`)

MIT-licensed Windows x64 installer packaging for **JustDrop (Windows 10/11 x64)** featuring:

- **Primary Release Installer (`installer/setup/`)**: A modern, single-file, GPU-smooth animated Simplified Chinese Windows installer & uninstaller built in pure Go (`mygo` + zstd self-extracting bundle + embedded UAC `requireAdministrator` manifest + non-elevated Explorer-token app launch).
- **Legacy Fallback Script (`installer/justdrop-setup.iss`)**: Retained for compatibility/CI validation, with localized Simplified Chinese / English dialogs.

---

## Primary Modern Installer (`installer/setup/`)

### Highlights

- Frameless rounded modern window with automatic system dark/light theme following + manual theme toggle, JustDrop sky-blue aurora backdrop, animated device-link wave preview, and 4 concise capability cards.
- One-click **立即安装 / 立即升级** with collapsible plain-language **自定义安装选项** (install directory + live disk space check, auto-start in system tray, desktop shortcut, File Explorer context menu, and built-in Wi-Fi driver reassurance).
- Atomic same-volume staging + backup/rollback upgrade engine, Authenticode-compatible bundle reader, and stripped standalone `Uninstall.exe` registered in Windows Settings → Apps.
- Full JustDrop security baseline:
  - Stops existing JustDrop processes & polls `JustDropService` until `STOPPED` before replacing binaries.
  - Verifies pre-existing `C:\ProgramData\JustDrop` is owned by `SYSTEM` or `Administrators` and contains zero symlinks/junctions before writing files, then hardens ACLs with `icacls`.
  - Registers & starts `JustDropService` (`DelayedAutoStart`, `LocalSystem`, auto-restart recovery actions).
  - Non-blocking File Explorer context menu registration (tries Windows 11 Sparse MSIX under interactive user token, automatically falls back to classic per-user `IExplorerCommand` registry registration without alarming popups).
  - Launches `JustDrop.App.exe` **unelevated** via the desktop shell (`explorer.exe`) token so drag-and-drop works normally without UIPI interference.
  - Safe uninstall order: **first** runs `justdrop-restore-wifi.exe --quiet` and cleans `awdl0` firewall rules, **then** stops & removes `JustDropService`, unregisters context menus, removes shortcuts/registry, and cleans tracked application files (with optional user data wipe switch).
- **100% compatible with in-app silent auto-updater flags**: supports `/SP-`, `/SILENT`, `/VERYSILENT`, `/CLOSEAPPLICATIONS`, `/DIR=...`, as well as `-s`, `/S`, `--silent`, `--uninstall`, `/uninstall`, `--dir=`, `--launch`, `--no-launch`.

### Prerequisites

1. **Go 1.27+** (cross-compiles Windows x64 from macOS, Linux, or Windows with zero CGO)
2. Staged release files under `dist\stage\` (built via Cargo, .NET 8 `dotnet publish`, `verify-wintun.ps1`, `verify-firmware.ps1`, and WDK regproxy build)

### Packaging Command

All build outputs go under `dist/` (gitignored). **Never commit `.dll`, `.exe`, `.bin`, `.sys`, or `.syso` files to git.**

```powershell
$Version = "0.1.0-alpha.1"
Push-Location installer\setup
go test -count=1 ./...
go run ./cmd/pack-installer `
    -stage ..\..\dist\stage `
    -repo ..\.. `
    -out "..\..\dist\release\JustDrop-Setup-$Version-x64.exe" `
    -version $Version `
    -arch amd64 `
    -icon ..\..\assets\brand\justdrop-logo-512.png
Pop-Location
```

The resulting single-file installer is written to `dist\release\JustDrop-Setup-<Version>-x64.exe`.

---

## Legacy Inno Setup 6 Fallback (`installer/justdrop-setup.iss`)

If you need to compile the legacy Inno Setup 6 script manually:

```powershell
iscc /DMyAppVersion="$Version" /DStageDir="..\dist\stage" /DRequireRegProxy=1 installer\justdrop-setup.iss
```
