# JustDrop.ShellExt

MIT-licensed native Rust COM `IExplorerCommand` DLL (`justdrop-shell-ext`) and Windows 11 Sparse MSIX package manifest for integrating **JustDrop** directly into the **Windows 11 top-level File Explorer context menu** (`使用 JustDrop 发送` / `Send with JustDrop`), with automatic backward-compatible Windows 10 / classic HKCU `ExplorerCommandHandler` fallback.

## Architecture & Security Highlights

- **Zero-bloat native Rust COM (`cdylib` + `rlib`)**: Built with `windows = "0.62"` (`windows::core::implement`), `serde`, and `serde_json` — strictly MIT/Apache-2.0 permissive dependencies, zero GPL/LGPL, zero CLR/.NET hosting inside `explorer.exe`.
- **Canonical COM CLSID**: `{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}` (shared across `src/lib.rs`, `src/com.rs`, `AppxManifest.xml`, `win10-fallback.reg`, and `scripts/*-sparse-package.ps1`).
- **Synchronized Bilingual Labels**: Reads `%LOCALAPPDATA%\JustDrop\settings.json` (`language`: `"ZhCn"` / `"EnUs"` / `"System"`) first so the Explorer context menu matches the user's in-app language setting, falling back to Windows UI display language (`GetUserDefaultUILanguage` + `LCIDToLocaleName`, then `GetUserDefaultLocaleName`). Uses the sibling `JustDrop.App.exe,0` icon resolved from the DLL's own `HMODULE` path (never `PATH` or CWD).
- **Responsive Selection Handling & Clear Guidance**:
  - `GetState` respects `fOkToBeSlow` (`E_PENDING` for large or slow-to-probe selections), short-circuits on the very first valid file when `count <= 256`, and short-circuits immediately upon detecting the 257th unique valid file.
  - Selections exceeding 256 items display clear bilingual guidance directly in both the disabled menu title and tooltip (`最多一次选择 256 个项目，建议右键整个文件夹发送` / `max 256 items — right-click a folder instead`).
  - `Invoke` failures (missing `JustDrop.App.exe`, invalid selection, or activation failure) show a localized native `MessageBoxW` with actionable recovery instructions instead of failing silently with bare `E_FAIL`.
- **Safe Single-Instance Activation**:
  1. Validates and deduplicates selected filesystem paths (1..=256 items, rejects empty and NUL-byte strings, skips non-filesystem virtual Shell items).
  2. Connects to `\\.\pipe\JustDrop.App.Activation.v1` with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, retrying `ERROR_PIPE_BUSY` (`231`) via `WaitNamedPipeW` (up to 3 retries × 200 ms) to avoid dropping rapid consecutive right-clicks, and sends a 4-byte little-endian length-prefixed UTF-8 JSON `ShellSendRequest` frame:
     ```json
     {"version":1,"paths":["C:\\Users\\Alice\\IMG_2048.png"],"source":"explorer"}
     ```
  3. If `JustDrop.App.exe` is not currently running, writes the raw JSON `ShellSendRequest` to a uniquely created (`create_new`) manifest file under `%LOCALAPPDATA%\JustDrop\Activation\` and invokes the sibling `JustDrop.App.exe --send-manifest "<manifest-path>"` directly via `CreateProcessW` — **never** launching `cmd.exe`, **never** calling `ShellExecuteW`, and **never** placing unbounded raw paths on the command line.

## Packaging & Registration

### 1. Build & Stage the DLL

Cargo builds the `cdylib` as `justdrop_shell_ext.dll`. Stage/rename it to `JustDrop.ShellExt.dll` alongside `JustDrop.App.exe`:

```powershell
cargo build --release --manifest-path ui/JustDrop.ShellExt/Cargo.toml --target x86_64-pc-windows-msvc
Copy-Item ui/JustDrop.ShellExt/target/x86_64-pc-windows-msvc/release/justdrop_shell_ext.dll dist/JustDrop.ShellExt.dll
```

### 2. Automated Registration (Windows 11 Sparse MSIX + Automatic HKCU Fallback)

Run `register-sparse-package.ps1` with your actual installation directory:

```powershell
.\ui\JustDrop.ShellExt\scripts\register-sparse-package.ps1 `
    -ExternalLocation "C:\Program Files\JustDrop" `
    -MsixPath "C:\Program Files\JustDrop\JustDrop.ShellExt.msix"
```

- On **Windows 11 with a signed `.msix`** (or with **Developer Mode** enabled in loose-manifest mode when `-MsixPath` is omitted), registers the Sparse MSIX package for the top-level Windows 11 context menu and removes any stale classic fallback keys.
- On **Windows 10** or **Windows 11 without Developer Mode** (for unsigned builds), automatically falls back with zero UAC to writing per-user `HKCU\Software\Classes\...\shell\JustDropSend` keys pointing directly to the resolved `<ExternalLocation>\JustDrop.ShellExt.dll` (no hardcoded install path).

To remove both Sparse MSIX and classic HKCU fallback keys cleanly:

```powershell
.\ui\JustDrop.ShellExt\scripts\unregister-sparse-package.ps1
```

### 3. Manual Template (`win10-fallback.reg`)

`win10-fallback.reg` is kept as a manual reference template only. Prefer `scripts\register-sparse-package.ps1 -ExternalLocation "<install-dir>"` so the exact DLL path is written dynamically without editing the `.reg` file.

## Cross-Platform Verification (macOS / Linux / Windows)

```bash
cargo fmt --manifest-path ui/JustDrop.ShellExt/Cargo.toml -- --check
cargo test --manifest-path ui/JustDrop.ShellExt/Cargo.toml
cargo clippy --manifest-path ui/JustDrop.ShellExt/Cargo.toml --all-targets -- -D warnings
cargo check --manifest-path ui/JustDrop.ShellExt/Cargo.toml --target x86_64-pc-windows-msvc --all-targets
```
