# JustDrop.ShellExt

MIT-licensed native Rust COM `IExplorerCommand` DLL (`justdrop-shell-ext`) and Windows 11 Sparse MSIX package manifest for integrating **JustDrop** directly into the **Windows 11 top-level File Explorer context menu** (`使用 JustDrop 发送` / `Send with JustDrop`), with backward-compatible Windows 10 `ExplorerCommandHandler` fallback.

## Architecture & Security Highlights

- **Zero-bloat native Rust COM (`cdylib` + `rlib`)**: Built with `windows = "0.62"` (`windows::core::implement`), `serde`, and `serde_json` — strictly MIT/Apache-2.0 permissive dependencies, zero GPL/LGPL, zero CLR/.NET hosting inside `explorer.exe`.
- **Canonical COM CLSID**: `{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}` (shared across `src/lib.rs`, `src/com.rs`, `AppxManifest.xml`, and `win10-fallback.reg`).
- **Bilingual Native Labels**: Queries `GetUserDefaultLocaleName` to render `使用 JustDrop 发送` on `zh-*` locales and `Send with JustDrop` on all other locales, using the sibling `JustDrop.App.exe,0` icon resolved from the DLL's own `HMODULE` path (never `PATH` or CWD).
- **Safe Single-Instance Activation**:
  1. Validates and deduplicates selected filesystem paths (1..=256 items, rejects empty and NUL-byte strings, skips non-filesystem virtual Shell items).
  2. Connects to `\\.\pipe\JustDrop.App.Activation.v1` with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and sends a 4-byte little-endian length-prefixed UTF-8 JSON `ShellSendRequest` frame:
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

### 2. Windows 11 Top-Level Menu (Sparse MSIX)

For production installers, build a signed `.msix` from `AppxManifest.xml` using `MakeAppx.exe pack /d ... /p JustDrop.ShellExt.msix /nv` and `signtool.exe`, then register with external location:

```powershell
.\ui\JustDrop.ShellExt\scripts\register-sparse-package.ps1 `
    -ExternalLocation "C:\Program Files\JustDrop" `
    -MsixPath "C:\Program Files\JustDrop\JustDrop.ShellExt.msix"
```

For local development (with Windows Developer Mode enabled), omit `-MsixPath` to register `AppxManifest.xml` directly.

To remove cleanly:

```powershell
.\ui\JustDrop.ShellExt\scripts\unregister-sparse-package.ps1
```

### 3. Windows 10 Fallback (Zero-UAC HKCU Registry)

Import `win10-fallback.reg` (updating the `InprocServer32` DLL path if installed outside `C:\Program Files\JustDrop\`).

## Cross-Platform Verification (macOS / Linux / Windows)

```bash
cargo fmt --manifest-path ui/JustDrop.ShellExt/Cargo.toml -- --check
cargo test --manifest-path ui/JustDrop.ShellExt/Cargo.toml
cargo clippy --manifest-path ui/JustDrop.ShellExt/Cargo.toml --all-targets -- -D warnings
cargo xwin check --manifest-path ui/JustDrop.ShellExt/Cargo.toml --target x86_64-pc-windows-msvc --all-targets
```
