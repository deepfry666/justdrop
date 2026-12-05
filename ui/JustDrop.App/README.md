# JustDrop.App (WinUI 3 / Fluent 2)

Native Windows 11 desktop client for JustDrop, built with **.NET 8 + WinUI 3 (`Microsoft.WindowsAppSDK` 1.6) + `CommunityToolkit.Mvvm` 8.3** under the **MIT License** (zero Electron, zero WebView2, zero GPL/LGPL packages).

## Architecture Highlights
- **Unpackaged Self-Contained + Sparse MSIX Ready**: `WindowsPackageType = None`, `PerMonitorV2` DPI awareness (`app.manifest`), paired with `ui/JustDrop.ShellExt/AppxManifest.xml` referencing `JustDrop.ShellExt` CLSID `{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}`.
- **≤ 35 MB Idle Tray Footprint**: Native Win32 `Shell_NotifyIconW` tray host (`TrayIconService`) + on-demand `MainWindow` creation and visual-tree disposal on close (`WindowLifecycleService`).
- **Control Plane v1 Wire Parity**: `Models/RpcModels.cs` & `Services/ControlPipeClient.cs` mirror `crates/justdrop-service/src/ipc.rs` byte-for-byte over `\\.\pipe\JustDrop.Control.v1` (4-byte LE length prefix, max 4 MiB, all 13 allowlisted methods, `ServiceEvent` tagged union, bilingual 3-part errors without raw Win32 hex codes).
- **Single-Instance Explorer Activation**: `Services/ActivationPipeServer.cs` enforces single-instance desktop execution and listens on `\\.\pipe\JustDrop.App.Activation.v1` for `ShellSendRequest` JSON frames (plus cold-start `--send-manifest "<temp.json>"`) to open `SendRadarWindow` without spawning duplicate processes.
- **Fluent 2 Surface & i18n**: `MicaAlt` `MainWindow` (4 pages: Overview, Compatibility, Settings, About), `DesktopAcrylicBackdrop` `QuickFlyoutWindow` (`320px`), `TransferCardWindow` (3 stages, tabular numerals, hover Cancel, Copy Image to clipboard, 4s auto-fade), `SendRadarWindow` (5s quiet hint), live `zh-CN` / `en-US` switching, and `UISettings.AnimationsEnabled` reduced-motion support.

## Building on Windows 10/11 (x64)
```powershell
dotnet build ui/JustDrop.App/JustDrop.App.csproj -c Release -r win-x64
dotnet publish ui/JustDrop.App/JustDrop.App.csproj -c Release -r win-x64 --self-contained true
```
