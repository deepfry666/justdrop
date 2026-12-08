; JustDrop Windows x64 Installer Script (Inno Setup 6)
; License: MIT License — Copyright (c) 2026 deepfry666 (JustDrop Contributors)
;
; Staging expectations before running `iscc installer\justdrop-setup.iss`:
;   - {#StageDir}\bin\justdrop-service.exe
;   - {#StageDir}\bin\justdrop-restore-wifi.exe
;   - {#StageDir}\bin\justdrop-radio-usb.exe
;   - {#StageDir}\bin\justdrop-radio-pcie.exe
;   - {#StageDir}\bin\justdrop.exe
;   - {#StageDir}\bin\JustDrop.ShellExt.dll   (renamed from justdrop_shell_ext.dll)
;   - {#StageDir}\bin\wintun.dll              (fetched & SHA-256 verified by verify-wintun.ps1)
;   - {#StageDir}\app\JustDrop.App.exe        (plus self-contained WinUI 3 runtime files)
;   - {#StageDir}\licenses\THIRD_PARTY_NOTICES.md
;   - Optional signed {#StageDir}\msix\JustDrop.ShellExt.msix
;   - WDK-built {#StageDir}\driver\regproxy\{justdrop_regproxy.dll,regproxy.cat} (required when /DRequireRegProxy=1)
;   - SHA-256 verified {#StageDir}\firmware\{rtw88\rtw8822b_fw.bin,rtw89\rtw8852c_fw-1.bin,rtw89\rtw8852b_fw-1.bin,rtw89\rtw8922a_fw-4.bin,rtlwifi\rtl8821aefw_29.bin,LICENCE.rtlwifi_firmware.txt} (fetched at build time by verify-firmware.ps1; never in git)

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0-alpha.19"
#endif

#ifndef StageDir
  #define StageDir "..\dist\stage"
#endif

#ifndef RepoRoot
  #define RepoRoot ".."
#endif

#define MyAppName "JustDrop"
#define MyAppPublisher "JustDrop Contributors"
#define MyAppURL "https://github.com/deepfry666/justdrop"
#define MyAppExeName "JustDrop.App.exe"
#define MyServiceName "JustDropService"
#define MyServiceDisplayName "JustDrop AirDrop Service"

[Setup]
AppId={{9F2B7C41-8E13-4D6A-A52C-3B8E9D0F1A74}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile={#RepoRoot}\LICENSE
OutputDir={#RepoRoot}\dist\installer
OutputBaseFilename=JustDrop-Setup-{#MyAppVersion}-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=assets\justdrop.ico
WizardImageFile=assets\wizard-sidebar.bmp
WizardSmallImageFile=assets\wizard-small.bmp
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=commandline
CloseApplications=yes
CloseApplicationsFilter=JustDrop.App.exe,justdrop.exe,justdrop-service.exe,justdrop-radio-usb.exe,justdrop-radio-pcie.exe
RestartApplications=no
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
SetupLogging=yes
ShowLanguageDialog=auto

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Default.isl,Languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
; --- Simplified Chinese ---
chinesesimplified.TypeFull=完整安装（推荐：含右键菜单与内置 PCIe Wi-Fi 支持组件）
chinesesimplified.TypeCompact=精简安装（核心服务、WinUI 3 桌面端与 USB 无线电）
chinesesimplified.TypeCustom=自定义安装
chinesesimplified.CompCore=JustDrop 核心服务、WinUI 3 桌面端、CLI 与 USB 无线电及固件（必选）
chinesesimplified.CompShellExt=Windows 资源管理器右键菜单（Win11 Sparse MSIX / Win10 经典菜单）
chinesesimplified.CompRegProxy=内置 PCIe Wi-Fi 网卡驱动代理（UMDF 2 regproxy，支持 Realtek RTL8852CE 等）
chinesesimplified.RegProxyNotice=提示：安装程序仅将 MIT 许可的 UMDF 2 regproxy 驱动包与恢复脚本预置到安装目录，不会立即替换您的 Windows 原厂 Wi-Fi 驱动。仅当您在 JustDrop 中主动启用内置 PCIe 网卡模式时才会按需绑定，且随时可通过开始菜单「JustDrop — 恢复 Windows Wi-Fi」一键还原。
chinesesimplified.TaskAutoStart=开机时在系统托盘静默启动 JustDrop
chinesesimplified.TaskDesktopIcon=创建桌面快捷方式
chinesesimplified.RestoreWifiShortcutName=JustDrop — 恢复 Windows Wi-Fi
chinesesimplified.RestoreWifiLang=zh-CN
chinesesimplified.UninstallShortcutName=卸载 JustDrop
chinesesimplified.LaunchApp=启动 JustDrop
chinesesimplified.StatusRegisterService=正在注册 JustDropService 系统服务（延迟自动启动）...
chinesesimplified.StatusConfigureFirewall=正在配置仅限 awdl0 (fe80::/64) 的 Windows 防火墙规则...
chinesesimplified.StatusRegisterShellExt=正在注册 Windows 资源管理器右键菜单...
chinesesimplified.StatusRestoreWifi=正在恢复 Windows 原厂 Wi-Fi 并清理 awdl0 防火墙规则...
chinesesimplified.StatusRemoveService=正在停止并移除 JustDropService 系统服务...
chinesesimplified.StatusUnregisterShellExt=正在注销 Windows 资源管理器右键菜单...
chinesesimplified.DisclaimerNotice=JustDrop 为独立开源项目（MIT），与 Apple Inc.、Microsoft Corporation 及各无线网卡厂商无任何关联。
chinesesimplified.ErrUntrustedProgramData=出于安全保护，拒绝继续安装：已存在的目录「%1」归属于非信任账户或包含符号链接/挂载点（错误码 %2）。请以管理员身份手动移除该目录后重新运行安装程序。
chinesesimplified.ErrHardenProgramDataAcl=无法加固目录「%1」的安全权限（退出码 %2），JustDropService 后台服务可能会因此拒绝启动。
chinesesimplified.ErrServiceRegister=无法注册 %1 系统服务（退出码 %2）。
chinesesimplified.ErrServiceConfigure=无法配置 %1 系统服务（退出码 %2）。
chinesesimplified.ErrServiceStart=无法启动 %1 系统服务（退出码 %2），请查看日志文件「%3」获取详细信息。
chinesesimplified.WarnShellExtFallback=Windows 11 一级右键菜单（Sparse MSIX）未能自动注册（退出码 %1），已自动回退为经典资源管理器右键菜单。未签名预览版如需一级菜单，请开启 Windows 开发者模式或参阅 docs/TROUBLESHOOTING.md。
chinesesimplified.UninstallRestoreWifiFailed=警告：卸载前自动恢复 Windows 原厂 Wi-Fi 失败（退出码 %1）。为避免无线网卡停留在 regproxy 绑定状态导致断网，卸载已安全中止，并保留恢复工具与回滚记录（%2）。请先从开始菜单运行「JustDrop — 恢复 Windows Wi-Fi」确认 Wi-Fi 恢复正常后，再重新卸载。

; --- English ---
english.TypeFull=Full installation (recommended: includes Explorer menu & built-in PCIe Wi-Fi component)
english.TypeCompact=Compact installation (core service, WinUI 3 app & USB radio)
english.TypeCustom=Custom installation
english.CompCore=JustDrop Core Service, WinUI 3 App, CLI, USB Radio & Firmware (Required)
english.CompShellExt=Windows File Explorer Context Menu (Win11 Sparse MSIX / Win10 Classic Fallback)
english.CompRegProxy=Built-in PCIe Wi-Fi Proxy Driver (UMDF 2 regproxy for Realtek RTL8852CE, etc.)
english.RegProxyNotice=Notice: Setup only stages the MIT-licensed UMDF 2 regproxy driver package and rollback scripts into the install folder; it does NOT modify your OEM Windows Wi-Fi driver during installation. Binding happens only when you opt in to PCIe mode inside JustDrop, and you can revert anytime via "JustDrop — Restore Windows Wi-Fi" in the Start Menu.
english.TaskAutoStart=Start JustDrop silently in the system tray at Windows sign-in
english.TaskDesktopIcon=Create a desktop shortcut
english.RestoreWifiShortcutName=JustDrop — Restore Windows Wi-Fi
english.RestoreWifiLang=en-US
english.UninstallShortcutName=Uninstall JustDrop
english.LaunchApp=Launch JustDrop
english.StatusRegisterService=Registering JustDropService Windows Service (DelayedAutoStart)...
english.StatusConfigureFirewall=Configuring awdl0-only (fe80::/64) Windows Firewall rules...
english.StatusRegisterShellExt=Registering Windows File Explorer context menu...
english.StatusRestoreWifi=Restoring Windows OEM Wi-Fi and removing awdl0 firewall rules...
english.StatusRemoveService=Stopping and deleting JustDropService...
english.StatusUnregisterShellExt=Unregistering Windows File Explorer context menu...
english.DisclaimerNotice=JustDrop is an independent open-source project (MIT), not affiliated with Apple Inc., Microsoft Corporation, or adapter vendors.
english.ErrUntrustedProgramData=Refusing to install: pre-existing "%1" is owned by an untrusted account or contains a symlink/reparse point (code %2). Please remove it manually as Administrator and re-run Setup.
english.ErrHardenProgramDataAcl=Failed to harden ACL on "%1" (exit code %2). JustDropService may refuse to start.
english.ErrServiceRegister=Failed to register %1 Windows Service (exit code %2).
english.ErrServiceConfigure=Failed to configure %1 Windows Service (exit code %2).
english.ErrServiceStart=Failed to start %1 Windows Service (exit code %2). Check "%3".
english.WarnShellExtFallback=Windows 11 top-level context menu (Sparse MSIX) registration returned exit code %1. JustDrop automatically registered the classic File Explorer context menu fallback instead. Unsigned preview builds require Windows Developer Mode for the Win11 top-level menu; see docs/TROUBLESHOOTING.md.
english.UninstallRestoreWifiFailed=Warning: Automatic Windows OEM Wi-Fi restoration failed before uninstall (exit code %1). To prevent your Wi-Fi adapter from staying bound to regproxy without internet, uninstall has been safely aborted and recovery tools plus rollback metadata (%2) have been preserved. Run "JustDrop — Restore Windows Wi-Fi" from the Start Menu until Wi-Fi is restored, then retry uninstall.

[Types]
Name: "full"; Description: "{cm:TypeFull}"
Name: "compact"; Description: "{cm:TypeCompact}"
Name: "custom"; Description: "{cm:TypeCustom}"; Flags: iscustom

[Components]
Name: "core"; Description: "{cm:CompCore}"; Types: full compact custom; Flags: fixed
Name: "shellext"; Description: "{cm:CompShellExt}"; Types: full custom
Name: "regproxy"; Description: "{cm:CompRegProxy}"; Types: full custom

[Tasks]
Name: "autostart"; Description: "{cm:TaskAutoStart}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "desktopicon"; Description: "{cm:TaskDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Dirs]
; Issue #10: Harden C:\ProgramData\JustDrop against standard-user writes & symlink planting (SYSTEM/Admins Full, Users ReadExec)
Name: "{commonappdata}\JustDrop"; Permissions: system-full admins-full users-readexec
Name: "{commonappdata}\JustDrop\logs"; Permissions: system-full admins-full users-readexec
Name: "{commonappdata}\JustDrop\diagnostics"; Permissions: system-full admins-full users-readexec
Name: "{commonappdata}\JustDrop\firmware"; Permissions: system-full admins-full users-readexec
Name: "{commonappdata}\JustDrop\firmware\rtw88"; Permissions: system-full admins-full users-readexec
Name: "{commonappdata}\JustDrop\firmware\rtw89"; Permissions: system-full admins-full users-readexec
Name: "{commonappdata}\JustDrop\firmware\rtlwifi"; Permissions: system-full admins-full users-readexec

[Files]
; --- Core Rust binaries ---
Source: "{#StageDir}\bin\justdrop-service.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion restartreplace
Source: "{#StageDir}\bin\justdrop-restore-wifi.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion restartreplace
Source: "{#StageDir}\bin\justdrop-radio-usb.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion restartreplace
Source: "{#StageDir}\bin\justdrop-radio-pcie.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion restartreplace
Source: "{#StageDir}\bin\justdrop.exe"; DestDir: "{app}"; Components: core; Flags: ignoreversion restartreplace

; --- WireGuard signed wintun.dll (downloaded & SHA-256 verified at build time via verify-wintun.ps1; never in git) ---
Source: "{#StageDir}\bin\wintun.dll"; DestDir: "{app}"; Components: core; Flags: ignoreversion restartreplace skipifsourcedoesntexist

; --- WinUI 3 Desktop Application (self-contained x64 publish directory, containing JustDrop.App.exe at root) ---
Source: "{#StageDir}\app\*"; DestDir: "{app}"; Components: core; Flags: ignoreversion restartreplace recursesubdirs createallsubdirs

; --- Windows 11 File Explorer Shell Extension & Sparse MSIX registration ---
Source: "{#StageDir}\bin\JustDrop.ShellExt.dll"; DestDir: "{app}"; Components: shellext; Flags: ignoreversion restartreplace
Source: "{#RepoRoot}\ui\JustDrop.ShellExt\AppxManifest.xml"; DestDir: "{app}"; Components: shellext; Flags: ignoreversion
Source: "{#RepoRoot}\ui\JustDrop.ShellExt\Assets\*.png"; DestDir: "{app}\Assets"; Components: shellext; Flags: ignoreversion
Source: "{#RepoRoot}\ui\JustDrop.ShellExt\win10-fallback.reg"; DestDir: "{app}\scripts"; Components: shellext; Flags: ignoreversion
Source: "{#RepoRoot}\ui\JustDrop.ShellExt\scripts\register-sparse-package.ps1"; DestDir: "{app}\scripts"; Components: shellext; Flags: ignoreversion
Source: "{#RepoRoot}\ui\JustDrop.ShellExt\scripts\unregister-sparse-package.ps1"; DestDir: "{app}\scripts"; Components: shellext; Flags: ignoreversion
Source: "{#StageDir}\msix\JustDrop.ShellExt.msix"; DestDir: "{app}"; Components: shellext; Flags: ignoreversion skipifsourcedoesntexist

; --- Built-in PCIe Wi-Fi UMDF 2 regproxy package (e.g. Realtek RTL8852CE) ---
Source: "{#RepoRoot}\driver\regproxy\README.md"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion
Source: "{#RepoRoot}\driver\regproxy\regproxy.inf"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion
Source: "{#RepoRoot}\driver\regproxy\scripts\install-regproxy.ps1"; DestDir: "{app}\driver\regproxy\scripts"; Components: regproxy; Flags: ignoreversion
Source: "{#RepoRoot}\driver\regproxy\scripts\restore-oem-wifi.ps1"; DestDir: "{app}\driver\regproxy\scripts"; Components: core; Flags: ignoreversion
#ifdef RequireRegProxy
; Core USB + shared Realtek firmware (installed for BOTH Full and Compact installations)
Source: "{#StageDir}\firmware\rtw88\rtw8822b_fw.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw88"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\firmware\rtw89\rtw8922a_fw-4.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\firmware\LICENCE.rtlwifi_firmware.txt"; DestDir: "{commonappdata}\JustDrop\firmware"; Components: core; Flags: ignoreversion
; Built-in PCIe UMDF 2 regproxy driver & PCIe-specific firmware
Source: "{#StageDir}\driver\regproxy\justdrop_regproxy.dll"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion restartreplace
Source: "{#StageDir}\driver\regproxy\regproxy.cat"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion
Source: "{#StageDir}\firmware\rtw89\rtw8852c_fw-1.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: regproxy; Flags: ignoreversion
Source: "{#StageDir}\firmware\rtw89\rtw8852b_fw-1.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: regproxy; Flags: ignoreversion
Source: "{#StageDir}\firmware\rtlwifi\rtl8821aefw_29.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtlwifi"; Components: regproxy; Flags: ignoreversion
#else
; Core USB + shared Realtek firmware (installed for BOTH Full and Compact installations)
Source: "{#StageDir}\firmware\rtw88\rtw8822b_fw.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw88"; Components: core; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\rtw89\rtw8922a_fw-4.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: core; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\LICENCE.rtlwifi_firmware.txt"; DestDir: "{commonappdata}\JustDrop\firmware"; Components: core; Flags: ignoreversion skipifsourcedoesntexist
; Built-in PCIe UMDF 2 regproxy driver & PCIe-specific firmware
Source: "{#StageDir}\driver\regproxy\justdrop_regproxy.dll"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion restartreplace skipifsourcedoesntexist
Source: "{#StageDir}\driver\regproxy\regproxy.cat"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\rtw89\rtw8852c_fw-1.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\rtw89\rtw8852b_fw-1.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\rtlwifi\rtl8821aefw_29.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtlwifi"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
#endif

; --- Licenses & Third-Party Notices ---
Source: "{#RepoRoot}\LICENSE"; DestDir: "{app}\licenses"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\licenses\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\licenses"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-radio-proto\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-radio-proto-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-radio-usb\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-radio-usb-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-radio-pcie\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-radio-pcie-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-identity\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-identity-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\licenses\WINTUN-LICENSE.txt"; DestDir: "{app}\licenses"; Components: core; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\licenses\LICENCE.rtlwifi_firmware.txt"; DestDir: "{app}\licenses"; Components: core; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
; Mandatory standalone emergency recovery shortcut in Start Menu
Name: "{group}\{cm:RestoreWifiShortcutName}"; Filename: "{app}\justdrop-restore-wifi.exe"; Parameters: "--lang {cm:RestoreWifiLang}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallShortcutName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Registry]
; Optional silent tray auto-start at Windows sign-in (HKLM Run works for all users under PrivilegesRequired=admin, zero UAC at sign-in)
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "JustDrop"; ValueData: """{app}\{#MyAppExeName}"" --tray"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Note: ProgramData ACL hardening (icacls), JustDropService registration (sc.exe), and
; Sparse MSIX ShellExt registration run in [Code] CurStepChanged(ssPostInstall) with
; explicit exit-code verification and visible error dialogs (Issues #2, #10, #13).
; Optionally launch JustDrop WinUI 3 client as standard user after install completes:
Filename: "{app}\{#MyAppExeName}"; \
  Description: "{cm:LaunchApp}"; \
  Flags: nowait postinstall skipifsilent runasoriginaluser
; Auto-relaunch after streamlined silent in-app upgrade (/SP- /SILENT /CLOSEAPPLICATIONS):
Filename: "{app}\{#MyAppExeName}"; \
  Flags: nowait skipifnotsilent runasoriginaluser

[UninstallRun]
; Note: Mandatory OEM Wi-Fi restoration (`justdrop-restore-wifi.exe --quiet`) runs FIRST in
; `[Code] CurUninstallStepChanged(usUninstall)` with strict exit-code and rollback-file checks;
; if restoration fails, uninstall aborts BEFORE `[UninstallRun]`, `[Files]` removal, or
; `{commonappdata}\JustDrop` deletion so Wi-Fi recovery tools and rollback metadata stay intact.

; Belt-and-suspenders firewall rule cleanup (ensures zero residual rules even if service was stopped)
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop HTTPS (awdl0)' -ErrorAction SilentlyContinue; Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop mDNS (awdl0)' -ErrorAction SilentlyContinue; Get-NetFirewallRule -Group 'JustDrop AWDL' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"""; \
  RunOnceId: "JustDropRemoveFirewallRules"; \
  Flags: runhidden waituntilterminated

; Stop and delete JustDropService cleanly
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""if (Get-Service -Name '{#MyServiceName}' -ErrorAction SilentlyContinue) {{ sc.exe stop '{#MyServiceName}' | Out-Null; Start-Sleep -Milliseconds 800; sc.exe delete '{#MyServiceName}' | Out-Null }"""; \
  RunOnceId: "JustDropDeleteService"; \
  Flags: runhidden waituntilterminated

; Unregister Windows 11 Sparse MSIX File Explorer context menu across all user profiles
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""Get-AppxPackage -AllUsers -Name 'JustDrop.ShellExt' -ErrorAction SilentlyContinue | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue"""; \
  RunOnceId: "JustDropUnregisterShellExtAllUsers"; \
  Flags: runhidden waituntilterminated

[UninstallDelete]
; Note: `{commonappdata}\JustDrop` is deleted in `[Code] CurUninstallStepChanged(usPostUninstall)`
; ONLY after Wi-Fi restoration succeeds and `regproxy-rollback.json` is confirmed cleared.
; Per-user `%LOCALAPPDATA%\JustDrop\Activation` is cleaned safely across user profiles in `[Code]`.
Type: filesandordirs; Name: "{sys}\config\systemprofile\AppData\Local\JustDrop"
Type: dirifempty; Name: "{app}\driver\regproxy\scripts"
Type: dirifempty; Name: "{app}\driver\regproxy"
Type: dirifempty; Name: "{app}\driver"
Type: dirifempty; Name: "{app}\scripts"
Type: dirifempty; Name: "{app}\licenses"
Type: dirifempty; Name: "{app}"

[Code]
var
  RestoreWifiSucceeded: Boolean;

function RegProxyRollbackScriptExists(): Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\driver\regproxy\scripts\restore-oem-wifi.ps1'));
end;

function BoolStr(B: Boolean): String;
begin
  if B then
    Result := 'true'
  else
    Result := 'false';
end;

function IsWindows11(): Boolean;
var
  Ver: TWindowsVersion;
begin
  GetWindowsVersionEx(Ver);
  Result := (Ver.Major > 10) or ((Ver.Major = 10) and (Ver.Build >= 22000));
end;

function IsDeveloperModeEnabled(): Boolean;
var
  DevMode: Cardinal;
begin
  Result := RegQueryDWordValue(HKEY_LOCAL_MACHINE,
    'SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock',
    'AllowDevelopmentWithoutDevLicense', DevMode) and (DevMode = 1);
end;

procedure CleanupLegacyPerUserRunKey();
begin
  if RegValueExists(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'JustDrop') then
  begin
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'JustDrop');
  end;
end;

procedure RegisterClassicShellMenuFallback();
var
  DllPath: String;
begin
  DllPath := ExpandConstant('{app}\JustDrop.ShellExt.dll');
  if not FileExists(DllPath) then
  begin
    Log('WARNING: Skipping classic Explorer context menu registration; DLL missing at ' + DllPath);
    Exit;
  end;

  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\CLSID\{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}',
    '', 'JustDrop File Explorer Context Menu');
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\CLSID\{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}\InprocServer32',
    '', DllPath);
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\CLSID\{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}\InprocServer32',
    'ThreadingModel', 'Apartment');

  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\*\shell\JustDropSend',
    'ExplorerCommandHandler', '{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}');
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\*\shell\JustDropSend',
    'MultiSelectModel', 'Player');
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\*\shell\JustDropSend',
    'NeverDefault', '');

  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\Directory\shell\JustDropSend',
    'ExplorerCommandHandler', '{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}');
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\Directory\shell\JustDropSend',
    'MultiSelectModel', 'Player');
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\Directory\shell\JustDropSend',
    'NeverDefault', '');

  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\AllFilesystemObjects\shell\JustDropSend',
    'ExplorerCommandHandler', '{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}');
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\AllFilesystemObjects\shell\JustDropSend',
    'MultiSelectModel', 'Player');
  RegWriteStringValue(HKEY_LOCAL_MACHINE,
    'Software\Classes\AllFilesystemObjects\shell\JustDropSend',
    'NeverDefault', '');

  Log('Registered classic File Explorer context menu fallback pointing to ' + DllPath);
end;

procedure UnregisterClassicShellMenuFallback();
begin
  RegDeleteKeyIncludingSubkeys(HKEY_LOCAL_MACHINE, 'Software\Classes\*\shell\JustDropSend');
  RegDeleteKeyIncludingSubkeys(HKEY_LOCAL_MACHINE, 'Software\Classes\Directory\shell\JustDropSend');
  RegDeleteKeyIncludingSubkeys(HKEY_LOCAL_MACHINE, 'Software\Classes\AllFilesystemObjects\shell\JustDropSend');
  RegDeleteKeyIncludingSubkeys(HKEY_LOCAL_MACHINE, 'Software\Classes\CLSID\{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}');
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
var
  S: String;
begin
  S := '';
  if MemoDirInfo <> '' then
    S := S + MemoDirInfo + NewLine + NewLine;
  if MemoTypeInfo <> '' then
    S := S + MemoTypeInfo + NewLine + NewLine;
  if MemoComponentsInfo <> '' then
    S := S + MemoComponentsInfo + NewLine + NewLine;
  if MemoTasksInfo <> '' then
    S := S + MemoTasksInfo + NewLine + NewLine;

  if WizardIsComponentSelected('regproxy') then
    S := S + CustomMessage('RegProxyNotice') + NewLine + NewLine;

  S := S + CustomMessage('DisclaimerNotice');
  Result := S;
end;

procedure StopJustDropServiceAndWait();
var
  ResultCode: Integer;
begin
  // Issue #14: Stop JustDropService and poll until STOPPED (max 15s) before overwriting or uninstalling binaries.
  Exec('powershell.exe',
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
    '$svc = Get-Service -Name ''{#MyServiceName}'' -ErrorAction SilentlyContinue; ' +
    'if ($svc -and $svc.Status -ne ''Stopped'') { ' +
    '  & sc.exe stop ''{#MyServiceName}'' | Out-Null; ' +
    '  $deadline = (Get-Date).AddSeconds(15); ' +
    '  while ((Get-Date) -lt $deadline) { ' +
    '    $svc.Refresh(); ' +
    '    if ($svc.Status -eq ''Stopped'') { break } ' +
    '    Start-Sleep -Milliseconds 300; ' +
    '  } ' +
    '}"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function VerifyNoUntrustedPreexistingProgramDataDir(): String;
var
  DataDir: String;
  ResultCode: Integer;
begin
  // Issue #10: BEFORE [Dirs] or icacls runs, check if C:\ProgramData\JustDrop already exists.
  // Refuse installation if a pre-existing directory is owned by an unprivileged user or contains
  // any symlink/junction reparse point — NEVER unconditionally take ownership with /setowner!
  Result := '';
  DataDir := ExpandConstant('{commonappdata}\JustDrop');
  if not DirExists(DataDir) then
    Exit;

  if not Exec('powershell.exe',
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
    '$p = ''' + DataDir + '''; ' +
    '$item = Get-Item -LiteralPath $p -Force; ' +
    'if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 2 }; ' +
    '$acl = Get-Acl -LiteralPath $p; ' +
    '$sid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value; ' +
    'if ($sid -ne ''S-1-5-18'' -and $sid -ne ''S-1-5-32-544'') { exit 3 }; ' +
    '$rp = Get-ChildItem -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue | ' +
    '  Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } | Select-Object -First 1; ' +
    'if ($rp) { exit 4 }; exit 0"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Result := FmtMessage(CustomMessage('ErrUntrustedProgramData'), [DataDir, IntToStr(ResultCode)]);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopJustDropServiceAndWait();
  Result := VerifyNoUntrustedPreexistingProgramDataDir();
end;

procedure HardenProgramDataDirectory();
var
  DataDir: String;
  ResultCode: Integer;
begin
  // Issue #10: Strip inherited C:\ProgramData write/CREATOR OWNER ACEs and reset child ACLs
  // to inherit SYSTEM + Administrators Full Control and Built-in Users Read & Execute only.
  // Never calls /setowner unconditionally (untrusted pre-existing dirs were rejected in PrepareToInstall).
  DataDir := ExpandConstant('{commonappdata}\JustDrop');
  if not Exec('icacls.exe', '"' + DataDir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('ERROR: icacls /inheritance:r /grant:r failed on ' + DataDir + ' (exit=' + IntToStr(ResultCode) + ')');
    SuppressibleMsgBox(FmtMessage(CustomMessage('ErrHardenProgramDataAcl'), [DataDir, IntToStr(ResultCode)]), mbError, MB_OK, IDOK);
  end;
  if not Exec('icacls.exe', '"' + DataDir + '\*" /reset /T /C', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('WARNING: icacls /reset on children of ' + DataDir + ' returned exit=' + IntToStr(ResultCode));
  end;
end;

procedure RegisterAndStartJustDropService();
var
  SvcBin, SvcArgs, ScVerb, ErrMsgKey, LogPath: String;
  QueryCode, ResultCode: Integer;
begin
  // Issue #13: Invoke sc.exe directly with separate `option=` and value arguments so
  // PowerShell never re-quotes `binPath=`, and report any failure visibly.
  SvcBin := ExpandConstant('{app}\justdrop-service.exe');
  SvcArgs := '{#MyServiceName} binPath= "\"' + SvcBin + '\"" start= delayed-auto DisplayName= "{#MyServiceDisplayName}" obj= LocalSystem';

  if Exec('sc.exe', 'query {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, QueryCode) and (QueryCode = 0) then
  begin
    ScVerb := 'config';
    ErrMsgKey := 'ErrServiceConfigure';
  end
  else
  begin
    ScVerb := 'create';
    ErrMsgKey := 'ErrServiceRegister';
  end;

  if not Exec('sc.exe', ScVerb + ' ' + SvcArgs, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('ERROR: sc.exe ' + ScVerb + ' failed (exit=' + IntToStr(ResultCode) + ')');
    SuppressibleMsgBox(FmtMessage(CustomMessage(ErrMsgKey), ['{#MyServiceName}', IntToStr(ResultCode)]), mbError, MB_OK, IDOK);
    Exit;
  end;

  Exec('sc.exe', 'description {#MyServiceName} "Manages JustDrop AWDL radio, BLE discovery, Wi-Fi recovery watchdog, and safe AirDrop transfers without UAC prompts."', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('sc.exe', 'failure {#MyServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  if not Exec('sc.exe', 'start {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or ((ResultCode <> 0) and (ResultCode <> 1056)) then
  begin
    Log('ERROR: sc.exe start failed (exit=' + IntToStr(ResultCode) + ')');
    LogPath := ExpandConstant('{commonappdata}\JustDrop\logs\justdrop-service.log');
    SuppressibleMsgBox(FmtMessage(CustomMessage('ErrServiceStart'), ['{#MyServiceName}', IntToStr(ResultCode), LogPath]), mbError, MB_OK, IDOK);
  end;
end;

procedure RegisterSparseShellExtension();
var
  AppDir, ScriptPath, MsixPath, ManifestPath, Params: String;
  HasSignedMsix, HasDevMode: Boolean;
  ResultCode: Integer;
begin
  if not WizardIsComponentSelected('shellext') then
    Exit;

  AppDir := ExpandConstant('{app}');
  ScriptPath := AppDir + '\scripts\register-sparse-package.ps1';
  MsixPath := AppDir + '\JustDrop.ShellExt.msix';
  ManifestPath := AppDir + '\AppxManifest.xml';
  HasSignedMsix := FileExists(MsixPath);
  HasDevMode := IsDeveloperModeEnabled();

  // Only invoke Sparse MSIX registration on Windows 11 when either a signed MSIX is present
  // or Windows Developer Mode is enabled. On Windows 10 or standard Win11 preview installs
  // without Developer Mode, cleanly apply the classic Explorer context menu fallback with
  // the dynamic {app}\JustDrop.ShellExt.dll path instead of showing an error dialog.
  if IsWindows11() and (HasSignedMsix or HasDevMode) then
  begin
    if HasSignedMsix then
      Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" -ExternalLocation "' + AppDir + '" -MsixPath "' + MsixPath + '"'
    else
      Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" -ExternalLocation "' + AppDir + '" -ManifestPath "' + ManifestPath + '"';

    if ExecAsOriginalUser('powershell.exe', Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
    begin
      Log('Sparse MSIX File Explorer context menu registered successfully.');
      UnregisterClassicShellMenuFallback();
      Exit;
    end;

    Log('WARNING: Sparse MSIX registration failed (exit=' + IntToStr(ResultCode) + '); applying classic context menu fallback.');
    RegisterClassicShellMenuFallback();
    SuppressibleMsgBox(FmtMessage(CustomMessage('WarnShellExtFallback'), [IntToStr(ResultCode)]), mbInformation, MB_OK, IDOK);
  end
  else
  begin
    Log('Sparse MSIX prerequisites not met (Win11=' + BoolStr(IsWindows11()) + ', SignedMsix=' + BoolStr(HasSignedMsix) + ', DevMode=' + BoolStr(HasDevMode) + '); registering classic Explorer context menu fallback.');
    RegisterClassicShellMenuFallback();
  end;
end;

procedure CleanupPerUserActivationDirs();
var
  ResultCode: Integer;
begin
  // Safely clean %LOCALAPPDATA%\JustDrop\Activation across user profiles (skipping symlinks/reparse points)
  // because PrivilegesRequired=admin means {localappdata} may point to an elevated admin account rather than the standard user.
  Exec('powershell.exe',
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
    '$profiles = Get-ChildItem ''HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'' -ErrorAction SilentlyContinue | ' +
    '  Where-Object { $_.PSChildName -like ''S-1-5-21-*'' }; ' +
    'foreach ($p in $profiles) { ' +
    '  $root = (Get-ItemProperty -LiteralPath $p.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath; ' +
    '  if ([string]::IsNullOrWhiteSpace($root)) { continue }; ' +
    '  $jd = Join-Path $root ''AppData\Local\JustDrop''; ' +
    '  if (-not (Test-Path -LiteralPath $jd)) { continue }; ' +
    '  $itJd = Get-Item -LiteralPath $jd -Force -ErrorAction SilentlyContinue; ' +
    '  if (-not $itJd -or (($itJd.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { continue }; ' +
    '  $act = Join-Path $jd ''Activation''; ' +
    '  if (Test-Path -LiteralPath $act) { ' +
    '    $it = Get-Item -LiteralPath $act -Force -ErrorAction SilentlyContinue; ' +
    '    if ($it -and (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0)) { ' +
    '      Remove-Item -LiteralPath $act -Recurse -Force -ErrorAction SilentlyContinue; ' +
    '    } ' +
    '  } ' +
    '  $rem = @(Get-ChildItem -LiteralPath $jd -Force -ErrorAction SilentlyContinue); ' +
    '  if ($rem.Count -eq 0) { Remove-Item -LiteralPath $jd -Force -ErrorAction SilentlyContinue } ' +
    '}"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    CleanupLegacyPerUserRunKey();
    HardenProgramDataDirectory();
    RegisterAndStartJustDropService();
    RegisterSparseShellExtension();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  RestoreExe, OemScript, Params, RollbackJson, DataDir: String;
  ExecOk, RestoreOk: Boolean;
  ResultCode, PsCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    RestoreWifiSucceeded := False;

    // 1. Stop tray client and JustDropService cleanly before restoring Wi-Fi and removing binaries.
    Exec('taskkill.exe', '/F /IM JustDrop.App.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    StopJustDropServiceAndWait();

    // 2. Run mandatory OEM Wi-Fi restoration BEFORE [Files] removal or ProgramData deletion.
    RestoreExe := ExpandConstant('{app}\justdrop-restore-wifi.exe');
    OemScript := ExpandConstant('{app}\driver\regproxy\scripts\restore-oem-wifi.ps1');
    RollbackJson := ExpandConstant('{commonappdata}\JustDrop\regproxy-rollback.json');

    if FileExists(RestoreExe) then
    begin
      if RegProxyRollbackScriptExists() then
        Params := '--quiet --oem-script "' + OemScript + '"'
      else if not FileExists(RollbackJson) then
        Params := '--quiet --skip-oem-rollback'
      else
        Params := '--quiet';

      ResultCode := -1;
      ExecOk := Exec(RestoreExe, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      RestoreOk := ExecOk and (ResultCode = 0) and (not FileExists(RollbackJson));

      // Belt-and-suspenders fallback: if regproxy-rollback.json still exists, invoke restore-oem-wifi.ps1 directly.
      if (not RestoreOk) and FileExists(OemScript) and FileExists(RollbackJson) then
      begin
        Log('WARNING: justdrop-restore-wifi.exe did not clear regproxy-rollback.json (exit=' + IntToStr(ResultCode) + '); retrying restore-oem-wifi.ps1 directly.');
        PsCode := -1;
        if Exec('powershell.exe',
          '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + OemScript + '"',
          '', SW_HIDE, ewWaitUntilTerminated, PsCode) and (PsCode = 0) and (not FileExists(RollbackJson)) then
        begin
          RestoreOk := True;
          ResultCode := 0;
        end
        else if PsCode <> 0 then
        begin
          ResultCode := PsCode;
        end;
      end;

      if not RestoreOk then
      begin
        Log('ERROR: Wi-Fi restoration failed during uninstall (exit=' + IntToStr(ResultCode) + '). Aborting uninstall to preserve recovery tools and ' + RollbackJson);
        SuppressibleMsgBox(FmtMessage(CustomMessage('UninstallRestoreWifiFailed'), [IntToStr(ResultCode), RollbackJson]), mbError, MB_OK, IDOK);
        Abort;
      end;
    end
    else if FileExists(RollbackJson) then
    begin
      Log('ERROR: justdrop-restore-wifi.exe missing while ' + RollbackJson + ' still exists. Aborting uninstall.');
      SuppressibleMsgBox(FmtMessage(CustomMessage('UninstallRestoreWifiFailed'), ['-1', RollbackJson]), mbError, MB_OK, IDOK);
      Abort;
    end;

    RestoreWifiSucceeded := True;
    UnregisterClassicShellMenuFallback();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    CleanupLegacyPerUserRunKey();
    CleanupPerUserActivationDirs();

    DataDir := ExpandConstant('{commonappdata}\JustDrop');
    RollbackJson := ExpandConstant('{commonappdata}\JustDrop\regproxy-rollback.json');
    if RestoreWifiSucceeded and (not FileExists(RollbackJson)) and DirExists(DataDir) then
    begin
      DelTree(DataDir, True, True, True);
    end;
  end;
end;
