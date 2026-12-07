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
;   - SHA-256 verified {#StageDir}\firmware\{rtw89\rtw8852c_fw-1.bin,rtlwifi\rtl8821aefw_29.bin,LICENCE.rtlwifi_firmware.txt} (fetched at build time by verify-firmware.ps1; never in git)

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0-alpha.1"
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
chinesesimplified.CompCore=JustDrop 核心服务、WinUI 3 桌面端、CLI 与 USB 无线电（必选）
chinesesimplified.CompShellExt=Windows 11 资源管理器一级右键菜单（Sparse MSIX）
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
chinesesimplified.StatusRegisterShellExt=正在注册 Windows 11 资源管理器右键菜单（Sparse MSIX）...
chinesesimplified.StatusRestoreWifi=正在恢复 Windows 原厂 Wi-Fi 并清理 awdl0 防火墙规则...
chinesesimplified.StatusRemoveService=正在停止并移除 JustDropService 系统服务...
chinesesimplified.StatusUnregisterShellExt=正在注销 Windows 11 右键菜单（Sparse MSIX）...
chinesesimplified.DisclaimerNotice=JustDrop 为独立开源项目（MIT），与 Apple Inc.、Microsoft Corporation 及各无线网卡厂商无任何关联。
chinesesimplified.ErrUntrustedProgramData=出于安全保护，拒绝继续安装：已存在的目录“%1”归属于非信任账户或包含符号链接/挂载点（错误码 %2）。请以管理员身份手动移除该目录后重新运行安装程序。
chinesesimplified.ErrHardenProgramData=无法加固目录“%1”的安全权限（退出码 %2），JustDropService 后台服务可能无法正常启动。
chinesesimplified.ErrConfigureService=无法配置或注册 %1 系统服务（退出码 %2）。
chinesesimplified.ErrStartService=无法启动 %1 系统服务（退出码 %2），请查看日志文件“%3”获取详细信息。
chinesesimplified.WarnShellExtReg=Windows 11 文件右键菜单未能自动注册（退出码 %1）。未签名预览版需要开启 Windows 开发者模式，您仍可通过应用内或拖放发送文件，详情请参阅 docs/TROUBLESHOOTING.md。

; --- English ---
english.TypeFull=Full installation (recommended: includes Explorer menu & built-in PCIe Wi-Fi component)
english.TypeCompact=Compact installation (core service, WinUI 3 app & USB radio)
english.TypeCustom=Custom installation
english.CompCore=JustDrop Core Service, WinUI 3 App, CLI & USB Radio (Required)
english.CompShellExt=Windows 11 File Explorer Top-Level Context Menu (Sparse MSIX)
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
english.StatusRegisterShellExt=Registering Windows 11 File Explorer context menu (Sparse MSIX)...
english.StatusRestoreWifi=Restoring Windows OEM Wi-Fi and removing awdl0 firewall rules...
english.StatusRemoveService=Stopping and deleting JustDropService...
english.StatusUnregisterShellExt=Unregistering Windows 11 File Explorer context menu (Sparse MSIX)...
english.DisclaimerNotice=JustDrop is an independent open-source project (MIT), not affiliated with Apple Inc., Microsoft Corporation, or adapter vendors.
english.ErrUntrustedProgramData=Refusing to install: pre-existing "%1" is owned by an untrusted account or contains a symlink/reparse point (code %2). Please remove it manually as Administrator and re-run Setup.
english.ErrHardenProgramData=Failed to harden ACL on "%1" (exit code %2). JustDropService may refuse to start.
english.ErrConfigureService=Failed to configure or register %1 Windows Service (exit code %2).
english.ErrStartService=Failed to start %1 Windows Service (exit code %2). Check "%3".
english.WarnShellExtReg=Windows 11 File Explorer context menu registration returned exit code %1. Unsigned preview builds require Windows Developer Mode, or see docs/TROUBLESHOOTING.md.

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
Source: "{#RepoRoot}\driver\regproxy\scripts\restore-oem-wifi.ps1"; DestDir: "{app}\driver\regproxy\scripts"; Components: regproxy; Flags: ignoreversion
#ifdef RequireRegProxy
Source: "{#StageDir}\driver\regproxy\justdrop_regproxy.dll"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion restartreplace
Source: "{#StageDir}\driver\regproxy\regproxy.cat"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion
Source: "{#StageDir}\firmware\rtw89\rtw8852c_fw-1.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: regproxy; Flags: ignoreversion
Source: "{#StageDir}\firmware\rtlwifi\rtl8821aefw_29.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtlwifi"; Components: regproxy; Flags: ignoreversion
Source: "{#StageDir}\firmware\LICENCE.rtlwifi_firmware.txt"; DestDir: "{commonappdata}\JustDrop\firmware"; Components: regproxy; Flags: ignoreversion
#else
Source: "{#StageDir}\driver\regproxy\justdrop_regproxy.dll"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion restartreplace skipifsourcedoesntexist
Source: "{#StageDir}\driver\regproxy\regproxy.cat"; DestDir: "{app}\driver\regproxy"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\rtw89\rtw8852c_fw-1.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtw89"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\rtlwifi\rtl8821aefw_29.bin"; DestDir: "{commonappdata}\JustDrop\firmware\rtlwifi"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\firmware\LICENCE.rtlwifi_firmware.txt"; DestDir: "{commonappdata}\JustDrop\firmware"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist
#endif

; --- Licenses & Third-Party Notices ---
Source: "{#RepoRoot}\LICENSE"; DestDir: "{app}\licenses"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\licenses\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\licenses"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-radio-proto\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-radio-proto-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-radio-usb\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-radio-usb-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-radio-pcie\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-radio-pcie-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#RepoRoot}\crates\justdrop-identity\NOTICE.md"; DestDir: "{app}\licenses"; DestName: "justdrop-identity-NOTICE.md"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\licenses\WINTUN-LICENSE.txt"; DestDir: "{app}\licenses"; Components: core; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#StageDir}\licenses\LICENCE.rtlwifi_firmware.txt"; DestDir: "{app}\licenses"; Components: regproxy; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
; Mandatory standalone emergency recovery shortcut in Start Menu
Name: "{group}\{cm:RestoreWifiShortcutName}"; Filename: "{app}\justdrop-restore-wifi.exe"; Parameters: "--lang {cm:RestoreWifiLang}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallShortcutName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Registry]
; Optional silent tray auto-start at Windows sign-in (standard user HKCU Run key, zero UAC)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "JustDrop"; ValueData: """{app}\{#MyAppExeName}"" --tray"; Flags: uninsdeletevalue; Tasks: autostart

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
; STEP 1 (FIRST!): Restore Windows OEM Wi-Fi, stop radio daemons, and remove awdl0 firewall rules
Filename: "{app}\justdrop-restore-wifi.exe"; \
  Parameters: "--quiet --oem-script ""{app}\driver\regproxy\scripts\restore-oem-wifi.ps1"""; \
  RunOnceId: "JustDropRestoreWifiWithOem"; \
  Check: RegProxyRollbackScriptExists; \
  Flags: runhidden waituntilterminated

Filename: "{app}\justdrop-restore-wifi.exe"; \
  Parameters: "--quiet"; \
  RunOnceId: "JustDropRestoreWifiCore"; \
  Check: not RegProxyRollbackScriptExists; \
  Flags: runhidden waituntilterminated

; Belt-and-suspenders firewall rule cleanup (ensures zero residual rules even if service was stopped)
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop HTTPS (awdl0)' -ErrorAction SilentlyContinue; Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop mDNS (awdl0)' -ErrorAction SilentlyContinue; Get-NetFirewallRule -Group 'JustDrop AWDL' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"""; \
  RunOnceId: "JustDropRemoveFirewallRules"; \
  Flags: runhidden waituntilterminated

; STEP 2: Stop and delete JustDropService cleanly
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""if (Get-Service -Name '{#MyServiceName}' -ErrorAction SilentlyContinue) {{ sc.exe stop '{#MyServiceName}' | Out-Null; Start-Sleep -Milliseconds 800; sc.exe delete '{#MyServiceName}' | Out-Null }"""; \
  RunOnceId: "JustDropDeleteService"; \
  Flags: runhidden waituntilterminated

; STEP 3: Unregister Windows 11 Sparse MSIX File Explorer context menu
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""{app}\scripts\unregister-sparse-package.ps1"""; \
  RunOnceId: "JustDropUnregisterShellExt"; \
  Check: UnregisterShellExtScriptExists; \
  Flags: runhidden waituntilterminated

[UninstallDelete]
; Remove runtime logs, crash markers, SYSTEM per-SID DPAPI identity blobs (Issue #19), and temporary directories
Type: filesandordirs; Name: "{commonappdata}\JustDrop"
Type: filesandordirs; Name: "{sys}\config\systemprofile\AppData\Local\JustDrop"
Type: filesandordirs; Name: "{localappdata}\JustDrop\Activation"
Type: dirifempty; Name: "{localappdata}\JustDrop"
Type: dirifempty; Name: "{app}\driver\regproxy\scripts"
Type: dirifempty; Name: "{app}\driver\regproxy"
Type: dirifempty; Name: "{app}\driver"
Type: dirifempty; Name: "{app}\scripts"
Type: dirifempty; Name: "{app}\licenses"
Type: dirifempty; Name: "{app}"

[Code]
function RegProxyRollbackScriptExists(): Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\driver\regproxy\scripts\restore-oem-wifi.ps1'));
end;

function UnregisterShellExtScriptExists(): Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\scripts\unregister-sparse-package.ps1'));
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
    SuppressibleMsgBox(FmtMessage(CustomMessage('ErrHardenProgramData'), [DataDir, IntToStr(ResultCode)]), mbError, MB_OK, IDOK);
  end;
  if not Exec('icacls.exe', '"' + DataDir + '\*" /reset /T /C', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('WARNING: icacls /reset on children of ' + DataDir + ' returned exit=' + IntToStr(ResultCode));
  end;
end;

procedure RegisterAndStartJustDropService();
var
  SvcBin, SvcArgs, ScVerb, LogPath: String;
  QueryCode, ResultCode: Integer;
begin
  // Issue #13: Invoke sc.exe directly with separate `option=` and value arguments so
  // PowerShell never re-quotes `binPath=`, and report any failure visibly.
  SvcBin := ExpandConstant('{app}\justdrop-service.exe');
  SvcArgs := '{#MyServiceName} binPath= "\"' + SvcBin + '\"" start= delayed-auto DisplayName= "{#MyServiceDisplayName}" obj= LocalSystem';

  if Exec('sc.exe', 'query {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, QueryCode) and (QueryCode = 0) then
    ScVerb := 'config'
  else
    ScVerb := 'create';

  if not Exec('sc.exe', ScVerb + ' ' + SvcArgs, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('ERROR: sc.exe ' + ScVerb + ' failed (exit=' + IntToStr(ResultCode) + ')');
    SuppressibleMsgBox(FmtMessage(CustomMessage('ErrConfigureService'), ['{#MyServiceName}', IntToStr(ResultCode)]), mbError, MB_OK, IDOK);
    Exit;
  end;

  Exec('sc.exe', 'description {#MyServiceName} "Manages JustDrop AWDL radio, BLE discovery, Wi-Fi recovery watchdog, and safe AirDrop transfers without UAC prompts."', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('sc.exe', 'failure {#MyServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  if not Exec('sc.exe', 'start {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or ((ResultCode <> 0) and (ResultCode <> 1056)) then
  begin
    Log('ERROR: sc.exe start failed (exit=' + IntToStr(ResultCode) + ')');
    LogPath := ExpandConstant('{commonappdata}\JustDrop\logs\justdrop-service.log');
    SuppressibleMsgBox(FmtMessage(CustomMessage('ErrStartService'), ['{#MyServiceName}', IntToStr(ResultCode), LogPath]), mbError, MB_OK, IDOK);
  end;
end;

procedure RegisterSparseShellExtension();
var
  AppDir, ScriptPath, MsixPath, ManifestPath, Params: String;
  ResultCode: Integer;
begin
  if not WizardIsComponentSelected('shellext') then
    Exit;

  AppDir := ExpandConstant('{app}');
  ScriptPath := AppDir + '\scripts\register-sparse-package.ps1';
  MsixPath := AppDir + '\JustDrop.ShellExt.msix';
  ManifestPath := AppDir + '\AppxManifest.xml';

  if FileExists(MsixPath) then
    Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" -ExternalLocation "' + AppDir + '" -MsixPath "' + MsixPath + '"'
  else
    Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" -ExternalLocation "' + AppDir + '" -ManifestPath "' + ManifestPath + '"';

  if not ExecAsOriginalUser('powershell.exe', Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('WARNING: Sparse MSIX registration failed (exit=' + IntToStr(ResultCode) + ')');
    SuppressibleMsgBox(FmtMessage(CustomMessage('WarnShellExtReg'), [IntToStr(ResultCode)]), mbInformation, MB_OK, IDOK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    HardenProgramDataDirectory();
    RegisterAndStartJustDropService();
    RegisterSparseShellExtension();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    // Ensure tray client and service are stopped cleanly before uninstalling files and Sparse MSIX (Issue #14)
    Exec('taskkill.exe', '/F /IM JustDrop.App.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    StopJustDropServiceAndWait();
  end;
end;
