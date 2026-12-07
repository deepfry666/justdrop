package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/deepfry666/justdrop/installer/setup/internal/installer"
)

type stubPlatform struct {
	defaultDir     string
	programDataDir string
	existing       installer.ExistingInstall
	freeSpace      uint64
	running        bool
	verifyPDErr    error
	launched       string
	regWritten     bool
	regDeleted     bool
	userWiped      bool
	serviceStopped   bool
	serviceStarted   bool
	serviceRestarted bool
	wifiRestored     bool
	serviceDeleted   bool
	cmRegistered     bool
	cmUnregistered   bool
	autoStartKnown   bool
	autoStartInit    bool
	autoStartSet     *bool
	shortcuts      map[string]string
	opLog          []string
}

func (p *stubPlatform) DefaultInstallDir() string                  { return p.defaultDir }
func (p *stubPlatform) ProgramDataDir() string                     { return p.programDataDir }
func (p *stubPlatform) ExistingInstall() installer.ExistingInstall { return p.existing }
func (p *stubPlatform) FreeDiskSpace(string) (uint64, error)       { return p.freeSpace, nil }
func (p *stubPlatform) HasRunningApp(string) (bool, error)         { return p.running, nil }
func (p *stubPlatform) CloseRunningApp(string) error               { p.running = false; return nil }
func (p *stubPlatform) StopService(context.Context) error          { p.serviceStopped = true; return nil }
func (p *stubPlatform) StartService() error                        { p.serviceRestarted = true; return nil }
func (p *stubPlatform) VerifyProgramDataSafe(string) error         { return p.verifyPDErr }
func (p *stubPlatform) HardenProgramDataACL(string) error          { return nil }
func (p *stubPlatform) RegisterAndStartService(string) error       { p.serviceStarted = true; return nil }
func (p *stubPlatform) RestoreWifiAndFirewall(string) error {
	p.wifiRestored = true
	p.opLog = append(p.opLog, "restore-wifi")
	return nil
}
func (p *stubPlatform) DeleteService(context.Context) error {
	p.serviceDeleted = true
	p.opLog = append(p.opLog, "delete-service")
	return nil
}
func (p *stubPlatform) RegisterContextMenu(string) installer.ContextMenuResult {
	p.cmRegistered = true
	return installer.ContextMenuResult{Mode: "modern", Note: "已启用文件右键「使用 JustDrop 发送」菜单"}
}
func (p *stubPlatform) UnregisterContextMenu(string) error {
	p.cmUnregistered = true
	p.opLog = append(p.opLog, "unregister-context-menu")
	return nil
}
func (p *stubPlatform) CreateShortcut(lnk, target, _, _, _, _ string) error {
	if p.shortcuts == nil {
		p.shortcuts = map[string]string{}
	}
	p.shortcuts[lnk] = target
	return nil
}
func (p *stubPlatform) RemoveShortcut(lnk string) error { delete(p.shortcuts, lnk); return nil }
func (p *stubPlatform) DesktopShortcutPaths() (string, []string) {
	return "/desktop/JustDrop.lnk", []string{"/desktop/JustDrop.lnk"}
}
func (p *stubPlatform) StartMenuDir() string { return "/startmenu/JustDrop" }
func (p *stubPlatform) IsAutoStartEnabled() (bool, bool) {
	return p.autoStartInit, p.autoStartKnown
}
func (p *stubPlatform) SetAutoStart(_ string, enabled bool) error {
	v := enabled
	p.autoStartSet = &v
	return nil
}
func (p *stubPlatform) DeleteAutoStart() error { return nil }
func (p *stubPlatform) WriteUninstallRegistry(installer.Metadata, string, string) error {
	p.regWritten = true
	return nil
}
func (p *stubPlatform) DeleteUninstallRegistry() error        { p.regDeleted = true; return nil }
func (p *stubPlatform) CleanupRuntimeData(removeUser bool) error { p.userWiped = removeUser; return nil }
func (p *stubPlatform) LaunchAppUnelevated(exe string) error  { p.launched = exe; return nil }
func (p *stubPlatform) ScheduleSelfDeleteDir(string) error    { return nil }
func (p *stubPlatform) RefreshShellIcons(...string)           {}

func makeTestBundle(t *testing.T) *installer.Bundle {
	t.Helper()
	tmp := t.TempDir()
	stage := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{installer.ExeName, installer.ServiceExeName, installer.RestoreWifiExeName} {
		if err := os.WriteFile(filepath.Join(stage, f), []byte("justdrop-bin-"+f), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	payload, meta, err := installer.PackPayload(stage, installer.Metadata{Version: "0.2.0", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	stub := filepath.Join(tmp, "stub.exe")
	if err := os.WriteFile(stub, []byte("stub-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(tmp, "JustDrop-Setup-0.2.0-x64.exe")
	if err := installer.AppendBundle(stub, out, payload, meta); err != nil {
		t.Fatal(err)
	}
	b, err := installer.OpenBundle(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func waitScreen(t *testing.T, s *setupApp, tt *ui.Tester, want setupScreen) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		got := s.screen
		s.mu.Unlock()
		if got == want {
			tt.Frame()
			return
		}
		time.Sleep(10 * time.Millisecond)
		tt.Frame()
	}
	s.mu.Lock()
	got := s.screen
	errMsg := s.errMsg
	s.mu.Unlock()
	t.Fatalf("timed out waiting for screen %v, got %v (err=%q)", want, got, errMsg)
}

func TestParseCLIArgsInnoAndModernFlags(t *testing.T) {
	// 1. Legacy Inno Setup in-app auto-updater flags must enable silent + closeApps + auto-relaunch.
	inno := parseCLIArgs(`C:\Temp\JustDrop-Setup-0.2.0-x64.exe`, []string{"/SP-", "/SILENT", "/CLOSEAPPLICATIONS"})
	if !inno.silent || !inno.innoSilent || !inno.closeApps || !inno.launch || inno.uninstall {
		t.Fatalf("unexpected Inno silent args: %+v", inno)
	}

	// 2. /VERYSILENT with /DIR="..." and /NORESTART suppresses msgboxes and relaunch.
	very := parseCLIArgs(`C:\Temp\JustDrop-Setup-0.2.0-x64.exe`, []string{"/VERYSILENT", `/DIR="D:\Apps\JustDrop"`, "/NORESTART"})
	if !very.silent || !very.suppressMsgBoxes || very.launch || very.dir != `D:\Apps\JustDrop` {
		t.Fatalf("unexpected VERYSILENT args: %+v", very)
	}

	// 3. Modern flags with explicit --launch.
	mod := parseCLIArgs(`C:\Temp\JustDrop-Setup-0.2.0-x64.exe`, []string{"/S", "--launch", "--dir=E:\\JustDrop"})
	if !mod.silent || !mod.launch || mod.uninstall || mod.dir != `E:\JustDrop` {
		t.Fatalf("unexpected modern args: %+v", mod)
	}

	// 4. Modern -s without --launch does NOT launch.
	modNoLaunch := parseCLIArgs(`C:\Temp\JustDrop-Setup-0.2.0-x64.exe`, []string{"-s", "--dir", `D:\JD`})
	if !modNoLaunch.silent || modNoLaunch.launch || modNoLaunch.dir != `D:\JD` {
		t.Fatalf("unexpected -s args: %+v", modNoLaunch)
	}

	// 5. Uninstall.exe filename auto-enables uninstall mode; --uninstall never launches.
	u := parseCLIArgs(`C:\Program Files\JustDrop\Uninstall.exe`, []string{"/SILENT", "--remove-data"})
	if !u.uninstall || !u.silent || u.launch || !u.removeUserData {
		t.Fatalf("unexpected Uninstall.exe args: %+v", u)
	}
}

func TestRunSilentInnoUpgradeAndUninstall(t *testing.T) {
	bundle := makeTestBundle(t)
	dest := filepath.Join(t.TempDir(), "JustDrop")
	pdDir := filepath.Join(t.TempDir(), "ProgramData", "JustDrop")
	plat := &stubPlatform{
		defaultDir:     dest,
		programDataDir: pdDir,
		existing:       installer.ExistingInstall{Found: true, InstallDir: dest, Version: "0.1.0-alpha.1", LegacyInno: true},
		running:        true,
	}

	// In-app auto-updater invocation: /SP- /SILENT /CLOSEAPPLICATIONS
	cli := parseCLIArgs("JustDrop-Setup-0.2.0-x64.exe", []string{"/SP-", "/SILENT", "/CLOSEAPPLICATIONS"})
	if err := runSilent(cli, bundle, plat); err != nil {
		t.Fatalf("runSilent Inno upgrade failed: %v", err)
	}
	if !plat.serviceStopped || !plat.serviceStarted || !plat.regWritten || !plat.cmRegistered {
		t.Fatalf("expected service+registry+contextmenu configured: %+v", plat)
	}
	wantExe := filepath.Join(dest, installer.ExeName)
	if plat.launched != wantExe {
		t.Fatalf("expected auto-relaunch of %q after /SILENT upgrade, got %q", wantExe, plat.launched)
	}
	// Silent upgrade should preserve existing auto-start choice (ConfigureAutoStart=false).
	if plat.autoStartSet != nil {
		t.Fatalf("silent upgrade should preserve user auto-start choice, got %v", *plat.autoStartSet)
	}

	// Silent install with /S (no --launch) must not launch.
	plat2 := &stubPlatform{defaultDir: dest, programDataDir: pdDir}
	if err := runSilent(parseCLIArgs("setup.exe", []string{"/S", "--dir=" + dest}), bundle, plat2); err != nil {
		t.Fatalf("runSilent /S failed: %v", err)
	}
	if plat2.launched != "" {
		t.Fatalf("unexpected launch on /S without --launch: %q", plat2.launched)
	}

	// Silent failure logs error and relaunches preserved old version.
	origNotify := notifySilentErrorFn
	origLogDir := silentErrorLogDirFn
	logDir := t.TempDir()
	var notifiedTitle string
	notifySilentErrorFn = func(title, _ string) { notifiedTitle = title }
	silentErrorLogDirFn = func() string { return logDir }
	defer func() {
		notifySilentErrorFn = origNotify
		silentErrorLogDirFn = origLogDir
	}()

	platFail := &stubPlatform{
		defaultDir:     dest,
		programDataDir: pdDir,
		verifyPDErr:    errors.New("untrusted owner"),
	}
	if err := runSilent(cli, bundle, platFail); err == nil {
		t.Fatal("expected silent install failure when ProgramData check fails")
	}
	if !platFail.serviceRestarted {
		t.Fatalf("expected existing JustDropService to be restarted on silent upgrade failure")
	}
	if platFail.launched != wantExe {
		t.Fatalf("expected relaunch of preserved existing app on failure, got %q", platFail.launched)
	}
	if notifiedTitle == "" {
		t.Fatalf("expected error notification on /SILENT failure")
	}
	if _, err := os.Stat(filepath.Join(logDir, "setup-error.log")); err != nil {
		t.Fatalf("expected setup-error.log written: %v", err)
	}

	// Silent uninstall executes safe Wi-Fi restore + service removal.
	platUn := &stubPlatform{defaultDir: dest, programDataDir: pdDir, existing: installer.ExistingInstall{Found: true, InstallDir: dest}}
	if err := runSilent(cliArgs{silent: true, uninstall: true, removeUserData: true, dir: dest}, nil, platUn); err != nil {
		t.Fatalf("runSilent uninstall failed: %v", err)
	}
	if !platUn.wifiRestored || !platUn.serviceDeleted || !platUn.cmUnregistered || !platUn.regDeleted || !platUn.userWiped {
		t.Fatalf("incomplete silent uninstall: %+v", platUn)
	}
}

func TestInstallerUIChineseReadyCustomOptionsAndFlow(t *testing.T) {
	bundle := makeTestBundle(t)
	dest := filepath.Join(t.TempDir(), "JustDrop")
	pdDir := filepath.Join(t.TempDir(), "ProgramData", "JustDrop")
	plat := &stubPlatform{
		defaultDir:     dest,
		programDataDir: pdDir,
		freeSpace:      128 << 30,
		running:        true,
	}
	s := newSetupApp(cliArgs{}, bundle, plat)
	s.dark = true
	s.themePicked = true
	var quitCalled bool
	var openedURL string
	s.quitFn = func() { quitCalled = true }
	s.openURLFn = func(u string) { openedURL = u }

	tt := ui.NewTester(s.view, winWidth, winHeight)

	// 1. Verify product highlights, CTA, custom toggle, and MIT license link are visible.
	for _, want := range []string{
		"JustDrop",
		"v0.2.0",
		"Windows 电脑",
		"iPhone / iPad / Mac",
		"原生隔空投送",
		"本地直连免流量",
		"万物一键互传",
		"自动守护网络",
		"立即安装",
		"自定义安装选项",
		"MIT 开源协议",
	} {
		if !tt.HasText(want) {
			t.Fatalf("missing expected install UI text %q; got %q", want, tt.Texts())
		}
	}

	// 2. Verify zero technical jargon leaked to end users.
	allText := strings.Join(tt.Texts(), " ")
	for _, jargon := range []string{"Sparse MSIX", "UMDF", "regproxy", "awdl0", "fe80::"} {
		if strings.Contains(strings.ToLower(allText), strings.ToLower(jargon)) {
			t.Fatalf("user-facing UI leaked technical jargon %q: %q", jargon, allText)
		}
	}

	// 3. Click MIT license link and verify external URL callback.
	if err := tt.Click("MIT 开源协议"); err != nil {
		t.Fatal(err)
	}
	if openedURL != installer.LicenseURL {
		t.Fatalf("openedURL = %q, want %q", openedURL, installer.LicenseURL)
	}

	// 4. Expand custom options and verify natural Chinese options + right-click context menu.
	if err := tt.Click("自定义安装选项"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(450 * time.Millisecond)
	for _, want := range []string{
		"开机自动静默运行",
		"创建桌面快捷方式",
		"添加文件右键「使用 JustDrop 发送」菜单",
		"浏览…",
	} {
		if !tt.HasText(want) {
			t.Fatalf("custom options missing %q; texts=%q", want, tt.Texts())
		}
	}
	// Verify expanded options stay within window bounds (no vertical overflow).
	if r, ok := tt.Find("添加文件右键「使用 JustDrop 发送」菜单"); !ok || r.Y+r.H > winHeight {
		t.Fatalf("custom options overflowed window height %d: ok=%v rect=%+v", winHeight, ok, r)
	}

	// Check Chinese context menu on directory text input.
	r, ok := tt.Find("安装目录")
	if !ok {
		t.Fatalf("install directory input not found")
	}
	tt.RightClickAt(r.X+r.W/2, r.Y+r.H/2)
	tt.Frame()
	if !slices.Contains(tt.Menu(), "全选") {
		t.Fatalf("expected Chinese in-app context menu on path input, menu=%q", tt.Menu())
	}
	tt.CloseMenu()
	tt.Frame()

	// 5. Start install -> running-app prompt -> confirm close -> install done -> launch unelevated & quit.
	if err := tt.Click("立即安装"); err != nil {
		t.Fatal(err)
	}
	waitScreen(t, s, tt, screenConfirmClose)
	if !tt.HasText("检测到 JustDrop 正在运行") {
		t.Fatalf("expected running-app prompt, texts=%q", tt.Texts())
	}
	if err := tt.Click("关闭 JustDrop 并继续"); err != nil {
		t.Fatal(err)
	}
	waitScreen(t, s, tt, screenInstallDone)
	if !tt.HasText("JustDrop 安装完成") || !plat.regWritten || !plat.serviceStarted {
		t.Fatalf("expected install complete, texts=%q reg=%v svc=%v", tt.Texts(), plat.regWritten, plat.serviceStarted)
	}
	if err := tt.Click("立即启动 JustDrop"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !quitCalled || plat.launched != filepath.Join(dest, installer.ExeName) {
		t.Fatalf("expected unelevated launch & quit: quit=%v launched=%q", quitCalled, plat.launched)
	}
}

func TestUpgradeBannerExpandedCustomLayoutFitsWindow(t *testing.T) {
	bundle := makeTestBundle(t)
	dest := filepath.Join(t.TempDir(), "JustDrop")
	plat := &stubPlatform{
		defaultDir:     dest,
		programDataDir: filepath.Join(t.TempDir(), "pd"),
		existing:       installer.ExistingInstall{Found: true, InstallDir: dest, Version: "0.1.0-alpha.1"},
		freeSpace:      64 << 30,
	}
	s := newSetupApp(cliArgs{}, bundle, plat)
	s.dark = false
	s.themePicked = true
	tt := ui.NewTester(s.view, winWidth, winHeight)

	if !tt.HasText("立即升级") {
		t.Fatalf("expected 立即升级 CTA when existing install found, texts=%q", tt.Texts())
	}
	if err := tt.Click("自定义安装选项"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(450 * time.Millisecond)

	if r, ok := tt.Find("MIT 开源协议"); !ok || r.Y+r.H > winHeight {
		t.Fatalf("footer overflowed window height %d with upgrade banner + custom panel: ok=%v rect=%+v", winHeight, ok, r)
	}
}

func TestUninstallerUIFlowAndSafeOrder(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "JustDrop")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, installer.ExeName), []byte("exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	plat := &stubPlatform{
		defaultDir:     dest,
		programDataDir: filepath.Join(t.TempDir(), "pd"),
		existing:       installer.ExistingInstall{Found: true, InstallDir: dest, Version: "0.2.0"},
	}
	s := newSetupApp(cliArgs{uninstall: true}, nil, plat)
	s.dark = false
	s.themePicked = true
	tt := ui.NewTester(s.view, winWidth, winHeight)

	if !tt.HasText("卸载 JustDrop") || !tt.HasText("同时清除本机设置与记录") || !tt.HasText("确认卸载") {
		t.Fatalf("missing expected uninstall screen texts: %q", tt.Texts())
	}
	if err := tt.Click("确认卸载"); err != nil {
		t.Fatal(err)
	}
	waitScreen(t, s, tt, screenUninstallDone)
	if !tt.HasText("已卸载 JustDrop") || !plat.wifiRestored || !plat.serviceDeleted || !plat.regDeleted {
		t.Fatalf("expected uninstall complete, texts=%q plat=%+v", tt.Texts(), plat)
	}
	if slices.Index(plat.opLog, "restore-wifi") >= slices.Index(plat.opLog, "delete-service") {
		t.Fatalf("expected restore-wifi before delete-service, got %v", plat.opLog)
	}
}

func TestThemeToggleAndErrorRetryScreen(t *testing.T) {
	plat := &stubPlatform{defaultDir: t.TempDir(), programDataDir: filepath.Join(t.TempDir(), "pd")}
	s := newSetupApp(cliArgs{}, nil, plat) // nil bundle triggers error screen on install click
	s.dark = false
	s.themePicked = true
	tt := ui.NewTester(s.view, winWidth, winHeight)

	// Toggle light -> dark theme via titlebar button.
	if err := tt.Click("切换到深色主题"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !s.dark {
		t.Fatalf("expected theme toggle to switch to dark mode")
	}

	// Click install with nil bundle -> error screen -> retry returns to install ready.
	if err := tt.Click("立即安装"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("安装未能完成") || !tt.HasText("重试") {
		t.Fatalf("expected error screen, texts=%q", tt.Texts())
	}
	if err := tt.Click("重试"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("立即安装") {
		t.Fatalf("expected retry to return to install ready screen, texts=%q", tt.Texts())
	}
}

func TestGUIUpgradePreservesDisabledAutoStart(t *testing.T) {
	bundle := makeTestBundle(t)
	dest := filepath.Join(t.TempDir(), "JustDrop")
	pdDir := filepath.Join(t.TempDir(), "pd")
	plat := &stubPlatform{
		defaultDir:     dest,
		programDataDir: pdDir,
		existing:       installer.ExistingInstall{Found: true, InstallDir: dest, Version: "0.1.0-alpha.1"},
		autoStartKnown: true,
		autoStartInit:  false, // user previously disabled auto-start
		freeSpace:      64 << 30,
	}
	s := newSetupApp(cliArgs{}, bundle, plat)
	if s.autoStart {
		t.Fatalf("expected GUI upgrade to preserve disabled auto-start preference")
	}
	s.dark = true
	s.themePicked = true
	tt := ui.NewTester(s.view, winWidth, winHeight)
	if err := tt.Click("立即升级"); err != nil {
		t.Fatal(err)
	}
	waitScreen(t, s, tt, screenInstallDone)
	if plat.autoStartSet != nil && *plat.autoStartSet {
		t.Fatalf("upgrade unexpectedly re-enabled auto-start")
	}
}
