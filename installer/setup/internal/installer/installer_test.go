package installer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakePlatform struct {
	defaultDir      string
	programDataDir  string
	existing        ExistingInstall
	freeSpace       uint64
	running         bool
	closedRunning   bool
	verifyPDErr     error
	hardenACLErr    error
	registerSvcErr  error
	stopSvcCalls    int
	startSvcCalls   int
	hardenACLCalls  int
	registerSvcDir  string
	deleteSvcCalls  int
	restoreWifiDir  string
	restoreWifiErr  error
	contextMenuRes  ContextMenuResult
	contextMenuDir  string
	unregContextDir string
	startMenuDir    string
	desktopPrimary  string
	desktopAll      []string
	shortcuts       map[string]string
	shortcutArgs    map[string]string
	autoStartKnown  bool
	autoStartInit   bool
	autoStartSet    *bool
	autoStartExe    string
	autoStartDel    bool
	regWritten      bool
	regIcon         string
	regDeleted      bool
	runtimeCleaned  bool
	userDataWiped   bool
	launchedExe     string
	selfDeleteDir   string
	refreshedPaths  []string
	opLog           []string
}

func (f *fakePlatform) DefaultInstallDir() string        { return f.defaultDir }
func (f *fakePlatform) ProgramDataDir() string           { return f.programDataDir }
func (f *fakePlatform) ExistingInstall() ExistingInstall { return f.existing }
func (f *fakePlatform) FreeDiskSpace(string) (uint64, error) {
	return f.freeSpace, nil
}
func (f *fakePlatform) HasRunningApp(string) (bool, error) { return f.running, nil }
func (f *fakePlatform) CloseRunningApp(string) error {
	f.opLog = append(f.opLog, "close-app")
	f.closedRunning = true
	f.running = false
	return nil
}
func (f *fakePlatform) StopService(context.Context) error {
	f.opLog = append(f.opLog, "stop-service")
	f.stopSvcCalls++
	return nil
}
func (f *fakePlatform) StartService() error {
	f.opLog = append(f.opLog, "start-service")
	f.startSvcCalls++
	return nil
}
func (f *fakePlatform) VerifyProgramDataSafe(string) error {
	f.opLog = append(f.opLog, "verify-programdata")
	return f.verifyPDErr
}
func (f *fakePlatform) HardenProgramDataACL(string) error {
	f.opLog = append(f.opLog, "harden-acl")
	f.hardenACLCalls++
	return f.hardenACLErr
}
func (f *fakePlatform) RegisterAndStartService(dir string) error {
	f.opLog = append(f.opLog, "register-service")
	f.registerSvcDir = dir
	return f.registerSvcErr
}
func (f *fakePlatform) RestoreWifiAndFirewall(dir string) error {
	f.opLog = append(f.opLog, "restore-wifi")
	f.restoreWifiDir = dir
	return f.restoreWifiErr
}
func (f *fakePlatform) DeleteService(context.Context) error {
	f.opLog = append(f.opLog, "delete-service")
	f.deleteSvcCalls++
	return nil
}
func (f *fakePlatform) RegisterContextMenu(dir string) ContextMenuResult {
	f.opLog = append(f.opLog, "register-context-menu")
	f.contextMenuDir = dir
	if f.contextMenuRes.Mode != "" {
		return f.contextMenuRes
	}
	return ContextMenuResult{Mode: "modern", Note: "已启用文件右键「使用 JustDrop 发送」菜单"}
}
func (f *fakePlatform) UnregisterContextMenu(dir string) error {
	f.opLog = append(f.opLog, "unregister-context-menu")
	f.unregContextDir = dir
	return nil
}
func (f *fakePlatform) CreateShortcut(lnkPath, targetExe, args, _, _, _ string) error {
	if f.shortcuts == nil {
		f.shortcuts = map[string]string{}
	}
	if f.shortcutArgs == nil {
		f.shortcutArgs = map[string]string{}
	}
	f.shortcuts[lnkPath] = targetExe
	f.shortcutArgs[lnkPath] = args
	return nil
}
func (f *fakePlatform) RemoveShortcut(lnkPath string) error {
	delete(f.shortcuts, lnkPath)
	delete(f.shortcutArgs, lnkPath)
	return nil
}
func (f *fakePlatform) DesktopShortcutPaths() (string, []string) {
	if f.desktopPrimary != "" {
		all := f.desktopAll
		if len(all) == 0 {
			all = []string{f.desktopPrimary}
		}
		return f.desktopPrimary, all
	}
	return "/fake/Desktop/JustDrop.lnk", []string{"/fake/Desktop/JustDrop.lnk"}
}
func (f *fakePlatform) StartMenuDir() string {
	if f.startMenuDir != "" {
		return f.startMenuDir
	}
	return "/fake/StartMenu/JustDrop"
}
func (f *fakePlatform) IsAutoStartEnabled() (bool, bool) {
	return f.autoStartInit, f.autoStartKnown
}
func (f *fakePlatform) SetAutoStart(exePath string, enabled bool) error {
	f.opLog = append(f.opLog, "set-autostart")
	v := enabled
	f.autoStartSet = &v
	f.autoStartExe = exePath
	return nil
}
func (f *fakePlatform) DeleteAutoStart() error {
	f.opLog = append(f.opLog, "delete-autostart")
	f.autoStartDel = true
	return nil
}
func (f *fakePlatform) WriteUninstallRegistry(_ Metadata, _, iconLocation string) error {
	f.opLog = append(f.opLog, "write-uninstall-reg")
	f.regWritten = true
	f.regIcon = iconLocation
	return nil
}
func (f *fakePlatform) DeleteUninstallRegistry() error {
	f.opLog = append(f.opLog, "delete-uninstall-reg")
	f.regDeleted = true
	return nil
}
func (f *fakePlatform) CleanupRuntimeData(removeUserData bool) error {
	f.opLog = append(f.opLog, "cleanup-runtime")
	f.runtimeCleaned = true
	f.userDataWiped = removeUserData
	return nil
}
func (f *fakePlatform) LaunchAppUnelevated(exe string) error {
	f.launchedExe = exe
	return nil
}
func (f *fakePlatform) ScheduleSelfDeleteDir(dir string) error {
	f.opLog = append(f.opLog, "schedule-self-delete")
	f.selfDeleteDir = dir
	return nil
}
func (f *fakePlatform) RefreshShellIcons(paths ...string) {
	f.refreshedPaths = append(f.refreshedPaths, paths...)
}

func makeSamplePNG(t *testing.T, sz int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, sz, sz))
	for y := range sz {
		for x := range sz {
			img.SetRGBA(x, y, color.RGBA{R: 10, G: 132, B: 255, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func buildTestBundleWithFiles(t *testing.T, files map[string][]byte, version string) (*Bundle, string) {
	t.Helper()
	tmp := t.TempDir()
	stage := filepath.Join(tmp, "stage")
	for rel, data := range files {
		writeFile(t, filepath.Join(stage, filepath.FromSlash(rel)), data)
	}
	payload, meta, err := PackPayload(stage, Metadata{Version: version, Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	stub := filepath.Join(tmp, "stub.exe")
	writeFile(t, stub, []byte("MZ-STUB-BYTES-1234567890"))
	out := filepath.Join(tmp, "JustDrop-Setup-"+version+"-x64.exe")
	if err := AppendBundle(stub, out, payload, meta); err != nil {
		t.Fatal(err)
	}
	b, err := OpenBundle(out)
	if err != nil {
		t.Fatal(err)
	}
	return b, out
}

func TestStructuredStagePackInstallUninstallRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	stage := filepath.Join(tmp, "stage")
	writeFile(t, filepath.Join(stage, "app", ExeName), []byte("winui3-app-exe"))
	writeFile(t, filepath.Join(stage, "app", "Strings", "zh-CN", "Resources.resw"), []byte("<root/>"))
	writeFile(t, filepath.Join(stage, "bin", ServiceExeName), []byte("service-exe"))
	writeFile(t, filepath.Join(stage, "bin", RestoreWifiExeName), []byte("restore-wifi-exe"))
	writeFile(t, filepath.Join(stage, "bin", RadioUsbExeName), []byte("radio-usb-exe"))
	writeFile(t, filepath.Join(stage, "bin", RadioPcieExeName), []byte("radio-pcie-exe"))
	writeFile(t, filepath.Join(stage, "bin", CliExeName), []byte("cli-exe"))
	writeFile(t, filepath.Join(stage, "bin", "justdrop_shell_ext.dll"), []byte("shellext-dll"))
	writeFile(t, filepath.Join(stage, "bin", "wintun.dll"), []byte("wintun-dll"))
	writeFile(t, filepath.Join(stage, "msix", "JustDrop.ShellExt.msix"), []byte("msix-pkg"))
	writeFile(t, filepath.Join(stage, "driver", "regproxy", "justdrop_regproxy.dll"), []byte("regproxy-dll"))
	writeFile(t, filepath.Join(stage, "driver", "regproxy", "scripts", "restore-oem-wifi.ps1"), []byte("# restore"))
	writeFile(t, filepath.Join(stage, "firmware", "rtw89", "rtw8852c_fw-1.bin"), []byte("fw-8852c"))
	writeFile(t, filepath.Join(stage, "firmware", "LICENCE.rtlwifi_firmware.txt"), []byte("fw-license"))
	writeFile(t, filepath.Join(stage, "licenses", "THIRD_PARTY_NOTICES.md"), []byte("# notices"))
	writeFile(t, filepath.Join(stage, "scripts", "register-sparse-package.ps1"), []byte("# reg"))
	// Stale setup executable in stage must be skipped.
	writeFile(t, filepath.Join(stage, "bin", "JustDrop-Setup-0.1.0-x64.exe"), []byte("ignore-me"))

	payload, meta, err := PackPayload(stage, Metadata{Version: "0.2.0", Arch: "amd64"})
	if err != nil {
		t.Fatalf("PackPayload: %v", err)
	}
	if meta.FileCount != 16 {
		t.Fatalf("FileCount = %d, want 16", meta.FileCount)
	}

	stubBytes := []byte("MZ-JUSTDROP-STUB-HEADER")
	stubPath := filepath.Join(tmp, "stub.exe")
	writeFile(t, stubPath, stubBytes)
	bundlePath := filepath.Join(tmp, "JustDrop-Setup-0.2.0-x64.exe")
	if err := AppendBundle(stubPath, bundlePath, payload, meta); err != nil {
		t.Fatalf("AppendBundle: %v", err)
	}

	bundle, err := OpenBundle(bundlePath)
	if err != nil {
		t.Fatalf("OpenBundle: %v", err)
	}
	if bundle.StubSize != int64(len(stubBytes)) {
		t.Fatalf("StubSize = %d, want %d", bundle.StubSize, len(stubBytes))
	}

	// Non-empty chosen dir must get OwnFolder /JustDrop suffix.
	chosen := filepath.Join(tmp, "ProgramFiles")
	writeFile(t, filepath.Join(chosen, "other-app.txt"), []byte("keep"))
	pdDir := filepath.Join(tmp, "ProgramData", "JustDrop")

	plat := &fakePlatform{
		defaultDir:     filepath.Join(tmp, "default"),
		programDataDir: pdDir,
		freeSpace:      10 << 30,
		running:        true,
	}

	// First attempt without ForceCloseRunning must return ErrAppRunning.
	_, err = Install(context.Background(), bundle, plat, InstallOptions{
		InstallDir:         chosen,
		DesktopShortcut:    true,
		StartMenuShortcut:  true,
		AutoStart:          true,
		ConfigureAutoStart: true,
		ContextMenu:        true,
		IconPNG:            makeSamplePNG(t, 64),
	}, nil)
	if !errors.Is(err, ErrAppRunning) {
		t.Fatalf("expected ErrAppRunning, got %v", err)
	}

	res, err := Install(context.Background(), bundle, plat, InstallOptions{
		InstallDir:         chosen,
		DesktopShortcut:    true,
		StartMenuShortcut:  true,
		AutoStart:          true,
		ConfigureAutoStart: true,
		ContextMenu:        true,
		ForceCloseRunning:  true,
		IconPNG:            makeSamplePNG(t, 64),
	}, nil)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	finalDir := res.InstallDir
	if finalDir != filepath.Join(chosen, AppName) {
		t.Fatalf("finalDir = %q, want %q", finalDir, filepath.Join(chosen, AppName))
	}

	// Verify flattened binaries, ShellExt rename, MSIX, driver, scripts, and firmware routing.
	for _, check := range [][2]string{
		{filepath.Join(finalDir, ExeName), "winui3-app-exe"},
		{filepath.Join(finalDir, ServiceExeName), "service-exe"},
		{filepath.Join(finalDir, ShellExtDllName), "shellext-dll"},
		{filepath.Join(finalDir, "JustDrop.ShellExt.msix"), "msix-pkg"},
		{filepath.Join(finalDir, "Strings", "zh-CN", "Resources.resw"), "<root/>"},
		{filepath.Join(finalDir, "driver", "regproxy", "justdrop_regproxy.dll"), "regproxy-dll"},
		{filepath.Join(finalDir, "licenses", "THIRD_PARTY_NOTICES.md"), "# notices"},
		{filepath.Join(pdDir, "firmware", "rtw89", "rtw8852c_fw-1.bin"), "fw-8852c"},
		{filepath.Join(pdDir, "firmware", "LICENCE.rtlwifi_firmware.txt"), "fw-license"},
	} {
		got, err := os.ReadFile(check[0])
		if err != nil || string(got) != check[1] {
			t.Fatalf("file %s = %q (err=%v), want %q", check[0], got, err, check[1])
		}
	}

	// Uninstall.exe must equal stripped stub and carry no payload.
	uninstPath := filepath.Join(finalDir, UninstallExeName)
	gotStub, err := os.ReadFile(uninstPath)
	if err != nil || !bytes.Equal(gotStub, stubBytes) {
		t.Fatalf("Uninstall.exe mismatch: %q err=%v", gotStub, err)
	}
	if _, err := OpenBundle(uninstPath); !errors.Is(err, ErrNoPayload) {
		t.Fatalf("expected ErrNoPayload on Uninstall.exe, got %v", err)
	}

	// Verify service, ACL (hardened both before and after firmware extraction),
	// shortcuts (3 Start Menu + 1 Desktop = 4), auto-start, registry, context menu.
	if plat.stopSvcCalls == 0 || plat.hardenACLCalls != 2 || plat.registerSvcDir != finalDir {
		t.Fatalf("service/ACL not configured: stop=%d acl=%d svcDir=%q", plat.stopSvcCalls, plat.hardenACLCalls, plat.registerSvcDir)
	}
	idxVerify := slices.Index(plat.opLog, "verify-programdata")
	idxHarden := slices.Index(plat.opLog, "harden-acl")
	if idxVerify < 0 || idxHarden < 0 || idxVerify >= idxHarden {
		t.Fatalf("expected verify-programdata before harden-acl, got %v", plat.opLog)
	}
	if len(plat.shortcuts) != 4 {
		t.Fatalf("expected 4 shortcuts (3 Start Menu + 1 Desktop), got %d: %+v", len(plat.shortcuts), plat.shortcuts)
	}
	restoreLnk := filepath.Join(plat.StartMenuDir(), RestoreWifiShortcutName+".lnk")
	if plat.shortcutArgs[restoreLnk] != "--lang zh-CN" {
		t.Fatalf("restore wifi shortcut args = %q, want --lang zh-CN", plat.shortcutArgs[restoreLnk])
	}
	if plat.autoStartSet == nil || !*plat.autoStartSet || plat.autoStartExe != filepath.Join(finalDir, ExeName) {
		t.Fatalf("autoStart not set properly: set=%v exe=%q", plat.autoStartSet, plat.autoStartExe)
	}
	if !plat.regWritten || plat.contextMenuDir != finalDir || res.ContextMenu.Mode != "modern" {
		t.Fatalf("registry/context menu mismatch: reg=%v cmDir=%q cmRes=%+v", plat.regWritten, plat.contextMenuDir, res.ContextMenu)
	}

	// Drop an unrelated user file inside finalDir to verify uninstall preserves it.
	writeFile(t, filepath.Join(finalDir, "user-note.txt"), []byte("keep-me"))

	// Reset opLog and test safe Uninstall ordering.
	plat.opLog = nil
	if err := Uninstall(context.Background(), plat, UninstallOptions{
		InstallDir:     finalDir,
		RemoveUserData: true,
	}, nil); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}

	// Verify strict uninstall safety ordering: restore-wifi BEFORE delete-service BEFORE unregister-context-menu.
	idxRestore := slices.Index(plat.opLog, "restore-wifi")
	idxDeleteSvc := slices.Index(plat.opLog, "delete-service")
	idxUnregCM := slices.Index(plat.opLog, "unregister-context-menu")
	if idxRestore < 0 || idxDeleteSvc < 0 || idxUnregCM < 0 {
		t.Fatalf("missing required uninstall steps in opLog: %v", plat.opLog)
	}
	if !(idxRestore < idxDeleteSvc && idxDeleteSvc < idxUnregCM) {
		t.Fatalf("unsafe uninstall order: expected restore-wifi < delete-service < unregister-context-menu, got %v", plat.opLog)
	}
	if !plat.regDeleted || !plat.autoStartDel || !plat.runtimeCleaned || !plat.userDataWiped || plat.selfDeleteDir != finalDir || len(plat.shortcuts) != 0 {
		t.Fatalf("unexpected post-uninstall state: regDel=%v autoDel=%v rt=%v userWiped=%v selfDel=%q shortcuts=%v",
			plat.regDeleted, plat.autoStartDel, plat.runtimeCleaned, plat.userDataWiped, plat.selfDeleteDir, plat.shortcuts)
	}
	if _, err := os.Stat(filepath.Join(finalDir, "user-note.txt")); err != nil {
		t.Fatalf("unrelated user file should be preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(finalDir, ExeName)); !os.IsNotExist(err) {
		t.Fatalf("JustDrop.App.exe should be deleted, err=%v", err)
	}
}

func TestPackStagePayloadSupplementsFromRepoRoot(t *testing.T) {
	tmp := t.TempDir()
	stage := filepath.Join(tmp, "stage")
	repo := filepath.Join(tmp, "repo")
	writeFile(t, filepath.Join(stage, "app", ExeName), []byte("app"))
	writeFile(t, filepath.Join(repo, "ui", "JustDrop.ShellExt", "AppxManifest.xml"), []byte("<Package/>"))
	writeFile(t, filepath.Join(repo, "ui", "JustDrop.ShellExt", "Assets", "StoreLogo.png"), []byte("png"))
	writeFile(t, filepath.Join(repo, "ui", "JustDrop.ShellExt", "scripts", "register-sparse-package.ps1"), []byte("# reg"))
	writeFile(t, filepath.Join(repo, "ui", "JustDrop.ShellExt", "win10-fallback.reg"), []byte("REG"))
	writeFile(t, filepath.Join(repo, "LICENSE"), []byte("MIT"))

	payload, meta, err := PackStagePayload(stage, repo, Metadata{Version: "0.1.0", Arch: "amd64"})
	if err != nil {
		t.Fatalf("PackStagePayload: %v", err)
	}
	if meta.FileCount != 6 {
		t.Fatalf("FileCount = %d, want 6", meta.FileCount)
	}
	stub := filepath.Join(tmp, "stub.exe")
	writeFile(t, stub, []byte("STUB"))
	out := filepath.Join(tmp, "setup.exe")
	if err := AppendBundle(stub, out, payload, meta); err != nil {
		t.Fatal(err)
	}
	b, err := OpenBundle(out)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(tmp, "install")
	plat := &fakePlatform{defaultDir: dest, programDataDir: filepath.Join(tmp, "pd"), freeSpace: 10 << 30}
	if _, err := Install(context.Background(), b, plat, InstallOptions{InstallDir: dest}, nil); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		"AppxManifest.xml",
		filepath.Join("Assets", "StoreLogo.png"),
		filepath.Join("scripts", "register-sparse-package.ps1"),
		filepath.Join("scripts", "win10-fallback.reg"),
		filepath.Join("licenses", "LICENSE"),
	} {
		if _, err := os.Stat(filepath.Join(dest, rel)); err != nil {
			t.Fatalf("expected repo-supplemented file %s: %v", rel, err)
		}
	}
}

func TestInstallRejectsUntrustedProgramDataBeforeTouchingDisk(t *testing.T) {
	b, _ := buildTestBundleWithFiles(t, map[string][]byte{
		ExeName:        []byte("app"),
		ServiceExeName: []byte("svc"),
	}, "0.2.0")
	dest := filepath.Join(t.TempDir(), "JustDrop")
	plat := &fakePlatform{
		defaultDir:     dest,
		programDataDir: filepath.Join(t.TempDir(), "pd"),
		freeSpace:      10 << 30,
		verifyPDErr:    errors.New("出于安全保护，检测到非信任账户所有目录"),
	}
	_, err := Install(context.Background(), b, plat, InstallOptions{InstallDir: dest, ForceCloseRunning: true}, nil)
	if err == nil || !strings.Contains(err.Error(), "非信任账户") {
		t.Fatalf("expected ProgramData security rejection, got: %v", err)
	}
	if plat.hardenACLCalls != 0 || plat.registerSvcDir != "" {
		t.Fatalf("install proceeded past ProgramData verification failure")
	}
	if _, statErr := os.Stat(filepath.Join(dest, ExeName)); !os.IsNotExist(statErr) {
		t.Fatalf("files should not be extracted when ProgramData verification fails")
	}
}

func TestInstallCorruptPayloadPreservesExistingExe(t *testing.T) {
	b, exePath := buildTestBundleWithFiles(t, map[string][]byte{
		ExeName:     []byte("new-version-binary"),
		"extra.dat": bytes.Repeat([]byte("A"), 4096),
	}, "0.3.0")

	raw, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	corruptOffset := b.PayloadOffset + b.PayloadSize/2
	raw[corruptOffset] ^= 0xFF
	raw[corruptOffset+1] ^= 0xAA
	writeFile(t, exePath, raw)

	dest := filepath.Join(t.TempDir(), "JustDrop")
	oldBytes := []byte("old-working-justdrop")
	writeFile(t, filepath.Join(dest, ExeName), oldBytes)

	plat := &fakePlatform{defaultDir: dest, programDataDir: filepath.Join(t.TempDir(), "pd"), freeSpace: 10 << 30}
	if _, err := Install(context.Background(), b, plat, InstallOptions{InstallDir: dest, ForceCloseRunning: true}, nil); err == nil {
		t.Fatalf("expected corrupt payload install to fail")
	}

	got, readErr := os.ReadFile(filepath.Join(dest, ExeName))
	if readErr != nil || !bytes.Equal(got, oldBytes) {
		t.Fatalf("existing exe changed after failed upgrade: got=%q err=%v", got, readErr)
	}
	entries, _ := os.ReadDir(dest)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".justdrop-stage-") || strings.HasPrefix(e.Name(), ".justdrop-backup-") {
			t.Fatalf("leftover temp dir %q", e.Name())
		}
	}
}

func TestInstallCommitRollbackOnSwapFailure(t *testing.T) {
	b, _ := buildTestBundleWithFiles(t, map[string][]byte{
		ExeName:            []byte("new-justdrop"),
		"zsub/blocked.dll": []byte("new-dll"),
	}, "0.3.0")

	dest := filepath.Join(t.TempDir(), "JustDrop")
	oldBytes := []byte("old-justdrop")
	writeFile(t, filepath.Join(dest, ExeName), oldBytes)
	writeFile(t, filepath.Join(dest, "zsub"), []byte("blocker-file"))

	plat := &fakePlatform{defaultDir: dest, programDataDir: filepath.Join(t.TempDir(), "pd"), freeSpace: 10 << 30}
	if _, err := Install(context.Background(), b, plat, InstallOptions{InstallDir: dest, ForceCloseRunning: true}, nil); err == nil {
		t.Fatalf("expected install to fail when zsub is a regular file")
	}
	got, err := os.ReadFile(filepath.Join(dest, ExeName))
	if err != nil || !bytes.Equal(got, oldBytes) {
		t.Fatalf("existing exe not rolled back: got=%q err=%v", got, err)
	}
}

func TestInstallRejectsInsufficientDiskSpace(t *testing.T) {
	b, _ := buildTestBundleWithFiles(t, map[string][]byte{ExeName: []byte("new-app")}, "0.3.0")
	dest := filepath.Join(t.TempDir(), "JustDrop")
	oldBytes := []byte("old-app")
	writeFile(t, filepath.Join(dest, ExeName), oldBytes)

	plat := &fakePlatform{defaultDir: dest, programDataDir: filepath.Join(t.TempDir(), "pd"), freeSpace: 1 << 20}
	_, err := Install(context.Background(), b, plat, InstallOptions{InstallDir: dest, ForceCloseRunning: true}, nil)
	if err == nil || !strings.Contains(err.Error(), "磁盘剩余空间不足") {
		t.Fatalf("expected insufficient disk space error, got: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dest, ExeName))
	if !bytes.Equal(got, oldBytes) {
		t.Fatalf("existing exe modified on low-space abort")
	}
}

func TestUninstallLegacyInnoAndProtectsUnrelatedDirs(t *testing.T) {
	// Reject unrelated directory that has no JustDrop binaries.
	otherDir := t.TempDir()
	writeFile(t, filepath.Join(otherDir, "unrelated.exe"), []byte("other"))
	plat := &fakePlatform{existing: ExistingInstall{Found: true, InstallDir: t.TempDir()}}
	if err := Uninstall(context.Background(), plat, UninstallOptions{InstallDir: otherDir}, nil); err == nil {
		t.Fatal("expected uninstall to reject unrelated directory")
	}

	// Uninstall legacy Inno Setup directory cleanly while keeping personal files.
	legacyDir := t.TempDir()
	for _, name := range []string{ExeName, ServiceExeName, "unins000.exe", "unins000.dat", "personal.txt"} {
		writeFile(t, filepath.Join(legacyDir, name), []byte("fixture"))
	}
	plat2 := &fakePlatform{existing: ExistingInstall{Found: true, InstallDir: legacyDir, LegacyInno: true}}
	if err := Uninstall(context.Background(), plat2, UninstallOptions{InstallDir: legacyDir}, nil); err != nil {
		t.Fatalf("legacy uninstall failed: %v", err)
	}
	for _, removed := range []string{ExeName, ServiceExeName, "unins000.exe", "unins000.dat"} {
		if _, err := os.Stat(filepath.Join(legacyDir, removed)); !os.IsNotExist(err) {
			t.Fatalf("expected legacy file %s removed, err=%v", removed, err)
		}
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "personal.txt")); err != nil {
		t.Fatalf("personal.txt should be preserved: %v", err)
	}
}

func TestWinResSysoContainsRequireAdminManifestAndIcon(t *testing.T) {
	pngBytes := makeSamplePNG(t, 128)
	syso, err := BuildWinResSyso(WinResOptions{
		Arch:             "amd64",
		Version:          "0.1.0-alpha.1",
		Identifier:       AppID + ".setup",
		ProductName:      AppName,
		FileDescription:  "JustDrop 安装程序",
		CompanyName:      Publisher,
		OriginalFilename: "JustDrop-Setup-0.1.0-alpha.1-x64.exe",
		IconPNG:          pngBytes,
		RequireAdmin:     true,
	})
	if err != nil {
		t.Fatalf("BuildWinResSyso: %v", err)
	}
	if len(syso) < 60 {
		t.Fatalf("syso unexpectedly small: %d", len(syso))
	}
	machine := binary.LittleEndian.Uint16(syso[0:2])
	if machine != 0x8664 {
		t.Fatalf("COFF machine = 0x%x, want 0x8664", machine)
	}
	if !bytes.Contains(syso, []byte(`level="requireAdministrator"`)) {
		t.Fatalf("syso manifest missing requireAdministrator UAC level")
	}
	if !bytes.Contains(syso, []byte(`PerMonitorV2`)) || !bytes.Contains(syso, []byte(`UTF-8`)) {
		t.Fatalf("syso manifest missing PerMonitorV2 or UTF-8 activeCodePage")
	}

	// Verify asInvoker option when RequireAdmin is false.
	sysoUser, err := BuildWinResSyso(WinResOptions{Arch: "amd64", Version: "1.0.0", RequireAdmin: false})
	if err != nil {
		t.Fatalf("BuildWinResSyso asInvoker: %v", err)
	}
	if !bytes.Contains(sysoUser, []byte(`level="asInvoker"`)) {
		t.Fatalf("expected asInvoker when RequireAdmin=false")
	}
	if _, err := BuildWinResSyso(WinResOptions{Arch: "mips"}); err == nil {
		t.Fatalf("expected error for unsupported arch")
	}

	// Verify multi-resolution ICO generation.
	ico, err := BuildWinICO(pngBytes)
	if err != nil {
		t.Fatalf("BuildWinICO: %v", err)
	}
	if len(ico) < 22 || binary.LittleEndian.Uint16(ico[0:2]) != 0 || binary.LittleEndian.Uint16(ico[2:4]) != 1 {
		t.Fatalf("invalid ICO header")
	}
	if cnt := binary.LittleEndian.Uint16(ico[4:6]); int(cnt) != len(winIconSizes) {
		t.Fatalf("ICO entry count = %d, want %d", cnt, len(winIconSizes))
	}
}

func TestOpenBundleAndCopyStubWithAuthenticodeSignature(t *testing.T) {
	tmp := t.TempDir()
	stage := filepath.Join(tmp, "stage")
	writeFile(t, filepath.Join(stage, ExeName), []byte("signed-app-payload"))
	payload, meta, err := PackPayload(stage, Metadata{Version: "1.0.0", Arch: "amd64"})
	if err != nil {
		t.Fatal(err)
	}

	// Build a minimal valid PE32+ stub header (DOS + PE\0\0 + COFF + OptionalHeader64).
	stubBuf := make([]byte, 512)
	stubBuf[0], stubBuf[1] = 'M', 'Z'
	const peOff = 0x80
	binary.LittleEndian.PutUint32(stubBuf[0x3C:0x40], peOff)
	copy(stubBuf[peOff:peOff+4], "PE\x00\x00")
	binary.LittleEndian.PutUint16(stubBuf[peOff+4:peOff+6], 0x8664)   // AMD64
	binary.LittleEndian.PutUint16(stubBuf[peOff+20:peOff+22], 240)    // SizeOfOptionalHeader
	optOff := peOff + 24
	binary.LittleEndian.PutUint16(stubBuf[optOff:optOff+2], 0x20B)    // PE32+
	binary.LittleEndian.PutUint32(stubBuf[optOff+108:optOff+112], 16) // NumberOfRvaAndSizes

	stubPath := filepath.Join(tmp, "stub.exe")
	writeFile(t, stubPath, stubBuf)
	bundlePath := filepath.Join(tmp, "JustDrop-Setup-1.0.0-x64.exe")
	if err := AppendBundle(stubPath, bundlePath, payload, meta); err != nil {
		t.Fatal(err)
	}

	// Simulate Authenticode signing: 8-byte align + append fake WIN_CERTIFICATE,
	// update DataDirectory[4] (IMAGE_DIRECTORY_ENTRY_SECURITY) & OptionalHeader.CheckSum.
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	for len(raw)%8 != 0 {
		raw = append(raw, 0)
	}
	certOff := uint32(len(raw))
	fakeCert := bytes.Repeat([]byte{0x30, 0x82}, 128)
	certSize := uint32(len(fakeCert))
	raw = append(raw, fakeCert...)
	binary.LittleEndian.PutUint32(raw[optOff+64:optOff+68], 0xDEADBEEF)
	secFieldOff := optOff + 112 + 4*8
	binary.LittleEndian.PutUint32(raw[secFieldOff:secFieldOff+4], certOff)
	binary.LittleEndian.PutUint32(raw[secFieldOff+4:secFieldOff+8], certSize)
	writeFile(t, bundlePath, raw)

	b, err := OpenBundle(bundlePath)
	if err != nil {
		t.Fatalf("OpenBundle failed on Authenticode-signed installer: %v", err)
	}
	if b.Meta.Version != "1.0.0" || b.StubSize != int64(len(stubBuf)) {
		t.Fatalf("unexpected bundle from signed exe: meta=%+v stubSize=%d", b.Meta, b.StubSize)
	}

	// CopyStubTo must strip payload+signature AND zero out DataDirectory[4] + CheckSum.
	uninstPath := filepath.Join(tmp, UninstallExeName)
	if err := b.CopyStubTo(uninstPath); err != nil {
		t.Fatalf("CopyStubTo: %v", err)
	}
	stripped, err := os.ReadFile(uninstPath)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(stripped[secFieldOff:secFieldOff+4]) != 0 ||
		binary.LittleEndian.Uint32(stripped[secFieldOff+4:secFieldOff+8]) != 0 ||
		binary.LittleEndian.Uint32(stripped[optOff+64:optOff+68]) != 0 {
		t.Fatalf("expected CopyStubTo to clear PE security directory and checksum")
	}
	if _, err := OpenBundle(uninstPath); !errors.Is(err, ErrNoPayload) {
		t.Fatalf("expected ErrNoPayload on stripped Uninstall.exe, got %v", err)
	}
}

func TestUninstallInUseShellExtDllMovesOutAndSchedulesRebootDelete(t *testing.T) {
	dir := filepath.Join(t.TempDir(), AppName)
	writeFile(t, filepath.Join(dir, ExeName), []byte("app"))
	writeFile(t, filepath.Join(dir, ServiceExeName), []byte("svc"))
	writeFile(t, filepath.Join(dir, ShellExtDllName), []byte("mapped-by-explorer"))
	writeFile(t, filepath.Join(dir, UninstallExeName), []byte("uninst"))

	errLocked := errors.New("simulated ERROR_ACCESS_DENIED")
	origIsLocked := isLockedFileErrFn
	origRemove := rootRemoveFileFn
	origSchedule := scheduleDeleteOnRebootFn
	origAttempts := removeRetryAttempts
	origDelay := removeRetryBaseDelay
	defer func() {
		isLockedFileErrFn = origIsLocked
		rootRemoveFileFn = origRemove
		scheduleDeleteOnRebootFn = origSchedule
		removeRetryAttempts = origAttempts
		removeRetryBaseDelay = origDelay
	}()

	svcAttempts := 0
	var rebootScheduled []string
	removeRetryAttempts = 4
	removeRetryBaseDelay = 0
	isLockedFileErrFn = func(err error) bool { return errors.Is(err, errLocked) }
	rootRemoveFileFn = func(root *os.Root, name string) error {
		if strings.EqualFold(filepath.Base(name), ServiceExeName) {
			svcAttempts++
			if svcAttempts < 3 {
				return errLocked
			}
		}
		if strings.EqualFold(filepath.Base(name), ShellExtDllName) {
			return errLocked
		}
		return root.Remove(name)
	}
	scheduleDeleteOnRebootFn = func(p string) error {
		rebootScheduled = append(rebootScheduled, p)
		return nil
	}

	plat := &fakePlatform{
		defaultDir:     dir,
		programDataDir: filepath.Join(t.TempDir(), "pd"),
		existing:       ExistingInstall{Found: true, InstallDir: dir},
	}
	if err := Uninstall(context.Background(), plat, UninstallOptions{InstallDir: dir}, nil); err != nil {
		t.Fatalf("Uninstall should succeed even when ShellExt DLL is mapped by explorer.exe: %v", err)
	}
	if svcAttempts != 3 {
		t.Fatalf("expected transient lock retry for %s (3 attempts), got %d", ServiceExeName, svcAttempts)
	}
	if _, err := os.Stat(filepath.Join(dir, ShellExtDllName)); !os.IsNotExist(err) {
		t.Fatalf("locked %s should have been moved out of installDir, stat err=%v", ShellExtDllName, err)
	}
	if plat.selfDeleteDir != dir {
		t.Fatalf("expected ScheduleSelfDeleteDir(%q) to run, got %q", dir, plat.selfDeleteDir)
	}
	if len(rebootScheduled) < 2 {
		t.Fatalf("expected moved DLL file and temp cleanup dir scheduled for reboot delete, got %v", rebootScheduled)
	}
	if !strings.HasSuffix(rebootScheduled[0], ShellExtDllName+".old") {
		t.Fatalf("expected moved DLL file scheduled first (FIFO), got %v", rebootScheduled)
	}
	if filepath.Dir(rebootScheduled[0]) != rebootScheduled[1] {
		t.Fatalf("expected cleanup dir scheduled right after file, got %v", rebootScheduled)
	}
	// Clean up temp moved file created during test.
	_ = os.RemoveAll(rebootScheduled[1])
}

func TestCleanupBackupDirWithLockedOldDll(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), AppName)
	backupDir := filepath.Join(installDir, ".justdrop-backup-test")
	lockedBak := filepath.Join(backupDir, "0.bak")
	writeFile(t, lockedBak, []byte("old-shellext-dll"))

	// Simulate locked file by calling moveLockedFileToRebootCleanup via cleanup helper
	// on a read-only/moved path, verifying FIFO reboot registration and empty backup dir.
	origSchedule := scheduleDeleteOnRebootFn
	var rebootScheduled []string
	scheduleDeleteOnRebootFn = func(p string) error {
		rebootScheduled = append(rebootScheduled, p)
		return nil
	}
	defer func() { scheduleDeleteOnRebootFn = origSchedule }()

	if err := moveLockedFileToRebootCleanup(lockedBak, installDir); err != nil {
		t.Fatalf("moveLockedFileToRebootCleanup: %v", err)
	}
	cleanupTempDirWithRebootFallback(backupDir, installDir)
	if _, err := os.Stat(backupDir); !os.IsNotExist(err) {
		t.Fatalf("expected backupDir removed after evicting locked file, err=%v", err)
	}
	if len(rebootScheduled) != 2 || !strings.HasSuffix(rebootScheduled[0], "0.bak.old") {
		t.Fatalf("unexpected reboot schedule: %v", rebootScheduled)
	}
	_ = os.RemoveAll(rebootScheduled[1])
}

func TestWinResResourceLanguages(t *testing.T) {
	syso, err := BuildWinResSyso(WinResOptions{
		Arch:         "amd64",
		Version:      "0.2.0",
		IconPNG:      makeSamplePNG(t, 64),
		RequireAdmin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Parse COFF header (20B) + Section header (40B) -> .rsrc raw data at offset 60.
	rsrc := syso[60:]
	le := binary.LittleEndian
	numTypes := int(le.Uint16(rsrc[14:16]))
	seenLangs := map[uint32]uint32{}
	for i := range numTypes {
		resType := le.Uint32(rsrc[16+8*i:])
		idDirOff := le.Uint32(rsrc[16+8*i+4:]) & 0x7FFFFFFF
		langDirOff := le.Uint32(rsrc[idDirOff+20:]) & 0x7FFFFFFF
		langID := le.Uint32(rsrc[langDirOff+16:])
		seenLangs[resType] = langID
	}
	for _, neutralType := range []uint32{3, 14, 24} {
		if got, ok := seenLangs[neutralType]; !ok || got != 0x0000 {
			t.Fatalf("resource type %d language = 0x%04x (ok=%v), want LANG_NEUTRAL (0x0000)", neutralType, got, ok)
		}
	}
	if got := seenLangs[16]; got != 0x0804 {
		t.Fatalf("RT_VERSION language = 0x%04x, want 0x0804", got)
	}
}

func TestUninstallAbortsWhenRestoreWifiFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), AppName)
	writeFile(t, filepath.Join(dir, ExeName), []byte("app"))
	writeFile(t, filepath.Join(dir, ServiceExeName), []byte("svc"))
	writeFile(t, filepath.Join(dir, RestoreWifiExeName), []byte("restore-wifi"))
	writeFile(t, filepath.Join(dir, "driver", "regproxy", "scripts", "restore-oem-wifi.ps1"), []byte("# restore"))

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeInstalledFiles(root, []string{
		ExeName,
		ServiceExeName,
		RestoreWifiExeName,
		"driver/regproxy/scripts/restore-oem-wifi.ps1",
	}); err != nil {
		_ = root.Close()
		t.Fatal(err)
	}
	_ = root.Close()

	plat := &fakePlatform{
		defaultDir:     dir,
		programDataDir: filepath.Join(t.TempDir(), "pd"),
		existing:       ExistingInstall{Found: true, InstallDir: dir},
		restoreWifiErr: errors.New("regproxy still bound (exit 1)"),
	}

	err = Uninstall(context.Background(), plat, UninstallOptions{
		InstallDir:        dir,
		RemoveUserData:    true,
		ForceCloseRunning: true,
	}, nil)
	if err == nil {
		t.Fatal("expected Uninstall to fail when RestoreWifiAndFirewall fails")
	}
	if !strings.Contains(err.Error(), "恢复 Windows 原厂 Wi-Fi") || !strings.Contains(err.Error(), "regproxy still bound") {
		t.Fatalf("unexpected Uninstall error: %v", err)
	}
	if plat.restoreWifiDir != dir {
		t.Fatalf("restoreWifiDir = %q, want %q", plat.restoreWifiDir, dir)
	}
	if plat.deleteSvcCalls != 0 || plat.runtimeCleaned || plat.userDataWiped || plat.regDeleted || plat.autoStartDel || plat.unregContextDir != "" || plat.selfDeleteDir != "" {
		t.Fatalf("uninstall continued after Wi-Fi restore failure: deleteSvc=%d rt=%v wiped=%v regDel=%v autoDel=%v unregCM=%q selfDel=%q",
			plat.deleteSvcCalls, plat.runtimeCleaned, plat.userDataWiped, plat.regDeleted, plat.autoStartDel, plat.unregContextDir, plat.selfDeleteDir)
	}
	if !slices.Equal(plat.opLog, []string{"restore-wifi"}) {
		t.Fatalf("unexpected opLog after restore failure: %v", plat.opLog)
	}
	for _, preserved := range []string{
		ExeName,
		ServiceExeName,
		RestoreWifiExeName,
		filepath.Join("driver", "regproxy", "scripts", "restore-oem-wifi.ps1"),
		installedFileList,
	} {
		if _, statErr := os.Stat(filepath.Join(dir, preserved)); statErr != nil {
			t.Fatalf("expected recovery/installed file %s preserved on abort: %v", preserved, statErr)
		}
	}
}

func TestPlatformWindowsSecurityInvariants(t *testing.T) {
	src, err := os.ReadFile("platform_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, mustContain := range []string{
		"QueryFullProcessImageName",
		"CreateProcessWithTokenW",
		"GetShellWindow",
		"FILE_ATTRIBUTE_REPARSE_POINT",
		"S-1-5-18",
		"S-1-5-32-544",
		"DelayedAutoStart: true",
		"SetRecoveryActions",
		`"NeverDefault"`,
		"hasClassicContextMenuKey",
		`filepath.Join("firmware", "rtw88")`,
	} {
		if !strings.Contains(text, mustContain) {
			t.Errorf("platform_windows.go missing required security/platform primitive: %s", mustContain)
		}
	}
	for _, mustForbid := range []string{
		"/setowner",
		"WScript.Shell",
		"if werr != nil {\n\t\t\treturn nil\n\t\t}",
	} {
		if strings.Contains(text, mustForbid) {
			t.Errorf("platform_windows.go contains forbidden pattern: %s", mustForbid)
		}
	}
	renSrc, err := os.ReadFile("rename_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(renSrc), "MOVEFILE_DELAY_UNTIL_REBOOT") {
		t.Errorf("rename_windows.go missing MOVEFILE_DELAY_UNTIL_REBOOT support")
	}
	for _, rel := range []string{"restore_cleanup.go", filepath.Join("..", "..", "..", "justdrop-setup.iss")} {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		for _, tok := range []string{"-FullCleanup", "regproxy-stage", "regproxy.inf", "CN=JustDrop Local UMDF2 RegProxy (Ephemeral)"} {
			if !strings.Contains(string(data), tok) {
				t.Errorf("%s missing required uninstall cleanup token %q", rel, tok)
			}
		}
	}
}

func TestRestoreWifiAndFirewallFullCleanupContract(t *testing.T) {
	type call struct {
		name string
		args []string
	}
	mk := func(t *testing.T, exe, script, rb, st bool) (string, string, string, string) {
		t.Helper()
		inst, data := t.TempDir(), t.TempDir()
		if exe {
			_ = os.WriteFile(filepath.Join(inst, RestoreWifiExeName), []byte("x"), 0o755)
		}
		if script {
			d := filepath.Join(inst, "driver", "regproxy", "scripts")
			_ = os.MkdirAll(d, 0o755)
			_ = os.WriteFile(filepath.Join(d, "restore-oem-wifi.ps1"), []byte("#"), 0o644)
		}
		rollback, stage := filepath.Join(data, regproxyRollbackFile), filepath.Join(data, regproxyStageDirName)
		if rb {
			_ = os.WriteFile(rollback, []byte(`{"oem":"oem1.inf"}`), 0o644)
		}
		if st {
			_ = os.MkdirAll(stage, 0o755)
			_ = os.WriteFile(filepath.Join(stage, "regproxy.inf"), []byte("i"), 0o644)
		}
		return inst, data, rollback, stage
	}

	// 1. Rollback JSON + regproxy-stage without crash marker -> single -FullCleanup, no second PS.
	inst, data, rb, st := mk(t, true, true, true, true)
	var calls []call
	err := restoreWifiAndFirewall(context.Background(), inst, data, "ps", func(_ context.Context, n string, a ...string) ([]byte, error) {
		calls = append(calls, call{n, slices.Clone(a)})
		if n == "ps" && slices.Contains(a, "-FullCleanup") {
			_ = os.Remove(rb)
			_ = os.RemoveAll(st)
		}
		return nil, nil
	})
	if err != nil || len(calls) != 2 || !slices.Contains(calls[0].args, "--skip-oem-rollback") || !slices.Contains(calls[1].args, "-FullCleanup") || fileExists(rb) || fileExists(st) {
		t.Fatalf("case 1 failed: err=%v calls=%+v rb=%v st=%v", err, calls, fileExists(rb), fileExists(st))
	}

	// 2. Clean machine -> single consolidated firewall + Driver Store + ephemeral cert sweep.
	inst, data, _, _ = mk(t, true, true, false, false)
	calls = nil
	if err = restoreWifiAndFirewall(context.Background(), inst, data, "ps", func(_ context.Context, n string, a ...string) ([]byte, error) {
		calls = append(calls, call{n, slices.Clone(a)})
		return nil, nil
	}); err != nil || len(calls) != 2 {
		t.Fatalf("case 2 failed: err=%v calls=%+v", err, calls)
	}
	cmd := calls[1].args[len(calls[1].args)-1]
	for _, want := range []string{"JustDrop AWDL", "pnputil.exe", `regproxy\.inf`, "CN=JustDrop Local UMDF2 RegProxy (Ephemeral)"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("residual sweep missing %q", want)
		}
	}

	// 3. Missing restore-wifi.exe with staged regproxy-stage -> runs -FullCleanup and clears stage dir.
	inst, data, _, st = mk(t, false, true, false, true)
	calls = nil
	if err = restoreWifiAndFirewall(context.Background(), inst, data, "ps", func(_ context.Context, n string, a ...string) ([]byte, error) {
		calls = append(calls, call{n, slices.Clone(a)})
		return nil, nil
	}); err != nil || len(calls) != 1 || !slices.Contains(calls[0].args, "-FullCleanup") || fileExists(st) {
		t.Fatalf("case 3 failed: err=%v calls=%+v st=%v", err, calls, fileExists(st))
	}

	// 4. Fail-closed on -FullCleanup error: preserve rollback/stage and skip Driver Store purge.
	inst, data, rb, st = mk(t, true, true, true, true)
	calls = nil
	err = restoreWifiAndFirewall(context.Background(), inst, data, "ps", func(_ context.Context, n string, a ...string) ([]byte, error) {
		calls = append(calls, call{n, slices.Clone(a)})
		if n == "ps" && slices.Contains(a, "-FullCleanup") {
			return []byte("still bound"), errors.New("exit 1")
		}
		return nil, nil
	})
	lastCmd := calls[len(calls)-1].args[len(calls[len(calls)-1].args)-1]
	if err == nil || !strings.Contains(err.Error(), "still bound") || !fileExists(rb) || !fileExists(st) || strings.Contains(lastCmd, "pnputil.exe") {
		t.Fatalf("case 4 failed: err=%v rb=%v st=%v lastCmd=%s", err, fileExists(rb), fileExists(st), lastCmd)
	}
}

func TestOpenBundleRejectsSignedInt64OverflowFooter(t *testing.T) {
	p := filepath.Join(t.TempDir(), "overflow.exe")
	var raw [64]byte
	footer := raw[len(raw)-footerSize:]
	binary.LittleEndian.PutUint64(footer[0:8], uint64(1<<63-1))
	binary.LittleEndian.PutUint64(footer[8:16], 32)
	copy(footer[16:24], payloadMagic)
	_ = os.WriteFile(p, raw[:], 0o644)
	if _, err := OpenBundle(p); err == nil {
		t.Fatal("expected OpenBundle to reject overflowing footer lengths")
	}
}
