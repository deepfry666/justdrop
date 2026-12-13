package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/deepfry666/justdrop/installer/setup/internal/installer"
	_ "github.com/deepfry666/justdrop/installer/setup/locales"
)

// buildVersion is injected at link time by cmd/pack-installer.
var buildVersion = "0.1.0-alpha.20"

type cliArgs struct {
	silent           bool
	uninstall        bool
	launch           bool
	noLaunch         bool
	closeApps        bool
	removeUserData   bool
	suppressMsgBoxes bool
	innoSilent       bool
	dir              string
}

func parseCLIArgs(exePath string, args []string) cliArgs {
	var out cliArgs
	norm := strings.ReplaceAll(exePath, `\`, "/")
	base := strings.ToLower(norm[strings.LastIndex(norm, "/")+1:])
	if strings.HasPrefix(base, "uninstall") {
		out.uninstall = true
	}

	var explicitLaunch bool
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		lower := strings.ToLower(a)
		switch {
		// Inno Setup legacy silent-upgrade arguments (used by existing in-app updater).
		case lower == "/sp-":
			// Suppress Inno welcome prompt — accepted no-op.
		case lower == "/silent":
			out.silent = true
			out.innoSilent = true
			out.closeApps = true
		case lower == "/verysilent":
			out.silent = true
			out.innoSilent = true
			out.closeApps = true
			out.suppressMsgBoxes = true
		case lower == "/closeapplications" || lower == "/forcecloseapplications":
			out.closeApps = true
		case lower == "/suppressmsgboxes":
			out.suppressMsgBoxes = true
		case lower == "/norestart" || lower == "--no-launch" || lower == "/nolaunch":
			out.noLaunch = true
		case lower == "/nocancel" || strings.HasPrefix(lower, "/log="):
			// Accepted Inno Setup compatibility flags.
		case strings.HasPrefix(lower, "/dir="):
			out.dir = strings.Trim(strings.TrimSpace(a[5:]), `"`)

		// Modern / NSIS-compatible arguments.
		case lower == "/s" || lower == "-s" || lower == "--silent":
			out.silent = true
			out.closeApps = true
		case lower == "--launch" || lower == "-launch" || lower == "/launch":
			out.launch = true
			explicitLaunch = true
		case lower == "--uninstall" || lower == "/uninstall" || lower == "-uninstall":
			out.uninstall = true
		case lower == "--remove-data" || lower == "/removedata":
			out.removeUserData = true
		case strings.HasPrefix(lower, "/d="):
			out.dir = strings.Trim(strings.TrimSpace(a[3:]), `"`)
		case (lower == "--dir" || lower == "-dir") && i+1 < len(args):
			i++
			out.dir = strings.Trim(strings.TrimSpace(args[i]), `"`)
		case strings.HasPrefix(lower, "--dir="):
			out.dir = strings.Trim(strings.TrimSpace(a[6:]), `"`)
		}
	}

	// Preserve existing in-app updater contract: `/SP- /SILENT /CLOSEAPPLICATIONS`
	// automatically relaunches JustDrop after a silent upgrade unless suppressed.
	if out.innoSilent && !out.uninstall && !out.noLaunch && !explicitLaunch {
		out.launch = true
	}
	if out.uninstall || out.noLaunch {
		out.launch = false
	}
	return out
}

func main() {
	exePath, _ := os.Executable()
	cli := parseCLIArgs(exePath, os.Args[1:])
	if cli.uninstall && cli.dir == "" && strings.EqualFold(filepath.Base(exePath), installer.UninstallExeName) {
		cli.dir = filepath.Dir(exePath)
	}
	plat := installer.DefaultPlatform()

	var bundle *installer.Bundle
	if !cli.uninstall && exePath != "" {
		if b, err := installer.OpenBundle(exePath); err == nil {
			bundle = b
		}
	}

	if cli.silent {
		if err := runSilent(cli, bundle, plat); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	app := newSetupApp(cli, bundle, plat)
	mygo.App.WhenReady(func() {
		app.dark = mygo.Theme.IsDark()
		title := "JustDrop 安装程序"
		if app.uninstallMode {
			title = "JustDrop 卸载程序"
		}
		pal := paletteFor(app.dark)
		app.win = mygo.NewWindow(mygo.WindowOptions{
			Title:             title,
			Width:             winWidth,
			Height:            winHeight,
			DisableResize:     true,
			DisableMaximize:   true,
			DisableFullScreen: true,
			TitleBarStyle:     mygo.TitleBarHidden,
			HideWindowButtons: true,
			TitleBarHeight:    44,
			BackgroundColor:   pal.bgHex,
			Content:           ui.View(app.view),
		})
		app.win.OnClose(func(e *mygo.CloseEvent) {
			if app.isBusy() {
				e.PreventDefault()
			}
		})
	})
	mygo.App.Run()
}

var (
	notifySilentErrorFn = notifySilentError
	silentErrorLogDirFn = defaultSilentErrorLogDir
)

func defaultSilentErrorLogDir() string {
	if base, err := os.UserCacheDir(); err == nil && strings.TrimSpace(base) != "" {
		return filepath.Join(base, installer.AppName)
	}
	return os.TempDir()
}

func writeSilentErrorLog(action string, err error) string {
	dir := ""
	if silentErrorLogDirFn != nil {
		dir = silentErrorLogDirFn()
	}
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
		return ""
	}
	logPath := filepath.Join(dir, "setup-error.log")
	line := fmt.Sprintf("[%s] %s failed: %v\n", time.Now().Format(time.RFC3339), action, err)
	f, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if openErr != nil {
		return ""
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
	return logPath
}

func runSilent(cli cliArgs, bundle *installer.Bundle, plat installer.Platform) error {
	ctx := context.Background()
	if cli.uninstall {
		dir := cli.dir
		if dir == "" {
			if ex := plat.ExistingInstall(); ex.Found {
				dir = ex.InstallDir
			}
		}
		err := installer.Uninstall(ctx, plat, installer.UninstallOptions{
			InstallDir:        dir,
			RemoveUserData:    cli.removeUserData,
			ForceCloseRunning: true,
		}, nil)
		if err != nil {
			logPath := writeSilentErrorLog("silent-uninstall", err)
			msg := fmt.Sprintf("静默卸载失败：%v", err)
			if logPath != "" {
				msg += "\n\n错误日志：" + logPath
			}
			if !cli.suppressMsgBoxes && notifySilentErrorFn != nil {
				notifySilentErrorFn("JustDrop 卸载失败", msg)
			}
		}
		return err
	}

	dir := cli.dir
	if dir == "" {
		if ex := plat.ExistingInstall(); ex.Found && ex.InstallDir != "" {
			dir = ex.InstallDir
		} else {
			dir = plat.DefaultInstallDir()
		}
	}
	exeName := installer.ExeName
	if bundle != nil && bundle.Meta.ExeName != "" {
		exeName = bundle.Meta.ExeName
	}

	res, err := installer.Install(ctx, bundle, plat, installer.InstallOptions{
		InstallDir:         dir,
		DesktopShortcut:    false,
		StartMenuShortcut:  true,
		ConfigureAutoStart: false, // preserve existing user auto-start preference on silent upgrade
		ContextMenu:        true,
		ForceCloseRunning:  true,
		IconPNG:            logoPNG,
	}, nil)
	if err != nil {
		logPath := writeSilentErrorLog("silent-install", err)
		targetDir := res.InstallDir
		if targetDir == "" {
			targetDir = dir
		}
		// Restore the previously stopped JustDropService before relaunching the
		// preserved old app so it does not come back in a disconnected state.
		_ = plat.StartService()
		relaunched := false
		if cli.launch && targetDir != "" {
			existingExe := filepath.Join(targetDir, exeName)
			if info, statErr := os.Stat(existingExe); statErr == nil && !info.IsDir() {
				if launchErr := plat.LaunchAppUnelevated(existingExe); launchErr == nil {
					relaunched = true
				}
			}
		}
		msg := fmt.Sprintf("静默更新失败：%v", err)
		if relaunched {
			msg += "\n\n已保留并重新启动原有版本。"
		}
		if logPath != "" {
			msg += "\n错误日志：" + logPath
		}
		if !cli.suppressMsgBoxes && notifySilentErrorFn != nil {
			notifySilentErrorFn("JustDrop 更新失败", msg)
		}
		return err
	}

	if cli.launch {
		return plat.LaunchAppUnelevated(filepath.Join(res.InstallDir, exeName))
	}
	return nil
}

type setupScreen int

const (
	screenInstallReady setupScreen = iota
	screenConfirmClose
	screenInstalling
	screenInstallDone
	screenUninstallReady
	screenUninstalling
	screenUninstallDone
	screenError
)

type setupApp struct {
	mu sync.Mutex

	win    *mygo.Window
	plat   installer.Platform
	bundle *installer.Bundle

	uninstallMode bool
	version       string
	existing      installer.ExistingInstall
	dark          bool
	themePicked   bool
	winBg         string

	screen            setupScreen
	customOpen        bool
	installDir        string
	finalInstallDir   string
	lastProbedDir     string
	freeBytes         uint64
	freeBytesOK       bool
	autoStart         bool
	autoStartKnown    bool
	autoStartTouched  bool
	desktopShortcut   bool
	contextMenu       bool
	removeUserData    bool
	contextMenuResult installer.ContextMenuResult

	progress  installer.Progress
	errMsg    string
	runningOp func()

	dirInput        ui.Handle
	lastScreen      setupScreen
	screenSeen      bool
	screenEnteredAt time.Time
	postFn          func(func()) // test hook; defaults to mygo.RunOnMain
	browseFn        func() (string, bool)
	openURLFn       func(string)
	quitFn          func()
}

func newSetupApp(cli cliArgs, bundle *installer.Bundle, plat installer.Platform) *setupApp {
	ex := plat.ExistingInstall()
	ver := buildVersion
	if bundle != nil && bundle.Meta.Version != "" {
		ver = bundle.Meta.Version
	}
	dir := cli.dir
	if dir == "" {
		if ex.Found && ex.InstallDir != "" {
			dir = ex.InstallDir
		} else {
			dir = plat.DefaultInstallDir()
		}
	}

	autoStartDefault := true
	autoStartKnown := false
	if ex.Found {
		if enabled, known := plat.IsAutoStartEnabled(); known {
			autoStartDefault = enabled
			autoStartKnown = true
		}
	}

	s := &setupApp{
		plat:            plat,
		bundle:          bundle,
		uninstallMode:   cli.uninstall,
		version:         ver,
		existing:        ex,
		installDir:      dir,
		autoStart:       autoStartDefault,
		autoStartKnown:  autoStartKnown,
		desktopShortcut: true,
		contextMenu:     true,
		removeUserData:  cli.removeUserData,
		screen:          screenInstallReady,
	}
	if cli.uninstall {
		s.screen = screenUninstallReady
	}
	s.refreshDiskSpace()
	return s
}

func (s *setupApp) post(fn func()) {
	if s.postFn != nil {
		s.postFn(fn)
		return
	}
	if s.win != nil {
		mygo.RunOnMain(func() {
			fn()
			if s.win != nil {
				s.win.Invalidate()
			}
		})
		return
	}
	fn()
}

func (s *setupApp) isBusy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.screen == screenInstalling || s.screen == screenUninstalling
}

func (s *setupApp) refreshDiskSpace() {
	dir := strings.TrimSpace(s.installDir)
	if dir == "" || dir == s.lastProbedDir {
		return
	}
	s.lastProbedDir = dir
	free, err := s.plat.FreeDiskSpace(dir)
	if err == nil {
		s.freeBytes = free
		s.freeBytesOK = true
	} else {
		s.freeBytesOK = false
	}
}

func (s *setupApp) browseDir() {
	if s.browseFn != nil {
		if picked, ok := s.browseFn(); ok && picked != "" {
			s.installDir = picked
			s.refreshDiskSpace()
		}
		return
	}
	defaultPath := s.installDir
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:            s.win,
			Title:             "选择 JustDrop 安装目录",
			DefaultPath:       defaultPath,
			Directory:         true,
			CreateDirectories: true,
		})
		if err != nil || len(paths) == 0 || strings.TrimSpace(paths[0]) == "" {
			return
		}
		s.post(func() {
			s.installDir = paths[0]
			s.refreshDiskSpace()
		})
	}()
}

func (s *setupApp) openExternalURL(url string) {
	if s.openURLFn != nil {
		s.openURLFn(url)
		return
	}
	go func() {
		_ = mygo.Shell.OpenExternal(url)
	}()
}

func (s *setupApp) startInstall(forceClose bool) {
	s.mu.Lock()
	if s.screen == screenInstalling || s.screen == screenUninstalling {
		s.mu.Unlock()
		return
	}
	if s.bundle == nil {
		s.errMsg = "当前程序不包含安装数据包，请下载并运行正式 JustDrop 安装包。"
		s.screen = screenError
		s.mu.Unlock()
		return
	}
	s.screen = screenInstalling
	s.errMsg = ""
	s.contextMenuResult = installer.ContextMenuResult{}
	s.progress = installer.Progress{Fraction: 0.02, Stage: "正在准备安装…"}
	configureAutoStart := !s.existing.Found || s.autoStartKnown || s.autoStartTouched
	opts := installer.InstallOptions{
		InstallDir:         strings.TrimSpace(s.installDir),
		DesktopShortcut:    s.desktopShortcut,
		StartMenuShortcut:  true,
		AutoStart:          s.autoStart,
		ConfigureAutoStart: configureAutoStart,
		ContextMenu:        s.contextMenu,
		ForceCloseRunning:  forceClose,
		IconPNG:            logoPNG,
	}
	s.mu.Unlock()

	run := func() {
		res, err := installer.Install(context.Background(), s.bundle, s.plat, opts, func(p installer.Progress) {
			s.post(func() {
				s.mu.Lock()
				s.progress = p
				s.mu.Unlock()
			})
		})
		s.post(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if errors.Is(err, installer.ErrAppRunning) {
				s.screen = screenConfirmClose
				return
			}
			if err != nil {
				s.errMsg = err.Error()
				s.screen = screenError
				return
			}
			s.finalInstallDir = res.InstallDir
			s.installDir = res.InstallDir
			s.contextMenuResult = res.ContextMenu
			s.screen = screenInstallDone
		})
	}
	if s.runningOp != nil {
		s.runningOp()
		return
	}
	go run()
}

func (s *setupApp) startUninstall(forceClose bool) {
	s.mu.Lock()
	if s.screen == screenInstalling || s.screen == screenUninstalling {
		s.mu.Unlock()
		return
	}
	s.screen = screenUninstalling
	s.errMsg = ""
	s.progress = installer.Progress{Fraction: 0.04, Stage: "正在准备卸载…"}
	opts := installer.UninstallOptions{
		InstallDir:        strings.TrimSpace(s.installDir),
		RemoveUserData:    s.removeUserData,
		ForceCloseRunning: forceClose,
	}
	s.mu.Unlock()

	go func() {
		err := installer.Uninstall(context.Background(), s.plat, opts, func(p installer.Progress) {
			s.post(func() {
				s.mu.Lock()
				s.progress = p
				s.mu.Unlock()
			})
		})
		s.post(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if errors.Is(err, installer.ErrAppRunning) {
				s.screen = screenConfirmClose
				return
			}
			if err != nil {
				s.errMsg = err.Error()
				s.screen = screenError
				return
			}
			s.screen = screenUninstallDone
		})
	}()
}

func (s *setupApp) launchAndQuit() {
	dir := s.finalInstallDir
	if dir == "" {
		dir = s.installDir
	}
	exeName := installer.ExeName
	if s.bundle != nil && s.bundle.Meta.ExeName != "" {
		exeName = s.bundle.Meta.ExeName
	}
	_ = s.plat.LaunchAppUnelevated(filepath.Join(dir, exeName))
	s.quit()
}

func (s *setupApp) quit() {
	if s.quitFn != nil {
		s.quitFn()
		return
	}
	mygo.App.Quit()
}

var appFont = func() string {
	if runtime.GOOS == "darwin" {
		return "system-ui"
	}
	return "Microsoft YaHei UI, Segoe UI, system-ui"
}()
