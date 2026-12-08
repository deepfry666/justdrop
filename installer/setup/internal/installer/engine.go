package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ErrAppRunning is returned when JustDrop is running in the target folder and
// ForceCloseRunning was not set yet, allowing the UI to ask the user cleanly.
var ErrAppRunning = errors.New("JustDrop 正在运行")

// ExistingInstall reports an installation already recorded on the machine.
type ExistingInstall struct {
	Found      bool
	InstallDir string
	Version    string
	LegacyInno bool
}

// ContextMenuResult describes the non-blocking outcome of File Explorer context
// menu registration.
type ContextMenuResult struct {
	// Mode is "modern" (Win11 top-level menu), "classic" (classic menu fallback),
	// "skipped" (disabled by user), or "unavailable" (both attempts failed).
	Mode string
	// Note is a friendly Simplified Chinese summary for the completion screen.
	Note string
}

// InstallResult carries the final install location and optional post-install
// status notes shown on the completion screen.
type InstallResult struct {
	InstallDir  string
	ContextMenu ContextMenuResult
}

// InstallOptions controls an installation run.
type InstallOptions struct {
	InstallDir         string
	DesktopShortcut    bool
	StartMenuShortcut  bool
	AutoStart          bool
	ConfigureAutoStart bool // when false (e.g. silent upgrade), preserve existing auto-start choice
	ContextMenu        bool
	ForceCloseRunning  bool
	// IconPNG optionally supplies the PNG image used to build a content-hashed
	// .ico file so Windows Explorer immediately shows the latest brand icon.
	IconPNG []byte
}

// UninstallOptions controls an uninstallation run.
type UninstallOptions struct {
	InstallDir        string
	RemoveUserData    bool
	ForceCloseRunning bool
}

// Progress reports incremental installation or uninstallation state to the UI.
type Progress struct {
	Fraction float32
	Stage    string
	Detail   string
}

// Platform abstracts OS-specific operations (Windows registry, services, ACLs,
// Wi-Fi recovery, shortcuts, process control, non-elevated launch, and post-exit
// self-deletion).
type Platform interface {
	DefaultInstallDir() string
	ProgramDataDir() string
	ExistingInstall() ExistingInstall
	FreeDiskSpace(dir string) (uint64, error)
	HasRunningApp(dir string) (bool, error)
	CloseRunningApp(dir string) error
	StopService(ctx context.Context) error
	StartService() error
	VerifyProgramDataSafe(dataDir string) error
	HardenProgramDataACL(dataDir string) error
	RegisterAndStartService(installDir string) error
	RestoreWifiAndFirewall(installDir string) error
	DeleteService(ctx context.Context) error
	RegisterContextMenu(installDir string) ContextMenuResult
	UnregisterContextMenu(installDir string) error
	CreateShortcut(lnkPath, targetExe, args, workDir, iconLocation, desc string) error
	RemoveShortcut(lnkPath string) error
	DesktopShortcutPaths() (primary string, all []string)
	StartMenuDir() string
	IsAutoStartEnabled() (enabled bool, known bool)
	SetAutoStart(exePath string, enabled bool) error
	DeleteAutoStart() error
	WriteUninstallRegistry(meta Metadata, installDir, iconLocation string) error
	DeleteUninstallRegistry() error
	CleanupRuntimeData(removeUserData bool) error
	LaunchAppUnelevated(exePath string) error
	ScheduleSelfDeleteDir(dir string) error
	RefreshShellIcons(paths ...string)
}

// ResolveInstallDir mirrors safe OwnFolder protection: if the user chooses a
// non-empty folder that is neither the existing install directory nor already
// named JustDrop, install into a JustDrop subfolder so uninstall never deletes
// unrelated files.
func ResolveInstallDir(chosen, existingDir string) string {
	dir := strings.TrimSpace(chosen)
	if dir == "" {
		return ""
	}
	dir = filepath.Clean(dir)
	if existingDir != "" && strings.EqualFold(filepath.Clean(existingDir), dir) {
		return dir
	}
	if strings.EqualFold(filepath.Base(dir), AppName) {
		return dir
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) > 0 {
		return filepath.Join(dir, AppName)
	}
	return dir
}

// FormatBytes renders byte counts in clean human-readable units.
func FormatBytes(n uint64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.0f KB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// Install extracts bundle into opts.InstallDir, secures ProgramData, registers
// and starts JustDropService, writes Uninstall.exe, creates Start Menu and
// optional Desktop shortcuts, configures auto-start and context menu, and
// registers the app in Windows Settings > Apps.
func Install(ctx context.Context, bundle *Bundle, plat Platform, opts InstallOptions, report func(Progress)) (InstallResult, error) {
	var res InstallResult
	if bundle == nil {
		return res, ErrNoPayload
	}
	emit := func(frac float32, stage, detail string) {
		if report != nil {
			report(Progress{Fraction: frac, Stage: stage, Detail: detail})
		}
	}

	existing := plat.ExistingInstall()
	dir := ResolveInstallDir(opts.InstallDir, existing.InstallDir)
	if dir == "" {
		dir = plat.DefaultInstallDir()
	}
	res.InstallDir = dir

	emit(0.03, "正在检查运行环境…", dir)
	if err := ctx.Err(); err != nil {
		return res, err
	}

	running, err := plat.HasRunningApp(dir)
	if err == nil && running {
		if !opts.ForceCloseRunning {
			return res, ErrAppRunning
		}
		emit(0.06, "正在关闭运行中的 JustDrop…", "请稍候")
		if err := plat.CloseRunningApp(dir); err != nil {
			return res, fmt.Errorf("无法关闭正在运行的 JustDrop，请手动退出后重试：%w", err)
		}
	}

	// Stop existing JustDropService (polling until STOPPED) before overwriting binaries.
	emit(0.09, "正在停止旧版后台服务…", ServiceName)
	if err := plat.StopService(ctx); err != nil {
		return res, fmt.Errorf("停止后台服务失败：%w", err)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	// Security baseline (Issue #10): verify pre-existing ProgramData\JustDrop is
	// owned by SYSTEM/Administrators and contains no reparse points/symlinks,
	// then immediately create & harden its ACL BEFORE extracting firmware files
	// to eliminate any fresh-install TOCTOU window.
	dataDir := strings.TrimSpace(plat.ProgramDataDir())
	if dataDir != "" {
		emit(0.11, "正在校验并加固系统数据目录…", dataDir)
		if err := plat.VerifyProgramDataSafe(dataDir); err != nil {
			return res, err
		}
		if err := plat.HardenProgramDataACL(dataDir); err != nil {
			return res, fmt.Errorf("初始化系统数据目录权限失败：%w", err)
		}
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return res, fmt.Errorf("无法创建安装目录：%w", err)
	}
	if bundle.Meta.InstalledSize > 0 {
		if free, ferr := plat.FreeDiskSpace(dir); ferr == nil && free > 0 {
			need := uint64(bundle.Meta.InstalledSize) + uint64(max(int64(0), bundle.StubSize)) + (16 << 20)
			if free < need {
				return res, fmt.Errorf("目标磁盘剩余空间不足（可用 %s，至少需要 %s）", FormatBytes(free), FormatBytes(need))
			}
		}
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return res, fmt.Errorf("无法打开安装目录：%w", err)
	}
	defer root.Close()

	var pdRoot *os.Root
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			return res, fmt.Errorf("无法创建系统数据目录：%w", err)
		}
		pdRoot, err = os.OpenRoot(dataDir)
		if err != nil {
			return res, fmt.Errorf("无法打开系统数据目录：%w", err)
		}
		defer pdRoot.Close()
	}

	installed, err := readInstalledFiles(root)
	if err != nil {
		return res, fmt.Errorf("读取已有安装清单失败：%w", err)
	}
	saveFiles := func() error {
		if err := writeInstalledFiles(root, installed); err != nil {
			return fmt.Errorf("写入安装文件清单失败：%w", err)
		}
		return nil
	}
	recordBatch := func(relPaths []string) error {
		seen := make(map[string]struct{}, len(installed)+len(relPaths))
		for _, p := range installed {
			seen[p] = struct{}{}
		}
		for _, p := range relPaths {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				installed = append(installed, p)
			}
		}
		return saveFiles()
	}

	emit(0.14, "正在解压程序文件…", fmt.Sprintf("共 %d 个文件", bundle.Meta.FileCount))
	err = bundle.extractTo(root, pdRoot, func(doneBytes, totalBytes int64, relPath string) {
		frac := float32(0.14)
		if totalBytes > 0 {
			ratio := float32(doneBytes) / float32(totalBytes)
			if ratio > 1 {
				ratio = 1
			}
			frac = 0.14 + ratio*0.44
		}
		emit(frac, "正在解压程序文件…", relPath)
	}, recordBatch)
	if err != nil {
		return res, err
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	emit(0.60, "正在生成卸载程序…", UninstallExeName)
	uninstPath := filepath.Join(dir, UninstallExeName)
	if err := bundle.CopyStubTo(uninstPath); err != nil {
		return res, fmt.Errorf("写入卸载程序失败：%w", err)
	}

	// Clean up legacy Inno Setup uninstaller artifacts when upgrading.
	for _, legacyFile := range []string{"unins000.exe", "unins000.dat"} {
		_ = removeInstalledFile(root, legacyFile)
		installed = slices.DeleteFunc(installed, func(name string) bool {
			return strings.EqualFold(name, legacyFile)
		})
	}

	exeName := bundle.Meta.ExeName
	if exeName == "" {
		exeName = ExeName
	}
	targetExe := filepath.Join(dir, exeName)
	iconName, ico := versionedIcon(root, opts.IconPNG)
	if iconName != "" && root.WriteFile(iconName, ico, 0o644) != nil {
		iconName = ""
	}
	iconLocation := targetExe + ",0"
	if iconName != "" {
		if !slices.Contains(installed, iconName) {
			installed = append(installed, iconName)
		}
		installed = slices.DeleteFunc(installed, func(name string) bool {
			if name == iconName || !strings.HasPrefix(name, versionedIconPrefix) || !strings.HasSuffix(name, ".ico") {
				return false
			}
			hash := strings.TrimSuffix(strings.TrimPrefix(name, versionedIconPrefix), ".ico")
			_, err := hex.DecodeString(hash)
			return len(hash) == 8 && err == nil && removeInstalledFile(root, name) == nil
		})
	}
	if err := saveFiles(); err != nil {
		return res, err
	}
	iconPath := ""
	if iconName != "" {
		iconPath = filepath.Join(dir, iconName)
		iconLocation = iconPath + ",0"
	}

	// Step 2: Harden ProgramData ACL & register/start JustDropService.
	if dataDir != "" {
		emit(0.66, "正在配置系统安全权限…", dataDir)
		if err := plat.HardenProgramDataACL(dataDir); err != nil {
			return res, fmt.Errorf("加固系统数据目录权限失败：%w", err)
		}
	}

	emit(0.74, "正在配置后台服务与安全规则…", "注册并启动 JustDrop 后台服务")
	if err := plat.RegisterAndStartService(dir); err != nil {
		return res, fmt.Errorf("配置后台服务失败：%w", err)
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	// Step 3: Shortcuts, auto-start, uninstall registry, and context menu.
	refreshPaths := []string{targetExe}
	if iconPath != "" {
		refreshPaths = append(refreshPaths, iconPath)
	}

	emit(0.85, "正在创建快捷方式…", "")
	if opts.StartMenuShortcut {
		if smDir := plat.StartMenuDir(); smDir != "" {
			appLnk := filepath.Join(smDir, AppName+".lnk")
			if err := plat.CreateShortcut(appLnk, targetExe, "", dir, iconLocation, "JustDrop — Windows 与苹果设备原生隔空投送"); err != nil {
				return res, fmt.Errorf("创建开始菜单快捷方式失败：%w", err)
			}
			refreshPaths = append(refreshPaths, appLnk)

			// Mandatory emergency recovery shortcut: Restore Windows Wi-Fi.
			restoreExe := filepath.Join(dir, RestoreWifiExeName)
			restoreLnk := filepath.Join(smDir, RestoreWifiShortcutName+".lnk")
			if err := plat.CreateShortcut(restoreLnk, restoreExe, "--lang zh-CN", dir, iconLocation, "一键恢复 Windows 原厂 Wi-Fi 与清理网络规则"); err != nil {
				return res, fmt.Errorf("创建恢复网络快捷方式失败：%w", err)
			}
			refreshPaths = append(refreshPaths, restoreLnk)

			uninstLnk := filepath.Join(smDir, UninstallShortcutName+".lnk")
			if err := plat.CreateShortcut(uninstLnk, uninstPath, "--uninstall", dir, uninstPath+",0", "卸载 JustDrop"); err != nil {
				return res, fmt.Errorf("创建卸载快捷方式失败：%w", err)
			}
			refreshPaths = append(refreshPaths, uninstLnk)
		}
	}

	if dtPrimary, dtAll := plat.DesktopShortcutPaths(); dtPrimary != "" {
		updateDesktop := opts.DesktopShortcut
		if !updateDesktop {
			for _, p := range dtAll {
				if _, statErr := os.Stat(p); statErr == nil {
					updateDesktop = true
					dtPrimary = p
					break
				}
			}
		}
		if updateDesktop {
			if err := plat.CreateShortcut(dtPrimary, targetExe, "", dir, iconLocation, "JustDrop — Windows 与苹果设备原生隔空投送"); err != nil {
				return res, fmt.Errorf("创建桌面快捷方式失败：%w", err)
			}
			refreshPaths = append(refreshPaths, dtPrimary)
		}
	}

	if opts.ConfigureAutoStart {
		emit(0.89, "正在配置开机自动运行…", "")
		_ = plat.SetAutoStart(targetExe, opts.AutoStart)
	}

	emit(0.92, "正在写入系统卸载信息…", "")
	if err := plat.WriteUninstallRegistry(bundle.Meta, dir, iconLocation); err != nil {
		return res, fmt.Errorf("写入系统卸载信息失败：%w", err)
	}
	plat.RefreshShellIcons(refreshPaths...)

	if opts.ContextMenu {
		emit(0.95, "正在配置右键发送菜单…", "")
		res.ContextMenu = plat.RegisterContextMenu(dir)
	} else {
		res.ContextMenu = ContextMenuResult{Mode: "skipped"}
	}

	emit(1.0, "安装完成", dir)
	return res, nil
}

const (
	RestoreWifiShortcutName = "JustDrop — 恢复 Windows Wi-Fi"
	UninstallShortcutName   = "卸载 JustDrop"
)

// Uninstall safely restores Windows Wi-Fi & cleans firewall rules FIRST, stops
// and deletes JustDropService, unregisters Explorer context menus, cleans
// shortcuts, registry entries, runtime data (and optionally user settings),
// removes tracked application files, and schedules self-deletion.
func Uninstall(ctx context.Context, plat Platform, opts UninstallOptions, report func(Progress)) error {
	emit := func(frac float32, stage, detail string) {
		if report != nil {
			report(Progress{Fraction: frac, Stage: stage, Detail: detail})
		}
	}

	existing := plat.ExistingInstall()
	dir := strings.TrimSpace(opts.InstallDir)
	if dir == "" {
		dir = existing.InstallDir
	}
	if dir == "" {
		dir = plat.DefaultInstallDir()
	}
	dir = filepath.Clean(dir)

	emit(0.05, "正在检查运行状态…", dir)
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("无法打开 JustDrop 安装目录：%w", err)
	}
	defer root.Close()
	files, err := readInstalledFiles(root)
	if err != nil {
		return fmt.Errorf("读取安装文件清单失败：%w", err)
	}
	if files == nil {
		return errors.New("指定目录没有找到 JustDrop 安装文件")
	}
	cleanRegistration := !existing.Found || sameInstallDir(dir, existing.InstallDir)

	running, err := plat.HasRunningApp(dir)
	if err == nil && running {
		if !opts.ForceCloseRunning {
			return ErrAppRunning
		}
		emit(0.12, "正在关闭运行中的 JustDrop…", "请稍候")
		if err := plat.CloseRunningApp(dir); err != nil {
			return fmt.Errorf("无法关闭正在运行的 JustDrop，请手动退出后重试：%w", err)
		}
	}

	if cleanRegistration {
		// STEP 1 (FIRST!): Restore Windows Wi-Fi and clean firewall rules while
		// justdrop-restore-wifi.exe and rollback scripts are still present.
		emit(0.20, "正在恢复 Windows Wi-Fi 与清理网络规则…", "确保卸载后系统无线网络完全正常")
		if err := plat.RestoreWifiAndFirewall(dir); err != nil {
			return fmt.Errorf("恢复 Windows 原厂 Wi-Fi 失败，已安全中止卸载以保留恢复工具与网络回滚记录（请先运行「JustDrop — 恢复 Windows Wi-Fi」确认无线网络恢复后再重试卸载）：%w", err)
		}

		// STEP 2: Stop and delete JustDropService cleanly so binaries unlock.
		emit(0.34, "正在停止并移除后台服务…", ServiceName)
		if err := plat.DeleteService(ctx); err != nil {
			return fmt.Errorf("移除后台服务失败：%w", err)
		}

		// STEP 3: Unregister File Explorer context menu (Win11 + classic fallback).
		emit(0.48, "正在注销文件右键菜单…", "")
		_ = plat.UnregisterContextMenu(dir)

		// STEP 4: Remove Start Menu & Desktop shortcuts.
		emit(0.56, "正在移除快捷方式…", "")
		var removedShortcuts []string
		if smDir := plat.StartMenuDir(); smDir != "" {
			for _, name := range []string{
				AppName + ".lnk",
				RestoreWifiShortcutName + ".lnk",
				"JustDrop — Restore Windows Wi-Fi.lnk",
				UninstallShortcutName + ".lnk",
				"Uninstall JustDrop.lnk",
			} {
				p := filepath.Join(smDir, name)
				_ = plat.RemoveShortcut(p)
				removedShortcuts = append(removedShortcuts, p)
			}
			_ = os.Remove(smDir)
		}
		_, dtAll := plat.DesktopShortcutPaths()
		for _, dt := range dtAll {
			_ = plat.RemoveShortcut(dt)
			removedShortcuts = append(removedShortcuts, dt)
		}
		plat.RefreshShellIcons(removedShortcuts...)

		// STEP 5: Delete uninstall registry, auto-start, and runtime data.
		emit(0.64, "正在清理系统注册与开机自启…", "")
		_ = plat.DeleteUninstallRegistry()
		_ = plat.DeleteAutoStart()

		detail := "清理服务日志与运行缓存"
		if opts.RemoveUserData {
			detail = "同时清除本机偏好设置与传输记录"
		}
		emit(0.68, "正在清理系统数据…", detail)
		_ = plat.CleanupRuntimeData(opts.RemoveUserData)
	}

	// STEP 6: Remove tracked application files safely.
	emit(0.76, "正在删除程序文件…", dir)
	if err := writeInstalledFiles(root, files); err != nil {
		return fmt.Errorf("保存卸载文件清单失败：%w", err)
	}
	if err := removeApplicationFiles(root, files); err != nil {
		return fmt.Errorf("删除程序文件失败：%w", err)
	}
	if err := root.Close(); err != nil {
		return err
	}

	emit(0.94, "正在收尾清理…", "")
	if err := plat.ScheduleSelfDeleteDir(dir); err != nil {
		return fmt.Errorf("安排卸载程序自清理失败：%w", err)
	}

	emit(1.0, "卸载完成", dir)
	return nil
}

const versionedIconPrefix = "justdrop-icon-"

// versionedIcon generates a content-hashed .ico from embedded IconPNG (or an
// icon PNG found inside root) so Windows Explorer bypasses stale icon caches.
func versionedIcon(root *os.Root, embeddedPNG []byte) (string, []byte) {
	pngBytes := embeddedPNG
	if len(pngBytes) == 0 {
		for _, candidate := range []string{
			filepath.Join("Assets", "Square150x150Logo.png"),
			"icon.png",
		} {
			if data, err := root.ReadFile(candidate); err == nil && len(data) > 0 {
				pngBytes = data
				break
			}
		}
	}
	if len(pngBytes) == 0 {
		return "", nil
	}
	icoBytes, err := BuildWinICO(pngBytes)
	if err != nil {
		return "", nil
	}
	sum := sha256.Sum256(pngBytes)
	return fmt.Sprintf("%s%x.ico", versionedIconPrefix, sum[:4]), icoBytes
}
