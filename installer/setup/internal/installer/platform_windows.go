//go:build windows

package installer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	uninstallRegBase       = `Software\Microsoft\Windows\CurrentVersion\Uninstall\`
	uninstallRegPath       = uninstallRegBase + AppName
	legacyInnoUninstallKey = uninstallRegBase + LegacyInnoAppID
	runRegPath             = `Software\Microsoft\Windows\CurrentVersion\Run`
	startupApprovedRegPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
	shellExtCLSID          = `{C4D7E291-6B3F-4A8D-9E12-5F0A8B7C3D41}`
	serviceDescription     = "Manages JustDrop AWDL radio, BLE discovery, Wi-Fi recovery watchdog, and safe AirDrop transfers without UAC prompts."
	createNoWindow         = 0x08000000
	createUnicodeEnv       = 0x00000400
	logonWithProfile       = 0x00000001
	sidLocalSystem         = "S-1-5-18"
	sidAdministrators      = "S-1-5-32-544"
)

type windowsPlatform struct{}

// DefaultPlatform returns the native Windows installer platform implementation.
func DefaultPlatform() Platform { return windowsPlatform{} }

func (windowsPlatform) DefaultInstallDir() string {
	base := strings.TrimSpace(os.Getenv("ProgramFiles"))
	if base == "" {
		base = `C:\Program Files`
	}
	return filepath.Join(base, AppName)
}

func (windowsPlatform) ProgramDataDir() string {
	base := strings.TrimSpace(os.Getenv("ProgramData"))
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, AppName)
}

func (windowsPlatform) ExistingInstall() ExistingInstall {
	type candidate struct {
		root   registry.Key
		subkey string
		legacy bool
	}
	candidates := []candidate{
		{registry.LOCAL_MACHINE, uninstallRegPath, false},
		{registry.LOCAL_MACHINE, legacyInnoUninstallKey, true},
		{registry.CURRENT_USER, uninstallRegPath, false},
		{registry.CURRENT_USER, legacyInnoUninstallKey, true},
	}
	for _, cand := range candidates {
		k, err := registry.OpenKey(cand.root, cand.subkey, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		loc, _, _ := k.GetStringValue("InstallLocation")
		ver, _, _ := k.GetStringValue("DisplayVersion")
		_ = k.Close()
		loc = strings.TrimSpace(strings.Trim(loc, `"`))
		if loc == "" {
			continue
		}
		return ExistingInstall{
			Found:      true,
			InstallDir: filepath.Clean(loc),
			Version:    strings.TrimSpace(ver),
			LegacyInno: cand.legacy,
		}
	}
	return ExistingInstall{}
}

func (windowsPlatform) FreeDiskSpace(dir string) (uint64, error) {
	probe := filepath.Clean(dir)
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	ptr, err := windows.UTF16PtrFromString(probe)
	if err != nil {
		return 0, err
	}
	var freeBytes, totalBytes, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &freeBytes, &totalBytes, &totalFree); err != nil {
		return 0, err
	}
	return freeBytes, nil
}

func systemExePath(name string) string {
	winDir := os.Getenv("WINDIR")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	for _, p := range []string{
		filepath.Join(winDir, "System32", name),
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

func powershellPath() string {
	winDir := os.Getenv("WINDIR")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	for _, p := range []string{
		filepath.Join(winDir, `Sysnative\WindowsPowerShell\v1.0\powershell.exe`),
		filepath.Join(winDir, `System32\WindowsPowerShell\v1.0\powershell.exe`),
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p
	}
	return "powershell.exe"
}

func runHiddenCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	return cmd.CombinedOutput()
}

var (
	user32DLL                    = windows.NewLazySystemDLL("user32.dll")
	procEnumWindows              = user32DLL.NewProc("EnumWindows")
	procFindWindowW              = user32DLL.NewProc("FindWindowW")
	procFindWindowExW            = user32DLL.NewProc("FindWindowExW")
	procGetWindowThreadProcessId = user32DLL.NewProc("GetWindowThreadProcessId")
	procPostMessageW             = user32DLL.NewProc("PostMessageW")
	procGetShellWindow           = user32DLL.NewProc("GetShellWindow")

	advapi32DLL                 = windows.NewLazySystemDLL("advapi32.dll")
	procCreateProcessWithTokenW = advapi32DLL.NewProc("CreateProcessWithTokenW")

	userenvDLL                  = windows.NewLazySystemDLL("userenv.dll")
	procCreateEnvironmentBlock  = userenvDLL.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock = userenvDLL.NewProc("DestroyEnvironmentBlock")

	ole32DLL             = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx   = ole32DLL.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32DLL.NewProc("CoUninitialize")
	procCoCreateInstance = ole32DLL.NewProc("CoCreateInstance")

	shell32DLL         = windows.NewLazySystemDLL("shell32.dll")
	procSHChangeNotify = shell32DLL.NewProc("SHChangeNotify")

	enumCloseMu      sync.Mutex
	enumCloseTargets map[uint32]struct{}
	enumCloseOnce    sync.Once
	enumCloseCB      uintptr
)

const (
	wmClose           = 0x0010
	wmAppGracefulExit = 0x8000 + 43
	trayHostTitle     = "JustDropTrayHost"
)

func postTrayGracefulExitToPIDs(pids []uint32) bool {
	titlePtr, err := windows.UTF16PtrFromString(trayHostTitle)
	if err != nil {
		return false
	}
	targetSet := make(map[uint32]struct{}, len(pids))
	for _, pid := range pids {
		targetSet[pid] = struct{}{}
	}

	posted := false
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
	for hwnd != 0 {
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if _, ok := targetSet[pid]; ok {
			_, _, _ = procPostMessageW.Call(hwnd, wmAppGracefulExit, 0, 0)
			posted = true
		}
		hwnd, _, _ = procFindWindowExW.Call(0, hwnd, 0, uintptr(unsafe.Pointer(titlePtr)))
	}
	return posted
}

func postWMCloseToPIDs(pids []uint32) {
	enumCloseOnce.Do(func() {
		enumCloseCB = syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
			var pid uint32
			_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if _, ok := enumCloseTargets[pid]; ok {
				_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
			}
			return 1
		})
	})
	enumCloseMu.Lock()
	defer enumCloseMu.Unlock()
	enumCloseTargets = make(map[uint32]struct{}, len(pids))
	for _, pid := range pids {
		enumCloseTargets[pid] = struct{}{}
	}
	defer func() { enumCloseTargets = nil }()
	_, _, _ = procEnumWindows.Call(enumCloseCB, 0)
}

var trackedAppExecutables = []string{
	ExeName,
	CliExeName,
	RadioUsbExeName,
	RadioPcieExeName,
}

func findRunningAppPIDs(dir string) ([]uint32, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	absDir = filepath.Clean(absDir)
	targets := make(map[string]string, len(trackedAppExecutables))
	for _, name := range trackedAppExecutables {
		targets[strings.ToLower(name)] = filepath.Join(absDir, name)
	}
	selfPID := uint32(os.Getpid())

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return nil, nil
		}
		return nil, err
	}

	var matched []uint32
	buf := make([]uint16, 1024)
	for {
		if pe.ProcessID != 0 && pe.ProcessID != selfPID {
			exeName := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
			if wantPath, ok := targets[exeName]; ok {
				if h, oerr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID); oerr == nil {
					size := uint32(len(buf))
					if qerr := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); qerr == nil {
						exePath := filepath.Clean(windows.UTF16ToString(buf[:size]))
						if strings.EqualFold(exePath, wantPath) {
							matched = append(matched, pe.ProcessID)
						}
					}
					_ = windows.CloseHandle(h)
				}
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return nil, err
		}
	}
	return matched, nil
}

func waitForAppExit(dir string, timeout time.Duration) ([]uint32, error) {
	deadline := time.Now().Add(timeout)
	for {
		pids, err := findRunningAppPIDs(dir)
		if err != nil || len(pids) == 0 {
			return pids, err
		}
		if time.Now().After(deadline) {
			return pids, nil
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func (windowsPlatform) HasRunningApp(dir string) (bool, error) {
	pids, err := findRunningAppPIDs(dir)
	if err != nil {
		return false, err
	}
	return len(pids) > 0, nil
}

func (windowsPlatform) CloseRunningApp(dir string) error {
	pids, err := findRunningAppPIDs(dir)
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return nil
	}
	// First request instant graceful shutdown through JustDropTrayHost (WM_APP + 43)
	// so MinimizeToTrayOnClose=true does not intercept WM_CLOSE and tray icon cleanup
	// + window bounds persistence finish cleanly in milliseconds.
	if postTrayGracefulExitToPIDs(pids) {
		pids, err = waitForAppExit(dir, 3*time.Second)
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			return nil
		}
	}
	postWMCloseToPIDs(pids)
	pids, err = waitForAppExit(dir, 6*time.Second)
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return nil
	}
	for _, pid := range pids {
		if h, oerr := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid); oerr == nil {
			_ = windows.TerminateProcess(h, 1)
			_ = windows.CloseHandle(h)
		}
	}
	pids, err = waitForAppExit(dir, 5*time.Second)
	if err != nil {
		return err
	}
	if len(pids) > 0 {
		return fmt.Errorf("进程未能退出 (PID: %v)", pids)
	}
	return nil
}

func (windowsPlatform) StopService(ctx context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("无法连接 Windows 服务管理器：%w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return fmt.Errorf("打开服务 %s 失败：%w", ServiceName, err)
	}
	defer s.Close()

	st, err := s.Query()
	if err == nil && st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil &&
		!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
		!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
		return fmt.Errorf("请求停止服务 %s 失败：%w", ServiceName, err)
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		st, err := s.Query()
		if err != nil {
			if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				return nil
			}
		} else if st.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("等待服务 %s 停止超时（15 秒）", ServiceName)
}

func (windowsPlatform) StartService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	defer s.Close()

	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

func (windowsPlatform) VerifyProgramDataSafe(dataDir string) error {
	if _, err := os.Lstat(dataDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("检查系统数据目录失败：%w", err)
	}

	isReparsePoint := func(p string) (bool, error) {
		ptr, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return false, err
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			return false, err
		}
		return (attrs & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0, nil
	}

	if rp, err := isReparsePoint(dataDir); err != nil {
		return fmt.Errorf("校验系统数据目录属性失败：%w", err)
	} else if rp {
		return fmt.Errorf("出于安全保护，检测到 %s 为符号链接或挂载点，拒绝继续安装。请以管理员身份删除该目录后重试。", dataDir)
	}

	sd, err := windows.GetNamedSecurityInfo(dataDir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("读取 %s 所有者安全信息失败：%w", dataDir, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("解析 %s 所有者账户失败", dataDir)
	}
	ownerSID := owner.String()
	if ownerSID != sidLocalSystem && ownerSID != sidAdministrators {
		return fmt.Errorf("出于安全保护，已存在的系统数据目录 %s 归属于非信任账户（%s），拒绝继续安装。请以管理员身份移除该目录后重试。", dataDir, ownerSID)
	}

	var badPath string
	walkErr := filepath.WalkDir(dataDir, func(p string, _ fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rp, err := isReparsePoint(p)
		if err != nil {
			return err
		}
		if rp {
			badPath = p
			return fs.SkipAll
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		return fmt.Errorf("出于安全保护，无法完整校验系统数据目录 %s（%v），拒绝继续安装。请以管理员身份检查目录权限后重试。", dataDir, walkErr)
	}
	if badPath != "" {
		return fmt.Errorf("出于安全保护，系统数据目录包含符号链接或挂载点（%s），拒绝继续安装。请以管理员身份清理后重试。", badPath)
	}
	return nil
}

func (windowsPlatform) HardenProgramDataACL(dataDir string) error {
	for _, sub := range []string{
		"",
		"logs",
		"diagnostics",
		"firmware",
		filepath.Join("firmware", "rtw88"),
		filepath.Join("firmware", "rtw89"),
		filepath.Join("firmware", "rtlwifi"),
	} {
		if err := os.MkdirAll(filepath.Join(dataDir, sub), 0o755); err != nil {
			return fmt.Errorf("创建目录失败：%w", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	icacls := systemExePath("icacls.exe")
	out, err := runHiddenCmd(ctx, icacls, dataDir, "/inheritance:r", "/grant:r",
		"*S-1-5-18:(OI)(CI)F",
		"*S-1-5-32-544:(OI)(CI)F",
		"*S-1-5-32-545:(OI)(CI)RX",
	)
	if err != nil {
		return fmt.Errorf("icacls 权限加固失败（%v）：%s", err, strings.TrimSpace(string(out)))
	}
	// Reset child ACEs so every subdirectory and firmware file inherits the hardened ACL.
	_, _ = runHiddenCmd(ctx, icacls, filepath.Join(dataDir, "*"), "/reset", "/T", "/C")
	return nil
}

func (windowsPlatform) RegisterAndStartService(installDir string) error {
	svcBin := filepath.Join(installDir, ServiceExeName)
	if _, err := os.Stat(svcBin); err != nil {
		return fmt.Errorf("未找到后台服务程序 %s：%w", svcBin, err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("无法连接 Windows 服务管理器：%w", err)
	}
	defer m.Disconnect()

	quotedBin := fmt.Sprintf(`"%s"`, svcBin)
	s, err := m.OpenService(ServiceName)
	if err == nil {
		existingCfg, _ := s.Config()
		cfg := mgr.Config{
			ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
			StartType:        mgr.StartAutomatic,
			ErrorControl:     mgr.ErrorNormal,
			BinaryPathName:   quotedBin,
			ServiceStartName: "LocalSystem",
			DisplayName:      ServiceDisplayName,
			Description:      serviceDescription,
			SidType:          existingCfg.SidType,
			DelayedAutoStart: true,
		}
		if uerr := s.UpdateConfig(cfg); uerr != nil {
			_ = s.Close()
			return fmt.Errorf("更新服务配置失败：%w", uerr)
		}
	} else if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		cfg := mgr.Config{
			ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
			StartType:        mgr.StartAutomatic,
			ErrorControl:     mgr.ErrorNormal,
			ServiceStartName: "LocalSystem",
			DisplayName:      ServiceDisplayName,
			Description:      serviceDescription,
			DelayedAutoStart: true,
		}
		s, err = m.CreateService(ServiceName, svcBin, cfg)
		if err != nil {
			return fmt.Errorf("注册系统服务失败：%w", err)
		}
	} else {
		return fmt.Errorf("查询系统服务失败：%w", err)
	}
	defer s.Close()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)

	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("启动 JustDrop 后台服务失败（请查看 %%ProgramData%%\\JustDrop\\logs\\justdrop-service.log）：%w", err)
	}
	return nil
}

func (p windowsPlatform) DeleteService(ctx context.Context) error {
	_ = p.StopService(ctx)
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return err
	}
	defer s.Close()

	if err := s.Delete(); err != nil &&
		!errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) &&
		!errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	return nil
}

func (p windowsPlatform) RestoreWifiAndFirewall(installDir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	restoreExe := filepath.Join(installDir, RestoreWifiExeName)
	oemScript := filepath.Join(installDir, "driver", "regproxy", "scripts", "restore-oem-wifi.ps1")
	rollbackJSON := filepath.Join(p.ProgramDataDir(), "regproxy-rollback.json")
	_, rollbackErr := os.Stat(rollbackJSON)
	rollbackExists := rollbackErr == nil

	var restoreErr error
	if _, err := os.Stat(restoreExe); err == nil {
		args := []string{"--quiet"}
		if _, serr := os.Stat(oemScript); serr == nil {
			args = append(args, "--oem-script", oemScript)
		} else if !rollbackExists {
			args = append(args, "--skip-oem-rollback")
		}
		out, rerr := runHiddenCmd(ctx, restoreExe, args...)
		if rerr != nil {
			detail := strings.TrimSpace(string(out))
			if detail != "" {
				restoreErr = fmt.Errorf("恢复 Windows 原厂 Wi-Fi 失败（%w）：%s", rerr, detail)
			} else {
				restoreErr = fmt.Errorf("恢复 Windows 原厂 Wi-Fi 失败（%w）", rerr)
			}
		} else if _, rStatErr := os.Stat(rollbackJSON); rStatErr == nil {
			// Belt-and-suspenders fallback: if regproxy-rollback.json still exists, invoke restore-oem-wifi.ps1 directly.
			if _, serr := os.Stat(oemScript); serr == nil {
				psOut, psErr := runHiddenCmd(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", oemScript)
				if psErr != nil {
					detail := strings.TrimSpace(string(psOut))
					if detail != "" {
						restoreErr = fmt.Errorf("恢复 Windows 原厂 Wi-Fi 失败（%w）：%s（保留 %s）", psErr, detail, rollbackJSON)
					} else {
						restoreErr = fmt.Errorf("恢复 Windows 原厂 Wi-Fi 失败（%w，保留 %s）", psErr, rollbackJSON)
					}
				} else if _, stillErr := os.Stat(rollbackJSON); stillErr == nil {
					restoreErr = fmt.Errorf("未确认清除网络回滚记录 %s", rollbackJSON)
				}
			} else {
				restoreErr = fmt.Errorf("未确认清除网络回滚记录 %s 且缺少恢复脚本 %s", rollbackJSON, oemScript)
			}
		}
	} else if rollbackExists {
		if _, serr := os.Stat(oemScript); serr == nil {
			psOut, psErr := runHiddenCmd(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", oemScript)
			if psErr != nil {
				detail := strings.TrimSpace(string(psOut))
				if detail != "" {
					restoreErr = fmt.Errorf("缺少恢复程序 %s 且执行恢复脚本失败（%w）：%s", restoreExe, psErr, detail)
				} else {
					restoreErr = fmt.Errorf("缺少恢复程序 %s 且执行恢复脚本失败（%w）", restoreExe, psErr)
				}
			} else if _, stillErr := os.Stat(rollbackJSON); stillErr == nil {
				restoreErr = fmt.Errorf("未确认清除网络回滚记录 %s", rollbackJSON)
			}
		} else {
			restoreErr = fmt.Errorf("缺少恢复程序 %s 且网络回滚记录 %s 仍存在", restoreExe, rollbackJSON)
		}
	}

	// Belt-and-suspenders firewall rule cleanup (ensures zero residual rules
	// even if the service was already stopped or restore-wifi binary was absent).
	const fwCleanup = `Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop HTTPS (awdl0)' -ErrorAction SilentlyContinue; Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop mDNS (awdl0)' -ErrorAction SilentlyContinue; Get-NetFirewallRule -Group 'JustDrop AWDL' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`
	_, _ = runHiddenCmd(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", fwCleanup)
	return restoreErr
}

func appendSetupLog(dataDir, msg string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	logDir := filepath.Join(dataDir, "logs")
	if os.MkdirAll(logDir, 0o755) != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(logDir, "setup.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "[%s] %s\n", time.Now().Format(time.RFC3339), msg)
}

func (p windowsPlatform) RegisterContextMenu(installDir string) ContextMenuResult {
	dllPath := filepath.Join(installDir, ShellExtDllName)
	if _, err := os.Stat(dllPath); err != nil {
		return ContextMenuResult{Mode: "skipped"}
	}

	scriptPath := filepath.Join(installDir, "scripts", "register-sparse-package.ps1")
	msixPath := filepath.Join(installDir, "JustDrop.ShellExt.msix")
	manifestPath := filepath.Join(installDir, "AppxManifest.xml")

	if _, err := os.Stat(scriptPath); err == nil {
		var psArgs string
		if _, merr := os.Stat(msixPath); merr == nil {
			psArgs = fmt.Sprintf(`-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%s" -ExternalLocation "%s" -MsixPath "%s"`,
				scriptPath, installDir, msixPath)
		} else if _, aerr := os.Stat(manifestPath); aerr == nil {
			psArgs = fmt.Sprintf(`-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%s" -ExternalLocation "%s" -ManifestPath "%s"`,
				scriptPath, installDir, manifestPath)
		}
		if psArgs != "" {
			psExe := powershellPath()
			cmdLine := fmt.Sprintf(`"%s" %s`, psExe, psArgs)
			code, err := launchWithExplorerToken(psExe, cmdLine, installDir, true, true)
			if err == nil && code == 0 {
				// register-sparse-package.ps1 removes the HKCU classic fallback key when
				// Sparse MSIX succeeds and writes it when falling back on Windows 10 or
				// unsigned Windows 11 builds without Developer Mode.
				if hasClassicContextMenuKey() {
					return ContextMenuResult{
						Mode: "classic",
						Note: "已自动启用经典右键菜单（Windows 11 可在「显示更多选项」中使用）",
					}
				}
				return ContextMenuResult{
					Mode: "modern",
					Note: "已启用文件右键「使用 JustDrop 发送」菜单",
				}
			}
			appendSetupLog(p.ProgramDataDir(), fmt.Sprintf("Windows 11 Sparse MSIX context menu skipped (exit=%d, err=%v); falling back to classic Explorer context menu", code, err))
		}
	}

	// Non-blocking fallback: register the per-user classic IExplorerCommand COM handler.
	if err := registerClassicContextMenu(dllPath); err != nil {
		appendSetupLog(p.ProgramDataDir(), fmt.Sprintf("Classic Explorer context menu fallback failed: %v", err))
		return ContextMenuResult{
			Mode: "unavailable",
			Note: "右键菜单暂未自动启用，您随时可通过拖拽或应用内按钮发送文件",
		}
	}
	return ContextMenuResult{
		Mode: "classic",
		Note: "已自动启用经典右键菜单（Windows 11 可在「显示更多选项」中使用）",
	}
}

func interactiveUserSID() (string, error) {
	shellHwnd, _, _ := procGetShellWindow.Call()
	if shellHwnd == 0 {
		return "", errors.New("explorer shell window unavailable")
	}
	var shellPID uint32
	_, _, _ = procGetWindowThreadProcessId.Call(shellHwnd, uintptr(unsafe.Pointer(&shellPID)))
	if shellPID == 0 {
		return "", errors.New("explorer process id unavailable")
	}

	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, shellPID)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(hProc)

	var hToken windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_QUERY, &hToken); err != nil {
		return "", err
	}
	defer hToken.Close()

	tu, err := hToken.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		if err == nil {
			err = errors.New("explorer token user SID unavailable")
		}
		return "", err
	}
	sid := strings.TrimSpace(tu.User.Sid.String())
	if sid == "" {
		return "", errors.New("empty explorer user SID")
	}
	return sid, nil
}

func hasClassicContextMenuKey() bool {
	const (
		classesVerbSubkey = `*\shell\JustDropSend`
		hkcuVerbSubkey    = `Software\Classes\` + classesVerbSubkey
	)
	// Under cross-account UAC elevation (OTS UAC), HKCU belongs to the elevated
	// administrator rather than the interactive desktop user that ran
	// register-sparse-package.ps1 via Explorer's token. Inspect the interactive
	// user's HKEY_USERS\<SID>_Classes (UsrClass.dat) and HKEY_USERS\<SID>\Software\Classes
	// hives first, falling back to HKCU only if the desktop user's hive is unreachable.
	if sid, err := interactiveUserSID(); err == nil {
		checkedInteractiveHive := false
		for _, probe := range []struct {
			hive   string
			subkey string
		}{
			{sid + "_Classes", classesVerbSubkey},
			{sid, hkcuVerbSubkey},
		} {
			rootKey, herr := registry.OpenKey(registry.USERS, probe.hive, registry.QUERY_VALUE)
			if herr != nil {
				continue
			}
			checkedInteractiveHive = true
			k, kerr := registry.OpenKey(rootKey, probe.subkey, registry.QUERY_VALUE)
			_ = rootKey.Close()
			if kerr == nil {
				_ = k.Close()
				return true
			}
		}
		if checkedInteractiveHive {
			return false
		}
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, hkcuVerbSubkey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

func registerClassicContextMenu(dllPath string) error {
	clsidKey, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\CLSID\`+shellExtCLSID, registry.SET_VALUE)
	if err != nil {
		return err
	}
	_ = clsidKey.SetStringValue("", "JustDrop File Explorer Context Menu")
	_ = clsidKey.Close()

	inprocKey, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\CLSID\`+shellExtCLSID+`\InprocServer32`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	if err := inprocKey.SetStringValue("", dllPath); err != nil {
		_ = inprocKey.Close()
		return err
	}
	_ = inprocKey.SetStringValue("ThreadingModel", "Apartment")
	_ = inprocKey.Close()

	for _, shellPath := range []string{
		`Software\Classes\*\shell\JustDropSend`,
		`Software\Classes\Directory\shell\JustDropSend`,
	} {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, shellPath, registry.SET_VALUE)
		if err != nil {
			return err
		}
		_ = k.SetStringValue("ExplorerCommandHandler", shellExtCLSID)
		_ = k.SetStringValue("MultiSelectModel", "Player")
		// Prevent Windows from selecting JustDropSend as the default double-click
		// action for unknown/extensionless files.
		_ = k.SetStringValue("NeverDefault", "")
		_ = k.Close()
	}
	return nil
}

func (windowsPlatform) UnregisterContextMenu(installDir string) error {
	scriptPath := filepath.Join(installDir, "scripts", "unregister-sparse-package.ps1")
	if _, err := os.Stat(scriptPath); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, _ = runHiddenCmd(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
		cancel()
		// Also attempt under the interactive user token in case the sparse package
		// was registered only for the desktop user.
		psExe := powershellPath()
		cmdLine := fmt.Sprintf(`"%s" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%s"`, psExe, scriptPath)
		_, _ = launchWithExplorerToken(psExe, cmdLine, installDir, true, true)
	}

	// Clean up classic per-user fallback registry keys cleanly.
	for _, sub := range []string{
		`Software\Classes\*\shell\JustDropSend`,
		`Software\Classes\Directory\shell\JustDropSend`,
		`Software\Classes\CLSID\` + shellExtCLSID + `\InprocServer32`,
		`Software\Classes\CLSID\` + shellExtCLSID,
	} {
		_ = registry.DeleteKey(registry.CURRENT_USER, sub)
	}
	return nil
}

func (windowsPlatform) DesktopShortcutPaths() (string, []string) {
	var all []string
	add := func(dir string) {
		if strings.TrimSpace(dir) == "" {
			return
		}
		p := filepath.Join(dir, AppName+".lnk")
		for _, exist := range all {
			if strings.EqualFold(exist, p) {
				return
			}
		}
		all = append(all, p)
	}
	if p, err := knownFolderPath(windows.FOLDERID_PublicDesktop); err == nil && p != "" {
		add(p)
	}
	if p, err := knownFolderPath(windows.FOLDERID_Desktop); err == nil && p != "" {
		add(p)
	}
	if len(all) == 0 {
		if home, err := os.UserHomeDir(); err == nil {
			add(filepath.Join(home, "Desktop"))
		}
	}
	if len(all) == 0 {
		return "", nil
	}
	return all[0], all
}

func (windowsPlatform) StartMenuDir() string {
	if p, err := knownFolderPath(windows.FOLDERID_CommonPrograms); err == nil && p != "" {
		return filepath.Join(p, AppName)
	}
	if p, err := knownFolderPath(windows.FOLDERID_Programs); err == nil && p != "" {
		return filepath.Join(p, AppName)
	}
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		return filepath.Join(appdata, `Microsoft\Windows\Start Menu\Programs`, AppName)
	}
	return ""
}

func knownFolderPath(id *windows.KNOWNFOLDERID) (string, error) {
	return windows.KnownFolderPath(id, 0)
}

var (
	clsidShellLink  = windows.GUID{Data1: 0x00021401, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIShellLinkW  = windows.GUID{Data1: 0x000214F9, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIPersistFile = windows.GUID{Data1: 0x0000010b, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
)

type comVTable struct {
	methods [24]uintptr
}

type comObject struct {
	vtbl *comVTable
}

func (o *comObject) call(idx int, args ...uintptr) uintptr {
	callArgs := make([]uintptr, 0, len(args)+1)
	callArgs = append(callArgs, uintptr(unsafe.Pointer(o)))
	callArgs = append(callArgs, args...)
	hr, _, _ := syscall.SyscallN(o.vtbl.methods[idx], callArgs...)
	return hr
}

func parseIconLocation(iconLocation, targetExe string) (string, int32) {
	iconLocation = strings.TrimSpace(iconLocation)
	if iconLocation == "" {
		return targetExe, 0
	}
	if comma := strings.LastIndex(iconLocation, ","); comma > 0 {
		if idx, err := strconv.Atoi(strings.TrimSpace(iconLocation[comma+1:])); err == nil {
			return strings.TrimSpace(iconLocation[:comma]), int32(idx)
		}
	}
	return iconLocation, 0
}

func (windowsPlatform) CreateShortcut(lnkPath, targetExe, args, workDir, iconLocation, desc string) error {
	if err := os.MkdirAll(filepath.Dir(lnkPath), 0o755); err != nil {
		return err
	}
	iconPath, iconIdx := parseIconLocation(iconLocation, targetExe)

	targetPtr, err := windows.UTF16PtrFromString(targetExe)
	if err != nil {
		return err
	}
	lnkPtr, err := windows.UTF16PtrFromString(lnkPath)
	if err != nil {
		return err
	}
	iconPtr, err := windows.UTF16PtrFromString(iconPath)
	if err != nil {
		return err
	}
	var argsPtr *uint16
	if strings.TrimSpace(args) != "" {
		if argsPtr, err = windows.UTF16PtrFromString(args); err != nil {
			return err
		}
	}
	var workDirPtr *uint16
	if strings.TrimSpace(workDir) != "" {
		if workDirPtr, err = windows.UTF16PtrFromString(workDir); err != nil {
			return err
		}
	}
	var descPtr *uint16
	if strings.TrimSpace(desc) != "" {
		if descPtr, err = windows.UTF16PtrFromString(desc); err != nil {
			return err
		}
	}

	const (
		coinitApartmentThreaded = 0x2
		clsctxInprocServer      = 0x1
		rpcEChangedMode         = 0x80010106
	)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	switch uint32(hr) {
	case 0, 1:
		defer procCoUninitialize.Call()
	case rpcEChangedMode:
	default:
		return fmt.Errorf("初始化 Windows 快捷方式环境失败（错误码 0x%08x）", uint32(hr))
	}

	var shellLink *comObject
	hr, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidShellLink)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIShellLinkW)),
		uintptr(unsafe.Pointer(&shellLink)),
	)
	if int32(hr) < 0 || shellLink == nil {
		return fmt.Errorf("创建快捷方式组件失败（错误码 0x%08x）", uint32(hr))
	}
	defer shellLink.call(2)

	// IShellLinkW vtable: 7=SetDescription, 9=SetWorkingDirectory, 11=SetArguments, 17=SetIconLocation, 20=SetPath
	if hr = shellLink.call(20, uintptr(unsafe.Pointer(targetPtr))); int32(hr) < 0 {
		return fmt.Errorf("设置快捷方式目标路径失败（错误码 0x%08x）", uint32(hr))
	}
	if argsPtr != nil {
		if hr = shellLink.call(11, uintptr(unsafe.Pointer(argsPtr))); int32(hr) < 0 {
			return fmt.Errorf("设置快捷方式启动参数失败（错误码 0x%08x）", uint32(hr))
		}
	}
	if workDirPtr != nil {
		if hr = shellLink.call(9, uintptr(unsafe.Pointer(workDirPtr))); int32(hr) < 0 {
			return fmt.Errorf("设置快捷方式工作目录失败（错误码 0x%08x）", uint32(hr))
		}
	}
	if hr = shellLink.call(17, uintptr(unsafe.Pointer(iconPtr)), uintptr(iconIdx)); int32(hr) < 0 {
		return fmt.Errorf("设置快捷方式图标失败（错误码 0x%08x）", uint32(hr))
	}
	if descPtr != nil {
		if hr = shellLink.call(7, uintptr(unsafe.Pointer(descPtr))); int32(hr) < 0 {
			return fmt.Errorf("设置快捷方式说明失败（错误码 0x%08x）", uint32(hr))
		}
	}

	var persistFile *comObject
	if hr = shellLink.call(0, uintptr(unsafe.Pointer(&iidIPersistFile)), uintptr(unsafe.Pointer(&persistFile))); int32(hr) < 0 || persistFile == nil {
		return fmt.Errorf("获取快捷方式保存接口失败（错误码 0x%08x）", uint32(hr))
	}
	defer persistFile.call(2)

	if hr = persistFile.call(6, uintptr(unsafe.Pointer(lnkPtr)), 1); int32(hr) < 0 {
		return fmt.Errorf("保存快捷方式文件失败（错误码 0x%08x）", uint32(hr))
	}
	return nil
}

func (windowsPlatform) RemoveShortcut(lnkPath string) error {
	for i := 0; i < 40; i++ {
		err := os.Remove(lnkPath)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	err := os.Remove(lnkPath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (windowsPlatform) IsAutoStartEnabled() (bool, bool) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegPath, registry.QUERY_VALUE)
	if err != nil {
		return false, false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(AppName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, true
		}
		return false, false
	}
	return strings.TrimSpace(val) != "", true
}

func (windowsPlatform) SetAutoStart(exePath string, enabled bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if enabled {
		return k.SetStringValue(AppName, fmt.Sprintf(`"%s" --tray`, exePath))
	}
	err = k.DeleteValue(AppName)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func (windowsPlatform) DeleteAutoStart() error {
	for _, path := range []string{runRegPath, startupApprovedRegPath} {
		if k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.SET_VALUE); err == nil {
			_ = k.DeleteValue(AppName)
			_ = k.DeleteValue(AppID)
			_ = k.Close()
		}
	}
	return nil
}

func (windowsPlatform) WriteUninstallRegistry(meta Metadata, installDir, iconLocation string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	exeName := meta.ExeName
	if exeName == "" {
		exeName = ExeName
	}
	uninst := filepath.Join(installDir, UninstallExeName)
	pub := meta.Publisher
	if pub == "" {
		pub = Publisher
	}
	if strings.TrimSpace(iconLocation) == "" {
		iconLocation = filepath.Join(installDir, exeName) + ",0"
	}

	strs := map[string]string{
		"DisplayName":          AppName,
		"DisplayVersion":       meta.Version,
		"DisplayIcon":          iconLocation,
		"Publisher":            pub,
		"URLInfoAbout":         ProjectURL,
		"URLUpdateInfo":        ProjectURL + "/releases",
		"HelpLink":             ProjectURL + "/issues",
		"InstallLocation":      installDir,
		"UninstallString":      fmt.Sprintf(`"%s" --uninstall`, uninst),
		"QuietUninstallString": fmt.Sprintf(`"%s" --uninstall /S`, uninst),
	}
	for name, val := range strs {
		if err := k.SetStringValue(name, val); err != nil {
			return err
		}
	}
	if meta.InstalledSize > 0 {
		kb := uint32((meta.InstalledSize + 1023) / 1024)
		_ = k.SetDWordValue("EstimatedSize", kb)
	}
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)

	// Remove legacy Inno Setup Uninstall entry so Windows Apps & Features shows only one JustDrop entry.
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, legacyInnoUninstallKey)
	_ = registry.DeleteKey(registry.CURRENT_USER, legacyInnoUninstallKey)
	return nil
}

func (windowsPlatform) DeleteUninstallRegistry() error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, uninstallRegPath)
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, legacyInnoUninstallKey)
	_ = registry.DeleteKey(registry.CURRENT_USER, uninstallRegPath)
	_ = registry.DeleteKey(registry.CURRENT_USER, legacyInnoUninstallKey)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

func (p windowsPlatform) CleanupRuntimeData(removeUserData bool) error {
	// Remove runtime logs, crash markers, firmware cache under %ProgramData%\JustDrop.
	if pd := p.ProgramDataDir(); pd != "" {
		_ = os.RemoveAll(pd)
	}
	// Remove SYSTEM per-SID DPAPI identity blobs (Issue #19).
	winDir := os.Getenv("WINDIR")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	_ = os.RemoveAll(filepath.Join(winDir, `System32\config\systemprofile\AppData\Local`, AppName))

	// Clean activation IPC marker dir; wipe entire %LocalAppData%\JustDrop if requested.
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		userDir := filepath.Join(localAppData, AppName)
		if removeUserData {
			_ = os.RemoveAll(userDir)
		} else {
			_ = os.RemoveAll(filepath.Join(userDir, "Activation"))
			_ = os.Remove(userDir) // only removes if empty
		}
	}
	return nil
}

// launchWithExplorerToken creates a non-elevated process using the interactive
// desktop shell's (explorer.exe) primary token so GUI apps retain drag-and-drop
// (not blocked by UIPI) and per-user scripts target the signed-in user.
func launchWithExplorerToken(exePath, cmdLine, workDir string, hideWindow, wait bool) (int, error) {
	shellHwnd, _, _ := procGetShellWindow.Call()
	if shellHwnd == 0 {
		return -1, errors.New("explorer shell window unavailable")
	}
	var shellPID uint32
	_, _, _ = procGetWindowThreadProcessId.Call(shellHwnd, uintptr(unsafe.Pointer(&shellPID)))
	if shellPID == 0 {
		return -1, errors.New("explorer process id unavailable")
	}

	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, shellPID)
	if err != nil {
		hProc, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, shellPID)
		if err != nil {
			return -1, err
		}
	}
	defer windows.CloseHandle(hProc)

	var hShellToken windows.Token
	if err := windows.OpenProcessToken(hProc, windows.TOKEN_DUPLICATE, &hShellToken); err != nil {
		return -1, err
	}
	defer hShellToken.Close()

	var hPrimary windows.Token
	const tokenAccess = windows.TOKEN_QUERY | windows.TOKEN_DUPLICATE | windows.TOKEN_ASSIGN_PRIMARY |
		windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(hShellToken, tokenAccess, nil, windows.SecurityImpersonation, windows.TokenPrimary, &hPrimary); err != nil {
		return -1, err
	}
	defer hPrimary.Close()

	var envBlock uintptr
	creationFlags := uint32(0)
	if hideWindow {
		creationFlags |= createNoWindow
	}
	if ok, _, _ := procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(hPrimary), 0); ok != 0 && envBlock != 0 {
		creationFlags |= createUnicodeEnv
		defer procDestroyEnvironmentBlock.Call(envBlock)
	}

	appPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return -1, err
	}
	cmdUTF16, err := windows.UTF16FromString(cmdLine)
	if err != nil {
		return -1, err
	}
	var workDirPtr *uint16
	if strings.TrimSpace(workDir) != "" {
		if workDirPtr, err = windows.UTF16PtrFromString(workDir); err != nil {
			return -1, err
		}
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	if hideWindow {
		si.Flags = windows.STARTF_USESHOWWINDOW
		si.ShowWindow = windows.SW_HIDE
	}
	var pi windows.ProcessInformation

	r1, _, lastErr := procCreateProcessWithTokenW.Call(
		uintptr(hPrimary),
		logonWithProfile,
		uintptr(unsafe.Pointer(appPtr)),
		uintptr(unsafe.Pointer(&cmdUTF16[0])),
		uintptr(creationFlags),
		envBlock,
		uintptr(unsafe.Pointer(workDirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r1 == 0 {
		return -1, lastErr
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	if !wait {
		return 0, nil
	}

	waitStatus, err := windows.WaitForSingleObject(pi.Process, 45_000)
	if err != nil {
		return -1, err
	}
	if waitStatus == uint32(windows.WAIT_TIMEOUT) {
		_ = windows.TerminateProcess(pi.Process, 1)
		return -1, errors.New("process timed out")
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(pi.Process, &exitCode); err != nil {
		return -1, err
	}
	return int(exitCode), nil
}

func (windowsPlatform) LaunchAppUnelevated(exePath string) error {
	workDir := filepath.Dir(exePath)
	cmdLine := fmt.Sprintf(`"%s"`, exePath)
	if _, err := launchWithExplorerToken(exePath, cmdLine, workDir, false, false); err == nil {
		return nil
	}
	// Fallback 1: delegate to explorer.exe (runs non-elevated inside existing shell).
	winDir := os.Getenv("WINDIR")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	explorerCmd := exec.Command(filepath.Join(winDir, "explorer.exe"), exePath)
	explorerCmd.Dir = workDir
	if err := explorerCmd.Start(); err == nil {
		return nil
	}
	// Final fallback: direct launch.
	cmd := exec.Command(exePath)
	cmd.Dir = workDir
	return cmd.Start()
}

func (windowsPlatform) ScheduleSelfDeleteDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	const cleanupScript = `if ($env:JUSTDROP_SELF_UNINSTALL -eq '1') {
	Wait-Process -Id ([int]$env:JUSTDROP_UNINSTALL_PID) -ErrorAction SilentlyContinue
	$file = [IO.Path]::Combine($env:JUSTDROP_UNINSTALL_DIR, 'Uninstall.exe')
	for ($attempt = 0; $attempt -lt 24; $attempt++) {
		try { [IO.File]::Delete($file); break }
		catch [IO.IOException], [UnauthorizedAccessException] { Start-Sleep -Milliseconds 250 }
	}
}
try { [IO.Directory]::Delete($env:JUSTDROP_UNINSTALL_DIR, $false) } catch [IO.IOException] { }
`
	cmd := exec.Command(powershellPath(), "-NoProfile", "-NonInteractive", "-Command", cleanupScript)
	cmd.Dir = os.TempDir()
	selfFlag := "0"
	if isRunningUninstaller(dir) {
		selfFlag = "1"
	}
	cmd.Env = append(os.Environ(),
		"JUSTDROP_UNINSTALL_DIR="+abs,
		fmt.Sprintf("JUSTDROP_UNINSTALL_PID=%d", os.Getpid()),
		"JUSTDROP_SELF_UNINSTALL="+selfFlag,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func (windowsPlatform) RefreshShellIcons(paths ...string) {
	const (
		shcneUpdateItem   = 0x00002000
		shcneAssocChanged = 0x08000000
		shcnfIDList       = 0x0000
		shcnfPathW        = 0x0005
		shcnfFlush        = 0x1000
	)
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if ptr, err := windows.UTF16PtrFromString(p); err == nil {
			_, _, _ = procSHChangeNotify.Call(
				shcneUpdateItem,
				shcnfPathW|shcnfFlush,
				uintptr(unsafe.Pointer(ptr)),
				0,
			)
		}
	}
	_, _, _ = procSHChangeNotify.Call(shcneAssocChanged, shcnfIDList|shcnfFlush, 0, 0)
}
