//go:build !windows

package installer

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
)

type otherPlatform struct{}

// DefaultPlatform returns a safe local preview implementation on non-Windows
// hosts (used for UI development and cross-platform verification).
func DefaultPlatform() Platform { return otherPlatform{} }

func (otherPlatform) DefaultInstallDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), AppName)
	}
	return filepath.Join(home, "Applications", AppName)
}

func (otherPlatform) ProgramDataDir() string {
	return filepath.Join(os.TempDir(), "justdrop-programdata")
}

func (otherPlatform) ExistingInstall() ExistingInstall { return ExistingInstall{} }

func (otherPlatform) FreeDiskSpace(dir string) (uint64, error) {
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
	var st syscall.Statfs_t
	if err := syscall.Statfs(probe, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

func (otherPlatform) HasRunningApp(string) (bool, error)                       { return false, nil }
func (otherPlatform) CloseRunningApp(string) error                             { return nil }
func (otherPlatform) StopService(context.Context) error                        { return nil }
func (otherPlatform) StartService() error                                      { return nil }
func (otherPlatform) VerifyProgramDataSafe(string) error                       { return nil }
func (otherPlatform) HardenProgramDataACL(string) error                        { return nil }
func (otherPlatform) RegisterAndStartService(string) error                     { return nil }
func (otherPlatform) RestoreWifiAndFirewall(string) error                      { return nil }
func (otherPlatform) DeleteService(context.Context) error                      { return nil }
func (otherPlatform) RegisterContextMenu(string) ContextMenuResult {
	return ContextMenuResult{Mode: "modern", Note: "已启用文件右键「使用 JustDrop 发送」菜单"}
}
func (otherPlatform) UnregisterContextMenu(string) error                       { return nil }
func (otherPlatform) CreateShortcut(string, string, string, string, string, string) error {
	return nil
}
func (otherPlatform) RemoveShortcut(string) error                              { return nil }
func (otherPlatform) DesktopShortcutPaths() (string, []string)                 { return "", nil }
func (otherPlatform) StartMenuDir() string                                     { return "" }
func (otherPlatform) IsAutoStartEnabled() (bool, bool)                         { return false, false }
func (otherPlatform) SetAutoStart(string, bool) error                          { return nil }
func (otherPlatform) DeleteAutoStart() error                                   { return nil }
func (otherPlatform) WriteUninstallRegistry(Metadata, string, string) error    { return nil }
func (otherPlatform) DeleteUninstallRegistry() error                           { return nil }
func (otherPlatform) CleanupRuntimeData(bool) error                            { return nil }
func (otherPlatform) LaunchAppUnelevated(string) error                         { return nil }
func (otherPlatform) ScheduleSelfDeleteDir(string) error                       { return nil }
func (otherPlatform) RefreshShellIcons(...string)                              {}
