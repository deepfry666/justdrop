package installer

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const installedFileList = ".justdrop-installed-files.json"

// Hooks overridden in unit tests to simulate Windows in-use DLL locks
// deterministically across platforms.
var (
	isLockedFileErrFn        = isTransientRenameErr
	rootRemoveFileFn         = func(root *os.Root, name string) error { return root.Remove(name) }
	scheduleDeleteOnRebootFn = scheduleDeleteOnReboot
	removeRetryAttempts      = 10
	removeRetryBaseDelay     = 20 * time.Millisecond
)

// readInstalledFiles loads the tracked installed-file manifest from root.
// If upgrading/uninstalling a legacy Inno Setup installation that lacks the
// manifest, it detects JustDrop core binaries and enumerates known legacy files.
func readInstalledFiles(root *os.Root) ([]string, error) {
	b, err := root.ReadFile(installedFileList)
	if err == nil {
		var files []string
		if json.Unmarshal(b, &files) == nil && files != nil {
			return files, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	// Detect legacy Inno Setup install by presence of core binaries.
	if !hasInstalledFile(root, ExeName) && !hasInstalledFile(root, ServiceExeName) {
		return nil, nil
	}

	legacyCandidates := []string{
		ExeName,
		ServiceExeName,
		RestoreWifiExeName,
		RadioUsbExeName,
		RadioPcieExeName,
		CliExeName,
		ShellExtDllName,
		"wintun.dll",
		"AppxManifest.xml",
		"JustDrop.ShellExt.msix",
		"unins000.exe",
		"unins000.dat",
		"scripts/register-sparse-package.ps1",
		"scripts/unregister-sparse-package.ps1",
		"scripts/win10-fallback.reg",
		"driver/regproxy/justdrop_regproxy.dll",
		"driver/regproxy/regproxy.cat",
		"driver/regproxy/regproxy.inf",
		"driver/regproxy/README.md",
		"driver/regproxy/scripts/install-regproxy.ps1",
		"driver/regproxy/scripts/restore-oem-wifi.ps1",
		"licenses/LICENSE",
		"licenses/THIRD_PARTY_NOTICES.md",
		"licenses/WINTUN-LICENSE.txt",
		"licenses/LICENCE.rtlwifi_firmware.txt",
		"licenses/justdrop-radio-proto-NOTICE.md",
		"licenses/justdrop-radio-usb-NOTICE.md",
		"licenses/justdrop-radio-pcie-NOTICE.md",
		"licenses/justdrop-identity-NOTICE.md",
	}
	var found []string
	for _, name := range legacyCandidates {
		if hasInstalledFile(root, filepath.FromSlash(name)) {
			found = append(found, name)
		}
	}
	return found, nil
}

func hasInstalledFile(root *os.Root, name string) bool {
	info, err := root.Lstat(name)
	return err == nil && info.Mode().IsRegular()
}

func writeInstalledFiles(root *os.Root, files []string) error {
	slices.Sort(files)
	if files == nil {
		files = []string{}
	}
	b, err := json.Marshal(slices.Compact(files))
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(root.Name(), installedFileList+".*.tmp")
	if err != nil {
		return err
	}
	tmp := filepath.Base(f.Name())
	defer root.Remove(tmp)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return root.Rename(tmp, installedFileList)
}

func randomHex8() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func sameVolume(a, b string) bool {
	return strings.EqualFold(filepath.VolumeName(a), filepath.VolumeName(b))
}

// moveLockedFileToRebootCleanup moves an in-use file (such as JustDrop.ShellExt.dll
// mapped by explorer.exe) out of its current folder onto a same-volume temporary
// path and registers it for deletion on next reboot via MOVEFILE_DELAY_UNTIL_REBOOT.
// Moving it out of installDir lets Uninstall cleanly empty and remove installDir.
func moveLockedFileToRebootCleanup(absPath, avoidDir string) error {
	base := filepath.Base(absPath)
	suffix := randomHex8()

	// Candidate same-volume destinations outside avoidDir.
	var candidateDirs []string
	if tmp := os.TempDir(); tmp != "" && sameVolume(absPath, tmp) {
		candidateDirs = append(candidateDirs, tmp)
	}
	if parent := filepath.Dir(filepath.Clean(avoidDir)); parent != "" && parent != filepath.Clean(avoidDir) && sameVolume(absPath, parent) {
		candidateDirs = append(candidateDirs, parent)
	}

	for _, dir := range candidateDirs {
		pendingDir := filepath.Join(dir, ".justdrop-cleanup-"+suffix)
		if err := os.MkdirAll(pendingDir, 0o755); err != nil {
			continue
		}
		dest := filepath.Join(pendingDir, base+".old")
		if err := renameWithRetry(absPath, dest); err == nil {
			// Register file first, then empty dir (FIFO PendingFileRenameOperations).
			_ = scheduleDeleteOnRebootFn(dest)
			_ = scheduleDeleteOnRebootFn(pendingDir)
			return nil
		}
		_ = os.Remove(pendingDir)
	}

	// Fallback if no same-volume external dir is writable: schedule in-place deletion on reboot.
	if err := scheduleDeleteOnRebootFn(absPath); err != nil {
		return err
	}
	if avoidDir != "" {
		_ = scheduleDeleteOnRebootFn(avoidDir)
	}
	return nil
}

func removeInstalledFile(root *os.Root, name string) error {
	// Verify every parent component from root so a replaced folder/symlink
	// cannot redirect deletion outside the install directory.
	parts := strings.Split(filepath.Dir(name), string(filepath.Separator))
	parent := "."
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		parent = filepath.Join(parent, part)
		info, err := root.Lstat(parent)
		if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.IsDir()) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return nil
	}
	if err != nil {
		return err
	}

	// Bounded retry for transient locks (e.g. justdrop-service.exe releasing
	// file handles right after Stopped, or Defender scanning).
	var removeErr error
	attempts := max(1, removeRetryAttempts)
	for attempt := range attempts {
		removeErr = rootRemoveFileFn(root, name)
		if removeErr == nil || errors.Is(removeErr, fs.ErrNotExist) {
			removeErr = nil
			break
		}
		if !isLockedFileErrFn(removeErr) {
			return removeErr
		}
		if attempt+1 < attempts && removeRetryBaseDelay > 0 {
			time.Sleep(time.Duration(attempt+1) * removeRetryBaseDelay)
		}
	}

	// If still locked (e.g. JustDrop.ShellExt.dll mapped by explorer.exe),
	// move out of installDir on the same volume and register delete-on-reboot.
	if removeErr != nil {
		absPath := filepath.Join(root.Name(), name)
		if err := moveLockedFileToRebootCleanup(absPath, root.Name()); err != nil {
			return removeErr
		}
	}

	for parent := filepath.Dir(name); parent != "." && parent != ""; parent = filepath.Dir(parent) {
		if err := root.Remove(parent); err != nil {
			break
		}
	}
	return nil
}

// cleanupTempDirWithRebootFallback deletes a temporary backup directory and, if
// any file inside remains locked by explorer.exe (such as a backed-up old
// JustDrop.ShellExt.dll), moves it out to a same-volume reboot-cleanup folder
// so no stale `.justdrop-backup-*` folder lingers in the install directory.
func cleanupTempDirWithRebootFallback(dir, avoidDir string) {
	if err := os.RemoveAll(dir); err == nil {
		return
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			_ = moveLockedFileToRebootCleanup(p, avoidDir)
		}
		return nil
	})
	if err := os.RemoveAll(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		_ = scheduleDeleteOnRebootFn(dir)
	}
}

func removeApplicationFiles(root *os.Root, files []string) error {
	for _, name := range files {
		local, err := filepath.Localize(name)
		if err != nil || local == "." || strings.EqualFold(local, installedFileList) || strings.EqualFold(local, UninstallExeName) {
			continue
		}
		if err := removeInstalledFile(root, local); err != nil {
			return err
		}
	}
	if !isRunningUninstaller(root.Name()) {
		if err := removeInstalledFile(root, UninstallExeName); err != nil {
			return err
		}
	}
	return removeInstalledFile(root, installedFileList)
}

func sameInstallDir(dir, other string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(other) == "" {
		return false
	}
	info, err := os.Stat(dir)
	otherInfo, otherErr := os.Stat(other)
	return err == nil && otherErr == nil && os.SameFile(info, otherInfo)
}

func isRunningUninstaller(dir string) bool {
	current, err := os.Executable()
	if err != nil {
		return false
	}
	expected := filepath.Join(dir, UninstallExeName)
	currentInfo, currentErr := os.Stat(current)
	expectedInfo, expectedErr := os.Lstat(expected)
	return currentErr == nil && expectedErr == nil && os.SameFile(currentInfo, expectedInfo)
}
