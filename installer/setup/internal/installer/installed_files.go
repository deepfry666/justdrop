package installer

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const installedFileList = ".justdrop-installed-files.json"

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
	if err := root.Remove(name); err != nil {
		return err
	}
	for parent := filepath.Dir(name); parent != "." && parent != ""; parent = filepath.Dir(parent) {
		if err := root.Remove(parent); err != nil {
			break
		}
	}
	return nil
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
