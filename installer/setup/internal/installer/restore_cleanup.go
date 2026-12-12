package installer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	regproxyRollbackFile = "regproxy-rollback.json"
	regproxyStageDirName = "regproxy-stage"
	crashMarkerFile      = "radio_takeover.marker.json"
)

// oemRestoreScriptArgs builds the PowerShell argument vector for uninstall
// OEM recovery, always passing -FullCleanup to remove staged Driver Store
// regproxy.inf, ephemeral public certs, regproxy-stage, and rollback JSON.
func oemRestoreScriptArgs(oemScript string) []string {
	return []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", oemScript, "-FullCleanup"}
}

// residualUninstallCleanupScript builds a consolidated PowerShell command to
// clean awdl0 firewall rules and (when includeRegproxySweep is true) any
// leftover Driver Store regproxy.inf package and ephemeral public certificates.
func residualUninstallCleanupScript(includeRegproxySweep bool) string {
	const fw = `Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop HTTPS (awdl0)' -ErrorAction SilentlyContinue; Remove-NetFirewallRule -DisplayName 'JustDrop AirDrop mDNS (awdl0)' -ErrorAction SilentlyContinue; Get-NetFirewallRule -Group 'JustDrop AWDL' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`
	if !includeRegproxySweep {
		return fw
	}
	return fw + `; $enumOut = (& pnputil.exe /enum-drivers 2>&1) -join "` + "`n" + `"; foreach ($blk in ($enumOut -split '(?:\r?\n){2,}')) { if (($blk -match 'regproxy\.inf') -and ($blk -match 'JustDrop Project') -and ($blk -match '\b(oem\d+\.inf)\b')) { & pnputil.exe /delete-driver $Matches[1] /uninstall /force 2>&1 | Out-Null } }; foreach ($s in @('Root','TrustedPublisher','My')) { Get-ChildItem -Path "Cert:\LocalMachine\$s" -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq 'CN=JustDrop Local UMDF2 RegProxy (Ephemeral)' } | Remove-Item -Force -ErrorAction SilentlyContinue }`
}

type hiddenCmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func fileExists(path string) bool { _, err := os.Stat(path); return err == nil }

func formatCmdErr(prefix string, err error, out []byte, suffix string) error {
	if detail := strings.TrimSpace(string(out)); detail != "" {
		return fmt.Errorf("%s（%w）：%s%s", prefix, err, detail, suffix)
	}
	if suffix != "" {
		return fmt.Errorf("%s（%w%s）", prefix, err, suffix)
	}
	return fmt.Errorf("%s（%w）", prefix, err)
}

// restoreWifiAndFirewall runs mandatory OEM Wi-Fi recovery and full regproxy
// Driver Store / cert / stage cleanup before uninstall deletes binaries.
func restoreWifiAndFirewall(
	ctx context.Context,
	installDir, dataDir, psExe string,
	run hiddenCmdRunner,
) error {
	restoreExe := filepath.Join(installDir, RestoreWifiExeName)
	oemScript := filepath.Join(installDir, "driver", "regproxy", "scripts", "restore-oem-wifi.ps1")
	rollbackJSON := filepath.Join(dataDir, regproxyRollbackFile)
	stageDir := filepath.Join(dataDir, regproxyStageDirName)
	crashMarker := filepath.Join(dataDir, crashMarkerFile)

	hasArtifacts := func() bool {
		return fileExists(rollbackJSON) || fileExists(stageDir)
	}
	needsOemCleanup := hasArtifacts() || fileExists(crashMarker)

	restoreExeExists := fileExists(restoreExe)
	oemScriptExists := fileExists(oemScript)
	var restoreErr error
	fullCleanupRan := false

	runFullCleanupScript := func(errPrefix string) error {
		psOut, psErr := run(ctx, psExe, oemRestoreScriptArgs(oemScript)...)
		if psErr != nil {
			return formatCmdErr(errPrefix, psErr, psOut, fmt.Sprintf("（保留 %s）", rollbackJSON))
		}
		if fileExists(rollbackJSON) {
			return fmt.Errorf("未确认清除网络回滚记录 %s", rollbackJSON)
		}
		fullCleanupRan = true
		return nil
	}

	if restoreExeExists {
		args := []string{"--quiet"}
		if oemScriptExists || !needsOemCleanup {
			// Skip redundant non-FullCleanup OEM rollback inside restore-wifi.exe;
			// when OEM cleanup is needed (or restore-wifi fails), invoke
			// restore-oem-wifi.ps1 -FullCleanup once directly below.
			args = append(args, "--skip-oem-rollback")
		}
		out, rerr := run(ctx, restoreExe, args...)
		if rerr != nil {
			restoreErr = formatCmdErr("恢复 Windows 原厂 Wi-Fi 失败", rerr, out, "")
		}
		if restoreErr != nil || needsOemCleanup || hasArtifacts() {
			if oemScriptExists {
				restoreErr = runFullCleanupScript("恢复 Windows 原厂 Wi-Fi 失败")
			} else if restoreErr == nil && fileExists(rollbackJSON) {
				restoreErr = fmt.Errorf("未确认清除网络回滚记录 %s 且缺少恢复脚本 %s", rollbackJSON, oemScript)
			}
		}
	} else if needsOemCleanup {
		if oemScriptExists {
			restoreErr = runFullCleanupScript(fmt.Sprintf("缺少恢复程序 %s 且执行恢复脚本失败", restoreExe))
		} else if fileExists(rollbackJSON) {
			restoreErr = fmt.Errorf("缺少恢复程序 %s 且网络回滚记录 %s 仍存在", restoreExe, rollbackJSON)
		}
	}

	// Single consolidated belt-and-suspenders sweep for firewall rules plus any
	// residual Driver Store regproxy.inf / ephemeral certs when -FullCleanup did
	// not already run cleanly. Never purge Driver Store / stage dir if OEM
	// restore failed so rollback state stays intact for manual recovery.
	if !fullCleanupRan {
		sweepRegproxy := restoreErr == nil
		_, _ = run(ctx, psExe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
			residualUninstallCleanupScript(sweepRegproxy))
	}
	if restoreErr == nil {
		if _, err := os.Stat(rollbackJSON); errors.Is(err, fs.ErrNotExist) {
			_ = os.RemoveAll(stageDir)
		}
	}

	return restoreErr
}
