#!/usr/bin/env python3
"""Hardware-free offline regression suite for JustDrop Windows hardware acceptance,
bundle staging, installer payload isolation, report comparison, and CI compliance.

Standard library only (Python 3.9+ `unittest`), zero third-party Python dependencies.
Dynamically creates all temporary mock binaries/DLLs/firmware inside
`tempfile.TemporaryDirectory()` so zero binary extensions (.exe/.dll/.bin/.sys)
ever exist in the repository working tree.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parents[2]
HW_ACCEPTANCE_PS1 = REPO_ROOT / "scripts" / "hw-acceptance.ps1"
COMPARE_REPORTS_PY = REPO_ROOT / "scripts" / "compare-hw-reports.py"
STAGE_TEST_BUNDLE_PS1 = REPO_ROOT / "scripts" / "stage-windows-test-bundle.ps1"
STAGE_PORTABLE_PS1 = REPO_ROOT / "scripts" / "stage-windows-portable.ps1"
STAGE_ARTIFACTS_PS1 = REPO_ROOT / "scripts" / "stage-windows-artifacts.ps1"
SYNC_VERSION_PY = REPO_ROOT / "scripts" / "sync-version.py"


def resolve_pwsh() -> str:
    """Locate PowerShell (`pwsh`) via JUSTDROP_PWSH or PATH."""
    env_pwsh = os.environ.get("JUSTDROP_PWSH", "").strip()
    if env_pwsh and Path(env_pwsh).is_file():
        return env_pwsh
    which_pwsh = shutil.which("pwsh")
    if which_pwsh:
        return which_pwsh
    raise RuntimeError(
        "PowerShell (pwsh) not found. Set JUSTDROP_PWSH or add pwsh to PATH."
    )


def ps_quote(val: str) -> str:
    """Single-quote a string literal safely for PowerShell."""
    return "'" + val.replace("'", "''") + "'"


FAKE_CLI_DRIVER_PY = r'''
import json
import os
import sys
import time
from pathlib import Path


def load_state(state_path: Path):
    return json.loads(state_path.read_text(encoding="utf-8"))


def save_state(state_path: Path, state):
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, state_path)


def log_call(calls_path: Path, role: str, exe_path: str, argv):
    rec = {
        "role": role,
        "exe": exe_path,
        "args": list(argv),
        "ts": time.time(),
    }
    with calls_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def get_flag_val(argv, flag, default=None):
    for i, tok in enumerate(argv):
        if tok == flag and i + 1 < len(argv):
            return argv[i + 1]
    return default


def parse_size_bytes(label: str) -> int:
    s = label.strip().upper()
    if s.endswith("G") or s.endswith("GB"):
        return int(s.rstrip("GB")) * 1024 * 1024 * 1024
    if s.endswith("M") or s.endswith("MB"):
        return int(s.rstrip("MB")) * 1024 * 1024
    if s.endswith("K") or s.endswith("KB"):
        return int(s.rstrip("KB")) * 1024
    return int(s.rstrip("B") or "1024")


def write_rollback(state, currently_bound):
    Path(state["rollback_path"]).write_text(
        json.dumps({"schemaVersion": 1, "currentlyBound": currently_bound}), encoding="utf-8"
    )


def build_telemetry(scenario: str, log_path: str, repeat: int):
    if scenario == "missing":
        return None

    scope = "recent_tail" if scenario == "stale" else "run_window"
    samples = 1 if scenario == "single" else 6
    delta_done = 0 if scenario == "noinc" else max(250, repeat * 240)
    delta_fail = 0
    fail_pct = 0.08
    delta_wp = 1

    if scenario == "bad_rpq":
        delta_done = 960
        delta_fail = 40
        fail_pct = 4.0
    elif scenario == "bad_wp":
        delta_wp = 16
    elif scenario == "near_rpq":
        fail_pct = 2.00001
    elif scenario in ("stale_bad", "single_bad"):
        # Counters accumulated before this run must not be blamed on this run.
        scope = "recent_tail" if scenario == "stale_bad" else "run_window"
        samples = 6 if scenario == "stale_bad" else 1
        fail_pct = 9.0
        delta_wp = 50

    counters = {
        "tx_be_ok": 1000 + delta_done,
        "delta_tx_be_ok": delta_done,
        "tx_mgmt_ok": 120,
        "delta_tx_mgmt_ok": 40,
        "tx_ring_full": 0,
        "delta_tx_ring_full": 0,
        "tx_wp_stale_reclaimed": delta_wp,
        "delta_tx_wp_stale_reclaimed": delta_wp,
        "stale_reclaim_warn_events": delta_wp,
        "rpq_tx_done": 1120 + delta_done,
        "delta_rpq_tx_done": delta_done,
        "rpq_tx_fail": delta_fail,
        "delta_rpq_tx_fail": delta_fail,
        "rpq_tx_fail_rate_pct": fail_pct,
        "rx_ok": 900,
        "delta_rx_ok": 600,
    }
    if scenario == "missingcounter":
        del counters["delta_tx_wp_stale_reclaimed"]

    return {
        "sources": [log_path] if log_path else [],
        "scope": scope,
        "lines_scanned": 180,
        "telemetry_samples": samples,
        "counters": counters,
        "rate_ampdu": {
            "chip": "RTL8852CE",
            "rate_mode": "Auto",
            "ampdu_enabled": True,
            "amsdu_enabled": True,
            "batch_ioctl": True,
            "observed_rungs": [8, 9, 10],
            "peak_rung": 10,
            "peak_rate_label": "VHT80 2SS MCS8",
            "observed_rates": ["VHT80 2SS MCS8"],
            "vht80_mentions": 10,
            "addba_ampdu_events": 3,
            "max_ampdu_agg": 32,
            "rssi_dbm_min": -48,
            "rssi_dbm_max": -42,
            "rssi_dbm_last": -44,
        },
        "outbound_started": repeat,
        "outbound_delivered": repeat,
        "outbound_failed": 0,
        "warning_lines": 0,
        "error_lines": 0,
    }


def make_runs(size_bytes: int, count: int, mb_s: float):
    elapsed_ms = max(10, int((size_bytes / (1024.0 * 1024.0)) / max(mb_s, 0.1) * 1000.0))
    return [
        {
            "iteration": idx + 1,
            "size_bytes": size_bytes,
            "ok": True,
            "elapsed_ms": elapsed_ms,
            "throughput_mb_s": mb_s,
            "data_phase_mb_s": mb_s + 1.5,
            "progress_updates": 4,
            "sha256_verified": True,
            "transfer_id": 100 + idx,
        }
        for idx in range(count)
    ]


def run_fake(role: str, version: str, exe_path: str, state_path_str: str, calls_path_str: str, argv):
    state_path = Path(state_path_str)
    calls_path = Path(calls_path_str)
    log_call(calls_path, role, exe_path, argv)
    state = load_state(state_path)

    if "--version" in argv or "-V" in argv:
        bin_label = {
            "justdrop": "justdrop",
            "justdrop-service": "justdrop-service",
            "justdrop-restore-wifi": "justdrop-restore-wifi",
            "JustDrop.App": "JustDrop.App",
        }.get(role, role)
        print(f"{bin_label} {version}")
        return 0

    if role == "justdrop-restore-wifi":
        if state.get("restore_exe_should_fail"):
            sys.stderr.write("restore-wifi exe failed\n")
            return 1
        if not state.get("keep_regproxy_on_restore"):
            state["regproxy_bound"] = False
        if not state.get("keep_marker_on_restore"):
            state["crash_marker_present"] = False
            for mp in state.get("marker_paths", []):
                p = Path(mp)
                if p.exists():
                    p.unlink()
        if not state.get("keep_rollback_on_restore"):
            rp = state.get("rollback_path")
            if rp and Path(rp).exists():
                Path(rp).unlink()
        if not state.get("keep_firewall_on_restore"):
            state["firewall_rules"] = []
        state["wifi_status"] = state.get("post_restore_wifi_status", "Up")
        save_state(state_path, state)
        print(json.dumps({"restored": True}))
        return 0

    if role != "justdrop":
        return 0

    subcmd = argv[0] if argv else ""

    if subcmd == "diag":
        export_dir = get_flag_val(argv, "--export-redacted")
        verdict = state.get("diag_verdict", "ready")
        zero_pii = bool(state.get("diag_zero_pii_leaked", True))
        if export_dir:
            ed = Path(export_dir)
            ed.mkdir(parents=True, exist_ok=True)
            redacted_doc = {
                "verdict": verdict,
                "best_tier": state.get("best_tier", "tier2"),
                "recommended_mode": state.get("recommended_mode", "pcie"),
                "host": {
                    "hostname": "[HOST-1]",
                    "username": "[USER-1]",
                    "known_peers": ["[PEER-1]"],
                    "recent_ssids": ["[SSID-1]"],
                },
                "adapters": [
                    {
                        "friendly_name": "Realtek RTL8852CE WiFi 6E PCI-E NIC",
                        "chipset": "RTL8852CE",
                        "bus": "pci",
                        "tier": "tier2",
                        "mac_address": "[MAC-1]",
                        "connected_ssid": "[SSID-1]",
                        "ipv4_addresses": ["[IP-1]"],
                        "ipv6_addresses": ["[IP-2]"],
                    }
                ],
            }
            (ed / "diagnostic-report.json").write_text(
                json.dumps(redacted_doc, indent=2), encoding="utf-8"
            )
            (ed / "diagnostic-summary.md").write_text(
                "# Redacted Diagnostic Summary\n- Host: `[HOST-1]`\n", encoding="utf-8"
            )
            (ed / "error-log-redacted.txt").write_text(
                "INFO clean redacted log for [HOST-1]\n", encoding="utf-8"
            )

        out = {
            "locale": "zh-CN",
            "verdict_badge": verdict.upper(),
            "verdict": verdict,
            "best_tier": state.get("best_tier", "tier2"),
            "recommended_mode": state.get("recommended_mode", "pcie"),
            "ble": {
                "is_peripheral_role_supported": True,
                "is_radio_on": True,
            },
            "host": {
                "hostname": state.get("secret_hostname", "TESTRIG-SECRET-PC"),
                "username": state.get("secret_username", "secretuser99"),
                "known_peers": [state.get("secret_peer_name", "avinash-secret-iphone")],
                "recent_ssids": [state.get("secret_ssid", "MySecretHomeWiFi")],
            },
            "adapters": state.get("diag_adapters", []),
            "guidance": [],
            "localized_actions": [],
        }
        if export_dir:
            out["exported_bundle"] = {
                "json_path": str(Path(export_dir) / "diagnostic-report.json"),
                "markdown_path": str(Path(export_dir) / "diagnostic-summary.md"),
                "error_log_path": str(Path(export_dir) / "error-log-redacted.txt"),
                "zero_pii_leaked": zero_pii,
            }
        print(json.dumps(out))
        return int(state.get("diag_exit_code", 0))

    if subcmd == "radio-probe":
        out = {
            "mock_mode": False,
            "host_os": "windows",
            "adapters": state.get("usb_adapters", []),
            "catalog_size": 12,
            "pcie_adapters": state.get("pcie_adapters", []),
            "pcie_catalog_size": 3,
            "experimental_pcie_catalog_size": 1,
        }
        print(json.dumps(out))
        return int(state.get("radio_probe_exit_code", 0))

    if subcmd == "service-status":
        running = bool(state.get("service_running", True))
        marker_on_disk = any(Path(mp).exists() for mp in state.get("marker_paths", []))
        crash_present = bool(state.get("crash_marker_present", False)) or marker_on_disk
        svc_state = state.get("service_state", "Idle")
        active_radio = None
        if svc_state == "Running_PCIe":
            active_radio = {
                "adapter_name": "Realtek RTL8852CE WiFi 6E PCI-E NIC",
                "chipset": "RTL8852CE",
                "hardware_id": "PCI\\VEN_10EC&DEV_C852",
                "receive_only": False,
            }
        elif svc_state == "Running_USB":
            active_radio = {
                "adapter_name": "Realtek RTL8812BU USB Adapter",
                "chipset": "RTL8812BU",
                "hardware_id": "USB\\VID_0BDA&PID_B812",
                "receive_only": False,
            }
        out = {
            "running": running,
            "pipe_path": r"\\.\pipe\JustDrop.Control.v1",
            "device_name": state.get("secret_hostname", "TESTRIG-SECRET-PC"),
            "auto_release_enabled": bool(state.get("auto_release_enabled", True)),
            "auto_release_idle_secs": 300,
        }
        if running:
            out["status"] = {
                "state": svc_state,
                "visibility": state.get("visibility", "off"),
                "everyone_remaining_secs": state.get("everyone_remaining_secs"),
                "active_radio": active_radio,
                "pipe_path": r"\\.\pipe\JustDrop.Control.v1",
                "peer_count": len(state.get("peers", [])),
                "pending_transfer_count": 0,
                "active_transfer_count": 0,
                "crash_marker_present": crash_present,
                "receive_dir": r"C:\Users\\" + state.get("secret_username", "secretuser99") + r"\Downloads",
                "log_file_path": state.get("log_file_path", ""),
                "device_name": state.get("secret_hostname", "TESTRIG-SECRET-PC"),
                "auto_release_enabled": bool(state.get("auto_release_enabled", True)),
                "auto_release_idle_secs": 300,
                "auto_accept_own_devices": True,
            }
        print(json.dumps(out))
        return 0 if running else 1

    if subcmd == "enable":
        if state.get("enable_should_fail"):
            sys.stderr.write("error: simulated enable failure (hardware takeover rejected)\n")
            return 1
        is_pcie = "--allow-pcie" in argv
        state["service_state"] = "Running_PCIe" if is_pcie else "Running_USB"
        if is_pcie:
            state["regproxy_bound"] = True
            state["crash_marker_present"] = True
            state["firewall_rules"] = ["JustDrop AWDL awdl0 HTTPS", "JustDrop AWDL awdl0 mDNS"]
            for mp in state.get("marker_paths", [])[:1]:
                p = Path(mp)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps({"schema_version": 1, "mode": "pcie"}), encoding="utf-8")
            write_rollback(state, currently_bound=True)
        save_state(state_path, state)
        print(json.dumps({"state": state["service_state"], "ok": True}))
        return 0

    if subcmd == "disable":
        if state.get("disable_should_fail"):
            sys.stderr.write("error: simulated disable failure\n")
            return 1
        state["service_state"] = "Idle"
        if not state.get("keep_regproxy_on_disable"):
            state["regproxy_bound"] = False
            # Real fast restore keeps the file (and the staged driver) for instant re-enable.
            if Path(state["rollback_path"]).exists():
                write_rollback(state, currently_bound=False)
        if not state.get("keep_marker_on_disable"):
            state["crash_marker_present"] = False
            for mp in state.get("marker_paths", []):
                if state.get("keep_custom_marker_on_disable") and "custom-data" in mp:
                    continue
                p = Path(mp)
                if p.exists():
                    p.unlink()
        if not state.get("keep_firewall_on_disable"):
            state["firewall_rules"] = []
        state["wifi_status"] = state.get("post_disable_wifi_status", "Up")
        save_state(state_path, state)
        print(json.dumps({"state": "Idle", "ok": True}))
        return 0

    if subcmd == "restore-wifi":
        if state.get("restore_cli_should_fail"):
            sys.stderr.write("error: simulated restore-wifi cli failure\n")
            return 1
        state["service_state"] = "Idle"
        if not state.get("keep_regproxy_on_restore"):
            state["regproxy_bound"] = False
        if not state.get("keep_marker_on_restore"):
            state["crash_marker_present"] = False
            for mp in state.get("marker_paths", []):
                if state.get("keep_custom_marker_on_restore") and "custom-data" in mp:
                    continue
                p = Path(mp)
                if p.exists():
                    p.unlink()
        if not state.get("keep_rollback_on_restore"):
            rp = state.get("rollback_path")
            if rp and Path(rp).exists():
                Path(rp).unlink()
        if not state.get("keep_firewall_on_restore"):
            state["firewall_rules"] = []
        state["wifi_status"] = state.get("post_restore_wifi_status", "Up")
        save_state(state_path, state)
        print(json.dumps({"restored": True}))
        return 0

    if subcmd == "peers":
        print(json.dumps(state.get("peers", [])))
        return 0

    if subcmd == "bench":
        if state.get("bench_crash"):
            sys.stdout.write("CORRUPT_NON_JSON_OUTPUT\n")
            sys.stderr.write("fatal bench panic\n")
            return 2

        mode = get_flag_val(argv, "--mode", "loopback")
        sizes_raw = get_flag_val(argv, "--sizes", "64K,1M,4M")
        req_repeat = int(get_flag_val(argv, "--repeat", "3"))
        peer = get_flag_val(argv, "--peer", "[::1]:8771")
        log_path = get_flag_val(argv, "--log-path", "")
        size_tokens = [tok.strip() for tok in sizes_raw.split(",") if tok.strip()]

        if mode == "loopback":
            summaries = []
            tot_bytes = 0
            for lbl in size_tokens:
                sb = parse_size_bytes(lbl)
                runs = make_runs(sb, req_repeat, 140.0)
                tot_bytes += sb * req_repeat
                summaries.append({
                    "size_label": lbl,
                    "size_bytes": sb,
                    "repeat": req_repeat,
                    "succeeded": req_repeat,
                    "failed": 0,
                    "min_mb_s": 135.0,
                    "p50_mb_s": 140.0,
                    "avg_mb_s": 140.0,
                    "p95_mb_s": 145.0,
                    "max_mb_s": 145.0,
                    "min_elapsed_ms": 10,
                    "p50_elapsed_ms": 12,
                    "avg_elapsed_ms": 12.0,
                    "p95_elapsed_ms": 15,
                    "runs": runs,
                })
            report = {
                "mode": "loopback",
                "host_os": "windows",
                "peer": "[::1]:8771",
                "passed": True,
                "awdl_mock": {
                    "passed": True,
                    "peer_up_ms": 11,
                    "air_frames_exchanged": 24,
                },
                "sizes": summaries,
                "total_bytes_transferred": tot_bytes,
                "total_elapsed_ms": 50,
                "overall_avg_mb_s": 140.0,
            }
            print(json.dumps(report))
            return 0

        # Live mode (used by both `live` and `soak` stages)
        is_soak = req_repeat >= int(state.get("soak_repeat_detect_threshold", 5))
        scenario = state.get("soak_scenario", "good") if is_soak else state.get("live_scenario", "good")
        actual_repeat = 1 if (is_soak and scenario == "short") else req_repeat

        if log_path and Path(log_path).parent.exists() and scenario not in ("missing", "stale"):
            with Path(log_path).open("a", encoding="utf-8") as lf:
                lf.write(
                    "2026-12-13T10:00:01Z INFO PCIe radio telemetry tx_be_ok=100 tx_mgmt_ok=10 "
                    "tx_ring_full=0 tx_wp_stale_reclaimed=0 rpq_tx_done=110 rpq_tx_fail=0 rx_ok=80\n"
                    "2026-12-13T10:00:11Z INFO PCIe radio telemetry tx_be_ok=900 tx_mgmt_ok=30 "
                    "tx_ring_full=0 tx_wp_stale_reclaimed=1 rpq_tx_done=930 rpq_tx_fail=0 rx_ok=640\n"
                )

        summaries = []
        tot_bytes = 0
        mb_s = float(state.get("live_mb_s", 28.5))
        for lbl in size_tokens:
            sb = parse_size_bytes(lbl)
            runs = make_runs(sb, actual_repeat, mb_s)
            tot_bytes += sb * actual_repeat
            summaries.append({
                "size_label": lbl,
                "size_bytes": sb,
                "repeat": actual_repeat,
                "succeeded": actual_repeat,
                "failed": 0,
                "min_mb_s": mb_s - 2.0,
                "p50_mb_s": mb_s,
                "avg_mb_s": mb_s,
                "p95_mb_s": mb_s + 2.5,
                "max_mb_s": mb_s + 3.0,
                "min_elapsed_ms": 200,
                "p50_elapsed_ms": 240,
                "avg_elapsed_ms": 245.0,
                "p95_elapsed_ms": 290,
                "avg_data_phase_mb_s": mb_s + 1.5,
                "p50_data_phase_mb_s": mb_s + 1.5,
                "p95_data_phase_mb_s": mb_s + 3.5,
                "runs": runs,
            })

        tel = build_telemetry(scenario, log_path, actual_repeat)
        report = {
            "mode": "live",
            "host_os": "windows",
            "peer": peer,
            "passed": True,
            "sizes": summaries,
            "total_bytes_transferred": tot_bytes,
            "total_elapsed_ms": 1200,
            "overall_avg_mb_s": mb_s,
        }
        if tel is not None:
            report["telemetry"] = tel
        print(json.dumps(report))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(
        run_fake(
            role=sys.argv[1],
            version=sys.argv[2],
            exe_path=sys.argv[3],
            state_path_str=sys.argv[4],
            calls_path_str=sys.argv[5],
            argv=sys.argv[6:],
        )
    )
'''


PWSH_WRAPPER_TEMPLATE = r'''
$ErrorActionPreference = 'Stop'
$global:JdMockStatePath = __STATE_PATH__
$global:JdMockCallsPath = __CALLS_PATH__

function global:Read-JdMockState {
    $raw = [System.IO.File]::ReadAllText($global:JdMockStatePath, [System.Text.Encoding]::UTF8)
    return ($raw | ConvertFrom-Json)
}

function global:Save-JdMockState {
    param($StateObj)
    $json = $StateObj | ConvertTo-Json -Depth 10
    $tmp = "$($global:JdMockStatePath).pstmp"
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $global:JdMockStatePath -Force
}

function global:Start-Sleep {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][double]$Seconds = 0,
        [int]$Milliseconds = 0,
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    [System.Threading.Thread]::Sleep(25)
}

function global:Get-ItemProperty {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string[]]$Path = @(),
        [string[]]$LiteralPath = @(),
        [string]$Name = '',
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $target = ''
    if ($Path.Count -gt 0) { $target = [string]$Path[0] }
    elseif ($LiteralPath.Count -gt 0) { $target = [string]$LiteralPath[0] }
    if ($target -match '^(?i)(HKLM:|HKCU:|Registry::)') {
        return [PSCustomObject]@{
            DisplayVersion     = '24H2'
            UBR                = 2605
            CurrentBuild       = '26100'
            CurrentBuildNumber = '26100'
        }
    }
    return (Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters)
}

function global:Get-CimInstance {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$ClassName = '',
        [string]$Filter = '',
        [string]$Namespace = '',
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $st = Read-JdMockState
    if ($ClassName -ieq 'Win32_OperatingSystem') {
        return [PSCustomObject]@{
            Caption     = 'Microsoft Windows 11 Pro'
            Version     = '10.0.26100'
            BuildNumber = '26100'
        }
    }
    if ($ClassName -ieq 'Win32_Service') {
        if (-not [bool]$st.service_running) {
            return $null
        }
        return [PSCustomObject]@{
            Name      = 'JustDropService'
            State     = 'Running'
            Status    = 'OK'
            StartMode = 'Auto'
            PathName  = ('"' + [string]$st.running_service_exe + '"')
            ProcessId = [uint32]4242
        }
    }
    if ($ClassName -ieq 'Win32_Process') {
        if (-not [bool]$st.service_running) {
            return @()
        }
        return , @([PSCustomObject]@{
            Name           = 'justdrop-service.exe'
            ProcessId      = [uint32]4242
            ExecutablePath = [string]$st.running_service_exe
        })
    }
    if ($ClassName -ieq 'Win32_PerfFormattedData_PerfProc_Process') {
        $rows = New-Object System.Collections.Generic.List[object]
        if ([bool]$st.service_running) {
            $rows.Add([PSCustomObject]@{
                Name              = 'justdrop-service'
                IDProcess         = 4242
                WorkingSetPrivate = [double]([double]$st.service_mem_mb * 1048576.0)
            })
        }
        if ([bool]$st.app_running) {
            $rows.Add([PSCustomObject]@{
                Name              = 'JustDrop.App'
                IDProcess         = 4343
                WorkingSetPrivate = [double]([double]$st.app_mem_mb * 1048576.0)
            })
        }
        return , $rows.ToArray()
    }
    return $null
}

function global:Get-Service {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string[]]$Name = @(),
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $st = Read-JdMockState
    if (-not [bool]$st.service_running) {
        return $null
    }
    return [PSCustomObject]@{
        Name           = 'JustDropService'
        Status         = 'Running'
        BinaryPathName = ('"' + [string]$st.running_service_exe + '"')
    }
}

function global:Get-Process {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string[]]$Name = @(),
        [int[]]$Id = @(),
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $st = Read-JdMockState
    $out = New-Object System.Collections.Generic.List[object]
    $wantAll = ($Name.Count -eq 0 -and $Id.Count -eq 0)
    $lowerNames = @($Name | ForEach-Object { $_.ToLowerInvariant() })

    if ([bool]$st.service_running -and ($wantAll -or ($lowerNames -contains 'justdrop-service') -or ($Id -contains 4242))) {
        $out.Add([PSCustomObject]@{
            Id           = 4242
            Name         = 'justdrop-service'
            ProcessName  = 'justdrop-service'
            Path         = [string]$st.running_service_exe
            MainModule   = [PSCustomObject]@{ FileName = [string]$st.running_service_exe }
            WorkingSet64 = [int64]([double]$st.service_mem_mb * 1048576.0)
        })
    }
    if ([bool]$st.app_running -and ($wantAll -or ($lowerNames -contains 'justdrop.app') -or ($Id -contains 4343))) {
        $out.Add([PSCustomObject]@{
            Id           = 4343
            Name         = 'JustDrop.App'
            ProcessName  = 'JustDrop.App'
            Path         = [string]$st.running_app_exe
            MainModule   = [PSCustomObject]@{ FileName = [string]$st.running_app_exe }
            WorkingSet64 = [int64]([double]$st.app_mem_mb * 1048576.0)
        })
    }
    return , $out.ToArray()
}

function global:Get-PnpDevice {
    [CmdletBinding()]
    param(
        [switch]$PresentOnly,
        [string]$InstanceId = '',
        [string[]]$Class = @(),
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $st = Read-JdMockState
    if (-not [bool]$st.has_pcie_hardware) {
        return @()
    }
    if ([bool]$st.regproxy_bound) {
        return , @([PSCustomObject]@{
            InstanceId   = 'PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_00\4&1A2B3C4D&0&00E0'
            Class        = 'JustDropRegProxy'
            Status       = 'OK'
            FriendlyName = 'JustDrop PCIe RegProxy (RTL8852CE)'
        })
    }
    $devStatus = if ($null -ne $st.PSObject.Properties['pci_device_status']) { [string]$st.pci_device_status } else { 'OK' }
    return , @([PSCustomObject]@{
        InstanceId   = 'PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_00\4&1A2B3C4D&0&00E0'
        Class        = 'Net'
        Status       = $devStatus
        FriendlyName = 'Realtek RTL8852CE WiFi 6E PCI-E NIC'
    })
}

function global:Get-PnpDeviceProperty {
    [CmdletBinding()]
    param(
        [string]$InstanceId = '',
        [string]$KeyName = '',
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $st = Read-JdMockState
    if (-not [bool]$st.has_pcie_hardware) {
        return $null
    }
    $bound = [bool]$st.regproxy_bound
    $data = $null
    switch ($KeyName) {
        'DEVPKEY_Device_DriverProvider' {
            $data = if ($bound) { 'JustDrop Project' } else { 'Realtek' }
        }
        'DEVPKEY_Device_DriverDesc' {
            $data = if ($bound) { 'JustDrop PCIe RegProxy UMDF2 Driver' } else { 'Realtek RTL8852CE WiFi 6E PCI-E NIC' }
        }
        'DEVPKEY_Device_DriverInfPath' {
            $data = if ($bound) { 'oem88.inf' } else { 'oem42.inf' }
        }
        'DEVPKEY_Device_DriverVersion' {
            $data = if ($bound) { '0.1.0.0' } else { '6001.16.119.0' }
        }
        'DEVPKEY_Device_HardwareIds' {
            $data = @('PCI\VEN_10EC&DEV_C852&SUBSYS_C85210EC&REV_00', 'PCI\VEN_10EC&DEV_C852')
        }
    }
    if ($null -eq $data) { return $null }
    return [PSCustomObject]@{ Data = $data }
}

function global:Get-NetAdapter {
    [CmdletBinding()]
    param([Parameter(ValueFromRemainingArguments = $true)]$Extra)
    $st = Read-JdMockState
    if (-not [bool]$st.has_wifi_netadapter) {
        return @()
    }
    if ([bool]$st.regproxy_bound -and [bool]$st.has_pcie_hardware) {
        return @()
    }
    return , @([PSCustomObject]@{
        Name                 = 'Wi-Fi'
        InterfaceDescription = 'Realtek RTL8852CE WiFi 6E PCI-E NIC'
        Status               = [string]$st.wifi_status
        PhysicalMediaType    = 'Native 802.11'
        MediaType            = 'Native 802.11'
        LinkSpeed            = '1.2 Gbps'
    })
}

function global:Get-NetFirewallRule {
    [CmdletBinding()]
    param(
        [string[]]$Group = @(),
        [string[]]$DisplayName = @(),
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $st = Read-JdMockState
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($rn in @($st.firewall_rules)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$rn)) {
            $out.Add([PSCustomObject]@{
                Name        = [string]$rn
                DisplayName = [string]$rn
                Group       = 'JustDrop AWDL'
            })
        }
    }
    return , $out.ToArray()
}

function global:Get-WinEvent {
    [CmdletBinding()]
    param(
        [hashtable]$FilterHashtable = @{},
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $st = Read-JdMockState
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($ev in @($st.win_events)) {
        if ($null -ne $ev) {
            $out.Add([PSCustomObject]@{
                Id           = [int]$ev.id
                ProviderName = [string]$ev.provider
                TimeCreated  = (Get-Date)
            })
        }
    }
    return , $out.ToArray()
}

$global:JdReadHostCounter = 0
function global:Read-Host {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$Prompt = '',
        [Parameter(ValueFromRemainingArguments = $true)]$Extra
    )
    $global:JdReadHostCounter++
    $st = Read-JdMockState
    $sleepScenario = [string]$st.sleep_scenario

    # Detect the actual "Put this PC into Sleep now" prompt (after pre-sleep radio enable)
    if ($global:JdReadHostCounter -ge 2 -and -not [string]::IsNullOrWhiteSpace($sleepScenario)) {
        if ($sleepScenario -eq 'noevent') {
            [System.Threading.Thread]::Sleep(10200)
            $st.service_state = 'Idle'
            $st.regproxy_bound = $false
            $st.crash_marker_present = $false
            $st.firewall_rules = @()
            $st.wifi_status = 'Up'
            foreach ($mp in @($st.marker_paths)) {
                if (Test-Path -LiteralPath $mp) { Remove-Item -LiteralPath $mp -Force }
            }
            Save-JdMockState -StateObj $st
        } elseif ($sleepScenario -eq 'sleepok' -or $sleepScenario -eq 'expired_to_off') {
            if ($sleepScenario -eq 'expired_to_off') {
                $st.visibility = 'off'
                $st.everyone_remaining_secs = $null
            }
            $st.win_events = @(
                [PSCustomObject]@{ id = 42; provider = 'Microsoft-Windows-Kernel-Power' },
                [PSCustomObject]@{ id = 107; provider = 'Microsoft-Windows-Kernel-Power' }
            )
            $st.service_state = 'Idle'
            $st.regproxy_bound = $false
            $st.crash_marker_present = $false
            $st.firewall_rules = @()
            $st.wifi_status = 'Up'
            foreach ($mp in @($st.marker_paths)) {
                if (Test-Path -LiteralPath $mp) { Remove-Item -LiteralPath $mp -Force }
            }
            if (-not [string]::IsNullOrWhiteSpace([string]$st.log_file_path)) {
                [System.IO.File]::AppendAllText(
                    [string]$st.log_file_path,
                    "2026-12-13T10:05:00Z INFO OS suspend received while Running_PCIe; halting radio/DMA and restoring OEM Wi-Fi`n" +
                    "2026-12-13T10:05:20Z INFO skipping PCIe Wi-Fi re-acquisition on OS resume because visibility is Off`n",
                    (New-Object System.Text.UTF8Encoding($false))
                )
            }
            Save-JdMockState -StateObj $st
        } elseif ($sleepScenario -eq 'unexpected_reacquire') {
            $st.win_events = @(
                [PSCustomObject]@{ id = 42; provider = 'Microsoft-Windows-Kernel-Power' },
                [PSCustomObject]@{ id = 1; provider = 'Microsoft-Windows-Power-Troubleshooter' }
            )
            $st.service_state = 'Running_PCIe'
            $st.regproxy_bound = $true
            $st.crash_marker_present = $true
            $st.wifi_status = 'Disconnected'
            if (-not [string]::IsNullOrWhiteSpace([string]$st.log_file_path)) {
                [System.IO.File]::AppendAllText(
                    [string]$st.log_file_path,
                    "2026-12-13T10:05:00Z INFO OS suspend received while Running_PCIe`n" +
                    "2026-12-13T10:05:20Z INFO OS resume received; restoring PCIe AirDrop session`n",
                    (New-Object System.Text.UTF8Encoding($false))
                )
            }
            Save-JdMockState -StateObj $st
        } elseif ($sleepScenario -eq 'reacquire') {
            $st.win_events = @(
                [PSCustomObject]@{ id = 42; provider = 'Microsoft-Windows-Kernel-Power' },
                [PSCustomObject]@{ id = 1; provider = 'Microsoft-Windows-Power-Troubleshooter' }
            )
            $st.service_state = 'Running_PCIe'
            $st.regproxy_bound = $true
            $st.crash_marker_present = $true
            if (-not [string]::IsNullOrWhiteSpace([string]$st.log_file_path)) {
                [System.IO.File]::AppendAllText(
                    [string]$st.log_file_path,
                    "2026-12-13T10:05:00Z INFO OS suspend received while Running_PCIe; halting radio/DMA and restoring OEM Wi-Fi`n" +
                    "2026-12-13T10:05:20Z INFO OS resume received; restoring PCIe AirDrop session`n",
                    (New-Object System.Text.UTF8Encoding($false))
                )
            }
            Save-JdMockState -StateObj $st
        }
    }
    return ''
}

$global:LASTEXITCODE = 0
& __TARGET_SCRIPT__ __SCRIPT_ARGS__
exit $global:LASTEXITCODE
'''


class HwAcceptanceOfflineHarness:
    """Isolated temporary workspace + executable shims for running real `hw-acceptance.ps1`."""

    _win_launcher_stub: Optional[Path] = None
    _win_launcher_tmpdir: Optional[tempfile.TemporaryDirectory] = None

    def __init__(self, tmp_root: Path, pwsh_bin: str) -> None:
        self.root = tmp_root
        self.pwsh = pwsh_bin
        self.program_data = self.root / "ProgramData"
        self.program_files = self.root / "ProgramFiles"
        self.program_files_x86 = self.root / "ProgramFiles_x86"
        self.output_root = self.root / "reports"
        self.driver_py = self.root / "fake_cli_driver.py"
        self.state_path = self.root / "mock_state.json"
        self.calls_path = self.root / "cli_calls.jsonl"

        for d in (
            self.program_data / "JustDrop" / "logs",
            self.program_files,
            self.program_files_x86,
            self.output_root,
        ):
            d.mkdir(parents=True, exist_ok=True)

        self.driver_py.write_text(FAKE_CLI_DRIVER_PY, encoding="utf-8")
        self.calls_path.write_text("", encoding="utf-8")
        self.log_file = self.program_data / "JustDrop" / "logs" / "justdrop-service.log"
        self.log_file.write_text("2026-12-13T09:59:00Z INFO service started\n", encoding="utf-8")
        self.default_marker = self.program_data / "JustDrop" / "radio_takeover.marker.json"
        self.rollback_file = self.program_data / "JustDrop" / "regproxy-rollback.json"

    @classmethod
    def ensure_windows_pe_stub(cls) -> Path:
        if cls._win_launcher_stub is not None:
            return cls._win_launcher_stub
        go_bin = shutil.which("go")
        if not go_bin:
            raise RuntimeError("Windows host requires `go` on PATH to compile temporary PE shim.")
        td = tempfile.TemporaryDirectory()
        cls._win_launcher_tmpdir = td
        src = Path(td.name) / "shim.go"
        out_exe = Path(td.name) / "shim_stub"
        src.write_text(
            textwrap.dedent(
                """\
                package main
                import (
                    "os"
                    "os/exec"
                    "strings"
                )
                func main() {
                    self, _ := os.Executable()
                    metaBytes, err := os.ReadFile(self + ".shim.json")
                    if err != nil { os.Exit(127) }
                    parts := strings.Split(strings.TrimSpace(string(metaBytes)), "\\n")
                    py := parts[0]
                    args := append(parts[1:], os.Args[1:]...)
                    cmd := exec.Command(py, args...)
                    cmd.Stdout = os.Stdout
                    cmd.Stderr = os.Stderr
                    cmd.Stdin = os.Stdin
                    if err := cmd.Run(); err != nil {
                        if ee, ok := err.(*exec.ExitError); ok { os.Exit(ee.ExitCode()) }
                        os.Exit(1)
                    }
                }
                """
            ),
            encoding="utf-8",
        )
        subprocess.run([go_bin, "build", "-o", str(out_exe), str(src)], check=True)
        cls._win_launcher_stub = out_exe
        return out_exe

    def create_fake_binary(self, path: Path, role: str, version: str = "0.1.0-alpha.20") -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            stub = self.ensure_windows_pe_stub()
            shutil.copyfile(stub, path)
            meta = "\n".join(
                [
                    sys.executable,
                    str(self.driver_py),
                    role,
                    version,
                    str(path),
                    str(self.state_path),
                    str(self.calls_path),
                ]
            )
            Path(str(path) + ".shim.json").write_text(meta, encoding="utf-8")
        else:
            script = textwrap.dedent(
                f"""\
                #!{sys.executable}
                import subprocess, sys
                sys.exit(subprocess.call([
                    {sys.executable!r},
                    {str(self.driver_py)!r},
                    {role!r},
                    {version!r},
                    {str(path)!r},
                    {str(self.state_path)!r},
                    {str(self.calls_path)!r},
                    *sys.argv[1:]
                ]))
                """
            )
            path.write_text(script, encoding="utf-8")
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return path

    def create_fake_oem_restore_ps1(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            textwrap.dedent(
                f"""\
                param(
                    [string]$HardwareId = '',
                    [string]$DriverDir = '',
                    [switch]$FullCleanup
                )
                $rec = @{{
                    role = 'restore-oem-wifi.ps1'
                    exe  = $PSCommandPath
                    args = @($PSBoundParameters.Keys)
                }} | ConvertTo-Json -Compress
                [System.IO.File]::AppendAllText({ps_quote(str(self.calls_path))}, "$rec`n", (New-Object System.Text.UTF8Encoding($false)))
                $st = Read-JdMockState
                if (-not [bool]$st.keep_regproxy_on_restore) {{ $st.regproxy_bound = $false }}
                if (-not [bool]$st.keep_marker_on_restore) {{
                    $st.crash_marker_present = $false
                    foreach ($mp in @($st.marker_paths)) {{
                        if (Test-Path -LiteralPath $mp) {{ Remove-Item -LiteralPath $mp -Force }}
                    }}
                }}
                if (-not [bool]$st.keep_rollback_on_restore) {{
                    if (-not [string]::IsNullOrWhiteSpace([string]$st.rollback_path) -and (Test-Path -LiteralPath $st.rollback_path)) {{
                        Remove-Item -LiteralPath $st.rollback_path -Force
                    }}
                }}
                if (-not [bool]$st.keep_firewall_on_restore) {{ $st.firewall_rules = @() }}
                $st.wifi_status = [string]$st.post_restore_wifi_status
                Save-JdMockState -StateObj $st
                exit 0
                """
            ),
            encoding="utf-8",
        )
        return path

    def setup_bundle_layout(
        self,
        layout: str = "test-bundle",
        cli_version: str = "0.1.0-alpha.20",
        service_version: str = "0.1.0-alpha.20",
    ) -> Dict[str, Path]:
        """Create one of the 4 supported directory layouts in temp storage."""
        if layout == "test-bundle":
            base = self.root / "bundle-test"
            bin_dir = base
            app_exe = base / "app" / "JustDrop.App.exe"
            oem_ps1 = base / "driver" / "regproxy" / "scripts" / "restore-oem-wifi.ps1"
            script_copy = base / "scripts" / "hw-acceptance.ps1"
        elif layout == "bin-subdir":
            base = self.root / "bundle-bin"
            bin_dir = base / "bin"
            app_exe = base / "app" / "JustDrop.App.exe"
            oem_ps1 = base / "driver" / "regproxy" / "scripts" / "restore-oem-wifi.ps1"
            script_copy = base / "scripts" / "hw-acceptance.ps1"
        elif layout == "portable":
            base = self.root / "bundle-portable"
            base.mkdir(parents=True, exist_ok=True)
            bin_dir = base
            app_exe = base / "app" / "JustDrop.App.exe"
            oem_ps1 = base / "driver" / "regproxy" / "scripts" / "restore-oem-wifi.ps1"
            script_copy = base / "scripts" / "hw-acceptance.ps1"
            (base / "wintun.dll").write_bytes(b"FAKE_WINTUN")
            fw = base / "firmware" / "rtw89" / "rtw8852c_fw-1.bin"
            fw.parent.mkdir(parents=True, exist_ok=True)
            fw.write_bytes(b"F" * 2048)
        elif layout == "installed":
            base = self.program_files / "JustDrop"
            bin_dir = base
            app_exe = base / "JustDrop.App.exe"
            oem_ps1 = base / "driver" / "regproxy" / "scripts" / "restore-oem-wifi.ps1"
            script_copy = self.root / "external-runner" / "scripts" / "hw-acceptance.ps1"
        else:
            raise ValueError(f"Unknown layout: {layout}")

        cli_exe = self.create_fake_binary(bin_dir / "justdrop.exe", "justdrop", cli_version)
        svc_exe = self.create_fake_binary(
            bin_dir / "justdrop-service.exe", "justdrop-service", service_version
        )
        rw_exe = self.create_fake_binary(
            bin_dir / "justdrop-restore-wifi.exe", "justdrop-restore-wifi", cli_version
        )
        self.create_fake_binary(bin_dir / "justdrop-radio-usb.exe", "justdrop-radio-usb", cli_version)
        self.create_fake_binary(bin_dir / "justdrop-radio-pcie.exe", "justdrop-radio-pcie", cli_version)
        self.create_fake_binary(app_exe, "JustDrop.App", cli_version)
        self.create_fake_oem_restore_ps1(oem_ps1)

        script_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HW_ACCEPTANCE_PS1, script_copy)

        return {
            "base": base,
            "cli": cli_exe,
            "service": svc_exe,
            "restore_wifi": rw_exe,
            "app": app_exe,
            "oem_script": oem_ps1,
            "hw_script": script_copy,
        }

    def default_state(self, paths: Dict[str, Path]) -> Dict[str, Any]:
        return {
            "diag_verdict": "ready",
            "diag_zero_pii_leaked": True,
            "diag_exit_code": 0,
            "best_tier": "tier2",
            "recommended_mode": "pcie",
            "secret_hostname": "TESTRIG-SECRET-PC",
            "secret_username": "secretuser99",
            "secret_peer_name": "avinash-secret-iphone",
            "secret_ssid": "MySecretHomeWiFi",
            "diag_adapters": [
                {
                    "friendly_name": "Realtek RTL8852CE WiFi 6E PCI-E NIC",
                    "chipset": "RTL8852CE",
                    "bus": "pci",
                    "tier": "tier2",
                    "driver_version": "6001.16.119.0",
                    "driver_provider": "Realtek",
                    "mac_address": "AA:BB:CC:11:22:33",
                    "connected_ssid": "MySecretHomeWiFi",
                    "ipv4_addresses": ["192.168.77.88", "10.88.1.42"],
                    "ipv6_addresses": ["fe80::1a2b:3c4d:5e6f:7788%14"],
                }
            ],
            "usb_adapters": [],
            "pcie_adapters": [
                {
                    "pci_id": "10EC:C852",
                    "vendor_id": 0x10EC,
                    "device_id": 0xC852,
                    "chipset": "rtl8852ce",
                    "chipset_name": "RTL8852CE",
                    "vendor_name": "Realtek",
                    "product_name": "Realtek RTL8852CE WiFi 6E PCI-E NIC",
                    "wifi_generation": "Wi-Fi 6E",
                    "support_tier": "hardware_verified",
                    "experimental": False,
                    "device_path": r"\\?\pci#ven_10ec&dev_c852",
                }
            ],
            "radio_probe_exit_code": 0,
            "service_running": True,
            "running_service_exe": str(paths["service"]),
            "app_running": True,
            "running_app_exe": str(paths["app"]),
            "service_mem_mb": 9.5,
            "app_mem_mb": 18.0,
            "service_state": "Idle",
            "visibility": "off",
            "everyone_remaining_secs": None,
            "auto_release_enabled": True,
            "has_pcie_hardware": True,
            "has_wifi_netadapter": True,
            "regproxy_bound": False,
            "pci_device_status": "OK",
            "wifi_status": "Up",
            "post_disable_wifi_status": "Up",
            "post_restore_wifi_status": "Up",
            "crash_marker_present": False,
            "marker_paths": [str(self.default_marker)],
            "rollback_path": str(self.rollback_file),
            "firewall_rules": [],
            "win_events": [],
            "log_file_path": str(self.log_file),
            "peers": [
                {
                    "peer_id": "peer-avinash-01",
                    "computer_name": "avinash-secret-iphone",
                    "model_name": "iPhone16,2",
                    "address": "[fe80::1a2b:3c4d:5e6f:7788%14]:8771",
                }
            ],
            "live_scenario": "good",
            "soak_scenario": "good",
            "soak_repeat_detect_threshold": 5,
            "live_mb_s": 28.5,
            "sleep_scenario": "sleepok",
            "enable_should_fail": False,
            "disable_should_fail": False,
            "restore_cli_should_fail": False,
            "restore_exe_should_fail": False,
            "keep_regproxy_on_disable": False,
            "keep_regproxy_on_restore": False,
            "keep_marker_on_disable": False,
            "keep_marker_on_restore": False,
            "keep_custom_marker_on_disable": False,
            "keep_custom_marker_on_restore": False,
            "keep_rollback_on_restore": False,
            "keep_firewall_on_disable": False,
            "keep_firewall_on_restore": False,
            "bench_crash": False,
        }

    def write_state(self, state: Dict[str, Any]) -> None:
        self.state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")

    def read_calls(self) -> List[Dict[str, Any]]:
        if not self.calls_path.exists():
            return []
        out = []
        for line in self.calls_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out

    def clear_calls(self) -> None:
        self.calls_path.write_text("", encoding="utf-8")

    def run_hw_acceptance(
        self,
        script_path: Path,
        args: List[str],
        extra_env: Optional[Dict[str, str]] = None,
    ) -> Tuple[subprocess.CompletedProcess, Optional[Path], Optional[Dict[str, Any]]]:
        before_dirs = (
            set(self.output_root.iterdir()) if self.output_root.exists() else set()
        )
        if "-UpdateReportDir" not in args and "-SleepRecoveryTimeoutSecs" not in args:
            args = [*args, "-SleepRecoveryTimeoutSecs", "5"]
        rendered_args = " ".join(
            tok if tok.startswith("-") else ps_quote(tok) for tok in args
        )
        wrapper_code = (
            PWSH_WRAPPER_TEMPLATE.replace("__STATE_PATH__", ps_quote(str(self.state_path)))
            .replace("__CALLS_PATH__", ps_quote(str(self.calls_path)))
            .replace("__TARGET_SCRIPT__", ps_quote(str(script_path)))
            .replace("__SCRIPT_ARGS__", rendered_args)
        )
        wrapper_ps1 = self.root / "run_wrapper.ps1"
        wrapper_ps1.write_text(wrapper_code, encoding="utf-8")

        env = os.environ.copy()
        env["ProgramData"] = str(self.program_data)
        env["ProgramFiles"] = str(self.program_files)
        env["ProgramFiles(x86)"] = str(self.program_files_x86)
        env["COMPUTERNAME"] = "TESTRIG-SECRET-PC"
        env["USERNAME"] = "secretuser99"
        env["USERPROFILE"] = r"C:\Users\secretuser99"
        env["JUSTDROP_OFFLINE_TEST"] = "1"
        if extra_env:
            env.update(extra_env)

        proc = subprocess.run(
            [self.pwsh, "-NoProfile", "-File", str(wrapper_ps1)],
            cwd=str(script_path.parent.parent),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

        after_dirs = (
            set(self.output_root.iterdir()) if self.output_root.exists() else set()
        )
        new_dirs = sorted(after_dirs - before_dirs, key=lambda p: p.stat().st_mtime)
        report_dir = new_dirs[-1] if new_dirs else None
        summary = None
        if report_dir and (report_dir / "summary.json").is_file():
            summary = json.loads((report_dir / "summary.json").read_text(encoding="utf-8"))
        return proc, report_dir, summary


# ============================================================================
# Group A: `scripts/hw-acceptance.ps1` Real PowerShell Execution & AST Tests
# ============================================================================


class TestHwAcceptancePowerShell(unittest.TestCase):
    pwsh: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        cls.pwsh = resolve_pwsh()

    def make_harness(self) -> Tuple[tempfile.TemporaryDirectory, HwAcceptanceOfflineHarness]:
        td = tempfile.TemporaryDirectory()
        return td, HwAcceptanceOfflineHarness(Path(td.name), self.pwsh)

    def test_ps1_syntax_and_no_ps7_only_ast(self) -> None:
        """All PowerShell scripts must parse cleanly and contain zero PS7-only syntax ASTs."""
        ps_files = [
            HW_ACCEPTANCE_PS1,
            STAGE_TEST_BUNDLE_PS1,
            STAGE_PORTABLE_PS1,
            STAGE_ARTIFACTS_PS1,
            REPO_ROOT / "installer" / "verify-firmware.ps1",
            REPO_ROOT / "installer" / "verify-wintun.ps1",
        ]
        for p in ps_files:
            self.assertTrue(p.is_file(), f"Expected PowerShell script missing: {p}")

        head_lines = "\n".join(
            HW_ACCEPTANCE_PS1.read_text(encoding="utf-8").splitlines()[:40]
        )
        self.assertNotRegex(
            head_lines,
            r"(?im)^\s*#Requires\s+-RunAsAdministrator\b",
            "hw-acceptance.ps1 must replace top-level #Requires -RunAsAdministrator with a runtime check",
        )

        checker = textwrap.dedent(
            """\
            $ErrorActionPreference = 'Stop'
            $issues = New-Object System.Collections.Generic.List[string]
            foreach ($path in $args) {
                $tokens = $null
                $errors = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
                foreach ($e in $errors) {
                    $issues.Add("${path}:$($e.Extent.StartLineNumber): ParseError: $($e.Message)")
                }
                $nodes = $ast.FindAll({ $true }, $true)
                foreach ($n in $nodes) {
                    $tn = $n.GetType().Name
                    if ($tn -in @('TernaryExpressionAst', 'PipelineChainAst')) {
                        $issues.Add("${path}:$($n.Extent.StartLineNumber): Forbidden PS7 AST $tn")
                    }
                    if ($tn -eq 'BinaryExpressionAst' -and $n.Operator.ToString() -match 'QuestionQuestion') {
                        $issues.Add("${path}:$($n.Extent.StartLineNumber): Forbidden PS7 operator $($n.Operator)")
                    }
                    if ($null -ne $n.PSObject.Properties['NullConditional'] -and [bool]$n.NullConditional) {
                        $issues.Add("${path}:$($n.Extent.StartLineNumber): Forbidden PS7 null-conditional ?. or ?[]")
                    }
                    if ($tn -eq 'CommandAst') {
                        $cmdText = $n.GetCommandName()
                        if ($cmdText -ieq 'ConvertFrom-Json') {
                            foreach ($el in $n.CommandElements) {
                                if ($el.GetType().Name -eq 'CommandParameterAst' -and $el.ParameterName -ieq 'AsHashtable') {
                                    $issues.Add("${path}:$($n.Extent.StartLineNumber): Forbidden PS7 ConvertFrom-Json -AsHashtable")
                                }
                            }
                        }
                    }
                }
            }
            if ($issues.Count -gt 0) {
                $issues | ForEach-Object { Write-Error $_ -ErrorAction Continue }
                exit 1
            }
            """
        )
        with tempfile.TemporaryDirectory() as ast_td:
            checker_ps1 = Path(ast_td) / "ast_compat_check.ps1"
            checker_ps1.write_text(checker, encoding="utf-8")
            res = subprocess.run(
                [self.pwsh, "-NoProfile", "-File", str(checker_ps1), *[str(p) for p in ps_files]],
                capture_output=True,
                text=True,
                timeout=30,
            )
        self.assertEqual(
            res.returncode,
            0,
            f"PS 5.1 AST compatibility audit failed:\n{res.stdout}\n{res.stderr}",
        )

    def test_good_unidirectional_vs_full_manual_checks_and_update_report_dir(self) -> None:
        """7 automated PASS stages without manual checks must report automated_verdict=PASS,
        bidirectional_verified=False, overall_verdict=PARTIAL; recording blocking manual checks
        (via -UpdateReportDir or -ManualChecksJson) upgrades overall_verdict to PASS.
        """
        td, h = self.make_harness()
        with td:
            paths = h.setup_bundle_layout("test-bundle")
            state = h.default_state(paths)
            h.write_state(state)

            proc, report_dir, summary = h.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h.output_root),
                    "-Peer", "peer-avinash-01",
                    "-LiveSizes", "10M",
                    "-SoakCount", "50",
                    "-MemoryDurationSecs", "10",
                    "-MemoryIntervalSecs", "5",
                    "-SleepRecoveryTimeoutSecs", "10",
                ],
            )
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertIsNotNone(summary, "summary.json was not written")
            assert summary is not None and report_dir is not None

            for stage_name in ("env", "loopback", "live", "soak", "memory", "sleep", "cleanup"):
                self.assertEqual(
                    summary["stages"][stage_name]["verdict"],
                    "PASS",
                    f"Expected stage {stage_name} to PASS, got: {summary['stages'][stage_name]}",
                )

            self.assertEqual(summary.get("automated_verdict"), "PASS")
            self.assertFalse(
                summary.get("bidirectional_verified", True),
                "Unidirectional live/soak MUST NOT claim bidirectional_verified=True!",
            )
            self.assertEqual(
                summary.get("overall_verdict"),
                "PARTIAL",
                "overall_verdict must be PARTIAL when blocking manual checks (Apple->Windows receive, DPI, multi-user, recovery) are UNTESTED",
            )
            self.assertEqual(summary.get("beta_gate_verdict"), "PARTIAL")

            dir_cov = summary.get("direction_coverage") or {}
            self.assertEqual(dir_cov.get("windows_to_apple", {}).get("status"), "PASS")
            self.assertEqual(dir_cov.get("windows_to_apple", {}).get("execution_kind"), "automated")
            self.assertEqual(dir_cov.get("apple_to_windows", {}).get("status"), "UNTESTED")
            self.assertEqual(dir_cov.get("apple_to_windows", {}).get("execution_kind"), "manual")

            manual = summary.get("manual_checks") or {}
            for req_key in (
                "apple_to_windows_receive",
                "dpi_multi_monitor",
                "multi_user_isolation",
                "manual_recovery_drill",
            ):
                self.assertIn(req_key, manual)
                self.assertTrue(manual[req_key].get("blocking_beta"))
                self.assertEqual(manual[req_key].get("status"), "UNTESTED")

            # Step 2: Offline `-UpdateReportDir` updates manual checks without touching hardware/CLI
            h.clear_calls()
            upd_proc, _, _ = h.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-UpdateReportDir", str(report_dir),
                    "-AppleToWindowsReceiveStatus", "PASS",
                    "-AppleToWindowsReceiveNote", r"iPhone -> C:\Users\secretuser99\Downloads 1GB + LivePhoto SHA256 & MotW OK",
                    "-DpiCheckStatus", "PASS",
                    "-DpiCheckNote", "100% and 150% dual monitor drag OK",
                    "-MultiUserCheckStatus", "PASS",
                    "-MultiUserCheckNote", "Standard second account isolated",
                    "-RecoveryDrillStatus", "PASS",
                    "-RecoveryDrillNote", "Force kill + restore-wifi recovered Up",
                ],
            )
            self.assertEqual(
                upd_proc.returncode,
                0,
                f"-UpdateReportDir failed:\n{upd_proc.stdout}\n{upd_proc.stderr}",
            )
            self.assertEqual(
                len(h.read_calls()),
                0,
                "-UpdateReportDir must NOT invoke justdrop CLI or touch hardware/service",
            )

            updated = json.loads((report_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(updated.get("automated_verdict"), "PASS")
            self.assertTrue(updated.get("bidirectional_verified"))
            self.assertEqual(updated.get("beta_gate_verdict"), "PASS")
            self.assertEqual(updated.get("overall_verdict"), "PASS")
            self.assertNotIn(
                "secretuser99",
                (report_dir / "summary.json").read_text(encoding="utf-8").lower(),
            )
            self.assertNotIn(
                "secretuser99",
                (report_dir / "summary.md").read_text(encoding="utf-8").lower(),
            )

            # Step 3: `-ManualChecksJson` with a FAIL manual item causes overall_verdict=FAIL & exit 1
            fail_manual_json = h.root / "manual_fail.json"
            fail_manual_json.write_text(
                json.dumps(
                    {
                        "apple_to_windows_receive": {
                            "status": "FAIL",
                            "evidence": "Live Photo .MOV missing",
                        }
                    }
                ),
                encoding="utf-8",
            )
            fail_proc, _, _ = h.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-UpdateReportDir", str(report_dir),
                    "-ManualChecksJson", str(fail_manual_json),
                ],
            )
            self.assertEqual(fail_proc.returncode, 1)
            updated_fail = json.loads((report_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(updated_fail.get("overall_verdict"), "FAIL")
            self.assertEqual(updated_fail.get("beta_gate_verdict"), "FAIL")

    def test_array_and_strictmode_boundaries_empty_nousb_nopcie_single_peer_single_size(self) -> None:
        """Empty arrays, no USB, no PCIe (USB-only host), single peer, single size must never
        trigger Set-StrictMode `.Count` or PS 7.7.1 `List[object]` cast errors.
        """
        # Case 1: `empty` (0 USB, 0 PCIe, 0 peers, 0 PnP devices)
        td1, h1 = self.make_harness()
        with td1:
            paths = h1.setup_bundle_layout("test-bundle")
            st = h1.default_state(paths)
            st["usb_adapters"] = []
            st["pcie_adapters"] = []
            st["diag_adapters"] = []
            st["peers"] = []
            st["has_pcie_hardware"] = False
            st["has_wifi_netadapter"] = False
            st["diag_verdict"] = "unsupported"
            h1.write_state(st)

            proc, _, summary = h1.run_hw_acceptance(
                paths["hw_script"],
                ["-OutputRoot", str(h1.output_root), "-NonInteractive", "-Skip", "loopback,memory"],
            )
            self.assertIsNotNone(summary)
            assert summary is not None
            self.assertIsNone(
                summary.get("fatal_error"),
                f"Unexpected StrictMode/List fatal error: {summary.get('fatal_error')}",
            )
            combined_out = proc.stdout + "\n" + proc.stderr
            self.assertNotIn("Argument types do not match", combined_out)
            self.assertNotIn("cannot be found on this object", combined_out)

        # Case 2: `nopcie` (USB-only machine: 1 ready USB adapter, 0 PCIe adapters, single peer, single size)
        td2, h2 = self.make_harness()
        with td2:
            paths = h2.setup_bundle_layout("test-bundle")
            st = h2.default_state(paths)
            st["recommended_mode"] = "usb"
            st["best_tier"] = "tier1"
            st["has_pcie_hardware"] = False
            st["has_wifi_netadapter"] = False
            st["pcie_adapters"] = []
            st["usb_adapters"] = [
                {
                    "vid_pid": "0BDA:B812",
                    "vid": 0x0BDA,
                    "pid": 0xB812,
                    "chipset": "rtl8812bu",
                    "chipset_name": "RTL8812BU",
                    "vendor_name": "Realtek",
                    "product_name": "Realtek RTL8812BU USB 3.0 Adapter",
                    "device_path": r"\\?\usb#vid_0bda&pid_b812",
                    "serial": "REALTEK-SN-998877",
                    "needs_modeswitch": False,
                    "ready_radio": True,
                }
            ]
            st["diag_adapters"] = [
                {
                    "friendly_name": "Realtek RTL8812BU USB 3.0 Adapter",
                    "chipset": "RTL8812BU",
                    "bus": "usb",
                    "tier": "tier1",
                    "driver_version": "10.0.26100.1",
                    "driver_provider": "Microsoft",
                }
            ]
            h2.write_state(st)

            proc, _, summary = h2.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h2.output_root),
                    "-NonInteractive",
                    "-LiveSizes", "10M",
                    "-SoakCount", "5",
                    "-Skip", "loopback,memory,sleep",
                ],
            )
            self.assertEqual(proc.returncode, 0, f"USB-only host failed:\n{proc.stdout}\n{proc.stderr}")
            assert summary is not None
            self.assertEqual(summary.get("radio_mode"), "usb")
            self.assertEqual(summary["stages"]["env"]["verdict"], "PASS")
            self.assertEqual(summary["stages"]["live"]["verdict"], "PASS")
            self.assertEqual(summary["stages"]["soak"]["verdict"], "PASS")
            self.assertEqual(summary["stages"]["cleanup"]["verdict"], "PASS")

    def test_preflight_gates_block_takeover_failenv_wrongversion_mixed_install_dirty_state(self) -> None:
        """When env preflight fails (unsupported hardware, CLI/service version mismatch,
        cross-directory service binary, or initial dirty RegProxy/crash_marker), env MUST be FAIL
        and `justdrop enable` MUST NEVER be invoked!
        """
        scenarios = [
            ("failenv", lambda h, p, s: s.update({"diag_verdict": "unsupported"})),
            (
                "wrongversion",
                lambda h, p, s: s.update(
                    {
                        "running_service_exe": str(
                            h.create_fake_binary(
                                p["service"].parent / "justdrop-service-old.exe",
                                "justdrop-service",
                                "0.1.0-alpha.19",
                            )
                        )
                    }
                ),
            ),
            (
                "mixed_install_dir",
                lambda h, p, s: s.update(
                    {
                        "running_service_exe": str(
                            h.create_fake_binary(
                                h.root / "foreign-install" / "justdrop-service.exe",
                                "justdrop-service",
                                "0.1.0-alpha.20",
                            )
                        )
                    }
                ),
            ),
            ("dirty_regproxy_initial", lambda h, p, s: s.update({"regproxy_bound": True})),
            ("dirty_marker_initial", lambda h, p, s: s.update({"crash_marker_present": True})),
        ]

        for name, mutate in scenarios:
            with self.subTest(scenario=name):
                td, h = self.make_harness()
                with td:
                    paths = h.setup_bundle_layout("test-bundle")
                    st = h.default_state(paths)
                    mutate(h, paths, st)
                    h.write_state(st)

                    proc, _, summary = h.run_hw_acceptance(
                        paths["hw_script"],
                        [
                            "-OutputRoot", str(h.output_root),
                            "-Peer", "peer-avinash-01",
                            "-Skip", "loopback,memory",
                            "-SleepRecoveryTimeoutSecs", "10",
                        ],
                    )
                    self.assertEqual(proc.returncode, 1, f"{name}: expected exit 1")
                    self.assertIsNotNone(summary, f"{name}: missing summary.json")
                    assert summary is not None
                    self.assertEqual(
                        summary["stages"]["env"]["verdict"],
                        "FAIL",
                        f"{name}: expected env=FAIL, got {summary['stages']['env']}",
                    )
                    enable_calls = [
                        c for c in h.read_calls()
                        if c["role"] == "justdrop" and c["args"] and c["args"][0] == "enable"
                    ]
                    self.assertEqual(
                        len(enable_calls),
                        0,
                        f"{name}: preflight failure MUST block `justdrop enable`, but enable was called: {enable_calls}",
                    )

        # Also verify `-Skip env` still blocks `justdrop enable` when preflight is unhealthy
        td_skip, h_skip = self.make_harness()
        with td_skip:
            paths = h_skip.setup_bundle_layout("test-bundle")
            st = h_skip.default_state(paths)
            st["diag_verdict"] = "unsupported"
            h_skip.write_state(st)
            h_skip.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h_skip.output_root),
                    "-Peer", "peer-avinash-01",
                    "-NonInteractive",
                    "-Skip", "env,loopback,memory,sleep",
                ],
            )
            enable_calls = [
                c for c in h_skip.read_calls()
                if c["role"] == "justdrop" and c["args"] and c["args"][0] == "enable"
            ]
            self.assertEqual(
                len(enable_calls),
                0,
                "`-Skip env` must still refuse `justdrop enable` when lightweight preflight check fails!",
            )

    def test_four_directory_layouts_binary_and_restore_script_discovery(self) -> None:
        """All 4 layouts (test-bundle root, bin/ subdir, portable bundle, installed ProgramFiles)
        must automatically discover matching sibling binaries and restore-oem-wifi.ps1 without
        explicit -JustDropExe/-ServiceExe/-RestoreWifiExe/-AppExe flags.
        """
        for layout in ("test-bundle", "bin-subdir", "portable", "installed"):
            with self.subTest(layout=layout):
                td, h = self.make_harness()
                with td:
                    # Plant a wrong-version decoy in ProgramFiles when testing local bundles
                    # to prove local bundle resolution does NOT cross-contaminate with ProgramFiles!
                    if layout != "installed":
                        decoy_dir = h.program_files / "JustDrop"
                        h.create_fake_binary(
                            decoy_dir / "justdrop-service.exe",
                            "justdrop-service",
                            "0.0.1-decoy",
                        )
                        h.create_fake_binary(
                            decoy_dir / "justdrop-restore-wifi.exe",
                            "justdrop-restore-wifi",
                            "0.0.1-decoy",
                        )

                    paths = h.setup_bundle_layout(layout)
                    st = h.default_state(paths)
                    h.write_state(st)

                    proc, _, summary = h.run_hw_acceptance(
                        paths["hw_script"],
                        [
                            "-OutputRoot", str(h.output_root),
                            "-NonInteractive",
                            "-ForceRestoreWifi",
                            "-Skip", "loopback,live,soak,memory,sleep",
                        ],
                    )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"Layout {layout} failed:\n{proc.stdout}\n{proc.stderr}",
                    )
                    assert summary is not None
                    self.assertEqual(summary["stages"]["env"]["verdict"], "PASS")
                    self.assertEqual(summary["stages"]["cleanup"]["verdict"], "PASS")
                    self.assertIn("0.1.0-alpha.20", summary["environment"]["cli_version"])
                    self.assertNotIn("decoy", summary["environment"].get("service_version", ""))
                    self.assertNotIn("decoy", summary["environment"].get("restore_wifi_version", ""))

    def test_pcie_soak_and_live_telemetry_window_and_iteration_count_verdicts(self) -> None:
        """PCIe soak telemetry missing/stale/single-sample/missing-counter/zero-delta must yield PARTIAL;
        RPQ fail rate or stale WP reclaim above threshold, or 1/1 masquerading as 50/50 must yield FAIL.
        """
        cases = [
            ("missing", "PARTIAL"),
            ("stale", "PARTIAL"),
            ("single", "PARTIAL"),
            ("missingcounter", "PARTIAL"),
            ("noinc", "PARTIAL"),
            ("stale_bad", "PARTIAL"),
            ("single_bad", "PARTIAL"),
            ("bad_rpq", "FAIL"),
            ("near_rpq", "FAIL"),
            ("bad_wp", "FAIL"),
            ("short", "FAIL"),
        ]
        for scenario, expected_verdict in cases:
            with self.subTest(soak_scenario=scenario):
                td, h = self.make_harness()
                with td:
                    paths = h.setup_bundle_layout("test-bundle")
                    st = h.default_state(paths)
                    st["soak_scenario"] = scenario
                    h.write_state(st)

                    proc, _, summary = h.run_hw_acceptance(
                        paths["hw_script"],
                        [
                            "-OutputRoot", str(h.output_root),
                            "-NonInteractive",
                            "-Peer", "peer-avinash-01",
                            "-SoakCount", "50",
                            "-Skip", "loopback,live,memory,sleep",
                        ],
                    )
                    expected_rc = 1 if expected_verdict == "FAIL" else 0
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"soak={scenario}: expected rc={expected_rc}, got {proc.returncode}\n{proc.stdout}\n{proc.stderr}",
                    )
                    assert summary is not None
                    actual_verdict = summary["stages"]["soak"]["verdict"]
                    self.assertEqual(
                        actual_verdict,
                        expected_verdict,
                        f"soak={scenario}: expected verdict={expected_verdict}, got {actual_verdict} ({summary['stages']['soak']})",
                    )

    def test_sleep_wake_power_events_and_oem_wifi_handback(self) -> None:
        """Verify sleep stage handling across enable failure, >10s wait without OS/service power event,
        auto-release Off staying Idle, unexpected wake takeover while Off, and legitimate Everyone
        wake re-acquisition followed by active disable + OEM Wi-Fi handback verification.
        """
        cases = [
            # (name, mutate_fn, expected_sleep_verdict, expect_disable_call)
            (
                "sleepfail",
                lambda s: s.update({"enable_should_fail": True, "sleep_scenario": "sleepok"}),
                "FAIL",
                False,
            ),
            (
                "noevent_10s_wait",
                lambda s: s.update({"sleep_scenario": "noevent"}),
                "PARTIAL",
                False,
            ),
            (
                "sleepok_auto_release_off",
                lambda s: s.update(
                    {"auto_release_enabled": True, "visibility": "off", "sleep_scenario": "sleepok"}
                ),
                "PASS",
                False,
            ),
            (
                "sleepok_everyone_expired_to_off",
                lambda s: s.update(
                    {
                        "auto_release_enabled": True,
                        "visibility": "everyone",
                        "everyone_remaining_secs": 5,
                        "sleep_scenario": "expired_to_off",
                    }
                ),
                "PASS",
                False,
            ),
            (
                "unexpected_reacquire_when_off",
                lambda s: s.update(
                    {
                        "auto_release_enabled": True,
                        "visibility": "off",
                        "sleep_scenario": "unexpected_reacquire",
                    }
                ),
                "FAIL",
                False,
            ),
            (
                "reacquire_everyone_then_handback",
                lambda s: s.update(
                    {
                        "auto_release_enabled": True,
                        "visibility": "everyone",
                        "everyone_remaining_secs": 480,
                        "sleep_scenario": "reacquire",
                    }
                ),
                "PASS",
                True,
            ),
        ]

        for name, mutate, expected_verdict, expect_disable in cases:
            with self.subTest(sleep_case=name):
                td, h = self.make_harness()
                with td:
                    paths = h.setup_bundle_layout("test-bundle")
                    st = h.default_state(paths)
                    mutate(st)
                    h.write_state(st)

                    proc, _, summary = h.run_hw_acceptance(
                        paths["hw_script"],
                        [
                            "-OutputRoot", str(h.output_root),
                            "-Skip", "loopback,live,soak,memory",
                            "-SleepRecoveryTimeoutSecs", "10",
                        ],
                    )
                    expected_rc = 1 if expected_verdict == "FAIL" else 0
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"{name}: expected rc={expected_rc}, got {proc.returncode}\n{proc.stdout}\n{proc.stderr}",
                    )
                    assert summary is not None
                    self.assertEqual(
                        summary["stages"]["sleep"]["verdict"],
                        expected_verdict,
                        f"{name}: expected sleep={expected_verdict}, got {summary['stages']['sleep']}",
                    )
                    if expect_disable:
                        disable_calls = [
                            c for c in h.read_calls()
                            if c["role"] == "justdrop" and c["args"] and c["args"][0] == "disable"
                        ]
                        self.assertGreaterEqual(
                            len(disable_calls),
                            1,
                            "reacquire: sleep stage must actively call `justdrop disable` to verify OEM Wi-Fi handback",
                        )

    def test_cleanup_verification_and_exception_finally_fallback(self) -> None:
        """Cleanup must fail on disconnected OEM Wi-Fi (`lost`), residual `JustDrop AWDL` firewall rules,
        residual `crash_marker` (including custom service data_dir) or `regproxy-rollback.json`,
        and `finally` must always generate summary.json/summary.md even after mid-run failures.
        """
        # 1. `lost`: OEM Wi-Fi remains Disconnected after PCIe session
        td_lost, h_lost = self.make_harness()
        with td_lost:
            paths = h_lost.setup_bundle_layout("test-bundle")
            st = h_lost.default_state(paths)
            st["post_disable_wifi_status"] = "Disconnected"
            st["post_restore_wifi_status"] = "Disconnected"
            h_lost.write_state(st)

            proc, _, summary = h_lost.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h_lost.output_root),
                    "-NonInteractive",
                    "-Peer", "peer-avinash-01",
                    "-LiveSizes", "10M",
                    "-Skip", "loopback,soak,memory,sleep",
                    "-SleepRecoveryTimeoutSecs", "10",
                ],
            )
            self.assertEqual(proc.returncode, 1)
            assert summary is not None
            self.assertEqual(summary["stages"]["cleanup"]["verdict"], "FAIL")
            self.assertFalse(summary["stages"]["cleanup"]["metrics"].get("oem_wifi_verified", True))

        # 2. `firewall`: Residual `JustDrop AWDL` firewall rule remains after cleanup
        td_fw, h_fw = self.make_harness()
        with td_fw:
            paths = h_fw.setup_bundle_layout("test-bundle")
            st = h_fw.default_state(paths)
            st["keep_firewall_on_disable"] = True
            st["keep_firewall_on_restore"] = True
            h_fw.write_state(st)

            proc, _, summary = h_fw.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h_fw.output_root),
                    "-NonInteractive",
                    "-Peer", "peer-avinash-01",
                    "-LiveSizes", "10M",
                    "-Skip", "loopback,soak,memory,sleep",
                ],
            )
            self.assertEqual(proc.returncode, 1)
            assert summary is not None
            self.assertEqual(summary["stages"]["cleanup"]["verdict"], "FAIL")
            self.assertGreater(
                summary["stages"]["cleanup"]["metrics"].get("firewall_rules_remaining", 0), 0
            )

        # 3. Residual custom data_dir crash marker or regproxy-rollback.json + mid-run crash
        td_mk, h_mk = self.make_harness()
        with td_mk:
            paths = h_mk.setup_bundle_layout("test-bundle")
            custom_data = h_mk.root / "custom-data"
            (custom_data / "logs").mkdir(parents=True, exist_ok=True)
            custom_log = custom_data / "logs" / "justdrop-service.log"
            custom_log.write_text("INFO custom service log\n", encoding="utf-8")
            custom_marker = custom_data / "radio_takeover.marker.json"

            st = h_mk.default_state(paths)
            st["log_file_path"] = str(custom_log)
            st["marker_paths"] = [str(h_mk.default_marker), str(custom_marker)]
            st["keep_custom_marker_on_disable"] = True
            st["keep_custom_marker_on_restore"] = True
            st["keep_rollback_on_restore"] = True
            st["bench_crash"] = True
            h_mk.write_state(st)

            # Write active rollback & custom marker left behind after a crash
            custom_marker.write_text('{"schema_version":1,"mode":"pcie"}', encoding="utf-8")
            h_mk.rollback_file.write_text(
                '{"schemaVersion":1,"currentlyBound":true,"instanceId":"PCI\\\\VEN_10EC&DEV_C852"}',
                encoding="utf-8",
            )

            proc, report_dir, summary = h_mk.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h_mk.output_root),
                    "-NonInteractive",
                    "-Skip", "env,live,soak,memory,sleep",
                ],
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIsNotNone(report_dir)
            self.assertIsNotNone(summary)
            assert report_dir is not None and summary is not None
            self.assertTrue((report_dir / "summary.md").is_file())
            self.assertEqual(summary["stages"]["loopback"]["verdict"], "FAIL")
            self.assertEqual(summary["stages"]["cleanup"]["verdict"], "FAIL")

    def test_healthy_run_keeps_staged_driver_and_skips_hard_restore(self) -> None:
        """A normal disable keeps regproxy-rollback.json with currentlyBound=false. Treating it as
        residue would run -FullCleanup and purge the driver package and cert on a healthy PC.
        """
        td, h = self.make_harness()
        with td:
            paths = h.setup_bundle_layout("test-bundle")
            h.write_state(h.default_state(paths))
            proc, _, summary = h.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h.output_root),
                    "-NonInteractive",
                    "-Peer", "peer-avinash-01",
                    "-Skip", "loopback,live,memory,sleep",
                ],
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            assert summary is not None
            cleanup = summary["stages"]["cleanup"]
            self.assertEqual(cleanup["verdict"], "PASS", cleanup)
            self.assertFalse(cleanup["metrics"]["restore_wifi_invoked"])
            self.assertFalse(cleanup["metrics"]["fallback_exe_invoked"])
            self.assertFalse(json.loads(h.rollback_file.read_text(encoding="utf-8"))["currentlyBound"])

    def test_wifi_not_connected_before_run_is_partial_not_fail(self) -> None:
        """A PC on Ethernet cannot prove Wi-Fi reconnection, but nothing is broken either."""
        td, h = self.make_harness()
        with td:
            paths = h.setup_bundle_layout("test-bundle")
            st = h.default_state(paths)
            for key in ("wifi_status", "post_disable_wifi_status", "post_restore_wifi_status"):
                st[key] = "Disconnected"
            h.write_state(st)
            proc, _, summary = h.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h.output_root),
                    "-NonInteractive",
                    "-Peer", "peer-avinash-01",
                    "-Skip", "loopback,live,memory,sleep",
                ],
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            assert summary is not None
            self.assertEqual(summary["stages"]["cleanup"]["verdict"], "PARTIAL")
            self.assertNotEqual(summary["automated_verdict"], "PASS")

    def test_privacy_redaction_comprehensive(self) -> None:
        """All persisted artifacts must redact hostname, username, Windows user paths, MAC,
        fe80:: IPv6, private IPv4, peer name, SSID, USB serial, and manual check notes.
        """
        td, h = self.make_harness()
        with td:
            paths = h.setup_bundle_layout("test-bundle")
            st = h.default_state(paths)
            st["usb_adapters"] = [
                {
                    "vid_pid": "0BDA:B812",
                    "vid": 0x0BDA,
                    "pid": 0xB812,
                    "chipset": "rtl8812bu",
                    "chipset_name": "RTL8812BU",
                    "vendor_name": "Realtek",
                    "product_name": "Realtek USB",
                    "device_path": r"\\?\usb#vid_0bda&pid_b812",
                    "serial": "REALTEK-SN-998877",
                    "needs_modeswitch": False,
                    "ready_radio": False,
                }
            ]
            h.write_state(st)

            proc, report_dir, summary = h.run_hw_acceptance(
                paths["hw_script"],
                [
                    "-OutputRoot", str(h.output_root),
                    "-NonInteractive",
                    "-Peer", "fe80::1a2b:3c4d:5e6f:7788%14",
                    "-LiveSizes", "10M",
                    "-AppleToWindowsReceiveStatus", "PASS",
                    "-AppleToWindowsReceiveNote", r"Saved to C:\Users\secretuser99\Downloads from avinash-secret-iphone (192.168.77.88 / AA:BB:CC:11:22:33)",
                    "-Skip", "soak,memory,sleep",
                ],
            )
            self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")
            assert report_dir is not None and summary is not None
            self.assertTrue(summary["redaction"]["summary_post_check_passed"])

            forbidden_secrets = [
                "testrig-secret-pc",
                "secretuser99",
                "aa:bb:cc:11:22:33",
                "fe80::1a2b:3c4d:5e6f:7788",
                "192.168.77.88",
                "10.88.1.42",
                "avinash-secret-iphone",
                "mysecrethomewifi",
                "realtek-sn-998877",
            ]
            for file_path in report_dir.rglob("*"):
                if file_path.is_file():
                    content_lower = file_path.read_text(encoding="utf-8").lower()
                    for secret in forbidden_secrets:
                        self.assertNotIn(
                            secret,
                            content_lower,
                            f"PII token '{secret}' leaked into {file_path.relative_to(report_dir)}",
                        )

            # Ensure Windows OS version 10.0.26100 was NOT mistakenly redacted as a 10.x private IP!
            self.assertEqual(summary["environment"]["os_version"], "10.0.26100")


# ============================================================================
# Group B: Packaging Entrypoints & User Installer Isolation
# ============================================================================


class TestPackagingAndInstallerIsolation(unittest.TestCase):
    pwsh: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        cls.pwsh = resolve_pwsh()

    def _populate_dummy_build_inputs(self, base: Path) -> Dict[str, Path]:
        bin_stage = base / "dist" / "stage" / "bin"
        app_stage = base / "dist" / "stage" / "app"
        drv_stage = base / "dist" / "stage" / "driver" / "regproxy"
        fw_stage = base / "dist" / "stage" / "firmware"
        lic_stage = base / "dist" / "stage" / "licenses"
        winui_pub = base / "dist" / "ci-app-publish"

        for d in (bin_stage, app_stage, drv_stage / "scripts", fw_stage, lic_stage, winui_pub):
            d.mkdir(parents=True, exist_ok=True)

        for name in (
            "justdrop.exe",
            "justdrop-service.exe",
            "justdrop-restore-wifi.exe",
            "justdrop-radio-usb.exe",
            "justdrop-radio-pcie.exe",
            "JustDrop.ShellExt.dll",
        ):
            (bin_stage / name).write_bytes(b"MZ_FAKE_RUST_BIN_" + name.encode("ascii"))

        # Stage wintun in dist/stage/bin (as release.yml does)
        (bin_stage / "wintun.dll").write_bytes(b"MZ_FAKE_WINTUN_DLL")
        (bin_stage / "wintun.dll.sha256").write_text("e5da8447  wintun.dll\n", encoding="utf-8")

        winui_files = [
            "JustDrop.App.exe",
            "JustDrop.App.dll",
            "coreclr.dll",
            "Microsoft.WindowsAppRuntime.dll",
            "resources.pri",
            "Strings/zh-CN/Resources.resw",
            "Strings/en-US/Resources.resw",
        ]
        for target_dir in (winui_pub, app_stage):
            for rel in winui_files:
                f = target_dir / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(b"FAKE_WINUI_" + rel.encode("ascii"))

        (drv_stage / "justdrop_regproxy.dll").write_bytes(b"MZ_FAKE_REGPROXY_DLL")
        (drv_stage / "regproxy.cat").write_bytes(b"FAKE_CAT_DATA")
        shutil.copyfile(REPO_ROOT / "driver" / "regproxy" / "regproxy.inf", drv_stage / "regproxy.inf")
        shutil.copyfile(REPO_ROOT / "driver" / "regproxy" / "README.md", drv_stage / "README.md")
        shutil.copyfile(
            REPO_ROOT / "driver" / "regproxy" / "scripts" / "install-regproxy.ps1",
            drv_stage / "scripts" / "install-regproxy.ps1",
        )
        shutil.copyfile(
            REPO_ROOT / "driver" / "regproxy" / "scripts" / "restore-oem-wifi.ps1",
            drv_stage / "scripts" / "restore-oem-wifi.ps1",
        )

        for fw_rel in (
            "rtw89/rtw8852c_fw-1.bin",
            "rtw89/rtw8852b_fw-1.bin",
            "rtw89/rtw8922a_fw-4.bin",
            "rtw88/rtw8822b_fw.bin",
            "rtlwifi/rtl8821aefw_29.bin",
        ):
            fp = fw_stage / fw_rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(b"F" * 2048)
            Path(str(fp) + ".sha256").write_text("deadbeef  fw.bin\n", encoding="utf-8")
        (fw_stage / "LICENCE.rtlwifi_firmware.txt").write_text("Realtek license\n", encoding="utf-8")

        (lic_stage / "THIRD_PARTY_NOTICES.md").write_text("Notices\n", encoding="utf-8")
        shutil.copyfile(REPO_ROOT / "LICENSE", lic_stage / "LICENSE")

        return {
            "stage_root": base / "dist" / "stage",
            "bin_stage": bin_stage,
            "winui_pub": winui_pub,
            "drv_stage": drv_stage,
            "test_bundle": base / "dist" / "test-bundle",
            "portable_stage": base / "dist" / "portable-stage",
        }

    def test_stage_windows_test_bundle_completeness_and_missing_file_rejection(self) -> None:
        """stage-windows-test-bundle.ps1 must stage acceptance scripts, comparator, docs,
        verify-firmware.ps1, verify-wintun.ps1, and README-HW-ACCEPTANCE.txt, and fail on missing inputs.
        """
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            dirs = self._populate_dummy_build_inputs(base)

            res = subprocess.run(
                [
                    self.pwsh,
                    "-NoProfile",
                    "-File",
                    str(STAGE_TEST_BUNDLE_PS1),
                    "-BinStageDir",
                    str(dirs["bin_stage"]),
                    "-WinUiPublishDir",
                    str(dirs["winui_pub"]),
                    "-DriverStageDir",
                    str(dirs["drv_stage"]),
                    "-InstallerDir",
                    str(REPO_ROOT / "installer"),
                    "-DestinationDir",
                    str(dirs["test_bundle"]),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"stage-windows-test-bundle.ps1 failed:\n{res.stdout}\n{res.stderr}",
            )

            expected_files = [
                "justdrop.exe",
                "justdrop-service.exe",
                "justdrop-restore-wifi.exe",
                "justdrop-radio-usb.exe",
                "justdrop-radio-pcie.exe",
                "JustDrop.ShellExt.dll",
                "app/JustDrop.App.exe",
                "driver/regproxy/justdrop_regproxy.dll",
                "driver/regproxy/regproxy.cat",
                "driver/regproxy/regproxy.inf",
                "driver/regproxy/scripts/install-regproxy.ps1",
                "driver/regproxy/scripts/restore-oem-wifi.ps1",
                "installer/verify-firmware.ps1",
                "installer/verify-wintun.ps1",
                "scripts/hw-acceptance.ps1",
                "scripts/compare-hw-reports.py",
                "docs/HW_ACCEPTANCE.md",
                "README-HW-ACCEPTANCE.txt",
                "README-RTL8821AE-TEST.txt",
            ]
            for rel in expected_files:
                fp = dirs["test_bundle"] / rel
                self.assertTrue(fp.is_file(), f"Missing required file in test-bundle: {rel}")
                self.assertGreater(fp.stat().st_size, 0, f"Empty file in test-bundle: {rel}")

            hw_readme = (dirs["test_bundle"] / "README-HW-ACCEPTANCE.txt").read_text(encoding="utf-8")
            for token in (
                "verify-firmware.ps1",
                "verify-wintun.ps1",
                "hw-acceptance.ps1",
                "compare-hw-reports.py",
                "LocalSystem",
            ):
                self.assertIn(token, hw_readme, f"README-HW-ACCEPTANCE.txt missing guidance for {token}")

            # Negative test: missing verify-wintun.ps1 must fail staging
            incomplete_installer = base / "incomplete-installer"
            incomplete_installer.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(
                REPO_ROOT / "installer" / "verify-firmware.ps1",
                incomplete_installer / "verify-firmware.ps1",
            )
            bad_res = subprocess.run(
                [
                    self.pwsh,
                    "-NoProfile",
                    "-File",
                    str(STAGE_TEST_BUNDLE_PS1),
                    "-BinStageDir",
                    str(dirs["bin_stage"]),
                    "-WinUiPublishDir",
                    str(dirs["winui_pub"]),
                    "-DriverStageDir",
                    str(dirs["drv_stage"]),
                    "-InstallerDir",
                    str(incomplete_installer),
                    "-DestinationDir",
                    str(base / "dist" / "bad-test-bundle"),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(
                bad_res.returncode,
                0,
                "stage-windows-test-bundle.ps1 must fail when verify-wintun.ps1 is missing",
            )

    def test_stage_windows_portable_sibling_discovery_and_installer_isolation(self) -> None:
        """stage-windows-portable.ps1 must ensure `justdrop-service.exe` has sibling wintun.dll,
        radio daemons, driver/regproxy/, and firmware/, include acceptance tools, fail on missing
        inputs, and keep `dist/stage` + Go user installer 100% free of acceptance tools.
        """
        self.assertTrue(
            STAGE_PORTABLE_PS1.is_file(),
            f"Missing required portable staging script: {STAGE_PORTABLE_PS1}",
        )

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            dirs = self._populate_dummy_build_inputs(base)

            res = subprocess.run(
                [
                    self.pwsh,
                    "-NoProfile",
                    "-File",
                    str(STAGE_PORTABLE_PS1),
                    "-StageDir",
                    str(dirs["stage_root"]),
                    "-RepoRoot",
                    str(REPO_ROOT),
                    "-DestinationDir",
                    str(dirs["portable_stage"]),
                ],
                cwd=str(base),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"stage-windows-portable.ps1 failed:\n{res.stdout}\n{res.stderr}",
            )

            portable = dirs["portable_stage"]
            svc_locations = list(portable.rglob("justdrop-service.exe"))
            self.assertGreaterEqual(
                len(svc_locations),
                1,
                "portable-stage must contain justdrop-service.exe",
            )
            # Every staged justdrop-service.exe in portable-stage MUST satisfy watchdog.rs
            # `current_exe().parent()` sibling discovery (no orphaned bin/justdrop-service.exe!).
            for svc_exe in svc_locations:
                svc_parent = svc_exe.parent
                for sib in (
                    "justdrop.exe",
                    "justdrop-restore-wifi.exe",
                    "justdrop-radio-usb.exe",
                    "justdrop-radio-pcie.exe",
                    "wintun.dll",
                    "driver/regproxy/justdrop_regproxy.dll",
                    "driver/regproxy/regproxy.cat",
                    "driver/regproxy/regproxy.inf",
                    "driver/regproxy/scripts/install-regproxy.ps1",
                    "driver/regproxy/scripts/restore-oem-wifi.ps1",
                    "firmware/rtw89/rtw8852c_fw-1.bin",
                    "firmware/rtlwifi/rtl8821aefw_29.bin",
                ):
                    sib_path = svc_parent / sib
                    self.assertTrue(
                        sib_path.is_file(),
                        f"justdrop-service.exe at {svc_exe} is missing required sibling {sib} in {svc_parent}",
                    )
                    self.assertGreater(sib_path.stat().st_size, 0)

            for acc_rel in (
                "scripts/hw-acceptance.ps1",
                "scripts/compare-hw-reports.py",
                "docs/HW_ACCEPTANCE.md",
                "app/JustDrop.App.exe",
            ):
                p = portable / acc_rel
                self.assertTrue(p.is_file(), f"Missing {acc_rel} in portable-stage")
                self.assertGreater(p.stat().st_size, 0)

            readmes = list(portable.glob("README*.txt")) + list(portable.glob("README*.md"))
            self.assertGreaterEqual(len(readmes), 1, "portable-stage must include a README guide")

            # Verify `dist/stage` was NOT polluted with any acceptance tools
            forbidden_in_user_stage = {
                "hw-acceptance.ps1",
                "compare-hw-reports.py",
                "hw_acceptance.md",
                "readme-hw-acceptance.txt",
                "readme-portable.txt",
            }
            leaked = [
                str(p.relative_to(dirs["stage_root"]))
                for p in dirs["stage_root"].rglob("*")
                if p.is_file() and p.name.lower() in forbidden_in_user_stage
            ]
            self.assertEqual(
                leaked,
                [],
                f"Acceptance tools leaked into user installer stage dist/stage: {leaked}",
            )

            # Negative test 1: missing wintun.dll in dist/stage must block portable staging
            (dirs["bin_stage"] / "wintun.dll").unlink()
            bad_res = subprocess.run(
                [
                    self.pwsh,
                    "-NoProfile",
                    "-File",
                    str(STAGE_PORTABLE_PS1),
                    "-StageDir",
                    str(dirs["stage_root"]),
                    "-RepoRoot",
                    str(REPO_ROOT),
                    "-DestinationDir",
                    str(base / "dist" / "bad-portable-stage"),
                ],
                cwd=str(base),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(
                bad_res.returncode,
                0,
                "stage-windows-portable.ps1 must fail when wintun.dll is missing from stage",
            )

            # Negative test 2: polluted dist/stage containing acceptance scripts must be rejected
            (dirs["bin_stage"] / "wintun.dll").write_bytes(b"MZ_FAKE_WINTUN_DLL")
            polluted_file = dirs["stage_root"] / "scripts" / "hw-acceptance.ps1"
            polluted_file.parent.mkdir(parents=True, exist_ok=True)
            polluted_file.write_text("# leaked acceptance script\n", encoding="utf-8")
            polluted_res = subprocess.run(
                [
                    self.pwsh,
                    "-NoProfile",
                    "-File",
                    str(STAGE_PORTABLE_PS1),
                    "-StageDir",
                    str(dirs["stage_root"]),
                    "-RepoRoot",
                    str(REPO_ROOT),
                    "-DestinationDir",
                    str(base / "dist" / "polluted-portable-stage"),
                ],
                cwd=str(base),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(
                polluted_res.returncode,
                0,
                "stage-windows-portable.ps1 must fail if dist/stage was polluted with acceptance artifacts",
            )
            shutil.rmtree(polluted_file.parent)
            go_bin = shutil.which("go")
            if go_bin:
                go_check = textwrap.dedent(
                    f"""\
                    package installer
                    import (
                        "archive/tar"
                        "bytes"
                        "io"
                        "strings"
                        "testing"
                        "github.com/klauspost/compress/zstd"
                    )
                    func TestTempVerifyNoAcceptanceToolsInUserInstaller(t *testing.T) {{
                        payload, _, err := PackStagePayload({json.dumps(str(dirs['stage_root']))}, {json.dumps(str(REPO_ROOT))}, Metadata{{Version: "0.1.0-test", Arch: "amd64"}})
                        if err != nil {{ t.Fatalf("PackStagePayload failed: %v", err) }}
                        zr, err := zstd.NewReader(bytes.NewReader(payload))
                        if err != nil {{ t.Fatalf("zstd reader: %v", err) }}
                        defer zr.Close()
                        tr := tar.NewReader(zr)
                        for {{
                            hdr, err := tr.Next()
                            if err == io.EOF {{ break }}
                            if err != nil {{ t.Fatalf("tar next: %v", err) }}
                            lower := strings.ToLower(hdr.Name)
                            for _, bad := range []string{{"hw-acceptance", "compare-hw-reports", "hw_acceptance"}} {{
                                if strings.Contains(lower, bad) {{
                                    t.Fatalf("Forbidden acceptance file packed into user installer: %s", hdr.Name)
                                }}
                            }}
                        }}
                    }}
                    """
                )
                # Copy installer/setup into temp dir so we never touch repo `installer/`!
                tmp_go_mod = base / "go-installer-verify"
                shutil.copytree(REPO_ROOT / "installer" / "setup", tmp_go_mod)
                (tmp_go_mod / "internal" / "installer" / "isolation_verify_test.go").write_text(
                    go_check, encoding="utf-8"
                )
                go_res = subprocess.run(
                    [go_bin, "test", "./internal/installer", "-run", "TestTempVerifyNoAcceptanceToolsInUserInstaller"],
                    cwd=str(tmp_go_mod),
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(
                    go_res.returncode,
                    0,
                    f"Go PackStagePayload isolation check failed:\n{go_res.stdout}\n{go_res.stderr}",
                )


# ============================================================================
# Group C: `scripts/compare-hw-reports.py` Regression & Evidence Loss Detection
# ============================================================================


def make_clean_v1_report(legacy: bool = False) -> Dict[str, Any]:
    """Construct a clean schema_version=1 acceptance report (new full schema or legacy alpha.20)."""
    telemetry = {
        "present": True,
        "scope": "run_window",
        "samples": 6,
        "lines_scanned": 200,
        "window_valid": True,
        "invalid_reason": "",
        "delta_rpq_tx_done": 12000,
        "delta_rpq_tx_fail": 5,
        "rpq_tx_fail_rate_pct": 0.0416,
        "delta_tx_wp_stale_reclaimed": 1,
        "error_lines": 0,
    }
    if legacy:
        del telemetry["window_valid"]
        del telemetry["invalid_reason"]

    report: Dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": "2026-12-13T10:00:00Z",
        "overall_verdict": "PASS",
        "fatal_error": None,
        "counts": {"pass": 7, "fail": 0, "skip": 0}
        if legacy
        else {"pass": 7, "partial": 0, "fail": 0, "skip": 0},
        "radio_mode": "pcie",
        "environment": {
            "os_build": "26100",
            "os_display_version": "24H2",
            "adapter_chipset": "RTL8852CE",
            "oem_driver_version": "6001.16.119.0",
            "cli_version": "justdrop 0.1.0-alpha.20",
            "service_version": "justdrop-service 0.1.0-alpha.20",
            "app_version": "0.1.0-alpha.20",
            "git_commit": "abc1234",
        },
        "stages": {
            "env": {"verdict": "PASS", "reason": "ready", "metrics": {"diag_verdict": "ready"}},
            "loopback": {
                "verdict": "PASS",
                "reason": "ok",
                "metrics": {
                    "overall_avg_mb_s": 140.0,
                    "sizes": [{"size_label": "4M", "p50_mb_s": 142.0, "avg_mb_s": 140.0}],
                },
            },
            "live": {
                "verdict": "PASS",
                "reason": "ok",
                "metrics": {
                    "total_failed": 0,
                    "peak_effective_mb_s": 31.0,
                    "sizes": [
                        {"size_label": "10M", "effective_mb_s": 28.5, "avg_mb_s": 27.0},
                        {"size_label": "100M", "effective_mb_s": 31.0, "avg_mb_s": 30.2},
                    ],
                    "telemetry": copy.deepcopy(telemetry),
                },
            },
            "soak": {
                "verdict": "PASS",
                "reason": "50/50 ok",
                "metrics": {
                    "repeat": 50,
                    "succeeded": 50,
                    "failed": 0,
                    "success_rate_pct": 100.0,
                    "effective_p50_mb_s": 28.0,
                    "effective_p95_mb_s": 31.5,
                    "telemetry": copy.deepcopy(telemetry),
                },
            },
            "memory": {
                "verdict": "PASS",
                "reason": "ok",
                "metrics": {
                    "budget_mb": 35.0,
                    "combined_private_ws_avg_mb": 26.0,
                    "combined_private_ws_p95_mb": 27.0,
                    "combined_private_ws_max_mb": 27.5,
                },
            },
            "sleep": {
                "verdict": "PASS",
                "reason": "ok",
                "metrics": {
                    "os_sleep_event_observed": True,
                    "power_event_logged": True,
                    "service_running_after": True,
                    "crash_marker_present_after": False,
                    "regproxy_bound_after": False,
                    "wifi_adapter_up_after": True,
                },
            },
            "cleanup": {
                "verdict": "PASS",
                "reason": "ok",
                "metrics": {
                    "regproxy_bound_remaining": 0,
                    "crash_marker_remaining": False,
                    "firewall_rules_remaining": 0,
                    "oem_wifi_verified": True,
                },
            },
        },
        "redaction": {
            "diag_zero_pii_leaked": True,
            "summary_post_check_passed": True,
        },
    }

    if not legacy:
        report["automated_verdict"] = "PASS"
        report["direction_coverage"] = {
            "windows_to_apple": {"execution_kind": "automated", "status": "PASS"},
            "apple_to_windows": {"execution_kind": "manual", "status": "PASS"},
        }
        report["bidirectional_verified"] = True
        report["beta_gate_verdict"] = "PASS"
        report["manual_checks"] = {
            "apple_to_windows_receive": {
                "title": "Apple -> Windows receive integrity",
                "execution_kind": "manual",
                "blocking_beta": True,
                "status": "PASS",
                "evidence": "1GB + Live Photo verified",
                "updated_at_utc": "2026-12-13T10:10:00Z",
            },
            "dpi_multi_monitor": {
                "title": "100%/150% multi-monitor DPI",
                "execution_kind": "manual",
                "blocking_beta": True,
                "status": "PASS",
                "evidence": "Smooth",
                "updated_at_utc": "2026-12-13T10:10:00Z",
            },
            "multi_user_isolation": {
                "title": "Multi-user session isolation",
                "execution_kind": "manual",
                "blocking_beta": True,
                "status": "PASS",
                "evidence": "Isolated",
                "updated_at_utc": "2026-12-13T10:10:00Z",
            },
            "manual_recovery_drill": {
                "title": "Manual OEM Wi-Fi recovery drill",
                "execution_kind": "manual",
                "blocking_beta": True,
                "status": "PASS",
                "evidence": "Recovered Up",
                "updated_at_utc": "2026-12-13T10:10:00Z",
            },
            "contacts_only_identity": {
                "title": "Contacts-only Apple ID",
                "execution_kind": "manual",
                "blocking_beta": False,
                "status": "UNTESTED",
                "evidence": "",
                "updated_at_utc": None,
            },
            "tier1_usb_matrix": {
                "title": "Tier 1 USB matrix",
                "execution_kind": "manual",
                "blocking_beta": False,
                "status": "NOT_APPLICABLE",
                "evidence": "",
                "updated_at_utc": None,
            },
        }
    return report


class TestCompareHwReports(unittest.TestCase):
    def run_compare(
        self,
        base_doc: Dict[str, Any],
        cand_doc: Dict[str, Any],
        fmt: str = "json",
        extra_args: Optional[List[str]] = None,
    ) -> Tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as td:
            b_path = Path(td) / "base" / "summary.json"
            c_path = Path(td) / "cand" / "summary.json"
            b_path.parent.mkdir()
            c_path.parent.mkdir()
            b_path.write_text(json.dumps(base_doc, indent=2), encoding="utf-8")
            c_path.write_text(json.dumps(cand_doc, indent=2), encoding="utf-8")

            cmd = [
                sys.executable,
                str(COMPARE_REPORTS_PY),
                str(b_path),
                str(c_path),
                "--format",
                fmt,
                *(extra_args or []),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            return res.returncode, res.stdout, res.stderr

    def test_compare_legacy_alpha20_v1_compatibility_and_clean_pass(self) -> None:
        """Legacy alpha.20 report (without manual_checks / automated_verdict / direction_coverage)
        must compare cleanly without crashing or false regressions; manual FAIL in candidate must exit 2.
        """
        legacy_base = make_clean_v1_report(legacy=True)
        new_full_pass = make_clean_v1_report(legacy=False)

        rc, out, err = self.run_compare(legacy_base, new_full_pass, fmt="json")
        self.assertEqual(rc, 0, f"Legacy vs full PASS failed (rc={rc}):\n{out}\n{err}")
        parsed = json.loads(out)
        self.assertFalse(parsed["summary"]["regression_detected"])

        # Legacy baseline vs new candidate where automated=PASS and manual checks are honestly UNTESTED (PARTIAL)
        new_unidirectional = make_clean_v1_report(legacy=False)
        new_unidirectional["overall_verdict"] = "PARTIAL"
        new_unidirectional["beta_gate_verdict"] = "PARTIAL"
        new_unidirectional["bidirectional_verified"] = False
        new_unidirectional["direction_coverage"]["apple_to_windows"]["status"] = "UNTESTED"
        for k in (
            "apple_to_windows_receive",
            "dpi_multi_monitor",
            "multi_user_isolation",
            "manual_recovery_drill",
        ):
            new_unidirectional["manual_checks"][k]["status"] = "UNTESTED"
        rc_uni, out_uni, err_uni = self.run_compare(legacy_base, new_unidirectional, fmt="json")
        self.assertEqual(
            rc_uni,
            0,
            f"Legacy baseline without manual_checks must not falsely penalize honest UNTESTED manual checks:\n{out_uni}\n{err_uni}",
        )

        # Legacy baseline vs new candidate with a manual check FAIL -> MUST exit 2!
        new_manual_fail = copy.deepcopy(new_full_pass)
        new_manual_fail["overall_verdict"] = "FAIL"
        new_manual_fail["manual_checks"]["apple_to_windows_receive"]["status"] = "FAIL"
        rc_mf, _, _ = self.run_compare(legacy_base, new_manual_fail, fmt="json")
        self.assertEqual(rc_mf, 2)

        # Clean new full PASS vs clean new full PASS -> exit 0
        rc_clean, _, _ = self.run_compare(new_full_pass, copy.deepcopy(new_full_pass), fmt="json")
        self.assertEqual(rc_clean, 0)

    def test_compare_stage_verdict_degradations_exit_2(self) -> None:
        """PASS -> PARTIAL, PASS -> SKIP, PASS -> UNTESTED, PARTIAL -> FAIL must all exit 2."""
        base = make_clean_v1_report(legacy=False)
        for degraded_verdict in ("PARTIAL", "SKIP", "UNTESTED", "FAIL"):
            with self.subTest(degraded=degraded_verdict):
                cand = make_clean_v1_report(legacy=False)
                cand["stages"]["soak"]["verdict"] = degraded_verdict
                rc, out, _ = self.run_compare(base, cand, fmt="json")
                self.assertEqual(
                    rc,
                    2,
                    f"Expected exit 2 for PASS -> {degraded_verdict}, got rc={rc}:\n{out}",
                )

    def test_compare_pcie_telemetry_evidence_loss_exit_2(self) -> None:
        """Loss of valid PCIe run_window telemetry (present->False, scope->recent_tail, samples<2,
        zero RPQ delta) must be flagged as regression (exit 2).
        """
        base = make_clean_v1_report(legacy=False)
        mutations = [
            ("present_false", lambda t: t.update({"present": False})),
            ("recent_tail", lambda t: t.update({"scope": "recent_tail", "window_valid": False})),
            ("single_sample", lambda t: t.update({"samples": 1, "window_valid": False})),
            ("zero_rpq_delta", lambda t: t.update({"delta_rpq_tx_done": 0, "delta_rpq_tx_fail": 0})),
        ]
        for label, mut in mutations:
            with self.subTest(telemetry_loss=label):
                cand = make_clean_v1_report(legacy=False)
                mut(cand["stages"]["soak"]["metrics"]["telemetry"])
                rc, out, _ = self.run_compare(base, cand, fmt="json")
                self.assertEqual(
                    rc,
                    2,
                    f"Expected exit 2 for telemetry evidence loss ({label}), got rc={rc}:\n{out}",
                )

    def test_compare_candidate_fake_pass_missing_evidence_exit_2(self) -> None:
        """Even against a legacy baseline lacking telemetry/sleep events, a candidate claiming PASS
        without valid PCIe telemetry, without sleep events, with residual firewall rules, or failed
        redaction post-check must exit 2.
        """
        permissive_base = make_clean_v1_report(legacy=True)
        permissive_base["stages"]["soak"]["metrics"]["telemetry"] = {"present": False}

        # 1. Candidate claims PCIe soak PASS with present=False telemetry
        cand1 = make_clean_v1_report(legacy=False)
        cand1["stages"]["soak"]["metrics"]["telemetry"] = {"present": False}
        rc1, out1, _ = self.run_compare(permissive_base, cand1, fmt="json")
        self.assertEqual(rc1, 2, f"Fake soak PASS without telemetry must exit 2:\n{out1}")

        # 2. Candidate claims sleep PASS with zero OS/service power events
        cand2 = make_clean_v1_report(legacy=False)
        cand2["stages"]["sleep"]["metrics"]["os_sleep_event_observed"] = False
        cand2["stages"]["sleep"]["metrics"]["power_event_logged"] = False
        rc2, out2, _ = self.run_compare(permissive_base, cand2, fmt="json")
        self.assertEqual(rc2, 2, f"Fake sleep PASS without power event must exit 2:\n{out2}")

        # 3. Candidate cleanup has residual firewall rules
        cand3 = make_clean_v1_report(legacy=False)
        cand3["stages"]["cleanup"]["metrics"]["firewall_rules_remaining"] = 2
        rc3, out3, _ = self.run_compare(permissive_base, cand3, fmt="json")
        self.assertEqual(rc3, 2, f"Residual firewall rules in candidate must exit 2:\n{out3}")

        # 4. Candidate failed summary redaction post-check
        cand4 = make_clean_v1_report(legacy=False)
        cand4["redaction"]["summary_post_check_passed"] = False
        rc4, out4, _ = self.run_compare(permissive_base, cand4, fmt="json")
        self.assertEqual(rc4, 2, f"Failed redaction post-check in candidate must exit 2:\n{out4}")

    def test_compare_manual_and_direction_degradations_exit_2(self) -> None:
        """Regression in manual checks or Apple->Windows receive coverage (PASS -> UNTESTED/PARTIAL/FAIL)
        must exit 2.
        """
        base = make_clean_v1_report(legacy=False)
        for new_status in ("UNTESTED", "PARTIAL", "FAIL"):
            with self.subTest(manual_degrade=new_status):
                cand = make_clean_v1_report(legacy=False)
                cand["manual_checks"]["apple_to_windows_receive"]["status"] = new_status
                cand["direction_coverage"]["apple_to_windows"]["status"] = new_status
                cand["bidirectional_verified"] = False
                cand["overall_verdict"] = "FAIL" if new_status == "FAIL" else "PARTIAL"
                rc, out, _ = self.run_compare(base, cand, fmt="json")
                self.assertEqual(
                    rc,
                    2,
                    f"Manual receive degradation PASS -> {new_status} must exit 2:\n{out}",
                )

    def test_compare_numeric_threshold_regressions_exit_2(self) -> None:
        """Throughput drop >10%, memory budget breach, RPQ fail rate +>0.5pp, stale WP +>3 must exit 2."""
        base = make_clean_v1_report(legacy=False)

        # Throughput drop: 28.0 -> 21.0 MB/s (-25%)
        cand_tp = make_clean_v1_report(legacy=False)
        cand_tp["stages"]["soak"]["metrics"]["effective_p50_mb_s"] = 21.0
        self.assertEqual(self.run_compare(base, cand_tp)[0], 2)

        # Idle memory crossing 35 MB budget: 27.5 -> 36.4 MB
        cand_mem = make_clean_v1_report(legacy=False)
        cand_mem["stages"]["memory"]["metrics"]["combined_private_ws_max_mb"] = 36.4
        self.assertEqual(self.run_compare(base, cand_mem)[0], 2)

        # RPQ fail rate +0.9 pp
        cand_rpq = make_clean_v1_report(legacy=False)
        cand_rpq["stages"]["soak"]["metrics"]["telemetry"]["rpq_tx_fail_rate_pct"] = 1.2
        self.assertEqual(self.run_compare(base, cand_rpq)[0], 2)

        # Stale WP reclaimed +5
        cand_wp = make_clean_v1_report(legacy=False)
        cand_wp["stages"]["soak"]["metrics"]["telemetry"]["delta_tx_wp_stale_reclaimed"] = 6
        self.assertEqual(self.run_compare(base, cand_wp)[0], 2)

    def test_compare_output_formats_distinguish_automated_manual_untested(self) -> None:
        """text, markdown, and json formats must clearly distinguish automated, manual, and untested items."""
        base = make_clean_v1_report(legacy=False)
        cand = make_clean_v1_report(legacy=False)

        rc_j, out_j, _ = self.run_compare(base, cand, fmt="json")
        self.assertEqual(rc_j, 0)
        parsed = json.loads(out_j)
        self.assertIn("coverage_summary", parsed, "JSON output must include coverage_summary")
        cov = parsed["coverage_summary"]
        self.assertIsInstance(cov, dict)
        cov_keys_lower = {k.lower() for k in cov.keys()}
        for expected_tok in ("automated", "manual", "untested"):
            self.assertTrue(
                any(expected_tok in k for k in cov_keys_lower),
                f"coverage_summary missing '{expected_tok}' breakdown: {cov}",
            )

        rc_t, out_t, _ = self.run_compare(base, cand, fmt="text")
        self.assertEqual(rc_t, 0)
        self.assertRegex(out_t, r"(?i)windows.*apple|direction|方向")
        self.assertRegex(out_t, r"(?i)manual|人工|手工")

        rc_m, out_m, _ = self.run_compare(base, cand, fmt="markdown")
        self.assertEqual(rc_m, 0)
        self.assertRegex(out_m, r"(?i)windows.*apple|方向")
        self.assertRegex(out_m, r"(?i)manual|人工|手工")
        self.assertRegex(out_m, r"(?i)untested|未测")


# ============================================================================
# Group D: Repository, Version Sync, Binary Hygiene & CI Workflow Static Audit
# ============================================================================


class TestRepositoryAndCiCompliance(unittest.TestCase):
    def test_version_sync_and_zero_tracked_or_test_binaries(self) -> None:
        """sync-version.py --check must pass and zero .exe/.dll/.bin/.sys files may exist
        in git tracked files or scripts/tests/.
        """
        sync_res = subprocess.run(
            [sys.executable, str(SYNC_VERSION_PY), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(
            sync_res.returncode,
            0,
            f"sync-version.py --check failed:\n{sync_res.stdout}\n{sync_res.stderr}",
        )

        forbidden_exts = (".dll", ".bin", ".exe", ".sys")
        raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=str(REPO_ROOT))
        tracked = [p.decode("utf-8", errors="surrogateescape") for p in raw.split(b"\0") if p]
        bad_tracked = [p for p in tracked if p.lower().endswith(forbidden_exts)]
        self.assertEqual(bad_tracked, [], f"Forbidden tracked binary blobs: {bad_tracked}")

        tests_dir = REPO_ROOT / "scripts" / "tests"
        bad_untracked = [
            str(p.relative_to(REPO_ROOT))
            for p in tests_dir.rglob("*")
            if p.is_file() and p.name.lower().endswith(forbidden_exts)
        ]
        self.assertEqual(
            bad_untracked,
            [],
            f"Forbidden binary files left in scripts/tests/: {bad_untracked}",
        )

    def test_ci_and_release_workflow_invariants(self) -> None:
        """ci.yml and release.yml triggers must remain unchanged; packaging steps must invoke
        stage-windows-test-bundle.ps1 and stage-windows-portable.ps1 while keeping pack-installer
        isolated on dist/stage.
        """
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        rel_text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

        # Verify `on:` trigger blocks unchanged
        self.assertRegex(
            ci_text,
            r"on:\n\s+push:\n\s+branches:\n\s+-\s+main\n\s+pull_request:\n",
            "ci.yml `on:` triggers must remain strictly push(main) + pull_request",
        )
        self.assertRegex(
            rel_text,
            r'on:\n\s+push:\n\s+tags:\n\s+-\s+"v\*"\n\s+workflow_dispatch:\n',
            "release.yml `on:` triggers must remain push(tags v*) + workflow_dispatch",
        )

        # Verify packaging script invocations
        self.assertIn("stage-windows-test-bundle.ps1", ci_text)
        self.assertIn(
            "stage-windows-portable.ps1",
            rel_text,
            "release.yml must invoke stage-windows-portable.ps1 instead of zipping raw dist/stage/*",
        )
        self.assertNotRegex(
            rel_text,
            r'Compress-Archive\s+-Path\s+"dist\\stage\\\*"',
            "release.yml must NOT zip raw dist\\stage\\* directly (causes broken bin/ sibling lookup)",
        )
        self.assertIn("./cmd/pack-installer", rel_text)
        self.assertIn("SHA256SUMS.txt", rel_text)
        self.assertIn("update-manifest.json", rel_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
