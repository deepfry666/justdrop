#!/usr/bin/env python3
"""Compare two JustDrop hardware acceptance summary.json reports and detect regressions.

Python 3.9+ standard library only. Supports either summary.json file paths or report
directories containing summary.json, and remains backward-compatible with legacy
schema_version=1 reports (v0.1.0-alpha.18 / alpha.20) while enforcing v0.2 Beta
evidence integrity, direction coverage, and manual check gates.

Exit codes:
  0  No regressions detected (or --exit-zero specified)
  1  Invalid arguments, missing file, or malformed JSON/schema
  2  One or more regressions, result degradations, or missing-evidence violations detected
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


STAGE_ORDER: Tuple[str, ...] = ("env", "loopback", "live", "soak", "memory", "sleep", "cleanup")

# Canonical manual verification items aligned with scripts/hw-acceptance.ps1.
# Third element: True = always blocking Beta, False = non-blocking, None = blocking when radio_mode == "usb".
MANUAL_CHECK_SPECS: Tuple[Tuple[str, str, Optional[bool]], ...] = (
    ("apple_to_windows_receive", "Apple -> Windows 接收完整性 (大文件/多图/Live Photo/MotW)", True),
    ("dpi_multi_monitor", "多显示器 DPI 切换与托盘浮层 (100%/150%+)", True),
    ("multi_user_isolation", "多 Windows 账户会话与 Named Pipe / 接收目录隔离", True),
    ("manual_recovery_drill", "手动/中断恢复 Windows 原厂 Wi-Fi 演练", True),
    ("contacts_only_identity", "Apple ID 仅限联系人与自有设备自动接收", False),
    ("tier1_usb_matrix", "Tier 1 USB 独立网卡双向矩阵压测", None),
)

CORE_TELEMETRY_INT_KEYS: Tuple[str, ...] = (
    "delta_rpq_tx_done",
    "delta_rpq_tx_fail",
    "delta_tx_wp_stale_reclaimed",
)
CORE_TELEMETRY_FLOAT_KEYS: Tuple[str, ...] = ("rpq_tx_fail_rate_pct",)

VALID_STAGE_VERDICTS: Set[str] = {"PASS", "PARTIAL", "FAIL", "SKIP", "UNTESTED", "MISSING"}
VALID_MANUAL_STATUSES: Set[str] = {
    "PASS",
    "PARTIAL",
    "FAIL",
    "UNTESTED",
    "NOT_APPLICABLE",
    "LEGACY_UNRECORDED",
}


def resolve_summary_path(raw: str) -> Path:
    p = Path(raw)
    if p.is_dir():
        candidate = p / "summary.json"
        if not candidate.is_file():
            raise FileNotFoundError(f"Directory does not contain summary.json: {p}")
        return candidate
    if not p.is_file():
        raise FileNotFoundError(f"Report file not found: {p}")
    return p


def validate_summary_schema(data: Any, path: Path) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError(f"Invalid summary.json schema (root must be an object): {path}")

    sv = data.get("schema_version")
    if sv is not None and (isinstance(sv, bool) or not isinstance(sv, int) or sv <= 0):
        raise ValueError(f"Invalid summary.json schema ('schema_version' must be a positive integer): {path}")

    stages = data.get("stages")
    if not isinstance(stages, dict):
        raise ValueError(f"Invalid summary.json schema (missing top-level 'stages' object): {path}")

    for st_name, st_obj in stages.items():
        if not isinstance(st_obj, dict):
            raise ValueError(f"Invalid summary.json schema (stage '{st_name}' must be an object): {path}")
        verdict = st_obj.get("verdict")
        if verdict is not None and not isinstance(verdict, str):
            raise ValueError(f"Invalid summary.json schema (stage '{st_name}.verdict' must be a string): {path}")
        metrics = st_obj.get("metrics")
        if metrics is not None and not isinstance(metrics, dict):
            raise ValueError(f"Invalid summary.json schema (stage '{st_name}.metrics' must be an object): {path}")
        if isinstance(metrics, dict):
            tel = metrics.get("telemetry")
            if tel is not None and not isinstance(tel, dict):
                raise ValueError(
                    f"Invalid summary.json schema (stage '{st_name}.metrics.telemetry' must be an object): {path}"
                )
            sizes = metrics.get("sizes")
            if sizes is not None and not isinstance(sizes, list):
                raise ValueError(
                    f"Invalid summary.json schema (stage '{st_name}.metrics.sizes' must be a list): {path}"
                )

    for opt_dict_key in ("environment", "thresholds", "counts", "direction_coverage", "manual_checks", "redaction"):
        opt_val = data.get(opt_dict_key)
        if opt_val is not None and not isinstance(opt_val, dict):
            raise ValueError(f"Invalid summary.json schema ('{opt_dict_key}' must be an object): {path}")

    dc = data.get("direction_coverage")
    if isinstance(dc, dict):
        for dk, dv in dc.items():
            if dv is not None and not isinstance(dv, dict):
                raise ValueError(
                    f"Invalid summary.json schema ('direction_coverage.{dk}' must be an object): {path}"
                )

    mc = data.get("manual_checks")
    if isinstance(mc, dict):
        for mk, mv in mc.items():
            if mv is not None and not isinstance(mv, dict):
                raise ValueError(f"Invalid summary.json schema ('manual_checks.{mk}' must be an object): {path}")

    bidir = data.get("bidirectional_verified")
    if bidir is not None and not isinstance(bidir, bool):
        raise ValueError(f"Invalid summary.json schema ('bidirectional_verified' must be a boolean): {path}")

    for str_key in ("overall_verdict", "automated_verdict", "beta_gate_verdict", "radio_mode"):
        sval = data.get(str_key)
        if sval is not None and not isinstance(sval, str):
            raise ValueError(f"Invalid summary.json schema ('{str_key}' must be a string): {path}")

    return data


def load_summary(path: Path) -> Dict[str, Any]:
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Failed to parse JSON at {path}: {exc}") from exc
    return validate_summary_schema(data, path)


def validate_args(args: argparse.Namespace) -> None:
    for attr in (
        "throughput_regression_pct",
        "memory_regression_mb",
        "memory_regression_pct",
        "rpq_fail_regression_pp",
    ):
        val = getattr(args, attr, None)
        if val is None or not math.isfinite(val) or val < 0.0:
            raise ValueError(f"--{attr.replace('_', '-')} must be a non-negative finite number")
    if args.stale_wp_regression < 0:
        raise ValueError("--stale-wp-regression must be >= 0")


def as_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else None
    return None


def first_float(obj: Dict[str, Any], *keys: str) -> Optional[float]:
    for key in keys:
        val = as_float(obj.get(key))
        if val is not None:
            return val
    return None


def as_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float) and math.isfinite(val):
        return int(val)
    return None


def pct_delta(base: float, cand: float) -> Optional[float]:
    if base == 0.0:
        return None
    return ((cand - base) / base) * 100.0


def fmt_num(val: Any, unit: str = "", precision: int = 2) -> str:
    if val is None:
        return "-"
    if isinstance(val, bool):
        return str(val).lower()
    if isinstance(val, int):
        return f"{val}{unit}"
    if isinstance(val, float):
        return f"{val:.{precision}f}{unit}"
    return str(val)


def add_finding(
    findings: List[Dict[str, Any]],
    seen_keys: Set[Tuple[str, str, str]],
    severity: str,
    stage: str,
    metric: str,
    baseline: Any,
    candidate: Any,
    message: str,
    delta: Optional[str] = None,
    category: Optional[str] = None,
) -> None:
    dedup_key = (severity, stage, metric)
    if dedup_key in seen_keys:
        return
    seen_keys.add(dedup_key)
    findings.append(
        {
            "severity": severity,  # regression | warning | improvement | info
            "category": category or severity,
            "stage": stage,
            "metric": metric,
            "baseline": baseline,
            "candidate": candidate,
            "delta": delta,
            "message": message,
        }
    )


def add_metric_row(
    metric_rows: List[Dict[str, Any]],
    stage: str,
    metric: str,
    baseline: str,
    candidate: str,
    delta: str,
    status: str,
) -> None:
    metric_rows.append(
        {
            "stage": stage,
            "metric": metric,
            "baseline": baseline,
            "candidate": candidate,
            "delta": delta,
            "status": status,
        }
    )


def effective_radio_mode(data: Dict[str, Any]) -> str:
    raw_mode = str(data.get("radio_mode") or "").strip().lower()
    stages = data.get("stages") or {}
    env_m = (stages.get("env") or {}).get("metrics") or {}
    live_m = (stages.get("live") or {}).get("metrics") or {}
    env_meta = data.get("environment") or {}

    if raw_mode in ("pcie", "usb"):
        return raw_mode
    for cand in (env_m.get("effective_radio_mode"), live_m.get("radio_mode")):
        cm = str(cand or "").strip().lower()
        if cm in ("pcie", "usb"):
            return cm
    bus = str(env_meta.get("adapter_bus") or "").strip().lower()
    if bus in ("pci", "pcie"):
        return "pcie"
    if bus == "usb":
        return "usb"
    return raw_mode or "unknown"


def evaluate_telemetry_window(tel: Any) -> Dict[str, Any]:
    if not isinstance(tel, dict):
        return {
            "present": False,
            "scope": "",
            "samples": None,
            "explicit_window_valid": None,
            "missing_counters": list(CORE_TELEMETRY_INT_KEYS + CORE_TELEMETRY_FLOAT_KEYS),
            "rpq_total_delta": None,
            "window_valid": False,
            "reason": "telemetry object missing",
            "label": "missing",
        }

    present = tel.get("present") is True
    scope = str(tel.get("scope") or "").strip()
    samples = as_int(tel.get("samples"))
    if samples is None:
        samples = as_int(tel.get("telemetry_samples"))

    explicit_wv = tel.get("window_valid") if isinstance(tel.get("window_valid"), bool) else None
    explicit_invalid_reason = str(tel.get("invalid_reason") or "").strip()

    # Support flattened summary.json telemetry keys (and fallback to nested counters if present).
    counters_src = tel if any(k in tel for k in CORE_TELEMETRY_INT_KEYS + CORE_TELEMETRY_FLOAT_KEYS) else (
        tel.get("counters") if isinstance(tel.get("counters"), dict) else tel
    )

    missing_counters: List[str] = []
    for ik in CORE_TELEMETRY_INT_KEYS:
        if as_int(counters_src.get(ik)) is None:
            missing_counters.append(ik)
    for fk in CORE_TELEMETRY_FLOAT_KEYS:
        if as_float(counters_src.get(fk)) is None:
            missing_counters.append(fk)

    d_done = as_int(counters_src.get("delta_rpq_tx_done"))
    d_fail = as_int(counters_src.get("delta_rpq_tx_fail"))
    rpq_total_delta = (d_done + d_fail) if (d_done is not None and d_fail is not None) else None

    reasons: List[str] = []
    if not present:
        reasons.append("present=false")
    else:
        if explicit_wv is False:
            reasons.append(explicit_invalid_reason or "window_valid=false")
        if scope != "run_window":
            reasons.append(f"scope={scope!r} (expected 'run_window')")
        if samples is None or samples < 2:
            reasons.append(f"samples={samples} (expected >= 2)")
        if missing_counters:
            reasons.append(f"missing counters: {', '.join(missing_counters)}")
        elif rpq_total_delta is not None and rpq_total_delta <= 0:
            reasons.append(f"delta_rpq_tx_done+delta_rpq_tx_fail={rpq_total_delta} (expected > 0)")

    window_valid = len(reasons) == 0
    reason = "ok" if window_valid else "; ".join(reasons)
    label = (
        f"valid(run_window, samples={samples}, rpq_delta={rpq_total_delta})"
        if window_valid
        else f"invalid({reason})"
    )
    return {
        "present": present,
        "scope": scope,
        "samples": samples,
        "explicit_window_valid": explicit_wv,
        "missing_counters": missing_counters,
        "rpq_total_delta": rpq_total_delta,
        "window_valid": window_valid,
        "reason": reason,
        "label": label,
        "counters_src": counters_src,
    }


def normalize_report_profile(data: Dict[str, Any], all_stage_names: List[str]) -> Dict[str, Any]:
    stages = data.get("stages") or {}
    radio_mode = effective_radio_mode(data)
    has_new_manual_schema = any(
        data.get(k) is not None
        for k in ("manual_checks", "direction_coverage", "bidirectional_verified", "beta_gate_verdict")
    )
    is_legacy = (not has_new_manual_schema) and (data.get("automated_verdict") is None)

    stage_verdicts: Dict[str, str] = {}
    for st in all_stage_names:
        st_obj = stages.get(st)
        if not isinstance(st_obj, dict) or "verdict" not in st_obj or st_obj.get("verdict") is None:
            stage_verdicts[st] = "MISSING"
        else:
            stage_verdicts[st] = str(st_obj.get("verdict")).strip().upper() or "MISSING"

    non_cleanup = [v for k, v in stage_verdicts.items() if k != "cleanup"]
    if data.get("fatal_error") or any(v == "FAIL" for v in stage_verdicts.values()):
        derived_auto = "FAIL"
    elif non_cleanup and all(v in ("SKIP", "MISSING", "UNTESTED") for v in non_cleanup):
        derived_auto = "SKIP"
    elif any(v in ("PARTIAL", "SKIP", "MISSING", "UNTESTED") for v in stage_verdicts.values()):
        derived_auto = "PARTIAL"
    else:
        derived_auto = "PASS"

    raw_auto = data.get("automated_verdict")
    automated_verdict = raw_auto.strip().upper() if isinstance(raw_auto, str) and raw_auto.strip() else derived_auto

    raw_dc = data.get("direction_coverage") if isinstance(data.get("direction_coverage"), dict) else None
    raw_mc = data.get("manual_checks") if isinstance(data.get("manual_checks"), dict) else None

    manual_checks: Dict[str, Dict[str, Any]] = {}
    spec_keys = [k for k, _, _ in MANUAL_CHECK_SPECS]
    for key, default_title, spec_blocking in MANUAL_CHECK_SPECS:
        default_blocking = (radio_mode == "usb") if spec_blocking is None else bool(spec_blocking)
        entry = raw_mc.get(key) if isinstance(raw_mc, dict) else None
        if isinstance(entry, dict):
            status = str(entry.get("status") or "UNTESTED").strip().upper()
            blocking = entry["blocking_beta"] if isinstance(entry.get("blocking_beta"), bool) else default_blocking
            title = str(entry.get("title") or default_title)
            evidence = str(entry.get("evidence") or "")
            updated_at = entry.get("updated_at_utc")
        elif isinstance(raw_mc, dict):
            # manual_checks dict exists, specific item omitted
            if key == "apple_to_windows_receive" and isinstance(raw_dc, dict) and isinstance(
                raw_dc.get("apple_to_windows"), dict
            ) and raw_dc["apple_to_windows"].get("status"):
                status = str(raw_dc["apple_to_windows"]["status"]).strip().upper()
            elif key == "tier1_usb_matrix" and radio_mode == "pcie":
                status = "NOT_APPLICABLE"
            else:
                status = "UNTESTED"
            blocking = default_blocking
            title = default_title
            evidence = ""
            updated_at = None
        else:
            # Legacy report without manual_checks
            if key == "apple_to_windows_receive" and isinstance(raw_dc, dict) and isinstance(
                raw_dc.get("apple_to_windows"), dict
            ) and raw_dc["apple_to_windows"].get("status"):
                status = str(raw_dc["apple_to_windows"]["status"]).strip().upper()
            else:
                status = "LEGACY_UNRECORDED"
            blocking = default_blocking
            title = default_title
            evidence = ""
            updated_at = None

        manual_checks[key] = {
            "key": key,
            "title": title,
            "execution_kind": "manual",
            "blocking_beta": blocking,
            "status": status,
            "evidence": evidence,
            "updated_at_utc": updated_at,
        }

    if isinstance(raw_mc, dict):
        for extra_k, extra_v in raw_mc.items():
            if extra_k not in spec_keys and isinstance(extra_v, dict):
                manual_checks[extra_k] = {
                    "key": extra_k,
                    "title": str(extra_v.get("title") or extra_k),
                    "execution_kind": str(extra_v.get("execution_kind") or "manual"),
                    "blocking_beta": bool(extra_v.get("blocking_beta", False)),
                    "status": str(extra_v.get("status") or "UNTESTED").strip().upper(),
                    "evidence": str(extra_v.get("evidence") or ""),
                    "updated_at_utc": extra_v.get("updated_at_utc"),
                }

    live_v = stage_verdicts.get("live", "MISSING")
    soak_v = stage_verdicts.get("soak", "MISSING")
    if "FAIL" in (live_v, soak_v):
        derived_w2a = "FAIL"
    elif "PARTIAL" in (live_v, soak_v):
        derived_w2a = "PARTIAL"
    elif "PASS" in (live_v, soak_v):
        derived_w2a = "PASS"
    else:
        derived_w2a = "UNTESTED"

    if isinstance(raw_dc, dict) and isinstance(raw_dc.get("windows_to_apple"), dict) and raw_dc["windows_to_apple"].get(
        "status"
    ):
        w2a_status = str(raw_dc["windows_to_apple"]["status"]).strip().upper()
    else:
        w2a_status = derived_w2a

    if isinstance(raw_dc, dict) and isinstance(raw_dc.get("apple_to_windows"), dict) and raw_dc["apple_to_windows"].get(
        "status"
    ):
        a2w_status = str(raw_dc["apple_to_windows"]["status"]).strip().upper()
    else:
        a2w_status = manual_checks["apple_to_windows_receive"]["status"]

    derived_bidir = w2a_status == "PASS" and a2w_status == "PASS"
    raw_bidir = data.get("bidirectional_verified")
    bidirectional_verified = raw_bidir if isinstance(raw_bidir, bool) else derived_bidir

    any_manual_fail = any(m["status"] == "FAIL" for m in manual_checks.values()) or a2w_status == "FAIL"
    blocking_checks = [m for m in manual_checks.values() if m["blocking_beta"]]
    all_blocking_pass = all(m["status"] == "PASS" for m in blocking_checks)

    if automated_verdict == "FAIL" or w2a_status == "FAIL" or any_manual_fail:
        derived_beta_gate = "FAIL"
    elif automated_verdict == "PASS" and derived_bidir and all_blocking_pass:
        derived_beta_gate = "PASS"
    elif automated_verdict == "SKIP" and all(
        m["status"] in ("UNTESTED", "NOT_APPLICABLE", "LEGACY_UNRECORDED") for m in manual_checks.values()
    ):
        derived_beta_gate = "UNTESTED"
    else:
        derived_beta_gate = "PARTIAL"

    raw_beta = data.get("beta_gate_verdict")
    beta_gate_verdict = (
        raw_beta.strip().upper() if isinstance(raw_beta, str) and raw_beta.strip() else derived_beta_gate
    )

    overall_raw = data.get("overall_verdict")
    overall_verdict = (
        overall_raw.strip().upper() if isinstance(overall_raw, str) and overall_raw.strip() else automated_verdict
    )

    return {
        "is_legacy": is_legacy,
        "has_new_manual_schema": has_new_manual_schema,
        "radio_mode": radio_mode,
        "is_pcie": radio_mode == "pcie",
        "stage_verdicts": stage_verdicts,
        "overall_verdict": overall_verdict,
        "automated_verdict": automated_verdict,
        "derived_automated_verdict": derived_auto,
        "raw_automated_verdict": raw_auto,
        "windows_to_apple": w2a_status,
        "derived_windows_to_apple": derived_w2a,
        "apple_to_windows": a2w_status,
        "bidirectional_verified": bidirectional_verified,
        "derived_bidirectional_verified": derived_bidir,
        "raw_bidirectional_verified": raw_bidir,
        "beta_gate_verdict": beta_gate_verdict,
        "derived_beta_gate_verdict": derived_beta_gate,
        "raw_beta_gate_verdict": raw_beta,
        "manual_checks": manual_checks,
    }


def stage_verdict_rank(verdict: str) -> int:
    v = verdict.upper()
    if v == "PASS":
        return 3
    if v == "PARTIAL":
        return 2
    if v in ("SKIP", "UNTESTED", "MISSING"):
        return 1
    if v == "FAIL":
        return 0
    return 1


def classify_stage_transition(bv: str, cv: str) -> str:
    if bv == cv:
        return "same"
    if bv == "FAIL" and cv in ("SKIP", "UNTESTED", "MISSING"):
        return "warning"
    br, cr = stage_verdict_rank(bv), stage_verdict_rank(cv)
    if cr < br:
        return "regression"
    if cr > br:
        return "improvement"
    return "changed"


def classify_manual_or_direction_transition(
    bv: str,
    cv: str,
    blocking_beta: bool = True,
    radio_changed_usb_to_pcie: bool = False,
) -> str:
    if bv == cv:
        if cv == "FAIL":
            return "regression"
        return "same"

    if cv == "FAIL":
        return "regression"

    if bv == "LEGACY_UNRECORDED":
        if cv == "PASS":
            return "improvement"
        if cv == "PARTIAL":
            return "partial_added"
        return "legacy_unrecorded"

    if bv == "PASS":
        if cv in ("PARTIAL", "UNTESTED", "LEGACY_UNRECORDED", "MISSING", "SKIP"):
            return "regression"
        if cv == "NOT_APPLICABLE":
            if not blocking_beta and radio_changed_usb_to_pcie:
                return "warning"
            return "regression"

    if bv == "PARTIAL":
        if cv == "PASS":
            return "improvement"
        if cv in ("UNTESTED", "LEGACY_UNRECORDED", "MISSING", "SKIP"):
            return "regression"
        if cv == "NOT_APPLICABLE":
            return "warning" if not blocking_beta else "regression"

    if bv in ("UNTESTED", "NOT_APPLICABLE", "SKIP", "MISSING"):
        if cv in ("PASS", "PARTIAL"):
            return "improvement"
        return "changed"

    if bv == "FAIL":
        if cv in ("PASS", "PARTIAL"):
            return "improvement"
        return "warning"

    return "changed"


def compare_higher_is_better(
    findings: List[Dict[str, Any]],
    seen_keys: Set[Tuple[str, str, str]],
    metric_rows: List[Dict[str, Any]],
    stage: str,
    metric: str,
    base_val: Optional[float],
    cand_val: Optional[float],
    regression_pct: float,
    unit: str = " MB/s",
) -> None:
    if base_val is None or cand_val is None:
        return
    dp = pct_delta(base_val, cand_val)
    delta_str = f"{cand_val - base_val:+.2f}{unit}"
    if dp is not None:
        delta_str = f"{delta_str} ({dp:+.1f}%)"

    status = "unchanged"
    if dp is not None and dp < -regression_pct and (base_val - cand_val) >= 0.5:
        status = "regression"
        add_finding(
            findings,
            seen_keys,
            "regression",
            stage,
            metric,
            base_val,
            cand_val,
            f"{stage}.{metric} dropped by {abs(dp):.1f}% ({base_val:.2f} -> {cand_val:.2f}{unit}, threshold -{regression_pct:.1f}%)",
            delta_str,
        )
    elif dp is not None and dp > regression_pct and (cand_val - base_val) >= 0.5:
        status = "improvement"
        add_finding(
            findings,
            seen_keys,
            "improvement",
            stage,
            metric,
            base_val,
            cand_val,
            f"{stage}.{metric} improved by {dp:.1f}% ({base_val:.2f} -> {cand_val:.2f}{unit})",
            delta_str,
        )
    add_metric_row(metric_rows, stage, metric, fmt_num(base_val, unit), fmt_num(cand_val, unit), delta_str, status)


def index_sizes(sizes_list: Any) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    if not isinstance(sizes_list, list):
        return out
    for item in sizes_list:
        if isinstance(item, dict) and item.get("size_label"):
            out[str(item["size_label"])] = item
    return out


def compare_telemetry(
    findings: List[Dict[str, Any]],
    seen_keys: Set[Tuple[str, str, str]],
    evidence_gaps: List[str],
    metric_rows: List[Dict[str, Any]],
    stage: str,
    b_tel: Any,
    c_tel: Any,
    base_stage_active: bool,
    cand_stage_active: bool,
    cand_stage_verdict: str,
    cand_has_metrics: bool,
    cand_is_pcie: bool,
    cand_thresholds: Dict[str, Any],
    args: argparse.Namespace,
) -> None:
    b_eval = evaluate_telemetry_window(b_tel)
    c_eval = evaluate_telemetry_window(c_tel)

    require_cand_pcie_window = cand_is_pcie and (stage == "soak" or cand_has_metrics)

    # 1. Telemetry window presence & validity comparison + candidate fake-PASS check
    if cand_stage_active:
        if base_stage_active and b_eval["window_valid"] and not c_eval["window_valid"]:
            add_finding(
                findings,
                seen_keys,
                "regression",
                stage,
                "telemetry.window_valid",
                True,
                False,
                f"{stage}.telemetry lost valid run_window evidence (baseline={b_eval['label']} -> candidate={c_eval['label']})",
                category="evidence_missing",
            )
            add_metric_row(
                metric_rows, stage, "telemetry.window_valid", "true", "false", c_eval["reason"], "regression"
            )
            evidence_gaps.append(f"{stage}.telemetry: {c_eval['reason']}")
        elif base_stage_active and b_eval["present"] and not c_eval["present"]:
            add_finding(
                findings,
                seen_keys,
                "regression",
                stage,
                "telemetry.present",
                True,
                False,
                f"{stage}.telemetry disappeared in candidate (present: true -> false)",
                category="evidence_missing",
            )
            add_metric_row(metric_rows, stage, "telemetry.present", "true", "false", "lost", "regression")
            evidence_gaps.append(f"{stage}.telemetry: present=false")
        elif cand_stage_verdict == "PASS" and require_cand_pcie_window and not c_eval["window_valid"]:
            add_finding(
                findings,
                seen_keys,
                "regression",
                stage,
                "telemetry.window_valid",
                b_eval["window_valid"],
                False,
                f"Candidate '{stage}' claims PASS in PCIe mode without valid run_window telemetry ({c_eval['reason']})",
                category="evidence_missing",
            )
            add_metric_row(
                metric_rows,
                stage,
                "telemetry.window_valid",
                str(b_eval["window_valid"]).lower(),
                "false",
                c_eval["reason"],
                "regression",
            )
            evidence_gaps.append(f"{stage}.telemetry (fake PASS): {c_eval['reason']}")
        elif require_cand_pcie_window and not c_eval["window_valid"]:
            evidence_gaps.append(f"{stage}.telemetry: {c_eval['reason']}")
            if base_stage_active and not b_eval["window_valid"]:
                add_metric_row(
                    metric_rows, stage, "telemetry.window_valid", "false", "false", c_eval["reason"], "unchanged"
                )
        elif base_stage_active and not b_eval["window_valid"] and c_eval["window_valid"]:
            add_finding(
                findings,
                seen_keys,
                "improvement",
                stage,
                "telemetry.window_valid",
                False,
                True,
                f"{stage}.telemetry gained valid run_window evidence ({c_eval['label']})",
            )
            add_metric_row(
                metric_rows, stage, "telemetry.window_valid", "false", "true", "run_window verified", "improvement"
            )

    # Candidate threshold self-check when telemetry counters are present
    if cand_stage_active and c_eval["present"]:
        c_src = c_eval["counters_src"]
        c_fail_pct_only = as_float(c_src.get("rpq_tx_fail_rate_pct"))
        max_rpq_pct = as_float(cand_thresholds.get("max_rpq_tx_fail_rate_pct"))
        if max_rpq_pct is None:
            max_rpq_pct = 2.0
        if cand_stage_verdict == "PASS" and c_fail_pct_only is not None and c_fail_pct_only > max_rpq_pct:
            add_finding(
                findings,
                seen_keys,
                "regression",
                stage,
                "telemetry.rpq_tx_fail_rate_pct",
                as_float(b_eval["counters_src"].get("rpq_tx_fail_rate_pct")) if b_eval["present"] else None,
                c_fail_pct_only,
                f"Candidate '{stage}' claims PASS despite rpq_tx_fail_rate_pct={c_fail_pct_only:.2f}% > threshold {max_rpq_pct:.2f}%",
            )
        c_wp_only = as_int(c_src.get("delta_tx_wp_stale_reclaimed"))
        max_wp_delta = as_int(cand_thresholds.get("max_stale_wp_reclaimed_delta"))
        if max_wp_delta is None:
            max_wp_delta = 10
        if cand_stage_verdict == "PASS" and c_wp_only is not None and c_wp_only > max_wp_delta:
            add_finding(
                findings,
                seen_keys,
                "regression",
                stage,
                "telemetry.delta_tx_wp_stale_reclaimed",
                as_int(b_eval["counters_src"].get("delta_tx_wp_stale_reclaimed")) if b_eval["present"] else None,
                c_wp_only,
                f"Candidate '{stage}' claims PASS despite delta_tx_wp_stale_reclaimed={c_wp_only} > threshold {max_wp_delta}",
            )

    # 2. Numeric telemetry counter deltas when both reports have present telemetry
    if not (base_stage_active and cand_stage_active and b_eval["present"] and c_eval["present"]):
        return

    b_src = b_eval["counters_src"]
    c_src = c_eval["counters_src"]

    b_fail_pct = as_float(b_src.get("rpq_tx_fail_rate_pct"))
    c_fail_pct = as_float(c_src.get("rpq_tx_fail_rate_pct"))
    if b_fail_pct is not None and c_fail_pct is not None:
        diff_pp = c_fail_pct - b_fail_pct
        st = "unchanged"
        if diff_pp > args.rpq_fail_regression_pp:
            st = "regression"
            add_finding(
                findings,
                seen_keys,
                "regression",
                stage,
                "telemetry.rpq_tx_fail_rate_pct",
                b_fail_pct,
                c_fail_pct,
                f"{stage}.telemetry.rpq_tx_fail_rate_pct increased by {diff_pp:+.2f} pp ({b_fail_pct:.2f}% -> {c_fail_pct:.2f}%, threshold +{args.rpq_fail_regression_pp:.2f} pp)",
                f"{diff_pp:+.2f} pp",
            )
        elif diff_pp < -args.rpq_fail_regression_pp:
            st = "improvement"
        add_metric_row(
            metric_rows, stage, "rpq_tx_fail_rate_pct", f"{b_fail_pct:.2f}%", f"{c_fail_pct:.2f}%", f"{diff_pp:+.2f} pp", st
        )

    b_wp = as_int(b_src.get("delta_tx_wp_stale_reclaimed"))
    c_wp = as_int(c_src.get("delta_tx_wp_stale_reclaimed"))
    if b_wp is not None and c_wp is not None:
        diff_wp = c_wp - b_wp
        st = "unchanged"
        if diff_wp > args.stale_wp_regression:
            st = "regression"
            add_finding(
                findings,
                seen_keys,
                "regression",
                stage,
                "telemetry.delta_tx_wp_stale_reclaimed",
                b_wp,
                c_wp,
                f"{stage}.telemetry.delta_tx_wp_stale_reclaimed increased by +{diff_wp} ({b_wp} -> {c_wp}, threshold +{args.stale_wp_regression})",
                f"{diff_wp:+d}",
            )
        elif diff_wp < -args.stale_wp_regression:
            st = "improvement"
        add_metric_row(metric_rows, stage, "delta_tx_wp_stale_reclaimed", str(b_wp), str(c_wp), f"{diff_wp:+d}", st)

    if isinstance(b_tel, dict) and isinstance(c_tel, dict):
        b_err, c_err = as_int(b_tel.get("error_lines")), as_int(c_tel.get("error_lines"))
        if b_err is not None and c_err is not None and c_err > b_err:
            add_finding(
                findings,
                seen_keys,
                "warning",
                stage,
                "telemetry.error_lines",
                b_err,
                c_err,
                f"{stage}.telemetry.error_lines increased: {b_err} -> {c_err}",
                f"{c_err - b_err:+d}",
            )


def compare_reports(
    base_data: Dict[str, Any],
    cand_data: Dict[str, Any],
    base_path: Path,
    cand_path: Path,
    args: argparse.Namespace,
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, str]] = set()
    evidence_gaps: List[str] = []
    env_diffs: List[Dict[str, Any]] = []
    stage_diffs: List[Dict[str, Any]] = []
    direction_diffs: List[Dict[str, Any]] = []
    manual_check_diffs: List[Dict[str, Any]] = []
    metric_rows: List[Dict[str, Any]] = []

    base_schema = base_data.get("schema_version")
    cand_schema = cand_data.get("schema_version")
    if base_schema != 1 or cand_schema != 1:
        add_finding(
            findings,
            seen_keys,
            "warning",
            "meta",
            "schema_version",
            base_schema,
            cand_schema,
            f"Unexpected schema_version (baseline={base_schema}, candidate={cand_schema}); expected 1",
        )

    base_stages = base_data.get("stages") or {}
    cand_stages = cand_data.get("stages") or {}
    all_stage_names = list(STAGE_ORDER)
    for extra in list(base_stages.keys()) + list(cand_stages.keys()):
        if extra not in all_stage_names:
            all_stage_names.append(extra)

    base_prof = normalize_report_profile(base_data, all_stage_names)
    cand_prof = normalize_report_profile(cand_data, all_stage_names)

    # 1. Environment metadata diff
    base_env = base_data.get("environment") or {}
    cand_env = cand_data.get("environment") or {}
    for k in (
        "os_build",
        "os_display_version",
        "adapter_chipset",
        "oem_driver_version",
        "cli_version",
        "service_version",
        "app_version",
        "git_commit",
    ):
        bv, cv = base_env.get(k), cand_env.get(k)
        if bv != cv and (bv not in (None, "") or cv not in (None, "")):
            env_diffs.append(
                {
                    "field": k,
                    "baseline": "-" if bv in (None, "") else bv,
                    "candidate": "-" if cv in (None, "") else cv,
                }
            )
    if base_prof["radio_mode"] != cand_prof["radio_mode"]:
        env_diffs.append(
            {
                "field": "radio_mode",
                "baseline": base_prof["radio_mode"],
                "candidate": cand_prof["radio_mode"],
            }
        )

    # 2. Automated stage verdict diff (detect FAIL, PASS -> PARTIAL/SKIP/UNTESTED/MISSING, PARTIAL -> SKIP/MISSING)
    for st in all_stage_names:
        bs, cs = base_stages.get(st) or {}, cand_stages.get(st) or {}
        bv = base_prof["stage_verdicts"][st]
        cv = cand_prof["stage_verdicts"][st]
        status = classify_stage_transition(bv, cv)
        reason_suffix = f" ({cs.get('reason', '')})" if cs.get("reason") else ""

        if status == "regression":
            if cv == "FAIL":
                msg = f"Stage '{st}' regressed: {bv} -> {cv}{reason_suffix}"
                cat = "regression"
            else:
                msg = f"Stage '{st}' result/evidence degraded: {bv} -> {cv}{reason_suffix}"
                cat = "evidence_missing"
            add_finding(findings, seen_keys, "regression", st, "verdict", bv, cv, msg, category=cat)
        elif status == "improvement":
            add_finding(
                findings, seen_keys, "improvement", st, "verdict", bv, cv, f"Stage '{st}' improved: {bv} -> {cv}"
            )
        elif status == "warning":
            add_finding(
                findings,
                seen_keys,
                "warning",
                st,
                "verdict",
                bv,
                cv,
                f"Stage '{st}' changed: {bv} -> {cv}{reason_suffix}",
            )

        if cv in ("PARTIAL", "SKIP", "UNTESTED", "MISSING"):
            why = str(cs.get("reason") or cv)
            evidence_gaps.append(f"stage.{st}: {cv} ({why})")

        stage_diffs.append(
            {
                "stage": st,
                "execution_kind": "automated",
                "baseline": bv,
                "candidate": cv,
                "status": status,
                "candidate_reason": cs.get("reason", ""),
            }
        )

    # Automated aggregate verdict comparison + candidate consistency check
    b_auto, c_auto = base_prof["automated_verdict"], cand_prof["automated_verdict"]
    auto_tr = classify_stage_transition(b_auto, c_auto)
    if auto_tr == "regression":
        add_finding(
            findings,
            seen_keys,
            "regression",
            "meta",
            "automated_verdict",
            b_auto,
            c_auto,
            f"Automated verdict degraded: {b_auto} -> {c_auto}",
        )
    if (
        isinstance(cand_prof["raw_automated_verdict"], str)
        and cand_prof["raw_automated_verdict"].strip().upper() == "PASS"
        and cand_prof["derived_automated_verdict"] != "PASS"
    ):
        add_finding(
            findings,
            seen_keys,
            "regression",
            "meta",
            "automated_verdict_integrity",
            b_auto,
            "PASS",
            f"Candidate claims automated_verdict=PASS, but stage verdicts derive {cand_prof['derived_automated_verdict']}",
            category="evidence_missing",
        )

    def stage_info(name: str) -> Tuple[bool, bool, str, Dict[str, Any], Dict[str, Any]]:
        bs, cs = base_stages.get(name) or {}, cand_stages.get(name) or {}
        bv = base_prof["stage_verdicts"].get(name, "MISSING")
        cv = cand_prof["stage_verdicts"].get(name, "MISSING")
        b_act = bv not in ("SKIP", "MISSING", "UNTESTED")
        c_act = cv not in ("SKIP", "MISSING", "UNTESTED")
        return b_act, c_act, cv, (bs.get("metrics") or {}), (cs.get("metrics") or {})

    cand_thresholds = cand_data.get("thresholds") or {}

    # 3. Loopback metrics
    lb_b_act, lb_c_act, _, lb_b, lb_c = stage_info("loopback")
    if lb_b_act and lb_c_act:
        compare_higher_is_better(
            findings,
            seen_keys,
            metric_rows,
            "loopback",
            "overall_avg_mb_s",
            as_float(lb_b.get("overall_avg_mb_s")),
            as_float(lb_c.get("overall_avg_mb_s")),
            args.throughput_regression_pct,
        )
        b_sizes, c_sizes = index_sizes(lb_b.get("sizes")), index_sizes(lb_c.get("sizes"))
        for lbl, bs in b_sizes.items():
            if lbl in c_sizes:
                cs = c_sizes[lbl]
                compare_higher_is_better(
                    findings,
                    seen_keys,
                    metric_rows,
                    "loopback",
                    f"{lbl}.p50_mb_s",
                    first_float(bs, "p50_mb_s", "avg_mb_s"),
                    first_float(cs, "p50_mb_s", "avg_mb_s"),
                    args.throughput_regression_pct,
                )

    # 4. Live throughput matrix & telemetry metrics
    lv_b_act, lv_c_act, lv_cv, lv_b, lv_c = stage_info("live")
    if lv_b_act and lv_c_act:
        b_fail, c_fail = as_int(lv_b.get("total_failed")), as_int(lv_c.get("total_failed"))
        if b_fail is not None and c_fail is not None:
            add_metric_row(
                metric_rows,
                "live",
                "total_failed",
                str(b_fail),
                str(c_fail),
                f"{c_fail - b_fail:+d}",
                "regression" if c_fail > b_fail else "unchanged",
            )
            if c_fail > b_fail:
                add_finding(
                    findings,
                    seen_keys,
                    "regression",
                    "live",
                    "total_failed",
                    b_fail,
                    c_fail,
                    f"live.total_failed increased: {b_fail} -> {c_fail}",
                )

        compare_higher_is_better(
            findings,
            seen_keys,
            metric_rows,
            "live",
            "peak_effective_mb_s",
            as_float(lv_b.get("peak_effective_mb_s")),
            as_float(lv_c.get("peak_effective_mb_s")),
            args.throughput_regression_pct,
        )
        b_sizes, c_sizes = index_sizes(lv_b.get("sizes")), index_sizes(lv_c.get("sizes"))
        for lbl, bs in b_sizes.items():
            if lbl in c_sizes:
                cs = c_sizes[lbl]
                compare_higher_is_better(
                    findings,
                    seen_keys,
                    metric_rows,
                    "live",
                    f"{lbl}.effective_mb_s",
                    first_float(bs, "effective_mb_s", "avg_mb_s"),
                    first_float(cs, "effective_mb_s", "avg_mb_s"),
                    args.throughput_regression_pct,
                )

    if lv_c_act:
        c_lv_fail = as_int(lv_c.get("total_failed"))
        if lv_cv == "PASS" and c_lv_fail is not None and c_lv_fail > 0:
            add_finding(
                findings,
                seen_keys,
                "regression",
                "live",
                "total_failed",
                as_int(lv_b.get("total_failed")) if lv_b_act else None,
                c_lv_fail,
                f"Candidate 'live' claims PASS despite total_failed={c_lv_fail}",
            )
        compare_telemetry(
            findings,
            seen_keys,
            evidence_gaps,
            metric_rows,
            "live",
            lv_b.get("telemetry"),
            lv_c.get("telemetry"),
            lv_b_act,
            lv_c_act,
            lv_cv,
            len(lv_c) > 0,
            cand_prof["is_pcie"],
            cand_thresholds,
            args,
        )

    # 5. Soak stability & telemetry metrics
    sk_b_act, sk_c_act, sk_cv, sk_b, sk_c = stage_info("soak")
    if sk_b_act and sk_c_act:
        b_sr, c_sr = as_float(sk_b.get("success_rate_pct")), as_float(sk_c.get("success_rate_pct"))
        if b_sr is not None and c_sr is not None:
            st = "unchanged"
            if c_sr < b_sr:
                st = "regression"
                add_finding(
                    findings,
                    seen_keys,
                    "regression",
                    "soak",
                    "success_rate_pct",
                    b_sr,
                    c_sr,
                    f"soak.success_rate_pct dropped: {b_sr:.2f}% -> {c_sr:.2f}% ({sk_c.get('succeeded')}/{sk_c.get('repeat')})",
                    f"{c_sr - b_sr:+.2f}%",
                )
            elif c_sr > b_sr:
                st = "improvement"
                add_finding(
                    findings,
                    seen_keys,
                    "improvement",
                    "soak",
                    "success_rate_pct",
                    b_sr,
                    c_sr,
                    f"soak.success_rate_pct improved: {b_sr:.2f}% -> {c_sr:.2f}%",
                    f"{c_sr - b_sr:+.2f}%",
                )
            add_metric_row(
                metric_rows, "soak", "success_rate_pct", f"{b_sr:.2f}%", f"{c_sr:.2f}%", f"{c_sr - b_sr:+.2f} pp", st
            )

        compare_higher_is_better(
            findings,
            seen_keys,
            metric_rows,
            "soak",
            "effective_p50_mb_s",
            first_float(sk_b, "effective_p50_mb_s", "p50_mb_s"),
            first_float(sk_c, "effective_p50_mb_s", "p50_mb_s"),
            args.throughput_regression_pct,
        )
        compare_higher_is_better(
            findings,
            seen_keys,
            metric_rows,
            "soak",
            "effective_p95_mb_s",
            first_float(sk_b, "effective_p95_mb_s", "p95_mb_s"),
            first_float(sk_c, "effective_p95_mb_s", "p95_mb_s"),
            args.throughput_regression_pct,
        )

    if sk_c_act:
        req_soak = as_int(cand_thresholds.get("soak_count"))
        act_rep = as_int(sk_c.get("repeat"))
        if sk_cv == "PASS" and req_soak is not None and act_rep is not None and act_rep < req_soak:
            add_finding(
                findings,
                seen_keys,
                "regression",
                "soak",
                "repeat",
                as_int(sk_b.get("repeat")),
                act_rep,
                f"Candidate 'soak' claims PASS with repeat={act_rep} < required soak_count={req_soak}",
                category="evidence_missing",
            )
            evidence_gaps.append(f"soak.repeat: {act_rep} < {req_soak}")

        compare_telemetry(
            findings,
            seen_keys,
            evidence_gaps,
            metric_rows,
            "soak",
            sk_b.get("telemetry"),
            sk_c.get("telemetry"),
            sk_b_act,
            sk_c_act,
            sk_cv,
            len(sk_c) > 0,
            cand_prof["is_pcie"],
            cand_thresholds,
            args,
        )

    # 6. Idle memory metrics
    mm_b_act, mm_c_act, _, mm_b, mm_c = stage_info("memory")
    if mm_b_act and mm_c_act:
        cand_budget, base_budget = as_float(mm_c.get("budget_mb")), as_float(mm_b.get("budget_mb"))
        budget = (
            cand_budget
            if (cand_budget is not None and cand_budget > 0)
            else (base_budget if (base_budget is not None and base_budget > 0) else 35.0)
        )
        for mkey in ("combined_private_ws_max_mb", "combined_private_ws_p95_mb", "combined_private_ws_avg_mb"):
            bv, cv = as_float(mm_b.get(mkey)), as_float(mm_c.get(mkey))
            if bv is None or cv is None:
                continue
            diff = cv - bv
            dp = pct_delta(bv, cv)
            delta_str = f"{diff:+.2f} MB" + (f" ({dp:+.1f}%)" if dp is not None else "")
            st = "unchanged"
            crossed_budget = (mkey == "combined_private_ws_max_mb") and (bv <= budget < cv)
            pct_regressed = dp is not None and dp > args.memory_regression_pct and diff >= 1.0
            abs_regressed = diff > args.memory_regression_mb
            if mkey in ("combined_private_ws_max_mb", "combined_private_ws_p95_mb") and (
                crossed_budget or abs_regressed or pct_regressed
            ):
                st = "regression"
                why = f"exceeded {budget:.1f} MB budget ({bv:.2f} -> {cv:.2f} MB)" if crossed_budget else f"increased {delta_str}"
                add_finding(
                    findings,
                    seen_keys,
                    "regression",
                    "memory",
                    mkey,
                    bv,
                    cv,
                    f"memory.{mkey} regressed: {why}",
                    delta_str,
                )
            elif diff < -args.memory_regression_mb:
                st = "improvement"
                add_finding(
                    findings,
                    seen_keys,
                    "improvement",
                    "memory",
                    mkey,
                    bv,
                    cv,
                    f"memory.{mkey} improved: {delta_str}",
                    delta_str,
                )
            add_metric_row(metric_rows, "memory", mkey, f"{bv:.2f} MB", f"{cv:.2f} MB", delta_str, st)
    elif mm_c_act:
        cand_budget = as_float(mm_c.get("budget_mb"))
        budget = cand_budget if (cand_budget is not None and cand_budget > 0) else 35.0
        cv_max = as_float(mm_c.get("combined_private_ws_max_mb"))
        if cand_prof["stage_verdicts"].get("memory") == "PASS" and cv_max is not None and cv_max > budget:
            add_finding(
                findings,
                seen_keys,
                "regression",
                "memory",
                "combined_private_ws_max_mb",
                None,
                cv_max,
                f"Candidate 'memory' claims PASS despite combined_private_ws_max_mb={cv_max:.2f} MB > budget {budget:.1f} MB",
            )

    # 7. Sleep & Cleanup boolean safety and evidence integrity gates
    sl_b_act, sl_c_act, sl_cv, sl_b, sl_c = stage_info("sleep")
    if sl_c_act:
        for bkey, bad_when in (
            ("service_running_after", False),
            ("wifi_adapter_up_after", False),
            ("regproxy_bound_after", True),
            ("crash_marker_present_after", True),
        ):
            bv, cv = sl_b.get(bkey), sl_c.get(bkey)
            if sl_b_act and isinstance(bv, bool) and isinstance(cv, bool) and bv != cv and cv is bad_when:
                add_finding(
                    findings,
                    seen_keys,
                    "regression",
                    "sleep",
                    bkey,
                    bv,
                    cv,
                    f"sleep.{bkey} regressed: {bv} -> {cv}",
                )
            elif sl_cv == "PASS" and cv is bad_when:
                add_finding(
                    findings,
                    seen_keys,
                    "regression",
                    "sleep",
                    bkey,
                    bv,
                    cv,
                    f"Candidate 'sleep' claims PASS despite sleep.{bkey}={cv}",
                )

        b_has_sleep_ev = (sl_b.get("os_sleep_event_observed") is True) or (sl_b.get("power_event_logged") is True)
        c_has_sleep_ev = (sl_c.get("os_sleep_event_observed") is True) or (sl_c.get("power_event_logged") is True)
        if sl_b_act and b_has_sleep_ev and not c_has_sleep_ev:
            add_finding(
                findings,
                seen_keys,
                "regression",
                "sleep",
                "sleep_power_evidence",
                True,
                False,
                "sleep stage lost power transition evidence (os_sleep_event_observed and power_event_logged are both false/missing)",
                category="evidence_missing",
            )
            evidence_gaps.append("sleep: missing OS power event and service power log evidence")
        elif sl_cv == "PASS" and not c_has_sleep_ev:
            add_finding(
                findings,
                seen_keys,
                "regression",
                "sleep",
                "sleep_power_evidence",
                b_has_sleep_ev if sl_b_act else None,
                False,
                "Candidate 'sleep' claims PASS without OS power event (os_sleep_event_observed) or service power event log (power_event_logged)",
                category="evidence_missing",
            )
            evidence_gaps.append("sleep (fake PASS): no OS sleep event or service power log")
        elif not c_has_sleep_ev:
            evidence_gaps.append("sleep: no OS sleep event or service power log observed")

    cl_b_act, cl_c_act, _, cl_b, cl_c = stage_info("cleanup")
    if cl_c_act:
        if cl_c.get("oem_wifi_verified") is False:
            msg = (
                "cleanup.oem_wifi_verified regressed: True -> False"
                if (cl_b_act and cl_b.get("oem_wifi_verified") is True)
                else "Candidate cleanup.oem_wifi_verified is False (OEM Wi-Fi not cleanly restored)"
            )
            add_finding(
                findings,
                seen_keys,
                "regression",
                "cleanup",
                "oem_wifi_verified",
                cl_b.get("oem_wifi_verified") if cl_b_act else None,
                False,
                msg,
            )
        if cl_c.get("crash_marker_remaining") is True:
            msg = (
                "cleanup.crash_marker_remaining regressed: False -> True"
                if (cl_b_act and cl_b.get("crash_marker_remaining") is False)
                else "Candidate cleanup.crash_marker_remaining is True"
            )
            add_finding(
                findings,
                seen_keys,
                "regression",
                "cleanup",
                "crash_marker_remaining",
                cl_b.get("crash_marker_remaining") if cl_b_act else None,
                True,
                msg,
            )
        b_reg, c_reg = as_int(cl_b.get("regproxy_bound_remaining")), as_int(cl_c.get("regproxy_bound_remaining"))
        if c_reg is not None and c_reg > 0:
            add_finding(
                findings,
                seen_keys,
                "regression",
                "cleanup",
                "regproxy_bound_remaining",
                b_reg if cl_b_act else None,
                c_reg,
                f"Candidate cleanup left RegProxy bound (regproxy_bound_remaining={c_reg})",
            )
        b_fw, c_fw = as_int(cl_b.get("firewall_rules_remaining")), as_int(cl_c.get("firewall_rules_remaining"))
        if c_fw is not None and c_fw > 0:
            add_finding(
                findings,
                seen_keys,
                "regression",
                "cleanup",
                "firewall_rules_remaining",
                b_fw if cl_b_act else None,
                c_fw,
                f"Candidate cleanup left residual JustDrop AWDL firewall rules (firewall_rules_remaining={c_fw})",
            )

    # 8. Redaction / PII zero-leak self-check
    cand_redaction = cand_data.get("redaction") or {}
    base_redaction = base_data.get("redaction") or {}
    cand_env_metrics = (cand_stages.get("env") or {}).get("metrics") or {}
    if cand_redaction.get("summary_post_check_passed") is False:
        add_finding(
            findings,
            seen_keys,
            "regression",
            "redaction",
            "summary_post_check_passed",
            base_redaction.get("summary_post_check_passed"),
            False,
            "Candidate redaction.summary_post_check_passed is False (potential PII leak in report artifacts)",
        )
    if cand_redaction.get("diag_zero_pii_leaked") is False or cand_env_metrics.get("zero_pii_leaked") is False:
        add_finding(
            findings,
            seen_keys,
            "regression",
            "redaction",
            "diag_zero_pii_leaked",
            base_redaction.get("diag_zero_pii_leaked"),
            False,
            "Candidate diag_zero_pii_leaked is False (potential PII leak in diagnostic bundle)",
        )

    # 9. Direction coverage, bidirectional verification & Beta manual checks comparison
    radio_usb_to_pcie = base_prof["radio_mode"] == "usb" and cand_prof["radio_mode"] == "pcie"

    for dir_key, exec_kind, label in (
        ("windows_to_apple", "automated", "Windows -> Apple (automated send)"),
        ("apple_to_windows", "manual", "Apple -> Windows (manual receive)"),
    ):
        bv = base_prof[dir_key]
        cv = cand_prof[dir_key]
        d_status = classify_manual_or_direction_transition(bv, cv, blocking_beta=True)
        direction_diffs.append(
            {
                "direction": dir_key,
                "label": label,
                "execution_kind": exec_kind,
                "baseline": bv,
                "candidate": cv,
                "status": d_status,
            }
        )
        if d_status == "regression":
            add_finding(
                findings,
                seen_keys,
                "regression",
                "direction_coverage",
                dir_key,
                bv,
                cv,
                f"Direction coverage '{dir_key}' [{exec_kind}] regressed/degraded: {bv} -> {cv}",
                category="evidence_missing" if cv != "FAIL" else "regression",
            )
        elif d_status == "improvement":
            add_finding(
                findings,
                seen_keys,
                "improvement",
                "direction_coverage",
                dir_key,
                bv,
                cv,
                f"Direction coverage '{dir_key}' [{exec_kind}] verified: {bv} -> {cv}",
            )
        if cv in ("UNTESTED", "PARTIAL", "LEGACY_UNRECORDED"):
            evidence_gaps.append(f"direction.{dir_key} [{exec_kind}]: {cv}")

    b_bidir = base_prof["bidirectional_verified"]
    c_bidir = cand_prof["bidirectional_verified"]
    bidir_status = "same"
    if b_bidir and not c_bidir:
        bidir_status = "regression"
        add_finding(
            findings,
            seen_keys,
            "regression",
            "direction_coverage",
            "bidirectional_verified",
            True,
            False,
            "Bidirectional AirDrop verification lost: True -> False",
            category="evidence_missing",
        )
    elif not b_bidir and c_bidir:
        bidir_status = "improvement"
        add_finding(
            findings,
            seen_keys,
            "improvement",
            "direction_coverage",
            "bidirectional_verified",
            False,
            True,
            "Bidirectional AirDrop verification achieved: False -> True",
        )
    direction_diffs.append(
        {
            "direction": "bidirectional_verified",
            "label": "Bidirectional AirDrop Verified",
            "execution_kind": "combined",
            "baseline": str(b_bidir).lower(),
            "candidate": str(c_bidir).lower(),
            "status": bidir_status,
        }
    )

    if cand_prof["raw_bidirectional_verified"] is True and not cand_prof["derived_bidirectional_verified"]:
        add_finding(
            findings,
            seen_keys,
            "regression",
            "direction_coverage",
            "bidirectional_verified_integrity",
            b_bidir,
            True,
            f"Candidate claims bidirectional_verified=true, but windows_to_apple={cand_prof['windows_to_apple']} and apple_to_windows={cand_prof['apple_to_windows']}",
            category="evidence_missing",
        )

    # Manual checks comparison
    all_mc_keys: List[str] = list(base_prof["manual_checks"].keys())
    for mk in cand_prof["manual_checks"].keys():
        if mk not in all_mc_keys:
            all_mc_keys.append(mk)

    legacy_unrecorded_notes: List[str] = []
    for mk in all_mc_keys:
        bm = base_prof["manual_checks"].get(mk) or {
            "key": mk,
            "title": mk,
            "execution_kind": "manual",
            "blocking_beta": False,
            "status": "LEGACY_UNRECORDED" if base_prof["is_legacy"] else "UNTESTED",
            "evidence": "",
        }
        cm = cand_prof["manual_checks"].get(mk) or {
            "key": mk,
            "title": bm["title"],
            "execution_kind": "manual",
            "blocking_beta": bm["blocking_beta"],
            "status": "LEGACY_UNRECORDED" if cand_prof["is_legacy"] else "UNTESTED",
            "evidence": "",
        }
        bv, cv = bm["status"], cm["status"]
        blocking = bool(cm["blocking_beta"])
        m_status = classify_manual_or_direction_transition(
            bv, cv, blocking_beta=blocking, radio_changed_usb_to_pcie=(mk == "tier1_usb_matrix" and radio_usb_to_pcie)
        )
        manual_check_diffs.append(
            {
                "key": mk,
                "title": cm["title"],
                "execution_kind": "manual",
                "blocking_beta": blocking,
                "baseline": bv,
                "candidate": cv,
                "status": m_status,
                "candidate_evidence": cm.get("evidence") or "",
            }
        )

        if m_status == "regression":
            add_finding(
                findings,
                seen_keys,
                "regression",
                "manual_checks",
                mk,
                bv,
                cv,
                f"Manual check '{mk}' ({'blocking' if blocking else 'optional'}) regressed/degraded: {bv} -> {cv}",
                category="evidence_missing" if cv != "FAIL" else "regression",
            )
        elif m_status == "improvement":
            add_finding(
                findings,
                seen_keys,
                "improvement",
                "manual_checks",
                mk,
                bv,
                cv,
                f"Manual check '{mk}' verified: {bv} -> {cv}",
            )
        elif m_status == "legacy_unrecorded":
            legacy_unrecorded_notes.append(f"{mk}={cv}")

        if blocking and cv in ("UNTESTED", "PARTIAL", "LEGACY_UNRECORDED"):
            evidence_gaps.append(f"manual_checks.{mk} [blocking]: {cv}")

    if legacy_unrecorded_notes:
        add_finding(
            findings,
            seen_keys,
            "info",
            "manual_checks",
            "legacy_baseline",
            "LEGACY_UNRECORDED",
            ", ".join(legacy_unrecorded_notes),
            f"Baseline is a legacy v1 report without manual_checks ({', '.join(legacy_unrecorded_notes)})",
        )

    # Beta gate & overall verdict consistency check
    b_beta, c_beta = base_prof["beta_gate_verdict"], cand_prof["beta_gate_verdict"]
    beta_tr = classify_stage_transition(b_beta, c_beta)
    if beta_tr == "regression":
        add_finding(
            findings,
            seen_keys,
            "regression",
            "meta",
            "beta_gate_verdict",
            b_beta,
            c_beta,
            f"Beta gate verdict regressed/degraded: {b_beta} -> {c_beta}",
        )
    elif beta_tr == "improvement":
        add_finding(
            findings,
            seen_keys,
            "improvement",
            "meta",
            "beta_gate_verdict",
            b_beta,
            c_beta,
            f"Beta gate verdict improved: {b_beta} -> {c_beta}",
        )

    if (
        isinstance(cand_prof["raw_beta_gate_verdict"], str)
        and cand_prof["raw_beta_gate_verdict"].strip().upper() == "PASS"
        and cand_prof["derived_beta_gate_verdict"] != "PASS"
    ):
        add_finding(
            findings,
            seen_keys,
            "regression",
            "meta",
            "beta_gate_verdict_integrity",
            b_beta,
            "PASS",
            f"Candidate claims beta_gate_verdict=PASS, but required automated/bidirectional/manual checks derive {cand_prof['derived_beta_gate_verdict']}",
            category="evidence_missing",
        )

    if (
        cand_prof["has_new_manual_schema"]
        and cand_prof["overall_verdict"] == "PASS"
        and (cand_prof["derived_automated_verdict"] != "PASS" or cand_prof["derived_beta_gate_verdict"] != "PASS")
    ):
        add_finding(
            findings,
            seen_keys,
            "regression",
            "meta",
            "overall_verdict_integrity",
            base_prof["overall_verdict"],
            "PASS",
            "Candidate claims overall_verdict=PASS while bidirectional or Beta-blocking manual checks remain incomplete",
            category="evidence_missing",
        )
    elif (
        base_prof["is_legacy"]
        and not cand_prof["is_legacy"]
        and base_prof["overall_verdict"] == "PASS"
        and cand_prof["overall_verdict"] == "PARTIAL"
        and cand_prof["derived_automated_verdict"] == "PASS"
    ):
        add_finding(
            findings,
            seen_keys,
            "info",
            "meta",
            "overall_verdict",
            "PASS",
            "PARTIAL",
            "Legacy baseline overall_verdict=PASS covered automated unidirectional stages only; candidate automated_verdict=PASS while overall_verdict=PARTIAL pending manual checks",
        )
    elif (
        base_prof["is_legacy"]
        and cand_prof["is_legacy"]
        and classify_stage_transition(base_prof["overall_verdict"], cand_prof["overall_verdict"]) == "regression"
    ):
        add_finding(
            findings,
            seen_keys,
            "regression",
            "meta",
            "overall_verdict",
            base_prof["overall_verdict"],
            cand_prof["overall_verdict"],
            f"Overall verdict degraded: {base_prof['overall_verdict']} -> {cand_prof['overall_verdict']}",
        )

    # Build coverage_summary clearly separating Automated / Manual / Untested / Bidirectional / Evidence Gaps
    def bucket_stages(prof: Dict[str, Any]) -> Dict[str, List[str]]:
        sv = prof["stage_verdicts"]
        return {
            "pass": [k for k, v in sv.items() if v == "PASS"],
            "partial": [k for k, v in sv.items() if v == "PARTIAL"],
            "fail": [k for k, v in sv.items() if v == "FAIL"],
            "skip": [k for k, v in sv.items() if v in ("SKIP", "MISSING", "UNTESTED")],
        }

    b_stage_buckets = bucket_stages(base_prof)
    c_stage_buckets = bucket_stages(cand_prof)

    cand_mc = cand_prof["manual_checks"]
    base_mc = base_prof["manual_checks"]

    coverage_summary: Dict[str, Any] = {
        "automated": {
            "execution_kind": "automated",
            "baseline_verdict": b_auto,
            "candidate_verdict": c_auto,
            "baseline_stages": b_stage_buckets,
            "candidate_stages": c_stage_buckets,
            "windows_to_apple": {
                "execution_kind": "automated",
                "baseline": base_prof["windows_to_apple"],
                "candidate": cand_prof["windows_to_apple"],
            },
        },
        "manual": {
            "execution_kind": "manual",
            "apple_to_windows": {
                "execution_kind": "manual",
                "baseline": base_prof["apple_to_windows"],
                "candidate": cand_prof["apple_to_windows"],
            },
            "baseline_verified": [k for k, m in base_mc.items() if m["status"] == "PASS"],
            "candidate_verified": [k for k, m in cand_mc.items() if m["status"] == "PASS"],
            "candidate_partial": [k for k, m in cand_mc.items() if m["status"] == "PARTIAL"],
            "candidate_failed": [k for k, m in cand_mc.items() if m["status"] == "FAIL"],
            "candidate_not_applicable": [k for k, m in cand_mc.items() if m["status"] == "NOT_APPLICABLE"],
        },
        "untested": {
            "automated_skipped_stages": c_stage_buckets["skip"],
            "manual_untested_checks": [
                k for k, m in cand_mc.items() if m["status"] in ("UNTESTED", "LEGACY_UNRECORDED")
            ],
            "blocking_beta_untested": [
                k
                for k, m in cand_mc.items()
                if m["blocking_beta"] and m["status"] in ("UNTESTED", "LEGACY_UNRECORDED")
            ],
            "baseline_legacy_unrecorded_checks": [
                k for k, m in base_mc.items() if m["status"] == "LEGACY_UNRECORDED"
            ],
        },
        "bidirectional_verified": {
            "baseline": b_bidir,
            "candidate": c_bidir,
        },
        "beta_gate_verdict": {
            "baseline": b_beta,
            "candidate": c_beta,
        },
        "evidence_gaps": evidence_gaps,
    }

    regressions = [f for f in findings if f["severity"] == "regression"]
    warnings = [f for f in findings if f["severity"] == "warning"]
    improvements = [f for f in findings if f["severity"] == "improvement"]

    return {
        "schema_version": 1,
        "baseline": {
            "path": str(base_path),
            "generated_at_utc": base_data.get("generated_at_utc"),
            "overall_verdict": base_data.get("overall_verdict"),
            "automated_verdict": b_auto,
            "beta_gate_verdict": b_beta,
            "bidirectional_verified": b_bidir,
            "legacy_report": base_prof["is_legacy"],
            "radio_mode": base_prof["radio_mode"],
            "git_commit": base_env.get("git_commit"),
            "cli_version": base_env.get("cli_version"),
        },
        "candidate": {
            "path": str(cand_path),
            "generated_at_utc": cand_data.get("generated_at_utc"),
            "overall_verdict": cand_data.get("overall_verdict"),
            "automated_verdict": c_auto,
            "beta_gate_verdict": c_beta,
            "bidirectional_verified": c_bidir,
            "legacy_report": cand_prof["is_legacy"],
            "radio_mode": cand_prof["radio_mode"],
            "git_commit": cand_env.get("git_commit"),
            "cli_version": cand_env.get("cli_version"),
        },
        "summary": {
            "regression_detected": len(regressions) > 0,
            "regression_count": len(regressions),
            "evidence_gap_count": len(evidence_gaps),
            "warning_count": len(warnings),
            "improvement_count": len(improvements),
        },
        "coverage_summary": coverage_summary,
        "environment_diffs": env_diffs,
        "stage_diffs": stage_diffs,
        "direction_diffs": direction_diffs,
        "manual_check_diffs": manual_check_diffs,
        "metric_comparisons": metric_rows,
        "evidence_gaps": evidence_gaps,
        "findings": findings,
    }


def render_text(result: Dict[str, Any]) -> str:
    s = result["summary"]
    b = result["baseline"]
    c = result["candidate"]
    cov = result["coverage_summary"]
    lines: List[str] = []
    status_lbl = "REGRESSION DETECTED" if s["regression_detected"] else "OK (NO REGRESSIONS)"
    b_leg = " [legacy-v1]" if b.get("legacy_report") else ""
    c_leg = " [legacy-v1]" if c.get("legacy_report") else ""
    lines.append(f"=== JustDrop Hardware Report Comparison [{status_lbl}] ===")
    lines.append(
        f"  Baseline{b_leg}:  overall={b['overall_verdict']} | auto={b['automated_verdict']} | beta_gate={b['beta_gate_verdict']} | bidir={str(b['bidirectional_verified']).lower()} | {b.get('cli_version') or '-'} | git={b.get('git_commit') or '-'} | {b['path']}"
    )
    lines.append(
        f"  Candidate{c_leg}: overall={c['overall_verdict']} | auto={c['automated_verdict']} | beta_gate={c['beta_gate_verdict']} | bidir={str(c['bidirectional_verified']).lower()} | {c.get('cli_version') or '-'} | git={c.get('git_commit') or '-'} | {c['path']}"
    )
    lines.append(
        f"  Summary:   regressions={s['regression_count']}, evidence_gaps={s['evidence_gap_count']}, warnings={s['warning_count']}, improvements={s['improvement_count']}"
    )

    if result["environment_diffs"]:
        lines.append("")
        lines.append("--- Environment / Version Changes ---")
        for d in result["environment_diffs"]:
            lines.append(f"  {d['field']:<22}: {d['baseline']} -> {d['candidate']}")

    lines.append("")
    lines.append("--- Automated Stage Verdicts [automated] ---")
    lines.append(
        f"  {'automated_verdict':<18}  {b['automated_verdict']:<8} -> {c['automated_verdict']:<8}"
    )
    for row in result["stage_diffs"]:
        lines.append(
            f"  {row['stage']:<18}  {row['baseline']:<8} -> {row['candidate']:<8}  [{row['status']}]"
        )

    lines.append("")
    lines.append("--- Direction Coverage (Windows->Apple Automated vs Apple->Windows Manual) ---")
    for drow in result["direction_diffs"]:
        kind_tag = f"[{drow['execution_kind']}]"
        lines.append(
            f"  {drow['direction']:<24} {kind_tag:<12} {drow['baseline']:<18} -> {drow['candidate']:<18}  [{drow['status']}]"
        )

    lines.append("")
    lines.append("--- Beta Manual Checks (Manual / Untested) ---")
    for mrow in result["manual_check_diffs"]:
        blk_tag = "[blocking]" if mrow["blocking_beta"] else "[optional]"
        lines.append(
            f"  {mrow['key']:<26} {blk_tag:<11} [manual]  {mrow['baseline']:<18} -> {mrow['candidate']:<18}  [{mrow['status']}]"
        )

    lines.append("")
    lines.append("--- Coverage Summary (Automated / Manual / Untested) ---")
    c_st = cov["automated"]["candidate_stages"]
    lines.append(
        f"  Automated stages : pass={len(c_st['pass'])}, partial={len(c_st['partial'])}, fail={len(c_st['fail'])}, untested/skip={len(c_st['skip'])}"
    )
    lines.append(
        f"  Manual checks    : verified={len(cov['manual']['candidate_verified'])}, partial={len(cov['manual']['candidate_partial'])}, failed={len(cov['manual']['candidate_failed'])}, untested={len(cov['untested']['manual_untested_checks'])}, n/a={len(cov['manual']['candidate_not_applicable'])}"
    )
    if cov["untested"]["blocking_beta_untested"]:
        lines.append(
            f"  Untested (Beta blocking): {', '.join(cov['untested']['blocking_beta_untested'])}"
        )

    if result["metric_comparisons"]:
        lines.append("")
        lines.append("--- Key Metric Deltas ---")
        lines.append(f"  {'Stage.Metric':<38} {'Baseline':>12} {'Candidate':>12} {'Delta':>22}  Status")
        lines.append("  " + "-" * 98)
        for m in result["metric_comparisons"]:
            key = f"{m['stage']}.{m['metric']}"
            lines.append(
                f"  {key:<38} {m['baseline']:>12} {m['candidate']:>12} {m['delta']:>22}  {m['status']}"
            )

    if result["evidence_gaps"]:
        lines.append("")
        lines.append("--- Candidate Evidence Gaps / Untested Items ---")
        for gap in result["evidence_gaps"]:
            lines.append(f"  [GAP] {gap}")

    if result["findings"]:
        lines.append("")
        lines.append("--- Findings ---")
        for f in result["findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['message']}")

    return "\n".join(lines) + "\n"


def render_markdown(result: Dict[str, Any]) -> str:
    s = result["summary"]
    b = result["baseline"]
    c = result["candidate"]
    cov = result["coverage_summary"]
    badge = (
        "发现回归、结果退化或证据缺失 (REGRESSION)"
        if s["regression_detected"]
        else "未发现回归 (PASS)"
    )
    b_leg = "（旧版 v1 报告，无手工项字段）" if b.get("legacy_report") else ""
    c_leg = "（旧版 v1 报告，无手工项字段）" if c.get("legacy_report") else ""

    lines: List[str] = []
    lines.append(f"## JustDrop 真机验收报告对比：{badge}")
    lines.append("")
    lines.append(
        f"- **基线 (Baseline)**{b_leg}: 整体 `{b['overall_verdict']}` | 自动阶段 `{b['automated_verdict']}` | Beta 门禁 `{b['beta_gate_verdict']}` | 双向已验证 `{str(b['bidirectional_verified']).lower()}` | CLI `{b.get('cli_version') or '-'}` | Git `{b.get('git_commit') or '-'}` (`{b['generated_at_utc'] or '-'}`)"
    )
    lines.append(
        f"- **候选 (Candidate)**{c_leg}: 整体 `{c['overall_verdict']}` | 自动阶段 `{c['automated_verdict']}` | Beta 门禁 `{c['beta_gate_verdict']}` | 双向已验证 `{str(c['bidirectional_verified']).lower()}` | CLI `{c.get('cli_version') or '-'}` | Git `{c.get('git_commit') or '-'}` (`{c['generated_at_utc'] or '-'}`)"
    )
    lines.append(
        f"- **统计**: 回归/退化 **{s['regression_count']}** 项 · 候选未测/证据缺口 **{s['evidence_gap_count']}** 项 · 警告 **{s['warning_count']}** 项 · 改进 **{s['improvement_count']}** 项"
    )

    if result["environment_diffs"]:
        lines.append("")
        lines.append("### 环境与版本变更")
        lines.append("")
        lines.append("| 字段 | 基线 | 候选 |")
        lines.append("| --- | --- | --- |")
        for d in result["environment_diffs"]:
            lines.append(f"| `{d['field']}` | `{d['baseline']}` | `{d['candidate']}` |")

    lines.append("")
    lines.append("### 自动阶段结论对比（Automated）")
    lines.append("")
    lines.append("| 阶段 | 验证方式 | 基线 | 候选 | 变化 |")
    lines.append("| --- | --- | --- | --- | --- |")
    lines.append(
        f"| **`automated_verdict`** | 自动 (`automated`) | **{b['automated_verdict']}** | **{c['automated_verdict']}** | `{classify_stage_transition(b['automated_verdict'], c['automated_verdict'])}` |"
    )
    for row in result["stage_diffs"]:
        lines.append(
            f"| `{row['stage']}` | 自动 (`automated`) | {row['baseline']} | {row['candidate']} | {row['status']} |"
        )

    lines.append("")
    lines.append("### 传输方向覆盖（Windows → Apple 自动 vs Apple → Windows 人工）")
    lines.append("")
    lines.append("| 方向 / 指标 | 验证方式 | 基线 | 候选 | 变化 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for drow in result["direction_diffs"]:
        kind_cn = (
            "自动 (`automated`)"
            if drow["execution_kind"] == "automated"
            else ("人工 (`manual`)" if drow["execution_kind"] == "manual" else "双向综合 (`combined`)")
        )
        lines.append(
            f"| `{drow['direction']}` | {kind_cn} | `{drow['baseline']}` | `{drow['candidate']}` | {drow['status']} |"
        )

    lines.append("")
    lines.append("### Beta 人工核验项对比（自动 / 人工 / 未测）")
    lines.append("")
    c_st = cov["automated"]["candidate_stages"]
    lines.append(
        f"- **候选覆盖分列**: 自动阶段已过 **{len(c_st['pass'])}** 项 / 部分证据 **{len(c_st['partial'])}** 项 / 失败 **{len(c_st['fail'])}** 项 / 未测跳过 **{len(c_st['skip'])}** 项；人工核验已过 **{len(cov['manual']['candidate_verified'])}** 项 / 部分 **{len(cov['manual']['candidate_partial'])}** 项 / 失败 **{len(cov['manual']['candidate_failed'])}** 项 / 未测 (`UNTESTED`) **{len(cov['untested']['manual_untested_checks'])}** 项 / 不适用 **{len(cov['manual']['candidate_not_applicable'])}** 项"
    )
    lines.append("")
    lines.append("| 核验项 | 说明 | 验证方式 | 阻塞 Beta | 基线 | 候选 | 变化 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for mrow in result["manual_check_diffs"]:
        blk_cn = "是" if mrow["blocking_beta"] else "否"
        safe_title = str(mrow["title"]).replace("|", "\\|")
        lines.append(
            f"| `{mrow['key']}` | {safe_title} | 人工 (`manual`) | {blk_cn} | `{mrow['baseline']}` | `{mrow['candidate']}` | {mrow['status']} |"
        )

    if result["metric_comparisons"]:
        lines.append("")
        lines.append("### 关键指标对比")
        lines.append("")
        lines.append("| 指标 | 基线 | 候选 | 差值 | 状态 |")
        lines.append("| --- | ---: | ---: | ---: | --- |")
        for m in result["metric_comparisons"]:
            lines.append(
                f"| `{m['stage']}.{m['metric']}` | {m['baseline']} | {m['candidate']} | {m['delta']} | {m['status']} |"
            )

    if result["evidence_gaps"]:
        lines.append("")
        lines.append("### 候选报告未测项与证据缺口")
        lines.append("")
        for gap in result["evidence_gaps"]:
            lines.append(f"- `[未测/缺证据]` `{gap}`")

    if result["findings"]:
        lines.append("")
        lines.append("### 证据缺失与回归判定明细")
        lines.append("")
        for f in result["findings"]:
            lines.append(f"- **[{f['severity'].upper()}]** {f['message']}")

    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Compare two JustDrop hardware acceptance summary.json reports and flag regressions, degradations, and missing evidence."
    )
    p.add_argument("baseline", help="Baseline summary.json path or report directory")
    p.add_argument("candidate", help="Candidate summary.json path or report directory")
    p.add_argument(
        "--format", choices=("text", "markdown", "json"), default="text", help="Output format (default: text)"
    )
    p.add_argument("--output", help="Optional path to write rendered output (UTF-8 without BOM)")
    p.add_argument(
        "--throughput-regression-pct",
        type=float,
        default=10.0,
        help="Minimum percentage drop in throughput to flag as regression (default: 10.0)",
    )
    p.add_argument(
        "--memory-regression-mb",
        type=float,
        default=3.0,
        help="Minimum absolute MB increase in idle memory to flag as regression (default: 3.0)",
    )
    p.add_argument(
        "--memory-regression-pct",
        type=float,
        default=10.0,
        help="Minimum percentage increase in idle memory (with >=1 MB floor) to flag (default: 10.0)",
    )
    p.add_argument(
        "--rpq-fail-regression-pp",
        type=float,
        default=0.5,
        help="Minimum percentage-point increase in rpq_tx_fail_rate_pct to flag (default: 0.5)",
    )
    p.add_argument(
        "--stale-wp-regression",
        type=int,
        default=3,
        help="Minimum integer increase in delta_tx_wp_stale_reclaimed to flag (default: 3)",
    )
    p.add_argument("--exit-zero", action="store_true", help="Always exit 0 even when regressions are detected")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        validate_args(args)
        base_path = resolve_summary_path(args.baseline)
        cand_path = resolve_summary_path(args.candidate)
        base_data = load_summary(base_path)
        cand_data = load_summary(cand_path)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    result = compare_reports(base_data, cand_data, base_path, cand_path, args)

    if args.format == "json":
        rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown(result)
    else:
        rendered = render_text(result)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if result["summary"]["regression_detected"] and not args.exit_zero:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
