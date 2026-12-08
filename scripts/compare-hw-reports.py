#!/usr/bin/env python3
"""Compare two JustDrop hardware acceptance summary.json reports and detect regressions.

Python 3.9+ standard library only. Supports either summary.json file paths or report
directories containing summary.json.

Exit codes:
  0  No regressions detected (or --exit-zero specified)
  1  Invalid arguments, missing file, or malformed JSON/schema
  2  One or more regressions detected
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


STAGE_ORDER = ("env", "loopback", "live", "soak", "memory", "sleep", "cleanup")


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


def load_summary(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Failed to parse JSON at {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("stages"), dict):
        raise ValueError(f"Invalid summary.json schema (missing top-level 'stages' object): {path}")
    return data


def as_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    return None


def as_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    return None


def get_nested(obj: Any, *keys: str) -> Any:
    cur = obj
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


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
    severity: str,
    stage: str,
    metric: str,
    baseline: Any,
    candidate: Any,
    message: str,
    delta: Optional[str] = None,
) -> None:
    findings.append(
        {
            "severity": severity,  # regression | warning | improvement | info
            "stage": stage,
            "metric": metric,
            "baseline": baseline,
            "candidate": candidate,
            "delta": delta,
            "message": message,
        }
    )


def compare_higher_is_better(
    findings: List[Dict[str, Any]],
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
            "improvement",
            stage,
            metric,
            base_val,
            cand_val,
            f"{stage}.{metric} improved by {dp:.1f}% ({base_val:.2f} -> {cand_val:.2f}{unit})",
            delta_str,
        )

    metric_rows.append(
        {
            "stage": stage,
            "metric": metric,
            "baseline": fmt_num(base_val, unit),
            "candidate": fmt_num(cand_val, unit),
            "delta": delta_str,
            "status": status,
        }
    )


def index_sizes(sizes_list: Any) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    if not isinstance(sizes_list, list):
        return out
    for item in sizes_list:
        if isinstance(item, dict) and item.get("size_label"):
            out[str(item["size_label"])] = item
    return out


def compare_reports(
    base_data: Dict[str, Any],
    cand_data: Dict[str, Any],
    base_path: Path,
    cand_path: Path,
    args: argparse.Namespace,
) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    env_diffs: List[Dict[str, Any]] = []
    stage_diffs: List[Dict[str, Any]] = []
    metric_rows: List[Dict[str, Any]] = []

    base_schema = base_data.get("schema_version")
    cand_schema = cand_data.get("schema_version")
    if base_schema != 1 or cand_schema != 1:
        add_finding(
            findings,
            "warning",
            "meta",
            "schema_version",
            base_schema,
            cand_schema,
            f"Unexpected schema_version (baseline={base_schema}, candidate={cand_schema}); expected 1",
        )

    # 1. Environment metadata diff
    base_env = base_data.get("environment") or {}
    cand_env = cand_data.get("environment") or {}
    env_keys = (
        "os_build",
        "os_display_version",
        "adapter_chipset",
        "oem_driver_version",
        "cli_version",
        "service_version",
        "app_version",
        "git_commit",
    )
    for k in env_keys:
        bv = base_env.get(k)
        cv = cand_env.get(k)
        if bv != cv and (bv or cv):
            env_diffs.append({"field": k, "baseline": bv or "-", "candidate": cv or "-"})

    # 2. Stage verdict diff
    base_stages = base_data.get("stages") or {}
    cand_stages = cand_data.get("stages") or {}
    all_stage_names = list(STAGE_ORDER)
    for extra in list(base_stages.keys()) + list(cand_stages.keys()):
        if extra not in all_stage_names:
            all_stage_names.append(extra)

    for st in all_stage_names:
        bs = base_stages.get(st) or {}
        cs = cand_stages.get(st) or {}
        bv = str(bs.get("verdict", "MISSING")).upper()
        cv = str(cs.get("verdict", "MISSING")).upper()
        status = "same"
        if bv != cv:
            if cv == "FAIL" and bv in ("PASS", "SKIP", "MISSING"):
                status = "regression"
                add_finding(
                    findings,
                    "regression",
                    st,
                    "verdict",
                    bv,
                    cv,
                    f"Stage '{st}' regressed: {bv} -> {cv} ({cs.get('reason', '')})",
                )
            elif bv == "FAIL" and cv == "PASS":
                status = "improvement"
                add_finding(
                    findings,
                    "improvement",
                    st,
                    "verdict",
                    bv,
                    cv,
                    f"Stage '{st}' recovered: FAIL -> PASS",
                )
            elif bv == "PASS" and cv == "SKIP":
                status = "warning"
                add_finding(
                    findings,
                    "warning",
                    st,
                    "verdict",
                    bv,
                    cv,
                    f"Stage '{st}' coverage dropped: PASS -> SKIP ({cs.get('reason', '')})",
                )
            else:
                status = "changed"
        stage_diffs.append(
            {
                "stage": st,
                "baseline": bv,
                "candidate": cv,
                "status": status,
                "candidate_reason": cs.get("reason", ""),
            }
        )

    def stage_active(name: str) -> Tuple[bool, Dict[str, Any], Dict[str, Any]]:
        bs = base_stages.get(name) or {}
        cs = cand_stages.get(name) or {}
        bv = str(bs.get("verdict", "SKIP")).upper()
        cv = str(cs.get("verdict", "SKIP")).upper()
        ok = bv not in ("SKIP", "MISSING") and cv not in ("SKIP", "MISSING")
        return ok, (bs.get("metrics") or {}), (cs.get("metrics") or {})

    # 3. Loopback metrics
    lb_ok, lb_b, lb_c = stage_active("loopback")
    if lb_ok:
        compare_higher_is_better(
            findings,
            metric_rows,
            "loopback",
            "overall_avg_mb_s",
            as_float(lb_b.get("overall_avg_mb_s")),
            as_float(lb_c.get("overall_avg_mb_s")),
            args.throughput_regression_pct,
        )
        b_sizes = index_sizes(lb_b.get("sizes"))
        c_sizes = index_sizes(lb_c.get("sizes"))
        for lbl, bs in b_sizes.items():
            if lbl in c_sizes:
                cs = c_sizes[lbl]
                b_p50 = as_float(bs.get("p50_mb_s")) or as_float(bs.get("avg_mb_s"))
                c_p50 = as_float(cs.get("p50_mb_s")) or as_float(cs.get("avg_mb_s"))
                compare_higher_is_better(
                    findings,
                    metric_rows,
                    "loopback",
                    f"{lbl}.p50_mb_s",
                    b_p50,
                    c_p50,
                    args.throughput_regression_pct,
                )

    # 4. Live throughput matrix metrics
    lv_ok, lv_b, lv_c = stage_active("live")
    if lv_ok:
        b_fail = as_int(lv_b.get("total_failed"))
        c_fail = as_int(lv_c.get("total_failed"))
        if b_fail is not None and c_fail is not None:
            metric_rows.append(
                {
                    "stage": "live",
                    "metric": "total_failed",
                    "baseline": str(b_fail),
                    "candidate": str(c_fail),
                    "delta": f"{c_fail - b_fail:+d}",
                    "status": "regression" if c_fail > b_fail else "unchanged",
                }
            )
            if c_fail > b_fail:
                add_finding(
                    findings,
                    "regression",
                    "live",
                    "total_failed",
                    b_fail,
                    c_fail,
                    f"live.total_failed increased: {b_fail} -> {c_fail}",
                )

        compare_higher_is_better(
            findings,
            metric_rows,
            "live",
            "peak_effective_mb_s",
            as_float(lv_b.get("peak_effective_mb_s")),
            as_float(lv_c.get("peak_effective_mb_s")),
            args.throughput_regression_pct,
        )
        b_sizes = index_sizes(lv_b.get("sizes"))
        c_sizes = index_sizes(lv_c.get("sizes"))
        for lbl, bs in b_sizes.items():
            if lbl in c_sizes:
                cs = c_sizes[lbl]
                b_eff = as_float(bs.get("effective_mb_s")) or as_float(bs.get("avg_mb_s"))
                c_eff = as_float(cs.get("effective_mb_s")) or as_float(cs.get("avg_mb_s"))
                compare_higher_is_better(
                    findings,
                    metric_rows,
                    "live",
                    f"{lbl}.effective_mb_s",
                    b_eff,
                    c_eff,
                    args.throughput_regression_pct,
                )

        compare_telemetry(findings, metric_rows, "live", lv_b.get("telemetry"), lv_c.get("telemetry"), args)

    # 5. Soak stability & telemetry metrics
    sk_ok, sk_b, sk_c = stage_active("soak")
    if sk_ok:
        b_sr = as_float(sk_b.get("success_rate_pct"))
        c_sr = as_float(sk_c.get("success_rate_pct"))
        if b_sr is not None and c_sr is not None:
            st = "unchanged"
            if c_sr < b_sr:
                st = "regression"
                add_finding(
                    findings,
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
                    "improvement",
                    "soak",
                    "success_rate_pct",
                    b_sr,
                    c_sr,
                    f"soak.success_rate_pct improved: {b_sr:.2f}% -> {c_sr:.2f}%",
                    f"{c_sr - b_sr:+.2f}%",
                )
            metric_rows.append(
                {
                    "stage": "soak",
                    "metric": "success_rate_pct",
                    "baseline": f"{b_sr:.2f}%",
                    "candidate": f"{c_sr:.2f}%",
                    "delta": f"{c_sr - b_sr:+.2f} pp",
                    "status": st,
                }
            )

        b_p50 = as_float(sk_b.get("effective_p50_mb_s")) or as_float(sk_b.get("p50_mb_s"))
        c_p50 = as_float(sk_c.get("effective_p50_mb_s")) or as_float(sk_c.get("p50_mb_s"))
        compare_higher_is_better(
            findings,
            metric_rows,
            "soak",
            "effective_p50_mb_s",
            b_p50,
            c_p50,
            args.throughput_regression_pct,
        )
        b_p95 = as_float(sk_b.get("effective_p95_mb_s")) or as_float(sk_b.get("p95_mb_s"))
        c_p95 = as_float(sk_c.get("effective_p95_mb_s")) or as_float(sk_c.get("p95_mb_s"))
        compare_higher_is_better(
            findings,
            metric_rows,
            "soak",
            "effective_p95_mb_s",
            b_p95,
            c_p95,
            args.throughput_regression_pct,
        )

        compare_telemetry(findings, metric_rows, "soak", sk_b.get("telemetry"), sk_c.get("telemetry"), args)

    # 6. Idle memory metrics
    mm_ok, mm_b, mm_c = stage_active("memory")
    if mm_ok:
        budget = as_float(mm_c.get("budget_mb")) or as_float(mm_b.get("budget_mb")) or 35.0
        for mkey in ("combined_private_ws_max_mb", "combined_private_ws_p95_mb", "combined_private_ws_avg_mb"):
            bv = as_float(mm_b.get(mkey))
            cv = as_float(mm_c.get(mkey))
            if bv is None or cv is None:
                continue
            diff = cv - bv
            dp = pct_delta(bv, cv)
            delta_str = f"{diff:+.2f} MB"
            if dp is not None:
                delta_str = f"{delta_str} ({dp:+.1f}%)"

            st = "unchanged"
            crossed_budget = (mkey == "combined_private_ws_max_mb") and (bv <= budget < cv)
            pct_regressed = (dp is not None and dp > args.memory_regression_pct and diff >= 1.0)
            abs_regressed = diff > args.memory_regression_mb
            if mkey in ("combined_private_ws_max_mb", "combined_private_ws_p95_mb") and (
                crossed_budget or abs_regressed or pct_regressed
            ):
                st = "regression"
                why = (
                    f"exceeded {budget:.1f} MB budget ({bv:.2f} -> {cv:.2f} MB)"
                    if crossed_budget
                    else f"increased {delta_str}"
                )
                add_finding(
                    findings,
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
                    "improvement",
                    "memory",
                    mkey,
                    bv,
                    cv,
                    f"memory.{mkey} improved: {delta_str}",
                    delta_str,
                )

            metric_rows.append(
                {
                    "stage": "memory",
                    "metric": mkey,
                    "baseline": f"{bv:.2f} MB",
                    "candidate": f"{cv:.2f} MB",
                    "delta": delta_str,
                    "status": st,
                }
            )

    # 7. Sleep & Cleanup boolean safety gates
    sl_ok, sl_b, sl_c = stage_active("sleep")
    if sl_ok:
        for bkey, bad_when in (
            ("service_running_after", False),
            ("wifi_adapter_up_after", False),
            ("regproxy_bound_after", True),
            ("crash_marker_present_after", True),
        ):
            bv = sl_b.get(bkey)
            cv = sl_c.get(bkey)
            if isinstance(bv, bool) and isinstance(cv, bool) and bv != cv and cv is bad_when:
                add_finding(
                    findings,
                    "regression",
                    "sleep",
                    bkey,
                    bv,
                    cv,
                    f"sleep.{bkey} regressed: {bv} -> {cv}",
                )

    cl_ok, cl_b, cl_c = stage_active("cleanup")
    if cl_ok:
        if cl_b.get("oem_wifi_verified") is True and cl_c.get("oem_wifi_verified") is False:
            add_finding(
                findings,
                "regression",
                "cleanup",
                "oem_wifi_verified",
                True,
                False,
                "cleanup.oem_wifi_verified regressed: True -> False",
            )
        if cl_b.get("crash_marker_remaining") is False and cl_c.get("crash_marker_remaining") is True:
            add_finding(
                findings,
                "regression",
                "cleanup",
                "crash_marker_remaining",
                False,
                True,
                "cleanup.crash_marker_remaining regressed: False -> True",
            )
        b_reg = as_int(cl_b.get("regproxy_bound_remaining"))
        c_reg = as_int(cl_c.get("regproxy_bound_remaining"))
        if b_reg == 0 and c_reg is not None and c_reg > 0:
            add_finding(
                findings,
                "regression",
                "cleanup",
                "regproxy_bound_remaining",
                b_reg,
                c_reg,
                f"cleanup.regproxy_bound_remaining regressed: 0 -> {c_reg}",
            )

    regressions = [f for f in findings if f["severity"] == "regression"]
    warnings = [f for f in findings if f["severity"] == "warning"]
    improvements = [f for f in findings if f["severity"] == "improvement"]

    return {
        "schema_version": 1,
        "baseline": {
            "path": str(base_path),
            "generated_at_utc": base_data.get("generated_at_utc"),
            "overall_verdict": base_data.get("overall_verdict"),
            "git_commit": base_env.get("git_commit"),
            "cli_version": base_env.get("cli_version"),
        },
        "candidate": {
            "path": str(cand_path),
            "generated_at_utc": cand_data.get("generated_at_utc"),
            "overall_verdict": cand_data.get("overall_verdict"),
            "git_commit": cand_env.get("git_commit"),
            "cli_version": cand_env.get("cli_version"),
        },
        "summary": {
            "regression_detected": len(regressions) > 0,
            "regression_count": len(regressions),
            "warning_count": len(warnings),
            "improvement_count": len(improvements),
        },
        "environment_diffs": env_diffs,
        "stage_diffs": stage_diffs,
        "metric_comparisons": metric_rows,
        "findings": findings,
    }


def compare_telemetry(
    findings: List[Dict[str, Any]],
    metric_rows: List[Dict[str, Any]],
    stage: str,
    b_tel: Any,
    c_tel: Any,
    args: argparse.Namespace,
) -> None:
    if not isinstance(b_tel, dict) or not isinstance(c_tel, dict):
        return
    if b_tel.get("present") is False or c_tel.get("present") is False:
        return

    b_fail_pct = as_float(b_tel.get("rpq_tx_fail_rate_pct"))
    c_fail_pct = as_float(c_tel.get("rpq_tx_fail_rate_pct"))
    if b_fail_pct is not None and c_fail_pct is not None:
        diff_pp = c_fail_pct - b_fail_pct
        st = "unchanged"
        if diff_pp > args.rpq_fail_regression_pp:
            st = "regression"
            add_finding(
                findings,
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
        metric_rows.append(
            {
                "stage": stage,
                "metric": "rpq_tx_fail_rate_pct",
                "baseline": f"{b_fail_pct:.2f}%",
                "candidate": f"{c_fail_pct:.2f}%",
                "delta": f"{diff_pp:+.2f} pp",
                "status": st,
            }
        )

    b_wp = as_int(b_tel.get("delta_tx_wp_stale_reclaimed"))
    c_wp = as_int(c_tel.get("delta_tx_wp_stale_reclaimed"))
    if b_wp is not None and c_wp is not None:
        diff_wp = c_wp - b_wp
        st = "unchanged"
        if diff_wp > args.stale_wp_regression:
            st = "regression"
            add_finding(
                findings,
                "regression",
                stage,
                "telemetry.delta_tx_wp_stale_reclaimed",
                b_wp,
                c_wp,
                f"{stage}.telemetry.delta_tx_wp_stale_reclaimed increased by +{diff_wp} ({b_wp} -> {c_wp}, threshold +{args.stale_wp_regression})",
                f"{diff_wp:+d}",
            )
        metric_rows.append(
            {
                "stage": stage,
                "metric": "delta_tx_wp_stale_reclaimed",
                "baseline": str(b_wp),
                "candidate": str(c_wp),
                "delta": f"{diff_wp:+d}",
                "status": st,
            }
        )

    b_err = as_int(b_tel.get("error_lines"))
    c_err = as_int(c_tel.get("error_lines"))
    if b_err is not None and c_err is not None and c_err > b_err:
        add_finding(
            findings,
            "warning",
            stage,
            "telemetry.error_lines",
            b_err,
            c_err,
            f"{stage}.telemetry.error_lines increased: {b_err} -> {c_err}",
            f"{c_err - b_err:+d}",
        )


def render_text(result: Dict[str, Any]) -> str:
    s = result["summary"]
    b = result["baseline"]
    c = result["candidate"]
    lines: List[str] = []
    status_lbl = "REGRESSION DETECTED" if s["regression_detected"] else "OK (NO REGRESSIONS)"
    lines.append(f"=== JustDrop Hardware Report Comparison [{status_lbl}] ===")
    lines.append(
        f"  Baseline:  {b['overall_verdict']} | {b.get('cli_version') or '-'} | git={b.get('git_commit') or '-'} | {b['path']}"
    )
    lines.append(
        f"  Candidate: {c['overall_verdict']} | {c.get('cli_version') or '-'} | git={c.get('git_commit') or '-'} | {c['path']}"
    )
    lines.append(
        f"  Summary:   regressions={s['regression_count']}, warnings={s['warning_count']}, improvements={s['improvement_count']}"
    )

    if result["environment_diffs"]:
        lines.append("")
        lines.append("--- Environment / Version Changes ---")
        for d in result["environment_diffs"]:
            lines.append(f"  {d['field']:<22}: {d['baseline']} -> {d['candidate']}")

    lines.append("")
    lines.append("--- Stage Verdicts ---")
    for row in result["stage_diffs"]:
        lines.append(
            f"  {row['stage']:<10}  {row['baseline']:<7} -> {row['candidate']:<7}  [{row['status']}]"
        )

    if result["metric_comparisons"]:
        lines.append("")
        lines.append("--- Key Metric Deltas ---")
        lines.append(f"  {'Stage.Metric':<38} {'Baseline':>12} {'Candidate':>12} {'Delta':>20}  Status")
        lines.append("  " + "-" * 96)
        for m in result["metric_comparisons"]:
            key = f"{m['stage']}.{m['metric']}"
            lines.append(
                f"  {key:<38} {m['baseline']:>12} {m['candidate']:>12} {m['delta']:>20}  {m['status']}"
            )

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
    badge = "发现性能或稳定性回归 (REGRESSION)" if s["regression_detected"] else "未发现回归 (PASS)"
    lines: List[str] = []
    lines.append(f"## JustDrop 真机验收报告对比：{badge}")
    lines.append("")
    lines.append(
        f"- **基线 (Baseline)**: `{b['overall_verdict']}` | CLI `{b.get('cli_version') or '-'}` | Git `{b.get('git_commit') or '-'}` (`{b['generated_at_utc'] or '-'}`)"
    )
    lines.append(
        f"- **候选 (Candidate)**: `{c['overall_verdict']}` | CLI `{c.get('cli_version') or '-'}` | Git `{c.get('git_commit') or '-'}` (`{c['generated_at_utc'] or '-'}`)"
    )
    lines.append(
        f"- **统计**: 回归 **{s['regression_count']}** 项 · 警告 **{s['warning_count']}** 项 · 改进 **{s['improvement_count']}** 项"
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
    lines.append("### 阶段结论对比")
    lines.append("")
    lines.append("| 阶段 | 基线 | 候选 | 变化 |")
    lines.append("| --- | --- | --- | --- |")
    for row in result["stage_diffs"]:
        lines.append(f"| `{row['stage']}` | {row['baseline']} | {row['candidate']} | {row['status']} |")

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

    if result["findings"]:
        lines.append("")
        lines.append("### 判定明细")
        lines.append("")
        for f in result["findings"]:
            lines.append(f"- **[{f['severity'].upper()}]** {f['message']}")

    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Compare two JustDrop hardware acceptance summary.json reports and flag regressions."
    )
    p.add_argument("baseline", help="Baseline summary.json path or report directory")
    p.add_argument("candidate", help="Candidate summary.json path or report directory")
    p.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output format (default: text)",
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
    p.add_argument(
        "--exit-zero",
        action="store_true",
        help="Always exit 0 even when regressions are detected",
    )
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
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
