"""Build compact article tables from the completed independent r05 audit.

This program reads recorded results only. It never starts the service,
changes a prediction, or adds measurement windows.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R05 = ROOT / "r05"
ANALYSIS = R05 / "analysis_final"
ACTIONS = ("a0", "aE", "aS")
POLICIES = ("monitor", "frozen", "keep")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compact_measurements(item):
    return {
        "windows": item["windows"],
        "actions": item["actions"],
        "reasons": item["reasons"],
        "baseline_status": item["baseline_status"],
        "successful_operations": item["successful_operations"],
        "planned_operations": item["planned_operations"],
        "total_errors": item["total_errors"],
        "prefix_errors": item["prefix_errors"],
        "post_errors": item["post_errors"],
        "prefix_error_distribution": item["spent_errors_distribution"],
        "quality": item["quality"]["all_windows"],
        "metrics": item["metrics"],
        "forecast_comparison": item["new_forecast_comparison_in_declared_context"],
        "context_mismatches": item["context_mismatches"],
        "numerical_revocations": item["numerical_revocations"],
        "undefined_revocations": item["undefined_revocations"],
        "same_input_mask_effect_on_monitor_action": item["same_input_mask_effect_on_monitor_action"],
        "challenge_assigned_windows": item["challenge_assigned_windows"],
        "challenge_applied_windows": item["challenge_applied_windows"],
    }


def build():
    aggregate = load(ANALYSIS / "summary.json")
    if not (aggregate.get("audit_passed") is True
            and aggregate.get("assigned_lifecycle_fully_accounted") is True
            and aggregate.get("observed_windows") == 255):
        raise ValueError("The complete 255-window independent audit is required")
    result = {
        "source_summary_sha256": sha(ANALYSIS / "summary.json"),
        "source_commit": aggregate["source_commit"],
        "planned_windows": aggregate["planned_windows"],
        "observed_windows": aggregate["observed_windows"],
        "stage_status": aggregate["stage_status"],
        "overall": compact_measurements(aggregate["overall_actual_measurements"]),
        "evaluation": compact_measurements(aggregate["evaluation_measurements_only"]),
        "cycles": {},
        "forecasts_table": [],
        "evaluation_table": [],
        "quality_violation_windows": [],
        "latency_calibration_maximum_required_for_admissibility_ms": 40 / 3,
    }
    for cycle in (1, 2):
        key = f"cycle{cycle:02d}"
        forecast = load(R05 / "data" / key / "forecasts.json")
        qualification = load(R05 / "data" / key / "qualification.json")
        cycle_result = {}
        for stage in ("calibration", "qualification", "evaluation"):
            report_path = ANALYSIS / key / stage / "summary.json"
            report = load(report_path)
            if not report["audit_passed"]:
                raise ValueError(f"Unaudited stage: {key}/{stage}")
            stage_result = compact_measurements(report["overall"])
            stage_result["by_action"] = {
                action: {
                    "windows": report["by_action"][action]["windows"],
                    "prefix_error_distribution": report["by_action"][action]["spent_errors_distribution"],
                } for action in ACTIONS
            }
            stage_result["report_sha256"] = sha(report_path)
            cycle_result[stage] = stage_result
        cycle_result["forecasts"] = forecast["by_load"]["reference"]
        cycle_result["qualified_mask"] = qualification["V_qualified"]
        result["cycles"][str(cycle)] = cycle_result
        for action in ACTIONS:
            upper = forecast["by_load"]["reference"][action]
            q = qualification["by_action"][action]
            result["forecasts_table"].append({
                "cycle": cycle, "action": action, "U": upper,
                "qualification_passed": q["passed_count"],
                "qualification_n": q["observations"],
                "c0": int(q["qualified"]),
                "calibration_latency_max_ms": (upper[1] - 5) / 1.5,
                "latency_forecast_above_limit": upper[1] > 25,
            })
        report = load(ANALYSIS / key / "evaluation" / "summary.json")
        rows = load(ANALYSIS / key / "evaluation" / "episodes.json")
        for mode in ("nominal", "challenge"):
            for policy in POLICIES:
                item = compact_measurements(report["by_mode_policy"][mode][policy])
                selected = [r for r in rows if r["mode"] == mode and r["policy"] == policy]
                if len(selected) != item["windows"]:
                    raise ValueError("Table denominator differs from independently reconstructed rows")
                if sum(bool(r["quality_violation"]) for r in selected) != item["quality"]["any"]:
                    raise ValueError("Table QoS count differs from reconstructed rows")
                result["evaluation_table"].append({"cycle": cycle, "mode": mode, "policy": policy, **item})
        for row in rows:
            if row["quality_violation"]:
                result["quality_violation_windows"].append({k: row[k] for k in
                    ("id", "cycle", "mode", "policy", "action", "X", "forecast", "limits", "spent_errors", "total_errors")})
    output = ANALYSIS / "paper_summary.json"
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    result = build()
    print(json.dumps({
        "windows": result["observed_windows"],
        "evaluation_windows": result["evaluation"]["windows"],
        "evaluation_actions": result["evaluation"]["actions"],
        "evaluation_qos_violations": result["evaluation"]["quality"]["any"],
        "evaluation_forecast_exceedances": result["evaluation"]["forecast_comparison"]["any"],
        "output": str(ANALYSIS / "paper_summary.json"),
    }, ensure_ascii=False))
