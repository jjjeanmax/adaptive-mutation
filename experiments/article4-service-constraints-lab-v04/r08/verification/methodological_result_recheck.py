"""Post-result editorial recheck from audited episode tables; no measurements.

Usage: python methodological_result_recheck.py RESTORED_R08_ROOT
This is not a replacement for the registered raw-log reconstruction.
"""
import hashlib
import json
import math
import pathlib
import sys
from collections import Counter
from fractions import Fraction

root = pathlib.Path(sys.argv[1])
here = pathlib.Path(__file__).resolve().parent
spec_root = here.parent
used = []


def read(rel):
    used.append(rel)
    return json.loads((root / rel).read_text())


def bounded(values, limits):
    return all(x is not None and math.isfinite(x) and
               Fraction(str(x)) <= Fraction(str(u))
               for x, u in zip(values, limits))


def reduce_rows(rows):
    comparable = [r for r in rows if r["forecast"] is not None and r["context_match"]]
    return {
        "windows": len(rows),
        "planned_operations": sum(r["planned_operations"] for r in rows),
        "successful_operations": sum(r["successful_operations"] for r in rows),
        "errors": sum(r["total_errors"] for r in rows),
        "prefix_errors": sum(r["spent_errors"] for r in rows),
        "actions": dict(sorted(Counter(r["action"] for r in rows).items())),
        "slo_violating_windows": sum(not bounded(r["X"], r["limits"]) for r in rows),
        "undefined_metric_windows": sum(any(x is None or not math.isfinite(x) for x in r["X"]) for r in rows),
        "forecast_assessable_windows": len(comparable),
        "forecast_exceedance_windows": sum(not bounded(r["X"], r["forecast"]) for r in comparable),
        "numeric_revocations": sum(r["mask_update_reason"] == "selected_forecast_exceeded" for r in rows),
        "old_cap_action_effects": sum(bool(r.get("old_cap_same_input_action_effect")) for r in rows),
        "observed_e": sorted(set(r["spent_errors"] for r in rows)),
    }


stage_names = ["pilot"] + [f"cycle{c:02d}/{s}" for c in (1, 2)
                            for s in ("calibration", "qualification", "evaluation")]
stages = {name: read(f"analysis_final/{name}/episodes.json") for name in stage_names}
rows = [r for name in stage_names for r in stages[name]]
assert len(rows) == len(set(r["id"] for r in rows)) == 255
summary = read("analysis_final/summary.json")
transfer = read("transfer_audit.json")
outcomes = read("analysis_final/version_readmission_outcomes.json")
environment = read("environment.json")
state = read("series_state.json")
source = json.loads((spec_root / "source_forecast.json").read_text())
plan = json.loads((spec_root / "plan.json").read_text())

derived = {"all": reduce_rows(rows), "stages": {s: reduce_rows(r) for s, r in stages.items()}}
overall = summary["overall_actual_measurements"]
for dk, sk in (("windows", "windows"), ("planned_operations", "planned_operations"),
               ("successful_operations", "successful_operations"), ("errors", "total_errors"),
               ("prefix_errors", "prefix_errors"), ("actions", "actions"),
               ("numeric_revocations", "numerical_revocations")):
    assert derived["all"][dk] == overall[sk], (dk, sk)
assert derived["all"]["slo_violating_windows"] == overall["quality"]["all_windows"]["any"] == 0
assert derived["all"]["forecast_assessable_windows"] == 180
assert derived["all"]["forecast_exceedance_windows"] == 4
assert derived["all"]["undefined_metric_windows"] == 0

for cycle, transfer_key in ((1, "primary_transfer"), (2, "secondary_transfer")):
    q = stages[f"cycle{cycle:02d}/qualification"]
    assert len(q) == plan["primary_A" if cycle == 1 else "secondary_A"]["planned_windows"] == 18
    result = {}
    for action in ("a0", "aE", "aS"):
        selected = [r for r in q if r["action"] == action]
        assert len(selected) == 6
        assert {(r["dependency"], r["repeat"]) for r in selected} == {(d, n) for d in ("E", "S", "ES") for n in (0, 1)}
        assert all(r["context_match"] for r in selected)
        passed = sum(bounded(r["X"], source["forecasts"][action]) for r in selected)
        assert passed == transfer[transfer_key]["fixed_source_transfer"]["by_action"][action]["passed_windows"] == 6
        result[action] = {"planned": 6, "observed": len(selected), "covered": passed,
                          "max_X": [max(r["X"][i] for r in selected) for i in range(4)]}
    derived[transfer_key] = result

evaluations = stages["cycle01/evaluation"] + stages["cycle02/evaluation"]
derived["evaluation"] = reduce_rows(evaluations)
derived["evaluation_by_policy"] = {p: reduce_rows([r for r in evaluations if r["policy"] == p])
                                    for p in ("readmit", "no_readmit", "keep")}
assert all(not r["V_after"][a] or r["V_before"][a] for r in evaluations for a in ("a0", "aE", "aS"))
new_readmit = [r for r in stages["cycle02/evaluation"] if r["policy"] == "readmit"]
effects = [r for r in new_readmit if r["old_cap_same_input_action_effect"]]
first = [r for r in effects if r["trajectory_step"] == 1]
late = [r for r in effects if r["trajectory_step"] != 1]
assert (len(new_readmit), len(effects), len(first), len(late)) == (24, 12, 2, 10)
assert outcomes["primary_planned_histories"] == plan["primary_B"]["planned_histories"] == 2
assert outcomes["strict_primary_positive_histories"] == 2
assert all(all(h["conditions"].values()) for h in outcomes["primary_histories"].values())
assert {r["id"] for r in first} == {h["first_own_U2_episode_id"] for h in outcomes["primary_histories"].values()}
derived["readmission"] = {"planned_histories": 2, "strict_positive_histories": 2,
                          "old_cap_calculations": len(new_readmit), "old_cap_differences": len(effects),
                          "first_differences": [r["id"] for r in first],
                          "late_differences": [r["id"] for r in late]}
derived["forecast_exceedance_details"] = [
    {k: r[k] for k in ("id", "cycle", "history_key", "action", "X", "forecast", "quality_violation")}
    for r in evaluations if not bounded(r["X"], r["forecast"])
]
assert all(r["cycle"] == 1 and r["X"][3] > r["forecast"][3] for r in derived["forecast_exceedance_details"])

chronology = {}
for cycle in (1, 2):
    prefix = f"cycle{cycle:02d}"
    cal = read(f"analysis_final/{prefix}/calibration/summary.json")
    qual = read(f"analysis_final/{prefix}/qualification/summary.json")
    ev = read(f"analysis_final/{prefix}/evaluation/summary.json")
    receipt = read(f"data/{prefix}/admission.json")
    times = [cal["finished_utc"], receipt["forecast_created_utc"], qual["started_utc"],
             qual["finished_utc"], receipt["qualification_created_utc"],
             receipt["created_utc"], ev["started_utc"]]
    assert times == sorted(times)
    assert cal["forecast_build_eligible"]
    chronology[prefix] = times
assert environment["github"]["run_id"] == "49189069290"
assert environment["github"]["run_attempt"] == "1"
assert environment["github"]["runner_environment"] == "github-hosted"
assert environment["separate_boot_observed"]
assert not transfer["input_binding"]["physical_hardware_independence_established"]
assert state["status"] == "completed" and state["observed_windows"] == 255

report = {
    "schema": "r08-methodological-result-recheck-v1",
    "scope": "Independent reductions from audited per-episode tables and methodological contracts; raw reconstruction and archive restoration are separate checks.",
    "new_physical_windows_created": 0,
    "recheck_passed": True,
    "registered_commit": state["registered_commit"],
    "run_commit": state["run_commit"],
    "github_run_id": environment["github"]["run_id"],
    "attempt": 1,
    "source_files_sha256": {r: hashlib.sha256((root / r).read_bytes()).hexdigest() for r in sorted(set(used))},
    "derived": derived,
    "chronology_calibration_end_forecast_qualification_start_end_freeze_admission_evaluation_start": chronology,
    "physical_host_identity_independently_established": False,
    "independent_hardware_replications_within_r08": None,
    "registered_measurement_files_changed": False,
}
out = here / "methodological_result_recheck.json"
out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({"recheck_passed": True, "output": str(out), "all": derived["all"], "old_cap": [24, 12, 2, 10]}, ensure_ascii=False))
