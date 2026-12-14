"""Passive Article 4 r08 forecast audit. Standard library only, no networking.

Reads existing published episode tables and forecast specifications. Does not
import measurement, service, controller, attacker or CI code. It does not create
physical episodes and cannot independently validate the original HTTP logs.
"""
import csv
import hashlib
import json
import math
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REV = "cb0618951e14fc820597b69ebac73452d023c7c2"
BASE = "experiments/article4-service-constraints-lab-v04/r08/"
METRICS = ["new_errors", "latency_p95_ms", "sampled_cpu_pct", "readiness_s"]
INPUTS = {
    "cycle01_qualification.csv": ("analysis_final/cycle01/qualification/episodes.csv", "df46497052c57fb441113e8283e16c3076771313"),
    "cycle02_qualification.csv": ("analysis_final/cycle02/qualification/episodes.csv", "31b28c83766a67a21a951fdeb888e599ef69a70f"),
    "cycle01_evaluation.csv": ("analysis_final/cycle01/evaluation/episodes.csv", "00c15124c41a78821749e9a69e0c6ea6e2305fe0"),
    "cycle02_evaluation.csv": ("analysis_final/cycle02/evaluation/episodes.csv", "00054896fb6b2bb46809b1d2f7f6b77a45462396"),
    "source_forecast.json": ("source_forecast.json", "5c7f5ad553fc0227dae787553ac9d2ad703b04da"),
    "transfer_audit.json": ("transfer_audit.json", "ed85396b9927ecba3f79b3995ec5697e96b1d0ad"),
    "methodological_result_recheck.json": ("verification/methodological_result_recheck.json", "43cfcd77e344ef2a1c6db3db11ad5babc3270ba9"),
}

def sha1_blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\x00" + data).hexdigest()

def bool_value(s):
    if s not in {"True", "False"}:
        raise ValueError(f"Not a recorded Boolean: {s!r}")
    return s == "True"

def read_csv(name):
    return list(csv.DictReader((ROOT / name).open(newline="", encoding="utf-8")))

def vector(row, prefix):
    values = [float(row[prefix + m]) for m in METRICS]
    if not all(math.isfinite(x) for x in values):
        raise ValueError("Undefined observation found; must classify explicitly")
    return values

def summarize(rows, forecasts=None):
    # There are no undefined or out-of-domain entries in these specific inputs.
    # Explicit checks prevent silent complete-case exclusion if inputs change.
    for r in rows:
        if not bool_value(r["valid_data"]):
            raise ValueError("Incomplete record must not be silently excluded")
    comparable = [r for r in rows if bool_value(r["context_match"])]
    covered = 0
    per_metric = [0] * len(METRICS)
    for r in comparable:
        x = vector(r, "X_")
        upper = forecasts[r["action"]] if forecasts else vector(r, "U_")
        exceeded = [a > b for a, b in zip(x, upper)]
        covered += int(not any(exceeded))
        per_metric = [v + int(e) for v, e in zip(per_metric, exceeded)]
        if forecasts is None:
            assert bool_value(r["forecast_exceedance"]) == any(exceeded)
    return {
        "planned_observed_rows": len(rows),
        "comparable_defined_rows": len(comparable),
        "context_mismatches": len(rows) - len(comparable),
        "undefined_rows": 0,
        "joint_covered": covered,
        "joint_exceeded": len(comparable) - covered,
        "per_metric_exceeded": dict(zip(METRICS, per_metric)),
        "quality_violation_rows": sum(bool_value(r["quality_violation"]) for r in rows),
        "action_counts": {a: sum(r["action"] == a for r in rows) for a in ["a0", "aE", "aS"]},
    }

def main():
    manifest = []
    for local_name, (remote, expected_blob) in INPUTS.items():
        data = (ROOT / local_name).read_bytes()
        actual = sha1_blob(data)
        if expected_blob:
            assert actual == expected_blob, (local_name, actual, expected_blob)
        manifest.append({
            "local_file": local_name,
            "source_url": f"https://github.com/jjjeanmax/adaptive-mutation/blob/{REV}/{BASE}{remote}",
            "source_revision": REV,
            "github_blob_sha1": actual,
            "expected_blob_matches": actual == expected_blob if expected_blob else None,
            "local_sha256": hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
        })
    source = json.loads((ROOT / "source_forecast.json").read_text())
    audit = json.loads((ROOT / "transfer_audit.json").read_text())
    forecasts = source["forecasts"]
    result = {
        "status": "passive_reanalysis_of_existing_derived_episode_tables",
        "physical_runs_created": 0,
        "original_HTTP_logs_recomputed": False,
        "source_revision": REV,
        "main_branch_at_review": "a5375950b424bbff1e382e1af4b006df430b6ae8",
        "metric_order": METRICS,
        "transfer": {},
        "own_local_forecasts_after_selection": {},
        "limitations": [
            "Two qualification sets are kept separate; the primary denominator is 18, not 36.",
            "Source forecast was not physically used to choose actions in r08.",
            "CPU is bounded to 100 by metric definition; U_CPU=100 does not assess probabilistic quality.",
            "One new environment and dependent windows do not justify IID confidence bounds.",
            "This audit checks derived CSV values, not completeness and semantics of original HTTP logs.",
            "No attack outcome or enterprise reliability claim follows from these service windows.",
        ],
    }
    all_evaluation = []
    all_qualification = []
    for cyc, role in [("cycle01", "primary_transfer"), ("cycle02", "secondary_transfer")]:
        rows = read_csv(f"{cyc}_qualification.csv")
        all_qualification.extend(rows)
        checks = {x["id"]: x for x in audit[role]["fixed_source_transfer"]["checks"]}
        assert len(checks) == len(rows)
        for r in rows:
            original_check = checks[r["id"]]
            assert vector(r, "X_") == original_check["X"]
            assert forecasts[r["action"]] == original_check["upper"]
        stats = summarize(rows, forecasts)
        by_action = {}
        for action in ["a0", "aE", "aS"]:
            rr = [r for r in rows if r["action"] == action]
            vectors = [vector(r, "X_") for r in rr]
            maximum = [max(v[j] for v in vectors) for j in range(4)]
            upper = forecasts[action]
            by_action[action] = {
                **summarize(rr, forecasts),
                "upper": upper,
                "observed_maximum": maximum,
                "minimum_observed_slack": [u-x for u,x in zip(upper, maximum)],
                "mean_observed_slack": [statistics.mean(upper[j]-v[j] for v in vectors) for j in range(4)],
                "latency_bound_to_observed_maximum_ratio": upper[1]/maximum[1],
            }
        stats["by_action"] = by_action
        stats["independently_matches_stored_transfer_audit_values"] = True
        result["transfer"][role] = stats
        evaluation = read_csv(f"{cyc}_evaluation.csv")
        all_evaluation.extend(evaluation)
        result["own_local_forecasts_after_selection"][cyc] = {
            policy: summarize([r for r in evaluation if r["policy"] == policy])
            for policy in sorted({r["policy"] for r in evaluation})
        }
    result["own_local_forecasts_after_selection"]["both_versions_by_policy"] = {
        policy: summarize([r for r in all_evaluation if r["policy"] == policy])
        for policy in sorted({r["policy"] for r in all_evaluation})
    }
    result["own_local_forecasts_qualification_plus_evaluation"] = summarize(all_qualification+all_evaluation)
    result["illustrative_IID_math_not_valid_confidence_bounds_for_r08"] = {
        "one_sided_95pct_upper_exceedance_if_zero_events_IID": {
            str(n): 1 - 0.05**(1/n) for n in [2,6,18,59,299]
        },
        "independent_zero_event_replicates_required_for_target_risk_at_95pct": {
            str(alpha): math.ceil(math.log(0.05)/math.log(1-alpha))
            for alpha in [0.05,0.01,0.001]
        },
    }
    (ROOT/"inputs_manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n")
    (ROOT/"passive_reanalysis.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n")
    with (ROOT/"verified_transfer_metrics.csv").open("w",newline="",encoding="utf-8") as handle:
        writer=csv.writer(handle)
        writer.writerow(["set","action","metric","n","joint_covered","upper","observed_maximum","minimum_observed_slack"])
        for role, data in result["transfer"].items():
            for action, stats in data["by_action"].items():
                for j,metric in enumerate(METRICS):
                    writer.writerow([role,action,metric,stats["planned_observed_rows"],stats["joint_covered"],stats["upper"][j],stats["observed_maximum"][j],stats["minimum_observed_slack"][j]])
    with (ROOT/"verified_policy_coverage.csv").open("w",newline="",encoding="utf-8") as handle:
        writer=csv.writer(handle)
        writer.writerow(["policy","n","joint_covered","joint_exceeded","quality_violation_rows","a0","aE","aS"])
        for policy,stats in result["own_local_forecasts_after_selection"]["both_versions_by_policy"].items():
            writer.writerow([policy,stats["planned_observed_rows"],stats["joint_covered"],stats["joint_exceeded"],stats["quality_violation_rows"],*[stats["action_counts"][a]for a in ["a0","aE","aS"]]])
    print(json.dumps({
        "input_files":len(manifest),
        "qualification_rows":len(all_qualification),
        "evaluation_rows":len(all_evaluation),
        "primary_coverage":result["transfer"]["primary_transfer"]["joint_covered"],
        "post_selection":result["own_local_forecasts_after_selection"]["both_versions_by_policy"],
        "primary_latency_minimum_slacks_ms":{
            a:d["minimum_observed_slack"][1]
            for a,d in result["transfer"]["primary_transfer"]["by_action"].items()
        },
    },ensure_ascii=False,indent=2))

if __name__ == "__main__":
    main()
