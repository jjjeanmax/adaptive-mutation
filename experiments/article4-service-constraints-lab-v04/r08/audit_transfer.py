"""Read-only supplementary audit of the frozen source U2 on new Q1/Q2 data.

No measurement, service, controller, selector, or runner is imported or run.
The original r07 analyzer must first validate the entire new lifecycle. This
audit binds its qualification rows to the unchanged raw files, then separately
compares the preregistered source table and the locally qualified table.
"""
from __future__ import annotations

import argparse
from collections import Counter
from fractions import Fraction
import gzip
import hashlib
import json
import math
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
DEFAULT_SOURCE = HERE / "source_forecast.json"
ACTIONS = ("a0", "aE", "aS")
DEPENDENCIES = ("E", "S", "ES")
METRICS = ("new_errors", "latency_ms", "cpu_pct", "readiness_s")
PLANNED_WINDOWS = 18
PER_ACTION = 6
UNSTARTED = {"not_started_due_to_terminal_calibration",
             "not_started_due_to_terminal_parent_calibration"}
PROVENANCE_KEYS = ("analysis_sha256", "raw_analysis_sha256", "plan_sha256",
                   "protocol_sha256", "registration_sha256", "source_sha256")


class AuditError(ValueError):
    """Incomplete, changed, or inconsistent evidence, not a negative outcome."""


def require(condition, message):
    if not condition:
        raise AuditError(message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def _nonfinite(value):
    raise AuditError("nonfinite JSON value: " + value)


def load_json(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "missing or nonregular file: " + str(path))
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as handle:
        return json.load(handle, object_pairs_hook=_object, parse_constant=_nonfinite)


def typed_equal(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return set(left) == set(right) and all(typed_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(typed_equal(a, b) for a, b in zip(left, right))
    return left == right


def validate_vector(values, name, *, allow_undefined=False):
    require(isinstance(values, list) and len(values) == 4, name + ": expected four components")
    for value in values:
        if allow_undefined and value is None:
            continue
        require(type(value) in (int, float) and math.isfinite(value) and value >= 0,
                name + ": expected a finite nonnegative number")
    return values


def validate_table(table, name):
    require(isinstance(table, dict) and set(table) == set(ACTIONS), name + ": action set differs")
    for action in ACTIONS:
        validate_vector(table[action], name + "/" + action)
    return table


def compare_context(expected, observed):
    """Exact types/keys except the one declared integer-range predicate."""
    require(isinstance(expected, dict) and bool(expected), "source context is absent")
    domain = expected.get("prefix_errors")
    require(domain == {"kind": "integer_range", "minimum": 0, "maximum": 20},
            "source prefix-error domain differs from the frozen r07 definition")
    reasons = []
    if not isinstance(observed, dict):
        return {"match": False, "reasons": ["observed_context_missing_or_not_object"]}
    reasons.extend("missing:" + k for k in sorted(set(expected) - set(observed)))
    reasons.extend("unexpected:" + k for k in sorted(set(observed) - set(expected)))
    for key in sorted(set(expected) & set(observed)):
        if key == "prefix_errors":
            value = observed[key]
            if type(value) is not int or not domain["minimum"] <= value <= domain["maximum"]:
                reasons.append("out_of_domain:prefix_errors")
        elif not typed_equal(expected[key], observed[key]):
            reasons.append("type_or_value_mismatch:" + key)
    return {"match": not reasons, "reasons": reasons}


def comparison(row, upper, expected_context):
    values = validate_vector(row["X"], row["id"] + "/X", allow_undefined=True)
    validate_vector(upper, row["id"] + "/upper")
    context = compare_context(expected_context, row.get("context_observed"))
    undefined = [x is None for x in values]
    # No presentation rounding or tolerance is introduced at the boundary.
    numeric = [None if x is None else Fraction(str(x)) > Fraction(str(u))
               for x, u in zip(values, upper)]
    comparable = numeric if context["match"] else [None] * 4
    return {"id": row["id"], "action": row["action"],
            "dependency": row["dependency"], "repeat": row["repeat"],
            "X": values, "upper": upper, "context_match": context["match"],
            "context_mismatch_reasons": context["reasons"],
            "undefined_components": undefined,
            "numeric_exceedance_components": numeric,
            "comparable_exceedance_components": comparable,
            "passed": context["match"] and not any(undefined) and not any(v is True for v in numeric)}


def comparison_summary(checks):
    by_action = {}
    for action in ACTIONS:
        group = [item for item in checks if item["action"] == action]
        require(len(group) == PER_ACTION, "comparison must retain six windows per action")
        by_action[action] = {
            "planned_windows": PER_ACTION, "observed_windows": len(group),
            "passed_windows": sum(item["passed"] for item in group),
            "context_mismatch_windows": sum(not item["context_match"] for item in group),
            "undefined_windows": sum(any(item["undefined_components"]) for item in group),
            "numeric_exceedance_windows": sum(any(v is True for v in item["numeric_exceedance_components"])
                                              for item in group),
            "comparable_exceedance_windows": sum(any(v is True for v in item["comparable_exceedance_components"])
                                                 for item in group),
            "qualified": all(item["passed"] for item in group),
        }
    return {"planned_windows": PLANNED_WINDOWS, "observed_windows": len(checks),
            "passed_windows": sum(item["passed"] for item in checks),
            "all_actions_qualified": all(x["qualified"] for x in by_action.values()),
            "by_action": by_action, "checks": checks}


def validate_source(source_path, repository_root):
    source_path, repository_root = Path(source_path), Path(repository_root).resolve()
    source = load_json(source_path)
    require(re.fullmatch(r"[0-9a-f]{40}", source.get("source_commit", "")) is not None,
            "source snapshot commit is absent")
    relative = Path(source["source_analysis_path"])
    require(not relative.is_absolute(), "source analysis path must be relative to source_forecast.json")
    report_path = (source_path.parent / relative).resolve()
    require(report_path.is_relative_to(repository_root), "source analysis leaves repository")
    require(sha256(report_path) == source["source_analysis_sha256"], "source analysis hash differs")
    report = load_json(report_path)
    require(report.get("audit_passed") is True and report.get("raw_audit_passed") is True,
            "source analysis was not independently audited")
    require(report.get("stage") == "calibration" and report.get("cycle") == 2,
            "source must be original r07 U2 calibration analysis")
    forecasts = validate_table(source["forecasts"], "source forecasts")
    require(forecasts == report["prospective_forecasts_from_raw"]["reference"],
            "source table differs from the fixed analysis; no rounding or refitting")
    require(source["original_forecast_sha256"] == report["frozen_forecast_sha256"],
            "source original forecast hash differs")
    require(report_path.parts[-4:] == ("analysis_final", "cycle02", "calibration", "summary.json"),
            "unexpected source analysis location")
    plan_path = report_path.parents[3] / "plan.json"
    plan = load_json(plan_path)
    require(sha256(plan_path) == report["plan_sha256"], "source plan hash differs")
    require(typed_equal(source["forecast_context"], plan["forecast_context"]), "source context differs from source plan")
    compare_context(source["forecast_context"], None)
    identity_relative = Path(source["source_identity_path"])
    require(not identity_relative.is_absolute(), "source identity path must be relative")
    identity_path = (source_path.parent / identity_relative).resolve()
    require(identity_path.is_relative_to(repository_root), "source identity leaves repository")
    require(sha256(identity_path) == source["source_identity_sha256"], "source identity analysis hash differs")
    identity_report = load_json(identity_path)
    validate_audited_summary(identity_report, report, stage="all", cycle=None)
    original_ids = identity_report["process_identities_by_stage"]
    original_boots = sorted({row["boot_id"] for row in original_ids.values()})
    require(bool(original_boots) and source["source_boot_ids"] == original_boots,
            "source boot identities differ from the fixed source summary")
    require(original_ids.get("cycle02/calibration") == report["process_run_evidence"]["process_identity"],
            "source calibration process differs from source lifecycle summary")
    return source, report, {"source_forecast_spec_sha256": sha256(source_path),
                            "source_analysis_path": relative.as_posix(),
                            "source_analysis_sha256": sha256(report_path),
                            "source_identity_path": identity_relative.as_posix(),
                            "source_identity_sha256": sha256(identity_path),
                            "source_boot_ids": original_boots,
                            "source_snapshot_commit": source["source_commit"],
                            "source_registration_commit": report.get("source_commit"),
                            "original_forecast_sha256": source["original_forecast_sha256"],
                            "source_plan_sha256": sha256(plan_path)}


def validate_audited_summary(summary, source_report, *, stage=None, cycle=None):
    for flag in ("audit_passed", "raw_audit_passed", "raw_reconstruction_matches"):
        require(summary.get(flag) is True, "r07 independent audit missing or failed: " + flag)
    for key in PROVENANCE_KEYS:
        require(key in source_report and summary.get(key) == source_report[key], "r07 audit provenance differs: " + key)
    if stage is not None:
        require(summary.get("stage") == stage and summary.get("cycle") == cycle,
                "r07 summary stage or version differs")


def validate_qualification_rows(rows, schedule, cycle):
    require(isinstance(rows, list) and len(rows) == PLANNED_WINDOWS, "qualification must contain all 18 windows")
    require(isinstance(schedule, list) and len(schedule) == PLANNED_WINDOWS, "qualification manifest must assign 18 windows")
    expected_ids = {f"r07-c{cycle:02d}-qualification-{i:03d}" for i in range(PLANNED_WINDOWS)}
    ids = [row.get("id") for row in rows]
    require(len(set(ids)) == PLANNED_WINDOWS and set(ids) == expected_ids, "missing, duplicate, or foreign qualification episode IDs")
    assigned = {spec.get("id"): spec for spec in schedule}
    require(len(assigned) == PLANNED_WINDOWS and set(assigned) == expected_ids, "manifest episode IDs differ")
    cells = Counter((row.get("action"), row.get("dependency"), row.get("repeat")) for row in rows)
    expected_cells = Counter((a, d, r) for a in ACTIONS for d in DEPENDENCIES for r in range(2))
    require(cells == expected_cells, "qualification action/dependency/repeat cells differ")
    for row in rows:
        spec = assigned[row["id"]]
        require(type(row.get("repeat")) is int and type(row.get("cycle")) is int,
                "qualification cell identifiers must retain integer types")
        require(row.get("cycle") == cycle and row.get("policy") == "fixed"
                and row.get("load") == "reference", "qualification row has another stage policy/version/load")
        for field in ("action", "dependency", "repeat", "cycle", "policy", "load"):
            require(typed_equal(row.get(field), spec.get(field)), "qualification row differs from assigned " + field)
        require(row.get("valid_data") is True and row.get("validation_errors") == [],
                "qualification includes a raw-audit failure")
    return assigned


def qualification_audit(evidence, full_summary, source, source_report, cycle):
    key = f"cycle{cycle:02d}/qualification"
    status = full_summary["stage_status"][key]
    require(status.get("planned") == PLANNED_WINDOWS, "qualification planned denominator differs")
    data_base = evidence / "data" / f"cycle{cycle:02d}"
    raw_dir = data_base / "qualification"
    analysis_dir = evidence / "analysis_final" / key
    if status.get("observed") == 0:
        require(status.get("status") in UNSTARTED, "unobserved qualification is not a recorded terminal consequence")
        require(not raw_dir.exists() and not analysis_dir.exists(), "unobserved qualification has measurement or analysis artifacts")
        return {"stage": key, "status": "not_observed", "reason": status["status"],
                "planned_windows": PLANNED_WINDOWS, "observed_windows": 0,
                "fixed_source_transfer": None, "local_qualification": None,
                "all_actions_qualified": None}
    require(status.get("observed") == PLANNED_WINDOWS and status.get("status") == "qualification_frozen",
            "incomplete qualification is an evidence failure, not a negative transfer outcome")
    report_path, rows_path = analysis_dir / "summary.json", analysis_dir / "episodes.json"
    report, rows = load_json(report_path), load_json(rows_path)
    validate_audited_summary(report, source_report, stage="qualification", cycle=cycle)
    require(report.get("windows") == PLANNED_WINDOWS, "stage summary window count differs")
    manifest_path = raw_dir / "run_manifest.json"
    require(sha256(manifest_path) == report["stage_manifest_sha256"], "qualification manifest hash differs")
    manifest = load_json(manifest_path)
    require(manifest.get("stage") == "qualification" and manifest.get("cycle") == cycle
            and manifest.get("run_status") == "completed" and manifest.get("completed_episodes") == PLANNED_WINDOWS,
            "qualification raw manifest is not complete")
    assigned = validate_qualification_rows(rows, manifest.get("schedule"), cycle)
    expected_files = {f"episode-{i:03d}.json.gz" for i in range(PLANNED_WINDOWS)}
    require(set(report["episode_sha256"]) == expected_files, "qualified raw hash set differs")
    require({p.name for p in raw_dir.iterdir()} == expected_files | {"run_manifest.json"},
            "missing or extra files in qualification data")
    forecasts_path = data_base / "forecasts.json"
    require(sha256(forecasts_path) == report["forecast_sha256"], "local forecast hash differs")
    frozen = load_json(forecasts_path)
    local_table = validate_table(frozen["by_load"]["reference"], "local forecasts")
    local_context = frozen["context"]
    require(typed_equal(local_context, source["forecast_context"]), "local qualified context differs from frozen experimental context")
    linked_hashes = {}
    for row in rows:
        index = int(row["id"].rsplit("-", 1)[1])
        filename = f"episode-{index:03d}.json.gz"
        raw_path = raw_dir / filename
        digest = sha256(raw_path)
        require(digest == report["episode_sha256"][filename], "raw episode hash differs: " + filename)
        raw = load_json(raw_path)
        require(raw.get("id") == row["id"] and raw.get("spec") == assigned[row["id"]], "raw episode assignment differs")
        for field in ("action", "X", "context_observed", "spent_errors", "forecast"):
            require(typed_equal(raw.get(field), row.get(field)), "derived qualification row differs from raw " + field)
        require(row["forecast"] == local_table[row["action"]], "row refers to a different local forecast")
        require(row.get("undefined_components") == [x is None for x in row["X"]], "undefined flags differ from measured components")
        linked_hashes[row["id"]] = {"path": raw_path.relative_to(evidence).as_posix(), "sha256": digest}
    source_checks = [comparison(row, source["forecasts"][row["action"]], source["forecast_context"])
                     for row in sorted(rows, key=lambda x: x["id"])]
    local_checks = [comparison(row, local_table[row["action"]], local_context)
                    for row in sorted(rows, key=lambda x: x["id"])]
    local = comparison_summary(local_checks)
    recorded = report["qualification_recomputed"]
    require(recorded["V_qualified"] == {a: local["by_action"][a]["qualified"] for a in ACTIONS},
            "local qualification does not agree with the independent r07 audit")
    for action in ACTIONS:
        require(recorded["by_action"][action]["observations"] == PER_ACTION
                and recorded["by_action"][action]["passed_count"] == local["by_action"][action]["passed_windows"],
                "local qualification observation counts differ")
    local["interpretation"] = ("qualification of the locally calibrated U" + str(cycle)
                               + " on these same windows; not independent evidence of comparative superiority")
    return {"stage": key, "status": "observed", "planned_windows": PLANNED_WINDOWS,
            "observed_windows": PLANNED_WINDOWS,
            "fixed_source_transfer": comparison_summary(source_checks),
            "local_qualification": local,
            "evidence": {"stage_manifest_sha256": sha256(manifest_path),
                         "analysis_summary_sha256": sha256(report_path),
                         "analysis_episodes_sha256": sha256(rows_path),
                         "local_forecast_sha256": sha256(forecasts_path),
                         "raw_episodes": linked_hashes}}


def functional_outcome(summary):
    value = summary["version_readmission_outcomes"]
    require(value.get("primary_planned_histories") == 2, "functional endpoint planned denominator differs")
    count = value.get("strict_primary_positive_histories")
    require(type(count) is int and 0 <= count <= 2, "functional endpoint numerator is invalid")
    require(value.get("assigned_lifecycle_fully_accounted") is True, "functional lifecycle is incomplete")
    histories = value.get("primary_histories", {})
    require(set(histories) == {"E_more|challenge|readmit", "S_more|challenge|readmit"},
            "functional primary history set differs")
    require(all(type(row.get("strict_primary_positive")) is bool for row in histories.values())
            and count == sum(row["strict_primary_positive"] for row in histories.values()),
            "functional numerator differs from primary histories")
    return {"status": "observed" if value["both_version_evaluations_complete"] else "terminal_lifecycle",
            "planned_histories": 2, "strict_positive_histories": count,
            "primary_histories": histories,
            "interpretation": "original r07 functional endpoint on the new node; no requirement that the observed numerator equal two"}


def audit_transfer(evidence, source_path=DEFAULT_SOURCE, *, repository_root=None):
    evidence, source_path = Path(evidence).resolve(), Path(source_path).resolve()
    root = Path(repository_root) if repository_root is not None else HERE.parents[2]
    source, source_report, anchor = validate_source(source_path, root)
    summary_path = evidence / "analysis_final" / "summary.json"
    summary = load_json(summary_path)
    validate_audited_summary(summary, source_report, stage="all", cycle=None)
    require(summary.get("assigned_lifecycle_fully_accounted") is True,
            "the complete or terminal new lifecycle must first pass the original r07 analyzer")
    environment_path = evidence / "environment.json"
    environment = load_json(environment_path)
    require(isinstance(environment, dict) and bool(environment), "environment provenance is absent")
    original_identity = source_report["process_run_evidence"]["process_identity"]
    identities = summary["process_identities_by_stage"]
    require(bool(identities) and all(isinstance(v, dict) and v.get("boot_id") for v in identities.values()),
            "new process origin is absent")
    new_boots = {v["boot_id"] for v in identities.values()}
    require(len(new_boots) == 1, "linked stages must run on one new kernel instance")
    require(not new_boots.intersection(source["source_boot_ids"]),
            "source and target share a recorded kernel boot identity")
    require(environment.get("host", {}).get("boot_id") in new_boots,
            "environment boot identity differs from measured processes")
    require(environment.get("source_boot_ids") == source["source_boot_ids"]
            and environment.get("separate_boot_observed") is True,
            "environment does not confirm the registered source/target separation")
    github = environment.get("github", {})
    require((github.get("actions") is True or github.get("actions") == "true")
            and github.get("runner_environment") == "github-hosted",
            "environment is not a recorded GitHub-hosted Actions job")
    require(type(github.get("run_attempt")) in (int, str) and str(github["run_attempt"]) == "1",
            "environment is a retry rather than the assigned first attempt")
    primary = qualification_audit(evidence, summary, source, source_report, 1)
    secondary = qualification_audit(evidence, summary, source, source_report, 2)
    primary["role"] = "primary fixed-source transfer check on first target qualification"
    secondary["role"] = "secondary fixed-source transfer check; never added to primary denominator"
    return {"schema": "r08-fixed-source-transfer-audit-v1", "audit_passed": True,
            "new_physical_windows_created": 0, "source": anchor,
            "input_binding": {"r07_analysis_summary_sha256": sha256(summary_path),
                              "environment_sha256": sha256(environment_path),
                              "source_process_identity": original_identity,
                              "target_process_identities_by_stage": identities,
                              "different_kernel_boot_identity": True,
                              "physical_hardware_independence_established": False},
            "functional_readmission": functional_outcome(summary),
            "primary_transfer": primary, "secondary_transfer": secondary,
            "metric_order": list(METRICS),
            "limitations": ["Primary transfer denominator stays 18 windows, six per action.",
                            "Context mismatch, undefined values and numerical exceedances are separate outcomes.",
                            "Numerical comparisons with mismatched context are diagnostic, not comparable forecast failures.",
                            "Qualification is a finite dependent-window check, not a probability guarantee.",
                            "Local qualification uses the same Q windows and does not establish independent superiority.",
                            "A terminal branch before qualification is not_observed, not a failed transfer test."]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--source-forecast", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    destination = args.out or args.evidence / "transfer_audit.json"
    require(not destination.resolve().is_relative_to((args.evidence / "data").resolve()),
            "supplementary output must not overwrite raw evidence")
    require(not destination.resolve().is_relative_to((args.evidence / "analysis_final").resolve()),
            "supplementary output must not overwrite independent r07 analysis")
    try:
        report = audit_transfer(args.evidence, args.source_forecast)
    except (AuditError, OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(json.dumps({"audit_passed": False, "classification": "technical_evidence_failure",
                          "error": type(error).__name__ + ": " + str(error)}, ensure_ascii=False))
        return 1
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write("\n")
    print(json.dumps({"audit_passed": True, "report": str(destination),
                      "primary_transfer_status": report["primary_transfer"]["status"],
                      "primary_planned_windows": PLANNED_WINDOWS,
                      "functional_positive_histories": report["functional_readmission"]["strict_positive_histories"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
