"""Read-only r04 lifecycle supplement, added after terminal calibration 1.

The original plan, six registered programs, thresholds, forecasts and raw data
are never modified. The frozen independent auditor supplies all measurement,
selection, qualification and history checks. This entry point distinguishes
valid raw observations from an inadmissible calibration and permits the second
already assigned cycle after that terminal state. It is not a new experiment,
a new calibration rule, an overwrite of the original failure, or a retry.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE/"analyze.py"
_spec = importlib.util.spec_from_file_location("r04_unchanged_independent_auditor", ORIGINAL)
a = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a)
base = a.base


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_supplement_registration(data, next_calibration):
    path = HERE/"lifecycle_registration.json"
    receipt = base.load_json(path)
    require(re.fullmatch(r"[0-9a-f]{40}", receipt.get("commit", "")),
            "missing published lifecycle correction commit")
    expected = {
        "supplement_sha256": base.sha(Path(__file__)),
        "correction_sha256": base.sha(HERE/"LIFECYCLE_CORRECTION_RU.md"),
        "first_calibration_manifest_sha256": base.sha(data/"cycle01/calibration/run_manifest.json"),
    }
    for key, value in expected.items():
        require(receipt.get(key) == value, "lifecycle correction registration differs: "+key)
    prior = base.load_json(data/"cycle01/calibration/run_manifest.json")
    require(a.time_value(prior["finished_utc"]) <= a.time_value(receipt["registered_utc"]),
            "post-outcome lifecycle correction incorrectly predates calibration 1")
    require(a.time_value(receipt["registered_utc"]) <= a.time_value(next_calibration["started_utc"]),
            "cycle 2 began before publication/registration of the lifecycle correction")
    return {**receipt, "receipt_sha256": base.sha(path)}


def absence_after_terminal(data):
    prohibited = ["forecasts.json", "qualification.json", "qualification", "evaluation"]
    present = [name for name in prohibited if (data/name).exists()]
    require(not present, "terminal calibration has forbidden later outputs: "+", ".join(present))
    return {name: False for name in prohibited}


def eligible_calibration(rows, plan):
    """The unchanged registered formula remains the sole eligibility test."""
    try:
        upper = a.recompute_forecasts(rows, plan)
    except ValueError as error:
        return False, str(error), None
    return True, None, upper


def audit_cycle(data_root, cycle, stage, plan, hashes, registration):
    current = data_root/f"cycle{cycle:02d}"
    stages = ["calibration"]
    if stage in ("qualification", "evaluation"):
        stages.append("qualification")
    if stage == "evaluation":
        stages.append("evaluation")
    datasets = {"pilot": a.checked_stage(data_root, "pilot", plan, hashes, 0, registration)}
    datasets.update({name: a.checked_stage(current, name, plan, hashes, cycle, registration) for name in stages})
    a.check_stage_separation(datasets)
    pids = [d["service_pid"] for d in datasets.values()]
    require(len(pids) == len(set(pids)), "registered fresh service stages reused a process identity")
    reconstructed, frozen, qualified = {}, None, None
    for name in ["pilot", *stages]:
        dataset = datasets[name]
        if name in ("qualification", "evaluation") and frozen is None:
            frozen = a.check_frozen(current, plan, hashes, datasets["calibration"], reconstructed["calibration"], cycle)
        if name == "evaluation":
            qualified = a.check_qualification(current, plan, hashes, datasets["qualification"],
                                               reconstructed["qualification"], frozen, cycle)
        forecast_sha = base.sha(current/"forecasts.json") if name in ("qualification", "evaluation") else None
        qualification_sha = base.sha(current/"qualification.json") if name == "evaluation" else None
        require(dataset["manifest"].get("forecast_sha256") == forecast_sha
                and dataset["manifest"].get("qualification_sha256") == qualification_sha,
                name+": table/mask identity differs from the frozen source")
        if name in ("qualification", "evaluation"):
            require(a.time_value(frozen["created_utc"]) <= a.time_value(dataset["manifest"]["started_utc"]),
                    name+": measurements preceded forecast freeze")
        if name == "evaluation":
            require(a.time_value(qualified["created_utc"]) <= a.time_value(dataset["manifest"]["started_utc"]),
                    "evaluation preceded qualification freeze")
        for row in dataset["records"]:
            require(row.get("forecast_sha256") == forecast_sha and row.get("qualification_sha256") == qualification_sha,
                    name+": episode forecast/mask identity differs")
            if name != "evaluation":
                require(row["V_before"] == a.empty_mask() and row["V_after"] == a.empty_mask()
                        and row["previous_own_episode_id"] is None and row["previous_mask_update_ns"] is None
                        and row["history_key"] is None,
                        name+": fixed action used carried historical state")
        reconstructed[name] = a.reconstruct_stage(dataset, plan,
                                                 frozen if name in ("qualification", "evaluation") else None)
    eligible, ineligible_reason, prospective = eligible_calibration(reconstructed["calibration"], plan)
    terminal = not eligible
    if terminal:
        require(stage == "calibration", "an inadmissible calibration cannot be followed by qualification or evaluation")
        absent = absence_after_terminal(current)
    else:
        absent = None
    rows = reconstructed[stage]
    trace = final_masks = None
    if stage == "evaluation":
        trace, final_masks = a.check_histories(rows, qualified, datasets["evaluation"]["manifest"])
    overall = a.summarize(rows)
    out_of_context = [{"id": r["id"], "action": r["action"], "spent_errors": r["spent_errors"],
                       "context_mismatch_reasons": r["context_mismatch_reasons"], "X": r["X"],
                       "prefix_error_indices": r["prefix_error_indices"]}
                      for r in reconstructed["calibration"] if not r["context_match"]]
    undefined = [{"id": r["id"], "X": r["X"]} for r in reconstructed["calibration"]
                 if any(v is None for v in r["X"])]
    summary = {
        "stage": stage, "cycle": cycle,
        "audit_passed": True, "raw_audit_passed": True, "windows": len(rows),
        "forecast_build_eligible": eligible,
        "terminal_calibration": terminal,
        "lifecycle_status": "terminal_calibration_ineligible" if terminal else "completed_"+stage,
        "forecast_build_refusal": ineligible_reason,
        "later_stages_absent_after_terminal": absent,
        "calibration_out_of_context": out_of_context,
        "calibration_undefined_metrics": undefined,
        "calibration_positive_prefix_error_windows": sum(r["spent_errors"] > 0 for r in reconstructed["calibration"]),
        "calibration_complete_windows": len(reconstructed["calibration"]),
        "source_commit": registration["commit"], "source_sha256": hashes,
        "registration_sha256": base.sha(HERE/"registration.json"),
        "plan_sha256": base.sha(HERE/"plan.json"), "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
        "original_analysis_sha256": base.sha(ORIGINAL), "raw_analysis_sha256": base.sha(a.BASE_PATH),
        "supplement_sha256": base.sha(Path(__file__)),
        "lifecycle_correction_sha256": base.sha(HERE/"LIFECYCLE_CORRECTION_RU.md"),
        "stage_manifest_sha256": datasets[stage]["manifest_sha256"],
        "episode_sha256": datasets[stage]["hashes"],
        "service_pid_by_stage": {name: dataset["service_pid"] for name, dataset in datasets.items()},
        "started_utc": datasets[stage]["manifest"]["started_utc"],
        "finished_utc": datasets[stage]["manifest"]["finished_utc"],
        "raw_reconstruction_matches": True, "data_stages_disjoint": True,
        "overall": overall,
        "interpretation": "Raw-data validity and permission to build a forecast are separate. No calibration criterion or observation is removed.",
        "post_outcome_accounting_correction": True,
    }
    if eligible and stage == "calibration":
        summary["prospective_forecasts_from_raw"] = prospective
    if stage == "qualification":
        summary["qualification_recomputed"] = a.recompute_qualification(rows, frozen)
        if (current/"qualification.json").exists():
            qualified = a.check_qualification(current, plan, hashes, datasets["qualification"], rows, frozen, cycle)
            summary["frozen_qualification_matches"] = True
    if frozen:
        summary["forecast_sha256"] = base.sha(current/"forecasts.json")
    if qualified:
        summary["qualification_sha256"] = base.sha(current/"qualification.json")
    if stage == "evaluation":
        summary.update(V_qualified=qualified["V_qualified"], final_historical_masks=final_masks,
                       qualification_recomputed=a.recompute_qualification(reconstructed["qualification"], frozen),
                       by_policy={policy: a.summarize([r for r in rows if r["policy"] == policy]) for policy in a.POLICIES},
                       by_mode={mode: a.summarize([r for r in rows if r["mode"] == mode]) for mode in ("nominal", "challenge")},
                       by_mode_policy={mode: {policy: a.summarize([r for r in rows if r["mode"] == mode and r["policy"] == policy])
                                              for policy in a.POLICIES} for mode in ("nominal", "challenge")},
                       by_history={key: a.summarize([r for r in rows if r["history_key"] == key]) for key in final_masks})
        summary["monitor_live_revocation_observed"] = any(r["mask_revoked"] for r in rows if r["policy"] == "monitor")
        summary["monitor_post_revocation_decisions_observed"] = sum(r["follows_own_revocation"] for r in rows if r["policy"] == "monitor")
    # The original failure is evidence, retained in its original path.
    old_failure = HERE/"analysis"/f"cycle{cycle:02d}"/stage/"audit_failure.json"
    if old_failure.exists():
        summary["original_audit_failure_preserved"] = {
            "path": str(old_failure.relative_to(HERE)), "sha256": base.sha(old_failure),
            "content": base.load_json(old_failure),
        }
    return summary, rows, trace, datasets


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=HERE/"data")
    parser.add_argument("--cycle", type=int, choices=(1, 2), required=True)
    parser.add_argument("--stage", choices=("calibration", "qualification", "evaluation"), required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    out = args.out or HERE/"analysis_lifecycle"/f"cycle{args.cycle:02d}"/args.stage
    # Do not silently overwrite the frozen auditor's refusal report.
    require(out.resolve() != (HERE/"analysis"/f"cycle{args.cycle:02d}"/args.stage).resolve(),
            "lifecycle outputs must have a separate path from original analyzer outputs")
    out.mkdir(parents=True, exist_ok=True)
    try:
        plan = base.load_json(HERE/"plan.json")
        hashes, registration = a.check_plan_and_sources(plan)
        summary, rows, trace, datasets = audit_cycle(args.data, args.cycle, args.stage, plan, hashes, registration)
        if args.cycle == 2:
            prior_eval = args.data/"cycle01/evaluation/run_manifest.json"
            prior_stage = "evaluation" if prior_eval.exists() else "calibration"
            prior_summary, prior_rows, prior_trace, prior_datasets = audit_cycle(args.data, 1, prior_stage, plan, hashes, registration)
            require(prior_stage == "evaluation" or prior_summary["terminal_calibration"],
                    "cycle 1 has neither complete evaluation nor a valid terminal calibration")
            prior_last = prior_datasets[prior_stage]["manifest"]
            next_first = datasets["calibration"]["manifest"]
            require(a.time_value(prior_last["finished_utc"]) < a.time_value(next_first["started_utc"]),
                    "cycle 2 does not strictly follow the completed or terminal first cycle")
            prior_pids = {d["service_pid"] for name, d in prior_datasets.items() if name != "pilot"}
            require(not any(d["service_pid"] in prior_pids for name,d in datasets.items() if name != "pilot"),
                    "cycle 2 reused the process identity of cycle 1")
            prior_ids = {row["id"] for ds in prior_datasets.values() for row in ds["records"] if row["spec"]["cycle"] != 0}
            next_ids = {row["id"] for ds in datasets.values() for row in ds["records"] if row["spec"]["cycle"] != 0}
            require(not prior_ids.intersection(next_ids), "cycles reused episode identities")
            if prior_summary["terminal_calibration"]:
                supplement_receipt = check_supplement_registration(args.data, next_first)
                summary["lifecycle_registration"] = supplement_receipt
            summary["previous_cycle_lifecycle"] = {
                "status": prior_summary["lifecycle_status"],
                "raw_audit_passed": prior_summary["raw_audit_passed"],
                "calibration_complete_windows": prior_summary["calibration_complete_windows"],
                "calibration_positive_prefix_error_windows": prior_summary["calibration_positive_prefix_error_windows"],
                "forecast_build_eligible": prior_summary["forecast_build_eligible"],
                "forecast_build_refusal": prior_summary["forecast_build_refusal"],
                "later_stages_absent_after_terminal": prior_summary["later_stages_absent_after_terminal"],
                "last_finished_utc": prior_last["finished_utc"],
                "next_calibration_started_utc": next_first["started_utc"],
                "last_manifest_sha256": prior_datasets[prior_stage]["manifest_sha256"],
                "full_raw_reconstruction_performed": True,
            }
        base.write_json(out/"summary.json", summary)
        base.write_json(out/"episodes.json", rows)
        a.write_rows_csv(out/"episodes.csv", rows)
        if trace is not None:
            base.write_json(out/"trajectories.json", trace)
        (out/"audit_failure.json").unlink(missing_ok=True)
        print(json.dumps({"raw_audit_passed": True, "stage": args.stage, "cycle": args.cycle,
                          "windows": len(rows), "forecast_build_eligible": summary["forecast_build_eligible"],
                          "lifecycle_status": summary["lifecycle_status"],
                          "summary": str(out/"summary.json")}, ensure_ascii=False))
        return 0
    except Exception as error:
        failure = {"raw_audit_passed": False, "audit_passed": False, "cycle": args.cycle,
                   "stage": args.stage, "error": type(error).__name__+": "+str(error)}
        base.write_json(out/"audit_failure.json", failure)
        print(json.dumps(failure, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
