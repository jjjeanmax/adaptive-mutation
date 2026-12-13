"""Final read-only audit of the actually completed r04 pilot and calibrations.

Added after the two measured calibrations. Original plan, six registered
programs, both registrations, raw records and earlier audit failures remain
unchanged. Calls the frozen independent checked_stage/reconstruct_stage and
recompute_forecasts functions. A numeric PID is not assumed to be globally
unique between separate CLI invocations. metadata.begin_ns is an episode-reset
marker, not an OS process-birth timestamp, and is never relabelled as one.
No physical service, measurements, selector or controller is imported or run.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE/"analyze.py"
_spec = importlib.util.spec_from_file_location("r04_frozen_final_calibration_auditor", ORIGINAL)
a = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a)
base = a.base


def require(condition, message):
    if not condition:
        raise ValueError(message)


def no_later_cycle_outputs(data):
    names = ("forecasts.json", "qualification.json", "qualification", "evaluation")
    state = {name: (data/name).exists() for name in names}
    require(not any(state.values()), "terminal calibration has later outputs: "+str(state))
    return state


def source_lifecycle_receipt(data, first, second):
    receipt_path = HERE/"lifecycle_registration.json"
    receipt = base.load_json(receipt_path)
    require(re.fullmatch(r"[0-9a-f]{40}", receipt.get("commit", "")), "lifecycle correction commit is missing")
    expected = {
        "supplement_sha256": base.sha(HERE/"analysis_lifecycle.py"),
        "correction_sha256": base.sha(HERE/"LIFECYCLE_CORRECTION_RU.md"),
        "first_calibration_manifest_sha256": base.sha(data/"cycle01/calibration/run_manifest.json"),
    }
    for key, value in expected.items():
        require(receipt.get(key) == value, "unchanged lifecycle receipt differs: "+key)
    registered = a.time_value(receipt["registered_utc"])
    require(a.time_value(first["manifest"]["finished_utc"]) <= registered
            <= a.time_value(second["manifest"]["started_utc"]),
            "lifecycle correction was not registered between the two calibration stages")
    return {**receipt, "receipt_sha256": base.sha(receipt_path)}


def inspect_run_markers(dataset):
    """Check episode timing; do not infer OS process identity from reset time."""
    markers = []
    for row in dataset["records"]:
        metadata = row["metadata"]
        begin = [e for e in row["server"]["events"] if e["event"] == "episode_begin"]
        require(len(begin) == 1, "episode must have exactly one server begin event")
        reset_ns = metadata.get("begin_ns")
        require(isinstance(reset_ns, int) and not isinstance(reset_ns, bool), "missing reset marker")
        require(reset_ns <= begin[0]["monotonic_ns"] <= row["start_ns"],
                "reset, episode begin and scheduled operation origin are out of order")
        require(metadata.get("generation") == 0 and metadata.get("ready") is True,
                "reset does not establish the fixed initial state")
        require(row["server"]["metadata"].get("pid") == metadata.get("pid"),
                "reported service PID changes within an episode")
        markers.append({"episode_id": row["id"], "reset_marker_ns": reset_ns,
                        "server_episode_begin_ns": begin[0]["monotonic_ns"],
                        "scheduled_start_ns": row["start_ns"], "observation_end_ns": row["mask_update_ns"]})
    return {
        "reported_service_pid": dataset["service_pid"],
        "first_initial_endpoint": dataset["records"][0]["metadata"]["endpoint"],
        "first_directory_endpoint": dataset["records"][0]["metadata"]["directory"],
        "first_episode_marker": markers[0], "last_episode_marker": markers[-1],
        "per_episode_markers": markers,
        "begin_ns_meaning": "clear_observations after reset; not process birth",
        "os_process_birth_timestamp_recorded": False,
        "cross_invocation_pid_uniqueness_required": False,
        "separate_launch_basis": "Registered runner constructs ServiceProcess() and calls start() for each measured CLI stage; service.start uses a new multiprocessing Process. Stage logs are chronologically disjoint. OS process identity is not proven by a PID number alone.",
    }


def preserved_failures():
    paths = [HERE/"analysis/cycle01/calibration/audit_failure.json",
             HERE/"analysis/cycle01/calibration/summary.json",
             HERE/"analysis_lifecycle/cycle02/calibration/audit_failure.json"]
    records = []
    for path in paths:
        require(path.exists(), "required earlier failure evidence is absent: "+str(path))
        records.append({"path": str(path.relative_to(HERE)), "sha256": base.sha(path),
                        "content": base.load_json(path)})
    return records


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=HERE/"data")
    parser.add_argument("--out", type=Path, default=HERE/"analysis_final")
    args = parser.parse_args(argv)
    require(not args.out.resolve().is_relative_to(args.data.resolve()), "analysis output must not overwrite raw data")
    args.out.mkdir(parents=True, exist_ok=True)
    try:
        plan = base.load_json(HERE/"plan.json")
        hashes, registration = a.check_plan_and_sources(plan)
        definitions = [("pilot", 0, "pilot", args.data),
                       ("cycle01/calibration", 1, "calibration", args.data/"cycle01"),
                       ("cycle02/calibration", 2, "calibration", args.data/"cycle02")]
        datasets, reconstructed = {}, {}
        all_ids, all_requests, all_file_hashes = set(), set(), set()
        previous_finish = None
        for key, cycle, stage, data in definitions:
            ds = a.checked_stage(data, stage, plan, hashes, cycle, registration)
            if previous_finish is not None:
                require(a.time_value(ds["manifest"]["started_utc"]) > previous_finish,
                        "measured stages overlap or are reordered")
            previous_finish = a.time_value(ds["manifest"]["finished_utc"])
            require(ds["manifest"].get("forecast_sha256") is None
                    and ds["manifest"].get("qualification_sha256") is None,
                    "a fixed pilot/calibration unexpectedly uses a fitted table or mask")
            stage_requests = set()
            for row in ds["records"]:
                require(row["id"] not in all_ids, "duplicate episode across stages")
                all_ids.add(row["id"])
                require(row.get("forecast_sha256") is None and row.get("qualification_sha256") is None,
                        "fixed episode used a fitted table or qualification")
                require(row["V_before"] == a.empty_mask() and row["V_after"] == a.empty_mask()
                        and row["previous_own_episode_id"] is None and row["previous_mask_update_ns"] is None
                        and row["history_key"] is None,
                        "fixed episode used carried policy history")
                stage_requests.update(e["request_id"] for e in row["server"]["events"] if "request_id" in e)
            require(not stage_requests.intersection(all_requests), "request IDs were reused between stages")
            all_requests |= stage_requests
            file_hashes = set(ds["hashes"].values())
            require(len(file_hashes) == len(ds["hashes"]) and not file_hashes.intersection(all_file_hashes),
                    "raw observation archives were reused")
            all_file_hashes |= file_hashes
            datasets[key] = ds
            reconstructed[key] = a.reconstruct_stage(ds, plan, None)
        require(len(all_ids) == 75, "final outcome audit requires exactly the actual 3+36+36 observations")
        receipt = source_lifecycle_receipt(args.data, datasets["cycle01/calibration"], datasets["cycle02/calibration"])
        failures = preserved_failures()
        common = {
            "audit_passed": True, "raw_audit_passed": True, "raw_reconstruction_matches": True,
            "plan_sha256": base.sha(HERE/"plan.json"), "protocol_sha256": base.sha(HERE/"PROTOCOL_RU.md"),
            "source_sha256": hashes, "source_commit": registration["commit"],
            "registration_sha256": base.sha(HERE/"registration.json"),
            "original_analysis_sha256": base.sha(ORIGINAL), "raw_analysis_sha256": base.sha(a.BASE_PATH),
            "first_supplement_sha256": base.sha(HERE/"analysis_lifecycle.py"),
            "final_analysis_sha256": base.sha(Path(__file__)),
            "final_analysis_correction_sha256": base.sha(HERE/"FINAL_ANALYSIS_CORRECTION_RU.md"),
            "post_outcome_accounting_correction": True,
            "correction_scope": "Terminal calibration is a valid negative outcome; numeric PIDs need not be unique across separate process invocations. No forecast, QoS or qualification criterion changes.",
            "earlier_failures_preserved": failures,
            "no_forecast_was_built": True, "no_qualification_was_executed": True,
            "no_evaluation_was_executed": True,
        }
        stage_status, reports = {}, {}
        for key, cycle, stage, data in definitions:
            ds, rows = datasets[key], reconstructed[key]
            marker_evidence = inspect_run_markers(ds)
            summary = {**common, "stage": stage, "cycle": cycle, "windows": len(rows),
                       "stage_manifest_sha256": ds["manifest_sha256"], "episode_sha256": ds["hashes"],
                       "started_utc": ds["manifest"]["started_utc"], "finished_utc": ds["manifest"]["finished_utc"],
                       "service_run_evidence": marker_evidence, "overall": a.summarize(rows)}
            require(summary["overall"]["challenge_assigned_windows"] == 0
                    and summary["overall"]["challenge_applied_windows"] == 0,
                    "pilot/calibration unexpectedly contains a controlled perturbation")
            if cycle:
                try:
                    a.recompute_forecasts(rows, plan)
                except ValueError as error:
                    refusal = str(error)
                else:
                    raise ValueError("this final terminal-outcome audit cannot silently classify an eligible calibration as failed")
                out_of_context = [{"id":r["id"],"action":r["action"],"spent_errors":r["spent_errors"],
                                   "context_mismatch_reasons":r["context_mismatch_reasons"],"X":r["X"],
                                   "prefix_error_indices":r["prefix_error_indices"]} for r in rows if not r["context_match"]]
                undefined = [{"id":r["id"],"X":r["X"]} for r in rows if any(v is None for v in r["X"])]
                summary.update(forecast_build_eligible=False, terminal_calibration=True,
                               lifecycle_status="terminal_calibration_ineligible", forecast_build_refusal=refusal,
                               later_stages_absent_after_terminal=no_later_cycle_outputs(data),
                               calibration_complete_windows=len(rows), calibration_out_of_context=out_of_context,
                               calibration_undefined_metrics=undefined,
                               calibration_positive_prefix_error_windows=sum(r["spent_errors"]>0 for r in rows))
                if cycle == 2:
                    summary["lifecycle_registration"] = receipt
                    summary["previous_cycle_lifecycle"] = {
                        "status":"terminal_calibration_ineligible", "raw_audit_passed":True,
                        "last_finished_utc":datasets["cycle01/calibration"]["manifest"]["finished_utc"],
                        "next_calibration_started_utc":ds["manifest"]["started_utc"],
                        "full_raw_reconstruction_performed":True,
                    }
                stage_status[key] = {"planned":36,"observed":36,"status":"terminal_calibration_ineligible"}
                for later,n in (("qualification",18),("evaluation",72)):
                    stage_status[f"cycle{cycle:02d}/{later}"] = {"planned":n,"observed":0,"status":"not_started_due_to_terminal_calibration"}
            else:
                summary.update(forecast_build_eligible=None, terminal_calibration=False,
                               lifecycle_status="completed_technical_pilot")
                stage_status[key] = {"planned":3,"observed":3,"status":"completed_technical_pilot"}
            target = args.out/key
            target.mkdir(parents=True, exist_ok=True)
            base.write_json(target/"summary.json",summary)
            base.write_json(target/"episodes.json",rows)
            a.write_rows_csv(target/"episodes.csv",rows)
            reports[key] = summary
        all_rows = [r for key,_,_,_ in definitions for r in reconstructed[key]]
        calibration_rows = reconstructed["cycle01/calibration"]+reconstructed["cycle02/calibration"]
        final = {**common, "analysis_created_utc":datetime.now(timezone.utc).isoformat(),
                 "planned_windows":255,"observed_windows":75,"unexecuted_due_to_terminal_calibration":180,
                 "technical_pilot_windows":3,"calibration_windows":72,"qualification_windows":0,"evaluation_windows":0,
                 "stage_status":stage_status,"overall_including_technical_pilot":a.summarize(all_rows),
                 "calibration_only":a.summarize(calibration_rows),
                 "observed_pid_sequence":[datasets[key]["service_pid"] for key,_,_,_ in definitions],
                 "pid_sequence_is_not_a_global_process_identity":True,
                 "raw_observation_stages_disjoint":True,"lifecycle_registration":receipt,
                 "cycles":{str(c):{k:reports[f'cycle{c:02d}/calibration'][k] for k in (
                     "raw_audit_passed","forecast_build_eligible","terminal_calibration","lifecycle_status",
                     "forecast_build_refusal","calibration_positive_prefix_error_windows","calibration_out_of_context")}
                     for c in (1,2)},
                 "limits_of_conclusion":["Neither cycle reached forecast freeze, qualification, policy evaluation or controlled delay.",
                                         "The live revocation branch remains untested in r04.",
                                         "The observations describe fixed calibration actions, not comparative adaptive policies.",
                                         "No OS process-birth identifier was recorded; separate initialization is based on registered executable structure and disjoint stage chronology.",
                                         "The revised audit is post-outcome; original failures and registrations remain available."]}
        require(sum(x["planned"] for x in stage_status.values())==255
                and sum(x["observed"] for x in stage_status.values())==75,"planned/observed accounting differs")
        base.write_json(args.out/"summary.json",final)
        print(json.dumps({"raw_audit_passed":True,"observed_windows":75,"calibration_windows":72,
                          "eligible_calibration_cycles":0,"qualification_windows":0,"evaluation_windows":0,
                          "summary":str(args.out/"summary.json")},ensure_ascii=False))
        return 0
    except Exception as error:
        failure={"audit_passed":False,"raw_audit_passed":False,"error":type(error).__name__+": "+str(error)}
        base.write_json(args.out/"audit_failure.json",failure)
        print(json.dumps(failure,ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
