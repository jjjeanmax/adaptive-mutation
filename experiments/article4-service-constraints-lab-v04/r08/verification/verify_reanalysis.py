"""Restore and independently replay the completed first r08 artifact.

Post-measurement verification utility, outside the 28 preregistered inputs.
Only the registered read-only analyzers are executed. No runner, service,
measurement command, workflow request, or new physical window is started.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
R08 = HERE.parent
LAB_RELATIVE = Path("experiments/article4-service-constraints-lab-v04")
RUN_ID = "49189069290"
RUN_COMMIT = "857a43f5238dbed6c01af255ea5f0efd43e7b13f"
REGISTERED_COMMIT = "c81037fefe931f315bf55a327fffef41ffaad124"
ARTIFACT_ID = "16709025160"
ARTIFACT_SHA256 = "8a79f4d74e5be170228689f0106c81ec15132f090e11a052f4de90833570f8e1"
ARTIFACT_BYTES = 7603292


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def file_set(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def same_file(saved, regenerated, relative):
    before, after = saved.read_bytes(), regenerated.read_bytes()
    require(before == after, "Reanalysis is not byte-identical: " + relative)
    return {"path": relative, "bytes": len(after),
            "sha256": hashlib.sha256(after).hexdigest(), "byte_identical": True}


def run_analysis(command, cwd):
    completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, check=True)
    return {"argv": command, "cwd": str(cwd), "exit_code": completed.returncode,
            "stdout": completed.stdout, "stderr": completed.stderr}


def findings(replayed, transfer):
    summary = read(replayed / "analysis_final/summary.json")
    rows_by_stage = {}
    for path in sorted((replayed / "analysis_final").glob("**/episodes.json")):
        stage = path.parent.relative_to(replayed / "analysis_final").as_posix()
        if not stage.endswith("/admission"):
            rows_by_stage[stage] = read(path)
    rows = [row for group in rows_by_stage.values() for row in group]
    evaluation = [row for stage, group in rows_by_stage.items() if stage.endswith("/evaluation") for row in group]
    affected = [row for row in evaluation if row["expected_old_information_invalid"]]
    unaffected = [row for row in evaluation if not row["expected_old_information_invalid"]]
    require(len(rows) == len({row["id"] for row in rows}) == 255, "Observed raw-derived window set differs")
    require(all(row["valid_data"] and not row["validation_errors"] for row in rows), "A raw-derived window failed validation")
    require(summary["assigned_lifecycle_fully_accounted"] and summary["unexecuted_conditional_windows"] == 0,
            "The assigned complete lifecycle is not fully accounted for")
    primary = transfer["primary_transfer"]
    secondary = transfer["secondary_transfer"]
    require(primary["stage"] == "cycle01/qualification" and primary["planned_windows"] == primary["observed_windows"] == 18,
            "Primary transfer denominator differs")
    require(secondary["stage"] == "cycle02/qualification" and secondary["planned_windows"] == secondary["observed_windows"] == 18,
            "Secondary transfer set differs")
    functional = summary["version_readmission_outcomes"]
    require(functional["primary_planned_histories"] == transfer["functional_readmission"]["planned_histories"] == 2,
            "Functional planned denominator differs")
    require(functional["strict_primary_positive_histories"] == transfer["functional_readmission"]["strict_positive_histories"],
            "Functional outcome differs between the two independent reports")
    transfer_sets = {}
    for label, stage in (("primary_A_Q1", primary), ("secondary_A_Q2", secondary)):
        source = stage["fixed_source_transfer"]
        local = stage["local_qualification"]
        transfer_sets[label] = {"planned_windows": stage["planned_windows"], "observed_windows": stage["observed_windows"],
                                "fixed_source_passed_windows": source["passed_windows"],
                                "fixed_source_all_actions_qualified": source["all_actions_qualified"],
                                "by_action": source["by_action"],
                                "local_qualification_passed_windows": local["passed_windows"],
                                "local_role": local["interpretation"]}
    return {"observed_windows": len(rows), "evaluation_windows": len(evaluation),
            "stage_counts": {key: len(value) for key, value in rows_by_stage.items()},
            "all_raw_derived_windows_valid": True, "unexecuted_conditional_windows": 0,
            "contexts_matched": sum(row["context_match"] for row in rows),
            "undefined_windows": sum(any(row["undefined_components"]) for row in rows),
            "positive_prefix_error_windows": sum(row["spent_errors"] > 0 for row in rows),
            "all_stages": {"planned_operations": sum(row["planned_operations"] for row in rows),
                           "successful_operations": sum(row["successful_operations"] for row in rows),
                           "errors": sum(row["total_errors"] for row in rows),
                           "SLO_violated_windows": sum(row["quality_violation"] for row in rows)},
            "evaluation": {"planned_operations": sum(row["planned_operations"] for row in evaluation),
                           "successful_operations": sum(row["successful_operations"] for row in evaluation),
                           "errors": sum(row["total_errors"] for row in evaluation),
                           "SLO_violated_windows": sum(row["quality_violation"] for row in evaluation),
                           "forecast_exceeded_windows": sum(row["forecast_exceedance"] is True for row in evaluation),
                           "action_counts": dict(Counter(row["action"] for row in evaluation))},
            **transfer_sets,
            "primary_B": {"planned_histories": 2, "strict_positive_histories": functional["strict_primary_positive_histories"],
                          "both_version_evaluations_complete": functional["both_version_evaluations_complete"]},
            "same_input_old_cap": {key: summary["evaluation_measurements_only"][key] for key in
                                   ("old_cap_shadow_calculations", "old_cap_same_input_readmit_action_effects",
                                    "old_cap_first_own_U2_action_effects")},
            "information_continuation_checks": {
                "scope": "144 evaluation windows; original harmless fixed-document dependency check",
                "affected_old_information_windows": len(affected),
                "affected_old_information_failed_without_server_issuance": sum(not row["old_success"] and not row["old_server_issued"] for row in affected),
                "unaffected_old_information_windows": len(unaffected),
                "unaffected_old_information_succeeded_with_server_issuance": sum(row["old_success"] and row["old_server_issued"] for row in unaffected),
                "refreshed_information_succeeded_with_server_issuance": sum(row["new_success"] and row["new_server_issued"] for row in evaluation),
                "invalidation_semantics_matched": sum(row["invalidation_semantics_match"] is True for row in evaluation)},
            "interpretation": "Finite results on a separate recorded CI environment; no independent physical-hardware or causal QoS superiority claim."}


def verify(archive, restored, work):
    archive, restored, work = Path(archive).resolve(), Path(restored).resolve(), Path(work).resolve()
    require(not work.exists(), "Reanalysis work directory must be new")
    require(archive.stat().st_size == ARTIFACT_BYTES and sha(archive) == ARTIFACT_SHA256,
            "Archive differs from the first assigned GitHub artifact")
    request_path = R08 / "RUN_REQUEST.json"
    request = read(request_path)
    require(request["registered_commit"] == REGISTERED_COMMIT, "Published registration commit differs")
    restoration_path = R08 / "restore_artifact.py"
    spec = importlib.util.spec_from_file_location("r08_post_measurement_restore", restoration_path)
    restorer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(restorer)
    first = restorer.restore(archive, restored, request_path, RUN_ID, RUN_COMMIT, ARTIFACT_SHA256)
    require(first["files_verified"] == 400 and first["registered_input_files_verified"] == 28,
            "Restored artifact file/input counts differ")
    snapshot = restored / "source_snapshot"
    lab = snapshot / LAB_RELATIVE
    work.mkdir(parents=True, exist_ok=False)
    replayed = work / "recomputed_evidence"
    replayed.mkdir()
    shutil.copytree(restored / "data", replayed / "data")
    shutil.copyfile(restored / "environment.json", replayed / "environment.json")
    copied = file_set(restored / "data")
    require(copied == file_set(replayed / "data"), "Copied raw evidence file set differs")
    for relative in copied:
        require(sha(restored / "data" / relative) == sha(replayed / "data" / relative), "Copied raw evidence differs: " + relative)
    commands = [run_analysis([sys.executable, "-B", str(lab / "r07/analyze.py"), "--stage", "all",
                              "--data", str(replayed / "data"), "--out", str(replayed / "analysis_final")], lab)]
    saved_core = file_set(restored / "analysis_final")
    recomputed_core = file_set(replayed / "analysis_final")
    require(saved_core == recomputed_core and len(recomputed_core) == 33, "Regenerated 33-core-file set differs")
    core_checks = [same_file(restored / "analysis_final" / relative, replayed / "analysis_final" / relative,
                            "analysis_final/" + relative) for relative in recomputed_core]
    commands.append(run_analysis([sys.executable, "-B", str(lab / "r08/audit_transfer.py"),
                                  "--evidence", str(replayed), "--out", str(replayed / "transfer_audit.json")], lab))
    transfer_check = same_file(restored / "transfer_audit.json", replayed / "transfer_audit.json", "transfer_audit.json")
    transfer = read(replayed / "transfer_audit.json")
    result = findings(replayed, transfer)
    repeated = restorer.restore(archive, restored, request_path, RUN_ID, RUN_COMMIT, ARTIFACT_SHA256)
    require(repeated["created_files"] == 0 and repeated["files_verified"] == 400,
            "Original restored evidence changed or repeated restoration is not idempotent")
    return {"schema": "r08-independent-reanalysis-verification-v1", "verified": True,
            "verified_utc": datetime.now(timezone.utc).isoformat(),
            "run_id": RUN_ID, "artifact_id": ARTIFACT_ID, "run_commit": RUN_COMMIT,
            "registered_commit": REGISTERED_COMMIT,
            "archive": {"bytes": ARTIFACT_BYTES, "sha256": ARTIFACT_SHA256},
            "verifier_sha256": sha(Path(__file__)), "restorer_sha256": sha(restoration_path),
            "runtime": {"python": platform.python_version(), "platform": platform.platform()},
            "restoration_before_reanalysis": first, "restoration_after_reanalysis": repeated,
            "copied_raw_files": len(copied), "recomputed_core_files": len(core_checks),
            "all_core_files_byte_identical": True, "supplementary_audit_byte_identical": True,
            "registered_inputs_and_original_evidence_unchanged": True,
            "supplementary_audit_used_recomputed_core_analysis": True,
            "measurement_programs_executed": False, "new_physical_windows": 0,
            "commands": commands, "checks": core_checks + [transfer_check], "findings": result}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--restored", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args(argv)
    require(not args.report.exists(), "Verification report must be new")
    result = verify(args.archive, args.restored, args.work)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write("\n")
    print(json.dumps({key: value for key, value in result.items() if key not in
                      {"commands", "checks", "findings", "restoration_before_reanalysis", "restoration_after_reanalysis"}}, ensure_ascii=False))
    print(json.dumps(result["findings"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
