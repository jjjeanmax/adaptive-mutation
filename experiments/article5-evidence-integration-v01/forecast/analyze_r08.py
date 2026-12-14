"""Read-only reanalysis of archived r08 observations; no physical experiments.

Run from any directory. Sources are verified against their pinned Git blob and
SHA-256 manifests. Only the chosen output directory is written.
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

from forecast_validation import canonical_sha256, observation_pin_id, validate

HERE = Path(__file__).resolve().parent
DEFAULT_DATA = HERE / "forecast_policy_data"
METRICS = {
    "new_errors": {"unit": "count", "minimum": "0", "integer": True},
    "latency_p95_ms": {"unit": "ms", "minimum": "0"},
    "sampled_cpu_pct": {"unit": "percent", "minimum": "0", "maximum": "100"},
    "readiness_s": {"unit": "s", "minimum": "0"},
}
STUDY = "adaptive-mutation/article4/r08"
RUN = "github-actions:49189069290:attempt1"
TARGET = "lab04-fixture-v1"


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def boolean(value):
    if value not in ("True", "False"):
        raise ValueError("Expected archived explicit boolean, got " + repr(value))
    return value == "True"


def hashes(path):
    raw = path.read_bytes()
    return {"sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha1": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "size_bytes": len(raw)}


def verify_inputs(data):
    verified = []
    for row in load_json(data / "inputs_manifest.json"):
        got = hashes(data / row["local_file"])
        if got["sha256"] != row["local_sha256"] or got["git_blob_sha1"] != row["github_blob_sha1"]:
            raise ValueError("Changed archived input: " + row["local_file"])
        verified.append(dict(file="forecast_policy_data/" + row["local_file"], **got))
    for row in load_json(HERE / "inputs_manifest.json")["sources"]:
        got = hashes(HERE / row["local_path"])
        if got["sha256"] != row["local_sha256"] or got["git_blob_sha1"] != row["git_blob_sha1"]:
            raise ValueError("Changed retained audit: " + row["local_path"])
        verified.append(dict(file=row["local_path"], **got))
    return verified


def audit(cycle, stage):
    return load_json(HERE / "inputs" / f"analysis_final__cycle{cycle:02d}__{stage}__summary.json")


def csv_rows(data, cycle, stage):
    with (data / f"cycle{cycle:02d}_{stage}.csv").open(newline="") as handle:
        return list(csv.DictReader(handle))


def pin(bundle):
    """Derived trust profile: pinned archive assertions, not a new raw audit."""
    profile = {f + "_canonical_sha256": canonical_sha256(bundle[f]) for f in ("assignments", "metrics")}
    profile["expected_assignments"] = copy.deepcopy(bundle["assignments"])
    profile["basis"] = "r08 retained independent analysis; bytes verified against pinned Git revision; not a new reconstruction of raw HTTP logs"
    for group, id_field in (("forecasts", "forecast_id"), ("receipts", "receipt_id"), ("contexts", "context_receipt_id")):
        profile[group] = {o[id_field]: {"canonical_sha256": canonical_sha256(o),
                                       "evidence_grade": "retained_independent_audit"} for o in bundle[group]}
    profile["observations"] = {observation_pin_id(o): {"canonical_sha256": canonical_sha256(o),
                                                     "evidence_grade": "retained_independent_audit"}
                               for o in bundle["observations"]}
    return profile


def build_bundle(data, source_transfer=False):
    source = load_json(data / "source_forecast.json")
    source_sha = hashes(data / "source_forecast.json")["sha256"]
    context_id = "context-sha256:" + canonical_sha256(source["forecast_context"])
    request = load_json(HERE / "inputs" / "RUN_REQUEST.json")
    provider = load_json(HERE / "inputs" / "provider_run_metadata.json")
    run_proof = load_json(HERE / "inputs" / "source_forecast_run_head_proof.json")
    if provider["id"] != 49189069290 or provider["head_sha"] != run_proof["run_head_sha"]:
        raise ValueError("Provider/source run binding mismatch")
    if run_proof["git_blob_sha1"] != hashes(data / "source_forecast.json")["git_blob_sha1"]:
        raise ValueError("Source forecast differs from run-head Git blob")
    if source_sha not in request["files_sha256"].values():
        raise ValueError("Source forecast not fixed by request manifest")
    transfer_audit = load_json(data / "transfer_audit.json")
    bundle = dict(schema="article5-passive-forecast-bundle-v1", metrics=METRICS,
                  forecasts=[], receipts=[], contexts=[], assignments=[], observations=[])
    original_rows = []
    temporal_rows = []
    for cycle in (1, 2):
        calibration = audit(cycle, "calibration")
        outcome = calibration["calibration_outcome"]
        version = "U_src" if source_transfer else f"U{cycle}"
        forecast_id = f"{STUDY}/{RUN}/{version}"
        artifact_hash = source_sha if source_transfer else outcome["forecast_sha256"]
        available = request["requested_utc"] if source_transfer else outcome["created_utc"]
        table = source["forecasts"] if source_transfer else calibration["prospective_forecasts_from_raw"]["reference"]
        if not source_transfer and not (calibration["frozen_forecast_present"] and
                calibration["frozen_forecast_sha256"] == artifact_hash):
            raise ValueError("Frozen forecast identity missing")
        stages = [f"cycle{c:02d}/qualification" for c in (1, 2)] if source_transfer else [f"cycle{cycle:02d}/qualification", f"cycle{cycle:02d}/evaluation"]
        forecast = dict(forecast_id=forecast_id, study_id=STUDY, run_id=RUN, forecast_version=version,
                        forecast_sha256=artifact_hash, context_id=context_id, available_at=available,
                        training_ended_at=None if source_transfer else calibration["finished_utc"],
                        allowed_stages=stages, allowed_target_ids=[TARGET],
                        units={k: v["unit"] for k, v in METRICS.items()},
                        bounds={a: dict(zip(METRICS, map(str, values))) for a, values in table.items()},
                        source_evidence="RUN_REQUEST.json plus run-head source blob" if source_transfer else f"cycle{cycle:02d}/calibration retained independent audit")
        if not source_transfer or cycle == 1:
            bundle["forecasts"].append(forecast)
        for stage_name in (["qualification"] if source_transfer else ["qualification", "evaluation"]):
            stage = f"cycle{cycle:02d}/{stage_name}"
            stage_audit = audit(cycle, stage_name)
            rows = csv_rows(data, cycle, stage_name)
            markers = stage_audit["process_run_evidence"]["episode_markers"]
            if not all(stage_audit.get(k) is True for k in ("audit_passed", "raw_audit_passed", "raw_reconstruction_matches")):
                raise ValueError("Retained stage audit not valid: " + stage)
            if set(r["id"] for r in rows) != set(m["episode_id"] for m in markers) or len(rows) != len(markers):
                raise ValueError("CSV and independently audited stage roster differ")
            if len(rows) != stage_audit["windows"] or len(rows) != stage_audit["overall"]["operation_accounting_complete_windows"]:
                raise ValueError("Incomplete retained stage accounting")
            if not source_transfer and stage_audit["forecast_sha256"] != artifact_hash:
                raise ValueError("Stage forecast hash differs from frozen version")
            forecast_binding = dict(forecast_id=forecast_id, forecast_version=version, forecast_sha256=artifact_hash)
            receipt_id = f"{forecast_id}/{stage}/time"
            receipt = dict(study_id=STUDY, run_id=RUN, stage=stage, context_id=context_id,
                           forecast_id=forecast_id, forecast_sha256=artifact_hash, receipt_id=receipt_id,
                           kind="frozen_before_stage", assignment_ids=[m["episode_id"] for m in markers],
                           forecast_available_at=available, stage_started_at=stage_audit["started_utc"],
                           stage_precedes_all_decisions=True,
                           evidence_basis="retained stage audit and process lifecycle; no invented per-decision issuance times")
            context_receipt_id = f"{forecast_id}/{stage}/context"
            if source_transfer:
                checks = transfer_audit["primary_transfer" if cycle == 1 else "secondary_transfer"]["fixed_source_transfer"]["checks"]
                context_verdicts = {row["id"]: row["context_match"] for row in checks}
                if set(context_verdicts) != {r["id"] for r in rows}:
                    raise ValueError("Transfer-context check roster mismatch")
            else:
                context_verdicts = {r["id"]: boolean(r["context_match"]) for r in rows}
            if sum(v is True for v in context_verdicts.values()) != stage_audit["overall"]["context_matches"]:
                raise ValueError("Archived context assertions disagree")
            context = dict(context_receipt_id=context_receipt_id, study_id=STUDY, run_id=RUN,
                           stage=stage, context_id=context_id, target_id=TARGET,
                           forecast_id=forecast_id, forecast_sha256=artifact_hash,
                           verdicts=context_verdicts,
                           evidence_basis="retained independent source audit; raw context not reconstructed by this adapter")
            bundle["receipts"].append(receipt)
            bundle["contexts"].append(context)
            temporal_rows.append(dict(forecast_version=version, stage=stage,
                                      forecast_available_at=available, stage_started_at=stage_audit["started_utc"],
                                      stage_finished_at=stage_audit["finished_utc"],
                                      forecast_sha256=artifact_hash, assigned=len(rows),
                                      evidence_grade="retained_independent_audit"))
            for row in rows:
                if not source_transfer:
                    if row["forecast_version_id"] != version:
                        raise ValueError("CSV version mismatch")
                    if any(Decimal(row["U_"+k]) != Decimal(forecast["bounds"][row["action"]][k]) for k in METRICS):
                        raise ValueError("CSV upper bound differs from independently reconstructed frozen table")
                assignment = dict(study_id=STUDY, run_id=RUN, assignment_id=row["id"], episode_id=row["id"],
                                  session_id="retained-window:"+row["id"], target_id=TARGET, context_id=context_id,
                                  stage=stage, policy_id=row["policy"], **forecast_binding,
                                  role="fixed_transfer_primary" if source_transfer and cycle == 1 else
                                       "fixed_transfer_secondary" if source_transfer else
                                       "fixed_qualification" if stage_name == "qualification" else "policy_evaluation",
                                  assigned_action_id=row["action"] if stage_name == "qualification" else None,
                                  history_id=row["history_key"] or None)
                observation = dict(assignment, action_id=row["action"], forecast_status="issued",
                                   receipt_id=receipt_id, context_receipt_id=context_receipt_id,
                                   context_match=context_verdicts[row["id"]],
                                   metrics={k: dict(value=row["X_"+k], unit=definition["unit"], final=boolean(row["valid_data"]))
                                            for k, definition in METRICS.items()})
                bundle["assignments"].append(assignment)
                bundle["observations"].append(observation)
                original_rows.append(dict(row, analysis_stage=stage, compared_forecast_version=version))
    return bundle, original_rows, temporal_rows


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


def write_csv(path, rows):
    if not rows:
        raise ValueError("Cannot silently write an empty results table: " + str(path))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)


def grouped_rows(rows, fields):
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row[f] for f in fields)].append(row)
    return groups


def observed_tables(local_rows, transfer_rows, local_result, transfer_result):
    by_id = {r["episode_id"]: r for r in local_result["records"]}
    exposure = []
    evaluation = [r for r in local_rows if r["analysis_stage"].endswith("evaluation")]
    for (version, mode, applied), rows in grouped_rows(evaluation, ("forecast_version_id", "mode", "challenge_applied")).items():
        exposure.append(dict(forecast_version=version, inherited_mode_label=mode, challenge_applied=applied,
                             assigned=len(rows), challenge_assigned=sum(boolean(r["challenge_assigned"]) for r in rows),
                             active_actions=sum(r["action"] != "a0" for r in rows),
                             covered=sum(by_id[r["id"]]["status"] == "covered" for r in rows),
                             readiness_exceedances=sum(by_id[r["id"]]["components"]["readiness_s"]["status"] == "exceeded" for r in rows),
                             histories=len({r["history_key"] for r in rows}),
                             quality_violations=sum(boolean(r["quality_violation"]) for r in rows)))
    bounds = []
    for label, rows, result in (("local", local_rows, local_result), ("imported", transfer_rows, transfer_result)):
        result_index = {r["episode_id"]: r for r in result["records"]}
        for (stage, version, action), cells in grouped_rows(rows, ("analysis_stage", "compared_forecast_version", "action")).items():
            for metric, definition in METRICS.items():
                components = [result_index[r["id"]]["components"][metric] for r in cells]
                xs = [Decimal(c["x"]) for c in components]
                uppers = {Decimal(c["upper"]) for c in components}
                if len(uppers) != 1:
                    raise ValueError("Mixed bounds inside single action-version cell")
                upper = next(iter(uppers))
                bounds.append(dict(table=label, stage=stage, forecast_version=version, action=action,
                                   metric=metric, unit=definition["unit"], n=len(cells), upper=str(upper),
                                   observed_min=str(min(xs)), observed_max=str(max(xs)),
                                   minimum_slack=str(upper-max(xs)), mean_slack=str(upper-sum(xs)/len(xs)),
                                   maximum_excess=str(max(Decimal(0), max(xs)-upper)),
                                   descriptive_coverage=sum(x <= upper for x in xs)/len(xs),
                                   upper_over_observed_max=str(upper/max(xs)) if max(xs) != 0 else None,
                                   domain_saturating=all(c["domain_saturating"] for c in components),
                                   note="structural no-change readiness" if action == "a0" and metric == "readiness_s" else
                                        "ceiling of bounded sampled-CPU metric; coverage alone non-discriminating" if metric == "sampled_cpu_pct" else
                                        "observed slack, not proven redundant buffer; no refitting"))
    exceedances = []
    for row in evaluation:
        record = by_id[row["id"]]
        for metric, component in record["components"].items():
            if component["status"] == "exceeded":
                exceedances.append(dict(episode_id=row["id"], forecast_version=row["forecast_version_id"],
                                        history=row["history_key"], step=row["trajectory_step"], policy=row["policy"],
                                        action=row["action"], metric=metric, value=component["x"], upper=component["upper"],
                                        excess=component["excess"], challenge_assigned=row["challenge_assigned"],
                                        challenge_applied=row["challenge_applied"], prescribed_delay_s=row["prescribed_delay_s"],
                                        actual_wait_s=row["actual_wait_s"], mask_revoked=row["mask_revoked"],
                                        quality_violation=row["quality_violation"]))
    histories = []
    for (version, history), rows in grouped_rows(evaluation, ("forecast_version_id", "history_key")).items():
        ordered = sorted(rows, key=lambda x: int(x["trajectory_step"]))
        gs = [Decimal(r["selected_model_coverage"]) for r in ordered]
        histories.append(dict(forecast_version=version, history=history, policy=rows[0]["policy"], mode=rows[0]["mode"],
                              family=rows[0]["family"], decisions=len(rows),
                              actions=" ".join(r["action"] for r in ordered),
                              model_G_values=" ".join(r["selected_model_coverage"] for r in ordered),
                              mean_model_G=str(sum(gs)/len(gs)),
                              selected_target=sum(r["action"] == r["target_action"] for r in rows),
                              challenge_assigned=sum(boolean(r["challenge_assigned"]) for r in rows),
                              challenge_applied=sum(boolean(r["challenge_applied"]) for r in rows),
                              exceeded=sum(by_id[r["id"]]["status"] == "exceeded" for r in rows),
                              revoked_steps=" ".join(r["trajectory_step"] for r in ordered if boolean(r["mask_revoked"])),
                              old_cap_same_input_decision_differences=sum(boolean(r["old_cap_same_input_action_effect"]) for r in rows),
                              terminal_attack_success="unknown", causal_policy_qos_effect="unknown"))
    shifts = []
    for action in ("a0", "aE", "aS"):
        for metric in METRICS:
            selected = [r for r in bounds if r["table"] == "local" and r["action"] == action and r["metric"] == metric and r["stage"].endswith("qualification")]
            u1 = Decimal(next(r["upper"] for r in selected if r["forecast_version"] == "U1"))
            u2 = Decimal(next(r["upper"] for r in selected if r["forecast_version"] == "U2"))
            shifts.append(dict(action=action, metric=metric, U1=str(u1), U2=str(u2),
                               change=str(u2-u1), relative_change_percent=str((u2/u1-1)*100) if u1 else None,
                               interpretation="descriptive change only; no causal attribution to recalibration"))
    return {"coverage_by_exposure.csv": exposure, "bounds_slack_by_component.csv": bounds,
            "observed_exceedances.csv": exceedances, "histories_by_version.csv": histories,
            "forecast_version_changes.csv": shifts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", "--data", dest="data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--output", type=Path, default=HERE / "output")
    args = parser.parse_args()
    before = verify_inputs(args.data)
    args.output.mkdir(parents=True, exist_ok=True)
    local, local_rows, temporal = build_bundle(args.data)
    transfer, transfer_rows, transfer_temporal = build_bundle(args.data, True)
    local_trust, transfer_trust = pin(local), pin(transfer)
    local_result, transfer_result = validate(local, local_trust), validate(transfer, transfer_trust)
    for name, result in (("local", local_result), ("source_transfer", transfer_result)):
        if result["summary"]["invalid_evidence"] or result["summary"]["missing_metadata_for_new_validator"]:
            raise ValueError("Unexpected retained-evidence failure: " + name)
    for filename, rows in observed_tables(local_rows, transfer_rows, local_result, transfer_result).items():
        write_csv(args.output / filename, rows)
    write_csv(args.output / "prospective_fixation.csv", temporal + transfer_temporal)
    for name, bundle, trust, result in (("local", local, local_trust, local_result), ("source_transfer", transfer, transfer_trust, transfer_result)):
        write_json(args.output / (name+"_bundle.json"), bundle)
        write_json(args.output / (name+"_trust.json"), trust)
        write_json(args.output / (name+"_validation.json"), result)
    after = verify_inputs(args.data)
    if before != after:
        raise ValueError("Source content changed during passive reanalysis")
    summary = dict(schema="article5-forecast-r08-passive-reanalysis-v1", source_revision="cb0618951e14fc820597b69ebac73452d023c7c2",
                   new_physical_observations=0, unique_archived_observations=180,
                   source_transfer_is_rescoring_of_36_qualification_observations=True,
                   retained_audit_grade="retained independent raw-analysis assertions; not new raw HTTP reconstruction",
                   probability_guarantee=None, causal_recalibration_effect="unknown", terminal_attack_outcomes="unknown",
                   source_integrity_unchanged=True, verified_inputs=before,
                   local_by_stage_version=local_result["groups"]["by_stage_version"],
                   local_after_selection_by_policy=local_result["groups"]["after_selection_by_policy"],
                   imported_transfer_by_stage=transfer_result["groups"]["by_stage_version"],
                   limitations=["Six decisions per history are dependent; versions share histories and environment.",
                                "U2 challenge labels denote inherited U1 exposure; no new wait was applied in U2.",
                                "Observed context success covers observed prefix-errors=0, not the entire declared range 0..20.",
                                "A bounded CPU ceiling and structural no-change readiness are weak evidence of useful sharpness.",
                                "Source-level independence is separation of runner and audit algorithm; no new institutional replication is claimed.",
                                "Same-input old-mask actions have no observed physical counterfactual QoS or terminal outcomes.",
                                "The new adapter uses frozen audit receipts; it does not reconstruct raw request logs or authenticate wall clocks."])
    write_json(args.output / "research_findings.json", summary)
    print(json.dumps({"new_physical_observations": 0, "archived_records": 180,
                      "local_status": {k: local_result["summary"][k] for k in ("assigned", "covered", "exceeded", "unknown", "context_mismatch", "refused")},
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
