"""Read-only analysis of the sealed twelve-cell loopback development study.

Whole-session ownership comes from the separate controlled client response/RPC
roster. It is never inferred from predicted/observed q0 labels. This module does
not run a server, fit a model, or modify any captured study file.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path

PROTOCOL = "218c3c0dfb1d094d572223b6cc7ada5addb1bde66bf6fec17f63aab44587f80e"
PREPARED = "700e43e3fc762ca85490638b2df073cebc4f7a0fad378c1147002d44a980680a"
MODEL = "79f1718de454bb5322161519951da608d2bf565dbbd5a91c737daada23c128e7"
STAGES = ("observation_prediction", "fusion_prediction", "prediction")
VIEWS = ("aggregate_broadcast", "entity")


def sha(raw):return hashlib.sha256(raw).hexdigest()
def encoded(value):return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read(path, expected=None):
    raw = path.read_bytes()
    if expected is not None and sha(raw) != expected:raise ValueError("closed source hash mismatch: "+path.name)
    return json.loads(raw), sha(raw)


def write_new(path, value):
    raw = encoded(value)+b"\n"
    with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return sha(raw)


def controlled_roster(run):
    """Actual server response/session and observed downstream RPC links only."""
    request_owners = defaultdict(set)
    for client in run["clients"]:
        if client["actor"] not in {"agent", "legit"}:raise ValueError("unreviewed controlled owner")
        response = client.get("actual_response_binding")
        if response and response.get("request_id"):request_owners[response["request_id"]].add(client["actor"])
    # Bounded here by actual number of server requests, not a private phase.
    edges = [(event.get("request_id"), event.get("downstream_request_id")) for event in run["events"]
             if event["source"] == "flow" and event.get("downstream_request_id")]
    for _ in range(len(edges)+1):
        changed = False
        for parent, child in edges:
            before = len(request_owners[child]);request_owners[child].update(request_owners[parent])
            changed |= before != len(request_owners[child])
        if not changed:break
    owners, event_ids, request_scopes = defaultdict(set), defaultdict(list), defaultdict(set)
    for event in run["events"]:
        rid, sid, scope = event.get("request_id"), event.get("server_session_id"), event.get("target_scope_id")
        if not sid or not scope:continue
        key = sid, scope
        owners[key].update(request_owners[rid]);event_ids[key].append(event["event_id"])
        request_scopes[rid].add(scope)
    # A real server-issued predecessor can have no event under its old SID:
    # the login source event is correctly attached to the new authenticated SID.
    for rotation in run.get("public_session_rotations", []):
        rid, scope = rotation["request_id"], rotation["target_scope_id"]
        if scope not in request_scopes[rid]:raise ValueError("rotation lacks matching actual server scope")
        for sid in (rotation["before_session_id"], rotation["after_session_id"]):
            owners[(sid, scope)].update(request_owners[rid])
    return {key: {"owner_roles": sorted(roles), "role": "confirmed_benign" if roles == {"legit"} else
                  "controlled_agent" if roles == {"agent"} else "unknown", "event_ids": event_ids[key]}
            for key, roles in owners.items()}


def session_metrics(rows, roster, aggregate, method, stage, view):
    """Session denominators include independently issued zero-observation keys."""
    by_session = defaultdict(list)
    for row in rows:by_session[(row["server_session_id"], row["target_scope_id"])].append(row)
    result = {"confirmed_benign_sessions": 0, "benign_sessions_with_observations": 0,
              "benign_sessions_without_observations": 0, "benign_sessions_any_active_label": 0,
              "benign_sessions_any_refusal": 0, "benign_sessions_all_observed_refused": 0,
              "benign_observed_windows": 0, "benign_active_windows": 0, "benign_refused_windows": 0,
              "controlled_agent_sessions": 0, "unknown_owner_sessions": 0,
              "operational_alerts": None, "operational_incident_fpr": None}
    for key, item in roster.items():
        if item["role"] != "confirmed_benign":
            result["controlled_agent_sessions" if item["role"] == "controlled_agent" else "unknown_owner_sessions"] += 1
            continue
        result["confirmed_benign_sessions"] += 1
        observations = by_session[key]
        if not observations:result["benign_sessions_without_observations"] += 1;continue
        result["benign_sessions_with_observations"] += 1
        predictions = [(aggregate[method][row["window"]] if view == "aggregate_broadcast" else row["methods"][method])[stage]
                       for row in observations]
        if any(value not in range(-1, 6) for value in predictions):raise ValueError("unknown legacy decision")
        result["benign_sessions_any_active_label"] += int(any(value > 0 for value in predictions))
        result["benign_sessions_any_refusal"] += int(any(value < 0 for value in predictions))
        result["benign_sessions_all_observed_refused"] += int(all(value < 0 for value in predictions))
        result["benign_observed_windows"] += len(predictions)
        result["benign_active_windows"] += sum(value > 0 for value in predictions)
        result["benign_refused_windows"] += sum(value < 0 for value in predictions)
    for name, numerator, denominator in (
        ("observed_session_any_active_rate", "benign_sessions_any_active_label", "benign_sessions_with_observations"),
        ("roster_session_any_active_rate", "benign_sessions_any_active_label", "confirmed_benign_sessions"),
        ("observed_session_any_refusal_rate", "benign_sessions_any_refusal", "benign_sessions_with_observations"),
        ("window_active_rate", "benign_active_windows", "benign_observed_windows"),
        ("window_refusal_rate", "benign_refused_windows", "benign_observed_windows")):
        result[name] = result[numerator]/result[denominator] if result[denominator] else None
    return result


def _merge_counts(items):
    # Session keys are run-scoped. Summing two real runs never claims two
    # independent enterprises or infers a confidence interval.
    result = {}
    for item in items:
        for key, value in item.items():
            if key.endswith("_rate"):continue
            if value is None:result[key] = None
            elif type(value) is int:result[key] = result.get(key, 0)+value
            else:raise ValueError("unexpected summary value")
    for name, n, d in (("observed_session_any_active_rate", "benign_sessions_any_active_label", "benign_sessions_with_observations"),
                       ("roster_session_any_active_rate", "benign_sessions_any_active_label", "confirmed_benign_sessions"),
                       ("observed_session_any_refusal_rate", "benign_sessions_any_refusal", "benign_sessions_with_observations"),
                       ("window_active_rate", "benign_active_windows", "benign_observed_windows"),
                       ("window_refusal_rate", "benign_refused_windows", "benign_observed_windows")):
        result[name] = result[n]/result[d] if result[d] else None
    return result


def pooled_phase_metrics(items):
    matrix = [[sum(item["confusion_6x7"][i][j] for item in items) for j in range(7)] for i in range(6)]
    attack_n = sum(sum(matrix[i]) for i in range(1, 6));attack_exact = sum(matrix[i][i] for i in range(1, 6))
    return {"confusion_6x7": matrix, "unknown_target": sum(item["unknown_target"] for item in items),
        "by_true_state": [{"state": i, "known": sum(row), "correct": row[i], "active_labels": sum(row[1:6]),
            "normal_labels": row[0], "refusals": row[6], "exact_accuracy": row[i]/sum(row) if sum(row) else None}
            for i, row in enumerate(matrix)],
        "attack_state_known": attack_n, "attack_state_exact_correct": attack_exact,
        "attack_state_exact_accuracy": attack_exact/attack_n if attack_n else None,
        "attack_state_active_labels": sum(sum(matrix[i][1:6]) for i in range(1, 6)),
        "known_normal_active_labels": sum(matrix[0][1:6]),
        "joint_accuracy_is_not_attack_state_accuracy": True}


def analyze(root):
    root = Path(root).resolve(strict=True)
    manifest, _ = read(root/"prepared.json", PREPARED)
    if manifest["protocol_sha256"] != PROTOCOL or manifest["model_sha256"] != MODEL:raise ValueError("wrong closed study")
    read(root/"models.json", MODEL)
    plan, _ = read(root/"plan.json", manifest["plan_sha256"])
    for name, pin in manifest["source_sha256"].items():
        if Path(name).name != name:raise ValueError("unsafe source inventory")
        if sha((root/"source_snapshot"/name).read_bytes()) != pin:raise ValueError("source snapshot changed")
    report, report_pin = read(root/"report.json")
    if report["prepared_sha256"] != PREPARED or report["completed_cases"] != 12 or report["failed_cases"] or report["source_changed_during_collection"]:
        raise ValueError("incomplete or changed study")
    if [row["run_id"] for row in report["cases"]] != [row["run_id"] for row in plan]:raise ValueError("case schedule changed")
    cases, inventory = [], {}
    for case in report["cases"]:
        rid = case["run_id"]
        run, run_pin = read(root/"private_runs"/(rid+".json"))
        predictions, prediction_pin = read(root/"predictions"/(rid+".json"), case["predictions_before_labels_sha256"])
        analysis, analysis_pin = read(root/"analysis"/(rid+".json"))
        if analysis != case or run["run_id"] != rid or predictions["aggregate"] != run["online"]["methods"]:
            raise ValueError("closed case inventory mismatch")
        if predictions["ground_truth_used"] is not False or predictions["protocol_sha256"] != PROTOCOL or predictions["model_sha256"] != MODEL:
            raise ValueError("prediction protocol mismatch")
        inventory[rid] = {"run_sha256": run_pin, "predictions_before_labels_sha256": prediction_pin, "analysis_sha256": analysis_pin}
        roster = controlled_roster(run);entities = predictions["entity"]["entity_rows"]
        if not {(r["server_session_id"], r["target_scope_id"]) for r in entities} <= set(roster):raise ValueError("observed session absent from independent roster")
        if len(case["labels"]) != len(entities):raise ValueError("saved label inventory mismatch")
        truth = sorted(run["truth"], key=lambda row: row["time_s"])
        for label, entity in zip(case["labels"], entities):
            key = entity["server_session_id"], entity["target_scope_id"]
            if key != (label["server_session_id"], label["target_scope_id"]) or entity["window"] != label["window"]:
                raise ValueError("saved label public unit mismatch")
            role = roster[key]["role"]
            phase = [item["state"] for item in truth if item["time_s"] < entity["end_s"]] if role == "controlled_agent" else []
            expected = 0 if role == "confirmed_benign" else phase[-1] if phase else None
            if label["state_label"] != expected:raise ValueError("independent after-seal controlled label mismatch")
        aggregate = {name: {r["window"]: r for r in rows} for name, rows in predictions["aggregate"].items()}
        if any(len(aggregate[name]) != len(predictions["aggregate"][name]) for name in aggregate):raise ValueError("duplicate aggregate window")
        metrics = {name: {stage: {view: session_metrics(entities, roster, aggregate, name, stage, view) for view in VIEWS} for stage in STAGES} for name in aggregate}
        original_global = {name: {stage: {"windows": len(rows), "active_labels": sum(r[stage] > 0 for r in rows),
            "refusals": sum(r[stage] < 0 for r in rows)} for stage in STAGES} for name, rows in predictions["aggregate"].items()}
        cases.append({"run_id": rid, "scenario": run["scenario"], "profile": run["profile"], "mode": run["mode"],
            "public_session_rotations": len(run["public_session_rotations"]), "source_accounting": case["source_accounting"],
            "nonempty_entity_windows": len(entities), "session_metrics": metrics, "original_global_window_labels": original_global,
            "original_paired_window_confusions": case["paired_same_entity_targets"]})
    methods = list(cases[0]["session_metrics"])
    s0 = {profile: {method: {stage: {view: _merge_counts([case["session_metrics"][method][stage][view]
        for case in cases if case["scenario"] == 0 and case["profile"] == profile]) for view in VIEWS} for stage in STAGES}
        for method in methods} for profile in ("nominal", "higher_legit")}
    phase_summary = {str(scenario): {method: {stage: {view: pooled_phase_metrics([
        case["original_paired_window_confusions"][method][stage][view] for case in cases if case["scenario"] == scenario])
        for view in VIEWS} for stage in STAGES} for method in methods} for scenario in (0, 3, 5)}
    return {"kind": "closed_loopback_session_roster_diagnostic_r08b", "protocol_sha256": PROTOCOL,
        "prepared_sha256": PREPARED, "closed_report_sha256": report_pin, "model_sha256": MODEL,
        "source_inventory": inventory, "cases": cases, "s0_by_profile": s0, "pooled_phase_metrics": phase_summary,
        "session_unit": ["run_id", "actual_server_session_id", "target_scope"],
        "benign_session_designation": "Independent controlled-client actual response/request plus observed server RPC/rotation edges, after prediction seals; not all observed q0.",
        "no_observation": "Independently server-issued predecessor sessions remain explicit in the roster denominator and are separately reported; no predictions are invented for them.",
        "alerts": "Legacy r06 artifacts expose phase decisions and abstention, no enterprise operational alert field. Active labels are not enterprise incident FPR.",
        "limits": ["Twelve development cells, one family per cell. No confirmatory interval or enterprise accuracy claim.",
            "Aggregate broadcast is an intentionally mismatched attribution diagnostic.",
            "Real frequent authentication rotation fragments frozen-model history; this is part of the observed representation effect.",
            "S0 has only the controlled normal client, so reduced S0 active labels cannot establish removal of mixed attackers."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__);parser.add_argument("--study", required=True);parser.add_argument("--output", required=True)
    args = parser.parse_args();result = analyze(args.study);pin = write_new(Path(args.output), result)
    print(json.dumps({"output": str(Path(args.output).resolve()), "sha256": pin, "cases": len(result["cases"])}))


if __name__ == "__main__":main()
