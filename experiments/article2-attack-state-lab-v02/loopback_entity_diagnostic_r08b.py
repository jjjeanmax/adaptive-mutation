"""Prepare/review/run NEW paired loopback views with the frozen r05 model.

This is a development representation diagnostic, never a new corporate test.
The prepare command writes the complete plan/source/model pins without opening
a socket. The run command requires that exact prepared pin; predictions are
fsynced before any controlled timeline/client bindings enter the analysis.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
from importlib.metadata import version
import itertools
import json
import os
from pathlib import Path
import random
import sys

import corporate_train as protected
import final_validation as legacy
from method import Settings, windows
import loopback_entity_testbed_r08b as source

PROTOCOL_SHA256 = "218c3c0dfb1d094d572223b6cc7ada5addb1bde66bf6fec17f63aab44587f80e"
MODEL_SHA256 = "79f1718de454bb5322161519951da608d2bf565dbbd5a91c737daada23c128e7"
CORE_METHOD_LF_SHA256 = "d4670df5efb8580e055ed3fe903d1605d4c5bedc72b7a74a22d42b59402ef0f0"
HERE = Path(__file__).resolve().parent
SOURCE_NAMES = ("loopback_entity_diagnostic_r08b.py", "loopback_entity_testbed_r08b.py", "method.py", "online.py",
                "final_validation.py", "design.py", "diagnostics.py", "final_stats.py")


def encoded(value):return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def package_versions():
    return {"python": sys.version, **{name: version(name) for name in ("numpy", "scipy", "scikit-learn")}}


def _write(path, value):
    raw = encoded(value)+b"\n"
    with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return sha(raw)


def protocol():
    raw = (HERE/"config/loopback_entity_diagnostic_r08b.json").read_bytes().decode("utf-8").replace("\r\n", "\n").encode()
    if sha(raw) != PROTOCOL_SHA256:raise ValueError("independently frozen new loopback diagnostic required")
    return json.loads(raw)


def make_plan():
    value = protocol();design = value["design"];plan = []
    for scenario, profile, mode in itertools.product(design["scenarios"], design["legitimate_load_profiles"], design["infrastructure_modes"]):
        family = f"new-entity-{profile}-S{scenario}"
        seed = 2**51+int(sha((design["seed_domain"]+"|"+family).encode())[:12], 16)
        mutation = random.Random(seed+921117).uniform(.1, .9)*design["duration_seconds"]
        plan.append({"run_id": family+"-"+mode, "family": family, "scenario": scenario, "profile": profile, "mode": mode,
            "seed": seed, "duration": float(design["duration_seconds"]), "action_interval": .08,
            "legit_interval": .04 if profile == "higher_legit" else .08,
            "planned_mutation_s": mutation if mode == "mutated" else None})
    random.Random(20261105).shuffle(plan)
    if len(plan) != 12 or len({row["run_id"] for row in plan}) != 12:raise ValueError("all twelve frozen cells required")
    return plan


def _source_bytes():
    values = {name: (HERE/name).read_bytes() for name in SOURCE_NAMES}
    normalized = values["method.py"].decode("utf-8").replace("\r\n", "\n").encode()
    if sha(normalized) != CORE_METHOD_LF_SHA256:raise ValueError("historical statistical method changed")
    return values


def prepare(model_path, output):
    protocol();raw_model = Path(model_path).read_bytes()
    if sha(raw_model) != MODEL_SHA256:raise ValueError("exact original frozen model required; no replacement fit")
    model = json.loads(raw_model);settings = Settings(**model["P1-reaction_settings"])
    if (settings.horizon, settings.lambda_max, settings.theta_u, settings.theta_m, settings.confirmations, settings.weight_rule) != (4., .6, .35, .05, 1, "constant"):
        raise ValueError("historical main settings changed")
    sources = _source_bytes();out = protected._new_output(output);snapshot = out/"source_snapshot";snapshot.mkdir()
    for name, raw in sources.items():
        with (snapshot/name).open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    with (out/"models.json").open("xb") as stream:stream.write(raw_model);stream.flush();os.fsync(stream.fileno())
    plan_pin = _write(out/"plan.json", make_plan())
    manifest = {"schema_version": 1, "kind": "new_loopback_prepared_before_traffic_r08b", "protocol_sha256": PROTOCOL_SHA256,
        "model_sha256": MODEL_SHA256, "plan_sha256": plan_pin, "source_sha256": {name: sha(raw) for name, raw in sources.items()},
        "versions": package_versions(),
        "network_started": False, "model_fitted": False, "settings_changed": False,
        "source_amendment": "NEW server request/session/cookie instrumentation and explicit already-reviewed wait_until deadline recheck. Original archive and source files unchanged.",
        "execution": "Source/model verified on local C working storage before traffic; copy closed results to F and retain C backup.",
        "limits": "Twelve development cells; not enterprise validation or a replication of archived counts."}
    pin = _write(out/"prepared.json", manifest)
    return {"output": str(out), "prepared_sha256": pin, "run_count": 12, "network_started": False}


def public_feed(run):
    # Neither clients nor truth is read or passed to any feature/model function.
    return {key: run[key] for key in ("events", "mutations", "end_s", "observation_end_s")}


def entity_predictions(feed, model):
    groups = defaultdict(list);unresolved = []
    for event in feed["events"]:
        if set(event)&{"actor", "scenario", "truth", "ground_truth", "state_label"}:raise ValueError("private fields in observed feed")
        if event.get("session_binding_status") != "actual_server_request_session" or not event.get("server_session_id") or not event.get("target_scope_id"):
            unresolved.append(event);continue
        groups[(event["server_session_id"], event["target_scope_id"])].append(event)
    # The controlled fixture declares the same source capabilities as the
    # aggregate feed. Unattributed facts are reported separately; a future
    # unresolved event cannot change an earlier entity's availability mask.
    missing = ();output = []
    for (sid, scope), events in sorted(groups.items()):
        rows = windows({**feed, "events": events}, .2, 4., missing=missing)
        # Use exactly the legacy float-grid membership, including right edges;
        # floor(receipt//.2) disagrees at values such as an exact 1.0 seconds.
        membership = {row["index"]: [event["event_id"] for event in events
            if row["index"]*.2 <= event["received_s"] < row["end_s"]] for row in rows}
        observed = {index for index, ids in membership.items() if ids}
        if not observed:continue
        engines = legacy.estimators(model);between_empty = 0
        for row in rows[min(observed):max(observed)+1]:
            predictions = {name: engine.step(row) for name, engine in engines.items()}
            if row["index"] not in observed:between_empty += 1;continue
            hi = row["end_s"];event_ids = membership[row["index"]]
            output.append({"server_session_id": sid, "target_scope_id": scope, "window": row["index"], "end_s": hi,
                "event_ids": event_ids, "methods": predictions, "source_mask": row["mask"],
                "between_observed_empty_updates_so_far": between_empty, "runtime_private_controls_used": False})
    return {"entity_rows": output, "unresolved_event_ids": [event["event_id"] for event in unresolved],
        "observed_events": len(feed["events"]), "bound_events": sum(map(len, groups.values())), "unresolved_events": len(unresolved),
        "events_at_or_after_observation_end": sum(event["received_s"] >= feed["observation_end_s"] for event in feed["events"]),
        "unresolved_source_groups_masked": list(missing),
        "unresolved_source_groups_unattributed": sorted({event["source"] for event in unresolved}),
        "source_capability_is_whole_behaviour_coverage": False, "empty_entity_updates_are_not_new_observations": True}


def controlled_labels(run, entities):
    """Label-side actual response/parent-RPC binding, never an inference input."""
    owners = defaultdict(set)
    for client in run["clients"]:
        response = client.get("actual_response_binding")
        if response and response.get("request_id"):owners[response["request_id"]].add(client["actor"])
    # A flow's parent server request actually received the child response ID.
    # No IP, private case identifier or unverified client parent header joins it.
    for _ in range(3):
        changed = False
        for event in run["events"]:
            child = event.get("downstream_request_id");parent = event.get("request_id")
            if event["source"] == "flow" and child and owners[parent]:
                before = len(owners[child]);owners[child].update(owners[parent]);changed |= len(owners[child]) != before
        if not changed:break
    public_owners = defaultdict(set)
    for event in run["events"]:
        key = event.get("server_session_id"), event.get("target_scope_id")
        public_owners[key].update(owners[event.get("request_id")])
    truth = sorted(run["truth"], key=lambda row: row["time_s"]);labels = []
    for row in entities:
        roles = public_owners[(row["server_session_id"], row["target_scope_id"])]
        if roles == {"legit"}:label, reason = 0, None
        elif roles == {"agent"}:
            phase = [item["state"] for item in truth if item["time_s"] < row["end_s"]]
            label, reason = (phase[-1], None) if phase else (None, "missing_controlled_phase")
        else:label, reason = None, "mixed_or_unreviewed_public_entity_scope"
        labels.append({"server_session_id": row["server_session_id"], "target_scope_id": row["target_scope_id"], "window": row["window"],
            "state_label": label, "unknown_reason": reason, "controlled_owner_roles": sorted(roles)})
    return labels


def _metrics(pairs):
    matrix = [[0]*7 for _ in range(6)];unknown = 0
    for label, prediction in pairs:
        if label is None:unknown += 1;continue
        matrix[label][6 if prediction < 0 else prediction] += 1
    known = sum(map(sum, matrix));correct = sum(matrix[i][i] for i in range(6))
    return {"known": known, "unknown_target": unknown, "correct": correct, "accuracy_abstentions_as_miss": correct/known if known else None,
        "abstentions_known": sum(row[6] for row in matrix), "normal_active_labels": sum(matrix[0][1:6]), "confusion_6x7": matrix}


def analyze_case(run, predictions):
    entities = predictions["entity"]["entity_rows"];labels = controlled_labels(run, entities);result = {}
    global_outputs = {name: {row["window"]: row for row in rows} for name, rows in predictions["aggregate"].items()}
    for method in legacy.METHODS:
        result[method] = {}
        for stage in ("observation_prediction", "fusion_prediction", "prediction"):
            result[method][stage] = {view: _metrics([(label["state_label"],
                (global_outputs[method][row["window"]] if view == "aggregate_broadcast" else row["methods"][method])[stage])
                for row, label in zip(entities, labels)]) for view in ("aggregate_broadcast", "entity")}
    return {"run_id": run["run_id"], "scenario": run["scenario"], "profile": run.get("profile"), "mode": run["mode"], "source_accounting": {
        key: predictions["entity"][key] for key in ("observed_events", "bound_events", "unresolved_events", "events_at_or_after_observation_end", "unresolved_source_groups_masked")},
        "nonempty_entity_windows": len(entities), "actual_public_session_scopes": len({(row["server_session_id"], row["target_scope_id"]) for row in entities}),
        "paired_same_entity_targets": result, "labels": labels,
        "s0_interpretation": "Session rotation changes representation/history; S0 has no attacking agent. No attribution-only FP reduction is asserted.",
        "oracle_assurance": "controlled experiment client response IDs and observed server RPC edges, separate from model evidence"}


def run(prepared, prepared_sha256):
    protocol();root = protected._canonical(prepared, directory=True)
    manifest = protected.strict_json(protected._read(root/"prepared.json", prepared_sha256, 2*1024*1024))
    if manifest["protocol_sha256"] != PROTOCOL_SHA256 or manifest["model_sha256"] != MODEL_SHA256 or manifest["network_started"] is not False:
        raise ValueError("reviewed prepared loopback protocol/model required")
    if manifest.get("versions") != package_versions():raise ValueError("runtime versions differ from reviewed preparation")
    for name, raw in _source_bytes().items():
        if sha(raw) != manifest["source_sha256"][name] or (root/"source_snapshot"/name).read_bytes() != raw:raise ValueError("source changed after preparation")
    model = json.loads(protected._read(root/"models.json", MODEL_SHA256, 2*1024*1024))
    plan = protected.strict_json(protected._read(root/"plan.json", manifest["plan_sha256"], 2*1024*1024))
    if plan != make_plan():raise ValueError("prepared schedule changed")
    _write(root/"collection-started.json", {"protocol_sha256": PROTOCOL_SHA256, "prepared_sha256": prepared_sha256, "retry_allowed": False})
    for name in ("predictions", "private_runs", "analysis", "failures"):(root/name).mkdir()
    results, failures = [], []
    for position, spec in enumerate(plan):
        bed = source.Testbed()
        try:
            factory = lambda snap, clock, duration: legacy.FinalObserver(snap, clock, duration, model, .2, order_offset=position%4)
            observed = bed.run(spec["scenario"], spec["mode"], spec["seed"], spec["duration"], spec["run_id"],
                2., spec["action_interval"], factory, planned_mutation_s=spec["planned_mutation_s"], repeat_episodes=True,
                episode_rest=.5, legit_interval=spec["legit_interval"])
            observed.update(profile=spec["profile"], family=spec["family"])
            feed = public_feed(observed)
            predictions = {"aggregate": observed["online"]["methods"], "entity": entity_predictions(feed, model),
                "protocol_sha256": PROTOCOL_SHA256, "model_sha256": MODEL_SHA256, "ground_truth_used": False}
            pin = _write(root/"predictions"/(spec["run_id"]+".json"), predictions)  # flush/fsync BEFORE label join.
            summary = analyze_case(observed, predictions);summary["predictions_before_labels_sha256"] = pin
            _write(root/"private_runs"/(spec["run_id"]+".json"), observed)
            _write(root/"analysis"/(spec["run_id"]+".json"), summary);results.append(summary)
            print(spec["run_id"], "closed", "events", len(feed["events"]), "entity_windows", summary["nonempty_entity_windows"], flush=True)
        except Exception as error:
            failure = {"run_id": spec["run_id"], "error_type": type(error).__name__, "replacement_performed": False}
            with bed.world.lock:
                partial = {key: list(getattr(bed.world, key, [])) for key in ("events", "mutations", "truth", "clients")}
            _write(root/"failures"/(spec["run_id"]+".json"), {**failure, "partial": partial});failures.append(failure)
            print(spec["run_id"], "failed", type(error).__name__, flush=True)
        finally:bed.close()
    changed_sources = {name: sha(raw) for name, raw in _source_bytes().items()} != manifest["source_sha256"]
    report = {"kind": "new_loopback_entity_development_diagnostic_r08b", "protocol_sha256": PROTOCOL_SHA256, "model_sha256": MODEL_SHA256,
        "prepared_sha256": prepared_sha256, "completed_cases": len(results), "failed_cases": failures, "planned_cases": 12,
        "versions": package_versions(),
        "new_model_fit": False, "old_archive_or_labels_modified": False, "source_changed_during_collection": changed_sources, "cases": results,
        "limits": ["One family per cell; no confirmatory inference or enterprise accuracy.", "Global output broadcast onto public units is intentionally a representation diagnostic.",
            "Authentication rotation changes per-session density/history; it is distinct from identifying a physical agent.", "Unknown/unbound source facts and target labels are retained."]}
    _write(root/"report.json", report)
    return {"completed_cases": len(results), "failed_cases": len(failures), "source_changed_during_collection": changed_sources,
            "report_sha256": sha((root/"report.json").read_bytes())}


def main():
    parser = argparse.ArgumentParser(description=__doc__);sub = parser.add_subparsers(dest="command", required=True)
    first = sub.add_parser("prepare");first.add_argument("--models", required=True);first.add_argument("--output", required=True)
    second = sub.add_parser("run");second.add_argument("--prepared", required=True);second.add_argument("--prepared-sha256", required=True)
    args = parser.parse_args()
    value = prepare(args.models, args.output) if args.command == "prepare" else run(args.prepared, args.prepared_sha256)
    print(json.dumps(value), flush=True)
    return 0 if args.command == "prepare" or (value["completed_cases"] == 12 and not value["failed_cases"] and not value["source_changed_during_collection"]) else 2


if __name__ == "__main__":raise SystemExit(main())
