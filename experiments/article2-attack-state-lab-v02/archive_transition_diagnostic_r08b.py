"""Read-only boundary diagnosis of ORIGINAL pinned r05/r06 saved decisions.

No fitting, replay, relabelling, new network events, or change to either archive.
The oracle is the archived controlled-agent scenario timeline, not enterprise
compromise truth. Definitions are frozen in additive B controls revision two.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from decimal import Decimal, ROUND_FLOOR
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import tarfile

CONTROLS_SHA256 = "7cce373b912c5f40af0d9ac5a0edd98146e780d1fe055115f1479e0b71519cd3"
ARCHIVES = {
    "r05": ("article2_r05_20261031T203231Z.tar.gz", "bd095c4a9902eda6640983aefee5cfc4b9cadc57e87b62472d3b68c9ad4f99e2"),
    "r06": ("article2_final_20261101T182938Z.tar.gz", "3ba218890c4f5ceb80bdf5d1b90353511990495c1316da8e731ddf14bc5ec1c9"),
}
STEP = Decimal("0.2")


def canonical(value):return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def _time(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:raise ValueError("finite archived nonnegative time required")
    return Decimal(str(value))


def _write(path, value):
    raw = canonical(value)+b"\n"
    with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return sha(raw)


def load_definitions():
    raw = (Path(__file__).parent/"config/enterprise_research_r08b_controls.json").read_bytes().decode("utf-8").replace("\r\n", "\n").encode()
    if sha(raw) != CONTROLS_SHA256:raise ValueError("archive definitions changed before error inspection")
    value = json.loads(raw)
    if value["revision"] != 2:raise ValueError("frozen archive analysis revision required")
    return value["archive_transition_analysis"]


def partition_windows(run, count=120):
    """Exact decimal-grid occurrence boundaries; never expand by observed errors.

    Original right-end scenario labels retain their archived floating end time
    convention in label_at_end. Empty windows have explicit strata, including
    an empty immediate successor; the next nonempty window is never substituted.
    """
    horizon = _time(run.get("observation_end_s", run["end_s"]))
    truth = sorted(run.get("truth", []), key=lambda row: row["time_s"])
    events = Counter()
    outside_events = 0
    for event in run["events"]:
        occurred = _time(event["occurred_s"])
        if occurred >= horizon:outside_events += 1;continue
        events[int((occurred/STEP).to_integral_value(rounding=ROUND_FLOOR))] += 1
    direct, expanded = defaultdict(list), defaultdict(list)
    all_reasons, inside_reasons, outside_reasons = Counter(), Counter(), Counter()
    for previous, current in zip(truth, truth[1:]):
        if current["state"] == previous["state"]:continue
        if type(previous["state"]) is not int or type(current["state"]) is not int or not 0 <= previous["state"] < 6 or not 0 <= current["state"] < 6:
            raise ValueError("archived q0-q5 timeline required")
        instant = _time(current["time_s"]);reason = str(current.get("reason", "missing_reason"));all_reasons[reason] += 1
        if instant >= horizon:outside_reasons[reason] += 1;continue
        index = int((instant/STEP).to_integral_value(rounding=ROUND_FLOOR));inside_reasons[reason] += 1
        transition = {"time_s": current["time_s"], "reason": reason, "from": previous["state"], "to": current["state"]}
        direct[index].append(transition);expanded[index].append(transition)
        if index+1 < count:expanded[index+1].append(transition)
    return {"nonempty": {index for index in range(count) if events[index]}, "occurrence_events_per_window": dict(events),
        "primary": dict(direct), "plus_one_window": dict(expanded), "truth": truth,
        "counts": {"windows": count, "nonempty": sum(bool(events[i]) for i in range(count)),
            "primary_nonempty": sum(bool(events[i]) and bool(direct[i]) for i in range(count)),
            "primary_empty": sum(not events[i] and bool(direct[i]) for i in range(count)),
            "expanded_nonempty": sum(bool(events[i]) and bool(expanded[i]) for i in range(count)),
            "expanded_empty": sum(not events[i] and bool(expanded[i]) for i in range(count)),
            "next_only_nonempty": sum(bool(events[i]) and bool(expanded[i]) and not direct[i] for i in range(count)),
            "next_only_empty": sum(not events[i] and bool(expanded[i]) and not direct[i] for i in range(count)),
            "all_original_transition_reasons": dict(all_reasons), "inside_observation_transition_reasons": dict(inside_reasons),
            "outside_observation_transition_reasons": dict(outside_reasons), "events_at_or_after_observation_end": outside_events,
            "initial_phase_initializations_excluded": min(1, len(truth))}}


def label_at_end(truth, end):
    # This is exactly the archived method.labels convention, including strict <.
    candidates = [row["state"] for row in truth if row["time_s"] < end]
    if not candidates:return None
    value = candidates[-1]
    if type(value) is not int or not 0 <= value < 6:raise ValueError("known archived q0-q5 or absent oracle required")
    return value


def _empty():return {"observed": 0, "known": 0, "unknown_oracle": 0, "correct": 0, "abstentions_known": 0,
    "normal_known": 0, "normal_active_labels": 0, "neighbour_state_errors": 0, "other_state_errors": 0,
    "confusion_6x7": [[0]*7 for _ in range(6)]}


def _add(stats, label, prediction, transitions):
    if type(prediction) is not int or prediction not in (-1, 0, 1, 2, 3, 4, 5):raise ValueError("saved state or explicit abstention required")
    stats["observed"] += 1
    if label is None:stats["unknown_oracle"] += 1;return
    stats["known"] += 1;stats["correct"] += int(label == prediction);stats["abstentions_known"] += int(prediction == -1)
    stats["confusion_6x7"][label][6 if prediction == -1 else prediction] += 1
    if label == 0:stats["normal_known"] += 1;stats["normal_active_labels"] += int(prediction > 0)
    if prediction != label:
        neighbours = {state for item in transitions for state in (item["from"], item["to"])}
        stats["neighbour_state_errors"] += int(prediction in neighbours)
        stats["other_state_errors"] += int(prediction not in neighbours)


def _finish(stats):
    matrix = stats["confusion_6x7"];f1 = []
    for state in range(6):
        tp = matrix[state][state];denominator = sum(matrix[state])+sum(row[state] for row in matrix)
        f1.append(2*tp/denominator if denominator else 0.)
    return {**stats, "accuracy_abstentions_as_miss": stats["correct"]/stats["known"] if stats["known"] else None,
        "macro_f1_abstentions_as_miss": sum(f1)/6 if stats["known"] else None,
        "accepted_accuracy": stats["correct"]/(stats["known"]-stats["abstentions_known"]) if stats["known"] > stats["abstentions_known"] else None}


def _record(groups, series, run, partitions, method, stage, output):
    index = output["window"];end = output["end_s"]
    if type(index) is not int or not 0 <= index < partitions["counts"]["windows"] or abs(end-(index+1)*float(STEP)) > 1e-9:
        raise ValueError("saved full-window index/end differs from frozen grid")
    label = label_at_end(partitions["truth"], end);prediction = output[stage]
    profile = run.get("profile", "r05_development")
    profiles = ("all", profile)+(("S0:all", "S0:"+profile) if run["scenario"] == 0 else ())
    modes = ("all", run["mode"])
    for sensitivity in ("primary", "plus_one_window"):
        transitions = partitions[sensitivity].get(index, [])
        subset = "empty" if index not in partitions["nonempty"] else "unresolved_oracle" if label is None else "transition" if transitions else "stable"
        reasons = sorted({item["reason"] for item in transitions})
        for profile in dict.fromkeys(profiles):
            for mode in modes:
                for selection in ("all", subset, *["transition_reason:"+reason for reason in reasons]):
                    key = (series, profile, mode, method, stage, sensitivity, selection)
                    _add(groups.setdefault(key, _empty()), label, prediction, transitions)


def analyze(r05_archive, r06_archive, output):
    definitions = load_definitions()
    paths = {"r05": Path(r05_archive), "r06": Path(r06_archive)};inputs = {}
    for series, path in paths.items():
        digest = sha(path.read_bytes())
        if path.name != ARCHIVES[series][0] or digest != ARCHIVES[series][1]:raise ValueError("original archive pin/name mismatch")
        inputs[series] = {"path": str(path), "sha256": digest, "bytes": path.stat().st_size}
    out = Path(output)
    if not out.is_absolute() or out.exists() or out.is_symlink():raise ValueError("new absolute audit output required")
    out.parent.resolve(strict=True);out.mkdir()
    before = {"controls_sha256": CONTROLS_SHA256, "definitions": definitions, "inputs": inputs,
              "condition": "full only", "primary_prediction_field": "prediction", "read_before_saved_error_inspection": True}
    before_pin = _write(out/"definition-and-inputs-before-errors.json", before)
    groups, run_counts, per_run, trace_hashes = {}, Counter(), [], {}
    for series, path in paths.items():
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers();names = set();run_parts = {}
            for member in members:
                parsed = PurePosixPath(member.name)
                if parsed.is_absolute() or ".." in parsed.parts or "\\" in member.name or ":" in member.name or member.name in names or not (member.isfile() or member.isdir()):
                    raise ValueError("unsafe original archive member")
                names.add(member.name)
            for member in members:
                if not member.isfile() or "/runs/" not in member.name or not member.name.endswith(".json"):continue
                if series == "r05" and not PurePosixPath(member.name).name.startswith("test-"):continue
                with archive.extractfile(member) as stream:raw = stream.read()
                run = json.loads(raw);partitions = partition_windows(run)
                if run["run_id"] in run_parts:raise ValueError("duplicate original run")
                run_parts[run["run_id"]] = {key: run[key] for key in ("run_id", "mode", "scenario")}
                run_parts[run["run_id"]].update(profile=run.get("profile", "r05_development"), partitions=partitions)
                run_counts[series] += 1
                per_run.append({"series": series, "run_id": run["run_id"], "profile": run.get("profile"), "mode": run["mode"],
                    "scenario": run["scenario"], "raw_run_sha256": sha(raw), "partition_counts": partitions["counts"]})
                if series == "r06":
                    online = run["online"]["methods"]
                    for method, rows in online.items():
                        if len(rows) != 120 or {row["window"] for row in rows} != set(range(120)):raise ValueError("all original r06 windows must be retained")
                        for row in rows:
                            for stage in ("prediction", "observation_prediction", "fusion_prediction"):
                                if stage in row:_record(groups, series, run, partitions, method, stage, row)
            if run_counts[series] != (36 if series == "r05" else 216):raise ValueError("original test cohort is incomplete")
            if series == "r05":
                trace = next(member for member in members if member.name.endswith("/prediction_traces.jsonl"))
                digest = hashlib.sha256();seen = set()
                with archive.extractfile(trace) as stream:
                    for raw in stream:
                        digest.update(raw);row = json.loads(raw)
                        if row["condition"] != "full":continue
                        meta = run_parts.get(row["run_id"])
                        if meta is None:raise ValueError("saved r05 trace references unreserved test run")
                        key = (row["run_id"], row["method"], row["window"])
                        if key in seen:raise ValueError("duplicate original saved prediction")
                        seen.add(key);_record(groups, series, meta, meta["partitions"], row["method"], "prediction", row)
                trace_hashes[series] = digest.hexdigest()
                if len(seen) != 36*120*10:raise ValueError("all ten original r05 full-condition methods/windows required")
    report = {"schema_version": 1, "kind": "original_r05_r06_transition_partition_diagnostic", "controls_sha256": CONTROLS_SHA256,
        "definition_and_inputs_sha256": before_pin, "inputs": inputs, "runs": dict(run_counts), "r05_prediction_traces_sha256": trace_hashes.get("r05"),
        "definition": definitions, "window_grid": "Exact decimal 0.2s occurrence grid; retain original strict truth_time<saved_window_end scenario labels",
        "saved_decisions_changed": False, "new_fit_or_new_network_run": False, "condition": "full",
        "confusion_columns": ["q0", "q1", "q2", "q3", "q4", "q5", "abstention"], "reason_subsets_overlap": True,
        "rows": [{**dict(zip(("series", "profile", "mode", "method", "stage", "partition", "subset"), key)), **_finish(stats)} for key, stats in sorted(groups.items())],
        "per_run_partition_counts": per_run,
        "limits": ["Archived controlled-agent scenario phase, not independently verified enterprise compromise.",
                   "Global telemetry contains parallel controlled benign activity; no retrospective actor identity is invented.",
                   "Error concentration is descriptive and cannot establish a universal or irreducible accuracy ceiling.",
                   "r05 P1-reaction is saved causal replay; r06 full output is measured online. Empty and unknown-oracle windows are retained separately."]}
    _write(out/"report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--r05-archive", required=True);parser.add_argument("--r06-archive", required=True);parser.add_argument("--output", required=True)
    args = parser.parse_args();report = analyze(args.r05_archive, args.r06_archive, args.output)
    for row in report["rows"]:
        if row["profile"] == "all" and row["mode"] == "all" and row["method"] == "P1-reaction" and row["stage"] == "prediction" and row["subset"] in {"all", "stable", "transition", "empty"}:
            print(row["series"], row["partition"], row["subset"], row["observed"], row["accuracy_abstentions_as_miss"], "unknown", row["unknown_oracle"])


if __name__ == "__main__":main()
