"""Reconstruct paired use-time outcomes from local predictions, reference and marker logs."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

from .study import ARMS, CONTENTS, HERE, MS, plan


def check(ok, why):
    if not ok:
        raise ValueError(why)


def rows(path):
    with path.open(encoding="utf-8") as file:
        return [json.loads(row) for row in file]


def keyed(values):
    result = {v["task"]: v for v in values}
    check(len(result) == len(values), "duplicate task")
    return result


def order(end, source, committed):
    if end <= source:
        return "before_probe"
    if end <= committed:
        return "between_probe_and_use"
    return "after_use"


def overlap(groups):
    if not groups or any(not values for values in groups):
        return None
    lo, hi = max(min(values) for values in groups), min(max(values) for values in groups)
    return [lo, hi] if lo <= hi else None


def report(path):
    p = json.loads((HERE / "protocol.json").read_bytes())
    reg = json.loads((HERE / "registration.json").read_bytes())
    expected_hash = sha256((HERE / "registration.json").read_bytes()).hexdigest()
    check(json.loads((path / "environment.json").read_bytes())["registration_sha256"] == expected_hash,
          "unregistered collection")
    for name, digest in reg["sha256"].items():
        check(sha256((HERE / name).read_bytes()).hexdigest() == digest, "changed registration: "+name)
    predictions = keyed(rows(path / "predictions.jsonl"))
    references = rows(path / "references.jsonl")
    reference_by_task = keyed(references)
    markers = defaultdict(list)
    for row in rows(path / "markers.jsonl"):
        markers[row["task"]].append(row)
    check(set(markers) <= set(predictions), "marker without prediction")
    check(set(predictions) == set(reference_by_task), "unpaired records")
    schedule = plan(p)
    by_index = {item["index"]: item for item in references}
    check(len(by_index) == len(references) and set(by_index) <= set(range(len(schedule))), "invalid indices")
    groups = {arm: Counter() for arm in ARMS}
    strata = defaultdict(lambda: defaultdict(list))
    triplets = defaultdict(list)
    operating = Counter()
    planned_and_actual = Counter()
    gaps = defaultdict(list)
    for setting in schedule:
        if setting["index"] not in by_index:
            continue
        ref = by_index[setting["index"]]
        check(all(ref[k] == v for k,v in setting.items()), "schedule mismatch")
        key = ref["task"]
        row = predictions[key]
        reply, effect = row["reply"], row["applied"]
        check(reply["task"] == effect["task"] == key and ref["content_sha256"] == sha256(CONTENTS).hexdigest(),
              "binding or read mismatch")
        begin, end = ref["begin_ns"], ref["end_ns"]
        request, source, received = row["request_ns"], reply["source_ns"], row["received_ns"]
        decision, start, used = row["decision_ns"], effect["start_ns"], effect["commit_ns"]
        chain = (begin, request, source, received, decision, start, used)
        check(all(type(t) is int for t in (*chain,end)) and begin == row["snapshot_ns"]
              and begin < end and tuple(sorted(chain)) == chain and not (start < end <= used),
              "timeline or atomic application mismatch")
        check(type(reply["active"]) is bool and reply["active"] == (source < end), "status/reference mismatch")
        age_at_decision = decision - begin
        baseline = age_at_decision <= p["legacy_limit_ms"]*MS
        expected = {"baseline": baseline, "age": baseline and age_at_decision <= p["age_only_limit_ms"]*MS,
                    "probe": baseline and reply["active"]}
        check(expected == row["selections"], "decisions inconsistent with inputs")
        expected_markers = [arm for arm in ARMS if expected[arm]]
        actual_markers = markers[key]
        check(actual_markers == ([dict(task=key, kind="marker", arm=arm, start_ns=start) for arm in expected_markers]
                                 or [dict(task=key, kind="withheld", start_ns=start)]), "marker log mismatch")
        live = used < end
        status = "active" if live else "finished"
        actual = order(end, source, used)
        planned_and_actual[setting["condition"]+"/"+actual] += 1
        operating[status] += 1
        for arm in ARMS:
            groups[arm][status + ("_applied" if arm in expected_markers else "_withheld")] += 1
        delay = setting["delay_ms"]
        age = used - begin
        strata[delay][status].append(age)
        strata[delay][setting["condition"]].append(age)
        triplets[setting["block"], delay].append(age)
        for k, v in (("probe_round_trip",received-request), ("status_to_commit",used-source),
                     ("decision_to_commit",used-decision), ("marker_write_to_commit",used-start)):
            gaps[k].append(v)
    spread = {str(delay): {
        "complete_triplets": sum(len(values)==3 for (_,d),values in triplets.items() if d==delay),
        "within_prespecified_spread": sum(len(values)==3 and max(values)-min(values) <= p["paired_age_spread_limit_ms"]*MS
                                         for (_,d),values in triplets.items() if d==delay),
        "range_ns": {key: [min(values),max(values)] for key,values in strata[delay].items() if values},
        "active_finished_overlap_ns": overlap([strata[delay][side] for side in ("active","finished")]),
        "three_condition_overlap_ns": overlap([strata[delay][side] for side in p["snapshot_to_finish_fraction"]]),
    } for delay in p["snapshot_to_use_target_ms"]}
    endpoints = {arm: {k: counts[k] for k in ("active_applied","active_withheld","finished_applied","finished_withheld")}
                 for arm,counts in groups.items()}
    return {"planned":len(schedule), "observed":len(by_index), "unresolved":len(schedule)-len(by_index),
            "actual_states":dict(operating), "planned_actual_order":dict(planned_and_actual),
            "paired_decisions":endpoints, "age_groups":spread,
            "observed_time_range_ns":{k:[min(v),max(v)] for k,v in gaps.items()}}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--verify", action="store_true")
    args = cli.parse_args()
    result = report(args.directory)
    if args.verify:
        check(result == json.loads((HERE / "result.json").read_bytes()), "outcomes differ")
    print(json.dumps(result, indent=2, sort_keys=True))
