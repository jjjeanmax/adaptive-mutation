"""Passive request binding audit for sealed EVE 333F, G and H. Aggregates only."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path("G:/dissertation/Lab02/eve-20261230")


def check(ok):
    if not ok:
        raise ValueError("archive, order, timing or binding mismatch")


def digest(obj):
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return sha256(raw.encode("ascii")).hexdigest()


def measure(s):
    name = f"seal333{s}.json"
    folder = ROOT / f"series333{s}"
    seal = json.loads((HERE / name).read_bytes())
    check(seal == json.loads((folder / name).read_bytes()))
    check(sha256((HERE / "peer333f.py").read_bytes()).hexdigest() == seal["code"]["peer333f.py"])

    def read(file):
        raw = (folder / file).read_bytes()
        check(sha256(raw).hexdigest() == seal["files"][file])
        if file.endswith(".jsonl"):
            return [json.loads(row) for row in raw.splitlines()]
        return json.loads(raw)

    # The key links logs for auditing only. No truth fields enter candidate selection.
    manifest = {}
    for meta, group in read("keys.json"):
        _, _, kind, _, goal, program, inputs = meta
        result = [{1: y*z, 8: x, 32: y}[kind] for x, y, z in inputs]
        check(sorted(i for _, i in group) == [0, 1, 2])
        for key, arm in group:
            check(key not in manifest)
            manifest[key] = (digest(program), digest(inputs), result, goal, s in "fh" and arm == 2)
    check(len(manifest) == 180)
    records = read("data.jsonl")
    data = {(event, key): v for event, key, v in records}
    check(len(data) == len(records) == 2 * len(manifest))
    counts = Counter()
    seen = set()
    prior = []
    active = None
    last_done = 0
    workers = set()
    for event, key, payload in read("exercise.jsonl"):
        fp, di, output, goal, needs_offer = manifest[key]
        check(payload[0] == fp)
        if event == "prepare":
            check(active is None and key not in seen)
            check(data["prepare", key][:2] == [fp, di])
            check(data["run", key][0] == fp and digest(data["run", key][1]) == di)
            _, extra, who, proposal, ready = payload
            check(extra == digest(None) and proposal is None and last_done < ready)
            workers.add(tuple(who))
            active = key
            agreed = None
            continue
        check(active == key)
        if event == "offer":
            check(needs_offer and agreed is None)
            agreed = payload[2]
            check(ready < agreed)
            continue
        check(event == "run" and (agreed is not None) == needs_offer)
        _, actual_di, actual_output, parsed, first, done, local = payload
        check(actual_di == di and actual_output == output and ready < parsed < first < done)
        if needs_offer:
            check(agreed < parsed <= local[0] <= local[2] <= first)
            counts["offer"] += 1
        else:
            check(local is None)
        # Comparison without the instance key or closure history. 'di' is an
        # optimistic extra observation, only logged after computation on this peer.
        same = [r for r in prior if r[0] == fp]
        joint = [r for r in same if r[1] == di]
        counts["earlier_program"] += bool(same)
        counts["earlier_joint"] += bool(joint)
        counts["earlier_program_other_input"] += any(r[1] != di for r in same)
        counts["earlier_joint_other_output"] += any(r[2] != output for r in joint)
        counts["earlier_joint_other_goal"] += any(r[3] != goal for r in joint)
        for ms in (250, 1000):
            fresh = [r for r in joint if parsed - r[4] < ms * 1_000_000]
            counts[f"earlier_joint_{ms}ms"] += bool(fresh)
            counts[f"earlier_joint_other_goal_{ms}ms"] += any(r[3] != goal for r in fresh)
        counts["calls"] += 1
        prior.append((fp, di, output, goal, ready))
        seen.add(key)
        active = None
        last_done = done
    check(active is None and seen == manifest.keys() and len(workers) == 1)
    counts["programs"] = len({r[0] for r in prior})
    counts["input_sets"] = len({r[1] for r in prior})
    counts["program_inputs"] = len({r[:2] for r in prior})
    counts["offer"] += 0
    return counts


if __name__ == "__main__":
    total = Counter()
    for suffix in "fgh":
        stats = measure(suffix)
        print(suffix, json.dumps(stats, sort_keys=True))
        total.update(stats)
    print("sum_of_three_series", json.dumps(total, sort_keys=True))
