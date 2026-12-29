"""Recheck the sealed 333E-H logs offline; report within-job differences in ns."""
import argparse
from collections import defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIMIT = 250_000_000
ARMS = {"e": ("control", "ordinary"), "f": ("control", "ordinary", "prepared"),
        "g": ("control", "data_first", "estimate_first"),
        "h": ("control", "ordinary", "prepared")}


def require(test, reason):
    if not test:
        raise ValueError(reason)


def digest(value):
    return sha256(json.dumps(value, separators=(",", ":"), sort_keys=True,
                             allow_nan=False).encode("ascii")).hexdigest()


def read_logs(root, suffix):
    folder = root / ("series333" + suffix)
    name = f"seal333{suffix}.json"
    seal = json.loads((HERE / name).read_bytes())
    require(json.loads((folder / name).read_bytes()) == seal, "seal mismatch")
    logs = {}
    for stem in ("keys", "timing", "service", "exercise", "data", "source"):
        fn = stem + (".json" if stem == "keys" else ".jsonl")
        raw = (folder / fn).read_bytes()
        require(sha256(raw).hexdigest() == seal["files"][fn], "changed " + fn)
        if stem == "keys":
            logs[stem] = json.loads(raw)
        else:
            rows = list(map(json.loads, raw.splitlines()))
            if stem == "timing":
                logs[stem] = rows
            else:
                logs[stem] = {(event, key): value for event, key, value in rows}
                require(len(logs[stem]) == len(rows), "duplicate event")
    return logs


def q(values, p=50):
    require(len(values) == 60, "incomplete contrast")
    return sorted(values)[(p * len(values) - 1) // 100]


def contrast(pairs):
    obs, ctrl = zip(*pairs)
    d = [v - c for v, c in pairs]
    return dict(control_p50=q(ctrl), observed_p50=q(obs), difference_of_p50=q(obs)-q(ctrl),
                paired_p50=q(d), paired_p95=q(d, 95), positive=sum(x > 0 for x in d),
                zero=d.count(0))


def calculate(root, s):
    logs = read_logs(root, s)
    arms = ARMS[s]
    schedule = logs["keys"]
    expected = {(doc, form, kind, status, goal)
                for doc, form, kind, status in product(
                    (1, 2), (1, 3), (1, 8, 32), ("active", "missing", "changed"))
                for goal in ({kind, 1})}
    require(len(schedule) == len(expected) == 60 and
            {tuple(meta[:5]) for meta, _ in schedule} == expected, "conditions")
    ordered = [k for _, group in schedule for k, _ in group]
    require(len(set(ordered)) == len(ordered) == 60 * len(arms)
            and ordered == [r[0] for r in logs["timing"]], "trial order")
    timings = iter(logs["timing"])
    metrics = {arm: defaultdict(list) for arm in arms[1:]}
    last = 0
    size = 5 if s in "gh" else 4
    for meta, group in schedule:
        require(sorted(i for _, i in group) == list(range(len(arms))), "missing arm")
        _, _, kind, status, goal, program, inputs = meta
        result = [{1: y*z, 8: x, 32: y}[kind] for x, y, z in inputs]
        fp = digest(program)
        stamps = {}
        for key, i in group:
            k, begin, ready, start, data, pred, *extra = next(timings)
            require(k == key and last < begin <= ready <= start <= data[0] and
                    len(data) == size and sorted(data) == data, "data timing")
            last = data[-1]
            use = logs["exercise"]["run", key]
            require(logs["data"]["run", key] == [fp, inputs] and
                    use[:3] == [fp, digest(inputs), result], "job or output mismatch")
            stamps[i] = (data[-1]-begin, data[-1]-start, data[-2]-start)
            prepared = s in "fh" and i == 2
            if prepared:
                ack, = extra
                require(begin <= ack[0] <= ack[1] <= ack[2] <= ready, "late proposal")
            else:
                require(extra == ([None] if s in "fh" else []), "unexpected proposal")
            if not i:
                require(pred is None, "control with forecast")
                continue
            require(len(pred) == size and start <= pred[0] and sorted(pred) == pred,
                    "forecast timing")
            last = max(last, pred[-1])
            tag, forecast = logs["source"]["run", key]
            service = logs["service"]["run", key]
            require(tag == fp and service[:3] == [fp, digest(forecast), forecast],
                    "forecast binding")
            v = metrics[arms[i]]
            v["confirmed"].append(pred[-1] - start)
            if s != "e":
                first = use[4]
                flushed = logs["service"]["flushed", key]
                guest, pid = logs["exercise"]["prepare", key][2]
                other, peer = logs["service"]["prepare", key][2]
                require(guest == other and pid != peer, "guest clocks or process identity")
                v["first_minus_flush"].append(first-flushed)
            if s == "g":
                require((data[1] < pred[0]) if i == 1 else (pred[1] < data[0]),
                        "dispatch order")
                v["signed"].append(data[0]-pred[0])
            if s == "h":
                require(data[1] < pred[0], "reading not first")
                if prepared and status == "active":
                    tested, answer, recorded = use[6]
                    require(use[3] <= tested <= recorded <= first, "local check")
                    v["function"].append(answer == kind and recorded < first)
                    v["purpose"].append(answer == goal and recorded < first)
        for i, label in enumerate(arms[1:], 1):
            v = metrics[label]
            for j, t in enumerate(("total", "after_start")):
                v[t].append((stamps[i][j], stamps[0][j]))
            v["early"].append(v["confirmed"][-1] < min(LIMIT, stamps[i][2], stamps[0][2]))
    out = {}
    for label, v in metrics.items():
        row = dict(n=len(v["confirmed"]), under_250ms=sum(t < LIMIT for t in v["confirmed"]),
                   early=sum(v["early"]), total=contrast(v["total"]),
                   after_start=contrast(v["after_start"]))
        if s != "e":
            row["first_minus_flush_p50"] = q(v["first_minus_flush"])
        if s == "g":
            row["read_minus_estimate_p50"] = q(v["signed"])
            row["dispatch_gap_p50"] = q([abs(t) for t in v["signed"]])
        if s == "h" and label == "prepared":
            require(len(v["function"]) == 20, "active jobs")
            row["active"] = dict(n=20, function=sum(v["function"]), purpose=sum(v["purpose"]))
        out[label] = row
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    summary = {"unit": "ns", "p50_rank": 30, "p95_rank": 57,
               "series": {s.upper(): calculate(args.root, s) for s in ARMS}}
    dst = HERE / "paired335.json"
    if args.write:
        dst.write_bytes((json.dumps(summary, indent=2) + "\n").encode("ascii"))
    else:
        require(json.loads(dst.read_bytes()) == summary, "aggregate mismatch")
        print("333E-H: 660 results, 420 paired comparisons validated")
