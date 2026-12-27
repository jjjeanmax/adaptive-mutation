"""Optimistic replay only. The retrospectively matched line is unavailable online."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import capture221 as archive
from capture221 import HERE
from phase_request_confirmed_span import RecoveredPace
from phase_request_dispatch_tree import Admission, DispatchModel, Observation
from phase_request_handler_history import FORWARD, handler
from phase_request_task_intake import Task


PLAN = "ce10ef039bce4a188ca597e544da4fb586636f43777f52e7aab7d50abec75fa7"
MODEL = "773b06e099df2b0dcfe1ebfd8e11b8a1f6e840083a33465e0ce550b38a065fc4"
JOBS = (Task("session", "a", 1), Task("session", "b", 1))
LIMIT = 250_000_000
AMBIGUOUS = 1 | 16 | 32


def check(ok, where):
    if not ok:
        raise ValueError(where)


def digest(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def assigned(folder, part):
    # Source verifies raw archive pin and family separation before replay.
    for run in archive.source(folder, part):
        owners = archive.ARCH.p.targets(run)
        stream = []
        reference = []
        services = {}
        last = -1
        for stamp, index, e in archive.ARCH.p.events(run):
            if e["target"] == "peer":
                continue
            at = round(stamp * 1e9)
            start = round(e["occurred_s"] * 1e9)
            check(last < at and start <= at, "time order")
            last = at
            lane, phase = owners[index]
            svc = services.setdefault(e["target"], len(services))
            stream.append((at, start, lane, svc, e["method"], e["path"], e["status"]))
            reference.append(None if lane is None else (phase if lane else 0))
        flows = [e for e in run["events"] if e["source"] == "flow"]
        yield stream, reference, len(flows), sum(
            "request_id" in e and "downstream_request_id" in e for e in flows)


def signal(previous, at, start, method, kind):
    """Previous registered 2xx relay only. No current result or reference phase."""
    return (method == "POST" and kind == FORWARD and previous is not None
            and previous < start <= at and 0 < at - previous <= LIMIT)


def forecast(model, stream):
    observer = RecoveredPace(model, JOBS)
    previous = [None, None]
    for j, (at, start, lane, service, method, path, status) in enumerate(stream):
        if lane is None:
            previous = [None, None]
            observer = RecoveredPace(model, JOBS)
            yield 63, False
            continue
        kind = handler(method, path)
        token = f"n{j}"
        op = Observation(token, method, service, kind, JOBS[lane], JOBS[lane])
        # Synthetic ordering of admission arguments only, never latency evidence.
        sample = Admission(JOBS, frozenset((token,)), (1-lane, lane), 1)
        result = observer.issue_at(at, (op,), None, sample, sent=0, decision=2)
        check(not observer.reason and observer.fast_lanes == (lane,), "assignment")
        yield result[0][0], signal(previous[lane], at, start, method, kind)
        check(observer.close(((token, status, None),)), "closure")
        previous[lane] = (at if method == "POST" and path == "/relay"
                          and 200 <= status < 300 else None)


def narrow(mask, witness):
    return 16 if witness and mask == AMBIGUOUS else mask


def tally(cell, truth, mask):
    cell.update(n=1, correct=int(mask == truth), excluded=int(not mask & truth),
                ambiguous=int(mask.bit_count() > 1))


def finalize(cell):
    n = cell["n"]
    return dict(n=n, correct=cell["correct"], excluded=cell["excluded"],
                ambiguous=cell["ambiguous"],
                passes_without_timing=bool(n and 5*cell["correct"] >= 4*n
                                           and 20*cell["excluded"] <= n))


def evaluate(series, model):
    counts = Counter()
    groups = {name: [Counter() for q in range(6)] for name in ("base", "narrow")}
    phases = {name: [0]*6 for name in ("signal", "changed")}
    for stream, reference, flows, linked in series:
        counts.update(runs=1, requests=len(stream), flow=flows, flow_ids=linked)
        rows = list(forecast(model, stream))
        found = set()
        for (mask, match), q in zip(rows, reference, strict=True):
            if q is None:
                check(mask == 63 and not match, "unresolved line")
                counts["unresolved"] += 1
                continue
            truth = 1 << q
            refined = narrow(mask, match)
            tally(groups["base"][q], truth, mask)
            tally(groups["narrow"][q], truth, refined)
            counts.update(known=1, candidates=int(mask == AMBIGUOUS))
            if match:
                phases["signal"][q] += 1
                found.add("signal")
            if refined != mask:
                phases["changed"][q] += 1
                found.add("changed")
                counts.update(new_correct=int(truth == refined),
                              new_exclusions=int(bool(mask & truth) and not refined & truth),
                              already_excluded=int(not mask & truth))
        counts.update(runs_signal=int("signal" in found), runs_changed=int("changed" in found))
    out = {k: [finalize(x) for x in group] for k, group in groups.items()}
    for name in out:
        check(sum(x["n"] for x in out[name]) + counts["unresolved"] == counts["requests"],
              "coverage")
    check(sum(phases["changed"]) == (counts["new_correct"] + counts["new_exclusions"]
                                      + counts["already_excluded"]), "delta")
    return dict(counts=dict(counts), phases=phases, grades=out,
                supported=bool(counts["new_correct"] and not counts["new_exclusions"]),
                signal_counterexamples=sum(phases["signal"]) - phases["signal"][4],
                changed_counterexamples=sum(phases["changed"]) - phases["changed"][4])


def score(folder):
    check(digest(HERE / "PLAN230B.md") == PLAN, "plan")
    model_path = HERE / "model222.json"
    check(digest(model_path) == MODEL, "model")
    model = DispatchModel(json.loads(model_path.read_bytes()))
    parts = {k: evaluate(assigned(folder, k), model) for k in archive.PARTS}
    for key, result in parts.items():
        check(result["counts"]["requests"] == archive.N[key], "request count")
    return dict(parts=parts, supported=all(x["supported"] for x in parts.values()),
                phase_order=list(range(6)), model=MODEL, plan=PLAN,
                script=digest(Path(__file__)), delivery=None, corporate=None,
                assignment="retrospective_compatibility", proxy="prior_successful_relay",
                archives=dict(test=archive.REF.ARCHIVES["r05"][1], r04=archive.R04,
                              r06=archive.REF.ARCHIVES["r06"][1]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = score(args.folder)
    output = HERE / "transfer230b.json"
    if args.write:
        with output.open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    check(result == json.loads(output.read_bytes()), "published aggregate")
    for item, case in result["parts"].items():
        print(item, case["counts"], case["phases"], case["supported"])
