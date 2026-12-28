"""Replay decisions before loading the SQL outcomes. No fresh timings are taken."""
from argparse import ArgumentParser
from collections import Counter
import json
from statistics import median

import capture285 as c
import verify285 as v
from verify285 import check


OBS_SHA = "1256615833da1f17868f6175d26ac94cb218b4d52679ecdcfbb63bbba72dbc93"
APP_SHA = "34616d9d95124a755a19c93d864695d7f83373050aabc5cec5489028e7b59af4"
SCORE = c.HERE / "scores285.json"


def decode(batch):
    requests, copies, planned, sealed, received = batch
    req = []
    for (o, a, w), minimum in requests:
        owner = c.Owner(*o[:-1], tuple(c.Reserve(*x) for x in o[-1]))
        assign = c.Assignment(c.Scope(*a[0]), c.Call(*a[1]), *a[2:])
        snap = c.Snapshot(c.Link(*w[3][0]), *w[3][1:])
        waiting = c.Waiting(c.Scope(*w[0]), c.Call(*w[1]), w[2], snap)
        req.append(c.Requirement(c.Evidence(owner, assign, waiting), minimum))
    local = tuple(c.LocalCopy(c.Scope(*x[0]), *x[1:]) for x in copies)
    return c.Batch(tuple(req), local, planned, sealed, received)


def replay(row, setup):
    q = c.Call(*row["read"])
    scopes = tuple(c.Scope(*s) for s in row["scopes"])
    at = row["at"]
    batch = decode(row["batch"])
    check(q.token == row["token"] and [s.task for s in scopes] == row["tasks"]
          and all(s.session == row["session"] and s.generation == row["rev"]
                  for s in scopes), "input binding")
    start, token, end = row["opening"]
    check(start <= end <= row["prepare"] <= batch[-2] <= batch[-1] <= row["sent"]
          and row["activation"] <= row["prepare"], "pre-decision clocks")
    receipt = (c.Seen(token, q.before, end),)
    for enriched in (True, False):
        model = c.SharedReadEstimate(*setup)
        model.estimate(start, c.Call(token, "line0", "POST", q.service, c.prior.OPEN))
        model.close(c.Result(token, q.before, 200, False), True, access_source=True, closed=end)
        ans = model.shared(at, q, receipt, scopes=scopes, inputs=(batch,) if enriched else ())
        if enriched:
            check(list(ans) == row["answer"], "reconstructed prediction")
        else:
            check(list(ans) == [None, row["answer"][1]], "phase baseline")
        model.close(c.Result(q.token, q.before, 200, False), closed=row["closed"])
        check(not model.broken, "model state")
    old = [c.identify(s, q, at, (item.record,)) for s, item
           in zip(scopes, batch.requests, strict=True)]
    check(row["old"] == old and c.faults(scopes, q, at, batch) == row["faults"], "controls")
    if row["previous"] is not None:
        before, obs = row["previous"]
        previous = decode(obs)
        old_scopes = tuple(c.Scope(*s) for s in before)
        check(c.initiator(scopes, q, at, (previous,)) is None, "outdated order accepted")
        old_id = c.initiator(old_scopes, q, at, (previous,))
        check(old_id in row["tasks"] and old_id != row["answer"][0], "reassignment")
    return batch


def durations(rows):
    samples = [dict(control=min(r["controls"]), collect=r["sent"]-r["prepare"],
                    infer=r["issued"]-r["at"], transfer=r["received"]-r["issued"],
                    full=r["received"]-r["prepare"]) for r in rows]
    return dict(median_ns={k: median(s[k] for s in samples) for k in samples[0]},
                before_end=sum(r["received"] < r["end"] for r in rows),
                decision_started_after_launch=sum(r["at"] >= r["begin"] for r in rows),
                within_both={k: sum(r[k]-r["prepare"] < min(r["controls"]) for r in rows)
                             for k in ("sent", "issued", "received")})


def compare(rows, batches, ledger):
    jobs, shadow = [], []
    for row, batch, entry, planned in zip(rows, batches, ledger, c.schedule(), strict=True):
        block, size, mode, side = planned
        check((entry["block"], entry["n"], entry["mode"]) == (block, size, mode)
              and (row["previous"] is not None) == (mode == 2), "schedule")
        demand = [[x.record.assignment.scope.task, x.record.waiting.slot, x.minimum]
                  for x in batch.requests]
        cache = {x.slot: x.version for x in batch.copies}
        check(entry["demand"] == demand and dict(entry["cache"]) == cache
              and entry["planned"] == batch[2] == (mode == 4), "SQL inputs")
        needs = [i for i, (_, slot, m) in enumerate(demand) if m > cache[slot]]
        check(needs == ([side] if mode < 3 or mode == 4 else [0, 1]), "pair mirror")
        jobs.append({k: val for k, val in entry.items() if k != "trace"})
        if mode <= 2:
            changed = [[task, slot, cache[slot] + int(m <= cache[slot])]
                       for task, slot, m in demand]
            shadow.append(dict(jobs[-1], demand=changed))
    check(c.checker(jobs) == ledger, "SQL trace replay")
    # Post hoc ambiguity diagnostic. No reference trace enters the predictor.
    flipped = c.checker(shadow)
    original = [e for e in ledger if e["mode"] <= 2]
    control = [r["faults"]["shared"] for r, e in zip(rows, ledger, strict=True)
               if e["mode"] <= 2]
    diagnostic = Counter()
    for a, b, answer in zip(original, flipped, control, strict=True):
        diagnostic["cases"] += 1
        diagnostic["same_joint_dispatch"] += int(a["trace"][3] == b["trace"][3] == 1)
        diagnostic["same_empty_dispatch"] += int(a["trace"][0] == b["trace"][0] == 0)
        diagnostic["swapped_single_triggers"] += int(a["trace"][1:3] == b["trace"][2:0:-1]
                                                     and a["trace"][1] != a["trace"][2])
        diagnostic["answer_agrees_with_altered_demand"] += int(
            b["tasks"][v.TRACES[tuple(b["trace"])]] == answer)
    return diagnostic


def score():
    data, digest = v.load(c.OBS)
    check(digest == OBS_SHA and data["pins"] == c.pins(), "measurement code or inputs changed")
    setup = c.f.model()
    rows = data["rows"]
    batches = [replay(row, setup) for row in rows]
    app, digest = v.load(c.APP)
    check(digest == APP_SHA, "reference archive changed")
    result = v.verify(c.OBS, c.APP)
    result["replayed"] = len(batches)
    ledger = app["ledger"]
    result["posthoc_altered_minima"] = compare(rows, batches, ledger)
    result["duration_by_size"] = {
        str(n): durations([r for r, a in zip(rows, ledger, strict=True) if a["n"] == n])
        for n in c.SIZES}
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--write", action="store_true")
    args = cli.parse_args()
    result = score()
    value = json.dumps(result, indent=2, allow_nan=False, sort_keys=True) + "\n"
    if args.write:
        with SCORE.open("x", encoding="utf8", newline="\n") as out:
            out.write(value)
    check(SCORE.read_text("utf8") == value, "summary changed")
    print("Verified", result["replayed"], result["posthoc_altered_minima"])
    print(result["duration_by_size"])
