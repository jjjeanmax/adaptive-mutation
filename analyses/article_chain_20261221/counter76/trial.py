"""Run the frozen synthetic two-queue design. No network, wall clock or production logs."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from pathlib import Path
import json
import random
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[2] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
from workflow_phase_review.task_capacity import AGE, beneficiaries
from workflow_phase_review.task_demand_cut import exercise_phases
from workflow_phase_review.task_pool_usage import allocation
from workflow_phase_review.task_properties import properties, support
from workflow_phase_review.task_response import COMPARISONS

FAULTS = ("clean", "missing", "incomplete", "borrow", "stale", "expired", "imbalance", "swap")
# Logical time in nanoseconds. Both writes lie strictly within their job windows.
ORDER = {
    "separate": ([[20, 40], [60, 80]], [30, 70]),
    "partial": ([[20, 40], [35, 80]], [30, 70]),
    "overlap": ([[20, 75], [25, 80]], [30, 70]),
    "after": ([[15, 32], [26, 45]], [22, 38]),
}


def check(condition):
    if not condition:
        raise ValueError("counter experiment invariant")


def observe(db, fn):
    """Same five benign local functions as guest67, only value comparisons leave this scope."""
    statement = ("select length(?)", "select ? is not null", "select ? = 'a'",
                 "select 'from_a_to_b'", "select ?")[fn-1]

    def run(key, body):
        arg = {1: (key,), 2: (body,), 3: (key,), 4: (), 5: (body,)}[fn]
        return db.execute(statement, arg).fetchone()[0]

    base = run("a", "sample")
    values = properties("a", "sample", base, {"from_a_to_b"})
    bits = tuple(run(k, v) != base for k, v in (("z", "sample"), ("ay", "sample"),
                                               ("a", "sample!"), ("a", None)))
    return values, bits


def frames(db, journal):
    # Only the independent scoring path may read journal after prediction.
    db.execute("create table queue(unit text primary key, pending int check(pending>=0))")
    journal.execute("create table orders(batch int, job int, unit text, function int, primary key(batch,job))")
    units = ["left", "right"]
    grid = list(product(range(2), range(2), range(2), range(1, 6), range(2), ORDER, FAULTS, range(2)))
    random.Random(827634).shuffle(grid)
    for batch, (owner, first, dest, kind, lane, schedule, fault, wrong) in enumerate(grid):
        keys = [[str(batch), "session", "service", str(i), "page", "user", "r2"] for i in range(2)]
        appointments = [units[i ^ owner] for i in range(2)]
        with journal:
            journal.executemany("insert into orders values(?,?,?,?)",
                                [(batch, j, u, kind) for j, u in enumerate(appointments)])
        windows, moments = ORDER[schedule]
        samples = []
        with db:
            db.execute("delete from queue")
            db.executemany("insert into queue values(?,1)", [(u,) for u in units])
        for stamp in sorted([10, 50, 90] + moments):
            if stamp in moments:
                j = moments.index(stamp)
                check(windows[j][0] < stamp < windows[j][1])
                with db:
                    db.execute("update queue set pending=pending-1 where unit=?",
                               (appointments[j ^ first],))
            else:
                pending = [row[0] for row in db.execute("select pending from queue order by unit")]
                samples.append([stamp, pending])
        check(samples[0][1] == [1, 1] and samples[2][1] == [0, 0])
        frame = dict(attempts=keys[:], units=units, complete=True, revision=2,
                     windows=[windows[i ^ first] for i in range(2)], samples=samples,
                     arrivals=[[0, 0], [0, 0]], cancellations=[[0, 0], [0, 0]], received=95)
        if fault == "missing":
            del samples[1]
        elif fault == "incomplete":
            frame["complete"] = False
        elif fault == "borrow":
            frame["attempts"][lane] = keys[1-lane]
        elif fault == "stale":
            frame["revision"] = 1
        elif fault == "expired":
            frame["received"] = 10 + AGE
        elif fault == "imbalance":
            samples[-1][1][0] = 1
        elif fault == "swap":
            for _, counts in samples:
                counts.reverse()
        receipts = [dict(attempt=k, unit=appointments[i ^ wrong], revision=2)
                    for i, k in enumerate(keys)]
        visible = dict(keys=keys, units=units, lane=lane, frame=frame, receipts=receipts,
                       tick=frame["received"]+5, destination=units[dest], observation=observe(db, kind))
        yield visible, (batch, schedule, fault, wrong)


def predict(keys, units, lane, frame, receipts, tick, destination, observation):
    values, bits = observation
    by_result = support("relations", values)
    hypotheses = by_result.intersection(COMPARISONS[bits])
    ledger = [dict(attempt=k, allowed=units, revision=2) for k in keys]
    choices = beneficiaries(keys, units, ledger, receipts, lane, stamp=10, tick=tick)
    allowed = units if choices is None else choices["bounded"]
    baseline = ({"q0"} if destination in allowed else set()) | (
        hypotheses if set(allowed)-{destination} else set())
    # Equal charges supply no assignment information even with both endpoint totals.
    before, after = frame["samples"][0][1], frame["samples"][-1][1]
    delta = [a-b for a, b in zip(before, after)]
    entry = [frame["received"], dict(attempts=frame["attempts"], revision=frame["revision"], delta=delta)]
    if tick - frame["samples"][0][0] >= AGE or frame["complete"] is not True:
        entry = None
    total = allocation(keys[lane], keys, [1, 1], units, entry, at=tick, max_age=AGE)
    check(total.unit is None and (delta != [1, 1] or tick >= 10+AGE
                                 or entry is None or frame["attempts"] != keys
                                 or frame["revision"] != 2 or total.status == "ambiguous"))
    demand = exercise_phases(keys, units, lane, frame, destination, hypotheses, tick=tick)
    arms = dict(bounded=baseline, endpoint={"q0"} | hypotheses, middle=demand)
    controls = {name: exercise_phases(keys, units, lane, frame, destination, candidates, tick=tick)
                for name, candidates in (("result_only", by_result),
                                         ("no_function", {"q1", "q2", "q3", "q4", "q5"}))}
    return arms, controls


def trial():
    db, journal = sqlite3.connect(":memory:"), sqlite3.connect(":memory:")
    counts = defaultdict(Counter)
    predictions = []
    digest, extra = sha256(), sha256()
    try:
        for visible, meta in frames(db, journal):
            answers, controls = predict(**visible)
            stamp = [meta[0], {k: sorted(v) for k, v in answers.items()}]
            digest.update((json.dumps(stamp, sort_keys=True) + "\n").encode())
            extra.update((json.dumps([meta[0], {k: sorted(v) for k, v in controls.items()}],
                                     sort_keys=True) + "\n").encode())
            predictions.append((meta, visible["lane"], visible["destination"], answers | controls))
        check(len(predictions) == 5120)
        # Read the reference for scoring only after all predictions are sealed.
        seal = digest.hexdigest()
        for (batch, schedule, fault, wrong), lane, dest, answers in predictions:
            expected, kind = journal.execute("select unit, function from orders where batch=? and job=?",
                                             (batch, lane)).fetchone()
            truth = "q0" if expected == dest else f"q{kind}"
            for arm, phases in answers.items():
                status = ("excluded" if truth not in phases else
                          "correct" if len(phases) == 1 else "ambiguous")
                counts[arm][status] += 1
                if arm in ("result_only", "no_function"):
                    counts[arm+"/"+truth][status] += 1
                if arm == "middle":
                    counts["fault/"+fault][status] += 1
                    counts["phase/"+truth][status] += 1
                    counts["receipts/"+str(wrong)][status] += 1
                    if fault == "clean":
                        counts["clean/"+schedule][status] += 1
    finally:
        db.close()
        journal.close()
    return dict(n=len(predictions), predictions_sha256=seal, groups=dict(counts),
                controls_sha256=extra.hexdigest())


if __name__ == "__main__":
    result = trial()
    if sys.argv[1:] == ["--verify"]:
        baseline = json.loads((HERE / "counts.json").read_bytes())
        additional = json.loads((HERE / "controls.json").read_bytes())
        check(baseline["n"] == result["n"] and baseline["predictions_sha256"] == result["predictions_sha256"])
        check(not (baseline["groups"].keys() & additional["groups"].keys()))
        check(result["groups"] == baseline["groups"] | additional["groups"])
        check(result["controls_sha256"] == additional["controls_sha256"])
    elif sys.argv[1:]:
        raise SystemExit("use --verify or no arguments")
    print(json.dumps(result, indent=2, sort_keys=True))
