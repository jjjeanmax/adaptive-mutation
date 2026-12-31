"""Event-driven recomputation and prepared alternatives, memory-only local study."""
from pathlib import Path
import json
from random import Random
import subprocess
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture389 import (scenarios, check, save, digest, snapshot, revise, setup,
                        service, INTRO, TICKET, direct, BOTH)
from phase_demand_prepared import Prepared, Plan

ARMS = ("control", "before_get", "at_change", "prepared")


def register(entries, generation):
    return Plan(tuple((w,p,a) for w,p,_,a in entries), generation)


def execute(db, spec, arm, generation):
    key, budget, entries, numbers, answer, first, second, _ = spec
    db.executescript("DELETE FROM links; DELETE FROM requests; DELETE FROM journal;")
    db.executemany("INSERT INTO links VALUES(?,?,1)",
                   [(i, num) for i, item in enumerate(entries) for num in item[2]])
    db.execute("DELETE FROM journal")
    service(db, INTRO, 2)
    reg = now()
    epoch = object()
    swapped = revise(entries, first, second)
    initial = register(entries, generation)
    revised = register(swapped, generation+1)
    if arm == "prepared":
        bank = Prepared(initial, revised, epoch,
                        snapshot(db, entries, budget, numbers, generation),
                        snapshot(db, swapped, budget, numbers, generation+1))
    first_vote = last_vote = BOTH
    start = now()
    plan = initial
    check(sum(v[0] for v in plan.entries if v[2]) >= budget)
    if arm == "prepared":
        first_vote = bank.select(plan, epoch)
    elif arm != "control":
        first_vote = direct(snapshot(db, entries, budget, numbers, generation), generation)
    last_vote = first_vote
    emitted = now()
    first_time = emitted
    if key[3] == "revised":
        plan = revised
        if arm == "at_change":
            last_vote = direct(snapshot(db, swapped, budget, numbers, generation+1), generation+1)
            emitted = now()
        elif arm == "prepared":
            last_vote = bank.select(plan, epoch)
            emitted = now()
    work = sum((x*x+1) % 97 for x in range(key[4]))
    if arm == "before_get" and plan is not initial:
        last_vote = direct(snapshot(db, swapped, budget, numbers, generation+1), generation+1)
        emitted = now()
    send = now()
    got = service(db, TICKET, numbers[answer])
    if key[3] == "late":
        plan = revised
    best, recipient = max((v[1][numbers.index(got)], i) for i, v in enumerate(plan.entries) if v[2])
    db.execute("""INSERT INTO links VALUES(?,?,1)
                  ON CONFLICT(worker,neighbour) DO UPDATE SET seen=seen+1""", (recipient, got))
    effect, = db.execute("SELECT * FROM journal").fetchall()
    requests = db.execute("SELECT message,code,reply FROM requests ORDER BY seq").fetchall()
    check(requests == [(INTRO, 200, 2), (TICKET, 200, numbers[answer])])
    if arm == "prepared":
        check(bank.select(None, epoch) == bank.select(plan, object()) == BOTH)
    return ((first_vote, last_vote), (start-reg, first_time-start, emitted-start, send-start),
            effect, work)


def capture(n):
    rng = Random(3890201)
    db = setup()
    rows = []
    try:
        for index, spec in enumerate(scenarios(n)):
            order = rng.sample(ARMS, 4)
            measured = {a:execute(db, spec, a, 2*index+1) for a in order}
            base = measured["control"]
            check(all(measured[a][2:] == base[2:] for a in ARMS))
            rows.append((spec[0], tuple(measured[a][:2] for a in ARMS), order, base[2]))
    finally:
        db.close()
    return rows


def main():
    from score389b import score
    if sys.argv[1:] == ["--smoke"]:
        print("smoke groups", len(score(capture(1), 1)["rows"]))
        return
    check(sys.argv[1:] == ["--collect"])
    check(all(not (HERE / f).exists() for f in ("seal389b.json", "results389b.json")))
    files = ("PLAN389B.md", "capture389.py", "capture389b.py", "score389.py", "score389b.py",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_use.py",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_prepared.py")
    for f in files:
        p = HERE / f
        name = p.resolve().relative_to(HERE.parents[1]).as_posix()
        check(p.read_bytes().replace(b"\r\n", b"\n") ==
              subprocess.check_output(["git","show","HEAD:"+name],cwd=HERE), f)
    n = 32
    rows = capture(n)
    seal = dict(program=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=HERE,
                                               text=True).strip(), rows=len(rows), blocks=n,
                predictions=digest([r[:3] for r in rows]),
                receivers=digest([r[3] for r in rows]))
    save("seal389b.json", seal)
    print("sealed", len(rows), flush=True)
    for _ in range(600):
        state = subprocess.run(["git","show","HEAD:./seal389b.json"], cwd=HERE, capture_output=True)
        if state.returncode == 0:
            check(json.loads(state.stdout) == seal)
            break
        time.sleep(2)
    else:
        raise TimeoutError("seal not committed")
    check(digest([r[:3] for r in rows]) == seal["predictions"] and
          digest([r[3] for r in rows]) == seal["receivers"])
    out = score(rows,n)
    save("results389b.json", dict(seal=seal, **out))
    print("scored", len(rows), len(out["rows"]))


if __name__ == "__main__":
    main()
