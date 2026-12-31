"""In-memory matched runs. Neither client data nor per-operation timing leaves RAM."""
from collections import defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import subprocess
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from phase_demand_use import Slot, Snapshot, inspect, direct, BOTH

# Demand threshold, amounts before cancellation, valid slots. All results are safe integers.
SHAPES = {"one": (5, (5, 1, 1), 7), "either": (5, (6, 5, 1), 7),
          "joint": (5, (3, 3, 1), 7), "cancel": (5, (6, 5, 1), 6),
          "clock": (0, (1, 2, 1), 7)}
ORDERS = ("stable", "revised", "late")
ARMS = ("control", "simple", "subsets")
LOADS = (0, 4096)
METHODS = ("prefix", "heaviest", "essential", "subsets", "simple", "refresh",
           "drop", "old_version", "missing_map", "maps_only")
TICKET = b"GET /catalog"
INTRO = b"GET /"
SEED = 3891231


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def digest(x):
    return sha256(json.dumps(x, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def save(name, value):
    with (HERE / name).open("x", encoding="utf-8", newline="\n") as out:
        json.dump(value, out, sort_keys=True, indent=1)
        out.write("\n")


def scenarios(repeats):
    rng = Random(SEED)
    todo = []
    for block, shape, choice, revision, work in product(
            range(repeats), SHAPES, range(4), ORDERS, LOADS):
        reply_varies, partial = bool(choice & 1), bool(choice & 2)
        budget, weights, enabled = SHAPES[shape]
        layout = list(range(3))
        rng.shuffle(layout)
        active = [i for i in layout if enabled & 1 << i]
        first, second = rng.sample(active, 2)
        links = rng.sample(range(100, 100000), 8)
        numbers = tuple(links[:2])
        answer = rng.randrange(2)
        for flip in range(2):
            # Two complementary states. The priority, request, and service answer do not change.
            # Every slot starts with two records, including irrelevant records.
            entries = []
            for i in layout:
                if i == first:
                    priority = (9, 2 if reply_varies else 9)
                    known = bool(flip)
                elif i == second:
                    priority = (2, 9 if reply_varies else 2)
                    known = not flip
                else:
                    priority = (1, 1)
                    known = bool(block % 2)
                if enabled & 1 << i == 0:
                    priority = (12, 12)  # a stale winner must not be used
                alternate = links[2+2*i:4+2*i]
                occupied = (numbers[int(known)], alternate[int(known)]) if partial else (
                            numbers if known else tuple(alternate))
                entries.append((weights[i], priority, occupied,
                                bool(enabled & 1 << i)))
            key = (block, shape, choice, revision, work, flip)
            todo.append((key, budget, tuple(entries), numbers, answer, layout.index(first),
                         layout.index(second), rng.sample(ARMS, 3)))
    rng.shuffle(todo)
    return todo


def setup():
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE links(worker INTEGER, neighbour INTEGER, seen INTEGER,
                           PRIMARY KEY(worker,neighbour));
        CREATE TABLE journal(worker INTEGER, neighbour INTEGER, before_count INTEGER,
                             after_count INTEGER);
        CREATE TRIGGER record_insert AFTER INSERT ON links BEGIN
          INSERT INTO journal VALUES(new.worker,new.neighbour,NULL,new.seen);
        END;
        CREATE TRIGGER record_change AFTER UPDATE ON links BEGIN
          INSERT INTO journal VALUES(new.worker,new.neighbour,old.seen,new.seen);
        END;
        CREATE TABLE requests(seq INTEGER PRIMARY KEY, message BLOB, code INTEGER, reply INTEGER);
    """)
    return db


def service(db, message, value):
    check(message in (INTRO, TICKET))
    db.execute("INSERT INTO requests(message,code,reply) VALUES(?,200,?)", (message, value))
    return value


def snapshot(db, entries, budget, replies, gen):
    known = defaultdict(set)
    for worker, number in db.execute("SELECT worker,neighbour FROM links"):
        known[worker].add(number)
    slots = tuple(Slot(w, p, frozenset(known[i]), enabled)
                  for i, (w, p, _, enabled) in enumerate(entries))
    return Snapshot(gen, slots, budget, replies)


def revise(entries, primary, other):
    adjusted = list(entries)
    a, b = entries[primary], entries[other]
    adjusted[primary] = a[:1] + b[1:2] + a[2:]
    adjusted[other] = b[:1] + a[1:2] + b[2:]
    return tuple(adjusted)


def execute(db, spec, arm, generation):
    key, budget, entries, numbers, answer, primary, other, _ = spec
    db.executescript("DELETE FROM links; DELETE FROM requests; DELETE FROM journal;")
    db.executemany("INSERT INTO links VALUES(?,?,1)",
                   [(i, num) for i, item in enumerate(entries) for num in item[2]])
    db.execute("DELETE FROM journal")
    service(db, INTRO, 2)
    # No phase, answer index or revision flag reaches either observer.
    start = now()
    check(sum(v[0] for v in entries if v[3]) >= budget)
    initial = None
    proposal = None
    ready = None
    if arm != "control":
        initial = snapshot(db, entries, budget, numbers, generation)
        proposal = inspect(initial, generation) if arm == "subsets" else direct(initial, generation)
        ready = now() - start
    if key[3] == "revised":
        entries = revise(entries, primary, other)
        generation += 1
    # Identical local processing in each arm. No waits or polling for the prediction.
    work_result = sum((x*x+1) % 97 for x in range(key[4]))
    update, update_at = proposal, ready
    if arm == "simple" and initial.generation != generation:
        update = direct(snapshot(db, entries, budget, numbers, generation), generation)
        update_at = now() - start
    sent = now() - start
    got = service(db, TICKET, numbers[answer])
    if key[3] == "late":
        entries = revise(entries, primary, other)
    column = numbers.index(got)
    live = [(v[1][column], i) for i, v in enumerate(entries) if v[3]]
    best, recipient = max(live)
    check(sum(t[0] == best for t in live) == 1)
    db.execute("""INSERT INTO links VALUES(?,?,1)
                  ON CONFLICT(worker,neighbour) DO UPDATE SET seen=seen+1""", (recipient, got))
    effect, = db.execute("SELECT * FROM journal").fetchall()
    requests = db.execute("SELECT message,code,reply FROM requests ORDER BY seq").fetchall()
    check(requests == [(INTRO, 200, 2), (TICKET, 200, numbers[answer])])
    return (sent, ready, update_at, proposal, update, effect, work_result, initial)


def capture(repeats):
    db = setup()
    rows = []
    try:
        for index, spec in enumerate(scenarios(repeats)):
            key, _, _, numbers, answer, _, _, order = spec
            generation = 2*index+1
            executed = {arm: execute(db, spec, arm, generation) for arm in order}
            base, simple, subsets = (executed[name] for name in ARMS)
            check(base[5:7] == simple[5:7] == subsets[5:7])
            check(simple[7] == subsets[7])
            full = subsets[3]
            view = simple[7]
            # The following are logical ablations only. Do not invent new execution times.
            missing = direct(view._replace(slots=tuple(s._replace(known=None)
                             for s in view.slots)), generation)
            stale = direct(view, generation+1)
            drop = direct(None, generation) if key[0] % 4 == 0 else simple[3]
            maps = direct(view._replace(slots=tuple(s._replace(priority=(1, 1))
                          for s in view.slots)), generation)
            pred = [BOTH, full.heaviest, full.essential, full.subset, simple[3], simple[4],
                    drop, stale, missing, maps]
            clock = [base[0], subsets[0], simple[0], subsets[1], simple[1], simple[2]]
            rows.append((key, pred, clock, full.starts, full.uses, full.owner,
                         base[5], numbers[answer], order))
    finally:
        db.close()
    return rows


def main():
    from score389 import score
    if sys.argv[1:] == ["--smoke"]:
        print("smoke, synthetic controls only", len(score(capture(1), 1)["rows"]))
        return
    check(sys.argv[1:] == ["--collect"])
    check(all(not (HERE / n).exists() for n in ("seal389.json", "results389.json")))
    files = ("capture389.py", "score389.py", "PLAN389.md",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_use.py")
    subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", *files], cwd=HERE, check=True)
    check(all((HERE / f).read_bytes().replace(b"\r\n", b"\n") ==
              subprocess.check_output(["git", "show", "HEAD:" + (HERE / f).resolve().relative_to(
                  HERE.parents[1]).as_posix()], cwd=HERE) for f in files))
    n = 32
    rows = capture(n)
    seal = dict(program=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=HERE,
                                               text=True).strip(), rows=len(rows), blocks=n,
                predictions=digest([r[:6] for r in rows]),
                receivers=digest([r[6:] for r in rows]))
    save("seal389.json", seal)
    print("sealed", len(rows), flush=True)
    for _ in range(600):
        state = subprocess.run(["git", "show", "HEAD:./seal389.json"], cwd=HERE, capture_output=True)
        if state.returncode == 0:
            check(json.loads(state.stdout) == seal)
            break
        time.sleep(2)
    else:
        raise TimeoutError("seal not committed")
    check(digest([r[:6] for r in rows]) == seal["predictions"] and
          digest([r[6:] for r in rows]) == seal["receivers"])
    result = score(rows, n)
    save("results389.json", dict(seal=seal, **result))
    print("scored", len(rows), len(result["rows"]))


if __name__ == "__main__":
    main()
