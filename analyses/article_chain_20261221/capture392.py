"""Queue work and independent observations in memory. Persist summaries only."""
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
import subprocess
import sys
import threading
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from capture389 import check, digest, save
from phase_joint_dispatch import Batch, Links, OPERATIONS, accept, solve, project

METHODS = ("local", "separate", "joint")
OBS = ("partial", "one_per_table", "no_ik", "old", "swapped")
DEADLINE = 250_000_000
WAIT = 320_000_000


def recipes(count, waits):
    rng = Random(3921231)
    groups = []
    for delayed, length, widths in ((False, count, (3, 4, 6)), (True, waits, (3,))):
        for block in range(length):
            for op in OPERATIONS:
                for n in widths:
                    perm = lambda: tuple(rng.sample(range(n), n))
                    ij, jk, order = perm(), perm(), perm()
                    roles = rng.randrange(1, (1 << n)-1)
                    labels = tuple(bool(roles & 1 << i) for i in range(n))
                    # Alternatives are selected without conditioning on assignments.
                    noise = tuple(tuple(rng.randrange(1, n) for _ in range(n)) for _ in range(3))
                    drops = tuple(rng.randrange(n) for _ in range(3))
                    swap = (labels.index(True), labels.index(False))
                    plan = (op, ij, jk, order, labels, noise, drops, swap)
                    modes = ("partial",) if delayed else OBS
                    for mode in modes:
                        arms = ["control"] + (["early", "late"] if delayed else list(METHODS))
                        rng.shuffle(arms)
                        groups.append(((int(delayed), block, op, n, mode), plan, arms))
    rng.shuffle(groups)
    return groups


def disclosure(actual, offsets):
    n = len(actual)
    return tuple((1 << x) | (1 << ((x+r) % n)) for x, r in zip(actual, offsets))


def prepare(plan, mode):
    op, ij, jk, order, labels, noise, drops, swap = plan
    n = len(ij)
    destinations = tuple(jk[j] for j in ij)
    jobs = [None]*n
    for i, j in enumerate(ij):
        jobs[j] = (op, i, j, jk[j])
    b = Batch(tuple(x[0] for x in jobs), labels)
    tables = [list(disclosure(relation, alternatives))
              for relation, alternatives in zip((ij, jk, destinations), noise)]
    if mode == "one_per_table":
        for table, index in zip(tables, drops):
            table[index] = (1 << n)-1
    elif mode == "no_ik":
        tables[2] = [(1 << n)-1]*n
    elif mode == "swapped":
        left, right = swap
        for t in (tables[0], tables[2]):
            t[left], t[right] = t[right], t[left]
    owner = Batch(b.operations, labels) if mode == "old" else b
    links = Links(owner, *(tuple(t) for t in tables))
    return b, links, tuple(jobs[j] for j in order)


class Service:
    # Each operation actually accesses the same item. The result goes to a
    # specific one-use destination, indexed separately from its attempt.
    def __init__(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.executescript("""
        PRAGMA temp_store=MEMORY;
        CREATE TABLE catalog(id INTEGER PRIMARY KEY, label TEXT);
        INSERT INTO catalog VALUES(7,'sample');
        CREATE TABLE permits(resource INTEGER PRIMARY KEY, stamp INTEGER);
        INSERT INTO permits VALUES(7,42);
        CREATE TABLE requests(i INTEGER UNIQUE, j INTEGER PRIMARY KEY, k INTEGER UNIQUE,
                              op TEXT, result TEXT);
        CREATE TABLE receipt(k INTEGER PRIMARY KEY, origin INTEGER, attempt INTEGER,
                             mechanism TEXT, payload TEXT);
        CREATE TRIGGER record AFTER INSERT ON requests BEGIN
          INSERT INTO receipt VALUES(new.k,new.i,new.j,new.op,new.result);
        END;
        CREATE TABLE reservations(slot INTEGER PRIMARY KEY, resource INTEGER);
        CREATE TABLE forwarded(slot INTEGER PRIMARY KEY, message TEXT);
        CREATE TABLE stored(slot INTEGER PRIMARY KEY, item TEXT);
        """)

    def clear(self):
        for t in ("requests", "receipt", "reservations", "forwarded", "stored"):
            self.db.execute("DELETE FROM " + t)

    def send(self, job):
        op, i, j, k = job
        run = self.db.execute
        if op == "list":
            value = run("SELECT count(*) FROM catalog").fetchone()[0]
        elif op == "reserve":
            value = run("INSERT INTO reservations VALUES(?,7) RETURNING resource",
                        (k,)).fetchone()[0]
        elif op == "lookup":
            value = run("SELECT label FROM catalog JOIN permits ON id=resource WHERE stamp=42"
                        ).fetchone()[0]
        elif op == "forward":
            value = run("INSERT INTO forwarded SELECT ?,label FROM catalog RETURNING message",
                        (k,)).fetchone()[0]
        elif op == "store":
            value = run("INSERT INTO stored SELECT ?,label FROM catalog WHERE id=7 RETURNING item",
                        (k,)).fetchone()[0]
        else:
            raise ValueError(op)
        run("INSERT INTO requests VALUES(?,?,?,?,?)", (i, j, k, op, value))

    def outcomes(self):
        return tuple(self.db.execute("SELECT origin,attempt,k,mechanism,payload "
                                     "FROM receipt ORDER BY attempt"))


def compute(inbox, wire):
    while True:
        job = inbox.get()
        if job is None:
            wire.put(None)
            return
        batch, links, method = job
        try:
            a = solve(batch, links, method)
            # Apply a second projection while the true owner roles are
            # unavailable. Pair computation does not consult roles.
            hidden = Batch(batch.operations, (None,)*len(batch.operations))
            blind = project(hidden, a.pairs) if a.status == "ok" else None
            done = now()
            wire.put((batch, done, a, blind))
        except BaseException as e:
            wire.put(e)


def receiver(wire, out):
    while True:
        item = wire.get()
        if item is None:
            return
        if isinstance(item, BaseException):
            out.put(item)
            continue
        batch, done, answer, blind = item
        # The owner of this attempt keeps a mailbox until outcome reconciliation.
        accepted = accept(batch, answer)
        arrival = now()
        out.put((batch, done, arrival, accepted, answer.status, blind))


def execute(service, inbox, out, plan, mode, arm, delayed):
    service.clear()
    start = now()
    # In the late condition even the current assignment is unavailable before
    # the release boundary. Control and early execution use the same release.
    if arm == "late":
        time.sleep(WAIT/1e9)
    b, links, jobs = prepare(plan, mode)
    published = now()
    if arm != "control":
        method = "joint" if delayed else arm
        inbox.put((b, links, method))
    if delayed and arm != "late":
        left = start+WAIT-now()
        if left > 0:
            time.sleep(left/1e9)
    sent = [0]*len(jobs)
    for job in jobs:
        sent[job[2]] = now()-start
        service.send(job)
    outcome = service.outcomes()
    if arm == "control":
        return tuple(sent), outcome
    response = out.get(timeout=10)
    if isinstance(response, BaseException):
        raise response
    seen, done, arrival, answer, status, blind = response
    check(seen is b and published <= done <= arrival and min(sent) > 0)
    if answer is not None:
        result = (answer.pairs, answer.phases, blind)
    else:
        result = None
    return (published-start, done-start, arrival-start, tuple(sent), status, result), outcome


def capture(count, waits):
    service = Service()
    inbox, wire, out = SimpleQueue(), SimpleQueue(), SimpleQueue()
    threads = (threading.Thread(target=compute, args=(inbox, wire)),
               threading.Thread(target=receiver, args=(wire, out)))
    rows = []
    for t in threads:
        t.start()
    try:
        for key, plan, order in recipes(count, waits):
            values = {a:execute(service, inbox, out, plan, key[-1], a, key[0]) for a in order}
            ctrl, outcome = values["control"]
            check(all(x[1] == outcome for x in values.values()))
            rows.append((key, ctrl, {a:p for a,(p, _) in values.items() if a != "control"},
                         order, outcome))
    finally:
        inbox.put(None)
        for t in threads:
            t.join()
        service.db.close()
    return rows


def main():
    from score392 import score
    if sys.argv[1:] == ["--smoke"]:
        print("smoke groups", len(score(capture(2, 1), 2, 1)["rows"]))
        return
    check(sys.argv[1:] == ["--collect"])
    check(all(not (HERE / f).exists() for f in ("seal392.json", "results392.json")))
    files = ("PLAN392.md", "capture389.py", "capture392.py", "score392.py",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_use.py",
             "../../experiments/article2-attack-state-lab-v02/phase_joint_dispatch.py")
    for f in files:
        p = HERE / f
        name = p.resolve().relative_to(HERE.parents[1]).as_posix()
        check(p.read_bytes().replace(b"\r\n", b"\n") ==
              subprocess.check_output(["git", "show", "HEAD:"+name], cwd=HERE), f)
    n = 48
    rows = capture(n, 12)
    seal = dict(program=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=HERE,
                                               text=True).strip(), rows=len(rows), blocks=n, delayed=12,
                predictions=digest([r[:4] for r in rows]),
                receivers=digest([r[4] for r in rows]))
    save("seal392.json", seal)
    print("sealed", len(rows), flush=True)
    for _ in range(600):
        state = subprocess.run(["git", "show", "HEAD:./seal392.json"], cwd=HERE, capture_output=True)
        if state.returncode == 0:
            check(json.loads(state.stdout) == seal)
            break
        time.sleep(2)
    else:
        raise TimeoutError("seal not committed")
    check(digest([r[:4] for r in rows]) == seal["predictions"] and
          digest([r[4] for r in rows]) == seal["receivers"])
    out = score(rows, n, 12)
    save("results392.json", dict(seal=seal, **out))
    print("scored", len(rows), len(out["rows"]))


if __name__ == "__main__":
    main()
