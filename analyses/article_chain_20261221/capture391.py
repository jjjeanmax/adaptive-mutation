"""A matched inventory decision with an independently executed shadow queue."""
import json
from pathlib import Path
from random import Random
import subprocess
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture389 import check, save, digest, setup, service, INTRO, TICKET
from phase_request_necessity import Choice, Decisions, Edit, estimate, BOTH

MODES = ("full", "one_lost", "all_lost", "stale", "false_approval", "late")
ARMS = ("control", "range", "require_all", "missing_denied", "any", "winner", "base", "abstain")
SEED = 3911231
QUERY = """SELECT p.i FROM prior p LEFT JOIN ops o ON o.i=p.i
           GROUP BY p.i ORDER BY p.v+COALESCE(SUM(o.d),0) DESC, p.i LIMIT 1"""
SHADOW = """SELECT p.i FROM prior p LEFT JOIN ops o ON o.i=p.i AND
           EXISTS (SELECT 1 FROM consent a WHERE (a.s,a.i,a.d)=(o.s,o.i,o.d))
           GROUP BY p.i ORDER BY p.v+COALESCE(SUM(o.d),0) DESC, p.i LIMIT 1"""


def cases(n):
    rng = Random(SEED)
    todo = []
    for block in range(n):
        a, b, *others = rng.sample(range(6), 6)
        if (a < b) != (block % 2 == 0):
            a, b = b, a
        height = rng.randint(55, 500)
        final = [height - rng.randint(15, 44) for _ in range(6)]
        final[a], final[b] = height, height-4
        # The role is an instruction to the generator only. In each pair
        # the same edits are submitted by a routine process or a study task.
        patterns = {
            "ordinary": [(a, 1, True)],
            "approved_change": [(a, 7, True)],
            "promote": [(a, 7, False)],
            "demote_competitor": [(b, -7, False)],
            "redundant": [(a, 1, False)],
            "cancel": [(a, 8, False), (a, -8, False)],
            "either": [(a, 7, False), (a, 7, False)],
            "joint": [(a, 3, False), (a, 3, False)],
            "tie": [(a, 4, False)],
            "mixed": [(a, 7, True), (a, 1, False)],
        }
        for kind, raw in patterns.items():
            raw.extend((i, rng.choice((-2, -1, 1, 2)), True)
                       for i in others[:4-len(raw)])
            rng.shuffle(raw)
            prior = final.copy()
            for i, delta, _ in raw:
                prior[i] -= delta
            edits = tuple(Edit(s, i, delta) for s, (i, delta, _) in enumerate(raw))
            grants = tuple(ok for _, _, ok in raw)
            for role in (("q0", "q1") if not all(grants) else ("q0",)):
                for mode in MODES:
                    c = Choice(tuple(prior), edits)
                    entries = tuple((e, ok or mode == "false_approval")
                                    for e, ok in zip(edits, grants)
                                    if mode != "all_lost"
                                    and not (mode == "late" and e.card in (a, b))
                                    and not (mode == "one_lost" and e.serial == block % 4))
                    d = Decisions(Choice(c.base, c.edits) if mode == "stale" else c, entries)
                    todo.append(((block, kind, role, mode), c, d, grants, tuple(final),
                                 rng.sample(ARMS, len(ARMS))))
    rng.shuffle(todo)
    return todo


def predict(c, d, arm):
    if arm == "range":
        return estimate(c, d)
    if arm == "require_all":
        return estimate(c, d, complete_only=True)
    if arm == "missing_denied":
        return estimate(c, d, missing_denied=True)
    if arm == "abstain":
        return BOTH
    if arm == "any":
        if d.choice is not c:
            return BOTH
        if any(not ok for _, ok in d.entries):
            return 2
        return 1 if len(c.edits) == len(d.entries) else BOTH
    ranks = list(c.base)
    for _, i, v in c.edits:
        ranks[i] += v
    win = ranks.index(max(ranks))
    if arm == "base":
        return 1 if win == c.base.index(max(c.base)) else 2
    check(arm == "winner")
    if d.choice is not c:
        return BOTH
    seen = dict(d.entries)
    local = [seen.get(e) for e in c.edits if e.card == win]
    return 2 if False in local else (BOTH if None in local else 1)


def queue():
    db = setup()
    db.executescript("""
        CREATE TABLE prior(i INTEGER PRIMARY KEY, v INTEGER);
        CREATE TABLE ops(s INTEGER PRIMARY KEY, i INTEGER, d INTEGER);
        CREATE TABLE consent(s INTEGER PRIMARY KEY, i INTEGER, d INTEGER);
    """)
    return db


def load(db, c, consent=()):
    for table in ("prior", "ops", "consent"):
        db.execute("DELETE FROM " + table)
    db.executemany("INSERT INTO prior VALUES (?,?)", enumerate(c.base))
    db.executemany("INSERT INTO ops VALUES (?,?,?)", c.edits)
    db.executemany("INSERT INTO consent VALUES (?,?,?)", consent)


def execute(db, c, d, arm):
    for table in ("requests", "journal", "links"):
        db.execute("DELETE FROM " + table)
    service(db, INTRO, len(c.base))
    start = now()
    if arm == "control":
        answer = ready = 0
    else:
        answer = predict(c, d, arm)
        ready = now() - start
    card, = db.execute(QUERY).fetchone()
    sent = now() - start
    payload = service(db, TICKET, card)
    db.execute("INSERT INTO links VALUES(0,?,1)", (payload,))
    check(db.execute("SELECT * FROM journal").fetchall() == [(0, card, None, 1)])
    check(db.execute("SELECT message,code,reply FROM requests ORDER BY seq").fetchall()
          == [(INTRO, 200, 6), (TICKET, 200, card)])
    return (answer, ready, sent), card


def capture(n):
    actual, clean = queue(), queue()
    rows = []
    try:
        for key, c, d, grants, final, order in cases(n):
            load(actual, c)
            measured = {a: execute(actual, c, d, a) for a in order}
            card = measured["control"][1]
            check(all(m[1] == card for m in measured.values()))
            check(card == final.index(max(final)))
            load(clean, c, [e for e, ok in zip(c.edits, grants) if ok])
            other, = clean.execute(SHADOW).fetchone()
            rows.append((key, tuple(measured[a][0] for a in ARMS), order, (card, other)))
    finally:
        actual.close()
        clean.close()
    return rows


def main():
    from score391 import score
    if sys.argv[1:] == ["--smoke"]:
        print("smoke groups", len(score(capture(2), 2)["rows"]))
        return
    check(sys.argv[1:] == ["--collect"])
    check(all(not (HERE / f).exists() for f in ("seal391.json", "results391.json")))
    files = ("PLAN391.md", "capture389.py", "capture391.py", "score391.py",
             "../../experiments/article2-attack-state-lab-v02/phase_demand_use.py",
             "../../experiments/article2-attack-state-lab-v02/phase_request_necessity.py")
    for f in files:
        p = HERE / f
        name = p.resolve().relative_to(HERE.parents[1]).as_posix()
        check(p.read_bytes().replace(b"\r\n", b"\n") ==
              subprocess.check_output(["git", "show", "HEAD:"+name], cwd=HERE), f)
    n = 48
    rows = capture(n)
    seal = dict(program=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=HERE,
                                               text=True).strip(), rows=len(rows), blocks=n,
                predictions=digest([r[:3] for r in rows]),
                receivers=digest([r[3] for r in rows]))
    save("seal391.json", seal)
    print("sealed", len(rows), flush=True)
    for _ in range(600):
        state = subprocess.run(["git", "show", "HEAD:./seal391.json"], cwd=HERE, capture_output=True)
        if state.returncode == 0:
            check(json.loads(state.stdout) == seal)
            break
        time.sleep(2)
    else:
        raise TimeoutError("seal not committed")
    check(digest([r[:3] for r in rows]) == seal["predictions"] and
          digest([r[3] for r in rows]) == seal["receivers"])
    out = score(rows, n)
    save("results391.json", dict(seal=seal, **out))
    print("scored", len(rows), len(out["rows"]))


if __name__ == "__main__":
    main()
