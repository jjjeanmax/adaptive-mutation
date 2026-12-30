"""339D. Domain assumptions and a typed response on the fixed 339 cases.

python -I -B projection339d.py [--write]
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import live339 as live
import score339 as score
from score339 import require

LOW, HIGH = 600, 799


class Request(NamedTuple):
    binding: tuple
    repair: tuple
    codes: tuple
    counts: tuple


def view(db, order, current):
    """The source sees the whole input, the receiver only a projection and a total."""
    if type(order) is not Request or order != current:
        return None
    data = db.execute("SELECT id, x, y FROM source ORDER BY id").fetchall()
    for wanted in (order.repair, order.codes, order.counts):
        if type(wanted) is not tuple or not all(type(k) is int and 0 <= k < len(data) for k in wanted):
            return None
    total, = db.execute("SELECT sum(y) FROM source").fetchone()
    out = [(k, x if k in order.codes else None,
            y if k in order.repair + order.counts else None) for k, x, y in data]
    return total, out


def receive(db, delivery, repairs, target, field, gated, legacy=False):
    """Separate connection. No access to the source table."""
    total, rows = delivery
    if legacy:
        live.consume(db, [r[1:] for r in rows], repairs, target, field, gated)
    else:
        db.execute("DELETE FROM incoming")
        db.executemany("INSERT INTO incoming VALUES (?,?,?)", rows)
        db.execute("DELETE FROM result")
        db.execute("""
            INSERT INTO result
            SELECT k, CASE WHEN k IN (?,?) THEN count END, ?,
                CASE WHEN k IN (?,?) AND (NOT ? OR count >= 500)
                     THEN CASE ? WHEN 1 THEN code WHEN 2 THEN count END END
            FROM incoming
        """, (*repairs, total, *target, gated, field))
    db.commit()
    return live.record(db)


def threshold(known_min, known_max, boundary):
    # Prediction of both selected counts being at or above the boundary.
    # No assumption of distinct counts in this interval model.
    if known_min >= boundary:
        return True
    if known_max < boundary:
        return False
    return None


def analyze(folder):
    pins = json.loads((HERE/"scores339.json").read_bytes())["pins"]
    raw = (folder/"cases.json").read_bytes()
    require(sha256(raw).hexdigest() == pins["cases"])
    cases = json.loads(raw)
    db, receiver = sqlite3.connect(":memory:"), sqlite3.connect(":memory:")
    db.execute("PRAGMA temp_store=MEMORY")
    receiver.execute("PRAGMA temp_store=MEMORY")
    db.execute("CREATE TABLE source(id INTEGER PRIMARY KEY, x INTEGER, y INTEGER)")
    live.prepare(receiver)
    delivered, changed = defaultdict(Counter), Counter()
    bounds, checks = Counter(), Counter()
    for key, c in cases.items():
        data, mode = c["rows"], c["mode"]
        repair, target = tuple(c["repair"]), tuple(c["targets"])
        field = {"x":1, "y":2}.get(mode[-1], 0)
        audit = mode.startswith(("audit_", "also_"))
        gated = mode.startswith("gate_")
        db.execute("DELETE FROM source")
        db.executemany("INSERT INTO source VALUES (?,?,?)",
                       ((k, *row) for k, row in enumerate(data)))
        db.commit()
        order = Request((int(key), c["block"]+1, 23, 1, 4), repair,
                        target if audit and field == 1 else (),
                        target if audit and field == 2 else ())
        for absent in (None, order._replace(binding=order.binding+(2,)),
                       order._replace(counts=(10000,))):
            require(view(db, absent, order) is None)
            checks["withheld"] += 1
        release = view(db, order, order)
        require(release is not None)
        require(all(LOW <= row[1] <= HIGH for row in data))
        for k, x, y in release[1]:
            require((x is not None) == (k in order.codes))
            require((y is not None) == (k in order.repair + order.counts))
            require(x is None or x == data[k][0])
            require(y is None or y == data[k][1])
        out = receive(receiver, release, repair, target, field, gated)
        ok, exact, matched, filled = score.measures(c, out)
        legacy = receive(receiver, release, repair, target, field, gated, legacy=True)
        old_ok = score.measures(c, legacy)[0]
        delivered[mode].update(n=1, correct=ok, legacy=old_ok, both=exact, matched=matched,
                               unrequested=0 if audit else filled,
                               fields=sum((x is not None)+(y is not None) for _, x, y in release[1]))
        if mode == "repair":
            # A total and all except one count uniquely determine the last.
            k = target[0]
            hole = order._replace(counts=tuple(i for i in range(len(data)) if i != k))
            total, exposed = view(db, hole, hole)
            require(exposed[k][-1] is None)
            checks["inferred_one_hidden"] += total - sum(y for _, _, y in exposed if y is not None) == data[k][1]
            # One table per block. Reproduce the condition on public examples.
            p = live.p
            original = p.Order(p.Binding(int(key),1,23,c["block"]+1,4,1),
                               tuple(c["events"]), tuple(c["cache"]))
            for shift in (0, 400, 576):
                probes = [tuple((x, y+shift) for x, y in example) for example in p.design(original)]
                for col in (1, 2):
                    observed = []
                    for fixture in probes:
                        live.consume(receiver, fixture, repair, target, col, True)
                        observed.append(live.record(receiver))
                    changed[str(shift)] += any(t != observed[0] for t in observed[1:])
            # Same receiver gate, swept across the ordinary interval.
            real = min(data[i][1] for i in target)
            for cutoff in range(LOW, HIGH+2):
                allowed = threshold(LOW, HIGH, cutoff)
                for label, amount in [("actual", real), ("one_below_domain", LOW-1)]:
                    result = amount >= cutoff
                    bounds[label+"_n"] += 1
                    bounds[label+"_unknown"] += allowed is None
                    bounds[label+"_error"] += allowed is not None and allowed != result
                    bounds[label+"_right"] += allowed is not None and allowed == result
                    if label == "actual":
                        for name, shift in [("old",0),("inside",400),("upper",576)]:
                            point = min(200 + 2*i + shift for i in target)
                            bounds[name+"_point_correct"] += (point >= cutoff) == result
    receiver.close()
    db.close()
    return dict(cases=pins["cases"], output=delivered, checks=checks, boundaries=bounds,
                gate500_changed=changed)


if __name__ == "__main__":
    require(sys.argv[1:] in ([],["--write"]))
    report = analyze(live.DEFAULT)
    raw = json.dumps(report, indent=2, sort_keys=True)+"\n"
    dest = HERE/"projection339d.json"
    if sys.argv[1:]:
        with dest.open("x", encoding="utf-8", newline="\n") as f:
            f.write(raw)
    require(dest.read_text(encoding="utf-8") == raw)
    for k in ("checks", "boundaries", "gate500_changed"):
        print(k, dict(report[k]))
