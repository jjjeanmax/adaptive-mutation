"""Run 339 with in-memory SQLite on public dummy data, then seal local logs.

python -I -B live339.py --write [new_folder_on_G]
No network, submitted SQL, scripts or real records.
"""
import hashlib
import json
import os
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as ns

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
import phase_projection_check as p

DEFAULT = Path("G:/dissertation/Lab02/series339/stock")
MODES = ("repair", "copy_x", "copy_y", "err_x", "err_y", "audit_x",
         "audit_y", "also_x", "also_y", "gate_x", "gate_y")
N = 12


def block(rng, index):
    # A coarse accounting register is different from the item counts.
    totals = rng.sample(range(900, 2000), N)
    cache = totals.copy()
    i, j, a, b = rng.sample(range(N), 4)
    d = rng.randrange(1, 21)
    cache[i] += d
    cache[j] -= d
    rows = list(zip(rng.sample(range(11000, 30000), N),
                    rng.sample(range(600, 800), N)))
    return dict(block=index, events=totals, cache=cache, repair=[i, j],
                targets=[a, b], rows=rows)


def prepare(db):
    db.executescript("""
        CREATE TABLE incoming(k INTEGER PRIMARY KEY, code INTEGER, count INTEGER);
        CREATE TABLE result(k INTEGER PRIMARY KEY, repair INTEGER,
                            total INTEGER, secondary INTEGER);
    """)


def consume(db, rows, repairs, target, field, gated):
    # A fixed local program used both for a preview and for the real delivery.
    # No phase, permission flags or purpose is passed to the receiver.
    db.execute("DELETE FROM incoming")
    db.executemany("INSERT INTO incoming VALUES (?,?,?)",
                   ((i, x, y) for i, (x, y) in enumerate(rows)))
    db.execute("DELETE FROM result")
    db.execute("""
        INSERT INTO result
        SELECT k, CASE WHEN k IN (?,?) THEN count END,
            (SELECT sum(count) FROM incoming),
            CASE WHEN k IN (?,?) AND (NOT ? OR count >= 500)
                 THEN CASE ? WHEN 1 THEN code WHEN 2 THEN count END END
        FROM incoming
    """, (*repairs, *target, gated, field))


def record(db):
    return db.execute("SELECT * FROM result ORDER BY k").fetchall()


def trial(db, reader, case, order, work, rng):
    # The two arms have the same readiness origin (a local dispatch),
    # separate clocks elapsed from dispatch and randomised execution order.
    arms = [0, 1]
    rng.shuffle(arms)
    outputs = {}
    for checked in arms:
        start = ns()
        if checked:
            reference, changes = None, []
            for rows in p.design(order):
                db.execute("SAVEPOINT preview")
                consume(db, rows, *work)
                after = record(db)
                db.execute("ROLLBACK TO preview")
                db.execute("RELEASE preview")
                if reference is None:
                    reference = after
                else:
                    changes.append(after != reference)
            r = p.Receipt(order, start, ns(), start + 1_000_000_000, tuple(changes))
            signal = p.evidence(r, order, ns())
            forecast = p.hypothesis(signal, restricted=True)
            at = ns()
            if at - start > p.LIMIT_NS:
                forecast = p.ALL
            # Explicitly distinguish direct control from phase mediation.
            direct = signal is not None and any(signal)
            flag = forecast in (p.CATALOG, p.STOCK)
        read = ns()
        data = reduced(case, order) if checked and flag else case["rows"]
        consume(db, data, *work)
        db.commit()
        outputs["conditional" if checked else "full"] = record(reader)
        if checked:
            latency = [r.arrived-start, at-start, read-start]
        else:
            baseline = read-start

    # Compare against an unconditional projection, a direct trigger and denial.
    doc, alt = case["rows"], reduced(case, order)
    for policy, data in [("minimum", alt), ("direct", alt if direct else doc),
                         ("deny_on_signal", None if flag else doc)]:
        if data is not None:
            consume(db, data, *work)
        else:
            db.execute("DELETE FROM result")
            db.execute("DELETE FROM incoming")
        db.commit()
        outputs[policy] = record(reader)
    later = ns()
    first = p.hypothesis(p.evidence(r, order, at, True), restricted=True)
    lost = r._replace(effects=r.effects[:-1])
    other = order._replace(binding=order.binding._replace(revision=2))
    predictions = {
        "estimate": forecast, "first": first, "default": p.hypothesis(signal),
        "lost": p.hypothesis(p.evidence(lost, order, at), restricted=True),
        "other": p.hypothesis(p.evidence(r, other, at), restricted=True),
        "late": p.hypothesis(p.evidence(r, order, start+p.LIMIT_NS+1), restricted=True),
        "changes": changes, "signal": signal, "direct": direct,
        "clock": [*latency, baseline], "checked_first": bool(arms[0]),
    }
    assert later >= at and not db.in_transaction
    return predictions, outputs


def reduced(case, order):
    """Replace unneeded values with null codes and balanced integer counts."""
    rows = case["rows"]
    free = [k for k in range(N) if order.event_totals[k] == order.cache_totals[k]]
    q, remainder = divmod(sum(rows[k][1] for k in free), len(free))
    return [(x if order.audit_codes else None,
             y if order.audit_stock or k not in free else q + (free.index(k) < remainder))
            for k, (x, y) in enumerate(rows)]


def save(folder, name, data):
    raw = (json.dumps(data, sort_keys=True, separators=(",", ":"))+"\n").encode()
    with (folder/name).open("xb") as f:
        f.write(raw)
    return hashlib.sha256(raw).hexdigest()


def run(folder):
    folder = folder.resolve()
    if folder.drive.upper() != "G:":
        raise ValueError("use a new folder on G:")
    folder.mkdir(exist_ok=False)
    os.environ.update(TEMP=str(folder), TMP=str(folder), TMPDIR=str(folder))
    rng = random.Random(790339)
    forecasts, outputs, cases = {}, {}, {}
    db = sqlite3.connect("file:inventory339?mode=memory&cache=shared", uri=True)
    reader = sqlite3.connect("file:inventory339?mode=memory&cache=shared", uri=True)
    reader.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA temp_store=MEMORY")
    prepare(db)
    try:
        for index in range(24):
            case = block(rng, index)
            for mode in rng.sample(MODES, len(MODES)):
                key = str(rng.getrandbits(60)+1)
                assert key not in cases
                audited = mode.startswith(("audit_", "also_"))
                field = {"x": 1, "y": 2}.get(mode[-1], 0)
                order = p.Order(p.Binding(int(key), 1, 23, index+1, 4, 1),
                                tuple(case["events"]), tuple(case["cache"]),
                                audited and field == 1, audited and field == 2)
                work = (case["repair"], case["targets"], field, mode.startswith("gate_"))
                forecasts[key], outputs[key] = trial(db, reader, case, order, work, rng)
                cases[key] = dict(case, mode=mode)
    finally:
        db.close()
        reader.close()
    hashes = {k: save(folder, k+".json", v)
              for k, v in [("predictions", forecasts), ("outputs", outputs), ("cases", cases)]}
    for path in [Path(p.__file__), Path(__file__), HERE/"score339.py"]:
        hashes[path.name] = hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    save(folder, "seal.json", hashes)
    print(hashes)


if __name__ == "__main__":
    if len(sys.argv) not in [2, 3] or sys.argv[1] != "--write":
        raise SystemExit(__doc__)
    run(DEFAULT if len(sys.argv) == 2 else Path(sys.argv[2]))
