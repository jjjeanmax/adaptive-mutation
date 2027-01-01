"""Memory-only local handoff under a closed set of registered work items."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sqlite3
from statistics import median
import sys
from threading import Lock, Thread
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
FILE = HERE/"end448.json"
N = 48
SEED = 448347
LIMIT = 250_000_000
TYPES = ("complete", "lost", "other", "revision")
ARMS = ("control", "mail", "local")


def check(ok):
    if not ok:
        raise AssertionError("handoff invariant failed")


class Slot:
    """One linearizable update under one lock, retaining any detached branch."""
    def __init__(self, old):
        self.lock = Lock()
        self.owner = old
        self.mask = 1
        self.live = {old}
        self.released = self.closed = None

    def handoff(self, old, new, more, packet):
        with self.lock:
            check(self.owner == old and new != old and old in self.live)
            value = packet[1] if packet and packet[0] == new else None
            self.owner, self.mask = new, value
            self.live.add(new)
            if not more:
                self.live.remove(old)
        self.released = now()
        if not more:
            self.closed = self.released

    def complete_child(self, old):
        with self.lock:
            check(self.owner != old and old in self.live)
            self.live.remove(old)
        self.closed = now()

    def snapshot(self, old, new):
        with self.lock:
            result = self.mask if self.owner == new else None
            return self.owner, result, old in self.live


def drain(queue):
    for method, args in iter(queue.get, None):
        method(*args)


def schema():
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.create_function("clock", 0, now)
    db.executescript("""
        CREATE TABLE orders(id INTEGER, rev INTEGER, kind TEXT, PRIMARY KEY(id,rev,kind));
        CREATE TABLE records(id INTEGER, rev INTEGER, kind TEXT, x INTEGER);
        CREATE TABLE observed(id INTEGER, rev INTEGER, kind TEXT, x INTEGER, stamp INTEGER);
        CREATE INDEX ix_obs ON observed(id,rev);
        CREATE TABLE source(x INTEGER);
        INSERT INTO source VALUES(31);
        CREATE TRIGGER record_insert AFTER INSERT ON records BEGIN
          INSERT INTO observed VALUES(new.id,new.rev,new.kind,new.x,clock());
        END;
    """)
    return db


def compile_order(evidence):
    if evidence is None:
        return None
    key, work = evidence
    check(work in (("store",), ("store", "square")))
    return key, len(work)


def execute(db, queue, arm, old, new, more, extra, source):
    def notify(method, *args):
        if arm == "mail":
            queue.put((method, args))
        else:
            method(*args)

    def put(key, action, x=0):
        db.execute("INSERT INTO records VALUES (?,?,?,?)", (*key, action, x))

    check(old != new)
    slot = Slot(old) if arm != "control" else None
    start = now()
    # The scheduler establishes the next binding independently of the observer.
    work = ("store", "square") if extra else ("store",)
    db.executemany("INSERT INTO orders VALUES (?,?,?)", [(*new, k) for k in work])
    ready = now()
    candidate = (new, work)
    if source == "lost":
        candidate = None
    if source in ("other", "revision"):
        wrong = old if source == "other" else (new[0], new[1]-1)
        candidate = (wrong, ("store",) if extra else ("store", "square"))
    packet = compile_order(candidate) if slot else None
    put(old, "branch" if more else "single")
    end = now()
    if slot:
        notify(slot.handoff, old, new, more, packet)
    opening = now()
    put(new, "open")
    if slot:
        owner, value, still_live = slot.snapshot(old, new)
    else:
        owner, value, still_live = None, None, None
    applied = now()
    read = now()
    number, = db.execute("SELECT x FROM source").fetchone()
    ordered = db.execute(
        "SELECT kind FROM orders WHERE id=? AND rev=? ORDER BY kind DESC", new).fetchall()
    for (action,) in ordered:
        put(new, action, number if action == "store" else number**2)
    if more:
        put(old, "child", number+1)
    final = now()
    if more and slot:
        notify(slot.complete_child, old)
    return dict(start=start, ready=ready, end=end, opening=opening, applied=applied,
                read=read, final=final, owner=owner, value=value,
                still_live=still_live, slot=slot)


def audit(db, old, new, more, extra, trial):
    def stamps(key):
        return db.execute(
            "SELECT kind,x,stamp FROM observed WHERE id=? AND rev=? ORDER BY rowid", key
        ).fetchall()

    before, after = stamps(old), stamps(new)
    check([(k, x) for k, x, _ in before] == (
        [("branch", 0), ("child", 32)] if more else [("single", 0)]))
    check([(k, x) for k, x, _ in after] == [
        ("open", 0), ("store", 31)] + ([("square", 961)] if extra else []))
    order = [trial["start"], trial["ready"], before[0][2], trial["end"],
             trial["opening"], after[0][2], trial["applied"], trial["read"],
             *[r[2] for r in after[1:]], *[r[2] for r in before[1:]], trial["final"]]
    check(order == sorted(order))
    trial["writes"] = len(after)-1
    trial["parent"] = before[0][2]
    trial["last"] = before[-1][2]


def compare(t, ref, more, source, new):
    slot = t["slot"]
    check(slot.closed is not None and slot.released is not None)
    check(slot.live == {new} and slot.owner == new)
    check(t["end"] <= slot.released)
    closed_before_commit = slot.closed < t["final" if more else "end"]
    own = t["owner"] == new
    answer = t["value"]
    check(answer is None or own and source == "complete")
    check(t["writes"] == ref["writes"])
    correct = answer == t["writes"]
    # A recorded SQLite insertion precedes the return of the committed statement.
    def strict(a, target, lead=0):
        return (a+lead < t[target] and all(
            a+lead-t[base] < ref[target]-ref[base] for base in ("start", "parent", "end")))

    release = slot.released
    applied = t["applied"]
    return dict(n=True, previous_seen=not own, wrong_binding=not own and answer is not None,
                retained=bool(t["still_live"]), active_correct=t["still_live"] == more,
                early_close=closed_before_commit,
                closed_250=slot.closed-t["last"] < LIMIT,
                released=release < t["opening"] and release-t["parent"] < LIMIT,
                release_strict=strict(release, "opening") and release-t["parent"] < LIMIT,
                staged=correct and release < t["opening"] and release-t["start"] < LIMIT,
                staged_strict=correct and strict(release, "opening") and release-t["start"] < LIMIT,
                raw_stale_error=not own and t["writes"] != 1,
                correct=correct, unknown=answer is None, error=answer is not None and not correct,
                in_time=correct and applied-t["start"] < LIMIT and applied < t["read"],
                strict=correct and applied-t["start"] < LIMIT and strict(applied, "read"),
                slack=correct and applied+50_000-t["start"] < LIMIT
                and strict(applied, "read", 50_000))

def summary(values):
    seq = sorted(values)
    return dict(n=len(seq), minimum=seq[0], median=median(seq),
                p95=seq[(19*len(seq)-1)//20], maximum=seq[-1])


def collect():
    rng = Random(SEED)
    jobs = list(product((False, True), (False, True), TYPES))
    cases, keys = [], rng.sample(range(1, 100000000), N*len(jobs)*len(ARMS)*2)
    queue = SimpleQueue()
    worker = Thread(target=drain, args=(queue,))
    worker.start()
    db = schema()
    try:
        for _ in range(N):
            rng.shuffle(jobs)
            for more, extra, source in jobs:
                arms = list(ARMS)
                rng.shuffle(arms)
                pair = {}
                for arm in arms:
                    old, new = (keys.pop(), 1), (keys.pop(), 2)
                    t = execute(db, queue, arm, old, new, more, extra, source)
                    pair[arm] = (old, new, t)
                cases.append((more, extra, source, pair))
    finally:
        queue.put(None)
        worker.join()
    check(not keys)
    rows = defaultdict(Counter)
    stamps = defaultdict(list)
    try:
        for more, extra, source, pair in cases:
            for old, new, t in pair.values():
                audit(db, old, new, more, extra, t)
            ref = pair["control"][2]
            for arm, (_, new, t) in pair.items():
                if arm != "control":
                    counts = compare(t, ref, more, source, new)
                    tag = ".".join([arm, "child" if more else "single",
                                    "twice" if extra else "once", source])
                    rows[tag].update({k: int(v) for k, v in counts.items()})
                    stamps[arm+".release_lag"].append(t["slot"].released-t["end"])
                    stamps[arm+".close_lag"].append(t["slot"].closed-t["last"])
                    stamps[arm+".opening_delta"].append(
                        t["opening"]-t["end"]-ref["opening"]+ref["end"])
                    stamps[arm+".read_delta"].append(
                        t["read"]-t["start"]-ref["read"]+ref["start"])
                stamps[arm+".to_open"].append(t["opening"]-t["end"])
                stamps[arm+".to_read"].append(t["read"]-t["start"])
                stamps[arm+".use_lead"].append(t["read"]-t["applied"])
        nrows, = db.execute("SELECT COUNT(*) FROM observed").fetchone()
        check(nrows == N*len(jobs)*len(ARMS)*4)
    finally:
        db.close()
    return dict(blocks=N, seed=SEED, nrows=nrows, cases=len(cases), rows=dict(rows),
                time_ns={k:summary(v) for k, v in stamps.items()},
                runtime=sys.version.split()[0], sqlite=sqlite3.sqlite_version)


def digest(name):
    return sha256((HERE/name).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def verify(d):
    check(d["program"] == digest("end448.py") and d["plan"] == digest("PLANEND448.md"))
    check(d["blocks"] == N and d["seed"] == SEED and d["cases"] == 16*N)
    check(d["nrows"] == d["cases"]*12)
    cases = list(product(ARMS[1:], ("single","child"), ("once","twice"), TYPES))
    check(set(d["rows"]) == {".".join(c) for c in cases})
    for arm, child, use, source in cases:
        row = d["rows"][".".join((arm,child,use,source))]
        n = row["n"]
        check(n == N and all(type(v) is int and 0 <= v <= n for v in row.values()))
        check(row["correct"]+row["error"]+row["unknown"] == n)
        check(row["slack"] <= row["strict"] <= row["in_time"] <= row["correct"])
        check(row["staged_strict"] <= row["staged"] <= row["correct"])
        check(row["release_strict"] <= row["released"])
        check(row["wrong_binding"] == row["error"] == row["early_close"] == 0)
        check(row["raw_stale_error"] == (row["previous_seen"] if use=="twice" else 0))
        check(row["correct"] == (n-row["previous_seen"] if source=="complete" else 0))
        check(row["retained"] == (n if child=="child" else row["previous_seen"]))
        check(row["active_correct"] == (n if child=="child" else n-row["previous_seen"]))
        if arm == "local":
            check(row["previous_seen"] == 0)
    for r in d["time_ns"].values():
        check(r["n"] == d["cases"] and r["minimum"] <= r["median"] <= r["p95"] <= r["maximum"])
    for arm in ARMS[1:]:
        for source in ("complete", None):
            aggregate = Counter()
            for k, row in d["rows"].items():
                if k.startswith(arm+".") and (source is None or k.endswith("."+source)):
                    aggregate.update(row)
            print(arm, source or "all", dict(aggregate))


if __name__ == "__main__":
    check(sys.argv[1:] in (["--verify"], ["--collect"]))
    if sys.argv[1] == "--collect":
        check(not FILE.exists())
        doc = dict(program=digest("end448.py"), plan=digest("PLANEND448.md"), **collect())
        verify(doc)
        with FILE.open("x", encoding="utf8", newline="\n") as f:
            json.dump(doc, f, sort_keys=True, indent=1)
            f.write("\n")
    else:
        verify(json.loads(FILE.read_text(encoding="utf8")))
