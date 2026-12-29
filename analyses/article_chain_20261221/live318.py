"""Passive local replay of conditional uses. No network or intervention."""
import base64
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import queue
import random
import sqlite3
import struct
import sys
import tempfile
import threading
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
import phase_live_use_transition as model
from phase_queue_retirement import Generation, observe, retirement

CASES = ("regular", "ambiguous", "changed", "cancel", "lost", "foreign", "unfinished")
PAIRS = ((0,0), (0,3), (0,5), (3,3), (3,5), (5,5), (5,3))
RECORD = HERE/"records318.zb64"
OUTCOME = HERE/"outcomes318.zb64"


def require(cond):
    if not cond:
        raise ValueError("inconsistent experiment")


def pins():
    paths = (HERE/"PLAN318.md", Path(__file__), HERE/"score318.py", LAB/"phase_live_use_transition.py",
             LAB/"phase_queue_retirement.py", LAB/"phase_task_last_writer.py")
    return {f.name: sha256(f.read_bytes().replace(b"\r\n", b"\n")).hexdigest() for f in paths}


def save(path, doc):
    raw = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()
    with path.open("xb") as f:
        f.write(base64.b64encode(zlib.compress(raw, 9)) + b"\n")


def document(n, block):
    return tuple((100000+block*3000+j, 2+((block+13*j) % 23),
                  50+(block+7*j) % 43) for j in range(n))


def schedule():
    rng = random.Random(318701)
    groups = [(c,n) for c in CASES for n in (40, 2000)]
    rng.shuffle(groups)
    for sid, (case,n) in enumerate(groups, 1):
        for b in range(12):
            pairs = rng.sample(PAIRS, len(PAIRS))
            for j,(grant,used) in enumerate(pairs):
                yield sid, b*7+j+1, case, n, b, grant, used


def schema(con):
    con.executescript("""
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        CREATE TABLE generations(session INTEGER, line INTEGER, version INTEGER, sealed INTEGER,
                                  PRIMARY KEY(session,line,version));
        CREATE TABLE items(session INTEGER, line INTEGER, version INTEGER, part INTEGER, state TEXT,
                           PRIMARY KEY(session,line,version,part));
        CREATE TABLE deliveries(sid INTEGER, ver INTEGER, payload BLOB, PRIMARY KEY(sid,ver));
    """)


def receive(channel, registered):
    while True:
        item = channel.get()
        if item is None:
            return
        r = now()
        key, start, sent, masks = item
        require(key not in registered and len(masks)==5 and all(0 < m <= 63 for m in masks))
        # Historical register only. No actuation, including for late arrivals.
        registered[key] = (start, sent, r, masks)
        registered[key] = registered[key] + (now(),)


def vector(rows, cancel):
    out = {0: [], 3: [], 5: []}
    for key, amount, price in rows:
        cost = amount * price
        if cancel:
            out[0].append(cost + (key-key))
            out[3].append(key + (price-price))
            out[5].append(amount + (key-key))
        else:
            out[0].append(cost)
            out[3].append(key)
            out[5].append(amount)
    return out


def measure(con, viewer, send, entry, rows, tracing):
    sid, ver, case, n, block, grant, used = entry
    before = Generation(sid, 1, ver)
    task = Generation(sid, 1, ver+1)
    if ver == 1:
        con.execute("INSERT INTO generations VALUES(?,?,?,1)", before)
        con.execute("INSERT INTO items VALUES(?,?,?,1,'acknowledged')", before)
        if case == "unfinished":
            con.execute("INSERT INTO items VALUES(?,?,?,2,'running')", before)
    # The serial queue really admits the next operation even in the fault control.
    con.execute("INSERT INTO generations VALUES(?,?,?,1)", task)
    con.execute("INSERT INTO items VALUES(?,?,?,1,'running')", task)
    if case == "unfinished":
        con.execute("INSERT INTO items VALUES(?,?,?,2,'running')", task)
    con.commit()
    retired = retirement(observe(viewer, before), complete=True) if tracing else None
    prepared = {0:5, 3:0, 5:3}[used] if case == "changed" else used
    # This point is the dispatch of the new computation. No prior HTTP
    # boundary is silently substituted for this operation's start.
    start = now()
    if tracing:
        work = model.Work(task, 9, block+1, 25, n, start, grant)
        values = model.inputs(work, rows)
    else:
        values = rows
    choices = vector(values, case == "cancel")
    output = choices[prepared]
    if tracing:
        trace = model.capture(work, output, now)
        require(trace is not None)
        if case == "lost":
            trace = None
        elif case == "foreign":
            trace = trace._replace(task=before)
        masks = model.forecast(work, retired, trace, now())
        send.put(((sid, ver), start, now(), masks))
    if case == "changed":
        output = choices[{5:0, 0:3, 3:5}[prepared]]
    numbers = [x.value for x in output] if tracing else output
    payload = struct.pack("<%dI" % n, *numbers)
    applied = now()
    con.execute("INSERT INTO deliveries VALUES(?,?,?)", (sid, ver, payload))
    con.execute("UPDATE items SET state='acknowledged' WHERE session=? AND line=? AND version=? AND part=1", task)
    con.commit()
    end = now()
    return start, applied, end


def run(path, group, tracing):
    channel = queue.SimpleQueue()
    registered = {}
    clocks = {}
    if tracing:
        thread = threading.Thread(target=receive, args=(channel, registered))
        thread.start()
    try:
        with closing(sqlite3.connect(path)) as con, closing(sqlite3.connect(path)) as viewer:
            schema(con)
            for entry in group:
                key = entry[:2]
                source = document(entry[3], entry[4])
                clocks[key] = measure(con, viewer, channel, entry, source, tracing)
    finally:
        if tracing:
            channel.put(None)
            thread.join()
    if tracing:
        require(clocks.keys() == registered.keys())
    return clocks, registered


def retrieve(path):
    with closing(sqlite3.connect(path)) as db:
        return {(s,v):data for s,v,data in db.execute("SELECT sid, ver, payload FROM deliveries")}


def check_actual(n, block, used, data):
    # Independent formula, based on the committed bytes. Only after saving forecasts.
    result = []
    for j in range(n):
        pos = j * 4
        value = int.from_bytes(data[pos:pos+4], "little")
        identity = 100000 + 3000*block + j
        quantity = (13*j + block) % 23 + 2
        cost = quantity * (50 + (7*j + block) % 43)
        kind = {identity:3, quantity:5, cost:0}.get(value)
        result.append(kind)
    return len(data) == n*4 and set(result) == {used}


def main():
    if RECORD.exists() or OUTCOME.exists():
        raise FileExistsError("use a new workspace for a new measurement")
    records, checks, evidence, seen = [], [], [], set()
    rng = random.Random(318773)
    jobs = list(schedule())
    with tempfile.TemporaryDirectory() as folder:
        paths = {}
        order = {}
        for sid in sorted({e[0] for e in jobs}):
            group = [e for e in jobs if e[0] == sid]
            runs = {}
            order[sid] = rng.sample([False, True], 2)
            for tracing in order[sid]:
                path = Path(folder)/("%d_%d.db" % (sid,tracing))
                paths[sid,tracing] = path
                runs[tracing] = run(path, group, tracing)
            for key, (start,sent,got,masks,reg) in runs[True][1].items():
                require(key not in seen)
                seen.add(key)
                records.append((*key,start,sent,got,reg,masks))
            for e in group:
                t = runs[True][0][e[:2]]
                b = runs[False][0][e[:2]]
                checks.append((e, t, b))
        save(RECORD, dict(rows=records, sources=pins(), version=sys.version,
                          sqlite=sqlite3.sqlite_version, order=order))
        results = {k:retrieve(p) for k,p in paths.items()}
        labels = []
        for e, t, b in checks:
            sid, ver, case, n, block, grant, used = e
            first, second = [results[sid,tracing][e[:2]] for tracing in (False,True)]
            checked = first == second and check_actual(n,block,used,second)
            require(checked)
            role = used if ((used != grant) != (case == "ambiguous")) else 0
            labels.append((*e,role,*t,b[1]-b[0],checked))
            evidence.append((sid,ver,sha256(first).hexdigest(),sha256(second).hexdigest(),*b))
        save(OUTCOME, dict(rows=labels,evidence=evidence,records=sha256(RECORD.read_bytes()).hexdigest()))
    print(len(records), len(labels), len(evidence))


if __name__ == "__main__":
    main()
