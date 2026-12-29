"""Local subscriber comparison. The assignment never contains an incident label."""
import base64
from concurrent.futures import Future
from contextlib import closing
from hashlib import sha256
import itertools
import json
from pathlib import Path
import random
import sqlite3
import struct
import sys
import tempfile
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
import phase_bound_subscribers as model
from live318 import require, document, save

CASES = ("regular","incomplete","lost","foreign","changed","error","authorized")
RECORD = HERE/"records318b.zb64"
FINAL = HERE/"outcomes318b.zb64"


def schedule():
    rng = random.Random(318177)
    groups = list(itertools.product(CASES,(40,2000)))
    rng.shuffle(groups)
    design = list(itertools.product((0,3,5),(0,1),(False,True),(False,True)))
    for sid,(case,n) in enumerate(groups,1):
        for block in range(12):
            for i,(order,col,share,allow) in enumerate(rng.sample(design,len(design))):
                yield (sid,block*24+i+1,case,n,block,order,col,share,allow)


def subscribe(main, neighbor, shared):
    return main, main if shared else neighbor


def execute(con, item, cache, previous, receiver):
    sid,ver,case,n,block,order,col,share,allow = item
    task = model.Scope(sid,ver+1,9,block+1)
    first, other = Future(), Future()
    a,b = subscribe(first,other,share)
    allowed = frozenset((9,13) if allow else (9,))
    permit = model.Permit(task,order,9,allowed)
    # Live future identities, independently of extra goals or the version's outcome.
    waiting = model.Waiters(task,9,a,13,b,case != "incomplete")
    if case == "foreign":
        waiting = waiting._replace(scope=previous)
    elif case == "lost":
        waiting = None
    opened = now()
    if receiver is not None:
        binding = model.bind(task,permit,waiting,previous)
    start = now()
    selected = cache[col]
    if receiver is not None:
        # Only the sealed, same-object column views are enrolled.
        field = 3 if selected is cache[0] else 5 if selected is cache[1] else None
        report = model.predict(binding,task,first,field,start,now())
        sent = now()
        got, reg = receiver.accept(task,report,now)
    if case == "changed":
        b = other if b is first else first
    payload = struct.pack("<%dI"%n,*selected)
    applied = now()
    first.set_result(payload)
    other.set_result(None)
    # Resolve each actual subscription independently and write the observed
    # bytes. A background operation on the other handle carries no document.
    for client, ref in ((9,a),(13,b)):
        result = ref.result()
        if result is not None:
            con.execute("INSERT INTO results VALUES(?,?,?,?)",(sid,ver,client,result))
    con.commit()
    completed = now()
    msg = (opened,start,applied,completed)
    if receiver is not None:
        require(receiver.registered == (task,report))
        msg += (sent,got,reg,*report)
    return task,msg


def session(path, items, tracing):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE results(sid INTEGER, ver INTEGER, client INTEGER, payload BLOB,
                                 PRIMARY KEY(sid,ver,client));
        """)
        sink = model.Receiver() if tracing else None
        previous = model.Scope(items[0][0],1,9,1)
        measurements = {}
        for item in items:
            sid,ver,case,n,block = item[:5]
            if (ver-1)%24 == 0:
                raw = document(n,block)
                cache = tuple(zip(*raw))
            previous, measurements[sid,ver] = execute(db,item,cache,previous,sink)
        return measurements


def extract(path):
    with closing(sqlite3.connect(path)) as db:
        return {(s,v,c):sha256(d).hexdigest() for s,v,c,d in
                db.execute("SELECT sid, ver, client, payload FROM results")}


def main():
    if RECORD.exists() or FINAL.exists():
        raise FileExistsError("archives already present")
    paths = (HERE/"PLAN318B.md",Path(__file__),HERE/"live318.py",Path(model.__file__))
    pins = {f.name:sha256(f.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for f in paths}
    groups = list(schedule())
    rng = random.Random(318579)
    measured, outcomes, orders = [], [], []
    with tempfile.TemporaryDirectory() as tmp:
        locations = {}
        controls = {}
        for sid in sorted({e[0] for e in groups}):
            items = [e for e in groups if e[0] == sid]
            pair = rng.sample((True, False),2)
            orders.append(pair)
            for tracing in pair:
                path = Path(tmp)/("%d_%d.db"%(sid,tracing))
                locations[sid,tracing] = path
                points = session(path, items, tracing)
                if tracing:
                    measured.extend((*k,*t) for k,t in points.items())
                else:
                    controls.update(points)
        save(RECORD,dict(rows=measured,order=orders,pins=pins))
        for sid in range(1,len(orders)+1):
            main_db, plain_db = (extract(locations[sid,tracing]) for tracing in (True,False))
            require(main_db == plain_db)
            for item in groups:
                if item[0] != sid:
                    continue
                ver = item[1]
                outcomes.append((*item, *controls[sid,ver],main_db.pop((sid,ver,9)),
                                 main_db.pop((sid,ver,13),None)))
            require(not main_db)
        save(FINAL,dict(rows=outcomes,records=sha256(RECORD.read_bytes()).hexdigest()))
    print(len(outcomes),len(measured))


if __name__ == "__main__":
    main()
