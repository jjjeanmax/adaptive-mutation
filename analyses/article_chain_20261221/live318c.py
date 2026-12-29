"""Matched local delivery, with three independent SQLite output tables."""
from concurrent.futures import Future
from contextlib import ExitStack, closing
from hashlib import sha256
from pathlib import Path
import random
import sqlite3
import struct
import sys
import tempfile
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from live318b import subscribe, require, schedule, document, model, extract, save
from phase_subscriber_table import Inline
import phase_subscriber_table

ARCHIVE = HERE/"records318c.zb64"
FINAL = HERE/"outcomes318c.zb64"


def execute(db, item, cache, previous, receiver):
    sid,ver,case,n,block,order,col,share,allow = item
    task = model.Scope(sid,ver+1,9,block+1)
    first, other = Future(), Future()
    a,b = subscribe(first,other,share)
    allowed = frozenset((9,13) if allow else (9,))
    permit = model.Permit(task,order,9,allowed)
    waiting = model.Waiters(task,9,a,13,b,case != "incomplete")
    if case == "foreign":
        waiting = waiting._replace(scope=previous)
    elif case == "lost":
        waiting = None
    fast = type(receiver) is Inline
    opened = now()
    if receiver is not None:
        if fast:
            receiver.begin(task,previous,permit,waiting,first)
        else:
            binding = model.bind(task,permit,waiting,previous)
    start = now()
    selected = cache[col]
    if receiver is not None:
        field = 3 if selected is cache[0] else 5 if selected is cache[1] else None
        if fast:
            report,sent,got,reg = receiver.register(task,field,start,now)
        else:
            report = model.predict(binding,task,first,field,start,now())
            sent = now()
            got,reg = receiver.accept(task,report,now)
    if case == "changed":
        b = other if b is first else first
    payload = struct.pack("<%dI"%n,*selected)
    applied = now()
    first.set_result(payload)
    other.set_result(None)
    for client, ref in ((9,a),(13,b)):
        result = ref.result()
        if result is not None:
            db.execute("INSERT INTO results VALUES(?,?,?,?)",(sid,ver,client,result))
    db.commit()
    completed = now()
    msg = (opened,start,applied,completed)
    if receiver is not None:
        require(receiver.registered == (task,report))
        msg += (sent,got,reg,*report)
    return task,msg


def session(paths, jobs, rng, measured):
    with ExitStack() as stack:
        connections = [stack.enter_context(closing(sqlite3.connect(path))) for path in paths]
        for db in connections:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE results(sid INTEGER, ver INTEGER, client INTEGER, payload BLOB,
                                     PRIMARY KEY(sid,ver,client));
            """)
        sinks = (None, model.Receiver(), Inline())
        previous = [model.Scope(jobs[0][0],1,9,1) for _ in sinks]
        for item in jobs:
            sid,ver,case,n,block = item[:5]
            if (ver-1)%24 == 0:
                cache = tuple(zip(*document(n,block)))
            order = rng.sample(range(3),3)
            times = [None]*3
            for i in order:
                previous[i],times[i] = execute(connections[i],item,cache,previous[i],sinks[i])
            measured.append((sid,ver,order,*times))


def main():
    if ARCHIVE.exists() or FINAL.exists():
        raise FileExistsError("use a new folder for a new experiment")
    jobs = list(schedule())
    rng = random.Random(318771)
    paths = (HERE/"PLAN318C.md",Path(__file__),HERE/"live318b.py",HERE/"live318.py",
             HERE/"score318c.py",Path(model.__file__),Path(phase_subscriber_table.__file__))
    pins = {f.name:sha256(f.read_bytes().replace(b"\r\n",b"\n")).hexdigest() for f in paths}
    measurements, outcomes = [], []
    with tempfile.TemporaryDirectory() as d:
        dbs = {}
        for sid in sorted({e[0] for e in jobs}):
            dbs[sid] = [Path(d)/("%d_%d.db"%(sid,i)) for i in range(3)]
            session(dbs[sid],[e for e in jobs if e[0]==sid],rng,measurements)
        save(ARCHIVE,dict(pins=pins,rows=measurements))
        for sid,files in dbs.items():
            bare,base,fast = map(extract,files)
            require(bare==base==fast)
            for e in jobs:
                if e[0]==sid:
                    outcomes.append((*e,bare.pop((sid,e[1],9)),bare.pop((sid,e[1],13),None)))
            require(not bare)
        save(FINAL,dict(records=sha256(ARCHIVE.read_bytes()).hexdigest(),rows=outcomes))
    print(len(outcomes),len(measurements))


if __name__ == "__main__":
    main()
