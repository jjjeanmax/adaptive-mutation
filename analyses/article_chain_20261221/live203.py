"""Local read-only measurement of two equal arguments. No incident labels."""
from dataclasses import dataclass, replace
from itertools import product
from pathlib import Path
from random import Random
import platform
import sqlite3
import sys

from live201 import HERE, SQL, Work, check, clock, database, digest, p, save
from phase_request_argument import ArgumentSlot, Supplied
from phase_request_history import LIMIT

SEED = 260203
SOURCES = ('order','prior')
MODES = ('numeric','audit','observed')


def pins():
    paths = (Path(__file__), HERE/'PLAN203.md', HERE/'live201.py',
             *(p.LAB/f'phase_request_{k}.py' for k in ('argument','history','once')))
    return {f.name:digest(f) for f in paths}


def design():
    rng = Random(SEED)
    groups = list(product((0,1),(1,4096),SOURCES,range(16)))
    rng.shuffle(groups)
    for service,n,prescribed,_ in groups:
        page = rng.randrange(1,4)
        yield service,n,prescribed,page,[
            (side,rng.sample(MODES,len(MODES))) for side in rng.sample(SOURCES,2)]


@dataclass(frozen=True,eq=False,slots=True)
class Page:
    number: int
    audit: object

    def __conform__(self, protocol):
        if protocol is sqlite3.PrepareProtocol:
            self.audit()
            return self.number
        return None


def choose(source, first, second):
    if source == 'prior':
        return second
    check(source == 'order')
    return first


def execute(db, directory, work, n, page, prescribed, side, mode):
    prep = clock()
    records, statements = [], []
    def observe(label):
        return lambda: records.append((label,clock()))
    if mode != 'numeric':
        db.set_trace_callback(lambda sql: statements.append((sql,clock())))
    ordered = clock()
    # Both producer paths always run. No source label is passed to the observer.
    first = page if mode == 'numeric' else Page(page,observe('order'))
    result, = directory.execute('SELECT page FROM catalogue WHERE code=?',(page+4,)).fetchone()
    second = result if mode == 'numeric' else Page(result,observe('prior'))
    ready = clock()
    args = (choose(side,first,second),n)
    started = clock()
    receipt = None
    if mode == 'observed':
        slot = ArgumentSlot(work,ordered,Supplied(work,first),Supplied(work,second),prescribed)
        binding = slot.take(work,args,clock())
        if binding.inputs:
            args = binding.inputs
        receipt = tuple(binding.origin)
    issued = clock()
    called = clock()
    row = db.execute(SQL,args).fetchone()
    fetched = clock()
    used = clock()
    total = row[1] + row[0]
    end = clock()
    if mode != 'numeric':
        db.set_trace_callback(None)
    return dict(times=[prep,ordered,ready,started,issued,called,fetched,used,end],
                values=[page,result],receipt=receipt,audit=records,sql=statements,
                row=row,total=total)


def challenge(db,work,n,page,prescribed,side):
    # Held out from the timings. Reuse the same chooser in all counterfactuals.
    changed = 1+page%3
    effects = []
    for order,prior in ((changed,page),(page,changed)):
        effects.append(db.execute(SQL,(choose(side,order,prior),n)).fetchone())
    log = []
    a,b = (Page(page,lambda s=s: log.append(s)) for s in SOURCES)
    selected = choose(side,a,b)
    other = b if selected is a else a
    def new():
        return ArgumentSlot(work,0,Supplied(work,a),Supplied(work,b),prescribed)
    slot = new()
    binding = slot.take(work,(selected,n),1)
    # Negative control ignores the pinned argument and substitutes the other.
    swapped = db.execute(SQL,(other,n)).fetchone()
    fixed = db.execute(SQL,binding.inputs or (selected,n)).fetchone()
    errors = dict(replay=slot.take(work,(selected,n),2),
                  lost=new().take(work,None,1),
                  version=new().take(work._replace(version=2),(selected,n),1),
                  expired=new().take(work,(selected,n),LIMIT),
                  alias=ArgumentSlot(work,0,Supplied(work,a),Supplied(work,a),prescribed)
                        .take(work,(a,n),1),
                  copy=new().take(work,(replace(selected),n),1))
    return dict(effects=effects,chosen=binding.origin,log=log,rows=[swapped,fixed],
                errors={k:[bool(v.inputs),*v.origin] for k,v in errors.items()})


def run():
    dbs = [database(k) for k in range(2)]
    directory = sqlite3.connect(':memory:')
    try:
        directory.execute('CREATE TABLE catalogue(code INTEGER PRIMARY KEY,page INTEGER)')
        directory.executemany('INSERT INTO catalogue VALUES (?,?)',[(5,1),(6,2),(7,3)])
        directory.commit()
        directory.execute('PRAGMA query_only=ON')
        trials = []
        for i,(service,n,prescribed,page,order) in enumerate(design()):
            db = dbs[service]
            cases = []
            for j,(side,modes) in enumerate(order):
                work = Work(f's{i}',f't{j}',1,f'r{2*i+j}',service,0)
                data = [[mode,execute(db,directory,work,n,page,prescribed,side,mode)]
                        for mode in modes]
                cases.append(dict(work=work,arms=data,probe=challenge(
                    db,work,n,page,prescribed,side)))
            trials.append(dict(service=service,n=n,prescribed=prescribed,page=page,cases=cases))
        return dict(pins=pins(),seed=SEED,platform=sys.platform,
                    python=platform.python_version(),sqlite=sqlite3.sqlite_version,trials=trials)
    finally:
        directory.close()
        for db in dbs:
            db.close()


if __name__ == '__main__':
    check(sys.argv[1:]==['--write'])
    save('live203',run(),sys.argv[1:])
