"""Paired local ledger controls. No infrastructure or security actions.

A single SQL transaction pins the revision. The observer never reads the
destination column in that transaction, or the after-update event log.
"""
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns as now
from itertools import product

from capture267 import HERE, check, verify_or_write, a
from phase_request_transaction_binding import Binding, Event, resolve

DEST = HERE/'records268c.json'
MODES = ('clean', 'lost', 'reverse', 'repeat', 'conflict', 'foreign',
         'coherent_error', 'unavailable')
CHANGES = ('before','after','unchanged','return')

SETUP = """
CREATE TABLE routes(task INTEGER PRIMARY KEY, rev INTEGER, dest INTEGER, active INTEGER);
CREATE TABLE changes(entry INTEGER PRIMARY KEY, task, rev, dest, tick);
CREATE TRIGGER opening AFTER INSERT ON routes BEGIN
 INSERT INTO changes(task,rev,dest,tick) VALUES(new.task,new.rev,new.dest,stamp());
END;
CREATE TRIGGER replaced AFTER UPDATE ON routes BEGIN
 INSERT INTO changes(task,rev,dest,tick) VALUES(new.task,new.rev,new.dest,stamp());
END;
CREATE TABLE totals(job INTEGER PRIMARY KEY, value INTEGER);
INSERT INTO totals VALUES (1,0),(2,0);
CREATE TABLE journal(job, before, after, applied);
CREATE TRIGGER counted AFTER UPDATE ON totals BEGIN
 INSERT INTO journal VALUES(new.job,old.value,new.value,stamp());
END;
"""


def route(db, ids, rollback=False):
    db.execute('BEGIN IMMEDIATE')
    for task in (1,2):
        db.execute('UPDATE routes SET rev=?,dest=3-dest WHERE task=?',(next(ids), task))
    db.execute('ROLLBACK' if rollback else 'COMMIT')


def key(task):
    return Binding(81,task,1,7,3,4)


def events(db, task, mode):
    # Revisions are opaque across attempts. No record from a future transaction.
    stream = list(db.execute('SELECT task,rev,dest,tick FROM changes ORDER BY entry'))
    seen = [i for i,row in enumerate(stream) if row[0]==task]
    item = stream[seen[-1]]
    if mode=='lost':
        del stream[seen[-1]]
    elif mode=='reverse':
        stream.reverse()
    elif mode=='repeat':
        stream.append(stream[seen[0]])
    elif mode in ('coherent_error','conflict'):
        t,r,d,stamp = item
        wrong = (t,r,3-d,stamp)
        if mode=='conflict':
            stream.append(wrong)
        else:
            stream[seen[-1]] = wrong
    elif mode=='foreign':
        t,r,d,stamp = item
        stream.append((3-t,r,3-d,stamp))
    else:
        check(mode in ('clean','unavailable'))
    return tuple(Event(key(t),r,stamp//10**9,d,now()) for t,r,d,stamp in stream)


def trial(config, mode, change, ids):
    first, task, close_other, rollback, direction, replicate = config
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.create_function('stamp',0,now)
    try:
        db.executescript(SETUP)
        for t in (1,2):
            db.execute('INSERT INTO routes VALUES (?,?,?,1)',
                       (t,next(ids),first if t==1 else 3-first))
        data = tuple(range(1,1025))[::direction]
        start = now()
        subtotal = sum(v*v for v in data[:512])
        if rollback:
            route(db,ids,True)
        if change in ('before','return'):
            route(db,ids)
        if change=='return':
            route(db,ids)
        if close_other:
            db.execute('UPDATE routes SET rev=?,active=0 WHERE task=?',(next(ids),3-task))
        db.execute('BEGIN IMMEDIATE')
        batch = events(db,task,mode)
        revision, = db.execute('SELECT rev FROM routes WHERE task=? AND active=1',(task,)).fetchone()
        available = None if mode=='unavailable' else revision
        selected = key(task)
        cut = now()
        answers = resolve(selected,batch,available,cut)
        end = now()
        subtotal += sum(v*v for v in data[512:])
        # Independent SQL expression. No prediction is passed to the update.
        used = now()
        db.execute('UPDATE totals SET value=value+? WHERE job='
                   '(SELECT dest FROM routes WHERE task=? AND active=1)',(subtotal,task))
        db.execute('COMMIT')
        finish = now()
        if change=='after':
            route(db,ids)
        history = list(db.execute('SELECT task,rev,dest,tick FROM changes ORDER BY entry'))
        applied = list(db.execute('SELECT * FROM journal'))
        totals = list(db.execute('SELECT job,value FROM totals ORDER BY job'))
        return dict(case=config,mode=mode,change=change,revision=available,inputs=batch,
                    start=start,cut=cut,answers=answers,end=end,used=used,finish=finish,
                    committed=history,journal=applied,totals=totals)
    finally:
        db.close()


def capture():
    rng = random.Random(268)
    cases = list(product((1,2),(1,2),(False,True),(False,True),(-1,1),range(2)))
    schedule = list(product(cases,MODES,CHANGES))
    rng.shuffle(schedule)
    tickets = {k:rng.sample(range(100,10000000),9) for k in cases}
    runs = [trial(config,mode,change,iter(tickets[config])) for config,mode,change in schedule]
    files = (Path(__file__), HERE/'PLAN268C.md', a.LAB/'phase_request_transaction_binding.py')
    return dict(pins={f.name:a.c.digest(f) for f in files}, runs=runs,
                sqlite=sqlite3.sqlite_version,corporate=None,phase=None)


if __name__ == '__main__':
    check(sys.argv[1:]==['--record'] and not DEST.exists())
    print(verify_or_write(DEST,capture(),True))
