"""Passive two-slot occupancy. Predictions leave no marks on the actual update."""
from itertools import product
import json
from pathlib import Path
import random
import sqlite3
import sys
import zlib
from base64 import b64encode
from time import perf_counter_ns as now
import capture268c as t
from capture268c import HERE,a,check,Event,Binding,key
from phase_request_occupied_destination import observe

DEST = HERE/'records268d.zb64'
MODES = ('clean','missing','peer_missing','both_missing','own_false','peer_false',
         'both_false','late','peer_late','peer_old','shared','shared_missing',
         'own_false_peer_missing','misstated_capacity')


def setup(db, first, shared, ids):
    db.executescript(t.SETUP)
    db.execute('CREATE TABLE seats(slot INTEGER, worker INTEGER, rev INTEGER, tick INTEGER)')
    # Distinct registration of occupied slots. Same source of assignment.
    for i in (1,2):
        rev = next(ids)
        dest = first if shared or i==1 else 3-first
        db.execute('INSERT INTO routes VALUES (?,?,?,1)', (i,rev,dest))
        db.execute('INSERT INTO seats VALUES (?,?,?,stamp())', (dest,i,rev))


def switch(db, ids, cancel=False):
    db.execute('BEGIN IMMEDIATE')
    for line in (1,2):
        rev = next(ids)
        db.execute('UPDATE routes SET rev=?,dest=3-dest WHERE task=?',(rev,line))
        db.execute('INSERT INTO seats SELECT 3-slot,worker,?,stamp() FROM seats '
                   'WHERE worker=? ORDER BY rowid DESC LIMIT 1',(rev,line))
    db.execute('ROLLBACK' if cancel else 'COMMIT')


def inputs(db,task,mode):
    peer = 3-task
    r, = db.execute('SELECT rev FROM routes WHERE task=? AND active=1',(task,)).fetchone()
    rev, active = db.execute('SELECT rev,active FROM routes WHERE task=?',(peer,)).fetchone()
    items = list(db.execute('SELECT rev,dest,tick FROM changes WHERE task=? ORDER BY entry',(task,)))
    slots = list(db.execute('SELECT rev,slot,tick FROM seats WHERE worker=? ORDER BY rowid',(peer,)))
    if mode in ('missing','both_missing','shared_missing'):
        items.pop()
    if mode in ('peer_missing','both_missing','own_false_peer_missing'):
        slots.pop()
    if mode=='peer_old':
        slots=slots[:1]
    result = []
    for line,rows,bad in ((task,items,mode in ('own_false','both_false','own_false_peer_missing')),
                          (peer,slots,mode in ('peer_false','both_false'))):
        result.append(tuple(Event(key(line),n,stamp//10**9,3-v if bad and i==len(rows)-1 else v,now())
                            for i,(n,v,stamp) in enumerate(rows)))
    own,other=result
    late = ()
    if mode=='late':
        own, late = own[:-1], own[-1:]
    if mode=='peer_late':
        other, late = other[:-1], other[-1:]
    return r,rev if active else None,own,other,late


def trial(config, mode, change, ids):
    first, task, close_other, rollback, direction, replicate = config
    shared = mode in ('shared','shared_missing','misstated_capacity')
    exclusive = not shared or mode=='misstated_capacity'
    db = sqlite3.connect(':memory:', isolation_level=None)
    db.create_function('stamp',0,now)
    try:
        setup(db, first, shared, ids)
        data = tuple(range(1,1025))[::direction]
        start = now()
        subtotal = sum(v*v for v in data[:512])
        if rollback:
            switch(db,ids,True)
        if change in ('before','return'):
            switch(db,ids)
        if change=='return':
            switch(db,ids)
        if close_other:
            db.execute('UPDATE routes SET rev=?,active=0 WHERE task=?',(next(ids),3-task))
        db.execute('BEGIN IMMEDIATE')
        own,peer,items,slots,delayed = inputs(db,task,mode)
        k1,k2 = key(task),key(3-task)
        cut = now()
        answers = observe(k1,items,own,k2,slots,peer,exclusive,cut)
        end = now()
        subtotal += sum(v*v for v in data[512:])
        used = now()
        db.execute('UPDATE totals SET value=value+? WHERE job='
                   '(SELECT dest FROM routes WHERE task=? AND active=1)',(subtotal,task))
        db.execute('COMMIT')
        finish = now()
        late = tuple(x._replace(arrived=now()) for x in delayed)
        if change=='after':
            switch(db,ids)
        return dict(case=config,mode=mode,change=change,own=own,peer=peer,
                    items=items,slots=slots,late=late,exclusive=exclusive,answers=answers,
                    start=start,cut=cut,end=end,used=used,finish=finish,
                    committed=list(db.execute('SELECT task,rev,dest,tick FROM changes ORDER BY entry')),
                    seats=list(db.execute('SELECT * FROM seats ORDER BY rowid')),
                    journal=list(db.execute('SELECT * FROM journal')),
                    totals=list(db.execute('SELECT job,value FROM totals ORDER BY job')))
    finally:
        db.close()


def capture():
    rng = random.Random(268)
    cases = list(product((1,2),(1,2),(False,True),(False,True),(-1,1),range(2)))
    schedule = list(product(cases,MODES,t.CHANGES))
    rng.shuffle(schedule)
    tickets = {k:rng.sample(range(100,10000000),9) for k in cases}
    runs = [trial(config,mode,change,iter(tickets[config])) for config,mode,change in schedule]
    files = (Path(__file__), Path(t.__file__), HERE/'PLAN268D.md',
             a.LAB/'phase_request_transaction_binding.py',a.LAB/'phase_request_occupied_destination.py')
    return dict(pins={f.name:a.c.digest(f) for f in files}, runs=runs,
                sqlite=sqlite3.sqlite_version,corporate=None,phase=None)


if __name__ == '__main__':
    check(sys.argv[1:]==['--record'] and not DEST.exists())
    raw=json.dumps(capture(),sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as entry:
        entry.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(a.c.digest(DEST))
