"""Private in-process SQLite work, passive inference in a different process."""
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as clock, sleep

import stream200 as live
from stream200 import p, HERE, c, check, digest, save
from phase_request_history import Query
from phase_request_series import Intake, Link
from phase_request_once import Work, Receipt, AtUse

SQL = 'SELECT count(*),sum(val) FROM sheet WHERE page=? AND pos<?'
ROUTES = ((0,0,1,0),(0,1,1,0))
SEED = 2601201


def pins():
    paths = (Path(__file__),HERE/'PLAN201.md',p.LAB/'phase_request_once.py')
    return dict(previous=live.pins(),**{x.name:digest(x) for x in paths})


def design():
    rows = list(product(range(2),range(2),range(2),(1,4096),range(8)))
    Random(SEED).shuffle(rows)
    return rows


def engine():
    return live.profile.restore(),live.restore(),p.models()


def begin(owner,w,at,lost):
    field = (p.Hint(w.request,w.session,'GET',w.service) if lost else
             Intake(Query(w.request,w.session,w.resource,'GET'),w.service))
    choice, = owner.begin(at,(field,),complete=True)
    replies = {}
    if choice.question:
        q = choice.question
        replies[w.request] = p.Answer(q,w.resource in q.members,clock())
    result, = owner.issue(clock(),replies,trusted=True)
    return result


def observe(pipe):
    table,prefixes,models = engine()
    with pipe:
        pipe.send('ready')
        while True:
            scope = pipe.recv()
            if scope is None:
                return
            owner = live.TaskObserver(scope,table,prefixes,*models,p.LIMITS)
            pipe.send('enrolled')
            while True:
                req = pipe.recv()
                if req is None:
                    break
                work,start,hidden = req
                check(scope==work[:3])
                entered = clock()
                answer = begin(owner,work,start,hidden)
                issued = clock()
                pipe.send((Receipt(work,start,issued,answer.candidate),answer.previous,entered))
                call,closed,code = pipe.recv()
                check(call==work.request and closed>issued)
                check(owner.close((Link(call,work.session),),closed,{call:code},verified=True))
                pipe.send('recorded')


def database(service):
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE sheet(page INTEGER,pos INTEGER,val INTEGER,PRIMARY KEY(page,pos)) WITHOUT ROWID')
    for page in range(4):
        db.executemany('INSERT INTO sheet VALUES (?,?,?)',
                       ((page,j,10000*service+100*page+j) for j in range(4096)))
    db.commit()
    db.execute('PRAGMA query_only=ON')
    return db


def take(pipe):
    if not pipe.poll(15):
        raise TimeoutError('no observation')
    return pipe.recv()


def run_one(db,work,n,pipe,hidden):
    # No wait on the observer before the result is used. At most one
    # small frame is outstanding. Payloads are local, trusted IPC only.
    inputs = (work.resource,n)
    packet = None
    status,used = 'control',0
    start = clock()
    if pipe is not None:
        slot = AtUse(work,start)
        pipe.send((work,start,hidden))
    sql = clock()
    cur = db.execute(SQL,inputs)
    fetched = clock()
    row = cur.fetchone()
    ready = clock()
    if pipe is not None:
        if pipe.poll(0):
            packet = pipe.recv()
        received = clock()
        v = slot.sample(packet[0] if packet else None,ready,received)
        status,used = v.reason,v.phases
        accounted = clock()
    else:
        received = accounted = ready
    first = clock()
    count,value = row
    result = value+count
    ended = clock()
    trace = (start,sql,fetched,ready,received,accounted,first,ended)
    if pipe is None:
        return (trace,count,result)
    slot.close()
    retired = clock()
    if packet is None:
        packet = take(pipe)
    drained = clock()
    receipt,previous,entered = packet
    check(receipt.work==work and receipt.opened==start)
    check(slot.sample(receipt,drained,drained).reason=='closed')
    closed = clock()
    pipe.send((work.request,closed,200))
    check(take(pipe)=='recorded')
    return (trace,count,result,entered,receipt.issued,retired,drained,closed,
            previous,receipt.phases,status,used)


def execute():
    stamp = pins()
    ctx = get_context('spawn')
    a,b = ctx.Pipe()
    db = tuple(database(j) for j in range(2))
    process = ctx.Process(target=observe,args=(b,))
    process.start()
    b.close()
    records = []
    try:
        check(take(a)=='ready')
        for i,(route,split,hidden,n,rep) in enumerate(design()):
            series = []
            for j,service in enumerate(ROUTES[route]):
                if j==2:
                    sleep(0.280)
                work = Work('s'+str(i),'job'+str(i),1+int(split and j>=2),str(4*i+j),service,j)
                if j==0 or split and j==2:
                    if j:
                        a.send(None)
                    a.send(work[:3])
                    check(take(a)=='enrolled')
                arms = [None,None]
                first = (rep+j)%2
                for role in (first,1-first):
                    arms[role] = run_one(db[service],work,n,a if role else None,bool(hidden))
                series.append([work,first,*arms])
            a.send(None)
            records.append(series)
            if (i+1)%32==0:
                print(i+1,flush=True)
        a.send(None)
    finally:
        a.close()
        process.join(10)
        if process.is_alive():
            process.terminate()
            process.join()
        for d in db:
            d.close()
    check(process.exitcode==0 and stamp==pins() and len(records)==128)
    return dict(pins=stamp,sqlite=sqlite3.sqlite_version,records=records)


if __name__ == '__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live201.json').exists())
    save('live201',execute(),sys.argv[1:])
