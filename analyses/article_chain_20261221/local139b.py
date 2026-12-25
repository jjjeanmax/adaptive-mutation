"""One-way passive notification, local work, and delivery on a common counter."""
import multiprocessing as mp
import random
import sqlite3
import sys
import time
from pathlib import Path
from time import perf_counter_ns as clock

import request139 as p
from request139 import Query, Completion, RunHistory, HERE, LAB, check, m, save, coded
from phase_request_preview import Proposal, consume
from phase_request_history import ALL, LIMIT

SIZES = (1,256)
SEED = 139624
NAME = 'local139b_trace'


def query(row):
    call,sid,obj,kind = row
    return Query(str(call),str(sid),obj,'POST' if kind else 'GET')


def reader(control, wire, slot, alive, notify):
    model,extra = p.models()
    h = None
    control.send('ok')
    while True:
        signal = control.recv()
        if signal is None:
            return
        tick, size, reset = signal
        if reset:
            h = RunHistory('lineage')
        seen = []
        for _ in range(size):
            check(notify.acquire(timeout=30))
            start,*fields = wire[:]
            received = clock()
            observed = query(fields)
            guess = p.estimate(model,extra,h.snapshot(tick,observed))
            sent = clock()
            packet = Proposal(observed,start,guess)
            current = query(slot[:])
            permitted = consume(packet,current,sent,clock(),live=bool(alive.value))
            arrived = clock()
            if arrived-start>=LIMIT:
                permitted = ALL
            control.send((received,sent,arrived,guess.phases,permitted))
            seen.append(observed)
        results = control.recv()
        h.commit(tick,tuple(Completion(q,str(after),status)
                            for q,(after,status) in zip(seen,results,strict=True)),complete=True)
        check(h.valid)
        control.send('ok')


def once(db,n,params,channel):
    if channel:
        wire,slot,alive,notify = channel
        slot[:] = params
        alive.value = 1
    begin = clock()
    if channel:
        wire[:] = (begin,*params)
        notify.release()
    total = sum(v for v, in db.execute('SELECT v FROM t WHERE k < ?', (n,)))
    end = clock()
    if channel:
        alive.value = 0
    check(total==n*(n-1)//2 and end>begin)
    return begin,end


def pull(port):
    check(port.poll(30))
    return port.recv()


def run(root):
    p.provenance(root)
    ctx = mp.get_context('spawn')
    owner,child = ctx.Pipe()
    channel = (ctx.RawArray('Q',5),ctx.RawArray('Q',4),ctx.RawValue('i',0),ctx.Semaphore(0))
    worker = ctx.Process(target=reader,args=(child,*channel))
    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
    db.executemany('INSERT INTO t VALUES(?,?)',((i,i) for i in range(256)))
    db.commit()
    tape = {}
    rng = random.Random(SEED)
    worker.start()
    child.close()
    try:
        check(pull(owner)=='ok')
        for n in SIZES:
            for i,r in enumerate(m.source(root)):
                rows = m.incoming(r)
                table = {}
                def number(key):
                    return table.setdefault(key,len(table)+1)
                records = []
                for tick,group in p.groupby(rows,lambda row:row[0]):
                    block = list(group)
                    owner.send((tick,len(block),not records))
                    done = []
                    for _,(req,sid,obj,verb),(after,status) in block:
                        params = (number(req),number(sid),number(obj),int(verb=='POST'))
                        first = rng.getrandbits(1)
                        if not first:
                            x,y = once(db,n,params,None)
                        start,end = once(db,n,params,channel)
                        a,b,c,mask,used = pull(owner)
                        if first:
                            x,y = once(db,n,params,None)
                        records.append((first,y-x,end-start,a-start,b-start,c-start,mask,used))
                        done.append((number(after),status))
                    owner.send(done)
                    check(pull(owner)=='ok')
                check(len(records)==len(rows))
                tape[f'{n}/{i}'] = coded(records)
            print(n,flush=True)
        owner.send(None)
        worker.join(timeout=30)
        check(worker.exitcode==0)
    finally:
        if worker.is_alive():
            worker.terminate()
            worker.join()
        owner.close()
        db.close()
    return dict(seed=SEED,source=p.digest(Path(__file__)),plan=p.digest(HERE/'PLAN139B.md'),
                receiver=p.digest(LAB/'phase_request_preview.py'), model=p.digest(HERE/'table139.json'),
                reference=p.digest(HERE/'trace139.json'),clock=str(time.get_clock_info('perf_counter')),
                runs=tape)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,run(Path(sys.argv[1])),sys.argv[2:])
