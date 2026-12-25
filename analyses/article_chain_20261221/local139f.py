"""An isolated in-memory executor consuming proposals once without waiting."""
from pathlib import Path
import multiprocessing as mp
import random
import sqlite3
import sys
from time import perf_counter_ns as clock
import local139b as b
from local139b import m,p,check,Query,Completion,ALL,LIMIT,query,RunHistory,pull,save,coded,HERE,LAB
from phase_request_executor import Checkpoint
from phase_request_preview import Proposal
from phase_request_history import Estimate

SEED = 139912
NAME = 'local139f_trace'


def reader(control,wire,signal,slot,ready):
    model = p.models()
    control.send('ok')
    while True:
        job = control.recv()
        if job is None:
            return
        tick,count,reset = job
        if reset:
            h = RunHistory('lineage')
        records = []
        for _ in range(count):
            check(signal.acquire(timeout=30))
            start,*fields = wire[:]
            q = query(fields)
            guess = p.estimate(*model,h.snapshot(tick,q))
            sent = clock()
            slot[:] = (start,*fields,guess.phases,sent)
            ready.release()
            records.append(q)
        results = control.recv()
        h.commit(tick,tuple(Completion(q,str(after),status)
                            for q,(after,status) in zip(records,results,strict=True)),complete=True)
        check(h.valid)
        control.send('ok')


def once(db,n,params,channel):
    if channel:
        wire,signal,slot,ready = channel
        active = query(params)
    start = clock()
    if channel:
        holder = Checkpoint(active,start)
        wire[:] = (start,*params)
        signal.release()
    total = 0
    for v, in db.execute('SELECT v FROM t WHERE k < ?', (n,)):
        if v==(n-1)//2 and channel:
            attempt = clock()
            hit = ready.acquire(False)
            if hit:
                mark,c,s,k,f,mask,sent = slot[:]
                packet = Proposal(query((c,s,k,f)),mark,Estimate(mask))
            else:
                packet,sent = None,0
            value = holder.take(packet,sent,clock())
            delivered = clock()
            if delivered-start>=LIMIT:
                value = ALL
        total += v
    end = clock()
    check(total==n*(n-1)//2 and end>start)
    if not channel:
        return end-start
    holder.close()
    if not hit:
        check(ready.acquire(timeout=30))
    mark,c,s,k,f,mask,sent = slot[:]
    check(mark==start and (c,s,k,f)==params)
    return end-start,attempt-start,int(hit),delivered-start,value,sent-start,mask


def collect(root):
    p.provenance(root)
    ctx = mp.get_context('spawn')
    owner,child = ctx.Pipe()
    channel = (ctx.RawArray('Q',5),ctx.Semaphore(0),ctx.RawArray('Q',7),ctx.Semaphore(0))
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
        for n in (1,256):
            for i,r in enumerate(m.source(root)):
                table = {}
                def number(key):
                    return table.setdefault(key,len(table)+1)
                records = []
                for tick,group in p.groupby(m.incoming(r),lambda row:row[0]):
                    block = list(group)
                    owner.send((tick,len(block),not records))
                    done = []
                    for _,(req,sid,obj,verb),(after,status) in block:
                        params = (number(req),number(sid),number(obj),int(verb=='POST'))
                        first = rng.getrandbits(1)
                        if not first:
                            control = once(db,n,params,None)
                        result = once(db,n,params,channel)
                        if first:
                            control = once(db,n,params,None)
                        records.append((first,control,*result))
                        done.append((number(after),status))
                    owner.send(done)
                    check(pull(owner)=='ok')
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
    files = (Path(__file__),Path(b.__file__),HERE/'PLAN139F.md',HERE/'trace139.json',
             LAB/'phase_request_executor.py',LAB/'phase_request_preview.py')
    return dict(seed=SEED,files={x.name:p.digest(x) for x in files},runs=tape)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
