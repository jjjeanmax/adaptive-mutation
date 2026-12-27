"""Passive request inference local to two benign compression processes."""
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now
import zlib

import workers223 as w
from workers223 import HERE, a, check, t, f, verify_or_write, Task, UNKNOWN, GAP
from phase_request_task_table import RequestTable
from phase_request_task_intake import COUNT, DEPTH, METHOD

DATA = HERE/'inline223.json'
TIMES = ('issue','choice','ready','use','end')


def pins():
    paths = (Path(__file__),HERE/'PLAN223C.md',a.LAB/'phase_request_task_table.py')
    return dict(base=w.pins(),added={x.name:a.c.digest(x) for x in paths})


def worker(link,name):
    model = RequestTable(json.loads(f.MODEL.read_bytes()))
    raw = bytes(range(256))*16
    bins = Counter()
    link.send(True)
    while True:
        job = link.recv()
        if job is None:
            link.send(dict(bins))
            return
        who = Task('s',str(name),job+1)
        history,rev,last = (),0,0
        while True:
            # No current request or timing supplied before preparation.
            t.cold(model.direct)
            pre = now()
            book = model.prepare(who,rev,last,history)
            cost = now()-pre
            link.send((rev,cost))
            batch = link.recv()
            if batch is None:
                break
            at,calls = batch
            check(at>last)
            expired = at-last>GAP
            saved = () if expired else history
            records = []
            for token,op,visible,order in calls:
                runs = {}
                estimates = {}
                for way in order:
                    t.cold(model.direct)
                    start = now()
                    if way=='control' or not visible:
                        ans = UNKNOWN
                    elif way=='direct':
                        ans = model.direct.infer(saved,*op)
                    else:
                        ans = model.select(book,who,rev,at,*op)
                    issued = now()
                    selected = tuple((way,k,mask) for k,mask in enumerate(ans))
                    chosen = now()
                    body = zlib.compress(raw)
                    ready = now()
                    applied = now()
                    for key in selected:
                        bins[key] += len(body)
                    end = now()
                    check(zlib.decompress(body)==raw)
                    estimates[way] = ans
                    runs[way] = ([x-start for x in (issued,chosen,ready,applied,end)],len(body),sum(body))
                check(estimates['direct']==estimates['prepared'])
                records.append((token,estimates['direct'],runs))
            link.send((last,records))
            completed = link.recv()
            for (ident,(method,service,kind),_,_),(token,code) in zip(calls,completed,strict=True):
                check(ident==token)
                mark = 0 if code is None else 1 if 200<=code<300 else 2
                saved = (*saved,(METHOD[method],mark,service*COUNT+kind))[-DEPTH:]
            rev += len(calls)
            history,last = saved,at


def run(root):
    stamp = pins()
    t.sealed()
    ctx = mp.get_context('spawn')
    workers = []
    rng = Random(223025)
    for k in range(2):
        link,peer = ctx.Pipe()
        p = ctx.Process(target=worker,args=(peer,k),daemon=True)
        p.start()
        peer.close()
        check(link.poll(60) and link.recv())
        workers.append((link,p))
    jobs = {}
    for i,rec in enumerate(f.m.source(root)):
        rows = f.m.incoming(rec)
        for mode in t.frozen.MODES:
            for link,_ in workers:
                link.send(i)
            losses = iter(f.m.losses(len(rows),mode.removeprefix('both_'),i))
            log = {}
            cursors = [0,0]
            seen = set()
            for stamp_ns,group in w.schedule(rows,set()):
                # Zero denotes no prior registration. Shift all times by one
                # nanosecond to distinguish genuine arrivals at t=0.
                at = stamp_ns+1
                buckets = [[],[]]
                returns = [[],[]]
                for token,lane,visible,_,op,status in group:
                    absent = next(losses)
                    inp = (*op[:2],0) if absent else op
                    order = rng.randrange(6)
                    # No link before close for a previously unseen incarnation.
                    # Visibility set by the service projection, never by the client.
                    accept = visible and (lane in seen or not seen)
                    buckets[lane].append((token,inp,accept,t.ORDERS[order]))
                    returns[lane].append((token,None if absent else status))
                prep = {}
                for k,items in enumerate(buckets):
                    if items:
                        link = workers[k][0]
                        check(link.poll(30))
                        rev,prep[k] = link.recv()
                        check(cursors[k]==rev)
                        link.send((at,items))
                for k,items in enumerate(buckets):
                    if not items:
                        continue
                    link = workers[k][0]
                    check(link.poll(30))
                    last,records = link.recv()
                    for pos,((token,ans,runs),(ident,_,_,order)) in enumerate(zip(records,items,strict=True)):
                        check(token==ident and token not in log)
                        log[token] = (k,t.ORDERS.index(order),0 if last==0 else at-last,
                                      prep[k] if pos==0 else 0,ans,runs)
                # All decisions in this timestamp group precede its return records.
                for k,items in enumerate(buckets):
                    if items:
                        seen.add(k)
                        workers[k][0].send(returns[k])
                        cursors[k] += len(items)
            for k,(link,_) in enumerate(workers):
                check(link.poll(30) and link.recv()[0]==cursors[k])
                link.send(None)
            check(len(log)==len(rows))
            jobs[f'{i}/{mode}'] = [log[str(n)] for n in range(len(log))]
    ledgers = []
    for link,p in workers:
        link.send(None)
        check(link.poll(30))
        ledgers.append(sorted([*k,v] for k,v in link.recv().items()))
        p.join(30)
        check(p.exitcode==0)
        link.close()
    check(pins()==stamp)
    return dict(jobs=jobs,ledgers=ledgers,pins=stamp,times=list(TIMES),corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 and not DATA.exists())
    print(verify_or_write(DATA,run(Path(sys.argv[1])),True))
