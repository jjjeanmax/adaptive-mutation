"""Separate, counterbalanced local passes from dispatch to committed byte counts."""
from base64 import b64encode
from collections import Counter
import json
import multiprocessing as mp
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

import inline223 as s
from inline223 import (HERE, a, check, t, f, verify_or_write, Task, UNKNOWN, GAP, RequestTable,
                       COUNT, DEPTH, METHOD)

DATA = HERE/'dispatch223.json'
TIMES = ('prepared','entry','issued','choice','use','end')


def pins():
    paths = (Path(__file__),HERE/'PLAN223G.md',HERE/'inline223.py')
    return dict(base=s.pins(),added={x.name:a.c.digest(x) for x in paths})


def compress(log):
    raw = a.pack(log).encode()
    return [len(log),a.pin(raw),b64encode(zlib.compress(raw,9)).decode('ascii')]


def worker(pipe,lane):
    raw = bytes(range(256))*16
    while True:
        job = pipe.recv()
        if job is None:
            return
        i,arm = job
        hist,rev,last = (),0,0
        who = Task('s',str(lane),i+1)
        model = None if arm=='control' else RequestTable(json.loads(f.MODEL.read_bytes()))
        if model is not None:
            t.cold(model.direct)
        previous = []
        bins = Counter()
        pipe.send(True)
        while True:
            # Crossing this barrier requires only the earlier outcomes.
            done = pipe.recv()
            if done is None:
                break
            for (ident,(verb,service,kind),_),(token,code) in zip(previous,done,strict=True):
                check(ident==token)
                mark = 0 if code is None else 1 if 200<=code<300 else 2
                hist = (*hist,(METHOD[verb],mark,service*COUNT+kind))[-DEPTH:]
                rev += 1
            if arm=='prepared':
                book = model.prepare(who,rev,last,hist)
            prepared = now()
            tick,items = pipe.recv()
            entry = now()
            check(tick>last and items)
            if tick-last>GAP:
                hist = ()
            records = []
            for token,op,visible in items:
                if not visible or arm=='control':
                    ans = UNKNOWN
                elif arm=='prepared':
                    ans = model.select(book,who,rev,tick,*op)
                else:
                    ans = model.direct.infer(hist,*op)
                issued = now()
                target = tuple(enumerate(ans))
                choice = now()
                block = zlib.compress(raw)
                use = now()
                for key in target:
                    bins[key] += len(block)
                end = now()
                check(zlib.decompress(block)==raw)
                records.append((token,ans,(prepared,entry,issued,choice,use,end),
                                len(block),sum(block)))
            previous,last = items,tick
            pipe.send(records)
        pipe.send(dict(bins))


def feed(rows,mode,i):
    loss = iter(f.m.losses(len(rows),mode.removeprefix('both_'),i))
    seen = set()
    for at,group in s.w.schedule(rows,set()):
        incoming,returns = [[],[]],[[],[]]
        for token,lane,visible,_,op,status in group:
            absent = next(loss)
            accept = visible and (lane in seen or not seen)
            incoming[lane].append((token,(*op[:2],0) if absent else op,accept))
            returns[lane].append((token,None if absent else status))
        seen.update(k for k in range(2) if incoming[k])
        yield at+1,incoming,returns


def run_pass(workers,groups,i,arm):
    for link,_ in workers:
        link.send((i,arm))
    for link,_ in workers:
        check(link.poll(30) and link.recv() is True)
    ready = [[],[]]
    bins = [Counter(),Counter()]
    log = {}
    for g,(tick,inputs,returns) in enumerate(groups):
        # The same transmission order in all arms, alternating the first lane.
        order = [lane for lane in ((g+i)%2,1-(g+i)%2) if inputs[lane]]
        start = now()
        for lane in order:
            workers[lane][0].send(ready[lane])
        for lane in order:
            workers[lane][0].send((tick,inputs[lane]))
        for lane in order:
            pipe = workers[lane][0]
            check(pipe.poll(30))
            for rec,inp in zip(pipe.recv(),inputs[lane],strict=True):
                token,ans,times,n,total = rec
                check(token==inp[0] and token not in log and times[0]>=start)
                for k,mask in enumerate(ans):
                    bins[lane][k,mask] += n
                log[token] = (len(order),len(inputs[lane]),ans,
                              tuple(x-start for x in times),n,total)
            ready[lane] = returns[lane]
    for lane,(link,_) in enumerate(workers):
        link.send(None)
        check(link.poll(30) and link.recv()==dict(bins[lane]))
    return compress([log[str(k)] for k in range(len(log))])


def capture(root):
    stamp = pins()
    t.sealed()
    workers = []
    ctx = mp.get_context('spawn')
    for key in range(2):
        link,peer = ctx.Pipe()
        p = ctx.Process(target=worker,args=(peer,key),daemon=True)
        p.start()
        peer.close()
        workers.append((link,p))
    jobs = {}
    for i,rec in enumerate(f.m.source(root)):
        rows = f.m.incoming(rec)
        for mode in t.frozen.MODES:
            groups = list(feed(rows,mode,i))
            order = t.ORDERS[i%6]
            for j,arms in enumerate((order,order[::-1])):
                for arm in arms:
                    jobs[f'{i}/{mode}/{j}/{arm}'] = run_pass(workers,groups,i,arm)
    for link,p in workers:
        link.send(None)
        p.join(30)
        check(p.exitcode==0)
        link.close()
    check(len(jobs)==144 and stamp==pins())
    return dict(pins=stamp,jobs=jobs,times=list(TIMES),corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 and not DATA.exists())
    print(verify_or_write(DATA,capture(Path(sys.argv[1])),True))
