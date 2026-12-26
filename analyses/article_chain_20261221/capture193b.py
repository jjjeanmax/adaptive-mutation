"""Paired local application before the next page. No networking or protection."""
from pathlib import Path
from random import Random
import sys
import json
import multiprocessing as mp
from time import perf_counter_ns as now
from uuid import uuid4

import capture193 as first
from capture193 import (HERE, LAB, Binding, Mandate, Transfer, estimate, perm,
                        CATALOG, TABLE, line, require)
from phase_buffer_local import prepare, local
from score193 import digest, validate

SEED = 193302
ARMS = ('plain','full','prepared')


def schedule(smoke):
    rng = Random(SEED)
    groups = [g for g in first.design(False) if g[0][4] == 128]
    rng.shuffle(groups)
    for jobs in groups[:6] if smoke else groups:
        order = list(range(3))
        rng.shuffle(order)
        yield jobs,order


def direct(key, mandate, origin, use, start, seen):
    a = Transfer('origin',key,seen,perm(origin[0]),perm(origin[1]))
    b = Transfer('use',key,seen,perm(use[0]),perm(use[1]))
    return estimate(key,mandate,a,b,start=start,at=seen,exercise=True,
                    allow_routine_error=False).possible


def run(key,mandate,source,actual,mode):
    """One local invocation. The hidden role is not an argument."""
    pending = {}
    xs,ys = source
    a,b = actual
    reserve = now()
    table = prepare(mandate) if mode==2 else None
    start = now()
    issued = received = applied = None
    out = []
    for i, page in enumerate(TABLE):
        keys = [(r, page[r][0]) for r in (xs, 1-xs)]
        values = [(r, page[r][1]) for r in (ys, 1-ys)]
        block = []
        used = []
        for d in (0, 1):
            j,k = d ^ a, d ^ b
            if i==1 and d==0:
                next_use = now()
            block.append((CATALOG[keys[j][1]],values[k][1]))
            used.append((j,k))
        out.append(block)
        if i==0:
            origin = (keys[0][0],values[0][0])
            use = used[0]
            require((keys[1][0],values[1][0])==(1-origin[0],1-origin[1])
                    and used[1]==(1-use[0],1-use[1]))
            seen = now()
            if mode:
                if mode==1:
                    mask = direct(key,mandate,origin,use,start,seen)
                else:
                    mask = local(table,key,origin,use,start=start,seen=seen,
                                 exercise=True,allow_routine_error=False)
                response = (key,mask,mask|1)
                issued = now()
                req,decision,cautious = response
                received = now()
                require(req==key and not pending)
                pending[key]=(decision,cautious)
                applied = now()
    finish = now()
    total = sum((d+1)*(i+1)*(v*10000+w)
                for i, block in enumerate(out) for d,(v,w) in enumerate(block))
    return (reserve,start,seen,issued,received,applied,next_use,finish,
            origin,use,pending.get(key),total)


def worker(port, barrier):
    port.send(True)
    while True:
        pair = port.recv()
        if pair is None:
            return
        jobs,order = pair
        results = []
        for arm in order:
            rows = []
            for job in jobs:
                rid,sid,lane,pos,n,fault,p,q,x,y = job
                key = Binding(str(sid),str(lane),rid,uuid4().hex,1)
                mandate = Mandate(key,perm(p),now())
                source = x,y
                actual = (x ^ p ^ int(q==3 or (fault and q==0 and p==0)),
                          y ^ p ^ int(q==5 or (fault and q==0 and p==1)))
                rows.append((key,mandate,source,actual))
            barrier.wait(30)
            results.append([run(*call,arm) for call in rows])
        port.send(results)


def pins():
    paths = (HERE/'PLAN193B.md', HERE/'capture193.py', HERE/'buffer193'/'manifest.json',
             Path(__file__), LAB/'phase_buffer_lineage.py', LAB/'phase_buffer_local.py')
    return {f.name:digest(f) for f in paths}


def collect(folder,smoke):
    validate(HERE/'buffer193')
    before = pins()
    folder.mkdir()
    ctx = mp.get_context('spawn')
    barrier = ctx.Barrier(2)
    pipes = [ctx.Pipe(),ctx.Pipe()]
    children = [ctx.Process(target=worker,args=(end,barrier)) for _,end in pipes]
    try:
        for proc in children:
            proc.start()
        for port,_ in pipes:
            require(port.poll(40) and port.recv() is True)
        with (folder/'labels.jsonl').open('x',encoding='utf8',newline='\n') as labels, (
             folder/'times.jsonl').open('x',encoding='utf8',newline='\n') as times:
            for n,(jobs,order) in enumerate(schedule(smoke),1):
                for job in jobs:
                    line(labels,job)
                for lane,(port,_) in enumerate(pipes):
                    port.send((jobs[2*lane:2*lane+2],order))
                for lane,(port,_) in enumerate(pipes):
                    require(port.poll(40))
                    runs = port.recv()
                    for pos in range(2):
                        arms = [None]*3
                        for i,j in enumerate(order):
                            arms[j] = runs[i][pos]
                        line(times,[jobs[2*lane+pos][0],order,*arms])
        for port,_ in pipes:
            port.send(None)
        for proc in children:
            proc.join(20)
            require(proc.exitcode==0)
    finally:
        for proc in children:
            if proc.is_alive():
                proc.terminate()
                proc.join(10)
    require(before==pins())
    with (folder/'seal.json').open('x',encoding='utf8',newline='\n') as seal:
        line(seal,dict(pins=before, seed=SEED, smoke=smoke, sessions=n,
                       times=digest(folder/'times.jsonl'),labels=digest(folder/'labels.jsonl')))
    print(n,'sessions recorded')


if __name__ == '__main__':
    require(len(sys.argv) in (2,3) and sys.argv[2:] in ([],['--smoke']))
    collect(Path(sys.argv[1]).resolve(),bool(sys.argv[2:]))
