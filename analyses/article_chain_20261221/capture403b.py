"""Pair on the observable path without using current labels; pool and router are local."""
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from hashlib import sha256
import random
from queue import SimpleQueue
import sys
from pathlib import Path
import threading
from time import perf_counter_ns as clock

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture403 import (c, a, require, State, digest, records, Assignment, Entry,
                        Worker, DATA, MODES, LOCAL)


def paired(params,g):
    for name,key,lines in records():
        shift = sha256(('403/'+key).encode()).digest()[0]
        first = defaultdict(deque)
        prepared = [[],[]]
        matches = []
        prefix_equal = True
        same_history = []
        for u,v in zip(*lines):
            same_history.append(prefix_equal)
            prefix_equal &= u[1:]==v[1:]
        for j,line in enumerate(lines):
            full = State(params,g)
            loss = State(params,g)
            for i,(path,op,status) in enumerate(line):
                if not j:
                    first[path].append(i)
                elif first[path]:
                    k = first[path].popleft()
                    require(lines[0][k][1]==op)
                    matches.append((k,i))
                prepared[j].append((*full.issue(i,op),*loss.issue(i,op)))
                full.returned(op,status)
                loss.returned(op,None if (i+shift)%32<4 else status)
        yield name,key,[(k,i,lines[0][k][2]==lines[1][i][2],
                         i==k and same_history[i],(prepared[0][k],prepared[1][i]))
                        for k,i in matches]


def handle(pool,worker,inbox):
    # The thread actually receiving the queued work is distinct from the caller.
    ident = threading.get_ident()
    while (item := inbox.get()) is not None:
        entered = clock()
        ctx, q, routes, active, observer, ack = item
        token = routes[q]
        if observer is not None:
            decision = observer.select(ctx.get(LOCAL),token,active)
            offer = (observer,token,decision)
            ready = clock()
        else:
            offer = ready = None
        receipt = pool.submit(ctx.run,worker.read,q,active,offer)
        ack.put((ident,entered,ready,receipt))


def execute(pool,worker,inbox,cases,mode,side,arm):
    candidates = tuple(Entry(object(),object(),x[3 if arm=='loss' else 1]) for x in cases)
    this,other = candidates[side],candidates[1-side]
    parent = this if mode=='resume' else other
    active = pool.submit(worker.prepare,parent.job,this.job,mode,other.job).result()
    destinations = {e.job:SimpleQueue() for e in candidates}
    routes = {destinations[e.job]:e.token for e in candidates}
    observer = Assignment(candidates) if arm!='control' else None
    ack = SimpleQueue()
    start = clock()
    handle_context = LOCAL.set(this.token)
    try:
        box = destinations[this.job]
        inbox.put((copy_context(),box,routes,active,observer,ack))
    finally:
        LOCAL.reset(handle_context)
    ident,entered,ready,receipt = ack.get(timeout=15)
    require(len({ident,worker.ident,threading.get_ident()})==3)
    arrived,received,read,decision,mark,old,sizes = receipt.result(timeout=15)
    require(old is (None if mode=='new' else parent.job))
    require(sizes[this.job]==(len(DATA) if mode=='resume' else 0))
    require(sizes.get(other.job)==(None if mode=='new' else len(DATA)))
    proof,body = destinations[this.job].get_nowait()
    require(proof is mark and body==DATA and all(q.empty() for q in destinations.values()))
    require(start<=entered<=arrived<=read)
    if observer:
        require(entered<=ready<=arrived<=received<=read)
        require(decision.job is this.job and decision.phases==this.phase)
        return entered-start,ready-start,arrived-start,received-start,read-start,decision.phases
    return entered-start,arrived-start,read-start


def run(smoke):
    rng = random.Random(403699)
    params = c.fit()
    g = c.training()[0].freeze()
    print('Training loaded',flush=True)
    inbox = SimpleQueue()
    rows = []
    with ThreadPoolExecutor(1) as pool, ThreadPoolExecutor(1) as router:
        worker = pool.submit(Worker).result()
        thread = router.submit(handle,pool,worker,inbox)
        try:
            for name,key,matches in paired(params,g):
                work = []
                for i,j,eq,hist,obs in matches:
                    mode = rng.choice(MODES)
                    order = rng.randrange(2)
                    times = [{},{}]
                    for side in (order,1-order):
                        for arm in rng.sample(('control','full','loss'),3):
                            times[side][arm] = execute(pool,worker,inbox,obs,mode,side,arm)
                    work.append((i,j,eq,hist,obs,mode,order,times))
                    if smoke and len(work)==12:
                        print('smoke ok')
                        return
                rows.append((name,key,work))
                if len(rows)%40==0:
                    print(len(rows),sum(len(x[2]) for x in rows),flush=True)
        finally:
            inbox.put(None)
            thread.result(timeout=15)
    require(len(rows)==276)
    def fingerprint():
        # Include the observed within-triplet order, even when sorting JSON keys.
        return [digest((row,[[list(d) for d in x[-1]] for x in row[2]])) for row in rows]
    hashes = fingerprint()
    summary = dict(pairs=sum(len(v[2]) for v in rows),records=len(rows),forecasts=digest(hashes))
    c.commit(hashes,dict(summary=summary),'seal403b.json')
    from score403b import evaluate
    res = evaluate(rows)
    require(fingerprint()==hashes)
    c.verify_or_write('results403b.json',dict(summary=summary,**res))
    print(summary)


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--smoke']))
    run(bool(sys.argv[1:]))
