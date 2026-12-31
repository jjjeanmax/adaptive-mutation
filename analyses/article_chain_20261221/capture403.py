"""Projected 383, 402B, and streaming observations transferred to a local pool."""
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar, copy_context
from hashlib import sha256
from pathlib import Path
from queue import SimpleQueue
from time import perf_counter_ns as clock
import json
import random
import sys
import threading
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture402 as c
from guard402b import protect
from calibration369 import Stream, require, safe, digest, a
from phase_request_predecessor import alternatives
from phase_pooled_handover import Assignment, Entry, UNKNOWN

LOCAL = ContextVar('reader')
DATA = bytes(range(256))*16
MODES = ('resume','part','new')


def records(labels=False):
    for path, pin in a.PINS.items():
        name = Path(path).stem
        raw = safe(a.BASE/path).read_bytes()
        require(sha256(raw).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(raw)):
            if rec['split'] != ('held_out_test' if name=='r06' else 'test'):
                continue
            lines = [[],[]]
            for row in rec['rows']:
                j = ('legit','agent').index(row[5])
                if labels:
                    require(row[6] in range(6) and (j or not row[6]))
                    lines[j].append(row[6])
                else:
                    op = a.operation(row)
                    require(a.request(op)[0]==row[1])
                    lines[j].append(((row[0],row[1],row[3]),op,row[4]))
            yield name,rec['id'],lines


class State:
    def __init__(self, params, g):
        self.cursor = Stream(*params)
        self.last = self.state = None
        self.graph = g

    def issue(self, n, op):
        baseline = self.cursor.issue(n,*a.request(op))
        prev = alternatives(baseline,op,self.last)[-1]
        mask, self.dest = self.graph.predict(self.state,op)
        return prev, protect(prev,mask)

    def returned(self, op, status):
        self.cursor.finish(status)
        self.last = (op,status)
        self.state, _ = self.graph.finish(self.dest,op,status)


def projections(params,g):
    for name,key,lines in records():
        lanes = [[State(params,g), State(params,g)] for _ in range(2)]
        shift = sha256(('403/'+key).encode()).digest()[0]
        events = []
        for i,pair in enumerate(zip(*lines)):
            observations = []
            for machines, (_,op,_) in zip(lanes,pair,strict=True):
                observations.append(tuple(v for m in machines for v in m.issue(i,op)))
            if pair[0][0]==pair[1][0]:
                require(pair[0][1]==pair[1][1])
                events.append((i,tuple(observations)))
            for (full,loss), (_,op,code) in zip(lanes,pair,strict=True):
                full.returned(op,code)
                loss.returned(op,None if (i+shift)%32<4 else code)
        yield name,key,events


class Worker:
    def __init__(self):
        self.ident = threading.get_ident()
        self.owner = None

    def prepare(self, old, target, mode, route):
        require(self.ident==threading.get_ident() and self.owner is None)
        self.owner = old
        # The previous reader has data in hand. A shared parent can finish
        # its pending part only after the delegated call returns.
        self.pending = {old:memoryview(DATA).tobytes()}
        if mode=='new':
            self.close(old)
            self.owner = None
        elif mode=='part':
            require(old is not target)
        else:
            require(mode=='resume' and old is target)
            self.pending[route] = memoryview(DATA).tobytes()
        self.pending.setdefault(target,b'')
        return tuple(self.pending)

    def close(self, job):
        return len(self.pending.pop(job))

    def read(self, task, active, message):
        arrived = clock()
        if message is not None:
            assignment, selected, sent = message
            decision = assignment.consume(LOCAL.get(),selected,active,sent)
            received = clock()
        else:
            decision = received = None
        read = clock()
        blob = memoryview(DATA).tobytes()
        mark = object()
        task.put((mark,blob))
        require(self.ident==threading.get_ident())
        previous = self.owner
        # Finish the pending work after the read, without using the decision.
        require(self.pending.keys()==set(active))
        sizes = {job:self.close(job) for job in active}
        require(not self.pending)
        self.owner = None
        return arrived,received,read,decision,mark,previous,sizes


def trial(pool, worker, mode, target, other, candidates, observe):
    old = target if mode=='resume' else other
    active = pool.submit(worker.prepare,old.job,target.job,mode,other.job).result()
    # Ready forecasts are conditional on previously observed history.
    table = Assignment(candidates) if observe else None
    queues = {x.job:SimpleQueue() for x in candidates}
    # Independent route lookup by the job chosen in the scheduling fixture.
    holder = queues[target.job]
    selected, = (x.token for x in candidates if queues[x.job] is holder)
    marker = LOCAL.set(target.token)
    try:
        start = clock()
        ctx = copy_context()
        if observe:
            decision = table.select(None,selected,active)
            offer = (table,selected,decision)
            sent = clock()
        else:
            offer = sent = None
        future = pool.submit(ctx.run,worker.read,holder,active,offer)
        posted = clock()
        arrived,received,read,answer,mark,previous,sizes = future.result()
        require(sizes[target.job]==(len(DATA) if mode=='resume' else 0))
        require(sizes.get(other.job)==(None if mode=='new' else len(DATA)))
    finally:
        LOCAL.reset(marker)
    require(start<=posted and start<=arrived<=read and
            previous is (None if mode=='new' else old.job))
    proof,data = queues[target.job].get_nowait()
    require(proof is mark and data==DATA and all(q.empty() for q in queues.values()))
    if observe:
        require(start<=sent<=posted and sent<=arrived<=received<=read)
        require(answer==decision and answer.job is target.job and answer.phases==target.phase)
        return sent-start,posted-start,arrived-start,received-start,read-start,answer.phases
    return arrived-start, read-start


def measure(pool,worker,rng,mode,side,obs):
    candidates = tuple(Entry(object(),object(),x[1]) for x in obs)
    target = candidates[side]
    other = candidates[1-side]
    reverse = rng.randrange(2)
    result = {}
    for enabled in (bool(reverse),not reverse):
        result[enabled] = trial(pool,worker,mode,target,other,candidates,enabled)
    active = (target.job,) if mode=='new' else tuple(x.job for x in candidates)
    old = target if mode=='resume' else other
    a,b = target.token,other.token
    check = Assignment(candidates)
    variants = []
    for context,dest in ((a,None),(None,a),(None,None),(a,b),(b,b),(object(),None)):
        d = check.select(context,dest,active)
        variants.append((d.phases, 0 if d.job is None else 1 if d.job is target.job else 2))
    require(variants[0]==variants[1]==(result[True][-1],1))
    require(variants[2][1]==0 and variants[3]==variants[5]==(63,0))
    return (reverse, result[False],result[True],(old.phase,old is target),variants)


def run(smoke):
    params = c.fit()
    g = c.training()[0].freeze()
    print('Loaded training',flush=True)
    rng = random.Random(403217)
    rows = []
    with ThreadPoolExecutor(1) as pool:
        worker = pool.submit(Worker).result()
        for name,key,events in projections(params,g):
            pairs = []
            for i,obs in events:
                mode = rng.choice(MODES)
                order = rng.randrange(2)
                sides = [None,None]
                for side in (order,1-order):
                    sides[side]=measure(pool,worker,rng,mode,side,obs)
                pairs.append((i,mode,order,obs,sides))
                if smoke and len(pairs)==16:
                    print('Smoke OK',len(pairs))
                    return
            rows.append((name,key,pairs))
            if len(rows)%60==0:
                print(len(rows),sum(len(x[2]) for x in rows),flush=True)
    require(len(rows)==276)
    hashes = [digest(row) for row in rows]
    summary = dict(pairs=sum(len(x[2]) for x in rows),records=len(rows),forecasts=digest(hashes))
    c.commit(hashes,dict(summary=summary),'seal403.json')
    from score403 import evaluate
    res = evaluate(rows)
    require([digest(row) for row in rows]==hashes)
    c.verify_or_write('results403.json',dict(summary=summary,**res))
    print(summary)


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--smoke']))
    run(bool(sys.argv[1:]))
