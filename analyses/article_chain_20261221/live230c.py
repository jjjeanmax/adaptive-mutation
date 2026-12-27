"""Passive experiment with two controls, both captured in every condition."""
from base64 import b64encode
from collections import Counter, deque
import json
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

import live230 as old
from live230 import (HERE, a, check, t, f, c, UNKNOWN, PAYLOAD, JOBS, SIZES,
                     Counters, Admission, signature, describe, inputs,
                     DispatchModel, PriorTransfer)
from phase_request_direct_transfer import OrderedBatch, DirectTransfer

ARMS = ('control','transfer','ordered','direct')
# Four balanced orders, each pairing occurs before and after each other.
ORDERS = ((0,1,3,2), (1,2,0,3), (2,3,1,0), (3,0,2,1))


def pins():
    paths = (Path(__file__), HERE/'PLAN230C.md', HERE/'score230.py',
             a.LAB/'phase_request_direct_transfer.py', a.LAB/'phase_request_compact_tree.py',
             a.LAB/'phase_request_compact_tree.c', a.LAB/'build_phase_compact.py')
    return dict(base=old.pins(),added={p.name:a.c.digest(p) for p in paths})


def run(groups,arm,raw,compact):
    signature.cache_clear()
    describe.cache_clear()
    direct = arm in ('ordered','direct')
    started = now()
    observer = None
    if arm=='direct':
        observer = DirectTransfer(compact(json.loads(f.MODEL.read_bytes())),JOBS)
    elif arm=='transfer':
        observer = PriorTransfer(DispatchModel(json.loads(f.MODEL.read_bytes())),JOBS)
    cost = now()-started
    previous = None
    log,bins = [],Counter()
    for at,queries,prefix,lanes,done,witnesses in groups:
        start = now()
        if previous is not None and observer:
            check(observer.close(*previous))
        sent = now()
        inbox = deque(),deque()
        names = tuple(q.request for q in queries)
        batch = OrderedBatch(names) if direct else Counters(names)
        for j,lane in enumerate(lanes):
            inbox[lane].append(j)
        sizes = tuple(map(len,inbox))
        sampled = now()
        sample = Admission(JOBS,batch.requests if direct else frozenset(batch.names),sizes,sampled)
        decision = now()
        if observer:
            answers = observer.issue_at(at,queries,prefix,sample,sent=sent,decision=decision)
            check(not observer.reason)
        else:
            answers = (UNKNOWN,)*len(queries)
        issue = now()
        if direct:
            cells = batch.choose_and_take(batch,names,answers)
        else:
            selected = batch.choose(batch.scope,tuple(zip(batch.names,answers,strict=True)))
            cells = batch.take(selected)
        choice = now()
        blocks = [(i,j,zlib.compress(raw)) for i,queue in enumerate(inbox) for j in queue]
        use = now()
        for _,j,block in blocks:
            cells[j][1] += len(block)
        end = now()
        actual = []
        for lane,j,b in blocks:
            check(zlib.decompress(b)==raw and cells[j][1]==len(b))
            bins[lane,cells[j][0]] += cells[j][1]
        for j,cell in enumerate(cells):
            check(cell[0]==answers[j])
            actual.append(cell[0])
        previous = (done,witnesses)
        times = [u-start for u in (sent,sampled,decision,issue,choice,use,end)]
        log.append((sizes,answers,actual,times))
    last = now()
    if observer:
        check(observer.close(*previous) and not observer.reason)
    return [log,sorted([i,*mask,count] for (i,mask),count in bins.items()),cost,
            now()-last,getattr(observer,'fast_groups',0),getattr(observer,'singles',0)]


def capture(root):
    sys.path.insert(0,str(HERE.parents[1]/'.venv'/'local230'))
    import _phase_compact
    from phase_request_compact_tree import CompactModel, NATIVE
    check(NATIVE)
    _,data = c.s.verified()
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = list(inputs(rec,i,mode,data['jobs'][key]))
            for repeat in range(2):
                order = ORDERS[i%4]
                if repeat:
                    order = order[::-1]
                for n in (SIZES if repeat==0 else SIZES[::-1]):
                    for index in order:
                        arm = ARMS[index]
                        records[f'{key}/{repeat}/{n}/{arm}'] = run(groups,arm,PAYLOAD[:n],CompactModel)
        print(i,flush=True)
    check(len(records)==384)
    return dict(pins=pins(),compressed={n:len(zlib.compress(PAYLOAD[:n])) for n in SIZES},
                binary=a.c.digest(Path(_phase_compact.__file__)),python=list(sys.version_info[:3]),
                records=records)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(len(raw),target.stat().st_size,a.c.digest(target))
