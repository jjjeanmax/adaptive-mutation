"""Evaluate a bounded dispatch tree against the single-history shortcut under the same local receiver protocol."""
from base64 import b64encode
from collections import Counter, deque
from itertools import permutations
import json
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

import live227e as prior
from live227d import (HERE, a, check, t, f, c, UNKNOWN, PAYLOAD, JOBS, SIZES,
                      Counters, QueueCounts, PathModel, Admission, original, signature, describe)
from phase_request_unique_queue import UniqueQueue
from phase_request_dispatch_tree import DispatchModel, DispatchQueue

ARMS = ('control','unique','dispatch')
ORDERS = tuple(permutations(ARMS))


def pins():
    paths = (Path(__file__),HERE/'PLAN228C.md',HERE/'ordering228.py',a.LAB/'phase_request_dispatch_tree.py')
    return dict(base=prior.pins(),added={p.name:a.c.digest(p) for p in paths})


def run(groups,arm,raw):
    signature.cache_clear()
    describe.cache_clear()
    started = now()
    observer = None
    if arm!='control':
        receiver,model = ((UniqueQueue,PathModel) if arm=='unique' else (DispatchQueue,DispatchModel))
        observer = receiver(model(json.loads(f.MODEL.read_bytes())),JOBS)
    cost = now()-started
    previous = None
    log,bins = [],Counter()
    for at,queries,prefix,lanes,done in groups:
        start = now()
        if previous is not None and observer:
            check(observer.close(previous))
        sent = now()
        inbox = deque(),deque()
        batch = Counters(tuple(q.request for q in queries))
        for j,lane in enumerate(lanes):
            inbox[lane].append(j)
        sizes = tuple(map(len,inbox))
        sampled = now()
        sample = Admission(JOBS,frozenset(batch.names),sizes,sampled)
        decision = now()
        if observer:
            answers = observer.issue_at(at,queries,prefix,sample,sent=sent,decision=decision)
            check(not observer.reason)
        else:
            answers = (UNKNOWN,)*len(queries)
        issue = now()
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
        previous = done
        times = [u-start for u in (sent,sampled,decision,issue,choice,use,end)]
        log.append((sizes,answers,actual,times))
    last = now()
    if observer:
        check(observer.close(previous) and not observer.reason)
    return [log,sorted([i,*mask,count] for (i,mask),count in bins.items()),cost,now()-last,getattr(observer,'fast_groups',0),
            getattr(observer,'singles',0)]


def capture(root):
    _,data = c.s.verified()
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = list(original.batches(rec,i,mode,data['jobs'][key]))
            for repeat in range(2):
                arms = ORDERS[i%6]
                if repeat:
                    arms = arms[::-1]
                for n in (SIZES if repeat==0 else SIZES[::-1]):
                    for arm in arms:
                        records[f'{key}/{repeat}/{n}/{arm}'] = run(groups,arm,PAYLOAD[:n])
        print(i,flush=True)
    check(len(records)==288)
    return dict(pins=pins(),compressed={n:len(zlib.compress(PAYLOAD[:n])) for n in SIZES},
                records=records)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(len(raw),target.stat().st_size,a.c.digest(target))
