"""Compare numerical counter choices when the job moves between equivalent workers."""
from base64 import b64encode
from collections import Counter
from itertools import permutations
from pathlib import Path
from queue import SimpleQueue
from threading import Thread
from time import perf_counter_ns as now
import json
import sys
import zlib

import live233 as z
from live233 import (HERE, a, check, t, f, inputs, Receiver, GroupHistory, UNKNOWN,
                     MODES, SIZES, BODY, DispatchModel)
from phase_request_portable_history import PortableHistory

ARMS = ('control','checked','portable')
ORDERS = tuple(permutations(ARMS))
COLUMNS = z.COLUMNS + ('claim',)
DATA = HERE/'records233b.zb64'


def pins():
    paths = (Path(__file__),HERE/'PLAN233B.md',a.LAB/'phase_request_portable_history.py')
    return dict(base=z.pins(),added={p.name:a.c.digest(p) for p in paths})


def worker(lane, inbox, out, raw, model, arm,registry):
    """The worker itself chooses the slot and records compressed bytes."""
    try:
        sink = Receiver(lane,model)
        counts = Counter()
        out.put(('ready',lane))
        while True:
            envelope = inbox.get()
            if envelope is None:
                out.put(('done',lane,dict(counts)))
                return
            token,item,claim = envelope
            entered = now()
            if arm=='control':
                pair = UNKNOWN
            elif arm=='portable':
                pair = registry.consume(token,item)
            else:
                sink.post(item)
                pair = sink.choose(token,item,guarded=arm=='checked')
            selected = now()
            body = zlib.compress(raw)
            use = now()
            counts[pair] += len(body)
            end = now()
            out.put((token,lane,claim,pair,entered,selected,use,end,body))
    except BaseException as exc:
        out.put(exc)


def get(queue):
    result = queue.get(timeout=30)
    if isinstance(result,BaseException):
        raise result
    return result


def run(groups,raw,arm,corrupt,model):
    tracker = (PortableHistory(model) if arm=='portable' else
               GroupHistory() if arm=='checked' else None)
    registry = tracker.entries if arm=='portable' else None
    out = SimpleQueue()
    inbox = {k:SimpleQueue() for k in (-1,0,1)}
    threads = [Thread(target=worker,args=(k,q,out,raw,model,arm,registry),daemon=True)
               for k,q in inbox.items()]
    for thread in threads:
        thread.start()
    results,bins = [],[]
    try:
        check({get(out) for _ in threads}=={('ready',k) for k in inbox})
        routes,previous = {},None
        for at,calls,receipts,closed,bad in groups:
            start = now()
            if previous:
                old,done = previous
                if tracker is not None:
                    tracker.close(done)
                for q,r in zip(old,done,strict=True):
                    k = routes.pop(q.before,len(routes))
                    check(k in (0,1) and r.after not in routes)
                    routes[r.after] = k
            swaps = bad if corrupt else frozenset()
            # Same routing work in control. No role, current status or next alias.
            routes_now = [routes.get(q.before,-1) for q in calls]
            if arm=='portable':
                work = tracker.issue(at,calls,receipts)
            elif arm=='checked':
                work = tracker.issue(at,calls,receipts,swaps)
            else:
                work = (None,)*len(calls)
            dispatch = now()
            expected = {}
            for q,lane,item in zip(calls,routes_now,work,strict=True):
                dest = 1-lane if q.token in swaps else lane
                check(dest in inbox and (arm!='checked' or item.claimed==dest))
                expected[q.token] = dest
                inbox[dest].put((q.token,q if arm=='portable' else item,dest))
            actual = {}
            for _ in calls:
                token,k,claim,pair,enter,choice,use,end,body = get(out)
                check(token not in actual and k==claim==expected[token] and zlib.decompress(body)==raw)
                actual[token] = (k,claim,*pair,enter-start,choice-start,use-start,end-start,len(body))
            log = []
            for q,lane,item in zip(calls,routes_now,work,strict=True):
                k,claim,main,fixed,*rest = actual[q.token]
                log.append([lane,k,item.confirmed if item else -1,main,fixed,*rest,claim])
            results.append((dispatch-start,log))
            previous = calls,closed
        if tracker:
            tracker.close(previous[1])
    finally:
        for q in inbox.values():
            q.put(None)
        for thread in threads:
            thread.join(30)
            check(not thread.is_alive())
    for _ in threads:
        tag,k,records = get(out)
        check(tag=='done')
        bins.extend([k,*pair,value] for pair,value in records.items())
    return results,sorted(bins)


def capture(root):
    stamp = pins()
    verified = t.sealed()['jobs']
    model = json.loads(f.MODEL.read_bytes())
    check(a.c.digest(f.MODEL)=='773b06e099df2b0dcfe1ebfd8e11b8a1f6e840083a33465e0ce550b38a065fc4')
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in MODES:
            faults = set(verified[f'{i}/{mode}']['faults'])
            groups = list(inputs(rec,i,mode,faults))
            for repeat in range(2):
                order = ORDERS[i%6]
                if repeat:
                    order = order[::-1]
                for n in (SIZES[::-1] if repeat else SIZES):
                    for corrupt in ((1,0) if repeat else (0,1)):
                        for arm in order:
                            key = f'{i}/{mode}/{repeat}/{n}/{corrupt}/{arm}'
                            records[key] = run(groups,BODY[:n],arm,corrupt,
                                               DispatchModel(model) if arm!='control' else None)
        print(i,flush=True)
    check(len(records)==576 and stamp==pins())
    return dict(pins=stamp,columns=COLUMNS,python=list(sys.version_info[:3]),
                original_delivery=None,corporate=None,records=records)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw, 9))+b'\n')
    print(len(raw),target.stat().st_size,a.c.digest(target))
