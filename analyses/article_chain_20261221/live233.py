"""Two local execution threads plus an unassigned queue. No labels or actuator."""
from base64 import b64encode
from collections import Counter
from itertools import groupby, permutations
from pathlib import Path
from queue import SimpleQueue
from threading import Thread
from time import perf_counter_ns as now
import json
import sys
import zlib

import live223 as t
import recover141 as support
from live223 import HERE, a, check, f, verify_or_write
from phase_request_worker_history import Call, Result, Seen, Receiver, GroupHistory, UNKNOWN
from phase_request_dispatch_tree import DispatchModel
from phase_request_handler_history import handler

DATA = HERE/'records233.zb64'
ARMS = ('control','claim','checked')
ORDERS = tuple(permutations(ARMS))
MODES = ('clean','both_bursts')
COLUMNS = ('route','worker','verified','main','fixed','entered','selected','use','end','bytes')
SIZES = (4096,65536)
BODY = bytes(range(256))*256


def pins():
    paths = (Path(__file__),HERE/'PLAN233.md',HERE/'recover141.py',HERE/'measure138.py',
             f.MODEL, a.LAB/'phase_request_worker_history.py',
             a.LAB/'phase_request_dispatch_tree.py',a.LAB/'phase_request_relative_span.py',
             a.LAB/'phase_request_prior_transfer.py', a.LAB/'phase_request_path_model.py',
             a.LAB/'phase_request_handler_history.py')
    return dict(base=t.LOCK,added={p.name:a.c.digest(p) for p in paths})


def inputs(rec, i, mode, faults):
    # No actor, scenario or current response in Call. Status and new alias are
    # provided separately for closing the group after its counter writes.
    rows = f.m.incoming(rec)
    incoming = iter(rec['clients'])
    nxt = next(incoming,None)
    linked = {k for k,kind,ok in support.support(rec['events']) if kind=='flow' and ok}
    loss = iter(f.m.losses(len(rows),mode.removeprefix('both_'),i))
    services = {}
    j = 0
    for at,part in groupby(rows,lambda row:row[0]):
        calls,receipts,results,bad = [],[],[],set()
        while nxt is not None and round(nxt['time_s']*1e9) < at:
            b = nxt['actual_response_binding']
            receipts.append(Seen(b['request_id'],b['server_session_id'],
                                 round(nxt['time_s']*1e9)))
            nxt = next(incoming,None)
        for _,(token,before,(service,path),method),(after,status) in part:
            hidden = next(loss)
            calls.append(Call(token,before,method,services.setdefault(service,len(services)),
                              0 if hidden else handler(method,path)))
            results.append(Result(token,after,None if hidden else status,
                                  (token,before,after,service) in linked))
            if j in faults:
                bad.add(token)
            j += 1
        yield at,tuple(calls),tuple(receipts),tuple(results),frozenset(bad)


def worker(lane, inbox, out, raw, model, arm):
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
            token,item = envelope
            entered = now()
            if arm=='control':
                pair = UNKNOWN
            else:
                sink.post(item)
                pair = sink.choose(token,item,guarded=arm=='checked')
            selected = now()
            body = zlib.compress(raw)
            use = now()
            counts[pair] += len(body)
            end = now()
            out.put((token,lane,pair,entered,selected,use,end,body))
    except BaseException as exc:
        out.put(exc)


def get(queue):
    result = queue.get(timeout=30)
    if isinstance(result,BaseException):
        raise result
    return result


def run(groups,raw,arm,corrupt,model):
    tracker = None if arm=='control' else GroupHistory()
    out = SimpleQueue()
    inbox = {k:SimpleQueue() for k in (-1,0,1)}
    threads = [Thread(target=worker,args=(k,q,out,raw,model,arm),daemon=True)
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
            work = (tracker.issue(at,calls,receipts,swaps) if tracker is not None
                    else (None,)*len(calls))
            dispatch = now()
            expected = {}
            for q,lane,item in zip(calls,routes_now,work,strict=True):
                dest = 1-lane if q.token in swaps else lane
                check(dest in inbox and (item is None or item.claimed==dest))
                expected[q.token] = dest
                inbox[dest].put((q.token,item))
            actual = {}
            for _ in calls:
                token,k,pair,enter,choice,use,end,body = get(out)
                check(token not in actual and k==expected[token] and zlib.decompress(body)==raw)
                actual[token] = (k,*pair,enter-start,choice-start,use-start,end-start,len(body))
            log = []
            for q,lane,item in zip(calls,routes_now,work,strict=True):
                k,main,fixed,*rest = actual[q.token]
                log.append([lane,k,item.confirmed if item else -1,main,fixed,*rest])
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
