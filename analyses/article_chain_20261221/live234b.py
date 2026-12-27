"""Passive numerical counters on two local source contexts. No network or roles."""
from base64 import b64encode
from collections import Counter
import json
from pathlib import Path
from queue import SimpleQueue
import sys
from threading import Thread
from time import perf_counter_ns as now
import zlib

import live233 as z
import score233c as prev
from live233 import HERE, a, check, t, f, MODES, SIZES, DispatchModel, UNKNOWN, verify_or_write
from phase_request_source_choice import BranchHistory, SourceChoice, resolve
from phase_request_task_intake import Task


DEST = HERE/'records234b.zb64'
ARMS = ('control','accept','origin','missing')
COLUMNS = ('worker','confirmed','alternate','marker','main','fixed','issued',
           'received','choice','entered','use','end','length')
JOBS = Task('numeric','one',1),Task('numeric','two',1)


def pins():
    paths = (Path(__file__),HERE/'PLAN234B.md',a.LAB/'phase_request_origin.py',
             a.LAB/'phase_request_source_choice.py')
    return dict(base=prev.cap.pins(),prior=prev.LOCK,added={p.name:a.c.digest(p) for p in paths})


def schedule(rows):
    # Load generator only. The client archive is post hoc. Do not supply it
    # to the observation adapter or infer task purpose from its two tracks.
    owners,requests = {},{}
    for r in rows:
        binding = r['actual_response_binding']
        old,new = binding['prior_session_id'],binding['server_session_id']
        owner = owners.pop(old,len(owners))
        check(owner in (0,1) and new not in owners)
        owners[new] = owner
        token = binding['request_id']
        check(token not in requests)
        requests[token] = owner
    return requests


def workload(rec,i,mode,alternates):
    assigned = schedule(rec['clients'])
    j = 0
    aliases = {}
    groups = []
    for at,calls,receipts,results,_ in z.inputs(rec,i,mode,set()):
        registered = tuple(assigned[q.token] for q in calls)
        # Fault locations from 233C. The observation adapter sees only
        # the transformed call. It does not get the fault flag or schedule.
        dispute = j in alternates
        if dispute:
            check(len(calls)==1 and len(aliases)==2)
            sibling, = (key for key in aliases if key!=calls[0].before)
        else:
            sibling = None
        groups.append((at,calls,receipts,(calls,results),registered,sibling))
        for q,r in zip(calls,results,strict=True):
            aliases.pop(q.before,None)
            aliases[r.after] = True
        j += len(calls)
    return groups


def numbers(port,raw):
    while True:
        job = object()
        yield job,None if port is None else port.issue(job),raw


def worker(index,inbox,out):
    try:
        counts = Counter()
        out.put(('ready',index))
        while True:
            batch = inbox.get()
            if batch is None:
                out.put(('done',index,dict(counts)))
                return
            j,handle,mask,raw = batch
            enter = now()
            chunk = zlib.compress(raw)
            use = now()
            counts[mask] += len(chunk)
            end = now()
            out.put((index,j,handle,enter,use,end,mask,chunk))
    except BaseException as exc:
        out.put(exc)


def run(groups,raw,arm,model,order):
    tracker = None if arm=='control' else BranchHistory(model)
    source = SourceChoice(JOBS,order) if arm in ('origin','missing') else None
    generators = [numbers(port,raw) for port in (source.callers if source else (None,None))]
    queues = SimpleQueue(),SimpleQueue()
    out = SimpleQueue()
    threads = [Thread(target=worker,args=(i,queues[i],out),daemon=True) for i in order]
    for thread in threads:
        thread.start()
    log,totals = [],[]
    try:
        check({z.get(out) for _ in threads}=={('ready',0),('ready',1)})
        previous = None
        for at,actual,receipts,ledger,producers,sibling in groups:
            start = now()
            if tracker and previous is not None:
                tracker.reconcile(*previous)
            jobs = [next(generators[k]) for k in producers]
            issued = now()
            shown = actual if sibling is None else (actual[0]._replace(before=sibling),)
            if source:
                proven = [source.read(req,mark if arm=='origin' else None) for req,mark,_ in jobs]
            else:
                proven = [-1]*len(jobs)
            received = now()
            if tracker:
                choices = tracker.evaluate(at,shown,receipts)
            else:
                choices = [(-1,UNKNOWN,None)]*len(jobs)
            meta = []
            for j,(k,pair,other) in enumerate(choices):
                if other is not None and source:
                    pair = resolve(pair,other,k,proven[j])
                meta.append((k,int(other is not None),proven[j],pair))
            selected = now()
            for j,(req,_,block) in enumerate(jobs):
                queues[producers[j]].put((j,req,meta[j][3],block))
            arrived = [None]*len(jobs)
            for _ in jobs:
                index,j,req,enter,use,end,pair,chunk = z.get(out)
                k,eligible,bound,expected = meta[j]
                check(arrived[j] is None and index==producers[j] and req is jobs[j][0]
                      and pair==expected and zlib.decompress(chunk)==raw)
                arrived[j] = [index,k,eligible,bound,*pair,issued-start,received-start,
                              selected-start,enter-start,use-start,end-start,len(chunk)]
            log.extend(arrived)
            previous = ledger
        if tracker:
            tracker.reconcile(*previous)
    finally:
        for q in queues:
            q.put(None)
        for th in threads:
            th.join(30)
            check(not th.is_alive())
    for _ in threads:
        tag,k,bins = z.get(out)
        check(tag=='done')
        totals.extend([k,*pair,n] for pair,n in bins.items())
    return log,sorted(totals)


def capture(root):
    stamp = pins()
    past = prev.load()
    model = json.loads(f.MODEL.read_bytes())
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in MODES:
            prefix = f'{i}/{mode}'
            old = prev.cap.decode(past.pop(prefix))
            groups = workload(rec,i,mode,{j for j,x in enumerate(old) if x[2]})
            for repeat in range(2):
                order = (i%2,1-i%2)
                arms = ARMS[i%4:]+ARMS[:i%4]
                if repeat:
                    arms = arms[::-1]
                    order = order[::-1]
                for n in (SIZES[::-1] if repeat else SIZES):
                    for arm in arms:
                        rows = run(groups,z.BODY[:n],arm,
                                   DispatchModel(model) if arm!='control' else None,order)
                        records[f'{prefix}/{repeat}/{n}/{arm}'] = rows
        print(i,flush=True)
    check(not past and stamp==pins() and len(records)==384)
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
