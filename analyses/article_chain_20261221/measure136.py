"""Passive replay of two asynchronous, anonymized notification streams."""
from decimal import Decimal, ROUND_CEILING
from hashlib import sha256
from pathlib import Path
import json
import random
import sys
import time

import measure135b as old
from prepare135 import HERE, LAB, read, pack, digest, check, save, partition
from phase_request_wake import Wake, Return, MS, NAMES, LIFETIME, UNKNOWN

DUE = 250*MS
STOP = 24_000*MS
CASES = (('clear',1),('loss',1),('loss',10))
FILES = ('measure136.py','PLAN136.md','measure135b.py','pins134b.json')


def meta(mode,pin):
    return dict(signal=pin,channel=mode,cases=list(map(list,CASES)),columns=list(NAMES),
                source=old.m.metadata('r06','clean')['source'],
                rule=digest(LAB/'phase_request_wake.py'),files={f:digest(HERE/f) for f in FILES})


def line_times(row):
    # Identifiers isolate channels. The observer never sees the original keys.
    lines = {}
    for c in sorted(row['clients'],key=lambda x:x['time_s']):
        at = int((Decimal(str(c['time_s']))*10**9).to_integral_value(rounding=ROUND_CEILING))
        if at<STOP:
            lines.setdefault(c['actor'],[]).append((at,c['status']))
    check(len(lines) in (1,2))
    return list(lines.values())+[[]]*(2-len(lines))


def delivered(lanes,mode,case,index):
    loss,delay = case
    for lane,seq in enumerate(lanes):
        rng = random.Random(13600000+index*4+lane+2*old.STREAM.index(mode))
        skip = rng.random()<.1
        for k,(at,code) in enumerate(seq,1):
            missing = rng.random()<.1 if mode=='single' else skip
            if mode=='bursts' and rng.random() < (.2 if skip else 1/45):
                skip = not skip
            if loss=='clear' or not missing:
                yield at+delay*MS,1,Return(lane,k,at,code)


def notifications(lanes,series,mode,case,index):
    records = [(s.ready,0,(s.cut,s.ordinary)) for s in series]
    records.extend(delivered(lanes,mode,case,index))
    return sorted(v for v in records if v[0]<STOP)


def replay(records,recorded=None,swap=False):
    """Timer wakes are scheduled by the operator, never by HTTP registrations."""
    monitor = Wake()
    trigger = STOP
    pos = free = 0
    base,expires = UNKNOWN,0
    h = sha256()
    costs, outputs = [],[]
    while pos<len(records) or trigger<STOP:
        if pos<len(records) and records[pos][0]<=trigger:
            t,kind,item = records[pos]
            pos += 1
        else:
            t,kind,item = trigger,2,None
        if swap and kind==1:
            item = item._replace(lane=1-item.lane)
        start = time.perf_counter_ns()
        at,src,v = json.loads(pack([t,kind,item]))
        if src==0:
            cut,base = v
            expires = cut+DUE
        elif src==1:
            monitor.ingest(at,Return(*v))
        if at>=expires:
            base=UNKNOWN
        result = monitor.evaluate(at,base)
        trigger = STOP
        point_until = at+DUE
        if monitor.candidate:
            first,second = monitor.candidate
            point_until = first.at+LIFETIME
            trigger = min(trigger,point_until)
            if second==200 and first.at+25*MS>at:
                trigger = min(trigger,first.at+25*MS)
        # Age of the stream estimate is not reset when a client reports.
        message = pack([at,src,expires,point_until,result])
        reply = json.loads(message)
        dt = time.perf_counter_ns()-start
        check(dt>0 and monitor.valid and trigger>at)
        if recorded is not None:
            dt = recorded[len(costs)]
            check(type(dt) is int and dt>0)
        costs.append(dt)
        free = max(free,t)+dt
        h.update(message)
        outputs.append((free,*reply))
    check(recorded is None or recorded==costs)
    return h.hexdigest(),costs,outputs


def name(mode):
    return 'r06_'+mode+'136'


def capture(folder,mode,flags):
    pin,series = old.sources(folder,mode)
    settings = meta(mode,pin)
    rows = partition(folder,'r06')
    stem = name(mode)+'_trace'
    before = None if flags else read(stem)
    if before is not None:
        check(before['meta']==settings and len(before['runs'])==len(series))
    output = []
    for i,(r,snaps) in enumerate(zip(rows,series,strict=True)):
        run = []
        lines = line_times(r)
        for k,case in enumerate(CASES):
            events = notifications(lines,snaps,mode,case,i)
            sig,costs,_ = replay(events)
            if before is not None:
                saved = before['runs'][i][k]
                check(saved[0]==sig and len(old.m.unpack(saved[1]))==len(costs))
            run.append([sig,old.m.coded(costs)])
        output.append(run)
    if flags:
        save(stem,dict(meta=settings,runs=output),flags)
    else:
        print(stem,'reproduced',flush=True)


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    for mode in old.STREAM:
        capture(Path(folder),mode,flags)
