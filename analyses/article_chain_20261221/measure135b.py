"""Passive two-channel replay. No ground truth or matching of clients here."""
from hashlib import sha256
from pathlib import Path
import random
import sys
import time

import measure134b as b
from score132 import queue
from score135 import times, clock, UNIT, m
from prepare135 import HERE, LAB, read, pack, digest, check, save, partition
from phase_request_joint import Joint, Snapshot, COLUMNS

STREAM = ('single','bursts')
FILES = ('measure135b.py','PLAN135B.md','score135.py','score132.py')


def name(channel, local):
    check(channel in STREAM and local in ('clean',channel))
    return 'r06_'+channel+'_'+local+'135b'


def sealed(stem, pins):
    sig = read(pins)[stem+'.json']
    check(digest(HERE/(stem+'.json')) == sig)
    return sig, read(stem)


def sources(folder, mode):
    sig, data = sealed('r06_'+mode+'134b_trace','pins134b')
    meta = b.pins('r06', mode)
    check(data['meta']==meta)
    rules = meta['inputs']+meta['outputs']
    keep = [rules.index(k) for k in ('strict','prior','ordinary_only')]
    frames = []
    n,last = b.SIZES['r06']
    for (args,expected),entry in zip(b.inputs(folder,'r06',mode,meta),data['runs'],strict=True):
        check(args[0][0]==len(frames))
        codes, costs = b.restore(entry,args,expected)
        frames.append([Snapshot(cut,ready,*(row[k] for k in keep))
                       for cut,ready,row in queue(b.SHIFT,last,codes,costs,0)])
    check(len(frames)==n)
    return sig,frames


def link(local):
    pin, data = sealed(m.name('r06',local)+'_trace','pins135')
    check(data['meta']==m.metadata('r06',local))
    check(data['meta']['columns'][-2:]==['context_line','context_phase'])
    return pin, data['runs']


def metadata(signal,pin,channel,local):
    return dict(signal=signal,local_tape=pin,channel=channel,local=local,columns=list(COLUMNS),
                join=digest(LAB/'phase_request_joint.py'),files={f:digest(HERE/f) for f in FILES})


def tap(record, item, local, rng):
    verified = times(record,item,local,rng)
    costs,_ = m.decoded(item)
    for (i,(_,answers)),cost in zip(verified.items(),costs,strict=True):
        at = clock(record['events'][i]['received_s'])
        yield i,at,cost,answers[-2][0],answers[-1][0]


def combine(events, frames, saved=None):
    """Integer ns at input, original high resolution clock preserved for scoring."""
    watch = Joint()
    k = 0
    free = 0
    trace = sha256()
    timings, result = [], {}
    for i,at,cost,line,q in events:
        t = at//UNIT
        start = time.perf_counter_ns()
        while k<len(frames) and frames[k].ready<t:
            watch.publish(frames[k])
            k += 1
        actor, values = watch.read(t,line,q)
        dt = time.perf_counter_ns()-start
        check(watch.valid and dt>0)
        if saved is not None:
            dt = saved[len(timings)]
            check(type(dt) is int and dt>0)
        timings.append(dt)
        cut = watch.last.cut if watch.last else None
        trace.update(pack([i,at,cut,actor,values]))
        free = max(free,at)+(cost+dt)*UNIT
        result[i] = free,cut,actor,values
    check(saved is None or saved==timings)
    return trace.hexdigest(),timings,result


def rng_for(local):
    return random.Random(1350000 + 100*m.SETS.index('r06') + m.MODES.index(local))


def run(folder, channel, flags):
    rows = partition(folder,'r06')
    signal, frames = sources(folder,channel)
    for local in ('clean',channel):
        rng = rng_for(local)
        pin, events = link(local)
        meta = metadata(signal,pin,channel,local)
        stem = name(channel,local)+'_trace'
        before = None if flags else read(stem)
        if before is not None:
            check(before['meta']==meta and len(before['runs'])==len(rows))
        out = []
        for r, entry, series in zip(rows,events,frames,strict=True):
            signature,costs,_ = combine(tap(r,entry,local,rng),series)
            if before is not None:
                old = before['runs'][len(out)]
                check(old[0]==signature and len(m.unpack(old[1]))==len(costs))
            out.append((signature,m.coded(costs)))
        if flags:
            save(stem,dict(meta=meta,runs=out),flags)
        else:
            print(stem,'reproduced',flush=True)


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    for channel in STREAM:
        run(Path(folder),channel,flags)
