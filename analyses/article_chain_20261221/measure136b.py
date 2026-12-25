"""Passive two-source closure check, without reference phases at inference."""
from hashlib import sha256
from pathlib import Path
import random
import sys
import time
import json

import measure136 as m
from measure136 import MS, DUE, STOP, CASES, UNKNOWN, Return
from prepare135 import HERE, LAB, read, pack, digest, check, save, partition
from phase_request_summary import NAMES, Reporter, Prefix, Verified
from phase_request_wake import BURST,LIFETIME

PARTS=('r06','test')
FILES=('measure136b.py','PLAN136B.md','measure136.py','measure135b.py','pins134b.json')


def name(part,mode):
    check(part in PARTS and mode in m.old.STREAM)
    return ('r05' if part=='test' else part)+'_'+mode+'136b'


def sources(folder,part,mode):
    if part=='r06':
        return m.old.sources(folder,mode)
    check(part=='test')
    old=m.old
    b=old.b
    pin,data=old.sealed('r05_'+mode+'134b_trace','pins134b')
    meta=b.pins('r05',mode)
    check(meta==data['meta'])
    idx=(meta['inputs']+meta['outputs']).index('ordinary_only')
    frames=[]
    for (args,expected),entry in zip(b.inputs(folder,'r05',mode,meta),data['runs'],strict=True):
        check(args[0][0]==len(frames))
        codes,costs=b.restore(entry,args,expected)
        frames.append([old.Snapshot(t,d,6,6,y[idx]) for t,d,y in old.queue(b.SHIFT,480,codes,costs,0)])
    check(len(frames)==36)
    return pin,frames


def meta(part,mode,pin):
    return dict(signal=pin,channel=mode,part=part,cases=list(map(list,CASES)),columns=list(NAMES),
                source=m.old.m.metadata(part,'clean')['source'],
                files={f:digest(HERE/f) for f in FILES},
                modules={f:digest(LAB/f) for f in ('phase_request_summary.py','phase_request_wake.py')})


def records(lanes,series,mode,case,index,saved=None,fault=None):
    """Reporters see only completions already registered strictly before each cut."""
    events=m.notifications(lanes,series,mode,case,index)
    if fault:
        events=[(t,k,r) for t,k,r in events if k!=1 or (r.lane,r.seq)!=(1,3)]
    processors=[Reporter(),Reporter()]
    positions=[0,0]
    rng=random.Random(13610000+index*2+m.old.STREAM.index(mode))
    skip=rng.random()<.1
    free=0
    durations=[]
    for k,t in enumerate(range(BURST,STOP,BURST)):
        start=time.perf_counter_ns()
        parts=[]
        for i,channel in enumerate(lanes):
            p=positions[i]
            while p<len(channel) and channel[p][0]<t:
                if fault!='source' or (i,p)!=(1,2):
                    processors[i].add(channel[p][0],p+1)
                else:
                    processors[i].valid=False
                p+=1
            positions[i]=p
            parts.append(processors[i].read(t))
        check(fault=='source' or all(parts))
        wire=pack(parts if all(parts) else None)
        dt=time.perf_counter_ns()-start if saved is None else saved[k]
        check(type(dt) is int and dt>0)
        free=max(t,free)+dt
        durations.append(dt)
        missed=rng.random()<.1 if mode=='single' else skip
        if mode=='bursts' and rng.random() < (.2 if skip else 1/45):
            skip=not skip
        if case[0]=='clear' or not missed:
            events.append((free+case[1]*MS,3,wire))
    check(saved is None or saved==durations)
    return sorted(item for item in events if item[0]<STOP),durations


def replay(events,saved=None,swap=False):
    """Compare every readout in the same queue and keep its own expiry."""
    watch=Verified()
    costs=[]
    out=[]
    h=sha256()
    base=UNKNOWN
    trigger=STOP
    expires=pos=free=0
    while pos<len(events) or trigger<STOP:
        if pos<len(events) and events[pos][0]<=trigger:
            t,kind,item=events[pos]
            pos+=1
        else:
            t,kind,item=trigger,2,None
        start=time.perf_counter_ns()
        if kind==3:
            raw=json.loads(item)
            parts=tuple(Prefix(*p) for p in raw) if raw else None
            if swap and parts:
                parts=parts[::-1]
            watch.publish(t,parts)
        elif kind!=2:
            packet=json.loads(pack(item))
            if kind==0:
                cut,base=packet
                expires=cut+DUE
            else:
                if swap:
                    packet[0]=1-packet[0]
                watch.ingest(t,Return(*packet))
        if t>=expires:
            base=UNKNOWN
        codes=watch.evaluate(t,base)
        trigger=STOP
        until=0
        if watch.monitor.candidate:
            first,second=watch.monitor.candidate
            until=first.at+LIFETIME
            trigger=min(trigger,until)
            if second==200 and first.at+BURST>t:
                trigger=min(trigger,first.at+BURST)
        prefix_expiry=watch.latest[0].through+50*MS if watch.latest else 0
        background=prefix_expiry
        if watch.latest:
            last=max(p.last for p in watch.latest if p.triple) if any(p.triple for p in watch.latest) else -1
            background=min(background,last+250*MS+1)
        ends=[]
        for i,v in enumerate(codes):
            if v==base or v==UNKNOWN:
                ends.append(expires)
            elif v==0:
                ends.append(background)
            else:
                ends.append(until if i==1 else min(until,prefix_expiry))
        wire=pack((t,kind,codes,ends))
        reply=json.loads(wire)
        dt=time.perf_counter_ns()-start if saved is None else saved[len(costs)]
        check(watch.monitor.valid and trigger>t and type(dt) is int and dt>0)
        costs.append(dt)
        free=max(free,t)+dt
        h.update(wire)
        out.append((free,*reply))
    check(saved is None or costs==saved)
    return h.hexdigest(),costs,out


def capture(folder,part,mode,flags):
    pin,series=sources(folder,part,mode)
    settings=meta(part,mode,pin)
    rows=partition(folder,part)
    stem=name(part,mode)+'_trace'
    before=None if flags else read(stem)
    if before is not None:
        check(before['meta']==settings and len(before['runs'])==len(series))
    output=[]
    for i,(r,snaps) in enumerate(zip(rows,series,strict=True)):
        run=[]
        lines=m.line_times(r)
        for k,case in enumerate(CASES):
            events,durations=records(lines,snaps,mode,case,i)
            if before is not None:
                saved=before['runs'][i][k]
                events,_=records(lines,snaps,mode,case,i,m.old.m.unpack(saved[1])[0])
            sig,costs,_=replay(events)
            if before is not None:
                check(saved[0]==sig and len(m.old.m.unpack(saved[1])[1])==len(costs))
            run.append([sig,m.old.m.coded([durations,costs])])
        output.append(run)
    if flags:
        save(stem,dict(meta=settings,runs=output),flags)
    else:
        print(stem,'reproduced',flush=True)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    check(flags in ([],['--write']) and mode in m.old.STREAM)
    for part in PARTS:
        capture(Path(folder),part,mode,flags)
