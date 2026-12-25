"""Freeze passive, conditional answers for both slots, always before attribution."""
from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
import json
import random
import sys
import time

import measure136b as b
from prepare135 import HERE, LAB, read, pack, digest, check, save, partition
from phase_request_lanes import Answer, LaneEstimator, NAMES, local, select, ALL
from phase_request_summary import Prefix

old = b.m.old
m = old.m
UNIT = old.UNIT
FILES = ('PLAN137.md','measure137.py','pins136b.json','pins135.json','score135.py')


def meta(part,mode):
    return dict(part=part,mode=mode,columns=list(NAMES),cases=list(map(list,b.CASES)),
                files={f:digest(HERE/f) for f in FILES},
                model=digest(LAB/'phase_request_lanes.py'))


def inputs(root,part,mode):
    stem=b.name(part,mode)
    _,tape=old.sealed(stem+'_trace','pins136b')
    pin,frames=b.sources(root,part,mode)
    check(tape['meta']==b.meta(part,mode,pin))
    _,history=old.sealed(m.name(part,'clean')+'_trace','pins135')
    check(history['meta']==m.metadata(part,'clean') and
          history['meta']['columns'][-2:]==['context_line','context_phase'])
    rows=partition(root,part)
    rng=random.Random(1350000+100*m.SETS.index(part))
    for i,(r,snaps,entries,line) in enumerate(zip(rows,frames,tape['runs'],history['runs'],strict=True)):
        lines=b.m.line_times(r)
        taps=list(old.tap(r,line,'clean',rng))
        for case,saved in zip(b.CASES,entries,strict=True):
            durations,costs=m.unpack(saved[1])
            events,_=b.records(lines,snaps,mode,case,i,durations)
            sig,_,out=b.replay(events,costs)
            check(sig==saved[0])
            yield r,case,events,out,taps


def project(events, out, times=None, flip=False):
    summaries=iter((at,wire) for at,k,wire in events if k==3)
    model=LaneEstimator()
    ready=0
    elapsed=[]
    projected=[]
    h=sha256()
    for i,(start,at,k,values,ends) in enumerate(out):
        stamp=time.perf_counter_ns()
        if k==3:
            when,wire=next(summaries)
            check(when==at)
            parts=json.loads(wire)
            prefixes=tuple(Prefix(*p) for p in parts) if parts else None
            if prefixes and flip:
                prefixes=prefixes[::-1]
            model.publish(start,prefixes)
        stream=Answer(values[-1],ends[-1])
        pairs=model.forecast(start,stream)
        wire=pack(pairs)
        dt=time.perf_counter_ns()-stamp if times is None else times[i]
        check(model.valid and type(dt) is int and dt>0)
        ready=max(ready,start)+dt
        elapsed.append(dt)
        projected.append((ready,pairs))
        h.update(pack((ready,tuple(p[::-1] for p in pairs))) if flip else pack((ready,pairs)))
    check(next(summaries,None) is None and (times is None or times==elapsed))
    return h.hexdigest(),elapsed,projected


class View:
    def __init__(self,rows):
        self.rows=rows
        self.stamps=[at*UNIT for at,_ in rows]
        check(all(x<y for x,y in zip(self.stamps,self.stamps[1:])))

    def at(self,t,delay=0):
        i=bisect_left(self.stamps,t-delay)-1
        if i<0:
            return ((Answer(6,0),)*2,)*len(NAMES)
        return self.rows[i][1]


def service(taps,view,times=None):
    """The same complete local HTTP sequence as 135, including internal messages."""
    h=sha256()
    elapsed=[]
    results={}
    ready=0
    for j,(i,t,cost,line,_) in enumerate(taps):
        start=time.perf_counter_ns()
        stream=view.at(t)[0][0]
        mask=local(stream,line,t//UNIT)
        wire=pack((mask,stream.expires,line))
        dt=time.perf_counter_ns()-start if times is None else times[j]
        check(type(dt) is int and dt>0)
        ready=max(ready,t)+(cost+dt)*UNIT
        elapsed.append(dt)
        h.update(pack(ready))
        h.update(wire)
        results[i]=(mask,ready,stream.expires*UNIT,line)
    check(times is None or times==elapsed)
    return h.hexdigest(),elapsed,results


def replay(events,out,taps,record=None,swap=True):
    times,lookup=(None,None) if record is None else m.unpack(record[2])
    sig,elapsed,rows=project(events,out,times)
    if swap:
        check(project(events,out,elapsed,True)[0]==sig)
    view=View(rows)
    other,extra,results=service(taps,view,lookup)
    if record is None:
        record=[sig,other,m.coded([elapsed,extra])]
    else:
        check([sig,other]==record[:2])
    return record,view,results


def capture(root,mode,flags):
    path='lanes137_'+mode+'_trace'
    prior=None if flags else read(path)
    doc={}
    for part in ('test','r06'):
        cfg=meta(part,mode)
        if prior is not None:
            check(prior[part]['meta']==cfg)
        arr=[]
        for i,(_,_,events,out,taps) in enumerate(inputs(root,part,mode)):
            record=None if flags else prior[part]['rows'][i]
            arr.append(replay(events,out,taps,record)[0])
        check(len(arr)==len(b.CASES)*(216 if part=='r06' else 36))
        doc[part]=dict(meta=cfg,rows=arr)
        print(part,mode,len(arr),flush=True)
    save(path,doc,flags)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    check(flags in ([],['--write']) and mode in old.STREAM)
    capture(Path(folder),mode,flags)
