"""Replay the frozen pair under monotone local changes to the common clock."""
from bisect import bisect_right
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
from statistics import median
import json
import os
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture333 as p
from capture333 import cap, check, digest

PIN = '8b78cea3a01b80e7ae2eda7556ac16560fd5221bdb0f6bcdd6b6d71d0c5302b2'
IDX = (16, 37, 45)


def profiles(directory):
    data = (directory/'intervals.json').read_bytes()
    check(sha256(data).hexdigest()==PIN)
    values = json.loads(data)
    valid = {i:x for i,x in enumerate(values) if x}
    check(len(values)==47 and len(valid)==45 and sum(map(len,values))==1324)
    check(all(type(g) is int and g>0 for x in values for g in x))
    check(tuple(sorted(valid,key=lambda i:len(valid[i]))[::22])==IDX)
    return valid


def pins(directory):
    old = directory.parent/'series333'/'forecasts333.json'
    seal = json.loads((HERE/'seal333.json').read_bytes())
    check(digest(old)==seal['forecasts'] and p.pins()==seal['code'])
    return {f.name:digest(f) for f in (HERE/'PLAN334.md',Path(__file__),HERE/'seal333.json',
            HERE/'score334.py',directory/'intervals.json',p.d.LAB/'phase_request_independent.py')}


class Clock:
    def __init__(self, ticks, start, profile):
        check(0<=start and start+len(profile)<len(ticks) and min(profile)>0)
        self.x = ticks[start:start+len(profile)+1]
        self.y = [self.x[0]+10]
        self.denom = int(2*median(profile))
        self.nums = [2*v for v in profile]
        for j,delta in enumerate(b-a for a,b in zip(self.x,self.x[1:])):
            dt = self.scale(j,delta)
            check(dt>0)
            self.y.append(self.y[-1]+dt)
        self.times = {}

    def scale(self,j,offset):
        return (2*offset*self.nums[j]+self.denom)//(2*self.denom)

    def __call__(self,t):
        if t not in self.times:
            j = bisect_right(self.x,t)-1
            if j<0:
                value = t+10
            elif j==len(self.nums):
                value = self.y[-1]+t-self.x[-1]
            else:
                value = self.y[j]+self.scale(j,t-self.x[j])
            self.times[t] = value
        return self.times[t]

    def audit(self):
        actual = [self(t) for t in sorted(self.times)]
        check(all(a<b for a,b in zip(actual,actual[1:])))
        check([self(x) for x in self.x]==self.y)


def scaled(event,conv):
    t,q,seen,notice,change,batch = event
    if notice is not None:
        notice = tuple(map(conv,notice))
    if change is not None:
        change = change._replace(ended=conv(change.ended),received=conv(change.received))
    return (conv(t),q,tuple(r._replace(stamp=conv(r.stamp)) for r in seen),notice,change,
            tuple(r._replace(returned=conv(r.returned),received=conv(r.received)) for r in batch))


def intact(events,fac):
    obj = p.Split(fac)
    out = bytearray()
    for event,sub,grant,reply,_ in events:
        out.append(obj.issue(event,subtype=sub))
        ok = obj.finish(event[1].token,authorizations=grant,ordinary=reply)
        check(ok or obj.stop_all or obj.failed)
    return cap.pack(bytes(out))


def work(job):
    i,root,directory = job
    rec = next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    _,_,binary,core = p.d.prior.prior.engines()
    facs = (core,lambda:p.Paced(core()))
    intervals = profiles(directory)
    source = p.d.sources(rec)
    row = {}
    for m,mode in enumerate(cap.MODES if i in cap.FULL else ('clean',)):
        base = list(p.streams(rec,i,mode))
        stamps = [r[0][0] for r in base]
        if not m:
            clean = stamps
            ticks = sorted(set(stamps))
        check(clean==stamps==sorted(stamps))
        if i in cap.FULL:
            _,first = p.d.prior.targets([r[:4] for r in base])
            check(len(first)==2)
        jobs = [] if m else [(j,None,(len(ticks)-1-len(x))*k//44)
                              for k,(j,x) in enumerate(intervals.items())]
        if i in cap.FULL:
            jobs.extend((j,gap,min(bisect_right(ticks,stamps[gap])-1,len(ticks)-1-len(intervals[j])))
                        for gap in sorted(first.values()) for j in IDX)
        for j,gap,start in jobs:
            clock = Clock(ticks,start,intervals[j])
            lo,hi = (bisect_right(stamps,t) for t in (clock.x[0],clock.x[-1]))
            events = [(scaled(e,clock),*rest) for e,*rest in base]
            if gap is None:
                key = str(j)
                answers = [intact(events,f) for f in facs]
                info = []
            else:
                key = f'{j}/{m}/{gap}'
                loc = tuple({k:[r._replace(received=clock(r.received)) for r in rows]
                             for k,rows in table.items()} for table in source)
                check(lo>gap or start==len(ticks)-1-len(intervals[j]))
                replay = [p.run.replay(events,loc,f,gap,30) for f in facs]
                check(replay[0][1:]==replay[1][1:])
                answers = [cap.pack(cap.unpack(r[0])[::4]) for r in replay]
                info = replay[0][1:]
            clock.audit()
            check(key not in row)
            row[key] = [lo,hi,answers,info]
    check(len(row)==45+(294 if i in cap.FULL else 0))
    return i,row,binary


def capture(root,directory):
    out = directory/'forecasts334.json'
    seal = directory/'seal334.json'
    check(root.resolve(strict=True).drive.upper()=='G:' and directory.drive.upper()=='G:')
    check(not out.exists() and not seal.exists())
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory))
    cap.audit.provenance(root)
    origin = pins(directory)
    binary = json.loads((HERE/'seal333.json').read_bytes())['binary']
    results = {}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for i,row,code in pool.map(work,[(i,root,directory) for i in range(12)]):
            check(binary==code)
            results[i] = row
            print('record',i,len(row),flush=True)
    check(pins(directory)==origin and len(results)==12)
    payload = json.dumps(results,sort_keys=True,separators=(',',':')).encode('ascii')
    with out.open('xb') as f:
        f.write(payload)
    with seal.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(code=origin,forecasts=digest(out),binary=binary),f,indent=2,sort_keys=True)
        f.write('\n')
    print(digest(out))


if __name__=='__main__':
    capture(Path(sys.argv[1]),Path(sys.argv[2]).resolve(strict=True))
