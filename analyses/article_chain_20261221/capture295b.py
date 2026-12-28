"""Streaming replay and a newly repeated two-task negative control."""
from collections import Counter
from itertools import product
from pathlib import Path
import json
import sys
import capture294c as prev
from capture294c import a, check, verify_or_write, HERE, cap
import capture295 as original
import phase_request_cycles as g

OUT = HERE/'forecasts295b.json'
PIN = 'be77584bf03bae68be7e4c31a2c0b097c112be582ebea3f2002d256c9ae336cf'


def pins():
    paths = (Path(__file__),Path(g.__file__),HERE/'PLAN295B.md',original.OUT)
    return original.pins() | {p.name:a.c.digest(p) for p in paths}


def project(stream,rows,only=None,stats=None):
    observer = g.Cycles()
    source = iter(rows)
    for at,q,receipts,notice,change,batch in stream:
        take = only is None or (q.kind==cap.CATALOG if only=='catalog' else q.kind!=cap.OPEN)
        old = next(source) if take else (63,)*6
        v = observer.issue(old[0],at,q,receipts,changed=notice is not None)
        if take:
            check(v[:2]==(old[0],old[2]))
            if stats is not None:
                stats.update(n=1,unsafe=int(observer.unsafe),affected=int(observer.unsafe and not v[1]&1 and q.kind==cap.CATALOG))
            yield v
        result,bit,size,verified = next(stream)
        observer.close(result,bit,verified)
        check(not observer.disabled)
    check(next(source,None) is None)


def repeated(first,counts,step,offset,prefix,loss,stagger=False):
    order = (first,1-first)
    keys = ['a','b']
    receipts = ()
    dt = step*1_000_000
    count = 1 if stagger else 2
    for i,lane in enumerate(order[:count]*2,1):
        method = 'POST' if i<=count else 'GET'
        tick = i*dt
        token = 'early'+str(i)
        call = cap.Call(token,keys[lane],method,0,cap.OPEN if i<=count else cap.CATALOG)
        yield tick,call,receipts
        if i<=count:
            keys[lane] = 'first'+str(lane)
        yield cap.Result(token,keys[lane],200,False),True if i<=count else None
        receipts = () if loss else (cap.Seen(token,keys[lane],tick+1),)
    mapping = {'a':keys[0],'b':keys[1]}
    stream = prev.ordinary(first,counts,step,offset,prefix,loss)
    for at,q,batch in stream:
        if batch:
            receipts = tuple(cap.Seen(r.token,mapping.get(r.after,r.after),r.stamp+2*count*dt)
                             for r in batch)
        yield at+2*count*dt,q._replace(before=mapping.get(q.before,q.before)),receipts
        r,bit = next(stream)
        yield r._replace(after=mapping.get(r.after,r.after)),bit


def run_pair(stream,setup):
    obs = cap.base.ScopedExchange(*setup)
    checker = g.Cycles()
    baseline = prev.g.ConsistentWindow()
    proofs = {}
    for at,call,receipts in stream:
        base = obs.chain(at,call,receipts,proof=proofs.get(call.before)).grouped
        values = checker.issue(base,at,call,receipts)
        check(values[1]==baseline.issue(base,at,call,receipts)[2])
        yield values
        result,bit = next(stream)
        ticket = obs.close(result,bit,access_source=bit is not None)
        checker.close(result,bit,bit is not None)
        baseline.close(result,bit,bit is not None)
        if call.before!=result.after:
            proofs.pop(call.before,None)
            proofs[result.after] = ticket
        check(not obs.broken and not checker.disabled and not checker.unsafe)


def additional(setup,step,offset,prefix,loss,repeat):
    for left,right,first in product((0,3,12),(0,3,12),(0,1)):
        args = (first,(left,right),step,offset,prefix,loss)
        stream = repeated(*args,stagger=repeat==2) if repeat else prev.ordinary(*args)
        rows = list(run_pair(stream,setup))
        check(len(rows)==left+right+66+2*(prefix!='none')+(0,4,2)[repeat])
        yield from rows[-64:]


def capture(root):
    stamp = pins()
    check(stamp[prev.OUT.name]==PIN)
    source = json.loads(prev.OUT.read_bytes())
    check(source['pins']==prev.pins())
    out = dict(pins=stamp,arms=g.MODES,normal={},parallel={},archive={},additional={},repeat={},stagger={},safety={})
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            rows = cap.unpack(source['archive'].pop(key))
            stats = Counter()
            out['archive'][key] = cap.pack(project(cap.remote(rec,i,mode),rows,stats=stats))
            out['safety'][key] = stats
    check(not source['archive'])
    for key,packet in source['normal'].items():
        cause,step = key.split('/')
        rows = iter(cap.unpack(packet))
        def normal():
            for job in json.loads(cap.ROUTINE.read_bytes())['runs']:
                n = sum(row[2]!=cap.OPEN for row in job['events'])
                yield from project(cap.base.routine(job,cause,int(step)),
                                   [next(rows) for _ in range(n)],'normal')
        out['normal'][key] = cap.pack(normal())
        check(next(rows,None) is None)
    for key,packet in source['parallel'].items():
        step,extra,verified = map(int,key.split('/'))
        rows = iter(cap.unpack(packet))
        def parallel():
            for left,right,first in product(cap.RETRIES,cap.RETRIES,(0,1)):
                stream = cap.schedule((left,right),first,step,bool(extra),bool(verified))
                yield from project(stream,[next(rows) for _ in range(128)],'catalog')
        out['parallel'][key] = cap.pack(parallel())
        check(next(rows,None) is None)
    setup = cap.base.f.model()
    for step,offset,prefix,loss in product((4,40),(0,1),('none','denied','lost'),(0,1)):
        key = f'{step}/{offset}/{prefix}/{loss}'
        rows = list(additional(setup,step,offset,prefix,loss,False))
        check(all((r[0],r[2])==v[:2] for r,v in zip(cap.unpack(source['additional'][key]),rows,strict=True)))
        out['additional'][key] = cap.pack(rows)
        out['repeat'][key] = cap.pack(additional(setup,step,offset,prefix,loss,True))
        out['stagger'][key] = cap.pack(additional(setup,step,offset,prefix,loss,2))
    check(stamp[original.OUT.name]=='6589d3ea9360036f82d7cfb7209ab7eff378a05eb89652056d8cf315c7f06408')
    before = json.loads(original.OUT.read_bytes())
    for k in ('normal','parallel','additional','repeat','archive'):
        check(before[k].keys()==out[k].keys())
        for key,p in before[k].items():
            check(all((r[0],r[1],r[5])==s[:3] for r,s in
                      zip(cap.unpack(p),cap.unpack(out[k][key]),strict=True)))
    return out


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,capture(Path(sys.argv[1])),bool(sys.argv[2:])))
