"""Check the full history and test new ordinary prefixes and incompatible orders."""
from itertools import product
from pathlib import Path
import sys
import json
import capture294b as b
from capture294b import a, check, verify_or_write, HERE, cap
import phase_request_recovery_consistency as g

OUT = HERE/'forecasts294c.json'
FIRST = '15f6830b46d62f30860a733f7e0d85ca3552560791512a4d3ddcea12ac303250'


def pins():
    paths = (Path(__file__),Path(g.__file__),HERE/'PLAN294C.md',b.OUT)
    return b.pins() | {p.name:a.c.digest(p) for p in paths}


def project(stream,rows,only=None):
    observer = g.ConsistentWindow()
    source = iter(rows)
    for at,q,receipts,notice,change,batch in stream:
        take = only is None or (q.kind==cap.CATALOG if only=='catalog' else q.kind!=cap.OPEN)
        old = next(source) if take else (63,)*5
        v = observer.issue(old[0],at,q,receipts,changed=notice is not None)
        if take:
            check(v[:2]==(old[0],old[2]))
            yield v
        result,bit,size,verified = next(stream)
        observer.close(result,bit,verified)
        check(not observer.disabled)
    check(next(source,None) is None)


def ordinary(first,counts,step,offset,prefix,loss):
    # Earlier reads are ordinary attempts made before a session is ready.
    keys = ['a','b']
    receipts = ()
    calls = []
    order = (first,1-first)
    if prefix!='none':
        calls.extend((lane,-1) for lane in order)
    if offset:
        for lane in order:
            calls.extend((lane,int(j==counts[lane])) for j in range(counts[lane]+1))
    else:
        for j in range(-max(counts),1):
            calls.extend((lane,int(j==0)) for lane in order if j>=-counts[lane])
    calls.extend((lane,2) for _ in range(32) for lane in order)
    for i,(lane,kind) in enumerate(calls,1):
        tick = i*step*1_000_000
        token = 'op'+str(i)
        opening = kind in (0,1)
        call = cap.Call(token,keys[lane],'POST' if opening else 'GET',0,
                        cap.OPEN if opening else cap.CATALOG)
        yield tick,call,receipts
        if kind==1:
            keys[lane] = 'v'+str(i)
        status = 200 if kind>0 else None if kind<0 and prefix=='lost' else 401
        yield cap.Result(token,keys[lane],status,False),bool(kind) if opening else None
        receipts = () if loss else (cap.Seen(token,keys[lane],tick+1),)


def fresh(stream,setup):
    obs = cap.base.ScopedExchange(*setup)
    checker = g.ConsistentWindow()
    proofs = {}
    for at,call,receipts in stream:
        base = obs.chain(at,call,receipts,proof=proofs.get(call.before)).grouped
        values = checker.issue(base,at,call,receipts)
        yield values
        result,bit = next(stream)
        ticket = obs.close(result,bit,access_source=bit is not None)
        checker.close(result,bit,bit is not None)
        if call.before!=result.after:
            proofs.pop(call.before,None)
            proofs[result.after] = ticket
        check(not obs.broken and not checker.disabled)


def additional(setup,step,offset,prefix,loss):
    for left,right,first in product((0,3,12),(0,3,12),(0,1)):
        stream = ordinary(first,(left,right),step,offset,prefix,loss)
        rows = list(fresh(stream,setup))
        check(len(rows)==left+right+66+2*(prefix!='none'))
        yield from rows[-64:]


def capture(root):
    stamp = pins()
    check(stamp[b.OUT.name]==FIRST)
    source = json.loads(b.OUT.read_bytes())
    check(source['pins']==b.pins())
    out = dict(pins=stamp,arms=g.MODES,normal={},parallel={},archive={},additional={})
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            rows = b.unpack(source['archive'].pop(key))
            out['archive'][key] = cap.pack(project(cap.remote(rec,i,mode),rows))
    check(not source['archive'])
    for key,packet in source['normal'].items():
        cause,step = key.split('/')
        rows = b.unpack(packet)
        def normal():
            for job in json.loads(cap.ROUTINE.read_bytes())['runs']:
                n = sum(row[2]!=cap.OPEN for row in job['events'])
                yield from project(cap.base.routine(job,cause,int(step)),
                                   [next(rows) for _ in range(n)],'normal')
        out['normal'][key] = cap.pack(normal())
        check(next(rows,None) is None)
    for key,packet in source['parallel'].items():
        step,extra,verified = map(int,key.split('/'))
        rows = b.unpack(packet)
        def parallel():
            for left,right,first in product(cap.RETRIES,cap.RETRIES,(0,1)):
                stream = cap.schedule((left,right),first,step,bool(extra),bool(verified))
                yield from project(stream,[next(rows) for _ in range(128)],'catalog')
        out['parallel'][key] = cap.pack(parallel())
        check(next(rows,None) is None)
    setup = cap.base.f.model()
    for step,offset,prefix,loss in product((4,40),(0,1),('none','denied','lost'),(0,1)):
        key = f'{step}/{offset}/{prefix}/{loss}'
        out['additional'][key] = cap.pack(additional(setup,step,offset,prefix,loss))
    return out


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,capture(Path(sys.argv[1])),bool(sys.argv[2:])))
