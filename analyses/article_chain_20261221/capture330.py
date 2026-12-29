"""One erasure per passive replay. No phase references are accessed."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture329d as d
from capture329d import cap, check, digest, v
from phase_request_denial_union import DenialUnion

PRIOR = 'f96b4d256ffb87d31f7b71c0367cd737bd95d4e402bf61be4d0c0fc4fc622e70'
DEST = HERE/'forecasts330.json'
LAGS = (0,5,30)


def pins():
    check(digest(d.DEST)==PRIOR)
    return d.pins() | {f.name:digest(f) for f in (HERE/'PLAN330.md',Path(__file__),
        d.LAB/'phase_request_denial_union.py', d.LAB/'tests/test_phase_request_denial_union.py')}


def replay(events, locators, factory, gap, delay):
    obj = DenialUnion(factory)
    row = bytearray()
    services = {}
    for j,(ev,kind,grant,reply,target) in enumerate(events):
        q = ev[1]
        check(services.setdefault(target,len(services))==q.service)
        receipts=rotations=()
        if obj.opening is not None:
            token = obj.opening[1].token
            receipts,rotations = d.snapshot(locators,token,ev[0],delay,services)
        value = obj.issue(ev,subtype=kind,replies=receipts,rotations=rotations)
        check(1<=value<=63)
        if obj.branched>=0:
            check(obj.shadow is not None)
            a,b,c = obj.shadow.answers
            check(a|b|c==value)
        else:
            a=b=c=value
        row.extend((value,a,b,c))
        if j==gap:
            obj.finish(q.token,authorizations=())
        else:
            obj.finish(q.token,authorizations=grant,ordinary=reply)
    check(obj.fallback.missing==1 and not obj.fallback.stop_all)
    return cap.pack(bytes(row)),obj.rejoined,obj.branched


def work(job):
    index,root = job
    rec = next(rec for i,rec in enumerate(cap.a.ARCH.m.source(root)) if i==index)
    _,_,binary,factory = d.prior.prior.engines()
    frozen = json.loads(d.prior.DEST.read_bytes())
    check(frozen['binary']==binary and frozen['pins']==d.prior.pins())
    locators = d.sources(rec)
    routes = [(e['request_id'],e['target'],v.h.subtype(e['path']))
              for e in rec['events'] if cap.p.direct(e)]
    out = {}
    for m,mode in enumerate(cap.MODES):
        stream = cap.stream(rec,index,mode)
        events = []
        for e in stream:
            q = e[1]
            token,site,typ = routes[len(events)]
            check(q.token==token)
            grant,reply,_ = next(stream)
            events.append((e,typ if q.kind==4 else None,grant,reply,site))
        check(len(events)==len(routes))
        order,first = d.prior.targets([row[:4] for row in events])
        for gap in (sorted(first.values()) if m else [j for j,_ in order]):
            key = f'{index}/{m}/{gap}'
            out[key] = [replay(events,locators,factory,gap,lag) for lag in LAGS]
    print(index,len(out),flush=True)
    return out


def capture(root):
    origin = pins()
    cap.audit.provenance(root)
    results = {}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for part in pool.map(work,[(i,root) for i in cap.FULL]):
            check(not set(part)&set(results))
            results.update(part)
    check(origin==pins() and set(results)==set(json.loads(d.DEST.read_bytes())['runs']))
    return dict(pins=origin,base=PRIOR,runs=results,lags=LAGS)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
