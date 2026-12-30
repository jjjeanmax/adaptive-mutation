"""Passive replay, no phase truth. Output only to G: and only once."""
from base64 import b64encode,b64decode
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live340 as old
from live340 import cap, check, digest, d, v, ForkUnion
from repeat340 import Repeat, Isolated, ALL

DEST = v.OUT/'forecast340r.z'
ARMS = ('repeat','isolated','fork','intact')
STEPS, LAGS = (1,3),(30,150)


def pins():
    paths = ['PLAN340R.md','repeat340.py','check340r.py','capture340r.py','score340r.py']
    return old.pins() | {f:digest(HERE/f) for f in paths}


def replay(events,locators,factory,gaps,lag,reference):
    obj = Repeat(factory)
    original, control = ForkUnion(factory), Isolated(factory)
    services, buf = {}, bytearray()
    joined, waited, stopped = [], [], []
    for j,(e,kind,grant,reply,site) in enumerate(events):
        q = e[1]
        check(services.setdefault(site,len(services))==q.service)
        def snapshot(token):
            return d.snapshot(locators,token,e[0],lag,services)
        views = {k:snapshot(k) for k in obj.missing()}
        previous = obj.joined
        x = obj.issue(e,subtype=kind,snapshots=views)
        if obj.joined!=previous:
            joined.append([j,obj.joined])
        if obj.wait:
            waited.append(j)
        if obj.reason and not stopped:
            stopped.append(j)
        if obj.reason or obj.wait:
            check(x==ALL)
        check(x & reference[j]==reference[j])
        y = control.issue(e,subtype=kind) if not control.stop_all else ALL
        a,b = (snapshot(original.opening[1].token) if
               original.opening is not None and not original.invalid else ((),()))
        z = original.issue(e,subtype=kind,replies=a,rotations=b)
        if j<=gaps[0]:
            check(x==y==z==reference[j])
        if j>gaps[1]:
            check(z==ALL)
        check(1<=x<=ALL and 1<=y<=ALL and 1<=z<=ALL)
        buf.extend((x,y,z,reference[j]))
        if j in gaps:
            check(grant is not None and reply is None)
            grant = ()
        for model in (obj,control,original):
            model.finish(q.token,authorizations=grant,ordinary=reply)
    check(obj.joined<=obj.lost<=4 and (obj.reason or obj.lost==4))
    return dict(gaps=gaps,joined=joined,peak=obj.peak,held=waited,stop=stopped,
                reason=obj.reason,restored=obj.joined,losses_seen=obj.lost,
                branches=obj.ambiguous, data=b64encode(buf).decode('ascii'))


def worker(args):
    i,root = args
    rec = next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    wire,_,factory,stamp = v.setup()
    b = d.prior.b
    intact = json.loads(b.DEST.read_bytes())
    check(digest(b.DEST)==d.prior.REFERENCE and intact['pins']==b.pins())
    locators = d.sources(rec)
    routes = [(e['request_id'],e['target'],d.v.h.subtype(e['path']))
              for e in rec['events'] if cap.p.direct(e)]
    results = {}
    for m,mode in enumerate(cap.MODES):
        stream = cap.stream(rec,i,mode)
        events = []
        for e in stream:
            q = e[1]
            token,site,typ = routes[len(events)]
            check(q.token==token)
            grant,reply,_ = next(stream)
            events.append((e,typ if q.kind==4 else None,grant,reply,site))
        check(len(events)==len(routes))
        order,first = d.prior.targets([row[:4] for row in events])
        places = [j for j,known in order if known]
        base = cap.unpack(intact['records'][f'{i}/{mode}'])
        check(len(base)==len(events))
        for side in range(2):
            idx = places.index(first[side])
            for step in STEPS:
                gaps = [places[idx+k*step] for k in range(4)]
                for lag in LAGS:
                    key = f'{i}/{m}/{side}/{step}/{lag}'
                    results[key] = replay(events,locators,factory,gaps,lag,base)
    check(len(results)==392)
    print(i,len(results),flush=True)
    return results,stamp


def capture(root):
    check(root.resolve(strict=True).drive.upper()=='G:' and DEST.resolve().drive.upper()=='G:')
    check(not DEST.exists())
    cap.audit.provenance(root)
    stamp = pins()
    binary = v.setup()[-1]
    out = {}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for data,version in pool.map(worker,[(i,root) for i in cap.FULL]):
            check(version==binary)
            out.update(data)
    check(len(out)==1568 and pins()==stamp)
    payload = dict(pins=stamp,binary=binary,results=out)
    with DEST.open('xb') as f:
        f.write(zlib.compress(json.dumps(payload,sort_keys=True,separators=(',',':')).encode(),9))
    print(digest(DEST),DEST.stat().st_size)


if __name__=="__main__":
    check(sys.argv[2:]==['--collect-once'])
    capture(Path(sys.argv[1]))
