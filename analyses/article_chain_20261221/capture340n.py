"""Paired passive projections with two delivery schedules, no phase truth."""
from concurrent.futures import ProcessPoolExecutor
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture340s as prev
from capture340s import cap, check, d, v, HERE, b64encode,b64decode, STEPS,LAGS,digest
from negative340 import Negative, Four, Seen
from repeat340 import Isolated

PRIOR = "25410f97e9dbdc3bbbce5d0a8c5a6e46f67f9354c1fef23fa003c18679664b05"
DEST = v.OUT/'forecast340n.z'
ARMS = ('s','early','delay_base','delay_new','intact','delay_intact')


def pins():
    paths = ['PLAN340N.md','negative340.py','check340n.py','capture340n.py','score340n.py']
    return prev.pins() | {f:digest(HERE/f) for f in paths}


def inputs(rec,i,mode,routes,lag):
    stream = cap.stream(rec,i,mode)
    notes = cap.t.notes(rec['clients'],lag,'both')
    note = next(notes,None)
    out = []
    for e in stream:
        q=e[1]
        token,site,typ=routes[len(out)]
        check(token==q.token)
        grant,reply,_=next(stream)
        seen,batch=[],[]
        while note is not None and note.received<e[0]:
            seen.append(Seen(note.token,note.after,note.received))
            batch.append(note)
            note=next(notes,None)
        changed = e[:2]+(tuple(seen),)+e[3:5]+(tuple(batch),)
        check(lag or changed==e)
        out.append((changed,typ if q.kind==4 else None,grant,reply,site))
    check(len(out)==len(routes))
    return out


def replay(events,locators,factory,gaps,lag,early):
    baseline, new, intact = Four(factory),Negative(factory),Isolated(factory)
    rows = bytearray()
    services = {}
    meta=Counter()
    for j,(e,kind,grant,reply,site) in enumerate(events):
        q=e[1]
        check(services.setdefault(site,len(services))==q.service)
        check(new.missing()==baseline.missing())
        snap={k:d.snapshot(locators,k,e[0],lag,services) for k in baseline.missing()}
        a=baseline.issue(e,subtype=kind,snapshots=snap)
        b=new.issue(e,subtype=kind,snapshots=snap)
        x=intact.issue(e,subtype=kind)
        check(not baseline.reason and not new.reason and not intact.stop_all)
        check(all(1<=n<=63 for n in (a,b,x)))
        meta.update(original_lost=int(a&x!=x),projected_lost=int(b&x!=x),
            changed=int(a!=b),not_subset=int(a&b!=b))
        rows.extend((a,b,x))
        check(intact.finish(q.token,authorizations=grant,ordinary=reply))
        if j in gaps:
            check(grant is not None and reply is None)
            grant=()
        for obj in (baseline,new):
            obj.finish(q.token,authorizations=grant,ordinary=reply)
    check(baseline.joined==new.joined==4 and not new.reason and not baseline.reason)
    meta.update(consulted=new.consulted,refined=new.improved)
    return bytes(rows),meta


def worker(args):
    i,root = args
    rec=next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    wire,_,factory,stamp=v.setup()
    check(digest(prev.DEST)==PRIOR)
    frozen=json.loads(zlib.decompress(prev.DEST.read_bytes()))
    check(frozen['pins']==prev.pins() and frozen['binary']==stamp)
    locators=d.sources(rec)
    routes=[(e['request_id'],e['target'],d.v.h.subtype(e['path']))
            for e in rec['events'] if cap.p.direct(e)]
    results={}
    for m,mode in enumerate(cap.MODES):
        clean=inputs(rec,i,mode,routes,0)
        for lag in LAGS:
            late=inputs(rec,i,mode,routes,lag)
            for step in STEPS:
                for side in range(2):
                    key=f'{i}/{m}/{side}/{step}/{lag}'
                    old=frozen['results'][key]
                    a,aa=replay(clean,locators,factory,old['gaps'],lag,True)
                    b,bb=replay(late,locators,factory,old['gaps'],lag,False)
                    check(a[::3]==b64decode(old['data'])[2::4])
                    columns=(a[::3],a[1::3],b[::3],b[1::3],a[2::3],b[2::3])
                    results[key]=dict(early=aa,late=bb,data=b64encode(
                        bytes(x for row in zip(*columns,strict=True) for x in row)).decode('ascii'))
    print(i,len(results),flush=True)
    return results,stamp


def capture(root):
    check(root.resolve(strict=True).drive.upper()=='G:' and DEST.resolve().drive.upper()=='G:')
    check(not DEST.exists())
    cap.audit.provenance(root)
    stamp=pins()
    binary=v.setup()[-1]
    out={}
    with ProcessPoolExecutor(max_workers=4) as pool:
        for data,version in pool.map(worker,[(i,root) for i in cap.FULL]):
            check(version==binary)
            out.update(data)
    check(len(out)==1568 and pins()==stamp)
    payload=dict(pins=stamp,binary=binary,results=out)
    with DEST.open('xb') as f:
        f.write(zlib.compress(json.dumps(payload,sort_keys=True,separators=(',',':')).encode(),9))
    print(digest(DEST),DEST.stat().st_size)


if __name__=="__main__":
    check(sys.argv[2:]==['--collect-once'])
    capture(Path(sys.argv[1]))
