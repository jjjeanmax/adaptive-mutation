"""Assessed only on previously used passive inputs. No phase references."""
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import sys
import json
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture340r as c
from capture340r import cap, check, d, v, HERE, b64encode, b64decode, STEPS, LAGS
from adjacent340 import Adjacent, Four

DEST = v.OUT/'forecast340s.z'
ARMS = ('repeat','adjacent','four','ideal_wait')
PRIOR = "72e6d295a654f324dde1019f254401afef186d1785bb77b08c57753cbf2f2a0e"


def pins():
    paths = ['PLAN340S.md','adjacent340.py','check340s.py','capture340s.py','score340s.py']
    return c.pins() | {f:sha256((HERE/f).read_bytes()).hexdigest() for f in paths}


def replay(events,locators,factory,old,lag):
    trial,complete = Adjacent(factory),Four(factory)
    reference = b64decode(old['data'],validate=True)
    gaps = old['gaps']
    check(len(reference)==4*len(events) and len(gaps)==4)
    joined, waited, stopped = [], [], []
    services = {}
    out = bytearray()
    for j,(e,kind,grant,reply,site) in enumerate(events):
        q = e[1]
        check(services.setdefault(site,len(services))==q.service)
        prev = trial.joined
        values = []
        for obj in (trial,complete):
            views = {k:d.snapshot(locators,k,e[0],lag,services) for k in obj.missing()}
            values.append(obj.issue(e,subtype=kind,snapshots=views))
        x,y = values
        if prev!=trial.joined:
            joined.append([j,trial.joined])
        if trial.wait:
            waited.append(j)
        if trial.reason and not stopped:
            stopped.append(j)
        a,b = reference[4*j],reference[4*j+3]
        if not trial.wait:
            check(a==x)
        if not trial.reason:
            check(x==y)
        check(x&b==b and y&b==b and a&x==x and x&y==y)
        out.extend((a,x,y,b if trial.wait else a))
        if j in gaps:
            check(grant is not None and reply is None)
            grant = ()
        for model in (trial,complete):
            model.finish(q.token,authorizations=grant,ordinary=reply)
    check(old['held']==waited and old['joined']==joined and old['stop']==stopped)
    check(old['reason']==trial.reason and old['peak']==trial.peak and complete.lost==4)
    return dict(gaps=gaps,joined=joined,peak=complete.peak,held=waited,stop=stopped,
                reason=complete.reason,restored=complete.joined,losses_seen=complete.lost,
                branches=complete.ambiguous,data=b64encode(out).decode('ascii'))


def worker(args):
    i,root = args
    rec = next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    wire,_,factory,stamp = v.setup()
    prior = c.DEST.read_bytes()
    check(sha256(prior).hexdigest()==PRIOR)
    frozen = json.loads(zlib.decompress(prior))
    check(frozen['pins']==c.pins() and frozen['binary']==stamp)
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
        for side in range(2):
            for step in STEPS:
                for lag in LAGS:
                    key = f'{i}/{m}/{side}/{step}/{lag}'
                    results[key] = replay(events,locators,factory,frozen['results'][key],lag)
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


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


if __name__=="__main__":
    check(sys.argv[2:]==['--collect-once'])
    capture(Path(sys.argv[1]))
