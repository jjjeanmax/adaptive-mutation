"""Passive archive sensitivity. No worker identifiers and no phase labels."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import sys
import zlib
import sysconfig
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build341 as build
import capture340n as n
from capture340n import (d,v,HERE,cap,check,digest,b64encode,b64decode,
                         STEPS,LAGS,Four)
from phase_request_ingress import reconcile

DEST = build.OUT/'forecast341.z'
PRIOR = "cf70c648cc8856618cee1c614f127527c022057a58e83ef8f140f8b5727063f4"
ARMS = ('base','alias','service','continuous')


def pins():
    paths=['PLAN341.md','build341.py','capture341.py','score341.py']
    return n.pins() | {f:digest(HERE/f) for f in paths} | {
        'work_link':digest(v.LAB/'phase_request_work_link.py')}


def setup():
    _,_,_,prior=v.setup()
    folder=build.OUT.resolve(strict=True)
    check(folder.drive.upper()=='G:')
    sys.path.insert(0,str(folder))
    import linked341
    import fork340fused as fused
    mod=folder/('linked341'+sysconfig.get_config_var('EXT_SUFFIX'))
    check(Path(linked341.__file__)==mod)
    check((folder/'linked341.pyx').read_text('utf8')==build.variant())
    tree=json.loads(cap.p.f.MODEL.read_bytes())
    rules=cap.t.format262.table()
    table=json.loads(d.v.h.MODEL.read_bytes())['tables']['kind']
    def make(links):
        return fused.Fused(cap.ing.Ingress(linked341.Incremental(tree,rules,links)),table)
    return make,dict(prior=prior,linked=digest(mod))


class Archive:
    """Three explicitly weaker assumptions than supervised work continuity."""
    def __init__(self):
        self.links=[{} for _ in ARMS]
        self.active={}

    def observe(self,at,q):
        old=self.active.get(q.before)
        if old is None:
            return
        token,start,service,last,ok=old
        same=service==q.service
        ok=ok and same and last<at
        self.active[q.before]=(token,start,service,at,ok)
        if start<at:
            for index,accept in enumerate((False,True,same,ok)):
                if accept:
                    self.links[index][q.token]=(q.before,token,start,at)

    def finish(self,at,q,grant):
        if grant is None:
            return
        if not grant:
            self.active.pop(q.before,None)
            return
        result=reconcile(q,grant)
        check(result is not None)
        if result[1]:
            self.active.pop(q.before,None)
            self.active[result[0].after]=(q.token,at,q.service,at,True)


def replay(events,locators,make,gaps,lag):
    links=Archive()
    tracks=[Four(lambda lane=x:make(lane)) for x in links.links]
    rows=bytearray()
    services={}
    for j,(e,kind,grant,reply,site) in enumerate(events):
        at,q=e[:2]
        check(services.setdefault(site,len(services))==q.service)
        links.observe(at,q)
        missing=tracks[0].missing()
        snap={k:d.snapshot(locators,k,at,lag,services) for k in missing}
        for obj in tracks:
            check(obj.missing()==missing)
            mask=obj.issue(e,subtype=kind,snapshots=snap)
            check(not obj.reason and 1<=mask<=63)
            rows.append(mask)
        if j in gaps:
            check(grant is not None and reply is None)
            grant=()
        links.finish(at,q,grant)
        for obj in tracks:
            obj.finish(q.token,authorizations=grant,ordinary=reply)
    check(all(obj.joined==4 and not obj.reason for obj in tracks))
    return bytes(rows)


def worker(args):
    i,root,step,lag=args
    rec=next(rec for j,rec in enumerate(cap.a.ARCH.m.source(root)) if j==i)
    make,stamp=setup()
    check(digest(n.DEST)==PRIOR and digest(n.prev.DEST)==n.PRIOR)
    prior=json.loads(zlib.decompress(n.DEST.read_bytes()))
    check(prior['pins']==n.pins() and prior['binary']==stamp['prior'])
    gaps=json.loads(zlib.decompress(n.prev.DEST.read_bytes()))['results']
    locators=d.sources(rec)
    routes=[(e['request_id'],e['target'],d.v.h.subtype(e['path']))
            for e in rec['events'] if cap.p.direct(e)]
    results={}
    for m,mode in enumerate(cap.MODES):
        events=n.inputs(rec,i,mode,routes,lag)
        for side in range(2):
            key=f'{i}/{m}/{side}/{step}/{lag}'
            data=replay(events,locators,make,gaps[key]['gaps'],lag)
            check(data[::4]==b64decode(prior['results'][key]['data'])[2::6])
            results[key]=b64encode(data).decode('ascii')
    print(i,step,lag,len(results),flush=True)
    return results,stamp


def capture(root):
    check(root.resolve(strict=True).drive.upper()=='G:' and DEST.resolve().drive.upper()=='G:')
    check(not DEST.exists())
    cap.audit.provenance(root)
    stamp=pins()
    binary=setup()[-1]
    out={}
    tasks=[(i,root,step,lag) for step in STEPS for lag in LAGS for i in cap.FULL]
    with ProcessPoolExecutor(max_workers=8) as pool:
        for data,version in pool.map(worker,tasks):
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
