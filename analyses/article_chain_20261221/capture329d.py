"""Passive archive estimates with explicitly assumed evidence receipt delays."""
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture329c as prior
from capture329c import cap, check, digest, v
from phase_request_open_rejoin import Receipt,Rotation,Rejoin
from phase_request_handler_history import OPEN,UNKNOWN

BASE = '2ed21c03360c681d7b4e12d864c60cccecad3b7ac44bc78537cf4b4b4d2a4aa6'
DEST = HERE/'forecasts329d.json'
LAB = cap.a.LAB
ARMS = [(d,x) for d in (0,5,30) for x in (False,True)]


def pins():
    check(digest(prior.DEST)==BASE)
    return prior.pins() | {f.name:digest(f) for f in (HERE/'PLAN329D.md', Path(__file__),
        LAB/'phase_request_open_rejoin.py',LAB/'tests/test_phase_request_open_rejoin.py')}


def sources(rec):
    receipts,rotations = defaultdict(list),defaultdict(list)
    for x in rec['clients']:
        z = x.get('actual_response_binding')
        if not z:
            continue
        r = Receipt(z['request_id'],z['prior_session_id'],z['server_session_id'],
                    x['status'],cap.p.ns(x['time_s']))
        receipts[r.token].append(r)
    for x in rec['public_session_rotations']:
        rot = Rotation(x['request_id'],x['before_session_id'],x['after_session_id'],
                       x['target_scope_id'],cap.p.ns(x['time_s']))
        rotations[rot.token].append(rot)
    return receipts,rotations


def snapshot(sources,t,at,delay,services):
    def delivered(rows):
        for r in rows.get(t,()):
            instant = r.received+delay*1000000
            if instant<at:
                yield r._replace(received=instant)
    client,server = sources
    return tuple(delivered(client)),tuple(z._replace(service=services.get(z.service,-1))
                                        for z in delivered(server))


def replay(events,locators,factory,gap,uncertain,delay,extended):
    obj = Rejoin(factory,allow_missing_kind=extended)
    masks = bytearray()
    services = {}
    for j,(ev,kind,grant,reply,target) in enumerate(events):
        q = ev[1]
        check(services.setdefault(target,len(services))==q.service)
        receipts=rotations=()
        if obj.opening is not None:
            token = obj.opening[1].token
            receipts,rotations = snapshot(locators,token,ev[0],delay,services)
        value = obj.issue(ev,subtype=kind,replies=receipts,rotations=rotations)
        if obj.rejoined<0:
            check(value==uncertain[j])
        check(1<=value<=63)
        masks.append(value)
        # Suppress the result only after the estimate. No original grant
        # details are available to either recovery policy at this position.
        obj.finish(q.token,authorizations=() if j==gap else grant,ordinary=reply)
    check(obj.fallback.missing==1 and not obj.fallback.stop_all)
    return masks,obj.rejoined


def work(job):
    index,root = job
    rec = next(rec for i,rec in enumerate(cap.a.ARCH.m.source(root)) if i==index)
    _,_,binary,factory = prior.prior.engines()
    frozen = json.loads(prior.DEST.read_bytes())
    check(frozen['binary']==binary and frozen['pins']==prior.pins())
    locators = sources(rec)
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
            grant,reply,drop = next(stream)
            events.append((e,typ if q.kind==4 else None,grant,reply,site))
        check(len(events)==len(routes))
        order,first = prior.targets([row[:4] for row in events])
        for gap in (sorted(first.values()) if m else [j for j,_ in order]):
            key = f'{index}/{m}/{gap}'
            baseline = cap.unpack(frozen['runs'][key][2])[1::2]
            cols,starts = [],[]
            for delay,extended in ARMS:
                masks,at = replay(events,locators,factory,gap,baseline,delay,extended)
                check(len(masks)==len(baseline) and (at<0 or gap<at<=gap+4))
                cols.append(masks)
                starts.append(at)
            raw = bytes(x for row in zip(*cols,strict=True) for x in row)
            out[key] = (cap.pack(raw),starts)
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
    check(origin==pins() and set(results)==set(json.loads(prior.DEST.read_bytes())['runs']))
    return dict(pins=origin,base=BASE,runs=results,arms=ARMS)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
