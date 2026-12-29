"""Move one missing authorization through four complete traces. No labels."""
from pathlib import Path
import sys
import json
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture329b as b
from capture329b import prior,cap,v,check,digest,Isolated

DEST = HERE/'forecasts329c.json'
REFERENCE = '25edbb8f2f6bab021fc3ca2bb17e04ceb49e99109edd9e2380b9156e2885bbfa'


def pins():
    check(digest(b.DEST)==REFERENCE)
    return b.pins() | {f.name:digest(f) for f in (HERE/'PLAN329C.md',Path(__file__),b.DEST)}


def targets(events):
    # Index a fault by the pre-issue binding. Observe a rotation only afterwards.
    current,order,first = {},[],{}
    for j,(e,s,grant,reply) in enumerate(events):
        q = e[1]
        lane = current.setdefault(q.before,len(current))
        check(lane in (0,1))
        if grant is not None:
            order.append((j,len(current)==2))
            if len(current)==2:
                first.setdefault(lane,j)
            ack = cap.ing.reconcile(q,grant)
            check(ack is not None)
            after = ack[0].after
            if after!=q.before:
                check(after not in current)
                current[after]=current.pop(q.before)
    check(set(first)=={0,1})
    return order,first


def trace(events,factory,ablate,baseline):
    old,new = prior.Split(factory),Isolated(factory)
    row = bytearray()
    for j,(event,kind,grant,reply) in enumerate(events):
        x = old.issue(event,subtype=kind)
        y = new.issue(event,subtype=kind)
        if j<=ablate:
            check(x==y==baseline[j])
        row.extend((x,y))
        if j==ablate:
            check(grant is not None and reply is None)
            grant = ()
        for model in (old,new):
            ok = model.finish(event[1].token,authorizations=grant,ordinary=reply)
            check(ok or model.stop_all or model.failed)
    check(new.missing==1)
    return cap.pack(bytes(row)),int(new.stop_all),int(old.stop_all)


def collect(root):
    version = pins()
    cap.audit.provenance(root)
    _,_,binary,factory = prior.engines()
    frozen = json.loads(b.DEST.read_bytes())
    check(binary==frozen['binary'] and frozen['pins']==b.pins())
    runs = {}
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        types = {e['request_id']:v.h.subtype(e['path']) for e in rec['events'] if cap.p.direct(e)}
        for m,mode in enumerate(cap.MODES):
            stream = cap.stream(rec,i,mode)
            events = []
            for event in stream:
                q = event[1]
                grant,reply,drop = next(stream)
                events.append((event,types.get(q.token) if q.kind==4 else None,grant,reply))
            schedule,first = targets(events)
            if not m:
                expected = schedule,first
            check(expected==(schedule,first))
            base = cap.unpack(frozen['records'][f'{i}/{mode}'])
            check(len(events)==len(base))
            ids = schedule if not m else [(j,True) for j in sorted(first.values())]
            for j,both in ids:
                who = next((k for k in first if first[k]==j),-1)
                runs[f'{i}/{m}/{j}'] = (both,who,*trace(events,factory,j,base))
        print(i,len(runs),flush=True)
    check(version==pins())
    return dict(pins=version,runs=runs,binary=binary,base=REFERENCE)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,collect(Path(sys.argv[1])),len(sys.argv)==3))
