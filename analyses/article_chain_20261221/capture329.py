"""Seal phase estimates before joining the two boundary annotations."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import equivalence327 as old
from equivalence327 import cap,check,v,digest,LAB
from phase_request_independent import Split,Worker

DEST = HERE/'forecasts329.json'


def engines():
    saved,wire,binary,_,factory = old.setup()
    report = json.loads(old.DEST.read_bytes())
    check(report['binary']==binary and report['pins']==old.pins())
    return saved,wire,binary,factory


def pins():
    paths = (HERE/'PLAN329.md',Path(__file__),LAB/'phase_request_task_start.py',
             LAB/'phase_request_independent.py', LAB/'tests/test_phase_request_independent.py')
    return old.pins() | {p.name:digest(p) for p in paths}


def simulate(order,kinds,step,mode,reverse,factory):
    types = v.a.ctrl.historical_subtypes(mode,kinds,order)
    stream = v.h.b.observations(mode,order,kinds,step,reverse=reverse)
    obs = Split(factory)
    row = []
    for ev in stream:
        q = ev[1]
        row.append(obs.issue(ev,subtype=types.get(q.token)))
        result,bit,size,auth = next(stream)
        if auth:
            check(obs.finish(q.token,authorizations=(cap.ing.Grant(
                q.token,q.before,q.service,result.after,bit),)))
        else:
            check(obs.finish(q.token,ordinary=(result,bit,size)))
        check(not obs.stop_all and not obs.failed)
    check(len(row)==9 and len(obs.active)==2)
    return row


def capture(root):
    origin = pins()
    cap.audit.provenance(root)
    saved,_,binary,factory = engines()
    controls = {}
    for mode in ('opened','missing'):
        rows = []
        for example in v.h.b.cases():
            result = simulate(*example,mode,False,factory)
            check(result==simulate(*example,mode,True,factory))
            rows.append(result)
        check(len(rows)==450)
        controls[mode] = rows
    records, checks = {}, {}
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        types = {e['request_id']:v.h.subtype(e['path']) for e in rec['events'] if cap.p.direct(e)}
        for mode in cap.MODES:
            obs = Split(factory)
            masks = bytearray()
            stream = cap.stream(rec,i,mode)
            failed = stopped = 0
            key = f'{i}/{mode}'
            for event in stream:
                q = event[1]
                before = obs.stop_all
                failed += int(q.before in obs.active and obs.active[q.before] in obs.failed)
                mask = obs.issue(event,subtype=types.get(q.token) if q.kind==4 else None)
                check(type(mask) is int and 1<=mask<=63)
                masks.append(mask)
                stopped += int(obs.stop_all)
                grant,ordinary,_ = next(stream)
                good = obs.finish(q.token,authorizations=grant,ordinary=ordinary)
                check(good or obs.stop_all or obs.failed)
                check(not before or mask==63)
            queued = sum(map(len,obs.mail.values()))
            check(obs.taken+queued==obs.incoming)
            check(len(masks)*5==saved['records'][key][0])
            checks[key]=[len(obs.mail),obs.incoming,obs.taken,queued,failed,stopped]
            records[key]=cap.pack(bytes(masks))
        print(i,flush=True)
    check(set(records)==set(saved['records']) and pins()==origin)
    return dict(records=records,controls=controls,checks=checks,binary=binary,
                base=old.w.PIN,pins=origin)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
