"""Passive 329B capture. No time measurement, role matching or phase scoring."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture329 as prior
from capture329 import cap, check, digest, LAB, v
from phase_request_epoch_quarantine import Isolated

DEST = HERE/'forecasts329b.json'
PREVIOUS = '8f1f832fe37e4a8c457fad740e899a77b51782551bb1fbbbb45d3a9ee2dae91d'


def pins():
    paths = (HERE/'PLAN329B.md',Path(__file__),LAB/'phase_request_epoch_quarantine.py',
             LAB/'tests/test_phase_request_epoch_quarantine.py',prior.DEST)
    check(digest(prior.DEST)==PREVIOUS)
    return prior.pins() | {f.name:digest(f) for f in paths}


def test_schedule(case, mode, reverse, factory):
    order,kinds,step = case
    types = v.a.ctrl.historical_subtypes(mode,kinds,order)
    stream = v.h.b.observations(mode,order,kinds,step,reverse=reverse)
    obs, masks = Isolated(factory), []
    for event in stream:
        call = event[1]
        masks.append(obs.issue(event,subtype=types.get(call.token)))
        result, bit, size, opened = next(stream)
        if opened:
            grant = cap.ing.Grant(call.token,call.before,call.service,result.after,bit)
            check(obs.finish(call.token,authorizations=(grant,)))
        else:
            check(obs.finish(call.token,ordinary=(result,bit,size)))
        check(not obs.stop_all and not obs.failed)
    check(len(masks)==9 and len(obs.active)==2)
    return masks


def capture(root):
    origin = pins()
    cap.audit.provenance(root)
    previous = json.loads(prior.DEST.read_bytes())
    original,_,binary,factory = prior.engines()
    check(previous['pins']==prior.pins() and previous['binary']==binary)
    controls = {}
    for mode in ('opened','missing'):
        rows = []
        for example in v.h.b.cases():
            result = test_schedule(example,mode,False,factory)
            check(result==test_schedule(example,mode,True,factory))
            rows.append(result)
        check(len(rows)==450 and rows==previous['controls'][mode])
        controls[mode] = rows
    records, checks, totals = {}, {}, Counter()
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        types = {e['request_id']:v.h.subtype(e['path']) for e in rec['events'] if cap.p.direct(e)}
        for mode in cap.MODES:
            obs = Isolated(factory)
            masks = bytearray()
            stream = cap.stream(rec,i,mode)
            key = f'{i}/{mode}'
            old = cap.unpack(previous['records'].pop(key))
            stats = Counter()
            for event in stream:
                q = event[1]
                before = obs.stop_all
                broken = obs.unknown
                mask = obs.issue(event,subtype=types.get(q.token) if q.kind==4 else None)
                check(type(mask) is int and 1<=mask<=63)
                changed = mask!=old[len(masks)]
                masks.append(mask)
                if obs.stop_all or obs.unbound is not None:
                    check(mask==63)
                stats.update(n=1, changed=changed, changed_before_fault=changed and not broken,
                             after_fault=broken, stopped=obs.stop_all,
                             live_after_fault=broken and not obs.stop_all and obs.unbound is None,
                             quarantine=obs.unbound is not None, arrived_receipts=len(event[2]))
                grant,ordinary,_ = next(stream)
                good = obs.finish(q.token,authorizations=grant,ordinary=ordinary)
                check(good or obs.stop_all or obs.failed)
                check(not before or mask==63)
            pending = sum(map(len,obs.mail.values()))
            check(obs.taken+pending==obs.incoming)
            check(len(old)==len(masks) and len(masks)*5==original['records'][key][0])
            check(stats['changed_before_fault']==0)
            if not obs.stop_all:
                check(stats['arrived_receipts']==obs.incoming+obs.discarded)
            stats.update(streams=1, damage=bool(obs.missing), conflicts=obs.stop_all,
                         missing=obs.missing, discarded=obs.discarded, incoming=obs.incoming,
                         used=obs.taken, queued=pending, aliases_held=len(obs.quarantine))
            totals.update(stats)
            checks[key]=stats
            records[key]=cap.pack(bytes(masks))
        print('record count',i+1,flush=True)
    check(not previous['records'] and totals['n']==298312 and len(records)==588)
    check(set(records)==set(original['records']) and pins()==origin)
    return dict(records=records,controls=controls,checks=checks,totals=totals,binary=binary,
                base=prior.old.w.PIN,previous=PREVIOUS,pins=origin)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
