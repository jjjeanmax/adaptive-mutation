"""Preserve decisions on the original positions and losses before adjudication."""
from collections import defaultdict
from pathlib import Path
import sys
import capture168 as c
from capture168t import forecasts as baseline, PIN
from capture168 import digest, check, HERE, model, recover, Missing, MODES, save
from phase_request_bridge import Observer, Forecast

NAMES = Forecast._fields


def pins():
    paths = (Path(__file__),HERE/'PLAN170.md',HERE/'capture168t.py',
             model.LAB/'phase_request_bridge.py')
    return c.pins() | {p.name:digest(p) for p in paths}


def observer(prepared=True):
    return Observer(*c.setup(), prepared=prepared)


def replay(groups,lost,*,renamed=False,prepared=False):
    obs = observer(prepared)
    tape = []
    for t,g in groups:
        batch = c.rename(g) if renamed else g
        calls = tuple(Missing(v.query.request,v.query.before) if i in lost else v
                      for i,v,_ in batch)
        values = obs.begin(t+1234567 if renamed else t,calls,complete=True)
        check(obs.valid and len(batch)==len(values))
        check(obs.finish(tuple(link for _,_,link in batch)))
        tape.extend(values[::-1] if renamed else values)
    return tape


def predict(raw,i,prior,*,main=False):
    groups = c.r.batches(raw)
    result = {}
    for case in MODES:
        lost = {j for j,b in enumerate(c.r.losses(len(raw),case,i)) if b}
        n,*trace = prior[case]
        check(n==len(lost))
        prev = recover(trace,3)[2]
        if not lost:
            tape = [Forecast(b,b,b) for b in prev]
            if main:
                check(tape==replay(groups,lost))
        else:
            tape = replay(groups,lost)
        check(tuple(v.base for v in tape)==prev)
        for j,v in enumerate(tape):
            if j in lost:
                check(v.base==63 and v.chosen in (v.last,63))
            else:
                check(v.base==v.last==v.chosen)
        if main:
            check(tape==replay(groups,lost,renamed=True,prepared=True))
        result[case]=[n,*model.stored(tape)]
    return result


def capture(folder,root):
    doc,manifest = baseline(),pins()
    entries = {}
    for part in ('r08b','test','r06'):
        source = model.b.m.source(root) if part=='r08b' else model.partition(folder,part)
        for i,rec in enumerate(source):
            if part=='r08b':
                raw,unbound = model.b.m.incoming(rec),0
            else:
                raw,_,unbound = model.w.p.assigned(rec)
            key = f'{part}/{i}'
            n,prior = doc['entries'].pop(key)
            check(n==unbound)
            entries[key]=[n,predict(raw,i,prior,main=part=='r08b')]
        print(part,i+1,flush=True)
    check(not doc['entries'] and len(entries)==264 and pins()==manifest)
    # The external examples have ordering but no measured time scale.
    # Preserve 168. No extrapolation from adjacency alone.
    return dict(pins=manifest,parent=PIN,names=NAMES,entries=entries,external='unchanged168')


if __name__ == '__main__':
    save('sealed170',capture(*map(Path,sys.argv[1:3])),sys.argv[3:])
