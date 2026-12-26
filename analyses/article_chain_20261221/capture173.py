"""Separate causal forecast generation from evaluation of the spacing rule."""
from pathlib import Path
import sys
import capture171t as prior
from capture171t import PIN, HERE, check, digest, read, save
from capture171 import MODES, recover, model, Missing, c
from phase_request_spacing import Observer, Forecast
from paceoffset173 import project

NAMES = Forecast._fields


def pins():
    paths = (Path(__file__), HERE/'PLAN173.md', HERE/'paceoffset173.py',
             model.LAB/'phase_request_spacing.py')
    return prior.pins() | {p.name:digest(p) for p in paths}


def observer(prepared=True):
    return Observer(*c.setup(), prepared=prepared)


def replay(groups, lost, *, renamed=False, prepared=False):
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


def predict(raw,i,earlier,*,main):
    groups = c.r.batches(raw)
    result = {}
    for case in MODES:
        lost = {j for j,b in enumerate(c.r.losses(len(raw),case,i)) if b}
        n,*trace = earlier[case]
        check(n==len(lost))
        base,visible,restored = recover(trace,3)
        check(len(base)==len(visible)==len(restored)==len(raw))
        # For other archives reuse sealed results with an independent causal
        # reconstruction from visible stamps, multiplicities and past links.
        projected = project(groups,lost,(base,None,visible,restored))
        tape = [Forecast(*v[:3]) for v in projected]
        if main:
            check(tape==replay(groups,lost))
            check(tape==replay(groups,lost,renamed=True,prepared=True))
        for j,v in enumerate(tape):
            if j in lost:
                check(v.base==63 and v.missing_only==restored[j] and v.chosen in (63,restored[j]))
            else:
                check(v.base==v.missing_only==v.chosen==base[j])
        result[case]=[n,*model.stored(tape)]
    return result


def capture(folder,root):
    doc,manifest = prior.forecasts(),pins()
    entries = {}
    for part in ('r08b','test','r06'):
        source = model.b.m.source(root) if part=='r08b' else model.partition(folder,part)
        for i,rec in enumerate(source):
            if part=='r08b':
                raw,unbound = model.b.m.incoming(rec),0
            else:
                raw,_,unbound = model.w.p.assigned(rec)
            key = f'{part}/{i}'
            n,earlier = doc['entries'].pop(key)
            check(n==unbound)
            entries[key]=[n,predict(raw,i,earlier,main=part=='r08b')]
        print(part,i+1,flush=True)
    check(not doc['entries'] and len(entries)==264 and pins()==manifest)
    return dict(pins=manifest,parent=PIN,names=NAMES,entries=entries,external='unchanged168')


if __name__ == '__main__':
    save('sealed173',capture(*map(Path,sys.argv[1:3])),sys.argv[3:])
