"""Learn on r05 TRAIN only. Select the common cutoff once on validation."""
from collections import Counter
from fractions import Fraction
from pathlib import Path
import sys

import fit222 as p
from fit222 import a, check, HERE, verify_or_write, SCALE
from phase_request_order_bands import MODES, OrderHistory, OrderPhase, LENGTH, project

MODEL = HERE/'model224.json'


def visits(folder,part):
    check(part in ('train','validation'))
    counts = Counter()
    for i,rec in enumerate(a.source(folder,part)):
        refs = a.ARCH.p.targets(rec)
        events = list(p.timed(rec))
        for mode in p.MODES:
            tracker = OrderHistory()
            for j,kind,options in p.examples(events,i,mode,tracker):
                counts[mode] += 1
                check(options and tracker.reason is None)
                lane,q = refs[j]
                if lane is not None:
                    yield mode,kind,options,lane,q if lane else 0
            check(tracker.reason is None)
    check(counts==dict.fromkeys(p.MODES,a.N[part]))


def samples(folder,form):
    phase,owner = Counter(),Counter()
    for _,_,options,lane,q in visits(folder,'train'):
        aligned = project(options,form)
        good = {(x[lane],x[1-lane]) for x in aligned if x[lane] is not None}
        check(good)
        w = Fraction(1,len(good))
        for x,y in good:
            phase[x,q] += w
            if y is not None:
                owner[x+y,1] += w
                owner[y+x,0] += w
    return phase,owner


def develop(folder,form):
    import sklearn
    phase,owner = samples(folder,form)
    print(form,'entries',len(phase),len(owner),flush=True)
    # Keep training examples private. Use exact tuple equality to check novelty.
    model = dict(phase=p.previous.fit(phase,6),owner=p.previous.fit(owner,2),
                 sklearn=sklearn.__version__,mode=form,length=LENGTH,threshold=101,
                 sizes=[len(phase),len(owner),len({x for x,q in phase})])
    del phase,owner
    pred = OrderPhase(model)
    hist = Counter()
    for mode,kind,options,lane,q in visits(folder,'validation'):
        mask,confidence = pred.evidence(project(options,form),kind)
        hist[mode,q,mask,100*confidence//SCALE] += 1
    model['threshold'],model['calibration'] = p.threshold(hist)
    print(form,model['threshold'],model['calibration'],flush=True)
    return model


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    data = {form:develop(Path(sys.argv[1]),form) for form in MODES}
    print(verify_or_write(MODEL,data,len(sys.argv)==3))
