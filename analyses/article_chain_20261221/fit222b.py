"""Equal training effort and missingness without handler semantics."""
from collections import Counter
from fractions import Fraction
from pathlib import Path
import sys

import fit222 as f
from fit222 import check, HERE, verify_or_write, HandlerPhase, ALL, COUNT, SCALE

MODEL = HERE/'model222b.json'


def collapsed(events):
    # Map all known kinds to the same constant BEFORE histories are built.
    return [(at,j,data if j is None else (*data[:2],int(bool(data[2]))),status)
            for at,j,data,status in events]


def visits(folder,part):
    check(part in ('train','validation'))
    counts = Counter()
    for i,rec in enumerate(f.a.source(folder,part)):
        refs = f.a.ARCH.p.targets(rec)
        events = collapsed(f.timed(rec))
        for mode in f.MODES:
            tracker = f.HandlerHistory()
            for j,kind,options in f.examples(events,i,mode,tracker):
                counts[mode] += 1
                check(options and tracker.reason is None)
                lane,q = refs[j]
                if lane is not None:
                    yield mode,kind,options,lane,q if lane else 0
            check(tracker.reason is None)
    check(counts==dict.fromkeys(f.MODES,f.a.N[part]))


def develop(folder):
    import sklearn
    phase,owner = Counter(),Counter()
    for mode,kind,options,lane,q in visits(folder,'train'):
        good = {(x[lane],x[1-lane]) for x in options if x[lane] is not None}
        check(good)
        w = Fraction(1,len(good))
        for x,y in good:
            phase[x,q] += w
            if y is not None:
                owner[x+y,1] += w
                owner[y+x,0] += w
    model = dict(phase=f.previous.fit(phase,6),owner=f.previous.fit(owner,2),
                 sklearn=sklearn.__version__,threshold=101,cuts=[101]*6,lookup=[ALL]*COUNT)
    pred = HandlerPhase(model)
    hist = Counter()
    for mode,kind,options,lane,q in visits(folder,'validation'):
        mask,confidence = pred.evidence(options,kind)
        hist[mode,q,mask,100*confidence//SCALE] += 1
    model['threshold'],model['calibration'] = f.threshold(hist)
    model['cuts'] = f.cuts(hist,model['threshold'])
    print(model['threshold'],model['cuts'],model['calibration'])
    return model


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(MODEL,develop(Path(sys.argv[1])),len(sys.argv)==3))
