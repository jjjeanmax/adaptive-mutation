"""Train only on r05 train and select thresholds only on r05 validation."""
from collections import Counter
from fractions import Fraction
from pathlib import Path
import sys

import capture221 as a
from capture221 import HERE, check, verify_or_write
import fit221 as previous
from phase_request_handler_history import (ALL, SCALE, COUNT, UNKNOWN, HandlerPhase,
                                           HandlerHistory, handler, selective)
from phase_request_two_lines import winner

MODEL = HERE/'model222.json'
MODES = (*a.MODES,'both_single','both_bursts')


def timed(rec,flip=0):
    for at,j,data,status in a.timeline(rec,flip):
        if j is None:
            yield at,None,data,status
        else:
            yield at,j,(*data,handler(data[0],rec['events'][j]['path'])),status


def examples(events,i,mode,tracker):
    check(mode in MODES)
    loss = iter(a.ARCH.m.losses(sum(e[1] is not None for e in events),
                                mode.removeprefix('both_'),i))
    for at,j,value,status in events:
        if j is None:
            tracker.returned(at,value,status)
            continue
        verb,service,kind = value
        missing = next(loss)
        if missing and mode.startswith('both_'):
            kind = UNKNOWN
        options = tracker.begin(at,verb,service,kind)
        yield j,kind,options
        tracker.closed(None if missing else status)


def visits(folder,part):
    check(part in ('train','validation'))
    counts = Counter()
    for i,rec in enumerate(a.source(folder,part)):
        refs = a.ARCH.p.targets(rec)
        events = list(timed(rec))
        for mode in MODES:
            tracker = HandlerHistory()
            for j,kind,options in examples(events,i,mode,tracker):
                counts[mode] += 1
                check(options and tracker.reason is None)
                lane,q = refs[j]
                if lane is not None:
                    yield mode,kind,options,lane,q if lane else 0
            check(tracker.reason is None)
    check(counts==dict.fromkeys(MODES,a.N[part]))


def samples(folder):
    phase,owner = Counter(),Counter()
    lookup = [[0]*6 for _ in range(COUNT)]
    for mode,kind,options,lane,q in visits(folder,'train'):
        if mode=='clean':
            lookup[kind][q] += 1
        good = {(x[lane],x[1-lane]) for x in options if x[lane] is not None}
        check(good)
        w = Fraction(1,len(good))
        for x,y in good:
            phase[x,q] += w
            if y is not None:
                owner[x+y,1] += w
                owner[y+x,0] += w
    return phase,owner,[ALL]+[winner(row)[0] for row in lookup[1:]]


def cuts(hist,threshold):
    total = Counter()
    for (mode,y,mask,conf),n in hist.items():
        total[mode,y] += n
    def allowed(t):
        wrong = Counter()
        for (mode,y,mask,conf),n in hist.items():
            if not selective((mask,conf*(SCALE//100)),t)&(1<<y):
                wrong[mode,y] += n
        return all(20*wrong[k]<=n for k,n in total.items())
    t = [threshold]*6
    check(allowed(t))
    for i in range(6):
        while t[i]>50:
            t[i] -= 1
            if not allowed(t):
                t[i] += 1
                break
    return t


def develop(folder):
    import sklearn
    phase,owner,lookup = samples(folder)
    model = dict(phase=previous.fit(phase,6),owner=previous.fit(owner,2),
                 sklearn=sklearn.__version__,threshold=101,cuts=[101]*6,lookup=lookup)
    pred = HandlerPhase(model)
    hist = Counter()
    for mode,kind,options,lane,q in visits(folder,'validation'):
        mask,confidence = pred.evidence(options,kind)
        hist[mode,q,mask,100*confidence//SCALE] += 1
    model['threshold'],model['calibration'] = threshold(hist)
    model['cuts'] = cuts(hist,model['threshold'])
    print(model['threshold'],model['cuts'],model['calibration'])
    return model


def threshold(hist):
    total = Counter()
    for (mode,y,mask,conf),n in hist.items():
        total[mode,y] += n
    check(len(total)==6*len(MODES))
    candidates = []
    for t in range(50,102):
        correct,wrong = Counter(),Counter()
        for (mode,y,mask,conf),n in hist.items():
            if conf<t:
                continue
            if mask==1<<y:
                correct[mode,y] += n
            if not mask&(1<<y):
                wrong[mode,y] += n
        if all(20*wrong[k]<=n for k,n in total.items()):
            worst = min(Fraction(correct[k],n) for k,n in total.items())
            candidates.append((worst,correct.total(),-wrong.total(),-t))
    minimum,good,bad,cut = max(candidates)
    return -cut,dict(low=str(minimum),correct=good,excluded=-bad,n=total.total())


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(MODEL,develop(Path(sys.argv[1])),len(sys.argv)==3))
