"""Learn on r05 train only. Thresholds on validation only. No test reading."""
from collections import Counter
from fractions import Fraction
from pathlib import Path
import sys

from capture221 import (ARCH, MODES, METHODS, MODEL, source, timeline, lines, verify_or_write,
                        Joint, check, N)
from phase_request_two_lines import Alternatives, SCALE


def samples(folder):
    phase,owner = Counter(),Counter()
    counts = Counter()
    for i,rec in enumerate(source(folder,'train')):
        targets = ARCH.p.targets(rec)
        events = timeline(rec)
        for mode in MODES:
            tracker = Alternatives()
            for j,options in lines(events,i,mode,tracker):
                counts[mode] += 1
                lane,q = targets[j]
                if lane is None:
                    continue
                y = q if lane else 0
                # One example weight per labelled request within each condition.
                # All possible histories are generated before conditioning on the label.
                good = {(x[lane],x[1-lane]) for x in options if x[lane] is not None}
                if not good:
                    check(tracker.reason is not None)
                    continue
                weight = Fraction(1,len(good))
                for a,b in good:
                    phase[a,y] += weight
                    if b is not None:
                        owner[a+b,1] += weight
                        owner[b+a,0] += weight
    check(counts==dict.fromkeys(MODES,N['train']))
    return phase,owner


def fit(rows,classes):
    from sklearn.tree import DecisionTreeClassifier
    features,targets,weights = zip(*[(x,y,float(v)) for (x,y),v in sorted(rows.items())])
    # Aggregated repeats count by weight. A leaf must span at least 10
    # distinct (feature vector, label) entries, a stronger constraint on repeats.
    learner = DecisionTreeClassifier(max_depth=12,min_samples_leaf=10,random_state=221)
    learner.fit(features,targets,sample_weight=weights)
    check(list(learner.classes_)==list(range(classes)))
    tree = learner.tree_
    nodes = []
    for i,f in enumerate(tree.feature):
        if f>=0:
            t = float(tree.threshold[i])*2
            check(t.is_integer())
            nodes.append([int(f),int(t),int(tree.children_left[i]),int(tree.children_right[i])])
        else:
            values = tree.value[i,0]
            p = [round(float(z)*SCALE/sum(map(float,values))) for z in values]
            p[p.index(max(p))] += SCALE-sum(p)
            check(min(p)>=0)
            nodes.append([-1,*p])
    return nodes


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


def calibrate(folder,model):
    buckets = [Counter() for _ in METHODS]
    counts = Counter()
    for i,rec in enumerate(source(folder,'validation')):
        targets = ARCH.p.targets(rec)
        events = timeline(rec)
        for mode in MODES:
            pred = Joint(model['phase'],model['owner'])
            for j,options in lines(events,i,mode,pred.tracker):
                values = pred.compare(options)[:3]
                counts[mode] += 1
                lane,q = targets[j]
                if lane is None:
                    continue
                for bucket,(mask,confidence) in zip(buckets,values,strict=True):
                    bucket[mode,q if lane else 0,mask,100*confidence//SCALE] += 1
    check(counts==dict.fromkeys(MODES,N['validation']))
    return tuple(zip(*(threshold(hist) for hist in buckets)))


def develop(folder):
    import sklearn
    phase,owner = samples(folder)
    model = dict(phase=fit(phase,6),owner=fit(owner,2),sklearn=sklearn.__version__,
                 phase_rows=len(phase),owner_rows=len(owner))
    model['thresholds'],model['calibration'] = calibrate(folder,model)
    print(model['thresholds'],model['calibration'])
    return model


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    table = develop(Path(sys.argv[1]))
    print(verify_or_write(MODEL,table,len(sys.argv)==3))
