"""Paired history model and two per-class cutoffs from train and validation only."""
from collections import Counter, defaultdict
from fractions import Fraction
import json
from pathlib import Path
import sys

import capture221 as a
from capture221 import HERE, MODES, check, verify_or_write
from phase_request_joint_lines import PairPhase, canonical, Alternatives, SCALE

MODEL = HERE/'model221c.json'


def visits(folder,part):
    count = Counter()
    for i,rec in enumerate(a.source(folder,part)):
        events = a.timeline(rec)
        targets = a.ARCH.p.targets(rec)
        for mode in MODES:
            tracker = Alternatives()
            for j,options in a.lines(events,i,mode,tracker):
                count[mode] += 1
                check(options and tracker.reason is None)
                lane,q = targets[j]
                if lane is not None:
                    yield mode,options,q if lane else 0
    check(count==dict.fromkeys(MODES,a.N[part]))


def grow(folder):
    from sklearn.ensemble import RandomForestClassifier
    rows = Counter()
    for _,options,q in visits(folder,'train'):
        keys = {canonical(*p) for p in options}
        for key in keys:
            rows[key,q] += Fraction(1,len(keys))
    x,y,w = zip(*[(k,q,float(v)) for (k,q),v in sorted(rows.items())])
    forest = RandomForestClassifier(n_estimators=12,max_depth=12,min_samples_leaf=10,
                                    random_state=221,n_jobs=1)
    forest.fit(x,y,sample_weight=w)
    check(list(forest.classes_)==list(range(6)))
    return [export(learner) for learner in forest.estimators_]


def export(learner):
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


def calibrate(folder,prior,forest):
    model = PairPhase(prior,forest)
    scores = defaultdict(list)
    for mode,options,q in visits(folder,'validation'):
        for i,col in enumerate(zip(*model.probabilities(options),strict=True)):
            scores[i,q,mode].append(min(row[q] for row in col))
    def cutoff(i,q,mode):
        values = sorted(scores[i,q,mode])
        check(len(values)>0)
        return values[len(values)*3//100]
    return [[min(cutoff(i,q,m) for m in MODES) for q in range(6)] for i in range(2)]


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    root = Path(sys.argv[1])
    forest = grow(root)
    cuts = calibrate(root,json.loads(a.MODEL.read_bytes()),forest)
    print(cuts)
    print(verify_or_write(MODEL,dict(forest=forest,cuts=cuts),len(sys.argv)==3))
