"""Only historical r05 development observations enter training and selection."""
from bisect import bisect_left
from collections import Counter
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))

import numpy as np
from scipy.optimize import minimize_scalar
from scipy.special import log_softmax
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression

from phase_rank import RankedStream
from phase_replay.order_fit import SOURCES, counts, sha, write, rank
from phase_replay.replay import GRID, runs, targets, stream, check, threadpool_limits

CODE = ('phase_observations.py', 'phase_order.py', 'phase_rank.py', 'state_estimator.py',
        'phase_replay/rank_fit.py', 'phase_replay/replay.py', 'phase_replay/order_fit.py',
        'phase_replay/RANK_PLAN.md')


def frames(events, settings, ends=GRID, sources=None):
    state = RankedStream(**settings)
    start = 0
    for i, end in enumerate(ends):
        stop = bisect_left(events, (end,), lo=start)
        yield state.cut(('archive','aggregate'), end, events[start:stop],
                        sources[i] if sources is not None else SOURCES)
        start = stop


def stretch(events, truth, factor):
    if factor not in (1., 1.25, 1.5):
        raise ValueError('unsupported clock')
    ends = [i*.2 for i in range(1, int(len(GRID)*factor)+1)]
    reference = dict(truth=[dict(time_s=t['time_s']*factor,state=t['state']) for t in truth])
    return [(t*factor,j) for t,j in events], reference, ends


def examples(group, mode):
    backgrounds = [(r['family'],stream(r)) for r in group if r['scenario']==0]
    for i,r in enumerate(group):
        check(all(r['source_status'][k]=='available' for k in SOURCES), 'missing source')
        events, reference, ends = stretch(stream(r), r['truth'], dict(
            standard=1., overlay=1., slow=1.5, held_pace=1.25)[mode])
        if mode=='overlay':
            candidates = [b for f,b in backgrounds if f != r['family']]
            check(bool(candidates),'missing independent background')
            events = sorted(events+candidates[i%len(candidates)],key=lambda p:p[0])
        yield events, ends, [q for q,_ in targets(reference, ends)], r['scenario']==0


def data(groups, settings):
    x, y, avail, normal, weights = [],[],[],[],[]
    for examples_i in groups:
        for events, ends, labels, s0 in examples_i:
            for row, status in frames(events,settings,ends):
                x.append(row)
                avail.append(status=='observed')
            y.extend(labels)
            normal.extend([s0]*len(labels))
            weights.extend([len(GRID)/len(labels)/len(groups)]*len(labels))
    check(len(x)==len(y) and abs(sum(weights)-4320)<1.e-6, 'unbalanced data')
    return x, np.array(y), np.array(avail), np.array(normal), np.array(weights)


def design(tr, va, settings):
    x,y,_,_,w = data(tr,settings)
    count = Counter(k for row in x for k in row)
    vec = DictVectorizer()
    train_x = vec.fit_transform([{k:v for k,v in row.items() if count[k]>=5} for row in x])
    val = []
    for group in va:
        vx,vy,avail,normal,_ = data([group],settings)
        val.append((vec.transform(vx),vy,avail,normal))
    return vec.get_feature_names_out().tolist(),train_x,y,w,val


def select(design_data, settings, strength):
    names,x,y,w,val = design_data
    estimator = LogisticRegression(C=strength, max_iter=1500, random_state=17)
    estimator.fit(x,y,sample_weight=w)
    check(list(estimator.classes_)==list(range(6)) and max(estimator.n_iter_)<1500, 'fit')
    scores = [estimator.decision_function(z[0]) for z in val]

    def loss(t):
        return float(np.mean([-log_softmax(s/np.exp(t),axis=1)[np.arange(len(v[1])),v[1]].mean()
                              for s,v in zip(scores,val)]))

    opt = minimize_scalar(loss, bounds=(np.log(.05),np.log(20.)),method='bounded')
    check(opt.success, 'calibration')
    temp = float(np.exp(opt.x))
    probabilities = [np.exp(log_softmax(s/temp,axis=1)) for s in scores]
    candidates = []
    for k in range(50,100):
        stats = [counts(yv,np.where(avail & (p.max(1)>=k/100),p.argmax(1),6),neg)
                 for p,(_,yv,avail,neg) in zip(probabilities,val)]
        candidates.append(dict(threshold=k/100,
            worst_hit=min(s['worst_hit'] for s in stats),
            worst_exclusion=max(s['worst_exclusion'] for s in stats),
            macro_f1=sum(s['macro_f1'] for s in stats)/len(stats),
            standard=stats[0], stretched=stats[1]))
    winner = max(candidates,key=rank)
    info = dict(settings=settings,strength=strength,temperature=temp,threshold=winner['threshold'],
                nll=loss(opt.x),nll_before=loss(0.),validation=winner,terms_count=len(names))
    return info,dict(terms=names,weights=estimator.coef_.tolist(),bias=estimator.intercept_.tolist(),**info)


def train(root, out):
    dev = runs(root,'r05')
    tr,va = [[r for r in dev if r['split']==k] for k in ('train','validation')]
    check(len(tr)==len(va)==36 and not {r['family'] for r in tr} & {r['family'] for r in va},
          'wrong development split')
    train_sets = [list(examples(tr,m)) for m in ('standard','slow','overlay')]
    validation = [list(examples(va,m)) for m in ('standard','held_pace')]
    options = []
    for depth,gap in product((3,5,8),(.01,.02)):
        settings = dict(depth=depth,gap=gap)
        prep = design(train_sets,validation,settings)
        for strength in (.25,1.):
            info,params = select(prep,settings,strength)
            options.append((info,params))
            print(settings,strength,info['threshold'],rank(info['validation']),flush=True)
    best,model = max(options,key=lambda pair:rank(pair[0]['validation']))
    settings = best['settings']
    control = select(design(train_sets[:1],validation,settings),settings,best['strength'])[1]
    out.mkdir(exist_ok=True)
    models = dict(ranked=model,original_only=control)
    for k,v in models.items():
        write(out/(k+'.json'),v)
    manifest = dict(selected=best, candidates=[opt[0] for opt in options],
                    fit_runs=36, validation_runs=36, source={s:sha(LAB/s) for s in CODE},
                    models={k:sha(out/(k+'.json')) for k in models})
    write(out/'selection.json',manifest)
    print(sha(out/'selection.json'))


if __name__=='__main__':
    with threadpool_limits(limits=1):
        train(Path(sys.argv[1]), Path(sys.argv[2]))
