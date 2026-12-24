"""Calibrate candidate reliability only on r05 development observations."""
from bisect import bisect_left,bisect_right
from pathlib import Path
import json
import sys
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_risk import RiskStream,Confidence,CURRENT,HISTORY
from phase_replay.recovery_fit import frozen,sha,write,check,runs,threadpool_limits,SOURCES
from phase_replay.order_delivery import sanitize
from phase_replay.order_fit import counts,rank

PIN = '4ea754e20ab0259468df2e222be5a383bf5aae89a7a03374e528f0e75a285ea2'
FILES = ('phase_risk.py','phase_replay/risk_fit.py','phase_replay/order_delivery.py',
         '../../analyses/article_chain_20261221/RISK89.md')
CONDITIONS = ('clean','delay','slow','slow_delay','overlay')


def transform(r,mode,background=None):
    if mode not in (*CONDITIONS,'loss'):
        raise ValueError('invalid test condition')
    factor = 1.5 if mode.startswith('slow') else 1.
    delay = .050 if mode.endswith('delay') else 0.
    grid = [j*.05 for j in range(4,int(480*factor)+1)]
    check(all(r['source_status'][s]=='available' for s in SOURCES),'missing source')
    events = []
    observed = sorted(r['events'],key=lambda x:x['received_s'])
    for i,raw in enumerate(observed):
        if mode=='loss' and i%10==9:
            continue
        e = sanitize(raw)
        e['occurred_s'] *= factor
        e['received_s'] = e['received_s']*factor+delay
        events.append(e)
    if mode=='overlay':
        check(background is not None and r['family']!=background['family'],'overlapping background')
        events.extend(map(sanitize,background['events']))
        events.sort(key=lambda e:e['received_s'])
    return events,grid,factor


def slices(events,grid):
    stamps = [e['received_s'] for e in events]
    first = 0
    for end in grid:
        stop = bisect_left(stamps,end,lo=first)
        yield end,events[first:stop]
        first = stop


def develop(records,model):
    quiet = [r for r in records if r['scenario']==0]
    seq = RiskStream(model)
    rows = []
    for mode in CONDITIONS:
        target,x,leader,normal,weights = [],[],[],[],[]
        for n,r in enumerate(records):
            other = [s for s in quiet if s['family']!=r['family']]
            # The tuning partition has only one quiet family. Keep these
            # quiet runs unmodified when no independent background exists.
            use = 'clean' if mode=='overlay' and not other else mode
            background = other[n%len(other)] if other else None
            events,grid,factor = transform(r,use,background)
            labels = sorted((t['time_s']*factor,t['state']) for t in r['truth'])
            starts = [item[0] for item in labels]
            scope = ('local',str(n))
            for t,part in slices(events,grid[:-1]):
                _,winning,features = seq.cut(scope,t,part,SOURCES)
                pos = bisect_right(starts,t+.002)-1
                check(pos>=0,'unlabelled')
                target.append(labels[pos][1])
                x.append(features if features is not None else [0.]*(len(CURRENT)+len(HISTORY)))
                leader.append(6 if winning is None else winning)
                normal.append(r['scenario']==0)
                weights.append(476/(len(grid)-1))
            seq.close(scope)
        rows.append(tuple(map(np.asarray,(target,x,leader,normal,weights))))
        print(mode,len(target),flush=True)
    return rows


def parameters(model,names):
    prior = model.init_.class_prior_
    trees = []
    for estimator in model.estimators_[:,0]:
        tree = estimator.tree_
        trees.append([[int(tree.feature[i]),float(tree.threshold[i]),int(tree.children_left[i]),
                       int(tree.children_right[i]),float(tree.value[i,0,0])*model.learning_rate]
                      for i in range(tree.node_count)])
    return dict(features=names,base=float(np.log(prior[1]/prior[0])),trees=trees)


def choose(train,valid,names):
    y,x,leader,_,w = [np.concatenate(v) for v in zip(*train)]
    avail = leader!=6
    model = GradientBoostingClassifier(n_estimators=60,learning_rate=.1,max_depth=3,
                                       min_samples_leaf=80,random_state=89)
    model.fit(x[avail,:len(names)],(leader[avail]==y[avail]).astype(int),sample_weight=w[avail])
    params = parameters(model,names)
    probs = [model.predict_proba(z[1][:,:len(names)])[:,1] for z in valid]
    exported = Confidence(dict(params,threshold=.5))
    for group,pr in zip(valid,probs):
        check(np.allclose([exported.probability(v) for v in group[1]],pr,rtol=0.,atol=1.e-12),
              'export differs')
    candidates = []
    for k in range(50,100):
        stats = [counts(y,np.where(p>=k/100,leader,6),normal) for
                 (y,_,leader,normal,_),p in zip(valid,probs)]
        candidates.append(dict(threshold=k/100,worst_exclusion=max(s['worst_exclusion'] for s in stats),
                 worst_hit=min(s['worst_hit'] for s in stats),
                 macro_f1=sum(s['macro_f1'] for s in stats)/len(stats)))
    best = max(candidates,key=rank)
    return dict(params,threshold=best['threshold']),dict(selected=best,grid=candidates,
                training_candidates=int(sum(avail)),training_rows=len(y))


def fit(root,dest):
    archive = [r for r in runs(root,'r05') if r['split']=='validation']
    tr = [r for r in archive if r['family'].endswith(('000','001'))]
    va = [r for r in archive if r['family'].endswith('002')]
    check(len(tr)==24 and len(va)==12 and not {r['family'] for r in tr} & {r['family'] for r in va},
          'families')
    model = frozen(PIN)['relative']
    train = develop(tr,model)
    valid = develop(va,model)
    dest.mkdir(exist_ok=False)
    info = {}
    for name,names in [('instant',CURRENT),('history',CURRENT+HISTORY)]:
        params,result = choose(train,valid,names)
        write(dest/(name+'.json'),params)
        info[name] = dict(result,sha=sha(dest/(name+'.json')))
        print(name,result['selected'],flush=True)
    write(dest/'selection.json',dict(models=info,base=PIN,train=len(tr),tune=len(va),
            sources={s:sha(LAB/s) for s in FILES}))
    print(sha(dest/'selection.json'))


def load(pin):
    folder = HERE/'risk'
    check(sha(folder/'selection.json')==pin,'changed selection')
    manifest = json.loads((folder/'selection.json').read_bytes())
    check(manifest['sources']=={s:sha(LAB/s) for s in FILES} and manifest['base']==PIN,'source')
    models = {}
    for name,v in manifest['models'].items():
        path = folder/(name+'.json')
        check(sha(path)==v['sha'],'weights')
        models[name] = Confidence(json.loads(path.read_bytes()))
    return frozen(PIN)['relative'],models


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]),Path(sys.argv[2]))
