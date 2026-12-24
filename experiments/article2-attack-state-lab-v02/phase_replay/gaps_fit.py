"""Calibrate loss-aware and control six-class predictors on disjoint r05 families."""
from bisect import bisect_right
from pathlib import Path
import json
import random
import sys
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from scipy.optimize import minimize_scalar
from scipy.special import log_softmax,softmax

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_gaps import GapStream,GapModel
from phase_background import dictionary
from phase_replay.risk_fit import transform,slices
from phase_replay.order_fit import sha,write,check,runs,rank,counts,SOURCES,threadpool_limits,stream

CONTROL = ('clean','slow','overlay')
AUGMENT = ('delay','loss','varied','combined','heavy','slow_loss')
FILES = ('phase_gaps.py','phase_replay/gaps_fit.py','phase_replay/risk_fit.py',
         'phase_replay/order_fit.py','phase_replay/order_delivery.py','phase_replay/replay.py',
         'phase_background.py','phase_observations.py','phase_order.py','state_estimator.py',
         'phase_replay/cadence.py','../../analyses/article_chain_20261221/GAPS90.md')


def perturbed(r,mode,records,rng):
    add = None
    if mode in ('overlay','heavy'):
        add = rng.choice([s for s in records if s['scenario']==0 and s['family']!=r['family']])
    raw,grid,factor = transform(r,'overlay' if add else 'slow' if mode.startswith('slow') else 'clean',add)
    miss = rng.uniform(.06,.17) if mode in ('loss','combined','heavy','slow_loss') else 0.
    fixed = rng.uniform(.005,.065) if mode=='delay' else 0.
    spread = rng.uniform(.025,.065) if mode in ('varied','combined','heavy','slow_loss') else 0.
    events = []
    for e in raw:
        if miss and rng.random()<miss:
            continue
        e['received_s'] += fixed+(spread*rng.random() if spread else 0.)
        events.append(e)
    events.sort(key=lambda e:e['received_s'])
    return events,grid,factor


def collect(records,mode,words,seed):
    state = GapStream(words)
    rng = random.Random(seed)
    x,y,a,s0,w = [],[],[],[],[]
    for i,r in enumerate(records):
        events,grid,factor = perturbed(r,mode,records,rng)
        truth = sorted((t['time_s']*factor,t['state']) for t in r['truth'])
        times = [t for t,q in truth]
        key = ('dev',str(i))
        first = len(y)
        for t,batch in slices(events,grid[:-1]):
            row,status = state.cut(key,t,batch,SOURCES)
            j = bisect_right(times,t+.002)-1
            check(j>=0,'reference')
            y.append(truth[j][1])
            a.append(status=='observed')
            s0.append(r['scenario']==0)
            if row is not None:
                x.append(np.asarray(row,dtype=np.float64))
        state.close(key)
        used = sum(a[first:])
        check(used>0,'empty stream')
        w.extend([476/used]*used)
    print(mode,len(y),len(x),flush=True)
    return tuple(map(np.asarray,(x,y,a,s0,w)))


def numeric(g):
    trees = []
    for stage in g._predictors:
        for cls in stage:
            check(not cls.nodes['is_categorical'].any(),'categorical split')
            trees.append([[-1 if n['is_leaf'] else int(n['feature_idx']),float(n['num_threshold']),
                    int(n['left']),int(n['right']),float(n['value'])] for n in cls.nodes])
    return dict(base=g._baseline_prediction[0].tolist(),trees=trees,columns=int(g.n_features_in_))


def build(train,valid):
    x = np.concatenate([r[0] for r in train])
    y = np.concatenate([r[1][r[2]] for r in train])
    w = np.concatenate([r[4] for r in train])/len(train)
    check(abs(w.sum()-36*476)<1e-6,'weights')
    g = HistGradientBoostingClassifier(learning_rate=.1,max_iter=80,max_leaf_nodes=15,
            min_samples_leaf=40,max_bins=63,l2_regularization=1.,early_stopping=False,random_state=90)
    g.fit(x,y,sample_weight=w)
    check(list(g.classes_)==list(range(6)),'classes')
    exported = numeric(g)
    logits = [g.decision_function(z[0]) for z in valid]
    def objective(log_temp):
        return np.mean([-np.mean(log_softmax(s/np.exp(log_temp),axis=1)[np.arange(len(s)),v[1][v[2]]])
                        for s,v in zip(logits,valid)])
    t = minimize_scalar(objective,bounds=(np.log(.05),np.log(20.)),method='bounded')
    check(t.success,'temperature')
    temp = float(np.exp(t.x))
    conf = [softmax(z/temp,axis=1) for z in logits]
    candidates = []
    for pct in range(50,100):
        stats = []
        for p,(x0,y0,avail,normal,_) in zip(conf,valid):
            calls = np.full(len(y0),6,dtype=int)
            calls[avail] = np.where(p.max(1)>=pct/100,p.argmax(1),6)
            stats.append(counts(y0,calls,normal))
        candidates.append(dict(threshold=pct/100,worst_exclusion=max(s['worst_exclusion'] for s in stats),
                worst_hit=min(s['worst_hit'] for s in stats),
                macro_f1=sum(s['macro_f1'] for s in stats)/len(stats)))
    best = max(candidates,key=rank)
    model = dict(exported,temperature=temp,threshold=best['threshold'])
    head = GapModel(model)
    for p,(vx,*_) in zip(conf,valid):
        idx = range(0,len(vx),13)
        check(np.allclose([head.score(vx[j],'observed').probabilities for j in idx],
                          p[::13],atol=1e-12,rtol=0.),'numeric export error')
    print(len(y),temp,best,flush=True)
    return model,dict(train_rows=len(y),temperature=temp,selected=best,candidates=candidates)


def fit(root,target):
    archive = runs(root,'r05')
    tr,va = [[r for r in archive if r['split']==p] for p in ('train','validation')]
    check(len(tr)==len(va)==36 and not {r['family'] for r in tr} & {r['family'] for r in va},
          'families overlap')
    words = dictionary((r['family'],stream(r)) for r in tr if r['scenario']==0)
    check(len(words)>0,'missing vocabulary')
    check(not target.exists(),'destination exists')
    splits = {}
    train,valid = [],[]
    params = {}
    for name,modes in [('control',CONTROL),('robust',AUGMENT)]:
        for mode in modes:
            seed = 90703+len(train)
            train.append(collect(tr,mode,words,seed))
            valid.append(collect(va,mode,words,seed+200))
        params[name],splits[name] = build(train,valid)
    target.mkdir()
    for name,v in params.items():
        path = target/(name+'.json')
        write(path,v)
        splits[name]['sha'] = sha(path)
    write(target/'selection.json',dict(words=words,models=splits,train=36,validation=36,
          files={f:sha(LAB/f) for f in FILES}))
    print(sha(target/'selection.json'),flush=True)


def load(pin):
    folder = HERE/'gaps'
    path = folder/'selection.json'
    check(sha(path)==pin,'selection')
    info = json.loads(path.read_bytes())
    check({f:sha(LAB/f) for f in FILES}==info['files'],'sources')
    heads = {}
    for k,item in info['models'].items():
        path = folder/(k+'.json')
        check(sha(path)==item['sha'],'weights')
        heads[k] = GapModel(json.loads(path.read_bytes()))
    return info['words'],heads


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]),Path(sys.argv[2]))
