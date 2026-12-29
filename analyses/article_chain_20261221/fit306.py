"""Train only on r05 train. Use distinct validation families for temperature."""
from bisect import bisect_left
from pathlib import Path
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs306 as p
from inputs306 import check, Lanes
from sklearn import __version__ as sklearn_version
from sklearn.ensemble import HistGradientBoostingClassifier
from scipy.special import softmax, log_softmax
from scipy.optimize import minimize_scalar
from phase_gaps import GapModel
from phase_replay.gaps_fit import numeric


def require(ok, _):
    check(ok)

import numpy as np
from threadpoolctl import threadpool_limits

FILES = ['fit306.py','inputs306.py','PLAN306.md','fit121.py','ownership108.py','clock132.py',
         '../../experiments/article2-attack-state-lab-v02/phase_lane_links.py',
         '../../experiments/article2-attack-state-lab-v02/phase_replay/gaps_fit.py',
         '../../experiments/article2-attack-state-lab-v02/phase_gaps.py']


# Isolate the unchanged fit121 learner from the archived service runner.
def stats(prob,y):
    idx=np.arange(len(y))
    labels=prob.argmax(1)
    return dict(n=len(y),correct=int(sum(labels==y)),brier=float(np.square(prob-np.eye(6)[y]).sum()/len(y)),
                log_loss=float(-np.log(prob[idx,y]).mean()))


def learn(x,y,v,w,cols):
    estimator=HistGradientBoostingClassifier(max_iter=80,learning_rate=.1,max_leaf_nodes=15,
        min_samples_leaf=40,max_bins=63,l2_regularization=1.,early_stopping=False,random_state=121)
    estimator.fit(np.repeat(x[:,:cols],2,axis=0),y.ravel(),sample_weight=np.full(2*len(y),.5))
    require(list(estimator.classes_)==list(range(6)),'classes')
    logits=estimator.decision_function(v[:,:cols])
    def objective(t):
        logp=log_softmax(logits/np.exp(t),axis=1)
        return float(-logp[np.arange(len(w))[:,None],w].mean())
    result=minimize_scalar(objective,bounds=(np.log(.05),np.log(20)),method='bounded')
    require(result.success,'temperature')
    temp=float(np.exp(result.x))
    weights=dict(numeric(estimator),temperature=temp,threshold=.80)
    model=GapModel(weights)
    prob=softmax(logits/temp,axis=1)
    for i in range(0,len(v),17):
        actual=model.score(v[i,:cols].tolist(),'observed').probabilities
        require(np.max(np.abs(prob[i]-actual))<1e-10,'weights')
    return weights,dict(loss_before=objective(0),loss_after=objective(result.x),temperature=temp,
           request=stats(prob,w[:,0]),use=stats(prob,w[:,1]))


def samples(root, part):
    rows = p.records(root,part)
    x,y = [],[]
    first = None
    for mode in p.MODES:
        for record,(batches,slots) in zip(rows,p.streams(rows,mode),strict=True):
            labels = [r['state'] for r in record['truth']]
            starts = [r['time_s'] for r in record['truth']]
            model = Lanes()
            for batch in batches[:-1]:
                cut = batch[0]/p.SCALE
                both = model.update(*batch)
                for role,index in slots.items():
                    v = both[index]
                    if v is None:
                        continue
                    check(role in ('legit','agent'))
                    j = bisect_left(starts,cut)-1
                    check(j>=0)
                    x.append(v[1])
                    if first is None:
                        first = len(v[0])
                    check(v[1][:first]==v[0])
                    y.append(0 if role=='legit' else labels[j])
        print(part,mode,len(y),flush=True)
    return np.asarray(x,dtype=float),np.repeat(np.asarray(y)[:,None],2,axis=1),first


def fit(root):
    x,y,k = samples(root,'train')
    v,w,j = samples(root,'validation')
    check(k==j and x.shape[1]==v.shape[1])
    summary = {}
    for name,width in zip(p.NAMES,(k,x.shape[1]),strict=True):
        model,stats = learn(x,y,v,w,width)
        summary[name] = dict(model=model, stats=stats)
        print(name,stats['request'],flush=True)
    return dict(models=summary,files={n:p.sha(p.HERE/n) for n in FILES},
                source=p.ARCHIVES['r05'][1], train=np.bincount(y[:,0]).tolist(),
                validation=np.bincount(w[:,0]).tolist(),numpy=np.__version__,
                sklearn=sklearn_version)


if __name__=='__main__':
    with threadpool_limits(limits=1):
        p.save(p.MODEL,fit(Path(sys.argv[1])))
    print(p.sha(p.MODEL))
