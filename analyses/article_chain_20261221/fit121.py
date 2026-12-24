"""Separate r05 families for training, calibration and held-out diagnostic."""
from bisect import bisect_left,bisect_right
from pathlib import Path
import random
import sys
import json
import numpy as np
from sklearn import __version__ as sklearn_version
from sklearn.ensemble import HistGradientBoostingClassifier
from scipy.special import softmax,log_softmax
from scipy.optimize import minimize_scalar
from threadpoolctl import threadpool_limits

sys.path.insert(0,str(Path(__file__).resolve().parent))
import snap120 as z
from verify114 import server,MODES,require,sha,HERE,pack
from ownership108 import runs,ARCHIVES
from phase_replay.gaps_fit import numeric
from phase_dual import Evidence,SERVER_WIDTH,WIDTH,STEP,DELAY,GapModel

FILES=('fit121.py','PLAN121.md','snap120.py','verify114.py','ownership108.py',
       '../../experiments/article2-attack-state-lab-v02/phase_dual.py',
       '../../experiments/article2-attack-state-lab-v02/phase_return_snapshot.py',
       '../../experiments/article2-attack-state-lab-v02/phase_gaps.py',
       '../../experiments/article2-attack-state-lab-v02/phase_replay/gaps_fit.py')
HEADS=('server','paired')


def pins():
    return {f:sha(HERE/f) for f in FILES}


def partition(folder,part):
    require(part in ('train','validation','test'),'split')
    records=runs(folder,'r05')
    groups={p:{r['family'] for r in records if r['split']==p} for p in ('train','validation','test')}
    subset=[r for r in records if r['split']==part]
    require(len(subset)==36 and len(groups[part])==18 and len(set.union(*groups.values()))==
            sum(map(len,groups.values())),'family split')
    return subset


def snapshot(slots,t,mask):
    return dict(until=t-DELAY,parts=[None if miss else z.source(slot,t-DELAY)
                 for slot,miss in zip(slots,mask,strict=True)])


def collect(folder,part):
    seed=1210000+100*('train','validation','test').index(part)
    records=partition(folder,part)
    inputs=[]
    outcomes=[]
    info={}
    for i,mode in enumerate(MODES):
        for j,factor in enumerate((1.,1.5)):
            drop,delay,aux=(random.Random(seed+10*(2*i+j)+k) for k in range(3))
            start=len(inputs)
            for row in records:
                events=[dict(e,occurred_s=e['occurred_s']*factor,received_s=e['received_s']*factor)
                        for e in row['events']]
                batches,_=server(events,mode,drop,delay)
                slots=z.lanes(dict(clients=[dict(c,time_s=c['time_s']*factor) for c in row['clients']]))
                model=Evidence()
                times=[r['time_s']*factor for r in row['truth']]
                phases=[r['state'] for r in row['truth']]
                for tick,batch in enumerate(batches,4):
                    mask=[aux.random()<.1 for _ in range(2)]
                    packet=snapshot(slots,tick*STEP,mask)
                    features=model.cut(('r','s'),tick,batch,packet,tick==480)
                    if features is None or tick==480:
                        continue
                    a=bisect_left(times,tick/20)-1
                    b=bisect_right(times,(2*tick+1)/40)-1
                    require(0<=a<=b,'label')
                    inputs.append(features)
                    outcomes.append((phases[a],phases[b]))
                require(not model.state,'state')
            info[mode+str(j)]=len(inputs)-start
    return np.asarray(inputs,dtype=np.float64),np.asarray(outcomes),info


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


def fit(root,flags):
    dest=HERE/'dual121_weights.json'
    require(flags in ([],['--write']) and not (flags and dest.exists()),'destination')
    x,y,a=collect(root,'train')
    v,w,b=collect(root,'validation')
    print(a,b,flush=True)
    data=dict(files=pins(),source=ARCHIVES['r05'][1],sklearn=sklearn_version,numpy=np.__version__,
              train=a,validation=b,models={},scores={})
    for k,j in zip(HEADS,(SERVER_WIDTH,WIDTH),strict=True):
        data['models'][k],data['scores'][k]=learn(x,y,v,w,j)
        print(k,data['scores'][k],flush=True)
    if flags:
        with dest.open('xb') as f:
            f.write(pack(data))
    else:
        require(json.loads(dest.read_bytes())==data,'fit drift')
    print(sha(dest))


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]),sys.argv[2:])
