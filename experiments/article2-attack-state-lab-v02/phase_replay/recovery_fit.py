"""Fit two additional clock projections on r05 development families only."""
from bisect import bisect_left
import json
from pathlib import Path
import random
import sys
import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_recovery import RecoveryStream
from phase_replay.pace_fit import (SOURCES_USED,dictionary,design,examples,varying,select,
                                  GRID,SOURCES,stream,sha,write,check,runs,threadpool_limits)
from state_estimator import SequenceStateEstimator

FILES = SOURCES_USED + ('phase_cadence.py','phase_recovery.py','phase_replay/recovery_fit.py',
                        '../../analyses/article_chain_20261221/RECOVERY88.md')


def frames(events,settings,ends=GRID,sources=None,*,dense=False):
    state = RecoveryStream(**settings,dense=dense)
    start = 0
    for i,end in enumerate(ends):
        stop = bisect_left(events,(end,),lo=start)
        yield state.cut(('archive','aggregate'),end,events[start:stop],
                        sources[i] if sources is not None else SOURCES)
        start = stop


def data(rows,settings):
    x,y,a,s0,w = [],[],[],[],[]
    for events,ends,labels,normal in rows:
        for row,status in frames(events,settings,ends):
            x.append(row)
            a.append(status=='observed')
        y.extend(labels)
        s0.extend([normal]*len(labels))
        w.extend([len(GRID)/len(labels)/5]*len(labels))
    check(len(x)==len(y),'alignment')
    return (x,np.array(y),np.array(a),np.array(s0)),w


def train(root,dest):
    archive = runs(root,'r05')
    tr,va = [[r for r in archive if r['split']==p] for p in ('train','validation')]
    check(len(tr)==len(va)==36 and not {r['family'] for r in tr} & {r['family'] for r in va},
          'wrong training split')
    vocab = dictionary((r['family'],stream(r)) for r in tr if r['scenario']==0)
    rng = random.Random(8624)
    training = [list(examples(tr,m)) for m in ['standard','slow','overlay']]
    training.extend(list(varying(tr,p,rng)) for p in (1/3,2/3))
    valid = [list(examples(va,m)) for m in ['standard','held_pace']]
    valid.append(list(varying(va,.5,rng)))
    dest.mkdir(exist_ok=False)
    models = {}
    for name in ('age','relative'):
        cfg = dict(vocabulary=vocab,relative=name=='relative')
        parts,weights = zip(*(data(rows,cfg) for rows in training))
        design_data = design(parts,[data(rows,cfg)[0] for rows in valid])
        weights = np.concatenate(weights)
        check(abs(weights.sum()-4320.)<1e-6,'weights')
        prepared = (*design_data[:3],weights,design_data[-1])
        info,model = select(prepared,cfg,4.)
        write(dest/(name+'.json'),model)
        models[name] = sha(dest/(name+'.json'))
        print(name,info['temperature'],info['threshold'],info['validation']['worst_hit'],
              info['validation']['worst_exclusion'],flush=True)
        del parts,design_data,prepared
    write(dest/'selection.json',dict(fit_runs=len(tr),validation_runs=len(va),
          train_counts=[sum(len(x[1]) for x in part) for part in training],
          validation_counts=[sum(len(x[1]) for x in part) for part in valid],
          models=models,source={p:sha(LAB/p) for p in FILES}))
    print(sha(dest/'selection.json'))


def frozen(pin):
    folder = HERE/'recovery'
    check(sha(folder/'selection.json')==pin,'selection changed')
    conf = json.loads((folder/'selection.json').read_bytes())
    check({s:sha(LAB/s) for s in FILES}==conf['source'],'changed source')
    heads = {}
    for name,digest in conf['models'].items():
        path = folder/(name+'.json')
        check(sha(path)==digest,'changed weights')
        model = json.loads(path.read_bytes())
        heads[name] = SequenceStateEstimator(model),model['settings']
    return heads


if __name__=='__main__':
    with threadpool_limits(limits=1):
        train(Path(sys.argv[1]),Path(sys.argv[2]))
