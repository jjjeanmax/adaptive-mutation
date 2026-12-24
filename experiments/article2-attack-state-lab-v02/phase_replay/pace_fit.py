"""Variable pace training and calibration using r05 train/validation only."""
from bisect import bisect_left
import json
import math
from pathlib import Path
import random
import sys
import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_background import dictionary
from phase_order import _groups
from phase_pace import PaceStream
from phase_replay.background_fit import design, FILES
from phase_replay.rank_fit import (examples,select,rank,targets,GRID,SOURCES,runs,check,stream,
                                   sha,write,threadpool_limits)
from state_estimator import SequenceStateEstimator

SOURCES_USED = FILES + ('phase_pace.py','phase_replay/pace_fit.py',
                        '../../analyses/article_chain_20261221/PACE86.md')


def warp(t,factors):
    i = int(t//2)
    return 2*sum(factors[:i])+(t-2*i)*factors[i]


def overlay(events,length,prob,rng):
    # Independent phase of the routine stream. Keep or drop each whole group.
    duration = GRID[-1]
    shift = rng.uniform(0.,duration)
    groups = _groups([(t,j) for t,j in events if t<duration],.02)
    noise = []
    for i in range(math.ceil((length+shift)/duration)):
        delta = i*duration-shift
        for g in groups:
            if rng.random()<prob:
                noise.extend((t+delta,j) for t,j in g if 0<=t+delta<length)
    return noise


def varying(records,prob,rng):
    quiet = [(r['family'],stream(r)) for r in records if r['scenario']==0]
    for r in records:
        check(all(r['source_status'][s]=='available' for s in SOURCES),'incomplete history')
        factors = [rng.uniform(1.,1.6) for _ in range(13)]
        limit = GRID[-1]
        ends = [i*.2 for i in range(1,int(warp(limit,factors)/.2)+1)]
        reference = dict(truth=[dict(time_s=warp(z['time_s'],factors),state=z['state'])
                                for z in r['truth'] if z['time_s']<limit])
        observed = [(warp(t,factors),j) for t,j in stream(r) if t<limit]
        other = rng.choice([e for family,e in quiet if family!=r['family']])
        observed.extend(overlay(other,ends[-1],prob,rng))
        observed.sort(key=lambda pair:pair[0])
        yield observed,ends,[q for q,_ in targets(reference,ends)],r['scenario']==0


def frames(events,settings,ends=GRID,sources=None):
    state = PaceStream(**settings)
    start = 0
    for i,end in enumerate(ends):
        stop = bisect_left(events,(end,),lo=start)
        yield state.cut(('archive','aggregate'),end,events[start:stop],
                        sources[i] if sources is not None else SOURCES)
        start = stop


def data(rows,settings,training):
    x,y,a,s0,w = [],[],[],[],[]
    for events,ends,labels,normal in rows:
        for row,status in frames(events,settings,ends):
            x.append(row)
            a.append(status=='observed')
        y.extend(labels)
        s0.extend([normal]*len(labels))
        w.extend([len(GRID)/len(labels)/5]*len(labels))
    check(len(x)==len(y),'alignment')
    part = (x,np.array(y),np.array(a),np.array(s0))
    return (part,w) if training else part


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
    candidates,models = {},{}
    for name in ['control','pace']:
        cfg = dict(vocabulary=vocab,normalized=name=='pace')
        parts,weights = zip(*(data(rows,cfg,True) for rows in training))
        design_data = design(parts,[data(rows,cfg,False) for rows in valid])
        weights = np.concatenate(weights)
        check(abs(weights.sum()-4320.)<1e-6,'weights')
        prepared = (*design_data[:3],weights,design_data[-1])
        fitted = [select(prepared,cfg,c) for c in (.25,1.,4.)]
        best,model = max(fitted,key=lambda pair:rank(pair[0]['validation']))
        candidates[name] = [info for info,_ in fitted]
        write(dest/(name+'.json'),model)
        models[name] = sha(dest/(name+'.json'))
        print(name,best['strength'],best['temperature'],best['threshold'],rank(best['validation']),flush=True)
        del parts,design_data,prepared
    write(dest/'selection.json',dict(fit_runs=len(tr),validation_runs=len(va),
          train_counts=[sum(len(x[1]) for x in part) for part in training],
          validation_counts=[sum(len(x[1]) for x in part) for part in valid],
          candidates=candidates,models=models,source={p:sha(LAB/p) for p in SOURCES_USED}))
    print(sha(dest/'selection.json'))


def frozen(pin):
    folder = HERE/'pace'
    check(sha(folder/'selection.json')==pin,'selection changed')
    conf = json.loads((folder/'selection.json').read_bytes())
    check({s:sha(LAB/s) for s in SOURCES_USED}==conf['source'],'changed source')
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
