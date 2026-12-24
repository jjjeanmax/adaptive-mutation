"""Fit two second-stage phase predictors on separate r05 validation families."""
from bisect import bisect_left, bisect_right
from pathlib import Path
import json
import random
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_replay.gaps_fit import (load as original, runs, check, sha, write, build,
                                   CONTROL, AUGMENT, perturbed, slices, SOURCES, threadpool_limits)
from phase_transition import TransitionStream
from phase_gaps import GapModel

BASE = 'd4a906ad61a2c7bfec11814f2ff0c75ef69c31729e528c7449df52768aeb8dec'
FILES = ('phase_transition.py','phase_replay/transition_fit.py','phase_replay/replay.py',
         '../../analyses/article_chain_20261221/TRANSITION91.md')
NAMES = ('snapshot','transition')


def split(archive):
    valid = [r for r in archive if r['split']=='validation']
    fit = [r for r in valid if r['family'].endswith(('000','001'))]
    tune = [r for r in valid if r['family'].endswith('002')]
    remaining = [r for r in archive if r['split']!='validation']
    check(len(fit)==24 and len(tune)==12 and len(valid)==36, 'wrong partitions')
    check(len({r['family'] for r in archive})==
          sum(len({r['family'] for r in p}) for p in (fit,tune,remaining)), 'family overlap')
    return fit,tune


def left_label(times, states, t):
    ix = bisect_left(times,t)-1
    check(ix>=0,'unlabelled cut')
    return states[ix]


def collect(records, mode, state, seed):
    rng = random.Random(seed)
    y,avail,normal,weights,rows = [],[],[],[],[]
    diff = fallback = 0
    for i,r in enumerate(records):
        use = mode
        if mode in ('overlay','heavy') and not any(
                s['scenario']==0 and s['family']!=r['family'] for s in records):
            use = 'clean' if mode=='overlay' else 'combined'
            fallback += 1
        events,grid,factor = perturbed(r,use,records,rng)
        truth = sorted((t['time_s']*factor,t['state']) for t in r['truth'])
        times = [t for t,q in truth]
        states = [q for t,q in truth]
        key = ('dev',str(i))
        first = len(rows)
        for t,batch in slices(events,grid[:-1]):
            _,x,z = state.cut(key,t,batch,SOURCES)
            q = left_label(times,states,t)
            diff += int(q!=states[bisect_right(times,t+.002)-1])
            y.append(q)
            avail.append(z is not None)
            normal.append(r['scenario']==0)
            if z is not None:
                check(x==z[:len(x)],'head mismatch')
                width = len(x)
                rows.append(np.asarray(z,dtype=np.float64))
        state.close(key)
        used = len(rows)-first
        check(used>0,'empty run')
        # gaps_fit.build normalizes the entire split to the same effective
        # training weight as the previous 36-run experiment.
        weights.extend([476*36/len(records)/used]*used)
    print(mode,len(y),len(rows),diff,fallback,flush=True)
    stats = dict(cuts=len(y),rows=len(rows),changed_at_plus2ms=diff,
                 no_other_background=fallback,seed=seed)
    pack = tuple(map(np.asarray,(rows,y,avail,normal,weights)))
    return pack,width,stats


def fit(root, dest):
    check(not dest.exists(),'destination exists')
    tr,va = split(runs(root,'r05'))
    state = TransitionStream(*original(BASE))
    samples = {}
    widths = set()
    desc = {}
    for part,records,seed in [('train',tr,91001),('tune',va,91201)]:
        samples[part] = []
        desc[part] = {}
        for j,mode in enumerate(CONTROL+AUGMENT):
            pack,width,stats = collect(records,mode,state,seed+j)
            widths.add(width)
            samples[part].append(pack)
            desc[part][mode] = stats
    check(len(widths)==1,'feature length')
    params,summary = {},{}
    for name in NAMES:
        k = width if name=='snapshot' else None
        train,valid = [[(x[:,:k],*rest) for x,*rest in samples[s]] for s in ('train','tune')]
        params[name],summary[name] = build(train,valid)
    dest.mkdir()
    for name,v in params.items():
        path = dest/(name+'.json')
        write(path,v)
        summary[name]['sha'] = sha(path)
    write(dest/'selection.json',dict(models=summary,base=BASE,fit=len(tr),tune=len(va),
          parts=desc,files={f:sha(LAB/f) for f in FILES}))
    print(sha(dest/'selection.json'),flush=True)


def load(pin):
    folder = HERE/'transition'
    path = folder/'selection.json'
    check(sha(path)==pin,'selection')
    info = json.loads(path.read_bytes())
    check({f:sha(LAB/f) for f in FILES}==info['files'] and info['base']==BASE,'sources')
    words,base = original(BASE)
    heads = {}
    for k in NAMES:
        path = folder/(k+'.json')
        check(sha(path)==info['models'][k]['sha'],'head')
        heads[k] = GapModel(json.loads(path.read_bytes()))
    return words,base,heads


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]),Path(sys.argv[2]))
