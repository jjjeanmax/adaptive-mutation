"""Learn density and resource-repetition predictors from r05 development only."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import random
import sys
import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_replay.support_fit import (load as original, runs, check, sha, write, build,
    split, MODES as PREVIOUS, perturbed, slices, SOURCES, threadpool_limits, intervals,
    label, weights)
from phase_replay.risk_fit import transform
from phase_density import DensityStream
from phase_gaps import GapModel
from phase_order import _code, _groups
from phase_observations import observe

BASE = 'e5b652b372b230cf1a4cf736380dde23e44a897127e6d883dba7913de8f06242'
FILES = ('phase_density.py','phase_replay/density_fit.py',
         '../../analyses/article_chain_20261221/DENSITY93.md')
MODES = PREVIOUS+('thin','residual','corrupt')
NAMES = ('density','recurrence')


def attach(events,records,factor):
    # Recover only a within-stream equivalence relation after timing/loss
    # transforms. Source names never cross the replay worker boundary.
    lookup = {}
    for r in records:
        for e in r['events']:
            if e['source']=='http':
                key = e['occurred_s']*factor,e['method'],e['status'],e['bytes']
                ref = e['target'],e['path']
                check(all(type(k) is str and k for k in ref),'invalid raw resource')
                check(lookup.setdefault(key,ref)==ref,'nonunique original event')
    services,objects = {},{}
    for e in events:
        if e['source']=='http':
            ref = lookup[e['occurred_s'],e['method'],e['status'],e['bytes']]
            e['local_ref'] = [services.setdefault(ref[0],len(services)),
                              objects.setdefault(ref,len(objects))]
    return events


def thin(events,mode,rng,lex):
    check(mode in ('thin','residual','corrupt'),'thinning mode')
    drop = rng.uniform(.15,.45)
    missing = rng.uniform(.06,.17) if mode=='corrupt' else 0.
    spread = rng.uniform(.025,.065) if mode=='corrupt' else 0.
    groups = _groups(sorted((e['occurred_s'],i) for i,e in enumerate(events)),.02)
    out = []
    for group in groups:
        word = tuple(_code(observe(events[i])[1],False) for _,i in group)
        if (mode=='thin' or word not in lex.exact) and rng.random()<drop:
            continue
        for _,i in group:
            if missing and rng.random()<missing:
                continue
            e = events[i]
            out.append((e['received_s']+spread*rng.random(),i))
    return [dict(events[i],received_s=t) for t,i in sorted(out)]


def collect(payload):
    part,records,j = payload
    words,base,vocab,_ = original(BASE)
    state = DensityStream(words,base,vocab)
    rng = random.Random((91001 if part=='train' else 91201)+j)
    mode = MODES[j]
    y,a,s0,x,w = [],[],[],[],[]
    extra = 0
    for i,r in enumerate(records):
        use = mode
        links = [r]
        if mode in ('overlay','heavy'):
            choices = [s for s in records if s['scenario']==0 and s['family']!=r['family']]
            if choices:
                copy = random.Random(0)
                copy.setstate(rng.getstate())
                links.append(copy.choice(choices))
            else:
                use = 'clean' if mode=='overlay' else 'combined'
        if use in PREVIOUS:
            events,grid,f = perturbed(r,use,records,rng)
        else:
            events,grid,f = transform(r,'clean')
            events = thin(events,use,rng,state.core.state.stream.lex)
        attach(events,links,f)
        tt,qq = intervals(r,f)
        key = ('fit',str(i))
        flags = []
        for t,batch in slices(events,grid[:-1]):
            status,old,v,z = state.cut(key,t,batch,SOURCES)
            q,changed = label(tt,qq,t)
            y.append(q)
            a.append(z is not None)
            s0.append(r['scenario']==0)
            check((z is None)==(v is None),'missing references')
            if z is not None:
                check(len(v)==703 and len(z)==747 and z[:703]==v,'columns')
                extra += int(old is None)
                x.append(np.asarray(z,dtype=np.float64))
                flags.append(changed)
        state.close(key)
        w.extend(weights(flags,1.)/len(records))
    return part,mode,tuple(map(np.asarray,(x,y,a,s0,w))),dict(cuts=len(y),rows=len(x),extended=extra)


def fit(root,dest):
    check(not dest.exists(),'destination exists')
    tr,va = split(runs(root,'r05'))
    inputs = [(part,rows,j) for part,rows in [('train',tr),('tune',va)] for j in range(len(MODES))]
    samples = {'train':[],'tune':[]}
    details = {'train':{},'tune':{}}
    with ProcessPoolExecutor(max_workers=6) as pool:
        for part,mode,pack,stats in pool.map(collect,inputs):
            print(part,mode,stats,flush=True)
            samples[part].append(pack)
            details[part][mode] = stats
    params,summary = {},{}
    for name,k in zip(NAMES,(703,747),strict=True):
        train,valid = [[(x[:,:k],*rest) for x,*rest in samples[s]] for s in ('train','tune')]
        params[name],summary[name] = build(train,valid)
    dest.mkdir()
    for name,v in params.items():
        path = dest/(name+'.json')
        write(path,v)
        summary[name]['sha'] = sha(path)
    write(dest/'selection.json',dict(models=summary,base=BASE,parts=details,
          files={f:sha(LAB/f) for f in FILES}))
    print(sha(dest/'selection.json'),flush=True)


def load(pin):
    folder = HERE/'density'
    path = folder/'selection.json'
    check(sha(path)==pin,'selection')
    info = json.loads(path.read_bytes())
    check({f:sha(LAB/f) for f in FILES}==info['files'] and info['base']==BASE,'sources')
    words,base,vocab,old = original(BASE)
    heads = {'support':old['support']}
    for k in NAMES:
        path = folder/(k+'.json')
        check(sha(path)==info['models'][k]['sha'],'weights')
        heads[k] = GapModel(json.loads(path.read_bytes()))
    return words,base,vocab,heads


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]),Path(sys.argv[2]))
