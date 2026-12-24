"""A matched six-class fit adding service durations to the frozen recurrence inputs."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import random
import sys
import numpy as np

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_replay.density_fit import (load as original, runs, check, sha, write, build, split,
    MODES, PREVIOUS, perturbed, slices, SOURCES, threadpool_limits, intervals, label, weights,
    transform, thin, attach)
from phase_replay.survival_fit import BASE
from phase_service_time import ServiceStream, WIDTH, features
from phase_gaps import GapModel

FILES = ('phase_service_time.py','phase_replay/service_time_fit.py','phase_onset.py',
         'phase_replay/density_fit.py','phase_replay/gaps_fit.py',
         '../../analyses/article_chain_20261221/SERVICE96.md')


def durations(events,records,factor):
    """Match returned server measurements only to already visible HTTP records."""
    table = {}
    for r in records:
        for e in r['events']:
            if e['source']=='http':
                key = e['occurred_s']*factor,e['method'],e['status'],e['bytes']
                check(key not in table,'ambiguous original duration')
                table[key] = e['latency_ms']
    for e in events:
        if e['source']=='http':
            e['service_ms'] = table[e['occurred_s'],e['method'],e['status'],e['bytes']]
    return events


def collect(payload):
    part,records,j = payload
    words,base,vocab,_ = original(BASE)
    state = ServiceStream(words,base,vocab)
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
            events = thin(events,use,rng,state.pair.core.core.state.stream.lex)
        attach(events,links,f)
        durations(events,links,f)
        tt,qq = intervals(r,f)
        key = ('fit',str(i))
        flags = []
        for t,batch in slices(events,grid[:-1]):
            status,v,z,_,parts = state.cut(key,t,batch,SOURCES)
            q,changed = label(tt,qq,t)
            y.append(q)
            a.append(z is not None)
            s0.append(r['scenario']==0)
            check((z is None)==(v is None),'missing references')
            if z is not None:
                check(parts is not None and len(z)==747,'missing duration')
                extra += int(v[-1])
                row = z+features(parts,t)
                check(len(row)==WIDTH,'service width')
                x.append(np.asarray(row,dtype=np.float64))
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
    model,summary = build(samples['train'],samples['tune'])
    dest.mkdir()
    path = dest/'duration.json'
    write(path,model)
    write(dest/'selection.json',dict(model=summary,sha=sha(path),base=BASE,parts=details,
          files={f:sha(LAB/f) for f in FILES}))
    print(sha(dest/'selection.json'),flush=True)


def load(pin):
    folder = HERE/'service_time'
    path = folder/'selection.json'
    check(sha(path)==pin,'selection')
    info = json.loads(path.read_bytes())
    check({f:sha(LAB/f) for f in FILES}==info['files'] and info['base']==BASE,'sources')
    words,base,vocab,heads = original(BASE)
    path = folder/'duration.json'
    check(sha(path)==info['sha'],'weights')
    heads['duration'] = GapModel(json.loads(path.read_bytes()))
    check(heads['duration'].columns==WIDTH,'calibrated width')
    return ServiceStream(words,base,vocab),heads


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]),Path(sys.argv[2]))
