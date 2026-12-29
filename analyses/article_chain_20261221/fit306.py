"""Train only on r05 train. Use distinct validation families for temperature."""
from bisect import bisect_left
from pathlib import Path
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs306 as p
from inputs306 import check, Lanes
import fit121
import numpy as np
from threadpoolctl import threadpool_limits

FILES = ['fit306.py','inputs306.py','PLAN306.md','fit121.py','ownership108.py','clock132.py',
         '../../experiments/article2-attack-state-lab-v02/phase_lane_links.py',
         '../../experiments/article2-attack-state-lab-v02/phase_replay/gaps_fit.py',
         '../../experiments/article2-attack-state-lab-v02/phase_gaps.py']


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
        model,stats = fit121.learn(x,y,v,w,width)
        summary[name] = dict(model=model, stats=stats)
        print(name,stats['request'],flush=True)
    return dict(models=summary,files={n:p.sha(p.HERE/n) for n in FILES},
                source=p.ARCHIVES['r05'][1], train=np.bincount(y[:,0]).tolist(),
                validation=np.bincount(w[:,0]).tolist(),numpy=np.__version__,
                sklearn=fit121.sklearn_version)


if __name__=='__main__':
    with threadpool_limits(limits=1):
        p.save(p.MODEL,fit(Path(sys.argv[1])))
    print(p.sha(p.MODEL))
