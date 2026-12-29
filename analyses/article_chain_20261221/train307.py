"""Estimate the phase at calls; identical training rows with/without current method."""
from collections import defaultdict
from bisect import bisect_left
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs307 as p
import fit306 as f
from inputs307 import HERE, STEP, DUE, MS, BUFFER, check, sha, save, Context
from fit306 import np, threadpool_limits

FILES=['train307.py','PLAN307.md','inputs307.py','fit306.py','score135.py','prepare135.py',
       'ownership108.py','inputs306.py','../../experiments/article2-attack-state-lab-v02/phase_lane_links.py',
       '../../experiments/article2-attack-state-lab-v02/phase_lane_context.py',
       '../../experiments/article2-attack-state-lab-v02/phase_gaps.py',
       '../../experiments/article2-attack-state-lab-v02/phase_replay/gaps_fit.py']


def samples(root,part):
    rows=p.records(root,part)
    labels=[p.references(r)[0] for r in rows]
    x,y=[],[]
    original,synthetic=[],[]
    for mode in p.MODES:
        for reference,(groups,slots) in zip(labels,p.streams(rows,mode),strict=True):
            cuts=[g[0] for g in groups]
            pending=defaultdict(list)
            for role,q,m,start in reference.values():
                k=bisect_left(cuts,start-BUFFER)-1
                if k>=0 and cuts[k]+DUE>start:
                    pending[k].append((slots[role],q,m))
            state=Context()
            for k,packet in enumerate(groups):
                _,base=state.update(*packet)
                if k not in pending:
                    continue
                aug=state.stretched() if part=='train' else [None,None]
                for slot,q,m in pending[k]:
                    for features,count in ((base[slot],original),(aug[slot],synthetic)):
                        if features is not None:
                            x.append(features+[m])
                            y.append(q)
                            count.append(q)
        print(part,mode,len(y),flush=True)
    stats=dict(original=np.bincount(original).tolist(),extra=np.bincount(synthetic).tolist())
    return np.asarray(x,float), np.repeat(np.asarray(y)[:,None],2,axis=1),stats


def train(root):
    x,y,a=samples(root,'train')
    v,w,b=samples(root,'validation')
    check(x.shape[1]==v.shape[1])
    models={}
    for name,i in [('history',1),('admission',0)]:
        model,stats=f.learn(x,y,v,w,x.shape[1]-i)
        models[name]=dict(model=model,stats=stats)
        print(name,stats['request'],flush=True)
    return dict(models=models,train=a,validation=b,sklearn=f.sklearn_version,
            numpy=np.__version__,source=p.p.ARCHIVES['r05'][1],
            files={name:sha(HERE/name) for name in FILES})


if __name__=='__main__':
    with threadpool_limits(limits=1):
        save(HERE/'trained307.json',train(Path(sys.argv[1])))
