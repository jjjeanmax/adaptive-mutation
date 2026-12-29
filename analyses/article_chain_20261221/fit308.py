"""Fit separate conditional distributions. Train/validation only, one record per query."""
from bisect import bisect_left
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs308 as x
import fit306 as f
from fit306 import np, threadpool_limits

FILES = ['fit308.py','inputs308.py','PLAN308.md','fit306.py','inputs307.py',
         'score135.py','prepare135.py','ownership108.py','inputs306.py',
         '../../experiments/article2-attack-state-lab-v02/phase_lane_dispatch.py',
         '../../experiments/article2-attack-state-lab-v02/phase_lane_forecast.py',
         '../../experiments/article2-attack-state-lab-v02/phase_gaps.py',
         '../../experiments/article2-attack-state-lab-v02/phase_replay/gaps_fit.py']


def samples(root,part):
    xx = [[],[]]
    yy = [[],[]]
    for r in x.corpus(root,part):
        stamps = [x.v.clock(e['time_s']) for e in r['truth']]
        for mode in x.MODES:
            lanes = [x.Dispatch(),x.Dispatch()]
            for e,j in x.queries(r,mode):
                t,slot,kind,*_ = e
                vector = x.step(lanes,e)
                if vector is None:
                    continue
                q = 0
                if slot == r['slots'].get('agent'):
                    h = bisect_left(stamps,t*x.UNIT)-1
                    x.check(h>=0)
                    q = r['truth'][h]['state']
                xx[1-kind].append(vector)
                yy[1-kind].append(q)
    print(part, [len(a) for a in xx],flush=True)
    return [(np.asarray(a,float),np.repeat(np.asarray(b)[:,None],2,axis=1))
            for a,b in zip(xx,yy)]


def fit(root):
    train = samples(root,'train')
    val = samples(root,'validation')
    result = {}
    for key,(a,b),(c,d) in zip(('call','clock'),train,val,strict=True):
        model,stats = f.learn(a,b,c,d,a.shape[1])
        result[key] = dict(weights=model,validation=stats['request'],temp=stats['temperature'],
                           counts=np.bincount(b[:,0]).tolist())
        print(key,stats['request'],flush=True)
    x.save(x.WEIGHTS, dict(models=result, files={n:x.sha(x.HERE/n) for n in FILES},
                           sklearn=f.sklearn_version, numpy=np.__version__))


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]))
