"""Expand only long gaps in training examples. Validation remains unchanged."""
from pathlib import Path
import sys
from bisect import bisect_left

sys.path.insert(0,str(Path(__file__).resolve().parent))
import fit306 as f
from inputs306 import check
from phase_lane_links import KEEP, MS, DUE, feats, link
from fit306 import np, p


def slower(slot, lane, edges, cut):
    if not lane:
        return None
    stamps = []
    left, new = cut, cut
    for stamp,status in reversed(lane):
        dt = left-stamp
        new -= dt + (dt//2 if dt>=25*MS else 0)
        if new < cut-KEEP:
            break
        stamps.append((new,status))
        left = stamp
    if not stamps or stamps[0][0]<=cut-DUE:
        return None
    n=len(lane)-len(stamps)
    shifted={(slot,j-n):value for (i,j),value in edges.items() if i==slot and j>=n}
    return feats(slot,stamps[::-1],shifted,cut)


def fit(root):
    rows = p.records(root,'train')
    x,y,base,extra = [],[],[],[]
    for mode in p.MODES:
        for record,(batches,slots) in zip(rows,p.streams(rows,mode),strict=True):
            starts=[e['time_s'] for e in record['truth']]
            state=p.Lanes()
            for batch in batches[:-1]:
                cut=batch[0]
                data=state.update(*batch)
                edges=link(state.http,state.lanes)
                q=record['truth'][bisect_left(starts,cut/p.SCALE)-1]['state']
                for role,index in slots.items():
                    if data[index] is None:
                        continue
                    target=0 if role=='legit' else q
                    x.append(data[index][1])
                    y.append(target)
                    base.append(target)
                    aug=slower(index,state.lanes[index],edges,cut)
                    if aug is not None:
                        x.append(aug[1])
                        y.append(target)
                        extra.append(target)
        print(mode,len(y),flush=True)
    check(len(base)==120309)
    v,w,_=f.samples(root,'validation')
    x=np.asarray(x,float)
    y=np.repeat(np.asarray(y)[:,None],2,axis=1)
    model,stats=f.learn(x,y,v,w,x.shape[1])
    print(stats['request'],flush=True)
    return dict(model=model,stats=stats,train=np.bincount(base).tolist(),
                augmented=np.bincount(extra).tolist(),validation=np.bincount(w[:,0]).tolist(),
                files={n:p.sha(p.HERE/n) for n in f.FILES+['PLAN306T.md','stretch306.py']},
                sklearn=f.sklearn_version,numpy=np.__version__,source=p.ARCHIVES['r05'][1])


if __name__=='__main__':
    with f.threadpool_limits(limits=1):
        p.save(p.HERE/'trained306t.json',fit(Path(sys.argv[1])))
