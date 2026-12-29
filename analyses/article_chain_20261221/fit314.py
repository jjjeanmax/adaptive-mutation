"""Fit equally weighted receipt models from training traces only."""
import json
from pathlib import Path
from random import Random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fit313c as prev
from fit313c import x, p, f, np, threadpool_limits, check
from phase_client_order import OrderedHistory

FILE = p.HERE/'trained314.json'
ARMS = ('copy','timing','order','fast')


def pins():
    paths = ['fit314.py','PLAN314.md',
             '../../experiments/article2-attack-state-lab-v02/phase_client_order.py']
    return dict(prev.pins(),**{k:x.sha(p.HERE/k) for k in paths})


def compress(r):
    # Compress idle gaps only within each physical line. Missing calls with
    # only a receipt also take service time before the dropout mask is applied.
    out = dict(r)
    stamps = {}
    last = {}
    replies = []
    for end,slot,start,status,lost,joined in r['replies']:
        old,now = last.get(slot,(start-1,start-1))
        check(start>old)
        t = now+max(1,(start-old+2)//3)
        f = t+(end-start)
        last[slot] = (end,f)
        stamps[slot,start] = (t,f)
        replies.append((f,slot,t,status,lost,joined))
    out['replies'] = replies
    out['calls'] = []
    for s,slot,m,_,*rest in r['calls']:
        t,f = stamps[slot,s]
        out['calls'].append((t,slot,m,f,*rest))
    return out


def series(r,mode,include):
    lines = [OrderedHistory(),OrderedHistory()]
    result = {}
    for e,j in p.wire(r,mode):
        t,k,slot,u,v,joined = e
        lane = lines[slot]
        if k:
            if joined or include:
                lane.returned(t,u,v)
        else:
            result[j] = lane.enter(t,u,retain=bool(v))
    return result


def examples(root,part):
    check(part in ('train','validation'))
    orig,alt,labels = [],[],[]
    for r in p.rows(root,part):
        fast = compress(r) if part=='train' else None
        for mode in x.MODES:
            for include in (False,True):
                base = series(r,mode,include)
                scaled = series(fast,mode,include) if fast else None
                for j,v in base.items():
                    if v is None:
                        continue
                    orig.append(v)
                    labels.append(r['calls'][j][6])
                    if scaled is not None:
                        check(scaled[j] is not None)
                        alt.append(scaled[j])
    return np.asarray(orig,float),np.repeat(np.asarray(labels)[:,None],2,axis=1),np.asarray(alt,float)


def normal(calls,mode,duration=None):
    line = OrderedHistory()
    check(calls[-1]['method']==0 and calls[-2]['method']==0 and calls[-2]['status']==200)
    shift = 0
    for i,e in enumerate(calls[:-1]):
        t,g = e['start'],e['finish']
        if i==len(calls)-2 and duration is not None:
            shift = duration-(g-t)
            g += shift
        if mode=='dropped' and e['extra']:
            continue
        if not (mode=='unknown' and e['extra']):
            line.enter(t,e['method'])
        line.returned(g,t,e['status'])
    return line.enter(calls[-1]['start']+shift,0)


def fit(root):
    pool = [f-t for r in p.rows(root,'train')
            for t,a,m,f,k,*_ in r['calls'] if m==0 and k==200]
    items = list(prev.targets())
    rng = Random(313)
    durations = [rng.choice(pool) for _ in items]
    check(len(items)==864 and min(pool)>0)
    result = {}
    for use_order in (False,True):
        if not use_order:
            train,y = prev.prev.samples(root,'train')[0]
            val = prev.prev.samples(root,'validation')[0]
            fast = train
            routine = prev.routine
            names = ARMS[:2]
            reference = y.copy()
        else:
            train,y,fast = examples(root,'train')
            check(np.array_equal(reference,y))
            val = examples(root,'validation')[:2]
            routine = normal
            names = ARMS[2:]
        extra = np.asarray([routine(w,m) for w,m in items],float)
        shifted = np.asarray([routine(w,m,d) for (w,m),d in zip(items,durations,strict=True)],float)
        targets = np.vstack((y,y,np.zeros((4*len(items),2),dtype=int)))
        check(len(targets)==295854 and len(val[0])==146162)
        for name in names:
            add = extra if name=='copy' else shifted
            inputs = np.vstack((train,fast if name=='fast' else train,extra,add,extra,add))
            model,stats = f.learn(inputs,targets,*val,inputs.shape[1])
            result[name] = dict(weights=model,validation=stats['request'],temp=stats['temperature'],
                                counts=np.bincount(targets[:,0]).tolist())
            print(name,stats['request'],flush=True)
            del inputs
    check(len({tuple(m['counts']) for m in result.values()})==1)
    x.save(FILE,dict(models=result,files=pins(),duration_pool=len(pool),
                     sklearn=f.sklearn_version,numpy=np.__version__))


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]))
