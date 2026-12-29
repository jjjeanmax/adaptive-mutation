"""2 x 2 comparison on the same inputs as 314 order. No held-out imports."""
from pathlib import Path
from random import Random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fit314 as base
from fit314 import p,x,f,np,threadpool_limits,check
from phase_client_resolution import GapHistory,MS

TARGET = p.HERE/'trained315.json'
ARMS = ('ms_shift','ms_direct','us_shift','us_direct')
QUANTA = (MS,1000)


def pins():
    extra = ('fit315.py','PLAN315.md','trained314.json',
             '../../experiments/article2-attack-state-lab-v02/phase_client_resolution.py')
    return dict(base.pins(),**{k:x.sha(p.HERE/k) for k in extra})


def samples(root,part):
    check(part in ('train','validation'))
    rows,labels,pool = [],[],[]
    for r in p.rows(root,part):
        pool.extend(f-t for t,a,m,f,k,*_ in r['calls'] if m==0 and k==200)
        for mode in x.MODES:
            for include in (False,True):
                lanes=[GapHistory(quantum_ns=1000) for _ in range(2)]
                for (t,k,i,m,w,matched),j in p.wire(r,mode):
                    if k:
                        if matched or include:
                            lanes[i].returned(t,m,w)
                        continue
                    v=lanes[i].enter(t,m,retain=bool(w))
                    if v is not None:
                        rows.append(v)
                        labels.append(r['calls'][j][6])
    return np.asarray(rows,float),np.repeat(np.asarray(labels)[:,None],2,axis=1),pool


def target(calls,obs,duration=None):
    line = GapHistory(quantum_ns=1000)
    shift = 0
    for i,e in enumerate(calls[:-1]):
        t,g = e['start'],e['finish']
        if i==len(calls)-2 and duration is not None:
            shift=duration-(g-t)
            g+=shift
        if obs=='dropped' and e['extra']:
            continue
        if not (obs=='unknown' and e['extra']):
            line.enter(t,e['method'])
        line.returned(g,t,e['status'])
    return line.enter(calls[-1]['start']+shift,0)


def ms(v):
    a=v.copy()
    a[:,5] //= 1000
    return a


def fit(root):
    import json
    train,y,pool=samples(root,'train')
    val,w,_=samples(root,'validation')
    items=list(base.prev.targets())
    rng=Random(313)
    durations=[rng.choice(pool) for _ in items]
    natural=np.array([target(c,m) for c,m in items],float)
    shifted=np.array([target(c,m,d) for (c,m),d in zip(items,durations,strict=True)],float)
    # For missing calls duration is part of the gap to the last visible response.
    visible=np.asarray([not (m=='dropped' and w[-2]['extra']) for w,m in items])
    check(len(items)==864 and visible.sum()==608)
    check((natural[visible,5]==shifted[visible,5]).all())
    check((ms(natural)==np.array([base.normal(c,m) for c,m in items])).all())
    check((ms(shifted)==np.array([base.normal(c,m,d) for (c,m),d in zip(items,durations,strict=True)])).all())
    labels=np.vstack((y,y,np.zeros((4*len(items),2),dtype=int)))
    check(len(labels)==295854 and len(w)==146162)
    reference=json.loads(base.FILE.read_bytes())['models']['order']
    result={}
    for name in ARMS:
        add=shifted if name.endswith('_shift') else natural
        t=np.vstack((train,train,natural,add,natural,add))
        valid=val
        if name.startswith('ms_'):
            t,valid=ms(t),ms(val)
        weights,stats=f.learn(t,labels,valid,w,t.shape[1])
        entry=dict(weights=weights,validation=stats['request'],temp=stats['temperature'],
                   counts=np.bincount(labels[:,0]).tolist())
        if name=='ms_shift':
            check(json.loads(json.dumps(entry))==reference)
        result[name]=entry
        print(name,stats['request'],flush=True)
        del t
    x.save(TARGET,dict(models=result,files=pins(),numpy=np.__version__,sklearn=f.sklearn_version))


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]))
