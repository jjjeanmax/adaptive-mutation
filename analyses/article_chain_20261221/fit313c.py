"""Known routine controls mixed into training only. No imports of the held-out control."""
import json
from pathlib import Path
from random import Random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fit313 as prev
from fit313 import x, p, f, np, threadpool_limits, check

FILE = p.HERE/'trained313c.json'


def pins():
    paths = ['fit313c.py','PLAN313C.md','routine308.json','routine313.json']
    return dict(p.pins(),**{k:x.sha(p.HERE/k) for k in paths})


def targets():
    for row in json.loads((p.HERE/'routine308.json').read_bytes())['rows']:
        for i in [0,1]:
            calls = [dict(e,extra=False) for e in row['calls'] if e['slot']==i]
            check(len(calls)==2)
            if calls[-1]['method']==0:
                yield calls,'complete'
    for row in json.loads((p.HERE/'routine313.json').read_bytes())['rows']:
        for mode in ('complete','unknown','dropped'):
            yield row['calls'],mode


def routine(calls,mode,duration=None):
    line = p.ReceiptHistory()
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
    train = prev.samples(root,'train')[0]
    val = prev.samples(root,'validation')[0]
    durations = [f-t for r in p.rows(root,'train')
                 for t,a,m,f,k,*_ in r['calls'] if m==0 and k==200]
    rng = Random(313)
    examples = list(targets())
    check(len(examples)==864 and min(durations)>0)
    extra = [routine(c,m) for c,m in examples]
    shifted = [routine(c,m,rng.choice(durations)) for c,m in examples]
    result = {}
    for key,negative in [('original',extra),('shifted',extra+shifted)]:
        a = np.vstack((train[0],np.asarray(negative,float)))
        b = np.vstack((train[1],np.zeros((len(negative),2),dtype=int)))
        model,stats = f.learn(a,b,*val,a.shape[1])
        result[key] = dict(weights=model,validation=stats['request'],temp=stats['temperature'],
                           counts=np.bincount(b[:,0]).tolist())
        print(key,stats['request'],flush=True)
    x.save(FILE,dict(models=result,files=pins(),duration_pool=len(durations),
                     sklearn=f.sklearn_version,numpy=np.__version__))


if __name__=='__main__':
    with threadpool_limits(limits=1):
        fit(Path(sys.argv[1]))
