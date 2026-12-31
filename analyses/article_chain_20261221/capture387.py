"""Passive replay of partial histories. Do not concatenate different jobs."""
from functools import lru_cache
import sys
import json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385e import both, digest, check, series, trials, store, HERE, external
from capture385c import read, controls, LANES, masked
from capture385b import train, train_seal
from phase_response_context import ResponseModel
from phase_dispatch_resume import OpenLanguage, OpenFallback, Resumed
from phase_dispatch_automaton import CoverObserver

DEPTHS=(0,1,2,4,8,16,32)
BURST=(2,8)


def models():
    tables=train()
    check(train_seal(tables)==json.loads((HERE/'seal385b.json').read_bytes())['tables'])
    old=ResponseModel(read('response316'))
    a=OpenLanguage(tables[-1])
    b=OpenFallback(old)
    model=Resumed(a,b)

    @lru_cache(maxsize=4096)
    def predict(h,m):
        o=CoverObserver(a,b)
        for i,(method,status) in enumerate(h):
            o.take(i,method)
            o.returned(i,status)
        value=o.take(len(h),m)[0]
        o.retire()
        return value,model.predict(h,m,bound=True)
    return predict,len(a.any_start)


def replay(row,predict):
    for group in LANES:
        rank=0
        for job in row[group]:
            packets=[]
            calls=job['calls']
            for k in range(-1,32):
                sequence=tuple((c['verb'],None if masked(rank+j,k) else c['status'])
                               for j,c in enumerate(calls))
                values=[]
                for i,(m,_) in enumerate(sequence):
                    if calls[i]['send']>=row['stop']:
                        break
                    h=sequence[:i]
                    reset=predict(h,m)[0]
                    variants=[]
                    for d in (DEPTHS if k==-1 else BURST):
                        new,resume=predict(h[max(0,i-d):],m)
                        check(reset|resume==resume)
                        variants.append((new,resume))
                    values.append((reset,variants))
                packets.append(values)
            yield packets
            rank+=len(calls)


def routine(predict):
    for name in ('routine313','routine313b','routine313c','routine314','routine316'):
        rows=controls(name) if name=='routine316' else read(name)
        for row in rows:
            calls=row['calls']
            check(calls[-1]['method']==0)
            h=tuple((c['method'],c['status']) for c in calls[:-1])
            reset=predict(h,0)[0]
            tests=[predict(h[len(h)-d if d<len(h) else 0:],0) for d in DEPTHS]
            check(all(reset|resume==resume for new,resume in tests))
            yield name,len(h),reset,tests


def measure(predict):
    seq=[digest(list(replay(r,predict))) for r in series('316c')]
    base=list(routine(predict))
    check(len(base)==632)
    short=predict(((0,200),),0)
    return dict(records=seq,routine=digest(base),resumed=digest(short))


if __name__=='__main__':
    predict,size=models()
    out=measure(predict)
    print(size,digest(out),predict.cache_info())
    store('seal387.json',dict(out,reachable=size))
