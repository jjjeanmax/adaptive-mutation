"""Paired decisions from an assumed, task-bound count. No new clock measurements."""
from functools import lru_cache
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture387 import (read,controls,LANES,masked,series,digest,check,store,
                        train,train_seal,ResponseModel,DEPTHS,BURST)
from score385d import load
from phase_dispatch_counted import Counted, CountedFallback, CountedLanguage
from phase_dispatch_language import ALL


def models():
    tables=train()
    check(train_seal(tables)==load('seal385b')['tables'])
    old=ResponseModel(read('response316'))
    a=CountedLanguage(tables[-1])
    predictor=Counted(a,CountedFallback(old))

    @lru_cache(maxsize=16384)
    def pair(h,m,n):
        simple,exact=predictor.compare(h,m,n,bound=True)
        short=predictor.compare(h,m,n-1,bound=True)[1] if n else ALL
        long=predictor.compare(h,m,n+1,bound=True)[1]
        return simple,exact,short,long
    return pair,[len(v) for v in a.counted]


def compare(h,m,depths,estimate):
    n=len(h)
    full=estimate(h,m,n)[1]
    result=[]
    for d in depths:
        variants=estimate(h[max(0,n-d):],m,n)
        check(full|variants[1]==variants[1] and variants[0]|variants[1]==variants[0])
        if n<=d:
            check(full==variants[0]==variants[1])
        result.append(variants)
    return full,result


def replay(row,estimate):
    for group in LANES:
        rank=0
        for job in row[group]:
            packets=[]
            calls=job['calls']
            for k in range(-1,32):
                seq=tuple((c['verb'],None if masked(rank+j,k) else c['status'])
                          for j,c in enumerate(calls))
                depths=DEPTHS if k==-1 else BURST
                packets.append([compare(seq[:i],m,depths,estimate) for i,(m,_) in enumerate(seq)
                                if calls[i]['send']<row['stop']])
            yield packets
            rank+=len(calls)


def routine(estimate):
    for name in ('routine313','routine313b','routine313c','routine314','routine316'):
        for row in (controls(name) if name=='routine316' else read(name)):
            calls=row['calls']
            check(calls[-1]['method']==0)
            seq=tuple((c['method'],c['status']) for c in calls[:-1])
            yield len(seq),compare(seq,0,DEPTHS,estimate)


if __name__=='__main__':
    estimate,sizes=models()
    seals=[digest(list(replay(r,estimate))) for r in series('316c')]
    base=list(routine(estimate))
    check(len(base)==632)
    print(sizes,digest(seals),estimate.cache_info())
    store('seal387b.json',dict(records=seals,routine=digest(base),sizes=sizes))
