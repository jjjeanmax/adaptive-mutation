"""Additional bias audit after seeing results. Replay the exact held part only.

The reference-only majority calculation is an optimistic descriptive control.
The observable majority baseline uses strictly earlier visible assignments.
It does not know outcome, future role or future user. No new classifier fit.
"""
from collections import Counter
import itertools
from pathlib import Path
import sys
import json

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture415b as test
from hot415 import truth, check, save


def unique_max(count):
    best = count.most_common(2)
    if not best or (len(best)>1 and best[0][1]==best[1][1]):
        return None
    return best[0][0]


def prior(events):
    count=Counter()
    choice={}
    record={}
    for _,subset in itertools.groupby(events,key=lambda e:e[0]):
        seen=[]
        for _,i,j,k,u in subset:
            if k.startswith('LOCKED_FOR_'):
                seen.append((u,k.split('_FOR_')[-1].lower()))
                choice.pop(i,None)
            elif k.startswith('GAP_FOR_'):
                choice[i]=unique_max(count)
            elif k=='STATE_CHANGE':
                record[i,j]=choice.pop(i,None)
            elif k.startswith('AUTO_UNLOCKED_FOR_'):
                choice.pop(i,None)
        count.update(seen)
    return record


def audit(rows,docs):
    labels,_=truth(docs)
    roles={r:Counter(u for (u,s),_,_ in labels.values() if s==r)
           for r in ('mapping','validation')}
    population={r:dict(actors=len(v),top=max(v.values()),n=v.total()) for r,v in roles.items()}
    parts={}
    support=set()
    for name,k,s in test.experiment():
        if not k:
            continue
        alternate=prior(test.visible(docs,k,s))
        reference=Counter()
        subset=Counter()
        by_worker=Counter()
        for i,j,proposals,guessed in rows[name]['records']:
            if 'recent' not in guessed or (i,j) not in labels:
                continue
            actual=labels[i,j][0]
            role=actual[1]
            check(proposals[test.ARMS.index('recent')]==actual)
            check(proposals[test.ARMS.index('revoke')] is None)
            v=alternate[i,j]
            reference['abstention' if v is None else 'correct' if v==actual else 'wrong'] += 1
            by_worker[actual[0]]+=1
            subset[role]+=1
            support.add((i,j))
        parts[name]=dict(observable_majority=dict(reference),restored=dict(subset),
                         actors=len(by_worker),top=max(by_worker.values(),default=0))
    reduced=Counter(labels[i,j][0] for i,j in support)
    mapped=Counter(labels[i,j][0][1] for i,j in support)
    return dict(population=population,parts=parts,unique_recovered=len(support),
                unique_recovered_roles=dict(mapped),worker_roles=len(reduced),
                top=max(reduced.values(),default=0))


if __name__=='__main__':
    docs=test.load()
    seal=json.loads((HERE/'seal415b.json').read_bytes())
    check(all(seal[k]==v for k,v in test.stamps(docs).items()))
    rows=test.forecast(docs)
    check(test.digest(rows)==seal['observations'])
    from score415b import score
    check(score(rows,docs)==json.loads((HERE/'results415b.json').read_bytes()))
    result=audit(rows,docs)
    save('diagnose415b.json',result)
    print(result['population'],result['unique_recovered'],result['worker_roles'],result['top'])
