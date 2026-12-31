"""Retrospective bounds and a training-only comparator under omitted operations."""
from collections import Counter,defaultdict
from pathlib import Path
import sys
import json

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from depth424b import decide, observations, require, c
from calibrate364 import read_set


def collect(lines):
    buckets=[defaultdict(lambda:[0]*12) for _ in range(8)]
    for line in lines:
        past=[]
        for i,(op,code,q,change) in enumerate(line):
            if i>=3:
                for bits,group in enumerate(buckets):
                    view=tuple(p for j,p in enumerate(reversed(past[-3:])) if not bits & (1<<j))
                    row=group[view,op]
                    row[q]+=1
                    row[q+6]+=change
            past.append((op,code))
    return buckets


def training():
    for *_,lines in read_set('train'):
        for line in lines:
            yield [(op,status,q,int(i>0 and q!=line[i-1][2]))
                   for i,(op,status,q) in enumerate(line)]


def assess(train, test):
    totals=Counter()
    for key,v in test.items():
        modes=train.get(key)
        prediction=max(range(6),key=modes.__getitem__) if modes else None
        for offset,scope in [(0,'all'),(6,'switch')]:
            totals[scope]+=sum(v[offset:offset+6])
            if prediction is not None:
                exact=v[offset+prediction]
                totals[scope+'_hit']+=exact
                totals[scope+'_excluded']+=sum(v[offset:offset+6])-exact
                if prediction==3:
                    totals[scope+'_q3']+=exact
    return totals


def run():
    fit=collect(training())
    test=collect(observations(False))
    prior=json.loads((HERE/'stress425d.json').read_bytes())['groups']
    doc={}
    for bits,rows in enumerate(test):
        label=f'{bits:03b}'
        oracle=decide(list(rows.values()),'both')
        fallback=assess(fit[bits],rows)
        exact_min_errors=sum(sum(v[:6])-max(v[:6]) for v in rows.values())
        verify=Counter()
        q3=[]
        for key,v in rows.items():
            support=fit[bits].get(key)
            if support is not None:
                choices=[j for j in range(6) if support[j]]
                if not bits:
                    choices=[max(choices,key=support.__getitem__)]
                for offset,tag in [(0,'all'),(6,'switch')]:
                    if len(choices)==1:
                        verify[tag+'_hit']+=v[offset+choices[0]]
                    verify[tag+'_excluded']+=sum(v[offset+i] for i in range(6) if i not in choices)
            if v[3]:
                q3.append(v)
        for tag in ('all','switch'):
            ref=prior[label+'/'+tag]
            require((fallback[tag],verify[tag+'_hit'],verify[tag+'_excluded'])==
                    (ref['n'],ref['correct'],ref['excluded']))
        doc[label]=dict(feasibility=oracle,point=fallback,min_errors=exact_min_errors,
                        q3_group_counts=sorted(q3) if bits==1 else [])
        print(label,oracle['feasible'],oracle['proof'],dict(fallback),exact_min_errors)
    c.verify_or_write('support425e.json',doc)


if __name__=='__main__':
    run()
