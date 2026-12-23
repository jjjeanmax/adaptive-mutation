"""Independent, optional numerical cross-check of sensitivity65.py on the frozen journals.

Requires NumPy and scipy.optimize.milp. The integer proof in sensitivity65.py
uses only the standard library. No prediction, execution or remote input.
"""
import gzip
from hashlib import sha256
import json
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np
from scipy.optimize import milp, LinearConstraint


HERE = Path(__file__).resolve().parent / "columns64"
PINS = json.loads((HERE / "hashes.json").read_bytes())["full"]


def check(ok):
    if not ok:
        raise ValueError("archive or integer solution mismatch")


def raw(name):
    data = gzip.decompress((HERE / 'full' / name).read_bytes())
    check(sha256(data).hexdigest() == PINS[name.removesuffix('.gz')])
    return data


def rows(name):
    return [json.loads(r) for r in raw(name+'.jsonl.gz').splitlines()]


def check_inputs():
    action, report, history = rows('owner'), rows('receiver'), rows('observed')
    lanes = json.loads(raw('plan.json.gz'))['lanes']
    check(len(lanes) == len(history) == 1800 and len(action) == len(report) == 3600)
    return lanes, action, report, history


def calculate(grant, mode, lane, own, recv, obs):
    # mode 1 observes all processing, mode 2 only on delivered updates.
    # An owner fact is the approved recipient rather than an observed document.
    groups=defaultdict(Counter)
    for i,k in enumerate(lane):
        a,b=own[2*i+k],recv[2*i+k]
        src=obs[i]['input'][k]
        update=obs[i]['updates'][k]
        check(a['attempt']==b['attempt']==src['attempt'])
        ids=src['accounts']
        fields=tuple(update['message']['columns']) if update else ()
        delta=[len(t)-n for t,n in zip(b['rows'],b['prior']['after'])]
        check(len(delta)==5 and delta.count(0)==4 and max(delta) in (1,32))
        op=1+delta.index(max(delta))
        target=ids.index(a['chain'][-1])
        dest=ids.index(src['request']['destination'])
        check(b['units'][dest]==1 and sum(b['units'])==1)
        facts=[]
        for e in src['events']:
            check(e['attempt']==src['attempt'] and e['received']<src['cut'])
            value=tuple(e['value'] or [])
            if e['source'] in ('route','budget'):
                value=tuple(sorted(ids.index(j) for j in value))
            facts.append((e['source'],e['version'],value))
        doc=tuple(sorted(facts))
        tag=op if mode==1 or mode==2 and update else 0
        groups[dest,doc,fields,target if grant else -1,tag][0 if target==dest else op]+=1
    # Each variable counts how many cells with this histogram emit a
    # given singleton. Unallocated cells keep every possible phase.
    mix=Counter(tuple(c[j] for j in range(6)) for c in groups.values())
    check([sum(c[j]*n for c,n in mix.items()) for j in range(6)] == [600]+[240]*5)
    A=[]
    cost=[]
    for h,c in enumerate(mix):
        for j in range(6):
            row=list(c)
            row[j]=0
            A.append(row+[int(a==h) for a in range(len(mix))])
            cost.append(-c[j])
    cap=[30,12,12,12,12,12]+list(mix.values())
    a=np.asarray(A).T
    r=milp(cost,integrality=1,constraints=LinearConstraint(a,ub=cap),options={'mip_rel_gap':0})
    check(r.success and r.mip_gap==0)
    x=np.rint(r.x).astype(int)
    check((a@x<=cap).all() and (x>=0).all())
    return len(groups),int(-np.dot(cost,x))


if __name__ == '__main__':
    data=check_inputs()
    for owner,handling,want in [(0,0,(180,360)),(1,0,(315,768)),(0,1,(585,1224)),
                                (1,1,(810,1800)),(1,2,(630,1514))]:
        got=calculate(owner,handling,*data)
        check(got==want)
        print('owner',owner,'processing',handling,'groups and optimum',got)
