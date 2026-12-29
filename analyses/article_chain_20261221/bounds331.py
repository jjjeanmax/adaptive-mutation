"""Retrospective ideal information requirement. This is never an estimator input."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score323b

PHASES = (0,3,5)
TOTAL = (560,200,200)
MINIMUM = (448,160,160)
LIMIT = (28,10,10)
HERE = Path(__file__).resolve().parent


def samples(origin, lag):
    table = score323b.data()
    groups = defaultdict(list)
    for (v,f,c,p,s),row in table.items():
        if p != 2:
            continue
        base = table[v,f,c,0,s]
        direct = table[v,f,c,1,s]
        key = (v,row['evidence'],row['mask'])
        assert key == (v,direct['evidence'],direct['mask'])
        t = row['origin'][origin]
        deadline = min(t+score323b.audit.LIMIT,row['read'],row['send'],
                       t+base['send']-base['origin'][origin])
        valid = t<=row['sent']<row['got']<=row['reg']
        early = valid and row['reg']<deadline
        assert early==score323b.audit.clocks(row,base,origin)['paired_send']
        groups[key].append((row['phase'],early,valid and row['reg']+lag<deadline))
    assert len(groups)==400
    types=Counter((k[-1]==63,tuple(sorted(rows))) for k,rows in groups.items())
    assert tuple(sum(n*sum(q==p for q,_,_ in rows) for (_,rows),n in types.items())
                 for p in PHASES)==TOTAL
    return types


def choices(missing, rows, mode):
    # Count timely singletons, then all exclusions (including late ones).
    zero = (0,)*6
    yield zero,0,0
    if not missing:
        for p in {q for q,_,_ in rows}:
            hit=tuple(sum(q==p==k and ok for q,ok,_ in rows) for k in PHASES)
            err=tuple(sum(q==k and q!=p for q,_,_ in rows) for k in PHASES)
            yield hit+err,0,0
    if mode=='no_channel' or (missing and mode=='no_rebind'):
        return
    # Ask on every member of this group. If late, return all six possibilities.
    hit=tuple(sum(q==k and ok for q,_,ok in rows) for k in PHASES)
    yield hit+(0,)*3,len(rows),1


def solve(types,mode,cost='calls'):
    blocks=[]
    for i,((missing,rows),n) in enumerate(types.items()):
        for metrics,calls,groups in choices(missing,rows,mode):
            blocks.append((i,n,metrics,calls,groups))
    A=np.zeros((len(types)+6,len(blocks)),dtype=np.int64)
    for j,(i,_,metrics,_,_) in enumerate(blocks):
        A[i,j]=1
        A[-6:,j]=metrics
    totals=list(types.values())
    lo=np.array(totals+list(MINIMUM)+[0]*3)
    hi=np.array(totals+list(TOTAL)+list(LIMIT))
    obj=np.array([(c*401+g if cost=='calls' else g*961+c) for _,_,_,c,g in blocks])
    upper=np.array([n for _,n,_,_,_ in blocks])
    solution=milp(obj,integrality=np.ones(len(blocks)),bounds=Bounds(0,upper),
                  constraints=LinearConstraint(A,lo,hi),options={'mip_rel_gap':0.})
    if solution.status==2:
        return None
    assert solution.success and solution.mip_gap==0
    x=np.rint(solution.x).astype(np.int64)
    assert np.all(x>=0) and np.all(x<=upper)
    m=A@x
    assert np.all(m>=lo) and np.all(m<=hi)
    assert abs(solution.fun-x@obj)<1e-5
    return dict(calls=sum(b[3]*int(v) for b,v in zip(blocks,x)),
                groups=sum(b[4]*int(v) for b,v in zip(blocks,x)),
                example_hits=m[-6:-3].tolist(),example_exclusions=m[-3:].tolist())


def compute():
    result={}
    for origin in (0,1):
        fresh=samples(origin,0)
        assert solve(fresh,'no_channel') is None
        assert solve(fresh,'no_rebind') is None
        # Sensitivity only, holding recorded timestamps outside the added delay fixed.
        for delay_ns in (0,1000,5000,10000,25000,50000,100000):
            types=samples(origin,delay_ns)
            answers={metric:solve(types,'perfect',metric) for metric in ('calls','groups')}
            result[f'{origin}/{delay_ns}']=answers
    return result


if __name__=='__main__':
    data=compute()
    p=HERE/'bounds331.json'
    if p.exists():
        assert json.loads(p.read_bytes())==data
    else:
        with p.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(data,sort_keys=True,indent=2),file=f)
    for k,item in data.items():
        print(k,[(r['calls'],r['groups']) if r else None for r in item.values()])
