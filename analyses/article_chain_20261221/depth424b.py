"""Oracle feasibility bounds, never a deployable prediction rule. Known labels ONLY here."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture403 import c, records, require


def observations(loss):
    for (name,key,lines),(name2,key2,truth) in zip(records(),records(True),strict=True):
        require((name,key)==(name2,key2))
        shift = sha256(('403/'+key).encode()).digest()[0]
        for line,labels in zip(lines,truth,strict=True):
            require(len(line)==len(labels))
            yield [(op,None if loss and (i+shift)%32<4 else code,q,int(i>0 and q!=labels[i-1]))
                   for i,((_,op,code),q) in enumerate(zip(line,labels,strict=True))]


def partition(data,depth):
    # No rank, label, clock or implicit switch flag in the feature.
    groups = {}
    for line in data:
        history = ()
        for op,code,q,switch in line:
            key = history,op
            if key not in groups:
                groups[key] = [0]*12
            row = groups[key]
            row[q] += 1
            if switch:
                row[6+q] += 1
            if depth:
                history = (*history[-(depth-1):],(op,code)) if depth>1 else ((op,code),)
    return list(groups.values())


def decide(rows,mode):
    use = {'all':slice(0,6),'changes':slice(6,12),'both':slice(0,12)}[mode]
    totals = [sum(col) for col in zip(*rows,strict=True)][use]
    n = len(totals)
    goal = [(4*x+4)//5 for x in totals]
    cap = [x//20 for x in totals]
    certain = [0]*n
    conflicts = []
    for row in rows:
        f = row[use]
        active = sorted({i%6 for i,count in enumerate(f) if count})
        if len(active)==1:
            certain = [u+v for u,v in zip(certain,f,strict=True)]
        elif active:
            conflicts.append((f,active))
    # Groups with identical count vectors can be pooled by integer multiplicity.
    bag = Counter(tuple(f) for f,_ in conflicts)
    info = dict(groups=len(conflicts),profiles=len(bag),totals=totals,
                required=goal,cap=cap,certain=certain)
    if all(t>=g for t,g in zip(certain,goal,strict=True)):
        return dict(**info,feasible=True,proof='pure',exact=certain,excluded=[0]*n)
    options = []
    possible = certain.copy()
    for j,f in enumerate(bag):
        for q in sorted({i%6 for i,v in enumerate(f) if v}):
            hits = [v if i%6==q else 0 for i,v in enumerate(f)]
            losses = [v-h for v,h in zip(f,hits,strict=True)]
            if any(v>m for v,m in zip(losses,cap,strict=True)):
                continue
            possible = [a+bag[f]*h for a,h in zip(possible,hits,strict=True)]
            options.append((j,bag[f],hits,losses))
    if any(v<g for v,g in zip(possible,goal,strict=True)):
        return dict(**info,feasible=False,proof='individual_cap',upper=possible)
    # A per-phase upper bound relaxing integrality and competition for each group.
    # For every other phase p, use its remaining allowance on the most
    # favourable ratio of correct q to excluded p. Take the smallest bound.
    from fractions import Fraction
    best,limits = [],[]
    for i in range(n):
        choices = []
        for p in range(n):
            free = certain[i]
            pairs=[]
            for _,amount,h,e in options:
                if not h[i]:
                    continue
                if not e[p]:
                    free += amount*h[i]
                else:
                    pairs.append((Fraction(h[i],e[p]),amount*e[p]))
            budget=cap[p]
            for rate,cost in sorted(pairs,reverse=True):
                used = min(budget,cost)
                free += used*rate
                budget -= used
            choices.append(int(free))
        best.append(min(choices))
        limits.append(choices.index(best[-1]))
    if any(v<g for v,g in zip(best,goal,strict=True)):
        return dict(**info,feasible=False,proof='fractional_cap',upper=best,limiting=limits)
    # Remaining cases. Only branch on genuinely conflicting observable groups.
    m = np.zeros((2*n+len(bag),len(options)),dtype=np.int64)
    for k,(j,_,hits,losses) in enumerate(options):
        m[:n,k] = [-v for v in hits]
        m[n:2*n,k] = losses
        m[2*n+j,k] = 1
    ub = np.asarray([t-g for t,g in zip(certain,goal,strict=True)]+cap+list(bag.values()),dtype=np.int64)
    out = milp(np.zeros(len(options)),integrality=1,bounds=Bounds(0,np.inf),
               constraints=LinearConstraint(m,-np.inf,ub),options={'time_limit':30})
    if out.status==2:
        return dict(**info,feasible=False,proof='milp')
    require(out.status==0)
    x = np.rint(out.x).astype(np.int64)
    require(min(x)>=0 and np.all(m@x<=ub))
    y=m@x
    return dict(**info,feasible=True,proof='integer_checked',
                exact=[t-int(z) for t,z in zip(certain,y[:n],strict=True)],
                excluded=y[n:2*n].tolist())


def compute(loss):
    data = list(observations(loss))
    result=defaultdict(dict)
    for depth in range(65):
        rows = partition(data,depth)
        for tag in ('all','changes','both'):
            if depth and list(result[tag].values())[-1]['feasible']:
                continue
            x = decide(rows,tag)
            result[tag][str(depth)] = x
            print(loss,depth,tag,x['proof'],x['feasible'],x.get('upper',''),flush=True)
        if all(list(s.values())[-1]['feasible'] for s in result.values()):
            return dict(result)
    raise RuntimeError('extend depth search')


if __name__=='__main__':
    c.verify_or_write('depth424b.json',{arm:compute(arm=='loss') for arm in ('full','loss')})
