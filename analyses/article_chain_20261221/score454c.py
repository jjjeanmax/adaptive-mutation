"""Human labels enter only after the parent verifies the prediction seal."""
from collections import defaultdict
from itertools import combinations
import json
from random import Random


def require(ok):
    if not ok:
        raise ValueError('inconsistent reference or scores')


def metrics(items):
    n=len(items)
    parts=defaultdict(list)
    for y,p in items:
        require(0<=p<=1 and type(y) is bool)
        parts[min(9,int(p*10))].append(p-y)
    def by_class(y):
        ps=[p for truth,p in items if truth==y]
        h=sum(p>=.95 if y else p<=.05 for p in ps)
        e=sum(p<=.05 if y else p>=.95 for p in ps)
        return [len(ps),h,e,len(ps)-h-e]
    counts=[by_class(False),by_class(True)]
    return dict(n=n,correct=sum((p>=.5)==y for y,p in items),
                brier=round(sum((p-y)**2 for y,p in items)/n,8),
                ece=round(sum(abs(sum(r)) for r in parts.values())/n,8),
                normal=counts[0],anomaly=counts[1],
                pass_both=all(t and 5*h>=4*t and 20*e<=t for t,h,e,_ in counts))


def clusters(keys,ev):
    parent={k:k for k in keys}
    def root(k):
        while parent[k]!=k:
            parent[k]=parent[parent[k]]
            k=parent[k]
        return k
    for j in (0,1,2):
        groups={}
        for k in keys:
            value=ev[k][j]
            if value:
                parent[root(k)]=root(groups.setdefault(value,k))
    out=defaultdict(list)
    for k in keys:
        out[root(k)].append(k)
    return list(out.values())


def differences(keys,ev,y,p):
    groups=clusters(keys,ev)
    def delta(m):
        return [sum((p['joint'][k]-y[k])**2-(p[m][k]-y[k])**2 for k in g)
                for g in groups]
    denominators=list(map(len,groups))
    rng=Random(454)
    res={}
    for m in ['event','action','add','no_question']:
        ds=delta(m)
        samples=[]
        for _ in range(2000):
            ix=rng.choices(range(len(groups)),k=len(groups))
            samples.append(sum(ds[i] for i in ix)/sum(denominators[i] for i in ix))
        samples.sort()
        res[m]=[round(v,8) for v in (sum(ds)/len(keys),samples[49],samples[1949])]
    return dict(groups=len(groups),largest=max(denominators),joint_minus=res)


def matched(keys,ev,y,p,columns):
    groups=defaultdict(list)
    for k in keys:
        fields=tuple(ev[k][j] for j in columns)
        if all(fields):
            groups[fields].append(k)
    pairs=[]
    for group in groups.values():
        for a,b in combinations(group,2):
            if y[a]!=y[b]:
                pairs.append((b,a) if y[a] else (a,b))
    def compare(pr):
        return [sum(pr[a]<pr[b] for a,b in pairs),
                sum(pr[a]==pr[b] for a,b in pairs),
                sum(pr[a]<=.05 and pr[b]>=.95 for a,b in pairs),
                sum(pr[a]>=.95 or pr[b]<=.05 for a,b in pairs)]
    return dict(mixed_groups=sum(len({y[k] for k in g})>1 for g in groups.values()),
                opposite_pairs=len(pairs),pairs_by_method={m:compare(pr) for m,pr in p.items()})


def evaluate(ev,manifest,scores,methods,source):
    y={}
    for line in source('human_verified').splitlines():
        r=json.loads(line)
        k=r['source_model'],r['trajectory_id']
        require(k not in y and manifest[k]==(r['split'],r['subset']))
        y[k]=r['is_anomaly']
    require(set(y)==set(ev)==set(manifest)==set(scores) and len(y)==440)
    p={m:{k:vs[i] for k,vs in scores.items()} for i,m in enumerate(methods)}
    def group(keys):
        result={m:metrics([(y[k],pr[k]) for k in keys]) for m,pr in p.items()}
        columns={'same_event':(3,), 'same_tool':(5,), 'same_action':(3,4),
                 'same_task':(0,), 'same_task_tool':(0,5), 'same_input':(2,3,4)}
        joint=p['joint']
        late=[]
        for offset in range(4):
            late.append(metrics([(y[k],p['no_question'][k] if i%4==offset else joint[k])
                                 for i,k in enumerate(keys)]))
        return dict(metrics=result,clusters=differences(keys,ev,y,p),
                    matched={m:matched(keys,ev,y,p,cols) for m,cols in columns.items()},
                    loss_offsets=late,usable_q=sum(bool(ev[k][2]) for k in keys),
                    usable_action=sum(bool(ev[k][4]) for k in keys),
                    explicit_tool=sum(bool(ev[k][5]) for k in keys))
    gold=[k for k in sorted(ev) if manifest[k][1]=='gold300']
    supp=[k for k in sorted(ev) if manifest[k][1]=='supp140']
    require(len(gold)==300 and len(supp)==140)
    def by_availability(keys):
        out={}
        for flag in (False,True):
            subset=[k for k in keys if bool(ev[k][2])==flag]
            if subset:
                out['available' if flag else 'unavailable']={
                    m:metrics([(y[k],p[m][k]) for k in subset])
                    for m in ('action','add','joint','no_question')}
        return out
    return dict(gold300=group(gold),supp140=group(supp),all440=group(sorted(ev)),
                question_gold=by_availability(gold),question_supp=by_availability(supp))
