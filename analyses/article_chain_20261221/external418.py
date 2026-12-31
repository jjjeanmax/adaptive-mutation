"""One real incident. Aggregate diagnostics on reconstructed METR chart coordinates only."""
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from fractions import Fraction
from pathlib import Path
from itertools import product

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from workflow_phase_link_public.metr_incident.audit import (
    read_pinned, METR_URL, METR_SHA256, study_timeline, json_assignment)
from workflow_phase_link_public.metr_incident.timing import millis, position

WORK_URL = 'https://metr.org/assets/js/workstream_chart/data.js'
WORK_PIN = '56c9d973c6277cce3c9b5febbb046530bed2791c2c3c13b24c3a7e10d89294af'
H = 3_600_000
BEFORE = 'before'
INSIDE = 'inside'
AFTER = 'after'


def check(ok):
    if not ok:
        raise ValueError('inconsistent chart or bound')


def source():
    chart,_,epoch = study_timeline(read_pinned(METR_URL,METR_SHA256))
    z = json_assignment(read_pinned(WORK_URL,WORK_PIN),'WORKSTREAM_TRAFFIC_DATA')
    start = datetime.fromisoformat(z['interval']['start_utc'])
    offset = millis((start-epoch).total_seconds())
    check(offset==48*H and z['interval']['hours']==144)
    check(start.isoformat()=='2026-07-08T00:00:00+00:00')
    check(len(z['rows'])==1772 and len(z['categories'])==7 and len(z['leaves'])==22)
    assignment, = [i for i,c in enumerate(z['categories']) if c['id']=='assignment']
    totals,seen = [[0,0,0,0] for _ in range(144)],set()
    for hour,leaf,vector in z['rows']:
        check(0<=hour<144 and 0<=leaf<22 and len(vector)==7 and (hour,leaf) not in seen)
        check(all(type(x) is int and x>=0 for x in vector))
        seen.add((hour,leaf))
        n = sum(vector)
        a = vector[assignment]
        hf = z['leaves'][leaf]['family']=='hf'
        for i,k in enumerate([n*hf,n,a*hf,a]):
            totals[hour][i] += k
    rows = [tuple(None if a[k] is None else millis(a[k])-offset
                  for k in ('read','write','hfStart','hfEnd')) for a in chart['agents']]
    return totals,rows


def fraction(totals, hour, width=1, lag=0, assignment=False):
    """The event at the start of hour h does not contribute to any used hour."""
    stop = hour-lag
    if stop<width or stop>len(totals):
        return None
    j = 2 if assignment else 0
    n,m = (sum(x[i] for x in totals[stop-width:stop]) for i in [j,j+1])
    return Fraction(n,m) if m else None


def verdict(p, majority=False):
    if p is None:
        return None
    if majority:
        return None if p==Fraction(1,2) else int(p>Fraction(1,2))
    if 20*p<=1:
        return 0
    if 20*p>=19:
        return 1
    return None


def performance(rows):
    out = Counter()
    seen = [(h,t,p) for h,t,p in rows if p is not None]
    for hour,truth,p in rows:
        k = 'in' if truth else 'out'
        out[k] += 1
        for majority in (False,True):
            pred = verdict(p, majority)
            tag = 'majority' if majority else 'tails'
            what = 'unknown' if pred is None else 'correct' if pred==truth else 'excluded'
            out[tag+'_'+k+'_'+what] += 1
    out['available'] = len(seen)
    for name in ('zero','calendar','ratio'):
        err = 0.
        for h,t,p in seen:
            value = dict(zero=0,calendar=int(h>=72),ratio=float(p))[name]
            err += (t-value)**2
        out['brier_'+name] = round(err/len(seen),8) if seen else None
    return out


def bounds(pairs):
    """Exact Pareto frontier at two separate 5% exclusion budgets.

    Each group contributes one shared prediction, even when both labels occur.
    Hit counts kept separate. An abstention always keeps both labels.
    """
    pairs = list(pairs)
    neg,pos = (sum(x[j] for x in pairs) for j in (0,1))
    u,v = neg//20,pos//20
    # Pure groups are scored perfectly. Mixed groups compete for each budget.
    a,b = sum(x for x,y in pairs if y==0),sum(y for x,y in pairs if x==0)
    state = {(0,0,a):b}
    for x,y in pairs:
        if not (x and y):
            continue
        new = state.copy()
        for (en,ep,hn),hp in state.items():
            if en+x<=u:
                k = (en+x,ep,hn)
                new[k] = max(new.get(k,0),hp+y)
            if ep+y<=v:
                k = (en,ep+y,hn+x)
                new[k] = max(new.get(k,0),hp)
        state = new
    target_neg,target_pos = (4*neg+4)//5,(4*pos+4)//5
    reachable = {(hn,hp) for (_,_,hn),hp in state.items()}
    at_neg = max((hp for hn,hp in reachable if hn>=target_neg),default=None)
    at_pos = max((hn for hn,hp in reachable if hp>=target_pos),default=None)
    return dict(n_out=neg,n_in=pos,groups=len(pairs),mixed=sum(x*y>0 for x,y in pairs),
                opposite_pairs=sum(x*y for x,y in pairs),
                out_target=target_neg,in_target=target_pos,
                best_in=max(y for _,y in reachable),best_out=max(x for x,_ in reachable),
                best_total=max(x+y for x,y in reachable),max_in_if_out=at_neg,
                max_out_if_in=at_pos,feasible=at_neg is not None and at_neg>=target_pos)


def verify_bounds():
    for groups in ([(3,9),(31,0),(0,21)],[(1,19),(58,1),(3,2),(1,3)],
                   [(3,5),(100,0),(0,200),(1,1)],[(100,1),(1,100),(30,45)]):
        b = bounds(groups)
        candidates = set()
        for actions in product((0,1,2),repeat=len(groups)):
            hits = [0,0]
            mistakes = [0,0]
            for (x,y),a in zip(groups,actions,strict=True):
                if a<2:
                    hits[a] += (x,y)[a]
                    mistakes[1-a] += (y,x)[a]
            if 20*mistakes[0]<=b['n_out'] and 20*mistakes[1]<=b['n_in']:
                candidates.add(tuple(hits))
        check(max(sum(p) for p in candidates)==b['best_total'])
        check(any(x>=b['out_target'] and y>=b['in_target'] for x,y in candidates)==b['feasible'])


def evaluate(totals,source_rows,j):
    missing = Counter()
    known = []
    for row in source_rows:
        t,lo,hi = row[j],row[2],row[3]
        group = 'unmarked' if lo is None else 'marked'
        missing[group+('_absent' if t is None else '_observed')] += 1
        if t is not None and lo is not None:
            check(hi>lo)
            known.append((t,lo,hi))
    sensitivity = {}
    for eps in (0,12_000,60_000):
        counts = Counter()
        for t,lo,hi in known:
            status = position(t,lo,hi,eps)
            counts[status] += 1
            left,right = (t-eps)//H,(t+eps)//H
            if left!=right:
                counts['cross_hour'] += 1
                l,r = (fraction(totals,h) for h in (left,right))
                counts['different_ratio'] += l!=r
                counts['different_majority'] += verdict(l,True)!=verdict(r,True)
            if left==right and status!='boundary':
                counts['stable_hour_and_label'] += 1
        sensitivity[str(eps)] = counts
    events = [(t//H,int(lo<=t<hi)) for t,lo,hi in known]
    groups = defaultdict(lambda:[0,0])
    for h,t in events:
        groups[h][t] += 1
    modes = dict(last={},prior3=dict(width=3),delayed=dict(lag=1),assignments=dict(assignment=True))
    scored = {k:[(h,y,fraction(totals,h,**options)) for h,y in events] for k,options in modes.items()}
    scored['calendar'] = [(h,y,int(h>=72)) for h,y in events]
    scored['zero'] = [(h,y,0) for h,y in events]
    common = [all(s[i][2] is not None for s in scored.values()) for i in range(len(events))]
    return dict(coverage=missing, sensitivity=sensitivity, hour_only=bounds(groups.values()),
                scores={k:performance(v) for k,v in scored.items()},
                matched={k:performance([r for r,m in zip(v,common,strict=True) if m])
                         for k,v in scored.items()})


def run():
    verify_bounds()
    totals,rows = source()
    check(len(rows)==1206)
    return dict(timeline_sha256=METR_SHA256,messages_sha256=WORK_PIN,incidents=1,
                read=evaluate(totals,rows,0),write=evaluate(totals,rows,1))


if __name__=='__main__':
    data = run()
    path = HERE/'external418.json'
    if path.exists():
        check(json.loads(path.read_bytes())==data)
    else:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    print(data['write']['hour_only'])
