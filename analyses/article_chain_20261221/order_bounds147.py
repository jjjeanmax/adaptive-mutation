"""Passive archive sensitivity. No estimator input, relabeling, or new timing.

Count admissible placements of the change, not schedules of all events.
The hidden placement is shared by all requests at a given timestamp.
A weakened constraint incurs unit cost per affected timestamp group.
"""
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
from math import prod
from pathlib import Path
import sys

import order143
import reference_order146 as audit
from scored143c import TRACE, trial, p, read, save, digest, check, HERE, ref
from score138 import clock

ORDER = 'e7e9b91988fdd5d07dc62fca18b7ad3971dfb892bb3ce411fcff9bfdd1f16551'
Q = range(6)


def measure(q, mask):
    check(type(q) is int and q in Q and type(mask) is int and 0<mask<64)
    return 1, int(mask==1<<q), int(not mask & (1<<q))


def passed(row):
    n,right,excluded = row
    return n>0 and 5*right>=4*n and 20*excluded<=n


def impact(rows, phase):
    parts = [measure(q,mask) for q,mask in rows if phase is None or q==phase]
    return tuple(sum(t[i] for t in parts) for i in range(3))


def options(rows, returns, phase):
    # All registrations at this stamp return at this stamp in this archive.
    # Earlier registrations returning now precede every registration now.
    # Under the return assumption at least one such return precedes change.
    n = len(rows)
    check(1<=n<=returns<=2 and len({(i,j) for i,j,_ in rows})==1)
    check(all(i!=j and i in Q and j in Q for i,j,_ in rows))
    for k in range(n+1):
        contribution = impact([(a if j<k else b,m) for j,(a,b,m) in enumerate(rows)],phase)
        yield contribution,int(k+returns-n<1)


def attainable(fixed, groups, phase):
    # Minimum number of weakened groups per jointly attainable (N,R,E).
    states = {impact(fixed,phase):0}
    for rows,r in groups:
        changes = {}
        for v,cost in options(rows,r,phase):
            changes[v] = min(changes.get(v,cost),cost)
        if changes=={(0,0,0):0}:
            continue
        new = {}
        for (n,x,y),cost in states.items():
            for (dn,dx,dy),extra in changes.items():
                key = n+dn,x+dx,y+dy
                new[key] = min(new.get(key,cost+extra),cost+extra)
        states = new
    return states


def describe(states):
    values = set(states)
    check(values and all(n>0 and x+y<=n for n,x,y in values))
    def extremes(seq):
        return [min(seq),max(seq)]
    out = {k:extremes([v[i] for v in values]) for i,k in enumerate(('n','right','excluded'))}
    for i,k in ((1,'right_rate'),(2,'excluded_rate')):
        out[k] = list(map(str,extremes([Fraction(row[i],row[0]) for row in values])))
    out['all_pass'] = all(map(passed,values))
    out['some_pass'] = any(map(passed,values))
    return out


def bounds(states):
    def failure(predicate):
        bad = [(penalty,counts) for counts,penalty in states.items() if predicate(*counts)]
        if not bad:
            return None
        k,witness = min(bad)
        return dict(cost=k, example=list(witness))
    return dict(clock=describe(states),
                returns=describe(v for v,k in states.items() if not k),
                failure=failure(lambda n,x,y:not passed((n,x,y))),
                low_right=failure(lambda n,x,y:5*x<4*n),
                high_exclusions=failure(lambda n,x,y:20*y>n))


def enumerate_orders(fixed, groups, phases, conditional, expected):
    """Independent direct enumeration. No use of options or attainable.

    For a serial participant, a single return must be before change.
    With two returns there are two possible positions after a return.
    """
    sub = [(rows,r) for rows,r in groups if any(q in rows[0][:2] for q in phases)]
    ranges = []
    for rows,r in sub:
        if conditional:
            ranges.append([len(rows)] if r==1 else [len(rows)-1,len(rows)])
        else:
            ranges.append(range(len(rows)+1))
    hits, failures = Counter(), Counter()
    seen = {q:{} for q in phases}
    baseline = {q:list(impact(fixed,q)) for q in phases}
    for cuts in product(*ranges):
        totals = {q:base.copy() for q,base in baseline.items()}
        cost = 0
        for (rows,r),cut in zip(sub,cuts,strict=True):
            if cut==0 and r==len(rows):
                cost += 1
            for j,(old,current,mask) in enumerate(rows):
                chosen = old if j<cut else current
                if chosen in totals:
                    item = totals[chosen]
                    item[0] += 1
                    item[1] += int(mask==1<<chosen)
                    item[2] += int(not mask & (1<<chosen))
        hit = True
        for q,(n,x,y) in totals.items():
            hit &= x>=(4*n+4)//5 and y<=n//20
            key = n,x,y
            seen[q][key] = min(seen[q].get(key,cost),cost)
        hits[cost] += 1
        failures[cost] += int(not hit)
    for q in phases:
        check(seen[q]=={s:k for s,k in expected[q].items() if not conditional or k==0})
    return dict(groups=len(sub), patterns=hits.total(), fail=failures.total(),
                by_cost={str(k):[hits[k],failures[k]] for k in sorted(hits)})


def common(run, refs, counts):
    """Extra clock checks. A nested return alone cannot order outer acceptance."""
    direct = [e for e in run['events'] if e['source']=='http' and e['target']!='peer'
              and e['received_s']<run['observation_end_s']]
    links,used = defaultdict(list),Counter()
    for e in run['events']:
        links[e['request_id']].append(e)
        if e['source']=='flow':
            used[e['downstream_request_id']] += 1
    rotations = {e['request_id']:e for e in run['public_session_rotations']}
    check(len(rotations)==len(run['public_session_rotations']))
    returns = defaultdict(list)
    for x,e in zip(refs,direct,strict=True):
        at,due,actor,current,prev,tied,_,_,_,back = x
        counts['slack'] += int(at<due)
        if actor=='agent':
            returns[back].append(at)
        if current==prev:
            continue
        check(actor=='agent' and tied and at==due==back)
        group,nested = order143.linked(e,links,used)
        check(all(clock(y['occurred_s'])==clock(y['received_s'])==at for y in group))
        counts['nested'] += int(bool(nested))
        counts['earlier_nested'] += int(any(clock(y['received_s'])<at for y in nested))
        if e['request_id'] in rotations:
            r = rotations[e['request_id']]
            check(clock(r['time_s'])==at and r['target_scope_id']==e['target_scope_id']
                  and r['before_session_id']==e['server_session_before_id']
                  and r['after_session_id']==e['server_session_after_id'])
            counts['same_clock_rotation'] += 1
        counts['window_boundary'] += int(any(clock(z['end_s'])==at for z in run['online']['features']))
    for change in run['truth'][1:]:
        stamp = clock(change['time_s'])
        if stamp>=clock(run['observation_end_s']):
            continue
        starts = returns[stamp]
        check(starts==sorted(starts) and 1<=len(starts)<=2 and max(starts)<=stamp)
        counts['changes'] += 1
        counts['return_only'] += int(max(starts)<stamp)
    return returns


def datasets(root, data, counts):
    fixed = defaultdict(list)
    groups = defaultdict(list)
    signs = defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        tags = audit.ordering(run)
        returns = common(run,refs,counts)
        for mode in trial.MODES:
            key = f'256/{mode}/{i}/0'
            masks = p.unpack(data['batches'][key][1])
            local = defaultdict(list)
            for x,tag,(mask,b) in zip(refs,tags,masks,strict=True):
                at,due,_,current,prev = x[:5]
                check(mask==b)
                signs[mode]['slack_right'] += int(at<due and mask==1<<current)
                for name,q in (('primary',current),('ordered',prev if tag=='before' else current)):
                    signs[mode][name+'_right'] += int(mask==1<<q)
                    signs[mode][name+'_excluded'] += int(not mask&(1<<q))
                if tag=='apart':
                    fixed[mode].append((current,mask))
                else:
                    local[at].append((prev,current,mask))
            for stamp,rows in local.items():
                check(len(rows)==returns[stamp].count(stamp))
                groups[mode].append((rows,len(returns[stamp])))
    check(i==11 and counts['changes']==108 and counts['return_only']==10)
    return fixed,groups,signs


def run_audit(root):
    audit.provenance(root)
    check(digest(HERE/'times143c.json')==TRACE and digest(HERE/'reference_order146.json')==ORDER)
    data = read('times143c')
    check(data['pins']==trial.pins() and data['seed']==trial.SEED)
    recorded = read('reference_order146')['groups']
    counts = Counter()
    fixed,groups,signs = datasets(root,data,counts)
    by_mode = {}
    for mode in trial.MODES:
        base,g = fixed[mode],groups[mode]
        check(len(base)==5983 and len(g)==98 and sum(len(b) for b,r in g)==105)
        for view in ('primary','ordered'):
            row = recorded[f'{mode}/{view}/all']
            check(all(row[field]==signs[mode][view+'_'+field] for field in ('right','excluded')))
        states = {q:attainable(base,g,q) for q in (None,*Q)}
        results = {'all' if q is None else f'q{q}':bounds(tab) for q,tab in states.items()}
        tests = dict(returns=enumerate_orders(base,g,Q,True,states))
        if mode=='clean':
            for q in (4,5):
                tests[f'clock_q{q}'] = enumerate_orders(base,g,[q],False,states)
        by_mode[mode] = dict(bounds=results, checks=tests, audit=signs[mode])
    g = groups['clean']
    counts['fixed'] = len(fixed['clean'])
    counts['groups'] = len(g)
    counts['single_registration'] = sum(len(rows)==1 for rows,r in g)
    counts['tied'] = sum(len(rows) for rows,r in g)
    counts['clock_patterns'] = str(prod(len(rows)+1 for rows,r in g))
    counts['return_patterns'] = prod(r for rows,r in g)
    files = [Path(__file__),HERE/'reference_order146.py',HERE/'score138.py',HERE/'order143.py',
             HERE/'measure138.py',HERE/'scored143c.py',p.m.PUBLIC]
    return dict(pins={f.name:digest(f) for f in files},trace=TRACE,reference=ORDER,
                counts=counts, cases=by_mode)


if __name__=='__main__':
    save('order_bounds147',run_audit(Path(sys.argv[1])),sys.argv[2:])
