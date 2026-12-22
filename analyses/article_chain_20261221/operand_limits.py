"""Paired fault replays and arithmetic upper bounds on a specific, sealed fixture."""
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path
import argparse
import json
import sys

if __package__:
    from . import verify_operand as source
else:
    import verify_operand as source

sys.path.insert(0,str(source.ROOT.parents[2]))
from workflow_phase_review.task_operand import decide

dep = source.dep
PHASES = dep.PHASES
HERE = Path(__file__).resolve().parent


def caps(histogram):
    # For any singleton assignment of group i to p, the number of p hits
    # earned is n_ip but at least n_ir errors on r are charged for r != p.
    # The same inequality applies to fractional assignments with that integer budget.
    rows = list(histogram.values())
    result = {}
    for p in PHASES:
        bounds = []
        for r in PHASES:
            if r == p:
                continue
            limit = sum(row[r] for row in rows)//20
            for weight in {Fraction(row[p],row[r]) for row in rows if row[r]} | {Fraction(0)}:
                objective = weight*limit + sum(max(0,row[p]-weight*row[r]) for row in rows)
                bounds.append((objective,r,weight,limit))
        cap, other, weight, budget = min(bounds)
        n = sum(row[p] for row in rows)
        result[p] = dict(operations=n, target=(4*n+4)//5, cap=int(cap), competing=other,
                         exclusion_budget=budget, weight=[weight.numerator,weight.denominator],
                         upper_bound=[cap.numerator,cap.denominator])
    return dict(distinct=len(rows), ambiguous_groups=sum(len(row)>1 for row in rows),
                single_label_ceiling=sum(max(row.values()) for row in rows), bounds=result)


def exact_budget(histogram):
    # A non-singleton can be enlarged to the full set without losing a hit.
    # A single-role group can always be labelled correctly at no cost.
    totals = sum(histogram.values(),Counter())
    budgets = [totals[p]//20 for p in PHASES]
    pure = Counter()
    ambiguous = []
    for row in histogram.values():
        if len(row)==1:
            pure.update(row)
        else:
            ambiguous.append(tuple(row[p] for p in PHASES))
    # For each attainable exclusion vector keep four *separate* optima
    # (total, q0, q3, q5). No assumption they are attained by one rule.
    best = {(0,0,0):(sum(pure.values()),*(pure[p] for p in PHASES))}
    for a,b,c in ambiguous:
        grown = best.copy()
        for (u,v,w),(total,x,y,z) in best.items():
            for n,ex,score in (
                    (a,(u,v+b,w+c),(total+a,x+a,y,z)),
                    (b,(u+a,v,w+c),(total+b,x,y+b,z)),
                    (c,(u+a,v+b,w),(total+c,x,y,z+c))):
                if not n or any(i>j for i,j in zip(ex,budgets)):
                    continue
                prev = grown.get(ex)
                grown[ex] = score if prev is None else tuple(map(max,prev,score))
        best = grown
    total,*by_role = map(max,zip(*best.values()))
    return dict(most_total=total, separately=dict(zip(PHASES,by_role)),
                pure_hits=sum(pure.values()), budgets=dict(zip(PHASES,budgets)))


def fault_sweep(files, frozen, points):
    calls = dep.reconcile(files,frozen,schema=source.SCHEMA,policies=source.POLICIES)
    tests = Counter()
    for line in files['predictions.jsonl'].splitlines():
        p = dep.parse(line)
        key = (p['index'],p['slot'])
        ref = points[key]['mask']
        src,worker,audit = (calls[key][k] for k in ('source','worker','audit'))
        identity = {k:p[k] for k in ('session','task','version','operation')}

        def forecast(packet):
            return decide(identity,src,worker,packet,p['tick_ns'],dep.TTL)

        dep.require(dep.same(dict(p,**forecast(audit)),p),'archived decision failed replay')
        ids = src['reply']['row_ids']
        for field in ('key_origin','value_origin'):
            swapped = dict(audit['reply'])
            swapped[field] = ids[1-ids.index(swapped[field])]
            result = forecast(dict(audit,reply=swapped))
            tests['attempts'] += 1
            if len(result['masks'])>1:
                tests['inconsistent'] += 1
                dep.require(not result['allow']['origin'],'inconsistent row authorized')
            else:
                dep.require(ref not in result['masks'],'swap left dependency unchanged')
                tests['undetected'] += 1
                tests['released_dependent'] += int(result['allow']['origin'] and ref!=0)
                tests['held_independent'] += int(not result['allow']['origin'] and ref==0)
                tests['still_held_dependent'] += int(not result['allow']['origin'] and ref!=0)
        for label,record in [('missing',None),('late',dict(audit,arrived_ns=p['tick_ns'])),
                             ('other_task',calls[key[0],key[1]^1]['audit'])]:
            result = forecast(record)
            dep.require(result['masks']==list(range(4)) and result['phases']==list(PHASES)
                        and not result['allow']['origin'],'unsupported row authorized')
            tests[label+'_withheld'] += 1
    return dict(tests)


def report():
    _,points = dep.inspect_archive(source.ROOT,source.INDEX,plan=source.PLAN,
                                   schema=source.SCHEMA,policies=source.POLICIES,trace=source.trace)
    _,frozen,files = dep.load(source.ROOT,source.INDEX,plan=source.PLAN)
    groups = {name:defaultdict(Counter) for name in ('mask','snapshot','task_history','session_history')}
    for (i,s),row in sorted(points.items()):
        def observation(t):
            r = points[i,t]
            return tuple(r['page'][1]),tuple(r['masks']),tuple(r['output'])
        groups['mask'][tuple(row['masks'])][row['phase']] += 1
        groups['snapshot'][observation(s)][row['phase']] += 1
        groups['task_history'][tuple(observation(t) for t in range(s%2,s+1,2))][row['phase']] += 1
        groups['session_history'][tuple(observation(t) for t in range(s+1))][row['phase']] += 1
    scores = {name:caps(hist) for name,hist in groups.items()}
    for name in groups:
        scores[name]['deterministic'] = exact_budget(groups[name])
        for p,n in scores[name]['deterministic']['separately'].items():
            dep.require(n<=scores[name]['bounds'][p]['cap'],'upper bound violated')
    return dict(index=source.INDEX, groups=scores, faults=fault_sweep(files,frozen,points),
                scope='Offline single-field substitutions. Available content only. Opaque keys, clocks, '
                      'scenario index and hidden role are excluded. Bounds refer only to this fixture.')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    result = report()
    if parser.parse_args().verify:
        dep.require(dep.same(result,dep.parse((HERE/'operand_limits.json').read_bytes())), 'limits differ')
        print('OK 1944 original decisions, 3888 field substitutions, 5832 absence or binding controls')
    else:
        print(json.dumps(result,indent=2,sort_keys=True))
