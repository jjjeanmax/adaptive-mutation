"""Reconstruct the information bound in 429B, without threads, SQLite or clocks.

Exactly 24 copies of each pair. The two workers have disjoint ownership at
application, so reversing their application order preserves both outcomes.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = ('base', 'repeat', 'dual', 'early', 'late', 'cancel', 'late_cancel',
         'missing_grant', 'missing_receipt', 'outage', 'stale', 'stale_only',
         'changed', 'current', 'continuation', 'split')


def check(ok):
    if not ok:
        raise ValueError('inconsistent 429B aggregate or reconstruction')


def reconstruct(case, first):
    # "first" is the original recipient, never queue position or a feature.
    rev = 3 if case == 'changed' else 2
    replicas = {'current': (2,2), 'continuation': (2,1)}.get(case,(1,1))
    own,other = ((1,2) if first else (2,1)) if case == 'split' else (3,3)
    need = rev,replicas,(2,own),(2,other),True
    generation = 2 if case in ('early','cancel','stale','stale_only') else 1
    initial = 3 if first else 0
    if case in ('continuation','split'):
        mask = 1 if first else 2
    elif case == 'cancel':
        mask = 0
    else:
        mask = 3-initial if generation==2 else initial
    grant = generation,mask
    if case in ('stale','stale_only'):
        grant = 1,initial
    elif case in ('missing_grant','outage'):
        grant = None
    receipt = None if case in ('missing_receipt','outage','stale_only') else (generation,mask)
    # Independent description of the final updates. Never part of any key.
    if case in ('cancel','late_cancel','current','changed'):
        used = False
    elif case in ('early','late','stale','stale_only','continuation'):
        used = not first
    elif case=='split':
        used = True
    else:
        used = first
    return need, generation, grant, receipt, used


def verify_case(counts, case, rows, repeats):
    # Reconstruct every nontemporal result of the three ownership rules
    # whose information sets are relevant to the bound.
    totals = defaultdict(Counter)
    for (rev,replicas,local,_,_), generation, grant, receipt, used in rows:
        cells = {i for i in range(2) if replicas[i]<rev and local[0]==rev and local[1]&(1<<i)}
        for rule,messages in [('grant',[grant]),('receipt',[receipt]),('joined',[grant,receipt])]:
            fresh = {msg[1] for msg in messages if msg and msg[0]==generation}
            check(len(fresh)<=1)
            owner = next(iter(fresh),None)
            predicted = None if owner is None else any(owner & (1<<i) for i in cells)
            miss = predicted is not None and predicted!=used
            totals[rule].update(n=1,applied=int(used),correct=int(predicted is used),
                                unknown=int(predicted is None),error=int(miss),
                                fp=int(miss and not used),fn=int(miss and used),
                                dual=int(case=='dual' and used))
    for rule, fields in totals.items():
        check(all(counts[rule+'/'+case][k]==n*repeats for k,n in fields.items()))


def bound(groups):
    pairs = [(row[True],row[False]) for row in groups.values()]
    n = sum(p+q for p,q in pairs)
    check(n==768 and sum(p for p,q in pairs)==312)
    # A binary prediction for the minority can never dominate a majority
    # prediction. Abstaining yields zero hits and zero errors in the group.
    best = [0]*(n//20+1)
    for pos,neg in pairs:
        cost,hits = sorted((pos,neg))
        for budget in range(n//20,cost-1,-1):
            best[budget] = max(best[budget], best[budget-cost]+hits)
    return dict(classes=len(pairs),mixed=sorted((p,q) for p,q in pairs if p and q),
                zero=best[0],five_percent=best[-1],unlimited=sum(max(x) for x in pairs))


def verify():
    seal = json.loads((HERE/'seal429b.json').read_text(encoding='utf8'))
    results = json.loads((HERE/'results429b.json').read_text(encoding='utf8'))
    check(results['seal']==seal and seal['blocks']==384 and seal['repeats']==24)
    counts = results['counts']
    tables = defaultdict(lambda:defaultdict(Counter))
    for case in CASES:
        rows = [reconstruct(case, first) for first in (True,False)]
        verify_case(counts,case,rows,seal['repeats'])
        for need,gen,grant,receipt,used in rows:
            for name,key in [('packet',(need,grant)),('packet_generation',(need,grant,gen)),
                             ('dispatch',(need,gen,grant,receipt))]:
                tables[name][key][used] += seal['repeats']
    for rule in ('grant','receipt','joined'):
        for field in ('n','applied','correct','unknown','error','fp','fn','dual'):
            check(sum(counts[rule+'/'+case][field] for case in CASES)==counts[rule+'/all'][field])
    return {name:bound(groups) for name,groups in tables.items()}


if __name__=='__main__':
    print(verify())
