"""Necessary error cost when both first-version tasks are visible.

This is a retrospective limit on the specified representation, not a classifier.
"""
from collections import Counter, defaultdict

from controls40 import PAIRS
from verify40 import AGE, PHASES, SEALS, check, load


def first_only(rows, pair):
    """No later operation, condition, label or identifier in the grouping key."""
    groups = defaultdict(Counter)
    totals = Counter()
    for i in range(0,len(rows),4):
        a,b = rows[i:i+2]
        check(a['key'][-1]==b['key'][-1]=='1' and a['key'][:2]==b['key'][:2] and
              a['mode']==b['mode'] and a['age']==b['age'],'broken envelope')
        if a['mode'] not in pair:
            continue
        totals.update((r['mode'],r['q']) for r in (a,b))
        if a['age']>=AGE:
            continue
        symbols = []
        for r in (a,b):
            op = 'q'+str(r['op'])
            roles = r['applied']['confirmed']
            check(roles in (['q0'],[op]) and r['q'] in ('q0',op),'incomplete role pair')
            match = int(roles==[op]) if r['sent_query'] else None
            symbols.append((op,r['code'],match))
        for position,r in enumerate((a,b)):
            groups[tuple(symbols),position][r['mode'],r['q']] += 1
    expected = Counter({(m,q):100 if q=='q0' else 20 for m in pair for q in PHASES})
    check(totals==expected,'first-version margins')
    for cell in groups.values():
        check(len(cell)==1 or (len(cell)==2 and len({m for m,q in cell})==2
              and len({q for m,q in cell})==2 and any(q=='q0' for m,q in cell)),
              'expected opposed reference labels')
    return list(groups.values())


def min_errors(options, required):
    """Minimum q0 losses to obtain at least required qj hits on whole cells."""
    dp = {0:0}
    for hits,errors in options:
        nxt = dp.copy()
        for before,cost in dp.items():
            after = min(required,before+hits)
            nxt[after] = min(nxt.get(after,cost+errors),cost+errors)
        dp = nxt
    return dp.get(required)


def bounds(rows,pair):
    groups = first_only(rows,pair)
    result = {}
    for mode,other in (pair,pair[::-1]):
        costs = []
        for op in PHASES[1:]:
            options = [(c[mode,op],c[other,'q0']) for c in groups if c[mode,op]]
            # Even with 20 perfect v2 hits, 32/40 requires 12 v1 hits.
            costs.append(min_errors(options,12))
        check(all(c is not None for c in costs),'insufficient timely first versions')
        # A first task has exactly one observed kind. These cells do not overlap.
        result[mode] = dict(opposing=other,by_operation=costs,cost=sum(costs),allowed=10)
    return result


if __name__=='__main__':
    for node in SEALS:
        rows = load(node)
        for pair in PAIRS:
            for m,result in bounds(rows,pair).items():
                print(node,m,result)
                check(result['cost']>result['allowed'],'no incompatibility established')
