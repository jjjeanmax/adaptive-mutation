"""Archive-only upper bounds. The original authority DB is never an observer input."""
from collections import Counter, defaultdict
from fractions import Fraction

from ambiguity import INDEX, archive, check, inspect, limits, observation


def projections(node):
    sessions, orders, effects = archive(node)
    seen = set()
    groups = {k:defaultdict(Counter) for k in ('received','original','both','with_marker')}
    for spec, logs, refs, acks in sessions:
        rows = list(inspect(spec,logs,refs,acks,orders,effects,seen))
        inputs = (r for frame in logs for r in frame['rows'])
        for r, item in zip(inputs, rows, strict=True):
            q, probes, received = observation(r)
            original = orders[r['key'][3]]['delegated']
            for name, more in (('received',(received,)), ('original',(original,)),
                               ('both',(received,original)), ('with_marker',(received,original,r['mark']))):
                groups[name][q,probes,*more][item['truth']] += 1
    return groups


def ordinary_ceiling(cells):
    """Fractional upper bound for correct q0 when each incident role may lose 5%.

    Drop all other constraints. A q0 singleton with probability p on a cell
    with (a,b) examples gains a*p correct and excludes b*p of the other role.
    Spend each role budget on descending a/b, splitting the last cell.
    """
    base = 0
    totals, mixed = Counter(), defaultdict(list)
    for (q,*_),counts in cells.items():
        check(q in ('q1','q2','q3','q4','q5') and set(counts) <= {'q0',q} and
              counts and all(type(v) is int and v>0 for v in counts.values()),'invalid cell')
        totals.update(counts)
        a,b = counts.get('q0',0),counts.get(q,0)
        if b == 0:
            base += a
        elif a:
            mixed[q].append((Fraction(a,b),b))
    best = Fraction(base)
    for q,items in mixed.items():
        budget = Fraction(totals[q],20)
        for rate,size in sorted(items,reverse=True):
            used = min(budget,size)
            best += rate*used
            budget -= used
    return base,best,Fraction(4*totals['q0'],5)


def minimum_splits(cells):
    """Best possible cost of a new signal that isolates individual records perfectly.

    One mixed cell per mechanism. After isolating x ordinary and y incident
    records the remaining cell gets either both roles or just q0. Returning
    only the other role is dominated if its pure cells already suffice.
    """
    pure, mixed = Counter(), {}
    for (q,*_),counts in cells.items():
        if len(counts)==1:
            pure.update(counts)
        else:
            check(q not in mixed and set(counts)=={'q0',q},'one pair per mechanism required')
            mixed[q] = counts['q0'],counts[q]
    required = (4*(pure['q0']+sum(a for a,b in mixed.values()))+4)//5
    dp = {min(required,pure['q0']):0}
    for q,(a,b) in mixed.items():
        total = pure[q]+b
        check(5*pure[q]>=4*total,'insufficient pure support')
        # Leave the remainder ambiguous: cost x for x correct q0.
        # Call it ordinary: isolate at least b - floor(total/20) incident rows.
        costs = list(range(a+1))
        costs[a] = min(a,max(0,b-total//20))
        updated = {}
        for have,paid in dp.items():
            for added,cost in enumerate(costs):
                n = min(required,have+added)
                updated[n] = min(updated.get(n,paid+cost),paid+cost)
        dp = updated
    return dp[required]


if __name__ == '__main__':
    for node in INDEX:
        for name,cells in projections(node).items():
            print(node,name,*limits(cells),*ordinary_ceiling(cells))
            if name in ('original','both'):
                print('minimum perfect individual splits',minimum_splits(cells))
