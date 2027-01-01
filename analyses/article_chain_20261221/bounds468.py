"""Post hoc information bounds on first reads in 468. No label enters a policy.

For a fixed true class maximize correctly identified mass under the opposite
class error budget. Separate per-side bounds, including an exact integer
knapsack and a fractional relaxation. Ignore all execution costs.
"""
from collections import defaultdict, Counter
from fractions import Fraction as F
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture468 import tasks, KINDS, require


def ceiling(rows, positive):
    # A row gives the two class counts for a visible history.
    items = [(row[1-positive],row[positive]) for row in rows if row[positive]]
    cap = sum(row[1-positive] for row in rows)*F(1,20)
    remaining = cap
    best = F()
    for cost,value in sorted(items,key=lambda pair: F(pair[0],pair[1])):
        x = min(1,remaining/cost) if cost else 1
        best += x*value
        remaining -= x*cost
    return best


def exact(rows, positive):
    cap = sum(row[1-positive] for row in rows)//20
    dp = [0]*(cap+1)
    for row in rows:
        cost,value = row[1-positive],row[positive]
        for j in range(cap,cost-1,-1):
            dp[j] = max(dp[j],dp[j-cost]+value)
    return dp[-1]


def histories():
    counts = defaultdict(lambda:defaultdict(Counter))
    for key,jobs,truth,_,_,_ in tasks(False):
        for (history,dest,entry),(_,_,q) in zip(jobs,truth,strict=True):
            z = tuple(history)
            # Invariant to renaming: the only directory input used by 468
            # is missing, equal or different. No pair, difficulty or regime.
            b = None if entry is None else dest==entry
            for key2,x in [('history',z),('pooled',(z,b)),(key[1],(z,b))]:
                counts[key2][x][int(q==5)] += 1
    return {name:[(v[0],v[1]) for v in group.values()] for name,group in counts.items()}


def model(coverage, noise):
    # Full histories without a directory. Two symmetric profile groups per
    # class. Coverage and error of one extra measurement independent of
    # history conditional on class. Missingness is not a class indicator.
    rows = []
    for a,b in [(F(5,8),F(3,8)),(F(3,8),F(5,8))]:
        rows.extend([(a*(1-coverage),b*(1-coverage)),
                     (a*coverage*(1-noise),b*coverage*noise),
                     (a*coverage*noise,b*coverage*(1-noise))])
    return ceiling(rows,1)


def critical(coverage):
    # Largest tolerable error in basis points (one hundredth of a percent).
    if model(coverage,0)<F(4,5):
        return None
    low,high = 0,5000
    while low+1<high:
        mid = (low+high)//2
        if model(coverage,F(mid,10000))>=F(4,5):
            low = mid
        else:
            high = mid
    require(model(coverage,F(low,10000))>=F(4,5)>model(coverage,F(high,10000)))
    return low


def main():
    grouped = histories()
    for name in ('history','pooled',*KINDS):
        rows = grouped[name]
        n = 3840 if name in ('history','pooled') else 768
        require(all(sum(row[j] for row in rows)==n for j in (0,1)))
        bounds = [(exact(rows,j),ceiling(rows,j)) for j in (0,1)]
        require(all(0<=a<=b<=n for a,b in bounds))
        if name in ('history','shared','missing'):
            require(all(b==F(n,12) for a,b in bounds))
        print(name,len(rows),n,bounds)
    require(model(0,0)==model(1,F(1,2))==F(1,12))
    require(model(F(43,60),0)==F(4,5))
    require(model(F(43,60)-F(1,10000),0)<F(4,5))
    for pct in (70,75,80,85,90,95,100):
        print('coverage pct',pct,'max error in basis points',critical(F(pct,100)))


if __name__ == '__main__':
    main()
