"""Necessary coverage at 80/5 for a q0-vs-qi paired design. No model fitting."""
from itertools import product
from pathlib import Path
import json


def need(n):
    return (4*n+4)//5


def possible(counts,split):
    """Optimistic ceiling. Other pairs do not constrain each other.

    All delivered on time. Every split pair yields two correct predictions.
    An unsplit pair can give a correct singleton to either side at the cost
    of excluding the other, or can keep both labels without either reward.
    """
    if not counts or len(counts)!=len(split) or any(
            type(n) is not int or type(k) is not int or not 0<=k<=n
            for n,k in zip(counts,split)):
        raise ValueError('invalid support or split count')
    total = sum(counts)
    lost_zero = 0
    hits_zero = sum(split)
    for n,k in zip(counts,split):
        must = max(need(n)-k,0)
        lost_zero += must
        hits_zero += min(n//20,n-k-must)
    return lost_zero<=total//20 and hits_zero>=need(total)


def brute(counts,split):
    # Enumerate *counts* for both labels independently of the greedy test.
    remaining = [n-k for n,k in zip(counts,split)]
    ways = [[(i,j) for i in range(u+1) for j in range(u-i+1)
             if 5*(k+i)>=4*n and 20*j<=n]
            for n,u,k in zip(counts,remaining,split)]
    # Merge allocations with identical error and hit counts.
    states = {(0,0)}
    for alternatives in ways:
        states = {(a+i,b+j) for a,b in states for i,j in alternatives
                  if 20*(a+i)<=sum(counts)}
    return any(5*(sum(split)+b)>=4*sum(counts) for a,b in states)


def verify():
    cases = 0
    for counts in ((1,1),(3,7),(19,20),(20,21),(20,20,20),(42,41)):
        for split in product(*(range(n+1) for n in counts)):
            if possible(counts,split)!=brute(counts,split):
                raise ValueError('inconsistent paired bound')
            cases += 1
    groups = json.loads(Path(__file__).with_name('results417.json').read_bytes())['groups']
    rows = [groups['q'+str(i)]['early'] for i in range(6)]
    support = [row['n'] for row in rows]
    clocks = [row['possible_time'] for row in rows]
    targets = list(map(need,support))
    cnt = tuple(support[1:])
    if sum(cnt)!=support[0] or len(set(cnt))!=1:
        raise ValueError('unbalanced design')
    lower = max(sum(targets[1:])-support[0]//20,
                targets[0]-sum(n//20 for n in cnt))
    feasible = (108,108,108,110,110)
    skew = (144,144,144,112,0)
    for split,ok in ((feasible,True),(skew,False)):
        if sum(split)!=lower or possible(cnt,split)!=ok or brute(cnt,split)!=ok:
            raise ValueError('coverage witness failed')
    eq = next(i for i in range(cnt[0]+1) if possible(cnt,(i,)*5))
    # With no exclusions allowed, even the unsplit pairs cannot yield hits.
    no_errors = max(targets[0],sum(targets[1:]))
    # Only elapsed-time margins are kept. No estimate of future performance.
    deficit = [max(0,n-h) for n,h in zip(targets,clocks)]
    return dict(small_cases=cases, support=support, targets=targets,
                split_needed=lower,possible_allocation=feasible,
                failed_allocation=skew,uniform_needed=eq,without_errors=no_errors,
                time_available=clocks,time_shortfall=deficit)


if __name__=='__main__':
    print(json.dumps(verify(),indent=1))
