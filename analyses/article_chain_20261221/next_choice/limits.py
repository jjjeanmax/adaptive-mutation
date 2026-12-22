"""Exact finite-sample upper bounds. Truth is accessed after all live predictions."""
from collections import Counter, defaultdict
from fractions import Fraction
import json
from pathlib import Path
import sys

from verify import read, reconcile, check, HERE


def upper_bound(cells,budget):
    """Allow all exclusions to be spent on q0, ignoring all other requirements.

    Selecting one signature forces q0 for all its observations. Reward is
    correct benign calls. Cost is lost true nonbenign phases of this mechanism.
    """
    dp = [0]*(budget+1)
    for benign,extra in cells:
        for i in range(budget,extra-1,-1):
            dp[i] = max(dp[i], benign+dp[i-extra])
    relaxed, remaining = Fraction(0),budget
    for benign,extra in sorted(cells,key=lambda c:Fraction(c[1],c[0]) if c[0] else float('inf')):
        take = Fraction(min(remaining,extra), extra) if extra else 1
        relaxed += benign*take
        remaining -= extra*take
    check(dp[-1]<=relaxed)
    return dp[-1],relaxed


def signature(row,absolute):
    bits = ''.join('-' if x is None else str(int(x!=row['initial'])) for x in row['probes'])
    return (str(row['initial'])+'/' if absolute else '')+bits


def limits(rows,absolute):
    counts = defaultdict(lambda:defaultdict(Counter))
    for row in rows:
        counts[row['action']][signature(row,absolute)][int(row['extra'])] += 1
    results = {}
    total,relaxed = 0,Fraction()
    for a,cells in sorted(counts.items()):
        table = {k:[v[0],v[1]] for k,v in sorted(cells.items())}
        cost = sum(e for b,e in table.values())//20
        exact,bound = upper_bound(list(table.values()),cost)
        total += exact
        relaxed += bound
        results['q'+str(a)] = dict(cells=table,exclusion_budget=cost,
                                   max_q0=exact,fractional_max_q0=str(bound))
    target = (4*sum(not row['extra'] for row in rows)+4)//5
    return dict(by_action=results,max_q0=total,fractional_max_q0=str(relaxed),
                required_q0=target,impossible_even_fractional=relaxed<target)


def changes(rows):
    directions = defaultdict(Counter)
    old = {}
    for z in rows:
        task,p = z['task'],z['truth']
        if task in old and old[task]['truth']!=p:
            pair = old[task],z
            correct = all(r['phases']['full']==[r['truth']] and r['elapsed']<=250_000_000 for r in pair)
            bad = any(r['truth'] not in r['phases']['full'] for r in pair)
            directions[old[task]['truth']+'-'+p].update(n=1,both=int(correct),excluded=int(bad))
        old[task] = z
    return directions


def run():
    report = {}
    for repeat,folder in [(False,'measured'),(True,'repeat')]:
        rows = list(reconcile(read(HERE/folder,repeat),repeat))
        effects = Counter()
        for z in rows:
            a,b = z['allowed']['one'],z['allowed']['full']
            normal = not z['extra'] and not z['outside']
            effects.update(extra_stops=int(a and not b and z['outside']),
                           new_leaks=int(b and not a and z['outside']),
                           restored=int(b and not a and normal),lost=int(a and not b and normal))
        report[folder] = dict(absolute=limits(rows,True),relative=limits(rows,False),
                              transitions=changes(rows),one_to_full=effects)
    return report


if __name__=='__main__':
    data = run()
    path = Path(__file__).with_name('limits.json')
    if sys.argv[1:]==['--verify']:
        check(data==json.loads(path.read_bytes()))
    else:
        check(sys.argv[1:]==['--write'])
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
