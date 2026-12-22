"""Oracle lower bound on how many observations must be separated by new evidence."""
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import sys

from verify_pairs_risk import MODES, PARTS, audit, pinned_index, require


ROOT = Path(__file__).parent
LABELS = (0, 3, 5)


def bound(samples, part):
    cells = {}
    for path, y in samples:
        cells.setdefault(tuple(path[:part]),Counter())[y] += 1
    n = sum(cells.values(),Counter())
    require(set(n)==set(LABELS) and len(cells)<=5, "unexpected labels or history partition")
    quotas = {y:(4*n[y]+4)//5 for y in LABELS}
    budgets = {y:n[y]//20 for y in LABELS}
    best_correct = qualifying = passed = 0
    best_extra = sum(n.values()) + 1
    # Any ambiguous answer is weakly dominated by the set of all labels.
    for decisions in product((None,*LABELS), repeat=len(cells)):
        correct, errors = Counter(), Counter()
        for yhat, counts in zip(decisions,cells.values()):
            if yhat is None:
                continue
            correct[yhat] += counts[yhat]
            errors.update({y:k for y,k in counts.items() if y!=yhat})
        safe = all(errors[y]<=budgets[y] for y in LABELS)
        if safe:
            qualifying += 1
            best_correct = max(best_correct, sum(correct.values()))
        # Marking an error and providing its true class at zero cost in time
        # can simultaneously repair one exclusion and one missing success.
        extra = sum(max(0,quotas[y]-correct[y],errors[y]-budgets[y]) for y in LABELS)
        passed += (extra == 0)
        best_extra = min(best_extra,extra)
    # Any randomized policy based on the prefix alone has for disjoint
    # classes i,j: P_i(output={i}) - P_j(output={i}) <= TV(P_i,P_j).
    tv = {}
    for i,j in ((0,3),(0,5),(3,5)):
        distance = sum(abs(Fraction(c[i],n[i])-Fraction(c[j],n[j])) for c in cells.values())/2
        tv[f'q{i}_q{j}'] = [distance.numerator, distance.denominator]
        if distance < Fraction(3,4):
            require(not passed, 'inconsistent distance bound')
    return dict(counts=[n[y] for y in LABELS], quota=[quotas[y] for y in LABELS],
                budget=[budgets[y] for y in LABELS], histories=len(cells), assignments=4**len(cells),
                feasible=passed, within_budget=qualifying, upper_correct_under_budget=best_correct,
                least_rows_with_perfect_extra_signal=best_extra, empirical_tv=tv)


def report():
    index = pinned_index()
    used = set()
    samples = {m:audit(m,index[m],used) for m in MODES}
    samples['all'] = sum(samples.values(),[])
    return dict(scope='Post hoc optimistic ceilings on delta histories only, no grade for a real incident.',
                classes=['q0','q3','q5'], min_timely=[4,5], max_excluded=[1,20],
                modes={m:{str(p):bound(s,p) for p in PARTS} for m,s in samples.items()})


if __name__ == '__main__':
    data = report()
    if sys.argv[1:] == ['--verify']:
        require(data==json.loads((ROOT/'pairs_limits.json').read_text(encoding='utf-8')), 'limits changed')
        print('Paired-field feasibility and extra evidence bounds reproduced')
    else:
        print(json.dumps(data,indent=2,sort_keys=True))
