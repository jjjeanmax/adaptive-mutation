"""Evaluate forecasts only after verifying the previously written seal."""
from collections import Counter
from fractions import Fraction
import json
from pathlib import Path
import sys

import capture251 as cap
from capture251 import HERE, NAMES, check, ref
import score217b as base
from score226 import pair_counts, validate_baseline

OUT = HERE/'score251.json'


def side_ceiling(profiles, budget):
    """Exact in-sample upper bound on ONE class with limited opposite errors.

    Giving a profile this class wins all matching class members and loses
    all opposite members. Abstaining elsewhere attains this side's maximum.
    Independent maxima need not be simultaneously attainable.
    """
    dp = [0] * (budget + 1)
    for hits, cost in profiles:
        if not hits:
            continue
        for j in range(budget, cost - 1, -1):
            dp[j] = max(dp[j], hits + dp[j-cost])
    return dp[budget]


def profile(row, indices):
    return tuple((Fraction(row[i].hits, row[i].total), row[i].plain, row[i].stable)
                 for i in indices)


def limits(pairs, forecasts, indices):
    # Diagnostic only. No fitted lookup or individual scores are retained.
    p, b = Counter(), Counter()
    separated = 0
    for yes, no in pairs:
        u, v = (profile(forecasts[k], indices) for k in (yes, no))
        p[u] += 1
        b[v] += 1
        separated += u != v
    n = len(pairs)
    need = (4*n+4)//5
    budget = n//20
    keys = p.keys() | b.keys()
    return dict(n=n, required=need, error_budget=budget, needed_different=need-budget,
                different=separated, profiles=len(keys), shared=len(p.keys() & b.keys()),
                ceiling_tp=side_ceiling(((p[k], b[k]) for k in keys), budget),
                ceiling_bp=side_ceiling(((b[k], p[k]) for k in keys), budget))


def paired(group, forecasts):
    out = {}
    for i, name in enumerate(NAMES):
        result = pair_counts(group, forecasts, i)
        stats = Counter()
        for yes, no in group:
            u, v = forecasts[yes][i], forecasts[no][i]
            diff = u.hits*v.total - v.hits*u.total
            stats['higher' if diff > 0 else 'lower' if diff < 0 else 'equal'] += 1
            stats['different_stable'] += u.stable != v.stable
        result.update(order=stats, limits=limits(group, forecasts, (i,)))
        out[name] = result
    out['joint'] = limits(group, forecasts, range(len(NAMES)))
    return out


def changes(grade, forecasts):
    out = {g:Counter() for g in base.CLASSES}
    for key, g in grade.items():
        if g not in out:
            continue
        a, b, c = (v.stable for v in forecasts[key])
        row = out[g]
        bit = base.CLASSES[g]
        row['opposite_first_recent'] += (b+c == 3)
        row['opposite_local_recent'] += (a+c == 3)
        if a == c:
            continue
        row['changed'] += 1
        row['gained'] += c == bit
        row['lost'] += a == bit
        row['added_errors'] += c == 3-bit
        row['removed_errors'] += a == 3-bit
    return out


def audit(grade, mixed, trimmed, forecasts, previous):
    methods = {name:base.performance(grade, forecasts, i)
               for i, name in enumerate(NAMES)}
    local, first, recent = (methods[k] for k in NAMES)
    validate_baseline(local, previous['methods']['local'])
    groups = {}
    for tag, pairs, prior in (('all', mixed, 'pairs'),
                              ('without_leader', trimmed, 'without_leaders')):
        group = groups[tag] = paired(pairs, forecasts)
        for mode in ('stable', 'forced'):
            check(group['local'][mode] == previous[prior]['results']['local'][mode],
                  'baseline pairs changed')
    checks = {k:recent['risk'][k] < local['risk'][k]
              for k in ('brier', 'macro_brier', 'ece')}
    checks['better_than_first_brier'] = recent['risk']['brier'] < first['risk']['brier']
    for tag, group in groups.items():
        old, early, new = (group[k]['stable'] for k in NAMES)
        checks[tag+'_correct'] = new['correct'] > old['correct']
        checks[tag+'_reverse'] = new['reverse'] <= old['reverse']
        checks[tag+'_better_than_first'] = new['correct'] > early['correct']
    for g, bit in base.CLASSES.items():
        other = base.CODES[3-bit]
        old, new = (v['tables']['stable'][g] for v in (local, recent))
        checks[g+'_retained'] = new[g] >= old[g]
        checks[g+'_exclusions'] = new[other] <= old[other]
    return dict(methods=methods, paired=groups, changes=changes(grade, forecasts),
                checks=checks, passed=all(checks.values()))


def run(source, target):
    lock, forecasts, pairs = cap.freeze(source, target)
    ref.save(cap.LOCK, lock, False)
    grade = base.labels_from(target, forecasts[1])
    previous = json.loads(base.OUT.read_bytes())
    comp, mixed, trim = base.paired(grade, pairs)
    check(comp == previous['composition'] and Counter(grade.values()) == previous['cases'],
          'different population')
    result = {}
    for lag in ref.DELAYS:
        result[str(lag)] = audit(grade, mixed, trim, forecasts.pop(lag),
                                 previous['lag'][str(lag)])
        print('Graded lag', lag, flush=True)
    return dict(cases=Counter(grade.values()), composition=comp, lag=result,
                passed=all(row['passed'] for row in result.values()),
                independently_labeled_task_intervals=None, phase_accuracy=None, receipt_time=None)


if __name__ == '__main__':
    check(sys.argv[3:] in ([], ['--write']), 'reference target [--write]')
    ref.save(OUT, run(Path(sys.argv[1]), Path(sys.argv[2])), bool(sys.argv[3:]))
