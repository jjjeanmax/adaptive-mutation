"""Check published GUIDE 420 aggregates with the Python standard library.

No observations or probabilities are read. The reports support recalculation
of ECE and confusion metrics, but only bounds on Brier scores and consistency
checks on the bootstrap and pair rankings. A full replay needs capture420.
"""
import json
import math
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
METHODS = ['full', 'presence', 'frequency', 'tail', 'loss', 'delay', 'types', 'types_tail']
LEVELS = ('full', 'org_full', 'org_account_full')
SAMPLES = ('held', 'held_single', 'held_no_shared', 'clean_fit_clean_test',
           'held_history', 'held_history_no_shared', 'clean_history',
           'held_single_history', 'clean_single_history')
DIFFS = {'tail-frequency', 'presence-full', 'frequency-presence', 'frequency-full',
         'tail-full', 'loss-tail', 'delay-tail', 'loss-frequency', 'delay-frequency',
         'types_tail-types', 'types-full', 'types_tail-tail'}
EPS = 1e-12


def check(ok, *label):
    if not ok:
        raise ValueError(label)


def counts(values, length):
    return len(values) == length and all(type(v) is int and v >= 0 for v in values)


def equal(a, b):
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(equal(x, y) for x, y in zip(a, b))
    if type(a) is float and type(b) is float:
        return math.isclose(a, b, rel_tol=0, abs_tol=EPS)
    return type(a) is type(b) and a == b


def check_scores(stats, n, rows, where):
    cm, conf = stats['confusion'], stats['confident']
    for matrix in (cm, conf):
        check(len(matrix) == 3 and all(counts(row, 3) for row in matrix), where, 'matrix')
        check(list(map(sum, matrix)) == rows, where, 'grade totals')
    cols = list(map(sum, zip(*cm)))
    right = [cm[i][i] for i in range(3)]
    check(sum(right) == stats['forced_right'], where, 'forced')
    for key, totals in (('recall', rows), ('precision', cols)):
        check(equal(stats[key], [v/max(1, t) for v, t in zip(right, totals)]), where, key)
    f1 = sum(2*right[i]/max(1, rows[i]+cols[i]) for i in range(3))/3
    check(equal(f1, stats['macro_f1']), where, 'F1')
    good = [conf[0][0], conf[1][2], conf[2][2]]
    bad = [conf[0][2], conf[1][0], conf[2][0]]
    for key, total in (('correct_confident', good), ('wrong_confident', bad)):
        check(equal(stats[key], [v/max(1, t) for v, t in zip(total, rows)]), where, key)
    passed = all(t and g*5 >= 4*t and b*20 <= t for t, g, b in zip(rows, good, bad))
    check(stats['passes'] is passed, where, '80/5')
    check(all(conf[i][0] <= cm[i][0] and conf[i][2] <= rows[i]-cm[i][0]
              for i in range(3)), where, 'confident vs argmax')
    cells = stats['tp_calibration']
    check(len(cells) == 10, where, 'deciles')
    size = true = 0
    deviation, lower, upper = [], [], []
    for i, (k, p, a) in enumerate(cells):
        check(counts((k, a), 2) and a <= k, where, 'bin counts', i)
        if not k:
            check(p is None, where, 'empty bin', i)
            continue
        lo, hi = i/10, (i+1)/10
        check(lo-EPS <= p <= hi+EPS, where, 'bin mean', i)
        size += k
        true += a
        deviation.append(abs(k*p-a))
        # Conditional on each binary target, the loss lies between the
        # endpoint losses. Jensen gives another lower bound for the bin.
        lower.append(max(a*(1-hi)**2+(k-a)*lo**2, k*(p-a/k)**2))
        upper.append(a*(1-lo)**2+(k-a)*hi**2)
    check((size, true) == (n, rows[0]), where, 'calibration totals')
    check(equal(math.fsum(deviation)/n, stats['ece_tp']), where, 'ECE')
    check(sum(row[0] for row in conf) <= cells[9][0] and
          sum(row[2] for row in conf) <= cells[0][0], where, 'confident bins')
    b = stats['brier_tp']
    check(math.fsum(lower)/n-EPS <= b <= math.fsum(upper)/n+EPS, where, 'Brier TP')
    check(max(1.5*b, (n-sum(right))/(2*n))-EPS <= stats['brier3'] <= 2+EPS and
          0 <= stats['org_brier3'] <= 2+EPS, where, 'Brier 3')


def check_comparisons(row, where):
    check(set(row['diffs']) == DIFFS, where, 'contrasts')
    for key, diff in row['diffs'].items():
        a, b = (row['scores'][name] for name in key.split('-'))
        check(equal(diff['mean'], a['org_brier3']-b['org_brier3']), where, key, 'mean')
        lo, hi = diff['ci']
        check(-2-EPS <= lo <= hi <= 2+EPS, where, key, 'interval')
        passed = hi < 0 and a['brier3'] <= b['brier3'] and a['ece_tp'] <= b['ece_tp']
        check(diff['meets'] is passed, where, key, 'decision')
        hist = diff['won_tied_lost']
        check(counts(hist, 3) and sum(hist) == row['organizations'], where, key, 'org totals')
        wins, _, losses = hist
        check(-2*wins/row['organizations']-EPS <= diff['mean']
              <= 2*losses/row['organizations']+EPS, where, key, 'org signs')
        check((wins or lo >= -EPS) and (losses or hi <= EPS), where, key, 'interval signs')


def check_pairs(row, sample):
    check(set(row['matches']) == set(LEVELS), sample, 'pair levels')
    prev = min(row['grades'][:2])
    for level in LEVELS:
        m = row['matches'][level]
        where = sample, level
        a, b = m['counts']
        check(counts(m['counts'], 2) and a <= row['grades'][0] and b <= row['grades'][1],
              where, 'paired classes')
        if level != 'org_account_full' or 'history' in sample:
            check([a, b] == row['grades'][:2], where, 'class coverage')
        groups, mixed, n = m['groups'], m['mixed'], m['disjoint_pairs']
        check(counts((groups, mixed, n), 3) and mixed <= groups <= a+b-n and
              mixed <= n <= min(a, b, prev) and bool(mixed) == bool(n), where, 'pair bounds')
        prev = n
        check(set(m['methods']) == set(METHODS), where, 'methods')
        for method, v in m['methods'].items():
            good, bad, tie = v['correct'], v['reverse'], v['tie']
            both, wrong, confident = (v['both_correct_confident'], v['both_wrong_confident'],
                                      v['both_confident'])
            check(counts(v.values(), 6) and good+bad+tie == n, where, method, 'rank totals')
            check(both <= good and wrong <= bad and both+wrong <= confident <= n,
                  where, method, 'pair decisions')
            tp, bp, _ = row['scores'][method]['confident']
            check(both <= min(tp[0], bp[2]) and wrong <= min(tp[2], bp[0])
                  and confident <= min(tp[0]+tp[2], bp[0]+bp[2]), where, method, 'pair margins')
            if method in ('full', 'types'):
                check(tie == n, where, method, 'matched base')


def verify():
    def load(name):
        return json.loads((HERE/name).read_bytes())

    original, seal, out = map(load, ('results393d.json', 'seal420.json', 'results420.json'))
    check(out['classes'] == seal['classes'] == original['classes'] ==
          ['TruePositive', 'BenignPositive', 'FalsePositive'], 'class order')
    check(out['methods'] == seal['methods'] == METHODS, 'method order')
    for k in ('confident_columns', 'tp_calibration_columns'):
        check(out[k] == original[k], k)
    for digest in (seal['keys'], seal['matched'], seal['forecasts'], seal['inputs']['inputs']):
        check(re.fullmatch('[a-f0-9]{64}', digest), 'seal format')
    inputs = seal['inputs']
    held, audit = inputs['held'], inputs['audit']
    check(inputs['fitted'] == [599327, 429359] and held['first_ties'] == 0, 'design')
    check(held['incidents'] == out['held']['n'] and
          held['organizations'] == out['held']['organizations'], 'cohort')
    check(held['incidents']-held['ambiguous_cases'] == out['held_no_shared']['n'], 'shared')
    check(audit['pair_seen'] <= audit['has_history'] == out['held_history']['n']
          <= audit['with_account'] <= out['held']['n'], 'history coverage')
    check(sum(v for k, v in audit.items() if k.startswith('tail_')) == audit['with_account'],
          'tail classes')
    for name in SAMPLES:
        row = out[name]
        n = row['n']
        if n == 0:
            check(row == {'n': 0} and 'history' in name, name, 'empty')
            continue
        check(counts(row['grades'], 3) and sum(row['grades']) == n and
              1 <= row['organizations'] <= n, name, 'sample totals')
        check(set(row['scores']) == set(METHODS), name, 'models')
        for arm, metrics in row['scores'].items():
            check_scores(metrics, n, row['grades'], (name, arm))
        check_comparisons(row, name)
        check_pairs(row, name)
    for name in ('held', 'held_single', 'held_no_shared'):
        for key in ('n', 'grades', 'organizations'):
            check(out[name][key] == original[name][key], name, key, '393D')
        for k, v in original[name]['scores']['full'].items():
            check(equal(out[name]['scores']['full'][k], v), name, k, '393D full')
    for level in LEVELS[:2]:
        for key, v in original['ambiguity'][level].items():
            check(out['held']['matches'][level][key] == v, level, key, '393D pairs')
    for full, clean in (('held_no_shared', 'clean_fit_clean_test'),
                        ('held_history_no_shared', 'clean_history')):
        left, right = out[full], out[clean]
        for k in ('n', 'grades', 'organizations'):
            check(left.get(k) == right.get(k), full, clean, k)
        if left['n']:
            for level in LEVELS:
                for k in ('counts', 'mixed', 'groups', 'disjoint_pairs'):
                    check(left['matches'][level][k] == right['matches'][level][k], full, level, k)
    print('420 aggregate checks passed:', len(SAMPLES), 'cohorts,', len(METHODS), 'methods,',
          len(DIFFS), 'contrasts,', len(LEVELS), 'matching levels. No raw-data replay.')


if __name__ == '__main__':
    verify()
