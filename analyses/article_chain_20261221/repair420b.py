"""An optimistic lower bound on corrections after two monotone cuts.

Reads only the frozen aggregate tables. There is no cutoff selection for use
in an estimator. Each sample and each method gets its own optimistic order.
"""
from itertools import product, permutations
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent


def require(ok, label):
    if not ok:
        raise ValueError(label)


def targets(grades):
    tp, bp, fp = grades
    return ((4*tp+4)//5, (4*bp+4)//5+(4*fp+4)//5, tp//20, bp//20+fp//20)


def bins_for(score, grades):
    # Each row has (TP, BP+FP). The lower and upper extreme decisions are
    # subsets of the first and last deciles, respectively.
    bins = [(int(t), n-int(t)) for n, _, t in score['tp_calibration']]
    require(len(bins) == 10, 'calibration bins')
    a, b, c = score['confident']
    lo, hi = (a[2], b[2]+c[2]), (a[0], b[0]+c[0])
    for i, part in ((0, lo), (-1, hi)):
        bins[i] = tuple(x-y for x, y in zip(bins[i], part))
    bins = [lo, *bins, hi]
    require(all(type(v) is int and v >= 0 for row in bins for v in row), 'bin split')
    require(tuple(map(sum, zip(*bins))) == (grades[0], sum(grades[1:])), 'class totals')
    return bins


def optimistic(bins, grades):
    # In any bucket swapping a misordered TP and non-TP never hurts at fixed
    # cuts. Move each cut in its bucket to the non-TP | TP boundary. Moving
    # the cut there is weakly beneficial even with the other cut in that bin.
    need_t, need_o, cap_t, cap_o = targets(grades)
    t, o = grades[0], sum(grades[1:])
    prefix = []
    pos, neg = 0, 0
    for a, b in bins:
        neg += b
        prefix.append((pos, neg))
        pos += a
    require((pos, neg) == (t, o), 'inconsistent totals')
    best = None
    most = max([0] + [t-y for y, z in prefix if o-z <= cap_o])
    for i, (missed, rejected) in enumerate(prefix):
        for j in range(i, len(prefix)):
            confirmed = t-prefix[j][0]
            false = o-prefix[j][1]
            # Move erroneous calls to correct ones first. A correction can
            # both remove one error and provide one additional correct answer.
            ct = max(0, need_t-confirmed, missed-cap_t)
            co = max(0, need_o-rejected, false-cap_o)
            item = (ct+co, ct, co, i, j, confirmed, missed, rejected, false)
            if best is None or item < best:
                best = item
    return dict(min_changes=best[0], one_optimum_by_class=list(best[1:3]),
                relaxed_bin_indices=list(best[3:5]),
                before_tp_right_wrong_other_right_wrong=list(best[5:]),
                tp_ceiling_with_false_cap=most)


def brute(bins, grades):
    # Independent exhaustive enumeration of all orderings and both cuts.
    # Given calls, enumerate all possible numbers of errors and abstentions
    # to convert to correct outcomes in each of the two populations.
    import math
    from fractions import Fraction
    need = [sum(math.ceil(Fraction(4*n, 5)) for n in group)
            for group in (grades[1:], grades[:1])]
    cap = [sum(math.floor(Fraction(n, 20)) for n in group)
           for group in (grades[1:], grades[:1])]
    best, high = sum(grades), 0
    orders = [set(permutations([1]*p+[0]*q)) if p and q else {tuple([1]*p+[0]*q)}
              for p, q in bins]
    for parts in product(*orders):
        record = sum(parts, ())
        n = len(record)
        for i in range(n+1):
            for j in range(i, n+1):
                calls = (record[:i], record[j:], record[i:j])
                if calls[1].count(0) <= cap[0]:
                    high = max(high, calls[1].count(1))
                changed = 0
                for truth in (0, 1):
                    correct = calls[truth].count(truth)
                    wrong = calls[1-truth].count(truth)
                    undecided = calls[2].count(truth)
                    changed += min(a+b for a in range(wrong+1) for b in range(undecided+1)
                                   if wrong-a <= cap[truth] and correct+a+b >= need[truth])
                best = min(best, changed)
    return best, high


def self_test():
    trials = 0
    for cell in product(range(3), repeat=6):
        if sum(cell) > 6:
            continue
        bins = list(zip(cell[::2], cell[1::2]))
        t, o = map(sum, zip(*bins))
        for bp in range(o+1):
            grades = [t, bp, o-bp]
            r = optimistic(bins, grades)
            require((r['min_changes'], r['tp_ceiling_with_false_cap']) == brute(bins, grades),
                    (cell, bp))
            trials += 1
    # Also exercise positive error budgets without factorial permutations.
    for bins, grades in [([(0,20),(1,1),(20,0)], [21,20,1]),
                         ([(20,0),(0,20),(1,1)], [21,1,20]),
                         ([(0,40),(20,0)], [20,20,20])]:
        r = optimistic(bins, grades)
        require((r['min_changes'], r['tp_ceiling_with_false_cap']) == brute(bins, grades),
                grades)
        trials += 1
    return trials


def main():
    require(sys.argv[1:] in (['--verify'], ['--calculate']), 'mode')
    checked = self_test()
    data = json.loads((HERE/'results420.json').read_text('utf8'))
    result = dict(exhaustive_checks=checked, cohorts={})
    for key, row in data.items():
        if not isinstance(row, dict) or 'scores' not in row:
            continue
        grades = row['grades']
        methods = {name: optimistic(bins_for(score, grades), grades)
                   for name, score in row['scores'].items()}
        result['cohorts'][key] = dict(n=row['n'], min_right_then_max_wrong=targets(grades),
                                      methods=methods)
    serialized = json.dumps(result, indent=2, sort_keys=True)+'\n'
    path = HERE/'results420b.json'
    if sys.argv[1] == '--verify':
        require(path.read_text('utf8') == serialized, 'different bounds')
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            f.write(serialized)
    print(checked, 'enumeration checks and', len(result['cohorts']), 'cohorts')


if __name__ == '__main__':
    main()
