"""Independent finite enumeration, no call into the estimator or worker."""
from collections import Counter
from itertools import combinations, permutations
from math import ceil, comb
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def independent():
    rows = json.loads((HERE/'results409.json').read_text('utf8'))
    seal = json.loads((HERE/'seal409.json').read_text('utf8'))
    check(rows['summary'] == seal['summary'] and seal['blocks'] == 20)
    outcomes = []
    for order in permutations('abcd'):
        # Receiver holds the first two destinations. Transpose the map.
        items = set(order[:2])
        for old in [''] + list('abcd'):
            parts = items.union(old)
            result = 3 if set('ab') <= parts else 5 if set('cd') <= parts else 0
            outcomes.append((items, old, result))
    check(len(outcomes) == 120)
    eff = Counter(str(q) for _, _, q in outcomes)
    check({s: 40*x for s, x in eff.items()} == rows['receipts'])
    totals = Counter()
    for _, _, q in outcomes:
        totals['0'] += 20
        totals[str(q)] += 20
    different = (eff['3']+eff['5'])*20
    check(rows['matched'] == dict(all=2400, different=different, both_single_correct=0))
    loss = {}
    for typ, n in [('1', 1), ('2', 2), ('4', 4), ('prior', 0), ('numbers', 4)]:
        total = correct = 0
        for items, old, q in outcomes:
            for missing in combinations('abcd', n):
                possible = {r for other, before, r in outcomes
                            if (other ^ items) <= set(missing)
                            and (typ == 'prior' or before == old)}
                check(q in possible)
                total += 40
                correct += 40 * (len(possible) == 1)
        check(rows['degradation'][typ]['receipt'] ==
              dict(n=total, correct=correct, multiple=total-correct, excluded=0))
        loss[typ] = correct
    check(len(rows['strict_by_block']) == 20)
    for arm, metrics in rows['admission'].items():
        check(0 <= metrics['strict'] <= metrics['received'] <= metrics['n'] == 4800)
        check(sum(b[arm] for b in rows['strict_by_block']) == metrics['strict'])
        for rule, counter in rows['classification'][arm].items():
            for s in totals:
                check(counter[s]['n'] == totals[s])
                check(0 <= counter[s]['strict'] <= counter[s]['correct'] <= totals[s])
                exc = different if (s, rule) == ('0', 'forced') else 0
                multi = (different if s == '0' else totals[s]) if rule == 'conservative' else 0
                check(counter[s]['excluded'] == exc and counter[s]['multiple'] == multi)
                check(counter[s]['correct'] == totals[s]-exc-multi)
            if rule == 'oracle':
                check(sum(t['strict'] for t in counter.values()) == metrics['strict'])
    need = sum(ceil(4*totals[s]/5) for s in ('3', '5'))
    allowed = totals['0']//20
    print('q', dict(totals), 'needed', need, 'allowed', allowed, 'new evidence >=', need-allowed)
    print('receipt with loss', loss)
    # Conditional minimum for a source which can only cover entire observed
    # (retained pair, prior) strata, evenly across the two labels.
    counts = Counter((tuple(sorted(s)), old, q) for s, old, q in outcomes)
    check(len(counts) == 30 and set(counts.values()) == {4})
    groups = Counter(q for (_, _, q) in counts)
    check(groups == {0: 12, 3: 9, 5: 9})
    size = 20*4
    # Each mixed stratum has size observations per role. At most two
    # uncovered strata can be called incident unconditionally.
    cases = []
    for a in range(10):
        for b in range(10):
            for fa in range(10-a):
                for fb in range(10-b):
                    ok = ((a+fa)*5 >= 36 and (b+fb)*5 >= 36 and
                          (fa+fb)*size <= allowed and
                          (24+a+b)*size*5 >= 4*totals['0'])
                    if ok:
                        cases.append(a+b)
    check(min(cases) == 14)
    print('projected strata', len(counts), 'needed', min(cases), 'of', 18,
          'pairs', size*min(cases))


def last_not_rejected(population, sample, x, inverse_alpha):
    """Finite population. Retain equality at the boundary."""
    lo, hi = 0, population+1
    while lo+1 < hi:
        m = (lo+hi)//2
        tail = sum(comb(m, k)*comb(population-m, sample-k) for k in range(x+1))
        if inverse_alpha*tail >= comb(population, sample):
            lo = m
        else:
            hi = m
    return lo


def stratified(ns, xs):
    """Invert convex-order tests. All decisions use integers."""
    top = max(ns)
    size = 50*len(ns)
    den = top*len(ns)
    total = sum(n*x for n, x in zip(ns, xs))
    scale = den**size

    def test(m):
        # For b = 0..size, E[(b-B)+] increases by F(b) at each step.
        # The largest critical value is at the first b with F(b) >= .05.
        prob = (den-m)**size
        lower, deficit, b = prob, 0, 0
        while 20*lower < scale:
            deficit += lower
            b += 1
            prob = prob*(size+1-b)*m//(b*(den-m))
            lower += prob
        reject = ((b*top-total)*scale > 20*top*deficit)
        return reject, b

    low, high = 0, sum(ns)
    check(not test(low)[0] and test(high)[0])
    while low+1 < high:
        m = (low+high)//2
        if test(m)[0]:
            high = m
        else:
            low = m
    check(not test(low)[0] and test(low+1)[0])
    return low, test(low)[1], total


def external():
    ns = [15864, 17899, 14435, 9289, 10216, 9859]
    xs = [1, 0, 0, 3, 2, 2]
    pooled = last_not_rejected(sum(ns), 300, sum(xs), 20)
    monthly = [last_not_rejected(n, 50, x, 120) for n, x in zip(ns, xs)]
    upper, cutoff, total = stratified(ns, xs)
    print('pooled', pooled, 'stratified numerator', total, 'upper', upper,
          'b', cutoff, 'Bonferroni', monthly, sum(monthly))
    check((sum(ns), sum(xs), pooled, total, upper, cutoff, sum(monthly)) ==
          (77562, 8, 3688, 83881, 3835, 6, 10006))


if __name__ == '__main__':
    independent()
    external()
