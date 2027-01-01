"""Retrospective order check for 428B. No new runs or deadlines.

Reconstruct the two serial loop orders only. Worker numbers, case names,
block numbers and the later application order never enter the feature key.
"""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit428b import load, check
from limit428 import frontier


def assignments():
    # Replay every draw of capture428b.collect, including the unused permutations.
    rng = Random(42802)
    cases = ('base', 'repeat', 'neighbour', 'cancel', 'changed', 'continuation',
             'split', 'contested', 'dual', 'current', 'late_transfer', 'incomplete')
    for _ in range(24):
        primary = rng.randrange(2)
        submit = rng.sample(range(2), 2)
        apply = rng.sample(range(2), 2)
        rng.randrange(1, 1000000)
        for case in rng.sample(cases, len(cases)):
            rng.sample(('control', 'live'), 2)
            yield case, submit[0] == primary, apply[0] == primary


def observation(case, primary, applies_first):
    # Reconstruct the five Need fields and a separate binary outcome.
    rev = 3 if case == 'changed' else 2
    copies = {'current': (2, 2), 'continuation': (2, 1)}.get(case, (1, 1))
    both = (2, 3)
    a, b = {
        'cancel': (None, None), 'neighbour': (None, both),
        'split': ((2, 1), (2, 2)), 'contested': (both, both),
        'incomplete': (both, both),
    }.get(case, (both, None))
    own, other = (a, b) if primary else (b, a)
    complete = case != 'incomplete'
    view = (rev, copies, own, other if complete else None, complete)
    if case in ('contested', 'incomplete'):
        applied = applies_first
    elif case in ('current', 'changed', 'cancel'):
        applied = False
    elif case == 'late_transfer':
        applied = not primary
    else:
        applied = own is not None
    return view, applied


def verify():
    counts, _ = load()
    tables = defaultdict(Counter)
    projected = defaultdict(Counter)
    classes = defaultdict(Counter)
    for case, first_in, first_out in assignments():
        if case in ('contested', 'incomplete'):
            tables[case][first_in, first_out] += 1
        for primary in (True, False):
            first = primary == first_in
            view, applied = observation(case, primary, primary == first_out)
            classes[view, first][applied] += 1
            for key in (case, 'primary' if primary else 'neighbour_worker', 'all'):
                projected[key].update(n=1, applied=int(applied))
    for key, tally in projected.items():
        for field in tally:
            check(tally[field] == counts['local/' + key][field])
    orders = {}
    for case, table in tables.items():
        # Rows: primary submitted first / second. Columns: applied first / second.
        joint = [[table[x, y] for y in (True, False)] for x in (True, False)]
        rows = list(map(sum, joint))
        cols = list(map(sum, zip(*joint)))
        same = joint[0][0] + joint[1][1]
        orders[case] = dict(joint=joint, submit=rows, apply=cols, winner_by_submit=[same, sum(rows)-same])
        check(joint == [[7, 5], [7, 5]] and rows == [12, 12] and cols == [14, 10])
    check(set(orders) == {'contested', 'incomplete'})
    groups = [(sum(t.values()), t[True]) for t in classes.values()]
    check(sum(n for n, _ in groups) == 576)
    mixed = Counter((n, y) for n, y in groups if 0 < y < n)
    check(mixed == {(60, 48): 2, (60, 12): 2, (24, 12): 4})
    best = frontier(groups)
    limits = (max(best.values()), max(v for e,v in best.items() if e <= 576//20), best[0])
    check(limits == (480, 336, 240))
    return dict(orders=orders, views=len(classes), mixed=dict(mixed), limits=limits)


if __name__ == '__main__':
    print(verify())
