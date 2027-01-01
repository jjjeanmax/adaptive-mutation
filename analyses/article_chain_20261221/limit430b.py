"""Upper bounds for a single deterministic answer, ignoring timing in 430B.

No agent, network, database or replay. Restrict to freely movable ownership.
"""
from collections import Counter, defaultdict
from itertools import product
from fractions import Fraction
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from limit429b import reconstruct, bound
from verify430b import CASES, load, check, logical, static


def direct(groups):
    # Enumerate abstention, positive and negative decisions on all mixed cells.
    pure = sum(sum(c.values()) for c in groups.values() if len(c) == 1)
    mixed = [c for c in groups.values() if len(c) == 2]
    choices = []
    for actions in product((False, None, True), repeat=len(mixed)):
        hits = pure
        misses = 0
        for action, cell in zip(actions, mixed, strict=True):
            if action is not None:
                hits += cell[action]
                misses += cell[not action]
        choices.append((hits, misses))
    return [max(x for x, y in choices if y <= m) for m in (0, 38, 768)]


def verify():
    data = load('430b')
    n = data['seal']['repeats']
    groups = defaultdict(lambda: defaultdict(Counter))
    for case in CASES:
        for first in (False, True):
            need, gen, grant, receipt, used = reconstruct(case, first)
            same = first != (gen == 2)
            cells = (1 if first else 2) if case in ('split','continuation') else (
                3 if same and case != 'cancel' else 0)
            current = (gen, cells)
            if receipt is not None:
                check(receipt == current)
            check(used == logical(case,False,first)[0])
            for rule in ('joined', 'after429'):
                saved = data['counts']['free/'+rule+'/'+case]
                for k, v in static(case,False,rule).items():
                    check(saved[k] == v*n)
            # When the experiment suppresses an original grant, it was a
            # generation-1 grant identical to the fresh snapshot.
            if grant is None:
                check(gen == 1 and cells == (3 if first else 0))
            keys = dict(
                late=(need, gen, grant, receipt),
                early=(need, grant, current),
                combined=(need, grant, current, receipt),
                receipt_restored=(need, grant, current, current),
                both_restored=(need, grant or current, current, current))
            for name, key in keys.items():
                groups[name][key][used] += n
            # Counterfactual balanced masking within every condition. Each
            # two-worker condition occurs 24 times, six times per mask.
            check(n % 4 == 0)
            for x, y in product((False, True), repeat=2):
                k = need, (grant or current) if x else None, current, current if y else None
                groups['crossed'][k][used] += n//4
    for name, table in groups.items():
        limit = bound(table)
        check(direct(table) == [limit[k] for k in ('zero','five_percent','unlimited')])
        print(name, limit)
    # A decision may split each complete group fractionally. Independent
    # masking is a special case. Select by reward per mistake.
    def fractional(table, budget):
        correct = sum(sum(c.values()) for c in table.values() if len(c) == 1)
        options = [sorted(c.values()) for c in table.values() if len(c) == 2]
        for cost, gain in sorted(options, key=lambda x: Fraction(*x)):
            take = min(cost, budget)
            correct += take * Fraction(gain, cost)
            budget -= take
        return correct
    for name in ('crossed', 'both_restored'):
        for cap in (38, Fraction(768,20)):
            ceiling = fractional(groups[name], cap)
            check(ceiling < Fraction(4*768,5))
            print(name, 'fractional', cap, ceiling)
    check(bound(groups['receipt_restored']) == bound(groups['early']))


if __name__ == '__main__':
    verify()
