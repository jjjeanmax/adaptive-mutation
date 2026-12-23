"""Cross-check resource-constrained singleton maxima on arbitrary small tables."""
from collections import Counter
from itertools import product
from random import Random
import unittest

from frontier64 import PHASES, maximum, certificate, joint


def exhaustive(groups, target):
    cells = list(groups.values())
    totals = sum(cells, Counter())
    best = 0
    for flags in product((False, True), repeat=len(cells)):
        used = sum((c for c, selected in zip(cells, flags) if selected), Counter())
        if all(20 * used[q] <= totals[q] for q in PHASES if q != target):
            best = max(best, used[target])
    return best


class Frontier(unittest.TestCase):
    def test_joint_rule_cannot_reuse_a_group_or_relax_a_limit(self):
        x = (1, 0, 1, 0, 0, 0)
        groups = {i: Counter(dict(zip(PHASES, x))) for i in range(20)}
        weights = [2, 0, 2, 0, 0, 0]
        self.assertEqual(joint(groups, weights, [(x, 'q0', 1), (x, 'q2', 1)])[0], 2)
        for choices in ([(x, 'q0', 2)], [(x, 'q0', 1)], [(x, 'q0', 10), (x, 'q2', 11)]):
            with self.assertRaises(ValueError):
                joint(groups, weights, choices)

    def test_compare_to_exhaustive_subsets(self):
        random = Random(50164)
        for _ in range(12):
            groups = {i: Counter({q: random.randint(0, 5) for q in PHASES})
                      for i in range(6)}
            groups[6] = Counter({q: random.randint(8, 70) for q in PHASES})
            groups[7] = groups[0].copy()
            for phase in PHASES:
                self.assertEqual(maximum(groups, phase), exhaustive(groups, phase))

    def test_pure_and_shared_cells(self):
        pure = {q: Counter({q: 240}) for q in PHASES}
        mixed = {i: Counter(PHASES) for i in range(240)}
        for q in PHASES:
            self.assertEqual(maximum(pure, q), 240)
            self.assertEqual(maximum(mixed, q), 12)
        self.assertEqual(certificate(mixed, 'q4', {'q5': 1}, 12), (0, 12))
        with self.assertRaises(ValueError):
            certificate(mixed, 'q4', {'q5': 1}, 13)

    def test_integer_budget_and_incomplete_cohort(self):
        for size in (19, 20, 39, 40):
            groups = {i: Counter(PHASES) for i in range(size)}
            self.assertEqual(maximum(groups, 'q0'), size // 20)
        for bad in ({}, {1: Counter(['q1'])}, {2: {'q0': False}},
                    {0: Counter(PHASES), 1: {'q1': -1}}, {0: {'unknown': 7}}):
            with self.assertRaises(ValueError):
                maximum(bad, 'q0')


if __name__ == '__main__':
    unittest.main()
