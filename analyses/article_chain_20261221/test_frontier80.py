"""Verify the joint upper bounds against complete small-table enumeration."""
from itertools import product
import json
from random import Random
import unittest

from frontier80 import PHASES, frontier


def exhaustive(counts):
    """Score each full deterministic rule directly, without decomposing by phase."""
    cells = [((0, a), (int(q[1]), b)) for (q, _, _), (a, b) in counts.items()]
    totals = [sum(n for cell in cells for i, n in cell if i == j) for j in range(6)]
    best = free = 0
    valid_q0 = []
    for rule in product((0, 1, 2), repeat=len(cells)):
        hits, errors = [0] * 6, [0] * 6
        for choice, cell in zip(rule, cells):
            if choice != 2:
                i, n = cell[choice]
                j, m = cell[1 - choice]
                hits[i] += n
                errors[j] += m
        free = max(free, sum(hits))
        if all(100 * e <= 5 * n for e, n in zip(errors, totals)):
            best = max(best, sum(hits))
            if all(100 * hits[i] >= 80 * totals[i] for i in range(1, 6)):
                valid_q0.append(hits[0])
    return best, free, max(valid_q0, default=None), any(
        100 * n >= 80 * totals[0] for n in valid_q0)


class FrontierTests(unittest.TestCase):
    def test_exact_five_percent_and_shared_q0_budget(self):
        counts = {(q, False, 'linked'): (int(q in ('q1', 'q2')), 20) for q in PHASES[1:]}
        counts['q1', True, 'ordered'] = (18, 0)
        result = frontier(counts)
        self.assertEqual(result['total'], 120)
        self.assertEqual(result['caps'], dict.fromkeys(PHASES, 1))
        self.assertEqual(result['max_correct'], 98)
        self.assertEqual(result['unconstrained'], 118)
        self.assertIsNone(result['max_q0_given_others'])
        self.assertFalse(result['feasible_80_5'])
        self.assertEqual(json.loads(json.dumps(result)), result)

    def test_aggregate_success_does_not_imply_all_six(self):
        for pure in (15, 16):
            counts = {(q, False, 'linked'): (0, 20) for q in PHASES[2:]}
            counts['q1', True, 'linked'] = (pure, 0)
            counts['q1', True, 'ordered'] = (20 - pure, 2)
            counts['q1', False, 'ordered'] = (0, 18)
            result = frontier(counts)
            self.assertEqual(result['required']['q0'], 16)
            self.assertEqual(result['max_correct'], 98 + pure)
            self.assertEqual(result['max_q0_given_others'], pure)
            self.assertEqual(result['feasible_80_5'], pure == 16)

    def test_integral_caps_and_ceilings(self):
        counts = {(q, False, 'linked'): (0, 19) for q in PHASES[1:]}
        counts['q1', True, 'linked'] = (19, 0)
        result = frontier(counts)
        self.assertEqual(result['caps'], dict.fromkeys(PHASES, 0))
        self.assertEqual(result['required'], dict.fromkeys(PHASES, 16))
        self.assertEqual(result['max_correct'], 114)
        self.assertTrue(result['feasible_80_5'])

    def test_small_random_grids_against_complete_rules(self):
        rng = Random(80)
        for _ in range(16):
            counts = {(q, True, 'ordered'): (rng.randrange(4), rng.randint(1, 40))
                      for q in PHASES[1:]}
            counts['q2', False, 'ordered'] = (rng.randint(10, 70), rng.randrange(3))
            counts['q2', False, 'linked'] = (rng.randrange(4), rng.randint(1, 30))
            counts['q2', True, 'linked'] = (rng.randrange(4), rng.randint(0, 3))
            result = frontier(counts)
            self.assertEqual((result['max_correct'], result['unconstrained'],
                              result['max_q0_given_others'], result['feasible_80_5']),
                             exhaustive(counts))
            self.assertEqual(result, frontier(dict(reversed(counts.items()))))

    def test_missing_denominators_and_invalid_cells(self):
        valid = {(q, False, 'ordered'): (1, 1) for q in PHASES[1:]}
        for bad in ({}, {k: (0, 1) for k in valid}, {k: (1, 0) for k in valid},
                    {**valid, ('q0', True, 'ordered'): (1, 1)},
                    {**valid, ('q1', 1, 'linked'): (1, 1)},
                    {**valid, ('q1', True, 'other'): (1, 1)},
                    {**valid, ('q1', True, 'ordered'): (-1, 1)},
                    {**valid, ('q1', True, 'ordered'): (1, True)}):
            with self.assertRaises(ValueError):
                frontier(bad)


if __name__ == '__main__':
    unittest.main()
