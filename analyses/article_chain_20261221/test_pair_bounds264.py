"""Exhaustive short-list oracle and checks on the saved aggregate only."""
from itertools import permutations, product
import json
import unittest

from pair_bounds264 import DEST, MODES, bounds, order, outcomes


def oracle(a, b):
    if len(a) > len(b):
        return oracle(b, a)
    return {sum(a[i] and b[j] for i, j in enumerate(indices))
            for indices in permutations(range(len(b)), len(a))}


class PairBounds(unittest.TestCase):
    def test_all_patterns_up_to_four_each(self):
        patterns = [v for n in range(1, 5) for v in product((False, True), repeat=n)]
        for left, right in product(patterns, repeat=2):
            possible = oracle(left, right)
            row = bounds(left, right)
            self.assertEqual((row['minimum'], row['maximum']), (min(possible), max(possible)))
            self.assertIn(row['head'], possible)
            self.assertIn(row['tail'], possible)
            self.assertEqual(row['pairs'], min(len(left), len(right)))
            self.assertEqual(row['combinations_correct'],
                             sum(a and b for a, b in product(left, right)))
        self.assertEqual(len(patterns) ** 2, 900)

    def test_order_is_not_a_bound(self):
        r = bounds([True, False], [True, False])
        self.assertEqual((r['minimum'], r['maximum'], r['head'], r['tail']), (0, 1, 1, 1))
        r = bounds([True], [False, True, False])
        self.assertEqual((r['minimum'], r['maximum'], r['head'], r['tail']), (0, 1, 0, 0))

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            bounds([True], [])
        with self.assertRaises(TypeError):
            bounds([True], [1])

    def test_order_includes_ties(self):
        times = [(0,), (1,), (1,), (2,), (3,)]
        self.assertEqual(order(times, [1, 3], [0, 2, 4], True),
                         dict(earlier_q0=0, earlier_other=2, simultaneous=0))
        self.assertEqual(order(times, [1, 3], [0, 2, 4], False),
                         dict(earlier_q0=1, earlier_other=0, simultaneous=1))

    def test_strict_window_and_loss(self):
        correct = [8] * len(MODES)
        self.assertTrue(all(outcomes(correct, 8, 1, 2, 3).values()))
        self.assertFalse(any(outcomes(correct, 16, 1, 2, 3).values()))
        self.assertEqual(outcomes(correct, 8, 1, 1, 1),
                         dict(clean=True, stable=True, before_return=False,
                              window=False, stable_window=False))
        correct[-1] = 9  # contains the reference but is not a singleton
        self.assertEqual(outcomes(correct, 8, 1, 1, 3),
                         dict(clean=True, stable=False, before_return=True,
                              window=False, stable_window=False))
        self.assertFalse(outcomes(correct, 8, 1, 2, 3)['stable_window'])

    def test_aggregate(self):
        result = json.loads(DEST.read_bytes())
        self.assertEqual((result['queries'], result['modes']), (6088, 49))
        for group in result['results'].values():
            clean = group['clean']
            self.assertEqual(clean['pairs'], sum(group['order_head'].values()))
            self.assertEqual(clean['pairs'], sum(group['order_tail'].values()))
            for key in ('minimum', 'maximum', 'head', 'tail'):
                self.assertLessEqual(group['window'][key], group['before_return'][key])
                self.assertLessEqual(group['before_return'][key], clean[key])
                self.assertLessEqual(group['stable_window'][key], group['window'][key])
                self.assertLessEqual(group['stable_window'][key], group['stable'][key])
                self.assertLessEqual(group['stable'][key], clean[key])
        self.assertEqual(result['results']['all']['clean']['head'], 515)
        self.assertEqual(result['results']['all']['clean']['pairs'], 524)


if __name__ == '__main__':
    unittest.main()
