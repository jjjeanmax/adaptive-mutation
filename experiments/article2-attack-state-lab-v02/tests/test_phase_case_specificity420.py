from collections import Counter
from itertools import combinations
import unittest

from phase_case_specificity420 import Specificity, strength


class TestSpecificity(unittest.TestCase):
    def test_tied_rows_count_alerts_not_distinct_pairs(self):
        state = Specificity()
        rows = (('a', 1), ('a', 1), ('a', None), ('b', 1), ('b', 2))
        zero = (0, 0, 0, 0)
        self.assertEqual(state.before(10, rows), (zero, zero, None, zero, zero))
        query = (('b', 1), ('a', 2), ('a', None), ('a', 1), ('c', 3))
        self.assertEqual(state.before(11, query), (
            (4, 3, 2, 1), (4, 1, 2, 0), None, (4, 3, 2, 2), (4, 0, 0, 0)))

    def test_only_strictly_earlier_availability_counts(self):
        state = Specificity(lag=3)
        rows = (('a', 0),)
        for second, n in ((0, 0), (3, 0), (4, 1), (6, 1), (7, 2), (88, 5)):
            self.assertEqual(state.before(second, rows), ((n, n, n, n),))

    def test_delayed_and_missing_seconds_match_explicit_history(self):
        batches = [(1, (('a', 3),)), (9, (('x', None),)), (11, (('b', 0), ('a', 2))),
                   (14, (('b', 0),)), (15, (('a', 3),)), (16, (('a', 2), ('b', 0))),
                   (40, (('x', 0),)), (41, (('b', 0),))]
        for lag in (0, 3, 30):
            for period in (0, 1, 2, 3, 7):
                state = Specificity(lag, period)
                for second, rows in batches:
                    prior = [(d, a) for i, (t, batch) in enumerate(batches)
                             if t+lag < second and (not period or i % period)
                             for d, a in batch if a is not None]
                    expected = []
                    for pair in rows:
                        detector, account = pair
                        expected.append(None if account is None else (
                            len(prior), sum(a == account for d, a in prior),
                            sum(d == detector for d, a in prior), prior.count(pair)))
                    self.assertEqual(state.before(second, rows), tuple(expected))

    def test_organizations_are_separate_and_there_is_no_sliding_window(self):
        one, two = Specificity(), Specificity()
        one.before(0, (('x', 9),))
        for t in range(1, 101):
            one.before(t, (('y', 0),))
        self.assertEqual(one.before(102, (('x', 9),)), ((101, 1, 1, 1),))
        self.assertEqual(two.before(102, (('x', 9),)), ((0, 0, 0, 0),))

    def test_validation_precedes_state_changes(self):
        for v in (True, -1, 3.0, None):
            with self.assertRaises(ValueError):
                Specificity(lag=v)
            with self.assertRaises(ValueError):
                Specificity(omit_period=v)
        state = Specificity(omit_period=2)
        state.before(1, (('d', 1),))
        for t in (True, 1, 0, 2.0):
            with self.assertRaises(ValueError):
                state.before(t, (('d', 1),))
        for rows in (None, (), [('d', 1)], (['d', 1],), (('d',),), ((' ', 1),),
                     ((2, 1),), (('d', True),), (('d', 1), ('d', 3.0))):
            with self.assertRaises(ValueError):
                state.before(2, rows)
        state.before(2, (('d', 1),))
        self.assertEqual(state.before(3, (('d', 1),)), ((1, 1, 1, 1),))


class TestStrength(unittest.TestCase):
    def test_all_small_tables_by_enumerating_assignments(self):
        for n in range(13):
            for a in range(n+1):
                for d in range(n+1):
                    # Assign the d detector alerts to all equally likely subsets.
                    hist = Counter(sum(i < a for i in subset)
                                   for subset in combinations(range(n), d))
                    total = sum(hist.values())
                    for x in hist:
                        low = sum(v for i, v in hist.items() if i <= x)
                        high = sum(v for i, v in hist.items() if i >= x)
                        expected = (int(100*high <= total) + int(10*high <= total)
                                    - int(100*low <= total) - int(10*low <= total))
                        counts = n, a, d, x
                        self.assertEqual(strength(counts), expected, counts)

    def test_inclusive_thresholds_and_integer_precision(self):
        for factor, level in ((10, 1), (100, 2)):
            for units in (1, 10**20):
                for delta, expected in ((-1, level-1), (0, level), (1, level)):
                    n = factor*units+delta
                    self.assertEqual(strength((n, units, 1, 1)), expected)
                    self.assertEqual(strength((n, n-units, 1, 0)), -expected)
                    self.assertEqual(strength((n, n-units, n-1, n-units)), expected)
                    self.assertEqual(strength((n, units, n-1, units-1)), -expected)

    def test_large_balanced_and_sparse_margins(self):
        n = 1_000_000
        for x, expected in ((0, -2), (249500, -1), (250000, 0), (250500, 1), (500000, 2)):
            self.assertEqual(strength((n, n//2, n//2, x)), expected)
        self.assertEqual(strength((n, 32, 32, 0)), 0)
        self.assertEqual(strength((n, 32, 32, 1)), 2)

    def test_missing_is_distinct_from_no_history_or_fixed_margins(self):
        self.assertIsNone(strength(None))
        for counts in ((0, 0, 0, 0), (4, 0, 1, 0), (4, 4, 2, 2), (4, 3, 4, 3)):
            self.assertEqual(strength(counts), 0)

    def test_inconsistent_counts_raise(self):
        bad = ((), (3, 1), [3, 1, 1, 0], (-1, 0, 0, 0), (3, 4, 1, 1),
               (3, 1, 4, 0), (3, -1, 1, 0), (3, 1, 1, -1), (3, 1, 2, 2), (3, 2, 2, 0))
        for counts in bad:
            with self.assertRaises(ValueError):
                strength(counts)
        for i in range(4):
            counts = [1] * 4
            for value in (True, 1.0, '1'):
                counts[i] = value
                with self.assertRaises(ValueError):
                    strength(tuple(counts))
