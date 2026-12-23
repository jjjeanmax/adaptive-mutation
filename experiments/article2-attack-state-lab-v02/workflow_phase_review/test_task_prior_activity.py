"""Artificial timestamps, no labels or assumptions about incident phases."""

import random
import unittest

from .task_prior_activity import prior_counts


def direct(rows, lag, window):
    """Count qualifying pairs individually, without sorting or hashing signatures."""
    result = {}
    for org, case, stamp, signature in rows:
        same = total = 0
        for other_org, _, other_stamp, other_signature in rows:
            age = stamp - other_stamp
            if (org == other_org and age > lag
                    and (window is None or age <= lag + window)):
                total += 1
                same += other_signature == signature
        result[org, case] = same, total
    return result


class PriorActivity(unittest.TestCase):
    def test_strict_cutoff_and_inclusive_lower_boundary(self):
        rows = [(0, 0, 10, ("A",)), (0, 1, 8, ("A",)), (0, 2, 7, ("B",)),
                (0, 3, 5, ("A",)), (0, 4, 4, ("A",)), (0, 5, 10, ("B",))]
        self.assertEqual(prior_counts(iter(rows), 2, window=3), {
            (0, 0): (1, 2), (0, 1): (2, 2), (0, 2): (0, 1),
            (0, 3): (0, 0), (0, 4): (0, 0), (0, 5): (1, 2),
        })
        self.assertEqual(prior_counts(rows, 2)[0, 0], (2, 3))

    def test_zero_stamp_and_ties_never_count_each_other(self):
        rows = [(0, 0, 0, ()), (0, 1, 0, ()), (0, 2, 1, ()), (0, 3, 1, (1,))]
        self.assertEqual(prior_counts(reversed(rows), 0, window=1), {
            (0, 0): (0, 0), (0, 1): (0, 0), (0, 2): (2, 2), (0, 3): (0, 2),
        })
        self.assertEqual(prior_counts([], 0), {})

    def test_future_and_unavailable_rows_cannot_affect_prior_counts(self):
        prefix = [(0, i, 3 * i, ("X",)) for i in range(5)]
        extra = [(0, i, t, ("X",)) for i, t in enumerate((10, 11, 12, 13, 100), 5)]
        for window in (None, 5):
            expected = prior_counts(prefix, 2, window=window)
            combined = prior_counts(extra + prefix, 2, window=window)
            self.assertEqual(expected, {k: combined[k] for k in expected})

    def test_same_case_number_across_organizations_is_valid_and_isolated(self):
        rows = [(0, 4, 1, (1,)), (1, 4, 3, (1,)), (1, 5, 4, (1,)),
                (0, 5, 5, ("x",))]
        self.assertEqual(prior_counts(rows, 0), {
            (0, 4): (0, 0), (1, 4): (0, 0), (1, 5): (1, 1), (0, 5): (0, 1),
        })

    def test_independent_pairwise_check_on_unsorted_single_pass_inputs(self):
        rng = random.Random(1701)
        signatures = [(), (2,), ("two",), (None, (1, 4)), (b"bytes",)]
        rows = [(org, case, rng.randrange(26), rng.choice(signatures))
                for org in range(4) for case in range(45)]
        for lag in (0, 1, 3, 26):
            for window in (None, 1, 4, 50):
                with self.subTest(lag=lag, window=window):
                    rng.shuffle(rows)
                    self.assertEqual(prior_counts(iter(rows), lag, window=window),
                                     direct(rows, lag, window))

    def test_duplicates_cannot_be_silently_counted_or_overwritten(self):
        first = (0, 7, 1, (2,))
        for duplicate in (first, (0, 7, 2, (3,))):
            with self.assertRaisesRegex(ValueError, "duplicate"):
                prior_counts([first, (1, 7, 1, (2,)), duplicate], 0)

    def test_invalid_bounds_even_without_data(self):
        for bad in (True, False, -1, 0.0, "0", None):
            with self.assertRaises(ValueError):
                prior_counts([], bad)
        for bad in (True, False, -1, 0, 1.0, "1"):
            with self.assertRaises(ValueError):
                prior_counts([], 0, window=bad)

    def test_invalid_rows_and_signature(self):
        for bad in (None, [0, 1, 2, ()], (), (0, 1, 2), (0, 1, 2, (), "label"),
                    (0, 1, 2, "text"), (0, 1, 2, ([1],)), (0, 1, 2, (({},),))):
            with self.subTest(row=bad), self.assertRaises(ValueError):
                prior_counts([bad], 0)
        for column in range(3):
            for bad in (True, False, -1, 1.0, "2", None):
                row = [0, 1, 2, ()]
                row[column] = bad
                with self.assertRaises(ValueError):
                    prior_counts([tuple(row)], 0)
        with self.assertRaises(ValueError):
            prior_counts(None, 0)
