"""Check all small margins against explicit pairs of sets."""
from itertools import product
from unittest import TestCase

import outcome294 as outcome


class OrderOverlap(TestCase):
    def test_published_counts(self):
        result = outcome.check()
        self.assertEqual(result["intersection_bounds"], [241, 242])
        self.assertEqual(result["feasible_tables_row_major"],
                         [(241, 1, 42, 0), (242, 0, 41, 1)])

    def test_small_populations(self):
        for n in range(7):
            for s in range(n + 1):
                by_size = [set() for _ in range(n + 1)]
                for flags in product((0, 1), repeat=n):
                    by_size[sum(flags)].add(sum(flags[:s]))
                for p, expected in enumerate(by_size):
                    self.assertEqual(outcome.bounds(n, s, p), (min(expected), max(expected)))
                    self.assertEqual({t[0] for t in outcome.tables(n, s, p)}, expected)

    def test_invalid_margins(self):
        for counts in ((-1, 0, 0), (1, -1, 0), (2, 0, 3), (2, 3, 0), (3, 1.5, 1)):
            with self.assertRaises(ValueError):
                outcome.bounds(*counts)
            with self.assertRaises(ValueError):
                list(outcome.tables(*counts))
