"""State-space checks with invented tables only."""
import unittest
from itertools import product

from phase_request_frontier import Frontier, Rule, UNKNOWN, decide
from phase_request_reconciled_hint import ALL, ConflictHistory, Hint, alternatives, union
from phase_request_series import Link


class Concealed(unittest.TestCase):
    def test_exact_union_including_unseen_object_and_span_boundaries(self):
        points = ((11, 12), (15, 17))
        partial = ((UNKNOWN,) * 3,) * 2
        for a, b in product((1, 2, 4, 8, 16, 32, ALL), repeat=2):
            first, second = Rule(a, ALL, points), Rule(b, b, ())
            row = {7: (first, second), None: (second, first)}
            table = Frontier(9, UNKNOWN, (UNKNOWN, UNKNOWN), {
                None: (partial, {None: (UNKNOWN, UNKNOWN)}), 1: (partial, row)})
            for t, verb in product(range(10, 19), ('GET', 'POST')):
                expected = {decide(table, t, verb, 1, n) for n in (7, 8, 55)}
                for bit in (True, False, None):
                    field = Hint('request', 'old', verb, 1, bit)
                    self.assertEqual(set(alternatives(table, t, field)), expected)
                    self.assertEqual(alternatives(table, t, field._replace(service=2)), (ALL,))
                    self.assertEqual(alternatives(table, 9, field), (ALL,))

    def test_veto_applied_per_alternative(self):
        guard = ConflictHistory()
        guard.begin((('a', 's'),), bytes([8]))
        self.assertTrue(guard.close((Link('a', 'new'),), verified=True))
        self.assertEqual(union((1, 8), guard, 'new'), (9, ALL, ALL))
        self.assertEqual(union((1, 8), guard, 'other'), (9, 9, 9))
        self.assertEqual(union((8, 32), guard, 'new'), (40, 40, 40))
        self.assertEqual(union((ALL, 8), guard, 'new'), (ALL,) * 3)
        self.assertEqual(union((), guard, 'new'), (ALL,) * 3)

    def test_every_combination_with_ambiguous_previous_group(self):
        for previous in range(1, 64):
            guard = ConflictHistory()
            guard.begin((('a', 's'),), bytes([previous]))
            guard.close((Link('a', 's'),), verified=True)
            for x, y in product((1, 2, 4, 8, 16, 32, ALL), repeat=2):
                valid = previous & 1 or 1 not in (x, y)
                weak = valid or previous.bit_count() > 1
                self.assertEqual(union((x, y), guard, 's'),
                                 (x | y, (x | y) if valid else ALL, (x | y) if weak else ALL))
