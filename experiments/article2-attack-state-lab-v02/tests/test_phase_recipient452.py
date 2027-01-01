import itertools
import unittest

from phase_recipient452 import OLD, FRESH, UNKNOWN, MAP, OBJECT, NORMAL, probe, decide


class RecipientTests(unittest.TestCase):
    def test_entire_contract(self):
        for even, odd in itertools.product(range(5), repeat=2):
            def simulator(x):
                source = (even, odd)[x % 2]
                return x if source == 4 else source
            truth = (OLD if min(even, odd) < 4 else 0) | (FRESH if max(even, odd) == 4 else 0)
            self.assertEqual(probe(simulator, parity_contract=True), truth)

    def test_two_values_can_be_misleading(self):
        def simulator(x):
            return x if x % 2 else 1
        self.assertEqual(probe(simulator, parity_contract=True, both=False), OLD)
        self.assertEqual(probe(simulator, parity_contract=True), UNKNOWN)

    def test_stale(self):
        for col in (MAP, OBJECT):
            for epoch in (None, 1, False, 2.0):
                self.assertEqual(decide(col, OLD, epoch, 2, exclusive=True), (UNKNOWN, NORMAL | col))

    def test_source_can_have_two_purposes(self):
        for col in (MAP, OBJECT):
            self.assertEqual(decide(col, FRESH, 1, 1, exclusive=False), (FRESH, NORMAL | col))
            self.assertEqual(decide(col, FRESH, 1, 1, exclusive=True), (FRESH, col))
            self.assertEqual(decide(col, OLD, 1, 1, exclusive=False), (OLD, NORMAL))

    def test_bad_output(self):
        for v in (None, -1, 7, True, 2.0):
            self.assertEqual(probe(lambda x: v, parity_contract=True), UNKNOWN)
        self.assertEqual(probe(lambda x: 3 - x, parity_contract=True), UNKNOWN)

    def test_missing_contract(self):
        self.assertEqual(probe(None, parity_contract=True), UNKNOWN)
        self.assertEqual(probe(lambda x: self.fail(), parity_contract=False), UNKNOWN)
        with self.assertRaises(ValueError):
            decide(MAP, True, 1, 1, exclusive=True)
        with self.assertRaises(ValueError):
            decide(MAP, FRESH, 1, True, exclusive=True)
