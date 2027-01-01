from itertools import product
import unittest

from phase_short_memory424 import ShortMemory
from phase_retirement442b import ConsistentRetirement
from phase_ledger443d import LedgerPrefix, amend


class LedgerTest(unittest.TestCase):
    def test_explicit_live_required(self):
        for history, compatible, live, mask in product(
                [(('C', None),), (('C', 409),)], (True, False), (True, None, False), range(1,64)):
            new = amend(mask, history, 'G', compatible, live)
            self.assertEqual(new, mask if live and not compatible else mask | 1)

    def test_lost_and_conflict(self):
        lines = [(('C',200,3),)*3]
        model = ConsistentRetirement(ShortMemory(3, {((('C',None),)*3, 'G'):2}), lines)
        for live, compatible in product((False, None, True),(True,False)):
            x = LedgerPrefix(model)
            for _ in range(3):
                x.issue('C')
                x.registered(compatible, live)
                x.returned(0)
            a, b = x.issue('G')
            self.assertEqual(a, 2 if live and not compatible else 3)
            self.assertEqual(b, 63)
            x.registered(False)
            x.returned(0)
            x.check_end()

    def test_invalid_confirmation(self):
        with self.assertRaises(ValueError):
            amend(2, (('C',None),), 'G', False, 1)
        with self.assertRaises(ValueError):
            amend(64, (('C',None),), 'G', False, True)
