import unittest

from phase_consumed_step436 import Frontier, Receipt, UNKNOWN, Answer
from phase_short_memory424 import ShortMemory


class Consumption(unittest.TestCase):
    def setUp(self):
        self.m = ShortMemory(3,{((), 'C'):2, ((('O',200),),'C'):8})
        self.f = Frontier(self.m)
        self.f.append(1,11)
        self.f.append(2,7,(('O',200),))

    def test_return_to_suspended_task(self):
        self.assertEqual(self.f.choose(1,'C',Receipt(1,'C',2,7)),Answer(2,8))
        self.assertEqual(self.f.choose(2,'C',Receipt(2,'C',1,11)),Answer(1,2))
        self.assertEqual(self.f.choose(3,'C',Receipt(3,'C',1,11)),UNKNOWN)

    def test_lost(self):
        self.assertEqual(self.f.choose(1,'C',None),Answer(None,10))
        self.assertEqual(self.f.choose(2,'C',Receipt(2,'C',1,11)),UNKNOWN)

    def test_gap(self):
        self.assertEqual(self.f.choose(2,'C',Receipt(2,'C',1,11)),UNKNOWN)

    def test_mismatch(self):
        self.assertEqual(self.f.choose(1,'C',Receipt(1,'C',2,11)),UNKNOWN)
        self.assertFalse(self.f.valid)

    def test_foreign_operation(self):
        self.assertEqual(self.f.choose(1,'C',Receipt(1,'D',1,11)),UNKNOWN)

    def test_reuse(self):
        with self.assertRaises(ValueError):
            self.f.append(2,3)

    def test_invalid_prior(self):
        with self.assertRaises(ValueError):
            self.f.append(3,3,(('BAD',200),))
