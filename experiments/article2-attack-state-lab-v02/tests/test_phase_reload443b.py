import unittest
from itertools import product

from phase_reload443b import ReloadGuard, routine_possible, LEVELS
from phase_short_memory424 import ShortMemory
from phase_retirement442b import ConsistentRetirement


class ReloadTest(unittest.TestCase):
    def setUp(self):
        self.lines = [(('C', 200, 3), ('C', 200, 3), ('C', 409, 3))]
        self.h = (('C',200), ('C',200), ('C',409))
        self.base = ShortMemory(3, {(self.h, 'G'): 4})
        self.model = ReloadGuard(self.base, self.lines)

    def test_paired_notice(self):
        self.assertEqual(self.model.answer(self.h, 'G', True), 3)
        self.assertEqual(self.model.answer(self.h, 'G', False), 5)

    def test_never_drops_phase(self):
        old = ConsistentRetirement(self.base, self.lines)
        for mask, act, delivered, level in product(range(8), 'GDCRXOHJ', (True,False), LEVELS):
            h = tuple((a, None if mask >> i & 1 else s) for i,(a,s) in enumerate(self.h))
            prev = old.answer(h, act, delivered)
            new = ReloadGuard(self.base, self.lines, level).answer(h, act, delivered)
            self.assertIn(new, (prev, prev | 1))
            if act == 'G' and level != 'confirmed':
                self.assertTrue(new & 1)
            if act != 'G':
                self.assertEqual(prev,new)

    def test_serial(self):
        c = self.model.cursor()
        for i, (op, code) in enumerate(self.h):
            c.issue(i, op)
            c.finish(i, code, i == 2)
        self.assertEqual(c.issue(3, 'G'), 3)
        c.finish(3, 200)
        self.assertFalse(c.previous)

    def test_hypotheses(self):
        for level in LEVELS:
            self.assertFalse(routine_possible((), 'G', True, level))
            self.assertFalse(routine_possible((('C',200),), 'G', True, level))
            self.assertEqual(routine_possible((('X',None),), 'G', True, level),level=='any')
            self.assertEqual(routine_possible((('C',409),), 'G', False, level),
                             level in ('catalog','any'))

    def test_inputs(self):
        for bad in (True, 1, -1):
            with self.assertRaises(ValueError):
                routine_possible((('C',bad),), 'G', True)
        with self.assertRaises(ValueError):
            ReloadGuard(self.base, self.lines, 'invalid')
        with self.assertRaises(ValueError):
            self.model.answer(self.h, 'G', 1)
