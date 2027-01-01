import unittest

from phase_active_context460c import Contexts, estimate
from phase_reference460 import UNKNOWN


class TestContextReader(unittest.TestCase):
    def setUp(self):
        self.prior = (1,1,2,63)
        self.c = Contexts()
        self.c.open(5,1,7)
        self.c.open(6,1,7)
        self.c.visit(5,True)
        self.c.visit(6,False)

    def test_latest_need_not_be_used(self):
        v = estimate(self.c.snapshot(5,2),self.prior)
        self.assertEqual(v,((2,2,8,9),True))
        self.assertEqual(estimate(self.c.snapshot(6,2),self.prior),((2,2,2,3),False))

    def test_scope_and_substitution(self):
        self.c.share(5,1,2)
        self.assertEqual(estimate(self.c.snapshot(5,2),self.prior),((1,1,1,9),False))
        v = estimate(self.c.snapshot(5,3),self.prior)
        self.assertEqual(v,((2,2,8,9),True))

    def test_incomplete(self):
        self.c.open(7,1,7)
        self.assertEqual(self.c.snapshot(7,2),(UNKNOWN,None,None))
        self.assertEqual(self.c.snapshot(155,2),(UNKNOWN,None,None))
        self.assertEqual(estimate(self.c.snapshot(155,2),self.prior),((63,)*4,False))
        with self.assertRaises(ValueError):
            self.c.visit(6,1)
