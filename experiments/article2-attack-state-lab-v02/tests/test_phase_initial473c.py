from types import SimpleNamespace
import unittest

from phase_scope467 import ALPHABET
from phase_initial473c import Initial


class InitialTest(unittest.TestCase):
    def setUp(self):
        rows=[{op:(m,{None:1}) for op in ALPHABET} for m in (1,8)]
        self.rules=Initial(SimpleNamespace(rows=rows),[
            [('G',200,0),('D',200,1),('D',200,3)],
            [('C',401,1)], [('C',200,0)], [], [('G',200,0)]])

    def test_first(self):
        a=self.rules.start('enrolled',enrolled=True)
        self.assertEqual(a.begin('G'),1)
        a.finish(None)
        self.assertEqual(a.begin('D'),2)
        a.finish(None)
        self.assertEqual(a.begin('D'),8)

    def test_tied(self):
        a=self.rules.start('enrolled',enrolled=True)
        self.assertEqual(a.begin('C'),3)

    def test_unseen(self):
        a=self.rules.start('enrolled',enrolled=True)
        self.assertEqual(a.begin('R'),1)

    def test_uncertain(self):
        self.assertEqual(self.rules.start('safe',enrolled=False).begin('D'),11)
        self.assertEqual(self.rules.start('enrolled',enrolled=False).begin('D'),1)
        self.assertEqual(self.rules.start('forced',enrolled=False).begin('D'),2)

    def test_order(self):
        with self.assertRaises(ValueError):
            self.rules.start('enrolled',enrolled=1)
        a=self.rules.start('base',enrolled=True)
        with self.assertRaises(ValueError):
            a.finish(None)
        self.assertEqual(a.begin('C'),1)
        with self.assertRaises(ValueError):
            a.begin('C')
