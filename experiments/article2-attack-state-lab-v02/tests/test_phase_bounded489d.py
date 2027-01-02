import unittest

from phase_line489 import CUT, Evidence
from phase_bounded489d import Guard, Bounded


def tables():
    row = {(p, op): CUT * (1 if op == 'D' else -1)
           for p in (None,'D','O') for op in ('O','D')}
    return row, row


class TestBounded(unittest.TestCase):
    def test_reverse(self):
        old = Evidence(tables())
        new = Bounded(tables())
        for _ in range(100):
            self.assertEqual(old.observe('D'),1)
            self.assertEqual(new.observe('D'),1)
        self.assertEqual(new.observe('O'),0)
        self.assertEqual(new.observe('O'),-1)
        self.assertEqual(old.observe('O'),1)
        self.assertEqual(new.scores,(-CUT,-CUT))

    def test_break(self):
        v = Guard(tables())
        self.assertEqual(v.issue('D',3,(None,None)),2)
        self.assertEqual(v.issue(None,0,(None,None)),0)
        self.assertEqual(v.issue('O',5,(None,None)),4)
        self.assertEqual(v.issue('O',5,('O',200)),5)

    def test_two_active(self):
        v = Guard(tables())
        self.assertEqual(v.issue('D',11,(None,None)),11)
        self.assertEqual(v.issue('D',10,('D',200)),10)

    def test_reject(self):
        v = Guard(tables())
        for args in ((None,3,(None,None)), ('D',0,(None,None)), ('D',3,('O',999))):
            with self.assertRaises(ValueError):
                v.issue(*args)
        self.assertEqual(v.prefix.scores,(0.,0.))

    def test_unequal(self):
        x,y = tables()
        v = Bounded((x,{k:-n for k,n in y.items()}))
        self.assertEqual(v.observe('D'),0)
        self.assertEqual(v.observe('D'),0)

    def test_persistent_saturation(self):
        x,y = tables()
        v = Bounded(({k:10*n for k,n in x.items()},y))
        self.assertEqual(v.observe('O'),-1)
        self.assertEqual(v.scores,(-CUT,-CUT))
        self.assertEqual(v.observe('D'),0)
        self.assertEqual(v.scores,(CUT,0.))
