import unittest

from phase_prepared440 import Branches, ShortMemory
from phase_obligation440 import History, delivered


class Contrasts(unittest.TestCase):
    def setUp(self):
        self.b = Branches(ShortMemory(3,{((),'C'):8, ((('C',200),),'H'):16,
                                         ((('C',None),),'H'):24}))

    def test_require_both(self):
        for old,open_ in [(False,False),(False,True),(True,False)]:
            s = History(self.b)
            self.assertEqual(s.issue(0,'C',old,open_),(8,)*6)

    def test_proposal_not_in_feedback(self):
        x,y = History(self.b),History(self.b)
        self.assertEqual(x.issue(0,'C',True,True),(8,1,9)*2)
        y.issue(0,'C',False,True)
        for obj in (x,y):
            obj.returned(0,200,True)
            self.assertEqual(obj.issue(1,'H',False,True),(16,16,16,24,24,24))

    def test_erasure(self):
        pred = History(self.b).issue(0,'C',True,True)
        self.assertEqual(delivered(pred,True),pred)
        self.assertEqual(delivered(pred,False),(63,)*6)

    def test_partial_or_malformed(self):
        with self.assertRaises(ValueError):
            delivered((1,2),True)
        with self.assertRaises(ValueError):
            delivered((True,)*6,False)
        with self.assertRaises(ValueError):
            History(self.b).issue(0,'C',None,True)
