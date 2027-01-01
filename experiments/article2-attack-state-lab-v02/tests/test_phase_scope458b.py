import unittest
from phase_scope458b import estimate


class Scope(unittest.TestCase):
    def setUp(self):
        self.active = (82,56,1,4)
        self.grants = (82,(4,))
        self.rows = ((9,4,1),(3,7,1),(5,7,-1),(8,11,-1))
        self.selection = (56,self.rows,self.rows)

    def test_partial_cancellation(self):
        self.assertEqual(estimate(self.active,self.grants,self.selection),((7,11),(11,)))
        self.assertEqual(estimate(self.active,self.grants,self.selection,weighted=False),
                         ((7,11),(7,11)))
        self.assertEqual(estimate((82,56,3,4),(82,(4,7,11)),self.selection),((),()))

    def test_closed_changed_or_stale(self):
        for active in (None,(49,56,1,4),(82,84,1,4),(82,56,2,4),(82,56,1,3)):
            self.assertIsNone(estimate(active,self.grants,self.selection))
        self.assertIsNone(estimate(self.active,None,self.selection))
        self.assertIsNone(estimate(self.active,self.grants,None))

    def test_disagree_missing_duplicate_invalid(self):
        r = self.rows
        self.assertIsNone(estimate(self.active,self.grants,(56,r,r[:-1])))
        for x in (r[:-1], r[:3]+r[:1], r[:3]+((1,9,0),), r[:3]+((1,9,True),)):
            self.assertIsNone(estimate(self.active,self.grants,(56,x,x)))

    def test_correlated_fault_is_undetectable(self):
        bogus = self.rows[:3]+((8,4,1),)
        self.assertEqual(estimate(self.active,self.grants,(56,bogus,bogus)),((7,),()))
