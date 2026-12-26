"""Fixture-only tests. No network or log content."""
from itertools import product
import unittest
from alignment173 import bounds,can_assign_distinct,links,onset,opportunity


class Overlap(unittest.TestCase):
    def test_half_open(self):
        spans = [(0,10),(10,20),(11,19),(20,21),(9,20),(9,21)]
        self.assertEqual(bounds(10,20,spans,0),({1,2,4,5},{1,4,5}))
        self.assertEqual(bounds(10,20,spans,1),(set(range(6)),{5}))
        with self.assertRaises(ValueError):
            bounds(10,20,[(10,10)],1)

    def test_distinct_sufficient_not_assumed(self):
        self.assertTrue(can_assign_distinct([{1,2,3}]*2))
        self.assertFalse(can_assign_distinct([{1,2}]*3))
        self.assertFalse(can_assign_distinct([{1},{2}]))
        self.assertFalse(can_assign_distinct([]))
        self.assertEqual(links([(0,2),(4,6)],[(0,3)]*2,0)['empty'],1)

    def test_uncertainty_exhaustive(self):
        for u in range(3):
            errors = range(-u,u+1)
            for hi in (18,310):
                for t in (7,9,10,11,17,18,19,259,260,261):
                    hit = [lo<=at<min(lo+250,end) for i,j,k in product(errors,repeat=3)
                           for at,lo,end in [(t+i,10+j,hi+k)]]
                    self.assertEqual(opportunity(t,10,hi,u),(any(hit),all(hit)))

    def test_one_run_once_even_if_both_marks(self):
        x = onset([(0,300,(0,1)),(2,1000,(252,253)),(0,200,(200,))],0)
        self.assertEqual(x,dict(marked=3,nominal_inside=2,nominal_equal=1,nominal_strict=1,
                                min_positive_ms=1,possible_first_250ms=1,one_stamp_certain_first_250ms=1))
        self.assertEqual(opportunity(5,5,500,0),(True,True))
        self.assertEqual(opportunity(5,5,500,1),(True,False))


if __name__=='__main__':
    unittest.main()
