from collections import Counter
from itertools import product
import unittest

from limits190 import minimum, decompose


class Limits(unittest.TestCase):
    def test_exact_on_all_small_tables(self):
        for a,b,c in product(range(4),repeat=3):
            attainable={}
            for i,j,k in product(range(a+1),range(b+1),range(c+1)):
                for x,y in product(range(i+k+1),range(j+k+1)):
                    attainable[x,y]=min(attainable.get((x,y),10),i+j+k)
            for x,y in product(range(8),repeat=2):
                self.assertEqual(minimum((x,y),(0,a,b,c)),attainable.get((x,y)))

    def test_disagreeing_deadlines(self):
        a=decompose(Counter({(True,1):3,(True,2):2}))
        self.assertEqual(a['correct_both'],0)
        self.assertEqual(a['required'],4)
        self.assertEqual(a['time_edits_only'],3)
        self.assertIsNone(a['label_edits_only'])
        self.assertEqual(a['at_least_new_deliveries'],2)

    def test_one_change_satisfies_both(self):
        a=decompose(Counter({(True,3):3,(True,0):1,(False,3):1}))
        self.assertEqual(a['time_edits_only'],1)
        self.assertEqual(a['label_edits_only'],1)

    def test_no_answer_can_make_a_late_observation_timely(self):
        a=decompose(Counter({(True,3):3,(False,0):2}))
        self.assertIsNone(a['label_edits_only'])
        self.assertIsNone(a['time_edits_only'])
        self.assertEqual(a['at_least_new_deliveries'],1)
        self.assertEqual(a['at_least_new_correct'],1)
