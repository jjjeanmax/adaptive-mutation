from collections import Counter
import unittest

from contrast26 import purpose


class Purpose(unittest.TestCase):
    def test_limit_counts_rows_and_keeps_ties(self):
        cells = {1:Counter(a=2,b=2),2:Counter(a=1,b=1,c=1),3:Counter(a=1)}
        self.assertEqual(purpose.summarize(cells),dict(cells=3,mixed=2,rows=8,maximum=4))

    def test_one_bit_cannot_replace_the_mechanism(self):
        for facts in ('both','reverse'):
            for mechanism in ('q1','q2','q3','q4','q5'):
                self.assertEqual(purpose.actual_role(True,mechanism,facts,1),'a0')
            self.assertNotEqual(purpose.actual_role(False,'q3',facts,1),
                                purpose.actual_role(False,'q5',facts,1))
        with self.assertRaises(ValueError):
            purpose.actual_role(None,'q3','both',1)

    def test_reconstruct_paired_outcomes_without_imputing_counterfactuals(self):
        r = purpose.audit()
        self.assertEqual(r['new_executions'],0)
        self.assertEqual(r['totals'],dict(observed=320, correct=180, excluded=60, ambiguous=80,
                         binary_agrees=320, direct_agrees=320, changed=80, same_outcome=320,
                         change_to_hold=16, lost_routine_in_phase_arm=8, unexecuted_proposal=64))
        self.assertEqual(r['matched']['both'],24)
        self.assertEqual(r['matched']['neither'],136)
        self.assertEqual(r['phases']['q4']['changed'],0)
        self.assertEqual(r['phases']['q0']['changed'],16)
        for q in ('q1','q2','q3','q5'):
            self.assertEqual(r['phases'][q]['changed'],16)
        for key, n, mixed, best in (
                ('phase_limit',100,80,220),('choice_limit',100,64,240),
                ('detailed_phase_limit',120,60,240),('detailed_choice_limit',120,48,256)):
            self.assertEqual(r[key],dict(cells=n,mixed=mixed,rows=320,maximum=best))
