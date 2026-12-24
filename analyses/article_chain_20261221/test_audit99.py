"""Regression checks for the independent three-option REFRESH99 recount."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit99 as a


def log(*pairs):
    rows = [[1,6,6,q,s] for q,s in pairs]
    return rows+[[1,6,6,0,0] for _ in range(477-len(rows))]


class Recount(unittest.TestCase):
    def test_force_second_and_third(self):
        for first in range(7):
            decision = a.decide([first],first,False)
            self.assertEqual(decision,None if first in (4,6) else first)
        self.assertIsNone(a.decide([4,4],5,False))
        self.assertIsNone(a.decide([6,6],6,True))
        self.assertEqual(a.decide([4,4,4],4,True),4)
        self.assertEqual(a.decide([4,4,4],3,True),6)
        self.assertEqual(a.decide([6,6,6],6,True),6)

    def test_disagreeing_codes(self):
        for pair in [(4,5),(5,4),(0,4),(4,0)]:
            self.assertEqual(a.decide(pair,pair[-1],True),6)
        self.assertEqual(a.decide([0,5],3,True),5)
        self.assertEqual(a.decide([5,6,3],3,True),6)
        self.assertEqual(a.decide([6,6,5],5,True),5)

    def test_two_confirmations_for_zero(self):
        self.assertIsNone(a.decide([0],0,True))
        self.assertEqual(a.decide([0,0],6,True),0)
        self.assertIsNone(a.decide([6,0],0,True))
        self.assertEqual(a.decide([6,0,0],6,True),0)
        self.assertEqual(a.decide([0,6,0],0,True),6)
        self.assertEqual(a.decide([0,6,0],0,False),0)
        self.assertEqual(a.decide([5,0,0],0,True),6)

    def test_previous_four_raw_ticks_only(self):
        rows = log((5,5))
        result = list(a.stream(rows))
        self.assertEqual(len(result),120)
        self.assertEqual(result[0][2][:2],(0,5))
        self.assertEqual(result[1][2][:2],(1,0))
        self.assertEqual(result[2][2][:2],(0,0))
        # A non-request measurement changes the history too.
        rows[6][3]=4
        self.assertEqual(list(a.stream(rows))[2][2][:2],(1,0))

    def test_output_is_prefix_only_and_last_decision_must_exist(self):
        rows = log((4,4),(6,2),(4,4))
        rows[-1][3:5] = [4,4]
        result = list(a.stream(rows))
        self.assertEqual(result[0][2][:2],(2,4))
        self.assertEqual(result[-1][2][:2],(0,6))
        self.assertEqual(result[-1][1][:2],(0,4))
        rows[3]=[1,6,6,5,5]
        self.assertEqual(next(a.stream(rows)),result[0])

    def test_timing_queue_and_first_interval(self):
        rows = log((4,4),(4,6),(4,4))
        rows[0][0]=a.DUE-2
        t,old,new = next(a.stream(rows))
        self.assertEqual(old,(0,4,t+a.DUE-2))
        self.assertEqual(new,(2,4,t+a.DUE))
        for gap,expected in [(0,'hit'),(1,'late')]:
            c = a.table()
            status = a.score(c,(2,4,new[2]+gap),t,[0],[4],False)
            self.assertEqual(status,expected)
            self.assertEqual(c[4]['use_'+expected],1)
        c = a.table()
        self.assertEqual(a.score(c,new,t,[0,t+a.DUE],[4,5],False),'late')
        self.assertEqual(c[5]['use_first_wrong'],1)
        self.assertEqual(c[5]['use_as_4'],1)

    def test_anchor_left_limit_and_horizon(self):
        c = a.table()
        t = a.PERIOD
        a.score(c,(0,4,t+1),t,[0,t],[4,5],False)
        self.assertEqual((c[4]['late'],c[5]['use_wrong']),(1,1))
        a.score(c,(1,5,a.HORIZON),a.HORIZON-a.PERIOD,[0,t],[4,5],False)
        self.assertEqual((c[5]['late'],c[5]['use_n']),(1,1))

    def test_invalid_input_and_baseline_mismatch(self):
        for invalid in [log()[:-1],log((7,0)),log((True,1)),[[0,6,6,1,1]]+log()[1:]]:
            with self.assertRaises(ValueError):
                list(a.stream(invalid))
        saved = a.table()
        saved[0]['wrong'] = 1
        with self.assertRaises(ValueError):
            a.validate(a.table(),saved)

    def test_thresholds(self):
        c = dict(n=20,hit=16,wrong=1)
        self.assertTrue(a.passed(c,''))
        self.assertFalse(a.passed(dict(c,wrong=2),''))
        self.assertFalse(a.passed(dict(c,hit=15),''))
        self.assertFalse(a.passed(dict(n=0,hit=0,wrong=0),''))


if __name__=='__main__':
    unittest.main()
