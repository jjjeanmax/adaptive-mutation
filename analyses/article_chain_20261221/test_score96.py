"""Paired scoring and causal response policy, including censoring at 24 seconds."""
from collections import Counter
import itertools
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score96 import START, STEP, RULES, schedule, replies, groups, evaluate, finish, BINS


def row(a=0,b=0,c=0,d=0):
    return [1,a,b,c,d]+[v for k in (a,b,c) for v in ([-1]*6 if k==6 else
            [1000000*int(j==k) for j in range(6)])]


def play(rows,ts=(0,),qs=(0,)):
    bins = {name:[Counter() for _ in range(10)] for name in BINS}
    cells = groups()
    evaluate(rows,ts,qs,False,cells,bins,{m:[] for m in RULES},Counter())
    return finish(cells),bins,cells


class ServiceScore(unittest.TestCase):
    def test_orders(self):
        for a,b,o,x,y in itertools.product((0,5,6),repeat=5):
            out = dict(zip(RULES,replies(row(a,b,1,o),row(x,y)),strict=True))
            self.assertEqual(out['selective95'],(0,a) if a==o and a<6 else (1,x))
            self.assertEqual(out['duration'],(0,b))
            self.assertEqual(out['selective'],(0,a) if a==b and a<6 else (1,y))
            self.assertEqual(out['strict'],(0,a) if a==b and a<6 else (1,y if x==y else 6))

    def test_receipt_clock(self):
        log = [row() for _ in range(477)]
        log[0]=row(4,5,5,4)
        log[1]=row(5,5,5,4)
        totals,bins,cells=play(log,[0,START+STEP+1],[4,5])
        self.assertEqual(cells['selective'][4]['wrong'],1)
        self.assertEqual(cells['selective'][5]['use_hit'],1)
        self.assertEqual(cells['duration'][4]['use_wrong'],1)
        self.assertEqual(totals['instant']['use_n'],119)
        self.assertEqual(bins['duration'][9]['six_squared'],240*10**12)

    def test_incomplete(self):
        log=[row() for _ in range(477)]
        log[-1]=row(2,6,6,6)
        t,_,_=play(log)
        self.assertEqual(t['selective']['terminal'],1)
        self.assertEqual(t['selective']['unknown'],1)
        self.assertEqual(t['instant']['use_n'],t['selective']['use_n'])

    def test_bad_posterior(self):
        log=[row() for _ in range(477)]
        log[0][5]=12345
        with self.assertRaises(ValueError):
            schedule(log)

    def test_cut_correct_when_actual_changes(self):
        log=[row(4,4,4,4) for _ in range(477)]
        _,_,c=play(log,[0,START+1],[4,5])
        self.assertEqual(c['duration'][4]['late'],1)
        self.assertEqual(c['duration'][5]['use_as_4'],119)


if __name__=='__main__':
    unittest.main()
