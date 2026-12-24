"""Delivery checks for independent tasks and matched pairs."""
import unittest
from adaptive95 import Adaptive, ALL, FIRST, STEP, DUE
from matched95 import anchors, compare, bounds


class Timing(unittest.TestCase):
    def setUp(self):
        self.engine = Adaptive()
        self.a, self.b = ('s','a'), ('s','b')

    def test_isolation(self):
        e = self.engine
        self.assertEqual(e.update(self.a,FIRST,FIRST+1,1,6).reason,'pending')
        self.assertEqual(e.update(self.b,FIRST,FIRST+1,0,0).possible,(0,))
        cut = FIRST+STEP
        self.assertEqual(e.update(self.b,cut,cut+1,4,4).reason,'between_requests')
        answer = e.update(self.a,cut,cut+1,3,6)
        self.assertEqual((answer.request_ns,answer.possible),(FIRST,(3,)))

    def test_deadline_and_absence(self):
        for lag,ok,reason in [(DUE,True,'refreshed'),(DUE+1,True,'overdue'),(DUE,False,'missing_source')]:
            e = self.engine
            e.update(self.a,FIRST,FIRST,6,6)
            d = e.update(self.a,FIRST+STEP,FIRST+lag,2,2,available=ok,final=True)
            self.assertEqual(d.reason,reason)
            self.assertEqual(d.possible,(2,) if reason=='refreshed' else ALL)

    def test_no_next_tick(self):
        d = self.engine.update(self.a,FIRST,FIRST,1,2,final=True)
        self.assertEqual((d.reason,d.possible),('no_followup',ALL))

    def test_reject_gap_and_bad_scope(self):
        for key,cut in [(('s',''),FIRST),(self.a,FIRST+STEP)]:
            with self.assertRaises(ValueError):
                self.engine.update(key,cut,cut,1,1)

    def test_bounds_exhaustive(self):
        from itertools import permutations
        for a in range(5):
            for b in range(5):
                for ha in range(a+1):
                    for hb in range(b+1):
                        hits = [sum(i<ha and j<hb for i,j in zip(x,y))
                                for x in permutations(range(a)) for y in permutations(range(b))]
                        self.assertEqual(bounds(a,b,ha,hb),(min(hits),max(hits)))

    def test_matching_clocks(self):
        log = [[1,6,6,6]+[-1]*6 for _ in range(477)]
        log[0]=[1,0,0,0,0,900000,20000,0,900000,20000]
        log[1][1]=0
        y,_,valid,calls=next(anchors(log,[0,FIRST+10],[0,2]))
        self.assertEqual(y,0)
        self.assertEqual(valid,[True,False,True,True])
        self.assertEqual(calls,[0,0,0,0])
        x = ('a',0,True,valid,calls)
        other = ('b',0,False,[True]*4,[3]*4)
        pair = compare({1:{0:[x],3:[other]}},3,True)['outcomes']
        self.assertEqual(pair['instant']['both'],1)
        self.assertEqual(pair['later']['both'],0)


if __name__ == '__main__':
    unittest.main()
