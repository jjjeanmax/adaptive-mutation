import unittest

from phase_client_resolution import GapHistory,MS
from phase_client_order import OrderedHistory


class TestPhaseClientResolution(unittest.TestCase):
    def pair(self,finish,t):
        old=OrderedHistory()
        new=GapHistory(quantum_ns=1000)
        out=[]
        for h in (old,new):
            self.assertIsNone(h.enter(0,0))
            h.returned(finish,0,200)
            out.append(h.enter(t,0))
        left,right=out
        self.assertEqual(len(left),99)
        self.assertEqual(left[:5]+left[6:],right[:5]+right[6:])
        return left[5],right[5]

    def test_rounding(self):
        for gap in (1,999,1000,1234,17_999,999_999,1_000_000,9_123_456):
            self.assertEqual(self.pair(4*MS,4*MS+gap),(gap//MS,gap//1000))

    def test_unmatched_reply(self):
        h=GapHistory(quantum_ns=1000)
        h.returned(7*MS,4*MS,403)
        self.assertEqual(h.enter(7*MS+41132,1)[:6],[1,-1,1,3,3,41])

    def test_missing_stays_missing(self):
        h=GapHistory(quantum_ns=1000)
        h.enter(0,0)
        self.assertEqual(h.enter(344000,0)[5],-1)

    def test_empty_history(self):
        h=GapHistory(quantum_ns=1000)
        h.enter(0,0)
        h.returned(20000,0,200)
        self.assertIsNone(h.enter(2000*MS+1,0))

    def test_older_history_unchanged(self):
        old,new=OrderedHistory(),GapHistory(quantum_ns=1000)
        for i in range(24):
            for h in (old,new):
                v=h.enter(i*MS,i%2)
                if i:
                    self.assertEqual(v[5],0 if h is old else 123)
                    if h is old:
                        prior=v
                    else:
                        self.assertEqual(v[:5]+v[6:],prior[:5]+prior[6:])
                h.returned(i*MS+876999,i*MS,200)

    def test_invisible_start(self):
        h=GapHistory(quantum_ns=1000)
        h.returned(5000,1000,200)
        h.enter(7000,0,retain=False)
        self.assertEqual(h.enter(8000,1)[5],3)

    def test_boundary_start_and_reply(self):
        h=GapHistory(quantum_ns=1000)
        h.returned(5000,1000,200)
        with self.assertRaises(ValueError):
            h.enter(5000,0)
        with self.assertRaises(ValueError):
            h.enter(7000,1)

    def test_ms_identity(self):
        old,new=OrderedHistory(),GapHistory(quantum_ns=MS)
        for i in range(25):
            t=35040000*i
            self.assertEqual(old.enter(t,0),new.enter(t,0))
            for h in (old,new):
                h.returned(t+4214931,t,200)

    def test_units(self):
        for q in (True,500,0,1e3,None,1001):
            with self.assertRaises(ValueError):
                GapHistory(quantum_ns=q)
