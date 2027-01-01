import unittest

from phase_consensus463 import Monitor
from phase_resolution463d import resolve,stepper
from phase_prerequisite464b import Counts,Parallel,METHODS


def dummy(history,op):
    return {'O':4,'C':8,'H':16,'R':32,'G':1}[op]


class PrerequisiteTests(unittest.TestCase):
    def setUp(self):
        self.counter = Counts([[('G',200,0),('O',401,2),('C',200,3),('H',200,4),('R',200,5)]])
        self.step = stepper(dummy)

    def test_exact_agreement_with_463d_when_status_reaches_join(self):
        events = [(None,'G',200),(None,'O',401),(1,None,401),(0,None,200),
                  (None,'H',200),(None,'R',200),(0,None,200),(1,None,200)]
        for forget in (False,True):
            legacy = Monitor(self.step)
            new = Parallel(self.step,self.counter)
            for lane,op,code in events:
                dropped = lane is not None and forget
                a = legacy.feed(lane,op,code,drop=dropped)
                b = new.feed(lane,op,code,forget=dropped)
                if lane is not None:
                    self.assertEqual(resolve(a),b[:-1])
            legacy.finish()
            new.finish()

    def test_missing_status_cannot_be_used_to_pair(self):
        f = Parallel(self.step,self.counter)
        f.feed(None,'O',401)
        f.feed(None,'C',200)
        first = f.feed(0,None,None)
        self.assertEqual(first[0],4|8)
        self.assertEqual(first[-1],4|8)
        self.assertEqual(len(f.pool),2)
        for wait,states in f.pool:
            self.assertIsNone(states[0][0][-1][1])
        self.assertEqual(f.feed(1,None,200)[0],8)
        self.assertEqual(first[0],4|8)
        self.assertEqual(len(f.pool),1)
        f.finish()

    def test_loss_before_vs_after_join(self):
        f = Parallel(self.step,self.counter)
        f.feed(None,'O',401)
        f.feed(None,'C',200)
        self.assertEqual(f.feed(0,None,401,forget=True)[0],4)
        self.assertEqual(len(f.pool),1)
        with self.assertRaises(ValueError):
            f.finish()
        with self.assertRaises(ValueError):
            f.feed(1,None,401)
        f.feed(1,None,200)
        f.finish()

    def test_overflow_never_picks_survivors(self):
        f = Parallel(self.step,self.counter,limit=1)
        f.feed(None,'C',200)
        self.assertTrue(f.overflow)
        self.assertEqual(f.feed(0,None,200),(63,)*len(METHODS))
        f.feed(None,'O',401)
        self.assertEqual(f.feed(1,None,401),(63,)*len(METHODS))

    def test_direct_marginal_and_backoff(self):
        v = Counts([[('O',401,2),('C',200,3)],[('O',200,0),('C',200,0)]])
        self.assertEqual(v.lookup((('O',None),),'C'),(1,0,0,1,0,0))
        self.assertEqual(v.lookup((('O',200),),'C'),(1,0,0,0,0,0))
        self.assertEqual(v.lookup((('G',200),),'C'),(1,0,0,1,0,0))
        with self.assertRaises(ValueError):
            Counts([])


if __name__=='__main__':
    unittest.main()
