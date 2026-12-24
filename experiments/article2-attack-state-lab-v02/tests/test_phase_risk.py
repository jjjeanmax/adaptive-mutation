import unittest

from phase_risk import Confidence,History,CURRENT,HISTORY,RiskStream
from phase_replay.risk_fit import PIN,SOURCES,frozen,transform,slices


def sample(t):
    return dict(occurred_s=t,received_s=t+.05,source='auth',success=True)


class RiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = frozen(PIN)['relative']

    def test_numeric_tree_threshold_and_unknown(self):
        tree = [[0,.5,1,2,0.],[-2,-2.,-1,-1,-.01],[-2,-2.,-1,-1,.01]]
        rule = Confidence(dict(features=CURRENT,base=0.,threshold=.5,trees=[tree]*60))
        self.assertEqual(rule.apply(None,None),(tuple(range(6)),None))
        self.assertEqual(rule.apply(2,[.5]*len(CURRENT))[0],tuple(range(6)))
        self.assertEqual(rule.apply(2,[.8]*len(CURRENT))[0],(2,))
        with self.assertRaises(ValueError):
            rule.apply(3,[float('nan')]*len(CURRENT))
        with self.assertRaises(ValueError):
            rule.apply(None,[.5]*len(CURRENT))

    def test_streak_reset_and_other_scope(self):
        a,b = ('x','a'),('x','b')
        state = RiskStream(self.base)
        first = state.cut(a,.2,[sample(.1)],SOURCES)
        self.assertIsNotNone(first[1])
        self.assertEqual(len(first[2]),len(CURRENT)+len(HISTORY))
        self.assertAlmostEqual(first[2][3],.05)
        self.assertEqual(state.cut(b,.2,[],SOURCES)[1:],(None,None))
        self.assertEqual(state.cut(a,.25,[],dict(SOURCES,flow=False))[1:],(None,None))
        self.assertNotIn(a,state.times)
        self.assertNotIn(a,state.history)
        for i in range(6,21):
            self.assertEqual(state.cut(a,i*.05,[],SOURCES)[1:],(None,None))
        fresh = state.cut(a,1.05,[sample(.97)],SOURCES)
        self.assertEqual(fresh[2][len(CURRENT)],1)
        state.close(a)
        self.assertFalse(state.times)

    def test_isolation_and_freshness(self):
        a,b = History(),History()
        p = [.5,.3,.1,.1,0.,0.]
        for _ in range(100):
            row = a.append(0,p,[],.2)
        self.assertEqual(row[0],80)
        self.assertEqual(a.append(1,p,[],.2)[0],1)
        self.assertEqual(b.append(0,p,[],.2)[0],1)
        self.assertEqual(len(a.items),40)

    def test_no_later_observations(self):
        events = [sample(.1),sample(.15),sample(.21)]
        ends = [.2,.25,.3]
        rows = list(slices(events,ends))
        self.assertEqual([len(x) for t,x in rows],[1,1,1])
        with self.assertRaises(ValueError):
            RiskStream(self.base).cut(('x','a'),.2,events,SOURCES)
        r = dict(events=events,source_status={s:'available' for s in SOURCES})
        altered,_,_ = transform(r,'delay')
        self.assertAlmostEqual(altered[0]['received_s'],.2)
        self.assertAlmostEqual(altered[0]['occurred_s'],.1)


if __name__=='__main__':
    unittest.main()
