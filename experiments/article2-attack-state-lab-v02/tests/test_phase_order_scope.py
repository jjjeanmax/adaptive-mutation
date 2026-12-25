import unittest

from phase_channel import Request
from phase_order_match import Order
from phase_order_scope import ScopeHistory, Frequencies, METHODS, Relation


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.plan = ('one','one','two')
        self.reader = ScopeHistory('s','t',1,self.plan,resources=frozenset(('r',)),
                                   recipients=frozenset())

    def call(self,n,op,source=None,dest=None,*,reader=None,shape=(),complete=True):
        return (reader or self.reader).step(
            Order('s','t',1,n,str(n)),Request('s','t',1,str(n),n,n),op,
            None if source is None else frozenset((source,)),
            None if dest is None else frozenset((dest,)),shape,complete=complete)

    def test_scope_and_recipient(self):
        r = self.call(1,'one','r','a')
        self.assertEqual(r.resource,Relation(False,None,True))
        self.assertEqual(r.recipient,Relation(False,None,False))
        x = self.call(2,'one',None,'a')
        self.assertEqual(x.resource,Relation(None,None,None))
        self.assertEqual(x.recipient,Relation(True,False,False))
        y = self.call(3,'two','r','b')
        self.assertEqual(y.resource,Relation(True,False,True))
        self.assertEqual(y.recipient,Relation(False,True,False))
        z = self.call(4,'two','z','a')
        self.assertEqual(z.resource,Relation(False,True,False))
        self.assertEqual(z.recipient,Relation(True,True,False))

    def test_missing_roster_is_not_denial(self):
        other = ScopeHistory('s','t',1,self.plan)
        r = self.call(1,'one','key','address',reader=other)
        self.assertIsNone(r.resource.listed)
        self.assertIsNone(r.recipient.listed)

    def test_plan_repetition_and_aliases(self):
        x = [self.call(n,o) for n,o in enumerate(('two','one','one','one','new','two'),1)]
        self.assertEqual([r.expected_next for r in x],[False,True,True,False,False,True])
        self.assertEqual([r.excess for r in x],[False,False,False,True,True,True])
        self.assertEqual(x[0].prefix,(1,))
        self.assertEqual(x[-1].prefix,(1,0,0,0,2,1))
        self.assertTrue(x[-1].earlier)
        self.assertFalse(x[-2].earlier)
        self.assertTrue(x[-2].outside)
        self.assertNotIn('new',repr(x))

    def test_gap_cancels(self):
        self.assertIsNone(self.call(2,'one'))
        self.assertIsNone(self.call(1,'one'))

    def test_shape_and_invalid_binding(self):
        self.assertEqual(self.call(1,'one',shape=(4,0,2)).shape,(0,2,4))
        self.assertIsNone(self.call(2,'one',shape=(True,)))
        self.assertIsNone(self.call(2,'one'))
        with self.assertRaises(ValueError):
            ScopeHistory('s','t',1,self.plan,resources=('r',))
        other = ScopeHistory('s','t',1,self.plan)
        self.assertIsNone(self.call(1,'one',reader=other,complete=False))

    def test_frequency_uses_past_only(self):
        f = Frequencies()
        row = self.call(1,'one')
        with self.assertRaises(ValueError):
            f.estimate(row,'order')
        with self.assertRaises(ValueError):
            f.freeze()
        for truth in (True,False):
            f.add(row,truth)
        f.freeze()
        for name in METHODS:
            a,b,y = f.estimate(row,name)
            self.assertEqual(2*a,b)
            self.assertIsNone(y)
        with self.assertRaises(ValueError):
            f.add(row,True)
        with self.assertRaises(ValueError):
            f.estimate(row,'unregistered')
        self.assertIsNone(f.estimate(None,'types'))

    def test_extreme_scores_return_decisions(self):
        row = self.call(1,'one')
        for side in (True,False):
            f = Frequencies()
            for _ in range(128):
                f.add(row,side)
            f.freeze()
            for name in METHODS:
                self.assertIs(f.estimate(row,name)[2],side)
