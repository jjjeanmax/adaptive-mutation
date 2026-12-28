import math
import unittest

from phase_case_activity import Context, Signal, DelayedLogit, encode


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.one = Signal(1, (('type','title'),), (('user',1),('user',2)))
        self.lookup = Context(5)

    def test_ties_do_not_see_each_other(self):
        rows = self.lookup.batch(0,(self.one,self.one))
        self.assertEqual(rows,[((0,)*5,)*2]*2)
        self.assertEqual(self.lookup.batch(1,(self.one,))[0][0],(2,2,2,2,2))

    def test_boundary_and_expiry(self):
        self.lookup.batch(0,(self.one,))
        self.assertEqual(self.lookup.batch(5,(self.one,))[0][0],(1,1,2,1,1))
        self.assertEqual(self.lookup.batch(6,(self.one,))[0],((1,1,2,1,1),(2,2,2,2,2)))
        self.assertEqual(self.lookup.batch(127,(self.one,))[0],((0,)*5,)*2)

    def test_scope_and_signal(self):
        self.lookup.batch(2,(self.one._replace(org=2),self.one._replace(signature=(('z',),))))
        self.assertEqual(self.lookup.batch(3,(self.one,))[0][0],(1,0,0,1,0))

    def test_set_semantics(self):
        with self.assertRaises(ValueError):
            self.lookup.batch(0,(self.one._replace(objects=(1,1)),))
        self.lookup.batch(0,(self.one,))
        with self.assertRaises(ValueError):
            self.lookup.batch(0,(self.one,))

    def test_counts_without_raw_values(self):
        v = self.lookup.batch(0,(self.one,))[0]
        other = self.one._replace(objects=('else',))
        self.assertEqual(encode(self.one,v),encode(other,v))
        for x in encode(self.one,v):
            self.assertEqual(len(set(x)),len(x))

    def test_lost_channel_not_only_the_current_record(self):
        self.lookup.batch(0,(self.one,))
        new = self.one._replace(objects=())
        v = self.lookup.batch(1,(new,))[0]
        self.assertEqual(encode(new,v)[2],encode(new,((1,1,0,0,0),)*2)[1])
        self.assertNotEqual(encode(new,v)[1],encode(new,v)[2])


class DelayedTests(unittest.TestCase):
    def test_first_update(self):
        m = DelayedLogit()
        self.assertEqual(m.predict(10,('x',)),.5)
        m.update(10,[(5,('x',),True)])
        self.assertAlmostEqual(m.predict(11,('x',)),1/(1+math.exp(-.5/16)))
        self.assertEqual(m.predict(11,('y',)),.5)

    def test_late_and_tied_reviews(self):
        m = DelayedLogit()
        m.update(10,[(9,(0,),True)])
        with self.assertRaises(ValueError):
            m.predict(10,(0,))
        m.predict(12,(0,))
        with self.assertRaises(ValueError):
            m.update(11,[(1,(0,),False)])

    def test_cancelled_gradients(self):
        m = DelayedLogit()
        m.update(1,[(0,(0,),True),(0,(0,),False)])
        self.assertEqual(m.predict(2,(0,)),.5)

    def test_invariant_to_order(self):
        batch = [(3,(1,2),True),(0,(1,3),False),(4,(2,3),True)]
        out = []
        for items in (batch,list(reversed(batch))):
            m = DelayedLogit()
            m.update(6,items)
            m.update(7,items)
            out.append(m.predict(8,(1,2,3)))
        self.assertEqual(out[0],out[1])

    def test_no_grade_on_current_tick(self):
        m = DelayedLogit()
        with self.assertRaises(ValueError):
            m.update(5,[(5,(0,),True)])
        with self.assertRaises(ValueError):
            m.update(5,[(0,(0,),1)])
