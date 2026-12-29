import unittest

import phase_prepared_result as m
import phase_bound_result as f


class TestBoundResult(unittest.TestCase):
    def setUp(self):
        self.p = m.Program(m.Scope(1,2,3,4,5,6),1,tuple('xyz'),'x')
        self.ready = f.bind(self.p,1,1_000_000_000)

    def test_decision(self):
        out = f.select(self.ready,self.p,2,3)
        self.assertEqual((8,63,8,8),out.kinds)
        self.assertEqual((1,8,63,8,8,9,8),out.roles)
        self.assertFalse(out.stop)

    def test_identity_change(self):
        for other in (self.p._replace(),self.p._replace(reduction='y'),self.p._replace(order=8),None):
            result = f.select(self.ready,other,2,3)
            self.assertEqual(m.UNKNOWN,result.kinds)
            self.assertEqual((63,)*5,result.roles[1:-1])

    def test_clock(self):
        for a,b in [(1,2),(2,1),(3,3+m.BUDGET_NS),(999999999,1000000000),(2.,3),(2,True)]:
            self.assertEqual(m.UNKNOWN,f.select(self.ready,self.p,a,b).kinds)
        self.assertEqual(8,f.select(self.ready,self.p,2,2+m.BUDGET_NS-1).kinds[2])

    def test_missing(self):
        for p in (None,self.p._replace(reduction='broken')):
            self.assertIsNone(f.bind(p,1,10))
        self.assertIs(f.MISSING,f.select(None,self.p,2,3))

    def test_mailbox(self):
        box = f.Receiver(self.p)
        with self.assertRaises(ValueError):
            box.receive(self.p._replace(),f.MISSING)
        with self.assertRaises(ValueError):
            box.receive(self.p,(1,2))
        self.assertIsNone(box.forecast)
        out = f.select(self.ready,self.p,2,3)
        box.receive(self.p,out)
        self.assertIs(out,box.forecast)
        with self.assertRaises(ValueError):
            box.receive(self.p,out)
