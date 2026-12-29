from itertools import product
import unittest

import phase_bound_subscribers as base
from phase_subscriber_table import Inline


class TestSubscriberTable(unittest.TestCase):
    def setUp(self):
        self.f = object()
        self.prev = base.Scope(1,1,7,28)
        self.curr = base.Scope(1,2,7,28)

    def test_domain(self):
        for req,col,shared,allow,case in product((0,3,5),(3,5),(0,1),(0,1),range(5)):
            g = base.Permit(self.curr,req,2,frozenset((2,3) if allow else (2,)))
            scope = self.prev if case==1 else self.curr
            w = base.Waiters(scope,2,self.f,3,self.f if shared else object(),case!=2)
            if case==3:
                w = None
            if case==4:
                g = g._replace(scope=self.prev)
            b = base.bind(self.curr,g,w,self.prev)
            ref = base.predict(b,self.curr,self.f,col,12,13)
            sink = Inline()
            sink.begin(self.curr,self.prev,g,w,self.f)
            t = iter((13,14,15))
            self.assertEqual(sink.register(self.curr,col,12,t.__next__),(ref,13,14,15))
            self.assertEqual(sink.registered,(self.curr,ref))

    def test_order(self):
        s = Inline()
        with self.assertRaises(ValueError):
            s.register(self.curr,3,12,lambda:13)
        s.begin(self.curr,self.prev,None,None,self.f)
        with self.assertRaises(ValueError):
            s.begin(self.curr,self.prev,None,None,self.f)
        with self.assertRaises(ValueError):
            s.register(self.prev,3,12,lambda:13)
        self.assertEqual(s.register(self.curr,3,12,lambda:13)[0],base.NONE)
        with self.assertRaises(ValueError):
            s.register(self.curr,3,12,lambda:13)

    def test_expiry(self):
        t = Inline()
        g = base.Permit(self.curr,0,2,frozenset([2]))
        w = base.Waiters(self.curr,2,self.f,3,self.f,True)
        t.begin(self.curr,self.prev,g,w,self.f)
        self.assertEqual(t.register(self.curr,3,1,lambda:base.LIMIT+1)[0],base.NONE)

    def test_no_handover(self):
        t = Inline()
        with self.assertRaises(ValueError):
            t.begin(self.curr,None,None,None,self.f)
        t.begin(self.curr,self.prev,None,None,self.f)
        t.register(self.curr,3,1,lambda:2)
        with self.assertRaises(ValueError):
            t.begin(base.Scope(1,3,7,28),self.curr._replace(),None,None,self.f)
