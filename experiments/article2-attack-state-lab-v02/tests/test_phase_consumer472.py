from types import SimpleNamespace
import unittest

from phase_consumer472 import Consumer, SharedLookup


class Delivery(unittest.TestCase):
    def setUp(self):
        self.m = SimpleNamespace(all={0,1},rows=[
            {op:(mask,{None:1-i,200:i}) for op in 'CR'}
            for i,mask in enumerate((1,32))])
        self.a,self.b = Consumer(self.m),Consumer(self.m,1)
        self.x,self.y = self.a.reserve('R'),self.b.reserve('R')
        self.bus = SharedLookup(self.x,self.y)

    def test_reverse(self):
        self.assertEqual(self.bus.choose(),33)
        self.assertEqual(self.bus.deliver(self.y,200),32)
        self.assertEqual(self.bus.choose(),1)
        self.assertEqual(self.bus.deliver(self.x),1)
        self.assertEqual((self.a.state,self.b.state),(1,1))
        self.assertEqual(self.bus.choose(),63)

    def test_cancel_no_advance(self):
        self.bus.cancel(self.y)
        self.assertEqual(self.b.state,1)
        with self.assertRaises(ValueError):
            self.bus.deliver(self.y)

    def test_reuse(self):
        self.bus.cancel(self.x)
        current = self.a.reserve('R')
        for d in (current,self.x):
            with self.assertRaises(ValueError):
                self.bus.choose(d)

    def test_missing(self):
        with self.assertRaises(ValueError):
            self.bus.deliver(None)
        self.assertTrue(self.x.live())

    def test_wrong_call(self):
        for d in [Consumer(self.m).reserve('C'),self.x]:
            with self.assertRaises(ValueError):
                SharedLookup(self.x,d)

    def test_foreign_model(self):
        copy = SimpleNamespace(all=self.m.all,rows=self.m.rows)
        with self.assertRaises(ValueError):
            SharedLookup(self.x, Consumer(copy).reserve('R'))

    def test_closed(self):
        with self.assertRaises(ValueError):
            self.a.retire()
        self.bus.cancel(self.x)
        self.a.retire()
        with self.assertRaises(ValueError):
            self.a.reserve('R')

    def test_busy_or_repeated(self):
        with self.assertRaises(ValueError):
            self.a.reserve('C')
        with self.assertRaises(ValueError):
            self.bus.cancel(Consumer(self.m).reserve('R'))
        self.bus.deliver(self.x)
        with self.assertRaises(ValueError):
            self.bus.cancel(self.x)

    def test_bad_settlement(self):
        for applied,code in [(False,200),(1,None),(True,True)]:
            with self.assertRaises(ValueError):
                self.x.settle(applied, code)
        self.assertTrue(self.x.live())
