import unittest

from phase_channel import Request
from phase_order_match import Order, consistent


class TestEarlyOrders(unittest.TestCase):
    def setUp(self):
        self.a=Order('s','A',1,5,'1')
        self.b=Order('s','B',1,5,'2')
        self.x=Request('s','A',1,'1',1,10)
        self.y=Request('s','B',1,'2',1,10)

    def evaluate(self, orders, reports):
        return consistent('s',{'A':1,'B':1},5,orders,reports)

    def test_interleaving(self):
        self.assertEqual(self.evaluate([self.a,self.b],[('B',self.y),('A',self.x)]),
                         {'1':'A','2':'B'})

    def test_wrong_but_existing_task(self):
        self.assertEqual(self.evaluate([self.a,self.b],[('B',self.x._replace(task='B')),
                                                       ('B',self.y)]),{'2':'B'})

    def test_mirror(self):
        self.assertEqual(self.evaluate([self.a._replace(task='B')],
                        [('B',self.x._replace(task='B'))]),{'1':'B'})

    def test_ambiguous_orders(self):
        for other in (self.a,self.a._replace(task='B'),self.a._replace(tick=6)):
            self.assertEqual(self.evaluate([self.a,self.b,other],[('A',self.x),('B',self.y)]),
                             {'2':'B'})

    def test_repeated_executor(self):
        self.assertEqual(self.evaluate([self.a,self.b],[('A',self.x),('A',self.x),
                                                       ('B',self.y)]),{'2':'B'})

    def test_scope_and_expiry(self):
        for order in (self.a._replace(version=2),self.a._replace(session='other'),
                      self.a._replace(tick=4),self.a._replace(tick=6)):
            self.assertFalse(self.evaluate([order],[('A',self.x)]))
        self.assertFalse(self.evaluate([], [('A',self.x)]))
        self.assertFalse(self.evaluate([self.a], []))
        self.assertFalse(self.evaluate([self.a], [('B',self.x)]))
        self.assertFalse(self.evaluate([self.a], [('A',self.x._replace(version=True))]))
