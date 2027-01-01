import unittest

from phase_route438 import ALL, COPY, SOURCE, Binding, Ticket, Route, acceptable


class RouteTest(unittest.TestCase):
    def setUp(self):
        self.entries = ((7,3,111,()),(9,1,123,(('C',None),)))
        self.table = {((), 'D'):1, ((('C',None),),'D'):8}
        self.a = Ticket(Binding(22,1,7,3,111,11,'D'), 90, 90, SOURCE)
        self.b = Ticket(Binding(22,2,9,1,123,12,'D'), 90, 89, COPY)
        self.returned = self.a._replace(binding=self.a.binding._replace(generation=3))

    def make(self, preview=True):
        return Route(self.table, self.entries, preview)

    def test_explicit_decision_not_freshness(self):
        for early in (True,False):
            for ticket,mask in ((self.a,1),(self.b,None),(self.b._replace(route=SOURCE),8)):
                r = self.make(early)
                p = r.start(ticket)
                self.assertEqual(p,(ticket,mask) if early else None)
                self.assertEqual(r.finish(ticket),(ticket,mask))
                self.assertIsNone(r.finish(ticket))
                self.assertRaises(ValueError,r.start,self.returned)

    def test_foreign_ack_consumes_attempt(self):
        for t in (self.b,self.returned,self.a._replace(replica=88),
                  self.a._replace(origin=100),self.a._replace(route=COPY),
                  self.a._replace(route=True),tuple(self.a),
                  self.a._replace(binding=self.a.binding._replace(session=99))):
            r = self.make()
            r.start(self.a)
            self.assertIsNone(r.finish(t))
            self.assertIsNone(r.finish(self.a))
            self.assertRaises(ValueError,r.start,self.b)

    def test_refusal_and_return(self):
        r = self.make()
        for t in (self.a,self.b):
            r.start(t)
            self.assertIsNone(r.finish(None))
            self.assertIsNone(r.finish(t))
            self.assertRaises(ValueError,r.start,t)
        r.start(self.returned)
        self.assertEqual(r.finish(self.returned),(self.returned,1))

    def test_unrelated_replacement(self):
        r = self.make()
        r.start(self.a)
        self.assertRaises(ValueError,r.start,self.b)
        r.finish(None)
        for k,v in (('command',23),('operation','H'),('generation',1),
                    ('revision',99),('owner',111),('step',7)):
            self.assertRaises(ValueError,r.start,self.b._replace(
                binding=self.b.binding._replace(**{k:v})))

    def test_cancellation(self):
        for refused in (False,True):
            r = self.make()
            self.assertIsNone(r.finish(self.a))
            r.start(self.a)
            if refused:
                r.finish(None)
            r.close()
            self.assertIsNone(r.finish(self.a))
            self.assertRaises(ValueError,r.start,self.b)

    def test_missing_history_is_uncertain(self):
        r = self.make()
        t = self.a._replace(binding=self.a.binding._replace(operation='R'))
        r.start(t)
        self.assertEqual(r.finish(t),(t,ALL))

    def test_shape_checks(self):
        for t in (None, tuple(self.a), self.a._replace(replica=91),
                  self.a._replace(origin=90.), self.a._replace(replica=False),
                  self.a._replace(route=3), self.a._replace(route=True),
                  self.a._replace(binding=tuple(self.a.binding))):
            self.assertFalse(acceptable(t))
            self.assertRaises(ValueError,self.make().start,t)
        self.assertRaises(ValueError, Route, self.table, self.entries, 0)
        self.assertRaises(ValueError, Route, self.table, self.entries*2, True)
        self.assertRaises(ValueError, Route({((),'D'):0},self.entries,True).start,self.a)
