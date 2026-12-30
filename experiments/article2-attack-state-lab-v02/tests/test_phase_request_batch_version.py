import unittest

from phase_request_batch_version import Audit, Receipt, Suggestion, suggest


class BatchTest(unittest.TestCase):
    def setUp(self):
        self.x=Receipt(1,'x',True,True,frozenset({'v1'}))
        self.y=Receipt(1,'y',True,True,frozenset())
        self.a=Audit('x',2.,5,True)
        self.b=Audit('y',3.,4,True)

    def call(self,rows,events,scope=False):
        return suggest(rows,events,3,7.,7,scoped=scope)

    def test_incomparable(self):
        for rows in ([self.x,self.y],[self.y,self.x]):
            for events in ([self.a,self.b],[self.b,self.a]):
                self.assertEqual(self.call(rows,events),Suggestion('unique','v1'))

    def test_same_time(self):
        e=self.b._replace(wall=2.,tick=5)
        self.assertEqual(self.call([self.y,self.x],[self.a,e]).version,'v1')

    def test_order_different_batches(self):
        self.assertEqual(self.call([self.x,self.y._replace(batch=2)],[self.b,self.a]).reason,'clock')

    def test_missing_and_duplicate(self):
        for rows,events in (([self.x],[]),([],[self.a]),([self.x,self.x],[self.a,self.a]),
                            ([self.x,self.x],[self.a]),([self.x],[self.b])):
            self.assertEqual(self.call(rows,events).reason,'unlinked')

    def test_aggregate_conflict(self):
        y=self.y._replace(versions=frozenset({'v2'}))
        self.assertEqual(self.call([self.x,y],[self.b,self.a]).reason,'conflict')

    def test_unavailable_or_invalid(self):
        for x in (self.x._replace(valid_token=False),self.x._replace(complete=False),
                  self.x._replace(versions=frozenset({''}))):
            self.assertIsNone(self.call([x],[self.a]).version)
        for e in (self.a._replace(tick=7),self.a._replace(wall=7.),
                  self.a._replace(success=False),self.a._replace(wall=float('nan'))):
            self.assertIsNone(self.call([self.x],[e]).version)

    def test_explicit_scope(self):
        y=self.y._replace(relevant=False)
        e=self.b._replace(relevant=False)
        rows=[self.x,y,y]
        events=[self.a,e,e]
        self.assertIsNone(self.call(rows,events).version)
        self.assertEqual(self.call(rows,events,True).version,'v1')
        self.assertIsNone(self.call(rows,[self.a,self.b],True).version)

    def test_future(self):
        y=self.y._replace(batch=3,versions=frozenset({'v2'}))
        e=self.b._replace(wall=8.)
        self.assertEqual(self.call([self.x,y],[e,self.a]).version,'v1')
        self.assertEqual(self.call([y],[e]).reason,'absent')

    def test_incomplete_group(self):
        y=self.y._replace(complete=False)
        self.assertEqual(self.call([self.x,y],[self.a,self.b]).reason,'incomplete')

    def test_empty(self):
        self.assertEqual(self.call([self.y],[self.b]).reason,'no_match')
