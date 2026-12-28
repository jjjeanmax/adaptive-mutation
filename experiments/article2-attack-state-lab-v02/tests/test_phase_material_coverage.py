import unittest
from itertools import product

from phase_material_coverage import (Attribution, Observation, Parts, Prepared,
                                     current, material_task, needs, GAP, ALL)
from tests.test_phase_shared_read_extra import CALL, example


def sample(a=0, b=1, scheduled=False):
    scopes, view = example([2, 2], [2, 3], scheduled=scheduled)
    orders, actuals = [], []
    for req, done in zip(view.requests, (a, b)):
        order = Parts(req.record.waiting.scope, CALL, req.record.waiting.slot,
                      'order', (('x', 5), ('y', 7)), True, 6, 9)
        orders.append(order)
        actuals.append(order._replace(source='consumer',
                                     pieces=(('x', 5), ('y', 7 if done else 6))))
    return Observation(scopes, CALL, view, tuple(orders), tuple(actuals))


class CoverageTests(unittest.TestCase):
    def test_population(self):
        for a,b,planned in product((False,True), repeat=3):
            s = sample(a,b,planned)
            self.assertEqual(needs(s,11), (not a, not b))
            self.assertEqual(material_task(s,11),
                             None if planned or a==b else s.scopes[int(a)].task)

    def test_unknown_evidence(self):
        s = sample()
        first, second = s.journal
        for obs in (None, second, first._replace(read=True), first._replace(received=11),
                    first._replace(source="order"), first._replace(complete=False),
                    first._replace(pieces=(('x', 1), ('x', 5))),
                    first._replace(call=CALL._replace(token='other')),
                    first._replace(scope=first.scope._replace(generation=3)),
                    first._replace(pieces=(('x', True),))):
            self.assertIsNone(needs(s._replace(journal=(obs,second)),11))
        self.assertIsNone(needs(s,10))
        self.assertIsNone(needs(s,2+GAP))
        self.assertIsNone(needs(s._replace(orders=s.orders[::-1]),11))
        self.assertIsNone(needs(s._replace(batch=s.batch._replace(copies=s.batch.copies[:1])),11))

    def test_use(self):
        s = sample()
        prediction = Prepared(s.scopes, CALL, 1, 11, Attribution("x", 25))
        self.assertEqual(current(prediction,CALL,s.scopes,12),prediction.value)
        for t in (11, GAP+2):
            self.assertEqual(current(prediction,CALL,s.scopes,t), Attribution(None,ALL))
        for changed in (CALL._replace(before='other'),CALL._replace(service=True)):
            self.assertEqual(current(prediction,changed,s.scopes,12), Attribution(None,ALL))
        for name,value in (('task','b'), ('version',5), ('generation',4), ('attempt','b'),
                           ('recipient','other'), ('future','new'), ('session','other')):
            scopes = (s.scopes[0]._replace(**{name:value}), s.scopes[1])
            self.assertEqual(current(prediction,CALL,scopes,12),Attribution(None,ALL))

    def test_false_minimum_alone_cannot_choose_task(self):
        s = sample()
        self.assertEqual(material_task(s,11),s.scopes[0].task)
        a,b = s.batch.requests
        v = s.batch._replace(requests=(a._replace(minimum=3), b._replace(minimum=2)))
        self.assertEqual(material_task(s._replace(batch=v),11), s.scopes[0].task)
        self.assertIsNone(material_task(s._replace(journal=()),11))
