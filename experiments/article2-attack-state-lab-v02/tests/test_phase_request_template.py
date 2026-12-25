import unittest

from phase_request_history import ALL, Query
from phase_request_template import Prefix, Template, include, valid


G = ('GET', 0, 200)
P = ('POST', 1, 202)
D = Template('a', 'rev', 0, 20, (G, G, P))


def replay(doc, steps, flexible=False):
    cursor = Prefix(doc, 'a', 'rev', flexible=flexible)
    out = []
    for i, (method, obj, status) in enumerate(steps, 1):
        q = Query(str(i), 'line', obj, method)
        out.append(cursor.begin(i, q))
        cursor.finish(q, status)
    return out


class TestTemplate(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(replay(D, (G, G, P, P)), [True]*3+[False])
        self.assertEqual(replay(D, (G, P, G)), [True, False, False])

    def test_flexible(self):
        for size in (1, 2, 5):
            self.assertEqual(replay(D, (G,)*size+(P,P), True), [True]*(size+1)+[False])
        self.assertEqual(replay(D, (G, ('GET',1,200),P), True), [True,False,False])

    def test_same_object_changed_result(self):
        bad = ('GET', 0, 404)
        doc = D._replace(steps=(G, bad, P))
        self.assertEqual(replay(doc,(G,G,bad,bad,P), True),[True]*5)
        self.assertEqual(replay(doc,(G,G,P), True),[True,True,False])

    def test_prefix_only(self):
        for s in (None, 503, True, 999):
            self.assertEqual(replay(D, (('GET',0,s),G,P)), [True,False,False])

    def test_order_and_binding(self):
        q = Query('1','line',0,'GET')
        for d in (None,D._replace(task='b'),D._replace(version='x'),D._replace(registered=1)):
            self.assertFalse(Prefix(d,'a','rev').begin(1,q))
        self.assertFalse(Prefix(D,'a','rev').begin(20,q))
        for tick, nxt in ((1,q._replace(request='2')), (2,q), (2, q._replace(request='2',before='other'))):
            cursor = Prefix(D,'a','rev')
            self.assertTrue(cursor.begin(1,q))
            self.assertTrue(cursor.finish(q,200))
            self.assertFalse(cursor.begin(tick,nxt))

    def test_unknown_completion(self):
        q = Query('1','line',0,'GET')
        for wrong in (True,False):
            cursor = Prefix(D,'a','rev')
            self.assertTrue(cursor.begin(1,q))
            if wrong:
                self.assertFalse(cursor.finish(q._replace(request='2'),200))
            self.assertFalse(cursor.begin(2,q._replace(request='2')))

    def test_invalid_prior(self):
        for rows in ((), (P,), (('GET',True,200),), (('GET',0,999),), (['GET',0,200],)):
            self.assertFalse(valid(D._replace(steps=rows)))

    def test_no_forced_decisions(self):
        for mask in range(1,ALL+1):
            self.assertEqual(include(mask,True),mask | 1)
            self.assertEqual(include(mask,False),mask)
        self.assertEqual(include(0,True),ALL)
        self.assertEqual(include(4,1),4)
