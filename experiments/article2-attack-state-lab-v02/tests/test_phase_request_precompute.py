import unittest
from phase_request_history import Query, Completion, ALL, LIMIT
from phase_request_precompute import Prepared
from phase_request_run import RunHistory, estimate


class LocalTableTest(unittest.TestCase):
    def setUp(self):
        self.base = ([{(1,):(10,0,0,0,0,0),(0,):(0,10,0,0,0,0)}]+[{} for _ in range(5)],530000)
        self.extra = {(True,False,True):(0,0,0,0,10,0)}
        self.h = Prepared(self.base,self.extra)
        self.q = Query('c','line',77,'POST')

    def test_invalidate(self):
        h,q = self.h,self.q
        self.assertEqual(h.read(1,q,q,1,2,live=True),1)
        self.assertEqual(h.read(1,q,q,1,2,live=True),ALL)
        self.assertFalse(h.commit(1,(Completion(q._replace(resource=8),'line',200),),complete=True))
        self.assertEqual(h.read(2,q,q,1,2,live=True),ALL)

    def test_integrity(self):
        h,q = self.h,self.q
        for other in (q._replace(request='a'),q._replace(before='other'),q._replace(resource=1),
                      q._replace(method='GET'),None):
            self.assertEqual(h.read(1,q,other,1,2,live=True),ALL)
        self.assertEqual(h.read(1,q,q,1,1+LIMIT,live=True),ALL)
        self.assertEqual(h.read(1,q,q,1,2,live=False),ALL)
        self.assertFalse(h.commit(1,(),complete=False))
        self.assertEqual(h.read(2,q,q,1,2,live=True),ALL)

    def test_equivalent_on_continuation(self):
        h = RunHistory('lineage')
        prior = 'a'
        for i in range(20):
            q = Query(str(i),prior,i,'GET' if i<12 else 'POST')
            a = estimate(self.base,self.extra,h.snapshot(i,q)).phases
            self.assertEqual(self.h.read(i,q,q,2,3,live=True),a)
            if i==12:
                self.assertEqual(a,16)
            prior = str(i+1)
            g = (Completion(q,prior,200),)
            h.commit(i,g,complete=True)
            self.assertTrue(self.h.commit(i,g,complete=True))
            self.assertEqual(self.h.read(i+1,self.q._replace(before='a'),
                                          self.q._replace(before='a'),2,3,live=True),ALL)
