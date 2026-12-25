import unittest
from phase_request_history import Query, Completion, ALL, LIMIT
from phase_request_run import RunHistory, prior_reads, estimate
from phase_request_routine import Work, include_routine


class TestRequestRun(unittest.TestCase):
    def setUp(self):
        self.q = Query('c','line',77,'POST')
        self.rows = [(int(i==3),i%3) for i in range(12)]

    def test_window(self):
        for count in range(4):
            self.assertEqual(prior_reads(self.rows+[(2,77)]*count,self.q),(True,True,False))
        self.assertIsNone(prior_reads(self.rows+[(2,77)]*4,self.q))
        self.assertIsNone(prior_reads(self.rows,self.q._replace(method='GET')))
        self.assertIsNone(prior_reads(self.rows[:5],self.q))
        self.assertEqual(prior_reads(self.rows[:6],self.q),(False,True,False))
        self.assertEqual(prior_reads(self.rows+[(0,i) for i in range(12)],self.q),(True,False,True))

    def test_rotation_and_retirement(self):
        h = RunHistory('lineage')
        for i,(fail,k) in enumerate(self.rows):
            current = Query(str(i),'a',k,'GET')
            h.commit(i,(Completion(current,'line' if i==11 else 'a',404 if fail else 200),),complete=True)
        self.assertEqual(h.snapshot(12,self.q)[1],(True,True,False))
        self.assertIsNone(h.snapshot(12,self.q._replace(before='a')))
        self.assertIsNone(h.snapshot(12,self.q._replace(before='b'))[1])
        h.commit(12,(),complete=False)
        self.assertIsNone(h.snapshot(13,self.q))

    def test_fallback(self):
        base = ([{(1,):(10,0,0,0,0,0)}],530000)
        key = (True,True,False)
        vector = (((1,),),key)
        self.assertEqual(estimate(base,{key:(0,0,9,0,0,0)},vector).phases,1)
        self.assertEqual(estimate(base,{key:(0,0,10,0,0,0)},vector).phases,4)
        self.assertEqual(estimate(base,{},None).phases,ALL)

    def test_non_destructive_and_expiry(self):
        ledger = Work('s','task',self.q,'target',1,5+LIMIT)
        current = ledger._replace(registered=2)
        for mask in range(1,ALL+1):
            self.assertEqual(include_routine(mask,ledger,current,3,4,live=True),mask|1)
            for other in (None,ledger._replace(task='other'),ledger._replace(destination='new'),
                          ledger._replace(registered=2),ledger._replace(expires=4)):
                self.assertEqual(include_routine(mask,other,current,3,4,live=True),mask)
        self.assertEqual(include_routine(4,ledger,current,3,3+LIMIT,live=True),ALL)
        self.assertEqual(include_routine(4,ledger,current,3,4,live=False),ALL)
        self.assertEqual(include_routine(4,ledger,None,3,4,live=True),ALL)
        self.assertEqual(include_routine(True,ledger,current,3,4,live=True),ALL)
