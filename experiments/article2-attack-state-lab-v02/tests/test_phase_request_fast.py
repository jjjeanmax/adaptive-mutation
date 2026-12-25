import unittest
from phase_request_history import Query, Completion, LIMIT, ALL
from phase_request_fast import LocalRead
from phase_request_precompute import Prepared


class Comparison(unittest.TestCase):
    def setUp(self):
        self.base = ([{(1,):(10,0,0,0,0,0),(0,):(0,10,0,0,0,0)}]+[{} for _ in range(5)],530000)
        self.q = Query('c','line',77,'POST')

    def test_equal_primitive_contract(self):
        alts = (None, '', ' ', '\u2029', 'x'*129, True, 77., 0, -1, [], {}, 'GET','POST',' x ')
        for field in Query._fields:
            for v in alts:
                other = self.q._replace(**{field:v})
                for a,b in [(other,other),(other,self.q),(self.q,other)]:
                    result = [k(self.base,{}).read(1,a,b,1,2,live=True)
                              for k in (Prepared,LocalRead)]
                    self.assertEqual(*result,(a,b))

    def test_clock_repeated_and_omitted(self):
        h = LocalRead(self.base,{})
        q = self.q
        for t in (0,-1,True,1.,1+LIMIT):
            self.assertEqual(h.read(1,q,q,1,t,live=True),ALL)
        self.assertEqual(h.read(1,q,q,1,2,live=False),ALL)
        self.assertEqual(h.read(1,q,q,1,2,live=True),1)
        self.assertEqual(h.read(1,q,q,1,2,live=True),ALL)
        self.assertTrue(h.commit(1,(Completion(q,'next',200),),complete=True))
        self.assertEqual(h.read(2,q,q,2,3,live=True),ALL)
        self.assertFalse(h.commit(2,(),complete=False))
        q = Query('other','next',1,'GET')
        self.assertEqual(h.read(3,q,q,3,4,live=True),ALL)
