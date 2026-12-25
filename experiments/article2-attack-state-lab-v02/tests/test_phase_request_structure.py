import unittest

from phase_request_history import Query, Completion, ALL
from phase_request_structure import BoundCall, Predictor, describe


class RequestShape(unittest.TestCase):
    def setUp(self):
        self.q = Query('a','s',0,'GET')
        self.p = Predictor(([{(0,):(0,0,0,12,0,0)}]+[{} for _ in range(5)],530000))

    def test_repeat(self):
        history = ((1,1),(1,2),(1,1),(1,2),(0,0))
        v = describe(history,self.q)
        self.assertEqual(v[2],(0,0,1,4,2))
        self.assertEqual(v[3][5:],(4,True,1))
        self.assertEqual(v,describe(tuple((m,o+10) for m,o in history),self.q._replace(resource=10)))

    def test_scope_and_rotation(self):
        self.p.commit(1,(BoundCall(self.q,'t'),))
        q = Query('b','t',0,'GET')
        self.assertEqual(self.p.vector(2,q),describe(((0,0),),q))
        self.assertEqual(self.p.infer(1,q),ALL)
        self.assertEqual(self.p.infer(2,q),8)
        self.assertEqual(self.p.infer(2,q._replace(before='s')),ALL)
        self.assertEqual(self.p.infer(2,q._replace(request='a')),ALL)
        self.assertEqual(self.p.vector(2,q._replace(before='v')),describe((),q))

    def test_duplicate(self):
        self.p.commit(1,(BoundCall(self.q,'s'),)*2)
        self.assertFalse(self.p.valid)
        self.assertEqual(self.p.infer(2,self.q._replace(request='c')),ALL)

    def test_no_result_allowed(self):
        self.p.commit(1,(Completion(self.q,'s',200),))
        self.assertFalse(self.p.valid)

    def test_missing_batch(self):
        self.p.commit(1,(BoundCall(self.q,'s'),),complete=False)
        self.assertFalse(self.p.valid)

    def test_window(self):
        for i in range(100):
            self.p.commit(i,(BoundCall(self.q._replace(request=str(i),resource=i),'s'),))
        self.assertEqual(len(self.p.history['s']),48)
        self.assertEqual(self.p.history['s'][0],(0,52))
