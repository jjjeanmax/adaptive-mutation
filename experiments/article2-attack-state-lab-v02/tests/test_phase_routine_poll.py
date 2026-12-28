import unittest

from phase_routine_poll import PollHypothesis, Call, Result
from phase_request_handler_history import CATALOG, DESCRIBE, UNKNOWN, OPEN, READ_REMOTE


class PollTests(unittest.TestCase):
    def setUp(self):
        self.view = PollHypothesis()

    def step(self,t,svc=1,kind=CATALOG,before='a',after=None,method='GET',base=2):
        token = 'r'+str(t)+before+str(kind)
        m = self.view.predict(t,Call(token,before,method,svc,kind),base)
        self.view.close(Result(token,after or before,200,False))
        return m

    def test_partial_not_positive(self):
        for m in range(1,64):
            self.assertEqual(self.step(m,base=m),m|1)

    def test_independent_lanes(self):
        self.assertEqual(self.step(0,kind=OPEN,method='POST'),2)
        self.assertEqual(self.step(1),2)
        self.assertEqual(self.step(2,before='b'),3)

    def test_third_service(self):
        self.assertEqual(self.step(1),3)
        self.assertEqual(self.step(2,2,UNKNOWN),3)
        self.assertEqual(self.step(3,3),2)
        self.assertEqual(self.step(4),2)

    def test_rotation(self):
        self.assertEqual(self.step(1,after='new'),3)
        self.assertEqual(self.step(2,before='new'),2)
        with self.assertRaises(ValueError):
            self.step(3)

    def test_same_tick(self):
        self.assertEqual(self.step(1,kind=READ_REMOTE),2)
        self.assertEqual(self.step(1,kind=DESCRIBE),3)
        self.assertEqual(self.step(2),2)

    def test_wrong_order(self):
        self.step(1)
        with self.assertRaises(ValueError):
            self.step(0)

    def test_wrong_closure(self):
        self.view.predict(1,Call('x','a','GET',1,1),2)
        with self.assertRaises(ValueError):
            self.view.close(Result('y','a',200,False))

    def test_invalid_mask(self):
        with self.assertRaises(ValueError):
            self.step(1,base=True)
