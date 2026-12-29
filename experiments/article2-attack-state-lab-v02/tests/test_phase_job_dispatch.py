import unittest

from phase_job_dispatch import JobDispatch


class Lane:
    def __init__(self):
        self.methods = []
        self.inputs = []

    def call(self,t,m,retain):
        self.methods.append(m)
        return bytes([len(self.methods),len(self.inputs)])

    def returned(self,now,start,status):
        self.inputs.append((now,start,status))


class JobTest(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.lane = JobDispatch(Lane,clock=self.clock)
        self.token,_ = self.lane.start(contained=True)

    def clock(self):
        self.now += 1
        return self.now

    def turn(self,token):
        t,u,pair = self.lane.admit(token,0)
        self.assertLess(t,u)
        self.assertGreater(self.lane.returned(token,t,200),u)
        return pair

    def test_return_and_restart(self):
        self.assertEqual(self.turn(self.token),(bytes([1,0]),)*2)
        last = self.lane.leaving(self.token)
        resumed,received,q = self.lane.resumed(self.token)
        self.assertLess(last,resumed)
        self.assertLess(resumed,received)
        self.assertEqual(q,6)
        next_job,_ = self.lane.start(contained=True)
        self.assertEqual(self.turn(next_job),(bytes([2,1]),bytes([1,0])))

    def test_no_reuse(self):
        self.lane.leaving(self.token)
        self.lane.resumed(self.token)
        self.lane.start(contained=True)
        self.assertRaises(ValueError,self.lane.admit,self.token,0)

    def test_unknown_scope(self):
        self.assertRaises(ValueError,JobDispatch(Lane).start,contained=False)

    def test_neighbour(self):
        other = JobDispatch(Lane).start(contained=True)[0]
        self.assertRaises(ValueError,self.lane.admit,other,1)
        self.assertRaises(ValueError,self.lane.admit,self.token,1)

    def test_early_return(self):
        self.lane.admit(self.token,1)
        self.assertRaises(ValueError,self.lane.leaving,self.token)

    def test_nested_call(self):
        self.lane.admit(self.token,0)
        self.assertRaises(ValueError,self.lane.admit,self.token,0)

    def test_wrong_start(self):
        t,_,_ = self.lane.admit(self.token,1)
        self.assertRaises(ValueError,self.lane.returned,self.token,t+1,200)

    def test_missed_return(self):
        self.assertRaises(ValueError,self.lane.resumed,self.token)

    def test_no_prediction_after_return(self):
        self.lane.leaving(self.token)
        self.assertRaises(ValueError,self.lane.admit,self.token,1)

    def test_clock(self):
        self.now = -1
        self.assertRaises(ValueError,self.lane.admit,self.token,0)

    def test_abort(self):
        self.turn(self.token)
        self.lane.invalidate()
        self.assertRaises(ValueError,self.lane.leaving,self.token)

    def test_delayed_work_stays_active(self):
        self.turn(self.token)
        self.now += 300000000
        self.assertEqual(self.turn(self.token),(bytes([2,1]),)*2)
        self.assertRaises(ValueError,self.lane.start,contained=True)
