import unittest

from phase_request_relative_span import PaceQueue, extend, update, GAP, FIRST
from phase_request_queue_counts import Admission
from phase_request_task_sources import Task, Observation


A,B = JOBS = Task('s','a',1),Task('s','b',1)


class Fixed:
    def infer(self,*args):
        return 4,4


def issue(obj,tick,commands):
    qs = tuple(Observation('v'+str(tick)+'n'+str(j),method,0,1,task,task)
               for j,(task,method) in enumerate(commands))
    sample = Admission(JOBS,frozenset(q.request for q in qs),
                       tuple(sum(x==job for x,_ in commands) for job in JOBS),5)
    response = obj.issue_at(tick,qs,None,sample,sent=4,decision=6)
    return response, tuple((q.request,200,None) for q in qs)


class PaceTests(unittest.TestCase):
    def test_scale_and_fallback(self):
        for age,yes in ((89,False),(90,True),(91,True)):
            for factor in (1,2,50):
                run = ('GET',18,18+age*factor,5,100*factor)
                self.assertEqual(extend((8,8),run),(25 if yes else 8,8))
        for bit in (1,2,4,8,16,32,63):
            for dt in (FIRST-1,FIRST):
                mask = 7 if bit==2 and dt==FIRST else bit
                self.assertEqual(extend((bit,63),('GET',0,dt,50,0)),(mask,63))

    def test_unique_stamps(self):
        obj = PaceQueue(Fixed(),JOBS)
        for t in (0,10,20,30):
            _,done = issue(obj,t,[(A,'GET'),(A,'GET'),(B,'GET')])
            self.assertTrue(obj.close(done))
        self.assertEqual(obj.series[0],('GET',0,30,4,0))
        _,done = issue(obj,40,[(A,'POST')])
        self.assertTrue(obj.close(done))
        ans,done = issue(obj,67,[(A,'POST'),(B,'GET')])
        self.assertEqual(ans,((13,4),(4,4)))
        self.assertEqual(obj.series[0][2],40)
        self.assertTrue(obj.close(done))

    def test_reset(self):
        s = ('POST',0,20,3,200)
        self.assertEqual(update(s,'GET',30)[4],0)
        self.assertEqual(update(s,'POST',GAP+21)[4],0)
        self.assertEqual(update(s,'POST',GAP+20)[4],200)
        with self.assertRaises(ValueError):
            update(s,'POST',20)
        obj = PaceQueue(Fixed(),JOBS)
        _,done = issue(obj,10,[(A,'POST'),(B,'POST')])
        self.assertTrue(obj.close(done))
        _,done = issue(obj,30,[(A,'POST'),(A,'GET')])
        self.assertTrue(obj.close(done))
        self.assertIsNone(obj.series[0])
        self.assertIsNotNone(obj.series[1])
        issue(obj,40,[(A,'GET')])
        self.assertFalse(obj.close(()))
        self.assertEqual(obj.series,(None,None))
