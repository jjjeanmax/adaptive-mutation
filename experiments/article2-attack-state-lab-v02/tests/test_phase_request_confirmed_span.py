import unittest

from phase_request_confirmed_span import RecoveredPace, confirmed
from phase_request_queue_counts import Admission
from phase_request_task_sources import Task, Observation


A,B = JOBS = Task('s','a',1),Task('s','b',1)


class Fixed:
    def infer(self,*args):
        return 4,4


def add(obj,t,which,method='GET'):
    q = Observation('n'+str(t),method,0,1,which,which)
    sample = Admission(JOBS,frozenset((q.request,)),(1,0) if which==A else (0,1),2)
    return obj.issue_at(t,(q,),None,sample,sent=1,decision=3)[0]


def prep():
    obj = RecoveredPace(Fixed(),JOBS)
    for t in (0,10,20,30):
        add(obj,t,A)
        assert obj.close((('n'+str(t),200,None),))
    return obj


class RecoveryTests(unittest.TestCase):
    def test_sibling(self):
        obs = prep()
        before = obs.series
        answer = add(obs,34,None)
        self.assertEqual(answer,(63,63))
        self.assertEqual(obs.series,before)
        self.assertTrue(obs.close((('n34',200,B),)))
        self.assertEqual(answer,(63,63))
        self.assertEqual(obs.series[0],before[0])
        self.assertEqual(obs.series[1],('GET',34,34,1,0))
        add(obs,40,A,'POST')
        self.assertTrue(obs.close((('n40',None,None),)))
        self.assertEqual(add(obs,67,A,'POST'),(13,4))

    def test_missing_or_wrong(self):
        for rec in ((),(('n34',200,A),),(('n34',200,None),),(('n35',200,B),),
                    (('n34',200,Task('s','b',2)),)):
            obs = prep()
            self.assertEqual(add(obs,34,None),(63,63))
            self.assertFalse(obs.close(rec))
            self.assertEqual(obs.series,(None,None))
            self.assertEqual(add(obs,90,A),(63,63))

    def test_mixed_and_conflict(self):
        obs = prep()
        q = Observation('x','GET',0,1,None,None)
        y = q._replace(request='y',method='POST')
        receipts = (('x',200,B),('y',200,B))
        self.assertEqual(confirmed(JOBS,40,obs.series,(q,y),receipts),obs.series)
        self.assertEqual(confirmed(JOBS,40,obs.series,(y,q),receipts[::-1]),obs.series)
        uncertain = q._replace(claim=A,endpoint=B)
        self.assertEqual(confirmed(JOBS,40,obs.series,(uncertain,), (('x',200,None),)),
                         (None,None))
