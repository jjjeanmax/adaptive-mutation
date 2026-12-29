import unittest

from phase_request_arrival import Call, Seen, Result
from phase_request_continuation import Continuation
from phase_request_ingress import Grant, Ingress
from phase_request_task_start import TaskStart, Task, Start


class Model:
    broken = False

    def continuation(self, at, q, receipts, **kwargs):
        return Continuation(*(2,)*5)

    def close(self, result, witness=None, **kwargs):
        return object() if witness else None


class Tests(unittest.TestCase):
    def setUp(self):
        self.a = Task('first', 1, 'one', 'a', 1)
        self.b = Task('second', 1, 'two', 'b', 1)
        self.table = {k:[63] for k in 'DCOHJRX'}
        self.monitor = TaskStart(Ingress(Model()), self.table, (self.a,self.b))
        self.start = Start(self.a,'t',2,3)
        self.event = (4,Call('t','a','POST',0,3),(),None,None,())
        self.read = (7,Call('r','new','GET',0,2),(Seen('t','new',6),),None,None,())

    def open(self, starts, pos=1):
        a = self.monitor.issue(self.a,pos,self.event,starts=starts)
        self.assertTrue(self.monitor.finish('t',authorizations=(Grant('t','a',0,'new',True),)))
        return a.verified

    def test_only_started_worker(self):
        self.assertTrue(self.open((self.start,)))
        self.assertFalse(self.monitor.issue(self.b,1,
            (5,Call('t2','b','POST',0,3),(),None,None,())).verified)
        self.monitor.finish('t2', authorizations=(Grant('t2','b',0,'other',True),))
        self.assertEqual(self.monitor.issue(self.a,2,self.read), (1,True))

    def test_no_start(self):
        self.assertFalse(self.open(()))
        self.assertEqual(self.monitor.issue(self.a,2,self.read), (2,False))

    def test_bad_evidence(self):
        s = self.start
        for item in ((),(s,s),[s],(s._replace(entered=1),),(s._replace(received=4),),
                     (s._replace(received=5),),(s._replace(entered=4),),
                     (s._replace(task=self.b),),(s._replace(token='r'),),
                     (s._replace(task=self.a._replace(attempt=True)),),
                     (s._replace(task=self.a._replace(attempt=2)),),
                     (s._replace(task=self.a._replace(initial='x')),)):
            with self.subTest(item=item):
                self.setUp()
                self.assertFalse(self.open(item))

    def test_missing_first(self):
        self.assertFalse(self.open((self.start,),2))

    def test_late_start(self):
        self.assertFalse(self.open(()))
        self.assertFalse(self.monitor.issue(self.a,2,self.read,starts=(self.start,)).verified)

    def test_lost_call(self):
        self.assertTrue(self.open((self.start,)))
        self.assertFalse(self.monitor.issue(self.a,3,self.read).verified)
        self.monitor.finish('r',ordinary=(Result('r','new',200,False),None,73))
        event = (10,Call('r2','new','GET',0,2),(Seen('r','new',9),),None,None,())
        self.assertFalse(self.monitor.issue(self.a,4,event).verified)

    def test_old_key(self):
        self.open((self.start,))
        with self.assertRaises(ValueError):
            self.monitor.issue(self.a,2,self.event)

    def test_key_collision(self):
        self.monitor.issue(self.a,1,self.event,starts=(self.start,))
        with self.assertRaises(ValueError):
            self.monitor.finish('t',authorizations=(Grant('t','a',0,'b',True),))

    def test_wrong_closure(self):
        self.monitor.issue(self.a,1,self.event)
        with self.assertRaises(ValueError):
            self.monitor.finish('wrong')
        with self.assertRaises(ValueError):
            self.monitor.issue(self.b,1,self.event)

    def test_lost_rotation(self):
        self.monitor.issue(self.a,1,self.event)
        self.assertFalse(self.monitor.finish('t',authorizations=()))
        with self.assertRaises(ValueError):
            self.monitor.issue(self.a,2,self.read)

    def test_wrong_position(self):
        for v in [True,0,-1,None]:
            self.setUp()
            with self.assertRaises(ValueError):
                self.monitor.issue(self.a,v,self.event)

    def test_no_equal_worker(self):
        with self.assertRaises(ValueError):
            TaskStart(Ingress(Model()),self.table,(self.a,self.b._replace(worker='one')))

    def test_interior_loss_invalidates_even_second_opening(self):
        for first in ((), (self.start,)):
            self.setUp()
            self.open(first)
            event = (7,Call('u','new','POST',0,3),(Seen('t','new',6),),None,None,())
            self.monitor.issue(self.a,2,event)
            self.monitor.finish('u',authorizations=(Grant('u','new',0,'v',True),))
            event = (9,Call('r','v','GET',0,2),(Seen('u','v',8),),None,None,())
            self.assertEqual(self.monitor.issue(self.a,4,event), (63,False))
            self.monitor.finish('r',ordinary=(Result('r','v',200,False),None,73))
            self.assertEqual(self.monitor.issue(self.b,1,
                (11,Call('t2','b','POST',0,3),(),None,None,())), (63,False))
