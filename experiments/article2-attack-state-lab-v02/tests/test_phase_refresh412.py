from unittest import TestCase
from phase_refresh412 import Refresh, Task, Receipt, EMPTY, IDLE, RUNNING, ALL, UNKNOWN
from phase_roster411 import Scope
from phase_execution411 import Execution


class RefreshTest(TestCase):
    def setUp(self):
        self.a=Task('s','c','v','j','clock','1')
        self.b=self.a._replace(operation='2')
        self.r=Refresh(self.a,self.b,50,lag=90,phases=8)
        self.call=Receipt(self.a,30,35)
        self.end=Receipt(self.a,65,68)

    def test_arrival_and_ties(self):
        self.r.observe('start',self.call)
        self.assertEqual(self.r.poll(55).current.states,RUNNING)
        self.r.observe('finish',self.end)
        self.assertEqual(self.r.poll(68).current.states,RUNNING)
        last=self.r.poll(69)
        self.assertEqual(last.current.states,IDLE)
        self.assertEqual(last.current.phases,ALL)
        self.assertEqual(last.after_start,last.current)
        self.assertFalse(last.current.automatic_defender_action_authorized)

    def test_repeated_receipt_keeps_first_time(self):
        self.r.observe('start',self.call)
        self.r.observe('start',self.call._replace(arrived=55))
        self.assertEqual(self.r.poll(55).current.states,RUNNING)
        self.r.observe('start',Receipt(self.a,50,57))
        self.assertEqual(self.r.poll(58).current,EMPTY)

    def test_dispatch_and_lag(self):
        self.r.observe('start',self.call)
        self.assertEqual(self.r.poll(55).after_start,EMPTY)
        self.r.observe('dispatch',Receipt(self.b,55,60))
        self.assertEqual(self.r.poll(60).after_start,EMPTY)
        self.assertEqual(self.r.poll(61).after_start.states,RUNNING)
        self.assertEqual(self.r.poll(120).delayed,EMPTY)
        self.assertEqual(self.r.poll(121).delayed.states,RUNNING)

    def test_foreign(self):
        for kind,bad in (('start',self.call._replace(task=self.b)),
                         ('dispatch',self.call),('finish',None),('x',self.call)):
            r=Refresh(self.a,self.b,50,lag=0)
            r.observe('start',self.call)
            r.observe(kind,bad)
            self.assertEqual(r.poll(80).current,EMPTY)

    def test_time_and_context(self):
        with self.assertRaises(ValueError):
            Refresh(self.a,self.b._replace(clock='other'),50,lag=10)
        self.r.poll(50)
        with self.assertRaises(ValueError):
            self.r.poll(49)
        self.r.observe('start',self.call)
        self.assertEqual(self.r.poll(55).current,EMPTY)

    def test_pair(self):
        ctx=(self.a,self.b)
        for mask in (1,2,3):
            scope=Scope(1,2,3,4,5,(6,7))
            prior=Execution(scope,(8,32),closed=True).receive(
                (1,2,3,4,5,1,mask.bit_count(),7 if mask==2 else 6))
            r=Refresh(*ctx,50,lag=0,phases=8)
            r.observe('start',self.call)
            self.assertEqual(r.refine(55,ctx,prior),prior)
            self.assertEqual(r.refine(55,ctx[::-1],prior),UNKNOWN)
            r.observe('finish',self.end)
            final=r.refine(69,ctx,prior)
            self.assertEqual(final.phases,(ALL if mask&1 else 0,32 if mask&2 else 0))
            self.assertEqual(final.must,mask)
            self.assertFalse(final.automatic_defender_action_authorized)

    def test_bad_pair(self):
        self.assertEqual(self.r.refine(55,(self.a,self.b),UNKNOWN),UNKNOWN)
