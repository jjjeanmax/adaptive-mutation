"""Checks for task revision binding and observational collisions."""
from unittest import TestCase
from unittest.mock import patch

import capture275 as c
from phase_request_revision import Revision, Start
from phase_request_two_lines import GAP


class Registration(TestCase):
    def setUp(self):
        self.q=c.Call('token','left','POST',0,c.OPEN)
        self.start=Start(c.SCOPE,0,1,'left',0,'token',8,9)
        self.rev=Revision(c.SCOPE,c.KEYS)

    def test_isolation(self):
        self.rev.started=[True,True]
        self.rev.enroll(0,10,self.q,self.start)
        self.assertEqual(self.rev.started,[False,True])
        self.assertEqual(self.rev.active,[1,None])
        self.assertFalse(self.rev.comparable(10,self.q,0))

    def test_wrong_binding(self):
        for k,x in [('token','second'),('before','right'),('slot',True),('slot',1),
                    ('scope','other'),('service',1),('service',False),('revision',0),
                    ('revision',True),('received',10),('received',11),('issued',10),
                    ('issued',-1),('issued',False)]:
            self.rev.enroll(0,10,self.q,self.start._replace(**{k:x}))
            self.assertEqual(self.rev.high,[0,0],k)
        self.rev.enroll(0,10,self.q,tuple(self.start))
        self.assertEqual(self.rev.high,[0,0])

    def test_late_and_unordered(self):
        self.rev.enroll(0,9+GAP,self.q,self.start)
        self.assertEqual(self.rev.active,[None,None])
        self.rev.last_return[0]=8
        self.rev.enroll(0,10,self.q,self.start)
        self.assertEqual(self.rev.active,[None,None])

    def test_previous_receipt_outstanding(self):
        self.rev.closed(0,1,self.q,None,c.Result('token','left',401,False),False)
        self.rev.enroll(0,10,self.q,self.start)
        self.assertEqual(self.rev.active,[None,None])

    def test_gap_replay_and_new_record(self):
        self.rev.enroll(0,10,self.q,self.start)
        self.rev.change(11)
        self.assertEqual(self.rev.active,[None,None])
        self.rev.enroll(0,15,self.q,self.start._replace(issued=12,received=13))
        self.assertEqual(self.rev.active,[None,None])
        self.rev.enroll(0,15,self.q,self.start._replace(issued=12,received=13,revision=2))
        self.assertEqual(self.rev.active,[2,None])

    def test_bad_adapter(self):
        for k in (('left','left'),('x',None),['x','y'],('x',)):
            with self.assertRaises(ValueError):
                Revision(c.SCOPE,k)


class Scenario(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setup=c.model()

    def test_counter_order(self):
        for f in (0,1):
            for case in c.CASES:
                config=(0,5,4,f,2,40)
                self.assertEqual(list(c.trial(self.setup,config,case)),
                                 list(c.trial(self.setup,config,case,flip=True)))

    def test_scope_and_loss(self):
        for case in c.CASES:
            rows=list(c.trial(self.setup,(0,3,16,1,1,4),case))
            self.assertEqual(len(rows),32)
            for x in rows:
                self.assertEqual(x.evidence,int(case not in c.FAULTS))
                self.assertEqual(x.registered,x.original|x.evidence)

    def test_no_invented_start(self):
        with patch.object(c,'notice',return_value=None):
            rows=list(c.trial(self.setup,(0,3,16,1,1,4),'plain'))
            self.assertTrue(all(x.original==x.registered for x in rows))

    def test_no_backdating(self):
        seen=[]
        def record(*args):
            seen.append(args[2])
            return normal(*args)
        normal=c.notice
        with patch.object(c,'notice',record):
            it=c.trial(self.setup,(0,0,4,0,1,4),'plain')
            first=next(it)
            self.assertEqual(seen,[1,1])
            self.assertEqual(first.evidence,1)
            self.assertEqual(first,next(c.trial(self.setup,(0,0,16,0,1,4),'plain')))

    def test_bad_input_returns_all(self):
        observer=c.ScheduledPair(*self.setup,scope=c.SCOPE,keys=c.KEYS)
        self.assertEqual(observer.intake(0,None),(63,63,63,63,0))
