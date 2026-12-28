"""Passive two-demand attribution. No outcome is supplied."""
import unittest

from phase_consumer_dependency import Link, Snapshot
from phase_consumer_revision import (Owner, Scope, Evidence, Reserve, Assignment,
                                     Waiting, identify, BOTH)
from phase_shared_read import Batch, LocalCopy, Requirement, initiator
from phase_request_arrival import Call
from phase_request_handler_history import CATALOG
from phase_request_two_lines import GAP


class TestSharedRead(unittest.TestCase):
    def setUp(self):
        self.q = Call('read','connection','GET',1,CATALOG)
        self.scopes = tuple(Scope('s',t,'try'+t,'r',9,'host','f',2) for t in 'ab')
        self.rows = tuple(Reserve(t,'ref'+t,True) for t in 'ab')
        owner = Owner('s','r',9,'host',2,14,15,True,self.rows)
        req, copies = [], []
        for s in self.scopes:
            a = Assignment(s,self.q,'ref'+s.task,10,12)
            link = Link('host',s.task,'r',9,'f')
            t = Snapshot(link,13,True,16,True,17,True)
            w = Waiting(s,self.q,s.task,t)
            req.append(Requirement(Evidence(owner,a,w),6))
            copies.append(LocalCopy(s,s.task,5 if s.task=='a' else 6,13))
        self.view = Batch(tuple(req),tuple(copies),False,18,19)

    def answer(self, **kw):
        return initiator(self.scopes,self.q,20,(self.view._replace(**kw),))

    def test_equal_writes(self):
        self.assertEqual(self.answer(),'a')
        for s,r in zip(self.scopes,self.view.requests):
            self.assertEqual(identify(s,self.q,20,(r.record,)), BOTH)

    def test_no_single_cause(self):
        a,b = self.view.requests
        self.assertIsNone(self.answer(requests=(a,b._replace(minimum=7))))
        self.assertIsNone(self.answer(requests=(a._replace(minimum=5),b)))
        self.assertIsNone(self.answer(scheduled=True))
        self.assertIsNone(self.answer(scheduled=None))
        self.assertIsNone(self.answer(scheduled=0))

    def test_order(self):
        req = self.view.requests[::-1]
        batch = self.view._replace(requests=req,copies=self.view.copies[::-1])
        self.assertEqual(initiator(self.scopes[::-1],self.q,20,(batch,)),'a')
        self.assertIsNone(initiator(self.scopes,self.q,20,(batch,)))

    def test_foreign(self):
        a,b = self.view.copies
        for k,v in zip(a.scope._fields,('o','c','x','y',10,'z','g',3)):
            scope = a.scope._replace(**{k:v})
            self.assertIsNone(self.answer(copies=(a._replace(scope=scope),b)))
        self.assertIsNone(self.answer(copies=(a,a)))
        self.assertIsNone(self.answer(copies=(a,)))
        self.assertIsNone(self.answer(copies=(a._replace(observed=9),b)))
        self.assertIsNone(self.answer(copies=(a._replace(version=False),b)))

    def test_invalid_assignments(self):
        x,y = self.view.requests
        o,a,w = x.record
        for e in (Evidence(o,a._replace(receipt='refb'),w),
                  Evidence(o,a,w._replace(slot='b')),
                  Evidence(o,a,w._replace(observed=w.observed._replace(waiting=False))),
                  Evidence(o,a,w._replace(observed=w.observed._replace(received=19))),
                  Evidence(o._replace(version=True),a,w),
                  Evidence(o._replace(complete=False),a,w),
                  Evidence(o._replace(rows=(self.rows[0],)*2),a,w)):
            self.assertIsNone(self.answer(requests=(x._replace(record=e),y)))
        for v in (False,10,0.0,None):
            self.assertIsNone(self.answer(requests=(x._replace(minimum=v),y)))

    def test_clock(self):
        self.assertIsNone(self.answer(received=20))
        self.assertIsNone(self.answer(sealed=11))
        for at,expected in [(10+GAP,'a'),(11+GAP,None),(True,None)]:
            self.assertEqual(initiator(self.scopes,self.q,at,(self.view,)),expected)

    def test_incomplete(self):
        for inputs in ((),None,(self.view,self.view),(None,)):
            self.assertIsNone(initiator(self.scopes,self.q,20,inputs))
        self.assertIsNone(initiator(self.scopes,self.q._replace(service=True),20,(self.view,)))
        self.assertIsNone(initiator(self.scopes,self.q._replace(token='other'),20,(self.view,)))
