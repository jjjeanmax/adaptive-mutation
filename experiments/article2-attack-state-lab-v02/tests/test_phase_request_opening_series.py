"""An operation is evidence of activity, not an assignment or a phase label."""
import unittest

from phase_request_arrival import Call,Result,Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG,COUNT,OPEN
from phase_request_opening_scope import Change
from phase_request_opening_series import OpeningSeries
from phase_request_outcome_history import Note
from phase_request_two_lines import GAP,SCALE,ALL


class ReadSupport(unittest.TestCase):
    def make(self,witness=True,status=200,open_kind=OPEN,first=True,receipt=True):
        model = CompletionModel(dict(phase=[[-1,0,SCALE,0,0,0,0]],owner=[[-1,SCALE,0]],
                  threshold=50,cuts=[50]*6,lookup=[ALL]*COUNT))
        o = OpeningSeries(model,{})
        if not first:
            o.chain(2,Call('retry','a','POST',0,OPEN))
            o.close(Result('retry','a',409,False))
        o.chain(10,Call('open','a','POST',0,open_kind))
        o.close(Result('open','b',status,False),witness)
        value = o.chain(20,Call('read','b','GET',0,CATALOG),
                        (Seen('open','b',13),) if receipt else ())
        self.assertEqual(value.support,0)
        return o

    def following(self,notes=(),at=30,service=0,kind=CATALOG,ok=200,change=None,**kwargs):
        o = self.make(**kwargs)
        o.close(Result('read','b',ok,False))
        v = o.chain(at,Call('later','b','GET',service,kind),notes=notes,change=change)
        self.assertFalse(o.broken)
        return v

    def test_only_prior_success(self):
        v = self.following()
        self.assertEqual(tuple(v),(2,3,2,1,1))
        note = Note('read','b','b',22,28,True)
        v = self.following((note,))
        self.assertEqual(tuple(v),(2,3,3,1,3))

    def test_no_assumption_if_not_confirmed(self):
        for kwargs in (dict(witness=None),dict(receipt=False),dict(status=None),dict(open_kind=0),
                       dict(ok=404),dict(ok=None),dict(kind=0),dict(service=1),
                       dict(at=20),dict(at=11+GAP),dict(change=Change(0,21,28))):
            self.assertEqual(self.following(**kwargs).support,0)
        self.assertEqual(self.following(at=10+GAP).support,1)
        self.assertEqual(self.following(change=Change(1,21,28)).support,1)
        self.assertEqual(self.following(first=False).support,0)

    def test_wrong_earlier_or_late_client_record(self):
        valid = Note('read','b','b',22,28,True)
        for kwargs in (dict(token='alien'),dict(before='c'),dict(after='c'),
                       dict(returned=18),dict(received=30),dict(received=31)):
            self.assertEqual(self.following((valid._replace(**kwargs),)).support,1)
        for notes in [(valid._replace(ok=False),),(valid,valid._replace(ok=False))]:
            self.assertEqual(self.following(notes).support,0)

    def test_overlap_invalidates_continuation(self):
        o = self.make()
        o.close(Result('read','b',200,False))
        v = o.chain(20,Call('other','b','GET',0,CATALOG))
        o.close(Result('other','b',200,False))
        self.assertEqual(v.support,0)
        self.assertEqual(o.chain(30,Call('new','b','GET',0,CATALOG)).support,0)

    def test_second_line_neither_extends_nor_resets(self):
        o = self.make()
        o.close(Result('read','b',200,False))
        self.assertEqual(o.chain(25,Call('other','c','GET',0,CATALOG)).support,0)
        o.close(Result('other','c',200,False))
        v = o.chain(30,Call('new','b','GET',0,CATALOG),notes=(Note('other','c','c',26,27,True),))
        self.assertEqual(v.support,1)

    def test_bad_order_returns_full_set(self):
        o = self.make()
        o.close(Result('read','b',200,False))
        v = o.chain(14,Call('new','b','GET',0,CATALOG))
        self.assertTrue(o.broken)
        self.assertEqual(tuple(v),(ALL,ALL,ALL,ALL,0))
