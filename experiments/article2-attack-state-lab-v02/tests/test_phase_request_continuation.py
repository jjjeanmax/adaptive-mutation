"""Neutral fixture for agreement of completed work with a later POST."""
import unittest
from types import SimpleNamespace

from phase_request_arrival import Call,Result,Seen
from phase_request_completion_set import CompletionModel
from phase_request_continuation import ContinuationHistory,previous_transfer
from phase_request_handler_history import COUNT,FORWARD,OPEN
from phase_request_opening_scope import Change
from phase_request_two_lines import ALL,GAP,SCALE


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.last = 10
        self.call = Call('next','a','POST',0,0)
        self.slot = SimpleNamespace(issued=10,after='a')
        self.tracker = SimpleNamespace(transfer=[10],last=[10],past=[[(1,1,FORWARD)]])

    def prior(self,call=None,at=20,change=None):
        return previous_transfer(self.tracker,[self.slot],0,call or self.call,at,change)

    def test_strict_clock(self):
        for at,expected in [(9,False),(10,False),(11,True),(10+GAP,True),(11+GAP,False)]:
            self.assertEqual(self.prior(at=at),expected)

    def test_wrong_service(self):
        self.assertFalse(self.prior(self.call._replace(service=1)))

    def test_wrong_line(self):
        self.assertFalse(self.prior(self.call._replace(before='b')))

    def test_change_veto_including_ties(self):
        for stamp,expected in [(9,True),(10,False),(11,False)]:
            self.assertEqual(self.prior(change=Change(0,stamp,15)),expected)
        self.assertTrue(self.prior(change=Change(1,11,15)))

    def test_missing_receipt(self):
        self.tracker.transfer[0]=None
        self.assertFalse(self.prior())

    def test_old_receipt(self):
        self.tracker.transfer[0]=9
        self.assertFalse(self.prior())

    def test_not_a_completed_transfer(self):
        for row in [(1,2,FORWARD),(1,1,OPEN),(0,1,FORWARD),(1,0,FORWARD)]:
            self.tracker.past[0]=[row]
            self.assertFalse(self.prior())

    def test_clock_not_bound(self):
        self.slot.issued = 9
        self.assertFalse(self.prior())

    def observer(self):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]],owner=[[-1,SCALE,0]],
                    threshold=50,cuts=[50]*6,lookup=[ALL]*COUNT)
        return ContinuationHistory(CompletionModel(tree),{})

    def test_no_previous_call(self):
        out = self.observer().continuation(1,self.call)
        self.assertEqual(len(set(out)),1)

    def test_no_current_outcome(self):
        results = []
        for end in (None,200,409):
            obs = self.observer()
            obs.continuation(1,Call('prior','a','POST',0,FORWARD))
            obs.close(Result('prior','a',200,True))
            results.append(obs.continuation(20,self.call,(Seen('prior','a',2),)))
            obs.close(Result('next','a',end,False))
            self.assertFalse(obs.broken)
        self.assertEqual(len(set(results)),1)

    def test_broken_does_not_refine(self):
        obs = self.observer()
        obs.continuation(1,self.call)
        out = obs.continuation(2,self.call)
        self.assertTrue(obs.broken)
        self.assertEqual(len(set(out)),1)
