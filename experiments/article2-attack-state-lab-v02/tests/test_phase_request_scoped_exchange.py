"""The integrated rule requires the previous and opening attestations."""
import unittest
from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_scoped_exchange import ScopedExchange
from phase_request_two_lines import ALL, GAP, SCALE


class ScopeTests(unittest.TestCase):
    def observe(self, *, status=401, bit=False, prior=True, checked=True, site=0,
                at=20, intact=False):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        obs = ScopedExchange(CompletionModel(tree), {})
        obs.chain(10, Call('one','a','POST',0,OPEN))
        obs.close(Result('one','a',status,False),bit,access_source=prior)
        obs.chain(at, Call('two','a','POST',site,OPEN))
        obs.close(Result('two','b',200,False),True,access_source=checked)
        rows = (Seen('two','b',at+1),) if intact else ()
        prediction = obs.chain(at+10,Call('read','b','GET',site,CATALOG),rows)
        self.assertIn(prediction.grouped,range(1,64))
        self.assertEqual(obs.tracker.live['b'][3],intact)
        self.assertFalse(obs.broken)
        return obs.recovered

    def test_scoped_retry_required(self):
        self.assertTrue(self.observe())
        self.assertFalse(self.observe(prior=False))
        self.assertFalse(self.observe(checked=False))

    def test_routine_wait(self):
        self.assertFalse(self.observe(status=409,bit=None,prior=False))

    def test_unknown_does_not_confirm(self):
        self.assertFalse(self.observe(status=None,bit=None,prior=False))

    def test_no_cross_service(self):
        self.assertFalse(self.observe(site=1))

    def test_time_bound(self):
        self.assertTrue(self.observe(at=10+GAP))
        self.assertFalse(self.observe(at=11+GAP))

    def test_full_feed_does_not_recover(self):
        self.assertFalse(self.observe(intact=True))
