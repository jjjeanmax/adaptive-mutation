"""Passive serial fixture. No user or resource names enter the model."""
import unittest
from phase_service_pair import ServicePair
from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import COUNT, DESCRIBE, OPEN
from phase_request_outcome_history import Note
from phase_request_two_lines import ALL, GAP, SCALE


class Pairs(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1,0,SCALE,0,0,0,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.model = ServicePair(CompletionModel(tree), {})
        self.receive = (), ()
        self.num = 0

    def event(self, at, site, *, before='a', after=None, post=False, status=200,
              checked=True, keep=True, reports=None):
        self.num += 1
        token = 'op' + str(self.num)
        q = Call(token, before, 'POST' if post else 'GET', site,
                 OPEN if post else DESCRIBE)
        rows, notes = self.receive if reports is None else reports
        pred = self.model.compare_pair(at, q, rows, notes=notes)
        end = after or before
        self.model.close(Result(token, end, status, False),
                         (status == 200) if post else None, access_source=checked and post)
        self.assertFalse(self.model.broken)
        self.receive = ((Seen(token,end,at+1),),
                        (Note(token,before,end,at+1,at+1,status == 200),)) if keep else ((),())
        return pred

    def begin(self, one=0, two=1, **kw):
        self.event(10, one, keep=False)
        self.event(20, one)
        self.event(30, two, **kw)

    def test_isolated_view(self):
        self.begin()
        v = self.event(40, 0)
        self.assertEqual((v.original, v.support), (ALL, 1))
        self.assertNotEqual(v.pair, ALL)
        self.assertFalse(self.model.tracker.live['a'][3])

    def test_retry_evidence(self):
        self.begin()
        # The base method already linked this change of verb.
        start = self.event(40, 0, post=True, status=401)
        self.assertNotEqual(start.original, ALL)
        self.assertEqual(start.support, 0)
        v = self.event(50, 0, post=True, status=401)
        self.assertEqual((v.support, v.pair), (2, ALL))
        self.assertEqual(self.event(60, 1, post=True, status=401).support, 0)

    def test_retry_without_attestation(self):
        self.begin()
        self.event(40, 0, post=True, status=401, checked=False)
        self.assertEqual(self.event(50, 0, post=True, status=401).support, 0)

    def test_same_service(self):
        self.begin(two=0)
        self.assertEqual(self.event(40, 0).support, 0)

    def test_other_service(self):
        self.begin()
        self.assertEqual(self.event(40, 2).support, 0)

    def test_other_task(self):
        self.begin()
        self.assertEqual(self.event(40, 0, before='b').support, 0)

    def test_no_late_repair(self):
        self.begin()
        receipt = self.receive
        self.assertEqual(self.event(40, 0, reports=((), ())).support, 0)
        self.assertEqual(self.event(50, 1, reports=receipt).support, 0)

    def test_no_duplicate(self):
        self.begin()
        m, n = self.receive
        self.assertEqual(self.event(40, 0, reports=(m+m, n+n)).support, 0)

    def test_no_wrong_link(self):
        self.begin()
        m, n = self.receive
        self.assertEqual(self.event(40, 0, reports=(m, (n[0]._replace(before='b'),))).support, 0)

    def test_no_disagreement(self):
        self.begin()
        m, n = self.receive
        self.assertEqual(self.event(40, 0, reports=(m, (n[0]._replace(ok=False),))).support, 0)

    def test_clock_edge(self):
        self.begin()
        self.assertEqual(self.event(20 + GAP, 0).support, 1)

    def test_expired_pair(self):
        self.begin()
        self.assertEqual(self.event(21 + GAP, 0).support, 0)

    def test_no_concurrent_pair(self):
        self.begin()
        self.assertEqual(self.event(30, 0, reports=((), ())).support, 0)
        self.assertEqual(self.event(40, 1).support, 0)

    def test_no_rotation(self):
        self.begin(after='next')
        self.assertEqual(self.event(40, 0, before='next').support, 0)

    def test_opening_known(self):
        self.event(10, 0)
        self.event(20, 0)
        self.event(30, 1)
        self.assertEqual(self.event(40, 0).support, 0)
        self.assertTrue(self.model.tracker.live['a'][3])
