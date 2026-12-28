"""Passive queue observations must never manufacture a client confirmation."""
import unittest
from unittest.mock import patch

from phase_request_arrival import Call, Result, Seen
from phase_request_completion_set import CompletionModel
from phase_request_dispatch_evidence import DispatchEvidence, QueueEvent, match
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_scoped_exchange import ScopedExchange
from phase_request_source_alternatives import SourceAlternatives
from phase_request_two_lines import ALL, GAP, SCALE


class DispatchTests(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1, 0, 0, 0, 0, SCALE, 0]], owner=[[-1, SCALE, 0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.model = CompletionModel(tree)
        self.first = Call('one', 'a', 'POST', 0, OPEN)
        self.opening = self.first._replace(token='two')
        self.read = Call('three', 'b', 'GET', 0, CATALOG)
        self.queued = QueueEvent(self.first, 'queued', '', 12, 13)
        self.full = self.queued._replace(event='full')
        self.claim = QueueEvent(self.read, 'claimed', 'two', 25, 27)
        self.denied = Result('one', 'a', 401, False)
        self.success = Result('two', 'b', 200, False)

    def history(self, admissions=(), *, checked=True, closed=24):
        obs = DispatchEvidence(self.model, {})
        obs.estimate(10, self.first)
        obs.close(self.denied, False, access_source=True, admissions=admissions, closed=14)
        cause = obs.cause
        obs.estimate(20, self.opening)
        obs.close(self.success, True if checked else None, access_source=checked, closed=closed)
        self.assertFalse(obs.broken)
        return obs, cause

    def test_strict_clock_and_single_record(self):
        q = self.first
        for issued, received, end in [(10, 12, 14), (13, 12, 14), (11, 14, 14),
                                      (11, 15, 14), (11, 12, GAP+11), (11.0, 12, 14)]:
            batch = (self.queued._replace(issued=issued, received=received),)
            self.assertIsNone(match(batch, q, 10, end))
        same = self.queued._replace(issued=13)
        self.assertEqual(match((same,), q, 10, GAP+10), 'queued')
        self.assertEqual(match((self.full,), q, 10, 14), 'full')
        self.assertIsNone(match((self.queued,), q, True, 14))

    def test_lost_sources_equal_original_at_each_step(self):
        obs = DispatchEvidence(self.model, {})
        old = SourceAlternatives(self.model, {})
        for at, call, result, witness in (
                (10, self.first, self.denied, False),
                (20, self.opening, self.success, True),
                (30, self.read, Result('three', 'b', 200, False), None)):
            self.assertEqual(obs.estimate(at, call), old.estimate(at, call))
            obs.close(result, witness, access_source=witness is not None, closed=at+4)
            old.close(result, witness, access_source=witness is not None)
            self.assertFalse(obs.broken or old.broken)

    def test_missing_conflicting_or_unbound_cause_keeps_both_histories(self):
        e = self.queued
        for batch in ((), None, [e], (None,), (e, e), (e, self.full),
                      (e._replace(call=self.opening),), (e._replace(opening='old'),),
                      (e._replace(event='claimed'),), (e._replace(issued=9),),
                      (e._replace(received=14),)):
            with self.subTest(batch=batch):
                obs, cause = self.history(batch)
                self.assertIsNone(cause)
                out = obs.estimate(30, self.read)
                self.assertEqual(out.possible, ALL)
                self.assertNotEqual(out.direct, out.waiting)

    def test_only_disputed_closure_observes_admission(self):
        obs = DispatchEvidence(self.model, {})
        before = obs.estimate(10, self.first)
        obs.close(self.denied, None, admissions=(self.queued,), closed=14)
        self.assertIsNone(obs.cause)
        self.assertEqual(before.direct, before.waiting)
        for end in (None, 10, 13, GAP+11):
            obs = DispatchEvidence(self.model, {})
            self.assertEqual(before, obs.estimate(10, self.first))
            obs.close(self.denied, False, access_source=True, admissions=(self.full,), closed=end)
            self.assertIsNone(obs.cause)

    def test_admissions_resolve_cause_without_attesting_client(self):
        for event, expected in [(self.queued, ALL), (self.full, 16)]:
            obs, cause = self.history((event,))
            self.assertEqual(cause, event.event)
            self.assertIsNone(obs.cause)
            out = obs.estimate(30, self.read)
            self.assertEqual(out.direct, out.waiting)
            self.assertEqual(out.possible, expected)
            self.assertTrue(all(not s.tracker.live['b'][3] for s in obs._states))

    def test_different_causes_in_one_stream_match_explicit_outcomes(self):
        for pair in (('queued', 'full'), ('full', 'queued')):
            obs = DispatchEvidence(self.model, {})
            reference = DispatchEvidence(self.model, {})
            for i, event in enumerate(pair):
                at = 10 + 4*i
                q = self.first._replace(token='init'+str(i))
                denied = self.denied._replace(token=q.token)
                self.assertEqual(obs.estimate(at, q), reference.estimate(at, q))
                source = QueueEvent(q, event, '', at+1, at+2)
                obs.close(denied, False, access_source=True, admissions=(source,), closed=at+3)
                if event == 'queued':
                    reference.close(denied._replace(status=409), closed=at+3)
                else:
                    reference.close(denied, False, access_source=True,
                                    admissions=(source,), closed=at+3)
                self.assertEqual(obs.cause, event)
            self.assertEqual(obs.estimate(20, self.opening), reference.estimate(20, self.opening))
            for stream in (obs, reference):
                stream.close(self.success, True, access_source=True, closed=24)
            self.assertEqual(obs.estimate(30, self.read, claims=(self.claim,)),
                             reference.estimate(30, self.read, claims=(self.claim,)))
            self.assertFalse(obs.broken or reference.broken)

    def test_claim_requires_exact_call_opening_and_scope(self):
        e = self.claim
        foreign = [e._replace(call=self.read._replace(**update)) for update in (
            dict(token='other'), dict(before='old'), dict(service=1), dict(service=False),
            dict(method='POST'), dict(kind=OPEN))]
        for batch in ((), (e, e), (e, foreign[0]), (e._replace(event='queued'),),
                      (e._replace(opening='one'),), (e._replace(issued=24),),
                      (e._replace(received=30),), (e._replace(received=31),),
                      *((other,) for other in foreign)):
            with self.subTest(batch=batch):
                obs, _ = self.history((self.queued,))
                self.assertEqual(obs.estimate(30, self.read, claims=batch).possible, ALL)
                self.assertFalse(any(s.used for s in obs._states))

    def test_claim_lasts_one_read_and_restores_live(self):
        obs, _ = self.history((self.queued,))
        out = obs.estimate(30, self.read, claims=(self.claim,))
        self.assertNotEqual(out.possible, ALL)
        for state in obs._states:
            self.assertTrue(state.used)
            self.assertFalse(state.tracker.live['b'][3])
            self.assertFalse(state.claim)
            self.assertIsNone(state.source)
        obs.close(Result('three', 'b', 200, False), closed=34)
        q = self.read._replace(token='four')
        claim = self.claim._replace(call=q, issued=35, received=37)
        self.assertEqual(obs.estimate(40, q, claims=(claim,)).possible, ALL)
        self.assertFalse(any(s.used for s in obs._states))

    def test_exception_restores_live(self):
        obs, _ = self.history((self.queued,))
        with patch.object(ScopedExchange, '_predict', side_effect=RuntimeError('stop')):
            with self.assertRaises(RuntimeError):
                obs.estimate(30, self.read, claims=(self.claim,))
        state = obs._states[0]
        self.assertTrue(state.used)
        self.assertFalse(state.tracker.live['b'][3])
        self.assertEqual(state.claim, ())
        self.assertIsNone(state.source)

    def test_invalid_key_or_call_preserves_answer(self):
        for invalid in [None, self.read._replace(before=[]), self.read._replace(token={})]:
            obs, _ = self.history()
            self.assertEqual(obs.estimate(30, invalid).possible, ALL)
            self.assertTrue(obs.broken)

    def test_other_client_binding_prevents_worker_override(self):
        obs, _ = self.history((self.queued,))
        obs.estimate(30, self.read, (Seen('two', 'elsewhere', 25),), claims=(self.claim,))
        self.assertFalse(any(s.used for s in obs._states))

    def test_receipt_not_downgraded(self):
        obs, _ = self.history((self.queued,))
        obs.estimate(30, self.read, (Seen('two', 'b', 25),), claims=(self.claim,))
        for state in obs._states:
            self.assertFalse(state.used)
            self.assertTrue(state.tracker.live['b'][3])

    def test_prior_opening_required_and_notice_cancels(self):
        for options, notice in [({'checked': False}, None), ({'closed': None}, None),
                                ({'closed': 30}, None), ({}, (26, 27))]:
            obs, _ = self.history((self.queued,), **options)
            obs.estimate(30, self.read, claims=(self.claim,), notice=notice)
            self.assertFalse(any(s.used for s in obs._states))

    def test_stale_opening_despite_recent_claim(self):
        obs, _ = self.history((self.queued,))
        claim = self.claim._replace(issued=GAP+18, received=GAP+19)
        obs.estimate(GAP+21, self.read, claims=(claim,))
        self.assertFalse(any(s.used for s in obs._states))

    def test_claim_cannot_move_opening_to_another_service_or_operation(self):
        for q in (self.read._replace(service=1), self.read._replace(kind=0),
                  self.read._replace(method='POST')):
            obs, _ = self.history((self.queued,))
            out = obs.estimate(30, q, claims=(self.claim._replace(call=q),))
            self.assertEqual(out.possible, ALL)
            self.assertFalse(any(s.used for s in obs._states))

    def test_double_begin_or_orphan_close_stops_processing(self):
        for orphan in (False, True):
            obs = DispatchEvidence(self.model, {})
            if orphan:
                obs.close(self.denied, False, access_source=True, closed=14)
            else:
                obs.estimate(10, self.first)
                obs.estimate(11, self.opening)
            self.assertTrue(obs.broken)
            self.assertEqual(obs.estimate(30, self.read, claims=(self.claim,)).possible, ALL)
