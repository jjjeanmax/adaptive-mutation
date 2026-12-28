"""Local dependency and capacity evidence must remain distinct from purpose."""
import unittest

from phase_consumer_dependency import BOTH, FREE, NEED, Link, Snapshot, dependency, uses
from phase_request_arrival import Call, Result
from phase_request_completion_set import CompletionModel
from phase_request_dispatch_evidence import DispatchEvidence, QueueEvent
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_two_lines import ALL, GAP, SCALE
from phase_resource_cause import CapacityEvidence


class ConsumerDependencyTests(unittest.TestCase):
    def setUp(self):
        self.link = Link('consumer', 'task', 'resource', 1, 'future')
        self.note = Snapshot(self.link, 10, True, 12, True, 13, True)

    def test_dependency_is_a_wait_after_a_mismatch(self):
        for mismatch, waiting, expected in ((True, True, NEED), (True, False, FREE),
                                            (False, False, FREE), (False, True, BOTH)):
            note = self.note._replace(mismatch=mismatch, waiting=waiting)
            self.assertEqual(dependency(self.link, 14, (note,)), expected)

    def test_missing_incomplete_duplicate_or_conflicting_snapshot(self):
        n = self.note
        for batch in ((), None, [n], (None,), (n, n), (n, n._replace(waiting=False)),
                      (n._replace(complete=False),), (n._replace(complete=1),),
                      (n._replace(waiting=1),), (n._replace(mismatch=1),)):
            with self.subTest(batch=batch):
                self.assertEqual(dependency(self.link, 14, batch), BOTH)

    def test_each_component_of_the_link_must_match(self):
        for change in (dict(consumer='other'), dict(task='other'), dict(resource='other'),
                       dict(version=0), dict(version=True), dict(future='other')):
            foreign = self.link._replace(**change)
            self.assertEqual(dependency(self.link, 14, (self.note._replace(link=foreign),)), BOTH)

    def test_matching_but_malformed_links_do_not_count(self):
        for change in (dict(consumer=''), dict(task=' '), dict(resource=None),
                       dict(version=-1), dict(version=True), dict(future='x'*129)):
            link = self.link._replace(**change)
            self.assertEqual(dependency(link, 14, (self.note._replace(link=link),)), BOTH)

    def test_at_or_after_decision_is_too_late(self):
        self.assertEqual(dependency(self.link, 13, (self.note,)), BOTH)
        self.assertEqual(dependency(self.link, 12, (self.note,)), BOTH)
        self.assertEqual(dependency(self.link, 14, (self.note,)), NEED)

    def test_expiry_runs_from_comparison_not_delivery(self):
        t = 10 + GAP
        latest = self.note._replace(sampled=t-1, received=t-1)
        self.assertEqual(dependency(self.link, t, (latest,)), NEED)
        self.assertEqual(dependency(self.link, t+1, (latest,)), BOTH)

    def test_order_and_clock_types(self):
        for change in (dict(compared=-1), dict(sampled=9), dict(received=11),
                       dict(sampled=12.0), dict(compared=True)):
            self.assertEqual(dependency(self.link, 14, (self.note._replace(**change),)), BOTH)

    def test_unknown_or_missing_support_preserves_uncertainty(self):
        self.assertEqual(uses([], NEED), BOTH)
        self.assertEqual(uses([(FREE, 2)], NEED), BOTH)
        self.assertEqual(uses([(NEED, 1)], BOTH), BOTH)
        self.assertEqual(uses([(NEED, 1)], True), BOTH)
        self.assertEqual(uses([(NEED, 0)], NEED), BOTH)
        self.assertEqual(uses([(BOTH, 1)], FREE), BOTH)

    def test_malformed_pairs_cannot_reduce_the_mask(self):
        for pairs in (None, [('need', 1)], [(True, 1)], [(NEED, True)], [(NEED, 1.0)],
                      [(NEED,)], [(NEED, 1), None], [(NEED, 1), (FREE, 2, 1)]):
            with self.subTest(pairs=pairs):
                self.assertEqual(uses(pairs, NEED), BOTH)

    def test_all_supported_uses_are_retained(self):
        relation = [(NEED, 1), (FREE, 2)]
        self.assertEqual(uses(relation, NEED), 1)
        self.assertEqual(uses(relation, FREE), 2)
        self.assertEqual(uses(relation, BOTH), BOTH)
        self.assertEqual(uses(relation + [(NEED, 2)], NEED), BOTH)
        self.assertEqual(uses([(FREE, 1), (NEED, 1)], BOTH), 1)


class CapacityEvidenceTests(unittest.TestCase):
    def setUp(self):
        tree = dict(phase=[[-1, 0, 0, 0, 0, SCALE, 0]], owner=[[-1, SCALE, 0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        self.model = CompletionModel(tree)
        self.first = Call('first', 'pending', 'POST', 0, OPEN)
        self.denied = Result('first', 'pending', 401, False)
        self.full = QueueEvent(self.first, 'full', '', 11, 12)

    def close_attempt(self, batch, *, adapter=CapacityEvidence, closed=14):
        obs = adapter(self.model, {})
        obs.estimate(10, self.first)
        obs.close(self.denied, False, access_source=True, admissions=batch, closed=closed)
        self.assertFalse(obs.broken)
        if adapter is CapacityEvidence:
            self.assertIs(obs.original[0], self.denied)
            self.assertEqual(obs.original, (Result('first', 'pending', 401, False), False, True))
        return obs

    def next_read(self, obs):
        obs.estimate(20, self.first._replace(token='open'))
        obs.close(Result('open', 'bound', 200, False), True, access_source=True, closed=24)
        out = obs.estimate(30, Call('read', 'bound', 'GET', 0, CATALOG))
        self.assertFalse(obs.broken)
        return out

    def test_full_is_neutral_not_an_admission(self):
        obs = self.close_attempt((self.full,))
        self.assertEqual(obs.limited, 'full')
        self.assertIsNone(obs.cause)
        self.assertFalse(obs._accepted)
        self.assertTrue(all(not state.used for state in obs._states))
        answer = self.next_read(obs)
        self.assertEqual(answer.direct, answer.waiting)
        self.assertEqual(answer.possible, ALL)
        self.assertIsNone(obs.limited)
        self.assertTrue(all(not state.tracker.live['bound'][3] for state in obs._states))

    def test_distinct_capacity_outcomes_retain_their_disposition(self):
        queued = self.full._replace(event='queued')
        a = self.close_attempt((queued,))
        b = self.close_attempt((self.full,))
        self.assertEqual((a.limited, b.limited), ('queued', 'full'))
        self.assertEqual(a.original, b.original)
        self.assertEqual(self.next_read(a), self.next_read(b))

    def test_bad_evidence_keeps_both_histories(self):
        e = self.full
        expected = self.next_read(self.close_attempt((), adapter=DispatchEvidence))
        self.assertNotEqual(expected.direct, expected.waiting)
        self.assertEqual(expected.possible, ALL)
        foreign = self.first._replace(token='different')
        for batch in ((), (e, e), (e, e._replace(event='queued')), (e._replace(call=foreign),),
                      (e._replace(call=self.first._replace(before='other')),),
                      (e._replace(issued=10),), (e._replace(received=14),),
                      (e._replace(received=15),), (e._replace(received=10),),
                      (e._replace(event='claimed'),)):
            with self.subTest(batch=batch):
                obs = self.close_attempt(batch)
                self.assertIsNone(obs.limited)
                self.assertIsNone(obs.cause)
                self.assertEqual(self.next_read(obs), expected)

    def test_missing_or_unordered_closure_cannot_certify_capacity(self):
        for end in (None, 10, 12):
            obs = self.close_attempt((self.full,), closed=end)
            self.assertIsNone(obs.limited)
            out = self.next_read(obs)
            self.assertNotEqual(out.direct, out.waiting)
            self.assertEqual(out.possible, ALL)

    def test_unverified_access_source_cannot_be_reclassified(self):
        obs = CapacityEvidence(self.model, {})
        obs.estimate(10, self.first)
        obs.close(self.denied, None, admissions=(self.full,), closed=14)
        self.assertIsNone(obs.limited)
        self.assertEqual(obs.original, (self.denied, None, False))
