"""Verify the comparison for this row and the separate check at use time."""
import unittest

from phase_consumer_dependency import BOTH, Link, Snapshot
from phase_consumer_revision import (
    Assignment, Evidence, FILL, Owner, Reserve, REVISE, Scope, Waiting,
)
from phase_continuation_use import (
    BindingView, Comparison, VersionedEstimate, forecast, recheck,
)
from phase_request_arrival import Call
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT
from phase_request_two_lines import ALL, GAP, SCALE
from phase_resource_cause import CapacityEvidence


class ContinuationUseTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope('s', 'job', 'attempt', 'book', 1, 'recipient', 'future', 1)
        self.call = Call('read', 'key', 'GET', 1, CATALOG)
        self.prior = self.view()
        self.fresh = self.view(sample=40)

    def view(self, *, sample=20, scope=None, slot='left', issued=10, compared=12):
        scope = scope or self.scope
        rows = (Reserve('left', 'x', True), Reserve('right', 'y', False))
        owner = Owner(scope.session, scope.resource, scope.version, scope.recipient,
                      scope.generation, sample, sample+1, True, rows)
        receipt = 'x' if slot == 'left' else 'y'
        assignment = Assignment(scope, self.call, receipt, issued, sample+1)
        link = Link(scope.recipient, scope.task, scope.resource, scope.version, scope.future)
        note = Snapshot(link, compared, True, sample, True, sample+1, True)
        waiting = Waiting(scope, self.call, slot, note)
        return BindingView(Evidence(owner, assignment, waiting),
                           Comparison(scope, slot, compared, True))

    def decide(self, view, *, at=30, scope=None):
        return forecast(scope or self.scope, self.call, at, (view,))

    def check_use(self, view, *, scope=None, at=50, issued=30, prior=REVISE):
        return recheck(scope or self.scope, self.call, at, (view,), self.prior, prior, issued)

    def test_comparison_must_follow_assignment_strictly(self):
        for time, expected in ((9, BOTH), (10, BOTH), (11, REVISE),
                               (20, REVISE), (21, BOTH)):
            self.assertEqual(self.decide(self.view(compared=time)), expected)

    def test_reassignment_requires_new_comparison_of_new_row(self):
        scope = self.scope._replace(generation=2)
        current = self.view(scope=scope, slot='right', issued=15, compared=16)
        self.assertEqual(self.decide(self.prior), REVISE)
        self.assertEqual(self.decide(current, scope=scope), FILL)
        for comp in (self.prior.comparison,
                     current.comparison._replace(scope=self.scope),
                     current.comparison._replace(slot='left'),
                     current.comparison._replace(observed=17)):
            self.assertEqual(self.decide(current._replace(comparison=comp), scope=scope), BOTH)
        for t in (12, 15):
            stale = self.view(scope=scope, slot='right', issued=15, compared=t)
            self.assertEqual(self.decide(stale, scope=scope), BOTH)

    def test_matching_value_or_inactive_wait_cannot_establish_need(self):
        comp = self.prior.comparison
        self.assertEqual(self.decide(self.prior._replace(comparison=comp._replace(
            mismatch=False))), BOTH)
        evidence = self.prior.evidence
        w = evidence.waiting
        for change in (dict(mismatch=False), dict(waiting=False), dict(complete=False)):
            changed = w._replace(observed=w.observed._replace(**change))
            view = self.prior._replace(evidence=evidence._replace(waiting=changed))
            self.assertEqual(self.decide(view), BOTH)

    def test_ambiguous_or_malformed_batch(self):
        for views in (None, (), [self.prior], (None,), (tuple(self.prior),),
                      (self.prior, self.prior), (self.prior, self.view(slot='right'))):
            self.assertEqual(forecast(self.scope, self.call, 30, views), BOTH)
        for v in (self.prior._replace(evidence=None), self.prior._replace(comparison=None)):
            self.assertEqual(self.decide(v), BOTH)

    def test_equal_but_invalid_types_are_not_a_comparison(self):
        comp = self.prior.comparison
        for change in (dict(scope=self.scope._replace(version=True)),
                       dict(scope=self.scope._replace(generation=1.0)),
                       dict(scope=tuple(self.scope)), dict(slot=' '),
                       dict(observed=12.0), dict(mismatch=1)):
            self.assertEqual(self.decide(self.prior._replace(
                comparison=comp._replace(**change))), BOTH)
        self.assertEqual(self.decide(self.prior, at=30.0), BOTH)

    def test_fresh_delivery_of_same_assignment_is_accepted(self):
        for slot, use in (('left', REVISE), ('right', FILL)):
            a, b = self.view(slot=slot), self.view(slot=slot, sample=40)
            result = recheck(self.scope, self.call, 50, (b,), a, use, 30)
            self.assertEqual(result, (use, True, 'unchanged'))

    def test_new_wait_and_owner_samples_and_assignment_arrival_required(self):
        self.assertEqual(self.check_use(self.prior), (BOTH, False, 'stale'))
        e = self.fresh.evidence
        w = e.waiting
        for stale in (20, 30):
            changes = (
                dict(owner=e.owner._replace(sampled=stale)),
                dict(waiting=w._replace(observed=w.observed._replace(sampled=stale))),
                dict(assignment=e.assignment._replace(received=stale)),
            )
            for change in changes:
                with self.subTest(stale=stale, change=change):
                    view = self.fresh._replace(evidence=e._replace(**change))
                    self.assertEqual(self.check_use(view), (BOTH, False, 'stale'))
        self.assertTrue(self.check_use(self.view(sample=31)).current)

    def test_owner_row_order_is_not_a_change_of_assignment(self):
        e = self.fresh.evidence
        rows = e.owner.rows[::-1]
        reordered = self.fresh._replace(evidence=e._replace(owner=e.owner._replace(rows=rows)))
        self.assertEqual(self.check_use(reordered), (REVISE, True, 'unchanged'))

    def test_incomplete_or_late_snapshot_invalidates_current_use(self):
        e = self.fresh.evidence
        w = e.waiting
        for change in (dict(owner=e.owner._replace(complete=False)),
                       dict(owner=e.owner._replace(received=50)),
                       dict(assignment=e.assignment._replace(received=50)),
                       dict(waiting=w._replace(observed=w.observed._replace(complete=False))),
                       dict(waiting=w._replace(observed=w.observed._replace(received=50)))):
            current = self.fresh._replace(evidence=e._replace(**change))
            self.assertEqual(self.check_use(current), (BOTH, False, 'unverified'))

    def test_redelivery_cannot_refresh_an_expired_assignment(self):
        self.assertTrue(self.check_use(self.fresh, at=10+GAP).current)
        self.assertEqual(self.check_use(self.fresh, at=11+GAP), (BOTH, False, 'unverified'))

    def test_new_generation_never_approves_the_old_answer(self):
        for scope in (self.scope._replace(generation=2), self.scope._replace(version=2),
                      self.scope._replace(future='next')):
            for slot, use in (('left', REVISE), ('right', FILL)):
                current = self.view(scope=scope, slot=slot, sample=40, issued=31, compared=32)
                out = self.check_use(current, scope=scope)
                self.assertEqual((out.use, out.current), (use, False))
        self.assertEqual(self.decide(self.prior), REVISE)

    def test_same_generation_does_not_override_a_changed_observation(self):
        for current in (self.view(sample=40, slot='right'),
                        self.view(sample=40, compared=13), self.view(sample=40, issued=11)):
            self.assertFalse(self.check_use(current).current)
        owner = self.fresh.evidence.owner
        x, y = owner.rows
        foreign = owner._replace(rows=(x, y._replace(receipt='another')))
        current = self.fresh._replace(evidence=self.fresh.evidence._replace(owner=foreign))
        self.assertEqual(self.decide(current, at=50), REVISE)
        self.assertFalse(self.check_use(current).current)

    def test_unknown_or_wrong_previous_answer_does_not_become_current(self):
        for prior in (BOTH, FILL, None, 1.0, True, 0):
            out = self.check_use(self.fresh, prior=prior)
            self.assertEqual((out.use, out.current), (REVISE, False))
        for issued in (None, True, 30.0, 21, 50, 51):
            self.assertFalse(self.check_use(self.fresh, issued=issued).current)
        for older in (None, tuple(self.prior), self.prior._replace(evidence=None)):
            out = recheck(self.scope, self.call, 50, (self.fresh,), older, REVISE, 30)
            self.assertFalse(out.current)

    def test_optional_observation_preserves_the_original_six_phase_estimate(self):
        tree = dict(phase=[[-1, 0, 0, 0, 0, SCALE, 0]], owner=[[-1, SCALE, 0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        model = CompletionModel(tree)
        reference = CapacityEvidence(model, {}).estimate(30, self.call)
        for views, use in (((), BOTH), ((self.prior,), REVISE),
                           ((self.view(slot='right'),), FILL)):
            obs = VersionedEstimate(model, {})
            out = obs.observe_version(30, self.call, scope=self.scope, views=views)
            self.assertEqual(out, (reference, use, reference.possible))
            self.assertFalse(obs.broken)
            broken = obs.observe_version(31, self.call, scope=self.scope, views=views)
            self.assertTrue(obs.broken)
            self.assertEqual((broken.use, broken.phases), (BOTH, ALL))
