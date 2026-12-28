"""Passive joins, conditional writes and optional six-phase guard."""
import unittest

from phase_consumer_dependency import BOTH, Link, Snapshot
from phase_consumer_revision import (
    Assignment, ConsumerEstimate, Evidence, FILL, Owner, Reserve, REVISE,
    Scope, Waiting, combine, identify,
)
from phase_request_arrival import Call, Result
from phase_request_completion_set import CompletionModel
from phase_request_dispatch_evidence import QueueEvent
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_source_alternatives import Interpretations
from phase_request_two_lines import ALL, GAP, SCALE
from phase_resource_cause import CapacityEvidence


class ConsumerRevisionTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope('s', 'task', 'try', 'book', 1, 'recipient', 'future', 1)
        self.call = Call('read', 'bound', 'GET', 1, CATALOG)
        self.rows = Reserve('z', 'beta', True), Reserve('a', 'alpha', False)
        self.owner = Owner('s', 'book', 1, 'recipient', 1, 21, 22, True, self.rows)
        self.assignment = Assignment(self.scope, self.call, 'beta', 20, 21)
        link = Link('recipient', 'task', 'book', 1, 'future')
        self.note = Snapshot(link, 20, True, 23, True, 24, True)
        self.wait = Waiting(self.scope, self.call, 'z', self.note)
        self.item = Evidence(self.owner, self.assignment, self.wait)

    def answer(self, *, at=30, **changes):
        return identify(self.scope, self.call, at, (self.item._replace(**changes),))

    def test_both_uses_require_the_matching_receipt_and_suspended_row(self):
        other = self.assignment._replace(receipt='alpha')
        wait = self.wait._replace(slot='a')
        self.assertEqual(self.answer(), REVISE)
        self.assertEqual(self.answer(assignment=other, waiting=wait), FILL)
        self.assertEqual(self.answer(assignment=other), BOTH)
        self.assertEqual(self.answer(waiting=wait), BOTH)
        self.assertEqual(self.answer(owner=self.owner._replace(rows=self.rows[::-1])), REVISE)

    def test_generation_changes_even_when_recipient_and_resource_are_unchanged(self):
        scope = self.scope._replace(generation=2)
        old, free = self.rows
        rows = (old._replace(receipt=free.receipt), free._replace(receipt=old.receipt))
        owner = self.owner._replace(generation=2, rows=rows)
        current = Evidence(owner, self.assignment._replace(scope=scope),
                           self.wait._replace(scope=scope, slot='a'))
        self.assertEqual(identify(scope, self.call, 30, (current,)), FILL)
        for field in Evidence._fields:
            stale = current._replace(**{field: getattr(self.item, field)})
            self.assertEqual(identify(scope, self.call, 30, (stale,)), BOTH)
        self.assertEqual(identify(scope, self.call, 30, (self.item,)), BOTH)
        self.assertEqual(self.answer(owner=owner._replace(generation=1)), BOTH)

    def test_coherent_false_occupancy_is_not_detectable_from_the_join(self):
        rows = tuple(r._replace(occupied=not r.occupied) for r in self.rows)
        self.assertEqual(self.answer(owner=self.owner._replace(rows=rows)), FILL)

    def test_missing_duplicate_or_contradictory_evidence(self):
        for batch in (None, (), [self.item], (tuple(self.item),), (self.item, self.item),
                      (self.item, self.item._replace(waiting=None))):
            self.assertEqual(identify(self.scope, self.call, 30, batch), BOTH)
        for field in Evidence._fields:
            self.assertEqual(self.answer(**{field: None}), BOTH)
        self.assertEqual(self.answer(owner=self.owner._replace(complete=False)), BOTH)

    def test_missing_slot_is_not_a_certified_vacancy(self):
        x, y = self.rows
        for rows in ((), (x,), (y,), (x, x), (x, y, x), [x, y], (x, tuple(y)),
                     (x, y._replace(slot=x.slot)), (x, y._replace(receipt=x.receipt)),
                     (x, y._replace(occupied=True)), (x._replace(occupied=False), y),
                     (x, y._replace(slot=' ')), (x, y._replace(receipt=''))):
            self.assertEqual(self.answer(owner=self.owner._replace(rows=rows)), BOTH)

    def test_every_identifier_must_match(self):
        for name in Scope._fields:
            with self.subTest(field=name):
                value = 2 if name in ('version', 'generation') else 'other'
                change = {name: value}
                foreign = self.scope._replace(**change)
                self.assertEqual(self.answer(assignment=self.assignment._replace(scope=foreign)), BOTH)
                self.assertEqual(self.answer(waiting=self.wait._replace(scope=foreign)), BOTH)
                if name in Owner._fields:
                    self.assertEqual(self.answer(owner=self.owner._replace(**change)), BOTH)
        for field in Link._fields:
            foreign = self.note.link._replace(**{field: 2 if field == 'version' else 'other'})
            self.assertEqual(self.answer(waiting=self.wait._replace(
                observed=self.note._replace(link=foreign))), BOTH)

    def test_calls_are_bound_to_this_read(self):
        for change in (dict(token='read2'), dict(before='new'), dict(service=2),
                       dict(method='POST'), dict(kind=OPEN), dict(service=True),
                       dict(kind=float(CATALOG)), dict(token=' ')):
            q = self.call._replace(**change)
            self.assertEqual(self.answer(assignment=self.assignment._replace(call=q)), BOTH)
            self.assertEqual(self.answer(waiting=self.wait._replace(call=q)), BOTH)
            if q.method != 'GET' or q.kind == OPEN or type(q.service) is not int:
                item = Evidence(self.owner, self.assignment._replace(call=q),
                                self.wait._replace(call=q))
                self.assertEqual(identify(self.scope, q, 30, (item,)), BOTH)

    def test_wait_must_be_live_complete_and_observed_after_issue(self):
        for change in (dict(mismatch=False), dict(waiting=False), dict(complete=False),
                       dict(compared=18, sampled=19), dict(compared=24), dict(received=22),
                       dict(received=30), dict(received=31), dict(waiting=1)):
            self.assertEqual(self.answer(waiting=self.wait._replace(
                observed=self.note._replace(**change))), BOTH)

    def test_arrival_deadline_and_age_are_separate(self):
        self.assertEqual(self.answer(at=25), REVISE)
        self.assertEqual(self.answer(at=24), BOTH)
        self.assertEqual(self.answer(at=20 + GAP), REVISE)
        self.assertEqual(self.answer(at=21 + GAP), BOTH)
        self.assertEqual(self.answer(at=20 + GAP, waiting=self.wait._replace(
            observed=self.note._replace(compared=19))), BOTH)
        self.assertEqual(self.answer(at=20 + GAP, assignment=self.assignment._replace(
            issued=19)), BOTH)
        for change in (dict(received=19), dict(received=30), dict(received=31)):
            self.assertEqual(self.answer(assignment=self.assignment._replace(**change)), BOTH)
        for change in (dict(sampled=19), dict(received=20), dict(received=30), dict(received=31)):
            self.assertEqual(self.answer(owner=self.owner._replace(**change)), BOTH)

    def test_equal_but_wrong_types_cannot_authenticate_a_join(self):
        for change in (dict(version=True), dict(generation=1.0), dict(complete=1),
                       dict(sampled=21.0), dict(received=22.0)):
            self.assertEqual(self.answer(owner=self.owner._replace(**change)), BOTH)
        for change in (dict(version=1.0), dict(generation=True), dict(session=''),
                       dict(attempt='x'*129), dict(task=' '), dict(resource=None)):
            self.assertEqual(identify(self.scope._replace(**change), self.call, 30,
                                      (self.item,)), BOTH)
        self.assertEqual(self.answer(at=30.0), BOTH)
        self.assertEqual(self.answer(assignment=self.assignment._replace(issued=20.0)), BOTH)
        x, y = self.rows
        self.assertEqual(self.answer(owner=self.owner._replace(rows=(x._replace(occupied=1), y))), BOTH)

    def test_all_mask_pairs_only_a_single_routine_answer_can_be_withdrawn(self):
        for a in range(1, ALL+1):
            for b in range(1, ALL+1):
                source = Interpretations(a, b, a | b)
                for use in (REVISE, FILL, BOTH):
                    plain = combine(source, use)
                    self.assertIs(plain.original, source)
                    self.assertEqual((plain.use, plain.phases), (use, a | b))
                    guarded = combine(source, use, require_revision=True)
                    self.assertIs(guarded.original, source)
                    expected = ALL if a == b == 1 and use != REVISE else a | b
                    self.assertEqual((guarded.use, guarded.phases), (use, expected))

    def test_filter_requires_explicit_opt_in_and_verified_use(self):
        source = Interpretations(1, 1, 1)
        for use in (None, True, 1.0, False, 0, 4):
            row = combine(source, use, require_revision=True)
            self.assertEqual((row.use, row.phases), (BOTH, ALL))
        self.assertEqual(combine(source, FILL, require_revision=1).phases, 1)

    def test_adapter_keeps_base_masks_and_does_not_reuse_evidence(self):
        tree = dict(phase=[[-1, 0, 0, 0, 0, SCALE, 0]], owner=[[-1, SCALE, 0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        model = CompletionModel(tree)
        base, joined = CapacityEvidence(model, {}), ConsumerEstimate(model, {})
        opening = Call('open', 'unbound', 'POST', 1, OPEN)
        self.assertEqual(base.estimate(10, opening), joined.observe(10, opening).original)
        for obj in (base, joined):
            obj.close(Result('open', 'bound', 200, False), True, access_source=True, closed=15)
        claim = QueueEvent(self.call, 'claimed', 'open', 25, 26)
        out = joined.observe(30, self.call, scope=self.scope, evidence=(self.item,), claims=(claim,))
        self.assertEqual(out.original, base.estimate(30, self.call, claims=(claim,)))
        self.assertEqual(out.use, REVISE)
        for obj in (base, joined):
            obj.close(Result('read', 'bound', 200, False), closed=32)
            self.assertFalse(obj.broken)
        next_call = self.call._replace(token='next')
        out = joined.observe(40, next_call, scope=self.scope)
        self.assertEqual(out.use, BOTH)
        self.assertEqual(out.original, base.estimate(40, next_call))
        broken = joined.observe(41, self.call, scope=self.scope, evidence=(self.item,))
        self.assertTrue(joined.broken)
        self.assertEqual((broken.use, broken.phases), (BOTH, ALL))
