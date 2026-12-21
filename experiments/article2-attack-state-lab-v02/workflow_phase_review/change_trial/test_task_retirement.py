"""Use-time continuity under observer replacement, with a synthetic owner clock."""
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

from . import eve_serial as s, test_mandate_refresh as fixtures
from ..task_replay import COMPLETION
from ..task_stream import WORK_VERSION


class RetirementTests(TestCase):
    def setUp(self):
        trial = self.t = fixtures.MandateRefreshTests()
        with patch.dict(s.SERIAL, done=dict(kinds=[COMPLETION], max_age_ns=100)):
            trial.enroll(reviews=True, renew=True)
        trial.owner.accept(trial.row, trial.receipt())
        self.assertEqual(trial.owner.inspect()['owner_phase'], 'q0')
        # Both observers started from the same pre-enrolled source registry.
        original = deepcopy(trial.observer)
        original.receive('completed', 'done', dict(trial.identity, kind=COMPLETION,
                                                  source_id='done', asof_ns=23), 24)
        trial.row = dict(original.decide(40), type='decision', issued_ns=41, observer_profile=WORK_VERSION)
        self.assertEqual(trial.row['task_applicability'], 'closed')

    def deliver_replacement(self):
        t = self.t
        t.update_queue(3, 43)
        t.now = 46
        review = t.review(stamp=45)
        t.owner.observe_scope(**review)
        s.feed(t.observer, review, t.now)
        t.row = dict(t.observer.decide(60), type='decision', issued_ns=61, observer_profile=WORK_VERSION)
        self.assertEqual(t.row['phases'], ['q0'])
        t.now = 62
        t.owner.accept(t.row, t.receipt())

    def test_terminal_delivery_survives_fresh_worker_review_and_observer_replacement(self):
        t = self.t
        t.now = 42
        t.owner.accept(t.row, t.receipt())
        t.blocked()
        self.deliver_replacement()
        t.blocked()
        view = t.owner.inspect()
        self.assertEqual((view['status'], view['terminal_tick_ns'], view['latest_tick_ns']),
                         ('retired', 40, 60))
        with self.assertRaisesRegex(ValueError, 'reopened'):
            t.owner.advance(['new-ref'], operation_id='new-op')
        # The owner may still register its own independent end time.
        t.now = 65
        self.assertEqual(t.owner.finish()[0], 65)
        t.blocked()

    def test_neither_an_unmatched_nor_a_future_delivery_can_retire_a_task(self):
        t = self.t
        t.now = 25
        with self.assertRaisesRegex(ValueError, 'future decision'):
            t.owner.accept(t.row, t.receipt())
        self.assertEqual(t.owner.inspect()['owner_phase'], 'q0')
        t.now = 42
        for change in (dict(task_id='neighbor'), dict(decision_sha256='0'*64)):
            with self.assertRaises(ValueError):
                t.owner.accept(t.row, dict(t.receipt(), **change))
        self.deliver_replacement()
        self.assertEqual(t.owner.inspect()['status'], 'current')

    def test_failed_execution_renewal_immediately_disables_old_and_later_answers(self):
        t = self.t
        t.now = 25
        malformed = dict(t.execution['body'], operation_id=None, asof_ns=24)
        with self.assertRaisesRegex(ValueError, 'bad current execution'):
            t.owner.observe_execution('queue-2', 'execution', malformed)
        t.blocked()
        with self.assertRaisesRegex(ValueError, 'execution channel unavailable'):
            t.owner.observe_execution(**t.execution)
        self.deliver_replacement()
        t.blocked()
        self.assertEqual(t.owner.inspect()['status'], 'unverified_execution')

    def test_unregistered_execution_reference_breaks_continuity_for_this_operation(self):
        t = self.t
        t.now = 25
        with self.assertRaisesRegex(ValueError, 'unregistered'):
            t.owner.observe_execution('unknown', 'execution', dict(t.execution['body'], asof_ns=24))
        t.blocked()
        # A channel error is not proof of task completion.
        t.owner.advance(['next'], operation_id='other')
        t.blocked()
