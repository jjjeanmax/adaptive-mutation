"""Owner-aware consumer checks. Synthetic clocks, no experiment data."""
from copy import deepcopy
from types import SimpleNamespace
import unittest

from . import destination, refresh, run
from ..evaluate import binding_fields
from ..task_receiver import decision_digest
from ..task_refresh import TaskRefresh
from ..task_replay import TaskPhaseObserver


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.clock = SimpleNamespace(domain='local', now_ns=lambda: self.now)
        self.key = ('entity', 'sid', 'epoch', 'resource', 'local', 'first')
        self.cfg = dict(binding_fields(self.key), origin_ns=0, period_ns=10, tick_count=5, end_ns=56)
        self.owner = TaskRefresh(self.cfg, self.clock, legacy_references_only=True)

    def enroll(self, i, start, tick, *, lost=False, token='op'):
        identity = binding_fields(self.key)
        events = refresh.messages(identity, 'exercise', 'file_loss' if lost else 'healthy', i, start, token)
        self.now = start
        self.owner.advance([e['evidence_id'] for e in events], operation_id=token)
        observer = TaskPhaseObserver(self.key, refresh.SOURCES, measured_work=True)
        for e in events:
            observer.receive(e['evidence_id'], e['source_id'], e['body'], start)
        row = dict(observer.decide(tick), type='decision', issued_ns=tick+1, observer_profile=run.WORK_VERSION)
        ack = dict(identity, receiver_clock_domain=self.clock.domain, tick_ns=tick, received_ns=tick+2,
                   observed_phase_sets=dict(context=row['context_only_phases'], combined=row['phases']),
                   decision_sha256=decision_digest(row))
        self.now = tick+2
        return row, ack

    def test_explicit_partial_end_and_termination(self):
        self.owner.accept(*self.enroll(2, 1, 50))
        self.now = 55
        self.assertEqual(self.owner.inspect()['owner_phase'], 'q5')
        self.now = 56
        self.assertEqual(self.owner.inspect()['status'], 'expired')

    def test_binding_of_receipt_must_be_present_and_cover_all_fields(self):
        row, ack = self.enroll(1, 1, 10)
        altered = deepcopy(row)
        altered['valid_until_ns'] += 1
        for invalid, receipt in ((altered, ack), (row, dict(ack, task_id='second')),
                                 (row, {k: v for k, v in ack.items() if k != 'decision_sha256'})):
            with self.assertRaises(ValueError):
                self.owner.accept(invalid, receipt)
        self.assertEqual(self.owner.inspect()['status'], 'no_delivery')
        self.owner.accept(row, ack)
        with self.assertRaises(ValueError):
            self.owner.accept(row, ack)
        row['evidence_ids'].clear()
        self.assertEqual(self.owner.inspect()['owner_phase'], 'q3')

    def test_owner_invalidates_receipt_before_next_tick_even_if_phase_is_same(self):
        self.owner.accept(*self.enroll(1, 1, 10))
        self.now = 14
        self.owner.advance(['changed'])
        check = self.owner.inspect()
        self.assertEqual((check['stream_phase'], check['owner_phase']), ('q3', None))
        self.assertFalse(check['automatic_defender_action_authorized'])
        self.assertEqual(check['status'], 'operation_changed')
        self.owner.finish()
        self.assertEqual(self.owner.inspect()['status'], 'finished')
        with self.assertRaises(ValueError):
            self.owner.advance(['closed'])

    def test_lost_work_keeps_fresh_uncertainty(self):
        self.owner.accept(*self.enroll(1, 1, 10))
        self.owner.accept(*self.enroll(2, 14, 20, lost=True, token='new'))
        response = self.owner.inspect()
        self.assertEqual(response['status'], 'unsupported')
        self.assertIsNone(response['owner_phase'])
        self.assertEqual(response['latest_tick_ns'], 20)

    def test_foreign_evidence_with_correct_scope_cannot_transfer(self):
        row, ack = self.enroll(0, 1, 10)
        row['evidence_ids'].append('irrelevant')
        self.owner.accept(row, dict(ack, decision_sha256=decision_digest(row)))
        self.assertEqual(self.owner.inspect()['status'], 'operation_changed')

    def test_expiry_and_next_tick(self):
        row, ack = self.enroll(2, 1, 10)
        row['valid_until_ns'] = 15
        self.owner.accept(row, dict(ack, decision_sha256=decision_digest(row)))
        self.now = 14
        self.assertEqual(self.owner.inspect()['owner_phase'], 'q5')
        self.now = 15
        self.assertIsNone(self.owner.inspect()['stream_phase'])
        self.owner.accept(*self.enroll(0, 16, 20, token='next'))
        self.now = 30
        self.assertEqual(self.owner.inspect()['status'], 'expired')

    def test_schedule(self):
        pairs = list(refresh.schedule())
        self.assertEqual(len(pairs), 18)
        for i in (0, 6, 12):
            self.assertEqual(set(pairs[i:i+6]), {(cond, t) for cond in refresh.CONDITIONS for t in (10, 40)})

    def proof(self, **changes):
        return {**binding_fields(self.key), 'operation_id': 'op', 'kind': 'first', 'received_ns': 3,
                'sha256': 'c'*64, **changes}

    def admit(self, route='service', **changes):
        return self.owner.acknowledge(self.proof(**changes), route=route, expected_sha256='c'*64)

    def test_receipt_is_bound_to_leg_bytes_time_task_and_operation(self):
        self.owner.accept(*self.enroll(0, 1, 10))
        for change in (dict(operation_id='neighbor'), dict(task_id='wrong'), dict(sha256='d'*64),
                       dict(kind='final'), dict(received_ns=14), dict(received_ns=0)):
            with self.assertRaises(ValueError):
                self.admit(**change)
            self.assertIsNone(self.owner.inspect()['confirmed_phase'])
        self.admit()
        self.assertEqual(self.owner.inspect()['confirmed_phase'], 'q0')
        with self.assertRaises(ValueError):
            self.admit('exercise')
        self.assertIsNone(self.owner.inspect()['confirmed_phase'])

    def test_approval_expires_with_operation_and_no_imputation_on_disagreement(self):
        self.owner.accept(*self.enroll(2, 1, 10))
        self.admit('exercise')
        self.assertEqual(self.owner.inspect()['confirmed_phase'], 'q5')
        self.owner.accept(*self.enroll(1, 14, 20, token='op2'))
        self.assertIsNone(self.owner.inspect()['confirmation_order'])
        self.admit('service', operation_id='op2', received_ns=19)
        out = self.owner.inspect()
        self.assertEqual((out['required_phase'], out['confirmed_phase']), ('q3', None))
        self.assertEqual(out['confirmation_status'], 'route_conflict')
        self.owner.finish()
        self.assertIsNone(self.owner.inspect()['confirmation_order'])

    def test_only_disjoint_audited_unused_work_may_be_omitted(self):
        row, ack = self.enroll(0, 1, 10)
        row['work_evidence_ids'] = ['previous-work']
        row['evidence_ids'] = row['context_only_evidence_ids'] + row['work_evidence_ids']
        self.owner.accept(row, dict(ack, decision_sha256=decision_digest(row)))
        self.admit()
        out = self.owner.inspect()
        self.assertEqual((out['owner_phase'], out['required_phase'], out['confirmed_phase']), (None, 'q0', 'q0'))
        self.assertEqual(len(list(destination.schedule())), 30)

    def test_missing_work_cannot_be_substituted_by_recipient(self):
        self.owner.accept(*self.enroll(2, 1, 10, lost=True))
        self.admit('exercise')
        out = self.owner.inspect()
        self.assertEqual((out['required_phase'], out['confirmed_phase']), (None, None))
