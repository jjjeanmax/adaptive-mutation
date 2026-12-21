"""Synthetic edge cases for operation identity, availability, and use under the owner lock."""
from copy import deepcopy
from types import SimpleNamespace
import unittest

from . import assignment, run
from ..evaluate import binding_fields
from ..relation import PHASE_REQUIREMENTS, PHASES
from ..task_assignment import OPERATION, make_registration
from ..task_receiver import decision_digest
from ..task_refresh import TaskRefresh
from ..task_replay import TaskPhaseObserver


class AssignmentTests(unittest.TestCase):
    def setUp(self):
        self.key = ('executor', 'session', 'epoch', 'resource', 'local', 'task')
        self.identity = binding_fields(self.key)
        self.cfg = dict(self.identity, sources=assignment.SOURCES, origin_ns=0, period_ns=10, tick_count=6)
        self.clock = SimpleNamespace(domain='local', now_ns=lambda: self.now)
        self.now = 1

    def observer(self, sources=None):
        return TaskPhaseObserver(self.key, sources or assignment.SOURCES, measured_work=True)

    def batch(self, condition='healthy', role='exercise', index=1, start=1, token='op'):
        return assignment.messages(self.identity, role, condition, index, start, token,
                                   peer_tokens=['other-a', 'other-b', 'other-c'])

    def feed(self, observer, events, arrival=2):
        for event in events:
            observer.receive(event['evidence_id'], event['source_id'], event['body'], arrival)

    def test_six_reachable_in_registered_replay(self):
        for phase in PHASES:
            batch = self.batch(role='routine' if phase == 'q0' else 'exercise', index=2 if phase == 'q5' else 1)
            if phase in ('q1', 'q2', 'q4'):
                batch[1]['body']['kind'] = PHASE_REQUIREMENTS[phase][0]
                del batch[1]['body']['operation_id']
                batch[-1] = make_registration(self.identity, 'op', 2, 1, batch[:-1])
            obs = self.observer()
            self.feed(obs, batch)
            row = obs.decide(10)
            self.assertEqual(row['phases'], [phase])
            self.assertEqual(row['operation_binding']['status'], 'verified')
            self.assertIn(batch[-1]['evidence_id'], row['evidence_ids'])
            self.assertNotIn(batch[-1]['evidence_id'], row['unbound']['evidence_ids'])

    def test_same_reference_changed_body_and_owner_are_not_interchangeable(self):
        batch = self.batch()
        batch[0]['body']['kind'] = 'benign_exclusive_task'
        obs = self.observer()
        self.feed(obs, batch)
        row = obs.decide(10)
        self.assertEqual(row['unbound']['phases'], ['q0'])
        self.assertEqual(row['reason'], 'context_mismatch')
        self.assertEqual(row['phases'], list(PHASES))
        self.assertIsNone(row['valid_until_ns'])

    def test_swaps_and_common_fault(self):
        for role in run.ASSIGNMENTS:
            for condition in assignment.CONDITIONS:
                obs = self.observer()
                self.feed(obs, self.batch(condition, role))
                row = obs.decide(10)
                if condition in ('missing', 'swapped', 'foreign'):
                    self.assertEqual(row['phases'], list(PHASES))
                    self.assertEqual(len(row['unbound']['phases']), 1)
                else:
                    # Matching records can both be wrong.
                    routine = (role == 'routine') != (condition == 'common')
                    self.assertEqual(row['phases'], ['q0' if routine else 'q3'])

    def test_receipt_at_tick_excluded_and_expiry_is_exclusive(self):
        sources = deepcopy(assignment.SOURCES)
        sources['owner']['max_age_ns'] = 29
        batch = self.batch()
        obs = self.observer(sources)
        self.feed(obs, batch[:-1])
        self.feed(obs, batch[-1:], 10)
        self.assertEqual(obs.decide(10)['reason'], 'missing_registration')
        self.assertEqual(obs.decide(20)['valid_until_ns'], 30)
        self.assertEqual(obs.decide(30)['reason'], 'expired_registration')

    def test_late_older_version_conflict_and_reuse(self):
        obs = self.observer()
        self.feed(obs, self.batch(start=4), 5)
        self.feed(obs, self.batch(index=0, start=1, token='old')[-1:], 6)
        self.assertEqual(obs.decide(10)['phases'], ['q3'])
        self.feed(obs, self.batch(start=4, token='other')[-1:], 11)
        self.assertEqual(obs.decide(20)['reason'], 'conflicting_registration')
        for token, stamp in [('op', 3), ('other', 1)]:
            obs = self.observer()
            self.feed(obs, self.batch())
            duplicate = self.batch(index=2, start=stamp, token=token)[-1]
            duplicate['evidence_id'] = 'new-version'
            self.feed(obs, [duplicate], 5)
            self.assertEqual(obs.decide(10)['reason'], 'conflicting_registration')

    def test_rejects_embedded_labels_or_nonisolated_registration(self):
        sources = deepcopy(assignment.SOURCES)
        sources['assignment']['kinds'].append(OPERATION)
        with self.assertRaises(ValueError):
            self.observer(sources)
        for changes in (dict(phase='q3'), dict(destination='service'), dict(operation_version=True),
                        dict(task_id='wrong'), dict(context_sha256='bad')):
            batch = self.batch()
            batch[-1]['body'].update(changes)
            with self.assertRaises(ValueError):
                self.feed(self.observer(), batch)

    def deliver(self, owner, batch):
        obs = self.observer()
        self.feed(obs, batch)
        row = dict(obs.decide(10), type='decision', issued_ns=11, observer_profile=run.WORK_VERSION)
        self.now = 12
        receipt = dict(self.identity, tick_ns=10, received_ns=12, receiver_clock_domain='local',
                       observed_phase_sets=dict(context=row['context_only_phases'], combined=row['phases']),
                       decision_sha256=decision_digest(row))
        owner.accept(row, receipt)

    def test_owner_requires_same_token_version_and_original_content(self):
        for fault in ('none', 'missing', 'substitution', 'version', 'content', 'late'):
            self.now = 1
            owner = TaskRefresh(self.cfg, self.clock)
            batch = self.batch(index=1)
            batch[-1] = make_registration(self.identity, 'op', 1, 1, batch[:-1])
            original = deepcopy(batch[-1])
            if fault == 'substitution':
                original['body']['operation_id'] = 'other'
            if fault == 'content':
                original['body']['context_sha256'] = '0'*64
            if fault == 'version':
                batch[-1] = make_registration(self.identity, 'op', 2, 1, batch[:-1])
            token = original['body']['operation_id']
            owner.advance([e['evidence_id'] for e in batch], operation_id=token)
            if fault == 'late':
                self.now = 10
            if fault != 'missing':
                owner.bind_assignment(original['body'], original['evidence_id'])
            self.deliver(owner, batch)
            proof = dict(self.identity, kind='first', operation_id=token, received_ns=11, sha256='b'*64)
            owner.acknowledge(proof, route='exercise', expected_sha256='b'*64)
            view = owner.inspect()
            self.assertEqual(view['unbound_owner_phase'], 'q3')
            for field in ('owner_phase', 'required_phase', 'confirmed_phase'):
                self.assertEqual(view[field], 'q3' if fault == 'none' else None, (field, fault))
            owner.advance(['other-ref'], operation_id='new')
            self.assertIsNone(owner.inspect()['owner_phase'])

    def test_no_downgrade(self):
        with self.assertRaises(ValueError):
            TaskRefresh(self.cfg, self.clock, legacy_references_only=True)
        owner = TaskRefresh(dict(self.cfg, sources=run.SOURCES), self.clock)
        batch = self.batch()[:-1]
        owner.advance([event['evidence_id'] for event in batch], operation_id='other')
        obs = self.observer(run.SOURCES)
        self.feed(obs, batch)
        row = dict(obs.decide(10), type='decision', issued_ns=11, observer_profile=run.WORK_VERSION)
        self.now = 12
        receipt = dict(self.identity, tick_ns=10, received_ns=12, receiver_clock_domain='local',
                       observed_phase_sets=dict(context=row['context_only_phases'], combined=row['phases']),
                       decision_sha256=decision_digest(row))
        owner.accept(row, receipt)
        self.assertEqual(owner.inspect()['status'], 'unverified_assignment')
