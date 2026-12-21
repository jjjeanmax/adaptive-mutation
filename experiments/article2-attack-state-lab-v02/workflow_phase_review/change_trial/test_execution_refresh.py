"""Use-time provenance of a service-confirmed serial task on a synthetic clock."""
from copy import deepcopy
from types import SimpleNamespace
import unittest

from . import eve_serial as s
from ..lab03_bridge import diagnose_task
from ..task_receiver import decision_digest
from ..task_refresh import TaskRefresh
from ..task_replay import TaskPhaseObserver
from ..task_stream import WORK_VERSION


class ExecutionRefreshTests(unittest.TestCase):
    key = ('actor', 'session', 'epoch', 'resource', 'clock', 'task')

    def enroll(self, phase='q0', *, serial=True):
        self.cfg = dict(s.run.binding_fields(self.key), origin_ns=0, period_ns=20, tick_count=3,
                        sources=deepcopy(s.SERIAL))
        self.cfg['sources']['execution']['max_age_ns'] = 16
        self.now = 10
        clock = SimpleNamespace(domain='clock', now_ns=lambda: self.now)
        self.owner = TaskRefresh(self.cfg, clock)
        events = s.assertions(self.key, 'op', 1, 10, phase, 'healthy')
        registration = events[-1]
        self.purpose = events[0]['evidence_id']
        reply = dict(operation='op', version=1, nonce='queue', resource=s.resource(phase), parts=0)
        events.append(s.census(self.key, dict(reply=reply, sent_ns=10)))
        self.event = s.current(self.key, dict(reply=dict(reply, nonce='service-ref'), sent_ns=11))
        events.append(self.event)
        self.owner.advance([e['evidence_id'] for e in events], operation_id='op')
        self.owner.bind_assignment(registration['body'], registration['evidence_id'])
        self.now = 12
        obs = TaskPhaseObserver(self.key, self.cfg['sources'] if serial else s.BASE, measured_work=True)
        for event in events if serial else events[:-1]:
            s.feed(obs, event, self.now)
        self.row = dict(obs.decide(20), type='decision', issued_ns=21, observer_profile=WORK_VERSION)
        self.assertEqual(self.row['phases'], [phase])

    def receipt(self):
        return dict(s.run.binding_fields(self.key), tick_ns=20, received_ns=22, receiver_clock_domain='clock',
                    observed_phase_sets=dict(context=self.row['context_only_phases'], combined=self.row['phases']),
                    decision_sha256=decision_digest(self.row))

    def deliver(self):
        self.now = 22
        self.owner.accept(self.row, self.receipt())

    def blocked(self):
        result = self.owner.inspect()
        self.assertNotEqual(result['status'], 'current')
        for field in ('stream_phase', 'owner_phase', 'required_phase', 'confirmed_phase'):
            self.assertIsNone(result[field], (field, result))
        self.assertFalse(result['automatic_defender_action_authorized'])

    def test_six_live_phases_expire_at_service_deadline(self):
        for phase in s.PHASES:
            self.enroll(phase)
            self.owner.observe_execution(**self.event)
            self.deliver()
            self.event['body']['operation_id'] = 'edited-after-receipt'
            self.now = 26
            result = self.owner.inspect()
            self.assertEqual(result['status'], 'current')
            self.assertEqual(result['owner_phase'], phase)
            self.assertFalse(result['automatic_defender_action_authorized'])
            self.now = 27
            self.blocked()

    def test_purpose_id_in_place_of_execution_even_with_matching_digest(self):
        self.enroll(serial=False)
        self.row['execution_evidence_id'] = self.purpose
        self.owner.observe_execution(**self.event)
        self.deliver()
        self.blocked()
        self.assertIn('absent_execution_evidence', self.owner.inspect()['blocking'])

    def test_missing_late_or_expiry_extended_on_wire(self):
        for case in ('missing', 'at_tick', 'expiry'):
            self.enroll()
            if case == 'at_tick':
                self.now = 20
            if case != 'missing':
                self.owner.observe_execution(**self.event)
            if case == 'expiry':
                self.row['valid_until_ns'] += 1
            self.deliver()
            self.blocked()
            self.assertIn('unverified_execution', self.owner.inspect()['blocking'])
            if case == 'missing':
                self.owner.observe_execution(**self.event)
                self.blocked()

    def test_foreign_source_scope_version_time_and_reference(self):
        for change in (dict(source_id='assignment'), dict(evidence_id='other'),
                       *(dict(body=fields) for fields in (dict(operation_id='other'), dict(operation_version=2),
                         dict(task_id='neighbor'), dict(asof_ns=9), dict(asof_ns=13),
                         dict(kind='benign_exclusive_task'), dict(phase='q0')))):
            self.enroll()
            event = dict(self.event, **change)
            event['body'] = dict(self.event['body'], **change.get('body', {}))
            with self.assertRaises(ValueError):
                self.owner.observe_execution(**event)
            self.deliver()
            self.blocked()

    def test_replacement_retirement_and_conflict_revoke_live_decision(self):
        for case in ('advance', 'finish', 'conflict'):
            self.enroll()
            self.owner.observe_execution(**self.event)
            self.deliver()
            self.assertEqual(self.owner.inspect()['status'], 'current')
            if case == 'advance':
                self.owner.advance(['other-ref'], operation_id='new')
            elif case == 'finish':
                self.owner.finish()
            else:
                # Retransmission must not change its age. A different body revokes the receipt.
                self.assertEqual(self.owner.observe_execution(**self.event)['available_ns'], 12)
                self.event['body']['asof_ns'] += 1
                with self.assertRaisesRegex(ValueError, 'conflicting'):
                    self.owner.observe_execution(**self.event)
            self.blocked()

    def test_bridge_requires_separate_proof_and_receipt(self):
        self.enroll()
        def inspect(proof, ack):
            return diagnose_task(self.row, enrollment=self.cfg, now_ns=22, receipt=ack,
                                 execution=proof)['diagnostic_states']
        proof = dict(self.event, available_ns=12)
        self.assertEqual(inspect(proof, self.receipt()), ['q0'])
        self.assertIsNone(inspect(None, self.receipt()))
        self.assertIsNone(inspect(dict(proof, evidence_id='other'), self.receipt()))
        self.assertIsNone(inspect(dict(proof, available_ns=20), self.receipt()))
        ack = self.receipt()
        del ack['decision_sha256']
        self.assertIsNone(inspect(proof, ack))
