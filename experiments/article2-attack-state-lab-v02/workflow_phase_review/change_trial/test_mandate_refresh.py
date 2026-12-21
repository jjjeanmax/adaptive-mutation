"""Use-time checks on independent owner copies of simulated scope observations."""
from copy import deepcopy
from types import SimpleNamespace
import unittest

from . import eve_serial as s
from ..lab03_bridge import diagnose_task
from ..task_mandate import CHECK, GRANT
from ..task_receiver import decision_digest
from ..task_refresh import TaskRefresh, required_references
from ..task_replay import TaskPhaseObserver
from ..task_stream import WORK_VERSION


class MandateRefreshTests(unittest.TestCase):
    key = ('actor', 'session', 'epoch', 'resource', 'clock', 'task')

    def enroll(self, *, phase='q0', omit=None, at_start=False, at_tick=False, skip_ref=None,
               ticket='ticket', resource='directory', queue_token='op', serial_only=False):
        self.identity = s.run.binding_fields(self.key)
        sources = dict(s.SERIAL, mandate=dict(kinds=[GRANT, CHECK], max_age_ns=21))
        self.cfg = dict(self.identity, origin_ns=0, period_ns=20, tick_count=3, sources=sources)
        clock = SimpleNamespace(domain='clock', now_ns=lambda: self.now)
        self.owner = TaskRefresh(self.cfg, clock)
        observer = TaskPhaseObserver(self.key, s.SERIAL if serial_only else sources, measured_work=True)
        events = s.assertions(self.key, 'op', 1, 10, phase, 'healthy')
        registration = events[-1]
        reply = dict(operation='op', version=1, nonce='queue', resource=s.resource(phase), parts=0)
        queue = s.census(self.key, dict(reply=reply, sent_ns=10))
        self.execution = s.current(self.key, dict(reply=dict(reply, nonce='service-ref'), sent_ns=11))
        self.proofs = []

        def mandate(ref, kind, when, **extra):
            body = dict(self.identity, source_id='mandate', kind=kind, asof_ns=when,
                        operation_version=1, ticket='ticket', resource_kind='directory', **extra)
            return dict(evidence_id=ref, source_id='mandate', body=body)

        def observe(event):
            if event['evidence_id'] != omit:
                self.owner.observe_scope(**event)
                self.proofs.append(dict(event, available_ns=self.now))

        grant = mandate('grant', GRANT, 5)
        check = mandate('lookup', CHECK, 13, operation_id='op')
        self.now = 10 if at_start else 6
        observe(grant)
        if not serial_only:
            s.feed(observer, grant, 6)
        self.now = 10
        refs = [e['evidence_id'] for e in [grant, check, *events, queue, self.execution]]
        if skip_ref:
            refs.remove(skip_ref)
        self.owner.advance(refs, operation_id='op')
        self.owner.bind_assignment(registration['body'], registration['evidence_id'])
        self.now = 12
        self.owner.observe_execution(**self.execution)
        for event in [*events, queue, self.execution]:
            s.feed(observer, event, 12)
        local_queue = deepcopy(queue)
        local_queue['body']['items'][0]['operation_id'] = queue_token
        observe(local_queue)
        self.now = 20 if at_tick else 14
        if not serial_only:
            s.feed(observer, check, 14)
        local_check = deepcopy(check)
        local_check['body'].update(ticket=ticket, resource_kind=resource)
        observe(local_check)
        self.row = dict(observer.decide(20), type='decision', issued_ns=21, observer_profile=WORK_VERSION)
        self.assertEqual(self.row['phases'], [phase])
        self.now = 22

    def receipt(self):
        return dict(self.identity, tick_ns=20, received_ns=22, receiver_clock_domain='clock',
                    observed_phase_sets=dict(context=self.row['context_only_phases'], combined=self.row['phases']),
                    decision_sha256=decision_digest(self.row))

    def blocked(self):
        result = self.owner.inspect()
        self.assertNotEqual(result['status'], 'current')
        self.assertNotIn('unbound_owner_phase', result)
        for field in ('stream_phase', 'owner_phase', 'required_phase', 'confirmed_phase'):
            self.assertIsNone(result[field], (field, result))
        self.assertFalse(result['automatic_defender_action_authorized'])

    def test_complete_reproduction_and_exclusive_lifetime(self):
        self.enroll()
        self.assertEqual(required_references(self.row), set(self.row['evidence_ids']))
        self.assertTrue({'grant', 'queue', 'lookup', 'service-ref'} <= required_references(self.row))
        self.owner.accept(self.row, self.receipt())
        self.proofs[0]['body']['ticket'] = 'edited'
        self.now = 25
        result = self.owner.inspect()
        self.assertNotIn('unbound_owner_phase', result)
        self.assertEqual((result['status'], result['owner_phase'], result['required_phase']),
                         ('current', 'q0', 'q0'))
        self.now = 26
        self.blocked()

    def test_all_three_observations_and_their_exact_references_are_required(self):
        for options in (dict(omit='grant'), dict(omit='lookup'), dict(omit='queue'), dict(skip_ref='grant'),
                        dict(ticket='other'), dict(resource='file'), dict(queue_token='parallel'),
                        dict(at_start=True), dict(at_tick=True), dict(serial_only=True)):
            with self.subTest(options=options):
                self.enroll(**options)
                self.owner.accept(self.row, self.receipt())
                self.blocked()

    def test_forged_decision_fields_are_not_local_observations(self):
        for change in (dict(valid_until_ns=27), dict(mandate_status='outside_mandate'),
                       dict(mandate_evidence_ids=['other', 'lookup']), dict(mandate_code='B'),
                       dict(snapshot_ns=11), dict(evidence_ids=['grant', 'queue', 'lookup'])):
            with self.subTest(change=change):
                self.enroll()
                self.row.update(change)
                self.owner.accept(self.row, self.receipt())
                self.blocked()

    def test_bridge_needs_registered_scope_and_exact_independent_bodies(self):
        self.enroll()

        def inspect(proofs, enrollment):
            return diagnose_task(self.row, enrollment=enrollment, receipt=self.receipt(), now_ns=self.now,
                                 execution=dict(self.execution, available_ns=12), scope_proofs=proofs)

        self.assertEqual(inspect(self.proofs, self.cfg)['diagnostic_states'], ['q0'])
        self.assertIn('missing_mandate_registration',
                      inspect(self.proofs, dict(self.cfg, sources=s.SERIAL))['blocking'])
        self.assertIn('unverified_mandate', inspect(None, self.cfg)['blocking'])
        self.proofs[1]['body']['task_id'] = 'neighbor'
        self.assertIn('unverified_mandate', inspect(self.proofs, self.cfg)['blocking'])

    def test_later_conflict_and_operation_retirement_revoke_the_original_answer(self):
        for case in ('change', 'finish', 'conflict'):
            self.enroll()
            self.owner.accept(self.row, self.receipt())
            self.assertEqual(self.owner.inspect()['status'], 'current')
            if case == 'change':
                self.owner.advance(['other-ref'], operation_id='next')
            elif case == 'finish':
                self.owner.finish()
            else:
                lookup = dict(self.proofs[-1])
                del lookup['available_ns']
                self.assertEqual(self.owner.observe_scope(**lookup)['available_ns'], 14)
                lookup['body']['ticket'] = 'conflict'
                with self.assertRaisesRegex(ValueError, 'conflicting scope'):
                    self.owner.observe_scope(**lookup)
            self.blocked()

    def test_no_mandate_is_required_to_report_a_nonroutine_phase(self):
        self.enroll(phase='q3', omit='grant')
        self.owner.accept(self.row, self.receipt())
        result = self.owner.inspect()
        self.assertNotIn('unbound_owner_phase', result)
        self.assertEqual((result['status'], result['owner_phase']), ('current', 'q3'))

    def test_unregistered_or_malformed_update_cannot_leave_live_routine_decision(self):
        for change in (dict(evidence_id='extra'), dict(source_id='execution'), dict(body={})):
            self.enroll()
            self.owner.accept(self.row, self.receipt())
            self.assertEqual(self.owner.inspect()['status'], 'current')
            queue = dict(self.proofs[1], **change)
            del queue['available_ns']
            with self.assertRaises(ValueError):
                self.owner.observe_scope(**queue)
            self.blocked()

    def test_next_version_needs_fresh_ticket(self):
        self.enroll()
        self.owner.accept(self.row, self.receipt())
        grant = self.proofs[0]
        with self.assertRaisesRegex(ValueError, 'conflicting scope'):
            self.owner.observe_scope('grant-2', 'mandate', dict(grant['body'], operation_version=2, asof_ns=22))
        self.blocked()
