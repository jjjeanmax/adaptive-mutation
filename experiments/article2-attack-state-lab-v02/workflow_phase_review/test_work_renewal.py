"""Strict work-dependent phase renewal at the observer and the operation owner."""
from copy import deepcopy
from unittest import TestCase

from .change_trial import eve_serial as serial, test_mandate_refresh as fixtures
from .lab03_bridge import diagnose_task
from .relation import PHASES


class WorkRenewalTests(TestCase):
    def enroll(self, phase, **options):
        case = fixtures.MandateRefreshTests()
        case.enroll(phase=phase, reviews=True, renew=True, **options)
        return case

    def update(self, case, phase, stamp=23):
        reply = dict(operation='op', version=1, nonce='queue-2', resource=serial.resource(phase), parts=1)
        return serial.census(case.key, dict(reply=reply, sent_ns=stamp))

    def test_silence_cannot_renew_work_phase(self):
        for phase in ('q3', 'q5'):
            case = self.enroll(phase)
            case.owner.accept(case.row, case.receipt())
            self.assertEqual(case.owner.inspect()['owner_phase'], phase)
            case.deliver_second()
            self.assertEqual(case.row['snapshot_ns'], 10)
            self.assertEqual(case.row['reason'], 'stale_work_tick')
            self.assertEqual(case.row['phases'], list(PHASES[1:]))
            self.assertEqual(case.row['phases'], case.row['context_only_phases'])
            self.assertFalse(case.row['work_evidence_used'])
            self.assertIsNone(case.row['valid_until_ns'])
            case.blocked()

    def test_previous_grid_tick_is_inclusive_and_no_routine_grant_is_needed(self):
        for phase in ('q3', 'q5'):
            case = self.enroll(phase, omit='grant')
            case.owner.accept(case.row, case.receipt())
            self.assertEqual(case.owner.inspect()['owner_phase'], phase)
            event = self.update(case, phase, stamp=20)
            case.now = 24
            case.owner.observe_scope(**event)
            case.blocked()
            serial.feed(case.observer, event, 24)
            case.deliver_second()
            self.assertEqual(case.row['phases'], [phase])
            self.assertEqual(case.owner.inspect()['owner_phase'], phase)

    def test_missed_first_delivery_cannot_extend_the_proof(self):
        for phase in ('q3', 'q5'):
            case = self.enroll(phase)
            case.row.update(tick_ns=40, issued_ns=41)
            case.now = 42
            case.owner.accept(case.row, case.receipt())
            case.blocked()
            self.assertIn('unverified_work_renewal', case.owner.inspect()['blocking'])

    def test_owner_retires_old_phase_immediately_on_empty_or_failed_local_update(self):
        for phase in ('q3', 'q5'):
            for failed in (False, True):
                case = self.enroll(phase)
                case.owner.accept(case.row, case.receipt())
                self.assertEqual(case.owner.inspect()['owner_phase'], phase)
                event = self.update(case, phase)
                case.now = 24
                if failed:
                    with self.assertRaises(ValueError):
                        case.owner.observe_scope(**dict(event, body={}))
                else:
                    event['body']['items'] = []
                    case.owner.observe_scope(**event)
                case.blocked()
                self.assertEqual(case.owner.inspect()['status'], 'unverified_work_renewal')

    def test_owner_needs_a_matching_snapshot_strictly_before_the_tick(self):
        for phase in ('q3', 'q5'):
            for arrival in (None, 40):
                case = self.enroll(phase)
                event = self.update(case, phase)
                serial.feed(case.observer, event, 24)
                if arrival:
                    case.now = arrival
                    case.owner.observe_scope(**event)
                case.deliver_second()
                self.assertEqual(case.row['phases'], [phase])
                case.blocked()
                self.assertIn('unverified_work_renewal', case.owner.inspect()['blocking'])

    def test_diagnostic_reproduces_the_scoped_queue_observation(self):
        case = self.enroll('q3')
        original = case.proofs[1]

        def diagnose(proofs):
            return diagnose_task(case.row, enrollment=case.cfg, receipt=case.receipt(), now_ns=case.now,
                                 execution=dict(case.execution, available_ns=12), scope_proofs=proofs)

        self.assertEqual(diagnose([original])['diagnostic_states'], ['q3'])
        for proofs in (None, [original, original], [case.proofs[0]], [dict(original, evidence_id='other')],
                       [dict(original, available_ns=20)], [dict(original, source_id='owner')]):
            self.assertIn('unverified_work_renewal', diagnose(proofs)['blocking'])
        for body, item in ((dict(task_id='other'), {}), (dict(complete=False), {}), (dict(asof_ns=11), {}),
                           ({}, dict(operation_id='neighbor')), ({}, dict(resource_kind='file')),
                           ({}, dict(admitted_units=4)), ({}, dict(admitted_units=None))):
            proof = deepcopy(original)
            proof['body'].update(body)
            proof['body']['items'][0].update(item)
            self.assertIn('unverified_work_renewal', diagnose([proof])['blocking'])
        case.cfg['sources']['service'] = dict(case.cfg['sources']['service'], max_age_ns=15)
        self.assertIn('unverified_work_renewal', diagnose([original])['blocking'])

    def test_unrelated_phases_and_non_strict_contract_keep_their_lifetime(self):
        for phase in ('q1', 'q2', 'q3', 'q4', 'q5'):
            case = fixtures.MandateRefreshTests()
            case.enroll(phase=phase, reviews=True, renew=phase not in ('q3', 'q5'), omit='queue')
            case.owner.accept(case.row, case.receipt())
            case.deliver_second()
            self.assertEqual(case.row['phases'], [phase])
            self.assertEqual(case.owner.inspect()['owner_phase'], phase)
