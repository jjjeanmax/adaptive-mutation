"""Synthetic sealed /10 cohorts with a change between issue and receipt."""
from unittest import TestCase

from . import external_gate as gate, test_operation_gate as g, test_task_lineage as v
from .test_service_prefix import extra_call


class ReceiptConflictGateTests(TestCase):
    def report(self, *, available=20, partial=True, additional=True, phase='q4', extra='q1'):
        trial = g.test_primary_records.PrimaryRecordTests()
        self.addCleanup(trial.doCleanups)
        case = trial.cohort()
        case.sources = v.SOURCES

        def enroll():
            g._enroll(case, 'first', 'left', ('q1', 'q2', 'q5' if phase=='q3' else 'q3'))
            g._enroll(case, 'second', 'right', ('q5' if phase=='q4' else 'q4', phase))
            # The last decision and its receipt both fall in the last labelled interval.
            case.roster[-1]['end_ns'] = case.intervals[-1]['end_ns'] = 24
            for kind in case.assertions:
                case.assertions[kind][kind + '-second-2']['end_ns'] = 24
            case.receipts[-1]['received_ns'] = 22
            key = (*case.roster[-1]['binding'], 'second')
            stream = v.linked(v.flow.stream(phase, 2, context=v.flow.INCIDENT, key=key))
            if additional:
                extra_call(stream, extra)
            # A complete joint cut at 20 cannot alter the decision at 20.
            # Its two service calls contradict a singleton by receipt at 22.
            for event in stream:
                body = event['body']
                if body['asof_ns'] == 17:
                    g._record(case, None, event['evidence_id'] + '-refresh', event['source_id'],
                              dict(body, asof_ns=20), available=available)
            if partial:
                # This update makes no new assertion about either service call.
                body = dict(v.find(stream, 'map'), asof_ns=21, complete=False, items=[])
                g._record(case, None, 'partial-map', 'map', body, available=21)
            g._enroll(case, 'control', 'normal', ('q3', 'q5', 'q5'))
            case.attach_digests()

        case.matched_sample = enroll
        trial.cohort = lambda: case
        trial.prepare()
        put = case.put

        def seal(name, value):
            if name == 'delivery_policy.json':
                value = dict(value, deadline_ns=2)
            return put(name, value)

        case.put = seal
        case.score_cohort(profile=gate.OPERATION_PROFILE, delay=11)
        trial.owner = trial.read('cohort_attestation.json')
        trial.index['plan_sha256'] = trial.owner['plan_sha256']
        return trial.score()

    def test_file_claim_cannot_mask_a_second_kind_of_service_call(self):
        for phase in ('q3', 'q5'):
            for extra in ('q1', 'q2'):
                with self.subTest(phase=phase, other=extra):
                    options = dict(phase=phase, extra=extra)
                    baseline = self.report(partial=False, **options)
                    result = self.report(**options)
                    self.assertEqual(result['per_phase'], baseline['per_phase'])
                    self.assertEqual(result['missing'], ['operations:work_changed_before_receipt'])
                    self.assertEqual(result['status'], 'not_evaluable')
                    self.assertEqual(result['operation_validation']['work_disagreements'], 1)
                    self.assertEqual(self.report(available=22, **options)['status'],
                                     'observed_cohort_meets_criteria')

    def test_partial_map_cannot_erase_a_prior_complete_conflict(self):
        baseline = self.report(partial=False)
        self.assertEqual(baseline['missing'], ['operations:work_changed_before_receipt'])
        for at in (20, 21):
            with self.subTest(available_ns=at):
                result = self.report(available=at)
                self.assertEqual(result['per_phase'], baseline['per_phase'])
                self.assertEqual(result['status'], 'not_evaluable')
                self.assertEqual(result['missing'], baseline['missing'])
                audit = result['operation_validation']
                self.assertEqual(audit['work_disagreements'], 1)
                self.assertEqual(audit['service_receipt']['q4']['outcomes'], {'changed_support': 1})

    def test_partial_map_alone_and_refresh_at_receipt_do_not_prove_conflict(self):
        for options in (dict(additional=False), dict(available=22)):
            with self.subTest(**options):
                result = self.report(**options)
                self.assertEqual(result['status'], 'observed_cohort_meets_criteria')
                self.assertEqual(result['operation_validation']['work_disagreements'], 0)
