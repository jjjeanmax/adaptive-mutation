"""Sealed synthetic /10 archives. A timely delivery can lose its factual support."""
import unittest

from . import external_gate as gate
from . import test_operation_gate as jobs, test_receipt_all as receipts


class CurrentAtReceiptTests(unittest.TestCase):
    def assert_revoked(self, report, phase, group):
        self.assertEqual(report['status'], 'not_evaluable')
        self.assertIn('operations:work_changed_before_receipt', report['missing'])
        self.assertEqual(report['operation_validation']['work_disagreements'], 1)
        self.assertEqual(report['operation_validation']['version_expired_by_delivery'], 0)
        self.assertEqual(report['known_phase_ticks'], 8)
        row = report['per_phase'][phase]
        n = 3 if phase == 'q0' else 1
        self.assertEqual(row['known_phase_ticks'], n)
        self.assertEqual(row['combined']['timely_correct_count_bounds'], [n, n])
        self.assertEqual(row['combined']['truth_exclusion_count_bounds'], [0, 0])
        self.assertEqual(row['combined']['receipts_known'], n)
        # Every task in these archives has a decision at 10. Only the
        # operation with the contrary observation loses credit.
        expected = [n - 1, n - 1]
        self.assertEqual(row['combined']['current_correct_count_bounds'], expected)
        if phase == 'q0':
            self.assertEqual(row['context']['current_correct_count_bounds'], expected)
            self.assertEqual(row['context']['timely_correct_count_bounds'], [n, n])
        group_row = report['per_group'][group]
        m = group_row['known_phase_ticks']
        self.assertEqual(group_row['combined']['current_correct_count_bounds'], [m - 1, m - 1])
        operations = report['operation_validation']
        self.assertEqual(operations['per_phase'][phase]['current_correct_count_bounds'], expected)
        risk = report['matched_risk']
        self.assertEqual(risk['per_phase'][phase]['current_correct_count_bounds'], expected)
        if phase != 'q0':
            unit = risk['per_incident'][group]['per_phase'][phase]
            self.assertEqual(unit['current_correct_count_bounds'], expected)
        changes = report['task_changes']['all']['combined']
        self.assertEqual(changes['current_correct'], 7)
        self.assertEqual(changes['timely_but_not_current'], 1)
        transitions = report['incident_transitions']['all']
        self.assertEqual(transitions['transitions'], 3)
        self.assertEqual(transitions['combined']['confirmed'], 3 if phase == 'q0' else 2)

    def test_used_endpoint_changed_before_delivery(self):
        for phase, group in (('q0', 'control'), ('q1', 'first'), ('q2', 'first'), ('q4', 'second')):
            with self.subTest(phase=phase):
                case = receipts.AllPhaseReceiptTests()
                self.addCleanup(case.doCleanups)
                report = case.report(phase)
                self.assert_revoked(report, phase, group)
                if phase == 'q0':
                    # The affected ordinary operation matches one lookup.
                    # Control eligibility must not depend on its outcome.
                    use = report['matched_risk']['matched_q0']['same_secondary_use']
                    self.assertEqual(use['guaranteed_disjoint_matches']['q3'], 1)
                    self.assertEqual(use['ordinary_by_phase']['q3']['current_correct_count_bounds'], [0, 0])
                    units = report['operation_validation']['ordinary_same_use']
                    self.assertEqual(units['q3']['current_correct_count_bounds'], [0, 0])
                    self.assertEqual(units['q5']['current_correct_count_bounds'], [2, 2])

    def test_exit_before_old_side_receipt(self):
        trial = jobs.test_primary_records.PrimaryRecordTests()
        self.addCleanup(trial.doCleanups)
        case = trial.cohort()
        case.sources = jobs.v.SOURCES

        def enroll():
            jobs._enroll(case, 'first', 'left', ('q3', 'q2'), in_transit=True)
            jobs._enroll(case, 'second', 'right', ('q1', 'q4', 'q5'))
            jobs._enroll(case, 'control', 'normal', ('q3', 'q5', 'q5'))
            case.attach_digests()

        case.matched_sample = enroll
        trial.cohort = lambda: case
        trial.prepare()
        case.score_cohort(profile=gate.OPERATION_PROFILE)
        trial.owner = trial.read('cohort_attestation.json')
        trial.index['plan_sha256'] = trial.owner['plan_sha256']
        report = trial.score()
        self.assert_revoked(report, 'q3', 'first')
        pair = report['incident_transitions']['per_change']['q3->q2']['combined']
        self.assertEqual((pair['previous_current'], pair['new_current'], pair['confirmed']), (0, 1, 0))

    def test_final_exit_boundary_and_previous_profile(self):
        # The last tick is 20. Arrival is 21. A report first seen at
        # delivery cannot retroactively invalidate the earlier prefix.
        case = jobs.OperationGateTests()
        self.addCleanup(case.doCleanups)
        before = case.trial(gate.OPERATION_PROFILE, last_exit=20).score()
        self.assert_revoked(before, 'q5', 'second')
        pair = before['incident_transitions']['per_change']['q4->q5']['combined']
        self.assertEqual((pair['previous_current'], pair['new_current'], pair['confirmed']), (1, 0, 0))
        self.assertEqual(pair['first_new_delays_ns'], [])
        for profile, stamp in ((gate.OPERATION_PROFILE, 21), (gate.INCIDENT_PROFILE, 20)):
            with self.subTest(profile=profile, stamp=stamp):
                report = case.trial(profile, last_exit=stamp).score()
                self.assertEqual(report['status'], 'observed_cohort_meets_criteria')
                self.assertEqual(report['per_phase']['q5']['combined']['current_correct_count_bounds'], [1, 1])
                self.assertEqual(report['incident_transitions']['all']['combined']['confirmed'], 3)
