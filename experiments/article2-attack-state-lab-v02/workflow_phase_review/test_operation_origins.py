"""Synthetic seals test provenance rules, not accuracy on corporate incidents."""
import unittest

from . import external_gate as gate, primary_records, test_incident_gate, test_task_lineage


class OperationOriginTests(unittest.TestCase):
    def test_all_joint_profiles_require_attribution(self):
        self.assertTrue(set(gate.JOINT_PROFILES) <= primary_records.ATTRIBUTION_PROFILES)

    def archive(self):
        fixture = test_incident_gate.IncidentGateTests()
        self.addCleanup(fixture.doCleanups)
        return fixture.archive(test_task_lineage.linked, profile=gate.OPERATION_PROFILE)

    def test_unrelated_primary_bytes_cannot_confirm_incident_anchor(self):
        trial = self.archive()
        baseline = trial.score()
        self.assertEqual(baseline['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(baseline['primary_records']['attribution'],
                         dict(required_events=35, confirmed_events=35, channels=5))

        # Replace just the primary document, leaving observations and predictions intact.
        anchor = trial.index['records']['raw-first-1-anchors']
        anchor.update(file='unrelated', sha256=trial.case.put('unrelated', dict(unrelated=True)))
        report = trial.score()
        trial.case.assert_ineligible(report, 'missing_attribution_event')
        self.assertEqual(report['primary_records']['attribution'],
                         dict(required_events=35, confirmed_events=34, channels=5))

    def test_order_and_incident_anchor_need_distinct_origins(self):
        trial = self.archive()
        trial.index['records']['raw-first-1-anchors']['source_id'] = ' ORDERS '
        trial.case.assert_ineligible(trial.score(), 'shared_primary_origin')
