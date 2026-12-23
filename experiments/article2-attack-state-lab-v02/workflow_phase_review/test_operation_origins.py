"""Synthetic seals test provenance rules, not accuracy on corporate incidents."""
from copy import deepcopy
import unittest

from . import external_gate as gate, primary_records, test_incident_gate, test_task_lineage


class OperationOriginTests(unittest.TestCase):
    def test_executing_before_registration_cannot_pass_even_in_a_sealed_sample(self):
        def premature(series):
            batch = test_task_lineage.linked(series)
            earlier = deepcopy(next(x for x in batch if x['source_id']=='queue'))
            if not earlier['body']['items'] or batch[0]['body']['operation_version']!=1:
                return batch
            earlier['evidence_id'] += '-early'
            earlier['body']['asof_ns'] = 0
            return [earlier,*batch]
        helper = test_incident_gate.IncidentGateTests()
        self.addCleanup(helper.doCleanups)
        trial = helper.archive(premature,profile=gate.OPERATION_PROFILE)
        self.assertEqual(trial.score()['status'],'criteria_not_met')
        row, = [r for r in trial.case.rows if r['reason']=='queue_before_registration']
        self.assertEqual(row['phases'],list(test_task_lineage.PHASES))
        self.assertIsNone(row['valid_until_ns'])
        self.assertEqual((row['task_id'],row['tick_ns']),('control',10))

    def test_positive_same_token_only_and_strict_time_order(self):
        for phase in ('q0','q3','q5'):
            batch = test_task_lineage.sample(phase)
            start = batch[0]['body']['asof_ns']
            for full in (False,True):
                for variant in ('before','boundary','different','empty'):
                    early = deepcopy(next(e for e in batch if e['source_id']=='queue'))
                    early['evidence_id'] += '-early'
                    body = early['body']
                    body.update(asof_ns=start if variant=='boundary' else start-1,complete=full)
                    body['items'][0]['remaining_units'] = 3
                    if variant=='different':
                        body['items'][0]['operation_id'] = 'another'
                    if variant=='empty':
                        body['items'] = []
                    for facts in ([early,*batch],[*batch,early]):
                        row = test_task_lineage.decide(facts)
                        if variant=='before':
                            self.assertIn(early['evidence_id'],row['evidence_ids'])
                            self.assertEqual(row['reason'],'queue_before_registration')
                            self.assertEqual(row['phases'],list(test_task_lineage.PHASES))
                        else:
                            self.assertEqual(row['phases'],[phase])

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

    def test_distinct_telemetry_roles_do_not_share_primary_producers(self):
        trial = self.archive()
        rows = trial.index['records']
        for source in ('owner','runtime','client','service','map','history','queue','returned','receiver'):
            with self.subTest(source=source):
                rows['raw-first-sink-1']['source_id'] = ' '+source.upper()+' '
                trial.case.assert_ineligible(trial.score(),'shared_primary_origin')

    def test_same_producer_in_raw_event_under_a_different_index_name(self):
        trial = self.archive()
        row = trial.index['records']['raw-first-sink-1']
        doc = trial.read(row['file'])
        doc['source_id'] = 'returned'
        row.update(source_id='other',file='rewrapped',sha256=trial.case.put('rewrapped',dict(event=doc)))
        trial.case.assert_ineligible(trial.score(),'shared_primary_origin')
