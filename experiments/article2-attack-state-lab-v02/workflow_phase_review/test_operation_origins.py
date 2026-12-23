"""Synthetic seals test provenance rules, not accuracy on corporate incidents."""
from copy import deepcopy
import json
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

    def test_primary_observation_swap_is_not_hidden_by_unchanged_channel(self):
        trial = self.archive()
        baseline = trial.score()
        self.assertEqual(baseline['status'], 'observed_cohort_meets_criteria')
        # Reseal the index after rotating just the underlying files. All
        # claimed task bindings, observed inputs, decisions and labels stay put.
        for source in ('sink','client','service','history','map','returned','queue','exec','owner'):
            with self.subTest(source=source):
                index = deepcopy(trial.index)
                rows = index['records']
                if source == 'owner':
                    left, right = (next(m for m in rows.values()
                                         if m['source_id']=='owner' and m['task_id']==task)
                                   for task in ('first','second'))
                else:
                    left, right = (rows[f'raw-{task}-{source}-1'] for task in ('first','second'))
                for field in ('file','sha256'):
                    left[field], right[field] = right[field], left[field]
                result = trial.score(index=index)
                trial.case.assert_ineligible(result,'foreign_observation_event')
                self.assertEqual(baseline['per_phase'],result['per_phase'])
                self.assertEqual(baseline['primary_records']['attribution'],
                                 result['primary_records']['attribution'])

    def test_primary_observation_title_or_wrapper_cannot_replace_binding(self):
        trial = self.archive()
        rows = trial.index['records']
        record = rows['raw-first-sink-1']
        original = record['file']
        for target in ('first-sink-1','second-sink-1','first-sink-2'):
            with self.subTest(target=target):
                name = original if target=='first-sink-1' else rows['raw-'+target]['file']
                doc = dict(trial.read(name), source_id='native-use-journal')
                record.update(file='wrapper',sha256=trial.case.put('wrapper',dict(events=[doc])))
                result = trial.score()
                if target=='first-sink-1':
                    self.assertEqual(result['status'],'observed_cohort_meets_criteria')
                else:
                    trial.case.assert_ineligible(result,'foreign_observation_event')

    def test_multi_task_journal_uses_explicit_record_ids_not_line_positions(self):
        trial = self.archive()
        rows = trial.index['records']
        packets = [dict(profile='Lab02-normalized-observation-record/1',record_id=rid,
                        source_id='queue',observation=trial.read(rows[rid]['file']))
                   for rid in ('raw-first-queue-1','raw-second-queue-1')]
        def verify(entries):
            pin = trial.case.put('shared.jsonl',b'\n'.join(json.dumps(x).encode() for x in entries))
            for record in packets:
                rows[record['record_id']].update(file='shared.jsonl',sha256=pin)
            return trial.score()

        self.assertEqual(verify(reversed(packets))['status'],'observed_cohort_meets_criteria')
        left, right = packets
        swapped = [dict(left,observation=right['observation']),dict(right,observation=left['observation'])]
        for suffix in ([],[left['observation'],right['observation']],packets):
            with self.subTest(extra=len(suffix),addressed=suffix is packets):
                trial.case.assert_ineligible(verify(swapped+suffix),'foreign_observation_event')
        # A malformed address must not suppress a reserved producer check
        # when parsing the rest of the same JSON Lines entry.
        bad = dict(left,record_id=[],observation=dict(left['observation'],source_id='receiver'))
        result = verify([bad,right])
        trial.case.assert_ineligible(result,'foreign_observation_event')
        self.assertIn('shared_primary_origin',result['primary_records']['conflicts'])

    def test_previous_profile_does_not_acquire_operation_link_rules(self):
        fixture = test_incident_gate.IncidentGateTests()
        self.addCleanup(fixture.doCleanups)
        trial = fixture.archive(test_task_lineage.linked,profile=gate.INCIDENT_PROFILE)
        left, right = (trial.index['records'][f'raw-{task}-queue-1'] for task in ('first','second'))
        for field in ('file','sha256'):
            left[field], right[field] = right[field], left[field]
        self.assertEqual(trial.score()['status'],'observed_cohort_meets_criteria')
