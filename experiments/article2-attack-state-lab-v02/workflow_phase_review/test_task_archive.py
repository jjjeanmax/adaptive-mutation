"""Synthetic archive fixtures for identity, temporal ordering and provenance checks."""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from .delivery_endpoint import score as score_delivery
from .evaluate import TASK_PROFILE, score_archive
from .task_replay import replay


class TaskArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binding = ['entity', 'sid', 'epoch', 'resource', 'clock']
        self.roster, self.rows, self.receipts = [], [], []
        self.intervals, self.index, self.online = [], {}, {}
        self.assertions = {'context_review': {}, 'phase_review': {}}
        self.tasks = ('first', 'second')
        self.observations = {}
        for task, context, phase in zip(self.tasks, ('incident','benign'), ('q4','q0')):
            owner = {'binding':self.binding, 'task_id':task}
            self.roster.append({**owner, 'origin_ns':0, 'period_ns':10, 'tick_count':1})
            evidence = 'observation-' + task
            self.rows.append({**owner, 'tick_ns':10, 'issued_ns':10, 'phases':[phase],
                              'context_only_phases':['q0','q4'], 'evidence_ids':[evidence]})
            self.receipts.append({**owner, 'tick_ns':10, 'received_ns':10,
                                  'receiver_clock_domain':'clock',
                                  'observed_phase_sets':{'context':['q0','q4'], 'combined':[phase]}})
            payload = 'sensor-' + task
            payload_hash = self.put(payload, b'read')
            self.observations[evidence] = {**owner, 'profile':'Lab02-task-observation-receipt/1',
                'source_id':'sensor','evidence_id':evidence,'available_ns':9,'observation_sha256':payload_hash}
            self.online[evidence] = {'file':evidence, 'observation_file':payload, 'source_id':'sensor'}
            interval = {**owner, 'start_ns':0, 'end_ns':11, 'context':context, 'phase':phase}
            for kind, field, value in (('context_review','context_evidence_id',context),
                                       ('phase_review','phase_evidence_id',phase)):
                ref = kind + '-' + task
                interval[field] = ref
                self.assertions[kind][ref] = {**owner, 'kind':kind, 'value':value, 'start_ns':0, 'end_ns':11}
            self.intervals.append(interval)

    def put(self, name, value):
        raw = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode()
        (self.root/name).write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def seal(self):
        for kind, assertions in self.assertions.items():
            pin = self.put(kind, {'profile':'Lab02-independent-attestation/2', 'source_id':kind,
                                 'authority':kind + '-reviewer', 'assertions':assertions})
            for ref in assertions:
                self.index[ref] = {'file':kind, 'sha256':pin}
        for ref, observation in self.observations.items():
            self.online[ref]['sha256'] = self.put(ref, observation)
        truth = {'intervals':self.intervals, 'evidence':self.index,
                 'online_source_ids':['sensor'], 'online_evidence':self.online}
        self.pins = {'roster.json':self.put('roster.json',self.roster),
                     'truth.json':self.put('truth.json',truth),
                     'predictions.jsonl':self.put('predictions.jsonl',
                         b''.join(json.dumps(row).encode()+b'\n' for row in self.rows))}
        return self.put('manifest.json', {'profile':TASK_PROFILE, 'files_sha256':self.pins})

    def delivery(self):
        manifest_pin = self.seal()
        groups = [{**{k:r[k] for k in ('binding','task_id')},'group_id':'shared'} for r in self.roster]
        policy = {'profile':'Lab02-phase-delivery-policy/2', 'deadline_ns':1, 'max_exclusion_risk':[0,1],
                  'receiver_source_id':'receiver','layout':'paired_envelope','groups':groups,
                  'roster_sha256':self.pins['roster.json']}
        receiver = {'profile':'Lab02-phase-receiver/2','source_id':'receiver','receipts':self.receipts}
        return score_delivery(self.root,manifest_pin,self.put('delivery_policy.json',policy),
                              self.put('receiver.json',receiver),self.pins['predictions.jsonl'])

    def test_scoring_paired_delivery_and_reference_are_scoped_to_two_simultaneous_tasks(self):
        out = score_archive(self.root, self.seal(), paired=True)
        score = out['context_and_work']
        self.assertEqual((score['enrolled_sessions'],score['enrolled_task_bindings']), (1,2))
        self.assertEqual(out['paired_correct_singleton']['only_context_and_work'], 2)
        self.assertEqual([x['task_id'] for x in score['phase_episodes']['records']], list(self.tasks))
        self.assertEqual(out['known_phase_reference']['by_context']['all']['known_singleton_correct'], 2)
        self.assertEqual(self.delivery()['all']['combined']['timely_correct_count_bounds'], [2,2])
        self.receipts.pop()
        self.assertEqual(self.delivery()['all']['combined']['timely_correct_count_bounds'], [1,2])

    def test_missing_task_is_not_inferred_from_others(self):
        for row in (self.rows[0], self.roster[0], self.intervals[0], self.observations['observation-first'],
                    self.assertions['phase_review']['phase_review-first']):
            with self.subTest(fields=sorted(row)):
                task = row.pop('task_id')
                with self.assertRaises(ValueError):
                    score_archive(self.root, self.seal())
                row['task_id'] = task
        del self.receipts[0]['task_id']
        with self.assertRaisesRegex(ValueError,'task_id'):
            self.delivery()

    def test_cross_task_reference_rejected_even_when_values_and_interval_match(self):
        second = self.intervals[1]
        second['context'] = 'incident'
        self.assertions['context_review'][second['context_evidence_id']]['value'] = 'incident'
        second['phase'] = self.intervals[0]['phase']
        second['phase_evidence_id'] = self.intervals[0]['phase_evidence_id']
        with self.assertRaisesRegex(ValueError,'mislabeled'):
            score_archive(self.root, self.seal())

    def test_foreign_reused_late_or_tampered_observation_rejected(self):
        first = self.observations['observation-first']
        first['task_id'] = 'second'
        with self.assertRaisesRegex(ValueError, 'foreign or late'):
            score_archive(self.root,self.seal())
        first['task_id'], first['available_ns'] = 'first', 10
        with self.assertRaisesRegex(ValueError, 'foreign or late'):
            score_archive(self.root,self.seal())
        first['available_ns'] = 9
        self.rows[1]['evidence_ids'] = self.rows[0]['evidence_ids']
        with self.assertRaisesRegex(ValueError,'reused for another task'):
            score_archive(self.root,self.seal())
        self.rows[1]['evidence_ids'] = ['observation-second']
        pin = self.seal()
        self.put('sensor-first',b'changed')
        with self.assertRaises(ValueError):
            score_archive(self.root,pin)

    def test_primary_label_document_cannot_be_used_as_online_source(self):
        self.seal()
        phase = self.online['observation-first']
        phase['observation_file'] = 'phase_review'
        self.observations['observation-first']['observation_sha256'] = self.index['phase_review-first']['sha256']
        with self.assertRaisesRegex(ValueError,'evidence digest'):
            score_archive(self.root,self.seal())

    def test_foreign_receiver_with_another_valid_task_cannot_credit_other_predictions(self):
        self.receipts[0]['task_id'] = 'second'
        with self.assertRaisesRegex(ValueError,'received phases differ'):
            self.delivery()

    def test_independent_reviews_cannot_assign_q0_to_an_incident_task_or_q4_to_benign(self):
        for i,phase in ((0,'q0'),(1,'q4')):
            row = self.intervals[i]
            assertion = self.assertions['phase_review'][row['phase_evidence_id']]
            original = row['phase']
            row['phase'] = assertion['value'] = phase
            with self.assertRaisesRegex(ValueError,'context contradicts'):
                score_archive(self.root,self.seal())
            row['phase'] = assertion['value'] = original

    def replay_manifest(self, index):
        kinds = ['incident_exclusive_task','mechanism_inventory_complete','cross_zone_session_verified',
                 'benign_exclusive_task','collection_object_in_goal_registry']
        return self.put('observations.json', {'profile':'Lab02-task-observer-input/1','online_evidence':index,
                    'sources':{'sensor':{'kinds':kinds,'max_age_ns':10}},
                    'roster_sha256':self.put('roster.json',self.roster)})

    def test_blind_cli_to_scoring_without_queue_assumptions(self):
        # Materialise only the observation half. Independent labels are written later.
        index = {}
        for task, kinds in zip(self.tasks, (('incident_exclusive_task','mechanism_inventory_complete',
                                             'cross_zone_session_verified'), ('benign_exclusive_task',))):
            for kind in kinds:
                ref = task + '-' + kind
                body = self.put(ref+'.json', {'kind':kind,'asof_ns':5,'source_id':'sensor',
                                             'binding':self.binding,'task_id':task})
                receipt = {'profile':'Lab02-task-observation-receipt/1', 'source_id':'sensor',
                           'evidence_id':ref, 'binding':self.binding, 'task_id':task,
                           'available_ns':9, 'observation_sha256':body}
                index[ref] = {'source_id':'sensor', 'file':ref+'.receipt', 'observation_file':ref+'.json',
                              'sha256':self.put(ref+'.receipt',receipt)}
                self.observations[ref] = receipt
        self.observations = {k:self.observations[k] for k in index}
        self.online = index
        pin = self.replay_manifest(index)
        command = [sys.executable,'-B','-m','workflow_phase_review.task_replay',str(self.root),
                   '--manifest-sha256',pin]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], check=True, capture_output=True)
        self.rows = [json.loads(row) for row in result.stdout.splitlines()]
        self.assertEqual([(r['task_id'],r['phases'],r['issued_ns']) for r in self.rows],
                         [('first',['q4'],None),('second',['q0'],None)])
        self.assertFalse((self.root/'truth.json').exists())
        self.seal()
        manifest = self.put('manifest.json',{'profile':TASK_PROFILE,'timing_mode':'retrospective',
                                             'files_sha256':self.pins})
        self.assertEqual(score_archive(self.root,manifest)['by_context']['all']['known_singleton_correct'],2)
        pair = score_archive(self.root,manifest,paired=True)
        self.assertEqual(pair['paired_correct_singleton']['both'],2)
        self.assertFalse(any(row['work_evidence_used'] for row in self.rows))
        groups = [dict(binding=self.binding,task_id=task,group_id='shared') for task in self.tasks]
        pol = self.put('delivery_policy.json', {'profile':'Lab02-phase-delivery-policy/2',
                       'deadline_ns':1,'max_exclusion_risk':[0,1],'receiver_source_id':'independent',
                       'layout':'paired_envelope','groups':groups,'roster_sha256':self.pins['roster.json']})
        delivered = score_delivery(self.root,manifest,pol)['all']
        self.assertEqual(delivered['combined']['timely_correct_count_bounds'],[0,2])
        self.assertEqual(delivered['combined_minus_context_fraction_bounds'],[0,0])
        self.assertEqual(list(replay(self.root,pin)),self.rows)

    def test_replay_does_not_infer_work_or_read_through_the_cutoff(self):
        index = {}
        for kind in ('incident_exclusive_task','mechanism_inventory_complete','collection_object_in_goal_registry',
                     'cross_zone_session_verified'):
            digest = self.put(kind,{'kind':kind,'asof_ns':3,'source_id':'sensor','binding':self.binding,
                                    'task_id':'first'})
            observed = 10 if kind == 'cross_zone_session_verified' else 9
            receipt = {'profile':'Lab02-task-observation-receipt/1','source_id':'sensor','evidence_id':kind,
                       'binding':self.binding,'task_id':'first','available_ns':observed,'observation_sha256':digest}
            index[kind] = {'source_id':'sensor','file':kind+'-receipt','observation_file':kind,
                           'sha256':self.put(kind+'-receipt',receipt)}
        pin = self.replay_manifest(index)
        first, second = replay(self.root,pin)
        self.assertEqual(first['phases'], ['q1','q2','q3','q4','q5'])
        self.assertNotIn('cross_zone_session_verified',first['evidence_ids'])
        self.assertEqual(second['phases'], ['q0','q1','q2','q3','q4','q5'])
        self.assertEqual(second['evidence_ids'],[])

    def test_source_registration_owner_causality_and_expiry(self):
        kind = 'benign_exclusive_task'
        payload = {'kind':kind,'asof_ns':5,'source_id':'sensor','binding':self.binding,'task_id':'first'}
        receipt = {'profile':'Lab02-task-observation-receipt/1','source_id':'sensor','evidence_id':'item',
                   'binding':self.binding,'task_id':'first','available_ns':9}
        def replay_assertion(body):
            receipt['observation_sha256'] = self.put('payload',body)
            entry = {'source_id':'sensor','file':'receipt','observation_file':'payload',
                     'sha256':self.put('receipt',receipt)}
            return list(replay(self.root,self.replay_manifest({'item':entry})))
        for overrides in ({'source_id':'reviewer'}, {'asof_ns':10}, {'task_id':'second'},
                          {'end_ns':11},{'kind':'external_surface_inventory'}):
            with self.subTest(fields=overrides), self.assertRaises(ValueError):
                replay_assertion({**payload,**overrides})
        rows = replay_assertion({**payload,'asof_ns':0})
        self.assertEqual(rows[0]['evidence_ids'],[])
        self.assertEqual(rows[0]['phases'],['q0','q1','q2','q3','q4','q5'])
