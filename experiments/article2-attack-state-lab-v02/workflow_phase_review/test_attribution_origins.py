"""Synthetic provenance tests. These fixtures cannot demonstrate real-world accuracy."""
from copy import deepcopy
import json
import unittest

from . import primary_records, test_secondary_flow as flow
from .evaluate import load_archive


CHANNELS = ('task_order_ledger','task_incident_anchors','task_dispatch_edge',
            'task_runtime_edge','task_use_audit')


class AttributionOriginTests(unittest.TestCase):
    def setUp(self):
        helper = flow.SecondaryFlowTests()
        self.addCleanup(helper.doCleanups)
        self.fixture = helper.build_archive()
        self.index = self.fixture.index
        self.records = self.index['records']
        self.links = self.index['links']
        self.put = self.fixture.case.put

    def conflict(self, *expected):
        score = self.fixture.score()
        self.assertEqual(score['status'], 'not_evaluable')
        self.assertTrue(set(expected) <= set(score['primary_records']['conflicts']), score['missing'])
        return score['primary_records']['attribution']

    def supplement(self, ref, name, data):
        original = self.records[self.links[ref][0]]
        self.records[name] = dict(original, file=name, sha256=self.put(name,data))
        self.links[ref].append(name)

    def test_queue_of_same_task_cannot_supply_all_seven_contexts(self):
        normal = self.fixture.score()
        self.assertEqual(normal['status'], 'observed_cohort_meets_criteria')
        self.assertEqual(normal['primary_records']['attribution'],
                         dict(required_events=7,confirmed_events=7,channels=1))
        for ref, ids in self.links.items():
            if self.records[ids[0]]['source_id'] == 'context':
                record = self.records.pop(ids[0])
                ids[0] = next(k for k,r in self.records.items() if r['source_id']=='queue'
                              and r['task_id']==record['task_id'])
        result = self.conflict('shared_primary_record_id','shared_primary_origin',
                               'shared_or_derived_primary_content','missing_attribution_event')
        self.assertEqual(result['confirmed_events'], 0)

    def test_rotated_links_to_other_versions_even_of_the_same_kind_are_rejected(self):
        for task,n in (('first',3),('second',2),('control',2)):
            keys = [f'{task}-ctx-{v}-0' for v in range(1,n+1)]
            values = [self.links[k] for k in keys]
            self.links.update(zip(keys,values[1:]+values[:1]))
        result = self.conflict('foreign_attribution_event','missing_attribution_event')
        self.assertEqual(result['confirmed_events'], 0)

    def test_primary_cannot_hide_work_under_fresh_record_and_producer_names(self):
        work = self.fixture.read('first-queue-1.json')
        work['source_id'] = 'renamed'
        self.supplement('first-ctx-1-0','alias',dict(event=work))
        self.conflict('shared_or_derived_primary_content')

    def test_multiple_claims_cannot_reuse_one_record_or_duplicate_native_file(self):
        self.supplement('first-ctx-1-0','native',b'\xff\x01')
        self.links['first-ctx-2-0'].append('native')
        self.conflict('reused_attribution_record')
        self.links['first-ctx-2-0'].pop()
        self.supplement('first-ctx-2-0','copy',b'\xff\x01')
        self.conflict('reused_attribution_record')

    def test_arbitrary_adapter_and_record_names_and_native_attachment(self):
        ref = 'first-ctx-1-0'
        origin = self.records.pop(self.links[ref][0])
        body = self.fixture.read(origin['file'])
        body['source_id'] = 'native-department'
        payload = b'{"revision":7}\n' + json.dumps(dict(event=body)).encode() + b'\n'
        self.records['opaque'] = dict(origin,source_id='station',file='raw.dat',
                                      sha256=self.put('raw.dat',payload))
        self.links[ref] = ['opaque']
        self.supplement(ref,'native',b'\xff\x01')
        self.assertEqual(self.fixture.score()['status'],'observed_cohort_meets_criteria')
        self.records['opaque']['sha256'] = self.put('raw.dat',b'unrelated')
        self.conflict('missing_attribution_event')

    def test_alien_context_cannot_be_added_to_a_valid_canonical_record(self):
        self.supplement('first-ctx-1-0','attached',dict(raw=self.fixture.read('first-ctx-2-0.json')))
        self.conflict('foreign_attribution_event')

    def test_aliases_of_online_and_review_sources_are_not_independent(self):
        for source in (' QuEuE ','phase_review-reviewer','journal-context_review','receiver'):
            with self.subTest(source=source):
                self.records['raw-first-ctx-1-0']['source_id'] = source
                self.conflict('shared_primary_origin')

    def test_native_producer_cannot_reuse_work_identity_behind_a_distinct_index_name(self):
        record = self.records['raw-first-ctx-1-0']
        body = self.fixture.read(record['file'])
        body['source_id'] = ' QUEUE '
        record.update(file='native',source_id='independent',sha256=self.put('native',dict(event=body)))
        self.conflict('shared_primary_origin')

    def isolated_v8(self):
        """Exercise only verify() with five additional synthetic observation envelopes.

        Bypass the prediction parser deliberately. This is not a scored /8 cohort.
        """
        f = self.fixture
        f.score()
        owner = f.read('cohort_attestation.json')
        truth = load_archive(f.case.root,owner['manifest_sha256'],verify_document_index=True)[3]
        plan = dict(f.read('external_plan.json'),profile='Lab02-prospective-external-phase-test/8')
        owner['plan_sha256'] = self.index['plan_sha256'] = self.put('external_plan.json',plan)
        identity = dict(binding=f.read('first-ctx-1-0.json')['binding'],task_id='first')
        for i,kind in enumerate(CHANNELS):
            source = 'adapter-'+str(i)
            body = dict(identity,source_id=source,kind=kind,asof_ns=4,operation_version=1,
                        operation_id='token', items=[dict(n=i,event='synthetic')])
            receipt = dict(identity,source_id=source,evidence_id=kind,available_ns=5,
                           observation_sha256=self.put(kind+'.json',body))
            truth['online_evidence'][kind] = dict(receipt,file=kind,observation_file=kind+'.json',
                                                  sha256=self.put(kind,receipt))
            self.links[kind] = ['record-'+kind]
            self.records['record-'+kind] = dict(identity,source_id='producer-'+str(i),
                                                file=kind+'.json',sha256=receipt['observation_sha256'])

        def verify():
            owner['primary_records_sha256'] = self.put('primary_records.json',self.index)
            return primary_records.verify(f.case.root,truth,owner,'receiver')
        return verify

    def test_v8_channels_are_separate_from_one_another_work_and_truth(self):
        verify = self.isolated_v8()
        result = verify()
        self.assertEqual(result['conflicts'],[])
        self.assertEqual(result['attribution'],dict(required_events=12,confirmed_events=12,channels=6))
        for i,kind in enumerate(CHANNELS):
            record = self.records['record-'+kind]
            for alias in (f'producer-{i-1 if i else 4}', ' ADAPTER-0 ' if i else 'adapter-1',
                          'journal-phase_review','context','queue'):
                with self.subTest(channel=kind,alias=alias):
                    record['source_id'] = alias
                    self.assertIn('shared_primary_origin',verify()['conflicts'])
            record['source_id'] = 'producer-'+str(i)

    def test_v8_version_and_channel_must_agree_with_the_pinned_observation(self):
        verify = self.isolated_v8()
        for i,kind in enumerate(CHANNELS):
            record = self.records['record-'+kind]
            body = self.fixture.read(record['file'])
            before = deepcopy(record)
            for changes in (dict(operation_version=2),dict(kind=CHANNELS[i-1])):
                with self.subTest(channel=kind,change=changes):
                    record.update(file='replacement',sha256=self.put('replacement',dict(body,**changes)))
                    result = verify()
                    self.assertIn('foreign_attribution_event',result['conflicts'])
                    self.assertEqual(result['attribution']['confirmed_events'],11)
            record.update(before)

    def test_v8_nested_duplicate_must_not_back_an_independent_review(self):
        verify = self.isolated_v8()
        event = self.fixture.read('task_incident_anchors.json')
        self.supplement('context_review-first-1','alias',dict(envelope=[event]))
        self.assertIn('shared_or_derived_primary_content',verify()['conflicts'])
