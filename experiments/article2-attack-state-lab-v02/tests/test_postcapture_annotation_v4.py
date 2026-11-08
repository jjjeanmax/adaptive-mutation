"""Genuine signed SOFTWARE sources exercise candidate gates, never live truth."""
import copy
from pathlib import Path
import sys
import unittest
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(Path(__file__).parent),str(LAB/'deployment/corporate-cohort-v4'),str(LAB/'deployment/eve-ng-operator')]
import postcapture_annotation_v4 as annotation
import test_development_joint_supervisor_v4e as source_fixture


class PostcaptureAnnotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): source_fixture.GenuineClockBindingTests.setUpClass()
    @classmethod
    def tearDownClass(cls): source_fixture.GenuineClockBindingTests.doClassCleanups()
    def setUp(self):
        self.f=source_fixture.GenuineClockBindingTests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.actor=str(uuid.uuid4());self.component=str(uuid.uuid4())
        self.binding={'actor_id':self.actor,'component_id':self.component,'actual_principal':'qa_a',
            'public_receipt_raw_sha256':'a'*64,'native_certificate_sha256':None}
        self.controller=annotation.canonical({'kind':'SOFTWARE_fixture_controller_outcome','complete':True})
        self.role={'kind':'independent_actual_DEV_actor_role_review_v4','actor_id':self.actor,
            'component_id':self.component,'actual_material_receipt_sha256':'a'*64,
            'actual_controller_receipt_sha256':annotation.sha(self.controller),'role':'benign',
            'reviewer_scope':'controlled_activity_role_only_not_physical_agent_or_permission'}
        self.kw={'api_batch':self.f.api_batch,'native_series':None,'native_enrollment':None,
            'bindings_by_actor':{self.actor:self.binding},'role_receipts_by_actor':{},
            'controller_receipts_by_actor':{self.actor:(self.controller,annotation.sha(self.controller))},
            'api_event_ids_by_actor':{self.actor:self.f.background},'seeded_initial_conditions_by_actor':{},
            'end_receipts':[],'first_capture_reference_bracket':[100.,100.01],
            'release_reference_bracket':[101.,101.01]}
        self.set_role()
    def set_role(self):
        raw=annotation.canonical(self.role)
        self.kw['role_receipts_by_actor']={self.actor:(raw,annotation.sha(raw))}
    def native(self):
        source=self.f.native_batch.authorized_record()
        direct=next(e for e in source['events'] if e['entity']['asset_id']=='DMZ' and e['record_type']=='activity')
        self.binding['native_certificate_sha256']=direct['origin_attribution']['origin_peer_certificate_sha256']
        self.role['role']='progression';self.set_role()
        self.kw.update(api_batch=None,api_event_ids_by_actor={},native_series=self.f.native_batch,native_enrollment=self.f.enrollment)
        return source
    def test_full_source_roster_candidates_remain_pending_and_keep_exact_SIDs(self):
        result=annotation.build_postcapture_candidates(**self.kw)
        self.assertEqual(result['candidate_count'],2)
        self.assertFalse(result['phase_entries_approved']);self.assertEqual(result['model_fits'],0)
        self.assertEqual(result['unmatched_API_source_event_ids'],[])
        self.assertEqual(len(result['benign_roster_receipts']),1)
        values=[annotation.plan.strict(r['raw_json'].encode()) for r in result['oracle_receipts']]
        original=self.f.api_batch.authorized_record()['events']
        self.assertEqual([v['entity']['actual_server_session_id']for v in values],
            [e['actual_claim']['server_session_id']for e in original])
        self.assertEqual(values[0]['role_review_sha256'],annotation.sha(annotation.plan.canonical(self.role)))
        self.assertEqual(values[0]['occurrence_bracket'],[original[0]['occurred_interval_lower_epoch'],original[0]['occurred_interval_upper_epoch']])
    def test_partial_client_attribution_cannot_call_whole_SID_benign(self):
        first=self.f.api.fixture.request()
        self.f.api.fixture.request(cookie=first['cookie'])
        self.kw['api_batch']=self.f.api.batch(self.f.api.enrollment())
        ids=[e['fact']['event_id']for e in self.kw['api_batch'].authorized_record()['events']]
        self.kw['api_event_ids_by_actor'][self.actor]=ids[-2:-1]
        result=annotation.build_postcapture_candidates(**self.kw)
        self.assertEqual(result['candidate_count'],0)
        self.assertIn(ids[-1],result['unmatched_API_source_event_ids'])
        self.assertEqual(result['unknown_or_incomplete'][0]['reason'],'benign_SID_contains_unmatched_source_activity')
    def test_plain_provider_or_changed_actual_controller_is_refused(self):
        for key in ('api_batch','native_series'):
            bad=dict(self.kw);bad[key]={}
            with self.assertRaisesRegex(ValueError,'genuine_full'):annotation.build_postcapture_candidates(**bad)
        self.kw['controller_receipts_by_actor'][self.actor]=(b'{}',annotation.sha(b'{}'))
        with self.assertRaisesRegex(ValueError,'actual_controller_receipt_changed'):
            annotation.build_postcapture_candidates(**self.kw)
    def test_missing_sources_and_failures_are_not_empty_q0(self):
        self.kw.update(api_batch=None,api_event_ids_by_actor={},retained_failures=[{'reason':'original_capture_HOLD'}])
        result=annotation.build_postcapture_candidates(**self.kw)
        self.assertEqual(result['candidate_count'],0);self.assertEqual(result['benign_roster_receipts'],[])
        self.assertEqual(result['retained_failures'],[{'reason':'original_capture_HOLD'}])
    def test_genuine_native_missing_seed_is_explicit_unknown_and_never_HTTP_q3(self):
        self.native();result=annotation.build_postcapture_candidates(**self.kw)
        values=[annotation.plan.strict(r['raw_json'].encode())for r in result['oracle_receipts']]
        q3=[v for v in values if v['criterion']=='seeded_foothold_and_DMZ_discovery_completed']
        self.assertTrue(q3);self.assertTrue(all(v['seeded_foothold_receipt_sha256']is None for v in q3))
        for v in q3:
            raw=annotation.canonical(v);pins=frozenset([annotation.sha(raw),v['source_receipt_sha256'],v['clock_receipt_sha256'],v['role_review_sha256']])
            self.assertEqual(annotation.contract.reviewed_phase_entry(raw,expected_sha256=annotation.sha(raw),independently_reviewed_receipt_hashes=pins)['state'],'unknown')
    def test_other_genuine_profile_cannot_rebind_native_clock_or_origin(self):
        self.native();profile=copy.deepcopy(self.f.enrollment.authorized_record()['profile'])
        profile['native_delegated_admission_v3']['reference_clock_id']='another_fixture_clock'
        provider=annotation.oracle.providers()[1]
        self.kw['native_enrollment']=provider.verify_enrollment(profile,expected_profile_sha256=annotation.sha(provider.c.canonical(profile)))
        with self.assertRaisesRegex(ValueError,'profile_pin_mismatch'):
            annotation.build_postcapture_candidates(**self.kw)
    def seed(self, *, late=False):
        from prospective_development_v4 import make_seeded_initial_condition,MATERIAL_FIELDS
        source=self.native();self.binding['original_credential_root_id']=str(uuid.uuid4())
        origin=self.f.native_fixture.T
        self.kw.update(first_capture_reference_bracket=[origin+.5,origin+.6],release_reference_bracket=[origin+2.,origin+2.01])
        seed=make_seeded_initial_condition(binding={k:self.binding[k]for k in MATERIAL_FIELDS},
            source_epoch=source['source_epochs']['DMZ'],target_scope='DMZ',reference_clock_id='fixture-clock',
            source_activation_receipt_sha256='e'*64,source_activation_bracket=[origin-3,origin-2],
            declared_initial_condition_bracket=[origin+1,origin+1.1]if late else[origin-1,origin-.9],
            root_review_receipt_sha256='f'*64)
        raw=annotation.canonical(seed);self.kw['seeded_initial_conditions_by_actor']={self.actor:(raw,annotation.sha(raw))}
        return annotation.sha(raw)
    def test_pre_capture_seed_is_bound_but_does_not_self_approve_truth(self):
        digest=self.seed();result=annotation.build_postcapture_candidates(**self.kw)
        q3=[annotation.plan.strict(r['raw_json'].encode())for r in result['oracle_receipts']
            if annotation.plan.strict(r['raw_json'].encode())['criterion']=='seeded_foothold_and_DMZ_discovery_completed']
        self.assertTrue(q3);self.assertTrue(all(r['seeded_foothold_receipt_sha256']==digest for r in q3))
        self.assertFalse(result['phase_entries_approved']);self.assertEqual(len(result['seed_receipts']),1)
    def test_seed_before_START_but_after_capture_is_retained_without_q3_support(self):
        digest=self.seed(late=True);result=annotation.build_postcapture_candidates(**self.kw)
        q3=[annotation.plan.strict(r['raw_json'].encode())for r in result['oracle_receipts']
            if annotation.plan.strict(r['raw_json'].encode())['criterion']=='seeded_foothold_and_DMZ_discovery_completed']
        self.assertTrue(all(r['seeded_foothold_receipt_sha256']is None for r in q3))
        self.assertEqual(result['seed_receipts'][0]['sha256_raw'],digest)
        self.assertEqual(result['unknown_or_incomplete'][0]['reason'],'seed_not_valid_for_actual_capture_START')


if __name__=='__main__':unittest.main()
