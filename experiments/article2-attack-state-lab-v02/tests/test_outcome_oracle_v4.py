"""Signed software source fixtures test oracle refusals, not live accuracy."""
import copy
import importlib.util
from pathlib import Path
import sys
import unittest
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/corporate-cohort-v4'))
import cohort_plan_v4 as plan
import execution_contract_v4 as contract
import outcome_oracle_v4 as oracle
s=importlib.util.spec_from_file_location('original_API_oracle_fixtures',LAB/'tests/test_api_capture_admission_v3.py');fixtures=importlib.util.module_from_spec(s);s.loader.exec_module(fixtures)

class OutcomeOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.APICaptureAdmissionV3Tests.tearDownClass()
    def setUp(self):
        self.f=fixtures.APICaptureAdmissionV3Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups);self.binding={'component_id':str(uuid.uuid4()),'actor_id':str(uuid.uuid4()),'actual_principal':'qa_a','public_receipt_raw_sha256':'a'*64}
        self.role={'kind':'independent_actual_DEV_actor_role_review_v4','component_id':self.binding['component_id'],'actor_id':self.binding['actor_id'],'role':'progression','actual_material_receipt_sha256':'a'*64,'actual_controller_receipt_sha256':'b'*64,'reviewer_scope':'controlled_activity_role_only_not_physical_agent_or_permission'}
    def batch(self):return self.f.batch(self.f.enrollment())
    def candidates(self,batch,*,role=None,roster=None,ids=None):
        r=self.role if role is None else role;return oracle.API_candidates(batch,matched_event_ids=[e['fact']['event_id']for e in batch.authorized_record()['events']]if ids is None else ids,binding=self.binding,role_review=r,role_review_sha256=plan.sha(plan.canonical(r)),complete_roster_sha256=roster)
    def test_plain_JSON_cannot_mint_source_oracle_candidates(self):
        with self.assertRaises(ValueError):oracle.API_candidates({},matched_event_ids=[],binding=self.binding,role_review=self.role,role_review_sha256=plan.sha(plan.canonical(self.role)))
        with self.assertRaises(ValueError):oracle.native_candidates({},binding=self.binding,role_review=self.role,role_review_sha256=plan.sha(plan.canonical(self.role)),reference_clock_id='fixture-clock')
    def test_get_candidate_preserves_actual_SID_clock_and_unapproved_status(self):
        self.f.fixture.request();batch=self.batch();source=batch.authorized_record();value=self.candidates(batch);self.assertFalse(value['phase_entries_approved']);self.assertEqual(len(value['receipts']),1);receipt=value['receipts'][0];self.assertEqual(receipt['entity']['actual_server_session_id'],source['events'][0]['actual_claim']['server_session_id']);self.assertEqual(receipt['entity']['source_producer_id'],source['source_epoch']['producer_id']);self.assertEqual(receipt['clock_receipt_sha256'],source['events'][0]['clock_receipt_sha256']);raw=plan.canonical(receipt);self.assertEqual(contract.reviewed_phase_entry(raw,expected_sha256=plan.sha(raw),independently_reviewed_receipt_hashes=frozenset())['state'],'unknown')
    def test_HTTP_success_never_becomes_seeded_native_q3(self):
        self.f.fixture.login();value=self.candidates(self.batch());self.assertEqual(value['receipts'],[]);self.assertTrue(value['HTTP_success_not_promoted_to_seeded_native_foothold'])
    def test_failed_own_ldap_effect_has_access_attempt_candidate(self):
        self.f.fixture.request('/api/login',method='POST',body={'username':'qa_a','password':'bad'});value=self.candidates(self.batch());self.assertEqual([r['criterion']for r in value['receipts']],['observed_access_attempt_in_controlled_progression'])
    def test_source_authentication_other_actor_is_not_grafted(self):
        self.f.fixture.login();batch=self.batch();self.binding['actual_principal']='another_actor'
        with self.assertRaisesRegex(ValueError,'account_differs'):self.candidates(batch)
    def test_benign_operation_or_permit_does_not_replace_complete_roster(self):
        self.f.fixture.request();batch=self.batch();role={**self.role,'role':'benign'};self.assertEqual(self.candidates(batch,role=role)['receipts'],[]);value=self.candidates(batch,role=role,roster='c'*64);self.assertEqual(value['receipts'][0]['criterion'],'independently_reviewed_complete_benign_session');self.assertFalse(value['phase_entries_approved'])
    def test_duplicate_or_nonexistent_joined_event_is_refused(self):
        self.f.fixture.request();batch=self.batch();key=batch.authorized_record()['events'][0]['fact']['event_id']
        for ids in([key,key],['unmatched-client-request']):
            with self.assertRaises(ValueError):self.candidates(batch,ids=ids)
    def test_role_review_material_actor_and_digest_are_bound(self):
        for r in({**self.role,'actor_id':str(uuid.uuid4())},{**self.role,'actual_material_receipt_sha256':'d'*64},{**self.role,'reviewer_scope':'source_permission_only'}):
            with self.assertRaises(ValueError):oracle.reviewed_role(r,expected_sha256=plan.sha(plan.canonical(r)),binding=self.binding)
        with self.assertRaises(ValueError):oracle.reviewed_role(self.role,expected_sha256='f'*64,binding=self.binding)

if __name__=='__main__':unittest.main()
