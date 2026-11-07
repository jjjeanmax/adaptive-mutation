"""Serialized real WSGI effects, no VM, traffic network or measured state GT."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import time
import unittest
import uuid
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1];sys.path[:0]=[str(LAB/'deployment/corporate-services-v4'),str(Path(__file__).parent)]
import development_http_progression_v4 as progression
import test_normal_client_driver_metrics_v4 as fixtures

class HTTPProgressionV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.FixtureBoundClientV4Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.FixtureBoundClientV4Tests.tearDownClass()
    def setUp(self):
        self.f=fixtures.FixtureBoundClientV4Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.e={k:v for k,v in self.f.enrollment.items()if k!='absent_object_id'}
        self.e.update(kind=progression.ENROLLMENT,source_sha256=progression.source_pins(),actor_id='opaque_actor',component_id='development_component')
        self.r={'schema_version':4,'kind':progression.RESERVATION,'run_id':str(uuid.uuid4()),'client_enrollment_path':'/etc/fixture/client-enrollment.json','client_enrollment_raw_sha256':progression.sha(progression.canonical(self.e)+b'\n'),'source_sha256':progression.source_pins(),'gap_seconds':2,'wall_seconds':72,'gate_seconds':5}
    def run_case(self,**changes):
        options={'offline_identity':self.f.identity,'session_factory':self.f.session,'password_provider':lambda _:'fixture-correct','gate':lambda *_:None,'sleep':lambda _:None};options.update(changes)
        return progression.run(self.e,self.r,self.f.folder,**options)
    def bytes(self):return[(self.f.folder/name).read_bytes()for name in('producer-progression-v4.json','attempts-progression-v4.jsonl')]
    def test_actual_failed_access_stays_anonymous_then_success_rotates(self):
        result=self.run_case();self.assertTrue(result['status'].startswith('completed'));self.assertEqual(result['complete_attempts'],9)
        report=progression.reconcile_source(*self.bytes(),self.e,self.f.batch());self.assertEqual(report['unmatched_complete_attempts'],0);effects=report['matched_effects']
        self.assertEqual(len(effects),9);self.assertEqual([v['status']for v in effects],[200,401,401,401,401,401,200,200,200])
        self.assertEqual(len({v['server_session_id']for v in effects[:6]}),1)
        self.assertEqual([v['effect']for v in effects[3:6]],['observed_own_authentication_failure']*3)
        self.assertEqual(effects[6]['effect'],'observed_own_authentication_success');self.assertNotEqual(effects[0]['server_session_id'],effects[6]['server_session_id'])
        self.assertTrue(all(v['server_session_id']==effects[6]['server_session_id']for v in effects[6:]));self.assertTrue(all(not v['state_GT_assigned']for v in effects));self.assertTrue(report['software_fixture'])
        self.assertTrue(all(v['occurred_reference_interval_epoch'][0]<=v['occurred_reference_interval_epoch'][1]<=v['proof_complete_epoch']for v in effects))
    def test_closed_routes_no_body_ID_discovery_redirect_or_retries(self):
        self.run_case();calls=self.f.sessions[0].calls;self.assertEqual(len(calls),9)
        self.assertFalse(any('/777'in url or'other.invalid'in url or'/items/1'in url for _,url,_ in calls))
        self.assertTrue(all(not opts['allow_redirects']and opts['stream']for _,_,opts in calls))
        observed=b'\n'.join(p.read_bytes()for p in self.f.folder.iterdir());self.assertNotIn(b'fixture-correct',observed);self.assertNotIn(b'invalid-development-challenge',observed)
        self.assertTrue(self.f.sessions[0].closed)
    def test_source_JSON_cannot_replace_genuine_verified_batch(self):
        self.run_case();batch=self.f.batch()
        with self.assertRaisesRegex(ValueError,'genuine_full_series_typed'):progression.reconcile_source(*self.bytes(),self.e,batch.authorized_record())
    def test_source_LDAP_account_must_match_enrolled_actor_even_if_client_is_resealed(self):
        self.run_case();metadata,ledger=self.bytes();forged={**self.e,'own_principal':'another_enrolled_actor'};m=json.loads(metadata);m['enrollment_canonical_sha256']=progression.sha(progression.canonical(forged));metadata=progression.canonical(m)+b'\n';previous=progression.sha(metadata);rows=[]
        for line in ledger.splitlines():
            row=json.loads(line);row['previous_sha256']=previous;raw=progression.canonical(row);rows.append(raw+b'\n');previous=progression.sha(raw)
        with self.assertRaisesRegex(ValueError,'actual_LDAP_attempt_must_match_enrolled_own_actor'):progression.reconcile_source(metadata,b''.join(rows),forged,self.f.batch())
    def test_failed_owned_read_is_retained_without_invented_success(self):
        self.f.owned=False;result=self.run_case();self.assertEqual(result['status'],'failed');self.assertEqual(result['complete_attempts'],9)
        report=progression.reconcile_source(*self.bytes(),self.e,self.f.batch());self.assertEqual(report['matched_effects'][-1]['status'],404);self.assertTrue(report['oracle_roles_and_phase_review_still_required'])
    def test_wrong_login_result_prevents_later_steps_without_retries(self):
        password='fixture-correct'
        with patch.object(progression.helper,'_safe_error',wraps=progression.helper._safe_error):
            result=self.run_case(password_provider=lambda _:'definitely-wrong')
        self.assertEqual(result['status'],'failed');self.assertEqual(result['complete_attempts'],7)
        report=progression.reconcile_source(*self.bytes(),self.e,self.f.batch());self.assertEqual(report['matched_effects'][-1]['effect'],'observed_own_authentication_failure')
        self.assertEqual(len(self.f.sessions[0].calls),7)
    def test_begin_survives_a_forced_stop_before_completion(self):
        journal=progression.Journal(self.f.folder,self.e,self.r,offline_identity=self.f.identity);self.addCleanup(journal.close)
        class Fatal:
            def request(self,*_,**__):raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):progression.request(Fatal(),journal,'GET','/api/session','catalog_probe',deadline=time.monotonic()+5)
        journal.close();_,_,_,inventory=progression.read_ledger(*self.bytes(),self.e);self.assertEqual(inventory['durable_begins'],1);self.assertEqual(inventory['inflight_or_killed_without_end'],1)
    def test_partial_tail_and_modified_hash_chain_refuse_different_claims(self):
        self.run_case();metadata,ledger=self.bytes();_,_,_,inventory=progression.read_ledger(metadata,ledger+b'{"partial":',self.e);self.assertTrue(inventory['partial_tail'])
        rows=ledger.splitlines();v=json.loads(rows[1]);v['event']['status']=418;rows[1]=progression.canonical(v)
        with self.assertRaisesRegex(ValueError,'hash_chain'):progression.read_ledger(metadata,b'\n'.join(rows)+b'\n',self.e)
    def test_gap_source_fixture_target_and_private_scope_bounds(self):
        for changes in({'gap_seconds':5},{'gap_seconds':True},{'wall_seconds':73},{'gate_seconds':10}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):progression.validate_reservation({**self.r,**changes},self.e)
        for changes in({'target':'https://other.invalid'},{'own_object_id':'7/../../admin'},{'credentials_file':'/tmp/user.json'},{'fixture_manifest_sha256':'bad'}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):progression.validate_enrollment({**self.e,**changes})
        self.assertEqual(len(self.f.records()),0)
    def test_ordinary_no_failure_control_has_no_unauthorized_catalog_requests(self):
        self.r['action_plan']='ordinary_0fail';result=self.run_case();self.assertEqual(result['complete_attempts'],4);self.assertTrue(result['status'].startswith('completed'))
        effects=progression.reconcile_source(*self.bytes(),self.e,self.f.batch())['matched_effects'];self.assertEqual([v['status']for v in effects],[200,200,200,200]);self.assertEqual(sum(v['effect']=='observed_own_authentication_failure'for v in effects),0)
        self.assertEqual([url.removeprefix(progression.helper.TARGET)for _,url,_ in self.f.sessions[0].calls],['/api/session','/api/login','/api/items','/api/items/'+str(self.e['own_object_id'])])
    def test_benign_retry_counts_and_QA_catalog_are_prospective_closed_plans(self):
        self.r['action_plan']='ordinary_3fail';result=self.run_case();self.assertEqual(result['complete_attempts'],7);effects=progression.reconcile_source(*self.bytes(),self.e,self.f.batch())['matched_effects'];self.assertEqual([v['status']for v in effects],[200,401,401,401,200,200,200]);self.assertEqual(sum(v['effect']=='observed_own_authentication_failure'for v in effects),3)
        self.assertEqual(progression.ACTION_PLANS['catalog_3fail'],progression.ACTION_PLANS['progression'])
        for value in('arbitrary_10fail','/admin',3,True):
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,'closed_prospective_HTTP_action_plan'):progression.validate_reservation({**self.r,'action_plan':value},self.e)

if __name__=='__main__':unittest.main()
