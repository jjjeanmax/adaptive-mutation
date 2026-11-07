"""Real serialized WSGI source fixtures; no VM, measured data or HTTP network.

The fixture has a real correlated journal/signed registry. Constructed root
capture/clock custody comes from the existing V3 source fixture, never GT.
"""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_api_capture_admission_v3 as source_fixtures
import test_request_response_correlation_v3 as responses
sys.path.insert(0,str(LAB/'deployment/corporate-services-v4'))
import normal_load_client_v4 as client
import development_client_v4 as driver
import development_load_metrics_v4 as metrics


class FixtureBoundClientV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):source_fixtures.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):source_fixtures.APICaptureAdmissionV3Tests.tearDownClass()
    def setUp(self):
        self.provider=source_fixtures.APICaptureAdmissionV3Tests('runTest');self.provider.setUp();self.addCleanup(self.provider.doCleanups)
        self.folder=self.provider.folder/'v4-client';self.folder.mkdir();self.gate=threading.Lock();self.sessions=[]
        self.owned=True
        def items(principal,identifier=None):
            if principal!='qa_a' or not self.owned:return []
            # The list deliberately advertises another ID: the client must
            # neither discover an ID nor follow a URL from response content.
            return [{'id':777,'url':'https://other.invalid/secret'}]if identifier is None else [{'id':7,'title':'own'}]if identifier==7 else[]
        self.provider.fixture.store.items=items
        self.enrollment={'schema_version':4,'kind':'root_pinned_normal_client_correlation_v4','source_sha256':client.source_pins(),
            'server_producer_id':self.provider.fixture.meta['producer_id'],'producer_enrollment_canonical_sha256':client.sha(client.canonical(self.provider.metadata)),
            'own_principal':'qa_a','credentials_file':'/home/lab02/.config/lab02-corporate-cohort-v3/fixture/own.json',
            'target':client.TARGET,'ca_file':client.CA.as_posix(),'ca_sha256':'a'*64,'own_object_id':7,'absent_object_id':99,'fixture_manifest_sha256':'f'*64}
        self.enrollment_raw=client.canonical(self.enrollment)+b'\n'
        self.identity={'boot_id':str(uuid.uuid4()),'pid':321,'start_ticks':12,'executable':'explicit-software-fixture','executable_sha256':'b'*64,'argv_sha256':'c'*64}
    def reservation(self,mode='five_browser_block',arm='own_success',**changes):
        result={'schema_version':4,'kind':driver.KIND,'run_id':str(uuid.uuid4()),'driver_sha256':driver._MODULE_SHA,'client_source_sha256':client.source_pins(),
            'client_enrollment_path':str(self.folder/'root-enrollment.json'),'client_enrollment_raw_sha256':client.sha(self.enrollment_raw),
            'mode':mode,'requests_per_second':5,'steady_seconds':1.,'setup_seconds':5.,'drain_seconds':1.,'wall_seconds':9.,
            **client.fixture_provenance(self.enrollment,arm)}
        if mode=='single_anonymous_get':result.update(requests_per_second=None,steady_seconds=None,wall_seconds=7.)
        result.update(changes);return result
    def session(self,*,body_failure=False,duplicate_header=False):
        outer=self
        class Session:
            def __init__(self):self.cookie=None;self.calls=[];self.closed=False
            def __enter__(self):return self
            def __exit__(self,*_):self.close()
            def close(self):self.closed=True
            def request(self,method,url,**options):
                self.calls.append((method,url,options))
                # One deployed WSGI execution boundary; intentionally slow
                # commits can queue but never create artificial threaded503.
                with outer.gate:
                    result=outer.provider.fixture.request(url.removeprefix(client.TARGET),method=method,body=options.get('json'),cookie=self.cookie)
                    self.cookie=result.get('cookie',self.cookie)
                response=responses.ClientResponse(result,fail_body=body_failure)
                if duplicate_header:
                    key,value=next((k,v)for k,v in response.raw.headers.pairs if k.lower().startswith('x-lab02-'))
                    response.raw.headers.pairs.append((key,value))
                for hook in options['hooks']['response']:hook(response)
                return response
        session=Session();self.sessions.append(session);return session
    def run_case(self,reservation=None,**options):
        reservation=reservation or self.reservation()
        outcome=driver.run_worker_case(reservation,self.enrollment,{'fixture':'not-root-authority'},self.folder,
            offline_identity=self.identity,session_factory=options.pop('session_factory',self.session),
            password_provider=lambda _:'fixture-correct',gate_override=options.pop('gate_override',lambda *_:None),**options)
        return reservation,outcome
    def records(self):return [json.loads(line)for line in (self.provider.journal.directory/'requests-v3.jsonl').read_bytes().splitlines()]
    def inputs(self,reservation):
        values={'producer-v4.json':(self.folder/'producer-v4.json').read_bytes(),'requests-v4.jsonl':(self.folder/'requests-v4.jsonl').read_bytes(),
            'client-enrollment.json':self.enrollment_raw,'reservation-v4.json':client.canonical(reservation)+b'\n'}
        if(self.folder/'completed-01.json').exists():values['completed-01.json']=(self.folder/'completed-01.json').read_bytes()
        return values
    def metrics_reservation(self,inputs,reservation,batch=None):
        return {'schema_version':4,'kind':metrics.KIND,'analyzer_source_sha256':metrics._MODULE_SHA,'driver_source_sha256':driver._MODULE_SHA,'client_source_sha256':client.source_pins(),
            'input_raw_sha256':{k:client.sha(v)for k,v in inputs.items()},'fixture_provenance':client.fixture_provenance(self.enrollment,reservation['arm']),
            'expected_status_by_method_route':[{'method':m,'route':r,'statuses':[status]}for(m,r),status in sorted(client.expected_statuses(self.enrollment,reservation['arm']).items())],
            'api_authority':None if batch is None else{k:batch.authorized_record()[k]for k in('profile_sha256','input_inventory_sha256')},'server_request_start_interval_reference_epoch':None}
    def report(self,reservation,batch=None,*,inputs=None,change=None):
        inputs=inputs or self.inputs(reservation);spec=self.metrics_reservation(inputs,reservation,batch)
        if change:change(spec)
        raw=metrics.canonical(spec);return metrics.analyze(raw,inputs,expected_reservation_raw_sha256=metrics.sha(raw),server_batch=batch)
    def batch(self):return self.provider.batch(self.provider.enrollment())
    def test_root_enrollment_rejects_unbounded_IDs_arbitrary_URL_and_CA(self):
        for changes in({'own_object_id':True},{'own_object_id':0},{'own_object_id':1000000000},{'own_object_id':'7/../../admin'},
                        {'absent_object_id':7},{'fixture_manifest_sha256':'bad'},{'target':'https://other.invalid'},
                        {'target':client.TARGET+'/api/items/7'},{'ca_file':'/tmp/untrusted.crt'}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):client.validate_enrollment({**self.enrollment,**changes})
    def test_reservation_fixture_or_ID_mismatch_refuses_before_transport(self):
        for change in({'own_object_id':8},{'fixture_manifest_sha256':'d'*64},{'absent_object_id':100}):
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,'fixture enrollment/reservation mismatch'):
                self.run_case(self.reservation(**change))
        self.assertEqual(self.records(),[])
    def test_warmup_verifies_all_five_own_details_without_body_discovery(self):
        reservation,outcome=self.run_case()
        self.assertEqual(outcome['status'],'completed');rows=self.records();warmup=rows[:20]
        self.assertEqual(len(warmup),20);self.assertTrue(all(r['api_record_v2']['access']['status']==200 for r in warmup))
        self.assertEqual([r['api_record_v2']['access']['uri']for r in warmup].count('/api/items/7'),5)
        routes=[url for session in self.sessions for _,url,_ in session.calls]
        self.assertFalse(any('/777'in r or'other.invalid'in r or'/items/1'in r or'/items/99'in r for r in routes))
        self.assertTrue(all(options['allow_redirects']is False and options['stream']is True for s in self.sessions for _,_,options in s.calls))
        summary=driver.summarize_ledger(self.folder,reservation);self.assertEqual(summary['fixture_provenance']['own_object_id'],7)
        self.assertEqual(summary['phase_counts']['warmup']['invoked'],20)
        self.assertTrue(all(s.closed for s in self.sessions))
    def test_missing_owned_fixture_fails_before_measurement_and_retains_404(self):
        self.owned=False;reservation,outcome=self.run_case()
        self.assertEqual(outcome['status'],'failed');rows=self.records();self.assertEqual(len(rows),4)
        self.assertEqual(rows[-1]['api_record_v2']['access']['status'],404)
        report=self.report(reservation,self.batch());self.assertEqual(report['phase_metrics']['warmup']['cohort']['source_confirmed_expected_outcome_completion'],3)
        self.assertEqual(report['phase_metrics']['warmup']['HTTP_status_histogram_all_rows'],{'200':3,'404':1})
        self.assertFalse((self.folder/'completed-01.json').exists());self.assertEqual(report['phase_metrics']['measurement']['cohort']['invoked'],0)
    def test_global_twenty_RPS_and_slow_serialized_commit_not_speed_dependent(self):
        append=self.provider.journal.append
        def slow(name,row):time.sleep(.06);return append(name,row)
        with patch.object(self.provider.journal,'append',side_effect=slow):reservation,outcome=self.run_case(self.reservation(requests_per_second=20))
        self.assertEqual(outcome['status'],'completed');report=self.report(reservation,self.batch());phase=report['phase_metrics']['measurement']['cohort'];invoked=phase['invoked']
        self.assertGreater(invoked,0);self.assertLessEqual(invoked,20);self.assertEqual(report['offered_measurement_slots'],20)
        self.assertEqual(report['ledger_inventory']['recorded_measurement_slots'],20)
        self.assertEqual(len(self.records()),20+invoked);self.assertEqual(phase['source_confirmed_expected_outcome_completion'],invoked)
        self.assertEqual(report['phase_metrics']['measurement']['HTTP_status_histogram_all_rows'].get('503',0),0)
        self.assertLessEqual(report['client_steady_event_rates_per_second']['invoked'],20.)
    def test_genuine_V3_typed_batch_join_and_five_SID_rotations(self):
        reservation,outcome=self.run_case();report=self.report(reservation,self.batch())
        count=report['ledger_inventory']['complete_rows'];self.assertEqual(report['source_summary']['matched_unique_source_records'],count)
        self.assertEqual(report['source_summary']['unmatched_session_bearing_source_records'],0)
        self.assertEqual(report['accounting_reasons']['full_nine_field_source_record_match'],count)
        self.assertFalse(report['model_fit_or_estimator_accuracy_or_enterprise_transfer_claimed'])
        self.assertTrue(report['fixture_or_contract_arm_is_not_model_input_or_GT'])
        claims=[item['request']['response_claim']for item in report['requests_and_skips']if item['request'].get('response_claim')]
        self.assertEqual(len({claim['server_session_id']for claim in claims}),10)
        self.assertIsNone(report['source_summary']['fsync_commit_timestamp_or_commit_rate']);self.assertIsNone(report['cross_clock_latency']['value'])
    def test_prospective_error_arm_keeps_missing_reads_and_matches_typed_404(self):
        reservation,outcome=self.run_case(self.reservation(arm='benign_error404'))
        self.assertEqual(outcome['status'],'completed');report=self.report(reservation,self.batch())
        self.assertEqual(report['phase_metrics']['warmup']['HTTP_status_histogram_all_rows'],{'200':20})
        measured=report['phase_metrics']['measurement']['cohort'];self.assertEqual(measured['source_confirmed_expected_outcome_completion'],measured['invoked'])
        self.assertGreater(report['phase_metrics']['measurement']['HTTP_status_histogram_all_rows'].get('404',0),0)
        self.assertEqual(measured['expected_status_non_2xx'],report['phase_metrics']['measurement']['HTTP_status_histogram_all_rows']['404'])
        self.assertLess(measured['http_completion_2xx'],measured['source_confirmed_expected_outcome_completion'])
    def test_negative_route_never_available_in_success_or_warmup(self):
        journal=client.Journal(self.folder/'requests-v4.jsonl',self.enrollment,offline_identity=self.identity);self.addCleanup(journal.close)
        with self.assertRaises(ValueError):client._request(self.session(),'GET','/api/items/99',journal,block=1,browser=0,phase='measurement',slot=0)
        journal.close();other=self.folder/'other';other.mkdir();error=client.Journal(other/'requests-v4.jsonl',self.enrollment,arm='benign_error404',offline_identity=self.identity);self.addCleanup(error.close)
        with self.assertRaises(ValueError):client._request(self.session(),'GET','/api/items/99',error,block=1,browser=0,phase='warmup')
        self.assertEqual(self.records(),[])
    def test_no_posthoc_404_reclassification_of_normal_arm(self):
        self.owned=False;reservation,_=self.run_case()
        def repaint(spec):
            next(v for v in spec['expected_status_by_method_route']if v['route']=='/api/items/7')['statuses']=[404]
        with self.assertRaisesRegex(metrics.MetricsError,'no_404_repainting'):self.report(reservation,self.batch(),change=repaint)
    def test_fixture_provenance_tamper_rejected_even_with_rehashed_input(self):
        reservation,_=self.run_case();inputs=self.inputs(reservation);raw=inputs['requests-v4.jsonl'];rows=[];previous=client.sha(inputs['producer-v4.json'])
        for line in raw.splitlines():
            envelope=json.loads(line);envelope['fixture_provenance']['fixture_manifest_sha256']='0'*64;envelope['previous_sha256']=previous;encoded=client.canonical(envelope);rows.append(encoded+b'\n');previous=client.sha(encoded)
        inputs['requests-v4.jsonl']=b''.join(rows)
        with self.assertRaisesRegex(metrics.MetricsError,'chain_invalid'):self.report(reservation,inputs=inputs)
    def test_JSON_server_report_cannot_mint_typed_source_authority(self):
        reservation,_=self.run_case();batch=self.batch();inputs=self.inputs(reservation);spec=self.metrics_reservation(inputs,reservation,batch);raw=metrics.canonical(spec)
        with self.assertRaisesRegex(metrics.MetricsError,'exact_sealed'):metrics.analyze(raw,inputs,expected_reservation_raw_sha256=metrics.sha(raw),server_batch=batch.authorized_record())
    def test_body_failure_keeps_claim_but_no_completed_goodput_and_no_secrets(self):
        reservation,outcome=self.run_case(self.reservation('single_anonymous_get'),session_factory=lambda:self.session(body_failure=True))
        self.assertEqual(outcome['status'],'failed');report=self.report(reservation,self.batch());count=report['phase_metrics']['measurement']['cohort']
        self.assertEqual(count['parsed_correlation_headers'],1);self.assertEqual(count['http_completion_all_statuses'],0);self.assertEqual(count['source_confirmed_expected_outcome_completion'],0)
        raw=b'\n'.join(p.read_bytes()for p in self.folder.iterdir());self.assertNotIn(b'fixture-correct',raw);self.assertNotIn(b'password-body-must-not-be-saved',raw)
    def test_duplicate_correlation_headers_not_accepted_or_retried(self):
        reservation,outcome=self.run_case(self.reservation('single_anonymous_get'),session_factory=lambda:self.session(duplicate_header=True))
        self.assertEqual(outcome['status'],'failed');self.assertEqual(len(self.records()),1)
        report=self.report(reservation,self.batch());self.assertEqual(report['phase_metrics']['measurement']['cohort']['parsed_correlation_headers'],0)
    def test_completed_503_is_retained_as_failure_not_business_goodput(self):
        with patch.object(self.provider.journal,'append',side_effect=OSError('fixture-private-server-failure')):
            reservation,outcome=self.run_case(self.reservation('single_anonymous_get'))
        self.assertEqual(outcome['status'],'failed');self.assertEqual(len(self.sessions[0].calls),1)
        report=self.report(reservation);counts=report['phase_metrics']['measurement']['cohort']
        self.assertEqual(counts['http_completion_all_statuses'],1);self.assertEqual(counts['http_completion_2xx'],0)
        self.assertEqual(counts['parsed_correlation_headers'],0);self.assertEqual(counts['client_claimed_expected_outcome_goodput'],0)
        self.assertEqual(report['phase_metrics']['measurement']['completed_body_status_histograms']['cohort'],{'503':1})
    def test_late_body_completion_is_drain_not_steady_goodput(self):
        def factory():
            session=self.session();request=session.request
            def delayed(*args,**kwargs):
                response=request(*args,**kwargs)
                if len(session.calls)>4:
                    original=response.iter_content
                    def chunks(size):time.sleep(1.1);yield from original(size)
                    response.iter_content=chunks
                return response
            session.request=delayed;return session
        reservation,outcome=self.run_case(self.reservation(requests_per_second=1),session_factory=factory)
        self.assertEqual(outcome['status'],'completed');report=self.report(reservation,self.batch());phase=report['phase_metrics']['measurement']
        self.assertEqual(phase['cohort']['source_confirmed_expected_outcome_completion'],1)
        self.assertEqual(phase['in_steady']['source_confirmed_expected_outcome_completion'],0)
        self.assertEqual(phase['drain']['source_confirmed_expected_outcome_completion'],1)
        self.assertEqual(report['client_steady_event_rates_per_second']['source_confirmed_expected_outcome_completion'],0)
    def test_partial_tail_keeps_complete_prefix_without_claiming_whole_session(self):
        reservation,_=self.run_case(self.reservation('single_anonymous_get'))
        with(self.folder/'requests-v4.jsonl').open('ab')as stream:stream.write(b'{"partial":')
        report=self.report(reservation,self.batch())
        self.assertTrue(report['ledger_inventory']['partial_tail']);self.assertEqual(report['ledger_inventory']['complete_rows'],1)
        self.assertEqual(report['source_summary']['matched_unique_source_records'],1)
        self.assertFalse(report['private_client_custody_or_whole_benign_role_proved'])
    def test_exited_worker_cannot_hide_elapsed_overall_deadline(self):
        process=subprocess.Popen([sys.executable,'-B','-c','pass'],start_new_session=os.name=='posix')
        process.wait(timeout=5)
        result=driver.wait_bounded_worker(process,self.folder,self.reservation('single_anonymous_get'),started_monotonic=time.monotonic()-20)
        self.assertEqual(result['reason'],'overall_deadline_exceeded');self.assertTrue(result['worker_exited'])
        self.assertTrue(result['worker_group_cleanup_confirmed'])
    def test_prospective_arm_and_bounds_required(self):
        for change in({'arm':'infer_from_response'},{'steady_seconds':31.},{'wall_seconds':73.},{'requests_per_second':100}):
            with self.subTest(change=change),self.assertRaises(ValueError):driver.validate_reservation(self.reservation(**change))
        with self.assertRaises(ValueError):driver.validate_reservation(self.reservation('single_anonymous_get',arm='benign_error404'))
        with self.assertRaises(ValueError):metrics._driver_reservation(self.reservation('single_anonymous_get',arm='benign_error404'))
        no_absent=copy.deepcopy(self.enrollment);no_absent['absent_object_id']=None
        with self.assertRaises(ValueError):client.fixture_provenance(no_absent,'benign_error404')


if __name__=='__main__':unittest.main()
