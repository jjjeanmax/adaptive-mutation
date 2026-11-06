"""Offline client/source fixtures, including one serialized WSGI application.

Signed source bytes are genuine software output. Root PID/FD/clock custody is
the existing constructed boundary fixture, never a guest/corporate measurement.
"""
import copy
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(__file__).resolve().parent));sys.path.insert(0,str(LAB/'deployment/corporate-services-v3'))
import test_api_capture_admission_v3 as source_fixtures
import test_request_response_correlation_v3 as response_fixtures
import development_load_metrics_v3 as metrics
import development_client_v3 as driver


class DevelopmentLoadMetricsV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):source_fixtures.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):source_fixtures.APICaptureAdmissionV3Tests.tearDownClass()
    def setUp(self):
        self.provider=source_fixtures.APICaptureAdmissionV3Tests('runTest');self.provider.setUp();self.addCleanup(self.provider.doCleanups)
        self.folder=self.provider.folder/'client';self.folder.mkdir();self.gate=threading.Lock();self.sessions=[]
        self.enrollment={'schema_version':1,'kind':'root_pinned_normal_client_correlation_v2','source_sha256':metrics.client.source_pins(),
            'server_producer_id':self.provider.fixture.meta['producer_id'],'producer_enrollment_canonical_sha256':metrics.sha(metrics.canonical(self.provider.metadata)),
            'own_principal':'qa_a','credentials_file':'/home/lab02/.config/lab02-corporate-cohort-v3/fixture/own.json','target':metrics.client.TARGET,'ca_sha256':'a'*64}
        self.enrollment_raw=metrics.canonical(self.enrollment)+b'\n'
        self.identity={'boot_id':str(uuid.uuid4()),'pid':321,'start_ticks':12,'executable':'explicit-software-fixture','executable_sha256':'b'*64,'argv_sha256':'c'*64}
    def original(self,mode='single_anonymous_get',**changes):
        value={'schema_version':3,'kind':driver.KIND,'run_id':str(uuid.uuid4()),'driver_sha256':driver._MODULE_SHA,'client_source_sha256':metrics.client.source_pins(),
            'client_enrollment_path':'/etc/lab02-normal-client-v2/own-enrollment.json','client_enrollment_raw_sha256':metrics.sha(self.enrollment_raw),
            'mode':mode,'requests_per_second':None,'steady_seconds':None,'setup_seconds':5.,'drain_seconds':1.,'wall_seconds':7.}
        if mode=='five_browser_block':value.update(requests_per_second=20,steady_seconds=1.,wall_seconds=9.)
        value.update(changes);return value
    def session(self,*,body_delay=0.,status_override=None):
        outer=self
        class Session:
            def __init__(self):self.cookie=None;self.calls=0
            def __enter__(self):return self
            def __exit__(self,*_):self.close()
            def close(self):pass
            def request(self,method,url,**options):
                # Queue through one application execution boundary, matching
                # deployed single-WSGI semantics; no threaded-app false failures.
                with outer.gate:
                    result=outer.provider.fixture.request(url.removeprefix(metrics.client.TARGET),method=method,body=options.get('json'),cookie=self.cookie)
                    self.cookie=result.get('cookie',self.cookie);self.calls+=1
                response=response_fixtures.ClientResponse(result)
                if status_override is not None:response.status_code=status_override
                if body_delay:
                    original=response.iter_content
                    def delayed(size):time.sleep(body_delay);yield from original(size)
                    response.iter_content=delayed
                for hook in options['hooks']['response']:hook(response)
                return response
        value=Session();self.sessions.append(value);return value
    def run_driver(self,original=None,**options):
        original=self.original()if original is None else original
        # Linux paths are validated on Linux in deployment. The unchanged
        # driver's private fixture seam on Windows uses an absolute temp path;
        # the original saved reservation remains the real POSIX shape offline.
        fixture=copy.deepcopy(original);fixture['client_enrollment_path']=str(self.folder/'root-enrollment.json')
        result=driver.run_worker_case(fixture,self.enrollment,{'explicit':'offline'},self.folder,offline_identity=self.identity,
            session_factory=options.get('session_factory',self.session),password_provider=lambda _:'fixture-correct',gate_override=lambda *_:None)
        return original,result
    def inputs(self,original):
        value={'producer-v2.json':(self.folder/'producer-v2.json').read_bytes(),'requests-v2.jsonl':(self.folder/'requests-v2.jsonl').read_bytes(),
            'client-enrollment.json':self.enrollment_raw,'reservation-v3.json':metrics.canonical(original)+b'\n'}
        completed=self.folder/'completed-01.json'
        if completed.exists():value['completed-01.json']=completed.read_bytes()
        return value
    def reservation(self,inputs,batch=None,*,statuses=None,server_interval=None):
        authority=None if batch is None else {key:batch.authorized_record()[key]for key in('profile_sha256','input_inventory_sha256')}
        return {'schema_version':3,'kind':metrics.KIND,'analyzer_source_sha256':metrics._MODULE_SHA,'driver_source_sha256':driver._MODULE_SHA,
            'client_source_sha256':metrics.client.source_pins(),'input_raw_sha256':{k:metrics.sha(v)for k,v in inputs.items()},
            'expected_status_by_method_route':[{'method':m,'route':r,'statuses':(statuses or{}).get((m,r),[200])}for m,r in sorted(metrics.EXPECTED_ROUTES)],
            'api_authority':authority,'server_request_start_interval_reference_epoch':server_interval}
    def analyze(self,inputs,batch=None,**options):
        reservation=self.reservation(inputs,batch,**options);raw=metrics.canonical(reservation)
        return metrics.analyze(raw,inputs,expected_reservation_raw_sha256=metrics.sha(raw),server_batch=batch)
    def batch(self):
        enrolled=self.provider.enrollment();return self.provider.batch(enrolled)
    def rewrite(self,inputs,change):
        value=copy.deepcopy(inputs);previous=metrics.sha(value['producer-v2.json']);rows=[]
        for index,line in enumerate(value['requests-v2.jsonl'].splitlines()):
            envelope=json.loads(line);change(envelope['request'],index);envelope['previous_sha256']=previous
            raw=metrics.canonical(envelope);rows.append(raw+b'\n');previous=metrics.sha(raw)
        value['requests-v2.jsonl']=b''.join(rows);return value
    def test_global_twenty_RPS_target_reconciles_observed_calls_and_client_rate(self):
        original,result=self.run_driver(self.original('five_browser_block'));self.assertEqual(result['status'],'completed')
        report=self.analyze(self.inputs(original),self.batch(),server_interval=[100.,102.])
        measured=report['phase_metrics']['measurement'];invoked=measured['cohort']['invoked']
        self.assertGreater(invoked,0);self.assertLessEqual(invoked,20)
        self.assertEqual(report['offered_measurement_slots'],20);self.assertEqual(report['ledger_inventory']['recorded_measurement_slots'],20)
        self.assertEqual(measured['cohort']['http_completion_all_statuses'],invoked)
        self.assertEqual(measured['cohort']['client_claimed_expected_outcome_goodput'],invoked)
        self.assertEqual(measured['cohort']['source_confirmed_expected_outcome_completion'],invoked)
        interval=report['completed_interval'];inside=sum(item['request']['phase']=='measurement'and item['request'].get('body_complete_monotonic_ns')is not None and interval['start_monotonic_ns']<=item['request']['body_complete_monotonic_ns']<interval['finish_monotonic_ns']for item in report['requests_and_skips'])
        self.assertEqual(report['client_steady_event_rates_per_second']['source_confirmed_expected_outcome_completion'],inside/interval['duration_seconds'])
        self.assertEqual(report['source_summary']['matched_unique_source_records'],15+invoked)
        self.assertIsNone(report['source_summary']['fsync_commit_timestamp_or_commit_rate'])
        self.assertIsNone(report['cross_clock_latency']['value'])
        self.assertFalse(report['source_summary']['server_request_start_window']['complete_all_request_rate_available'])
    def test_delayed_commit_failure_accounts_all_observed_503_bodies_as_zero_goodput(self):
        original_append=self.provider.journal.append;failed=False
        def delayed_failure(name,row):
            nonlocal failed
            if row['sequence']<=15:return original_append(name,row)
            if not failed:time.sleep(.06);failed=True
            raise OSError('explicit-software-delayed-commit-failure')
        with patch.object(self.provider.journal,'append',side_effect=delayed_failure):
            original,result=self.run_driver(self.original('five_browser_block'))
        self.assertEqual(result['status'],'completed')  # Frozen driver completion is not goodput.
        report=self.analyze(self.inputs(original));counts=report['phase_metrics']['measurement']['cohort']
        invoked=counts['invoked'];self.assertGreater(invoked,0);self.assertLessEqual(invoked,20)
        self.assertEqual(report['offered_measurement_slots'],20);self.assertEqual(report['ledger_inventory']['recorded_measurement_slots'],20)
        self.assertEqual(counts['http_completion_all_statuses'],invoked)
        self.assertEqual(counts['parsed_correlation_headers'],0);self.assertEqual(counts['http_completion_2xx'],0)
        self.assertEqual(counts['client_claimed_expected_outcome_goodput'],0)
        self.assertEqual(report['phase_metrics']['measurement']['completed_body_status_histograms']['cohort'],{'503':invoked})
        self.assertEqual(report['accounting_reasons']['no_parsed_correlation_claim'],invoked)
    def test_delayed_body_is_retained_in_drain_not_in_steady_goodput(self):
        def factory():
            session=self.session();request=session.request
            def delayed(*args,**kwargs):
                response=request(*args,**kwargs)
                if session.calls>3:
                    content=response.iter_content
                    def chunks(size):time.sleep(1.1);yield from content(size)
                    response.iter_content=chunks
                return response
            session.request=delayed;return session
        original,result=self.run_driver(self.original('five_browser_block',requests_per_second=1),session_factory=factory)
        self.assertEqual(result['status'],'completed');report=self.analyze(self.inputs(original),self.batch())
        phase=report['phase_metrics']['measurement']
        self.assertEqual(phase['cohort']['source_confirmed_expected_outcome_completion'],1)
        self.assertEqual(phase['in_steady']['source_confirmed_expected_outcome_completion'],0)
        self.assertEqual(phase['drain']['source_confirmed_expected_outcome_completion'],1)
    def test_expected_401_is_not_2xx_and_can_be_source_confirmed(self):
        original=self.original('five_browser_block',requests_per_second=1)
        journal=metrics.client.Journal(self.folder/'requests-v2.jsonl',self.enrollment,offline_identity=self.identity)
        self.addCleanup(journal.close)
        metrics.client._request(self.session(),'GET','/api/items',journal,block=1,browser=0,phase='measurement',slot=0);journal.close()
        report=self.analyze(self.inputs(original),self.batch(),statuses={('GET','/api/items'):[401]})
        counts=report['phase_metrics']['measurement']['cohort']
        self.assertEqual(counts['http_completion_2xx'],0);self.assertEqual(counts['expected_status_non_2xx'],1)
        self.assertEqual(counts['source_confirmed_expected_outcome_completion'],1)
    def test_status_rewrite_retains_source_match_without_confirming_expected_outcome(self):
        original,_=self.run_driver(session_factory=lambda:self.session(status_override=503))
        report=self.analyze(self.inputs(original),self.batch(),statuses={('GET','/api/session'):[503]})
        counts=report['phase_metrics']['measurement']['cohort']
        self.assertEqual(counts['client_claimed_expected_outcome_goodput'],0)
        self.assertEqual(counts['expected_5xx_fault_completion'],1)
        self.assertEqual(counts['source_matched_HTTP_completion'],1)
        self.assertEqual(counts['source_confirmed_expected_outcome_completion'],0)
        self.assertEqual(report['accounting_reasons']['client_status_differs_from_computed_application_status'],1)
    def test_genuine_computed_503_with_verified_claim_is_still_fault_not_goodput(self):
        original=self.original('five_browser_block',requests_per_second=1)
        journal=metrics.client.Journal(self.folder/'requests-v2.jsonl',self.enrollment,offline_identity=self.identity);self.addCleanup(journal.close)
        session=self.session()
        metrics.client._request(session,'GET','/api/session',journal,block=1,browser=0,phase='warmup')
        metrics.client._request(session,'POST','/api/login',journal,block=1,browser=0,phase='warmup',body={'username':'qa_a','password':'fixture-correct'})
        with patch.object(self.provider.fixture.store,'items',side_effect=RuntimeError('explicit-store-unavailable-fixture')):
            metrics.client._request(session,'GET','/api/items',journal,block=1,browser=0,phase='measurement',slot=0)
        journal.close();report=self.analyze(self.inputs(original),self.batch(),statuses={('GET','/api/items'):[503]})
        counts=report['phase_metrics']['measurement']['cohort']
        self.assertEqual(counts['http_completion_all_statuses'],1);self.assertEqual(counts['parsed_correlation_headers'],1)
        self.assertEqual(counts['source_matched_HTTP_completion'],1);self.assertEqual(counts['expected_5xx_fault_completion'],1)
        self.assertEqual(counts['client_claimed_expected_outcome_goodput'],0);self.assertEqual(counts['source_confirmed_expected_outcome_completion'],0)
    def test_full_claim_join_refuses_session_swap(self):
        original,_=self.run_driver();inputs=self.inputs(original);batch=self.batch()
        changed=self.rewrite(inputs,lambda row,index:row['response_claim'].__setitem__('server_session_id',str(uuid.uuid4())))
        report=self.analyze(changed,batch);self.assertEqual(report['phase_metrics']['measurement']['cohort']['source_matched_HTTP_completion'],0)
        self.assertEqual(report['accounting_reasons']['parsed_claim_has_no_verified_server_record'],1)
    def test_reused_claim_cannot_confirm_two_completed_requests(self):
        original,result=self.run_driver(self.original('five_browser_block',requests_per_second=1))
        self.assertEqual(result['status'],'completed');inputs=self.inputs(original);rows=[json.loads(line)['request']for line in inputs['requests-v2.jsonl'].splitlines()]
        first=next(row for row in rows if row['phase']=='warmup'and row['browser']==0 and row['route']=='/api/items')
        changed=self.rewrite(inputs,lambda row,index:row.__setitem__('response_claim',copy.deepcopy(first['response_claim']))if row['phase']=='measurement'else None)
        report=self.analyze(changed,self.batch())
        self.assertEqual(report['accounting_reasons']['ambiguous_reused_client_response_claim'],2)
        self.assertEqual(report['phase_metrics']['measurement']['cohort']['client_claimed_expected_outcome_goodput'],1)
        self.assertEqual(report['phase_metrics']['measurement']['cohort']['source_confirmed_expected_outcome_completion'],0)
    def test_probe_route_cannot_be_reinterpreted(self):
        original,_=self.run_driver();inputs=self.inputs(original)
        changed=self.rewrite(inputs,lambda row,index:row.__setitem__('route','/api/items'))
        with self.assertRaisesRegex(metrics.MetricsError,'single_probe_must'):self.analyze(changed)
    def test_unmatched_server_and_sessionless_records_remain_explicit(self):
        original,_=self.run_driver();self.provider.fixture.request('/healthz');self.provider.fixture.request('/api/session')
        report=self.analyze(self.inputs(original),self.batch())
        self.assertEqual(report['source_summary']['verified_total_journal_records'],3)
        self.assertEqual(report['source_summary']['verified_sessionless_records'],1)
        self.assertEqual(report['source_summary']['unmatched_session_bearing_source_records'],1)
        self.assertEqual(len(report['source_summary']['verified_records']),2)
    def test_arbitrary_server_dict_or_diagnostic_cannot_mint_authority(self):
        original,_=self.run_driver();inputs=self.inputs(original);batch=self.batch();reservation=self.reservation(inputs,batch);raw=metrics.canonical(reservation)
        for untrusted in(batch.authorized_record(),object()):
            with self.subTest(kind=type(untrusted).__name__),self.assertRaisesRegex(metrics.MetricsError,'sealed_full_series'):
                metrics.analyze(raw,inputs,expected_reservation_raw_sha256=metrics.sha(raw),server_batch=untrusted)
        report=metrics.analyze(raw,inputs,expected_reservation_raw_sha256=metrics.sha(raw))
        self.assertEqual(report['source_summary']['status'],'unavailable_expected_sealed_batch_missing')
        self.assertEqual(report['phase_metrics']['measurement']['cohort']['http_completion_all_statuses'],1)
    def test_corrupt_chain_input_pin_and_expected_status_contract_are_refused(self):
        original,_=self.run_driver();inputs=self.inputs(original);reservation=self.reservation(inputs);raw=metrics.canonical(reservation)
        changed=copy.deepcopy(inputs);changed['requests-v2.jsonl']+=b' '
        with self.assertRaisesRegex(metrics.MetricsError,'input_bytes_differ'):metrics.analyze(raw,changed,expected_reservation_raw_sha256=metrics.sha(raw))
        changed=copy.deepcopy(inputs);row=json.loads(changed['requests-v2.jsonl']);row['previous_sha256']='0'*64;changed['requests-v2.jsonl']=metrics.canonical(row)+b'\n'
        with self.assertRaisesRegex(metrics.MetricsError,'chain_invalid'):self.analyze(changed)
        reservation['expected_status_by_method_route'][0]['statuses']=[200,200];raw=metrics.canonical(reservation)
        with self.assertRaisesRegex(metrics.MetricsError,'unique_fixed_route'):metrics.analyze(raw,inputs,expected_reservation_raw_sha256=metrics.sha(raw))
    def test_partial_tail_preserves_completed_prefix_and_does_not_prove_closed_run(self):
        original,_=self.run_driver();inputs=self.inputs(original);inputs['requests-v2.jsonl']+=b'{"partial":'
        report=self.analyze(inputs)
        self.assertTrue(report['ledger_inventory']['partial_tail']);self.assertEqual(report['ledger_inventory']['complete_rows'],1)
        self.assertTrue(report['ledger_inventory']['missing_rows_may_include_invoked_inflight_requests'])
        self.assertFalse(report['private_client_custody_or_whole_benign_role_proved'])
    def test_file_CLI_writes_client_only_report_without_forging_server_authority(self):
        original,_=self.run_driver();inputs=self.inputs(original);reservation=self.reservation(inputs);raw=metrics.canonical(reservation)
        for name,value in inputs.items():
            path=self.folder/name
            if not path.exists():path.write_bytes(value)
        config=self.folder/'metrics-reservation.json';config.write_bytes(raw);output=self.folder/'metrics-report.json'
        argv=['metrics','--reservation',str(config),'--reservation-raw-sha256',metrics.sha(raw),'--input-directory',str(self.folder),'--output',str(output)]
        with patch.object(sys,'argv',argv):metrics.main()
        report=json.loads(output.read_bytes());self.assertEqual(report['phase_metrics']['measurement']['cohort']['http_completion_all_statuses'],1)
        self.assertEqual(report['source_summary']['status'],'unavailable_no_verified_server_authority')


if __name__=='__main__':unittest.main()
