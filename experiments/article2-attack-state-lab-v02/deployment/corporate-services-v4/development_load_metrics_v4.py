"""Pinned offline load accounting; HTTP completion is not successful goodput.

Fixture-bound V4 client timings remain self-reported
until independent custody review. Only an exact sealed full-series API batch
can confirm a response's source record. Such retrospective joins do not retime
either clock or establish delivery, fsync time, agent identity, benign GT or
estimator accuracy. The file CLI deliberately supplies no server authority.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path, PurePosixPath, PureWindowsPath
import re

import normal_load_client_v4 as client
import development_client_v4 as driver
import api_capture_admission_v3 as api

HERE=Path(__file__).resolve().parent
KIND='reserved_development_load_metrics_v4'
MAX_LEDGER=16*1024*1024
BASE_INPUTS={'producer-v4.json','requests-v4.jsonl','client-enrollment.json','reservation-v4.json'}
API_PROVIDER_SHA='b4447a91f178ab44e083778a9c8f29081efce5d02900508fde926fa0e98b8a72'
_MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_SHA=re.compile(r'[0-9a-f]{64}\Z')


class MetricsError(ValueError):pass
def need(value,reason):
    if not value:raise MetricsError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return client.canonical(value)
def strict(raw):
    def pairs(items):
        result={}
        for key,value in items:need(key not in result,'duplicate_metrics_member');result[key]=value
        return result
    def invalid(_):raise MetricsError('nonfinite_metrics_number')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def pin(value):need(isinstance(value,str)and _SHA.fullmatch(value),'explicit_metrics_digest_required');return value
def number(value):need(type(value)in(int,float)and math.isfinite(value)and value>=0,'finite_metrics_number_required');return float(value)
def integer(value):need(type(value)is int and value>=0,'nonnegative_exact_integer_required');return value


def _driver_reservation(value):
    """Read original Linux reservations portably on an offline Windows host."""
    fields={'schema_version','kind','run_id','driver_sha256','client_source_sha256','client_enrollment_path',
        'client_enrollment_raw_sha256','mode','requests_per_second','steady_seconds','setup_seconds','drain_seconds','wall_seconds'}|client.FIXTURE_FIELDS
    need(isinstance(value,dict)and set(value)==fields and type(value['schema_version'])is int and value['schema_version']==4 and value['kind']==driver.KIND,'original_bounded_driver_reservation_required')
    client.fixture_provenance(value,value['arm'])
    client.correlation.identifier(value['run_id']);pin(value['client_enrollment_raw_sha256'])
    need(value['driver_sha256']==driver._MODULE_SHA and value['client_source_sha256']==client.source_pins(),'original_frozen_driver_client_pins_required')
    path=value['client_enrollment_path'];need(isinstance(path,str)and any(p.is_absolute()and'..'not in p.parts for p in(PurePosixPath(path),PureWindowsPath(path))),'absolute_original_enrollment_path_required')
    setup,drain,wall=[number(value[k])for k in('setup_seconds','drain_seconds','wall_seconds')]
    need(1<=setup<=30 and .5<=drain<=10 and 1<=wall<=72,'original_driver_deadline_bounds_required')
    if value['mode']=='single_anonymous_get':
        need(value['arm']=='own_success','error_arm_requires_explicit_measurement_block')
        need(value['requests_per_second']is None and value['steady_seconds']is None and setup<=10 and setup+drain<=wall<=12,'original_single_probe_bounds_required')
    else:
        need(value['mode']=='five_browser_block'and type(value['requests_per_second'])is int and value['requests_per_second']in(1,5,20),'original_five_browser_rate_required')
        duration=number(value['steady_seconds']);need(1<=duration<=30 and wall>=setup+.5+duration+drain+1,'original_single_block_bounds_required')
    return value


def _reservation(raw,expected_raw_sha256):
    need(isinstance(raw,bytes)and 0<len(raw)<=65536 and sha(raw)==pin(expected_raw_sha256),'externally_pinned_metrics_reservation_required')
    value=strict(raw)
    fields={'schema_version','kind','analyzer_source_sha256','driver_source_sha256','client_source_sha256','input_raw_sha256',
        'expected_status_by_method_route','api_authority','server_request_start_interval_reference_epoch','fixture_provenance'}
    need(isinstance(value,dict)and set(value)==fields and type(value['schema_version'])is int and value['schema_version']==4 and value['kind']==KIND,'closed_metrics_reservation_required')
    fixture=value['fixture_provenance'];need(isinstance(fixture,dict)and set(fixture)==client.FIXTURE_FIELDS,'closed_fixture_provenance_required')
    need(client.fixture_provenance(fixture,fixture['arm'])==fixture,'root_fixture_provenance_required')
    enrolled_expected=client.expected_statuses(fixture,fixture['arm'])
    need(sha(Path(__file__).read_bytes())==_MODULE_SHA and value['analyzer_source_sha256']==_MODULE_SHA and value['driver_source_sha256']==driver._MODULE_SHA and value['client_source_sha256']==client.source_pins(),'reviewed_metrics_and_frozen_dependency_pins_required')
    inputs=value['input_raw_sha256'];need(isinstance(inputs,dict)and set(inputs)in(BASE_INPUTS,BASE_INPUTS|{'completed-01.json'}),'exact_metrics_input_inventory_required')
    for digest in inputs.values():pin(digest)
    expected=value['expected_status_by_method_route'];need(isinstance(expected,list)and len(expected)==len(enrolled_expected),'prespecified_all_route_expected_status_contract_required')
    by_route={}
    for item in expected:
        need(isinstance(item,dict)and set(item)=={'method','route','statuses'},'closed_expected_status_entry_required')
        key=(item['method'],item['route']);statuses=item['statuses']
        need(key in enrolled_expected and key not in by_route and type(statuses)is list and len(statuses)==1 and type(statuses[0])is int and statuses==[enrolled_expected[key]],'prospectively_enrolled_route_outcome_required_no_404_repainting')
        by_route[key]=frozenset(statuses)
    authority=value['api_authority']
    if authority is not None:
        need(isinstance(authority,dict)and set(authority)=={'profile_sha256','input_inventory_sha256'},'closed_API_authority_pins_required')
        for digest in authority.values():pin(digest)
    interval=value['server_request_start_interval_reference_epoch']
    if interval is not None:
        need(authority is not None and isinstance(interval,list)and len(interval)==2,'explicit_server_interval_requires_authority')
        need(number(interval[0])<number(interval[1]),'increasing_server_reference_interval_required')
    return value,by_route


def _interval(raw,original):
    if raw is None:return None
    value=strict(raw)
    fields={'block','target_requests_per_second','nominal_slots','start_monotonic_ns','finish_monotonic_ns','completed_monotonic_ns','duration_seconds','actual_sessions_opened','kind'}
    need(isinstance(value,dict)and set(value)==fields and value['kind']=='operator_control_not_observation'and value['block']==1 and type(value['block'])is int and original['mode']=='five_browser_block','original_single_completed_block_required')
    start,finish,completed=[integer(value[k])for k in('start_monotonic_ns','finish_monotonic_ns','completed_monotonic_ns')]
    integer(value['target_requests_per_second']);integer(value['nominal_slots']);integer(value['actual_sessions_opened']);number(value['duration_seconds'])
    need(start<finish<=completed and abs((finish-start)/1e9-original['steady_seconds'])<=1e-6 and value['duration_seconds']==original['steady_seconds']and value['target_requests_per_second']==original['requests_per_second']and value['nominal_slots']==math.floor(original['requests_per_second']*original['steady_seconds'])and value['actual_sessions_opened']==5,'completed_interval_differs_from_original_reservation')
    return value


def _ledger(inputs,original):
    metadata_raw=inputs['producer-v4.json'];raw=inputs['requests-v4.jsonl'];enrollment_raw=inputs['client-enrollment.json']
    enrollment=client.validate_enrollment(strict(enrollment_raw))
    fixture=client.validate_contract_binding(enrollment,original)
    need(sha(enrollment_raw)==original['client_enrollment_raw_sha256'],'original_client_enrollment_raw_pin_mismatch')
    metadata=strict(metadata_raw)
    fields={'schema_version','kind','revision','producer_id','process','source_sha256','enrollment_sha256','created_wall_ns','created_monotonic_ns','durability','private_metadata_not_model_features','server_correlation_claims_are_not_source_authentication_or_benign_intent','fixture_provenance'}
    need(isinstance(metadata,dict)and set(metadata)==fields and type(metadata['schema_version'])is int and metadata['schema_version']==4 and metadata['fixture_provenance']==fixture and metadata['kind']==client.KIND and metadata['revision']==client.REVISION and metadata['source_sha256']==client.source_pins()and metadata['enrollment_sha256']==sha(canonical(enrollment))and metadata['durability']=='fsync_each_complete_line','original_client_producer_metadata_required')
    client.correlation.identifier(metadata['producer_id']);integer(metadata['created_wall_ns']);integer(metadata['created_monotonic_ns'])
    need(isinstance(metadata['process'],dict)and metadata['private_metadata_not_model_features']is True and metadata['server_correlation_claims_are_not_source_authentication_or_benign_intent']is True,'client_metadata_claim_scope_required')
    previous=sha(metadata_raw);rows=[];slots=set();partial=bool(raw and not raw.endswith(b'\n'))
    nominal=1 if original['mode']=='single_anonymous_get'else math.floor(original['requests_per_second']*original['steady_seconds'])
    for line in raw.splitlines(keepends=True):
        if not line.endswith(b'\n'):break
        need(0<len(line)<=16384,'bounded_original_client_row_required')
        envelope=strict(line)
        need(isinstance(envelope,dict)and set(envelope)=={'schema_version','kind','producer_id','sequence','previous_sha256','request','fixture_provenance'}and type(envelope['schema_version'])is int and envelope['schema_version']==4 and envelope['fixture_provenance']==fixture and envelope['kind']==client.KIND and envelope['producer_id']==metadata['producer_id']and type(envelope['sequence'])is int and envelope['sequence']==len(rows)+1 and envelope['previous_sha256']==previous,'original_client_chain_invalid')
        row=envelope['request'];need(isinstance(row,dict)and set(row)in(client.REQUEST_FIELDS,client.SKIP_FIELDS),'closed_original_client_request_or_skip_required')
        need(type(row['block'])is int and row['block']==1 and type(row['browser'])is int and 0<=row['browser']<5 and row['phase']in{'warmup','measurement'},'single_block_client_coordinates_required')
        if original['mode']=='single_anonymous_get':
            need(not rows and set(row)==client.REQUEST_FIELDS and row['phase']=='measurement'and row['browser']==0 and row['slot']==0 and row['method']=='GET'and row['route']=='/api/session','single_probe_must_be_exact_one_anonymous_session_GET')
        if row['phase']=='measurement':
            slot=integer(row['slot']);need(slot<nominal and slot not in slots and row['browser']==slot%5,'unique_actual_measurement_slot_required');slots.add(slot)
        else:need(row['slot']is None,'warmup_has_no_measurement_slot')
        if set(row)==client.SKIP_FIELDS:
            need(row['kind']=='operator_control_not_observation'and row['phase']=='measurement'and row['result']in{'skipped_busy_slot','skipped_late_slot'}and row['status']is None,'original_skip_semantics_invalid')
            integer(row['scheduled_monotonic_ns']);integer(row['checked_monotonic_ns'])
        else:
            need(row['kind']=='operator_control_not_observation_v4'and client.request_allowed(enrollment,original['arm'],row['method'],row['route'],row['phase']),'original_fixed_request_method_route_required')
            for key in ('invoke_wall_ns','invoke_monotonic_ns','return_wall_ns','return_monotonic_ns','response_byte_count'):integer(row[key])
            for prefix in('response_headers_callback','response_headers_return','body_complete'):
                a,b=row[prefix+'_wall_ns'],row[prefix+'_monotonic_ns'];need((a is None)==(b is None),'paired_client_clock_fields_required')
                if a is not None:integer(a);integer(b)
            ordered=[row[key]for key in('invoke_monotonic_ns','response_headers_callback_monotonic_ns','response_headers_return_monotonic_ns','body_complete_monotonic_ns','return_monotonic_ns')if row[key]is not None]
            need(ordered==sorted(ordered),'client_monotonic_order_invalid')
            need(row['status']is None or type(row['status'])is int and 100<=row['status']<=599,'client_HTTP_status_invalid')
            complete=row['body_complete_monotonic_ns']is not None
            need(row['request_completion']==('body_complete'if complete else'incomplete')and row['transport_result']in{'response','transport_failure'}and(row['transport_result']!='response'or complete)and(not complete or row['status']is not None),'client_completion_semantics_invalid')
            if row['response_claim']is not None:
                client.correlation.validate_claim(row['response_claim'])
                need(row['response_claim_parse']=='parsed'and row['response_headers_callback_monotonic_ns']is not None and row['response_claim']['producer_id']==enrollment['server_producer_id']and row['response_claim']['producer_enrollment_canonical_sha256']==enrollment['producer_enrollment_canonical_sha256'],'client_claim_enrollment_or_parse_mismatch')
            else:need(row['response_claim_parse']!='parsed','parsed_client_claim_missing')
        rows.append({'client_sequence':envelope['sequence'],'client_record_sha256':sha(line[:-1]),'request':row});previous=sha(line[:-1])
    return metadata,enrollment,rows,{'complete_rows':len(rows),'partial_tail':partial,'complete_prefix_bytes':sum(len(line)for line in raw.splitlines(keepends=True)if line.endswith(b'\n')),'last_complete_record_sha256':previous,'nominal_measurement_slots':nominal,'recorded_measurement_slots':len(slots),'unrecorded_planned_slots':nominal-len(slots),'missing_rows_may_include_invoked_inflight_requests':True,'client_root_custody_or_whole_session_role_not_established_by_hash_chain':True}


def _source(batch,reservation,enrollment):
    authority=reservation['api_authority']
    if authority is None:
        need(batch is None,'unreserved_server_authority_supplied');return None
    if batch is None:return None  # Preserve client failure accounting; never invent proof.
    need(Path(api.__file__).resolve()==HERE.parent/'corporate-services-v3/api_capture_admission_v3.py'and sha(Path(api.__file__).read_bytes())==api._MODULE_SHA==API_PROVIDER_SHA and type(batch)is api.VerifiedAPIBatchV3,'exact_sealed_full_series_API_authority_required')
    value=batch.authorized_record()
    need(value['profile_sha256']==authority['profile_sha256']and value['input_inventory_sha256']==authority['input_inventory_sha256'],'server_authority_reservation_mismatch')
    need(value['source_epoch']['asset_id']=='INTERNAL'and value['source_epoch']['producer_id']==enrollment['server_producer_id'],'actual_physical_server_epoch_mismatch')
    for event in value['events']:
        claim=event['actual_claim'];client.correlation.validate_claim(claim)
        need(claim['producer_id']==enrollment['server_producer_id']and claim['producer_enrollment_canonical_sha256']==enrollment['producer_enrollment_canonical_sha256'],'verified_server_enrollment_differs_from_client')
    return value


def analyze(reservation_raw,inputs,*,expected_reservation_raw_sha256,server_batch=None):
    """Analyze exact pinned bytes; no fitting, network or source reconstruction."""
    reservation,expected=_reservation(reservation_raw,expected_reservation_raw_sha256)
    need(isinstance(inputs,dict)and set(inputs)==set(reservation['input_raw_sha256']),'metrics_input_inventory_differs')
    for name,raw in inputs.items():
        need(isinstance(raw,bytes)and len(raw)<=(MAX_LEDGER if name=='requests-v4.jsonl'else 65536)and(len(raw)>0 or name=='requests-v4.jsonl')and sha(raw)==reservation['input_raw_sha256'][name],'pinned_metrics_input_bytes_differ')
    original=_driver_reservation(strict(inputs['reservation-v4.json']));interval=_interval(inputs.get('completed-01.json'),original)
    metadata,enrollment,rows,inventory=_ledger(inputs,original)
    need(metadata['fixture_provenance']==reservation['fixture_provenance'],'reserved_fixture_provenance_differs_from_original_ledger')
    source=_source(server_batch,reservation,enrollment)
    source_by_claim={};source_matches=set();duplicate_claims=Counter(canonical(item['request']['response_claim'])for item in rows if item['request'].get('response_claim')is not None)
    if source is not None:
        for event in source['events']:
            key=canonical(event['actual_claim']);need(key not in source_by_claim,'duplicate_verified_server_claim');source_by_claim[key]=event
    measures=('invoked','headers_callback','parsed_correlation_headers','http_completion_all_statuses','http_completion_2xx','http_completion_expected_status','expected_status_non_2xx','expected_5xx_fault_completion','client_claimed_expected_outcome_goodput','source_matched_HTTP_completion','source_confirmed_expected_outcome_completion')
    groups={phase:{'cohort':Counter(),'in_steady':Counter(),'drain':Counter(),'before_steady':Counter()}for phase in('warmup','measurement')}
    statuses={phase:Counter()for phase in groups};completed_statuses={phase:{region:Counter()for region in('cohort','in_steady','drain','before_steady')}for phase in groups}
    reasons=Counter();results=[]
    def add(phase,measure,when):
        if when is None:return
        groups[phase]['cohort'][measure]+=1
        if phase=='measurement'and interval is not None:
            region='before_steady'if when<interval['start_monotonic_ns']else'in_steady'if when<interval['finish_monotonic_ns']else'drain'
            groups[phase][region][measure]+=1
    for item in rows:
        row=item['request'];phase=row['phase'];status=row['status'];statuses[phase][str(status)if status is not None else'no_status']+=1
        if set(row)==client.SKIP_FIELDS:
            reasons[row['result']]+=1;results.append({**item,'server_reconciliation':{'status':'not_invoked_scheduler_skip'}});continue
        body=row['body_complete_monotonic_ns'];parsed=row['response_claim']is not None;expected_status=status in expected[(row['method'],row['route'])]
        eligible_expected_outcome=expected_status and status<500
        reconciliation={'status':'unavailable_no_verified_server_authority'if source is None else'no_parsed_correlation_claim','source_record_matched':False}
        event=None
        if parsed and source is not None:
            key=canonical(row['response_claim']);event=source_by_claim.get(key)
            if duplicate_claims[key]>1:reconciliation['status']='ambiguous_reused_client_response_claim';event=None
            elif event is None:reconciliation['status']='parsed_claim_has_no_verified_server_record'
            elif(event['fact']['method'],event['fact']['route'])!=(row['method'],row['route']):reconciliation['status']='claim_matches_but_method_or_route_conflicts';event=None
            else:
                source_matches.add(key);fact=event['fact'];reconciliation={'status':'full_nine_field_source_record_match','source_record_matched':True,
                    'application_status':fact['status'],'client_status_matches_application_status':status==fact['status'],
                    'server_request_start_reference_epoch':fact['occurred_epoch'],'server_start_reference_interval_epoch':[event['occurred_interval_lower_epoch'],event['occurred_interval_upper_epoch']],
                    'computed_application_duration_ms':fact['latency_ms'],'source_raw_receipt_reference_epoch':event['raw_receipt_epoch'],'source_proof_complete_reference_epoch':event['proof_complete_epoch'],
                    'fsync_commit_timestamp_available':False,'response_delivery_proved':False}
        confirmed=event is not None and reconciliation['source_record_matched'];agrees=confirmed and status==event['fact']['status']
        for measure,when in(('invoked',row['invoke_monotonic_ns']),('headers_callback',row['response_headers_callback_monotonic_ns']),
            ('parsed_correlation_headers',row['response_headers_return_monotonic_ns']if parsed else None),('http_completion_all_statuses',body),
            ('http_completion_2xx',body if status is not None and 200<=status<300 else None),('http_completion_expected_status',body if expected_status else None),
            ('expected_status_non_2xx',body if expected_status and not 200<=status<300 else None),
            ('expected_5xx_fault_completion',body if expected_status and status>=500 else None),
            ('client_claimed_expected_outcome_goodput',body if eligible_expected_outcome and parsed else None),
            ('source_matched_HTTP_completion',body if confirmed else None),('source_confirmed_expected_outcome_completion',body if eligible_expected_outcome and parsed and agrees else None)):
            add(phase,measure,when)
        if body is not None:
            completed_statuses[phase]['cohort'][str(status)]+=1
            if phase=='measurement'and interval is not None:
                region='before_steady'if body<interval['start_monotonic_ns']else'in_steady'if body<interval['finish_monotonic_ns']else'drain'
                completed_statuses[phase][region][str(status)]+=1
        if row['transport_result']!='response':reasons['transport_failure']+=1
        if not parsed:reasons['no_parsed_correlation_claim']+=1
        if confirmed and not agrees:reasons['client_status_differs_from_computed_application_status']+=1
        reasons[reconciliation['status']]+=1
        results.append({**item,'expected_status_contract_match':expected_status,'expected_5xx_fault_is_not_goodput':expected_status and status>=500,'server_reconciliation':reconciliation})
    phase_results={}
    for phase,regions in groups.items():
        phase_results[phase]={region:{measure:counts[measure]for measure in measures}for region,counts in regions.items()}
        phase_results[phase]['HTTP_status_histogram_all_rows']=dict(statuses[phase])
        phase_results[phase]['completed_body_status_histograms']={region:dict(counts)for region,counts in completed_statuses[phase].items()}
    duration=(interval['finish_monotonic_ns']-interval['start_monotonic_ns'])/1e9 if interval else None
    rates={measure:groups['measurement']['in_steady'][measure]/duration for measure in measures}if duration else None
    source_report={'status':'unavailable_expected_sealed_batch_missing'if reservation['api_authority']is not None else'unavailable_no_verified_server_authority'}
    if source is not None:
        source_report={'status':'exact_sealed_full_series_API_batch','profile_sha256':source['profile_sha256'],'input_inventory_sha256':source['input_inventory_sha256'],
            'physical_source_epoch':source['source_epoch'],'reference_clock_id':source['reference_clock_id'],'verified_total_journal_records':source['all_record_count'],
            'verified_session_bearing_records':len(source['events']),'verified_sessionless_records':source['sessionless_record_count'],'matched_unique_source_records':len(source_matches),
            'unmatched_session_bearing_source_records':len(source['events'])-len(source_matches),'sessionless_record_times_and_statuses':'not_exposed_by_current_sealed_batch_retained_as_unassigned_count',
            'fsync_commit_timestamp_or_commit_rate':None,'commit_rate_status':'not_available_in_source_contract','source_records_are_application_results_not_HTTP_delivery':True}
        source_report['verified_session_bearing_application_status_histogram']=dict(Counter(str(event['fact']['status'])for event in source['events']))
        source_report['verified_records']=[{'actual_claim':event['actual_claim'],'method':event['fact']['method'],'route':event['fact']['route'],
            'computed_application_status':event['fact']['status'],'computed_application_duration_ms':event['fact']['latency_ms'],
            'server_request_start_reference_interval_epoch':[event['occurred_interval_lower_epoch'],event['occurred_interval_upper_epoch']],
            'raw_receipt_reference_epoch':event['raw_receipt_epoch'],'proof_complete_reference_epoch':event['proof_complete_epoch'],
            'matched_to_unique_client_claim':canonical(event['actual_claim'])in source_matches}for event in source['events']]
        server_interval=reservation['server_request_start_interval_reference_epoch']
        if server_interval is not None:
            lo,hi=server_interval;definite=0;boundary=0
            for event in source['events']:
                a,b=event['occurred_interval_lower_epoch'],event['occurred_interval_upper_epoch']
                if lo<=a and b<hi:definite+=1
                elif b>=lo and a<hi:boundary+=1
            source_report['server_request_start_window']={'reference_interval_epoch':server_interval,'definitely_inside_verified_session_bearing_starts':definite,
                'boundary_ambiguous_session_bearing_starts':boundary,'observed_definite_starts_per_reserved_reference_second':definite/(hi-lo),
                'complete_all_request_rate_available':False,'true_server_request_start_rate':None,
                'complete_exposure_status':'current_sealed_batch_validates_event_clock_scopes_but_does_not_expose_continuous_reserved_interval_coverage_or_sessionless_times',
                'clock_semantics':'independently_verified_INTERNAL_to_reference_mapping_from_batch; descriptive observed count normalization only; no client alignment inferred'}
    return {'schema_version':4,'kind':'offline_development_load_metrics_v4','analyzer_sha256':_MODULE_SHA,'reservation_raw_sha256':sha(reservation_raw),
        'fixture_provenance':metadata['fixture_provenance'],'fixture_or_contract_arm_is_not_model_input_or_GT':True,
        'input_raw_sha256':reservation['input_raw_sha256'],'original_run_id':original['run_id'],'client_producer_id':metadata['producer_id'],'client_process_claim':metadata['process'],
        'expected_status_by_method_route':reservation['expected_status_by_method_route'],'ledger_inventory':inventory,'completed_interval':interval,'phase_metrics':phase_results,
        'offered_measurement_slots':inventory['nominal_measurement_slots'],'offered_target_RPS':original['requests_per_second'],
        'client_steady_event_rates_per_second':rates,'client_steady_rate_anchor':'each corresponding CLIENT monotonic timestamp in[start,finish); parsed claim uses headers-return upper bound',
        'source_confirmed_rate_semantics':'retrospective client-anchored server-confirmed expected response completion rate, not server commit/sec or proof availability at response time',
        'all_status_body_completion_is_HTTP_completion_not_goodput':True,'source_summary':source_report,'accounting_reasons':dict(reasons),'requests_and_skips':results,
        'goodput_excludes_all_5xx_even_if_prespecified_expected':True,'goodput_expected_denial_semantics':'only the prospectively enrolled benign_error404 detail is an expected negative control outcome; its completions remain separate from 2xx business responses',
        'cross_clock_latency':{'status':'unavailable_no_independently_admitted_USERS_clock_scope','value':None,'IDs_never_used_to_fit_or_shift_clocks':True},
        'private_client_custody_or_whole_benign_role_proved':False,'model_fit_or_estimator_accuracy_or_enterprise_transfer_claimed':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--reservation',required=True,type=Path);parser.add_argument('--reservation-raw-sha256',required=True)
    parser.add_argument('--input-directory',required=True,type=Path);parser.add_argument('--output',required=True,type=Path);args=parser.parse_args()
    def read(path,maximum):
        with path.open('rb')as stream:value=stream.read(maximum+1)
        need(len(value)<=maximum,'file_metrics_input_exceeds_bound');return value
    raw=read(args.reservation,65536);reservation,_=_reservation(raw,args.reservation_raw_sha256)
    need(reservation['api_authority']is None,'file_CLI_cannot_mint_verified_server_authority_use_typed_inprocess_factory')
    inputs={name:read(args.input_directory/name,MAX_LEDGER if name=='requests-v4.jsonl'else 65536)for name in reservation['input_raw_sha256']}
    result=analyze(raw,inputs,expected_reservation_raw_sha256=args.reservation_raw_sha256)
    with args.output.open('xb')as stream:stream.write(canonical(result)+b'\n')


if __name__=='__main__':main()
