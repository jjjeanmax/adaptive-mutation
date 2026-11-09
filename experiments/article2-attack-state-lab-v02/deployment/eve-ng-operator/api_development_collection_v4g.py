"""Prospective irregular API opportunities over unchanged F/V3 source proof.

New G scheduling/accounting is not an F or native-J capability alias. Forty
nominal opportunities contain bootstrap0. Only actual reads have dense capture
and post-clock query IDs. This prototype has no default execution entrypoint.
"""
from __future__ import annotations
import ast,base64,copy,hashlib,json,math,re,time,uuid
from concurrent.futures import ThreadPoolExecutor,TimeoutError as FutureTimeout
from dataclasses import asdict,dataclass,fields,replace
from pathlib import Path
import api_development_collection_v4f as F

MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
PARENT_F_SHA='7d3a1ecd2ed97baa0d270cad9abb7bc142e54976da7a3fbbb299ff4eb8b91bb7'
CONTRACT_SHA='934a79a00fcf701de228f9c262845fbfaee5fdd7ed052b4f36c99b47ab34e877'
COMPLETE='complete_API_V4g_irregular_acquisition_pending_independent_verification'
PARTIAL='partial_API_V4g_terminal_missing_late_or_clock_pending_no_full_horizon'
canonical,durable_write,require,sha=F.canonical,F.durable_write,F.require,F.sha
ActualClockChannel=F.ActualClockChannel

def _parent():
    require(sha(Path(F.__file__).read_bytes())==PARENT_F_SHA,'G_unchanged_F_source_proof_helpers_required')
    return F

def _epoch(value):
    require(type(value)in(int,float)and math.isfinite(value)and value>=0,'G_finite_nonnegative_clock_required')
    return float(value)

def _json(path,value):durable_write(path,canonical(value)+b'\n')

@dataclass(frozen=True)
class CollectionPolicyV4g:
    schema_version:int=4
    kind:str='prospective_API_bounded_irregular_opportunity_collection_v4g'
    parent_F_module_sha256:str=PARENT_F_SHA
    prospective_contract_sha256:str=CONTRACT_SHA
    nominal_opportunities:int=40
    poll_period_seconds:float=2.
    maximum_start_jitter_seconds:float=.25
    pre_clock_samples:int=2
    maximum_clock_capsules:int=41
    deferral_rule:str='complete_monotone_RTT_only_next_actual_scheduled_capture'
    maximum_clock_RTT_seconds:float=.25
    maximum_wall_QPC_difference_seconds:float=.05
    nominal_slot_envelope_seconds:int=80
    uniform_quality_handoff_seconds:float=2.25
    client_wall_seconds:int=60
    minimum_READY_extra_margin_seconds:float=5.
    launch_budget_seconds:int=5
    READY_minimum_remaining_seconds:int=70
    post_owner_launch_minimum_remaining_seconds:int=65
    owner_barrier_seconds:int=10
    owner_release_minimum_remaining_seconds:int=49
    max_total_events:int=10000
    max_series_bytes:int=128*1024*1024
    max_artifact_bytes:int=272*1024*1024

    def validate(self):
        expected=asdict(CollectionPolicyV4g())
        require(asdict(self)==expected and all(type(v)is type(expected[k])for k,v in asdict(self).items()),
                'G_changed_schedule_or_hard_limit_requires_new_policy')
        require(self.pre_clock_samples+self.nominal_opportunities<=63 and
                self.maximum_clock_capsules==self.nominal_opportunities+1,'G_unchanged_clock_capacity_required')
        return self

    @classmethod
    def from_bytes(cls,raw,expected_sha256):
        require(type(raw)is bytes and sha(raw)==expected_sha256,'G_prospective_policy_pin_changed')
        value=json.loads(raw);require(set(value)==set(asdict(cls())),'G_closed_policy_required')
        return cls(**value).validate()

@dataclass(frozen=True)
class CollectionConfigV4g(F.CollectionConfigV4f):
    callback_operator_sha256:str|None=None

    def validate(self):
        super().validate()
        require(self.callback_operator_sha256 is None or(type(self.callback_operator_sha256)is str and
                re.fullmatch('[0-9a-f]{64}',self.callback_operator_sha256)),
                'G_externally_reserved_callback_operator_pin_required')
        return self

@dataclass(frozen=True)
class ComponentCollectionConfigV4g(CollectionConfigV4g):
    component_id:str=''
    capture_root_id:str=''
    provenance_kind:str='prospective_DEV_component_API_G_acquisition_not_state_or_GT'

    def validate(self):
        for value in (self.component_id,self.capture_root_id):
            require(type(value)is str and str(uuid.UUID(value))==value and uuid.UUID(value).int>0,
                    'G_canonical_component_and_capture_UUIDs_required')
        require(self.run_id==self.capture_root_id and self.planned_arm_label=='component-'+self.component_id,
                'G_fixed_component_capture_binding_required')
        require(self.provenance_kind=='prospective_DEV_component_API_G_acquisition_not_state_or_GT'and
                self.reference_clock_id=='Windows-GetSystemTimePreciseAsFileTime-DEV-V4',
                'G_explicit_DEV_component_provenance_and_clock_required')
        # Exactly the historical component guard pattern: reuse all capacity
        # route, pin, address and producer validation on a temporary copy. The
        # original component label is always saved in reservation/READY; the
        # validation-only capacity label is never collected or sent to owner.
        CollectionConfigV4g.validate(replace(self,planned_arm_label='own-1'))
        return self

def configuration_from_record(value):
    require(type(value)is dict,'G_closed_configuration_record_required')
    classes=(CollectionConfigV4g,ComponentCollectionConfigV4g)
    selected=[cls for cls in classes if set(value)=={f.name for f in fields(cls)}]
    require(len(selected)==1 and type(value['route'])is list and type(value['prior_producer_ids'])is list,
            'G_exact_capacity_or_component_configuration_schema_required')
    return selected[0](**{**value,'route':tuple(value['route']),
        'prior_producer_ids':tuple(value['prior_producer_ids'])}).validate()

@dataclass(frozen=True)
class CollectionOutcomeV4g:
    directory:Path
    status:str
    artifact_inventory_sha256:str
    admission_inventory_sha256:str|None
    profile_sha256:str
    source_receipt_sha256:str

class OpportunityLedgerV4g:
    def __init__(self,anchor_monotonic,anchor_epoch):
        self.anchor=_epoch(anchor_monotonic);self.epoch=_epoch(anchor_epoch);self.records=[]
    def claim(self,slot,now,wall,index):
        require(type(slot)is int and slot==len(self.records)and 0<=slot<40,'G_monotone_nominal_slot_required')
        now,wall=_epoch(now),_epoch(wall);due=self.anchor+2*slot
        require(now>=due,'G_no_early_opportunity_claim')
        claimed=now<=due+.25
        row={'nominal_slot_index':slot,'due_reference_epoch':self.epoch+2*slot,
             'due_monotonic_seconds':due,'decision_reference_epoch':wall,
             'decision_monotonic_seconds':now,'actual_capture_index':index if claimed else None,
             'status':'dispatched'if claimed else'skipped_expired_opportunity',
             'reason':None if claimed else'previous_source_clock_or_control_handoff_occupied_slot'}
        self.records.append(row);return claimed
    def finish_after_HOLD(self,now,wall):
        for slot in range(len(self.records),40):
            self.records.append({'nominal_slot_index':slot,'due_reference_epoch':self.epoch+2*slot,
                'due_monotonic_seconds':self.anchor+2*slot,'decision_reference_epoch':_epoch(wall),
                'decision_monotonic_seconds':_epoch(now),'actual_capture_index':None,
                'status':'not_attempted_after_HARD_HOLD','reason':'prior_HARD_HOLD_no_retry'})

def _callback_envelope(value,ready,config):
    """Public provenance only. It is not process, post65 or HTTP exit authority."""
    fields={'schema_version','kind','operator_sha256','run_id','profile_sha256',
            'source_receipt_sha256','ready_canonical_sha256','control_receipt'}
    require(type(value)is dict and set(value)==fields and type(value['schema_version'])is int and
            value['schema_version']==1 and value['kind']=='API_G_source_first_horizon_control_outcome_v1'and
            value['operator_sha256']==config.callback_operator_sha256 and value['run_id']==config.run_id and
            value['profile_sha256']==ready['profile_sha256']and
            value['source_receipt_sha256']==ready['source_receipt_sha256']and
            value['ready_canonical_sha256']==sha(canonical(ready)),
            'G_exact_reserved_outer_callback_provenance_required')
    ref=value['control_receipt']
    require(type(ref)is dict and set(ref)=={'path','sha256_raw'}and type(ref['path'])is str and
            0<len(ref['path'])<=2048 and type(ref['sha256_raw'])is str and re.fullmatch('[0-9a-f]{64}',ref['sha256_raw']),
            'G_bounded_outer_control_receipt_ref_required')
    return value

def _open_prefix(api,series,entries,capsules,enrollment,profile_sha):
    """Only the unchanged genuine V3 factory grants source authority."""
    files={'profile.json':(series.directory/'profile.json').read_bytes(),
           'acquisition-series.json':api.canonical({'schema_version':3,
            'kind':'durable_root_api_v3_acquisition_series','profile_sha256':profile_sha,'entries':entries})+b'\n'}
    for entry in entries:
        for name in(entry['capture'],entry['receipt'],'entry-%05d.json'%entry['sequence']):
            files[name]=(series.directory/name).read_bytes()
    inventory={name:sha(raw)for name,raw in files.items()}
    for ordinal,pair in enumerate(capsules):
        names=('clock.json','clock-receipt.json')if ordinal==0 else(
            'clock-extra-%04d.json'%ordinal,'clock-receipt-extra-%04d.json'%ordinal)
        inventory.update({name:sha(raw)for name,raw in zip(names,pair)})
    return api.verify_api_capture_series_v3(files,*capsules[0],enrollment,
        expected_input_inventory_sha256=sha(api.canonical(inventory)),additional_clock_pairs=capsules[1:])

def collect_api_development_v4g(source_receipt_path,*,expected_source_sha256,connections,config,
        policy_raw,expected_policy_sha256,output_directory,on_ready_callback=None,
        wall_ns=time.time_ns,perf_counter=time.perf_counter,sleep=time.sleep):
    _parent();require(type(config)in(CollectionConfigV4g,ComponentCollectionConfigV4g),'G_explicit_capacity_or_component_config_required')
    config.validate();policy=CollectionPolicyV4g.from_bytes(policy_raw,expected_policy_sha256)
    api=F.api_provider();source,metadata=F.load_actual_empty_source(source_receipt_path,expected_source_sha256,config)
    require(type(connections)in(list,tuple)and tuple(r for r,_ in connections)==config.route,
            'G_actual_enrolled_connection_route_required');F._validate_connections(connections,config)
    require((on_ready_callback is None and config.callback_operator_sha256 is None)or
            (callable(on_ready_callback)and config.callback_operator_sha256 is not None),
            'G_callback_and_external_operator_pin_must_be_paired')
    directory=Path(output_directory).resolve()
    require(not directory.exists()and directory.parent.is_dir(),'G_new_output_directory_required');directory.mkdir(mode=0o700)
    durable_write(directory/'prospective-policy.json',policy_raw)
    _json(directory/'reservation.json',{'schema_version':4,'kind':'prospective_API_G_irregular_component_reservation',
        'config':asdict(config),'policy_sha256':expected_policy_sha256,'source_receipt_sha256':expected_source_sha256,
        'prospective_contract_sha256':CONTRACT_SHA,'parent_F_module_sha256':PARENT_F_SHA,
        'callback_provenance_is_not_owner_authority':True,'postlaunch65_verified_by_collector':False})
    origin=wall_ns()/1e9;profile=F._profile(api,source,metadata,config,policy,origin)
    profile_sha=sha(api.canonical(profile));enrollment=api.verify_enrollment(profile,expected_profile_sha256=profile_sha)
    series=api.DurableAPIAcquisitionSeriesV3(directory/'series',enrollment)
    readers=list(connections[:-1])+[(connections[-1][0],F._GenuineRootConnection(connections[-1][1],api))]
    attempts=[];entries=[];clock_map=[];clocks=None;ledger=None;executor=None;future=None;ready=None
    status,failure,admission_sha='HOLD',None,None
    try:
        clocks=ActualClockChannel(connections[-1][1],'INTERNAL',source['boot_id'],directory/'clock-INTERNAL',
                                  config.reference_clock_id,wall_ns=wall_ns)
        clocks.sample();clocks.sample();clocks.capsule()
        clock_map.append({'capsule_index':0,'through_query_id':2,'after_actual_capture_index':None})
        anchor,anchor_epoch=perf_counter(),wall_ns()/1e9;ledger=OpportunityLedgerV4g(anchor,anchor_epoch)
        last_due=anchor_epoch+78.
        _json(directory/'schedule.json',{'nominal_opportunities':40,'period_seconds':2.,
            'reference_anchor_epoch':anchor_epoch,'monotonic_anchor_seconds':anchor,
            'last_scheduled_capture_epoch':last_due,'uniform_terminal_quality_deadline_epoch':anchor_epoch+80.25,
            'source_client_horizon_is_nominal_due39_not_quality_deadline':True,'slot_envelope_seconds':80,
            'catchup_or_retry':False})
        for slot in range(40):
            due=anchor+2*slot
            while perf_counter()<due:sleep(min(.05,max(0,due-perf_counter())))
            index=len(attempts)
            if not ledger.claim(slot,perf_counter(),wall_ns()/1e9,index):
                require(slot!=0,'G_bootstrap0_cannot_be_skipped');continue
            row=ledger.records[-1];folder=directory/('poll-%03d'%index);folder.mkdir(mode=0o700)
            started_mono,started_epoch=perf_counter(),wall_ns()/1e9
            require(started_mono>=row['decision_monotonic_seconds'],'G_source_call_cannot_precede_claim')
            attempt={'actual_capture_index':index,'nominal_slot_index':slot,'signed_series_sequence':index+1,
                'scheduled_reference_epoch':anchor_epoch+2*slot,'started_reference_epoch':started_epoch,
                'started_monotonic_seconds':started_mono,'late_actual_start':started_mono>due+.25,
                'claim_reference_epoch':row['decision_reference_epoch'],'claim_monotonic_seconds':row['decision_monotonic_seconds'],
                'status':'failed'}
            raw=receipt=None;post_started=False
            try:
                raw,receipt=api.collect_root_prefix_v3(enrollment,metadata,readers,folder)
                entries.append(series.append(raw,receipt));capture=api.strict(raw);F._binding(capture,source)
                attempt.update(capture_sha256=sha(raw),raw_receipt_sha256=sha(receipt),
                    original_raw_received_epoch=json.loads(receipt)['reference_received_epoch'],
                    source_read_before_epoch=capture['source_read_before_epoch_ns']/1e9,
                    source_read_after_epoch=capture['source_read_after_epoch_ns']/1e9)
                if ready is None:
                    require(capture['complete_prefix_bytes']==capture['retained_incomplete_tail_bytes']==0,
                            'G_baseline_not_empty_no_client_release')
                post_started=True;sample=clocks.sample_after_poll();packet=clocks.observed_packets[-1]
                attempt.update(clock_query_id=clocks.sequence,clock_reply_sha256=packet['raw_sha256'],
                    clock_reply_first_receipt_sha256=packet['receipt_sha256'],
                    clock_query_received_epoch=packet['reference_after_epoch'],clock_deferred=sample is None)
                if sample is not None:
                    _,cr=clocks.capsule();attempt['clock_capsule_index']=len(clocks.capsules)-1
                    attempt['good_clock_available_epoch']=json.loads(cr)['reference_received_epoch']
                    clock_map.append({'capsule_index':len(clocks.capsules)-1,
                        'through_query_id':clocks.sequence,'after_actual_capture_index':index})
                attempt['status']='captured_clock_pending'if sample is None else'captured'
                attempt['source_clock_finished_reference_epoch']=wall_ns()/1e9
                snapshot=copy.deepcopy(ledger.records)
                retained={'kind':'API_G_actual_prefix_opportunity_snapshot_v1','actual_capture_index':index,
                    'nominal_slot_index':slot,'capture_sha256':sha(raw),'raw_receipt_sha256':sha(receipt),
                    'opportunities_snapshot':snapshot,'opportunities_snapshot_sha256':sha(canonical(snapshot)),
                    'before_retention_fsync_reference_epoch':wall_ns()/1e9}
                retention_raw=canonical(retained)+b'\n';durable_write(directory/('prefix-%03d-retention.json'%index),retention_raw)
                attempt['retention_sha256']=sha(retention_raw)
                attempt['opportunities_snapshot_sha256']=retained['opportunities_snapshot_sha256']
                attempt['durable_prefix_available_epoch']=wall_ns()/1e9
                attempt['finished_reference_epoch']=wall_ns()/1e9
                attempt['finished_monotonic_seconds']=perf_counter()
                if ready is None and sample is not None:
                    batch=_open_prefix(api,series,entries,clocks.capsules,enrollment,profile_sha)
                    require(batch.authorized_record()['all_record_count']==0,'G_genuine_bootstrap_prefix_must_be_empty')
                    ready={'kind':'API_DEVELOPMENT_V4G_READY','directory':str(directory),'run_id':config.run_id,
                        'planned_arm_label':config.planned_arm_label,'producer_id':source['producer_id'],'case_id':source['case_id'],
                        'source_epoch':{k:source[k]for k in('boot_id','pid','start_ticks','invocation_id')},
                        'profile_sha256':profile_sha,'policy_sha256':expected_policy_sha256,
                        'source_receipt_sha256':expected_source_sha256,'ready_reference_epoch':wall_ns()/1e9,
                        'last_scheduled_capture_epoch':last_due,'client_wall_seconds':60,'launch_budget_seconds':5,
                        'minimum_READY_extra_margin_seconds':5.,'bootstrap0_actual_capture_index':0,
                        'genuine_empty_prefix_capture_count':len(entries),'postlaunch65_verified_by_collector':False,
                        'outer_source_first_horizon_contract':'preREADY70_postlaunch65_HTTP60_gate10_release49_v2'}
                    require(last_due-ready['ready_reference_epoch']>=70.,'G_insufficient_nominal78_horizon_no_READY')
                    _json(directory/'READY.json',ready)
                    if on_ready_callback is not None:
                        executor=ThreadPoolExecutor(max_workers=1,thread_name_prefix='API-G-owned-control')
                        def checked_release():
                            now=wall_ns()/1e9;budget={'kind':'API_G_actual_callback_prelaunch_budget',
                                'checked_reference_epoch':now,'last_scheduled_capture_epoch':last_due,
                                'remaining_seconds':last_due-now,'required_seconds':70.,
                                'client_physical_bound_seconds':60,'launch_budget_seconds':5,'extra_margin_seconds':5.,
                                'postlaunch65_verified_by_collector':False,'owner_gate10_release49_verified_by_collector':False}
                            _json(directory/'actual-client-release-budget.json',budget)
                            require(budget['remaining_seconds']>=70.,'G_nominal78_horizon_exhausted_no_control_send')
                            released=dict(ready);released['actual_release_budget']=budget
                            return _callback_envelope(on_ready_callback(released),released,config)
                        future=executor.submit(checked_release)
            except BaseException as error:
                if raw is None and(folder/'capture.json').exists()and(folder/'receipt.json').exists():
                    raw,receipt=(folder/'capture.json').read_bytes(),(folder/'receipt.json').read_bytes()
                    if raw:entries.append(series.append(raw,receipt))
                if not post_started:
                    try:
                        sample=clocks.sample_after_poll()
                        if sample is not None:
                            clocks.capsule();clock_map.append({'capsule_index':len(clocks.capsules)-1,
                                'through_query_id':clocks.sequence,'after_actual_capture_index':index})
                        attempt['post_failure_clock_retained']=sample is not None
                    except BaseException as ce:attempt['post_failure_clock_error_type']=type(ce).__name__
                attempt.update(error_type=type(error).__name__,reason=str(error)if isinstance(error,ValueError)else'G_source_call_failed')
                raise
            finally:
                attempt.setdefault('finished_reference_epoch',wall_ns()/1e9)
                attempt.setdefault('finished_monotonic_seconds',perf_counter())
                attempts.append(attempt);_json(directory/('poll-%03d-attempt.json'%index),attempt)
        require(ready is not None,'G_genuine_bootstrap0_and_READY_required')
        count=F.covering_prefix_count(sorted(series.directory.glob('capture-*.json')),clocks.capsules)
        terminal=attempts[-1]
        full=(terminal['nominal_slot_index']==39 and terminal['durable_prefix_available_epoch']<=anchor_epoch+80.25 and count==len(attempts))
        status=COMPLETE if full else PARTIAL
    except BaseException as error:
        failure={'error_type':type(error).__name__,'reason':str(error)if isinstance(error,ValueError)else'G_collection_failed'}
    finally:
        if ledger is not None:ledger.finish_after_HOLD(perf_counter(),wall_ns()/1e9)
        if clocks is not None:
            try:clocks.close()
            except BaseException as error:status,failure='HOLD',{'error_type':type(error).__name__,'reason':'G_original_clock_close_failed'}
        try:series.finalize()
        except BaseException as error:status,failure='HOLD',{'error_type':type(error).__name__,'reason':'G_original_series_finalize_failed'}
        callback={'requested':on_ready_callback is not None,'submitted_once':future is not None,
                  'postlaunch65_verified_by_collector':False,'HTTP_exit_verified_by_collector':False}
        if future is not None:
            try:callback.update(finished=True,result=json.loads(canonical(future.result(timeout=1))))
            except FutureTimeout:status='HOLD';callback.update(finished=False,reason='G_bounded_control_pending_no_retry_or_kill')
            except BaseException as error:status='HOLD';callback.update(finished=True,error_type=type(error).__name__)
        if executor is not None:executor.shutdown(wait=False,cancel_futures=True)
        _json(directory/'clock-query-capsule-map.json',{'schema_version':1,'kind':'API_G_sparse_original_clock_mapping',
            'capsules':clock_map,'queries_sent':clocks.sequence if clocks else 0,
            'deferred_query_ids':[p['query_id']for p in clocks.observed_packets
                if p['status']=='deferred_RTT_above_0.25_not_clock_support']if clocks else[],
            'one_post_clock_query_per_actual_capture_no_skip_query_or_retry':True})
        _json(directory/'attempt-accounting.json',{'kind':'API_G_nominal_actual_opportunity_accounting_v1',
            'attempts':attempts,'opportunities':[]if ledger is None else ledger.records,
            'planned_opportunities':40,'actual_capture_count':len(attempts),
            'clock_capsules':len(clocks.capsules)if clocks else 0,'callback':callback})
        if(directory/'series/acquisition-series.json').exists()and clocks and clocks.capsules:
            locations={p.name:p.relative_to(directory).as_posix()for p in sorted(series.directory.iterdir())}
            for n in range(len(clocks.capsules)):
                names=('clock.json','clock-receipt.json')if n==0 else('clock-extra-%04d.json'%n,'clock-receipt-extra-%04d.json'%n)
                for name,physical in zip(names,('clock-%03d.json'%n,'clock-receipt-%03d.json'%n)):
                    locations[name]=(clocks.directory/physical).relative_to(directory).as_posix()
            inputs={name:sha((directory/path).read_bytes())for name,path in locations.items()}
            admission_sha=sha(api.canonical(inputs));_json(directory/'admission-input-locations.json',locations)
            _json(directory/'admission-input-inventory.json',inputs)
        total=sum(i['bytes']for i in F._inventory(directory).values())
        if total>policy.max_artifact_bytes:status,failure='HOLD',{'reason':'G_unchanged_artifact_budget_exceeded'}
        _json(directory/'result.json',{'kind':'API_G_irregular_collection_outcome','status':status,'failure':failure,
            'profile_sha256':profile_sha,'admission_input_inventory_sha256':admission_sha,
            'source_receipt_sha256':expected_source_sha256,'policy_sha256':expected_policy_sha256,
            'parent_F_module_sha256':PARENT_F_SHA,'prospective_contract_sha256':CONTRACT_SHA,
            'actual_capture_count':len(attempts),'all_nominal_slots_observed':ledger is not None and
                len(ledger.records)==40 and all(r['status']=='dispatched'for r in ledger.records),
            'terminal_quality_deadline_is_new_uniform80p25_not_client_launch_horizon':True,
            'postlaunch65_verified_by_collector':False,'owned_HTTP_payload_exit_verified_here':False,
            'callback_scope':'externally_reserved_control_receipt_provenance_not_process_or_source_authority',
            'full_source_admission_performed_here':False,'source_reader_or_clock_guards_changed':False,
            'estimator_accuracy_measured':False,'formal_capture_authorized':False})
        inventory=F._inventory(directory);artifact_sha=sha(canonical(inventory))
        _json(directory/'sealed-artifact-inventory.json',inventory)
    return CollectionOutcomeV4g(directory,status,artifact_sha,admission_sha,profile_sha,expected_source_sha256)

def _sealed_inputs(directory,*,expected_artifact_inventory_sha256,expected_admission_inventory_sha256,
                   expected_profile_sha256,expected_policy_sha256):
    _parent();api=F.api_provider();directory=Path(directory).resolve(strict=True)
    inventory=json.loads((directory/'sealed-artifact-inventory.json').read_bytes())
    require(sha(canonical(inventory))==expected_artifact_inventory_sha256,'G_sealed_inventory_pin_changed')
    actual=F._inventory(directory);actual.pop('sealed-artifact-inventory.json',None)
    require(actual==inventory,'G_sealed_artifacts_changed_or_extra_file')
    policy=CollectionPolicyV4g.from_bytes((directory/'prospective-policy.json').read_bytes(),expected_policy_sha256)
    outcome=json.loads((directory/'result.json').read_bytes())
    require(outcome['kind']=='API_G_irregular_collection_outcome'and outcome['status']in(COMPLETE,PARTIAL)and
            outcome['failure']is None and outcome['profile_sha256']==expected_profile_sha256 and
            outcome['policy_sha256']==expected_policy_sha256 and
            outcome['admission_input_inventory_sha256']==expected_admission_inventory_sha256 and
            outcome['parent_F_module_sha256']==PARENT_F_SHA and outcome['prospective_contract_sha256']==CONTRACT_SHA,
            'G_HARD_HOLD_never_admitted_as_schedulable_gap')
    reservation=json.loads((directory/'reservation.json').read_bytes());config=configuration_from_record(reservation['config'])
    schedule=json.loads((directory/'schedule.json').read_bytes());account=json.loads((directory/'attempt-accounting.json').read_bytes())
    attempts,ledger=account['attempts'],account['opportunities'];n=account['actual_capture_count']
    require(type(n)is int and 1<=n<=40 and len(attempts)==n and len(ledger)==40 and
            account['planned_opportunities']==40 and outcome['actual_capture_count']==n,'G_dense_actual_count_and_all40_nominal_rows_required')
    anchor,epoch=_epoch(schedule['monotonic_anchor_seconds']),_epoch(schedule['reference_anchor_epoch'])
    require(schedule=={'nominal_opportunities':40,'period_seconds':2.,'reference_anchor_epoch':epoch,
        'monotonic_anchor_seconds':anchor,'last_scheduled_capture_epoch':epoch+78.,
        'uniform_terminal_quality_deadline_epoch':epoch+80.25,
        'source_client_horizon_is_nominal_due39_not_quality_deadline':True,'slot_envelope_seconds':80,'catchup_or_retry':False},
        'G_original_nominal78_client_horizon_and_uniform80p25_quality_deadline_required')
    dense=0;previous=None
    fields={'nominal_slot_index','due_reference_epoch','due_monotonic_seconds','decision_reference_epoch',
            'decision_monotonic_seconds','actual_capture_index','status','reason'}
    for slot,row in enumerate(ledger):
        require(set(row)==fields and type(row['nominal_slot_index'])is int and row['nominal_slot_index']==slot and
                row['due_reference_epoch']==epoch+2*slot and row['due_monotonic_seconds']==anchor+2*slot,
                'G_exact_original_nominal_grid_required')
        now=_epoch(row['decision_monotonic_seconds']);_epoch(row['decision_reference_epoch'])
        require(now>=row['due_monotonic_seconds']and(previous is None or now>=previous),'G_monotone_actual_claim_times_required');previous=now
        if row['status']=='skipped_expired_opportunity':
            require(slot!=0 and row['actual_capture_index']is None and now>row['due_monotonic_seconds']+.25 and
                    row['reason']=='previous_source_clock_or_control_handoff_occupied_slot','G_no_query_or_fake_capture_for_skip')
            continue
        require(row['status']=='dispatched'and type(row['actual_capture_index'])is int and
                row['actual_capture_index']==dense and row['reason']is None and
                now<=row['due_monotonic_seconds']+.25,'G_no_retry_no_catchup_one_dense_actual_capture_required')
        a=attempts[dense]
        require(type(a['actual_capture_index'])is int and a['actual_capture_index']==dense and a['nominal_slot_index']==slot and
                a['signed_series_sequence']==dense+1 and a['claim_monotonic_seconds']==now and
                a['claim_reference_epoch']==row['decision_reference_epoch']and a['clock_query_id']==dense+3 and
                a['status']in('captured','captured_clock_pending')and
                now<=_epoch(a['started_monotonic_seconds'])<=_epoch(a['finished_monotonic_seconds'])and
                a['late_actual_start']is(a['started_monotonic_seconds']>row['due_monotonic_seconds']+.25),
                'G_actual_capture_query_and_nominal_claim_binding_required')
        if dense:require(attempts[dense-1]['finished_monotonic_seconds']<=now,'G_no_source_or_postclock_overlap')
        retained_raw=(directory/('prefix-%03d-retention.json'%dense)).read_bytes();retained=json.loads(retained_raw)
        require(sha(retained_raw)==a['retention_sha256']and retained['actual_capture_index']==dense and
                retained['nominal_slot_index']==slot and retained['opportunities_snapshot']==ledger[:slot+1]and
                retained['opportunities_snapshot_sha256']==sha(canonical(ledger[:slot+1]))==a['opportunities_snapshot_sha256']and
                retained['capture_sha256']==a['capture_sha256']and retained['raw_receipt_sha256']==a['raw_receipt_sha256']and
                a['original_raw_received_epoch']<=a['source_clock_finished_reference_epoch']<=
                    retained['before_retention_fsync_reference_epoch']<=a['durable_prefix_available_epoch']<=a['finished_reference_epoch'],
                'G_original_durable_asof_snapshot_no_future_ledger_projection_required')
        dense+=1
    require(dense==n and ledger[0]['status']=='dispatched','G_bootstrap0_and_exact_dense_inventory_required')
    callback=account['callback'];ready=json.loads((directory/'READY.json').read_bytes())
    require(ready['kind']=='API_DEVELOPMENT_V4G_READY'and ready['run_id']==config.run_id and
            ready['profile_sha256']==expected_profile_sha256 and ready['source_receipt_sha256']==outcome['source_receipt_sha256']and
            ready['last_scheduled_capture_epoch']==epoch+78. and epoch+78.-ready['ready_reference_epoch']>=70. and
            ready['bootstrap0_actual_capture_index']==0 and type(ready['genuine_empty_prefix_capture_count'])is int and
            1<=ready['genuine_empty_prefix_capture_count']<=n and ready['postlaunch65_verified_by_collector']is False,
            'G_original_bootstrap_READY70_nominal78_required')
    if callback['requested']:
        require(callback['submitted_once']is True and callback.get('finished')is True and 'error_type'not in callback,
                'G_outer_callback_control_must_be_resolved')
        budget=json.loads((directory/'actual-client-release-budget.json').read_bytes())
        require(budget=={'kind':'API_G_actual_callback_prelaunch_budget','checked_reference_epoch':budget['checked_reference_epoch'],
            'last_scheduled_capture_epoch':epoch+78.,'remaining_seconds':epoch+78.-budget['checked_reference_epoch'],
            'required_seconds':70.,'client_physical_bound_seconds':60,'launch_budget_seconds':5,'extra_margin_seconds':5.,
            'postlaunch65_verified_by_collector':False,'owner_gate10_release49_verified_by_collector':False}and
            budget['remaining_seconds']>=70.,'G_actual_prelaunch70_budget_required')
        _callback_envelope(callback['result'],{**ready,'actual_release_budget':budget},config)
    else:require(config.callback_operator_sha256 is None and callback['submitted_once']is False,
                 'G_source_only_has_no_owner_or_joint_qualification')
    inputs=json.loads((directory/'admission-input-inventory.json').read_bytes())
    require(sha(F.api_provider().canonical(inputs))==expected_admission_inventory_sha256,'G_exact_original_input_inventory_required')
    locations=json.loads((directory/'admission-input-locations.json').read_bytes());require(set(locations)==set(inputs),'G_complete_location_map_required')
    files={}
    for name,relative in locations.items():
        path=(directory/relative).resolve(strict=True);require(path.is_relative_to(directory),'G_original_input_path_escape')
        files[name]=F._read_pinned(path,inputs[name])
    enrollment=api.verify_enrollment(api.strict(files['profile.json']),expected_profile_sha256=expected_profile_sha256)
    cfg=enrollment.authorized_record()['profile']['api_capture_admission_v3']
    mapping=json.loads((directory/'clock-query-capsule-map.json').read_bytes())
    require(mapping['kind']=='API_G_sparse_original_clock_mapping'and mapping['queries_sent']==n+2 and
            mapping['one_post_clock_query_per_actual_capture_no_skip_query_or_retry']is True,'G_no_clock_query_for_skip_or_retry')
    accepted=[];deferred=[];expected_map=[];previous_packet=None
    for q in range(1,n+3):
        packet=F.observed_packet(directory/'clock-INTERNAL',q,cfg['source_boot_id'],cfg['reference_clock_id'])
        require((directory/'clock-INTERNAL'/('query-%03d.json'%q)).read_bytes()==canonical({'query_id':q})+b'\n','G_original_clock_query_changed')
        F.check_observed_order(previous_packet,packet);previous_packet=packet
        slow=packet['reference_after_epoch']-packet['reference_before_epoch']>.25
        if slow:
            require(q>2,'G_initial_good_anchors_required');packet['status']='deferred_RTT_above_0.25_not_clock_support'
            require(json.loads((directory/'clock-INTERNAL'/('deferred-%03d.json'%q)).read_bytes())==packet,'G_original_deferred_clock_receipt_changed');deferred.append(q)
        else:
            accepted.append({k:packet[k]for k in('reference_before_epoch','native_epoch','reference_after_epoch')})
            if q>=2:
                ordinal=len(expected_map);names=('clock.json','clock-receipt.json')if ordinal==0 else(
                    'clock-extra-%04d.json'%ordinal,'clock-receipt-extra-%04d.json'%ordinal)
                require(json.loads(files[names[0]])['samples']==accepted[:2]+([accepted[-1]]if len(accepted)>2 else[]),
                        'G_capsules_exclude_all_deferred_packets')
                expected_map.append({'capsule_index':ordinal,'through_query_id':q,
                    'after_actual_capture_index':None if q==2 else q-3})
        if q>2:
            a=attempts[q-3]
            require(a['status']==('captured_clock_pending'if slow else'captured')and
                    a['clock_reply_sha256']==packet['raw_sha256']and a['clock_reply_first_receipt_sha256']==packet['receipt_sha256']and
                    a['clock_query_received_epoch']==packet['reference_after_epoch']and
                    (slow or(a['clock_capsule_index']==len(expected_map)-1 and
                     a['good_clock_available_epoch']==json.loads(files[names[1]])['reference_received_epoch'])),
                    'G_source_postclock_mapping_changed')
    require(mapping['capsules']==expected_map and mapping['deferred_query_ids']==deferred and
            account['clock_capsules']==len(expected_map)<=41,'G_exact_sparse_actual_clock_inventory_required')
    require(json.loads((directory/'clock-INTERNAL/close.json').read_bytes())=={'exit_code':0,'stdout_bytes':0,'stderr_bytes':0},
            'G_original_clock_process_clean_exit_required')
    manifest=api.strict(files['acquisition-series.json']);require(len(manifest['entries'])==n,'G_one_signed_series_entry_per_actual_capture')
    expected_names={'profile.json','acquisition-series.json'}
    for a,entry in zip(attempts,manifest['entries']):
        expected_names.update((entry['capture'],entry['receipt'],'entry-%05d.json'%entry['sequence']))
        require(entry['sequence']==a['signed_series_sequence']and a['capture_sha256']==sha(files[entry['capture']])and
                a['raw_receipt_sha256']==sha(files[entry['receipt']])and
                a['original_raw_received_epoch']==json.loads(files[entry['receipt']])['reference_received_epoch'],
                'G_original_raw_first_receipt_and_signed_sequence_binding_required')
    for item in expected_map:
        i=item['capsule_index'];expected_names.update(('clock.json','clock-receipt.json')if i==0 else(
            'clock-extra-%04d.json'%i,'clock-receipt-extra-%04d.json'%i))
    require(set(files)==expected_names,'G_closed_original_source_and_clock_input_inventory_required')
    bootstrap_n=ready['genuine_empty_prefix_capture_count'];prepared=(directory,files,enrollment,outcome,mapping)
    baseline=_verify_prefix(prepared,bootstrap_n,ready['ready_reference_epoch'])
    require(baseline.authorized_record()['all_record_count']==0,'G_genuine_bootstrap0_prefix_empty_before_READY_required')
    terminal=attempts[-1]
    terminal_timely=(terminal['nominal_slot_index']==39 and terminal['durable_prefix_available_epoch']<=epoch+80.25)
    if outcome['status']==COMPLETE:require(terminal_timely,'G_terminal_missing_or_late_is_not_full_horizon')
    require(outcome['all_nominal_slots_observed']is all(r['status']=='dispatched'for r in ledger),'G_missing_opportunities_not_all_observed')
    return prepared

def _verify_prefix(prepared,prefix_count,as_of_epoch):
    n=len(json.loads(prepared[1]['acquisition-series.json'])['entries'])
    source=Path(F.__file__).read_text(encoding='utf-8');node=next(x for x in ast.parse(source).body
        if isinstance(x,ast.FunctionDef)and x.name=='_verify_prefix');body=ast.get_source_segment(source,node)
    old='len(manifest["entries"]) == 40';require(body.count(old)==1,'G_one_original_dense_prefix_bound_required')
    body=body.replace(old,'len(manifest["entries"]) == G_ACTUAL_CAPTURES')
    scope={**F.__dict__,'G_ACTUAL_CAPTURES':n};exec(compile(body,'<same_genuine_V3_API_prefix_factory_actual_G_count>','exec'),scope)
    return scope['_verify_prefix'](prepared,prefix_count,as_of_epoch)

def verify_api_development_prefix_v4g(directory,*,prefix_count,as_of_epoch=None,**pins):
    prepared=_sealed_inputs(directory,**pins)
    if as_of_epoch is not None:
        account=json.loads((Path(directory)/'attempt-accounting.json').read_bytes())
        require(type(prefix_count)is int and 1<=prefix_count<=len(account['attempts'])and
                account['attempts'][prefix_count-1]['durable_prefix_available_epoch']<=_epoch(as_of_epoch),
                'G_prefix_snapshot_not_yet_durable_asof')
    return _verify_prefix(prepared,prefix_count,as_of_epoch)

def verify_api_development_collection_v4g(directory,**pins):
    prepared=_sealed_inputs(directory,**pins)
    require(prepared[3]['status']==COMPLETE,'G_PARTIAL_terminal_or_clock_tail_never_full_horizon')
    n=len(json.loads(prepared[1]['acquisition-series.json'])['entries'])
    return _verify_prefix(prepared,n,None)
