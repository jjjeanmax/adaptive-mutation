"""One genuine bootstrap followed by twenty-one fixed 2s active native acquisitions.

This prospective profile is separate from B/C/D/E attempts. It reuses their
unchanged source reader, V3 wire, persistent worker and phase-timed D client.
Only the explicit G verifier returns a full genuine series after owned exits.
Import performs no SSH, source, client, service or model operation.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import threading
import time
import uuid

from native_clock_channel_v4 import canonical, durable_write, require, sha
import native_development_collection_v4d as previous
import native_single_copy_series_v4g as layout

HERE=Path(__file__).resolve().parent
PREVIOUS_SHA='ee4acf864c65fc413a3f5515b07ccf70f631fbe5b083488b712422762a9380f6'
LAYOUT_SHA='16f99717caa861561ef76697d8acb34c99e06adecaf3d2d3ef6d7b4fd4badfcd'
ASSETS=('DMZ','INTERNAL')
COMPLETE='complete_native_V4g_bootstrap_active_workers_exited_pending_independent_verification'


def _json(path,value):durable_write(path,canonical(value)+b'\n')


def _providers():
    require(Path(previous.__file__).resolve()==HERE/'native_development_collection_v4d.py'and
        sha(Path(previous.__file__).read_bytes())==PREVIOUS_SHA,'pinned_unchanged_D_client_transport_helpers_required')
    require(Path(layout.__file__).resolve()==HERE/'native_single_copy_series_v4g.py' and
        sha(Path(layout.__file__).read_bytes())==LAYOUT_SHA,'pinned_G_single_copy_layout_required')
    previous._check_public_TCB()
    return previous._comparison_module()


def _client_clock_support(samples,reference_clock_id):
    import native_development_client_v4d as client
    require(Path(client.__file__).resolve()==HERE/'native_development_client_v4d.py'and
        sha(Path(client.__file__).read_bytes())==previous.CLIENT_MODULE_SHA and
        Path(client.base.__file__).resolve()==HERE/'native_development_client_v4.py'and
        sha(Path(client.base.__file__).read_bytes())==client.BASE_SHA,'original_four_sample_client_clock_factory_required')
    return client.base.client_clock_support_v4(samples,reference_clock_id)


@dataclass(frozen=True)
class NativeCollectionPolicyV4g:
    schema_version:int=4
    kind:str='prospective_native_bootstrap_then_active_collection_v4g'
    previous_adapter_sha256:str=PREVIOUS_SHA
    transport_module_sha256:str=previous.TRANSPORT_SHA
    clock_module_sha256:str=previous.CLOCK_SHA
    client_module_sha256:str=previous.CLIENT_MODULE_SHA
    client_timer_contract_sha256:str=previous.CLIENT_TIMER_CONTRACT_SHA
    single_copy_layout_module_sha256:str=LAYOUT_SHA
    bootstrap_queries_per_asset:int=1
    active_poll_count:int=21
    total_queries_per_asset:int=22
    active_period_seconds:float=2.
    maximum_start_jitter_seconds:float=.25
    clock_capsules_per_asset:int=23
    source_epoch_max_seconds:int=60
    maximum_setup_to_bootstrap_seconds:float=10.
    maximum_origin_to_active_anchor_seconds:float=14.
    reserved_final_poll_and_clock_seconds:float=3.5
    minimum_source_tail_margin_seconds:float=2.5
    worker_external_timeout_seconds:int=90
    maximum_worker_age_at_source_origin_seconds:float=15.
    worker_close_budget_seconds:float=5.
    minimum_worker_tail_margin_seconds:float=5.
    client_preparation_phase_seconds:int=8
    client_barrier_seconds:int=20
    client_wall_seconds:int=25
    client_launch_budget_seconds:int=5
    minimum_READY_extra_margin_seconds:float=5.
    minimum_client_barrier_extra_margin_seconds:float=1.
    client_parent_soft_seconds:int=55
    client_parent_kill_grace_seconds:int=2
    client_parent_physical_seconds:int=57
    max_total_events:int=10000
    max_series_bytes:int=128*1024*1024
    max_artifact_bytes:int=272*1024*1024

    def validate(self):
        expected=asdict(type(self)())
        require(asdict(self)==expected and all(type(v)is type(expected[k])for k,v in asdict(self).items()),
            'different_bootstrap_active_schedule_requires_new_policy')
        require(self.bootstrap_queries_per_asset+self.active_poll_count==self.total_queries_per_asset and
            self.total_queries_per_asset+1==self.clock_capsules_per_asset<=32,'unchanged_native_query_and_clock_capacity')
        require(self.maximum_origin_to_active_anchor_seconds+(self.active_poll_count-1)*self.active_period_seconds+
            self.reserved_final_poll_and_clock_seconds+self.minimum_source_tail_margin_seconds==self.source_epoch_max_seconds,
            'bootstrap_active_source_budget_must_fit_original_60s')
        require(self.maximum_worker_age_at_source_origin_seconds+self.source_epoch_max_seconds+
            2*self.worker_close_budget_seconds+self.minimum_worker_tail_margin_seconds==self.worker_external_timeout_seconds,
            'unchanged_90s_owned_worker_budget_required')
        require(self.client_preparation_phase_seconds+self.client_barrier_seconds+self.client_wall_seconds+2==
            self.client_parent_soft_seconds and self.client_parent_soft_seconds+self.client_parent_kill_grace_seconds==
            self.client_parent_physical_seconds,'unchanged_enforced_D_phase_and_parent_timers_required')
        return self

    @classmethod
    def from_bytes(cls,raw,expected_sha256):
        require(type(raw)is bytes and sha(raw)==expected_sha256,'prospective_G_policy_pin_changed')
        value=json.loads(raw);require(type(value)is dict and set(value)==set(asdict(cls())),'closed_G_policy_required')
        return cls(**value).validate()


@dataclass(frozen=True)
class NativeCollectionConfigV4g:
    run_id:str
    component_id:str
    reference_clock_id:str
    expected_host_key_fingerprints:dict


@dataclass(frozen=True)
class NativeCollectionOutcomeV4g:
    directory:Path
    status:str
    artifact_inventory_sha256:str  # On HOLD this pins only the observed snapshot; late originals may follow.
    admission_inventory_sha256:str|None
    native_profile_sha256:str|None
    transport_profile_sha256:str|None
    source_receipt_sha256:str


class _OwnedClient(previous._BudgetedClient):
    """The frozen D client receives a conservative control-only horizon."""
    def release(self,ready):
        now=self.wall_ns()/1e9
        lower=ready['advertised_final_capture_lower_bound_epoch']
        remaining=lower-now
        required=self.policy.client_wall_seconds+self.policy.client_launch_budget_seconds+self.policy.minimum_READY_extra_margin_seconds
        barrier=self.policy.client_barrier_seconds-(now-self.barrier_lower)
        _json(self.directory/'actual-READY-release-budget.json',{'kind':'actual_V4g_pre_release_control_budget',
            'reference_epoch':now,'advertised_final_capture_lower_bound_epoch':lower,'remaining_capture_lower_bound_seconds':remaining,
            'required_capture_seconds':required,'actual_client_barrier_remaining_seconds':barrier,
            'required_barrier_seconds':self.policy.client_launch_budget_seconds+self.policy.minimum_client_barrier_extra_margin_seconds,
            'legacy_horizon_field_is_lower_bound_not_actual_schedule':True,'source_evidence':False})
        require(remaining>=required and barrier>=self.policy.client_launch_budget_seconds+
            self.policy.minimum_client_barrier_extra_margin_seconds,'G_actual_READY_slack_insufficient_no_START')
        return self.original.release(dict(ready,last_scheduled_capture_epoch=lower,
            legacy_last_scheduled_capture_epoch_is_conservative_lower_bound=True,explicit_collection_version='V4g'))


def _finish_owned(guarded,release_future,release_resolved,directory):
    """Never send console cleanup while START acceptance is still uncertain."""
    if not guarded.start_attempted and not getattr(guarded.original,'started',False):return True
    require(release_future is None or release_resolved,'G_START_control_unresolved_no_parallel_console_cleanup')
    if guarded.finish_started:
        require(guarded.finish_done.is_set()and guarded.finish_error is None,'G_existing_owned_finish_unresolved')
        value=guarded.finish_result
    elif getattr(guarded.original,'finished',False):value=getattr(guarded.original,'last_outcome',None)
    else:
        require(getattr(guarded.original,'started',False),'G_start_attempt_without_owned_identity_unresolved')
        if not getattr(guarded.original,'released',False):
            _json(directory/'client-owned-abort.json',guarded.original.abort_barrier())
        value=guarded.finish()
    _json(directory/'actual-owned-client-exit.json',value)
    require(previous._owned_client_exit(value),'G_owned_client_exit_unresolved_no_source_rotation')
    return True


def _verified_worker_exits(directory,expected_workers):
    for asset in ASSETS:
        value=json.loads((directory/('worker-'+asset)/'worker-exit.json').read_bytes())
        require(set(value)=={'kind','worker','actual_SSH_exit_code','stdout_suffix_bytes','stderr_bytes','queries'} and
            value['kind']=='actual_persistent_root_SSH_worker_exit_v4c' and value['worker']==expected_workers[asset] and
            type(value['actual_SSH_exit_code'])is int and
            value['actual_SSH_exit_code']==value['stdout_suffix_bytes']==value['stderr_bytes']==0 and
            type(value['queries'])is int and value['queries']==22,
            'both_actual_clean_22_query_worker_exits_required_for_full_G_admission')


def _source_budget(origin,schedule,attempts,policy):
    final=[a for a in attempts if a['phase']=='active'and a['active_index']==policy.active_poll_count-1]
    require(len(final)==2 and {v['asset_id']for v in final}==set(ASSETS)and all(v['status']=='captured'for v in final),
        'both_actual_final_G_polls_required')
    end=max(v['full_pair_finished_reference_epoch']for v in final)
    tail=end-schedule['actual_last_scheduled_capture_epoch']
    margin=policy.source_epoch_max_seconds-(end-origin)
    require(0<=tail<=policy.reserved_final_poll_and_clock_seconds and margin>=policy.minimum_source_tail_margin_seconds,
        'G_actual_final_poll_or_clock_consumed_reserved_source_margin')
    return {'kind':'actual_completed_V4g_source_budget','source_origin_epoch':origin,
        'last_poll_and_clock_completion_epoch':end,'last_poll_and_clock_tail_seconds':tail,'actual_source_margin_seconds':margin,
        'source_budget_excludes_later_client_drain_worker_close_and_offline_verification':True,
        'full_pair_includes_once_retained_originals_entry_map_and_retention_receipt_durability':True}


def collect_native_development_v4g(source_receipt_path,*,expected_source_sha256,connections,config,policy_raw,
        expected_policy_sha256,output_directory,client_controller,wall_ns=time.time_ns,perf_ns=time.perf_counter_ns,
        perf_counter=time.perf_counter,sleep=time.sleep):
    engine=_providers();policy=NativeCollectionPolicyV4g.from_bytes(policy_raw,expected_policy_sha256)
    engine.NativeCollectionConfigV4b(**asdict(config)).validate();engine._validate_connections(connections,config)
    capture,evidence=engine.native_providers()
    sources,activity_end=engine.load_actual_native_sources(source_receipt_path,expected_source_sha256)
    directory=Path(output_directory).absolute()
    layout.checked_directory(directory.parent)
    require(not directory.exists()and directory.parent.is_dir(),'new_G_capture_directory_required')
    directory.mkdir(mode=0o700);durable_write(directory/'prospective-policy.json',policy_raw)
    offsets=[i*policy.active_period_seconds for i in range(policy.active_poll_count)]
    _json(directory/'reserved-active-offsets.json',{'kind':'prospective_V4g_active_offsets','active_offsets_seconds':offsets,
        'bootstrap_is_outside_active_cadence':True,'retry_or_catchup':False})
    _json(directory/'reservation.json',{'kind':'prospective_native_V4g_reservation','config':asdict(config),
        'source_receipt_sha256':expected_source_sha256,'policy_sha256':expected_policy_sha256,'source_epochs':sources,
        'permissions_and_collection_are_not_state_GT':True})
    for index in range(policy.total_queries_per_asset):
        for asset in ASSETS:(directory/(f'poll-{index:03d}-{asset}')).mkdir(mode=0o700)
    workers={};clocks={};origins={};launched=set();attempts=[];series=None;enrollment=None
    source_origin=None;profile_sha=None;transport_sha=None;admission_sha=None;schedule=None
    status='HOLD';failure=None;release_future=None;release_ready=None;release_resolved=False
    source_jobs=[];submitted_jobs={};owned_exit=False
    first_active_dispatch={a:threading.Event()for a in ASSETS}
    guarded=_OwnedClient(client_controller,policy,directory,wall_ns)
    pool=ThreadPoolExecutor(max_workers=3,thread_name_prefix='native-G-owned')

    def drain_release(wait=False):
        nonlocal release_resolved
        if release_future is None or release_resolved:return
        if not wait and not release_future.done():
            require(wall_ns()/1e9-release_ready['ready_reference_epoch']<=policy.client_launch_budget_seconds,
                'G_async_START_deadline_elapsed_no_retry')
            return
        value=release_future.result(timeout=20 if wait else None)
        _json(directory/'client-release.json',value)
        require(type(value)is dict and type(value.get('reference_epoch'))in(int,float)and math.isfinite(value['reference_epoch']),
            'actual_G_START_reference_receipt_required')
        # A late but well-formed completed control receipt still permits safe
        # owned cleanup; the timing violation itself remains a collection HOLD.
        release_resolved=True
        require(0<=value['reference_epoch']-release_ready['ready_reference_epoch']<=policy.client_launch_budget_seconds,
            'G_actual_START_outside_reserved_launch_budget')

    def dispatch(query_index,phase,active_index=None):
        jobs=[]
        for asset in ASSETS:
            job=pool.submit(poll,asset,query_index,phase,active_index)
            submitted_jobs[(asset,query_index)]=job;jobs.append(job)
        return jobs

    def poll(asset,query_index,phase,active_index=None):
        folder=directory/(f'poll-{query_index:03d}-{asset}')
        started=wall_ns()/1e9;dispatch=perf_counter();raw=receipt=None;postclock=False
        if phase=='active'and active_index==0:first_active_dispatch[asset].set()
        item={'asset_id':asset,'query_index':query_index,'phase':phase,'active_index':active_index,
            'status':'failed','started_reference_epoch':started,'dispatch_monotonic_seconds':dispatch}
        try:
            require(started-source_origin<=policy.source_epoch_max_seconds,'G_unchanged_60s_epoch_exceeded_before_query')
            if phase=='bootstrap':
                require(started-source_origin<=policy.maximum_setup_to_bootstrap_seconds,'G_bootstrap_setup_budget_exceeded')
            else:
                jitter=dispatch-schedule['monotonic_anchor_seconds']-offsets[active_index]
                item['active_dispatch_jitter_seconds']=jitter
                require(0<=jitter<=policy.maximum_start_jitter_seconds,'G_fixed_active_cadence_overrun_no_catchup')
            raw,receipt=workers[asset].collect(evidence.reader_query(enrollment,asset),output_directory=folder)
            binding=json.loads(raw)['listener_binding']
            require(binding['pid']==sources[asset]['listener_pid']and binding['start_ticks']==sources[asset]['listener_start_ticks']and
                binding['invocation_id']==sources[asset]['invocation_id'],'live_G_listener_epoch_changed')
            postclock=True;clocks[asset].sample();clocks[asset].capsule();item['status']='captured'
        except BaseException as error:
            if raw is None and (folder/'capture.json').exists()and(folder/'receipt.json').exists():
                raw=(folder/'capture.json').read_bytes();receipt=(folder/'receipt.json').read_bytes()
            if not postclock:
                try:clocks[asset].sample();clocks[asset].capsule();item['post_failure_clock_retained']=True
                except BaseException as clock_error:item['post_failure_clock_error_type']=type(clock_error).__name__
            item.update(error_type=type(error).__name__,reason=str(error)if isinstance(error,ValueError)else'G_native_poll_failed')
        finally:
            item['finished_reference_epoch']=wall_ns()/1e9
            if receipt:item['receipt_epoch']=json.loads(receipt)['reference_received_epoch']
            _json(directory/(f'poll-{query_index:03d}-{asset}-attempt.json'),item)
        return item,raw,receipt

    def _append_retained(series,item,raw,receipt):
        folder=directory/(f"poll-{item['query_index']:03d}-{item['asset_id']}")
        return series.append(item['asset_id'],raw,receipt,
            capture_path=folder/'capture.json',receipt_path=folder/'receipt.json')

    def retain_results(jobs):
        results=[job.result()for job in jobs]
        timings=[]
        for item,raw,receipt in sorted(results,key=lambda v:v[0].get('receipt_epoch',float('inf'))):
            attempts.append(item)
            before=wall_ns()/1e9;mono=perf_counter()
            if raw:_append_retained(series,item,raw,receipt)
            timings.append({'asset_id':item['asset_id'],'query_index':item['query_index'],
                'append_before_reference_epoch':before,'append_after_reference_epoch':wall_ns()/1e9,
                'append_monotonic_seconds':perf_counter()-mono})
        query=results[0][0]['query_index']
        require(all(v[0]['query_index']==query for v in results),'G_complete_same_query_pair_required')
        _json(directory/f'pair-{query:03d}-retention.json',{'kind':'actual_G_once_retained_pair_metadata_durability',
            'query_index':query,'assets':timings,'original_first_receipts_unchanged':True,
            'pair_poll_clock_finished_reference_epoch':max(v[0]['finished_reference_epoch']for v in results),
            'before_retention_receipt_write_reference_epoch':wall_ns()/1e9})
        # Captured AFTER the retention receipt fsync. These new stamps do not
        # rewrite the original first-receipt or query/clock completion times.
        finished=wall_ns()/1e9;finished_mono=perf_counter()
        for item,_,_ in results:
            item['full_pair_finished_reference_epoch']=finished
            item['full_pair_finished_monotonic_seconds']=finished_mono
        require(all(item['status']=='captured'for item,_,_ in results),'G_native_poll_failed_originals_retained')
        require(finished-source_origin<=policy.source_epoch_max_seconds,'G_unchanged_60s_epoch_exceeded_after_durable_pair')

    try:
        require(wall_ns()/1e9+60+5<activity_end,'fresh_G_source_context_horizon_required')
        for asset in ASSETS:
            launched.add(asset)
            workers[asset]=previous.transport.PersistentNativeRootV4c(connections[asset],asset,sources[asset]['boot_id'],
                directory/('worker-'+asset),config.reference_clock_id,
                expected_host_key_fingerprint=config.expected_host_key_fingerprints[asset],wall_ns=wall_ns,perf_ns=perf_ns)
            origins[asset]=json.loads((workers[asset].directory/'worker-ready-first-receipt.json').read_bytes())['reference_before_epoch']
        transport_profile={'schema_version':4,'kind':'native_bootstrap_active_transport_profile_v4g','config':asdict(config),
            'source_receipt_sha256':expected_source_sha256,'policy_sha256':expected_policy_sha256,'previous_helpers_sha256':PREVIOUS_SHA,
            'transport_module_sha256':previous.TRANSPORT_SHA,'worker_source_sha256':previous.transport.WORKER_SHA256,
            'client_module_sha256':previous.CLIENT_MODULE_SHA,'client_timer_contract':previous.CLIENT_TIMER_CONTRACT,
            'client_timer_contract_sha256':previous.CLIENT_TIMER_CONTRACT_SHA,'actual_workers':{a:w.worker for a,w in workers.items()},
            'worker_reference_before_launch_epoch':origins,'bootstrap_is_not_active_poll_or_state_GT':True,
            'per_query_outcome_is_not_standalone_SSH_exit':True}
        transport_sha=sha(canonical(transport_profile));_json(directory/'transport-profile.json',transport_profile)
        for asset in ASSETS:
            clocks[asset]=engine.ActualClockChannel(connections[asset],asset,sources[asset]['boot_id'],directory/('clock-'+asset),
                config.reference_clock_id,wall_ns=wall_ns,perf_ns=perf_ns)
            clocks[asset].sample();clocks[asset].sample();clocks[asset].capsule()
        source_origin=wall_ns()/1e9
        require(all(0<=source_origin-v<=policy.maximum_worker_age_at_source_origin_seconds for v in origins.values()),
            'G_worker_age_at_original_source_origin_exceeded')
        _json(directory/'source-enrollment-origin.json',{'reference_epoch':source_origin,
            'stage':'before_BOTH_actual_source_baselines','source_epoch_max_seconds':60})
        baselines={asset:engine.actual_baseline(connections[asset],sources[asset],directory/('baseline-'+asset),wall_ns,perf_ns)['source']for asset in ASSETS}
        profile={'native_delegated_admission_v3':{'schema_version':3,'kind':evidence.ENROLLMENT_KIND,
            'kernel_proof_contract':capture.KERNEL_PROOF_CONTRACT,'run_id':config.run_id,'reference_clock_id':config.reference_clock_id,
            'run_origin_epoch':source_origin,'observer_epoch_id':str(uuid.uuid4()),'provider_sha256':evidence._MODULE_SHA,
            'source_sha256':capture.source_pins(),'sources':baselines,'max_events':policy.max_total_events,'max_bytes':policy.max_series_bytes}}
        profile_sha=sha(canonical(profile));enrollment=evidence.verify_enrollment(profile,expected_profile_sha256=profile_sha)
        require(capture.SERIES_KIND==layout.SERIES_KIND,'unchanged_V3_series_schema_required')
        series=layout.SingleCopyNativeSeriesV4g(directory/'series',profile)
        pre=[guarded.clock_sample('native-G-pre-1'),guarded.clock_sample('native-G-pre-2')]
        _json(directory/'client-preclock.json',pre)
        require(all(v.get('accepted')is True for v in pre),'G_client_preclock_refused')
        _json(directory/'client-barrier.json',guarded.start())
        source_jobs=dispatch(0,'bootstrap');retain_results(source_jobs);source_jobs=[]
        # Existing genuine prefix verifier; its temporary result is control
        # qualification only and is never exported as a full G epoch.
        layout.verify_open_prefix(series,clocks,enrollment,evidence)
        _json(directory/'bootstrap-qualified.json',{'kind':'genuine_bootstrap_prefix_qualified_V4g',
            'reference_epoch':wall_ns()/1e9,'entries':len(series.entries),'full_epoch_admitted':False,'q0_or_absence_proved':False})
        stamp=wall_ns()/1e9
        release_ready={'kind':'NATIVE_DEVELOPMENT_V4_READY','operator_collection_version':'V4g','run_id':config.run_id,
            'component_id':config.component_id,'source_receipt_sha256':expected_source_sha256,'profile_sha256':profile_sha,
            'policy_sha256':expected_policy_sha256,'source_epochs':sources,'ready_reference_epoch':stamp,'client_wall_seconds':25,
            'advertised_final_capture_lower_bound_epoch':stamp+offsets[-1],'advertised_horizon_is_not_actual_schedule':True}
        _json(directory/'READY-lower-bound.json',release_ready)
        # NO durable write between this real anchor and the first dispatches.
        before=wall_ns()/1e9;anchor=perf_counter();after=wall_ns()/1e9
        require(after-source_origin<=policy.maximum_origin_to_active_anchor_seconds and
            after+offsets[-1]+policy.reserved_final_poll_and_clock_seconds+policy.minimum_source_tail_margin_seconds<=source_origin+60,
            'G_origin_to_active_anchor_budget_exceeded_NO_START')
        schedule={'kind':'actual_V4g_active_schedule','reference_anchor_before_epoch':before,'reference_anchor_epoch':after,
            'monotonic_anchor_seconds':anchor,'active_offsets_seconds':offsets,'active_poll_count':21,'period_seconds':2.,
            'actual_last_scheduled_capture_epoch':after+offsets[-1],
            'advertised_final_capture_lower_bound_epoch':release_ready['advertised_final_capture_lower_bound_epoch'],
            'bootstrap_queries_per_asset':1,'retry_or_catchup':False}
        require(schedule['actual_last_scheduled_capture_epoch']>=release_ready['advertised_final_capture_lower_bound_epoch'],
            'G_actual_schedule_shorter_than_advertised_lower_bound_NO_START')
        source_jobs=dispatch(1,'active',0)
        require(all(event.wait(policy.maximum_start_jitter_seconds)for event in first_active_dispatch.values())and
            perf_counter()-anchor<=policy.maximum_start_jitter_seconds,'G_first_active_dispatch_budget_exceeded_NO_START')
        release_future=pool.submit(guarded.release,dict(release_ready))
        dispatched=wall_ns()/1e9
        _json(directory/'active-schedule.json',dict(schedule,recorded_after_first_dispatch_epoch=dispatched))
        retain_results(source_jobs);source_jobs=[];drain_release()
        for active_index in range(1,policy.active_poll_count):
            drain_release();due=anchor+offsets[active_index]
            while perf_counter()<due:sleep(min(.05,max(0,due-perf_counter())))
            require(perf_counter()-due<=policy.maximum_start_jitter_seconds,'G_fixed_active_cadence_overrun_no_catchup')
            source_jobs=dispatch(active_index+1,'active',active_index)
            retain_results(source_jobs);source_jobs=[]
        drain_release(wait=True)
        outcome=guarded.finish();_json(directory/'client-outcome.json',outcome)
        require(outcome.get('complete')is True and outcome.get('activity_started')is True and outcome.get('activity_complete')is True and
            outcome.get('exit_code')==0 and previous._owned_client_exit(outcome),'G_actual_D_activity_and_owned_exit_required')
        owned_exit=True
        post=[guarded.clock_sample('native-G-post-1'),guarded.clock_sample('native-G-post-2')]
        _json(directory/'client-postclock.json',post)
        require(all(v.get('accepted')is True for v in post),'G_client_postclock_refused')
        support=_client_clock_support(pre+post,config.reference_clock_id)
        if callable(getattr(guarded,'clock_capsule',None)):
            require(guarded.clock_capsule(config.reference_clock_id)==support,'G_original_client_clock_support_mismatch')
        _json(directory/'client-clock-support.json',support)
        _json(directory/'actual-completed-source-budget.json',_source_budget(source_origin,schedule,attempts,policy))
        for asset in ASSETS:
            close_before=wall_ns()/1e9;before_close=perf_ns();workers[asset].close()
            close_after=wall_ns()/1e9;elapsed=(perf_ns()-before_close)/1e9
            _json(directory/(f'worker-{asset}-close-budget.json'),{'actual_close_seconds':elapsed,
                'close_before_reference_epoch':close_before,'close_finished_reference_epoch':close_after,
                'worker_reference_before_launch_epoch':origins[asset],'actual_worker_lifetime_seconds':close_after-origins[asset]})
            require(0<=elapsed<=policy.worker_close_budget_seconds and 0<=close_after-origins[asset]<=
                policy.worker_external_timeout_seconds-policy.minimum_worker_tail_margin_seconds,'G_actual_worker_close_budget_exceeded')
        _verified_worker_exits(directory,transport_profile['actual_workers'])
        status=COMPLETE
    except BaseException as error:
        failure={'error_type':type(error).__name__,'reason':str(error)if isinstance(error,ValueError)else'G_collection_failed_originals_retained'}
    finally:
        if release_future is not None and not release_resolved:
            try:drain_release(wait=True)
            except BaseException as error:
                _json(directory/'client-release-HOLD.json',{'error_type':type(error).__name__,
                    'control_resolved':False,'no_parallel_ABORT_or_finish':True})
        try:owned_exit=_finish_owned(guarded,release_future,release_resolved,directory)
        except BaseException as error:
            status='HOLD';_json(directory/'client-owned-cleanup-HOLD.json',{'error_type':type(error).__name__,
                'reason':str(error)if isinstance(error,ValueError)else'G_owned_exit_unresolved','no_source_rotation':True})
        pending_queries=any(not job.done()for job in submitted_jobs.values())
        if pending_queries:
            status='HOLD';_json(directory/'source-query-cleanup-HOLD.json',{'owned_query_still_pending':True,
                'no_parallel_worker_or_clock_close':True,'no_source_rotation':True,'worker_external_timeout_seconds':90})
        pool.shutdown(wait=False,cancel_futures=True)
        unresolved=sorted(launched-set(workers))
        for asset,worker in workers.items():
            if pending_queries:unresolved.append(asset);continue
            if not worker.closed:
                try:worker.close()
                except BaseException:unresolved.append(asset)
            if worker.failed or not worker.closed:unresolved.append(asset)
        for clock in clocks.values():
            if pending_queries:continue
            try:clock.close()
            except BaseException:
                status='HOLD';failure={'reason':'G_actual_clock_exit_unresolved'}
        if unresolved:status='HOLD';failure={'reason':'G_actual_worker_exit_unresolved','assets':sorted(set(unresolved))}
        # If failure occurred between dispatch and main-thread retention, keep
        # completed originals and distinguish pending/unknown from unattempted.
        known={(a['asset_id'],a['query_index'])for a in attempts};extra=[]
        for key,job in submitted_jobs.items():
            if key in known or not job.done():continue
            try:extra.append(job.result())
            except BaseException:pass
        for item,raw,receipt in sorted(extra,key=lambda v:v[0].get('receipt_epoch',float('inf'))):
            attempts.append(item);known.add((item['asset_id'],item['query_index']))
            if raw and series is not None and not series.closed and not series.fault:
                try:_append_retained(series,item,raw,receipt)
                except BaseException:status='HOLD';failure={'reason':'G_retained_HOLD_series_append_failed'}
        for query_index in range(22):
            for asset in ASSETS:
                if(asset,query_index)in known:continue
                job=submitted_jobs.get((asset,query_index))
                missing='not_attempted_after_HOLD'if job is None else(
                    'inflight_at_HOLD_no_exit_proof'if not job.done()else'attempt_outcome_unresolved_after_HOLD')
                attempts.append({'asset_id':asset,'query_index':query_index,'phase':'bootstrap'if query_index==0 else'active',
                    'active_index':None if query_index==0 else query_index-1,'status':missing})
        if series is not None and series.entries and not series.closed and not series.fault:
            try:series.finalize()
            except BaseException:status='HOLD';failure={'reason':'G_series_finalize_failed'}
        _json(directory/'attempt-accounting.json',{'attempts':attempts,'bootstrap_queries_per_asset':1,'active_poll_count':21,
            'clock_capsules':{a:len(c.capsules)for a,c in clocks.items()},'release_control_resolved':release_resolved,
            'actual_owned_client_exit_verified':owned_exit,'source_origin_is_not_active_anchor':True})
        if series is not None and(series.directory/'acquisition-series.json').exists():
            locations,inputs=layout.admission_files(series,clocks,directory);admission_sha=sha(canonical(inputs))
            _json(directory/'admission-input-locations.json',locations);_json(directory/'admission-input-inventory.json',inputs)
        if sum(v['bytes']for v in engine._inventory(directory).values())>policy.max_artifact_bytes:
            status='HOLD';failure={'reason':'G_artifact_budget_exceeded_originals_retained'}
        _json(directory/'result.json',{'kind':'native_bootstrap_active_V4g_outcome','status':status,'failure':failure,
            'policy_sha256':expected_policy_sha256,'source_receipt_sha256':expected_source_sha256,'transport_profile_sha256':transport_sha,
            'native_profile_sha256':profile_sha,'admission_input_inventory_sha256':admission_sha,
            'actual_owned_client_exit_verified':owned_exit,'full_series_requires_both_actual_worker_exits':True,
            'pending_source_queries':pending_queries,'artifact_inventory_final_for_full_admission':status==COMPLETE and not pending_queries,
            'inventory_is_HOLD_time_snapshot':status!=COMPLETE or pending_queries,
            'estimator_accuracy_or_GT_measured':False,'historical_attempts_modified':False})
        inventory=engine._inventory(directory);artifact_sha=sha(canonical(inventory));_json(directory/'sealed-artifact-inventory.json',inventory)
    return NativeCollectionOutcomeV4g(directory,status,artifact_sha,admission_sha,profile_sha,transport_sha,expected_source_sha256)


def _verify_pair_retention(directory,attempts):
    for query in range(22):
        pair=[v for v in attempts if v['query_index']==query]
        value=json.loads((directory/f'pair-{query:03d}-retention.json').read_bytes())
        require(len(pair)==2 and value['query_index']==query and value['original_first_receipts_unchanged']is True and
            {v['asset_id']for v in value['assets']}==set(ASSETS) and len(value['assets'])==2,
            'G_actual_pair_retention_receipt_required')
        finish={v['full_pair_finished_reference_epoch']for v in pair}
        require(len(finish)==1 and all(type(x)in(int,float)and math.isfinite(x)for x in finish),
            'G_actual_post_fsync_pair_completion_required')
        finish=next(iter(finish))
        require(value['pair_poll_clock_finished_reference_epoch']==max(v['finished_reference_epoch']for v in pair) and
            value['pair_poll_clock_finished_reference_epoch']<=value['before_retention_receipt_write_reference_epoch']<=finish and
            all(v['query_index']==query and 0<=v['append_monotonic_seconds'] and
                v['append_before_reference_epoch']<=v['append_after_reference_epoch']<=
                value['before_retention_receipt_write_reference_epoch'] for v in value['assets']),
            'G_durable_pair_cannot_precede_original_poll_clock_or_append')
        for attempt in pair:
            require(attempt['finished_reference_epoch']<=finish,'G_first_receipt_or_poll_time_rewritten')


def verify_native_development_collection_v4g(directory,*,expected_artifact_inventory_sha256,
        expected_admission_inventory_sha256,expected_native_profile_sha256,expected_transport_profile_sha256,expected_policy_sha256):
    """Validate G timing/custody, then invoke the original genuine V3 factories."""
    engine=_providers();capture,evidence=engine.native_providers();directory=Path(directory).resolve(strict=True)
    inventory=json.loads((directory/'sealed-artifact-inventory.json').read_bytes())
    require(sha(canonical(inventory))==expected_artifact_inventory_sha256,'sealed_G_inventory_pin_changed')
    actual=engine._inventory(directory);actual.pop('sealed-artifact-inventory.json',None)
    require(actual==inventory,'sealed_G_artifacts_changed_or_extra')
    policy=NativeCollectionPolicyV4g.from_bytes((directory/'prospective-policy.json').read_bytes(),expected_policy_sha256)
    outcome=json.loads((directory/'result.json').read_bytes())
    require(outcome['status']==COMPLETE and outcome['failure']is None and outcome['actual_owned_client_exit_verified']is True and
        outcome['pending_source_queries']is False and outcome['artifact_inventory_final_for_full_admission']is True and
        outcome['inventory_is_HOLD_time_snapshot']is False and
        outcome['policy_sha256']==expected_policy_sha256 and outcome['native_profile_sha256']==expected_native_profile_sha256 and
        outcome['transport_profile_sha256']==expected_transport_profile_sha256 and
        outcome['admission_input_inventory_sha256']==expected_admission_inventory_sha256,'incomplete_G_never_full_admitted')
    transport=json.loads((directory/'transport-profile.json').read_bytes())
    require(sha(canonical(transport))==expected_transport_profile_sha256 and transport['previous_helpers_sha256']==PREVIOUS_SHA and
        transport['transport_module_sha256']==previous.TRANSPORT_SHA and transport['worker_source_sha256']==previous.transport.WORKER_SHA256 and
        transport['client_module_sha256']==previous.CLIENT_MODULE_SHA and transport['client_timer_contract']==previous.CLIENT_TIMER_CONTRACT and
        transport['client_timer_contract_sha256']==previous.CLIENT_TIMER_CONTRACT_SHA,'pinned_G_transport_and_D_timer_contract_required')
    _verified_worker_exits(directory,transport['actual_workers'])
    account=json.loads((directory/'attempt-accounting.json').read_bytes());attempts=account['attempts']
    require(len(attempts)==44 and account['clock_capsules']=={a:23 for a in ASSETS}and account['release_control_resolved']is True,
        'full_G_bootstrap_active_accounting_required')
    expected={(a,'bootstrap',None,0)for a in ASSETS}|{(a,'active',i,i+1)for a in ASSETS for i in range(21)}
    require({(a['asset_id'],a['phase'],a['active_index'],a['query_index'])for a in attempts}==expected and
        all(a['status']=='captured'for a in attempts),'all_real_G_queries_required')
    schedule=json.loads((directory/'active-schedule.json').read_bytes());ready=json.loads((directory/'READY-lower-bound.json').read_bytes())
    origin=json.loads((directory/'series/profile.json').read_bytes())['native_delegated_admission_v3']['run_origin_epoch']
    require(schedule['active_offsets_seconds']==[i*2. for i in range(21)]and schedule['retry_or_catchup']is False and
        schedule['actual_last_scheduled_capture_epoch']==schedule['reference_anchor_epoch']+40 and
        0<=schedule['reference_anchor_epoch']-origin<=14 and
        schedule['actual_last_scheduled_capture_epoch']>=ready['advertised_final_capture_lower_bound_epoch'] and
        ready['advertised_final_capture_lower_bound_epoch']==ready['ready_reference_epoch']+40,
        'actual_G_anchor_and_honest_lower_bound_required')
    bootstrap=[a for a in attempts if a['phase']=='bootstrap']
    qualified=json.loads((directory/'bootstrap-qualified.json').read_bytes())
    require(origin<=min(a['started_reference_epoch']for a in bootstrap)and
        max(a['finished_reference_epoch']for a in bootstrap)<=qualified['reference_epoch']<=ready['ready_reference_epoch']<=
        schedule['reference_anchor_before_epoch']<=schedule['reference_anchor_epoch']<=schedule['recorded_after_first_dispatch_epoch']and
        all(0<=a['started_reference_epoch']-origin<=10 for a in bootstrap),'actual_G_bootstrap_before_READY_before_anchor_required')
    for row in attempts:
        if row['phase']=='active':
            jitter=row['dispatch_monotonic_seconds']-schedule['monotonic_anchor_seconds']-2*row['active_index']
            require(0<=jitter<=.25 and jitter==row['active_dispatch_jitter_seconds'],'fixed_G_active_cadence_required')
    release=json.loads((directory/'client-release.json').read_bytes());client=json.loads((directory/'client-outcome.json').read_bytes())
    start=json.loads((directory/'client-barrier.json').read_bytes())
    require(0<=release['reference_epoch']-ready['ready_reference_epoch']<=5 and start['timer_contract']==previous.CLIENT_TIMER_CONTRACT and
        start['timer_contract_sha256']==previous.CLIENT_TIMER_CONTRACT_SHA and client.get('complete')is True and
        client.get('activity_started')is True and client.get('activity_complete')is True and client.get('exit_code')==0 and
        previous._owned_client_exit(client),'actual_G_START_and_D_activity_exit_required')
    pre=json.loads((directory/'client-preclock.json').read_bytes());post=json.loads((directory/'client-postclock.json').read_bytes())
    require(_client_clock_support(pre+post,transport['config']['reference_clock_id'])==
        json.loads((directory/'client-clock-support.json').read_bytes()),'original_four_sample_G_client_clock_support_changed')
    for asset in ASSETS:
        close=json.loads((directory/(f'worker-{asset}-close-budget.json')).read_bytes())
        origin_worker=transport['worker_reference_before_launch_epoch'][asset]
        require(close['worker_reference_before_launch_epoch']==origin_worker and
            close['actual_worker_lifetime_seconds']==close['close_finished_reference_epoch']-origin_worker and
            0<=close['actual_worker_lifetime_seconds']<=85 and 0<=close['actual_close_seconds']<=5 and
            0<=close['close_finished_reference_epoch']-close['close_before_reference_epoch']<=5 and
            abs(close['actual_close_seconds']-(close['close_finished_reference_epoch']-close['close_before_reference_epoch']))<=.05,
            'actual_G_worker_close_and_90s_lifetime_budget_required')
    _source_budget(origin,schedule,attempts,policy)
    locations=json.loads((directory/'admission-input-locations.json').read_bytes())
    inputs=json.loads((directory/'admission-input-inventory.json').read_bytes())
    require(set(inputs)==set(locations)and sha(canonical(inputs))==expected_admission_inventory_sha256,'original_G_input_inventory_required')
    files={}
    for name,relative in locations.items():
        path=directory/relative
        files[name]=layout.checked_read(directory,path,layout.MAX_CAPTURE_BYTES)
        require(sha(files[name])==inputs[name],'G_original_input_pin_changed')
    layout.validate_locations(directory,locations,files)
    _verify_pair_retention(directory,attempts)
    pairs={asset:[(files.pop(f'clock-{asset}-{i:03d}.json'),files.pop(f'clock-receipt-{asset}-{i:03d}.json'))for i in range(23)]for asset in ASSETS}
    enrollment=evidence.verify_enrollment(json.loads(files['profile.json']),expected_profile_sha256=expected_native_profile_sha256)
    # This is the original public factory; no private capability is constructed.
    return evidence.verify_native_series_v3(files,pairs,enrollment,expected_input_inventory_sha256=expected_admission_inventory_sha256)
