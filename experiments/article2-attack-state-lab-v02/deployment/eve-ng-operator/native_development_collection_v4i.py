"""One genuine bootstrap followed by twenty-one fixed 2s active native acquisitions.

This prospective profile is separate from B/C/D/E attempts. It reuses their
unchanged source reader, V3 wire, persistent worker and phase-timed D client.
Only the explicit I verifier returns a full genuine series after owned exits.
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
import native_retention_writer_v4h as retention
import native_clock_capsule_fifo_v4i as clock_adapter

HERE=Path(__file__).resolve().parent
PREVIOUS_SHA='ee4acf864c65fc413a3f5515b07ccf70f631fbe5b083488b712422762a9380f6'
LAYOUT_SHA='16f99717caa861561ef76697d8acb34c99e06adecaf3d2d3ef6d7b4fd4badfcd'
CLOCK_ADAPTER_SHA='d1b6d3be64652ea1b67b9efd073464c80ffd1a729202dd50ea69eca888792dbf'
PARENT_H_SHA='f21628b2d63416d6842ea3856992c1e0396ac1af5aae97733cb7b5c1462f4998'
RETENTION_SHA='bbb5304b6a049f61f115b8504941318ee409d3bb1c046c06815abbf4fc7ab051'
PARENT_G_SHA='ba85cddbf5863e5198de0dc36f471f1a949eddfa3bf3e2bfef25681168204e03'
ASSETS=('DMZ','INTERNAL')
COMPLETE='complete_native_V4i_bootstrap_active_workers_exited_pending_independent_verification'


def _json(path,value):durable_write(path,canonical(value)+b'\n')


def _providers():
    require(Path(previous.__file__).resolve()==HERE/'native_development_collection_v4d.py'and
        sha(Path(previous.__file__).read_bytes())==PREVIOUS_SHA,'pinned_unchanged_D_client_transport_helpers_required')
    require(Path(layout.__file__).resolve()==HERE/'native_single_copy_series_v4g.py' and
        sha(Path(layout.__file__).read_bytes())==LAYOUT_SHA,'pinned_I_single_copy_layout_required')
    require(Path(retention.__file__).resolve()==HERE/'native_retention_writer_v4h.py'and
        sha(Path(retention.__file__).read_bytes())==RETENTION_SHA,'pinned_I_bounded_FIFO_writer_required')
    require(Path(clock_adapter.__file__).resolve()==HERE/'native_clock_capsule_fifo_v4i.py'and
        sha(Path(clock_adapter.__file__).read_bytes())==CLOCK_ADAPTER_SHA,'I_explicit_capsule_FIFO_adapter_pin_required')
    clock_adapter.check_original()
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
class NativeCollectionPolicyV4i:
    schema_version:int=4
    kind:str='prospective_native_bootstrap_then_active_collection_v4i'
    previous_adapter_sha256:str=PREVIOUS_SHA
    transport_module_sha256:str=previous.TRANSPORT_SHA
    clock_module_sha256:str=previous.CLOCK_SHA
    client_module_sha256:str=previous.CLIENT_MODULE_SHA
    client_timer_contract_sha256:str=previous.CLIENT_TIMER_CONTRACT_SHA
    single_copy_layout_module_sha256:str=LAYOUT_SHA
    retention_writer_module_sha256:str=RETENTION_SHA
    parent_G_collector_sha256:str=PARENT_G_SHA
    parent_H_collector_sha256:str=PARENT_H_SHA
    clock_capsule_FIFO_adapter_sha256:str=CLOCK_ADAPTER_SHA
    retention_queue_capacity_pairs:int=1
    retention_writer_threads:int=1
    metadata_cleanup_budget_seconds:float=5.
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
        require(type(raw)is bytes and sha(raw)==expected_sha256,'prospective_I_policy_pin_changed')
        value=json.loads(raw);require(type(value)is dict and set(value)==set(asdict(cls())),'closed_I_policy_required')
        return cls(**value).validate()


@dataclass(frozen=True)
class NativeCollectionConfigV4i:
    run_id:str
    component_id:str
    reference_clock_id:str
    expected_host_key_fingerprints:dict


@dataclass(frozen=True)
class NativeCollectionOutcomeV4i:
    directory:Path
    status:str
    artifact_inventory_sha256:str|None  # On HOLD this pins only the observed snapshot; late originals may follow.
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
        _json(self.directory/'actual-READY-release-budget.json',{'kind':'actual_V4i_pre_release_control_budget',
            'reference_epoch':now,'advertised_final_capture_lower_bound_epoch':lower,'remaining_capture_lower_bound_seconds':remaining,
            'required_capture_seconds':required,'actual_client_barrier_remaining_seconds':barrier,
            'required_barrier_seconds':self.policy.client_launch_budget_seconds+self.policy.minimum_client_barrier_extra_margin_seconds,
            'legacy_horizon_field_is_lower_bound_not_actual_schedule':True,'source_evidence':False})
        require(remaining>=required and barrier>=self.policy.client_launch_budget_seconds+
            self.policy.minimum_client_barrier_extra_margin_seconds,'I_actual_READY_slack_insufficient_no_START')
        return self.original.release(dict(ready,last_scheduled_capture_epoch=lower,
            legacy_last_scheduled_capture_epoch_is_conservative_lower_bound=True,explicit_collection_version='V4i'))


def _finish_owned(guarded,release_future,release_resolved,directory):
    """Never send console cleanup while START acceptance is still uncertain."""
    if not guarded.start_attempted and not getattr(guarded.original,'started',False):return True
    require(release_future is None or release_resolved,'I_START_control_unresolved_no_parallel_console_cleanup')
    if guarded.finish_started:
        require(guarded.finish_done.is_set()and guarded.finish_error is None,'I_existing_owned_finish_unresolved')
        value=guarded.finish_result
    elif getattr(guarded.original,'finished',False):value=getattr(guarded.original,'last_outcome',None)
    else:
        require(getattr(guarded.original,'started',False),'I_start_attempt_without_owned_identity_unresolved')
        if not getattr(guarded.original,'released',False):
            _json(directory/'client-owned-abort.json',guarded.original.abort_barrier())
        value=guarded.finish()
    _json(directory/'actual-owned-client-exit.json',value)
    require(previous._owned_client_exit(value),'I_owned_client_exit_unresolved_no_source_rotation')
    return True


def _verified_worker_exits(directory,expected_workers):
    for asset in ASSETS:
        value=json.loads((directory/('worker-'+asset)/'worker-exit.json').read_bytes())
        require(set(value)=={'kind','worker','actual_SSH_exit_code','stdout_suffix_bytes','stderr_bytes','queries'} and
            value['kind']=='actual_persistent_root_SSH_worker_exit_v4c' and value['worker']==expected_workers[asset] and
            type(value['actual_SSH_exit_code'])is int and
            value['actual_SSH_exit_code']==value['stdout_suffix_bytes']==value['stderr_bytes']==0 and
            type(value['queries'])is int and value['queries']==22,
            'both_actual_clean_22_query_worker_exits_required_for_full_I_admission')


def _source_budget(origin,schedule,attempts,policy,drain_finished_reference_epoch):
    final=[a for a in attempts if a['phase']=='active'and a['active_index']==policy.active_poll_count-1]
    require(len(final)==2 and {v['asset_id']for v in final}==set(ASSETS)and all(v['status']=='captured'for v in final),
        'both_actual_final_I_polls_required')
    last_pair=max(v['full_pair_finished_reference_epoch']for v in final)
    require(type(drain_finished_reference_epoch)in(int,float)and math.isfinite(drain_finished_reference_epoch)and
        drain_finished_reference_epoch>=last_pair,'I_actual_writer_exit_and_durable_drain_required')
    end=drain_finished_reference_epoch
    tail=end-schedule['actual_last_scheduled_capture_epoch']
    margin=policy.source_epoch_max_seconds-(end-origin)
    require(0<=tail<=policy.reserved_final_poll_and_clock_seconds and margin>=policy.minimum_source_tail_margin_seconds,
        'I_actual_final_poll_or_clock_consumed_reserved_source_margin')
    return {'kind':'actual_completed_V4i_source_budget','source_origin_epoch':origin,
        'last_poll_and_clock_completion_epoch':end,'last_poll_and_clock_tail_seconds':tail,
        'legacy_last_poll_fields_include_full_metadata_drain':True,
        'source_clock_handoff_means_unchanged_sample_primary_receipt_not_FIFO_capsule':True,
        'last_source_query_and_clock_completion_epoch':max(v['finished_reference_epoch']for v in final),
        'last_source_pair_received_reference_epoch':max(v['source_pair_received_reference_epoch']for v in final),
        'last_metadata_pair_completion_epoch':last_pair,'metadata_writer_drain_finished_reference_epoch':end,
        'full_metadata_drain_tail_seconds':tail,'actual_source_margin_seconds':margin,
        'source_budget_excludes_later_client_drain_worker_close_and_offline_verification':True,
        'full_pair_includes_once_retained_originals_entry_map_and_retention_receipt_durability':True,
        'full_pair_includes_actual_FIFO_clock_capsule_and_receipt_fsync':True,
        'final_drain_includes_actual_FIFO_writer_exit_receipt_fsync':True}


def collect_native_development_v4i(source_receipt_path,*,expected_source_sha256,connections,config,policy_raw,
        expected_policy_sha256,output_directory,client_controller,wall_ns=time.time_ns,perf_ns=time.perf_counter_ns,
        perf_counter=time.perf_counter,sleep=time.sleep):
    engine=_providers();policy=NativeCollectionPolicyV4i.from_bytes(policy_raw,expected_policy_sha256)
    engine.NativeCollectionConfigV4b(**asdict(config)).validate();engine._validate_connections(connections,config)
    capture,evidence=engine.native_providers()
    sources,activity_end=engine.load_actual_native_sources(source_receipt_path,expected_source_sha256)
    directory=Path(output_directory).absolute()
    layout.checked_directory(directory.parent)
    require(not directory.exists()and directory.parent.is_dir(),'new_I_capture_directory_required')
    directory.mkdir(mode=0o700);durable_write(directory/'prospective-policy.json',policy_raw)
    offsets=[i*policy.active_period_seconds for i in range(policy.active_poll_count)]
    _json(directory/'reserved-active-offsets.json',{'kind':'prospective_V4i_active_offsets','active_offsets_seconds':offsets,
        'bootstrap_is_outside_active_cadence':True,'retry_or_catchup':False})
    _json(directory/'reservation.json',{'kind':'prospective_native_V4i_reservation','config':asdict(config),
        'source_receipt_sha256':expected_source_sha256,'policy_sha256':expected_policy_sha256,'source_epochs':sources,
        'permissions_and_collection_are_not_state_GT':True})
    for index in range(policy.total_queries_per_asset):
        for asset in ASSETS:(directory/(f'poll-{index:03d}-{asset}')).mkdir(mode=0o700)
    workers={};clocks={};origins={};launched=set();attempts=[];series=None;enrollment=None
    source_origin=None;profile_sha=None;transport_sha=None;admission_sha=None;schedule=None
    status='HOLD';failure=None;release_future=None;release_ready=None;release_resolved=False
    source_jobs=[];submitted_jobs={};owned_exit=False
    writer=None;writer_state=None;drain_finished=None;source_origin_monotonic=None;artifact_sha=None
    first_active_dispatch={a:threading.Event()for a in ASSETS}
    guarded=_OwnedClient(client_controller,policy,directory,wall_ns)
    pool=ThreadPoolExecutor(max_workers=3,thread_name_prefix='native-I-owned')

    def drain_release(wait=False):
        nonlocal release_resolved
        if release_future is None or release_resolved:return
        if not wait and not release_future.done():
            require(wall_ns()/1e9-release_ready['ready_reference_epoch']<=policy.client_launch_budget_seconds,
                'I_async_START_deadline_elapsed_no_retry')
            return
        value=release_future.result(timeout=20 if wait else None)
        _json(directory/'client-release.json',value)
        require(type(value)is dict and type(value.get('reference_epoch'))in(int,float)and math.isfinite(value['reference_epoch']),
            'actual_I_START_reference_receipt_required')
        # A late but well-formed completed control receipt still permits safe
        # owned cleanup; the timing violation itself remains a collection HOLD.
        release_resolved=True
        require(0<=value['reference_epoch']-release_ready['ready_reference_epoch']<=policy.client_launch_budget_seconds,
            'I_actual_START_outside_reserved_launch_budget')

    def dispatch(query_index,phase,active_index=None):
        jobs=[]
        for asset in ASSETS:
            job=pool.submit(poll,asset,query_index,phase,active_index)
            submitted_jobs[(asset,query_index)]=job;jobs.append(job)
        return jobs

    def poll(asset,query_index,phase,active_index=None):
        folder=directory/(f'poll-{query_index:03d}-{asset}')
        started=wall_ns()/1e9;dispatch_time=perf_counter();raw=receipt=None;postclock=False;clock_snapshot=None
        if phase=='active'and active_index==0:first_active_dispatch[asset].set()
        item={'asset_id':asset,'query_index':query_index,'phase':phase,'active_index':active_index,
            'status':'failed','started_reference_epoch':started,'dispatch_monotonic_seconds':dispatch_time}
        try:
            require(started-source_origin<=policy.source_epoch_max_seconds,'I_unchanged_60s_epoch_exceeded_before_query')
            if phase=='bootstrap':
                require(started-source_origin<=policy.maximum_setup_to_bootstrap_seconds,'I_bootstrap_setup_budget_exceeded')
            else:
                jitter=dispatch_time-schedule['monotonic_anchor_seconds']-offsets[active_index]
                item['active_dispatch_jitter_seconds']=jitter
                require(0<=jitter<=policy.maximum_start_jitter_seconds,'I_fixed_active_cadence_overrun_no_catchup')
            raw,receipt=workers[asset].collect(evidence.reader_query(enrollment,asset),output_directory=folder)
            binding=json.loads(raw)['listener_binding']
            require(binding['pid']==sources[asset]['listener_pid']and binding['start_ticks']==sources[asset]['listener_start_ticks']and
                binding['invocation_id']==sources[asset]['invocation_id'],'live_I_listener_epoch_changed')
            postclock=True;clocks[asset].sample();clock_snapshot=clocks[asset].freeze_post_sample(query_index);item['status']='captured'
        except BaseException as error:
            if raw is None and(folder/'capture.json').exists()and(folder/'receipt.json').exists():
                raw=(folder/'capture.json').read_bytes();receipt=(folder/'receipt.json').read_bytes()
            if not postclock:
                try:clocks[asset].sample();item['post_failure_clock_primary_receipt_retained']=True
                except BaseException as clock_error:item['post_failure_clock_error_type']=type(clock_error).__name__
            item.update(error_type=type(error).__name__,reason=str(error)if isinstance(error,ValueError)else'I_native_poll_failed')
        finally:
            # Original capture/receipt and unchanged post-clock SAMPLE fsyncs are
            # complete here. Derived capsule + series metadata use the FIFO.
            item['finished_reference_epoch']=wall_ns()/1e9
            item['source_query_clock_finished_monotonic_seconds']=perf_counter()
            if receipt:item['receipt_epoch']=json.loads(receipt)['reference_received_epoch']
        ref=None
        if raw and receipt:ref={'capture_sha256':sha(raw),'receipt_sha256':sha(receipt),
            'capture_bytes':len(raw),'receipt_bytes':len(receipt),'clock_snapshot':clock_snapshot}
        return item,ref

    def retain_pair(query,pair):
        before=wall_ns()/1e9;mono=perf_counter();timings=[]
        for part in sorted(pair['results'],key=lambda v:v['item'].get('receipt_epoch',float('inf'))):
            item=part['item'];ref=part['originals'];asset=item['asset_id']
            require(item['query_index']==query and item['status']=='captured'and type(ref)is dict,
                'I_only_real_completed_source_pairs_can_be_retained')
            folder=directory/f'poll-{query:03d}-{asset}'
            raw=layout.checked_read(directory,folder/'capture.json',layout.MAX_CAPTURE_BYTES)
            receipt=layout.checked_read(directory,folder/'receipt.json',65536)
            require(sha(raw)==ref['capture_sha256']and len(raw)==ref['capture_bytes']and
                sha(receipt)==ref['receipt_sha256']and len(receipt)==ref['receipt_bytes'],
                'I_first_durable_original_changed_before_async_retention')
            committed=clocks[asset].commit_frozen_capsule(ref['clock_snapshot'])
            require(committed['query_index']==query,'I_same_query_clock_capsule_required')
            item['clock_capsule_both_files_durable_reference_epoch']=committed['capsule_both_files_durable_reference_epoch']
            _json(directory/f'poll-{query:03d}-{asset}-attempt.json',item)
            append_before=wall_ns()/1e9;append_mono=perf_counter()
            series.append(asset,raw,receipt,capture_path=folder/'capture.json',receipt_path=folder/'receipt.json')
            timings.append({'asset_id':asset,'query_index':query,'clock_capsule_commit':committed,'append_before_reference_epoch':append_before,
                'append_after_reference_epoch':wall_ns()/1e9,'append_monotonic_seconds':perf_counter()-append_mono})
        _json(directory/f'pair-{query:03d}-retention.json',{'kind':'actual_I_once_retained_pair_metadata_durability',
            'query_index':query,'assets':timings,'original_first_receipts_unchanged':True,'capsules_committed_in_FIFO_before_series_append':True,
            'retention_started_reference_epoch':before,'retention_started_monotonic_seconds':mono,
            'source_pair_received_reference_epoch':pair['source_pair_received_reference_epoch'],
            'source_pair_received_monotonic_seconds':pair['source_pair_received_monotonic_seconds'],
            'pair_poll_clock_finished_reference_epoch':max(v['item']['finished_reference_epoch']for v in pair['results']),
            'before_retention_receipt_write_reference_epoch':wall_ns()/1e9})
        return {'query_index':query,'retention_started_reference_epoch':before,'retention_started_monotonic_seconds':mono,
            'full_pair_finished_reference_epoch':wall_ns()/1e9,'full_pair_finished_monotonic_seconds':perf_counter()}

    def harvest():
        if writer is None:return
        completed=writer.snapshot()['completion_records']
        for item in attempts:
            record=completed.get(str(item['query_index']))
            if record is not None:item.update(record)

    def retain_results(jobs):
        results=[job.result()for job in jobs]
        received=wall_ns()/1e9;received_mono=perf_counter()
        for item,_ in results:
            item['source_pair_received_reference_epoch']=received
            item['source_pair_received_monotonic_seconds']=received_mono;attempts.append(item)
        require(all(item['status']=='captured'for item,_ in results),'I_native_poll_failed_originals_retained')
        require(received-source_origin<=policy.source_epoch_max_seconds,'I_unchanged_60s_epoch_exceeded_after_query_clock')
        query=results[0][0]['query_index']
        require(len(results)==2 and{v[0]['asset_id']for v in results}==set(ASSETS)and
            all(v[0]['query_index']==query for v in results),'I_complete_same_query_pair_required')
        if query==0:deadline=source_origin_monotonic+policy.maximum_origin_to_active_anchor_seconds
        else:deadline=schedule['monotonic_anchor_seconds']+(offsets[query]if query<21 else offsets[-1]+policy.reserved_final_poll_and_clock_seconds)
        if 0<query<21:deadline+=policy.maximum_start_jitter_seconds
        if 0<query<21:
            require(received_mono<=deadline,'I_fixed_active_cadence_overrun_no_catchup')
        elif query==21:
            require(received_mono<=deadline,'I_actual_final_poll_or_clock_consumed_reserved_source_margin')
        writer.submit(query,{'results':[{'item':item,'originals':ref}for item,ref in results],
            'source_pair_received_reference_epoch':received,'source_pair_received_monotonic_seconds':received_mono},
            deadline_monotonic=deadline)
        harvest()

    try:
        require(wall_ns()/1e9+60+5<activity_end,'fresh_I_source_context_horizon_required')
        for asset in ASSETS:
            launched.add(asset)
            workers[asset]=previous.transport.PersistentNativeRootV4c(connections[asset],asset,sources[asset]['boot_id'],
                directory/('worker-'+asset),config.reference_clock_id,
                expected_host_key_fingerprint=config.expected_host_key_fingerprints[asset],wall_ns=wall_ns,perf_ns=perf_ns)
            origins[asset]=json.loads((workers[asset].directory/'worker-ready-first-receipt.json').read_bytes())['reference_before_epoch']
        transport_profile={'schema_version':4,'kind':'native_bootstrap_active_transport_profile_v4i','config':asdict(config),
            'source_receipt_sha256':expected_source_sha256,'policy_sha256':expected_policy_sha256,'previous_helpers_sha256':PREVIOUS_SHA,
            'clock_capsule_FIFO_adapter_sha256':CLOCK_ADAPTER_SHA,'unchanged_synchronous_clock_module_sha256':previous.CLOCK_SHA,
            'transport_module_sha256':previous.TRANSPORT_SHA,'worker_source_sha256':previous.transport.WORKER_SHA256,
            'client_module_sha256':previous.CLIENT_MODULE_SHA,'client_timer_contract':previous.CLIENT_TIMER_CONTRACT,
            'client_timer_contract_sha256':previous.CLIENT_TIMER_CONTRACT_SHA,'actual_workers':{a:w.worker for a,w in workers.items()},
            'worker_reference_before_launch_epoch':origins,'bootstrap_is_not_active_poll_or_state_GT':True,
            'per_query_outcome_is_not_standalone_SSH_exit':True}
        transport_sha=sha(canonical(transport_profile));_json(directory/'transport-profile.json',transport_profile)
        for asset in ASSETS:
            clocks[asset]=clock_adapter.CapsuleFIFOClockV4i(engine.ActualClockChannel(connections[asset],asset,sources[asset]['boot_id'],directory/('clock-'+asset),
                config.reference_clock_id,wall_ns=wall_ns,perf_ns=perf_ns))
            clocks[asset].sample();clocks[asset].sample();clocks[asset].capsule()
        source_origin=wall_ns()/1e9;source_origin_monotonic=perf_counter()
        require(all(0<=source_origin-v<=policy.maximum_worker_age_at_source_origin_seconds for v in origins.values()),
            'I_worker_age_at_original_source_origin_exceeded')
        _json(directory/'source-enrollment-origin.json',{'reference_epoch':source_origin,'monotonic_seconds':source_origin_monotonic,
            'stage':'before_BOTH_actual_source_baselines','source_epoch_max_seconds':60})
        baselines={asset:engine.actual_baseline(connections[asset],sources[asset],directory/('baseline-'+asset),wall_ns,perf_ns)['source']for asset in ASSETS}
        profile={'native_delegated_admission_v3':{'schema_version':3,'kind':evidence.ENROLLMENT_KIND,
            'kernel_proof_contract':capture.KERNEL_PROOF_CONTRACT,'run_id':config.run_id,'reference_clock_id':config.reference_clock_id,
            'run_origin_epoch':source_origin,'observer_epoch_id':str(uuid.uuid4()),'provider_sha256':evidence._MODULE_SHA,
            'source_sha256':capture.source_pins(),'sources':baselines,'max_events':policy.max_total_events,'max_bytes':policy.max_series_bytes}}
        profile_sha=sha(canonical(profile));enrollment=evidence.verify_enrollment(profile,expected_profile_sha256=profile_sha)
        require(capture.SERIES_KIND==layout.SERIES_KIND,'unchanged_V3_series_schema_required')
        series=layout.SingleCopyNativeSeriesV4g(directory/'series',profile)
        writer=retention.NativePairRetentionWriterV4h(retain_pair,wall_ns=wall_ns,perf_counter=perf_counter,sleep=sleep)
        pre=[guarded.clock_sample('native-I-pre-1'),guarded.clock_sample('native-I-pre-2')]
        _json(directory/'client-preclock.json',pre)
        require(all(v.get('accepted')is True for v in pre),'I_client_preclock_refused')
        _json(directory/'client-barrier.json',guarded.start())
        source_jobs=dispatch(0,'bootstrap');retain_results(source_jobs);source_jobs=[]
        writer.wait_completed(0,deadline_monotonic=source_origin_monotonic+policy.maximum_origin_to_active_anchor_seconds);harvest()
        # Existing genuine prefix verifier; its temporary result is control
        # qualification only and is never exported as a full I epoch.
        layout.verify_open_prefix(series,clocks,enrollment,evidence)
        _json(directory/'bootstrap-qualified.json',{'kind':'genuine_bootstrap_prefix_qualified_V4i',
            'reference_epoch':wall_ns()/1e9,'entries':len(series.entries),'full_epoch_admitted':False,'q0_or_absence_proved':False})
        stamp=wall_ns()/1e9
        release_ready={'kind':'NATIVE_DEVELOPMENT_V4_READY','operator_collection_version':'V4i','run_id':config.run_id,
            'component_id':config.component_id,'source_receipt_sha256':expected_source_sha256,'profile_sha256':profile_sha,
            'policy_sha256':expected_policy_sha256,'source_epochs':sources,'ready_reference_epoch':stamp,'client_wall_seconds':25,
            'advertised_final_capture_lower_bound_epoch':stamp+offsets[-1],'advertised_horizon_is_not_actual_schedule':True}
        _json(directory/'READY-lower-bound.json',release_ready)
        # NO durable write between this real anchor and the first dispatches.
        before=wall_ns()/1e9;anchor=perf_counter();after=wall_ns()/1e9
        require(after-source_origin<=policy.maximum_origin_to_active_anchor_seconds and
            after+offsets[-1]+policy.reserved_final_poll_and_clock_seconds+policy.minimum_source_tail_margin_seconds<=source_origin+60,
            'I_origin_to_active_anchor_budget_exceeded_NO_START')
        schedule={'kind':'actual_V4i_active_schedule','reference_anchor_before_epoch':before,'reference_anchor_epoch':after,
            'monotonic_anchor_seconds':anchor,'active_offsets_seconds':offsets,'active_poll_count':21,'period_seconds':2.,
            'actual_last_scheduled_capture_epoch':after+offsets[-1],
            'advertised_final_capture_lower_bound_epoch':release_ready['advertised_final_capture_lower_bound_epoch'],
            'bootstrap_queries_per_asset':1,'retry_or_catchup':False}
        require(schedule['actual_last_scheduled_capture_epoch']>=release_ready['advertised_final_capture_lower_bound_epoch'],
            'I_actual_schedule_shorter_than_advertised_lower_bound_NO_START')
        source_jobs=dispatch(1,'active',0)
        require(all(event.wait(policy.maximum_start_jitter_seconds)for event in first_active_dispatch.values())and
            perf_counter()-anchor<=policy.maximum_start_jitter_seconds,'I_first_active_dispatch_budget_exceeded_NO_START')
        release_future=pool.submit(guarded.release,dict(release_ready))
        dispatched=wall_ns()/1e9
        _json(directory/'active-schedule.json',dict(schedule,recorded_after_first_dispatch_epoch=dispatched))
        retain_results(source_jobs);source_jobs=[];drain_release()
        for active_index in range(1,policy.active_poll_count):
            drain_release();due=anchor+offsets[active_index]
            while perf_counter()<due:sleep(min(.05,max(0,due-perf_counter())))
            require(perf_counter()-due<=policy.maximum_start_jitter_seconds,'I_fixed_active_cadence_overrun_no_catchup')
            source_jobs=dispatch(active_index+1,'active',active_index)
            retain_results(source_jobs);source_jobs=[]
        drain_release(wait=True)
        deadline=anchor+offsets[-1]+policy.reserved_final_poll_and_clock_seconds
        writer.close(timeout_seconds=max(0.,deadline-perf_counter()));writer_state=writer.snapshot();harvest()
        require(writer_state['quiescent']and writer_state['failure']is None and
            writer_state['completed_queries']==list(range(22)),'I_final_FIFO_drain_or_exit_unresolved')
        _json(directory/'retention-writer-exit.json',writer_state)
        drain_finished=wall_ns()/1e9
        _source_budget(source_origin,schedule,attempts,policy,drain_finished)
        outcome=guarded.finish();_json(directory/'client-outcome.json',outcome)
        require(outcome.get('complete')is True and outcome.get('activity_started')is True and outcome.get('activity_complete')is True and
            outcome.get('exit_code')==0 and previous._owned_client_exit(outcome),'I_actual_D_activity_and_owned_exit_required')
        owned_exit=True
        post=[guarded.clock_sample('native-I-post-1'),guarded.clock_sample('native-I-post-2')]
        _json(directory/'client-postclock.json',post)
        require(all(v.get('accepted')is True for v in post),'I_client_postclock_refused')
        support=_client_clock_support(pre+post,config.reference_clock_id)
        if callable(getattr(guarded,'clock_capsule',None)):
            require(guarded.clock_capsule(config.reference_clock_id)==support,'I_original_client_clock_support_mismatch')
        _json(directory/'client-clock-support.json',support)
        _json(directory/'actual-completed-source-budget.json',_source_budget(source_origin,schedule,attempts,policy,drain_finished))
        for asset in ASSETS:
            close_before=wall_ns()/1e9;before_close=perf_ns();workers[asset].close()
            close_after=wall_ns()/1e9;elapsed=(perf_ns()-before_close)/1e9
            _json(directory/(f'worker-{asset}-close-budget.json'),{'actual_close_seconds':elapsed,
                'close_before_reference_epoch':close_before,'close_finished_reference_epoch':close_after,
                'worker_reference_before_launch_epoch':origins[asset],'actual_worker_lifetime_seconds':close_after-origins[asset]})
            require(0<=elapsed<=policy.worker_close_budget_seconds and 0<=close_after-origins[asset]<=
                policy.worker_external_timeout_seconds-policy.minimum_worker_tail_margin_seconds,'I_actual_worker_close_budget_exceeded')
        _verified_worker_exits(directory,transport_profile['actual_workers'])
        status=COMPLETE
    except BaseException as error:
        failure={'error_type':type(error).__name__,'reason':str(error)if isinstance(error,ValueError)else'I_collection_failed_originals_retained'}
    finally:
        if release_future is not None and not release_resolved:
            try:drain_release(wait=True)
            except BaseException as error:
                _json(directory/'client-release-HOLD.json',{'error_type':type(error).__name__,
                    'control_resolved':False,'no_parallel_ABORT_or_finish':True})
        try:owned_exit=_finish_owned(guarded,release_future,release_resolved,directory)
        except BaseException as error:
            status='HOLD';_json(directory/'client-owned-cleanup-HOLD.json',{'error_type':type(error).__name__,
                'reason':str(error)if isinstance(error,ValueError)else'I_owned_exit_unresolved','no_source_rotation':True})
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
        if unresolved:status='HOLD';failure={'reason':'I_actual_worker_exit_unresolved','assets':sorted(set(unresolved))}
        if writer is not None:
            if not writer.snapshot()['quiescent']:writer.close(timeout_seconds=policy.metadata_cleanup_budget_seconds)
            writer_state=writer.snapshot();harvest()
            if not writer_state['quiescent']:
                status='HOLD';failure={'reason':'I_retention_writer_exit_unresolved'}
            elif writer_state['failure']is not None:
                status='HOLD'
                if failure is None:failure={'reason':'I_retention_writer_failed_originals_retained'}
            if not(directory/'retention-writer-exit.json').exists():_json(directory/'retention-writer-exit.json',writer_state)
        writer_quiescent=writer is None or writer_state['quiescent']
        # The writer owns clock-capsule fsyncs: it must EXIT before close.
        for clock in clocks.values():
            if pending_queries or not writer_quiescent:
                status='HOLD';continue
            try:clock.close()
            except BaseException:
                status='HOLD';failure={'reason':'I_actual_clock_exit_unresolved'}
        known={(a['asset_id'],a['query_index'])for a in attempts}
        for key,job in submitted_jobs.items():
            if key in known or not job.done():continue
            try:item,_=job.result()
            except BaseException:continue
            attempts.append(item);known.add(key)
        # A source failure is retained as such, never forged into a queued
        # successful pair. Its first raw originals are already on disk.
        submitted=set()if writer_state is None else set(writer_state['submitted_queries'])
        if writer_quiescent:
            for item in attempts:
                path=directory/f"poll-{item['query_index']:03d}-{item['asset_id']}-attempt.json"
                if item['query_index']not in submitted and not path.exists():_json(path,item)
        for query_index in range(22):
            for asset in ASSETS:
                if(asset,query_index)in known:continue
                job=submitted_jobs.get((asset,query_index))
                missing='not_attempted_after_HOLD'if job is None else(
                    'inflight_at_HOLD_no_exit_proof'if not job.done()else'attempt_outcome_unresolved_after_HOLD')
                attempts.append({'asset_id':asset,'query_index':query_index,'phase':'bootstrap'if query_index==0 else'active',
                    'active_index':None if query_index==0 else query_index-1,'status':missing})
        if writer_quiescent and not pending_queries and series is not None and series.entries and not series.closed and not series.fault:
            try:series.finalize()
            except BaseException:status='HOLD';failure={'reason':'I_series_finalize_failed'}
        _json(directory/'attempt-accounting.json',{'attempts':attempts,'bootstrap_queries_per_asset':1,'active_poll_count':21,
            'clock_capsules':{a:len(c.capsules)for a,c in clocks.items()},'release_control_resolved':release_resolved,
            'actual_owned_client_exit_verified':owned_exit,'source_origin_is_not_active_anchor':True,
            'metadata_writer_quiescent':writer_quiescent,'retention_drain_finished_reference_epoch':drain_finished})
        stable=writer_quiescent and not pending_queries
        if stable and series is not None and(series.directory/'acquisition-series.json').exists():
            locations,inputs=layout.admission_files(series,clocks,directory);admission_sha=sha(canonical(inputs))
            _json(directory/'admission-input-locations.json',locations);_json(directory/'admission-input-inventory.json',inputs)
        if stable and sum(v['bytes']for v in engine._inventory(directory).values())>policy.max_artifact_bytes:
            status='HOLD';failure={'reason':'I_artifact_budget_exceeded_originals_retained'}
        _json(directory/'result.json',{'kind':'native_bootstrap_active_V4i_outcome','status':status,'failure':failure,
            'policy_sha256':expected_policy_sha256,'source_receipt_sha256':expected_source_sha256,'transport_profile_sha256':transport_sha,
            'native_profile_sha256':profile_sha,'admission_input_inventory_sha256':admission_sha,
            'actual_owned_client_exit_verified':owned_exit,'full_series_requires_both_actual_worker_exits':True,
            'pending_source_queries':pending_queries,'metadata_writer_quiescent':writer_quiescent,
            'metadata_writer_failure':None if writer_state is None else writer_state['failure'],
            'artifact_inventory_final_for_full_admission':status==COMPLETE and stable,
            'inventory_is_HOLD_time_snapshot':status!=COMPLETE or not stable,
            'no_seal_while_query_or_writer_may_write':not stable,
            'estimator_accuracy_or_GT_measured':False,'historical_attempts_modified':False})
        if stable:
            inventory=engine._inventory(directory);artifact_sha=sha(canonical(inventory));_json(directory/'sealed-artifact-inventory.json',inventory)

    return NativeCollectionOutcomeV4i(directory,status,artifact_sha,admission_sha,profile_sha,transport_sha,expected_source_sha256)


def _verify_pair_retention(directory,attempts):
    for query in range(22):
        pair=[v for v in attempts if v['query_index']==query]
        value=json.loads((directory/f'pair-{query:03d}-retention.json').read_bytes())
        require(len(pair)==2 and value['kind']=='actual_I_once_retained_pair_metadata_durability' and
            value['query_index']==query and value['original_first_receipts_unchanged']is True and
            {v['asset_id']for v in value['assets']}==set(ASSETS) and len(value['assets'])==2,
            'I_actual_pair_retention_receipt_required')
        finish={v['full_pair_finished_reference_epoch']for v in pair}
        require(len(finish)==1 and all(type(x)in(int,float)and math.isfinite(x)for x in finish),
            'I_actual_post_fsync_pair_completion_required')
        finish=next(iter(finish))
        require(value['capsules_committed_in_FIFO_before_series_append']is True,'I_FIFO_capsule_commit_receipt_required')
        for asset_value in value['assets']:
            asset=asset_value['asset_id'];commit=asset_value['clock_capsule_commit']
            capsule_path=directory/('clock-'+asset)/('clock-%03d.json'%(query+1))
            receipt_path=directory/('clock-'+asset)/('clock-receipt-%03d.json'%(query+1))
            capsule_raw=capsule_path.read_bytes();receipt_raw=receipt_path.read_bytes()
            capsule=json.loads(capsule_raw);receipt=json.loads(receipt_raw)
            expected_samples=[]
            for sample_query in (1,2,query+3):
                raw_reply=(directory/('clock-'+asset)/('reply-%03d.raw'%sample_query)).read_bytes()
                first=json.loads((directory/('clock-'+asset)/('reply-%03d-receipt.json'%sample_query)).read_bytes())
                reply=json.loads(raw_reply)
                require(first['query_id']==reply['query_id']==sample_query and first['asset_id']==asset and
                    first['boot_id']==reply['boot_id']==capsule['boot_id'] and
                    first['raw_sha256']==sha(raw_reply) and first['raw_bytes']==len(raw_reply),
                    'I_capsule_must_bind_exact_original_query_first_receipt')
                expected_samples.append({'reference_before_epoch':first['reference_before_epoch'],
                    'native_epoch':reply['native_epoch'],'reference_after_epoch':first['reference_after_epoch']})
            require(capsule['samples']==expected_samples,
                'I_capsule_cannot_use_future_latest_or_changed_original_samples')
            source_attempt=next(v for v in pair if v['asset_id']==asset)
            require(commit['query_index']==query and commit['capsule_index']==query+1 and
                commit['original_sample_count']==query+3 and commit['capsule_sha256']==sha(capsule_raw)and
                commit['capsule_receipt_sha256']==sha(receipt_raw)and
                capsule['samples'][-1]['reference_after_epoch']<=source_attempt['finished_reference_epoch']<=
                commit['capsule_commit_started_reference_epoch']<=
                receipt['reference_before_epoch']<=receipt['reference_received_epoch']==commit['capsule_received_reference_epoch']<=
                commit['capsule_both_files_durable_reference_epoch']<=asset_value['append_before_reference_epoch']<=finish,
                'I_actual_capsule_durability_cannot_be_backdated_or_follow_series_append')
        require(value['pair_poll_clock_finished_reference_epoch']==max(v['finished_reference_epoch']for v in pair) and
            value['pair_poll_clock_finished_reference_epoch']<=value['before_retention_receipt_write_reference_epoch']<=finish and
            all(v['query_index']==query and 0<=v['append_monotonic_seconds'] and
                v['append_before_reference_epoch']<=v['append_after_reference_epoch']<=
                value['before_retention_receipt_write_reference_epoch'] for v in value['assets']),
            'I_durable_pair_cannot_precede_original_poll_clock_or_append')
        for attempt in pair:
            require(attempt['finished_reference_epoch']<=finish,'I_first_receipt_or_poll_time_rewritten')


def _verify_retention_writer(directory,attempts,drain_finished):
    value=json.loads((directory/'retention-writer-exit.json').read_bytes())
    require(value['quiescent']is True and value['actual_thread_exited']is True and value['queue_empty']is True and
        value['unfinished_tasks']==0 and value['active_query_index']is None and value['failure']is None and
        value['queue_capacity_pairs']==value['maximum_active_pairs']==1 and not value['cancelled_queries']and
        value['submitted_queries']==value['completed_queries']==list(range(22)),
        'I_actual_empty_exited_bounded_FIFO_writer_required')
    queued=[];active=None;submitted=[];completed=[];closed=False;exited=False;starts={};ends={};enqueue={};last_mono=None
    for ordinal,event in enumerate(value['events'],1):
        require(event['sequence']==ordinal and type(event['monotonic_seconds'])in(int,float)and
            math.isfinite(event['monotonic_seconds'])and(last_mono is None or event['monotonic_seconds']>=last_mono),
            'I_actual_writer_event_order_required')
        last_mono=event['monotonic_seconds'];kind=event['kind'];q=event['query_index']
        if kind=='writer_started':require(ordinal==1,'I_single_writer_start_required')
        elif kind=='enqueued':
            require(not closed and not exited and q==len(submitted)and len(queued)<1,'I_queue_capacity_or_FIFO_violation')
            submitted.append(q);queued.append(q);enqueue[q]=event
        elif kind=='retention_started':
            require(active is None and queued and queued.pop(0)==q,'I_nonoverlapping_FIFO_retention_required')
            active=q;starts[q]=event
        elif kind=='retention_completed':
            require(active==q and q==len(completed),'I_complete_FIFO_pairs_required')
            active=None;completed.append(q);ends[q]=event
        elif kind=='close_requested':closed=True
        elif kind=='writer_exited':
            require(closed and active is None and not queued,'I_writer_exit_before_drain_forbidden');exited=True
        else:raise ValueError('I_unexpected_writer_lifecycle_event')
    require(exited and submitted==completed==list(range(22)),'I_complete_exited_writer_history_required')
    schedule=json.loads((directory/'active-schedule.json').read_bytes())
    origin=json.loads((directory/'source-enrollment-origin.json').read_bytes())
    profile_origin=json.loads((directory/'series/profile.json').read_bytes())['native_delegated_admission_v3']['run_origin_epoch']
    require(origin['reference_epoch']==profile_origin,'I_actual_source_origin_must_match_genuine_profile')
    require(value['events'][-1]['kind']=='writer_exited'and value['events'][-1]['reference_epoch']<=drain_finished,
        'I_final_drain_cannot_precede_actual_writer_exit')
    qualified=json.loads((directory/'bootstrap-qualified.json').read_bytes())
    require(value['completion_records']['0']['full_pair_finished_reference_epoch']<=qualified['reference_epoch'],
        'I_bootstrap_actual_metadata_fsync_must_precede_genuine_READY')
    for query in range(22):
        pair=[r for r in attempts if r['query_index']==query];record=value['completion_records'][str(query)]
        deadline=(origin['monotonic_seconds']+14 if query==0 else schedule['monotonic_anchor_seconds']+
            (2*query+.25 if query<21 else 40+3.5))
        require(enqueue[query]['monotonic_seconds']<=deadline,'I_enqueue_backpressure_exceeded_fixed_source_slot')
        for item in pair:
            require(all(item[k]==record[k]for k in record),'I_actual_retention_completion_record_changed')
            require(item['finished_reference_epoch']<=item['source_pair_received_reference_epoch']<=enqueue[query]['reference_epoch']<=
                starts[query]['reference_epoch']<=record['retention_started_reference_epoch']<=
                record['full_pair_finished_reference_epoch']<=ends[query]['reference_epoch']<=drain_finished,
                'I_callback_must_follow_actual_source_and_metadata_fsync')
            require(item['source_query_clock_finished_monotonic_seconds']<=item['source_pair_received_monotonic_seconds']<=
                enqueue[query]['monotonic_seconds']<=starts[query]['monotonic_seconds']<=record['retention_started_monotonic_seconds']<=
                record['full_pair_finished_monotonic_seconds']<=ends[query]['monotonic_seconds'],
                'I_actual_monotonic_source_and_writer_chronology_required')
    for asset in ASSETS:
        rows=sorted((r for r in attempts if r['asset_id']==asset),key=lambda r:r['query_index'])
        require(all(b['dispatch_monotonic_seconds']>=a['source_query_clock_finished_monotonic_seconds']for a,b in zip(rows,rows[1:])),
            'I_same_asset_source_query_or_postclock_overlap_forbidden')


def verify_native_development_collection_v4i(directory,*,expected_artifact_inventory_sha256,
        expected_admission_inventory_sha256,expected_native_profile_sha256,expected_transport_profile_sha256,expected_policy_sha256):
    """Validate I timing/custody, then invoke the original genuine V3 factories."""
    engine=_providers();capture,evidence=engine.native_providers();directory=Path(directory).resolve(strict=True)
    require((directory/'sealed-artifact-inventory.json').is_file(),'I_unsealed_or_pending_metadata_never_admitted')
    inventory=json.loads((directory/'sealed-artifact-inventory.json').read_bytes())
    require(sha(canonical(inventory))==expected_artifact_inventory_sha256,'sealed_I_inventory_pin_changed')
    actual=engine._inventory(directory);actual.pop('sealed-artifact-inventory.json',None)
    require(actual==inventory,'sealed_I_artifacts_changed_or_extra')
    policy=NativeCollectionPolicyV4i.from_bytes((directory/'prospective-policy.json').read_bytes(),expected_policy_sha256)
    outcome=json.loads((directory/'result.json').read_bytes())
    require(outcome['status']==COMPLETE and outcome['failure']is None and outcome['actual_owned_client_exit_verified']is True and
        outcome['pending_source_queries']is False and outcome['metadata_writer_quiescent']is True and
        outcome['metadata_writer_failure']is None and outcome['no_seal_while_query_or_writer_may_write']is False and
        outcome['artifact_inventory_final_for_full_admission']is True and
        outcome['inventory_is_HOLD_time_snapshot']is False and
        outcome['policy_sha256']==expected_policy_sha256 and outcome['native_profile_sha256']==expected_native_profile_sha256 and
        outcome['transport_profile_sha256']==expected_transport_profile_sha256 and
        outcome['admission_input_inventory_sha256']==expected_admission_inventory_sha256,'incomplete_I_never_full_admitted')
    transport=json.loads((directory/'transport-profile.json').read_bytes())
    require(sha(canonical(transport))==expected_transport_profile_sha256 and transport['previous_helpers_sha256']==PREVIOUS_SHA and
        transport['clock_capsule_FIFO_adapter_sha256']==CLOCK_ADAPTER_SHA and
        transport['unchanged_synchronous_clock_module_sha256']==previous.CLOCK_SHA and
        transport['transport_module_sha256']==previous.TRANSPORT_SHA and transport['worker_source_sha256']==previous.transport.WORKER_SHA256 and
        transport['client_module_sha256']==previous.CLIENT_MODULE_SHA and transport['client_timer_contract']==previous.CLIENT_TIMER_CONTRACT and
        transport['client_timer_contract_sha256']==previous.CLIENT_TIMER_CONTRACT_SHA,'pinned_H_transport_and_D_timer_contract_required')
    _verified_worker_exits(directory,transport['actual_workers'])
    account=json.loads((directory/'attempt-accounting.json').read_bytes());attempts=account['attempts']
    require(len(attempts)==44 and account['clock_capsules']=={a:23 for a in ASSETS}and account['release_control_resolved']is True,
        'full_I_bootstrap_active_accounting_required')
    expected={(a,'bootstrap',None,0)for a in ASSETS}|{(a,'active',i,i+1)for a in ASSETS for i in range(21)}
    require({(a['asset_id'],a['phase'],a['active_index'],a['query_index'])for a in attempts}==expected and
        all(a['status']=='captured'for a in attempts),'all_real_I_queries_required')
    schedule=json.loads((directory/'active-schedule.json').read_bytes());ready=json.loads((directory/'READY-lower-bound.json').read_bytes())
    origin=json.loads((directory/'series/profile.json').read_bytes())['native_delegated_admission_v3']['run_origin_epoch']
    require(schedule['active_offsets_seconds']==[i*2. for i in range(21)]and schedule['retry_or_catchup']is False and
        schedule['actual_last_scheduled_capture_epoch']==schedule['reference_anchor_epoch']+40 and
        0<=schedule['reference_anchor_epoch']-origin<=14 and
        schedule['actual_last_scheduled_capture_epoch']>=ready['advertised_final_capture_lower_bound_epoch'] and
        ready['advertised_final_capture_lower_bound_epoch']==ready['ready_reference_epoch']+40,
        'actual_I_anchor_and_honest_lower_bound_required')
    bootstrap=[a for a in attempts if a['phase']=='bootstrap']
    qualified=json.loads((directory/'bootstrap-qualified.json').read_bytes())
    require(origin<=min(a['started_reference_epoch']for a in bootstrap)and
        max(a['finished_reference_epoch']for a in bootstrap)<=qualified['reference_epoch']<=ready['ready_reference_epoch']<=
        schedule['reference_anchor_before_epoch']<=schedule['reference_anchor_epoch']<=schedule['recorded_after_first_dispatch_epoch']and
        all(0<=a['started_reference_epoch']-origin<=10 for a in bootstrap),'actual_I_bootstrap_before_READY_before_anchor_required')
    for row in attempts:
        if row['phase']=='active':
            jitter=row['dispatch_monotonic_seconds']-schedule['monotonic_anchor_seconds']-2*row['active_index']
            require(0<=jitter<=.25 and jitter==row['active_dispatch_jitter_seconds'],'fixed_I_active_cadence_required')
    release=json.loads((directory/'client-release.json').read_bytes());client=json.loads((directory/'client-outcome.json').read_bytes())
    start=json.loads((directory/'client-barrier.json').read_bytes())
    require(0<=release['reference_epoch']-ready['ready_reference_epoch']<=5 and start['timer_contract']==previous.CLIENT_TIMER_CONTRACT and
        start['timer_contract_sha256']==previous.CLIENT_TIMER_CONTRACT_SHA and client.get('complete')is True and
        client.get('activity_started')is True and client.get('activity_complete')is True and client.get('exit_code')==0 and
        previous._owned_client_exit(client),'actual_I_START_and_D_activity_exit_required')
    pre=json.loads((directory/'client-preclock.json').read_bytes());post=json.loads((directory/'client-postclock.json').read_bytes())
    require(_client_clock_support(pre+post,transport['config']['reference_clock_id'])==
        json.loads((directory/'client-clock-support.json').read_bytes()),'original_four_sample_I_client_clock_support_changed')
    for asset in ASSETS:
        close=json.loads((directory/(f'worker-{asset}-close-budget.json')).read_bytes())
        origin_worker=transport['worker_reference_before_launch_epoch'][asset]
        require(close['worker_reference_before_launch_epoch']==origin_worker and
            close['actual_worker_lifetime_seconds']==close['close_finished_reference_epoch']-origin_worker and
            0<=close['actual_worker_lifetime_seconds']<=85 and 0<=close['actual_close_seconds']<=5 and
            0<=close['close_finished_reference_epoch']-close['close_before_reference_epoch']<=5 and
            abs(close['actual_close_seconds']-(close['close_finished_reference_epoch']-close['close_before_reference_epoch']))<=.05,
            'actual_I_worker_close_and_90s_lifetime_budget_required')
    _source_budget(origin,schedule,attempts,policy,account['retention_drain_finished_reference_epoch'])
    _verify_retention_writer(directory,attempts,account['retention_drain_finished_reference_epoch'])
    locations=json.loads((directory/'admission-input-locations.json').read_bytes())
    inputs=json.loads((directory/'admission-input-inventory.json').read_bytes())
    require(set(inputs)==set(locations)and sha(canonical(inputs))==expected_admission_inventory_sha256,'original_I_input_inventory_required')
    files={}
    for name,relative in locations.items():
        path=directory/relative
        files[name]=layout.checked_read(directory,path,layout.MAX_CAPTURE_BYTES)
        require(sha(files[name])==inputs[name],'I_original_input_pin_changed')
    layout.validate_locations(directory,locations,files)
    _verify_pair_retention(directory,attempts)
    pairs={asset:[(files.pop(f'clock-{asset}-{i:03d}.json'),files.pop(f'clock-receipt-{asset}-{i:03d}.json'))for i in range(23)]for asset in ASSETS}
    enrollment=evidence.verify_enrollment(json.loads(files['profile.json']),expected_profile_sha256=expected_native_profile_sha256)
    # This is the original public factory; no private capability is constructed.
    return evidence.verify_native_series_v3(files,pairs,enrollment,expected_input_inventory_sha256=expected_admission_inventory_sha256)
