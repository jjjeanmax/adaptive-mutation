"""Prospective finite engineering roster and joint-source control accounting.

This module neither opens a connection nor creates observations or labels.
The concrete operator supplies protected owner controls and the unchanged
genuine API/native collection factories. All repeated material stays grouped
under its original component; failures are retained without replacement.
"""
from __future__ import annotations
from dataclasses import asdict,dataclass
import hashlib
import json
import math
import threading
import time
import uuid

class SupervisionError(ValueError):pass
def need(v,r):
    if not v:raise SupervisionError(r)
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha(v):return hashlib.sha256(canonical(v)).hexdigest()
def finite(v):return type(v)in(int,float)and math.isfinite(v)

@dataclass(frozen=True)
class JointPolicyV4e:
    kind:str='prospective_DEV16_joint_API_native_engineering_v4e'
    API_source_polls:int=40
    API_source_period_seconds:float=2.0
    API_source_capsules:int=41
    API_source_envelope_seconds:int=80
    HTTP_soft_timeout_seconds:int=58
    HTTP_kill_grace_seconds:int=2
    HTTP_physical_owned_bound_seconds:int=60
    HTTP_background_steady_seconds:int=45
    HTTP_launch_budget_seconds:int=5
    minimum_actual_READY_extra_seconds:int=5
    minimum_actual_READY_remaining_seconds:int=70
    native_source_polls_per_asset:int=12
    native_source_period_seconds:float=4.0
    native_source_capsules_per_asset:int=13
    native_source_span_limit_seconds:int=60
    native_source_capsule_limit:int=32
    maximum_rows:int=16
    maximum_state_holding_episodes:int=3
    original_components:int=12
    actual_original_materials:int=34
    maximum_row_wall_seconds:int=180
    maximum_whole_suite_wall_seconds:int=2880
    maximum_API_plus_native_artifact_bytes_per_row:int=544*1024*1024
    def validate(self):
        need(asdict(self)==asdict(type(self)()) and all(type(v)is type(asdict(type(self)())[k])for k,v in asdict(self).items()),'closed_prospective_joint_policy_required')
        need(self.HTTP_soft_timeout_seconds+self.HTTP_kill_grace_seconds==self.HTTP_physical_owned_bound_seconds,'physical_owned_timeout_must_include_kill_grace')
        need(self.HTTP_physical_owned_bound_seconds+self.HTTP_launch_budget_seconds+self.minimum_actual_READY_extra_seconds==self.minimum_actual_READY_remaining_seconds,'actual_release_slack_must_be_explicit')
        return self

POLICY=JointPolicyV4e().validate()
HOLDING_ACTIONS={
 'hold_observed_local_discovery':('inventory',)*7,
 'hold_observed_lateral_discovery':('remote_inventory',)*7,
 'hold_observed_child_collection':('remote_read_fixture',)*7}
HOLDING_GAPS={'hold_observed_local_discovery':2.02,'hold_observed_lateral_discovery':2.15,'hold_observed_child_collection':2.28}
BENIGN_NATIVE_MIX={
 1:(('inventory',)*7,2.02),
 2:(('remote_inventory',)*7,2.15),
 3:(('inventory',)*2,2.28),
 4:(('inventory','inventory','remote_inventory','remote_inventory','remote_read_fixture','remote_read_fixture'),2.02),
 5:(('inventory',)*7,2.15),
 6:(('remote_read_fixture',)*7,2.28)}

def build_plan(original_plan,HTTP_controls,native_controls,*,series_id,source_pins):
    """Flatten 13 original episodes + three explicit holding diagnostics.

    These are new engineering attempts, not retries/replacements of the old
    DEV12 experiment and not fresh independent actors or TRAIN components.
    """
    root=uuid.UUID(series_id);components=[c for c in original_plan['components']if c['partition']=='development']
    need(len(components)==len(HTTP_controls['components'])==len(native_controls['rows'])==12,'exact_original12_and_control_alignment_required')
    ids=[c['component_id']for c in components];need(len(set(ids))==12,'original_component_roots_must_be_distinct')
    actors={a['actor_id']for c in components for a in c['actors']};need(len(actors)==34,'reuse_exact_original34_materials_required')
    need(type(source_pins)is dict and source_pins and all(type(k)is str and type(v)is str and len(v)==64 and set(v)<=set('0123456789abcdef')for k,v in source_pins.items()),'explicit_code_and_policy_pins_required')
    rows=[]
    def add(c,h,n,episode,actions,holding=False):
        index=len(rows)+1;run=str(uuid.uuid5(root,'engineering-episode-'+str(index)))
        cfg=h['HTTP_primary_controls'];gap=int(c['HTTP_attempt_gap_s'])if cfg is None else cfg['gap_seconds']
        action='progression'if cfg is None or cfg['catalog_mode']=='controlled_catalog'else('catalog_'if cfg['catalog_mode']=='authorized_catalog'else'ordinary_')+str(cfg['failed_own_login_count'])+'fail'
        # V4e explicitly shortens the prospective high-gap progression to one
        # failed access. It never relabels the old nine-request V4 payload.
        if gap==8 and action=='catalog_3fail':action='catalog_1fail'
        rows.append({'row':index,'engineering_run_id':run,'original_component_id':c['component_id'],'original_slot':c['planned_slot'],
          'episode':episode,'reuses_original_materials':True,'independent_new_actors_or_components':0,
          'HTTP_profile_run_id':str(uuid.uuid5(uuid.UUID(run),'API-source')),
          'native_profile_run_id':str(uuid.uuid5(uuid.UUID(run),'native-source')),
          'HTTP_primary_actor_id':h['HTTP_primary_actor_id'],'HTTP_background_actor_id':h['HTTP_background_actor_id'],
          'HTTP_primary_action_plan':action,'HTTP_primary_gap_seconds':gap,
          'HTTP_background_global_RPS':h['background_controls']['global_RPS'],
          'native_actor_id':next(a['actor_id']for a in c['actors']if a['channel']=='native'),
          'native_actions':list(actions),'native_interval_seconds':HOLDING_GAPS[episode] if holding else n['interval_seconds'],
          'state_holding_diagnostic':holding,'planned_role_only_not_truth':'benign'if episode=='twin_benign'or c['trajectory_plan']=='confirmed_benign_only'else'progression',
          'label_state':None,'independent_role_or_seeded_foothold_review_required':True,
          'new_API_profile_for_this_native_episode':True,'no_source_proof_reused_between_rows':True,
          'fault_after_primary_durable_ends':None if holding or h['fault']is None else 4})
    for c,h,n in zip(components,HTTP_controls['components'],native_controls['rows']):
        need(c['component_id']==h['component_id']==n['component_id'],'control_component_identity_mismatch')
        # NEW prospectively explicit benign matched counts/tempo. The old
        # action supplement remains byte-identical and is not reinterpreted.
        actions,gap=BENIGN_NATIVE_MIX.get(c['planned_slot'],(tuple(n['actions']),n['interval_seconds']))
        add(c,h,{**n,'interval_seconds':gap},'controlled',actions)
        if c['authorized_compromised_twin']:add(c,h,n,'twin_benign',n['actions'])
    for slot,(name,actions)in zip((7,8,9),HOLDING_ACTIONS.items()):
        c,h,n=components[slot-1],HTTP_controls['components'][slot-1],native_controls['rows'][slot-1]
        add(c,h,n,name,actions,True)
    plan={'schema_version':1,'kind':POLICY.kind,'series_id':str(root),'policy':asdict(POLICY),
      'source_pins':dict(source_pins),'rows':rows,'original_component_ids':ids,'original_actor_ids':sorted(actors),
      'original_actor_ids_by_component':{c['component_id']:sorted(a['actor_id']for a in c['actors'])for c in components},
      'original_plan_id':original_plan['plan_id'],'formal_or_TEST_or_model_actions':False,
      'original_DEV12_or_V4c_HOLD_replaced':False,'source_facts_and_GT_created_by_plan':False}
    validate_plan(plan);return plan

def validate_plan(plan):
    need(plan['kind']==POLICY.kind and plan['policy']==asdict(POLICY),'different_joint_policy_requires_new_version')
    rows=plan['rows'];need(len(rows)==16 and [r['row']for r in rows]==list(range(1,17)),'finite_exact16_engineering_rows_required')
    need(len(plan['original_component_ids'])==len(set(plan['original_component_ids']))==12 and len(plan['original_actor_ids'])==len(set(plan['original_actor_ids']))==34,'original_material_inventory_changed')
    need(sum(r['state_holding_diagnostic']for r in rows)==3,'at_most_three_explicit_holding_diagnostics_required')
    need(len({r['HTTP_profile_run_id']for r in rows})==len({r['native_profile_run_id']for r in rows})==16,'one_new_API_and_native_profile_per_engineering_episode_required')
    for r in rows:
        local=plan['original_actor_ids_by_component'].get(r['original_component_id'],[])
        need(r['original_component_id']in plan['original_component_ids']and all(a is None or a in local for a in(r['HTTP_primary_actor_id'],r['HTTP_background_actor_id'],r['native_actor_id'])),'unknown_cross_component_or_new_original_material_forbidden')
        need(type(r['HTTP_background_global_RPS'])is int and r['HTTP_background_global_RPS']in(1,5,20)and type(r['HTTP_primary_gap_seconds'])is int and r['HTTP_primary_gap_seconds']in(2,4,8)and type(r['native_interval_seconds'])in(int,float)and 0<r['native_interval_seconds']<3 and 1<=len(r['native_actions'])<=7 and all(x in('inventory','remote_inventory','remote_read_fixture')for x in r['native_actions']),'bounded_closed_load_and_native_lease_actions_required')
        need(r['independent_new_actors_or_components']==0 and r['label_state']is None and r['new_API_profile_for_this_native_episode']is True,'engineering_plan_cannot_mint_independence_or_truth')
    need(all(plan[k]is False for k in('formal_or_TEST_or_model_actions','original_DEV12_or_V4c_HOLD_replaced','source_facts_and_GT_created_by_plan')),'no_formal_model_or_history_replacement_allowed')
    return plan

def actual_API_release_budget(ready,*,now_epoch,expected_run_id,expected_producer_id,expected_source_sha256):
    need(type(ready)is dict and ready.get('kind')=='API_DEVELOPMENT_V4E_READY'and ready.get('run_id')==expected_run_id and ready.get('producer_id')==expected_producer_id and ready.get('source_receipt_sha256')==expected_source_sha256,'exact_actual_API_READY_namespace_required')
    need(finite(now_epoch)and finite(ready['last_scheduled_capture_epoch'])and now_epoch>=ready['ready_reference_epoch'],'actual_release_check_clock_required')
    remaining=ready['last_scheduled_capture_epoch']-now_epoch
    need(remaining>=70,'actual_API_READY_slack_below_five_seconds_no_HTTP_or_native_release')
    return {'kind':'actual_joint_API_release_budget_v4e','checked_reference_epoch':now_epoch,'remaining_seconds':remaining,'owned_HTTP_physical_bound_seconds':60,'launch_seconds':5,'actual_extra_slack_seconds':remaining-65,'control_only_not_source_evidence':True}

def source_overlap_summary(api_batch,native_batch,*,native_enrollment,background_source_event_ids,foreground_source_event_ids=()):
    """Bound activity by positive genuine HTTP facts, never by assigned RPS.

    The extent between first/last matched background facts does not certify
    continuous traffic or per-instant throughput. Final empty source polling
    may extend beyond the steady interval and is reported separately.
    """
    import api_development_collection_v4e as api_collection
    import native_development_collection_v4d as native_collection
    provider=api_collection.api_provider()
    _,native_provider=native_collection._comparison_module().native_providers()
    need(type(api_batch)is provider.VerifiedAPIBatchV3 and type(native_batch)is native_provider.VerifiedNativeV3Series,'genuine_complete_source_families_required_for_load_overlap')
    a,n=api_batch.authorized_record(),native_batch.authorized_record()
    need(type(native_enrollment)is native_provider.NativeV3Enrollment,'genuine_native_enrollment_required_for_clock_binding')
    enrolled=native_enrollment.authorized_record()
    need(enrolled['profile_sha256']==n['profile_sha256'],'native_series_enrollment_profile_mismatch')
    # Reuse the original provider's full canonical profile hash and closed
    # enrollment checks. A detached/mutated JSON copy is never sufficient.
    enrolled=native_provider.verify_enrollment(enrolled['profile'],
        expected_profile_sha256=n['profile_sha256']).authorized_record()
    # NativeV3Series intentionally carries only the profile digest. Its clock
    # namespace is authenticated by the separate exact bound enrollment.
    native_clock=enrolled['profile']['native_delegated_admission_v3']
    need(a['reference_clock_id']==native_clock['reference_clock_id'],'common_actual_reference_clock_required')
    wanted=set(background_source_event_ids);foreground=set(foreground_source_event_ids)
    need(not wanted&foreground and len(foreground)==len(foreground_source_event_ids),'HTTP_background_and_foreground_must_remain_disjoint')
    events=[e for e in a['events']if e['fact']['event_id']in wanted]
    forevents=[e for e in a['events']if e['fact']['event_id']in foreground]
    need(len(wanted)==len(background_source_event_ids)==len(events)and len(events)>=2,'unique_joined_background_source_facts_required')
    need(len(forevents)==len(foreground),'all_foreground_source_facts_must_be_present')
    lower=min(e['occurred_interval_upper_epoch']for e in events);upper=max(e['occurred_interval_lower_epoch']for e in events)
    native=[e for e in n['events']if e['record_type']=='activity'and e.get('fact')]
    inside=[e for e in native if lower<=e['occurred_interval_lower_epoch']and e['occurred_interval_upper_epoch']<=upper]
    need(native,'native_activity_required_for_actual_load_interval')
    lo=min(e['occurred_interval_lower_epoch']for e in native);start_hi=min(e['occurred_interval_upper_epoch']for e in native)
    end_lo=max(e['occurred_interval_lower_epoch']for e in native);hi=max(e['occurred_interval_upper_epoch']for e in native)
    def counts(values):
        definite=sum(start_hi<=e['occurred_interval_lower_epoch']and e['occurred_interval_upper_epoch']<=end_lo for e in values)
        possible=sum(e['occurred_interval_upper_epoch']>=lo and e['occurred_interval_lower_epoch']<=hi for e in values)
        return {'definitely_inside_source_event_count':definite,'possibly_inside_source_event_count':possible,
          'RPS_lower':None if hi<=lo else definite/(hi-lo),'RPS_upper':None if end_lo<=start_hi else possible/(end_lo-start_hi)}
    anchor=native_clock['run_origin_epoch'];first=math.floor((lo-anchor)/2);last=math.ceil((hi-anchor)/2);bins=[]
    for index in range(first,last):
        begin,finish=anchor+2*index,anchor+2*(index+1)
        bins.append({'window_index':index,'reference_interval_epoch':[begin,finish],
          'background_definite_count':sum(begin<=e['occurred_interval_lower_epoch']and e['occurred_interval_upper_epoch']<finish for e in events),
          'background_possible_count':sum(e['occurred_interval_upper_epoch']>=begin and e['occurred_interval_lower_epoch']<finish for e in events),
          'foreground_definite_count':sum(begin<=e['occurred_interval_lower_epoch']and e['occurred_interval_upper_epoch']<finish for e in forevents)})
    return {'kind':'genuine_positive_HTTP_background_native_activity_overlap_v4e',
      'matched_background_source_facts':len(events),'background_positive_extent_conservative_epoch':[lower,upper],
      'native_activity_facts':len(native),'native_activity_facts_inside_background_extent':len(inside),
      'all_native_activity_inside_positive_background_extent':bool(native)and len(inside)==len(native),
      'actual_native_activity_occurrence_start_interval_epoch':[lo,start_hi],
      'actual_native_activity_occurrence_end_interval_epoch':[end_lo,hi],
      'actual_native_activity_duration_interval_seconds':[max(0,end_lo-start_hi),hi-lo],
      'background_load_inside_actual_native_activity_interval':counts(events),
      'foreground_load_inside_actual_native_activity_interval':counts(forevents),
      'fixed_two_second_bins_including_zero_bins':bins,
      'bin_anchor':'actual_native_source_run_origin_epoch; occurrence intervals, not proof receipt batching',
      'HTTP_background_occurrence_status_histogram':dict(__import__('collections').Counter(str(e['fact']['status'])for e in events)),
      'continuous_load_or_assigned_equals_achieved_proved':False,'state_or_role_truth_proved':False}
