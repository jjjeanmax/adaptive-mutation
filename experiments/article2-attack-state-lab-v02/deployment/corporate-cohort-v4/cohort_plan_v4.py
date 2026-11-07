"""Prospective allocation metadata, never source observations or ground truth.

The historical protocol bytes are inputs, not rewritten. Reserved actors need
separate actual provisioning/receipt review before component independence can
be assessed. No network, account creation, model fit or TEST reading occurs.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import uuid

LAB=Path(__file__).resolve().parents[2]
SOURCE_PINS={
 'config/enterprise_collection_feasibility_r08b.json':'54f82e0508fea46f470e4f7656e0fc0fc576af14e67de89b1e3ca2a5531120b4',
 'config/enterprise_source_window_v3_draft.json':'348d200a60352ff4c53de1ab33fe02efd459527d40a9a95a0372e7e5b1bc65bd',
 'config/enterprise_research_r08b.json':'b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c'}
PARTS=('development','train','calibration','policy','test')
BENIGN='confirmed_benign_only';FULL='progression_through_q5';Q4='progression_ending_at_q4';Q3='progression_ending_at_q3';FAIL='delayed_source_or_partial_failure'
FORMAL_QUOTAS={BENIGN:12,FULL:15,Q4:5,Q3:4}
DEV_QUOTAS={BENIGN:6,FULL:3,Q4:1,Q3:1,FAIL:1}
PROGRESSIONS={FULL,Q4,Q3}
RESOURCE_FIELDS={'API_source_inventory_sha256','API_unit_sha256','client_source_inventory_sha256','native_source_inventory_sha256','existing_authorization_issuer_public_sha256','native_CA_public_sha256','fixture_contract_schema_sha256'}
NUISANCE=('same_emulated_platform','same_server_services','same_network_devices','existing_CA_and_authorization_issuer','same_source_family_implementations')
_SHA=re.compile(r'[0-9a-f]{64}\Z')

class PlanError(ValueError):pass
def need(v,r):
 if not v:raise PlanError(r)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def strict(raw):
 def pairs(values):
  result={}
  for k,v in values:need(k not in result,'duplicate_plan_member');result[k]=v
  return result
 def bad(_):raise PlanError('nonfinite_plan_value')
 return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)
def identifier(v):
 need(isinstance(v,str),'canonical_UUID_required')
 try:need(str(uuid.UUID(v))==v and uuid.UUID(v).int>0,'canonical_UUID_required')
 except(ValueError,AttributeError):raise PlanError('canonical_UUID_required')from None
 return v
def pin(v):need(isinstance(v,str)and _SHA.fullmatch(v),'explicit_public_raw_SHA256_required');return v
def resource_pins(v):
 need(isinstance(v,dict)and set(v)==RESOURCE_FIELDS,'closed_resource_contract_pins_required')
 for value in v.values():pin(value)
 return v
def sources():
 for name,pin_value in SOURCE_PINS.items():need(sha((LAB/name).read_bytes())==pin_value,'frozen_protocol_input_changed')
 return strict((LAB/'config/enterprise_collection_feasibility_r08b.json').read_bytes())
def _id(plan_id,key):return str(uuid.uuid5(uuid.UUID(plan_id),key))
def _dev_schedule():
 rows=[]
 for rate in(1.,5.,20.):
  for role in('employee_like','QA_admin_like'):rows.append({'partition':'development','planned_slot':len(rows)+1,'trajectory_plan':BENIGN,'benign_load_rps':rate,'HTTP_attempt_gap_s':2.,'native_gap_s':2.02,'approved_role':role})
 for n,kind in enumerate((FULL,FULL,FULL,Q4,Q3,FAIL)):
  rows.append({'partition':'development','planned_slot':len(rows)+1,'trajectory_plan':kind,'benign_load_rps':(5.,20.,1.)[n%3],'HTTP_attempt_gap_s':(2.,4.,8.)[n%3],'native_gap_s':(2.02,2.15,2.28)[n%3],'approved_role':'controlled_progression_or_failure'})
 return rows
def _roles(kind):
 if kind==BENIGN:return('HTTP_primary','HTTP_background','native_benign')
 if kind in(FULL,FAIL):return('HTTP_primary','HTTP_background','native_primary')
 return('HTTP_background','native_primary')
def _schedule(base):
 # Bind an actual approved business-role allocation without encoding phases
 # in principal names or changing the frozen factorial/chronological slots.
 counts=Counter();rows=[]
 for original in _dev_schedule()+base['formal_allocation']['schedule']:
  row=dict(original);key=(row['partition'],row['benign_load_rps'],'benign'if row['trajectory_plan']==BENIGN else'progression')
  row['approved_role']=('employee_like','QA_admin_like')[counts[key]%2];counts[key]+=1;rows.append(row)
 return rows

def generate_plan(*,plan_id,resource_contract_pins):
 """Allocate fresh opaque reservations; this does not provision any actor."""
 identifier(plan_id);resource_pins(resource_contract_pins);base=sources()
 schedule=_schedule(base);components=[];used_objects=set();q3_counter=Counter()
 for row in schedule:
  part=row['partition'];slot=row['planned_slot'];key=part+':'+str(slot);component_id=_id(plan_id,'component:'+key);kind=row['trajectory_plan'];actors=[]
  for role in _roles(kind):
   actor_id=_id(plan_id,'actor:'+key+':'+role);channel='HTTP'if role.startswith('HTTP')else'native';obj=None
   if channel=='HTTP':
    obj=1000000+int(sha(actor_id.encode())[:8],16)%899000000
    while obj in used_objects:obj=1000000+(obj-999999)%899000000
    used_objects.add(obj)
   actors.append({'actor_id':actor_id,'original_credential_root_id':_id(plan_id,'credential:'+actor_id),'channel':channel,'allocation_role':role,'opaque_principal':'u'+uuid.UUID(actor_id).hex[:24],'own_object_id':obj,'credential_holder':'USERS','actual_provisioning_receipt':None})
  primary_native=next((a for a in actors if a['channel']=='native'),None);episodes=[{'episode_id':_id(plan_id,'episode:'+key+':primary'),'purpose':'requested_controlled_trajectory_not_GT','original_actor_ids':[a['actor_id']for a in actors if a['allocation_role']!='HTTP_background']}]
  if kind in PROGRESSIONS:q3_counter[part]+=1
  twin=kind in PROGRESSIONS and q3_counter[part]%4==0
  if twin:episodes.append({'episode_id':_id(plan_id,'episode:'+key+':twin'),'purpose':'paired_authorized_native_control_not_GT','original_actor_ids':[primary_native['actor_id']]})
  components.append({'component_id':component_id,'capture_root_id':_id(plan_id,'capture:'+key),'oracle_root_id':_id(plan_id,'oracle:'+key),'campaign_root_id':_id(plan_id,'campaign:'+key),'partition':part,'planned_slot':slot,'trajectory_plan':kind,'load_RPS':row['benign_load_rps'],'HTTP_attempt_gap_s':row['HTTP_attempt_gap_s'],'native_gap_s':row['native_gap_s'],'approved_role':row['approved_role'],'actors':actors,'episodes':episodes,'authorized_compromised_twin':twin,'actual_capture_or_outcome':None})
 plan={'schema_version':4,'kind':'prospective_actual_component_plan_v4','plan_id':plan_id,'status':'PLAN_only_no_actual_actors_sources_or_GT','frozen_inputs':dict(SOURCE_PINS),'resource_contract_pins':dict(resource_contract_pins),'partition_order':list(PARTS),'components':components,'nuisance_shared_platform_exceptions':list(NUISANCE),'independent_components_observed':None,'formal_collection_authorized_by_plan':False,'model_or_policy_fit':False,'unknown_or_failed_attempts_must_be_retained':True}
 validate_plan(plan);return plan

def _validate_plan(plan):
 need(isinstance(plan,dict)and set(plan)=={'schema_version','kind','plan_id','status','frozen_inputs','resource_contract_pins','partition_order','components','nuisance_shared_platform_exceptions','independent_components_observed','formal_collection_authorized_by_plan','model_or_policy_fit','unknown_or_failed_attempts_must_be_retained'},'closed_V4_plan_required')
 need(type(plan['schema_version'])is int and plan['schema_version']==4 and plan['kind']=='prospective_actual_component_plan_v4'and plan['status']=='PLAN_only_no_actual_actors_sources_or_GT','prospective_plan_not_actual_evidence_required');identifier(plan['plan_id']);resource_pins(plan['resource_contract_pins']);base=sources()
 need(plan['frozen_inputs']==SOURCE_PINS and plan['partition_order']==list(PARTS)and plan['nuisance_shared_platform_exceptions']==list(NUISANCE),'fixed_protocol_and_topology_required')
 need(plan['independent_components_observed']is None and plan['formal_collection_authorized_by_plan']is False and plan['model_or_policy_fit']is False and plan['unknown_or_failed_attempts_must_be_retained']is True,'plan_cannot_claim_results_or_authorize_collection')
 rows=plan['components'];need(isinstance(rows,list)and len(rows)==156,'exact_12_plus_144_components_required');schedule=_schedule(base);seen={k:set()for k in('component','capture','oracle','campaign','actor','credential','principal','object','episode')};all_roots=set();q3=Counter();twin_count=Counter()
 for c,s in zip(rows,schedule):
  need(isinstance(c,dict)and set(c)=={'component_id','capture_root_id','oracle_root_id','campaign_root_id','partition','planned_slot','trajectory_plan','load_RPS','HTTP_attempt_gap_s','native_gap_s','approved_role','actors','episodes','authorized_compromised_twin','actual_capture_or_outcome'},'closed_component_metadata_required')
  need(type(c['planned_slot'])is int and all(type(c[k])in(int,float)for k in('load_RPS','HTTP_attempt_gap_s','native_gap_s'))and(c['partition'],c['planned_slot'],c['trajectory_plan'],c['load_RPS'],c['HTTP_attempt_gap_s'],c['native_gap_s'])==(s['partition'],s['planned_slot'],s['trajectory_plan'],s['benign_load_rps'],s['HTTP_attempt_gap_s'],s['native_gap_s']),'frozen_chronology_quota_or_factorial_cell_changed')
  need(c['actual_capture_or_outcome']is None,'plan_cannot_contain_synthetic_source_events_or_results')
  need(c['approved_role']==s['approved_role'],'prospective_counterbalanced_business_role_required')
  for field,group in(('component_id','component'),('capture_root_id','capture'),('oracle_root_id','oracle'),('campaign_root_id','campaign')):
   identifier(c[field]);need(c[field]not in seen[group]and c[field]not in all_roots,'component_root_reused');seen[group].add(c[field]);all_roots.add(c[field])
  need(isinstance(c['actors'],list)and tuple(a['allocation_role']for a in c['actors'])==_roles(c['trajectory_plan']),'required_primary_background_and_benign_native_actors')
  for a in c['actors']:
   need(set(a)=={'actor_id','original_credential_root_id','channel','allocation_role','opaque_principal','own_object_id','credential_holder','actual_provisioning_receipt'},'closed_actor_reservation_required')
   identifier(a['actor_id']);identifier(a['original_credential_root_id']);need(a['actor_id']not in all_roots and a['original_credential_root_id']not in all_roots and a['actor_id']!=a['original_credential_root_id'],'actor_or_credential_root_collision');all_roots.update((a['actor_id'],a['original_credential_root_id']));need(re.fullmatch('u[0-9a-f]{24}',a['opaque_principal'])is not None,'opaque_non_phase_coded_principal_required')
   for field,group in(('actor_id','actor'),('original_credential_root_id','credential'),('opaque_principal','principal')):need(a[field]not in seen[group],'original_actor_or_credential_reused_across_components');seen[group].add(a[field])
   need(a['credential_holder']=='USERS'and a['actual_provisioning_receipt']is None and a['channel']==('HTTP'if a['allocation_role'].startswith('HTTP')else'native'),'unprovisioned_holder_local_actor_required')
   if a['channel']=='HTTP':need(type(a['own_object_id'])is int and 1000000<=a['own_object_id']<900000000 and a['own_object_id']not in seen['object'],'distinct_stable_owned_object_required');seen['object'].add(a['own_object_id'])
   else:need(a['own_object_id']is None,'native_actor_has_no_invented_HTTP_object')
  if c['trajectory_plan']in PROGRESSIONS:q3[c['partition']]+=1
  is_twin=c['trajectory_plan']in PROGRESSIONS and q3[c['partition']]%4==0;need(type(c['authorized_compromised_twin'])is bool and c['authorized_compromised_twin']==is_twin,'every_fourth_q3_progression_pair_required');twin_count[c['partition']]+=is_twin
  need(isinstance(c['episodes'],list)and len(c['episodes'])==(2 if is_twin else 1),'twin_must_remain_inside_original_component')
  expected_primary=[a['actor_id']for a in c['actors']if a['allocation_role']!='HTTP_background'];native=next(a['actor_id']for a in c['actors']if a['channel']=='native')
  for n,e in enumerate(c['episodes']):
   need(set(e)=={'episode_id','purpose','original_actor_ids'},'closed_planned_episode_required');identifier(e['episode_id']);need(e['episode_id']not in seen['episode']and e['episode_id']not in all_roots,'episode_root_reused');seen['episode'].add(e['episode_id']);all_roots.add(e['episode_id']);need(e['original_actor_ids']==(expected_primary if n==0 else[native])and e['purpose']==('requested_controlled_trajectory_not_GT'if n==0 else'paired_authorized_native_control_not_GT'),'paired_episode_cannot_create_new_actor_or_GT')
 for part in PARTS:
  group=[c for c in rows if c['partition']==part];need(Counter(c['trajectory_plan']for c in group)==(DEV_QUOTAS if part=='development'else FORMAL_QUOTAS),'exact_component_quota_required')
  need(twin_count[part]==(1 if part=='development'else 6),'exact_within_component_twin_count_required')
 return {'status':'valid_prospective_allocation_not_runtime_evidence','development_components':12,'formal_components':144,'formal_parts':4,'components_per_formal_part':36,'actual_independence_established':False,'actual_state_support_established':False}

def validate_plan(plan):
 try:return _validate_plan(plan)
 except PlanError:raise
 except(KeyError,TypeError,IndexError,AttributeError,OverflowError):raise PlanError('invalid_nested_plan_structure')from None

def validate_actual_bindings(plan,bindings,*,partition='development'):
 """Validate public receipt metadata; independently authenticate receipts outside.

 No password/hash or private key is accepted. This detects reused actual
 original account/public-key roots; it does not attest caller-supplied JSON.
 """
 validate_plan(plan);need(partition in(*PARTS,'all'),'known_partition_required');actors={a['actor_id']:(c,a)for c in plan['components']if partition=='all'or c['partition']==partition for a in c['actors']};need(isinstance(bindings,list)and len(bindings)==len(actors),'complete_actual_actor_roster_required');seen=set();roots=set()
 for b in bindings:
  need(isinstance(b,dict)and set(b)=={'actor_id','component_id','public_receipt_raw_sha256','actual_principal','original_account_entry_uuid','native_public_key_sha256','native_certificate_sha256','own_object_id','holder'},'closed_public_material_binding_required');need(b['actor_id']in actors and b['actor_id']not in seen,'unique_planned_actor_binding_required');seen.add(b['actor_id']);c,a=actors[b['actor_id']];pin(b['public_receipt_raw_sha256']);need(b['component_id']==c['component_id']and b['actual_principal']==a['opaque_principal']and b['holder']=='USERS'and b['own_object_id']==a['own_object_id'],'actual_binding_differs_from_reserved_actor')
  if a['channel']=='HTTP':identifier(b['original_account_entry_uuid']);need(b['native_public_key_sha256']is None and b['native_certificate_sha256']is None,'HTTP_original_account_root_required');root=('LDAP',b['original_account_entry_uuid'])
  else:need(b['original_account_entry_uuid']is None,'native_original_key_root_required');pin(b['native_public_key_sha256']);pin(b['native_certificate_sha256']);root=('native_key',b['native_public_key_sha256']);cert=('native_certificate',b['native_certificate_sha256']);need(cert not in roots,'actual_original_certificate_root_reused');roots.add(cert)
  need(root not in roots,'actual_original_actor_root_reused');roots.add(root)
 return {'status':'public_binding_metadata_consistent_requires_independent_receipt_authentication','actor_count':len(seen),'component_count':len({c['component_id']for c,a in actors.values()}),'receipt_authority_or_statistical_independence_attested':False}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--resource-pins',type=Path,required=True);p.add_argument('--resource-pins-sha256',required=True);p.add_argument('--plan-id',default=None);p.add_argument('--output',type=Path);a=p.parse_args();raw=a.resource_pins.read_bytes();need(sha(raw)==pin(a.resource_pins_sha256),'reserved_resource_pin_file_changed');plan=generate_plan(plan_id=a.plan_id or str(uuid.uuid4()),resource_contract_pins=strict(raw))
 if a.output:
  need(not a.output.exists()and not a.output.is_symlink(),'new_output_only')
  with a.output.open('xb')as f:f.write(canonical(plan)+b'\n');f.flush();os.fsync(f.fileno())
 print(json.dumps({'plan_id':plan['plan_id'],'plan_canonical_sha256':sha(canonical(plan)),**validate_plan(plan)}))
if __name__=='__main__':main()
