"""Bounded provisioning requests and private result-driven oracle metadata.

This module performs no guest operations and produces no synthetic evidence.
An independent root reviewer must validate actual outcome/clock/role receipts
before placing their hashes in the separately reserved approval inventory.
Requests, permissions, client exit codes and supplied booleans are not truth.
"""
from __future__ import annotations
import hashlib
import json
import math
from pathlib import PurePosixPath
import re
import cohort_plan_v4 as plan

ACTOR_FIELDS={'actor_id','original_credential_root_id','channel','allocation_role','opaque_principal','own_object_id','credential_holder','actual_provisioning_receipt'}
ENTITY_FIELDS={'source_asset','source_boot_id','source_producer_id','actual_server_session_id','target_scope','reference_clock_id'}
CRITERIA={
 'independently_reviewed_complete_benign_session':('q0','benign'),
 'observed_reconnaissance_in_controlled_progression':('q1','progression'),
 'observed_access_attempt_in_controlled_progression':('q2','progression'),
 'seeded_foothold_and_DMZ_discovery_completed':('q3','progression'),
 'authenticated_child_and_target_execution_completed':('q4','progression'),
 'same_child_bounded_fixture_read_completed':('q5','progression')}

def provisioning_request(cohort,*,partition='development'):
 """New-actor request API; its output is not permission to execute it."""
 plan.validate_plan(cohort);plan.need(partition=='development','only_DEV12_provisioning_request_prepared_now')
 result=[]
 for c in cohort['components']:
  if c['partition']!=partition:continue
  for actor in c['actors']:
   a=dict(actor);principal=a['opaque_principal'];root='/home/lab02/.config/'+('lab02-corporate-cohort-v3'if a['channel']=='HTTP'else'lab02-corporate-cohort-v4')+'/'+a['actor_id']
   common={'component_id':c['component_id'],'actor_id':a['actor_id'],'original_credential_root_id':a['original_credential_root_id'],'principal':principal,'holder':'USERS','holder_private_directory':root,'must_be_absent':True,'private_material_export_allowed':False,'resource_contract_pins':dict(cohort['resource_contract_pins'])}
   if a['channel']=='HTTP':
    steps=[{'target':'USERS','operation':'generate_fresh_own_password_in_private_holder_RAM','password_or_hash_in_public_receipt':False},
     {'target':'INTERNAL','operation':'online_add_fresh_LDAP_principal','dn':'uid='+principal+',ou=people,dc=lab,dc=test','password_transfer':'protected_direct_holder_to_directory_stdin_only_no_C_export','existing_admin_secret':'local_only_no_export','restart_or_existing_entry_replace':False},
     {'target':'INTERNAL','operation':'parameterized_insert_new_owned_item','SQL':'INSERT INTO public.items (item_id, owner, title) VALUES (%s, %s, %s)','item_id':a['own_object_id'],'owner':principal,'title_policy':'fixed_nonsecret_fixture_literal','on_conflict':'refuse_no_update'},
     {'target':'INTERNAL','operation':'verify_entryUUID_and_actual_owner_projection','return_fields':['entryUUID','item_id','owner'],'preserve_prior_directory_and_item_rows':True}]
   else:
    steps=[{'target':'USERS','operation':'create_RSA2048_key_and_CSR_in_new_holder_directory','argv_key':['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',root+'/client.key'],'argv_csr':['/usr/bin/openssl','req','-new','-key',root+'/client.key','-subj','/CN='+principal,'-out',root+'/client.csr'],'directory_mode':'0700','key_mode':'0600','owner_uid':1000,'export':['CSR_public_bytes','CSR_public_key_sha256'],'never_export':['client.key','private_key_hash']},
     {'target':'EVE','operation':'sign_only_verified_public_CSR_with_existing_CA','require_CSR_subject':principal,'require_clientAuth':True,'private_CA_key_local_OpenSSL_only':True,'return':['public_client_certificate','public_CA_certificate']},
     {'target':'USERS','operation':'install_public_certificate_and_verify_key_pair_and_CA','same_holder_private_key_required':True,'return':['public_key_sha256','certificate_DER_sha256'],'private_key_remains_in_holder':True}]
   result.append({**common,'channel':a['channel'],'steps':steps,'actual_result':None})
 return {'schema_version':4,'kind':'bounded_DEV12_actor_provisioning_requests_v4','plan_id':cohort['plan_id'],'component_count':12,'actor_requests':result,'status':'prepared_only_no_users_keys_or_resources_created','execution_requires_separate_root_review':True,'formal144_provisioning_prepared_or_executed':False}

def validate_provisioning_receipt(request,value):
 """Closed public return contract; source receipt authentication is external."""
 plan.need(isinstance(value,dict)and set(value)=={'schema_version','kind','actor_id','component_id','principal','holder','public_receipt_sha256','entry_uuid','own_item_id','own_item_owner','native_public_key_sha256','native_certificate_sha256','holder_key_pair_and_CA_verified'},'closed_actual_provisioning_return_required')
 plan.need(type(value['schema_version'])is int and value['schema_version']==4 and value['kind']=='actual_actor_provisioning_public_return_v4','actual_return_version_required');plan.pin(value['public_receipt_sha256'])
 plan.need(all(value[k]==request[k]for k in('actor_id','component_id','principal','holder')),'return_must_bind_exact_reserved_actor')
 if request['channel']=='HTTP':
  plan.identifier(value['entry_uuid']);insert=next(s for s in request['steps']if s['operation']=='parameterized_insert_new_owned_item');plan.need(value['own_item_id']==insert['item_id']and value['own_item_owner']==request['principal']and value['native_public_key_sha256']is None and value['native_certificate_sha256']is None and value['holder_key_pair_and_CA_verified']is None,'actual_LDAP_and_owner_result_required')
 else:
  plan.need(value['entry_uuid']is None and value['own_item_id']is None and value['own_item_owner']is None and value['holder_key_pair_and_CA_verified']is True,'native_holder_result_required');plan.pin(value['native_public_key_sha256']);plan.pin(value['native_certificate_sha256'])
 return {'status':'public_return_metadata_consistent_not_independent_source_attestation','actor_id':value['actor_id']}

def bracket(value):
 plan.need(type(value)is list and len(value)==2 and all(type(v)in(int,float)and math.isfinite(v)and v>0 for v in value)and value[0]<=value[1],'finite_increasing_occurrence_bracket_required');return value

def oracle_receipt_schema(value):
 """Validate schema only; does not mint a verified outcome or phase label.

 Occurrence brackets and receipt time use the same independently admitted
 entity.reference_clock_id. A complete conservative bracket must finish no
 later than its physical receipt; native unmapped clock values are invalid.
 """
 fields={'schema_version','kind','component_id','actor_id','entity','criterion','actual_outcome','reviewed_role','occurrence_bracket','received_epoch','source_receipt_sha256','clock_receipt_sha256','role_review_sha256','linkage_receipt_sha256','seeded_foothold_receipt_sha256','complete_session_roster_receipt_sha256'}
 plan.need(isinstance(value,dict)and set(value)==fields,'closed_result_driven_oracle_receipt_required');plan.need(type(value['schema_version'])is int and value['schema_version']==4 and value['kind']=='independent_actual_outcome_oracle_receipt_v4','oracle_receipt_version_required');plan.identifier(value['component_id']);plan.identifier(value['actor_id'])
 e=value['entity'];plan.need(isinstance(e,dict)and set(e)==ENTITY_FIELDS,'actual_scope_and_clock_lineage_required')
 for k in('source_boot_id','source_producer_id','actual_server_session_id'):plan.identifier(e[k])
 plan.need(e['source_asset']in('DMZ','INTERNAL','DMZ.API')and all(isinstance(e[k],str)and 0<len(e[k])<=160 for k in('target_scope','reference_clock_id')),'bounded_entity_scope_required')
 plan.need(value['criterion']in CRITERIA and value['actual_outcome']in('complete','failed','partial','pending','delayed','unknown')and value['reviewed_role']in('benign','progression','unresolved'),'explicit_outcome_and_independent_role_required')
 if value['occurrence_bracket']is not None:bracket(value['occurrence_bracket'])
 plan.need(type(value['received_epoch'])in(int,float)and math.isfinite(value['received_epoch'])and value['received_epoch']>0,'actual_receipt_time_required')
 if value['actual_outcome']=='complete'and value['occurrence_bracket']is not None:plan.need(value['occurrence_bracket'][1]<=value['received_epoch'],'complete_outcome_cannot_occur_after_its_receipt')
 for k in('source_receipt_sha256','clock_receipt_sha256','role_review_sha256','linkage_receipt_sha256','seeded_foothold_receipt_sha256','complete_session_roster_receipt_sha256'):
  if value[k]is not None:plan.pin(value[k])
 return {'schema_valid':True,'phase_label':None,'authority_verified':False}

def reviewed_phase_entry(raw,*,expected_sha256,independently_reviewed_receipt_hashes):
 """Projection for a root-pinned PRIVATE oracle inventory, never features.

 The approval inventory must be independently authenticated/reserved before
 fitting. This function checks consistency of those pre-reviewed hashes; it
 does not authenticate arbitrary caller JSON or infer role from permission.
 Delayed/pending requests are unknown until a separate complete outcome is
 independently recorded/reviewed. Later truth never retimes detector facts.
 """
 plan.pin(expected_sha256);plan.need(plan.sha(raw)==expected_sha256,'original_oracle_receipt_pin_changed');v=plan.strict(raw);oracle_receipt_schema(v)
 plan.need(isinstance(independently_reviewed_receipt_hashes,frozenset),'externally_reserved_review_inventory_required')
 if expected_sha256 not in independently_reviewed_receipt_hashes:return {'state':'unknown','reason':'oracle_receipt_not_independently_reviewed','entry':None}
 if v['actual_outcome']!='complete':return {'state':'unknown','reason':'actual_outcome_'+v['actual_outcome'],'entry':None}
 phase,role=CRITERIA[v['criterion']]
 if v['reviewed_role']!=role or v['occurrence_bracket']is None:return {'state':'unknown','reason':'unresolved_role_or_outcome_time','entry':None}
 required=['source_receipt_sha256','clock_receipt_sha256','role_review_sha256']
 if phase=='q0':required.append('complete_session_roster_receipt_sha256')
 if phase=='q3':required.append('seeded_foothold_receipt_sha256')
 if phase in('q4','q5'):required.append('linkage_receipt_sha256')
 if any(v[k]is None or v[k]not in independently_reviewed_receipt_hashes for k in required):return {'state':'unknown','reason':'independent_required_outcome_or_role_proof_missing','entry':None}
 if phase=='q3'and v['entity']['source_asset']!='DMZ':return {'state':'unknown','reason':'q3_requires_seeded_DMZ_scope','entry':None}
 if phase in('q4','q5')and v['entity']['source_asset']!='INTERNAL':return {'state':'unknown','reason':'q4_q5_require_actual_child_scope','entry':None}
 return {'state':phase,'reason':'private_pre_reviewed_outcome_projection_not_detector_input','entry':{'state':phase,'entity':v['entity'],'component_id':v['component_id'],'actor_id':v['actor_id'],'entry_bracket':v['occurrence_bracket'],'oracle_receipt_sha256':expected_sha256},'source_authority_authenticated_by_this_function':False}

def project_tick(entries,*,entity,decision_bracket,exclusive_end_bracket):
 """Apply confirmed persistence on one exact SID/scope; no cross-host graft."""
 bracket(decision_bracket);bracket(exclusive_end_bracket);plan.need(isinstance(entries,list),'reviewed_entry_list_required');rows=sorted(entries,key=lambda e:e['entry_bracket'][0]);known=[]
 for i,e in enumerate(rows):
  plan.need(e['entity']==entity,'oracle_entity_or_child_parent_graft_forbidden');bracket(e['entry_bracket']);plan.need(e['state']in('q0','q1','q2','q3','q4','q5'),'known_phase_entry_required');plan.pin(e['oracle_receipt_sha256'])
  end=min(rows[i+1]['entry_bracket'][0]if i+1<len(rows)else exclusive_end_bracket[0],exclusive_end_bracket[0]);start=e['entry_bracket'][1]
  if start<=decision_bracket[0]and decision_bracket[1]<end:known.append(e['state'])
 return {'state':known[0]if len(known)==1 else'unknown','reason':'inside_confirmed_private_oracle_interval'if len(known)==1 else'uncertain_transition_end_or_no_confirmed_state','detector_features_or_predictions_modified':False}
