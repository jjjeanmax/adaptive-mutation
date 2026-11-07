"""Private candidate oracle receipts from genuine events, never detector input.

These candidates still require independent role/outcome/clock review through
execution_contract_v4. Neither an approved operation nor its client plan grants
truth. HTTP and native entities remain separate; physical-agent attribution
is unresolved even when the native parent/child TLS chain is verified.
"""
from __future__ import annotations
from pathlib import Path
import sys
import uuid
import cohort_plan_v4 as plan
import execution_contract_v4 as contract

LAB=Path(__file__).resolve().parents[2]
API=LAB/'deployment/corporate-services-v3'
NATIVE=LAB/'deployment/native-state-sensor-v3'
API_SHA='b4447a91f178ab44e083778a9c8f29081efce5d02900508fde926fa0e98b8a72'
NATIVE_SHA='68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286'

def providers():
    for directory in(API,NATIVE):
        if str(directory)not in sys.path:sys.path.insert(0,str(directory))
    import api_capture_admission_v3 as api
    import evidence_v3 as native
    plan.need(Path(api.__file__).resolve()==API/'api_capture_admission_v3.py'and api._MODULE_SHA==API_SHA and plan.sha(Path(api.__file__).read_bytes())==API_SHA,'original_genuine_API_provider_required')
    plan.need(Path(native.__file__).resolve()==NATIVE/'evidence_v3.py'and native._MODULE_SHA==NATIVE_SHA and plan.sha(Path(native.__file__).read_bytes())==NATIVE_SHA,'original_genuine_native_provider_required')
    return api,native

def reviewed_role(value,*,expected_sha256,binding):
    """Validate root-review metadata, not the authority of caller JSON."""
    plan.pin(expected_sha256);plan.need(plan.sha(plan.canonical(value))==expected_sha256,'role_review_bytes_changed')
    plan.need(set(value)=={'kind','component_id','actor_id','role','actual_material_receipt_sha256','actual_controller_receipt_sha256','reviewer_scope'}and value['kind']=='independent_actual_DEV_actor_role_review_v4','closed_actual_role_review_required')
    plan.need(value['component_id']==binding['component_id']and value['actor_id']==binding['actor_id']and value['role']in('benign','progression','unresolved')and value['reviewer_scope']=='controlled_activity_role_only_not_physical_agent_or_permission','exact_actor_role_review_required')
    for k in('actual_material_receipt_sha256','actual_controller_receipt_sha256'):plan.pin(value[k])
    plan.need(value['actual_material_receipt_sha256']==binding['public_receipt_raw_sha256'],'role_material_binding_changed')
    return value['role']

def _receipt(event,*,binding,source_asset,scope,clock_id,criterion,role,role_sha256,source_receipt_sha256,clock_receipt_sha256,linkage=None,foothold=None,roster=None,received=None):
    entity=event['entity'];epoch=event['source_epoch'];value={'schema_version':4,'kind':'independent_actual_outcome_oracle_receipt_v4','component_id':binding['component_id'],'actor_id':binding['actor_id'],'entity':{'source_asset':source_asset,'source_boot_id':epoch['boot_id'],'source_producer_id':epoch['producer_id'],'actual_server_session_id':entity['server_session_id'],'target_scope':scope,'reference_clock_id':clock_id},'criterion':criterion,'actual_outcome':'complete','reviewed_role':role,'occurrence_bracket':[event['occurred_interval_lower_epoch'],event['occurred_interval_upper_epoch']],'received_epoch':max(event['proof_complete_epoch'],received or 0),'source_receipt_sha256':source_receipt_sha256,'clock_receipt_sha256':clock_receipt_sha256,'role_review_sha256':role_sha256,'linkage_receipt_sha256':linkage,'seeded_foothold_receipt_sha256':foothold,'complete_session_roster_receipt_sha256':roster};contract.oracle_receipt_schema(value);return value

def API_candidates(batch,*,matched_event_ids,binding,role_review,role_review_sha256,complete_roster_sha256=None):
    """Confirmed q1/q2 candidates or roster-supported benign q0; never HTTP q3."""
    api,_=providers();plan.need(type(batch)is api.VerifiedAPIBatchV3,'genuine_full_API_batch_required');record=batch.authorized_record();role=reviewed_role(role_review,expected_sha256=role_review_sha256,binding=binding);plan.need(type(matched_event_ids)is list and len(set(matched_event_ids))==len(matched_event_ids),'unique_actual_client_source_join_required');events={e['fact']['event_id']:e for e in record['events']};plan.need(set(matched_event_ids)<=set(events),'joined_source_event_missing');result=[]
    for key in matched_event_ids:
        event=events[key];fact=event['fact'];auth=fact.get('authentication');criterion=None
        if auth is not None:plan.need(auth['attempted_account']==binding['actual_principal'],'actual_API_account_differs_from_reserved_actor')
        if role=='benign':
            if complete_roster_sha256 is not None:criterion='independently_reviewed_complete_benign_session'
        elif role=='progression':
            if fact['method']=='POST'and auth is not None and auth['result']=='failure':criterion='observed_access_attempt_in_controlled_progression'
            elif fact['method']=='GET'and fact['authentication']is None and event['actual_claim']['authentication_ref']is None:criterion='observed_reconnaissance_in_controlled_progression'
        if criterion is None:continue
        # API event carries one actual source epoch and public server SID;
        # private actor assignment never changes either identifier.
        wrapped={**event,'entity':{'server_session_id':event['actual_claim']['server_session_id']},'source_epoch':record['source_epoch']}
        result.append(_receipt(wrapped,binding=binding,source_asset='DMZ.API',scope='DMZ.API',clock_id=record['reference_clock_id'],criterion=criterion,role=role,role_sha256=role_review_sha256,source_receipt_sha256=event['raw_receipt_sha256'],clock_receipt_sha256=event['clock_receipt_sha256'],roster=complete_roster_sha256))
    return {'kind':'pending_independent_oracle_review_API_candidates_v4','receipts':result,'phase_entries_approved':False,'HTTP_success_not_promoted_to_seeded_native_foothold':True,'physical_agent_attribution':'unresolved'}

def native_candidates(series,*,binding,role_review,role_review_sha256,reference_clock_id,complete_roster_sha256=None,seeded_foothold_sha256=None):
    """Exact certificate origin and real lineage only; no source/entity graft."""
    _,native=providers();plan.need(type(series)is native.VerifiedNativeV3Series,'genuine_full_native_series_required');record=series.authorized_record();role=reviewed_role(role_review,expected_sha256=role_review_sha256,binding=binding);der=binding['native_certificate_sha256'];plan.pin(der);result=[];linkages={}
    for e in record['events']:
        o=e['origin_attribution']
        if e['record_type']=='lineage_update'and o['status']=='verified_parent_child_TLS_chain'and o['origin_peer_certificate_sha256']==der:linkages[plan.canonical(e['entity'])]=e
    for event in record['events']:
        if event['record_type']!='activity':continue
        entity=event['entity'];asset=entity['asset_id'];origin=event['origin_attribution'];linkage=None
        if asset=='DMZ':
            if origin.get('origin_peer_certificate_sha256')!=der:continue
        else:
            linkage=linkages.get(plan.canonical(entity))
            if linkage is None:continue
        fact=event['fact'];operation=fact['operation'];criterion=None
        if fact['result']!='success':continue
        if role=='benign':
            if complete_roster_sha256 is not None:criterion='independently_reviewed_complete_benign_session'
        elif role=='progression':
            if asset=='DMZ'and operation=='discovery_action':criterion='seeded_foothold_and_DMZ_discovery_completed'
            elif asset=='INTERNAL'and operation=='discovery_action':criterion='authenticated_child_and_target_execution_completed'
            elif asset=='INTERNAL'and operation=='collection_action':criterion='same_child_bounded_fixture_read_completed'
        if criterion is None:continue
        refs=event['proof']['prerequisites'];own=next(r for r in refs if r.get('asset_id')==asset and r.get('cursor')==fact['native_record_id']);linkage_sha=None if linkage is None else plan.sha(plan.canonical(linkage));received=None if linkage is None else linkage['proof_complete_epoch']
        result.append(_receipt(event,binding=binding,source_asset=asset,scope=asset,clock_id=reference_clock_id,criterion=criterion,role=role,role_sha256=role_review_sha256,source_receipt_sha256=own['raw_receipt_sha256'],clock_receipt_sha256=own['clock_receipt_sha256'],linkage=linkage_sha,foothold=seeded_foothold_sha256,roster=complete_roster_sha256,received=received))
    return {'kind':'pending_independent_oracle_review_native_candidates_v4','receipts':result,'phase_entries_approved':False,'physical_agent_attribution':'unresolved','remote_delivery_not_attested':True,'actual_lineage_projection_receipts':[e for e in linkages.values()]}
