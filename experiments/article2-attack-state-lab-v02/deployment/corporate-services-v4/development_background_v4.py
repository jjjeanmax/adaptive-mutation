"""Two unchanged bounded normal blocks within one owned development actor run.

The root gate precedes even warmup. Blocks share one original normal ledger;
new sessions and each block's setup are explicitly retained. This is a load
control, never independent components, benign truth or source authentication.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys
import time

HERE=Path(__file__).resolve().parent
if str(HERE)not in sys.path:sys.path.insert(0,str(HERE))
import normal_load_client_v4 as client
HELPER_SHA='4f5d081a1cc23fe1b679e5610b0e48a6a51b58e1dc5fc4d78d37f813fc7144bd'
if hashlib.sha256(Path(client.__file__).read_bytes()).hexdigest()!=HELPER_SHA:raise ValueError('frozen_normal_helper_changed')
KIND='reserved_two_block_background_v4'
ROOT=Path('/home/lab02/.local/state/lab02-http-background-v4')
API_SHA='b4447a91f178ab44e083778a9c8f29081efce5d02900508fde926fa0e98b8a72'
def need(v,r):
    if not v:raise ValueError(r)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(v):return client.canonical(v)
def source_pins():return {'background_driver':sha(Path(__file__).read_bytes()),'normal_client':client.source_pins()}
def validate(r,e):
    fields={'schema_version','kind','run_id','source_sha256','client_enrollment_path','client_enrollment_raw_sha256','requests_per_second','blocks','steady_seconds','wall_seconds','gate_seconds'}
    need(type(r)is dict and set(r)==fields and r['schema_version']==4 and r['kind']==KIND and r['source_sha256']==source_pins(),'closed_two_block_background_reservation_required');client.correlation.identifier(r['run_id'])
    need(type(r['requests_per_second'])is int and r['requests_per_second']in(1,5,20)and type(r['blocks'])is int and r['blocks']==2 and type(r['steady_seconds'])is int and r['steady_seconds']==30 and type(r['wall_seconds'])is int and r['wall_seconds']==72 and type(r['gate_seconds'])is int and r['gate_seconds']==5,'fixed_two_normal_blocks_and_wall_required')
    need(type(r['client_enrollment_raw_sha256'])is str and client.correlation.SHA.fullmatch(r['client_enrollment_raw_sha256']),'root_enrollment_pin_required');client.validate_enrollment(e);return r
def gate(directory,nonce,seconds):
    client._create(directory/'ready-background-v4.json',canonical({'kind':'HTTP_background_V4_before_first_HTTP','nonce':nonce})+b'\n');deadline=time.monotonic()+seconds;target=directory/'continue-background-v4.json'
    while not target.exists():need(time.monotonic()<deadline,'root_background_gate_expired_NO_HTTP');time.sleep(.01)
    need(not target.is_symlink()and target.stat().st_size<=4096 and json.loads(target.read_bytes())=={'nonce':nonce},'background_gate_nonce_changed')
def run(r,e,directory,*,offline_identity=None,session_factory=None,password_provider=None,root_gate=gate,fixture_duration=None):
    validate(r,e);directory=Path(directory);journal=client.Journal(directory/'requests-v4.jsonl',e,arm='own_success',offline_identity=offline_identity);started=time.monotonic();results=[];status='failed';reason=None
    duration=r['steady_seconds']if fixture_duration is None else fixture_duration
    need(fixture_duration is None or offline_identity is not None and 1<=fixture_duration<=30,'short_duration_is_software_fixture_only')
    client._create(directory/'background-driver-v4.json',canonical({'kind':KIND,'run_id':r['run_id'],'source_sha256':source_pins(),'reservation_canonical_sha256':sha(canonical(r)),'process':journal.metadata['process'],'separate_blocks_are_not_independent_actors_or_components':True})+b'\n')
    try:
        password=(password_provider or client._own_password)(e);root_gate(directory,r['run_id'],r['gate_seconds']);ns=client.scheduler_namespace()
        for block in(1,2):
            need(time.monotonic()-started<72,'background_wall_deadline_before_block')
            results.append(ns['run_block'](directory,journal,block,r['requests_per_second'],password,duration_s=duration,session_factory=session_factory,gate=lambda *_:None))
        need(time.monotonic()-started<72,'background_wall_deadline_after_blocks');status='completed_two_blocks_pending_source_join'
    except Exception as exc:reason=str(exc)if type(exc)is ValueError else client._safe_error(exc)
    finally:
        closed=journal.close();result={'kind':'two_block_background_outcome_v4','status':status,'reason':reason,'blocks':results,'elapsed_seconds':time.monotonic()-started,'journal_closed':closed,'source_or_GT_attested':False,'software_fixture':offline_identity is not None};client._create(directory/'background-outcome-v4.json',canonical(result)+b'\n')
    return result
def reconcile_source(metadata_raw,ledger_raw,e,completed_raw,server_batch):
    """Retain original two-block coordinates; join only genuine nine-field claims."""
    client.validate_enrollment(e);need(type(metadata_raw)is bytes and type(ledger_raw)is bytes and len(metadata_raw)<=65536 and len(ledger_raw)<=4194304,'bounded_original_background_bytes_required');m=json.loads(metadata_raw);need(m['source_sha256']==client.source_pins()and m['enrollment_sha256']==sha(canonical(e))and m['fixture_provenance']==client.fixture_provenance(e,'own_success'),'original_background_enrollment_or_sources_changed')
    provider=HERE.parent/'corporate-services-v3/api_capture_admission_v3.py';need(sha(provider.read_bytes())==API_SHA,'frozen_genuine_API_provider_required');sys.path.insert(0,str(provider.parent))if str(provider.parent)not in sys.path else None
    import api_capture_admission_v3 as api
    need(Path(api.__file__).resolve()==provider and api._MODULE_SHA==API_SHA and type(server_batch)is api.VerifiedAPIBatchV3,'genuine_full_series_typed_API_batch_required');authority=server_batch.authorized_record();need(authority['source_epoch']['producer_id']==e['server_producer_id'],'background_source_epoch_mismatch');events={canonical(v['actual_claim']):v for v in authority['events']};previous=sha(metadata_raw);seen=set();counts={b:Counter()for b in(1,2)};slots={b:set()for b in(1,2)};matched=[];partial=bool(ledger_raw and not ledger_raw.endswith(b'\n'))
    for sequence,line in enumerate(ledger_raw.splitlines(keepends=True),1):
        if not line.endswith(b'\n'):break
        v=json.loads(line);need(v['sequence']==sequence and v['previous_sha256']==previous and v['producer_id']==m['producer_id'],'original_background_hash_chain_invalid');row=v['request'];block=row['block'];need(block in(1,2)and row['phase']in('warmup','measurement')and type(row['browser'])is int and 0<=row['browser']<5,'original_background_coordinates_invalid');previous=sha(line[:-1]);c=counts[block];c[row['phase']+'_rows']+=1
        if row['phase']=='measurement':need(type(row['slot'])is int and row['slot']>=0 and row['slot']not in slots[block],'original_background_slot_reused');slots[block].add(row['slot'])
        if set(row)==client.SKIP_FIELDS:c['skipped']+=1;continue
        need(set(row)==client.REQUEST_FIELDS and client.request_allowed(e,'own_success',row['method'],row['route'],row['phase']),'closed_original_background_request_required');claim=row['response_claim'];complete=row['body_complete_monotonic_ns']is not None;c['invoked']+=1
        if claim is None:c['unmatched']+=1;continue
        client.correlation.validate_claim(claim);key=canonical(claim);need(key not in seen,'background_response_claim_reused');seen.add(key);event=events.get(key)
        if event is None:c['unmatched']+=1;continue
        fact=event['fact'];need((fact['method'],fact['route'],fact['status'])==(row['method'],row['route'],row['status']),'background_source_response_conflict')
        if fact['method']=='POST':need(fact['authentication']is not None and fact['authentication']['attempted_account']==e['own_principal'],'background_source_own_account_conflict')
        c['matched']+=1
        if complete and row['status']==200:c[row['phase']+'_source_confirmed_200']+=1
        matched.append({'block':block,'phase':row['phase'],'browser':row['browser'],'slot':row['slot'],'source_event_id':fact['event_id'],'server_session_id':claim['server_session_id'],'authentication_ref':claim['authentication_ref'],'status':fact['status'],'body_complete':complete,'body_complete_monotonic_ns':row['body_complete_monotonic_ns'],'state_GT_assigned':False})
    blocks={}
    for block in(1,2):
        c=counts[block];raw=completed_raw.get(block);interval=None if raw is None else json.loads(raw)
        if interval is not None:
            need(interval['block']==block and interval['target_requests_per_second']in(1,5,20)and interval['duration_seconds']>0,'original_background_interval_invalid');nominal=interval['nominal_slots'];need(all(0<=s<nominal for s in slots[block]),'background_slot_outside_block');duration=interval['duration_seconds']
        else:nominal=None;duration=None
        steady=None if interval is None else sum(v['block']==block and v['phase']=='measurement'and v['status']==200 and v['body_complete_monotonic_ns']is not None and interval['start_monotonic_ns']<=v['body_complete_monotonic_ns']<interval['finish_monotonic_ns']for v in matched)
        blocks[block]={'counts':dict(c),'complete_interval':interval,'recorded_slots':len(slots[block]),'unrecorded_planned_slots':None if nominal is None else nominal-len(slots[block]),'source_confirmed_measurement_200_inside_interval':steady,'source_confirmed_measurement_200_per_second':None if duration is None else steady/duration}
    return {'kind':'genuine_source_joined_two_block_background_v4','blocks':blocks,'partial_tail':partial,'matched_records':matched,'profile_sha256':authority['profile_sha256'],'input_inventory_sha256':authority['input_inventory_sha256'],'whole_session_benign_role_not_proved':True,'two_blocks_are_not_independent_components':True}
def main():
    p=argparse.ArgumentParser();p.add_argument('--reservation',type=Path,required=True);a=p.parse_args();need(os.name=='posix'and os.geteuid()==1000,'live_background_requires_Linux_UID1000');raw=client._protected(a.reservation,owner=0,maximum=16384);r=json.loads(raw);enrolled=client._protected(r['client_enrollment_path'],owner=0,maximum=16384);need(sha(enrolled)==r['client_enrollment_raw_sha256'],'root_background_enrollment_changed');e=json.loads(enrolled);validate(r,e)
    need(sha(client._protected(e['ca_file'],owner=0,maximum=32768))==e['ca_sha256'],'fixed_public_CA_changed');need(ROOT.parent.is_dir(),'existing_private_state_parent_required')
    for ancestor in(ROOT.parent,*ROOT.parent.parents):
        s=ancestor.lstat();need(not ancestor.is_symlink()and ancestor.is_dir()and s.st_uid in(0,1000)and not s.st_mode&0o022,'protected_background_state_ancestor_required')
    ROOT.mkdir(mode=0o700,exist_ok=True);s=ROOT.lstat();need(not ROOT.is_symlink()and s.st_uid==1000 and s.st_mode&0o777==0o700,'private_background_state_root_required');directory=ROOT/r['run_id'];directory.mkdir(mode=0o700);client._create(directory/'reservation-background-v4.json',raw);client._create(directory/'client-enrollment.json',enrolled);result=run(r,e,directory);raise SystemExit(0 if result['status'].startswith('completed')else 20)
if __name__=='__main__':main()
