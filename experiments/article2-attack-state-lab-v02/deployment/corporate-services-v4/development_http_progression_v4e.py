"""NEW DEVELOPMENT V4e: 58s soft deadline inside owned 60s bound; prospective counts only.

Bounded own-account HTTP progression; controls and receipts are never GT.

Closed local catalog -> reserved own-account LDAP failures (one in the default
progression plan) -> successful own login -> owned reads. Every advance requires
a complete, correlated response; failed effects remain failed. An independent
genuine API batch is necessary to establish server effects and their
reference-clock intervals.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import sys
import time
import uuid

HERE=Path(__file__).resolve().parent
HELPER_SHA='4f5d081a1cc23fe1b679e5610b0e48a6a51b58e1dc5fc4d78d37f813fc7144bd'
if str(HERE)not in sys.path:sys.path.insert(0,str(HERE))
import normal_load_client_v4 as helper
if hashlib.sha256(Path(helper.__file__).read_bytes()).hexdigest()!=HELPER_SHA:raise ValueError('frozen_header_custody_helper_changed')
correlation=helper.correlation
KIND='private_bounded_HTTP_progression_v4e'
ENROLLMENT='root_pinned_HTTP_progression_client_v4e'
RESERVATION='reserved_HTTP_progression_v4e'
ROOT=Path('/home/lab02/.local/state/lab02-http-progression-v4e')
PHASES=('catalog_probe','failed_own_access','successful_own_login','authenticated_own_read')
ACTION_PLANS={'progression':(3,1),'ordinary_0fail':(0,0),'ordinary_1fail':(0,1),'ordinary_3fail':(0,3),'catalog_0fail':(3,0),'catalog_1fail':(3,1),'catalog_3fail':(3,3)}
API_SHA='b4447a91f178ab44e083778a9c8f29081efce5d02900508fde926fa0e98b8a72'
def need(v,r):
    if not v:raise ValueError(r)
def canonical(v):return correlation.canonical(v)
def sha(v):return hashlib.sha256(v).hexdigest()
def strict(raw):
    def pairs(items):
        out={}
        for k,v in items:need(k not in out,'duplicate_progression_member');out[k]=v
        return out
    def invalid(_):raise ValueError('nonfinite_progression_value')
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def source_pins():return {'progression_client':sha(Path(__file__).read_bytes()),'header_custody_helper':HELPER_SHA,'correlation_contract':helper.WIRE_SHA}
def validate_enrollment(e):
    fields={'schema_version','kind','source_sha256','server_producer_id','producer_enrollment_canonical_sha256','own_principal','credentials_file','target','ca_file','ca_sha256','own_object_id','fixture_manifest_sha256','actor_id','component_id'}
    need(type(e)is dict and set(e)==fields and type(e['schema_version'])is int and e['schema_version']==4 and e['kind']==ENROLLMENT and e['source_sha256']==source_pins(),'closed_root_progression_enrollment_required')
    need(e['target']==helper.TARGET and e['ca_file']==helper.CA.as_posix(),'fixed_local_API_target_and_CA_required');correlation.identifier(e['server_producer_id']);helper.object_id(e['own_object_id'])
    need(type(e['own_principal'])is str and re.fullmatch(r'[a-z][a-z0-9_]{0,31}',e['own_principal']),'one_enrolled_own_principal_required')
    for k in('producer_enrollment_canonical_sha256','ca_sha256','fixture_manifest_sha256'):need(type(e[k])is str and correlation.SHA.fullmatch(e[k]),'root_public_pin_required')
    for k in('actor_id','component_id'):need(type(e[k])is str and re.fullmatch(r'[A-Za-z0-9_.:-]{1,96}',e[k]),'bounded_private_control_identifier_required')
    p=PurePosixPath(e['credentials_file']);need(p.is_absolute()and '..'not in p.parts and p.as_posix()==e['credentials_file']and PurePosixPath('/home/lab02/.config/lab02-corporate-cohort-v3')in p.parents,'existing_own_credential_scope_required')
    return e
def validate_reservation(r,e):
    fields={'schema_version','kind','run_id','client_enrollment_path','client_enrollment_raw_sha256','source_sha256','gap_seconds','wall_seconds','gate_seconds'}
    need(type(r)is dict and set(r)in(fields,fields|{'action_plan'})and type(r['schema_version'])is int and r['schema_version']==4 and r['kind']==RESERVATION and r['source_sha256']==source_pins(),'closed_prospective_progression_reservation_required');correlation.identifier(r['run_id']);need(type(r.get('action_plan','progression'))is str and r.get('action_plan','progression')in ACTION_PLANS,'closed_prospective_HTTP_action_plan_required')
    need(type(r['gap_seconds'])is int and r['gap_seconds']in(2,4,8)and r['wall_seconds']==58 and type(r['wall_seconds'])is int and r['gate_seconds']==10 and type(r['gate_seconds'])is int,'frozen_DEV_gap_and_wall_bounds_required')
    probes,failures=ACTION_PLANS[r.get('action_plan','progression')];attempts=(3 if probes else 1)+failures+3
    need((attempts-1)*r['gap_seconds']<=48,'prospective_closed_progression_does_not_fit_owned_60_second_envelope')
    p=PurePosixPath(r['client_enrollment_path']);need(p.is_absolute()and '..'not in p.parts and p.as_posix()==r['client_enrollment_path'],'canonical_root_enrollment_path_required')
    need(type(r['client_enrollment_raw_sha256'])is str and correlation.SHA.fullmatch(r['client_enrollment_raw_sha256']),'root_enrollment_raw_pin_required');validate_enrollment(e);return r
def allowed(e,method,route,phase):
    own='/api/items/'+str(e['own_object_id'])
    return (phase=='session_setup'and method=='GET'and route=='/api/session'or phase=='catalog_probe'and method=='GET'and route in('/api/session','/api/items',own)or
        phase in('failed_own_access','successful_own_login')and method=='POST'and route=='/api/login'or
        phase=='authenticated_own_read'and method=='GET'and route in('/api/items',own))

class Journal:
    def __init__(self,directory,e,r,*,offline_identity=None):
        self.directory=Path(directory);self.enrollment=e;self.reservation=r;self.sequence=0;self.offset=0;self.fault=False
        ident=helper.process_identity()if offline_identity is None else{**offline_identity,'identity_source':'explicit_offline_fixture'}
        self.metadata={'schema_version':4,'kind':KIND,'source_sha256':source_pins(),'run_id':r['run_id'],'process':ident,'enrollment_canonical_sha256':sha(canonical(e)),'fixture_manifest_sha256':e['fixture_manifest_sha256'],'private_action_plan':r.get('action_plan','progression'),'private_actor_and_stages_are_not_features_or_GT':True,'durability':'fsync_each_complete_line'}
        raw=canonical(self.metadata)+b'\n';helper._create(self.directory/'producer-progression-v4.json',raw);self.previous=sha(raw)
        self.path=self.directory/'attempts-progression-v4.jsonl';self.fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_APPEND|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0),0o600);self.identity=os.fstat(self.fd);os.fsync(self.fd)
    def append(self,row):
        need(not self.fault,'progression_journal_fault_requires_new_attempt')
        current,path=os.fstat(self.fd),self.path.lstat();need((current.st_dev,current.st_ino,current.st_size,current.st_nlink)==(self.identity.st_dev,self.identity.st_ino,self.offset,1)and(path.st_dev,path.st_ino,path.st_size,path.st_nlink)==(current.st_dev,current.st_ino,self.offset,1),'progression_journal_replaced_or_truncated')
        envelope={'schema_version':4,'kind':KIND,'run_id':self.reservation['run_id'],'sequence':self.sequence+1,'previous_sha256':self.previous,'event':row};raw=canonical(envelope)+b'\n';need(len(raw)<=16384,'bounded_progression_event_required')
        try:
            remaining=memoryview(raw)
            while remaining:
                n=os.write(self.fd,remaining);need(n>0,'short_progression_write');remaining=remaining[n:]
            os.fsync(self.fd);self.previous=sha(raw[:-1]);self.offset+=len(raw);self.sequence+=1
        except BaseException:self.fault=True;raise
    def close(self):
        if self.fd is not None:os.fsync(self.fd);os.close(self.fd);self.fd=None

def request(session,journal,method,route,phase,*,body=None,deadline):
    e=journal.enrollment;need(allowed(e,method,route,phase),'only_closed_enrolled_API_catalog_allowed')
    if method=='POST':need(type(body)is dict and set(body)=={'username','password'}and body['username']==e['own_principal'],'only_own_account_login_allowed')
    need(time.monotonic()<deadline,'progression_wall_deadline_before_attempt')
    attempt=str(uuid.uuid4());start_wall,start_mono=time.time_ns(),time.monotonic_ns()
    journal.append({'type':'attempt_begin','attempt_id':attempt,'private_control_stage':phase,'method':method,'route':route,'invoke_wall_ns':start_wall,'invoke_monotonic_ns':start_mono})
    observed={'claim':None,'parse':'headers_callback_unobserved','header_wall_ns':None,'header_monotonic_ns':None,'callbacks':0};response=None;status=None;size=0;complete=False;error=None
    def hook(value,*args,**kwargs):
        observed['callbacks']+=1
        if observed['callbacks']==1:
            observed['header_wall_ns'],observed['header_monotonic_ns']=time.time_ns(),time.monotonic_ns();observed['claim'],observed['parse']=helper._header_claim(value,e['server_producer_id'],e['producer_enrollment_canonical_sha256'])
        else:observed['claim']=None;observed['parse']='duplicate_response_headers_callback'
        return value
    try:
        response=session.request(method,e['target']+route,json=body,timeout=(2,3),allow_redirects=False,stream=True,hooks={'response':[hook]});status=int(response.status_code)
        need(100<=status<=599,'valid_HTTP_status_required')
        for chunk in response.iter_content(8192):
            need(type(chunk)is bytes and time.monotonic()<deadline,'bounded_response_body_or_wall_deadline');size+=len(chunk);need(size<=correlation.MAX_BODY,'ordinary_body_bound_exceeded')
        complete=True
    except Exception as exc:error=helper._safe_error(exc)
    finally:
        if response is not None:
            try:response.close()
            except Exception:pass
    row={'type':'attempt_end','attempt_id':attempt,'private_control_stage':phase,'method':method,'route':route,'status':status,'body_complete':complete,'response_byte_count':size,'error_type':error,**{k:v for k,v in observed.items()if k!='callbacks'},'return_wall_ns':time.time_ns(),'return_monotonic_ns':time.monotonic_ns()};journal.append(row);return row
def _gate(directory,nonce,seconds):
    helper._create(directory/'ready-progression-v4.json',canonical({'kind':'HTTP_progression_V4_before_first_HTTP','nonce':nonce})+b'\n');end=time.monotonic()+seconds;p=directory/'continue-progression-v4.json'
    while not p.exists():need(time.monotonic()<end,'root_progression_gate_expired_NO_HTTP');time.sleep(.01)
    need(not p.is_symlink()and p.stat().st_size<=4096 and strict(p.read_bytes())=={'nonce':nonce},'root_progression_gate_nonce_changed')
def run(e,r,directory,*,session_factory=None,password_provider=None,gate=_gate,offline_identity=None,sleep=time.sleep):
    validate_reservation(r,e);directory=Path(directory);journal=Journal(directory,e,r,offline_identity=offline_identity);started=time.monotonic();deadline=started+58;steps=[];status='failed';reason=None;session=None
    try:
        password=(password_provider or helper._own_password)(e);wrong='invalid-development-challenge'
        if wrong==password:wrong+='-different'
        if session_factory is None:
            import requests
            session_factory=requests.Session
        session=session_factory();session.trust_env=False;session.verify=e['ca_file']
        if hasattr(session,'mount'):
            from requests.adapters import HTTPAdapter
            session.mount('https://',HTTPAdapter(max_retries=0,pool_connections=1,pool_maxsize=1,pool_block=True))
        gate(directory,r['run_id'],r['gate_seconds']);own='/api/items/'+str(e['own_object_id']);anonymous=None;authenticated=None
        probes,failures=ACTION_PLANS[r.get('action_plan','progression')]
        catalog=[('catalog_probe','GET','/api/session',200,None),('catalog_probe','GET','/api/items',401,None),('catalog_probe','GET',own,401,None)]if probes else[('session_setup','GET','/api/session',200,None)]
        sequence=catalog+[('failed_own_access','POST','/api/login',401,{'username':e['own_principal'],'password':wrong})]*failures+[('successful_own_login','POST','/api/login',200,{'username':e['own_principal'],'password':password}),('authenticated_own_read','GET','/api/items',200,None),('authenticated_own_read','GET',own,200,None)]
        for index,(phase,method,route,expected,body)in enumerate(sequence):
            if index:need(time.monotonic()+r['gap_seconds']<deadline,'progression_gap_exceeds_wall_budget');sleep(r['gap_seconds'])
            outcome=request(session,journal,method,route,phase,body=body,deadline=deadline);steps.append(outcome)
            need(outcome['body_complete']and outcome['status']==expected and outcome['parse']=='parsed'and outcome['claim']is not None,'actual_expected_correlated_outcome_required_before_progression')
            claim=outcome['claim'];sid=claim['server_session_id']
            if phase in('session_setup','catalog_probe','failed_own_access'):
                if anonymous is None:anonymous=sid
                need(sid==anonymous and claim['authentication_ref']is None,'same_anonymous_SID_required_before_successful_rotation')
            elif phase=='successful_own_login':
                need(sid!=anonymous and claim['authentication_ref']is not None,'actual_successful_login_must_rotate_and_authenticate');authenticated=sid
            else:need(sid==authenticated and claim['authentication_ref']is not None,'owned_read_must_keep_post_login_SID')
        status='completed_expected_client_effects_pending_source_verification'
    except Exception as exc:reason=str(exc)if type(exc)is ValueError else helper._safe_error(exc)
    finally:
        if session is not None:
            try:session.close()
            except Exception:pass
        journal.close()
        result={'schema_version':4,'kind':'HTTP_progression_V4_client_outcome','status':status,'reason':reason,'complete_attempts':len(steps),'elapsed_seconds':time.monotonic()-started,'source_or_GT_attested':False,'private_stage_or_actor_is_model_feature':False,'private_password_cookie_or_body_exported':False,'forced_stop_can_leave_durable_begin_without_end':True};helper._create(directory/'progression-outcome-v4.json',canonical(result)+b'\n')
    return result

def read_ledger(metadata_raw,ledger_raw,e):
    need(type(metadata_raw)is bytes and type(ledger_raw)is bytes and len(metadata_raw)<=65536 and len(ledger_raw)<=1048576,'bounded_original_progression_bytes_required');m=strict(metadata_raw);need(m['kind']==KIND and m['source_sha256']==source_pins()and m['enrollment_canonical_sha256']==sha(canonical(e)),'original_progression_source_and_enrollment_required');previous=sha(metadata_raw);begins={};ends={};partial=bool(ledger_raw and not ledger_raw.endswith(b'\n'))
    for index,line in enumerate(ledger_raw.splitlines(keepends=True)):
        if not line.endswith(b'\n'):break
        v=strict(line);need(set(v)=={'schema_version','kind','run_id','sequence','previous_sha256','event'}and v['kind']==KIND and v['run_id']==m['run_id']and v['sequence']==index+1 and v['previous_sha256']==previous,'original_progression_hash_chain_invalid');row=v['event'];key=row['attempt_id'];correlation.identifier(key);need(allowed(e,row['method'],row['route'],row['private_control_stage']),'closed_original_progression_route_required')
        if row['type']=='attempt_begin':need(key not in begins,'duplicate_attempt_begin');begins[key]=row
        else:need(row['type']=='attempt_end'and key in begins and key not in ends and all(row[k]==begins[key][k]for k in('method','route','private_control_stage')),'paired_single_attempt_completion_required');ends[key]=row
        previous=sha(line[:-1])
    return m,begins,ends,{'durable_begins':len(begins),'complete_ends':len(ends),'inflight_or_killed_without_end':len(begins)-len(ends),'partial_tail':partial}
def reconcile_source(metadata_raw,ledger_raw,e,server_batch):
    validate_enrollment(e);m,begins,ends,inventory=read_ledger(metadata_raw,ledger_raw,e)
    path=HERE.parent/'corporate-services-v3/api_capture_admission_v3.py';need(sha(path.read_bytes())==API_SHA,'frozen_genuine_API_provider_required')
    if str(path.parent)not in sys.path:sys.path.insert(0,str(path.parent))
    import api_capture_admission_v3 as api
    need(Path(api.__file__).resolve()==path and api._MODULE_SHA==API_SHA and type(server_batch)is api.VerifiedAPIBatchV3,'genuine_full_series_typed_API_batch_required')
    source=server_batch.authorized_record();need(source['source_epoch']['producer_id']==e['server_producer_id'],'actual_progression_source_epoch_mismatch');by_claim={canonical(v['actual_claim']):v for v in source['events']};seen=set();effects=[];unmatched=0
    for key,row in ends.items():
        claim=row['claim'];event=None if claim is None else by_claim.get(canonical(claim))
        if event is None:unmatched+=1;continue
        token=canonical(claim);need(token not in seen,'response_claim_reused_by_progression_attempts');seen.add(token);fact=event['fact'];need((fact['method'],fact['route'],fact['status'])==(row['method'],row['route'],row['status']),'source_and_response_method_route_or_status_conflict');auth=fact['authentication'];effect='observed_catalog_response'
        if fact['method']=='POST':
            need(auth is not None and auth['result']in('success','failure'),'actual_LDAP_authentication_result_required');need(auth['attempted_account']==e['own_principal'],'actual_LDAP_attempt_must_match_enrolled_own_actor');effect='observed_own_authentication_'+auth['result']
        effects.append({'attempt_id':key,'effect':effect,'method':fact['method'],'route':fact['route'],'status':fact['status'],'server_session_id':claim['server_session_id'],'authentication_ref':claim['authentication_ref'],'source_event_id':fact['event_id'],'source_record_sha256':event['record_sha256'],'occurred_reference_interval_epoch':[event['occurred_interval_lower_epoch'],event['occurred_interval_upper_epoch']],'proof_complete_epoch':event['proof_complete_epoch'],'raw_receipt_sha256':event['raw_receipt_sha256'],'clock_sha256':event['clock_sha256'],'clock_receipt_sha256':event['clock_receipt_sha256'],'state_GT_assigned':False})
    return {'kind':'source_verified_HTTP_progression_effects_v4','ledger_inventory':inventory,'matched_effects':effects,'unmatched_complete_attempts':unmatched,'profile_sha256':source['profile_sha256'],'input_inventory_sha256':source['input_inventory_sha256'],'oracle_roles_and_phase_review_still_required':True,'requests_or_permits_used_as_GT':False,'software_fixture':m['process'].get('identity_source')=='explicit_offline_fixture'}

def main():
    p=argparse.ArgumentParser();p.add_argument('--reservation',required=True,type=Path);a=p.parse_args();need(os.name=='posix'and os.geteuid()==1000,'live_progression_requires_Linux_UID1000');raw=helper._protected(a.reservation,owner=0,maximum=16384);r=strict(raw);e_raw=helper._protected(r['client_enrollment_path'],owner=0,maximum=16384);need(sha(e_raw)==r['client_enrollment_raw_sha256'],'root_progression_enrollment_pin_changed');e=validate_enrollment(strict(e_raw));validate_reservation(r,e)
    for path in(Path(__file__),Path(helper.__file__),Path(correlation.__file__)):helper._protected(path.resolve(),owner=0,maximum=1048576)
    need(sha(helper._protected(helper.CA,owner=0,maximum=65536))==e['ca_sha256'],'root_progression_CA_pin_changed');ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    for path in(ROOT,*ROOT.parents):s=path.lstat();need(path.is_dir()and not path.is_symlink()and s.st_uid in(0,1000)and not s.st_mode&0o022,'protected_progression_output_ancestors_required')
    directory=ROOT/r['run_id'];directory.mkdir(mode=0o700);helper._create(directory/'reservation-progression-v4.json',raw);helper._create(directory/'client-enrollment.json',e_raw);result=run(e,r,directory);print(json.dumps({'run_id':r['run_id'],'directory':str(directory),'status':result['status']}),flush=True)
    if result['status']!='completed_expected_client_effects_pending_source_verification':raise SystemExit(21)
if __name__=='__main__':main()
