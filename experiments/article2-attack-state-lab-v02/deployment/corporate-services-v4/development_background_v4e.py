"""One prospective 45s DEVELOPMENT background; old two-block V4 is unchanged.

The root owns TERM58 + kill-grace2, verifies the owned PG has exited, and
retains failures. Five browsers share one GLOBAL 1/5/20 RPS schedule. A steady
marker is operator control only; a genuine complete API source join is needed
before any achieved-load or source-overlap claim.
"""
from __future__ import annotations
from collections import Counter
import json
import math
import os
from pathlib import Path
import sys
import threading
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE)) if str(HERE) not in sys.path else None
import development_background_v4 as legacy
client=legacy.client
sha=legacy.sha
canonical=legacy.canonical
need=legacy.need
KIND='reserved_single_45_second_background_v4e'
ROOT=Path('/home/lab02/.local/state/lab02-http-background-v4e')
LEGACY_SHA='b725ba0af4c8fbfe788fd6f065d9b7aaecded3454b4d0bcf004268f2dca4edb1'

def source_pins():
    need(sha(Path(legacy.__file__).read_bytes())==LEGACY_SHA,'frozen_background_join_dependency_changed')
    return {'background_driver':sha(Path(__file__).read_bytes()),'legacy_join':LEGACY_SHA,'normal_client':client.source_pins()}

def validate(r,e):
    fields={'schema_version','kind','run_id','source_sha256','client_enrollment_path','client_enrollment_raw_sha256','requests_per_second','blocks','steady_seconds','wall_seconds','gate_seconds','outer_kill_grace_seconds','physical_owned_bound_seconds'}
    need(type(r)is dict and set(r)==fields and type(r['schema_version'])is int and r['schema_version']==4 and r['kind']==KIND and r['source_sha256']==source_pins(),'closed_single45_background_reservation_required')
    client.correlation.identifier(r['run_id']);client.validate_enrollment(e)
    expected={'blocks':1,'steady_seconds':45,'wall_seconds':58,'gate_seconds':10,'outer_kill_grace_seconds':2,'physical_owned_bound_seconds':60}
    need(all(type(r[k])is int and r[k]==v for k,v in expected.items())and type(r['requests_per_second'])is int and r['requests_per_second']in(1,5,20),'prospective_single45_timing_and_global_rate_required')
    need(type(r['client_enrollment_raw_sha256'])is str and client.correlation.SHA.fullmatch(r['client_enrollment_raw_sha256']),'pinned_root_background_enrollment_required')
    return r

def run(r,e,directory,*,offline_identity=None,session_factory=None,password_provider=None,root_gate=legacy.gate,fixture_duration=None):
    validate(r,e);duration=45 if fixture_duration is None else fixture_duration
    need(fixture_duration is None or offline_identity is not None and type(duration)in(int,float)and 0<duration<=45,'short_exposure_is_explicit_software_fixture_only')
    directory=Path(directory);started=time.monotonic();deadline=started+58
    journal=client.Journal(directory/'requests-v4.jsonl',e,arm='own_success',offline_identity=offline_identity)
    driver={'kind':KIND,'run_id':r['run_id'],'source_sha256':source_pins(),'reservation_canonical_sha256':sha(canonical(r)),'process':journal.metadata['process'],'original_actors_or_components_added':0,'software_fixture':offline_identity is not None}
    client._create(directory/'background-driver-v4e.json',canonical(driver)+b'\n')
    sessions=[];result={'kind':KIND,'status':'failed','reason':None,'source_or_GT_attested':False};ns=client.scheduler_namespace()
    try:
        password=(password_provider or client._own_password)(e)
        root_gate(directory,r['run_id'],r['gate_seconds'])
        need(time.monotonic()+duration+.5+3<deadline,'remaining_owned_HTTP_budget_does_not_fit_full_steady_exposure')
        if session_factory is None:
            import requests
            session_factory=requests.Session
        for browser in range(5):
            session=session_factory();sessions.append(session);session.trust_env=False;session.verify=e['ca_file']
            if hasattr(session,'mount'):
                from requests.adapters import HTTPAdapter
                session.mount('https://',HTTPAdapter(max_retries=0,pool_connections=1,pool_maxsize=1,pool_block=True))
            for method,route,body in(('GET','/api/session',None),('POST','/api/login',{'username':e['own_principal'],'password':password}),('GET','/api/items',None),('GET',client.detail_route(e['own_object_id']),None)):
                need(time.monotonic()<deadline-duration-.5-3,'warmup_consumed_reserved_full_exposure_budget')
                ok,status=client._request(session,method,route,journal,block=1,browser=browser,phase='warmup',body=body)
                need(ok and status==200,'actual_own_resource_warmup_expected_200')
        begin=time.monotonic()+.5;finish=begin+duration
        need(finish+3<deadline,'warmup_does_not_leave_full_exposure_plus_drain')
        client._create(directory/'steady-started-v4e.json',canonical({'kind':'operator_control_not_source_proof','run_id':r['run_id'],'start_monotonic_ns':round(begin*1e9),'finish_monotonic_ns':round(finish*1e9),'steady_seconds':duration,'five_warmup_sessions_completed':True})+b'\n')
        total=math.floor(r['requests_per_second']*duration);errors=[]
        def worker(browser):
            try:ns['_run_browser'](browser,total,r['requests_per_second'],begin,finish,sessions[browser],journal,1)
            except BaseException as exc:errors.append(type(exc).__name__)
        threads=[threading.Thread(target=worker,args=(n,),daemon=True)for n in range(5)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(timeout=max(0,deadline-time.monotonic()))
        need(not errors and not any(t.is_alive()for t in threads),'owned_background_failed_or_exceeded_deadline')
        while time.monotonic()<finish:time.sleep(min(.02,max(0,finish-time.monotonic())))
        interval={'kind':'operator_control_not_observation','block':1,'target_requests_per_second':r['requests_per_second'],'nominal_slots':total,'start_monotonic_ns':round(begin*1e9),'finish_monotonic_ns':round(finish*1e9),'completed_monotonic_ns':time.monotonic_ns(),'duration_seconds':duration,'actual_sessions_opened':5}
        need(time.monotonic()<deadline,'owned_background_completed_after_soft_deadline')
        client._create(directory/'completed-01.json',canonical(interval)+b'\n');result.update(status='completed_single45_pending_source_join',block=interval)
    except Exception as exc:result['reason']=str(exc)if type(exc)is ValueError else client._safe_error(exc)
    finally:
        for session in sessions:
            try:session.close()
            except Exception:pass
        result.update(journal_closed=journal.close(),elapsed_seconds=time.monotonic()-started,software_fixture=offline_identity is not None)
        client._create(directory/'background-outcome-v4e.json',canonical(result)+b'\n')
    return result

def reconcile_source(metadata_raw,ledger_raw,enrollment,completed_raw,batch):
    # Reuse the frozen exact claim/hash-chain parser, then require exactly the
    # new one-block coordinates instead of relabelling a two-block outcome.
    joined=legacy.reconcile_source(metadata_raw,ledger_raw,enrollment,{1:completed_raw},batch)
    need(not joined['partial_tail'] and joined['blocks'][2]['recorded_slots']==0 and not joined['blocks'][2]['counts'],'single45_source_join_contains_second_or_partial_block')
    interval=json.loads(completed_raw);need(interval['block']==1 and 0<interval['duration_seconds']<=45,'single45_original_interval_required')
    if not json.loads(metadata_raw)['process'].get('identity_source')=='explicit_offline_fixture':need(interval['duration_seconds']==45,'actual_single45_exposure_cannot_be_shortened')
    return {'kind':'genuine_source_joined_single45_background_v4e','block':joined['blocks'][1],'matched_records':joined['matched_records'],'profile_sha256':joined['profile_sha256'],'input_inventory_sha256':joined['input_inventory_sha256'],'source_assigned_rate_is_not_achieved_rate':True,'independent_new_components':0,'state_GT_assigned':False}

def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--reservation',type=Path,required=True);args=p.parse_args()
    need(os.name=='posix'and os.geteuid()==1000,'live_single45_requires_Linux_UID1000')
    raw=client._protected(args.reservation,owner=0,maximum=16384);r=json.loads(raw);eraw=client._protected(r['client_enrollment_path'],owner=0,maximum=16384);need(sha(eraw)==r['client_enrollment_raw_sha256'],'original_single45_enrollment_changed');e=json.loads(eraw);validate(r,e)
    need(sha(client._protected(e['ca_file'],owner=0,maximum=32768))==e['ca_sha256'],'fixed_public_CA_changed')
    for path in(ROOT.parent,*ROOT.parent.parents):
        s=path.lstat();need(not path.is_symlink()and path.is_dir()and s.st_uid in(0,1000)and not s.st_mode&0o022,'protected_single45_output_parent_required')
    ROOT.mkdir(mode=0o700,exist_ok=True);s=ROOT.lstat();need(s.st_uid==1000 and s.st_mode&0o777==0o700 and not ROOT.is_symlink(),'private_single45_root_required')
    directory=ROOT/r['run_id'];directory.mkdir(mode=0o700);client._create(directory/'reservation-background-v4e.json',raw);client._create(directory/'client-enrollment.json',eraw)
    outcome=run(r,e,directory);raise SystemExit(0 if outcome['status'].startswith('completed')else 21)

if __name__=='__main__':main()
