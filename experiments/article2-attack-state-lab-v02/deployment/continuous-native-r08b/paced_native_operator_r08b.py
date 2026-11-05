"""SOURCE-ONLY future paced-native operator adapter; no automatic staging/run."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex
import uuid

HERE=Path(__file__).resolve().parent
CLIENT=HERE/'paced_native_client_r08b.py'
GUEST_CODE='/home/lab02/.local/lib/lab02-native-paced-r08b/paced_native_client_r08b.py'
GUEST_CREDENTIAL_ROOT='/home/lab02/.config/lab02-native-paced-r08b/actors'
PROTOCOL_SHA256='b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c'

def _client():
 spec=importlib.util.spec_from_file_location('future_paced_native_wire_r08b',CLIENT);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def public_source_pin():
 if CLIENT.is_symlink()or not CLIENT.is_file()or CLIENT.stat().st_nlink!=1:raise ValueError('real new public client source required')
 raw=CLIENT.read_bytes()
 if b'\r'in raw or raw.startswith(b'\xef\xbb\xbf'):raise ValueError('frozen UTF8LF source required')
 return hashlib.sha256(raw).hexdigest()

def enrollment(actor_credential_id,client_leaf_der_sha256):
 if str(uuid.UUID(actor_credential_id))!=actor_credential_id or not re.fullmatch('[0-9a-f]{64}',client_leaf_der_sha256):raise ValueError('opaque reviewed actor leaf enrollment required')
 return {'schema_version':1,'kind':'paced_native_client_public_enrollment_r08b','actor_credential_id':actor_credential_id,
  'client_leaf_der_sha256':client_leaf_der_sha256,'client_source_sha256':public_source_pin(),'ca_public_sha256':_client().CA_SHA256,
  'node_id':6,'uid':1000,'native_evidence':False}

def plan():
 client=_client()
 return {'schema_version':1,'kind':'prospective_paced_native_source_plan_r08b','status':'not_staged_or_executed',
  'parent_protocol_sha256':PROTOCOL_SHA256,'client_source_sha256':public_source_pin(),
  'guest_public_code':GUEST_CODE,'guest_own_leaf_root':GUEST_CREDENTIAL_ROOT,
  'fixed_tuple':{'source':'10.10.20.10','target':'10.10.10.10','port':9443,'TLS_server_name':'dmz-native.lab02'},
  'patterns':{name:[client.schedule(name,gap)for gap in client.GAPS]for name in client.PATTERNS},
  'deployment_requires_separate_review':['new exclusive public code path and own leaf subtree only','fresh protected native contexts and exactly enrolled actor peer','DMZ and INTERNAL raw monitor enrollment for the actual native V2 unit','independent clocks and public context acquired before stimulus','for each HTTP component, a new API producer or separately reviewed nonoverlapping incremental range contract; never replay old prefix events into a new independent component','same source raw first receipts and all partial failures retained'],
  'nominal_36_component_partition':{'native_original_actor_components':24,'HTTP_original_actor_components':27,'benign_only_components':12,'progression_components':24,'HTTP_native_overlap_components':15,
   'native_components_with_inventory':24,'subset_with_remote_inventory':20,'subset_with_fixture_read':15,
   'all_counts_are_planned_capability_not_observed_labels':True,'cross_channel_phase_continuity_claimed':False,
   'paired_authorized_compromised_controls':'Same actual actor/certificate component; new sessions never become new independent components.',
   'capture_independence':'One separately acquired/sealed raw capture per component; a shared parent capture otherwise unions components.'},
  'memory_identifiability':{'required_pairs_per_left_state':20,'required_components_per_left_state':10,
   'required_stay_pairs_overall':10,'required_changed_pairs_overall':10,'required_distinct_deltas':3,'required_delta_ratio':2.,
   'seven_action_pattern_support_not_guaranteed':True,
   'q4_target_scope_current_protocol_changed_pair_bound':0,'q5_prototype_changed_pair_bound':0,
   'planned_native_idle_gap_ratio':max(client.GAPS)/min(client.GAPS),'delta_support_scope':'Overall across all genuine endpoint pairs; not per state or native channel.',
   'prospective_HTTP_cadences_s':[2.,4.,8.],
   'conclusion':'Current unchanged server supports a useful bounded trajectory source pilot, but does not guarantee a fitted six-state memory model. Unsupported states keep the memory variant unavailable; no minima are lowered.',
   'stay_change_scope':'Stay/changed minima apply overall; q4/q5 need not each have changed pairs. Twenty endpoints/ten components remain per left state.',
   'genuine_changes':'Only independently confirmed same-public-entity/session/target-scope endpoint pairs count. No cross-host/LDAP graft, renamed campaign or controller phase schedule supplies one.'},
  'reserve_collection_proposal_not_active':{'requires_frozen_protocol_amendment_before_formal_collection':True,'fixed_components_per_partition':48,
    'composition':{'confirmed_benign_only':16,'progression_through_goal':20,'ending_after_remote_access':7,'ending_after_local_discovery':5},
    'rule':'Collect all preallocated cases in fixed randomized order, retain every completed/unknown/failed case; no stopping or replacement chosen by predictions or TEST labels.',
    'exhausted_budget':'Publish actual support and refuse unsupported memory/probability/policy claims; do not lower minima or silently enlarge the inspected TEST.'},
  'scope_limitations':['One DMZ TLS session and server worker; remote calls make distinct INTERNAL child sessions proven only by raw audit/journal joins.',
   'No arbitrary command, argument, path, target, shell, exploit, RCE, persistence or privilege change.',
   'Pacing is a stimulus parameter. Neither action count nor client success establishes oracle states or completed exfiltration.',
   'A partial client failure remains an acquisition/control failure, never a synthetic successful phase.'],
  'active_existing_normal_control_is_not_modified':True}

def build_command(enrolled,pattern,gap_s):
 client=_client();client.schedule(pattern,gap_s)
 expected=enrollment(enrolled.get('actor_credential_id'),enrolled.get('client_leaf_der_sha256'))
 if enrolled!=expected:raise ValueError('exact reviewed public actor enrollment required')
 program=("import hashlib,os,pathlib,runpy,stat,sys;source=pathlib.Path("+repr(GUEST_CODE)+"); "
  "assert os.geteuid()==1000 and source.resolve()==source and not source.is_symlink() and source.is_file() and source.stat().st_nlink==1 and source.stat().st_uid==1000 and stat.S_IMODE(source.stat().st_mode)==0o600; "
  "assert all(not p.is_symlink() and p.is_dir() and p.stat().st_uid in(0,1000) and not p.stat().st_mode&0o022 for p in source.parents); "
  "assert hashlib.sha256(source.read_bytes()).hexdigest()=="+repr(enrolled['client_source_sha256'])+"; "
  "sys.argv=[str(source),'--actor-credential-id',"+repr(enrolled['actor_credential_id'])+",'--expected-leaf-sha256',"+repr(enrolled['client_leaf_der_sha256'])+",'--pattern',"+repr(pattern)+",'--gap-seconds',"+repr(str(gap_s))+"];runpy.run_path(str(source),run_name='__main__')")
 command='/usr/bin/timeout --signal=TERM --kill-after=2 24s /usr/bin/python3 -B -c '+shlex.quote(program)
 if len(command.encode())>3200:raise ValueError('fixed public console line bound')
 return command

def run_case(args,enrolled,pattern,gap_s,*,expected_process):
 if getattr(args,'node',None)!=6 or getattr(args,'host',None)!='192.168.125.10'or not isinstance(expected_process,dict):raise ValueError('fresh full existing USERS QEMU identity required')
 command=build_command(enrolled,pattern,gap_s)
 source=HERE.parent/'corporate-cohort/operator_client.py';spec=importlib.util.spec_from_file_location('paced_native_existing_console_r08b',source);console=importlib.util.module_from_spec(spec);spec.loader.exec_module(console)
 def operate(channel):
  result=channel._fixed_frame(command)
  if (not isinstance(result,dict)or result.get('kind')!='paced_native_operator_control_not_observation_r08b'or result.get('native_evidence')is not False
      or result.get('actor_credential_id')!=enrolled['actor_credential_id']or result.get('client_leaf_der_sha256')!=enrolled['client_leaf_der_sha256']):raise ValueError('fixed native controller receipt mismatch')
  # Partial operation receipts must reach the operator journal unchanged.
  return {'kind':'operator_control_not_observation','status':result['status'],'client_source_sha256':enrolled['client_source_sha256'],
   'pattern':pattern,'minimum_idle_gap_s':gap_s,'result':result,'native_evidence':False}
 return console._with_console(args,operate,expected_process=expected_process)

if __name__=='__main__':
 ap=argparse.ArgumentParser(description=__doc__);ap.parse_args();print(json.dumps(plan(),sort_keys=True,indent=2))
