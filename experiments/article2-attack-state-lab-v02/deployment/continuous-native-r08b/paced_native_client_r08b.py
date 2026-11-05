"""Fixed paced native stimulus for a future reviewed cohort; never source evidence.

The existing native service, listener, journal/audit producer and mapper are
unchanged. This client has no state/label/campaign field on its wire.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import time
import uuid

HOST='10.10.10.10';PORT=9443;SOURCE_IP='10.10.20.10';SERVER_NAME='dmz-native.lab02'
CREDENTIAL_ROOT=Path('/home/lab02/.config/lab02-native-paced-r08b/actors')
CA_SHA256='290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca'
IO_SECONDS=3.;CLIENT_SECONDS=18.5;MAX_RESPONSE=8192;MAX_FIXTURE=4096
GAPS=(2.02,2.15,2.28)
PATTERNS={
 'inventory':('inventory','inventory'),
 'inventory_remote':('inventory','inventory','remote_inventory','remote_inventory'),
 'inventory_remote_collection':('inventory','inventory','remote_inventory','remote_inventory','read_fixture','read_fixture','read_fixture'),
 'collection_backtrack':('inventory','inventory','read_fixture','read_fixture','inventory','inventory','read_fixture'),
 'remote_surplus_collection':('inventory','remote_inventory','remote_inventory','remote_inventory','read_fixture','read_fixture','read_fixture'),
}
_HEX=re.compile(r'[0-9a-f]{64}\Z')


def schedule(pattern,gap_s):
 if pattern not in PATTERNS or type(gap_s)not in(int,float)or gap_s not in GAPS:raise ValueError('fixed pattern and prereviewed cadence required')
 actions=PATTERNS[pattern]
 if not 1<=len(actions)<=7:raise ValueError('existing open plus seven-operation cap')
 return {'schema_version':1,'pattern':pattern,'operations':list(actions),'minimum_idle_gap_s':float(gap_s),
  'minimum_pacing_seconds':(len(actions)-1)*float(gap_s),'client_deadline_s':CLIENT_SECONDS,
  'server_session_bound_s':20.,'server_idle_bound_s':IO_SECONDS,'all_actions_guaranteed_to_fit':False,
  'physical_agent_or_q_state_proved':False,'native_evidence':False}


def _remaining(deadline,clock):
 value=deadline-clock()
 if value<=0:raise TimeoutError('fixed native client deadline')
 return min(IO_SECONDS,value)


def _write(channel,operation,deadline,clock):
 if operation not in {'open_session','inventory','remote_inventory','read_fixture'}:raise ValueError('fixed operation only')
 raw=json.dumps({'operation':operation},separators=(',',':')).encode()+b'\n'
 channel.settimeout(_remaining(deadline,clock));channel.sendall(raw)


def _read(channel,deadline,clock):
 cutoff=min(deadline,clock()+IO_SECONDS);data=bytearray()
 while len(data)<=MAX_RESPONSE:
  channel.settimeout(_remaining(cutoff,clock));part=channel.recv(min(1024,MAX_RESPONSE+1-len(data)))
  if not part:raise EOFError('native service closed before one complete response')
  data.extend(part)
  if b'\n'in data:
   raw,tail=bytes(data).split(b'\n',1)
   if tail or len(data)>MAX_RESPONSE:raise ValueError('one bounded response per operation')
   value=json.loads(raw)
   if not isinstance(value,dict):raise ValueError('response object required')
   return value
 raise ValueError('native response byte cap')


def _checked_response(operation,value,session):
 if value.get('result')!='success':raise ValueError('fixed operation did not complete')
 if operation=='open_session':
  if set(value)!={'result','session_id','connection_id'}or not _HEX.fullmatch(str(value['session_id']))or not re.fullmatch(r'tcp-[a-f0-9]{64}',str(value['connection_id'])):raise ValueError('actual DMZ session response required')
  return dict(value),value['session_id']
 if session is None:raise ValueError('no actual opened source session')
 if operation=='read_fixture':
  if set(value)!={'result','bytes_read','sha256','content_base64'}or type(value['bytes_read'])is not int or not 0<value['bytes_read']<=MAX_FIXTURE or not _HEX.fullmatch(str(value['sha256'])):raise ValueError('bounded actual fixture response required')
  raw=base64.b64decode(value['content_base64'],validate=True)
  if len(raw)!=value['bytes_read']or hashlib.sha256(raw).hexdigest()!=value['sha256']:raise ValueError('actual returned fixture bytes differ')
  return {'result':'success','bytes_read':len(raw),'sha256':value['sha256'],'client_payload_checked':True,
   'source_kernel_evidence':False,'exfiltration_or_goal_phase_proved':False},session
 if set(value)!={'result','inventory'}or not isinstance(value['inventory'],dict):raise ValueError('fixed inventory response required')
 return dict(value),session


def _session(channel,plan,started,*,clock=time.monotonic,wall=time.time,sleep=time.sleep):
 """Partial controller receipts survive every bounded operation failure."""
 deadline=started+CLIENT_SECONDS;receipts=[];session=None;previous=None
 result={'kind':'paced_native_operator_control_not_observation_r08b','schema_version':1,'pattern':plan['pattern'],
  'minimum_idle_gap_s':plan['minimum_idle_gap_s'],'native_evidence':False,'physical_agent_or_q_state_proved':False,
  'target_child_SIDs':'not_returned_on_wire_reconstruct_only_from_admitted_native_evidence','actions':receipts}
 try:
  for operation in ['open_session',*plan['operations']]:
   if previous is not None and operation!='open_session'and len(receipts)>1:
    gap=plan['minimum_idle_gap_s']
    if clock()+gap+IO_SECONDS>deadline:raise TimeoutError('insufficient remaining operation budget')
    sleep(max(0.,previous+gap-clock()))
    if clock()-previous>=IO_SECONDS:raise TimeoutError('server idle bound cannot be met')
   before_mono=clock();before_wall=wall();attempt={'operation':operation,'client_started_epoch':before_wall,
    'client_started_monotonic_s':before_mono,'completed':False,'native_evidence':False};receipts.append(attempt)
   _write(channel,operation,deadline,clock)
   value=_read(channel,deadline,clock);after_mono=clock();after_wall=wall()
   value,session=_checked_response(operation,value,session)
   attempt.update(client_received_epoch=after_wall,client_received_monotonic_s=after_mono,
    actual_DMZ_session_id=session,response=value,completed=True)
   previous=after_mono
  result['status']='completed'
 except Exception as exc:result.update(status='partial_or_failed_preserved',error_type=type(exc).__name__)
 result['completed_operations']=sum(v['completed']for v in receipts);result['attempted_operations']=len(receipts);result['client_elapsed_s']=clock()-started
 return result


def _credentials(actor_id,leaf_sha256):
 if str(uuid.UUID(actor_id))!=actor_id or not _HEX.fullmatch(leaf_sha256):raise ValueError('opaque actor credential enrollment required')
 if os.geteuid()!=1000:raise ValueError('bounded unprivileged USERS client required')
 root=CREDENTIAL_ROOT/actor_id;paths={name:root/name for name in ('ca.crt','client.crt','client.key')}
 for path in paths.values():
  st=path.lstat()
  if path.resolve(strict=True)!=path or path.is_symlink()or not stat.S_ISREG(st.st_mode)or st.st_nlink!=1 or(st.st_uid,stat.S_IMODE(st.st_mode))!=(1000,0o600):raise ValueError('exact enrolled own leaf custody required')
  for parent in path.parents:
   info=parent.lstat()
   if parent.is_symlink()or not stat.S_ISDIR(info.st_mode)or info.st_uid not in(0,1000)or info.st_mode&0o022:raise ValueError('protected credential ancestors required')
 if hashlib.sha256(paths['ca.crt'].read_bytes()).hexdigest()!=CA_SHA256:raise ValueError('existing CA public pin differs')
 der=ssl.PEM_cert_to_DER_cert(paths['client.crt'].read_text('ascii'))
 if hashlib.sha256(der).hexdigest()!=leaf_sha256:raise ValueError('actual enrolled actor leaf differs')
 return paths


def run(actor_id,leaf_sha256,pattern,gap_s):
 plan=schedule(pattern,gap_s);started=time.monotonic()
 try:
  paths=_credentials(actor_id,leaf_sha256);context=ssl.create_default_context(cafile=str(paths['ca.crt']))
  context.minimum_version=ssl.TLSVersion.TLSv1_2;context.load_cert_chain(str(paths['client.crt']),str(paths['client.key']))
  with socket.socket(socket.AF_INET,socket.SOCK_STREAM)as raw:
   raw.settimeout(_remaining(started+CLIENT_SECONDS,time.monotonic));raw.bind((SOURCE_IP,0));raw.connect((HOST,PORT))
   raw.settimeout(_remaining(started+CLIENT_SECONDS,time.monotonic))
   with context.wrap_socket(raw,server_hostname=SERVER_NAME)as channel:result=_session(channel,plan,started)
 except Exception as exc:result={'schema_version':1,'kind':'paced_native_operator_control_not_observation_r08b','status':'partial_or_failed_preserved','error_type':type(exc).__name__,'completed_operations':0,'actions':[],'native_evidence':False,'physical_agent_or_q_state_proved':False}
 result.update(actor_credential_id=actor_id,client_leaf_der_sha256=leaf_sha256,source_address=SOURCE_IP,target_address=HOST,target_port=PORT)
 return result


def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--actor-credential-id',required=True);ap.add_argument('--expected-leaf-sha256',required=True)
 ap.add_argument('--pattern',choices=tuple(PATTERNS),required=True);ap.add_argument('--gap-seconds',type=float,choices=GAPS,required=True);a=ap.parse_args()
 print(json.dumps(run(a.actor_credential_id,a.expected_leaf_sha256,a.pattern,a.gap_seconds),sort_keys=True))
if __name__=='__main__':main()
