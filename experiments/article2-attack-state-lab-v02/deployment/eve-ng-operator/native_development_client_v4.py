"""One-console native DEVELOPMENT client; root-controlled release after source READY.

Credentials stay on USERS. This controller never provisions material or changes
sources, services, network or audit. Public client receipts are neither native
proof nor attack truth. The same permitted operations can be benign or malicious.
"""
from __future__ import annotations
import base64
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re
import secrets
import shlex
import time
import zlib

from operator_console import inventory, IDENTITY_PROGRAM
from operator_contract import select_process, validate_guest_identity, Refused
from stage_native_client_console import NativeClientConsole

MAX_BARRIER_SECONDS = 10.0
PINS = {'contract_v3.py':'b7d6a0d11dafca33454d0fae85b56a0c288d4c7b64199bdbd8bdf2e82650194a',
        'native_service_v3.py':'b825ee8d49900175cdc6415285e03120c151a41bc03643784164f9f5edb42ce1',
        'native_client_v3.py':'46403ccf7c4578d9c337347c34f2b74a378ede1e947dc56042e086db02b1c0ac'}


@dataclass(frozen=True)
class NativeClientReservationV4:
    actor_id: str
    principal: str
    certificate_DER_sha256: str
    public_key_sha256: str
    run_id: str
    component_id: str
    source_receipt_sha256: str
    code_directory: str = '/opt/lab02/native-client-v3a'
    actions: tuple = ('inventory','remote_inventory','remote_inventory','remote_read_fixture','remote_read_fixture')
    interval_seconds: float = 2.1

    @property
    def credentials_directory(self):
        return '/home/lab02/.config/lab02-corporate-cohort-v4/'+self.actor_id

    def validate(self):
        for value in (self.actor_id,self.principal,self.run_id,self.component_id):
            if not isinstance(value,str)or re.fullmatch(r'[A-Za-z0-9_.:-]{1,96}',value)is None:raise Refused('bounded_native_actor_reservation_required')
        if self.actor_id in ('.','..')or '/'in self.actor_id:raise Refused('actor_directory_escape')
        for value in(self.certificate_DER_sha256,self.public_key_sha256,self.source_receipt_sha256):
            if not isinstance(value,str)or re.fullmatch('[a-f0-9]{64}',value)is None:raise Refused('actual_public_native_identity_pin_required')
        path=PurePosixPath(self.code_directory)
        if not path.is_absolute()or '..'in path.parts or not str(path).startswith('/opt/lab02/')or str(path)!=self.code_directory:raise Refused('protected_public_native_stage_required')
        if type(self.actions)is not tuple or not 1<=len(self.actions)<=7 or any(a not in('inventory','remote_inventory','read_fixture','remote_read_fixture')for a in self.actions):raise Refused('bounded_native_actions_required')
        if type(self.interval_seconds)not in(int,float)or not math.isfinite(self.interval_seconds)or not 0<=self.interval_seconds<3:raise Refused('native_idle_below_server_timeout_required')
        return self


def client_clock_support_v4(samples, reference_clock_id):
    """Clock support for private client/oracle timing; never native source proof."""
    if not isinstance(samples,list)or len(samples)!=4 or any(s.get('accepted')is not True for s in samples):raise Refused('four_actual_client_clock_samples_required')
    points=[];lower=[];upper=[];previous=None;boot=None;binding=None;native_mono=None
    for sample in samples:
        raw=sample['native'];before=sample['reference_before_epoch'];after=sample['reference_after_epoch'];native=raw['native_epoch']
        if any(type(v)not in(int,float)or not math.isfinite(v)for v in(before,after,native)):raise Refused('finite_client_clock_required')
        if not 0<=after-before<=.25 or abs(after-before-sample['qpc_duration_ns']/1e9)>.05:raise Refused('client_clock_uncertain_or_step')
        if previous is not None and(previous>before or points[-1]>native or native_mono>raw['native_monotonic_ns']):raise Refused('client_clock_regression')
        if boot is not None and(boot!=raw['boot_id']or binding!=sample['qemu_binding']):raise Refused('client_clock_lifecycle_changed')
        boot=raw['boot_id'];binding=sample['qemu_binding'];previous=after;native_mono=raw['native_monotonic_ns']
        points.append(native);lower.append(before-native);upper.append(after-native)
    lo,hi=max(lower),min(upper)
    if lo>hi or points[-1]-points[0]>60:raise Refused('client_clock_unbracketed_or_60s_exceeded')
    return {'kind':'actual_USERS_native_V4_client_clock_support','reference_clock_id':reference_clock_id,
        'boot_id':boot,'qemu_binding':binding,'method':'reference-bracketed-native-clock',
        'samples':[{'reference_before_epoch':s['reference_before_epoch'],'native_epoch':s['native']['native_epoch'],'reference_after_epoch':s['reference_after_epoch']}for s in samples],
        'valid_raw_start_epoch':points[0],'valid_raw_end_epoch':points[-1],'offset_seconds':(lo+hi)/2,
        'uncertainty_seconds':(hi-lo)/2,'native_evidence':False,'ground_truth':False,
        'normalized_console_JSON_first_receipts':samples}


class NativeDevelopmentClientV4:
    def __init__(self,eve_ssh,reservation,reference_wall_ns=time.time_ns,*,expected_binding,
                 expected_users_boot_id,expected_eve_host_key_fingerprint,perf_ns=time.perf_counter_ns):
        reservation.validate();self.reservation=reservation;self.perf_ns=perf_ns
        transport=eve_ssh.get_transport()
        if transport is None or not transport.is_active()or not transport.is_authenticated():raise Refused('authenticated_EVE_route_required')
        actual='SHA256:'+base64.b64encode(hashlib.sha256(transport.get_remote_server_key().asbytes()).digest()).decode().rstrip('=')
        if actual!=expected_eve_host_key_fingerprint:raise Refused('reserved_EVE_host_key_changed')
        self.ssh=eve_ssh;self.wall_ns=reference_wall_ns;self.boot=expected_users_boot_id;self.selected=select_process(inventory(eve_ssh),6)
        if self.selected!=expected_binding:raise Refused('native_V4_USERS_QEMU_binding_changed')
        self.channel=eve_ssh.get_transport().open_channel('direct-tcpip',('127.0.0.1',self.selected['serial']['port']),('127.0.0.1',0),timeout=10)
        self.console=NativeClientConsole(self.channel)
        try:
            self.console.idle_prompt('USERS-QA')
            validate_guest_identity(self.console._fixed_frame('/usr/bin/python3 -c '+shlex.quote(IDENTITY_PROGRAM)),6)
        except BaseException:
            self.channel.close();raise
        self.started=False;self.released=False;self.finished=False;self.nonce=None;self.client_pid=None;self.client_start_ticks=None;self.client_pgid=None;self.clock_samples=[]
    def same_process(self):
        if select_process(inventory(self.ssh),6)!=self.selected:raise Refused('native_V4_USERS_QEMU_lifecycle_changed')
    def clock_sample(self,query_id):
        if not isinstance(query_id,str)or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',query_id):raise Refused('bounded_clock_query_id_required')
        if self.started and not self.finished:raise Refused('no_concurrent_USERS_clock_command_during_stimulus')
        self.same_process()
        program="import json,time,pathlib;print(json.dumps({'query_id':"+repr(query_id)+",'native_epoch':time.time(),'native_monotonic_ns':time.monotonic_ns(),'boot_id':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()}))"
        nonce=secrets.token_hex(16);start='__native_V4_CLOCK_'+nonce+'_BEGIN__';end='__native_V4_CLOCK_'+nonce+'_END__'
        command='/usr/bin/python3 -B -c '+shlex.quote(program)
        frame="{ printf '\\n%s\\n' "+shlex.quote(start)+'; '+command+"; _clock_rc=$?; printf '\\n%s:%s\\n' "+shlex.quote(end)+' "$_clock_rc"; }\n'
        first={};ending=re.compile(r'(?:^|\n)'+re.escape(end)+r':([0-9]{1,3})(?:\n|$)')
        def observed(text):
            marker='\n'+start+'\n'
            if marker not in'\n'+text:return None
            body=('\n'+text).split(marker,1)[1]
            for line in body.split('\n')[:-1]:
                if not first and line.startswith('{'):
                    try:value=json.loads(line)
                    except ValueError:continue
                    if isinstance(value,dict)and value.get('query_id')==query_id:
                        first.update(value=value,received=self.wall_ns()/1e9,qpc_duration_ns=self.perf_ns()-qpc,decoded_JSON_line=line)
            match=ending.search(body)
            if match:return int(match[1])
            return None
        before=self.wall_ns()/1e9;qpc=self.perf_ns();self.channel.sendall(frame.encode('ascii'))
        code=self.console.read_until(observed,5)
        if code or not first:raise Refused('native_V4_USERS_clock_query_failed')
        value=first['value'];received=first['received'];elapsed=first['qpc_duration_ns']
        self.same_process()
        valid=isinstance(value,dict)and set(value)=={'query_id','native_epoch','native_monotonic_ns','boot_id'}and value['query_id']==query_id and value['boot_id']==self.boot
        valid=valid and type(value['native_epoch'])in(int,float)and math.isfinite(value['native_epoch'])and value['native_epoch']>0 and type(value['native_monotonic_ns'])is int and value['native_monotonic_ns']>=0
        record={'kind':'actual_USERS_console_clock_query','reference_before_epoch':before,'reference_after_epoch':received,'qpc_duration_ns':elapsed,
            'native':value,'accepted':bool(valid and 0<=received-before<=.25 and abs(received-before-elapsed/1e9)<=.05),
            'qemu_binding':self.selected,'reference_clock_is_operator_TCB_not_EVE':True,'includes_python_startup_and_nonce_frame_time':True,
            'actual_first_decoded_JSON_receipt':first['decoded_JSON_line'],'footer_completed_reference_epoch':self.wall_ns()/1e9,'footer_does_not_retime_first_clock_receipt':True}
        self.clock_samples.append(record)
        return record
    def clock_capsule(self,reference_clock_id):
        return client_clock_support_v4(self.clock_samples,reference_clock_id)
    def start(self):
        if self.started:raise Refused('native_V4_client_may_start_only_once')
        self.same_process();self.nonce=secrets.token_hex(16)
        CODE=self.reservation.code_directory;CREDENTIALS=self.reservation.credentials_directory
        ACTIONS=list(self.reservation.actions)
        # Only public paths/source hashes/control nonce occur in this program.
        program="""import hashlib,json,os,pathlib,ssl,stat,subprocess,sys,time
root=pathlib.Path(CODE);credentials=pathlib.Path(CREDENTIALS)
assert os.geteuid()==1000
assert pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()==BOOT
for parent in(root,*root.parents):
 s=parent.lstat();assert not parent.is_symlink() and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
for name,pin in PINS.items():
 p=root/name;s=p.lstat();assert not p.is_symlink() and s.st_uid==0 and s.st_gid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o644 and hashlib.sha256(p.read_bytes()).hexdigest()==pin
for parent in(credentials,*credentials.parents):
 s=parent.lstat();assert not parent.is_symlink() and stat.S_ISDIR(s.st_mode) and s.st_uid in(0,1000) and not s.st_mode&0o022
s=credentials.lstat();assert s.st_uid==1000 and s.st_gid==1000 and stat.S_IMODE(s.st_mode)==0o700
for name in('ca.crt','client.crt','client.key'):
 p=credentials/name;s=p.lstat();assert not p.is_symlink() and stat.S_ISREG(s.st_mode) and s.st_uid==1000 and s.st_gid==1000 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600
assert hashlib.sha256((credentials/'ca.crt').read_bytes()).hexdigest()=='290ca416f74e3d79907c98eb5515f25b385c457f5fcca8346dd821862d523aca'
assert hashlib.sha256(ssl.PEM_cert_to_DER_cert((credentials/'client.crt').read_text('ascii'))).hexdigest()==CERT_DER_SHA
pub=subprocess.check_output(['/usr/bin/openssl','x509','-in',str(credentials/'client.crt'),'-pubkey','-noout'])
spki=subprocess.check_output(['/usr/bin/openssl','pkey','-pubin','-outform','DER'],input=pub)
assert hashlib.sha256(spki).hexdigest()==SPKI_SHA
check=ssl.create_default_context(cafile=str(credentials/'ca.crt'));check.load_cert_chain(str(credentials/'client.crt'),str(credentials/'client.key'))
proc=pathlib.Path('/proc/self');ticks=int((proc/'stat').read_text().rsplit(')',1)[1].split()[19]);exe=pathlib.Path(os.readlink(proc/'exe'))
print(json.dumps({'kind':'native_V4_private_client_ready','nonce':NONCE,'pid':os.getpid(),'start_ticks':ticks,'process_group_id':os.getpgrp(),'boot_id':BOOT,'uid':os.geteuid(),'executable':str(exe),'executable_sha256':hashlib.sha256(exe.read_bytes()).hexdigest(),'argv_sha256':hashlib.sha256((proc/'cmdline').read_bytes()).hexdigest(),'source_sha256':PINS,'actor_id':ACTOR_ID,'principal':PRINCIPAL,'certificate_DER_sha256':CERT_DER_SHA,'native_evidence':False,'ground_truth':False}),flush=True)
if sys.stdin.readline().strip()!='START '+NONCE:raise SystemExit(3)
sys.dont_write_bytecode=True;sys.path.insert(0,str(root));import native_client_v3
records=native_client_v3.run('10.10.20.10',credentials,ACTIONS,interval_seconds=INTERVAL_SECONDS)
print(json.dumps({'kind':'native_V4_private_client_finished','records':records,'native_evidence':False,'ground_truth':False,'private_key_bytes_hash_or_bodies_exported':False}),flush=True)
"""
        prelude='CODE='+repr(CODE)+'\nCREDENTIALS='+repr(CREDENTIALS)+'\nPINS='+repr(PINS)+'\nBOOT='+repr(self.boot)+'\nNONCE='+repr(self.nonce)+'\nACTIONS='+repr(ACTIONS)+'\nCERT_DER_SHA='+repr(self.reservation.certificate_DER_sha256)+'\nSPKI_SHA='+repr(self.reservation.public_key_sha256)+'\nINTERVAL_SECONDS='+repr(self.reservation.interval_seconds)+'\nACTOR_ID='+repr(self.reservation.actor_id)+'\nPRINCIPAL='+repr(self.reservation.principal)+'\n'
        raw=(prelude+program).encode();encoded=base64.b64encode(zlib.compress(raw,9)).decode('ascii')
        execute="import base64,zlib;exec(compile(zlib.decompress(base64.b64decode("+repr(encoded)+")),'<root-pinned-native_V4-client-wrapper>','exec'))"
        self.start_marker='__native_V4_USERS_'+self.nonce+'_BEGIN__';self.end_marker='__native_V4_USERS_'+self.nonce+'_END__'
        command='/usr/bin/setsid --wait /usr/bin/timeout --signal=TERM --kill-after=2 25s /usr/bin/python3 -B -c '+shlex.quote(execute)
        frame="{ printf '\\n%s\\n' "+shlex.quote(self.start_marker)+'; '+command+"; _d0_rc=$?; printf '\\n%s:%s\\n' "+shlex.quote(self.end_marker)+' "$_d0_rc"; }\n'
        if len(frame.encode('ascii'))>3500:raise Refused('native_V4_public_client_TTY_line_limit')
        self.wrapper_sha256=hashlib.sha256(raw).hexdigest();self.launch_reference_epoch=self.wall_ns()/1e9;self.launch_monotonic=time.monotonic()
        self.channel.sendall(frame.encode('ascii'));self.started=True
        def ready(text):
            for line in text.split('\n')[:-1]:
                if line.startswith('{'):
                    try:value=json.loads(line)
                    except ValueError:continue
                    if isinstance(value,dict)and value.get('kind')=='native_V4_private_client_ready'and value.get('nonce')==self.nonce:return value
            return None
        value=self.console.read_until(ready,8)
        if not isinstance(value,dict)or value.get('uid')!=1000 or type(value.get('uid'))is not int or value.get('boot_id')!=self.boot or value.get('source_sha256')!=PINS or value.get('actor_id')!=self.reservation.actor_id or value.get('certificate_DER_sha256')!=self.reservation.certificate_DER_sha256 or any(type(value.get(key))is not int or value[key]<=0 for key in('pid','start_ticks','process_group_id'))or any(not isinstance(value.get(key),str)or not re.fullmatch(r'[0-9a-f]{64}',value[key])for key in('executable_sha256','argv_sha256')):
            self.abort_barrier();raise Refused('native_V4_client_actual_ready_metadata_invalid')
        self.client_pid=value['pid'];self.client_start_ticks=value['start_ticks'];self.client_pgid=value['process_group_id'];self.same_process()
        return {'control':value,'wrapper_source_sha256':self.wrapper_sha256,'launch_reference_epoch':self.launch_reference_epoch,
            'external_wall_seconds':25,'not_actual_root_PID_FD_or_benign_attestation':True}
    def release(self,ready):
        r=self.reservation
        if not isinstance(ready,dict)or ready.get('kind')!='NATIVE_DEVELOPMENT_V4_READY'or ready.get('run_id')!=r.run_id or ready.get('component_id')!=r.component_id or ready.get('source_receipt_sha256')!=r.source_receipt_sha256:raise Refused('exact_genuine_native_READY_required')
        if ready.get('client_wall_seconds')!=25 or ready['last_scheduled_capture_epoch']-self.wall_ns()/1e9<30:raise Refused('native_CAPTURE_horizon_insufficient')
        if not self.started or self.finished or self.released:raise Refused('native_V4_client_barrier_not_open')
        if time.monotonic()-self.launch_monotonic>MAX_BARRIER_SECONDS:
            self.abort_barrier();raise Refused('native_V4_client_barrier_deadline_expired_no_stimulus')
        self.same_process()
        if time.monotonic()-self.launch_monotonic>MAX_BARRIER_SECONDS:
            self.abort_barrier();raise Refused('native_V4_client_barrier_deadline_expired_no_stimulus')
        self.release_reference_epoch=self.wall_ns()/1e9;self.channel.sendall(('START '+self.nonce+'\n').encode('ascii'));self.released=True
        return {'kind':'native_V4_client_start_control_sent','reference_epoch':self.release_reference_epoch,'source_evidence':False}
    def finish(self):
        if not self.started or self.finished:raise Refused('native_V4_client_finish_lifecycle_invalid')
        end=re.compile(r'(?:^|\n)'+re.escape(self.end_marker)+r':([0-9]{1,3})(?:\n|$)')
        def done(text):
            match=end.search(text)
            if not match:return None
            values=[]
            for line in text[:match.start()].splitlines():
                if line.startswith('{'):
                    try:values.append(json.loads(line))
                    except ValueError:pass
            return int(match[1]),values
        # A deferred drain does not extend the independent 25s owned timeout.
        # Allow transport time to receive its already bounded public footer.
        code,values=self.console.read_until(done,max(2.,29-(time.monotonic()-self.launch_monotonic)))
        self.finished=True;self.same_process()
        report=next((v for v in values if v.get('kind')=='native_V4_private_client_finished'),None)
        records=report.get('records')if isinstance(report,dict)else None
        expected_operations=['open_session',*self.reservation.actions]
        records_complete=isinstance(records,list)and len(records)==len(expected_operations)and all(
            isinstance(record,dict)and record.get('operation')==operation and record.get('result')=='success'
            for record,operation in zip(records,expected_operations))
        check="import json,pathlib;members=[]\nfor p in pathlib.Path('/proc').iterdir():\n if not p.name.isdigit():continue\n try:\n  f=(p/'stat').read_text().rsplit(')',1)[1].split()\n  if int(f[2])=="+str(self.client_pgid)+":members.append({'pid':int(p.name),'start_ticks':int(f[19])})\n except(FileNotFoundError,ProcessLookupError):continue\nprint(json.dumps({'owned_group_members':members}))"
        exited=self.console._fixed_frame('/usr/bin/python3 -B -c '+shlex.quote(check))
        return {'kind':'native_V4_client_control_outcome','exit_code':code,'control':report,'finished_reference_epoch':self.wall_ns()/1e9,
            'wrapper_source_sha256':self.wrapper_sha256,'complete':bool(code==0 and records_complete and exited=={'owned_group_members':[]}),
            'client_group_exit_metadata':exited,'native_evidence':False,'ground_truth':False}
    def abort_barrier(self):
        if self.started and not self.released and not self.finished:
            self.channel.sendall(('ABORT '+self.nonce+'\n').encode('ascii'))
            return {'kind':'native_V4_owned_barrier_abort_sent','external_owned_timeout_seconds':25,'foreign_processes_touched':False}
        return {'kind':'native_V4_no_barrier_abort_needed','external_owned_timeout_seconds':25,'foreign_processes_touched':False}
    def close(self):
        # Never Ctrl-C a console. The owned timeout bounds a launched child even
        # after transport loss; completion/custody remains unknown until checked.
        self.channel.close()

